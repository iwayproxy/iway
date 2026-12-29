#[cfg(target_os = "linux")]
mod splice_imp {
    use super::super::adaptive::PooledRelayBuf;
    #[cfg(feature = "monitor")]
    use crate::common::ShardedCounter;
    use crate::net::util::retry_eintr;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncWriteExt, Interest};

    const SPLICE_COUNTER_FLUSH_BYTES: u64 = 256 * 1024;
    const PIPE_MIN_FREE_BYTES: usize = 16 * 1024;
    const PIPE_DEFAULT_CAP_BYTES: usize = 64 * 1024;
    const PIPE_TARGET_SIZES: [libc::c_int; 2] = [128 * 1024, 64 * 1024];
    const PIPE_POOL_MAX_PER_THREAD: usize = 16;
    const KTLS_RECORD_BYTES: usize = 16 * 1024;
    const KTLS_TX_MAX_SPLICE_BYTES: usize = 64 * 1024;
    const KTLS_RX_COALESCE_BYTES: usize = 64 * 1024;
    const BACKPRESSURED_PIPE_HIGH_WATER: usize = 64 * 1024;
    const SPLICE_COOP_BUDGET: u8 = 32;
    const MAX_CONSECUTIVE_NON_DATA_RECORDS: u8 = 64;
    const TLS_RECORD_TYPE_ALERT: u8 = 21;
    const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
    const TLS_RECORD_TYPE_DATA: u8 = 23;
    const TLS_ALERT_LEVEL_WARNING: u8 = 1;
    const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
    const TLS_ALERT_USER_CANCELED: u8 = 90;

    #[cfg(feature = "monitor")]
    static SPLICE_BYTES: ShardedCounter = ShardedCounter::new();

    /// Cached upper bound for `F_SETPIPE_SZ` learned on `EPERM` so restricted containers do
    /// not repeat failed `fcntl` syscalls on every pipe allocation.
    static MAX_ALLOWED_PIPE_SZ: AtomicUsize = AtomicUsize::new(128 * 1024);

    thread_local! {
        static SPLICE_PIPE_POOL: std::cell::RefCell<Vec<KernelPipe>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(crate) enum KtlsReadOutcome {
        Eof,
        Data(usize),
        NonKtls(usize),
    }

    /// Probes a socket after `splice()` returns `EINVAL` using `recvmsg(2)` with a `SOL_TLS`
    /// control-message buffer so kTLS control records (such as TLS `close_notify` alerts) are
    /// handled as clean half-close EOFs rather than returning `-EIO` from plain `read(2)`.
    pub(crate) fn recv_ktls_or_plain(
        fd: RawFd,
        buf: &mut [MaybeUninit<u8>],
    ) -> io::Result<KtlsReadOutcome> {
        #[repr(C, align(8))]
        struct CmsgBuf([u8; 64]);

        let mut cmsg_buf = CmsgBuf([0u8; 64]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `msghdr` is a POD C struct; zeroing handles musl padding fields safely.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of::<CmsgBuf>() as _;

        let n = retry_eintr(|| {
            // SAFETY: `msg` points to valid stack `iov` and `cmsg_buf` for the duration of `recvmsg`.
            unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) }
        })?;
        if n == 0 {
            return Ok(KtlsReadOutcome::Eof);
        }

        // Inspect control messages for Linux kTLS `TLS_GET_RECORD_TYPE`.
        let mut record_type: Option<u8> = None;
        // SAFETY: `msg` was populated by `recvmsg` using our aligned `CmsgBuf`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_TLS
                    && (*cmsg).cmsg_type == libc::TLS_GET_RECORD_TYPE
                    && ((*cmsg).cmsg_len as usize) >= (libc::CMSG_LEN(1) as usize)
                {
                    record_type = Some(*libc::CMSG_DATA(cmsg));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        match record_type {
            None => Ok(KtlsReadOutcome::NonKtls(n)),
            Some(TLS_RECORD_TYPE_DATA) => Ok(KtlsReadOutcome::Data(n)),
            Some(TLS_RECORD_TYPE_ALERT) => {
                // RFC 8446 §6: alert payload is `[level, description]`; `close_notify` is warning
                // `(1, 0)` and `user_canceled` `(1, 90)` is ignored. Fatal alerts (`level == 2`,
                // including `(2, 0)`) signal an abrupt peer abort and tear down immediately.
                if n >= 2 {
                    // SAFETY: `recvmsg` initialized the first `n >= 2` bytes of `buf`.
                    let (level, desc) = unsafe { (buf[0].assume_init(), buf[1].assume_init()) };
                    if level == TLS_ALERT_LEVEL_WARNING && desc == TLS_ALERT_CLOSE_NOTIFY {
                        Ok(KtlsReadOutcome::Eof)
                    } else if level == TLS_ALERT_LEVEL_WARNING && desc == TLS_ALERT_USER_CANCELED {
                        Ok(KtlsReadOutcome::Data(0))
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("kTLS peer alert (level={level}, desc={desc})"),
                        ))
                    }
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("truncated kTLS peer alert ({n} bytes)"),
                    ))
                }
            }
            Some(TLS_RECORD_TYPE_HANDSHAKE) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "kTLS post-handshake record (e.g. TLS 1.3 KeyUpdate) requires reconnect on Linux <6.13",
            )),
            Some(other) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported kTLS control record type {other}"),
            )),
        }
    }

    #[cfg(feature = "monitor")]
    #[inline]
    pub(in crate::net::relay) fn total_bytes() -> u64 {
        SPLICE_BYTES.load()
    }

    struct KernelPipe {
        read_fd: OwnedFd,
        write_fd: OwnedFd,
        cap: usize,
    }

    impl KernelPipe {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as RawFd; 2];
            // SAFETY: `pipe2` initializes both elements of `fds` on success.
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            // Target 256 KiB (64 pages = 16 full 16 KiB TLS records): keeps per-user Linux
            // `fs.pipe-user-pages-soft` headroom 4x higher than 1 MiB pipes while caching any
            // lower container ceiling strictly on `EPERM` (never latching transient `ENOMEM`
            // or soft-limit dips permanently).
            let max_allowed = MAX_ALLOWED_PIPE_SZ.load(Ordering::Relaxed);
            let mut cap = 0usize;
            let mut saw_eperm = false;
            for target in PIPE_TARGET_SIZES {
                if (target as usize) > max_allowed {
                    continue;
                }
                // SAFETY: `fds[1]` is a valid pipe fd; `F_SETPIPE_SZ` returns new byte capacity.
                let res = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, target) };
                if res > 0 {
                    cap = res as usize;
                    break;
                }
                if io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                    saw_eperm = true;
                }
            }
            if cap == 0 {
                // SAFETY: `fds[1]` is a valid pipe fd.
                let cur = unsafe { libc::fcntl(fds[1], libc::F_GETPIPE_SZ) };
                cap = if cur > 0 {
                    cur as usize
                } else {
                    PIPE_DEFAULT_CAP_BYTES
                };
            }
            if saw_eperm && cap < max_allowed {
                MAX_ALLOWED_PIPE_SZ.fetch_min(cap.max(PIPE_DEFAULT_CAP_BYTES), Ordering::Relaxed);
            }
            Ok(Self {
                // SAFETY: Both fds were freshly created by `pipe2`.
                read_fd: unsafe { OwnedFd::from_raw_fd(fds[0]) },
                write_fd: unsafe { OwnedFd::from_raw_fd(fds[1]) },
                cap,
            })
        }
    }

    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
        )
    }

    #[inline]
    fn splice_nonblocking(
        fd_in: RawFd,
        fd_out: RawFd,
        len: usize,
        flags: libc::c_uint,
    ) -> io::Result<usize> {
        retry_eintr(|| {
            // SAFETY: Caller passes valid open non-blocking socket/pipe fds.
            unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    flags,
                )
            }
        })
    }

    async fn drain_pipe_to_writer<F>(
        pipe_read_fd: RawFd,
        mut buffered: usize,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: &F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut buf = PooledRelayBuf::acquire(buffered.min(256 * 1024));
        let cap = buf.0.capacity();
        while buffered > 0 {
            let want = buffered.min(cap);
            let spare = &mut buf.0.spare_capacity_mut()[..want];
            // SAFETY: `pipe_read_fd` is a valid open non-blocking pipe fd holding `buffered` bytes.
            let n = retry_eintr(|| unsafe {
                libc::read(pipe_read_fd, spare.as_mut_ptr().cast(), want)
            })?;
            if n == 0 {
                break;
            }
            // SAFETY: `read(2)` initialized the first `n` bytes of `spare`.
            unsafe { buf.0.set_len(n) };
            writer.write_all(&buf.0[..n]).await?;
            buf.0.clear();
            buffered -= n;
            progress.store(true, Ordering::Relaxed);
            on_bytes(n as u64);
        }
        Ok(())
    }

    struct PooledPipe {
        pipe: Option<KernelPipe>,
        is_empty: bool,
    }

    impl PooledPipe {
        fn acquire() -> io::Result<Self> {
            let cached = SPLICE_PIPE_POOL
                .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
                .ok()
                .flatten();
            let pipe = match cached {
                Some(p) => p,
                None => KernelPipe::new()?,
            };
            Ok(Self {
                pipe: Some(pipe),
                is_empty: true,
            })
        }

        #[inline]
        fn read_fd(&self) -> RawFd {
            self.pipe
                .as_ref()
                .expect("pipe present until drop")
                .read_fd
                .as_raw_fd()
        }

        #[inline]
        fn write_fd(&self) -> RawFd {
            self.pipe
                .as_ref()
                .expect("pipe present until drop")
                .write_fd
                .as_raw_fd()
        }

        #[inline]
        fn cap(&self) -> usize {
            self.pipe.as_ref().expect("pipe present until drop").cap
        }
    }

    impl Drop for PooledPipe {
        fn drop(&mut self) {
            // Only return empty pipes to the thread-local pool so stale unread bytes can never
            // leak across connections; non-empty pipes are closed by the OS on drop.
            if self.is_empty
                && let Some(pipe) = self.pipe.take()
            {
                let _ = SPLICE_PIPE_POOL.try_with(|pool| {
                    if let Ok(mut pool) = pool.try_borrow_mut()
                        && pool.len() < PIPE_POOL_MAX_PER_THREAD
                    {
                        pool.push(pipe);
                    }
                });
            }
        }
    }

    /// Non-blocking `poll(2)` check for whether the private splice pipe has at least one free
    /// page slot (`POLLOUT`). Because `relay_one_way` is the sole writer to `pipe.write_fd()`,
    /// a `true` result guarantees a subsequent `splice(r_sock -> pipe)` cannot fail with `EAGAIN`
    /// due to a full pipe, so `WouldBlock` unambiguously originates from `r_sock`.
    #[inline]
    fn pipe_has_write_space(fd: RawFd) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        loop {
            // SAFETY: `pfd` is a valid stack-allocated `pollfd` for a 1-element non-blocking poll.
            let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ret >= 0 {
                return (pfd.revents & libc::POLLOUT) != 0;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return false;
            }
        }
    }

    async fn shutdown_writer(
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        send_ktls_close_notify: bool,
    ) {
        if send_ktls_close_notify {
            let _ = crate::net::ktls::send_close_notify(writer).await;
        }
        let _ = writer.shutdown().await;
    }

    /// Linux userspace fallback when `splice(2)` returns `EINVAL`/`EOPNOTSUPP`/`ENOSYS`,
    /// preserving kTLS `close_notify` shutdown, kTLS RX control-record probing (`recvmsg`),
    /// and per-user bandwidth pacing.
    async fn copy_one_way_ktls_fallback<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        send_ktls_close_notify: bool,
        user_pace: Option<&std::sync::Arc<crate::metrics::UserStats>>,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut pooled = PooledRelayBuf::acquire(256 * 1024);
        let r_sock = reader.as_ref();
        let mut consecutive_non_data: u8 = 0;
        loop {
            pooled.0.clear();
            let cap = pooled.0.capacity();
            let want = user_pace.map_or(cap, |u| u.max_paced_chunk(cap));
            let outcome = loop {
                r_sock.readable().await?;
                match r_sock.try_io(Interest::READABLE, || {
                    let spare = &mut pooled.0.spare_capacity_mut()[..want];
                    recv_ktls_or_plain(r_sock.as_raw_fd(), spare)
                }) {
                    Ok(out) => break out,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            };
            match outcome {
                KtlsReadOutcome::Eof => {
                    shutdown_writer(writer, send_ktls_close_notify).await;
                    return Ok(());
                }
                KtlsReadOutcome::Data(0) => {
                    consecutive_non_data = consecutive_non_data.saturating_add(1);
                    if consecutive_non_data > MAX_CONSECUTIVE_NON_DATA_RECORDS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "too many consecutive kTLS non-data records",
                        ));
                    }
                    tokio::task::yield_now().await;
                    continue;
                }
                KtlsReadOutcome::Data(n) | KtlsReadOutcome::NonKtls(n) => {
                    consecutive_non_data = 0;
                    // SAFETY: `recv_ktls_or_plain` initialized the first `n` bytes.
                    unsafe { pooled.0.set_len(n) };
                    progress.store(true, Ordering::Relaxed);
                    writer.write_all(&pooled.0[..n]).await?;
                    progress.store(true, Ordering::Relaxed);
                    let delta = n as u64;
                    on_bytes(delta);
                    if let Some(u) = user_pace {
                        u.pace(delta).await;
                    }
                }
            }
        }
    }

    pub(in crate::net::relay) async fn relay_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        send_ktls_close_notify: bool,
        user_pace: Option<&std::sync::Arc<crate::metrics::UserStats>>,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        // Lazily acquire the kernel pipe only once `reader` becomes readable so idle upload
        // halves on asymmetric downloads hold zero pipe FDs and zero kernel pipe pages.
        // If `pipe2(2)` fails (e.g. `EMFILE`/`ENFILE`/`ENOMEM`), fall back transparently to
        // zero-FD userspace kTLS-aware relay instead of tearing down the connection.
        reader.as_ref().readable().await?;
        let mut pipe = match PooledPipe::acquire() {
            Ok(p) => p,
            Err(_) => {
                return copy_one_way_ktls_fallback(
                    reader,
                    writer,
                    progress,
                    send_ktls_close_notify,
                    user_pace,
                    on_bytes,
                )
                .await;
            }
        };
        let pipe_cap = pipe.cap();
        let mut buffered: usize = 0;
        let mut eof = false;
        let mut read_blocked = false;
        let mut pipe_read_stalled = false;
        let mut write_blocked = false;
        let mut defer_probe = false;
        let mut coop_steps: u8 = 0;
        let mut consecutive_non_data: u8 = 0;
        let mut consecutive_full_ktls_reads: u8 = 0;
        let mut just_woke_from_idle = true;
        let mut pending_splice_bytes: u64 = 0;

        let flush_splice_bytes = |pending: &mut u64| {
            if *pending > 0 {
                let delta = *pending;
                *pending = 0;
                #[cfg(feature = "monitor")]
                SPLICE_BYTES.add(delta);
                on_bytes(delta);
            }
        };

        loop {
            // 1. Pull available bytes from `reader` into the kernel pipe.
            //    - When `writer` is NOT backpressured, drain promptly (coalescing only
            //      immediately-ready bulk fragments up to 16 KiB on kTLS TX downloads or 64 KiB
            //      on kTLS RX uploads so `tls_sw` packs full 16 KiB TLS records without delaying
            //      single interactive frames).
            //    - When `writer` IS backpressured on WAN ACKs, cap pre-buffering at 64 KiB
            //      (4 full 16 KiB TLS records) to avoid pipe bufferbloat and jitter.
            let read_high_water = if write_blocked {
                pipe_cap.min(BACKPRESSURED_PIPE_HIGH_WATER)
            } else {
                pipe_cap
            };
            if !eof && !defer_probe && !read_blocked && !pipe_read_stalled {
                let r_sock = reader.as_ref();
                while buffered == 0 || buffered + PIPE_MIN_FREE_BYTES <= read_high_water {
                    let base_pull = read_high_water
                        .saturating_sub(buffered)
                        .max(KTLS_RECORD_BYTES);
                    let max_pull = user_pace.map_or(base_pull, |u| u.max_paced_chunk(base_pull));
                    // Only call `r_sock.try_io(Interest::READABLE, ...)` when the pipe is empty
                    // (`buffered == 0`). When `buffered > 0`, Linux pipe page slots can be full
                    // from many small TCP packets while `buffered < read_high_water - 16 KiB`;
                    // passing that `EAGAIN` through `try_io` would falsely clear `r_sock`'s
                    // `EPOLLET` READABLE readiness bit and deadlock after the pipe drains.
                    let splice_res = if buffered == 0 {
                        r_sock.try_io(Interest::READABLE, || {
                            splice_nonblocking(
                                r_sock.as_raw_fd(),
                                pipe.write_fd(),
                                max_pull,
                                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                            )
                        })
                    } else {
                        splice_nonblocking(
                            r_sock.as_raw_fd(),
                            pipe.write_fd(),
                            max_pull,
                            libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                        )
                    };
                    match splice_res {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(n) => {
                            consecutive_non_data = 0;
                            let was_idle = just_woke_from_idle;
                            just_woke_from_idle = false;
                            buffered += n;
                            pipe.is_empty = false;
                            progress.store(true, Ordering::Relaxed);
                            if !write_blocked {
                                if send_ktls_close_notify {
                                    // Download into kTLS TX: when streaming bulk chunks (either
                                    // already active or a multi-MSS read >= 2800 B), pull any
                                    // immediately-queued upstream bytes up to 16 KiB so `tls_sw`
                                    // encrypts full 16 KiB records instead of tiny fragments,
                                    // while single small interactive frames drain immediately.
                                    if n < KTLS_RECORD_BYTES
                                        && buffered < KTLS_RECORD_BYTES
                                        && (!was_idle || n >= 2800)
                                    {
                                        continue;
                                    }
                                } else if n == KTLS_RECORD_BYTES {
                                    // Upload from kTLS RX: `tls_sw_splice_read` yields at most
                                    // 16 KiB (one TLS record) per syscall. After >= 2 consecutive
                                    // full 16 KiB records, coalesce up to 64 KiB (4 records)
                                    // before draining for full upstream TSO bursts with low jitter.
                                    consecutive_full_ktls_reads =
                                        consecutive_full_ktls_reads.saturating_add(1);
                                    if consecutive_full_ktls_reads >= 2
                                        && buffered < KTLS_RX_COALESCE_BYTES
                                    {
                                        continue;
                                    }
                                } else {
                                    consecutive_full_ktls_reads = 0;
                                }
                                break;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            if buffered == 0 {
                                read_blocked = true;
                                break;
                            }
                            if !pipe_has_write_space(pipe.write_fd()) {
                                // Pipe page slots are genuinely full: do NOT clear `r_sock`'s
                                // `EPOLLET` READABLE bit; resume reading once `writer` drains.
                                pipe_read_stalled = true;
                                break;
                            }
                            // Pipe has free page slots (and only this task writes to it), so
                            // `WouldBlock` came from `r_sock` being empty. Re-check inside
                            // `r_sock.try_io(READABLE)` so Tokio clears `EPOLLET` READABLE cleanly
                            // and `select!` keeps filling the 1 MiB pipe while `writer` is busy.
                            match r_sock.try_io(Interest::READABLE, || {
                                splice_nonblocking(
                                    r_sock.as_raw_fd(),
                                    pipe.write_fd(),
                                    max_pull,
                                    libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                                )
                            }) {
                                Ok(0) => {
                                    eof = true;
                                    break;
                                }
                                Ok(n) => {
                                    buffered += n;
                                    pipe.is_empty = false;
                                    progress.store(true, Ordering::Relaxed);
                                }
                                Err(retry_err) if retry_err.kind() == io::ErrorKind::WouldBlock => {
                                    read_blocked = true;
                                    break;
                                }
                                Err(retry_err) if is_splice_unsupported(&retry_err) => {
                                    defer_probe = true;
                                    break;
                                }
                                Err(retry_err) => {
                                    flush_splice_bytes(&mut pending_splice_bytes);
                                    return Err(retry_err);
                                }
                            }
                        }
                        Err(err) if is_splice_unsupported(&err) => {
                            if buffered > 0 {
                                // Drain already-spliced payload bytes before consuming the
                                // trailing kTLS control/alert record so byte ordering stays exact.
                                defer_probe = true;
                                break;
                            }
                            flush_splice_bytes(&mut pending_splice_bytes);
                            let mut probe_buf = PooledRelayBuf::acquire(16 * 1024);
                            let probe_res = r_sock.try_io(Interest::READABLE, || {
                                let spare = &mut probe_buf.0.spare_capacity_mut()[..16 * 1024];
                                recv_ktls_or_plain(r_sock.as_raw_fd(), spare)
                            });
                            match probe_res {
                                Ok(KtlsReadOutcome::Eof) => {
                                    eof = true;
                                    break;
                                }
                                Ok(KtlsReadOutcome::Data(n)) => {
                                    // SAFETY: `recvmsg` initialized the first `n` bytes.
                                    unsafe { probe_buf.0.set_len(n) };
                                    if n > 0 {
                                        consecutive_non_data = 0;
                                        writer.write_all(&probe_buf.0[..n]).await?;
                                        progress.store(true, Ordering::Relaxed);
                                        let delta = n as u64;
                                        on_bytes(delta);
                                        if let Some(u) = user_pace {
                                            u.pace(delta).await;
                                        }
                                    } else {
                                        consecutive_non_data =
                                            consecutive_non_data.saturating_add(1);
                                        if consecutive_non_data > MAX_CONSECUTIVE_NON_DATA_RECORDS {
                                            return Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "too many consecutive kTLS non-data records",
                                            ));
                                        }
                                        // Exit the inner splice loop so the outer coop budget
                                        // yields cleanly under repeated TLS 1.3 `user_canceled`
                                        // alerts.
                                        break;
                                    }
                                }
                                Ok(KtlsReadOutcome::NonKtls(n)) => {
                                    // SAFETY: `recvmsg` initialized the first `n` bytes.
                                    unsafe { probe_buf.0.set_len(n) };
                                    drop(pipe);
                                    writer.write_all(&probe_buf.0[..n]).await?;
                                    drop(probe_buf);
                                    progress.store(true, Ordering::Relaxed);
                                    let delta = n as u64;
                                    on_bytes(delta);
                                    if let Some(u) = user_pace {
                                        u.pace(delta).await;
                                    }
                                    return copy_one_way_ktls_fallback(
                                        reader,
                                        writer,
                                        progress,
                                        send_ktls_close_notify,
                                        user_pace,
                                        on_bytes,
                                    )
                                    .await;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    read_blocked = true;
                                    break;
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Err(err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(err);
                        }
                    }
                }
            }

            // 2. Drain buffered pipe pages into `writer` (`kTLS` TX or plain TCP).
            let mut written_this_iter: u64 = 0;
            if buffered > 0 && !write_blocked {
                let w_sock = writer.as_ref();
                // Never pass `SPLICE_F_MORE` here: Linux `tls_sw` (`ctx->open_rec`) has no
                // flush timer, so `MSG_MORE` on the final byte of a >16 KiB non-multiple message
                // permanently deadlocks keep-alive connections. Within a single `splice(2)` call
                // of `buffered` bytes, `pipe_to_sendpage` sets `MSG_SENDPAGE_NOTLAST` on pages
                // `0..N-2` so `tls_sw` packs full 16 KiB TLS records automatically.
                let splice_flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
                while buffered > 0 {
                    // On kTLS TX, cap each single `splice(2)` burst to 64 KiB (4 full 16 KiB TLS
                    // records) so Linux `tls_sw` releases `lock_sock(sk)` promptly between bursts
                    // and incoming TCP ACKs are not stalled in `sk_backlog`.
                    let write_chunk = if send_ktls_close_notify {
                        buffered.min(KTLS_TX_MAX_SPLICE_BYTES)
                    } else {
                        buffered
                    };
                    match w_sock.try_io(Interest::WRITABLE, || {
                        splice_nonblocking(
                            pipe.read_fd(),
                            w_sock.as_raw_fd(),
                            write_chunk,
                            splice_flags,
                        )
                    }) {
                        Ok(0) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "zero-copy splice wrote 0 bytes",
                            ));
                        }
                        Ok(n) => {
                            buffered -= n;
                            written_this_iter += n as u64;
                            pipe_read_stalled = false;
                            if buffered == 0 {
                                pipe.is_empty = true;
                                defer_probe = false;
                            }
                            progress.store(true, Ordering::Relaxed);
                            pending_splice_bytes += n as u64;
                            if pending_splice_bytes >= SPLICE_COUNTER_FLUSH_BYTES {
                                flush_splice_bytes(&mut pending_splice_bytes);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            write_blocked = true;
                            break;
                        }
                        Err(err) if is_splice_unsupported(&err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            drain_pipe_to_writer(
                                pipe.read_fd(),
                                buffered,
                                writer,
                                progress,
                                &on_bytes,
                            )
                            .await?;
                            pipe.is_empty = true;
                            drop(pipe);
                            if eof {
                                shutdown_writer(writer, send_ktls_close_notify).await;
                                return Ok(());
                            }
                            return copy_one_way_ktls_fallback(
                                reader,
                                writer,
                                progress,
                                send_ktls_close_notify,
                                user_pace,
                                on_bytes,
                            )
                            .await;
                        }
                        Err(err) => {
                            flush_splice_bytes(&mut pending_splice_bytes);
                            return Err(err);
                        }
                    }
                }
            }

            if written_this_iter > 0
                && let Some(u) = user_pace
                && u.has_rate_limit()
            {
                flush_splice_bytes(&mut pending_splice_bytes);
                u.pace(written_this_iter).await;
            }

            if eof && buffered == 0 {
                flush_splice_bytes(&mut pending_splice_bytes);
                shutdown_writer(writer, send_ktls_close_notify).await;
                return Ok(());
            }

            let next_read_high_water = if write_blocked {
                pipe_cap.min(BACKPRESSURED_PIPE_HIGH_WATER)
            } else {
                pipe_cap
            };
            let room_to_read = !pipe_read_stalled
                && (buffered == 0 || buffered + PIPE_MIN_FREE_BYTES <= next_read_high_water);
            let can_read_now = !eof && !defer_probe && !read_blocked && room_to_read;
            let can_write_now = buffered > 0 && !write_blocked;
            if can_read_now || can_write_now {
                coop_steps = coop_steps.wrapping_add(1);
                if coop_steps >= SPLICE_COOP_BUDGET {
                    coop_steps = 0;
                    flush_splice_bytes(&mut pending_splice_bytes);
                    tokio::task::yield_now().await;
                }
                continue;
            }

            flush_splice_bytes(&mut pending_splice_bytes);
            coop_steps = 0;
            let wait_read = !eof && !defer_probe && room_to_read;
            let wait_write = buffered > 0;
            let r_sock = reader.as_ref();
            let w_sock = writer.as_ref();
            match (wait_read, wait_write) {
                (true, false) => {
                    r_sock.readable().await?;
                    read_blocked = false;
                    just_woke_from_idle = true;
                }
                (false, true) => {
                    w_sock.writable().await?;
                    write_blocked = false;
                }
                (true, true) => {
                    tokio::select! {
                        res = r_sock.readable() => {
                            res?;
                            read_blocked = false;
                        }
                        res = w_sock.writable() => {
                            res?;
                            write_blocked = false;
                        }
                    }
                }
                (false, false) => {
                    shutdown_writer(writer, send_ktls_close_notify).await;
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod splice_imp {
    use super::super::adaptive::copy_one_way;
    use std::io;
    use std::sync::atomic::AtomicBool;

    pub(in crate::net::relay) async fn relay_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        _send_ktls_close_notify: bool,
        user_pace: Option<&std::sync::Arc<crate::metrics::UserStats>>,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        copy_one_way(reader, writer, progress, user_pace, on_bytes).await
    }
}

pub(super) use splice_imp::relay_one_way;
#[cfg(all(target_os = "linux", feature = "monitor"))]
pub(super) use splice_imp::total_bytes;
#[cfg(target_os = "linux")]
pub(crate) use splice_imp::{KtlsReadOutcome, recv_ktls_or_plain};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::relay_one_way;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn splice_small_packets_do_not_deadlock_when_pipe_slots_fill() {
        let ingress_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let egress_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress_listener.local_addr().unwrap();
        let egress_addr = egress_listener.local_addr().unwrap();

        let (client_res, srv_in_res, srv_out_res, upstream_res) = tokio::join!(
            TcpStream::connect(ingress_addr),
            ingress_listener.accept(),
            TcpStream::connect(egress_addr),
            egress_listener.accept(),
        );
        let mut client = client_res.unwrap();
        let (mut srv_in, _) = srv_in_res.unwrap();
        let mut srv_out = srv_out_res.unwrap();
        let (mut upstream, _) = upstream_res.unwrap();
        let _ = client.set_nodelay(true);

        // Send >512 small distinct TCP writes so Linux pipe page slots fill while total bytes
        // stay far below `pipe_cap - 64 KiB`.
        const CHUNKS: usize = 600;
        const CHUNK_LEN: usize = 128;
        let expected_total = CHUNKS * CHUNK_LEN;

        let relay_task = tokio::spawn(async move {
            let (mut r, _) = srv_in.split();
            let (_, mut w) = srv_out.split();
            let progress = AtomicBool::new(false);
            relay_one_way(&mut r, &mut w, &progress, false, None, |_| {}).await
        });

        let writer_task = tokio::spawn(async move {
            let chunk = [0xA5u8; CHUNK_LEN];
            for _ in 0..CHUNKS {
                client.write_all(&chunk).await.unwrap();
            }
            client.shutdown().await.unwrap();
        });

        let mut received = Vec::with_capacity(expected_total);
        tokio::time::timeout(Duration::from_secs(5), upstream.read_to_end(&mut received))
            .await
            .expect("splice relay deadlocked on small-packet burst")
            .unwrap();
        writer_task.await.unwrap();
        relay_task.await.unwrap().unwrap();
        assert_eq!(received.len(), expected_total);
        assert!(received.iter().all(|&b| b == 0xA5));
    }

    #[test]
    fn ktls_libc_record_type_constants_match_linux_uapi() {
        assert_eq!(libc::SOL_TLS, 282);
        assert_eq!(libc::TLS_SET_RECORD_TYPE, 1);
        assert_eq!(libc::TLS_GET_RECORD_TYPE, 2);
        assert_eq!(libc::TCP_ULP, 31);
        assert_eq!(libc::TCP_NOTSENT_LOWAT, 25);
        assert_eq!(libc::TLS_TX, 1);
        assert_eq!(libc::TLS_RX, 2);
    }
}
