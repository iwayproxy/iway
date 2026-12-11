//! Optional Linux `io_uring` data-plane engine and zero-copy `splice(2)` TCP forwarding,
//! with automatic runtime kernel/seccomp probing and transparent cross-platform fallbacks.
//!
//! - On **Linux** (kernel 5.10+ with `io_uring` permitted by seccomp), initializes a
//!   dedicated 0%-idle-CPU `eventfd`-woken `io_uring` worker thread for batched
//!   `IORING_OP_SENDMSG` UDP submissions and exposes kernel-to-kernel zero-copy `splice(2)`
//!   for raw TCP↔TCP fallback relays.
//! - If `[runtime].io_uring = false`, the kernel is too old, or Docker/seccomp blocks
//!   `io_uring_setup`, initialization logs cleanly and falls back to `epoll` +
//!   `recvmmsg`/`sendmmsg` without failing startup.
//! - On **non-Linux** platforms (macOS, Windows, BSD), all functions compile to zero-cost
//!   Tokio / `udp_batch` / `relay_tcp` equivalents with no Linux dependencies.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpStream, UdpSocket};

/// Maximum idle time (with zero bytes transferred) to wait for the sibling direction
/// to close once one half of a raw TCP fallback relay has reached EOF.
const ZERO_COPY_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

async fn drain_half_close_idle<F, T>(
    fut: F,
    progress: &AtomicBool,
    idle_timeout: Duration,
) -> std::result::Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    progress.store(false, Ordering::Relaxed);
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            biased;
            out = &mut fut => return Ok(out),
            _ = &mut sleep => {
                if progress.swap(false, Ordering::Relaxed) {
                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                } else {
                    return Err(());
                }
            }
        }
    }
}

async fn relay_bidirectional_half_close<F1, F2>(
    l2r: F1,
    l2r_progress: &AtomicBool,
    r2l: F2,
    r2l_progress: &AtomicBool,
    idle_timeout: Duration,
) -> io::Result<()>
where
    F1: std::future::Future<Output = io::Result<()>>,
    F2: std::future::Future<Output = io::Result<()>>,
{
    tokio::pin!(l2r);
    tokio::pin!(r2l);
    tokio::select! {
        res = &mut l2r => {
            res?;
            match drain_half_close_idle(r2l, r2l_progress, idle_timeout).await {
                Ok(r) => r,
                Err(()) => Ok(()),
            }
        }
        res = &mut r2l => {
            res?;
            match drain_half_close_idle(l2r, l2r_progress, idle_timeout).await {
                Ok(r) => r,
                Err(()) => Ok(()),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringStats {
    pub enabled: bool,
    pub ops_submitted: u64,
    pub splice_bytes: u64,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{IoUringStats, ZERO_COPY_HALF_CLOSE_IDLE_TIMEOUT, relay_bidirectional_half_close};
    use crate::net::udp_batch::socket_addr_to_sockaddr;
    use bytes::Bytes;
    use io_uring::{IoUring, Probe, opcode, types};
    use parking_lot::Mutex;
    use std::collections::{HashMap, VecDeque};
    use std::io;
    use std::mem::zeroed;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::ptr::{NonNull, addr_of_mut};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
    use tokio::net::{TcpStream, UdpSocket};
    use tokio::sync::oneshot;
    use tracing::info;

    const RING_ENTRIES: u32 = 1024;
    const WAKE_TOKEN: u64 = 0;
    const SPLICE_CHUNK_BYTES: usize = 512 * 1024;
    const PIPE_BUF_BYTES: libc::c_int = 512 * 1024;

    static IO_URING_ACTIVE: AtomicBool = AtomicBool::new(false);
    static IO_URING_OPS: AtomicU64 = AtomicU64::new(0);
    static SPLICE_BYTES: AtomicU64 = AtomicU64::new(0);
    static ENGINE: OnceLock<IoUringHandle> = OnceLock::new();
    static INIT_LOCK: Mutex<()> = Mutex::new(());

    /// Single heap-allocated control block for `IORING_OP_SENDMSG` accessed exclusively via
    /// raw pointers (`NonNull`) so moving `OwnedSendMsg` across queues/maps never invalidates
    /// internal pointers under Rust's Stacked Borrows / `Box` aliasing model.
    struct SendMsgBlock {
        addr: libc::sockaddr_storage,
        iov: libc::iovec,
        msg: libc::msghdr,
    }

    struct OwnedSendMsg {
        _socket: Arc<UdpSocket>,
        _payload: Bytes,
        block: NonNull<SendMsgBlock>,
        fd: RawFd,
        idx: usize,
    }

    // SAFETY: `OwnedSendMsg` owns the heap `SendMsgBlock`, `_payload`, and `Arc<UdpSocket>`
    // exclusively and transfers them as a unit to the io_uring driver thread.
    unsafe impl Send for OwnedSendMsg {}

    impl Drop for OwnedSendMsg {
        fn drop(&mut self) {
            // SAFETY: `self.block` was allocated via `Box::into_raw` in `OwnedSendMsg::new`
            // and is dropped only after the kernel CQE completes (or submission fails).
            unsafe {
                drop(Box::from_raw(self.block.as_ptr()));
            }
        }
    }

    impl OwnedSendMsg {
        fn new(socket: Arc<UdpSocket>, dst: SocketAddr, payload: Bytes, idx: usize) -> Self {
            let fd = socket.as_raw_fd();
            let payload_len = payload.len();
            let payload_ptr = payload.as_ptr() as *mut libc::c_void;
            // SAFETY: `sockaddr_storage`, `iovec`, and `msghdr` are POD C structs.
            let raw = Box::into_raw(Box::new(SendMsgBlock {
                addr: unsafe { zeroed() },
                iov: libc::iovec {
                    iov_base: payload_ptr,
                    iov_len: payload_len,
                },
                msg: unsafe { zeroed() },
            }));
            // SAFETY: `raw` is a freshly allocated, uniquely owned `SendMsgBlock`; we derive
            // all internal pointers from `raw` so moving `NonNull` preserves provenance.
            unsafe {
                let addr_ptr = addr_of_mut!((*raw).addr);
                let iov_ptr = addr_of_mut!((*raw).iov);
                let msg_ptr = addr_of_mut!((*raw).msg);
                let namelen = socket_addr_to_sockaddr(dst, &mut *addr_ptr);
                (*msg_ptr).msg_name = addr_ptr.cast();
                (*msg_ptr).msg_namelen = namelen;
                (*msg_ptr).msg_iov = iov_ptr;
                (*msg_ptr).msg_iovlen = 1 as _;
            }
            Self {
                _socket: socket,
                _payload: payload,
                // SAFETY: `Box::into_raw` always returns a non-null pointer.
                block: unsafe { NonNull::new_unchecked(raw) },
                fd,
                idx,
            }
        }

        #[inline]
        fn msg_ptr(&self) -> *const libc::msghdr {
            // SAFETY: `self.block` remains valid until `OwnedSendMsg` is dropped.
            unsafe { addr_of_mut!((*self.block.as_ptr()).msg).cast_const() }
        }
    }

    struct BatchOutcome {
        bytes_sent: usize,
        failed_indices: Vec<usize>,
    }

    struct BatchCompletion {
        remaining: AtomicUsize,
        bytes_sent: AtomicUsize,
        failed_indices: Mutex<Vec<usize>>,
        tx: Mutex<Option<oneshot::Sender<BatchOutcome>>>,
    }

    impl BatchCompletion {
        fn new(count: usize) -> (Arc<Self>, oneshot::Receiver<BatchOutcome>) {
            let (tx, rx) = oneshot::channel();
            (
                Arc::new(Self {
                    remaining: AtomicUsize::new(count),
                    bytes_sent: AtomicUsize::new(0),
                    failed_indices: Mutex::new(Vec::new()),
                    tx: Mutex::new(Some(tx)),
                }),
                rx,
            )
        }

        fn complete_one(&self, res: i32, idx: usize) {
            if res >= 0 {
                self.bytes_sent.fetch_add(res as usize, Ordering::Relaxed);
            } else {
                self.failed_indices.lock().push(idx);
            }
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1
                && let Some(tx) = self.tx.lock().take()
            {
                let outcome = BatchOutcome {
                    bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
                    failed_indices: std::mem::take(&mut *self.failed_indices.lock()),
                };
                let _ = tx.send(outcome);
            }
        }
    }

    struct PendingSend {
        op: OwnedSendMsg,
        batch: Arc<BatchCompletion>,
    }

    struct IoUringHandle {
        queue: Arc<Mutex<VecDeque<PendingSend>>>,
        event_fd: Arc<OwnedFd>,
    }

    impl IoUringHandle {
        fn notify(&self) {
            let val: u64 = 1;
            // SAFETY: Valid eventfd owned by `self.event_fd`; non-blocking 8-byte write.
            let _ = unsafe {
                libc::write(
                    self.event_fd.as_raw_fd(),
                    (&val as *const u64).cast(),
                    std::mem::size_of::<u64>(),
                )
            };
        }

        async fn send_batch(
            &self,
            socket: &Arc<UdpSocket>,
            packets: &[(SocketAddr, Bytes)],
        ) -> io::Result<BatchOutcome> {
            if packets.is_empty() {
                return Ok(BatchOutcome {
                    bytes_sent: 0,
                    failed_indices: Vec::new(),
                });
            }
            let (batch, rx) = BatchCompletion::new(packets.len());
            {
                let mut q = self.queue.lock();
                for (idx, (dst, payload)) in packets.iter().enumerate() {
                    q.push_back(PendingSend {
                        op: OwnedSendMsg::new(Arc::clone(socket), *dst, payload.clone(), idx),
                        batch: Arc::clone(&batch),
                    });
                }
            }
            self.notify();
            rx.await
                .map_err(|_| io::Error::other("io_uring driver stopped"))
        }
    }

    fn probe_io_uring() -> io::Result<IoUring> {
        let ring = IoUring::new(RING_ENTRIES)?;
        let mut probe = Probe::new();
        ring.submitter().register_probe(&mut probe)?;
        let supported = probe.is_supported(opcode::PollAdd::CODE)
            && probe.is_supported(opcode::SendMsg::CODE)
            && probe.is_supported(opcode::RecvMsg::CODE)
            && probe.is_supported(opcode::Splice::CODE);
        if !supported {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel io_uring lacks required network opcodes",
            ));
        }
        Ok(ring)
    }

    fn drain_eventfd(fd: RawFd) {
        let mut val: u64 = 0;
        // SAFETY: Valid non-blocking eventfd.
        let _ = unsafe {
            libc::read(
                fd,
                (&mut val as *mut u64).cast(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    fn driver_loop(
        mut ring: IoUring,
        event_fd: Arc<OwnedFd>,
        queue: Arc<Mutex<VecDeque<PendingSend>>>,
    ) {
        let efd = event_fd.as_raw_fd();
        let mut next_token: u64 = 1;
        let mut in_flight: HashMap<u64, PendingSend> = HashMap::with_capacity(256);
        let mut poll_armed = false;

        loop {
            if !poll_armed {
                let poll_sqe = opcode::PollAdd::new(types::Fd(efd), libc::POLLIN as u32)
                    .build()
                    .user_data(WAKE_TOKEN);
                // SAFETY: `event_fd` lives for the full lifetime of `driver_loop`.
                let pushed = unsafe { ring.submission().push(&poll_sqe).is_ok() };
                if pushed {
                    poll_armed = true;
                }
            }

            // Drain queued operations into the submission queue, bounded by ring capacity so
            // CQEs are always reaped promptly and CQ overflow cannot deadlock `submit_and_wait`.
            let mut has_more_queued = false;
            loop {
                if in_flight.len() >= RING_ENTRIES as usize || ring.submission().is_full() {
                    has_more_queued = !queue.lock().is_empty();
                    break;
                }
                let next_item = queue.lock().pop_front();
                let Some(item) = next_item else {
                    break;
                };
                let token = next_token;
                next_token = next_token.wrapping_add(1);
                if next_token == WAKE_TOKEN {
                    next_token = 1;
                }
                let sqe = opcode::SendMsg::new(types::Fd(item.op.fd), item.op.msg_ptr())
                    .flags(libc::MSG_DONTWAIT as u32)
                    .build()
                    .user_data(token);
                in_flight.insert(token, item);
                // SAFETY: `in_flight` retains `OwnedSendMsg` (buffers + `Arc<UdpSocket>`) until
                // the matching CQE with `token` is reaped below.
                if unsafe { ring.submission().push(&sqe) }.is_err() {
                    let _ = ring.submit();
                    if unsafe { ring.submission().push(&sqe) }.is_err()
                        && let Some(failed) = in_flight.remove(&token)
                    {
                        failed.batch.complete_one(-libc::EAGAIN, failed.op.idx);
                        has_more_queued = !queue.lock().is_empty();
                        break;
                    }
                }
                IO_URING_OPS.fetch_add(1, Ordering::Relaxed);
            }

            let wait_for = if has_more_queued { 0 } else { 1 };
            let submit_res = if wait_for == 0 {
                ring.submit()
            } else {
                ring.submit_and_wait(wait_for)
            };

            // Always reap CQEs even if `submit`/`submit_and_wait` returned EBUSY or EINTR so
            // a full CQ can drain immediately rather than deadlocking the driver thread.
            let mut reaped = 0usize;
            {
                let cq = ring.completion();
                for cqe in cq {
                    reaped += 1;
                    let token = cqe.user_data();
                    if token == WAKE_TOKEN {
                        poll_armed = false;
                        drain_eventfd(efd);
                    } else if let Some(pending) = in_flight.remove(&token) {
                        pending.batch.complete_one(cqe.result(), pending.op.idx);
                    }
                }
            }

            if let Err(err) = submit_res
                && err.kind() != io::ErrorKind::Interrupted
                && reaped == 0
                && !has_more_queued
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    pub fn init(enabled: bool) -> bool {
        if !enabled {
            return false;
        }
        if IO_URING_ACTIVE.load(Ordering::Acquire) {
            return true;
        }
        let _init_guard = INIT_LOCK.lock();
        if IO_URING_ACTIVE.load(Ordering::Acquire) {
            return true;
        }
        let ring = match probe_io_uring() {
            Ok(ring) => ring,
            Err(err) => {
                info!(
                    "[io_uring] Unavailable ({}); using epoll + recvmmsg/sendmmsg fallback",
                    err
                );
                return false;
            }
        };

        // SAFETY: `eventfd` returns a new fd or -1 on error.
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            info!(
                "[io_uring] Failed to create wakeup eventfd ({}); using epoll fallback",
                io::Error::last_os_error()
            );
            return false;
        }
        // SAFETY: `raw_efd >= 0` is a freshly created owned file descriptor.
        let event_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(256)));

        let thread_efd = Arc::clone(&event_fd);
        let thread_queue = Arc::clone(&queue);
        if let Err(err) = std::thread::Builder::new()
            .name("iway-io-uring".to_string())
            .spawn(move || driver_loop(ring, thread_efd, thread_queue))
        {
            info!(
                "[io_uring] Failed to spawn driver thread ({}); using epoll fallback",
                err
            );
            return false;
        }

        let _ = ENGINE.set(IoUringHandle { queue, event_fd });
        IO_URING_ACTIVE.store(true, Ordering::Release);
        info!(
            "[io_uring] Linux io_uring data-plane engine initialized (ring_entries={})",
            RING_ENTRIES
        );
        true
    }

    #[inline]
    pub fn is_enabled() -> bool {
        IO_URING_ACTIVE.load(Ordering::Relaxed)
    }

    pub fn stats() -> IoUringStats {
        IoUringStats {
            enabled: is_enabled(),
            ops_submitted: IO_URING_OPS.load(Ordering::Relaxed),
            splice_bytes: SPLICE_BYTES.load(Ordering::Relaxed),
        }
    }

    /// Sends a batch of UDP datagrams using the `io_uring` `IORING_OP_SENDMSG` engine when
    /// enabled and batch size >= 2, retrying only any unsent datagrams via `sendmmsg(2)`.
    pub async fn send_udp_batch_owned(
        socket: &Arc<UdpSocket>,
        packets: &[(SocketAddr, Bytes)],
    ) -> io::Result<usize> {
        if packets.len() >= 2
            && let Some(engine) = ENGINE.get()
            && let Ok(outcome) = engine.send_batch(socket, packets).await
        {
            if outcome.failed_indices.is_empty() {
                return Ok(outcome.bytes_sent);
            }
            let retry_slices: Vec<(SocketAddr, &[u8])> = outcome
                .failed_indices
                .into_iter()
                .filter_map(|i| packets.get(i).map(|(a, b)| (*a, b.as_ref())))
                .collect();
            if retry_slices.is_empty() {
                return Ok(outcome.bytes_sent);
            }
            return match crate::net::udp_batch::send_batch(socket, &retry_slices).await {
                Ok(retried) => Ok(outcome.bytes_sent + retried),
                Err(_) if outcome.bytes_sent > 0 => Ok(outcome.bytes_sent),
                Err(err) => Err(err),
            };
        }
        let slices: Vec<(SocketAddr, &[u8])> =
            packets.iter().map(|(a, b)| (*a, b.as_ref())).collect();
        crate::net::udp_batch::send_batch(socket, &slices).await
    }

    struct KernelPipe {
        read_fd: OwnedFd,
        write_fd: OwnedFd,
    }

    impl KernelPipe {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as RawFd; 2];
            // SAFETY: `pipe2` initializes both elements of `fds` on success.
            let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if ret < 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort pipe capacity bump to 256 KiB for high-BDP zero-copy splice.
            // SAFETY: `fds[1]` is a valid pipe fd.
            let _ = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_BUF_BYTES) };
            Ok(Self {
                // SAFETY: Both fds were freshly created by `pipe2`.
                read_fd: unsafe { OwnedFd::from_raw_fd(fds[0]) },
                write_fd: unsafe { OwnedFd::from_raw_fd(fds[1]) },
            })
        }
    }

    fn is_splice_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
        )
    }

    async fn copy_one_way_fallback<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            progress.store(true, Ordering::Relaxed);
            writer.write_all(&buf[..n]).await?;
            progress.store(true, Ordering::Relaxed);
            on_bytes(n as u64);
        }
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
        let mut buf = vec![0u8; buffered.min(256 * 1024)];
        while buffered > 0 {
            let want = buffered.min(buf.len());
            // SAFETY: `pipe_read_fd` is a valid open non-blocking pipe fd holding `buffered` bytes.
            let n = unsafe { libc::read(pipe_read_fd, buf.as_mut_ptr().cast(), want) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                break;
            }
            let n = n as usize;
            writer.write_all(&buf[..n]).await?;
            buffered -= n;
            progress.store(true, Ordering::Relaxed);
            on_bytes(n as u64);
        }
        Ok(())
    }

    async fn splice_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let pipe = KernelPipe::new()?;
        let mut buffered: usize = 0;
        let mut eof = false;

        loop {
            if buffered == 0 && !eof {
                let r_sock = reader.as_ref();
                r_sock.readable().await?;
                match r_sock.try_io(Interest::READABLE, || {
                    loop {
                        // SAFETY: Both socket and pipe fds are valid and open.
                        let n = unsafe {
                            libc::splice(
                                r_sock.as_raw_fd(),
                                std::ptr::null_mut(),
                                pipe.write_fd.as_raw_fd(),
                                std::ptr::null_mut(),
                                SPLICE_CHUNK_BYTES,
                                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            break Err(err);
                        } else {
                            break Ok(n as usize);
                        }
                    }
                }) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        buffered += n;
                        progress.store(true, Ordering::Relaxed);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) if is_splice_unsupported(&err) => {
                        drop(pipe);
                        return copy_one_way_fallback(reader, writer, progress, on_bytes).await;
                    }
                    Err(err) => return Err(err),
                }
            }

            while buffered > 0 {
                let w_sock = writer.as_ref();
                w_sock.writable().await?;
                // Pass `SPLICE_F_MORE` when more than a single 16 KiB TLS record sits in the
                // pipe so Linux kTLS (`tls_sw_sendpage`) coalesces pipe pages into full 16 KiB
                // TLS records instead of flushing 4 KiB records per page.
                let mut splice_flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
                if buffered > 16 * 1024 {
                    splice_flags |= libc::SPLICE_F_MORE;
                }
                match w_sock.try_io(Interest::WRITABLE, || {
                    loop {
                        // SAFETY: Both pipe and socket fds are valid and open.
                        let n = unsafe {
                            libc::splice(
                                pipe.read_fd.as_raw_fd(),
                                std::ptr::null_mut(),
                                w_sock.as_raw_fd(),
                                std::ptr::null_mut(),
                                buffered,
                                splice_flags,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            break Err(err);
                        } else {
                            break Ok(n as usize);
                        }
                    }
                }) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "zero-copy splice wrote 0 bytes",
                        ));
                    }
                    Ok(n) => {
                        buffered -= n;
                        progress.store(true, Ordering::Relaxed);
                        let delta = n as u64;
                        SPLICE_BYTES.fetch_add(delta, Ordering::Relaxed);
                        on_bytes(delta);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) if is_splice_unsupported(&err) => {
                        drain_pipe_to_writer(
                            pipe.read_fd.as_raw_fd(),
                            buffered,
                            writer,
                            progress,
                            &on_bytes,
                        )
                        .await?;
                        drop(pipe);
                        if eof {
                            let _ = writer.shutdown().await;
                            return Ok(());
                        }
                        return copy_one_way_fallback(reader, writer, progress, on_bytes).await;
                    }
                    Err(err) => return Err(err),
                }
            }

            if eof {
                let _ = writer.shutdown().await;
                return Ok(());
            }
        }
    }

    /// Zero-copy bidirectional Linux kernel `splice(2)` relay between two raw `TcpStream`s
    /// (preserves half-close semantics with bounded idle drain so zombie peers cannot leak slots).
    pub async fn relay_tcp_zero_copy<FL, FR>(
        left: &mut TcpStream,
        right: &mut TcpStream,
        on_left_to_right: FL,
        on_right_to_left: FR,
    ) -> io::Result<()>
    where
        FL: Fn(u64),
        FR: Fn(u64),
    {
        let (mut left_r, mut left_w) = left.split();
        let (mut right_r, mut right_w) = right.split();
        let l2r_progress = AtomicBool::new(false);
        let r2l_progress = AtomicBool::new(false);
        relay_bidirectional_half_close(
            splice_one_way(&mut left_r, &mut right_w, &l2r_progress, on_left_to_right),
            &l2r_progress,
            splice_one_way(&mut right_r, &mut left_w, &r2l_progress, on_right_to_left),
            &r2l_progress,
            ZERO_COPY_HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::{IoUringStats, ZERO_COPY_HALF_CLOSE_IDLE_TIMEOUT, relay_bidirectional_half_close};
    use bytes::Bytes;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UdpSocket};

    #[inline]
    pub fn init(_enabled: bool) -> bool {
        false
    }

    #[inline]
    pub fn is_enabled() -> bool {
        false
    }

    #[inline]
    pub fn stats() -> IoUringStats {
        IoUringStats::default()
    }

    pub async fn send_udp_batch_owned(
        socket: &Arc<UdpSocket>,
        packets: &[(SocketAddr, Bytes)],
    ) -> io::Result<usize> {
        let slices: Vec<(SocketAddr, &[u8])> =
            packets.iter().map(|(a, b)| (*a, b.as_ref())).collect();
        crate::net::udp_batch::send_batch(socket, &slices).await
    }

    async fn copy_one_way<F>(
        reader: &mut tokio::net::tcp::ReadHalf<'_>,
        writer: &mut tokio::net::tcp::WriteHalf<'_>,
        progress: &AtomicBool,
        on_bytes: F,
    ) -> io::Result<()>
    where
        F: Fn(u64),
    {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            progress.store(true, Ordering::Relaxed);
            writer.write_all(&buf[..n]).await?;
            progress.store(true, Ordering::Relaxed);
            on_bytes(n as u64);
        }
    }

    pub async fn relay_tcp_zero_copy<FL, FR>(
        left: &mut TcpStream,
        right: &mut TcpStream,
        on_left_to_right: FL,
        on_right_to_left: FR,
    ) -> io::Result<()>
    where
        FL: Fn(u64),
        FR: Fn(u64),
    {
        let (mut left_r, mut left_w) = left.split();
        let (mut right_r, mut right_w) = right.split();
        let l2r_progress = AtomicBool::new(false);
        let r2l_progress = AtomicBool::new(false);
        relay_bidirectional_half_close(
            copy_one_way(&mut left_r, &mut right_w, &l2r_progress, on_left_to_right),
            &l2r_progress,
            copy_one_way(&mut right_r, &mut left_w, &r2l_progress, on_right_to_left),
            &r2l_progress,
            ZERO_COPY_HALF_CLOSE_IDLE_TIMEOUT,
        )
        .await
    }
}

/// Initializes the Linux `io_uring` data-plane engine if `enabled` is true and the host kernel
/// permits `io_uring`. Returns `true` if `io_uring` is active, `false` if using fallback.
pub fn init(enabled: bool) -> bool {
    imp::init(enabled)
}

/// Returns `true` when the Linux `io_uring` data-plane engine is active.
pub fn is_enabled() -> bool {
    imp::is_enabled()
}

/// Returns runtime `io_uring` and zero-copy splice observability counters.
pub fn stats() -> IoUringStats {
    imp::stats()
}

/// Sends a batch of owned UDP datagrams via `io_uring` `IORING_OP_SENDMSG` on Linux (when
/// active and batch size >= 2) or `sendmmsg` / `try_send_to` fallback otherwise.
pub async fn send_udp_batch_owned(
    socket: &Arc<UdpSocket>,
    packets: &[(SocketAddr, Bytes)],
) -> io::Result<usize> {
    imp::send_udp_batch_owned(socket, packets).await
}

/// Zero-copy bidirectional TCP relay (`splice(2)` on Linux, `copy_bidirectional` fallback on
/// non-Linux) for raw `TcpStream` pairs such as Trojan plaintext fallback.
pub async fn relay_tcp_zero_copy<FL, FR>(
    left: &mut TcpStream,
    right: &mut TcpStream,
    on_left_to_right: FL,
    on_right_to_left: FR,
) -> io::Result<()>
where
    FL: Fn(u64),
    FR: Fn(u64),
{
    imp::relay_tcp_zero_copy(left, right, on_left_to_right, on_right_to_left).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn relay_tcp_zero_copy_preserves_half_close_and_counts_bytes() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut req = Vec::new();
            sock.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"hello zero copy");
            sock.write_all(b"world response").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            client.write_all(b"hello zero copy").await.unwrap();
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            resp
        });

        let (mut left, _) = proxy_listener.accept().await.unwrap();
        let mut right = TcpStream::connect(upstream_addr).await.unwrap();

        let l2r = std::sync::atomic::AtomicU64::new(0);
        let r2l = std::sync::atomic::AtomicU64::new(0);
        timeout(
            Duration::from_secs(2),
            relay_tcp_zero_copy(
                &mut left,
                &mut right,
                |n| {
                    l2r.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                },
                |n| {
                    r2l.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let resp = client_task.await.unwrap();
        upstream_task.await.unwrap();
        assert_eq!(resp, b"world response");
        assert_eq!(l2r.load(std::sync::atomic::Ordering::Relaxed), 15);
        assert_eq!(r2l.load(std::sync::atomic::Ordering::Relaxed), 14);
    }
}
