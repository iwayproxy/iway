//! Cross-platform batched UDP receive and send primitives.
//!
//! - On **Linux**, uses `recvmmsg(2)` and `sendmmsg(2)` via Tokio's `UdpSocket::try_io`
//!   so up to `UDP_BATCH_SIZE` datagrams are received or sent in a single kernel transition
//!   while keeping Tokio's epoll readiness tracking exact (works on both glibc and musl).
//! - On **non-Linux** platforms (macOS, Windows, BSD), falls back seamlessly to
//!   `PooledUdpBuf` + `try_recv_from` / `try_send_to` with identical semantics.

use std::net::SocketAddr;

use tokio::net::UdpSocket;

/// Maximum number of UDP datagrams processed in a single batched syscall.
pub const UDP_BATCH_SIZE: usize = 64;

#[cfg(target_os = "linux")]
mod imp {
    use super::UDP_BATCH_SIZE;
    use crate::net::util::retry_eintr;
    use std::cell::RefCell;
    use std::io;
    use std::mem::{MaybeUninit, size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::ptr::NonNull;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    const UDP_SLOT_PAYLOAD_CAP: usize = 64 * 1024;
    /// Stagger each slot by +1 cache line (64 B) past 64 KiB so consecutive `recvmmsg` slots
    /// map to distinct L1d/L2 cache sets instead of aliasing on identical power-of-two indices.
    /// Thread-local memory upper bound: `UDP_BATCH_SIZE * UDP_SLOT_STRIDE` = 4,198,400 B (~4 MiB)
    /// per active Tokio worker thread.
    const UDP_SLOT_STRIDE: usize = UDP_SLOT_PAYLOAD_CAP + 64;

    /// Heap-allocated `recvmmsg` buffers stored as `NonNull` raw pointers (not `Box`) so
    /// moving `BatchStorage` between pool and stack never triggers Rust `Box` `noalias`
    /// retagging against the pre-wired internal pointers inside `iovs`/`msgs`.
    struct BatchStorage {
        bufs: NonNull<MaybeUninit<u8>>,
        addrs: NonNull<libc::sockaddr_storage>,
        iovs: NonNull<libc::iovec>,
        msgs: NonNull<libc::mmsghdr>,
        dirty: usize,
    }

    // SAFETY: `BatchStorage` uniquely owns all four heap allocations and transfers them
    // as a unit between threads via `RECV_BATCH_POOL`.
    unsafe impl Send for BatchStorage {}

    impl Drop for BatchStorage {
        fn drop(&mut self) {
            // SAFETY: Each pointer was allocated via `Box::into_raw` in `BatchStorage::new`.
            unsafe {
                drop(Box::from_raw(
                    self.msgs.as_ptr().cast::<[libc::mmsghdr; UDP_BATCH_SIZE]>(),
                ));
                drop(Box::from_raw(
                    self.iovs.as_ptr().cast::<[libc::iovec; UDP_BATCH_SIZE]>(),
                ));
                drop(Box::from_raw(
                    self.addrs
                        .as_ptr()
                        .cast::<[libc::sockaddr_storage; UDP_BATCH_SIZE]>(),
                ));
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    self.bufs.as_ptr(),
                    UDP_BATCH_SIZE * UDP_SLOT_STRIDE,
                )));
            }
        }
    }

    impl BatchStorage {
        fn new() -> Self {
            // Allocate 4 MiB uninitialized slot storage so new batch buffers skip eager zero-fill;
            // `recvmmsg(2)` writes `msg_len` bytes before any slot slice is constructed.
            let bufs_ptr = Box::into_raw(Box::<[u8]>::new_uninit_slice(
                UDP_BATCH_SIZE * UDP_SLOT_STRIDE,
            ))
            .cast::<MaybeUninit<u8>>();
            // SAFETY: POSIX `sockaddr_storage`, `iovec`, and `mmsghdr` are plain-old-data C structs.
            let addrs_ptr = Box::into_raw(Box::new(unsafe {
                zeroed::<[libc::sockaddr_storage; UDP_BATCH_SIZE]>()
            }))
            .cast::<libc::sockaddr_storage>();
            let iovs_ptr = Box::into_raw(Box::new(unsafe {
                zeroed::<[libc::iovec; UDP_BATCH_SIZE]>()
            }))
            .cast::<libc::iovec>();
            let msgs_ptr = Box::into_raw(Box::new(unsafe {
                zeroed::<[libc::mmsghdr; UDP_BATCH_SIZE]>()
            }))
            .cast::<libc::mmsghdr>();
            for i in 0..UDP_BATCH_SIZE {
                // SAFETY: All four raw pointers come from `Box::into_raw` above and remain
                // pinned at fixed heap addresses until `Drop for BatchStorage`.
                unsafe {
                    let iov_slot = iovs_ptr.add(i);
                    let addr_slot = addrs_ptr.add(i);
                    iov_slot.write(libc::iovec {
                        iov_base: bufs_ptr.add(i * UDP_SLOT_STRIDE).cast(),
                        iov_len: UDP_SLOT_PAYLOAD_CAP,
                    });
                    let mut hdr: libc::msghdr = zeroed();
                    hdr.msg_name = addr_slot.cast();
                    hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                    hdr.msg_iov = iov_slot;
                    hdr.msg_iovlen = 1 as _;
                    msgs_ptr.add(i).write(libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    });
                }
            }
            // SAFETY: `Box::into_raw` always returns a non-null pointer.
            unsafe {
                Self {
                    bufs: NonNull::new_unchecked(bufs_ptr),
                    addrs: NonNull::new_unchecked(addrs_ptr),
                    iovs: NonNull::new_unchecked(iovs_ptr),
                    msgs: NonNull::new_unchecked(msgs_ptr),
                    dirty: 0,
                }
            }
        }
    }

    thread_local! {
        /// Per-worker-thread `recvmmsg` batch storage (max 1 × 4 MiB per active worker thread).
        /// Because `UdpRecvBatch::drain_batches` is synchronous and never holds a batch across an
        /// `.await`, a single thread-local slot handles 100% of wakeups with zero global lock
        /// contention and zero `mmap`/`munmap` TLB shootdowns regardless of core count.
        static TLS_RECV_BATCH: RefCell<Option<BatchStorage>> = const { RefCell::new(None) };
    }

    /// Pooled batched UDP receive buffer checked out only while a socket is readable.
    pub struct UdpRecvBatch {
        storage: Option<BatchStorage>,
    }

    impl UdpRecvBatch {
        #[inline]
        pub fn acquire() -> Self {
            let storage = TLS_RECV_BATCH
                .try_with(|slot| slot.borrow_mut().take())
                .ok()
                .flatten()
                .unwrap_or_else(BatchStorage::new);
            Self {
                storage: Some(storage),
            }
        }

        /// Receives up to `max_packets` (clamped to `1..=UDP_BATCH_SIZE`) in a single
        /// `recvmmsg(2)` syscall and invokes `on_packet(src, payload)` for each datagram.
        /// Stops invoking callbacks early if `on_packet` returns `false`.
        pub fn recv_batch<F>(
            &mut self,
            socket: &UdpSocket,
            max_packets: usize,
            mut on_packet: F,
        ) -> io::Result<usize>
        where
            F: FnMut(SocketAddr, &[u8]) -> bool,
        {
            let count = max_packets.clamp(1, UDP_BATCH_SIZE);
            let storage = self.storage.as_mut().expect("storage present until drop");
            let fd = socket.as_raw_fd();
            let msgs_ptr = storage.msgs.as_ptr();

            // Only reset slots modified by the previous `recvmmsg` call; `iov_base`, `iov_len`,
            // `msg_name`, and `msg_iov` are pre-wired once in `BatchStorage::new()`.
            let dirty = storage.dirty;
            if dirty > 0 {
                let namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                for i in 0..dirty {
                    // SAFETY: `i < dirty <= UDP_BATCH_SIZE` and `storage` is uniquely borrowed.
                    unsafe {
                        let msg = &mut *msgs_ptr.add(i);
                        msg.msg_hdr.msg_namelen = namelen;
                        msg.msg_hdr.msg_flags = 0;
                        msg.msg_len = 0;
                    }
                }
                storage.dirty = 0;
            }

            let received = socket.try_io(Interest::READABLE, || {
                retry_eintr(|| {
                    // SAFETY: `msgs[..count]` points to valid buffers/addrs owned by `storage`
                    // for the duration of the non-blocking `recvmmsg` syscall.
                    unsafe {
                        libc::recvmmsg(
                            fd,
                            msgs_ptr,
                            count as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                            std::ptr::null_mut(),
                        ) as isize
                    }
                })
            })?;
            let received = received.min(count);
            storage.dirty = received;

            for i in 0..received {
                // SAFETY: `i < received <= count <= UDP_BATCH_SIZE`; kernel has finished writing
                // `msgs[i]`, `addrs[i]`, and `bufs[i * UDP_SLOT_STRIDE .. +len]` where
                // `len <= UDP_SLOT_PAYLOAD_CAP < UDP_SLOT_STRIDE`.
                let (src, payload) = unsafe {
                    let msg = &*msgs_ptr.add(i);
                    let len = (msg.msg_len as usize).min(UDP_SLOT_PAYLOAD_CAP);
                    let namelen = msg.msg_hdr.msg_namelen;
                    let src = sockaddr_to_socket_addr(&*storage.addrs.as_ptr().add(i), namelen);
                    let payload = std::slice::from_raw_parts(
                        storage.bufs.as_ptr().add(i * UDP_SLOT_STRIDE).cast::<u8>(),
                        len,
                    );
                    (src, payload)
                };
                let Some(src) = src else {
                    continue;
                };
                if !on_packet(src, payload) {
                    break;
                }
            }
            Ok(received)
        }
    }

    impl Drop for UdpRecvBatch {
        fn drop(&mut self) {
            if let Some(storage) = self.storage.take() {
                let _ = TLS_RECV_BATCH.try_with(|slot| {
                    let mut slot = slot.borrow_mut();
                    if slot.is_none() {
                        *slot = Some(storage);
                    }
                });
            }
        }
    }

    /// Sends up to `UDP_BATCH_SIZE` datagrams in a single `sendmmsg(2)` syscall.
    /// Returns the number of datagrams accepted by the kernel.
    pub fn try_send_batch<P: AsRef<[u8]>>(
        socket: &UdpSocket,
        packets: &[(SocketAddr, P)],
    ) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        if packets.len() == 1 {
            let (dst, payload) = &packets[0];
            socket.try_send_to(payload.as_ref(), *dst)?;
            return Ok(1);
        }

        let count = packets.len().min(UDP_BATCH_SIZE);
        let fd = socket.as_raw_fd();
        // Leave tail slots uninitialized to avoid zeroing ~13 KiB of stack on small batches.
        let mut addrs: [MaybeUninit<libc::sockaddr_storage>; UDP_BATCH_SIZE] =
            [const { MaybeUninit::uninit() }; UDP_BATCH_SIZE];
        let mut iovs: [MaybeUninit<libc::iovec>; UDP_BATCH_SIZE] =
            [const { MaybeUninit::uninit() }; UDP_BATCH_SIZE];
        let mut msgs: [MaybeUninit<libc::mmsghdr>; UDP_BATCH_SIZE] =
            [const { MaybeUninit::uninit() }; UDP_BATCH_SIZE];

        let addrs_ptr = addrs.as_mut_ptr().cast::<libc::sockaddr_storage>();
        let iovs_ptr = iovs.as_mut_ptr().cast::<libc::iovec>();
        let msgs_ptr = msgs.as_mut_ptr().cast::<libc::mmsghdr>();

        for (i, (dst, payload)) in packets.iter().enumerate().take(count) {
            let payload = payload.as_ref();
            // SAFETY: `i < count <= UDP_BATCH_SIZE`, initializing disjoint slots via raw pointers.
            unsafe {
                let addr_slot = addrs_ptr.add(i);
                let iov_slot = iovs_ptr.add(i);
                let namelen = socket_addr_to_sockaddr_ptr(*dst, addr_slot);
                iov_slot.write(libc::iovec {
                    iov_base: payload.as_ptr() as *mut libc::c_void,
                    iov_len: payload.len(),
                });
                let mut hdr: libc::msghdr = zeroed();
                hdr.msg_name = addr_slot.cast();
                hdr.msg_namelen = namelen;
                hdr.msg_iov = iov_slot;
                hdr.msg_iovlen = 1 as _;
                msgs_ptr.add(i).write(libc::mmsghdr {
                    msg_hdr: hdr,
                    msg_len: 0,
                });
            }
        }

        socket.try_io(Interest::WRITABLE, || {
            retry_eintr(|| {
                // SAFETY: `msgs[..count]` was fully initialized above and references stack arrays
                // and `packets` slices valid for the duration of the non-blocking `sendmmsg`.
                unsafe {
                    libc::sendmmsg(fd, msgs_ptr, count as libc::c_uint, libc::MSG_DONTWAIT as _)
                        as isize
                }
            })
        })
    }

    /// Writes `addr` into `storage` without requiring the full 128-byte `sockaddr_storage`
    /// to be pre-initialized.
    ///
    /// # Safety
    /// `storage` must be valid for writes and properly aligned for `libc::sockaddr_storage`.
    unsafe fn socket_addr_to_sockaddr_ptr(
        addr: SocketAddr,
        storage: *mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: `sockaddr_in` fits inside `sockaddr_storage` with compatible alignment.
                let mut sin: libc::sockaddr_in = unsafe { zeroed() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                // SAFETY: `storage` is valid for writes and aligned for `sockaddr_storage`,
                // which is at least as large and aligned as `sockaddr_in`.
                unsafe { storage.cast::<libc::sockaddr_in>().write(sin) };
                size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                // SAFETY: `sockaddr_in6` fits inside `sockaddr_storage` with compatible alignment.
                let mut sin6: libc::sockaddr_in6 = unsafe { zeroed() };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                // SAFETY: `storage` is valid for writes and aligned for `sockaddr_storage`,
                // which is at least as large and aligned as `sockaddr_in6`.
                unsafe { storage.cast::<libc::sockaddr_in6>().write(sin6) };
                size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    pub(crate) fn socket_addr_to_sockaddr(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        // SAFETY: `&mut sockaddr_storage` is valid for writes and properly aligned.
        unsafe { socket_addr_to_sockaddr_ptr(addr, storage as *mut _) }
    }

    /// Writes `addr` directly into an uninitialized `MaybeUninit<libc::sockaddr_storage>`
    /// without creating an invalid `&mut libc::sockaddr_storage` reference.
    pub(crate) fn socket_addr_to_sockaddr_uninit(
        addr: SocketAddr,
        storage: &mut std::mem::MaybeUninit<libc::sockaddr_storage>,
    ) -> libc::socklen_t {
        // SAFETY: `storage.as_mut_ptr()` is valid for writes and properly aligned.
        unsafe { socket_addr_to_sockaddr_ptr(addr, storage.as_mut_ptr()) }
    }

    pub(crate) fn sockaddr_to_socket_addr(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        let len = len as usize;
        match storage.ss_family as libc::c_int {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                // SAFETY: Checked family and length match `sockaddr_in`.
                let sin: &libc::sockaddr_in =
                    unsafe { &*(storage as *const libc::sockaddr_storage).cast() };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                // SAFETY: Checked family and length match `sockaddr_in6`.
                let sin6: &libc::sockaddr_in6 =
                    unsafe { &*(storage as *const libc::sockaddr_storage).cast() };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::UDP_BATCH_SIZE;
    use parking_lot::Mutex;
    use std::cell::RefCell;
    use std::io;
    use std::net::SocketAddr;
    use std::ops::{Deref, DerefMut};
    use std::sync::LazyLock;
    use tokio::net::UdpSocket;

    const UDP_BUF_POOL_MAX_BUFFERS: usize = 64;
    const TLS_UDP_BUF_MAX: usize = 2;
    const UDP_RECV_BUF_SIZE: usize = u16::MAX as usize;

    static GLOBAL_UDP_BUF_POOL: LazyLock<Mutex<Vec<Vec<u8>>>> =
        LazyLock::new(|| Mutex::new(Vec::with_capacity(UDP_BUF_POOL_MAX_BUFFERS)));

    thread_local! {
        static TLS_UDP_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    /// Bounded pool of reusable 64 KiB UDP receive buffers with a lock-free thread-local fast
    /// cache so idle UDP associations hold 0 bytes while active bursts avoid global mutex traffic.
    pub(super) struct PooledUdpBuf {
        pub(super) buf: Vec<u8>,
    }

    impl PooledUdpBuf {
        #[inline]
        pub(super) fn acquire() -> Self {
            let local = TLS_UDP_BUF_POOL
                .try_with(|pool| pool.try_borrow_mut().ok().and_then(|mut p| p.pop()))
                .ok()
                .flatten();
            let buf = local.unwrap_or_else(|| {
                GLOBAL_UDP_BUF_POOL
                    .lock()
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(UDP_RECV_BUF_SIZE))
            });
            Self { buf }
        }
    }

    impl Deref for PooledUdpBuf {
        type Target = [u8];

        #[inline(always)]
        fn deref(&self) -> &Self::Target {
            &self.buf
        }
    }

    impl DerefMut for PooledUdpBuf {
        #[inline(always)]
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.buf
        }
    }

    impl Drop for PooledUdpBuf {
        fn drop(&mut self) {
            if self.buf.capacity() >= UDP_RECV_BUF_SIZE {
                let mut buf = std::mem::take(&mut self.buf);
                buf.clear();
                let kept_local = TLS_UDP_BUF_POOL
                    .try_with(|pool| {
                        if let Ok(mut pool) = pool.try_borrow_mut()
                            && pool.len() < TLS_UDP_BUF_MAX
                        {
                            pool.push(std::mem::take(&mut buf));
                            return true;
                        }
                        false
                    })
                    .unwrap_or(false);
                if !kept_local {
                    let mut pool = GLOBAL_UDP_BUF_POOL.lock();
                    if pool.len() < UDP_BUF_POOL_MAX_BUFFERS {
                        pool.push(buf);
                    }
                }
            }
        }
    }

    /// Cross-platform fallback batch receiver backed by `PooledUdpBuf`.
    pub struct UdpRecvBatch {
        buf: PooledUdpBuf,
    }

    impl UdpRecvBatch {
        #[inline]
        pub fn acquire() -> Self {
            Self {
                buf: PooledUdpBuf::acquire(),
            }
        }

        pub fn recv_batch<F>(
            &mut self,
            socket: &UdpSocket,
            max_packets: usize,
            mut on_packet: F,
        ) -> io::Result<usize>
        where
            F: FnMut(SocketAddr, &[u8]) -> bool,
        {
            let count = max_packets.clamp(1, UDP_BATCH_SIZE);
            let mut delivered = 0usize;
            for _ in 0..count {
                self.buf.buf.clear();
                match socket.try_recv_buf_from(&mut self.buf.buf) {
                    Ok((len, src)) => {
                        delivered += 1;
                        if !on_packet(src, &self.buf.buf[..len]) {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if delivered == 0 {
                            return Err(err);
                        }
                        break;
                    }
                    Err(err) => {
                        if delivered > 0 {
                            break;
                        }
                        return Err(err);
                    }
                }
            }
            Ok(delivered)
        }
    }

    pub fn try_send_batch<P: AsRef<[u8]>>(
        socket: &UdpSocket,
        packets: &[(SocketAddr, P)],
    ) -> io::Result<usize> {
        let mut sent = 0usize;
        for (dst, payload) in packets.iter().take(UDP_BATCH_SIZE) {
            match socket.try_send_to(payload.as_ref(), *dst) {
                Ok(_) => sent += 1,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if sent == 0 {
                        return Err(err);
                    }
                    break;
                }
                Err(err) => {
                    if sent > 0 {
                        break;
                    }
                    return Err(err);
                }
            }
        }
        Ok(sent)
    }
}

pub use imp::{UdpRecvBatch, try_send_batch};

#[cfg(target_os = "linux")]
pub(crate) use imp::{socket_addr_to_sockaddr, socket_addr_to_sockaddr_uninit};

/// Flow-control action returned by `UdpRecvBatch::drain_batches` callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvBatchControl {
    /// Keep processing packets in this batch and fetch further batches up to `max_batches`.
    Continue,
    /// Finish draining already-dequeued packets in the current batch, then stop fetching more.
    FinishBatch,
    /// Stop processing immediately.
    Stop,
}

impl UdpRecvBatch {
    /// Drains up to `max_batches` batches of datagrams from `socket`, stopping immediately
    /// on `WouldBlock`, a short read (`< UDP_BATCH_SIZE`), or when `on_packet` requests stop.
    /// Acquires and releases the pooled receive buffer automatically.
    pub fn drain_batches<F>(
        socket: &UdpSocket,
        max_batches: usize,
        mut on_packet: F,
    ) -> std::io::Result<()>
    where
        F: FnMut(SocketAddr, &[u8]) -> RecvBatchControl,
    {
        let mut batch = Self::acquire();
        #[cfg(target_os = "linux")]
        let mut probed_after_short = false;
        let mut batches_done = 0usize;
        loop {
            #[cfg(target_os = "linux")]
            let continue_loop = batches_done < max_batches || probed_after_short;
            #[cfg(not(target_os = "linux"))]
            let continue_loop = batches_done < max_batches;
            if !continue_loop {
                break;
            }
            let mut fetch_next = true;
            match batch.recv_batch(socket, UDP_BATCH_SIZE, |src, payload| {
                match on_packet(src, payload) {
                    RecvBatchControl::Continue => true,
                    RecvBatchControl::FinishBatch => {
                        fetch_next = false;
                        true
                    }
                    RecvBatchControl::Stop => {
                        fetch_next = false;
                        false
                    }
                }
            }) {
                Ok(0) => break,
                Ok(_) if !fetch_next => break,
                Ok(n) if n < UDP_BATCH_SIZE => {
                    #[cfg(target_os = "linux")]
                    {
                        // On Linux, a short `recvmmsg` returns `Ok(n)` without surfacing
                        // `WouldBlock` to `socket.try_io`, leaving Tokio's edge-triggered
                        // `READABLE` bit armed. Issue one bounded follow-up `recvmmsg` while
                        // still holding `batch` so the empty queue clears `READABLE` in the
                        // same wakeup instead of spinning `readable().await`.
                        if probed_after_short {
                            break;
                        }
                        probed_after_short = true;
                        batches_done += 1;
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = n;
                        break;
                    }
                }
                Ok(_) => {
                    #[cfg(target_os = "linux")]
                    {
                        probed_after_short = false;
                    }
                    batches_done += 1;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

/// Canonical retry action for each failed/unattempted packet after a partial batched UDP
/// send (`sendmmsg` or `io_uring`). Centralizing this classification prevents protocol
/// processors from dropping tail packets after `EMSGSIZE` or misdirecting unattempted
/// packets into alternate-family fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchRetryAction {
    /// First failing packet hit an address-family unreachable error (`ENETUNREACH` /
    /// `EHOSTUNREACH` / `EADDRNOTAVAIL`); attempt alternate-family fallback only for it.
    RetryAlternateFamily(usize),
    /// Subsequent unattempted packet in the batch; deliver to its own primary destination
    /// with normal per-packet error handling.
    RetryPrimary(usize),
}

/// Zero-allocation iterator yielding [`BatchRetryAction`] items for a contiguous partial
/// `send_batch_partial` tail.
pub struct PartialBatchRetryIter {
    first_alt_family: Option<usize>,
    tail: std::ops::Range<usize>,
}

impl Iterator for PartialBatchRetryIter {
    type Item = BatchRetryAction;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(idx) = self.first_alt_family.take() {
            return Some(BatchRetryAction::RetryAlternateFamily(idx));
        }
        self.tail.next().map(BatchRetryAction::RetryPrimary)
    }
}

/// Outcome of [`send_batch_partial`], preserving exact counts of packets and bytes transmitted
/// prior to any kernel error so callers never lose or double-count partial batch sends.
pub struct BatchSendOutcome {
    pub packets_sent: usize,
    pub bytes_sent: usize,
    pub error: Option<std::io::Error>,
}

impl BatchSendOutcome {
    /// Plans per-packet recovery actions for all packets not transmitted in a batch of `total_len`.
    #[inline]
    pub fn plan_retries(&self, total_len: usize) -> PartialBatchRetryIter {
        let Some(err) = self.error.as_ref() else {
            return PartialBatchRetryIter {
                first_alt_family: None,
                tail: 0..0,
            };
        };
        let failed_idx = self.packets_sent;
        if failed_idx >= total_len {
            return PartialBatchRetryIter {
                first_alt_family: None,
                tail: 0..0,
            };
        }
        let first_alt_family =
            crate::net::udp::is_udp_unreachable_io_error(err).then_some(failed_idx);
        PartialBatchRetryIter {
            first_alt_family,
            tail: (failed_idx + 1)..total_len,
        }
    }
}

/// Async helper that sends a batch of datagrams, waiting for socket writability only
/// if the kernel send buffer is momentarily full, and reports exact progress on partial error.
pub async fn send_batch_partial<P: AsRef<[u8]>>(
    socket: &UdpSocket,
    packets: &[(SocketAddr, P)],
) -> BatchSendOutcome {
    let mut offset = 0usize;
    let mut total_bytes = 0usize;
    while offset < packets.len() {
        let slice = &packets[offset..];
        match try_send_batch(socket, slice) {
            Ok(0) => break,
            Ok(sent) => {
                for (_, payload) in &slice[..sent] {
                    total_bytes += payload.as_ref().len();
                }
                offset += sent;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if let Err(wait_err) = socket.writable().await {
                    return BatchSendOutcome {
                        packets_sent: offset,
                        bytes_sent: total_bytes,
                        error: Some(wait_err),
                    };
                }
            }
            Err(err) => {
                return BatchSendOutcome {
                    packets_sent: offset,
                    bytes_sent: total_bytes,
                    error: Some(err),
                };
            }
        }
    }
    BatchSendOutcome {
        packets_sent: offset,
        bytes_sent: total_bytes,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn udp_batch_sends_and_receives_multiple_datagrams() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let packets: Vec<(SocketAddr, &[u8])> = vec![
            (recv_addr, b"pkt-one"),
            (recv_addr, b"pkt-two"),
            (recv_addr, b"pkt-three"),
        ];
        let outcome = send_batch_partial(&sender, &packets).await;
        assert!(outcome.error.is_none());
        assert_eq!(outcome.packets_sent, 3);
        assert_eq!(outcome.bytes_sent, 7 + 7 + 9);

        let mut got = Vec::new();
        while got.len() < 3 {
            timeout(Duration::from_secs(2), receiver.readable())
                .await
                .unwrap()
                .unwrap();
            let mut batch = UdpRecvBatch::acquire();
            match batch.recv_batch(&receiver, UDP_BATCH_SIZE, |_src, payload| {
                got.push(payload.to_vec());
                true
            }) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) => panic!("unexpected recv_batch error: {err}"),
            }
        }
        assert_eq!(
            got,
            vec![
                b"pkt-one".to_vec(),
                b"pkt-two".to_vec(),
                b"pkt-three".to_vec()
            ]
        );
    }

    #[tokio::test]
    async fn send_batch_partial_reports_exact_prefix_on_mid_batch_error() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let invalid_v6_on_v4: SocketAddr = "[::1]:9".parse().unwrap();

        let packets: Vec<(SocketAddr, &[u8])> = vec![
            (recv_addr, b"pkt-one"),
            (invalid_v6_on_v4, b"pkt-bad"),
            (recv_addr, b"pkt-three"),
        ];
        let outcome = send_batch_partial(&sender, &packets).await;
        assert_eq!(outcome.packets_sent, 1);
        assert_eq!(outcome.bytes_sent, 7);
        assert!(outcome.error.is_some());

        // Non-unreachable error skips failing packet 1 and retries tail packet 2.
        let non_unreach = BatchSendOutcome {
            packets_sent: 1,
            bytes_sent: 7,
            error: Some(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
        };
        assert_eq!(
            non_unreach.plan_retries(3).collect::<Vec<_>>(),
            vec![BatchRetryAction::RetryPrimary(2)]
        );

        // Unreachable error retries failing packet 1 on alternate family and tail packet 2 on primary.
        let unreach = BatchSendOutcome {
            packets_sent: 1,
            bytes_sent: 7,
            error: Some(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable)),
        };
        assert_eq!(
            unreach.plan_retries(3).collect::<Vec<_>>(),
            vec![
                BatchRetryAction::RetryAlternateFamily(1),
                BatchRetryAction::RetryPrimary(2),
            ]
        );

        let mut buf = [0u8; 32];
        let (n, _) = timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"pkt-one");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn pooled_udp_buf_returns_full_64k_buffer_and_reuses_allocation() {
        let ptr1 = {
            let mut b = imp::PooledUdpBuf::acquire();
            assert_eq!(b.buf.capacity(), u16::MAX as usize);
            b.buf.push(0xAA);
            b.buf.as_ptr() as usize
        };
        let b2 = imp::PooledUdpBuf::acquire();
        assert_eq!(b2.buf.capacity(), u16::MAX as usize);
        assert_eq!(b2.buf.as_ptr() as usize, ptr1);
    }
}
