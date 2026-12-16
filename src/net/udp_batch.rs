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
    use parking_lot::Mutex;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::sync::LazyLock;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    const UDP_SLOT_SIZE: usize = u16::MAX as usize;
    const MAX_POOLED_BATCHES: usize = 4;

    struct BatchStorage {
        bufs: Vec<u8>,
        addrs: Box<[libc::sockaddr_storage; UDP_BATCH_SIZE]>,
        iovs: Box<[libc::iovec; UDP_BATCH_SIZE]>,
        msgs: Box<[libc::mmsghdr; UDP_BATCH_SIZE]>,
    }

    // SAFETY: `BatchStorage` owns all buffers and raw pointers inside `iovs`/`msgs` are
    // rewritten to point into `bufs`/`addrs` immediately before every `recvmmsg` call.
    unsafe impl Send for BatchStorage {}

    impl BatchStorage {
        fn new() -> Self {
            Self {
                bufs: vec![0u8; UDP_BATCH_SIZE * UDP_SLOT_SIZE],
                // SAFETY: POSIX `sockaddr_storage`, `iovec`, and `mmsghdr` are plain-old-data C structs.
                addrs: Box::new(unsafe { zeroed() }),
                iovs: Box::new(unsafe { zeroed() }),
                msgs: Box::new(unsafe { zeroed() }),
            }
        }
    }

    static RECV_BATCH_POOL: LazyLock<Mutex<Vec<BatchStorage>>> =
        LazyLock::new(|| Mutex::new(Vec::with_capacity(MAX_POOLED_BATCHES)));

    /// Pooled batched UDP receive buffer checked out only while a socket is readable.
    pub struct UdpRecvBatch {
        storage: Option<BatchStorage>,
    }

    impl UdpRecvBatch {
        #[inline]
        pub fn acquire() -> Self {
            let storage = RECV_BATCH_POOL
                .lock()
                .pop()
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

            let bufs_ptr = storage.bufs.as_mut_ptr();
            let addrs_ptr = storage.addrs.as_mut_ptr();
            let iovs_ptr = storage.iovs.as_mut_ptr();
            let msgs_ptr = storage.msgs.as_mut_ptr();

            for i in 0..count {
                // SAFETY: `i < count <= UDP_BATCH_SIZE`, so every offset stays within its
                // respective pre-allocated array with disjoint per-slot pointers.
                unsafe {
                    let buf_ptr = bufs_ptr.add(i * UDP_SLOT_SIZE);
                    let iov_slot = iovs_ptr.add(i);
                    let addr_slot = addrs_ptr.add(i);
                    iov_slot.write(libc::iovec {
                        iov_base: buf_ptr.cast(),
                        iov_len: UDP_SLOT_SIZE,
                    });
                    // Zero-initialize `msghdr` to safely handle private padding fields on musl.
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

            let mut delivered = 0usize;
            for i in 0..received {
                let len = (storage.msgs[i].msg_len as usize).min(UDP_SLOT_SIZE);
                let namelen = storage.msgs[i].msg_hdr.msg_namelen;
                let Some(src) = sockaddr_to_socket_addr(&storage.addrs[i], namelen) else {
                    continue;
                };
                let start = i * UDP_SLOT_SIZE;
                let payload = &storage.bufs[start..start + len];
                delivered += 1;
                if !on_packet(src, payload) {
                    break;
                }
            }
            Ok(delivered)
        }
    }

    impl Drop for UdpRecvBatch {
        fn drop(&mut self) {
            if let Some(storage) = self.storage.take() {
                let mut pool = RECV_BATCH_POOL.lock();
                if pool.len() < MAX_POOLED_BATCHES {
                    pool.push(storage);
                }
            }
        }
    }

    /// Sends up to `UDP_BATCH_SIZE` datagrams in a single `sendmmsg(2)` syscall.
    /// Returns the number of datagrams accepted by the kernel.
    pub fn try_send_batch(
        socket: &UdpSocket,
        packets: &[(SocketAddr, &[u8])],
    ) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        if packets.len() == 1 {
            let (dst, payload) = packets[0];
            socket.try_send_to(payload, dst)?;
            return Ok(1);
        }

        let count = packets.len().min(UDP_BATCH_SIZE);
        let fd = socket.as_raw_fd();
        let mut addrs: [libc::sockaddr_storage; UDP_BATCH_SIZE] = unsafe { zeroed() };
        let mut iovs: [libc::iovec; UDP_BATCH_SIZE] = unsafe { zeroed() };
        let mut msgs: [libc::mmsghdr; UDP_BATCH_SIZE] = unsafe { zeroed() };

        let addrs_ptr = addrs.as_mut_ptr();
        let iovs_ptr = iovs.as_mut_ptr();
        let msgs_ptr = msgs.as_mut_ptr();

        for (i, &(dst, payload)) in packets.iter().enumerate().take(count) {
            // SAFETY: `i < count <= UDP_BATCH_SIZE`, writing disjoint array slots via raw base pointers.
            unsafe {
                let addr_slot = addrs_ptr.add(i);
                let iov_slot = iovs_ptr.add(i);
                let namelen = socket_addr_to_sockaddr(dst, &mut *addr_slot);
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
                // SAFETY: `msgs[..count]` references stack arrays and input `packets` slices
                // that remain valid for the duration of the non-blocking `sendmmsg` syscall.
                unsafe {
                    libc::sendmmsg(fd, msgs_ptr, count as libc::c_uint, libc::MSG_DONTWAIT as _)
                        as isize
                }
            })
        })
    }

    pub(crate) fn socket_addr_to_sockaddr(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                // SAFETY: `sockaddr_in` fits inside `sockaddr_storage` and is properly aligned.
                let sin: &mut libc::sockaddr_in =
                    unsafe { &mut *(storage as *mut libc::sockaddr_storage).cast() };
                *sin = unsafe { zeroed() };
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
                sin.sin_port = v4.port().to_be();
                sin.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                // SAFETY: `sockaddr_in6` fits inside `sockaddr_storage` and is properly aligned.
                let sin6: &mut libc::sockaddr_in6 =
                    unsafe { &mut *(storage as *mut libc::sockaddr_storage).cast() };
                *sin6 = unsafe { zeroed() };
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sin6.sin6_scope_id = v6.scope_id();
                size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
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
    use std::io;
    use std::net::SocketAddr;
    use std::ops::{Deref, DerefMut};
    use std::sync::LazyLock;
    use tokio::net::UdpSocket;

    const UDP_BUF_POOL_MAX_BUFFERS: usize = 64;
    const UDP_RECV_BUF_SIZE: usize = u16::MAX as usize;

    static GLOBAL_UDP_BUF_POOL: LazyLock<Mutex<Vec<Vec<u8>>>> =
        LazyLock::new(|| Mutex::new(Vec::with_capacity(UDP_BUF_POOL_MAX_BUFFERS)));

    /// Bounded pool of reusable 64 KiB UDP receive buffers so idle UDP associations hold
    /// 0 bytes of receive buffer memory while active bursts reuse hot L2/L3 cache lines.
    pub(super) struct PooledUdpBuf {
        buf: Vec<u8>,
    }

    impl PooledUdpBuf {
        #[inline]
        pub(super) fn acquire() -> Self {
            let buf = GLOBAL_UDP_BUF_POOL
                .lock()
                .pop()
                .unwrap_or_else(|| vec![0u8; UDP_RECV_BUF_SIZE]);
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
            if self.buf.len() == UDP_RECV_BUF_SIZE {
                let mut pool = GLOBAL_UDP_BUF_POOL.lock();
                if pool.len() < UDP_BUF_POOL_MAX_BUFFERS {
                    pool.push(std::mem::take(&mut self.buf));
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
                match socket.try_recv_from(&mut self.buf) {
                    Ok((len, src)) => {
                        delivered += 1;
                        if !on_packet(src, &self.buf[..len]) {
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

    pub fn try_send_batch(
        socket: &UdpSocket,
        packets: &[(SocketAddr, &[u8])],
    ) -> io::Result<usize> {
        let mut sent = 0usize;
        for &(dst, payload) in packets.iter().take(UDP_BATCH_SIZE) {
            match socket.try_send_to(payload, dst) {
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
pub(crate) use imp::socket_addr_to_sockaddr;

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
        for _ in 0..max_batches {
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
                Ok(n) if n < UDP_BATCH_SIZE || !fetch_next => break,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

/// Async helper that sends a batch of datagrams, waiting for socket writability only
/// if the kernel send buffer is momentarily full.
pub async fn send_batch(
    socket: &UdpSocket,
    packets: &[(SocketAddr, &[u8])],
) -> std::io::Result<usize> {
    let mut offset = 0usize;
    let mut total_bytes = 0usize;
    while offset < packets.len() {
        let slice = &packets[offset..];
        match try_send_batch(socket, slice) {
            Ok(0) => break,
            Ok(sent) => {
                for &(_, payload) in &slice[..sent] {
                    total_bytes += payload.len();
                }
                offset += sent;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                socket.writable().await?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(total_bytes)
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
        let sent_bytes = send_batch(&sender, &packets).await.unwrap();
        assert_eq!(sent_bytes, 7 + 7 + 9);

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

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn pooled_udp_buf_returns_full_64k_buffer_and_reuses_allocation() {
        let ptr1 = {
            let mut b = imp::PooledUdpBuf::acquire();
            assert_eq!(b.len(), u16::MAX as usize);
            b[0] = 0xAA;
            b.as_ptr() as usize
        };
        let b2 = imp::PooledUdpBuf::acquire();
        assert_eq!(b2.len(), u16::MAX as usize);
        assert_eq!(b2.as_ptr() as usize, ptr1);
    }
}
