//! Optional Linux `io_uring` data-plane engine for batched UDP `IORING_OP_SENDMSG` submissions,
//! with automatic runtime kernel/seccomp probing and transparent cross-platform fallbacks.
//!
//! - On **Linux** (kernel 5.10+ with `io_uring` permitted by seccomp), initializes a
//!   dedicated 0%-idle-CPU `eventfd`-woken `io_uring` worker thread for batched
//!   `IORING_OP_SENDMSG` UDP submissions.
//! - If `[runtime].io_uring = false`, the kernel is too old, or Docker/seccomp blocks
//!   `io_uring_setup`, initialization logs cleanly and falls back to `epoll` +
//!   `recvmmsg`/`sendmmsg` without failing startup.
//! - On **non-Linux** platforms (macOS, Windows, BSD), all functions compile to zero-cost
//!   Tokio / `udp_batch` equivalents with no Linux dependencies.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::UdpSocket;

async fn send_owned_via_udp_batch(
    socket: &UdpSocket,
    packets: &[(SocketAddr, Bytes)],
) -> io::Result<usize> {
    let slices: Vec<(SocketAddr, &[u8])> = packets.iter().map(|(a, b)| (*a, b.as_ref())).collect();
    crate::net::udp_batch::send_batch(socket, &slices).await
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringStats {
    pub enabled: bool,
    pub ops_submitted: u64,
    pub splice_bytes: u64,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{IoUringStats, send_owned_via_udp_batch};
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
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;
    use tracing::info;

    const RING_ENTRIES: u32 = 1024;
    const WAKE_TOKEN: u64 = 0;

    static IO_URING_ACTIVE: AtomicBool = AtomicBool::new(false);
    static IO_URING_OPS: AtomicU64 = AtomicU64::new(0);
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

    struct BatchState {
        failed_indices: Vec<usize>,
        tx: Option<oneshot::Sender<BatchOutcome>>,
    }

    struct BatchCompletion {
        remaining: AtomicUsize,
        bytes_sent: AtomicUsize,
        state: Mutex<BatchState>,
    }

    impl BatchCompletion {
        fn new(count: usize) -> (Arc<Self>, oneshot::Receiver<BatchOutcome>) {
            let (tx, rx) = oneshot::channel();
            (
                Arc::new(Self {
                    remaining: AtomicUsize::new(count),
                    bytes_sent: AtomicUsize::new(0),
                    state: Mutex::new(BatchState {
                        failed_indices: Vec::new(),
                        tx: Some(tx),
                    }),
                }),
                rx,
            )
        }

        fn complete_one(&self, res: i32, idx: usize) {
            if res >= 0 {
                self.bytes_sent.fetch_add(res as usize, Ordering::Relaxed);
            } else {
                self.state.lock().failed_indices.push(idx);
            }
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                let mut state = self.state.lock();
                if let Some(tx) = state.tx.take() {
                    let outcome = BatchOutcome {
                        bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
                        failed_indices: std::mem::take(&mut state.failed_indices),
                    };
                    drop(state);
                    let _ = tx.send(outcome);
                }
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
        if !probe.is_supported(opcode::PollAdd::CODE) || !probe.is_supported(opcode::SendMsg::CODE)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kernel io_uring lacks required PollAdd/SendMsg opcodes",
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

    fn arm_wakeup_poll(ring: &mut IoUring, efd: RawFd, poll_armed: &mut bool) {
        if *poll_armed {
            return;
        }
        let poll_sqe = opcode::PollAdd::new(types::Fd(efd), libc::POLLIN as u32)
            .build()
            .user_data(WAKE_TOKEN);
        // SAFETY: `event_fd` lives for the full lifetime of `driver_loop`.
        if unsafe { ring.submission().push(&poll_sqe).is_ok() } {
            *poll_armed = true;
        }
    }

    fn drain_queue_to_sq(
        ring: &mut IoUring,
        queue: &Mutex<VecDeque<PendingSend>>,
        in_flight: &mut HashMap<u64, PendingSend>,
        next_token: &mut u64,
    ) -> bool {
        // Bound in-flight operations by ring capacity so CQEs are always reaped promptly
        // and CQ overflow cannot deadlock `submit_and_wait`.
        loop {
            if in_flight.len() >= RING_ENTRIES as usize || ring.submission().is_full() {
                return !queue.lock().is_empty();
            }
            let Some(item) = queue.lock().pop_front() else {
                return false;
            };
            let token = *next_token;
            *next_token = next_token.wrapping_add(1);
            if *next_token == WAKE_TOKEN {
                *next_token = 1;
            }
            let sqe = opcode::SendMsg::new(types::Fd(item.op.fd), item.op.msg_ptr())
                .flags(libc::MSG_DONTWAIT as u32)
                .build()
                .user_data(token);
            in_flight.insert(token, item);
            // SAFETY: `in_flight` retains `OwnedSendMsg` (buffers + `Arc<UdpSocket>`) until
            // the matching CQE with `token` is reaped in `reap_completions`.
            if unsafe { ring.submission().push(&sqe) }.is_err() {
                let _ = ring.submit();
                if unsafe { ring.submission().push(&sqe) }.is_err()
                    && let Some(failed) = in_flight.remove(&token)
                {
                    failed.batch.complete_one(-libc::EAGAIN, failed.op.idx);
                    return !queue.lock().is_empty();
                }
            }
            IO_URING_OPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn reap_completions(
        ring: &mut IoUring,
        efd: RawFd,
        in_flight: &mut HashMap<u64, PendingSend>,
        poll_armed: &mut bool,
    ) -> usize {
        let mut reaped = 0usize;
        for cqe in ring.completion() {
            reaped += 1;
            let token = cqe.user_data();
            if token == WAKE_TOKEN {
                *poll_armed = false;
                drain_eventfd(efd);
            } else if let Some(pending) = in_flight.remove(&token) {
                pending.batch.complete_one(cqe.result(), pending.op.idx);
            }
        }
        reaped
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
            arm_wakeup_poll(&mut ring, efd, &mut poll_armed);
            let has_more_queued =
                drain_queue_to_sq(&mut ring, &queue, &mut in_flight, &mut next_token);
            // Wait for at least 1 CQE when nothing else can be submitted right now (queue empty or
            // `in_flight` at ring capacity) so saturation never busy-spins at 100% CPU.
            let submit_res = if has_more_queued && in_flight.len() < RING_ENTRIES as usize {
                ring.submit()
            } else {
                ring.submit_and_wait(1)
            };

            // Always reap CQEs even if `submit`/`submit_and_wait` returned EBUSY or EINTR so
            // a full CQ can drain immediately rather than deadlocking the driver thread.
            let reaped = reap_completions(&mut ring, efd, &mut in_flight, &mut poll_armed);
            if let Err(err) = submit_res
                && err.kind() != io::ErrorKind::Interrupted
                && reaped == 0
                && !has_more_queued
            {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    fn start_driver() -> io::Result<IoUringHandle> {
        let ring = probe_io_uring()?;
        // SAFETY: `eventfd` returns a new fd or -1 on error.
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_efd >= 0` is a freshly created owned file descriptor.
        let event_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
        let thread_efd = Arc::clone(&event_fd);
        let thread_queue = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("iway-io-uring".to_string())
            .spawn(move || driver_loop(ring, thread_efd, thread_queue))?;
        Ok(IoUringHandle { queue, event_fd })
    }

    pub fn init(enabled: bool) -> bool {
        let _init_guard = INIT_LOCK.lock();
        if !enabled {
            IO_URING_ACTIVE.store(false, Ordering::Release);
            return false;
        }
        if IO_URING_ACTIVE.load(Ordering::Acquire) {
            return true;
        }
        if ENGINE.get().is_some() {
            IO_URING_ACTIVE.store(true, Ordering::Release);
            return true;
        }
        match start_driver() {
            Ok(handle) => {
                let _ = ENGINE.set(handle);
                IO_URING_ACTIVE.store(true, Ordering::Release);
                info!(
                    "[io_uring] Linux io_uring data-plane engine initialized (ring_entries={})",
                    RING_ENTRIES
                );
                true
            }
            Err(err) => {
                info!(
                    "[io_uring] Unavailable ({}); using epoll + recvmmsg/sendmmsg fallback",
                    err
                );
                false
            }
        }
    }

    pub fn stats() -> IoUringStats {
        IoUringStats {
            enabled: IO_URING_ACTIVE.load(Ordering::Relaxed),
            ops_submitted: IO_URING_OPS.load(Ordering::Relaxed),
            splice_bytes: crate::net::relay::splice_bytes_total(),
        }
    }

    /// Sends a batch of UDP datagrams using the `io_uring` `IORING_OP_SENDMSG` engine when
    /// enabled and batch size >= 2, retrying only any unsent datagrams via `sendmmsg(2)`.
    pub async fn send_udp_batch_owned(
        socket: &Arc<UdpSocket>,
        packets: &[(SocketAddr, Bytes)],
    ) -> io::Result<usize> {
        if packets.len() >= 2
            && IO_URING_ACTIVE.load(Ordering::Acquire)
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
        send_owned_via_udp_batch(socket, packets).await
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::{IoUringStats, send_owned_via_udp_batch};
    use bytes::Bytes;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    #[inline]
    pub fn init(_enabled: bool) -> bool {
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
        send_owned_via_udp_batch(socket, packets).await
    }
}

/// Initializes the Linux `io_uring` data-plane engine if `enabled` is true and the host kernel
/// permits `io_uring`. Returns `true` if `io_uring` is active, `false` if using fallback.
pub fn init(enabled: bool) -> bool {
    imp::init(enabled)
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
