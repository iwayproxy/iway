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

use crate::net::udp_batch::BatchRetryAction;

/// Outcome of [`send_udp_batch_owned_with`], preserving exact transmitted packet/byte counts,
/// indices that already permanently failed with an unreachable error (eligible for alternate-family
/// fallback only), and unattempted tail indices (eligible for primary retry).
pub struct OwnedBatchSendOutcome {
    pub packets_sent: usize,
    pub bytes_sent: usize,
    pub unreachable_indices: Vec<usize>,
    pub failed_indices: Vec<usize>,
    pub error: Option<io::Error>,
}

impl OwnedBatchSendOutcome {
    /// Plans per-packet recovery actions for `total_len` packets:
    /// - `unreachable_indices`: already failed with an unreachable errno -> `RetryAlternateFamily`
    /// - `failed_indices`: unattempted tail packets -> `RetryPrimary`
    #[inline]
    pub fn plan_retries(&self, total_len: usize) -> impl Iterator<Item = BatchRetryAction> + '_ {
        let alt = self
            .unreachable_indices
            .iter()
            .copied()
            .filter(move |&idx| idx < total_len)
            .map(BatchRetryAction::RetryAlternateFamily);
        let primary = self
            .failed_indices
            .iter()
            .copied()
            .filter(move |&idx| idx < total_len)
            .map(BatchRetryAction::RetryPrimary);
        alt.chain(primary)
    }
}

async fn send_owned_via_udp_batch(
    socket: &UdpSocket,
    packets: &[(SocketAddr, Bytes)],
) -> OwnedBatchSendOutcome {
    let outcome = crate::net::udp_batch::send_batch_partial(socket, packets).await;
    let mut unreachable_indices = Vec::new();
    let mut failed_indices = Vec::new();
    for action in outcome.plan_retries(packets.len()) {
        match action {
            BatchRetryAction::RetryAlternateFamily(idx) => unreachable_indices.push(idx),
            BatchRetryAction::RetryPrimary(idx) => failed_indices.push(idx),
        }
    }
    OwnedBatchSendOutcome {
        packets_sent: outcome.packets_sent,
        bytes_sent: outcome.bytes_sent,
        unreachable_indices,
        failed_indices,
        error: outcome.error,
    }
}

#[cfg(feature = "monitor")]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringStats {
    pub enabled: bool,
    pub ops_submitted: u64,
    pub splice_bytes: u64,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::BatchRetryAction;
    #[cfg(feature = "monitor")]
    use super::IoUringStats;
    use super::{OwnedBatchSendOutcome, send_owned_via_udp_batch};
    use crate::common::FxBuildHasher;
    use crate::net::udp::is_udp_unreachable_io_error;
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
    #[cfg(feature = "monitor")]
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;
    use tracing::info;

    const RING_ENTRIES: u32 = 1024;
    /// Hard upper bound on queued batches awaiting SQ submission; callers cleanly fall back to
    /// `udp_batch::send_batch_partial` (`sendmmsg` + async writability backpressure) when saturated.
    const MAX_QUEUED_BATCHES: usize = 512;
    const WAKE_TOKEN: u64 = 0;

    #[cfg(feature = "monitor")]
    static IO_URING_OPS: AtomicU64 = AtomicU64::new(0);
    static ENGINE: OnceLock<Option<IoUringHandle>> = OnceLock::new();
    static INIT_LOCK: Mutex<()> = Mutex::new(());

    /// Contiguous control block for one `IORING_OP_SENDMSG` entry inside a batch.
    /// Accessed exclusively via raw pointers (`NonNull`) derived from a pinned slice
    /// allocation so moving handles across queues/maps never invalidates internal pointers
    /// under Rust's aliasing model.
    struct SendMsgBlock {
        addr: libc::sockaddr_storage,
        iov: libc::iovec,
        msg: libc::msghdr,
    }

    #[derive(Default)]
    struct BatchOutcome {
        packets_sent: usize,
        bytes_sent: usize,
        transient_failed_indices: Vec<usize>,
        permanent_unreachable_indices: Vec<usize>,
        first_permanent_errno: Option<i32>,
    }

    struct BatchState {
        transient_failed_indices: Vec<usize>,
        permanent_unreachable_indices: Vec<usize>,
        first_permanent_errno: Option<i32>,
        tx: Option<oneshot::Sender<BatchOutcome>>,
    }

    #[inline]
    fn is_transient_sendmsg_errno(errno: i32) -> bool {
        // On Linux `EWOULDBLOCK` is an alias for `EAGAIN`; matching both triggers
        // `-D unreachable-patterns`.
        matches!(errno, libc::EAGAIN | libc::EINTR | libc::ENOBUFS)
    }

    /// Owns the shared `UdpSocket`, payload buffers, and single contiguous `SendMsgBlock`
    /// array for an entire UDP batch until all `IORING_OP_SENDMSG` CQEs have been reaped.
    struct BatchCompletion {
        _socket: Arc<UdpSocket>,
        _payloads: Box<[Bytes]>,
        blocks: NonNull<SendMsgBlock>,
        len: usize,
        fd: RawFd,
        remaining: AtomicUsize,
        packets_sent: AtomicUsize,
        bytes_sent: AtomicUsize,
        state: Mutex<BatchState>,
    }

    // SAFETY: `BatchCompletion` owns `_socket`, `_payloads`, and the pinned `SendMsgBlock`
    // slice exclusively. `blocks` is immutable after construction in `BatchCompletion::new`
    // and only freed in `Drop` once the last `Arc<BatchCompletion>` is released.
    unsafe impl Send for BatchCompletion {}
    unsafe impl Sync for BatchCompletion {}

    impl Drop for BatchCompletion {
        fn drop(&mut self) {
            // SAFETY: `self.blocks` and `self.len` came from `Box::into_raw(Box<[SendMsgBlock]>)`
            // in `BatchCompletion::new` and are dropped only after all in-flight CQEs complete.
            unsafe {
                let slice_ptr = std::ptr::slice_from_raw_parts_mut(self.blocks.as_ptr(), self.len);
                drop(Box::from_raw(slice_ptr));
            }
        }
    }

    impl BatchCompletion {
        fn new(
            socket: Arc<UdpSocket>,
            packets: &[(SocketAddr, Bytes)],
        ) -> (Arc<Self>, oneshot::Receiver<BatchOutcome>) {
            let len = packets.len();
            let fd = socket.as_raw_fd();
            let mut payloads = Vec::with_capacity(len);
            let mut blocks = Vec::with_capacity(len);
            for (_, payload) in packets {
                payloads.push(payload.clone());
                // SAFETY: `sockaddr_storage`, `iovec`, and `msghdr` are POD C structs.
                blocks.push(SendMsgBlock {
                    addr: unsafe { zeroed() },
                    iov: libc::iovec {
                        iov_base: payload.as_ptr() as *mut libc::c_void,
                        iov_len: payload.len(),
                    },
                    msg: unsafe { zeroed() },
                });
            }
            let raw_slice = Box::into_raw(blocks.into_boxed_slice());
            let base = raw_slice.cast::<SendMsgBlock>();
            // SAFETY: `base` points to a freshly allocated, uniquely owned contiguous slice of
            // `len` `SendMsgBlock`s; deriving all internal pointers from `base` preserves
            // provenance for the lifetime of `BatchCompletion`.
            unsafe {
                for (idx, (dst, _)) in packets.iter().enumerate() {
                    let block = base.add(idx);
                    let addr_ptr = addr_of_mut!((*block).addr);
                    let iov_ptr = addr_of_mut!((*block).iov);
                    let msg_ptr = addr_of_mut!((*block).msg);
                    let namelen = socket_addr_to_sockaddr(*dst, &mut *addr_ptr);
                    (*msg_ptr).msg_name = addr_ptr.cast();
                    (*msg_ptr).msg_namelen = namelen;
                    (*msg_ptr).msg_iov = iov_ptr;
                    (*msg_ptr).msg_iovlen = 1 as _;
                }
            }
            let (tx, rx) = oneshot::channel();
            (
                Arc::new(Self {
                    _socket: socket,
                    _payloads: payloads.into_boxed_slice(),
                    // SAFETY: `Box::into_raw` on a non-empty slice always returns a non-null pointer.
                    blocks: unsafe { NonNull::new_unchecked(base) },
                    len,
                    fd,
                    remaining: AtomicUsize::new(len),
                    packets_sent: AtomicUsize::new(0),
                    bytes_sent: AtomicUsize::new(0),
                    state: Mutex::new(BatchState {
                        transient_failed_indices: Vec::new(),
                        permanent_unreachable_indices: Vec::new(),
                        first_permanent_errno: None,
                        tx: Some(tx),
                    }),
                }),
                rx,
            )
        }

        #[inline]
        fn msg_ptr(&self, idx: usize) -> *const libc::msghdr {
            debug_assert!(idx < self.len);
            // SAFETY: `idx < self.len` and `self.blocks` remains pinned until `Drop`.
            unsafe { addr_of_mut!((*self.blocks.as_ptr().add(idx)).msg).cast_const() }
        }

        fn complete_one(&self, res: i32, idx: usize) {
            if res >= 0 {
                self.packets_sent.fetch_add(1, Ordering::Relaxed);
                self.bytes_sent.fetch_add(res as usize, Ordering::Relaxed);
            } else {
                let errno = res.saturating_neg();
                let mut state = self.state.lock();
                if is_transient_sendmsg_errno(errno) {
                    state.transient_failed_indices.push(idx);
                } else {
                    if is_udp_unreachable_io_error(&io::Error::from_raw_os_error(errno)) {
                        state.permanent_unreachable_indices.push(idx);
                    }
                    if state.first_permanent_errno.is_none() {
                        state.first_permanent_errno = Some(errno);
                    }
                }
            }
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                let mut state = self.state.lock();
                if let Some(tx) = state.tx.take() {
                    let outcome = BatchOutcome {
                        packets_sent: self.packets_sent.load(Ordering::Relaxed),
                        bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
                        transient_failed_indices: std::mem::take(
                            &mut state.transient_failed_indices,
                        ),
                        permanent_unreachable_indices: std::mem::take(
                            &mut state.permanent_unreachable_indices,
                        ),
                        first_permanent_errno: state.first_permanent_errno,
                    };
                    drop(state);
                    let _ = tx.send(outcome);
                }
            }
        }
    }

    struct PendingBatch {
        batch: Arc<BatchCompletion>,
        next_idx: usize,
    }

    struct InFlightSend {
        batch: Arc<BatchCompletion>,
        idx: usize,
    }

    struct IoUringHandle {
        queue: Arc<Mutex<VecDeque<PendingBatch>>>,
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
                return Ok(BatchOutcome::default());
            }
            let (batch, rx) = BatchCompletion::new(Arc::clone(socket), packets);
            {
                let mut q = self.queue.lock();
                if q.len() >= MAX_QUEUED_BATCHES {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "io_uring submission queue full",
                    ));
                }
                q.push_back(PendingBatch { batch, next_idx: 0 });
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
        queue: &Mutex<VecDeque<PendingBatch>>,
        local_queue: &mut VecDeque<PendingBatch>,
        in_flight: &mut HashMap<u64, InFlightSend, FxBuildHasher>,
        next_token: &mut u64,
    ) -> bool {
        #[cfg(feature = "monitor")]
        let mut submitted = 0u64;
        // Bound in-flight operations by ring capacity so CQEs are always reaped promptly
        // and CQ overflow cannot deadlock `submit_and_wait`.
        let has_more = loop {
            if in_flight.len() >= RING_ENTRIES as usize || ring.submission().is_full() {
                break !local_queue.is_empty() || !queue.lock().is_empty();
            }
            if local_queue.is_empty() {
                let mut q = queue.lock();
                if q.is_empty() {
                    break false;
                }
                std::mem::swap(local_queue, &mut *q);
            }

            while let Some(front) = local_queue.front_mut() {
                if in_flight.len() >= RING_ENTRIES as usize || ring.submission().is_full() {
                    #[cfg(feature = "monitor")]
                    if submitted > 0 {
                        IO_URING_OPS.fetch_add(submitted, Ordering::Relaxed);
                    }
                    return true;
                }

                let idx = front.next_idx;
                let is_last = idx + 1 >= front.batch.len;
                let fd = front.batch.fd;
                let msg_ptr = front.batch.msg_ptr(idx);
                let batch = if is_last {
                    // Move the final `Arc` out of `local_queue` without an extra refcount bump.
                    local_queue
                        .pop_front()
                        .expect("front_mut just yielded Some")
                        .batch
                } else {
                    front.next_idx += 1;
                    Arc::clone(&front.batch)
                };

                let token = *next_token;
                *next_token = next_token.wrapping_add(1);
                if *next_token == WAKE_TOKEN {
                    *next_token = 1;
                }
                let sqe = opcode::SendMsg::new(types::Fd(fd), msg_ptr)
                    .flags(libc::MSG_DONTWAIT as u32)
                    .build()
                    .user_data(token);
                in_flight.insert(token, InFlightSend { batch, idx });
                // SAFETY: `in_flight` retains `Arc<BatchCompletion>` (pinned `SendMsgBlock`
                // slice + payloads + `Arc<UdpSocket>`) until the matching CQE with `token` is
                // reaped in `reap_completions`.
                if unsafe { ring.submission().push(&sqe) }.is_err() {
                    let _ = ring.submit();
                    if unsafe { ring.submission().push(&sqe) }.is_err()
                        && let Some(failed) = in_flight.remove(&token)
                    {
                        failed.batch.complete_one(-libc::EAGAIN, failed.idx);
                        #[cfg(feature = "monitor")]
                        if submitted > 0 {
                            IO_URING_OPS.fetch_add(submitted, Ordering::Relaxed);
                        }
                        return !local_queue.is_empty() || !queue.lock().is_empty();
                    }
                }
                #[cfg(feature = "monitor")]
                {
                    submitted += 1;
                }
            }
        };
        #[cfg(feature = "monitor")]
        if submitted > 0 {
            IO_URING_OPS.fetch_add(submitted, Ordering::Relaxed);
        }
        has_more
    }

    fn reap_completions(
        ring: &mut IoUring,
        efd: RawFd,
        in_flight: &mut HashMap<u64, InFlightSend, FxBuildHasher>,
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
                pending.batch.complete_one(cqe.result(), pending.idx);
            }
        }
        reaped
    }

    /// Enforces safe drop order on unwind: `ring` is declared first so the kernel `io_uring`
    /// instance is closed BEFORE `in_flight` releases the pinned `SendMsgBlock`s and `Bytes`
    /// referenced by any still-pending SQEs.
    struct DriverState {
        ring: IoUring,
        in_flight: HashMap<u64, InFlightSend, FxBuildHasher>,
    }

    fn driver_loop(
        ring: IoUring,
        event_fd: Arc<OwnedFd>,
        queue: Arc<Mutex<VecDeque<PendingBatch>>>,
    ) {
        let efd = event_fd.as_raw_fd();
        let mut next_token: u64 = 1;
        let mut local_queue: VecDeque<PendingBatch> = VecDeque::with_capacity(64);
        let mut state = DriverState {
            ring,
            in_flight: HashMap::with_capacity_and_hasher(256, FxBuildHasher),
        };
        let mut poll_armed = false;

        loop {
            arm_wakeup_poll(&mut state.ring, efd, &mut poll_armed);
            let has_more_queued = drain_queue_to_sq(
                &mut state.ring,
                &queue,
                &mut local_queue,
                &mut state.in_flight,
                &mut next_token,
            );
            // Wait for at least 1 CQE when nothing else can be submitted right now (queue empty or
            // `in_flight` at ring capacity) so saturation never busy-spins at 100% CPU.
            let submit_res = if has_more_queued && state.in_flight.len() < RING_ENTRIES as usize {
                state.ring.submit()
            } else {
                state.ring.submit_and_wait(1)
            };

            // Always reap CQEs even if `submit`/`submit_and_wait` returned EBUSY or EINTR so
            // a full CQ can drain immediately rather than deadlocking the driver thread.
            let reaped =
                reap_completions(&mut state.ring, efd, &mut state.in_flight, &mut poll_armed);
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
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
        let thread_efd = Arc::clone(&event_fd);
        let thread_queue = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("iway-io-uring".to_string())
            .spawn(move || driver_loop(ring, thread_efd, thread_queue))?;
        Ok(IoUringHandle { queue, event_fd })
    }

    pub fn ensure_engine(enabled: bool) -> bool {
        if !enabled {
            return false;
        }
        if let Some(slot) = ENGINE.get() {
            return slot.is_some();
        }
        let _init_guard = INIT_LOCK.lock();
        if let Some(slot) = ENGINE.get() {
            return slot.is_some();
        }
        match start_driver() {
            Ok(handle) => {
                let _ = ENGINE.set(Some(handle));
                info!(
                    "[io_uring] Linux io_uring data-plane engine initialized (ring_entries={})",
                    RING_ENTRIES
                );
                true
            }
            Err(err) => {
                let _ = ENGINE.set(None);
                info!(
                    "[io_uring] Unavailable ({}); using epoll + recvmmsg/sendmmsg fallback",
                    err
                );
                false
            }
        }
    }

    #[cfg(feature = "monitor")]
    pub fn stats_for(enabled: bool) -> IoUringStats {
        IoUringStats {
            enabled,
            ops_submitted: IO_URING_OPS.load(Ordering::Relaxed),
            splice_bytes: crate::net::relay::splice_bytes_total(),
        }
    }

    /// Sends a batch of UDP datagrams using the `io_uring` `IORING_OP_SENDMSG` engine when
    /// enabled for this instance and batch size >= 2, retrying only transient failures via
    /// `sendmmsg(2)` and reporting exact partial progress for accounting and fallback retries.
    pub async fn send_udp_batch_owned_with(
        socket: &Arc<UdpSocket>,
        packets: &[(SocketAddr, Bytes)],
        use_io_uring: bool,
    ) -> OwnedBatchSendOutcome {
        if use_io_uring
            && packets.len() >= 2
            && let Some(Some(engine)) = ENGINE.get()
            && let Ok(outcome) = engine.send_batch(socket, packets).await
        {
            let mut packets_sent = outcome.packets_sent;
            let mut bytes_sent = outcome.bytes_sent;
            let mut unreachable_indices = outcome.permanent_unreachable_indices;
            unreachable_indices.sort_unstable();
            let mut failed_indices = Vec::new();
            let mut error = outcome
                .first_permanent_errno
                .map(io::Error::from_raw_os_error);

            if !outcome.transient_failed_indices.is_empty() {
                // Restore original submission order before retrying via `sendmmsg` so
                // out-of-order concurrent CQEs cannot reorder datagrams.
                let mut transient_indices = outcome.transient_failed_indices;
                transient_indices.sort_unstable();
                let mut retry_indices = Vec::with_capacity(transient_indices.len());
                let mut retry_slices = Vec::with_capacity(transient_indices.len());
                for idx in transient_indices {
                    if let Some((addr, payload)) = packets.get(idx) {
                        retry_indices.push(idx);
                        retry_slices.push((*addr, payload.as_ref()));
                    }
                }
                if !retry_slices.is_empty() {
                    let retry =
                        crate::net::udp_batch::send_batch_partial(socket, &retry_slices).await;
                    packets_sent += retry.packets_sent;
                    bytes_sent += retry.bytes_sent;
                    for action in retry.plan_retries(retry_slices.len()) {
                        match action {
                            BatchRetryAction::RetryAlternateFamily(rel) => {
                                unreachable_indices.push(retry_indices[rel]);
                            }
                            BatchRetryAction::RetryPrimary(rel) => {
                                failed_indices.push(retry_indices[rel]);
                            }
                        }
                    }
                    if let Some(retry_err) = retry.error
                        && error.is_none()
                    {
                        error = Some(retry_err);
                    }
                }
            }
            return OwnedBatchSendOutcome {
                packets_sent,
                bytes_sent,
                unreachable_indices,
                failed_indices,
                error,
            };
        }
        send_owned_via_udp_batch(socket, packets).await
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    #[cfg(feature = "monitor")]
    use super::IoUringStats;
    use super::{OwnedBatchSendOutcome, send_owned_via_udp_batch};
    use bytes::Bytes;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;

    #[inline]
    pub fn ensure_engine(_enabled: bool) -> bool {
        false
    }

    #[cfg(feature = "monitor")]
    #[inline]
    pub fn stats_for(_enabled: bool) -> IoUringStats {
        IoUringStats::default()
    }

    pub async fn send_udp_batch_owned_with(
        socket: &Arc<UdpSocket>,
        packets: &[(SocketAddr, Bytes)],
        _use_io_uring: bool,
    ) -> OwnedBatchSendOutcome {
        send_owned_via_udp_batch(socket, packets).await
    }
}

/// Ensures the Linux `io_uring` data-plane engine is initialized when `enabled` is true without
/// mutating enablement for other `ServerManager` instances.
pub fn ensure_engine(enabled: bool) -> bool {
    imp::ensure_engine(enabled)
}

/// Returns runtime `io_uring` and zero-copy splice observability counters for an instance.
#[cfg(feature = "monitor")]
pub fn stats_for(enabled: bool) -> IoUringStats {
    imp::stats_for(enabled)
}

/// Sends a batch of owned UDP datagrams via `io_uring` `IORING_OP_SENDMSG` on Linux (when
/// `use_io_uring` is true and batch size >= 2) or `sendmmsg` / `try_send_to` fallback otherwise.
pub async fn send_udp_batch_owned_with(
    socket: &Arc<UdpSocket>,
    packets: &[(SocketAddr, Bytes)],
    use_io_uring: bool,
) -> OwnedBatchSendOutcome {
    imp::send_udp_batch_owned_with(socket, packets, use_io_uring).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_udp_batch_owned_with_delivers_all_datagrams_with_or_without_io_uring() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = receiver.local_addr().unwrap();
        let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let enabled = ensure_engine(true);
        let packets: Vec<(SocketAddr, Bytes)> = (0..8u8)
            .map(|i| (recv_addr, Bytes::from(vec![0x40 + i; 32])))
            .collect();

        let outcome = send_udp_batch_owned_with(&sender, &packets, enabled).await;
        assert!(outcome.error.is_none());
        assert!(outcome.failed_indices.is_empty());
        assert_eq!(outcome.packets_sent, 8);
        assert_eq!(outcome.bytes_sent, 8 * 32);

        let mut buf = [0u8; 64];
        let mut received = 0usize;
        for _ in 0..8 {
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                receiver.recv_from(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(n, 32);
            received += 1;
        }
        assert_eq!(received, 8);
    }
}
