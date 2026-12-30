use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use dashmap::DashMap;
use parking_lot::RwLock;
use serde::Serialize;

use crate::common::{FxBuildHasher, coarse_elapsed_ms, coarse_elapsed_secs, coarse_now_ns};

use super::{
    MAX_SNAPSHOT_CONNECTIONS, MAX_TRACKED_CLIENTS, RECENT_CLOSED_CAPACITY, ServerMetrics,
    push_bounded_front, truncate_detail,
};

const STATE_CONNECTING: u8 = 0;
const STATE_RELAYING: u8 = 1;
const STATE_ACTIVE: u8 = 2;
const STATE_HANDSHAKING: u8 = 3;
const STATE_AUTHENTICATING: u8 = 4;
const STATE_FAILED: u8 = 5;
const STATE_CUSTOM: u8 = 6;

#[inline(always)]
fn encode_conn_state(s: &str) -> u8 {
    match s {
        "Connecting" => STATE_CONNECTING,
        "Relaying" => STATE_RELAYING,
        "Active" => STATE_ACTIVE,
        "Handshaking" => STATE_HANDSHAKING,
        "Authenticating" => STATE_AUTHENTICATING,
        "Failed" => STATE_FAILED,
        _ => STATE_CUSTOM,
    }
}

#[inline(always)]
fn decode_conn_state(code: u8) -> Option<&'static str> {
    match code {
        STATE_CONNECTING => Some("Connecting"),
        STATE_RELAYING => Some("Relaying"),
        STATE_ACTIVE => Some("Active"),
        STATE_HANDSHAKING => Some("Handshaking"),
        STATE_AUTHENTICATING => Some("Authenticating"),
        STATE_FAILED => Some("Failed"),
        _ => None,
    }
}

#[inline(always)]
fn pack_resolved_v4(addr: SocketAddr) -> u64 {
    match addr {
        SocketAddr::V4(v4) => {
            (1u64 << 48) | (u64::from(u32::from(*v4.ip())) << 16) | u64::from(v4.port())
        }
        SocketAddr::V6(_) => 0,
    }
}

#[inline(always)]
fn unpack_resolved_v4(packed: u64) -> Option<SocketAddr> {
    if packed == 0 {
        return None;
    }
    let ip = Ipv4Addr::from((packed >> 16) as u32);
    let port = packed as u16;
    Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

const DEC_DIGITS_LUT: &[u8; 200] = b"0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline(always)]
fn format_u8_into(buf: &mut [u8], pos: &mut usize, n: u8) {
    if n >= 100 {
        let hundreds = n / 100;
        let rem = (n - hundreds * 100) as usize * 2;
        buf[*pos] = b'0' + hundreds;
        buf[*pos + 1] = DEC_DIGITS_LUT[rem];
        buf[*pos + 2] = DEC_DIGITS_LUT[rem + 1];
        *pos += 3;
    } else if n >= 10 {
        let idx = (n as usize) * 2;
        buf[*pos] = DEC_DIGITS_LUT[idx];
        buf[*pos + 1] = DEC_DIGITS_LUT[idx + 1];
        *pos += 2;
    } else {
        buf[*pos] = b'0' + n;
        *pos += 1;
    }
}

#[inline(always)]
fn format_u16_into(buf: &mut [u8], pos: &mut usize, n: u16) {
    if n < 100 {
        format_u8_into(buf, pos, n as u8);
        return;
    }
    if n < 10_000 {
        let hi = (n / 100) as u8;
        let lo = (n % 100) as usize * 2;
        format_u8_into(buf, pos, hi);
        buf[*pos] = DEC_DIGITS_LUT[lo];
        buf[*pos + 1] = DEC_DIGITS_LUT[lo + 1];
        *pos += 2;
        return;
    }
    let top = (n / 10_000) as u8;
    let rem = n - u16::from(top) * 10_000;
    let mid = (rem / 100) as usize * 2;
    let lo = (rem % 100) as usize * 2;
    buf[*pos] = b'0' + top;
    buf[*pos + 1] = DEC_DIGITS_LUT[mid];
    buf[*pos + 2] = DEC_DIGITS_LUT[mid + 1];
    buf[*pos + 3] = DEC_DIGITS_LUT[lo];
    buf[*pos + 4] = DEC_DIGITS_LUT[lo + 1];
    *pos += 5;
}

#[inline]
fn format_socket_addr_fast(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => {
            let octets = v4.ip().octets();
            let mut buf = [0u8; 22];
            let mut pos = 0usize;
            format_u8_into(&mut buf, &mut pos, octets[0]);
            buf[pos] = b'.';
            pos += 1;
            format_u8_into(&mut buf, &mut pos, octets[1]);
            buf[pos] = b'.';
            pos += 1;
            format_u8_into(&mut buf, &mut pos, octets[2]);
            buf[pos] = b'.';
            pos += 1;
            format_u8_into(&mut buf, &mut pos, octets[3]);
            buf[pos] = b':';
            pos += 1;
            format_u16_into(&mut buf, &mut pos, v4.port());
            std::str::from_utf8(&buf[..pos])
                .unwrap_or_default()
                .to_owned()
        }
        SocketAddr::V6(_) => addr.to_string(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IncomingConnectionSnapshot {
    pub id: u64,
    pub protocol: &'static str,
    #[serde(serialize_with = "super::serialize_arc_str")]
    pub peer_addr: Arc<str>,
    pub state: Cow<'static, str>,
    pub active_streams: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutgoingConnectionSnapshot {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    #[serde(serialize_with = "super::serialize_arc_str")]
    pub client_addr: Arc<str>,
    pub target: Cow<'static, str>,
    pub resolved_addr: Option<String>,
    pub state: Cow<'static, str>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClosedConnectionSnapshot {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    #[serde(serialize_with = "super::serialize_arc_str")]
    pub client_addr: Arc<str>,
    pub target: Cow<'static, str>,
    pub resolved_addr: Option<String>,
    pub outcome: Cow<'static, str>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: u64,
    pub closed_uptime_secs: u64,
}

#[derive(Clone)]
pub(super) struct ClosedConnectionRecord {
    pub(super) id: u64,
    /// Monotonic sequence number assigned when the connection closes (not when it opens)
    /// so rolling-upgrade drain deltas never miss long-lived connections with older open IDs.
    #[cfg(feature = "monitor")]
    pub(super) close_seq: u64,
    incoming_id: Option<u64>,
    protocol: &'static str,
    client_addr: Arc<str>,
    target: Cow<'static, str>,
    resolved_addr: Option<SocketAddr>,
    failure_reason: Option<String>,
    bytes_tx: u64,
    bytes_rx: u64,
    duration_ms: u64,
    closed_uptime_secs: u64,
}

impl ClosedConnectionRecord {
    #[cfg(feature = "monitor")]
    pub(super) fn to_handoff(&self) -> super::handoff::ClosedConnHandoff {
        super::handoff::ClosedConnHandoff {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol.to_string(),
            client_addr: self.client_addr.to_string(),
            target: self.target.clone().into_owned(),
            resolved_addr: self.resolved_addr,
            failure_reason: self.failure_reason.clone(),
            bytes_tx: self.bytes_tx,
            bytes_rx: self.bytes_rx,
            duration_ms: self.duration_ms,
            closed_uptime_secs: self.closed_uptime_secs,
        }
    }

    #[cfg(feature = "monitor")]
    pub(super) fn from_handoff(h: super::handoff::ClosedConnHandoff) -> Self {
        Self {
            id: h.id,
            close_seq: 0,
            incoming_id: h.incoming_id,
            protocol: super::handoff::intern_protocol(&h.protocol),
            client_addr: Arc::from(h.client_addr),
            target: Cow::Owned(h.target),
            resolved_addr: h.resolved_addr,
            failure_reason: h.failure_reason,
            bytes_tx: h.bytes_tx,
            bytes_rx: h.bytes_rx,
            duration_ms: h.duration_ms,
            closed_uptime_secs: h.closed_uptime_secs,
        }
    }

    fn to_snapshot(&self) -> ClosedConnectionSnapshot {
        let outcome = match self.failure_reason.as_deref() {
            Some(reason) => Cow::Owned(format!("Failed: {reason}")),
            None => Cow::Borrowed("Closed"),
        };
        ClosedConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: Arc::clone(&self.client_addr),
            target: self.target.clone(),
            resolved_addr: self.resolved_addr.map(format_socket_addr_fast),
            outcome,
            bytes_tx: self.bytes_tx,
            bytes_rx: self.bytes_rx,
            duration_ms: self.duration_ms,
            closed_uptime_secs: self.closed_uptime_secs,
        }
    }
}

pub struct IncomingConnEntry {
    pub id: u64,
    pub protocol: &'static str,
    pub peer_ip: IpAddr,
    pub peer_addr: Arc<str>,
    started_coarse_ns: u64,
    state_code: AtomicU8,
    pub(super) state: RwLock<Cow<'static, str>>,
    pub active_streams: AtomicUsize,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

impl IncomingConnEntry {
    #[inline]
    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        let state = state.into();
        let code = encode_conn_state(state.as_ref());
        if code != STATE_CUSTOM {
            self.state_code.store(code, Ordering::Release);
            return;
        }
        *self.state.write() = state;
        self.state_code.store(STATE_CUSTOM, Ordering::Release);
    }

    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub(super) fn snapshot(&self, now_ns: u64) -> IncomingConnectionSnapshot {
        let code = self.state_code.load(Ordering::Acquire);
        let state = match decode_conn_state(code) {
            Some(s) => Cow::Borrowed(s),
            None => self.state.read().clone(),
        };
        IncomingConnectionSnapshot {
            id: self.id,
            protocol: self.protocol,
            peer_addr: Arc::clone(&self.peer_addr),
            state,
            active_streams: self.active_streams.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: coarse_elapsed_secs(self.started_coarse_ns, now_ns),
        }
    }
}

pub struct IncomingConnGuard {
    pub(super) metrics: Option<Arc<ServerMetrics>>,
    pub(super) entry: Option<Arc<IncomingConnEntry>>,
}

impl IncomingConnGuard {
    pub fn id(&self) -> u64 {
        self.entry.as_ref().map_or(0, |e| e.id)
    }

    pub fn entry(&self) -> Arc<IncomingConnEntry> {
        Arc::clone(
            self.entry.as_ref().expect(
                "IncomingConnGuard entry is only present when detailed tracking is enabled",
            ),
        )
    }

    #[inline]
    pub fn entry_opt(&self) -> Option<Arc<IncomingConnEntry>> {
        self.entry.as_ref().map(Arc::clone)
    }

    #[inline]
    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        if let Some(entry) = &self.entry {
            entry.set_state(state);
        }
    }
}

impl Drop for IncomingConnGuard {
    fn drop(&mut self) {
        let (Some(entry), Some(metrics)) = (self.entry.take(), self.metrics.as_ref()) else {
            return;
        };
        // Remove from `incoming_connections` BEFORE transferring totals into `closed_bytes_*`
        // so concurrent `snapshot_clients()` never double-counts the connection's bytes.
        metrics.incoming_connections.remove(&entry.id);
        let tx = entry.bytes_tx.load(Ordering::Relaxed);
        let rx = entry.bytes_rx.load(Ordering::Relaxed);
        if tx > 0 || rx > 0 {
            metrics.add_client_closed_bytes(entry.peer_ip, entry.protocol, tx, rx);
        }
    }
}

#[derive(Default)]
struct OutgoingConnDetail {
    target_override: Option<Cow<'static, str>>,
    resolved_v6: Option<SocketAddr>,
    custom_state: Cow<'static, str>,
    failure_reason: Option<String>,
}

pub struct OutgoingConnEntry {
    pub id: u64,
    pub incoming_id: Option<u64>,
    pub protocol: &'static str,
    pub client_addr: Arc<str>,
    initial_target: Cow<'static, str>,
    started_coarse_ns: u64,
    state_code: AtomicU8,
    resolved_v4: AtomicU64,
    /// Set only when `set_target`, IPv6 `set_resolved_addr`, custom state, or `mark_failed`
    /// populates `detail`. On 99.9% of TCP connections this stays `false`, allowing both
    /// `snapshot()` and `Drop` to skip `detail` locking completely.
    has_detail: AtomicBool,
    detail: RwLock<Option<Box<OutgoingConnDetail>>>,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

impl OutgoingConnEntry {
    #[inline]
    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[cold]
    fn with_detail_mut(&self, f: impl FnOnce(&mut OutgoingConnDetail)) {
        let mut guard = self.detail.write();
        let detail = guard.get_or_insert_with(|| Box::new(OutgoingConnDetail::default()));
        f(detail);
        self.has_detail.store(true, Ordering::Release);
    }

    pub(super) fn snapshot(&self, now_ns: u64) -> OutgoingConnectionSnapshot {
        let code = self.state_code.load(Ordering::Acquire);
        let packed_v4 = self.resolved_v4.load(Ordering::Acquire);
        let (target, resolved_addr, state) = if !self.has_detail.load(Ordering::Acquire) {
            (
                self.initial_target.clone(),
                unpack_resolved_v4(packed_v4).map(format_socket_addr_fast),
                Cow::Borrowed(decode_conn_state(code).unwrap_or("")),
            )
        } else {
            let guard = self.detail.read();
            let detail = guard.as_deref();
            let target = detail
                .and_then(|d| d.target_override.as_ref())
                .unwrap_or(&self.initial_target)
                .clone();
            let resolved_addr = unpack_resolved_v4(packed_v4)
                .or_else(|| detail.and_then(|d| d.resolved_v6))
                .map(format_socket_addr_fast);
            let state = match decode_conn_state(code) {
                Some(s) => Cow::Borrowed(s),
                None => detail
                    .map(|d| d.custom_state.clone())
                    .unwrap_or(Cow::Borrowed("")),
            };
            (target, resolved_addr, state)
        };
        OutgoingConnectionSnapshot {
            id: self.id,
            incoming_id: self.incoming_id,
            protocol: self.protocol,
            client_addr: Arc::clone(&self.client_addr),
            target,
            resolved_addr,
            state,
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            duration_secs: coarse_elapsed_secs(self.started_coarse_ns, now_ns),
        }
    }
}

pub struct OutgoingConnGuard {
    pub(super) metrics: Option<Arc<ServerMetrics>>,
    pub(super) entry: Option<Arc<OutgoingConnEntry>>,
    pub(super) parent: Option<Arc<IncomingConnEntry>>,
}

impl OutgoingConnGuard {
    #[inline(always)]
    pub fn id(&self) -> u64 {
        self.entry.as_ref().map_or(0, |e| e.id)
    }

    pub fn entry(&self) -> Arc<OutgoingConnEntry> {
        Arc::clone(
            self.entry.as_ref().expect(
                "OutgoingConnGuard entry is only present when detailed tracking is enabled",
            ),
        )
    }

    #[inline(always)]
    pub fn entry_opt(&self) -> Option<Arc<OutgoingConnEntry>> {
        self.entry.as_ref().map(Arc::clone)
    }

    #[inline(always)]
    pub fn parent(&self) -> Option<Arc<IncomingConnEntry>> {
        self.parent.as_ref().map(Arc::clone)
    }

    #[inline(always)]
    pub fn set_state(&self, state: impl Into<Cow<'static, str>>) {
        let Some(entry) = self.entry.as_ref() else {
            return;
        };
        let state = state.into();
        let code = encode_conn_state(state.as_ref());
        if code != STATE_CUSTOM {
            entry.state_code.store(code, Ordering::Release);
            return;
        }
        entry.with_detail_mut(|d| d.custom_state = state);
        entry.state_code.store(STATE_CUSTOM, Ordering::Release);
    }

    pub fn set_target(&self, target: impl Into<Cow<'static, str>>) {
        let Some(entry) = self.entry.as_ref() else {
            return;
        };
        let target = target.into();
        if !entry.has_detail.load(Ordering::Acquire)
            && entry.initial_target.as_ref() == target.as_ref()
        {
            return;
        }
        if entry.has_detail.load(Ordering::Acquire) {
            let guard = entry.detail.read();
            let current = guard
                .as_deref()
                .and_then(|d| d.target_override.as_deref())
                .unwrap_or(entry.initial_target.as_ref());
            if current == target.as_ref() {
                return;
            }
        }
        entry.with_detail_mut(|d| d.target_override = Some(target));
    }

    #[inline(always)]
    pub fn resolved_addr_matches(&self, addr: SocketAddr) -> bool {
        let Some(entry) = self.entry.as_ref() else {
            return true;
        };
        let packed = pack_resolved_v4(addr);
        if packed != 0 {
            return entry.resolved_v4.load(Ordering::Acquire) == packed;
        }
        entry.resolved_v4.load(Ordering::Acquire) == 0
            && entry.has_detail.load(Ordering::Acquire)
            && entry
                .detail
                .read()
                .as_deref()
                .is_some_and(|d| d.resolved_v6 == Some(addr))
    }

    #[inline(always)]
    pub fn set_resolved_addr(&self, addr: SocketAddr) {
        let Some(entry) = self.entry.as_ref() else {
            return;
        };
        let packed = pack_resolved_v4(addr);
        if packed != 0 {
            entry.resolved_v4.store(packed, Ordering::Release);
            return;
        }
        // Fast read-only check avoids acquiring an exclusive `RwLock::write()` on every steady-state
        // IPv6 UDP packet when the resolved target has not changed.
        if self.resolved_addr_matches(addr) {
            return;
        }
        entry.with_detail_mut(|d| d.resolved_v6 = Some(addr));
        entry.resolved_v4.store(0, Ordering::Release);
    }

    #[inline(always)]
    pub fn set_resolved_addr_and_state(
        &self,
        addr: SocketAddr,
        state: impl Into<Cow<'static, str>>,
    ) {
        let Some(entry) = self.entry.as_ref() else {
            return;
        };
        let state = state.into();
        let code = encode_conn_state(state.as_ref());
        let packed = pack_resolved_v4(addr);
        if packed != 0 && code != STATE_CUSTOM {
            entry.resolved_v4.store(packed, Ordering::Release);
            entry.state_code.store(code, Ordering::Release);
            return;
        }
        entry.with_detail_mut(|d| {
            if packed == 0 {
                d.resolved_v6 = Some(addr);
            }
            if code == STATE_CUSTOM {
                d.custom_state = state;
            }
        });
        entry.resolved_v4.store(packed, Ordering::Release);
        entry.state_code.store(code, Ordering::Release);
    }

    pub fn mark_failed(&self, reason: impl Into<String>) {
        let Some(entry) = self.entry.as_ref() else {
            return;
        };
        let msg = truncate_detail(reason.into(), 96);
        entry.with_detail_mut(|d| d.failure_reason = Some(msg));
        entry.state_code.store(STATE_FAILED, Ordering::Release);
    }

    pub fn add_tx(&self, bytes: u64) {
        if bytes > 0
            && let Some(entry) = self.entry.as_ref()
        {
            entry.add_tx(bytes);
            if let Some(parent) = &self.parent {
                parent.add_tx(bytes);
            }
        }
    }

    pub fn add_rx(&self, bytes: u64) {
        if bytes > 0
            && let Some(entry) = self.entry.as_ref()
        {
            entry.add_rx(bytes);
            if let Some(parent) = &self.parent {
                parent.add_rx(bytes);
            }
        }
    }
}

impl Drop for OutgoingConnGuard {
    fn drop(&mut self) {
        let (Some(entry), Some(metrics)) = (self.entry.take(), self.metrics.as_ref()) else {
            return;
        };
        let id = entry.id;
        metrics.outgoing_connections.remove(&id);
        if let Some(parent) = &self.parent {
            parent.active_streams.fetch_sub(1, Ordering::Relaxed);
        }

        let now_ns = coarse_now_ns();
        let packed_v4 = entry.resolved_v4.load(Ordering::Acquire);
        let has_detail = entry.has_detail.load(Ordering::Acquire);

        let record = match Arc::try_unwrap(entry) {
            Ok(mut owned) => {
                let (target, resolved_v6, failure_reason) = if !has_detail {
                    (owned.initial_target, None, None)
                } else if let Some(mut detail) = owned.detail.get_mut().take() {
                    (
                        detail
                            .target_override
                            .take()
                            .unwrap_or(owned.initial_target),
                        detail.resolved_v6,
                        detail.failure_reason.take(),
                    )
                } else {
                    (owned.initial_target, None, None)
                };
                ClosedConnectionRecord {
                    id: owned.id,
                    #[cfg(feature = "monitor")]
                    close_seq: 0,
                    incoming_id: owned.incoming_id,
                    protocol: owned.protocol,
                    client_addr: owned.client_addr,
                    target,
                    resolved_addr: unpack_resolved_v4(packed_v4).or(resolved_v6),
                    failure_reason,
                    bytes_tx: owned.bytes_tx.into_inner(),
                    bytes_rx: owned.bytes_rx.into_inner(),
                    duration_ms: coarse_elapsed_ms(owned.started_coarse_ns, now_ns),
                    closed_uptime_secs: metrics.uptime_secs_at(now_ns),
                }
            }
            Err(shared) => {
                let (target, resolved_v6, failure_reason) = if !has_detail {
                    (shared.initial_target.clone(), None, None)
                } else {
                    let mut guard = shared.detail.write();
                    if let Some(detail) = guard.as_deref_mut() {
                        (
                            detail
                                .target_override
                                .take()
                                .unwrap_or_else(|| shared.initial_target.clone()),
                            detail.resolved_v6,
                            detail.failure_reason.take(),
                        )
                    } else {
                        (shared.initial_target.clone(), None, None)
                    }
                };
                ClosedConnectionRecord {
                    id: shared.id,
                    #[cfg(feature = "monitor")]
                    close_seq: 0,
                    incoming_id: shared.incoming_id,
                    protocol: shared.protocol,
                    client_addr: Arc::clone(&shared.client_addr),
                    target,
                    resolved_addr: unpack_resolved_v4(packed_v4).or(resolved_v6),
                    failure_reason,
                    bytes_tx: shared.bytes_tx.load(Ordering::Relaxed),
                    bytes_rx: shared.bytes_rx.load(Ordering::Relaxed),
                    duration_ms: coarse_elapsed_ms(shared.started_coarse_ns, now_ns),
                    closed_uptime_secs: metrics.uptime_secs_at(now_ns),
                }
            }
        };
        metrics.push_closed_connection(record);
    }
}

/// Min-heap element ordered by smallest `id` at the top so a bounded `BinaryHeap` of size
/// `MAX_SNAPSHOT_CONNECTIONS` keeps only the newest connections without cloning all active `Arc`s.
struct MinIdEntry<E> {
    id: u64,
    entry: Arc<E>,
}

impl<E> PartialEq for MinIdEntry<E> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<E> Eq for MinIdEntry<E> {}

impl<E> PartialOrd for MinIdEntry<E> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<E> Ord for MinIdEntry<E> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.id.cmp(&self.id)
    }
}

#[inline]
fn push_top_id<E>(heap: &mut std::collections::BinaryHeap<MinIdEntry<E>>, id: u64, entry: &Arc<E>) {
    if heap.len() < MAX_SNAPSHOT_CONNECTIONS {
        heap.push(MinIdEntry {
            id,
            entry: Arc::clone(entry),
        });
    } else if let Some(min) = heap.peek()
        && id > min.id
    {
        heap.pop();
        heap.push(MinIdEntry {
            id,
            entry: Arc::clone(entry),
        });
    }
}

#[inline]
fn finish_top_heap<E, S>(
    heap: std::collections::BinaryHeap<MinIdEntry<E>>,
    to_snapshot: impl Fn(&E) -> S,
) -> Vec<S> {
    let mut entries = heap.into_vec();
    entries.sort_unstable_by_key(|item| std::cmp::Reverse(item.id));
    entries
        .into_iter()
        .map(|item| to_snapshot(&item.entry))
        .collect()
}

#[inline]
fn snapshot_top_by_id<E, S>(
    map: &DashMap<u64, Arc<E>, FxBuildHasher>,
    to_snapshot: impl Fn(&E) -> S,
) -> Vec<S> {
    let mut heap = std::collections::BinaryHeap::with_capacity(MAX_SNAPSHOT_CONNECTIONS + 1);
    for entry in map.iter() {
        push_top_id(&mut heap, *entry.key(), entry.value());
    }
    finish_top_heap(heap, to_snapshot)
}

pub(super) type ActiveBytesByIp = HashMap<IpAddr, (u64, u64), FxBuildHasher>;

pub(super) struct ConnectionsSnapshot {
    pub(super) incoming: Vec<IncomingConnectionSnapshot>,
    pub(super) outgoing: Vec<OutgoingConnectionSnapshot>,
    pub(super) recent_closed: Vec<ClosedConnectionSnapshot>,
    pub(super) active_bytes_by_ip: ActiveBytesByIp,
}

const CONN_ID_BATCH_STRIDE: u64 = 64;

#[derive(Clone, Copy)]
struct TlsConnIdBatch {
    instance_id: u64,
    id_gen: u64,
    next: u64,
    end: u64,
}

thread_local! {
    static TLS_CONN_ID_BATCH: std::cell::Cell<TlsConnIdBatch> = const {
        std::cell::Cell::new(TlsConnIdBatch {
            instance_id: 0,
            id_gen: 0,
            next: 0,
            end: 0,
        })
    };
}

impl ServerMetrics {
    /// Allocates a unique connection ID with 64x lower global atomic contention via a
    /// thread-local batch stride (while remaining strictly sequential on single-threaded runs).
    #[inline]
    fn alloc_conn_id(&self) -> u64 {
        let instance_id = self.instance_id;
        let cur_gen = self.conn_id_gen.load(Ordering::Acquire);
        TLS_CONN_ID_BATCH
            .try_with(|cell| {
                let mut batch = cell.get();
                if batch.instance_id != instance_id
                    || batch.id_gen != cur_gen
                    || batch.next >= batch.end
                {
                    let base = self
                        .next_conn_id
                        .fetch_add(CONN_ID_BATCH_STRIDE, Ordering::Relaxed);
                    batch = TlsConnIdBatch {
                        instance_id,
                        id_gen: cur_gen,
                        next: base + 1,
                        end: base + CONN_ID_BATCH_STRIDE,
                    };
                    cell.set(batch);
                    return base;
                }
                let id = batch.next;
                batch.next += 1;
                cell.set(batch);
                id
            })
            .unwrap_or_else(|_| self.next_conn_id.fetch_add(1, Ordering::Relaxed))
    }

    pub fn track_incoming(
        self: &Arc<Self>,
        protocol: &'static str,
        peer_addr: SocketAddr,
        initial_state: impl Into<Cow<'static, str>>,
    ) -> IncomingConnGuard {
        if !self.detailed_tracking_enabled() {
            return IncomingConnGuard {
                metrics: None,
                entry: None,
            };
        }
        let id = self.alloc_conn_id();
        let canonical_ip = peer_addr.ip().to_canonical();
        let canonical_addr = SocketAddr::new(canonical_ip, peer_addr.port());
        let state = initial_state.into();
        let state_code = encode_conn_state(state.as_ref());
        let custom_state = if state_code == STATE_CUSTOM {
            state
        } else {
            Cow::Borrowed("")
        };
        let entry = Arc::new(IncomingConnEntry {
            id,
            protocol,
            peer_ip: canonical_ip,
            peer_addr: Arc::from(format_socket_addr_fast(canonical_addr)),
            started_coarse_ns: coarse_now_ns(),
            state_code: AtomicU8::new(state_code),
            state: RwLock::new(custom_state),
            active_streams: AtomicUsize::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        });
        self.incoming_connections.insert(id, Arc::clone(&entry));
        IncomingConnGuard {
            metrics: Some(Arc::clone(self)),
            entry: Some(entry),
        }
    }

    /// Lazy variant of [`Self::track_outgoing`] that skips formatting/allocating `client_addr`
    /// and `target` strings (and skips `Arc<ServerMetrics>` cloning) when `detailed_tracking`
    /// is disabled (e.g. headless / `--no-default-features` / `[monitor].enabled = false`).
    #[inline]
    pub fn track_outgoing_with<F, C, T, S>(
        self: &Arc<Self>,
        protocol: &'static str,
        parent: Option<Arc<IncomingConnEntry>>,
        build: F,
    ) -> OutgoingConnGuard
    where
        F: FnOnce() -> (C, T, S),
        C: Into<Arc<str>>,
        T: Into<Cow<'static, str>>,
        S: Into<Cow<'static, str>>,
    {
        if !self.detailed_tracking_enabled() {
            return OutgoingConnGuard {
                metrics: None,
                entry: None,
                parent: None,
            };
        }
        let (client_addr, target, initial_state) = build();
        self.track_outgoing(protocol, client_addr, target, initial_state, parent)
    }

    #[inline]
    pub fn track_outgoing(
        self: &Arc<Self>,
        protocol: &'static str,
        client_addr: impl Into<Arc<str>>,
        target: impl Into<Cow<'static, str>>,
        initial_state: impl Into<Cow<'static, str>>,
        parent: Option<Arc<IncomingConnEntry>>,
    ) -> OutgoingConnGuard {
        if !self.detailed_tracking_enabled() {
            return OutgoingConnGuard {
                metrics: None,
                entry: None,
                parent: None,
            };
        }
        let id = self.alloc_conn_id();
        let incoming_id = parent.as_ref().map(|p| {
            p.active_streams.fetch_add(1, Ordering::Relaxed);
            p.id
        });
        let state = initial_state.into();
        let state_code = encode_conn_state(state.as_ref());
        let (has_detail, detail) = if state_code == STATE_CUSTOM {
            (
                true,
                Some(Box::new(OutgoingConnDetail {
                    target_override: None,
                    resolved_v6: None,
                    custom_state: state,
                    failure_reason: None,
                })),
            )
        } else {
            (false, None)
        };
        let entry = Arc::new(OutgoingConnEntry {
            id,
            incoming_id,
            protocol,
            client_addr: client_addr.into(),
            initial_target: target.into(),
            started_coarse_ns: coarse_now_ns(),
            state_code: AtomicU8::new(state_code),
            resolved_v4: AtomicU64::new(0),
            has_detail: AtomicBool::new(has_detail),
            detail: RwLock::new(detail),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        });
        self.outgoing_connections.insert(id, Arc::clone(&entry));
        OutgoingConnGuard {
            metrics: Some(Arc::clone(self)),
            entry: Some(entry),
            parent,
        }
    }

    #[inline]
    pub(super) fn push_closed_connection(
        &self,
        #[allow(unused_mut)] mut record: ClosedConnectionRecord,
    ) {
        // Drop any evicted `ClosedConnectionRecord` (and its heap strings) outside the lock.
        let evicted = {
            let mut ring = self.recent_closed.lock();
            #[cfg(feature = "monitor")]
            {
                record.close_seq = self.next_close_seq.fetch_add(1, Ordering::Relaxed);
            }
            let ev = push_bounded_front(&mut ring, RECENT_CLOSED_CAPACITY, record);
            let len = ring.len();
            if self.recent_closed_count.load(Ordering::Relaxed) != len {
                self.recent_closed_count.store(len, Ordering::Release);
            }
            ev
        };
        drop(evicted);
    }

    pub(super) fn snapshot_connections(&self, now_ns: u64) -> ConnectionsSnapshot {
        let incoming_len = self.incoming_connections.len();
        let mut active_bytes_by_ip = ActiveBytesByIp::with_capacity_and_hasher(
            incoming_len.min(MAX_TRACKED_CLIENTS),
            FxBuildHasher,
        );
        let mut incoming_heap =
            std::collections::BinaryHeap::with_capacity(MAX_SNAPSHOT_CONNECTIONS + 1);
        for entry in self.incoming_connections.iter() {
            let e = entry.value();
            let tx = e.bytes_tx.load(Ordering::Relaxed);
            let rx = e.bytes_rx.load(Ordering::Relaxed);
            if tx > 0 || rx > 0 {
                let totals = active_bytes_by_ip.entry(e.peer_ip).or_insert((0, 0));
                totals.0 = totals.0.saturating_add(tx);
                totals.1 = totals.1.saturating_add(rx);
            }
            push_top_id(&mut incoming_heap, *entry.key(), e);
        }
        let incoming = finish_top_heap(incoming_heap, |e| e.snapshot(now_ns));
        let outgoing = snapshot_top_by_id(&self.outgoing_connections, |e| e.snapshot(now_ns));

        // Copy closed records under the short lock, then format strings outside the lock so
        // closing proxy workers never block behind snapshot formatting.
        let recent_closed = if self.recent_closed_count.load(Ordering::Acquire) == 0 {
            Vec::new()
        } else {
            let records: Vec<ClosedConnectionRecord> =
                self.recent_closed.lock().iter().cloned().collect();
            records
                .iter()
                .map(ClosedConnectionRecord::to_snapshot)
                .collect()
        };
        ConnectionsSnapshot {
            incoming,
            outgoing,
            recent_closed,
            active_bytes_by_ip,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoming_and_outgoing_guards_track_active_and_recent_closed() {
        let metrics = Arc::new(ServerMetrics::new());
        let peer: SocketAddr = "192.0.2.10:51234".parse().unwrap();
        let resolved: SocketAddr = "198.51.100.20:443".parse().unwrap();

        let incoming = metrics.track_incoming("TUIC v5", peer, "Active");
        {
            let outgoing = metrics.track_outgoing(
                "TUIC TCP",
                peer.to_string(),
                "example.com:443",
                "Connecting",
                Some(incoming.entry()),
            );
            outgoing.set_resolved_addr(resolved);
            outgoing.set_state("Relaying");
            outgoing.add_tx(1024);
            outgoing.add_rx(2048);

            let snap = metrics.snapshot();
            assert_eq!(snap.incoming_connections.len(), 1);
            assert_eq!(snap.incoming_connections[0].active_streams, 1);
            assert_eq!(snap.incoming_connections[0].bytes_tx, 1024);
            assert_eq!(snap.incoming_connections[0].bytes_rx, 2048);
            assert_eq!(snap.outgoing_connections.len(), 1);
            assert_eq!(
                snap.outgoing_connections[0].resolved_addr.as_deref(),
                Some("198.51.100.20:443")
            );
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.incoming_connections[0].active_streams, 0);
        assert!(snap.outgoing_connections.is_empty());
        assert_eq!(snap.recent_closed.len(), 1);
        assert_eq!(snap.recent_closed[0].target, "example.com:443");
        assert_eq!(snap.recent_closed[0].outcome, "Closed");
        drop(incoming);
        assert!(metrics.snapshot().incoming_connections.is_empty());
    }

    #[test]
    fn mark_failed_truncates_multibyte_utf8_safely() {
        let metrics = Arc::new(ServerMetrics::new());
        {
            let outgoing = metrics.track_outgoing(
                "Trojan TCP",
                "192.0.2.1:1234",
                "example.com:443",
                "Connecting",
                None,
            );
            // 100 multi-byte UTF-8 characters would panic with byte-based truncate(93).
            outgoing.mark_failed("连接超时🚀".repeat(25));
        }

        let snap = metrics.snapshot();
        assert_eq!(snap.recent_closed.len(), 1);
        assert!(snap.recent_closed[0].outcome.starts_with("Failed: "));
        assert!(snap.recent_closed[0].outcome.ends_with("..."));

        for max_len in 0..=32 {
            for sample in [
                "",
                "a",
                "ab",
                "abc",
                "abcd",
                "🔥中文éテスト🚀",
                &"x中".repeat(20),
            ] {
                let out = truncate_detail(sample.to_string(), max_len);
                assert!(
                    out.chars().count() <= max_len,
                    "truncate_detail({sample:?}, {max_len}) -> {out:?} exceeded max_len"
                );
            }
        }
    }

    #[test]
    fn disabled_detailed_tracking_skips_connection_tables_and_bounded_top_k_keeps_newest() {
        let metrics = Arc::new(ServerMetrics::new());
        let peer: SocketAddr = "198.51.100.5:40000".parse().unwrap();

        metrics.set_detailed_tracking(false);
        metrics.record_client_connection(peer.ip(), "Trojan");
        let inc = metrics.track_incoming("Trojan", peer, "Active");
        assert!(inc.entry_opt().is_none());
        let out = metrics.track_outgoing(
            "Trojan TCP",
            Arc::from("p"),
            "example.com:443",
            "Relaying",
            None,
        );
        assert!(out.entry_opt().is_none());
        out.set_state("Closed");
        drop(out);
        drop(inc);
        let snap = metrics.snapshot();
        assert!(snap.incoming_connections.is_empty());
        assert!(snap.outgoing_connections.is_empty());
        assert!(snap.recent_closed.is_empty());
        assert!(snap.clients.is_empty());

        metrics.set_detailed_tracking(true);
        let mut guards = Vec::with_capacity(MAX_SNAPSHOT_CONNECTIONS + 50);
        for i in 0..(MAX_SNAPSHOT_CONNECTIONS + 50) {
            let p = SocketAddr::new(peer.ip(), 10_000 + i as u16);
            guards.push(metrics.track_incoming("TUIC v5", p, "Active"));
        }
        let max_id = guards.last().unwrap().id();
        let snap = metrics.snapshot();
        assert_eq!(snap.incoming_connections.len(), MAX_SNAPSHOT_CONNECTIONS);
        assert_eq!(snap.incoming_connections[0].id, max_id);
        assert_eq!(
            snap.incoming_connections.last().unwrap().id,
            max_id - (MAX_SNAPSHOT_CONNECTIONS as u64 - 1)
        );
    }
}
