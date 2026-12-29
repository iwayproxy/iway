use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{Semaphore, watch};
use tracing::debug;

use crate::common::FxBuildHasher;
use crate::config::UdpSessionConfig;
use crate::metrics::{ClientEventKind, IncomingConnEntry, UserConnGuard, UserStats};
use crate::processor::tuic::{
    notifier::{AuthWaitResult, OneShotNotifier},
    session::{UdpSession, UdpSessionMap},
};
use crate::runtime::AppContext;

#[derive(Debug, Clone, Copy)]
pub(crate) struct UdpSessionSettings {
    pub max_reassembly_bytes: usize,
    pub session_timeout: Duration,
    pub socket_timeout: Duration,
    pub max_sessions: usize,
}

impl UdpSessionSettings {
    pub(crate) fn from_config(cfg: &UdpSessionConfig) -> Self {
        Self {
            max_reassembly_bytes: cfg.max_reassembly_bytes_per_session(),
            session_timeout: cfg.session_timeout(),
            socket_timeout: cfg.socket_timeout(),
            max_sessions: cfg.max_sessions(),
        }
    }
}

pub(crate) struct RuntimeContext {
    notifier: OneShotNotifier,
    udp_sessions: Arc<UdpSessionMap>,
    udp: UdpSessionSettings,
    global_udp_sessions: Option<Arc<Semaphore>>,
    task_slots: Arc<Semaphore>,
    app: Option<Arc<AppContext>>,
    incoming: Option<Arc<IncomingConnEntry>>,
    user: OnceLock<UserConnGuard>,
    is_admin: AtomicBool,
    handshake_done: Option<watch::Receiver<Option<bool>>>,
    handshake_meta: Option<Arc<str>>,
    auth_claimed: AtomicBool,
    auth_recorded: AtomicBool,
    session_gate: Mutex<()>,
}

impl RuntimeContext {
    pub(crate) fn new(
        notifier: OneShotNotifier,
        udp: UdpSessionSettings,
        max_tasks_per_connection: usize,
        app: Option<Arc<AppContext>>,
        incoming: Option<Arc<IncomingConnEntry>>,
    ) -> Self {
        Self {
            notifier,
            // Per-connection UDP associations are small (typically 0–4); 4 FxHash shards
            // cut per-connection memory ~16x vs DashMap::new()'s 64 SipHash shards.
            udp_sessions: Arc::new(DashMap::with_hasher_and_shard_amount(FxBuildHasher, 4)),
            udp,
            global_udp_sessions: None,
            task_slots: Arc::new(Semaphore::new(max_tasks_per_connection.max(1))),
            app,
            incoming,
            user: OnceLock::new(),
            is_admin: AtomicBool::new(false),
            handshake_done: None,
            handshake_meta: None,
            auth_claimed: AtomicBool::new(false),
            auth_recorded: AtomicBool::new(false),
            session_gate: Mutex::new(()),
        }
    }

    pub(crate) fn with_global_udp_sessions(mut self, slots: Arc<Semaphore>) -> Self {
        self.global_udp_sessions = Some(slots);
        self
    }

    pub(crate) fn socket_timeout(&self) -> Duration {
        self.udp.socket_timeout
    }

    pub fn with_handshake_done(mut self, rx: watch::Receiver<Option<bool>>) -> Self {
        self.handshake_done = Some(rx);
        self
    }

    pub fn with_handshake_meta(mut self, meta: Option<String>) -> Self {
        self.handshake_meta = meta.map(Arc::from);
        self
    }

    pub fn handshake_meta(&self) -> Option<&str> {
        self.handshake_meta.as_deref()
    }

    pub fn set_user_guard(&self, guard: UserConnGuard) {
        let _ = self.user.set(guard);
    }

    pub fn set_admin(&self, admin: bool) {
        self.is_admin.store(admin, Ordering::Release);
    }

    /// Returns whether the authenticated TUIC user on this connection has admin privileges
    /// (live-synced with `UserStats::is_tuic_admin` across `SIGHUP` hot-reloads, isolated
    /// from any `[[trojan.users]]` entry sharing the same UUID).
    #[inline(always)]
    pub fn allow_local(&self) -> bool {
        if let Some(guard) = self.user.get() {
            return guard.stats().is_tuic_admin();
        }
        self.is_admin.load(Ordering::Acquire)
    }

    /// Claims the one-shot right to complete successful authentication for this connection,
    /// preventing duplicate/concurrent valid `Authenticate` streams from double-acquiring
    /// `UserConnGuard` (which would self-evict `max_connections = 1` users) or inflating stats.
    pub fn claim_auth_success(&self) -> bool {
        !self.auth_claimed.swap(true, Ordering::AcqRel)
    }

    pub fn user_stats(&self) -> Option<Arc<UserStats>> {
        self.user.get().map(|g| Arc::clone(g.stats()))
    }

    pub fn auth_timeout(&self) -> Duration {
        self.notifier.timeout_duration()
    }

    /// Waits for the 1-RTT QUIC/TLS handshake to complete (required before TLS keying
    /// material export on 0-RTT connections). Returns `true` if the handshake succeeded.
    pub async fn wait_for_handshake(&self) -> bool {
        let Some(rx) = &self.handshake_done else {
            return true;
        };
        let mut rx = rx.clone();
        let _ = rx.wait_for(|v| v.is_some()).await;
        rx.borrow().unwrap_or(false)
    }

    /// Waits for TUIC authentication, returning `None` if `connection` closes first.
    pub async fn wait_for_auth_or_closed(
        &self,
        connection: &quinn::Connection,
    ) -> Option<AuthWaitResult> {
        tokio::select! {
            biased;
            _ = connection.closed() => None,
            res = self.wait_for_auth() => Some(res),
        }
    }

    /// Waits for the 1-RTT QUIC/TLS handshake and then for TUIC authentication, aborting
    /// cleanly with `None` if the connection closes or the handshake fails.
    pub async fn wait_for_handshake_and_auth(
        &self,
        connection: &quinn::Connection,
    ) -> Option<AuthWaitResult> {
        // Fast path: authentication can only succeed after `wait_for_handshake()` completes,
        // so already-authenticated connections skip `connection.closed()` (2 `conn.state.lock()`
        // acquisitions) and `watch::Receiver::clone()`.
        if self.is_authenticated() {
            return Some(AuthWaitResult::Authenticated);
        }
        let handshake_ok = tokio::select! {
            biased;
            _ = connection.closed() => return None,
            ok = self.wait_for_handshake() => ok,
        };
        if !handshake_ok {
            return None;
        }
        self.wait_for_auth_or_closed(connection).await
    }

    /// Marks authentication failed, records the failure event once (appending `handshake_meta`
    /// when present), and closes `connection` with `close_reason`.
    pub(crate) async fn fail_auth_once(
        &self,
        connection: &quinn::Connection,
        app: &AppContext,
        kind: ClientEventKind,
        count_auth_failure: bool,
        detail: String,
        close_reason: &[u8],
    ) {
        self.auth_done(false).await;
        if self.mark_auth_recorded() {
            if count_auth_failure {
                app.metrics()
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
            }
            let full_detail = match self.handshake_meta() {
                Some(meta) => format!("{detail} [{meta}]"),
                None => detail,
            };
            app.record_client_event("TUIC v5", kind, connection.remote_address(), full_detail);
        }
        connection.close(0u32.into(), close_reason);
    }

    pub fn incoming(&self) -> Option<Arc<IncomingConnEntry>> {
        self.incoming.clone()
    }

    pub fn app(&self) -> Option<&Arc<AppContext>> {
        self.app.as_ref()
    }

    /// Returns `true` on the first call so authentication outcome events are recorded once.
    pub fn mark_auth_recorded(&self) -> bool {
        !self.auth_recorded.swap(true, Ordering::AcqRel)
    }

    pub fn task_slots(&self) -> Arc<Semaphore> {
        Arc::clone(&self.task_slots)
    }

    pub async fn auth_done(&self, result: bool) -> bool {
        self.notifier.notify(result)
    }

    pub async fn wait_for_auth(&self) -> AuthWaitResult {
        self.notifier.wait().await
    }

    pub fn is_authenticated(&self) -> bool {
        self.notifier.is_authenticated()
    }

    pub fn is_auth_resolved(&self) -> bool {
        self.notifier.is_resolved()
    }

    pub fn get_session(&self, associate_id: u16) -> anyhow::Result<UdpSession> {
        if let Some(session) = self.udp_sessions.get(&associate_id)
            && session.touch_if_active(Instant::now(), self.udp.session_timeout)
        {
            return Ok(session.clone());
        }

        let _gate = self.session_gate.lock();
        let now = Instant::now();
        let existing_session = self.udp_sessions.get(&associate_id).map(|session| {
            (
                session.clone(),
                session.touch_if_active(now, self.udp.session_timeout),
            )
        });
        match existing_session {
            Some((session, true)) => return Ok(session),
            Some((session, false)) => {
                session.close();
                self.udp_sessions.remove(&associate_id);
            }
            None => {}
        }

        // Reap expired sessions (including uninitialized fragment-only sessions that never
        // spawned a recv loop) whenever the table grows beyond a small floor or hits its cap.
        const MAX_UNINITIALIZED_UDP_SESSIONS: usize = 32;
        let session_count = self.udp_sessions.len();
        let uninitialized_count = || {
            self.udp_sessions
                .iter()
                .filter(|entry| !entry.value().has_sockets())
                .count()
        };
        if session_count >= self.udp.max_sessions
            || session_count >= 16
            || uninitialized_count() >= MAX_UNINITIALIZED_UDP_SESSIONS
        {
            self.udp_sessions.retain(|_, session| {
                if session.is_expired(now, self.udp.session_timeout) {
                    session.close();
                    false
                } else {
                    session.expire_fragments(now);
                    true
                }
            });
        }

        if self.udp_sessions.len() >= self.udp.max_sessions {
            debug!(
                associate_id,
                max_sessions = self.udp.max_sessions,
                "TUIC UDP association session limit reached"
            );
            anyhow::bail!("TUIC UDP association session limit reached");
        }

        if uninitialized_count() >= MAX_UNINITIALIZED_UDP_SESSIONS {
            debug!(
                associate_id,
                max_uninitialized = MAX_UNINITIALIZED_UDP_SESSIONS,
                "TUIC uninitialized fragment-only UDP session limit reached"
            );
            anyhow::bail!("TUIC uninitialized UDP session limit reached");
        }

        let mut session = UdpSession::with_metrics(
            self.udp.max_reassembly_bytes,
            self.udp.session_timeout,
            self.udp.socket_timeout,
            self.app.as_ref().map(|a| Arc::clone(a.metrics())),
            associate_id,
            self.incoming.clone(),
        )
        .with_user(self.user_stats())
        .with_outbound_bind(self.app.as_ref().map(|a| a.outbound_bind()))
        .with_registry(Arc::downgrade(&self.udp_sessions));
        if let Some(slots) = &self.global_udp_sessions {
            session = session.with_global_semaphore(Arc::clone(slots));
        }
        self.udp_sessions.insert(associate_id, session.clone());
        Ok(session)
    }

    /// Reaps expired UDP sessions (including uninitialized fragment-only sessions that never
    /// spawned a recv loop) and expires stale reassembly fragments on active sessions.
    pub fn reap_expired_sessions(&self) {
        if self.udp_sessions.is_empty() {
            return;
        }
        let _gate = self.session_gate.lock();
        let now = Instant::now();
        self.udp_sessions.retain(|_, session| {
            if session.is_expired(now, self.udp.session_timeout) {
                session.close();
                false
            } else {
                session.expire_fragments(now);
                true
            }
        });
    }

    pub fn remove_session(&self, associate_id: u16) {
        let r = {
            let _gate = self.session_gate.lock();
            self.udp_sessions.remove(&associate_id)
        };
        match r {
            Some((_associate_id, session)) => {
                session.close();
                debug!("Removed UDP session with associate_id: {}", associate_id);
            }
            None => {
                debug!(
                    "Failed to remove session: no such associate_id: {}",
                    associate_id
                );
            }
        }
    }

    pub fn close_all_sessions(&self) {
        let _gate = self.session_gate.lock();
        for entry in self.udp_sessions.iter() {
            let session = entry.value();
            session.close();
            for handle in session.take_recv_tasks() {
                handle.abort();
            }
        }
        self.udp_sessions.clear();
    }

    /// Closes all UDP sessions and awaits their tracked `run_udp_recv_loop` tasks (with a
    /// bounded abort fallback) before the connection task releases its permit.
    pub(crate) async fn close_all_sessions_async(&self) {
        let mut handles = {
            let _gate = self.session_gate.lock();
            let mut all_handles = Vec::new();
            for entry in self.udp_sessions.iter() {
                let session = entry.value();
                session.close();
                all_handles.extend(session.take_recv_tasks());
            }
            self.udp_sessions.clear();
            all_handles
        };
        if handles.is_empty() {
            return;
        }
        let drain_ok = tokio::time::timeout(Duration::from_secs(2), async {
            for handle in &mut handles {
                let _ = handle.await;
            }
        })
        .await
        .is_ok();
        if !drain_ok {
            // Explicitly abort any recv loop still blocked (e.g. inside sleep/IO) so no
            // detached task leaks `UdpSocket`, `Connection`, or metrics guards past timeout.
            for handle in &handles {
                handle.abort();
            }
            for handle in handles {
                let _ = handle.await;
            }
        }
    }
}

impl Drop for RuntimeContext {
    fn drop(&mut self) {
        self.close_all_sessions();
    }
}

/// Managed `JoinSet` for per-connection TUIC tasks that logs task errors, reaps finished
/// tasks while acquiring permits, and aborts/drains cleanly on connection close.
pub(crate) struct TaskGroup {
    label: &'static str,
    set: tokio::task::JoinSet<anyhow::Result<()>>,
}

impl TaskGroup {
    pub(crate) fn new(label: &'static str) -> Self {
        Self {
            label,
            set: tokio::task::JoinSet::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub(crate) fn spawn<F>(&mut self, task: F)
    where
        F: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.set.spawn(task);
    }

    pub(crate) fn log_result(
        &self,
        result: std::result::Result<anyhow::Result<()>, tokio::task::JoinError>,
    ) {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => debug!("{} failed: {error}", self.label),
            Err(error) => debug!("{} task failed: {error}", self.label),
        }
    }

    pub(crate) fn reap_ready(&mut self) {
        while let Some(result) = self.set.try_join_next() {
            self.log_result(result);
        }
    }

    pub(crate) async fn join_next(
        &mut self,
    ) -> Option<std::result::Result<anyhow::Result<()>, tokio::task::JoinError>> {
        self.set.join_next().await
    }

    pub(crate) async fn abort_and_drain(&mut self) {
        self.set.abort_all();
        while self.set.join_next().await.is_some() {}
    }

    /// Acquires one permit from `sem` while reaping completed tasks and exiting with `Ok(None)`
    /// if `connection` closes.
    pub(crate) async fn acquire_one_permit(
        &mut self,
        connection: &quinn::Connection,
        sem: &Arc<Semaphore>,
    ) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        loop {
            tokio::select! {
                biased;
                _ = connection.closed() => return Ok(None),
                Some(result) = self.set.join_next(), if !self.set.is_empty() => {
                    self.log_result(result);
                }
                permit = Arc::clone(sem).acquire_owned() => return Ok(Some(permit?)),
            }
        }
    }

    /// Acquires both a global task permit and a per-connection task permit without ever holding
    /// one semaphore across a blocking wait on the other (preventing deadlock).
    pub(crate) async fn acquire_connection_permits(
        &mut self,
        connection: &quinn::Connection,
        global_slots: &Arc<Semaphore>,
        conn_slots: &Arc<Semaphore>,
    ) -> anyhow::Result<
        Option<(
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        )>,
    > {
        loop {
            let Some(global_permit) = self.acquire_one_permit(connection, global_slots).await?
            else {
                return Ok(None);
            };
            if let Ok(conn_permit) = Arc::clone(conn_slots).try_acquire_owned() {
                return Ok(Some((conn_permit, global_permit)));
            }
            // Release global permit before awaiting per-connection slot so we never
            // hold one semaphore across a blocking wait on another.
            drop(global_permit);
            let Some(conn_permit) = self.acquire_one_permit(connection, conn_slots).await? else {
                return Ok(None);
            };
            if let Ok(global_permit) = Arc::clone(global_slots).try_acquire_owned() {
                return Ok(Some((conn_permit, global_permit)));
            }
            drop(conn_permit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(timeout: Duration, max_sessions: usize) -> RuntimeContext {
        RuntimeContext::new(
            OneShotNotifier::default(),
            UdpSessionSettings {
                max_reassembly_bytes: 1024,
                session_timeout: timeout,
                socket_timeout: Duration::from_secs(3),
                max_sessions,
            },
            crate::config::DEFAULT_MAX_TASKS_PER_CONNECTION,
            None,
            None,
        )
    }

    #[test]
    fn rejects_new_associations_when_limit_is_reached() {
        let context = context(Duration::from_secs(30), 1);

        assert!(context.get_session(1).is_ok());
        assert!(context.get_session(2).is_err());
        assert!(context.get_session(1).is_ok());
    }

    #[tokio::test]
    async fn reclaims_idle_associations_before_admitting_new_ones() {
        let context = context(Duration::from_millis(1), 1);

        assert!(context.get_session(1).is_ok());
        tokio::time::sleep(Duration::from_millis(5)).await;

        assert!(context.get_session(2).is_ok());
        assert_eq!(context.udp_sessions.len(), 1);
        assert!(context.udp_sessions.contains_key(&2));
    }

    #[test]
    fn enforces_global_udp_session_limit_and_releases_on_close() {
        let global = Arc::new(Semaphore::new(2));
        let ctx_a =
            context(Duration::from_secs(30), 64).with_global_udp_sessions(Arc::clone(&global));
        let ctx_b =
            context(Duration::from_secs(30), 64).with_global_udp_sessions(Arc::clone(&global));

        // Uninitialized fragment-only sessions do NOT consume global UDP socket slots,
        // and are strictly capped per connection at 32.
        for id in 0..32u16 {
            assert!(ctx_a.get_session(id).is_ok());
        }
        assert!(ctx_a.get_session(32).is_err());
        assert_eq!(global.available_permits(), 2);
        ctx_a.close_all_sessions();

        // Once sessions actually bind sockets (`try_acquire_global_permit`), the global limit
        // of 2 is enforced across connections and released immediately on close.
        let s_a1 = ctx_a.get_session(1).unwrap();
        let s_b1 = ctx_b.get_session(1).unwrap();
        let s_b2 = ctx_b.get_session(2).unwrap();
        assert!(s_a1.try_acquire_global_permit().is_ok());
        assert!(s_b1.try_acquire_global_permit().is_ok());
        assert!(s_b2.try_acquire_global_permit().is_err());

        ctx_a.close_all_sessions();
        assert!(s_b2.try_acquire_global_permit().is_ok());
    }
}
