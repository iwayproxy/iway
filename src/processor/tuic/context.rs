use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::{Semaphore, watch};
use tracing::{debug, warn};

use crate::config::DEFAULT_MAX_TASKS_PER_CONNECTION;
use crate::metrics::{IncomingConnEntry, ServerMetrics};
use crate::processor::tuic::{
    notifier::{AuthWaitResult, OneShotNotifier},
    session::UdpSession,
};

pub struct RuntimeContext {
    notifier: OneShotNotifier,
    udp_sessions: Arc<DashMap<u16, UdpSession>>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    socket_timeout: Duration,
    max_sessions: usize,
    task_slots: Arc<Semaphore>,
    metrics: Option<Arc<ServerMetrics>>,
    incoming: Option<Arc<IncomingConnEntry>>,
    handshake_done: Option<watch::Receiver<Option<bool>>>,
    handshake_meta: Option<Arc<str>>,
    auth_recorded: AtomicBool,
    session_gate: Mutex<()>,
}

impl RuntimeContext {
    pub fn new(
        notifier: OneShotNotifier,
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
        socket_timeout: Duration,
        max_sessions: usize,
    ) -> Self {
        Self::with_task_limit(
            notifier,
            max_reassembly_bytes,
            reassembly_timeout,
            socket_timeout,
            max_sessions,
            DEFAULT_MAX_TASKS_PER_CONNECTION,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_task_limit(
        notifier: OneShotNotifier,
        max_reassembly_bytes: usize,
        reassembly_timeout: Duration,
        socket_timeout: Duration,
        max_sessions: usize,
        max_tasks_per_connection: usize,
        metrics: Option<Arc<ServerMetrics>>,
        incoming: Option<Arc<IncomingConnEntry>>,
    ) -> Self {
        Self {
            notifier,
            udp_sessions: Arc::new(DashMap::new()),
            max_reassembly_bytes,
            reassembly_timeout,
            socket_timeout,
            max_sessions,
            task_slots: Arc::new(Semaphore::new(max_tasks_per_connection.max(1))),
            metrics,
            incoming,
            handshake_done: None,
            handshake_meta: None,
            auth_recorded: AtomicBool::new(false),
            session_gate: Mutex::new(()),
        }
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
        if let Some(done) = *rx.borrow() {
            return done;
        }
        while rx.changed().await.is_ok() {
            if let Some(done) = *rx.borrow() {
                return done;
            }
        }
        false
    }

    /// Waits for the 1-RTT QUIC/TLS handshake and then for TUIC authentication, aborting
    /// cleanly with `None` if the connection closes or the handshake fails.
    pub async fn wait_for_handshake_and_auth(
        &self,
        connection: &quinn::Connection,
    ) -> Option<AuthWaitResult> {
        let handshake_ok = tokio::select! {
            biased;
            _ = connection.closed() => return None,
            ok = self.wait_for_handshake() => ok,
        };
        if !handshake_ok {
            return None;
        }
        tokio::select! {
            biased;
            _ = connection.closed() => None,
            res = self.wait_for_auth() => Some(res),
        }
    }

    pub fn incoming(&self) -> Option<Arc<IncomingConnEntry>> {
        self.incoming.clone()
    }

    pub fn metrics(&self) -> Option<&Arc<ServerMetrics>> {
        self.metrics.as_ref()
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

    pub fn get_session(&self, associate_id: u16) -> anyhow::Result<UdpSession> {
        if let Some(session) = self.udp_sessions.get(&associate_id)
            && session.touch_if_active(Instant::now(), self.reassembly_timeout)
        {
            return Ok(session.clone());
        }

        let _gate = self.session_gate.lock();
        let now = Instant::now();
        let existing_session = self.udp_sessions.get(&associate_id).map(|session| {
            (
                session.clone(),
                session.touch_if_active(now, self.reassembly_timeout),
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
        if self.udp_sessions.len() >= self.max_sessions || self.udp_sessions.len() >= 16 {
            self.udp_sessions.retain(|_, session| {
                if session.is_expired(now, self.reassembly_timeout) {
                    session.close();
                    false
                } else {
                    true
                }
            });
        }

        if self.udp_sessions.len() >= self.max_sessions {
            warn!(
                associate_id,
                max_sessions = self.max_sessions,
                "TUIC UDP association session limit reached"
            );
            anyhow::bail!("TUIC UDP association session limit reached");
        }

        let session = UdpSession::with_metrics(
            self.max_reassembly_bytes,
            self.reassembly_timeout,
            self.socket_timeout,
            self.metrics.clone(),
            associate_id,
            self.incoming.clone(),
        )
        .with_registry(Arc::downgrade(&self.udp_sessions));
        self.udp_sessions.insert(associate_id, session.clone());
        Ok(session)
    }

    pub fn remove_session(&self, associate_id: u16) {
        let r = {
            let _gate = self.session_gate.lock();
            self.udp_sessions.remove(&associate_id)
        };
        match r {
            Some((_associate_id, session)) => {
                session.close();
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!("Removed UDP session with associate_id: {}", associate_id);
                }
            }
            None => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "Failed to remove session: no such associate_id: {}",
                        associate_id
                    );
                }
            }
        }
    }

    pub fn close_all_sessions(&self) {
        let _gate = self.session_gate.lock();
        for entry in self.udp_sessions.iter() {
            entry.value().close();
        }
        self.udp_sessions.clear();
    }
}

impl Drop for RuntimeContext {
    fn drop(&mut self) {
        self.close_all_sessions();
    }
}

#[inline]
pub(crate) fn log_join_result<T>(
    label: &str,
    result: std::result::Result<anyhow::Result<T>, tokio::task::JoinError>,
) {
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => debug!("{label} failed: {error}"),
        Err(error) => debug!("{label} task failed: {error}"),
    }
}

/// Acquires both a global task permit and a per-connection task permit without ever holding
/// one semaphore across a blocking wait on the other (preventing deadlock), while reaping
/// finished tasks in `tasks` and exiting cleanly with `Ok(None)` if `connection` closes.
pub(crate) async fn acquire_connection_permits<T: 'static>(
    connection: &quinn::Connection,
    global_slots: &Arc<Semaphore>,
    conn_slots: &Arc<Semaphore>,
    tasks: &mut tokio::task::JoinSet<anyhow::Result<T>>,
    label: &str,
) -> anyhow::Result<
    Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )>,
> {
    loop {
        let global_permit = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(None),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                log_join_result(label, result);
                continue;
            }
            permit = Arc::clone(global_slots).acquire_owned() => permit?,
        };
        match Arc::clone(conn_slots).try_acquire_owned() {
            Ok(conn_permit) => return Ok(Some((conn_permit, global_permit))),
            Err(_) => {
                // Release global permit before awaiting per-connection slot so we never
                // hold one semaphore across a blocking wait on another.
                drop(global_permit);
                tokio::select! {
                    biased;
                    _ = connection.closed() => return Ok(None),
                    Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                        log_join_result(label, result);
                    }
                    permit = conn_slots.acquire() => {
                        if permit.is_err() {
                            return Ok(None);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(timeout: Duration, max_sessions: usize) -> RuntimeContext {
        RuntimeContext::new(
            OneShotNotifier::default(),
            1024,
            timeout,
            Duration::from_secs(3),
            max_sessions,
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
}
