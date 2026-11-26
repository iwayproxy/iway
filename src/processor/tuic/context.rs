use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tracing::{debug, warn};

use crate::processor::tuic::{notifier::OneShotNotifier, session::UdpSession};

pub struct RuntimeContext {
    notifier: OneShotNotifier,
    udp_sessions: Arc<DashMap<u16, UdpSession>>,
    max_reassembly_bytes: usize,
    reassembly_timeout: Duration,
    socket_timeout: Duration,
    max_sessions: usize,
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
        Self {
            notifier,
            udp_sessions: Arc::new(DashMap::new()),
            max_reassembly_bytes,
            reassembly_timeout,
            socket_timeout,
            max_sessions,
            session_gate: Mutex::new(()),
        }
    }

    pub async fn auth_done(&self, result: bool) {
        self.notifier.notify(result);
    }

    pub async fn wait_for_auth(&self) -> Option<bool> {
        self.notifier.wait().await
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
            Some((_, false)) => {
                self.udp_sessions.remove(&associate_id);
            }
            None => {}
        }

        if self.udp_sessions.len() >= self.max_sessions {
            self.udp_sessions
                .retain(|_, session| !session.is_expired(now, self.reassembly_timeout));
        }

        if self.udp_sessions.len() >= self.max_sessions {
            warn!(
                associate_id,
                max_sessions = self.max_sessions,
                "TUIC UDP association session limit reached"
            );
            anyhow::bail!("TUIC UDP association session limit reached");
        }

        let session = UdpSession::with_reassembly_limits(
            self.max_reassembly_bytes,
            self.reassembly_timeout,
            self.socket_timeout,
        );
        self.udp_sessions.insert(associate_id, session.clone());
        Ok(session)
    }

    pub fn remove_session(&self, associate_id: u16) {
        let r = {
            let _gate = self.session_gate.lock();
            self.udp_sessions.remove(&associate_id)
        };
        match r {
            Some((_associate_id, _session)) => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "Success to remove all sessions with associate_id : {}",
                        &associate_id
                    );
                }
            }
            None => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "Failed to remove session: no such associate_id : {}",
                        &associate_id
                    );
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
