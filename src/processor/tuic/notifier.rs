use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use tokio::{sync::watch, time::timeout};
use tracing::debug;

const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_STATE_UNSET: u8 = 0;
const AUTH_STATE_REJECTED: u8 = 1;
const AUTH_STATE_AUTHENTICATED: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthWaitResult {
    Authenticated,
    Rejected,
    TimedOut,
}

impl AuthWaitResult {
    pub fn is_authenticated(self) -> bool {
        matches!(self, Self::Authenticated)
    }
}

pub struct OneShotNotifier {
    state: AtomicU8,
    tx: watch::Sender<Option<bool>>,
    _rx: watch::Receiver<Option<bool>>,
    auth_timeout: Duration,
}

impl OneShotNotifier {
    pub fn with_timeout(auth_timeout: Duration) -> Self {
        let (tx, _rx) = watch::channel(None);
        Self {
            state: AtomicU8::new(AUTH_STATE_UNSET),
            tx,
            _rx,
            auth_timeout,
        }
    }

    pub fn timeout_duration(&self) -> Duration {
        self.auth_timeout
    }

    /// Records the immutable auth decision if unset, returning `true` iff this call
    /// performed the `None -> Some(v)` transition.
    pub fn notify(&self, v: bool) -> bool {
        let target = if v {
            AUTH_STATE_AUTHENTICATED
        } else {
            AUTH_STATE_REJECTED
        };
        if self
            .state
            .compare_exchange(
                AUTH_STATE_UNSET,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let _ = self.tx.send(Some(v));
        true
    }

    #[inline]
    pub fn is_authenticated(&self) -> bool {
        self.state.load(Ordering::Acquire) == AUTH_STATE_AUTHENTICATED
    }

    pub fn is_resolved(&self) -> bool {
        self.state.load(Ordering::Acquire) != AUTH_STATE_UNSET
    }

    pub async fn wait(&self) -> AuthWaitResult {
        self.wait_timeout(self.auth_timeout).await
    }

    pub async fn wait_timeout(&self, dur: Duration) -> AuthWaitResult {
        match self.state.load(Ordering::Acquire) {
            AUTH_STATE_AUTHENTICATED => return AuthWaitResult::Authenticated,
            AUTH_STATE_REJECTED => return AuthWaitResult::Rejected,
            _ => {}
        }
        let mut rx = self.tx.subscribe();
        let timed_out = timeout(dur, rx.wait_for(|v| v.is_some())).await.is_err();
        if timed_out {
            debug!("Wait for authentication timeout after {:?}", dur);
            AuthWaitResult::TimedOut
        } else if *rx.borrow() == Some(true) {
            AuthWaitResult::Authenticated
        } else {
            AuthWaitResult::Rejected
        }
    }
}

impl Default for OneShotNotifier {
    fn default() -> Self {
        Self::with_timeout(DEFAULT_AUTH_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn waits_longer_than_100ms_by_default() {
        let notifier = Arc::new(OneShotNotifier::default());
        let tx = Arc::clone(&notifier);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            tx.notify(true);
        });

        assert_eq!(notifier.wait().await, AuthWaitResult::Authenticated);
    }

    #[tokio::test]
    async fn respects_configured_timeout_and_distinguishes_rejection() {
        let timed_out = OneShotNotifier::with_timeout(Duration::from_millis(20));
        assert_eq!(timed_out.wait().await, AuthWaitResult::TimedOut);

        let rejected = OneShotNotifier::with_timeout(Duration::from_secs(5));
        rejected.notify(false);
        assert_eq!(rejected.wait().await, AuthWaitResult::Rejected);
    }
}
