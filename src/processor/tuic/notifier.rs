use std::time::Duration;

use tokio::{sync::watch, time::timeout};
use tracing::debug;

const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

pub struct OneShotNotifier {
    tx: watch::Sender<Option<bool>>,
    _rx: watch::Receiver<Option<bool>>,
    auth_timeout: Duration,
}

impl OneShotNotifier {
    pub fn with_timeout(auth_timeout: Duration) -> Self {
        let (tx, _rx) = watch::channel(None);
        Self {
            tx,
            _rx,
            auth_timeout,
        }
    }

    pub fn notify(&self, v: bool) {
        if self.tx.borrow().is_some() {
            return;
        }
        let _ = self.tx.send(Some(v));
    }

    pub async fn wait(&self) -> Option<bool> {
        self.wait_timeout(self.auth_timeout).await
    }

    pub async fn wait_timeout(&self, dur: Duration) -> Option<bool> {
        let mut rx = self.tx.subscribe();

        if let Some(v) = *rx.borrow() {
            return Some(v);
        }

        match timeout(dur, rx.changed()).await {
            Ok(Ok(())) => *rx.borrow(),
            Ok(Err(_)) => *rx.borrow(),
            Err(_) => {
                debug!("Wait for authentication timeout after {:?}", dur);
                Some(false)
            }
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

        assert_eq!(notifier.wait().await, Some(true));
    }

    #[tokio::test]
    async fn respects_configured_timeout() {
        let notifier = OneShotNotifier::with_timeout(Duration::from_millis(20));
        assert_eq!(notifier.wait().await, Some(false));
    }
}
