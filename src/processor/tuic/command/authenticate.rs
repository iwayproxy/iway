use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, bail};
use quinn::Connection;
use zeroize::Zeroize;

use crate::{
    authenticate::tuic::TuicAuthenticationManager,
    metrics::{ClientEventKind, ServerMetrics},
    processor::tuic::context::RuntimeContext,
    protocol::tuic::command::authenticate::Authenticate,
};

pub struct AuthenticateProcessor {
    authenticate_manager: Arc<TuicAuthenticationManager>,
    metrics: Arc<ServerMetrics>,
}

impl AuthenticateProcessor {
    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        authenticate: Authenticate,
    ) -> Result<()> {
        const DUMMY_PASSWORD: &[u8] = b"iway-constant-time-dummy-secret!";
        let peer_addr = connection.remote_address();

        // Always await the 1-RTT handshake BEFORE looking up the UUID so 0-RTT clients
        // cannot probe valid UUIDs via differential handshake-vs-early-close behavior.
        let handshake_ok = tokio::select! {
            biased;
            _ = connection.closed() => false,
            ok = context.wait_for_handshake() => ok,
        };
        if !handshake_ok {
            context.mark_auth_recorded();
            context.auth_done(false).await;
            bail!(
                "QUIC handshake did not complete before authentication for client {}",
                peer_addr
            );
        }

        let password_opt = self.authenticate_manager.password(authenticate.uuid()).ok();
        let secret_bytes: &[u8] = match &password_opt {
            Some(pw) => pw.as_ref(),
            None => DUMMY_PASSWORD,
        };

        // Always run keying-material export and constant-time token comparison even for
        // unknown UUIDs to eliminate 1-RTT timing oracles for UUID enumeration.
        let mut buff: [u8; 32] = [0; 32];
        let export_res = connection.export_keying_material(
            &mut buff,
            authenticate.uuid().as_bytes(),
            secret_bytes,
        );
        if let Err(e) = export_res {
            buff.zeroize();
            context.auth_done(false).await;
            if context.mark_auth_recorded() {
                self.metrics
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.record_client_event(
                    "TUIC v5",
                    ClientEventKind::AuthFailed,
                    peer_addr,
                    format!("Keying export failed (UUID {})", authenticate.uuid()),
                );
            }
            connection.close(0u32.into(), b"authentication failed");
            bail!(
                "Failed to export keying material for uuid={} from={} err={:?}",
                authenticate.uuid(),
                peer_addr,
                e
            );
        }

        let verified = authenticate.verify_token(&buff);
        buff.zeroize();

        let is_valid = password_opt.is_some() && matches!(verified, Ok(true));
        if is_valid {
            if context.auth_done(true).await {
                if context.mark_auth_recorded() {
                    self.metrics
                        .tuic
                        .auth_successes
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .record_client_auth_success(peer_addr.ip(), "TUIC v5");
                }
                if let Some(incoming) = context.incoming() {
                    incoming.set_state("Active");
                }
            }
            Ok(())
        } else {
            context.auth_done(false).await;
            let detail = if password_opt.is_none() {
                format!("Unknown UUID {}", authenticate.uuid())
            } else {
                format!("Invalid token (UUID {})", authenticate.uuid())
            };
            if context.mark_auth_recorded() {
                self.metrics
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.record_client_event(
                    "TUIC v5",
                    ClientEventKind::AuthFailed,
                    peer_addr,
                    detail,
                );
            }
            connection.close(0u32.into(), b"authentication failed");
            bail!(
                "Failed to authenticate client: {}, uuid: {}",
                peer_addr,
                authenticate.uuid()
            )
        }
    }
}

impl AuthenticateProcessor {
    pub fn new(
        authenticate_manager: Arc<TuicAuthenticationManager>,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            authenticate_manager,
            metrics,
        }
    }
}
