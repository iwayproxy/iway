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
        let peer_addr = connection.remote_address();
        let password = match self.authenticate_manager.password(authenticate.uuid()) {
            Ok(value) => value,
            Err(_) => {
                if context.mark_auth_recorded() {
                    self.metrics
                        .tuic
                        .auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_client_event(
                        "TUIC v5",
                        ClientEventKind::AuthFailed,
                        peer_addr,
                        format!("Unknown UUID {}", authenticate.uuid()),
                    );
                }
                context.auth_done(false).await;
                connection.close(0u32.into(), b"authentication failed");
                bail!(
                    "Failed to authenticate client: {}, uuid: {} does not exist",
                    peer_addr,
                    authenticate.uuid()
                );
            }
        };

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

        let mut buff: [u8; 32] = [0; 32];
        if let Err(e) =
            connection.export_keying_material(&mut buff, authenticate.uuid().as_bytes(), &password)
        {
            buff.zeroize();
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
            context.auth_done(false).await;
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

        match verified {
            Ok(true) => {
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
                context.auth_done(true).await;
                Ok(())
            }
            _ => {
                if context.mark_auth_recorded() {
                    self.metrics
                        .tuic
                        .auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics.record_client_event(
                        "TUIC v5",
                        ClientEventKind::AuthFailed,
                        peer_addr,
                        format!("Invalid token (UUID {})", authenticate.uuid()),
                    );
                }
                context.auth_done(false).await;
                connection.close(0u32.into(), b"authentication failed");
                bail!(
                    "Failed to verify client token! client: {}, uuid: {}",
                    peer_addr,
                    authenticate.uuid()
                )
            }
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
