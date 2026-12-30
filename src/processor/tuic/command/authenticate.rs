use std::sync::Arc;

use anyhow::{Result, bail};
use quinn::Connection;
use zeroize::Zeroize;

use crate::{
    authenticate::tuic::TuicAuthenticationManager, metrics::ClientEventKind,
    processor::tuic::context::RuntimeContext, protocol::tuic::command::authenticate::Authenticate,
    runtime::AppContext,
};

pub struct AuthenticateProcessor {
    authenticate_manager: Arc<TuicAuthenticationManager>,
    app: Arc<AppContext>,
}

impl AuthenticateProcessor {
    pub fn new(authenticate_manager: Arc<TuicAuthenticationManager>, app: Arc<AppContext>) -> Self {
        Self {
            authenticate_manager,
            app,
        }
    }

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

        let auth_entry = self
            .authenticate_manager
            .user_secret_and_admin(authenticate.uuid())
            .ok();
        let secret_bytes: &[u8] = match &auth_entry {
            Some((pw, _)) => pw.as_ref(),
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
            context
                .fail_auth_once(
                    &connection,
                    &self.app,
                    ClientEventKind::AuthFailed,
                    true,
                    format!("Keying export failed (UUID {})", authenticate.uuid()),
                    b"authentication failed",
                )
                .await;
            bail!(
                "Failed to export keying material for uuid={} from={} err={:?}",
                authenticate.uuid(),
                peer_addr,
                e
            );
        }

        let verified = authenticate.verify_token(&buff);
        buff.zeroize();

        // Ignore duplicate/retransmitted `Authenticate` streams once this connection is already
        // authenticated so they cannot self-evict `max_connections = 1` users or close a live session.
        if context.is_authenticated() {
            return Ok(());
        }

        if let Some((_, is_admin)) = auth_entry
            && matches!(verified, Ok(true))
        {
            if context.is_auth_resolved() || !context.claim_auth_success() {
                return Ok(());
            }
            let mut uuid_buf = [0u8; 36];
            let uuid_str = authenticate
                .uuid()
                .as_hyphenated()
                .encode_lower(&mut uuid_buf);
            let Some(user_guard) = self
                .app
                .metrics()
                .try_acquire_user_connection(uuid_str, "TUIC v5")
            else {
                context
                    .fail_auth_once(
                        &connection,
                        &self.app,
                        ClientEventKind::ConnectionLimited,
                        false,
                        format!("User {uuid_str} reached max_connections limit"),
                        b"connection limit exceeded",
                    )
                    .await;
                bail!("TUIC user {uuid_str} reached max_connections limit");
            };
            context.set_admin(is_admin);
            context.set_user_guard(user_guard);
            if context.auth_done(true).await {
                if context.mark_auth_recorded() {
                    self.app
                        .metrics()
                        .tuic
                        .auth_successes
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.app.record_auth_success(peer_addr.ip(), "TUIC v5");
                }
                if let Some(incoming) = context.incoming() {
                    incoming.set_state("Active");
                }
            }
            Ok(())
        } else {
            let detail = if auth_entry.is_none() {
                format!("Unknown UUID {}", authenticate.uuid())
            } else {
                format!("Invalid token (UUID {})", authenticate.uuid())
            };
            context
                .fail_auth_once(
                    &connection,
                    &self.app,
                    ClientEventKind::AuthFailed,
                    true,
                    detail,
                    b"authentication failed",
                )
                .await;
            bail!(
                "Failed to authenticate client: {}, uuid: {}",
                peer_addr,
                authenticate.uuid()
            )
        }
    }
}
