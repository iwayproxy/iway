use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, bail};
use quinn::Connection;
use zeroize::Zeroize;

use crate::{
    authenticate::tuic::TuicAuthenticationManager, metrics::ServerMetrics,
    processor::tuic::context::RuntimeContext, protocol::tuic::command::authenticate::Authenticate,
};

pub struct AuthenticateProcessor {
    authenticate_manager: TuicAuthenticationManager,
    metrics: Arc<ServerMetrics>,
}

impl AuthenticateProcessor {
    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        authenticate: Authenticate,
    ) -> Result<()> {
        let password = match self.authenticate_manager.password(authenticate.uuid()) {
            Ok(value) => value,
            Err(_) => {
                self.metrics
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                context.auth_done(false).await;
                connection.close(0u32.into(), b"authentication failed");
                bail!(
                    "Failed to authenticate client: {}, uuid: {} does not exist",
                    connection.remote_address(),
                    authenticate.uuid()
                );
            }
        };

        let mut buff: [u8; 32] = [0; 32];
        if let Err(e) =
            connection.export_keying_material(&mut buff, authenticate.uuid().as_bytes(), &password)
        {
            buff.zeroize();
            self.metrics
                .tuic
                .auth_failures
                .fetch_add(1, Ordering::Relaxed);
            context.auth_done(false).await;
            connection.close(0u32.into(), b"authentication failed");
            bail!(
                "Failed to export keying material for uuid={} from={} err={:?}",
                authenticate.uuid(),
                connection.remote_address(),
                e
            );
        }

        let verified = authenticate.verify_token(&buff);
        buff.zeroize();

        match verified {
            Ok(true) => {
                self.metrics
                    .tuic
                    .auth_successes
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(incoming) = context.incoming() {
                    incoming.set_state("Active");
                }
                context.auth_done(true).await;
                Ok(())
            }
            _ => {
                self.metrics
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                context.auth_done(false).await;
                connection.close(0u32.into(), b"authentication failed");
                bail!(
                    "Failed to verify client token! client: {}, uuid: {}",
                    connection.remote_address(),
                    authenticate.uuid()
                )
            }
        }
    }
}

impl AuthenticateProcessor {
    pub fn new(
        authenticate_manager: TuicAuthenticationManager,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            authenticate_manager,
            metrics,
        }
    }
}
