pub mod authenticate;
pub mod connect;
pub mod packet;

use std::{sync::Arc, time::Duration};

use anyhow::{Result, bail};
use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::metrics::ServerMetrics;
use crate::processor::tuic::command::authenticate::AuthenticateProcessor;
use crate::processor::tuic::command::connect::ConnectProcessor;
use crate::processor::tuic::command::packet::PacketProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::session::UdpRelayMode;
use crate::protocol::tuic::command::Command;

pub struct CommandUniprocessor {
    authenticate_processor: AuthenticateProcessor,
    connect_processor: ConnectProcessor,
    packet_processor: PacketProcessor,
}

impl CommandUniprocessor {
    pub fn new(
        authentication_manager: Arc<TuicAuthenticationManager>,
        task_slots: Arc<tokio::sync::Semaphore>,
        connect_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            authenticate_processor: AuthenticateProcessor::new(
                authentication_manager,
                Arc::clone(&metrics),
            ),
            connect_processor: ConnectProcessor::new(task_slots, connect_timeout, metrics),
            packet_processor: PacketProcessor::new(connect_timeout),
        }
    }

    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        command: Command,
        relay_mode: UdpRelayMode,
    ) -> Result<()> {
        match command {
            Command::Authenticate(authenticate) => {
                self.authenticate_processor
                    .process(context, connection, authenticate)
                    .await
            }
            Command::Packet(packet) => {
                self.packet_processor
                    .process(context, connection, packet, relay_mode)
                    .await
            }
            Command::Heartbeat(heartbeat) => {
                let Some(auth) = context.wait_for_auth_or_closed(&connection).await else {
                    return Ok(());
                };
                if !auth.is_authenticated() {
                    bail!("Authentication failed or timed out");
                }
                debug!(
                    "Processing heartbeat: {:?} from {}",
                    heartbeat,
                    connection.remote_address()
                );
                Ok(())
            }
            Command::Dissociate(dissociate) => {
                let Some(auth) = context.wait_for_auth_or_closed(&connection).await else {
                    return Ok(());
                };
                if !auth.is_authenticated() {
                    bail!("Authentication failed or timed out");
                }
                debug!(
                    "Processing dissociate: {:?} from {}",
                    dissociate,
                    connection.remote_address()
                );
                context.remove_session(dissociate.assoc_id());
                Ok(())
            }
            Command::Connect(_) => {
                bail!("TUIC Connect commands are only valid on bidirectional streams");
            }
        }
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        self.connect_processor
            .process_bidirectional(context, connection)
            .await
    }
}
