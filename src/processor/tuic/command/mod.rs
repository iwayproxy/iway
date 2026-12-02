pub mod authenticate;
pub mod connect;
pub mod dissociate;
pub mod heartbeat;
pub mod packet;

use std::{sync::Arc, time::Duration};

use anyhow::{Result, bail};
use quinn::Connection;

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::metrics::ServerMetrics;
use crate::processor::tuic::command::authenticate::AuthenticateProcessor;
use crate::processor::tuic::command::connect::ConnectProcessor;
use crate::processor::tuic::command::dissociate::DissociateProcess;
use crate::processor::tuic::command::heartbeat::HeartbeatProcessor;
use crate::processor::tuic::command::packet::PacketProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::session::UdpRelayMode;
use crate::protocol::tuic::command::Command;

pub struct CommandUniprocessor {
    authenticate_processor: Arc<AuthenticateProcessor>,
    connect_processor: Arc<ConnectProcessor>,
    dissociate_processor: Arc<DissociateProcess>,
    heartbeat_processor: Arc<HeartbeatProcessor>,
    packet_processor: Arc<PacketProcessor>,
}

impl CommandUniprocessor {
    pub fn new(
        authentication_manager: Arc<TuicAuthenticationManager>,
        task_slots: Arc<tokio::sync::Semaphore>,
        connect_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        let authenticate_processor = Arc::new(AuthenticateProcessor::new(
            authentication_manager,
            Arc::clone(&metrics),
        ));

        let connect_processor =
            Arc::new(ConnectProcessor::new(task_slots, connect_timeout, metrics));

        let heartbeat_processor = Arc::new(HeartbeatProcessor {});

        let packet_processor = Arc::new(PacketProcessor::new(connect_timeout));

        let dissociate_processor = Arc::new(DissociateProcess {});

        Self {
            authenticate_processor,
            connect_processor,
            dissociate_processor,
            heartbeat_processor,
            packet_processor,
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
                self.heartbeat_processor
                    .process(context, connection, heartbeat)
                    .await
            }
            Command::Dissociate(dissociate) => {
                self.dissociate_processor
                    .process(context, connection, dissociate)
                    .await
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
