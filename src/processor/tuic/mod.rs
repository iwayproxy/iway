pub mod command;

pub mod context;
pub mod notifier;
pub mod session;

use anyhow::Result;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::{SecretBytes, TuicAuthenticationManager};
use crate::metrics::ServerMetrics;
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::session::UdpRelayMode;
use crate::protocol::tuic::command::Command;

pub struct TuicConnectionProcessor {
    command_processor: Arc<CommandUniprocessor>,
    connection_tasks: Arc<tokio::sync::Semaphore>,
    max_datagrams_per_connection: usize,
    command_read_timeout: Duration,
}

impl TuicConnectionProcessor {
    pub async fn process_uni(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let conn_task_slots = context.task_slots();
        let command_read_timeout = self.command_read_timeout;
        let mut command_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                accepted = connection.accept_uni() => {
                    let recv_stream = match accepted {
                        Ok(recv_stream) => recv_stream,
                        Err(quinn::ConnectionError::ApplicationClosed(_)
                            | quinn::ConnectionError::ConnectionClosed(_)) => break,
                        Err(error) => {
                            debug!("Failed to accept unidirectional stream: {}", error);
                            break;
                        }
                    };
                    let conn_permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&conn_task_slots).acquire_owned() => permit?,
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&self.connection_tasks).acquire_owned() => permit?,
                    };
                    let context = Arc::clone(&context);
                    let command_processor = Arc::clone(&self.command_processor);
                    let connection = Arc::clone(&connection);
                    command_tasks.spawn(async move {
                        let _conn_permit = conn_permit;
                        let _permit = permit;
                        let command = match tokio::time::timeout(
                            command_read_timeout,
                            Command::read_from(recv_stream),
                        )
                        .await
                        {
                            Ok(Ok(command)) => command,
                            Ok(Err(error)) => {
                                debug!("Failed to read unidirectional command: {}", error);
                                return Ok(());
                            }
                            Err(_) => {
                                debug!(
                                    "Timed out reading unidirectional command after {:?}",
                                    command_read_timeout
                                );
                                return Ok(());
                            }
                        };
                        command_processor
                            .process(context, connection, command, UdpRelayMode::Quic)
                            .await
                    });
                }
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    match result {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => debug!("TUIC unidirectional command failed: {}", error),
                        Err(error) => debug!("TUIC command task failed: {}", error),
                    }
                }
            }
        }

        command_tasks.abort_all();
        while command_tasks.join_next().await.is_some() {}
        Ok(())
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        self.command_processor
            .process_bidirectional(context, connection)
            .await
    }

    pub async fn process_datagram(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let datagram_slots = Arc::new(tokio::sync::Semaphore::new(
            self.max_datagrams_per_connection,
        ));
        let conn_task_slots = context.task_slots();
        let connection_tasks = Arc::clone(&self.connection_tasks);
        let mut command_tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                received = connection.read_datagram() => {
                    let bytes = match received {
                        Ok(bytes) => bytes,
                        Err(_) => break,
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&datagram_slots).acquire_owned() => permit?,
                    };
                    let conn_permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&conn_task_slots).acquire_owned() => permit?,
                    };
                    let task_permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&connection_tasks).acquire_owned() => permit?,
                    };

                    let context = Arc::clone(&context);
                    let cursor = Cursor::new(&bytes);
                    let Ok(command) = Command::read_from(cursor).await else {
                        debug!("Failed to parse command from QUIC datagram");
                        continue;
                    };
                    if matches!(command, Command::Authenticate(_) | Command::Connect(_)) {
                        debug!("Rejected non-datagram TUIC command received via QUIC datagram");
                        continue;
                    }

                    let command_processor = Arc::clone(&self.command_processor);
                    let connection = Arc::clone(&connection);
                    command_tasks.spawn(async move {
                        let _permit = permit;
                        let _conn_permit = conn_permit;
                        let _task_permit = task_permit;
                        command_processor
                            .process(context, connection, command, UdpRelayMode::Native)
                            .await
                    });
                }
                Some(result) = command_tasks.join_next(), if !command_tasks.is_empty() => {
                    match result {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => debug!("TUIC datagram command failed: {}", error),
                        Err(error) => debug!("TUIC datagram task failed: {}", error),
                    }
                }
            }
        }

        command_tasks.abort_all();
        while command_tasks.join_next().await.is_some() {}
        Ok(())
    }

    pub fn with_auth(
        authentication_manager: Arc<TuicAuthenticationManager>,
        max_connection_tasks: usize,
        max_datagrams_per_connection: usize,
        tcp_connect_timeout: Duration,
        command_read_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        let connection_tasks = Arc::new(tokio::sync::Semaphore::new(max_connection_tasks));

        let command_processor = Arc::new(CommandUniprocessor::new(
            authentication_manager,
            Arc::clone(&connection_tasks),
            tcp_connect_timeout,
            metrics,
        ));

        Self {
            command_processor,
            connection_tasks,
            max_datagrams_per_connection,
            command_read_timeout,
        }
    }

    pub fn new<I>(
        user_entries: I,
        max_connection_tasks: usize,
        max_datagrams_per_connection: usize,
        tcp_connect_timeout: Duration,
        command_read_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        let authentication_manager = Arc::new(TuicAuthenticationManager::new(user_entries));
        Self::with_auth(
            authentication_manager,
            max_connection_tasks,
            max_datagrams_per_connection,
            tcp_connect_timeout,
            command_read_timeout,
            metrics,
        )
    }
}
