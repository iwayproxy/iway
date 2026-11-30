pub mod command;

pub mod context;
pub mod notifier;
pub mod session;

use anyhow::Result;
use async_trait::async_trait;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use quinn::Connection;
use tracing::debug;

use crate::authenticate::tuic::TuicAuthenticationManager;
use crate::processor::tuic::command::CommandUniprocessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::protocol::tuic::command::Command;

pub struct TuicConnectionProcessor {
    command_processor: Arc<CommandUniprocessor>,
    connection_tasks: Arc<tokio::sync::Semaphore>,
    max_datagrams_per_connection: usize,
}

impl TuicConnectionProcessor {
    pub async fn process_uni(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let mut command_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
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
                    let permit = tokio::select! {
                        permit = Arc::clone(&self.connection_tasks).acquire_owned() => permit?,
                        _ = connection.closed() => break,
                    };
                    let context = Arc::clone(&context);
                    let command_processor = Arc::clone(&self.command_processor);
                    let connection = Arc::clone(&connection);
                    command_tasks.spawn(async move {
                        let _permit = permit;
                        let command = match Command::read_from(recv_stream).await {
                            Ok(command) => command,
                            Err(error) => {
                                debug!("Failed to read unidirectional command: {}", error);
                                return Ok(false);
                            }
                        };
                        command_processor
                            .process(context, connection, Some(command))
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
                _ = connection.closed() => break,
            }
        }

        while let Some(result) = command_tasks.join_next().await {
            if let Err(error) = result {
                debug!("TUIC command task failed while closing: {}", error);
            }
        }
        Ok(())
    }

    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        self.command_processor
            .process(context, Arc::clone(&connection), None)
            .await?;
        Ok(())
    }

    pub async fn process_datagram(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let datagram_slots = Arc::new(tokio::sync::Semaphore::new(
            self.max_datagrams_per_connection,
        ));
        let connection_tasks = Arc::clone(&self.connection_tasks);
        let mut command_tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                received = connection.read_datagram() => {
                    let bytes = match received {
                        Ok(bytes) => bytes,
                        Err(_) => break,
                    };
                    let permit = tokio::select! {
                        permit = Arc::clone(&datagram_slots).acquire_owned() => permit?,
                        _ = connection.closed() => break,
                    };
                    let task_permit = tokio::select! {
                        permit = Arc::clone(&connection_tasks).acquire_owned() => permit?,
                        _ = connection.closed() => break,
                    };

                    let context = Arc::clone(&context);
                    let cursor = Cursor::new(&bytes);
                    let Ok(command) = Command::read_from(cursor).await else {
                        debug!("Failed to parse command from QUIC datagram");
                        continue;
                    };

                    let command_processor = Arc::clone(&self.command_processor);
                    let connection = Arc::clone(&connection);
                    command_tasks.spawn(async move {
                        let _permit = permit;
                        let _task_permit = task_permit;
                        command_processor
                            .process(context, connection, Some(command))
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
                _ = connection.closed() => break,
            }
        }

        while let Some(result) = command_tasks.join_next().await {
            if let Err(error) = result {
                debug!("TUIC datagram task failed while closing: {}", error);
            }
        }
        Ok(())
    }

    pub fn new<I>(
        user_entries: I,
        max_connection_tasks: usize,
        max_datagrams_per_connection: usize,
        tcp_connect_timeout: Duration,
    ) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<[u8]>)>,
    {
        let authentication_manager = TuicAuthenticationManager::new(user_entries);
        let connection_tasks = Arc::new(tokio::sync::Semaphore::new(max_connection_tasks));

        let command_processor = Arc::new(CommandUniprocessor::new(
            authentication_manager,
            Arc::clone(&connection_tasks),
            tcp_connect_timeout,
        ));

        Self {
            command_processor,
            connection_tasks,
            max_datagrams_per_connection,
        }
    }
}

#[async_trait]
pub trait CommandProcessor {
    async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        command: Option<Command>,
    ) -> Result<bool>;
}
