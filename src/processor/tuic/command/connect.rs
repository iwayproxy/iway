use crate::metrics::{ClientEventKind, ServerMetrics};
use crate::net::tcp as net_tcp;
use anyhow::{Context as AnyhowContext, Result, bail};
use quinn::Connection;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::processor::tuic::context::RuntimeContext;
use crate::protocol::tuic::command::Command;

pub struct ConnectProcessor {
    task_slots: Arc<tokio::sync::Semaphore>,
    connect_timeout: Duration,
    metrics: Arc<ServerMetrics>,
}

impl ConnectProcessor {
    pub fn new(
        task_slots: Arc<tokio::sync::Semaphore>,
        connect_timeout: Duration,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            task_slots,
            connect_timeout,
            metrics,
        }
    }
}

impl ConnectProcessor {
    pub async fn process_bidirectional(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
    ) -> Result<()> {
        let auth_result = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            res = context.wait_for_auth() => res,
        };
        if auth_result != Some(true) {
            if context.mark_auth_recorded() {
                self.metrics
                    .tuic
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.record_client_event(
                    "TUIC v5",
                    ClientEventKind::RequestTimeout,
                    connection.remote_address(),
                    "Authentication timed out",
                );
            }
            connection.close(0u32.into(), b"authentication failed");
            bail!("Authentication failed or timed out");
        }

        let conn_task_slots = context.task_slots();
        let incoming = context.incoming();
        let mut relay_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = connection.closed() => break,
                accepted = connection.accept_bi() => {
                    let (send, mut recv) = match accepted {
                        Ok(streams) => streams,
                        Err(_) => break,
                    };
                    let conn_permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&conn_task_slots).acquire_owned() => permit?,
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = connection.closed() => break,
                        permit = Arc::clone(&self.task_slots).acquire_owned() => permit?,
                    };
                    let connection = Arc::clone(&connection);
                    let connect_timeout = self.connect_timeout;
                    let metrics = Arc::clone(&self.metrics);
                    let incoming = incoming.clone();

                    relay_tasks.spawn(async move {
                        let _conn_permit = conn_permit;
                        let _permit = permit;
                        let connect = match tokio::time::timeout(
                            connect_timeout,
                            Command::read_from(&mut recv),
                        )
                        .await
                        {
                            Ok(Ok(Command::Connect(connect))) => connect,
                            Ok(Ok(command)) => bail!(
                                "Expected Connect command from client {} but received {}",
                                connection.remote_address(),
                                command
                            ),
                            Ok(Err(error)) => {
                                return Err(error).context(format!(
                                    "Failed to parse Connect command from {}",
                                    connection.remote_address()
                                ));
                            }
                            Err(_) => {
                                bail!(
                                    "Timed out reading Connect command from {} after {:?}",
                                    connection.remote_address(),
                                    connect_timeout
                                );
                            }
                        };

                        let outgoing = metrics.track_outgoing(
                            "TUIC TCP",
                            connection.remote_address().to_string(),
                            connect.address().to_string(),
                            "Connecting",
                            incoming,
                        );

                        let socket_addrs = match tokio::time::timeout(
                            connect_timeout,
                            connect.address().resolve_socket_addresses(),
                        )
                        .await
                        {
                            Ok(Ok(addrs)) => addrs,
                            Ok(Err(error)) => {
                                metrics
                                    .tuic
                                    .tcp_dial_failures
                                    .fetch_add(1, Ordering::Relaxed);
                                outgoing.mark_failed(error.to_string());
                                return Err(error).with_context(|| {
                                    format!("Failed to resolve address {}", connect.address())
                                });
                            }
                            Err(error) => {
                                metrics
                                    .tuic
                                    .tcp_dial_failures
                                    .fetch_add(1, Ordering::Relaxed);
                                outgoing.mark_failed("DNS resolution timeout");
                                bail!(
                                    "Timed out resolving address {}: {}",
                                    connect.address(),
                                    error
                                );
                            }
                        };

                        let tcp_stream =
                            match net_tcp::connect_any(socket_addrs, connect_timeout).await {
                                Ok(s) => s,
                                Err(e) => {
                                    metrics
                                        .tuic
                                        .tcp_dial_failures
                                        .fetch_add(1, Ordering::Relaxed);
                                    outgoing.mark_failed(format!("{e:#}"));
                                    debug!(
                                        "Failed to connect to {}, error:{:#}",
                                        connect.address(),
                                        e
                                    );
                                    bail!(
                                        "Failed to connect to {}, error:{:#}",
                                        connect.address(),
                                        e
                                    );
                                }
                            };

                        if let Ok(peer) = tcp_stream.peer_addr() {
                            outgoing.set_resolved_addr(peer);
                        }
                        outgoing.set_state("Relaying");

                        let _relay_guard = metrics.tuic.track_tcp_relay();
                        let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

                        let mut quic_recv = recv;
                        let mut quic_send = send;

                        let mut quic_to_tcp = Box::pin(copy_with_buf_counted(
                            &mut quic_recv,
                            &mut tcp_write,
                            16 * 1024,
                            Arc::clone(&metrics.tuic.bytes_tx),
                            outgoing.tx_counter(),
                            outgoing.parent_tx_counter(),
                        ));
                        let mut tcp_to_quic = Box::pin(copy_with_buf_counted(
                            &mut tcp_read,
                            &mut quic_send,
                            16 * 1024,
                            Arc::clone(&metrics.tuic.bytes_rx),
                            outgoing.rx_counter(),
                            outgoing.parent_rx_counter(),
                        ));

                        tokio::select! {
                            result = &mut quic_to_tcp => {
                                drop(quic_to_tcp);
                                let _ = tcp_write.shutdown().await;
                                match result {
                                    Ok(_) => {
                                        let _ = tcp_to_quic.await;
                                        let _ = quic_send.finish();
                                    }
                                    Err(error) => {
                                        drop(tcp_to_quic);
                                        let _ = quic_send.reset(0u32.into());
                                        debug!("QUIC to TCP relay failed: {}", error);
                                    }
                                }
                            }
                            result = &mut tcp_to_quic => {
                                drop(tcp_to_quic);
                                match result {
                                    Ok(_) => {
                                        let _ = quic_send.finish();
                                        let _ = quic_to_tcp.await;
                                        let _ = tcp_write.shutdown().await;
                                    }
                                    Err(error) => {
                                        drop(quic_to_tcp);
                                        let _ = quic_send.reset(0u32.into());
                                        let _ = tcp_write.shutdown().await;
                                        debug!("TCP to QUIC relay failed: {}", error);
                                    }
                                }
                            }
                        }

                        anyhow::Ok(())
                    });
                }
                Some(result) = relay_tasks.join_next(), if !relay_tasks.is_empty() => {
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => debug!("TUIC TCP relay failed: {}", error),
                        Err(error) => debug!("TUIC TCP relay task failed: {}", error),
                    }
                }
            }
        }

        // The QUIC connection has closed; abort lingering TCP relay tasks promptly.
        relay_tasks.abort_all();
        while relay_tasks.join_next().await.is_some() {}

        Ok(())
    }
}

pub async fn copy_with_buf<R, W>(mut reader: R, mut writer: W, buf_size: usize) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = bytes::BytesMut::with_capacity(buf_size);
    let mut total = 0;

    loop {
        let n = reader.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }

        writer.write_all(&buf).await?;
        buf.clear();
        total += n as u64;
    }

    Ok(total)
}

async fn copy_with_buf_counted<R, W>(
    mut reader: R,
    mut writer: W,
    buf_size: usize,
    global_counter: Arc<AtomicU64>,
    conn_counter: Arc<AtomicU64>,
    parent_counter: Option<Arc<AtomicU64>>,
) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = bytes::BytesMut::with_capacity(buf_size);
    let mut total = 0;

    loop {
        let n = reader.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }

        writer.write_all(&buf).await?;
        buf.clear();
        let delta = n as u64;
        global_counter.fetch_add(delta, Ordering::Relaxed);
        conn_counter.fetch_add(delta, Ordering::Relaxed);
        if let Some(parent) = &parent_counter {
            parent.fetch_add(delta, Ordering::Relaxed);
        }
        total += delta;
    }

    Ok(total)
}
