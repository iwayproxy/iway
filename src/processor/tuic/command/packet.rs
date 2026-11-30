use std::sync::Arc;

use anyhow::{Result, bail};
use async_trait::async_trait;
use bytes::BytesMut;

use crate::processor::tuic::CommandProcessor;
use crate::processor::tuic::context::RuntimeContext;
use crate::protocol::tuic::address::Address;
use crate::protocol::tuic::command::Command;
use crate::protocol::tuic::command::packet::Packet;
use quinn::Connection;
use tracing::{debug, error};

pub struct PacketProcessor {}

#[async_trait]
impl CommandProcessor for PacketProcessor {
    async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        command: Option<Command>,
    ) -> Result<bool> {
        let auth_result = context.wait_for_auth().await;
        if auth_result != Some(true) {
            bail!("Authentication failed or timed out");
        }

        let packet = if let Some(Command::Packet(p)) = command {
            p
        } else {
            bail!("This must not happen! command: {:?}", command)
        };

        let context = context.clone();

        match packet.only_one_frag() {
            true => {
                let session = context.get_session(packet.assoc_id)?;

                let Some(remote_addr) = packet.address.to_socket_address().await else {
                    bail!("Failed to resolve address");
                };

                let response_buf = session.send_and_recv(remote_addr, &packet.payload).await?;

                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "associate(ID:{}) packet(ID: {}) sent and recv {} bytes",
                        &packet.assoc_id,
                        &packet.pkt_id,
                        response_buf.len()
                    );
                }

                let response_address = Arc::new(Address::Socket(remote_addr));

                let response_packets = Packet::get_packets_from(
                    &response_buf,
                    packet.assoc_id,
                    packet.pkt_id,
                    &response_address,
                );

                for packet in response_packets {
                    let packet_size = packet.estimate_size();
                    let mut bytes = BytesMut::with_capacity(packet_size);
                    packet.write_to_buf(&mut bytes);
                    connection.send_datagram(bytes.freeze()).map_err(|e| {
                        anyhow::anyhow!(
                            "Failed to send data to client: {}: {}",
                            connection.remote_address(),
                            e
                        )
                    })?;
                }

                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "✅ Successfully processed UDP packet, dest: {} size: {}",
                        &packet.address,
                        response_buf.len()
                    );
                }

                Ok(true)
            }
            false => {
                let session = context.get_session(packet.assoc_id)?;
                let assoc_id = packet.assoc_id;
                let pkt_id = packet.pkt_id;

                if let Some(completed_pkt_id) = session.accept(packet)? {
                    if let Some((assembled_payload, address)) =
                        session.take_fragmented_packet(completed_pkt_id)
                    {
                        let Some(address) = address else {
                            error!(
                                "No address stored for fragmented packet: associate_id={}, packet_id={}",
                                assoc_id, completed_pkt_id
                            );
                            bail!("No address stored for fragmented TUIC packet");
                        };

                        let Some(remote_addr) = address.to_socket_address().await else {
                            error!("Failed to resolve address: {:?}", address);
                            bail!("Failed to resolve address");
                        };

                        match session.send_and_recv(remote_addr, &assembled_payload).await {
                            Ok(response_buf) => {
                                let recv_n = response_buf.len();
                                if tracing::enabled!(tracing::Level::DEBUG) {
                                    debug!(
                                        "associate(ID:{}) fragmented packet(ID: {}) sent and recv {} bytes from {}",
                                        assoc_id, completed_pkt_id, recv_n, &address
                                    );
                                }

                                let response_address = Arc::new(Address::Socket(remote_addr));

                                let response_packets = Packet::get_packets_from(
                                    &response_buf,
                                    assoc_id,
                                    completed_pkt_id,
                                    &response_address,
                                );

                                for resp_packet in response_packets {
                                    let packet_size = resp_packet.estimate_size();
                                    let mut bytes = BytesMut::with_capacity(packet_size);
                                    resp_packet.write_to_buf(&mut bytes);
                                    connection.send_datagram(bytes.freeze()).map_err(|e| {
                                        anyhow::anyhow!(
                                            "Failed to send data to client: {}: {}",
                                            connection.remote_address(),
                                            e
                                        )
                                    })?;
                                }

                                if tracing::enabled!(tracing::Level::DEBUG) {
                                    debug!(
                                        "✅ Successfully processed fragmented UDP packet, dest: {} size: {}",
                                        &address, recv_n
                                    );
                                }
                            }
                            Err(e) => {
                                if tracing::enabled!(tracing::Level::DEBUG) {
                                    debug!(
                                        "Failed to send/recv fragmented packet for associate(ID:{}): {}",
                                        assoc_id, e
                                    );
                                }
                                return Ok(true);
                            }
                        }
                    }
                } else {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        debug!(
                            "associate(ID:{}) packet(ID: {}) received fragment, waiting for more",
                            assoc_id, pkt_id
                        );
                    }
                }

                Ok(true)
            }
        }
    }
}
