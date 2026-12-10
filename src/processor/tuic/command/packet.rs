use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use quinn::Connection;
use tracing::{debug, error};

use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::session::UdpRelayMode;
use crate::protocol::tuic::command::packet::Packet;

pub struct PacketProcessor {
    resolve_timeout: Duration,
}

impl PacketProcessor {
    pub fn new(resolve_timeout: Duration) -> Self {
        Self { resolve_timeout }
    }

    pub async fn process(
        &self,
        context: Arc<RuntimeContext>,
        connection: Arc<Connection>,
        packet: Packet,
        relay_mode: UdpRelayMode,
    ) -> Result<()> {
        let handshake_ok = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            ok = context.wait_for_handshake() => ok,
        };
        if !handshake_ok {
            return Ok(());
        }

        let auth_result = tokio::select! {
            biased;
            _ = connection.closed() => return Ok(()),
            res = context.wait_for_auth() => res,
        };
        if !auth_result.is_authenticated() {
            anyhow::bail!("Authentication failed or timed out");
        }

        let assoc_id = packet.assoc_id;
        let pkt_id = packet.pkt_id;

        let (session, address, payload) = if packet.only_one_frag() {
            // For single-fragment packets, resolve DNS and enforce ACL BEFORE creating/touching
            // a UdpSession so invalid/blocked targets never allocate idle phantom sessions.
            (None, packet.address, packet.payload)
        } else {
            let session = context.get_session(assoc_id)?;
            if let Some((assembled_payload, address)) = session.accept_and_take(packet)? {
                let Some(address) = address else {
                    error!(
                        "No address stored for fragmented packet: associate_id={}, packet_id={}",
                        assoc_id, pkt_id
                    );
                    bail!("No address stored for fragmented TUIC packet");
                };
                (Some(session), address, assembled_payload)
            } else {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    debug!(
                        "associate(ID:{assoc_id}) packet(ID: {pkt_id}) received fragment, waiting for more"
                    );
                }
                return Ok(());
            }
        };

        let remote_addr = if let Some(cached) = address.resolve_cached() {
            cached
        } else {
            tokio::time::timeout(self.resolve_timeout, address.to_socket_address())
                .await
                .with_context(|| format!("Timed out resolving UDP target address {address}"))?
                .ok_or_else(|| anyhow::anyhow!("Failed to resolve UDP target address {address}"))?
        };

        let Some(remote_addr) = crate::net::acl::allow_and_normalize(remote_addr) else {
            if let Some(metrics) = context.metrics() {
                metrics.record_acl_block(
                    "TUIC v5",
                    connection.remote_address(),
                    format!("Blocked UDP target {remote_addr}"),
                );
            }
            bail!("Blocked TUIC UDP destination {remote_addr} by security ACL policy");
        };

        let session = match session {
            Some(existing) => existing,
            None => context.get_session(assoc_id)?,
        };

        session.set_last_target_resolved(&address, remote_addr);
        if let Err(err) = session
            .send_packet(
                assoc_id,
                remote_addr,
                &payload,
                relay_mode,
                Arc::clone(&connection),
            )
            .await
        {
            // On IPv4-only hosts where DNS returned IPv6 first, fall back to a cached IPv4
            // address for the same domain when the kernel reports IPv6 unreachable.
            if crate::net::util::is_udp_unreachable_error(&err)
                && remote_addr.is_ipv6()
                && let crate::protocol::tuic::address::Address::Domain(host, port) = &address
                && let Some(v4_raw) = crate::net::dns::lookup_cached_v4(host, *port)
                && let Some(v4_addr) = crate::net::acl::allow_and_normalize(v4_raw)
            {
                session.set_last_target_resolved(&address, v4_addr);
                session
                    .send_packet(assoc_id, v4_addr, &payload, relay_mode, connection)
                    .await?;
            } else {
                return Err(err);
            }
        }

        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(
                "associate(ID:{assoc_id}) packet(ID:{pkt_id}) forwarded {} bytes to {remote_addr} ({relay_mode:?})",
                payload.len()
            );
        }

        Ok(())
    }
}
