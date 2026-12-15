use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use quinn::Connection;
use tracing::{debug, error};

use crate::processor::outbound::{OutboundTarget, lookup_allowed_v4_fallback, resolve_udp_target};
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
        let Some(auth_result) = context.wait_for_handshake_and_auth(&connection).await else {
            return Ok(());
        };
        if !auth_result.is_authenticated() {
            bail!("Authentication failed or timed out");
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

        let Some(target) = OutboundTarget::from_tuic(&address) else {
            bail!("Cannot resolve empty TUIC UDP target address");
        };
        let remote_addr = resolve_udp_target(
            target,
            self.resolve_timeout,
            "TUIC v5",
            connection.remote_address(),
            context.metrics().map(Arc::as_ref),
        )
        .await?;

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
                && let Some(v4_addr) = lookup_allowed_v4_fallback(target, remote_addr)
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
