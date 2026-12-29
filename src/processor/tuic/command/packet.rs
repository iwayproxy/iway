use std::sync::Arc;

use anyhow::{Result, bail};
use quinn::Connection;
use tracing::debug;

use crate::processor::outbound::{
    OutboundTarget, lookup_allowed_family_fallback, resolve_udp_target,
};
use crate::processor::tuic::context::RuntimeContext;
use crate::processor::tuic::session::UdpRelayMode;
use crate::protocol::tuic::command::packet::Packet;

pub struct PacketProcessor;

impl PacketProcessor {
    pub fn new() -> Self {
        Self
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
                    debug!(
                        "No address stored for fragmented packet: associate_id={}, packet_id={}",
                        assoc_id, pkt_id
                    );
                    bail!("No address stored for fragmented TUIC packet");
                };
                (Some(session), address, assembled_payload)
            } else {
                debug!(
                    "associate(ID:{assoc_id}) packet(ID: {pkt_id}) received fragment, waiting for more"
                );
                return Ok(());
            }
        };

        let Some(target) = OutboundTarget::from_tuic(&address) else {
            bail!("Cannot resolve empty TUIC UDP target address");
        };
        let allow_local = context.allow_local();
        let cached_remote = context.app().and_then(|app| {
            match crate::processor::outbound::resolve_cached_udp_target(
                target,
                "TUIC v5",
                || connection.remote_address(),
                app.as_ref(),
                allow_local,
            ) {
                crate::processor::outbound::CachedUdpTarget::Allowed(addr) => Some(Ok(addr)),
                crate::processor::outbound::CachedUdpTarget::Blocked => Some(Err(anyhow::anyhow!(
                    "Blocked TUIC v5 UDP local/private destination {target} (admin required)"
                ))),
                crate::processor::outbound::CachedUdpTarget::Uncached => None,
            }
        });
        let remote_addr = match cached_remote {
            Some(res) => res?,
            None => {
                let addr = resolve_udp_target(
                    target,
                    context.socket_timeout(),
                    "TUIC v5",
                    || connection.remote_address(),
                    context.app().map(Arc::as_ref),
                    allow_local,
                )
                .await?;
                if connection.close_reason().is_some() {
                    return Ok(());
                }
                addr
            }
        };

        let session = match session {
            Some(existing) => existing,
            None => context.get_session(assoc_id)?,
        };

        session.set_last_target_resolved(&address, remote_addr);
        let send_res = match session.try_send_packet_fast(remote_addr, &payload) {
            Ok(true) => Ok(()),
            Ok(false) => {
                session
                    .send_packet(
                        assoc_id,
                        remote_addr,
                        &payload,
                        relay_mode,
                        Arc::clone(&connection),
                    )
                    .await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = send_res {
            // Fall back to the alternate cached address family (IPv6->IPv4 or IPv4->IPv6)
            // when the kernel reports the primary address family unreachable.
            if crate::net::util::is_udp_unreachable_error(&err)
                && let Some(alt_addr) = lookup_allowed_family_fallback(
                    target,
                    remote_addr,
                    context.app().map(Arc::as_ref),
                    allow_local,
                )
            {
                session.set_last_target_resolved(&address, alt_addr);
                session
                    .send_packet(assoc_id, alt_addr, &payload, relay_mode, connection)
                    .await?;
            } else {
                return Err(err);
            }
        }

        debug!(
            "associate(ID:{assoc_id}) packet(ID:{pkt_id}) forwarded {} bytes to {remote_addr} ({relay_mode:?})",
            payload.len()
        );

        Ok(())
    }
}
