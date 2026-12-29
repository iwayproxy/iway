# TUIC v5 QUIC proxy

TUIC v5 serves authenticated QUIC connections over UDP for TCP `Connect` streams and `Native`/`Quic` UDP packet associations (including multi-fragment UDP reassembly) while enforcing per-protocol `admin` local-access isolation.

## Sub-features

- `tuic-listener-running` binds the configured UDP QUIC endpoint and reports `TUIC` as `Running` in `/api/status` and `/healthz`.
- `tuic-tcp-and-udp-relay` authenticates over QUIC and relays TCP streams and UDP packets (single-fragment and multi-fragment) end to end.
- `tuic-admin-isolation` scopes `admin` local-access rights strictly to TUIC users rather than sharing privileges with Trojan users that reuse the same UUID.

## How to get to it (user POV)

- Start `iway` with `[tuic].enabled = true` and verify the `TUIC` server status in Monitor.
- Connect a TUIC v5 QUIC client (using `quinn` or a compliant TUIC v5 client) to `[tuic].server_addr`, send `Authenticate`, then open bidirectional TCP streams or send UDP datagrams/unidirectional streams.

## Driving it with control-iway

Preconditions:

- Isolated instance launched with `--run-id <id>` and `control-iway doctor --run-id <id>` returns `ok: true`.
- Evidence directory `/tmp/iway-verify-evidence-<id>/tuic-proxy/` is outside `/tmp/iway-verify-<id>/`.

- **Live binary TUIC listener verification.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /api/status --evidence /tmp/iway-verify-evidence-<id>/tuic-proxy/status.json`. Confirm `snapshot.servers` contains an entry with `"name": "TUIC v5"`, `"status": "Running"`, and the exact `tuic_port` from `instance.json`.
- **Real QUIC wire-protocol end-to-end relay.** Python's standard library has no QUIC client, so drive the real `ServerManager` + real `quinn` QUIC UDP sockets with `cargo test --offline --test end_to_end -- --nocapture | tee /tmp/iway-verify-evidence-<id>/tuic-proxy/e2e-quic.log`. Exit code `0` confirms real QUIC handshake, TUIC v5 authentication, TCP relay, UDP relay, and per-protocol admin ACL isolation.

## Gotchas

- `control-iway` drives the live `iway` binary for listener startup and status, while real QUIC packet exchange uses the Rust `quinn` client in `tests/end_to_end.rs`. Report both checks separately and do not claim live-binary QUIC wire coverage from `/api/status` alone.
- On macOS/Linux sandboxes that block loopback UDP socket binds, run `cargo test --offline --test end_to_end` outside the network sandbox.
