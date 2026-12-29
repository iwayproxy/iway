# Trojan TCP/UDP proxy and admin ACL

Trojan accepts TLS connections from authenticated users for TCP `CONNECT` and `UDP_ASSOCIATE` relay, restricts loopback/private targets strictly to `admin = true` users, falls back cleanly on non-Trojan HTTP requests, and accounts traffic in Monitor.

## Sub-features

- `trojan-tcp-admin-local` allows an `admin = true` user (`verify-admin-pass`) to proxy TCP traffic to loopback services such as Monitor (`127.0.0.1:<monitor_port>`).
- `trojan-tcp-nonadmin-blocked` blocks a standard user (`verify-user-pass`, `admin = false`) from reaching loopback targets.
- `trojan-udp-relay` relays `UDP_ASSOCIATE` datagrams to a loopback UDP echo peer (as `admin = true`) and returns exact echoed payloads.
- `trojan-http-fallback` answers unauthenticated plain HTTPS traffic with the built-in `404 Not Found` HTTP fallback response.
- `trojan-metrics-accounting` increments Trojan TCP/UDP connection and byte counters visible in `/api/status` and `/metrics`.

## How to get to it (user POV)

- Connect a Trojan client over TLS to `[trojan].server_addr` with an `admin = true` or standard user password for TCP `CONNECT` or `UDP_ASSOCIATE`.
- Send an ordinary HTTPS browser/curl request to `[trojan].server_addr` to observe fallback behavior.
- Inspect `/api/status` or `/metrics` on Monitor to verify traffic accounting.

## Driving it with control-iway

Preconditions:

- Isolated instance launched with `--run-id <id>` and `control-iway doctor --run-id <id>` returns `ok: true`.
- Evidence directory `/tmp/iway-verify-evidence-<id>/trojan-proxy/` is outside `/tmp/iway-verify-<id>/`.

- **Admin TCP proxy to Monitor.** Run `.agents/skills/verify-iway/scripts/control-iway trojan-tcp --run-id <id> --password verify-admin-pass --target monitor --evidence /tmp/iway-verify-evidence-<id>/trojan-proxy/admin-tcp.json`. Response contains `HTTP/1.1 200 OK` and JSON `"status":"ok"`.
- **Non-admin local access blocked.** Run `.agents/skills/verify-iway/scripts/control-iway trojan-tcp --run-id <id> --password verify-user-pass --target monitor --evidence /tmp/iway-verify-evidence-<id>/trojan-proxy/nonadmin-tcp.json`. `bytes_received` is `0` (server closes the stream without forwarding to Monitor) and `/tmp/iway-verify-<id>/server.log` records the blocked local destination.
- **UDP_ASSOCIATE echo round-trip.** Run `.agents/skills/verify-iway/scripts/control-iway trojan-udp --run-id <id> --password verify-admin-pass --echo --payload "iway-udp-proof" --evidence /tmp/iway-verify-evidence-<id>/trojan-proxy/udp-echo.json`. Returns `ok: true` and `payload_matched: true` with `received_payload: "iway-udp-proof"`.
- **Plain HTTPS fallback.** Run `.agents/skills/verify-iway/scripts/control-iway trojan-fallback --run-id <id> --evidence /tmp/iway-verify-evidence-<id>/trojan-proxy/fallback.json`. Response starts with `HTTP/1.1 404 Not Found`.
- **Read-only metrics cross-check.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /api/status --evidence /tmp/iway-verify-evidence-<id>/trojan-proxy/status-after.json`. Trojan counters reflect completed TCP/UDP sessions and non-zero TX/RX bytes.

## Gotchas

- `trojan-udp --echo` binds a loopback UDP socket (`127.0.0.1`), which requires the `admin = true` user (`verify-admin-pass`). Running `--echo` with `verify-user-pass` is expected to be blocked by the local-access ACL.
- When sending HTTP/1.1 over `trojan-tcp`, include `Connection: close` and do NOT prematurely half-close the client write half before reading the response.
