---
name: verify-iway
description: "Drive a real local iWay proxy and Monitor server instance end to end (CLI preflight, Monitor HTTP/SSE/Prometheus/CSRF, Trojan TCP/UDP proxy + admin ACL + fallback, SIGHUP hot-reload, and TUIC QUIC checks) and capture durable proof artifacts. Reach for this whenever verifying user-visible server, CLI, proxy, ACL, hot-reload, or Monitor behavior."
---

# Verify iWay

Drive the real compiled `iway` binary against isolated loopback ports and disposable config/cert/log directories using `.agents/skills/verify-iway/scripts/control-iway`. Never drive an existing user-run `iway` process and never kill processes by name.

Before running a verification, read [features/README.md](./features/README.md) and open the matching feature file under `features/`.

## Surfaces covered

- **CLI**: `iway --version`, `iway --help`, `iway --check <config>`, missing-config template generation (`0600`), strict schema validation.
- **Monitor HTTP + SSE + Prometheus**: `/`, `/healthz`, `/api/status`, `/api/history`, `/api/events`, `/api/update/status`, `/metrics`, DNS-rebinding `Host` protection, and `X-Iway-Monitor: 1` CSRF enforcement on POST routes.
- **Trojan proxy over TLS**: real TCP `CONNECT`, `UDP_ASSOCIATE` round-trip, `admin = true` vs `admin = false` loopback access control, and non-Trojan HTTP fallback.
- **Unix hot-reload**: live `SIGHUP` reload of users, `monitor.theme`, and `monitor.refresh_interval_ms`, plus invalid-config retention without restarting the PID.
- **TUIC v5 over QUIC**: live UDP socket binding and `Running` server status in the spawned `iway` instance, paired with real `quinn` QUIC wire-protocol tests in `tests/end_to_end.rs`.

## Launch

Build the binary once if missing or stale, then start an isolated disposable instance with `control-iway launch`:

```bash
cargo build --offline --bin iway
.agents/skills/verify-iway/scripts/control-iway launch --run-id verify-1
```

What `launch` does from an empty directory:

1. Allocates three free ephemeral loopback ports on `127.0.0.1` (Trojan TCP, TUIC UDP, Monitor HTTP) so concurrent runs never collide.
2. Creates `/tmp/iway-verify-<run-id>` (override with `--state-dir` or `IWAY_VERIFY_STATE_DIR`), generates a fresh self-signed RSA/ECDSA TLS cert (`server.crt` + `server.key`, mode `0600`) via `openssl`, and writes a disposable `config.toml` (mode `0600`) with Trojan, TUIC, and Monitor enabled, one `admin = true` user (`verify-admin-pass`), and one standard user (`verify-user-pass`).
3. Starts `target/debug/iway <state-dir>/config.toml` (override binary with `--bin`) with `IWAY_NO_SUPERVISOR=1` (so the tracked PID owns all sockets directly for `SIGTERM` and `SIGHUP`), `IWAY_LOG_DIR=<state-dir>/logs`, and `RUST_LOG=info`.
4. Waits until BOTH the startup log line `ServerManager: Servers started in` appears in `<state-dir>/server.log` AND `GET /healthz` returns HTTP `200` with `{"status":"ok", ...}` (meaning Trojan, TUIC, and Monitor are all `"Running"`).
5. Records PID, ports, binary path, version, git commit, and file paths in `<state-dir>/instance.json`.

Important: On sandboxed macOS/Linux hosts where loopback binds are blocked inside the sandbox, run `control-iway` commands (and `cargo test --test end_to_end`) outside the network sandbox.

## Doctor

Run this read-only check first before driving features or whenever anything looks off:

```bash
.agents/skills/verify-iway/scripts/control-iway doctor --run-id verify-1
```

Doctor checks:

- `<state-dir>/instance.json` exists and the recorded PID is alive.
- `GET /healthz` returns `200` with `"status": "ok"` and the exact `version` and `git_commit` reported by `<bin> --version`.
- `GET /api/status` lists `Trojan`, `TUIC v5`, and `Monitor` under `snapshot.servers` all in `"Running"` state bound to the exact ports owned by this run.

## Drive

Every drive subcommand takes `--run-id <id>` (or `--state-dir <path>`) and accepts `--evidence <path>` to save the full request/action and observed output to a durable proof file outside `<state-dir>`.

- **CLI**: `.agents/skills/verify-iway/scripts/control-iway cli --run-id verify-1 --evidence <file> -- --check <config>`
- **Monitor HTTP**: `.agents/skills/verify-iway/scripts/control-iway http --run-id verify-1 GET /api/status --evidence <file>`
- **Monitor SSE**: `.agents/skills/verify-iway/scripts/control-iway sse --run-id verify-1 --events 2 --timeout 5 --evidence <file>`
- **Trojan TCP**: `.agents/skills/verify-iway/scripts/control-iway trojan-tcp --run-id verify-1 --password verify-admin-pass --target monitor --request "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" --evidence <file>`
- **Trojan UDP**: `.agents/skills/verify-iway/scripts/control-iway trojan-udp --run-id verify-1 --password verify-admin-pass --echo --payload "iway-udp-proof" --evidence <file>`
- **Trojan fallback**: `.agents/skills/verify-iway/scripts/control-iway trojan-fallback --run-id verify-1 --evidence <file>`
- **SIGHUP hot-reload**: `.agents/skills/verify-iway/scripts/control-iway reload --run-id verify-1 --theme nord --refresh-ms 750 --evidence <file>`

See each file in `features/` for exact preconditions, action sequences, and expected end states.

## Evidence

Store proof artifacts in a separate directory outside `<state-dir>`, for example `/tmp/iway-verify-evidence-<run-id>/` (never inside `/tmp/iway-verify-<run-id>/`, which cleanup deletes).

Proof standards:

- Exercise the real `iway` binary and real TLS/TCP/UDP/HTTP sockets, not internal unit helpers or mocks.
- Record the feature ID, entry point, command/action, and full observed response (status code, headers/body, stdout/stderr, exit code).
- For every mutation or traffic path, verify side effects from a second read-only view (for example, check `/api/status` or `/metrics` counters after proxy traffic, or fetch `/` HTML `data-theme` after `SIGHUP`).
- Never report an entry point as verified if you drove a different one; record skipped paths and their unmet preconditions explicitly.

## Cleanup

Always tear down after every verification run (including failed runs):

```bash
.agents/skills/verify-iway/scripts/control-iway cleanup --run-id verify-1
```

Cleanup sends `SIGTERM` strictly to the PID recorded in `<state-dir>/instance.json`, waits up to 5 seconds for graceful shutdown (`ServerManager: Servers stopped in`), falls back to `SIGKILL` only on that PID if stuck, and deletes `<state-dir>`. Cleanup never deletes `/tmp/iway-verify-evidence-<run-id>/` or any other evidence directory. Confirm after cleanup that your proof files remain intact on disk.

## Helpers

- `.agents/skills/verify-iway/scripts/control-iway` — self-contained Python 3 CLI driver (stdlib + `openssl`, no pip dependencies). Run `.agents/skills/verify-iway/scripts/control-iway --help` for full option details.
