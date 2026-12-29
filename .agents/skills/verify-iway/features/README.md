# iWay verification map

This directory is the maintained source for verifying the user-facing behavior of iWay. Read this index before driving the binary, then follow the matching feature file.

## Baseline preconditions

- Build the binary once with `cargo build --offline --bin iway` (or pass `--bin target/release/iway`).
- Launch an isolated disposable instance with `.agents/skills/verify-iway/scripts/control-iway launch --run-id <run-id>`.
- Keep proof artifacts in a separate directory such as `/tmp/iway-verify-evidence-<run-id>/` so `cleanup` never deletes them.
- Run `.agents/skills/verify-iway/scripts/control-iway doctor --run-id <run-id>` and require `ok: true` with matching version, PID, and `Running` listeners before driving features.
- Never drive an `iway` instance that was not started by your verification run.

## Driving conventions

- Start every recipe from the baseline launched state unless its preconditions state otherwise.
- Treat every command and header literal as exact.
- Run CLI, Monitor HTTP/SSE, Trojan TLS/TCP/UDP, and SIGHUP hot-reload actions through `.agents/skills/verify-iway/scripts/control-iway`.
- Run real QUIC wire-protocol checks for TUIC through the repository's real-socket integration tests (`cargo test --offline --test end_to_end`).
- Always run `control-iway cleanup --run-id <run-id>` after every run, including failed runs, and verify proof artifacts still exist afterward.

## Proof and skip reporting

- Capture both the action and the observed response (status, headers/body, stdout/stderr, exit code).
- Verify side effects from a second read-only view (for example `/api/status`, `/metrics`, or `/` HTML after traffic or `SIGHUP`).
- Record the feature ID and entry point used with every artifact.
- Report any unreachable path with the attempted command and the unmet precondition.
- Never report a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by exactly four H2 sections in order:

1. `Sub-features`
2. `How to get to it (user POV)`
3. `Driving it with control-iway`
4. `Gotchas`

## Features

- [CLI preflight and config validation](./cli-preflight.md) covers `--version`, `--help`, `--check`, missing-config template creation, and invalid config rejection.
- [Monitor dashboard and API security](./monitor-dashboard.md) covers `/`, `/healthz`, `/api/status`, `/api/history`, `/api/events` SSE, `/metrics`, DNS-rebinding rejection, and CSRF protection.
- [Trojan TCP/UDP proxy and admin ACL](./trojan-proxy.md) covers admin vs non-admin local access enforcement, `UDP_ASSOCIATE` echo relay, HTTP fallback, and Monitor traffic accounting.
- [SIGHUP hot-reload](./hot-reload.md) covers live theme/interval/user reload without PID restart and invalid-config rollback safety.
- [TUIC v5 QUIC proxy](./tuic-proxy.md) covers live TUIC listener readiness in `iway` and real QUIC TCP/UDP/fragmented relay verification.
