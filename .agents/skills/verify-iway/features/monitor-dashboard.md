# Monitor dashboard and API security

Monitor exposes a live HTML runtime dashboard, JSON status and history endpoints, an SSE stream, Prometheus metrics, and health reporting while enforcing DNS-rebinding `Host` checks and CSRF headers on mutating POST routes.

## Sub-features

- `monitor-dashboard-html` serves the dashboard HTML at `/` with `iWay Runtime Monitor`, `data-theme`, and running server badges.
- `monitor-health-and-status` serves `/healthz` (`200 ok`), `/api/status`, `/api/history?range=1m`, and `/api/update/status`.
- `monitor-sse-stream` streams an initial `init` event followed by periodic `tick` snapshots on `/api/events`.
- `monitor-prometheus` serves `text/plain; version=0.0.4` metrics at `/metrics`.
- `monitor-security-guards` rejects DNS-rebinding `Host` headers (`403`) and rejects POST routes without `X-Iway-Monitor: 1` or `Content-Type: application/json` (`403`), while attaching `X-Frame-Options: DENY` and `Content-Security-Policy` on responses.

## How to get to it (user POV)

- Open `http://127.0.0.1:<monitor_port>/` in a browser (directly on loopback or proxied through an `admin = true` Trojan/TUIC user).
- Query `/healthz`, `/api/status`, `/api/history?range=1m`, `/api/update/status`, `/metrics`, and `/api/events` with an HTTP client.
- Trigger update checks via `POST /api/update/check` from the dashboard UI (which sends `X-Iway-Monitor: 1`).

## Driving it with control-iway

Preconditions:

- Isolated instance launched with `--run-id <id>` and `control-iway doctor --run-id <id>` returns `ok: true`.
- Evidence directory `/tmp/iway-verify-evidence-<id>/monitor-dashboard/` is outside `/tmp/iway-verify-<id>/`.

- **Dashboard HTML.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET / --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/root.json`. Status `200`, body contains `<title>iWay Runtime Monitor</title>` and `data-theme="midnight"`, headers include `x-frame-options: DENY` and `x-content-type-options: nosniff`.
- **Health and JSON status.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /healthz --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/healthz.json` and `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /api/status --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/status.json`. `/healthz` returns `200` with `status: "ok"`; `/api/status` lists `Trojan`, `TUIC v5`, and `Monitor` under `snapshot.servers` as `"Running"`.
- **History and Prometheus.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET "/api/history?range=1m" --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/history.json` and `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /metrics --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/metrics.json`. `/metrics` returns `200` with `iway_` Prometheus series.
- **SSE live stream.** Run `.agents/skills/verify-iway/scripts/control-iway sse --run-id <id> --events 2 --timeout 5 --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/sse.json`. Returns `ok: true` with event 1 named `init` and event 2 named `tick`.
- **DNS-rebinding rejection.** Read `monitor_port` from `/tmp/iway-verify-<id>/instance.json` and run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> GET /healthz --host "evil.example:<monitor_port>" --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/dns-rebind.json`. Status `403` with body `Host header rejected (DNS rebinding protection)`.
- **CSRF guard on POST.** Run `.agents/skills/verify-iway/scripts/control-iway http --run-id <id> POST /api/update/apply --evidence /tmp/iway-verify-evidence-<id>/monitor-dashboard/csrf-reject.json`. Status `403` with body `Missing required X-Iway-Monitor or application/json header on POST`.

## Gotchas

- Never invoke `POST /api/update/apply` with valid CSRF headers during verification unless explicitly testing self-update against a mock release server, because `apply` attempts a real binary download/upgrade.
- `POST /api/update/check` reaches GitHub Releases over the public network; in offline verification environments expect `502` or skip network-dependent update checks and note the skipped path explicitly.
- DNS-rebinding rejection triggers specifically when the `Host` header carries a non-local domain AND Monitor's exact listen port (`evil.example:<monitor_port>`). A reverse-proxy domain without Monitor's raw listen port is intentionally allowed.
