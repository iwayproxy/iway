![iWay — High-Speed Post-Quantum Proxy](assets/iway-icon-1280x640.png)

# iWay

High-performance TUIC v5 (QUIC / UDP / TCP) and Trojan (TLS / TCP / UDP) multi-protocol proxy server for Linux, macOS, and Windows.

## Project Overview

iWay is a high-performance network proxy server written in Rust. It supports **TUIC v5** over QUIC (with 0-RTT early data, BBR congestion control, and opt-in `SO_REUSEPORT` sharding), **Trojan** over TLS 1.3 (with transparent HTTP/HTTPS fallback), and an optional real-time web monitoring dashboard with Prometheus `/metrics`.

GitHub Actions are used to build release binaries.

Note:

1. iWay is under active development. Check the release notes for the currently supported protocols and deployment guidance.
2. For production deployments, it is strongly recommended to use your own `server.crt` and `server.key`. Release archives include the configuration template, but do not include TLS certificates or private keys.

## Features

- **TUIC v5** over QUIC: TCP relay, native UDP datagrams, and QUIC-stream UDP relay, with 0-RTT early data, ALPN `h3` / `h3-29` / `tuic`, BBR congestion control (`initial_rtt = 150ms`), 8 MiB/16 MiB flow windows, and opt-in multi-socket `SO_REUSEPORT` sharding (`udp_endpoints`)
- **Trojan** over TLS 1.3: TCP and UDP relay with transparent plaintext & failed-auth HTTP/HTTPS fallback
- **Post-quantum TLS 1.3 only** (`aws-lc-rs`): prefers hybrid `X25519MLKEM768` and `SECP256R1MLKEM768` key exchange ahead of classical ECDHE (`X25519`, `secp256r1`, `secp384r1`), uses stateless rotating RFC 5077 session tickets (`Ticketer`) for lock-free resumption/0-RTT, and disables TLS 1.2
- **High-throughput, low-allocation data plane**:
  - `mimalloc` global allocator and fat-LTO release builds
  - Zero-copy vectored QUIC↔TCP relay with adaptive `16 KiB → 256 KiB` slabs and batched atomic byte counters
  - Zero-allocation, zero-spawn TUIC Native UDP fast path for both IP-addressed and DNS-cached domain datagrams
  - Slab-based UDP framing, `try_recv_from` burst draining, persistent idle timers, and buffered Trojan UDP reader
  - Bounded short-TTL lock-free DNS cache with cancellation-safe singleflight deduplication
  - RFC 8305 Happy Eyeballs parallel TCP dialing with `TCP_NODELAY` and TCP keepalive
- **Hot-reloading & pre-flight validation**:
  - `--check` / `-t` CLI mode validates `config.toml` and loads/verifies TLS certificates and keys before restarting or reloading
  - Automatic TLS certificate renewal watcher (file mtime polling) and Unix `SIGHUP` hot-reload for users, TLS certificates, outbound ACL rules, and monitor auth/theme without dropping active connections
- **Built-in security controls**:
  - Automatic IP banning on repeated authentication/probe failures with IP whitelist support
  - Lock-free outbound SSRF/private-network & CIDR ACL blocking (`block_private_outbound`, `blocked_outbound_cidrs`) enforced across TUIC TCP/UDP and Trojan TCP/UDP (canonicalizing IPv4-mapped IPv6 addresses)
  - Per-client bandwidth and security event tracking
- **Real-time runtime monitor & observability**:
  - Optional Axum HTTP/SSE dashboard (`/`), JSON status/history/events APIs, health check (`/healthz`), and Prometheus exposition endpoint (`/metrics`)
  - Constant-time Bearer/Basic authentication with per-IP brute-force rate limiting
- **Automatic loopback hairpinning** when the proxy target resolves to the server itself:

  | Original Address Type | Mapped Address | Port      |
  | --------------------- | -------------- | --------- |
  | IPv4                  | `127.0.0.1`    | Unchanged |
  | IPv6                  | `::1`          | Unchanged |

## Directory Structure

```text
src/
├── authenticate/                # Trojan & TUIC authentication managers
├── config.rs                    # Configuration types, validation, and loading
├── lib.rs / main.rs             # Library & binary entry points (CLI, signals, logging, mimalloc)
├── metrics/                     # Modular runtime telemetry & security state
│   ├── mod.rs                   # ServerMetrics facade and snapshots
│   ├── connections.rs           # Active & recent incoming/outgoing connection tracking
│   ├── history.rs               # Multi-tier throughput ring buffers
│   ├── process.rs               # Process RSS & open-FD sampling
│   ├── security.rs              # Client profiles, security events, and IP auto-ban
│   └── stream.rs                # Batched byte-counting AsyncRead/AsyncWrite wrapper
├── net/                         # Networking primitives
│   ├── acl.rs                   # Lock-free outbound SSRF/private-IP & CIDR ACL
│   ├── dns.rs                   # Bounded short-TTL DNS cache with singleflight
│   ├── tcp.rs                   # Happy Eyeballs dialing & TCP socket tuning
│   └── util.rs                  # Local IP detection & tuned UDP/SO_REUSEPORT socket helpers
├── processor/                   # Protocol connection & session processors
│   ├── trojan/                  # Trojan TCP/UDP relay
│   └── tuic/                    # TUIC v5 sessions, commands, and UDP reassembly
├── protocol/                    # Wire framing & address codecs (Trojan & TUIC v5)
└── server/                      # Protocol servers, TLS, and runtime monitor
    ├── mod.rs                   # ServerManager lifecycle & hot-reload orchestration
    ├── monitor/                 # HTTP/SSE monitor, auth middleware, dashboard, and /metrics
    ├── resolver.rs              # Peer-aware dynamic TLS certificate resolver
    ├── tls.rs                   # Post-quantum TLS 1.3 provider, Ticketer, & TlsCertManager
    ├── trojan.rs                # Trojan TLS server
    ├── trojan_fallback.rs       # Plaintext / failed-auth fallback handler
    └── tuic.rs                  # TUIC v5 QUIC server
tests/
└── end_to_end.rs                # Loopback E2E tests (TUIC v5, Trojan, ACL, Monitor)
benches/
└── hot_paths.rs                 # Criterion microbenchmarks & loopback throughput suites
```

## Quick Start

1. **Install Rust**

   ```sh
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```

2. **Build the Project**

   ```sh
   cargo build --release
   ```

3. **Configure `config.toml`**

   Edit `config.toml` to configure listening addresses, certificates, keys, users, and runtime/security settings.

   Example protocol blocks:

   ```toml
   [trojan]
   enabled = false
   server_addr = "[::]:443"
   cert_path = "server.crt"
   key_path = "server.key"
   # fallback_addr = "127.0.0.1:80"

   [tuic]
   enabled = true
   server_addr = "[::]:443"
   cert_path = "server.crt"
   key_path = "server.key"
   # udp_endpoints = 1 # Increase (>1) on Linux for SO_REUSEPORT multi-socket QUIC sharding
   ```

   Runtime, monitor, and security sections:

   ```toml
   [udp_session]
   session_timeout = 30
   socket_timeout = 10
   # max_sessions = 1024
   # max_reassembly_bytes_per_session = 1048576

   [runtime]
   # worker_threads = 4
   max_connection_tasks = 4096
   max_tasks_per_connection = 512
   max_datagrams_per_connection = 512
   max_tuic_connections = 1024
   tcp_connect_timeout = 10
   tls_handshake_timeout = 10
   auth_timeout = 10
   shutdown_grace_period = 5

   [monitor]
   enabled = false
   listen_addr = "127.0.0.1:9090"
   # auth_token = "replace-with-strong-token"
   refresh_interval_ms = 1000
   max_clients = 16
   # theme = "midnight" # midnight | obsidian | terminal | daylight | nord

   [security]
   auto_ban_enabled = true
   max_failures = 20
   window_secs = 300
   ban_duration_secs = 900
   # whitelist = ["127.0.0.1", "::1"]
   cert_check_interval_secs = 60
   # block_private_outbound = false # Set true on cloud VPSes to block SSRF to private/loopback/IMDS IPs
   # blocked_outbound_cidrs = ["169.254.169.254/32"]
   ```

4. **Validate & Run the Binary**

   ```sh
   # Pre-flight validate config.toml and TLS certificates/keys before starting or reloading:
   /path/to/iway --check config.toml

   # Start the server:
   /path/to/iway config.toml
   ```

   CLI options & environment variables:

   - `-t`, `--check`: validate configuration, CIDRs, and TLS certificate/key files, then exit
   - `-V`, `--version`: print version and git commit
   - `-h`, `--help`: print usage help
   - `RUST_LOG`: override log verbosity (default: `info` in release, `debug` in debug builds)
   - `IWAY_LOG_DIR`: override daily rolling log directory (default: `logs/` next to executable)

   On Unix, send `SIGHUP` to hot-reload users, TLS certificates, outbound ACL rules, and monitor auth/theme from `config.toml` without restarting:

   ```sh
   kill -HUP <pid>
   ```

   On Linux servers handling high QUIC/UDP throughput, raising kernel UDP buffer ceilings lets iWay's 8 MiB socket buffer request take full effect:

   ```sh
   sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608
   ```

## Monitor & Prometheus Endpoints

When `[monitor].enabled = true`, the HTTP server exposes:

| Endpoint | Method | Description |
| --- | --- | --- |
| `/` | `GET` | Real-time HTML dashboard |
| `/metrics` | `GET` | Prometheus text exposition format (`text/plain; version=0.0.4`) |
| `/healthz` | `GET` | Lightweight health status (`200 OK` / `503 Service Unavailable`) |
| `/api/status` | `GET` | Full JSON metrics snapshot and throughput history |
| `/api/history?range=...` | `GET` | Historical throughput series |
| `/api/events` | `GET` | Live Server-Sent Events (SSE) metrics stream |
| `/api/security/ban` | `POST` | Manually ban an IP address |
| `/api/security/unban` | `POST` | Manually unban an IP address |

When `auth_token` is configured, authenticate with either `Authorization: Bearer <token>` or HTTP Basic auth (any username, password = `<token>`).

## Testing & Benchmarks

```sh
# Run all unit tests, end-to-end integration tests, and benchmark smoke checks:
cargo test --all-targets

# Run formatting, Clippy, and license/source audits:
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo deny check licenses sources

# Run Criterion hot-path & loopback throughput benchmarks:
cargo bench --bench hot_paths
```

## Dependencies

- `tokio` — async runtime
- `quinn` — QUIC protocol stack
- `rustls` + `aws-lc-rs` — post-quantum TLS 1.3 (`X25519MLKEM768` / `SECP256R1MLKEM768`) and stateless tickets
- `mimalloc` — high-performance multi-threaded global allocator
- `axum` — runtime monitor HTTP/SSE & Prometheus server
- `criterion` (dev) — hot-path and throughput benchmarking
- TUIC v5 specification — see [TUIC_V5.md](TUIC_V5.md)
- See [Cargo.toml](Cargo.toml) for the full dependency list

## Contributing

Issues and pull requests are welcome. Please familiarize yourself with the project structure and existing code before contributing.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
