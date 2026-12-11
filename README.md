![iWay — High-Speed Post-Quantum Proxy](assets/iway-icon-1280x640.png)

# iWay

High-performance TUIC v5 (QUIC / UDP / TCP) and Trojan (TLS 1.3 / TCP / UDP) multi-protocol proxy server for Linux, macOS, and Windows.

## Project Overview

iWay is a high-performance network proxy server written in Rust. It supports **TUIC v5** over QUIC (with 0-RTT early data, a custom loss-tolerant BBRv2-style congestion controller, jumbo-aware path MTU discovery, zero-overhead batched UDP I/O, and opt-in `SO_REUSEPORT` sharding), **Trojan** over TLS 1.3 (with 1 MiB `writev(2)` record batching, transparent HTTP/HTTPS fallback, zero-copy Linux `splice(2)` plaintext fallback, opt-in Linux kTLS 1.3 offload, and opt-in `SO_REUSEPORT` TCP sharding), Linux `io_uring` + `recvmmsg`/`sendmmsg` acceleration (with automatic cross-platform fallbacks), and an optional real-time web monitoring dashboard with Prometheus `/metrics`.

GitHub Actions are used to test across Linux, macOS, and Windows and build release binaries.

Note:

1. iWay is under active development. Check the release notes for the currently supported protocols and deployment guidance.
2. For production deployments, it is strongly recommended to use your own `server.crt` and `server.key`. Release archives include the configuration template, but do not include TLS certificates or private keys.

## Features

- **TUIC v5** over QUIC:
  - TCP relay, native UDP datagrams, and QUIC-stream UDP relay with 0-RTT early data (`ServerSessionMemoryCache`) and ALPN `h3` / `h3-29` / `tuic`
  - Custom loss-tolerant **BBRv2-style congestion controller** (`TuicBbrController`, `256 KiB` initial window, `2.0× BDP` cruising, <2% random WAN loss immunity, gentle `0.85×` heavy-congestion backoff with automatic recovery, and zero startup `ProbeRtt` stall)
  - `16 MiB` stream / `32 MiB` connection flow-control windows, `4 MiB` QUIC datagram buffers, `16 MiB` tuned UDP socket buffers, `send_fairness = false`, RFC-safe `initial_mtu = 1200` / `min_mtu = 1200`, jumbo-aware PLPMTUD (`upper_bound = 8952`, `600s` RFC 8899 re-probe interval), and RFC-default `ack_frequency_config = None`
  - Zero-overhead `FastQuicUdpSocket` (`AsyncUdpSocket`) backed by `quinn-udp` (`fast-apple-datapath` `sendmsg_x`/`recvmsg_x` 32-packet batching on Apple, `UDP_SEGMENT` GSO + `UDP_GRO` + `recvmmsg` on Linux)
  - Opt-in multi-socket `SO_REUSEPORT` sharding (`[tuic].udp_endpoints`, `1..=64`)
  - Allocation-free `Packet::parse_bytes`, zero-spawn Native UDP fast path for IP and DNS-cached domains, and inline 8-slot UDP fragment reassembly with O(1) expiry tracking
- **Trojan** over TLS 1.3:
  - TCP and UDP relay (with TX/RX UDP packet counters) and transparent plaintext & failed-auth HTTP/HTTPS fallback
  - O(1) per-instance random-keyed open-addressed authentication table with constant-time 56-byte (`ct_eq_56`) verification and zeroizing drop
  - 512-byte uninitialized stack-buffered request parser (zero heap allocation on the request header), `1 MiB` `rustls` ciphertext write buffer (up to 64 × 16 KiB TLS records per `writev(2)`), lazy pooled 256 KiB `AdaptiveCopyBuf` (`ReadBuf::uninit`, 0 bytes on idle directions), and dual-stack TCP listener (`IPV6_V6ONLY = false` on `[::]`, `1024` backlog)
  - Opt-in Linux Kernel TLS 1.3 offload (`[runtime].ktls`, default `false` — recommended only for bare-metal NICs with hardware kTLS offload; userspace `aws-lc-rs` is faster than software kTLS on VPS/cloud VMs)
  - Opt-in multi-acceptor `SO_REUSEPORT` TCP sharding (`[trojan].tcp_listeners`, `1..=64`)
- **Post-quantum TLS 1.3 only** (`aws-lc-rs`):
  - Prefers hybrid `X25519MLKEM768` and `SECP256R1MLKEM768` key exchange ahead of classical ECDHE (`X25519`, `secp256r1`, `secp384r1`), and prioritizes `TLS13_AES_128_GCM_SHA256` ahead of `AES_256_GCM` and `ChaCha20-Poly1305` for maximum hardware AES-NI/VAES/ARMv8-Crypto throughput
  - Stateless rotating RFC 5077 session tickets (`Ticketer`) for Trojan TCP, stateful 4096-entry session cache for TUIC 0-RTT (RFC 8446 §8.1), and TLS 1.2 strictly disabled
- **Linux High-Performance I/O (with automatic non-Linux fallbacks)**:
  - Runtime-probed Linux `io_uring` data-plane engine (`[runtime].io_uring`, default `true`, `1024`-entry ring) using an `eventfd`-woken 0%-idle-CPU driver thread for batched `IORING_OP_SENDMSG` submissions; automatically falls back if disabled, blocked by Docker/seccomp, or running on older kernels / non-Linux OSes
  - Batched UDP `recvmmsg(2)` / `sendmmsg(2)` (up to 64 datagrams per syscall on Linux glibc & musl), `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (16 MiB target with graceful fallback ladder), and pooled on-demand 64 KiB UDP receive buffers (`socket.readable().await`) cutting idle UDP association RAM by ~95%
  - Zero-copy kernel-to-kernel Linux `splice(2)` forwarding (`512 KiB` pipes with `SPLICE_F_MORE` record coalescing) for Trojan plaintext fallback and opt-in kTLS
  - Best-effort Linux kernel TCP BBR (`TCP_CONGESTION = "bbr"`) and `TCP_USER_TIMEOUT = 60s` on TCP sockets
- **High-throughput, low-allocation data plane**:
  - `mimalloc` global allocator and fat-LTO release builds
  - Zero-copy 128-chunk vectored QUIC→TCP relay with `256 KiB → 1 MiB` TCP→QUIC slabs, batched atomic byte counters (`256 KiB` flush threshold), and 64-byte cache-line-padded / sharded counters (`CachePadded`, `ShardedCounter`)
  - Bounded stale-while-revalidate DNS cache (`60s` fresh + `30s` background refresh), `5s` bounded negative caching, cancellation-safe singleflight deduplication, `FxBuildHasher`, fast IP-literal pre-filter, and generation-checked thread-local local-IP table
  - RFC 8305 Happy Eyeballs parallel TCP dialing with `TCP_NODELAY` and TCP keepalive
  - Saturation-safe accept loops (permit-before-accept with continuous `JoinSet` reaping) and concurrent `ServerManager::stop()` bounded by a single `shutdown_grace_period`
- **Hot-reloading & pre-flight validation**:
  - `--check` / `-t` CLI mode validates `config.toml` and loads/verifies TLS certificates and keys before restarting or reloading
  - Automatic TLS certificate renewal watcher tracking `FileIdentity` (mtime, length, and Unix `dev`/`ino` to catch symlink swaps and atomic same-second renames) and Unix `SIGHUP` hot-reload for users, TLS certificates, outbound ACL rules, and monitor auth/theme/refresh interval without dropping active connections
- **Built-in security controls**:
  - Automatic IP banning on repeated authentication failures with IP whitelist support
  - Lock-free outbound SSRF/private-network & CIDR ACL blocking (`block_private_outbound`, `blocked_outbound_cidrs`) enforced across TUIC TCP/UDP and Trojan TCP/UDP (canonicalizing IPv4-mapped IPv6 addresses), with audit-only `ACL Blocked` client events and counters
  - Per-client bandwidth and security event tracking
- **Real-time runtime monitor & observability**:
  - Optional Axum HTTP/SSE dashboard (`/`), JSON status/history/events APIs, health check (`/healthz`), and alert-ready Prometheus exposition endpoint (`/metrics`, with `# HELP` descriptions, rolling `tx`/`rx` bytes/sec gauges, `iway_server_up`, configured connection caps, TUIC/Trojan TCP & UDP packet/byte counters, process health, TLS cert expiry, security ACL/ban counters, DNS cache stats, and Linux `io_uring`/splice/kTLS counters)
  - Constant-time Bearer/Basic authentication with per-IP brute-force rate limiting
- **Automatic loopback hairpinning** when the proxy target resolves to the server itself:

  | Original Address Type | Mapped Address | Port      |
  | --------------------- | -------------- | --------- |
  | IPv4                  | `127.0.0.1`    | Unchanged |
  | IPv6                  | `::1`          | Unchanged |

## Directory Structure

```text
assets/
└── iway-icon-1280x640.png       # Project icon & social preview banner (1280x640)
src/
├── authenticate/                # O(1) Trojan & TUIC authentication managers
├── config.rs                    # Configuration types, validation, and loading
├── lib.rs / main.rs             # Library & binary entry points (CLI, signals, logging, mimalloc)
├── metrics/                     # Modular runtime telemetry & security state
│   ├── mod.rs                   # ServerMetrics facade and snapshots
│   ├── connections.rs           # Active & recent incoming/outgoing connection tracking
│   ├── history.rs               # Multi-tier throughput ring buffers
│   ├── process.rs               # Process RSS & open-FD sampling
│   ├── security.rs              # Client profiles, security events, ACL counters, and IP auto-ban
│   └── stream.rs                # Batched byte-counting AsyncRead/AsyncWrite wrapper
├── net/                         # Networking primitives
│   ├── acl.rs                   # Lock-free outbound SSRF/private-IP & CIDR ACL
│   ├── dns.rs                   # SWR + negative-cached DNS cache with singleflight & FxHash
│   ├── io_uring_engine.rs       # Runtime-probed Linux io_uring engine & zero-copy splice(2)
│   ├── ktls.rs                  # Opt-in Linux Kernel TLS 1.3 offload (SOL_TLS TX+RX)
│   ├── quic_cc.rs               # Custom loss-tolerant BBRv2-style QUIC congestion controller
│   ├── tcp.rs                   # Dual-stack/SO_REUSEPORT listeners, TCP BBR, & Happy Eyeballs
│   ├── udp_batch.rs             # Linux recvmmsg/sendmmsg UDP batching with cross-platform fallback
│   └── util.rs                  # Thread-local IP table, pooled UDP buffers, & sharded counters
├── processor/                   # Protocol connection & session processors
│   ├── trojan/                  # Trojan TCP/UDP relay
│   └── tuic/                    # TUIC v5 sessions, commands, and inline UDP reassembly
├── protocol/                    # Wire framing & address codecs (Trojan & TUIC v5)
└── server/                      # Protocol servers, TLS, and runtime monitor
    ├── mod.rs                   # ServerManager lifecycle, concurrent stop, & hot-reload
    ├── monitor/                 # HTTP/SSE monitor, auth middleware, dashboard, and /metrics
    ├── resolver.rs              # Peer-aware dynamic TLS certificate resolver
    ├── tls.rs                   # Post-quantum TLS 1.3 provider, Ticketer, & TlsCertManager
    ├── trojan.rs                # Trojan TLS server (with opt-in SO_REUSEPORT & kTLS)
    ├── trojan_fallback.rs       # Plaintext zero-copy splice & TLS fallback handler
    └── tuic.rs                  # TUIC v5 QUIC server (FastQuicUdpSocket & SO_REUSEPORT)
tests/
├── end_to_end.rs                # Loopback E2E tests (TUIC v5, 0-RTT, Trojan, ACL, Monitor)
└── properties.rs                # Property & invariant regression test suite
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
   # tcp_listeners = 1 # Increase (>1) on Linux for SO_REUSEPORT multi-acceptor TCP sharding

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
   # io_uring = true # Auto-enabled on Linux 5.10+ (falls back automatically if unavailable or non-Linux)
   # ktls = false # Opt-in Linux kTLS 1.3 offload (recommended only for NICs with hardware kTLS; software kTLS is slower than userspace aws-lc-rs)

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
   - `RUST_LOG`: override log verbosity with bare levels (`info`, `debug`) or full per-target `Targets` directives (e.g. `RUST_LOG="info,iway::server::tuic=debug"`; default: `info` in release, `debug` in debug builds)
   - `IWAY_LOG_DIR`: override daily rolling log directory (default: `logs/` next to executable)

   On Unix, send `SIGHUP` to hot-reload users, TLS certificates, outbound ACL rules, and monitor auth/theme/refresh interval from `config.toml` without restarting:

   ```sh
   kill -HUP <pid>
   ```

   On Linux servers handling high QUIC/UDP and WAN TCP throughput, raising kernel socket buffer ceilings lets iWay's 16 MiB UDP buffer request take full effect and enables kernel TCP BBR:

   ```sh
   sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
   sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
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
- `quinn` + `quinn-proto` + `quinn-udp` (`fast-apple-datapath`) — QUIC protocol stack, custom BBRv2 congestion control, and batched UDP I/O
- `rustls` + `aws-lc-rs` — post-quantum TLS 1.3 (`X25519MLKEM768` / `SECP256R1MLKEM768`) and stateless tickets
- `mimalloc` — high-performance multi-threaded global allocator
- `io-uring` + `libc` (Linux-only) — runtime-probed `io_uring`, `recvmmsg`/`sendmmsg`, and `splice(2)` acceleration
- `axum` — runtime monitor HTTP/SSE & Prometheus server
- `criterion` (dev) — hot-path and throughput benchmarking
- TUIC v5 specification — see [TUIC_V5.md](TUIC_V5.md)
- See [Cargo.toml](Cargo.toml) for the full dependency list

## Contributing

Issues and pull requests are welcome. Please familiarize yourself with the project structure and existing code before contributing.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
