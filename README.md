![iWay — High-Speed Post-Quantum Proxy](assets/iway-icon-1280x640.png)

# iWay

High-performance TUIC v5 (QUIC / UDP / TCP) and Trojan (TLS 1.3 / TCP / UDP) multi-protocol proxy server for Linux, macOS, and Windows.

## Project Overview

iWay is a high-performance network proxy server written in Rust. It supports **TUIC v5** over QUIC (with 0-RTT early data, a custom WAN-resilient BBRv2-style congestion controller with selectable `bbr` / `cubic` / `new_reno`, Internet-safe 1452 B path MTU discovery, zero-overhead batched UDP I/O, zero-copy UDP fragment reassembly, and opt-in `SO_REUSEPORT` sharding), **Trojan** over TLS 1.3 (with a zero-thrash `FastTlsStream` built on `rustls::server::UnbufferedServerConnection` and pooled slabs, transparent HTTP/HTTPS fallback, zero-copy Linux `splice(2)` plaintext fallback, opt-in Linux kTLS 1.3 offload, and opt-in `SO_REUSEPORT` TCP sharding), Linux `io_uring` + `recvmmsg`/`sendmmsg` acceleration (with automatic cross-platform fallbacks), atomic two-phase `SIGHUP` hot-reloading, and an optional real-time web monitoring dashboard with Prometheus `/metrics`.

GitHub Actions are used to test across Linux, macOS, and Windows and build release binaries.

Note:

1. iWay is under active development. Check the release notes for the currently supported protocols and deployment guidance.
2. For production deployments, it is strongly recommended to use your own `server.crt` and `server.key`. Release archives include the configuration template, but do not include TLS certificates or private keys.

## Features

- **TUIC v5** over QUIC:
  - TCP relay, native UDP datagrams, and QUIC-stream UDP relay with 0-RTT early data (`ServerSessionMemoryCache`) and ALPN `h3` / `h3-29` / `tuic`
  - Configurable congestion control (`[tuic].congestion_control`: `bbr` default | `cubic` | `new_reno`), defaulting to a custom **WAN-resilient BBRv2-style controller** (`TuicBbrController`):
    - `512 KiB` initial window, `128 KiB` `min_cwnd`, `128 MiB` max cwnd, and `2.0× BDP` steady-state cruising
    - Per-ACK-batch `sent`-timestamped delivery-rate estimation with exact pre-ACK in-flight app-limited detection so sparse/medium web-browsing bursts and idle gaps never dilute `BtlBw` or prematurely exit `Startup`
    - Tolerates up to `5%` steady-state (`8%` `Startup`) random WAN/ISP UDP loss without collapsing `cwnd`, floors `inflight_hi` at delivered BDP under heavy congestion, holds `2.50×` `ProbeBw` upward probes for 2 full RTTs with `Startup` re-entry on `>= 25%` bandwidth discovery, and uses a pacer-safe `1.0× BDP` `ProbeRtt` every 20 s
  - `32 MiB` stream / `64 MiB` connection / `64 MiB` send flow-control windows, `8 MiB` QUIC datagram buffers, `16 MiB` tuned UDP socket buffers (with automatic startup warning if OS buffers fall below `1 MiB`), `send_fairness = true` (prevents bulk streams from starving sibling TCP/UDP streams), `initial_rtt = 100ms`, RFC-safe `initial_mtu = 1200` / `min_mtu = 1200`, Internet-safe PLPMTUD (`upper_bound = 1452`, `600s` RFC 8899 re-probe interval), and RFC-default `ack_frequency_config = None`
  - Zero-overhead `FastQuicUdpSocket` (`AsyncUdpSocket`) backed by `quinn-udp` (`fast-apple-datapath` `sendmsg_x`/`recvmsg_x` batching on Apple, `UDP_SEGMENT` GSO + `UDP_GRO` + `recvmmsg` on Linux)
  - Opt-in multi-socket `SO_REUSEPORT` sharding (`[tuic].udp_endpoints`, `1..=64`) for multi-core Linux scaling
  - Allocation-free `Packet::parse_bytes`, zero-spawn Native UDP fast path with lock-free IPv4 target caching (`AtomicU64`) and coalesced timestamps, and contiguous zero-copy in-order UDP fragment reassembly (`BytesMut` fast path with lazy out-of-order spill and O(1) expiry tracking)
- **Trojan** over TLS 1.3:
  - TCP and UDP relay (with TX/RX UDP packet counters) and transparent plaintext & failed-auth HTTP/HTTPS fallback (with hot-reloadable `fallback_addr`)
  - O(1) per-instance random-keyed open-addressed authentication table with constant-time 56-byte (`ct_eq_56`) verification and zeroizing drop
  - Zero-thrash `FastTlsAcceptor` / `FastTlsStream` built directly on `rustls::server::UnbufferedServerConnection` with thread-local pooled slabs (16 KiB handshake slabs, 256 KiB RX slab eliminating `DeframerVecBuffer`'s 4 KiB read/shrink thrashing, and pre-zeroed 320 KiB TX slab)
  - 512-byte uninitialized stack-buffered request parser (zero heap allocation on the request header), lazy pooled 256 KiB `AdaptiveCopyBuf` (`ReadBuf::uninit`, progress-aware half-close draining, 0 bytes on idle directions), and dual-stack TCP listener (`IPV6_V6ONLY = false` on `[::]`, `1024` backlog)
  - Opt-in Linux Kernel TLS 1.3 offload (`[runtime].ktls`, default `false` — recommended only for bare-metal NICs with hardware kTLS offload; userspace `FastTlsStream` is faster than software kTLS on VPS/cloud VMs)
  - Opt-in multi-acceptor `SO_REUSEPORT` TCP sharding (`[trojan].tcp_listeners`, `1..=64`)
- **Post-quantum TLS 1.3 only** (`aws-lc-rs`):
  - Prefers hybrid `X25519MLKEM768` and `SECP256R1MLKEM768` key exchange ahead of classical ECDHE (`X25519`, `secp256r1`, `secp384r1`), and prioritizes `TLS13_AES_128_GCM_SHA256` ahead of `AES_256_GCM` and `ChaCha20-Poly1305` for maximum hardware AES-NI/VAES/ARMv8-Crypto throughput
  - Stateless rotating RFC 5077 session tickets (`Ticketer`) for Trojan TCP, stateful 4096-entry session cache for TUIC 0-RTT (RFC 8446 §8.1), and TLS 1.2 strictly disabled
- **Linux High-Performance I/O (with automatic non-Linux fallbacks)**:
  - Runtime-probed Linux `io_uring` data-plane engine (`[runtime].io_uring`, default `true`, `1024`-entry ring) using an `eventfd`-woken 0%-idle-CPU driver thread for batched `IORING_OP_SENDMSG` submissions; automatically falls back if disabled, blocked by Docker/seccomp, or running on older kernels / non-Linux OSes
  - Batched UDP `recvmmsg(2)` / `sendmmsg(2)` (up to 64 datagrams per syscall on Linux glibc & musl), `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (16 MiB target with graceful fallback ladder), and pooled on-demand 64 KiB UDP receive buffers (`socket.readable().await`) cutting idle UDP association RAM by ~95%
  - Zero-copy kernel-to-kernel Linux `splice(2)` forwarding (`512 KiB` pipes with `SPLICE_F_MORE` record coalescing) for Trojan plaintext fallback and opt-in kTLS
  - Best-effort Linux kernel TCP BBR (`TCP_CONGESTION = "bbr"`), `TCP_FASTOPEN`, and `TCP_USER_TIMEOUT = 60s` on TCP sockets while preserving kernel TCP buffer auto-tuning
- **High-throughput, low-allocation data plane**:
  - `mimalloc` global allocator and fat-LTO release builds
  - Zero-copy 128-chunk vectored QUIC→TCP relay with `256 KiB → 2 MiB` TCP→QUIC slabs and non-blocking `try_read_buf` coalescing (up to `256 KiB`), batched atomic byte counters (`256 KiB` flush threshold), inline per-connection counters with allocation-free close recording, and 64-byte cache-line-padded / sharded counters (`CachePadded`, `ShardedCounter`)
  - Bounded stale-while-revalidate DNS cache (`60s` fresh + `30s` background refresh), `5s` bounded negative caching, cancellation-safe singleflight deduplication, `FxBuildHasher`, fast IP-literal pre-filter, and generation-checked thread-local local-IP table
  - RFC 8305 Happy Eyeballs parallel TCP dialing with `TCP_NODELAY` and TCP keepalive
  - Saturation-safe accept loops (permit-before-accept with continuous `JoinSet` reaping) and concurrent `ServerManager::stop()` bounded by a single root `CancellationToken` and `shutdown_grace_period`
- **Atomic hot-reloading & pre-flight validation**:
  - `--check` / `-t` CLI mode validates `config.toml`, CIDRs, and TLS certificates/keys before restarting or reloading
  - Automatic TLS certificate renewal watcher tracking `FileIdentity` (mtime, length, and Unix `dev`/`ino` to catch symlink swaps and atomic same-second renames)
  - Two-phase atomic Unix `SIGHUP` hot-reload (`prepare_reload` / `commit_reload`) for users, TLS certificates, Trojan `fallback_addr`, outbound ACL rules, security ban/whitelist settings, and monitor auth/theme/refresh interval without dropping active connections — automatically warning if restart-required static fields changed
- **Built-in security controls**:
  - Automatic IP banning on repeated authentication failures with IP whitelist support
  - Lock-free per-`ServerManager` outbound SSRF/private-network & CIDR ACL blocking (`block_private_outbound`, `blocked_outbound_cidrs`) enforced across TUIC TCP/UDP and Trojan TCP/UDP (canonicalizing IPv4-mapped IPv6 addresses), with audit-only `ACL Blocked` client events and counters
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
├── common.rs                    # Shared leaf primitives (SecretBytes, ShardedCounter, ActivityTracker, FxHash)
├── authenticate/                # O(1) Trojan & TUIC authentication managers
├── config.rs                    # Configuration types, validation, restart-diffing, and loading
├── lib.rs / main.rs             # Library & binary entry points (CLI, signals, logging, mimalloc)
├── metrics/                     # Modular runtime telemetry & security state
│   ├── mod.rs                   # ServerMetrics facade and snapshots
│   ├── clients.rs               # Per-client profiles & recent security/connection event ring
│   ├── connections.rs           # Active & deferred-format recent closed connection tracking
│   ├── history.rs               # Multi-tier throughput ring buffers
│   ├── process.rs               # Process RSS & open-FD sampling
│   ├── protocol.rs              # Per-protocol counters & RAII active-count guards
│   ├── security.rs              # Auto-ban state, whitelist, and security counters
│   └── stream.rs                # Batched byte-counting AsyncRead/AsyncWrite wrapper
├── net/                         # Networking primitives
│   ├── acl.rs                   # Lock-free outbound SSRF/private-IP & CIDR ACL
│   ├── dns.rs                   # SWR + negative-cached DNS cache with singleflight & FxHash
│   ├── fast_tls.rs              # Zero-thrash UnbufferedServerConnection TLS 1.3 stream with pooled slabs
│   ├── io_uring_engine.rs       # Runtime-probed Linux io_uring UDP engine
│   ├── ktls.rs                  # Opt-in Linux Kernel TLS 1.3 offload (SOL_TLS TX+RX)
│   ├── local_ip.rs              # Generation-checked thread-local local-IP table & IPv4-mapped helpers
│   ├── quic_cc.rs               # Custom WAN-resilient BBRv2-style QUIC congestion controller
│   ├── quic_udp.rs              # FastQuicUdpSocket (AsyncUdpSocket over quinn-udp)
│   ├── relay.rs                 # Pooled AdaptiveCopyBuf, half-close drain, & Linux zero-copy splice(2)
│   ├── tcp.rs                   # Dual-stack/SO_REUSEPORT listeners, TCP BBR, & Happy Eyeballs
│   ├── udp.rs                   # Tuned UDP socket binding & dual-stack proxy UDP sockets
│   ├── udp_batch.rs             # Linux recvmmsg/sendmmsg UDP batching with cross-platform fallback
│   └── util.rs                  # Syscall wrappers & net utility re-exports
├── processor/                   # Protocol connection & session processors
│   ├── outbound.rs              # Unified outbound TCP dialing & UDP DNS/ACL resolution
│   ├── trojan/                  # Trojan TCP/UDP relay & plaintext/TLS fallback handler
│   └── tuic/                    # TUIC v5 sessions, commands, and zero-copy UDP reassembly
├── protocol/                    # Wire framing & shared address codecs (Trojan & TUIC v5)
└── server/                      # Protocol servers, TLS, and runtime monitor
    ├── mod.rs                   # ServerManager lifecycle, concurrent stop, & 2-phase hot-reload
    ├── monitor/                 # HTTP/SSE monitor, auth middleware, dashboard assets, & /metrics
    ├── resolver.rs              # Peer-aware dynamic TLS certificate resolver
    ├── tls.rs                   # Post-quantum TLS 1.3 provider, Ticketer, & TlsCertManager
    ├── trojan.rs                # Trojan TLS server (FastTlsAcceptor, opt-in SO_REUSEPORT & kTLS)
    └── tuic.rs                  # TUIC v5 QUIC server (FastQuicUdpSocket, configurable CC, & SO_REUSEPORT)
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
   # fallback_addr = "127.0.0.1:80" # Hot-reloadable; defaults to built-in 404 response if omitted
   # tcp_listeners = 1 # Set to 4..=cores on multi-core Linux servers for SO_REUSEPORT TCP sharding

   [tuic]
   enabled = true
   server_addr = "[::]:443"
   cert_path = "server.crt"
   key_path = "server.key"
   # udp_endpoints = 1 # Set to 4..=cores on multi-core Linux servers for SO_REUSEPORT QUIC sharding
   # congestion_control = "bbr" # bbr (WAN loss-tolerant BBRv2-style, default) | cubic | new_reno
   ```

   Runtime, monitor, and security sections:

   ```toml
   [udp_session]
   session_timeout = 30
   socket_timeout = 10
   # max_sessions = 1024
   # max_reassembly_bytes_per_session = 1048576

   [runtime]
   # worker_threads = 4 # Defaults to available CPU cores
   max_connection_tasks = 4096
   max_tasks_per_connection = 512
   max_datagrams_per_connection = 512
   max_tuic_connections = 1024
   tcp_connect_timeout = 10
   tls_handshake_timeout = 10
   auth_timeout = 10
   shutdown_grace_period = 5
   # io_uring = true # Auto-enabled on Linux 5.10+ (falls back automatically if unavailable or non-Linux)
   # ktls = false # Opt-in Linux kTLS 1.3 offload (recommended only for NICs with hardware kTLS; userspace FastTlsStream is faster than software kTLS)

   [monitor]
   enabled = false
   listen_addr = "127.0.0.1:9090"
   # auth_token = "replace-with-strong-token" # Hot-reloadable; supports Bearer and Basic auth
   refresh_interval_ms = 1000
   max_clients = 16
   # theme = "midnight" # midnight | obsidian | terminal | daylight | nord (hot-reloadable)

   [security]
   auto_ban_enabled = true
   max_failures = 20
   window_secs = 300
   ban_duration_secs = 900
   # whitelist = ["127.0.0.1", "::1"] # Hot-reloadable
   cert_check_interval_secs = 60
   # block_private_outbound = false # Hot-reloadable; set true on cloud VPSes to block SSRF to private/loopback/IMDS IPs
   # blocked_outbound_cidrs = ["169.254.169.254/32"] # Hot-reloadable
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

   On Unix, send `SIGHUP` to atomically hot-reload users, TLS certificates, Trojan `fallback_addr`, outbound ACL rules, security settings, and monitor auth/theme/refresh interval from `config.toml` without restarting:

   ```sh
   kill -HUP <pid>
   ```

### Production Linux Tuning

For maximum TUIC (QUIC/UDP) and Trojan (TLS/TCP) throughput on Linux servers:

1. **Raise kernel UDP buffer ceilings & enable TCP BBR** (without this, non-root Linux deployments fall back to `208 KiB` UDP socket buffers and iWay logs a startup warning):

   ```sh
   sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
   sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr
   ```

2. **Scale across CPU cores with `SO_REUSEPORT`**: on multi-core Linux servers serving many concurrent connections, set `[tuic].udp_endpoints = 4` (or up to your core count) and `[trojan].tcp_listeners = 4` to shard QUIC `EndpointDriver` tasks and TCP acceptors across cores.
3. **Congestion control A/B testing**: `[tuic].congestion_control` defaults to `"bbr"` (tuned for lossy WANs), and can be switched to `"cubic"` or `"new_reno"` per deployment if your ISP path behaves better with loss-based control.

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
# Run all unit tests, end-to-end integration tests, property tests, and benchmark smoke checks:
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
- `quinn` + `quinn-proto` + `quinn-udp` (`fast-apple-datapath`) — QUIC protocol stack, custom WAN-resilient BBRv2 congestion control, and batched UDP I/O
- `rustls` + `aws-lc-rs` — post-quantum TLS 1.3 (`X25519MLKEM768` / `SECP256R1MLKEM768`), `UnbufferedServerConnection` `FastTlsStream`, and stateless tickets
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
