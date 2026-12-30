![iWay — High-Speed Post-Quantum Proxy](assets/iway-icon-1280x640.png)

# iWay

High-performance TUIC v5 (QUIC / UDP / TCP) and Trojan (TLS 1.3 / TCP / UDP) multi-protocol proxy server for Linux, macOS, and Windows.

## Project Overview

iWay is a high-performance network proxy server written in Rust. It supports **TUIC v5** over QUIC (with 0-RTT early data, a custom WAN-resilient BBRv2-style congestion controller with selectable `bbr` / `cubic` / `new_reno`, Internet-safe 1452 B path MTU discovery, RFC 9000 standard ACK cadence, zero-`bzero` `FastQuicUdpSocket` send/recv paths, batched native UDP datagram bursts, zero-copy UDP fragment reassembly, and opt-in `SO_REUSEPORT` sharding), **Trojan** over TLS 1.3 (with a zero-copy `FastTlsStream` powered by a direct `aws-lc-rs` scatter/gather TLS 1.3 record engine handed off from `rustls::server::UnbufferedServerConnection` + `KernelConnection`, transparent HTTP/HTTPS fallback, zero-copy Linux `splice(2)` plaintext fallback, opt-in Linux kTLS 1.3 offload, and opt-in `SO_REUSEPORT` TCP sharding), Linux `io_uring` + `recvmmsg`/`sendmmsg` acceleration (with automatic cross-platform fallbacks), isolated per-instance runtime services (`AppContext`, `DnsResolver`), atomic two-phase `SIGHUP` hot-reloading, and an optional Cargo-feature-gated (`monitor`) real-time web monitoring dashboard with Prometheus `/metrics`.

GitHub Actions are used to test across Linux, macOS, and Windows and build release binaries.

Note:

1. iWay is under active development. Check the release notes for the currently supported protocols and deployment guidance.
2. For production deployments, it is strongly recommended to use your own `server.crt` and `server.key`. Release archives include the configuration template, but do not include TLS certificates or private keys.

## Features

- **TUIC v5** over QUIC:
  - TCP relay, native UDP datagrams, and QUIC-stream UDP relay with 0-RTT early data (`ServerSessionMemoryCache`) and ALPN `h3` / `h3-29` / `tuic`
  - Configurable congestion control (`[tuic].congestion_control`: `bbr` default | `cubic` | `new_reno`), defaulting to a custom **WAN-resilient BBRv2-style controller** (`TuicBbrController`):
    - `512 KiB` initial window, `32 KiB` `min_cwnd`, `128 MiB` max cwnd, and `1.35× BDP` steady-state cruising (`1.65×` upward probes with `1.00×` drain, keeping Quinn's pacer fed across jittery WAN links while preventing multi-RTT bufferbloat)
    - Per-ACK-batch `sent`-timestamped delivery-rate estimation with exact pre-ACK in-flight app-limited detection so sparse/medium web-browsing bursts and idle gaps never dilute `BtlBw` or prematurely exit `Startup`
    - Tolerates up to `5%` steady-state (`8%` `Startup`) random WAN/ISP UDP loss without collapsing `cwnd`, floors `inflight_hi` at delivered BDP under heavy congestion, holds `1.65×` `ProbeBw` upward probes for 2 full RTTs with `Startup` re-entry on `>= 25%` bandwidth discovery, and triggers true post-drain `ProbeRtt` only when `srtt` stays elevated past 20 s (re-seeding `min_rtt` on genuine `>= 1.5×` path migrations without ratcheting on `ack_delay`)
  - `64 MiB` stream / `128 MiB` connection / `128 MiB` send flow-control windows, `1 MiB` TX / `2 MiB` RX QUIC datagram buffers (preventing multi-second UDP bufferbloat), `16 MiB` tuned UDP socket buffers (with automatic startup warning if OS buffers fall below `1 MiB`), `send_fairness = true` (prevents bulk streams from starving sibling TCP/UDP streams), `initial_rtt = 100ms`, RFC-safe `initial_mtu = 1200` / `min_mtu = 1200`, Internet-safe PLPMTUD (`upper_bound = 1452`, `600s` RFC 8899 re-probe interval), and RFC 9000 standard ACK cadence (`ack_frequency_config(None)`, `packet_threshold = 3`) for minimal ACK-induced jitter
  - Zero-overhead `FastQuicUdpSocket` (`AsyncUdpSocket`) backed by `quinn-udp` with socket-level `EcnSockCache` (`IP_TOS`/`IPV6_TCLASS` caching on macOS & Linux eliminating per-packet ECN `cmsg` setup), direct `sendto(2)` single-packet sends, direct Linux `UDP_SEGMENT` GSO `sendmsg(2)` fast path with a minimal stack `cmsg` (auto-delegating NIC errors to `quinn-udp` GSO fallback), `fast-apple-datapath` zero-`bzero` `MaybeUninit` `sendmsg_x` on macOS, `UDP_GRO` + `recvmmsg` on Linux, and `readable_armed` single-syscall empty-drain `poll_recv`
  - Opt-in multi-socket `SO_REUSEPORT` sharding (`[tuic].udp_endpoints`, `1..=64`) for multi-core Linux scaling (`2.5×+` throughput on 4 cores vs 1 endpoint, scaling linearly across independent `EndpointDriver` tasks), paired with unprivileged Linux `SO_ATTACH_REUSEPORT_CBPF` tagged-DCID routing (`TaggedCidGenerator`) for seamless Wi-Fi ↔ 5G QUIC connection migration and **zero-drop rolling upgrades** on Linux (old 1-RTT QUIC streams drain uninterrupted while new handshakes route to the new worker)
  - Direct IPv4/IPv6 slice address parsing, allocation-free `Packet::parse_bytes` with 64 KiB slab reuse across UDP bursts, zero-spawn Native UDP fast path with lock-free IPv4 target caching (`AtomicU64`), IP-family-split **batched burst draining** with lazy IPv4 fallback (drains up to 64 already-queued QUIC datagrams via `Waker::noop()` + zero-copy `Bytes::slice_ref` into a single `sendmmsg`/`io_uring` submission while preserving a 0-latency single-packet path), and capacity-capped zero-copy in-order UDP fragment reassembly (`BytesMut` fast path with lazy out-of-order spill and coarse-clock O(1) expiry tracking)
- **Trojan** over TLS 1.3:
  - TCP and UDP relay (with TX/RX UDP packet counters) and transparent plaintext & failed-auth HTTP/HTTPS fallback (with hot-reloadable `fallback_addr` and bounded pre-auth header/body limits)
  - O(1) per-instance random-keyed open-addressed authentication table with constant-time 56-byte (`ct_eq_56`) verification and zeroizing drop
  - Zero-copy `FastTlsAcceptor` / `FastTlsStream` (`DirectTlsEngine`): drives the TLS 1.3 handshake on `rustls::server::UnbufferedServerConnection`, then hands off via `rustls::kernel::KernelConnection` to direct `aws-lc-rs` `LessSafeKey::{seal_out_of_place_scatter, open_separate_gather}` with split-nonce `RecordIv` (`hi: [u8; 4]` + `lo: u64` single-XOR nonce), fast-path inner-plaintext stripping, and hoisted-capacity multi-record sealing over thread-local pooled slabs (16 KiB handshake slabs, 256 KiB RX slab with 64 KiB compaction threshold, pre-zeroed 320 KiB TX slab, and pooled `rx_plain` recycling) — eliminating per-record `PrefixedPayload` `malloc`/`bzero`/`free` and double `memmove` while supporting full RFC 8446 `AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305`, peer & confidentiality-limit `KeyUpdate`, and `close_notify`
  - 512-byte uninitialized stack-buffered request parser (zero heap allocation on the request header), `relay_fast_tls` combining lazy zero-slab idle upload probing (`poll_read_cipher` without allocating an upload slab on download-only connections), zero-copy `DirectUploadBuf` (pre-initialized pooled upload slab decrypting straight from `rx_cipher` via `open_separate_gather`), immediate `tx_cipher` flush on wakeup, and compile-time-specialized contiguous pooled 256 KiB `AdaptiveCopyBuf` (`poll_copy_with::<const PRE_INIT: bool>`, `ReadBuf::uninit`, progress-aware half-close draining, single contiguous `write(2)` + symmetric readahead), and dual-stack TCP listener (`IPV6_V6ONLY = false` on `[::]`, `1024` backlog)
  - Opt-in Linux Kernel TLS 1.3 offload (`[runtime].ktls`, default `false` — recommended only for bare-metal NICs with hardware kTLS offload; userspace `FastTlsStream`'s direct `aws-lc-rs` engine is faster than software kTLS on VPS/cloud VMs and supports in-place `KeyUpdate`)
  - Opt-in multi-acceptor `SO_REUSEPORT` TCP sharding (`[trojan].tcp_listeners`, `1..=64`)
- **Post-quantum TLS 1.3 only** (`aws-lc-rs`):
  - Prefers hybrid `X25519MLKEM768` and `SECP256R1MLKEM768` key exchange ahead of classical ECDHE (`X25519`, `secp256r1`, `secp384r1`), and prioritizes `TLS13_AES_128_GCM_SHA256` ahead of `AES_256_GCM` and `ChaCha20-Poly1305` for maximum hardware AES-NI/VAES/ARMv8-Crypto throughput
  - Stateless rotating RFC 5077 session tickets (`Ticketer`) for Trojan TCP, stateful 4096-entry session cache for TUIC 0-RTT (RFC 8446 §8.1), and TLS 1.2 strictly disabled
- **Linux High-Performance I/O (with automatic non-Linux fallbacks)**:
  - Opt-in runtime-probed Linux `io_uring` UDP engine (`[runtime].io_uring`, default `false`, `1024`-entry ring) using an `eventfd`-woken driver thread; by default direct per-worker `sendmmsg(2)` is used across both `Dual` and `Split` UDP sockets to avoid cross-thread hop overhead
  - Batched UDP `recvmmsg(2)` / `sendmmsg(2)` (up to 64 datagrams per syscall on Linux glibc & musl), `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (16 MiB target with graceful fallback ladder), and thread-local pooled 64 KiB UDP receive buffers (`socket.readable().await`) cutting idle UDP association RAM by ~95%
  - Zero-copy kernel-to-kernel Linux `splice(2)` forwarding (lazily acquired `256 KiB` pooled pipes with cached `EPERM` ceiling, `SPLICE_F_MOVE | SPLICE_F_NONBLOCK`, 2-syscall steady-state draining + non-blocking `POLLOUT` pipe-slot probing on backpressure, kTLS `SOL_TLS` control-record probing, and compiled-out sharded telemetry counters in headless `--no-default-features` builds) for Trojan plaintext fallback and opt-in kTLS
  - Best-effort Linux kernel TCP BBR (`TCP_CONGESTION = "bbr"`), `TCP_QUICKACK`, `TCP_FASTOPEN`, and `TCP_USER_TIMEOUT = 60s` on TCP sockets while preserving kernel TCP buffer auto-tuning
- **High-throughput, low-allocation data plane**:
  - Platform-tuned global allocator behind the default `allocator` feature (`jemalloc` on Linux/macOS, `mimalloc` on Windows), tuned Tokio multi-thread runtime (`event_interval = 31`), static `ManagedServer` / `StagedReload` enum dispatch (zero `async-trait` boxing), compiled-out release `trace!` (`tracing/release_max_level_debug`, with unused `quinn`/`rustls` `log` bridges disabled), and fat-LTO release builds
  - Pooled QUIC→TCP chunk coalescing (merging small ~1.35 KiB QUIC packet fragments into one contiguous `write(2)` syscall while immediately releasing Quinn `Bytes` buffers) with `MaybeUninit<IoSlice>` fallback for large chunks, `64 KiB → 1 MiB` TCP→QUIC slabs avoiding redundant `EAGAIN` `try_read_buf` syscalls on short reads, cold-outlined `BatchedByteCounter` (`256 KiB` flush threshold), inline per-connection counters with allocation-free close recording, refcount-free MRU client-profile dispatch (`ClientOp`), and 64-byte cache-line-padded / sharded counters (`CachePadded`, `ShardedCounter`)
  - Zero-syscall OS coarse monotonic clock (`CLOCK_UPTIME_RAW_APPROX` on macOS commpage / `CLOCK_MONOTONIC_COARSE` on Linux vDSO) powering DNS L1 TTL checks, connection lifecycle metrics, process health sampling, and TUIC fragment expiry
  - Per-instance `DnsResolver` with single-TLS L1 cache (`instance_id`-isolated, cached counter shard, non-invalidating misses on new domains), bounded stale-while-revalidate (`60s` fresh + `30s` background refresh), `5s` bounded negative caching, cancellation-safe singleflight deduplication, `FxBuildHasher`, fast IP-literal pre-filter, lock-free admin/non-admin outbound access checks, and a 15-entry single-cache-line local IPv4 table
  - RFC 8305 Happy Eyeballs parallel TCP dialing with `TCP_NODELAY` and TCP keepalive
  - Saturation-safe accept loops (permit-before-accept with continuous `JoinSet` reaping) and concurrent `ServerManager::stop()` bounded by a single root `CancellationToken` and `shutdown_grace_period`
- **Atomic hot-reloading & pre-flight validation**:
  - `--check` / `-t` CLI mode validates `config.toml` and TLS certificates/keys before restarting or reloading
  - Automatic TLS certificate renewal watcher tracking `FileIdentity` (mtime, length, and Unix `dev`/`ino` to catch symlink swaps and atomic same-second renames)
  - Two-phase atomic Unix `SIGHUP` hot-reload (`prepare_reload` / `commit_reload`) for users (including `admin` role & per-user limits), TLS certificates, Trojan `fallback_addr`, `[outbound]` source bindings, `[security].cert_check_interval_secs`, and monitor theme/refresh interval without dropping active connections — automatically warning if restart-required static fields changed
- **Simple role-based security & resource limits**:
  - **User `admin` role** (`admin = true` on `[[trojan.users]]` / `[[tuic.users]]`, default `false`, hot-reloadable live even for active connections):
    - Non-admin users are always blocked from loopback (`127.0.0.0/8`, `::1`), host-interface IPs, private LANs (`RFC 1918`, `ULA`, `CGNAT`), link-local / cloud IMDS (`169.254.169.254`), unspecified, broadcast, multicast, and IPv4-mapped IPv6 equivalents across both TCP and UDP.
    - Admin users can forward directly to loopback services (such as Monitor on `127.0.0.1:9090`), private LAN addresses, and the server's own public IP via automatic loopback hairpinning.
  - Strict pre-authentication resource limits (bounded TLS handshake/control buffers, bounded HTTP fallback headers/bodies, bounded TUIC pre-auth buffering, and capacity-accounted UDP reassembly limits), `Zeroizing` plaintext config & secret buffers (`SecretString` / `SecretBytes`), and exclusive `0600` Unix permissions when generating new config templates
  - Optional hot-reloadable outbound socket source bindings (`[outbound]` `bind_v4`, `bind_v6`, `bind_interface`)
  - Per-client IP and per-user UUID traffic telemetry, optional hot-reloadable per-user `max_connections` caps, and zero-overhead lock-free GCRA `max_bytes_per_sec` bandwidth pacing
- **Real-time runtime monitor & observability**:
  - Optional Axum HTTP/SSE dashboard (`/`), JSON status/history/events APIs, health check (`/healthz`), and alert-ready Prometheus exposition endpoint (`/metrics`, with `# HELP` descriptions, rolling `tx`/`rx` bytes/sec gauges, `iway_server_up`, configured connection caps, TUIC/Trojan TCP & UDP packet/byte counters, process health, TLS cert expiry, DNS cache stats, and Linux `io_uring`/splice/kTLS counters)
  - 6 built-in themes (`midnight`, `obsidian`, `terminal`, `daylight`, `nord`, and `mono` — *Mono Instrument* flat monochrome sheet) with live theme switching, `Comfortable`/`Compact` density toggle, tactile micro-visualizations (2×22 live TX/RX dot strip, 2×16 dot-matrix connection slot gauges, 8-column vertical relay block meter, segmented split bars), interactive hover-crosshair SVG charts (`5m`–`7d`), live connection/client/user inspection with search, and CSV/JSON export
  - Designed to stay bound on loopback (`127.0.0.1:9090`) with no token ceremony — simply connect through an `admin = true` proxy user (accessing `http://127.0.0.1:9090` or `http://<server-ip>:9090` via loopback hairpinning) or an SSH tunnel
- **Automatic loopback hairpinning** (for `admin = true` users) when the proxy target resolves to the server itself:

  | Original Address Type | Mapped Address | Port      |
  | --------------------- | -------------- | --------- |
  | IPv4                  | `127.0.0.1`    | Unchanged |
  | IPv6                  | `::1`          | Unchanged |

## Directory Structure

```text
assets/
└── iway-icon-1280x640.png       # Project icon & social preview banner (1280x640)
src/
├── common.rs                    # Shared leaf primitives (SecretBytes, ShardedCounter, coarse_now_ns, ActivityTracker, FxHash)
├── runtime.rs                   # Per-instance AppContext composing metrics, DNS, outbound bindings, and kTLS/io_uring flags
├── authenticate/                # O(1) Trojan & TUIC authentication managers (with admin role flag)
├── config/                      # Modular configuration types, validation, restart-diffing, and loading
│   ├── mod.rs                   # Root Config facade, UserConfig (admin/limits), validation helpers, & file loader
│   ├── tuic.rs                  # TUIC v5 & congestion control config
│   ├── trojan.rs                # Trojan listener, users, & fallback config
│   ├── runtime.rs               # Runtime, task caps, kTLS/io_uring, & UDP session config
│   ├── outbound.rs              # Hot-reloadable outbound source IP/interface binding config
│   ├── security.rs              # TLS certificate reload watcher interval config
│   └── monitor.rs               # Monitor dashboard config
├── lib.rs / main.rs             # Library & binary entry points (CLI, signals, logging, allocator, Tokio runtime)
├── metrics/                     # Modular passive runtime telemetry
│   ├── mod.rs                   # ServerMetrics facade and snapshots
│   ├── clients.rs               # Per-client profiles (MRU TLS cache) & recent event ring
│   ├── connections.rs           # Active & deferred-format recent closed connection tracking
│   ├── handoff.rs               # Rolling-upgrade in-memory metrics handoff & drain telemetry
│   ├── history.rs               # Multi-tier throughput ring buffers
│   ├── process.rs               # Process RSS & open-FD sampling (coarse-clock cached)
│   ├── protocol.rs              # Per-protocol counters & RAII active-count guards
│   ├── stream.rs                # Cold-outlined BatchedByteCounter & CountingStream wrapper
│   └── users.rs                 # Per-user traffic counters, connection caps, & GCRA rate limiting
├── net/                         # Networking primitives
│   ├── acl.rs                   # Lock-free local/private outbound target guard (admin vs non-admin)
│   ├── dns/                     # Per-instance SWR + negative-cached DNS resolver
│   │   ├── mod.rs               # DnsResolver, instance-isolated single-TLS L1 cache, & free helpers
│   │   ├── cache.rs             # Bounded DashMap L2 cache, singleflight, & SWR refresh
│   │   └── parse.rs             # Fast IP-literal pre-filter, case-insensitive FNV hash, & family ordering
│   ├── fast_tls/                # Zero-copy direct aws-lc-rs TLS 1.3 stream & relay
│   │   ├── mod.rs               # Pooled handshake/bulk/upload slabs & re-exports
│   │   ├── direct.rs            # DirectTlsEngine (scatter/gather AEAD + KernelConnection KeyUpdate)
│   │   ├── handshake.rs         # FastTlsAcceptor, TLS 1.3 handshake driver, & engine handoff
│   │   ├── stream.rs            # FastTlsStream AsyncRead/AsyncWrite & zero-copy slice read
│   │   └── relay.rs             # relay_fast_tls (lazy idle probe, DirectUploadBuf, AdaptiveCopyBuf)
│   ├── io_uring_engine.rs       # Runtime-probed Linux io_uring UDP engine
│   ├── ktls.rs                  # Opt-in Linux Kernel TLS 1.3 offload (SOL_TLS TX+RX)
│   ├── local_ip.rs              # Single-cache-line local IPv4 table & IPv4-mapped helpers
│   ├── quic_bpf.rs              # Linux SO_ATTACH_REUSEPORT_CBPF tagged-DCID routing & rolling upgrades
│   ├── quic_cc.rs               # Custom WAN-resilient BBRv2-style QUIC congestion controller
│   ├── quic_udp.rs              # FastQuicUdpSocket (EcnSockCache, Linux GSO sendmsg, macOS sendmsg_x/sendto)
│   ├── relay/                   # Bidirectional stream relays
│   │   ├── mod.rs               # Half-close drain helpers & zero-copy TCP relay entry point
│   │   ├── adaptive.rs          # Pooled AdaptiveCopyBuf & HalfCloseDrainTimer
│   │   └── splice.rs            # Linux zero-copy splice(2) (lazy 256 KiB pooled pipes + kTLS control probing)
│   ├── tcp.rs                   # Dual-stack/SO_REUSEPORT listeners, TCP BBR/QUICKACK, & Happy Eyeballs
│   ├── udp.rs                   # Tuned UDP socket binding & dual-stack proxy UDP sockets
│   ├── udp_batch.rs             # Linux recvmmsg/sendmmsg UDP batching with cross-platform fallback
│   └── util.rs                  # Syscall wrappers & net utility re-exports
├── processor/                   # Protocol connection & session processors
│   ├── outbound.rs              # Unified outbound TCP dialing & UDP DNS/ACL resolution
│   ├── trojan/                  # Trojan TCP/UDP relay & plaintext/TLS fallback handler
│   └── tuic/                    # TUIC v5 sessions, batched native UDP, coalesced TCP, & UDP reassembly
├── protocol/                    # Decoupled wire framing & shared address codecs (Trojan & TUIC v5)
├── server/                      # Protocol servers, TLS, and optional runtime monitor
│   ├── mod.rs                   # ServerManager lifecycle, typed ManagedServer/StagedReload, & 2-phase hot-reload
│   ├── monitor/                 # Optional (`monitor` feature) HTTP/SSE monitor, 6-theme dashboard (incl. `mono`), /metrics, & update UI
│   ├── resolver.rs              # Peer-aware dynamic TLS certificate resolver
│   ├── tls.rs                   # Post-quantum TLS 1.3 provider, Ticketer, & TlsCertManager
│   ├── trojan.rs                # Trojan TLS server (FastTlsAcceptor, opt-in SO_REUSEPORT & kTLS)
│   └── tuic.rs                  # TUIC v5 QUIC server (FastQuicUdpSocket, configurable CC, & SO_REUSEPORT)
└── updater/                     # Optional (`monitor` feature) GitHub Releases self-updater & lightweight Unix supervisor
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
   # Full build (includes optional web monitor dashboard & Prometheus /metrics):
   cargo build --release

   # Lean headless proxy build (omits axum, serde_json, tokio-stream, reqwest, flate2, tar, zip):
   cargo build --release --no-default-features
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
   # tcp_listeners = 1 # Set to 4..=cores on multi-core Linux servers for SO_REUSEPORT multi-acceptor TCP sharding

   [[trojan.users]]
   uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
   password = "password1"
   # admin = true # Default false; admin users can access loopback, local-host hairpinning, and private LAN targets

   [tuic]
   enabled = true
   server_addr = "[::]:443"
   cert_path = "server.crt"
   key_path = "server.key"
   # udp_endpoints = 1 # Set to 4..=cores on multi-core Linux servers for SO_REUSEPORT QUIC sharding (2.5x+ on 4 cores, scales linearly with cores)
   # congestion_control = "bbr" # bbr (WAN loss-tolerant BBRv2-style, default) | cubic | new_reno

   [[tuic.users]]
   uuid = "e3f1c2b4a5d6478e9f0b1c2d3e4f5a6b"
   password = "password1"
   # admin = true # Default false; admin users can access loopback, local-host hairpinning, and private LAN targets
   ```

   Runtime, monitor, and security sections:

   ```toml
   [udp_session]
   session_timeout = 30
   socket_timeout = 10
   # max_sessions = 1024
   # max_reassembly_bytes_per_session = 1048576

   [runtime]
   # worker_threads = 4 # Defaults to available CPU cores (Tokio multi-thread runtime, event_interval=31)
   max_connection_tasks = 4096
   max_tasks_per_connection = 512
   max_datagrams_per_connection = 512
   max_tuic_connections = 1024
   tcp_connect_timeout = 10
   tls_handshake_timeout = 10
   auth_timeout = 10
   shutdown_grace_period = 5
   # upgrade_drain_timeout = 300 # Max seconds (1..=86400) an old supervised worker drains active TCP connections during a Monitor self-update
   # io_uring = false # Opt-in Linux 5.10+ io_uring UDP send engine (default false; direct per-worker sendmmsg(2) is faster under multi-core load)
   # ktls = false # Opt-in Linux kTLS 1.3 offload (bare-metal hardware kTLS NICs only; userspace FastTlsStream direct aws-lc-rs engine is faster than software kTLS and supports in-place KeyUpdate)

   [monitor]
   # Requires the default `monitor` Cargo feature (disabled when built with `--no-default-features`).
   # Keep listen_addr bound to 127.0.0.1 and access via an `admin = true` proxy user (or SSH tunnel).
   enabled = false
   listen_addr = "127.0.0.1:9090"
   refresh_interval_ms = 1000 # Hot-reloadable (100..=3600000 ms)
   max_clients = 16 # 1..=4096
   # Default dashboard theme (hot-reloadable; also switchable live in the browser UI):
   #   midnight (default) | obsidian | terminal | daylight | nord | mono (Mono Instrument precision monochrome sheet)
   # theme = "midnight"

   [security]
   # Hot-reloadable via SIGHUP.
   cert_check_interval_secs = 60 # 1..=2592000 (30d)

   [outbound]
   # All [outbound] fields are optional and hot-reloadable via SIGHUP.
   # bind_v4 = "203.0.113.10" # Optional source IPv4 for outbound TCP & UDP sockets
   # bind_v6 = "2001:db8::10" # Optional source IPv6 for outbound TCP & UDP sockets
   # bind_interface = "eth0" # Optional Linux SO_BINDTODEVICE / macOS IP_BOUND_IF outbound interface
   ```

4. **Validate & Run the Binary**

   ```sh
   # Pre-flight validate config.toml and TLS certificates/keys before starting or reloading:
   /path/to/iway --check config.toml

   # Start the server:
   /path/to/iway config.toml
   ```

   CLI options & environment variables:

   - `-t`, `--check`: validate configuration and TLS certificate/key files, then exit
   - `-V`, `--version`: print version and git commit
   - `-h`, `--help`: print usage help
   - `RUST_LOG`: override log verbosity with bare levels (`info`, `debug`) or full per-target `Targets` directives (e.g. `RUST_LOG="info,iway::server::tuic=debug"`; default: `info` in release, `debug` in debug builds)
   - `IWAY_LOG_DIR`: override daily rolling log directory (default: `logs/` next to executable, capped at 256 MiB/day; set `IWAY_LOG_DIR=none` to disable file logging in containers or systemd-journald)
   - `IWAY_NO_SUPERVISOR=1`: disable the Unix rolling-upgrade supervisor (default in Docker containers so `iway` runs directly as PID 1)

   Configuration parsing enforces strict schema validation (`deny_unknown_fields`), so misspelled keys fail fast on startup, `--check`, and `SIGHUP` (removed `v4.9` keys under `[monitor]`/`[security]`/`[outbound]` are absorbed with a deprecation warning for smooth upgrades, except legacy `[monitor].auth_token` paired with a non-loopback `listen_addr`, which fails closed).

   On Unix, send `SIGHUP` to atomically hot-reload users (including `admin` role & limits), TLS certificates, Trojan `fallback_addr`, `[outbound]` bindings, `[security].cert_check_interval_secs`, and monitor theme/refresh interval from `config.toml` without restarting:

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

2. **Scale across CPU cores with `SO_REUSEPORT`**: on multi-core Linux servers serving many concurrent connections, set `[tuic].udp_endpoints = 4` (or up to your core count) and `[trojan].tcp_listeners = 4` to shard QUIC `EndpointDriver` tasks and TCP acceptors across cores (`2.5×+` aggregate QUIC throughput on 4 cores vs 1 endpoint).
3. **Congestion control A/B testing**: `[tuic].congestion_control` defaults to `"bbr"` (tuned for lossy WANs), and can be switched to `"cubic"` or `"new_reno"` per deployment if your ISP path behaves better with loss-based control.
4. **Deployment templates (`systemd` & Docker)**:
   - See [deploy/iway.service](deploy/iway.service) for a hardened `systemd` unit (`CAP_NET_BIND_SERVICE` by default with optional `CAP_NET_ADMIN` for `bind_interface`, `UMask=0077`, `LimitNOFILE=1048576`, `SIGHUP` hot-reload, and self-update writable `/opt/iway`).
   - Build a multi-stage container image via `docker build -t iway .` (or headless: `docker build --build-arg CARGO_ARGS="--no-default-features" -t iway:headless .`). The runtime image runs as an unprivileged user with a read-only root-owned `/opt/iway/iway`, `IWAY_NO_SUPERVISOR=1`, and `IWAY_LOG_DIR=none` — mount your real `config.toml` read-only at `/etc/iway/config.toml`.
   - Prebuilt GitHub Release binaries cover Linux (`x86_64` & `aarch64`, both `gnu` and `musl`), macOS (`aarch64` & `x86_64`), and Windows (`x86_64`), accompanied by `.sha256sum` files and SLSA build provenance attestations.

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
| `/api/update/status` | `GET` | Current self-update check/download/restart status |
| `/api/update/check` | `POST` | Query GitHub Releases for a newer matching release binary |
| `/api/update/apply` | `POST` | Download, SHA-256 verify, pre-flight check, and perform rolling upgrade |

Monitor has no built-in token authentication (while still enforcing same-origin/CSRF checks on mutating `POST` routes and blocking direct DNS-rebinding `Host` headers); keep `[monitor].listen_addr = "127.0.0.1:9090"` and set `admin = true` on your own user under `[[tuic.users]]` / `[[trojan.users]]`, then open `http://127.0.0.1:9090` (or `http://<server-ip>:9090` via loopback hairpinning) through your proxy client. Non-admin users are always blocked from loopback and private targets.

### Dashboard Themes & Telemetry UI

The HTML dashboard at `/` supports 6 built-in themes configured via `[monitor].theme` (hot-reloadable on `SIGHUP`) and switchable live from the header dropdown (persisted per browser in `localStorage`):

| Theme | Label | Style |
| --- | --- | --- |
| `midnight` | Midnight Ops *(default)* | Deep slate dark dashboard with cyan/emerald telemetry accents |
| `obsidian` | Obsidian Minimal | High-contrast near-black dark surface with restrained neutral chrome |
| `terminal` | Terminal Console | Monospace CRT-inspired phosphor green/amber console aesthetic |
| `daylight` | Daylight Clean | Bright high-legibility light dashboard |
| `nord` | Nordic Frost | Cool Arctic dark palette inspired by Nord |
| `mono` | Mono Instrument | Flat paper-white hardware-monitor sheet (`#FFFFFF` on `#F5F5F7`) with `1px` hairlines, strict `#141416`/`#76767E` monochrome typography, segmented pill controls, right-aligned chart axes, horizontal line-swatch legends, and zero-fill precision ink waveforms |

Dashboard highlights:

- **Tactile micro-visualizations**: 2×22 live TX/RX activity dot strip on the Throughput card, 2×16 rounded-square dot-matrix gauges for TUIC & Trojan connection slots in `mono` mode, an 8-column vertical fill block meter for Active Relays & UDP, and horizontal segmented split bars for Active Connections and Total Transferred.
- **Interactive multi-range history (`5m`, `15m`, `1h`, `6h`, `24h`, `7d`)**: hover crosshairs, peak/live readouts, and automatic zero-allocation history sampling when no browser is connected.
- **Live inspection & operations**: `Comfortable` / `Compact` density toggle, tabbed `Outgoing`, `Incoming`, `Recent Closed`, `Clients`, `Users` (per-UUID `Admin` role badge, traffic & limits), and `Security Events` views, instant search & `Failures Only` filtering, automatic pause while text is selected, one-click `CSV` / `JSON` export, and one-click **Check Update / Update** (HTTPS + `.sha256sum` verification, `--version`/`--check` pre-flight validation, automatic `.bak` rollback on failure, and transparent Unix supervisor rolling handoff that drains active Trojan TCP connections—and on Linux, established 1-RTT TUIC QUIC connections via unprivileged `SO_ATTACH_REUSEPORT_CBPF`—without dropping).

## Testing & Benchmarks

```sh
# Run all unit tests, end-to-end integration tests, property tests, and headless feature checks:
cargo test --all-targets
cargo test --no-default-features

# Run formatting, Clippy (full and headless), rustdoc, and license/source/ban audits:
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo deny check licenses sources bans

# Run Criterion hot-path & loopback throughput benchmarks:
cargo bench --bench hot_paths
```

## Dependencies

- `tokio` — async runtime
- `quinn` + `quinn-proto` + `quinn-udp` (`fast-apple-datapath`) — QUIC protocol stack, custom WAN-resilient BBRv2 congestion control, and batched UDP I/O
- `rustls` + `aws-lc-rs` — post-quantum TLS 1.3 (`X25519MLKEM768` / `SECP256R1MLKEM768`), `UnbufferedServerConnection` + `KernelConnection` direct scatter/gather AEAD `FastTlsStream`, and stateless tickets
- `tikv-jemallocator` (Linux/macOS) / `mimalloc` (Windows) — optional high-performance multi-threaded global allocator (enabled by the default `allocator` feature)
- `io-uring` (Linux) + `libc` (Unix) — runtime-probed `io_uring`, `recvmmsg`/`sendmmsg`, `sendmsg_x`/`sendto`, and `splice(2)` acceleration
- `axum` (optional, default `monitor` feature) — runtime monitor HTTP/SSE & Prometheus server
- `criterion` / `tokio-rustls` (dev) — hot-path/throughput benchmarking and E2E TLS test clients
- TUIC v5 specification — see [TUIC_V5.md](TUIC_V5.md)
- See [Cargo.toml](Cargo.toml) for the full dependency list

## Contributing

Issues and pull requests are welcome. Please familiarize yourself with the project structure and existing code before contributing.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
