# iWay

High-performance QUIC / UDP / TCP / TUIC multi-protocol proxy server for
Linux, macOS, and Windows.

## Project Overview

iWay is a high-performance network proxy server written in Rust. It
supports TUIC (QUIC, UDP, TCP, and more) and is designed for secure and
efficient network forwarding and proxy scenarios, leveraging Rust’s
memory safety and async concurrency model.

GitHub Actions are used to build release binaries.

Note:

1. iWay is under active development. Check the release notes for the
   currently supported protocols and deployment guidance.

2. For production deployments, it is strongly recommended to use your
   own server.crt and server.key.
   Release archives include the configuration template, but do not include
   TLS certificates or private keys.

## Features

- TUIC protocol support, compatible with multiple clients
- QUIC transport for low latency and high throughput
- UDP / TCP / QUIC multi-protocol forwarding
- System DNS resolution with multi-address TCP fallback
- Authentication and session management
- Automatic port mapping when the proxy target is the server itself:

  Original Address Type | Mapped Address | Port
  --------------------- | -------------- | ----------
  IPv4                  | 127.0.0.1      | Unchanged
  IPv6                  | ::1            | Unchanged

- Highly modular and easy to extend

## Directory Structure

```text
src/
├── authenticate/                # Protocol authentication
├── config.rs                    # Configuration types and loading
├── lib.rs / main.rs             # Library and binary entry points
├── net/                         # TCP and network utilities
├── processor/                   # Connection and data processing
│   ├── trojan/
│   └── tuic/                    # TUIC sessions and commands
├── protocol/                    # Protocol types and framing
└── server/                      # Protocol servers and lifecycle
```

## Quick Start

1. Install Rust

   curl --proto '=https' --tlsv1.2 -sSf <https://sh.rustup.rs> | sh

2. Build the Project

   cargo build --release

3. Run the Server (development)

   cargo run --release

4. Configuration

   Edit config.toml to configure the listening address, certificates,
   keys, and protocol settings.

   Example (v2 format, protocol blocks with enabled flags):

   [trojan]
   enabled = true
   server_addr = "[::]:443"
   cert_path = "server.crt"
   key_path = "server.key"
   fallback_addr = "127.0.0.1:80"

5. Run the Release Binary

   /path/to/iway config.toml

Runtime limits can be tuned in `config.toml`:

```toml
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
```

## Dependencies

- tokio — async runtime
- quinn — QUIC protocol stack
- tuic — TUIC protocol v5 (see TUIC_V5.md)
- See Cargo.toml for the full list

## Contributing

Issues and pull requests are welcome. Please familiarize yourself with
the project structure and existing code before contributing.

## License

This project is licensed under the MIT License.
See the LICENSE file for details.
