use anyhow::{Result, bail};
use std::collections::VecDeque;
use std::{net::SocketAddr, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

/// Default TCP listen backlog sized to absorb connection bursts cleanly.
pub const DEFAULT_TCP_LISTEN_BACKLOG: i32 = 1024;

/// Binds a non-blocking TCP listener with `SO_REUSEADDR`, dual-stack `IPV6_V6ONLY = false`
/// for unspecified IPv6 addresses (`[::]`), and a tuned listen backlog.
pub fn bind_tcp_listener(addr: SocketAddr, backlog: i32) -> std::io::Result<TcpListener> {
    bind_tcp_listener_with_reuse_port(addr, backlog, false)
}

/// Binds a non-blocking TCP listener with `SO_REUSEADDR`, dual-stack `IPV6_V6ONLY = false`,
/// a tuned listen backlog, and optional `SO_REUSEPORT` (Unix) for multi-acceptor sharding.
pub fn bind_tcp_listener_with_reuse_port(
    addr: SocketAddr,
    backlog: i32,
    reuse_port: bool,
) -> std::io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        socket.set_reuse_port(true)?;
    }
    if let SocketAddr::V6(v6) = addr
        && v6.ip().is_unspecified()
    {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&socket2::SockAddr::from(addr))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // Best-effort TCP Fast Open (queue depth 256) so TFO-capable Trojan clients save 1 RTT.
        let qlen: libc::c_int = 256;
        // SAFETY: Valid TCP socket fd and properly sized `c_int` option value.
        let _ = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_TCP,
                libc::TCP_FASTOPEN,
                (&qlen as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
    socket.listen(backlog.max(128))?;
    socket.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// RFC 8305 Happy Eyeballs stagger delay between concurrent connection attempts
/// (150ms balances IPv6 preference with fast IPv4 fallback on black-holed IPv6 links).
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);

pub async fn connect(addr: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    configure_tcp_stream(&stream);

    Ok(stream)
}

/// Interleaves IPv4 and IPv6 addresses (RFC 8305) while preserving the leading family's
/// priority and deduplicating identical socket addresses.
fn interleave_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut primary = VecDeque::new();
    let mut secondary = VecDeque::new();
    let mut first_is_v6: Option<bool> = None;

    for addr in addrs {
        let is_v6 = addr.is_ipv6();
        let lead_v6 = *first_is_v6.get_or_insert(is_v6);
        let target = if is_v6 == lead_v6 {
            &mut primary
        } else {
            &mut secondary
        };
        if !target.contains(&addr) {
            target.push_back(addr);
        }
    }

    let mut ordered = Vec::with_capacity(primary.len() + secondary.len());
    while !primary.is_empty() || !secondary.is_empty() {
        if let Some(a) = primary.pop_front() {
            ordered.push(a);
        }
        if let Some(b) = secondary.pop_front() {
            ordered.push(b);
        }
    }
    ordered
}

pub async fn connect_any(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream> {
    let mut iter = addrs.into_iter();
    let Some(first) = iter.next() else {
        bail!("No addresses available to connect");
    };

    let deadline = tokio::time::Instant::now() + timeout;
    let Some(second) = iter.next() else {
        return match tokio::time::timeout_at(deadline, connect(first)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(error
                .context(format!("Failed to connect to {first}"))
                .context("Failed to connect to any resolved address")),
            Err(error) => Err(anyhow::anyhow!(
                "TCP connection attempts timed out after {timeout:?}: {error}"
            )
            .context("Failed to connect to any resolved address")),
        };
    };

    let ordered = interleave_addrs([first, second].into_iter().chain(iter));
    if ordered.len() == 1 {
        let addr = ordered[0];
        return match tokio::time::timeout_at(deadline, connect(addr)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(error
                .context(format!("Failed to connect to {addr}"))
                .context("Failed to connect to any resolved address")),
            Err(error) => Err(anyhow::anyhow!(
                "TCP connection attempts timed out after {timeout:?}: {error}"
            )
            .context("Failed to connect to any resolved address")),
        };
    }

    let mut remaining = ordered.into_iter();
    let mut in_flight = JoinSet::new();
    let mut last_error = None;

    if let Some(first) = remaining.next() {
        in_flight.spawn(async move {
            connect(first)
                .await
                .map_err(|e| e.context(format!("Failed to connect to {first}")))
        });
    }

    let mut next_attempt_at = (tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline);

    while !in_flight.is_empty() || remaining.len() > 0 {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            last_error = Some(anyhow::anyhow!(
                "TCP connection attempts timed out after {timeout:?}"
            ));
            break;
        }

        if remaining.len() > 0 && in_flight.is_empty() {
            if let Some(addr) = remaining.next() {
                in_flight.spawn(async move {
                    connect(addr)
                        .await
                        .map_err(|e| e.context(format!("Failed to connect to {addr}")))
                });
                next_attempt_at =
                    (tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline);
            }
            continue;
        }

        let has_more = remaining.len() > 0;
        tokio::select! {
            biased;
            joined = in_flight.join_next(), if !in_flight.is_empty() => {
                match joined {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(err))) => {
                        last_error = Some(err);
                        // Launch the next address immediately instead of waiting out the stagger delay.
                        if let Some(addr) = remaining.next() {
                            in_flight.spawn(async move {
                                connect(addr)
                                    .await
                                    .map_err(|e| e.context(format!("Failed to connect to {addr}")))
                            });
                            next_attempt_at = (tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline);
                        }
                    }
                    Some(Err(join_err)) => {
                        last_error = Some(anyhow::Error::from(join_err));
                    }
                    None => {}
                }
            }
            _ = tokio::time::sleep_until(next_attempt_at), if has_more => {
                if let Some(addr) = remaining.next() {
                    in_flight.spawn(async move {
                        connect(addr)
                            .await
                            .map_err(|e| e.context(format!("Failed to connect to {addr}")))
                    });
                    next_attempt_at = (tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline);
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                last_error = Some(anyhow::anyhow!(
                    "TCP connection attempts timed out after {timeout:?}"
                ));
                break;
            }
        }
    }

    match last_error {
        Some(error) => Err(error.context("Failed to connect to any resolved address")),
        None => bail!("No addresses available to connect"),
    }
}

/// Disable Nagle's algorithm, enable TCP keepalive, and (on Linux) configure
/// `TCP_USER_TIMEOUT` so dead NAT/cellular sessions with unacknowledged outbound data
/// abort within 60 seconds instead of stalling for ~15 minutes (`tcp_retries2`).
pub fn configure_tcp_stream(stream: &TcpStream) {
    // Best-effort configuration; ignore errors
    let _ = stream.set_nodelay(true);

    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "ios",
    ))]
    let keepalive = keepalive.with_retries(4);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // Best-effort Linux TCP BBR congestion control on servers where `tcp_bbr` is available
        // (avoids CUBIC loss collapse on high-RTT/lossy WANs; silently falls back if unavailable).
        const BBR_NAME: &[u8] = b"bbr";
        // SAFETY: Valid TCP socket fd and `TCP_CONGESTION` option string.
        let _ = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_TCP,
                libc::TCP_CONGESTION,
                BBR_NAME.as_ptr().cast(),
                BBR_NAME.len() as libc::socklen_t,
            )
        };
        // Abort connections whose transmitted data stays unacknowledged for 60s
        // (aligns with keepalive 15s * 4 probes; SO_KEEPALIVE alone does not fire
        // while unacked data sits in the send buffer).
        let user_timeout_ms: libc::c_uint = 60_000;
        // SAFETY: Valid TCP socket fd and properly sized `c_uint` option value.
        let _ = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_TCP,
                libc::TCP_USER_TIMEOUT,
                (&user_timeout_ms as *const libc::c_uint).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn interleaves_ipv6_and_ipv4_addresses_with_dedup() {
        let v6_a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v4_a: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let v4_b: SocketAddr = "198.51.100.2:443".parse().unwrap();

        let ordered = interleave_addrs([v6_a, v6_b, v6_a, v4_a, v4_b]);
        assert_eq!(ordered, vec![v6_a, v4_a, v6_b, v4_b]);
    }

    #[tokio::test]
    async fn connect_any_tries_later_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let valid_addr = listener.local_addr().unwrap();
        let invalid_addr = SocketAddr::from(([127, 0, 0, 1], 0));

        let stream = connect_any([invalid_addr, valid_addr], Duration::from_secs(1))
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();

        assert_eq!(stream.peer_addr().unwrap(), valid_addr);
        assert_eq!(accepted.peer_addr().unwrap(), stream.local_addr().unwrap());
    }

    #[tokio::test]
    async fn bind_tcp_listener_accepts_loopback_connections() {
        let listener =
            bind_tcp_listener("127.0.0.1:0".parse().unwrap(), DEFAULT_TCP_LISTEN_BACKLOG).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let client_stream = client.await.unwrap();
        assert_eq!(
            server.peer_addr().unwrap(),
            client_stream.local_addr().unwrap()
        );
    }

    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    #[tokio::test]
    async fn bind_tcp_listener_with_reuse_port_binds_multiple_sockets_on_same_port() {
        let first = bind_tcp_listener_with_reuse_port(
            "127.0.0.1:0".parse().unwrap(),
            DEFAULT_TCP_LISTEN_BACKLOG,
            true,
        )
        .unwrap();
        let addr = first.local_addr().unwrap();
        let second =
            bind_tcp_listener_with_reuse_port(addr, DEFAULT_TCP_LISTEN_BACKLOG, true).unwrap();
        assert_eq!(second.local_addr().unwrap(), addr);
    }
}
