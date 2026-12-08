use anyhow::{Result, bail};
use std::collections::VecDeque;
use std::{net::SocketAddr, time::Duration};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// RFC 8305 Happy Eyeballs stagger delay between concurrent connection attempts.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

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

/// Disable Nagle's algorithm and enable TCP keepalive so dead NAT/firewall
/// sessions are detected and reclaimed promptly.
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
}
