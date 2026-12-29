use crate::net::util::{OutboundBindConfig, bind_socket_to_interface};
use anyhow::{Result, bail};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinSet;

/// Default TCP listen backlog sized to absorb connection bursts cleanly.
pub const DEFAULT_TCP_LISTEN_BACKLOG: i32 = 1024;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BbrMode {
    AlreadyDefault,
    ExplicitSet,
    Unavailable,
}

#[cfg(target_os = "linux")]
static LINUX_BBR_MODE: std::sync::OnceLock<BbrMode> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
fn probe_linux_bbr(fd: libc::c_int) -> BbrMode {
    let mut name = [0u8; 32];
    let mut len = name.len() as libc::socklen_t;
    // SAFETY: `name` is an initialized 32-byte buffer and `len` holds its exact capacity.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc == 0 {
        let valid = (len as usize).min(name.len());
        let nul = name[..valid].iter().position(|&b| b == 0).unwrap_or(valid);
        if &name[..nul] == b"bbr" {
            return BbrMode::AlreadyDefault;
        }
    }
    if crate::net::util::setsockopt_bytes(fd, libc::SOL_TCP, libc::TCP_CONGESTION, b"bbr").is_ok() {
        BbrMode::ExplicitSet
    } else {
        BbrMode::Unavailable
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn apply_linux_bbr(fd: libc::c_int) {
    let mut probed = false;
    let &mode = LINUX_BBR_MODE.get_or_init(|| {
        probed = true;
        probe_linux_bbr(fd)
    });
    if !probed && mode == BbrMode::ExplicitSet {
        let _ = crate::net::util::setsockopt_bytes(fd, libc::SOL_TCP, libc::TCP_CONGESTION, b"bbr");
    }
}

#[inline]
fn default_tcp_keepalive() -> socket2::TcpKeepalive {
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
    keepalive
}

/// Binds a non-blocking TCP listener with `SO_REUSEADDR`, dual-stack `IPV6_V6ONLY = false`,
/// a tuned listen backlog, and optional `SO_REUSEPORT` (Unix) for multi-acceptor sharding.
pub fn bind_tcp_listener_with_reuse_port(
    addr: SocketAddr,
    backlog: i32,
    reuse_port: bool,
) -> std::io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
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
        // Pre-configure listener options that Linux automatically inherits to accepted sockets
        // via `inet_csk_clone_lock`, cutting per-accept `setsockopt` syscalls from 8 down to 1.
        let _ = socket.set_tcp_nodelay(true);
        let _ = socket.set_tcp_keepalive(&default_tcp_keepalive());
        let fd = socket.as_raw_fd();
        let user_timeout_ms: libc::c_uint = 60_000;
        let _ = crate::net::util::setsockopt_val(
            fd,
            libc::SOL_TCP,
            libc::TCP_USER_TIMEOUT,
            &user_timeout_ms,
        );
        // Best-effort TCP Fast Open (queue depth 256) so TFO-capable Trojan clients save 1 RTT.
        let qlen: libc::c_int = 256;
        let _ = crate::net::util::setsockopt_val(fd, libc::SOL_TCP, libc::TCP_FASTOPEN, &qlen);
        // Set TCP BBR on the listener before `listen()` so accepted connections inherit BBR
        // pacing and initial window right from the SYN-ACK handshake.
        apply_linux_bbr(fd);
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

/// Connects an outbound TCP stream while honoring optional source-IP (`bind_v4` / `bind_v6`)
/// and outbound interface (`bind_interface`) settings. Takes the zero-overhead default path
/// when `bind.is_default()`.
pub async fn connect_with_bind(addr: SocketAddr, bind: &OutboundBindConfig) -> Result<TcpStream> {
    let addr = crate::net::local_ip::unmap_ipv4_mapped(addr);
    if bind.is_default() {
        return connect(addr).await;
    }
    let is_v6 = addr.is_ipv6();
    let socket = if is_v6 {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    if let Some(iface) = bind.bind_interface.as_deref() {
        let sock_ref = socket2::SockRef::from(&socket);
        bind_socket_to_interface(&sock_ref, is_v6, iface)?;
    }
    match addr {
        SocketAddr::V4(_) => {
            if let Some(ip) = bind.bind_v4 {
                socket.bind(SocketAddr::new(std::net::IpAddr::V4(ip), 0))?;
            }
        }
        SocketAddr::V6(_) => {
            if let Some(ip) = bind.bind_v6 {
                socket.bind(SocketAddr::new(std::net::IpAddr::V6(ip), 0))?;
            }
        }
    }
    let stream = socket.connect(addr).await?;
    configure_tcp_stream(&stream);
    Ok(stream)
}

/// Interleaves IPv4 and IPv6 addresses (RFC 8305) while preserving the leading family's
/// priority and deduplicating identical socket addresses with minimal allocations.
fn interleave_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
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
            target.push(addr);
        }
    }

    if secondary.is_empty() {
        return primary;
    }
    let mut ordered = Vec::with_capacity(primary.len() + secondary.len());
    let mut p_iter = primary.into_iter();
    let mut s_iter = secondary.into_iter();
    loop {
        let p = p_iter.next();
        let s = s_iter.next();
        if let Some(a) = p {
            ordered.push(a);
        }
        if let Some(b) = s {
            ordered.push(b);
        }
        if p.is_none() && s.is_none() {
            break;
        }
    }
    ordered
}

async fn connect_single(
    addr: SocketAddr,
    deadline: tokio::time::Instant,
    timeout: Duration,
    bind: &OutboundBindConfig,
) -> Result<TcpStream> {
    match tokio::time::timeout_at(deadline, connect_with_bind(addr, bind)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(error
            .context(format!("Failed to connect to {addr}"))
            .context("Failed to connect to any resolved address")),
        Err(error) => Err(anyhow::anyhow!(
            "TCP connection attempts timed out after {timeout:?}: {error}"
        )
        .context("Failed to connect to any resolved address")),
    }
}

fn spawn_next_attempt(
    remaining: &mut std::vec::IntoIter<SocketAddr>,
    in_flight: &mut JoinSet<Result<TcpStream>>,
    deadline: tokio::time::Instant,
    bind: &Arc<OutboundBindConfig>,
) -> Option<tokio::time::Instant> {
    let addr = remaining.next()?;
    let bind = Arc::clone(bind);
    in_flight.spawn(async move {
        connect_with_bind(addr, &bind)
            .await
            .map_err(|e| e.context(format!("Failed to connect to {addr}")))
    });
    Some((tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline))
}

pub async fn connect_any(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream> {
    connect_any_with_bind(addrs, timeout, &OutboundBindConfig::default()).await
}

pub async fn connect_any_with_bind(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
    bind: &OutboundBindConfig,
) -> Result<TcpStream> {
    let mut iter = addrs.into_iter();
    let Some(first) = iter.next() else {
        bail!("No addresses available to connect");
    };

    let deadline = tokio::time::Instant::now() + timeout;
    let Some(second) = iter.next() else {
        return connect_single(first, deadline, timeout, bind).await;
    };

    // Fast path: `interleave_addrs` always places `first` at index 0, so poll `first` inline
    // for `HAPPY_EYEBALLS_DELAY` (150ms) BEFORE allocating `primary`/`secondary`/`ordered`
    // `Vec<SocketAddr>`s, `Arc<OutboundBindConfig>`, `JoinSet`, or spawning any task.
    let first_fut = async {
        connect_with_bind(first, bind)
            .await
            .map_err(|e| e.context(format!("Failed to connect to {first}")))
    };
    tokio::pin!(first_fut);

    let mut last_error = None;
    let first_stagger = (tokio::time::Instant::now() + HAPPY_EYEBALLS_DELAY).min(deadline);
    let mut first_pending = true;

    tokio::select! {
        biased;
        res = &mut first_fut => {
            first_pending = false;
            match res {
                Ok(stream) => return Ok(stream),
                Err(err) => last_error = Some(err),
            }
        }
        _ = tokio::time::sleep_until(first_stagger) => {}
    }

    if tokio::time::Instant::now() >= deadline {
        return Err(last_error
            .unwrap_or_else(|| {
                anyhow::anyhow!("TCP connection attempts timed out after {timeout:?}")
            })
            .context("Failed to connect to any resolved address"));
    }

    // Slow path: `first` either failed or exceeded 150ms; build the exact RFC 8305
    // interleaved & deduplicated failover sequence and skip index 0 (`first`).
    let ordered = interleave_addrs([first, second].into_iter().chain(iter));
    let mut remaining = ordered.into_iter();
    let _ = remaining.next();
    if remaining.len() == 0 {
        if !first_pending {
            return Err(last_error
                .unwrap_or_else(|| anyhow::anyhow!("Failed to connect to {first}"))
                .context("Failed to connect to any resolved address"));
        }
        return match tokio::time::timeout_at(deadline, first_fut).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(error.context("Failed to connect to any resolved address")),
            Err(error) => Err(anyhow::anyhow!(
                "TCP connection attempts timed out after {timeout:?}: {error}"
            )
            .context("Failed to connect to any resolved address")),
        };
    }

    let shared_bind = Arc::new(bind.clone());
    let mut in_flight = JoinSet::new();
    let mut next_attempt_at =
        spawn_next_attempt(&mut remaining, &mut in_flight, deadline, &shared_bind)
            .unwrap_or(deadline);

    while first_pending || !in_flight.is_empty() || remaining.len() > 0 {
        if tokio::time::Instant::now() >= deadline {
            last_error = Some(anyhow::anyhow!(
                "TCP connection attempts timed out after {timeout:?}"
            ));
            break;
        }

        if remaining.len() > 0 && !first_pending && in_flight.is_empty() {
            if let Some(next) =
                spawn_next_attempt(&mut remaining, &mut in_flight, deadline, &shared_bind)
            {
                next_attempt_at = next;
            }
            continue;
        }

        let has_more = remaining.len() > 0;
        tokio::select! {
            biased;
            res = &mut first_fut, if first_pending => {
                first_pending = false;
                match res {
                    Ok(stream) => return Ok(stream),
                    Err(err) => {
                        last_error = Some(err);
                        if in_flight.is_empty()
                            && let Some(next) = spawn_next_attempt(&mut remaining, &mut in_flight, deadline, &shared_bind)
                        {
                            next_attempt_at = next;
                        }
                    }
                }
            }
            joined = in_flight.join_next(), if !in_flight.is_empty() => {
                match joined {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(err))) => {
                        last_error = Some(err);
                        // Launch the next address immediately instead of waiting out the stagger delay.
                        if let Some(next) = spawn_next_attempt(&mut remaining, &mut in_flight, deadline, &shared_bind) {
                            next_attempt_at = next;
                        }
                    }
                    Some(Err(join_err)) => {
                        last_error = Some(anyhow::Error::from(join_err));
                    }
                    None => {}
                }
            }
            _ = tokio::time::sleep_until(next_attempt_at), if has_more => {
                if let Some(next) = spawn_next_attempt(&mut remaining, &mut in_flight, deadline, &shared_bind) {
                    next_attempt_at = next;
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

/// Lightweight post-accept tuning for TCP sockets accepted from a listener created by
/// [`bind_tcp_listener_with_reuse_port`]. On Linux, `TCP_NODELAY`, `SO_KEEPALIVE`,
/// `TCP_USER_TIMEOUT`, and `TCP_CONGESTION` are already inherited from the listening socket,
/// so only `TCP_QUICKACK` needs a syscall (1 syscall instead of 8).
pub fn configure_accepted_tcp_stream(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let quickack: libc::c_int = 1;
        let _ = crate::net::util::setsockopt_val(
            stream.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_QUICKACK,
            &quickack,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        configure_tcp_stream(stream);
    }
}

/// Disable Nagle's algorithm, enable TCP keepalive, and (on Linux) configure
/// `TCP_USER_TIMEOUT` so dead NAT/cellular sessions with unacknowledged outbound data
/// abort within 60 seconds instead of stalling for ~15 minutes (`tcp_retries2`).
pub fn configure_tcp_stream(stream: &TcpStream) {
    // Best-effort configuration; ignore errors
    let _ = stream.set_nodelay(true);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&default_tcp_keepalive());

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        // Best-effort Linux TCP BBR congestion control (probed once per process so hosts where
        // BBR is already default or unavailable avoid repeated kernel lookups/module probes).
        apply_linux_bbr(fd);
        // Disable initial 40ms delayed-ACK timer so handshake & slow-start flights ramp immediately.
        let quickack: libc::c_int = 1;
        let _ = crate::net::util::setsockopt_val(fd, libc::SOL_TCP, libc::TCP_QUICKACK, &quickack);
        // Abort connections whose transmitted data stays unacknowledged for 60s
        // (aligns with keepalive 15s * 4 probes; SO_KEEPALIVE alone does not fire
        // while unacked data sits in the send buffer).
        let user_timeout_ms: libc::c_uint = 60_000;
        let _ = crate::net::util::setsockopt_val(
            fd,
            libc::SOL_TCP,
            libc::TCP_USER_TIMEOUT,
            &user_timeout_ms,
        );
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
        let listener = bind_tcp_listener_with_reuse_port(
            "127.0.0.1:0".parse().unwrap(),
            DEFAULT_TCP_LISTEN_BACKLOG,
            false,
        )
        .unwrap();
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
