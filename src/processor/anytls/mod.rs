use anyhow::{Context, Result};
use bytes::BytesMut;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::server::TlsStream;

use crate::authenticate::anytls::AnyTlsAuthenticationManager;
use crate::protocol::anytls::auth;
use crate::protocol::anytls::frame::{CommandType, Frame};

use std::net::{Ipv4Addr, Ipv6Addr};
// no additional std imports

async fn parse_socks_addr(data: &[u8]) -> Result<SocketAddr> {
    if data.is_empty() {
        return Err(anyhow::anyhow!("empty addr"));
    }

    match data[0] {
        0x01 => {
            // IPv4
            if data.len() < 7 {
                return Err(anyhow::anyhow!("invalid ipv4 addr"));
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        0x04 => {
            // IPv6
            if data.len() < 19 {
                return Err(anyhow::anyhow!("invalid ipv6 addr"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok(SocketAddr::new(std::net::IpAddr::V6(ip), port))
        }
        0x03 => {
            // domain
            if data.len() < 4 {
                return Err(anyhow::anyhow!("invalid domain addr"));
            }
            let len = data[1] as usize;
            if data.len() < 2 + len + 2 {
                return Err(anyhow::anyhow!("invalid domain addr length"));
            }
            let domain = match std::str::from_utf8(&data[2..2 + len]) {
                Ok(s) => s,
                Err(_) => return Err(anyhow::anyhow!("invalid domain utf8")),
            };
            let port_idx = 2 + len;
            let port = u16::from_be_bytes([data[port_idx], data[port_idx + 1]]);

            // resolve
            let query = format!("{}:{}", domain, port);
            let mut addrs = tokio::net::lookup_host(query).await?;
            addrs
                .next()
                .ok_or_else(|| anyhow::anyhow!("failed to resolve domain"))
        }
        _ => Err(anyhow::anyhow!("unsupported addr type")),
    }
}

// Simple padding scheme representation and parser.
#[allow(dead_code)]
#[derive(Clone)]
struct PaddingSegment {
    min: usize,
    max: usize,
    check: bool,
}

#[allow(dead_code)]
#[derive(Clone)]
struct PaddingScheme {
    stop: Option<usize>,
    map: HashMap<u64, Vec<PaddingSegment>>,
}

impl PaddingScheme {
    // parse lines like "stop=5" or "1=100-200,300-400c"
    pub fn parse(txt: &str) -> Result<Self> {
        let mut stop: Option<usize> = None;
        let mut map: HashMap<u64, Vec<PaddingSegment>> = HashMap::new();

        for line in txt.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("stop=") {
                if let Ok(n) = rest.trim().parse::<usize>() {
                    stop = Some(n);
                }
                continue;
            }

            if let Some(eq_pos) = line.find('=') {
                let (key, val) = line.split_at(eq_pos);
                let key = key.trim();
                let val = &val[1..];
                if let Ok(packet_idx) = key.parse::<u64>() {
                    let mut segs = Vec::new();
                    for part in val.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        let mut check = false;
                        let mut rng = part;
                        if rng.ends_with('c') || rng.ends_with('C') {
                            check = true;
                            rng = &rng[..rng.len() - 1];
                        }
                        if let Some(dash) = rng.find('-') {
                            let (a, b) = rng.split_at(dash);
                            let a = a.trim().parse::<usize>().unwrap_or(0);
                            let b = b[1..].trim().parse::<usize>().unwrap_or(a);
                            segs.push(PaddingSegment {
                                min: a,
                                max: b,
                                check,
                            });
                        } else if let Ok(v) = rng.parse::<usize>() {
                            segs.push(PaddingSegment {
                                min: v,
                                max: v,
                                check,
                            });
                        }
                    }
                    if !segs.is_empty() {
                        map.insert(packet_idx, segs);
                    }
                }
            }
        }

        Ok(Self { stop, map })
    }

    // Apply padding for a packet index by sending Waste frames.
    // For determinism we pick the min value of ranges.
    // build serialized Waste frames for a given packet index
    #[allow(dead_code)]
    pub fn frames_for_packet(&self, packet_idx: u64) -> Result<Vec<BytesMut>> {
        let mut out = Vec::new();
        if let Some(segs) = self.map.get(&packet_idx) {
            for seg in segs.iter() {
                let len = seg.min;
                if len == 0 {
                    continue;
                }
                let data = vec![0u8; len];
                let f = Frame {
                    command: CommandType::Waste,
                    stream_id: 0,
                    data,
                };
                let mut b = BytesMut::new();
                f.write_to(&mut b);
                out.push(b);
            }
        }
        Ok(out)
    }
}

impl PaddingScheme {
    // Variant that uses a PRNG to pick sizes in ranges.
    pub fn frames_for_packet_with_rng(
        &self,
        packet_idx: u64,
        rng: &mut crate::processor::anytls::XorShift64,
    ) -> Result<Vec<BytesMut>> {
        let mut out = Vec::new();
        if let Some(stop) = self.stop {
            if (packet_idx as usize) > stop {
                return Ok(out);
            }
        }

        if let Some(segs) = self.map.get(&packet_idx) {
            for seg in segs.iter() {
                let len = if seg.max > seg.min {
                    rng.gen_range(seg.min, seg.max)
                } else {
                    seg.min
                };
                if len == 0 {
                    continue;
                }
                let data = vec![0u8; len];
                let f = Frame {
                    command: CommandType::Waste,
                    stream_id: 0,
                    data,
                };
                let mut b = BytesMut::new();
                f.write_to(&mut b);
                out.push(b);
            }
        }
        Ok(out)
    }
}

// PRNG used by paddingScheme when randomness is needed.
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        let s = if seed == 0 { 0xdeadbeefcafebabe } else { seed };
        Self(s)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x.wrapping_shl(13);
        x ^= x.wrapping_shr(7);
        x ^= x.wrapping_shl(17);
        self.0 = x;
        x
    }

    fn gen_range(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        let r = self.next_u64();
        let range = (hi - lo + 1) as u64;
        (lo as u64 + (r % range)) as usize
    }
}

#[allow(dead_code)]
pub struct RuntimeContext {
    pub client_addr: SocketAddr,
    pub authenticated: bool,
}

impl RuntimeContext {
    pub fn new(client_addr: SocketAddr) -> Self {
        Self {
            client_addr,
            authenticated: false,
        }
    }
}

pub struct AnyTlsConnectionProcessor {
    auth: Arc<AnyTlsAuthenticationManager>,
    padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
}

impl AnyTlsConnectionProcessor {
    pub fn new(auth: Arc<AnyTlsAuthenticationManager>) -> Self {
        Self {
            auth,
            padding_scheme: Arc::new(AsyncMutex::new(None)),
        }
    }

    pub async fn process_connection_tls<S>(
        &self,
        tls_stream: TlsStream<S>,
        _context: Arc<RuntimeContext>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // First read auth block
        // Use split to allow reads and writes separately
        let (mut _reader, writer) = split(tls_stream);

        let (sha, _padding) = match auth::read_auth(&mut _reader).await {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };

        // Verify
        self.auth
            .verify(&sha)
            .context("AnyTls authentication failed")?;

        // Enter frame loop
        let mut settings_received = false;
        // Shared writer for sending frames back to client
        let writer = Arc::new(AsyncMutex::new(writer));

        // packet counter for paddingScheme application
        let packet_counter = Arc::new(AsyncMutex::new(1u64));

        // per-connection PRNG for padding randomness
        let seed = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let peer_port = _context.client_addr.port() as u64;
            now ^ (peer_port as u64)
        };
        let prng = Arc::new(AsyncMutex::new(XorShift64::new(seed)));

        // helper to write already-serialized frame bytes while applying padding according
        // to configured `padding_scheme` for the current packet index.
        async fn write_serialized_frame<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
            writer: Arc<AsyncMutex<tokio::io::WriteHalf<TlsStream<S>>>>,
            padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
            packet_counter: Arc<AsyncMutex<u64>>,
            prng: Arc<AsyncMutex<XorShift64>>,
            buf: &[u8],
        ) -> Result<()> {
            // snapshot and apply padding for current packet index
            let idx = { *packet_counter.lock().await };
            if let Some(scheme) = padding_scheme.lock().await.clone() {
                // use PRNG to pick sizes
                let mut r = prng.lock().await;
                if let Ok(frames) = scheme.frames_for_packet_with_rng(idx, &mut *r) {
                    for b in frames.into_iter() {
                        let mut w = writer.lock().await;
                        tokio::io::AsyncWriteExt::write_all(&mut *w, &b).await?;
                    }
                }
            }

            let mut w = writer.lock().await;
            tokio::io::AsyncWriteExt::write_all(&mut *w, buf).await?;
            // advance packet counter
            *packet_counter.lock().await += 1;
            Ok(())
        }

        // Map from stream_id -> server write-half
        let streams: Arc<
            AsyncMutex<HashMap<u32, Arc<AsyncMutex<tokio::io::WriteHalf<TcpStream>>>>>,
        > = Arc::new(AsyncMutex::new(HashMap::new()));

        // Map for UDP-over-TCP streams
        let udp_socks: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<UdpSocket>>>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));

        loop {
            let frame = match Frame::read_from(&mut _reader).await {
                Ok(f) => f,
                Err(e) => {
                    return Err(e);
                }
            };

            match frame.command {
                CommandType::Settings => {
                    settings_received = true;
                    // If client v >=2, respond ServerSettings v=2
                    let body = String::from_utf8_lossy(&frame.data).to_string();
                    if body.contains("v=2") {
                        let resp = Frame {
                            command: CommandType::ServerSettings,
                            stream_id: 0,
                            data: b"v=2".to_vec(),
                        };
                        let mut buf = BytesMut::new();
                        resp.write_to(&mut buf);
                        write_serialized_frame(
                            writer.clone(),
                            self.padding_scheme.clone(),
                            packet_counter.clone(),
                            prng.clone(),
                            &buf,
                        )
                        .await?;
                    }
                }
                CommandType::UpdatePaddingScheme => {
                    // store padding scheme string
                    if let Ok(s) = String::from_utf8(frame.data.clone()) {
                        if let Ok(scheme) = PaddingScheme::parse(&s) {
                            let mut ps = self.padding_scheme.lock().await;
                            *ps = Some(scheme);
                        }
                        // respond with ServerSettings to acknowledge
                        let resp = Frame {
                            command: CommandType::ServerSettings,
                            stream_id: 0,
                            data: b"v=2".to_vec(),
                        };
                        let mut buf = BytesMut::new();
                        resp.write_to(&mut buf);
                        let _ = write_serialized_frame(
                            writer.clone(),
                            self.padding_scheme.clone(),
                            packet_counter.clone(),
                            prng.clone(),
                            &buf,
                        )
                        .await;
                    }
                }
                CommandType::SYN => {
                    if !settings_received {
                        // protocol violation: send Alert and break
                        let alert = Frame {
                            command: CommandType::Alert,
                            stream_id: frame.stream_id,
                            data: b"Settings required".to_vec(),
                        };
                        let mut buf = BytesMut::new();
                        alert.write_to(&mut buf);
                        let _ = write_serialized_frame(
                            writer.clone(),
                            self.padding_scheme.clone(),
                            packet_counter.clone(),
                            prng.clone(),
                            &buf,
                        )
                        .await;
                        break;
                    }

                    // detect UDP-over-TCP special domain: domain type 0x03 and name sp.v2.udp-over-tcp.arpa
                    let is_udp_over_tcp = if !frame.data.is_empty() && frame.data[0] == 0x03 {
                        if frame.data.len() >= 3 {
                            let dlen = frame.data[1] as usize;
                            if frame.data.len() >= 2 + dlen + 2 {
                                if let Ok(domain) = std::str::from_utf8(&frame.data[2..2 + dlen]) {
                                    domain.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa")
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if is_udp_over_tcp {
                        // set up UDP relay for this stream
                        match UdpSocket::bind("0.0.0.0:0").await {
                            Ok(udp) => {
                                let u = Arc::new(AsyncMutex::new(udp));
                                udp_socks.lock().await.insert(frame.stream_id, u.clone());

                                // send SYNACK (success)
                                let ack = Frame {
                                    command: CommandType::SYNACK,
                                    stream_id: frame.stream_id,
                                    data: vec![],
                                };
                                let mut buf = BytesMut::new();
                                ack.write_to(&mut buf);
                                write_serialized_frame(
                                    writer.clone(),
                                    self.padding_scheme.clone(),
                                    packet_counter.clone(),
                                    prng.clone(),
                                    &buf,
                                )
                                .await?;

                                // spawn task to read from UDP socket and forward to client as PSH
                                let wtask = Arc::clone(&writer);
                                let sid = frame.stream_id;
                                let udp_clone = u.clone();
                                let ps = self.padding_scheme.clone();
                                let pc = packet_counter.clone();
                                let pr = prng.clone();
                                tokio::spawn(async move {
                                    let mut buf = vec![0u8; 65535];
                                    loop {
                                        let n = match udp_clone
                                            .lock()
                                            .await
                                            .recv_from(&mut buf)
                                            .await
                                        {
                                            Ok((n, _peer)) => n,
                                            Err(_) => break,
                                        };
                                        let f = Frame {
                                            command: CommandType::PSH,
                                            stream_id: sid,
                                            data: buf[..n].to_vec(),
                                        };
                                        let mut b = BytesMut::new();
                                        f.write_to(&mut b);
                                        let _ = write_serialized_frame(
                                            wtask.clone(),
                                            ps.clone(),
                                            pc.clone(),
                                            pr.clone(),
                                            &b,
                                        )
                                        .await;
                                    }
                                });
                            }
                            Err(_) => {
                                let ack = Frame {
                                    command: CommandType::SYNACK,
                                    stream_id: frame.stream_id,
                                    data: b"udp bind failed".to_vec(),
                                };
                                let mut buf = BytesMut::new();
                                ack.write_to(&mut buf);
                                let _ = write_serialized_frame(
                                    writer.clone(),
                                    self.padding_scheme.clone(),
                                    packet_counter.clone(),
                                    prng.clone(),
                                    &buf,
                                )
                                .await;
                            }
                        }
                        continue;
                    }

                    // Parse SOCKS5 address from frame.data
                    match parse_socks_addr(&frame.data).await {
                        Ok(target_addr) => {
                            match TcpStream::connect(target_addr).await {
                                Ok(server_stream) => {
                                    // split server stream into read/write halves
                                    let (mut s_reader, s_writer) = tokio::io::split(server_stream);
                                    let s_writer = Arc::new(AsyncMutex::new(s_writer));
                                    streams
                                        .lock()
                                        .await
                                        .insert(frame.stream_id, s_writer.clone());

                                    // send SYNACK (success)
                                    let ack = Frame {
                                        command: CommandType::SYNACK,
                                        stream_id: frame.stream_id,
                                        data: vec![],
                                    };
                                    let mut buf = BytesMut::new();
                                    ack.write_to(&mut buf);
                                    write_serialized_frame(
                                        writer.clone(),
                                        self.padding_scheme.clone(),
                                        packet_counter.clone(),
                                        prng.clone(),
                                        &buf,
                                    )
                                    .await?;

                                    // padding will be applied by write_serialized_frame when sending the SYNACK

                                    // spawn task to read from server and forward to client
                                    let wtask = Arc::clone(&writer);
                                    let sid = frame.stream_id;
                                    let ps = self.padding_scheme.clone();
                                    let pc = packet_counter.clone();
                                    let pr = prng.clone();
                                    tokio::spawn(async move {
                                        let mut local_buf = vec![0u8; 4096];
                                        loop {
                                            match s_reader.read(&mut local_buf).await {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => {
                                                    let f = Frame {
                                                        command: CommandType::PSH,
                                                        stream_id: sid,
                                                        data: local_buf[..n].to_vec(),
                                                    };
                                                    let mut b = BytesMut::new();
                                                    f.write_to(&mut b);
                                                    let _ = write_serialized_frame(
                                                        wtask.clone(),
                                                        ps.clone(),
                                                        pc.clone(),
                                                        pr.clone(),
                                                        &b,
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                        // when server side closed, send FIN to client
                                        let fin = Frame {
                                            command: CommandType::FIN,
                                            stream_id: sid,
                                            data: vec![],
                                        };
                                        let mut b = BytesMut::new();
                                        fin.write_to(&mut b);
                                        let _ = write_serialized_frame(
                                            wtask.clone(),
                                            ps.clone(),
                                            pc.clone(),
                                            pr.clone(),
                                            &b,
                                        )
                                        .await;
                                    });
                                }
                                Err(_) => {
                                    // send SYNACK with error
                                    let ack = Frame {
                                        command: CommandType::SYNACK,
                                        stream_id: frame.stream_id,
                                        data: b"connect failed".to_vec(),
                                    };
                                    let mut buf = BytesMut::new();
                                    ack.write_to(&mut buf);
                                    let _ = write_serialized_frame(
                                        writer.clone(),
                                        self.padding_scheme.clone(),
                                        packet_counter.clone(),
                                        prng.clone(),
                                        &buf,
                                    )
                                    .await;
                                }
                            }
                        }
                        Err(_) => {
                            // send SYNACK with error
                            let ack = Frame {
                                command: CommandType::SYNACK,
                                stream_id: frame.stream_id,
                                data: b"invalid addr".to_vec(),
                            };
                            let mut buf = BytesMut::new();
                            ack.write_to(&mut buf);
                            let _ = write_serialized_frame(
                                writer.clone(),
                                self.padding_scheme.clone(),
                                packet_counter.clone(),
                                prng.clone(),
                                &buf,
                            )
                            .await;
                        }
                    }
                }
                CommandType::PSH => {
                    // Forward data to corresponding server stream
                    if let Some(s) = streams.lock().await.get(&frame.stream_id) {
                        let mut sw = s.lock().await;
                        let _ = sw.write_all(&frame.data).await;
                    }
                }
                CommandType::FIN => {
                    // Close and remove server write half
                    if let Some(s) = streams.lock().await.remove(&frame.stream_id) {
                        let mut sw = s.lock().await;
                        let _ = sw.shutdown().await;
                    }
                }
                CommandType::HeartRequest => {
                    let resp = Frame {
                        command: CommandType::HeartResponse,
                        stream_id: 0,
                        data: vec![],
                    };
                    let mut buf = BytesMut::new();
                    resp.write_to(&mut buf);
                    write_serialized_frame(
                        writer.clone(),
                        self.padding_scheme.clone(),
                        packet_counter.clone(),
                        prng.clone(),
                        &buf,
                    )
                    .await?;
                }
                CommandType::Waste => {
                    // discard
                }
                _ => {
                    // unhandled, ignore
                }
            }
        }

        // helper to send waste/padding frames (length bytes of zeros)
        #[allow(dead_code)]
        async fn send_waste(
            writer: Arc<
                AsyncMutex<
                    tokio::io::WriteHalf<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
                >,
            >,
            len: usize,
        ) -> Result<()> {
            let data = vec![0u8; len];
            let f = Frame {
                command: CommandType::Waste,
                stream_id: 0,
                data,
            };
            let mut b = BytesMut::new();
            f.write_to(&mut b);
            writer.lock().await.write_all(&b).await?;
            Ok(())
        }

        Ok(())
    }
}
