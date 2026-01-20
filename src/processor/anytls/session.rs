use crate::protocol::anytls::padding::{PaddingScheme, XorShift64};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWrite;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::server::TlsStream;

pub struct Session<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    #[allow(dead_code)]
    pub client_addr: SocketAddr,
    pub writer: Arc<AsyncMutex<tokio::io::WriteHalf<TlsStream<S>>>>,
    pub padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
    pub packet_counter: Arc<AsyncMutex<u64>>,
    pub prng: Arc<AsyncMutex<XorShift64>>,
    pub streams: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<tokio::io::WriteHalf<TcpStream>>>>>>,
    pub udp_socks: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<UdpSocket>>>>>,
}

impl<S> Session<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(
        client_addr: SocketAddr,
        writer: Arc<AsyncMutex<tokio::io::WriteHalf<TlsStream<S>>>>,
        padding_scheme: Arc<AsyncMutex<Option<PaddingScheme>>>,
        packet_counter: Arc<AsyncMutex<u64>>,
        prng: Arc<AsyncMutex<XorShift64>>,
        streams: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<tokio::io::WriteHalf<TcpStream>>>>>>,
        udp_socks: Arc<AsyncMutex<HashMap<u32, Arc<AsyncMutex<UdpSocket>>>>>,
    ) -> Self {
        Self {
            client_addr,
            writer,
            padding_scheme,
            packet_counter,
            prng,
            streams,
            udp_socks,
        }
    }
}
