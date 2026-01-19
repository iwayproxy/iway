use std::{fmt, net::SocketAddr};

use anyhow::Result;
use bytes::BufMut;

// AnyTls address representation is protocol-specific. For now reuse a
// lightweight socket wrapper to fit into server flow. Extend as needed.

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum Address {
    Socket(SocketAddr),
    None,
}

#[allow(dead_code)]
impl Address {
    pub fn write_to_buf<B: BufMut>(&self, buf: &mut B) {
        match self {
            Address::Socket(s) => {
                let s_str = s.to_string();
                let bytes = s_str.as_bytes();
                buf.put_u8(bytes.len() as u8);
                buf.put_slice(bytes);
            }
            Address::None => {
                buf.put_u8(0u8);
            }
        }
    }

    pub async fn read_from<R>(_r: &mut R) -> Result<Self>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        // Placeholder: full parsing should follow AnyTls spec
        Ok(Address::None)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Address::Socket(s) => write!(f, "{}", s),
            Address::None => write!(f, "None"),
        }
    }
}
