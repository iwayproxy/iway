use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use anyhow::Context;
use anyhow::Result;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use crate::protocol::tuic::header::Header;

const UUID_LEN: usize = 16;
const TOKEN_LEN: usize = 32;

pub struct Authenticate {
    header: Header,
    uuid: Uuid,
    token: [u8; 32],
}

impl fmt::Debug for Authenticate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authenticate")
            .field("header", &self.header)
            .field("uuid", &self.uuid)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Authenticate {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl Authenticate {
    pub async fn read_from<R>(header: Header, read: &mut R) -> Result<Self>
    where
        R: AsyncRead + Unpin,
    {
        let mut raw = Zeroizing::new([0u8; UUID_LEN + TOKEN_LEN]);
        read.read_exact(raw.as_mut())
            .await
            .context("Failed to read Authenticate UUID and token from stream")?;

        let uuid_buf: [u8; UUID_LEN] = raw[..UUID_LEN].try_into().expect("16 bytes");
        let token: [u8; TOKEN_LEN] = raw[UUID_LEN..].try_into().expect("32 bytes");

        Ok(Self {
            header,
            uuid: Uuid::from_bytes(uuid_buf),
            token,
        })
    }

    pub fn uuid(&self) -> &Uuid {
        &self.uuid
    }

    pub fn verify_token(&self, expected: &[u8; TOKEN_LEN]) -> Result<bool> {
        Ok(self.token.ct_eq(expected).into())
    }
}

impl fmt::Display for Authenticate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "header:{} uuid:{} token_len:{}",
            self.header,
            self.uuid,
            self.token.len(),
        )
    }
}
