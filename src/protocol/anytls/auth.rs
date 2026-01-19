use anyhow::{Context, Result};
use tokio::io::AsyncReadExt;

/// Read AnyTls authentication block from the stream.
/// Format: sha256(password) (32 bytes) | padding0 length (u16 BE) | padding0 (len)
pub async fn read_auth<R>(r: &mut R) -> Result<([u8; 32], Vec<u8>)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut sha = [0u8; 32];
    r.read_exact(&mut sha)
        .await
        .context("Failed to read auth sha256")?;

    let len = r
        .read_u16()
        .await
        .context("Failed to read padding0 length")?;

    let mut padding = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut padding)
            .await
            .context("Failed to read padding0 bytes")?;
    }

    Ok((sha, padding))
}
