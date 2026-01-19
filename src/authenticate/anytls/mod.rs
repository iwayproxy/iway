use anyhow::{Result, anyhow};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug)]
pub struct AnyTlsAuthenticationManager {
    hashes: Arc<Vec<[u8; 32]>>,
}

impl AnyTlsAuthenticationManager {
    pub fn new<I, S>(passwords: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut hashes = Vec::new();
        for p in passwords {
            let mut hasher = Sha256::new();
            hasher.update(p.as_ref().as_bytes());
            let result = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&result[..]);
            hashes.push(arr);
        }

        AnyTlsAuthenticationManager {
            hashes: Arc::new(hashes),
        }
    }

    pub fn verify(&self, sha256_bytes: &[u8]) -> Result<()> {
        if sha256_bytes.len() != 32 {
            return Err(anyhow!("invalid sha256 length"));
        }

        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sha256_bytes[..32]);

        for h in self.hashes.iter() {
            if subtle::ConstantTimeEq::ct_eq(&h[..], &arr[..]).unwrap_u8() == 1 {
                return Ok(());
            }
        }

        Err(anyhow!("authentication failed"))
    }
}
