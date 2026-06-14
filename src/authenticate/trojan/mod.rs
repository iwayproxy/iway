use hex;
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;

pub struct TrojanAuthenticationManager {
    valid_hashes: Vec<String>,
}

impl TrojanAuthenticationManager {
    pub fn new(passwords: Vec<String>) -> Self {
        let valid_hashes = passwords
            .into_iter()
            .map(|pwd| {
                let mut hasher = Sha224::new();
                hasher.update(pwd.as_bytes());
                let hash = hex::encode(hasher.finalize());
                tracing::debug!("[Trojan Auth] Computed hash for password: {}", hash);
                hash
            })
            .collect();

        Self { valid_hashes }
    }

    pub fn verify_password_hash(&self, received_hash: &str) -> bool {
        let result = self
            .valid_hashes
            .iter()
            .any(|valid_hash| valid_hash.as_bytes().ct_eq(received_hash.as_bytes()).into());

        if !result {
            tracing::warn!(
                "[Trojan Auth] No matching hash found. Received: {}",
                received_hash
            );
        }

        result
    }
}
