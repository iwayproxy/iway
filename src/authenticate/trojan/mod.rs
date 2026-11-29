use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;

pub struct TrojanAuthenticationManager {
    valid_hashes: Vec<[u8; 28]>,
}

impl TrojanAuthenticationManager {
    pub fn new(passwords: Vec<String>) -> Self {
        let valid_hashes = passwords
            .into_iter()
            .map(|pwd| {
                let mut hasher = Sha224::new();
                hasher.update(pwd.as_bytes());
                hasher.finalize().into()
            })
            .collect();

        Self { valid_hashes }
    }

    pub fn verify_password_hash(&self, received_hash: &str) -> bool {
        let Ok(received) = hex::decode(received_hash) else {
            tracing::warn!("[Trojan Auth] Received an invalid password hash");
            return false;
        };
        let Ok(received) = <[u8; 28]>::try_from(received.as_slice()) else {
            tracing::warn!("[Trojan Auth] Received password hash with invalid length");
            return false;
        };

        let result = self
            .valid_hashes
            .iter()
            .any(|valid_hash| valid_hash.as_slice().ct_eq(received.as_slice()).into());

        if !result {
            tracing::warn!("[Trojan Auth] No matching password hash found");
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_sha224_hex_password_hash() {
        let manager = TrojanAuthenticationManager::new(vec!["password".to_string()]);
        let mut hasher = Sha224::new();
        hasher.update(b"password");
        let hash = hex::encode(hasher.finalize());

        assert!(manager.verify_password_hash(&hash));
        assert!(!manager.verify_password_hash("invalid"));
    }
}
