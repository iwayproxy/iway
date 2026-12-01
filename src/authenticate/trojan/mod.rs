use std::fmt;

use sha2::{Digest, Sha224};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

pub struct TrojanAuthenticationManager {
    valid_hashes: Vec<[u8; 28]>,
}

impl fmt::Debug for TrojanAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanAuthenticationManager")
            .field("user_count", &self.valid_hashes.len())
            .finish()
    }
}

impl Drop for TrojanAuthenticationManager {
    fn drop(&mut self) {
        for hash in &mut self.valid_hashes {
            hash.zeroize();
        }
    }
}

impl TrojanAuthenticationManager {
    pub fn new(passwords: Vec<String>) -> Self {
        let valid_hashes = passwords
            .into_iter()
            .map(|mut pwd| {
                let mut hasher = Sha224::new();
                hasher.update(pwd.as_bytes());
                pwd.zeroize();
                hasher.finalize().into()
            })
            .collect();

        Self { valid_hashes }
    }

    pub fn verify_password_hash(&self, received_hash: &str) -> bool {
        self.verify_password_hash_bytes(received_hash.as_bytes())
    }

    pub fn verify_password_hash_bytes(&self, received_hash: &[u8]) -> bool {
        if received_hash.len() != 56 {
            tracing::warn!("[Trojan Auth] Received password hash with invalid length");
            return false;
        }

        let mut received = [0u8; 28];
        if hex::decode_to_slice(received_hash, &mut received).is_err() {
            tracing::warn!("[Trojan Auth] Received an invalid password hash");
            return false;
        }

        let mut matched = Choice::from(0u8);
        for valid_hash in &self.valid_hashes {
            matched |= valid_hash.ct_eq(&received);
        }
        received.zeroize();

        let result = bool::from(matched);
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
        let manager = TrojanAuthenticationManager::new(vec![
            "password1".to_string(),
            "password2".to_string(),
        ]);
        let mut hasher = Sha224::new();
        hasher.update(b"password2");
        let hash = hex::encode(hasher.finalize());

        assert!(manager.verify_password_hash(&hash));
        assert!(!manager.verify_password_hash("invalid"));
        assert!(!manager.verify_password_hash(&"0".repeat(56)));
    }
}
