use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use sha2::{Digest, Sha224};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

struct ZeroizingHashes(Vec<[u8; 28]>);

impl Drop for ZeroizingHashes {
    fn drop(&mut self) {
        for hash in &mut self.0 {
            hash.zeroize();
        }
    }
}

pub struct TrojanAuthenticationManager {
    valid_hashes: ArcSwap<ZeroizingHashes>,
}

impl fmt::Debug for TrojanAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanAuthenticationManager")
            .field("user_count", &self.valid_hashes.load().0.len())
            .finish()
    }
}

impl TrojanAuthenticationManager {
    fn hash_passwords(passwords: Vec<String>) -> ZeroizingHashes {
        let hashes = passwords
            .into_iter()
            .map(|mut pwd| {
                let mut hasher = Sha224::new();
                hasher.update(pwd.as_bytes());
                pwd.zeroize();
                hasher.finalize().into()
            })
            .collect();
        ZeroizingHashes(hashes)
    }

    pub fn new(passwords: Vec<String>) -> Self {
        Self {
            valid_hashes: ArcSwap::from(Arc::new(Self::hash_passwords(passwords))),
        }
    }

    pub fn update_passwords(&self, passwords: Vec<String>) {
        self.valid_hashes
            .store(Arc::new(Self::hash_passwords(passwords)));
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

        let hashes = self.valid_hashes.load();
        let mut matched = Choice::from(0u8);
        for valid_hash in &hashes.0 {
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
