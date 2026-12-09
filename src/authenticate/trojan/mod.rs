use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Arc;

use arc_swap::ArcSwap;
use sha2::{Digest, Sha224};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

const HEX_HASH_LEN: usize = 56;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
fn hash_digest_slot(seed: u64, digest: &[u8; HEX_HASH_LEN]) -> usize {
    let lo = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(digest[8..16].try_into().unwrap());
    let mixed = (lo ^ hi.rotate_left(17) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed ^ (mixed >> 32)) as usize
}

fn encode_sha224_lower_hex(digest: &[u8; 28]) -> [u8; HEX_HASH_LEN] {
    let mut out = [0u8; HEX_HASH_LEN];
    for (idx, &b) in digest.iter().enumerate() {
        out[idx * 2] = HEX_LOWER[(b >> 4) as usize];
        out[idx * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    out
}

/// Open-addressed, per-instance random-keyed hash table of 56-byte lowercase ASCII hex
/// SHA-224 digests. Provides O(1) lookup with constant-time 56-byte verification and
/// zeroizes all stored digests on drop.
struct ZeroizingHashTable {
    seed: u64,
    mask: usize,
    user_count: usize,
    slots: Box<[Option<[u8; HEX_HASH_LEN]>]>,
}

impl ZeroizingHashTable {
    fn from_passwords(passwords: Vec<String>) -> Self {
        let count = passwords.len();
        if count == 0 {
            return Self {
                seed: 0,
                mask: 0,
                user_count: 0,
                slots: Box::new([]),
            };
        }
        let seed = RandomState::new().hash_one(count as u64 ^ 0xA5A5_5A5A_1234_5678);
        let cap = (count.saturating_mul(4)).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots = vec![None; cap].into_boxed_slice();
        let mut inserted = 0usize;

        for mut pwd in passwords {
            let mut hasher = Sha224::new();
            hasher.update(pwd.as_bytes());
            pwd.zeroize();
            let mut raw: [u8; 28] = hasher.finalize().into();
            let hex_digest = encode_sha224_lower_hex(&raw);
            raw.zeroize();

            let mut idx = hash_digest_slot(seed, &hex_digest) & mask;
            loop {
                match &slots[idx] {
                    None => {
                        slots[idx] = Some(hex_digest);
                        inserted += 1;
                        break;
                    }
                    Some(existing) if existing == &hex_digest => break,
                    Some(_) => idx = (idx + 1) & mask,
                }
            }
        }

        Self {
            seed,
            mask,
            user_count: inserted,
            slots,
        }
    }

    /// Constant-time equality over a 56-byte ASCII SHA-224 hex digest using seven `u64`
    /// XOR-accumulated words and a single `subtle::ConstantTimeEq` barrier (56x fewer
    /// compiler barriers than byte-by-byte `subtle` comparison with identical branch-free
    /// constant-time guarantees).
    #[inline(always)]
    fn ct_eq_56(a: &[u8; HEX_HASH_LEN], b: &[u8; HEX_HASH_LEN]) -> Choice {
        let mut diff = 0u64;
        diff |= u64::from_ne_bytes(a[0..8].try_into().unwrap())
            ^ u64::from_ne_bytes(b[0..8].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[8..16].try_into().unwrap())
            ^ u64::from_ne_bytes(b[8..16].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[16..24].try_into().unwrap())
            ^ u64::from_ne_bytes(b[16..24].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[24..32].try_into().unwrap())
            ^ u64::from_ne_bytes(b[24..32].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[32..40].try_into().unwrap())
            ^ u64::from_ne_bytes(b[32..40].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[40..48].try_into().unwrap())
            ^ u64::from_ne_bytes(b[40..48].try_into().unwrap());
        diff |= u64::from_ne_bytes(a[48..56].try_into().unwrap())
            ^ u64::from_ne_bytes(b[48..56].try_into().unwrap());
        diff.ct_eq(&0u64)
    }

    #[inline]
    fn contains(&self, candidate: &[u8; HEX_HASH_LEN]) -> bool {
        if self.user_count == 0 {
            return false;
        }
        let mut idx = hash_digest_slot(self.seed, candidate) & self.mask;
        let mut matched = Choice::from(0u8);
        while let Some(slot) = &self.slots[idx] {
            matched |= Self::ct_eq_56(slot, candidate);
            idx = (idx + 1) & self.mask;
        }
        bool::from(matched)
    }
}

impl Drop for ZeroizingHashTable {
    fn drop(&mut self) {
        for slot in self.slots.iter_mut().flatten() {
            slot.zeroize();
        }
    }
}

pub struct TrojanAuthenticationManager {
    valid_hashes: ArcSwap<ZeroizingHashTable>,
}

impl fmt::Debug for TrojanAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanAuthenticationManager")
            .field("user_count", &self.valid_hashes.load().user_count)
            .finish()
    }
}

impl TrojanAuthenticationManager {
    pub fn new(passwords: Vec<String>) -> Self {
        Self {
            valid_hashes: ArcSwap::from(Arc::new(ZeroizingHashTable::from_passwords(passwords))),
        }
    }

    pub fn update_passwords(&self, passwords: Vec<String>) {
        self.valid_hashes
            .store(Arc::new(ZeroizingHashTable::from_passwords(passwords)));
    }

    pub fn verify_password_hash(&self, received_hash: &str) -> bool {
        self.verify_password_hash_bytes(received_hash.as_bytes())
    }

    #[inline]
    pub fn verify_password_hash_bytes(&self, received_hash: &[u8]) -> bool {
        let Ok(received_arr): Result<&[u8; HEX_HASH_LEN], _> = received_hash.try_into() else {
            tracing::warn!("[Trojan Auth] Received password hash with invalid length");
            return false;
        };

        let table = self.valid_hashes.load();
        let result = if received_arr.iter().any(u8::is_ascii_uppercase) {
            let mut lowered = *received_arr;
            lowered.make_ascii_lowercase();
            table.contains(&lowered)
        } else {
            table.contains(received_arr)
        };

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
        assert!(manager.verify_password_hash(&hash.to_ascii_uppercase()));
        assert!(!manager.verify_password_hash("invalid"));
        assert!(!manager.verify_password_hash(&"0".repeat(56)));
        assert!(!manager.verify_password_hash(&"g".repeat(56)));

        let empty = TrojanAuthenticationManager::new(vec![]);
        assert!(!empty.verify_password_hash(&hash));
    }
}
