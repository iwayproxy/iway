use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Arc;

use arc_swap::ArcSwap;
use sha2::{Digest, Sha224};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

const HEX_HASH_LEN: usize = 56;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline(always)]
fn hash_words_slot(seed: u64, words: &[u64; 7]) -> usize {
    let mixed = (words[0] ^ words[1].rotate_left(17) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed ^ (mixed >> 32)) as usize
}

/// Branchlessly normalizes 8 ASCII hex bytes to lowercase in 3 bitwise ops:
/// for every byte `b`, `b | ((b & 0x40) >> 1)` maps `'A'..='F'` (`0x41..=0x46`) to `'a'..='f'`
/// (`0x61..=0x66`), leaves `'0'..='9'` and `'a'..='f'` untouched, and mathematically cannot map
/// any non-hex byte onto a lowercase hex digit (`'0'..='9'` has bit 6 = 0; `'a'..='f'` has
/// bit 7 = 0, bit 6 = 1).
#[inline(always)]
fn swar_lower_hex_u64(w: u64) -> u64 {
    w | ((w & 0x4040_4040_4040_4040) >> 1)
}

#[inline(always)]
fn load_lowered_words(bytes: &[u8; HEX_HASH_LEN]) -> [u64; 7] {
    let (chunks, _) = bytes.as_chunks::<8>();
    [
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[0])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[1])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[2])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[3])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[4])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[5])),
        swar_lower_hex_u64(u64::from_ne_bytes(chunks[6])),
    ]
}

fn encode_sha224_lower_hex_words(digest: &[u8; 28]) -> [u64; 7] {
    let mut out = [0u8; HEX_HASH_LEN];
    for (idx, &b) in digest.iter().enumerate() {
        out[idx * 2] = HEX_LOWER[(b >> 4) as usize];
        out[idx * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    let (chunks, _) = out.as_chunks::<8>();
    let words = [
        u64::from_ne_bytes(chunks[0]),
        u64::from_ne_bytes(chunks[1]),
        u64::from_ne_bytes(chunks[2]),
        u64::from_ne_bytes(chunks[3]),
        u64::from_ne_bytes(chunks[4]),
        u64::from_ne_bytes(chunks[5]),
        u64::from_ne_bytes(chunks[6]),
    ];
    out.zeroize();
    words
}

/// Cache-line-aligned (64-byte) slot holding one 56-byte lowercase ASCII hex SHA-224 digest
/// as seven aligned `u64` words plus a 4-byte `user_idx` tucked inside the alignment padding
/// so every open-addressed probe still hits a single L1 cache line.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct DigestSlot {
    words: [u64; 7],
    user_idx: u32,
    occupied: u8,
    admin: u8,
}

impl DigestSlot {
    const EMPTY: Self = Self {
        words: [0u64; 7],
        user_idx: 0,
        occupied: 0,
        admin: 0,
    };
}

/// Open-addressed, per-instance random-keyed hash table of 56-byte lowercase ASCII hex
/// SHA-224 digests. Provides O(1) lookup with constant-time 56-byte verification and
/// zeroizes all stored digests on drop.
struct ZeroizingHashTable {
    seed: u64,
    mask: usize,
    user_count: usize,
    slots: Box<[DigestSlot]>,
    user_ids: Box<[Arc<str>]>,
}

impl ZeroizingHashTable {
    fn from_password_slice<S: AsRef<str>>(passwords: &[S]) -> Self {
        let entries: Vec<(String, &str, bool)> = passwords
            .iter()
            .enumerate()
            .map(|(i, p)| (format!("trojan-user-{i}"), p.as_ref(), false))
            .collect();
        Self::from_user_entries(&entries)
    }

    fn from_user_entries<I, S>(entries: &[(I, S, bool)]) -> Self
    where
        I: AsRef<str>,
        S: AsRef<str>,
    {
        let count = entries.len();
        if count == 0 {
            return Self {
                seed: 0,
                mask: 0,
                user_count: 0,
                slots: Box::new([]),
                user_ids: Box::new([]),
            };
        }
        let seed = RandomState::new().hash_one(count as u64 ^ 0xA5A5_5A5A_1234_5678);
        let cap = (count.saturating_mul(4)).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots = vec![DigestSlot::EMPTY; cap].into_boxed_slice();
        let mut user_ids = Vec::with_capacity(count);
        let mut inserted = 0usize;

        for (user_id, pwd, is_admin) in entries {
            let mut hasher = Sha224::new();
            hasher.update(pwd.as_ref().as_bytes());
            let mut raw: [u8; 28] = hasher.finalize().into();
            let words = encode_sha224_lower_hex_words(&raw);
            raw.zeroize();

            let mut idx = hash_words_slot(seed, &words) & mask;
            loop {
                if slots[idx].occupied == 0 {
                    let uid_idx = user_ids.len() as u32;
                    user_ids.push(Arc::from(user_id.as_ref()));
                    slots[idx] = DigestSlot {
                        words,
                        user_idx: uid_idx,
                        occupied: 1,
                        admin: u8::from(*is_admin),
                    };
                    inserted += 1;
                    break;
                }
                if slots[idx].words == words {
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }

        Self {
            seed,
            mask,
            user_count: inserted,
            slots,
            user_ids: user_ids.into_boxed_slice(),
        }
    }

    /// Constant-time equality over a 56-byte ASCII SHA-224 hex digest using seven aligned
    /// `u64` XOR-accumulated words and a single `subtle::ConstantTimeEq` barrier.
    #[inline(always)]
    fn ct_eq_words(a: &[u64; 7], b: &[u64; 7]) -> Choice {
        let diff = (a[0] ^ b[0])
            | (a[1] ^ b[1])
            | (a[2] ^ b[2])
            | (a[3] ^ b[3])
            | (a[4] ^ b[4])
            | (a[5] ^ b[5])
            | (a[6] ^ b[6]);
        diff.ct_eq(&0u64)
    }

    #[inline(always)]
    fn find_slot_words(&self, candidate: &[u64; 7]) -> Option<(usize, bool)> {
        if self.user_count == 0 {
            return None;
        }
        let mut idx = hash_words_slot(self.seed, candidate) & self.mask;
        let mut matched = Choice::from(0u8);
        let mut matched_idx = 0usize;
        let mut matched_admin = false;
        loop {
            // SAFETY: `self.slots.len()` is a non-zero power of two and `self.mask = len - 1`.
            let slot = unsafe { self.slots.get_unchecked(idx) };
            if slot.occupied == 0 {
                break;
            }
            let eq = Self::ct_eq_words(&slot.words, candidate);
            if bool::from(eq) {
                matched_idx = slot.user_idx as usize;
                matched_admin = slot.admin != 0;
            }
            matched |= eq;
            idx = (idx + 1) & self.mask;
        }
        bool::from(matched).then_some((matched_idx, matched_admin))
    }

    #[inline(always)]
    fn lookup_user_words(&self, candidate: &[u64; 7]) -> Option<(Arc<str>, bool)> {
        let (matched_idx, matched_admin) = self.find_slot_words(candidate)?;
        self.user_ids
            .get(matched_idx)
            .map(|id| (Arc::clone(id), matched_admin))
    }

    #[inline(always)]
    fn contains_words(&self, candidate: &[u64; 7]) -> bool {
        self.find_slot_words(candidate).is_some()
    }
}

impl Drop for ZeroizingHashTable {
    fn drop(&mut self) {
        for slot in self.slots.iter_mut() {
            if slot.occupied != 0 {
                slot.words.zeroize();
                slot.occupied = 0;
            }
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
    pub fn new(mut passwords: Vec<String>) -> Self {
        let table = ZeroizingHashTable::from_password_slice(&passwords);
        for pwd in &mut passwords {
            pwd.zeroize();
        }
        Self {
            valid_hashes: ArcSwap::from(Arc::new(table)),
        }
    }

    pub fn from_secrets(passwords: Vec<Zeroizing<String>>) -> Self {
        let table = ZeroizingHashTable::from_password_slice(&passwords);
        Self {
            valid_hashes: ArcSwap::from(Arc::new(table)),
        }
    }

    pub fn from_user_secrets(entries: Vec<(String, Zeroizing<String>, bool)>) -> Self {
        let table = ZeroizingHashTable::from_user_entries(&entries);
        Self {
            valid_hashes: ArcSwap::from(Arc::new(table)),
        }
    }

    pub fn update_passwords(&self, mut passwords: Vec<String>) {
        let table = ZeroizingHashTable::from_password_slice(&passwords);
        for pwd in &mut passwords {
            pwd.zeroize();
        }
        self.valid_hashes.store(Arc::new(table));
    }

    pub fn update_secrets(&self, passwords: Vec<Zeroizing<String>>) {
        let table = ZeroizingHashTable::from_password_slice(&passwords);
        self.valid_hashes.store(Arc::new(table));
    }

    pub fn update_user_secrets(&self, entries: Vec<(String, Zeroizing<String>, bool)>) {
        let table = ZeroizingHashTable::from_user_entries(&entries);
        self.valid_hashes.store(Arc::new(table));
    }

    pub fn verify_password_hash(&self, received_hash: &str) -> bool {
        self.verify_password_hash_bytes(received_hash.as_bytes())
    }

    #[inline(always)]
    pub fn verify_password_hash_bytes(&self, received_hash: &[u8]) -> bool {
        let Ok(received_arr): Result<&[u8; HEX_HASH_LEN], _> = received_hash.try_into() else {
            log_invalid_hash_len();
            return false;
        };

        let candidate = load_lowered_words(received_arr);
        let table = self.valid_hashes.load();
        let result = table.contains_words(&candidate);

        if !result {
            log_no_matching_hash();
        }

        result
    }

    /// Constant-time 56-byte SHA-224 hex verification returning `(user_id, is_admin)`.
    #[inline(always)]
    pub fn authenticate_hash_bytes(&self, received_hash: &[u8]) -> Option<(Arc<str>, bool)> {
        let Ok(received_arr): Result<&[u8; HEX_HASH_LEN], _> = received_hash.try_into() else {
            log_invalid_hash_len();
            return None;
        };

        let candidate = load_lowered_words(received_arr);
        let table = self.valid_hashes.load();
        let matched = table.lookup_user_words(&candidate);
        if matched.is_none() {
            log_no_matching_hash();
        }
        matched
    }
}

#[cold]
#[inline(never)]
fn log_invalid_hash_len() {
    tracing::debug!("[Trojan Auth] Received password hash with invalid length");
}

#[cold]
#[inline(never)]
fn log_no_matching_hash() {
    tracing::debug!("[Trojan Auth] No matching password hash found");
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
