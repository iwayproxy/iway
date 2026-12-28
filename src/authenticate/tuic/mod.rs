use std::{collections::hash_map::RandomState, fmt, hash::BuildHasher, sync::Arc};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use uuid::Uuid;

pub use crate::common::SecretBytes;

#[inline(always)]
fn hash_uuid_slot(seed: u64, raw: u128) -> usize {
    let lo = raw as u64;
    let hi = (raw >> 64) as u64;
    let mixed = (lo ^ hi.rotate_left(17) ^ seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed ^ (mixed >> 32)) as usize
}

type UuidSlot = Option<(u128, Arc<SecretBytes>, bool)>;

/// Compact open-addressed power-of-2 UUID lookup table (<= 25% load factor) eliminating
/// `HashMap` bucket indirection and `LazyLock` hasher seeding on the TUIC auth hot path.
struct FlatUuidTable {
    seed: u64,
    mask: usize,
    len: usize,
    slots: Box<[UuidSlot]>,
}

impl FlatUuidTable {
    fn from_entries<I>(user_entries: I) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>, bool)>,
    {
        let entries: Vec<(Uuid, Arc<SecretBytes>, bool)> = user_entries.into_iter().collect();
        let count = entries.len();
        if count == 0 {
            return Self {
                seed: 0,
                mask: 0,
                len: 0,
                slots: Box::new([]),
            };
        }
        let seed = RandomState::new().hash_one(count as u64 ^ 0x5A5A_A5A5_8765_4321);
        let cap = (count.saturating_mul(4)).next_power_of_two().max(16);
        let mask = cap - 1;
        let mut slots: Vec<UuidSlot> = vec![None; cap];
        let mut inserted = 0usize;

        for (uuid, secret, is_admin) in entries {
            let key = uuid.as_u128();
            let mut idx = hash_uuid_slot(seed, key) & mask;
            loop {
                match &mut slots[idx] {
                    None => {
                        slots[idx] = Some((key, secret, is_admin));
                        inserted += 1;
                        break;
                    }
                    Some((existing_key, existing_secret, existing_admin))
                        if *existing_key == key =>
                    {
                        *existing_secret = secret;
                        *existing_admin = is_admin;
                        break;
                    }
                    Some(_) => idx = (idx + 1) & mask,
                }
            }
        }

        Self {
            seed,
            mask,
            len: inserted,
            slots: slots.into_boxed_slice(),
        }
    }

    #[inline(always)]
    fn get(&self, uuid: &Uuid) -> Option<(&Arc<SecretBytes>, bool)> {
        if self.len == 0 {
            return None;
        }
        let key = uuid.as_u128();
        let mut idx = hash_uuid_slot(self.seed, key) & self.mask;
        loop {
            // SAFETY: `self.slots.len()` is a non-zero power of two and `self.mask = len - 1`.
            match unsafe { self.slots.get_unchecked(idx) } {
                None => return None,
                Some((k, secret, is_admin)) if *k == key => return Some((secret, *is_admin)),
                Some(_) => idx = (idx + 1) & self.mask,
            }
        }
    }
}

pub struct TuicAuthenticationManager {
    users: ArcSwap<FlatUuidTable>,
}

impl fmt::Debug for TuicAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicAuthenticationManager")
            .field("user_count", &self.users.load().len)
            .finish()
    }
}

#[cold]
#[inline(never)]
fn err_illegal_uuid(uuid: &Uuid) -> anyhow::Error {
    anyhow!("Illegal UUID {uuid} tries to access the server.")
}

impl TuicAuthenticationManager {
    pub fn new<I>(user_entries: I) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        Self::with_admin(user_entries.into_iter().map(|(u, s)| (u, s, false)))
    }

    pub fn with_admin<I>(user_entries: I) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>, bool)>,
    {
        TuicAuthenticationManager {
            users: ArcSwap::from(Arc::new(FlatUuidTable::from_entries(user_entries))),
        }
    }

    pub fn update_users<I>(&self, user_entries: I)
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        self.update_users_with_admin(user_entries.into_iter().map(|(u, s)| (u, s, false)));
    }

    pub fn update_users_with_admin<I>(&self, user_entries: I)
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>, bool)>,
    {
        self.users
            .store(Arc::new(FlatUuidTable::from_entries(user_entries)));
    }

    #[inline(always)]
    pub fn user_secret_and_admin(&self, uuid: &Uuid) -> Result<(Arc<SecretBytes>, bool)> {
        let guard = self.users.load();
        match guard.get(uuid) {
            Some((secret, is_admin)) => Ok((Arc::clone(secret), is_admin)),
            None => Err(err_illegal_uuid(uuid)),
        }
    }

    #[inline(always)]
    pub fn password(&self, uuid: &Uuid) -> Result<Arc<SecretBytes>> {
        self.user_secret_and_admin(uuid).map(|(secret, _)| secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_uuid_table_handles_empty_lookup_duplicates_and_hot_reload() {
        let mgr = TuicAuthenticationManager::new(Vec::<(Uuid, Arc<SecretBytes>)>::new());
        let missing = Uuid::from_u128(0xdead_beef);
        assert!(mgr.password(&missing).is_err());

        // Populate 100 distinct users plus a duplicate overwrite of user 0.
        let mut entries: Vec<(Uuid, Arc<SecretBytes>)> = (0..100u128)
            .map(|i| {
                (
                    Uuid::from_u128(i + 1),
                    Arc::new(SecretBytes::from_slice(format!("pw-{i}").as_bytes())),
                )
            })
            .collect();
        entries.push((
            Uuid::from_u128(1),
            Arc::new(SecretBytes::from_slice(b"pw-0-updated")),
        ));
        mgr.update_users(entries);

        assert_eq!(
            &**mgr.password(&Uuid::from_u128(1)).unwrap(),
            b"pw-0-updated"
        );
        assert_eq!(&**mgr.password(&Uuid::from_u128(50)).unwrap(), b"pw-49");
        assert_eq!(&**mgr.password(&Uuid::from_u128(100)).unwrap(), b"pw-99");
        assert!(mgr.password(&missing).is_err());

        // Hot-reload to a single new user must evict all previous entries.
        let reloaded = Uuid::from_u128(9999);
        mgr.update_users([(reloaded, Arc::new(SecretBytes::from_slice(b"reloaded")))]);
        assert_eq!(&**mgr.password(&reloaded).unwrap(), b"reloaded");
        assert!(mgr.password(&Uuid::from_u128(1)).is_err());
    }
}
