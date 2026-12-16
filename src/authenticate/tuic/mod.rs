use std::{collections::HashMap, fmt, ops::Deref, sync::Arc};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use uuid::Uuid;
use zeroize::Zeroize;

pub struct SecretBytes(Box<[u8]>);

impl SecretBytes {
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec().into_boxed_slice())
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

use crate::net::util::FxBuildHasher;

pub struct TuicAuthenticationManager {
    users: ArcSwap<HashMap<Uuid, Arc<SecretBytes>, FxBuildHasher>>,
}

impl fmt::Debug for TuicAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicAuthenticationManager")
            .field("user_count", &self.users.load().len())
            .finish()
    }
}

impl TuicAuthenticationManager {
    fn build_user_map<I>(user_entries: I) -> Arc<HashMap<Uuid, Arc<SecretBytes>, FxBuildHasher>>
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        let mut users = HashMap::with_hasher(FxBuildHasher);
        users.extend(user_entries);
        Arc::new(users)
    }

    pub fn new<I>(user_entries: I) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        TuicAuthenticationManager {
            users: ArcSwap::from(Self::build_user_map(user_entries)),
        }
    }

    pub fn update_users<I>(&self, user_entries: I)
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        self.users.store(Self::build_user_map(user_entries));
    }

    #[inline]
    pub fn password(&self, uuid: &Uuid) -> Result<Arc<SecretBytes>> {
        self.users
            .load()
            .get(uuid)
            .map(Arc::clone)
            .ok_or_else(|| anyhow!("Illegal UUID {uuid} tries to access the server."))
    }
}
