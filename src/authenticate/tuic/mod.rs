use std::{collections::HashMap, fmt, ops::Deref, sync::Arc};

use anyhow::{Result, anyhow};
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

pub struct TuicAuthenticationManager {
    users: HashMap<Uuid, Arc<SecretBytes>>,
}

impl fmt::Debug for TuicAuthenticationManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicAuthenticationManager")
            .field("user_count", &self.users.len())
            .finish()
    }
}

impl TuicAuthenticationManager {
    pub fn new<I>(user_entries: I) -> Self
    where
        I: IntoIterator<Item = (Uuid, Arc<SecretBytes>)>,
    {
        let users = user_entries.into_iter().collect();
        TuicAuthenticationManager { users }
    }

    pub fn password(&self, uuid: &Uuid) -> Result<Arc<SecretBytes>> {
        self.users
            .get(uuid)
            .map(Arc::clone)
            .ok_or_else(|| anyhow!("Illegal UUID {uuid} tries to access the server."))
    }
}
