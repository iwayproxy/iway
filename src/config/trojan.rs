use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use zeroize::Zeroizing;

use super::{
    DEFAULT_CERT_PATH, DEFAULT_KEY_PATH, DEFAULT_SERVER_ADDR, UserConfig, trimmed_nonempty,
    validate_tls_endpoint,
};

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct TrojanConfig {
    pub(super) enabled: bool,
    pub(super) server_addr: String,
    cert_path: String,
    key_path: String,
    users: Vec<UserConfig>,
    pub(super) fallback_addr: Option<String>,
    pub(super) tcp_listeners: usize,
}

impl Default for TrojanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            cert_path: DEFAULT_CERT_PATH.to_string(),
            key_path: DEFAULT_KEY_PATH.to_string(),
            users: Vec::new(),
            fallback_addr: None,
            tcp_listeners: 1,
        }
    }
}

impl TrojanConfig {
    config_getters! {
        copy enabled -> bool;
        ref server_addr -> &str;
        ref cert_path -> &str;
        ref key_path -> &str;
        ref users -> &[UserConfig];
        copy tcp_listeners -> usize;
    }

    pub fn fallback_addr(&self) -> Option<&str> {
        trimmed_nonempty(self.fallback_addr.as_deref())
    }

    pub fn parse_fallback_addr(&self) -> Result<Option<SocketAddr>> {
        self.fallback_addr()
            .map(|addr| {
                addr.parse::<SocketAddr>()
                    .context("Invalid [trojan].fallback_addr")
            })
            .transpose()
    }

    /// Canonicalizes a Trojan user identifier so valid UUIDs (with or without hyphens, any case)
    /// match TUIC's canonical hyphenated lowercase UUID form in `UserRegistry`, while preserving
    /// original casing for non-UUID custom Trojan user labels. When `raw_uuid` is empty, derives
    /// a stable, non-positional ID from the password's SHA-224 digest so `SIGHUP` removals never
    /// shift later users' `UserStats` slots.
    pub fn canonicalize_user_id(raw_uuid: &str, password: &str) -> String {
        let trimmed = raw_uuid.trim();
        if trimmed.is_empty() {
            use sha2::{Digest, Sha224};
            use std::fmt::Write as _;
            let digest = Sha224::digest(password.as_bytes());
            let mut id = String::with_capacity("trojan-user-".len() + 16);
            id.push_str("trojan-user-");
            for &b in &digest[..8] {
                let _ = write!(id, "{b:02x}");
            }
            id
        } else if let Ok(parsed) = uuid::Uuid::parse_str(trimmed) {
            parsed.to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn parse_user_secrets(&self) -> Result<Vec<(String, Zeroizing<String>, bool)>> {
        let mut seen_ids = std::collections::HashSet::with_capacity(self.users.len());
        let mut out = Vec::with_capacity(self.users.len());
        for user in &self.users {
            if user.password().is_empty() {
                bail!("Trojan user passwords must not be empty");
            }
            user.validate_limits("trojan")?;
            let id = Self::canonicalize_user_id(user.uuid(), user.password());
            if !seen_ids.insert(id.clone()) {
                bail!("Duplicate user uuid/id in [trojan.users]: {id}");
            }
            out.push((
                id,
                Zeroizing::new(user.password().to_string()),
                user.is_admin(),
            ));
        }
        Ok(out)
    }

    pub(super) fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        validate_tls_endpoint(
            "trojan",
            &self.server_addr,
            &self.cert_path,
            &self.key_path,
            "tcp_listeners",
            self.tcp_listeners,
        )?;
        let listen_addr: SocketAddr = self
            .server_addr
            .parse()
            .context("Invalid [trojan].server_addr")?;
        let fallback_addr = self.parse_fallback_addr()?;
        validate_fallback_not_self(listen_addr, fallback_addr)?;
        let mut seen_passwords = std::collections::HashSet::with_capacity(self.users.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(self.users.len());
        for user in &self.users {
            if user.password().is_empty() {
                bail!("Trojan user passwords must not be empty");
            }
            if !seen_passwords.insert(user.password()) {
                bail!("Duplicate password in [trojan.users]");
            }
            let id = Self::canonicalize_user_id(user.uuid(), user.password());
            if !seen_ids.insert(id.clone()) {
                bail!("Duplicate user uuid/id in [trojan.users]: {id}");
            }
            user.validate_limits("trojan")?;
        }
        Ok(())
    }

    pub(super) fn diff_restart_required(&self, next: &Self, out: &mut Vec<&'static str>) {
        if self.enabled != next.enabled {
            out.push("trojan.enabled");
        }
        if self.server_addr != next.server_addr {
            out.push("trojan.server_addr");
        }
        if self.tcp_listeners != next.tcp_listeners {
            out.push("trojan.tcp_listeners");
        }
    }
}

/// Rejects `fallback_addr` pointing back to Trojan's own listener (including wildcard binds
/// `0.0.0.0:P`/`[::]:P` paired with loopback/local interface addresses on the same port `P`)
/// so a single probe cannot trigger an infinite self-dial loop exhausting connection slots.
pub(crate) fn validate_fallback_not_self(
    listen: SocketAddr,
    fallback: Option<SocketAddr>,
) -> Result<()> {
    let Some(fb) = fallback else {
        return Ok(());
    };
    if listen.port() == 0 || listen.port() != fb.port() {
        return Ok(());
    }
    let listen_ip = listen.ip().to_canonical();
    let fb_ip = fb.ip().to_canonical();
    let same_family = listen_ip.is_ipv4() == fb_ip.is_ipv4();
    let points_to_self = listen_ip == fb_ip
        || (listen_ip.is_unspecified()
            && (same_family || listen_ip.is_ipv6())
            && (fb_ip.is_unspecified()
                || fb_ip.is_loopback()
                || crate::net::local_ip::is_local_canonical_ip(fb_ip)))
        || (fb_ip.is_unspecified()
            && same_family
            && (listen_ip.is_loopback() || crate::net::local_ip::is_local_canonical_ip(listen_ip)));
    if points_to_self {
        bail!(
            "Invalid [trojan].fallback_addr ({fb}): must not point to Trojan's own listener ({listen})"
        );
    }
    Ok(())
}
