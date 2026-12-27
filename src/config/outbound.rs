use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::trimmed_nonempty;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct OutboundConfig {
    bind_v4: Option<String>,
    bind_v6: Option<String>,
    bind_interface: Option<String>,
    blocked_domains: Vec<String>,
    direct_domains: Vec<String>,
    direct_cidrs: Vec<String>,
}

impl OutboundConfig {
    config_getters! {
        ref blocked_domains -> &[String];
        ref direct_domains -> &[String];
        ref direct_cidrs -> &[String];
    }

    pub fn bind_v4(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_v4.as_deref())
    }

    pub fn bind_v6(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_v6.as_deref())
    }

    pub fn bind_interface(&self) -> Option<&str> {
        trimmed_nonempty(self.bind_interface.as_deref())
    }

    pub fn parse_bind_v4(&self) -> Result<Option<Ipv4Addr>> {
        self.bind_v4()
            .map(|raw| {
                raw.parse::<Ipv4Addr>()
                    .with_context(|| format!("Invalid IPv4 in [outbound].bind_v4: {raw}"))
            })
            .transpose()
    }

    pub fn parse_bind_v6(&self) -> Result<Option<Ipv6Addr>> {
        self.bind_v6()
            .map(|raw| {
                raw.parse::<Ipv6Addr>()
                    .with_context(|| format!("Invalid IPv6 in [outbound].bind_v6: {raw}"))
            })
            .transpose()
    }

    pub fn to_bind_config(&self) -> Result<crate::net::util::OutboundBindConfig> {
        Ok(crate::net::util::OutboundBindConfig {
            bind_v4: self.parse_bind_v4()?,
            bind_v6: self.parse_bind_v6()?,
            bind_interface: self.bind_interface().map(str::to_string),
        })
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.parse_bind_v4()?;
        self.parse_bind_v6()?;
        if let Some(iface) = self.bind_interface() {
            if iface.bytes().any(|b| b == 0) {
                bail!("[outbound].bind_interface must not contain NUL bytes");
            }
            if iface.len() > 64 {
                bail!("[outbound].bind_interface is too long (max 64 bytes)");
            }
        }
        for raw in &self.blocked_domains {
            crate::net::acl::DomainRule::parse(raw)
                .with_context(|| format!("Invalid rule in [outbound].blocked_domains: {raw}"))?;
        }
        for raw in &self.direct_domains {
            crate::net::acl::DomainRule::parse(raw)
                .with_context(|| format!("Invalid rule in [outbound].direct_domains: {raw}"))?;
        }
        for raw in &self.direct_cidrs {
            raw.parse::<crate::net::acl::IpCidr>()
                .with_context(|| format!("Invalid CIDR in [outbound].direct_cidrs: {raw}"))?;
        }
        Ok(())
    }
}
