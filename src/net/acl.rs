use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use parking_lot::Mutex;

/// Parsed IPv4 or IPv6 CIDR network range for constant-time bitmask matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    fn from_v4(v4: Ipv4Addr, prefix: u32) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        Self::V4 {
            network: u32::from(v4) & mask,
            mask,
        }
    }

    fn from_v6(v6: Ipv6Addr, prefix: u32) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            !0u128 << (128 - prefix)
        };
        Self::V6 {
            network: u128::from(v6) & mask,
            mask,
        }
    }

    #[inline]
    fn contains_canonical(&self, canonical: IpAddr) -> bool {
        match (*self, canonical) {
            (IpCidr::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }

    #[inline]
    fn contains_with_canonical(&self, raw: IpAddr, canonical: IpAddr) -> bool {
        match (*self, raw) {
            (IpCidr::V4 { network, mask }, _) => match canonical {
                IpAddr::V4(v4) => (u32::from(v4) & mask) == network,
                IpAddr::V6(_) => false,
            },
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (IpCidr::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.contains_with_canonical(ip, ip.to_canonical())
    }
}

fn parse_prefix(prefix_opt: Option<&str>, max: u32, raw: &str) -> Result<u32> {
    let prefix = match prefix_opt {
        Some(p) => p
            .parse::<u32>()
            .with_context(|| format!("Invalid prefix length in '{raw}'"))?,
        None => max,
    };
    if prefix > max {
        bail!("Prefix length {prefix} exceeds {max} in '{raw}'");
    }
    Ok(prefix)
}

impl FromStr for IpCidr {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .with_context(|| format!("Invalid IP address in CIDR '{raw}'"))?;
        match ip {
            IpAddr::V4(v4) => Ok(Self::from_v4(v4, parse_prefix(prefix_opt, 32, raw)?)),
            IpAddr::V6(v6) => {
                let prefix = parse_prefix(prefix_opt, 128, raw)?;
                // Canonicalize IPv4-mapped IPv6 CIDRs (e.g. `::ffff:10.0.0.0/104`) into IPv4 CIDRs
                // so they match `IpAddr::to_canonical()` symmetrically in `contains()`.
                if prefix >= 96
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    return Ok(Self::from_v4(v4, prefix - 96));
                }
                Ok(Self::from_v6(v6, prefix))
            }
        }
    }
}

#[inline]
fn is_private_or_reserved_canonical(canonical: IpAddr) -> bool {
    match canonical {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
}

/// Returns true if `ip` is a loopback, private, link-local (including cloud IMDS 169.254.169.254),
/// CGNAT (100.64.0.0/10), unspecified, broadcast, or multicast address.
/// IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are canonicalized to IPv4 first so they
/// cannot bypass IPv4 private-network checks.
#[inline]
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    is_private_or_reserved_canonical(ip.to_canonical())
}

#[inline]
fn is_private_or_reserved_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        // Shared Address Space / CGNAT (RFC 6598): 100.64.0.0/10
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // "This network" (RFC 1122): 0.0.0.0/8
        || octets[0] == 0
        // IETF Protocol Assignments (RFC 6890): 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        // Benchmarking / private VPC ranges (RFC 2544): 198.18.0.0/15
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        // Reserved for future use (RFC 1112): 240.0.0.0/4
        || (octets[0] & 0xf0) == 240
}

#[inline]
fn is_private_or_reserved_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    let seg0 = segs[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique Local Addresses (RFC 4193): fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local unicast: fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Deprecated site-local unicast (RFC 3879): fec0::/10
        || (seg0 & 0xffc0) == 0xfec0
        // NAT64 well-known prefix (RFC 6052): 64:ff9b::/96
        || segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
        // NAT64 local-use prefix (RFC 8215): 64:ff9b:1::/48
        || segs[..3] == [0x0064, 0xff9b, 0x0001]
        // SIIT IPv4-translated prefix (RFC 2765): ::ffff:0:0:0/96
        || segs[..6] == [0, 0, 0, 0, 0xffff, 0]
        // Deprecated IPv4-compatible prefix: ::/96
        || segs[..6] == [0, 0, 0, 0, 0, 0]
        // Teredo tunneling (RFC 4380): 2001:0000::/32
        || (seg0 == 0x2001 && segs[1] == 0x0000)
        // Discard-only prefix (RFC 6666): 100::/64
        || segs[..4] == [0x0100, 0, 0, 0]
        // 6to4 (RFC 3056): 2002::/16 embedding a private/reserved IPv4 address
        || (seg0 == 0x2002
            && is_private_or_reserved_v4(Ipv4Addr::from(
                ((segs[1] as u32) << 16) | (segs[2] as u32),
            )))
}

/// Case-insensitive exact or suffix domain matcher (e.g. `"example.com"`, `"*.example.com"`,
/// `".example.com"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainRule {
    Exact(String),
    Suffix(String),
}

impl DomainRule {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            bail!("Domain rule must not be empty");
        }
        let (is_suffix, body) = if let Some(rest) = trimmed.strip_prefix("*.") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('.') {
            (true, rest)
        } else {
            (false, trimmed)
        };
        if body.is_empty()
            || body.contains('*')
            || body.contains(char::is_whitespace)
            || body.starts_with('.')
            || body.ends_with('.')
        {
            bail!("Invalid domain pattern '{raw}'");
        }
        let lowered = body.to_ascii_lowercase();
        Ok(if is_suffix {
            Self::Suffix(lowered)
        } else {
            Self::Exact(lowered)
        })
    }

    #[inline]
    pub fn matches(&self, host: &str) -> bool {
        let normalized = host.trim().trim_end_matches('.');
        match self {
            Self::Exact(pat) => normalized.eq_ignore_ascii_case(pat),
            Self::Suffix(suffix) => {
                if normalized.len() < suffix.len() {
                    return false;
                }
                if normalized.len() == suffix.len() {
                    return normalized.eq_ignore_ascii_case(suffix);
                }
                let split_at = normalized.len() - suffix.len();
                normalized.as_bytes()[split_at - 1] == b'.'
                    && normalized[split_at..].eq_ignore_ascii_case(suffix)
            }
        }
    }
}

/// Runtime outbound IP & domain access control policy.
#[derive(Debug, Clone, Default)]
pub struct OutboundAcl {
    block_private: bool,
    blocked_cidrs: Vec<IpCidr>,
    direct_cidrs: Vec<IpCidr>,
    blocked_domains: Vec<DomainRule>,
    direct_domains: Vec<DomainRule>,
}

impl OutboundAcl {
    pub fn from_raw(block_private: bool, cidrs: &[String]) -> Result<Self> {
        Self::from_policies(block_private, cidrs, &[], &[], &[])
    }

    pub fn from_policies(
        block_private: bool,
        blocked_cidrs: &[String],
        direct_cidrs: &[String],
        blocked_domains: &[String],
        direct_domains: &[String],
    ) -> Result<Self> {
        let mut parsed_blocked = Vec::with_capacity(blocked_cidrs.len());
        for raw in blocked_cidrs {
            parsed_blocked.push(raw.parse::<IpCidr>()?);
        }
        let mut parsed_direct = Vec::with_capacity(direct_cidrs.len());
        for raw in direct_cidrs {
            parsed_direct.push(raw.parse::<IpCidr>()?);
        }
        let mut parsed_blocked_doms = Vec::with_capacity(blocked_domains.len());
        for raw in blocked_domains {
            parsed_blocked_doms.push(DomainRule::parse(raw)?);
        }
        let mut parsed_direct_doms = Vec::with_capacity(direct_domains.len());
        for raw in direct_domains {
            parsed_direct_doms.push(DomainRule::parse(raw)?);
        }
        Ok(Self {
            block_private,
            blocked_cidrs: parsed_blocked,
            direct_cidrs: parsed_direct,
            blocked_domains: parsed_blocked_doms,
            direct_domains: parsed_direct_doms,
        })
    }

    /// Fast check: returns `true` immediately when no blocking rules are configured.
    #[inline]
    pub fn is_permissive(&self) -> bool {
        !self.block_private && self.blocked_cidrs.is_empty() && self.blocked_domains.is_empty()
    }

    #[inline]
    pub fn is_domain_blocked(&self, host: &str) -> bool {
        if self.blocked_domains.is_empty() {
            return false;
        }
        if self.direct_domains.iter().any(|r| r.matches(host)) {
            return false;
        }
        self.blocked_domains.iter().any(|r| r.matches(host))
    }

    /// Allowlist matching strictly uses `canonical` so a broad IPv6 allowlist (e.g., `::/0` or
    /// `::/95`) can never inadvertently match IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`,
    /// `::ffff:169.254.169.254`) and bypass `block_private_outbound`.
    #[inline]
    fn matches_direct_cidr(&self, canonical: IpAddr) -> bool {
        self.direct_cidrs
            .iter()
            .any(|cidr| cidr.contains_canonical(canonical))
    }

    #[inline]
    fn matches_cidr(&self, raw: IpAddr, canonical: IpAddr) -> bool {
        self.blocked_cidrs
            .iter()
            .any(|cidr| cidr.contains_with_canonical(raw, canonical))
    }

    /// Evaluates whether `ip` is allowed, returning `Some((canonical, cached_is_local))` when
    /// permitted or `None` when blocked. Short-circuits cheap bitmask checks before consulting
    /// the global seqlock host interface table and computes `is_local` at most once.
    #[inline]
    fn check_allowed(&self, ip: IpAddr) -> Option<(IpAddr, Option<bool>)> {
        let canonical = ip.to_canonical();
        if !self.block_private && self.blocked_cidrs.is_empty() {
            return Some((canonical, None));
        }
        if !self.direct_cidrs.is_empty() && self.matches_direct_cidr(canonical) {
            return Some((canonical, None));
        }
        if self.block_private && is_private_or_reserved_canonical(canonical) {
            return None;
        }
        let mut local_cache: Option<bool> = None;
        let mut check_local = || {
            *local_cache
                .get_or_insert_with(|| crate::net::local_ip::is_local_canonical_ip(canonical))
        };
        if self.block_private && check_local() {
            return None;
        }
        if !self.blocked_cidrs.is_empty() {
            if self.matches_cidr(ip, canonical) {
                return None;
            }
            // On Unix/macOS, connecting to 0.0.0.0 or :: routes to localhost; check loopback
            // targets against blocked CIDRs so unspecified addresses cannot bypass loopback blocks.
            if canonical.is_unspecified() {
                let loopbacks: &[IpAddr] = match canonical {
                    IpAddr::V4(_) => &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    IpAddr::V6(_) => &[
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                    ],
                };
                if loopbacks.iter().any(|&lo| self.matches_cidr(lo, lo)) {
                    return None;
                }
            }
            // If hairpinning would redirect this host IP to loopback, also check the loopback
            // target against blocked CIDRs so neither host-IP CIDRs nor loopback CIDRs can be bypassed.
            if check_local() {
                let loopback = match canonical {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                };
                if self.matches_cidr(loopback, loopback) {
                    return None;
                }
            }
        }
        Some((canonical, local_cache))
    }

    #[inline]
    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        self.check_allowed(ip).is_none()
    }

    #[inline]
    pub(crate) fn allow_and_normalize_addr(&self, addr: SocketAddr) -> Option<SocketAddr> {
        let (canonical, local_cache) = self.check_allowed(addr.ip())?;
        let is_local =
            local_cache.unwrap_or_else(|| crate::net::local_ip::is_local_canonical_ip(canonical));
        Some(crate::net::local_ip::normalize_local_addr_with(
            addr, canonical, is_local,
        ))
    }
}

/// Lock-free, hot-reloadable outbound ACL slot with a single-atomic permissive fast path.
/// Owned per `ServerManager` via `SecurityManager` to isolate concurrent server instances.
pub struct OutboundAclSlot {
    acl: ArcSwap<OutboundAcl>,
    active: AtomicBool,
    has_domain_rules: AtomicBool,
    install_lock: Mutex<()>,
}

impl Default for OutboundAclSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundAclSlot {
    pub fn new() -> Self {
        Self {
            acl: ArcSwap::from_pointee(OutboundAcl::default()),
            active: AtomicBool::new(false),
            has_domain_rules: AtomicBool::new(false),
            install_lock: Mutex::new(()),
        }
    }

    pub fn install(&self, acl: OutboundAcl) {
        let _guard = self.install_lock.lock();
        let active = !acl.is_permissive();
        let has_domain_rules = !acl.blocked_domains.is_empty();
        self.acl.store(Arc::new(acl));
        self.has_domain_rules
            .store(has_domain_rules, Ordering::Release);
        self.active.store(active, Ordering::Release);
    }

    #[inline]
    fn active_acl(&self) -> Option<arc_swap::Guard<Arc<OutboundAcl>>> {
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        let acl = self.acl.load();
        (!acl.is_permissive()).then_some(acl)
    }

    #[inline]
    fn allow_and_normalize_active(&self, addr: SocketAddr) -> Option<SocketAddr> {
        let acl = self.acl.load();
        if !acl.is_permissive() {
            return acl.allow_and_normalize_addr(addr);
        }
        Some(crate::net::util::normalize_local_addr(addr))
    }

    #[inline(always)]
    pub fn allow_and_normalize(&self, addr: SocketAddr) -> Option<SocketAddr> {
        if self.active.load(Ordering::Acquire) {
            return self.allow_and_normalize_active(addr);
        }
        Some(crate::net::util::normalize_local_addr(addr))
    }

    #[inline(always)]
    pub fn is_domain_blocked(&self, host: &str) -> bool {
        if !self.has_domain_rules.load(Ordering::Acquire) {
            return false;
        }
        self.acl.load().is_domain_blocked(host)
    }

    pub fn filter_allowed_addrs(&self, mut addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        if addrs.is_empty() {
            return Ok(addrs);
        }
        let Some(acl) = self.active_acl() else {
            for addr in &mut addrs {
                *addr = crate::net::util::normalize_local_addr(*addr);
            }
            return Ok(addrs);
        };
        addrs.retain_mut(|addr| match acl.allow_and_normalize_addr(*addr) {
            Some(normalized) => {
                *addr = normalized;
                true
            }
            None => false,
        });
        if addrs.is_empty() {
            bail!("Outbound destination blocked by security ACL policy");
        }
        Ok(addrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_cidrs_and_matches_canonical_addresses() {
        let imds: IpCidr = "169.254.169.254/32".parse().unwrap();
        assert!(imds.contains("169.254.169.254".parse().unwrap()));
        // IPv4-mapped IPv6 must not bypass IPv4 CIDR rules.
        assert!(imds.contains("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!imds.contains("169.254.169.253".parse().unwrap()));

        let v4_net: IpCidr = "10.0.0.0/8".parse().unwrap();
        assert!(v4_net.contains("10.255.0.1".parse().unwrap()));
        assert!(!v4_net.contains("11.0.0.1".parse().unwrap()));

        let v6_net: IpCidr = "fc00::/7".parse().unwrap();
        assert!(v6_net.contains("fd12:3456::1".parse().unwrap()));
        assert!(!v6_net.contains("2001:db8::1".parse().unwrap()));

        // IPv4-mapped IPv6 CIDRs canonicalize to IPv4 so both forms match symmetrically.
        let mapped_net: IpCidr = "::ffff:10.0.0.0/104".parse().unwrap();
        assert!(mapped_net.contains("10.20.30.40".parse().unwrap()));
        assert!(mapped_net.contains("::ffff:10.20.30.40".parse().unwrap()));
        assert!(!mapped_net.contains("11.0.0.1".parse().unwrap()));

        let bare_ip: IpCidr = "203.0.113.5".parse().unwrap();
        assert!(bare_ip.contains("203.0.113.5".parse().unwrap()));
        assert!(!bare_ip.contains("203.0.113.6".parse().unwrap()));

        assert!("10.0.0.0/33".parse::<IpCidr>().is_err());
        assert!("fc00::/129".parse::<IpCidr>().is_err());
        assert!("not-a-cidr".parse::<IpCidr>().is_err());
    }

    #[test]
    fn block_private_catches_loopback_rfc1918_imds_cgnat_and_mapped_v6() {
        let acl = OutboundAcl::from_raw(true, &[]).unwrap();
        for blocked in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "::ffff:0:127.0.0.1",
            "::127.0.0.1",
            "fec0::1",
            "2002:a9fe:a9fe::1",
            "2001:0000::1",
            "100::1",
            "198.18.0.1",
            "240.0.0.1",
        ] {
            assert!(
                acl.is_blocked(blocked.parse().unwrap()),
                "expected {blocked} to be blocked"
            );
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !acl.is_blocked(allowed.parse().unwrap()),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[test]
    fn unspecified_and_broad_v6_cidrs_cannot_be_bypassed() {
        let loopback_only =
            OutboundAcl::from_raw(false, &["127.0.0.0/8".into(), "::1/128".into()]).unwrap();
        assert!(loopback_only.is_blocked("0.0.0.0".parse().unwrap()));
        assert!(loopback_only.is_blocked("::".parse().unwrap()));
        assert!(loopback_only.is_blocked("::ffff:0.0.0.0".parse().unwrap()));
        assert!(!loopback_only.is_blocked("1.1.1.1".parse().unwrap()));

        let block_all_v6: IpCidr = "::/0".parse().unwrap();
        assert!(block_all_v6.contains("::ffff:1.2.3.4".parse().unwrap()));
        assert!(!block_all_v6.contains("1.2.3.4".parse().unwrap()));

        // A broad IPv6 allowlist (`direct_cidrs = ["::/0"]`) MUST NOT allow IPv4-mapped private
        // addresses (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) to bypass `block_private_outbound`.
        let direct_v6 = OutboundAcl::from_policies(true, &[], &["::/0".into()], &[], &[]).unwrap();
        assert!(direct_v6.is_blocked("::ffff:127.0.0.1".parse().unwrap()));
        assert!(direct_v6.is_blocked("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!direct_v6.is_blocked("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn domain_routing_and_direct_cidr_overrides_work() {
        let acl = OutboundAcl::from_policies(
            true,
            &["198.51.100.0/24".into()],
            &["10.42.0.0/16".into()],
            &["ads.example.com".into(), "*.tracking.example".into()],
            &["allow.tracking.example".into()],
        )
        .unwrap();

        // Domain rules (case-insensitive, trailing dot normalized, direct overrides block)
        assert!(acl.is_domain_blocked("ads.example.com"));
        assert!(acl.is_domain_blocked("ADS.EXAMPLE.COM."));
        assert!(!acl.is_domain_blocked("sub.ads.example.com"));
        assert!(acl.is_domain_blocked("tracking.example"));
        assert!(acl.is_domain_blocked("pixel.tracking.example"));
        assert!(!acl.is_domain_blocked("nottracking.example"));
        assert!(!acl.is_domain_blocked("allow.tracking.example"));

        // Direct CIDR overrides block_private_outbound
        assert!(!acl.is_blocked("10.42.1.5".parse().unwrap()));
        assert!(acl.is_blocked("10.43.1.5".parse().unwrap()));
        assert!(acl.is_blocked("198.51.100.9".parse().unwrap()));
    }
}
