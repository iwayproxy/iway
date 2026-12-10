use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;

/// Parsed IPv4 or IPv6 CIDR network range for constant-time bitmask matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpCidr::V4 { network, mask }, _) => match ip.to_canonical() {
                IpAddr::V4(v4) => (u32::from(v4) & mask) == network,
                IpAddr::V6(_) => false,
            },
            (IpCidr::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            (IpCidr::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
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
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .with_context(|| format!("Invalid IPv4 prefix length in '{raw}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    bail!("IPv4 prefix length {prefix} exceeds 32 in '{raw}'");
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(IpCidr::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .with_context(|| format!("Invalid IPv6 prefix length in '{raw}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    bail!("IPv6 prefix length {prefix} exceeds 128 in '{raw}'");
                }
                // Canonicalize IPv4-mapped IPv6 CIDRs (e.g. `::ffff:10.0.0.0/104`) into IPv4 CIDRs
                // so they match `IpAddr::to_canonical()` symmetrically in `contains()`.
                if prefix >= 96
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    let v4_prefix = prefix - 96;
                    let mask = if v4_prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - v4_prefix)
                    };
                    return Ok(IpCidr::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    });
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(IpCidr::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }
}

/// Returns true if `ip` is a loopback, private, link-local (including cloud IMDS 169.254.169.254),
/// CGNAT (100.64.0.0/10), unspecified, broadcast, or multicast address.
/// IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) are canonicalized to IPv4 first so they
/// cannot bypass IPv4 private-network checks.
#[inline]
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_v6(v6),
    }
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

/// Runtime outbound IP access control policy.
#[derive(Debug, Clone, Default)]
pub struct OutboundAcl {
    block_private: bool,
    blocked_cidrs: Vec<IpCidr>,
}

impl OutboundAcl {
    pub fn from_raw(block_private: bool, cidrs: &[String]) -> Result<Self> {
        let mut parsed = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            parsed.push(raw.parse::<IpCidr>()?);
        }
        Ok(Self {
            block_private,
            blocked_cidrs: parsed,
        })
    }

    /// Fast check: returns `false` immediately when no rules are configured.
    #[inline]
    pub fn is_permissive(&self) -> bool {
        !self.block_private && self.blocked_cidrs.is_empty()
    }

    #[inline]
    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        if self.is_permissive() {
            return false;
        }
        if self.block_private
            && (is_private_or_reserved(ip)
                || crate::net::util::is_local_addr(&SocketAddr::new(ip, 0)))
        {
            return true;
        }
        if self.blocked_cidrs.iter().any(|cidr| cidr.contains(ip)) {
            return true;
        }
        // On Unix/macOS, connecting to 0.0.0.0 or :: routes to localhost; check loopback
        // targets against blocked CIDRs so unspecified addresses cannot bypass loopback blocks.
        if !self.blocked_cidrs.is_empty() && ip.to_canonical().is_unspecified() {
            let loopbacks: &[IpAddr] = match ip.to_canonical() {
                IpAddr::V4(_) => &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                IpAddr::V6(_) => &[
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                ],
            };
            if loopbacks
                .iter()
                .any(|&lo| self.blocked_cidrs.iter().any(|cidr| cidr.contains(lo)))
            {
                return true;
            }
        }
        // If hairpinning would redirect this host IP to loopback, also check the loopback
        // target against blocked CIDRs so neither host-IP CIDRs nor loopback CIDRs can be bypassed.
        if !self.blocked_cidrs.is_empty()
            && crate::net::util::is_local_addr(&SocketAddr::new(ip, 0))
        {
            let loopback = match ip.to_canonical() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            };
            if self
                .blocked_cidrs
                .iter()
                .any(|cidr| cidr.contains(loopback))
            {
                return true;
            }
        }
        false
    }
}

static GLOBAL_OUTBOUND_ACL: LazyLock<ArcSwap<OutboundAcl>> =
    LazyLock::new(|| ArcSwap::from_pointee(OutboundAcl::default()));
static ACL_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Updates the global outbound ACL policy atomically (lock-free, safe for SIGHUP hot-reload).
pub fn configure_outbound_acl(block_private: bool, cidrs: &[String]) -> Result<()> {
    let acl = OutboundAcl::from_raw(block_private, cidrs)?;
    let active = !acl.is_permissive();
    GLOBAL_OUTBOUND_ACL.store(Arc::new(acl));
    ACL_ACTIVE.store(active, Ordering::Release);
    Ok(())
}

/// Checks whether an outbound connection to `ip` is permitted by the active ACL policy.
#[inline]
pub fn is_outbound_allowed(ip: IpAddr) -> bool {
    if !ACL_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    let acl = GLOBAL_OUTBOUND_ACL.load();
    !acl.is_blocked(ip)
}

/// Validates `addr` against the active ACL policy before hairpin-normalizing local host IPs
/// to loopback. Returns `None` if blocked, or `Some(normalized_addr)` if allowed.
#[inline]
pub fn allow_and_normalize(addr: SocketAddr) -> Option<SocketAddr> {
    if ACL_ACTIVE.load(Ordering::Acquire) {
        let acl = GLOBAL_OUTBOUND_ACL.load();
        if acl.is_blocked(addr.ip()) {
            return None;
        }
    }
    Some(crate::net::util::normalize_local_addr(addr))
}

/// Filters a list of resolved outbound socket addresses through the active ACL policy,
/// then hairpin-normalizes allowed local host addresses to loopback.
/// Returns an error if all resolved addresses are blocked.
pub fn filter_allowed_addrs(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Ok(addrs);
    }
    if !ACL_ACTIVE.load(Ordering::Acquire) {
        return Ok(addrs
            .into_iter()
            .map(crate::net::util::normalize_local_addr)
            .collect());
    }
    let acl = GLOBAL_OUTBOUND_ACL.load();
    if acl.is_permissive() {
        return Ok(addrs
            .into_iter()
            .map(crate::net::util::normalize_local_addr)
            .collect());
    }
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| !acl.is_blocked(addr.ip()))
        .map(crate::net::util::normalize_local_addr)
        .collect();
    if allowed.is_empty() {
        bail!("Outbound destination blocked by security ACL policy");
    }
    Ok(allowed)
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
    }
}
