use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail};

/// 256-bit mask of IPv4 first-octet values that *may* belong to a private/reserved range
/// (`0, 10, 100, 127, 169, 172, 192, 198, 203`). All octets `>= 224` (multicast + reserved)
/// are also blocked in one comparison, letting ~85% of public IPv4 addresses exit in 2 ops.
const V4_MAYBE_RESERVED_FIRST_OCTET: [u64; 4] = [
    (1u64 << 0) | (1u64 << 10),
    (1u64 << (100 - 64)) | (1u64 << (127 - 64)),
    (1u64 << (169 - 128)) | (1u64 << (172 - 128)),
    1u64 | (1u64 << (198 - 192)) | (1u64 << (203 - 192)),
];

#[inline(always)]
fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let b0 = o[0];
    if b0 >= 224 {
        // Multicast (224.0.0.0/4) + Reserved/Broadcast (240.0.0.0/4, including 255.255.255.255)
        return true;
    }
    if ((V4_MAYBE_RESERVED_FIRST_OCTET[(b0 >> 6) as usize] >> (b0 & 63)) & 1) == 0 {
        return false;
    }
    match b0 {
        // RFC 1122 / 6890 "This network" (0.0.0.0/8), RFC 1918 (10.0.0.0/8), Loopback (127.0.0.0/8)
        0 | 10 | 127 => true,
        // RFC 6598 Shared Address Space / CGNAT (100.64.0.0/10)
        100 => (o[1] & 0b1100_0000) == 64,
        // Link-local / Cloud IMDS (169.254.0.0/16)
        169 => o[1] == 254,
        // RFC 1918 Private (172.16.0.0/12)
        172 => (o[1] & 0b1111_0000) == 16,
        // RFC 1918 (192.168.0.0/16), RFC 6890 IETF Protocol (192.0.0.0/24), TEST-NET-1 (192.0.2.0/24)
        192 => o[1] == 168 || (o[1] == 0 && (o[2] == 0 || o[2] == 2)),
        // RFC 2544 Benchmarking (198.18.0.0/15), TEST-NET-2 (198.51.100.0/24)
        198 => (o[1] & 0b1111_1110) == 18 || (o[1] == 51 && o[2] == 100),
        // TEST-NET-3 (203.0.113.0/24)
        203 => o[1] == 0 && o[2] == 113,
        _ => false,
    }
}

/// Extracts an embedded IPv4 address from NAT64 Well-Known Prefix (`64:ff9b::/96`, RFC 6052)
/// or 6to4 (`2002::/16`, RFC 3056) so private/loopback/local-host destinations cannot bypass
/// non-admin SSRF isolation on dual-stack or NAT64 hosts.
#[inline(always)]
fn embedded_transition_v4_from_segments(seg: [u16; 8]) -> Option<Ipv4Addr> {
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0; 4] {
        return Some(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        ));
    }
    None
}

/// Checks private/reserved ranges on an already-canonicalized IPv6 address (caller already
/// ran `IpAddr::to_canonical()`, so IPv4-mapped `::ffff:0:0/96` was already converted to V4).
#[inline(always)]
fn is_private_or_reserved_canonical_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let seg0 = seg[0];
    // Fast path: public global unicast in `2003::..=3fef::` has zero reserved prefixes.
    if seg0.wrapping_sub(0x2003) < (0x3ff0 - 0x2003) {
        return false;
    }
    if seg0 >= 0xfc00 {
        // Multicast (ff00::/8), Unique Local (fc00::/7), Link-Local (fe80::/10), Site-Local (fec0::/10)
        return (seg0 & 0xff00) == 0xff00
            || (seg0 & 0xfe00) == 0xfc00
            || (seg0 & 0xffc0) == 0xfe80
            || (seg0 & 0xffc0) == 0xfec0;
    }
    match seg0 {
        // Unspecified (::), Loopback (::1), IPv4-compatible (::/96), SIIT (::ffff:0:0:0/96)
        0x0000 => seg[0..6] == [0; 6] || (seg[0..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0),
        // NAT64 Well-Known (64:ff9b::/96) & Local-Use NAT64 (64:ff9b:1::/48)
        0x0064 => {
            (seg[1] == 0xff9b && seg[2] == 0x0001)
                || embedded_transition_v4_from_segments(seg).is_some_and(is_private_or_reserved_v4)
        }
        // Discard-Only Address Block (100::/64, RFC 6666)
        0x0100 => seg[1] == 0 && seg[2] == 0 && seg[3] == 0,
        // Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID (2001:10/20::/28), Doc (2001:db8::/32)
        0x2001 => {
            seg[1] == 0x0000
                || (seg[1] == 0x0002 && seg[2] == 0)
                || (seg[1] & 0xfff0) == 0x0010
                || (seg[1] & 0xfff0) == 0x0020
                || seg[1] == 0x0db8
        }
        // 6to4 (2002::/16, RFC 3056)
        0x2002 => embedded_transition_v4_from_segments(seg).is_some_and(is_private_or_reserved_v4),
        // Documentation (3fff::/20, RFC 9637)
        s if (s & 0xfff0) == 0x3ff0 => true,
        _ => false,
    }
}

#[inline(always)]
fn is_private_or_reserved_canonical(canonical: IpAddr) -> bool {
    match canonical {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => is_private_or_reserved_canonical_v6(v6),
    }
}

/// Returns `true` if `ip` is a loopback, private, link-local (including cloud IMDS
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`), unspecified, broadcast, or multicast address.
#[inline]
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    is_private_or_reserved_canonical(ip.to_canonical())
}

/// Enforces the admin-only local/private outbound policy and normalizes local host addresses
/// to loopback (hairpinning) when permitted.
///
/// - When `allow_local` is `true` (`admin = true` user): all destinations are allowed, and
///   local host interface IPs (e.g. the server's own public IP) are transparently redirected
///   to loopback (`127.0.0.1` / `::1`) so admin users can reach local services such as Monitor.
/// - When `allow_local` is `false` (standard user): loopback, host-interface, private LAN,
///   link-local/IMDS, and reserved IP ranges are rejected (`None`).
#[inline]
pub fn allow_and_normalize_outbound(addr: SocketAddr, allow_local: bool) -> Option<SocketAddr> {
    let canonical = addr.ip().to_canonical();
    if allow_local {
        let is_local = crate::net::local_ip::is_local_canonical_ip(canonical);
        return Some(crate::net::local_ip::normalize_local_addr_with(
            addr, canonical, is_local,
        ));
    }
    if is_private_or_reserved_canonical(canonical)
        || crate::net::local_ip::is_local_canonical_ip(canonical)
    {
        return None;
    }
    if let IpAddr::V6(v6) = canonical {
        let seg = v6.segments();
        if (seg[0] == 0x0064 || seg[0] == 0x2002)
            && let Some(embedded_v4) = embedded_transition_v4_from_segments(seg)
            && crate::net::local_ip::is_local_canonical_ip(IpAddr::V4(embedded_v4))
        {
            return None;
        }
    }
    Some(addr)
}

/// Filters a resolved address list according to `allow_local`, normalizing permitted local
/// addresses for hairpinning.
pub fn filter_outbound_addrs(
    mut addrs: Vec<SocketAddr>,
    allow_local: bool,
) -> Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Ok(addrs);
    }
    addrs.retain_mut(
        |addr| match allow_and_normalize_outbound(*addr, allow_local) {
            Some(normalized) => {
                *addr = normalized;
                true
            }
            None => false,
        },
    );
    if addrs.is_empty() {
        bail!("Outbound local/private destination requires admin privileges");
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_admin_blocks_private_loopback_imds_cgnat_and_mapped_v6() {
        for raw in [
            "127.0.0.1:9090",
            "10.0.0.1:80",
            "172.16.5.1:80",
            "192.168.1.1:80",
            "169.254.169.254:80",
            "100.64.0.1:80",
            "0.0.0.0:9090",
            "0.1.2.3:80",
            "192.0.0.1:80",
            "[::1]:9090",
            "[fc00::1]:80",
            "[fe80::1]:80",
            "[::ffff:127.0.0.1]:9090",
            "[::ffff:169.254.169.254]:80",
            "[::]:9090",
            "[::127.0.0.2]:9090",
            "[::ffff:0:127.0.0.1]:9090",
            "[64:ff9b::127.0.0.1]:9090",
            "[64:ff9b::169.254.169.254]:80",
            "[64:ff9b:1::1]:80",
            "[2002:7f00:0001::1]:9090",
            "[2002:a9fe:a9fe::1]:80",
            "[2001::1]:80",
            "[100::1]:80",
            "[3fff::1]:80",
        ] {
            let addr: SocketAddr = raw.parse().unwrap();
            assert!(
                allow_and_normalize_outbound(addr, false).is_none(),
                "expected non-admin to block {raw}"
            );
            assert!(
                allow_and_normalize_outbound(addr, true).is_some(),
                "expected admin to allow {raw}"
            );
        }

        let public_v4: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let public_v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let public_nat64: SocketAddr = "[64:ff9b::1.1.1.1]:443".parse().unwrap();
        assert_eq!(
            allow_and_normalize_outbound(public_v4, false),
            Some(public_v4)
        );
        assert_eq!(
            allow_and_normalize_outbound(public_v6, false),
            Some(public_v6)
        );
        assert_eq!(
            allow_and_normalize_outbound(public_nat64, false),
            Some(public_nat64)
        );
    }

    #[test]
    fn admin_hairpins_loopback_and_mapped_v6_cleanly() {
        let mapped: SocketAddr = "[::ffff:127.0.0.2]:9090".parse().unwrap();
        assert_eq!(
            allow_and_normalize_outbound(mapped, true),
            Some("127.0.0.1:9090".parse().unwrap())
        );
    }
}
