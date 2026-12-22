use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Fast IPv4/IPv6 literal parser that rejects normal domain names on the first byte
/// without invoking `std::net::IpAddr::from_str`.
#[inline]
pub(super) fn parse_ip_literal_fast(host: &str) -> Option<IpAddr> {
    let bytes = host.as_bytes();
    let &first = bytes.first()?;
    if first.is_ascii_digit() {
        if let Some(v4) = parse_ipv4_fast(bytes) {
            return Some(IpAddr::V4(v4));
        }
        if bytes.contains(&b':') {
            return host.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
        }
        return None;
    }
    if (first == b':' || first.is_ascii_hexdigit()) && bytes.contains(&b':') {
        return host.parse::<Ipv6Addr>().ok().map(IpAddr::V6);
    }
    None
}

#[inline(always)]
fn parse_ipv4_octet(bytes: &[u8], i: &mut usize, expect_dot: bool) -> Option<u8> {
    let b0 = *bytes.get(*i)?;
    let d0 = b0.wrapping_sub(b'0');
    if d0 > 9 {
        return None;
    }
    let mut val = d0 as u16;
    *i += 1;

    if let Some(&b1) = bytes.get(*i) {
        if expect_dot && b1 == b'.' {
            *i += 1;
            return Some(val as u8);
        }
        let d1 = b1.wrapping_sub(b'0');
        if d1 > 9 || val == 0 {
            return None;
        }
        val = val * 10 + d1 as u16;
        *i += 1;

        if let Some(&b2) = bytes.get(*i) {
            if expect_dot && b2 == b'.' {
                *i += 1;
                return Some(val as u8);
            }
            let d2 = b2.wrapping_sub(b'0');
            if d2 > 9 {
                return None;
            }
            val = val * 10 + d2 as u16;
            if val > 255 {
                return None;
            }
            *i += 1;
        }
    }

    if expect_dot {
        if *bytes.get(*i)? != b'.' {
            return None;
        }
        *i += 1;
    }
    Some(val as u8)
}

#[inline(always)]
fn parse_ipv4_fast(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() < 7 || bytes.len() > 15 {
        return None;
    }
    let mut i = 0usize;
    let a = parse_ipv4_octet(bytes, &mut i, true)?;
    let b = parse_ipv4_octet(bytes, &mut i, true)?;
    let c = parse_ipv4_octet(bytes, &mut i, true)?;
    let d = parse_ipv4_octet(bytes, &mut i, false)?;
    if i != bytes.len() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

#[inline]
pub(super) fn normalize_host_key(host: &str) -> Cow<'_, str> {
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

pub(super) fn dedup_ips(raw_ips: Vec<IpAddr>) -> Arc<[IpAddr]> {
    let mut deduped = Vec::with_capacity(raw_ips.len());
    for ip in raw_ips {
        if !deduped.contains(&ip) {
            deduped.push(ip);
        }
    }
    Arc::from(deduped)
}

pub(super) fn reorder_ips_by_family(
    ips: &[IpAddr],
    preferred: Option<IpAddr>,
    want_v4: bool,
) -> Vec<IpAddr> {
    let mut reordered = Vec::with_capacity(ips.len());
    if let Some(pref) = preferred
        && ips.contains(&pref)
    {
        reordered.push(pref);
    }
    reordered.extend(
        ips.iter()
            .copied()
            .filter(|ip| Some(*ip) != preferred && ip.is_ipv4() == want_v4),
    );
    reordered.extend(ips.iter().copied().filter(|ip| ip.is_ipv4() != want_v4));
    reordered
}

/// Word-at-a-time case-insensitive FxHash for ASCII hostnames: setting bit 5 (`0x20`)
/// collapses `'A'..='Z'` and `'a'..='z'` to identical hash inputs in 1 cycle per 8 bytes,
/// while exact ASCII case-insensitive equality is always verified by `TlsDnsSlot::key_matches`.
#[inline(always)]
pub(super) fn hash_host_ci(host: &str) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut bytes = host.as_bytes();
    let mut h = bytes.len() as u64;
    while bytes.len() >= 8 {
        let chunk: [u8; 8] = bytes[..8].try_into().unwrap();
        let word = u64::from_ne_bytes(chunk) | 0x2020_2020_2020_2020;
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[8..];
    }
    if bytes.len() >= 4 {
        let chunk: [u8; 4] = bytes[..4].try_into().unwrap();
        let word = u64::from(u32::from_ne_bytes(chunk) | 0x2020_2020);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[4..];
    }
    if bytes.len() >= 2 {
        let chunk: [u8; 2] = bytes[..2].try_into().unwrap();
        let word = u64::from(u16::from_ne_bytes(chunk) | 0x2020);
        h = (h.rotate_left(5) ^ word).wrapping_mul(K);
        bytes = &bytes[2..];
    }
    if let Some(&b) = bytes.first() {
        h = (h.rotate_left(5) ^ u64::from(b | 0x20)).wrapping_mul(K);
    }
    h ^ (h >> 32)
}
