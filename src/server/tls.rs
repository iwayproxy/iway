use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use chrono::{NaiveDate, TimeZone, Utc};
use rustls::crypto;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{CipherSuite, ServerConfig};
use tokio_rustls::TlsAcceptor;

use crate::server::resolver::PeerAwareCertResolver;

pub static TLS_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("Failed to open certificate file: {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse certificates from {}", path.display()))?;

    if certs.is_empty() {
        bail!("No certificates found in file: {}", path.display());
    }

    Ok(certs)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("Failed to read private key file: {}", path.display()))
}

pub fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

pub fn build_ring_provider() -> Arc<crypto::CryptoProvider> {
    let mut provider = crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384 | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        )
    });
    Arc::new(provider)
}

pub fn build_certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    let signing_key = any_supported_type(&key).context("Invalid private key")?;

    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

pub fn build_tls_acceptor_with_resolver(
    base_cert: Arc<CertifiedKey>,
) -> Result<(TlsAcceptor, Arc<PeerAwareCertResolver>)> {
    let resolver = Arc::new(PeerAwareCertResolver::new(base_cert));

    let config = ServerConfig::builder_with_provider(build_ring_provider())
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
        .with_context(|| "Failed to set TLS protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>);

    Ok((TlsAcceptor::from(Arc::new(config)), resolver))
}

#[allow(dead_code)]
pub fn build_tls_acceptor(base_cert: Arc<CertifiedKey>) -> Result<TlsAcceptor> {
    let (acceptor, _) = build_tls_acceptor_with_resolver(base_cert)?;
    Ok(acceptor)
}

/// Extracts the X.509 leaf certificate's `notAfter` timestamp (Unix seconds, UTC).
pub fn parse_cert_not_after_unix(cert: &CertificateDer<'_>) -> Option<u64> {
    let (tag, cert_body, _) = read_der_tlv(cert.as_ref())?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version tag (0xA0)
    let (first_tag, _, rest) = read_der_tlv(tbs)?;
    if first_tag == 0xA0 {
        tbs = rest;
    }

    // Skip serialNumber, signature, issuer (3 TLV elements)
    for _ in 0..3 {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }

    // Validity SEQUENCE { notBefore, notAfter }
    let (val_tag, validity, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = read_der_tlv(validity)?;
    let (na_tag, na_bytes, _) = read_der_tlv(after_not_before)?;
    parse_asn1_time(na_tag, na_bytes)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.strip_suffix('Z')?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if trimmed.len() == 12 => {
            let yy: i32 = trimmed[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &trimmed[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if trimmed.len() == 14 => {
            let year: i32 = trimmed[0..4].parse().ok()?;
            (year, &trimmed[4..])
        }
        _ => return None,
    };

    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u32 = rest[4..6].parse().ok()?;
    let min: u32 = rest[6..8].parse().ok()?;
    let sec: u32 = rest[8..10].parse().ok()?;

    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
    let ts = Utc.from_utc_datetime(&naive).timestamp();
    u64::try_from(ts).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn parses_utctime_and_generalized_time_not_after() {
        let make_cert = |not_after_tlv: Vec<u8>| {
            let version = wrap_tlv(0xA0, &wrap_tlv(0x02, &[2]));
            let serial = wrap_tlv(0x02, &[1]);
            let sig = wrap_tlv(0x30, &[]);
            let issuer = wrap_tlv(0x30, &[]);
            let mut validity_body = wrap_tlv(0x17, b"250101000000Z");
            validity_body.extend_from_slice(&not_after_tlv);
            let validity = wrap_tlv(0x30, &validity_body);

            let mut tbs_body = Vec::new();
            tbs_body.extend_from_slice(&version);
            tbs_body.extend_from_slice(&serial);
            tbs_body.extend_from_slice(&sig);
            tbs_body.extend_from_slice(&issuer);
            tbs_body.extend_from_slice(&validity);
            let tbs = wrap_tlv(0x30, &tbs_body);
            CertificateDer::from(wrap_tlv(0x30, &tbs))
        };

        let cert_utc = make_cert(wrap_tlv(0x17, b"270501123045Z"));
        let ts_utc = parse_cert_not_after_unix(&cert_utc).unwrap();
        let expected_utc = Utc
            .with_ymd_and_hms(2027, 5, 1, 12, 30, 45)
            .unwrap()
            .timestamp() as u64;
        assert_eq!(ts_utc, expected_utc);

        let cert_gen = make_cert(wrap_tlv(0x18, b"20550615080000Z"));
        let ts_gen = parse_cert_not_after_unix(&cert_gen).unwrap();
        let expected_gen = Utc
            .with_ymd_and_hms(2055, 6, 15, 8, 0, 0)
            .unwrap()
            .timestamp() as u64;
        assert_eq!(ts_gen, expected_gen);
    }
}
