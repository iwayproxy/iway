use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use rustls::ServerConfig;
use rustls::crypto;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use time::{Date, Month, Time};

use crate::server::resolver::PeerAwareCertResolver;

pub use crate::net::fast_tls::{FastTlsAcceptor, FastTlsStream, relay_fast_tls};

/// Metadata snapshot of a loaded TLS certificate for observability reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSnapshot {
    pub path: String,
    pub expires_at: Option<u64>,
}

/// Validated, pre-parsed TLS certificate/key pair ready for infallible atomic commit.
pub struct StagedTlsReload {
    cert_path: PathBuf,
    key_path: PathBuf,
    identities: (Option<FileIdentity>, Option<FileIdentity>),
    cert_key: Arc<CertifiedKey>,
    expires_at: Option<u64>,
}

/// Snapshot of file metadata used to detect certificate/key renewals reliably across
/// atomic renames, symlink rotations (Certbot/ACME/Kubernetes), and 1s-mtime filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

/// Manages TLS certificate/key paths, file identity tracking, atomic hot-reloading,
/// and certificate expiry reporting for protocol servers.
pub struct TlsCertManager {
    protocol: &'static str,
    cert_path: PathBuf,
    key_path: PathBuf,
    identities: (Option<FileIdentity>, Option<FileIdentity>),
    expires_at: Option<u64>,
    last_expiry_warn: Option<Instant>,
    resolver: Option<Arc<PeerAwareCertResolver>>,
}

impl TlsCertManager {
    pub fn new(protocol: &'static str, cert_path: PathBuf, key_path: PathBuf) -> Self {
        Self {
            protocol,
            cert_path,
            key_path,
            identities: (None, None),
            expires_at: None,
            last_expiry_warn: None,
            resolver: None,
        }
    }

    /// Loads the initial certificate and key, creates the `PeerAwareCertResolver`,
    /// records file identities (captured before reading to avoid TOCTOU misses), and returns
    /// certificate metadata for metrics reporting.
    pub fn init(&mut self) -> Result<(Arc<PeerAwareCertResolver>, CertSnapshot)> {
        let staged = Self::stage_reload(self.cert_path.clone(), self.key_path.clone())?;
        let resolver = Arc::new(PeerAwareCertResolver::new(Arc::clone(&staged.cert_key)));
        self.resolver = Some(Arc::clone(&resolver));
        let snapshot = self.finish_commit(staged);
        Ok((resolver, snapshot))
    }

    /// Validates that a candidate certificate/key pair exists, parses cleanly, and matches
    /// without mutating active resolver state, returning its leaf `notAfter` Unix timestamp.
    pub fn validate_pair(cert_path: &Path, key_path: &Path) -> Result<Option<u64>> {
        let (_, expires_at) = Self::load_certified_key(cert_path, key_path)?;
        Ok(expires_at)
    }

    /// Reads, parses, and validates a candidate certificate/key pair from disk **once**,
    /// capturing file identities beforehand to eliminate TOCTOU races between validation
    /// and commit. Safe to run inside `tokio::task::spawn_blocking`.
    pub fn stage_reload(cert_path: PathBuf, key_path: PathBuf) -> Result<StagedTlsReload> {
        let identities = (file_identity(&cert_path), file_identity(&key_path));
        let (cert_key, expires_at) = Self::load_certified_key(&cert_path, &key_path)?;
        Ok(StagedTlsReload {
            cert_path,
            key_path,
            identities,
            cert_key,
            expires_at,
        })
    }

    /// Infallibly swaps a previously staged certificate/key pair into the active resolver,
    /// updates tracked paths and file identities, and returns the certificate snapshot.
    pub fn commit_reload(&mut self, staged: StagedTlsReload) -> CertSnapshot {
        if let Some(resolver) = &self.resolver {
            resolver.update(Arc::clone(&staged.cert_key));
        }
        self.finish_commit(staged)
    }

    fn finish_commit(&mut self, staged: StagedTlsReload) -> CertSnapshot {
        self.cert_path = staged.cert_path;
        self.key_path = staged.key_path;
        self.identities = staged.identities;
        self.expires_at = staged.expires_at;
        self.last_expiry_warn =
            warn_if_cert_expiring(self.protocol, &self.cert_path, self.expires_at)
                .then(Instant::now);
        CertSnapshot {
            path: self.cert_path.display().to_string(),
            expires_at: staged.expires_at,
        }
    }

    fn maybe_warn_expiring(&mut self) {
        let should_check = self
            .last_expiry_warn
            .is_none_or(|t| t.elapsed() >= CERT_EXPIRY_WARN_INTERVAL);
        if should_check && warn_if_cert_expiring(self.protocol, &self.cert_path, self.expires_at) {
            self.last_expiry_warn = Some(Instant::now());
        }
    }

    /// Returns `(cert_path, key_path)` if the resolver is initialized and either file's
    /// identity (mtime, size, or Unix dev/ino) has changed on disk.
    pub fn changed_paths(&self) -> Option<(PathBuf, PathBuf)> {
        self.resolver.as_ref()?;
        let current = (
            file_identity(&self.cert_path),
            file_identity(&self.key_path),
        );
        if current == self.identities || current.0.is_none() || current.1.is_none() {
            return None;
        }
        Some((self.cert_path.clone(), self.key_path.clone()))
    }

    /// Reloads the certificate/key from disk when either file's identity (mtime, size, or Unix dev/ino)
    /// changed — catching symlink swaps (Certbot/ACME) and same-second atomic replacements.
    pub fn reload_if_changed(&mut self) -> Result<Option<CertSnapshot>> {
        let Some((cert_path, key_path)) = self.changed_paths() else {
            self.maybe_warn_expiring();
            return Ok(None);
        };
        let staged = Self::stage_reload(cert_path, key_path)?;
        Ok(Some(self.commit_reload(staged)))
    }

    /// Async helper that offloads both filesystem `stat()` identity checks and PEM parsing /
    /// key verification to a blocking worker thread so slow/networked filesystems never stall
    /// Tokio async workers.
    pub async fn reload_if_changed_async(&mut self) -> Result<Option<CertSnapshot>> {
        if self.resolver.is_none() {
            return Ok(None);
        }
        let cert_path = self.cert_path.clone();
        let key_path = self.key_path.clone();
        let prev_identities = self.identities;
        let staged = tokio::task::spawn_blocking(move || {
            let current = (file_identity(&cert_path), file_identity(&key_path));
            if current == prev_identities || current.0.is_none() || current.1.is_none() {
                return Ok(None);
            }
            Self::stage_reload(cert_path, key_path).map(Some)
        })
        .await
        .context("Certificate reload task panicked")??;
        match staged {
            Some(s) => Ok(Some(self.commit_reload(s))),
            None => {
                self.maybe_warn_expiring();
                Ok(None)
            }
        }
    }

    #[cfg(test)]
    pub fn paths(&self) -> (&Path, &Path) {
        (&self.cert_path, &self.key_path)
    }

    fn load_certified_key(
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<(Arc<CertifiedKey>, Option<u64>)> {
        let certs = load_certs(cert_path)?;
        let expires_at = certs.first().and_then(parse_cert_not_after_unix);
        let key = load_key(key_path)?;
        let cert_key = build_certified_key(certs, key)?;
        Ok((cert_key, expires_at))
    }
}

const CERT_EXPIRY_WARN_DAYS: u64 = 14;
const CERT_EXPIRY_WARN_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Returns whole days remaining until `expires_at` (Unix seconds), or `None` if already expired.
pub fn cert_remaining_days(expires_at: u64) -> Option<u64> {
    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (expires_at > now).then(|| (expires_at - now) / 86_400)
}

fn warn_if_cert_expiring(protocol: &str, cert_path: &Path, expires_at: Option<u64>) -> bool {
    let Some(exp) = expires_at else {
        return false;
    };
    match cert_remaining_days(exp) {
        None => {
            tracing::warn!(
                "[{}] TLS certificate {} has EXPIRED (notAfter={}); renew immediately",
                protocol,
                cert_path.display(),
                exp
            );
            true
        }
        Some(days) if days <= CERT_EXPIRY_WARN_DAYS => {
            tracing::warn!(
                "[{}] TLS certificate {} expires in {} day(s); schedule renewal soon",
                protocol,
                cert_path.display(),
                days
            );
            true
        }
        Some(_) => false,
    }
}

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

pub fn file_identity(path: &Path) -> Option<FileIdentity> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    Some(FileIdentity {
        modified: meta.modified().ok(),
        len: meta.len(),
        #[cfg(unix)]
        dev,
        #[cfg(unix)]
        ino,
    })
}

/// Returns the process-wide TLS 1.3 crypto provider backed by `aws-lc-rs` with hybrid post-quantum
/// key exchange groups (`X25519MLKEM768`, `SECP256R1MLKEM768`) preferred ahead of
/// classical ECDHE fallbacks, and hardware-optimal `TLS13_AES_128_GCM_SHA256` (10 rounds)
/// prioritized ahead of `TLS13_AES_256_GCM_SHA384` (14 rounds) while retaining the full
/// mandatory TLS 1.3 AEAD suite set.
pub fn build_tls_provider() -> Arc<crypto::CryptoProvider> {
    static TLS_PROVIDER: OnceLock<Arc<crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(TLS_PROVIDER.get_or_init(|| {
        let mut provider = crypto::aws_lc_rs::default_provider();
        provider.cipher_suites = vec![
            crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        provider.kx_groups = vec![
            crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
            crypto::aws_lc_rs::kx_group::X25519,
            crypto::aws_lc_rs::kx_group::SECP256R1,
            crypto::aws_lc_rs::kx_group::SECP384R1,
        ];
        Arc::new(provider)
    }))
}

pub fn build_certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    let signing_key = build_tls_provider()
        .key_provider
        .load_private_key(key)
        .context("Invalid private key")?;

    let cert_key = CertifiedKey::new(certs, signing_key);
    cert_key
        .keys_match()
        .context("TLS certificate and private key do not match")?;
    Ok(Arc::new(cert_key))
}

fn build_base_tls_server_config(resolver: Arc<PeerAwareCertResolver>) -> Result<ServerConfig> {
    Ok(ServerConfig::builder_with_provider(build_tls_provider())
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
        .with_context(|| "Failed to set TLS protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(resolver as Arc<dyn rustls::server::ResolvesServerCert>))
}

/// Builds a TLS 1.3-only `ServerConfig` backed by the post-quantum `aws-lc-rs` provider
/// and stateless rotating RFC 5077 session tickets (for TCP TLS servers like Trojan where
/// 0-RTT early data is not used).
pub fn build_tls_server_config(resolver: Arc<PeerAwareCertResolver>) -> Result<ServerConfig> {
    let mut config = build_base_tls_server_config(resolver)?;
    config.ticketer = crypto::aws_lc_rs::Ticketer::new()
        .context("Failed to initialize stateless TLS session ticketer")?;
    // Enable secret extraction on all platforms so `FastTlsStream` can hand off completed
    // TLS 1.3 handshakes to its zero-copy `aws-lc-rs` record engine (and Linux kTLS when enabled).
    config.enable_secret_extraction = true;
    Ok(config)
}

/// Builds a QUIC/TUIC TLS 1.3-only `ServerConfig` backed by the post-quantum `aws-lc-rs`
/// provider with a large stateful single-use session cache (`4096` entries), required by
/// `rustls` (RFC 8446 §8.1) to issue and accept 0-RTT early-data tickets.
pub fn build_quic_tls_server_config(resolver: Arc<PeerAwareCertResolver>) -> Result<ServerConfig> {
    let mut config = build_base_tls_server_config(resolver)?;
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(4096);
    config.max_early_data_size = u32::MAX;
    config.send_half_rtt_data = true;
    Ok(config)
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
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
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

    let month = Month::try_from(rest[0..2].parse::<u8>().ok()?).ok()?;
    let day: u8 = rest[2..4].parse().ok()?;
    let hour: u8 = rest[4..6].parse().ok()?;
    let min: u8 = rest[6..8].parse().ok()?;
    let sec: u8 = rest[8..10].parse().ok()?;

    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms(hour, min, sec).ok()?;
    let ts = date.with_time(time).assume_utc().unix_timestamp();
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
        let expected_utc = Date::from_calendar_date(2027, Month::May, 1)
            .unwrap()
            .with_time(Time::from_hms(12, 30, 45).unwrap())
            .assume_utc()
            .unix_timestamp() as u64;
        assert_eq!(ts_utc, expected_utc);

        let cert_gen = make_cert(wrap_tlv(0x18, b"20550615080000Z"));
        let ts_gen = parse_cert_not_after_unix(&cert_gen).unwrap();
        let expected_gen = Date::from_calendar_date(2055, Month::June, 15)
            .unwrap()
            .with_time(Time::from_hms(8, 0, 0).unwrap())
            .assume_utc()
            .unix_timestamp() as u64;
        assert_eq!(ts_gen, expected_gen);
    }

    #[test]
    fn tls_provider_includes_post_quantum_groups_and_tls13_only_suites() {
        let provider = build_tls_provider();
        let suites: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert!(suites.contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256));
        assert!(suites.contains(&rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
        assert!(suites.contains(&rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256));
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13),
            "Provider must only expose TLS 1.3 cipher suites"
        );

        let kx_groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(kx_groups[0], rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(kx_groups[1], rustls::NamedGroup::secp256r1MLKEM768);
        assert!(kx_groups.contains(&rustls::NamedGroup::X25519));
        assert!(kx_groups.contains(&rustls::NamedGroup::secp256r1));
        assert!(kx_groups.contains(&rustls::NamedGroup::secp384r1));

        let resolver = Arc::new(PeerAwareCertResolver::new(load_repo_test_cert_key()));
        let server_cfg = build_tls_server_config(resolver).unwrap();
        assert!(
            server_cfg.ticketer.enabled(),
            "Stateless TLS 1.3 session ticketer must be enabled"
        );
    }

    #[derive(Debug)]
    struct TestAcceptAnyServerCert(Arc<crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    fn load_repo_test_cert_key() -> Arc<CertifiedKey> {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&manifest_dir.join("server.crt")).unwrap();
        let key = load_key(&manifest_dir.join("server.key")).unwrap();
        build_certified_key(certs, key).unwrap()
    }

    fn run_in_memory_handshake(
        client_provider: Arc<crypto::CryptoProvider>,
    ) -> (rustls::ProtocolVersion, rustls::NamedGroup) {
        let resolver = Arc::new(PeerAwareCertResolver::new(load_repo_test_cert_key()));
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(build_tls_provider())
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(resolver as Arc<dyn rustls::server::ResolvesServerCert>),
        );

        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TestAcceptAnyServerCert(
                    client_provider,
                )))
                .with_no_client_auth(),
        );

        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                server.read_tls(&mut slice).unwrap();
                server.process_new_packets().unwrap();
            }

            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut slice = buf.as_slice();
                client.read_tls(&mut slice).unwrap();
                client.process_new_packets().unwrap();
            }
        }

        let version = server.protocol_version().unwrap();
        let kx = server.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(client.negotiated_key_exchange_group().unwrap().name(), kx);
        (version, kx)
    }

    #[test]
    fn tls13_handshake_negotiates_post_quantum_and_classical_fallbacks() {
        // Default PQ-capable client negotiates X25519MLKEM768.
        let pq_client = Arc::new(crypto::aws_lc_rs::default_provider());
        let (ver, kx) = run_in_memory_handshake(pq_client);
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(kx, rustls::NamedGroup::X25519MLKEM768);

        // Client offering SECP256R1MLKEM768 negotiates it.
        let mut p256_pq_provider = crypto::aws_lc_rs::default_provider();
        p256_pq_provider.kx_groups = vec![crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768];
        let (ver, kx) = run_in_memory_handshake(Arc::new(p256_pq_provider));
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(kx, rustls::NamedGroup::secp256r1MLKEM768);

        // Classical X25519-only client falls back seamlessly to X25519.
        let mut classical_provider = crypto::aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![crypto::aws_lc_rs::kx_group::X25519];
        let (ver, kx) = run_in_memory_handshake(Arc::new(classical_provider));
        assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(kx, rustls::NamedGroup::X25519);
    }

    #[tokio::test]
    async fn quic_handshake_succeeds_with_post_quantum_provider() {
        let resolver = Arc::new(PeerAwareCertResolver::new(load_repo_test_cert_key()));
        let mut server_tls = ServerConfig::builder_with_provider(build_tls_provider())
            .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(resolver as Arc<dyn rustls::server::ResolvesServerCert>);
        server_tls.alpn_protocols = vec![b"h3".to_vec(), b"tuic".to_vec()];

        let quic_server_cfg =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));
        let server_ep =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let hs = conn
                .handshake_data()
                .unwrap()
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .unwrap();
            assert_eq!(hs.protocol.as_deref(), Some(b"h3".as_slice()));
            conn.close(0u32.into(), b"done");
            server_ep.wait_idle().await;
        });

        let client_provider = build_tls_provider();
        let mut client_tls =
            rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TestAcceptAnyServerCert(
                    client_provider,
                )))
                .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];

        let quic_client_cfg =
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_cfg)));

        let conn = client_ep
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let _ = conn.closed().await;
        client_ep.wait_idle().await;
        server_task.await.unwrap();
    }

    #[test]
    fn rejects_mismatched_cert_and_private_key() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let certs = load_certs(&manifest_dir.join("server.crt")).unwrap();
        // Valid RFC 8410 Ed25519 PKCS#8 v1 private key unrelated to `server.crt`.
        let mut ed25519_pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        ed25519_pkcs8.extend_from_slice(&[0x42u8; 32]);
        let mismatched_key =
            PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(ed25519_pkcs8));
        let err = build_certified_key(certs, mismatched_key).unwrap_err();
        assert!(
            err.to_string().contains("do not match"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn parse_asn1_time_rejects_non_ascii_utf8_without_panicking() {
        // 12 UTF-8 bytes before 'Z', with a multi-byte char straddling index 2.
        assert_eq!(parse_asn1_time(0x17, "0é010100000Z".as_bytes()), None);
        // 14 UTF-8 bytes before 'Z', with a multi-byte char straddling index 4.
        assert_eq!(parse_asn1_time(0x18, "202é010100000Z".as_bytes()), None);
        // Signed ASCII digits must also be rejected.
        assert_eq!(parse_asn1_time(0x17, b"+50101000000Z"), None);
    }

    #[test]
    fn cert_manager_detects_atomic_replacement_even_with_same_mtime() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let cert_bytes = std::fs::read(manifest_dir.join("server.crt")).unwrap();
        let key_bytes = std::fs::read(manifest_dir.join("server.key")).unwrap();

        let dir = std::env::temp_dir().join(format!(
            "iway-tls-reload-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, &cert_bytes).unwrap();
        std::fs::write(&key_path, &key_bytes).unwrap();

        let mut mgr = TlsCertManager::new("TUIC v5", cert_path.clone(), key_path.clone());
        let (_resolver, snap) = mgr.init().unwrap();
        assert_eq!(snap.path, cert_path.display().to_string());
        // Unchanged files must not trigger reload.
        assert!(mgr.reload_if_changed().unwrap().is_none());

        // Append a trailing newline so length changes (and on Unix, atomic rename also changes inode)
        // even if the filesystem has coarse mtime granularity.
        let mut updated_cert = cert_bytes.clone();
        updated_cert.push(b'\n');
        #[cfg(unix)]
        {
            let tmp_cert = dir.join("cert.pem.new");
            std::fs::write(&tmp_cert, &updated_cert).unwrap();
            std::fs::rename(&tmp_cert, &cert_path).unwrap();
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&cert_path, &updated_cert).unwrap();
        }

        assert!(
            mgr.reload_if_changed().unwrap().is_some(),
            "atomic cert replacement must be detected by FileIdentity"
        );
        assert!(mgr.reload_if_changed().unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
