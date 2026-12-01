use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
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

pub fn build_tls_acceptor(base_cert: Arc<CertifiedKey>) -> Result<TlsAcceptor> {
    let resolver = Arc::new(PeerAwareCertResolver::new(base_cert));

    let config = ServerConfig::builder_with_provider(build_ring_provider())
        .with_protocol_versions(TLS_PROTOCOL_VERSIONS)
        .with_context(|| "Failed to set TLS protocol versions")?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    Ok(TlsAcceptor::from(Arc::new(config)))
}
