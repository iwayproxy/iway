use std::sync::Arc;

use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

#[derive(Debug)]
pub struct PeerAwareCertResolver {
    cert: Arc<CertifiedKey>,
}

impl PeerAwareCertResolver {
    pub fn new(cert: Arc<CertifiedKey>) -> Self {
        Self { cert }
    }
}

impl ResolvesServerCert for PeerAwareCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            tracing::debug!("[TLS] ClientHello SNI={}", sni);
        }

        Some(self.cert.clone())
    }
}
