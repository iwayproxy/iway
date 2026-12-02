use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

#[derive(Debug)]
pub struct PeerAwareCertResolver {
    cert: ArcSwap<CertifiedKey>,
}

impl PeerAwareCertResolver {
    pub fn new(cert: Arc<CertifiedKey>) -> Self {
        Self {
            cert: ArcSwap::from(cert),
        }
    }

    pub fn update(&self, cert: Arc<CertifiedKey>) {
        self.cert.store(cert);
    }
}

impl ResolvesServerCert for PeerAwareCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            tracing::debug!("[TLS] ClientHello SNI={}", sni);
        }

        Some(self.cert.load_full())
    }
}
