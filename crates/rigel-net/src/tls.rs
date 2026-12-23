use std::fs::File;
use std::io::BufReader;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use rigel_core::{Result, RigelError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

static CRYPTO_INSTALLED: OnceLock<()> = OnceLock::new();
static ROOT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Process-wide shared WebPKI root store (avoids rebuilding on every upstream or reload).
pub fn shared_root_store() -> Arc<RootCertStore> {
    ensure_crypto_provider();
    ROOT_STORE
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

pub fn build_client_tls_config(alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let roots = shared_root_store();
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

pub fn load_server_tls_config(
    cert_path: &str,
    key_path: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    let cert_file = File::open(cert_path)
        .map_err(|e| RigelError::Config(format!("failed to open TLS cert '{cert_path}': {e}")))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| RigelError::Config(format!("failed to parse TLS cert '{cert_path}': {e}")))?;
    if certs.is_empty() {
        return Err(RigelError::Config(format!(
            "no certificates found in '{cert_path}'"
        )));
    }

    let key_file = File::open(key_path)
        .map_err(|e| RigelError::Config(format!("failed to open TLS key '{key_path}': {e}")))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| RigelError::Config(format!("failed to parse TLS key '{key_path}': {e}")))?
        .ok_or_else(|| RigelError::Config(format!("no private key found in '{key_path}'")))?;

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| RigelError::Config(format!("invalid TLS cert/key pair: {e}")))?;
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

/// Hot-reloadable TLS server config holder backed by `ArcSwap`.
#[derive(Debug)]
pub struct ReloadableServerTls {
    cert_path: String,
    key_path: String,
    alpn: Vec<Vec<u8>>,
    current: ArcSwap<ServerConfig>,
}

impl ReloadableServerTls {
    pub fn load(cert_path: String, key_path: String, alpn: Vec<Vec<u8>>) -> Result<Self> {
        let initial = load_server_tls_config(&cert_path, &key_path, alpn.clone())?;
        Ok(Self {
            cert_path,
            key_path,
            alpn,
            current: ArcSwap::new(initial),
        })
    }

    #[inline]
    pub fn current(&self) -> Arc<ServerConfig> {
        self.current.load_full()
    }

    pub fn reload(&self) -> Result<()> {
        let next = load_server_tls_config(&self.cert_path, &self.key_path, self.alpn.clone())?;
        self.current.store(next);
        Ok(())
    }
}
