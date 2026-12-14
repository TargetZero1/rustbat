#![forbid(unsafe_code)]

use moka::sync::Cache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, date_time_ymd,
};
use rustls::ServerConfig;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS config error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PEM certificate in {0}")]
    InvalidPem(String),
}

/// Manages the local Rustbat Root CA and sub-millisecond cached dynamic leaf certificates.
pub struct CertificateAuthority {
    ca_cert_for_signing: Certificate,
    ca_key: KeyPair,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    ca_pem_path: Option<PathBuf>,
    sha256_fingerprint: String,
    /// Reusable ECDSA P-256 leaf keypair avoids per-domain keygen latency.
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    cache: Cache<String, Arc<CertifiedKey>>,
}

impl CertificateAuthority {
    /// Load an existing Root CA from `dir`, or generate and atomically persist a new one.
    pub fn load_or_create(dir: &Path) -> Result<Arc<Self>, CaError> {
        std::fs::create_dir_all(dir)?;
        let cert_path = dir.join("rustbat-root-ca.pem");
        let key_path = dir.join("rustbat-root-ca-key.pem");

        if cert_path.exists() && key_path.exists() {
            let ca_pem = std::fs::read_to_string(&cert_path)?;
            let key_pem = std::fs::read_to_string(&key_path)?;
            let ca_key = KeyPair::from_pem(&key_pem)?;
            let ca_der = pem_to_der(&ca_pem, &cert_path.display().to_string())?;
            let params = CertificateParams::from_ca_cert_pem(&ca_pem)?;
            let ca_cert_for_signing = params.self_signed(&ca_key)?;
            return Self::from_parts(
                ca_cert_for_signing,
                ca_key,
                ca_der,
                ca_pem,
                Some(cert_path),
            );
        }

        let (ca_cert, ca_key) = generate_root_ca()?;
        let ca_pem = ca_cert.pem();
        let key_pem = ca_key.serialize_pem();
        let ca_der = ca_cert.der().clone().into_owned();

        // Atomic write via temp files.
        let tmp_cert = dir.join("rustbat-root-ca.pem.tmp");
        let tmp_key = dir.join("rustbat-root-ca-key.pem.tmp");
        std::fs::write(&tmp_cert, &ca_pem)?;
        std::fs::write(&tmp_key, &key_pem)?;
        std::fs::rename(&tmp_cert, &cert_path)?;
        std::fs::rename(&tmp_key, &key_path)?;

        Self::from_parts(ca_cert, ca_key, ca_der, ca_pem, Some(cert_path))
    }

    /// Ephemeral in-memory Root CA (ideal for unit/integration tests).
    pub fn generate_ephemeral() -> Result<Arc<Self>, CaError> {
        let (ca_cert, ca_key) = generate_root_ca()?;
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone().into_owned();
        Self::from_parts(ca_cert, ca_key, ca_der, ca_pem, None)
    }

    fn from_parts(
        ca_cert_for_signing: Certificate,
        ca_key: KeyPair,
        ca_der: CertificateDer<'static>,
        ca_pem: String,
        ca_pem_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, CaError> {
        let sha256_fingerprint = hex::encode(Sha256::digest(ca_der.as_ref()));
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let leaf_key_der = leaf_key.serialize_der();

        let cache = Cache::builder()
            .max_capacity(4_096)
            .time_to_live(Duration::from_secs(12 * 3600))
            .build();

        Ok(Arc::new(Self {
            ca_cert_for_signing,
            ca_key,
            ca_der,
            ca_pem,
            ca_pem_path,
            sha256_fingerprint,
            leaf_key,
            leaf_key_der,
            cache,
        }))
    }

    pub fn default_ca_dir() -> PathBuf {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Rustbat")
            .join("ca")
    }

    pub fn ca_der(&self) -> &CertificateDer<'static> {
        &self.ca_der
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_pem_path(&self) -> Option<&Path> {
        self.ca_pem_path.as_deref()
    }

    pub fn sha256_fingerprint(&self) -> &str {
        &self.sha256_fingerprint
    }

    /// Mint or return a cached leaf `CertifiedKey` for `host` (DNS name or IP literal).
    pub fn certified_key_for_host(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let key = host.trim().to_ascii_lowercase();
        self.cache
            .try_get_with(key.clone(), || self.mint_leaf(&key))
            .map_err(|arc_err| match Arc::try_unwrap(arc_err) {
                Ok(e) => e,
                Err(e) => CaError::InvalidPem(e.to_string()),
            })
    }

    fn mint_leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, host);
        params.distinguished_name.push(DnType::OrganizationName, "Rustbat Local MITM");
        params.not_before = date_time_ymd(2025, 1, 1);
        params.not_after = date_time_ymd(2030, 12, 31);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = host.try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }

        let leaf_cert = params.signed_by(&self.leaf_key, &self.ca_cert_for_signing, &self.ca_key)?;
        let leaf_der = leaf_cert.der().clone().into_owned();
        let signing_key = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.leaf_key_der.clone(),
        )))?;

        let chain = vec![leaf_der, self.ca_der.clone()];
        Ok(Arc::new(CertifiedKey::new(chain, signing_key)))
    }

    /// Build a `rustls::ServerConfig` for a specific MITM'd host (with optional `h2` ALPN).
    pub fn server_config_for_host(
        self: &Arc<Self>,
        fallback_host: String,
        enable_h2: bool,
    ) -> Result<Arc<ServerConfig>, CaError> {
        let resolver = Arc::new(DynamicCertResolver {
            ca: Arc::clone(self),
            fallback_host,
        });
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

        cfg.alpn_protocols = if enable_h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        Ok(Arc::new(cfg))
    }
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("sha256_fingerprint", &self.sha256_fingerprint)
            .field("ca_pem_path", &self.ca_pem_path)
            .finish()
    }
}

#[derive(Debug)]
struct DynamicCertResolver {
    ca: Arc<CertificateAuthority>,
    fallback_host: String,
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.fallback_host);
        self.ca.certified_key_for_host(host).ok()
    }
}

fn generate_root_ca() -> Result<(Certificate, KeyPair), CaError> {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Rustbat Local Development CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Rustbat");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2036, 12, 31);

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    Ok((cert, key))
}

fn pem_to_der(pem: &str, label: &str) -> Result<CertificateDer<'static>, CaError> {
    let (_, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| CaError::InvalidPem(label.to_string()))?;
    Ok(CertificateDer::from(parsed.contents))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::FromDer;

    #[test]
    fn mints_and_caches_dns_and_ip_leaves() {
        let ca = CertificateAuthority::generate_ephemeral().unwrap();
        let k1 = ca.certified_key_for_host("api.anthropic.com").unwrap();
        let k2 = ca.certified_key_for_host("API.ANTHROPIC.COM").unwrap();
        assert!(Arc::ptr_eq(&k1, &k2), "expected cache hit");

        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(k1.cert[0].as_ref())
            .expect("valid leaf DER");
        assert!(cert.subject().to_string().contains("api.anthropic.com"));

        let ip_key = ca.certified_key_for_host("127.0.0.1").unwrap();
        let (_, ip_cert) =
            x509_parser::certificate::X509Certificate::from_der(ip_key.cert[0].as_ref())
                .expect("valid IP leaf DER");
        assert!(ip_cert.subject().to_string().contains("127.0.0.1"));
    }

    #[test]
    fn reloads_ca_from_disk_preserving_fingerprint() {
        let dir = std::env::temp_dir().join(format!("rustbat-ca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ca1 = CertificateAuthority::load_or_create(&dir).unwrap();
        let fp1 = ca1.sha256_fingerprint().to_string();
        let ca2 = CertificateAuthority::load_or_create(&dir).unwrap();
        assert_eq!(fp1, ca2.sha256_fingerprint());
        let leaf = ca2.certified_key_for_host("example.com").unwrap();
        assert_eq!(leaf.cert.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
