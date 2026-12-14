#![forbid(unsafe_code)]

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("invalid target URI: {0}")]
    InvalidUri(String),
    #[error("TCP connect to {addr} failed: {source}")]
    Connect {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("TLS handshake with {host} failed: {message}")]
    Tls { host: String, message: String },
    #[error("HTTP protocol error: {0}")]
    Hyper(#[from] hyper::Error),
    #[error("HTTP build error: {0}")]
    Http(#[from] http::Error),
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamTimings {
    pub tcp_ms: f64,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: f64,
}

#[derive(Clone)]
pub struct UpstreamClient {
    tls_h1_h2: Arc<ClientConfig>,
    tls_h1_only: Arc<ClientConfig>,
}

impl UpstreamClient {
    pub fn new() -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut h1_h2 = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store.clone())
            .with_no_client_auth();
        h1_h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let mut h1_only = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        h1_only.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            tls_h1_h2: Arc::new(h1_h2),
            tls_h1_only: Arc::new(h1_only),
        }
    }

    /// Build a custom client trusting an additional root CA DER (used in loopback MITM tests).
    pub fn with_extra_root_ca(ca_der: rustls_pki_types::CertificateDer<'static>) -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let _ = root_store.add(ca_der);

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut h1_h2 = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store.clone())
            .with_no_client_auth();
        h1_h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let mut h1_only = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        h1_only.alpn_protocols = vec![b"http/1.1".to_vec()];

        Self {
            tls_h1_h2: Arc::new(h1_h2),
            tls_h1_only: Arc::new(h1_only),
        }
    }

    pub fn tls_config_h1(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls_h1_only)
    }

    /// Send an HTTP/1.1 or HTTP/2 request upstream, returning the live streaming response
    /// along with measured TCP, TLS, and TTFB timings.
    pub async fn send(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        req: Request<Full<Bytes>>,
        force_h2: bool,
    ) -> Result<(http::Response<Incoming>, UpstreamTimings, &'static str), UpstreamError> {
        let addr = format!("{host}:{port}");
        let t0 = Instant::now();
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|source| UpstreamError::Connect {
                addr: addr.clone(),
                source,
            })?;
        let _ = tcp.set_nodelay(true);
        let tcp_ms = t0.elapsed().as_secs_f64() * 1000.0;

        if scheme.eq_ignore_ascii_case("https") {
            let t_tls = Instant::now();
            let server_name = ServerName::try_from(host.to_string()).map_err(|e| {
                UpstreamError::Tls {
                    host: host.to_string(),
                    message: e.to_string(),
                }
            })?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_h1_h2));
            let tls_stream =
                connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| UpstreamError::Tls {
                        host: host.to_string(),
                        message: e.to_string(),
                    })?;
            let tls_ms = t_tls.elapsed().as_secs_f64() * 1000.0;
            let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") || force_h2;

            let t_req = Instant::now();
            if negotiated_h2 {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                        .await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender.send_request(req).await?;
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                Ok((
                    res,
                    UpstreamTimings {
                        tcp_ms,
                        tls_ms: Some(tls_ms),
                        ttfb_ms,
                    },
                    "HTTP/2",
                ))
            } else {
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender.send_request(req).await?;
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                Ok((
                    res,
                    UpstreamTimings {
                        tcp_ms,
                        tls_ms: Some(tls_ms),
                        ttfb_ms,
                    },
                    "HTTP/1.1",
                ))
            }
        } else {
            let t_req = Instant::now();
            if force_h2 {
                let (mut sender, conn) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                        .await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender.send_request(req).await?;
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                Ok((
                    res,
                    UpstreamTimings {
                        tcp_ms,
                        tls_ms: None,
                        ttfb_ms,
                    },
                    "HTTP/2",
                ))
            } else {
                let (mut sender, conn) =
                    hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let res = sender.send_request(req).await?;
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                Ok((
                    res,
                    UpstreamTimings {
                        tcp_ms,
                        tls_ms: None,
                        ttfb_ms,
                    },
                    "HTTP/1.1",
                ))
            }
        }
    }
}

impl Default for UpstreamClient {
    fn default() -> Self {
        Self::new()
    }
}
