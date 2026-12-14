#![forbid(unsafe_code)]

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest as H2Sender;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("invalid target URI: {0}")]
    InvalidUri(String),
    #[error("DNS lookup for {host} failed: {source}")]
    Dns {
        host: String,
        #[source]
        source: std::io::Error,
    },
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
    pub dns_ms: f64,
    pub tcp_ms: f64,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: f64,
    pub reused_conn: bool,
}

type H2PoolKey = (String, String, u16);
type H2Pool = Arc<Mutex<HashMap<H2PoolKey, H2Sender<Full<Bytes>>>>>;

#[derive(Clone)]
pub struct UpstreamClient {
    tls_h1_h2: Arc<ClientConfig>,
    tls_h1_only: Arc<ClientConfig>,
    /// Multiplexed HTTP/2 connection pool keyed by `(scheme, host, port)`.
    h2_pool: H2Pool,
}

impl UpstreamClient {
    pub fn new() -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::from_roots(root_store)
    }

    pub fn with_extra_root_ca(ca_der: rustls_pki_types::CertificateDer<'static>) -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let _ = root_store.add(ca_der);
        Self::from_roots(root_store)
    }

    fn from_roots(root_store: rustls::RootCertStore) -> Self {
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
            h2_pool: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn tls_config_h1(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.tls_h1_only)
    }

    /// Send an HTTP/1.1 or pooled multiplexed HTTP/2 request upstream,
    /// measuring explicit DNS, TCP, TLS, and TTFB timings.
    pub async fn send(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        req: Request<Full<Bytes>>,
        force_h2: bool,
    ) -> Result<(http::Response<Incoming>, UpstreamTimings, &'static str), UpstreamError> {
        let pool_key = (
            scheme.to_ascii_lowercase(),
            host.to_ascii_lowercase(),
            port,
        );

        // Fast path: reuse an active multiplexed HTTP/2 connection if healthy.
        let pooled = {
            let mut guard = self.h2_pool.lock();
            if let Some(sender) = guard.get(&pool_key) {
                if !sender.is_closed() {
                    Some(sender.clone())
                } else {
                    guard.remove(&pool_key);
                    None
                }
            } else {
                None
            }
        };

        if let Some(mut sender) = pooled {
            let t_req = Instant::now();
            if sender.ready().await.is_ok()
                && let Ok(res) = sender.send_request(clone_req(&req)).await
            {
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                return Ok((
                    res,
                    UpstreamTimings {
                        dns_ms: 0.0,
                        tcp_ms: 0.0,
                        tls_ms: Some(0.0),
                        ttfb_ms,
                        reused_conn: true,
                    },
                    "HTTP/2",
                ));
            }
            self.h2_pool.lock().remove(&pool_key);
        }

        // Explicit DNS resolution timing.
        let t_dns = Instant::now();
        let mut addrs = lookup_host((host, port))
            .await
            .map_err(|source| UpstreamError::Dns {
                host: host.to_string(),
                source,
            })?;
        let sock_addr = addrs.next().ok_or_else(|| UpstreamError::Dns {
            host: host.to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses returned"),
        })?;
        let dns_ms = t_dns.elapsed().as_secs_f64() * 1000.0;

        let t_tcp = Instant::now();
        let tcp = TcpStream::connect(sock_addr)
            .await
            .map_err(|source| UpstreamError::Connect {
                addr: sock_addr.to_string(),
                source,
            })?;
        let _ = tcp.set_nodelay(true);
        let tcp_ms = t_tcp.elapsed().as_secs_f64() * 1000.0;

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
                let (mut sender, conn) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(tls_stream),
                )
                .await?;
                let pool_ref = Arc::clone(&self.h2_pool);
                let key_clone = pool_key.clone();
                tokio::spawn(async move {
                    let _ = conn.await;
                    pool_ref.lock().remove(&key_clone);
                });
                self.h2_pool.lock().insert(pool_key, sender.clone());
                let res = sender.send_request(req).await?;
                let ttfb_ms = t_req.elapsed().as_secs_f64() * 1000.0;
                Ok((
                    res,
                    UpstreamTimings {
                        dns_ms,
                        tcp_ms,
                        tls_ms: Some(tls_ms),
                        ttfb_ms,
                        reused_conn: false,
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
                        dns_ms,
                        tcp_ms,
                        tls_ms: Some(tls_ms),
                        ttfb_ms,
                        reused_conn: false,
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
                        dns_ms,
                        tcp_ms,
                        tls_ms: None,
                        ttfb_ms,
                        reused_conn: false,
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
                        dns_ms,
                        tcp_ms,
                        tls_ms: None,
                        ttfb_ms,
                        reused_conn: false,
                    },
                    "HTTP/1.1",
                ))
            }
        }
    }
}

fn clone_req(req: &Request<Full<Bytes>>) -> Request<Full<Bytes>> {
    let mut b = Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    if let Some(hdrs) = b.headers_mut() {
        *hdrs = req.headers().clone();
    }
    b.body(req.body().clone()).expect("cloneable request")
}

impl Default for UpstreamClient {
    fn default() -> Self {
        Self::new()
    }
}
