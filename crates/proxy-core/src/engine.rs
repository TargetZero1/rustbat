#![forbid(unsafe_code)]

use crate::tap::{StreamTapBody, TapMessage};
use crate::upstream::UpstreamClient;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use parking_lot::{Mutex, RwLock};
use proxy_ca::CertificateAuthority;
use proxy_decode::{
    decode_body_for_display, detect_protocol, extract_graphql_op_label, parse_llm_turn,
};
use proxy_model::{
    BreakpointPhase, BreakpointResolution, FlowDetail, FlowState, FlowSummary, FrameDirection,
    HeaderEntry, ProcessInfo, Protocol, ProxyEvent, RedactionConfig, RewriteTarget, RuleSet,
    StreamFrame, TimingBreakdown,
};
use proxy_store::{DEFAULT_PREVIEW_LIMIT, FlowStore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message as WsMessage;

type DynBody = BoxBody<Bytes, hyper::Error>;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("failed to bind proxy listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("CA error: {0}")]
    Ca(#[from] proxy_ca::CaError),
    #[error("store error: {0}")]
    Store(#[from] proxy_store::StoreError),
    #[error("replay error: {0}")]
    Replay(String),
    #[error("breakpoint not found for flow {0}")]
    BreakpointNotFound(String),
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub enable_h2: bool,
    pub max_capture_body_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8888".parse().expect("valid default addr"),
            enable_h2: true,
            max_capture_body_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReplayRequest {
    pub method: Option<String>,
    pub url: Option<String>,
    pub set_headers: Vec<HeaderEntry>,
    pub body_override: Option<String>,
}

pub struct ProxyHandle {
    pub local_addr: SocketAddr,
    pub engine: Arc<ProxyEngine>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl ProxyHandle {
    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        self.engine.listening.store(false, Ordering::SeqCst);
    }
}

pub struct ProxyEngine {
    pub config: ProxyConfig,
    pub ca: Arc<CertificateAuthority>,
    pub store: Arc<FlowStore>,
    pub rules: Arc<RwLock<RuleSet>>,
    rules_mtime: Mutex<Option<std::time::SystemTime>>,
    rules_last_checked: Mutex<Instant>,
    upstream: UpstreamClient,
    paused: Mutex<HashMap<String, oneshot::Sender<BreakpointResolution>>>,
    events: broadcast::Sender<ProxyEvent>,
    listening: AtomicBool,
}

impl ProxyEngine {
    pub fn new(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        store: Arc<FlowStore>,
    ) -> Arc<Self> {
        Self::with_upstream(config, ca, store, UpstreamClient::new())
    }

    pub fn with_upstream(
        config: ProxyConfig,
        ca: Arc<CertificateAuthority>,
        store: Arc<FlowStore>,
        upstream: UpstreamClient,
    ) -> Arc<Self> {
        let rules = store.load_rules();
        let mtime = store.rules_mtime();
        let (events, _) = broadcast::channel(2048);
        Arc::new(Self {
            config,
            ca,
            store,
            rules: Arc::new(RwLock::new(rules)),
            rules_mtime: Mutex::new(mtime),
            rules_last_checked: Mutex::new(Instant::now()),
            upstream,
            paused: Mutex::new(HashMap::new()),
            events,
            listening: AtomicBool::new(false),
        })
    }

    /// Hot-reload `rules.json` when modified externally (e.g., via `rustbat mcp --allow-rules`).
    pub fn sync_rules_from_disk(&self) {
        let mut last = self.rules_last_checked.lock();
        if last.elapsed() < Duration::from_millis(500) {
            return;
        }
        *last = Instant::now();
        drop(last);

        let disk_mtime = self.store.rules_mtime();
        let mut cached = self.rules_mtime.lock();
        if disk_mtime != *cached {
            *cached = disk_mtime;
            drop(cached);
            let fresh = self.store.load_rules();
            *self.rules.write() = fresh;
            let _ = self.events.send(ProxyEvent::RulesChanged);
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ProxyEvent> {
        self.events.subscribe()
    }

    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::SeqCst)
    }

    pub fn paused_flow_ids(&self) -> Vec<String> {
        self.paused.lock().keys().cloned().collect()
    }

    pub fn resolve_breakpoint(
        &self,
        flow_id: &str,
        resolution: BreakpointResolution,
    ) -> Result<(), ProxyError> {
        let resolved = self
            .store
            .resolve_flow_id(flow_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| flow_id.to_string());
        if let Some(tx) = self.paused.lock().remove(&resolved) {
            let _ = tx.send(resolution);
            return Ok(());
        }
        // Cross-process mailbox fallback (e.g. `rustbat mcp --allow-rules` resolving a breakpoint held by Desktop/`rustbat start`).
        if self
            .store
            .list_paused_flow_ids()
            .iter()
            .any(|p| p == &resolved)
        {
            let dir = self.store.data_dir().join("bp_resolve");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("{resolved}.json"));
            let json = serde_json::to_string(&resolution)
                .map_err(|e| ProxyError::Store(proxy_store::StoreError::Json(e)))?;
            std::fs::write(&path, json)
                .map_err(|e| ProxyError::Store(proxy_store::StoreError::Io(e)))?;
            return Ok(());
        }
        Err(ProxyError::BreakpointNotFound(flow_id.to_string()))
    }

    pub fn update_rules(&self, new_rules: RuleSet) -> Result<(), ProxyError> {
        self.store.save_rules(&new_rules)?;
        *self.rules_mtime.lock() = self.store.rules_mtime();
        *self.rules.write() = new_rules;
        let _ = self.events.send(ProxyEvent::RulesChanged);
        Ok(())
    }

    pub async fn start(self: Arc<Self>) -> Result<ProxyHandle, ProxyError> {
        let addr = self.config.listen_addr;
        self.start_on(addr).await
    }

    /// Bind and run the proxy listener on `addr` while preserving this `ProxyEngine` instance
    /// (keeps rules, paused breakpoints, and event subscribers intact across stop/start toggles).
    pub async fn start_on(self: Arc<Self>, addr: SocketAddr) -> Result<ProxyHandle, ProxyError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| ProxyError::Bind { addr, source })?;
        let local_addr = listener
            .local_addr()
            .map_err(|source| ProxyError::Bind { addr, source })?;

        self.listening.store(true, Ordering::SeqCst);
        let _ = self.events.send(ProxyEvent::ProxyStateChanged {
            listening: true,
            port: local_addr.port(),
            system_proxy: false,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let engine_loop = Arc::clone(&self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let proc_info = if peer.ip().is_loopback() {
                                    net_win32::resolve_loopback_process(peer.port(), peer.is_ipv6())
                                } else {
                                    None
                                };
                                let eng = Arc::clone(&engine_loop);
                                tokio::spawn(async move {
                                    if let Err(e) = eng.serve_client_tcp(stream, proc_info).await {
                                        tracing::debug!("client connection ended: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!("accept error: {e}");
                            }
                        }
                    }
                }
            }
            engine_loop.listening.store(false, Ordering::SeqCst);
            let _ = engine_loop.events.send(ProxyEvent::ProxyStateChanged {
                listening: false,
                port: local_addr.port(),
                system_proxy: false,
            });
        });

        Ok(ProxyHandle {
            local_addr,
            engine: self,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
        })
    }

    async fn serve_client_tcp(
        self: Arc<Self>,
        stream: TcpStream,
        proc_info: Option<ProcessInfo>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let io = TokioIo::new(stream);
        let service = service_fn(move |req: Request<Incoming>| {
            let eng = Arc::clone(&self);
            let proc_clone = proc_info.clone();
            async move { Ok::<_, hyper::Error>(eng.handle_outer_request(req, proc_clone).await) }
        });

        // HTTP/1.1 with upgrades enabled handles standard proxy CONNECT + WS upgrades cleanly.
        hyper::server::conn::http1::Builder::new()
            .preserve_header_case(true)
            .title_case_headers(true)
            .serve_connection(io, service)
            .with_upgrades()
            .await?;
        Ok(())
    }

    async fn handle_outer_request(
        self: Arc<Self>,
        req: Request<Incoming>,
        proc_info: Option<ProcessInfo>,
    ) -> Response<DynBody> {
        if req.method() == Method::CONNECT {
            return self.handle_connect(req, proc_info).await;
        }
        self.handle_http_request(req, None, proc_info, false).await
    }

    async fn handle_connect(
        self: Arc<Self>,
        req: Request<Incoming>,
        proc_info: Option<ProcessInfo>,
    ) -> Response<DynBody> {
        let Some(authority) = req.uri().authority() else {
            return text_response(StatusCode::BAD_REQUEST, "CONNECT missing host:port");
        };
        let host = authority.host().to_string();
        let port = authority.port_u16().unwrap_or(443);
        let should_mitm = self.rules.read().ssl.should_mitm(&host);

        let eng = Arc::clone(&self);
        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            if should_mitm {
                eng.mitm_tls_tunnel(upgraded, host, port, proc_info).await;
            } else {
                eng.passthrough_tunnel(upgraded, host, port, proc_info)
                    .await;
            }
        });

        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::new()))
            .expect("valid 200 CONNECT response")
    }

    async fn passthrough_tunnel(
        self: Arc<Self>,
        upgraded: hyper::upgrade::Upgraded,
        host: String,
        port: u16,
        proc_info: Option<ProcessInfo>,
    ) {
        let id = FlowDetail::new_id();
        let seq = self.store.next_seq();
        let started_at_ms = Utc::now().timestamp_millis();
        let t0 = Instant::now();

        let summary = FlowSummary {
            id: id.clone(),
            seq,
            started_at_ms,
            method: "CONNECT".into(),
            scheme: "https".into(),
            host: host.clone(),
            path: format!(":{port}"),
            url: format!("https://{host}:{port}"),
            status: Some(200),
            protocol: Protocol::Tunnel,
            state: FlowState::Passthrough,
            paused_phase: None,
            req_bytes: 0,
            res_bytes: 0,
            duration_ms: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            ttfb_ms: None,
            content_type: Some("TLS Passthrough".into()),
            process: proc_info,
            llm: None,
            graphql_op: None,
            error: None,
            tls_pinning_suspected: false,
            mocked: false,
            replayed: false,
        };
        let _ = self.events.send(ProxyEvent::FlowStarted {
            summary: summary.clone(),
        });

        let mut client_io = TokioIo::new(upgraded);
        let (req_bytes, res_bytes, err_msg) =
            match TcpStream::connect(format!("{host}:{port}")).await {
                Ok(mut upstream) => {
                    let _ = upstream.set_nodelay(true);
                    match tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await {
                        Ok((c2s, s2c)) => (c2s, s2c, None),
                        Err(e) => (0, 0, Some(e.to_string())),
                    }
                }
                Err(e) => (0, 0, Some(e.to_string())),
            };

        let mut final_summary = summary;
        final_summary.req_bytes = req_bytes;
        final_summary.res_bytes = res_bytes;
        final_summary.duration_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
        if err_msg.is_some() {
            final_summary.state = FlowState::Error;
            final_summary.error = err_msg;
        }
        let detail = FlowDetail {
            summary: final_summary.clone(),
            http_version: "TLS Tunnel".into(),
            timing: TimingBreakdown {
                started_at_ms,
                total_ms: final_summary.duration_ms,
                ..Default::default()
            },
            req_headers: Vec::new(),
            res_headers: Vec::new(),
            req_body_text: None,
            req_body_b64: None,
            req_body_size: req_bytes,
            req_body_truncated: false,
            res_body_text: None,
            res_body_b64: None,
            res_body_size: res_bytes,
            res_body_truncated: false,
            req_sha256: None,
            res_sha256: None,
            stream_frames_count: 0,
            grpc_status: None,
            grpc_message: None,
            notes: Some("Bypassed MITM via SSL passthrough rules".into()),
        };
        let _ = self.store.upsert_flow(&detail, None, None);
        let _ = self.events.send(ProxyEvent::FlowCompleted {
            summary: final_summary,
        });
    }

    async fn mitm_tls_tunnel(
        self: Arc<Self>,
        upgraded: hyper::upgrade::Upgraded,
        host: String,
        port: u16,
        proc_info: Option<ProcessInfo>,
    ) {
        let server_cfg = match self
            .ca
            .server_config_for_host(host.clone(), self.config.enable_h2)
        {
            Ok(cfg) => cfg,
            Err(e) => {
                tracing::warn!("failed to mint cert for {host}: {e}");
                return;
            }
        };

        let acceptor = TlsAcceptor::from(server_cfg);
        let tls_stream = match acceptor.accept(TokioIo::new(upgraded)).await {
            Ok(s) => s,
            Err(e) => {
                // Record likely certificate-pinning rejection so UI can offer 1-click SSL bypass.
                self.record_tls_handshake_failure(&host, port, proc_info, &e.to_string());
                return;
            }
        };

        let target = MitmTarget {
            scheme: "https".into(),
            host,
            port,
        };
        let eng = Arc::clone(&self);
        let service = service_fn(move |req: Request<Incoming>| {
            let eng = Arc::clone(&eng);
            let target = target.clone();
            let proc_clone = proc_info.clone();
            async move {
                Ok::<_, hyper::Error>(
                    eng.handle_http_request(req, Some(target), proc_clone, false)
                        .await,
                )
            }
        });

        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder.http1().preserve_header_case(true);
        let _ = builder
            .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
            .await;
    }

    fn record_tls_handshake_failure(
        &self,
        host: &str,
        port: u16,
        proc_info: Option<ProcessInfo>,
        err: &str,
    ) {
        let lower = err.to_ascii_lowercase();
        let pinning_suspected = lower.contains("certificate")
            || lower.contains("unknownca")
            || lower.contains("unknown_ca")
            || lower.contains("badcertificate")
            || lower.contains("unexpected eof")
            || lower.contains("alert");

        let id = FlowDetail::new_id();
        let started_at_ms = Utc::now().timestamp_millis();
        let summary = FlowSummary {
            id,
            seq: self.store.next_seq(),
            started_at_ms,
            method: "CONNECT".into(),
            scheme: "https".into(),
            host: host.to_string(),
            path: format!(":{port}"),
            url: format!("https://{host}:{port}"),
            status: None,
            protocol: Protocol::Tunnel,
            state: FlowState::Error,
            paused_phase: None,
            req_bytes: 0,
            res_bytes: 0,
            duration_ms: Some(0.0),
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            ttfb_ms: None,
            content_type: None,
            process: proc_info,
            llm: None,
            graphql_op: None,
            error: Some(format!("TLS handshake rejected by client: {err}")),
            tls_pinning_suspected: pinning_suspected,
            mocked: false,
            replayed: false,
        };
        let detail = FlowDetail {
            summary: summary.clone(),
            http_version: "TLS".into(),
            timing: TimingBreakdown {
                started_at_ms,
                total_ms: Some(0.0),
                ..Default::default()
            },
            req_headers: Vec::new(),
            res_headers: Vec::new(),
            req_body_text: None,
            req_body_b64: None,
            req_body_size: 0,
            req_body_truncated: false,
            res_body_text: None,
            res_body_b64: None,
            res_body_size: 0,
            res_body_truncated: false,
            req_sha256: None,
            res_sha256: None,
            stream_frames_count: 0,
            grpc_status: None,
            grpc_message: None,
            notes: pinning_suspected.then(|| {
                "Client likely enforces TLS certificate pinning or does not trust the Rustbat Root CA. Add this host to SSL Passthrough to bypass MITM."
                    .into()
            }),
        };
        let _ = self.store.upsert_flow(&detail, None, None);
        let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
    }

    async fn handle_http_request(
        self: Arc<Self>,
        req: Request<Incoming>,
        mitm_target: Option<MitmTarget>,
        proc_info: Option<ProcessInfo>,
        replayed: bool,
    ) -> Response<DynBody> {
        let is_ws = req
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));

        let (scheme, host, port, path_and_query) = match resolve_target(&req, mitm_target.as_ref())
        {
            Ok(t) => t,
            Err(msg) => return text_response(StatusCode::BAD_REQUEST, &msg),
        };

        if is_ws {
            return self
                .handle_websocket_upgrade(req, scheme, host, port, path_and_query, proc_info)
                .await;
        }

        let t0 = Instant::now();
        let started_at_ms = Utc::now().timestamp_millis();
        let id = FlowDetail::new_id();
        let seq = self.store.next_seq();
        let method = req.method().as_str().to_string();
        let http_version = format!("{:?}", req.version());

        self.sync_rules_from_disk();
        let original_url = build_url(&scheme, &host, port, &path_and_query);
        // Apply Map Remote rewrite if configured.
        let (eff_scheme, eff_host, eff_port, eff_path, url) =
            self.apply_map_remote(&original_url, scheme, host, port, path_and_query);

        let mut req_headers = extract_headers(req.headers());
        if url != original_url {
            // Ensure upstream receives the rewritten target Host authority, not the old public Host.
            req_headers.retain(|h| !h.name.eq_ignore_ascii_case("host"));
        }
        let (_, req_body_incoming) = req.into_parts();
        let mut req_bytes = match req_body_incoming.collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => {
                return text_response(
                    StatusCode::BAD_REQUEST,
                    &format!("failed reading request body: {e}"),
                );
            }
        };

        let req_enc = find_header(&req_headers, "content-encoding").map(str::to_string);
        let req_ct = find_header(&req_headers, "content-type").map(str::to_string);
        let (mut req_text, mut req_b64, mut req_trunc) = decode_body_for_display(
            &req_bytes,
            req_enc.as_deref(),
            req_ct.as_deref(),
            DEFAULT_PREVIEW_LIMIT,
        );

        let initial_proto = detect_protocol(
            &eff_host,
            &eff_path,
            &http_version,
            &req_headers,
            &[],
            req_text.as_deref(),
        );
        let graphql_op = extract_graphql_op_label(&eff_path, req_text.as_deref());

        let mut summary = FlowSummary {
            id: id.clone(),
            seq,
            started_at_ms,
            method: method.clone(),
            scheme: eff_scheme.clone(),
            host: eff_host.clone(),
            path: eff_path.clone(),
            url: url.clone(),
            status: None,
            protocol: initial_proto,
            state: FlowState::Active,
            paused_phase: None,
            req_bytes: req_bytes.len() as u64,
            res_bytes: 0,
            duration_ms: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            ttfb_ms: None,
            content_type: req_ct.clone(),
            process: proc_info,
            llm: None,
            graphql_op,
            error: None,
            tls_pinning_suspected: false,
            mocked: false,
            replayed,
        };
        let _ = self.events.send(ProxyEvent::FlowStarted {
            summary: summary.clone(),
        });

        // Apply Request Header Rewrite rules
        self.apply_header_rewrites(&url, RewriteTarget::RequestHeader, &mut req_headers);

        // Apply Network Conditioning / Throttling + Chaos 503 injection
        let throttle = self.rules.read().throttle.clone();
        if throttle.latency_ms > 0 {
            let delay_ms = if throttle.jitter_ms > 0 {
                let span = throttle.jitter_ms.saturating_mul(2).saturating_add(1);
                let offset = seq.wrapping_mul(2654435761) % span;
                throttle
                    .latency_ms
                    .saturating_add(offset)
                    .saturating_sub(throttle.jitter_ms)
            } else {
                throttle.latency_ms
            };
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        if throttle.chaos_503_pct > 0
            && ((seq.wrapping_mul(2654435761) % 100) as u8) < throttle.chaos_503_pct
        {
            let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
            let chaos_body =
                Bytes::from(r#"{"error":"service_unavailable","injected_by":"rustbat_chaos_503"}"#);
            summary.status = Some(503);
            summary.state = FlowState::Completed;
            summary.mocked = true;
            summary.res_bytes = chaos_body.len() as u64;
            summary.duration_ms = Some(total_ms);
            summary.ttfb_ms = Some(total_ms);
            let res_headers = vec![
                HeaderEntry::new("content-type", "application/json"),
                HeaderEntry::new("x-rustbat-chaos", "503"),
            ];
            let detail = FlowDetail {
                summary: summary.clone(),
                http_version,
                timing: TimingBreakdown {
                    started_at_ms,
                    ttfb_ms: Some(total_ms),
                    total_ms: Some(total_ms),
                    ..Default::default()
                },
                req_headers,
                res_headers: res_headers.clone(),
                req_body_text: req_text,
                req_body_b64: req_b64,
                req_body_size: req_bytes.len() as u64,
                req_body_truncated: req_trunc,
                res_body_text: Some(String::from_utf8_lossy(&chaos_body).into_owned()),
                res_body_b64: None,
                res_body_size: chaos_body.len() as u64,
                res_body_truncated: false,
                req_sha256: Some(sha256_hex(&req_bytes)),
                res_sha256: Some(sha256_hex(&chaos_body)),
                stream_frames_count: 0,
                grpc_status: None,
                grpc_message: None,
                notes: Some("Injected HTTP 503 via Rustbat Chaos profile".into()),
            };
            let _ = self
                .store
                .upsert_flow(&detail, Some(&req_bytes), Some(&chaos_body));
            let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
            return build_response(503, &res_headers, full_body(chaos_body));
        }

        // 1) Request-phase Breakpoint
        if self.matches_breakpoint(&eff_host, &eff_path, &method, BreakpointPhase::Request) {
            summary.state = FlowState::Paused;
            summary.paused_phase = Some(BreakpointPhase::Request);
            let snapshot = FlowDetail {
                summary: summary.clone(),
                http_version: http_version.clone(),
                timing: TimingBreakdown {
                    started_at_ms,
                    ..Default::default()
                },
                req_headers: req_headers.clone(),
                res_headers: Vec::new(),
                req_body_text: req_text.clone(),
                req_body_b64: req_b64.clone(),
                req_body_size: req_bytes.len() as u64,
                req_body_truncated: req_trunc,
                res_body_text: None,
                res_body_b64: None,
                res_body_size: 0,
                res_body_truncated: false,
                req_sha256: Some(sha256_hex(&req_bytes)),
                res_sha256: None,
                stream_frames_count: 0,
                grpc_status: None,
                grpc_message: None,
                notes: Some("Paused at request breakpoint".into()),
            };
            let _ = self.store.upsert_flow(&snapshot, Some(&req_bytes), None);
            match self.wait_breakpoint(&id, BreakpointPhase::Request).await {
                BreakpointResolution::Abort => {
                    summary.state = FlowState::Error;
                    summary.paused_phase = None;
                    summary.error = Some("Aborted at request breakpoint".into());
                    summary.duration_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
                    let mut aborted = snapshot;
                    aborted.summary = summary.clone();
                    let _ = self.store.upsert_flow(&aborted, Some(&req_bytes), None);
                    let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
                    return text_response(StatusCode::BAD_GATEWAY, "Aborted by Rustbat breakpoint");
                }
                BreakpointResolution::Mutate { headers, body, .. } => {
                    if let Some(h) = headers {
                        req_headers = h;
                    }
                    if let Some(b) = body {
                        req_bytes = Bytes::from(b);
                        req_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
                        let (t, b64, tr) = decode_body_for_display(
                            &req_bytes,
                            None,
                            req_ct.as_deref(),
                            DEFAULT_PREVIEW_LIMIT,
                        );
                        req_text = t;
                        req_b64 = b64;
                        req_trunc = tr;
                    }
                }
                BreakpointResolution::Continue => {}
            }
            summary.state = FlowState::Active;
            summary.paused_phase = None;
            summary.req_bytes = req_bytes.len() as u64;
            let _ = self.events.send(ProxyEvent::FlowUpdated {
                summary: summary.clone(),
            });
        }

        // 2) Mock / Map Local rule check
        if let Some(mock) = self.find_mock_rule(&url, &method) {
            if mock.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(mock.delay_ms)).await;
            }
            let body_bytes = if let Some(path) = &mock.local_file {
                Bytes::from(std::fs::read(path).unwrap_or_else(|e| {
                    format!("Rustbat Map Local failed to read {path}: {e}").into_bytes()
                }))
            } else {
                Bytes::from(mock.body.clone().unwrap_or_default())
            };
            let mut res_headers = mock.headers.clone();
            if find_header(&res_headers, "content-type").is_none() {
                res_headers.push(HeaderEntry::new("content-type", "application/json"));
            }
            res_headers.push(HeaderEntry::new("x-rustbat-mock", mock.name.clone()));

            let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
            summary.status = Some(mock.status);
            summary.state = FlowState::Completed;
            summary.mocked = true;
            summary.res_bytes = body_bytes.len() as u64;
            summary.duration_ms = Some(total_ms);
            summary.ttfb_ms = Some(total_ms);
            summary.content_type = find_header(&res_headers, "content-type").map(str::to_string);

            let (res_text, res_b64, res_trunc) = decode_body_for_display(
                &body_bytes,
                None,
                summary.content_type.as_deref(),
                DEFAULT_PREVIEW_LIMIT,
            );
            let detail = FlowDetail {
                summary: summary.clone(),
                http_version,
                timing: TimingBreakdown {
                    started_at_ms,
                    ttfb_ms: Some(total_ms),
                    total_ms: Some(total_ms),
                    ..Default::default()
                },
                req_headers,
                res_headers: res_headers.clone(),
                req_body_text: req_text,
                req_body_b64: req_b64,
                req_body_size: req_bytes.len() as u64,
                req_body_truncated: req_trunc,
                res_body_text: res_text,
                res_body_b64: res_b64,
                res_body_size: body_bytes.len() as u64,
                res_body_truncated: res_trunc,
                req_sha256: Some(sha256_hex(&req_bytes)),
                res_sha256: Some(sha256_hex(&body_bytes)),
                stream_frames_count: 0,
                grpc_status: None,
                grpc_message: None,
                notes: Some(format!("Served by Mock rule: {}", mock.name)),
            };
            let _ = self
                .store
                .upsert_flow(&detail, Some(&req_bytes), Some(&body_bytes));
            let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
            return build_response(mock.status, &res_headers, full_body(body_bytes));
        }

        // 3) Forward upstream
        let force_h2 = req_ct
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/grpc"));
        let upstream_req = match build_upstream_request(
            &method,
            &eff_host,
            eff_port,
            &eff_path,
            &req_headers,
            req_bytes.clone(),
        ) {
            Ok(r) => r,
            Err(e) => return text_response(StatusCode::BAD_REQUEST, &e),
        };

        let (upstream_res, timings, negotiated_ver) = match self
            .upstream
            .send(&eff_scheme, &eff_host, eff_port, upstream_req, force_h2)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
                summary.state = FlowState::Error;
                summary.duration_ms = Some(total_ms);
                summary.error = Some(e.to_string());
                let detail = FlowDetail {
                    summary: summary.clone(),
                    http_version,
                    timing: TimingBreakdown {
                        started_at_ms,
                        total_ms: Some(total_ms),
                        ..Default::default()
                    },
                    req_headers,
                    res_headers: Vec::new(),
                    req_body_text: req_text,
                    req_body_b64: req_b64,
                    req_body_size: req_bytes.len() as u64,
                    req_body_truncated: req_trunc,
                    res_body_text: None,
                    res_body_b64: None,
                    res_body_size: 0,
                    res_body_truncated: false,
                    req_sha256: Some(sha256_hex(&req_bytes)),
                    res_sha256: None,
                    stream_frames_count: 0,
                    grpc_status: None,
                    grpc_message: None,
                    notes: None,
                };
                let _ = self.store.upsert_flow(&detail, Some(&req_bytes), None);
                let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("Rustbat upstream error: {e}"),
                );
            }
        };

        let (res_parts, res_incoming) = upstream_res.into_parts();
        let mut status_code = res_parts.status.as_u16();
        let mut res_headers = extract_headers(&res_parts.headers);
        self.apply_header_rewrites(&url, RewriteTarget::ResponseHeader, &mut res_headers);
        let res_ct = find_header(&res_headers, "content-type").map(str::to_string);
        let mut res_enc = find_header(&res_headers, "content-encoding").map(str::to_string);

        let proto = detect_protocol(
            &eff_host,
            &eff_path,
            negotiated_ver,
            &req_headers,
            &res_headers,
            req_text.as_deref(),
        );
        summary.status = Some(status_code);
        summary.protocol = proto;
        summary.dns_ms = Some(round2(timings.dns_ms));
        summary.tcp_ms = Some(round2(timings.tcp_ms));
        summary.tls_ms = timings.tls_ms.map(round2);
        summary.ttfb_ms = Some(round2(timings.ttfb_ms));
        summary.content_type = res_ct.clone();

        let is_streaming = res_ct.as_deref().is_some_and(|c| {
            let lc = c.to_ascii_lowercase();
            lc.contains("text/event-stream") || lc.contains("application/x-ndjson")
        });

        // 4) Zero-buffer streaming tap for SSE / LLM streams (never blocks downstream!)
        if is_streaming
            && !self.matches_breakpoint(&eff_host, &eff_path, &method, BreakpointPhase::Response)
        {
            let _ = self.events.send(ProxyEvent::FlowUpdated {
                summary: summary.clone(),
            });
            let (tapped_body, mut rx) = StreamTapBody::new(res_incoming);
            let eng = Arc::clone(&self);
            let capture_cap = self.config.max_capture_body_bytes;
            let flow_id = id.clone();
            let req_bytes_clone = req_bytes.clone();
            let res_headers_clone = res_headers.clone();

            tokio::spawn(async move {
                let mut collected = Vec::new();
                let mut total_bytes: u64 = 0;
                let mut frame_idx: u64 = 0;
                let mut ttft_ms: Option<f64> = None;
                let mut grpc_status = None;
                let mut grpc_message = None;
                let mut last_emit = Instant::now();

                while let Some(msg) = rx.recv().await {
                    match msg {
                        TapMessage::Chunk(chunk) => {
                            if ttft_ms.is_none() && !chunk.is_empty() {
                                ttft_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
                            }
                            total_bytes += chunk.len() as u64;
                            if collected.len() < capture_cap {
                                let avail = capture_cap - collected.len();
                                collected.extend_from_slice(&chunk[..chunk.len().min(avail)]);
                            }
                            let text = std::str::from_utf8(&chunk).ok().map(str::to_string);
                            let frame = StreamFrame {
                                index: frame_idx,
                                ts_ms: Utc::now().timestamp_millis(),
                                direction: FrameDirection::ServerToClient,
                                opcode: "SSE".into(),
                                size: chunk.len(),
                                payload_text: text,
                                payload_b64: None,
                            };
                            frame_idx += 1;
                            let _ = eng.store.append_stream_frame(&flow_id, &frame);
                            let _ = eng.events.send(ProxyEvent::StreamFrameAdded {
                                flow_id: flow_id.clone(),
                                frame,
                            });
                            if last_emit.elapsed() >= Duration::from_millis(250) {
                                last_emit = Instant::now();
                                summary.res_bytes = total_bytes;
                                summary.duration_ms =
                                    Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
                                let _ = eng.events.send(ProxyEvent::FlowUpdated {
                                    summary: summary.clone(),
                                });
                            }
                        }
                        TapMessage::Trailers(tmap) => {
                            if let Some(s) = tmap
                                .get("grpc-status")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.parse::<i32>().ok())
                            {
                                grpc_status = Some(s);
                            }
                            if let Some(m) = tmap.get("grpc-message").and_then(|v| v.to_str().ok())
                            {
                                grpc_message = Some(m.to_string());
                            }
                        }
                        TapMessage::Done => break,
                    }
                }

                let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
                let (res_text, res_b64, res_trunc) = decode_body_for_display(
                    &collected,
                    res_enc.as_deref(),
                    res_ct.as_deref(),
                    DEFAULT_PREVIEW_LIMIT,
                );
                let llm_summary = parse_llm_turn(
                    &eff_host,
                    &eff_path,
                    req_text.as_deref(),
                    res_text.as_deref(),
                    ttft_ms,
                    Some(total_ms),
                )
                .map(|t| t.summary);

                summary.state = FlowState::Completed;
                summary.res_bytes = total_bytes;
                summary.duration_ms = Some(total_ms);
                summary.llm = llm_summary;

                let detail = FlowDetail {
                    summary: summary.clone(),
                    http_version: negotiated_ver.into(),
                    timing: TimingBreakdown {
                        started_at_ms,
                        dns_ms: Some(round2(timings.dns_ms)),
                        tcp_ms: Some(round2(timings.tcp_ms)),
                        tls_ms: timings.tls_ms.map(round2),
                        ttfb_ms: Some(round2(timings.ttfb_ms)),
                        ttft_ms,
                        total_ms: Some(total_ms),
                    },
                    req_headers,
                    res_headers: res_headers_clone,
                    req_body_text: req_text,
                    req_body_b64: req_b64,
                    req_body_size: req_bytes_clone.len() as u64,
                    req_body_truncated: req_trunc,
                    res_body_text: res_text,
                    res_body_b64: res_b64,
                    res_body_size: total_bytes,
                    res_body_truncated: res_trunc,
                    req_sha256: Some(sha256_hex(&req_bytes_clone)),
                    res_sha256: Some(sha256_hex(&collected)),
                    stream_frames_count: frame_idx,
                    grpc_status,
                    grpc_message,
                    notes: None,
                };
                let _ = eng
                    .store
                    .upsert_flow(&detail, Some(&req_bytes_clone), Some(&collected));
                let _ = eng.events.send(ProxyEvent::FlowCompleted { summary });
            });

            return build_response(status_code, &res_headers, tapped_body.boxed());
        }

        // 5) Standard buffered response (supports Response Breakpoints + gRPC trailers)
        let mut res_bytes = Vec::new();
        let mut grpc_status = find_header(&res_headers, "grpc-status").and_then(|s| s.parse().ok());
        let mut grpc_message = find_header(&res_headers, "grpc-message").map(str::to_string);
        let mut body_stream = res_incoming;
        while let Some(frame_res) = body_stream.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        res_bytes.extend_from_slice(data);
                    } else if let Some(trailers) = frame.trailers_ref() {
                        if let Some(s) = trailers
                            .get("grpc-status")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<i32>().ok())
                        {
                            grpc_status = Some(s);
                        }
                        if let Some(m) = trailers.get("grpc-message").and_then(|v| v.to_str().ok())
                        {
                            grpc_message = Some(m.to_string());
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let mut res_bytes = Bytes::from(res_bytes);
        if let Some(kbps) = throttle.bandwidth_kbps
            && kbps > 0
            && !res_bytes.is_empty()
        {
            let delay_ms = ((res_bytes.len() as u64) * 8 / kbps).min(15_000);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        if let Some(rewritten) = self.apply_body_rewrites(&url, &res_bytes, res_enc.as_deref()) {
            res_bytes = Bytes::from(rewritten);
            res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
            res_enc = None;
        }

        let (mut res_text, mut res_b64, mut res_trunc) = decode_body_for_display(
            &res_bytes,
            res_enc.as_deref(),
            res_ct.as_deref(),
            DEFAULT_PREVIEW_LIMIT,
        );

        // Response-phase Breakpoint
        if self.matches_breakpoint(&eff_host, &eff_path, &method, BreakpointPhase::Response) {
            summary.state = FlowState::Paused;
            summary.paused_phase = Some(BreakpointPhase::Response);
            let snapshot = FlowDetail {
                summary: summary.clone(),
                http_version: negotiated_ver.into(),
                timing: TimingBreakdown {
                    started_at_ms,
                    tcp_ms: Some(round2(timings.tcp_ms)),
                    tls_ms: timings.tls_ms.map(round2),
                    ttfb_ms: Some(round2(timings.ttfb_ms)),
                    ..Default::default()
                },
                req_headers: req_headers.clone(),
                res_headers: res_headers.clone(),
                req_body_text: req_text.clone(),
                req_body_b64: req_b64.clone(),
                req_body_size: req_bytes.len() as u64,
                req_body_truncated: req_trunc,
                res_body_text: res_text.clone(),
                res_body_b64: res_b64.clone(),
                res_body_size: res_bytes.len() as u64,
                res_body_truncated: res_trunc,
                req_sha256: Some(sha256_hex(&req_bytes)),
                res_sha256: Some(sha256_hex(&res_bytes)),
                stream_frames_count: 0,
                grpc_status,
                grpc_message: grpc_message.clone(),
                notes: Some("Paused at response breakpoint".into()),
            };
            let _ = self
                .store
                .upsert_flow(&snapshot, Some(&req_bytes), Some(&res_bytes));

            match self.wait_breakpoint(&id, BreakpointPhase::Response).await {
                BreakpointResolution::Abort => {
                    summary.state = FlowState::Error;
                    summary.paused_phase = None;
                    summary.error = Some("Aborted at response breakpoint".into());
                    summary.duration_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
                    let mut aborted = snapshot;
                    aborted.summary = summary.clone();
                    let _ = self
                        .store
                        .upsert_flow(&aborted, Some(&req_bytes), Some(&res_bytes));
                    let _ = self.events.send(ProxyEvent::FlowCompleted { summary });
                    return text_response(StatusCode::BAD_GATEWAY, "Aborted by Rustbat breakpoint");
                }
                BreakpointResolution::Mutate {
                    status,
                    headers,
                    body,
                } => {
                    if let Some(s) = status {
                        status_code = s;
                    }
                    if let Some(h) = headers {
                        res_headers = h;
                    }
                    if let Some(b) = body {
                        res_bytes = Bytes::from(b);
                        // Strip content-encoding since mutated body is plaintext.
                        res_headers.retain(|h| !h.name.eq_ignore_ascii_case("content-encoding"));
                        let decoded = decode_body_for_display(
                            &res_bytes,
                            None,
                            res_ct.as_deref(),
                            DEFAULT_PREVIEW_LIMIT,
                        );
                        res_text = decoded.0;
                        res_b64 = decoded.1;
                        res_trunc = decoded.2;
                    }
                }
                BreakpointResolution::Continue => {}
            }
            summary.paused_phase = None;
        }

        let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
        let llm_summary = parse_llm_turn(
            &eff_host,
            &eff_path,
            req_text.as_deref(),
            res_text.as_deref(),
            None,
            Some(total_ms),
        )
        .map(|t| t.summary);

        summary.status = Some(status_code);
        summary.state = FlowState::Completed;
        summary.res_bytes = res_bytes.len() as u64;
        summary.duration_ms = Some(total_ms);
        summary.llm = llm_summary;

        let detail = FlowDetail {
            summary: summary.clone(),
            http_version: negotiated_ver.into(),
            timing: TimingBreakdown {
                started_at_ms,
                dns_ms: Some(round2(timings.dns_ms)),
                tcp_ms: Some(round2(timings.tcp_ms)),
                tls_ms: timings.tls_ms.map(round2),
                ttfb_ms: Some(round2(timings.ttfb_ms)),
                ttft_ms: None,
                total_ms: Some(total_ms),
            },
            req_headers,
            res_headers: res_headers.clone(),
            req_body_text: req_text,
            req_body_b64: req_b64,
            req_body_size: req_bytes.len() as u64,
            req_body_truncated: req_trunc,
            res_body_text: res_text,
            res_body_b64: res_b64,
            res_body_size: res_bytes.len() as u64,
            res_body_truncated: res_trunc,
            req_sha256: Some(sha256_hex(&req_bytes)),
            res_sha256: Some(sha256_hex(&res_bytes)),
            stream_frames_count: 0,
            grpc_status,
            grpc_message,
            notes: None,
        };
        let _ = self
            .store
            .upsert_flow(&detail, Some(&req_bytes), Some(&res_bytes));
        let _ = self.events.send(ProxyEvent::FlowCompleted { summary });

        build_response(status_code, &res_headers, full_body(res_bytes))
    }

    async fn handle_websocket_upgrade(
        self: Arc<Self>,
        req: Request<Incoming>,
        scheme: String,
        host: String,
        port: u16,
        path_and_query: String,
        proc_info: Option<ProcessInfo>,
    ) -> Response<DynBody> {
        let ws_key = match req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
        {
            Some(k) => k.to_string(),
            None => return text_response(StatusCode::BAD_REQUEST, "Missing Sec-WebSocket-Key"),
        };
        let accept_key = compute_ws_accept(&ws_key);
        let ws_scheme = if scheme == "https" { "wss" } else { "ws" };
        let ws_url = build_url(ws_scheme, &host, port, &path_and_query);
        let req_headers = extract_headers(req.headers());

        let id = FlowDetail::new_id();
        let seq = self.store.next_seq();
        let started_at_ms = Utc::now().timestamp_millis();
        let t0 = Instant::now();

        let summary = FlowSummary {
            id: id.clone(),
            seq,
            started_at_ms,
            method: "GET".into(),
            scheme: ws_scheme.into(),
            host: host.clone(),
            path: path_and_query.clone(),
            url: ws_url.clone(),
            status: Some(101),
            protocol: Protocol::WebSocket,
            state: FlowState::Active,
            paused_phase: None,
            req_bytes: 0,
            res_bytes: 0,
            duration_ms: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            ttfb_ms: None,
            content_type: Some("websocket".into()),
            process: proc_info,
            llm: None,
            graphql_op: None,
            error: None,
            tls_pinning_suspected: false,
            mocked: false,
            replayed: false,
        };
        // Connect upstream BEFORE returning 101 so auth/subprotocol headers are preserved and errors surface cleanly.
        let mut ws_req =
            match tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                ws_url.as_str(),
            ) {
                Ok(r) => r,
                Err(e) => {
                    return text_response(
                        StatusCode::BAD_REQUEST,
                        &format!("Invalid WebSocket URL: {e}"),
                    );
                }
            };
        for h in &req_headers {
            let lower = h.name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "upgrade"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "sec-websocket-extensions"
                    | "proxy-connection"
                    | "proxy-authorization"
            ) {
                continue;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(h.name.as_bytes()),
                HeaderValue::from_str(&h.value),
            ) {
                ws_req.headers_mut().append(name, val);
            }
        }
        let connector = tokio_tungstenite::Connector::Rustls(self.upstream.tls_config_h1());
        let (upstream_ws, upstream_resp) = match tokio_tungstenite::connect_async_tls_with_config(
            ws_req,
            None,
            false,
            Some(connector),
        )
        .await
        {
            Ok(pair) => pair,
            Err(e) => {
                let mut err_summary = summary;
                err_summary.status = Some(502);
                err_summary.state = FlowState::Error;
                err_summary.error = Some(format!("WebSocket upstream error: {e}"));
                err_summary.duration_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));
                let detail = FlowDetail {
                    summary: err_summary.clone(),
                    http_version: "WebSocket".into(),
                    timing: TimingBreakdown {
                        started_at_ms,
                        total_ms: err_summary.duration_ms,
                        ..Default::default()
                    },
                    req_headers,
                    res_headers: Vec::new(),
                    req_body_text: None,
                    req_body_b64: None,
                    req_body_size: 0,
                    req_body_truncated: false,
                    res_body_text: None,
                    res_body_b64: None,
                    res_body_size: 0,
                    res_body_truncated: false,
                    req_sha256: None,
                    res_sha256: None,
                    stream_frames_count: 0,
                    grpc_status: None,
                    grpc_message: None,
                    notes: None,
                };
                let _ = self.store.upsert_flow(&detail, None, None);
                let _ = self.events.send(ProxyEvent::FlowCompleted {
                    summary: err_summary,
                });
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("WebSocket upstream error: {e}"),
                );
            }
        };

        let negotiated_proto = upstream_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let upstream_res_headers = extract_headers(upstream_resp.headers());

        let _ = self.events.send(ProxyEvent::FlowStarted {
            summary: summary.clone(),
        });

        let eng = Arc::clone(&self);
        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            let client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                TokioIo::new(upgraded),
                tokio_tungstenite::tungstenite::protocol::Role::Server,
                None,
            )
            .await;

            let mut final_summary = summary;
            let mut frames_count: u64 = 0;
            let mut c2s_bytes: u64 = 0;
            let mut s2c_bytes: u64 = 0;

            let (mut c_sink, mut c_stream) = client_ws.split();
            let (mut u_sink, mut u_stream) = upstream_ws.split();
            loop {
                tokio::select! {
                    msg = c_stream.next() => match msg {
                        Some(Ok(m)) => {
                            let frame = ws_msg_to_frame(frames_count, FrameDirection::ClientToServer, &m);
                            c2s_bytes += frame.size as u64;
                            frames_count += 1;
                            let _ = eng.store.append_stream_frame(&id, &frame);
                            let _ = eng.events.send(ProxyEvent::StreamFrameAdded { flow_id: id.clone(), frame });
                            if u_sink.send(m).await.is_err() { break; }
                        }
                        _ => break,
                    },
                    msg = u_stream.next() => match msg {
                        Some(Ok(m)) => {
                            let frame = ws_msg_to_frame(frames_count, FrameDirection::ServerToClient, &m);
                            s2c_bytes += frame.size as u64;
                            frames_count += 1;
                            let _ = eng.store.append_stream_frame(&id, &frame);
                            let _ = eng.events.send(ProxyEvent::StreamFrameAdded { flow_id: id.clone(), frame });
                            if c_sink.send(m).await.is_err() { break; }
                        }
                        _ => break,
                    }
                }
            }
            final_summary.state = FlowState::Completed;
            final_summary.req_bytes = c2s_bytes;
            final_summary.res_bytes = s2c_bytes;
            final_summary.duration_ms = Some(round2(t0.elapsed().as_secs_f64() * 1000.0));

            let detail = FlowDetail {
                summary: final_summary.clone(),
                http_version: "WebSocket".into(),
                timing: TimingBreakdown {
                    started_at_ms,
                    total_ms: final_summary.duration_ms,
                    ..Default::default()
                },
                req_headers,
                res_headers: upstream_res_headers,
                req_body_text: None,
                req_body_b64: None,
                req_body_size: c2s_bytes,
                req_body_truncated: false,
                res_body_text: None,
                res_body_b64: None,
                res_body_size: s2c_bytes,
                res_body_truncated: false,
                req_sha256: None,
                res_sha256: None,
                stream_frames_count: frames_count,
                grpc_status: None,
                grpc_message: None,
                notes: None,
            };
            let _ = eng.store.upsert_flow(&detail, None, None);
            let _ = eng.events.send(ProxyEvent::FlowCompleted {
                summary: final_summary,
            });
        });

        let mut resp_builder = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Accept", accept_key);
        if let Some(proto) = negotiated_proto {
            resp_builder = resp_builder.header("Sec-WebSocket-Protocol", proto);
        }
        resp_builder
            .body(full_body(Bytes::new()))
            .expect("valid 101 WS response")
    }

    /// Re-execute a captured flow directly upstream (preserving unredacted stored auth unless overridden).
    pub async fn replay_flow(
        &self,
        flow_id: &str,
        overrides: ReplayRequest,
    ) -> Result<FlowSummary, ProxyError> {
        let orig = self
            .store
            .get_flow_detail(
                flow_id,
                &RedactionConfig { enabled: false },
                DEFAULT_PREVIEW_LIMIT,
            )?
            .ok_or_else(|| ProxyError::Replay(format!("flow {flow_id} not found")))?;

        let raw_req_body = self
            .store
            .get_raw_body(flow_id, "request")?
            .map(|(b, _)| b)
            .unwrap_or_default();

        let method = overrides.method.unwrap_or(orig.summary.method);
        let target_url = overrides.url.unwrap_or(orig.summary.url);
        let mut headers = orig.req_headers;
        for ov in overrides.set_headers {
            headers.retain(|h| !h.name.eq_ignore_ascii_case(&ov.name));
            headers.push(ov);
        }
        let body_bytes = match overrides.body_override {
            Some(s) => Bytes::from(s),
            None => Bytes::from(raw_req_body),
        };
        self.execute_direct_request(
            method,
            target_url,
            headers,
            body_bytes,
            true,
            Some(format!("Replayed from {flow_id}")),
        )
        .await
    }

    /// Execute a brand-new HTTP/GraphQL/LLM request crafted directly in the Composer.
    pub async fn send_custom_request(
        &self,
        method: String,
        target_url: String,
        headers: Vec<HeaderEntry>,
        body: String,
    ) -> Result<FlowSummary, ProxyError> {
        self.execute_direct_request(
            method,
            target_url,
            headers,
            Bytes::from(body),
            false,
            Some("Sent from Rustbat Composer".into()),
        )
        .await
    }

    async fn execute_direct_request(
        &self,
        method: String,
        target_url: String,
        headers: Vec<HeaderEntry>,
        body_bytes: Bytes,
        replayed: bool,
        notes: Option<String>,
    ) -> Result<FlowSummary, ProxyError> {
        let parsed = url::Url::parse(&target_url)
            .map_err(|e| ProxyError::Replay(format!("invalid URL: {e}")))?;
        let scheme = parsed.scheme().to_string();
        let host = parsed
            .host_str()
            .ok_or_else(|| ProxyError::Replay("URL missing host".into()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };

        let req = build_upstream_request(
            &method,
            &host,
            port,
            &path_and_query,
            &headers,
            body_bytes.clone(),
        )
        .map_err(ProxyError::Replay)?;

        let started_at_ms = Utc::now().timestamp_millis();
        let t0 = Instant::now();
        let (res, timings, ver) = self
            .upstream
            .send(&scheme, &host, port, req, false)
            .await
            .map_err(|e| ProxyError::Replay(e.to_string()))?;

        let status = res.status().as_u16();
        let res_headers = extract_headers(res.headers());
        let res_bytes = res
            .into_body()
            .collect()
            .await
            .map_err(|e| ProxyError::Replay(e.to_string()))?
            .to_bytes();

        let total_ms = round2(t0.elapsed().as_secs_f64() * 1000.0);
        let req_ct = find_header(&headers, "content-type").map(str::to_string);
        let res_ct = find_header(&res_headers, "content-type").map(str::to_string);
        let res_enc = find_header(&res_headers, "content-encoding").map(str::to_string);
        let (req_text, req_b64, req_trunc) =
            decode_body_for_display(&body_bytes, None, req_ct.as_deref(), DEFAULT_PREVIEW_LIMIT);
        let (res_text, res_b64, res_trunc) = decode_body_for_display(
            &res_bytes,
            res_enc.as_deref(),
            res_ct.as_deref(),
            DEFAULT_PREVIEW_LIMIT,
        );

        let proto = detect_protocol(
            &host,
            &path_and_query,
            ver,
            &headers,
            &res_headers,
            req_text.as_deref(),
        );
        let llm = parse_llm_turn(
            &host,
            &path_and_query,
            req_text.as_deref(),
            res_text.as_deref(),
            None,
            Some(total_ms),
        )
        .map(|t| t.summary);
        let graphql_op = extract_graphql_op_label(&path_and_query, req_text.as_deref());

        let new_id = FlowDetail::new_id();
        let summary = FlowSummary {
            id: new_id,
            seq: self.store.next_seq(),
            started_at_ms,
            method,
            scheme,
            host,
            path: path_and_query,
            url: target_url,
            status: Some(status),
            protocol: proto,
            state: FlowState::Completed,
            paused_phase: None,
            req_bytes: body_bytes.len() as u64,
            res_bytes: res_bytes.len() as u64,
            duration_ms: Some(total_ms),
            dns_ms: Some(round2(timings.dns_ms)),
            tcp_ms: Some(round2(timings.tcp_ms)),
            tls_ms: timings.tls_ms.map(round2),
            ttfb_ms: Some(round2(timings.ttfb_ms)),
            content_type: res_ct,
            process: Some(ProcessInfo {
                pid: std::process::id(),
                name: "rustbat".into(),
                exe_path: None,
            }),
            llm,
            graphql_op,
            error: None,
            tls_pinning_suspected: false,
            mocked: false,
            replayed,
        };
        let detail = FlowDetail {
            summary: summary.clone(),
            http_version: ver.into(),
            timing: TimingBreakdown {
                started_at_ms,
                dns_ms: Some(round2(timings.dns_ms)),
                tcp_ms: Some(round2(timings.tcp_ms)),
                tls_ms: timings.tls_ms.map(round2),
                ttfb_ms: Some(round2(timings.ttfb_ms)),
                ttft_ms: None,
                total_ms: Some(total_ms),
            },
            req_headers: headers,
            res_headers,
            req_body_text: req_text,
            req_body_b64: req_b64,
            req_body_size: body_bytes.len() as u64,
            req_body_truncated: req_trunc,
            res_body_text: res_text,
            res_body_b64: res_b64,
            res_body_size: res_bytes.len() as u64,
            res_body_truncated: res_trunc,
            req_sha256: Some(sha256_hex(&body_bytes)),
            res_sha256: Some(sha256_hex(&res_bytes)),
            stream_frames_count: 0,
            grpc_status: None,
            grpc_message: None,
            notes,
        };
        self.store
            .upsert_flow(&detail, Some(&body_bytes), Some(&res_bytes))?;
        let _ = self.events.send(ProxyEvent::FlowCompleted {
            summary: summary.clone(),
        });
        Ok(summary)
    }

    fn apply_header_rewrites(
        &self,
        url: &str,
        target: RewriteTarget,
        headers: &mut Vec<HeaderEntry>,
    ) {
        let rules = self.rules.read();
        for r in rules
            .rewrites
            .iter()
            .filter(|r| r.target == target && r.matches(url))
        {
            headers.retain(|h| !h.name.eq_ignore_ascii_case(&r.key_or_pattern));
            if let Some(val) = &r.value {
                headers.push(HeaderEntry::new(r.key_or_pattern.clone(), val.clone()));
            }
        }
    }

    fn apply_body_rewrites(
        &self,
        url: &str,
        raw: &[u8],
        encoding: Option<&str>,
    ) -> Option<Vec<u8>> {
        let rules = self.rules.read();
        let matching: Vec<_> = rules
            .rewrites
            .iter()
            .filter(|r| r.target == RewriteTarget::ResponseBody && r.matches(url))
            .collect();
        if matching.is_empty() {
            return None;
        }
        let decoded = proxy_decode::decompress_body(raw, encoding).unwrap_or_else(|_| raw.to_vec());
        let mut text = String::from_utf8(decoded).ok()?;
        let mut changed = false;
        for r in matching {
            if r.key_or_pattern.is_empty() {
                continue;
            }
            let replacement = r.value.as_deref().unwrap_or("");
            if text.contains(&r.key_or_pattern) {
                text = text.replace(&r.key_or_pattern, replacement);
                changed = true;
            }
        }
        changed.then(|| text.into_bytes())
    }

    fn apply_map_remote(
        &self,
        original_url: &str,
        scheme: String,
        host: String,
        port: u16,
        path: String,
    ) -> (String, String, u16, String, String) {
        let rules = self.rules.read();
        for mr in &rules.map_remotes {
            if let Some(rewritten) = mr.rewrite(original_url)
                && let Ok(parsed) = url::Url::parse(&rewritten)
                && let Some(h) = parsed.host_str()
            {
                let sc = parsed.scheme().to_string();
                let pt =
                    parsed
                        .port_or_known_default()
                        .unwrap_or(if sc == "https" { 443 } else { 80 });
                let pq = match parsed.query() {
                    Some(q) => format!("{}?{q}", parsed.path()),
                    None => parsed.path().to_string(),
                };
                return (sc, h.to_string(), pt, pq, rewritten);
            }
        }
        (scheme, host, port, path, original_url.to_string())
    }

    fn find_mock_rule(&self, url: &str, method: &str) -> Option<proxy_model::MockRule> {
        self.rules
            .read()
            .mocks
            .iter()
            .find(|r| r.matches(url, method))
            .cloned()
    }

    fn matches_breakpoint(
        &self,
        host: &str,
        path: &str,
        method: &str,
        phase: BreakpointPhase,
    ) -> bool {
        self.rules
            .read()
            .breakpoints
            .iter()
            .any(|b| b.matches(host, path, method, phase))
    }

    async fn wait_breakpoint(&self, flow_id: &str, phase: BreakpointPhase) -> BreakpointResolution {
        let (tx, mut rx) = oneshot::channel();
        self.paused.lock().insert(flow_id.to_string(), tx);
        let _ = self.events.send(ProxyEvent::FlowPaused {
            id: flow_id.to_string(),
            phase,
        });
        let mailbox_path = self
            .store
            .data_dir()
            .join("bp_resolve")
            .join(format!("{flow_id}.json"));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let mut poll = tokio::time::interval(Duration::from_millis(150));
        loop {
            tokio::select! {
                res = &mut rx => {
                    let _ = std::fs::remove_file(&mailbox_path);
                    return res.unwrap_or(BreakpointResolution::Continue);
                }
                _ = poll.tick() => {
                    if let Ok(raw) = std::fs::read_to_string(&mailbox_path) {
                        let _ = std::fs::remove_file(&mailbox_path);
                        self.paused.lock().remove(flow_id);
                        if let Ok(resolved) = serde_json::from_str::<BreakpointResolution>(&raw) {
                            return resolved;
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    self.paused.lock().remove(flow_id);
                    let _ = std::fs::remove_file(&mailbox_path);
                    return BreakpointResolution::Continue;
                }
            }
        }
    }
}

#[derive(Clone)]
struct MitmTarget {
    scheme: String,
    host: String,
    port: u16,
}

fn resolve_target(
    req: &Request<Incoming>,
    mitm: Option<&MitmTarget>,
) -> Result<(String, String, u16, String), String> {
    if let Some(t) = mitm {
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        return Ok((t.scheme.clone(), t.host.clone(), t.port, pq));
    }

    let uri = req.uri();
    if let Some(auth) = uri.authority() {
        let scheme = uri.scheme_str().unwrap_or("http").to_string();
        let host = auth.host().to_string();
        let port = auth
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        return Ok((scheme, host, port, pq));
    }

    if let Some(host_hdr) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        let (host, port) = parse_host_port(host_hdr, 80);
        let pq = uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        return Ok(("http".into(), host, port, pq));
    }

    Err("Request missing host authority".into())
}

fn parse_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = format!("[{}]", &rest[..end]);
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host, port);
        }
        return (authority.to_string(), default_port);
    }
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (authority.to_string(), default_port)
}

fn build_url(scheme: &str, host: &str, port: u16, path_and_query: &str) -> String {
    let default_port = matches!((scheme, port), ("http" | "ws", 80) | ("https" | "wss", 443));
    if default_port {
        format!("{scheme}://{host}{path_and_query}")
    } else {
        format!("{scheme}://{host}:{port}{path_and_query}")
    }
}

fn build_upstream_request(
    method: &str,
    host: &str,
    port: u16,
    path_and_query: &str,
    headers: &[HeaderEntry],
    body: Bytes,
) -> Result<Request<Full<Bytes>>, String> {
    let uri: Uri = path_and_query
        .parse()
        .map_err(|e| format!("invalid path {path_and_query}: {e}"))?;
    let mut builder = Request::builder().method(method).uri(uri);

    let mut has_host = false;
    for h in headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "content-length"
                | "transfer-encoding"
        ) {
            continue;
        }
        if lower == "host" {
            has_host = true;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }
    if !has_host {
        let host_hdr = if port == 80 || port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        builder = builder.header(http::header::HOST, host_hdr);
    }
    builder
        .body(Full::new(body))
        .map_err(|e| format!("failed to build upstream request: {e}"))
}

fn build_response(status: u16, headers: &[HeaderEntry], body: DynBody) -> Response<DynBody> {
    let mut builder = Response::builder().status(status);
    for h in headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "content-length"
        ) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder.body(body).unwrap_or_else(|_| {
        text_response(StatusCode::INTERNAL_SERVER_ERROR, "response build error")
    })
}

fn full_body(bytes: Bytes) -> DynBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn text_response(status: StatusCode, msg: &str) -> Response<DynBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(msg.to_string())))
        .expect("valid text response")
}

fn extract_headers(map: &HeaderMap) -> Vec<HeaderEntry> {
    map.iter()
        .map(|(k, v)| {
            HeaderEntry::new(
                k.as_str().to_string(),
                v.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect()
}

fn find_header<'a>(headers: &'a [HeaderEntry], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn ws_msg_to_frame(index: u64, direction: FrameDirection, m: &WsMessage) -> StreamFrame {
    use base64::Engine;
    let ts_ms = Utc::now().timestamp_millis();
    match m {
        WsMessage::Text(t) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "TEXT".into(),
            size: t.len(),
            payload_text: Some(t.to_string()),
            payload_b64: None,
        },
        WsMessage::Binary(b) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "BIN".into(),
            size: b.len(),
            payload_text: None,
            payload_b64: Some(base64::engine::general_purpose::STANDARD.encode(b)),
        },
        WsMessage::Ping(b) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "PING".into(),
            size: b.len(),
            payload_text: None,
            payload_b64: None,
        },
        WsMessage::Pong(b) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "PONG".into(),
            size: b.len(),
            payload_text: None,
            payload_b64: None,
        },
        WsMessage::Close(_) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "CLOSE".into(),
            size: 0,
            payload_text: Some("close".into()),
            payload_b64: None,
        },
        WsMessage::Frame(_) => StreamFrame {
            index,
            ts_ms,
            direction,
            opcode: "RAW".into(),
            size: 0,
            payload_text: None,
            payload_b64: None,
        },
    }
}

fn compute_ws_accept(key: &str) -> String {
    // RFC 6455 Sec-WebSocket-Accept uses SHA-1 of key + GUID.
    // Implemented directly in 30 lines of safe Rust to avoid extra crypto crate overhead.
    use base64::Engine;
    let input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_rfc6455(input.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn sha1_rfc6455(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_model::{BreakpointMatchPhase, BreakpointRule, MockRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn end_to_end_http_mitm_mock_and_breakpoint_flow() {
        // 1) Spin up a real local upstream HTTP server returning JSON
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = up_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"ok":true,"from":"upstream"}"#)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // 2) Start Rustbat ProxyEngine on ephemeral port
        let ca = CertificateAuthority::generate_ephemeral().unwrap();
        let store = FlowStore::open_in_memory().unwrap();
        let cfg = ProxyConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let engine = ProxyEngine::new(cfg, ca, Arc::clone(&store));
        let handle = engine.start().await.unwrap();

        // 3) Send HTTP request through proxy
        let mut sock = TcpStream::connect(handle.local_addr).await.unwrap();
        let req_raw = format!(
            "GET http://{up_addr}/api/health HTTP/1.1\r\nHost: {up_addr}\r\nAuthorization: Bearer sk-test-1234567890abcdef\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(req_raw.as_bytes()).await.unwrap();
        let mut resp = String::new();
        sock.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"), "unexpected resp: {resp}");
        assert!(resp.contains(r#""from":"upstream""#));

        let flows = store.list_flows(None, None, 10, 0).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].status, Some(200));

        // 4) Test Mock rule interception
        let mut rules = handle.engine.rules.read().clone();
        rules.mocks.push(MockRule {
            id: "m1".into(),
            enabled: true,
            name: "mock-health".into(),
            match_glob: "*/api/mocked".into(),
            method: Some("GET".into()),
            status: 201,
            headers: vec![HeaderEntry::new("content-type", "application/json")],
            body: Some(r#"{"mocked":true}"#.into()),
            local_file: None,
            delay_ms: 0,
        });
        // Also test Breakpoint mutation
        rules.breakpoints.push(BreakpointRule::new(
            "127.0.0.1",
            "/api/bp",
            Some("GET".into()),
            BreakpointMatchPhase::Response,
        ));
        handle.engine.update_rules(rules).unwrap();

        let mut sock2 = TcpStream::connect(handle.local_addr).await.unwrap();
        sock2
            .write_all(
                format!("GET http://{up_addr}/api/mocked HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp2 = String::new();
        sock2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.contains("201 Created"));
        assert!(resp2.contains(r#""mocked":true"#));

        // 5) Trigger breakpoint and resolve with mutation
        let mut rx = handle.engine.subscribe();
        let proxy_addr = handle.local_addr;
        let bp_client = tokio::spawn(async move {
            let mut s = TcpStream::connect(proxy_addr).await.unwrap();
            s.write_all(
                format!("GET http://{up_addr}/api/bp HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        });

        let paused_id = loop {
            if let Ok(ProxyEvent::FlowPaused { id, .. }) = rx.recv().await {
                break id;
            }
        };
        handle
            .engine
            .resolve_breakpoint(
                &paused_id,
                BreakpointResolution::Mutate {
                    status: Some(418),
                    headers: None,
                    body: Some(r#"{"mutated":"by_breakpoint"}"#.into()),
                },
            )
            .unwrap();

        let bp_resp = bp_client.await.unwrap();
        assert!(bp_resp.contains("418"));
        assert!(bp_resp.contains("by_breakpoint"));

        handle.stop();
    }

    #[tokio::test]
    async fn end_to_end_https_tls_mitm_and_streaming_sse_llm_tap() {
        // 1) Spin up a real local TLS upstream server serving Anthropic-style SSE chunks
        let up_ca = CertificateAuthority::generate_ephemeral().unwrap();
        let up_cfg = up_ca
            .server_config_for_host("127.0.0.1".into(), false)
            .unwrap();
        let up_acceptor = TlsAcceptor::from(up_cfg);

        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = up_listener.accept().await {
                let acc = up_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(stream).await else {
                        return;
                    };
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        let sse = concat!(
                            "event: message_start\n",
                            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":50}}}\n\n",
                            "event: content_block_delta\n",
                            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello from TLS MITM!\"}}\n\n",
                            "event: message_delta\n",
                            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":12}}\n\n",
                        );
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(sse)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        // 2) Start Rustbat ProxyEngine trusting the test upstream CA
        let mitm_ca = CertificateAuthority::generate_ephemeral().unwrap();
        let store = FlowStore::open_in_memory().unwrap();
        let upstream = UpstreamClient::with_extra_root_ca(up_ca.ca_der().clone());
        let engine = ProxyEngine::with_upstream(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                enable_h2: false,
                ..Default::default()
            },
            Arc::clone(&mitm_ca),
            Arc::clone(&store),
            upstream,
        );
        let handle = engine.start().await.unwrap();

        // 3) Perform real HTTP CONNECT + TLS handshake trusting Rustbat's MITM CA
        let mut sock = TcpStream::connect(handle.local_addr).await.unwrap();
        sock.write_all(format!("CONNECT {up_addr} HTTP/1.1\r\nHost: {up_addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut hdr = [0u8; 256];
        let n = sock.read(&mut hdr).await.unwrap();
        assert!(
            std::str::from_utf8(&hdr[..n]).unwrap().contains("200"),
            "CONNECT failed"
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(mitm_ca.ca_der().clone()).unwrap();
        #[allow(deprecated)]
        let client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let server_name = rustls_pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let mut tls_stream = connector.connect(server_name, sock).await.unwrap();

        let body = r#"{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        let req_raw = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: {up_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tls_stream.write_all(req_raw.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tls_stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("Hello from TLS MITM!"), "got: {resp}");

        // Allow async tap collector to flush SQLite write
        tokio::time::sleep(Duration::from_millis(80)).await;
        let flows = store.list_flows(Some("proto:llm"), None, 10, 0).unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].protocol, Protocol::Llm);
        let llm = flows[0].llm.as_ref().expect("expected parsed LLM summary");
        assert_eq!(llm.input_tokens, Some(50));
        assert_eq!(llm.output_tokens, Some(12));

        handle.stop();
    }
}
