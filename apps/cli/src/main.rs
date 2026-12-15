#![forbid(unsafe_code)]

mod mcp;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use net_win32::{
    default_sentinel_path, disable_system_proxy, enable_system_proxy, install_root_ca_current_user,
    is_root_ca_installed, launch_proxied_terminal, recover_stale_sentinel, run_watchdog_until_exit,
    spawn_watchdog, uninstall_root_ca_current_user,
};
use proxy_ca::CertificateAuthority;
use proxy_core::{ProxyConfig, ProxyEngine};
use proxy_decode::{SnippetFormat, export_har, export_snippet};
use proxy_model::{ProxyEvent, RedactionConfig};
use proxy_store::{DEFAULT_PREVIEW_LIMIT, FlowStore};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "rustbat",
    version,
    about = "Rustbat — Pure-Rust MITM HTTP/gRPC/WebSocket/SSE & AI Traffic Studio (CLI + 14-Tool MCP)"
)]
struct Cli {
    /// Internal watchdog mode: wait for parent PID to exit and restore Windows system proxy.
    #[arg(long, hide = true)]
    watchdog_pid: Option<u32>,

    /// Sentinel file path for internal watchdog mode.
    #[arg(long, hide = true)]
    sentinel: Option<PathBuf>,

    /// Override data directory (default: %LOCALAPPDATA%\Rustbat).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the local MITM proxy server and capture live traffic.
    Start {
        #[arg(short, long, default_value = "127.0.0.1:8888")]
        listen: SocketAddr,
        /// Automatically set Windows system proxy (with crash-proof watchdog) and restore on exit.
        #[arg(long)]
        system_proxy: bool,
        /// Disable HTTP/2 ALPN downstream.
        #[arg(long)]
        no_h2: bool,
        /// Print each completed flow as JSON lines.
        #[arg(long)]
        json: bool,
    },
    /// List captured flows from the local SQLite store.
    List {
        #[arg(short, long)]
        query: Option<String>,
        #[arg(short, long, default_value_t = 40)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a single captured flow by ID (redacted by default).
    Inspect {
        flow_id: String,
        #[arg(long)]
        include_secrets: bool,
        #[arg(long)]
        json: bool,
    },
    /// Export a flow as cURL/fetch/httpx/reqwest or export recent flows as HAR 1.2.
    Export {
        #[arg(long, value_enum, default_value_t = ExportKind::Curl)]
        format: ExportKind,
        /// Flow ID (required for snippet formats; optional for HAR).
        flow_id: Option<String>,
        #[arg(long)]
        include_secrets: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Manage the local Rustbat Root CA (zero-UAC CurrentUser store on Windows).
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Immediately restore Windows system proxy settings from sentinel (or disable proxy).
    ResetProxy,
    /// Open a pre-configured PowerShell terminal with proxy + CA env vars for Node/Python/curl.
    Terminal {
        #[arg(short, long, default_value_t = 8888)]
        port: u16,
    },
    /// Wrap any local stdio MCP server to capture its live JSON-RPC calls into Rustbat.
    McpWrap {
        /// Label shown in Rustbat's Host column (defaults to wrapped executable name).
        #[arg(long)]
        name: Option<String>,
        /// Target MCP server command and arguments (after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Run the hardened 14-tool stdio JSON-RPC 2.0 MCP server (redacted & read-only by default).
    Mcp {
        /// Allow active replay tool (`replay_flow`).
        #[arg(long)]
        allow_replay: bool,
        /// Allow active breakpoint & mock rule mutation tools.
        #[arg(long)]
        allow_rules: bool,
        /// Disable default secret redaction in MCP responses (use with care).
        #[arg(long)]
        include_secrets: bool,
    },
}

#[derive(Subcommand)]
enum CaAction {
    /// Show Root CA path, SHA-256 fingerprint, and Windows CurrentUser trust status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install Root CA into Windows CurrentUser ROOT store (zero UAC admin required).
    Install,
    /// Remove Root CA from Windows CurrentUser ROOT store.
    Uninstall,
}

#[derive(ValueEnum, Clone, Copy)]
enum ExportKind {
    Curl,
    Fetch,
    Python,
    Rust,
    Har,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Handle hidden out-of-process watchdog before starting Tokio.
    if let Some(pid) = cli.watchdog_pid {
        let sentinel = cli.sentinel.unwrap_or_else(default_sentinel_path);
        let _ = run_watchdog_until_exit(pid, &sentinel);
        return ExitCode::SUCCESS;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("rustbat error: failed to initialize runtime: {e}");
            return ExitCode::from(1);
        }
    };

    if let Err(err) = rt.block_on(run(cli)) {
        eprintln!("rustbat error: {err:#}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn run(cli: Cli) -> Result<()> {
    let data_dir = cli.data_dir.unwrap_or_else(FlowStore::default_data_dir);
    let ca_dir = data_dir.join("ca");
    let sentinel = data_dir.join("proxy_sentinel.json");

    let Some(cmd) = cli.command else {
        bail!("no subcommand provided; run `rustbat --help`");
    };

    match cmd {
        Commands::Start {
            listen,
            system_proxy,
            no_h2,
            json,
        } => {
            let _ = recover_stale_sentinel(&sentinel);
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let store = FlowStore::open(&data_dir)?;
            let engine = ProxyEngine::new(
                ProxyConfig {
                    listen_addr: listen,
                    enable_h2: !no_h2,
                    ..Default::default()
                },
                Arc::clone(&ca),
                Arc::clone(&store),
            );
            let handle = engine.start().await?;
            let port = handle.local_addr.port();

            if system_proxy {
                enable_system_proxy(port, &sentinel)?;
                if let Ok(exe) = std::env::current_exe() {
                    let _ = spawn_watchdog(&exe, &sentinel);
                }
            }

            if !json {
                eprintln!(
                    "Rustbat proxy listening on http://{} (CA: {}, system_proxy: {})",
                    handle.local_addr,
                    ca.ca_pem_path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "memory".into()),
                    system_proxy
                );
            }

            let mut rx = handle.engine.subscribe();
            let printer = tokio::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    if let ProxyEvent::FlowCompleted { summary } = ev {
                        if json {
                            if let Ok(line) = serde_json::to_string(&summary) {
                                println!("{line}");
                            }
                        } else {
                            let st = summary
                                .status
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "ERR".into());
                            let dur = summary
                                .duration_ms
                                .map(|d| format!("{d:.0}ms"))
                                .unwrap_or_else(|| "-".into());
                            let proc_name = summary
                                .process
                                .as_ref()
                                .map(|p| p.name.as_str())
                                .unwrap_or("-");
                            println!(
                                "#{:<5} {:<6} {:<4} {:<4} {:>7} {:<16} {}",
                                summary.seq,
                                summary.method,
                                st,
                                summary.protocol.as_badge(),
                                dur,
                                proc_name,
                                summary.url
                            );
                        }
                    }
                }
            });

            tokio::signal::ctrl_c().await?;
            printer.abort();
            handle.stop();
            if system_proxy {
                let _ = disable_system_proxy(&sentinel);
            }
            Ok(())
        }
        Commands::List { query, limit, json } => {
            let store = FlowStore::open(&data_dir)?;
            let flows = store.list_flows(query.as_deref(), None, limit, 0)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&flows)?);
            } else {
                for f in flows {
                    let st = f
                        .status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "ERR".into());
                    let dur = f
                        .duration_ms
                        .map(|d| format!("{d:.0}ms"))
                        .unwrap_or_else(|| "-".into());
                    println!(
                        "{}  #{:<5} {:<6} {:<4} {:<4} {:>7}  {}",
                        &f.id[..8],
                        f.seq,
                        f.method,
                        st,
                        f.protocol.as_badge(),
                        dur,
                        f.url
                    );
                }
            }
            Ok(())
        }
        Commands::Inspect {
            flow_id,
            include_secrets,
            json,
        } => {
            let store = FlowStore::open(&data_dir)?;
            let cfg = RedactionConfig {
                enabled: !include_secrets,
            };
            let detail = store
                .get_flow_detail(&flow_id, &cfg, DEFAULT_PREVIEW_LIMIT)?
                .with_context(|| format!("flow {flow_id} not found"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
            } else {
                println!(
                    "{} {} ({}) — {} — {}ms",
                    detail.summary.method,
                    detail.summary.url,
                    detail.http_version,
                    detail
                        .summary
                        .status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "ERR".into()),
                    detail.summary.duration_ms.unwrap_or(0.0)
                );
                println!("\n--- Request Headers ---");
                for h in &detail.req_headers {
                    println!("{}: {}", h.name, h.value);
                }
                if let Some(b) = &detail.req_body_text {
                    println!("\n--- Request Body ---\n{b}");
                }
                println!("\n--- Response Headers ---");
                for h in &detail.res_headers {
                    println!("{}: {}", h.name, h.value);
                }
                if let Some(b) = &detail.res_body_text {
                    println!("\n--- Response Body ---\n{b}");
                }
            }
            Ok(())
        }
        Commands::Export {
            format,
            flow_id,
            include_secrets,
            out,
        } => {
            let store = FlowStore::open(&data_dir)?;
            let output_text = match format {
                ExportKind::Har => {
                    let raw_cfg = RedactionConfig { enabled: false };
                    let summaries = store.list_flows(None, None, 200, 0)?;
                    let mut details = Vec::new();
                    for s in summaries {
                        if let Ok(Some(d)) = store.get_flow_detail(&s.id, &raw_cfg, 256 * 1024) {
                            details.push(d);
                        }
                    }
                    serde_json::to_string_pretty(&export_har(&details, include_secrets))?
                }
                other => {
                    let id = flow_id.context("flow_id is required for snippet export")?;
                    let detail = store
                        .get_flow_detail(
                            &id,
                            &RedactionConfig { enabled: false },
                            DEFAULT_PREVIEW_LIMIT,
                        )?
                        .with_context(|| format!("flow {id} not found"))?;
                    let fmt = match other {
                        ExportKind::Curl => SnippetFormat::Curl,
                        ExportKind::Fetch => SnippetFormat::Fetch,
                        ExportKind::Python => SnippetFormat::PythonHttpx,
                        ExportKind::Rust => SnippetFormat::RustReqwest,
                        ExportKind::Har => unreachable!(),
                    };
                    export_snippet(&detail, fmt, include_secrets)
                }
            };

            if let Some(path) = out {
                let tmp = path.with_extension("tmp");
                std::fs::write(&tmp, &output_text)?;
                std::fs::rename(&tmp, &path)?;
            } else {
                println!("{output_text}");
            }
            Ok(())
        }
        Commands::Ca { action } => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            match action {
                CaAction::Status { json } => {
                    let trusted = is_root_ca_installed(ca.ca_der().as_ref()).unwrap_or(false);
                    let info = serde_json::json!({
                        "pem_path": ca.ca_pem_path(),
                        "sha256": ca.sha256_fingerprint(),
                        "trusted_current_user": trusted,
                    });
                    if json {
                        println!("{}", serde_json::to_string_pretty(&info)?);
                    } else {
                        println!(
                            "CA Path:    {}\nSHA-256:    {}\nTrusted:    {}",
                            ca.ca_pem_path()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "-".into()),
                            ca.sha256_fingerprint(),
                            trusted
                        );
                    }
                }
                CaAction::Install => {
                    install_root_ca_current_user(ca.ca_der().as_ref())?;
                    println!(
                        "Installed Rustbat Root CA into CurrentUser ROOT store (SHA-256: {}).",
                        ca.sha256_fingerprint()
                    );
                }
                CaAction::Uninstall => {
                    let removed = uninstall_root_ca_current_user(ca.ca_der().as_ref())?;
                    println!("Removed Rustbat Root CA from CurrentUser ROOT store: {removed}");
                }
            }
            Ok(())
        }
        Commands::ResetProxy => {
            disable_system_proxy(&sentinel)?;
            println!("Windows system proxy restored cleanly.");
            Ok(())
        }
        Commands::Terminal { port } => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let pem = ca.ca_pem_path().context("CA PEM path missing")?;
            launch_proxied_terminal(port, pem)?;
            Ok(())
        }
        Commands::McpWrap { name, command } => {
            let store = FlowStore::open(&data_dir)?;
            run_mcp_stdio_wrapper(store, name, command).await
        }
        Commands::Mcp {
            allow_replay,
            allow_rules,
            include_secrets,
        } => {
            let ca = CertificateAuthority::load_or_create(&ca_dir)?;
            let store = FlowStore::open(&data_dir)?;
            let engine = ProxyEngine::new(ProxyConfig::default(), ca, Arc::clone(&store));
            mcp::run_stdio_mcp(
                engine,
                mcp::McpPolicy {
                    allow_replay,
                    allow_rules,
                    redaction: RedactionConfig {
                        enabled: !include_secrets,
                    },
                },
            )
            .await
        }
    }
}

/// Transparently proxy a child stdio MCP server while recording every JSON-RPC 2.0
/// request/response pair into Rustbat's local SQLite store with measured latency.
async fn run_mcp_stdio_wrapper(
    store: Arc<FlowStore>,
    name: Option<String>,
    command: Vec<String>,
) -> Result<()> {
    use chrono::Utc;
    use serde_json::Value;
    use std::collections::HashMap;
    use std::process::Stdio;
    use std::sync::Mutex;
    use std::time::Instant;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let program = command.first().context("missing MCP command")?.clone();
    let label = name.unwrap_or_else(|| {
        std::path::Path::new(&program)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| program.clone())
    });

    let mut child = tokio::process::Command::new(&program)
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn wrapped MCP server `{program}`"))?;

    let child_pid = child.id().unwrap_or(0);
    let mut child_stdin = child.stdin.take().context("child stdin missing")?;
    let child_stdout = child.stdout.take().context("child stdout missing")?;

    struct PendingMcpCall {
        started: Instant,
        started_at_ms: i64,
        path: String,
        req_body: String,
    }

    let pending: Arc<Mutex<HashMap<String, PendingMcpCall>>> = Arc::new(Mutex::new(HashMap::new()));

    // Task 1: parent stdin -> child stdin (capture JSON-RPC requests)
    let pending_in = Arc::clone(&pending);
    let store_in = Arc::clone(&store);
    let label_in = label.clone();
    let in_task = tokio::spawn(async move {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            let trimmed = line.trim();
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let method = val
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("notification")
                    .to_string();
                let tool = val
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .map(|t| format!("/mcp/{method}/{t}"))
                    .unwrap_or_else(|| format!("/mcp/{method}"));
                if let Some(id_val) = val.get("id") {
                    if let Ok(mut map) = pending_in.lock() {
                        map.insert(
                            id_val.to_string(),
                            PendingMcpCall {
                                started: Instant::now(),
                                started_at_ms: Utc::now().timestamp_millis(),
                                path: tool,
                                req_body: trimmed.to_string(),
                            },
                        );
                    }
                } else {
                    record_mcp_flow(
                        &store_in,
                        &label_in,
                        child_pid,
                        &tool,
                        Utc::now().timestamp_millis(),
                        0.0,
                        trimmed,
                        "",
                        Some(204),
                    );
                }
            }
            if child_stdin.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            let _ = child_stdin.flush().await;
            line.clear();
        }
    });

    // Task 2: child stdout -> parent stdout (correlate responses and persist)
    let mut stdout = tokio::io::stdout();
    let mut out_reader = BufReader::new(child_stdout);
    let mut out_line = String::new();
    while out_reader.read_line(&mut out_line).await.unwrap_or(0) > 0 {
        let trimmed = out_line.trim();
        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
            && let Some(id_val) = val.get("id")
        {
            let matched = pending
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&id_val.to_string()));
            if let Some(call) = matched {
                let dur = (call.started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                let status = if val.get("error").is_some()
                    || val.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
                {
                    500
                } else {
                    200
                };
                record_mcp_flow(
                    &store,
                    &label,
                    child_pid,
                    &call.path,
                    call.started_at_ms,
                    dur,
                    &call.req_body,
                    trimmed,
                    Some(status),
                );
            }
        }
        stdout.write_all(out_line.as_bytes()).await?;
        stdout.flush().await?;
        out_line.clear();
    }

    in_task.abort();
    let _ = child.wait().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_mcp_flow(
    store: &FlowStore,
    host_label: &str,
    pid: u32,
    path: &str,
    started_at_ms: i64,
    dur_ms: f64,
    req_body: &str,
    res_body: &str,
    status: Option<u16>,
) {
    use proxy_model::{
        FlowDetail, FlowState, FlowSummary, HeaderEntry, ProcessInfo, Protocol, TimingBreakdown,
    };

    let summary = FlowSummary {
        id: FlowDetail::new_id(),
        seq: store.next_seq(),
        started_at_ms,
        method: "RPC".into(),
        scheme: "stdio".into(),
        host: host_label.to_string(),
        path: path.to_string(),
        url: format!("stdio://{host_label}{path}"),
        status,
        protocol: Protocol::Mcp,
        state: if status.is_some_and(|s| s >= 400) {
            FlowState::Error
        } else {
            FlowState::Completed
        },
        paused_phase: None,
        req_bytes: req_body.len() as u64,
        res_bytes: res_body.len() as u64,
        duration_ms: Some(dur_ms),
        dns_ms: None,
        tcp_ms: None,
        tls_ms: None,
        ttfb_ms: Some(dur_ms),
        content_type: Some("application/json-rpc".into()),
        process: Some(ProcessInfo {
            pid,
            name: host_label.to_string(),
            exe_path: None,
        }),
        llm: None,
        graphql_op: None,
        error: None,
        tls_pinning_suspected: false,
        mocked: false,
        replayed: false,
    };
    let detail = FlowDetail {
        summary,
        http_version: "MCP/stdio".into(),
        timing: TimingBreakdown {
            started_at_ms,
            ttfb_ms: Some(dur_ms),
            total_ms: Some(dur_ms),
            ..Default::default()
        },
        req_headers: vec![HeaderEntry::new("x-transport", "stdio-jsonrpc-2.0")],
        res_headers: vec![HeaderEntry::new("content-type", "application/json")],
        req_body_text: Some(req_body.to_string()),
        req_body_b64: None,
        req_body_size: req_body.len() as u64,
        req_body_truncated: false,
        res_body_text: (!res_body.is_empty()).then(|| res_body.to_string()),
        res_body_b64: None,
        res_body_size: res_body.len() as u64,
        res_body_truncated: false,
        req_sha256: None,
        res_sha256: None,
        stream_frames_count: 0,
        grpc_status: None,
        grpc_message: None,
        notes: Some("Captured via `rustbat mcp-wrap` stdio proxy".into()),
    };
    let _ = store.upsert_flow(
        &detail,
        Some(req_body.as_bytes()),
        Some(res_body.as_bytes()),
    );
}
