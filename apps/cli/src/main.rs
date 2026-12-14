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
                    let cfg = RedactionConfig {
                        enabled: !include_secrets,
                    };
                    let summaries = store.list_flows(None, None, 200, 0)?;
                    let mut details = Vec::new();
                    for s in summaries {
                        if let Ok(Some(d)) = store.get_flow_detail(&s.id, &cfg, 256 * 1024) {
                            details.push(d);
                        }
                    }
                    serde_json::to_string_pretty(&export_har(&details, include_secrets))?
                }
                other => {
                    let id = flow_id.context("flow_id is required for snippet export")?;
                    let detail = store
                        .get_flow_detail(&id, &RedactionConfig { enabled: false }, DEFAULT_PREVIEW_LIMIT)?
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
