#![forbid(unsafe_code)]

use net_win32::{
    disable_system_proxy, enable_system_proxy, install_root_ca_current_user, is_root_ca_installed,
    launch_proxied_terminal, recover_stale_sentinel, spawn_watchdog,
    uninstall_root_ca_current_user,
};
use parking_lot::Mutex;
use proxy_ca::CertificateAuthority;
use proxy_core::{ProxyConfig, ProxyEngine, ProxyHandle, ReplayRequest};
use proxy_decode::{
    SnippetFormat, decode_grpc_frames, decode_protobuf_wire, decompress_body, export_har,
    export_snippet, import_har, parse_graphql, parse_llm_turn, parse_mcp_call,
};
use proxy_model::{
    BreakpointResolution, FlowDetail, FlowSummary, HeaderEntry, RedactionConfig, RuleSet, SslMode,
    StreamFrame, ThrottleConfig, ThrottlePreset,
};
use proxy_store::{DEFAULT_PREVIEW_LIMIT, FlowStore};
use serde::Serialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State, Theme, WindowEvent};

struct AppState {
    engine: Arc<ProxyEngine>,
    handle: Mutex<Option<ProxyHandle>>,
    sentinel_path: PathBuf,
    system_proxy_enabled: AtomicBool,
    listen_port: Mutex<u16>,
}

#[derive(Debug, Clone, Serialize)]
struct StatusResponse {
    listening: bool,
    port: u16,
    system_proxy: bool,
    ca_trusted: bool,
    ca_sha256: String,
    ca_pem_path: String,
    flow_count: u64,
    paused_flows: Vec<String>,
    redaction_enabled: bool,
}

impl AppState {
    fn status(&self) -> StatusResponse {
        let ca_trusted = is_root_ca_installed(self.engine.ca.ca_der().as_ref()).unwrap_or(false);
        StatusResponse {
            listening: self.engine.is_listening(),
            port: *self.listen_port.lock(),
            system_proxy: self.system_proxy_enabled.load(Ordering::SeqCst),
            ca_trusted,
            ca_sha256: self.engine.ca.sha256_fingerprint().to_string(),
            ca_pem_path: self
                .engine
                .ca
                .ca_pem_path()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            flow_count: self.engine.store.flow_count().unwrap_or(0),
            paused_flows: self.engine.paused_flow_ids(),
            redaction_enabled: true,
        }
    }

    fn restore_proxy_if_active(&self) {
        if self.system_proxy_enabled.swap(false, Ordering::SeqCst) {
            let _ = disable_system_proxy(&self.sentinel_path);
        }
    }
}

#[tauri::command]
fn cmd_get_status(state: State<'_, Arc<AppState>>) -> StatusResponse {
    state.status()
}

#[tauri::command]
async fn cmd_toggle_proxy(
    state: State<'_, Arc<AppState>>,
    port: u16,
) -> Result<StatusResponse, String> {
    let existing = state.handle.lock().take();
    if let Some(h) = existing {
        h.stop();
        state.restore_proxy_if_active();
        // Give the listener task a moment to drop the socket & clear listening flag.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        return Ok(state.status());
    }

    let addr: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(|e| format!("invalid port: {e}"))?;
    let h = Arc::clone(&state.engine)
        .start_on(addr)
        .await
        .map_err(|e| e.to_string())?;
    *state.listen_port.lock() = h.local_addr.port();
    *state.handle.lock() = Some(h);
    Ok(state.status())
}

#[tauri::command]
fn cmd_toggle_system_proxy(
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> Result<StatusResponse, String> {
    if enable {
        let port = *state.listen_port.lock();
        enable_system_proxy(port, &state.sentinel_path).map_err(|e| e.to_string())?;
        state.system_proxy_enabled.store(true, Ordering::SeqCst);
        // Arm self-contained out-of-process watchdog (works even for standalone Portable exe).
        if let Ok(cur_exe) = std::env::current_exe() {
            let _ = spawn_watchdog(&cur_exe, &state.sentinel_path);
        }
    } else {
        disable_system_proxy(&state.sentinel_path).map_err(|e| e.to_string())?;
        state.system_proxy_enabled.store(false, Ordering::SeqCst);
    }
    Ok(state.status())
}

#[tauri::command]
fn cmd_install_ca(state: State<'_, Arc<AppState>>) -> Result<StatusResponse, String> {
    install_root_ca_current_user(state.engine.ca.ca_der().as_ref()).map_err(|e| e.to_string())?;
    Ok(state.status())
}

#[tauri::command]
fn cmd_uninstall_ca(state: State<'_, Arc<AppState>>) -> Result<StatusResponse, String> {
    uninstall_root_ca_current_user(state.engine.ca.ca_der().as_ref()).map_err(|e| e.to_string())?;
    Ok(state.status())
}

#[tauri::command]
fn cmd_launch_terminal(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let port = *state.listen_port.lock();
    let pem = state
        .engine
        .ca
        .ca_pem_path()
        .ok_or_else(|| "Root CA path unavailable".to_string())?;
    launch_proxied_terminal(port, pem).map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_list_flows(
    state: State<'_, Arc<AppState>>,
    query: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<FlowSummary>, String> {
    state
        .engine
        .store
        .list_flows(query.as_deref(), None, limit.unwrap_or(1000).min(5000), 0)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_get_flow_detail(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    include_secrets: bool,
) -> Result<Option<FlowDetail>, String> {
    state
        .engine
        .store
        .get_flow_detail(
            &flow_id,
            &RedactionConfig {
                enabled: !include_secrets,
            },
            DEFAULT_PREVIEW_LIMIT,
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_get_ai_inspection(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    include_secrets: Option<bool>,
) -> Result<Option<Value>, String> {
    let redaction = RedactionConfig {
        enabled: !include_secrets.unwrap_or(false),
    };
    let Some(detail) = state
        .engine
        .store
        .get_flow_detail(&flow_id, &redaction, 512 * 1024)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    if let Some(turn) = parse_llm_turn(
        &detail.summary.host,
        &detail.summary.path,
        detail.req_body_text.as_deref(),
        detail.res_body_text.as_deref(),
        detail.timing.ttft_ms,
        detail.summary.duration_ms,
    ) {
        return Ok(Some(json!({ "kind": "llm", "turn": turn })));
    }
    if let Some(call) = parse_mcp_call(
        detail.req_body_text.as_deref(),
        detail.res_body_text.as_deref(),
    ) {
        return Ok(Some(json!({ "kind": "mcp", "call": call })));
    }
    Ok(None)
}

#[tauri::command]
fn cmd_get_stream_frames(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    offset: usize,
    limit: usize,
) -> Result<Vec<StreamFrame>, String> {
    state
        .engine
        .store
        .list_stream_frames(&flow_id, offset, limit.min(1000))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_decode_protobuf(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    side: String,
) -> Result<Option<Value>, String> {
    let Some((raw, enc)) = state
        .engine
        .store
        .get_raw_body(&flow_id, &side)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let decoded = decompress_body(&raw, enc.as_deref()).unwrap_or(raw);
    let grpc = decode_grpc_frames(&decoded, enc.as_deref());
    if !grpc.is_empty() {
        return Ok(Some(json!({ "format": "grpc", "frames": grpc })));
    }
    if let Some(fields) = decode_protobuf_wire(&decoded, 0)
        && !fields.is_empty()
    {
        return Ok(Some(json!({ "format": "protobuf", "fields": fields })));
    }
    Ok(None)
}

#[tauri::command]
fn cmd_export_snippet(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    format: String,
    include_secrets: bool,
) -> Result<String, String> {
    let fmt = SnippetFormat::parse(&format).ok_or_else(|| "unsupported format".to_string())?;
    let detail = state
        .engine
        .store
        .get_flow_detail(
            &flow_id,
            &RedactionConfig { enabled: false },
            DEFAULT_PREVIEW_LIMIT,
        )
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("flow {flow_id} not found"))?;
    Ok(export_snippet(&detail, fmt, include_secrets))
}

#[tauri::command]
async fn cmd_replay_flow(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    method: Option<String>,
    url: Option<String>,
    set_headers: Vec<HeaderEntry>,
    body_override: Option<String>,
) -> Result<FlowSummary, String> {
    state
        .engine
        .replay_flow(
            &flow_id,
            ReplayRequest {
                method,
                url,
                set_headers,
                body_override,
            },
        )
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_resolve_breakpoint(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    decision: String,
    status: Option<u16>,
    body: Option<String>,
) -> Result<(), String> {
    let res = match decision.as_str() {
        "continue" => BreakpointResolution::Continue,
        "abort" => BreakpointResolution::Abort,
        "mutate" => BreakpointResolution::Mutate {
            status,
            headers: None,
            body,
        },
        other => return Err(format!("unknown decision {other}")),
    };
    state
        .engine
        .resolve_breakpoint(&flow_id, res)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_get_rules(state: State<'_, Arc<AppState>>) -> RuleSet {
    state.engine.rules.read().clone()
}

#[tauri::command]
fn cmd_save_rules(state: State<'_, Arc<AppState>>, rules: RuleSet) -> Result<(), String> {
    state.engine.update_rules(rules).map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_bypass_ssl_host(state: State<'_, Arc<AppState>>, host: String) -> Result<RuleSet, String> {
    let mut rules = state.engine.rules.read().clone();
    match rules.ssl.mode {
        SslMode::Denylist => {
            if !rules
                .ssl
                .denylist
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&host))
            {
                rules.ssl.denylist.push(host);
            }
        }
        SslMode::Allowlist => {
            rules
                .ssl
                .allowlist
                .retain(|h| !h.eq_ignore_ascii_case(&host));
        }
    }
    state
        .engine
        .update_rules(rules.clone())
        .map_err(|e| e.to_string())?;
    Ok(rules)
}

#[tauri::command]
fn cmd_clear_flows(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.engine.store.clear_all().map_err(|e| e.to_string())
}

#[tauri::command]
async fn cmd_send_custom_request(
    state: State<'_, Arc<AppState>>,
    method: String,
    url: String,
    headers: Vec<HeaderEntry>,
    body: String,
) -> Result<FlowSummary, String> {
    state
        .engine
        .send_custom_request(method, url, headers, body)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_get_graphql(
    state: State<'_, Arc<AppState>>,
    flow_id: String,
    include_secrets: Option<bool>,
) -> Result<Option<Value>, String> {
    let redaction = RedactionConfig {
        enabled: !include_secrets.unwrap_or(false),
    };
    let Some(detail) = state
        .engine
        .store
        .get_flow_detail(&flow_id, &redaction, 256 * 1024)
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    Ok(parse_graphql(
        &detail.summary.path,
        detail.req_body_text.as_deref(),
        detail.res_body_text.as_deref(),
    )
    .and_then(|g| serde_json::to_value(g).ok()))
}

#[tauri::command]
fn cmd_set_throttle(
    state: State<'_, Arc<AppState>>,
    preset: ThrottlePreset,
) -> Result<RuleSet, String> {
    let mut rules = state.engine.rules.read().clone();
    rules.throttle = ThrottleConfig::from_preset(preset);
    state
        .engine
        .update_rules(rules.clone())
        .map_err(|e| e.to_string())?;
    Ok(rules)
}

#[tauri::command]
fn cmd_import_har(state: State<'_, Arc<AppState>>, har_json: String) -> Result<usize, String> {
    let base_seq = state.engine.store.next_seq();
    let imported = import_har(&har_json, base_seq)?;
    let count = imported.len();
    for (detail, req_raw, res_raw) in imported {
        let _ = state.engine.store.next_seq();
        state
            .engine
            .store
            .upsert_flow(&detail, Some(&req_raw), Some(&res_raw))
            .map_err(|e| e.to_string())?;
    }
    Ok(count)
}

#[tauri::command]
fn cmd_export_har(
    state: State<'_, Arc<AppState>>,
    include_secrets: bool,
    limit: Option<usize>,
) -> Result<String, String> {
    let raw_cfg = RedactionConfig { enabled: false };
    let summaries = state
        .engine
        .store
        .list_flows(None, None, limit.unwrap_or(200).min(1000), 0)
        .map_err(|e| e.to_string())?;
    let mut details = Vec::with_capacity(summaries.len());
    for s in summaries {
        if let Ok(Some(d)) = state
            .engine
            .store
            .get_flow_detail(&s.id, &raw_cfg, 256 * 1024)
        {
            details.push(d);
        }
    }
    serde_json::to_string_pretty(&export_har(&details, include_secrets)).map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_set_window_theme(window: tauri::Window, dark: bool) -> Result<(), String> {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    window.set_theme(Some(theme)).map_err(|e| e.to_string())
}

pub fn run() {
    let data_dir = FlowStore::default_data_dir();
    let ca_dir = data_dir.join("ca");
    let sentinel_path = data_dir.join("proxy_sentinel.json");
    let _ = recover_stale_sentinel(&sentinel_path);

    let ca = CertificateAuthority::load_or_create(&ca_dir).expect("failed to load/create Root CA");
    let store = FlowStore::open(&data_dir).expect("failed to open flow store");
    let engine = ProxyEngine::new(ProxyConfig::default(), ca, store);

    let app_state = Arc::new(AppState {
        engine: Arc::clone(&engine),
        handle: Mutex::new(None),
        sentinel_path,
        system_proxy_enabled: AtomicBool::new(false),
        listen_port: Mutex::new(8888),
    });

    let state_for_setup = Arc::clone(&app_state);
    let state_for_exit = Arc::clone(&app_state);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .manage(app_state)
        .setup(move |app| {
            // Auto-start local MITM proxy listener on 127.0.0.1:8888 (without enabling system proxy until clicked).
            let st = Arc::clone(&state_for_setup);
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if let Ok(h) = Arc::clone(&st.engine).start().await {
                    *st.listen_port.lock() = h.local_addr.port();
                    *st.handle.lock() = Some(h);
                }
                let mut rx = st.engine.subscribe();
                while let Ok(ev) = rx.recv().await {
                    let _ = app_handle.emit("proxy-event", &ev);
                }
            });

            // System Tray icon with Show / Restore Proxy / Quit.
            let show_item = MenuItem::with_id(app, "show", "Open Rustbat", true, None::<&str>)?;
            let reset_item = MenuItem::with_id(
                app,
                "reset_proxy",
                "Disable System Proxy",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit Rustbat", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &reset_item, &quit_item])?;

            if let Some(icon) = app.default_window_icon().cloned() {
                let _ = TrayIconBuilder::new()
                    .icon(icon)
                    .tooltip("Rustbat — Local MITM Proxy")
                    .menu(&menu)
                    .on_menu_event(|app, ev| match ev.id().as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                        "reset_proxy" => {
                            let st = app.state::<Arc<AppState>>();
                            st.system_proxy_enabled.store(false, Ordering::SeqCst);
                            let _ = disable_system_proxy(&st.sentinel_path);
                            let _ = app.emit(
                                "proxy-event",
                                &proxy_model::ProxyEvent::ProxyStateChanged {
                                    listening: st.engine.is_listening(),
                                    port: *st.listen_port.lock(),
                                    system_proxy: false,
                                },
                            );
                        }
                        "quit" => {
                            let st = app.state::<Arc<AppState>>();
                            st.restore_proxy_if_active();
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                    })
                    .build(app);
            }

            Ok(())
        })
        .on_window_event(move |_window, event| {
            if let WindowEvent::Destroyed = event {
                state_for_exit.restore_proxy_if_active();
            }
        })
        .invoke_handler(tauri::generate_handler![
            cmd_get_status,
            cmd_toggle_proxy,
            cmd_toggle_system_proxy,
            cmd_install_ca,
            cmd_uninstall_ca,
            cmd_launch_terminal,
            cmd_list_flows,
            cmd_get_flow_detail,
            cmd_get_ai_inspection,
            cmd_get_stream_frames,
            cmd_decode_protobuf,
            cmd_export_snippet,
            cmd_replay_flow,
            cmd_resolve_breakpoint,
            cmd_get_rules,
            cmd_save_rules,
            cmd_bypass_ssl_host,
            cmd_clear_flows,
            cmd_send_custom_request,
            cmd_get_graphql,
            cmd_set_throttle,
            cmd_import_har,
            cmd_export_har,
            cmd_set_window_theme,
        ])
        .run(tauri::generate_context!())
        .expect("error running Rustbat desktop");
}
