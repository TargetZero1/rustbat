#![forbid(unsafe_code)]

//! Hardened 14-tool pure-Rust stdio JSON-RPC 2.0 MCP server (`protocolVersion: "2024-11-05"`).
//! - Bounded line reader (`MAX_JSONRPC_LINE_BYTES = 4 MiB`) prevents OOM on malformed frames.
//! - Deterministic secret redaction ON by default (`[REDACTED len=N fp=xxxxxx]`).
//! - Active replay and breakpoint/mock rule mutations are opt-in via CLI flags.

use anyhow::Result;
use proxy_core::{ProxyEngine, ReplayRequest};
use proxy_decode::{
    SnippetFormat, decode_grpc_frames, decode_protobuf_wire, decompress_body, diff_flows,
    export_snippet, parse_llm_turn, parse_mcp_call,
};
use proxy_model::{
    BreakpointMatchPhase, BreakpointResolution, BreakpointRule, HeaderEntry, MockRule,
    RedactionConfig, redact_text,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::sync::Arc;
use uuid::Uuid;

const MAX_JSONRPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_BODY_PREVIEW_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct McpPolicy {
    pub allow_replay: bool,
    pub allow_rules: bool,
    pub redaction: RedactionConfig,
}

pub async fn run_stdio_mcp(engine: Arc<ProxyEngine>, policy: McpPolicy) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = io::BufWriter::new(stdout.lock());

    while let Some(line) = read_bounded_line(&mut reader, MAX_JSONRPC_LINE_BYTES)? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            writeln!(writer, "{err}")?;
            writer.flush()?;
            continue;
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications (no id) must not receive a response.
        let Some(req_id) = id else {
            continue;
        };

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "rustbat-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tool_definitions(&policy) }
            }),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(&engine, &policy, name, &args).await {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                            }]
                        }
                    }),
                    Err(msg) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": msg }]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(writer, "{response}")?;
        writer.flush()?;
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + pos <= limit {
                buf.extend_from_slice(&avail[..pos]);
            } else {
                oversized = true;
            }
            reader.consume(pos + 1);
            break;
        } else {
            if !oversized && buf.len() + avail.len() <= limit {
                buf.extend_from_slice(avail);
            } else {
                oversized = true;
            }
            let n = avail.len();
            reader.consume(n);
        }
    }
    if oversized {
        return Ok(Some(String::new()));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn tool_definitions(policy: &McpPolicy) -> Vec<Value> {
    let mut tools = vec![
        tool_spec(
            "get_proxy_status",
            "Inspect proxy state, CA trust/fingerprint, flow count, active rules, paused flows, and redaction policy.",
            json!({"type":"object","properties":{}}),
            true,
            false,
        ),
        tool_spec(
            "list_flows",
            "List recent captured flows using optional filter syntax (proto:llm status:>=400 host:... dur:>500ms proc:node.exe).",
            json!({
                "type":"object",
                "properties":{
                    "query":{"type":"string"},
                    "since_ts":{"type":"integer"},
                    "limit":{"type":"integer","default":50},
                    "offset":{"type":"integer","default":0}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "search_flows",
            "Full-text FTS5 search across captured URLs, headers, and decoded bodies.",
            json!({
                "type":"object",
                "required":["pattern"],
                "properties":{
                    "pattern":{"type":"string"},
                    "limit":{"type":"integer","default":25}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "get_flow_detail",
            "Inspect full timing breakdown, redacted headers, TLS/HTTP metadata, and bounded decoded request/response body previews.",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "body_preview_bytes":{"type":"integer","default":16384}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "get_flow_body_slice",
            "Read a paginated slice of a large request/response body, extract a JSON pointer path, or decode raw Protobuf/gRPC wire fields.",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "side":{"type":"string","enum":["request","response"],"default":"response"},
                    "offset":{"type":"integer","default":0},
                    "limit":{"type":"integer","default":32768},
                    "json_pointer":{"type":"string"},
                    "decode_protobuf":{"type":"boolean","default":false}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "get_llm_turn",
            "Parse an OpenAI/Anthropic/Gemini or MCP flow into structured turns (system, messages, thinking, assistant output, tool calls, TTFT, TPS, tokens, cost).",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{"flow_id":{"type":"string"}}
            }),
            true,
            false,
        ),
        tool_spec(
            "get_stream_frames",
            "Read paginated WebSocket or SSE frames for a streaming flow.",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "offset":{"type":"integer","default":0},
                    "limit":{"type":"integer","default":50}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "diff_flows",
            "Structurally diff status, headers (ignoring volatile headers by default), and JSON/text bodies of two flows.",
            json!({
                "type":"object",
                "required":["flow_id_a","flow_id_b"],
                "properties":{
                    "flow_id_a":{"type":"string"},
                    "flow_id_b":{"type":"string"},
                    "ignore_volatile":{"type":"boolean","default":true}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "summarize_errors",
            "Aggregate 4xx/5xx, TLS pinning, and upstream errors grouped by host + path with sample flow IDs.",
            json!({
                "type":"object",
                "properties":{
                    "since_ts":{"type":"integer"},
                    "limit":{"type":"integer","default":200}
                }
            }),
            true,
            false,
        ),
        tool_spec(
            "export_flow_snippet",
            "Generate a reproducible curl, fetch, python (httpx), or rust (reqwest) snippet (secrets redacted by default).",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "format":{"type":"string","enum":["curl","fetch","python","rust"],"default":"curl"}
                }
            }),
            true,
            false,
        ),
    ];

    if policy.allow_replay {
        tools.push(tool_spec(
            "replay_flow",
            "Clone and re-execute a captured HTTP flow upstream with optional method/URL/header/body overrides.",
            json!({
                "type":"object",
                "required":["flow_id"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "method":{"type":"string"},
                    "url":{"type":"string"},
                    "set_headers":{"type":"object"},
                    "body_override":{"type":"string"}
                }
            }),
            false,
            true,
        ));
    }

    if policy.allow_rules {
        tools.push(tool_spec(
            "manage_breakpoint",
            "List, add, toggle, or delete live intercept breakpoints.",
            json!({
                "type":"object",
                "required":["action"],
                "properties":{
                    "action":{"type":"string","enum":["list","add","delete","toggle"]},
                    "rule_id":{"type":"string"},
                    "host_glob":{"type":"string"},
                    "path_glob":{"type":"string"},
                    "method":{"type":"string"},
                    "phase":{"type":"string","enum":["request","response","both"],"default":"both"}
                }
            }),
            false,
            false,
        ));
        tools.push(tool_spec(
            "resolve_breakpoint",
            "Continue, abort, or mutate a flow currently paused at a live breakpoint.",
            json!({
                "type":"object",
                "required":["flow_id","decision"],
                "properties":{
                    "flow_id":{"type":"string"},
                    "decision":{"type":"string","enum":["continue","abort","mutate"]},
                    "status":{"type":"integer"},
                    "body":{"type":"string"}
                }
            }),
            false,
            true,
        ));
        tools.push(tool_spec(
            "manage_mock_rule",
            "List, add, toggle, or delete local mock / Map Local rules.",
            json!({
                "type":"object",
                "required":["action"],
                "properties":{
                    "action":{"type":"string","enum":["list","add","delete","toggle"]},
                    "rule_id":{"type":"string"},
                    "name":{"type":"string"},
                    "match_glob":{"type":"string"},
                    "method":{"type":"string"},
                    "status":{"type":"integer","default":200},
                    "body":{"type":"string"},
                    "delay_ms":{"type":"integer","default":0}
                }
            }),
            false,
            false,
        ));
    }

    tools
}

fn tool_spec(
    name: &str,
    description: &str,
    input_schema: Value,
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive
        }
    })
}

async fn dispatch_tool(
    engine: &Arc<ProxyEngine>,
    policy: &McpPolicy,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "get_proxy_status" => {
            let count = engine.store.flow_count().map_err(|e| e.to_string())?;
            let rules = engine.store.load_rules();
            let ca_trusted =
                net_win32::is_root_ca_installed(engine.ca.ca_der().as_ref()).unwrap_or(false);
            let external_listening = !engine.is_listening()
                && tokio::time::timeout(
                    std::time::Duration::from_millis(60),
                    tokio::net::TcpStream::connect(engine.config.listen_addr),
                )
                .await
                .is_ok_and(|r| r.is_ok());
            let mut paused = engine.paused_flow_ids();
            if paused.is_empty() {
                paused = engine.store.list_paused_flow_ids();
            }
            Ok(json!({
                "listening": engine.is_listening() || external_listening,
                "external_proxy_detected": external_listening,
                "listen_addr": engine.config.listen_addr.to_string(),
                "flow_count": count,
                "paused_flows": paused,
                "ca_sha256": engine.ca.sha256_fingerprint(),
                "ca_trusted_current_user": ca_trusted,
                "ssl_mode": rules.ssl.mode,
                "breakpoints_count": rules.breakpoints.len(),
                "mocks_count": rules.mocks.len(),
                "redaction_enabled": policy.redaction.enabled,
                "allow_replay": policy.allow_replay,
                "allow_rules": policy.allow_rules,
            }))
        }
        "list_flows" => {
            let query = args.get("query").and_then(Value::as_str);
            let since_ts = args.get("since_ts").and_then(Value::as_i64);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .min(500) as usize;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let flows = engine
                .store
                .list_flows(query, since_ts, limit, offset)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "count": flows.len(), "flows": flows }))
        }
        "search_flows" => {
            let pattern = req_str(args, "pattern")?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(25)
                .min(200) as usize;
            let hits = engine
                .store
                .search_flows(pattern, limit)
                .map_err(|e| e.to_string())?;
            let out: Vec<Value> = hits
                .into_iter()
                .map(|h| {
                    json!({
                        "flow": h.summary,
                        "snippet": redact_text(&h.snippet, &policy.redaction),
                    })
                })
                .collect();
            Ok(json!({ "count": out.len(), "hits": out }))
        }
        "get_flow_detail" => {
            let id = req_str(args, "flow_id")?;
            let limit = args
                .get("body_preview_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_BODY_PREVIEW_BYTES as u64)
                .min(256 * 1024) as usize;
            let detail = engine
                .store
                .get_flow_detail(id, &policy.redaction, limit)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("flow {id} not found"))?;
            Ok(serde_json::to_value(detail).map_err(|e| e.to_string())?)
        }
        "get_flow_body_slice" => {
            let id = req_str(args, "flow_id")?;
            let side = args
                .get("side")
                .and_then(Value::as_str)
                .unwrap_or("response");
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(32 * 1024)
                .min(256 * 1024) as usize;
            let (raw, enc) = engine
                .store
                .get_raw_body(id, side)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("no {side} body stored for flow {id}"))?;
            let decoded = decompress_body(&raw, enc.as_deref()).unwrap_or(raw);

            if args
                .get("decode_protobuf")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                let grpc = decode_grpc_frames(&decoded, enc.as_deref());
                if !grpc.is_empty() {
                    return Ok(json!({ "format": "grpc", "frames": grpc }));
                }
                let fields = decode_protobuf_wire(&decoded, 0).unwrap_or_default();
                return Ok(json!({ "format": "protobuf", "fields": fields }));
            }

            let text = String::from_utf8_lossy(&decoded);
            let scrubbed = redact_text(&text, &policy.redaction);
            if let Some(ptr) = args.get("json_pointer").and_then(Value::as_str) {
                let parsed: Value = serde_json::from_str(&scrubbed)
                    .map_err(|e| format!("body is not valid JSON: {e}"))?;
                let target = parsed
                    .pointer(ptr)
                    .cloned()
                    .ok_or_else(|| format!("JSON pointer {ptr} not found"))?;
                return Ok(json!({ "pointer": ptr, "value": target }));
            }

            let len = scrubbed.len();
            let mut start = offset.min(len);
            while start > 0 && !scrubbed.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = (start + limit).min(len);
            while end < len && !scrubbed.is_char_boundary(end) {
                end += 1;
            }
            let slice = scrubbed[start..end].to_string();
            Ok(json!({
                "total_bytes": len,
                "offset": start,
                "returned_bytes": end - start,
                "has_more": end < len,
                "content": slice,
            }))
        }
        "get_llm_turn" => {
            let id = req_str(args, "flow_id")?;
            let detail = engine
                .store
                .get_flow_detail(id, &policy.redaction, 512 * 1024)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("flow {id} not found"))?;
            if let Some(turn) = parse_llm_turn(
                &detail.summary.host,
                &detail.summary.path,
                detail.req_body_text.as_deref(),
                detail.res_body_text.as_deref(),
                detail.timing.ttft_ms,
                detail.summary.duration_ms,
            ) {
                return Ok(json!({ "kind": "llm", "turn": turn }));
            }
            if let Some(mcp_call) = parse_mcp_call(
                detail.req_body_text.as_deref(),
                detail.res_body_text.as_deref(),
            ) {
                return Ok(json!({ "kind": "mcp", "call": mcp_call }));
            }
            Err(format!(
                "flow {id} is neither a recognized LLM nor MCP JSON-RPC call"
            ))
        }
        "get_stream_frames" => {
            let id = req_str(args, "flow_id")?;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(50)
                .min(500) as usize;
            let mut frames = engine
                .store
                .list_stream_frames(id, offset, limit)
                .map_err(|e| e.to_string())?;
            if policy.redaction.enabled {
                for f in &mut frames {
                    if let Some(t) = f.payload_text.as_deref() {
                        f.payload_text = Some(redact_text(t, &policy.redaction));
                    }
                }
            }
            Ok(json!({ "count": frames.len(), "frames": frames }))
        }
        "diff_flows" => {
            let a_id = req_str(args, "flow_id_a")?;
            let b_id = req_str(args, "flow_id_b")?;
            let ignore_volatile = args
                .get("ignore_volatile")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let a = engine
                .store
                .get_flow_detail(a_id, &policy.redaction, 128 * 1024)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("flow {a_id} not found"))?;
            let b = engine
                .store
                .get_flow_detail(b_id, &policy.redaction, 128 * 1024)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("flow {b_id} not found"))?;
            let d = diff_flows(&a, &b, ignore_volatile);
            Ok(serde_json::to_value(d).map_err(|e| e.to_string())?)
        }
        "summarize_errors" => {
            let since_ts = args.get("since_ts").and_then(Value::as_i64);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .min(1000) as usize;
            let flows = engine
                .store
                .list_flows(Some("is:error"), since_ts, limit, 0)
                .map_err(|e| e.to_string())?;
            let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for f in flows {
                let key = format!(
                    "{} {}{}",
                    f.method,
                    f.host,
                    f.path.split('?').next().unwrap_or(&f.path)
                );
                groups.entry(key).or_default().push(json!({
                    "id": f.id,
                    "status": f.status,
                    "error": f.error,
                    "tls_pinning_suspected": f.tls_pinning_suspected,
                }));
            }
            let summary: Vec<Value> = groups
                .into_iter()
                .map(|(route, items)| {
                    json!({
                        "route": route,
                        "count": items.len(),
                        "samples": items.into_iter().take(5).collect::<Vec<_>>(),
                    })
                })
                .collect();
            Ok(json!({ "groups": summary }))
        }
        "export_flow_snippet" => {
            let id = req_str(args, "flow_id")?;
            let fmt =
                SnippetFormat::parse(args.get("format").and_then(Value::as_str).unwrap_or("curl"))
                    .ok_or_else(|| "unsupported format".to_string())?;
            let detail = engine
                .store
                .get_flow_detail(id, &RedactionConfig { enabled: false }, 128 * 1024)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("flow {id} not found"))?;
            let snippet = export_snippet(&detail, fmt, !policy.redaction.enabled);
            Ok(json!({ "format": format!("{fmt:?}"), "snippet": snippet }))
        }
        "replay_flow" => {
            if !policy.allow_replay {
                return Err("replay_flow is disabled (start MCP with --allow-replay)".into());
            }
            let id = req_str(args, "flow_id")?;
            let mut set_headers = Vec::new();
            if let Some(obj) = args.get("set_headers").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        set_headers.push(HeaderEntry::new(k.clone(), s.to_string()));
                    }
                }
            }
            let req = ReplayRequest {
                method: args
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                url: args.get("url").and_then(Value::as_str).map(str::to_string),
                set_headers,
                body_override: args
                    .get("body_override")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            let new_summary = engine
                .replay_flow(id, req)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(new_summary).map_err(|e| e.to_string())?)
        }
        "manage_breakpoint" => {
            if !policy.allow_rules {
                return Err("manage_breakpoint is disabled (start MCP with --allow-rules)".into());
            }
            let action = req_str(args, "action")?;
            let mut rules = engine.store.load_rules();
            match action {
                "list" => {}
                "add" => {
                    let host = args.get("host_glob").and_then(Value::as_str).unwrap_or("*");
                    let path = args.get("path_glob").and_then(Value::as_str).unwrap_or("*");
                    let method = args
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let phase = match args.get("phase").and_then(Value::as_str).unwrap_or("both") {
                        "request" => BreakpointMatchPhase::Request,
                        "response" => BreakpointMatchPhase::Response,
                        _ => BreakpointMatchPhase::Both,
                    };
                    rules
                        .breakpoints
                        .push(BreakpointRule::new(host, path, method, phase));
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                "delete" => {
                    let rid = req_str(args, "rule_id")?;
                    rules.breakpoints.retain(|b| b.id != rid);
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                "toggle" => {
                    let rid = req_str(args, "rule_id")?;
                    if let Some(b) = rules.breakpoints.iter_mut().find(|b| b.id == rid) {
                        b.enabled = !b.enabled;
                    }
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                _ => return Err(format!("unknown action {action}")),
            }
            Ok(json!({
                "breakpoints": rules.breakpoints,
                "paused_flows": engine.paused_flow_ids()
            }))
        }
        "resolve_breakpoint" => {
            if !policy.allow_rules {
                return Err("resolve_breakpoint is disabled (start MCP with --allow-rules)".into());
            }
            let flow_id = req_str(args, "flow_id")?;
            let decision = req_str(args, "decision")?;
            let res = match decision {
                "continue" => BreakpointResolution::Continue,
                "abort" => BreakpointResolution::Abort,
                "mutate" => BreakpointResolution::Mutate {
                    status: args.get("status").and_then(Value::as_u64).map(|v| v as u16),
                    headers: None,
                    body: args.get("body").and_then(Value::as_str).map(str::to_string),
                },
                _ => return Err(format!("invalid decision {decision}")),
            };
            engine
                .resolve_breakpoint(flow_id, res)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "resolved": flow_id, "decision": decision }))
        }
        "manage_mock_rule" => {
            if !policy.allow_rules {
                return Err("manage_mock_rule is disabled (start MCP with --allow-rules)".into());
            }
            let action = req_str(args, "action")?;
            let mut rules = engine.store.load_rules();
            match action {
                "list" => {}
                "add" => {
                    let match_glob = req_str(args, "match_glob")?;
                    let name = args
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("mcp-mock")
                        .to_string();
                    let status = args.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
                    let body = args.get("body").and_then(Value::as_str).map(str::to_string);
                    let method = args
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let delay_ms = args.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
                    rules.mocks.push(MockRule {
                        id: Uuid::new_v4().to_string(),
                        enabled: true,
                        name,
                        match_glob: match_glob.to_string(),
                        method,
                        status,
                        headers: vec![HeaderEntry::new("content-type", "application/json")],
                        body,
                        local_file: None,
                        delay_ms,
                    });
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                "delete" => {
                    let rid = req_str(args, "rule_id")?;
                    rules.mocks.retain(|m| m.id != rid);
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                "toggle" => {
                    let rid = req_str(args, "rule_id")?;
                    if let Some(m) = rules.mocks.iter_mut().find(|m| m.id == rid) {
                        m.enabled = !m.enabled;
                    }
                    engine
                        .update_rules(rules.clone())
                        .map_err(|e| e.to_string())?;
                }
                _ => return Err(format!("unknown action {action}")),
            }
            Ok(json!({ "mocks": rules.mocks }))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, String> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string parameter `{field}`"))
}
