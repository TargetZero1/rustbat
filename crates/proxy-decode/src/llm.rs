#![forbid(unsafe_code)]

use proxy_model::{HeaderEntry, LlmSummary, Protocol};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmTurnView {
    pub summary: LlmSummary,
    pub system: Option<String>,
    pub messages: Vec<LlmMessage>,
    pub thinking: Option<String>,
    pub assistant_output: String,
    pub tool_calls: Vec<LlmToolCall>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCallView {
    pub jsonrpc_id: Option<Value>,
    pub method: String,
    pub tool_name: Option<String>,
    pub params: Option<Value>,
    pub result: Option<Value>,
    pub error: Option<Value>,
}

/// Classify a flow's high-level protocol (LLM, MCP, gRPC, SSE, WS, H2, H1).
pub fn detect_protocol(
    host: &str,
    path: &str,
    http_version: &str,
    req_headers: &[HeaderEntry],
    res_headers: &[HeaderEntry],
    req_body: Option<&str>,
) -> Protocol {
    let ct_res = header_val(res_headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let ct_req = header_val(req_headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();

    if header_val(req_headers, "upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    {
        return Protocol::WebSocket;
    }
    if ct_req.starts_with("application/grpc") || ct_res.starts_with("application/grpc") {
        return Protocol::Grpc;
    }
    if is_llm_endpoint(host, path) {
        return Protocol::Llm;
    }
    if is_mcp_endpoint(path, req_body) {
        return Protocol::Mcp;
    }
    if crate::graphql::extract_graphql_op_label(path, req_body).is_some() {
        return Protocol::GraphQl;
    }
    if ct_res.contains("text/event-stream") || ct_res.contains("application/x-ndjson") {
        return Protocol::Sse;
    }
    if http_version.contains("2") {
        Protocol::Http2
    } else {
        Protocol::Http1
    }
}

pub fn is_llm_endpoint(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    p.contains("/chat/completions")
        || p.contains("/v1/responses")
        || p.contains("/v1/messages")
        || p.contains(":generatecontent")
        || p.contains(":streamgeneratecontent")
        || h.contains("api.openai.com")
        || h.contains("api.anthropic.com")
        || h.contains("generativelanguage.googleapis.com")
        || h.contains("openrouter.ai")
}

pub fn is_mcp_endpoint(path: &str, req_body: Option<&str>) -> bool {
    let p = path.to_ascii_lowercase();
    if p == "/mcp" || p.ends_with("/mcp") || p.contains("/mcp/") {
        return true;
    }
    if let Some(body) = req_body
        && let Ok(v) = serde_json::from_str::<Value>(body)
        && v.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && let Some(m) = v.get("method").and_then(Value::as_str)
    {
        return matches!(
            m,
            "initialize"
                | "tools/list"
                | "tools/call"
                | "resources/list"
                | "resources/read"
                | "prompts/list"
                | "prompts/get"
        );
    }
    false
}

pub fn parse_mcp_call(req_body: Option<&str>, res_body: Option<&str>) -> Option<McpCallView> {
    let req_v: Value = serde_json::from_str(req_body?).ok()?;
    if req_v.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    let method = req_v.get("method")?.as_str()?.to_string();
    let params = req_v.get("params").cloned();
    let tool_name = params
        .as_ref()
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let res_v = res_body.and_then(parse_json_or_last_sse_json);
    let result = res_v.as_ref().and_then(|r| r.get("result")).cloned();
    let error = res_v.as_ref().and_then(|r| r.get("error")).cloned();

    Some(McpCallView {
        jsonrpc_id: req_v.get("id").cloned(),
        method,
        tool_name,
        params,
        result,
        error,
    })
}

/// Coalesce OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, or Google Gemini
/// requests + responses (streaming SSE or non-streaming JSON) into a structured turn view.
pub fn parse_llm_turn(
    host: &str,
    path: &str,
    req_body: Option<&str>,
    res_body: Option<&str>,
    ttft_ms: Option<f64>,
    total_ms: Option<f64>,
) -> Option<LlmTurnView> {
    if !is_llm_endpoint(host, path) {
        return None;
    }
    let provider = detect_provider(host, path);
    let req_json = req_body.and_then(|b| serde_json::from_str::<Value>(b).ok());

    let mut model = req_json
        .as_ref()
        .and_then(|v| v.get("model"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if model.is_none() && provider == "gemini" {
        model = extract_gemini_model(path);
    }

    let stream = req_json
        .as_ref()
        .and_then(|v| v.get("stream"))
        .and_then(Value::as_bool)
        .unwrap_or_else(|| path.to_ascii_lowercase().contains("stream"));

    let (system, messages) = extract_request_messages(req_json.as_ref(), provider);

    let mut assistant_output = String::new();
    let mut thinking = String::new();
    let mut tool_calls_map: BTreeMap<usize, LlmToolCall> = BTreeMap::new();
    let mut input_tokens = None;
    let mut output_tokens = None;
    let mut cached_tokens = None;
    let mut reasoning_tokens = None;
    let mut stop_reason = None;

    if let Some(res_text) = res_body {
        if res_text.contains("data:") {
            // Streaming SSE response
            for (event_name, data) in iter_sse_events(res_text) {
                if data == "[DONE]" {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                if model.is_none()
                    && let Some(m) = val
                        .get("model")
                        .or_else(|| val.pointer("/message/model"))
                        .or_else(|| val.pointer("/response/model"))
                        .and_then(Value::as_str)
                {
                    model = Some(m.to_string());
                }

                // 1) OpenAI Chat Completions chunk
                if let Some(choices) = val.get("choices").and_then(Value::as_array) {
                    for ch in choices {
                        if let Some(delta) = ch.get("delta") {
                            if let Some(c) = delta.get("content").and_then(Value::as_str) {
                                assistant_output.push_str(c);
                            }
                            if let Some(r) = delta
                                .get("reasoning_content")
                                .or_else(|| delta.get("reasoning"))
                                .and_then(Value::as_str)
                            {
                                thinking.push_str(r);
                            }
                            if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                                for tc in tcs {
                                    let idx = tc.get("index").and_then(Value::as_u64).unwrap_or(0)
                                        as usize;
                                    let entry = tool_calls_map.entry(idx).or_insert_with(|| {
                                        LlmToolCall {
                                            id: String::new(),
                                            name: String::new(),
                                            arguments: String::new(),
                                        }
                                    });
                                    if let Some(id) = tc.get("id").and_then(Value::as_str) {
                                        entry.id = id.to_string();
                                    }
                                    if let Some(n) =
                                        tc.pointer("/function/name").and_then(Value::as_str)
                                    {
                                        entry.name.push_str(n);
                                    }
                                    if let Some(a) =
                                        tc.pointer("/function/arguments").and_then(Value::as_str)
                                    {
                                        entry.arguments.push_str(a);
                                    }
                                }
                            }
                        }
                        if let Some(fr) = ch.get("finish_reason").and_then(Value::as_str) {
                            stop_reason = Some(fr.to_string());
                        }
                    }
                }

                // 2) OpenAI Responses API typed events
                let ev_type = event_name
                    .or_else(|| val.get("type").and_then(Value::as_str))
                    .unwrap_or("");
                match ev_type {
                    "response.output_text.delta" => {
                        if let Some(d) = val.get("delta").and_then(Value::as_str) {
                            assistant_output.push_str(d);
                        }
                    }
                    "response.output_item.added" => {
                        if val.pointer("/item/type").and_then(Value::as_str)
                            == Some("function_call")
                        {
                            let idx = val
                                .get("output_index")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as usize;
                            tool_calls_map.insert(
                                idx,
                                LlmToolCall {
                                    id: val
                                        .pointer("/item/call_id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    name: val
                                        .pointer("/item/name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    arguments: String::new(),
                                },
                            );
                        }
                    }
                    "response.function_call_arguments.delta" => {
                        let idx = val
                            .get("output_index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        if let Some(d) = val.get("delta").and_then(Value::as_str) {
                            tool_calls_map
                                .entry(idx)
                                .or_insert_with(|| LlmToolCall {
                                    id: String::new(),
                                    name: String::new(),
                                    arguments: String::new(),
                                })
                                .arguments
                                .push_str(d);
                        }
                    }
                    "response.completed" => {
                        if let Some(u) = val.pointer("/response/usage") {
                            extract_usage(
                                u,
                                &mut input_tokens,
                                &mut output_tokens,
                                &mut cached_tokens,
                                &mut reasoning_tokens,
                            );
                        }
                        if let Some(s) = val.pointer("/response/status").and_then(Value::as_str) {
                            stop_reason = Some(s.to_string());
                        }
                    }
                    // 3) Anthropic Messages SSE events
                    "message_start" => {
                        if let Some(u) = val.pointer("/message/usage") {
                            extract_usage(
                                u,
                                &mut input_tokens,
                                &mut output_tokens,
                                &mut cached_tokens,
                                &mut reasoning_tokens,
                            );
                        }
                    }
                    "content_block_start" => {
                        if val.pointer("/content_block/type").and_then(Value::as_str)
                            == Some("tool_use")
                        {
                            let idx =
                                val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                            tool_calls_map.insert(
                                idx,
                                LlmToolCall {
                                    id: val
                                        .pointer("/content_block/id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    name: val
                                        .pointer("/content_block/name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_string(),
                                    arguments: String::new(),
                                },
                            );
                        }
                    }
                    "content_block_delta" => {
                        let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        if let Some(delta) = val.get("delta") {
                            match delta.get("type").and_then(Value::as_str) {
                                Some("text_delta") => {
                                    if let Some(t) = delta.get("text").and_then(Value::as_str) {
                                        assistant_output.push_str(t);
                                    }
                                }
                                Some("thinking_delta") => {
                                    if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                                        thinking.push_str(t);
                                    }
                                }
                                Some("input_json_delta") => {
                                    if let Some(p) =
                                        delta.get("partial_json").and_then(Value::as_str)
                                    {
                                        tool_calls_map
                                            .entry(idx)
                                            .or_insert_with(|| LlmToolCall {
                                                id: String::new(),
                                                name: String::new(),
                                                arguments: String::new(),
                                            })
                                            .arguments
                                            .push_str(p);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "message_delta" => {
                        if let Some(sr) = val.pointer("/delta/stop_reason").and_then(Value::as_str)
                        {
                            stop_reason = Some(sr.to_string());
                        }
                        if let Some(u) = val.get("usage") {
                            extract_usage(
                                u,
                                &mut input_tokens,
                                &mut output_tokens,
                                &mut cached_tokens,
                                &mut reasoning_tokens,
                            );
                        }
                    }
                    _ => {}
                }

                // 4) Google Gemini SSE chunk
                extract_gemini_candidates(
                    &val,
                    &mut assistant_output,
                    &mut thinking,
                    &mut tool_calls_map,
                    &mut stop_reason,
                );
                if let Some(u) = val.get("usage").or_else(|| val.get("usageMetadata")) {
                    extract_usage(
                        u,
                        &mut input_tokens,
                        &mut output_tokens,
                        &mut cached_tokens,
                        &mut reasoning_tokens,
                    );
                }
            }
        } else if let Ok(val) = serde_json::from_str::<Value>(res_text) {
            // Non-streaming JSON response
            if model.is_none()
                && let Some(m) = val.get("model").and_then(Value::as_str)
            {
                model = Some(m.to_string());
            }
            if let Some(choices) = val.get("choices").and_then(Value::as_array) {
                for ch in choices {
                    if let Some(c) = ch.pointer("/message/content").and_then(Value::as_str) {
                        assistant_output.push_str(c);
                    }
                    if let Some(tcs) = ch.pointer("/message/tool_calls").and_then(Value::as_array) {
                        for (idx, tc) in tcs.iter().enumerate() {
                            tool_calls_map.insert(
                                idx,
                                LlmToolCall {
                                    id: tc.get("id").and_then(Value::as_str).unwrap_or("").into(),
                                    name: tc
                                        .pointer("/function/name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .into(),
                                    arguments: tc
                                        .pointer("/function/arguments")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .into(),
                                },
                            );
                        }
                    }
                    if let Some(fr) = ch.get("finish_reason").and_then(Value::as_str) {
                        stop_reason = Some(fr.to_string());
                    }
                }
            }
            // Anthropic non-streaming content blocks
            if let Some(content) = val.get("content").and_then(Value::as_array) {
                for (idx, block) in content.iter().enumerate() {
                    match block.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            if let Some(t) = block.get("text").and_then(Value::as_str) {
                                assistant_output.push_str(t);
                            }
                        }
                        Some("thinking") => {
                            if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                                thinking.push_str(t);
                            }
                        }
                        Some("tool_use") => {
                            tool_calls_map.insert(
                                idx,
                                LlmToolCall {
                                    id: block
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .into(),
                                    name: block
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .into(),
                                    arguments: block
                                        .get("input")
                                        .map(|v| v.to_string())
                                        .unwrap_or_default(),
                                },
                            );
                        }
                        _ => {}
                    }
                }
                if let Some(sr) = val.get("stop_reason").and_then(Value::as_str) {
                    stop_reason = Some(sr.to_string());
                }
            }
            extract_gemini_candidates(
                &val,
                &mut assistant_output,
                &mut thinking,
                &mut tool_calls_map,
                &mut stop_reason,
            );
            if let Some(u) = val.get("usage").or_else(|| val.get("usageMetadata")) {
                extract_usage(
                    u,
                    &mut input_tokens,
                    &mut output_tokens,
                    &mut cached_tokens,
                    &mut reasoning_tokens,
                );
            }
        }
    }

    let tps = match (output_tokens, total_ms, ttft_ms) {
        (Some(out), Some(tot), ttft) if out > 0 => {
            let gen_ms = (tot - ttft.unwrap_or(0.0)).max(1.0);
            Some((out as f64) / (gen_ms / 1000.0))
        }
        _ => None,
    };

    let estimated_cost_usd = estimate_cost_usd(
        model.as_deref(),
        input_tokens,
        output_tokens,
        cached_tokens,
        reasoning_tokens,
    );

    let tool_calls: Vec<LlmToolCall> = tool_calls_map.into_values().collect();
    let summary = LlmSummary {
        provider: provider.to_string(),
        model,
        stream,
        input_tokens,
        output_tokens,
        cached_tokens,
        reasoning_tokens,
        ttft_ms,
        tps,
        estimated_cost_usd,
        stop_reason,
        tool_calls_count: tool_calls.len(),
    };

    Some(LlmTurnView {
        summary,
        system,
        messages,
        thinking: (!thinking.is_empty()).then_some(thinking),
        assistant_output,
        tool_calls,
    })
}

fn detect_provider(host: &str, path: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    if h.contains("anthropic") || p.contains("/v1/messages") {
        "anthropic"
    } else if h.contains("googleapis") || p.contains("generatecontent") {
        "gemini"
    } else if h.contains("openrouter") {
        "openrouter"
    } else if h.contains("openai") || p.contains("/v1/responses") {
        "openai"
    } else {
        "openai-compatible"
    }
}

fn extract_gemini_model(path: &str) -> Option<String> {
    let idx = path.find("/models/")?;
    let rest = &path[idx + 8..];
    let end = rest.find(':').unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn extract_request_messages(req: Option<&Value>, provider: &str) -> (Option<String>, Vec<LlmMessage>) {
    let Some(v) = req else {
        return (None, Vec::new());
    };
    let mut system = v
        .get("system")
        .or_else(|| v.get("instructions"))
        .map(value_to_text);
    let mut messages = Vec::new();

    if let Some(arr) = v.get("messages").and_then(Value::as_array) {
        for m in arr {
            let role = m
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();
            let content = m.get("content").map(value_to_text).unwrap_or_default();
            if role == "system" && system.is_none() {
                system = Some(content);
            } else {
                messages.push(LlmMessage { role, content });
            }
        }
    } else if provider == "gemini"
        && let Some(arr) = v.get("contents").and_then(Value::as_array)
    {
        for m in arr {
            let role = m
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();
            let content = m.get("parts").map(value_to_text).unwrap_or_default();
            messages.push(LlmMessage { role, content });
        }
    } else if let Some(inp) = v.get("input") {
        messages.push(LlmMessage {
            role: "user".into(),
            content: value_to_text(inp),
        });
    }
    (system, messages)
}

fn value_to_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| Some(item.to_string()))
            })
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.to_string(),
    }
}

fn extract_gemini_candidates(
    val: &Value,
    assistant_output: &mut String,
    thinking: &mut String,
    tool_calls: &mut BTreeMap<usize, LlmToolCall>,
    stop_reason: &mut Option<String>,
) {
    let Some(cands) = val.get("candidates").and_then(Value::as_array) else {
        return;
    };
    for c in cands {
        if let Some(parts) = c.pointer("/content/parts").and_then(Value::as_array) {
            for part in parts {
                if part.get("thought").and_then(Value::as_bool) == Some(true) {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        thinking.push_str(t);
                    }
                } else if let Some(t) = part.get("text").and_then(Value::as_str) {
                    assistant_output.push_str(t);
                } else if let Some(fc) = part.get("functionCall") {
                    let idx = tool_calls.len();
                    tool_calls.insert(
                        idx,
                        LlmToolCall {
                            id: format!("call_{idx}"),
                            name: fc
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            arguments: fc
                                .get("args")
                                .map(|a| a.to_string())
                                .unwrap_or_default(),
                        },
                    );
                }
            }
        }
        if let Some(fr) = c.get("finishReason").and_then(Value::as_str) {
            *stop_reason = Some(fr.to_string());
        }
    }
}

fn extract_usage(
    u: &Value,
    input_tokens: &mut Option<u64>,
    output_tokens: &mut Option<u64>,
    cached_tokens: &mut Option<u64>,
    reasoning_tokens: &mut Option<u64>,
) {
    if let Some(v) = u
        .get("prompt_tokens")
        .or_else(|| u.get("input_tokens"))
        .or_else(|| u.get("promptTokenCount"))
        .and_then(Value::as_u64)
    {
        *input_tokens = Some(v);
    }
    if let Some(v) = u
        .get("completion_tokens")
        .or_else(|| u.get("output_tokens"))
        .or_else(|| u.get("candidatesTokenCount"))
        .and_then(Value::as_u64)
    {
        *output_tokens = Some(v);
    }
    if let Some(v) = u
        .pointer("/prompt_tokens_details/cached_tokens")
        .or_else(|| u.pointer("/input_tokens_details/cached_tokens"))
        .or_else(|| u.get("cache_read_input_tokens"))
        .or_else(|| u.get("cachedContentTokenCount"))
        .and_then(Value::as_u64)
    {
        *cached_tokens = Some(v);
    }
    if let Some(v) = u
        .pointer("/completion_tokens_details/reasoning_tokens")
        .or_else(|| u.pointer("/output_tokens_details/reasoning_tokens"))
        .or_else(|| u.get("thoughtsTokenCount"))
        .and_then(Value::as_u64)
    {
        *reasoning_tokens = Some(v);
    }
}

/// Rough rate-card estimator ($ per 1M tokens) for immediate developer cost visibility.
fn estimate_cost_usd(
    model: Option<&str>,
    input: Option<u64>,
    output: Option<u64>,
    cached: Option<u64>,
    reasoning: Option<u64>,
) -> Option<f64> {
    let m = model?.to_ascii_lowercase();
    let (in_rate, out_rate) = if m.contains("opus") {
        (15.0, 75.0)
    } else if m.contains("sonnet") {
        (3.0, 15.0)
    } else if m.contains("haiku") {
        (0.8, 4.0)
    } else if m.contains("gpt-4o-mini") || m.contains("mini") || m.contains("flash") {
        (0.15, 0.60)
    } else if m.contains("gpt-5") || m.contains("gpt-4") || m.contains("gemini-2.5-pro") || m.contains("gemini-3") {
        (2.5, 10.0)
    } else {
        return None;
    };
    let in_tok = input.unwrap_or(0) as f64;
    let cached_tok = cached.unwrap_or(0).min(input.unwrap_or(0)) as f64;
    let uncached_in = (in_tok - cached_tok).max(0.0);
    let out_tok = (output.unwrap_or(0) + reasoning.unwrap_or(0)) as f64;
    let usd = (uncached_in * in_rate + cached_tok * (in_rate * 0.1) + out_tok * out_rate)
        / 1_000_000.0;
    Some((usd * 100_000.0).round() / 100_000.0)
}

fn iter_sse_events(body: &str) -> Vec<(Option<&str>, &str)> {
    let mut events = Vec::new();
    let mut cur_event: Option<&str> = None;
    for line in body.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            cur_event = None;
        } else if let Some(ev) = line.strip_prefix("event:") {
            cur_event = Some(ev.trim());
        } else if let Some(data) = line.strip_prefix("data:") {
            events.push((cur_event, data.trim()));
        }
    }
    events
}

fn parse_json_or_last_sse_json(raw: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Some(v);
    }
    for (_, data) in iter_sse_events(raw).into_iter().rev() {
        if let Ok(v) = serde_json::from_str::<Value>(data) {
            return Some(v);
        }
    }
    None
}

fn header_val<'a>(headers: &'a [HeaderEntry], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_anthropic_sse_stream_with_thinking_and_tool_use() {
        let req = r#"{"model":"claude-sonnet-4-6","stream":true,"system":"Be concise","messages":[{"role":"user","content":"Check port 8888"}]}"#;
        let sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":120,\"cache_read_input_tokens\":40}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Need to inspect\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking now.\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_proxy_status\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":35}}\n\n",
        );

        let turn = parse_llm_turn(
            "api.anthropic.com",
            "/v1/messages",
            Some(req),
            Some(sse),
            Some(180.0),
            Some(880.0),
        )
        .unwrap();
        assert_eq!(turn.summary.provider, "anthropic");
        assert_eq!(turn.summary.input_tokens, Some(120));
        assert_eq!(turn.summary.cached_tokens, Some(40));
        assert_eq!(turn.summary.output_tokens, Some(35));
        assert_eq!(turn.thinking.as_deref(), Some("Need to inspect"));
        assert_eq!(turn.assistant_output, "Checking now.");
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].name, "get_proxy_status");
    }
}
