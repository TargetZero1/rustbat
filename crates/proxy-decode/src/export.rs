#![forbid(unsafe_code)]

use proxy_model::{FlowDetail, RedactionConfig, redact_headers, redact_text, redact_url};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnippetFormat {
    Curl,
    Fetch,
    PythonHttpx,
    RustReqwest,
}

impl SnippetFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "curl" => Some(Self::Curl),
            "fetch" | "js" | "ts" => Some(Self::Fetch),
            "python" | "httpx" | "requests" => Some(Self::PythonHttpx),
            "rust" | "reqwest" => Some(Self::RustReqwest),
            _ => None,
        }
    }
}

pub fn export_snippet(flow: &FlowDetail, format: SnippetFormat, include_secrets: bool) -> String {
    let cfg = RedactionConfig {
        enabled: !include_secrets,
    };
    let headers = redact_headers(&flow.req_headers, &cfg);
    let body = flow
        .req_body_text
        .as_deref()
        .map(|b| redact_text(b, &cfg))
        .unwrap_or_default();

    let filtered_headers: Vec<_> = headers
        .into_iter()
        .filter(|h| {
            let n = h.name.to_ascii_lowercase();
            !matches!(
                n.as_str(),
                "host" | "content-length" | "connection" | "proxy-connection"
            )
        })
        .collect();

    match format {
        SnippetFormat::Curl => {
            let mut out = format!("curl -X {} '{}'", flow.summary.method, flow.summary.url);
            for h in &filtered_headers {
                out.push_str(&format!(
                    " \\\n  -H '{}: {}'",
                    h.name,
                    h.value.replace('\'', "'\\''")
                ));
            }
            if !body.is_empty() {
                out.push_str(&format!(
                    " \\\n  --data-raw '{}'",
                    body.replace('\'', "'\\''")
                ));
            }
            out
        }
        SnippetFormat::Fetch => {
            let hdr_obj: serde_json::Map<String, Value> = filtered_headers
                .iter()
                .map(|h| (h.name.clone(), Value::String(h.value.clone())))
                .collect();
            let mut opts = json!({
                "method": flow.summary.method,
                "headers": hdr_obj,
            });
            if !body.is_empty() {
                opts["body"] = Value::String(body);
            }
            format!(
                "const res = await fetch({}, {});\nconsole.log(res.status, await res.text());",
                serde_json::to_string(&flow.summary.url).unwrap_or_default(),
                serde_json::to_string_pretty(&opts).unwrap_or_default()
            )
        }
        SnippetFormat::PythonHttpx => {
            let hdr_obj: serde_json::Map<String, Value> = filtered_headers
                .iter()
                .map(|h| (h.name.clone(), Value::String(h.value.clone())))
                .collect();
            let mut s = format!(
                "import httpx\n\nres = httpx.request(\n    {:?},\n    {:?},\n    headers={},\n",
                flow.summary.method,
                flow.summary.url,
                serde_json::to_string_pretty(&hdr_obj).unwrap_or_else(|_| "{}".into()),
            );
            if !body.is_empty() {
                s.push_str(&format!("    content={:?},\n", body));
            }
            s.push_str(")\nprint(res.status_code, res.text)\n");
            s
        }
        SnippetFormat::RustReqwest => {
            let mut s = format!(
                "let client = reqwest::Client::new();\nlet res = client\n    .request(reqwest::Method::from_bytes(b{:?})?, {:?})\n",
                flow.summary.method, flow.summary.url
            );
            for h in &filtered_headers {
                s.push_str(&format!("    .header({:?}, {:?})\n", h.name, h.value));
            }
            if !body.is_empty() {
                s.push_str(&format!("    .body({:?})\n", body));
            }
            s.push_str("    .send()\n    .await?;\n");
            s
        }
    }
}

/// Export flows as a standard HAR 1.2 JSON document (redacted by default).
pub fn export_har(flows: &[FlowDetail], include_secrets: bool) -> Value {
    let cfg = RedactionConfig {
        enabled: !include_secrets,
    };
    let entries: Vec<Value> = flows
        .iter()
        .map(|f| {
            let req_h = redact_headers(&f.req_headers, &cfg);
            let res_h = redact_headers(&f.res_headers, &cfg);
            let req_body = f.req_body_text.as_deref().map(|b| redact_text(b, &cfg));
            let res_body = f.res_body_text.as_deref().map(|b| redact_text(b, &cfg));
            let safe_url = redact_url(&f.summary.url, &cfg);
            json!({
                "startedDateTime": chrono_iso(f.summary.started_at_ms),
                "time": f.summary.duration_ms.unwrap_or(0.0),
                "request": {
                    "method": f.summary.method,
                    "url": safe_url,
                    "httpVersion": f.http_version,
                    "headers": req_h.iter().map(|h| json!({"name": h.name, "value": h.value})).collect::<Vec<_>>(),
                    "queryString": [],
                    "headersSize": -1,
                    "bodySize": f.req_body_size,
                    "postData": req_body.map(|t| json!({"mimeType": "text/plain", "text": t})),
                },
                "response": {
                    "status": f.summary.status.unwrap_or(0),
                    "statusText": "",
                    "httpVersion": f.http_version,
                    "headers": res_h.iter().map(|h| json!({"name": h.name, "value": h.value})).collect::<Vec<_>>(),
                    "content": {
                        "size": f.res_body_size,
                        "mimeType": f.summary.content_type.clone().unwrap_or_default(),
                        "text": res_body.unwrap_or_default(),
                    },
                    "redirectURL": "",
                    "headersSize": -1,
                    "bodySize": f.res_body_size,
                },
                "cache": {},
                "timings": {
                    "dns": f.timing.dns_ms.unwrap_or(-1.0),
                    "connect": f.timing.tcp_ms.unwrap_or(-1.0),
                    "ssl": f.timing.tls_ms.unwrap_or(-1.0),
                    "send": 0,
                    "wait": f.timing.ttfb_ms.unwrap_or(0.0),
                    "receive": (f.timing.total_ms.unwrap_or(0.0) - f.timing.ttfb_ms.unwrap_or(0.0)).max(0.0),
                }
            })
        })
        .collect();

    json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "Rustbat", "version": env!("CARGO_PKG_VERSION") },
            "entries": entries,
        }
    })
}

fn chrono_iso(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string())
}

pub type ImportedHarEntry = (FlowDetail, Vec<u8>, Vec<u8>);

/// Parse a HAR 1.2 JSON document into `FlowDetail` entries for local inspection & diffing.
pub fn import_har(raw_json: &str, start_seq: u64) -> Result<Vec<ImportedHarEntry>, String> {
    let root: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid HAR JSON: {e}"))?;
    let entries = root
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| "HAR missing log.entries array".to_string())?;

    let mut out = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let req = entry.get("request").unwrap_or(&Value::Null);
        let res = entry.get("response").unwrap_or(&Value::Null);
        let timings = entry.get("timings").unwrap_or(&Value::Null);

        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_string();
        let url_str = req
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("http://unknown/")
            .to_string();
        let (scheme, host, path) = split_url_simple(&url_str);
        let http_version = req
            .get("httpVersion")
            .and_then(Value::as_str)
            .unwrap_or("HTTP/1.1")
            .to_string();
        let status = res
            .get("status")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .map(|s| s as u16);

        let parse_hdrs = |v: Option<&Value>| -> Vec<proxy_model::HeaderEntry> {
            v.and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|h| {
                            Some(proxy_model::HeaderEntry::new(
                                h.get("name")?.as_str()?,
                                h.get("value")?.as_str().unwrap_or(""),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };

        let req_headers = parse_hdrs(req.get("headers"));
        let res_headers = parse_hdrs(res.get("headers"));
        let req_text = req
            .pointer("/postData/text")
            .and_then(Value::as_str)
            .map(str::to_string);
        let res_text = res
            .pointer("/content/text")
            .and_then(Value::as_str)
            .map(str::to_string);
        let content_type = res
            .pointer("/content/mimeType")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let duration_ms = entry.get("time").and_then(Value::as_f64);
        let opt_pos = |k: &str| timings.get(k).and_then(Value::as_f64).filter(|&v| v >= 0.0);
        let dns_ms = opt_pos("dns");
        let tcp_ms = opt_pos("connect");
        let tls_ms = opt_pos("ssl");
        let ttfb_ms = opt_pos("wait");

        let req_raw = req_text.as_deref().unwrap_or("").as_bytes().to_vec();
        let res_raw = res_text.as_deref().unwrap_or("").as_bytes().to_vec();
        let protocol = crate::llm::detect_protocol(
            &host,
            &path,
            &http_version,
            &req_headers,
            &res_headers,
            req_text.as_deref(),
        );
        let llm = crate::llm::parse_llm_turn(
            &host,
            &path,
            req_text.as_deref(),
            res_text.as_deref(),
            None,
            duration_ms,
        )
        .map(|t| t.summary);
        let graphql_op = crate::graphql::extract_graphql_op_label(&path, req_text.as_deref());

        let started_at_ms = entry
            .get("startedDateTime")
            .and_then(Value::as_str)
            .and_then(parse_iso_ms)
            .unwrap_or(1_700_000_000_000 + (idx as i64) * 50);

        let summary = proxy_model::FlowSummary {
            id: FlowDetail::new_id(),
            seq: start_seq + (idx as u64) + 1,
            started_at_ms,
            method,
            scheme,
            host,
            path,
            url: url_str,
            status,
            protocol,
            state: proxy_model::FlowState::Completed,
            paused_phase: None,
            req_bytes: req_raw.len() as u64,
            res_bytes: res_raw.len() as u64,
            duration_ms,
            dns_ms,
            tcp_ms,
            tls_ms,
            ttfb_ms,
            content_type,
            process: Some(proxy_model::ProcessInfo {
                pid: 0,
                name: "HAR Import".into(),
                exe_path: None,
            }),
            llm,
            graphql_op,
            error: None,
            tls_pinning_suspected: false,
            mocked: false,
            replayed: false,
        };
        let detail = FlowDetail {
            summary,
            http_version,
            timing: proxy_model::TimingBreakdown {
                started_at_ms,
                dns_ms,
                tcp_ms,
                tls_ms,
                ttfb_ms,
                ttft_ms: None,
                total_ms: duration_ms,
            },
            req_headers,
            res_headers,
            req_body_size: req_raw.len() as u64,
            req_body_text: req_text,
            req_body_b64: None,
            req_body_truncated: false,
            res_body_size: res_raw.len() as u64,
            res_body_text: res_text,
            res_body_b64: None,
            res_body_truncated: false,
            req_sha256: None,
            res_sha256: None,
            stream_frames_count: 0,
            grpc_status: None,
            grpc_message: None,
            notes: Some("Imported from HAR 1.2".into()),
        };
        out.push((detail, req_raw, res_raw));
    }
    Ok(out)
}

fn split_url_simple(u: &str) -> (String, String, String) {
    if let Ok(parsed) = url::Url::parse(u) {
        let scheme = parsed.scheme().to_string();
        let host = parsed.host_str().unwrap_or("unknown").to_string();
        let path = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        return (scheme, host, path);
    }
    let (scheme, rest) = u.split_once("://").unwrap_or(("https", u));
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|end| &host_port[..=end])
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    (scheme.to_string(), host.to_string(), path.to_string())
}

fn parse_iso_ms(s: &str) -> Option<i64> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(dt.timestamp_millis());
    }
    // Legacy Unix-sec fallback
    if let Some((secs, _)) = s.split_once('.')
        && let Ok(sec_num) = secs.parse::<i64>()
    {
        return Some(sec_num * 1000);
    }
    None
}
