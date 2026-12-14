#![forbid(unsafe_code)]

use proxy_model::{FlowDetail, RedactionConfig, redact_headers, redact_text};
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
                out.push_str(&format!(" \\\n  --data-raw '{}'", body.replace('\'', "'\\''")));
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
            json!({
                "startedDateTime": chrono_iso(f.summary.started_at_ms),
                "time": f.summary.duration_ms.unwrap_or(0.0),
                "request": {
                    "method": f.summary.method,
                    "url": f.summary.url,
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
    let secs = ms / 1000;
    let nanos = ((ms % 1000).unsigned_abs() as u32) * 1_000_000;
    format!("{secs}.{nanos:09}Z")
}
