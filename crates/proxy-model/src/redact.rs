#![forbid(unsafe_code)]

use crate::flow::HeaderEntry;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionConfig {
    pub enabled: bool,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-amz-security-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-goog-api-key",
    "anthropic-api-key",
];

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
        .expect("valid JWT regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})").expect("valid bearer regex")
});

static TOKEN_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b((?:sk-ant-|sk-proj-|sk-|ghp_|gho_|ghu_|ghs_|github_pat_|AIza|AKIA|xox[baprs]-)[A-Za-z0-9_-]{12,})\b",
    )
    .expect("valid token prefix regex")
});

static SENSITIVE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(password|passwd|secret|api_?key|access_?token|refresh_?token|private_?key|auth_?token|session_?token|bearer|credential|client_secret)")
        .expect("valid sensitive key regex")
});

/// Deterministic redaction token preserving length and a 6-hex fingerprint
/// so agents and diffs can check credential equality without exposing secrets.
pub fn redact_value(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rustbat-redact-v1:");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let fp = hex::encode(&digest[..3]);
    format!("[REDACTED len={} fp={}]", raw.len(), fp)
}

pub fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("api-key")
}

pub fn redact_headers(headers: &[HeaderEntry], cfg: &RedactionConfig) -> Vec<HeaderEntry> {
    if !cfg.enabled {
        return headers.to_vec();
    }
    headers
        .iter()
        .map(|h| {
            if is_sensitive_header(&h.name) {
                HeaderEntry {
                    name: h.name.clone(),
                    value: redact_value(&h.value),
                }
            } else {
                HeaderEntry {
                    name: h.name.clone(),
                    value: redact_text(&h.value, cfg),
                }
            }
        })
        .collect()
}

pub fn redact_text(input: &str, cfg: &RedactionConfig) -> String {
    if !cfg.enabled || input.is_empty() {
        return input.to_string();
    }
    // If valid JSON, recursively scrub sensitive keys first, then pattern-scrub strings.
    if let Ok(mut json_val) = serde_json::from_str::<Value>(input) {
        redact_json_value(&mut json_val);
        if let Ok(pretty) = serde_json::to_string_pretty(&json_val) {
            return pretty;
        }
    }
    redact_plain_patterns(input)
}

fn redact_plain_patterns(input: &str) -> String {
    let s = JWT_RE.replace_all(input, |caps: &regex::Captures| redact_value(&caps[0]));
    let s = BEARER_RE.replace_all(&s, |caps: &regex::Captures| {
        format!("{}{}", &caps[1], redact_value(&caps[2]))
    });
    let s = TOKEN_PREFIX_RE.replace_all(&s, |caps: &regex::Captures| redact_value(&caps[1]));
    s.into_owned()
}

pub fn redact_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if SENSITIVE_KEY_RE.is_match(k)
                    && let Value::String(s) = v
                    && !s.is_empty()
                {
                    *s = redact_value(s);
                    continue;
                }
                redact_json_value(v);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        Value::String(s) => {
            let scrubbed = redact_plain_patterns(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_redaction_preserves_equality() {
        let a = redact_value("sk-ant-secret1234567890");
        let b = redact_value("sk-ant-secret1234567890");
        let c = redact_value("sk-ant-different987654");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("[REDACTED len=23 fp="));
    }

    #[test]
    fn redacts_headers_and_json_secrets() {
        let cfg = RedactionConfig::default();
        let headers = vec![
            HeaderEntry::new("Authorization", "Bearer my-super-secret-token-12345"),
            HeaderEntry::new("Content-Type", "application/json"),
        ];
        let out = redact_headers(&headers, &cfg);
        assert!(out[0].value.starts_with("[REDACTED "));
        assert_eq!(out[1].value, "application/json");

        let body = r#"{"api_key":"sk-proj-1234567890abcdef","model":"claude-sonnet"}"#;
        let scrubbed = redact_text(body, &cfg);
        assert!(!scrubbed.contains("sk-proj-1234567890abcdef"));
        assert!(scrubbed.contains("[REDACTED "));
        assert!(scrubbed.contains("claude-sonnet"));
    }
}
