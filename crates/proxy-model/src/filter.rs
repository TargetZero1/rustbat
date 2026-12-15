#![forbid(unsafe_code)]

use crate::flow::{FlowSummary, Protocol};
use glob_match::glob_match;

/// Parsed Wireshark/Proxyman-style flow filter query.
/// Supports tokens such as:
/// `proto:llm status:>=400 host:api.anthropic.com method:post dur:>1000ms proc:node.exe body:"tool_use" free-text`
#[derive(Debug, Clone, Default)]
pub struct FlowQuery {
    pub protocol: Option<Protocol>,
    pub method: Option<String>,
    pub host: Option<String>,
    pub process: Option<String>,
    pub status_min: Option<u16>,
    pub status_max: Option<u16>,
    pub dur_min_ms: Option<f64>,
    pub dur_max_ms: Option<f64>,
    pub body_terms: Vec<String>,
    pub text_terms: Vec<String>,
    pub errors_only: bool,
}

pub fn parse_query(raw: &str) -> FlowQuery {
    let mut q = FlowQuery::default();
    for token in split_tokens(raw) {
        if let Some((key, val)) = token.split_once(':') {
            let v = val.trim_matches('"');
            match key.to_ascii_lowercase().as_str() {
                "proto" | "protocol" => {
                    q.protocol = Protocol::from_str_loose(v);
                }
                "method" | "m" => {
                    q.method = Some(v.to_ascii_uppercase());
                }
                "host" | "domain" => {
                    q.host = Some(v.to_ascii_lowercase());
                }
                "proc" | "process" | "app" => {
                    q.process = Some(v.to_ascii_lowercase());
                }
                "status" | "code" => {
                    parse_status_expr(v, &mut q);
                }
                "dur" | "duration" | "time" => {
                    parse_dur_expr(v, &mut q);
                }
                "body" => {
                    if !v.is_empty() {
                        q.body_terms.push(v.to_string());
                    }
                }
                "is" if v.eq_ignore_ascii_case("error") || v.eq_ignore_ascii_case("err") => {
                    q.errors_only = true;
                }
                _ => q.text_terms.push(token.to_ascii_lowercase()),
            }
        } else if !token.is_empty() {
            q.text_terms
                .push(token.trim_matches('"').to_ascii_lowercase());
        }
    }
    q
}

fn split_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_status_expr(v: &str, q: &mut FlowQuery) {
    if let Some(rest) = v.strip_prefix(">=") {
        q.status_min = rest.parse().ok();
    } else if let Some(rest) = v.strip_prefix('>') {
        q.status_min = rest.parse::<u16>().ok().map(|n| n.saturating_add(1));
    } else if let Some(rest) = v.strip_prefix("<=") {
        q.status_max = rest.parse().ok();
    } else if let Some(rest) = v.strip_prefix('<') {
        q.status_max = rest.parse::<u16>().ok().map(|n| n.saturating_sub(1));
    } else if v.len() == 3 && v.ends_with("xx") {
        if let Some(d) = v.chars().next().and_then(|c| c.to_digit(10)) {
            let base = (d as u16) * 100;
            q.status_min = Some(base);
            q.status_max = Some(base + 99);
        }
    } else if let Ok(exact) = v.parse::<u16>() {
        q.status_min = Some(exact);
        q.status_max = Some(exact);
    }
}

fn parse_dur_expr(v: &str, q: &mut FlowQuery) {
    let parse_ms = |s: &str| -> Option<f64> {
        let s = s.trim().to_ascii_lowercase();
        if let Some(ms) = s.strip_suffix("ms") {
            ms.parse().ok()
        } else if let Some(sec) = s.strip_suffix('s') {
            sec.parse::<f64>().ok().map(|x| x * 1000.0)
        } else {
            s.parse().ok()
        }
    };
    if let Some(rest) = v.strip_prefix(">=").or_else(|| v.strip_prefix('>')) {
        q.dur_min_ms = parse_ms(rest);
    } else if let Some(rest) = v.strip_prefix("<=").or_else(|| v.strip_prefix('<')) {
        q.dur_max_ms = parse_ms(rest);
    }
}

impl FlowQuery {
    pub fn matches_summary(&self, f: &FlowSummary) -> bool {
        if let Some(p) = self.protocol
            && f.protocol != p
        {
            return false;
        }
        if let Some(m) = &self.method
            && !f.method.eq_ignore_ascii_case(m)
        {
            return false;
        }
        if let Some(h) = &self.host {
            let host_lc = f.host.to_ascii_lowercase();
            let matched = if h.contains('*') {
                glob_match(h, &host_lc)
            } else {
                host_lc.contains(h)
            };
            if !matched {
                return false;
            }
        }
        if let Some(proc_filter) = &self.process {
            let Some(p) = &f.process else {
                return false;
            };
            if !p.name.to_ascii_lowercase().contains(proc_filter) {
                return false;
            }
        }
        if let Some(min) = self.status_min {
            let Some(st) = f.status else {
                return false;
            };
            if st < min {
                return false;
            }
        }
        if let Some(max) = self.status_max {
            let Some(st) = f.status else {
                return false;
            };
            if st > max {
                return false;
            }
        }
        if let Some(min_d) = self.dur_min_ms {
            let Some(d) = f.duration_ms else {
                return false;
            };
            if d < min_d {
                return false;
            }
        }
        if let Some(max_d) = self.dur_max_ms {
            let Some(d) = f.duration_ms else {
                return false;
            };
            if d > max_d {
                return false;
            }
        }
        if self.errors_only {
            let is_err = f.error.is_some() || f.status.is_some_and(|s| s >= 400);
            if !is_err {
                return false;
            }
        }
        for term in &self.text_terms {
            let hay = format!(
                "{} {} {} {}",
                f.method,
                f.url,
                f.content_type.as_deref().unwrap_or(""),
                f.llm
                    .as_ref()
                    .and_then(|l| l.model.as_deref())
                    .unwrap_or("")
            )
            .to_ascii_lowercase();
            if !hay.contains(term) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compound_query() {
        let q = parse_query(
            r#"proto:llm status:>=400 host:api.anthropic.com dur:>1.5s body:"tool_use""#,
        );
        assert_eq!(q.protocol, Some(Protocol::Llm));
        assert_eq!(q.status_min, Some(400));
        assert_eq!(q.host.as_deref(), Some("api.anthropic.com"));
        assert_eq!(q.dur_min_ms, Some(1500.0));
        assert_eq!(q.body_terms, vec!["tool_use"]);
    }
}
