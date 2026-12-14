#![forbid(unsafe_code)]

use proxy_model::{FlowDetail, HeaderEntry};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeMap;

const VOLATILE_HEADERS: &[&str] = &[
    "date",
    "etag",
    "age",
    "expires",
    "x-request-id",
    "x-amzn-requestid",
    "cf-ray",
    "server-timing",
    "content-length",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderDiff {
    pub name: String,
    pub left: Option<String>,
    pub right: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffLine {
    pub tag: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowDiff {
    pub flow_a: String,
    pub flow_b: String,
    pub status_a: Option<u16>,
    pub status_b: Option<u16>,
    pub duration_delta_ms: Option<f64>,
    pub req_header_diffs: Vec<HeaderDiff>,
    pub res_header_diffs: Vec<HeaderDiff>,
    pub req_body_diff: Vec<DiffLine>,
    pub res_body_diff: Vec<DiffLine>,
}

pub fn diff_flows(a: &FlowDetail, b: &FlowDetail, ignore_volatile: bool) -> FlowDiff {
    let duration_delta_ms = match (a.summary.duration_ms, b.summary.duration_ms) {
        (Some(da), Some(db)) => Some(((db - da) * 100.0).round() / 100.0),
        _ => None,
    };

    FlowDiff {
        flow_a: a.summary.id.clone(),
        flow_b: b.summary.id.clone(),
        status_a: a.summary.status,
        status_b: b.summary.status,
        duration_delta_ms,
        req_header_diffs: diff_header_list(&a.req_headers, &b.req_headers, ignore_volatile),
        res_header_diffs: diff_header_list(&a.res_headers, &b.res_headers, ignore_volatile),
        req_body_diff: diff_pretty_text(
            a.req_body_text.as_deref().unwrap_or(""),
            b.req_body_text.as_deref().unwrap_or(""),
        ),
        res_body_diff: diff_pretty_text(
            a.res_body_text.as_deref().unwrap_or(""),
            b.res_body_text.as_deref().unwrap_or(""),
        ),
    }
}

fn diff_header_list(
    left: &[HeaderEntry],
    right: &[HeaderEntry],
    ignore_volatile: bool,
) -> Vec<HeaderDiff> {
    let to_map = |list: &[HeaderEntry]| {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        for h in list {
            let k = h.name.to_ascii_lowercase();
            if ignore_volatile && VOLATILE_HEADERS.contains(&k.as_str()) {
                continue;
            }
            m.entry(k)
                .and_modify(|v| {
                    v.push_str(", ");
                    v.push_str(&h.value);
                })
                .or_insert_with(|| h.value.clone());
        }
        m
    };

    let lm = to_map(left);
    let rm = to_map(right);
    let mut keys: Vec<String> = lm.keys().chain(rm.keys()).cloned().collect();
    keys.sort();
    keys.dedup();

    keys.into_iter()
        .filter_map(|k| {
            let lv = lm.get(&k).cloned();
            let rv = rm.get(&k).cloned();
            if lv != rv {
                Some(HeaderDiff {
                    name: k,
                    left: lv,
                    right: rv,
                })
            } else {
                None
            }
        })
        .collect()
}

fn diff_pretty_text(left: &str, right: &str) -> Vec<DiffLine> {
    let norm = |s: &str| {
        serde_json::from_str::<serde_json::Value>(s)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
            .unwrap_or_else(|| s.to_string())
    };
    let la = norm(left);
    let rb = norm(right);
    if la == rb {
        return Vec::new();
    }
    let diff = TextDiff::from_lines(&la, &rb);
    diff.iter_all_changes()
        .take(400)
        .map(|c| DiffLine {
            tag: match c.tag() {
                ChangeTag::Delete => "-".into(),
                ChangeTag::Insert => "+".into(),
                ChangeTag::Equal => " ".into(),
            },
            text: c.value().trim_end_matches('\n').to_string(),
        })
        .collect()
}
