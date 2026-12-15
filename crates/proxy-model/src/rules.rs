#![forbid(unsafe_code)]

use crate::flow::{BreakpointPhase, HeaderEntry};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// URL/host wildcard matcher where `*` matches any sequence of characters (including `/`)
/// and `?` matches any single character — matching Fiddler/Proxyman/Charles rule semantics.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SslMode {
    /// Intercept everything except hosts matching `denylist`.
    Denylist,
    /// Passthrough everything except hosts matching `allowlist`.
    Allowlist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslRules {
    pub mode: SslMode,
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
}

impl Default for SslRules {
    fn default() -> Self {
        Self {
            mode: SslMode::Denylist,
            allowlist: vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "api.openai.com".into(),
                "api.anthropic.com".into(),
                "generativelanguage.googleapis.com".into(),
                "openrouter.ai".into(),
            ],
            // Default pinned / OS-critical endpoints that should never break.
            denylist: vec![
                "*.update.microsoft.com".into(),
                "*.windowsupdate.com".into(),
                "*.dl.delivery.mp.microsoft.com".into(),
                "*.delivery.mp.microsoft.com".into(),
                "*.microsoftonline.com".into(),
                "*.discord.gg".into(),
                "*.discordapp.com".into(),
                "gateway.discord.gg".into(),
                "*.apple.com".into(),
                "*.icloud.com".into(),
            ],
        }
    }
}

impl SslRules {
    pub fn should_mitm(&self, host: &str) -> bool {
        let host_lc = host.to_ascii_lowercase();
        let matches_any = |patterns: &[String]| {
            patterns
                .iter()
                .any(|p| wildcard_match(&p.to_ascii_lowercase(), &host_lc))
        };
        match self.mode {
            SslMode::Denylist => !matches_any(&self.denylist),
            SslMode::Allowlist => matches_any(&self.allowlist),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreakpointMatchPhase {
    Request,
    Response,
    Both,
}

impl BreakpointMatchPhase {
    pub fn matches(self, phase: BreakpointPhase) -> bool {
        matches!(
            (self, phase),
            (Self::Both, _)
                | (Self::Request, BreakpointPhase::Request)
                | (Self::Response, BreakpointPhase::Response)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointRule {
    pub id: String,
    pub enabled: bool,
    pub host_glob: String,
    pub path_glob: String,
    pub method: Option<String>,
    pub phase: BreakpointMatchPhase,
}

impl BreakpointRule {
    pub fn new(
        host_glob: impl Into<String>,
        path_glob: impl Into<String>,
        method: Option<String>,
        phase: BreakpointMatchPhase,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            enabled: true,
            host_glob: host_glob.into(),
            path_glob: path_glob.into(),
            method,
            phase,
        }
    }

    pub fn matches(&self, host: &str, path: &str, method: &str, phase: BreakpointPhase) -> bool {
        if !self.enabled || !self.phase.matches(phase) {
            return false;
        }
        if let Some(m) = &self.method
            && !m.eq_ignore_ascii_case(method)
        {
            return false;
        }
        wildcard_match(
            &self.host_glob.to_ascii_lowercase(),
            &host.to_ascii_lowercase(),
        ) && wildcard_match(&self.path_glob, path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockRule {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub match_glob: String,
    pub method: Option<String>,
    pub status: u16,
    pub headers: Vec<HeaderEntry>,
    /// Inline body or `None` if `local_file` is used.
    pub body: Option<String>,
    /// Optional Map Local file path.
    pub local_file: Option<String>,
    pub delay_ms: u64,
}

impl MockRule {
    pub fn matches(&self, url: &str, method: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(m) = &self.method
            && !m.eq_ignore_ascii_case(method)
        {
            return false;
        }
        wildcard_match(&self.match_glob, url)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MapRemoteRule {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub match_glob: String,
    pub target_base: String,
}

impl MapRemoteRule {
    pub fn rewrite(&self, url: &str) -> Option<String> {
        if !self.enabled || !wildcard_match(&self.match_glob, url) {
            return None;
        }
        let parsed = url::Url::parse(url).ok()?;
        let mut target = url::Url::parse(&self.target_base).ok()?;
        let base_path = target.path().trim_end_matches('/');
        let req_path = parsed.path();
        let joined = if base_path.is_empty() {
            req_path.to_string()
        } else {
            format!("{base_path}/{}", req_path.trim_start_matches('/'))
        };
        target.set_path(&joined);
        target.set_query(parsed.query());
        Some(target.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrottlePreset {
    #[default]
    None,
    Fast4g,
    Slow3g,
    HighLatency,
    Chaos503,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottleConfig {
    pub preset: ThrottlePreset,
    pub latency_ms: u64,
    pub jitter_ms: u64,
    pub bandwidth_kbps: Option<u64>,
    /// Percentage (0..=100) of requests to fail with HTTP 503 for resilience testing.
    pub chaos_503_pct: u8,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self::from_preset(ThrottlePreset::None)
    }
}

impl ThrottleConfig {
    pub fn from_preset(preset: ThrottlePreset) -> Self {
        match preset {
            ThrottlePreset::None => Self {
                preset,
                latency_ms: 0,
                jitter_ms: 0,
                bandwidth_kbps: None,
                chaos_503_pct: 0,
            },
            ThrottlePreset::Fast4g => Self {
                preset,
                latency_ms: 40,
                jitter_ms: 10,
                bandwidth_kbps: Some(10_000),
                chaos_503_pct: 0,
            },
            ThrottlePreset::Slow3g => Self {
                preset,
                latency_ms: 250,
                jitter_ms: 60,
                bandwidth_kbps: Some(750),
                chaos_503_pct: 0,
            },
            ThrottlePreset::HighLatency => Self {
                preset,
                latency_ms: 650,
                jitter_ms: 150,
                bandwidth_kbps: Some(4_000),
                chaos_503_pct: 0,
            },
            ThrottlePreset::Chaos503 => Self {
                preset,
                latency_ms: 120,
                jitter_ms: 80,
                bandwidth_kbps: None,
                chaos_503_pct: 15,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteTarget {
    RequestHeader,
    ResponseHeader,
    ResponseBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteRule {
    pub id: String,
    pub enabled: bool,
    pub name: String,
    pub match_glob: String,
    pub target: RewriteTarget,
    /// Header name (for header targets) or regex/substring pattern (for ResponseBody).
    pub key_or_pattern: String,
    /// Replacement value (`None` deletes the header).
    pub value: Option<String>,
}

impl RewriteRule {
    pub fn matches(&self, url: &str) -> bool {
        self.enabled && wildcard_match(&self.match_glob, url)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSet {
    pub ssl: SslRules,
    pub breakpoints: Vec<BreakpointRule>,
    pub mocks: Vec<MockRule>,
    pub map_remotes: Vec<MapRemoteRule>,
    #[serde(default)]
    pub rewrites: Vec<RewriteRule>,
    #[serde(default)]
    pub throttle: ThrottleConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
pub enum BreakpointResolution {
    Continue,
    Abort,
    Mutate {
        status: Option<u16>,
        headers: Option<Vec<HeaderEntry>>,
        body: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssl_denylist_bypasses_windows_update_and_discord() {
        let rules = SslRules::default();
        assert!(!rules.should_mitm("au.download.windowsupdate.com"));
        assert!(!rules.should_mitm("gateway.discord.gg"));
        assert!(rules.should_mitm("api.anthropic.com"));
        assert!(rules.should_mitm("api.example.com"));
    }

    #[test]
    fn ssl_allowlist_only_mitms_listed_hosts() {
        let rules = SslRules {
            mode: SslMode::Allowlist,
            ..Default::default()
        };
        assert!(rules.should_mitm("api.openai.com"));
        assert!(!rules.should_mitm("bank.example.com"));
    }

    #[test]
    fn map_remote_preserves_path_and_query() {
        let rule = MapRemoteRule {
            id: "1".into(),
            enabled: true,
            name: "prod-to-local".into(),
            match_glob: "https://api.prod.example.com/*".into(),
            target_base: "http://127.0.0.1:4000".into(),
        };
        let out = rule
            .rewrite("https://api.prod.example.com/v1/users?limit=10")
            .unwrap();
        assert_eq!(out, "http://127.0.0.1:4000/v1/users?limit=10");
    }
}
