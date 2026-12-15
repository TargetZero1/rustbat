#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http1,
    Http2,
    WebSocket,
    Sse,
    Grpc,
    GraphQl,
    Llm,
    Mcp,
    Tunnel,
}

impl Protocol {
    pub fn as_badge(self) -> &'static str {
        match self {
            Self::Http1 => "H1",
            Self::Http2 => "H2",
            Self::WebSocket => "WS",
            Self::Sse => "SSE",
            Self::Grpc => "gRPC",
            Self::GraphQl => "GQL",
            Self::Llm => "LLM",
            Self::Mcp => "MCP",
            Self::Tunnel => "TLS",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2 => "http2",
            Self::WebSocket => "websocket",
            Self::Sse => "sse",
            Self::Grpc => "grpc",
            Self::GraphQl => "graphql",
            Self::Llm => "llm",
            Self::Mcp => "mcp",
            Self::Tunnel => "tunnel",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "h1" | "http" | "http1" | "http/1.1" => Some(Self::Http1),
            "h2" | "http2" | "http/2" => Some(Self::Http2),
            "ws" | "wss" | "websocket" => Some(Self::WebSocket),
            "sse" | "events" => Some(Self::Sse),
            "grpc" => Some(Self::Grpc),
            "gql" | "graphql" => Some(Self::GraphQl),
            "llm" | "ai" => Some(Self::Llm),
            "mcp" => Some(Self::Mcp),
            "tls" | "tunnel" | "passthrough" => Some(Self::Tunnel),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowState {
    Active,
    Paused,
    Completed,
    Error,
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreakpointPhase {
    Request,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

impl HeaderEntry {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimingBreakdown {
    pub started_at_ms: i64,
    pub dns_ms: Option<f64>,
    pub tcp_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub ttft_ms: Option<f64>,
    pub total_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FrameDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamFrame {
    pub index: u64,
    pub ts_ms: i64,
    pub direction: FrameDirection,
    pub opcode: String,
    pub size: usize,
    pub payload_text: Option<String>,
    pub payload_b64: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmSummary {
    pub provider: String,
    pub model: Option<String>,
    pub stream: bool,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub reasoning_tokens: Option<u64>,
    pub ttft_ms: Option<f64>,
    pub tps: Option<f64>,
    pub estimated_cost_usd: Option<f64>,
    pub stop_reason: Option<String>,
    pub tool_calls_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSummary {
    pub id: String,
    pub seq: u64,
    pub started_at_ms: i64,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub url: String,
    pub status: Option<u16>,
    pub protocol: Protocol,
    pub state: FlowState,
    pub paused_phase: Option<BreakpointPhase>,
    pub req_bytes: u64,
    pub res_bytes: u64,
    pub duration_ms: Option<f64>,
    #[serde(default)]
    pub dns_ms: Option<f64>,
    #[serde(default)]
    pub tcp_ms: Option<f64>,
    #[serde(default)]
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub content_type: Option<String>,
    pub process: Option<ProcessInfo>,
    pub llm: Option<LlmSummary>,
    #[serde(default)]
    pub graphql_op: Option<String>,
    pub error: Option<String>,
    pub tls_pinning_suspected: bool,
    pub mocked: bool,
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowDetail {
    pub summary: FlowSummary,
    pub http_version: String,
    pub timing: TimingBreakdown,
    pub req_headers: Vec<HeaderEntry>,
    pub res_headers: Vec<HeaderEntry>,
    pub req_body_text: Option<String>,
    pub req_body_b64: Option<String>,
    pub req_body_size: u64,
    pub req_body_truncated: bool,
    pub res_body_text: Option<String>,
    pub res_body_b64: Option<String>,
    pub res_body_size: u64,
    pub res_body_truncated: bool,
    pub req_sha256: Option<String>,
    pub res_sha256: Option<String>,
    pub stream_frames_count: u64,
    pub grpc_status: Option<i32>,
    pub grpc_message: Option<String>,
    pub notes: Option<String>,
}

impl FlowDetail {
    pub fn new_id() -> String {
        Uuid::new_v4().to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyEvent {
    FlowStarted {
        summary: FlowSummary,
    },
    FlowUpdated {
        summary: FlowSummary,
    },
    FlowPaused {
        id: String,
        phase: BreakpointPhase,
    },
    StreamFrameAdded {
        flow_id: String,
        frame: StreamFrame,
    },
    FlowCompleted {
        summary: FlowSummary,
    },
    ProxyStateChanged {
        listening: bool,
        port: u16,
        system_proxy: bool,
    },
    RulesChanged,
}
