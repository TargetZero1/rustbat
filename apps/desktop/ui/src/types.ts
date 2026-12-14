export type Protocol =
  | "http1"
  | "http2"
  | "websocket"
  | "sse"
  | "grpc"
  | "graphql"
  | "llm"
  | "mcp"
  | "tunnel";

export type FlowState = "active" | "paused" | "completed" | "error" | "passthrough";
export type BreakpointPhase = "request" | "response";

export interface HeaderEntry {
  name: string;
  value: string;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  exe_path?: string | null;
}

export interface TimingBreakdown {
  started_at_ms: number;
  dns_ms?: number | null;
  tcp_ms?: number | null;
  tls_ms?: number | null;
  ttfb_ms?: number | null;
  ttft_ms?: number | null;
  total_ms?: number | null;
}

export interface LlmSummary {
  provider: string;
  model?: string | null;
  stream: boolean;
  input_tokens?: number | null;
  output_tokens?: number | null;
  cached_tokens?: number | null;
  reasoning_tokens?: number | null;
  ttft_ms?: number | null;
  tps?: number | null;
  estimated_cost_usd?: number | null;
  stop_reason?: string | null;
  tool_calls_count: number;
}

export interface FlowSummary {
  id: string;
  seq: number;
  started_at_ms: number;
  method: string;
  scheme: string;
  host: string;
  path: string;
  url: string;
  status?: number | null;
  protocol: Protocol;
  state: FlowState;
  paused_phase?: BreakpointPhase | null;
  req_bytes: number;
  res_bytes: number;
  duration_ms?: number | null;
  dns_ms?: number | null;
  tcp_ms?: number | null;
  tls_ms?: number | null;
  ttfb_ms?: number | null;
  content_type?: string | null;
  process?: ProcessInfo | null;
  llm?: LlmSummary | null;
  graphql_op?: string | null;
  error?: string | null;
  tls_pinning_suspected: boolean;
  mocked: boolean;
  replayed: boolean;
}

export interface FlowDetail {
  summary: FlowSummary;
  http_version: string;
  timing: TimingBreakdown;
  req_headers: HeaderEntry[];
  res_headers: HeaderEntry[];
  req_body_text?: string | null;
  req_body_b64?: string | null;
  req_body_size: number;
  req_body_truncated: boolean;
  res_body_text?: string | null;
  res_body_b64?: string | null;
  res_body_size: number;
  res_body_truncated: boolean;
  req_sha256?: string | null;
  res_sha256?: string | null;
  stream_frames_count: number;
  grpc_status?: number | null;
  grpc_message?: string | null;
  notes?: string | null;
}

export interface StreamFrame {
  index: number;
  ts_ms: number;
  direction: "clienttoserver" | "servertoclient";
  opcode: string;
  size: number;
  payload_text?: string | null;
  payload_b64?: string | null;
}

export interface LlmMessage {
  role: string;
  content: string;
}

export interface LlmToolCall {
  id: string;
  name: string;
  arguments: string;
}

export interface LlmTurnView {
  summary: LlmSummary;
  system?: string | null;
  messages: LlmMessage[];
  thinking?: string | null;
  assistant_output: string;
  tool_calls: LlmToolCall[];
}

export interface McpCallView {
  jsonrpc_id?: unknown;
  method: string;
  tool_name?: string | null;
  params?: unknown;
  result?: unknown;
  error?: unknown;
}

export interface AiInspection {
  kind: "llm" | "mcp";
  turn?: LlmTurnView;
  call?: McpCallView;
}

export interface ProxyStatus {
  listening: boolean;
  port: number;
  system_proxy: boolean;
  ca_trusted: boolean;
  ca_sha256: string;
  ca_pem_path: string;
  flow_count: number;
  paused_flows: string[];
  redaction_enabled: boolean;
}

export interface SslRules {
  mode: "denylist" | "allowlist";
  allowlist: string[];
  denylist: string[];
}

export interface BreakpointRule {
  id: string;
  enabled: boolean;
  host_glob: string;
  path_glob: string;
  method?: string | null;
  phase: "request" | "response" | "both";
}

export interface MockRule {
  id: string;
  enabled: boolean;
  name: string;
  match_glob: string;
  method?: string | null;
  status: number;
  headers: HeaderEntry[];
  body?: string | null;
  local_file?: string | null;
  delay_ms: number;
}

export interface MapRemoteRule {
  id: string;
  enabled: boolean;
  name: string;
  match_glob: string;
  target_base: string;
}

export type ThrottlePreset = "none" | "fast4g" | "slow3g" | "high_latency" | "chaos503";

export interface ThrottleConfig {
  preset: ThrottlePreset;
  latency_ms: number;
  jitter_ms: number;
  bandwidth_kbps?: number | null;
  chaos_503_pct: number;
}

export interface RewriteRule {
  id: string;
  enabled: boolean;
  name: string;
  match_glob: string;
  target: "request_header" | "response_header" | "response_body";
  key_or_pattern: string;
  value?: string | null;
}

export interface GraphQlView {
  operation_type: string;
  operation_name?: string | null;
  query: string;
  variables?: unknown;
  errors?: unknown;
}

export interface RuleSet {
  ssl: SslRules;
  breakpoints: BreakpointRule[];
  mocks: MockRule[];
  map_remotes: MapRemoteRule[];
  rewrites?: RewriteRule[];
  throttle?: ThrottleConfig;
}

export interface ProtoDecodeResult {
  format: "grpc" | "protobuf";
  frames?: Array<{
    index: number;
    compressed: boolean;
    length: number;
    fields: Array<{ field_number: number; wire_type: number; value: unknown }>;
    raw_hex: string;
  }>;
  fields?: Array<{ field_number: number; wire_type: number; value: unknown }>;
}
