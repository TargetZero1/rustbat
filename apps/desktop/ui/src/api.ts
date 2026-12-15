import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AiInspection,
  FlowDetail,
  FlowSummary,
  GraphQlView,
  HeaderEntry,
  ProtoDecodeResult,
  ProxyStatus,
  RuleSet,
  StreamFrame,
  ThrottlePreset,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
    __RUSTBAT_MOCK__?: {
      status: ProxyStatus;
      flows: FlowSummary[];
      details: Record<string, FlowDetail>;
      ai: Record<string, AiInspection>;
      frames: Record<string, StreamFrame[]>;
      rules: RuleSet;
    };
  }
}

export const isTauri = () => typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);

export async function getProxyStatus(): Promise<ProxyStatus> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.status;
  return invoke("cmd_get_status");
}

export async function toggleProxy(listenPort: number): Promise<ProxyStatus> {
  return invoke("cmd_toggle_proxy", { port: listenPort });
}

export async function toggleSystemProxy(enable: boolean): Promise<ProxyStatus> {
  return invoke("cmd_toggle_system_proxy", { enable });
}

export async function installRootCa(): Promise<ProxyStatus> {
  return invoke("cmd_install_ca");
}

export async function uninstallRootCa(): Promise<ProxyStatus> {
  return invoke("cmd_uninstall_ca");
}

export async function launchProxiedTerminal(): Promise<void> {
  return invoke("cmd_launch_terminal");
}

export async function listFlows(query: string, limit = 1000): Promise<FlowSummary[]> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.flows;
  return invoke("cmd_list_flows", { query: query || null, limit });
}

export async function getFlowDetail(
  flowId: string,
  includeSecrets = false
): Promise<FlowDetail | null> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.details[flowId] ?? null;
  return invoke("cmd_get_flow_detail", { flowId, includeSecrets });
}

export async function getAiInspection(
  flowId: string,
  includeSecrets = false
): Promise<AiInspection | null> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.ai[flowId] ?? null;
  return invoke("cmd_get_ai_inspection", { flowId, includeSecrets });
}

export async function getStreamFrames(flowId: string): Promise<StreamFrame[]> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.frames[flowId] ?? [];
  return invoke("cmd_get_stream_frames", { flowId, offset: 0, limit: 500 });
}

export async function decodeProtobuf(
  flowId: string,
  side: "request" | "response"
): Promise<ProtoDecodeResult | null> {
  if (!isTauri()) return null;
  return invoke("cmd_decode_protobuf", { flowId, side });
}

export async function exportSnippet(
  flowId: string,
  format: "curl" | "fetch" | "python" | "rust",
  includeSecrets = false
): Promise<string> {
  if (!isTauri()) return `curl -X GET 'https://example.com'`;
  return invoke("cmd_export_snippet", { flowId, format, includeSecrets });
}

export async function replayFlow(args: {
  flowId: string;
  method?: string;
  url?: string;
  setHeaders?: HeaderEntry[];
  bodyOverride?: string;
}): Promise<FlowSummary> {
  return invoke("cmd_replay_flow", {
    flowId: args.flowId,
    method: args.method ?? null,
    url: args.url ?? null,
    setHeaders: args.setHeaders ?? [],
    bodyOverride: args.bodyOverride ?? null,
  });
}

export async function resolveBreakpoint(args: {
  flowId: string;
  decision: "continue" | "abort" | "mutate";
  status?: number;
  body?: string;
}): Promise<void> {
  return invoke("cmd_resolve_breakpoint", {
    flowId: args.flowId,
    decision: args.decision,
    status: args.status ?? null,
    body: args.body ?? null,
  });
}

export async function getRules(): Promise<RuleSet> {
  if (!isTauri() && window.__RUSTBAT_MOCK__) return window.__RUSTBAT_MOCK__.rules;
  return invoke("cmd_get_rules");
}

export async function saveRules(rules: RuleSet): Promise<void> {
  if (!isTauri()) return;
  return invoke("cmd_save_rules", { rules });
}

export async function bypassSslHost(host: string): Promise<RuleSet> {
  return invoke("cmd_bypass_ssl_host", { host });
}

export async function clearFlows(): Promise<void> {
  if (!isTauri()) return;
  return invoke("cmd_clear_flows");
}

export async function sendCustomRequest(args: {
  method: string;
  url: string;
  headers: HeaderEntry[];
  body: string;
}): Promise<FlowSummary> {
  return invoke("cmd_send_custom_request", args);
}

export async function getGraphQl(
  flowId: string,
  includeSecrets = false
): Promise<GraphQlView | null> {
  if (!isTauri()) return null;
  return invoke("cmd_get_graphql", { flowId, includeSecrets });
}

export async function setThrottle(preset: ThrottlePreset): Promise<RuleSet> {
  if (!isTauri()) {
    return {
      ssl: { mode: "denylist", allowlist: [], denylist: [] },
      breakpoints: [],
      mocks: [],
      map_remotes: [],
      rewrites: [],
      throttle: { preset, latency_ms: 0, jitter_ms: 0, chaos_503_pct: 0 },
    };
  }
  return invoke("cmd_set_throttle", { preset });
}

export async function importHar(harJson: string): Promise<number> {
  return invoke("cmd_import_har", { harJson });
}

export async function exportHar(includeSecrets = false): Promise<string> {
  return invoke("cmd_export_har", { includeSecrets, limit: 500 });
}

export async function setWindowTheme(theme: "obsidian" | "lab"): Promise<void> {
  if (!isTauri()) return;
  return invoke("cmd_set_window_theme", { dark: theme === "obsidian" });
}

export async function subscribeProxyEvents(
  handler: (event: Record<string, unknown>) => void
): Promise<UnlistenFn> {
  if (!isTauri()) return () => {};
  return listen<Record<string, unknown>>("proxy-event", (ev) => handler(ev.payload));
}
