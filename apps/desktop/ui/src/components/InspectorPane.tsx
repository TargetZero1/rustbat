import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Copy,
  GitCompare,
  PauseCircle,
  Play,
  RefreshCw,
  ShieldOff,
  Wand2,
  XCircle,
} from "lucide-react";
import type {
  AiInspection,
  FlowDetail,
  GraphQlView,
  ProtoDecodeResult,
  StreamFrame,
} from "../types";
import {
  decodeProtobuf,
  exportSnippet,
  getAiInspection,
  getGraphQl,
  getStreamFrames,
  resolveBreakpoint,
} from "../api";
import { CodePane, DiffPane } from "./CodePane";
import { HexDumpView, JsonTreeView } from "./DataViewers";
import { formatBytes, formatMs } from "./FlowTable";

type InspectorTab = "overview" | "headers" | "body" | "ai" | "graphql" | "frames" | "diff";
type BodyMode = "code" | "tree" | "hex";

interface InspectorPaneProps {
  detail: FlowDetail | null;
  diffDetail: FlowDetail | null;
  dark: boolean;
  includeSecrets: boolean;
  onToggleSecrets: () => void;
  onReplay: () => void;
  onOpenComposer: () => void;
  onMockFromResponse: (id: string) => void;
  onPinDiff: (id: string) => void;
  onAddBreakpoint: (host: string, path: string, method: string) => void;
  onBypassSsl: (host: string) => void;
  onToast: (msg: string) => void;
  frameTick?: number;
  height?: number;
  width?: number;
}

export function InspectorPane({
  detail,
  diffDetail,
  dark,
  includeSecrets,
  onToggleSecrets,
  onReplay,
  onOpenComposer,
  onMockFromResponse,
  onPinDiff,
  onAddBreakpoint,
  onBypassSsl,
  onToast,
  frameTick = 0,
  height,
  width,
}: InspectorPaneProps) {
  const [tab, setTab] = useState<InspectorTab>("body");
  const [bodyMode, setBodyMode] = useState<BodyMode>("code");
  const [ai, setAi] = useState<AiInspection | null>(null);
  const [gql, setGql] = useState<GraphQlView | null>(null);
  const [frames, setFrames] = useState<StreamFrame[]>([]);
  const [protoRes, setProtoRes] = useState<ProtoDecodeResult | null>(null);
  const [bpBody, setBpBody] = useState("");
  const [bpStatus, setBpStatus] = useState("200");

  const flowId = detail?.summary.id ?? null;
  const boxStyle = width != null ? { width } : { height };

  useEffect(() => {
    setProtoRes(null);
    setAi(null);
    setGql(null);
    setFrames([]);
    if (!detail) return;
    if (detail.summary.state === "paused") {
      setBpStatus(String(detail.summary.status ?? 200));
      setBpBody(
        detail.summary.paused_phase === "request"
          ? detail.req_body_text ?? ""
          : detail.res_body_text ?? ""
      );
    }
    if (detail.summary.protocol === "llm" || detail.summary.protocol === "mcp") {
      getAiInspection(detail.summary.id, includeSecrets)
        .then(setAi)
        .catch(() => setAi(null));
    }
    if (detail.summary.protocol === "graphql" || detail.summary.graphql_op) {
      getGraphQl(detail.summary.id, includeSecrets)
        .then(setGql)
        .catch(() => setGql(null));
    }
    if (
      detail.stream_frames_count > 0 ||
      detail.summary.protocol === "websocket" ||
      detail.summary.protocol === "sse"
    ) {
      getStreamFrames(detail.summary.id)
        .then(setFrames)
        .catch(() => setFrames([]));
    }
  }, [
    flowId,
    detail?.summary.state,
    detail?.summary.paused_phase,
    detail?.stream_frames_count,
    includeSecrets,
    frameTick,
  ]);

  if (!detail) {
    return (
      <div className="inspector" style={boxStyle}>
        <div className="empty-state">
          <div>Select a flow to inspect headers, decoded bodies, LLM turns, or timing.</div>
          <div style={{ fontSize: "11px" }}>
            Shortcuts: <span className="kbd">j</span>/<span className="kbd">k</span> navigate ·{" "}
            <span className="kbd">/</span> filter · <span className="kbd">Ctrl+K</span> palette ·{" "}
            <span className="kbd">Ctrl+N</span> compose · <span className="kbd">r</span> replay
          </div>
        </div>
      </div>
    );
  }

  const s = detail.summary;
  const isAi = s.protocol === "llm" || s.protocol === "mcp";
  const isGql = s.protocol === "graphql" || Boolean(s.graphql_op);
  const isImageRes =
    Boolean(detail.res_body_b64) &&
    Boolean(s.content_type?.toLowerCase().startsWith("image/"));
  const hasFrames =
    detail.stream_frames_count > 0 || s.protocol === "websocket" || s.protocol === "sse";

  const copyCurl = async () => {
    try {
      const snippet = await exportSnippet(s.id, "curl", includeSecrets);
      await navigator.clipboard.writeText(snippet);
      onToast(includeSecrets ? "Copied raw cURL" : "Copied redacted cURL");
    } catch (e) {
      onToast(`Copy failed: ${String(e)}`);
    }
  };

  const handleDecodeProto = async () => {
    try {
      const res = await decodeProtobuf(s.id, "response");
      setProtoRes(res);
      if (!res) onToast("Body does not decode as Protobuf/gRPC wire format");
    } catch (e) {
      onToast(`Protobuf decode error: ${String(e)}`);
    }
  };

  const handleBp = async (decision: "continue" | "abort" | "mutate") => {
    try {
      await resolveBreakpoint({
        flowId: s.id,
        decision,
        status: decision === "mutate" ? Number(bpStatus) || undefined : undefined,
        body: decision === "mutate" ? bpBody : undefined,
      });
      onToast(`Breakpoint ${decision}`);
    } catch (e) {
      onToast(`Breakpoint error: ${String(e)}`);
    }
  };

  return (
    <div className="inspector" style={boxStyle}>
      {s.state === "paused" && (
        <div className="bp-banner">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <PauseCircle size={15} />
            <strong className="mono">
              PAUSED AT {(s.paused_phase ?? "request").toUpperCase()} BREAKPOINT
            </strong>
            <span className="mono" style={{ fontSize: 11.5 }}>
              {s.method} {s.host}
              {s.path}
            </span>
          </div>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            {s.paused_phase === "response" && (
              <input
                className="input mono"
                style={{ width: 64, height: 25 }}
                value={bpStatus}
                onChange={(e) => setBpStatus(e.target.value)}
                title="Override HTTP status"
              />
            )}
            <button className="btn btn-active" onClick={() => handleBp("continue")}>
              <Play size={12} /> Continue
            </button>
            <button className="btn btn-warn" onClick={() => handleBp("mutate")}>
              Apply Edit & Resume
            </button>
            <button className="btn btn-danger" onClick={() => handleBp("abort")}>
              <XCircle size={12} /> Abort
            </button>
          </div>
        </div>
      )}

      {s.tls_pinning_suspected && (
        <div className="bp-banner" style={{ background: "var(--err-bg)", color: "var(--err)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertTriangle size={14} />
            <span>
              Client rejected TLS handshake for <strong className="mono">{s.host}</strong> (likely
              certificate pinning or untrusted Root CA).
            </span>
          </div>
          <button className="btn btn-danger" onClick={() => onBypassSsl(s.host)}>
            <ShieldOff size={12} /> Bypass SSL for {s.host}
          </button>
        </div>
      )}

      <div className="inspector-bar">
        <div className="tabs">
          <button className={`tab${tab === "body" ? " active" : ""}`} onClick={() => setTab("body")}>
            Body
          </button>
          <button
            className={`tab${tab === "headers" ? " active" : ""}`}
            onClick={() => setTab("headers")}
          >
            Headers ({detail.req_headers.length}/{detail.res_headers.length})
          </button>
          <button
            className={`tab${tab === "overview" ? " active" : ""}`}
            onClick={() => setTab("overview")}
          >
            Timing
          </button>
          {isAi && (
            <button className={`tab${tab === "ai" ? " active" : ""}`} onClick={() => setTab("ai")}>
              {s.protocol === "mcp" ? "MCP Call" : "LLM Turn"}
            </button>
          )}
          {isGql && (
            <button
              className={`tab${tab === "graphql" ? " active" : ""}`}
              onClick={() => setTab("graphql")}
            >
              GraphQL
            </button>
          )}
          {hasFrames && (
            <button
              className={`tab${tab === "frames" ? " active" : ""}`}
              onClick={() => setTab("frames")}
            >
              Frames ({frames.length || detail.stream_frames_count})
            </button>
          )}
          <button className={`tab${tab === "diff" ? " active" : ""}`} onClick={() => setTab("diff")}>
            Diff {diffDetail ? `vs #${diffDetail.summary.seq}` : ""}
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 5 }}>
          <button
            className={`btn btn-ghost${includeSecrets ? " btn-warn" : ""}`}
            onClick={onToggleSecrets}
            title="Toggle secret redaction in inspector"
          >
            {includeSecrets ? "Secrets: Visible" : "Secrets: Redacted"}
          </button>
          <button className="btn btn-ghost" onClick={onReplay} title="Replay request (r)">
            <RefreshCw size={12} /> Replay
          </button>
          <button className="btn btn-ghost" onClick={onOpenComposer} title="Edit & Replay">
            Compose
          </button>
          <button className="btn btn-ghost" onClick={copyCurl} title="Copy cURL (c)">
            <Copy size={12} /> cURL
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => onMockFromResponse(s.id)}
            title="Create local mock rule from this response"
          >
            <Wand2 size={12} /> Mock
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => onPinDiff(s.id)}
            title="Pin this flow as Diff baseline (d)"
          >
            <GitCompare size={12} /> Pin Diff
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => onAddBreakpoint(s.host, s.path.split("?")[0] || "*", s.method)}
            title="Add breakpoint on this route (b)"
          >
            Breakpoint
          </button>
        </div>
      </div>

      <div className="inspector-body">
        {tab === "body" && (
          <div className="split-two">
            <div className="split-half">
              <div className="half-header">
                <span>Request Body</span>
                <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                  {(["code", "tree", "hex"] as BodyMode[]).map((m) => (
                    <button
                      key={m}
                      className={`chip${bodyMode === m ? " active" : ""}`}
                      style={{ height: 18, fontSize: 10, padding: "0 5px", textTransform: "uppercase" }}
                      onClick={() => setBodyMode(m)}
                    >
                      {m}
                    </button>
                  ))}
                  <span className="mono" style={{ marginLeft: 4 }}>
                    {formatBytes(detail.req_body_size)}
                  </span>
                </div>
              </div>
              {s.state === "paused" && s.paused_phase === "request" ? (
                <CodePane value={bpBody} dark={dark} readOnly={false} onChange={setBpBody} />
              ) : bodyMode === "tree" ? (
                <JsonTreeView
                  raw={detail.req_body_text ?? ""}
                  onCopyPath={(p) => {
                    navigator.clipboard.writeText(p).catch(() => {});
                    onToast(`Copied JSONPath: ${p}`);
                  }}
                />
              ) : bodyMode === "hex" ? (
                <HexDumpView text={detail.req_body_text} b64={detail.req_body_b64} />
              ) : (
                <CodePane
                  value={
                    detail.req_body_text ??
                    (detail.req_body_b64 ? `[Binary base64]\n${detail.req_body_b64}` : "(empty)")
                  }
                  dark={dark}
                />
              )}
            </div>
            <div className="split-half">
              <div className="half-header">
                <span>
                  Response Body {detail.res_body_truncated ? "(preview truncated)" : ""}
                </span>
                <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  {(s.protocol === "grpc" || detail.res_body_b64) && (
                    <button
                      className="btn btn-ghost"
                      style={{ height: 20, fontSize: 10.5 }}
                      onClick={handleDecodeProto}
                    >
                      Decode Protobuf
                    </button>
                  )}
                  <span className="mono">{formatBytes(detail.res_body_size)}</span>
                </div>
              </div>
              {s.state === "paused" && s.paused_phase === "response" ? (
                <CodePane value={bpBody} dark={dark} readOnly={false} onChange={setBpBody} />
              ) : protoRes ? (
                <CodePane value={JSON.stringify(protoRes, null, 2)} dark={dark} />
              ) : isImageRes && detail.res_body_b64 ? (
                <div className="empty-state">
                  <img
                    src={`data:${s.content_type};base64,${detail.res_body_b64}`}
                    alt="Response media preview"
                    style={{ maxWidth: "100%", maxHeight: "220px", border: "1px solid var(--border)" }}
                  />
                </div>
              ) : bodyMode === "tree" ? (
                <JsonTreeView
                  raw={detail.res_body_text ?? ""}
                  onCopyPath={(p) => {
                    navigator.clipboard.writeText(p).catch(() => {});
                    onToast(`Copied JSONPath: ${p}`);
                  }}
                />
              ) : bodyMode === "hex" ? (
                <HexDumpView text={detail.res_body_text} b64={detail.res_body_b64} />
              ) : (
                <CodePane
                  value={
                    detail.res_body_text ??
                    (detail.res_body_b64 ? `[Binary base64]\n${detail.res_body_b64}` : "(empty)")
                  }
                  dark={dark}
                />
              )}
            </div>
          </div>
        )}

        {tab === "graphql" && (
          <div className="llm-wrap selectable">
            {gql ? (
              <>
                <div className="llm-metrics">
                  <div className="metric-pair">
                    <span className="metric-k">Operation</span>
                    <span className="metric-v mono">
                      {gql.operation_type} {gql.operation_name ?? "(anonymous)"}
                    </span>
                  </div>
                </div>
                <div className="turn-block">
                  <div className="turn-head">Query</div>
                  <div className="turn-content mono">{gql.query}</div>
                </div>
                {gql.variables != null && (
                  <div className="turn-block">
                    <div className="turn-head">Variables</div>
                    <div className="turn-content mono">
                      {JSON.stringify(gql.variables, null, 2)}
                    </div>
                  </div>
                )}
                {gql.errors != null && (
                  <div className="turn-block">
                    <div className="turn-head" style={{ color: "var(--err)" }}>
                      GraphQL Errors
                    </div>
                    <div className="turn-content mono">{JSON.stringify(gql.errors, null, 2)}</div>
                  </div>
                )}
              </>
            ) : (
              <div className="empty-state">No GraphQL operation parsed for this flow.</div>
            )}
          </div>
        )}

        {tab === "headers" && (
          <div className="split-two">
            <div className="split-half" style={{ overflowY: "auto" }}>
              <div className="half-header">
                <span>Request Headers</span>
                <span className="mono">{detail.req_headers.length}</span>
              </div>
              <table className="kv-table selectable">
                <tbody>
                  {detail.req_headers.map((h, i) => (
                    <tr key={`${h.name}-${i}`}>
                      <td className="kv-key mono">{h.name}</td>
                      <td className="kv-val mono">{h.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="split-half" style={{ overflowY: "auto" }}>
              <div className="half-header">
                <span>Response Headers</span>
                <span className="mono">{detail.res_headers.length}</span>
              </div>
              <table className="kv-table selectable">
                <tbody>
                  {detail.res_headers.map((h, i) => (
                    <tr key={`${h.name}-${i}`}>
                      <td className="kv-key mono">{h.name}</td>
                      <td className="kv-val mono">{h.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "overview" && (
          <div className="llm-wrap selectable">
            <div className="llm-metrics">
              <div className="metric-pair">
                <span className="metric-k">URL</span>
                <span className="metric-v mono">{s.url}</span>
              </div>
            </div>
            <div className="llm-metrics">
              <div className="metric-pair">
                <span className="metric-k">HTTP</span>
                <span className="metric-v mono">{detail.http_version}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">DNS Lookup</span>
                <span className="metric-v mono">{formatMs(detail.timing.dns_ms)}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">TCP Connect</span>
                <span className="metric-v mono">{formatMs(detail.timing.tcp_ms)}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">TLS Handshake</span>
                <span className="metric-v mono">{formatMs(detail.timing.tls_ms)}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">TTFB</span>
                <span className="metric-v mono">{formatMs(detail.timing.ttfb_ms)}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">TTFT</span>
                <span className="metric-v mono">{formatMs(detail.timing.ttft_ms)}</span>
              </div>
              <div className="metric-pair">
                <span className="metric-k">Total</span>
                <span className="metric-v mono">{formatMs(detail.timing.total_ms)}</span>
              </div>
              {s.process && (
                <div className="metric-pair">
                  <span className="metric-k">Client Process</span>
                  <span className="metric-v mono">
                    {s.process.name} (PID {s.process.pid})
                  </span>
                </div>
              )}
              {detail.grpc_status != null && (
                <div className="metric-pair">
                  <span className="metric-k">gRPC Status</span>
                  <span className="metric-v mono">
                    {detail.grpc_status} {detail.grpc_message ?? ""}
                  </span>
                </div>
              )}
            </div>
            {s.error && (
              <div className="turn-block">
                <div className="turn-head" style={{ color: "var(--err)" }}>
                  Error
                </div>
                <div className="turn-content mono">{s.error}</div>
              </div>
            )}
            {detail.notes && (
              <div className="turn-block">
                <div className="turn-head">Notes</div>
                <div className="turn-content">{detail.notes}</div>
              </div>
            )}
          </div>
        )}

        {tab === "ai" && (
          <div className="llm-wrap selectable">
            {!ai ? (
              <div className="empty-state">No structured LLM or MCP payload parsed for this flow.</div>
            ) : ai.kind === "llm" && ai.turn ? (
              <>
                <div className="llm-metrics">
                  <div className="metric-pair">
                    <span className="metric-k">Provider</span>
                    <span className="metric-v mono">{ai.turn.summary.provider}</span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">Model</span>
                    <span className="metric-v mono">{ai.turn.summary.model ?? "—"}</span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">Input / Cached</span>
                    <span className="metric-v mono">
                      {ai.turn.summary.input_tokens ?? "—"} / {ai.turn.summary.cached_tokens ?? 0}
                    </span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">Output / Think</span>
                    <span className="metric-v mono">
                      {ai.turn.summary.output_tokens ?? "—"} /{" "}
                      {ai.turn.summary.reasoning_tokens ?? 0}
                    </span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">TTFT / TPS</span>
                    <span className="metric-v mono">
                      {formatMs(ai.turn.summary.ttft_ms)} ·{" "}
                      {ai.turn.summary.tps ? `${ai.turn.summary.tps.toFixed(1)} tok/s` : "—"}
                    </span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">Est. Cost</span>
                    <span className="metric-v mono">
                      {ai.turn.summary.estimated_cost_usd != null
                        ? `$${ai.turn.summary.estimated_cost_usd.toFixed(5)}`
                        : "—"}
                    </span>
                  </div>
                  <div className="metric-pair">
                    <span className="metric-k">Stop Reason</span>
                    <span className="metric-v mono">{ai.turn.summary.stop_reason ?? "—"}</span>
                  </div>
                </div>

                {ai.turn.system && (
                  <div className="turn-block">
                    <div className="turn-head">System Prompt</div>
                    <div className="turn-content mono">{ai.turn.system}</div>
                  </div>
                )}

                {ai.turn.messages.map((m, i) => (
                  <div className="turn-block" key={i}>
                    <div className="turn-head">{m.role}</div>
                    <div className="turn-content mono">{m.content}</div>
                  </div>
                ))}

                {ai.turn.thinking && (
                  <div className="turn-block">
                    <div className="turn-head" style={{ color: "var(--warn)" }}>
                      Reasoning / Thinking
                    </div>
                    <div className="turn-content mono">{ai.turn.thinking}</div>
                  </div>
                )}

                {ai.turn.assistant_output && (
                  <div className="turn-block">
                    <div className="turn-head" style={{ color: "var(--accent)" }}>
                      Assistant Output
                    </div>
                    <div className="turn-content mono">{ai.turn.assistant_output}</div>
                  </div>
                )}

                {ai.turn.tool_calls.map((tc) => (
                  <div className="turn-block" key={tc.id || tc.name}>
                    <div className="turn-head" style={{ color: "var(--mcp)" }}>
                      Tool Call · {tc.name} ({tc.id})
                    </div>
                    <div className="turn-content mono">{tc.arguments}</div>
                  </div>
                ))}
              </>
            ) : ai.call ? (
              <>
                <div className="llm-metrics">
                  <div className="metric-pair">
                    <span className="metric-k">JSON-RPC Method</span>
                    <span className="metric-v mono">{ai.call.method}</span>
                  </div>
                  {ai.call.tool_name && (
                    <div className="metric-pair">
                      <span className="metric-k">MCP Tool</span>
                      <span className="metric-v mono">{ai.call.tool_name}</span>
                    </div>
                  )}
                </div>
                <div className="turn-block">
                  <div className="turn-head">Params</div>
                  <div className="turn-content mono">
                    {JSON.stringify(ai.call.params ?? {}, null, 2)}
                  </div>
                </div>
                <div className="turn-block">
                  <div className="turn-head">{ai.call.error ? "Error" : "Result"}</div>
                  <div className="turn-content mono">
                    {JSON.stringify(ai.call.error ?? ai.call.result ?? null, null, 2)}
                  </div>
                </div>
              </>
            ) : null}
          </div>
        )}

        {tab === "frames" && (
          <div style={{ overflowY: "auto", flex: 1 }}>
            <table className="kv-table selectable">
              <tbody>
                {frames.map((fr) => (
                  <tr key={fr.index}>
                    <td className="mono" style={{ width: 52, color: "var(--ink-muted)" }}>
                      #{fr.index}
                    </td>
                    <td
                      className="mono"
                      style={{
                        width: 44,
                        color:
                          fr.direction === "clienttoserver" ? "var(--info)" : "var(--ok)",
                      }}
                    >
                      {fr.direction === "clienttoserver" ? "OUT" : "IN"}
                    </td>
                    <td className="mono" style={{ width: 64, color: "var(--warn)" }}>
                      {fr.opcode}
                    </td>
                    <td className="mono" style={{ width: 68, color: "var(--ink-muted)" }}>
                      {formatBytes(fr.size)}
                    </td>
                    <td className="mono kv-val">
                      {fr.payload_text ?? fr.payload_b64 ?? ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "diff" &&
          (diffDetail ? (
            <div style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}>
              <div className="half-header">
                <span>
                  Baseline #{diffDetail.summary.seq} ({diffDetail.summary.status ?? "ERR"})
                </span>
                <span>
                  Current #{s.seq} ({s.status ?? "ERR"})
                </span>
              </div>
              <DiffPane
                left={diffDetail.res_body_text ?? ""}
                right={detail.res_body_text ?? ""}
                dark={dark}
              />
            </div>
          ) : (
            <div className="empty-state">
              Click <strong>Pin Diff</strong> (or press <span className="kbd">d</span>) on any flow,
              then select another flow to compare responses side by side.
            </div>
          ))}
      </div>
    </div>
  );
}
