import { useRef } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { FlowSummary, Protocol } from "../types";

interface FlowTableProps {
  flows: FlowSummary[];
  selectedId: string | null;
  diffPinId: string | null;
  onSelect: (id: string) => void;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatMs(ms?: number | null): string {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms.toFixed(0)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function methodClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
      return "pill method-GET";
    case "POST":
      return "pill method-POST";
    case "PUT":
    case "PATCH":
      return "pill method-PUT";
    case "DELETE":
      return "pill method-DELETE";
    default:
      return "pill method-OTHER";
  }
}

function statusClass(status?: number | null, hasErr?: boolean): string {
  if (hasErr || status == null) return "status-err";
  if (status >= 500) return "status-5xx";
  if (status >= 400) return "status-4xx";
  if (status >= 300) return "status-3xx";
  return "status-2xx";
}

function protoMeta(proto: Protocol): { label: string; cls: string } {
  switch (proto) {
    case "llm":
      return { label: "LLM", cls: "pill proto-llm" };
    case "mcp":
      return { label: "MCP", cls: "pill proto-mcp" };
    case "grpc":
      return { label: "gRPC", cls: "pill proto-grpc" };
    case "websocket":
      return { label: "WS", cls: "pill proto-ws" };
    case "sse":
      return { label: "SSE", cls: "pill proto-sse" };
    case "http2":
      return { label: "H2", cls: "pill proto-std" };
    case "tunnel":
      return { label: "TLS", cls: "pill proto-std" };
    default:
      return { label: "H1", cls: "pill proto-std" };
  }
}

export function FlowTable({ flows, selectedId, diffPinId, onSelect }: FlowTableProps) {
  const parentRef = useRef<HTMLDivElement | null>(null);

  const maxDur = flows.reduce((acc, f) => Math.max(acc, f.duration_ms ?? 1), 100);

  const virtualizer = useVirtualizer({
    count: flows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 26,
    overscan: 18,
  });

  if (flows.length === 0) {
    return (
      <div className="table-pane">
        <div className="table-header flow-grid-cols">
          <span>#</span>
          <span>Method</span>
          <span>Status</span>
          <span>Proto</span>
          <span>Process</span>
          <span>Host</span>
          <span>Path</span>
          <span className="cell-right">Size</span>
          <span className="cell-right">Time</span>
          <span>Waterfall</span>
        </div>
        <div className="empty-state">
          <div style={{ fontWeight: 600, color: "var(--ink-secondary)" }}>No captured traffic</div>
          <div style={{ fontSize: "11.5px" }}>
            Enable System Proxy or launch a Proxied Terminal to inspect HTTP/2, gRPC, WebSocket, and
            LLM streams.
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="table-pane">
      <div className="table-header flow-grid-cols">
        <span>#</span>
        <span>Method</span>
        <span>Status</span>
        <span>Proto</span>
        <span>Process</span>
        <span>Host</span>
        <span>Path</span>
        <span className="cell-right">Size</span>
        <span className="cell-right">Time</span>
        <span>Waterfall</span>
      </div>

      <div ref={parentRef} className="table-scroll">
        <div style={{ height: `${virtualizer.getTotalSize()}px`, position: "relative" }}>
          {virtualizer.getVirtualItems().map((item) => {
            const f = flows[item.index];
            const isSelected = f.id === selectedId;
            const isPaused = f.state === "paused";
            const pm = protoMeta(f.protocol);
            const dur = f.duration_ms ?? 0;
            const ttfb = Math.min(f.ttfb_ms ?? dur * 0.45, dur);
            const totalPct = Math.max(2, Math.min(100, (dur / maxDur) * 100));
            const waitPct = dur > 0 ? Math.min(totalPct, (ttfb / maxDur) * 100) : totalPct;
            const dlPct = Math.max(0, totalPct - waitPct);

            return (
              <div
                key={f.id}
                onClick={() => onSelect(f.id)}
                className={`flow-row flow-grid-cols${isSelected ? " selected" : ""}${
                  isPaused ? " paused" : ""
                }`}
                style={{ transform: `translateY(${item.start}px)` }}
              >
                <span className="mono cell-trunc" style={{ color: "var(--ink-muted)" }}>
                  {diffPinId === f.id ? `D·${f.seq}` : f.seq}
                </span>
                <span>
                  <span className={`${methodClass(f.method)} mono`}>{f.method}</span>
                </span>
                <span className={`mono ${statusClass(f.status, Boolean(f.error))}`}>
                  {isPaused ? "HOLD" : f.status ?? (f.tls_pinning_suspected ? "TLS!" : "ERR")}
                </span>
                <span>
                  <span className={`${pm.cls} mono`}>{pm.label}</span>
                </span>
                <span className="mono cell-trunc" style={{ color: "var(--ink-secondary)" }}>
                  {f.process?.name ?? "—"}
                </span>
                <span className="mono cell-trunc" style={{ color: "var(--ink-primary)" }}>
                  {f.host}
                </span>
                <span className="mono cell-trunc" style={{ color: "var(--ink-secondary)" }}>
                  {f.mocked ? "[MOCK] " : f.replayed ? "[REPLAY] " : ""}
                  {f.llm?.model ? `[${f.llm.model}] ` : ""}
                  {f.path}
                </span>
                <span className="mono cell-right cell-trunc" style={{ color: "var(--ink-secondary)" }}>
                  {formatBytes(f.res_bytes)}
                </span>
                <span className="mono cell-right cell-trunc" style={{ color: "var(--ink-primary)" }}>
                  {formatMs(f.duration_ms)}
                </span>
                <div className="wf-track" title={`TTFB ${formatMs(f.ttfb_ms)} / Total ${formatMs(f.duration_ms)}`}>
                  <div
                    className="wf-seg"
                    style={{ width: `${waitPct}%`, background: "var(--wf-ttfb)" }}
                  />
                  {dlPct > 0 && (
                    <div
                      className="wf-seg"
                      style={{ width: `${dlPct}%`, background: "var(--wf-dl)" }}
                    />
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
