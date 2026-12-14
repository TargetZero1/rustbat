import { useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type { FlowSummary, Protocol } from "../types";

export interface ContextActionHandlers {
  onReplay: (id: string) => void;
  onEditReplay: (id: string) => void;
  onMockFromResponse: (id: string) => void;
  onAddBreakpoint: (f: FlowSummary) => void;
  onCopyAs: (id: string, fmt: "curl" | "fetch" | "python" | "rust") => void;
  onPinDiff: (id: string) => void;
  onFocusHost: (host: string) => void;
  onBypassSsl: (host: string) => void;
}

interface FlowTableProps {
  flows: FlowSummary[];
  selectedId: string | null;
  diffPinId: string | null;
  onSelect: (id: string) => void;
  actions: ContextActionHandlers;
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
    case "graphql":
      return { label: "GQL", cls: "pill proto-gql" };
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

export function FlowTable({
  flows,
  selectedId,
  diffPinId,
  onSelect,
  actions,
}: FlowTableProps) {
  const parentRef = useRef<HTMLDivElement | null>(null);
  const [menu, setMenu] = useState<{ x: number; y: number; flow: FlowSummary } | null>(null);

  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    window.addEventListener("click", close);
    window.addEventListener("keydown", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("keydown", close);
    };
  }, [menu]);

  // True Chrome DevTools / Proxyman time-aligned waterfall window across visible flows.
  const wfWindow = useMemo(() => {
    if (flows.length === 0) return { minTs: 0, span: 1000 };
    let minTs = Infinity;
    let maxTs = -Infinity;
    for (const f of flows) {
      const s = f.started_at_ms;
      const e = s + Math.max(f.duration_ms ?? 10, 10);
      if (s < minTs) minTs = s;
      if (e > maxTs) maxTs = e;
    }
    return { minTs, span: Math.max(maxTs - minTs, 250) };
  }, [flows]);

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
            Enable System Proxy, launch a Proxied Terminal, press <span className="kbd">Ctrl+N</span>{" "}
            to craft a request, or drop a <code className="mono">.har</code> file here.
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

            const dur = Math.max(f.duration_ms ?? 0, 1);
            const startPct = Math.max(
              0,
              Math.min(96, ((f.started_at_ms - wfWindow.minTs) / wfWindow.span) * 100)
            );
            const totalPct = Math.max(2.5, Math.min(100 - startPct, (dur / wfWindow.span) * 100));

            const dns = Math.max(0, f.dns_ms ?? 0);
            const tcp = Math.max(0, f.tcp_ms ?? 0);
            const tls = Math.max(0, f.tls_ms ?? 0);
            const ttfb = Math.max(0, f.ttfb_ms ?? Math.max(0, dur - dns - tcp - tls) * 0.5);
            const dl = Math.max(0, dur - dns - tcp - tls - ttfb);
            const sumPhases = Math.max(dns + tcp + tls + ttfb + dl, 1);

            const tooltip = `DNS ${formatMs(f.dns_ms)} · TCP ${formatMs(f.tcp_ms)} · TLS ${formatMs(
              f.tls_ms
            )} · TTFB ${formatMs(f.ttfb_ms)} · Total ${formatMs(f.duration_ms)}`;

            return (
              <div
                key={f.id}
                onClick={() => onSelect(f.id)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  onSelect(f.id);
                  setMenu({
                    x: Math.min(e.clientX, window.innerWidth - 220),
                    y: Math.min(e.clientY, window.innerHeight - 310),
                    flow: f,
                  });
                }}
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
                  {f.graphql_op ? `[${f.graphql_op}] ` : ""}
                  {f.path}
                </span>
                <span
                  className="mono cell-right cell-trunc"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  {formatBytes(f.res_bytes)}
                </span>
                <span className="mono cell-right cell-trunc" style={{ color: "var(--ink-primary)" }}>
                  {formatMs(f.duration_ms)}
                </span>
                <div className="wf-track" title={tooltip}>
                  <div
                    className="wf-bar"
                    style={{ left: `${startPct}%`, width: `${totalPct}%` }}
                  >
                    {dns > 0 && (
                      <div
                        className="wf-seg"
                        style={{ width: `${(dns / sumPhases) * 100}%`, background: "var(--wf-dns)" }}
                      />
                    )}
                    {tcp > 0 && (
                      <div
                        className="wf-seg"
                        style={{ width: `${(tcp / sumPhases) * 100}%`, background: "var(--wf-tcp)" }}
                      />
                    )}
                    {tls > 0 && (
                      <div
                        className="wf-seg"
                        style={{ width: `${(tls / sumPhases) * 100}%`, background: "var(--wf-tls)" }}
                      />
                    )}
                    {ttfb > 0 && (
                      <div
                        className="wf-seg"
                        style={{
                          width: `${(ttfb / sumPhases) * 100}%`,
                          background: "var(--wf-ttfb)",
                        }}
                      />
                    )}
                    {dl > 0 && (
                      <div
                        className="wf-seg"
                        style={{ width: `${(dl / sumPhases) * 100}%`, background: "var(--wf-dl)" }}
                      />
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {menu && (
        <div
          className="ctx-menu"
          style={{ left: menu.x, top: menu.y }}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            className="ctx-item"
            onClick={() => {
              actions.onReplay(menu.flow.id);
              setMenu(null);
            }}
          >
            <span>Replay Request</span>
            <span className="kbd">r</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onEditReplay(menu.flow.id);
              setMenu(null);
            }}
          >
            <span>Edit & Replay in Composer</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onMockFromResponse(menu.flow.id);
              setMenu(null);
            }}
          >
            <span style={{ color: "var(--accent)" }}>Mock This Response (1-Click)</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onAddBreakpoint(menu.flow);
              setMenu(null);
            }}
          >
            <span>Add Breakpoint on Route</span>
            <span className="kbd">b</span>
          </button>
          <div className="ctx-sep" />
          <button
            className="ctx-item"
            onClick={() => {
              actions.onCopyAs(menu.flow.id, "curl");
              setMenu(null);
            }}
          >
            <span>Copy as cURL</span>
            <span className="kbd">c</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onCopyAs(menu.flow.id, "fetch");
              setMenu(null);
            }}
          >
            <span>Copy as JS fetch()</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onCopyAs(menu.flow.id, "python");
              setMenu(null);
            }}
          >
            <span>Copy as Python httpx</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onCopyAs(menu.flow.id, "rust");
              setMenu(null);
            }}
          >
            <span>Copy as Rust reqwest</span>
          </button>
          <div className="ctx-sep" />
          <button
            className="ctx-item"
            onClick={() => {
              actions.onPinDiff(menu.flow.id);
              setMenu(null);
            }}
          >
            <span>Pin as Diff Baseline</span>
            <span className="kbd">d</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onFocusHost(menu.flow.host);
              setMenu(null);
            }}
          >
            <span>Focus Host: {menu.flow.host}</span>
          </button>
          <button
            className="ctx-item"
            onClick={() => {
              actions.onBypassSsl(menu.flow.host);
              setMenu(null);
            }}
          >
            <span style={{ color: "var(--warn)" }}>Bypass SSL for {menu.flow.host}</span>
          </button>
        </div>
      )}
    </div>
  );
}
