import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Copy, X } from "lucide-react";
import type { FlowSummary } from "../types";
import { formatMs } from "./FlowTable";

/* ── 1. Interactive Collapsible JSON Tree (1-click Copy JSONPath) ── */

interface JsonTreeProps {
  raw: string;
  onCopyPath: (path: string, val: string) => void;
}

export function JsonTreeView({ raw, onCopyPath }: JsonTreeProps) {
  const parsed = useMemo(() => {
    try {
      return { ok: true as const, value: JSON.parse(raw) as unknown };
    } catch (e) {
      return { ok: false as const, error: String(e) };
    }
  }, [raw]);

  if (!parsed.ok) {
    return (
      <div className="empty-state mono" style={{ fontSize: 11.5 }}>
        Payload is not valid JSON ({parsed.error})
      </div>
    );
  }

  return (
    <div className="tree-scroll mono selectable">
      <JsonNode name="$" path="$" value={parsed.value} depth={0} onCopyPath={onCopyPath} />
    </div>
  );
}

function JsonNode({
  name,
  path,
  value,
  depth,
  onCopyPath,
}: {
  name: string;
  path: string;
  value: unknown;
  depth: number;
  onCopyPath: (p: string, v: string) => void;
}) {
  const isObj = value !== null && typeof value === "object";
  const isArr = Array.isArray(value);
  const [open, setOpen] = useState(depth < 2);

  if (!isObj) {
    const color =
      typeof value === "string"
        ? "#93c5fd"
        : typeof value === "number"
          ? "#fbbf24"
          : typeof value === "boolean"
            ? "#c4b5fd"
            : "var(--ink-muted)";
    const rendered = typeof value === "string" ? JSON.stringify(value) : String(value);
    return (
      <div className="tree-row" style={{ paddingLeft: depth * 14 + 8 }}>
        <span className="tree-key">{name}:</span>{" "}
        <span style={{ color }}>{rendered}</span>
        <button
          className="tree-copy"
          title={`Copy JSONPath (${path})`}
          onClick={() => onCopyPath(path, rendered)}
        >
          <Copy size={10} /> {path}
        </button>
      </div>
    );
  }

  const entries = isArr
    ? (value as unknown[]).map((v, i) => [String(i), v] as [string, unknown])
    : Object.entries(value as Record<string, unknown>);

  return (
    <div>
      <div
        className="tree-row tree-branch"
        style={{ paddingLeft: depth * 14 + 4 }}
        onClick={() => setOpen((o) => !o)}
      >
        {open ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
        <span className="tree-key">{name}</span>
        <span style={{ color: "var(--ink-muted)", marginLeft: 4 }}>
          {isArr ? `[${entries.length}]` : `{${entries.length}}`}
        </span>
      </div>
      {open &&
        entries.map(([k, v]) => {
          const childPath = isArr ? `${path}[${k}]` : `${path}.${k}`;
          return (
            <JsonNode
              key={childPath}
              name={k}
              path={childPath}
              value={v}
              depth={depth + 1}
              onCopyPath={onCopyPath}
            />
          );
        })}
    </div>
  );
}

/* ── 2. Wireshark-Grade 16-Byte Hex + ASCII Dump Viewer ── */

export function HexDumpView({ text, b64 }: { text?: string | null; b64?: string | null }) {
  const lines = useMemo(() => {
    let bytes: Uint8Array;
    if (b64) {
      try {
        const bin = atob(b64.slice(0, 24000));
        bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      } catch {
        bytes = new Uint8Array();
      }
    } else {
      bytes = new TextEncoder().encode((text ?? "").slice(0, 16384));
    }

    const out: Array<{ off: string; hex: string; ascii: string }> = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const slice = bytes.subarray(i, i + 16);
      const hexParts: string[] = [];
      let ascii = "";
      for (let j = 0; j < 16; j++) {
        if (j < slice.length) {
          const b = slice[j];
          hexParts.push(b.toString(16).padStart(2, "0"));
          ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
        } else {
          hexParts.push("  ");
          ascii += " ";
        }
        if (j === 7) hexParts.push("");
      }
      out.push({
        off: i.toString(16).padStart(8, "0"),
        hex: hexParts.join(" "),
        ascii,
      });
    }
    return out;
  }, [text, b64]);

  if (lines.length === 0) {
    return <div className="empty-state mono">(empty payload)</div>;
  }

  return (
    <div className="hex-scroll mono selectable">
      {lines.map((l) => (
        <div key={l.off} className="hex-row">
          <span className="hex-off">{l.off}</span>
          <span className="hex-bytes">{l.hex}</span>
          <span className="hex-ascii">{l.ascii}</span>
        </div>
      ))}
    </div>
  );
}

/* ── 3. AI / LLM Observatory Modal (Session Spend, Cache Ratio, Model Bar Chart) ── */

export function AiObservatoryModal({
  flows,
  onJumpFlow,
  onClose,
}: {
  flows: FlowSummary[];
  onJumpFlow: (id: string) => void;
  onClose: () => void;
}) {
  const llmFlows = useMemo(() => flows.filter((f) => f.llm != null), [flows]);
  const mcpFlows = useMemo(() => flows.filter((f) => f.protocol === "mcp"), [flows]);

  const agg = useMemo(() => {
    let input = 0;
    let cached = 0;
    let output = 0;
    let think = 0;
    let usd = 0;
    let ttftSum = 0;
    let ttftCount = 0;
    let tpsSum = 0;
    let tpsCount = 0;

    const byModel = new Map<
      string,
      { calls: number; tokens: number; usd: number; avgTtft: number; ttftN: number }
    >();

    for (const f of llmFlows) {
      const l = f.llm!;
      input += l.input_tokens ?? 0;
      cached += l.cached_tokens ?? 0;
      output += l.output_tokens ?? 0;
      think += l.reasoning_tokens ?? 0;
      usd += l.estimated_cost_usd ?? 0;
      if (l.ttft_ms != null) {
        ttftSum += l.ttft_ms;
        ttftCount++;
      }
      if (l.tps != null) {
        tpsSum += l.tps;
        tpsCount++;
      }
      const key = l.model || l.provider || "unknown";
      const cur = byModel.get(key) ?? { calls: 0, tokens: 0, usd: 0, avgTtft: 0, ttftN: 0 };
      cur.calls += 1;
      cur.tokens += (l.input_tokens ?? 0) + (l.output_tokens ?? 0);
      cur.usd += l.estimated_cost_usd ?? 0;
      if (l.ttft_ms != null) {
        cur.avgTtft += l.ttft_ms;
        cur.ttftN += 1;
      }
      byModel.set(key, cur);
    }

    const models = [...byModel.entries()]
      .map(([model, v]) => ({
        model,
        calls: v.calls,
        tokens: v.tokens,
        usd: v.usd,
        avgTtft: v.ttftN ? v.avgTtft / v.ttftN : null,
      }))
      .sort((a, b) => b.tokens - a.tokens);

    const maxTok = Math.max(1, ...models.map((m) => m.tokens));
    const cacheRatio = input > 0 ? (cached / input) * 100 : 0;

    return {
      input,
      cached,
      output,
      think,
      usd,
      cacheRatio,
      avgTtft: ttftCount ? ttftSum / ttftCount : null,
      avgTps: tpsCount ? tpsSum / tpsCount : null,
      models,
      maxTok,
    };
  }, [llmFlows]);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" style={{ width: "min(800px, 94vw)" }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>AI & MCP Observatory</span>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <div className="modal-body selectable">
          <div className="llm-metrics">
            <div className="metric-pair">
              <span className="metric-k">LLM Calls</span>
              <span className="metric-v mono">{llmFlows.length}</span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">MCP Calls</span>
              <span className="metric-v mono">{mcpFlows.length}</span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">Session Est. Spend</span>
              <span className="metric-v mono" style={{ color: "var(--llm)" }}>
                ${agg.usd.toFixed(5)}
              </span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">Prompt Cache Hit</span>
              <span className="metric-v mono" style={{ color: "var(--ok)" }}>
                {agg.cacheRatio.toFixed(1)}%
              </span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">Input / Output / Think</span>
              <span className="metric-v mono">
                {agg.input.toLocaleString()} / {agg.output.toLocaleString()} /{" "}
                {agg.think.toLocaleString()}
              </span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">Avg TTFT · TPS</span>
              <span className="metric-v mono">
                {formatMs(agg.avgTtft)} · {agg.avgTps ? `${agg.avgTps.toFixed(1)} tok/s` : "—"}
              </span>
            </div>
          </div>

          {agg.models.length > 0 && (
            <div className="turn-block">
              <div className="turn-head">Token Distribution by Model</div>
              <div style={{ padding: "10px 12px", display: "flex", flexDirection: "column", gap: 8 }}>
                {agg.models.map((m) => (
                  <div
                    key={m.model}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "180px 1fr 140px",
                      gap: 10,
                      alignItems: "center",
                    }}
                  >
                    <span className="mono cell-trunc">{m.model}</span>
                    <div className="wf-track" style={{ height: 9 }}>
                      <div
                        className="wf-seg"
                        style={{
                          width: `${(m.tokens / agg.maxTok) * 100}%`,
                          background: "var(--llm)",
                        }}
                      />
                    </div>
                    <span className="mono cell-right" style={{ fontSize: 11, color: "var(--ink-secondary)" }}>
                      {m.tokens.toLocaleString()} tok · ${m.usd.toFixed(4)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="turn-block">
            <div className="turn-head">Captured LLM Turns (Click to Inspect)</div>
            <table className="kv-table">
              <tbody>
                {llmFlows.map((f) => (
                  <tr
                    key={f.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => {
                      onJumpFlow(f.id);
                      onClose();
                    }}
                  >
                    <td className="mono" style={{ width: 52, color: "var(--ink-muted)" }}>
                      #{f.seq}
                    </td>
                    <td className="mono" style={{ width: 170, color: "var(--llm)" }}>
                      {f.llm?.model ?? f.llm?.provider}
                    </td>
                    <td className="mono" style={{ width: 110 }}>
                      {f.process?.name ?? "—"}
                    </td>
                    <td className="mono">
                      in:{f.llm?.input_tokens ?? 0} (cache:{f.llm?.cached_tokens ?? 0}) · out:
                      {f.llm?.output_tokens ?? 0}
                    </td>
                    <td className="mono cell-right" style={{ width: 88 }}>
                      {formatMs(f.duration_ms)}
                    </td>
                    <td className="mono cell-right" style={{ width: 82, color: "var(--ok)" }}>
                      {f.llm?.estimated_cost_usd != null
                        ? `$${f.llm.estimated_cost_usd.toFixed(5)}`
                        : "—"}
                    </td>
                  </tr>
                ))}
                {llmFlows.length === 0 && (
                  <tr>
                    <td style={{ padding: 14, color: "var(--ink-muted)" }}>
                      No LLM calls captured yet. Send traffic to OpenAI, Anthropic, Gemini, or
                      OpenRouter through Rustbat.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
