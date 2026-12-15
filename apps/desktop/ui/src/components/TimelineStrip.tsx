import { useMemo, useRef, useState } from "react";
import type { FlowSummary } from "../types";
import { formatBytes, formatMs } from "./FlowTable";

interface TimelineStripProps {
  flows: FlowSummary[];
  selectedId: string | null;
  brushRange: [number, number] | null;
  onBrushChange: (range: [number, number] | null) => void;
  onSelectFlow: (id: string) => void;
}

function barColor(f: FlowSummary): string {
  if (f.error || f.tls_pinning_suspected || (f.status != null && f.status >= 500)) {
    return "var(--err)";
  }
  if (f.status != null && f.status >= 400) return "var(--warn)";
  if (f.protocol === "llm") return "var(--llm)";
  if (f.protocol === "mcp") return "var(--mcp)";
  if (f.protocol === "grpc") return "var(--grpc)";
  if (f.protocol === "graphql") return "#f472b6";
  if (f.protocol === "websocket" || f.protocol === "sse") return "var(--warn)";
  return "var(--wf-dl)";
}

export function TimelineStrip({
  flows,
  selectedId,
  brushRange,
  onBrushChange,
  onSelectFlow,
}: TimelineStripProps) {
  const trackRef = useRef<HTMLDivElement | null>(null);
  const [dragStartPct, setDragStartPct] = useState<number | null>(null);
  const [dragCurPct, setDragCurPct] = useState<number | null>(null);

  const bounds = useMemo(() => {
    if (flows.length === 0) return { minTs: 0, maxTs: 1000, span: 1000 };
    let minTs = Infinity;
    let maxTs = -Infinity;
    for (const f of flows) {
      const s = f.started_at_ms;
      const e = s + Math.max(f.duration_ms ?? 20, 20);
      if (s < minTs) minTs = s;
      if (e > maxTs) maxTs = e;
    }
    const span = Math.max(maxTs - minTs, 200);
    return { minTs, maxTs, span };
  }, [flows]);

  const stats = useMemo(() => {
    const durs = flows
      .map((f) => f.duration_ms)
      .filter((d): d is number => d != null)
      .sort((a, b) => a - b);
    const p50 = durs.length ? durs[Math.floor(durs.length * 0.5)] : null;
    const p95 = durs.length ? durs[Math.min(durs.length - 1, Math.floor(durs.length * 0.95))] : null;
    const totalBytes = flows.reduce((s, f) => s + f.res_bytes + f.req_bytes, 0);
    const totalUsd = flows.reduce((s, f) => s + (f.llm?.estimated_cost_usd ?? 0), 0);
    return { p50, p95, totalBytes, totalUsd };
  }, [flows]);

  const pctFromClientX = (clientX: number): number => {
    const rect = trackRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0) return 0;
    return Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
  };

  const onMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0 || flows.length === 0) return;
    const pct = pctFromClientX(e.clientX);
    setDragStartPct(pct);
    setDragCurPct(pct);

    const onMove = (ev: MouseEvent) => {
      setDragCurPct(pctFromClientX(ev.clientX));
    };
    const onUp = (ev: MouseEvent) => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      const endPct = pctFromClientX(ev.clientX);
      const lo = Math.min(pct, endPct);
      const hi = Math.max(pct, endPct);
      setDragStartPct(null);
      setDragCurPct(null);
      if (hi - lo < 0.015) {
        onBrushChange(null);
      } else {
        onBrushChange([bounds.minTs + lo * bounds.span, bounds.minTs + hi * bounds.span]);
      }
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const activeBox = useMemo(() => {
    if (dragStartPct != null && dragCurPct != null) {
      const lo = Math.min(dragStartPct, dragCurPct);
      const hi = Math.max(dragStartPct, dragCurPct);
      return { left: `${lo * 100}%`, width: `${Math.max(0.5, (hi - lo) * 100)}%` };
    }
    if (brushRange) {
      const lo = Math.max(0, Math.min(1, (brushRange[0] - bounds.minTs) / bounds.span));
      const hi = Math.max(0, Math.min(1, (brushRange[1] - bounds.minTs) / bounds.span));
      return { left: `${lo * 100}%`, width: `${Math.max(0.5, (hi - lo) * 100)}%` };
    }
    return null;
  }, [dragStartPct, dragCurPct, brushRange, bounds]);

  // Show up to 240 most recent bars in the 44px overview swimlanes (10 lanes).
  const plotted = flows.slice(0, 240);

  return (
    <div className="timeline-strip">
      <div
        ref={trackRef}
        className="timeline-track"
        onMouseDown={onMouseDown}
        onDoubleClick={() => onBrushChange(null)}
        title="Drag to filter time window · Double-click to reset"
      >
        <svg className="timeline-svg" preserveAspectRatio="none" viewBox="0 0 1000 40">
          {/* Subtle 25% grid hairlines */}
          <line x1="250" y1="0" x2="250" y2="40" stroke="var(--border)" strokeWidth="1" />
          <line x1="500" y1="0" x2="500" y2="40" stroke="var(--border)" strokeWidth="1" />
          <line x1="750" y1="0" x2="750" y2="40" stroke="var(--border)" strokeWidth="1" />
          {plotted.map((f, idx) => {
            const x = ((f.started_at_ms - bounds.minTs) / bounds.span) * 1000;
            const w = Math.max(4, ((f.duration_ms ?? 15) / bounds.span) * 1000);
            const lane = idx % 8;
            const y = 3 + lane * 4.4;
            const isSel = f.id === selectedId;
            return (
              <rect
                key={f.id}
                x={Math.max(0, Math.min(996, x))}
                y={y}
                width={Math.min(1000 - x, w)}
                height={isSel ? 3.8 : 2.8}
                rx="1"
                fill={barColor(f)}
                opacity={isSel ? 1 : 0.78}
                style={{ cursor: "pointer" }}
                onMouseDown={(e) => e.stopPropagation()}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelectFlow(f.id);
                }}
              />
            );
          })}
        </svg>

        {activeBox && (
          <div
            className="timeline-brush"
            style={{ left: activeBox.left, width: activeBox.width }}
          />
        )}
      </div>

      <div className="timeline-meta mono">
        <span>
          P50 <strong>{formatMs(stats.p50)}</strong>
        </span>
        <span>
          P95 <strong>{formatMs(stats.p95)}</strong>
        </span>
        <span>
          XFER <strong>{formatBytes(stats.totalBytes)}</strong>
        </span>
        {stats.totalUsd > 0 && (
          <span style={{ color: "var(--llm)" }}>
            LLM <strong>${stats.totalUsd.toFixed(4)}</strong>
          </span>
        )}
        {brushRange && (
          <button
            className="chip active"
            style={{ height: 18, fontSize: 10.5 }}
            onClick={() => onBrushChange(null)}
          >
            Window ×
          </button>
        )}
      </div>
    </div>
  );
}
