import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  BarChart3,
  Command,
  Download,
  Gauge,
  Globe,
  Layers,
  Moon,
  PanelBottom,
  PanelRight,
  Plus,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import type { FlowDetail, FlowSummary, ProxyStatus, RuleSet, ThrottlePreset } from "./types";
import {
  bypassSslHost,
  clearFlows,
  exportHar,
  exportSnippet,
  getFlowDetail,
  getProxyStatus,
  getRules,
  importHar,
  installRootCa,
  launchProxiedTerminal,
  listFlows,
  replayFlow,
  saveRules,
  sendCustomRequest,
  setThrottle,
  setWindowTheme,
  subscribeProxyEvents,
  toggleProxy,
  toggleSystemProxy,
  uninstallRootCa,
} from "./api";
import { FlowTable, type ContextActionHandlers } from "./components/FlowTable";
import { TimelineStrip } from "./components/TimelineStrip";
import { InspectorPane } from "./components/InspectorPane";
import { RulesModal } from "./components/RulesModal";
import { CaModal } from "./components/CaModal";
import { ComposerModal } from "./components/ComposerModal";
import { CommandPalette, type PaletteCommand } from "./components/CommandPalette";
import { AiObservatoryModal } from "./components/DataViewers";

type QuickScope =
  | "all"
  | "llm"
  | "mcp"
  | "graphql"
  | "grpc"
  | "ws"
  | "sse"
  | "errors"
  | "slow"
  | "tls_err";

const DEFAULT_STATUS: ProxyStatus = {
  listening: false,
  port: 8888,
  system_proxy: false,
  ca_trusted: false,
  ca_sha256: "",
  ca_pem_path: "",
  flow_count: 0,
  paused_flows: [],
  redaction_enabled: true,
};

const DEFAULT_RULES: RuleSet = {
  ssl: { mode: "denylist", allowlist: [], denylist: [] },
  breakpoints: [],
  mocks: [],
  map_remotes: [],
  rewrites: [],
  throttle: { preset: "none", latency_ms: 0, jitter_ms: 0, chaos_503_pct: 0 },
};

function RustbatLogo() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect
        x="1.5"
        y="1.5"
        width="21"
        height="21"
        rx="5"
        fill="var(--bg-rail)"
        stroke="var(--accent)"
        strokeWidth="1.6"
      />
      <path
        d="M4.5 14.5L8.2 9.5L10.5 13L12 7L13.5 13L15.8 9.5L19.5 14.5"
        stroke="var(--accent)"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="17.2" r="1.4" fill="var(--accent)" />
    </svg>
  );
}

export function App() {
  const [theme, setTheme] = useState<"obsidian" | "lab">(
    () => (localStorage.getItem("rustbat.theme") as "obsidian" | "lab") || "obsidian"
  );
  const [dock, setDock] = useState<"bottom" | "right">(
    () => (localStorage.getItem("rustbat.dock") as "bottom" | "right") || "bottom"
  );
  const [status, setStatus] = useState<ProxyStatus>(DEFAULT_STATUS);
  const [rules, setRules] = useState<RuleSet>(DEFAULT_RULES);
  const [flows, setFlows] = useState<FlowSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [diffPinId, setDiffPinId] = useState<string | null>(null);
  const [diffDetail, setDiffDetail] = useState<FlowDetail | null>(null);

  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<QuickScope>("all");
  const [hostFilter, setHostFilter] = useState<string | null>(null);
  const [procFilter, setProcFilter] = useState<string | null>(null);
  const [brushRange, setBrushRange] = useState<[number, number] | null>(null);
  const [includeSecrets, setIncludeSecrets] = useState(false);

  const [railWidth, setRailWidth] = useState<number>(() => {
    const saved = Number(localStorage.getItem("rustbat.railW"));
    return Number.isFinite(saved) && saved >= 150 ? saved : 206;
  });
  const [inspectorHeight, setInspectorHeight] = useState<number>(() => {
    const saved = Number(localStorage.getItem("rustbat.inspectorH"));
    return Number.isFinite(saved) && saved >= 180 ? saved : 300;
  });
  const [inspectorWidth, setInspectorWidth] = useState<number>(() => {
    const saved = Number(localStorage.getItem("rustbat.inspectorW"));
    return Number.isFinite(saved) && saved >= 320 ? saved : 520;
  });

  const [showRules, setShowRules] = useState(false);
  const [showCa, setShowCa] = useState(false);
  const [composerMode, setComposerMode] = useState<"closed" | "new" | "edit">("closed");
  const [composerSource, setComposerSource] = useState<FlowDetail | null>(null);
  const [frameTick, setFrameTick] = useState(0);
  const [showPalette, setShowPalette] = useState(false);
  const [showObservatory, setShowObservatory] = useState(false);
  const [toast, setToast] = useState<string>("Ready");

  const filterInputRef = useRef<HTMLInputElement | null>(null);
  const harInputRef = useRef<HTMLInputElement | null>(null);
  const toastTimer = useRef<number | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast("Ready"), 3600);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("rustbat.theme", theme);
    setWindowTheme(theme).catch(() => {});
  }, [theme]);

  useEffect(() => {
    localStorage.setItem("rustbat.dock", dock);
  }, [dock]);

  const refreshAll = useCallback(async () => {
    try {
      const [st, rl, fl] = await Promise.all([
        getProxyStatus(),
        getRules(),
        listFlows("", 2000),
      ]);
      setStatus(st);
      setRules(rl);
      setFlows(fl);
      setSelectedId((prev) => prev ?? fl[0]?.id ?? null);
    } catch {
      // Browser dev mode without Tauri backend
    }
  }, []);

  useEffect(() => {
    refreshAll();
    let unlisten = () => {};
    subscribeProxyEvents((ev) => {
      const typ = ev.type as string | undefined;
      if (typ === "flow_started" || typ === "flow_updated" || typ === "flow_completed") {
        const s = ev.summary as FlowSummary;
        if (!s?.id) return;
        setFlows((prev) => {
          const idx = prev.findIndex((x) => x.id === s.id);
          if (idx === -1) return [s, ...prev].slice(0, 5000);
          const next = [...prev];
          next[idx] = s;
          return next;
        });
      } else if (typ === "stream_frame_added") {
        setFrameTick((t) => t + 1);
      } else if (typ === "flow_paused") {
        const id = ev.id as string;
        setSelectedId(id);
        getProxyStatus().then(setStatus).catch(() => {});
        showToast("Paused at live breakpoint");
      } else if (typ === "proxy_state_changed" || typ === "rules_changed") {
        getProxyStatus().then(setStatus).catch(() => {});
        getRules().then(setRules).catch(() => {});
      }
    }).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten();
  }, [refreshAll, showToast]);

  // Only re-fetch selected flow detail when the selected flow itself changes state/size/status (not on unrelated traffic).
  const selectedSummary = useMemo(
    () => (selectedId ? flows.find((f) => f.id === selectedId) ?? null : null),
    [flows, selectedId]
  );
  const selectedRevisionKey = selectedSummary
    ? `${selectedSummary.id}:${selectedSummary.state}:${selectedSummary.paused_phase ?? ""}:${selectedSummary.status ?? ""}:${selectedSummary.res_bytes}:${selectedSummary.duration_ms ?? ""}`
    : selectedId ?? "";

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    getFlowDetail(selectedId, includeSecrets)
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [selectedId, selectedRevisionKey, includeSecrets]);

  useEffect(() => {
    if (!diffPinId) {
      setDiffDetail(null);
      return;
    }
    getFlowDetail(diffPinId, includeSecrets)
      .then(setDiffDetail)
      .catch(() => {});
  }, [diffPinId, includeSecrets]);

  const processes = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of flows) {
      const name = f.process?.name;
      if (name) counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 14);
  }, [flows]);

  const domains = useMemo(() => {
    const counts = new Map<string, number>();
    for (const f of flows) {
      counts.set(f.host, (counts.get(f.host) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 24);
  }, [flows]);

  const visibleFlows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return flows.filter((f) => {
      if (hostFilter && f.host !== hostFilter) return false;
      if (procFilter && f.process?.name !== procFilter) return false;
      if (brushRange && (f.started_at_ms < brushRange[0] || f.started_at_ms > brushRange[1])) {
        return false;
      }
      switch (scope) {
        case "llm":
          if (f.protocol !== "llm") return false;
          break;
        case "mcp":
          if (f.protocol !== "mcp") return false;
          break;
        case "graphql":
          if (f.protocol !== "graphql" && !f.graphql_op) return false;
          break;
        case "grpc":
          if (f.protocol !== "grpc") return false;
          break;
        case "ws":
          if (f.protocol !== "websocket") return false;
          break;
        case "sse":
          if (f.protocol !== "sse") return false;
          break;
        case "errors":
          if (!f.error && (f.status == null || f.status < 400)) return false;
          break;
        case "slow":
          if ((f.duration_ms ?? 0) < 1000) return false;
          break;
        case "tls_err":
          if (!f.tls_pinning_suspected) return false;
          break;
      }
      if (!q) return true;
      const hay = `${f.method} ${f.status ?? ""} ${f.protocol} ${f.host} ${f.path} ${
        f.process?.name ?? ""
      } ${f.llm?.model ?? ""} ${f.graphql_op ?? ""}`.toLowerCase();
      return q.split(/\s+/).every((tok) => {
        if (tok.startsWith("proto:")) {
          const p = tok.slice(6);
          const map: Record<string, string> = {
            h1: "http1",
            h2: "http2",
            ws: "websocket",
            wss: "websocket",
            gql: "graphql",
            ai: "llm",
            tls: "tunnel",
          };
          return f.protocol === (map[p] ?? p);
        }
        if (tok.startsWith("host:")) return f.host.toLowerCase().includes(tok.slice(5));
        if (tok.startsWith("method:")) return f.method.toLowerCase() === tok.slice(7);
        if (tok.startsWith("proc:"))
          return (f.process?.name ?? "").toLowerCase().includes(tok.slice(5));
        if (tok === "is:error") return Boolean(f.error) || (f.status != null && f.status >= 400);
        if (tok.startsWith("dur:>")) return (f.duration_ms ?? 0) > Number(tok.slice(5));
        if (tok.startsWith("dur:<")) return (f.duration_ms ?? 0) < Number(tok.slice(5));
        if (tok.startsWith("status:>=")) return (f.status ?? 0) >= Number(tok.slice(9));
        if (tok.startsWith("status:<=")) return (f.status ?? 0) <= Number(tok.slice(9));
        if (/^status:[1-5]xx$/.test(tok)) {
          const base = Number(tok[7]) * 100;
          return f.status != null && f.status >= base && f.status < base + 100;
        }
        if (tok.startsWith("status:")) return String(f.status ?? "") === tok.slice(7);
        return hay.includes(tok);
      });
    });
  }, [flows, hostFilter, procFilter, brushRange, scope, query]);

  const handleReplayById = useCallback(
    async (id: string) => {
      try {
        const res = await replayFlow({ flowId: id });
        setSelectedId(res.id);
        showToast(`Replayed -> ${res.status ?? "ERR"} (${res.duration_ms ?? 0} ms)`);
      } catch (e) {
        showToast(`Replay failed: ${String(e)}`);
      }
    },
    [showToast]
  );

  const handleMockFromResponse = useCallback(
    async (id: string) => {
      try {
        const d = await getFlowDetail(id, true);
        if (!d) return;
        const next: RuleSet = {
          ...rules,
          mocks: [
            ...rules.mocks,
            {
              id: crypto.randomUUID(),
              enabled: true,
              name: `mock-${d.summary.host}${d.summary.path.slice(0, 24)}`,
              match_glob: `${d.summary.url.split("?")[0]}*`,
              method: d.summary.method,
              status: d.summary.status ?? 200,
              headers: d.res_headers.filter(
                (h) => !["content-length", "content-encoding", "transfer-encoding"].includes(h.name.toLowerCase())
              ),
              body: d.res_body_text ?? "",
              local_file: null,
              delay_ms: 0,
            },
          ],
        };
        await saveRules(next);
        setRules(next);
        showToast(`Created 1-click mock for ${d.summary.method} ${d.summary.path}`);
      } catch (e) {
        showToast(`Mock creation failed: ${String(e)}`);
      }
    },
    [rules, showToast]
  );

  const openEditComposer = useCallback(
    async (id: string) => {
      try {
        // Always load unredacted request headers & body so Edit & Replay never sends [REDACTED ...] upstream.
        const raw = await getFlowDetail(id, true);
        if (!raw) {
          showToast("Flow not found");
          return;
        }
        setComposerSource(raw);
        setComposerMode("edit");
      } catch (e) {
        showToast(`Failed to open composer: ${String(e)}`);
      }
    },
    [showToast]
  );

  const handleAddBreakpoint = useCallback(
    async (host: string, path: string, method: string) => {
      try {
        const next: RuleSet = {
          ...rules,
          breakpoints: [
            ...rules.breakpoints,
            {
              id: crypto.randomUUID(),
              enabled: true,
              host_glob: host,
              path_glob: path,
              method,
              phase: "both",
            },
          ],
        };
        await saveRules(next);
        setRules(next);
        showToast(`Breakpoint added: ${method} ${host}${path}`);
      } catch (e) {
        showToast(`Breakpoint save failed: ${String(e)}`);
      }
    },
    [rules, showToast]
  );

  const handleHarFile = useCallback(
    async (file: File) => {
      try {
        const text = await file.text();
        const count = await importHar(text);
        await refreshAll();
        showToast(`Imported ${count} flows from ${file.name}`);
      } catch (e) {
        showToast(`HAR import failed: ${String(e)}`);
      }
    },
    [refreshAll, showToast]
  );

  const handleExportHar = useCallback(async () => {
    try {
      const har = await exportHar(includeSecrets);
      const blob = new Blob([har], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `rustbat-capture-${Date.now()}.har`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(includeSecrets ? "Exported raw HAR 1.2" : "Exported redacted HAR 1.2");
    } catch (e) {
      showToast(`HAR export failed: ${String(e)}`);
    }
  }, [includeSecrets, showToast]);

  const tableActions: ContextActionHandlers = useMemo(
    () => ({
      onReplay: (id) => handleReplayById(id),
      onEditReplay: (id) => {
        setSelectedId(id);
        openEditComposer(id);
      },
      onMockFromResponse: (id) => handleMockFromResponse(id),
      onAddBreakpoint: (f) => handleAddBreakpoint(f.host, f.path.split("?")[0] || "*", f.method),
      onCopyAs: (id, fmt) => {
        exportSnippet(id, fmt, includeSecrets)
          .then((s) => navigator.clipboard.writeText(s))
          .then(() => showToast(`Copied ${fmt.toUpperCase()} snippet`))
          .catch((e) => showToast(`Copy failed: ${String(e)}`));
      },
      onPinDiff: (id) => {
        setDiffPinId(id);
        showToast("Pinned flow as Diff baseline");
      },
      onFocusHost: (host) => setHostFilter(host),
      onBypassSsl: (host) =>
        bypassSslHost(host)
          .then((next) => {
            setRules(next);
            showToast(`Added ${host} to SSL Passthrough`);
          })
          .catch((e) => showToast(String(e))),
    }),
    [
      handleReplayById,
      openEditComposer,
      handleMockFromResponse,
      handleAddBreakpoint,
      includeSecrets,
      showToast,
    ]
  );

  // Global keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowPalette((p) => !p);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setComposerSource(null);
        setComposerMode("new");
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
        if (e.key === "Escape") (e.target as HTMLElement).blur();
        return;
      }
      if (e.key === "/") {
        e.preventDefault();
        filterInputRef.current?.focus();
      } else if (e.key === "j" || e.key === "ArrowDown") {
        e.preventDefault();
        const i = visibleFlows.findIndex((f) => f.id === selectedId);
        const next = visibleFlows[Math.min(visibleFlows.length - 1, i + 1)];
        if (next) setSelectedId(next.id);
      } else if (e.key === "k" || e.key === "ArrowUp") {
        e.preventDefault();
        const i = visibleFlows.findIndex((f) => f.id === selectedId);
        const prev = visibleFlows[Math.max(0, i - 1)];
        if (prev) setSelectedId(prev.id);
      } else if (e.key === "r" && selectedId) {
        handleReplayById(selectedId);
      } else if (e.key === "b" && selectedSummary) {
        handleAddBreakpoint(
          selectedSummary.host,
          selectedSummary.path.split("?")[0] || "*",
          selectedSummary.method
        );
      } else if (e.key === "d" && selectedId) {
        setDiffPinId(selectedId);
        showToast("Pinned flow as Diff baseline");
      } else if (e.key === "c" && selectedId) {
        exportSnippet(selectedId, "curl", includeSecrets)
          .then((s) => navigator.clipboard.writeText(s))
          .then(() => showToast("Copied redacted cURL"))
          .catch(() => {});
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    visibleFlows,
    selectedId,
    selectedSummary,
    handleReplayById,
    handleAddBreakpoint,
    includeSecrets,
    showToast,
  ]);

  const startRailResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = railWidth;
    let latestW = startW;
    const onMove = (ev: MouseEvent) => {
      latestW = Math.max(150, Math.min(340, startW + (ev.clientX - startX)));
      setRailWidth(latestW);
    };
    const onUp = () => {
      localStorage.setItem("rustbat.railW", String(latestW));
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const startInspectorResize = (e: React.MouseEvent) => {
    e.preventDefault();
    if (dock === "bottom") {
      const startY = e.clientY;
      const startH = inspectorHeight;
      let latestH = startH;
      const onMove = (ev: MouseEvent) => {
        latestH = Math.max(180, Math.min(window.innerHeight - 240, startH + (startY - ev.clientY)));
        setInspectorHeight(latestH);
      };
      const onUp = () => {
        localStorage.setItem("rustbat.inspectorH", String(latestH));
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    } else {
      const startX = e.clientX;
      const startW = inspectorWidth;
      let latestW = startW;
      const onMove = (ev: MouseEvent) => {
        latestW = Math.max(340, Math.min(window.innerWidth - 460, startW + (startX - ev.clientX)));
        setInspectorWidth(latestW);
      };
      const onUp = () => {
        localStorage.setItem("rustbat.inspectorW", String(latestW));
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    }
  };

  const paletteCommands: PaletteCommand[] = [
    {
      id: "new-req",
      label: "New Request Composer",
      shortcut: "Ctrl+N",
      run: () => setComposerMode("new"),
    },
    {
      id: "ai-obs",
      label: "Open AI & MCP Observatory (Tokens, Cache Hit %, Cost)",
      run: () => setShowObservatory(true),
    },
    {
      id: "toggle-proxy",
      label: status.listening ? "Stop Proxy Listener" : "Start Proxy Listener",
      run: () => toggleProxy(status.port).then(setStatus).catch((e) => showToast(String(e))),
    },
    {
      id: "toggle-sys",
      label: status.system_proxy ? "Disable Windows System Proxy" : "Enable Windows System Proxy",
      run: () =>
        toggleSystemProxy(!status.system_proxy)
          .then(setStatus)
          .catch((e) => showToast(String(e))),
    },
    {
      id: "terminal",
      label: "Launch Proxied Terminal (Node / Python / curl)",
      run: () => launchProxiedTerminal().catch((e) => showToast(String(e))),
    },
    { id: "import-har", label: "Import HAR 1.2 File", run: () => harInputRef.current?.click() },
    { id: "export-har", label: "Export Capture as HAR 1.2", run: handleExportHar },
    { id: "rules", label: "Open Interception Rules Studio", run: () => setShowRules(true) },
    { id: "ca", label: "Manage Root CA Trust (Zero-UAC)", run: () => setShowCa(true) },
    {
      id: "dock",
      label: dock === "bottom" ? "Dock Inspector Right" : "Dock Inspector Bottom",
      run: () => setDock((d) => (d === "bottom" ? "right" : "bottom")),
    },
    {
      id: "theme",
      label: theme === "obsidian" ? "Switch to Lab Light Theme" : "Switch to Obsidian Dark Theme",
      run: () => setTheme((t) => (t === "obsidian" ? "lab" : "obsidian")),
    },
    {
      id: "clear",
      label: "Clear Captured Flows",
      run: () =>
        clearFlows().then(() => {
          setFlows([]);
          setSelectedId(null);
          setDetail(null);
          showToast("Cleared flows");
        }),
    },
  ];

  const llmCount = flows.filter((f) => f.protocol === "llm").length;
  const gqlCount = flows.filter((f) => f.protocol === "graphql" || Boolean(f.graphql_op)).length;
  const errCount = flows.filter((f) => f.error || (f.status != null && f.status >= 400)).length;
  const ruleTotal =
    rules.breakpoints.length +
    rules.mocks.length +
    rules.map_remotes.length +
    (rules.rewrites?.length ?? 0);
  const activeThrottle = rules.throttle?.preset ?? "none";

  return (
    <div
      className="shell"
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault();
        const f = e.dataTransfer.files?.[0];
        if (f && f.name.toLowerCase().endsWith(".har")) handleHarFile(f);
      }}
    >
      <input
        ref={harInputRef}
        type="file"
        accept=".har,application/json"
        style={{ display: "none" }}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) handleHarFile(f);
          e.target.value = "";
        }}
      />

      {/* Top Instrument Toolbar */}
      <header className="toolbar">
        <div className="brand-mark">
          <RustbatLogo />
          <span>Rustbat</span>
        </div>

        <button
          className={`btn${status.listening ? " btn-active" : ""}`}
          onClick={() =>
            toggleProxy(status.port)
              .then((s) => {
                setStatus(s);
                showToast(s.listening ? `Listening on 127.0.0.1:${s.port}` : "Proxy stopped");
              })
              .catch((e) => showToast(String(e)))
          }
          title="Start or stop local MITM listener"
        >
          <span className={`led${status.listening ? " live" : ""}`} />
          <span className="mono">:{status.port}</span>
        </button>

        <button
          className={`btn${status.system_proxy ? " btn-active" : ""}`}
          onClick={() =>
            toggleSystemProxy(!status.system_proxy)
              .then((s) => {
                setStatus(s);
                showToast(
                  s.system_proxy
                    ? "Windows System Proxy enabled (watchdog armed)"
                    : "Windows System Proxy restored"
                );
              })
              .catch((e) => showToast(String(e)))
          }
        >
          <Radio size={12} />
          <span>System</span>
        </button>

        <button
          className={`btn${status.ca_trusted ? "" : " btn-warn"}`}
          onClick={() => setShowCa(true)}
        >
          {status.ca_trusted ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}
          <span>{status.ca_trusted ? "CA" : "Trust CA"}</span>
        </button>

        <button
          className="btn"
          onClick={() =>
            launchProxiedTerminal()
              .then(() => showToast("Launched Proxied PowerShell"))
              .catch((e) => showToast(String(e)))
          }
          title="Launch PowerShell pre-wired for Node.js, Python & curl"
        >
          <Terminal size={12} />
          <span>Term</span>
        </button>

        <div className="filter-wrap">
          <Search size={13} style={{ color: "var(--ink-muted)" }} />
          <input
            ref={filterInputRef}
            className="filter-input mono"
            placeholder="Filter: proto:llm status:>=400 host:api.anthropic.com proc:node.exe"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="kbd">/</span>
        </div>

        <label
          className={`btn${activeThrottle !== "none" ? " btn-warn" : ""}`}
          style={{ gap: 4, padding: "0 6px" }}
          title="Network Conditioning & Chaos Fault Injection"
        >
          <Gauge size={12} />
          <select
            className="inline-select mono"
            value={activeThrottle}
            onChange={(e) => {
              const p = e.target.value as ThrottlePreset;
              setThrottle(p)
                .then((next) => {
                  setRules(next);
                  showToast(`Network profile: ${p}`);
                })
                .catch((err) => showToast(String(err)));
            }}
          >
            <option value="none">No Throttle</option>
            <option value="fast4g">Fast 4G</option>
            <option value="slow3g">Slow 3G</option>
            <option value="high_latency">High Latency</option>
            <option value="chaos503">Chaos 503</option>
          </select>
        </label>

        <button
          className="btn"
          onClick={() => setShowObservatory(true)}
          title="AI & MCP Observatory (Tokens, Cache Hit %, Spend)"
        >
          <BarChart3 size={12} />
          <span>AI Stats</span>
        </button>

        <button className="btn" onClick={() => setComposerMode("new")} title="New Request (Ctrl+N)">
          <Plus size={12} />
        </button>

        <button className="btn" onClick={() => setShowRules(true)}>
          <SlidersHorizontal size={12} />
          <span>Rules</span>
          {ruleTotal > 0 && (
            <span className="mono" style={{ color: "var(--accent)" }}>
              {ruleTotal}
            </span>
          )}
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() => harInputRef.current?.click()}
          title="Import HAR 1.2"
        >
          <Upload size={13} />
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={handleExportHar}
          title="Export HAR 1.2"
        >
          <Download size={13} />
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() =>
            clearFlows()
              .then(() => {
                setFlows([]);
                setSelectedId(null);
                setDetail(null);
                showToast("Cleared capture buffer");
              })
              .catch((e) => showToast(`Clear failed: ${String(e)}`))
          }
          title="Clear flows"
        >
          <Trash2 size={13} />
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() => setDock((d) => (d === "bottom" ? "right" : "bottom"))}
          title={dock === "bottom" ? "Dock Inspector Right" : "Dock Inspector Bottom"}
        >
          {dock === "bottom" ? <PanelRight size={13} /> : <PanelBottom size={13} />}
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() => setShowPalette(true)}
          title="Command Palette (Ctrl+K)"
        >
          <Command size={13} />
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() => setTheme((t) => (t === "obsidian" ? "lab" : "obsidian"))}
          title="Toggle Obsidian / Lab Light theme"
        >
          {theme === "obsidian" ? <Sun size={13} /> : <Moon size={13} />}
        </button>
      </header>

      {/* Quick Filter Strip */}
      <div className="subbar">
        <div className="chips">
          {(
            [
              ["all", `All (${flows.length})`],
              ["llm", `LLM (${llmCount})`],
              ["mcp", "MCP"],
              ["graphql", `GraphQL${gqlCount ? ` (${gqlCount})` : ""}`],
              ["grpc", "gRPC"],
              ["ws", "WebSocket"],
              ["sse", "SSE"],
              ["errors", `Errors (${errCount})`],
              ["slow", "Slow >1s"],
              ["tls_err", "TLS Pinned"],
            ] as [QuickScope, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              className={`chip${scope === id ? " active" : ""}`}
              onClick={() => setScope(id)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="mono" style={{ fontSize: 11, color: "var(--ink-muted)" }}>
          {hostFilter && (
            <button
              className="chip active"
              style={{ marginRight: 6 }}
              onClick={() => setHostFilter(null)}
            >
              host:{hostFilter} ×
            </button>
          )}
          {procFilter && (
            <button
              className="chip active"
              style={{ marginRight: 6 }}
              onClick={() => setProcFilter(null)}
            >
              proc:{procFilter} ×
            </button>
          )}
          Showing {visibleFlows.length} / {flows.length}
        </div>
      </div>

      {/* Interactive Brushable Network Activity Timeline */}
      <TimelineStrip
        flows={flows}
        selectedId={selectedId}
        brushRange={brushRange}
        onBrushChange={setBrushRange}
        onSelectFlow={setSelectedId}
      />

      {/* Main 3-Pane Resizable IDE Body */}
      <div className="workspace">
        <aside className="rail" style={{ width: railWidth }}>
          <div>
            <div className="rail-section-title">Processes</div>
            <button
              className={`rail-item${procFilter === null ? " active" : ""}`}
              onClick={() => setProcFilter(null)}
            >
              <span className="rail-label">
                <Layers size={12} /> All Processes
              </span>
              <span className="rail-count mono">{flows.length}</span>
            </button>
            {processes.map(([name, count]) => (
              <button
                key={name}
                className={`rail-item${procFilter === name ? " active" : ""}`}
                onClick={() => setProcFilter(procFilter === name ? null : name)}
              >
                <span className="rail-label mono">
                  <Activity size={11} /> {name}
                </span>
                <span className="rail-count mono">{count}</span>
              </button>
            ))}
          </div>

          <div>
            <div className="rail-section-title">Domains</div>
            <button
              className={`rail-item${hostFilter === null ? " active" : ""}`}
              onClick={() => setHostFilter(null)}
            >
              <span className="rail-label">
                <Globe size={12} /> All Domains
              </span>
              <span className="rail-count mono">{domains.length}</span>
            </button>
            {domains.map(([host, count]) => (
              <button
                key={host}
                className={`rail-item${hostFilter === host ? " active" : ""}`}
                onClick={() => setHostFilter(hostFilter === host ? null : host)}
              >
                <span className="rail-label mono">{host}</span>
                <span className="rail-count mono">{count}</span>
              </button>
            ))}
          </div>
        </aside>

        <div className="v-resizer" onMouseDown={startRailResize} />

        <main className={`center-col${dock === "right" ? " dock-right" : ""}`}>
          <FlowTable
            flows={visibleFlows}
            selectedId={selectedId}
            diffPinId={diffPinId}
            onSelect={setSelectedId}
            actions={tableActions}
          />

          <div
            className={dock === "bottom" ? "h-resizer" : "v-resizer"}
            onMouseDown={startInspectorResize}
          />

          <InspectorPane
            detail={detail}
            diffDetail={diffDetail}
            dark={theme === "obsidian"}
            includeSecrets={includeSecrets}
            onToggleSecrets={() => setIncludeSecrets((v) => !v)}
            onReplay={() => selectedId && handleReplayById(selectedId)}
            onOpenComposer={() => selectedId && openEditComposer(selectedId)}
            onMockFromResponse={handleMockFromResponse}
            onPinDiff={(id) => {
              setDiffPinId(id);
              showToast("Pinned flow as Diff baseline");
            }}
            onAddBreakpoint={handleAddBreakpoint}
            onBypassSsl={(host) =>
              bypassSslHost(host)
                .then((next) => {
                  setRules(next);
                  showToast(`Added ${host} to SSL Passthrough`);
                })
                .catch((e) => showToast(String(e)))
            }
            onToast={showToast}
            frameTick={frameTick}
            height={dock === "bottom" ? inspectorHeight : undefined}
            width={dock === "right" ? inspectorWidth : undefined}
          />
        </main>
      </div>

      {/* Minimal Operational Status Bar */}
      <footer className="statusbar">
        <span>{toast}</span>
        <span className="mono">
          Rustbat 0.1.0 · Ctrl+K Palette · Ctrl+N Compose · j/k Navigate · Right-click Row Actions
        </span>
      </footer>

      {showRules && (
        <RulesModal
          rules={rules}
          onSave={(next) => {
            saveRules(next)
              .then(() => {
                setRules(next);
                showToast("Rules saved");
              })
              .catch((e) => showToast(String(e)));
          }}
          onClose={() => setShowRules(false)}
        />
      )}

      {showCa && (
        <CaModal
          status={status}
          onInstall={() =>
            installRootCa()
              .then((s) => {
                setStatus(s);
                showToast("Root CA installed in CurrentUser ROOT");
              })
              .catch((e) => showToast(String(e)))
          }
          onUninstall={() =>
            uninstallRootCa()
              .then((s) => {
                setStatus(s);
                showToast("Root CA removed");
              })
              .catch((e) => showToast(String(e)))
          }
          onLaunchTerminal={() =>
            launchProxiedTerminal()
              .then(() => showToast("Launched Proxied PowerShell"))
              .catch((e) => showToast(String(e)))
          }
          onClose={() => setShowCa(false)}
        />
      )}

      {composerMode !== "closed" && (
        <ComposerModal
          source={composerMode === "edit" ? composerSource : null}
          onSend={async (args) => {
            const res = args.flowId
              ? await replayFlow({
                  flowId: args.flowId,
                  method: args.method,
                  url: args.url,
                  setHeaders: args.headers,
                  bodyOverride: args.body,
                })
              : await sendCustomRequest({
                  method: args.method,
                  url: args.url,
                  headers: args.headers,
                  body: args.body ?? "",
                });
            setSelectedId(res.id);
            showToast(`Sent -> ${res.status ?? "ERR"} (${res.duration_ms ?? 0} ms)`);
          }}
          onClose={() => {
            setComposerMode("closed");
            setComposerSource(null);
          }}
        />
      )}

      {showObservatory && (
        <AiObservatoryModal
          flows={flows}
          onJumpFlow={(id) => setSelectedId(id)}
          onClose={() => setShowObservatory(false)}
        />
      )}

      {showPalette && (
        <CommandPalette commands={paletteCommands} onClose={() => setShowPalette(false)} />
      )}
    </div>
  );
}
