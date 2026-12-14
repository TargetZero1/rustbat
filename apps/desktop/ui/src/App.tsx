import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Command,
  Globe,
  Layers,
  Moon,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
} from "lucide-react";
import type { FlowDetail, FlowSummary, ProxyStatus, RuleSet } from "./types";
import {
  bypassSslHost,
  clearFlows,
  exportSnippet,
  getFlowDetail,
  getProxyStatus,
  getRules,
  installRootCa,
  launchProxiedTerminal,
  listFlows,
  replayFlow,
  saveRules,
  setWindowTheme,
  subscribeProxyEvents,
  toggleProxy,
  toggleSystemProxy,
  uninstallRootCa,
} from "./api";
import { FlowTable } from "./components/FlowTable";
import { InspectorPane } from "./components/InspectorPane";
import { RulesModal } from "./components/RulesModal";
import { CaModal } from "./components/CaModal";
import { ComposerModal } from "./components/ComposerModal";
import { CommandPalette, type PaletteCommand } from "./components/CommandPalette";

type QuickScope =
  | "all"
  | "llm"
  | "mcp"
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
};

export function App() {
  const [theme, setTheme] = useState<"obsidian" | "lab">(
    () => (localStorage.getItem("rustbat.theme") as "obsidian" | "lab") || "obsidian"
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
  const [includeSecrets, setIncludeSecrets] = useState(false);

  const [inspectorHeight, setInspectorHeight] = useState<number>(() => {
    const saved = Number(localStorage.getItem("rustbat.inspectorH"));
    return Number.isFinite(saved) && saved >= 180 ? saved : 310;
  });
  const [showRules, setShowRules] = useState(false);
  const [showCa, setShowCa] = useState(false);
  const [showComposer, setShowComposer] = useState(false);
  const [showPalette, setShowPalette] = useState(false);
  const [toast, setToast] = useState<string>("Ready");

  const filterInputRef = useRef<HTMLInputElement | null>(null);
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

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    getFlowDetail(selectedId, includeSecrets)
      .then(setDetail)
      .catch(() => {});
  }, [selectedId, includeSecrets, flows]);

  useEffect(() => {
    if (!diffPinId) {
      setDiffDetail(null);
      return;
    }
    getFlowDetail(diffPinId, includeSecrets)
      .then(setDiffDetail)
      .catch(() => {});
  }, [diffPinId, includeSecrets]);

  // Process & Domain aggregations for Left Scope Rail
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
      switch (scope) {
        case "llm":
          if (f.protocol !== "llm") return false;
          break;
        case "mcp":
          if (f.protocol !== "mcp") return false;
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
      } ${f.llm?.model ?? ""}`.toLowerCase();
      return q.split(/\s+/).every((tok) => {
        if (tok.startsWith("proto:")) return f.protocol === tok.slice(6);
        if (tok.startsWith("host:")) return f.host.toLowerCase().includes(tok.slice(5));
        if (tok.startsWith("method:")) return f.method.toLowerCase() === tok.slice(7);
        if (tok.startsWith("proc:"))
          return (f.process?.name ?? "").toLowerCase().includes(tok.slice(5));
        if (tok.startsWith("status:>=")) return (f.status ?? 0) >= Number(tok.slice(9));
        if (tok.startsWith("status:")) return String(f.status ?? "") === tok.slice(7);
        return hay.includes(tok);
      });
    });
  }, [flows, hostFilter, procFilter, scope, query]);

  const handleReplay = useCallback(async () => {
    if (!selectedId) return;
    try {
      const res = await replayFlow({ flowId: selectedId });
      setSelectedId(res.id);
      showToast(`Replayed -> ${res.status ?? "ERR"} (${res.duration_ms ?? 0} ms)`);
    } catch (e) {
      showToast(`Replay failed: ${String(e)}`);
    }
  }, [selectedId, showToast]);

  const handleAddBreakpoint = useCallback(
    async (host: string, path: string, method: string) => {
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
    },
    [rules, showToast]
  );

  // Global keyboard shortcuts (Linear / Proxyman muscle memory)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShowPalette((p) => !p);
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
      } else if (e.key === "r") {
        handleReplay();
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
  }, [visibleFlows, selectedId, handleReplay, includeSecrets, showToast]);

  // Horizontal splitter drag
  const startResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startH = inspectorHeight;
    const onMove = (ev: MouseEvent) => {
      const next = Math.max(180, Math.min(window.innerHeight - 220, startH + (startY - ev.clientY)));
      setInspectorHeight(next);
    };
    const onUp = () => {
      localStorage.setItem("rustbat.inspectorH", String(inspectorHeight));
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  const paletteCommands: PaletteCommand[] = [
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
    { id: "rules", label: "Open Interception Rules Studio", run: () => setShowRules(true) },
    { id: "ca", label: "Manage Root CA Trust (Zero-UAC)", run: () => setShowCa(true) },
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
  const errCount = flows.filter((f) => f.error || (f.status != null && f.status >= 400)).length;

  return (
    <div className="shell">
      {/* Top Instrument Toolbar */}
      <header className="toolbar">
        <div className="brand-mark">
          <span className="brand-dot" />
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
          <span>System Proxy</span>
        </button>

        <button
          className={`btn${status.ca_trusted ? "" : " btn-warn"}`}
          onClick={() => setShowCa(true)}
        >
          {status.ca_trusted ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}
          <span>{status.ca_trusted ? "CA Trusted" : "Trust CA"}</span>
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
          <span>Terminal</span>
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

        <button className="btn" onClick={() => setShowRules(true)}>
          <SlidersHorizontal size={12} />
          <span>Rules</span>
          {rules.breakpoints.length + rules.mocks.length + rules.map_remotes.length > 0 && (
            <span className="mono" style={{ color: "var(--accent)" }}>
              {rules.breakpoints.length + rules.mocks.length + rules.map_remotes.length}
            </span>
          )}
        </button>

        <button
          className="btn btn-ghost btn-icon"
          onClick={() =>
            clearFlows().then(() => {
              setFlows([]);
              setSelectedId(null);
              setDetail(null);
              showToast("Cleared capture buffer");
            })
          }
          title="Clear flows"
        >
          <Trash2 size={13} />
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

      {/* Main 3-Pane IDE Body */}
      <div className="workspace">
        <aside className="rail">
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

        <main className="center-col">
          <FlowTable
            flows={visibleFlows}
            selectedId={selectedId}
            diffPinId={diffPinId}
            onSelect={setSelectedId}
          />

          <div className="h-resizer" onMouseDown={startResize} />

          <InspectorPane
            detail={detail}
            diffDetail={diffDetail}
            dark={theme === "obsidian"}
            includeSecrets={includeSecrets}
            onToggleSecrets={() => setIncludeSecrets((v) => !v)}
            onReplay={handleReplay}
            onOpenComposer={() => setShowComposer(true)}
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
            height={inspectorHeight}
          />
        </main>
      </div>

      {/* Minimal Operational Status Bar */}
      <footer className="statusbar">
        <span>{toast}</span>
        <span className="mono">
          Rustbat 0.1.0 · Ctrl+K Palette · j/k Navigate · / Filter · r Replay · d Diff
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

      {showComposer && (
        <ComposerModal
          source={detail}
          onSend={async (args) => {
            const res = await replayFlow(args);
            setSelectedId(res.id);
            showToast(`Sent -> ${res.status ?? "ERR"} (${res.duration_ms ?? 0} ms)`);
          }}
          onClose={() => setShowComposer(false)}
        />
      )}

      {showPalette && (
        <CommandPalette commands={paletteCommands} onClose={() => setShowPalette(false)} />
      )}
    </div>
  );
}
