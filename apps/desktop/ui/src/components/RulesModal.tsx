import { useState } from "react";
import { Plus, Trash2, X } from "lucide-react";
import type { RuleSet } from "../types";

interface RulesModalProps {
  rules: RuleSet;
  onSave: (next: RuleSet) => void;
  onClose: () => void;
}

export function RulesModal({ rules, onSave, onClose }: RulesModalProps) {
  const [draft, setDraft] = useState<RuleSet>(() => structuredClone(rules));
  const [tab, setTab] = useState<"ssl" | "breakpoints" | "mocks" | "map" | "rewrites">("ssl");
  const [rwName, setRwName] = useState("strip-cors");
  const [rwGlob, setRwGlob] = useState("*");
  const [rwTarget, setRwTarget] = useState<"request_header" | "response_header" | "response_body">(
    "response_header"
  );
  const [rwKey, setRwKey] = useState("Access-Control-Allow-Origin");
  const [rwVal, setRwVal] = useState("*");

  const [newHost, setNewHost] = useState("");
  const [bpHost, setBpHost] = useState("*");
  const [bpPath, setBpPath] = useState("*/api/*");
  const [bpPhase, setBpPhase] = useState<"request" | "response" | "both">("both");

  const [mockName, setMockName] = useState("local-mock");
  const [mockGlob, setMockGlob] = useState("*/api/*");
  const [mockStatus, setMockStatus] = useState("200");
  const [mockDelay, setMockDelay] = useState("0");
  const [mockLocalFile, setMockLocalFile] = useState("");
  const [mockBody, setMockBody] = useState('{"mocked": true}');

  const [mapName, setMapName] = useState("prod-to-local");
  const [mapGlob, setMapGlob] = useState("https://api.example.com/*");
  const [mapTarget, setMapTarget] = useState("http://127.0.0.1:4000");

  const commit = (next: RuleSet) => {
    setDraft(next);
    onSave(next);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>Interception Rules</span>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <X size={14} />
          </button>
        </div>

        <div className="inspector-bar">
          <div className="tabs">
            <button className={`tab${tab === "ssl" ? " active" : ""}`} onClick={() => setTab("ssl")}>
              SSL Proxying
            </button>
            <button
              className={`tab${tab === "breakpoints" ? " active" : ""}`}
              onClick={() => setTab("breakpoints")}
            >
              Breakpoints ({draft.breakpoints.length})
            </button>
            <button
              className={`tab${tab === "mocks" ? " active" : ""}`}
              onClick={() => setTab("mocks")}
            >
              Mock / Map Local ({draft.mocks.length})
            </button>
            <button className={`tab${tab === "map" ? " active" : ""}`} onClick={() => setTab("map")}>
              Map Remote ({draft.map_remotes.length})
            </button>
            <button
              className={`tab${tab === "rewrites" ? " active" : ""}`}
              onClick={() => setTab("rewrites")}
            >
              Rewrites ({(draft.rewrites ?? []).length})
            </button>
          </div>
        </div>

        <div className="modal-body">
          {tab === "ssl" && (
            <>
              <div className="field-row">
                <span style={{ color: "var(--ink-secondary)" }}>TLS Interception Mode:</span>
                <select
                  className="select"
                  value={draft.ssl.mode}
                  onChange={(e) =>
                    commit({
                      ...draft,
                      ssl: { ...draft.ssl, mode: e.target.value as "denylist" | "allowlist" },
                    })
                  }
                >
                  <option value="denylist">Denylist (MITM all except bypassed hosts)</option>
                  <option value="allowlist">Allowlist (Passthrough all except listed hosts)</option>
                </select>
              </div>
              <div className="field-row">
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  placeholder={
                    draft.ssl.mode === "denylist"
                      ? "Add host pattern to bypass (e.g. *.bank.com)"
                      : "Add host pattern to intercept (e.g. api.anthropic.com)"
                  }
                  value={newHost}
                  onChange={(e) => setNewHost(e.target.value)}
                />
                <button
                  className="btn btn-active"
                  onClick={() => {
                    const h = newHost.trim();
                    if (!h) return;
                    const key = draft.ssl.mode === "denylist" ? "denylist" : "allowlist";
                    commit({
                      ...draft,
                      ssl: { ...draft.ssl, [key]: [...draft.ssl[key], h] },
                    });
                    setNewHost("");
                  }}
                >
                  <Plus size={13} /> Add
                </button>
              </div>
              <div>
                {(draft.ssl.mode === "denylist" ? draft.ssl.denylist : draft.ssl.allowlist).map(
                  (h, i) => (
                    <div
                      key={`${h}-${i}`}
                      className="field-row"
                      style={{
                        justifyContent: "space-between",
                        padding: "4px 0",
                        borderBottom: "1px solid var(--border)",
                      }}
                    >
                      <span className="mono">{h}</span>
                      <button
                        className="btn btn-ghost btn-icon"
                        onClick={() => {
                          const key = draft.ssl.mode === "denylist" ? "denylist" : "allowlist";
                          commit({
                            ...draft,
                            ssl: {
                              ...draft.ssl,
                              [key]: draft.ssl[key].filter((_, idx) => idx !== i),
                            },
                          });
                        }}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  )
                )}
              </div>
            </>
          )}

          {tab === "breakpoints" && (
            <>
              <div className="field-row">
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={bpHost}
                  onChange={(e) => setBpHost(e.target.value)}
                  placeholder="Host glob"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={bpPath}
                  onChange={(e) => setBpPath(e.target.value)}
                  placeholder="Path glob"
                />
                <select
                  className="select"
                  value={bpPhase}
                  onChange={(e) => setBpPhase(e.target.value as "request" | "response" | "both")}
                >
                  <option value="both">Both</option>
                  <option value="request">Request</option>
                  <option value="response">Response</option>
                </select>
                <button
                  className="btn btn-active"
                  onClick={() =>
                    commit({
                      ...draft,
                      breakpoints: [
                        ...draft.breakpoints,
                        {
                          id: crypto.randomUUID(),
                          enabled: true,
                          host_glob: bpHost || "*",
                          path_glob: bpPath || "*",
                          method: null,
                          phase: bpPhase,
                        },
                      ],
                    })
                  }
                >
                  <Plus size={13} /> Add
                </button>
              </div>
              {draft.breakpoints.map((b) => (
                <div
                  key={b.id}
                  className="field-row"
                  style={{
                    justifyContent: "space-between",
                    padding: "5px 0",
                    borderBottom: "1px solid var(--border)",
                  }}
                >
                  <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <input
                      type="checkbox"
                      checked={b.enabled}
                      onChange={() =>
                        commit({
                          ...draft,
                          breakpoints: draft.breakpoints.map((x) =>
                            x.id === b.id ? { ...x, enabled: !x.enabled } : x
                          ),
                        })
                      }
                    />
                    <span className="mono">
                      [{b.phase.toUpperCase()}] {b.host_glob} {b.path_glob}
                    </span>
                  </label>
                  <button
                    className="btn btn-ghost btn-icon"
                    onClick={() =>
                      commit({
                        ...draft,
                        breakpoints: draft.breakpoints.filter((x) => x.id !== b.id),
                      })
                    }
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </>
          )}

          {tab === "mocks" && (
            <>
              <div className="field-row">
                <input
                  className="input"
                  value={mockName}
                  onChange={(e) => setMockName(e.target.value)}
                  placeholder="Rule name"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={mockGlob}
                  onChange={(e) => setMockGlob(e.target.value)}
                  placeholder="URL glob (e.g. */v1/config*)"
                />
                <input
                  className="input mono"
                  style={{ width: 68 }}
                  value={mockStatus}
                  onChange={(e) => setMockStatus(e.target.value)}
                  title="HTTP status code"
                />
                <input
                  className="input mono"
                  style={{ width: 78 }}
                  value={mockDelay}
                  onChange={(e) => setMockDelay(e.target.value)}
                  placeholder="Delay ms"
                  title="Artificial delay (ms)"
                />
              </div>
              <input
                className="input mono"
                value={mockLocalFile}
                onChange={(e) => setMockLocalFile(e.target.value)}
                placeholder="Optional Map Local file path (e.g. C:\mocks\response.json — overrides inline body)"
              />
              <textarea
                className="textarea mono"
                value={mockBody}
                onChange={(e) => setMockBody(e.target.value)}
              />
              <div>
                <button
                  className="btn btn-active"
                  onClick={() =>
                    commit({
                      ...draft,
                      mocks: [
                        ...draft.mocks,
                        {
                          id: crypto.randomUUID(),
                          enabled: true,
                          name: mockName || "mock",
                          match_glob: mockGlob || "*",
                          method: null,
                          status: Number(mockStatus) || 200,
                          headers: [{ name: "content-type", value: "application/json" }],
                          body: mockLocalFile.trim() ? null : mockBody,
                          local_file: mockLocalFile.trim() || null,
                          delay_ms: Math.max(0, Number(mockDelay) || 0),
                        },
                      ],
                    })
                  }
                >
                  <Plus size={13} /> Add Mock Rule
                </button>
              </div>
              {draft.mocks.map((m) => (
                <div
                  key={m.id}
                  className="field-row"
                  style={{
                    justifyContent: "space-between",
                    padding: "5px 0",
                    borderBottom: "1px solid var(--border)",
                  }}
                >
                  <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <input
                      type="checkbox"
                      checked={m.enabled}
                      onChange={() =>
                        commit({
                          ...draft,
                          mocks: draft.mocks.map((x) =>
                            x.id === m.id ? { ...x, enabled: !x.enabled } : x
                          ),
                        })
                      }
                    />
                    <span className="mono">
                      {m.name} · {m.status} · {m.match_glob}
                    </span>
                  </label>
                  <button
                    className="btn btn-ghost btn-icon"
                    onClick={() =>
                      commit({
                        ...draft,
                        mocks: draft.mocks.filter((x) => x.id !== m.id),
                      })
                    }
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </>
          )}

          {tab === "map" && (
            <>
              <div className="field-row">
                <input
                  className="input"
                  value={mapName}
                  onChange={(e) => setMapName(e.target.value)}
                  placeholder="Rule name"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={mapGlob}
                  onChange={(e) => setMapGlob(e.target.value)}
                  placeholder="Match URL glob"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={mapTarget}
                  onChange={(e) => setMapTarget(e.target.value)}
                  placeholder="Target base URL"
                />
                <button
                  className="btn btn-active"
                  onClick={() =>
                    commit({
                      ...draft,
                      map_remotes: [
                        ...draft.map_remotes,
                        {
                          id: crypto.randomUUID(),
                          enabled: true,
                          name: mapName || "map-remote",
                          match_glob: mapGlob,
                          target_base: mapTarget,
                        },
                      ],
                    })
                  }
                >
                  <Plus size={13} /> Add
                </button>
              </div>
              {draft.map_remotes.map((mr) => (
                <div
                  key={mr.id}
                  className="field-row"
                  style={{
                    justifyContent: "space-between",
                    padding: "5px 0",
                    borderBottom: "1px solid var(--border)",
                  }}
                >
                  <label className="field-row" style={{ cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={mr.enabled}
                      onChange={() =>
                        commit({
                          ...draft,
                          map_remotes: draft.map_remotes.map((x) =>
                            x.id === mr.id ? { ...x, enabled: !x.enabled } : x
                          ),
                        })
                      }
                    />
                    <span className="mono">
                      {mr.match_glob} -&gt; {mr.target_base}
                    </span>
                  </label>
                  <button
                    className="btn btn-ghost btn-icon"
                    onClick={() =>
                      commit({
                        ...draft,
                        map_remotes: draft.map_remotes.filter((x) => x.id !== mr.id),
                      })
                    }
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </>
          )}

          {tab === "rewrites" && (
            <>
              <div className="field-row">
                <input
                  className="input"
                  value={rwName}
                  onChange={(e) => setRwName(e.target.value)}
                  placeholder="Rule name"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={rwGlob}
                  onChange={(e) => setRwGlob(e.target.value)}
                  placeholder="URL glob (*)"
                />
                <select
                  className="select"
                  value={rwTarget}
                  onChange={(e) =>
                    setRwTarget(
                      e.target.value as "request_header" | "response_header" | "response_body"
                    )
                  }
                >
                  <option value="request_header">Request Header</option>
                  <option value="response_header">Response Header</option>
                  <option value="response_body">Response Body Replace</option>
                </select>
              </div>
              <div className="field-row">
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={rwKey}
                  onChange={(e) => setRwKey(e.target.value)}
                  placeholder="Header name or find text"
                />
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  value={rwVal}
                  onChange={(e) => setRwVal(e.target.value)}
                  placeholder="New value (blank deletes header)"
                />
                <button
                  className="btn btn-active"
                  disabled={!rwKey.trim()}
                  onClick={() => {
                    const keyPat = rwKey.trim();
                    if (!keyPat) return;
                    commit({
                      ...draft,
                      rewrites: [
                        ...(draft.rewrites ?? []),
                        {
                          id: crypto.randomUUID(),
                          enabled: true,
                          name: rwName || "rewrite",
                          match_glob: rwGlob || "*",
                          target: rwTarget,
                          key_or_pattern: keyPat,
                          value: rwVal === "" ? null : rwVal,
                        },
                      ],
                    });
                  }}
                >
                  <Plus size={13} /> Add
                </button>
              </div>
              {(draft.rewrites ?? []).map((r) => (
                <div
                  key={r.id}
                  className="field-row"
                  style={{
                    justifyContent: "space-between",
                    padding: "5px 0",
                    borderBottom: "1px solid var(--border)",
                  }}
                >
                  <label className="field-row" style={{ cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={() =>
                        commit({
                          ...draft,
                          rewrites: (draft.rewrites ?? []).map((x) =>
                            x.id === r.id ? { ...x, enabled: !x.enabled } : x
                          ),
                        })
                      }
                    />
                    <span className="mono">
                      [{r.target}] {r.match_glob} · {r.key_or_pattern} -&gt; {r.value ?? "(delete)"}
                    </span>
                  </label>
                  <button
                    className="btn btn-ghost btn-icon"
                    onClick={() =>
                      commit({
                        ...draft,
                        rewrites: (draft.rewrites ?? []).filter((x) => x.id !== r.id),
                      })
                    }
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              ))}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
