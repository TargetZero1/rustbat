import { useState } from "react";
import { Send, X } from "lucide-react";
import type { FlowDetail, HeaderEntry } from "../types";

interface ComposerModalProps {
  source: FlowDetail | null;
  onSend: (args: {
    flowId?: string;
    method: string;
    url: string;
    headers: HeaderEntry[];
    body?: string;
  }) => Promise<void>;
  onClose: () => void;
}

export function ComposerModal({ source, onSend, onClose }: ComposerModalProps) {
  const hasBinaryBody = Boolean(source && source.req_body_text == null && source.req_body_b64);
  const [method, setMethod] = useState(source?.summary.method ?? "GET");
  const [url, setUrl] = useState(source?.summary.url ?? "https://httpbin.org/get");
  const [headersText, setHeadersText] = useState(
    source
      ? source.req_headers
          .filter((h) => !["host", "content-length"].includes(h.name.toLowerCase()))
          .map((h) => `${h.name}: ${h.value}`)
          .join("\n")
      : "Accept: application/json\nUser-Agent: Rustbat/1.0"
  );
  const [body, setBody] = useState(source?.req_body_text ?? "");
  const [bodyTouched, setBodyTouched] = useState(false);
  const [sending, setSending] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const submit = async () => {
    setSending(true);
    setErrorMsg(null);
    try {
      const parsedHeaders: HeaderEntry[] = headersText
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean)
        .flatMap((line) => {
          const idx = line.indexOf(":");
          if (idx <= 0) return [];
          return [{ name: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() }];
        });
      await onSend({
        flowId: source?.summary.id,
        method,
        url,
        headers: parsedHeaders,
        // Preserve stored binary body on Edit & Replay unless user explicitly typed an override.
        body: hasBinaryBody && !bodyTouched ? undefined : body,
      });
      onClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>
            {source ? `Edit & Replay Request (#${source.summary.seq})` : "New Request Composer"}
          </span>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
        <div className="modal-body">
          {errorMsg && (
            <div className="bp-banner" style={{ borderColor: "var(--danger)", color: "var(--danger)" }}>
              <span>Request failed: {errorMsg}</span>
            </div>
          )}
          <div className="field-row">
            <select
              className="select mono"
              value={method}
              onChange={(e) => setMethod(e.target.value)}
            >
              {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <input
              className="input mono"
              style={{ flex: 1 }}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://api.example.com/v1/..."
            />
            <button className="btn btn-active" disabled={sending} onClick={submit}>
              <Send size={12} /> {sending ? "Sending..." : "Send"}
            </button>
          </div>
          <div>
            <div className="rail-section-title" style={{ paddingLeft: 0 }}>
              Headers (Key: Value)
            </div>
            <textarea
              className="textarea mono"
              style={{ minHeight: 110 }}
              value={headersText}
              onChange={(e) => setHeadersText(e.target.value)}
            />
          </div>
          <div>
            <div className="rail-section-title" style={{ paddingLeft: 0 }}>
              {hasBinaryBody && !bodyTouched
                ? `Body (preserving original ${source?.req_body_size ?? 0} B binary payload — type here to override)`
                : "Body"}
            </div>
            <textarea
              className="textarea mono"
              style={{ minHeight: 150 }}
              value={body}
              onChange={(e) => {
                setBodyTouched(true);
                setBody(e.target.value);
              }}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
