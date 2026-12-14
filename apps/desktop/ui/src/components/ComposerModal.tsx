import { useState } from "react";
import { Send, X } from "lucide-react";
import type { FlowDetail, HeaderEntry } from "../types";

interface ComposerModalProps {
  source: FlowDetail | null;
  onSend: (args: {
    flowId: string;
    method: string;
    url: string;
    setHeaders: HeaderEntry[];
    bodyOverride?: string;
  }) => Promise<void>;
  onClose: () => void;
}

export function ComposerModal({ source, onSend, onClose }: ComposerModalProps) {
  const [method, setMethod] = useState(source?.summary.method ?? "GET");
  const [url, setUrl] = useState(source?.summary.url ?? "");
  const [headersText, setHeadersText] = useState(
    (source?.req_headers ?? [])
      .filter((h) => !["host", "content-length"].includes(h.name.toLowerCase()))
      .map((h) => `${h.name}: ${h.value}`)
      .join("\n")
  );
  const [body, setBody] = useState(source?.req_body_text ?? "");
  const [sending, setSending] = useState(false);

  if (!source) return null;

  const submit = async () => {
    setSending(true);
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
        flowId: source.summary.id,
        method,
        url,
        setHeaders: parsedHeaders,
        bodyOverride: body,
      });
      onClose();
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>Edit & Replay Request (#{source.summary.seq})</span>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
        <div className="modal-body">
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
              Body
            </div>
            <textarea
              className="textarea mono"
              style={{ minHeight: 150 }}
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
