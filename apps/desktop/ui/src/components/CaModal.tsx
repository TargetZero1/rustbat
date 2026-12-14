import { ShieldCheck, Terminal, X } from "lucide-react";
import type { ProxyStatus } from "../types";

interface CaModalProps {
  status: ProxyStatus;
  onInstall: () => void;
  onUninstall: () => void;
  onLaunchTerminal: () => void;
  onClose: () => void;
}

export function CaModal({
  status,
  onInstall,
  onUninstall,
  onLaunchTerminal,
  onClose,
}: CaModalProps) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span>TLS Root Certificate (Zero-UAC CurrentUser Store)</span>
          <button className="btn btn-ghost btn-icon" onClick={onClose}>
            <X size={14} />
          </button>
        </div>
        <div className="modal-body selectable">
          <div className="llm-metrics">
            <div className="metric-pair">
              <span className="metric-k">Trust Status</span>
              <span
                className="metric-v"
                style={{ color: status.ca_trusted ? "var(--ok)" : "var(--warn)" }}
              >
                {status.ca_trusted ? "Trusted (Windows CurrentUser ROOT)" : "Not Installed"}
              </span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">SHA-256 Fingerprint</span>
              <span className="metric-v mono" style={{ fontSize: 11.5 }}>
                {status.ca_sha256}
              </span>
            </div>
            <div className="metric-pair">
              <span className="metric-k">PEM Path</span>
              <span className="metric-v mono" style={{ fontSize: 11.5 }}>
                {status.ca_pem_path}
              </span>
            </div>
          </div>

          <p style={{ color: "var(--ink-secondary)" }}>
            Rustbat generates a unique local ECDSA P-256 Root CA on your machine. Installing it into
            Windows <strong>CurrentUser ROOT</strong> requires no Administrator UAC prompt; click{" "}
            <strong>Yes</strong> once on the Windows security confirmation dialog.
          </p>

          <p style={{ color: "var(--ink-secondary)" }}>
            For Node.js, Python, and CLI tools that ignore the Windows store, use{" "}
            <strong>Proxied Terminal</strong> to launch PowerShell with{" "}
            <code className="mono">NODE_EXTRA_CA_CERTS</code>,{" "}
            <code className="mono">NODE_USE_ENV_PROXY=1</code>,{" "}
            <code className="mono">SSL_CERT_FILE</code>, and{" "}
            <code className="mono">REQUESTS_CA_BUNDLE</code> pre-configured.
          </p>

          <div className="field-row">
            {!status.ca_trusted ? (
              <button className="btn btn-active" onClick={onInstall}>
                <ShieldCheck size={13} /> Install Root CA (CurrentUser)
              </button>
            ) : (
              <button className="btn btn-danger" onClick={onUninstall}>
                Remove Root CA
              </button>
            )}
            <button className="btn" onClick={onLaunchTerminal}>
              <Terminal size={13} /> Launch Proxied Terminal
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
