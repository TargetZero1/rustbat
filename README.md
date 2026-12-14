# Rustbat

**Local-first, zero-UAC Windows & cross-platform MITM HTTP/2, gRPC, WebSocket, SSE & AI/LLM Traffic Studio in pure Rust — with a 14-tool redacted MCP server.**

> **Zero cloud accounts · Zero telemetry · Zero kernel drivers · `#![forbid(unsafe_code)]` across 7 of 8 crates**

---

## Why Rustbat

| Problem with Incumbents | Rustbat |
| :--- | :--- |
| Subscription lockouts & forced accounts (Fiddler Everywhere, Charles nag screens, Postman cloud) | **100% offline MIT open-source**, local SQLite WAL + FTS5 + zstd blob spill |
| Blind to modern streaming AI/LLM & MCP traffic | Native **OpenAI (Chat + Responses), Anthropic, Gemini & MCP** coalescer (TTFT, TPS, cached/reasoning tokens, tool calls, cost) |
| Copy-pasting giant cURL/JSON payloads into AI coding agents | Built-in **14-tool stdio MCP server** with deterministic secret redaction (`[REDACTED len=N fp=xxxxxx]`) |
| Breaking Windows networking after a crash or untrusted CA | **Zero-UAC CurrentUser Root CA**, default pinned-app TLS passthrough, **Dead-Man's-Switch Watchdog** restores WinINet proxy even on `taskkill /F` |
| Node.js & Python ignoring Windows system proxy/CA | 1-click **Proxied Terminal** pre-wired with `HTTP_PROXY`, `NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` |

---

## Architecture

```text
rustbat/
├── crates/
│   ├── proxy-model/   # #![forbid(unsafe_code)] Flow, Timing, Rules, filter grammar, deterministic secret redactor
│   ├── proxy-ca/      # #![forbid(unsafe_code)] Root CA + rcgen + reusable P-256 leaf key + moka LRU cert cache
│   ├── net-win32/     # ONLY unsafe crate: WinINet proxy, CurrentUser Root CA, sentinel/watchdog, GetExtendedTcpTable PID attribution
│   ├── proxy-decode/  # #![forbid(unsafe_code)] gzip/deflate/br/zstd, schema-less gRPC/Protobuf, LLM/MCP SSE parser, HAR/cURL/Diff
│   ├── proxy-store/   # #![forbid(unsafe_code)] rusqlite WAL + FTS5 full-text search + zstd disk spill (>=64 KiB)
│   └── proxy-core/    # #![forbid(unsafe_code)] Custom hyper v1 + rustls + H2 + WS MITM, zero-buffer SSE tap, Breakpoints/Mocks/Replay
└── apps/
    ├── cli/           # #![forbid(unsafe_code)] `rustbat` CLI + 14-tool hardened stdio JSON-RPC 2.0 MCP server
    └── desktop/
        ├── src-tauri/ # #![forbid(unsafe_code)] Tauri 2.13 shell, IPC, System Tray, single-instance
        └── ui/        # React 19 + TypeScript + CodeMirror 6 (folding JSON + MergeView Diff) + TanStack Virtual
```

---

## CLI Quick Reference

```powershell
# Start local MITM proxy on 127.0.0.1:8888 (add --system-proxy to hook WinINet with crash-proof watchdog)
rustbat start --listen 127.0.0.1:8888 --system-proxy

# Install local Root CA into Windows CurrentUser ROOT store (zero UAC admin required)
rustbat ca status
rustbat ca install

# Launch PowerShell pre-configured for Node.js, Python, and curl
rustbat terminal --port 8888

# Query, inspect, and export captured traffic
rustbat list --query "proto:llm status:>=200" --limit 25
rustbat inspect <flow-id> --json
rustbat export --format curl <flow-id>
rustbat export --format har --out capture.har

# Emergency restore of Windows system proxy settings
rustbat reset-proxy
```

---

## 14-Tool MCP Server (Claude Code / Cursor / Antigravity)

Secrets (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, JWTs, `sk-*`, `AKIA*`) are **redacted by default** before leaving the Rust core (`[REDACTED len=48 fp=a3f9c1]`), and mutating tools require explicit opt-in flags (`--allow-replay`, `--allow-rules`).

```json
{
  "mcpServers": {
    "rustbat": {
      "command": "rustbat",
      "args": ["mcp"]
    }
  }
}
```

- **Read-Only (10):** `get_proxy_status`, `list_flows`, `search_flows`, `get_flow_detail`, `get_flow_body_slice`, `get_llm_turn`, `get_stream_frames`, `diff_flows`, `summarize_errors`, `export_flow_snippet`
- **Active Debug (4, opt-in):** `replay_flow` (`--allow-replay`), `manage_breakpoint`, `resolve_breakpoint`, `manage_mock_rule` (`--allow-rules`)

---

## Build & Test

```powershell
# Build & test all Rust crates + CLI
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build Desktop Studio UI
npm --prefix apps/desktop/ui install
npm --prefix apps/desktop/ui run build

# Build Windows installers (NSIS + MSI)
cargo tauri build
```

---

## License & Disclaimer

MIT License — see [LICENSE](LICENSE). Rustbat is an independent open-source project and is not affiliated with Progress/Telerik (Fiddler), Proxyman, Charles Proxy, Postman, Anthropic, OpenAI, or Microsoft.
