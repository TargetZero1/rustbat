# Rustbat

**Local-first, zero-UAC Windows & cross-platform MITM HTTP/2, gRPC, WebSocket, SSE, GraphQL & AI/LLM/MCP Traffic Studio in pure Rust — with a 14-tool redacted MCP server.**

> **Zero cloud accounts · Zero telemetry · Zero kernel drivers · `#![forbid(unsafe_code)]` across 7 of 8 crates · ~3.4 MB Windows installer**

![Rustbat Studio Dark](docs/images/rustbat-studio-dark.png)

---

## How Rustbat Compares

| Feature | **Rustbat** | Proxyman | Reqable | Fiddler Everywhere | Charles Proxy | Akev | Caido |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License & Price** | **MIT · Free forever** | $89–$99 / 1 device (1yr updates) | Free (3-rule cap) / ~$50/yr Pro | $7–$37/mo subscription | $50 perpetual (nag trial) | AGPL core / $49 Pro paywall | $20–$45/mo |
| **Login / Cloud Telemetry** | **None (100% offline)** | Offline (license key) | Optional account/cloud | **Mandatory cloud login** | Offline (license key) | Offline (Pro key) | Cloud / local account |
| **Desktop Engine & Footprint** | **Pure Rust + Tauri (~3.4 MB NSIS)** | Swift (macOS) / **Electron (Windows)** | Flutter + C++ | **Electron + .NET/Node** | Java (JVM heap) | Rust + Tauri | Rust CLI / **Electron UI** |
| **Native AI / LLM / SSE Inspector** | **Yes (TTFT, TPS, cache/reasoning, cost, AI Observatory)** | Basic SSE | Basic SSE | No | No | Partial | No |
| **MCP Support (Read + Write)** | **14 tools · FREE · Redacted by default + `mcp-wrap` stdio proxy** | No | Write paywalled (Pro) | No | No | Write paywalled (Pro) | No |
| **Rules (Mock, Rewrite, Map Remote, Breakpoint, Throttle/Chaos)** | **Unlimited · 1-Click Mock from row** | Capped on Free | **3-rule cap on Free** | Paid tiers | Unlimited | Paywalled scripting | AppSec-focused (no Map Local/Throttle UI) |
| **Timing Waterfall & Brushable Timeline** | **5-phase time-aligned (DNS/TCP/TLS/TTFB/DL) + SVG brush** | Basic waterfall | Basic waterfall | Timeline chart | Basic chart | Basic | Request list |
| **Windows Safety** | **Zero-UAC CA + Dead-Man's-Switch Watchdog + 1-click Proxied Terminal** | Standard proxy | Standard proxy | Standard proxy | Standard proxy | Transparent Linux-only | Manual proxy |

---

## Screenshots

| AI & MCP Observatory | LLM Turn & Tool-Call Inspector | Lab Light Theme |
| :---: | :---: | :---: |
| ![AI Observatory](docs/images/rustbat-ai-observatory.png) | ![LLM Turn](docs/images/rustbat-llm-turn.png) | ![Lab Light](docs/images/rustbat-studio-light.png) |

---

## Highlights

- **High-throughput MITM Core (`proxy-core`, `proxy-ca`):** Custom `hyper` 1 + `rustls` 0.23 (`ring`) engine with **multiplexed per-origin HTTP/2 upstream connection pooling**, explicit **4-phase timing instrumentation (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `ttft_ms`, `total_ms`)**, WebSocket frame interception, zero-buffer streaming SSE tap (250 ms live UI updates), default pinned-app SNI passthrough + auto-pinning detection, and reusable ECDSA P-256 leaf key + `moka` 4096-entry LRU cert cache.
- **Full Traffic Manipulation & Fault Injection:** Unlimited **Breakpoints** (pause/edit/resume live request & response), **Mock / Map Local** (plus right-click **1-Click Mock This Response**), **Map Remote**, **Header & Body Rewrites**, **Network Throttling & Chaos 503** (`Fast 4G`, `Slow 3G`, `High Latency`, `Chaos 503`), **Request Composer** (`Ctrl+N` / Edit & Replay), and **HAR 1.2 Import & Export** (including drag-and-drop).
- **Protocol-Aware Decoding (`proxy-decode`):** Bounded `gzip`/`deflate`/`br`/`zstd` decompression, **GraphQL** operation/query/variables/errors decoder, schema-less **gRPC/Protobuf** wire decoder, **OpenAI (Chat + Responses) / Anthropic / Gemini / MCP** coalescer, **CodeMirror 6** folding JSON + **MergeView Diff**, collapsible **JSON Tree Explorer** (1-click Copy JSONPath), and **16-byte Wireshark Hex + ASCII Dump**.
- **Stdio MCP Interceptor (`rustbat mcp-wrap`):** Transparently wrap any local stdio MCP server (`rustbat mcp-wrap -- npx @modelcontextprotocol/server-filesystem .`) to correlate JSON-RPC requests/responses, measure latency, flag errors, and view them live inside Rustbat's UI & AI Observatory.
- **Zero-UAC Windows Reliability (`net-win32`):** Installs Root CA into `CurrentUser\ROOT` without admin rights, toggles WinINet with a persistent `proxy_sentinel.json`, spawns a self-contained out-of-process **Dead-Man's-Switch Watchdog** (restores system proxy even after `taskkill /F`), attributes loopback PIDs via `GetExtendedTcpTable`, and launches a 1-click **Proxied Terminal** wired for Node.js (`NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`), Python (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`), and curl.

---

## Architecture

```text
rustbat/
├── crates/
│   ├── proxy-model/   # #![forbid(unsafe_code)] Flow, 5-phase Timing, Rules, filter grammar, deterministic secret redactor
│   ├── proxy-ca/      # #![forbid(unsafe_code)] Root CA + rcgen + reusable P-256 leaf key + moka LRU cert cache
│   ├── net-win32/     # ONLY unsafe crate: WinINet proxy, CurrentUser Root CA, sentinel/watchdog, GetExtendedTcpTable PID attribution
│   ├── proxy-decode/  # #![forbid(unsafe_code)] gzip/deflate/br/zstd, GraphQL, schema-less gRPC/Protobuf, LLM/MCP SSE, HAR import/export, cURL/fetch/httpx/reqwest, Diff
│   ├── proxy-store/   # #![forbid(unsafe_code)] rusqlite WAL + FTS5 full-text search + zstd disk spill (>=64 KiB)
│   └── proxy-core/    # #![forbid(unsafe_code)] hyper v1 + rustls + pooled H2 + WS MITM, zero-buffer SSE tap, Breakpoints/Mocks/Rewrites/Throttle/Composer
└── apps/
    ├── cli/           # #![forbid(unsafe_code)] `rustbat` CLI + `mcp-wrap` stdio proxy + 14-tool hardened stdio JSON-RPC 2.0 MCP server
    └── desktop/
        ├── src-tauri/ # #![forbid(unsafe_code)] Tauri 2.13 shell, 24 IPC commands, self-contained `--watchdog-pid`, System Tray, single-instance
        └── ui/        # React 19 + TypeScript + CodeMirror 6 (JSON + MergeView Diff) + TanStack Virtual + Brushable SVG Timeline + AI Observatory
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

# Intercept and record any local stdio MCP server into Rustbat's live session & AI Observatory
rustbat mcp-wrap --name fs-mcp -- npx -y @modelcontextprotocol/server-filesystem .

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

MIT License — see [LICENSE](LICENSE). Rustbat is an independent open-source project and is not affiliated with Progress/Telerik (Fiddler), Proxyman, Reqable, Charles Proxy, Akev, Caido, Postman, Anthropic, OpenAI, or Microsoft.
