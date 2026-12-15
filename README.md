<p align="center">
  <img src="docs/wordmark.png" alt="Rustbat — Pure-Rust MITM Proxy, AI/LLM Inspector & 14-Tool MCP" width="880" />
</p>

<p align="center">
  <a href="https://github.com/TargetZero1/rustbat/releases/latest"><img src="https://img.shields.io/github/v/release/TargetZero1/rustbat?style=flat-square&color=10B981&label=release" alt="Latest Release" /></a>
  <a href="https://github.com/TargetZero1/rustbat/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/TargetZero1/rustbat/ci.yml?style=flat-square&label=CI" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22D3EE?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-F59E0B?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/installer-3.58%20MB-0E7490?style=flat-square" alt="Installer Size" />
</p>

<p align="center">
  <strong>Local-first, zero-UAC Windows & cross-platform MITM HTTP/2, gRPC, WebSocket, SSE, GraphQL & AI/LLM/MCP Traffic Studio in pure Rust — with a 14-tool redacted MCP server.</strong><br/>
  Zero cloud accounts · Zero telemetry · Zero kernel drivers · <code>#![forbid(unsafe_code)]</code> across 7 of 8 crates
</p>

<p align="center">
  <img src="docs/images/rustbat-studio-dark.png" alt="Rustbat Studio Dark" width="100%" />
</p>

---

## Download & Install (Windows x64)

Grab the latest release from [GitHub Releases](https://github.com/TargetZero1/rustbat/releases/latest) (all binaries verified in `SHA256SUMS.txt`):

| Artifact | Description | Size |
| :--- | :--- | :---: |
| **`Rustbat_1.0.0_x64-setup.exe`** | Recommended per-user NSIS Windows installer (zero UAC admin required) | **3.58 MB** |
| **`Rustbat_1.0.0_x64_en-US.msi`** | Standard Windows MSI installer | **4.67 MB** |
| **`Rustbat-Portable.exe`** | Self-contained portable Desktop Studio (includes built-in crash-proof proxy watchdog) | **8.88 MB** |
| **`rustbat.exe`** | Standalone CLI + `mcp-wrap` stdio proxy + 14-tool MCP server | **6.20 MB** |

> **Want instant sample traffic?** Run `python examples/seed_vault_examples.py` or drag [`examples/vault-sample-session.har`](examples/vault-sample-session.har) directly onto the Rustbat window.

---

## How Rustbat Compares

| Feature | **Rustbat** | Proxyman | Reqable | Fiddler Everywhere | Charles Proxy | Akev | Caido |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License & Price** | **MIT · Free forever** | $89–$99 / 1 device (1yr updates) | Free (3-rule cap) / ~$50/yr Pro | $7–$37/mo subscription | $50 perpetual (nag trial) | AGPL core / $49 Pro paywall | $20–$45/mo |
| **Login / Cloud Telemetry** | **None (100% offline)** | Offline (license key) | Optional account/cloud | **Mandatory cloud login** | Offline (license key) | Offline (Pro key) | Account required |
| **Desktop Engine & Footprint** | **Pure Rust + Tauri (3.58 MB NSIS)** | Swift (macOS) / **Electron (Windows)** | Flutter + C++ | **Electron + .NET/Node** | Java (JVM heap) | Rust + Tauri | Rust CLI / **Electron UI** |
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

- **High-throughput MITM Core (`proxy-core`, `proxy-ca`):** Custom `hyper` 1 + `rustls` 0.23 (`ring`) engine with **multiplexed per-origin HTTP/2 upstream connection pooling**, explicit **5-phase timing instrumentation (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `ttft_ms`, `total_ms`)**, full-header WebSocket frame interception, zero-buffer streaming SSE tap, default pinned-app SNI passthrough + auto-pinning detection, and reusable ECDSA P-256 leaf key + `moka` 4096-entry LRU cert cache.
- **Full Traffic Manipulation & Fault Injection:** Unlimited **Breakpoints** (pause/edit/resume live request & response), **Mock / Map Local** (inline or local file + right-click **1-Click Mock This Response**), **Map Remote**, **Header & Body Rewrites**, **Network Throttling & Chaos 503** (`Fast 4G`, `Slow 3G`, `High Latency`, `Chaos 503`), **Request Composer** (`Ctrl+N` / Edit & Replay preserving unredacted auth & binary bodies), and **HAR 1.2 Import & Export** (including drag-and-drop).
- **Protocol-Aware Decoding (`proxy-decode`):** Bounded `gzip`/`deflate`/`br`/`zstd` decompression, **GraphQL** operation/query/variables/errors decoder, schema-less **gRPC/Protobuf** wire decoder, **OpenAI (Chat + Responses) / Anthropic / Gemini / MCP** coalescer, **CodeMirror 6** folding JSON + **MergeView Diff**, collapsible **JSON Tree Explorer** (1-click Copy JSONPath), inline Image Preview, and **16-byte Wireshark Hex + ASCII Dump**.
- **Stdio MCP Interceptor (`rustbat mcp-wrap`):** Transparently wrap any local stdio MCP server (`rustbat mcp-wrap -- npx @modelcontextprotocol/server-filesystem .`) to correlate JSON-RPC requests/responses, measure latency, flag errors, and view them live inside Rustbat's UI & AI Observatory.
- **Zero-UAC Windows Reliability (`net-win32`):** Installs Root CA into `CurrentUser\ROOT` without admin rights, toggles WinINet with a persistent `proxy_sentinel.json`, spawns a self-contained out-of-process **Dead-Man's-Switch Watchdog** (restores system proxy even after `taskkill /F`), attributes loopback PIDs via `GetExtendedTcpTable`, and launches a 1-click **Proxied Terminal** wired for Node.js (`NODE_EXTRA_CA_CERTS`, `NODE_USE_ENV_PROXY=1`), Python (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`), and curl.

---

## Architecture

```text
rustbat/
├── crates/
│   ├── proxy-model/   # #![forbid(unsafe_code)] Flow, 5-phase Timing, Rules, filter grammar, deterministic secret & URL redactor
│   ├── proxy-ca/      # #![forbid(unsafe_code)] Root CA + rcgen + reusable P-256 leaf key + moka LRU cert cache
│   ├── net-win32/     # ONLY unsafe crate: WinINet proxy, CurrentUser Root CA, sentinel/watchdog, GetExtendedTcpTable PID attribution
│   ├── proxy-decode/  # #![forbid(unsafe_code)] gzip/deflate/br/zstd, GraphQL, schema-less gRPC/Protobuf, LLM/MCP SSE, HAR 1.2, cURL/fetch/httpx/reqwest, Diff
│   ├── proxy-store/   # #![forbid(unsafe_code)] rusqlite WAL + FTS5 full-text search + zstd disk spill (>=64 KiB) + unique prefix ID resolution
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

# Query, inspect (accepts 8-char short IDs or full UUIDs), and export captured traffic
rustbat list --query "proto:llm status:>=200" --limit 25
rustbat inspect 5df67a2a --json
rustbat export --format curl 5df67a2a
rustbat export --format har --out capture.har

# Emergency restore of Windows system proxy settings
rustbat reset-proxy
```

---

## 14-Tool MCP Server (Claude Code / Cursor / Codex / Antigravity)

Secrets (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, URL `?key=`/`?token=` params, JWTs, `sk-*`, `AIza*`, `AKIA*`) are **redacted deterministically by default** before leaving the Rust core (`[REDACTED len=48 fp=a3f9c1]`), and mutating tools require explicit opt-in flags (`--allow-replay`, `--allow-rules`).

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
- **Active Debug (4, opt-in):** `replay_flow` (`--allow-replay`), `manage_breakpoint`, `resolve_breakpoint`, `manage_mock_rule` (`--allow-rules`) — live rules hot-reload and cross-process breakpoint resolution work automatically with a running Desktop or `rustbat start` instance.

---

## Build & Test

```powershell
# Format, lint & test all Rust crates + CLI
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build Desktop Studio UI
npm --prefix apps/desktop/ui ci
npm --prefix apps/desktop/ui run build

# Build Windows installers (NSIS + MSI)
Set-Location apps/desktop/src-tauri
cargo tauri build
```

---

## License & Disclaimer

MIT License — see [LICENSE](LICENSE). Rustbat is an independent open-source project and is not affiliated with Progress/Telerik (Fiddler), Proxyman, Reqable, Charles Proxy, Akev, Caido, Postman, Anthropic, OpenAI, or Microsoft.
