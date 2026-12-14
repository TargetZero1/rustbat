# Changelog

## 0.1.0

### Added
- **MITM Proxy & Pooled HTTP/2 Engine (`proxy-core`, `proxy-ca`):** Pure-Rust HTTP/1.1, multiplexed per-origin HTTP/2 upstream pool, TLS, WebSocket, and zero-buffer streaming SSE proxy with explicit 4-phase timing (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `ttft_ms`, `total_ms`), auto-pinning detection, and 4096-entry `moka` cert cache.
- **Traffic Manipulation & Fault Injection:** Live Breakpoints, Mock / Map Local (including 1-Click Mock from any captured row), Map Remote, Header & Body Rewrites, Network Throttling + Chaos 503 presets, and Request Composer (`Ctrl+N` / Edit & Replay).
- **Zero-UAC Windows Integration (`net-win32`):** CurrentUser Root CA store management, WinINet proxy toggle, crash-proof `proxy_sentinel.json` + self-contained Dead-Man's-Switch watchdog, non-admin PID process attribution, and 1-click Proxied Terminal.
- **Protocol Decoders (`proxy-decode`):** OpenAI (Chat + Responses), Anthropic, Google Gemini & MCP SSE coalescer (TTFT, TPS, cached/reasoning tokens, tool calls, cost), GraphQL operation/query/variables/errors decoder, schema-less gRPC/Protobuf wire decoder, bounded `gzip`/`deflate`/`br`/`zstd` decompression, HAR 1.2 import & export, cURL/fetch/httpx/reqwest snippet generators, and structural diff.
- **Storage (`proxy-store`):** SQLite WAL + FTS5 full-text search with automatic `zstd` disk spill for bodies >= 64 KiB.
- **CLI & MCP (`apps/cli`):** Standalone `rustbat` CLI, `rustbat mcp-wrap -- <cmd>` stdio MCP traffic interceptor, and hardened 14-tool stdio JSON-RPC 2.0 MCP server with deterministic secret redaction by default.
- **Desktop Studio (`apps/desktop`):** Tauri 2.13 + React 19 + CodeMirror 6 (folding JSON + MergeView Diff) + TanStack Virtual UI with interactive brushable SVG Activity Timeline, true time-aligned 5-segment waterfall bars, collapsible JSON Tree Explorer (Copy JSONPath), 16-byte Wireshark Hex + ASCII Dump, AI & MCP Observatory modal, right-click pro context menu, drag-and-drop HAR import, resizable left rail, Bottom/Right inspector dock toggle, and Obsidian Dark + Lab Light themes.
