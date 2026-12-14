# Changelog

## 0.1.0

### Added
- Pure-Rust MITM HTTP/1.1, HTTP/2, TLS, WebSocket, and zero-buffer SSE proxy engine (`proxy-core`, `proxy-ca`).
- Zero-UAC Windows CurrentUser Root CA management, WinINet proxy toggle, crash-proof sentinel + Dead-Man's-Switch watchdog, and non-admin PID process attribution (`net-win32`).
- AI/LLM & MCP stream coalescer (OpenAI Chat & Responses, Anthropic Messages, Google Gemini, MCP JSON-RPC) with TTFT, TPS, cached/reasoning tokens, tool calls, and cost estimation (`proxy-decode`).
- Schema-less gRPC/Protobuf wire decoder, gzip/deflate/brotli/zstd decompression, HAR 1.2 + cURL/fetch/httpx/reqwest exporters, and structural flow diff.
- SQLite WAL + FTS5 full-text search with automatic zstd disk spill for bodies >= 64 KiB (`proxy-store`).
- Standalone `rustbat` CLI and hardened 14-tool stdio JSON-RPC 2.0 MCP server with deterministic secret redaction by default.
- Tauri 2.13 + React 19 + CodeMirror 6 (folding JSON + MergeView Diff) + TanStack Virtual Desktop Studio with dual Obsidian Dark & Lab Light themes, live Breakpoints, Mock/Map Local, Map Remote, and 1-click Proxied Terminal.
