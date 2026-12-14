# Security Policy

## Local-Only & Zero-Trust Design
- Rustbat binds strictly to `127.0.0.1` by default and never phones home or sends telemetry.
- Root CA private keys are generated locally per machine (`%LOCALAPPDATA%\Rustbat\ca\rustbat-root-ca-key.pem`) and never shipped in binaries.
- `apps/cli` MCP responses scrub sensitive headers and tokens deterministically by default (`[REDACTED len=N fp=xxxxxx]`) and enforce a 4 MiB JSON-RPC line cap.
- 7 of 8 Rust crates enforce `#![forbid(unsafe_code)]`; Win32 FFI is quarantined inside `crates/net-win32`.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `TargetZero1/rustbat` rather than opening a public issue.
