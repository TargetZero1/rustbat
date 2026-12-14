# Contributing to Rustbat

## Guidelines
- Keep `#![forbid(unsafe_code)]` on all crates except `crates/net-win32`.
- Keep zero marketing/promotional copy inside the desktop app UI chrome.
- Never include third-party trademarks in crate names, binary names, or UI branding.
- Run before submitting a PR:
  ```powershell
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  npm --prefix apps/desktop/ui run build
  ```
