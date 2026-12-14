#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

fn main() {
    // Support self-contained Dead-Man's-Switch watchdog mode even when run as Rustbat-Portable.exe.
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == "--watchdog-pid")
        && let Some(pid) = args.get(pos + 1).and_then(|s| s.parse::<u32>().ok())
    {
        let sentinel = args
            .iter()
            .position(|a| a == "--sentinel")
            .and_then(|i| args.get(i + 1))
            .map(PathBuf::from)
            .unwrap_or_else(net_win32::default_sentinel_path);
        let _ = net_win32::run_watchdog_until_exit(pid, &sentinel);
        return;
    }

    rustbat_desktop_lib::run();
}
