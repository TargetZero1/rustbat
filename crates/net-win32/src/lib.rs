//! Quarantined OS integration layer (Windows Win32 FFI + non-Windows fallbacks).
//!
//! This is the ONLY crate in the Rustbat workspace permitted to call `unsafe` Win32 FFI.
//! Every public API is safe, RAII-managed, and requires ZERO admin UAC elevation:
//! - CurrentUser Root CA store (`CertOpenStore` + `CertAddEncodedCertificateToStore`)
//! - WinINet system proxy toggle (`HKCU\...\Internet Settings` + `InternetSetOptionW`)
//! - Crash-proof `proxy_sentinel.json` snapshot + out-of-process Dead-Man's-Switch watchdog
//! - Non-admin loopback PID -> process name attribution (`GetExtendedTcpTable`)
//! - Pre-configured Proxied Terminal launcher (PowerShell with CA + proxy env vars)

use proxy_model::ProcessInfo;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OsNetError {
    #[error("Win32 API `{api}` failed (code {code:#x})")]
    Win32 { api: &'static str, code: u32 },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemProxySnapshot {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxySentinel {
    pub owner_pid: u32,
    pub port: u16,
    pub previous: SystemProxySnapshot,
}

pub fn default_sentinel_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Rustbat")
        .join("proxy_sentinel.json")
}

/// If a previous run crashed while system proxy was enabled, restore the prior settings cleanly.
pub fn recover_stale_sentinel(sentinel_path: &Path) -> Result<bool, OsNetError> {
    if !sentinel_path.exists() {
        return Ok(false);
    }
    let raw = std::fs::read_to_string(sentinel_path)?;
    let sentinel: ProxySentinel = serde_json::from_str(&raw)?;
    if is_process_alive(sentinel.owner_pid) {
        return Ok(false);
    }
    apply_system_proxy_snapshot(&sentinel.previous)?;
    let _ = std::fs::remove_file(sentinel_path);
    Ok(true)
}

/// Enable system proxy pointing to `127.0.0.1:<port>` and write a crash-recovery sentinel first.
pub fn enable_system_proxy(port: u16, sentinel_path: &Path) -> Result<ProxySentinel, OsNetError> {
    if let Some(parent) = sentinel_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Preserve original snapshot if a sentinel already exists from an earlier toggle.
    let previous = if sentinel_path.exists() {
        serde_json::from_str::<ProxySentinel>(&std::fs::read_to_string(sentinel_path)?)
            .map(|s| s.previous)
            .unwrap_or_else(|_| read_system_proxy_snapshot().unwrap_or_default())
    } else {
        read_system_proxy_snapshot()?
    };

    let sentinel = ProxySentinel {
        owner_pid: std::process::id(),
        port,
        previous,
    };
    let tmp = sentinel_path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&sentinel)?)?;
    std::fs::rename(&tmp, sentinel_path)?;

    let desired = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: Some(format!("127.0.0.1:{port}")),
        proxy_override: Some("<local>;localhost;127.0.0.1".into()),
    };
    apply_system_proxy_snapshot(&desired)?;
    Ok(sentinel)
}

/// Restore previous system proxy settings from `sentinel_path` (or disable proxy if none).
pub fn disable_system_proxy(sentinel_path: &Path) -> Result<(), OsNetError> {
    if sentinel_path.exists() {
        let raw = std::fs::read_to_string(sentinel_path)?;
        if let Ok(sentinel) = serde_json::from_str::<ProxySentinel>(&raw) {
            apply_system_proxy_snapshot(&sentinel.previous)?;
        } else {
            apply_system_proxy_snapshot(&SystemProxySnapshot::default())?;
        }
        let _ = std::fs::remove_file(sentinel_path);
    } else {
        let mut cur = read_system_proxy_snapshot().unwrap_or_default();
        cur.proxy_enable = 0;
        apply_system_proxy_snapshot(&cur)?;
    }
    Ok(())
}

/// Spawn an out-of-process watchdog using our own executable (`--watchdog-pid <pid> --sentinel <path>`).
/// Even if the main process is hard-killed (`taskkill /F`), the watchdog unblocks on process exit
/// and restores the Windows system proxy immediately.
pub fn spawn_watchdog(exe_path: &Path, sentinel_path: &Path) -> Result<(), OsNetError> {
    let mut cmd = std::process::Command::new(exe_path);
    cmd.arg("--watchdog-pid")
        .arg(std::process::id().to_string())
        .arg("--sentinel")
        .arg(sentinel_path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()?;
    Ok(())
}

/// Launch a fresh interactive terminal pre-wired with proxy + CA env vars for Node.js, Python, curl, etc.
pub fn launch_proxied_terminal(port: u16, ca_pem_path: &Path) -> Result<(), OsNetError> {
    let proxy_url = format!("http://127.0.0.1:{port}");
    let ca_str = ca_pem_path.display().to_string();

    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args([
            "-NoExit",
            "-Command",
            &format!(
                "$Host.UI.RawUI.WindowTitle = 'Rustbat Proxied Terminal (127.0.0.1:{port})'; \
                 Write-Host 'Rustbat proxy active on {proxy_url} (CA: {ca_str})' -ForegroundColor Cyan"
            ),
        ])
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("NODE_EXTRA_CA_CERTS", &ca_str)
        .env("NODE_USE_ENV_PROXY", "1")
        .env("SSL_CERT_FILE", &ca_str)
        .env("REQUESTS_CA_BUNDLE", &ca_str)
        .env("CURL_CA_BUNDLE", &ca_str);
        cmd.spawn()?;
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (proxy_url, ca_str);
        Err(OsNetError::Unsupported("launch_proxied_terminal"))
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::Security::Cryptography::{
        CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_STORE_ADD_REPLACE_EXISTING,
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER, CertAddEncodedCertificateToStore,
        CertCloseStore, CertDeleteCertificateFromStore, CertEnumCertificatesInStore, CertOpenStore,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, RegCloseKey,
        RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
        WaitForSingleObject,
    };
    const STILL_ACTIVE_CODE: u32 = 259;
    use windows::core::{PCWSTR, PWSTR};

    const INET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    pub fn read_system_proxy_snapshot() -> Result<SystemProxySnapshot, OsNetError> {
        let mut hkey = HKEY::default();
        let sub = wide(INET_SETTINGS_KEY);
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if status.is_err() {
            return Err(OsNetError::Win32 {
                api: "RegOpenKeyExW",
                code: status.0,
            });
        }
        let _guard = RegKeyGuard(hkey);

        let proxy_enable = query_reg_dword(hkey, "ProxyEnable").unwrap_or(0);
        let proxy_server = query_reg_sz(hkey, "ProxyServer");
        let proxy_override = query_reg_sz(hkey, "ProxyOverride");

        Ok(SystemProxySnapshot {
            proxy_enable,
            proxy_server,
            proxy_override,
        })
    }

    pub fn apply_system_proxy_snapshot(snap: &SystemProxySnapshot) -> Result<(), OsNetError> {
        let mut hkey = HKEY::default();
        let sub = wide(INET_SETTINGS_KEY);
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(sub.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if status.is_err() {
            return Err(OsNetError::Win32 {
                api: "RegOpenKeyExW(WRITE)",
                code: status.0,
            });
        }
        let _guard = RegKeyGuard(hkey);

        set_reg_dword(hkey, "ProxyEnable", snap.proxy_enable)?;
        match &snap.proxy_server {
            Some(v) => set_reg_sz(hkey, "ProxyServer", v)?,
            None => delete_reg_value(hkey, "ProxyServer"),
        }
        match &snap.proxy_override {
            Some(v) => set_reg_sz(hkey, "ProxyOverride", v)?,
            None => delete_reg_value(hkey, "ProxyOverride"),
        }

        // Notify WinINet so browsers & desktop apps pick up the change immediately.
        unsafe {
            let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
            let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
        }
        Ok(())
    }

    fn query_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wname = wide(name);
        let mut val: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                None,
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut size),
            )
        };
        status.is_ok().then_some(val)
    }

    fn query_reg_sz(hkey: HKEY, name: &str) -> Option<String> {
        let wname = wide(name);
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                None,
                None,
                Some(&mut size),
            )
        };
        if status.is_err() || size < 2 {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                None,
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut size),
            )
        };
        if status.is_err() {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    }

    fn set_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), OsNetError> {
        let wname = wide(name);
        let bytes = value.to_le_bytes();
        let status =
            unsafe { RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
        if status.is_err() {
            return Err(OsNetError::Win32 {
                api: "RegSetValueExW(DWORD)",
                code: status.0,
            });
        }
        Ok(())
    }

    fn set_reg_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), OsNetError> {
        let wname = wide(name);
        let wval = wide(value);
        let bytes =
            unsafe { std::slice::from_raw_parts(wval.as_ptr() as *const u8, wval.len() * 2) };
        let status =
            unsafe { RegSetValueExW(hkey, PCWSTR(wname.as_ptr()), 0, REG_SZ, Some(bytes)) };
        if status.is_err() {
            return Err(OsNetError::Win32 {
                api: "RegSetValueExW(SZ)",
                code: status.0,
            });
        }
        Ok(())
    }

    fn delete_reg_value(hkey: HKEY, name: &str) {
        let wname = wide(name);
        unsafe {
            let _ = RegDeleteValueW(hkey, PCWSTR(wname.as_ptr()));
        }
    }

    /// Install DER-encoded Root CA into the CurrentUser ROOT store (zero UAC elevation).
    /// Windows displays a one-time interactive confirmation dialog to the user.
    pub fn install_root_ca_current_user(ca_der: &[u8]) -> Result<(), OsNetError> {
        let store_name = wide("ROOT");
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
                Some(store_name.as_ptr() as *const core::ffi::c_void),
            )
        }
        .map_err(|_| OsNetError::Win32 {
            api: "CertOpenStore",
            code: unsafe { GetLastError().0 },
        })?;

        let add_res = unsafe {
            CertAddEncodedCertificateToStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                ca_der,
                CERT_STORE_ADD_REPLACE_EXISTING,
                None,
            )
        };
        unsafe {
            let _ = CertCloseStore(store, 0);
        }
        add_res.map_err(|_| OsNetError::Win32 {
            api: "CertAddEncodedCertificateToStore",
            code: unsafe { GetLastError().0 },
        })
    }

    /// Check whether a certificate matching `ca_der` is already trusted in CurrentUser ROOT.
    pub fn is_root_ca_installed(ca_der: &[u8]) -> Result<bool, OsNetError> {
        let store_name = wide("ROOT");
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
                Some(store_name.as_ptr() as *const core::ffi::c_void),
            )
        }
        .map_err(|_| OsNetError::Win32 {
            api: "CertOpenStore",
            code: unsafe { GetLastError().0 },
        })?;

        let mut found = false;
        let mut prev = std::ptr::null();
        loop {
            let cur = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
            if cur.is_null() {
                break;
            }
            let encoded = unsafe {
                std::slice::from_raw_parts((*cur).pbCertEncoded, (*cur).cbCertEncoded as usize)
            };
            if encoded == ca_der {
                found = true;
                // Free enumerator context cleanly on early exit by continuing or closing store.
            }
            prev = cur;
        }
        unsafe {
            let _ = CertCloseStore(store, 0);
        }
        Ok(found)
    }

    /// Remove our Root CA from CurrentUser ROOT store.
    pub fn uninstall_root_ca_current_user(ca_der: &[u8]) -> Result<bool, OsNetError> {
        let store_name = wide("ROOT");
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
                Some(store_name.as_ptr() as *const core::ffi::c_void),
            )
        }
        .map_err(|_| OsNetError::Win32 {
            api: "CertOpenStore",
            code: unsafe { GetLastError().0 },
        })?;

        let mut removed = false;
        let mut prev = std::ptr::null();
        loop {
            let cur = unsafe { CertEnumCertificatesInStore(store, Some(prev)) };
            if cur.is_null() {
                break;
            }
            let encoded = unsafe {
                std::slice::from_raw_parts((*cur).pbCertEncoded, (*cur).cbCertEncoded as usize)
            };
            if encoded == ca_der {
                let _ = unsafe { CertDeleteCertificateFromStore(cur) };
                removed = true;
                break;
            }
            prev = cur;
        }
        unsafe {
            let _ = CertCloseStore(store, 0);
        }
        Ok(removed)
    }

    pub fn is_process_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
        else {
            return false;
        };
        let _guard = HandleGuard(handle);
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) }.is_ok();
        ok && code == STILL_ACTIVE_CODE
    }

    /// Block until `pid` terminates, then restore proxy settings from `sentinel_path`.
    pub fn run_watchdog_until_exit(pid: u32, sentinel_path: &Path) -> Result<(), OsNetError> {
        if let Ok(handle) = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
            let _guard = HandleGuard(handle);
            unsafe {
                let _ = WaitForSingleObject(handle, INFINITE);
            }
        }
        // Only restore if the sentinel still belongs to this PID (normal shutdown deletes it).
        if sentinel_path.exists()
            && let Ok(raw) = std::fs::read_to_string(sentinel_path)
            && let Ok(s) = serde_json::from_str::<ProxySentinel>(&raw)
            && s.owner_pid == pid
        {
            let _ = disable_system_proxy(sentinel_path);
        }
        Ok(())
    }

    /// Resolve the local client process owning an ephemeral loopback TCP port (zero admin required).
    pub fn resolve_loopback_process(client_port: u16, is_ipv6: bool) -> Option<ProcessInfo> {
        let pid = find_pid_by_local_port(client_port, is_ipv6)?;
        if pid == 0 {
            return None;
        }
        let exe_path = query_process_image(pid);
        let name = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("PID {pid}"));
        Some(ProcessInfo {
            pid,
            name,
            exe_path,
        })
    }

    fn find_pid_by_local_port(port: u16, is_ipv6: bool) -> Option<u32> {
        let af = if is_ipv6 {
            AF_INET6.0 as u32
        } else {
            AF_INET.0 as u32
        };
        let mut size: u32 = 0;
        let first =
            unsafe { GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) };
        if first != ERROR_INSUFFICIENT_BUFFER.0 && first != 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 64];
        let mut actual_size = buf.len() as u32;
        let second = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                &mut actual_size,
                false,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if second != 0 {
            return None;
        }

        if is_ipv6 {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if local_port == port {
                    return Some(row.dwOwningPid);
                }
            }
        } else {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
                if local_port == port {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn query_process_image(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = HandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .ok()?;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn read_system_proxy_snapshot() -> Result<SystemProxySnapshot, OsNetError> {
        Ok(SystemProxySnapshot::default())
    }
    pub fn apply_system_proxy_snapshot(_snap: &SystemProxySnapshot) -> Result<(), OsNetError> {
        Err(OsNetError::Unsupported("WinINet proxy"))
    }
    pub fn install_root_ca_current_user(_ca_der: &[u8]) -> Result<(), OsNetError> {
        Err(OsNetError::Unsupported("Windows Root CA store"))
    }
    pub fn is_root_ca_installed(_ca_der: &[u8]) -> Result<bool, OsNetError> {
        Ok(false)
    }
    pub fn uninstall_root_ca_current_user(_ca_der: &[u8]) -> Result<bool, OsNetError> {
        Ok(false)
    }
    pub fn is_process_alive(_pid: u32) -> bool {
        false
    }
    pub fn run_watchdog_until_exit(_pid: u32, _sentinel_path: &Path) -> Result<(), OsNetError> {
        Ok(())
    }
    pub fn resolve_loopback_process(_client_port: u16, _is_ipv6: bool) -> Option<ProcessInfo> {
        None
    }
}

pub use imp::{
    apply_system_proxy_snapshot, install_root_ca_current_user, is_process_alive,
    is_root_ca_installed, read_system_proxy_snapshot, resolve_loopback_process,
    run_watchdog_until_exit, uninstall_root_ca_current_user,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_current_process_on_loopback_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let client_port = client.local_addr().unwrap().port();
        let _server = listener.accept().unwrap();

        #[cfg(windows)]
        {
            let info = resolve_loopback_process(client_port, false).expect("should resolve PID");
            assert_eq!(info.pid, std::process::id());
            assert!(!info.name.is_empty());
        }
        let _ = client_port;
    }
}
