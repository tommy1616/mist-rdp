//! Local loopback AI background automation API & CLI for standard RDP sessions.
//!
//! Security & isolation guarantees:
//! - Binds strictly to `127.0.0.1` with constant-time Bearer token authentication on every route.
//! - Token/runtime metadata, TOFU known-hosts, and audit logs are written with current-user-only
//!   permissions (Windows explicit user-SID + SYSTEM DACL; Unix `0600`).
//! - Automation sessions are strictly isolated from manual GUI tabs (`auto-*` registry only) and
//!   default to zero redirection (no clipboard, no shared drives, no audio, 100% scale).
//! - TLS certificates use silent TOFU pinning (SHA-256) verified *before* credentials leave the wire;
//!   fingerprint changes abort with `cert_fingerprint_mismatch`.
//! - Passwords and `is_secret: true` keyboard text are zeroized in memory and never written to logs.

use crate::rdp::{
    build_mouse_fastpath_event, CaptureRegion, ConnectParams, FrameSnapshot, RdpManager,
    RegionHash, SessionLifecycleEvent,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::{oneshot, Notify};
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::Zeroize;

pub const API_VERSION: &str = "1";
pub const SETTINGS_FILE_NAME: &str = "automation-settings.json";
pub const RUNTIME_FILE_NAME: &str = "automation-api.json";
pub const KNOWN_HOSTS_FILE_NAME: &str = "automation-known-hosts.json";
pub const AUDIT_LOG_FILE_NAME: &str = "automation-audit.jsonl";
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_AUDIT_LOG_BYTES: u64 = 5 * 1024 * 1024;

// ============================================================================
// Security helpers: constant-time compare, random token, user-only file ACL
// ============================================================================

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    // Civil date from Unix days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Restrict a file so only the current user account (and SYSTEM on Windows) can read or write it.
pub fn restrict_file_to_current_user(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL,
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                bail!("OpenProcessToken 失敗");
            }
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                bail!("GetTokenInformation(TokenUser) 長度為 0");
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                bail!("GetTokenInformation(TokenUser) 失敗");
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_w: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_w) == 0 || sid_w.is_null() {
                bail!("ConvertSidToStringSidW 失敗");
            }
            let mut sid_len = 0usize;
            while *sid_w.add(sid_len) != 0 {
                sid_len += 1;
            }
            let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, sid_len));
            LocalFree(sid_w as *mut c_void);

            // Protected DACL: remove inherited permissions and grant Full Access only to current user + SYSTEM.
            let sddl = format!("D:P(A;;FA;;;{sid_str})(A;;FA;;;SY)");
            let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW 失敗");
            }

            let mut dacl_present = 0i32;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted = 0i32;
            let got_dacl =
                GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);
            if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
                LocalFree(sd);
                bail!("GetSecurityDescriptorDacl 失敗");
            }

            let mut path_w: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let rc = SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            LocalFree(sd);
            if rc != ERROR_SUCCESS {
                bail!("SetNamedSecurityInfoW 失敗（錯誤碼 {rc}）");
            }
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("設定檔案權限 0600 失敗：{}", path.display()))?;
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Write bytes atomically with current-user-only permissions applied *before* any secret bytes
/// hit disk, preventing TOCTOU exposure on both Windows and Unix. Also rejects existing symlinks
/// or directories at `path`.
fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow!("目標檔案路徑無效：{}", path.display()))?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            bail!("拒絕覆寫符號連結或目錄：{}", path.display());
        }
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("建立目錄失敗：{}", parent.display()))?;
    }
    let tmp = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4().simple()));

    let write_res: Result<()> = (|| {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("建立暫存檔失敗：{}", tmp.display()))?
        };
        #[cfg(not(unix))]
        let mut file = {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .with_context(|| format!("建立暫存檔失敗：{}", tmp.display()))?;
            // Lock DACL on the empty file *before* writing any sensitive bytes.
            restrict_file_to_current_user(&tmp)?;
            f
        };
        file.write_all(bytes)
            .with_context(|| format!("寫入暫存檔失敗：{}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("同步暫存檔失敗：{}", tmp.display()))?;
        drop(file);

        #[cfg(windows)]
        {
            use windows_sys::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let src_w: Vec<u16> = tmp
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let dst_w: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let ok = unsafe {
                MoveFileExW(
                    src_w.as_ptr(),
                    dst_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok == 0 {
                bail!("替換目標檔失敗：{}", path.display());
            }
        }
        #[cfg(not(windows))]
        {
            std::fs::rename(&tmp, path)
                .with_context(|| format!("替換目標檔失敗：{}", path.display()))?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_res
}

fn write_private_text(path: &Path, text: &str) -> Result<()> {
    write_private_bytes(path, text.as_bytes())
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("無效的 URL 編碼");
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .context("無效的 URL 編碼字元")?;
            let val = u8::from_str_radix(hex, 16).context("無效的 URL 十六進位編碼")?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("URL 路徑非有效 UTF-8")
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Default directory for MistRDP automation state/runtime files (matches Tauri app_data_dir on Windows/macOS).
pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("APPDATA") {
            return PathBuf::from(base).join("pw.shxj.mistrdp");
        }
        if let Some(base) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(base).join("pw.shxj.mistrdp");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("pw.shxj.mistrdp");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("pw.shxj.mistrdp");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("pw.shxj.mistrdp");
        }
    }
    std::env::temp_dir().join("pw.shxj.mistrdp")
}

// ============================================================================
// Preferences, Runtime Metadata, TOFU Known Hosts, Audit Log
// ============================================================================

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct AutomationPrefs {
    pub enabled: bool,
    pub port: u16,
    pub token: String,
}

impl Default for AutomationPrefs {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 0,
            token: String::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AutomationRuntimeInfo {
    pub api_version: String,
    pub url: String,
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub mode: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AutomationStatusDto {
    pub enabled: bool,
    pub running: bool,
    pub api_version: String,
    pub url: Option<String>,
    pub port: u16,
    pub token_file: String,
    pub audit_log_file: String,
    pub known_hosts_file: String,
    pub active_sessions: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct KnownHostEntry {
    fingerprint: String,
    first_seen: String,
    last_seen: String,
}

#[derive(Clone)]
pub struct KnownHostsStore {
    path: PathBuf,
    entries: Arc<Mutex<HashMap<String, KnownHostEntry>>>,
}

impl KnownHostsStore {
    pub fn load(path: PathBuf) -> Self {
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, KnownHostEntry>>(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Arc::new(Mutex::new(entries)),
        }
    }

    pub fn host_key(host: &str, port: u16) -> String {
        let trimmed = host.trim().to_ascii_lowercase();
        let bare = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&trimmed);
        if bare.contains(':') {
            format!("[{bare}]:{port}")
        } else {
            format!("{bare}:{port}")
        }
    }

    /// Trust On First Use (TOFU) verification. Never overwrites a mismatched fingerprint.
    pub fn verify_or_trust(
        &self,
        host: &str,
        port: u16,
        actual_fingerprint: &str,
        expected_fingerprint: Option<&str>,
    ) -> std::result::Result<(), String> {
        let actual = actual_fingerprint.trim().to_ascii_lowercase();
        if let Some(expected_raw) = expected_fingerprint.filter(|s| !s.trim().is_empty()) {
            let expected = expected_raw.trim().to_ascii_lowercase();
            if actual != expected {
                return Err(format!(
                    "遠端憑證指紋與指定值不符（預期 {expected}，實際 {actual}）"
                ));
            }
            return Ok(());
        }

        let key = Self::host_key(host, port);
        let now = now_iso_utc();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get_mut(&key) {
            if existing.fingerprint.to_ascii_lowercase() != actual {
                return Err(format!(
                    "遠端主機 {key} 的憑證指紋已變更（已記錄 {}，實際 {actual}），已拒絕連線",
                    existing.fingerprint
                ));
            }
            existing.last_seen = now;
        } else {
            map.insert(
                key,
                KnownHostEntry {
                    fingerprint: actual,
                    first_seen: now.clone(),
                    last_seen: now,
                },
            );
        }

        if let Ok(mut text) = serde_json::to_string_pretty(&*map) {
            text.push('\n');
            if let Err(e) = write_private_text(&self.path, &text) {
                warn!(error = %e, path = %self.path.display(), "Failed saving automation known hosts");
            }
        }
        Ok(())
    }

    pub fn remove(&self, host_port: &str) -> Result<bool> {
        let normalized = host_port.trim().to_ascii_lowercase();
        let alt_key = if let Some((h, p_str)) = normalized.rsplit_once(':') {
            p_str.parse::<u16>().ok().map(|p| Self::host_key(h, p))
        } else {
            None
        };
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let removed = map.remove(&normalized).is_some()
            || alt_key.as_deref().is_some_and(|k| map.remove(k).is_some());
        if removed {
            let mut text = serde_json::to_string_pretty(&*map)?;
            text.push('\n');
            write_private_text(&self.path, &text)?;
        }
        Ok(removed)
    }
}

#[derive(Clone)]
pub struct AuditLogger {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
    acl_applied: Arc<std::sync::atomic::AtomicBool>,
}

impl AuditLogger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Arc::new(Mutex::new(())),
            acl_applied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn record(
        &self,
        session_id: Option<&str>,
        action: &str,
        params: serde_json::Value,
        ok: bool,
        error_code: Option<&str>,
        error_message: Option<&str>,
        elapsed_ms: u64,
    ) {
        let entry = serde_json::json!({
            "ts": now_iso_utc(),
            "session_id": session_id,
            "action": action,
            "params": params,
            "ok": ok,
            "error_code": error_code,
            "error_message": error_message,
            "elapsed_ms": elapsed_ms,
        });
        let Ok(line) = serde_json::to_string(&entry) else {
            return;
        };
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return;
            }
            if meta.len() >= MAX_AUDIT_LOG_BYTES {
                let bak = self.path.with_extension("jsonl.old");
                let _ = std::fs::remove_file(&bak);
                let _ = std::fs::rename(&self.path, &bak);
                self.acl_applied.store(false, Ordering::Release);
            }
        }
        #[cfg(unix)]
        let open_res = {
            use std::os::unix::fs::OpenOptionsExt;
            let res = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.path);
            if res.is_ok() && !self.acl_applied.swap(true, Ordering::AcqRel) {
                let _ = restrict_file_to_current_user(&self.path);
            }
            res
        };
        #[cfg(not(unix))]
        let open_res = {
            if !self.path.exists() {
                if std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&self.path)
                    .is_ok()
                {
                    if restrict_file_to_current_user(&self.path).is_ok() {
                        self.acl_applied.store(true, Ordering::Release);
                    }
                }
            } else if !self.acl_applied.load(Ordering::Acquire)
                && restrict_file_to_current_user(&self.path).is_ok()
            {
                self.acl_applied.store(true, Ordering::Release);
            }
            std::fs::OpenOptions::new().append(true).open(&self.path)
        };
        if let Ok(mut file) = open_res {
            let _ = writeln!(file, "{line}");
        }
    }
}

// ============================================================================
// Password resolution (password_file / Windows Credential Manager / body)
// ============================================================================

pub struct ResolvedSecret {
    pub username: Option<String>,
    pub password: String,
    pub source: &'static str,
}

impl Drop for ResolvedSecret {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn read_password_file(path: &Path) -> Result<String> {
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("無法讀取密碼檔：{}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("拒絕從符號連結或非一般檔案讀取密碼");
    }
    if meta.len() > 64 * 1024 {
        bail!("密碼檔超過大小上限");
    }
    let mut raw = std::fs::read_to_string(path)
        .with_context(|| format!("讀取密碼檔失敗：{}", path.display()))?;
    let trimmed = raw
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    raw.zeroize();
    if trimmed.is_empty() {
        bail!("密碼檔內容為空");
    }
    Ok(trimmed)
}

#[cfg(windows)]
fn read_windows_credential(target: &str) -> Result<(Option<String>, String)> {
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe {
        if CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) == 0
            || cred_ptr.is_null()
        {
            bail!("在 Windows 認證管理員找不到目標：{target}");
        }
        let cred = &*cred_ptr;
        let user = if !cred.UserName.is_null() {
            let mut len = 0usize;
            while *cred.UserName.add(len) != 0 {
                len += 1;
            }
            if len > 0 {
                Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                    cred.UserName,
                    len,
                )))
            } else {
                None
            }
        } else {
            None
        };

        let blob_len = cred.CredentialBlobSize as usize;
        let pwd = if cred.CredentialBlob.is_null() || blob_len == 0 {
            String::new()
        } else {
            let bytes = std::slice::from_raw_parts(cred.CredentialBlob, blob_len);
            // Windows Credential Manager stores Generic Credential secrets as UTF-16LE by convention;
            // fall back to UTF-8 for tools that write raw UTF-8 bytes.
            let decoded = if blob_len % 2 == 0 {
                let mut u16s: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                while u16s.last() == Some(&0) {
                    u16s.pop();
                }
                let looks_utf16 = u16s.iter().all(|&c| c != 0 && (c < 0xD800 || c > 0xDFFF))
                    && bytes.iter().skip(1).step_by(2).any(|&hi| hi == 0);
                let out = if looks_utf16 {
                    String::from_utf16_lossy(&u16s)
                } else {
                    let mut raw_vec = bytes.to_vec();
                    let s = match String::from_utf8(raw_vec.clone()) {
                        Ok(valid) => valid,
                        Err(_) => String::from_utf16_lossy(&u16s),
                    };
                    raw_vec.zeroize();
                    s
                };
                u16s.zeroize();
                out
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            };
            decoded.trim_end_matches('\0').to_string()
        };

        CredFree(cred_ptr as *const _);
        if pwd.is_empty() {
            bail!("Windows 認證管理員目標 {target} 沒有密碼內容");
        }
        Ok((user, pwd))
    }
}

#[cfg(not(windows))]
fn read_windows_credential(target: &str) -> Result<(Option<String>, String)> {
    let entry = keyring::Entry::new(target, "MistRDP")
        .with_context(|| format!("無法開啟系統鑰匙圈目標：{target}"))?;
    let pwd = entry
        .get_password()
        .with_context(|| format!("找不到系統鑰匙圈認證：{target}"))?;
    Ok((None, pwd))
}

fn resolve_secret(
    password_file: Option<&str>,
    credential_target: Option<&str>,
    password_inline: Option<&str>,
) -> Result<ResolvedSecret> {
    if let Some(path) = password_file.map(str::trim).filter(|s| !s.is_empty()) {
        let pwd = read_password_file(Path::new(path))?;
        return Ok(ResolvedSecret {
            username: None,
            password: pwd,
            source: "password_file",
        });
    }
    if let Some(target) = credential_target.map(str::trim).filter(|s| !s.is_empty()) {
        let (user, pwd) = read_windows_credential(target)?;
        return Ok(ResolvedSecret {
            username: user,
            password: pwd,
            source: "credential_manager",
        });
    }
    if let Some(pwd) = password_inline.filter(|s| !s.is_empty()) {
        return Ok(ResolvedSecret {
            username: None,
            password: pwd.to_string(),
            source: "request_body",
        });
    }
    bail!("缺少密碼來源，請提供 password_file 或 credential_target")
}

// ============================================================================
// PNG Encoding & AT Set-1 Keyboard Scancode Mapping
// ============================================================================

pub fn encode_rgba_png(rgba: &[u8], width: u16, height: u16) -> Result<Vec<u8>> {
    let expected = width as usize * height as usize * 4;
    if width == 0 || height == 0 || rgba.len() < expected {
        bail!("無效的截圖尺寸或緩衝區 ({width}x{}, len={})", height, rgba.len());
    }
    let mut buf = Vec::with_capacity(expected / 4 + 1024);
    {
        let mut encoder = png::Encoder::new(&mut buf, u32::from(width), u32::from(height));
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().context("建立 PNG 檔頭失敗")?;
        writer
            .write_image_data(&rgba[..expected])
            .context("編碼 PNG 像素失敗")?;
    }
    Ok(buf)
}

/// Map a human-readable key name to `(scancode, extended)` in AT Set-1 (MS-RDPBCGR FastPath).
pub fn parse_key_scancode(raw: &str) -> Option<(u8, bool)> {
    if raw == " " {
        return Some((0x39, false));
    }
    let key = raw.trim().to_ascii_lowercase();
    let pair = match key.as_str() {
        "esc" | "escape" => (0x01, false),
        "1" => (0x02, false),
        "2" => (0x03, false),
        "3" => (0x04, false),
        "4" => (0x05, false),
        "5" => (0x06, false),
        "6" => (0x07, false),
        "7" => (0x08, false),
        "8" => (0x09, false),
        "9" => (0x0A, false),
        "0" => (0x0B, false),
        "-" | "minus" => (0x0C, false),
        "=" | "equal" | "equals" => (0x0D, false),
        "backspace" | "bs" => (0x0E, false),
        "tab" => (0x0F, false),
        "q" => (0x10, false),
        "w" => (0x11, false),
        "e" => (0x12, false),
        "r" => (0x13, false),
        "t" => (0x14, false),
        "y" => (0x15, false),
        "u" => (0x16, false),
        "i" => (0x17, false),
        "o" => (0x18, false),
        "p" => (0x19, false),
        "[" | "bracketleft" => (0x1A, false),
        "]" | "bracketright" => (0x1B, false),
        "enter" | "return" => (0x1C, false),
        "ctrl" | "control" | "lctrl" | "leftctrl" => (0x1D, false),
        "rctrl" | "rightctrl" => (0x1D, true),
        "a" => (0x1E, false),
        "s" => (0x1F, false),
        "d" => (0x20, false),
        "f" => (0x21, false),
        "g" => (0x22, false),
        "h" => (0x23, false),
        "j" => (0x24, false),
        "k" => (0x25, false),
        "l" => (0x26, false),
        ";" | "semicolon" => (0x27, false),
        "'" | "quote" => (0x28, false),
        "`" | "backquote" | "grave" => (0x29, false),
        "shift" | "lshift" | "leftshift" => (0x2A, false),
        "\\" | "backslash" => (0x2B, false),
        "z" => (0x2C, false),
        "x" => (0x2D, false),
        "c" => (0x2E, false),
        "v" => (0x2F, false),
        "b" => (0x30, false),
        "n" => (0x31, false),
        "m" => (0x32, false),
        "," | "comma" => (0x33, false),
        "." | "period" => (0x34, false),
        "/" | "slash" => (0x35, false),
        "rshift" | "rightshift" => (0x36, false),
        "alt" | "lalt" | "leftalt" | "menu" => (0x38, false),
        "ralt" | "rightalt" | "altgr" => (0x38, true),
        "space" | " " => (0x39, false),
        "capslock" | "caps" => (0x3A, false),
        "f1" => (0x3B, false),
        "f2" => (0x3C, false),
        "f3" => (0x3D, false),
        "f4" => (0x3E, false),
        "f5" => (0x3F, false),
        "f6" => (0x40, false),
        "f7" => (0x41, false),
        "f8" => (0x42, false),
        "f9" => (0x43, false),
        "f10" => (0x44, false),
        "numlock" => (0x45, false),
        "scrolllock" => (0x46, false),
        "f11" => (0x57, false),
        "f12" => (0x58, false),
        "printscreen" | "prtsc" | "snapshot" => (0x37, true),
        "home" => (0x47, true),
        "up" | "arrowup" => (0x48, true),
        "pageup" | "pgup" => (0x49, true),
        "left" | "arrowleft" => (0x4B, true),
        "right" | "arrowright" => (0x4D, true),
        "end" => (0x4F, true),
        "down" | "arrowdown" => (0x50, true),
        "pagedown" | "pgdn" => (0x51, true),
        "insert" | "ins" => (0x52, true),
        "delete" | "del" => (0x53, true),
        "win" | "lwin" | "leftwin" | "super" | "meta" | "cmd" => (0x5B, true),
        "rwin" | "rightwin" => (0x5C, true),
        "apps" | "contextmenu" => (0x5D, true),
        _ => return None,
    };
    Some(pair)
}

pub fn build_combo_events(keys: &[String]) -> Result<Vec<FastPathInputEvent>> {
    if keys.is_empty() {
        bail!("keys 不可為空");
    }
    let mut parsed = Vec::with_capacity(keys.len());
    for k in keys {
        let Some(sc) = parse_key_scancode(k) else {
            bail!("不支援的按鍵名稱：{k}");
        };
        parsed.push(sc);
    }
    let mut events = Vec::with_capacity(parsed.len() * 2);
    for &(sc, ext) in &parsed {
        let flags = if ext {
            KeyboardFlags::EXTENDED
        } else {
            KeyboardFlags::empty()
        };
        events.push(FastPathInputEvent::KeyboardEvent(flags, sc));
    }
    for &(sc, ext) in parsed.iter().rev() {
        let mut flags = KeyboardFlags::RELEASE;
        if ext {
            flags |= KeyboardFlags::EXTENDED;
        }
        events.push(FastPathInputEvent::KeyboardEvent(flags, sc));
    }
    Ok(events)
}

pub fn build_unicode_text_events(text: &str) -> Vec<FastPathInputEvent> {
    let mut events = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1C));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1C));
            continue;
        }
        if ch == '\n' {
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1C));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1C));
            continue;
        }
        if ch == '\t' {
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x0F));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x0F));
            continue;
        }
        let mut utf16 = [0u16; 2];
        for &mut unit in ch.encode_utf16(&mut utf16) {
            events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::empty(),
                unit,
            ));
            events.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::RELEASE,
                unit,
            ));
        }
    }
    events
}

// ============================================================================
// Isolated Automation Session State & Core Server
// ============================================================================

#[derive(Clone, Debug, Serialize)]
pub struct AutomationSessionSummary {
    pub session_id: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub width: u16,
    pub height: u16,
    pub scale: u32,
    pub state: String,
    pub view_only: bool,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logon_notice: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consent_expires_in_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Clone)]
enum SessionBackend {
    Rdp,
    #[cfg(windows)]
    Ms(Arc<mist_stream::headless_viewer::MsHeadlessSession>),
}

struct SessionRecord {
    summary: AutomationSessionSummary,
    state_notify: Arc<Notify>,
    backend: SessionBackend,
}

struct AutomationCore {
    rdp: RdpManager,
    known_hosts: KnownHostsStore,
    audit: AuditLogger,
    mode: String,
    token: Arc<Mutex<String>>,
    app_locked: Arc<std::sync::atomic::AtomicBool>,
    sessions: Arc<Mutex<HashMap<String, SessionRecord>>>,
}

impl AutomationCore {
    /// Refresh a MistStream session's summary from its live status. RDP records are kept up to
    /// date by the lifecycle observer; returns false for RDP.
    fn refresh_summary(rec: &mut SessionRecord) -> bool {
        match rec.backend {
            SessionBackend::Rdp => false,
            #[cfg(windows)]
            SessionBackend::Ms(ref ms) => {
                let st = ms.status();
                let s = &mut rec.summary;
                s.state = st.state_str().to_string();
                s.view_only = st.view_only;
                s.error_code = st.error_code.clone();
                s.error_message = st.error_message.clone();
                s.consent_expires_in_ms = st.consent_expires_in_ms;
                if st.width > 0 && st.height > 0 {
                    s.width = st.width;
                    s.height = st.height;
                }
                true
            }
        }
    }

    fn list_sessions(&self) -> Vec<AutomationSessionSummary> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = map
            .values_mut()
            .map(|r| {
                Self::refresh_summary(r);
                r.summary.clone()
            })
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }

    fn require_session(&self, sid: &str) -> std::result::Result<AutomationSessionSummary, ApiError> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = map.get_mut(sid).ok_or_else(|| {
            ApiError::not_found("session_not_found", format!("找不到自動化連線：{sid}"))
        })?;
        Self::refresh_summary(rec);
        Ok(rec.summary.clone())
    }

    fn backend_of(&self, sid: &str) -> std::result::Result<SessionBackend, ApiError> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = map.get_mut(sid).ok_or_else(|| {
            ApiError::not_found("session_not_found", format!("找不到自動化連線：{sid}"))
        })?;
        Self::refresh_summary(rec);
        Ok(rec.backend.clone())
    }

    fn require_connected(&self, sid: &str) -> std::result::Result<AutomationSessionSummary, ApiError> {
        let summary = self.require_session(sid)?;
        if summary.state != "connected" {
            return Err(ApiError::conflict(
                "session_not_connected",
                format!("連線目前狀態為 {}，無法操作", summary.state),
            ));
        }
        Ok(summary)
    }

    fn require_connected_writable(
        &self,
        sid: &str,
    ) -> std::result::Result<AutomationSessionSummary, ApiError> {
        let summary = self.require_connected(sid)?;
        if summary.view_only {
            return Err(ApiError::forbidden(
                "view_only",
                "對方僅允許觀看此連線，已拒絕輸入操作",
            ));
        }
        Ok(summary)
    }

    fn frame_tracker_for(
        &self,
        sid: &str,
        backend: &SessionBackend,
    ) -> Option<(Arc<std::sync::atomic::AtomicU64>, Arc<Notify>)> {
        match backend {
            SessionBackend::Rdp => self.rdp.frame_tracker(sid),
            #[cfg(windows)]
            SessionBackend::Ms(ms) => Some(ms.frame_tracker()),
        }
    }

    async fn snapshot_for(
        &self,
        sid: &str,
        backend: &SessionBackend,
        region: Option<CaptureRegion>,
        hide_cursor: bool,
    ) -> Result<FrameSnapshot> {
        match backend {
            SessionBackend::Rdp => self.rdp.snapshot_frame(sid, region, hide_cursor).await,
            #[cfg(windows)]
            SessionBackend::Ms(ms) => {
                let snap = ms.snapshot_frame().await?;
                let (rx, ry, rw, rh, crop) =
                    crate::rdp::extract_region_rgba(&snap.rgba, snap.width, snap.height, region)?;
                let _ = (rx, ry);
                Ok(FrameSnapshot {
                    width: rw,
                    height: rh,
                    full_width: snap.width,
                    full_height: snap.height,
                    frame_seq: snap.frame_seq,
                    rgba: crop,
                })
            }
        }
    }

    async fn hash_for(
        &self,
        sid: &str,
        backend: &SessionBackend,
        region: Option<CaptureRegion>,
    ) -> Result<RegionHash> {
        match backend {
            SessionBackend::Rdp => self.rdp.hash_region(sid, region).await,
            #[cfg(windows)]
            SessionBackend::Ms(ms) => {
                let snap = ms.snapshot_frame().await?;
                let (width, height, hash) =
                    crate::rdp::hash_region_rgba(&snap.rgba, snap.width, snap.height, region)?;
                Ok(RegionHash {
                    width,
                    height,
                    frame_seq: snap.frame_seq,
                    hash,
                })
            }
        }
    }

    fn disconnect_all(&self) {
        let records: Vec<(String, SessionBackend)> = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().map(|(k, r)| (k, r.backend)).collect()
        };
        for (id, backend) in records {
            match backend {
                SessionBackend::Rdp => self.rdp.disconnect(&id),
                #[cfg(windows)]
                SessionBackend::Ms(ms) => ms.shutdown(),
            }
        }
    }
}

struct ApiError {
    status: u16,
    code: String,
    message: String,
    /// Extra seconds for rate-limit style errors (`locked_out`).
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status: 400, code: code.into(), message: message.into(), retry_after_secs: None }
    }
    fn unauthorized(message: impl Into<String>) -> Self {
        Self { status: 401, code: "unauthorized".into(), message: message.into(), retry_after_secs: None }
    }
    fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status: 403, code: code.into(), message: message.into(), retry_after_secs: None }
    }
    fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status: 404, code: code.into(), message: message.into(), retry_after_secs: None }
    }
    fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status: 409, code: code.into(), message: message.into(), retry_after_secs: None }
    }
    fn locked(message: impl Into<String>) -> Self {
        Self { status: 423, code: "app_locked".into(), message: message.into(), retry_after_secs: None }
    }
    fn internal(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { status: 500, code: code.into(), message: message.into(), retry_after_secs: None }
    }
}

// ============================================================================
// HTTP/1.1 Loopback Router (127.0.0.1 only)
// ============================================================================

#[derive(Deserialize)]
struct ConnectRequest {
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    password_file: Option<String>,
    #[serde(default)]
    credential_target: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    width: Option<u16>,
    #[serde(default)]
    height: Option<u16>,
    #[serde(default)]
    scale: Option<u32>,
    #[serde(default)]
    expected_fingerprint: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    clipboard_enabled: Option<bool>,
    #[serde(default)]
    audio_enabled: Option<bool>,
    // MistStream-only fields.
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    direct: Option<String>,
    #[serde(default)]
    relays: Option<Vec<String>>,
    #[serde(default)]
    wait: Option<bool>,
}

impl ConnectRequest {
    /// RDP-only fields that are rejected when `protocol` is `"ms"`.
    fn rdp_only_fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.host.is_some() {
            fields.push("host");
        }
        if self.port.is_some() {
            fields.push("port");
        }
        if self.username.is_some() {
            fields.push("username");
        }
        if self.domain.is_some() {
            fields.push("domain");
        }
        if self.width.is_some() {
            fields.push("width");
        }
        if self.height.is_some() {
            fields.push("height");
        }
        if self.scale.is_some() {
            fields.push("scale");
        }
        if self.expected_fingerprint.is_some() {
            fields.push("expected_fingerprint");
        }
        if self.clipboard_enabled.is_some() {
            fields.push("clipboard_enabled");
        }
        if self.audio_enabled.is_some() {
            fields.push("audio_enabled");
        }
        fields
    }

    /// MistStream-only fields that are rejected when `protocol` is `"rdp"`.
    fn ms_only_fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.device_id.is_some() {
            fields.push("device_id");
        }
        if self.direct.is_some() {
            fields.push("direct");
        }
        if self.relays.is_some() {
            fields.push("relays");
        }
        fields
    }
}

fn default_rdp_port() -> u16 { 3389 }
fn default_width() -> u16 { 1920 }
fn default_height() -> u16 { 1080 }
fn default_scale() -> u32 { 100 }
fn default_connect_timeout_ms() -> u64 { 20_000 }
fn default_true() -> bool { true }
fn default_stable_ms() -> u64 { 400 }
fn default_wait_timeout_ms() -> u64 { 10_000 }
fn default_poll_ms() -> u64 { 80 }

#[derive(Deserialize)]
struct ScreenshotRequest {
    region: Option<CaptureRegion>,
    #[serde(default = "default_true")]
    hide_cursor: bool,
    output_path: Option<String>,
    #[serde(default)]
    return_base64: bool,
}

#[derive(Deserialize)]
struct WaitStableRequest {
    #[serde(default = "default_stable_ms")]
    stable_ms: u64,
    #[serde(default = "default_wait_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_poll_ms")]
    poll_ms: u64,
    region: Option<CaptureRegion>,
}

#[derive(Deserialize)]
struct WaitChangeRequest {
    since_seq: Option<u64>,
    #[serde(default = "default_wait_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_poll_ms")]
    poll_ms: u64,
    region: Option<CaptureRegion>,
}

#[derive(Deserialize)]
struct MouseRequest {
    action: String,
    x: u16,
    y: u16,
    button: Option<String>,
    to_x: Option<u16>,
    to_y: Option<u16>,
    steps: Option<u16>,
    duration_ms: Option<u64>,
    delta_y: Option<i16>,
    delta_x: Option<i16>,
}

#[derive(Deserialize)]
struct TypeTextRequest {
    text: String,
    #[serde(default)]
    is_secret: bool,
    #[serde(default)]
    delay_ms: u64,
}

#[derive(Deserialize)]
struct ComboRequest {
    #[serde(default)]
    keys: Vec<String>,
    combo: Option<String>,
}

fn parse_button_code(button: Option<&str>) -> std::result::Result<u8, ApiError> {
    match button.unwrap_or("left").trim().to_ascii_lowercase().as_str() {
        "left" => Ok(0),
        "middle" => Ok(1),
        "right" => Ok(2),
        other => Err(ApiError::bad_request("invalid_button", format!("不支援的滑鼠按鍵：{other}"))),
    }
}

fn session_json(s: &AutomationSessionSummary) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "session_id": s.session_id,
        "state": s.state,
        "protocol": s.protocol,
        "host": s.host,
        "port": s.port,
        "username": s.username,
        "width": s.width,
        "height": s.height,
        "scale": s.scale,
        "view_only": s.view_only,
        "cert_fingerprint": s.cert_fingerprint,
        "logon_notice": s.logon_notice,
        "consent_expires_in_ms": s.consent_expires_in_ms,
    })
}

async fn handle_connect(
    core: &Arc<AutomationCore>,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let mut req: ConnectRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析連線參數：{e}")))?;
    let protocol = req
        .protocol
        .as_deref()
        .unwrap_or("rdp")
        .trim()
        .to_ascii_lowercase();
    match protocol.as_str() {
        "rdp" => {
            let ms_fields = req.ms_only_fields();
            if !ms_fields.is_empty() {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                return Err(ApiError::bad_request(
                    "field_not_supported_for_rdp",
                    format!(
                        "protocol=rdp 不支援 MistStream 專用欄位：{}",
                        ms_fields.join(", ")
                    ),
                ));
            }
            connect_rdp(core, req, t0).await
        }
        "ms" => {
            let rdp_fields = req.rdp_only_fields();
            if !rdp_fields.is_empty() {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                return Err(ApiError::bad_request(
                    "field_not_supported_for_ms",
                    format!(
                        "protocol=ms 不支援 RDP 專用欄位：{}",
                        rdp_fields.join(", ")
                    ),
                ));
            }
            connect_ms(core, req, t0).await
        }
        other => {
            if let Some(ref mut p) = req.password {
                p.zeroize();
            }
            Err(ApiError::bad_request(
                "invalid_protocol",
                format!("不支援的 protocol：{other}（僅支援 rdp 或 ms）"),
            ))
        }
    }
}

async fn connect_rdp(
    core: &Arc<AutomationCore>,
    mut req: ConnectRequest,
    t0: Instant,
) -> std::result::Result<serde_json::Value, ApiError> {
    let host = req.host.as_deref().map(str::trim).unwrap_or("").to_string();
    if host.is_empty() {
        if let Some(ref mut p) = req.password {
            p.zeroize();
        }
        return Err(ApiError::bad_request("invalid_host", "host 不可為空"));
    }
    let port = req.port.unwrap_or_else(default_rdp_port);
    if port == 0 {
        if let Some(ref mut p) = req.password {
            p.zeroize();
        }
        return Err(ApiError::bad_request("invalid_port", "port 必須大於 0"));
    }
    if req.clipboard_enabled.unwrap_or(false) {
        if let Some(ref mut p) = req.password {
            p.zeroize();
        }
        return Err(ApiError::bad_request(
            "redirection_disabled",
            "自動化連線基於隔離原則不支援剪貼簿重導向",
        ));
    }
    let width_in = req.width.unwrap_or_else(default_width);
    let height_in = req.height.unwrap_or_else(default_height);
    let scale_in = req.scale.unwrap_or_else(default_scale);
    let timeout_ms = req.timeout_ms.unwrap_or_else(default_connect_timeout_ms);
    let audio_enabled = req.audio_enabled.unwrap_or(false);
    let wait = req.wait.unwrap_or(true);
    let username_in = req.username.clone().unwrap_or_default();

    let secret = match resolve_secret(
        req.password_file.as_deref(),
        req.credential_target.as_deref(),
        req.password.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            if let Some(ref mut p) = req.password {
                p.zeroize();
            }
            let msg = format!("{e:#}");
            core.audit.record(
                None,
                "connect",
                serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username_in }),
                false,
                Some("credential_error"),
                Some(&msg),
                t0.elapsed().as_millis() as u64,
            );
            return Err(ApiError::bad_request("credential_error", msg));
        }
    };
    if let Some(ref mut p) = req.password {
        p.zeroize();
    }

    let username = if !username_in.trim().is_empty() {
        username_in.trim().to_string()
    } else if let Some(ref u) = secret.username {
        u.clone()
    } else {
        return Err(ApiError::bad_request("invalid_username", "username 不可為空"));
    };

    let width = width_in.clamp(640, 4096) & !1;
    let height = height_in.clamp(480, 2160) & !1;
    let scale = scale_in.clamp(100, 500);
    let sid = format!("auto-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let state_notify = Arc::new(Notify::new());

    {
        let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            sid.clone(),
            SessionRecord {
                summary: AutomationSessionSummary {
                    session_id: sid.clone(),
                    protocol: "rdp".into(),
                    host: host.clone(),
                    port,
                    username: username.clone(),
                    width,
                    height,
                    scale,
                    state: "connecting".into(),
                    view_only: false,
                    created_at: now_iso_utc(),
                    cert_fingerprint: None,
                    logon_notice: None,
                    consent_expires_in_ms: None,
                    error_code: None,
                    error_message: None,
                },
                state_notify: state_notify.clone(),
                backend: SessionBackend::Rdp,
            },
        );
    }

    let sessions_obs = core.sessions.clone();
    let sid_obs = sid.clone();
    let observer = Arc::new(move |ev: SessionLifecycleEvent| {
        let mut map = sessions_obs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = map.get_mut(&sid_obs) {
            match ev {
                SessionLifecycleEvent::Connecting => {
                    rec.summary.state = "connecting".into();
                }
                SessionLifecycleEvent::Connected {
                    width,
                    height,
                    cert_fingerprint,
                } => {
                    rec.summary.state = "connected".into();
                    rec.summary.width = width;
                    rec.summary.height = height;
                    rec.summary.cert_fingerprint = Some(cert_fingerprint);
                    rec.summary.error_code = None;
                    rec.summary.error_message = None;
                }
                SessionLifecycleEvent::Resized { width, height } => {
                    rec.summary.width = width;
                    rec.summary.height = height;
                }
                SessionLifecycleEvent::LogonNotice { notice } => {
                    rec.summary.logon_notice = notice;
                }
                SessionLifecycleEvent::Disconnected => {
                    if rec.summary.state != "error" {
                        rec.summary.state = "disconnected".into();
                    }
                }
                SessionLifecycleEvent::Error { code, message } => {
                    rec.summary.state = "error".into();
                    rec.summary.error_code = Some(code);
                    rec.summary.error_message = Some(message);
                }
            }
            rec.state_notify.notify_waiters();
        }
    });

    let known_hosts = core.known_hosts.clone();
    let host_for_verify = host.clone();
    let port_for_verify = port;
    let expected_fp = req.expected_fingerprint.clone();
    let cert_verifier = Arc::new(move |actual_fp: &str| {
        known_hosts.verify_or_trust(
            &host_for_verify,
            port_for_verify,
            actual_fp,
            expected_fp.as_deref(),
        )
    });

    let connect_params = ConnectParams {
        session_id: sid.clone(),
        host: host.clone(),
        port,
        username: username.clone(),
        domain: req.domain.clone(),
        password: secret.password.clone(),
        width,
        height,
        // Safe defaults: zero redirection (clipboard strictly disabled, no shared folders).
        clipboard_enabled: false,
        audio_enabled,
        lossless_quality: true,
        shared_folder: None,
        accept_self_signed_tls: true,
        scale,
        automation: true,
        cert_verifier: Some(cert_verifier),
        observer: Some(observer),
    };

    if let Err(e) = core.rdp.connect(connect_params) {
        let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&sid);
        let msg = format!("{e:#}");
        core.audit.record(
            Some(&sid),
            "connect",
            serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username, "width": width, "height": height, "scale": scale, "password_source": secret.source }),
            false,
            Some("rdp_error"),
            Some(&msg),
            t0.elapsed().as_millis() as u64,
        );
        return Err(ApiError::internal("rdp_error", msg));
    }
    let password_source = secret.source;

    if !wait {
        let summary = core.require_session(&sid)?;
        core.audit.record(
            Some(&sid),
            "connect",
            serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username, "width": width, "height": height, "scale": scale, "password_source": password_source, "wait": false }),
            true,
            None,
            None,
            t0.elapsed().as_millis() as u64,
        );
        return Ok(session_json(&summary));
    }

    // Wait for initial connection completion or failure.
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(2_000, 60_000));
    loop {
        let snapshot = {
            let map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&sid).map(|r| r.summary.clone())
        };
        let Some(summary) = snapshot else {
            return Err(ApiError::internal("session_lost", "連線工作意外結束"));
        };
        match summary.state.as_str() {
            "connected" => {
                // Briefly wait for the first remote graphics frame (up to 3s) so immediate screenshots are non-black.
                if let Some((seq, notify)) = core.rdp.frame_tracker(&sid) {
                    let gfx_deadline = Instant::now() + Duration::from_secs(3);
                    while seq.load(Ordering::Acquire) == 0 && Instant::now() < gfx_deadline {
                        let rem = gfx_deadline.saturating_duration_since(Instant::now());
                        let _ = tokio::time::timeout(rem.min(Duration::from_millis(150)), notify.notified()).await;
                    }
                }
                core.audit.record(
                    Some(&sid),
                    "connect",
                    serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username, "width": summary.width, "height": summary.height, "scale": scale, "password_source": password_source }),
                    true,
                    None,
                    None,
                    t0.elapsed().as_millis() as u64,
                );
                return Ok(session_json(&summary));
            }
            "error" | "disconnected" => {
                let code = summary
                    .error_code
                    .clone()
                    .unwrap_or_else(|| "rdp_error".into());
                let msg = summary
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "連線已中斷".into());
                {
                    let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&sid);
                }
                core.audit.record(
                    Some(&sid),
                    "connect",
                    serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username, "width": width, "height": height, "scale": scale, "password_source": password_source }),
                    false,
                    Some(&code),
                    Some(&msg),
                    t0.elapsed().as_millis() as u64,
                );
                let http_status = match code.as_str() {
                    "auth_failed" | "account_locked" | "no_remote_permission" => 401,
                    "consent_denied" => 403,
                    "cert_fingerprint_mismatch" => 409,
                    "host_unreachable" => 502,
                    _ => 500,
                };
                return Err(ApiError {
                    status: http_status,
                    code,
                    message: msg,
                    retry_after_secs: None,
                });
            }
            _ => {
                let now = Instant::now();
                if now >= deadline {
                    core.rdp.disconnect(&sid);
                    let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&sid);
                    core.audit.record(
                        Some(&sid),
                        "connect",
                        serde_json::json!({ "protocol": "rdp", "host": host, "port": port, "username": username }),
                        false,
                        Some("host_unreachable"),
                        Some("連線逾時"),
                        t0.elapsed().as_millis() as u64,
                    );
                    return Err(ApiError {
                        status: 504,
                        code: "host_unreachable".into(),
                        message: "等候 RDP 連線就緒逾時".into(),
                        retry_after_secs: None,
                    });
                }
                let rem = deadline.saturating_duration_since(now);
                let _ = tokio::time::timeout(
                    rem.min(Duration::from_millis(200)),
                    state_notify.notified(),
                )
                .await;
            }
        }
    }
}

#[cfg(windows)]
fn spawn_ms_connect_audit(
    audit: AuditLogger,
    ms: Arc<mist_stream::headless_viewer::MsHeadlessSession>,
    sid: String,
    params_base: serde_json::Map<String, serde_json::Value>,
    started: Instant,
) {
    use mist_stream::headless_viewer::MsPhase;
    tokio::spawn(async move {
        loop {
            let st = ms.status();
            let mut params = params_base.clone();
            params.insert("consent_result".into(), serde_json::json!(st.auth_result));
            let elapsed = started.elapsed().as_millis() as u64;
            match st.phase {
                MsPhase::Connected => {
                    params.insert("view_only".into(), serde_json::json!(st.view_only));
                    params.insert("width".into(), serde_json::json!(st.width));
                    params.insert("height".into(), serde_json::json!(st.height));
                    audit.record(
                        Some(&sid),
                        "connect",
                        serde_json::Value::Object(params),
                        true,
                        None,
                        None,
                        elapsed,
                    );
                    break;
                }
                MsPhase::Failed => {
                    let code = st.error_code.clone().unwrap_or_else(|| "ms_error".into());
                    let msg = st.error_message.clone().unwrap_or_default();
                    audit.record(
                        Some(&sid),
                        "connect",
                        serde_json::Value::Object(params),
                        false,
                        Some(&code),
                        Some(&msg),
                        elapsed,
                    );
                    break;
                }
                MsPhase::Closed => {
                    if st.auth_result.is_some() {
                        params.insert("view_only".into(), serde_json::json!(st.view_only));
                        audit.record(
                            Some(&sid),
                            "connect",
                            serde_json::Value::Object(params),
                            true,
                            None,
                            None,
                            elapsed,
                        );
                    } else {
                        audit.record(
                            Some(&sid),
                            "connect",
                            serde_json::Value::Object(params),
                            false,
                            Some("cancelled"),
                            Some("連線在完成前已取消"),
                            elapsed,
                        );
                    }
                    break;
                }
                _ => {
                    let n = ms.state_notify();
                    tokio::select! {
                        _ = n.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
        }
    });
}

#[cfg(windows)]
async fn connect_ms(
    core: &Arc<AutomationCore>,
    mut req: ConnectRequest,
    t0: Instant,
) -> std::result::Result<serde_json::Value, ApiError> {
    use mist_stream::headless_viewer::{MsConnectSpec, MsHeadlessSession, MsPhase};
    const MAX_CONSENT_WAIT_MS: u64 = 180_000;

    let device_raw = req
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let direct_raw = req
        .direct
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (device_id, direct) = match (device_raw, direct_raw) {
        (Some(_), Some(_)) => {
            if let Some(ref mut p) = req.password {
                p.zeroize();
            }
            return Err(ApiError::bad_request(
                "invalid_request",
                "device_id 與 direct 只能擇一提供",
            ));
        }
        (None, None) => {
            if let Some(ref mut p) = req.password {
                p.zeroize();
            }
            return Err(ApiError::bad_request(
                "invalid_request",
                "protocol=ms 需要提供 device_id（6 或 8 碼）或 direct（IP:port）",
            ));
        }
        (Some(d), None) => match mist_stream::host_config::normalize_connect_device_id(d) {
            Some(norm) => (Some(norm), None),
            None => {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                return Err(ApiError::bad_request(
                    "invalid_device_id",
                    "device_id 必須是 6 或 8 位數字",
                ));
            }
        },
        (None, Some(d)) => match mist_stream::host_config::parse_direct_target(d) {
            Some(addr) => (None, Some(addr.to_string())),
            None => {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                return Err(ApiError::bad_request(
                    "invalid_direct",
                    "direct 必須是 IP:port（或單一 IP，預設埠 7700）",
                ));
            }
        },
    };
    let relays: Vec<String> = match req.relays.take() {
        Some(list) => list
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None if device_id.is_some() => match mist_stream::relay_settings::configured_addresses() {
            Ok(list) => list,
            Err(e) => {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                return Err(ApiError::bad_request(
                    "invalid_relay_settings",
                    format!("無法讀取中繼設定：{e}"),
                ));
            }
        },
        None => Vec::new(),
    };
    let has_secret_input = req
        .password_file
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || req
            .credential_target
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || req.password.as_deref().is_some_and(|s| !s.is_empty());
    let secret = if has_secret_input {
        match resolve_secret(
            req.password_file.as_deref(),
            req.credential_target.as_deref(),
            req.password.as_deref(),
        ) {
            Ok(s) => Some(s),
            Err(e) => {
                if let Some(ref mut p) = req.password {
                    p.zeroize();
                }
                let msg = format!("{e:#}");
                core.audit.record(
                    None,
                    "connect",
                    serde_json::json!({ "protocol": "ms", "device_id": device_id, "direct": direct }),
                    false,
                    Some("credential_error"),
                    Some(&msg),
                    t0.elapsed().as_millis() as u64,
                );
                return Err(ApiError::bad_request("credential_error", msg));
            }
        }
    } else {
        None
    };
    if let Some(ref mut p) = req.password {
        p.zeroize();
    }
    let password_source: Option<&'static str> = secret.as_ref().map(|s| s.source);
    let password = secret.as_ref().map(|s| s.password.clone());
    let timeout_ms = req
        .timeout_ms
        .unwrap_or_else(default_connect_timeout_ms)
        .clamp(2_000, 60_000);
    let wait = req.wait.unwrap_or(true);
    let sid = format!("auto-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let state_notify = Arc::new(Notify::new());
    let spec = MsConnectSpec {
        device_id: device_id.clone(),
        direct: direct.clone(),
        relays: relays.clone(),
        password,
        client_name: None,
        force_sw: false,
        reconnect_backoff_ms: None,
        dial_timeout_ms: None,
    };
    let ms = MsHeadlessSession::launch(spec);
    drop(secret);
    let (summary_host, summary_port) = match direct.as_deref() {
        Some(d) => match d.parse::<std::net::SocketAddr>() {
            Ok(a) => (d.to_string(), a.port()),
            Err(_) => (d.to_string(), 0),
        },
        None => (device_id.clone().unwrap_or_default(), 0),
    };
    {
        let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            sid.clone(),
            SessionRecord {
                summary: AutomationSessionSummary {
                    session_id: sid.clone(),
                    protocol: "ms".into(),
                    host: summary_host.clone(),
                    port: summary_port,
                    username: String::new(),
                    width: 0,
                    height: 0,
                    scale: 100,
                    state: "connecting".into(),
                    view_only: false,
                    created_at: now_iso_utc(),
                    cert_fingerprint: None,
                    logon_notice: None,
                    consent_expires_in_ms: None,
                    error_code: None,
                    error_message: None,
                },
                state_notify: state_notify.clone(),
                backend: SessionBackend::Ms(ms.clone()),
            },
        );
    }
    let relay_count = relays.len();
    let audit_base = serde_json::json!({
        "protocol": "ms",
        "device_id": device_id,
        "direct": direct,
        "relay_count": relay_count,
        "wait": wait,
        "password_source": password_source,
    });

    if !wait {
        if let serde_json::Value::Object(map) = audit_base {
            spawn_ms_connect_audit(core.audit.clone(), ms.clone(), sid.clone(), map, t0);
        }
        let summary = core.require_session(&sid)?;
        return Ok(session_json(&summary));
    }

    let t_start = Instant::now();
    let mut consent_deadline: Option<Instant> = None;
    loop {
        let st = ms.status();
        let _ = core.require_session(&sid)?;
        match st.phase {
            MsPhase::Connected => {
                let (seq, notify) = ms.frame_tracker();
                let gfx_deadline = Instant::now() + Duration::from_secs(3);
                while seq.load(Ordering::Acquire) == 0 && Instant::now() < gfx_deadline {
                    let rem = gfx_deadline.saturating_duration_since(Instant::now());
                    let _ = tokio::time::timeout(rem.min(Duration::from_millis(150)), notify.notified())
                        .await;
                }
                let summary = core.require_session(&sid)?;
                let mut params = audit_base.clone();
                if let serde_json::Value::Object(ref mut map) = params {
                    map.insert("width".into(), serde_json::json!(summary.width));
                    map.insert("height".into(), serde_json::json!(summary.height));
                    map.insert("consent_result".into(), serde_json::json!(st.auth_result));
                    map.insert("view_only".into(), serde_json::json!(summary.view_only));
                }
                core.audit.record(
                    Some(&sid),
                    "connect",
                    params,
                    true,
                    None,
                    None,
                    t0.elapsed().as_millis() as u64,
                );
                return Ok(session_json(&summary));
            }
            MsPhase::Failed => {
                let code = st.error_code.clone().unwrap_or_else(|| "ms_error".into());
                let msg = st
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "MistStream 連線失敗".into());
                {
                    let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&sid);
                }
                let mut params = audit_base.clone();
                if let serde_json::Value::Object(ref mut map) = params {
                    map.insert("consent_result".into(), serde_json::json!(st.auth_result));
                }
                core.audit.record(
                    Some(&sid),
                    "connect",
                    params,
                    false,
                    Some(&code),
                    Some(&msg),
                    t0.elapsed().as_millis() as u64,
                );
                let status = mist_stream::headless_viewer::status_for_error(&code);
                return Err(ApiError {
                    status,
                    code,
                    message: msg,
                    retry_after_secs: st.retry_after_secs,
                });
            }
            MsPhase::AwaitingConsent => {
                if let Some(rem) = st.consent_expires_in_ms {
                    let cd = Instant::now() + Duration::from_millis(rem);
                    consent_deadline = Some(consent_deadline.map_or(cd, |old| old.max(cd)));
                }
            }
            MsPhase::Connecting | MsPhase::Reconnecting | MsPhase::Closed => {}
        }
        let now = Instant::now();
        let base_deadline = t_start + Duration::from_millis(timeout_ms);
        let hard_deadline = t_start + Duration::from_millis(MAX_CONSENT_WAIT_MS);
        let effective = match (st.phase, consent_deadline) {
            (MsPhase::AwaitingConsent, Some(cd)) => base_deadline
                .max(cd + Duration::from_millis(2_000))
                .min(hard_deadline),
            _ => base_deadline.min(hard_deadline),
        };
        if now >= effective {
            let consent_pending = consent_deadline.is_some();
            let (code, msg, status) = if consent_pending {
                ("consent_timeout", "等待對方同意逾時", 504u16)
            } else {
                ("host_unreachable", "等候 MistStream 連線就緒逾時", 502u16)
            };
            ms.shutdown_and_wait(Duration::from_millis(1_200)).await;
            {
                let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&sid);
            }
            let mut params = audit_base.clone();
            if let serde_json::Value::Object(ref mut map) = params {
                map.insert(
                    "consent_result".into(),
                    serde_json::json!(st.auth_result.clone().or_else(|| Some(code.to_string()))),
                );
            }
            core.audit.record(
                Some(&sid),
                "connect",
                params,
                false,
                Some(code),
                Some(msg),
                t0.elapsed().as_millis() as u64,
            );
            return Err(ApiError {
                status,
                code: code.into(),
                message: msg.into(),
                retry_after_secs: None,
            });
        }
        let notified = ms.state_notify();
        let sleep_for = effective
            .saturating_duration_since(now)
            .min(Duration::from_millis(60))
            .max(Duration::from_millis(1));
        tokio::select! {
            _ = notified.notified() => {}
            _ = tokio::time::sleep(sleep_for) => {}
        }
    }
}

#[cfg(not(windows))]
async fn connect_ms(
    _core: &Arc<AutomationCore>,
    mut req: ConnectRequest,
    _t0: Instant,
) -> std::result::Result<serde_json::Value, ApiError> {
    if let Some(ref mut p) = req.password {
        p.zeroize();
    }
    Err(ApiError {
        status: 501,
        code: "unsupported_platform".into(),
        message: "protocol=ms 目前僅支援 Windows 自動化主機".into(),
        retry_after_secs: None,
    })
}

async fn handle_screenshot(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected(sid)?;
    let backend = core.backend_of(sid)?;
    let req: ScreenshotRequest = if body.is_empty() {
        ScreenshotRequest {
            region: None,
            hide_cursor: true,
            output_path: None,
            return_base64: true,
        }
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析截圖參數：{e}")))?
    };

    let snap = core
        .snapshot_for(sid, &backend, req.region, req.hide_cursor)
        .await
        .map_err(|e| ApiError::internal("screenshot_failed", format!("{e:#}")))?;

    let out_trimmed = match req.output_path.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::bad_request(
                    "invalid_output_path",
                    "output_path 不可為空",
                ));
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let include_b64 = req.return_base64 || out_trimmed.is_none();
    let snap_w = snap.width;
    let snap_h = snap.height;
    let snap_full_w = snap.full_width;
    let snap_full_h = snap.full_height;
    let snap_seq = snap.frame_seq;
    let snap_rgba = snap.rgba;
    let out_for_block = out_trimmed.clone();

    let (png_len, b64) = tokio::task::spawn_blocking(move || -> std::result::Result<(usize, Option<String>), ApiError> {
        let png_bytes = encode_rgba_png(&snap_rgba, snap_w, snap_h)
            .map_err(|e| ApiError::internal("png_encode_failed", format!("{e:#}")))?;
        if let Some(ref path_str) = out_for_block {
            write_private_bytes(Path::new(path_str), &png_bytes)
                .map_err(|e| ApiError::internal("write_failed", format!("{e:#}")))?;
        }
        let b64 = if include_b64 {
            Some(base64::engine::general_purpose::STANDARD.encode(&png_bytes))
        } else {
            None
        };
        Ok((png_bytes.len(), b64))
    })
    .await
    .map_err(|e| ApiError::internal("screenshot_failed", format!("截圖背景任務失敗：{e}")))??;

    let saved_path = out_trimmed;

    core.audit.record(
        Some(sid),
        "screenshot",
        serde_json::json!({ "protocol": summary.protocol, "region": req.region, "hide_cursor": req.hide_cursor, "output_path": saved_path }),
        true,
        None,
        None,
        t0.elapsed().as_millis() as u64,
    );

    let mut resp = serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "width": snap_w,
        "height": snap_h,
        "full_width": snap_full_w,
        "full_height": snap_full_h,
        "bytes": png_len,
        "frame_seq": snap_seq,
        "hide_cursor": req.hide_cursor,
    });
    if let Some(p) = saved_path {
        resp["path"] = serde_json::Value::String(p);
    }
    if let Some(data) = b64 {
        resp["png_base64"] = serde_json::Value::String(data);
    }
    Ok(resp)
}

async fn handle_wait_stable(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected(sid)?;
    let backend = core.backend_of(sid)?;
    let req: WaitStableRequest = if body.is_empty() {
        serde_json::from_str("{}").unwrap()
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析參數：{e}")))?
    };

    let stable_dur = Duration::from_millis(req.stable_ms.clamp(50, 30_000));
    let timeout_dur = Duration::from_millis(req.timeout_ms.clamp(100, 120_000));
    let poll_dur = Duration::from_millis(req.poll_ms.clamp(20, 1_000));
    let deadline = t0 + timeout_dur;

    let (seq_counter, notify) = core
        .frame_tracker_for(sid, &backend)
        .ok_or_else(|| ApiError::conflict("session_not_connected", "連線已中斷"))?;

    let mut last = core
        .hash_for(sid, &backend, req.region)
        .await
        .map_err(|e| ApiError::internal("hash_failed", format!("{e:#}")))?;
    let mut stable_since = Instant::now();

    let stable = loop {
        let now = Instant::now();
        if stable_since.elapsed() >= stable_dur {
            break true;
        }
        if now >= deadline {
            break false;
        }
        let rem_total = deadline.saturating_duration_since(now);
        let rem_stable = stable_dur.saturating_sub(stable_since.elapsed());
        let wait_step = rem_total.min(rem_stable).min(poll_dur);
        let _ = tokio::time::timeout(wait_step, notify.notified()).await;

        core.require_connected(sid)?;
        if seq_counter.load(Ordering::Acquire) == last.frame_seq {
            continue;
        }
        let cur = core
            .hash_for(sid, &backend, req.region)
            .await
            .map_err(|e| ApiError::internal("hash_failed", format!("{e:#}")))?;
        if cur.hash != last.hash || cur.width != last.width || cur.height != last.height {
            last = cur;
            stable_since = Instant::now();
        } else {
            last.frame_seq = cur.frame_seq;
        }
    };

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    core.audit.record(
        Some(sid),
        "wait_stable",
        serde_json::json!({ "protocol": summary.protocol, "stable_ms": req.stable_ms, "timeout_ms": req.timeout_ms, "region": req.region, "stable": stable }),
        true,
        None,
        None,
        elapsed_ms,
    );
    Ok(serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "stable": stable,
        "elapsed_ms": elapsed_ms,
        "frame_seq": last.frame_seq,
    }))
}

async fn handle_wait_change(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected(sid)?;
    let backend = core.backend_of(sid)?;
    let req: WaitChangeRequest = if body.is_empty() {
        serde_json::from_str("{}").unwrap()
    } else {
        serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析參數：{e}")))?
    };

    let timeout_dur = Duration::from_millis(req.timeout_ms.clamp(100, 120_000));
    let poll_dur = Duration::from_millis(req.poll_ms.clamp(20, 1_000));
    let deadline = t0 + timeout_dur;

    let (_, notify) = core
        .frame_tracker_for(sid, &backend)
        .ok_or_else(|| ApiError::conflict("session_not_connected", "連線已中斷"))?;

    let base = core
        .hash_for(sid, &backend, req.region)
        .await
        .map_err(|e| ApiError::internal("hash_failed", format!("{e:#}")))?;
    let mut latest_seq = base.frame_seq;

    let changed = if req.region.is_none() && req.since_seq.is_some_and(|s| base.frame_seq > s) {
        true
    } else {
        loop {
            let now = Instant::now();
            if now >= deadline {
                break false;
            }
            let wait_step = deadline.saturating_duration_since(now).min(poll_dur);
            let _ = tokio::time::timeout(wait_step, notify.notified()).await;

            core.require_connected(sid)?;
            let cur = core
                .hash_for(sid, &backend, req.region)
                .await
                .map_err(|e| ApiError::internal("hash_failed", format!("{e:#}")))?;
            latest_seq = cur.frame_seq;
            if cur.hash != base.hash || cur.width != base.width || cur.height != base.height {
                break true;
            }
        }
    };

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    core.audit.record(
        Some(sid),
        "wait_for_change",
        serde_json::json!({ "protocol": summary.protocol, "timeout_ms": req.timeout_ms, "region": req.region, "changed": changed }),
        true,
        None,
        None,
        elapsed_ms,
    );
    Ok(serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "changed": changed,
        "elapsed_ms": elapsed_ms,
        "frame_seq": latest_seq,
    }))
}

#[cfg(windows)]
fn ms_input_error(e: String) -> ApiError {
    if e == "view_only" {
        ApiError::forbidden("view_only", "對方僅允許觀看此連線，已拒絕輸入操作")
    } else {
        ApiError::conflict("session_not_connected", format!("MistStream 輸入失敗：{e}"))
    }
}

enum MouseOp {
    Move,
    Down,
    Up,
    Click,
    DoubleClick,
    Drag {
        tx: u16,
        ty: u16,
        steps: u16,
        step_delay: Duration,
    },
    Wheel {
        dy: Option<i16>,
        dx: Option<i16>,
    },
}

async fn handle_mouse(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected_writable(sid)?;
    let backend = core.backend_of(sid)?;
    let req: MouseRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析滑鼠參數：{e}")))?;

    let clamp_x = |x: u16| x.min(summary.width.saturating_sub(1));
    let clamp_y = |y: u16| y.min(summary.height.saturating_sub(1));
    let x = clamp_x(req.x);
    let y = clamp_y(req.y);
    let btn = parse_button_code(req.button.as_deref())?;
    let action = req.action.trim().to_ascii_lowercase();

    let op = match action.as_str() {
        "move" => MouseOp::Move,
        "down" => MouseOp::Down,
        "up" => MouseOp::Up,
        "click" => MouseOp::Click,
        "double_click" => MouseOp::DoubleClick,
        "drag" => {
            let tx = clamp_x(req.to_x.ok_or_else(|| {
                ApiError::bad_request("missing_target", "drag 必須提供 to_x")
            })?);
            let ty = clamp_y(req.to_y.ok_or_else(|| {
                ApiError::bad_request("missing_target", "drag 必須提供 to_y")
            })?);
            let steps = req.steps.unwrap_or(10).clamp(1, 100);
            let step_delay = Duration::from_millis(
                (req.duration_ms.unwrap_or(180).clamp(10, 5_000) / u64::from(steps)).max(4),
            );
            MouseOp::Drag {
                tx,
                ty,
                steps,
                step_delay,
            }
        }
        "wheel" => MouseOp::Wheel {
            dy: req.delta_y,
            dx: req.delta_x,
        },
        _ => {
            return Err(ApiError::bad_request(
                "invalid_action",
                format!("不支援的滑鼠動作：{action}"),
            ));
        }
    };

    match backend {
        SessionBackend::Rdp => {
            let send_ev = |ev: Option<FastPathInputEvent>| -> std::result::Result<(), ApiError> {
                if let Some(ev) = ev {
                    core.rdp
                        .send_fastpath_checked(sid, vec![ev])
                        .map_err(|e| {
                            ApiError::conflict("session_not_connected", format!("{e:#}"))
                        })?;
                }
                Ok(())
            };
            match op {
                MouseOp::Move => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                }
                MouseOp::Down => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                    send_ev(build_mouse_fastpath_event(x, y, btn, "down", 0))?;
                }
                MouseOp::Up => {
                    send_ev(build_mouse_fastpath_event(x, y, btn, "up", 0))?;
                }
                MouseOp::Click => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                    send_ev(build_mouse_fastpath_event(x, y, btn, "down", 0))?;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    send_ev(build_mouse_fastpath_event(x, y, btn, "up", 0))?;
                }
                MouseOp::DoubleClick => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                    for i in 0..2 {
                        send_ev(build_mouse_fastpath_event(x, y, btn, "down", 0))?;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        send_ev(build_mouse_fastpath_event(x, y, btn, "up", 0))?;
                        if i == 0 {
                            tokio::time::sleep(Duration::from_millis(55)).await;
                        }
                    }
                }
                MouseOp::Drag {
                    tx,
                    ty,
                    steps,
                    step_delay,
                } => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                    send_ev(build_mouse_fastpath_event(x, y, btn, "down", 0))?;
                    for s in 1..=steps {
                        tokio::time::sleep(step_delay).await;
                        let ix = (x as f64 + (tx as f64 - x as f64) * (s as f64 / steps as f64))
                            .round() as u16;
                        let iy = (y as f64 + (ty as f64 - y as f64) * (s as f64 / steps as f64))
                            .round() as u16;
                        send_ev(build_mouse_fastpath_event(ix, iy, 0, "move", 0))?;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    send_ev(build_mouse_fastpath_event(tx, ty, btn, "up", 0))?;
                }
                MouseOp::Wheel { dy, dx } => {
                    send_ev(build_mouse_fastpath_event(x, y, 0, "move", 0))?;
                    if let Some(dy) = dy.filter(|&d| d != 0) {
                        send_ev(build_mouse_fastpath_event(x, y, 0, "wheel", dy))?;
                    }
                    if let Some(dx) = dx.filter(|&d| d != 0) {
                        send_ev(build_mouse_fastpath_event(x, y, 0, "hwheel", dx))?;
                    }
                }
            }
        }
        #[cfg(windows)]
        SessionBackend::Ms(ms) => {
            // FastPath button codes are 0=left, 1=middle, 2=right; MistStream EV_BUTTON uses
            // 0=left, 1=right, 2=middle (the same order as the windowed viewer's WM_* handler).
            let ms_btn: i32 = match btn {
                0 => 0,
                1 => 2,
                2 => 1,
                other => other as i32,
            };
            match op {
                MouseOp::Move => {
                    ms.send_move(x, y).map_err(ms_input_error)?;
                }
                MouseOp::Down => {
                    ms.send_button(x, y, ms_btn, true).map_err(ms_input_error)?;
                }
                MouseOp::Up => {
                    ms.send_button(x, y, ms_btn, false).map_err(ms_input_error)?;
                }
                MouseOp::Click => {
                    ms.send_button(x, y, ms_btn, true).map_err(ms_input_error)?;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if let Err(e) = ms.send_button(x, y, ms_btn, false) {
                        ms.release_all();
                        return Err(ms_input_error(e));
                    }
                }
                MouseOp::DoubleClick => {
                    for i in 0..2 {
                        ms.send_button(x, y, ms_btn, true).map_err(ms_input_error)?;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        if let Err(e) = ms.send_button(x, y, ms_btn, false) {
                            ms.release_all();
                            return Err(ms_input_error(e));
                        }
                        if i == 0 {
                            tokio::time::sleep(Duration::from_millis(55)).await;
                        }
                    }
                }
                MouseOp::Drag {
                    tx,
                    ty,
                    steps,
                    step_delay,
                } => {
                    ms.send_button(x, y, ms_btn, true).map_err(ms_input_error)?;
                    for s in 1..=steps {
                        tokio::time::sleep(step_delay).await;
                        let ix = (x as f64 + (tx as f64 - x as f64) * (s as f64 / steps as f64))
                            .round() as u16;
                        let iy = (y as f64 + (ty as f64 - y as f64) * (s as f64 / steps as f64))
                            .round() as u16;
                        if let Err(e) = ms.send_move(ix, iy) {
                            ms.release_all();
                            return Err(ms_input_error(e));
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    if let Err(e) = ms.send_button(tx, ty, ms_btn, false) {
                        ms.release_all();
                        return Err(ms_input_error(e));
                    }
                }
                MouseOp::Wheel { dy, dx } => {
                    ms.send_wheel(x, y, dy.unwrap_or(0), dx.unwrap_or(0))
                        .map_err(ms_input_error)?;
                }
            }
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    core.audit.record(
        Some(sid),
        "mouse",
        serde_json::json!({ "protocol": summary.protocol, "action": action, "x": x, "y": y, "button": req.button, "to_x": req.to_x, "to_y": req.to_y, "delta_y": req.delta_y, "delta_x": req.delta_x }),
        true,
        None,
        None,
        elapsed_ms,
    );
    Ok(serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "action": action,
        "x": x,
        "y": y,
    }))
}

async fn handle_keyboard_text(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected_writable(sid)?;
    let backend = core.backend_of(sid)?;
    let mut req: TypeTextRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析輸入文字參數：{e}")))?;

    let is_secret = req.is_secret;
    let delay_ms = req.delay_ms.min(200);
    let mut text = std::mem::take(&mut req.text);
    let audit_text = if is_secret {
        "[REDACTED]".to_string()
    } else {
        text.clone()
    };

    match backend {
        SessionBackend::Rdp => {
            let events = build_unicode_text_events(&text);
            if delay_ms == 0 {
                for chunk in events.chunks(32) {
                    core.rdp
                        .send_fastpath_checked(sid, chunk.to_vec())
                        .map_err(|e| {
                            ApiError::conflict("session_not_connected", format!("{e:#}"))
                        })?;
                }
            } else {
                for pair in events.chunks(2) {
                    core.rdp
                        .send_fastpath_checked(sid, pair.to_vec())
                        .map_err(|e| {
                            ApiError::conflict("session_not_connected", format!("{e:#}"))
                        })?;
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
        #[cfg(windows)]
        SessionBackend::Ms(ms) => {
            let mut chars = text.chars().peekable();
            while let Some(ch) = chars.next() {
                let res = match ch {
                    '\r' => {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        ms.send_key(0x1C, false, true)
                            .and_then(|_| ms.send_key(0x1C, false, false))
                    }
                    '\n' => ms
                        .send_key(0x1C, false, true)
                        .and_then(|_| ms.send_key(0x1C, false, false)),
                    '\t' => ms
                        .send_key(0x0F, false, true)
                        .and_then(|_| ms.send_key(0x0F, false, false)),
                    c => ms.send_unicode(c),
                };
                if let Err(e) = res {
                    ms.release_all();
                    text.zeroize();
                    return Err(ms_input_error(e));
                }
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    text.zeroize();

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    core.audit.record(
        Some(sid),
        "keyboard_text",
        serde_json::json!({ "protocol": summary.protocol, "is_secret": is_secret, "text": audit_text }),
        true,
        None,
        None,
        elapsed_ms,
    );
    Ok(serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "is_secret": is_secret,
    }))
}

async fn handle_keyboard_combo(
    core: &Arc<AutomationCore>,
    sid: &str,
    body: &[u8],
) -> std::result::Result<serde_json::Value, ApiError> {
    let t0 = Instant::now();
    let summary = core.require_connected_writable(sid)?;
    let backend = core.backend_of(sid)?;
    let req: ComboRequest = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_json", format!("無法解析組合鍵參數：{e}")))?;

    let keys: Vec<String> = if !req.keys.is_empty() {
        req.keys
    } else if let Some(combo) = req.combo {
        combo
            .split('+')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        return Err(ApiError::bad_request("missing_keys", "請提供 keys 或 combo"));
    };

    match backend {
        SessionBackend::Rdp => {
            let events = build_combo_events(&keys)
                .map_err(|e| ApiError::bad_request("invalid_key", format!("{e:#}")))?;
            let split = events.len() / 2;
            core.rdp
                .send_fastpath_checked(sid, events[..split].to_vec())
                .map_err(|e| ApiError::conflict("session_not_connected", format!("{e:#}")))?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            core.rdp
                .send_fastpath_checked(sid, events[split..].to_vec())
                .map_err(|e| ApiError::conflict("session_not_connected", format!("{e:#}")))?;
        }
        #[cfg(windows)]
        SessionBackend::Ms(ms) => {
            let mut parsed = Vec::with_capacity(keys.len());
            for k in &keys {
                match parse_key_scancode(k) {
                    Some(p) => parsed.push(p),
                    None => {
                        return Err(ApiError::bad_request(
                            "invalid_key",
                            format!("不支援的按鍵名稱：{k}"),
                        ))
                    }
                }
            }
            let has_ctrl = parsed.iter().any(|&(c, _)| c == 0x1D);
            let has_alt = parsed.iter().any(|&(c, _)| c == 0x38);
            let has_del = parsed.iter().any(|&(c, ext)| c == 0x53 && ext);
            if parsed.len() == 3 && has_ctrl && has_alt && has_del {
                ms.send_special_combo(mist_stream::net::COMBO_CTRL_ALT_DEL)
                    .map_err(ms_input_error)?;
            } else {
                for &(code, ext) in &parsed {
                    if let Err(e) = ms.send_key(u16::from(code), ext, true) {
                        ms.release_all();
                        return Err(ms_input_error(e));
                    }
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
                for &(code, ext) in parsed.iter().rev() {
                    if let Err(e) = ms.send_key(u16::from(code), ext, false) {
                        ms.release_all();
                        return Err(ms_input_error(e));
                    }
                }
            }
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    core.audit.record(
        Some(sid),
        "keyboard_combo",
        serde_json::json!({ "protocol": summary.protocol, "keys": keys }),
        true,
        None,
        None,
        elapsed_ms,
    );
    Ok(serde_json::json!({
        "ok": true,
        "session_id": sid,
        "protocol": summary.protocol,
        "keys": keys,
    }))
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    auth_header: Option<String>,
    body: Vec<u8>,
}

impl Drop for ParsedHttpRequest {
    fn drop(&mut self) {
        self.body.zeroize();
        if let Some(ref mut auth) = self.auth_header {
            auth.zeroize();
        }
    }
}

fn decode_chunked_body(mut buf: Vec<u8>) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            buf.zeroize();
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&buf[pos..pos + crlf_rel])
            .context("無效的 chunked 長度列")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_line, 16).context("無效的 chunked 大小")?;
        pos += crlf_rel + 2;
        if chunk_size == 0 {
            if buf.len() < pos + 2 {
                buf.zeroize();
                return Ok(None);
            }
            buf.zeroize();
            return Ok(Some(out));
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            buf.zeroize();
            bail!("HTTP chunked body 超過大小上限");
        }
        if buf.len() < pos + chunk_size + 2 {
            buf.zeroize();
            return Ok(None);
        }
        if &buf[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            buf.zeroize();
            bail!("無效的 chunked 結尾");
        }
        out.extend_from_slice(&buf[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>> {
    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            raw.zeroize();
            bail!("HTTP 標頭過大");
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("讀取 HTTP 請求逾時"))?
            .context("讀取 HTTP 請求失敗")?;
        if n == 0 {
            raw.zeroize();
            return Ok(None);
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let header_text = std::str::from_utf8(&raw[..header_end - 4]).context("HTTP 標頭非 UTF-8")?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("缺少 HTTP 請求列"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("缺少 HTTP method"))?
        .to_ascii_uppercase();
    let target = parts.next().ok_or_else(|| anyhow!("缺少 HTTP path"))?;
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut content_len = 0usize;
    let mut is_chunked = false;
    let mut auth_header = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse::<usize>()
                    .context("無效的 Content-Length")?;
                if content_len > MAX_HTTP_BODY_BYTES {
                    raw.zeroize();
                    bail!("HTTP body 超過大小上限");
                }
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                if v.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            } else if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_string());
            }
        }
    }

    let mut body = raw[header_end..].to_vec();
    raw.zeroize();

    if is_chunked {
        loop {
            if let Some(decoded) = decode_chunked_body(body.clone())? {
                body.zeroize();
                body = decoded;
                break;
            }
            if body.len() >= MAX_HTTP_BODY_BYTES + 65536 {
                body.zeroize();
                bail!("HTTP chunked body 超過大小上限");
            }
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("讀取 HTTP body 逾時"))?
                .context("讀取 HTTP body 失敗")?;
            if n == 0 {
                body.zeroize();
                bail!("HTTP chunked body 未完整送達");
            }
            body.extend_from_slice(&tmp[..n]);
        }
    } else {
        while body.len() < content_len {
            let need = (content_len - body.len()).min(tmp.len());
            let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp[..need]))
                .await
                .map_err(|_| anyhow!("讀取 HTTP body 逾時"))?
                .context("讀取 HTTP body 失敗")?;
            if n == 0 {
                body.zeroize();
                bail!("HTTP body 未完整送達");
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
    }
    tmp.zeroize();

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        auth_header,
        body,
    }))
}

async fn write_http_json(stream: &mut TcpStream, status: u16, payload: &serde_json::Value) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        423 => "Locked",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.flush().await;
}

async fn dispatch_http(
    core: &Arc<AutomationCore>,
    req: ParsedHttpRequest,
) -> std::result::Result<serde_json::Value, ApiError> {
    let expected = core.token.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let provided = req
        .auth_header
        .as_deref()
        .and_then(|h| h.strip_prefix("Bearer ").or_else(|| h.strip_prefix("bearer ")))
        .unwrap_or("");
    if expected.is_empty() || !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(ApiError::unauthorized("缺少或無效的 Bearer Token"));
    }
    if core.app_locked.load(Ordering::Acquire) {
        return Err(ApiError::locked("MistRDP 目前已上鎖，已暫停自動化 API 存取"));
    }

    let path = req.path.trim_end_matches('/');
    let decoded_segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect::<Result<Vec<_>>>()
        .map_err(|e| ApiError::bad_request("invalid_path", format!("{e:#}")))?;
    let segs: Vec<&str> = decoded_segs.iter().map(String::as_str).collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["v1", "health"]) => Ok(serde_json::json!({
            "ok": true,
            "api_version": API_VERSION,
            "app_version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
            "mode": core.mode,
            "sessions": core.list_sessions(),
        })),
        ("GET", ["v1", "sessions"]) => Ok(serde_json::json!({
            "ok": true,
            "sessions": core.list_sessions(),
        })),
        ("POST", ["v1", "sessions"]) => handle_connect(core, &req.body).await,
        ("GET", ["v1", "sessions", sid]) => {
            let summary = core.require_session(sid)?;
            let backend = core.backend_of(sid)?;
            let frame_seq = core
                .frame_tracker_for(sid, &backend)
                .map(|(s, _)| s.load(Ordering::Acquire))
                .unwrap_or(0);
            Ok(serde_json::json!({
                "ok": true,
                "session_id": summary.session_id,
                "protocol": summary.protocol,
                "state": summary.state,
                "host": summary.host,
                "port": summary.port,
                "username": summary.username,
                "width": summary.width,
                "height": summary.height,
                "scale": summary.scale,
                "view_only": summary.view_only,
                "frame_seq": frame_seq,
                "cert_fingerprint": summary.cert_fingerprint,
                "logon_notice": summary.logon_notice,
                "consent_expires_in_ms": summary.consent_expires_in_ms,
                "error_code": summary.error_code,
                "error_message": summary.error_message,
            }))
        }
        ("DELETE", ["v1", "sessions", sid]) => {
            let t0 = Instant::now();
            let summary = core.require_session(sid)?;
            let backend = core.backend_of(sid)?;
            let protocol = summary.protocol.clone();
            match backend {
                SessionBackend::Rdp => core.rdp.disconnect(sid),
                #[cfg(windows)]
                SessionBackend::Ms(ms) => {
                    ms.shutdown_and_wait(Duration::from_millis(1_500)).await;
                }
            }
            {
                let mut map = core.sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(*sid);
            }
            core.audit.record(
                Some(sid),
                "disconnect",
                serde_json::json!({ "protocol": protocol }),
                true,
                None,
                None,
                t0.elapsed().as_millis() as u64,
            );
            Ok(serde_json::json!({ "ok": true, "session_id": sid, "protocol": protocol, "state": "disconnected" }))
        }
        ("POST", ["v1", "sessions", sid, "screenshot"]) => handle_screenshot(core, sid, &req.body).await,
        ("POST", ["v1", "sessions", sid, "wait_stable"]) => handle_wait_stable(core, sid, &req.body).await,
        ("POST", ["v1", "sessions", sid, "wait_for_change"]) => handle_wait_change(core, sid, &req.body).await,
        ("POST", ["v1", "sessions", sid, "mouse"]) => handle_mouse(core, sid, &req.body).await,
        ("POST", ["v1", "sessions", sid, "keyboard", "text"]) => handle_keyboard_text(core, sid, &req.body).await,
        ("POST", ["v1", "sessions", sid, "keyboard", "combo"]) => handle_keyboard_combo(core, sid, &req.body).await,
        ("DELETE", ["v1", "known-hosts", host_port]) => {
            let t0 = Instant::now();
            let removed = core
                .known_hosts
                .remove(host_port)
                .map_err(|e| ApiError::internal("known_hosts_error", format!("{e:#}")))?;
            core.audit.record(
                None,
                "trust_reset",
                serde_json::json!({ "host_port": host_port, "removed": removed }),
                true,
                None,
                None,
                t0.elapsed().as_millis() as u64,
            );
            Ok(serde_json::json!({ "ok": true, "host_port": host_port, "removed": removed }))
        }
        _ => Err(ApiError::not_found("not_found", format!("找不到路由：{} {}", req.method, req.path))),
    }
}

async fn serve_loop(
    listener: TcpListener,
    core: Arc<AutomationCore>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => {
                break;
            }
            accept_res = listener.accept() => {
                let Ok((mut stream, _addr)) = accept_res else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let core = core.clone();
                tokio::spawn(async move {
                    match read_http_request(&mut stream).await {
                        Ok(Some(req)) => {
                            match dispatch_http(&core, req).await {
                                Ok(val) => write_http_json(&mut stream, 200, &val).await,
                                Err(err) => {
                                    let mut body = serde_json::json!({
                                        "ok": false,
                                        "error_code": err.code,
                                        "message": err.message,
                                    });
                                    if let Some(secs) = err.retry_after_secs {
                                        body["retry_after_secs"] =
                                            serde_json::Value::from(secs);
                                    }
                                    write_http_json(&mut stream, err.status, &body).await;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            write_http_json(
                                &mut stream,
                                400,
                                &serde_json::json!({
                                    "ok": false,
                                    "error_code": "bad_request",
                                    "message": format!("{e:#}"),
                                }),
                            )
                            .await;
                        }
                    }
                });
            }
        }
    }
    core.disconnect_all();
}

// ============================================================================
// Manager (GUI + Headless Daemon lifecycle)
// ============================================================================

struct RunningServer {
    port: u16,
    core: Arc<AutomationCore>,
    stop_tx: Option<oneshot::Sender<()>>,
}

pub struct AutomationManager {
    data_dir: PathBuf,
    settings_path: PathBuf,
    runtime_path: PathBuf,
    known_hosts_path: PathBuf,
    audit_log_path: PathBuf,
    prefs: AutomationPrefs,
    rdp: RdpManager,
    rt: TokioHandle,
    mode: String,
    app_locked: Arc<std::sync::atomic::AtomicBool>,
    running: Option<RunningServer>,
}

impl AutomationManager {
    pub fn load(data_dir: PathBuf, rdp: RdpManager, rt: TokioHandle, mode: &str) -> Self {
        Self::load_with_autostart(data_dir, rdp, rt, mode, true)
    }

    pub fn load_with_autostart(
        data_dir: PathBuf,
        rdp: RdpManager,
        rt: TokioHandle,
        mode: &str,
        auto_start: bool,
    ) -> Self {
        let settings_path = data_dir.join(SETTINGS_FILE_NAME);
        let runtime_path = data_dir.join(RUNTIME_FILE_NAME);
        let known_hosts_path = data_dir.join(KNOWN_HOSTS_FILE_NAME);
        let audit_log_path = data_dir.join(AUDIT_LOG_FILE_NAME);

        let prefs = std::fs::read_to_string(&settings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<AutomationPrefs>(&s).ok())
            .unwrap_or_default();

        let mut mgr = Self {
            data_dir,
            settings_path,
            runtime_path,
            known_hosts_path,
            audit_log_path,
            prefs,
            rdp,
            rt,
            mode: mode.to_string(),
            app_locked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            running: None,
        };
        if auto_start && mgr.prefs.enabled {
            if let Err(e) = mgr.start_server(mgr.prefs.port) {
                warn!(error = %e, "Failed starting saved automation API server");
            }
        }
        mgr
    }

    fn save_prefs(&self) -> Result<()> {
        let mut text = serde_json::to_string_pretty(&self.prefs)?;
        text.push('\n');
        write_private_text(&self.settings_path, &text)
    }

    fn write_runtime_info(&self, port: u16, token: &str) -> Result<AutomationRuntimeInfo> {
        let info = AutomationRuntimeInfo {
            api_version: API_VERSION.to_string(),
            url: format!("http://127.0.0.1:{port}"),
            port,
            token: token.to_string(),
            pid: std::process::id(),
            mode: self.mode.clone(),
        };
        let mut text = serde_json::to_string_pretty(&info)?;
        text.push('\n');
        write_private_text(&self.runtime_path, &text)?;
        Ok(info)
    }

    fn cleanup_runtime_file(&self) {
        if let Ok(raw) = std::fs::read_to_string(&self.runtime_path) {
            if let Ok(info) = serde_json::from_str::<AutomationRuntimeInfo>(&raw) {
                if info.pid == std::process::id() {
                    let _ = std::fs::remove_file(&self.runtime_path);
                }
            }
        }
    }

    pub fn set_app_locked(&self, locked: bool) {
        self.app_locked.store(locked, Ordering::Release);
    }

    pub fn start_server(&mut self, preferred_port: u16) -> Result<AutomationRuntimeInfo> {
        if let Some(ref srv) = self.running {
            let token = srv.core.token.lock().unwrap_or_else(|e| e.into_inner()).clone();
            return self.write_runtime_info(srv.port, &token);
        }
        let _ = std::fs::create_dir_all(&self.data_dir);
        if self.prefs.token.is_empty() {
            self.prefs.token = generate_token();
        }
        let token = self.prefs.token.clone();
        let bind_addr = format!("127.0.0.1:{preferred_port}");
        let std_listener = std::net::TcpListener::bind(&bind_addr)
            .with_context(|| format!("無法在 {bind_addr} 啟動本機自動化 API"))?;
        std_listener.set_nonblocking(true)?;
        let port = std_listener.local_addr()?.port();
        let rt_guard = self.rt.enter();
        let listener = TcpListener::from_std(std_listener)?;
        drop(rt_guard);

        let core = Arc::new(AutomationCore {
            rdp: self.rdp.clone(),
            known_hosts: KnownHostsStore::load(self.known_hosts_path.clone()),
            audit: AuditLogger::new(self.audit_log_path.clone()),
            mode: self.mode.clone(),
            token: Arc::new(Mutex::new(token.clone())),
            app_locked: self.app_locked.clone(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        });
        let (stop_tx, stop_rx) = oneshot::channel();
        let core_bg = core.clone();
        self.rt.spawn(async move {
            serve_loop(listener, core_bg, stop_rx).await;
        });

        let runtime_info = self.write_runtime_info(port, &token)?;
        self.running = Some(RunningServer {
            port,
            core,
            stop_tx: Some(stop_tx),
        });
        info!(port, mode = %self.mode, "MistRDP local AI automation API listening on 127.0.0.1");
        Ok(runtime_info)
    }

    pub fn stop_server(&mut self) {
        if let Some(mut srv) = self.running.take() {
            srv.core.disconnect_all();
            if let Some(tx) = srv.stop_tx.take() {
                let _ = tx.send(());
            }
        }
        self.cleanup_runtime_file();
    }

    #[cfg(windows)]
    pub fn start_server_if_enabled(&mut self) -> Result<()> {
        if self.prefs.enabled && self.running.is_none() {
            let _ = self.start_server(self.prefs.port)?;
        }
        Ok(())
    }

    pub fn set_enabled(&mut self, enabled: bool) -> Result<AutomationStatusDto> {
        let prev_enabled = self.prefs.enabled;
        if enabled {
            if self.prefs.token.is_empty() {
                self.prefs.token = generate_token();
            }
            self.start_server(self.prefs.port)?;
            self.prefs.enabled = true;
        } else {
            self.stop_server();
            self.prefs.enabled = false;
        }
        if let Err(e) = self.save_prefs() {
            self.prefs.enabled = prev_enabled;
            if enabled && !prev_enabled {
                self.stop_server();
            }
            return Err(e);
        }
        Ok(self.status())
    }

    pub fn rotate_token(&mut self) -> Result<AutomationStatusDto> {
        let new_token = generate_token();
        self.prefs.token = new_token.clone();
        if let Some(ref srv) = self.running {
            *srv.core.token.lock().unwrap_or_else(|e| e.into_inner()) = new_token.clone();
            self.write_runtime_info(srv.port, &new_token)?;
        }
        self.save_prefs()?;
        Ok(self.status())
    }

    pub fn status(&self) -> AutomationStatusDto {
        let (running, port, active_sessions) = match &self.running {
            Some(srv) => {
                let active = srv
                    .core
                    .list_sessions()
                    .iter()
                    .filter(|s| {
                        matches!(
                            s.state.as_str(),
                            "connecting" | "connected" | "awaiting_consent" | "reconnecting"
                        )
                    })
                    .count();
                (true, srv.port, active)
            }
            None => (false, self.prefs.port, 0),
        };
        AutomationStatusDto {
            enabled: self.prefs.enabled,
            running,
            api_version: API_VERSION.to_string(),
            url: running.then(|| format!("http://127.0.0.1:{port}")),
            port,
            token_file: self.runtime_path.display().to_string(),
            audit_log_file: self.audit_log_path.display().to_string(),
            known_hosts_file: self.known_hosts_path.display().to_string(),
            active_sessions,
        }
    }
}

impl Drop for AutomationManager {
    fn drop(&mut self) {
        self.stop_server();
    }
}

// ============================================================================
// Headless Daemon & Thin CLI (`--automation-daemon` / `--ctl`)
// ============================================================================

#[cfg(windows)]
fn ensure_windows_console_attached() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_UNKNOWN};
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() || h == INVALID_HANDLE_VALUE || GetFileType(h) == FILE_TYPE_UNKNOWN {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

enum CtlError {
    ApiJson(String),
    Local(anyhow::Error),
}

impl From<anyhow::Error> for CtlError {
    fn from(e: anyhow::Error) -> Self {
        Self::Local(e)
    }
}

pub fn try_dispatch_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        return None;
    }
    if args.get(1).map(String::as_str) == Some("--automation-daemon") {
        #[cfg(windows)]
        ensure_windows_console_attached();
        let _ = rustls::crypto::ring::default_provider().install_default();
        return Some(match run_headless_daemon(&args[2..]) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "error_code": "daemon_error",
                        "message": format!("{e:#}"),
                    })
                );
                let _ = std::io::stderr().flush();
                1
            }
        });
    }
    if args.get(1).map(String::as_str) == Some("--ctl") {
        #[cfg(windows)]
        ensure_windows_console_attached();
        return Some(match run_ctl_cli(&args[2..]) {
            Ok(out) => {
                println!("{out}");
                let _ = std::io::stdout().flush();
                0
            }
            Err(CtlError::ApiJson(raw_json)) => {
                eprintln!("{raw_json}");
                let _ = std::io::stderr().flush();
                1
            }
            Err(CtlError::Local(e)) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "error_code": "cli_error",
                        "message": format!("{e:#}"),
                    })
                );
                let _ = std::io::stderr().flush();
                1
            }
        });
    }
    None
}

fn run_headless_daemon(args: &[String]) -> Result<()> {
    let mut port = 0u16;
    let mut data_dir = default_data_dir();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args
                    .get(i)
                    .ok_or_else(|| anyhow!("--port 缺少埠號"))?
                    .parse()
                    .context("無效的 --port")?;
            }
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(args.get(i).ok_or_else(|| anyhow!("--data-dir 缺少路徑"))?);
            }
            other => bail!("未知參數：{other}"),
        }
        i += 1;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let hub = rt.block_on(crate::ws_stream::StreamHub::start())?;
    let rdp = RdpManager::new(hub, rt.handle().clone());
    let mut mgr = AutomationManager::load_with_autostart(data_dir, rdp, rt.handle().clone(), "headless", false);
    let info = mgr.start_server(port)?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "api_version": info.api_version,
            "url": info.url,
            "port": info.port,
            "pid": info.pid,
            "mode": info.mode,
            "token_file": mgr.status().token_file,
        })
    );
    let _ = std::io::stdout().flush();
    rt.block_on(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    mgr.stop_server();
    Ok(())
}

fn parse_region_arg(raw: &str) -> Result<CaptureRegion> {
    let parts: Vec<u16> = raw
        .split(',')
        .map(|s| s.trim().parse::<u16>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("region 格式須為 x,y,width,height")?;
    if parts.len() != 4 {
        bail!("region 格式須為 x,y,width,height");
    }
    Ok(CaptureRegion {
        x: parts[0],
        y: parts[1],
        width: parts[2],
        height: parts[3],
    })
}

fn load_runtime_for_cli(api_file: Option<&str>) -> Result<AutomationRuntimeInfo> {
    let path = api_file
        .map(PathBuf::from)
        .unwrap_or_else(|| default_data_dir().join(RUNTIME_FILE_NAME));
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "無法讀取自動化 API 資訊（{}），請確認 MistRDP 已開啟本機 AI 自動化 API 或 --automation-daemon",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).context("無法解析 automation-api.json")
}

fn absolutize_cli_path(raw: &str) -> Result<String> {
    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok(raw.to_string());
    }
    let cwd = std::env::current_dir().context("無法取得目前工作目錄")?;
    Ok(cwd.join(p).display().to_string())
}

fn run_ctl_cli(args: &[String]) -> std::result::Result<String, CtlError> {
    if args.is_empty() {
        return Err(anyhow!("用法：MistRDP --ctl <health|sessions|connect|status|disconnect|screenshot|wait-stable|wait-change|mouse|type|combo|trust-reset> ...").into());
    }
    let mut api_file: Option<String> = None;
    let mut filtered = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--api-file" {
            i += 1;
            api_file = Some(args.get(i).ok_or_else(|| anyhow!("--api-file 缺少路徑"))?.clone());
        } else {
            filtered.push(args[i].clone());
        }
        i += 1;
    }
    if filtered.is_empty() {
        return Err(anyhow!("缺少子指令").into());
    }
    let cmd = filtered[0].as_str();
    let rest = &filtered[1..];
    let info = load_runtime_for_cli(api_file.as_deref())?;

    let (method, path, body): (&str, String, Option<serde_json::Value>) = match cmd {
        "health" => ("GET", "/v1/health".into(), None),
        "sessions" => ("GET", "/v1/sessions".into(), None),
        "connect" => {
            let mut protocol = "rdp".to_string();
            let mut host = String::new();
            let mut port = 3389u16;
            let mut username = String::new();
            let mut domain: Option<String> = None;
            let mut password_file: Option<String> = None;
            let mut credential_target: Option<String> = None;
            let mut password_stdin = false;
            let mut width = 1920u16;
            let mut height = 1080u16;
            let mut scale = 100u32;
            let mut expected_fp: Option<String> = None;
            let mut timeout_ms = 20_000u64;
            let mut device_id: Option<String> = None;
            let mut direct: Option<String> = None;
            let mut relays: Vec<String> = Vec::new();
            let mut no_wait = false;
            let mut rdp_flags_used: Vec<&'static str> = Vec::new();
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    s if s == "--password"
                        || s == "-p"
                        || s.starts_with("--password=")
                        || s.starts_with("-p=") =>
                    {
                        return Err(anyhow!("基於安全考量禁止在指令參數傳遞明文密碼，請改用 --password-file、--credential-target 或 --password-stdin").into());
                    }
                    "--protocol" => { k += 1; protocol = rest.get(k).ok_or_else(|| anyhow!("--protocol 缺少值"))?.to_ascii_lowercase(); }
                    "--host" => { k += 1; rdp_flags_used.push("--host"); host = rest.get(k).ok_or_else(|| anyhow!("--host 缺少值"))?.clone(); }
                    "--port" => { k += 1; rdp_flags_used.push("--port"); port = rest.get(k).ok_or_else(|| anyhow!("--port 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--user" | "--username" => { k += 1; rdp_flags_used.push("--user"); username = rest.get(k).ok_or_else(|| anyhow!("--user 缺少值"))?.clone(); }
                    "--domain" => { k += 1; rdp_flags_used.push("--domain"); domain = Some(rest.get(k).ok_or_else(|| anyhow!("--domain 缺少值"))?.clone()); }
                    "--password-file" => {
                        k += 1;
                        let raw_p = rest.get(k).ok_or_else(|| anyhow!("--password-file 缺少值"))?;
                        password_file = Some(absolutize_cli_path(raw_p)?);
                    }
                    "--credential-target" => { k += 1; credential_target = Some(rest.get(k).ok_or_else(|| anyhow!("--credential-target 缺少值"))?.clone()); }
                    "--password-stdin" => { password_stdin = true; }
                    "--width" => { k += 1; rdp_flags_used.push("--width"); width = rest.get(k).ok_or_else(|| anyhow!("--width 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--height" => { k += 1; rdp_flags_used.push("--height"); height = rest.get(k).ok_or_else(|| anyhow!("--height 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--scale" => { k += 1; rdp_flags_used.push("--scale"); scale = rest.get(k).ok_or_else(|| anyhow!("--scale 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--fingerprint" => { k += 1; rdp_flags_used.push("--fingerprint"); expected_fp = Some(rest.get(k).ok_or_else(|| anyhow!("--fingerprint 缺少值"))?.clone()); }
                    "--timeout-ms" => { k += 1; timeout_ms = rest.get(k).ok_or_else(|| anyhow!("--timeout-ms 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--device-id" => { k += 1; device_id = Some(rest.get(k).ok_or_else(|| anyhow!("--device-id 缺少值"))?.clone()); }
                    "--direct" => { k += 1; direct = Some(rest.get(k).ok_or_else(|| anyhow!("--direct 缺少值"))?.clone()); }
                    "--relay" => { k += 1; relays.push(rest.get(k).ok_or_else(|| anyhow!("--relay 缺少值"))?.clone()); }
                    "--no-wait" => { no_wait = true; }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if protocol != "rdp" && protocol != "ms" {
                return Err(anyhow!("不支援的 --protocol：{protocol}（僅支援 rdp 或 ms）").into());
            }
            if protocol == "rdp" {
                if device_id.is_some() || direct.is_some() || !relays.is_empty() {
                    return Err(anyhow!("--device-id、--direct、--relay 僅適用於 --protocol ms").into());
                }
            } else if !rdp_flags_used.is_empty() {
                return Err(anyhow!("{} 僅適用於 --protocol rdp", rdp_flags_used.join("、")).into());
            }
            let mut stdin_pwd = if password_stdin {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(anyhow::Error::from)?;
                let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
                s.zeroize();
                Some(trimmed)
            } else {
                None
            };
            let payload = if protocol == "ms" {
                let mut obj = serde_json::Map::new();
                obj.insert("protocol".into(), serde_json::json!("ms"));
                obj.insert("device_id".into(), serde_json::json!(device_id));
                obj.insert("direct".into(), serde_json::json!(direct));
                if !relays.is_empty() {
                    obj.insert("relays".into(), serde_json::json!(relays));
                }
                obj.insert("password_file".into(), serde_json::json!(password_file));
                obj.insert("credential_target".into(), serde_json::json!(credential_target));
                obj.insert("password".into(), serde_json::json!(stdin_pwd));
                obj.insert("timeout_ms".into(), serde_json::json!(timeout_ms));
                obj.insert("wait".into(), serde_json::json!(!no_wait));
                serde_json::Value::Object(obj)
            } else {
                serde_json::json!({
                    "protocol": "rdp",
                    "wait": !no_wait,
                    "host": host,
                    "port": port,
                    "username": username,
                    "domain": domain,
                    "password_file": password_file,
                    "credential_target": credential_target,
                    "password": stdin_pwd,
                    "width": width,
                    "height": height,
                    "scale": scale,
                    "expected_fingerprint": expected_fp,
                    "timeout_ms": timeout_ms,
                })
            };
            if let Some(ref mut p) = stdin_pwd {
                p.zeroize();
            }
            ("POST", "/v1/sessions".into(), Some(payload))
        }
        "status" => {
            let sid = parse_required_opt(rest, "--session")?;
            ("GET", format!("/v1/sessions/{}", percent_encode_segment(&sid)), None)
        }
        "disconnect" => {
            let sid = parse_required_opt(rest, "--session")?;
            ("DELETE", format!("/v1/sessions/{}", percent_encode_segment(&sid)), None)
        }
        "screenshot" => {
            let mut sid = String::new();
            let mut out: Option<String> = None;
            let mut region: Option<CaptureRegion> = None;
            let mut hide_cursor = true;
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    "--out" => {
                        k += 1;
                        let raw_p = rest.get(k).ok_or_else(|| anyhow!("--out 缺少值"))?;
                        out = Some(absolutize_cli_path(raw_p)?);
                    }
                    "--region" => { k += 1; region = Some(parse_region_arg(rest.get(k).ok_or_else(|| anyhow!("--region 缺少值"))?)?); }
                    "--hide-cursor" => { hide_cursor = true; }
                    "--show-cursor" => { hide_cursor = false; }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() { return Err(anyhow!("缺少 --session").into()); }
            (
                "POST",
                format!("/v1/sessions/{}/screenshot", percent_encode_segment(&sid)),
                Some(serde_json::json!({
                    "output_path": out,
                    "region": region,
                    "hide_cursor": hide_cursor,
                })),
            )
        }
        "wait-stable" => {
            let mut sid = String::new();
            let mut stable_ms = 400u64;
            let mut timeout_ms = 10_000u64;
            let mut region: Option<CaptureRegion> = None;
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    "--stable-ms" => { k += 1; stable_ms = rest.get(k).ok_or_else(|| anyhow!("--stable-ms 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--timeout-ms" => { k += 1; timeout_ms = rest.get(k).ok_or_else(|| anyhow!("--timeout-ms 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--region" => { k += 1; region = Some(parse_region_arg(rest.get(k).ok_or_else(|| anyhow!("--region 缺少值"))?)?); }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() { return Err(anyhow!("缺少 --session").into()); }
            (
                "POST",
                format!("/v1/sessions/{}/wait_stable", percent_encode_segment(&sid)),
                Some(serde_json::json!({
                    "stable_ms": stable_ms,
                    "timeout_ms": timeout_ms,
                    "region": region,
                })),
            )
        }
        "wait-change" => {
            let mut sid = String::new();
            let mut since_seq: Option<u64> = None;
            let mut timeout_ms = 10_000u64;
            let mut region: Option<CaptureRegion> = None;
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    "--since-seq" => { k += 1; since_seq = Some(rest.get(k).ok_or_else(|| anyhow!("--since-seq 缺少值"))?.parse().map_err(anyhow::Error::from)?); }
                    "--timeout-ms" => { k += 1; timeout_ms = rest.get(k).ok_or_else(|| anyhow!("--timeout-ms 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--region" => { k += 1; region = Some(parse_region_arg(rest.get(k).ok_or_else(|| anyhow!("--region 缺少值"))?)?); }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() { return Err(anyhow!("缺少 --session").into()); }
            (
                "POST",
                format!("/v1/sessions/{}/wait_for_change", percent_encode_segment(&sid)),
                Some(serde_json::json!({
                    "since_seq": since_seq,
                    "timeout_ms": timeout_ms,
                    "region": region,
                })),
            )
        }
        "mouse" => {
            let mut sid = String::new();
            let mut action = String::new();
            let mut x = 0u16;
            let mut y = 0u16;
            let mut button: Option<String> = None;
            let mut to_x: Option<u16> = None;
            let mut to_y: Option<u16> = None;
            let mut delta_y: Option<i16> = None;
            let mut delta_x: Option<i16> = None;
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    "--action" => { k += 1; action = rest.get(k).ok_or_else(|| anyhow!("--action 缺少值"))?.clone(); }
                    "--x" => { k += 1; x = rest.get(k).ok_or_else(|| anyhow!("--x 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--y" => { k += 1; y = rest.get(k).ok_or_else(|| anyhow!("--y 缺少值"))?.parse().map_err(anyhow::Error::from)?; }
                    "--button" => { k += 1; button = Some(rest.get(k).ok_or_else(|| anyhow!("--button 缺少值"))?.clone()); }
                    "--to-x" => { k += 1; to_x = Some(rest.get(k).ok_or_else(|| anyhow!("--to-x 缺少值"))?.parse().map_err(anyhow::Error::from)?); }
                    "--to-y" => { k += 1; to_y = Some(rest.get(k).ok_or_else(|| anyhow!("--to-y 缺少值"))?.parse().map_err(anyhow::Error::from)?); }
                    "--delta-y" => { k += 1; delta_y = Some(rest.get(k).ok_or_else(|| anyhow!("--delta-y 缺少值"))?.parse().map_err(anyhow::Error::from)?); }
                    "--delta-x" => { k += 1; delta_x = Some(rest.get(k).ok_or_else(|| anyhow!("--delta-x 缺少值"))?.parse().map_err(anyhow::Error::from)?); }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() || action.is_empty() { return Err(anyhow!("缺少 --session 或 --action").into()); }
            (
                "POST",
                format!("/v1/sessions/{}/mouse", percent_encode_segment(&sid)),
                Some(serde_json::json!({
                    "action": action,
                    "x": x,
                    "y": y,
                    "button": button,
                    "to_x": to_x,
                    "to_y": to_y,
                    "delta_y": delta_y,
                    "delta_x": delta_x,
                })),
            )
        }
        "type" => {
            let mut sid = String::new();
            let mut text: Option<String> = None;
            let mut text_stdin = false;
            let mut is_secret = false;
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    "--text" => { k += 1; text = Some(rest.get(k).ok_or_else(|| anyhow!("--text 缺少值"))?.clone()); }
                    "--text-stdin" => { text_stdin = true; }
                    "--secret" => { is_secret = true; }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() { return Err(anyhow!("缺少 --session").into()); }
            if is_secret && text.is_some() {
                return Err(anyhow!("輸入密碼請使用 --text-stdin --secret，避免明文出現在指令列").into());
            }
            let mut content = if text_stdin {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(anyhow::Error::from)?;
                let trimmed = s.trim_end_matches(&['\r', '\n'][..]).to_string();
                s.zeroize();
                trimmed
            } else {
                text.ok_or_else(|| anyhow!("請提供 --text 或 --text-stdin"))?
            };
            let payload = serde_json::json!({ "text": content, "is_secret": is_secret });
            content.zeroize();
            (
                "POST",
                format!("/v1/sessions/{}/keyboard/text", percent_encode_segment(&sid)),
                Some(payload),
            )
        }
        "combo" => {
            let mut sid = String::new();
            let mut combo = String::new();
            let mut k = 0;
            while k < rest.len() {
                match rest[k].as_str() {
                    "--session" => { k += 1; sid = rest.get(k).ok_or_else(|| anyhow!("--session 缺少值"))?.clone(); }
                    other if !other.starts_with('-') && combo.is_empty() => { combo = other.to_string(); }
                    other => return Err(anyhow!("未知參數：{other}").into()),
                }
                k += 1;
            }
            if sid.is_empty() || combo.is_empty() { return Err(anyhow!("用法：--ctl combo --session <id> <Alt+Tab>").into()); }
            (
                "POST",
                format!("/v1/sessions/{}/keyboard/combo", percent_encode_segment(&sid)),
                Some(serde_json::json!({ "combo": combo })),
            )
        }
        "trust-reset" => {
            let host_port = rest.first().ok_or_else(|| anyhow!("用法：--ctl trust-reset <host:port>"))?;
            ("DELETE", format!("/v1/known-hosts/{}", percent_encode_segment(host_port)), None)
        }
        other => return Err(anyhow!("未知子指令：{other}").into()),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)?;
    rt.block_on(send_loopback_http(&info, method, &path, body.as_ref()))
}

fn parse_required_opt(args: &[String], flag: &str) -> Result<String> {
    let pos = args
        .iter()
        .position(|a| a == flag)
        .ok_or_else(|| anyhow!("缺少 {flag}"))?;
    args.get(pos + 1)
        .cloned()
        .ok_or_else(|| anyhow!("{flag} 缺少值"))
}

async fn send_loopback_http(
    info: &AutomationRuntimeInfo,
    method: &str,
    path: &str,
    body: Option<&serde_json::Value>,
) -> std::result::Result<String, CtlError> {
    let mut stream = TcpStream::connect(("127.0.0.1", info.port))
        .await
        .with_context(|| format!("無法連到本機自動化 API（127.0.0.1:{}）", info.port))?;
    let mut payload = match body {
        Some(v) => serde_json::to_vec(v).map_err(anyhow::Error::from)?,
        None => Vec::new(),
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        info.port,
        info.token,
        payload.len()
    );
    stream.write_all(head.as_bytes()).await.map_err(anyhow::Error::from)?;
    if !payload.is_empty() {
        let res = stream.write_all(&payload).await;
        payload.zeroize();
        res.map_err(anyhow::Error::from)?;
    }
    stream.flush().await.map_err(anyhow::Error::from)?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.map_err(anyhow::Error::from)?;
    let body_start = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .ok_or_else(|| anyhow!("無效的 HTTP 回應"))?;
    let status_line = std::str::from_utf8(&resp[..body_start])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let body_str = String::from_utf8_lossy(&resp[body_start..]).trim().to_string();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    if status_code >= 400 {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body_str) {
            if val.get("error_code").is_some() {
                return Err(CtlError::ApiJson(body_str));
            }
        }
        return Err(anyhow!("{body_str}").into());
    }
    Ok(body_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdp::{classify_automation_error, extract_region_rgba, hash_region_rgba};

    #[test]
    fn known_hosts_tofu_pins_first_and_rejects_mismatch() {
        let dir = std::env::temp_dir().join(format!("mistrdp-tofu-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = KnownHostsStore::load(dir.join("known-hosts.json"));

        // First connection trusts and persists fingerprint
        assert!(store
            .verify_or_trust("192.168.1.50", 3389, "sha256:aaaa1111", None)
            .is_ok());
        // Same fingerprint succeeds
        assert!(store
            .verify_or_trust("192.168.1.50", 3389, "sha256:AAAA1111", None)
            .is_ok());
        // Changed fingerprint MUST fail and must NOT overwrite stored pin
        assert!(store
            .verify_or_trust("192.168.1.50", 3389, "sha256:bbbb2222", None)
            .is_err());
        assert!(store
            .verify_or_trust("192.168.1.50", 3389, "sha256:aaaa1111", None)
            .is_ok());
        // Explicit reset allows trusting a rotated certificate
        assert!(store.remove("192.168.1.50:3389").unwrap());
        assert!(store
            .verify_or_trust("192.168.1.50", 3389, "sha256:bbbb2222", None)
            .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_combo_and_unicode_events_cover_chinese_and_system_keys() {
        for combo in [
            vec!["Win"],
            vec!["Alt", "Tab"],
            vec!["Win", "L"],
            vec!["Ctrl", "Alt", "Del"],
            vec!["Ctrl", "Alt", "End"],
        ] {
            let owned: Vec<String> = combo.iter().map(|s| s.to_string()).collect();
            let evs = build_combo_events(&owned).unwrap();
            assert_eq!(evs.len(), owned.len() * 2);
        }
        assert!(build_combo_events(&["NotAKey".into()]).is_err());

        let unicode = build_unicode_text_events("你好A\n");
        // '你' (2) + '好' (2) + 'A' (2) + Enter scancode (2) = 8 events
        assert_eq!(unicode.len(), 8);
    }

    #[test]
    fn png_encoding_and_region_hash_work_on_rgba_framebuffer() {
        let fb_w = 4u16;
        let fb_h = 4u16;
        let mut fb = vec![0u8; (fb_w * fb_h * 4) as usize];
        // Paint pixel (2, 1) red
        let off = (1 * 4 + 2) * 4;
        fb[off..off + 4].copy_from_slice(&[255, 0, 0, 255]);

        let region = CaptureRegion {
            x: 1,
            y: 1,
            width: 2,
            height: 2,
        };
        let (rx, ry, rw, rh, crop) = extract_region_rgba(&fb, fb_w, fb_h, Some(region)).unwrap();
        assert_eq!((rx, ry, rw, rh), (1, 1, 2, 2));
        let png = encode_rgba_png(&crop, rw, rh).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");

        let (_, _, h1) = hash_region_rgba(&fb, fb_w, fb_h, Some(region)).unwrap();
        // Mutating pixel outside the region does NOT change the region hash
        fb[0] = 99;
        let (_, _, h2) = hash_region_rgba(&fb, fb_w, fb_h, Some(region)).unwrap();
        assert_eq!(h1, h2);
        // Mutating pixel inside the region DOES change the region hash
        fb[off + 1] = 128;
        let (_, _, h3) = hash_region_rgba(&fb, fb_w, fb_h, Some(region)).unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn automation_error_classifier_separates_all_required_codes() {
        assert_eq!(classify_automation_error("STATUS_ACCOUNT_LOCKED_OUT 0xC0000234").0, "account_locked");
        assert_eq!(classify_automation_error("STATUS_LOGON_TYPE_NOT_GRANTED 0xC000015B").0, "no_remote_permission");
        assert_eq!(classify_automation_error("STATUS_LOGON_FAILURE 0xC000006D").0, "auth_failed");
        assert_eq!(classify_automation_error("[CERT_MISMATCH] changed").0, "cert_fingerprint_mismatch");
        assert_eq!(classify_automation_error("TCP 連線失敗：connection refused").0, "host_unreachable");

        // IronRDP ErrorInfo prose sentences (GracefulDisconnectReason::Other)
        let fresh_creds = "Other(\"[Protocol independent error] The server does not accept saved user credentials and requires that the user enter their credentials for each connection\")";
        let insuff_priv = "Other(\"[Protocol independent error] The user cannot connect to the server due to insufficient access privileges\")";
        let server_denied = "Other(\"[Protocol independent error] The server denied the connection\")";
        assert_eq!(classify_automation_error(fresh_creds).0, "auth_failed");
        assert_eq!(classify_automation_error(insuff_priv).0, "no_remote_permission");
        assert_eq!(classify_automation_error(server_denied).0, "no_remote_permission");
        assert_eq!(crate::rdp::classify_error_text(fresh_creds).0, "AUTH_FAILED");
        assert_eq!(crate::rdp::classify_error_text(insuff_priv).0, "AUTH_FAILED");
        assert_eq!(crate::rdp::classify_error_text(server_denied).0, "AUTH_FAILED");
    }

    #[test]
    fn audit_logger_and_private_file_permissions_work() {
        let dir = std::env::temp_dir().join(format!("mistrdp-audit-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_file = dir.join("automation-api.json");
        write_private_text(&secret_file, "{\"token\":\"abc\"}\n").unwrap();
        assert!(secret_file.exists());

        let log_path = dir.join("automation-audit.jsonl");
        let logger = AuditLogger::new(log_path.clone());
        logger.record(
            Some("auto-1"),
            "keyboard_text",
            serde_json::json!({ "is_secret": true, "text": "[REDACTED]" }),
            true,
            None,
            None,
            5,
        );
        let content = std::fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("[REDACTED]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn percent_encoding_ipv6_and_chunked_decoding_work() {
        assert_eq!(KnownHostsStore::host_key("::1", 3389), "[::1]:3389");
        assert_eq!(KnownHostsStore::host_key("[::1]", 3389), "[::1]:3389");
        let enc = percent_encode_segment("[::1]:3389");
        assert_eq!(percent_decode(&enc).unwrap(), "[::1]:3389");
        assert_eq!(percent_decode("host%3A3389").unwrap(), "host:3389");

        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
        assert_eq!(decode_chunked_body(chunked).unwrap().unwrap(), b"hello world");
        assert_eq!(parse_key_scancode(" "), Some((0x39, false)));
    }

    #[test]
    fn loopback_http_server_enforces_token_and_health_contract() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("mistrdp-api-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let hub = rt.block_on(crate::ws_stream::StreamHub::start()).unwrap();
        let rdp = RdpManager::new(hub, rt.handle().clone());
        let mut mgr = AutomationManager::load_with_autostart(dir.clone(), rdp, rt.handle().clone(), "headless", false);
        let info = mgr.start_server(0).unwrap();

        // Wrong token rejected with structured 401 unauthorized JSON
        let mut bad_info = info.clone();
        bad_info.token = "wrong-token".into();
        let err = rt.block_on(send_loopback_http(&bad_info, "GET", "/v1/health", None));
        assert!(matches!(err, Err(CtlError::ApiJson(ref s)) if s.contains("\"unauthorized\"")));

        // Valid token gets health payload with empty sessions
        let ok = rt
            .block_on(send_loopback_http(&info, "GET", "/v1/health", None))
            .ok()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["api_version"], API_VERSION);
        assert_eq!(json["sessions"].as_array().unwrap().len(), 0);

        // Unknown session ID (e.g. a manual GUI tab) is strictly rejected with 404
        let unknown = rt.block_on(send_loopback_http(
            &info,
            "GET",
            "/v1/sessions/manual-main-pc",
            None,
        ));
        assert!(matches!(unknown, Err(CtlError::ApiJson(ref s)) if s.contains("\"session_not_found\"")));

        // Percent-encoded known-hosts delete route decodes properly
        let reset_ok = rt
            .block_on(send_loopback_http(
                &info,
                "DELETE",
                "/v1/known-hosts/%5B%3A%3A1%5D%3A3389",
                None,
            ))
            .ok()
            .unwrap();
        let reset_json: serde_json::Value = serde_json::from_str(&reset_ok).unwrap();
        assert_eq!(reset_json["host_port"], "[::1]:3389");

        // App lock blocks authenticated API calls until unlocked
        mgr.set_app_locked(true);
        let locked_err = rt.block_on(send_loopback_http(&info, "GET", "/v1/health", None));
        assert!(matches!(locked_err, Err(CtlError::ApiJson(ref s)) if s.contains("\"app_locked\"")));
        mgr.set_app_locked(false);
        let unlocked_ok = rt
            .block_on(send_loopback_http(&info, "GET", "/v1/health", None))
            .ok()
            .unwrap();
        let unlocked_json: serde_json::Value = serde_json::from_str(&unlocked_ok).unwrap();
        assert_eq!(unlocked_json["ok"], true);

        mgr.stop_server();
        assert!(!dir.join(RUNTIME_FILE_NAME).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rdp_logon_notifications_map_to_notices_consent_denied_and_existing_errors() {
        use crate::rdp::{classify_logon_error, LogonErrorAction};
        use ironrdp_pdu::rdp::session_info::{
            LogonErrorNotificationData, LogonErrorNotificationDataErrorCode,
            LogonErrorNotificationType as T, LogonErrorsInfo,
        };
        let n = |ty: T, data: LogonErrorNotificationData| {
            classify_logon_error(&LogonErrorsInfo {
                error_type: ty,
                error_data: data,
            })
        };
        let sid = || LogonErrorNotificationData::SessionId(1);
        let notice = |s: &str| LogonErrorAction::Notice(s.to_string());
        // Waiting / informational notifications surface through logon_notice.
        assert_eq!(n(T::SessionContinue, sid()), notice("session_continue"));
        assert_eq!(n(T::SessionBusyOptions, sid()), notice("session_busy_options"));
        assert_eq!(n(T::BumpOptions, sid()), notice("bump_options"));
        assert_eq!(n(T::ReconnectOptions, sid()), notice("reconnect_options"));
        assert_eq!(n(T::SessionTerminate, sid()), LogonErrorAction::Clear);
        // Remote user answered "No" to the signed-in user's prompt.
        assert!(matches!(n(T::DisconnectRefused, sid()), LogonErrorAction::ConsentDenied(_)));
        // Definite rejections reuse existing automation error codes.
        assert!(matches!(n(T::NoPermission, sid()), LogonErrorAction::Failure("no_remote_permission", _)));
        assert!(matches!(n(T::AccessDenied, sid()), LogonErrorAction::Failure("no_remote_permission", _)));
        assert!(matches!(n(T::NtStatus(0xC000_0234), sid()), LogonErrorAction::Failure("account_locked", _)));
        assert!(matches!(n(T::NtStatus(0xC000_006D), sid()), LogonErrorAction::Failure("auth_failed", _)));
        assert!(matches!(n(T::NtStatus(0xC000_006A), sid()), LogonErrorAction::Failure("auth_failed", _)));
        assert!(matches!(n(T::NtStatus(0xC000_0072), sid()), LogonErrorAction::Failure("auth_failed", _)));
        assert!(matches!(n(T::NtStatus(0xC000_015B), sid()), LogonErrorAction::Failure("no_remote_permission", _)));
        assert!(matches!(n(T::NtStatus(0xC000_0022), sid()), LogonErrorAction::Failure("no_remote_permission", _)));
        // Password expired / must change and unknown NTSTATUS keep the connection alive.
        assert_eq!(n(T::NtStatus(0xC000_0224), sid()), notice("password_change_required"));
        assert_eq!(n(T::NtStatus(0xC000_0071), sid()), notice("password_expired"));
        assert_eq!(n(T::NtStatus(0xC000_1234), sid()), notice("ntstatus_0xc0001234"));

        let ec = |c| LogonErrorNotificationData::ErrorCode(c);
        use LogonErrorNotificationDataErrorCode as C;
        // error_data is honoured: warning-class data never becomes a failure.
        assert_eq!(n(T::NtStatus(0xC000_006D), ec(C::Warning)), notice("logon_warning"));
        assert_eq!(n(T::AccessDenied, ec(C::Warning)), notice("logon_warning"));
        assert_eq!(n(T::NtStatus(0xC000_006D), ec(C::FailedUpdatePassword)), notice("password_change_required"));
        assert_eq!(n(T::NtStatus(0xC000_006D), ec(C::FailedOther)), notice("logon_failed_other"));
        assert_eq!(n(T::DisconnectRefused, ec(C::FailedOther)), notice("logon_failed_other"));
        // Explicit bad password: AccessDenied/unknown NTSTATUS becomes auth_failed; already
        // definite failures (locked/disabled/no permission) keep their specific code.
        assert!(matches!(n(T::AccessDenied, ec(C::FailedBadPassword)), LogonErrorAction::Failure("auth_failed", _)));
        assert!(matches!(n(T::NtStatus(0xC000_1234), ec(C::FailedBadPassword)), LogonErrorAction::Failure("auth_failed", _)));
        assert!(matches!(n(T::NtStatus(0xC000_0234), ec(C::FailedBadPassword)), LogonErrorAction::Failure("account_locked", _)));
        assert!(matches!(n(T::NoPermission, ec(C::FailedBadPassword)), LogonErrorAction::Failure("no_remote_permission", _)));

        // Markers produced by the RDP session classifier.
        assert_eq!(classify_automation_error("[LOGON_CONSENT_DENIED] user said no").0, "consent_denied");
        assert_eq!(classify_automation_error("[no_remote_permission] denied").0, "no_remote_permission");
        assert_eq!(classify_automation_error("[account_locked] locked").0, "account_locked");
        assert_eq!(classify_automation_error("[auth_failed] bad password").0, "auth_failed");
        assert_eq!(classify_automation_error("[rdp_error] other").0, "rdp_error");
    }

    #[test]
    fn gui_rdp_logon_errors_are_always_warn_only_while_automation_maps_them() {
        use crate::rdp::{logon_error_disposition, LogonErrorDisposition};
        use ironrdp_pdu::rdp::session_info::{
            LogonErrorNotificationData as D, LogonErrorNotificationDataErrorCode as C,
            LogonErrorNotificationType as T, LogonErrorsInfo,
        };
        let cases: Vec<LogonErrorsInfo> = vec![
            LogonErrorsInfo { error_type: T::SessionContinue, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::SessionBusyOptions, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::BumpOptions, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::ReconnectOptions, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::SessionTerminate, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::DisconnectRefused, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::NoPermission, error_data: D::SessionId(1) },
            LogonErrorsInfo { error_type: T::AccessDenied, error_data: D::ErrorCode(C::FailedBadPassword) },
            LogonErrorsInfo { error_type: T::NtStatus(0xC000_006D), error_data: D::ErrorCode(C::FailedBadPassword) },
            LogonErrorsInfo { error_type: T::NtStatus(0xC000_0234), error_data: D::SessionId(0) },
            LogonErrorsInfo { error_type: T::NtStatus(0xC000_0224), error_data: D::ErrorCode(C::FailedUpdatePassword) },
            LogonErrorsInfo { error_type: T::NtStatus(0xC000_1234), error_data: D::ErrorCode(C::FailedOther) },
        ];
        // Manual GUI sessions never end because of any logon notification; all stay warnings.
        for info in &cases {
            assert_eq!(
                logon_error_disposition(info, false),
                LogonErrorDisposition::WarnOnly,
                "GUI must only warn for {info:?}"
            );
        }
        // Automation sessions map them, but warnings/password-change/unknown only set notices.
        assert_eq!(
            logon_error_disposition(&cases[9], true),
            LogonErrorDisposition::Failure("account_locked", "帳號已被鎖定 (0xC0000234)".into())
        );
        assert_eq!(
            logon_error_disposition(&cases[10], true),
            LogonErrorDisposition::Notice("password_change_required".into())
        );
        assert_eq!(
            logon_error_disposition(&cases[11], true),
            LogonErrorDisposition::Notice("logon_failed_other".into())
        );
        assert!(matches!(
            logon_error_disposition(&cases[5], true),
            LogonErrorDisposition::ConsentDenied(_)
        ));
    }

    #[test]
    fn connect_request_field_validation_separates_protocols() {
        let ms_req: ConnectRequest = serde_json::from_value(serde_json::json!({
            "protocol": "ms",
            "direct": "127.0.0.1:7777",
            "password_file": "pw.txt"
        }))
        .unwrap();
        assert!(ms_req.rdp_only_fields().is_empty());
        assert_eq!(ms_req.ms_only_fields(), vec!["direct"]);

        let ms_with_rdp: ConnectRequest = serde_json::from_value(serde_json::json!({
            "protocol": "ms",
            "direct": "127.0.0.1:7777",
            "host": "10.0.0.1",
            "width": 1280,
            "clipboard_enabled": true
        }))
        .unwrap();
        assert_eq!(ms_with_rdp.rdp_only_fields(), vec!["host", "width", "clipboard_enabled"]);

        let rdp_req: ConnectRequest = serde_json::from_value(serde_json::json!({
            "host": "10.0.0.1"
        }))
        .unwrap();
        assert!(rdp_req.protocol.is_none());
        assert!(rdp_req.ms_only_fields().is_empty());
        assert_eq!(rdp_req.rdp_only_fields(), vec!["host"]);

        let rdp_with_ms: ConnectRequest = serde_json::from_value(serde_json::json!({
            "protocol": "rdp",
            "host": "10.0.0.1",
            "device_id": "12345678",
            "relays": ["relay.invalid"]
        }))
        .unwrap();
        assert_eq!(rdp_with_ms.ms_only_fields(), vec!["device_id", "relays"]);
    }

    #[cfg(windows)]
    mod ms_tests;
}
