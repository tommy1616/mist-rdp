//! 開機自動啟動與系統匣偏好設定。
//!
//! 偏好存在 `<app_data_dir>/startup-settings.json`（不進加密保管庫，解鎖前就要讀得到）。
//! Windows 使用 HKCU Run 機碼（免 UAC）；macOS 使用 LaunchAgents plist（相容臨時簽章 `.app`）。

use crate::vault::write_atomic_text;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const PREFS_FILE_NAME: &str = "startup-settings.json";
#[cfg_attr(not(windows), allow(dead_code))]
pub const WINDOWS_RUN_VALUE_NAME: &str = "MistRDP";
#[cfg_attr(not(windows), allow(dead_code))]
pub const WINDOWS_RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg_attr(not(windows), allow(dead_code))]
pub const WINDOWS_APPROVED_KEY_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MACOS_LAUNCH_AGENT_LABEL: &str = "pw.shxj.mistrdp";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct StartupPrefs {
    pub start_minimized: bool,
    pub close_to_tray: bool,
}

impl Default for StartupPrefs {
    fn default() -> Self {
        Self {
            start_minimized: true,
            close_to_tray: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub start_minimized: bool,
    pub close_to_tray: bool,
    pub network_drive_warning: bool,
    pub launch_path: String,
}

pub struct AutostartManager {
    path: PathBuf,
    prefs: StartupPrefs,
}

impl AutostartManager {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(PREFS_FILE_NAME);
        let prefs = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<StartupPrefs>(&text)
                .with_context(|| format!("無法解析開機啟動設定：{}", path.display()))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => StartupPrefs::default(),
            Err(err) => {
                return Err(err).with_context(|| format!("無法讀取開機啟動設定：{}", path.display()));
            }
        };
        Ok(Self { path, prefs })
    }

    pub fn with_defaults(dir: &Path) -> Self {
        Self {
            path: dir.join(PREFS_FILE_NAME),
            prefs: StartupPrefs::default(),
        }
    }

    pub fn prefs(&self) -> &StartupPrefs {
        &self.prefs
    }

    pub fn status(&self) -> AutostartStatus {
        let exe = current_exe();
        let supported = platform::SUPPORTED;
        AutostartStatus {
            supported,
            enabled: supported && platform::is_enabled(),
            start_minimized: self.prefs.start_minimized,
            close_to_tray: self.prefs.close_to_tray,
            network_drive_warning: supported && platform::network_drive_warning(&exe),
            launch_path: exe.display().to_string(),
        }
    }

    pub fn set(
        &mut self,
        enabled: bool,
        start_minimized: bool,
        close_to_tray: bool,
    ) -> Result<AutostartStatus> {
        let exe = current_exe();
        if enabled && !platform::SUPPORTED {
            anyhow::bail!("此平台不支援開機自動啟動");
        }
        platform::apply_enabled(enabled, &exe)?;
        self.save_prefs(StartupPrefs {
            start_minimized,
            close_to_tray,
        })?;
        Ok(self.status())
    }

    pub fn refresh_registered_path_if_enabled(&self) {
        if !platform::SUPPORTED {
            return;
        }
        platform::refresh_if_enabled(&current_exe());
    }

    fn save_prefs(&mut self, prefs: StartupPrefs) -> Result<()> {
        let mut text = serde_json::to_string_pretty(&prefs)?;
        text.push('\n');
        write_atomic_text(&self.path, &text)?;
        self.prefs = prefs;
        Ok(())
    }
}

fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("MistRDP"))
}

/// Windows Run 值資料：`"<exe>" --autostart`。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_run_command(exe: &Path) -> String {
    format!("\"{}\" --autostart", exe.display())
}

/// 從 Run 值解析出執行檔路徑；支援帶引號含空白路徑與未加引號的舊格式。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_windows_run_exe(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let exe = rest[..end].trim();
        return (!exe.is_empty()).then(|| exe.to_string());
    }
    const SUFFIX: &str = " --autostart";
    let without_args = if trimmed.len() >= SUFFIX.len()
        && trimmed.to_ascii_lowercase().ends_with(SUFFIX)
    {
        trimmed[..trimmed.len() - SUFFIX.len()].trim_end()
    } else {
        trimmed
    };
    (!without_args.is_empty()).then(|| without_args.to_string())
}

/// `StartupApproved\Run` 二進位值的啟用判斷：第一個 byte 為奇數代表使用者已停用。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_startup_approved_enabled(bytes: &[u8]) -> bool {
    match bytes.first() {
        Some(first) => first % 2 == 0,
        None => true,
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// macOS LaunchAgent plist：`<exe> --autostart`，登入時載入一次但不長駐看門（KeepAlive=false）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_macos_launch_agent_plist(exe_path: &str) -> String {
    let exe = escape_xml(exe_path);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{MACOS_LAUNCH_AGENT_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{exe}</string>
		<string>--autostart</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
</dict>
</plist>
"#
    )
}

/// 依 FreeDesktop Exec 規範跳脫雙引號內的程式路徑：`\`、`"`、`` ` ``、`$` 前加反斜線，
/// `%` 改寫為 `%%`（避免被當成欄位代碼）。
fn escape_desktop_exec_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out
}

/// Linux XDG autostart 的 `.desktop` 內容：`"<exe>" --autostart`。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_linux_desktop_entry(exe: &Path) -> String {
    let exec = escape_desktop_exec_quoted(&exe.to_string_lossy());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=MistRDP\n\
         Comment=MistRDP Remote Desktop Client\n\
         Exec=\"{exec}\" --autostart\n\
         Icon=mistrdp\n\
         Terminal=false\n\
         Categories=Network;RemoteAccess;\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// 判斷字串是否為網路路徑（UNC `\\server\share` 或 `\\?\UNC\`）；`\\?\C:\` 本機長路徑不算。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_network_path_str(path: &str) -> bool {
    let path = path.trim();
    let lower = path.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") {
        return true;
    }
    if path.starts_with(r"\\?\") || path.starts_with(r"\\.\") {
        return false;
    }
    path.starts_with(r"\\")
}

#[cfg(windows)]
mod platform {
    use super::*;
    use anyhow::ensure;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_BINARY, REG_SZ, RegCloseKey,
        RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    pub(super) const SUPPORTED: bool = true;
    /// `GetDriveTypeW` 回傳值，windows-sys 沒有常數。
    const DRIVE_REMOTE: u32 = 4;

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open_key(path: &str, access: u32) -> Option<RegKey> {
        let mut key: HKEY = std::ptr::null_mut();
        let path_w = wide(path);
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path_w.as_ptr(), 0, access, &mut key) };
        (status == ERROR_SUCCESS && !key.is_null()).then_some(RegKey(key))
    }

    fn query_raw(key: &RegKey, name: &str, want_type: u32) -> Option<Vec<u8>> {
        let name_w = wide(name);
        let mut value_type: u32 = 0;
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS || value_type != want_type || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut value_type,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        (status == ERROR_SUCCESS && value_type == want_type).then(|| {
            buf.truncate(size as usize);
            buf
        })
    }

    fn read_run_value() -> Option<String> {
        let key = open_key(WINDOWS_RUN_KEY_PATH, KEY_READ)?;
        let bytes = query_raw(&key, WINDOWS_RUN_VALUE_NAME, REG_SZ)?;
        let mut units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        if units.is_empty() {
            return None;
        }
        Some(String::from_utf16_lossy(&units))
    }

    fn write_run_value(value: &str) -> Result<()> {
        let key = open_key(WINDOWS_RUN_KEY_PATH, KEY_WRITE)
            .context("無法開啟 Windows 開機啟動登錄機碼")?;
        let units: Vec<u16> = wide(value);
        let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let name_w = wide(WINDOWS_RUN_VALUE_NAME);
        let status = unsafe {
            RegSetValueExW(
                key.0,
                name_w.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        ensure!(
            status == ERROR_SUCCESS,
            "無法寫入 Windows 開機啟動設定（錯誤碼 {status}）"
        );
        Ok(())
    }

    fn read_approved_bytes() -> Option<Vec<u8>> {
        let key = open_key(WINDOWS_APPROVED_KEY_PATH, KEY_READ)?;
        query_raw(&key, WINDOWS_RUN_VALUE_NAME, REG_BINARY)
    }

    fn delete_value(key_path: &str, name: &str) -> Result<()> {
        let Some(key) = open_key(key_path, KEY_WRITE) else {
            // 機碼不存在等同沒有這個值
            return Ok(());
        };
        let name_w = wide(name);
        let status = unsafe { RegDeleteValueW(key.0, name_w.as_ptr()) };
        ensure!(
            status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND,
            "無法移除開機啟動登錄值（錯誤碼 {status}）"
        );
        Ok(())
    }

    fn registered_exe() -> Option<String> {
        read_run_value().and_then(|raw| parse_windows_run_exe(&raw))
    }

    pub(super) fn is_enabled() -> bool {
        if registered_exe().is_none() {
            return false;
        }
        read_approved_bytes().map_or(true, |bytes| is_startup_approved_enabled(&bytes))
    }

    pub(super) fn apply_enabled(enabled: bool, exe: &Path) -> Result<()> {
        if enabled {
            write_run_value(&build_windows_run_command(exe))?;
            // 使用者曾在工作管理員停用會留在 StartupApproved，移除才能重新生效
            delete_value(WINDOWS_APPROVED_KEY_PATH, WINDOWS_RUN_VALUE_NAME)?;
        } else {
            delete_value(WINDOWS_RUN_KEY_PATH, WINDOWS_RUN_VALUE_NAME)?;
        }
        Ok(())
    }

    pub(super) fn refresh_if_enabled(exe: &Path) {
        if !is_enabled() {
            return;
        }
        let Some(registered) = registered_exe() else {
            return;
        };
        let current = exe.display().to_string();
        if same_windows_path(&registered, &current) {
            return;
        }
        if let Err(error) = write_run_value(&build_windows_run_command(exe)) {
            tracing::warn!(%error, "無法更新開機自動啟動的程式路徑");
        }
    }

    fn same_windows_path(a: &str, b: &str) -> bool {
        normalize_windows_path(a).eq_ignore_ascii_case(&normalize_windows_path(b))
    }

    fn normalize_windows_path(path: &str) -> &str {
        let path = path.trim();
        if let Some(rest) = path.strip_prefix(r"\\?\") {
            let mut chars = rest.chars();
            if matches!((chars.next(), chars.next()), (Some(letter), Some(':')) if letter.is_ascii_alphabetic())
            {
                return rest;
            }
        }
        path
    }

    fn drive_root(normalized: &str) -> Option<String> {
        let chars: Vec<char> = normalized.chars().take(3).collect();
        if chars.len() == 3
            && chars[0].is_ascii_alphabetic()
            && chars[1] == ':'
            && (chars[2] == '\\' || chars[2] == '/')
        {
            Some(format!("{}:\\", chars[0]))
        } else {
            None
        }
    }

    pub(super) fn network_drive_warning(exe: &Path) -> bool {
        let raw = exe.display().to_string();
        if is_network_path_str(&raw) {
            return true;
        }
        let Some(root) = drive_root(normalize_windows_path(&raw)) else {
            return false;
        };
        let root_w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let drive_type =
            unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root_w.as_ptr()) };
        drive_type == DRIVE_REMOTE
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    pub(super) const SUPPORTED: bool = true;

    fn plist_path() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library/LaunchAgents")
                .join(format!("{MACOS_LAUNCH_AGENT_LABEL}.plist"))
        })
    }

    pub(super) fn is_enabled() -> bool {
        plist_path().is_some_and(|path| path.is_file())
    }

    pub(super) fn apply_enabled(enabled: bool, exe: &Path) -> Result<()> {
        let path = plist_path().context("找不到家目錄，無法設定 LaunchAgent")?;
        if enabled {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("無法建立 LaunchAgents 目錄：{}", parent.display()))?;
            }
            let plist = build_macos_launch_agent_plist(&exe.display().to_string());
            std::fs::write(&path, plist)
                .with_context(|| format!("無法寫入 LaunchAgent：{}", path.display()))?;
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("無法移除 LaunchAgent：{}", path.display()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn refresh_if_enabled(exe: &Path) {
        if !is_enabled() {
            return;
        }
        let Some(path) = plist_path() else {
            return;
        };
        let desired = build_macos_launch_agent_plist(&exe.display().to_string());
        let current = std::fs::read_to_string(&path).unwrap_or_default();
        if current != desired {
            if let Err(error) = std::fs::write(&path, desired) {
                tracing::warn!(%error, "無法更新 LaunchAgent 的程式路徑");
            }
        }
    }

    pub(super) fn network_drive_warning(_exe: &Path) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    pub(super) const SUPPORTED: bool = true;
    const DESKTOP_FILE_NAME: &str = "pw.shxj.mistrdp.desktop";

    fn autostart_dir() -> Option<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
            return Some(PathBuf::from(xdg).join("autostart"));
        }
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(|home| PathBuf::from(home).join(".config/autostart"))
    }

    fn desktop_file_path() -> Option<PathBuf> {
        autostart_dir().map(|dir| dir.join(DESKTOP_FILE_NAME))
    }

    pub(super) fn is_enabled() -> bool {
        desktop_file_path().is_some_and(|path| path.is_file())
    }

    pub(super) fn apply_enabled(enabled: bool, exe: &Path) -> Result<()> {
        let path = desktop_file_path().context("找不到設定目錄，無法設定 XDG 自動啟動")?;
        if enabled {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("無法建立自動啟動目錄：{}", parent.display()))?;
            }
            std::fs::write(&path, build_linux_desktop_entry(exe))
                .with_context(|| format!("無法寫入 XDG 自動啟動檔：{}", path.display()))?;
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("無法移除 XDG 自動啟動檔：{}", path.display()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn refresh_if_enabled(exe: &Path) {
        if !is_enabled() {
            return;
        }
        let Some(path) = desktop_file_path() else {
            return;
        };
        let desired = build_linux_desktop_entry(exe);
        let current = std::fs::read_to_string(&path).unwrap_or_default();
        if current != desired {
            if let Err(error) = std::fs::write(&path, desired) {
                tracing::warn!(%error, "無法更新 XDG 自動啟動的程式路徑");
            }
        }
    }

    pub(super) fn network_drive_warning(_exe: &Path) -> bool {
        false
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use super::*;

    pub(super) const SUPPORTED: bool = false;

    pub(super) fn is_enabled() -> bool {
        false
    }

    pub(super) fn apply_enabled(enabled: bool, _exe: &Path) -> Result<()> {
        if enabled {
            anyhow::bail!("此平台不支援開機自動啟動");
        }
        Ok(())
    }

    pub(super) fn refresh_if_enabled(_exe: &Path) {}

    pub(super) fn network_drive_warning(_exe: &Path) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "mistrdp-autostart-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn windows_run_command_quotes_exe_with_spaces() {
        let exe = Path::new(r"C:\Program Files\MistRDP\MistRDP.exe");
        assert_eq!(
            build_windows_run_command(exe),
            r#""C:\Program Files\MistRDP\MistRDP.exe" --autostart"#
        );
    }

    #[test]
    fn parse_windows_run_exe_reads_quoted_and_unquoted_paths() {
        assert_eq!(
            parse_windows_run_exe(r#""C:\Program Files\MistRDP\MistRDP.exe" --autostart"#),
            Some(r"C:\Program Files\MistRDP\MistRDP.exe".to_string())
        );
        assert_eq!(
            parse_windows_run_exe(r#""D:\Mist RDP\MistRDP.exe""#),
            Some(r"D:\Mist RDP\MistRDP.exe".to_string())
        );
        assert_eq!(
            parse_windows_run_exe(r"C:\MistRDP\MistRDP.exe --autostart"),
            Some(r"C:\MistRDP\MistRDP.exe".to_string())
        );
        assert_eq!(
            parse_windows_run_exe(r"C:\Program Files\MistRDP\MistRDP.exe --autostart"),
            Some(r"C:\Program Files\MistRDP\MistRDP.exe".to_string())
        );
        assert_eq!(parse_windows_run_exe(""), None);
        assert_eq!(parse_windows_run_exe("   "), None);
        assert_eq!(parse_windows_run_exe(r#""""#), None);
        assert_eq!(parse_windows_run_exe(r#""C:\missing\close.quote"#), None);
        // 純函式輸出可以直接餵回來解析
        let exe = Path::new(r"C:\Users\Hong Jun\AppData\Local\MistRDP\MistRDP.exe");
        assert_eq!(
            parse_windows_run_exe(&build_windows_run_command(exe)),
            Some(exe.display().to_string())
        );
    }

    #[test]
    fn startup_approved_odd_first_byte_means_disabled() {
        assert!(is_startup_approved_enabled(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(is_startup_approved_enabled(&[0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_startup_approved_enabled(&[0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_startup_approved_enabled(&[0x07]));
        assert!(!is_startup_approved_enabled(&[0x01]));
        assert!(is_startup_approved_enabled(&[]));
    }

    #[test]
    fn macos_plist_contains_label_arguments_and_flags() {
        let plist = build_macos_launch_agent_plist("/Applications/MistRDP.app/Contents/MacOS/MistRDP");
        assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(plist.contains("<key>Label</key>"));
        assert!(plist.contains("<string>pw.shxj.mistrdp</string>"));
        assert!(plist.contains("<key>ProgramArguments</key>"));
        assert!(plist.contains("<string>/Applications/MistRDP.app/Contents/MacOS/MistRDP</string>"));
        assert!(plist.contains("<string>--autostart</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(plist.contains("<key>KeepAlive</key>\n\t<false/>"));
        assert!(plist.contains("</plist>"));
    }

    #[test]
    fn macos_plist_escapes_xml_special_characters() {
        let raw = r#"/Users/A&B <Mist> "RDP" 'x'/MistRDP.app/Contents/MacOS/MistRDP"#;
        let plist = build_macos_launch_agent_plist(raw);
        let escaped = "/Users/A&amp;B &lt;Mist&gt; &quot;RDP&quot; &apos;x&apos;/MistRDP.app/Contents/MacOS/MistRDP";
        assert!(plist.contains(&format!("<string>{escaped}</string>")));
        assert!(!plist.contains(raw));
        // DOCTYPE 的系統識別碼不能被動到
        assert!(plist.contains("http://www.apple.com/DTDs/PropertyList-1.0.dtd"));
    }

    #[test]
    fn network_path_detection_covers_unc_and_local_paths() {
        assert!(is_network_path_str(r"\\server\share\MistRDP\MistRDP.exe"));
        assert!(is_network_path_str(r"\\?\UNC\server\share\MistRDP\MistRDP.exe"));
        assert!(is_network_path_str(r"\\?\unc\server\share\MistRDP.exe"));
        assert!(is_network_path_str(r"  \\NAS\Software\MistRDP.exe  "));
        assert!(!is_network_path_str(r"C:\Apps\MistRDP\MistRDP.exe"));
        assert!(!is_network_path_str(r"\\?\C:\Apps\MistRDP.exe"));
        assert!(!is_network_path_str(r"\\.\C:\Apps\MistRDP.exe"));
        assert!(!is_network_path_str("/Applications/MistRDP.app/Contents/MacOS/MistRDP"));
        assert!(!is_network_path_str(""));
    }

    #[test]
    fn startup_prefs_default_to_minimized_and_close_to_tray() {
        let prefs = StartupPrefs::default();
        assert!(prefs.start_minimized);
        assert!(prefs.close_to_tray);
        let parsed: StartupPrefs = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, prefs);
        // 只寫其中一個欄位時，另一個仍套用預設值
        let partial: StartupPrefs = serde_json::from_str(r#"{"start_minimized":false}"#).unwrap();
        assert!(!partial.start_minimized);
        assert!(partial.close_to_tray);
    }

    #[test]
    fn startup_prefs_round_trip_on_disk_without_file_defaults() {
        let dir = temp_dir("prefs");
        let manager = AutostartManager::load(&dir).unwrap();
        assert_eq!(manager.prefs(), &StartupPrefs::default());
        assert_eq!(manager.path, dir.join(PREFS_FILE_NAME));

        let mut manager = manager;
        manager
            .save_prefs(StartupPrefs {
                start_minimized: false,
                close_to_tray: false,
            })
            .unwrap();
        assert!(dir.join(PREFS_FILE_NAME).is_file());
        let reloaded = AutostartManager::load(&dir).unwrap();
        assert!(!reloaded.prefs().start_minimized);
        assert!(!reloaded.prefs().close_to_tray);

        manager
            .save_prefs(StartupPrefs {
                start_minimized: true,
                close_to_tray: false,
            })
            .unwrap();
        let reloaded = AutostartManager::load(&dir).unwrap();
        assert!(reloaded.prefs().start_minimized);
        assert!(!reloaded.prefs().close_to_tray);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_desktop_entry_has_required_fields_and_plain_path() {
        let entry = build_linux_desktop_entry(Path::new("/usr/bin/mist-rdp"));
        assert_eq!(
            entry,
            "[Desktop Entry]\n\
             Type=Application\n\
             Version=1.0\n\
             Name=MistRDP\n\
             Comment=MistRDP Remote Desktop Client\n\
             Exec=\"/usr/bin/mist-rdp\" --autostart\n\
             Icon=mistrdp\n\
             Terminal=false\n\
             Categories=Network;RemoteAccess;\n\
             X-GNOME-Autostart-enabled=true\n"
        );
        assert!(!entry.contains('\r'));
        assert!(entry.ends_with('\n'));
    }

    #[test]
    fn linux_desktop_entry_quotes_paths_with_spaces() {
        let entry = build_linux_desktop_entry(Path::new("/home/Ming Jun/Apps/Mist RDP/mist-rdp"));
        assert!(entry.contains("Exec=\"/home/Ming Jun/Apps/Mist RDP/mist-rdp\" --autostart\n"));
    }

    #[test]
    fn linux_desktop_entry_escapes_special_characters_in_exec() {
        let raw = r#"/opt/My "RDP" $HOME `id` 100%/back\slash/mist-rdp"#;
        let entry = build_linux_desktop_entry(Path::new(raw));
        let expected_exec =
            r#"Exec="/opt/My \"RDP\" \$HOME \`id\` 100%%/back\\slash/mist-rdp" --autostart"#;
        assert!(
            entry.lines().any(|line| line == expected_exec),
            "entry was:\n{entry}"
        );
    }
}
