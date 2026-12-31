//! Bridge between MistRDP Tauri GUI and embedded `mist-stream` Host/Client engine.
//!
//! Responsibilities:
//! 1. Early single-binary CLI dispatch (`try_dispatch_cli`) BEFORE Tauri GUI initializes:
//!    - `--mist-viewer`: reads JSON `ViewerLaunchOpts` from stdin (never puts secrets in CLI args)
//!      and launches the native low-latency MistStream viewer (Windows DXVA/D3D11 or macOS VT/minifb).
//!    - Windows-only Host flags: `--mist-consent-dialog`, `--mist-host-service`, `--mist-host-worker`,
//!      `--mist-host-install`, `--mist-host-start`, `--mist-host-stop`, `--mist-host-uninstall`,
//!      `--mist-host-apply-config <path>`.
//! 2. Tauri commands for Host status/config/ID regeneration and UAC-elevated service lifecycle actions.
//!    - `C:\ProgramData\MistStream\host.json` is restricted to SYSTEM + Administrators only.
//!    - Non-elevated GUI reads only the sanitized read-only snapshot `public\config.json` & `public\status.json`.
//!    - Config/ID mutations run directly when elevated, or via UAC-elevated self-helper otherwise.
//!    - Elevated error reporting writes ONLY to admin-writable `C:\ProgramData\MistStream\public\last-action-err.txt`
//!      (never user-writable `%TEMP%`), preventing local symlink/junction LPE.
//! 3. Tauri `mist_connect` command that resolves saved vault credentials (including optional
//!    `mist_unlock_secret`), spawns `current_exe() --mist-viewer` with `CREATE_NO_WINDOW`, pipes
//!    JSON opts over stdin, streams `ViewerStatusEvent` updates back to the WebView as
//!    `"mist-stream-event"` events, and registers child PIDs for cleanup on App exit.

use crate::AppState;
use crate::vault::HostProtocol;
use mist_stream::host_config::{
    self, AccessPolicy, ActiveViewerInfo, EmbedBounds, ViewerLaunchOpts, ViewerStatusEvent,
    ViewerStdinCmd,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroize;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct ActiveViewerProc {
    pid: u32,
    stdin: Mutex<Option<ChildStdin>>,
    embedded: bool,
}

static ACTIVE_VIEWERS: OnceLock<Mutex<HashMap<String, Arc<ActiveViewerProc>>>> = OnceLock::new();

fn active_viewers() -> &'static Mutex<HashMap<String, Arc<ActiveViewerProc>>> {
    ACTIVE_VIEWERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Whether `pid` is one of the embedded MistStream viewer children launched by this GUI.
/// Its clipboard writes are remote-origin data and must not be re-sent through an RDP tab.
pub(crate) fn is_active_viewer_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
    g.values().any(|p| p.pid == pid)
}

struct EmbedLayoutState {
    active_session_id: Option<String>,
    top_inset_css: f64,
    suppressed: bool,
    last_sent: HashMap<String, EmbedBounds>,
    last_focused: Option<bool>,
}

impl Default for EmbedLayoutState {
    fn default() -> Self {
        Self {
            active_session_id: None,
            top_inset_css: 40.0,
            suppressed: false,
            last_sent: HashMap::new(),
            last_focused: None,
        }
    }
}

static EMBED_LAYOUT: OnceLock<Mutex<EmbedLayoutState>> = OnceLock::new();

fn embed_layout() -> &'static Mutex<EmbedLayoutState> {
    EMBED_LAYOUT.get_or_init(|| Mutex::new(EmbedLayoutState::default()))
}

/// Computes physical screen bounds for an embedded native MistStream viewport inside the main window.
/// Leaves a 4px (DPI-scaled) outer margin on left/right/bottom when windowed so MistRDP's own frameless resize borders stay exposed and draggable.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_embed_bounds(
    win_x: i32,
    win_y: i32,
    win_w: u32,
    win_h: u32,
    scale: f64,
    top_inset_css: f64,
    is_visible: bool,
    is_minimized: bool,
    is_maximized: bool,
    is_fullscreen: bool,
    active_and_allowed: bool,
) -> EmbedBounds {
    let scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
    let top_px = if is_fullscreen {
        0
    } else {
        (top_inset_css.max(0.0) * scale).round() as i32
    };
    let edge_px = if is_fullscreen || is_maximized {
        0
    } else {
        (4.0 * scale).round() as i32
    };
    let x = win_x + edge_px;
    let y = win_y + top_px;
    let width = (win_w as i32 - edge_px * 2).max(0) as u32;
    let height = (win_h as i32 - top_px - edge_px).max(0) as u32;
    let visible = active_and_allowed && is_visible && !is_minimized && width >= 64 && height >= 64;
    if !visible {
        return EmbedBounds {
            visible: false,
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
    }
    EmbedBounds {
        visible: true,
        x,
        y,
        width,
        height,
    }
}

#[cfg(windows)]
fn read_window_geometry(window: &tauri::Window) -> Option<(i32, i32, u32, u32, f64, bool, bool, bool, bool, bool)> {
    let pos = window.inner_position().ok()?;
    let size = window.inner_size().ok()?;
    let scale = window.scale_factor().unwrap_or(1.0);
    let visible = window.is_visible().unwrap_or(true);
    let minimized = window.is_minimized().unwrap_or(false);
    let maximized = window.is_maximized().unwrap_or(false);
    let fullscreen = window.is_fullscreen().unwrap_or(false);
    let focused = window.is_focused().unwrap_or(false);
    Some((pos.x, pos.y, size.width, size.height, scale, visible, minimized, maximized, fullscreen, focused))
}

#[cfg(windows)]
fn read_webview_window_geometry(
    window: &tauri::WebviewWindow,
) -> Option<(isize, i32, i32, u32, u32, f64, bool, bool, bool, bool, bool)> {
    let hwnd = window.hwnd().ok()?.0 as isize;
    let pos = window.inner_position().ok()?;
    let size = window.inner_size().ok()?;
    let scale = window.scale_factor().unwrap_or(1.0);
    let visible = window.is_visible().unwrap_or(true);
    let minimized = window.is_minimized().unwrap_or(false);
    let maximized = window.is_maximized().unwrap_or(false);
    let fullscreen = window.is_fullscreen().unwrap_or(false);
    let focused = window.is_focused().unwrap_or(false);
    Some((hwnd, pos.x, pos.y, size.width, size.height, scale, visible, minimized, maximized, fullscreen, focused))
}

#[cfg(windows)]
fn sync_embedded_viewers_with_geometry(
    geom: (i32, i32, u32, u32, f64, bool, bool, bool, bool, bool),
) {
    let embedded_ids: Vec<String> = {
        let g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .filter(|(_, p)| p.embedded)
            .map(|(id, _)| id.clone())
            .collect()
    };
    if embedded_ids.is_empty() {
        return;
    }

    let (win_x, win_y, win_w, win_h, scale, is_vis, is_min, is_max, is_fs, focused) = geom;
    let updates: Vec<(String, EmbedBounds)> = {
        let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let focus_changed = lay.last_focused != Some(focused);
        for sid in embedded_ids {
            let active_ok = !lay.suppressed && lay.active_session_id.as_deref() == Some(sid.as_str());
            let bounds = compute_embed_bounds(
                win_x,
                win_y,
                win_w,
                win_h,
                scale,
                lay.top_inset_css,
                is_vis,
                is_min,
                is_max,
                is_fs,
                active_ok,
            );
            // Focus changes do not alter bounds, but the native viewer must re-evaluate its
            // clipboard gate. Re-sending identical bounds forces that WM_APP_EMBED_SYNC pass.
            if focus_changed || lay.last_sent.get(&sid) != Some(&bounds) {
                lay.last_sent.insert(sid.clone(), bounds);
                out.push((sid, bounds));
            }
        }
        lay.last_focused = Some(focused);
        out
    };

    for (sid, bounds) in updates {
        let _ = send_viewer_cmd(&sid, &ViewerStdinCmd::SetEmbedBounds { bounds });
    }
}

pub fn sync_embedded_viewers_for_window(window: &tauri::Window) {
    #[cfg(windows)]
    if let Some(geom) = read_window_geometry(window) {
        sync_embedded_viewers_with_geometry(geom);
    }
    #[cfg(not(windows))]
    let _ = window;
}

pub fn sync_embedded_viewers_for_app(app: &AppHandle) {
    #[cfg(windows)]
    if let Some(win) = app.get_webview_window("main") {
        if let Some((_, x, y, w, h, s, vis, min, max, fs, focused)) = read_webview_window_geometry(&win) {
            sync_embedded_viewers_with_geometry((x, y, w, h, s, vis, min, max, fs, focused));
        }
    }
    #[cfg(not(windows))]
    let _ = app;
}

/// Focus may be handed back to an embedded viewer only when it belongs to the currently
/// selected, unsuppressed MistStream tab, has visible bounds, and the main window is foreground.
/// The UI asks for this after regaining focus; it never pulls MistRDP out of another application.
fn should_activate_embedded_viewer(
    active_session_id: Option<&str>,
    target_session_id: &str,
    suppressed: bool,
    bounds: Option<EmbedBounds>,
    foreground_is_owner: bool,
) -> bool {
    !suppressed
        && active_session_id == Some(target_session_id)
        && bounds.is_some_and(|b| b.visible)
        && foreground_is_owner
}

pub fn set_embed_suppressed(app: &AppHandle, suppressed: bool) {
    {
        let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
        lay.suppressed = suppressed;
    }
    sync_embedded_viewers_for_app(app);
}

fn send_viewer_cmd(session_id: &str, cmd: &ViewerStdinCmd) -> Result<(), String> {
    let proc = {
        let g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
        g.get(session_id).cloned()
    }
    .ok_or_else(|| "找不到作用中的 MistStream 連線工作階段".to_string())?;

    let mut payload =
        serde_json::to_vec(cmd).map_err(|e| format!("序列化檢視器指令失敗：{e}"))?;
    payload.push(b'\n');

    let mut stdin_guard = proc.stdin.lock().unwrap_or_else(|e| e.into_inner());
    let res = if let Some(ref mut stdin) = *stdin_guard {
        stdin
            .write_all(&payload)
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("傳送指令至檢視器失敗：{e}"))
    } else {
        Err("檢視器輸入通道已關閉".to_string())
    };
    payload.zeroize();
    res
}

/// Terminate any still-running `--mist-viewer` child processes when MistRDP exits.
pub fn cleanup_active_viewers() { stop_viewers(false); }

pub fn stop_detached_viewers() { stop_viewers(true); }

fn stop_viewers(detached_only: bool) {
    let procs: Vec<Arc<ActiveViewerProc>> = {
        let mut g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
        g.extract_if(|_, p| !detached_only || !p.embedded).map(|(_, p)| p).collect()
    };
    for p in procs {
        if let Ok(mut guard) = p.stdin.lock() {
            if let Some(ref mut stdin) = *guard {
                let _ = stdin.write_all(b"{\"cmd\":\"disconnect\"}\n");
                let _ = stdin.flush();
            }
            *guard = None;
        }
        terminate_pid(p.pid);
    }
}

#[cfg(windows)]
fn terminate_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            let _ = TerminateProcess(h, 0);
            let _ = CloseHandle(h);
        }
    }
}

#[cfg(not(windows))]
fn terminate_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(windows)]
fn write_elevated_action_error(msg: &str) {
    let err_file = host_config::action_error_file_path();
    // Ensure parent directory is locked down (SYSTEM + Administrators writable only)
    host_config::ensure_data_dir_secure(&host_config::data_dir());
    // Defense in depth: refuse to follow any symlink/reparse point
    if let Ok(meta) = std::fs::symlink_metadata(&err_file) {
        if meta.file_type().is_symlink() {
            return;
        }
    }
    let _ = std::fs::write(&err_file, msg);
}

#[cfg(windows)]
fn clear_elevated_action_error() {
    let err_file = host_config::action_error_file_path();
    if let Ok(meta) = std::fs::symlink_metadata(&err_file) {
        if !meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&err_file);
        }
    }
}

/// Early CLI subcommand dispatcher called at the very start of `main()`.
/// Returns `Some(exit_code)` when a MistStream CLI subcommand was handled (caller must `std::process::exit(code)`),
/// or `None` to proceed with normal MistRDP Tauri GUI startup.
pub fn try_dispatch_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        return None;
    }

    let has = |flag: &str| args.iter().skip(1).any(|a| a == flag);

    if has("--mist-viewer") {
        let _ = rustls::crypto::ring::default_provider().install_default();
        #[cfg(windows)]
        let res = mist_stream::viewer_runner::run_viewer_from_stdin();
        #[cfg(target_os = "macos")]
        let res = mist_stream::mac_viewer::run_viewer_from_stdin();
        #[cfg(not(any(windows, target_os = "macos")))]
        let res: anyhow::Result<()> = Err(anyhow::anyhow!("MistStream 檢視器目前僅支援 Windows 與 macOS"));

        return Some(match res {
            Ok(()) => 0,
            Err(e) => {
                host_config::emit_viewer_status(
                    true,
                    &ViewerStatusEvent::Error {
                        code: "viewer_error".into(),
                        message: format!("{e:#}"),
                    },
                );
                eprintln!("[mist-viewer] {e:#}");
                1
            }
        });
    }

    #[cfg(windows)]
    {
        if has("--mist-consent-dialog") {
            let code = mist_stream::win_consent::run_consent_dialog_from_args(&args);
            return Some(code);
        }

        if has("--mist-session-bar") {
            let code = mist_stream::win_session_bar::run_session_bar_from_args(&args);
            return Some(code);
        }

        if has("--mist-clip-read-files") {
            let code = mist_stream::clip::win_ole::run_clip_read_files_helper();
            return Some(code);
        }

        if has("--mist-relay-update") {
            clear_elevated_action_error();
            let path = args.iter().position(|arg| arg == "--mist-relay-update")
                .and_then(|index| args.get(index + 1))
                .map(std::path::Path::new);
            let result = path.ok_or_else(|| "缺少中繼設定檔路徑".to_string())
                .and_then(crate::relays::apply_pending_update);
            return Some(match result {
                Ok(()) => 0,
                Err(message) => {
                    write_elevated_action_error(&message);
                    1
                }
            });
        }

        if has("--mist-host-apply-config") {
            clear_elevated_action_error();
            let cfg_file = args
                .iter()
                .position(|a| a == "--mist-host-apply-config")
                .and_then(|i| args.get(i + 1))
                .cloned();
            let res = match cfg_file {
                Some(p) => apply_config_from_pending_file(std::path::Path::new(&p)),
                None => Err("缺少設定檔路徑參數".into()),
            };
            return Some(match res {
                Ok(()) => 0,
                Err(msg) => {
                    write_elevated_action_error(&msg);
                    eprintln!("[mist-host-apply-config] {msg}");
                    1
                }
            });
        }

        if has("--mist-vdd-install") {
            clear_elevated_action_error();
            return Some(match mist_stream::vdd::install_bundled_driver() {
                Ok(_) => 0,
                Err(e) => {
                    let msg = format!("{e:#}");
                    write_elevated_action_error(&msg);
                    eprintln!("[mist-vdd-install] {msg}");
                    1
                }
            });
        }

        if has("--mist-host-regen-id") {
            clear_elevated_action_error();
            return Some(match regenerate_device_id_direct() {
                Ok(_) => 0,
                Err(msg) => {
                    write_elevated_action_error(&msg);
                    eprintln!("[mist-host-regen-id] {msg}");
                    1
                }
            });
        }

        let is_short_action = has("--mist-host-install")
            || has("--mist-host-start")
            || has("--mist-host-stop")
            || has("--mist-host-uninstall");
        let is_long_daemon = has("--mist-host-service") || has("--mist-host-worker");

        if is_short_action || is_long_daemon {
            let _ = rustls::crypto::ring::default_provider().install_default();
            if is_short_action {
                clear_elevated_action_error();
            }
            return Some(match mist_stream::host_runner::run_unified_host_cli(&args) {
                Ok(()) => 0,
                Err(e) => {
                    let msg = format!("{e:#}");
                    if is_short_action {
                        write_elevated_action_error(&msg);
                    }
                    eprintln!("[mist-host] {msg}");
                    1
                }
            });
        }
    }

    None
}

#[derive(Debug, Clone, Serialize)]
pub struct MistHostStatusDto {
    pub supported: bool,
    pub device_id: String,
    pub formatted_device_id: String,
    pub access_policy: AccessPolicy,
    pub has_password: bool,
    pub relay: String,
    pub lock_on_disconnect: bool,
    pub block_local_input: bool,
    pub monitor_off: bool,
    pub enable_444: bool,
    pub enable_vdd: bool,
    pub app_version: String,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_is_unified: bool,
    pub service_needs_upgrade: bool,
    pub service_version: Option<String>,
    pub service_bin_path: String,
    pub relay_online: bool,
    pub lan_listening: bool,
    pub lan_addresses: Vec<std::net::SocketAddr>,
    pub id_in_use: bool,
    pub vdd_installed: bool,
    pub vdd_device_present: bool,
    pub vdd_device_disabled: bool,
    pub vdd_version: Option<String>,
    pub vdd_bundled_version: String,
    pub vdd_needs_upgrade: bool,
    pub window_visible: bool,
    pub status_fresh: bool,
    pub active_viewer: Option<ActiveViewerInfo>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MistHostConfigInput {
    pub access_policy: Option<AccessPolicy>,
    pub new_password: Option<String>,
    #[serde(default)]
    pub clear_password: bool,
    pub lock_on_disconnect: Option<bool>,
    pub block_local_input: Option<bool>,
    pub monitor_off: Option<bool>,
    pub enable_444: Option<bool>,
    pub enable_vdd: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct MistConnectRequest {
    pub host_id: Option<String>,
    pub vault_id: Option<String>,
    pub target: Option<String>,
    pub password: Option<String>,
    pub unlock_secret: Option<String>,
    pub label: Option<String>,
    pub clipboard_enabled: Option<bool>,
    pub no_punch: Option<bool>,
    pub force_sw: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
struct MistStreamUiEvent {
    session_id: String,
    target_display: String,
    label: String,
    #[serde(flatten)]
    status: ViewerStatusEvent,
}

#[cfg(windows)]
fn load_public_config_graceful() -> host_config::PublicHostConfig {
    // 1. If we have admin privileges and can read private host.json, prefer it (and keep public mirror fresh).
    if let Ok(cfg) = host_config::load_host_config_from(&host_config::host_config_path()) {
        let pub_cfg = host_config::PublicHostConfig::from(&cfg);
        let _ = host_config::save_public_host_config(&pub_cfg);
        return pub_cfg;
    }
    // 2. Non-elevated GUI: read the sanitized read-only public projection (no secrets).
    if let Some(pub_cfg) = host_config::load_public_host_config() {
        return pub_cfg;
    }
    // 3. Fallback when service has not been installed yet.
    let mut fallback = host_config::PublicHostConfig::from(&host_config::HostConfig::new_default());
    fallback.device_id = String::new();
    fallback
}

#[cfg(windows)]
fn collect_host_status() -> MistHostStatusDto {
    let cfg = load_public_config_graceful();
    let svc = mist_stream::win_service::query_service_status();
    let runtime = host_config::load_host_status();
    let now_ms = host_config::epoch_ms();
    let status_fresh = svc.running
        && runtime
            .as_ref()
            .is_some_and(|st| now_ms.saturating_sub(st.updated_at_ms) < 20_000);
    let active_relay = runtime.as_ref().filter(|_| status_fresh)
        .map(|status| status.relay.clone()).unwrap_or_default();
    let has_global_relays = runtime.as_ref().is_some_and(|status| status.uses_global_relays);

    let (lan_listening, lan_addresses) = runtime
        .as_ref()
        .filter(|_| status_fresh)
        .map(|st| (st.lan_listening, st.lan_addresses.clone()))
        .unwrap_or_default();
    let vdd_probe = mist_stream::vdd::probe_driver();
    let vdd_installed = vdd_probe.interface_active;
    let (relay_online, id_in_use, active_viewer, runtime_id, service_version) = match runtime {
        Some(st) if status_fresh => (
            st.relay_online,
            st.id_in_use,
            st.active_viewer,
            Some(st.device_id),
            st.host_version,
        ),
        _ => (false, false, None, None, None),
    };

    let device_id = if !cfg.device_id.is_empty() {
        cfg.device_id.clone()
    } else {
        runtime_id.unwrap_or_default()
    };
    let formatted = if device_id.is_empty() {
        "---- ----".to_string()
    } else {
        host_config::format_device_id(&device_id)
    };

    let app_version = env!("CARGO_PKG_VERSION").to_string();
    let installed_exe_differs = || -> bool {
        let installed = std::path::Path::new(mist_stream::win_service::STANDARD_UNIFIED_EXE);
        let Ok(cur) = std::env::current_exe() else {
            return false;
        };
        if cur
            .to_string_lossy()
            .eq_ignore_ascii_case(&installed.to_string_lossy())
        {
            return false;
        }
        match (std::fs::metadata(&cur), std::fs::metadata(installed)) {
            (Ok(a), Ok(b)) => a.len() != b.len() || a.modified().ok() != b.modified().ok(),
            (Ok(_), Err(_)) => true,
            _ => false,
        }
    };
    let service_needs_upgrade = svc.installed
        && (!svc.is_unified_mistrdp
            || (status_fresh && (!has_global_relays || service_version.as_deref() != Some(app_version.as_str())))
            || (!status_fresh && installed_exe_differs())
            || device_id.len() == 6);

    MistHostStatusDto {
        supported: true,
        app_version,
        device_id,
        formatted_device_id: formatted,
        access_policy: cfg.access_policy,
        has_password: cfg.has_password,
        relay: active_relay,
        lock_on_disconnect: cfg.lock_on_disconnect,
        block_local_input: cfg.block_local_input,
        monitor_off: cfg.monitor_off.unwrap_or(cfg.enable_vdd && vdd_installed),
        enable_444: cfg.enable_444,
        enable_vdd: cfg.enable_vdd,
        service_installed: svc.installed,
        service_running: svc.running,
        service_is_unified: svc.is_unified_mistrdp,
        service_needs_upgrade,
        service_version,
        service_bin_path: svc.bin_path,
        relay_online,
        lan_listening,
        lan_addresses,
        id_in_use,
        vdd_installed,
        vdd_device_present: vdd_probe.device_present,
        vdd_device_disabled: vdd_probe.device_disabled,
        vdd_version: vdd_probe.installed_version,
        vdd_bundled_version: vdd_probe.bundled_version.to_string(),
        vdd_needs_upgrade: vdd_probe.needs_upgrade,
        window_visible: false,
        status_fresh,
        active_viewer,
    }
}

#[cfg(not(windows))]
fn collect_host_status() -> MistHostStatusDto {
    MistHostStatusDto {
        supported: false,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        device_id: String::new(),
        formatted_device_id: String::new(),
        access_policy: AccessPolicy::ConsentOrPassword,
        has_password: false,
        relay: String::new(),
        lock_on_disconnect: false,
        block_local_input: false,
        monitor_off: false,
        enable_444: true,
        enable_vdd: true,
        service_installed: false,
        service_running: false,
        service_is_unified: false,
        service_needs_upgrade: false,
        service_version: None,
        service_bin_path: String::new(),
        relay_online: false,
        lan_listening: false,
        lan_addresses: Vec::new(),
        id_in_use: false,
        vdd_installed: false,
        vdd_device_present: false,
        vdd_device_disabled: false,
        vdd_version: None,
        vdd_bundled_version: String::new(),
        vdd_needs_upgrade: false,
        window_visible: false,
        status_fresh: false,
        active_viewer: None,
    }
}

#[cfg(windows)]
fn apply_config_direct(input: &mut MistHostConfigInput) -> Result<(), String> {
    host_config::ensure_data_dir_secure(&host_config::data_dir());
    let mut cfg = host_config::load_or_init_host_config()
        .map_err(|e| format!("無法讀取本機被控設定：{e:#}"))?;

    if let Some(policy) = input.access_policy {
        cfg.access_policy = policy;
    }
    if input.clear_password {
        cfg.password_hash = None;
    } else if let Some(ref mut pw) = input.new_password {
        let trimmed = pw.trim().to_string();
        pw.zeroize();
        if trimmed.is_empty() {
            cfg.password_hash = None;
        } else {
            let mut secret = trimmed;
            let res = cfg.set_password(&secret);
            secret.zeroize();
            res.map_err(|e| format!("雜湊家門密碼失敗：{e:#}"))?;
        }
    }
    if let Some(v) = input.lock_on_disconnect {
        cfg.lock_on_disconnect = v;
    }
    if let Some(v) = input.block_local_input {
        cfg.block_local_input = v;
    }
    if let Some(v) = input.monitor_off {
        cfg.monitor_off = Some(v);
    }
    if let Some(v) = input.enable_444 {
        cfg.enable_444 = v;
    }
    if let Some(v) = input.enable_vdd {
        cfg.enable_vdd = v;
    }
    if cfg.monitor_off == Some(true) && !cfg.enable_vdd {
        return Err("關閉實體螢幕需要啟用 MistVDD".into());
    }

    host_config::save_host_config(&cfg).map_err(|e| format!("儲存本機被控設定失敗：{e:#}"))
}

#[cfg(windows)]
fn apply_config_from_pending_file(path: &std::path::Path) -> Result<(), String> {
    // Reject symlink/reparse points before reading
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("無法讀取暫存設定檔：{e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("拒絕讀取非一般檔案之設定檔".into());
    }
    let raw_res = std::fs::read(path);
    // Always remove the pending file immediately (may contain plaintext new_password)
    let _ = std::fs::remove_file(path);
    let mut raw = raw_res.map_err(|e| format!("讀取暫存設定檔失敗：{e}"))?;
    let parse_res = serde_json::from_slice::<MistHostConfigInput>(&raw);
    raw.zeroize();
    let mut input = parse_res.map_err(|e| format!("解析暫存設定檔失敗：{e}"))?;
    let res = apply_config_direct(&mut input);
    if let Some(ref mut pw) = input.new_password {
        pw.zeroize();
    }
    res
}

#[cfg(windows)]
pub(crate) fn private_pending_config_path() -> Result<std::path::PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("MistRDP");
    std::fs::create_dir_all(&dir).map_err(|e| format!("無法建立暫存設定目錄：{e}"))?;
    Ok(dir.join(format!("pending-cfg-{}.json", Uuid::new_v4())))
}

fn collect_host_status_for_app(app: &AppHandle) -> MistHostStatusDto {
    let mut dto = collect_host_status();
    dto.window_visible = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    dto
}

#[tauri::command]
pub fn mist_host_status(app: AppHandle) -> Result<MistHostStatusDto, String> {
    Ok(collect_host_status_for_app(&app))
}

#[tauri::command]
pub async fn mist_lan_discover(
) -> Result<Vec<mist_stream::lan_discovery::DiscoveredLanHost>, String> {
    #[cfg(windows)]
    let local_id = {
        let cfg = load_public_config_graceful();
        if !cfg.device_id.is_empty() {
            Some(cfg.device_id)
        } else {
            host_config::load_host_status()
                .map(|st| st.device_id)
                .filter(|id| !id.is_empty())
        }
    };
    #[cfg(not(windows))]
    let local_id: Option<String> = None;

    Ok(mist_stream::lan_discovery::scan_lan_hosts(
        local_id.as_deref(),
        std::time::Duration::from_millis(550),
    )
    .await)
}

#[tauri::command]
pub async fn mist_host_save_config(
    mut input: MistHostConfigInput,
) -> Result<MistHostStatusDto, String> {
    #[cfg(not(windows))]
    {
        let _ = input;
        return Err("本機被控端（Host）目前僅支援 Windows".into());
    }

    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            // 1. Try direct write first (succeeds immediately if MistRDP is already elevated)
            if apply_config_direct(&mut input).is_ok() {
                return Ok(());
            }

            // 2. Non-elevated GUI: pass config safely via user-private file + UAC elevated helper
            let pending_path = private_pending_config_path()?;
            let mut payload = serde_json::to_vec(&input)
                .map_err(|e| format!("序列化設定失敗：{e}"))?;
            if let Some(ref mut pw) = input.new_password {
                pw.zeroize();
            }

            let write_res = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pending_path)
                .and_then(|mut f| f.write_all(&payload));
            payload.zeroize();
            if let Err(e) = write_res {
                let _ = std::fs::remove_file(&pending_path);
                return Err(format!("建立暫存設定檔失敗：{e}"));
            }

            let quoted_path = format!("\"{}\"", pending_path.to_string_lossy().replace('"', "\\\""));
            let param = format!("--mist-host-apply-config {quoted_path}");
            let res = run_elevated_self(&param);
            let _ = std::fs::remove_file(&pending_path);
            res
        })
        .await
        .map_err(|e| format!("儲存設定背景任務異常：{e}"))??;

        Ok(collect_host_status())
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub(crate) fn run_elevated_self(param: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("無法取得執行檔路徑：{e}"))?;
    run_elevated_exe(&exe, param)
}

/// Launch `exe` elevated with `runas` and wait for it to exit. Shared by the current executable's
/// helper actions and the updater, which must invoke the freshly swapped executable.
#[cfg(windows)]
pub(crate) fn run_elevated_exe(exe: &std::path::Path, param: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe_str = exe.to_string_lossy().to_string();
    let verb_w = to_wide_null("runas");
    let file_w = to_wide_null(&exe_str);
    let param_w = to_wide_null(param);

    let err_file = host_config::action_error_file_path();

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = file_w.as_ptr();
        sei.lpParameters = param_w.as_ptr();
        sei.nShow = SW_HIDE;

        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err("已取消系統管理員授權".into());
            }
            return Err(format!("啟動系統管理員程序失敗（錯誤碼 {err}）"));
        }

        if sei.hProcess.is_null() {
            return Ok(());
        }

        let wait = WaitForSingleObject(sei.hProcess, 60_000);
        let mut exit_code: u32 = 1;
        let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
        let _ = CloseHandle(sei.hProcess);

        if wait != WAIT_OBJECT_0 {
            return Err("等候系統管理員操作逾時".into());
        }
        if exit_code != 0 {
            if let Ok(detail) = std::fs::read_to_string(&err_file) {
                let d = detail.trim();
                if !d.is_empty() {
                    return Err(format!("系統管理員操作失敗：{d}"));
                }
            }
            return Err(format!("系統管理員操作失敗（結束碼 {exit_code}）"));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn regenerate_device_id_direct() -> Result<String, String> {
    host_config::ensure_data_dir_secure(&host_config::data_dir());
    let mut cfg = host_config::load_or_init_host_config()
        .map_err(|e| format!("無法讀取本機被控設定：{e:#}"))?;
    let prev = cfg.device_id.clone();
    let mut next = host_config::generate_random_device_id();
    for _ in 0..8 {
        if next != prev {
            break;
        }
        next = host_config::generate_random_device_id();
    }
    cfg.device_id = next.clone();
    cfg.host_secret = host_config::generate_host_secret_hex();
    host_config::save_host_config(&cfg)
        .map_err(|e| format!("儲存新裝置 ID 失敗：{e:#}"))?;
    Ok(next)
}

#[tauri::command]
pub async fn mist_host_regenerate_id() -> Result<MistHostStatusDto, String> {
    #[cfg(not(windows))]
    {
        return Err("本機被控端（Host）目前僅支援 Windows".into());
    }

    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            if regenerate_device_id_direct().is_ok() {
                return Ok(());
            }
            run_elevated_self("--mist-host-regen-id")
        })
        .await
        .map_err(|e| format!("重新產生裝置 ID 背景任務異常：{e}"))??;

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        Ok(collect_host_status())
    }
}

#[tauri::command]
pub async fn mist_vdd_install(app: AppHandle) -> Result<MistHostStatusDto, String> {
    #[cfg(not(windows))]
    {
        let _ = app;
        return Err("MistVDD 虛擬顯示卡驅動僅支援 Windows".into());
    }

    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || run_elevated_self("--mist-vdd-install"))
            .await
            .map_err(|e| format!("MistVDD 安裝背景任務異常：{e}"))??;

        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        Ok(collect_host_status_for_app(&app))
    }
}

#[tauri::command]
pub async fn mist_host_service_action(action: String) -> Result<MistHostStatusDto, String> {
    #[cfg(not(windows))]
    {
        let _ = action;
        return Err("本機被控服務目前僅支援 Windows".into());
    }

    #[cfg(windows)]
    {
        let flag = match action.as_str() {
            "install" | "upgrade" => "--mist-host-install",
            "start" => "--mist-host-start",
            "stop" => "--mist-host-stop",
            "uninstall" => "--mist-host-uninstall",
            _ => return Err(format!("未知的被控服務操作：{action}")),
        };

        tokio::task::spawn_blocking(move || run_elevated_self(flag))
            .await
            .map_err(|e| format!("服務背景任務異常：{e}"))??;

        // Give the worker a short moment to write its fresh status heartbeat.
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        Ok(collect_host_status())
    }
}

#[tauri::command]
pub async fn mist_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    req: MistConnectRequest,
) -> Result<String, String> {
    let (target_raw, mut password, mut unlock_secret, label, clipboard_enabled) =
        if let Some(hid) = req.host_id.as_deref().filter(|s| !s.is_empty()) {
            let profile = req
                .vault_id
                .as_deref()
                .map(|id| state.profiles.get(id))
                .transpose()?;
            let vault = profile
                .as_ref()
                .map_or(&state.vault, |p| &p.vault)
                .lock()
                .map_err(|e| e.to_string())?;
            let saved = vault.get_host_secret(hid).map_err(|e| format!("{e:#}"))?;
            let target = req
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| saved.address_for(HostProtocol::MistStream).unwrap_or_default().to_owned());
            let pwd = req
                .password
                .filter(|s| !s.is_empty())
                .or_else(|| saved.password_for(HostProtocol::MistStream)
                    .filter(|password| !password.is_empty()).map(ToOwned::to_owned));
            let unlock = req
                .unlock_secret
                .filter(|s| !s.is_empty())
                .or_else(|| saved.mist_unlock_secret.filter(|s| !s.is_empty()));
            let label = req
                .label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| saved.name.clone());
            let clip = req.clipboard_enabled.unwrap_or(saved.clipboard_enabled);
            (target, pwd, unlock, label, clip)
        } else {
            let target = req.target.unwrap_or_default().trim().to_string();
            let pwd = req.password.filter(|s| !s.is_empty());
            let unlock = req.unlock_secret.filter(|s| !s.is_empty());
            let label = req
                .label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target.clone());
            let clip = req.clipboard_enabled.unwrap_or(true);
            (target, pwd, unlock, label, clip)
        };

    let target_trimmed = target_raw.trim();
    if target_trimmed.is_empty() {
        return Err("請輸入 8 碼裝置 ID 或 IP:埠號".into());
    }

    let (device_id, direct, relays, target_display) = if let Some(addr) =
        host_config::parse_direct_target(target_trimmed)
    {
        let display = addr.to_string();
        (None, Some(display.clone()), Vec::new(), display)
    } else if !target_trimmed.contains([':', '.'])
        && let Some(norm) = host_config::normalize_connect_device_id(target_trimmed)
    {
        let disp = host_config::format_device_id(&norm);
        let relays: Vec<_> = state.relays.list()?.into_iter().map(|node| node.address).collect();
        if relays.is_empty() {
            match mist_stream::lan_discovery::discover_lan_host(
                &norm,
                std::time::Duration::from_millis(600),
            )
            .await
            {
                Some(addr) => {
                    let display = format!("{disp} ({addr})");
                    (None, Some(addr.to_string()), Vec::new(), display)
                }
                None => {
                    return Err(format!(
                        "在目前區網內找不到裝置 {disp}（未設定中繼伺服器；若對方在不同網段請改輸入 IP，或先設定中繼伺服器）"
                    ));
                }
            }
        } else if let Some(addr) = mist_stream::lan_discovery::discover_lan_host(
            &norm,
            std::time::Duration::from_millis(200),
        )
        .await
        {
            let display = format!("{disp} ({addr})");
            (None, Some(addr.to_string()), Vec::new(), display)
        } else {
            (Some(norm), None, relays, disp)
        }
    } else {
        return Err("請輸入裝置 ID、IP:埠號或 mist://IP".into());
    };

    let session_id = Uuid::new_v4().to_string();

    #[cfg(windows)]
    let (embed_owner_hwnd, embed_bounds, is_embedded) = {
        if let Some(win) = app.get_webview_window("main") {
            if let Some((hwnd, x, y, w, h, scale, vis, min, max, fs, _focused)) =
                read_webview_window_geometry(&win)
            {
                let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
                // Do not make a brand-new viewer active here: only the frontend tab selection
                // (mist_sync_embed_layout) decides which tab may be shown and take focus.
                let bounds = compute_embed_bounds(
                    x, y, w, h, scale, lay.top_inset_css, vis, min, max, fs, false,
                );
                lay.last_sent.insert(session_id.clone(), bounds);
                (Some(hwnd), Some(bounds), true)
            } else {
                (None, None, false)
            }
        } else {
            (None, None, false)
        }
    };
    #[cfg(not(windows))]
    let (embed_owner_hwnd, embed_bounds, is_embedded): (Option<isize>, Option<EmbedBounds>, bool) =
        (None, None, false);

    let opts = ViewerLaunchOpts {
        device_id,
        relay: None,
        relays,
        direct,
        password: password.take(),
        unlock_secret: unlock_secret.take(),
        client_name: Some(host_config::local_device_name()),
        label: Some(label.clone()),
        use_auth: true,
        enable_clip: clipboard_enabled,
        no_punch: req.no_punch.unwrap_or(false),
        force_sw: req.force_sw.unwrap_or(false),
        hidden: false,
        seconds: 0,
        emit_events: true,
        embed_owner_hwnd,
        embed_bounds,
    };

    let exe = std::env::current_exe().map_err(|e| format!("無法取得執行檔路徑：{e}"))?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--mist-viewer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("無法啟動 MistStream 檢視器：{e}"))?;

    let mut payload_bytes =
        serde_json::to_vec(&opts).map_err(|e| format!("序列化連線參數失敗：{e}"))?;
    payload_bytes.push(b'\n');

    let kept_stdin = if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(&payload_bytes).and_then(|_| stdin.flush());
        payload_bytes.zeroize();
        if let Err(e) = write_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("傳送連線參數至檢視器失敗：{e}"));
        }
        Some(stdin)
    } else {
        payload_bytes.zeroize();
        None
    };

    let child_pid = child.id();
    {
        let mut g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
        if state.security.lock().map(|s| s.status().locked).unwrap_or(true) {
            drop(g);
            let _ = child.kill();
            let _ = child.wait();
            return Err("App locked".into());
        }
        g.insert(
            session_id.clone(),
            Arc::new(ActiveViewerProc {
                pid: child_pid,
                stdin: Mutex::new(kept_stdin),
                embedded: is_embedded,
            }),
        );
    }
    if is_embedded {
        sync_embedded_viewers_for_app(&app);
    }

    let sid_clone = session_id.clone();
    let target_disp_clone = target_display.clone();
    let label_clone = label.clone();

    std::thread::Builder::new()
        .name("mist-viewer-watch".into())
        .spawn(move || {
            let mut closed = false;
            if let Some(stdout) = child.stdout.take() {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let trimmed = line.trim();
                    if !trimmed.starts_with('{') {
                        continue;
                    }
                    if let Ok(status) = serde_json::from_str::<ViewerStatusEvent>(trimmed) {
                        closed |= matches!(&status, ViewerStatusEvent::Closed { .. });
                        let _ = app.emit(
                            "mist-stream-event",
                            MistStreamUiEvent {
                                session_id: sid_clone.clone(),
                                target_display: target_disp_clone.clone(),
                                label: label_clone.clone(),
                                status,
                            },
                        );
                    }
                }
            }
            let _ = child.wait();
            {
                let mut g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
                if g.remove(&sid_clone).is_none() && !closed {
                    drop(g);
                    // The lock handler can terminate a detached viewer before it emits Closed.
                    let _ = app.emit("mist-stream-event", MistStreamUiEvent {
                        session_id: sid_clone.clone(),
                        target_display: target_disp_clone.clone(),
                        label: label_clone.clone(),
                        status: ViewerStatusEvent::Closed { reason: "viewer_closed".into() },
                    });
                }
            }
            {
                let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
                lay.last_sent.remove(&sid_clone);
                if lay.active_session_id.as_deref() == Some(sid_clone.as_str()) {
                    lay.active_session_id = None;
                }
            }
        })
        .ok();

    Ok(session_id)
}

#[tauri::command]
pub fn mist_auth_submit_password(
    session_id: String,
    mut password: String,
    mut unlock_secret: Option<String>,
) -> Result<(), String> {
    let cmd = ViewerStdinCmd::SubmitPassword {
        password: password.clone(),
        unlock_secret: unlock_secret.clone().filter(|s| !s.is_empty()),
    };
    password.zeroize();
    if let Some(ref mut u) = unlock_secret {
        u.zeroize();
    }
    send_viewer_cmd(&session_id, &cmd)
}

#[tauri::command]
pub fn mist_auth_cancel(session_id: String) -> Result<(), String> {
    send_viewer_cmd(&session_id, &ViewerStdinCmd::CancelAuth)
}

#[tauri::command]
pub fn mist_sync_embed_layout(
    app: AppHandle,
    state: State<'_, AppState>,
    active_session_id: Option<String>,
    top_inset_css: Option<f64>,
    suppressed: Option<bool>,
) -> Result<(), String> {
    let app_locked = state
        .security
        .lock()
        .map(|s| s.status().locked)
        .unwrap_or(true);
    {
        let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
        lay.active_session_id = if app_locked {
            None
        } else {
            active_session_id.filter(|s| !s.is_empty())
        };
        if let Some(inset) = top_inset_css {
            if inset.is_finite() && (0.0..=200.0).contains(&inset) {
                lay.top_inset_css = inset;
            }
        }
        lay.suppressed = app_locked || suppressed.unwrap_or(lay.suppressed);
    }
    sync_embedded_viewers_for_app(&app);
    Ok(())
}

#[tauri::command]
pub fn mist_focus_active_viewer(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let app_locked = state
        .security
        .lock()
        .map(|s| s.status().locked)
        .unwrap_or(true);
    let (active, suppressed, bounds) = {
        let lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
        (
            lay.active_session_id.clone(),
            lay.suppressed || app_locked,
            lay.last_sent.get(&session_id).copied(),
        )
    };
    #[cfg(windows)]
    let foreground_is_owner = app
        .get_webview_window("main")
        .and_then(|win| win.hwnd().ok())
        .is_some_and(|owner| {
            let fg = unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow()
            };
            !fg.is_null() && fg as isize == owner.0 as isize
        });
    #[cfg(not(windows))]
    let foreground_is_owner = false;

    if !should_activate_embedded_viewer(
        active.as_deref(),
        &session_id,
        suppressed,
        bounds,
        foreground_is_owner,
    ) {
        return Ok(false);
    }
    send_viewer_cmd(&session_id, &ViewerStdinCmd::ActivateEmbed)?;
    Ok(true)
}

#[tauri::command]
pub fn mist_disconnect_session(session_id: String) -> Result<(), String> {
    if send_viewer_cmd(&session_id, &ViewerStdinCmd::Disconnect).is_err() {
        let proc = {
            let mut g = active_viewers().lock().unwrap_or_else(|e| e.into_inner());
            g.remove(&session_id)
        };
        if let Some(p) = proc {
            terminate_pid(p.pid);
        }
    }
    {
        let mut lay = embed_layout().lock().unwrap_or_else(|e| e.into_inner());
        lay.last_sent.remove(&session_id);
        if lay.active_session_id.as_deref() == Some(session_id.as_str()) {
            lay.active_session_id = None;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_embed_bounds_scales_and_handles_window_states() {
        // Windowed at 150% DPI: top=40*1.5=60, edge=4*1.5=6
        let b = compute_embed_bounds(100, 50, 1280, 820, 1.5, 40.0, true, false, false, false, true);
        assert_eq!(
            b,
            EmbedBounds {
                visible: true,
                x: 106,
                y: 110,
                width: 1268,
                height: 754,
            }
        );

        // Maximized: edge inset drops to 0, top titlebar stays
        let max_b = compute_embed_bounds(0, 0, 1920, 1040, 1.0, 40.0, true, false, true, false, true);
        assert_eq!(
            max_b,
            EmbedBounds {
                visible: true,
                x: 0,
                y: 40,
                width: 1920,
                height: 1000,
            }
        );

        // Fullscreen: both top and edge insets drop to 0
        let fs_b = compute_embed_bounds(0, 0, 1920, 1080, 1.0, 40.0, true, false, false, true, true);
        assert_eq!(
            fs_b,
            EmbedBounds {
                visible: true,
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }
        );

        // Minimized or inactive/suppressed hides cleanly with canonical bounds so dedup works
        let hidden = EmbedBounds {
            visible: false,
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        };
        assert_eq!(compute_embed_bounds(-32000, -32000, 0, 0, 1.0, 40.0, true, true, false, false, true), hidden);
        assert_eq!(compute_embed_bounds(0, 0, 1280, 820, 1.0, 40.0, true, true, false, false, true), hidden);
        assert_eq!(compute_embed_bounds(0, 0, 1280, 820, 1.0, 40.0, true, false, false, false, false), hidden);
        assert_eq!(compute_embed_bounds(0, 0, 40, 80, 1.0, 40.0, true, false, false, false, true), hidden);
    }

    #[test]
    fn embedded_focus_handback_requires_active_visible_tab_and_owner_foreground() {
        let vis = Some(EmbedBounds {
            visible: true,
            x: 10,
            y: 50,
            width: 800,
            height: 600,
        });
        let hid = Some(EmbedBounds::default());
        assert!(should_activate_embedded_viewer(Some("B"), "B", false, vis, true));
        // A different tab is selected: never hand focus to B.
        assert!(!should_activate_embedded_viewer(Some("C"), "B", false, vis, true));
        // A modal, locked app, or suppressed embed blocks activation.
        assert!(!should_activate_embedded_viewer(Some("B"), "B", true, vis, true));
        // Other applications own the foreground.
        assert!(!should_activate_embedded_viewer(Some("B"), "B", false, vis, false));
        // Non-selected/invisible bounds stay hidden.
        assert!(!should_activate_embedded_viewer(Some("B"), "B", false, hid, true));
        assert!(!should_activate_embedded_viewer(Some("B"), "B", false, None, true));
    }
}
