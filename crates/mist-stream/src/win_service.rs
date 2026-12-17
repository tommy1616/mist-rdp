//! Windows SYSTEM Service (`MistStreamHost`) supervisor, installer, status query, and cross-session IPC.
//!
//! Architecture:
//! - Unified single-binary `MistRDP.exe --mist-host-install` copies itself to
//!   `C:\Program Files\MistStream\MistRDP.exe` (so `LocalSystem` can start at boot even if the
//!   user originally launched from a mapped NAS drive like `Y:\`), opens Windows Firewall UDP,
//!   enables `SoftwareSASGeneration = 3`, ensures `C:\ProgramData\MistStream` is user-writable,
//!   and installs/updates `MistStreamHost` as an auto-start `LocalSystem` service pointing to
//!   `"C:\Program Files\MistStream\MistRDP.exe" --mist-host-service`.
//! - Legacy `mist_host.exe --install-service` continues to work with `--service` / `--worker`.
//! - Session 0 supervisor spawns the worker inside the active physical Console Session
//!   (`WTSGetActiveConsoleSessionId()`) with a duplicated `LocalSystem` token for full
//!   `WinSta0\Default` + `WinSta0\Winlogon` (UAC / Lock Screen) access.

use anyhow::{Context, Result};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError, HANDLE,
    NO_ERROR, WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_ADJUST_DEFAULT,
    TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
    TokenSessionId,
};
use windows::Win32::System::RemoteDesktop::{
    WTSGetActiveConsoleSessionId, WTSSESSION_NOTIFICATION,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfigW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
    SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateEventW, CreateProcessAsUserW, EVENT_MODIFY_STATE, GetCurrentProcess,
    OpenEventW, OpenProcessToken, PROCESS_INFORMATION, ResetEvent, STARTF_USESTDHANDLES,
    STARTUPINFOW, SYNCHRONIZATION_ACCESS_RIGHTS, SetEvent, TerminateProcess, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use crate::host_config;
use crate::win_desktop;

pub const SERVICE_NAME: &str = "MistStreamHost";
pub const SERVICE_DISPLAY_NAME: &str = "MistStream Remote Desktop Host";
pub const EVENT_KICK_NAME: &str = "Global\\MistStreamHost_Kick";
pub const EVENT_STOP_NAME: &str = "Global\\MistStreamHost_Stop";
pub const STANDARD_INSTALL_DIR: &str = r"C:\Program Files\MistStream";
pub const STANDARD_UNIFIED_EXE: &str = r"C:\Program Files\MistStream\MistRDP.exe";

const WTS_CONSOLE_CONNECT_EVT: u32 = 0x1;
const WTS_CONSOLE_DISCONNECT_EVT: u32 = 0x2;
const WTS_REMOTE_CONNECT_EVT: u32 = 0x3;
const WTS_REMOTE_DISCONNECT_EVT: u32 = 0x4;
const WTS_SESSION_LOGON_EVT: u32 = 0x5;
const WTS_SESSION_LOGOFF_EVT: u32 = 0x6;
const WTS_SESSION_LOCK_EVT: u32 = 0x7;
const WTS_SESSION_UNLOCK_EVT: u32 = 0x8;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Clone, Debug)]
struct ServiceDispatchCfg {
    forwarded_args: Vec<String>,
    unified_mode: bool,
}

static SERVICE_CFG: OnceLock<ServiceDispatchCfg> = OnceLock::new();
static STATUS_HANDLE: Mutex<isize> = Mutex::new(0);
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static SESSION_CHANGED: AtomicBool = AtomicBool::new(false);
static LAST_WTS_EVENT: AtomicU32 = AtomicU32::new(0);
static KICK_EVENT_RAW: Mutex<isize> = Mutex::new(0);
static STOP_EVENT_RAW: Mutex<isize> = Mutex::new(0);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Format a concise local/UTC+8-friendly wall-clock timestamp `[HH:MM:SS.mmm]`.
pub fn log_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() + 8 * 3600; // Asia/Taipei UTC+8
    let ms = dur.subsec_millis();
    let secs_day = total_secs % 86400;
    let h = secs_day / 3600;
    let m = (secs_day % 3600) / 60;
    let s = secs_day % 60;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

fn log_dir() -> PathBuf {
    host_config::data_dir()
}

fn rotate_if_large(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() >= MAX_LOG_BYTES {
            let bak = path.with_extension("log.old");
            let _ = std::fs::remove_file(&bak);
            let _ = std::fs::rename(path, &bak);
        }
    }
}

fn svc_log(msg: &str) {
    let dir = log_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("service.log");
    rotate_if_large(&path);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{}] [service] {msg}", log_timestamp());
    }
}

fn open_worker_log_file() -> Option<File> {
    let dir = log_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("worker.log");
    rotate_if_large(&path);
    OpenOptions::new().create(true).append(true).open(&path).ok()
}

fn quote_arg(a: &str) -> String {
    if a.is_empty() || a.contains(|c: char| c.is_whitespace() || c == '"') {
        let mut out = String::from("\"");
        let mut bs = 0usize;
        for ch in a.chars() {
            if ch == '\\' {
                bs += 1;
            } else if ch == '"' {
                out.extend(std::iter::repeat_n('\\', bs * 2 + 1));
                out.push('"');
                bs = 0;
            } else {
                if bs > 0 {
                    out.extend(std::iter::repeat_n('\\', bs));
                    bs = 0;
                }
                out.push(ch);
            }
        }
        if bs > 0 {
            out.extend(std::iter::repeat_n('\\', bs * 2));
        }
        out.push('"');
        out
    } else {
        a.to_string()
    }
}

/// Build the exact command line registered in Windows SCM for legacy `--service`.
pub fn build_service_command_line(exe_path: &Path, forwarded_args: &[String]) -> String {
    build_service_command_line_mode(exe_path, forwarded_args, false)
}

pub fn build_service_command_line_mode(
    exe_path: &Path,
    forwarded_args: &[String],
    unified_mode: bool,
) -> String {
    let mut parts = Vec::with_capacity(forwarded_args.len() + 2);
    parts.push(quote_arg(&exe_path.to_string_lossy()));
    parts.push(if unified_mode {
        "--mist-host-service".to_string()
    } else {
        "--service".to_string()
    });
    for a in forwarded_args {
        parts.push(quote_arg(a));
    }
    parts.join(" ")
}

/// Build the worker command line spawned inside the active Console Session.
pub fn build_worker_command_line(exe_path: &Path, forwarded_args: &[String]) -> String {
    build_worker_command_line_mode(exe_path, forwarded_args, false)
}

pub fn build_worker_command_line_mode(
    exe_path: &Path,
    forwarded_args: &[String],
    unified_mode: bool,
) -> String {
    let mut parts = Vec::with_capacity(forwarded_args.len() + 3);
    parts.push(quote_arg(&exe_path.to_string_lossy()));
    parts.push(if unified_mode {
        "--mist-host-worker".to_string()
    } else {
        "--worker".to_string()
    });
    parts.push("--service-managed".to_string());
    for a in forwarded_args {
        parts.push(quote_arg(a));
    }
    parts.join(" ")
}

/// Filter out service-lifecycle flags so only host runtime flags (e.g. `--relay`, `--fps`, `--bitrate`)
/// are forwarded to the service/worker.
pub fn extract_forwarded_args(raw_args: &[String]) -> Vec<String> {
    raw_args
        .iter()
        .skip(1)
        .filter(|a| {
            !matches!(
                a.as_str(),
                "--install-service"
                    | "--uninstall-service"
                    | "--start-service"
                    | "--stop-service"
                    | "--service"
                    | "--worker"
                    | "--service-managed"
                    | "--no-start"
                    | "--mist-host-install"
                    | "--mist-host-uninstall"
                    | "--mist-host-start"
                    | "--mist-host-stop"
                    | "--mist-host-service"
                    | "--mist-host-worker"
            )
        })
        .cloned()
        .collect()
}

/// Non-elevated read-only status of the `MistStreamHost` Windows Service.
#[derive(Clone, Debug, Default)]
pub struct ServiceStateInfo {
    pub installed: bool,
    pub running: bool,
    pub bin_path: String,
    pub is_unified_mistrdp: bool,
}

/// Query `MistStreamHost` service status without requiring Administrator privileges.
pub fn query_service_status() -> ServiceStateInfo {
    let mut info = ServiceStateInfo::default();
    let svc_name_w = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return info;
        };
        let Ok(svc) = OpenServiceW(
            scm,
            PCWSTR(svc_name_w.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        ) else {
            let _ = CloseServiceHandle(scm);
            return info;
        };
        info.installed = true;

        let mut st = SERVICE_STATUS::default();
        if QueryServiceStatus(svc, &mut st).is_ok() {
            info.running = st.dwCurrentState == SERVICE_RUNNING
                || st.dwCurrentState == SERVICE_START_PENDING;
        }

        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        if needed > 0 && needed <= 32768 {
            let mut buf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                svc,
                Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                if !cfg.lpBinaryPathName.is_null() {
                    let s = cfg.lpBinaryPathName.to_string().unwrap_or_default();
                    info.is_unified_mistrdp = s.contains("--mist-host-service");
                    info.bin_path = s;
                }
            }
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    info
}

/// Start an already-installed `MistStreamHost` service (requires Administrator).
pub fn start_service() -> Result<()> {
    let svc_name_w = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .context("OpenSCManagerW (requires Administrator privileges)")?;
        let svc = OpenServiceW(
            scm,
            PCWSTR(svc_name_w.as_ptr()),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
        .context("OpenServiceW")?;
        let mut st = SERVICE_STATUS::default();
        let already = QueryServiceStatus(svc, &mut st).is_ok()
            && (st.dwCurrentState == SERVICE_RUNNING || st.dwCurrentState == SERVICE_START_PENDING);
        if !already {
            StartServiceW(svc, None).context("StartServiceW")?;
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

/// Stop `MistStreamHost` service and wait up to 6 seconds for it to stop (requires Administrator).
pub fn stop_service() -> Result<()> {
    let svc_name_w = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .context("OpenSCManagerW (requires Administrator privileges)")?;
        let svc = match OpenServiceW(
            scm,
            PCWSTR(svc_name_w.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(());
                }
                return Err(e).context("OpenServiceW");
            }
        };
        let mut st = SERVICE_STATUS::default();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut st).is_ok() && st.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

fn ensure_firewall_rule(exe_path: &Path) {
    let exe_str = exe_path.to_string_lossy().to_string();
    // Delete old rule if present, then add fresh inbound UDP rule for MistRDP Host.
    let _ = std::process::Command::new("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=MistRDP Host (UDP)",
        ])
        .creation_flags(CREATE_NO_WINDOW.0)
        .output();
    let _ = std::process::Command::new("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=MistRDP Host (UDP)",
            "dir=in",
            "action=allow",
            "protocol=UDP",
            &format!("program={exe_str}"),
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW.0)
        .output();
}

/// Unified MistRDP installer (`MistRDP.exe --mist-host-install`):
/// 1. Stops any existing `MistStreamHost` service cleanly.
/// 2. Copies `current_exe()` to `C:\Program Files\MistStream\MistRDP.exe` so `LocalSystem`
///    can always launch it at boot (even if user launched from `Y:\` NAS drive).
/// 3. Ensures `C:\ProgramData\MistStream` exists, has strict SYSTEM/Admin ACLs (with read-only `public/`), and has initialized `host.json`.
/// 4. Configures `SoftwareSASGeneration = 3` and Windows Firewall UDP rule.
/// 5. Creates/updates `MistStreamHost` Windows Service (`--mist-host-service`) and starts it.
pub fn install_unified_mistrdp_service(forwarded_args: &[String], start_now: bool) -> Result<()> {
    let _ = stop_service();

    let src_exe = std::env::current_exe().context("current_exe")?;
    let install_dir = PathBuf::from(STANDARD_INSTALL_DIR);
    std::fs::create_dir_all(&install_dir)
        .with_context(|| format!("create {}", install_dir.display()))?;
    let target_exe = PathBuf::from(STANDARD_UNIFIED_EXE);

    let same_file = src_exe
        .canonicalize()
        .ok()
        .zip(target_exe.canonicalize().ok())
        .is_some_and(|(a, b)| a == b);

    if !same_file {
        // Retry copy briefly in case the old worker process is still releasing its image handle.
        let mut copied = false;
        let mut last_err = None;
        for _ in 0..20 {
            match std::fs::copy(&src_exe, &target_exe) {
                Ok(_) => {
                    copied = true;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
        if !copied {
            return Err(last_err.unwrap()).with_context(|| {
                format!("copy {} -> {}", src_exe.display(), target_exe.display())
            });
        }
    }

    host_config::ensure_data_dir_secure(&host_config::data_dir());
    let _ = host_config::load_or_init_host_config();
    ensure_firewall_rule(&target_exe);

    install_service_with_exe(&target_exe, forwarded_args, true, start_now)
}

/// Install (or update) the `MistStreamHost` Windows Service pointing to `current_exe()` (legacy CLI).
pub fn install_service(forwarded_args: &[String], start_now: bool) -> Result<()> {
    let exe = std::env::current_exe().context("current_exe")?;
    host_config::ensure_data_dir_secure(&host_config::data_dir());
    install_service_with_exe(&exe, forwarded_args, false, start_now)
}

fn install_service_with_exe(
    exe: &Path,
    forwarded_args: &[String],
    unified_mode: bool,
    start_now: bool,
) -> Result<()> {
    if let Err(e) = win_desktop::ensure_software_sas_policy() {
        eprintln!("[service] warning: could not set SoftwareSASGeneration policy: {e:#}");
    }

    let cmdline = build_service_command_line_mode(exe, forwarded_args, unified_mode);
    let svc_name_w = to_wide(SERVICE_NAME);
    let disp_name_w = to_wide(SERVICE_DISPLAY_NAME);
    let cmdline_w = to_wide(&cmdline);

    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .context("OpenSCManagerW (requires Administrator privileges)")?;

        let svc: SC_HANDLE = match CreateServiceW(
            scm,
            PCWSTR(svc_name_w.as_ptr()),
            PCWSTR(disp_name_w.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(cmdline_w.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(), // LocalSystem
            PCWSTR::null(),
        ) {
            Ok(h) => {
                println!("[service] created Windows Service '{SERVICE_NAME}'");
                h
            }
            Err(_) => {
                let existing = OpenServiceW(scm, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS)
                    .context("OpenServiceW existing service")?;
                ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(cmdline_w.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR(disp_name_w.as_ptr()),
                )
                .context("ChangeServiceConfigW")?;
                println!("[service] updated existing Windows Service '{SERVICE_NAME}'");
                existing
            }
        };

        // Description
        let mut desc_w = to_wide(
            "MistRDP / MistStream low-latency 120fps remote desktop host with 6-digit ID, dual auth, UAC/Lock-Screen secure desktop support.",
        );
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(desc_w.as_mut_ptr()),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some(&desc as *const _ as *const c_void),
        );

        // Recovery: auto-restart on failure (2s -> 5s -> 10s)
        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 2000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 10000,
            },
        ];
        let fail = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 3600,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(&fail as *const _ as *const c_void),
        );

        println!("[service] binary path: {cmdline}");
        if start_now {
            if let Err(e) = StartServiceW(svc, None) {
                eprintln!("[service] StartServiceW notice: {e}");
            } else {
                println!("[service] started '{SERVICE_NAME}'");
            }
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

/// Stop and delete the `MistStreamHost` Windows Service.
pub fn uninstall_service() -> Result<()> {
    let _ = stop_service();
    let svc_name_w = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .context("OpenSCManagerW (requires Administrator privileges)")?;
        let svc = match OpenServiceW(scm, PCWSTR(svc_name_w.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                    println!("[service] '{SERVICE_NAME}' is not installed");
                    return Ok(());
                }
                return Err(e).context("OpenServiceW");
            }
        };

        let mut st = SERVICE_STATUS::default();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        std::thread::sleep(Duration::from_millis(600));
        DeleteService(svc).context("DeleteService")?;
        println!("[service] removed Windows Service '{SERVICE_NAME}'");
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    Ok(())
}

fn set_status(state: SERVICE_STATUS_CURRENT_STATE, controls: u32, wait_hint_ms: u32) {
    let raw = *STATUS_HANDLE.lock().unwrap();
    if raw == 0 {
        return;
    }
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: NO_ERROR.0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(SERVICE_STATUS_HANDLE(raw as *mut c_void), &st);
    }
}

fn signal_event_raw(lock: &Mutex<isize>) {
    let raw = *lock.lock().unwrap();
    if raw != 0 {
        unsafe {
            let _ = SetEvent(HANDLE(raw as *mut c_void));
        }
    }
}

fn reset_event_raw(lock: &Mutex<isize>) {
    let raw = *lock.lock().unwrap();
    if raw != 0 {
        unsafe {
            let _ = ResetEvent(HANDLE(raw as *mut c_void));
        }
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    event_type: u32,
    event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            svc_log("received STOP/SHUTDOWN from SCM");
            STOP_REQUESTED.store(true, Ordering::Release);
            signal_event_raw(&STOP_EVENT_RAW);
            set_status(SERVICE_STOP_PENDING, 0, 8000);
            NO_ERROR.0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            let sid = if !event_data.is_null() {
                unsafe { (*(event_data as *const WTSSESSION_NOTIFICATION)).dwSessionId }
            } else {
                0xFFFF_FFFF
            };
            LAST_WTS_EVENT.store(event_type, Ordering::Release);
            SESSION_CHANGED.store(true, Ordering::Release);
            match event_type {
                WTS_REMOTE_CONNECT_EVT => {
                    svc_log(&format!(
                        "WTS_REMOTE_CONNECT (sid={sid}) -> kicking active MistStream viewer"
                    ));
                    signal_event_raw(&KICK_EVENT_RAW);
                }
                WTS_CONSOLE_DISCONNECT_EVT => {
                    svc_log(&format!(
                        "WTS_CONSOLE_DISCONNECT (sid={sid}) -> kicking active MistStream viewer"
                    ));
                    signal_event_raw(&KICK_EVENT_RAW);
                }
                WTS_SESSION_LOGOFF_EVT => {
                    svc_log(&format!(
                        "WTS_SESSION_LOGOFF (sid={sid}) -> kicking active MistStream viewer"
                    ));
                    signal_event_raw(&KICK_EVENT_RAW);
                }
                WTS_CONSOLE_CONNECT_EVT => {
                    svc_log(&format!("WTS_CONSOLE_CONNECT (sid={sid})"));
                }
                WTS_REMOTE_DISCONNECT_EVT => {
                    svc_log(&format!("WTS_REMOTE_DISCONNECT (sid={sid})"));
                }
                WTS_SESSION_LOGON_EVT => {
                    svc_log(&format!("WTS_SESSION_LOGON (sid={sid})"));
                }
                WTS_SESSION_LOCK_EVT => {
                    svc_log(&format!("WTS_SESSION_LOCK (sid={sid})"));
                }
                WTS_SESSION_UNLOCK_EVT => {
                    svc_log(&format!("WTS_SESSION_UNLOCK (sid={sid})"));
                }
                other => {
                    svc_log(&format!("WTS_EVENT({other}) sid={sid}"));
                }
            }
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => NO_ERROR.0,
    }
}

struct WorkerChild {
    process: HANDLE,
    pid: u32,
    session_id: u32,
    _log_file: Option<File>,
}

impl WorkerChild {
    fn is_alive(&self) -> bool {
        unsafe { WaitForSingleObject(self.process, 0) != WAIT_OBJECT_0 }
    }

    fn wait_exit(&self, timeout_ms: u32) -> bool {
        unsafe { WaitForSingleObject(self.process, timeout_ms) == WAIT_OBJECT_0 }
    }

    fn terminate(&self) {
        unsafe {
            let _ = TerminateProcess(self.process, 1);
        }
    }
}

impl Drop for WorkerChild {
    fn drop(&mut self) {
        unsafe {
            if !self.process.is_invalid() {
                let _ = CloseHandle(self.process);
            }
        }
    }
}

fn spawn_system_worker_in_session(
    session_id: u32,
    forwarded_args: &[String],
    unified_mode: bool,
) -> Result<WorkerChild> {
    let exe = std::env::current_exe().context("current_exe")?;
    let cmdline = build_worker_command_line_mode(&exe, forwarded_args, unified_mode);
    let mut cmd_w = to_wide(&cmdline);
    let mut desk_w = to_wide("winsta0\\default");

    unsafe {
        let mut self_tok = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            &mut self_tok,
        )
        .context("OpenProcessToken")?;

        let mut dup_tok = HANDLE::default();
        let dup_res = DuplicateTokenEx(
            self_tok,
            windows::Win32::Security::TOKEN_ALL_ACCESS,
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut dup_tok,
        );
        let _ = CloseHandle(self_tok);
        dup_res.context("DuplicateTokenEx")?;

        let sid_val = session_id;
        if let Err(e) = windows::Win32::Security::SetTokenInformation(
            dup_tok,
            TokenSessionId,
            &sid_val as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        ) {
            let _ = CloseHandle(dup_tok);
            return Err(e).context("SetTokenInformation(TokenSessionId)");
        }

        let log_file = open_worker_log_file();
        let mut si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desk_w.as_mut_ptr()),
            ..Default::default()
        };
        let mut inherit = false;
        if let Some(ref f) = log_file {
            let h = HANDLE(f.as_raw_handle() as *mut c_void);
            if windows::Win32::Foundation::SetHandleInformation(
                h,
                windows::Win32::Foundation::HANDLE_FLAG_INHERIT.0,
                windows::Win32::Foundation::HANDLE_FLAG_INHERIT,
            )
            .is_ok()
            {
                si.dwFlags = STARTF_USESTDHANDLES;
                si.hStdOutput = h;
                si.hStdError = h;
                inherit = true;
            }
        }

        let mut pi = PROCESS_INFORMATION::default();
        let res = CreateProcessAsUserW(
            Some(dup_tok),
            PCWSTR::null(),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            inherit,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(dup_tok);
        res.context("CreateProcessAsUserW")?;
        let _ = CloseHandle(pi.hThread);

        svc_log(&format!(
            "spawned SYSTEM worker pid={} in console session {} ({cmdline})",
            pi.dwProcessId, session_id
        ));

        Ok(WorkerChild {
            process: pi.hProcess,
            pid: pi.dwProcessId,
            session_id,
            _log_file: log_file,
        })
    }
}

fn create_global_event(name: &str, manual_reset: bool) -> Result<HANDLE> {
    let wname = to_wide(name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: false.into(),
    };
    unsafe {
        let h = CreateEventW(Some(&sa), manual_reset, false, PCWSTR(wname.as_ptr()))
            .context(format!("CreateEventW({name})"))?;
        let _ = GetLastError() == ERROR_ALREADY_EXISTS;
        Ok(h)
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name_w = to_wide(SERVICE_NAME);
    let h_status = match unsafe {
        RegisterServiceCtrlHandlerExW(
            PCWSTR(name_w.as_ptr()),
            Some(service_ctrl_handler),
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            svc_log(&format!("RegisterServiceCtrlHandlerExW failed: {e}"));
            return;
        }
    };
    *STATUS_HANDLE.lock().unwrap() = h_status.0 as isize;
    set_status(SERVICE_START_PENDING, 0, 5000);

    let _ = win_desktop::ensure_software_sas_policy();
    host_config::ensure_data_dir_secure(&host_config::data_dir());

    let kick_h = match create_global_event(EVENT_KICK_NAME, false) {
        Ok(h) => h,
        Err(e) => {
            svc_log(&format!("failed creating kick event: {e:#}"));
            set_status(SERVICE_STOPPED, 0, 0);
            return;
        }
    };
    let stop_h = match create_global_event(EVENT_STOP_NAME, true) {
        Ok(h) => h,
        Err(e) => {
            svc_log(&format!("failed creating stop event: {e:#}"));
            unsafe {
                let _ = CloseHandle(kick_h);
            }
            set_status(SERVICE_STOPPED, 0, 0);
            return;
        }
    };
    *KICK_EVENT_RAW.lock().unwrap() = kick_h.0 as isize;
    *STOP_EVENT_RAW.lock().unwrap() = stop_h.0 as isize;

    let accepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
    set_status(SERVICE_RUNNING, accepted, 0);
    svc_log("MistStreamHost Windows Service RUNNING (LocalSystem)");

    let dcfg = SERVICE_CFG.get().cloned().unwrap_or(ServiceDispatchCfg {
        forwarded_args: Vec::new(),
        unified_mode: false,
    });
    let mut worker: Option<WorkerChild> = None;
    let mut last_spawn = Instant::now() - Duration::from_secs(10);

    while !STOP_REQUESTED.load(Ordering::Acquire) {
        let active_sid = unsafe { WTSGetActiveConsoleSessionId() };

        if let Some(ref w) = worker {
            let dead = !w.is_alive();
            let sid_switched = active_sid != 0xFFFF_FFFF && active_sid != w.session_id;
            if dead {
                svc_log(&format!(
                    "worker pid={} (sid={}) exited unexpectedly; will respawn",
                    w.pid, w.session_id
                ));
                worker = None;
            } else if sid_switched {
                svc_log(&format!(
                    "console session changed {} -> {}; stopping worker pid={} cleanly",
                    w.session_id, active_sid, w.pid
                ));
                signal_event_raw(&STOP_EVENT_RAW);
                if !w.wait_exit(5000) {
                    svc_log(&format!(
                        "worker pid={} did not exit in 5s, terminating",
                        w.pid
                    ));
                    w.terminate();
                    let _ = w.wait_exit(1000);
                }
                reset_event_raw(&STOP_EVENT_RAW);
                worker = None;
            }
        }

        if worker.is_none()
            && active_sid != 0xFFFF_FFFF
            && last_spawn.elapsed() >= Duration::from_millis(1200)
        {
            reset_event_raw(&STOP_EVENT_RAW);
            last_spawn = Instant::now();
            match spawn_system_worker_in_session(active_sid, &dcfg.forwarded_args, dcfg.unified_mode)
            {
                Ok(child) => worker = Some(child),
                Err(e) => svc_log(&format!(
                    "spawn_system_worker_in_session({active_sid}) failed: {e:#}"
                )),
            }
        }

        SESSION_CHANGED.store(false, Ordering::Release);
        std::thread::sleep(Duration::from_millis(300));
    }

    if let Some(w) = worker.take() {
        svc_log(&format!("stopping worker pid={} on service shutdown", w.pid));
        signal_event_raw(&STOP_EVENT_RAW);
        if !w.wait_exit(6000) {
            svc_log("worker shutdown timed out, terminating");
            w.terminate();
            let _ = w.wait_exit(1000);
        }
    }

    *KICK_EVENT_RAW.lock().unwrap() = 0;
    *STOP_EVENT_RAW.lock().unwrap() = 0;
    unsafe {
        let _ = CloseHandle(kick_h);
        let _ = CloseHandle(stop_h);
    }

    svc_log("MistStreamHost Windows Service STOPPED");
    set_status(SERVICE_STOPPED, 0, 0);
}

/// Enter Windows Service Control Manager dispatch loop (legacy `--service`).
pub fn run_service_dispatcher(forwarded_args: Vec<String>) -> Result<()> {
    run_service_dispatcher_mode(forwarded_args, false)
}

/// Enter Windows Service Control Manager dispatch loop (`unified_mode = true` for `MistRDP.exe --mist-host-service`).
pub fn run_service_dispatcher_mode(forwarded_args: Vec<String>, unified_mode: bool) -> Result<()> {
    let _ = SERVICE_CFG.set(ServiceDispatchCfg {
        forwarded_args,
        unified_mode,
    });
    let mut name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .context("StartServiceCtrlDispatcherW (must be started by Windows SCM)")?;
    }
    Ok(())
}

/// Named-event handle pair opened by the Session-N worker to receive instant session-kick
/// and graceful-stop signals from the Session-0 Service.
pub struct WorkerControlEvents {
    kick: Option<HANDLE>,
    stop: Option<HANDLE>,
}

unsafe impl Send for WorkerControlEvents {}
unsafe impl Sync for WorkerControlEvents {}

impl WorkerControlEvents {
    pub fn open() -> Self {
        let open = |name: &str| -> Option<HANDLE> {
            let w = to_wide(name);
            unsafe {
                OpenEventW(
                    SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000) | EVENT_MODIFY_STATE,
                    false,
                    PCWSTR(w.as_ptr()),
                )
                .ok()
            }
        };
        Self {
            kick: open(EVENT_KICK_NAME),
            stop: open(EVENT_STOP_NAME),
        }
    }

    pub fn poll_kick(&self) -> bool {
        let Some(h) = self.kick else { return false };
        unsafe { WaitForSingleObject(h, 0) == WAIT_OBJECT_0 }
    }

    pub fn is_stop_requested(&self) -> bool {
        let Some(h) = self.stop else { return false };
        unsafe { WaitForSingleObject(h, 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for WorkerControlEvents {
    fn drop(&mut self) {
        unsafe {
            if let Some(h) = self.kick.take() {
                let _ = CloseHandle(h);
            }
            if let Some(h) = self.stop.take() {
                let _ = CloseHandle(h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_args_strip_lifecycle_flags() {
        let args: Vec<String> = vec![
            "mist_host.exe",
            "--install-service",
            "--mist-host-install",
            "--relay",
            "203.0.113.10:7701",
            "--fps",
            "120",
            "--bitrate",
            "20000",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let fwd = extract_forwarded_args(&args);
        assert_eq!(
            fwd,
            vec!["--relay", "203.0.113.10:7701", "--fps", "120", "--bitrate", "20000"]
        );
    }

    #[test]
    fn forwarded_args_strip_install_and_no_start_flags() {
        let args: Vec<String> = vec![
            "MistRDP.exe",
            "--mist-host-install",
            "--no-start",
            "--relay",
            "203.0.113.10:7701",
            "--fps",
            "120",
            "--bitrate",
            "20000",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let fwd = extract_forwarded_args(&args);
        assert_eq!(
            fwd,
            vec!["--relay", "203.0.113.10:7701", "--fps", "120", "--bitrate", "20000"]
        );
        assert!(!fwd.iter().any(|a| a == "--mist-host-install" || a == "--no-start"));
    }

    #[test]
    fn service_and_worker_command_lines_quote_spaces() {
        let exe = PathBuf::from(r"C:\Program Files\MistStream\mist_host.exe");
        let fwd = vec!["--relay".into(), "203.0.113.10:7701".into()];
        let svc = build_service_command_line(&exe, &fwd);
        assert_eq!(
            svc,
            r#""C:\Program Files\MistStream\mist_host.exe" --service --relay 203.0.113.10:7701"#
        );
        let wrk = build_worker_command_line(&exe, &fwd);
        assert_eq!(
            wrk,
            r#""C:\Program Files\MistStream\mist_host.exe" --worker --service-managed --relay 203.0.113.10:7701"#
        );

        let unified = PathBuf::from(STANDARD_UNIFIED_EXE);
        assert_eq!(
            build_service_command_line_mode(&unified, &[], true),
            r#""C:\Program Files\MistStream\MistRDP.exe" --mist-host-service"#
        );
        assert_eq!(
            build_worker_command_line_mode(&unified, &[], true),
            r#""C:\Program Files\MistStream\MistRDP.exe" --mist-host-worker --service-managed"#
        );
    }
}
