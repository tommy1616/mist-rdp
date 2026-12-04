//! Windows secure desktop (`Default` <-> `Winlogon`) tracking, `SendSAS` (Ctrl+Alt+Del),
//! session state inspection (Console vs RDP vs Locked), and SYSTEM-safe `LockWorkStation`.

use anyhow::{Context, Result};
use std::cell::Cell;
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::Security::{
    DuplicateTokenEx, ImpersonateLoggedOnUser, RevertToSelf, SecurityIdentification,
    SecurityImpersonation, TOKEN_ALL_ACCESS, TokenPrimary,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, RegCloseKey,
    RegCreateKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
    WTS_SESSIONSTATE_LOCK, WTSActive, WTSClientProtocolType, WTSConnectState,
    WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfoEx, WTS_SESSION_INFOW,
};
use windows::Win32::System::Shutdown::LockWorkStation;
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_ACCESS_FLAGS, DESKTOP_CONTROL_FLAGS, GetThreadDesktop, GetUserObjectInformationW, HDESK, OpenInputDesktop,
    SetThreadDesktop, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcessId, GetCurrentThreadId,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::core::{PCWSTR, PWSTR, s, w};

const DESKTOP_ALL_ACCESS_MASK: u32 = 0x000F_01FF;
const DESKTOP_READOBJECTS_MASK: u32 = 0x0000_0001;

thread_local! {
    static OWNED_THREAD_DESK: Cell<isize> = const { Cell::new(0) };
}

fn query_desktop_name(hdesk: HDESK) -> Option<String> {
    if hdesk.is_invalid() {
        return None;
    }
    let mut buf = [0u16; 128];
    let mut needed = 0u32;
    unsafe {
        if GetUserObjectInformationW(
            HANDLE(hdesk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr() as *mut c_void),
            (buf.len() * std::mem::size_of::<u16>()) as u32,
            Some(&mut needed),
        )
        .is_err()
        {
            return None;
        }
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Returns the name of the currently active input desktop on `WinSta0`
/// (typically `"Default"`, `"Winlogon"`, or `"Screen-saver"`).
pub fn query_input_desktop_name() -> Option<String> {
    unsafe {
        let h = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS_MASK)).ok()?;
        let name = query_desktop_name(h);
        let _ = CloseDesktop(h);
        name
    }
}

/// Returns the name of the desktop currently assigned to the calling thread.
pub fn current_thread_desktop_name() -> Option<String> {
    unsafe {
        let h = GetThreadDesktop(GetCurrentThreadId()).ok()?;
        query_desktop_name(h)
    }
}

/// Returns `true` when the desktop name is a secure desktop (`Winlogon` — UAC, Lock Screen, SAS).
pub fn is_secure_desktop_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("Winlogon")
}

/// Ensure the calling thread is attached to the currently active input desktop
/// (`Default` or `Winlogon`).
///
/// Returns `Ok(Some(new_name))` when the thread switched to a different desktop,
/// `Ok(None)` when already on the active input desktop.
///
/// NOTE: Only call this on threads that own NO windows and NO hooks (e.g. capture thread,
/// dedicated input injector thread, cursor polling thread).
pub fn sync_thread_to_input_desktop() -> Result<Option<String>> {
    unsafe {
        let cur_name = current_thread_desktop_name();
        let h_in = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(DESKTOP_ALL_ACCESS_MASK))
            .or_else(|_| OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS_MASK)))
            .context("OpenInputDesktop")?;
        let target_name = query_desktop_name(h_in).unwrap_or_default();
        if cur_name
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(&target_name))
        {
            let _ = CloseDesktop(h_in);
            return Ok(None);
        }
        if let Err(e) = SetThreadDesktop(h_in) {
            let _ = CloseDesktop(h_in);
            return Err(e.into());
        }
        OWNED_THREAD_DESK.with(|cell| {
            let prev = cell.replace(h_in.0 as isize);
            if prev != 0 {
                let _ = CloseDesktop(HDESK(prev as *mut c_void));
            }
        });
        Ok(Some(target_name))
    }
}

/// Returns `true` if Windows UAC prompt (`consent.exe`) is currently running.
pub fn is_uac_consent_running() -> bool {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return false;
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = false;
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let len = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                if name.eq_ignore_ascii_case("consent.exe") {
                    found = true;
                    break;
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

/// Snapshot of the current Windows Terminal Services session state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub my_sid: u32,
    pub active_console_sid: u32,
    pub is_active: bool,
    /// `0` = Console, `1` = ICA, `2` = RDP.
    pub protocol_type: u16,
    pub is_locked: bool,
}

impl SessionSnapshot {
    /// True when this process is running in the active physical console session (not RDP, not disconnected).
    pub fn is_active_console(&self) -> bool {
        self.my_sid != 0
            && self.my_sid == self.active_console_sid
            && self.is_active
            && self.protocol_type == 0
    }
}

/// Query current process's WTS session ID, active console session ID, connect state,
/// protocol type (0 = Console, 2 = RDP), and lock state.
pub fn current_session_state() -> Option<SessionSnapshot> {
    unsafe {
        let mut my_sid = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut my_sid).is_err() {
            return None;
        }
        let active_console_sid = WTSGetActiveConsoleSessionId();

        let mut is_active = false;
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSConnectState,
            &mut buf,
            &mut bytes,
        )
        .is_ok()
            && !buf.is_null()
            && bytes as usize >= std::mem::size_of::<WTS_CONNECTSTATE_CLASS>()
        {
            let state = *(buf.0 as *const WTS_CONNECTSTATE_CLASS);
            is_active = state == WTSActive;
            WTSFreeMemory(buf.0 as *mut c_void);
        }

        let mut protocol_type = 0u16;
        let mut buf2 = PWSTR::null();
        let mut bytes2 = 0u32;
        if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            WTS_CURRENT_SESSION,
            WTSClientProtocolType,
            &mut buf2,
            &mut bytes2,
        )
        .is_ok()
            && !buf2.is_null()
            && bytes2 as usize >= std::mem::size_of::<u16>()
        {
            protocol_type = *(buf2.0 as *const u16);
            WTSFreeMemory(buf2.0 as *mut c_void);
        }

        let is_locked = query_session_locked(my_sid);

        Some(SessionSnapshot {
            my_sid,
            active_console_sid,
            is_active,
            protocol_type,
            is_locked,
        })
    }
}

/// Returns `true` if ANY active Windows Terminal Services session on this host is currently
/// using the RDP protocol (`WTSClientProtocolType == 2`), meaning `RdpIdd.dll` is active.
pub fn has_active_rdp_session() -> bool {
    unsafe {
        let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            0,
            1,
            &mut sessions,
            &mut count,
        )
        .is_err()
            || sessions.is_null()
        {
            // Fail-closed: if we cannot enumerate sessions, assume RDP might be active
            // rather than risking a MistVDD / RdpIdd display stack collision.
            return true;
        }
        let mut found_rdp = false;
        let slice = std::slice::from_raw_parts(sessions, count as usize);
        for sess in slice {
            if sess.State != WTSActive {
                continue;
            }
            let mut buf = PWSTR::null();
            let mut bytes = 0u32;
            if WTSQuerySessionInformationW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                sess.SessionId,
                WTSClientProtocolType,
                &mut buf,
                &mut bytes,
            )
            .is_ok()
                && !buf.is_null()
                && bytes as usize >= std::mem::size_of::<u16>()
            {
                let proto = *(buf.0 as *const u16);
                WTSFreeMemory(buf.0 as *mut c_void);
                if proto == 2 {
                    found_rdp = true;
                    break;
                }
            }
        }
        WTSFreeMemory(sessions as *mut c_void);
        found_rdp
    }
}

/// Returns `true` only when this process is running in the active physical console session
/// and no active RDP (`RdpIdd`) session is present on the host.
pub fn can_safely_use_vdd() -> bool {
    current_session_state().is_some_and(|s| s.is_active_console()) && !has_active_rdp_session()
}

/// Query whether a given Windows session is currently locked (Windows 8/10/11 semantics:
/// `SessionFlags == WTS_SESSIONSTATE_LOCK as i32` (0)).
pub fn query_session_locked(sid: u32) -> bool {
    unsafe {
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        if WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            sid,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes,
        )
        .is_err()
            || buf.is_null()
        {
            return false;
        }
        let locked = if bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let info = &*(buf.0 as *const WTSINFOEXW);
            info.Level == 1 && info.Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_LOCK as i32
        } else {
            false
        };
        WTSFreeMemory(buf.0 as *mut c_void);
        locked
    }
}

/// Trigger a real Windows Secure Attention Sequence (`Ctrl+Alt+Del`) via `sas.dll!SendSAS`.
/// Works when running as `LocalSystem` (or elevated with `SoftwareSASGeneration` enabled).
pub fn send_sas() -> bool {
    type SendSasFn = unsafe extern "system" fn(as_user: i32);
    unsafe {
        let Ok(hmod): Result<HMODULE, _> = LoadLibraryW(w!("sas.dll")) else {
            return false;
        };
        let Some(proc) = GetProcAddress(hmod, s!("SendSAS")) else {
            return false;
        };
        let f: SendSasFn = std::mem::transmute(proc);
        f(0); // FALSE = calling as service / SYSTEM
        true
    }
}

/// Ensure `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SoftwareSASGeneration`
/// allows services (`>= 1`) to invoke `SendSAS(FALSE)`.
pub fn ensure_software_sas_policy() -> Result<()> {
    unsafe {
        let mut hkey = HKEY::default();
        let subkey = w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System");
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey,
            None,
            None,
            Default::default(),
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .context("RegCreateKeyExW Policies\\System")?;

        let val_name = w!("SoftwareSASGeneration");
        let mut cur_val: u32 = 0;
        let mut cur_len: u32 = std::mem::size_of::<u32>() as u32;
        let mut reg_type = REG_DWORD;
        let has_val = RegQueryValueExW(
            hkey,
            val_name,
            None,
            Some(&mut reg_type),
            Some(&mut cur_val as *mut u32 as *mut u8),
            Some(&mut cur_len),
        )
        .is_ok();

        if !has_val || cur_val == 0 {
            let new_val: u32 = 3; // Allow both services (1) and Ease of Access (2)
            let bytes = new_val.to_le_bytes();
            let res = RegSetValueExW(hkey, val_name, None, REG_DWORD, Some(&bytes));
            let _ = RegCloseKey(hkey);
            res.ok().context("RegSetValueExW SoftwareSASGeneration")?;
        } else {
            let _ = RegCloseKey(hkey);
        }
        Ok(())
    }
}

/// Lock the active interactive console session reliably, whether running as a normal user
/// OR as `LocalSystem` in the active console session.
pub fn lock_active_session() -> bool {
    unsafe {
        let sid = WTSGetActiveConsoleSessionId();
        if sid == 0xFFFF_FFFF {
            return false;
        }
        if query_session_locked(sid) {
            return true;
        }

        // Path 1: When running as LocalSystem, impersonate the logged-in user token and call LockWorkStation().
        let mut user_tok = HANDLE::default();
        if WTSQueryUserToken(sid, &mut user_tok).is_ok() && !user_tok.is_invalid() {
            let mut imp_tok = HANDLE::default();
            let mut locked = false;
            if DuplicateTokenEx(
                user_tok,
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                windows::Win32::Security::TokenImpersonation,
                &mut imp_tok,
            )
            .is_ok()
            {
                if ImpersonateLoggedOnUser(imp_tok).is_ok() {
                    locked = LockWorkStation().is_ok();
                    let _ = RevertToSelf();
                }
                let _ = CloseHandle(imp_tok);
            }

            // Path 2 fallback under SYSTEM: spawn hidden `rundll32.exe user32.dll,LockWorkStation` as user.
            if !locked {
                let mut prim_tok = HANDLE::default();
                if DuplicateTokenEx(
                    user_tok,
                    TOKEN_ALL_ACCESS,
                    None,
                    SecurityIdentification,
                    TokenPrimary,
                    &mut prim_tok,
                )
                .is_ok()
                {
                    let mut cmd: Vec<u16> = "rundll32.exe user32.dll,LockWorkStation\0"
                        .encode_utf16()
                        .collect();
                    let mut desk: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
                    let si = STARTUPINFOW {
                        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                        lpDesktop: PWSTR(desk.as_mut_ptr()),
                        ..Default::default()
                    };
                    let mut pi = PROCESS_INFORMATION::default();
                    if CreateProcessAsUserW(
                        Some(prim_tok),
                        PCWSTR::null(),
                        Some(PWSTR(cmd.as_mut_ptr())),
                        None,
                        None,
                        false,
                        CREATE_NO_WINDOW,
                        None,
                        PCWSTR::null(),
                        &si,
                        &mut pi,
                    )
                    .is_ok()
                    {
                        locked = true;
                        let _ = CloseHandle(pi.hThread);
                        let _ = CloseHandle(pi.hProcess);
                    }
                    let _ = CloseHandle(prim_tok);
                }
            }
            let _ = CloseHandle(user_tok);
            if locked {
                return true;
            }
        }

        // Path 3: Normal interactive user mode (non-SYSTEM).
        if LockWorkStation().is_ok() {
            return true;
        }
        // Final fallback for normal user mode
        std::process::Command::new("rundll32.exe")
            .args(["user32.dll,LockWorkStation"])
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_desktop_name_detection() {
        assert!(is_secure_desktop_name("Winlogon"));
        assert!(is_secure_desktop_name("winlogon"));
        assert!(!is_secure_desktop_name("Default"));
        assert!(!is_secure_desktop_name("Screen-saver"));
    }

    #[test]
    fn query_current_session_and_desktop_succeeds() {
        let snap = current_session_state().expect("session snapshot");
        assert!(snap.my_sid < 0xFFFF_FFFF);
        // On interactive desktop, thread desktop name is readable.
        let desk = current_thread_desktop_name();
        assert!(desk.is_some());
    }
}
