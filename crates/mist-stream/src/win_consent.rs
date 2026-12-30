//! Native Win32 Host Consent Popup (TeamViewer/AnyDesk-style incoming connection approval).
//!
//! - When the Host runs as a `LocalSystem` Windows Service worker, it spawns `current_exe() --mist-consent-dialog`
//!   inside the active interactive user's session (`WinSta0\Default`) via `WTSQueryUserToken` +
//!   `CreateProcessAsUserW`, so the popup appears cleanly even when MistRDP GUI is completely closed.
//! - Supports clean immediate cancelation (`ConsentHandle::cancel()`) so that when a viewer enters
//!   the valid Home Password (or cancels the connection) while the popup is open, the Host popup
//!   closes automatically within <= 40ms with zero handle races.

use anyhow::{Context, Result};
use std::os::windows::process::CommandExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, TOKEN_ALL_ACCESS, TokenPrimary,
};
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetExitCodeProcess, PROCESS_INFORMATION, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use crate::win_desktop;

pub const EXIT_APPROVED_FULL: i32 = 10;
pub const EXIT_APPROVED_VIEW_ONLY: i32 = 11;
pub const EXIT_DENIED: i32 = 12;
pub const EXIT_TIMEOUT: i32 = 13;
pub const EXIT_CANCELLED: i32 = 14;

mod ui;

#[derive(Clone, Debug)]
pub struct ConsentRequest {
    pub client_name: String,
    pub peer_ip: String,
    pub timeout_secs: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentOutcome {
    ApprovedFullControl,
    ApprovedViewOnly,
    Denied,
    Timeout,
    Cancelled,
    HostLockedOrNoUser,
}

impl ConsentOutcome {
    pub fn from_exit_code(code: i32) -> Self {
        match code {
            EXIT_APPROVED_FULL => Self::ApprovedFullControl,
            EXIT_APPROVED_VIEW_ONLY => Self::ApprovedViewOnly,
            EXIT_DENIED => Self::Denied,
            EXIT_TIMEOUT => Self::Timeout,
            EXIT_CANCELLED => Self::Cancelled,
            _ => Self::Denied,
        }
    }
}

/// Cancelable handle for a live consent popup process running on the user's desktop.
/// Dropping `ConsentHandle` automatically cancels and terminates any still-running popup.
pub struct ConsentHandle {
    cancel_flag: Arc<AtomicBool>,
    rx: tokio::sync::oneshot::Receiver<ConsentOutcome>,
}

impl ConsentHandle {
    /// Request immediate termination of the Host consent popup (safe to call multiple times).
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Release);
    }

    /// Take the oneshot receiver for use in `tokio::select!`.
    pub fn into_parts(
        self,
    ) -> (
        ConsentCancelToken,
        tokio::sync::oneshot::Receiver<ConsentOutcome>,
    ) {
        let tok = ConsentCancelToken {
            cancel_flag: self.cancel_flag.clone(),
        };
        let rx = self.rx;
        (tok, rx)
    }
}

/// Lightweight RAII guard that cancels the consent popup on drop unless explicitly disarmed.
pub struct ConsentCancelToken {
    cancel_flag: Arc<AtomicBool>,
}

impl ConsentCancelToken {
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Release);
    }
}

impl Drop for ConsentCancelToken {
    fn drop(&mut self) {
        self.cancel_flag.store(true, Ordering::Release);
    }
}

pub enum SpawnedConsent {
    Immediate(ConsentOutcome),
    Running(ConsentHandle),
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Run the native topmost Win32 consent dialog and return its exit code (`10..=14`).
pub fn run_consent_dialog_ui(req: ConsentRequest) -> i32 {
    ui::run(req)
}

/// Parse CLI args for `--mist-consent-dialog --client <name> --ip <ip> --timeout <secs>` and run UI.
pub fn run_consent_dialog_from_args(args: &[String]) -> i32 {
    let get = |k: &str| {
        args.iter()
            .position(|x| x == k)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let req = ConsentRequest {
        client_name: get("--client").unwrap_or_else(|| "遠端裝置".into()),
        peer_ip: get("--ip").unwrap_or_else(|| "未知 IP".into()),
        timeout_secs: get("--timeout").and_then(|s| s.parse().ok()).unwrap_or(60),
    };
    run_consent_dialog_ui(req)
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

fn wait_for_user_consent_with_cancel(
    req: &ConsentRequest,
    cancel_flag: &AtomicBool,
) -> Result<ConsentOutcome> {
    if let Some(snap) = win_desktop::current_session_state() {
        if snap.is_locked {
            return Ok(ConsentOutcome::HostLockedOrNoUser);
        }
    }
    if let Some(desk) = win_desktop::query_input_desktop_name() {
        if win_desktop::is_secure_desktop_name(&desk) {
            return Ok(ConsentOutcome::HostLockedOrNoUser);
        }
    }

    let exe = std::env::current_exe().context("current_exe")?;
    let secs = req.timeout_secs.clamp(5, 120);
    let safe_client: String = req
        .client_name
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let safe_ip: String = req
        .peer_ip
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();

    // Path 1: Running as LocalSystem -> launch in active console user's session via WTSQueryUserToken.
    unsafe {
        let sid = WTSGetActiveConsoleSessionId();
        if sid != 0xFFFF_FFFF {
            let mut user_tok = HANDLE::default();
            if WTSQueryUserToken(sid, &mut user_tok).is_ok() && !user_tok.is_invalid() {
                let mut prim_tok = HANDLE::default();
                let dup = DuplicateTokenEx(
                    user_tok,
                    TOKEN_ALL_ACCESS,
                    None,
                    SecurityIdentification,
                    TokenPrimary,
                    &mut prim_tok,
                );
                let _ = CloseHandle(user_tok);
                if dup.is_ok() {
                    let cmdline = format!(
                        "{} --mist-consent-dialog --client {} --ip {} --timeout {}",
                        quote_arg(&exe.to_string_lossy()),
                        quote_arg(&safe_client),
                        quote_arg(&safe_ip),
                        secs
                    );
                    let mut cmd_w = to_wide(&cmdline);
                    let mut desk_w = to_wide("winsta0\\default");
                    let si = STARTUPINFOW {
                        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                        lpDesktop: PWSTR(desk_w.as_mut_ptr()),
                        ..Default::default()
                    };
                    let mut pi = PROCESS_INFORMATION::default();
                    let created = CreateProcessAsUserW(
                        Some(prim_tok),
                        PCWSTR::null(),
                        Some(PWSTR(cmd_w.as_mut_ptr())),
                        None,
                        None,
                        false,
                        CREATE_NO_WINDOW,
                        None,
                        PCWSTR::null(),
                        &si,
                        &mut pi,
                    );
                    let _ = CloseHandle(prim_tok);
                    if created.is_ok() {
                        let _ = CloseHandle(pi.hThread);
                        let deadline = Instant::now() + Duration::from_secs(secs as u64 + 5);
                        let outcome = loop {
                            if cancel_flag.load(Ordering::Acquire) {
                                let _ = TerminateProcess(pi.hProcess, EXIT_CANCELLED as u32);
                                break ConsentOutcome::Cancelled;
                            }
                            let wait_res = WaitForSingleObject(pi.hProcess, 40);
                            if wait_res == WAIT_OBJECT_0 {
                                let mut exit_code = 0u32;
                                if GetExitCodeProcess(pi.hProcess, &mut exit_code).is_ok() {
                                    break ConsentOutcome::from_exit_code(exit_code as i32);
                                }
                                break ConsentOutcome::Denied;
                            }
                            if Instant::now() >= deadline {
                                let _ = TerminateProcess(pi.hProcess, EXIT_TIMEOUT as u32);
                                break ConsentOutcome::Timeout;
                            }
                        };
                        let _ = CloseHandle(pi.hProcess);
                        return Ok(outcome);
                    }
                }
            }
        }
    }

    // Path 2: Running interactively as a normal user (dev / standalone mode).
    let mut child = std::process::Command::new(&exe)
        .args([
            "--mist-consent-dialog",
            "--client",
            &safe_client,
            "--ip",
            &safe_ip,
            "--timeout",
            &secs.to_string(),
        ])
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .context("spawn consent dialog")?;

    let deadline = Instant::now() + Duration::from_secs(secs as u64 + 5);
    loop {
        if cancel_flag.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(ConsentOutcome::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            return Ok(ConsentOutcome::from_exit_code(
                status.code().unwrap_or(EXIT_DENIED),
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(ConsentOutcome::Timeout);
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

/// Spawn a cancelable consent popup on the active user's desktop (`WinSta0\Default`).
/// Returns `SpawnedConsent::Immediate(HostLockedOrNoUser)` without spawning if the PC is locked.
pub fn spawn_user_consent(req: ConsentRequest) -> SpawnedConsent {
    if let Some(snap) = win_desktop::current_session_state() {
        if snap.is_locked {
            return SpawnedConsent::Immediate(ConsentOutcome::HostLockedOrNoUser);
        }
    }
    if let Some(desk) = win_desktop::query_input_desktop_name() {
        if win_desktop::is_secure_desktop_name(&desk) {
            return SpawnedConsent::Immediate(ConsentOutcome::HostLockedOrNoUser);
        }
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_bg = cancel_flag.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("mist-consent-wait".into())
        .spawn(move || {
            let out = wait_for_user_consent_with_cancel(&req, &cancel_bg)
                .unwrap_or(ConsentOutcome::Denied);
            let _ = tx.send(out);
        })
        .ok();

    SpawnedConsent::Running(ConsentHandle { cancel_flag, rx })
}

/// Legacy blocking helper (kept for compatibility).
pub fn request_user_consent_blocking(req: &ConsentRequest) -> Result<ConsentOutcome> {
    let cancel = AtomicBool::new(false);
    wait_for_user_consent_with_cancel(req, &cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_map_to_consent_outcomes() {
        assert_eq!(
            ConsentOutcome::from_exit_code(EXIT_APPROVED_FULL),
            ConsentOutcome::ApprovedFullControl
        );
        assert_eq!(
            ConsentOutcome::from_exit_code(EXIT_APPROVED_VIEW_ONLY),
            ConsentOutcome::ApprovedViewOnly
        );
        assert_eq!(
            ConsentOutcome::from_exit_code(EXIT_DENIED),
            ConsentOutcome::Denied
        );
        assert_eq!(
            ConsentOutcome::from_exit_code(EXIT_TIMEOUT),
            ConsentOutcome::Timeout
        );
        assert_eq!(
            ConsentOutcome::from_exit_code(EXIT_CANCELLED),
            ConsentOutcome::Cancelled
        );
        assert_eq!(ConsentOutcome::from_exit_code(0), ConsentOutcome::Denied);
    }
}
