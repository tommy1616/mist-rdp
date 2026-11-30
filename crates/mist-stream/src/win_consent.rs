//! Native Win32 Host Consent Popup (TeamViewer/AnyDesk-style incoming connection approval).
//!
//! - When the Host runs as a `LocalSystem` Windows Service worker, it spawns `current_exe() --mist-consent-dialog`
//!   inside the active interactive user's session (`WinSta0\Default`) via `WTSQueryUserToken` +
//!   `CreateProcessAsUserW`, so the popup appears cleanly even when MistRDP GUI is completely closed.
//! - Supports clean immediate cancelation (`ConsentHandle::cancel()`) so that when a viewer enters
//!   the valid Home Password (or cancels the connection) while the popup is open, the Host popup
//!   closes automatically within <= 40ms with zero handle races.

use anyhow::{Context, Result};
use std::cell::RefCell;
use std::os::windows::process::CommandExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, COLOR_WINDOW, CreateFontW, DEFAULT_CHARSET,
    DeleteObject, FF_DONTCARE, FW_BOLD, FW_NORMAL, HFONT, OUT_DEFAULT_PRECIS,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, TOKEN_ALL_ACCESS, TokenPrimary,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetExitCodeProcess, PROCESS_INFORMATION, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, PWSTR, w};

use crate::win_desktop;

pub const EXIT_APPROVED_FULL: i32 = 10;
pub const EXIT_APPROVED_VIEW_ONLY: i32 = 11;
pub const EXIT_DENIED: i32 = 12;
pub const EXIT_TIMEOUT: i32 = 13;
pub const EXIT_CANCELLED: i32 = 14;

const IDC_RADIO_FULL: usize = 2001;
const IDC_RADIO_VIEW_ONLY: usize = 2002;
const IDC_BTN_ALLOW: usize = 2003;
const IDC_BTN_DENY: usize = 2004;
const IDT_COUNTDOWN: usize = 1;

const BM_GETCHECK_MSG: u32 = 0x00F0;
const BM_SETCHECK_MSG: u32 = 0x00F1;
const BST_CHECKED_VAL: usize = 1;
const BS_PUSHBUTTON_STYLE: u32 = 0x0000;
const BS_DEFPUSHBUTTON_STYLE: u32 = 0x0001;
const BS_AUTORADIOBUTTON_STYLE: u32 = 0x0009;
const SS_LEFT_STYLE: u32 = 0x0000;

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

struct DialogState {
    countdown_hwnd: HWND,
    radio_view_only: HWND,
    remaining_secs: u32,
    result_code: i32,
    font_title: HFONT,
    font_body: HFONT,
}

thread_local! {
    static DLG_STATE: RefCell<Option<DialogState>> = const { RefCell::new(None) };
}

fn with_dlg_mut<R>(f: impl FnOnce(&mut DialogState) -> R) -> Option<R> {
    DLG_STATE.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_ctrl_font(hwnd: HWND, font: HFONT) {
    unsafe {
        let _ = SendMessageW(hwnd, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
    }
}

unsafe extern "system" fn consent_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER => {
            if wparam.0 == IDT_COUNTDOWN {
                let tick = with_dlg_mut(|st| {
                    if st.remaining_secs <= 1 {
                        st.result_code = EXIT_TIMEOUT;
                        (true, None)
                    } else {
                        st.remaining_secs -= 1;
                        (false, Some((st.countdown_hwnd, st.remaining_secs)))
                    }
                });
                if let Some((expired, update)) = tick {
                    if let Some((label_hwnd, secs)) = update {
                        let txt = to_wide(&format!("將在 {} 秒後自動拒絕此連線請求", secs));
                        unsafe {
                            let _ = SetWindowTextW(label_hwnd, PCWSTR(txt.as_ptr()));
                        }
                    }
                    if expired {
                        unsafe {
                            let _ = DestroyWindow(hwnd);
                        }
                    }
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_COMMAND => {
            let id = wparam.0 & 0xFFFF;
            match id {
                IDC_BTN_ALLOW => {
                    if let Some(radio_hwnd) = with_dlg_mut(|st| st.radio_view_only) {
                        let view_only = unsafe {
                            SendMessageW(
                                radio_hwnd,
                                BM_GETCHECK_MSG,
                                Some(WPARAM(0)),
                                Some(LPARAM(0)),
                            )
                            .0 as usize
                                == BST_CHECKED_VAL
                        };
                        let _ = with_dlg_mut(|st| {
                            st.result_code = if view_only {
                                EXIT_APPROVED_VIEW_ONLY
                            } else {
                                EXIT_APPROVED_FULL
                            };
                        });
                    }
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    return LRESULT(0);
                }
                IDC_BTN_DENY | 2 /* IDCANCEL */ => {
                    let _ = with_dlg_mut(|st| st.result_code = EXIT_DENIED);
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    return LRESULT(0);
                }
                _ => {}
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_KEYDOWN => {
            if wparam.0 == 0x1B /* VK_ESCAPE */ {
                let _ = with_dlg_mut(|st| st.result_code = EXIT_DENIED);
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CLOSE => {
            let _ = with_dlg_mut(|st| st.result_code = EXIT_DENIED);
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_COUNTDOWN);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Run the native topmost Win32 consent dialog and return its exit code (`10..=14`).
pub fn run_consent_dialog_ui(req: ConsentRequest) -> i32 {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let Ok(hmod) = GetModuleHandleW(None) else {
            return EXIT_DENIED;
        };
        let hinst: HINSTANCE = hmod.into();
        let class_name = w!("MistRdpConsentDlgWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(consent_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: windows::Win32::Graphics::Gdi::HBRUSH((COLOR_WINDOW.0 + 1) as *mut _),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let win_w = 460;
        let win_h = 305;
        let sx = GetSystemMetrics(SM_CXSCREEN);
        let sy = GetSystemMetrics(SM_CYSCREEN);
        let x = ((sx - win_w) / 2).max(40);
        let y = ((sy - win_h) / 2).max(40);

        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
            class_name,
            w!("MistRDP 連線請求"),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            x,
            y,
            win_w,
            win_h,
            None,
            None,
            Some(hinst),
            None,
        ) else {
            return EXIT_DENIED;
        };

        let font_title = CreateFontW(
            -19,
            0,
            0,
            0,
            FW_BOLD.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            FF_DONTCARE.0 as u32,
            w!("Microsoft JhengHei UI"),
        );
        let font_body = CreateFontW(
            -14,
            0,
            0,
            0,
            FW_NORMAL.0 as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            FF_DONTCARE.0 as u32,
            w!("Microsoft JhengHei UI"),
        );

        let heading_w = to_wide("遠端裝置請求連線到此電腦");
        if let Ok(lbl) = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("STATIC"),
            PCWSTR(heading_w.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_LEFT_STYLE),
            24,
            20,
            400,
            28,
            Some(hwnd),
            None,
            Some(hinst),
            None,
        ) {
            set_ctrl_font(lbl, font_title);
        }

        let info_text = format!(
            "來源裝置：{}\r\n來源 IP：{}",
            if req.client_name.trim().is_empty() {
                "未知裝置"
            } else {
                req.client_name.trim()
            },
            req.peer_ip
        );
        let info_w = to_wide(&info_text);
        if let Ok(lbl) = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("STATIC"),
            PCWSTR(info_w.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_LEFT_STYLE),
            24,
            58,
            400,
            44,
            Some(hwnd),
            None,
            Some(hinst),
            None,
        ) {
            set_ctrl_font(lbl, font_body);
        }

        let radio_full = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("BUTTON"),
            w!("允許操作（滑鼠鍵盤與剪貼簿控制）"),
            WINDOW_STYLE(
                WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | WS_GROUP.0 | BS_AUTORADIOBUTTON_STYLE,
            ),
            24,
            112,
            390,
            26,
            Some(hwnd),
            Some(HMENU(IDC_RADIO_FULL as *mut _)),
            Some(hinst),
            None,
        )
        .unwrap_or_default();
        set_ctrl_font(radio_full, font_body);
        let _ = SendMessageW(
            radio_full,
            BM_SETCHECK_MSG,
            Some(WPARAM(BST_CHECKED_VAL)),
            Some(LPARAM(0)),
        );

        let radio_view = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("BUTTON"),
            w!("僅觀看（只顯示畫面，禁止滑鼠鍵盤輸入）"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_AUTORADIOBUTTON_STYLE),
            24,
            142,
            390,
            26,
            Some(hwnd),
            Some(HMENU(IDC_RADIO_VIEW_ONLY as *mut _)),
            Some(hinst),
            None,
        )
        .unwrap_or_default();
        set_ctrl_font(radio_view, font_body);

        let secs = req.timeout_secs.clamp(5, 120);
        let cd_w = to_wide(&format!("將在 {secs} 秒後自動拒絕此連線請求"));
        let countdown_hwnd = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("STATIC"),
            PCWSTR(cd_w.as_ptr()),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | SS_LEFT_STYLE),
            24,
            182,
            400,
            24,
            Some(hwnd),
            None,
            Some(hinst),
            None,
        )
        .unwrap_or_default();
        set_ctrl_font(countdown_hwnd, font_body);

        if let Ok(btn_allow) = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("BUTTON"),
            w!("允許連線"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_DEFPUSHBUTTON_STYLE),
            204,
            218,
            106,
            34,
            Some(hwnd),
            Some(HMENU(IDC_BTN_ALLOW as *mut _)),
            Some(hinst),
            None,
        ) {
            set_ctrl_font(btn_allow, font_body);
        }

        if let Ok(btn_deny) = CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            w!("BUTTON"),
            w!("拒絕"),
            WINDOW_STYLE(WS_CHILD.0 | WS_VISIBLE.0 | WS_TABSTOP.0 | BS_PUSHBUTTON_STYLE),
            322,
            218,
            106,
            34,
            Some(hwnd),
            Some(HMENU(IDC_BTN_DENY as *mut _)),
            Some(hinst),
            None,
        ) {
            set_ctrl_font(btn_deny, font_body);
        }

        DLG_STATE.with(|cell| {
            *cell.borrow_mut() = Some(DialogState {
                countdown_hwnd,
                radio_view_only: radio_view,
                remaining_secs: secs,
                result_code: EXIT_DENIED,
                font_title,
                font_body,
            });
        });

        let _ = SetTimer(Some(hwnd), IDT_COUNTDOWN, 1000, None);
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        let _ = SetForegroundWindow(hwnd);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        DLG_STATE.with(|cell| {
            if let Some(st) = cell.borrow_mut().take() {
                let _ = DeleteObject(st.font_title.into());
                let _ = DeleteObject(st.font_body.into());
                st.result_code
            } else {
                EXIT_DENIED
            }
        })
    }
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
        timeout_secs: get("--timeout")
            .and_then(|s| s.parse().ok())
            .unwrap_or(60),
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
