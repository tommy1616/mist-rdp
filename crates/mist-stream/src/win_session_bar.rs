//! Native Win32 Host Active-Session Floating Control Bar (AnyDesk / TeamViewer-style).
//!
//! - Spawned on the active interactive user desktop (`WinSta0\Default`) via `WTSQueryUserToken` +
//!   `CreateProcessAsUserW` when the Host runs as a `LocalSystem` Windows Service (with fallback
//!   to direct child spawn in standalone mode).
//! - Communicates over strictly scoped anonymous kernel pipes (NDJSON lines on stdin/stdout):
//!   - Bar -> Host: `{"action":"toggle_view_only"}` / `{"action":"disconnect"}`
//!   - Host -> Bar: `{"view_only":true|false,"close":false}` (or stdin EOF to self-terminate).
//! - RAII [`SessionBarHandle`] guarantees the bar terminates cleanly as soon as the session ends.

#![cfg(windows)]

use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::mpsc;
use windows::Win32::Foundation::{
    COLORREF, CloseHandle, HANDLE, HANDLE_FLAG_INHERIT, HINSTANCE, HWND, LPARAM, LRESULT, POINT,
    RECT, SetHandleInformation, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreatePen, CreateRoundRectRgn,
    CreateSolidBrush, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE,
    DT_VCENTER, DeleteObject, DrawTextW, Ellipse, EndPaint, FF_DONTCARE, FW_BOLD, FW_NORMAL,
    FillRect, HFONT, InvalidateRect, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, RoundRect,
    SelectObject, SetBkMode, SetTextColor, SetWindowRgn, TRANSPARENT,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_ALL_ACCESS, TokenPrimary,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, PWSTR, w};

use crate::win_desktop;

const WM_APP_BAR_UPDATE: u32 = WM_APP + 21;
const WM_APP_BAR_CLOSE: u32 = WM_APP + 22;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SessionBarEvent {
    ToggleViewOnly,
    Disconnect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBarUpdate {
    #[serde(default)]
    pub view_only: Option<bool>,
    #[serde(default)]
    pub close: bool,
}

fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn sanitize_bar_label(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn quote_arg(a: &str) -> String {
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

// =============================================================================
// Child UI Process (`--mist-session-bar`)
// =============================================================================

const BAR_W: i32 = 388;
const BAR_H: i32 = 44;

struct BarUiState {
    client_label: String,
    peer_ip: String,
    view_only: bool,
    hover_btn: u8, // 0 = none, 1 = mode toggle, 2 = disconnect
    btn_mode_rect: RECT,
    btn_disc_rect: RECT,
    font_bold: HFONT,
    font_small: HFONT,
}

thread_local! {
    static BAR_STATE: RefCell<Option<BarUiState>> = const { RefCell::new(None) };
}

fn with_bar<R>(f: impl FnOnce(&BarUiState) -> R) -> Option<R> {
    BAR_STATE.with(|cell| cell.try_borrow().ok()?.as_ref().map(f))
}

fn with_bar_mut<R>(f: impl FnOnce(&mut BarUiState) -> R) -> Option<R> {
    BAR_STATE.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

fn pt_in_rect(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

fn emit_bar_event(ev: &SessionBarEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

fn paint_session_bar(hwnd: HWND, st: &BarUiState) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let _ = GetClientRect(hwnd, &mut rc);

        // Background fill (#131B22)
        let bg_brush = CreateSolidBrush(rgb(0x13, 0x1B, 0x22));
        let _ = FillRect(hdc, &rc, bg_brush);
        let _ = DeleteObject(bg_brush.into());

        // Outer rounded border (#39C5BB Miku teal in Full Control, #F59E0B amber in View-Only)
        let accent = if st.view_only {
            rgb(0xF5, 0x9E, 0x0B)
        } else {
            rgb(0x39, 0xC5, 0xBB)
        };
        let border_pen = CreatePen(PS_SOLID, 2, accent);
        let fill_brush = CreateSolidBrush(rgb(0x13, 0x1B, 0x22));
        let old_pen = SelectObject(hdc, border_pen.into());
        let old_brush = SelectObject(hdc, fill_brush.into());
        let _ = RoundRect(hdc, 1, 1, rc.right - 1, rc.bottom - 1, 16, 16);
        let _ = SelectObject(hdc, old_pen);
        let _ = SelectObject(hdc, old_brush);
        let _ = DeleteObject(border_pen.into());
        let _ = DeleteObject(fill_brush.into());

        // Status live indicator dot
        let dot_brush = CreateSolidBrush(accent);
        let dot_pen = CreatePen(PS_SOLID, 1, accent);
        let op = SelectObject(hdc, dot_pen.into());
        let ob = SelectObject(hdc, dot_brush.into());
        let _ = Ellipse(hdc, 14, 17, 24, 27);
        let _ = SelectObject(hdc, op);
        let _ = SelectObject(hdc, ob);
        let _ = DeleteObject(dot_brush.into());
        let _ = DeleteObject(dot_pen.into());

        let _ = SetBkMode(hdc, TRANSPARENT);

        // Client name + IP
        let old_font = SelectObject(hdc, st.font_bold.into());
        let _ = SetTextColor(hdc, rgb(0xE8, 0xF5, 0xF4));
        let mut title_w = to_wide(&format!("遠端：{}", st.client_label));
        let mut title_rc = RECT {
            left: 30,
            top: 6,
            right: st.btn_mode_rect.left - 8,
            bottom: 24,
        };
        let _ = DrawTextW(
            hdc,
            { let n = title_w.len().saturating_sub(1); &mut title_w[..n] },
            &mut title_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let _ = SelectObject(hdc, st.font_small.into());
        let _ = SetTextColor(hdc, rgb(0x8D, 0xA8, 0xB3));
        let mut ip_w = to_wide(&st.peer_ip);
        let mut ip_rc = RECT {
            left: 30,
            top: 23,
            right: st.btn_mode_rect.left - 8,
            bottom: 39,
        };
        let _ = DrawTextW(
            hdc,
            { let n = ip_w.len().saturating_sub(1); &mut ip_w[..n] },
            &mut ip_rc,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Mode toggle pill button
        let (mode_bg, mode_fg, mode_lbl) = if st.view_only {
            let bg = if st.hover_btn == 1 {
                rgb(0x52, 0x3A, 0x16)
            } else {
                rgb(0x3D, 0x2B, 0x10)
            };
            (bg, rgb(0xFB, 0xBF, 0x24), "僅觀看")
        } else {
            let bg = if st.hover_btn == 1 {
                rgb(0x1E, 0x4E, 0x4B)
            } else {
                rgb(0x16, 0x3A, 0x38)
            };
            (bg, rgb(0x39, 0xC5, 0xBB), "完整控制")
        };
        let m_brush = CreateSolidBrush(mode_bg);
        let m_pen = CreatePen(PS_SOLID, 1, mode_fg);
        let op2 = SelectObject(hdc, m_pen.into());
        let ob2 = SelectObject(hdc, m_brush.into());
        let mr = st.btn_mode_rect;
        let _ = RoundRect(hdc, mr.left, mr.top, mr.right, mr.bottom, 10, 10);
        let _ = SelectObject(hdc, op2);
        let _ = SelectObject(hdc, ob2);
        let _ = DeleteObject(m_brush.into());
        let _ = DeleteObject(m_pen.into());

        let _ = SelectObject(hdc, st.font_bold.into());
        let _ = SetTextColor(hdc, mode_fg);
        let mut m_w = to_wide(mode_lbl);
        let mut m_rc = mr;
        let _ = DrawTextW(
            hdc,
            { let n = m_w.len().saturating_sub(1); &mut m_w[..n] },
            &mut m_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        // Disconnect pill button (crimson)
        let disc_bg = if st.hover_btn == 2 {
            rgb(0xD6, 0x3B, 0x3B)
        } else {
            rgb(0xB4, 0x2B, 0x2B)
        };
        let d_brush = CreateSolidBrush(disc_bg);
        let d_pen = CreatePen(PS_SOLID, 1, rgb(0xE8, 0x5A, 0x5A));
        let op3 = SelectObject(hdc, d_pen.into());
        let ob3 = SelectObject(hdc, d_brush.into());
        let dr = st.btn_disc_rect;
        let _ = RoundRect(hdc, dr.left, dr.top, dr.right, dr.bottom, 10, 10);
        let _ = SelectObject(hdc, op3);
        let _ = SelectObject(hdc, ob3);
        let _ = DeleteObject(d_brush.into());
        let _ = DeleteObject(d_pen.into());

        let _ = SetTextColor(hdc, rgb(0xFF, 0xFF, 0xFF));
        let mut d_w = to_wide("中斷連線");
        let mut d_rc = dr;
        let _ = DrawTextW(
            hdc,
            { let n = d_w.len().saturating_sub(1); &mut d_w[..n] },
            &mut d_rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );

        let _ = SelectObject(hdc, old_font);
        let _ = EndPaint(hwnd, &ps);
    }
}

unsafe extern "system" fn bar_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCHITTEST => {
            let sx = (lparam.0 & 0xFFFF) as i16 as i32;
            let sy = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let mut pt = POINT { x: sx, y: sy };
            let _ = unsafe {
                windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt)
            };
            let on_btn = with_bar(|st| {
                pt_in_rect(&st.btn_mode_rect, pt.x, pt.y)
                    || pt_in_rect(&st.btn_disc_rect, pt.x, pt.y)
            })
            .unwrap_or(false);
            if on_btn {
                LRESULT(HTCLIENT as isize)
            } else {
                LRESULT(HTCAPTION as isize)
            }
        }
        WM_MOUSEMOVE => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let changed = with_bar_mut(|st| {
                let next = if pt_in_rect(&st.btn_mode_rect, x, y) {
                    1
                } else if pt_in_rect(&st.btn_disc_rect, x, y) {
                    2
                } else {
                    0
                };
                if st.hover_btn != next {
                    st.hover_btn = next;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);
            if changed {
                unsafe {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let action = with_bar_mut(|st| {
                if pt_in_rect(&st.btn_mode_rect, x, y) {
                    st.view_only = !st.view_only;
                    return Some(SessionBarEvent::ToggleViewOnly);
                }
                if pt_in_rect(&st.btn_disc_rect, x, y) {
                    return Some(SessionBarEvent::Disconnect);
                }
                None
            })
            .flatten();
            if let Some(ev) = action {
                emit_bar_event(&ev);
                if ev == SessionBarEvent::Disconnect {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                } else {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_APP_BAR_UPDATE => {
            let vo = wparam.0 != 0;
            let _ = with_bar_mut(|st| st.view_only = vo);
            unsafe {
                let _ = InvalidateRect(Some(hwnd), None, false);
            }
            LRESULT(0)
        }
        WM_APP_BAR_CLOSE | WM_CLOSE => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_PAINT => {
            if with_bar(|st| paint_session_bar(hwnd, st)).is_none() {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let taken = BAR_STATE.with(|cell| cell.try_borrow_mut().ok()?.take());
            if let Some(st) = taken {
                unsafe {
                    let _ = DeleteObject(st.font_bold.into());
                    let _ = DeleteObject(st.font_small.into());
                }
            }
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Entrypoint for `--mist-session-bar --client <name> --ip <ip> --view-only <0|1>`.
pub fn run_session_bar_from_args(args: &[String]) -> i32 {
    let get = |k: &str| {
        args.iter()
            .position(|x| x == k)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let client_label = sanitize_bar_label(
        get("--client").as_deref().unwrap_or("遠端裝置"),
        28,
        "遠端裝置",
    );
    let peer_ip = sanitize_bar_label(get("--ip").as_deref().unwrap_or(""), 40, "");
    let initial_vo = get("--view-only").is_some_and(|v| v == "1" || v == "true");

    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let Ok(hmod) = GetModuleHandleW(None) else {
            return 1;
        };
        let hinst: HINSTANCE = hmod.into();
        let class_name = w!("MistRdpSessionBarWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(bar_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let mut work = RECT::default();
        let got_work = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut work as *mut RECT as *mut _),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok();
        let (x, y) = if got_work && work.right > work.left && work.bottom > work.top {
            (work.right - BAR_W - 18, work.bottom - BAR_H - 14)
        } else {
            let sx = GetSystemMetrics(SM_CXSCREEN);
            let sy = GetSystemMetrics(SM_CYSCREEN);
            ((sx - BAR_W - 18).max(20), (sy - BAR_H - 56).max(20))
        };

        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name,
            w!("MistRDP 遠端控制列"),
            WS_POPUP | WS_VISIBLE,
            x,
            y,
            BAR_W,
            BAR_H,
            None,
            None,
            Some(hinst),
            None,
        ) else {
            return 1;
        };

        let rgn = CreateRoundRectRgn(0, 0, BAR_W + 1, BAR_H + 1, 16, 16);
        let _ = SetWindowRgn(hwnd, Some(rgn), true);

        let font_bold = CreateFontW(
            -13,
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
        let font_small = CreateFontW(
            -11,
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
            w!("Segoe UI"),
        );

        let btn_disc_rect = RECT {
            left: BAR_W - 86,
            top: 8,
            right: BAR_W - 10,
            bottom: BAR_H - 8,
        };
        let btn_mode_rect = RECT {
            left: btn_disc_rect.left - 84,
            top: 8,
            right: btn_disc_rect.left - 8,
            bottom: BAR_H - 8,
        };

        BAR_STATE.with(|cell| {
            *cell.borrow_mut() = Some(BarUiState {
                client_label,
                peer_ip,
                view_only: initial_vo,
                hover_btn: 0,
                btn_mode_rect,
                btn_disc_rect,
                font_bold,
                font_small,
            });
        });

        // Stdin listener: receives mode updates from Host and auto-closes when Host pipe closes
        let hwnd_raw = hwnd.0 as usize;
        std::thread::Builder::new()
            .name("mist-session-bar-stdin".into())
            .spawn(move || {
                let stdin = std::io::stdin();
                for line in stdin.lock().lines() {
                    let Ok(line) = line else { break };
                    let t = line.trim();
                    if t.is_empty() {
                        continue;
                    }
                    if let Ok(upd) = serde_json::from_str::<SessionBarUpdate>(t) {
                        if upd.close {
                            break;
                        }
                        if let Some(vo) = upd.view_only {
                            let _ = PostMessageW(
                                Some(HWND(hwnd_raw as *mut _)),
                                WM_APP_BAR_UPDATE,
                                WPARAM(if vo { 1 } else { 0 }),
                                LPARAM(0),
                            );
                        }
                    }
                }
                let _ = PostMessageW(
                    Some(HWND(hwnd_raw as *mut _)),
                    WM_APP_BAR_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            })
            .ok();

        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    0
}

// =============================================================================
// Parent-side RAII Handle (used by `host_runner.rs`)
// =============================================================================

struct OwnedProcHandle(usize);

impl Drop for OwnedProcHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let h = HANDLE(self.0 as *mut _);
                if WaitForSingleObject(h, 250) != WAIT_OBJECT_0 {
                    let _ = TerminateProcess(h, 0);
                }
                let _ = CloseHandle(h);
            }
            self.0 = 0;
        }
    }
}

pub struct SessionBarHandle {
    stdin: Arc<Mutex<Option<File>>>,
    events_rx: mpsc::UnboundedReceiver<SessionBarEvent>,
    closed: Arc<AtomicBool>,
    _proc: Option<OwnedProcHandle>,
    _child: Option<std::process::Child>,
}

impl SessionBarHandle {
    /// Spawn the Host floating session control bar on the active user desktop.
    /// Returns `None` silently if the workstation is locked or no user session is active.
    pub fn spawn(client_name: &str, peer_ip: &str, initial_view_only: bool) -> Option<Self> {
        if let Some(snap) = win_desktop::current_session_state() {
            if snap.is_locked {
                return None;
            }
        }
        if let Some(desk) = win_desktop::query_input_desktop_name() {
            if win_desktop::is_secure_desktop_name(&desk) {
                return None;
            }
        }

        let exe = std::env::current_exe().ok()?;
        let safe_client = sanitize_bar_label(client_name, 28, "遠端裝置");
        let safe_ip = sanitize_bar_label(peer_ip, 40, "");
        let vo_arg = if initial_view_only { "1" } else { "0" };

        // Path 1: Running as LocalSystem service -> spawn into active console user's desktop with pipes.
        if let Some(h) = Self::spawn_in_user_session(&exe, &safe_client, &safe_ip, vo_arg) {
            return Some(h);
        }

        // Path 2: Running interactively (standalone / dev mode).
        Self::spawn_direct(&exe, &safe_client, &safe_ip, vo_arg)
    }

    fn spawn_in_user_session(
        exe: &std::path::Path,
        safe_client: &str,
        safe_ip: &str,
        vo_arg: &str,
    ) -> Option<Self> {
        unsafe {
            let sid = WTSGetActiveConsoleSessionId();
            if sid == 0xFFFF_FFFF {
                return None;
            }
            let mut user_tok = HANDLE::default();
            if WTSQueryUserToken(sid, &mut user_tok).is_err() || user_tok.is_invalid() {
                return None;
            }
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
            if dup.is_err() {
                return None;
            }

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: true.into(),
            };
            let mut in_read = HANDLE::default();
            let mut in_write = HANDLE::default();
            let mut out_read = HANDLE::default();
            let mut out_write = HANDLE::default();

            if CreatePipe(&mut in_read, &mut in_write, Some(&sa), 0).is_err() {
                let _ = CloseHandle(prim_tok);
                return None;
            }
            if CreatePipe(&mut out_read, &mut out_write, Some(&sa), 0).is_err() {
                let _ = CloseHandle(in_read);
                let _ = CloseHandle(in_write);
                let _ = CloseHandle(prim_tok);
                return None;
            }

            // Ensure parent-owned ends are NOT inherited by child
            let _ = SetHandleInformation(in_write, HANDLE_FLAG_INHERIT.0, Default::default());
            let _ = SetHandleInformation(out_read, HANDLE_FLAG_INHERIT.0, Default::default());

            let cmdline = format!(
                "{} --mist-session-bar --client {} --ip {} --view-only {}",
                quote_arg(&exe.to_string_lossy()),
                quote_arg(safe_client),
                quote_arg(safe_ip),
                vo_arg
            );
            let mut cmd_w = to_wide(&cmdline);
            let mut desk_w = to_wide("winsta0\\default");
            let si = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                lpDesktop: PWSTR(desk_w.as_mut_ptr()),
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: in_read,
                hStdOutput: out_write,
                hStdError: out_write,
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();
            let created = CreateProcessAsUserW(
                Some(prim_tok),
                PCWSTR::null(),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            );
            let _ = CloseHandle(prim_tok);
            let _ = CloseHandle(in_read);
            let _ = CloseHandle(out_write);

            if created.is_err() {
                let _ = CloseHandle(in_write);
                let _ = CloseHandle(out_read);
                return None;
            }
            let _ = CloseHandle(pi.hThread);

            let stdin_file = File::from_raw_handle(in_write.0 as RawHandle);
            let stdout_file = File::from_raw_handle(out_read.0 as RawHandle);
            Some(Self::attach_pipes(
                stdin_file,
                stdout_file,
                Some(OwnedProcHandle(pi.hProcess.0 as usize)),
                None,
            ))
        }
    }

    fn spawn_direct(
        exe: &std::path::Path,
        safe_client: &str,
        safe_ip: &str,
        vo_arg: &str,
    ) -> Option<Self> {
        let mut child = Command::new(exe)
            .args([
                "--mist-session-bar",
                "--client",
                safe_client,
                "--ip",
                safe_ip,
                "--view-only",
                vo_arg,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .ok()?;

        let stdin_pipe = child.stdin.take()?;
        let stdout_pipe = child.stdout.take()?;

        use std::os::windows::io::IntoRawHandle;
        let stdin_file = unsafe { File::from_raw_handle(stdin_pipe.into_raw_handle()) };
        let stdout_file = unsafe { File::from_raw_handle(stdout_pipe.into_raw_handle()) };
        Some(Self::attach_pipes(stdin_file, stdout_file, None, Some(child)))
    }

    fn attach_pipes(
        stdin_file: File,
        stdout_file: File,
        proc_handle: Option<OwnedProcHandle>,
        child: Option<std::process::Child>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_bg = closed.clone();
        std::thread::Builder::new()
            .name("mist-session-bar-reader".into())
            .spawn(move || {
                let reader = BufReader::new(stdout_file);
                for line in reader.lines() {
                    let Ok(line) = line else { break };
                    let t = line.trim();
                    if t.is_empty() {
                        continue;
                    }
                    if let Ok(ev) = serde_json::from_str::<SessionBarEvent>(t) {
                        if tx.send(ev).is_err() {
                            break;
                        }
                    }
                }
                closed_bg.store(true, Ordering::Release);
            })
            .ok();

        Self {
            stdin: Arc::new(Mutex::new(Some(stdin_file))),
            events_rx: rx,
            closed,
            _proc: proc_handle,
            _child: child,
        }
    }

    pub fn set_view_only(&self, view_only: bool) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut g) = self.stdin.lock() {
            if let Some(ref mut f) = *g {
                let msg = SessionBarUpdate {
                    view_only: Some(view_only),
                    close: false,
                };
                if let Ok(s) = serde_json::to_string(&msg) {
                    let _ = writeln!(f, "{s}");
                    let _ = f.flush();
                }
            }
        }
    }

    pub async fn recv(&mut self) -> Option<SessionBarEvent> {
        self.events_rx.recv().await
    }
}

impl Drop for SessionBarHandle {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut g) = self.stdin.lock() {
            if let Some(mut f) = g.take() {
                let _ = writeln!(f, "{{\"close\":true}}");
                let _ = f.flush();
            }
        }
        if let Some(mut child) = self._child.take() {
            std::thread::sleep(Duration::from_millis(80));
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_bar_ndjson_roundtrip() {
        let e1 = SessionBarEvent::ToggleViewOnly;
        let s1 = serde_json::to_string(&e1).unwrap();
        assert_eq!(s1, r#"{"action":"toggle_view_only"}"#);
        assert_eq!(serde_json::from_str::<SessionBarEvent>(&s1).unwrap(), e1);

        let e2 = SessionBarEvent::Disconnect;
        let s2 = serde_json::to_string(&e2).unwrap();
        assert_eq!(serde_json::from_str::<SessionBarEvent>(&s2).unwrap(), e2);

        let u = SessionBarUpdate {
            view_only: Some(true),
            close: false,
        };
        let su = serde_json::to_string(&u).unwrap();
        assert_eq!(serde_json::from_str::<SessionBarUpdate>(&su).unwrap(), u);
    }

    #[test]
    fn sanitize_bar_label_strips_control_chars_and_bounds_length() {
        let s = sanitize_bar_label("Alice\r\n\x07PC", 8, "fallback");
        assert_eq!(s, "AlicePC");
        assert_eq!(sanitize_bar_label("   \n\t ", 10, "fallback"), "fallback");
    }
}
