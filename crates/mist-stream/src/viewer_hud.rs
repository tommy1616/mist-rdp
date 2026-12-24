//! Modern collapsible top-center floating HUD capsule for the Windows MistStream Viewer.
//!
//! Implemented as an owned layered popup window (`WS_POPUP`, `WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`)
//! so it floats smoothly above D3D11 flip-model swapchains in both windowed and fullscreen modes
//! without stealing keyboard focus from the remote desktop session.

#![cfg(windows)]

use std::cell::RefCell;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, ClientToScreen,
    CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen, CreateRoundRectRgn,
    CreateSolidBrush, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE,
    DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, EndPaint, FF_DONTCARE, FW_NORMAL, FW_SEMIBOLD,
    FillRect, HDC, HFONT, InvalidateRect, MM_ANISOTROPIC, MM_TEXT, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    PS_SOLID, Polyline, RoundRect, SRCCOPY, SelectObject, SetBkMode, SetMapMode, SetTextColor,
    SetViewportExtEx, SetWindowExtEx, SetWindowRgn, TRANSPARENT,
};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

pub const IDM_HUD_TOGGLE_GRAB: usize = 1001;
pub const IDM_HUD_TOGGLE_FULLSCREEN: usize = 1002;
pub const IDM_HUD_SEND_WIN_L: usize = 1003;
pub const IDM_HUD_SEND_TASKMGR: usize = 1004;
pub const IDM_HUD_SEND_WIN_D: usize = 1005;
pub const IDM_HUD_RELEASE_KEYS: usize = 1006;
pub const IDM_HUD_REQ_KEYFRAME: usize = 1007;
pub const IDM_HUD_TOGGLE_REMOTE_IME: usize = 1008;
pub const IDM_HUD_DETACH_RDP: usize = 1009;
pub const IDM_HUD_TOGGLE_AUTO_RESIZE: usize = 1010;
pub const IDM_HUD_SEND_CTRL_ALT_DEL: usize = 1011;
pub const IDM_HUD_SWITCH_MONITOR: usize = 1012;
pub const IDM_HUD_CYCLE_QUALITY: usize = 1013;
pub const IDM_HUD_DISCONNECT: usize = 1014;
pub const IDM_HUD_SEND_SCREENSHOT: usize = 1015;
pub const IDM_HUD_RESOLUTION_FIRST: usize = 1020;

const IDT_HUD_COLLAPSE: usize = 91;
const IDT_HUD_CLIPBOARD_STATUS: usize = 92;
const WM_MOUSELEAVE: u32 = 0x02A3;

const GRIP_W: i32 = 44;
const GRIP_H: i32 = 4;
const BAR_W: i32 = 678;
const FULL_LAYOUT_W: i32 = 456;
const BAR_H: i32 = 38;
const BASE_DPI: i32 = 96;
const CHROME: COLORREF = rgb(248, 250, 252);
const INK: COLORREF = rgb(19, 27, 34);
const SECONDARY: COLORREF = rgb(81, 96, 110);
const ACCENT: COLORREF = rgb(15, 142, 134);
const DANGER: COLORREF = rgb(214, 69, 69);

#[derive(Clone, Debug, PartialEq)]
pub struct HudSnapshot {
    pub video_dims: (usize, usize),
    pub path_label: String,
    pub rtt_ms: f64,
    pub fps: f64,
    pub monitor_index: u32,
    pub monitor_count: u32,
    pub quality: i32,
    pub stream_resolution: Option<i32>,
    pub reduced_quality: bool,
    pub grab_keys: bool,
    pub fullscreen: bool,
    pub remote_ime: bool,
    pub auto_resize: bool,
    pub view_only: bool,
}

impl Default for HudSnapshot {
    fn default() -> Self {
        Self {
            video_dims: (0, 0),
            path_label: "直連".into(),
            rtt_ms: 0.0,
            fps: 0.0,
            monitor_index: 0,
            monitor_count: 1,
            quality: 0,
            stream_resolution: None,
            reduced_quality: false,
            grab_keys: true,
            fullscreen: false,
            remote_ime: true,
            auto_resize: true,
            view_only: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HudBtnId {
    Pin,
    Monitor,
    Quality,
    Grab,
    Screenshot,
    More,
    Fullscreen,
    Disconnect,
}

struct HudBtn {
    id: HudBtnId,
    rect: RECT,
    label: String,
    active: bool,
}

struct HudState {
    hwnd: HWND,
    owner: HWND,
    expanded: bool,
    pinned: bool,
    menu_open: bool,
    tracking_mouse: bool,
    hover_idx: Option<usize>,
    snap: HudSnapshot,
    file_clipboard_ready: Option<bool>,
    buttons: Vec<HudBtn>,
    bar_width: i32,
    dpi: i32,
    font_button: HFONT,
    font_stat: HFONT,
}

#[derive(Clone, Copy)]
struct HudLayoutTarget {
    hwnd: HWND,
    owner: HWND,
    expanded: bool,
}

impl HudState {
    fn layout_target(&self) -> HudLayoutTarget {
        HudLayoutTarget {
            hwnd: self.hwnd,
            owner: self.owner,
            expanded: self.expanded,
        }
    }
}

thread_local! {
    static HUD_STATE: RefCell<Option<HudState>> = const { RefCell::new(None) };
}

fn with_hud<R>(f: impl FnOnce(&HudState) -> R) -> Option<R> {
    HUD_STATE.with(|cell| cell.try_borrow().ok()?.as_ref().map(f))
}

fn with_hud_mut<R>(f: impl FnOnce(&mut HudState) -> R) -> Option<R> {
    HUD_STATE.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn pt_in_rect(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

fn quality_short_label(q: i32) -> &'static str {
    match q {
        0 => "4:4:4",
        1 => "均衡",
        _ => "省頻寬",
    }
}

fn rebuild_buttons(st: &mut HudState) {
    st.buttons.clear();
    let mut add = |id, left, width, label, active| {
        st.buttons.push(HudBtn {
            id,
            rect: RECT {
                left,
                top: 6,
                right: left + width,
                bottom: 32,
            },
            label,
            active,
        });
        left + width + 5
    };
    let mut x = add(HudBtnId::Pin, 8, 26, String::new(), st.pinned);
    if st.bar_width >= FULL_LAYOUT_W {
        x = add(
            HudBtnId::Quality,
            x,
            64,
            if st.snap.reduced_quality {
                "自動省頻"
            } else {
                quality_short_label(st.snap.quality)
            }
            .into(),
            st.snap.reduced_quality || st.snap.quality == 0,
        );
        let monitor = format!(
            "螢幕 {}/{}",
            st.snap.monitor_index + 1,
            st.snap.monitor_count
        );
        x = add(HudBtnId::Monitor, x, 68, monitor, false);
    }
    if !st.snap.view_only && st.bar_width >= FULL_LAYOUT_W {
        x = add(HudBtnId::Grab, x, 58, "抓取鍵".into(), st.snap.grab_keys);
        x = add(HudBtnId::Screenshot, x, 44, "截圖".into(), false);
    }
    add(HudBtnId::More, x, 57, "快捷 ▾".into(), false);
    add(
        HudBtnId::Fullscreen,
        st.bar_width - 83,
        26,
        String::new(),
        st.snap.fullscreen,
    );
    add(
        HudBtnId::Disconnect,
        st.bar_width - 52,
        44,
        "斷線".into(),
        false,
    );
}

fn scale_dpi(value: i32, dpi: i32) -> i32 {
    (value * dpi + BASE_DPI / 2) / BASE_DPI
}

fn apply_hud_geometry(target: HudLayoutTarget) {
    unsafe {
        if !IsWindowVisible(target.owner).as_bool() || IsIconic(target.owner).as_bool() {
            let _ = ShowWindow(target.hwnd, SW_HIDE);
            return;
        }
        let mut crc = RECT::default();
        if GetClientRect(target.owner, &mut crc).is_err() {
            return;
        }
        let cw = (crc.right - crc.left).max(1);
        let dpi = (GetDpiForWindow(target.owner) as i32).max(BASE_DPI);
        let width = (cw * BASE_DPI / dpi - 16).clamp(192, BAR_W);
        let dpi_changed = with_hud_mut(|st| {
            let dpi_changed = st.dpi != dpi;
            if st.bar_width != width || st.dpi != dpi {
                st.bar_width = width;
                st.dpi = dpi;
                st.hover_idx = None;
                rebuild_buttons(st);
            }
            dpi_changed
        })
        .unwrap_or(false);
        let mut top_left = POINT { x: 0, y: 0 };
        let _ = ClientToScreen(target.owner, &mut top_left);

        let (w, h, y_off, radius) = if target.expanded {
            (width, BAR_H, 4, 24)
        } else {
            (GRIP_W, GRIP_H, 4, GRIP_H)
        };
        let (w, h, y_off, radius) = (
            scale_dpi(w, dpi),
            scale_dpi(h, dpi),
            scale_dpi(y_off, dpi),
            scale_dpi(radius, dpi),
        );
        let x = top_left.x + (cw - w) / 2;
        let y = top_left.y + y_off;

        let visible = IsWindowVisible(target.hwnd).as_bool();
        let mut rect = RECT::default();
        let positioned = GetWindowRect(target.hwnd, &mut rect).is_ok();
        let size_changed =
            !positioned || rect.right - rect.left != w || rect.bottom - rect.top != h;
        let moved = !positioned || rect.left != x || rect.top != y;
        if !size_changed && !moved && visible && !dpi_changed {
            return;
        }
        let flags = SWP_NOACTIVATE
            | if visible {
                SWP_NOZORDER
            } else {
                SWP_SHOWWINDOW
            };
        if SetWindowPos(target.hwnd, Some(HWND_TOP), x, y, w, h, flags).is_ok()
            && (size_changed || dpi_changed || !visible)
        {
            let rgn = CreateRoundRectRgn(0, 0, w, h, radius, radius);
            if SetWindowRgn(target.hwnd, Some(rgn), true) == 0 {
                let _ = DeleteObject(rgn.into());
            }
            let _ = InvalidateRect(Some(target.hwnd), None, false);
        }
    }
}

fn fill(hdc: HDC, rect: &RECT, color: COLORREF) {
    unsafe {
        let brush = CreateSolidBrush(color);
        let _ = FillRect(hdc, rect, brush);
        let _ = DeleteObject(brush.into());
    }
}

fn rounded_box(hdc: HDC, rect: &RECT, radius: i32, color: COLORREF, border: COLORREF) {
    unsafe {
        let pen = CreatePen(PS_SOLID, 1, border);
        let brush = CreateSolidBrush(color);
        let old_pen = SelectObject(hdc, pen.into());
        let old_brush = SelectObject(hdc, brush.into());
        let _ = RoundRect(
            hdc,
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
            radius,
            radius,
        );
        let _ = SelectObject(hdc, old_brush);
        let _ = SelectObject(hdc, old_pen);
        let _ = DeleteObject(brush.into());
        let _ = DeleteObject(pen.into());
    }
}

fn draw_icon(hdc: HDC, button: &HudBtn, color: COLORREF) {
    let strokes: &[&[(i32, i32)]] = match button.id {
        HudBtnId::Pin => &[
            &[
                (-4, -6),
                (4, -6),
                (3, -4),
                (3, 0),
                (5, 2),
                (5, 3),
                (-5, 3),
                (-5, 2),
                (-3, 0),
                (-3, -4),
                (-4, -6),
            ],
            &[(0, 3), (0, 7)],
        ],
        HudBtnId::Fullscreen if button.active => &[
            &[(-6, -6), (-1, -1), (-1, -5)],
            &[(-5, -1), (-1, -1)],
            &[(6, 6), (1, 1), (1, 5)],
            &[(5, 1), (1, 1)],
        ],
        HudBtnId::Fullscreen => &[
            &[(-6, 1), (-6, 6), (-1, 6)],
            &[(-6, 6), (-1, 1)],
            &[(1, -6), (6, -6), (6, -1)],
            &[(6, -6), (1, -1)],
        ],
        _ => return,
    };
    let x = (button.rect.left + button.rect.right) / 2;
    let y = (button.rect.top + button.rect.bottom) / 2;
    unsafe {
        let pen = CreatePen(PS_SOLID, 1, color);
        let old_pen = SelectObject(hdc, pen.into());
        for stroke in strokes {
            let mut points = [POINT::default(); 11];
            for (point, &(dx, dy)) in points.iter_mut().zip(*stroke) {
                *point = POINT {
                    x: x + dx,
                    y: y + dy,
                };
            }
            let _ = Polyline(hdc, &points[..stroke.len()]);
        }
        let _ = SelectObject(hdc, old_pen);
        let _ = DeleteObject(pen.into());
    }
}

fn draw_label(
    hdc: HDC,
    text: &str,
    mut rect: RECT,
    color: COLORREF,
    align: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
) {
    let mut wide = to_wide(text);
    let len = wide.len() - 1;
    unsafe {
        let _ = SetTextColor(hdc, color);
        let _ = DrawTextW(
            hdc,
            &mut wide[..len],
            &mut rect,
            align | DT_VCENTER | DT_SINGLELINE,
        );
    }
}

fn paint_hud(hwnd: HWND, st: &HudState) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rect = RECT::default();
        if GetClientRect(hwnd, &mut rect).is_ok() {
            let buffer = CreateCompatibleDC(Some(hdc));
            if !buffer.is_invalid() {
                let bitmap = CreateCompatibleBitmap(hdc, rect.right, rect.bottom);
                if !bitmap.is_invalid() {
                    let previous = SelectObject(buffer, bitmap.into());
                    paint_hud_contents(buffer, st);
                    let _ = SetMapMode(buffer, MM_TEXT);
                    let _ = BitBlt(
                        hdc,
                        0,
                        0,
                        rect.right,
                        rect.bottom,
                        Some(buffer),
                        0,
                        0,
                        SRCCOPY,
                    );
                    let _ = SelectObject(buffer, previous);
                    let _ = DeleteObject(bitmap.into());
                } else {
                    paint_hud_contents(hdc, st);
                }
                let _ = DeleteDC(buffer);
            } else {
                paint_hud_contents(hdc, st);
            }
        }
        let _ = EndPaint(hwnd, &ps);
    }
}

fn paint_hud_contents(hdc: HDC, st: &HudState) {
    unsafe {
        let _ = SetMapMode(hdc, MM_ANISOTROPIC);
        let _ = SetWindowExtEx(hdc, BASE_DPI, BASE_DPI, None);
        let _ = SetViewportExtEx(hdc, st.dpi, st.dpi, None);

        if !st.expanded {
            fill(
                hdc,
                &RECT {
                    left: 0,
                    top: 0,
                    right: GRIP_W,
                    bottom: GRIP_H,
                },
                CHROME,
            );
            return;
        }

        let bar = RECT {
            left: 0,
            top: 0,
            right: st.bar_width,
            bottom: BAR_H,
        };
        fill(hdc, &bar, CHROME);
        rounded_box(hdc, &bar, 24, CHROME, rgb(255, 255, 255));
        let _ = SetBkMode(hdc, TRANSPARENT);
        let old_font = SelectObject(hdc, st.font_button.into());

        for (idx, button) in st.buttons.iter().enumerate() {
            let hovered = st.hover_idx == Some(idx);
            let color = if button.id == HudBtnId::Disconnect {
                DANGER
            } else if button.active {
                ACCENT
            } else if hovered {
                INK
            } else {
                SECONDARY
            };
            if button.active {
                rounded_box(
                    hdc,
                    &button.rect,
                    14,
                    rgb(222, 238, 239),
                    rgb(190, 222, 223),
                );
            } else if hovered {
                let hover = rgb(233, 236, 239);
                rounded_box(hdc, &button.rect, 14, hover, hover);
            }

            if button.label.is_empty() {
                draw_icon(hdc, button, color);
            } else {
                draw_label(hdc, &button.label, button.rect, color, DT_CENTER);
            }

            if button.id == HudBtnId::More {
                let left = button.rect.right + 8;
                let right = st.bar_width - 93;
                if right > left + 42 {
                    for x in [left - 3, right + 3] {
                        fill(
                            hdc,
                            &RECT {
                                left: x,
                                top: 11,
                                right: x + 1,
                                bottom: 27,
                            },
                            rgb(212, 215, 219),
                        );
                    }
                    let (w, h) = st.snap.video_dims;
                    let read_only = if st.snap.view_only { "唯讀 · " } else { "" };
                    let stat = format!(
                        "{read_only}{w}×{h} · {} · {:.0} fps · {:.0} ms",
                        st.snap.path_label, st.snap.fps, st.snap.rtt_ms,
                    );
                    let (text, color) = match st.file_clipboard_ready {
                        Some(true) => ("檔案可貼上", ACCENT),
                        Some(false) => ("無法放入檔案剪貼簿", DANGER),
                        None => {
                            let _ = SelectObject(hdc, st.font_stat.into());
                            (stat.as_str(), SECONDARY)
                        }
                    };
                    draw_label(
                        hdc,
                        text,
                        RECT {
                            left: left + 4,
                            top: 6,
                            right,
                            bottom: 32,
                        },
                        color,
                        DT_LEFT | DT_END_ELLIPSIS,
                    );
                    let _ = SelectObject(hdc, st.font_button.into());
                }
            }
        }

        let _ = SelectObject(hdc, old_font);
    }
}

fn show_more_popup_menu(hwnd: HWND, anchor: RECT, snap: &HudSnapshot, owner: HWND, compact: bool) {
    unsafe {
        let Ok(popup) = CreatePopupMenu() else {
            return;
        };
        if let Some(selected) = snap.stream_resolution {
            if let Ok(resolutions) = CreatePopupMenu() {
                let labels = [w!("自動"), w!("720p"), w!("1080p"), w!("1440p"), w!("4K")];
                for (index, label) in labels.into_iter().enumerate() {
                    let checked = if index as i32 == selected { MF_CHECKED } else { MF_UNCHECKED };
                    let _ = AppendMenuW(resolutions, MF_STRING | checked, IDM_HUD_RESOLUTION_FIRST + index, label);
                }
                if AppendMenuW(popup, MF_POPUP, resolutions.0 as usize, w!("解析度")).is_err() {
                    let _ = DestroyMenu(resolutions);
                }
            }
        } else {
            let _ = AppendMenuW(popup, MF_STRING | MF_GRAYED, 0, w!("解析度（主機版本不支援）"));
        }
        let ime_flag = if snap.remote_ime {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
        let res_flag = if snap.auto_resize {
            MF_CHECKED
        } else {
            MF_UNCHECKED
        };
        let vo_flag = if snap.view_only {
            MF_GRAYED
        } else {
            MF_ENABLED
        };
        if compact {
            let grab_flag = if snap.grab_keys {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
            let _ = AppendMenuW(popup, MF_STRING, IDM_HUD_CYCLE_QUALITY, w!("切換畫質"));
            let _ = AppendMenuW(popup, MF_STRING, IDM_HUD_SWITCH_MONITOR, w!("切換螢幕"));
            let _ = AppendMenuW(
                popup,
                MF_STRING | vo_flag | grab_flag,
                IDM_HUD_TOGGLE_GRAB,
                w!("抓取按鍵"),
            );
            let _ = AppendMenuW(popup, MF_SEPARATOR, 0, PCWSTR::null());
        }

        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_SEND_CTRL_ALT_DEL,
            w!("傳送 Ctrl + Alt + Del（系統安全畫面）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_SEND_SCREENSHOT,
            w!("傳送 Shift + Win + S（截圖）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_SEND_WIN_L,
            w!("傳送 Win + L（鎖定遠端畫面）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_SEND_TASKMGR,
            w!("傳送 Ctrl + Shift + Esc（工作管理員）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_SEND_WIN_D,
            w!("傳送 Win + D（顯示遠端桌面）"),
        );
        let _ = AppendMenuW(popup, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(
            popup,
            MF_STRING | ime_flag | vo_flag,
            IDM_HUD_TOGGLE_REMOTE_IME,
            w!("遠端原生輸入法（推薦）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | res_flag | vo_flag,
            IDM_HUD_TOGGLE_AUTO_RESIZE,
            w!("自動調整遠端解析度（MistVDD）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_DETACH_RDP,
            w!("脫離 RDP 切回實體螢幕（解鎖 120fps）"),
        );
        let _ = AppendMenuW(popup, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(
            popup,
            MF_STRING | vo_flag,
            IDM_HUD_RELEASE_KEYS,
            w!("釋放所有按鍵（防卡鍵）"),
        );
        let _ = AppendMenuW(
            popup,
            MF_STRING,
            IDM_HUD_REQ_KEYFRAME,
            w!("重新整理畫面（請求關鍵幀）"),
        );

        let mut pt = POINT {
            x: anchor.left,
            y: anchor.bottom + 4,
        };
        let _ = ClientToScreen(hwnd, &mut pt);
        let _ = SetForegroundWindow(owner);
        let picked = TrackPopupMenuEx(
            popup,
            (TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_NONOTIFY).0,
            pt.x,
            pt.y,
            owner,
            None,
        );
        let _ = DestroyMenu(popup);
        if picked.as_bool() && picked.0 > 0 {
            let _ = PostMessageW(
                Some(owner),
                WM_COMMAND,
                WPARAM(picked.0 as usize),
                LPARAM(0),
            );
        }
    }
}

unsafe extern "system" fn hud_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_MOUSEACTIVATE => LRESULT(MA_NOACTIVATE as isize),
        WM_ERASEBKGND => LRESULT(1),
        WM_MOUSEMOVE => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let action = with_hud_mut(|st| {
                let need_track = !st.tracking_mouse;
                st.tracking_mouse = true;
                if !st.expanded {
                    st.expanded = true;
                    rebuild_buttons(st);
                    return (need_track, Some(st.layout_target()), false);
                }
                let next_hover = st.buttons.iter().position(|b| {
                    pt_in_rect(&b.rect, x * BASE_DPI / st.dpi, y * BASE_DPI / st.dpi)
                });
                let hover_changed = st.hover_idx != next_hover;
                if hover_changed {
                    st.hover_idx = next_hover;
                }
                (need_track, None, hover_changed)
            });
            if let Some((need_track, expand_target, hover_changed)) = action {
                unsafe {
                    if need_track {
                        let mut tme = TRACKMOUSEEVENT {
                            cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                            dwFlags: TME_LEAVE,
                            hwndTrack: hwnd,
                            dwHoverTime: 0,
                        };
                        let _ = TrackMouseEvent(&mut tme);
                    }
                    let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                }
                if let Some(target) = expand_target {
                    apply_hud_geometry(target);
                } else if hover_changed {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            let action = with_hud_mut(|st| {
                st.tracking_mouse = false;
                let had_hover = st.hover_idx.take().is_some();
                let arm_collapse = st.expanded && !st.pinned && !st.menu_open;
                (had_hover, arm_collapse)
            });
            if let Some((had_hover, arm_collapse)) = action {
                unsafe {
                    if had_hover {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                    if arm_collapse {
                        let _ = SetTimer(Some(hwnd), IDT_HUD_COLLAPSE, 1800, None);
                    }
                }
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_HUD_CLIPBOARD_STATUS {
                let _ = with_hud_mut(|st| st.file_clipboard_ready = None);
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_HUD_CLIPBOARD_STATUS);
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                return LRESULT(0);
            }
            if wparam.0 == IDT_HUD_COLLAPSE {
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                }
                let collapse_target = with_hud_mut(|st| {
                    if !st.pinned && !st.menu_open && !st.tracking_mouse {
                        st.expanded = false;
                        st.hover_idx = None;
                        Some(st.layout_target())
                    } else {
                        None
                    }
                })
                .flatten();
                if let Some(target) = collapse_target {
                    apply_hud_geometry(target);
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_LBUTTONUP => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let outcome = with_hud_mut(|st| {
                if !st.expanded {
                    st.expanded = true;
                    rebuild_buttons(st);
                    return (Some(st.layout_target()), None);
                }
                let hit = st
                    .buttons
                    .iter()
                    .find(|b| pt_in_rect(&b.rect, x * BASE_DPI / st.dpi, y * BASE_DPI / st.dpi))
                    .map(|b| {
                        (
                            b.id,
                            b.rect,
                            st.owner,
                            st.snap.clone(),
                            st.dpi,
                            st.bar_width < FULL_LAYOUT_W,
                        )
                    });
                (None, hit)
            });
            if let Some((expand_target, hit)) = outcome {
                if let Some(target) = expand_target {
                    apply_hud_geometry(target);
                } else if let Some((btn_id, rect, owner, snap, dpi, compact)) = hit {
                    match btn_id {
                        HudBtnId::Pin => {
                            let pinned = with_hud_mut(|st| {
                                st.pinned = !st.pinned;
                                rebuild_buttons(st);
                                st.pinned
                            })
                            .unwrap_or(false);
                            unsafe {
                                if pinned {
                                    let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                                }
                                let _ = InvalidateRect(Some(hwnd), None, false);
                            }
                        }
                        HudBtnId::More => {
                            let _ = with_hud_mut(|st| st.menu_open = true);
                            let anchor = RECT {
                                left: scale_dpi(rect.left, dpi),
                                bottom: scale_dpi(rect.bottom, dpi),
                                ..Default::default()
                            };
                            show_more_popup_menu(hwnd, anchor, &snap, owner, compact);
                            let arm_collapse = with_hud_mut(|st| {
                                st.menu_open = false;
                                !st.pinned
                            })
                            .unwrap_or(false);
                            if arm_collapse {
                                unsafe {
                                    let _ = SetTimer(Some(hwnd), IDT_HUD_COLLAPSE, 1600, None);
                                }
                            }
                        }
                        other => {
                            let cmd = match other {
                                HudBtnId::Monitor => IDM_HUD_SWITCH_MONITOR,
                                HudBtnId::Quality => IDM_HUD_CYCLE_QUALITY,
                                HudBtnId::Grab => IDM_HUD_TOGGLE_GRAB,
                                HudBtnId::Screenshot => IDM_HUD_SEND_SCREENSHOT,
                                HudBtnId::Fullscreen => IDM_HUD_TOGGLE_FULLSCREEN,
                                HudBtnId::Disconnect => IDM_HUD_DISCONNECT,
                                HudBtnId::Pin | HudBtnId::More => return LRESULT(0),
                            };
                            unsafe {
                                let _ =
                                    PostMessageW(Some(owner), WM_COMMAND, WPARAM(cmd), LPARAM(0));
                            }
                        }
                    }
                }
            }
            LRESULT(0)
        }
        WM_PAINT => {
            if with_hud(|st| paint_hud(hwnd, st)).is_none() {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                let _ = KillTimer(Some(hwnd), IDT_HUD_CLIPBOARD_STATUS);
            }
            let taken = HUD_STATE.with(|cell| cell.try_borrow_mut().ok()?.take());
            if let Some(st) = taken {
                unsafe {
                    let _ = DeleteObject(st.font_button.into());
                    let _ = DeleteObject(st.font_stat.into());
                }
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Create the floating HUD owned by `owner_hwnd` (initially hidden until owner is shown).
pub fn create_viewer_hud(owner: HWND, hinst: HINSTANCE) -> Option<HWND> {
    unsafe {
        let class_name = w!("MistStreamViewerHudWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(hud_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_HAND).unwrap_or_default(),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name,
            w!("MistStream HUD"),
            WS_POPUP,
            0,
            0,
            GRIP_W,
            GRIP_H,
            Some(owner),
            None,
            Some(hinst),
            None,
        )
        .ok()?;

        let _ = SetLayeredWindowAttributes(hwnd, COLORREF(0), 236, LWA_ALPHA);

        let font_button = CreateFontW(
            -12,
            0,
            0,
            0,
            FW_SEMIBOLD.0 as i32,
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
        let font_stat = CreateFontW(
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
            w!("Consolas"),
        );

        let mut st = HudState {
            hwnd,
            owner,
            expanded: true,
            pinned: false,
            menu_open: false,
            tracking_mouse: false,
            hover_idx: None,
            snap: HudSnapshot::default(),
            file_clipboard_ready: None,
            buttons: Vec::new(),
            bar_width: BAR_W,
            dpi: BASE_DPI,
            font_button,
            font_stat,
        };
        rebuild_buttons(&mut st);

        HUD_STATE.with(|cell| {
            *cell.borrow_mut() = Some(st);
        });

        Some(hwnd)
    }
}

pub fn update_hud_snapshot(snap: HudSnapshot) {
    let invalidate = with_hud_mut(|st| {
        if st.snap == snap {
            return None;
        }
        st.snap = snap;
        rebuild_buttons(st);
        st.expanded.then_some(st.hwnd)
    })
    .flatten();
    if let Some(hwnd) = invalidate {
        unsafe {
            let _ = InvalidateRect(Some(hwnd), None, false);
        }
    }
}

pub fn sync_hud_position() {
    if let Some(target) = with_hud(HudState::layout_target) {
        apply_hud_geometry(target);
    }
}

pub fn show_file_clipboard_status(ready: bool) {
    if let Some(hwnd) = with_hud_mut(|st| {
        st.file_clipboard_ready = Some(ready);
        st.hwnd
    }) {
        reveal_hud_briefly(4000);
        unsafe {
            let _ = SetTimer(Some(hwnd), IDT_HUD_CLIPBOARD_STATUS, 4000, None);
            let _ = InvalidateRect(Some(hwnd), None, false);
        }
    }
}

/// Briefly show expanded HUD (e.g. on initial connect or when pointer nears top edge).
pub fn reveal_hud_briefly(duration_ms: u32) {
    let plan = with_hud_mut(|st| {
        let expand_target = if !st.expanded {
            st.expanded = true;
            rebuild_buttons(st);
            Some(st.layout_target())
        } else {
            None
        };
        let arm_hwnd = (!st.pinned && !st.menu_open).then_some(st.hwnd);
        (expand_target, arm_hwnd)
    });
    if let Some((expand_target, arm_hwnd)) = plan {
        if let Some(target) = expand_target {
            apply_hud_geometry(target);
        }
        if let Some(hwnd) = arm_hwnd {
            unsafe {
                let _ = SetTimer(Some(hwnd), IDT_HUD_COLLAPSE, duration_ms, None);
            }
        }
    }
}

/// Toggle expanded/collapsed state via `Ctrl+Alt+H`.
pub fn toggle_hud_expanded() {
    let plan = with_hud_mut(|st| {
        st.expanded = !st.expanded;
        st.pinned = st.expanded;
        rebuild_buttons(st);
        (st.layout_target(), !st.expanded)
    });
    if let Some((target, kill_timer)) = plan {
        apply_hud_geometry(target);
        if kill_timer {
            unsafe {
                let _ = KillTimer(Some(target.hwnd), IDT_HUD_COLLAPSE);
            }
        }
    }
}

pub fn destroy_viewer_hud() {
    if let Some(h) = with_hud(|s| s.hwnd) {
        unsafe {
            let _ = DestroyWindow(h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hud_state_reentrant_access_never_panics_when_already_borrowed() {
        HUD_STATE.with(|cell| {
            let _active_mut = cell.borrow_mut();
            assert!(with_hud(|_| ()).is_none());
            assert!(with_hud_mut(|_| ()).is_none());
        });
    }
}
