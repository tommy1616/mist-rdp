//! Modern collapsible top-center floating HUD capsule for the Windows MistStream Viewer.
//!
//! Implemented as an owned layered popup window (`WS_POPUP`, `WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`)
//! so it floats smoothly above D3D11 flip-model swapchains in both windowed and fullscreen modes
//! without stealing keyboard focus from the remote desktop session.

#![cfg(windows)]

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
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
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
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
const MIN_BAR_W: i32 = 192;
const MAX_BAR_W: i32 = 16_384;
const FULL_LAYOUT_W: i32 = 456;
const BAR_H: i32 = 38;
const BASE_DPI: i32 = 96;
const EDGE_W: i32 = 6;
const HUD_MARGIN: i32 = 8;
const COLLAPSE_DELAY_MS: u32 = 1800;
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

/// User-chosen floating bar placement, persisted in `%LOCALAPPDATA%\MistRDP\viewer-hud.json`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct HudPrefs {
    /// Bar center X as a fraction of the viewer client width (0.0..=1.0).
    center_ratio: f64,
    /// User-chosen bar width in 96-DPI logical pixels.
    width: i32,
}

impl Default for HudPrefs {
    fn default() -> Self {
        Self {
            center_ratio: 0.5,
            width: BAR_W,
        }
    }
}

impl HudPrefs {
    fn is_reasonable(&self) -> bool {
        self.center_ratio.is_finite()
            && (0.0..=1.0).contains(&self.center_ratio)
            && (MIN_BAR_W..=MAX_BAR_W).contains(&self.width)
    }
}

fn parse_hud_prefs(text: &str) -> HudPrefs {
    serde_json::from_str::<HudPrefs>(text)
        .ok()
        .filter(HudPrefs::is_reasonable)
        .unwrap_or_default()
}

fn load_hud_prefs(path: &Path) -> HudPrefs {
    std::fs::read_to_string(path)
        .map(|text| parse_hud_prefs(&text))
        .unwrap_or_default()
}

fn save_hud_prefs(path: &Path, prefs: &HudPrefs) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_vec(prefs).map_err(std::io::Error::other)?;
    std::fs::write(path, json)
}

fn default_hud_prefs_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    if base.is_empty() {
        return None;
    }
    Some(PathBuf::from(base).join("MistRDP").join("viewer-hud.json"))
}

fn load_default_hud_prefs() -> HudPrefs {
    default_hud_prefs_path()
        .map(|path| load_hud_prefs(&path))
        .unwrap_or_default()
}

fn persist_hud_prefs(prefs: &HudPrefs) {
    if let Some(path) = default_hud_prefs_path() {
        let _ = save_hud_prefs(&path, prefs);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HudPressKind {
    Button,
    Move,
    ResizeLeft,
    ResizeRight,
}

#[derive(Clone, Copy, Debug)]
struct HudPress {
    kind: HudPressKind,
    button: Option<HudBtnId>,
    start_cursor: POINT,
    /// Screen-X offset from the HUD window's left edge to the cursor when pressed.
    grab_offset_x: i32,
    /// Client-relative X of the bar edge that stays put while resizing.
    fixed_edge_rel: i32,
    dragging: bool,
    changed: bool,
    threshold_x: i32,
    threshold_y: i32,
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
    /// Displayed logical bar width (clamped to the current client area).
    bar_width: i32,
    /// User's chosen placement; never overwritten by temporary clamping.
    prefs: HudPrefs,
    press: Option<HudPress>,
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
    let dpi = dpi.max(BASE_DPI) as i64;
    ((value as i64 * dpi + (BASE_DPI / 2) as i64) / BASE_DPI as i64) as i32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HudBarMetrics {
    /// Client-relative physical X of the bar's left edge.
    left: i32,
    phys_width: i32,
    logical_width: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HudEdge {
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct HudDrag {
    center_ratio: f64,
    width: i32,
    left: i32,
}

fn max_bar_logical(client_w: i32, dpi: i32) -> i32 {
    let dpi = dpi.max(BASE_DPI) as i64;
    let logical_cw = client_w.max(1) as i64 * BASE_DPI as i64 / dpi;
    (logical_cw as i32 - HUD_MARGIN * 2).max(MIN_BAR_W)
}

/// Logical width actually shown for the user's chosen width at this client size.
fn display_bar_logical(pref_w: i32, client_w: i32, dpi: i32) -> i32 {
    pref_w.clamp(MIN_BAR_W, max_bar_logical(client_w, dpi))
}

fn logical_from_phys(phys: i32, dpi: i32) -> i32 {
    let dpi = dpi.max(BASE_DPI) as i64;
    ((phys as i64 * BASE_DPI as i64 + dpi / 2) / dpi) as i32
}

/// Largest logical width whose physical width still fits in `limit_phys`.
fn max_logical_within(limit_phys: i32, dpi: i32) -> i32 {
    let dpi = dpi.max(BASE_DPI) as i64;
    let mut logical = (limit_phys.max(0) as i64 * BASE_DPI as i64 / dpi) as i32;
    while logical > 0 && scale_dpi(logical, dpi as i32) > limit_phys {
        logical -= 1;
    }
    logical
}

fn sanitize_ratio(center_ratio: f64) -> f64 {
    if center_ratio.is_finite() {
        center_ratio.clamp(0.0, 1.0)
    } else {
        HudPrefs::default().center_ratio
    }
}

/// Round half down and clamp inside the client area so the default 0.5 ratio
/// reproduces the legacy integer `(client_w - phys_w) / 2` exactly, while
/// dragged positions round-trip without losing a pixel.
fn place_left(raw_left: f64, client_w: i32, phys_w: i32) -> i32 {
    let left = (raw_left - 0.5).ceil() as i32;
    left.clamp(0, (client_w - phys_w).max(0))
}

fn bar_metrics(client_w: i32, dpi: i32, pref_w: i32, center_ratio: f64) -> HudBarMetrics {
    let client_w = client_w.max(1);
    let logical_width = display_bar_logical(pref_w, client_w, dpi);
    let phys_width = scale_dpi(logical_width, dpi);
    let raw_left = sanitize_ratio(center_ratio) * client_w as f64 - phys_width as f64 / 2.0;
    HudBarMetrics {
        left: place_left(raw_left, client_w, phys_width),
        phys_width,
        logical_width,
    }
}

fn grip_metrics(client_w: i32, dpi: i32, center_ratio: f64) -> (i32, i32) {
    let client_w = client_w.max(1);
    let phys_width = scale_dpi(GRIP_W, dpi);
    let raw_left = sanitize_ratio(center_ratio) * client_w as f64 - phys_width as f64 / 2.0;
    (place_left(raw_left, client_w, phys_width), phys_width)
}

/// Resize hot zone: `EDGE_W` logical pixels at either end of the bar, clear of
/// the pin button (left = 8) and the disconnect button (right = width - 8).
fn edge_at(logical_x: i32, logical_y: i32, bar_width: i32) -> Option<HudEdge> {
    if logical_x < 0 || logical_y < 0 || logical_y >= BAR_H || logical_x >= bar_width {
        return None;
    }
    if logical_x < EDGE_W {
        Some(HudEdge::Left)
    } else if logical_x >= bar_width - EDGE_W {
        Some(HudEdge::Right)
    } else {
        None
    }
}

fn center_ratio_for(left: i32, phys_w: i32, client_w: i32) -> f64 {
    ((left as f64 + phys_w as f64 / 2.0) / client_w.max(1) as f64).clamp(0.0, 1.0)
}

/// Offset from an origin (screen or client) on an axis that may be negative,
/// e.g. a monitor left of the primary one.
fn client_relative(screen: i32, origin: i32) -> i32 {
    screen - origin
}

/// Horizontal move drag. `cursor_rel_x` and the returned `left` are physical
/// pixels relative to the viewer client's left edge.
fn drag_bar(client_w: i32, dpi: i32, pref_w: i32, grab_offset_x: i32, cursor_rel_x: i32) -> HudDrag {
    let client_w = client_w.max(1);
    let logical = display_bar_logical(pref_w, client_w, dpi);
    let phys_w = scale_dpi(logical, dpi);
    let left = (cursor_rel_x - grab_offset_x).clamp(0, (client_w - phys_w).max(0));
    HudDrag {
        center_ratio: center_ratio_for(left, phys_w, client_w),
        width: pref_w,
        left,
    }
}

/// Edge resize drag. `fixed_edge_rel` is the client-relative physical X of the
/// opposite edge, which stays put while the dragged edge follows the cursor.
fn resize_bar(
    client_w: i32,
    dpi: i32,
    edge: HudEdge,
    fixed_edge_rel: i32,
    cursor_rel_x: i32,
) -> HudDrag {
    let client_w = client_w.max(1);
    let fixed_rel = fixed_edge_rel.clamp(0, client_w);
    let raw_phys = match edge {
        HudEdge::Left => fixed_rel - cursor_rel_x,
        HudEdge::Right => cursor_rel_x - fixed_rel,
    };
    let limit_phys = match edge {
        HudEdge::Left => fixed_rel,
        HudEdge::Right => client_w - fixed_rel,
    };
    let max_logical = max_bar_logical(client_w, dpi)
        .min(max_logical_within(limit_phys, dpi))
        .max(MIN_BAR_W);
    let width = logical_from_phys(raw_phys, dpi).clamp(MIN_BAR_W, max_logical);
    let phys_w = scale_dpi(width, dpi);
    let raw_left = match edge {
        HudEdge::Left => fixed_rel - phys_w,
        HudEdge::Right => fixed_rel,
    };
    let left = raw_left.clamp(0, (client_w - phys_w).max(0));
    HudDrag {
        center_ratio: center_ratio_for(left, phys_w, client_w),
        width,
        left,
    }
}

/// Button presses only become drags after moving strictly past the system
/// drag threshold (DPI-aware `SM_CXDRAG` / `SM_CYDRAG`).
fn exceeds_drag_threshold(dx: i32, dy: i32, threshold_x: i32, threshold_y: i32) -> bool {
    dx.abs() > threshold_x.max(0) || dy.abs() > threshold_y.max(0)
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
        let mut top_left = POINT { x: 0, y: 0 };
        let _ = ClientToScreen(target.owner, &mut top_left);

        let Some((dpi_changed, w, h, x, y, radius)) = with_hud_mut(|st| {
            let dpi_changed = st.dpi != dpi;
            let width = display_bar_logical(st.prefs.width, cw, dpi);
            if st.bar_width != width || dpi_changed {
                st.bar_width = width;
                st.dpi = dpi;
                st.hover_idx = None;
                rebuild_buttons(st);
            }
            let (left, w, h, y_off, radius) = if target.expanded {
                let m = bar_metrics(cw, dpi, st.prefs.width, st.prefs.center_ratio);
                (
                    m.left,
                    m.phys_width,
                    scale_dpi(BAR_H, dpi),
                    scale_dpi(4, dpi),
                    scale_dpi(24, dpi),
                )
            } else {
                let (left, w) = grip_metrics(cw, dpi, st.prefs.center_ratio);
                (
                    left,
                    w,
                    scale_dpi(GRIP_H, dpi),
                    scale_dpi(4, dpi),
                    scale_dpi(GRIP_H, dpi),
                )
            };
            (
                dpi_changed,
                w,
                h,
                top_left.x + left,
                top_left.y + y_off,
                radius,
            )
        }) else {
            return;
        };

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

fn hud_press_cursor(kind: HudPressKind) -> PCWSTR {
    match kind {
        HudPressKind::ResizeLeft | HudPressKind::ResizeRight => IDC_SIZEWE,
        HudPressKind::Button | HudPressKind::Move => IDC_HAND,
    }
}

fn set_hud_cursor(id: PCWSTR) {
    unsafe {
        if let Ok(cursor) = LoadCursorW(None, id) {
            SetCursor(Some(cursor));
        }
    }
}

fn update_hud_cursor(hwnd: HWND) {
    let mut cursor = POINT::default();
    let mut rect = RECT::default();
    unsafe {
        if GetCursorPos(&mut cursor).is_err() || GetWindowRect(hwnd, &mut rect).is_err() {
            return;
        }
    }
    let id = with_hud(|st| {
        if let Some(press) = st.press {
            return Some(hud_press_cursor(press.kind));
        }
        let lx = (cursor.x - rect.left) * BASE_DPI / st.dpi.max(BASE_DPI);
        let ly = (cursor.y - rect.top) * BASE_DPI / st.dpi.max(BASE_DPI);
        if st.expanded && edge_at(lx, ly, st.bar_width).is_some() {
            Some(IDC_SIZEWE)
        } else {
            Some(IDC_HAND)
        }
    })
    .flatten();
    if let Some(id) = id {
        set_hud_cursor(id);
    }
}

fn cursor_outside_window(hwnd: HWND) -> bool {
    let mut cursor = POINT::default();
    let mut rect = RECT::default();
    unsafe {
        if GetCursorPos(&mut cursor).is_err() || GetWindowRect(hwnd, &mut rect).is_err() {
            return false;
        }
    }
    cursor.x < rect.left || cursor.x >= rect.right || cursor.y < rect.top || cursor.y >= rect.bottom
}

/// Called after a press ends or is interrupted (outside any HUD_STATE borrow).
fn finish_hud_drag(hwnd: HWND, changed: bool) {
    if changed {
        if let Some(prefs) = with_hud(|st| st.prefs) {
            persist_hud_prefs(&prefs);
        }
    }
    let outside = cursor_outside_window(hwnd);
    let arm_collapse = with_hud(|st| {
        outside && st.expanded && !st.pinned && !st.menu_open && st.press.is_none()
    })
    .unwrap_or(false);
    if arm_collapse {
        unsafe {
            let _ = SetTimer(Some(hwnd), IDT_HUD_COLLAPSE, COLLAPSE_DELAY_MS, None);
        }
    }
    update_hud_cursor(hwnd);
}

struct HudClick {
    id: HudBtnId,
    rect: RECT,
    owner: HWND,
    snap: HudSnapshot,
    dpi: i32,
    compact: bool,
}

fn perform_hud_click(hwnd: HWND, click: HudClick) {
    let HudClick {
        id,
        rect,
        owner,
        snap,
        dpi,
        compact,
    } = click;
    match id {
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
                HudBtnId::Pin | HudBtnId::More => return,
            };
            unsafe {
                let _ = PostMessageW(Some(owner), WM_COMMAND, WPARAM(cmd), LPARAM(0));
            }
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
        WM_SETCURSOR => {
            if (lparam.0 & 0xFFFF) as u32 == HTCLIENT {
                update_hud_cursor(hwnd);
                return LRESULT(1);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            let double_click = msg == WM_LBUTTONDBLCLK;
            let mut cursor = POINT::default();
            let mut win_rect = RECT::default();
            let mut client_origin = POINT::default();
            unsafe {
                let _ = GetCursorPos(&mut cursor);
                let _ = GetWindowRect(hwnd, &mut win_rect);
                if let Some(owner) = with_hud(|st| st.owner) {
                    let _ = ClientToScreen(owner, &mut client_origin);
                }
            }
            let dpi = with_hud(|st| st.dpi).unwrap_or(BASE_DPI).max(BASE_DPI);
            let (threshold_x, threshold_y) = unsafe {
                let d = dpi as u32;
                (
                    GetSystemMetricsForDpi(SM_CXDRAG, d).max(1),
                    GetSystemMetricsForDpi(SM_CYDRAG, d).max(1),
                )
            };

            enum Plan {
                None,
                Begin(HudPress),
                Reset,
            }
            enum Hit {
                Button(usize),
                Edge(HudEdge),
            }
            let plan = with_hud_mut(|st| {
                if !st.expanded || st.press.is_some() {
                    return Plan::None;
                }
                let lx = (cursor.x - win_rect.left) * BASE_DPI / dpi;
                let ly = (cursor.y - win_rect.top) * BASE_DPI / dpi;
                let hit = edge_at(lx, ly, st.bar_width)
                    .map(Hit::Edge)
                    .or_else(|| {
                        st.buttons
                            .iter()
                            .position(|b| pt_in_rect(&b.rect, lx, ly))
                            .map(Hit::Button)
                    });
                let (kind, button, fixed_edge_rel) = match hit {
                    None => {
                        if double_click {
                            st.prefs = HudPrefs::default();
                            st.hover_idx = None;
                            return Plan::Reset;
                        }
                        (HudPressKind::Move, None, 0)
                    }
                    Some(Hit::Button(idx)) => {
                        st.hover_idx = Some(idx);
                        (HudPressKind::Button, Some(st.buttons[idx].id), 0)
                    }
                    Some(Hit::Edge(edge)) => {
                        st.hover_idx = None;
                        let fixed = match edge {
                            HudEdge::Left => win_rect.right - client_origin.x,
                            HudEdge::Right => win_rect.left - client_origin.x,
                        };
                        let kind = match edge {
                            HudEdge::Left => HudPressKind::ResizeLeft,
                            HudEdge::Right => HudPressKind::ResizeRight,
                        };
                        (kind, None, fixed)
                    }
                };
                let press = HudPress {
                    kind,
                    button,
                    start_cursor: cursor,
                    grab_offset_x: client_relative(cursor.x, win_rect.left),
                    fixed_edge_rel,
                    dragging: false,
                    changed: false,
                    threshold_x,
                    threshold_y,
                };
                st.press = Some(press);
                Plan::Begin(press)
            });
            match plan {
                Some(Plan::Begin(press)) => unsafe {
                    SetCapture(hwnd);
                    let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                    set_hud_cursor(hud_press_cursor(press.kind));
                    let _ = InvalidateRect(Some(hwnd), None, false);
                },
                Some(Plan::Reset) => {
                    if let Some(target) = with_hud(HudState::layout_target) {
                        apply_hud_geometry(target);
                    }
                    if let Some(prefs) = with_hud(|st| st.prefs) {
                        persist_hud_prefs(&prefs);
                    }
                    update_hud_cursor(hwnd);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let has_press = with_hud(|st| st.press.is_some()).unwrap_or(false);
            let mut cursor = POINT::default();
            let mut client_origin = POINT::default();
            let mut client_rect = RECT::default();
            if has_press {
                unsafe {
                    let _ = GetCursorPos(&mut cursor);
                    if let Some(owner) = with_hud(|st| st.owner) {
                        let _ = ClientToScreen(owner, &mut client_origin);
                        let _ = GetClientRect(owner, &mut client_rect);
                    }
                }
            }
            let client_w = (client_rect.right - client_rect.left).max(1);
            // (need_track, layout_target, hover_changed, kill_collapse_timer, refresh_cursor)
            let action = with_hud_mut(|st| {
                let need_track = !st.tracking_mouse;
                st.tracking_mouse = true;
                if let Some(mut press) = st.press {
                    if !press.dragging {
                        let dx = cursor.x - press.start_cursor.x;
                        let dy = cursor.y - press.start_cursor.y;
                        if !exceeds_drag_threshold(dx, dy, press.threshold_x, press.threshold_y) {
                            return (need_track, None, false, false, false);
                        }
                        press.dragging = true;
                        if press.kind == HudPressKind::Button {
                            press.kind = HudPressKind::Move;
                            press.button = None;
                        }
                        st.hover_idx = None;
                    }
                    let cursor_rel_x = client_relative(cursor.x, client_origin.x);
                    let drag = match press.kind {
                        HudPressKind::Move => drag_bar(
                            client_w,
                            st.dpi,
                            st.prefs.width,
                            press.grab_offset_x,
                            cursor_rel_x,
                        ),
                        HudPressKind::ResizeLeft => resize_bar(
                            client_w,
                            st.dpi,
                            HudEdge::Left,
                            press.fixed_edge_rel,
                            cursor_rel_x,
                        ),
                        HudPressKind::ResizeRight => resize_bar(
                            client_w,
                            st.dpi,
                            HudEdge::Right,
                            press.fixed_edge_rel,
                            cursor_rel_x,
                        ),
                        HudPressKind::Button => return (need_track, None, false, false, false),
                    };
                    st.prefs.center_ratio = drag.center_ratio;
                    st.prefs.width = drag.width;
                    press.changed = true;
                    st.press = Some(press);
                    return (need_track, Some(st.layout_target()), false, false, true);
                }
                if !st.expanded {
                    st.expanded = true;
                    rebuild_buttons(st);
                    return (need_track, Some(st.layout_target()), false, true, false);
                }
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let next_hover = st.buttons.iter().position(|b| {
                    pt_in_rect(&b.rect, x * BASE_DPI / st.dpi, y * BASE_DPI / st.dpi)
                });
                let hover_changed = st.hover_idx != next_hover;
                if hover_changed {
                    st.hover_idx = next_hover;
                }
                (need_track, None, hover_changed, true, false)
            });
            if let Some((need_track, layout, hover_changed, kill_timer, refresh_cursor)) = action
            {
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
                    if kill_timer {
                        let _ = KillTimer(Some(hwnd), IDT_HUD_COLLAPSE);
                    }
                }
                if let Some(target) = layout {
                    apply_hud_geometry(target);
                } else if hover_changed {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                if refresh_cursor {
                    update_hud_cursor(hwnd);
                }
            }
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            let action = with_hud_mut(|st| {
                st.tracking_mouse = false;
                let had_hover = st.hover_idx.take().is_some();
                let arm_collapse =
                    st.expanded && !st.pinned && !st.menu_open && st.press.is_none();
                (had_hover, arm_collapse)
            });
            if let Some((had_hover, arm_collapse)) = action {
                unsafe {
                    if had_hover {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                    if arm_collapse {
                        let _ = SetTimer(Some(hwnd), IDT_HUD_COLLAPSE, COLLAPSE_DELAY_MS, None);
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
                    if !st.pinned && !st.menu_open && !st.tracking_mouse && st.press.is_none() {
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
            let mut cursor = POINT::default();
            let mut win_rect = RECT::default();
            unsafe {
                let _ = GetCursorPos(&mut cursor);
                let _ = GetWindowRect(hwnd, &mut win_rect);
            }
            enum Up {
                None,
                Expand(HudLayoutTarget),
                Click(HudClick),
                DragEnd { changed: bool },
            }
            let up = with_hud_mut(|st| {
                if !st.expanded {
                    st.expanded = true;
                    rebuild_buttons(st);
                    return Up::Expand(st.layout_target());
                }
                let Some(press) = st.press.take() else {
                    return Up::None;
                };
                if press.dragging {
                    return Up::DragEnd {
                        changed: press.changed,
                    };
                }
                if press.kind == HudPressKind::Button {
                    let lx = (cursor.x - win_rect.left) * BASE_DPI / st.dpi;
                    let ly = (cursor.y - win_rect.top) * BASE_DPI / st.dpi;
                    let hit = st
                        .buttons
                        .iter()
                        .find(|b| pt_in_rect(&b.rect, lx, ly))
                        .map(|b| (b.id, b.rect));
                    if let (Some((id, rect)), Some(pressed)) = (hit, press.button) {
                        if id == pressed {
                            return Up::Click(HudClick {
                                id,
                                rect,
                                owner: st.owner,
                                snap: st.snap.clone(),
                                dpi: st.dpi,
                                compact: st.bar_width < FULL_LAYOUT_W,
                            });
                        }
                    }
                }
                Up::DragEnd { changed: false }
            });
            match up {
                Some(Up::Expand(target)) => apply_hud_geometry(target),
                Some(Up::Click(click)) => {
                    unsafe {
                        let _ = ReleaseCapture();
                    }
                    perform_hud_click(hwnd, click);
                }
                Some(Up::DragEnd { changed }) => {
                    unsafe {
                        let _ = ReleaseCapture();
                    }
                    finish_hud_drag(hwnd, changed);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_CAPTURECHANGED => {
            let ended = with_hud_mut(|st| {
                let press = st.press.take()?;
                st.hover_idx = None;
                Some(press.dragging && press.changed)
            })
            .flatten();
            if let Some(changed) = ended {
                finish_hud_drag(hwnd, changed);
            }
            LRESULT(0)
        }
        WM_CANCELMODE => {
            let ended = with_hud_mut(|st| {
                let press = st.press.take()?;
                st.hover_idx = None;
                Some(press.dragging && press.changed)
            })
            .flatten();
            unsafe {
                let _ = ReleaseCapture();
            }
            if let Some(changed) = ended {
                finish_hud_drag(hwnd, changed);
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
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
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

        let prefs = load_default_hud_prefs();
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
            bar_width: prefs.width,
            prefs,
            press: None,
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
        let arm_hwnd = (!st.pinned && !st.menu_open && st.press.is_none()).then_some(st.hwnd);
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
        if st.press.is_some() {
            return None;
        }
        st.expanded = !st.expanded;
        st.pinned = st.expanded;
        rebuild_buttons(st);
        Some((st.layout_target(), !st.expanded))
    })
    .flatten();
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

    fn legacy_bar(client_w: i32, dpi: i32) -> (i32, i32) {
        let logical = (client_w * BASE_DPI / dpi - 16).clamp(192, BAR_W);
        let phys = scale_dpi(logical, dpi);
        ((client_w - phys) / 2, phys)
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < 1e-12,
            "expected {expected}, got {actual}"
        );
    }

    #[test]
    fn default_geometry_matches_legacy_center_and_678_cap() {
        for &(cw, dpi) in &[
            (600, 96),
            (800, 96),
            (1272, 96),
            (1600, 96),
            (3000, 96),
            (1000, 144),
            (1800, 144),
            (1920, 144),
            (3840, 192),
        ] {
            let (legacy_left, legacy_width) = legacy_bar(cw, dpi);
            let m = bar_metrics(cw, dpi, BAR_W, 0.5);
            assert_eq!(m.phys_width, legacy_width, "width at {cw}px/{dpi}dpi");
            assert_eq!(m.left, legacy_left, "left at {cw}px/{dpi}dpi");
            assert!(m.logical_width <= BAR_W);
        }
        // Wide windows keep the 678 logical-pixel default instead of growing.
        assert_eq!(bar_metrics(3000, 96, BAR_W, 0.5).logical_width, BAR_W);
        // The collapsed grip keeps the legacy centered position too.
        for &(cw, dpi) in &[(1000, 96), (1001, 96), (1600, 96), (1920, 144)] {
            let grip_w = scale_dpi(GRIP_W, dpi);
            let (left, w) = grip_metrics(cw, dpi, 0.5);
            assert_eq!(w, grip_w);
            assert_eq!(left, (cw - grip_w) / 2, "grip at {cw}px/{dpi}dpi");
        }
    }

    #[test]
    fn drag_move_clamps_to_client_area_and_keeps_chosen_width() {
        let (cw, dpi) = (1600, 96);
        let start = bar_metrics(cw, dpi, BAR_W, 0.5);
        assert_eq!(start.left, 461);
        let grab_offset = 50;
        let mid = drag_bar(cw, dpi, BAR_W, grab_offset, 611);
        assert_eq!(mid.left, 561);
        assert_eq!(mid.width, BAR_W);
        assert_close(mid.center_ratio, 0.5625);
        assert_eq!(bar_metrics(cw, dpi, mid.width, mid.center_ratio).left, 561);

        let far_left = drag_bar(cw, dpi, BAR_W, grab_offset, 0);
        assert_eq!(far_left.left, 0);
        assert_close(far_left.center_ratio, 339.0 / 1600.0);
        let far_right = drag_bar(cw, dpi, BAR_W, grab_offset, cw - 1);
        assert_eq!(far_right.left, cw - BAR_W);
        assert_close(far_right.center_ratio, (cw - BAR_W + BAR_W / 2) as f64 / cw as f64);

        // A user-chosen width beyond the old 678 cap is kept while moving.
        let wide = bar_metrics(cw, dpi, 900, 0.5);
        assert_eq!((wide.left, wide.phys_width, wide.logical_width), (350, 900, 900));
        let moved = drag_bar(cw, dpi, 900, 40, 0);
        assert_eq!((moved.left, moved.width), (0, 900));
        let moved = drag_bar(cw, dpi, 900, 40, cw + 200);
        assert_eq!((moved.left, moved.width), (cw - 900, 900));
    }

    #[test]
    fn left_resize_keeps_right_edge_fixed() {
        let (cw, dpi) = (1600, 96);
        let start = drag_bar(cw, dpi, BAR_W, 50, 611); // left 561, width 678
        let m = bar_metrics(cw, dpi, start.width, start.center_ratio);
        let fixed_right = m.left + m.phys_width;
        assert_eq!(fixed_right, 1239);

        let narrow = resize_bar(cw, dpi, HudEdge::Left, fixed_right, 600);
        assert_eq!((narrow.left, narrow.width), (600, 639));
        let m = bar_metrics(cw, dpi, narrow.width, narrow.center_ratio);
        assert_eq!((m.left, m.phys_width, m.logical_width), (600, 639, 639));
        assert_eq!(m.left + m.phys_width, fixed_right);

        let wider = resize_bar(cw, dpi, HudEdge::Left, fixed_right, 400);
        assert!(wider.width > BAR_W, "left resize may grow past 678");
        assert_eq!(wider.width, 839);
        let m = bar_metrics(cw, dpi, wider.width, wider.center_ratio);
        assert_eq!((m.left, m.phys_width), (400, 839));
        assert_eq!(m.left + m.phys_width, fixed_right);
    }

    #[test]
    fn right_resize_keeps_left_edge_fixed() {
        let (cw, dpi) = (1600, 96);
        let start = bar_metrics(cw, dpi, BAR_W, 0.5);
        let fixed_left = start.left;
        assert_eq!(fixed_left, 461);

        let wider = resize_bar(cw, dpi, HudEdge::Right, fixed_left, 1200);
        assert_eq!((wider.left, wider.width), (fixed_left, 739));
        let m = bar_metrics(cw, dpi, wider.width, wider.center_ratio);
        assert_eq!((m.left, m.phys_width, m.logical_width), (461, 739, 739));
        assert_eq!(m.left, fixed_left);

        let narrow = resize_bar(cw, dpi, HudEdge::Right, fixed_left, 700);
        assert_eq!((narrow.left, narrow.width), (fixed_left, 239));
        let m = bar_metrics(cw, dpi, narrow.width, narrow.center_ratio);
        assert_eq!((m.left, m.phys_width), (461, 239));
        assert_eq!(m.left, fixed_left);
    }

    #[test]
    fn resize_respects_min_and_max_width() {
        let (cw, dpi) = (1600, 96);
        let max_logical = max_bar_logical(cw, dpi);
        assert_eq!(max_logical, cw - 16);

        // Left edge dragged across the right edge => minimum width, right edge fixed.
        let d = resize_bar(cw, dpi, HudEdge::Left, 1000, 5000);
        assert_eq!(d.width, MIN_BAR_W);
        assert_eq!((d.left, scale_dpi(d.width, dpi)), (1000 - MIN_BAR_W, MIN_BAR_W));

        // Left edge dragged past the client's left side => global max width.
        let d = resize_bar(cw, dpi, HudEdge::Left, cw, -500);
        assert_eq!(d.width, max_logical);
        assert_eq!(d.left, cw - max_logical);
        assert_eq!(d.left + scale_dpi(d.width, dpi), cw);

        // Right edge dragged past the right side => capped by the client area,
        // and left edge stays put.
        let d = resize_bar(cw, dpi, HudEdge::Right, 16, 5000);
        assert_eq!(d.width, max_logical);
        assert_eq!(d.left, 16);
        assert_eq!(d.left + scale_dpi(d.width, dpi), cw);
        let d = resize_bar(cw, dpi, HudEdge::Right, 461, 5000);
        assert_eq!(d.width, cw - 461);
        assert_eq!(d.left, 461);
        assert_eq!(d.left + scale_dpi(d.width, dpi), cw);

        // Right edge dragged across the left edge => minimum width, left edge fixed.
        let d = resize_bar(cw, dpi, HudEdge::Right, 461, -500);
        assert_eq!((d.left, d.width), (461, MIN_BAR_W));

        // Physical limit is respected at 150% scaling without shifting the fixed edge.
        let d = resize_bar(2400, 144, HudEdge::Right, 100, 5000);
        assert_eq!(d.left, 100);
        assert!(scale_dpi(d.width, 144) <= 2300);
        assert_eq!(scale_dpi(d.width, 144), 2300);
        assert_eq!(d.width, 1533);
    }

    #[test]
    fn window_shrink_clamps_display_only_and_grows_back() {
        let prefs = HudPrefs {
            center_ratio: 0.6,
            width: 900,
        };
        let large = bar_metrics(2000, 96, prefs.width, prefs.center_ratio);
        assert_eq!((large.left, large.logical_width, large.phys_width), (750, 900, 900));
        assert_eq!(large.left + large.phys_width, 1650);

        // Shrunk window: displayed width is clamped to client - 16, prefs untouched.
        let small = bar_metrics(700, 96, prefs.width, prefs.center_ratio);
        assert_eq!((small.logical_width, small.phys_width), (684, 684));
        assert_eq!(small.left, 16);
        assert_eq!(small.left + small.phys_width, 700);
        let tiny = bar_metrics(150, 96, prefs.width, prefs.center_ratio);
        assert_eq!(tiny.logical_width, MIN_BAR_W);
        assert_eq!(tiny.left, 0);
        assert_eq!(prefs.width, 900, "user choice must not be overwritten");

        // Growing the window restores the chosen width at the proportional center.
        let restored = bar_metrics(2000, 96, prefs.width, prefs.center_ratio);
        assert_eq!(restored, large);

        // Collapsed grip follows the same center ratio.
        let (left, w) = grip_metrics(2000, 96, prefs.center_ratio);
        assert_eq!((left, w), (1178, 44));
        assert_close((left + w / 2) as f64 / 2000.0, prefs.center_ratio);
        let (left, w) = grip_metrics(700, 96, prefs.center_ratio);
        assert_close((left + w / 2) as f64 / 700.0, prefs.center_ratio);
    }

    #[test]
    fn dpi_150_geometry_and_drags() {
        let (cw, dpi) = (1920, 144);
        let m = bar_metrics(cw, dpi, BAR_W, 0.5);
        assert_eq!((m.left, m.phys_width, m.logical_width), (451, 1017, 678));
        let (left, w) = grip_metrics(cw, dpi, 0.5);
        assert_eq!((left, w), (927, 66));

        let moved = drag_bar(cw, dpi, BAR_W, 30, 100);
        assert_eq!(moved.left, 70);
        let laid_out = bar_metrics(cw, dpi, moved.width, moved.center_ratio);
        assert_eq!((laid_out.left, laid_out.phys_width), (70, 1017));
        let pinned_right = drag_bar(cw, dpi, BAR_W, 30, 5000);
        assert_eq!(pinned_right.left, cw - 1017);

        let fixed_right = 1708; // 691 + 1017 at ratio 0.5
        let resized = resize_bar(cw, dpi, HudEdge::Left, fixed_right, 900);
        assert_eq!(resized.left, 899);
        assert_eq!(resized.width, 539);
        let laid_out = bar_metrics(cw, dpi, resized.width, resized.center_ratio);
        assert_eq!((laid_out.left, laid_out.phys_width), (899, 809));
        assert_eq!(laid_out.left + laid_out.phys_width, fixed_right);
    }

    #[test]
    fn negative_screen_coordinates_are_handled() {
        let (cw, dpi) = (1600, 96);
        let origin_x = -1920; // secondary monitor left of the primary one
        let start = bar_metrics(cw, dpi, BAR_W, 0.5);
        let hud_screen_left = origin_x + start.left;
        assert_eq!(hud_screen_left, -1459);

        let grab_offset = client_relative(-1400, hud_screen_left);
        assert_eq!(grab_offset, 59);
        let cursor_screen = -1300;
        let cursor_rel = client_relative(cursor_screen, origin_x);
        assert_eq!(cursor_rel, 620);
        let moved = drag_bar(cw, dpi, BAR_W, grab_offset, cursor_rel);
        assert_eq!(moved.left, 561);
        assert_eq!(origin_x + moved.left, -1359);

        let far_left = drag_bar(cw, dpi, BAR_W, grab_offset, client_relative(-9000, origin_x));
        assert_eq!(far_left.left, 0);
        assert_eq!(origin_x + far_left.left, -1920);
        let far_right = drag_bar(cw, dpi, BAR_W, grab_offset, client_relative(500, origin_x));
        assert_eq!(origin_x + far_right.left, -998);

        // Right-edge resize on the negative-coordinate monitor keeps the left edge.
        let fixed_left = start.left;
        let resized = resize_bar(cw, dpi, HudEdge::Right, fixed_left, client_relative(-1000, origin_x));
        assert_eq!((resized.left, resized.width), (461, 459));
        assert_eq!(origin_x + resized.left, hud_screen_left);

        // Left-edge resize keeps the right edge fixed in screen coordinates.
        let fixed_right = start.left + start.phys_width;
        let right_screen = origin_x + fixed_right;
        let resized = resize_bar(cw, dpi, HudEdge::Left, fixed_right, client_relative(-900, origin_x));
        assert_eq!((resized.left, resized.width), (947, MIN_BAR_W));
        assert_eq!(origin_x + resized.left + scale_dpi(resized.width, dpi), right_screen);
    }

    #[test]
    fn bad_or_missing_prefs_fall_back_to_defaults() {
        let default = HudPrefs::default();
        for bad in [
            "",
            "   ",
            "{",
            "null",
            "[]",
            "42",
            "\"text\"",
            "{\"center_ratio\":\"x\",\"width\":500}",
            "{\"center_ratio\":1.0001,\"width\":700}",
            "{\"center_ratio\":-0.01,\"width\":700}",
            "{\"center_ratio\":0.25,\"width\":191}",
            "{\"center_ratio\":0.25,\"width\":0}",
            "{\"center_ratio\":0.25,\"width\":-500}",
            "{\"center_ratio\":0.25,\"width\":999999}",
            "{\"center_ratio\":0.25,\"width\":700.5}",
            "{\"center_ratio\":true,\"width\":500}",
        ] {
            assert_eq!(parse_hud_prefs(bad), default, "input: {bad:?}");
        }
        assert_eq!(parse_hud_prefs("{}"), default);
        assert_eq!(
            parse_hud_prefs("{\"center_ratio\":0.25}"),
            HudPrefs { center_ratio: 0.25, width: BAR_W }
        );
        assert_eq!(
            parse_hud_prefs("{\"width\":900}"),
            HudPrefs { center_ratio: 0.5, width: 900 }
        );
        assert_eq!(
            parse_hud_prefs("{\"center_ratio\":0.0,\"width\":192}"),
            HudPrefs { center_ratio: 0.0, width: 192 }
        );
        assert_eq!(
            parse_hud_prefs("{\"center_ratio\":1.0,\"width\":16384}"),
            HudPrefs { center_ratio: 1.0, width: 16384 }
        );

        // Missing files never panic and use defaults.
        let missing = std::env::temp_dir().join(format!(
            "mist-hud-test-missing-{}-{}.json",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_file(&missing);
        assert_eq!(load_hud_prefs(&missing), default);
    }

    #[test]
    fn prefs_round_trip_through_temp_file_only() {
        let path = std::env::temp_dir().join(format!(
            "mist-hud-test-roundtrip-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let prefs = HudPrefs {
            center_ratio: 0.375,
            width: 912,
        };
        save_hud_prefs(&path, &prefs).expect("save temp prefs");
        assert_eq!(load_hud_prefs(&path), prefs);

        std::fs::write(&path, b"{ this is not json").expect("corrupt temp prefs");
        assert_eq!(load_hud_prefs(&path), HudPrefs::default());

        std::fs::write(&path, b"{\"center_ratio\":12,\"width\":-3}").expect("bad values");
        assert_eq!(load_hud_prefs(&path), HudPrefs::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn click_and_drag_threshold_is_strict() {
        // 96-DPI default SM_CXDRAG/SM_CYDRAG is 4 physical pixels.
        assert!(!exceeds_drag_threshold(0, 0, 4, 4));
        assert!(!exceeds_drag_threshold(4, 4, 4, 4));
        assert!(!exceeds_drag_threshold(-4, 0, 4, 4));
        assert!(exceeds_drag_threshold(5, 0, 4, 4));
        assert!(exceeds_drag_threshold(0, 5, 4, 4));
        assert!(exceeds_drag_threshold(-5, 0, 4, 4));
        assert!(exceeds_drag_threshold(0, -5, 4, 4));
        // 150% DPI: 6 physical pixels.
        assert!(!exceeds_drag_threshold(6, 0, 6, 6));
        assert!(exceeds_drag_threshold(7, 0, 6, 6));
    }

    #[test]
    fn edge_zones_avoid_pin_and_disconnect_buttons() {
        for width in [MIN_BAR_W, 300, FULL_LAYOUT_W - 1, FULL_LAYOUT_W, BAR_W, 900, 1600] {
            for x in 0..width {
                if let Some(edge) = edge_at(x, 20, width) {
                    let pin = 8..34;
                    let disconnect = width - 52..width - 8;
                    assert!(!pin.contains(&x), "edge {edge:?} covers pin at {x}/{width}");
                    assert!(
                        !disconnect.contains(&x),
                        "edge {edge:?} covers disconnect at {x}/{width}"
                    );
                }
            }
            assert_eq!(edge_at(0, 10, width), Some(HudEdge::Left));
            assert_eq!(edge_at(EDGE_W - 1, 10, width), Some(HudEdge::Left));
            assert_eq!(edge_at(EDGE_W, 10, width), None);
            assert_eq!(edge_at(width - EDGE_W - 1, 10, width), None);
            assert_eq!(edge_at(width - EDGE_W, 10, width), Some(HudEdge::Right));
            assert_eq!(edge_at(width - 1, 10, width), Some(HudEdge::Right));
            assert_eq!(edge_at(100, BAR_H, width), None);
        }
    }

    #[test]
    fn buttons_never_overlap_across_width_range() {
        for view_only in [false, true] {
            for width in (MIN_BAR_W..=1400).step_by(7).chain([455, 456, 678, 900, 1400]) {
                let mut st = HudState {
                    hwnd: HWND(std::ptr::null_mut()),
                    owner: HWND(std::ptr::null_mut()),
                    expanded: true,
                    pinned: false,
                    menu_open: false,
                    tracking_mouse: false,
                    hover_idx: None,
                    snap: HudSnapshot {
                        view_only,
                        ..HudSnapshot::default()
                    },
                    file_clipboard_ready: None,
                    buttons: Vec::new(),
                    bar_width: width,
                    prefs: HudPrefs::default(),
                    press: None,
                    dpi: BASE_DPI,
                    font_button: HFONT(std::ptr::null_mut()),
                    font_stat: HFONT(std::ptr::null_mut()),
                };
                rebuild_buttons(&mut st);
                assert_eq!(st.buttons.first().map(|b| b.id), Some(HudBtnId::Pin));
                let pin = &st.buttons[0];
                assert_eq!((pin.rect.left, pin.rect.right), (8, 34));
                let disconnect = st.buttons.last().expect("disconnect button");
                assert_eq!(disconnect.id, HudBtnId::Disconnect);
                assert_eq!(
                    (disconnect.rect.left, disconnect.rect.right),
                    (width - 52, width - 8)
                );
                for b in &st.buttons {
                    assert!(b.rect.left >= 0 && b.rect.right <= width, "{} at {width}", b.label);
                    assert!(b.rect.top >= 0 && b.rect.bottom <= BAR_H);
                }
                for pair in st.buttons.windows(2) {
                    assert!(
                        pair[0].rect.right <= pair[1].rect.left,
                        "{:?} overlaps {:?} at width {width} (view_only={view_only})",
                        pair[0].id,
                        pair[1].id
                    );
                }
            }
        }
    }

    #[test]
    fn hud_state_reentrant_access_never_panics_when_already_borrowed() {
        HUD_STATE.with(|cell| {
            let _active_mut = cell.borrow_mut();
            assert!(with_hud(|_| ()).is_none());
            assert!(with_hud_mut(|_| ()).is_none());
        });
    }
}
