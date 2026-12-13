//! MistStream Native Windows Viewer (120fps True 4:4:4 DXVA/D3D11 + MistVDD dynamic resize
//! + v2.2 8-digit Device ID routing + interactive BI_AUTH + Auto-Reconnect + View-Only mode).

#![cfg(windows)]

use crate::d3d11_render::D3d11Renderer;
use crate::host_config::{
    self, AuthEvent, AuthRequest, DEFAULT_RELAY, EmbedBounds, SessionMeta, ViewerLaunchOpts,
    ViewerStatusEvent, ViewerStdinCmd, emit_viewer_status,
};
use crate::keymap::{ClientKeyMapper, Scan};
use crate::mf_dec::{MfDeviceManager, MfGpuFrame, MfH264Decoder};
use crate::net::*;
use crate::viewer_hud::{
    self, HudSnapshot, IDM_HUD_CYCLE_QUALITY, IDM_HUD_DETACH_RDP, IDM_HUD_DISCONNECT,
    IDM_HUD_RELEASE_KEYS, IDM_HUD_REQ_KEYFRAME, IDM_HUD_SEND_CTRL_ALT_DEL,
    IDM_HUD_SEND_SCREENSHOT, IDM_HUD_SEND_TASKMGR,
    IDM_HUD_SEND_WIN_D, IDM_HUD_SEND_WIN_L, IDM_HUD_SWITCH_MONITOR, IDM_HUD_TOGGLE_AUTO_RESIZE,
    IDM_HUD_TOGGLE_FULLSCREEN, IDM_HUD_TOGGLE_GRAB, IDM_HUD_TOGGLE_REMOTE_IME,
};
use crate::win_cursor::{self, CursorShape};
use anyhow::{Context, Result};
use openh264::decoder::Decoder;
use openh264::formats::YUVSource;
use std::cell::RefCell;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, CreateSolidBrush, DIB_RGB_COLORS,
    DeleteObject, EndPaint, FillRect, GetMonitorInfoW, HALFTONE, InvalidateRect,
    MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, PAINTSTRUCT, SRCCOPY,
    ScreenToClient, SetBrushOrgEx, SetStretchBltMode, StretchDIBits, ValidateRect,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::Ime::{
    CANDIDATEFORM, CFS_CANDIDATEPOS, CFS_POINT, COMPOSITIONFORM, GCS_RESULTSTR, HIMC,
    ImmAssociateContext, ImmGetCompositionStringW, ImmGetContext, ImmReleaseContext,
    ImmSetCandidateWindow, ImmSetCompositionWindow,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, ReleaseCapture, SetCapture, VK_CONTROL, VK_ESCAPE, VK_F4, VK_LWIN, VK_MENU,
    VK_PROCESSKEY, VK_RWIN, VK_SNAPSHOT, VK_SPACE, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{PCWSTR, w};

#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(u_period: u32) -> u32;
}

/// Keep the session alive while the window is hidden, minimized or occluded:
/// opt out of Windows EcoQoS / timer-resolution throttling and block system sleep.
fn keep_alive_in_background() {
    use windows::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
        PROCESS_POWER_THROTTLING_STATE, ProcessPowerThrottling, SetProcessInformation,
    };
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
        StateMask: 0,
    };
    unsafe {
        let _ = SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            &state as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        let _ = SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    }
}

const WM_APP_FRAME: u32 = WM_APP + 1;
const WM_APP_CURSOR: u32 = WM_APP + 2;
const WM_APP_STATUS: u32 = WM_APP + 3;
const WM_APP_CLOSED: u32 = WM_APP + 4;
const WM_APP_OFFLINE: u32 = WM_APP + 8;
const WM_APP_CONNECTED: u32 = WM_APP + 5;
const WM_APP_EMBED_SYNC: u32 = WM_APP + 6;
const WM_APP_CLIPBOARD_FILES: u32 = WM_APP + 7;

const IDT_RESIZE_DEBOUNCE: usize = 1;
const IDT_OWNER_WATCH: usize = 2;
const IDT_RESIZE_PREVIEW: usize = 3;
const RESTORE_KEYFRAME_STALE_US: u64 = 2_000_000;

fn should_request_keyframe_on_restore(last_frame_us: u64, now_us: u64) -> bool {
    last_frame_us == 0 || now_us.saturating_sub(last_frame_us) >= RESTORE_KEYFRAME_STALE_US
}

#[derive(Default)]
struct SharedEmbedSlot {
    hwnd: AtomicIsize,
    pending_bounds: Mutex<Option<EmbedBounds>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmbedWinAction {
    Noop,
    Hide,
    ShowAt {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        activate: bool,
    },
}

fn decide_embed_action(
    connected: bool,
    fullscreen: bool,
    was_visible: bool,
    bounds: Option<EmbedBounds>,
    force_activate: bool,
) -> (EmbedWinAction, bool) {
    let Some(b) = bounds else {
        return (EmbedWinAction::Noop, fullscreen);
    };
    let can_show = connected && b.visible && b.width >= 64 && b.height >= 64;
    if !can_show {
        if was_visible || fullscreen {
            return (EmbedWinAction::Hide, false);
        }
        return (EmbedWinAction::Noop, false);
    }
    if fullscreen {
        return (EmbedWinAction::Noop, true);
    }
    let activate = force_activate || !was_visible;
    (
        EmbedWinAction::ShowAt {
            x: b.x,
            y: b.y,
            w: b.width as i32,
            h: b.height as i32,
            activate,
        },
        false,
    )
}

// Command IDs are shared with `viewer_hud` (`IDM_HUD_*`).

#[derive(Default)]
struct YuvPlanes {
    width: usize,
    height: usize,
    y_stride: usize,
    u_stride: usize,
    v_stride: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

impl YuvPlanes {
    fn copy_from_decoded(
        &mut self,
        y_plane: &[u8],
        u_plane: &[u8],
        v_plane: &[u8],
        w: usize,
        h: usize,
        ys: usize,
        us: usize,
        vs: usize,
    ) {
        self.width = w;
        self.height = h;
        self.y_stride = w;
        let cw = (w + 1) / 2;
        let ch = (h + 1) / 2;
        self.u_stride = cw;
        self.v_stride = cw;
        self.y.resize(w * h, 0);
        self.u.resize(cw * ch, 128);
        self.v.resize(cw * ch, 128);
        if ys == w {
            self.y.copy_from_slice(&y_plane[..w * h]);
        } else {
            for r in 0..h {
                self.y[r * w..(r + 1) * w].copy_from_slice(&y_plane[r * ys..r * ys + w]);
            }
        }
        if us == cw {
            self.u.copy_from_slice(&u_plane[..cw * ch]);
        } else {
            for r in 0..ch {
                self.u[r * cw..(r + 1) * cw].copy_from_slice(&u_plane[r * us..r * us + cw]);
            }
        }
        if vs == cw {
            self.v.copy_from_slice(&v_plane[..cw * ch]);
        } else {
            for r in 0..ch {
                self.v[r * cw..(r + 1) * cw].copy_from_slice(&v_plane[r * vs..r * vs + cw]);
            }
        }
    }
}

#[derive(Default)]
struct DecodedFrame {
    main: YuvPlanes,
    aux: Option<YuvPlanes>,
}

enum PendingFrame {
    Gpu {
        main: MfGpuFrame,
        aux: Option<MfGpuFrame>,
    },
    Cpu(DecodedFrame),
}

struct AuxCpuDecoderWorker {
    req_tx: std::sync::mpsc::SyncSender<(Vec<u8>, YuvPlanes)>,
    res_rx: std::sync::mpsc::Receiver<Result<Option<YuvPlanes>, YuvPlanes>>,
}

impl AuxCpuDecoderWorker {
    fn spawn() -> Result<Self> {
        let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, YuvPlanes)>(1);
        let (res_tx, res_rx) =
            std::sync::mpsc::sync_channel::<Result<Option<YuvPlanes>, YuvPlanes>>(1);
        std::thread::Builder::new()
            .name("mist-aux-cpu-dec".into())
            .spawn(move || {
                let Ok(mut dec) = Decoder::new() else { return };
                while let Ok((bs, mut slot)) = req_rx.recv() {
                    let out = match dec.decode(&bs) {
                        Ok(Some(yuv)) => {
                            let (w, h) = yuv.dimensions();
                            let (ys, us, vs) = yuv.strides();
                            slot.copy_from_decoded(yuv.y(), yuv.u(), yuv.v(), w, h, ys, us, vs);
                            Ok(Some(slot))
                        }
                        Ok(None) => Ok(None),
                        Err(_) => Err(slot),
                    };
                    if res_tx.send(out).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { req_tx, res_rx })
    }
}

enum VideoDecoder {
    Gpu {
        main: MfH264Decoder,
        aux: MfH264Decoder,
    },
    Cpu {
        main: Decoder,
        aux_worker: AuxCpuDecoderWorker,
    },
}

struct GdiFrameBuf {
    width: usize,
    height: usize,
    bgra: Vec<u8>,
}

enum OutEvent {
    Move(i32, i32),
    Reliable([u8; EV]),
    ReliableBatch(Vec<[u8; EV]>),
    CycleQuality,
}

struct SharedState {
    pending_frame: Mutex<Option<PendingFrame>>,
    recycle_frame: Mutex<Option<DecodedFrame>>,
    cursor: Mutex<Option<CursorShape>>,
    title: Mutex<String>,
    session_meta: Mutex<SessionMeta>,
    hud_telem: Mutex<(bool, String, f64, f64)>,
    host_offset_us: AtomicI64,
    out_tx: crate::viewer_session::Input<OutEvent>,
    frames_decoded: AtomicU64,
    last_frame_us: AtomicU64,
    preferred_quality: AtomicI32,
    reduced_quality: AtomicBool,
    using_d3d11: AtomicBool,
    using_dxva: AtomicBool,
    using_444: AtomicBool,
    clip_active: Arc<AtomicBool>,
    view_only: AtomicBool,
    stop: AtomicBool,
}

impl SharedState {
    fn host_now_us(&self) -> u64 {
        let off = self.host_offset_us.load(Ordering::Relaxed);
        (now_us() as i64 + off) as u64
    }
}

struct UiContext {
    hwnd: HWND,
    shared: Arc<SharedState>,
    mapper: ClientKeyMapper,
    d3d: Option<D3d11Renderer>,
    video_dims: (usize, usize),
    gdi_frame: Option<GdiFrameBuf>,
    custom_cursor: Option<HCURSOR>,
    cursor_visible: bool,
    grab_keys: bool,
    auto_resize: bool,
    last_sent_resize: Option<(u32, u32)>,
    remote_ime: bool,
    saved_himc: HIMC,
    held_buttons: [bool; 5],
    last_click: POINT,
    fullscreen: bool,
    saved_style: i32,
    saved_rect: RECT,
    hook: Option<HHOOK>,
    reveal_on_connect: bool,
    connected: bool,
    embed_owner: Option<HWND>,
    embed_bounds: Option<EmbedBounds>,
    embed_visible_applied: bool,
    embed_slot: Arc<SharedEmbedSlot>,
}

thread_local! {
    static UI_CTX: RefCell<Option<Box<UiContext>>> = const { RefCell::new(None) };
}

fn with_ui_ctx<R>(f: impl FnOnce(&UiContext) -> R) -> Option<R> {
    UI_CTX.with(|cell| cell.try_borrow().ok()?.as_deref().map(f))
}

fn with_ui_ctx_mut<R>(f: impl FnOnce(&mut UiContext) -> R) -> Option<R> {
    UI_CTX.with(|cell| cell.try_borrow_mut().ok()?.as_deref_mut().map(f))
}

fn decoded_to_bgra_bt709_full(f: &DecodedFrame, out: &mut Vec<u8>) {
    let m = &f.main;
    let (w, h) = (m.width, m.height);
    let half_w = w / 2;
    out.resize(w * h * 4, 255);
    #[inline(always)]
    fn clamp_u8(v: i32) -> u8 {
        if v < 0 {
            0
        } else if v > 255 {
            255
        } else {
            v as u8
        }
    }
    let aux_ok = f.aux.as_ref().filter(|a| a.width == w && a.height == h);
    for row in 0..h {
        let y_row = &m.y[row * m.y_stride..row * m.y_stride + w];
        let uv_row = row >> 1;
        let mu_row = &m.u[uv_row * m.u_stride..];
        let mv_row = &m.v[uv_row * m.v_stride..];
        let dst = &mut out[row * w * 4..(row + 1) * w * 4];
        for col in 0..w {
            let y = (y_row[col] as i32) << 8;
            let (u_raw, v_raw) = if let Some(a) = aux_ok {
                if (col & 1) != 0 {
                    let cx = col >> 1;
                    let ay_row = &a.y[row * a.y_stride..];
                    (ay_row[cx], ay_row[cx + half_w])
                } else if (row & 1) == 0 {
                    let cx = col >> 1;
                    (mu_row[cx], mv_row[cx])
                } else {
                    let cx = col >> 1;
                    (a.u[uv_row * a.u_stride + cx], a.v[uv_row * a.v_stride + cx])
                }
            } else {
                let cx = col >> 1;
                (mu_row[cx], mv_row[cx])
            };
            let u = (u_raw as i32) - 128;
            let v = (v_raw as i32) - 128;
            let r = clamp_u8((y + 403 * v + 128) >> 8);
            let g = clamp_u8((y - 48 * u - 120 * v + 128) >> 8);
            let b = clamp_u8((y + 475 * u + 128) >> 8);
            let o = col * 4;
            dst[o] = b;
            dst[o + 1] = g;
            dst[o + 2] = r;
            dst[o + 3] = 255;
        }
    }
}

fn compute_video_rect(cw: i32, ch: i32, fw: usize, fh: usize) -> (i32, i32, i32, i32) {
    if cw <= 0 || ch <= 0 || fw == 0 || fh == 0 {
        return (0, 0, cw.max(1), ch.max(1));
    }
    let frame_aspect = fw as f64 / fh as f64;
    let client_aspect = cw as f64 / ch as f64;
    if client_aspect > frame_aspect {
        let vh = ch;
        let vw = ((ch as f64) * frame_aspect).round() as i32;
        let vx = (cw - vw) / 2;
        (vx, 0, vw.max(1), vh.max(1))
    } else {
        let vw = cw;
        let vh = ((cw as f64) / frame_aspect).round() as i32;
        let vy = (ch - vh) / 2;
        (0, vy, vw.max(1), vh.max(1))
    }
}

fn release_mouse_buttons(ctx: &mut UiContext) {
    let now = ctx.shared.host_now_us();
    for (button, held) in ctx.held_buttons.iter_mut().enumerate() {
        if std::mem::take(held) {
            let _ = ctx.shared.out_tx.send(OutEvent::Reliable(pack_ev(EV_BUTTON, now, button as i32, 0)));
        }
    }
}

fn map_client_mouse(ctx: &UiContext, lparam: LPARAM) -> Option<(i32, i32)> {
    let mut rc = RECT::default();
    unsafe {
        GetClientRect(ctx.hwnd, &mut rc).ok()?;
    }
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    let (fw, fh) = if ctx.video_dims.0 > 0 { ctx.video_dims } else { (1920, 1080) };
    let (vx, vy, vw, vh) = compute_video_rect(cw, ch, fw, fh);
    let mx = (lparam.0 & 0xFFFF) as i16 as i32;
    let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
    if (mx < vx || my < vy || mx >= vx + vw || my >= vy + vh) && !ctx.held_buttons.contains(&true) {
        return None;
    }
    let nx = (((mx - vx) as f64 / (vw - 1).max(1) as f64).clamp(0.0, 1.0) * 65535.0).round() as i32;
    let ny = (((my - vy) as f64 / (vh - 1).max(1) as f64).clamp(0.0, 1.0) * 65535.0).round() as i32;
    Some((nx, ny))
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_hud_snapshot(ctx: &UiContext) -> HudSnapshot {
    let meta = ctx.shared.session_meta.lock().unwrap().clone();
    let (_, path_label, rtt_ms, fps) = ctx.shared.hud_telem.lock().unwrap().clone();
    HudSnapshot {
        video_dims: ctx.video_dims,
        path_label,
        rtt_ms: rtt_ms.round(),
        fps: fps.round(),
        monitor_index: meta.active_monitor,
        monitor_count: meta.monitor_count.max(1),
        quality: meta.quality,
        reduced_quality: ctx.shared.reduced_quality.load(Ordering::Relaxed),
        grab_keys: ctx.grab_keys,
        fullscreen: ctx.fullscreen,
        remote_ime: ctx.remote_ime,
        auto_resize: ctx.auto_resize,
        view_only: ctx.shared.view_only.load(Ordering::Relaxed),
    }
}

fn sync_hud() {
    if let Some(snap) = with_ui_ctx(build_hud_snapshot) {
        viewer_hud::update_hud_snapshot(snap);
    }
}

fn refresh_window_title_and_hud() {
    let plan = with_ui_ctx(|ctx| {
        let base = ctx.shared.title.lock().unwrap().clone();
        let full = if ctx.shared.view_only.load(Ordering::Relaxed) {
            format!("{base} | [僅觀看]")
        } else {
            let ime_txt = if ctx.remote_ime { "遠端輸入法" } else { "本機輸入法" };
            let grab_txt = if ctx.grab_keys { "抓鍵: 開" } else { "抓鍵: 關" };
            format!("{base} | [{ime_txt}] [{grab_txt}]")
        };
        (ctx.hwnd, full, build_hud_snapshot(ctx))
    });
    if let Some((hwnd, full, snap)) = plan {
        let w = to_wide(&full);
        unsafe {
            let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
        }
        viewer_hud::update_hud_snapshot(snap);
    }
}

fn needs_host_resize(hwnd: HWND) -> bool {
    let mut rc = RECT::default();
    unsafe {
        if !IsWindowVisible(hwnd).as_bool()
            || IsIconic(hwnd).as_bool()
            || GetClientRect(hwnd, &mut rc).is_err()
        {
            return false;
        }
    }
    let raw_w = (rc.right - rc.left).max(0) as u32;
    let raw_h = (rc.bottom - rc.top).max(0) as u32;
    if raw_w < 320 || raw_h < 240 {
        return false;
    }
    let dims = crate::vdd::clamp_vdd_dims(raw_w, raw_h);
    with_ui_ctx(|ctx| {
        ctx.connected
            && ctx.auto_resize
            && !ctx.shared.view_only.load(Ordering::Relaxed)
            && ctx.last_sent_resize != Some(dims)
    })
    .unwrap_or(false)
}

fn redraw_d3d_for_client(cw: i32, ch: i32, require_frame: bool) -> bool {
    if cw <= 0 || ch <= 0 {
        return false;
    }
    with_ui_ctx_mut(|ctx| {
        let Some(ref mut d3d) = ctx.d3d else {
            return false;
        };
        if require_frame && !d3d.has_frame() {
            return false;
        }
        let (fw, fh) = if ctx.video_dims.0 > 0 { ctx.video_dims } else { (1920, 1080) };
        let (vx, vy, vw, vh) = compute_video_rect(cw, ch, fw, fh);
        d3d.redraw(cw as u32, ch as u32, vx as f32, vy as f32, vw as f32, vh as f32).is_ok()
    })
    .unwrap_or(false)
}

fn redraw_d3d_if_visible(hwnd: HWND) -> bool {
    let mut rc = RECT::default();
    unsafe {
        if !IsWindowVisible(hwnd).as_bool()
            || IsIconic(hwnd).as_bool()
            || GetClientRect(hwnd, &mut rc).is_err()
        {
            return false;
        }
    }
    let cw = rc.right - rc.left;
    let ch = rc.bottom - rc.top;
    let redrawn = redraw_d3d_for_client(cw, ch, false);
    if redrawn {
        unsafe {
            let _ = ValidateRect(Some(hwnd), None);
        }
    }
    redrawn
}

fn send_client_resize(hwnd: HWND, force: bool) {
    let mut rc = RECT::default();
    unsafe {
        if !IsWindowVisible(hwnd).as_bool()
            || IsIconic(hwnd).as_bool()
            || GetClientRect(hwnd, &mut rc).is_err()
        {
            return;
        }
    }
    let raw_w = (rc.right - rc.left).max(0) as u32;
    let raw_h = (rc.bottom - rc.top).max(0) as u32;
    if raw_w < 320 || raw_h < 240 {
        return;
    }
    let dims = crate::vdd::clamp_vdd_dims(raw_w, raw_h);
    with_ui_ctx_mut(|ctx| {
        if !ctx.connected || !ctx.auto_resize || ctx.shared.view_only.load(Ordering::Relaxed) {
            return;
        }
        if !force && ctx.last_sent_resize == Some(dims) {
            return;
        }
        let packet = pack_resize_ev(ctx.shared.host_now_us(), dims.0, dims.1);
        if ctx.shared.out_tx.send(OutEvent::Reliable(packet)).is_ok() {
            ctx.last_sent_resize = Some(dims);
        }
    });
}

fn toggle_grab() {
    let toggled = with_ui_ctx_mut(|ctx| {
        let pkts = ctx.mapper.on_blur(ctx.shared.host_now_us());
        if !pkts.is_empty() {
            let _ = ctx.shared.out_tx.send(OutEvent::ReliableBatch(pkts));
        }
        ctx.grab_keys = !ctx.grab_keys;
    })
    .is_some();
    if toggled {
        refresh_window_title_and_hud();
    }
}

fn toggle_auto_resize() {
    let resize_hwnd = with_ui_ctx_mut(|ctx| {
        ctx.auto_resize = !ctx.auto_resize;
        ctx.auto_resize.then_some(ctx.hwnd)
    });
    if let Some(maybe_hwnd) = resize_hwnd {
        sync_hud();
        if let Some(hwnd) = maybe_hwnd {
            send_client_resize(hwnd, true);
        }
    }
}

fn toggle_remote_ime() {
    let Some((hwnd, remote_ime, saved_himc)) = with_ui_ctx_mut(|ctx| {
        ctx.remote_ime = !ctx.remote_ime;
        (ctx.hwnd, ctx.remote_ime, ctx.saved_himc)
    }) else {
        return;
    };
    unsafe {
        if remote_ime {
            let prev = ImmAssociateContext(hwnd, HIMC::default());
            if !prev.is_invalid() {
                let _ = with_ui_ctx_mut(|ctx| ctx.saved_himc = prev);
            }
        } else if !saved_himc.is_invalid() {
            let _ = ImmAssociateContext(hwnd, saved_himc);
        }
    }
    refresh_window_title_and_hud();
}

fn position_local_ime_near_click(hwnd: HWND) {
    let Some(last_click) = with_ui_ctx(|ctx| (!ctx.remote_ime).then_some(ctx.last_click)).flatten()
    else {
        return;
    };
    unsafe {
        let himc = ImmGetContext(hwnd);
        if himc.is_invalid() {
            return;
        }
        let pt = POINT {
            x: last_click.x.max(12),
            y: (last_click.y + 18).max(24),
        };
        let cf = COMPOSITIONFORM {
            dwStyle: CFS_POINT,
            ptCurrentPos: pt,
            rcArea: RECT::default(),
        };
        let _ = ImmSetCompositionWindow(himc, &cf);
        let cand = CANDIDATEFORM {
            dwIndex: 0,
            dwStyle: CFS_CANDIDATEPOS,
            ptCurrentPos: pt,
            rcArea: RECT::default(),
        };
        let _ = ImmSetCandidateWindow(himc, &cand);
        let _ = ImmReleaseContext(hwnd, himc);
    }
}

/// Applies the latest embedded tab viewport bounds/visibility to `hwnd`.
/// Strictly drops `UI_CTX` borrow BEFORE invoking Win32 window-positioning APIs.
/// Returns `true` when the embedded window is currently visible after applying.
fn apply_embed_window_state(force_activate: bool) -> bool {
    let plan = with_ui_ctx_mut(|ctx| {
        if let Some(latest) = ctx.embed_slot.pending_bounds.lock().unwrap().take() {
            ctx.embed_bounds = Some(latest);
        }
        let owner = ctx.embed_owner?;
        let was_visible = ctx.embed_visible_applied;
        let (action, next_fs) = decide_embed_action(
            ctx.connected,
            ctx.fullscreen,
            was_visible,
            ctx.embed_bounds,
            force_activate,
        );
        ctx.fullscreen = next_fs;
        match action {
            EmbedWinAction::Hide => ctx.embed_visible_applied = false,
            EmbedWinAction::ShowAt { .. } => ctx.embed_visible_applied = true,
            EmbedWinAction::Noop => {}
        }
        ctx.shared.clip_active.store(ctx.connected && ctx.embed_visible_applied, Ordering::Release);
        Some((ctx.hwnd, owner, action, was_visible, ctx.embed_visible_applied))
    })
    .flatten();

    let Some((hwnd, owner, action, was_visible, now_visible)) = plan else {
        return false;
    };

    match action {
        EmbedWinAction::Noop => {}
        EmbedWinAction::Hide => {
            with_ui_ctx_mut(|ctx| {
                if let Some(ref mut d3d) = ctx.d3d {
                    d3d.set_resize_preview(false);
                }
            });
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            viewer_hud::sync_hud_position();
        }
        EmbedWinAction::ShowAt {
            x,
            y,
            w,
            h,
            activate,
        } => {
            let mut cur_rc = RECT::default();
            let same_rect = unsafe { GetWindowRect(hwnd, &mut cur_rc).is_ok() }
                && cur_rc.left == x
                && cur_rc.top == y
                && (cur_rc.right - cur_rc.left) == w
                && (cur_rc.bottom - cur_rc.top) == h;
            if !was_visible {
                with_ui_ctx_mut(|ctx| {
                    if let Some(ref mut d3d) = ctx.d3d {
                        d3d.set_resize_preview(false);
                    }
                });
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                }
                if same_rect {
                    let _ = redraw_d3d_for_client(w, h, true);
                }
            }
            let should_activate = activate && unsafe {
                let fg = GetForegroundWindow();
                fg == owner || fg == hwnd
            };
            let mut flags = if should_activate {
                SWP_NOZORDER | SWP_SHOWWINDOW
            } else {
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW
            };
            if same_rect {
                flags |= SWP_NOMOVE | SWP_NOSIZE;
            }
            unsafe {
                let _ = SetWindowPos(hwnd, None, x, y, w, h, flags);
                if should_activate {
                    let _ = SetForegroundWindow(hwnd);
                }
            }
            if !was_visible {
                with_ui_ctx_mut(|ctx| {
                    if let Some(ref mut d3d) = ctx.d3d {
                        d3d.set_resize_preview(false);
                    }
                });
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                }
                let _ = redraw_d3d_if_visible(hwnd);
            }
            viewer_hud::sync_hud_position();
            if !was_visible {
                if needs_host_resize(hwnd) {
                    unsafe {
                        let _ = SetTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE, 350, None);
                    }
                }
                // Only request a keyframe if the video stream actually stalled while hidden;
                // normal sessions keep decoding in the background, and an unnecessary AVC444 IDR
                // burst stalls the Relay/WAN stream on every restore.
                let _ = with_ui_ctx(|ctx| {
                    let last = ctx.shared.last_frame_us.load(Ordering::Relaxed);
                    if should_request_keyframe_on_restore(last, now_us()) {
                        let th = ctx.shared.host_now_us();
                        let _ = ctx
                            .shared
                            .out_tx
                            .send(OutEvent::Reliable(pack_request_keyframe_ev(th)));
                    }
                });
            }
        }
    }
    now_visible
}

fn toggle_fullscreen() {
    let Some((hwnd, entering, prev_style, prev_rect, is_embedded)) = with_ui_ctx_mut(|ctx| {
        let pkts = ctx.mapper.on_blur(ctx.shared.host_now_us());
        if !pkts.is_empty() {
            let _ = ctx.shared.out_tx.send(OutEvent::ReliableBatch(pkts));
        }
        (
            ctx.hwnd,
            !ctx.fullscreen,
            ctx.saved_style,
            ctx.saved_rect,
            ctx.embed_owner.is_some(),
        )
    }) else {
        return;
    };

    unsafe {
        if entering {
            let cur_style = GetWindowLongW(hwnd, GWL_STYLE);
            let mut cur_rect = RECT::default();
            let _ = GetWindowRect(hwnd, &mut cur_rect);
            let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(mon, &mut mi).as_bool() {
                let _ = with_ui_ctx_mut(|ctx| {
                    ctx.saved_style = cur_style;
                    ctx.saved_rect = cur_rect;
                    ctx.fullscreen = true;
                });
                if !is_embedded {
                    SetWindowLongW(
                        hwnd,
                        GWL_STYLE,
                        (cur_style as u32 & !(WS_OVERLAPPEDWINDOW.0)) as i32 | WS_POPUP.0 as i32,
                    );
                }
                let r = mi.rcMonitor;
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOP),
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOOWNERZORDER | SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                );
            }
        } else {
            let _ = with_ui_ctx_mut(|ctx| {
                ctx.fullscreen = false;
                if is_embedded {
                    // Force re-applying the latest tab bounds with activation
                    ctx.embed_visible_applied = false;
                }
            });
            if is_embedded {
                apply_embed_window_state(true);
            } else {
                SetWindowLongW(hwnd, GWL_STYLE, prev_style);
                let r = prev_rect;
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED,
                );
            }
        }
    }
    // Read the final client area after Win32 applies the fullscreen or tab bounds.
    unsafe {
        let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
    }
    send_client_resize(hwnd, false);
    sync_hud();
    viewer_hud::sync_hud_position();
}

/// Decides whether a low-level keyboard event should be intercepted and forwarded directly to
/// the remote host when `grab_keys` is ON and Viewer is the foreground window.
pub fn should_intercept_ll_key(vk: u16, ctrl_down: bool, alt_down: bool) -> bool {
    if ctrl_down && alt_down && (vk == b'G' as u16 || vk == b'H' as u16 || vk == 0x0D) {
        return false;
    }
    vk == VK_LWIN.0
        || vk == VK_RWIN.0
        || (vk == VK_TAB.0 && alt_down)
        || (vk == VK_ESCAPE.0 && (alt_down || ctrl_down))
        || (vk == VK_F4.0 && alt_down)
        || (vk == VK_SPACE.0 && alt_down)
        || vk == VK_SNAPSHOT.0
}

unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let handled = with_ui_ctx_mut(|ctx| {
            if !ctx.grab_keys || ctx.shared.view_only.load(Ordering::Relaxed) {
                return false;
            }
            let fg = unsafe { GetForegroundWindow() };
            if fg != ctx.hwnd {
                return false;
            }
            let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            let vk = kb.vkCode as u16;
            let msg = wparam.0 as u32;
            let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
            if !down && !up {
                return false;
            }
            let ctrl_down =
                unsafe { (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0 };
            let alt_down = unsafe { (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0 };

            if should_intercept_ll_key(vk, ctrl_down, alt_down) {
                let sc = Scan {
                    code: (kb.scanCode & 0xFF) as u16,
                    ext: (kb.flags.0 & LLKHF_EXTENDED.0) != 0
                        || vk == VK_LWIN.0
                        || vk == VK_RWIN.0
                        || vk == VK_SNAPSHOT.0,
                };
                if let Some(pkt) = ctx.mapper.on_scan_repeat(sc, down, ctx.shared.host_now_us()) {
                    let _ = ctx.shared.out_tx.send(OutEvent::Reliable(pkt));
                }
                return true;
            }
            false
        })
        .unwrap_or(false);
        if handled {
            return LRESULT(1);
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

fn handle_ime_result(hwnd: HWND, lparam: LPARAM) -> bool {
    if (lparam.0 as u32 & GCS_RESULTSTR.0) == 0 {
        return false;
    }
    let enabled = with_ui_ctx(|ctx| {
        !ctx.remote_ime && !ctx.shared.view_only.load(Ordering::Relaxed)
    })
    .unwrap_or(false);
    if !enabled {
        return false;
    }
    let committed_text = unsafe {
        let himc = ImmGetContext(hwnd);
        if himc.is_invalid() {
            return false;
        }
        let mut text = String::new();
        let bytes = ImmGetCompositionStringW(himc, GCS_RESULTSTR, None, 0);
        if bytes > 0 {
            let mut buf = vec![0u16; (bytes as usize + 1) / 2];
            let got = ImmGetCompositionStringW(
                himc,
                GCS_RESULTSTR,
                Some(buf.as_mut_ptr() as *mut _),
                (buf.len() * 2) as u32,
            );
            if got > 0 {
                let u16_len = (got as usize) / 2;
                text = String::from_utf16_lossy(&buf[..u16_len]);
            }
        }
        let _ = ImmReleaseContext(hwnd, himc);
        text
    };
    if !committed_text.is_empty() {
        let _ = with_ui_ctx_mut(|ctx| {
            let pkts = ctx.mapper.on_ime_text(&committed_text, ctx.shared.host_now_us());
            let _ = ctx.shared.out_tx.send(OutEvent::ReliableBatch(pkts));
        });
    }
    true
}

fn present_incoming_frame(ctx: &mut UiContext, hwnd: HWND) {
    let Some(pending) = ctx.shared.pending_frame.lock().unwrap().take() else {
        return;
    };
    let mut rc = RECT::default();
    let can_present = unsafe {
        IsWindowVisible(hwnd).as_bool()
            && !IsIconic(hwnd).as_bool()
            && GetClientRect(hwnd, &mut rc).is_ok()
    };
    let raw_cw = (rc.right - rc.left).max(0);
    let raw_ch = (rc.bottom - rc.top).max(0);
    let can_present = can_present && raw_cw > 0 && raw_ch > 0;
    let cw = raw_cw.max(1);
    let ch = raw_ch.max(1);
    if let Some(ref mut d3d) = ctx.d3d {
        d3d.set_present_enabled(can_present);
    }

    match pending {
        PendingFrame::Gpu { main, aux } => {
            let (fw, fh) = (main.width as usize, main.height as usize);
            ctx.video_dims = (fw, fh);
            let (vx, vy, vw, vh) = compute_video_rect(cw, ch, fw, fh);
            if let Some(ref mut d3d) = ctx.d3d {
                let res = if let Some(ref aux) = aux {
                    if aux.width == main.width && aux.height == main.height {
                        d3d.present_nv12_avc444(
                            &main.tex,
                            main.subresource,
                            &aux.tex,
                            aux.subresource,
                            main.width,
                            main.height,
                            cw as u32,
                            ch as u32,
                            vx as f32,
                            vy as f32,
                            vw as f32,
                            vh as f32,
                        )
                    } else {
                        d3d.present_nv12_420(
                            &main.tex,
                            main.subresource,
                            main.width,
                            main.height,
                            cw as u32,
                            ch as u32,
                            vx as f32,
                            vy as f32,
                            vw as f32,
                            vh as f32,
                        )
                    }
                } else {
                    d3d.present_nv12_420(
                        &main.tex,
                        main.subresource,
                        main.width,
                        main.height,
                        cw as u32,
                        ch as u32,
                        vx as f32,
                        vy as f32,
                        vw as f32,
                        vh as f32,
                    )
                };
                if let Err(e) = res {
                    eprintln!("[viewer] D3D11 DXVA present error: {e}");
                }
            }
        }
        PendingFrame::Cpu(frame) => {
            let (fw, fh) = (frame.main.width, frame.main.height);
            ctx.video_dims = (fw, fh);
            let (vx, vy, vw, vh) = compute_video_rect(cw, ch, fw, fh);

            let mut d3d_ok = false;
            if let Some(ref mut d3d) = ctx.d3d {
                let res = if let Some(ref aux) = frame.aux {
                    if aux.width == fw && aux.height == fh {
                        d3d.present_avc444(
                            &frame.main.y,
                            &frame.main.u,
                            &frame.main.v,
                            frame.main.y_stride,
                            frame.main.u_stride,
                            frame.main.v_stride,
                            &aux.y,
                            &aux.u,
                            &aux.v,
                            aux.y_stride,
                            aux.u_stride,
                            aux.v_stride,
                            fw,
                            fh,
                            cw as u32,
                            ch as u32,
                            vx as f32,
                            vy as f32,
                            vw as f32,
                            vh as f32,
                        )
                    } else {
                        d3d.present_yuv(
                            &frame.main.y,
                            &frame.main.u,
                            &frame.main.v,
                            fw,
                            fh,
                            frame.main.y_stride,
                            frame.main.u_stride,
                            frame.main.v_stride,
                            cw as u32,
                            ch as u32,
                            vx as f32,
                            vy as f32,
                            vw as f32,
                            vh as f32,
                        )
                    }
                } else {
                    d3d.present_yuv(
                        &frame.main.y,
                        &frame.main.u,
                        &frame.main.v,
                        fw,
                        fh,
                        frame.main.y_stride,
                        frame.main.u_stride,
                        frame.main.v_stride,
                        cw as u32,
                        ch as u32,
                        vx as f32,
                        vy as f32,
                        vw as f32,
                        vh as f32,
                    )
                };
                match res {
                    Ok(()) => d3d_ok = true,
                    Err(e) => {
                        eprintln!(
                            "[viewer] D3D11 present failed ({e}), falling back to GDI HALFTONE"
                        );
                        ctx.d3d = None;
                        ctx.shared.using_d3d11.store(false, Ordering::Relaxed);
                    }
                }
            }

            if !d3d_ok {
                let mut buf = ctx.gdi_frame.take().unwrap_or(GdiFrameBuf {
                    width: 0,
                    height: 0,
                    bgra: Vec::new(),
                });
                buf.width = fw;
                buf.height = fh;
                decoded_to_bgra_bt709_full(&frame, &mut buf.bgra);
                ctx.gdi_frame = Some(buf);
                if can_present {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }

            *ctx.shared.recycle_frame.lock().unwrap() = Some(frame);
        }
    }
}

fn paint_window(ctx: &mut UiContext, hwnd: HWND) {
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT::default();
        let visible = IsWindowVisible(hwnd).as_bool()
            && !IsIconic(hwnd).as_bool()
            && GetClientRect(hwnd, &mut rc).is_ok();
        let cw = rc.right - rc.left;
        let ch = rc.bottom - rc.top;
        if !visible || cw <= 0 || ch <= 0 {
            let _ = EndPaint(hwnd, &ps);
            return;
        }

        if let Some(ref mut d3d) = ctx.d3d {
            let (fw, fh) = if ctx.video_dims.0 > 0 { ctx.video_dims } else { (1920, 1080) };
            let (vx, vy, vw, vh) = compute_video_rect(cw, ch, fw, fh);
            let _ = d3d.redraw(cw as u32, ch as u32, vx as f32, vy as f32, vw as f32, vh as f32);
            let _ = EndPaint(hwnd, &ps);
            return;
        }

        let bg = CreateSolidBrush(COLORREF(0x00171412));
        if let Some(ref frame) = ctx.gdi_frame {
            let (vx, vy, vw, vh) = compute_video_rect(cw, ch, frame.width, frame.height);
            if vy > 0 {
                let top = RECT { left: 0, top: 0, right: cw, bottom: vy };
                let bot = RECT { left: 0, top: vy + vh, right: cw, bottom: ch };
                let _ = FillRect(hdc, &top, bg);
                let _ = FillRect(hdc, &bot, bg);
            }
            if vx > 0 {
                let left = RECT { left: 0, top: 0, right: vx, bottom: ch };
                let right = RECT { left: vx + vw, top: 0, right: cw, bottom: ch };
                let _ = FillRect(hdc, &left, bg);
                let _ = FillRect(hdc, &right, bg);
            }
            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = frame.width as i32;
            bmi.bmiHeader.biHeight = -(frame.height as i32);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB.0;

            let _ = SetStretchBltMode(hdc, HALFTONE);
            let _ = SetBrushOrgEx(hdc, 0, 0, None);
            let _ = StretchDIBits(
                hdc,
                vx,
                vy,
                vw,
                vh,
                0,
                0,
                frame.width as i32,
                frame.height as i32,
                Some(frame.bgra.as_ptr() as *const _),
                &bmi,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        } else {
            let _ = FillRect(hdc, &rc, bg);
        }
        let _ = DeleteObject(bg.into());
        let _ = EndPaint(hwnd, &ps);
    }
}

enum CursorAction {
    PassThrough,
    Hide,
    Set(HCURSOR),
}

fn handle_hud_command(hwnd: HWND, id: usize) {
    match id {
        IDM_HUD_TOGGLE_FULLSCREEN => toggle_fullscreen(),
        IDM_HUD_REQ_KEYFRAME => {
            let _ = with_ui_ctx(|ctx| {
                let th = ctx.shared.host_now_us();
                let _ = ctx
                    .shared
                    .out_tx
                    .send(OutEvent::Reliable(pack_request_keyframe_ev(th)));
            });
        }
        IDM_HUD_SWITCH_MONITOR => {
            let _ = with_ui_ctx(|ctx| {
                let th = ctx.shared.host_now_us();
                let _ = ctx
                    .shared
                    .out_tx
                    .send(OutEvent::Reliable(pack_switch_monitor_ev(th, -1)));
            });
        }
        IDM_HUD_CYCLE_QUALITY => {
            let _ = with_ui_ctx(|ctx| ctx.shared.out_tx.send(OutEvent::CycleQuality));
        }
        IDM_HUD_DISCONNECT => {
            let should_close = with_ui_ctx(|ctx| {
                ctx.shared.stop.store(true, Ordering::Release);
            })
            .is_some();
            if should_close {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
        }
        _ => {
            let view_only =
                with_ui_ctx(|ctx| ctx.shared.view_only.load(Ordering::Relaxed)).unwrap_or(true);
            if view_only {
                return;
            }
            match id {
                IDM_HUD_TOGGLE_REMOTE_IME => toggle_remote_ime(),
                IDM_HUD_TOGGLE_GRAB => toggle_grab(),
                IDM_HUD_TOGGLE_AUTO_RESIZE => toggle_auto_resize(),
                IDM_HUD_DETACH_RDP
                | IDM_HUD_SEND_CTRL_ALT_DEL
                | IDM_HUD_SEND_WIN_L
                | IDM_HUD_SEND_TASKMGR
                | IDM_HUD_SEND_WIN_D => {
                    let combo = match id {
                        IDM_HUD_DETACH_RDP => COMBO_DETACH_RDP,
                        IDM_HUD_SEND_CTRL_ALT_DEL => COMBO_CTRL_ALT_DEL,
                        IDM_HUD_SEND_WIN_L => COMBO_LOCK_WORKSTATION,
                        IDM_HUD_SEND_TASKMGR => COMBO_TASK_MANAGER,
                        _ => COMBO_SHOW_DESKTOP,
                    };
                    let _ = with_ui_ctx(|ctx| {
                        let th = ctx.shared.host_now_us();
                        let _ = ctx
                            .shared
                            .out_tx
                            .send(OutEvent::Reliable(pack_special_combo_ev(th, combo)));
                    });
                }
                IDM_HUD_SEND_SCREENSHOT => {
                    let _ = with_ui_ctx(|ctx| {
                        let th = ctx.shared.host_now_us();
                        let _ = ctx
                            .shared
                            .out_tx
                            .send(OutEvent::ReliableBatch(pack_screenshot_combo_evs(th)));
                    });
                }
                IDM_HUD_RELEASE_KEYS => {
                    let _ = with_ui_ctx_mut(|ctx| {
                        let pkts = ctx.mapper.on_blur(ctx.shared.host_now_us());
                        let _ = ctx.shared.out_tx.send(OutEvent::ReliableBatch(pkts));
                    });
                }
                _ => {}
            }
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_APP_FRAME => {
            let _ = with_ui_ctx_mut(|ctx| present_incoming_frame(ctx, hwnd));
            LRESULT(0)
        }
        WM_APP_CURSOR => {
            let cursor_action = with_ui_ctx_mut(|ctx| {
                let shape = ctx.shared.cursor.lock().unwrap().take()?;
                ctx.cursor_visible = shape.visible;
                if let Some(old) = ctx.custom_cursor.take() {
                    win_cursor::destroy_hcursor(old);
                }
                if shape.visible {
                    ctx.custom_cursor = win_cursor::create_hcursor(&shape);
                }
                if ctx.shared.view_only.load(Ordering::Relaxed) {
                    return Some(CursorAction::PassThrough);
                }
                if let Some(hc) = ctx.custom_cursor {
                    Some(CursorAction::Set(hc))
                } else if !ctx.cursor_visible {
                    Some(CursorAction::Hide)
                } else {
                    Some(CursorAction::PassThrough)
                }
            })
            .flatten();
            // Only apply immediately if the pointer is currently inside this canvas's client area,
            // so we never hide or override the cursor while the user is over the HUD or another window.
            let pointer_in_client = unsafe {
                let mut pt = POINT::default();
                if GetCursorPos(&mut pt).is_ok() && WindowFromPoint(pt) == hwnd {
                    let mut rc = RECT::default();
                    let _ = ScreenToClient(hwnd, &mut pt);
                    GetClientRect(hwnd, &mut rc).is_ok()
                        && pt.x >= rc.left
                        && pt.x < rc.right
                        && pt.y >= rc.top
                        && pt.y < rc.bottom
                } else {
                    false
                }
            };
            if pointer_in_client {
                match cursor_action {
                    Some(CursorAction::Set(hc)) => unsafe {
                        SetCursor(Some(hc));
                    },
                    Some(CursorAction::Hide) => unsafe {
                        SetCursor(None);
                    },
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_APP_STATUS => {
            refresh_window_title_and_hud();
            LRESULT(0)
        }
        WM_APP_OFFLINE => {
            with_ui_ctx_mut(|ctx| {
                ctx.connected = false;
                ctx.held_buttons.fill(false);
                ctx.mapper.on_blur(ctx.shared.host_now_us());
                ctx.last_sent_resize = None;
            });
            LRESULT(0)
        }
        WM_APP_CONNECTED => {
            let (is_embedded, reveal) = with_ui_ctx_mut(|ctx| {
                ctx.connected = true;
                if ctx.embed_owner.is_none() {
                    ctx.shared.clip_active.store(unsafe { GetForegroundWindow() } == hwnd, Ordering::Release);
                }
                let should_reveal = ctx.reveal_on_connect;
                ctx.reveal_on_connect = false;
                (ctx.embed_owner.is_some(), should_reveal)
            })
            .unwrap_or((false, false));
            let visible_now = if is_embedded {
                apply_embed_window_state(true)
            } else {
                if reveal {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_SHOW);
                        let _ = SetForegroundWindow(hwnd);
                    }
                }
                true
            };
            refresh_window_title_and_hud();
            viewer_hud::sync_hud_position();
            if visible_now {
                viewer_hud::reveal_hud_briefly(3000);
                send_client_resize(hwnd, true);
            }
            LRESULT(0)
        }
        WM_APP_EMBED_SYNC => {
            apply_embed_window_state(false);
            LRESULT(0)
        }
        WM_APP_CLIPBOARD_FILES => {
            viewer_hud::show_file_clipboard_status(wparam.0 != 0);
            LRESULT(0)
        }
        WM_APP_CLOSED => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_SYSCOMMAND => {
            if (wparam.0 & 0xFFF0) == SC_KEYMENU as usize {
                let suppress = with_ui_ctx(|c| {
                    c.grab_keys && !c.shared.view_only.load(Ordering::Relaxed)
                })
                .unwrap_or(false);
                if suppress {
                    return LRESULT(0);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_MOVE | WM_SHOWWINDOW => {
            viewer_hud::sync_hud_position();
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_SIZE => {
            let minimized = wparam.0 as u32 == SIZE_MINIMIZED;
            let cw = (lparam.0 & 0xFFFF) as u32;
            let ch = ((lparam.0 >> 16) & 0xFFFF) as u32;
            if minimized || cw == 0 || ch == 0 {
                with_ui_ctx_mut(|ctx| {
                    if let Some(ref mut d3d) = ctx.d3d {
                        d3d.set_resize_preview(false);
                    }
                });
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
                }
                viewer_hud::sync_hud_position();
                return LRESULT(0);
            }
            let vdd_dims = (cw >= 320 && ch >= 240).then(|| crate::vdd::clamp_vdd_dims(cw, ch));
            let (has_d3d, backbuffer_changed, request_resize) = with_ui_ctx_mut(|ctx| {
                let bb_changed = ctx
                    .d3d
                    .as_ref()
                    .is_some_and(|d3d| d3d.backbuffer_size() != (cw.max(2), ch.max(2)));
                if let Some(ref mut d3d) = ctx.d3d {
                    d3d.set_resize_preview(bb_changed);
                }
                let vdd_changed = ctx.connected
                    && ctx.auto_resize
                    && !ctx.shared.view_only.load(Ordering::Relaxed)
                    && vdd_dims.is_some_and(|dims| ctx.last_sent_resize != Some(dims));
                (ctx.d3d.is_some(), bb_changed, vdd_changed)
            })
            .unwrap_or_default();
            unsafe {
                if has_d3d {
                    if backbuffer_changed {
                        let _ = SetTimer(Some(hwnd), IDT_RESIZE_PREVIEW, 100, None);
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    } else {
                        let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                        let _ = redraw_d3d_if_visible(hwnd);
                    }
                }
                if request_resize {
                    let _ = SetTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE, 350, None);
                } else {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
                }
            }
            viewer_hud::sync_hud_position();
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_RESIZE_PREVIEW {
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
                }
                with_ui_ctx_mut(|ctx| {
                    if let Some(ref mut d3d) = ctx.d3d {
                        d3d.set_resize_preview(false);
                    }
                });
                unsafe {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                return LRESULT(0);
            }
            if wparam.0 == IDT_RESIZE_DEBOUNCE {
                unsafe {
                    let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
                }
                send_client_resize(hwnd, false);
                return LRESULT(0);
            }
            if wparam.0 == IDT_OWNER_WATCH {
                let owner_dead = with_ui_ctx(|ctx| ctx.embed_owner)
                    .flatten()
                    .is_some_and(|owner| !unsafe { IsWindow(Some(owner)).as_bool() });
                if owner_dead {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                }
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_PAINT => {
            if with_ui_ctx_mut(|ctx| paint_window(ctx, hwnd)).is_none() {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            let hit = (lparam.0 & 0xFFFF) as u32;
            if hit == HTCLIENT {
                let action = with_ui_ctx(|ctx| {
                    if ctx.shared.view_only.load(Ordering::Relaxed) {
                        return CursorAction::PassThrough;
                    }
                    if !ctx.cursor_visible {
                        return CursorAction::Hide;
                    }
                    if let Some(hc) = ctx.custom_cursor {
                        return CursorAction::Set(hc);
                    }
                    CursorAction::PassThrough
                })
                .unwrap_or(CursorAction::PassThrough);
                match action {
                    CursorAction::Hide => {
                        unsafe { SetCursor(None) };
                        return LRESULT(1);
                    }
                    CursorAction::Set(hc) => {
                        unsafe { SetCursor(Some(hc)) };
                        return LRESULT(1);
                    }
                    CursorAction::PassThrough => {}
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_MOUSEMOVE => {
            let mx = (lparam.0 & 0xFFFF) as i16 as i32;
            let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            if my <= 10 {
                let mut rc = RECT::default();
                if unsafe { GetClientRect(hwnd, &mut rc) }.is_ok() {
                    let cx = (rc.right - rc.left) / 2;
                    if (mx - cx).abs() <= 90 {
                        viewer_hud::reveal_hud_briefly(2200);
                    }
                }
            }
            let _ = with_ui_ctx(|ctx| {
                if ctx.shared.view_only.load(Ordering::Relaxed) {
                    return;
                }
                if let Some((nx, ny)) = map_client_mouse(ctx, lparam) {
                    let _ = ctx.shared.out_tx.send(OutEvent::Move(nx, ny));
                }
            });
            LRESULT(0)
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MBUTTONDOWN
        | WM_MBUTTONUP | WM_XBUTTONDOWN | WM_XBUTTONUP => {
            let (btn, down) = match msg {
                WM_LBUTTONDOWN => (0, true),
                WM_LBUTTONUP => (0, false),
                WM_RBUTTONDOWN => (1, true),
                WM_RBUTTONUP => (1, false),
                WM_MBUTTONDOWN => (2, true),
                WM_MBUTTONUP => (2, false),
                WM_XBUTTONDOWN => (if ((wparam.0 >> 16) & 0xFFFF) == 1 { 3 } else { 4 }, true),
                WM_XBUTTONUP => (if ((wparam.0 >> 16) & 0xFFFF) == 1 { 3 } else { 4 }, false),
                _ => (0, false),
            };
            let capture = with_ui_ctx_mut(|ctx| {
                if !ctx.connected || ctx.shared.view_only.load(Ordering::Relaxed) {
                    release_mouse_buttons(ctx);
                    return Some(false);
                }
                let idx = btn as usize;
                if ctx.held_buttons[idx] == down { return None; }
                let point = map_client_mouse(ctx, lparam);
                if down && point.is_none() { return None; }
                let now = ctx.shared.host_now_us();
                let button = pack_ev(EV_BUTTON, now, btn, i32::from(down));
                let event = match point {
                    Some((x, y)) => OutEvent::ReliableBatch(vec![pack_ev(EV_MOVE, now, x, y), button]),
                    None => OutEvent::Reliable(button),
                };
                if down {
                    ctx.last_click = POINT {
                        x: (lparam.0 & 0xFFFF) as i16 as i32,
                        y: ((lparam.0 >> 16) & 0xFFFF) as i16 as i32,
                    };
                }
                let sent = ctx.shared.out_tx.send(event).is_ok();
                ctx.held_buttons[idx] = down && sent;
                Some(ctx.held_buttons.contains(&true))
            }).flatten();
            unsafe {
                match capture {
                    Some(true) => { SetCapture(hwnd); }
                    Some(false) => { let _ = ReleaseCapture(); }
                    None => {}
                }
            }
            LRESULT(0)
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let (dy, dx) = if msg == WM_MOUSEWHEEL { (delta, 0) } else { (0, delta) };
            let _ = with_ui_ctx(|ctx| {
                if ctx.shared.view_only.load(Ordering::Relaxed) {
                    return;
                }
                let pkt = pack_ev(EV_WHEEL, ctx.shared.host_now_us(), dy, dx);
                let _ = ctx.shared.out_tx.send(OutEvent::Reliable(pkt));
            });
            LRESULT(0)
        }
        WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP => {
            let down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let vk = wparam.0 as u16;
            let ctrl_down =
                unsafe { (GetAsyncKeyState(VK_CONTROL.0 as i32) as u16 & 0x8000) != 0 };
            let alt_down = unsafe { (GetAsyncKeyState(VK_MENU.0 as i32) as u16 & 0x8000) != 0 };
            if down && ctrl_down && alt_down && vk == 0x0D {
                toggle_fullscreen();
                return LRESULT(0);
            }
            if down && ctrl_down && alt_down && vk == b'H' as u16 {
                viewer_hud::toggle_hud_expanded();
                return LRESULT(0);
            }
            let (view_only, skip_for_local_ime) = with_ui_ctx(|c| {
                (
                    c.shared.view_only.load(Ordering::Relaxed),
                    !c.remote_ime && vk == VK_PROCESSKEY.0,
                )
            })
            .unwrap_or((false, false));
            if view_only {
                return LRESULT(0);
            }
            if skip_for_local_ime {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }
            if down && ctrl_down && alt_down && vk == b'G' as u16 {
                toggle_grab();
                return LRESULT(0);
            }
            let sc_code = ((lparam.0 >> 16) & 0xFF) as u16;
            let sc_ext = ((lparam.0 >> 24) & 1) != 0;
            if sc_code != 0 {
                let _ = with_ui_ctx_mut(|ctx| {
                    let sc = Scan { code: sc_code, ext: sc_ext };
                    if let Some(pkt) =
                        ctx.mapper.on_scan_repeat(sc, down, ctx.shared.host_now_us())
                    {
                        let _ = ctx.shared.out_tx.send(OutEvent::Reliable(pkt));
                    }
                });
            }
            LRESULT(0)
        }
        WM_IME_STARTCOMPOSITION => {
            position_local_ime_near_click(hwnd);
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_IME_COMPOSITION => {
            position_local_ime_near_click(hwnd);
            if handle_ime_result(hwnd, lparam) {
                LRESULT(0)
            } else {
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
        WM_SETFOCUS => {
            with_ui_ctx_mut(|ctx| {
                if ctx.embed_owner.is_none() {
                    ctx.shared.clip_active.store(ctx.connected, Ordering::Release);
                }
            });
            LRESULT(0)
        }
        WM_CAPTURECHANGED | WM_CANCELMODE => {
            with_ui_ctx_mut(release_mouse_buttons);
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_KILLFOCUS => {
            with_ui_ctx_mut(|ctx| {
                release_mouse_buttons(ctx);
                if ctx.embed_owner.is_none() {
                    ctx.shared.clip_active.store(false, Ordering::Release);
                }
                let pkts = ctx.mapper.on_blur(ctx.shared.host_now_us());
                if !pkts.is_empty() {
                    let _ = ctx.shared.out_tx.send(OutEvent::ReliableBatch(pkts));
                }
            });
            unsafe { let _ = ReleaseCapture(); }
            LRESULT(0)
        }
        WM_COMMAND => {
            handle_hud_command(hwnd, wparam.0 & 0xFFFF);
            LRESULT(0)
        }
        WM_DESTROY => {
            viewer_hud::destroy_viewer_hud();
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_RESIZE_DEBOUNCE);
                let _ = KillTimer(Some(hwnd), IDT_OWNER_WATCH);
                let _ = KillTimer(Some(hwnd), IDT_RESIZE_PREVIEW);
            }
            let ctx =
                UI_CTX.with(|cell| cell.try_borrow_mut().ok().and_then(|mut slot| slot.take()));
            if let Some(mut ctx) = ctx {
                ctx.embed_slot.hwnd.store(0, Ordering::Release);
                ctx.shared.stop.store(true, Ordering::Release);
                if let Some(hook) = ctx.hook.take() {
                    unsafe {
                        let _ = UnhookWindowsHookEx(hook);
                    }
                }
                if let Some(old) = ctx.custom_cursor.take() {
                    win_cursor::destroy_hcursor(old);
                }
            }
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

struct DecodeStats {
    connected: Option<(bool, ViewerStatusEvent)>,
    recovery: crate::viewer_session::Recovery,
    last_id: u64,
    frames_total: u64,
    win_frames: u64,
    win_dec_us: u64,
    last_stat: Instant,
    last_dims: (usize, usize),
}

// AdaptiveQuality is shared via `crate::net::AdaptiveQuality`.

impl DecodeStats {
    fn new() -> Self {
        Self {
            connected: None,
            recovery: Default::default(),
            last_id: 0,
            frames_total: 0,
            win_frames: 0,
            win_dec_us: 0,
            last_stat: Instant::now(),
            last_dims: (0, 0),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_encoded_frame(
    buf: &[u8],
    decoder: &mut VideoDecoder,
    stats: &mut DecodeStats,
    shared: &Arc<SharedState>,
    ctrl_tx: &mpsc::Sender<[u8; EV]>,
    conn: &quinn::Connection,
    shim_status: &Option<ShimStatus>,
    title_prefix: &str,
    post: &impl Fn(u32),
) {
    if buf.len() < HDR {
        return;
    }
    let (id, _t_cap, _t_enc, flags, data) = unpack_flags(buf);
    if stats.frames_total > 0 && id != stats.last_id + 1 {
        stats.recovery.request(ctrl_tx, shared.host_now_us());
    }
    stats.last_id = id;
    stats.frames_total += 1;

    let is_444 = (flags & FLAG_AVC444) != 0;
    let d0 = Instant::now();

    let decoded_dims: Option<(usize, usize)> = match decoder {
        VideoDecoder::Gpu { main, aux } => {
            if is_444 {
                let Some((main_bs, aux_bs)) = unpack_avc444_payload(data) else {
                    stats.recovery.request(ctrl_tx, shared.host_now_us());
                    return;
                };
                let main_res = main.decode(main_bs);
                let aux_res = aux.decode(aux_bs);
                match (main_res, aux_res) {
                    (Ok(Some(fm)), Ok(Some(fa))) => {
                        let dims = (fm.width as usize, fm.height as usize);
                        shared.using_444.store(true, Ordering::Relaxed);
                        *shared.pending_frame.lock().unwrap() =
                            Some(PendingFrame::Gpu { main: fm, aux: Some(fa) });
                        Some(dims)
                    }
                    (Ok(Some(fm)), aux_other) => {
                        if aux_other.is_err() {
                            aux.flush();
                            stats.recovery.request(ctrl_tx, shared.host_now_us());
                        }
                        let dims = (fm.width as usize, fm.height as usize);
                        shared.using_444.store(false, Ordering::Relaxed);
                        *shared.pending_frame.lock().unwrap() =
                            Some(PendingFrame::Gpu { main: fm, aux: None });
                        Some(dims)
                    }
                    (Err(_), _) => {
                        main.flush();
                        aux.flush();
                        stats.recovery.request(ctrl_tx, shared.host_now_us());
                        None
                    }
                    (Ok(None), _) => None,
                }
            } else {
                match main.decode(data) {
                    Ok(Some(fm)) => {
                        let dims = (fm.width as usize, fm.height as usize);
                        shared.using_444.store(false, Ordering::Relaxed);
                        *shared.pending_frame.lock().unwrap() =
                            Some(PendingFrame::Gpu { main: fm, aux: None });
                        Some(dims)
                    }
                    Ok(None) => None,
                    Err(_) => {
                        main.flush();
                        stats.recovery.request(ctrl_tx, shared.host_now_us());
                        None
                    }
                }
            }
        }
        VideoDecoder::Cpu { main: dec_main, aux_worker } => {
            let mut slot = shared.recycle_frame.lock().unwrap().take().unwrap_or_default();
            let dims = if is_444 {
                let Some((main_bs, aux_bs)) = unpack_avc444_payload(data) else {
                    stats.recovery.request(ctrl_tx, shared.host_now_us());
                    *shared.recycle_frame.lock().unwrap() = Some(slot);
                    return;
                };
                let aux_slot = slot.aux.take().unwrap_or_default();
                let dispatched = aux_worker.req_tx.send((aux_bs.to_vec(), aux_slot)).is_ok();
                let main_res = dec_main.decode(main_bs);
                let aux_res = if dispatched { aux_worker.res_rx.recv().ok() } else { None };
                match (main_res, aux_res) {
                    (Ok(Some(myuv)), Some(Ok(Some(aux_planes)))) => {
                        let (w, h) = myuv.dimensions();
                        let (ys, us, vs) = myuv.strides();
                        slot.main.copy_from_decoded(
                            myuv.y(),
                            myuv.u(),
                            myuv.v(),
                            w,
                            h,
                            ys,
                            us,
                            vs,
                        );
                        slot.aux = Some(aux_planes);
                        shared.using_444.store(true, Ordering::Relaxed);
                        Some((w, h))
                    }
                    (Ok(Some(myuv)), other) => {
                        let (w, h) = myuv.dimensions();
                        let (ys, us, vs) = myuv.strides();
                        slot.main.copy_from_decoded(
                            myuv.y(),
                            myuv.u(),
                            myuv.v(),
                            w,
                            h,
                            ys,
                            us,
                            vs,
                        );
                        if let Some(Err(reclaimed)) = other {
                            slot.aux = Some(reclaimed);
                            stats.recovery.request(ctrl_tx, shared.host_now_us());
                        }
                        shared.using_444.store(false, Ordering::Relaxed);
                        Some((w, h))
                    }
                    (Err(_), other) => {
                        if let Some(Ok(Some(reclaimed)) | Err(reclaimed)) = other {
                            slot.aux = Some(reclaimed);
                        }
                        stats.recovery.request(ctrl_tx, shared.host_now_us());
                        None
                    }
                    (Ok(None), other) => {
                        if let Some(Ok(Some(reclaimed)) | Err(reclaimed)) = other {
                            slot.aux = Some(reclaimed);
                        }
                        None
                    }
                }
            } else {
                match dec_main.decode(data) {
                    Ok(Some(yuv)) => {
                        let (w, h) = yuv.dimensions();
                        let (ys, us, vs) = yuv.strides();
                        slot.main.copy_from_decoded(yuv.y(), yuv.u(), yuv.v(), w, h, ys, us, vs);
                        slot.aux = None;
                        shared.using_444.store(false, Ordering::Relaxed);
                        Some((w, h))
                    }
                    Ok(None) => None,
                    Err(_) => {
                        stats.recovery.request(ctrl_tx, shared.host_now_us());
                        None
                    }
                }
            };
            if dims.is_some() {
                *shared.pending_frame.lock().unwrap() = Some(PendingFrame::Cpu(slot));
            } else {
                *shared.recycle_frame.lock().unwrap() = Some(slot);
            }
            dims
        }
    };

    if matches!(decoder, VideoDecoder::Gpu { .. }) && stats.recovery.fallback(decoded_dims.is_some()) {
        if let (Ok(main), Ok(aux_worker)) = (Decoder::new(), AuxCpuDecoderWorker::spawn()) {
            *decoder = VideoDecoder::Cpu { main, aux_worker };
            shared.using_dxva.store(false, Ordering::Relaxed);
        }
        stats.recovery.request(ctrl_tx, shared.host_now_us());
    }
    if let Some((w, h)) = decoded_dims {
        if shared.out_tx.ready() {
            if let Some((emit, event)) = stats.connected.take() {
                emit_viewer_status(emit, &event);
            }
            post(WM_APP_CONNECTED);
        }
        let dec_us = d0.elapsed().as_micros() as u64;
        post(WM_APP_FRAME);

        stats.last_dims = (w, h);
        shared.last_frame_us.store(now_us(), Ordering::Relaxed);
        shared.frames_decoded.fetch_add(1, Ordering::Relaxed);
        stats.win_frames += 1;
        stats.win_dec_us += dec_us;
    }

    if stats.last_stat.elapsed() >= Duration::from_millis(500) {
        let fps = stats.win_frames as f64 / stats.last_stat.elapsed().as_secs_f64();
        let avg_dec_ms = if stats.win_frames > 0 {
            (stats.win_dec_us as f64 / stats.win_frames as f64) / 1000.0
        } else {
            0.0
        };
        let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
        let path = shim_status
            .as_ref()
            .map(|s| s.label())
            .unwrap_or_else(|| "直連".into());
        let ren = match (
            shared.using_d3d11.load(Ordering::Relaxed),
            shared.using_dxva.load(Ordering::Relaxed),
            shared.using_444.load(Ordering::Relaxed),
        ) {
            (true, true, true) => "DXVA 4:4:4",
            (true, true, false) => "DXVA 4:2:0",
            (true, false, true) => "D3D11 4:4:4",
            (true, false, false) => "D3D11 4:2:0",
            (false, _, true) => "GDI 4:4:4",
            (false, _, false) => "GDI 4:2:0",
        };
        let is_p2p = shim_status.as_ref().map(|s| s.is_direct()).unwrap_or(true);
        let short_path = if shim_status.is_none() {
            "直連".to_string()
        } else if is_p2p {
            "P2P".to_string()
        } else {
            "Relay".to_string()
        };
        *shared.hud_telem.lock().unwrap() = (is_p2p, short_path, rtt_ms, fps);
        *shared.title.lock().unwrap() = format!(
            "{title_prefix} — {}x{} | {:.1} fps | RTT {:.1} ms | 解碼 {:.1} ms | {} | {}",
            stats.last_dims.0, stats.last_dims.1, fps, rtt_ms, avg_dec_ms, ren, path
        );
        post(WM_APP_STATUS);
        stats.win_frames = 0;
        stats.win_dec_us = 0;
        stats.last_stat = Instant::now();
    }
}

fn show_error_dialog_if_standalone(opts: &ViewerLaunchOpts, message: &str) {
    if opts.emit_events || opts.hidden {
        return;
    }
    let title_w = to_wide("MistStream 連線失敗");
    let msg_w = to_wide(message);
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(msg_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONWARNING | MB_TOPMOST,
        );
    }
}

const RECONNECT_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 10];

fn classify_disconnect(
    conn: &quinn::Connection,
    stop: &AtomicBool,
    timed_bench: bool,
) -> (bool, String) {
    if stop.load(Ordering::Acquire) {
        return (false, "viewer_closed".to_string());
    }
    if timed_bench {
        return (false, "benchmark_complete".to_string());
    }
    match conn.close_reason() {
        Some(quinn::ConnectionError::ApplicationClosed(ref app)) => {
            let code = app.error_code.into_inner() as u32;
            let label = close_code_label(code).to_string();
            let fatal = matches!(
                code,
                ERR_NORMAL_CLOSE
                    | ERR_SESSION_REPLACED
                    | ERR_OTHER_SESSION
                    | ERR_LOCAL_TAKEOVER
                    | ERR_SERVICE_STOP
                    | ERR_AUTH_FAILED
                    | ERR_AUTH_TIMEOUT
            );
            (!fatal, label)
        }
        Some(quinn::ConnectionError::LocallyClosed) => (false, "viewer_closed".to_string()),
        Some(other) => (true, format!("{other}")),
        None => (true, "connection_lost".to_string()),
    }
}

async fn sleep_or_cancel(
    secs: u64,
    stop: &AtomicBool,
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let step = Duration::from_millis(100);
        if let Some(rx) = cmd_rx.as_mut() {
            tokio::select! {
                _ = tokio::time::sleep(step) => {}
                cmd = rx.recv() => {
                    match cmd {
                        Some(ViewerStdinCmd::CancelAuth) | Some(ViewerStdinCmd::Disconnect) => {
                            stop.store(true, Ordering::Release);
                            return false;
                        }
                        None => {
                            *cmd_rx = None;
                        }
                        Some(ViewerStdinCmd::SubmitPassword { .. } | ViewerStdinCmd::SetEmbedBounds { .. }) => {}
                    }
                }
            }
        } else {
            tokio::time::sleep(step).await;
        }
    }
    !stop.load(Ordering::Acquire)
}

async fn run_network(
    opts: ViewerLaunchOpts,
    shared: Arc<SharedState>,
    mf_mgr: Option<MfDeviceManager>,
    mut cmd_rx: Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    hwnd_raw: isize,
) -> Result<()> {
    let emit = opts.emit_events;
    let post = move |msg: u32| unsafe {
        let _ = PostMessageW(Some(HWND(hwnd_raw as *mut _)), msg, WPARAM(0), LPARAM(0));
    };

    if opts.no_punch {
        unsafe { std::env::set_var("MIST_NO_PUNCH", "1") };
    }

    let target_label = if let Some(ref lbl) = opts.label {
        if !lbl.trim().is_empty() {
            lbl.trim().to_string()
        } else if let Some(ref id) = opts.device_id {
            host_config::format_device_id(id)
        } else {
            opts.direct.clone().unwrap_or_else(|| "MistStream".into())
        }
    } else if let Some(ref id) = opts.device_id {
        host_config::format_device_id(id)
    } else {
        opts.direct.clone().unwrap_or_else(|| "MistStream".into())
    };
    let title_prefix = format!("MistStream ({target_label})");

    let mut active_reconnect_token: Option<String> = None;
    let mut ever_connected = false;
    let mut reconnect_attempt: u32 = 0;
    // Kept for the current session so every exit path can flush the CONNECTION_CLOSE
    // frame before the process ends (see `drain_endpoint_on_close`).
    let mut session_endpoint: Option<quinn::Endpoint> = None;

    'session: loop {
        if shared.stop.load(Ordering::Acquire) {
            post(WM_APP_CLOSED);
            return Ok(());
        }

        if !ever_connected {
            *shared.title.lock().unwrap() = format!("{title_prefix} — 連線中...");
            post(WM_APP_STATUS);
            emit_viewer_status(
                emit,
                &ViewerStatusEvent::Connecting {
                    target: target_label.clone(),
                },
            );
        }

        let dial_res: std::result::Result<(quinn::Connection, Option<ShimStatus>), (String, String)> =
            if let Some(ref direct) = opts.direct {
                eprintln!("[viewer] dialing host directly at {direct}");
                match direct.parse::<std::net::SocketAddr>() {
                    Err(_) => Err(("invalid_direct".into(), format!("無效的直連位址: {direct}"))),
                    Ok(addr) => match client_endpoint_for(addr).and_then(|ep| { let c = ep.connect(addr, "mist")?; Ok((ep, c)) }) {
                        Err(e) => Err(("connect_failed".into(), format!("建立直連端點失敗: {e}"))),
                        Ok((ep, connecting)) => {
                            session_endpoint = Some(ep);
                            let dial_fut = tokio::time::timeout(Duration::from_secs(12), connecting);
                            if let Some(rx) = cmd_rx.as_mut() {
                                tokio::select! {
                                    res = dial_fut => match res {
                                        Ok(Ok(c)) => Ok((c, None)),
                                        Ok(Err(e)) => Err(("connect_failed".into(), format!("直連主機失敗: {e}"))),
                                        Err(_) => Err(("connect_timeout".into(), "連線主機逾時，請確認目標電腦已開啟且網路可達".into())),
                                    },
                                    cmd = rx.recv() => match cmd {
                                        Some(ViewerStdinCmd::CancelAuth) | Some(ViewerStdinCmd::Disconnect) => {
                                            shared.stop.store(true, Ordering::Release);
                                            Err(("cancelled".into(), "已取消連線".into()))
                                        }
                                        _ => Err(("connect_failed".into(), "連線已中止".into())),
                                    }
                                }
                            } else {
                                match dial_fut.await {
                                    Ok(Ok(c)) => Ok((c, None)),
                                    Ok(Err(e)) => Err(("connect_failed".into(), format!("直連主機失敗: {e}"))),
                                    Err(_) => Err(("connect_timeout".into(), "連線主機逾時，請確認目標電腦已開啟且網路可達".into())),
                                }
                            }
                        }
                    },
                }
            } else {
                let relay_str = opts
                    .relay
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(DEFAULT_RELAY);
                match resolve_relay(relay_str).await {
                    Err(e) => Err(("invalid_relay".into(), format!("中繼伺服器 {relay_str}: {e}"))),
                    Ok(relay_addr) => {
                        if let Some(ref raw_id) = opts.device_id {
                            if let Some(id_bytes) = host_config::connect_device_id_bytes(raw_id) {
                                eprintln!(
                                    "[viewer] dialing Device ID {} via relay {relay_str}",
                                    host_config::format_device_id(raw_id)
                                );
                                match shim_viewer_v2_any(relay_addr, &id_bytes).await {
                                    Err(e) => Err(("relay_error".into(), format!("中繼連線失敗: {e}"))),
                                    Ok((la, status)) => {
                                        match shim_client_endpoint().and_then(|ep| { let c = ep.connect(la, "mist")?; Ok((ep, c)) }) {
                                            Err(e) => Err(("connect_failed".into(), format!("建立 QUIC 端點失敗: {e}"))),
                                            Ok((ep, connecting)) => {
                                                session_endpoint = Some(ep);
                                                let status_watch = status.clone();
                                                let offline_wait = async move {
                                                    let mut offline_since: Option<Instant> = None;
                                                    loop {
                                                        tokio::time::sleep(Duration::from_millis(150)).await;
                                                        if status_watch.is_host_offline() {
                                                            let t0 = *offline_since.get_or_insert_with(Instant::now);
                                                            if t0.elapsed() >= Duration::from_millis(1200) {
                                                                return;
                                                            }
                                                        } else {
                                                            offline_since = None;
                                                        }
                                                    }
                                                };
                                                let cancel_wait = async {
                                                    if let Some(rx) = cmd_rx.as_mut() {
                                                        while let Some(cmd) = rx.recv().await {
                                                            if matches!(cmd, ViewerStdinCmd::CancelAuth | ViewerStdinCmd::Disconnect) {
                                                                return true;
                                                            }
                                                        }
                                                    }
                                                    std::future::pending::<bool>().await
                                                };
                                                tokio::select! {
                                                    res = tokio::time::timeout(Duration::from_secs(15), connecting) => match res {
                                                        Ok(Ok(c)) => Ok((c, Some(status))),
                                                        Ok(Err(e)) => Err(("connect_failed".into(), format!("建立 QUIC 連線失敗: {e}"))),
                                                        Err(_) => Err(("connect_timeout".into(), "無法連上目標電腦（逾時），請確認對方已啟動 MistStream 服務且裝置 ID 正確".into())),
                                                    },
                                                    _ = offline_wait => Err((
                                                        "host_offline".into(),
                                                        format!("裝置 {} 目前離線，請確認對方電腦已開機並啟動 MistStream 服務", host_config::format_device_id(raw_id)),
                                                    )),
                                                    cancelled = cancel_wait => {
                                                        if cancelled {
                                                            shared.stop.store(true, Ordering::Release);
                                                        }
                                                        Err(("cancelled".into(), "已取消連線".into()))
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                Err((
                                    "invalid_device_id".into(),
                                    format!("裝置 ID 格式不正確，請輸入 8 位數字（收到：{raw_id}）"),
                                ))
                            }
                        } else {
                            eprintln!("[viewer] dialing legacy v1 relay {relay_str}");
                            match shim_with_status(relay_addr, b'V', None).await {
                                Ok((la, status)) => match shim_client_endpoint().and_then(|ep| { let c = ep.connect(la, "mist")?; Ok((ep, c)) }) {
                                    Ok((ep, connecting)) => {
                                        session_endpoint = Some(ep);
                                        match connecting.await {
                                            Ok(c) => Ok((c, Some(status))),
                                            Err(e) => Err(("connect_failed".into(), format!("建立 QUIC 連線失敗: {e}"))),
                                        }
                                    }
                                    Err(e) => Err(("connect_failed".into(), format!("建立 QUIC 端點失敗: {e}"))),
                                },
                                Err(e) => Err(("relay_error".into(), format!("中繼連線失敗: {e}"))),
                            }
                        }
                    }
                }
            };

        let (conn, shim_status) = match dial_res {
            Ok(pair) => pair,
            Err((code, message)) => {
                if ever_connected
                    && code != "cancelled"
                    && !shared.stop.load(Ordering::Acquire)
                    && (reconnect_attempt as usize) < RECONNECT_BACKOFF_SECS.len()
                {
                    let delay_secs = RECONNECT_BACKOFF_SECS[reconnect_attempt as usize];
                    reconnect_attempt += 1;
                    *shared.title.lock().unwrap() = format!(
                        "{title_prefix} — 重連失敗，{delay_secs} 秒後重試 ({reconnect_attempt}/{})...",
                        RECONNECT_BACKOFF_SECS.len()
                    );
                    post(WM_APP_STATUS);
                    emit_viewer_status(
                        emit,
                        &ViewerStatusEvent::Reconnecting {
                            attempt: reconnect_attempt,
                            max_attempts: RECONNECT_BACKOFF_SECS.len() as u32,
                            delay_secs,
                            reason: message,
                        },
                    );
                    if sleep_or_cancel(delay_secs, &shared.stop, &mut cmd_rx).await {
                        continue 'session;
                    }
                    emit_viewer_status(
                        emit,
                        &ViewerStatusEvent::Closed {
                            reason: "viewer_closed".into(),
                        },
                    );
                    post(WM_APP_CLOSED);
                    return Ok(());
                }
                emit_viewer_status(
                    emit,
                    &ViewerStatusEvent::Error {
                        code,
                        message: message.clone(),
                    },
                );
                show_error_dialog_if_standalone(&opts, &message);
                post(WM_APP_CLOSED);
                return Ok(());
            }
        };

        eprintln!("[viewer] QUIC connected, initial rtt {:?}", conn.rtt());

        // Interactive BI_AUTH handshake (supports reconnect_token fast-path & concurrent password/consent race)
        let do_auth = opts.device_id.is_some() || opts.use_auth;
        let connected_event;
        if do_auth {
            let client_name = opts
                .client_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(host_config::local_device_name);

            let auth_req = AuthRequest {
                client_name,
                password: opts.password.clone(),
                unlock_secret: opts.unlock_secret.clone(),
                reconnect_token: active_reconnect_token.clone(),
                interactive: cmd_rx.is_some(),
            };

            *shared.title.lock().unwrap() = format!("{title_prefix} — 驗證連線權限...");
            post(WM_APP_STATUS);

            let auth_res = host_config::perform_client_auth_interactive(
                &conn,
                &auth_req,
                cmd_rx.as_mut(),
                |ev| match ev {
                    AuthEvent::Challenge {
                        can_password,
                        can_consent,
                        host_locked,
                        timeout_secs,
                        host_name,
                    } => {
                        *shared.title.lock().unwrap() = format!(
                            "{title_prefix} — 請輸入家門密碼或等待對方允許 ({timeout_secs} 秒)..."
                        );
                        post(WM_APP_STATUS);
                        emit_viewer_status(
                            emit,
                            &ViewerStatusEvent::AuthChallenge {
                                can_password: *can_password,
                                can_consent: *can_consent,
                                host_locked: *host_locked,
                                timeout_secs: *timeout_secs,
                                host_name: host_name.clone(),
                            },
                        );
                    }
                    AuthEvent::PendingConsent { timeout_secs } => {
                        *shared.title.lock().unwrap() = format!(
                            "{title_prefix} — 等待對方按「允許」({timeout_secs} 秒)..."
                        );
                        post(WM_APP_STATUS);
                        emit_viewer_status(
                            emit,
                            &ViewerStatusEvent::WaitingConsent {
                                timeout_secs: *timeout_secs,
                            },
                        );
                    }
                    AuthEvent::PasswordRejected {
                        code,
                        message,
                        retryable,
                        lockout_secs,
                    } => {
                        emit_viewer_status(
                            emit,
                            &ViewerStatusEvent::PasswordError {
                                code: code.clone(),
                                message: message.clone(),
                                retryable: *retryable,
                                lockout_secs: *lockout_secs,
                            },
                        );
                    }
                    AuthEvent::Unlocking => {
                        *shared.title.lock().unwrap() =
                            format!("{title_prefix} — 正在安全解鎖遠端畫面...");
                        post(WM_APP_STATUS);
                        emit_viewer_status(emit, &ViewerStatusEvent::Unlocking);
                    }
                    AuthEvent::Approved { .. } | AuthEvent::Denied { .. } => {}
                },
            )
            .await;

            drop(auth_req);

            match auth_res {
                Ok(approved) => {
                    shared.view_only.store(approved.view_only, Ordering::Release);
                    if approved.reconnect_token.is_some() {
                        active_reconnect_token = approved.reconnect_token.clone();
                    }
                    ever_connected = true;
                    connected_event = ViewerStatusEvent::Connected {
                            view_only: approved.view_only,
                            host_name: approved.host_name.clone(),
                        };
                    eprintln!(
                        "[viewer] auth approved (view_only={}, host_name={})",
                        approved.view_only, approved.host_name
                    );
                }
                Err((code, message)) => {
                    eprintln!("[viewer] auth denied ({code}): {message}");
                    emit_viewer_status(
                        emit,
                        &ViewerStatusEvent::Error {
                            code,
                            message: message.clone(),
                        },
                    );
                    show_error_dialog_if_standalone(&opts, &message);
                    conn.close(ERR_AUTH_FAILED.into(), b"auth_denied");
                    drain_endpoint_on_close(session_endpoint.take()).await;
                    post(WM_APP_CLOSED);
                    return Ok(());
                }
            }
        } else {
            ever_connected = true;
            connected_event = ViewerStatusEvent::Connected {
                    view_only: false,
                    host_name: target_label.clone(),
                };
        }

        // Clock sync (12 pings)
        let mut best = (u64::MAX, 0i64);
        let mut clock_ok = true;
        for _ in 0..12 {
            let Ok((mut s, mut r)) = conn.open_bi().await else {
                clock_ok = false;
                break;
            };
            let t0 = now_us();
            let mut req = [0u8; 9];
            req[0] = BI_CLOCK_SYNC;
            req[1..9].copy_from_slice(&t0.to_le_bytes());
            if s.write_all(&req).await.is_err() || s.finish().is_err() {
                clock_ok = false;
                break;
            }
            let mut b = [0u8; 8];
            if r.read_exact(&mut b).await.is_err() {
                clock_ok = false;
                break;
            }
            let t3 = now_us();
            let th = u64::from_le_bytes(b);
            let rtt = t3 - t0;
            if rtt < best.0 {
                best = (rtt, th as i64 - (t0 + rtt / 2) as i64);
            }
        }
        if clock_ok && best.0 < u64::MAX {
            shared.host_offset_us.store(best.1, Ordering::Relaxed);
            eprintln!("[viewer] clock sync: min rtt {} us, offset {} us", best.0, best.1);
        }

        // Input/control stream for this connection only
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<[u8; EV]>(32);
        let ordered_pointer = Arc::new(AtomicBool::new(false));
        let input_task = {
            let ordered_pointer = ordered_pointer.clone();
            let c = conn.clone();
            let sh = shared.clone();
            let mut rx = shared.out_tx.begin();
            let initial_frames = sh.frames_decoded.load(Ordering::Relaxed);
            sh.reduced_quality.store(false, Ordering::Relaxed);
            tokio::spawn(async move {
                let Ok(mut s) = c.open_uni().await else { return };
                let _ = s.set_priority(10);
                if s.write_all(&[UNI_INPUT]).await.is_err() {
                    return;
                }
                let preferred = sh.preferred_quality.load(Ordering::Relaxed);
                let mut quality = AdaptiveQuality::new(preferred, initial_frames, Instant::now());
                if preferred != QUALITY_HIGH_444
                    && s.write_all(&pack_set_quality_ev(sh.host_now_us(), preferred)).await.is_err()
                {
                    return;
                }
                let mut quality_tick = tokio::time::interval(Duration::from_millis(100));
                quality_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = quality_tick.tick() => {
                            let now = Instant::now();
                            let host_q = sh.session_meta.lock().unwrap().quality;
                            quality.sync_from_host(host_q, now);
                            let frames = sh.frames_decoded.load(Ordering::Relaxed);
                            let rtt_ms = c.rtt().as_secs_f64() * 1000.0;
                            if let Some(preset) = quality.tick(now, frames, Some(rtt_ms)) {
                                if s.write_all(&pack_set_quality_ev(sh.host_now_us(), preset)).await.is_err() {
                                    break;
                                }
                            }
                            let reduced_now = quality.is_reduced();
                            if sh.reduced_quality.swap(reduced_now, Ordering::Relaxed) != reduced_now {
                                post(WM_APP_STATUS);
                            }
                        }
                        Some(pkt) = ctrl_rx.recv() => {
                            if s.write_all(&pkt).await.is_err() { break; }
                        }
                        maybe = rx.recv() => {
                            let Some(ev) = maybe else { break };
                            match ev {
                                OutEvent::Move(nx, ny) => {
                                    let pkt = pack_ev(EV_MOVE, sh.host_now_us(), nx, ny);
                                    let _ = c.send_datagram(pkt.to_vec().into());
                                }
                                OutEvent::Reliable(pkt) => {
                                    if matches!(pkt[0], EV_RESIZE | EV_SWITCH_MONITOR) {
                                        quality.display_changing(Instant::now());
                                    }
                                    if s.write_all(&pkt).await.is_err() { break; }
                                }
                                OutEvent::ReliableBatch(pkts) => {
                                    for pkt in pkts {
                                        if pkt[0] == EV_MOVE && !ordered_pointer.load(Ordering::Acquire) {
                                            // v0.7.10 and earlier only read motion from datagrams.
                                            let _ = c.send_datagram(pkt.to_vec().into());
                                        }
                                        if s.write_all(&pkt).await.is_err() { return; }
                                    }
                                }
                                OutEvent::CycleQuality => {
                                    let preset = quality.cycle(Instant::now());
                                    sh.preferred_quality.store(preset, Ordering::Relaxed);
                                    if s.write_all(&pack_set_quality_ev(sh.host_now_us(), preset)).await.is_err() {
                                        break;
                                    }
                                    sh.reduced_quality.store(false, Ordering::Relaxed);
                                    post(WM_APP_STATUS);
                                }
                            }
                        }
                    }
                }
            })
        };

        // Tell host to start streaming video
        if let Ok((mut s, mut r)) = conn.open_bi().await {
            let _ = s.write_all(&[BI_START_VIDEO]).await;
            let _ = s.finish();
            if let Ok(Ok(ack)) = tokio::time::timeout(Duration::from_millis(500), r.read_to_end(2)).await {
                ordered_pointer.store(ordered_pointer_supported(&ack), Ordering::Release);
            }
        }

        let allow_clip = opts.enable_clip;
        let clip = crate::clip::Clip::new().with_viewer_active(shared.clip_active.clone())
            .with_foreground_group(hwnd_raw, opts.embed_owner_hwnd).with_file_status(move |ready| unsafe {
            let _ = PostMessageW(
                Some(HWND(hwnd_raw as *mut _)),
                WM_APP_CLIPBOARD_FILES,
                WPARAM(usize::from(ready)),
                LPARAM(0),
            );
        });
        clip.set_paused(shared.view_only.load(Ordering::Acquire));
        let clip_bi_task = if allow_clip {
            clip.spawn_sender(conn.clone());
            let (c, clip_bi) = (conn.clone(), clip.clone());
            Some(tokio::spawn(async move {
                while let Ok((send, mut recv)) = c.accept_bi().await {
                    let clip_bi = clip_bi.clone();
                    tokio::spawn(async move {
                        let mut tag = [0u8; 1];
                        if recv.read_exact(&mut tag).await.is_ok() && tag[0] == BI_FILE_FETCH {
                            clip_bi.handle_file_fetch(send, recv).await;
                        }
                    });
                }
            }))
        } else {
            None
        };

        shared.using_dxva.store(false, Ordering::Relaxed);
        let mut decoder = if !opts.force_sw {
            if let Some(mgr) = mf_mgr.clone() {
                let try_gpu = (|| -> Result<VideoDecoder> {
                    let main = MfH264Decoder::new(mgr.clone())?;
                    let aux = MfH264Decoder::new(mgr)?;
                    Ok(VideoDecoder::Gpu { main, aux })
                })();
                match try_gpu {
                    Ok(dec) => {
                        shared.using_dxva.store(true, Ordering::Relaxed);
                        eprintln!("[viewer] decoder: Media Foundation D3D11 DXVA hardware H.264");
                        dec
                    }
                    Err(e) => {
                        eprintln!("[viewer] DXVA unavailable ({e}), falling back to OpenH264 CPU");
                        VideoDecoder::Cpu {
                            main: Decoder::new()?,
                            aux_worker: AuxCpuDecoderWorker::spawn()?,
                        }
                    }
                }
            } else {
                VideoDecoder::Cpu {
                    main: Decoder::new()?,
                    aux_worker: AuxCpuDecoderWorker::spawn()?,
                }
            }
        } else {
            eprintln!("[viewer] decoder: OpenH264 CPU (--sw)");
            VideoDecoder::Cpu {
                main: Decoder::new()?,
                aux_worker: AuxCpuDecoderWorker::spawn()?,
            }
        };

        let mut stats = DecodeStats::new();
        stats.connected = Some((emit, connected_event));
        let t_start = Instant::now();
        let deadline = if opts.seconds > 0 {
            Some(t_start + Duration::from_secs(opts.seconds))
        } else {
            None
        };
        let mut frame_buf = Vec::<u8>::with_capacity(512 * 1024);
        let receive = async {

        loop {
            if shared.stop.load(Ordering::Acquire) {
                break;
            }
            if let Some(rx) = cmd_rx.as_mut() {
                while let Ok(cmd) = rx.try_recv() {
                    if matches!(cmd, ViewerStdinCmd::Disconnect | ViewerStdinCmd::CancelAuth) {
                        shared.stop.store(true, Ordering::Release);
                    }
                }
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
            }
            let next_stream = if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                match tokio::time::timeout(rem, conn.accept_uni()).await {
                    Ok(Ok(s)) => s,
                    _ => break,
                }
            } else {
                match tokio::time::timeout(Duration::from_millis(250), conn.accept_uni()).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                }
            };

            let mut s = next_stream;
            let mut tag = [0u8; 1];
            if !matches!(tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut tag)).await, Ok(Ok(_))) {
                continue;
            }
            match tag[0] {
                UNI_CLIP => {
                    if allow_clip {
                        clip.spawn_receiver(conn.clone(), s);
                    }
                }
                UNI_CURSOR => {
                    let sh = shared.clone();
                    tokio::spawn(async move {
                        while let Ok(shape) = CursorShape::read_from(&mut s).await {
                            *sh.cursor.lock().unwrap() = Some(shape);
                            post(WM_APP_CURSOR);
                        }
                    });
                }
                UNI_SESSION_META => {
                    let sh = shared.clone();
                    let clip_m = clip.clone();
                    tokio::spawn(async move {
                        while let Ok(meta) = host_config::read_auth_msg::<SessionMeta>(&mut s).await {
                            sh.view_only.store(meta.view_only, Ordering::Release);
                            clip_m.set_paused(meta.view_only);
                            *sh.session_meta.lock().unwrap() = meta;
                            post(WM_APP_STATUS);
                        }
                    });
                }
                UNI_VIDEO => {
                    let (c_aux, clip_aux, sh_aux) = (conn.clone(), clip.clone(), shared.clone());
                    let aux_task = tokio::spawn(async move {
                        while let Ok(mut aux) = c_aux.accept_uni().await {
                            let mut t = [0u8; 1];
                            if aux.read_exact(&mut t).await.is_err() {
                                continue;
                            }
                            match t[0] {
                                UNI_CLIP if allow_clip => clip_aux.spawn_receiver(c_aux.clone(), aux),
                                UNI_CURSOR => {
                                    let sh = sh_aux.clone();
                                    tokio::spawn(async move {
                                        while let Ok(shape) = CursorShape::read_from(&mut aux).await {
                                            *sh.cursor.lock().unwrap() = Some(shape);
                                            post(WM_APP_CURSOR);
                                        }
                                    });
                                }
                                UNI_SESSION_META => {
                                    let sh = sh_aux.clone();
                                    let clip_m = clip_aux.clone();
                                    tokio::spawn(async move {
                                        while let Ok(meta) = host_config::read_auth_msg::<SessionMeta>(&mut aux).await {
                                            sh.view_only.store(meta.view_only, Ordering::Release);
                                            clip_m.set_paused(meta.view_only);
                                            *sh.session_meta.lock().unwrap() = meta;
                                            post(WM_APP_STATUS);
                                        }
                                    });
                                }
                                _ => {}
                            }
                        }
                    });

                    let mut len_hdr = [0u8; 4];
                    let mut header_bytes = 0;
                    let mut partial_since = None::<Instant>;
                    loop {
                        if shared.stop.load(Ordering::Acquire) {
                            break;
                        }
                        if let Some(rx) = cmd_rx.as_mut() {
                            while let Ok(cmd) = rx.try_recv() {
                                if matches!(cmd, ViewerStdinCmd::Disconnect | ViewerStdinCmd::CancelAuth) {
                                    shared.stop.store(true, Ordering::Release);
                                }
                            }
                            if shared.stop.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        let mut wait = Duration::from_millis(500);
                        if let Some(dl) = deadline {
                            let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                            wait = wait.min(rem);
                        }
                        // Quinn read is cancellation-safe. Keep bytes already received across ticks.
                        if partial_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                            break;
                        }
                        let read_len = tokio::time::timeout(wait, s.read(&mut len_hdr[header_bytes..])).await;
                        match read_len {
                            Ok(Ok(Some(n))) => {
                                partial_since.get_or_insert_with(Instant::now);
                                header_bytes += n;
                                if header_bytes < len_hdr.len() {
                                    continue;
                                }
                            }
                            Ok(Ok(None) | Err(_)) => break,
                            Err(_) => continue,
                        }
                        header_bytes = 0;
                        partial_since = None;
                        let plen = u32::from_le_bytes(len_hdr) as usize;
                        if plen == 0 || plen > (12 << 20) {
                            break;
                        }
                        frame_buf.resize(plen, 0);
                        if !matches!(tokio::time::timeout(Duration::from_secs(10),
                            s.read_exact(&mut frame_buf)).await, Ok(Ok(_))) {
                            break;
                        }
                        process_encoded_frame(
                            &frame_buf,
                            &mut decoder,
                            &mut stats,
                            &shared,
                            &ctrl_tx,
                            &conn,
                            &shim_status,
                            &title_prefix,
                            &post,
                        );
                    }
                    aux_task.abort();
                    break;
                }
                UNI_FRAME => {
                    let Ok(Ok(buf)) =
                        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(12 << 20)).await
                    else {
                        continue;
                    };
                    process_encoded_frame(
                        &buf,
                        &mut decoder,
                        &mut stats,
                        &shared,
                        &ctrl_tx,
                        &conn,
                        &shim_status,
                        &title_prefix,
                        &post,
                    );
                }
                _ => {}
            }
        }

        };
        crate::viewer_session::supervise(input_task, receive, &shared.frames_decoded).await;
        shared.clip_active.store(false, Ordering::Release);
        // Only a decoded frame proves the connection recovered.
        if stats.connected.is_none() {
            reconnect_attempt = 0;
        }
        shared.out_tx.end();
        post(WM_APP_OFFLINE);

        if let Some(t) = clip_bi_task {
            t.abort();
        }

        let (should_reconnect, close_reason) =
            classify_disconnect(&conn, &shared.stop, opts.seconds > 0);
        conn.close(ERR_NORMAL_CLOSE.into(), b"viewer_closed");
        drain_endpoint_on_close(session_endpoint.take()).await;

        if should_reconnect
            && ever_connected
            && (reconnect_attempt as usize) < RECONNECT_BACKOFF_SECS.len()
        {
            let delay_secs = RECONNECT_BACKOFF_SECS[reconnect_attempt as usize];
            reconnect_attempt += 1;
            eprintln!(
                "[viewer] unexpected disconnect ({close_reason}); auto-reconnecting in {delay_secs}s (attempt {reconnect_attempt}/{})",
                RECONNECT_BACKOFF_SECS.len()
            );
            *shared.title.lock().unwrap() = format!(
                "{title_prefix} — 網路中斷，{delay_secs} 秒後自動重連 ({reconnect_attempt}/{})...",
                RECONNECT_BACKOFF_SECS.len()
            );
            post(WM_APP_STATUS);
            emit_viewer_status(
                emit,
                &ViewerStatusEvent::Reconnecting {
                    attempt: reconnect_attempt,
                    max_attempts: RECONNECT_BACKOFF_SECS.len() as u32,
                    delay_secs,
                    reason: close_reason,
                },
            );
            if sleep_or_cancel(delay_secs, &shared.stop, &mut cmd_rx).await {
                continue 'session;
            }
            emit_viewer_status(
                emit,
                &ViewerStatusEvent::Closed {
                    reason: "viewer_closed".into(),
                },
            );
            post(WM_APP_CLOSED);
            return Ok(());
        }

        emit_viewer_status(
            emit,
            &ViewerStatusEvent::Closed {
                reason: close_reason,
            },
        );
        post(WM_APP_CLOSED);
        return Ok(());
    }
}

/// Launch the native Windows MistStream Viewer window with the given options.
pub fn run_viewer(opts: ViewerLaunchOpts) -> Result<()> {
    run_viewer_with_cmds(opts, None, Arc::new(SharedEmbedSlot::default()))
}

fn run_viewer_with_cmds(
    opts: ViewerLaunchOpts,
    cmd_rx: Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    embed_slot: Arc<SharedEmbedSlot>,
) -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = timeBeginPeriod(1);
    }
    keep_alive_in_background();

    let hidden = opts.hidden;
    let force_sw = opts.force_sw;
    let emit_events = opts.emit_events;
    let embed_owner = opts
        .embed_owner_hwnd
        .filter(|&h| h != 0)
        .map(|h| HWND(h as *mut _));
    let initial_embed_bounds = opts.embed_bounds;
    let start_hidden = hidden || emit_events || embed_owner.is_some();
    let reveal_on_connect = !hidden && emit_events && embed_owner.is_none();

    let out_tx = crate::viewer_session::Input::new();
    let shared = Arc::new(SharedState {
        pending_frame: Mutex::new(None),
        recycle_frame: Mutex::new(None),
        cursor: Mutex::new(None),
        title: Mutex::new("MistStream — 啟動中...".into()),
        session_meta: Mutex::new(SessionMeta::default()),
        hud_telem: Mutex::new((true, "直連".into(), 0.0, 0.0)),
        host_offset_us: AtomicI64::new(0),
        out_tx,
        frames_decoded: AtomicU64::new(0),
        last_frame_us: AtomicU64::new(0),
        preferred_quality: AtomicI32::new(QUALITY_HIGH_444),
        reduced_quality: AtomicBool::new(false),
        using_d3d11: AtomicBool::new(false),
        using_dxva: AtomicBool::new(false),
        using_444: AtomicBool::new(false),
        clip_active: Arc::new(AtomicBool::new(false)),
        view_only: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });

    unsafe {
        let hinst: HINSTANCE = GetModuleHandleW(None)?.into();
        let class_name = w!("MistStreamViewerWnd");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassExW(&wc);

        let (ex_style, style, win_x, win_y, win_w, win_h, owner_opt) =
            if let Some(owner) = embed_owner {
                let b = initial_embed_bounds.unwrap_or(EmbedBounds {
                    visible: false,
                    x: 0,
                    y: 0,
                    width: 1280,
                    height: 760,
                });
                (
                    WS_EX_TOOLWINDOW,
                    WS_POPUP | WS_CLIPCHILDREN,
                    b.x,
                    b.y,
                    (b.width as i32).max(64),
                    (b.height as i32).max(64),
                    Some(owner),
                )
            } else {
                (
                    WINDOW_EX_STYLE::default(),
                    WS_OVERLAPPEDWINDOW,
                    CW_USEDEFAULT,
                    CW_USEDEFAULT,
                    1280,
                    760,
                    None,
                )
            };

        let hwnd = CreateWindowExW(
            ex_style,
            class_name,
            w!("MistStream Viewer"),
            style,
            win_x,
            win_y,
            win_w,
            win_h,
            owner_opt,
            None,
            Some(hinst),
            None,
        )?;
        embed_slot.hwnd.store(hwnd.0 as isize, Ordering::Release);
        if embed_owner.is_some() {
            let _ = SetTimer(Some(hwnd), IDT_OWNER_WATCH, 500, None);
        }
        let _ = viewer_hud::create_viewer_hud(hwnd, hinst);

        let d3d = match D3d11Renderer::new(hwnd, win_w as u32, win_h as u32) {
            Ok(r) => {
                shared.using_d3d11.store(true, Ordering::Relaxed);
                Some(r)
            }
            Err(e) => {
                eprintln!("[viewer] D3D11 unavailable ({e}), using GDI HALFTONE fallback");
                None
            }
        };

        let mf_mgr = if !force_sw {
            d3d.as_ref().and_then(|r| match MfDeviceManager::new(r.device()) {
                Ok(m) => Some(m),
                Err(e) => {
                    eprintln!("[viewer] MfDeviceManager init failed ({e})");
                    None
                }
            })
        } else {
            None
        };

        let saved_himc = ImmAssociateContext(hwnd, HIMC::default());
        let hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), Some(hinst), 0).ok();

        UI_CTX.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(UiContext {
                hwnd,
                shared: shared.clone(),
                mapper: ClientKeyMapper::default(),
                d3d,
                video_dims: (0, 0),
                gdi_frame: None,
                custom_cursor: None,
                cursor_visible: true,
                grab_keys: true,
                auto_resize: true,
                last_sent_resize: None,
                remote_ime: true,
                saved_himc,
                held_buttons: [false; 5],
                last_click: POINT { x: 640, y: 380 },
                fullscreen: false,
                saved_style: 0,
                saved_rect: RECT::default(),
                hook,
                reveal_on_connect,
                connected: false,
                embed_owner,
                embed_bounds: initial_embed_bounds,
                embed_visible_applied: false,
                embed_slot: embed_slot.clone(),
            }));
        });

        let _ = ShowWindow(hwnd, if start_hidden { SW_HIDE } else { SW_SHOW });

        let hwnd_raw = hwnd.0 as isize;
        let shared_net = shared.clone();
        let net_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            if let Err(e) = rt.block_on(async {
                tokio::select! {
                    result = run_network(
                opts,
                shared_net.clone(),
                mf_mgr,
                cmd_rx,
                hwnd_raw,
            ) => result,
                    _ = crate::viewer_session::stopped(&shared_net.stop) => Ok(()),
                }
            }) {
                eprintln!("[viewer] network error: {e:#}");
                emit_viewer_status(
                    emit_events,
                    &ViewerStatusEvent::Error {
                        code: "network_error".into(),
                        message: format!("連線中斷: {e}"),
                    },
                );
                let _ = PostMessageW(
                    Some(HWND(hwnd_raw as *mut _)),
                    WM_APP_CLOSED,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        });

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        shared.stop.store(true, Ordering::Release);
        let _ = net_handle.join();
    }
    Ok(())
}

/// Entry point for `MistRDP --mist-viewer`: reads JSON `ViewerLaunchOpts` on stdin line 1
/// (so passwords and unlock secrets NEVER appear in CLI arguments), then streams live NDJSON
/// `ViewerStdinCmd` lines for interactive auth password retries / cancel / disconnect.
pub fn run_viewer_from_stdin() -> Result<()> {
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin);
    let mut first_line = String::new();
    reader
        .read_line(&mut first_line)
        .context("read ViewerLaunchOpts JSON from stdin")?;
    let mut opts: ViewerLaunchOpts =
        serde_json::from_str(first_line.trim()).context("parse ViewerLaunchOpts JSON")?;
    opts.emit_events = true;

    let embed_slot = Arc::new(SharedEmbedSlot::default());
    let embed_slot_stdin = embed_slot.clone();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<ViewerStdinCmd>();
    std::thread::Builder::new()
        .name("mist-viewer-stdin".into())
        .spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(cmd) = serde_json::from_str::<ViewerStdinCmd>(trimmed) {
                            if let ViewerStdinCmd::SetEmbedBounds { bounds } = cmd {
                                *embed_slot_stdin.pending_bounds.lock().unwrap() = Some(bounds);
                                let raw = embed_slot_stdin.hwnd.load(Ordering::Acquire);
                                if raw != 0 {
                                    unsafe {
                                        let _ = PostMessageW(
                                            Some(HWND(raw as *mut _)),
                                            WM_APP_EMBED_SYNC,
                                            WPARAM(0),
                                            LPARAM(0),
                                        );
                                    }
                                }
                                continue;
                            }
                            if cmd_tx.send(cmd).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        })?;

    run_viewer_with_cmds(opts, Some(cmd_rx), embed_slot)
}

/// Standalone CLI entry point for `mist_viewer.exe` (supports both v2.2 `--id 48291734` and legacy v1).
pub fn run_legacy_viewer_cli() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let has = |k: &str| a.iter().any(|x| x == k);
    let get = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned());

    let direct = get("--connect").or_else(|| get("--direct"));
    let device_id = get("--id");
    let relay = if direct.is_some() {
        None
    } else {
        Some(get("--relay").unwrap_or_else(|| DEFAULT_RELAY.into()))
    };
    let use_auth = device_id.is_some() || has("--auth");
    let opts = ViewerLaunchOpts {
        device_id,
        relay,
        direct,
        password: get("--password"),
        unlock_secret: get("--unlock-secret"),
        client_name: get("--name"),
        label: get("--label"),
        use_auth,
        enable_clip: !has("--no-clip") && std::env::var("MIST_NO_CLIP").is_err(),
        no_punch: has("--no-punch") || std::env::var("MIST_NO_PUNCH").is_ok(),
        force_sw: has("--sw") || std::env::var("MIST_SW_DEC").is_ok(),
        hidden: has("--hidden"),
        seconds: get("--seconds").and_then(|s| s.parse().ok()).unwrap_or(0),
        emit_events: has("--emit-events"),
        embed_owner_hwnd: None,
        embed_bounds: None,
    };
    run_viewer(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_quality_recovers_only_after_continuous_frames() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut quality = AdaptiveQuality::new(QUALITY_HIGH_444, 0, start);
        assert_eq!(quality.tick(at(1_500), 0, Some(15.0)), None);
        assert_eq!(quality.tick(at(1_750), 1, Some(15.0)), None);
        assert_eq!(quality.tick(at(2_100), 1, Some(15.0)), None);
        assert_eq!(quality.tick(at(2_260), 1, Some(15.0)), Some(QUALITY_LOW_BW));
        assert_eq!(quality.tick(at(2_900), 2, Some(15.0)), None);
        // Gap >= 600ms resets stability timer
        assert_eq!(quality.tick(at(3_600), 2, Some(15.0)), None);
        for n in 0..32 {
            assert_eq!(quality.tick(at(3_700 + n * 250), 3 + n, Some(15.0)), None);
        }
        // Steps up smoothly: LOW_BW -> BALANCED after 8s continuous flow
        assert_eq!(quality.tick(at(11_700), 35, Some(15.0)), Some(QUALITY_BALANCED));
        // Inside display-change grace (1200ms), stall is ignored
        assert_eq!(quality.tick(at(12_800), 35, Some(15.0)), None);
    }

    #[test]
    fn adaptive_quality_respects_display_changes_and_manual_selection() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut quality = AdaptiveQuality::new(QUALITY_HIGH_444, 0, start);
        quality.tick(at(250), 1, Some(15.0));
        quality.display_changing(at(300));
        assert_eq!(quality.tick(at(1_400), 1, Some(15.0)), None);
        assert_eq!(quality.tick(at(2_050), 1, Some(15.0)), Some(QUALITY_LOW_BW));
        assert_eq!(quality.cycle(at(2_100)), QUALITY_BALANCED);
        assert!(!quality.is_reduced());
        assert_eq!(quality.cycle(at(2_200)), QUALITY_LOW_BW);
        assert_eq!(quality.tick(at(20_000), 1, Some(15.0)), None);
    }

    #[test]
    fn ui_ctx_reentrant_access_never_panics_when_already_borrowed() {
        UI_CTX.with(|cell| {
            let _guard = cell.borrow_mut();
            assert!(with_ui_ctx(|_| ()).is_none());
            assert!(with_ui_ctx_mut(|_| ()).is_none());
            sync_hud();
            refresh_window_title_and_hud();
            toggle_grab();
            toggle_auto_resize();
            toggle_remote_ime();
            toggle_fullscreen();
            handle_hud_command(HWND::default(), IDM_HUD_TOGGLE_FULLSCREEN);
            assert!(!apply_embed_window_state(false));
        });
    }

    #[test]
    fn restore_keyframe_requested_only_when_stream_stalled() {
        assert!(should_request_keyframe_on_restore(0, 100_000));
        assert!(!should_request_keyframe_on_restore(1_000_000, 1_250_000));
        assert!(!should_request_keyframe_on_restore(1_000_000, 2_999_999));
        assert!(should_request_keyframe_on_restore(1_000_000, 3_000_000));
    }

    #[test]
    fn embed_window_state_machine_handles_lifecycle_and_fullscreen() {
        let vis = Some(EmbedBounds {
            visible: true,
            x: 100,
            y: 144,
            width: 1272,
            height: 772,
        });
        let hid = Some(EmbedBounds {
            visible: false,
            x: 100,
            y: 144,
            width: 1272,
            height: 772,
        });
        let tiny = Some(EmbedBounds {
            visible: true,
            x: 0,
            y: 0,
            width: 32,
            height: 32,
        });

        // Stay hidden before connected
        assert_eq!(decide_embed_action(false, false, false, vis, true), (EmbedWinAction::Noop, false));
        // Show + activate on initial reveal
        assert_eq!(
            decide_embed_action(true, false, false, vis, false),
            (
                EmbedWinAction::ShowAt { x: 100, y: 144, w: 1272, h: 772, activate: true },
                false
            )
        );
        // Window drag while already visible does NOT steal activation
        assert_eq!(
            decide_embed_action(true, false, true, vis, false),
            (
                EmbedWinAction::ShowAt { x: 100, y: 144, w: 1272, h: 772, activate: false },
                false
            )
        );
        // Switching tab / opening modal hides window
        assert_eq!(decide_embed_action(true, false, true, hid, false), (EmbedWinAction::Hide, false));
        // Tiny bounds also hide window cleanly
        assert_eq!(decide_embed_action(true, false, true, tiny, false), (EmbedWinAction::Hide, false));
        // Fullscreen stays fullscreen while tab stays visible, exits fullscreen & hides when suppressed
        assert_eq!(decide_embed_action(true, true, true, vis, false), (EmbedWinAction::Noop, true));
        assert_eq!(decide_embed_action(true, true, true, hid, false), (EmbedWinAction::Hide, false));
    }
}
