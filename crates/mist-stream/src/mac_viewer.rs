//! MistStream Native macOS Interactive Viewer (v0.5.0):
//! VideoToolbox hardware H.264 (with OpenH264 software fallback) + minifb interactive window
//! + v2.2 8-digit Device ID routing + interactive BI_AUTH + Auto-Reconnect + View-Only mode
//! + UNI_CURSOR software-blended ARGB cursor + UNI_SESSION_META + collapsible top hover HUD
//! + multi-monitor switch + dynamic quality preset + borderless fullscreen + Retina HiDPI resize
//! + hotkeys (Ctrl+Option+Del/L/R/M/Q/K/Enter/H) + clipboard sync.

#![cfg(target_os = "macos")]

use crate::cursor_proto::{self, CursorShape, MacHudAction, MacHudSpec};
use crate::host_config::{
    self, AuthEvent, AuthRequest, DEFAULT_RELAY, SessionMeta, ViewerLaunchOpts, ViewerStatusEvent,
    ViewerStdinCmd, emit_viewer_status,
};
use crate::keymap::{ClientKeyMapper, Scan};
use crate::mac_viewport;
use crate::net::*;
use crate::vtdec::VtDecoder;
use anyhow::{Context, Result};
use minifb::{Key, KeyRepeat, ScaleMode, Window, WindowOptions};
use objc2_app_kit::{NSEvent, NSView, NSWindowCollectionBehavior, NSWindowStyleMask};
use openh264::decoder::Decoder;
use openh264::formats::YUVSource;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::collections::BTreeSet;
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

fn toggle_fullscreen(win: &Window) {
    let Ok(handle) = win.window_handle() else { return };
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else { return };
    // The MTKView is borrowed from the live minifb window on the main thread.
    let view = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
    if let Some(window) = view.window() {
        let mut behavior = window.collectionBehavior();
        behavior.remove(NSWindowCollectionBehavior::FullScreenAuxiliary);
        behavior.insert(NSWindowCollectionBehavior::FullScreenPrimary);
        window.setCollectionBehavior(behavior);
        window.toggleFullScreen(None);
    }
}

struct WindowSample {
    point: (f32, f32),
    size: (f32, f32),
    backing_size: (u32, u32),
    active: bool,
    fullscreen: bool,
}

fn sample_window(win: &Window) -> Option<WindowSample> {
    let handle = win.window_handle().ok()?;
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return None;
    };
    // minifb exposes its MTKView as the AppKit handle. The view stays alive
    // while the handle borrows the window, on the AppKit main thread.
    let view = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
    let window = view.window()?;
    let bounds = view.bounds();
    let pointer = view.convertPoint_fromView(window.mouseLocationOutsideOfEventStream(), None);
    let y = pointer.y - bounds.origin.y;
    let y = if view.isFlipped() {
        y
    } else {
        bounds.size.height - y
    };
    let backing = view.convertSizeToBacking(bounds.size);
    Some(WindowSample {
        point: ((pointer.x - bounds.origin.x) as f32, y as f32),
        size: (bounds.size.width as f32, bounds.size.height as f32),
        backing_size: (backing.width.round() as u32, backing.height.round() as u32),
        active: window.isKeyWindow(),
        fullscreen: window.styleMask().contains(NSWindowStyleMask::FullScreen),
    })
}

struct FrameSlot {
    width: usize,
    height: usize,
    pixels: Vec<u32>,
}

enum OutEvent {
    Move(i32, i32),
    Reliable([u8; EV]),
    ReliableBatch(Vec<[u8; EV]>),
}

struct SharedState {
    latest_frame: Mutex<Option<FrameSlot>>,
    recycle_pixels: Mutex<Vec<u32>>,
    cursor_shape: Mutex<Option<CursorShape>>,
    session_meta: Mutex<SessionMeta>,
    quality: Mutex<AdaptiveQuality>,
    hud_status: Mutex<String>,
    is_p2p: AtomicBool,
    title: Mutex<String>,
    title_dirty: AtomicBool,
    host_offset_us: AtomicI64,
    out_tx: crate::viewer_session::Input<OutEvent>,
    frames_decoded: AtomicU64,
    authenticated: AtomicBool,
    connected: AtomicBool,
    clip_active: Arc<AtomicBool>,
    view_only: AtomicBool,
    stop: AtomicBool,
}

impl SharedState {
    fn host_now_us(&self) -> u64 {
        let off = self.host_offset_us.load(Ordering::Relaxed);
        (now_us() as i64 + off) as u64
    }

    fn set_title(&self, t: String) {
        *self.title.lock().unwrap() = t;
        self.title_dirty.store(true, Ordering::Release);
    }

    fn send_mouse_button(&self, button: i32, down: bool, point: Option<(i32, i32)>) {
        let now = self.host_now_us();
        let event = pack_ev(EV_BUTTON, now, button, i32::from(down));
        let message = match point {
            Some((x, y)) => OutEvent::ReliableBatch(vec![pack_ev(EV_MOVE, now, x, y), event]),
            None => OutEvent::Reliable(event),
        };
        let _ = self.out_tx.send(message);
    }
}

/// Map `minifb::Key` to Windows Set-1 scancode with macOS-friendly modifier remap
/// (Cmd -> Ctrl, Option -> Alt, Ctrl -> Win).
fn minifb_key_to_scan(k: Key) -> Option<Scan> {
    const fn s(code: u16) -> Option<Scan> {
        Some(Scan { code, ext: false })
    }
    const fn e(code: u16) -> Option<Scan> {
        Some(Scan { code, ext: true })
    }
    match k {
        Key::Escape => s(0x01),
        Key::Key1 => s(0x02),
        Key::Key2 => s(0x03),
        Key::Key3 => s(0x04),
        Key::Key4 => s(0x05),
        Key::Key5 => s(0x06),
        Key::Key6 => s(0x07),
        Key::Key7 => s(0x08),
        Key::Key8 => s(0x09),
        Key::Key9 => s(0x0A),
        Key::Key0 => s(0x0B),
        Key::Minus => s(0x0C),
        Key::Equal => s(0x0D),
        Key::Backspace => s(0x0E),
        Key::Tab => s(0x0F),
        Key::Q => s(0x10),
        Key::W => s(0x11),
        Key::E => s(0x12),
        Key::R => s(0x13),
        Key::T => s(0x14),
        Key::Y => s(0x15),
        Key::U => s(0x16),
        Key::I => s(0x17),
        Key::O => s(0x18),
        Key::P => s(0x19),
        Key::LeftBracket => s(0x1A),
        Key::RightBracket => s(0x1B),
        Key::Enter | Key::NumPadEnter => s(0x1C),
        Key::A => s(0x1E),
        Key::S => s(0x1F),
        Key::D => s(0x20),
        Key::F => s(0x21),
        Key::G => s(0x22),
        Key::H => s(0x23),
        Key::J => s(0x24),
        Key::K => s(0x25),
        Key::L => s(0x26),
        Key::Semicolon => s(0x27),
        Key::Apostrophe => s(0x28),
        Key::Backquote => s(0x29),
        Key::LeftShift => s(0x2A),
        Key::Backslash => s(0x2B),
        Key::Z => s(0x2C),
        Key::X => s(0x2D),
        Key::C => s(0x2E),
        Key::V => s(0x2F),
        Key::B => s(0x30),
        Key::N => s(0x31),
        Key::M => s(0x32),
        Key::Comma => s(0x33),
        Key::Period => s(0x34),
        Key::Slash => s(0x35),
        Key::RightShift => s(0x36),
        Key::Space => s(0x39),
        Key::CapsLock => s(0x3A),
        Key::F1 => s(0x3B),
        Key::F2 => s(0x3C),
        Key::F3 => s(0x3D),
        Key::F4 => s(0x3E),
        Key::F5 => s(0x3F),
        Key::F6 => s(0x40),
        Key::F7 => s(0x41),
        Key::F8 => s(0x42),
        Key::F9 => s(0x43),
        Key::F10 => s(0x44),
        Key::F11 => s(0x57),
        Key::F12 => s(0x58),
        Key::Home => e(0x47),
        Key::Up => e(0x48),
        Key::PageUp => e(0x49),
        Key::Left => e(0x4B),
        Key::Right => e(0x4D),
        Key::End => e(0x4F),
        Key::Down => e(0x50),
        Key::PageDown => e(0x51),
        Key::Insert => e(0x52),
        Key::Delete => e(0x53),
        // macOS modifier ergonomics: Cmd -> Ctrl, Option -> Alt, Ctrl -> Win
        Key::LeftSuper => s(0x1D),
        Key::RightSuper => e(0x1D),
        Key::LeftAlt => s(0x38),
        Key::RightAlt => e(0x38),
        Key::LeftCtrl => e(0x5B),
        Key::RightCtrl => e(0x5C),
        _ => None,
    }
}

fn yuv420_to_argb_bt709_full(
    y_plane: &[u8],
    u_plane: &[u8],
    v_plane: &[u8],
    w: usize,
    h: usize,
    ys: usize,
    us: usize,
    vs: usize,
    out: &mut Vec<u32>,
) {
    out.resize(w * h, 0);
    #[inline(always)]
    fn clamp_u8(v: i32) -> u32 {
        if v < 0 {
            0
        } else if v > 255 {
            255
        } else {
            v as u32
        }
    }
    for row in 0..h {
        let y_row = &y_plane[row * ys..row * ys + w];
        let uv_row = row >> 1;
        let u_row = &u_plane[uv_row * us..];
        let v_row = &v_plane[uv_row * vs..];
        let dst = &mut out[row * w..(row + 1) * w];
        for col in 0..w {
            let y = (y_row[col] as i32) << 8;
            let cx = col >> 1;
            let u = (u_row[cx] as i32) - 128;
            let v = (v_row[cx] as i32) - 128;
            let r = clamp_u8((y + 403 * v + 128) >> 8);
            let g = clamp_u8((y - 48 * u - 120 * v + 128) >> 8);
            let b = clamp_u8((y + 475 * u + 128) >> 8);
            dst[col] = (r << 16) | (g << 8) | b;
        }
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
fn decode_and_publish(
    buf: &[u8],
    vt: &mut Option<VtDecoder>,
    sw: &mut Decoder,
    stats: &mut DecodeStats,
    shared: &Arc<SharedState>,
    ctrl_tx: &mpsc::Sender<[u8; EV]>,
    conn: &quinn::Connection,
    shim_status: &Option<ShimStatus>,
    title_prefix: &str,
) {
    if buf.len() < HDR {
        return;
    }
    let (id, _t_cap, _t_enc, flags, raw_data) = unpack_flags(buf);
    if stats.frames_total > 0 && id != stats.last_id + 1 {
        stats.recovery.request(ctrl_tx, shared.host_now_us());
    }
    stats.last_id = id;
    stats.frames_total += 1;

    let main_bs = if (flags & FLAG_AVC444) != 0 {
        let Some((m, _a)) = unpack_avc444_payload(raw_data) else {
            stats.recovery.request(ctrl_tx, shared.host_now_us());
            return;
        };
        m
    } else {
        raw_data
    };

    let d0 = Instant::now();
    let mut pixels = shared
        .recycle_pixels
        .lock()
        .unwrap()
        .drain(..)
        .collect::<Vec<u32>>();
    let mut decoded_dims: Option<(usize, usize)> = None;

    if let Some(vt_dec) = vt.as_mut() {
        match vt_dec.decode(main_bs) {
            Ok(true) => {
                if let Some((w, h)) = vt_dec.copy_bgra(&mut pixels) {
                    decoded_dims = Some((w, h));
                }
            }
            Ok(false) => {}
            Err(e) => {
                eprintln!("[mac-viewer] VideoToolbox error ({e}), requesting keyframe");
                stats.recovery.request(ctrl_tx, shared.host_now_us());
            }
        }
    } else {
        match sw.decode(main_bs) {
            Ok(Some(yuv)) => {
                let (w, h) = yuv.dimensions();
                let (ys, us, vs) = yuv.strides();
                yuv420_to_argb_bt709_full(yuv.y(), yuv.u(), yuv.v(), w, h, ys, us, vs, &mut pixels);
                decoded_dims = Some((w, h));
            }
            Ok(None) => {}
            Err(_) => {
                stats.recovery.request(ctrl_tx, shared.host_now_us());
            }
        }
    }

    if vt.is_some() && stats.recovery.fallback(decoded_dims.is_some()) {
        *vt = None;
        stats.recovery.request(ctrl_tx, shared.host_now_us());
    }
    if let Some((w, h)) = decoded_dims {
        if shared.out_tx.ready() {
            if let Some((emit, event)) = stats.connected.take() {
                emit_viewer_status(emit, &event);
            }
            shared.connected.store(true, Ordering::Release);
        }
        let dec_us = d0.elapsed().as_micros() as u64;
        let old = shared
            .latest_frame
            .lock()
            .unwrap()
            .replace(FrameSlot {
                width: w,
                height: h,
                pixels,
            });
        if let Some(old_slot) = old {
            *shared.recycle_pixels.lock().unwrap() = old_slot.pixels;
        }
        stats.last_dims = (w, h);
        shared.frames_decoded.fetch_add(1, Ordering::Relaxed);
        stats.win_frames += 1;
        stats.win_dec_us += dec_us;
    } else {
        *shared.recycle_pixels.lock().unwrap() = pixels;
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
        let is_p2p = shim_status
            .as_ref()
            .map(|s| s.is_direct())
            .unwrap_or(true);
        shared.is_p2p.store(is_p2p, Ordering::Relaxed);
        let dec_lbl = if vt.is_some() {
            "VideoToolbox"
        } else {
            "OpenH264"
        };
        let view_only = shared.view_only.load(Ordering::Relaxed);
        let vo_suffix = if view_only { " | [僅觀看]" } else { "" };
        shared.set_title(format!(
            "{title_prefix} — {}x{} | {:.1} fps | RTT {:.1} ms | 解碼 {:.1} ms | {} | {}{}",
            stats.last_dims.0,
            stats.last_dims.1,
            fps,
            rtt_ms,
            avg_dec_ms,
            dec_lbl,
            path,
            vo_suffix
        ));
        let path_ascii = if is_p2p { "P2P" } else { "RELAY" };
        let vo_ascii = if view_only { " [VO]" } else { "" };
        *shared.hud_status.lock().unwrap() = format!(
            "{path_ascii} {:.0}MS {:.0}FPS{vo_ascii}",
            rtt_ms, fps
        );
        stats.win_frames = 0;
        stats.win_dec_us = 0;
        stats.last_stat = Instant::now();
    }
}

fn spawn_cursor_receiver(mut s: quinn::RecvStream, shared: Arc<SharedState>) {
    tokio::spawn(async move {
        while let Ok(shape) = CursorShape::read_from(&mut s).await {
            *shared.cursor_shape.lock().unwrap() = Some(shape);
        }
    });
}

fn spawn_session_meta_receiver(
    mut s: quinn::RecvStream,
    shared: Arc<SharedState>,
    clip: crate::clip::Clip,
) {
    tokio::spawn(async move {
        while let Ok(meta) = host_config::read_auth_msg::<SessionMeta>(&mut s).await {
            shared.view_only.store(meta.view_only, Ordering::Release);
            clip.set_paused(meta.view_only);
            shared.quality.lock().unwrap().sync_from_host(meta.quality, Instant::now());
            *shared.session_meta.lock().unwrap() = meta;
            shared.title_dirty.store(true, Ordering::Release);
        }
    });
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
    mut cmd_rx: Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
) -> Result<()> {
    let emit = opts.emit_events;
    if opts.no_punch {
        unsafe { std::env::set_var("MIST_NO_PUNCH", "1") };
    }

    let target_label = opts
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| opts.device_id.as_deref().map(host_config::format_device_id))
        .or_else(|| opts.direct.clone())
        .unwrap_or_else(|| "MistStream".into());
    let title_prefix = format!("MistStream ({target_label})");

    let mut active_reconnect_token: Option<String> = None;
    let mut ever_connected = false;
    let mut reconnect_attempt: u32 = 0;
    // Kept for the current session so every exit path can flush the CONNECTION_CLOSE
    // frame before the process ends (see `drain_endpoint_on_close`).
    let mut session_endpoint: Option<quinn::Endpoint> = None;

    'session: loop {
        if shared.stop.load(Ordering::Acquire) {
            return Ok(());
        }

        if !ever_connected {
            shared.set_title(format!("{title_prefix} — 連線中..."));
            emit_viewer_status(
                emit,
                &ViewerStatusEvent::Connecting {
                    target: target_label.clone(),
                },
            );
        }

        let dial_res: std::result::Result<(quinn::Connection, Option<ShimStatus>), (String, String)> =
            if let Some(ref direct) = opts.direct {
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
                    shared.set_title(format!(
                        "{title_prefix} — 重連失敗，{delay_secs} 秒後重試 ({reconnect_attempt}/{})...",
                        RECONNECT_BACKOFF_SECS.len()
                    ));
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
                    shared.stop.store(true, Ordering::Release);
                    return Ok(());
                }
                emit_viewer_status(emit, &ViewerStatusEvent::Error { code, message });
                shared.stop.store(true, Ordering::Release);
                return Ok(());
            }
        };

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

            shared.set_title(format!("{title_prefix} — 驗證連線權限..."));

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
                        shared.set_title(format!(
                            "{title_prefix} — 請輸入家門密碼或等待對方允許 ({timeout_secs} 秒)..."
                        ));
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
                        shared.set_title(format!(
                            "{title_prefix} — 等待對方按「允許」({timeout_secs} 秒)..."
                        ));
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
                        shared.set_title(format!("{title_prefix} — 正在安全解鎖遠端畫面..."));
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
                }
                Err((code, message)) => {
                    emit_viewer_status(emit, &ViewerStatusEvent::Error { code, message });
                    conn.close(ERR_AUTH_FAILED.into(), b"auth_denied");
                    drain_endpoint_on_close(session_endpoint.take()).await;
                    shared.stop.store(true, Ordering::Release);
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

        // Clock sync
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
        }

        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<[u8; EV]>(32);
        shared.authenticated.store(true, Ordering::Release);
        let ordered_pointer = Arc::new(AtomicBool::new(false));
        let input_task = {
            let ordered_pointer = ordered_pointer.clone();
            let c = conn.clone();
            let sh = shared.clone();
            let mut rx = shared.out_tx.begin();
            tokio::spawn(async move {
                let Ok(mut s) = c.open_uni().await else { return };
                let _ = s.set_priority(10);
                if s.write_all(&[UNI_INPUT]).await.is_err() {
                    return;
                }
                loop {
                    tokio::select! {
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
                            }
                        }
                    }
                }
            })
        };

        if let Ok((mut s, mut r)) = conn.open_bi().await {
            let _ = s.write_all(&[BI_START_VIDEO]).await;
            let _ = s.finish();
            if let Ok(Ok(ack)) = tokio::time::timeout(Duration::from_millis(500), r.read_to_end(2)).await {
                ordered_pointer.store(ordered_pointer_supported(&ack), Ordering::Release);
            }
        }

        let enable_clip = opts.enable_clip;
        let clip = crate::clip::Clip::new().with_viewer_active(shared.clip_active.clone());
        clip.set_paused(shared.view_only.load(Ordering::Acquire));
        let clip_bi_task = if enable_clip {
            clip.spawn_sender(conn.clone());
            let (c, clip_bi, sh_bi) = (conn.clone(), clip.clone(), shared.clone());
            Some(tokio::spawn(async move {
                while let Ok((send, mut recv)) = c.accept_bi().await {
                    let clip_bi = clip_bi.clone();
                    let sh_bi = sh_bi.clone();
                    tokio::spawn(async move {
                        let mut tag = [0u8; 1];
                        if recv.read_exact(&mut tag).await.is_ok()
                            && tag[0] == BI_FILE_FETCH
                            && !sh_bi.view_only.load(Ordering::Relaxed)
                        {
                            clip_bi.handle_file_fetch(send, recv).await;
                        }
                    });
                }
            }))
        } else {
            None
        };

        let mut vt = if opts.force_sw {
            None
        } else {
            Some(VtDecoder::new(true))
        };
        let mut sw = Decoder::new()?;
        let mut stats = DecodeStats::new();
        stats.connected = Some((emit, connected_event));
        let deadline = if opts.seconds > 0 {
            Some(Instant::now() + Duration::from_secs(opts.seconds))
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
                UNI_CLIP if enable_clip => {
                    clip.spawn_receiver(conn.clone(), s);
                }
                UNI_CURSOR => {
                    spawn_cursor_receiver(s, shared.clone());
                }
                UNI_SESSION_META => {
                    spawn_session_meta_receiver(s, shared.clone(), clip.clone());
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
                                UNI_CLIP if enable_clip => {
                                    clip_aux.spawn_receiver(c_aux.clone(), aux);
                                }
                                UNI_CURSOR => {
                                    spawn_cursor_receiver(aux, sh_aux.clone());
                                }
                                UNI_SESSION_META => {
                                    spawn_session_meta_receiver(aux, sh_aux.clone(), clip_aux.clone());
                                }
                                _ => {}
                            }
                        }
                    });
                    {
                        let frames0 = shared.frames_decoded.load(Ordering::Relaxed);
                        *shared.quality.lock().unwrap() =
                            AdaptiveQuality::new(QUALITY_HIGH_444, frames0, Instant::now());
                    }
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
                        if partial_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                            break;
                        }
                        let read_len = if let Some(dl) = deadline {
                            let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                            tokio::time::timeout(rem.min(Duration::from_millis(120)), s.read(&mut len_hdr[header_bytes..])).await
                        } else {
                            tokio::time::timeout(Duration::from_millis(120), s.read(&mut len_hdr[header_bytes..]))
                                .await
                        };
                        match read_len {
                            Ok(Ok(Some(n))) => {
                                partial_since.get_or_insert_with(Instant::now);
                                header_bytes += n;
                                if header_bytes < len_hdr.len() { continue; }
                                header_bytes = 0;
                            }
                            Ok(Ok(None) | Err(_)) => break,
                            Err(_) => {
                                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                                    break;
                                }
                                let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
                                let frames = shared.frames_decoded.load(Ordering::Relaxed);
                                if let Some(target_q) = shared.quality.lock().unwrap().tick(
                                    Instant::now(),
                                    frames,
                                    Some(rtt_ms),
                                ) {
                                    let _ = ctrl_tx.try_send(pack_set_quality_ev(
                                        shared.host_now_us(),
                                        target_q,
                                    ));
                                }
                                continue;
                            }
                        }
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
                        decode_and_publish(
                            &frame_buf,
                            &mut vt,
                            &mut sw,
                            &mut stats,
                            &shared,
                            &ctrl_tx,
                            &conn,
                            &shim_status,
                            &title_prefix,
                        );
                        let rtt_ms = conn.rtt().as_secs_f64() * 1000.0;
                        let frames = shared.frames_decoded.load(Ordering::Relaxed);
                        if let Some(target_q) = shared.quality.lock().unwrap().tick(
                            Instant::now(),
                            frames,
                            Some(rtt_ms),
                        ) {
                            let _ = ctrl_tx.try_send(pack_set_quality_ev(
                                shared.host_now_us(),
                                target_q,
                            ));
                        }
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
                    decode_and_publish(
                        &buf,
                        &mut vt,
                        &mut sw,
                        &mut stats,
                        &shared,
                        &ctrl_tx,
                        &conn,
                        &shim_status,
                        &title_prefix,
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
        shared.connected.store(false, Ordering::Release);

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
            shared.set_title(format!(
                "{title_prefix} — 網路中斷，{delay_secs} 秒後自動重連 ({reconnect_attempt}/{})...",
                RECONNECT_BACKOFF_SECS.len()
            ));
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
            shared.stop.store(true, Ordering::Release);
            return Ok(());
        }

        emit_viewer_status(
            emit,
            &ViewerStatusEvent::Closed {
                reason: close_reason,
            },
        );
        shared.stop.store(true, Ordering::Release);
        return Ok(());
    }
}

fn create_mac_window(title: &str, w: usize, h: usize) -> Result<Window> {
    let mut win_opts = WindowOptions::default();
    win_opts.resize = true;
    win_opts.scale_mode = ScaleMode::AspectRatioStretch;
    let mut win = Window::new(title, w.max(640), h.max(480), win_opts)?;
    win.set_target_fps(120);
    Ok(win)
}

fn quality_short_label(preset: i32) -> &'static str {
    match preset {
        QUALITY_HIGH_444 => "4:4:4",
        QUALITY_BALANCED => "BAL",
        QUALITY_LOW_BW => "LOW",
        _ => "BAL",
    }
}

/// Launch the interactive macOS MistStream viewer window (must run on the main thread).
pub fn run_viewer(opts: ViewerLaunchOpts) -> Result<()> {
    run_viewer_with_cmds(opts, None)
}

fn run_viewer_with_cmds(
    opts: ViewerLaunchOpts,
    cmd_rx: Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
) -> Result<()> {
    let emit_events = opts.emit_events;
    let wait_until_connected = emit_events && !opts.hidden;
    let out_tx = crate::viewer_session::Input::new();
    let shared = Arc::new(SharedState {
        latest_frame: Mutex::new(None),
        recycle_pixels: Mutex::new(Vec::new()),
        cursor_shape: Mutex::new(None),
        session_meta: Mutex::new(SessionMeta::default()),
        quality: Mutex::new(AdaptiveQuality::new(QUALITY_HIGH_444, 0, Instant::now())),
        hud_status: Mutex::new("CONN...".into()),
        is_p2p: AtomicBool::new(true),
        title: Mutex::new("MistStream — 連線中...".into()),
        title_dirty: AtomicBool::new(true),
        host_offset_us: AtomicI64::new(0),
        out_tx,
        frames_decoded: AtomicU64::new(0),
        authenticated: AtomicBool::new(false),
        connected: AtomicBool::new(false),
        clip_active: Arc::new(AtomicBool::new(false)),
        view_only: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });

    let net_shared = shared.clone();
    let net_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = rt.block_on(async {
                tokio::select! {
                    result = run_network(opts, net_shared.clone(), cmd_rx) => result,
                    _ = crate::viewer_session::stopped(&net_shared.stop) => Ok(()),
                }
            }) {
            eprintln!("[mac-viewer] network error: {e:#}");
            emit_viewer_status(
                emit_events,
                &ViewerStatusEvent::Error {
                    code: "network_error".into(),
                    message: format!("連線中斷: {e}"),
                },
            );
            net_shared.stop.store(true, Ordering::Release);
        }
    });

    // Keep the viewer window closed while the MistRDP GUI auth dialog is active;
    // only create the window once authentication succeeds.
    if wait_until_connected {
        while !shared.authenticated.load(Ordering::Acquire) && !shared.stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(15));
        }
        if shared.stop.load(Ordering::Acquire) {
            let _ = net_handle.join();
            return Ok(());
        }
    }

    let mut win = create_mac_window("MistStream ? Connecting", 1280, 760)?;
    let mut blocked_scans = BTreeSet::new();
    let mut accepting_keys = false;
    let mut cur_buf = vec![0x0013_1B22u32; 1280 * 760];
    let mut display_buf = vec![0x0013_1B22u32; 1280 * 760];
    let mut cur_dims = (1280usize, 760usize);
    let mut last_mouse = None;
    let mut btn_state = [false; 3];
    let mut prev_buttons = [false; 3];
    let mut prev_scans: BTreeSet<Scan> = BTreeSet::new();
    let mut mapper = ClientKeyMapper::default();
    let mut last_backing_size = None;
    let mut resize_dirty_since: Option<Instant> = None;
    let mut last_sent_resize: Option<(u32, u32)> = None;
    let mut sent_initial_resize = false;
    let mut prev_view_only = false;
    let mut os_cursor_visible = true;
    let mut hud_pinned = false;
    let mut hud_expanded = false;
    let mut local_quality_preset = QUALITY_HIGH_444;

    while win.is_open() && !shared.stop.load(Ordering::Acquire) {
        if shared.title_dirty.swap(false, Ordering::AcqRel) {
            let t = shared.title.lock().unwrap().clone();
            win.set_title(&t);
        }

        // Pull latest decoded video frame without polluting `cur_buf` with overlays
        if let Some(frame) = shared.latest_frame.lock().unwrap().take() {
            let old = std::mem::replace(&mut cur_buf, frame.pixels);
            *shared.recycle_pixels.lock().unwrap() = old;
            if cur_dims != (frame.width, frame.height) {
                last_mouse = None;
            }
            cur_dims = (frame.width, frame.height);
        }

        let view_only = shared.view_only.load(Ordering::Relaxed);
        if view_only && !prev_view_only {
            last_mouse = None;
            let rel = mapper.on_blur(shared.host_now_us());
            if !rel.is_empty() {
                let _ = shared.out_tx.send(OutEvent::ReliableBatch(rel));
            }
            prev_scans.clear();
            for (idx, held) in btn_state.iter_mut().enumerate() {
                if std::mem::take(held) {
                    shared.send_mouse_button(idx as i32, false, None);
                }
            }
        }
        prev_view_only = view_only;

        let sample = sample_window(&win);
        let mouse = sample
            .as_ref()
            .filter(|sample| sample.active)
            .and_then(|sample| mac_viewport::map_point(sample.size, cur_dims, sample.point));
        let mouse_inside = mouse.filter(|point| point.inside).map(|point| point.pixel);
        let held_buttons = NSEvent::pressedMouseButtons();
        let buttons = [
            held_buttons & 1 != 0,
            held_buttons & 2 != 0,
            held_buttons & 4 != 0,
        ];
        let was_down = std::mem::replace(&mut prev_buttons, buttons);
        let dragging = btn_state.contains(&true);
        let hud_scale = if cur_dims.0 >= 2200 { 2 } else { 1 };
        let hud_trigger_y = 16 * hud_scale;
        let hud_hold_y = 48 * hud_scale;
        let mouse_in_hud_zone = match mouse_inside {
            Some((_, my)) => {
                if hud_expanded {
                    my <= hud_hold_y
                } else {
                    my <= hud_trigger_y
                }
            }
            None => false,
        };
        hud_expanded = hud_pinned || (!dragging && mouse_in_hud_zone);

        // Composite pristine frame -> HUD overlay -> software remote cursor
        let expected_len = cur_dims.0 * cur_dims.1;
        if cur_buf.len() >= expected_len && expected_len > 0 {
            display_buf.resize(expected_len, 0);
            display_buf.copy_from_slice(&cur_buf[..expected_len]);
        }

        let meta = shared.session_meta.lock().unwrap().clone();
        let active_q = meta.quality;
        if (QUALITY_HIGH_444..=QUALITY_LOW_BW).contains(&active_q) {
            local_quality_preset = active_q;
        }
        let mon_label = if meta.monitor_count > 1 {
            format!("M{}/{}", meta.active_monitor + 1, meta.monitor_count)
        } else {
            "M1".to_string()
        };
        let hud_spec = MacHudSpec {
            status_text: shared.hud_status.lock().unwrap().clone(),
            monitor_label: mon_label,
            quality_label: quality_short_label(local_quality_preset).to_string(),
            view_only,
            fullscreen: sample.as_ref().is_some_and(|s| s.fullscreen),
            is_p2p: shared.is_p2p.load(Ordering::Relaxed),
        };
        let hud = if shared.connected.load(Ordering::Acquire) {
            cursor_proto::render_mac_hud_xrgb(
                &mut display_buf,
                cur_dims.0,
                cur_dims.1,
                &hud_spec,
                hud_expanded,
            )
        } else {
            None
        };
        let hovering_hud = !dragging
            && mouse_inside
                .zip(hud.as_ref())
                .is_some_and(|(point, hud)| hud.contains(point));

        // Blend remote ARGB cursor or hide OS cursor when Host already composited the pointer
        // into the video stream (prevents double-cursor ghosting on MistVDD / software cursors).
        let cursor_mode = {
            let shape_guard = shared.cursor_shape.lock().unwrap();
            let mode = cursor_proto::resolve_mac_cursor_mode(
                shared.connected.load(Ordering::Acquire),
                hovering_hud,
                view_only,
                mouse_inside.is_some(),
                shape_guard.as_ref(),
            );
            if mode == cursor_proto::MacCursorMode::BlendRemoteCursor {
                if let (Some((mx, my)), Some(shape)) = (mouse_inside, shape_guard.as_ref()) {
                    cursor_proto::blend_cursor_bgra_onto_xrgb(
                        &mut display_buf,
                        cur_dims.0,
                        cur_dims.1,
                        shape,
                        mx,
                        my,
                    );
                }
            }
            mode
        };
        let want_os_cursor = cursor_mode == cursor_proto::MacCursorMode::ShowOsCursor;
        if want_os_cursor != os_cursor_visible {
            win.set_cursor_visibility(want_os_cursor);
            os_cursor_visible = want_os_cursor;
        }

        let online = shared.connected.load(Ordering::Acquire);
        let focused = sample.as_ref().is_some_and(|s| s.active);
        shared.clip_active.store(focused && online, Ordering::Release);
        let allow = focused && online && !view_only;
        if !allow || !accepting_keys {
            // minifb may retain down keys when AppKit routes key-up to another app.
            blocked_scans = win.get_keys().into_iter().filter_map(minifb_key_to_scan).collect();
            if accepting_keys {
                let released = mapper.on_blur(shared.host_now_us());
                if !released.is_empty() {
                    let _ = shared.out_tx.send(OutEvent::ReliableBatch(released));
                }
                prev_scans.clear();
            }
            accepting_keys = allow;
        }
        if !online {
            // Input is dropped until the first frame; resend the size once connected.
            sent_initial_resize = false;
            last_sent_resize = None;
            btn_state.fill(false);
            last_mouse = None;
            let _ = win.update_with_buffer(&display_buf, cur_dims.0, cur_dims.1);
            continue;
        }

        // Collect HUD click or Ctrl+Option hotkey action
        let mut pending_action: Option<MacHudAction> = None;

        if hovering_hud && buttons[0] && !was_down[0] {
            if let Some(((mx, my), hud)) = mouse_inside.zip(hud.as_ref()) {
                pending_action = cursor_proto::hit_test_mac_hud(&hud.buttons, mx, my);
            }
        }

        let ctrl_opt = (win.is_key_down(Key::LeftCtrl) || win.is_key_down(Key::RightCtrl))
            && (win.is_key_down(Key::LeftAlt) || win.is_key_down(Key::RightAlt));
        let mut hotkey_consumed = false;
        if focused && ctrl_opt && blocked_scans.is_empty() {
            if win.is_key_pressed(Key::Delete, KeyRepeat::No)
                || win.is_key_pressed(Key::Backspace, KeyRepeat::No)
            {
                pending_action = Some(MacHudAction::SendCtrlAltDel);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::S, KeyRepeat::No) {
                pending_action = Some(MacHudAction::SendScreenshot);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::L, KeyRepeat::No) {
                pending_action = Some(MacHudAction::SendWinL);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::R, KeyRepeat::No) {
                pending_action = Some(MacHudAction::RefreshKeyframe);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::M, KeyRepeat::No) {
                pending_action = Some(MacHudAction::SwitchMonitor);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::Q, KeyRepeat::No) {
                pending_action = Some(MacHudAction::CycleQuality);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::K, KeyRepeat::No) {
                pending_action = Some(MacHudAction::ReleaseKeys);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::Enter, KeyRepeat::No)
                || win.is_key_pressed(Key::NumPadEnter, KeyRepeat::No)
            {
                pending_action = Some(MacHudAction::ToggleFullscreen);
                hotkey_consumed = true;
            } else if win.is_key_pressed(Key::H, KeyRepeat::No) {
                hud_pinned = !hud_pinned;
                hotkey_consumed = true;
            }
        }
        if hotkey_consumed {
            let rel = mapper.on_blur(shared.host_now_us());
            if !rel.is_empty() {
                let _ = shared.out_tx.send(OutEvent::ReliableBatch(rel));
            }
            prev_scans.clear();
        }

        if let Some(action) = pending_action {
            let th = shared.host_now_us();
            match action {
                MacHudAction::SwitchMonitor => {
                    let count = meta.monitor_count.max(1);
                    let next_mon = (meta.active_monitor + 1) % count;
                    shared.quality.lock().unwrap().display_changing(Instant::now());
                    let _ = shared
                        .out_tx
                        .send(OutEvent::Reliable(pack_switch_monitor_ev(th, next_mon as i32)));
                    last_mouse = None;
                }
                MacHudAction::CycleQuality => {
                    local_quality_preset = shared.quality.lock().unwrap().cycle(Instant::now());
                    let _ = shared.out_tx.send(OutEvent::Reliable(pack_set_quality_ev(
                        th,
                        local_quality_preset,
                    )));
                }
                MacHudAction::SendCtrlAltDel => {
                    if !view_only {
                        let _ = shared
                            .out_tx
                            .send(OutEvent::Reliable(pack_special_combo_ev(th, COMBO_CTRL_ALT_DEL)));
                    }
                }
                MacHudAction::SendScreenshot => {
                    if !view_only {
                        let _ = shared
                            .out_tx
                            .send(OutEvent::ReliableBatch(pack_screenshot_combo_evs(th)));
                    }
                }
                MacHudAction::SendWinL => {
                    if !view_only {
                        let _ = shared
                            .out_tx
                            .send(OutEvent::Reliable(pack_special_combo_ev(th, COMBO_LOCK_WORKSTATION)));
                    }
                }
                MacHudAction::ReleaseKeys => {
                    let rel = mapper.on_blur(th);
                    if !rel.is_empty() {
                        let _ = shared.out_tx.send(OutEvent::ReliableBatch(rel));
                    }
                    prev_scans.clear();
                    let _ = shared
                        .out_tx
                        .send(OutEvent::Reliable(pack_release_all_ev(th)));
                }
                MacHudAction::RefreshKeyframe => {
                    let _ = shared
                        .out_tx
                        .send(OutEvent::Reliable(pack_request_keyframe_ev(th)));
                }
                MacHudAction::ToggleFullscreen => {
                    toggle_fullscreen(&win);
                    last_mouse = None;
                }
                MacHudAction::Disconnect => {
                    shared.stop.store(true, Ordering::Release);
                    break;
                }
            }
        }

        // Dynamic Retina HiDPI resize tracking -> MistVDD (debounced 350ms)
        if !view_only {
            let backing_size = sample.as_ref().map(|sample| sample.backing_size);
            let compute_vdd_dims = |(ww, wh): (u32, u32)| -> (u32, u32) {
                let w = ww.clamp(640, 3840) & !1;
                let h = wh.clamp(480, 2160) & !1;
                (w, h)
            };
            if let Some(size) = backing_size {
                if !sent_initial_resize || last_backing_size != backing_size {
                    resize_dirty_since = Some(Instant::now());
                    last_backing_size = backing_size;
                }
                if !sent_initial_resize
                    || resize_dirty_since.is_some_and(|t| t.elapsed() >= Duration::from_millis(350))
                {
                    resize_dirty_since = None;
                    sent_initial_resize = true;
                    if size.0 >= 320 && size.1 >= 240 {
                        let (w, h) = compute_vdd_dims(size);
                        if last_sent_resize != Some((w, h))
                            && shared
                                .out_tx
                                .send(OutEvent::Reliable(pack_resize_ev(shared.host_now_us(), w, h)))
                                .is_ok()
                        {
                            last_sent_resize = Some((w, h));
                        }
                    }
                }
            }

            // Black bars and the HUD do not start a remote click. An already
            // forwarded drag follows the frame edge and always forwards its release.
            let on_desktop = !hovering_hud && mouse_inside.is_some();
            let target = mouse
                .filter(|_| on_desktop || dragging)
                .map(|point| point.normalized(cur_dims));
            if target != last_mouse {
                last_mouse = target;
                if let Some((x, y)) = target {
                    let _ = shared.out_tx.send(OutEvent::Move(x, y));
                }
            }
            for (idx, held) in btn_state.iter_mut().enumerate() {
                let pressed = on_desktop && buttons[idx] && !was_down[idx];
                let released = *held && (!buttons[idx] || mouse.is_none());
                if pressed || released {
                    *held = pressed;
                    shared.send_mouse_button(idx as i32, pressed, target);
                }
            }

            if on_desktop {
                if let Some((sx, sy)) = win.get_scroll_wheel() {
                    // macOS minifb reports high-frequency trackpad deltas; scale gently and clamp
                    // to avoid runaway scrolling on trackpads while keeping wheel clicks responsive.
                    let dx = (sx * 15.0).round().clamp(-240.0, 240.0) as i32;
                    let dy = (sy * 15.0).round().clamp(-240.0, 240.0) as i32;
                    if dx != 0 || dy != 0 {
                        let pkt = pack_ev(EV_WHEEL, shared.host_now_us(), dy, dx);
                        let _ = shared.out_tx.send(OutEvent::Reliable(pkt));
                    }
                }
            }

            // Keyboard state diffing (skipped on frames that consumed a local Ctrl+Option hotkey)
            if focused && !hotkey_consumed {
                let mut cur_scans: BTreeSet<Scan> = win
                    .get_keys()
                    .into_iter()
                    .filter_map(minifb_key_to_scan)
                    .collect();
                let th = shared.host_now_us();
                blocked_scans.retain(|sc| cur_scans.contains(sc));
                cur_scans.retain(|sc| !blocked_scans.contains(sc));
                for sc in win.get_keys_pressed(KeyRepeat::Yes).into_iter().filter_map(minifb_key_to_scan) {
                    if prev_scans.contains(&sc) && cur_scans.contains(&sc) && !sc.is_modifier() {
                        if let Some(pkt) = mapper.on_scan_repeat(sc, true, th) {
                            let _ = shared.out_tx.send(OutEvent::Reliable(pkt));
                        }
                    }
                }
                for &sc in cur_scans.difference(&prev_scans) {
                    if let Some(pkt) = mapper.on_scan_repeat(sc, true, th) {
                        let _ = shared.out_tx.send(OutEvent::Reliable(pkt));
                    }
                }
                for &sc in prev_scans.difference(&cur_scans) {
                    if let Some(pkt) = mapper.on_scan_repeat(sc, false, th) {
                        let _ = shared.out_tx.send(OutEvent::Reliable(pkt));
                    }
                }
                prev_scans = cur_scans;
            }
        }
        let _ = win.update_with_buffer(&display_buf, cur_dims.0, cur_dims.1);
    }

    if !os_cursor_visible {
        win.set_cursor_visibility(true);
    }
    // Release any held keys cleanly
    let release_pkts = mapper.on_blur(shared.host_now_us());
    if !release_pkts.is_empty() {
        let _ = shared.out_tx.send(OutEvent::ReliableBatch(release_pkts));
    }
    shared.stop.store(true, Ordering::Release);
    let _ = net_handle.join();
    Ok(())
}

/// Entry point for `MistRDP --mist-viewer` on macOS: reads JSON `ViewerLaunchOpts` on stdin line 1
/// and streams live NDJSON `ViewerStdinCmd` lines for interactive auth / cancel / disconnect.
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
                            if cmd_tx.send(cmd).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        })?;

    run_viewer_with_cmds(opts, Some(cmd_rx))
}
