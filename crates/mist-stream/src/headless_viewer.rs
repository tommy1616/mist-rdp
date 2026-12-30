//! Windowless MistStream viewer used by the local automation API.
//!
//! It reuses the windowed viewer's relay/direct dialing (`dial_relays` / `dial_direct_host`),
//! the shared interactive `BI_AUTH` handshake, the shared OpenH264 CPU main+aux decoder and
//! the Media Foundation DXVA NV12 readback decoder (`MfNv12Decoder`). No window, keyboard hook,
//! local cursor movement or desktop capture is created here: every pixel comes from the
//! remote host's compressed video stream.

#![cfg(windows)]

use crate::host_config::{
    self, AuthEvent, AuthRequest, ViewerLaunchOpts, ViewerStdinCmd,
};
use crate::mf_dec::{MfHardwareContext, MfNv12Frame, MfNv12Decoder};
use crate::net::*;
use crate::viewer_decode::{
    decode_cpu_packet, decoded_to_rgba_bt709_full, AuxCpuDecoderWorker, CpuPacketStatus,
    DecodedFrame, YuvPlanes,
};
use crate::viewer_session::{self, Recovery};
use anyhow::{anyhow, Result};
use openh264::decoder::Decoder;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use zeroize::Zeroize;

const RECONNECT_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 10];

fn default_client_name() -> String {
    let n = host_config::local_device_name();
    if n.trim().is_empty() {
        "MistRDP Automation".to_string()
    } else {
        n
    }
}

/// Parameters for one headless MistStream connection.
pub struct MsConnectSpec {
    pub device_id: Option<String>,
    pub direct: Option<String>,
    /// Empty with `device_id` means "use the app's configured relay list".
    pub relays: Vec<String>,
    pub password: Option<String>,
    pub client_name: Option<String>,
    pub force_sw: bool,
    /// Optional override of reconnect backoff delays in milliseconds (default 1/2/4/8/10 s).
    pub reconnect_backoff_ms: Option<Vec<u64>>,
    /// Optional override of the direct-dial timeout in milliseconds (default 12 s).
    pub dial_timeout_ms: Option<u64>,
}

impl Drop for MsConnectSpec {
    fn drop(&mut self) {
        if let Some(p) = self.password.as_mut() {
            p.zeroize();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsPhase {
    Connecting,
    AwaitingConsent,
    Connected,
    Reconnecting,
    Failed,
    Closed,
}

impl MsPhase {
    pub fn state_str(self) -> &'static str {
        match self {
            MsPhase::Connecting => "connecting",
            MsPhase::AwaitingConsent => "awaiting_consent",
            MsPhase::Connected => "connected",
            MsPhase::Reconnecting => "reconnecting",
            MsPhase::Failed => "error",
            MsPhase::Closed => "disconnected",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MsStatusSnapshot {
    pub phase: MsPhase,
    pub view_only: bool,
    pub width: u16,
    pub height: u16,
    pub host_name: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub consent_expires_in_ms: Option<u64>,
    pub auth_result: Option<String>,
    pub frame_seq: u64,
}

impl MsStatusSnapshot {
    pub fn state_str(&self) -> &'static str {
        self.phase.state_str()
    }
}

pub struct MsFrameSnapshot {
    pub width: u16,
    pub height: u16,
    pub frame_seq: u64,
    pub rgba: Vec<u8>,
}

struct MsStatusInner {
    phase: MsPhase,
    view_only: bool,
    width: u16,
    height: u16,
    host_name: String,
    error_code: Option<String>,
    error_message: Option<String>,
    retry_after_secs: Option<u64>,
    consent_deadline: Option<Instant>,
    auth_result: Option<String>,
}

enum InputJob {
    Reliable(Vec<[u8; EV]>),
    Move(i32, i32),
    /// Move the pointer first (datagram, like the GUI), then send the wheel packet on the
    /// ordered stream once the host had time to apply the move.
    WheelAt(i32, i32, i32, i32),
}

struct MsShared {
    status: Mutex<MsStatusInner>,
    frame_seq: Arc<AtomicU64>,
    frame_notify: Arc<Notify>,
    state_notify: Arc<Notify>,
    latest: Mutex<Option<(u64, Arc<DecodedFrame>)>>,
    host_offset_us: Arc<AtomicI64>,
    stop: AtomicBool,
    view_only: AtomicBool,
    current_conn: Mutex<Option<quinn::Connection>>,
    input_tx: Mutex<Option<mpsc::UnboundedSender<InputJob>>>,
    held_keys: Mutex<BTreeSet<(u16, bool)>>,
    held_buttons: Mutex<BTreeSet<i32>>,
}

impl MsShared {
    fn new() -> Self {
        Self {
            status: Mutex::new(MsStatusInner {
                phase: MsPhase::Connecting,
                view_only: false,
                width: 0,
                height: 0,
                host_name: String::new(),
                error_code: None,
                error_message: None,
                retry_after_secs: None,
                consent_deadline: None,
                auth_result: None,
            }),
            frame_seq: Arc::new(AtomicU64::new(0)),
            frame_notify: Arc::new(Notify::new()),
            state_notify: Arc::new(Notify::new()),
            latest: Mutex::new(None),
            host_offset_us: Arc::new(AtomicI64::new(0)),
            stop: AtomicBool::new(false),
            view_only: AtomicBool::new(false),
            current_conn: Mutex::new(None),
            input_tx: Mutex::new(None),
            held_keys: Mutex::new(BTreeSet::new()),
            held_buttons: Mutex::new(BTreeSet::new()),
        }
    }

    fn host_now_us(&self) -> u64 {
        let off = self.host_offset_us.load(Ordering::Relaxed);
        (now_us() as i64 + off) as u64
    }

    fn notify_state(&self) {
        self.state_notify.notify_waiters();
    }

    fn dims(&self) -> (u16, u16) {
        let st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        (st.width, st.height)
    }

    fn queue_release_packets(&self) -> Vec<[u8; EV]> {
        let t = self.host_now_us();
        let mut pkts = Vec::new();
        let keys: Vec<(u16, bool)> = {
            let g = self.held_keys.lock().unwrap_or_else(|e| e.into_inner());
            g.iter().copied().collect()
        };
        for (code, ext) in keys {
            pkts.push(pack_key_ev(t, crate::keymap::Scan { code, ext }, false));
        }
        {
            let mut g = self.held_keys.lock().unwrap_or_else(|e| e.into_inner());
            g.clear();
        }
        let buttons: Vec<i32> = {
            let g = self.held_buttons.lock().unwrap_or_else(|e| e.into_inner());
            g.iter().copied().collect()
        };
        for b in buttons {
            pkts.push(pack_ev(EV_BUTTON, t, b, 0));
        }
        {
            let mut g = self.held_buttons.lock().unwrap_or_else(|e| e.into_inner());
            g.clear();
        }
        if !pkts.is_empty() {
            pkts.push(pack_release_all_ev(t));
        }
        pkts
    }

    fn release_all_now(&self) {
        let pkts = self.queue_release_packets();
        if pkts.is_empty() {
            return;
        }
        let tx = self.input_tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(tx) = tx {
            let _ = tx.send(InputJob::Reliable(pkts));
        }
    }
}

/// Handle to one running headless MistStream session. Cheap to clone via `Arc`.
pub struct MsHeadlessSession {
    shared: Arc<MsShared>,
    cmd_tx: mpsc::UnboundedSender<ViewerStdinCmd>,
}

impl MsHeadlessSession {
    /// Start connecting in the background. Progress is exposed through `status()`.
    pub fn launch(spec: MsConnectSpec) -> Arc<Self> {
        let shared = Arc::new(MsShared::new());
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cancel_tx = cmd_tx.clone();
        let session = Arc::new(Self {
            shared: shared.clone(),
            cmd_tx,
        });
        tokio::spawn(run_session(spec, shared, Some(cmd_rx), cancel_tx));
        session
    }

    pub fn status(&self) -> MsStatusSnapshot {
        let st = self.shared.status.lock().unwrap_or_else(|e| e.into_inner());
        let consent_expires_in_ms = st.consent_deadline.map(|d| {
            d.saturating_duration_since(Instant::now()).as_millis() as u64
        });
        MsStatusSnapshot {
            phase: st.phase,
            view_only: st.view_only,
            width: st.width,
            height: st.height,
            host_name: st.host_name.clone(),
            error_code: st.error_code.clone(),
            error_message: st.error_message.clone(),
            retry_after_secs: st.retry_after_secs,
            consent_expires_in_ms,
            auth_result: st.auth_result.clone(),
            frame_seq: self.shared.frame_seq.load(Ordering::Acquire),
        }
    }

    pub fn state_notify(&self) -> Arc<Notify> {
        self.shared.state_notify.clone()
    }

    pub fn frame_tracker(&self) -> (Arc<AtomicU64>, Arc<Notify>) {
        (self.shared.frame_seq.clone(), self.shared.frame_notify.clone())
    }

    fn ensure_writable(&self) -> std::result::Result<(), String> {
        let st = self.shared.status.lock().unwrap_or_else(|e| e.into_inner());
        if st.phase != MsPhase::Connected {
            return Err("連線尚未就緒".into());
        }
        if st.view_only || self.shared.view_only.load(Ordering::Acquire) {
            return Err("view_only".into());
        }
        Ok(())
    }

    fn send_job(&self, job: InputJob) -> std::result::Result<(), String> {
        self.ensure_writable()?;
        let tx = self.shared.input_tx.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match tx {
            Some(tx) => tx.send(job).map_err(|_| "連線已中斷".to_string()),
            None => Err("輸入通道尚未就緒".into()),
        }
    }

    fn norm_px(&self, x: u16, y: u16) -> std::result::Result<(i32, i32), String> {
        let (w, h) = self.shared.dims();
        if w == 0 || h == 0 {
            return Err("尚未取得遠端畫面尺寸".into());
        }
        let cx = x.min(w.saturating_sub(1));
        let cy = y.min(h.saturating_sub(1));
        let nx = ((cx as f64 / (w as f64 - 1.0).max(1.0)).clamp(0.0, 1.0) * 65535.0).round() as i32;
        let ny = ((cy as f64 / (h as f64 - 1.0).max(1.0)).clamp(0.0, 1.0) * 65535.0).round() as i32;
        Ok((nx, ny))
    }

    /// Move the remote pointer to a remote pixel coordinate.
    pub fn send_move(&self, x: u16, y: u16) -> std::result::Result<(), String> {
        let (nx, ny) = self.norm_px(x, y)?;
        self.send_job(InputJob::Move(nx, ny))
    }

    /// Press or release a mouse button at a remote pixel coordinate. The coordinate and the
    /// button transition share one reliable ordered batch so the host pairs them.
    pub fn send_button(&self, x: u16, y: u16, button: i32, down: bool) -> std::result::Result<(), String> {
        let (nx, ny) = self.norm_px(x, y)?;
        let t = self.shared.host_now_us();
        let pkts = vec![
            pack_ev(EV_MOVE, t, nx, ny),
            pack_ev(EV_BUTTON, t, button, if down { 1 } else { 0 }),
        ];
        self.send_job(InputJob::Reliable(pkts))?;
        let mut held = self.shared.held_buttons.lock().unwrap_or_else(|e| e.into_inner());
        if down {
            held.insert(button);
        } else {
            held.remove(&button);
        }
        Ok(())
    }

    pub fn send_wheel(&self, x: u16, y: u16, delta_y: i16, delta_x: i16) -> std::result::Result<(), String> {
        let (nx, ny) = self.norm_px(x, y)?;
        if delta_y == 0 && delta_x == 0 {
            return self.send_job(InputJob::Move(nx, ny));
        }
        self.send_job(InputJob::WheelAt(nx, ny, delta_y as i32, delta_x as i32))
    }

    /// Send one scancode transition (set 1, `ext` = E0 prefix).
    pub fn send_key(&self, code: u16, ext: bool, down: bool) -> std::result::Result<(), String> {
        let t = self.shared.host_now_us();
        let pkt = pack_key_ev(t, crate::keymap::Scan { code, ext }, down);
        self.send_job(InputJob::Reliable(vec![pkt]))?;
        let mut held = self.shared.held_keys.lock().unwrap_or_else(|e| e.into_inner());
        if down {
            held.insert((code, ext));
        } else {
            held.remove(&(code, ext));
        }
        Ok(())
    }

    /// Submit Unicode text (e.g. CJK characters) as `EV_UNICODE` packets.
    pub fn send_unicode(&self, ch: char) -> std::result::Result<(), String> {
        let t = self.shared.host_now_us();
        let pkts = pack_unicode_evs(t, &ch.to_string());
        self.send_job(InputJob::Reliable(pkts))
    }

    /// Host-defined special sequence (e.g. `COMBO_CTRL_ALT_DEL`), which cannot be injected with
    /// plain scancodes into a secure desktop.
    pub fn send_special_combo(&self, combo_id: i32) -> std::result::Result<(), String> {
        let t = self.shared.host_now_us();
        self.send_job(InputJob::Reliable(vec![pack_special_combo_ev(t, combo_id)]))
    }

    pub fn send_request_keyframe(&self) -> std::result::Result<(), String> {
        let t = self.shared.host_now_us();
        self.send_job(InputJob::Reliable(vec![pack_request_keyframe_ev(t)]))
    }

    /// Release every key/button this session is holding.
    pub fn release_all(&self) {
        self.shared.release_all_now();
    }

    /// Latest complete decoded frame converted to RGBA on demand (never converted per streamed
    /// frame). Waits briefly for the first frame to arrive.
    pub async fn snapshot_frame(&self) -> Result<MsFrameSnapshot> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let snap = {
                let g = self.shared.latest.lock().unwrap_or_else(|e| e.into_inner());
                g.as_ref().map(|(seq, f)| (*seq, f.clone()))
            };
            if let Some((seq, frame)) = snap {
                let w = frame.main.width;
                let h = frame.main.height;
                let rgba = tokio::task::spawn_blocking(move || {
                    let mut out = Vec::new();
                    decoded_to_rgba_bt709_full(&frame, &mut out);
                    out
                })
                .await
                .map_err(|e| anyhow!("畫面轉換失敗：{e}"))?;
                return Ok(MsFrameSnapshot {
                    width: w as u16,
                    height: h as u16,
                    frame_seq: seq,
                    rgba,
                });
            }
            {
                let st = self.shared.status.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(st.phase, MsPhase::Failed | MsPhase::Closed) {
                    return Err(anyhow!("連線已結束且尚未取得遠端畫面"));
                }
            }
            if Instant::now() >= deadline {
                return Err(anyhow!("尚未取得遠端畫面"));
            }
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                self.shared.frame_notify.notified(),
            )
            .await;
        }
    }

    /// Cancel / close the QUIC connection, releasing any held input first.
    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(ViewerStdinCmd::Disconnect);
        self.shared.release_all_now();
        let conn = self.shared.current_conn.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(conn) = conn {
            conn.close(ERR_NORMAL_CLOSE.into(), b"automation_disconnect");
        }
        self.shared.notify_state();
    }

    /// `shutdown()` and wait until the session task has observed the stop and closed the
    /// connection (bounded by `timeout`).
    pub async fn shutdown_and_wait(&self, timeout: Duration) {
        self.shutdown();
        let deadline = Instant::now() + timeout;
        loop {
            {
                let st = self.shared.status.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(st.phase, MsPhase::Closed | MsPhase::Failed) {
                    return;
                }
            }
            if Instant::now() >= deadline {
                return;
            }
            let _ = tokio::time::timeout(
                Duration::from_millis(40),
                self.shared.state_notify.notified(),
            )
            .await;
        }
    }
}

fn set_status(shared: &MsShared, f: impl FnOnce(&mut MsStatusInner)) {
    {
        let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut st);
    }
    shared.notify_state();
}

fn set_failed(shared: &MsShared, code: &str, message: String, retry_after_secs: Option<u64>, auth_result: &str) {
    set_status(shared, |st| {
        st.phase = MsPhase::Failed;
        st.error_code = Some(code.to_string());
        st.error_message = Some(message);
        st.retry_after_secs = retry_after_secs;
        st.auth_result = Some(auth_result.to_string());
        st.consent_deadline = None;
    });
}

fn set_closed(shared: &MsShared) {
    set_status(shared, |st| {
        st.phase = MsPhase::Closed;
        st.consent_deadline = None;
    });
}

/// Reconnect token was no longer accepted by the host. Per protocol the only way forward is a
/// brand-new connection where the remote user consents again, so stop as `disconnected` with an
/// explanatory message instead of reopening a consent popup automatically.
fn set_disconnected_needs_consent(shared: &MsShared) {
    set_status(shared, |st| {
        st.phase = MsPhase::Closed;
        st.error_code = None;
        st.error_message = Some("重連憑證已失效，需要重新連線並取得對方同意".to_string());
        st.retry_after_secs = None;
        st.consent_deadline = None;
        st.auth_result = Some("reconnect_token_rejected".to_string());
        st.view_only = false;
    });
}

fn reconnect_allowed(spec: &MsConnectSpec, active_token: &Option<String>) -> bool {
    spec.password
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty())
        || active_token.is_some()
}

fn parse_seconds_from_message(msg: &str) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut cur: Option<u64> = None;
    for ch in msg.chars() {
        if let Some(d) = ch.to_digit(10) {
            cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(d as u64));
        } else if let Some(v) = cur.take() {
            if v > 0 && best.is_none_or(|b| v < b) {
                best = Some(v);
            }
        }
    }
    if let Some(v) = cur {
        if v > 0 && best.is_none_or(|b| v < b) {
            best = Some(v);
        }
    }
    best
}

/// Map host auth denial codes onto the automation API's stable error codes.
fn map_auth_denial(code: &str, message: String, saw_consent: bool, lockout_secs: Option<u64>) -> (&'static str, String, Option<u64>, &'static str) {
    match code {
        "user_denied" | "consent_denied" => (
            "consent_denied",
            if message.trim().is_empty() { "對方已拒絕連線".into() } else { message },
            None,
            "consent_denied",
        ),
        "consent_timeout" => (
            "consent_timeout",
            if message.trim().is_empty() { "等待對方同意逾時".into() } else { message },
            None,
            "consent_timeout",
        ),
        "auth_timeout" if saw_consent => (
            "consent_timeout",
            if message.trim().is_empty() { "等待對方同意逾時".into() } else { message },
            None,
            "consent_timeout",
        ),
        "rate_limited" | "consent_rate_limited" => {
            let secs = lockout_secs
                .filter(|&s| s > 0)
                .or_else(|| parse_seconds_from_message(&message))
                .unwrap_or(60);
            let msg = if message.trim().is_empty() {
                format!("已暫時鎖定，請於 {secs} 秒後再試")
            } else {
                message
            };
            ("locked_out", msg, Some(secs), "locked_out")
        }
        "wrong_password" => (
            "auth_failed",
            if message.trim().is_empty() { "家門密碼錯誤".into() } else { message },
            None,
            "password_rejected",
        ),
        _ => (
            "auth_failed",
            if message.trim().is_empty() { "驗證失敗".into() } else { message },
            None,
            "auth_failed",
        ),
    }
}

fn map_dial_failure(code: &str, message: String) -> (&'static str, String, &'static str) {
    match code {
        "host_offline" => ("host_offline", message, "host_offline"),
        _ => ("host_unreachable", message, "host_unreachable"),
    }
}

fn http_status_for(code: &str) -> u16 {
    match code {
        "consent_denied" => 403,
        "consent_timeout" => 504,
        "auth_failed" => 401,
        "locked_out" => 429,
        "host_offline" | "host_unreachable" => 502,
        _ => 500,
    }
}

/// Convert a coarse auth failure into the API error tuple (also used by the caller when it
/// wants the HTTP status without re-querying the session).
pub fn status_for_error(code: &str) -> u16 {
    http_status_for(code)
}

fn saw_stop_or_disconnect(shared: &MsShared, cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>) -> bool {
    if shared.stop.load(Ordering::Acquire) {
        return true;
    }
    if let Some(rx) = cmd_rx.as_mut() {
        while let Ok(cmd) = rx.try_recv() {
            if matches!(cmd, ViewerStdinCmd::Disconnect | ViewerStdinCmd::CancelAuth) {
                shared.stop.store(true, Ordering::Release);
                return true;
            }
        }
    }
    false
}

async fn sleep_cancel_ms(millis: u64, shared: &MsShared, cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>) -> bool {
    let deadline = Instant::now() + Duration::from_millis(millis);
    loop {
        if saw_stop_or_disconnect(shared, cmd_rx) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return !shared.stop.load(Ordering::Acquire);
        }
        let step = (deadline - now).min(Duration::from_millis(80));
        if let Some(rx) = cmd_rx.as_mut() {
            tokio::select! {
                _ = tokio::time::sleep(step) => {}
                cmd = rx.recv() => match cmd {
                    Some(ViewerStdinCmd::Disconnect) | Some(ViewerStdinCmd::CancelAuth) => {
                        shared.stop.store(true, Ordering::Release);
                        return false;
                    }
                    None => { *cmd_rx = None; }
                    _ => {}
                }
            }
        } else {
            tokio::time::sleep(step).await;
        }
    }
}

/// Consume one reconnect attempt: wait the next backoff delay and switch the session to
/// `reconnecting`. Returns false when no attempts are left or the caller cancelled the wait.
async fn schedule_reconnect(
    shared: &Arc<MsShared>,
    attempt: &Arc<AtomicUsize>,
    backoff_ms: &[u64],
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
) -> bool {
    let idx = attempt.load(Ordering::Acquire);
    let Some(&delay) = backoff_ms.get(idx) else {
        return false;
    };
    attempt.store(idx + 1, Ordering::Release);
    set_status(shared, |st| {
        st.phase = MsPhase::Reconnecting;
        st.error_code = None;
        st.error_message = None;
        st.retry_after_secs = None;
        st.consent_deadline = None;
    });
    sleep_cancel_ms(delay, shared, cmd_rx).await
}

async fn dial_attempt(
    spec: &MsConnectSpec,
    relays: &[String],
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    dial_timeout: Duration,
) -> std::result::Result<(quinn::Connection, Option<ShimStatus>, quinn::Endpoint), (String, String)> {
    if let Some(direct) = spec.direct.as_deref() {
        return viewer_session::dial_direct_host_with_timeout(direct, cmd_rx.as_mut(), dial_timeout)
            .await
            .map(|(conn, ep)| (conn, None, ep));
    }
    let mut opts = ViewerLaunchOpts::default();
    opts.device_id = spec.device_id.clone();
    opts.relay = None;
    opts.relays = relays.to_vec();
    opts.direct = None;
    opts.use_auth = true;
    if let Some(id) = spec.device_id.as_deref() {
        if let Some(norm) = host_config::normalize_connect_device_id(id) {
            // Same LAN shortcut the app uses before falling back to relays.
            let wait = if relays.is_empty() {
                Duration::from_millis(600)
            } else {
                Duration::from_millis(200)
            };
            if let Some(addr) = crate::lan_discovery::discover_lan_host(&norm, wait).await {
                return viewer_session::dial_direct_host_with_timeout(&addr.to_string(), cmd_rx.as_mut(), dial_timeout)
                    .await
                    .map(|(conn, ep)| (conn, None, ep));
            }
            if relays.is_empty() {
                return Err((
                    "host_unreachable".into(),
                    format!(
                        "在目前區網內找不到裝置 {}，且尚未設定中繼伺服器",
                        host_config::format_device_id(&norm)
                    ),
                ));
            }
        }
    }
    viewer_session::dial_relays(&opts, cmd_rx.as_mut())
        .await
        .map(|(conn, status, ep)| (conn, Some(status), ep))
}

#[allow(unused_assignments)]
async fn run_session(
    spec: MsConnectSpec,
    shared: Arc<MsShared>,
    mut cmd_rx: Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    cancel_tx: mpsc::UnboundedSender<ViewerStdinCmd>,
) {
    let client_name = spec
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(default_client_name);

    let relays: Vec<String> = if spec.direct.is_none() && spec.relays.is_empty() {
        match crate::relay_settings::configured_addresses() {
            Ok(list) => list,
            Err(e) => {
                if !shared.stop.load(Ordering::Acquire) {
                    set_failed(&shared, "host_unreachable", format!("讀取中繼設定失敗：{e}"), None, "host_unreachable");
                }
                set_closed(&shared);
                return;
            }
        }
    } else {
        spec.relays.clone()
    };

    let backoff_ms: Vec<u64> = spec.reconnect_backoff_ms.clone().unwrap_or_else(|| {
        RECONNECT_BACKOFF_SECS
            .iter()
            .map(|s| s.saturating_mul(1_000))
            .collect()
    });
    let dial_timeout = Duration::from_millis(spec.dial_timeout_ms.unwrap_or(12_000).max(50));
    let mut active_reconnect_token: Option<String> = None;
    let reconnect_attempt = Arc::new(AtomicUsize::new(0));
    let mut ever_connected: bool = false;

    'session: loop {
        if shared.stop.load(Ordering::Acquire) {
            set_closed(&shared);
            return;
        }

        // ---- Dial ----
        // Dropping the ShimStatus aborts the relay shim tasks, so it must outlive this connection.
        let (conn, _shim_status, endpoint) = match dial_attempt(&spec, &relays, &mut cmd_rx, dial_timeout).await {
            Ok(dialed) => dialed,
            Err((code, message)) => {
                if code == "cancelled" || shared.stop.load(Ordering::Acquire) {
                    set_closed(&shared);
                    return;
                }
                let (api_code, msg, result) = map_dial_failure(&code, message);
                if ever_connected && reconnect_allowed(&spec, &active_reconnect_token) {
                    // A reconnect attempt failed at the dial stage: keep the same backoff
                    // schedule until attempts are exhausted.
                    if schedule_reconnect(&shared, &reconnect_attempt, &backoff_ms, &mut cmd_rx).await {
                        continue 'session;
                    }
                    set_failed(&shared, api_code, format!("MistStream 重連失敗：{msg}"), None, result);
                    return;
                }
                set_failed(&shared, api_code, msg, None, result);
                return;
            }
        };
        *shared.current_conn.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn.clone());

        // ---- Auth ----
        let interactive = spec.password.as_deref().is_none_or(|p| p.trim().is_empty());
        let used_reconnect = reconnect_attempt.load(Ordering::Acquire) > 0
            && active_reconnect_token.is_some();
        // A password-less reconnect relies solely on the reconnect token. Any Challenge or
        // PendingConsent during that handshake means the host did not accept the token; cancel
        // immediately instead of letting the host fall through to a fresh consent popup.
        let watch_token_rejection = interactive && used_reconnect;
        let token_rejected = Arc::new(AtomicBool::new(false));
        let auth_req = AuthRequest {
            client_name: client_name.clone(),
            password: spec.password.clone().filter(|p| !p.trim().is_empty()),
            unlock_secret: None,
            reconnect_token: active_reconnect_token.clone(),
            interactive,
        };
        let saw_consent = Arc::new(AtomicBool::new(false));
        let saw_consent_cb = saw_consent.clone();
        let sh_cb = shared.clone();
        let token_rejected_cb = token_rejected.clone();
        let cancel_tx_cb = cancel_tx.clone();
        let auth_res = host_config::perform_client_auth_interactive(
            &conn,
            &auth_req,
            cmd_rx.as_mut(),
            move |ev| match ev {
                AuthEvent::Challenge { host_name, .. } => {
                    if watch_token_rejection {
                        if !token_rejected_cb.swap(true, Ordering::AcqRel) {
                            let _ = cancel_tx_cb.send(ViewerStdinCmd::CancelAuth);
                        }
                        return;
                    }
                    let name = host_name.clone();
                    set_status(&sh_cb, |st| {
                        if st.host_name.is_empty() {
                            st.host_name = name.clone();
                        }
                    });
                }
                AuthEvent::PendingConsent { timeout_secs } => {
                    if watch_token_rejection {
                        if !token_rejected_cb.swap(true, Ordering::AcqRel) {
                            let _ = cancel_tx_cb.send(ViewerStdinCmd::CancelAuth);
                        }
                        return;
                    }
                    let secs = u64::from((*timeout_secs).max(1));
                    saw_consent_cb.store(true, Ordering::Release);
                    set_status(&sh_cb, |st| {
                        st.phase = MsPhase::AwaitingConsent;
                        st.consent_deadline = Some(Instant::now() + Duration::from_secs(secs));
                        st.error_code = None;
                        st.error_message = None;
                    });
                }
                _ => {}
            },
        )
        .await;
        drop(auth_req);

        match auth_res {
            Ok(approved) => {
                if shared.stop.load(Ordering::Acquire) {
                    conn.close(ERR_NORMAL_CLOSE.into(), b"automation_disconnect");
                    drain_endpoint_on_close(Some(endpoint)).await;
                    *shared.current_conn.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    set_closed(&shared);
                    return;
                }
                if approved.reconnect_token.is_some() {
                    active_reconnect_token = approved.reconnect_token.clone();
                }
                shared.view_only.store(approved.view_only, Ordering::Release);
                let host_name = if approved.host_name.trim().is_empty() {
                    "MistStream".to_string()
                } else {
                    approved.host_name.clone()
                };
                let auth_result = if saw_consent.load(Ordering::Acquire) {
                    if approved.view_only { "consent_approved_view_only" } else { "consent_approved_full" }
                } else if used_reconnect {
                    "reconnect_token"
                } else if interactive {
                    "consent_approved_full"
                } else {
                    "password_ok"
                };
                ever_connected = true;
                set_status(&shared, |st| {
                    st.phase = MsPhase::Connected;
                    st.view_only = approved.view_only;
                    st.host_name = host_name.clone();
                    st.error_code = None;
                    st.error_message = None;
                    st.retry_after_secs = None;
                    st.consent_deadline = None;
                    st.auth_result = Some(auth_result.to_string());
                });
            }
            Err((code, message)) => {
                conn.close(ERR_AUTH_FAILED.into(), b"auth_denied");
                drain_endpoint_on_close(Some(endpoint)).await;
                *shared.current_conn.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if shared.stop.load(Ordering::Acquire) {
                    set_closed(&shared);
                    return;
                }
                if token_rejected.load(Ordering::Acquire)
                    || (watch_token_rejection && code != "cancelled")
                {
                    // The host started a new challenge/consent flow (or refused outright):
                    // the reconnect token is no longer valid. Stay disconnected and require a
                    // fresh user-initiated connection.
                    set_disconnected_needs_consent(&shared);
                    return;
                }
                if code == "cancelled" {
                    set_closed(&shared);
                    return;
                }
                let saw = saw_consent.load(Ordering::Acquire);
                let (api_code, msg, retry, result) = map_auth_denial(&code, message, saw, None);
                set_failed(&shared, api_code, msg, retry, result);
                return;
            }
        }

        // ---- Stream ----
        let end = run_stream(&conn, &shared, &mut cmd_rx, spec.force_sw, &reconnect_attempt).await;

        // Cleanup for this connection.
        shared.release_all_now();
        tokio::time::sleep(Duration::from_millis(10)).await;
        *shared.input_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let stop_requested = shared.stop.load(Ordering::Acquire);
        let fatal_close = match conn.close_reason() {
            Some(quinn::ConnectionError::ApplicationClosed(ref app)) => {
                let code = app.error_code.into_inner() as u32;
                matches!(
                    code,
                    ERR_NORMAL_CLOSE
                        | ERR_SESSION_REPLACED
                        | ERR_OTHER_SESSION
                        | ERR_LOCAL_TAKEOVER
                        | ERR_SERVICE_STOP
                        | ERR_AUTH_FAILED
                        | ERR_AUTH_TIMEOUT
                )
            }
            Some(quinn::ConnectionError::LocallyClosed) => true,
            _ => false,
        };
        conn.close(ERR_NORMAL_CLOSE.into(), b"viewer_closed");
        drain_endpoint_on_close(Some(endpoint)).await;
        *shared.current_conn.lock().unwrap_or_else(|e| e.into_inner()) = None;
        shared.release_all_now();
        {
            let mut g = shared.latest.lock().unwrap_or_else(|e| e.into_inner());
            *g = None;
        }

        if stop_requested || end == StreamEnd::Stopped {
            set_closed(&shared);
            return;
        }
        if !fatal_close && ever_connected && reconnect_allowed(&spec, &active_reconnect_token) {
            if schedule_reconnect(&shared, &reconnect_attempt, &backoff_ms, &mut cmd_rx).await {
                continue 'session;
            }
            set_failed(
                &shared,
                "host_unreachable",
                "MistStream 重連失敗次數已達上限".to_string(),
                None,
                "host_unreachable",
            );
            return;
        }
        if ever_connected && shared.status.lock().unwrap_or_else(|e| e.into_inner()).error_code.is_none() {
            // Normal remote-side close after a successful session (or a password-less session
            // without a reconnect token, which must not reopen a consent prompt automatically).
            set_closed(&shared);
        } else if shared.status.lock().unwrap_or_else(|e| e.into_inner()).phase != MsPhase::Failed {
            set_failed(&shared, "host_unreachable", "MistStream 連線已中斷".into(), None, "disconnected");
        }
        return;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamEnd {
    Stopped,
    Lost,
}

enum HeadlessDecoder {
    Gpu {
        _hw: MfHardwareContext,
        main: MfNv12Decoder,
        aux: MfNv12Decoder,
    },
    Cpu {
        main: Decoder,
        aux_worker: AuxCpuDecoderWorker,
        spare: Option<DecodedFrame>,
    },
}

enum DecodedPacket {
    Frame(DecodedFrame),
    Pending,
    Failed,
    InvalidPayload,
}

fn planes_from_nv12(f: &MfNv12Frame<'_>) -> YuvPlanes {
    let w = f.width as usize;
    let h = f.height as usize;
    let pitch = f.row_pitch as usize;
    let cw = (w + 1) / 2;
    let ch = (h + 1) / 2;
    let mut p = YuvPlanes {
        width: w,
        height: h,
        y_stride: w,
        u_stride: cw,
        v_stride: cw,
        y: vec![0u8; w * h],
        u: vec![128u8; cw * ch],
        v: vec![128u8; cw * ch],
    };
    if pitch >= w {
        for r in 0..h {
            let src = &f.y[r * pitch..r * pitch + w];
            p.y[r * w..(r + 1) * w].copy_from_slice(src);
        }
    }
    for r in 0..ch {
        for c in 0..cw {
            let idx = r * pitch + c * 2;
            if idx + 1 < f.uv.len() {
                p.u[r * cw + c] = f.uv[idx];
                p.v[r * cw + c] = f.uv[idx + 1];
            }
        }
    }
    p
}

impl HeadlessDecoder {
    fn new(force_sw: bool) -> Result<Self> {
        if !force_sw {
            match Self::new_gpu() {
                Ok(dec) => return Ok(dec),
                Err(e) => eprintln!("[ms-headless] DXVA unavailable ({e:#}), falling back to OpenH264 CPU"),
            }
        }
        Self::new_cpu()
    }

    fn new_gpu() -> Result<Self> {
        let hw = MfHardwareContext::new_for_adapter(None)?;
        let main = MfNv12Decoder::new(&hw)?;
        let aux = MfNv12Decoder::new(&hw)?;
        eprintln!(
            "[ms-headless] decoder: Media Foundation D3D11 DXVA NV12 readback on {}",
            hw.adapter_name()
        );
        Ok(Self::Gpu { _hw: hw, main, aux })
    }

    fn new_cpu() -> Result<Self> {
        Ok(Self::Cpu {
            main: Decoder::new()?,
            aux_worker: AuxCpuDecoderWorker::spawn()?,
            spare: None,
        })
    }

    fn is_gpu(&self) -> bool {
        matches!(self, Self::Gpu { .. })
    }

    fn recycle(&mut self, frame: DecodedFrame) {
        if let Self::Cpu { spare, .. } = self {
            *spare = Some(frame);
        }
    }

    fn decode(&mut self, data: &[u8], is_444: bool) -> DecodedPacket {
        match self {
            Self::Gpu { main, aux, .. } => {
                if is_444 {
                    let Some((main_bs, aux_bs)) = unpack_avc444_payload(data) else {
                        return DecodedPacket::InvalidPayload;
                    };
                    let main_res = main.decode_nv12(main_bs, |f| planes_from_nv12(&f));
                    let aux_res = aux.decode_nv12(aux_bs, |f| planes_from_nv12(&f));
                    match (main_res, aux_res) {
                        (Ok(Some(m)), Ok(Some(a))) => {
                            DecodedPacket::Frame(DecodedFrame::new(m, Some(a)))
                        }
                        (Ok(Some(m)), other) => {
                            if other.is_err() {
                                aux.flush();
                            }
                            DecodedPacket::Frame(DecodedFrame::new(m, None))
                        }
                        (Err(_), _) => {
                            main.flush();
                            aux.flush();
                            DecodedPacket::Failed
                        }
                        (Ok(None), _) => DecodedPacket::Pending,
                    }
                } else {
                    match main.decode_nv12(data, |f| planes_from_nv12(&f)) {
                        Ok(Some(m)) => DecodedPacket::Frame(DecodedFrame::new(m, None)),
                        Ok(None) => DecodedPacket::Pending,
                        Err(_) => {
                            main.flush();
                            DecodedPacket::Failed
                        }
                    }
                }
            }
            Self::Cpu { main, aux_worker, spare } => {
                let slot = spare.take().unwrap_or_default();
                let (mut slot, status) = decode_cpu_packet(main, aux_worker, data, is_444, slot);
                match status {
                    CpuPacketStatus::Frame { full_444, .. } => {
                        if full_444 {
                            DecodedPacket::Frame(slot)
                        } else {
                            slot.aux = None;
                            DecodedPacket::Frame(slot)
                        }
                    }
                    CpuPacketStatus::Pending => {
                        *spare = Some(slot);
                        DecodedPacket::Pending
                    }
                    CpuPacketStatus::Failed => {
                        *spare = Some(slot);
                        DecodedPacket::Failed
                    }
                    CpuPacketStatus::InvalidPayload => {
                        *spare = Some(slot);
                        DecodedPacket::InvalidPayload
                    }
                }
            }
        }
    }
}

fn decode_and_store(
    buf: &[u8],
    decoder: &mut HeadlessDecoder,
    recovery: &mut Recovery,
    last_id: &mut u64,
    frames_total: &mut u64,
    ctrl_tx: &mpsc::Sender<[u8; EV]>,
    shared: &Arc<MsShared>,
    reconnect_attempt: &AtomicUsize,
) {
    if buf.len() < HDR {
        return;
    }
    let (id, _t_cap, _t_enc, flags, data) = unpack_flags(buf);
    if *frames_total > 0 && id != last_id.wrapping_add(1) {
        recovery.request(ctrl_tx, shared.host_now_us());
    }
    *last_id = id;
    *frames_total = frames_total.wrapping_add(1);
    let is_444 = (flags & FLAG_AVC444) != 0;
    let was_gpu = decoder.is_gpu();
    let packet = decoder.decode(data, is_444);
    let produced = match packet {
        DecodedPacket::Frame(frame) => {
            let (w, h) = (frame.main.width, frame.main.height);
            let arc = Arc::new(frame);
            let seq = shared.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let old = {
                let mut g = shared.latest.lock().unwrap_or_else(|e| e.into_inner());
                g.replace((seq, arc)).map(|(_, f)| f)
            };
            if let Some(old) = old {
                if let Ok(recycled) = Arc::try_unwrap(old) {
                    decoder.recycle(recycled);
                }
            }
            {
                let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
                if st.width != w as u16 || st.height != h as u16 {
                    st.width = w as u16;
                    st.height = h as u16;
                    drop(st);
                    shared.notify_state();
                }
            }
            shared.frame_notify.notify_waiters();
            // Same as the windowed viewer: only a decoded picture proves the reconnect
            // recovered, so the consecutive-attempt counter resets here (not on auth success).
            reconnect_attempt.store(0, Ordering::Release);
            true
        }
        DecodedPacket::Pending => false,
        DecodedPacket::Failed | DecodedPacket::InvalidPayload => {
            recovery.request(ctrl_tx, shared.host_now_us());
            false
        }
    };

    if was_gpu && recovery.fallback(produced) {
        match HeadlessDecoder::new_cpu() {
            Ok(cpu) => {
                *decoder = cpu;
                eprintln!("[ms-headless] DXVA readback stalled, using OpenH264 CPU");
            }
            Err(e) => eprintln!("[ms-headless] CPU fallback init failed: {e:#}"),
        }
        recovery.request(ctrl_tx, shared.host_now_us());
    }
}

async fn input_writer(
    conn: quinn::Connection,
    mut stream: quinn::SendStream,
    mut jobs: mpsc::UnboundedReceiver<InputJob>,
    mut ctrl: mpsc::Receiver<[u8; EV]>,
    shared: Arc<MsShared>,
) {
    loop {
        tokio::select! {
            maybe = ctrl.recv() => match maybe {
                Some(pkt) => {
                    if stream.write_all(&pkt).await.is_err() { break; }
                }
                None => break,
            },
            job = jobs.recv() => match job {
                Some(InputJob::Move(nx, ny)) => {
                    let t = shared.host_now_us();
                    let pkt = pack_ev(EV_MOVE, t, nx, ny);
                    let _ = conn.send_datagram(pkt.to_vec().into());
                }
                Some(InputJob::WheelAt(nx, ny, dy, dx)) => {
                    let t = shared.host_now_us();
                    let _ = conn.send_datagram(pack_ev(EV_MOVE, t, nx, ny).to_vec().into());
                    // The host applies EV_MOVE datagrams asynchronously; give it a moment so the
                    // wheel packet (which uses the host's current cursor position) lands at x,y.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let pkt = pack_ev(EV_WHEEL, shared.host_now_us(), dy, dx);
                    if stream.write_all(&pkt).await.is_err() {
                        return;
                    }
                }
                Some(InputJob::Reliable(pkts)) => {
                    for pkt in pkts {
                        if stream.write_all(&pkt).await.is_err() { return; }
                    }
                }
                None => break,
            }
        }
    }
}

async fn handle_aux_stream(mut s: quinn::RecvStream, shared: Arc<MsShared>) {
    let mut tag = [0u8; 1];
    if s.read_exact(&mut tag).await.is_err() {
        return;
    }
    match tag[0] {
        UNI_SESSION_META => {
            while let Ok(meta) = host_config::read_auth_msg::<host_config::SessionMeta>(&mut s).await {
                shared.view_only.store(meta.view_only, Ordering::Release);
                set_status(&shared, |st| {
                    st.view_only = meta.view_only;
                });
            }
        }
        UNI_CURSOR => {
            // Cursor shape is intentionally ignored: automation screenshots come from the
            // compressed desktop video, which does not contain the cursor.
            let mut buf = [0u8; 1024];
            while s.read(&mut buf).await.is_ok_and(|n| n.is_some()) {}
        }
        _ => {}
    }
}

async fn run_stream(
    conn: &quinn::Connection,
    shared: &Arc<MsShared>,
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    force_sw: bool,
    reconnect_attempt: &Arc<AtomicUsize>,
) -> StreamEnd {
    let clock_task = viewer_session::spawn_clock_sync(conn.clone(), shared.host_offset_us.clone());

    // Input stream (ordered EV packets) + adaptive-control channel for keyframe requests.
    let mut input_stream = match conn.open_uni().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[ms-headless] open input stream failed: {e}");
            clock_task.abort();
            return StreamEnd::Lost;
        }
    };
    let _ = input_stream.set_priority(10);
    if input_stream.write_all(&[UNI_INPUT]).await.is_err() {
        clock_task.abort();
        return StreamEnd::Lost;
    }
    // Default viewer quality preset is full-quality 4:4:4, which the host uses without an
    // explicit EV_SET_QUALITY packet; no display resize / monitor switch is ever requested.
    let _ = QUALITY_HIGH_444;
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<[u8; EV]>(32);
    let (job_tx, job_rx) = mpsc::unbounded_channel::<InputJob>();
    *shared.input_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(job_tx);
    let writer_task = tokio::spawn(input_writer(
        conn.clone(),
        input_stream,
        job_rx,
        ctrl_rx,
        shared.clone(),
    ));

    // Tell the host to begin streaming video (same handshake as the windowed viewer).
    match conn.open_bi().await {
        Ok((mut s, mut r)) => {
            let _ = s.write_all(&[BI_START_VIDEO]).await;
            let _ = s.finish();
            let _ = tokio::time::timeout(Duration::from_millis(500), r.read_to_end(2)).await;
        }
        Err(e) => eprintln!("[ms-headless] start-video stream failed: {e}"),
    }

    let mut decoder = match HeadlessDecoder::new(force_sw) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[ms-headless] decoder init failed: {e:#}");
            set_failed(shared, "ms_error", format!("解碼器初始化失敗：{e:#}"), None, "decoder_error");
            writer_task.abort();
            clock_task.abort();
            return StreamEnd::Stopped;
        }
    };
    let mut recovery = Recovery::default();
    let mut last_id: u64 = 0;
    let mut frames_total: u64 = 0;
    let mut frame_buf: Vec<u8> = Vec::with_capacity(512 * 1024);

    let end = 'outer: loop {
        if saw_stop_or_disconnect(shared, cmd_rx) {
            break StreamEnd::Stopped;
        }
        let next = tokio::select! {
            biased;
            _ = wait_stop(shared, cmd_rx) => break StreamEnd::Stopped,
            res = tokio::time::timeout(Duration::from_millis(250), conn.accept_uni()) => res,
        };
        let mut s = match next {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => break StreamEnd::Lost,
            Err(_) => continue,
        };
        let mut tag = [0u8; 1];
        if !matches!(tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut tag)).await, Ok(Ok(_))) {
            continue;
        }
        match tag[0] {
            UNI_VIDEO => {
                let aux_conn = conn.clone();
                let aux_shared = shared.clone();
                let aux_task = tokio::spawn(async move {
                    loop {
                        match aux_conn.accept_uni().await {
                            Ok(s) => {
                                let sh = aux_shared.clone();
                                tokio::spawn(handle_aux_stream(s, sh));
                            }
                            Err(_) => break,
                        }
                    }
                });
                let mut len_hdr = [0u8; 4];
                let mut header_bytes = 0usize;
                let mut partial_since = None::<Instant>;
                loop {
                    if saw_stop_or_disconnect(shared, cmd_rx) {
                        aux_task.abort();
                        break 'outer StreamEnd::Stopped;
                    }
                    let wait = Duration::from_millis(250);
                    if partial_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                        aux_task.abort();
                        break 'outer StreamEnd::Lost;
                    }
                    let read_len = tokio::select! {
                        biased;
                        _ = wait_stop(shared, cmd_rx) => {
                            aux_task.abort();
                            break 'outer StreamEnd::Stopped;
                        }
                        r = tokio::time::timeout(wait, s.read(&mut len_hdr[header_bytes..])) => r,
                    };
                    match read_len {
                        Ok(Ok(Some(n))) => {
                            partial_since.get_or_insert_with(Instant::now);
                            header_bytes += n;
                            if header_bytes < len_hdr.len() {
                                continue;
                            }
                        }
                        Ok(Ok(None) | Err(_)) => {
                            aux_task.abort();
                            break 'outer StreamEnd::Lost;
                        }
                        Err(_) => continue,
                    }
                    header_bytes = 0;
                    partial_since = None;
                    let plen = u32::from_le_bytes(len_hdr) as usize;
                    if plen == 0 || plen > (12 << 20) {
                        aux_task.abort();
                        break 'outer StreamEnd::Lost;
                    }
                    frame_buf.resize(plen, 0);
                    let read_ok = tokio::select! {
                        biased;
                        _ = wait_stop(shared, cmd_rx) => {
                            aux_task.abort();
                            break 'outer StreamEnd::Stopped;
                        }
                        r = tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut frame_buf)) => matches!(r, Ok(Ok(_))),
                    };
                    if !read_ok {
                        aux_task.abort();
                        break 'outer StreamEnd::Lost;
                    }
                    decode_and_store(
                        &frame_buf,
                        &mut decoder,
                        &mut recovery,
                        &mut last_id,
                        &mut frames_total,
                        &ctrl_tx,
                        shared,
                        reconnect_attempt,
                    );
                }
            }
            UNI_FRAME => {
                match tokio::time::timeout(Duration::from_secs(2), s.read_to_end(12 << 20)).await {
                    Ok(Ok(buf)) => decode_and_store(
                        &buf,
                        &mut decoder,
                        &mut recovery,
                        &mut last_id,
                        &mut frames_total,
                        &ctrl_tx,
                        shared,
                        reconnect_attempt,
                    ),
                    _ => continue,
                }
            }
            UNI_SESSION_META | UNI_CURSOR => {
                let sh = shared.clone();
                tokio::spawn(handle_aux_stream(s, sh));
            }
            _ => {}
        }
    };

    writer_task.abort();
    clock_task.abort();
    end
}

async fn wait_stop(
    shared: &Arc<MsShared>,
    cmd_rx: &mut Option<mpsc::UnboundedReceiver<ViewerStdinCmd>>,
) {
    if shared.stop.load(Ordering::Acquire) {
        return;
    }
    let mut closed = false;
    if let Some(rx) = cmd_rx.as_mut() {
        loop {
            match rx.recv().await {
                Some(ViewerStdinCmd::Disconnect) | Some(ViewerStdinCmd::CancelAuth) => {
                    shared.stop.store(true, Ordering::Release);
                    return;
                }
                Some(_) => {}
                None => {
                    closed = true;
                    break;
                }
            }
        }
    }
    if closed {
        *cmd_rx = None;
    }
    std::future::pending::<()>().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_denial_mapping_covers_spec_codes() {
        let (code, _, retry, result) = map_auth_denial("user_denied", "對方已拒絕".into(), true, None);
        assert_eq!((code, retry, result), ("consent_denied", None, "consent_denied"));
        let (code, _, _, result) = map_auth_denial("consent_timeout", "等待對方同意逾時".into(), true, None);
        assert_eq!((code, result), ("consent_timeout", "consent_timeout"));
        let (code, _, _, result) = map_auth_denial("auth_timeout", String::new(), true, None);
        assert_eq!((code, result), ("consent_timeout", "consent_timeout"));
        let (code, _, _, result) = map_auth_denial("wrong_password", "家門密碼錯誤".into(), false, None);
        assert_eq!((code, result), ("auth_failed", "password_rejected"));
        let (code, msg, retry, result) =
            map_auth_denial("rate_limited", "請於 42 秒後再試".into(), false, None);
        assert_eq!((code, retry, result), ("locked_out", Some(42), "locked_out"));
        assert!(msg.contains("42"));
        let (code, _, retry, _) = map_auth_denial("rate_limited", "已鎖定 60 秒".into(), false, Some(60));
        assert_eq!((code, retry), ("locked_out", Some(60)));
        let (code, _, _, result) = map_auth_denial("policy_password_only", "僅允許密碼".into(), false, None);
        assert_eq!((code, result), ("auth_failed", "auth_failed"));
    }

    #[test]
    fn dial_failure_mapping_separates_offline_and_unreachable() {
        assert_eq!(map_dial_failure("host_offline", "離線".into()).0, "host_offline");
        assert_eq!(map_dial_failure("connect_timeout", "逾時".into()).0, "host_unreachable");
        assert_eq!(map_dial_failure("connect_failed", "拒絕".into()).0, "host_unreachable");
    }

    #[test]
    fn consent_seconds_parser_reads_first_positive_number() {
        assert_eq!(parse_seconds_from_message("請於 42 秒後再試"), Some(42));
        assert_eq!(parse_seconds_from_message("已鎖定 60 秒"), Some(60));
        assert_eq!(parse_seconds_from_message("沒有秒數"), None);
    }

    #[test]
    fn release_all_emits_key_ups_button_ups_and_release_fence() {
        let shared = MsShared::new();
        {
            let mut keys = shared.held_keys.lock().unwrap();
            keys.insert((0x1D, false)); // LCtrl
            keys.insert((0x53, true)); // Del (extended)
            let mut buttons = shared.held_buttons.lock().unwrap();
            buttons.insert(0);
            buttons.insert(1);
        }
        let pkts = shared.queue_release_packets();
        assert_eq!(pkts.len(), 5);
        let parsed: Vec<(u8, i32, i32)> = pkts.iter().map(|p| {
            let (k, _, a, b) = unpack_ev(p);
            (k, a, b)
        }).collect();
        assert_eq!(parsed[0], (EV_KEY, pack_scan(crate::keymap::Scan { code: 0x1D, ext: false }), 0));
        assert_eq!(parsed[1], (EV_KEY, pack_scan(crate::keymap::Scan { code: 0x53, ext: true }), 0));
        assert_eq!(parsed[2], (EV_BUTTON, 0, 0));
        assert_eq!(parsed[3], (EV_BUTTON, 1, 0));
        assert_eq!(parsed[4], (EV_RELEASE_ALL, 0, 0));
        assert!(shared.held_keys.lock().unwrap().is_empty());
        assert!(shared.held_buttons.lock().unwrap().is_empty());
        // A second call has nothing left to release.
        assert!(shared.queue_release_packets().is_empty());
    }

    /// Regression: the relay shim must keep running after the dial, or the auth request never
    /// leaves this machine and the session ends in "auth timeout".
    #[tokio::test]
    async fn relay_transport_stays_alive_until_auth_request_reaches_host() {
        let host = shim_server_endpoint().unwrap();
        let host_addr = host.local_addr().unwrap();
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_relay = tokio::spawn(async move {
            // Viewer data: ['x', 'V', id(8), tag(2), quic..]; relayed replies: ['D', quic..].
            const HDR: usize = 12;
            let (mut a, mut b) = (vec![0u8; 2064], vec![0u8; 2064]);
            let mut viewer = None;
            loop {
                tokio::select! {
                    Ok((n, from)) = relay.recv_from(&mut a) => {
                        if n > HDR && a[0] == b'x' && a[1] == b'V' {
                            viewer = Some(from);
                            a[HDR - 1] = b'M'; // loopback marker expected by the shim endpoint
                            let _ = back.send_to(&a[HDR - 1..n], host_addr).await;
                        }
                    }
                    Ok((n, _)) = back.recv_from(&mut b) => {
                        if let Some(viewer) = viewer {
                            b[0] = b'D';
                            let _ = relay.send_to(&b[..n], viewer).await;
                        }
                    }
                }
            }
        });

        let session = MsHeadlessSession::launch(MsConnectSpec {
            device_id: Some("87654321".into()),
            direct: None,
            relays: vec![relay_addr.to_string()],
            password: None,
            client_name: Some("relay lifetime test".into()),
            force_sw: true,
            reconnect_backoff_ms: Some(Vec::new()),
            dial_timeout_ms: None,
        });
        let request = tokio::time::timeout(Duration::from_secs(8), async {
            let conn = host.accept().await.unwrap().await.unwrap();
            let (_send, mut recv) = conn.accept_bi().await.unwrap();
            let mut tag = [0u8; 1];
            recv.read_exact(&mut tag).await.unwrap();
            assert_eq!(tag[0], BI_AUTH);
            host_config::read_auth_msg::<AuthRequest>(&mut recv).await.unwrap()
        })
        .await;
        session.shutdown();
        fake_relay.abort();
        let request = request.expect("auth request must cross the relay after the dial completes");
        assert_eq!(request.client_name, "relay lifetime test");
    }
}
