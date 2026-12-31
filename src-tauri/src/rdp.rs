use crate::ws_stream::{SessionStatusPayload, StreamHub};
use anyhow::{anyhow, Context, Result};
use futures_util::FutureExt;
use ironrdp_cliprdr::backend::{ClipboardMessage, ClipboardMessageProxy};
use ironrdp_connector::{BitmapConfig, ClientConnector, ConnectionOutcome, Credentials, DesktopSize};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::decode::{DecodedFrame, DecoderResult, H264Decoder, OpenH264Decoder, Yuv420Frame};
use ironrdp_egfx::pdu::{
    CapabilitiesV103Flags, CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitiesV10Flags,
    CapabilitiesV81Flags, CapabilitiesV8Flags, CapabilitySet as EgfxCapabilitySet,
};
#[cfg(windows)]
use ironrdp_egfx::{
    decode::DecoderError,
    pdu::{avc_to_annex_b_into, is_avc_format},
};
use ironrdp_graphics::image_processing::PixelFormat;
#[cfg(windows)]
use mist_stream::mf_dec::{MfHardwareContext, MfNv12Decoder, MfNv12Frame};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, MultiTransportFlags};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags, SynchronizeFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
use ironrdp_pdu::input::{MousePdu, MouseXPdu};
use ironrdp_pdu::rdp::capability_sets::{
    client_codecs_capabilities, BitmapCodecs, InputFlags, MajorPlatformType, RailSupportLevel,
};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp_rdpdr::backend::RdpdrBackendFactory;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{
    connect_begin, connect_finalize, mark_as_upgraded, single_sequence_step_read,
    split_tokio_framed, FramedWrite, TokioFramed,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::{mpsc, oneshot, Notify};
use tracing::{debug, error, info, warn};
use zeroize::Zeroize;

#[cfg(windows)]
struct WinClipboardThreadGuard {
    thread_id: u32,
}

#[cfg(windows)]
impl Drop for WinClipboardThreadGuard {
    fn drop(&mut self) {
        if self.thread_id != 0 {
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                    self.thread_id,
                    windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT,
                    0,
                    0,
                );
            }
        }
    }
}

/// Delegating CLIPRDR backend that records the channel handshake in the log and tells the
/// session loop when the server's `MonitorReady` arrived (the point at which the client must send
/// its Capabilities + initial Format List to complete channel initialization).
#[cfg(windows)]
fn default_cliprdr_temp_dir() -> String {
    let path = std::env::temp_dir().join("MistRDP-cliprdr");
    let _ = std::fs::create_dir_all(&path);
    let raw = path.to_string_lossy();
    let cleaned = raw.strip_prefix(r"\?").unwrap_or(&raw);
    // [MS-RDPECLIP] 2.2.2.3 limits wszTempDir to 260 WCHARs (259 + NUL).
    if cleaned.encode_utf16().count() <= 259 {
        cleaned.to_owned()
    } else {
        r"C:\Temp".to_owned()
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliprdrCallback {
    /// Server FormatList arrived: native clipboard applies it by clearing/writing the local OS clipboard.
    RemoteFormatList,
    /// Server asks for local format data: native clipboard opens/reads the local OS clipboard.
    FormatDataRequest,
    /// Server answered a local paste/render: native clipboard writes the rendered bytes locally.
    FormatDataResponse,
    /// Local file-stream serving; already-copied file bytes, no OS clipboard read/write.
    FileContentsRequest,
    /// Remote file-stream chunks for a local download; no OS clipboard read/write.
    FileContentsResponse,
    /// Metadata for a remote file paste; no OS clipboard read/write.
    RemoteFileList,
    /// Protocol handshake: must always advance, using an empty list when clipboard IO is blocked.
    MonitorReady,
    /// Channel-ready state; native on_ready may offer local files unless deferred while blocked.
    Ready,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliprdrCallbackPolicy {
    Run,
    Ignore,
    ReplyError,
    SendEmptyFormatList,
    DeferInnerReady,
}

/// Decides whether a CLIPRDR callback may touch the real Windows clipboard.
/// Protocol-necessary replies still go out, but never by reading/writing local clipboard data
/// while the tab is inactive or the MistRDP window is not foreground.
#[cfg(windows)]
fn cliprdr_callback_policy(
    callback: CliprdrCallback,
    active_tab: bool,
    foreground: bool,
) -> CliprdrCallbackPolicy {
    let clipboard_io_allowed = active_tab && foreground;
    match callback {
        // Remote FormatList and local->remote FormatDataRequest still require the active tab
        // AND foreground: background tabs never write new remote content and never read the
        // local clipboard.
        CliprdrCallback::RemoteFormatList if !clipboard_io_allowed => {
            CliprdrCallbackPolicy::Ignore
        }
        CliprdrCallback::FormatDataRequest if !clipboard_io_allowed => {
            CliprdrCallbackPolicy::ReplyError
        }
        // FormatDataResponse is deliberately NOT gated on `active_tab && foreground`.
        // It is the reply to the local clipboard's own WM_RENDERFORMAT request (deferred
        // rendering of remote text/image that was already copied while foreground). When the
        // user then switches to a local app (Notepad/Chrome/Paint) or another tab and pastes,
        // dropping this reply makes the local paste hang or come back empty.
        // ironrdp-cliprdr already validates every response against `pending_format_data_requests`,
        // so only responses to requests the local clipboard actually made are forwarded; an
        // unsolicited remote push can never be accepted through this path.
        CliprdrCallback::MonitorReady if !clipboard_io_allowed => {
            CliprdrCallbackPolicy::SendEmptyFormatList
        }
        CliprdrCallback::Ready if !clipboard_io_allowed => {
            CliprdrCallbackPolicy::DeferInnerReady
        }
        CliprdrCallback::FileContentsRequest | CliprdrCallback::FileContentsResponse
            if !active_tab =>
        {
            CliprdrCallbackPolicy::ReplyError
        }
        CliprdrCallback::RemoteFileList if !active_tab => CliprdrCallbackPolicy::Ignore,
        _ => CliprdrCallbackPolicy::Run,
    }
}

#[cfg(windows)]
#[derive(Debug)]
struct LoggingCliprdrBackend {
    proxy: SessionClipboardProxy,
    inner: Box<dyn ironrdp_cliprdr::backend::CliprdrBackend>,
    gate: Arc<WinClipGate>,
    temp_dir: String,
    /// Native `on_ready()` may read the local clipboard to offer files. It is replayed once
    /// focus/tab access returns instead of touching the clipboard while the viewer is blocked.
    inner_ready_pending: bool,
}

#[cfg(windows)]
impl LoggingCliprdrBackend {
    fn try_deliver_inner_ready(&mut self) {
        if !self.inner_ready_pending {
            return;
        }
        if self.gate.cliprdr_policy(CliprdrCallback::Ready) != CliprdrCallbackPolicy::Run {
            return;
        }
        self.inner_ready_pending = false;
        self.inner.on_ready();
    }

    /// Called from `SessionInput::SyncClipboard` when the active tab regains foreground.
    fn resume_after_focus(&mut self) {
        self.try_deliver_inner_ready();
    }
}

#[cfg(windows)]
ironrdp_core::impl_as_any!(LoggingCliprdrBackend);

#[cfg(windows)]
impl ironrdp_cliprdr::backend::CliprdrBackend for LoggingCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }
    fn client_capabilities(&self) -> ironrdp_cliprdr::pdu::ClipboardGeneralCapabilityFlags {
        self.inner.client_capabilities()
    }
    fn on_ready(&mut self) {
        info!("CLIPRDR backend: channel initialized (on_ready)");
        self.gate.ready.store(true, Ordering::Release);
        self.inner_ready_pending = true;
        self.try_deliver_inner_ready();
    }
    fn on_request_format_list(&mut self) {
        let seq = self.gate.note_monitor_ready();
        self.inner_ready_pending = false;
        match self.gate.cliprdr_policy(CliprdrCallback::MonitorReady) {
            CliprdrCallbackPolicy::Run => {
                info!(seq, "CLIPRDR backend: server MonitorReady received; initial format list requested");
                self.inner.on_request_format_list();
            }
            CliprdrCallbackPolicy::SendEmptyFormatList => {
                // Keep the CLIPRDR state machine moving without reading the local clipboard.
                // Preserve protocol-only provenance through the queue so a refocus before
                // dequeue cannot make this empty reply look like a synced local clipboard.
                info!(seq, "CLIPRDR backend: clipboard IO blocked; answering MonitorReady with an empty format list");
                self.proxy.send_protocol_format_list_empty();
            }
            _ => {}
        }
    }
    fn on_format_list_response(&mut self, ok: bool) {
        info!(ok, "CLIPRDR backend: server answered our format list");
        self.inner.on_format_list_response(ok)
    }
    fn on_process_negotiated_capabilities(
        &mut self,
        capabilities: ironrdp_cliprdr::pdu::ClipboardGeneralCapabilityFlags,
    ) {
        let file_stream = capabilities.contains(
            ironrdp_cliprdr::pdu::ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED,
        );
        info!(?capabilities, file_stream, "CLIPRDR backend: negotiated capabilities");
        self.inner.on_process_negotiated_capabilities(capabilities)
    }
    fn on_remote_copy(&mut self, available_formats: &[ironrdp_cliprdr::pdu::ClipboardFormat]) {
        if self.gate.cliprdr_policy(CliprdrCallback::RemoteFormatList) != CliprdrCallbackPolicy::Run {
            return;
        }
        info!(count = available_formats.len(), "CLIPRDR backend: server copied (format list)");
        self.inner.on_remote_copy(available_formats)
    }
    fn on_format_data_request(&mut self, request: ironrdp_cliprdr::pdu::FormatDataRequest) {
        if self.gate.cliprdr_policy(CliprdrCallback::FormatDataRequest) == CliprdrCallbackPolicy::ReplyError {
            self.proxy.send_clipboard_message(ClipboardMessage::SendFormatData(ironrdp_cliprdr::pdu::OwnedFormatDataResponse::new_error()));
            return;
        }
        self.inner.on_format_data_request(request)
    }
    fn on_format_data_response(&mut self, response: ironrdp_cliprdr::pdu::FormatDataResponse<'_>) {
        if self.gate.cliprdr_policy(CliprdrCallback::FormatDataResponse) != CliprdrCallbackPolicy::Run {
            return;
        }
        self.inner.on_format_data_response(response)
    }
    fn on_file_contents_request(&mut self, request: ironrdp_cliprdr::pdu::FileContentsRequest) {
        if self.gate.cliprdr_policy(CliprdrCallback::FileContentsRequest) == CliprdrCallbackPolicy::ReplyError {
            self.proxy.send_clipboard_message(ClipboardMessage::SendFileContentsResponse(ironrdp_cliprdr::pdu::FileContentsResponse::new_error(request.stream_id)));
            return;
        }
        if request.flags.contains(ironrdp_cliprdr::pdu::FileContentsFlags::SIZE) {
            info!(
                stream_id = request.stream_id,
                index = request.index,
                clip_data_id = ?request.data_id,
                "CLIPRDR backend: remote requested local file SIZE"
            );
        } else {
            debug!(
                stream_id = request.stream_id,
                index = request.index,
                pos = request.position,
                len = request.requested_size,
                "CLIPRDR backend: remote requested local file RANGE"
            );
        }
        self.inner.on_file_contents_request(request)
    }
    fn on_file_contents_response(&mut self, response: ironrdp_cliprdr::pdu::FileContentsResponse<'_>) {
        if self.gate.cliprdr_policy(CliprdrCallback::FileContentsResponse) == CliprdrCallbackPolicy::ReplyError {
            self.inner.on_file_contents_response(ironrdp_cliprdr::pdu::FileContentsResponse::new_error(response.stream_id()));
            return;
        }
        if response.is_error() {
            warn!(
                stream_id = response.stream_id(),
                "CLIPRDR backend: remote FileContentsResponse failed"
            );
        } else {
            debug!(
                stream_id = response.stream_id(),
                bytes = response.data().len(),
                "CLIPRDR backend: remote FileContentsResponse received"
            );
        }
        self.inner.on_file_contents_response(response)
    }
    fn on_lock(&mut self, data_id: ironrdp_cliprdr::pdu::LockDataId) {
        info!(clip_data_id = data_id.0, "CLIPRDR backend: remote locked local clipboard");
        self.inner.on_lock(data_id)
    }
    fn on_unlock(&mut self, data_id: ironrdp_cliprdr::pdu::LockDataId) {
        info!(clip_data_id = data_id.0, "CLIPRDR backend: remote unlocked local clipboard");
        self.inner.on_unlock(data_id)
    }
    fn on_remote_file_list(
        &mut self,
        files: &[ironrdp_cliprdr::pdu::FileDescriptor],
        clip_data_id: Option<u32>,
    ) {
        if self.gate.cliprdr_policy(CliprdrCallback::RemoteFileList) != CliprdrCallbackPolicy::Run {
            return;
        }
        info!(count = files.len(), clip_data_id = ?clip_data_id, "CLIPRDR backend: server file list");
        self.inner.on_remote_file_list(files, clip_data_id)
    }
    fn on_outgoing_locks_cleared(&mut self, clip_data_ids: &[ironrdp_cliprdr::pdu::LockDataId]) {
        self.inner.on_outgoing_locks_cleared(clip_data_ids)
    }
    fn on_outgoing_locks_expired(&mut self, clip_data_ids: &[ironrdp_cliprdr::pdu::LockDataId]) {
        self.inner.on_outgoing_locks_expired(clip_data_ids)
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn elapsed_ms(&self, since: u64) -> u64 {
        self.inner.elapsed_ms(since)
    }
}

const NO_GRAPHICS_MARK: &str = "[NO_GRAPHICS]";
/// Slow hosts can take well over ten seconds to paint; waiting too briefly tears down a session that was about to work.
const NO_GRAPHICS_WAIT_SECS: u64 = 45;

#[cfg(windows)]
const CLIP_SUBCLASS_ID: usize = 1;

/// Per-session guard installed on `ironrdp-cliprdr-native`'s hidden clipboard listener window.
///
/// Prevents three Windows CLIPRDR failure modes:
/// 1. Premature `SendInitiateCopy` while `Cliprdr` is still in `Initialization` (before the
///    server's `ServerCapabilities` + `MonitorReady` + `FormatListResponse::Ok` complete).
/// 2. Self-process echo / cross-tab COM theft when MistRDP itself writes to the OS clipboard
///    via `SetClipboardData` OR `OleSetClipboard` (`CLIPBRDWNDCLASS`, used for remote file copy).
/// 3. `OpenClipboard` contention between multiple open RDP tabs on the same host update.
#[cfg(windows)]
#[derive(Debug)]
struct WinClipGate {
    ready: AtomicBool,
    /// Set once the server's `MonitorReady` arrived. From then on a local copy is safe to send:
    /// `Cliprdr::initiate_copy` / `initiate_file_copy` bundles Capabilities + Temporary Directory +
    /// Format List while the channel is still initializing.
    monitor_ready: AtomicBool,
    /// Set once the local clipboard backend has sent a FormatList (text/image/files) in response to
    /// the latest `MonitorReady`, preventing the stall fallback from injecting a duplicate
    /// FormatList behind `WinClipboardImpl`'s back (which would desync `LocalFiles::offered`).
    sent_since_monitor_ready: AtomicBool,
    /// Incremented on every `MonitorReady` (including desktop switch / `rdpclip.exe` restarts).
    monitor_ready_seq: AtomicU64,
    /// Last Windows `GetClipboardSequenceNumber()` forwarded to this session so switching back
    /// from another tab or unfocused state can detect missed local updates (e.g. screenshots).
    last_forwarded_seq: AtomicU32,
    /// Whether the main MistRDP window is currently in the foreground. Clipboard forwarding is
    /// foreground-only; updates made while unfocused are picked up by SyncClipboard on return.
    foreground: Arc<AtomicBool>,
    session_gen: u64,
    active_gen: Arc<AtomicU64>,
}

#[cfg(windows)]
impl WinClipGate {
    fn new(session_gen: u64, active_gen: Arc<AtomicU64>, foreground: Arc<AtomicBool>) -> Self {
        Self {
            ready: AtomicBool::new(false),
            monitor_ready: AtomicBool::new(false),
            sent_since_monitor_ready: AtomicBool::new(false),
            monitor_ready_seq: AtomicU64::new(0),
            last_forwarded_seq: AtomicU32::new(0),
            foreground,
            session_gen,
            active_gen,
        }
    }

    fn note_monitor_ready(&self) -> u64 {
        self.ready.store(false, Ordering::Release);
        self.sent_since_monitor_ready.store(false, Ordering::Release);
        self.last_forwarded_seq.store(0, Ordering::Release);
        let seq = self.monitor_ready_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.monitor_ready.store(true, Ordering::Release);
        seq
    }

    fn record_forwarded_seq(&self, seq: u32) {
        if seq != 0 {
            self.last_forwarded_seq.store(seq, Ordering::Release);
        }
    }

    fn is_active(&self) -> bool {
        self.active_gen.load(Ordering::Acquire) == self.session_gen
    }

    /// Actual local OS clipboard reads/writes require both the active tab and foreground.
    fn can_use_local_clipboard(&self) -> bool {
        self.is_active() && self.foreground.load(Ordering::Acquire)
    }

    fn cliprdr_policy(&self, callback: CliprdrCallback) -> CliprdrCallbackPolicy {
        cliprdr_callback_policy(
            callback,
            self.is_active(),
            self.foreground.load(Ordering::Acquire),
        )
    }

    fn should_forward_clipboard_update(&self, owner_is_mist_origin: bool) -> bool {
        if !(self.ready.load(Ordering::Acquire) || self.monitor_ready.load(Ordering::Acquire)) {
            return false;
        }
        if owner_is_mist_origin {
            return false;
        }
        self.can_use_local_clipboard()
    }

    fn should_resync_clipboard(&self, cur_seq: u32, owner_is_mist_origin: bool) -> bool {
        cur_seq != 0
            && cur_seq != self.last_forwarded_seq.load(Ordering::Acquire)
            && self.should_forward_clipboard_update(owner_is_mist_origin)
    }
}

#[cfg(windows)]
fn current_clipboard_seq() -> u32 {
    unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
}

#[cfg(windows)]
fn clipboard_origin_is_mist(
    owner_pid: u32,
    current_pid: u32,
    known_viewer_pid: bool,
    same_exe_name: bool,
    has_remote_marker: bool,
) -> bool {
    has_remote_marker
        || (owner_pid != 0
            && (owner_pid == current_pid || known_viewer_pid || same_exe_name))
}

#[cfg(windows)]
fn clipboard_has_remote_origin_marker() -> bool {
    use windows_sys::Win32::System::DataExchange::{
        IsClipboardFormatAvailable, RegisterClipboardFormatW,
    };
    let mut name: Vec<u16> = "MistRDP.RemoteClipboard".encode_utf16().collect();
    name.push(0);
    unsafe {
        let fmt = RegisterClipboardFormatW(name.as_ptr());
        fmt != 0 && IsClipboardFormatAvailable(fmt) != 0
    }
}

#[cfg(windows)]
fn process_exe_file_name(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return None;
    }
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(process);
        if ok == 0 || len == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
    }
}

/// True when the clipboard was written by this MistRDP protocol family: the RDP process
/// itself, an embedded MistStream viewer child, another instance of the same executable,
/// or a MistStream remote write carrying the private origin marker. Those writes must not
/// be bounced into another RDP session as if the user copied locally.
#[cfg(windows)]
fn is_clipboard_owned_by_current_process() -> bool {
    use windows_sys::Win32::System::DataExchange::GetClipboardOwner;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    let has_remote_marker = clipboard_has_remote_origin_marker();
    unsafe {
        let owner = GetClipboardOwner();
        let mut owner_pid: u32 = 0;
        if !owner.is_null() {
            GetWindowThreadProcessId(owner, &mut owner_pid);
        }
        let current_pid = GetCurrentProcessId();
        let known_viewer_pid = crate::mist_bridge::is_active_viewer_pid(owner_pid);
        let same_exe_name = owner_pid != 0
            && owner_pid != current_pid
            && process_exe_file_name(owner_pid).is_some_and(|owner_name| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
                    .is_some_and(|current_name| owner_name == current_name)
            });
        clipboard_origin_is_mist(
            owner_pid,
            current_pid,
            known_viewer_pid,
            same_exe_name,
            has_remote_marker,
        )
    }
}

#[cfg(windows)]
unsafe extern "system" fn clip_always_listen_subproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
    id: usize,
    ref_data: usize,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        WM_ACTIVATE, WM_ACTIVATEAPP, WM_CLIPBOARDUPDATE, WM_NCDESTROY,
    };

    match msg {
        // Absorb activation notifications so ironrdp-cliprdr-native's inner subclass never flips
        // `window_is_active` back to `true` (which would drop host screenshots taken while active).
        WM_ACTIVATE | WM_ACTIVATEAPP => 0,
        WM_CLIPBOARDUPDATE => {
            if ref_data != 0 {
                let gate = unsafe { &*(ref_data as *const WinClipGate) };
                if !gate.should_forward_clipboard_update(is_clipboard_owned_by_current_process()) {
                    return 0;
                }
            }
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        WM_NCDESTROY => {
            let removed =
                unsafe { RemoveWindowSubclass(hwnd, Some(clip_always_listen_subproc), id) } != 0;
            if removed && ref_data != 0 {
                unsafe { drop(Arc::from_raw(ref_data as *const WinClipGate)) };
            }
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        _ => unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(windows)]
unsafe extern "system" fn find_clip_monitor_enum_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    let mut buf = [0u8; 64];
    let len = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetClassNameA(
            hwnd,
            buf.as_mut_ptr(),
            buf.len() as i32,
        )
    };
    if len > 0 && &buf[..len as usize] == b"IronRDPClipboardMonitor" {
        let out = lparam as *mut windows_sys::Win32::Foundation::HWND;
        if !out.is_null() {
            unsafe { *out = hwnd };
        }
        return 0;
    }
    1
}

#[cfg(windows)]
fn patch_win_clipboard_always_listen(
    tid: u32,
    gate: Arc<WinClipGate>,
) -> Option<(windows_sys::Win32::Foundation::HWND, *const WinClipGate)> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::Shell::SetWindowSubclass;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, SendMessageW, WM_ACTIVATEAPP,
    };

    let mut hwnd: HWND = std::ptr::null_mut();
    unsafe {
        EnumThreadWindows(
            tid,
            Some(find_clip_monitor_enum_proc),
            (&mut hwnd as *mut HWND) as LPARAM,
        );
    }
    if hwnd.is_null() {
        return None;
    }

    // 1) Flip ironrdp-cliprdr-native's initial `window_is_active = true` -> `false`.
    unsafe {
        SendMessageW(hwnd, WM_ACTIVATEAPP, 0, 0);
    }

    // 2) Install outer subclass with our WinClipGate guard.
    let raw_gate = Arc::into_raw(gate);
    let ok = unsafe {
        SetWindowSubclass(
            hwnd,
            Some(clip_always_listen_subproc),
            CLIP_SUBCLASS_ID,
            raw_gate as usize,
        )
    } != 0;
    if ok {
        Some((hwnd, raw_gate))
    } else {
        unsafe { drop(Arc::from_raw(raw_gate)) };
        None
    }
}

#[cfg(windows)]
fn unpatch_win_clipboard_always_listen(
    hwnd: windows_sys::Win32::Foundation::HWND,
    raw_gate: *const WinClipGate,
) {
    use windows_sys::Win32::UI::Shell::RemoveWindowSubclass;
    if !hwnd.is_null() {
        let removed = unsafe {
            RemoveWindowSubclass(hwnd, Some(clip_always_listen_subproc), CLIP_SUBCLASS_ID)
        } != 0;
        if removed && !raw_gate.is_null() {
            unsafe { drop(Arc::from_raw(raw_gate)) };
        }
    }
}

#[cfg(windows)]
fn spawn_win_clipboard(
    proxy: SessionClipboardProxy,
    gate: Arc<WinClipGate>,
) -> Result<(
    Box<dyn ironrdp_cliprdr::backend::CliprdrBackend>,
    WinClipboardThreadGuard,
    isize,
)> {
    let (init_tx, init_rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("mistrdp-win-cliprdr".to_owned())
        .spawn(move || {
            let com_hr = unsafe {
                windows_sys::Win32::System::Com::CoInitializeEx(
                    std::ptr::null(),
                    windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32,
                )
            };
            let com_inited = com_hr >= 0;
            if !com_inited {
                warn!(hr = format_args!("0x{:08X}", com_hr as u32), "CoInitializeEx(STA) failed on clipboard thread");
            }

            let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
            match ironrdp_cliprdr_native::WinClipboard::with_file_transfer(proxy.clone(), true) {
                Ok(win_cb) => {
                    let gate_for_backend = gate.clone();
                    let patched = patch_win_clipboard_always_listen(tid, gate);
                    let hwnd_raw = patched.map_or(0isize, |(h, _)| h as isize);
                    info!(
                        com_sta = com_inited,
                        always_listen = patched.is_some(),
                        "WinClipboard initialized with file transfer enabled"
                    );
                    let temp_dir = default_cliprdr_temp_dir();
                    let backend: Box<dyn ironrdp_cliprdr::backend::CliprdrBackend> =
                        Box::new(LoggingCliprdrBackend {
                            proxy,
                            inner: win_cb.backend_factory().build_cliprdr_backend(),
                            gate: gate_for_backend,
                            temp_dir,
                            inner_ready_pending: false,
                        });
                    let _ = init_tx.send(Ok((backend, tid, hwnd_raw)));

                    unsafe {
                        let mut msg: windows_sys::Win32::UI::WindowsAndMessaging::MSG =
                            std::mem::zeroed();
                        while windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
                            &mut msg,
                            std::ptr::null_mut(),
                            0,
                            0,
                        ) > 0
                        {
                            windows_sys::Win32::UI::WindowsAndMessaging::TranslateMessage(&msg);
                            windows_sys::Win32::UI::WindowsAndMessaging::DispatchMessageW(&msg);
                        }
                    }
                    if let Some((hwnd, raw_gate)) = patched {
                        unpatch_win_clipboard_always_listen(hwnd, raw_gate);
                    }
                    drop(win_cb);
                }
                Err(e) => {
                    let _ = init_tx.send(Err(anyhow!("WinClipboard init failed: {e}")));
                }
            }

            if com_inited {
                unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
            }
        })
        .context("Windows clipboard thread start failed")?;

    let (backend, thread_id, hwnd_raw) = init_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| anyhow!("Windows clipboard init timed out"))??;

    Ok((backend, WinClipboardThreadGuard { thread_id }, hwnd_raw))
}

#[cfg(not(windows))]
type SurfaceDecoder = OpenH264Decoder;

#[cfg(windows)]
enum SurfaceDecoder {
    Software(OpenH264Decoder),
    Hardware {
        decoder: MfNv12Decoder,
        frames_decoded: usize,
    },
    Failed,
}

#[cfg(windows)]
#[derive(Default)]
enum RdpHardware {
    #[default]
    Uninitialized,
    Available(MfHardwareContext),
    Disabled,
}

/// AVC444's two views share one stream on each surface, in wire order.
#[derive(Default)]
struct SurfaceDecoders {
    surface: u16,
    decoders: HashMap<u16, SurfaceDecoder>,
    #[cfg(windows)]
    hardware: RdpHardware,
    #[cfg(windows)]
    annex_b: Vec<u8>,
}

impl SurfaceDecoders {
    #[cfg(not(windows))]
    fn current(&mut self) -> DecoderResult<&mut SurfaceDecoder> {
        use std::collections::hash_map::Entry;
        match self.decoders.entry(self.surface) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(OpenH264Decoder::new()?)),
        }
    }

    #[cfg(windows)]
    fn open_hardware() -> RdpHardware {
        if std::env::var("MISTRDP_RDP_SW_DECODE").as_deref() == Ok("1") {
            return RdpHardware::Disabled;
        }
        let hint = std::env::var("MISTRDP_HWDEC_ADAPTER").ok();
        match MfHardwareContext::new_for_adapter(hint.as_deref()) {
            Ok(hardware) => {
                info!(
                    adapter = hardware.adapter_name(),
                    "RDP H.264 D3D11 decoder initialized"
                );
                RdpHardware::Available(hardware)
            }
            Err(err) => {
                warn!(error = %format_args!("{err:#}"), "RDP H.264 D3D11 initialization failed; using OpenH264");
                RdpHardware::Disabled
            }
        }
    }

    #[cfg(windows)]
    fn decode_frame<T>(
        &mut self,
        data: &[u8],
        dxva: impl FnOnce(&mut MfNv12Decoder, &[u8]) -> Result<Option<DecoderResult<T>>>,
        software: impl FnOnce(&mut OpenH264Decoder, &[u8]) -> DecoderResult<T>,
    ) -> DecoderResult<T> {
        use std::collections::hash_map::Entry;
        let slot = match self.decoders.entry(self.surface) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if matches!(self.hardware, RdpHardware::Uninitialized) {
                    self.hardware = Self::open_hardware();
                }
                let hardware = match &self.hardware {
                    RdpHardware::Available(hardware) => match MfNv12Decoder::new(hardware) {
                        Ok(decoder) => Some(decoder),
                        Err(err) => {
                            self.hardware = RdpHardware::Disabled;
                            warn!(surface = self.surface, error = %format_args!("{err:#}"), "RDP H.264 surface initialization failed; using OpenH264");
                            None
                        }
                    },
                    _ => None,
                };
                entry.insert(match hardware {
                    Some(decoder) => SurfaceDecoder::Hardware {
                        decoder,
                        frames_decoded: 0,
                    },
                    None => SurfaceDecoder::Software(OpenH264Decoder::new()?),
                })
            }
        };

        match slot {
            SurfaceDecoder::Software(decoder) => software(decoder, data),
            SurfaceDecoder::Failed => {
                Err(DecoderError::msg("RDP H.264 surface awaits graphics reset"))
            }
            SurfaceDecoder::Hardware {
                decoder,
                frames_decoded,
            } => {
                let annex_b = if is_avc_format(data) {
                    avc_to_annex_b_into(data, &mut self.annex_b);
                    &self.annex_b
                } else {
                    data
                };

                let err = match dxva(decoder, annex_b) {
                    Ok(Some(Ok(frame))) => {
                        *frames_decoded += 1;
                        return Ok(frame);
                    }
                    Ok(Some(Err(err))) => err,
                    Ok(None) => DecoderError::msg("D3D11 decoder returned no current picture"),
                    Err(err) => DecoderError::msg(format!("D3D11 decode failed: {err:#}")),
                };
                if *frames_decoded == 0 {
                    warn!(surface = self.surface, error = %err, "RDP H.264 first hardware frame failed; retrying with OpenH264");
                    // Record the transition even if the same access unit also fails in software.
                    *slot = SurfaceDecoder::Failed;
                    let mut decoder = OpenH264Decoder::new()?;
                    let frame = software(&mut decoder, data);
                    *slot = SurfaceDecoder::Software(decoder);
                    frame
                } else {
                    warn!(surface = self.surface, error = %err, "RDP H.264 hardware stream failed; disabling hardware for new streams");
                    self.hardware = RdpHardware::Disabled;
                    *slot = SurfaceDecoder::Failed;
                    Err(err)
                }
            }
        }
    }
}

#[cfg(windows)]
fn nv12_to_rgba(frame: MfNv12Frame<'_>) -> DecoderResult<DecodedFrame> {
    use yuv::{YuvBiPlanarImage, YuvConversionMode, YuvRange, YuvStandardMatrix};
    let image = YuvBiPlanarImage {
        y_plane: frame.y,
        uv_plane: frame.uv,
        y_stride: frame.row_pitch,
        uv_stride: frame.row_pitch,
        width: frame.width,
        height: frame.height,
    };
    let stride = frame.width * 4;
    let mut rgba = vec![0; stride as usize * frame.height as usize];
    yuv::yuv_nv12_to_rgba(
        &image,
        &mut rgba,
        stride,
        YuvRange::Full,
        YuvStandardMatrix::Bt709,
        YuvConversionMode::Balanced,
    )
    .map_err(|err| DecoderError::new("NV12 to RGBA conversion", err))?;
    Ok(DecodedFrame::new(rgba, frame.width, frame.height))
}

#[cfg(windows)]
fn nv12_to_yuv420(frame: MfNv12Frame<'_>) -> DecoderResult<Yuv420Frame> {
    let width = u16::try_from(frame.width).map_err(|err| DecoderError::new("NV12 width", err))?;
    let height =
        u16::try_from(frame.height).map_err(|err| DecoderError::new("NV12 height", err))?;
    let pitch = frame.row_pitch as usize;
    let luma_width = usize::from(width);
    let chroma_width = usize::from(width.div_ceil(2));
    let mut y = Vec::with_capacity(luma_width * usize::from(height));
    let mut u = Vec::with_capacity(chroma_width * usize::from(height.div_ceil(2)));
    let mut v = Vec::with_capacity(u.capacity());
    for row in frame.y.chunks_exact(pitch) {
        y.extend_from_slice(&row[..luma_width]);
    }
    for row in frame.uv.chunks_exact(pitch) {
        for uv in row[..chroma_width * 2].chunks_exact(2) {
            u.push(uv[0]);
            v.push(uv[1]);
        }
    }
    Yuv420Frame::new(width, height, y, luma_width, u, v, chroma_width)
}

impl H264Decoder for SurfaceDecoders {
    fn select_surface(&mut self, surface_id: u16) {
        self.surface = surface_id;
    }

    fn forget_surface(&mut self, surface_id: u16) {
        self.decoders.remove(&surface_id);
    }

    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        self.decode_egfx_avc420(data)
    }

    fn decode_egfx_avc420(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        #[cfg(windows)]
        return self.decode_frame(
            data,
            |decoder, annex_b| decoder.decode_nv12(annex_b, nv12_to_rgba),
            OpenH264Decoder::decode,
        );
        #[cfg(not(windows))]
        self.current()?.decode(data)
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        #[cfg(windows)]
        return self.decode_frame(
            data,
            |decoder, annex_b| decoder.decode_nv12(annex_b, nv12_to_yuv420),
            OpenH264Decoder::decode_yuv420,
        );
        #[cfg(not(windows))]
        self.current()?.decode_yuv420(data)
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    fn reset(&mut self) {
        self.decoders.clear();
    }
}

struct MistGfxHandler {
    session_id: String,
    allow_avc: Arc<AtomicBool>,
    avc_failed: Arc<AtomicBool>,
}

impl MistGfxHandler {
    fn advertised_capabilities(allow_avc: bool) -> Vec<EgfxCapabilitySet> {
        let mut v107 = CapabilitiesV107Flags::SMALL_CACHE;
        let mut v104 = CapabilitiesV104Flags::SMALL_CACHE;
        let mut v103 = CapabilitiesV103Flags::empty();
        let mut v10 = CapabilitiesV10Flags::SMALL_CACHE;
        if !allow_avc {
            v107 |= CapabilitiesV107Flags::AVC_DISABLED;
            v104 |= CapabilitiesV104Flags::AVC_DISABLED;
            v103 |= CapabilitiesV103Flags::AVC_DISABLED;
            v10 |= CapabilitiesV10Flags::AVC_DISABLED;
        }
        let mut caps = vec![
            EgfxCapabilitySet::V10_7 { flags: v107 },
            EgfxCapabilitySet::V10_6 { flags: v104 },
            EgfxCapabilitySet::V10_5 { flags: v104 },
            EgfxCapabilitySet::V10_4 { flags: v104 },
            EgfxCapabilitySet::V10_3 { flags: v103 },
            EgfxCapabilitySet::V10_2 { flags: v10 },
            EgfxCapabilitySet::V10 { flags: v10 },
        ];
        if allow_avc {
            caps.push(EgfxCapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
            });
        }
        caps.push(EgfxCapabilitySet::V8 { flags: CapabilitiesV8Flags::SMALL_CACHE });
        caps
    }
}

impl GraphicsPipelineHandler for MistGfxHandler {
    fn capabilities(&self) -> Vec<EgfxCapabilitySet> {
        Self::advertised_capabilities(self.allow_avc.load(Ordering::Acquire))
    }

    fn on_capabilities_confirmed(&mut self, caps: &EgfxCapabilitySet) {
        info!(session_id = %self.session_id, ?caps, "EGFX Graphics Pipeline capabilities confirmed");
    }

    fn on_avc_decode_error(&mut self) {
        self.avc_failed.store(true, Ordering::Release);
    }
}

/// Performance flags matching native Windows mstsc on LAN: keep full-window dragging
/// (live window contents instead of wireframe outline), ClearType font smoothing, and DWM composition.
pub fn default_performance_flags() -> PerformanceFlags {
    PerformanceFlags::ENABLE_FONT_SMOOTHING | PerformanceFlags::ENABLE_DESKTOP_COMPOSITION
}

/// Build RDP bitmap capability configuration for the chosen quality mode.
/// - `lossless = true`: `None` (lossless 32-bit RGB raw/RLE bitmaps for crisp ClearType text)
/// - `lossless = false`: RemoteFX + lossy compression for lower bandwidth usage
pub fn bitmap_config_for_quality(lossless: bool) -> Option<BitmapConfig> {
    if lossless {
        None
    } else {
        let codecs = client_codecs_capabilities(&[]).unwrap_or_else(|_| BitmapCodecs(Vec::new()));
        Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs,
        })
    }
}

/// Wrapper around CPAL RDPSND backend allowing instant live mute/unmute without reconnecting.
#[derive(Debug)]
struct MutableRdpsndBackend {
    inner: ironrdp_rdpsnd_native::cpal::RdpsndBackend,
    enabled: Arc<AtomicBool>,
    was_enabled: bool,
}

impl MutableRdpsndBackend {
    fn new(enabled: Arc<AtomicBool>) -> Self {
        Self {
            inner: ironrdp_rdpsnd_native::cpal::RdpsndBackend::new(),
            enabled,
            was_enabled: false,
        }
    }
}

impl ironrdp_rdpsnd::client::RdpsndClientHandler for MutableRdpsndBackend {
    fn get_flags(&self) -> ironrdp_rdpsnd::pdu::AudioFormatFlags {
        self.inner.get_flags()
    }

    fn get_formats(&self) -> &[ironrdp_rdpsnd::pdu::AudioFormat] {
        self.inner.get_formats()
    }

    fn choose_formats(
        &self,
        server_formats: &[ironrdp_rdpsnd::pdu::AudioFormat],
    ) -> Vec<ironrdp_rdpsnd::pdu::AudioFormat> {
        self.inner.choose_formats(server_formats)
    }

    fn wave(
        &mut self,
        format: &ironrdp_rdpsnd::pdu::AudioFormat,
        ts: u32,
        data: Cow<'_, [u8]>,
    ) {
        if !self.enabled.load(Ordering::Relaxed) {
            if self.was_enabled {
                self.inner.close();
                self.was_enabled = false;
            }
            return;
        }
        self.was_enabled = true;
        self.inner.wave(format, ts, data);
    }

    fn playback_latency(&self) -> Duration {
        if self.enabled.load(Ordering::Relaxed) {
            self.inner.playback_latency()
        } else {
            Duration::ZERO
        }
    }

    fn set_volume(&mut self, volume: ironrdp_rdpsnd::pdu::VolumePdu) {
        self.inner.set_volume(volume);
    }

    fn set_pitch(&mut self, pitch: ironrdp_rdpsnd::pdu::PitchPdu) {
        self.inner.set_pitch(pitch);
    }

    fn close(&mut self) {
        self.inner.close();
        self.was_enabled = false;
    }
}

/// Per MS-RDPBCGR 2.2.8.1.2, Fast-Path input events may only be sent when the server
/// advertised `FASTPATH_INPUT` or `FASTPATH_INPUT_2` in its Input Capability Set.
pub fn supports_fastpath_input(flags: InputFlags) -> bool {
    flags.intersects(InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2)
}

/// Build a single Fast-Path mouse event for left/middle/right buttons, X buttons (back/forward),
/// pointer movement, or vertical/horizontal wheel input. Unknown buttons return `None` so they
/// are never mis-delivered as a left click.
pub(crate) fn build_mouse_fastpath_event(
    x: u16,
    y: u16,
    button: u8,
    action: &str,
    wheel_delta: i16,
) -> Option<FastPathInputEvent> {
    match action {
        "move" => Some(FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0,
            x_position: x,
            y_position: y,
        })),
        "down" | "up" => {
            let down = action == "down";
            let mouse_flags = match button {
                0 => Some(PointerFlags::LEFT_BUTTON),
                1 => Some(PointerFlags::MIDDLE_BUTTON_OR_WHEEL),
                2 => Some(PointerFlags::RIGHT_BUTTON),
                _ => None,
            };
            if let Some(mut flags) = mouse_flags {
                if down {
                    flags |= PointerFlags::DOWN;
                }
                return Some(FastPathInputEvent::MouseEvent(MousePdu {
                    flags,
                    number_of_wheel_rotation_units: 0,
                    x_position: x,
                    y_position: y,
                }));
            }
            let x_flags = match button {
                3 => Some(if down {
                    PointerXFlags::DOWN | PointerXFlags::BUTTON1
                } else {
                    PointerXFlags::BUTTON1
                }),
                4 => Some(if down {
                    PointerXFlags::DOWN | PointerXFlags::BUTTON2
                } else {
                    PointerXFlags::BUTTON2
                }),
                _ => None,
            };
            x_flags.map(|flags| {
                FastPathInputEvent::MouseEventEx(MouseXPdu {
                    flags,
                    x_position: x,
                    y_position: y,
                })
            })
        }
        "wheel" | "hwheel" => {
            let clamped = wheel_delta.clamp(-255, 255);
            if clamped == 0 {
                return None;
            }
            let mut flags = if action == "wheel" {
                PointerFlags::VERTICAL_WHEEL
            } else {
                PointerFlags::HORIZONTAL_WHEEL
            };
            if clamped < 0 {
                flags |= PointerFlags::WHEEL_NEGATIVE;
            }
            Some(FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: clamped,
                x_position: x,
                y_position: y,
            }))
        }
        _ => None,
    }
}

/// Drop X-button (`MouseEventEx`) events when the server did not advertise `MOUSEX` support,
/// so older servers never receive a Fast-Path input type they cannot decode.
fn filter_supported_fastpath_events(
    events: Vec<FastPathInputEvent>,
    input_flags: InputFlags,
) -> Vec<FastPathInputEvent> {
    if input_flags.contains(InputFlags::MOUSEX) {
        return events;
    }
    events
        .into_iter()
        .filter(|ev| !matches!(ev, FastPathInputEvent::MouseEventEx(..)))
        .collect()
}

/// Build RDP Fast-Path lock-key synchronize flags from local Caps/Num/Scroll Lock states.
pub fn build_sync_flags(scroll: bool, num: bool, caps: bool) -> SynchronizeFlags {
    let mut flags = SynchronizeFlags::empty();
    if scroll {
        flags |= SynchronizeFlags::SCROLL_LOCK;
    }
    if num {
        flags |= SynchronizeFlags::NUM_LOCK;
    }
    if caps {
        flags |= SynchronizeFlags::CAPS_LOCK;
    }
    flags
}

/// Derive a safe ASCII RDPDR share name from a folder path.
pub fn sanitize_drive_name(path: &Path) -> String {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("MistShare");
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(24)
        .collect();
    if clean.is_empty() {
        "MistShare".to_string()
    } else {
        clean
    }
}

/// Normalize a user-provided folder path and verify it is an existing directory.
/// Strips Windows verbatim `\\?\` prefix because `RedirectedDrive::new` requires a normal drive-letter path.
pub fn normalize_share_folder(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    let canon = std::fs::canonicalize(&path).unwrap_or(path);
    let cleaned = {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if rest.starts_with("UNC\\") {
                return None;
            }
            PathBuf::from(rest)
        } else {
            canon
        }
    };
    if cleaned.is_dir() {
        Some(cleaned)
    } else {
        None
    }
}

#[cfg(windows)]
fn build_rdpdr_channel(folder: &Path) -> Result<ironrdp_rdpdr::Rdpdr> {
    let drive_name = sanitize_drive_name(folder);
    let drive = ironrdp_rdpdr_native::RedirectedDrive::new(1, drive_name, folder, false)
        .map_err(|e| anyhow!("無效的共享資料夾：{e:?}"))?;
    let product = ironrdp_rdpdr_native::WindowsRdpdrBackendFactory::new(drive)
        .build_rdpdr_backend()
        .map_err(|e| anyhow!("初始化資料夾共享失敗：{e}"))?;
    let (backend, drives) = product.into_parts();
    let initial_drives: Vec<(u32, String)> = drives.into_iter().map(|d| d.into_parts()).collect();
    Ok(ironrdp_rdpdr::Rdpdr::new(backend, "MistRDP".to_owned()).with_drives(Some(initial_drives)))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn build_rdpdr_channel(folder: &Path) -> Result<ironrdp_rdpdr::Rdpdr> {
    let drive_name = sanitize_drive_name(folder);
    let folder_str = folder
        .to_str()
        .ok_or_else(|| anyhow!("共享資料夾路徑包含不支援的字元"))?
        .to_owned();
    let product = ironrdp_rdpdr_native::backend::NixRdpdrBackendFactory::new(folder_str)
        .with_drive(1, drive_name)
        .build_rdpdr_backend()
        .map_err(|e| anyhow!("初始化資料夾共享失敗：{e}"))?;
    let (backend, drives) = product.into_parts();
    let initial_drives: Vec<(u32, String)> = drives.into_iter().map(|d| d.into_parts()).collect();
    Ok(ironrdp_rdpdr::Rdpdr::new(backend, "MistRDP".to_owned()).with_drives(Some(initial_drives)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct CaptureRegion {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

#[derive(Debug, Clone)]
pub struct FrameSnapshot {
    pub width: u16,
    pub height: u16,
    pub full_width: u16,
    pub full_height: u16,
    pub frame_seq: u64,
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionHash {
    pub width: u16,
    pub height: u16,
    pub frame_seq: u64,
    pub hash: u64,
}

#[derive(Debug, Clone)]
pub enum SessionLifecycleEvent {
    Connecting,
    Connected {
        width: u16,
        height: u16,
        cert_fingerprint: String,
    },
    Resized {
        width: u16,
        height: u16,
    },
    /// RDP `TS_LOGON_ERRORS_INFO` logon notice changed (`Some` while the server says a logon
    /// notice such as "waiting for the signed-in user to allow this logon" is active).
    LogonNotice {
        notice: Option<String>,
    },
    Disconnected,
    Error {
        code: String,
        message: String,
    },
}

/// Outcome of an RDP `TS_LOGON_ERRORS_INFO` (`ActiveStageOutput::LogonErrors`) notification
/// for an automation session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogonErrorAction {
    /// Informational / waiting notice (or a warning that must not end the connection),
    /// exposed through the session's `logon_notice` field while the session stays usable.
    Notice(String),
    /// Clear any previously reported logon notice.
    Clear,
    /// The user signed in on the remote computer refused this logon.
    ConsentDenied(String),
    /// Definite rejection (bad credentials, locked, disabled, no permission) that ends the
    /// automation session with an existing automation error code.
    Failure(&'static str, String),
}

/// What the session loop should do with a logon notification. GUI connections always get
/// `WarnOnly` so a manual RDP tab keeps the original behaviour (server-side prompts such as
/// "change your expired password" or "another user is signed in" remain on screen).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogonErrorDisposition {
    WarnOnly,
    Notice(String),
    Clear,
    ConsentDenied(String),
    Failure(&'static str, String),
}

fn ntstatus_logon_action(status: u32) -> LogonErrorAction {
    match status {
        0xC000_0234 => LogonErrorAction::Failure(
            "account_locked",
            format!("帳號已被鎖定 (0x{status:08X})"),
        ),
        0xC000_006D | 0xC000_006A => LogonErrorAction::Failure(
            "auth_failed",
            format!("帳號或密碼錯誤 (0x{status:08X})"),
        ),
        0xC000_0072 => LogonErrorAction::Failure(
            "auth_failed",
            format!("帳號已被停用 (0x{status:08X})"),
        ),
        0xC000_015B | 0xC000_0022 => LogonErrorAction::Failure(
            "no_remote_permission",
            format!("帳號沒有遠端登入權限 (0x{status:08X})"),
        ),
        // Password expired / must be changed: the remote logon screen can still let the user
        // change it, so keep the connection and only surface the notice.
        0xC000_0224 => LogonErrorAction::Notice("password_change_required".to_string()),
        0xC000_0071 => LogonErrorAction::Notice("password_expired".to_string()),
        // Unknown NTSTATUS: keep the connection so the caller can look at the remote screen.
        other => LogonErrorAction::Notice(format!("ntstatus_0x{other:08x}")),
    }
}

/// Pure mapping from ironrdp-pdu logon error notifications onto automation session semantics.
/// `error_data` is taken into account: `LOGON_WARNING`, `LOGON_FAILED_UPDATE_PASSWORD` and
/// `LOGON_FAILED_OTHER` are never treated as a fatal rejection.
pub fn classify_logon_error(
    err: &ironrdp_pdu::rdp::session_info::LogonErrorsInfo,
) -> LogonErrorAction {
    use ironrdp_pdu::rdp::session_info::{
        LogonErrorNotificationData as D, LogonErrorNotificationDataErrorCode as C,
        LogonErrorNotificationType as T,
    };

    let by_type = match err.error_type {
        T::SessionContinue => LogonErrorAction::Notice("session_continue".to_string()),
        T::SessionBusyOptions => LogonErrorAction::Notice("session_busy_options".to_string()),
        T::BumpOptions => LogonErrorAction::Notice("bump_options".to_string()),
        T::ReconnectOptions => LogonErrorAction::Notice("reconnect_options".to_string()),
        T::SessionTerminate => LogonErrorAction::Clear,
        T::DisconnectRefused => LogonErrorAction::ConsentDenied(
            "遠端使用者拒絕了這次登入請求".to_string(),
        ),
        T::NoPermission => LogonErrorAction::Failure(
            "no_remote_permission",
            "遠端主機拒絕此帳號登入".to_string(),
        ),
        T::AccessDenied => LogonErrorAction::Failure(
            "no_remote_permission",
            "遠端主機拒絕此帳號登入".to_string(),
        ),
        T::NtStatus(status) => ntstatus_logon_action(status),
    };

    if let D::ErrorCode(code) = &err.error_data {
        match *code {
            // Warning-class data never ends the transfer, whatever the type says.
            C::Warning => return LogonErrorAction::Notice("logon_warning".to_string()),
            C::FailedUpdatePassword => {
                return LogonErrorAction::Notice("password_change_required".to_string());
            }
            C::FailedOther => return LogonErrorAction::Notice("logon_failed_other".to_string()),
            C::FailedBadPassword => {
                // An explicit bad-password category: only an otherwise-unknown NTSTATUS or
                // AccessDenied becomes auth_failed; definite failures and waiting notices stay.
                match (&err.error_type, &by_type) {
                    (T::AccessDenied, _) => {
                        return LogonErrorAction::Failure(
                            "auth_failed",
                            "帳號或密碼錯誤 (LOGON_FAILED_BAD_PASSWORD)".to_string(),
                        );
                    }
                    (T::NtStatus(_), LogonErrorAction::Notice(t))
                        if t.starts_with("ntstatus_") =>
                    {
                        return LogonErrorAction::Failure(
                            "auth_failed",
                            format!("帳號或密碼錯誤 ({t})"),
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    by_type
}

/// Apply the connection-mode policy: manual GUI RDP connections keep the historical
/// warn-and-stay-connected behaviour; only automation sessions turn notifications into
/// notices/errors.
pub fn logon_error_disposition(
    err: &ironrdp_pdu::rdp::session_info::LogonErrorsInfo,
    automation: bool,
) -> LogonErrorDisposition {
    if !automation {
        return LogonErrorDisposition::WarnOnly;
    }
    match classify_logon_error(err) {
        LogonErrorAction::Notice(t) => LogonErrorDisposition::Notice(t),
        LogonErrorAction::Clear => LogonErrorDisposition::Clear,
        LogonErrorAction::ConsentDenied(m) => LogonErrorDisposition::ConsentDenied(m),
        LogonErrorAction::Failure(c, m) => LogonErrorDisposition::Failure(c, m),
    }
}

pub type CertVerifier = Arc<dyn Fn(&str) -> std::result::Result<(), String> + Send + Sync>;
pub type SessionObserver = Arc<dyn Fn(SessionLifecycleEvent) + Send + Sync>;

#[derive(Clone, Deserialize)]
pub struct ConnectParams {
    pub session_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub password: String,
    pub width: u16,
    pub height: u16,
    pub clipboard_enabled: bool,
    pub audio_enabled: bool,
    pub lossless_quality: bool,
    pub shared_folder: Option<String>,
    pub accept_self_signed_tls: bool,
    /// Desktop scale factor in percent (100-500). The UI sends the display's pixel ratio in
    /// auto-size mode so the remote UI is drawn at the local logical size, not tiny.
    #[serde(default = "default_desktop_scale")]
    pub scale: u32,
    /// Isolated background automation session: skips GUI StreamHub frames/clipboard registration.
    #[serde(skip)]
    pub automation: bool,
    /// Optional TLS certificate SHA-256 TOFU verifier invoked before credentials are transmitted.
    #[serde(skip)]
    pub cert_verifier: Option<CertVerifier>,
    /// Optional lifecycle observer for programmatic callers (Automation API).
    #[serde(skip)]
    pub observer: Option<SessionObserver>,
}

impl core::fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("session_id", &self.session_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"[REDACTED]")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("scale", &self.scale)
            .field("automation", &self.automation)
            .finish()
    }
}

impl Drop for ConnectParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn default_desktop_scale() -> u32 {
    100
}

/// Clamp to the range the protocol accepts.
fn normalize_desktop_scale(scale: u32) -> u32 {
    scale.clamp(100, 500)
}

#[derive(Debug)]
pub enum SessionInput {
    Quality { lossless: bool, reply: oneshot::Sender<bool> },
    FastPath(Vec<FastPathInputEvent>),
    Clipboard {
        message: ClipboardMessage,
        /// True only for the synthetic empty FormatList sent to finish MonitorReady while
        /// local clipboard IO was blocked. It must never advance `last_forwarded_seq`.
        from_protocol_reply: bool,
    },
    CancelPaste,
    SyncClipboard,
    Resize { width: u16, height: u16, scale: u32 },
    Snapshot {
        region: Option<CaptureRegion>,
        hide_cursor: bool,
        reply: oneshot::Sender<Result<FrameSnapshot>>,
    },
    HashRegion {
        region: Option<CaptureRegion>,
        reply: oneshot::Sender<Result<RegionHash>>,
    },
    Disconnect,
}

#[derive(Clone)]
struct SessionClipboardProxy {
    tx: mpsc::UnboundedSender<SessionInput>,
}

impl core::fmt::Debug for SessionClipboardProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionClipboardProxy").finish()
    }
}

impl SessionClipboardProxy {
    /// Enqueue the MonitorReady handshake reply without local clipboard data.
    fn send_protocol_format_list_empty(&self) {
        let _ = self.tx.send(SessionInput::Clipboard {
            message: ClipboardMessage::SendInitiateCopy(Vec::new()),
            from_protocol_reply: true,
        });
    }
}

impl ClipboardMessageProxy for SessionClipboardProxy {
    fn send_clipboard_message(&self, message: ClipboardMessage) {
        let _ = self.tx.send(SessionInput::Clipboard {
            message,
            from_protocol_reply: false,
        });
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipboardMessageOrigin {
    /// Snapshot/empty indication from the native OS clipboard backend, including a genuine
    /// user clipboard clear. When active+foreground this may commit the OS sequence.
    LocalClipboardSnapshot,
    /// Synthetic empty FormatList used only to finish the MonitorReady handshake.
    ProtocolFormatListReply,
}

#[cfg(windows)]
fn should_record_forwarded_clipboard_seq(
    origin: ClipboardMessageOrigin,
    is_active_tab: bool,
    is_copy_msg: bool,
    clipboard_io_allowed: bool,
) -> bool {
    origin == ClipboardMessageOrigin::LocalClipboardSnapshot
        && is_active_tab
        && is_copy_msg
        && clipboard_io_allowed
}

static NEXT_SESSION_GEN: AtomicU64 = AtomicU64::new(1);

struct SessionHandle {
    generation: u64,
    tx: mpsc::UnboundedSender<SessionInput>,
    audio_enabled: Arc<AtomicBool>,
    frame_seq: Arc<AtomicU64>,
    frame_notify: Arc<Notify>,
}

#[derive(Clone)]
pub struct RdpManager {
    sessions: Arc<Mutex<HashMap<String, SessionHandle>>>,
    selected_tab: Arc<Mutex<Option<String>>>,
    active_clip_gen: Arc<AtomicU64>,
    clipboard_foreground: Arc<AtomicBool>,
    hub: StreamHub,
    rt: TokioHandle,
}

/// Minimal bounds-checked ASN.1 DER TLV reader: returns `(tag, value_slice, remainder)`.
fn read_asn1_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len0 = input[1];
    let (len, header_len) = if len0 < 0x80 {
        (usize::from(len0), 2usize)
    } else {
        let num_bytes = usize::from(len0 & 0x7F);
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

/// Extract the raw `subjectPublicKey` bit-string bytes (without leading unused-bits octet)
/// from an X.509 certificate DER blob for CredSSP `pubKeyAuth`.
///
/// Unlike strict `x509-cert` DER parsers, this skips non-key fields (`issuer`, `validity`,
/// `subject`) by TLV length so LAN Windows Server self-signed RDP certificates containing
/// non-canonical encodings (e.g. `_` inside `PrintableString` CN) succeed reliably.
pub fn extract_spki_public_key_from_cert_der(der: &[u8]) -> Option<Vec<u8>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_body, _) = read_asn1_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serial, sig, issuer, validity, subject, spki, ... }
    let (tbs_tag, mut tbs, _) = read_asn1_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_asn1_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, rest) = read_asn1_tlv(tbs)?;
        tbs = rest;
    }
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT STRING }
    let (spki_tag, spki_body, _) = read_asn1_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let (_, _, spki_rest) = read_asn1_tlv(spki_body)?;
    let (bs_tag, bs_val, _) = read_asn1_tlv(spki_rest)?;
    if bs_tag != 0x03 || bs_val.len() < 2 || bs_val[0] != 0 {
        return None;
    }
    Some(bs_val[1..].to_vec())
}

pub fn sha256_cert_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Upgrade an RDP TCP stream using the OS-native TLS engine (Windows Schannel / macOS SecureTransport)
/// so LAN Windows Servers with self-signed certs, static RSA cipher suites, non-DNS NetBIOS names,
/// or legacy TLS versions connect just like native `mstsc.exe`.
async fn upgrade_rdp_tls(
    stream: TcpStream,
    host: &str,
    accept_self_signed: bool,
) -> Result<(tokio_native_tls::TlsStream<TcpStream>, Vec<u8>, String)> {
    let mut builder = tokio_native_tls::native_tls::TlsConnector::builder();
    if accept_self_signed {
        builder.danger_accept_invalid_certs(true);
        builder.danger_accept_invalid_hostnames(true);
        builder.use_sni(false);
        builder.min_protocol_version(Some(tokio_native_tls::native_tls::Protocol::Tlsv10));
    }
    let native_connector = builder
        .build()
        .map_err(|e| anyhow!("TLS 初始化失敗：{e}"))?;
    let connector = tokio_native_tls::TlsConnector::from(native_connector);

    let tls_stream = connector
        .connect(host, stream)
        .await
        .map_err(|e| anyhow!("TLS 連線失敗：{e}"))?;

    let peer_cert = tls_stream
        .get_ref()
        .peer_certificate()
        .map_err(|e| anyhow!("讀取伺服器憑證失敗：{e}"))?
        .ok_or_else(|| anyhow!("伺服器未提供 TLS 憑證"))?;

    let cert_der = peer_cert
        .to_der()
        .map_err(|e| anyhow!("匯出伺服器憑證 DER 失敗：{e}"))?;

    let cert_fingerprint = sha256_cert_fingerprint(&cert_der);
    let server_public_key = extract_spki_public_key_from_cert_der(&cert_der)
        .ok_or_else(|| anyhow!("無法從伺服器 TLS 憑證解析公鑰"))?;

    Ok((tls_stream, server_public_key, cert_fingerprint))
}

/// Machine-readable error codes for Automation API callers.
pub fn classify_automation_error(raw: &str) -> (&'static str, String) {
    let lower = raw.to_lowercase();

    if lower.contains("[cert_mismatch]") {
        let detail = raw
            .split("[CERT_MISMATCH]")
            .nth(1)
            .map(|s| s.split(" | ").next().unwrap_or(s).trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("遠端憑證指紋已變更");
        return ("cert_fingerprint_mismatch", detail.to_string());
    }
    if lower.contains("[logon_consent_denied]") {
        return ("consent_denied", "遠端使用者拒絕了這次登入請求".to_string());
    }
    if lower.contains("[no_remote_permission]") {
        return ("no_remote_permission", "帳號沒有遠端登入權限".to_string());
    }
    if lower.contains("[account_locked]") {
        return ("account_locked", "帳號已被鎖定".to_string());
    }
    if lower.contains("tcp 連線失敗")
        || lower.contains("連線逾時")
        || lower.contains("failed to lookup address")
        || lower.contains("no such host")
    {
        let short = raw.split(" | ").next().unwrap_or(raw).trim();
        return ("host_unreachable", format!("無法連線至主機：{short}"));
    }
    if lower.contains("account_locked_out")
        || lower.contains("accountlockedout")
        || lower.contains("account locked")
        || lower.contains("0xc0000234")
    {
        return ("account_locked", "帳號已被鎖定".to_string());
    }
    if lower.contains("logon_type_not_granted")
        || lower.contains("logontypenotgranted")
        || lower.contains("0xc000015b")
        || lower.contains("errinfo_logon_type_not_granted")
        || lower.contains("insufficient_privileges")
        || lower.contains("insufficient access privileges")
        || lower.contains("remote desktop users")
        || lower.contains("not allowed to sign in remotely")
        || lower.contains("not licensed to accept remote connections")
        || lower.contains("errinfo_denied_by_server")
        || lower.contains("server denied the connection")
        || lower.contains("denied the connection")
        || lower.contains("0x00000005")
        || lower.contains("0xc0000022")
        || lower.contains("access_denied")
        || lower.contains("accessdenied")
        || lower.contains("access denied")
    {
        return ("no_remote_permission", "帳號沒有遠端登入權限".to_string());
    }
    if lower.contains("password_expired")
        || lower.contains("passwordexpired")
        || lower.contains("password expired")
        || lower.contains("password_must_change")
        || lower.contains("0xc0000071")
        || lower.contains("0xc0000224")
    {
        return ("auth_failed", "密碼已過期或需要變更".to_string());
    }
    if lower.contains("account_disabled")
        || lower.contains("accountdisabled")
        || lower.contains("account disabled")
        || lower.contains("0xc0000072")
    {
        return ("auth_failed", "帳號已被停用".to_string());
    }
    if lower.contains("logon_failure")
        || lower.contains("logonfailure")
        || lower.contains("logon_denied")
        || lower.contains("logondenied")
        || lower.contains("logon failed")
        || lower.contains("logon error")
        || lower.contains("0xc000006d")
        || lower.contains("0xc000006a")
        || lower.contains("0x8009030c")
        || lower.contains("wrong_password")
        || lower.contains("wrongpassword")
        || lower.contains("invalid_credentials")
        || lower.contains("invalidcredentials")
        || lower.contains("invalid credentials")
        || lower.contains("saved user credentials")
        || lower.contains("enter their credentials")
        || lower.contains("fresh credentials")
        || lower.contains("bad_password")
        || lower.contains("credssp")
        || lower.contains("ntlm")
        || lower.contains("errinfo_logon")
        || lower.contains("authentication")
        || lower.contains("[auth_failed]")
    {
        return ("auth_failed", "帳號或密碼錯誤".to_string());
    }
    if lower.contains("連線逾時")
        || lower.contains("timed out")
        || lower.contains("tcp 連線失敗")
        || lower.contains("connection refused")
        || lower.contains("unreachable")
        || lower.contains("dns")
        || lower.contains("no such host")
        || lower.contains("failed to lookup address")
    {
        let short = raw.split(" | ").next().unwrap_or(raw).trim();
        return ("host_unreachable", format!("無法連線至主機：{short}"));
    }

    let short = raw.split(" | ").next().unwrap_or(raw).trim();
    ("rdp_error", short.to_string())
}

/// Classify IronRDP / CredSSP / network errors into clear user-facing codes & messages.
pub fn classify_error_text(raw: &str) -> (&'static str, String) {
    let lower = raw.to_lowercase();

    if lower.contains("account_locked_out")
        || lower.contains("accountlockedout")
        || lower.contains("account locked")
        || lower.contains("0xc0000234")
    {
        return ("AUTH_FAILED", "帳號已被鎖定".to_string());
    }
    if lower.contains("logon_type_not_granted")
        || lower.contains("logontypenotgranted")
        || lower.contains("0xc000015b")
        || lower.contains("errinfo_logon_type_not_granted")
        || lower.contains("insufficient_privileges")
        || lower.contains("insufficient access privileges")
        || lower.contains("remote desktop users")
        || lower.contains("not allowed to sign in remotely")
        || lower.contains("server denied the connection")
    {
        return ("AUTH_FAILED", "帳號沒有遠端登入權限".to_string());
    }
    if lower.contains("password_expired")
        || lower.contains("passwordexpired")
        || lower.contains("password expired")
        || lower.contains("password_must_change")
        || lower.contains("0xc0000071")
        || lower.contains("0xc0000224")
    {
        return ("AUTH_FAILED", "密碼已過期或需要變更".to_string());
    }
    if lower.contains("account_disabled")
        || lower.contains("accountdisabled")
        || lower.contains("account disabled")
        || lower.contains("0xc0000072")
    {
        return ("AUTH_FAILED", "帳號已被停用".to_string());
    }
    if lower.contains("logon_failure")
        || lower.contains("logonfailure")
        || lower.contains("logon_denied")
        || lower.contains("logondenied")
        || lower.contains("logon failed")
        || lower.contains("logon error")
        || lower.contains("0xc000006d")
        || lower.contains("0xc000006a")
        || lower.contains("0x8009030c")
        || lower.contains("wrong_password")
        || lower.contains("wrongpassword")
        || lower.contains("invalid_credentials")
        || lower.contains("invalidcredentials")
        || lower.contains("invalid credentials")
        || lower.contains("saved user credentials")
        || lower.contains("enter their credentials")
        || lower.contains("fresh credentials")
        || lower.contains("bad_password")
        || lower.contains("access_denied")
        || lower.contains("accessdenied")
        || lower.contains("access denied")
        || lower.contains("0xc0000022")
        || lower.contains("credssp")
        || lower.contains("ntlm")
        || lower.contains("errinfo_logon")
        || lower.contains("authentication")
        || lower.contains("[auth_failed]")
    {
        return ("AUTH_FAILED", "帳號或密碼錯誤".to_string());
    }
    if lower.contains("連線逾時") || lower.contains("timed out") {
        return ("TIMEOUT", "連線逾時".to_string());
    }
    if lower.contains("tls") || lower.contains("certificate") || lower.contains("憑證") {
        let short = raw.split(" | ").next().unwrap_or(raw).trim();
        let detail: String = short.chars().take(180).collect();
        let msg = if detail.is_empty() {
            "TLS 連線失敗".to_string()
        } else if detail.starts_with("TLS") {
            detail
        } else {
            format!("TLS 連線失敗：{detail}")
        };
        return ("TLS_ERROR", msg);
    }
    if lower.contains("tcp 連線失敗")
        || lower.contains("connection refused")
        || lower.contains("unreachable")
        || lower.contains("dns")
    {
        return ("NETWORK_ERROR", format!("無法連線至主機：{raw}"));
    }

    if lower.contains("disconnect provider ultimatum") {
        return (
            "DISCONNECTED_BY_SERVER",
            "遠端伺服器主動關閉連線（請確認主機端 RDP 權限、顯示設定或登入狀態）".to_string(),
        );
    }

    let short = raw.split(" | ").next().unwrap_or(raw).trim();
    ("ERROR", short.to_string())
}

impl RdpManager {
    pub fn new(hub: StreamHub, rt: TokioHandle) -> Self {
        let manager = Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            selected_tab: Arc::new(Mutex::new(None)),
            active_clip_gen: Arc::new(AtomicU64::new(0)),
            clipboard_foreground: Arc::new(AtomicBool::new(true)),
            hub,
            rt,
        };
        let input = manager.clone();
        manager
            .hub
            .set_input_sink(Arc::new(move |frame| input.handle_ws_input(frame)));
        manager
    }

    /// Keyboard frames from the WebView arrive over the ordered loopback socket:
    /// `0x10 | sid_len u16 | sid | scancode | flags(1=extended,2=pressed)` and
    /// `0x11 | sid_len u16 | sid | code_unit u16 | pressed` and
    /// `0x12 | sid_len u16 | sid | x u16 | y u16 | button | action(0 move,1 down,2 up,3 wheel,4 hwheel) | delta i16`.
    fn handle_ws_input(&self, frame: &[u8]) {
        let (Some(&kind), Some(len)) = (frame.first(), frame.get(1..3)) else { return };
        let sid_end = 3 + u16::from_le_bytes([len[0], len[1]]) as usize;
        let (Some(sid), Some(body)) = (
            frame.get(3..sid_end).and_then(|b| std::str::from_utf8(b).ok()),
            frame.get(sid_end..),
        ) else { return };
        match (kind, body) {
            (0x10, [sc, flags]) => self.send_key(sid, *sc, flags & 1 != 0, flags & 2 != 0),
            (0x11, [lo, hi, pressed]) => {
                self.send_unicode(sid, u16::from_le_bytes([*lo, *hi]), *pressed != 0)
            }
            (0x12, [x0, x1, y0, y1, button, action, d0, d1]) => {
                let action = match action {
                    0 => "move",
                    1 => "down",
                    2 => "up",
                    3 => "wheel",
                    4 => "hwheel",
                    _ => return,
                };
                self.send_mouse(
                    sid,
                    u16::from_le_bytes([*x0, *x1]),
                    u16::from_le_bytes([*y0, *y1]),
                    *button,
                    action,
                    i16::from_le_bytes([*d0, *d1]),
                );
            }
            _ => {}
        }
    }

    pub fn set_active_session(&self, session_id: Option<&str>) {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Always lock sessions before selected_tab, including during registration.
        let mut selected = self.selected_tab.lock().unwrap_or_else(|e| e.into_inner());
        let generation = session_id.and_then(|sid| map.get(sid)).map_or(0, |h| h.generation);
        #[cfg(target_os = "macos")]
        let _publication = crate::mac_clipboard::publication_guard();
        let old = self.active_clip_gen.swap(generation, Ordering::AcqRel);
        if old != generation {
            if let Some(previous) = selected.as_ref().and_then(|sid| map.get(sid)) {
                let _ = previous.tx.send(SessionInput::CancelPaste);
            }
            if let Some(current) = session_id.and_then(|sid| map.get(sid)) {
                let _ = current.tx.send(SessionInput::SyncClipboard);
            }
        }
        *selected = session_id.map(str::to_owned);
    }

    /// Main window focus gate for RDP clipboard forwarding/resync. Losing focus must stop
    /// background host->remote transfers; regaining it triggers `sync_clipboard` from main.rs.
    pub fn set_clipboard_foreground(&self, focused: bool) {
        self.clipboard_foreground.store(focused, Ordering::Release);
    }

    /// Re-sync local clipboard to the active session if OS clipboard changed while unfocused/inactive.
    #[cfg(windows)]
    pub fn sync_clipboard(&self, session_id: &str) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(h) = map.get(session_id) {
                let _ = h.tx.send(SessionInput::SyncClipboard);
            }
        }
    }

    fn register_clipboard(&self, sid: &str, generation: u64) {
        let selected = self.selected_tab.lock().unwrap_or_else(|e| e.into_inner());
        if selected.as_deref() == Some(sid) {
            #[cfg(target_os = "macos")]
            let _publication = crate::mac_clipboard::publication_guard();
            self.active_clip_gen.store(generation, Ordering::Release);
        }
    }

    pub fn connect(&self, params: ConnectParams) -> Result<()> {
        let sid = params.session_id.clone();
        self.disconnect(&sid);

        let generation = NEXT_SESSION_GEN.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let audio_enabled = Arc::new(AtomicBool::new(params.audio_enabled));
        let frame_seq = Arc::new(AtomicU64::new(0));
        let frame_notify = Arc::new(Notify::new());
        {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                sid.clone(),
                SessionHandle {
                    generation,
                    tx: tx.clone(),
                    audio_enabled: audio_enabled.clone(),
                    frame_seq: frame_seq.clone(),
                    frame_notify: frame_notify.clone(),
                },
            );
            if !params.automation {
                self.register_clipboard(&sid, generation);
            }
        }

        let hub = self.hub.clone();
        let sessions = self.sessions.clone();
        let active_clip_gen = self.active_clip_gen.clone();
        let clipboard_foreground = self.clipboard_foreground.clone();

        self.rt.spawn(async move {
            let mut rx = rx;
            let mut params = params;
            let is_auto = params.automation;
            let observer = params.observer.clone();
            let first_params = params.clone();
            let mut outcome = AssertUnwindSafe(run_session(
                first_params,
                generation,
                active_clip_gen.clone(),
                clipboard_foreground.clone(),
                tx.clone(),
                &mut rx,
                hub.clone(),
                audio_enabled.clone(),
                frame_seq.clone(),
                frame_notify.clone(),
                true,
            ))
            .catch_unwind()
            .await;

            // RemoteFX / EGFX mode produced a black screen: retry once in classic lossless mode
            // without EGFX so incompatible servers fall back cleanly.
            let black_screen = matches!(&outcome, Ok(Err(e)) if format!("{e:#}").contains(NO_GRAPHICS_MARK));
            if black_screen {
                info!(session_id = %sid, "Retrying session in classic lossless mode (EGFX disabled) after black screen");
                params.lossless_quality = true;
                let retry_params = params.clone();
                params.password.zeroize();
                outcome = AssertUnwindSafe(run_session(
                    retry_params,
                    generation,
                    active_clip_gen.clone(),
                    clipboard_foreground.clone(),
                    tx.clone(),
                    &mut rx,
                    hub.clone(),
                    audio_enabled,
                    frame_seq.clone(),
                    frame_notify.clone(),
                    false,
                ))
                .catch_unwind()
                .await;
            }
            params.password.zeroize();

            match outcome {
                Ok(Ok(())) => {
                    if let Some(ref obs) = observer {
                        obs(SessionLifecycleEvent::Disconnected);
                    }
                    if !is_auto {
                        hub.send_status(&SessionStatusPayload {
                            session_id: &sid,
                            state: "disconnected",
                            code: None,
                            message: "已中斷連線",
                            width: params.width,
                            height: params.height,
                            rtt_ms: None,
                        });
                    }
                }
                Ok(Err(err)) => {
                    let full_detail = format!("{err:?} | {err:#}");
                    error!(session_id = %sid, detail = %full_detail, "RDP session ended with error");
                    if let Some(ref obs) = observer {
                        let (auto_code, auto_msg) = classify_automation_error(&full_detail);
                        obs(SessionLifecycleEvent::Error {
                            code: auto_code.to_string(),
                            message: auto_msg,
                        });
                    }
                    if !is_auto {
                        let (code, friendly) = classify_error_text(&full_detail);
                        hub.send_status(&SessionStatusPayload {
                            session_id: &sid,
                            state: "error",
                            code: Some(code),
                            message: &friendly,
                            width: params.width,
                            height: params.height,
                            rtt_ms: None,
                        });
                    }
                }
                Err(panic_payload) => {
                    let msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                        (*s).to_string()
                    } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                        s.clone()
                    } else {
                        "內部錯誤".to_string()
                    };
                    error!(session_id = %sid, panic = %msg, "RDP session task panicked");
                    if let Some(ref obs) = observer {
                        obs(SessionLifecycleEvent::Error {
                            code: "internal_error".to_string(),
                            message: format!("內部錯誤：{msg}"),
                        });
                    }
                    if !is_auto {
                        hub.send_status(&SessionStatusPayload {
                            session_id: &sid,
                            state: "error",
                            code: Some("INTERNAL"),
                            message: &format!("內部錯誤：{msg}"),
                            width: params.width,
                            height: params.height,
                            rtt_ms: None,
                        });
                    }
                }
            }

            frame_notify.notify_waiters();
            if let Ok(mut map) = sessions.lock() {
                if map.get(&sid).is_some_and(|h| h.generation == generation) {
                    map.remove(&sid);
                    if active_clip_gen.load(Ordering::Acquire) == generation {
                        #[cfg(target_os = "macos")]
                        let _publication = crate::mac_clipboard::publication_guard();
                        active_clip_gen.store(0, Ordering::Release);
                    }
                }
            }
        });

        Ok(())
    }

    pub fn disconnect(&self, session_id: &str) {
        if let Ok(mut map) = self.sessions.lock() {
            if let Some(handle) = map.remove(session_id) {
                let _ = handle.tx.send(SessionInput::Disconnect);
                if self.active_clip_gen.load(Ordering::Acquire) == handle.generation {
                    #[cfg(target_os = "macos")]
                    let _publication = crate::mac_clipboard::publication_guard();
                    self.active_clip_gen.store(0, Ordering::Release);
                }
            }
        }
    }

    pub fn set_audio_enabled(&self, session_id: &str, enabled: bool) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(handle) = map.get(session_id) {
                handle.audio_enabled.store(enabled, Ordering::Relaxed);
            }
        }
    }

    pub fn send_key(&self, session_id: &str, scancode: u8, extended: bool, pressed: bool) {
        let mut flags = KeyboardFlags::empty();
        if !pressed {
            flags |= KeyboardFlags::RELEASE;
        }
        if extended {
            flags |= KeyboardFlags::EXTENDED;
        }
        self.send_fastpath(
            session_id,
            vec![FastPathInputEvent::KeyboardEvent(flags, scancode)],
        );
    }

    pub fn send_unicode(&self, session_id: &str, code_unit: u16, pressed: bool) {
        let flags = if pressed {
            KeyboardFlags::empty()
        } else {
            KeyboardFlags::RELEASE
        };
        self.send_fastpath(
            session_id,
            vec![FastPathInputEvent::UnicodeKeyboardEvent(flags, code_unit)],
        );
    }

    pub fn send_mouse(
        &self,
        session_id: &str,
        x: u16,
        y: u16,
        button: u8,
        action: &str,
        wheel_delta: i16,
    ) {
        let Some(event) = build_mouse_fastpath_event(x, y, button, action, wheel_delta) else {
            return;
        };
        self.send_fastpath(session_id, vec![event]);
    }

    pub fn send_ctrl_alt_del(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1D),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x53),
            FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x53,
            ),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1D),
        ];
        self.send_fastpath(session_id, events);
    }

    pub fn send_fastpath_checked(
        &self,
        session_id: &str,
        events: Vec<FastPathInputEvent>,
    ) -> Result<()> {
        let tx = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.get(session_id).map(|h| h.tx.clone())
        }
        .ok_or_else(|| anyhow!("連線不存在或已中斷"))?;
        tx.send(SessionInput::FastPath(events))
            .map_err(|_| anyhow!("連線已中斷"))
    }

    pub fn frame_tracker(&self, session_id: &str) -> Option<(Arc<AtomicU64>, Arc<Notify>)> {
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.get(session_id)
            .map(|h| (h.frame_seq.clone(), h.frame_notify.clone()))
    }

    pub async fn snapshot_frame(
        &self,
        session_id: &str,
        region: Option<CaptureRegion>,
        hide_cursor: bool,
    ) -> Result<FrameSnapshot> {
        let tx = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.get(session_id).map(|h| h.tx.clone())
        }
        .ok_or_else(|| anyhow!("連線不存在或已中斷"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(SessionInput::Snapshot {
            region,
            hide_cursor,
            reply: reply_tx,
        })
        .map_err(|_| anyhow!("連線已中斷"))?;
        tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .map_err(|_| anyhow!("擷取遠端畫面逾時"))?
            .map_err(|_| anyhow!("連線已中斷"))?
    }

    pub async fn hash_region(
        &self,
        session_id: &str,
        region: Option<CaptureRegion>,
    ) -> Result<RegionHash> {
        let tx = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.get(session_id).map(|h| h.tx.clone())
        }
        .ok_or_else(|| anyhow!("連線不存在或已中斷"))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(SessionInput::HashRegion {
            region,
            reply: reply_tx,
        })
        .map_err(|_| anyhow!("連線已中斷"))?;
        tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .map_err(|_| anyhow!("計算畫面雜湊逾時"))?
            .map_err(|_| anyhow!("連線已中斷"))?
    }

    /// Synchronize remote CapsLock / NumLock / ScrollLock LED & input states with local host.
    pub fn sync_locks(&self, session_id: &str, scroll: bool, num: bool, caps: bool) {
        let flags = build_sync_flags(scroll, num, caps);
        self.send_fastpath(session_id, vec![FastPathInputEvent::SyncEvent(flags)]);
    }

    /// Send Pause/Break key using the canonical MS-RDPBCGR EXTENDED1 0x1D + 0x45 sequence.
    pub fn send_pause(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED1, 0x1D),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x45),
            FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED1 | KeyboardFlags::RELEASE,
                0x1D,
            ),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x45),
        ];
        self.send_fastpath(session_id, events);
    }

    /// Send Shift+Win+S to trigger the remote Windows Snipping Tool overlay.
    pub fn send_remote_snip(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x5B),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x2A),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1F),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1F),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x2A),
            FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x5B,
            ),
        ];
        self.send_fastpath(session_id, events);
    }

    /// Native mstsc Ctrl+Alt+Numpad- (active window) / Ctrl+Alt+Numpad+ (full desktop) screenshot.
    pub fn send_remote_screenshot(&self, session_id: &str, active_window_only: bool) {
        let mut events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1D),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x1D),
        ];
        if active_window_only {
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x38));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x37));
            events.push(FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x37,
            ));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38));
        } else {
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38));
            events.push(FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x38,
            ));
            events.push(FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, 0x37));
            events.push(FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x37,
            ));
        }
        self.send_fastpath(session_id, events);
    }

    /// Native mstsc Alt+Home -> remote Start menu (Ctrl+Esc).
    pub fn send_remote_start_menu(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1D),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x01),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x01),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1D),
        ];
        self.send_fastpath(session_id, events);
    }

    /// Native mstsc Alt+Delete -> remote active window system menu (Alt+Space).
    pub fn send_remote_window_menu(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x39),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x39),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38),
        ];
        self.send_fastpath(session_id, events);
    }

    /// Native mstsc Alt+Insert -> cycle remote windows in start order (Alt+Esc).
    pub fn send_remote_cycle_order(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x38),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x01),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x01),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38),
        ];
        self.send_fastpath(session_id, events);
    }

    /// Native mstsc Alt+PageUp / Alt+PageDown -> step remote Alt+Tab switcher while Alt stays held.
    pub fn send_remote_switch_app(&self, session_id: &str, reverse: bool) {
        let events = if reverse {
            vec![
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x2A),
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x0F),
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x0F),
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x2A),
            ]
        } else {
            vec![
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x0F),
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x0F),
            ]
        };
        self.send_fastpath(session_id, events);
    }

    /// Release all modifier keys (Ctrl / Alt / Shift / Win) to prevent stuck keys on focus loss.
    pub fn release_all_modifiers(&self, session_id: &str) {
        let events = vec![
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1D), // LCtrl
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x1D), // RCtrl
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x38), // LAlt
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x38), // RAlt
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x2A), // LShift
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x36), // RShift
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x5B), // LWin
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE, 0x5C), // RWin
        ];
        self.send_fastpath(session_id, events);
    }

    pub async fn set_quality(&self, session_id: &str, lossless: bool) -> bool {
        let tx = self.sessions.lock().unwrap_or_else(|e| e.into_inner())
            .get(session_id).map(|session| session.tx.clone());
        let Some(tx) = tx else { return false };
        let (reply, result) = oneshot::channel();
        if tx.send(SessionInput::Quality { lossless, reply }).is_err() {
            return false;
        }
        result.await.unwrap_or(false)
    }

    pub fn resize(&self, session_id: &str, width: u16, height: u16, scale: u32) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(h) = map.get(session_id) {
                let _ = h.tx.send(SessionInput::Resize { width, height, scale });
            }
        }
    }

    fn send_fastpath(&self, session_id: &str, events: Vec<FastPathInputEvent>) {
        if let Ok(map) = self.sessions.lock() {
            if let Some(h) = map.get(session_id) {
                let _ = h.tx.send(SessionInput::FastPath(events));
            }
        }
    }
}

struct CachedPointer {
    width: u16,
    height: u16,
    hotspot_x: u16,
    hotspot_y: u16,
    rgba: Vec<u8>,
}

fn clamp_region(
    region: Option<CaptureRegion>,
    fb_w: u16,
    fb_h: u16,
) -> Result<(u16, u16, u16, u16)> {
    if fb_w == 0 || fb_h == 0 {
        return Err(anyhow!("遠端畫面尚未就緒"));
    }
    match region {
        None => Ok((0, 0, fb_w, fb_h)),
        Some(r) => {
            if r.width == 0 || r.height == 0 {
                return Err(anyhow!("截圖區域寬高必須大於 0"));
            }
            if r.x >= fb_w || r.y >= fb_h {
                return Err(anyhow!(
                    "截圖區域起點 ({}, {}) 超出遠端畫面 ({}x{})",
                    r.x,
                    r.y,
                    fb_w,
                    fb_h
                ));
            }
            let w = r.width.min(fb_w - r.x);
            let h = r.height.min(fb_h - r.y);
            Ok((r.x, r.y, w, h))
        }
    }
}

pub(crate) fn extract_region_rgba(
    fb: &[u8],
    fb_w: u16,
    fb_h: u16,
    region: Option<CaptureRegion>,
) -> Result<(u16, u16, u16, u16, Vec<u8>)> {
    let (rx, ry, rw, rh) = clamp_region(region, fb_w, fb_h)?;
    let stride = fb_w as usize * 4;
    let need = stride.saturating_mul(fb_h as usize);
    if fb.len() < need {
        return Err(anyhow!("遠端畫布緩衝區大小異常"));
    }
    let row_bytes = rw as usize * 4;
    let mut out = Vec::with_capacity(row_bytes * rh as usize);
    for row in 0..rh as usize {
        let off = (ry as usize + row) * stride + rx as usize * 4;
        out.extend_from_slice(&fb[off..off + row_bytes]);
    }
    Ok((rx, ry, rw, rh, out))
}

pub(crate) fn hash_region_rgba(
    fb: &[u8],
    fb_w: u16,
    fb_h: u16,
    region: Option<CaptureRegion>,
) -> Result<(u16, u16, u64)> {
    let (rx, ry, rw, rh) = clamp_region(region, fb_w, fb_h)?;
    let stride = fb_w as usize * 4;
    let need = stride.saturating_mul(fb_h as usize);
    if fb.len() < need {
        return Err(anyhow!("遠端畫布緩衝區大小異常"));
    }
    let row_bytes = rw as usize * 4;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for row in 0..rh as usize {
        let off = (ry as usize + row) * stride + rx as usize * 4;
        for &b in &fb[off..off + row_bytes] {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Ok((rw, rh, h))
}

fn blend_pointer_onto_rgba(
    dst: &mut [u8],
    rx: u16,
    ry: u16,
    rw: u16,
    rh: u16,
    pointer: &CachedPointer,
    cursor_x: i32,
    cursor_y: i32,
) {
    if pointer.width == 0 || pointer.height == 0 {
        return;
    }
    let expected = pointer.width as usize * pointer.height as usize * 4;
    if pointer.rgba.len() < expected {
        return;
    }
    let origin_x = cursor_x - pointer.hotspot_x as i32 - rx as i32;
    let origin_y = cursor_y - pointer.hotspot_y as i32 - ry as i32;
    for py in 0..pointer.height as i32 {
        let dy = origin_y + py;
        if dy < 0 || dy >= rh as i32 {
            continue;
        }
        for px in 0..pointer.width as i32 {
            let dx = origin_x + px;
            if dx < 0 || dx >= rw as i32 {
                continue;
            }
            let si = (py as usize * pointer.width as usize + px as usize) * 4;
            let sa = pointer.rgba[si + 3] as u32;
            if sa == 0 {
                continue;
            }
            let di = (dy as usize * rw as usize + dx as usize) * 4;
            if sa == 255 {
                dst[di..di + 4].copy_from_slice(&pointer.rgba[si..si + 4]);
            } else {
                let inv = 255 - sa;
                dst[di] = ((pointer.rgba[si] as u32 * sa + dst[di] as u32 * inv) / 255) as u8;
                dst[di + 1] =
                    ((pointer.rgba[si + 1] as u32 * sa + dst[di + 1] as u32 * inv) / 255) as u8;
                dst[di + 2] =
                    ((pointer.rgba[si + 2] as u32 * sa + dst[di + 2] as u32 * inv) / 255) as u8;
                dst[di + 3] = 255;
            }
        }
    }
}

fn track_input(
    events: &[FastPathInputEvent],
    keyboard_at: &mut Option<Instant>,
    cursor: &mut Option<(i32, i32)>,
) {
    for event in events {
        match event {
            FastPathInputEvent::KeyboardEvent(..) | FastPathInputEvent::UnicodeKeyboardEvent(..) => {
                *keyboard_at = Some(Instant::now());
            }
            FastPathInputEvent::MouseEvent(m) => {
                *cursor = Some((i32::from(m.x_position), i32::from(m.y_position)));
            }
            FastPathInputEvent::MouseEventEx(m) => {
                *cursor = Some((i32::from(m.x_position), i32::from(m.y_position)));
            }
            _ => {}
        }
    }
}

fn encode_fastpath(events: &[FastPathInputEvent]) -> impl Iterator<Item = Result<Vec<u8>>> + '_ {
    events.chunks(FastPathInput::MAX_EVENTS).map(|chunk| {
        let input = FastPathInput::new(chunk.to_vec()).context("Invalid RDP input batch")?;
        Ok(ironrdp_core::encode_vec(&input).context("Could not encode RDP input")?)
    })
}

async fn write_fastpath(writer: &mut impl FramedWrite, events: &[FastPathInputEvent]) -> Result<()> {
    // MistRDP renders the server pointer separately, so input needs no framebuffer access.
    for frame in encode_fastpath(events) {
        writer.write_all(&frame?).await?;
    }
    Ok(())
}

struct QualityReset {
    lossless: bool,
    recovery: bool,
    deadline: tokio::time::Instant,
    reply: Option<oneshot::Sender<bool>>,
}

impl QualityReset {
    fn new(lossless: bool, reply: Option<oneshot::Sender<bool>>) -> Self {
        Self { lossless, recovery: false, deadline: tokio::time::Instant::now() + Duration::from_secs(4), reply }
    }

    fn accepts_frame(&self, gfx: &GraphicsPipelineClient) -> bool {
        gfx.is_active() && gfx.total_frames_decoded() > 0
            && (!self.lossless || (!gfx.codec_capabilities().avc420 && !gfx.codec_capabilities().avc444))
    }
}

fn quality_reset_pdu(gfx: &mut GraphicsPipelineClient, lossless: bool) -> Option<ironrdp_egfx::pdu::GfxPdu> {
    let current = gfx.negotiated_capabilities()?;
    let mut caps = current.clone();
    match &mut caps {
        EgfxCapabilitySet::V10_3 { flags } => flags.set(CapabilitiesV103Flags::AVC_DISABLED, lossless),
        EgfxCapabilitySet::V10_4 { flags }
        | EgfxCapabilitySet::V10_5 { flags }
        | EgfxCapabilitySet::V10_6 { flags }
        | EgfxCapabilitySet::V10_6Err { flags } => flags.set(CapabilitiesV104Flags::AVC_DISABLED, lossless),
        EgfxCapabilitySet::V10_7 { flags } => flags.set(CapabilitiesV107Flags::AVC_DISABLED, lossless),
        _ => return None,
    }
    gfx.request_protocol_reset_with_capabilities(caps)
}

fn encode_quality_reset(stage: &mut ironrdp_session::ActiveStage, lossless: bool) -> Result<Option<Vec<u8>>> {
    let Some(mut channel) = stage.get_dvc_mut::<GraphicsPipelineClient>() else { return Ok(None) };
    let id = channel.channel_id();
    let Some(reset) = quality_reset_pdu(channel.processor_mut(), lossless) else { return Ok(None) };
    let messages = ironrdp_dvc::encode_dvc_messages(id, vec![Box::new(reset)], ironrdp_svc::ChannelFlags::empty())?;
    Ok(Some(stage.encode_dvc_messages(messages)?))
}

async fn run_session(
    mut params: ConnectParams,
    session_gen: u64,
    active_clip_gen: Arc<AtomicU64>,
    clipboard_foreground: Arc<AtomicBool>,
    input_tx: mpsc::UnboundedSender<SessionInput>,
    input_rx: &mut mpsc::UnboundedReceiver<SessionInput>,
    hub: StreamHub,
    audio_enabled: Arc<AtomicBool>,
    frame_seq: Arc<AtomicU64>,
    frame_notify: Arc<Notify>,
    enable_egfx: bool,
) -> Result<()> {
    #[cfg(not(windows))]
    let _ = (session_gen, &active_clip_gen, &clipboard_foreground);
    let sid = params.session_id.clone();
    let host_raw = params.host.trim();
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw)
        .to_string();
    let width = params.width.clamp(640, 4096) & !1;
    let height = params.height.clamp(480, 2160) & !1;
    let is_auto = params.automation;
    let addr_display = if host.contains(':') {
        format!("[{host}]:{}", params.port)
    } else {
        format!("{host}:{}", params.port)
    };

    if let Some(ref obs) = params.observer {
        obs(SessionLifecycleEvent::Connecting);
    }
    if !is_auto {
        hub.send_status(&SessionStatusPayload {
            session_id: &sid,
            state: "connecting",
            code: None,
            message: &addr_display,
            width,
            height,
            rtt_ms: None,
        });
    }

    let t0 = Instant::now();
    let tcp_stream = tokio::time::timeout(
        Duration::from_secs(12),
        TcpStream::connect((host.as_str(), params.port)),
    )
    .await
    .map_err(|_| anyhow!("連線逾時：{addr_display}"))?
    .with_context(|| format!("TCP 連線失敗：{addr_display}"))?;

    let _ = tcp_stream.set_nodelay(true);
    let rtt_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
    let client_addr = tcp_stream.local_addr().context("取得本機位址失敗")?;

    let config = ironrdp_connector::Config {
        credentials: Credentials::UsernamePassword {
            username: params.username.clone(),
            password: std::mem::take(&mut params.password),
        },
        domain: params.domain.clone().filter(|d| !d.trim().is_empty()),
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Autodetect,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        bitmap: bitmap_config_for_quality(params.lossless_quality),
        client_build: 19041,
        client_name: "MistRDP".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        #[cfg(windows)]
        platform: MajorPlatformType::WINDOWS,
        #[cfg(target_os = "macos")]
        platform: MajorPlatformType::MACINTOSH,
        #[cfg(not(any(windows, target_os = "macos")))]
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: true,
        request_data: None,
        autologon: true,
        enable_audio_playback: true,
        enable_audio_capture: false,
        compression_type: Some(CompressionType::Rdp61),
        pointer_software_rendering: false,
        // Windows only measures the network for clients that send this block; no flags means no UDP.
        multitransport_flags: Some(MultiTransportFlags::empty()),
        support_dyn_vc_gfx_protocol: enable_egfx,
        performance_flags: default_performance_flags(),
        desktop_scale_factor: if params.scale > 100 { normalize_desktop_scale(params.scale) } else { 0 },
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: if params.scale > 100 {
            Some(match normalize_desktop_scale(params.scale) {
                0..=139 => 100,
                140..=179 => 140,
                _ => 180,
            })
        } else {
            None
        },
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
    };

    #[cfg(windows)]
    let mut _win_clip_guard: Option<WinClipboardThreadGuard> = None;
    #[cfg(windows)]
    let mut win_clip_gate: Option<Arc<WinClipGate>> = None;
    #[cfg(windows)]
    let mut win_clip_hwnd: isize = 0;
    #[cfg(target_os = "macos")]
    let mut _mac_clip_guard: Option<crate::mac_clipboard::MacClipboardGuard> = None;

    let mut connector = ClientConnector::new(config, client_addr);
    let mut drdynvc = DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
    let avc_failed = Arc::new(AtomicBool::new(false));
    let advertise_avc = Arc::new(AtomicBool::new(!params.lossless_quality));
    if enable_egfx {
        drdynvc = drdynvc.with_dynamic_channel(GraphicsPipelineClient::new(
            Box::new(MistGfxHandler {
                session_id: sid.clone(),
                allow_avc: advertise_avc.clone(),
                avc_failed: avc_failed.clone(),
            }),
            Some(Box::new(SurfaceDecoders::default())),
        ));
    }
    drdynvc = drdynvc.with_dynamic_channel(ironrdp_rdpsnd::client::RdpsndDvc::new(Box::new(
        MutableRdpsndBackend::new(audio_enabled.clone()),
    )));
    connector = connector.with_static_channel(drdynvc);

    // Optional local folder redirection (RDPDR)
    let mut rdpdr_attached = false;
    if let Some(raw_folder) = params.shared_folder.as_deref() {
        if let Some(folder) = normalize_share_folder(raw_folder) {
            match build_rdpdr_channel(&folder) {
                Ok(rdpdr) => {
                    info!(session_id = %sid, folder = %folder.display(), "Attaching RDPDR shared folder");
                    connector.attach_static_channel(rdpdr);
                    rdpdr_attached = true;
                }
                Err(e) => {
                    warn!(session_id = %sid, folder = %folder.display(), %e, "Skipping RDPDR shared folder");
                }
            }
        } else if !raw_folder.trim().is_empty() {
            warn!(session_id = %sid, raw_folder, "Shared folder path invalid or missing; skipping RDPDR");
        }
    }

    // Audio playback static channel (RDPSND) ? always attached with live mute flag so users
    // can toggle sound ON/OFF mid-session without reconnecting (also satisfies [MS-RDPEFS] Appendix A).
    connector.attach_static_channel(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(
        MutableRdpsndBackend::new(audio_enabled),
    )));

    if params.clipboard_enabled && !is_auto {
        let proxy = SessionClipboardProxy {
            tx: input_tx.clone(),
        };
        #[cfg(windows)]
        {
            let gate = Arc::new(WinClipGate::new(
                session_gen,
                active_clip_gen.clone(),
                clipboard_foreground.clone(),
            ));
            match spawn_win_clipboard(proxy, gate.clone()) {
                Ok((backend, guard, hwnd_raw)) => {
                    connector.attach_static_channel(ironrdp_cliprdr::Cliprdr::new(backend));
                    _win_clip_guard = Some(guard);
                    win_clip_gate = Some(gate);
                    win_clip_hwnd = hwnd_raw;
                }
                Err(e) => {
                    warn!(session_id = %sid, %e, "WinClipboard init failed, falling back to stub");
                    let stub = ironrdp_cliprdr_native::StubClipboard::new();
                    let backend = stub.backend_factory().build_cliprdr_backend();
                    connector.attach_static_channel(ironrdp_cliprdr::Cliprdr::new(backend));
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let (backend, guard) = crate::mac_clipboard::spawn_mac_clipboard(session_gen, active_clip_gen.clone(), proxy);
            connector.attach_static_channel(ironrdp_cliprdr::Cliprdr::new(backend));
            _mac_clip_guard = Some(guard);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = proxy;
            let stub = ironrdp_cliprdr_native::StubClipboard::new();
            let backend = stub.backend_factory().build_cliprdr_backend();
            connector.attach_static_channel(ironrdp_cliprdr::Cliprdr::new(backend));
        }
    }

    let mut framed = TokioFramed::new(tcp_stream);
    let should_upgrade = connect_begin(&mut framed, &mut connector)
        .await
        .context("RDP 交握失敗")?;

    let initial_stream = framed.into_inner_no_leftover();
    let (tls_stream, server_public_key, cert_fingerprint) =
        upgrade_rdp_tls(initial_stream, &host, params.accept_self_signed_tls).await?;

    // Verify certificate fingerprint (TOFU / pinned) BEFORE sending credentials via CredSSP.
    if let Some(ref verify) = params.cert_verifier {
        if let Err(reason) = verify(&cert_fingerprint) {
            return Err(anyhow!("[CERT_MISMATCH] {reason}"));
        }
    }

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut upgraded_framed = TokioFramed::new(tls_stream);
    let mut network_client = ReqwestNetworkClient::new();

    let connection_outcome = connect_finalize(
        upgraded,
        connector,
        &mut upgraded_framed,
        &mut network_client,
        ironrdp_connector::ServerName::new(&host),
        server_public_key,
        None,
    )
    .await
    .map_err(|e| {
        let raw = format!("{e:?} | {e}");
        let lower = raw.to_lowercase();
        if lower.contains("unexpected eof")
            || lower.contains("early eof")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("credssp")
            || lower.contains("logon")
            || lower.contains("credential")
            || lower.contains("access")
            || lower.contains("ntlm")
            || lower.contains("0xc000006d")
            || lower.contains("0xc000006a")
            || lower.contains("0x8009030c")
            || lower.contains("sspi")
        {
            anyhow!("[AUTH_FAILED] {raw}")
        } else {
            anyhow!("{raw}")
        }
    })?;

    let connection_result = match connection_outcome {
        ConnectionOutcome::Connected(res) => res,
        ConnectionOutcome::Redirected(redir) => {
            return Err(anyhow!("伺服器要求導向至 {:?}", redir.target_net_address));
        }
    };

    let mut fb_w = connection_result.desktop_size.width;
    let mut fb_h = connection_result.desktop_size.height;
    let mut refresh_rect_support = connection_result.refresh_rect_support;
    let mut suppress_output_support = connection_result.suppress_output_support;
    let mut input_flags = connection_result.input_flags;
    let activation_factory = connection_result.activation_factory;
    info!(
        session_id = %sid,
        host = %host,
        port = params.port,
        fb_w,
        fb_h,
        rtt_ms,
        compression = ?connection_result.compression_type,
        refresh_rect_support,
        suppress_output_support,
        input_flags = ?input_flags,
        fastpath_input = supports_fastpath_input(input_flags),
        lossless_quality = params.lossless_quality,
        enable_server_pointer = connection_result.enable_server_pointer,
        "RDP session active"
    );

    if let Some(ref obs) = params.observer {
        obs(SessionLifecycleEvent::Connected {
            width: fb_w,
            height: fb_h,
            cert_fingerprint: cert_fingerprint.clone(),
        });
    }
    if !is_auto {
        hub.send_status(&SessionStatusPayload {
            session_id: &sid,
            state: "connected",
            code: None,
            message: "已連線",
            width: fb_w,
            height: fb_h,
            rtt_ms: Some(rtt_ms),
        });
    }

    {
        let chans: Vec<String> = connection_result
            .static_channels
            .iter_by_key()
            .map(|(_, svc)| format!("{:?}", svc.channel_name()))
            .collect();
        let ids: Vec<u16> = connection_result.static_channels.channel_ids().collect();
        info!(session_id = %sid, channels = ?chans, channel_ids = ?ids, "Static channels joined");
    }

    let mut image = DecodedImage::new(PixelFormat::RgbA32, fb_w, fb_h);
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();

    let (mut reader, mut writer) = split_tokio_framed(upgraded_framed);

    // Sync local CapsLock / NumLock / ScrollLock state immediately after session activation
    // (mstsc parity), guarded by server Fast-Path input support per MS-RDPBCGR 2.2.8.1.2.
    // Automation sessions always start with a clean lock state independent of the host keyboard.
    #[cfg(windows)]
    if supports_fastpath_input(input_flags) {
        let sync_flags = if is_auto {
            SynchronizeFlags::empty()
        } else {
            let (scroll, num, caps) = crate::keyboard_hook::read_local_lock_states();
            build_sync_flags(scroll, num, caps)
        };
        let sync_ev = [FastPathInputEvent::SyncEvent(sync_flags)];
        if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &sync_ev) {
            for out in outputs {
                if let ActiveStageOutput::ResponseFrame(frame) = out {
                    if !frame.is_empty() {
                        let _ = writer.write_all(&frame).await;
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    let mut clip_init_stall: u8 = 0;
    #[cfg(windows)]
    let mut clip_init_fallback_sent = false;
    #[cfg(windows)]
    let mut clip_init_seen_seq: u64 = 0;
    let mut pdu_log_budget: u32 = 20;
    let session_started = Instant::now();
    let mut stat_x224: u64 = 0;
    let mut stat_fastpath: u64 = 0;
    let mut stat_bytes: u64 = 0;
    let mut stat_budget: u32 = 14;
    let mut stat_tick = tokio::time::interval(Duration::from_secs(5));
    stat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // A server that never paints anything in RemoteFX mode gets one automatic retry in
    // classic lossless mode (see `connect`), so a black screen heals itself.
    let mut no_graphics_deadline = tokio::time::Instant::now() + Duration::from_secs(NO_GRAPHICS_WAIT_SECS);
    let mut clip_timeout_tick = tokio::time::interval(Duration::from_secs(2));
    clip_timeout_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut rdpdr_poll_tick = tokio::time::interval(Duration::from_millis(80));
    rdpdr_poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Latest resize the UI asked for that the server has not received yet (see `SessionInput::Resize`).
    let mut pending_resize: Option<(u32, u32, u32)> = None;
    let mut pending_resize_attempts: u32 = 0;
    let mut resize_retry_tick = tokio::time::interval(Duration::from_millis(400));
    resize_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Watchdog for Windows Server hosts that hold back the initial (or post-DeactivateAll)
    // desktop paint until the client nudges with SuppressOutput toggle / RefreshRectangle.
    let mut graphics_updates_since_activate: u64 = 0;
    let mut framebuffer_ready = false;
    let mut redraw_stage: u8 = 0;
    let mut redraw_deadline = tokio::time::Instant::now() + Duration::from_millis(500);

    // Adaptive dirty-rect coalescing:
    // - Small interactive updates (typing, Bopomofo candidate bar, cursor hover) flush within ~4ms.
    // - Large drag bursts coalesce up to 12ms (8ms in RemoteFX) so horizontal strips merge cleanly.
    let mut dirty_batch = DirtyBatch::default();
    let mut dirty_since: Option<Instant> = None;
    let mut last_kbd_input_at: Option<Instant> = None;
    let mut cached_pointer: Option<CachedPointer> = None;
    let mut pointer_visible = true;
    let mut last_cursor_pos: Option<(i32, i32)> = None;
    let max_coalesce = Duration::from_millis(if params.lossless_quality { 12 } else { 8 });
    let mut frame_flush_tick = tokio::time::interval(Duration::from_millis(4));
    frame_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut deferred_input = None;
    let mut current_quality = Some(params.lossless_quality);
    let mut quality_reset: Option<QualityReset> = None;
    let mut queued_quality: Option<(bool, oneshot::Sender<bool>)> = None;
    // The host confirmed an in-place reset but never rebuilt its surfaces. The UI has been told
    // to reconnect, so stray graphics errors must not end this session with an error first.
    let mut reset_abandoned = false;
    'outer: loop {
        if quality_reset.is_none() && let Some((lossless, reply)) = queued_quality.take() {
            if current_quality == Some(lossless) {
                let _ = reply.send(true);
            } else if let Some(packet) = encode_quality_reset(&mut active_stage, lossless)? {
                writer.write_all(&packet).await?;
                advertise_avc.store(!lossless, Ordering::Release);
                current_quality = None;
                quality_reset = Some(QualityReset::new(lossless, Some(reply)));
                dirty_batch.clear();
            } else {
                let _ = reply.send(false);
            }
        }
        let quality_deadline = quality_reset.as_ref().map(|reset| reset.deadline);
        tokio::select! {
            biased;

            // Highest priority: local keyboard & mouse input must never starve behind incoming bitmaps.
            maybe_input = async {
                match deferred_input.take() {
                    Some(input) => Some(input),
                    None => input_rx.recv().await,
                }
            } => {
                let Some(first_input) = maybe_input else { break 'outer; };
                let mut batch_inputs = Vec::with_capacity(8);
                batch_inputs.push(first_input);
                while batch_inputs.len() < 64 {
                    match input_rx.try_recv() {
                        Ok(next) => batch_inputs.push(next),
                        Err(_) => break,
                    }
                }

                let mut pending_fp: Vec<FastPathInputEvent> = Vec::new();
                for input in batch_inputs {
                    match input {
                        SessionInput::FastPath(events) => {
                            track_input(&events, &mut last_kbd_input_at, &mut last_cursor_pos);
                            let events = filter_supported_fastpath_events(events, input_flags);
                            pending_fp.extend(events);
                        }
                        other => {
                            if !pending_fp.is_empty() {
                                write_fastpath(&mut writer, &pending_fp).await?;
                                pending_fp.clear();
                            }
                            match other {
                                SessionInput::Quality { lossless, reply } => {
                                    if let Some((_, superseded)) = queued_quality.replace((lossless, reply)) {
                                        let _ = superseded.send(true);
                                    }
                                }
                                SessionInput::Disconnect => {
                                    if let Ok(frames) = active_stage.graceful_shutdown() {
                                        for out in frames {
                                            if let ActiveStageOutput::ResponseFrame(frame) = out {
                                                if !frame.is_empty() {
                                                    let _ = writer.write_all(&frame).await;
                                                }
                                            }
                                        }
                                    }
                                    break 'outer;
                                }
                                SessionInput::CancelPaste => {
                                    if let Some(clip) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                                        #[cfg(target_os = "macos")]
                                        if let Some(mac) = clip.downcast_backend_mut::<crate::mac_clipboard::MacClipboardBackend>() {
                                            mac.cancel_download();
                                        }
                                        clip.cancel_file_requests();
                                    }
                                }
                                SessionInput::SyncClipboard => {
                                    #[cfg(windows)]
                                    if win_clip_hwnd != 0 {
                                        if let Some(ref gate) = win_clip_gate {
                                            if gate.can_use_local_clipboard() {
                                                // Replay a native on_ready that was deferred while this
                                                // tab was unfocused/inactive, even when the clipboard
                                                // sequence itself did not change.
                                                if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                                                    if let Some(backend) = cliprdr.downcast_backend_mut::<LoggingCliprdrBackend>() {
                                                        backend.resume_after_focus();
                                                    }
                                                }
                                                let cur_seq = current_clipboard_seq();
                                                if gate.should_resync_clipboard(
                                                    cur_seq,
                                                    is_clipboard_owned_by_current_process(),
                                                ) {
                                                    unsafe {
                                                        let _ = windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                                                            win_clip_hwnd as windows_sys::Win32::Foundation::HWND,
                                                            windows_sys::Win32::UI::WindowsAndMessaging::WM_CLIPBOARDUPDATE,
                                                            0,
                                                            0,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                SessionInput::Clipboard { message: cb_msg, from_protocol_reply } => {
                                    // Recheck at dequeue: focus can change while native clipboard work runs.
                                    let is_active_tab = active_clip_gen.load(Ordering::Acquire) == session_gen;
                                    #[cfg(windows)]
                                    let clipboard_io_allowed = win_clip_gate
                                        .as_ref()
                                        .is_some_and(|g| g.can_use_local_clipboard());
                                    #[cfg(not(windows))]
                                    let clipboard_io_allowed = true;
                                    let cb_msg = if is_active_tab {
                                        use ironrdp_cliprdr::pdu::OwnedFormatDataResponse;
                                        use ClipboardMessage::{SendFormatData, SendInitiateCopy, SendInitiateFileCopy, SendInitiatePaste};
                                        if !clipboard_io_allowed {
                                            match cb_msg {
                                                // Handshake/empty offers remain valid protocol traffic;
                                                // never let a queued clipboard snapshot leak out later.
                                                SendInitiateCopy(_) | SendInitiateFileCopy(_) =>
                                                    SendInitiateCopy(Vec::new()),
                                                SendFormatData(_) =>
                                                    SendFormatData(OwnedFormatDataResponse::new_error()),
                                                // Local paste (WM_RENDERFORMAT) fetches already-advertised remote
                                                // data when the user pastes into a local app; never drop it on focus loss.
                                                SendInitiatePaste(fmt) => SendInitiatePaste(fmt),
                                                // File-stream and error replies do not carry local
                                                // clipboard snapshots; keep them on the active tab.
                                                other => other,
                                            }
                                        } else {
                                            cb_msg
                                        }
                                    } else {
                                        use ironrdp_cliprdr::pdu::{FileContentsResponse, OwnedFormatDataResponse};
                                        match cb_msg {
                                            ClipboardMessage::SendInitiateCopy(_) | ClipboardMessage::SendInitiateFileCopy(_) =>
                                                ClipboardMessage::SendInitiateCopy(Vec::new()),
                                            ClipboardMessage::SendFormatData(_) =>
                                                ClipboardMessage::SendFormatData(OwnedFormatDataResponse::new_error()),
                                            // Keep WM_RENDERFORMAT text/image paste working after tab switch
                                            // while still rejecting inactive-tab file-content streams below.
                                            ClipboardMessage::SendInitiatePaste(fmt) =>
                                                ClipboardMessage::SendInitiatePaste(fmt),
                                            ClipboardMessage::SendFileContentsRequest(req) => {
                                                if let Some(clip) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                                                    clip.reject_file_request(req.stream_id);
                                                }
                                                continue;
                                            }
                                            ClipboardMessage::SendFileContentsResponse(resp) =>
                                                ClipboardMessage::SendFileContentsResponse(FileContentsResponse::new_error(resp.stream_id())),
                                            _ => continue,
                                        }
                                    };
                                    if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                                        let is_copy_msg = matches!(
                                            cb_msg,
                                            ClipboardMessage::SendInitiateCopy(_)
                                                | ClipboardMessage::SendInitiateFileCopy(_)
                                        );
                                        #[cfg(windows)]
                                        let forwarded_seq = should_record_forwarded_clipboard_seq(
                                            if from_protocol_reply {
                                                ClipboardMessageOrigin::ProtocolFormatListReply
                                            } else {
                                                ClipboardMessageOrigin::LocalClipboardSnapshot
                                            },
                                            is_active_tab,
                                            is_copy_msg,
                                            clipboard_io_allowed,
                                        )
                                        .then(current_clipboard_seq);
                                        let kind = match &cb_msg {
                                            ClipboardMessage::SendInitiateCopy(f) if f.is_empty() => "SendInitiateCopy(empty)",
                                            ClipboardMessage::SendInitiateCopy(_) => "SendInitiateCopy",
                                            ClipboardMessage::SendInitiateFileCopy(_) => "SendInitiateFileCopy",
                                            ClipboardMessage::SendFormatData(_) => "SendFormatData",
                                            ClipboardMessage::SendInitiatePaste(_) => "SendInitiatePaste",
                                            ClipboardMessage::SendFileContentsRequest(_) => "SendFileContentsRequest",
                                            ClipboardMessage::SendFileContentsResponse(_) => "SendFileContentsResponse",
                                            ClipboardMessage::Error(_) => "Error",
                                        };
                                        match &cb_msg {
                                            ClipboardMessage::SendInitiateFileCopy(files) => {
                                                info!(session_id = %sid, kind, file_count = files.len(), "CLIPRDR local message");
                                            }
                                            ClipboardMessage::SendInitiateCopy(formats) => {
                                                info!(session_id = %sid, kind, format_count = formats.len(), "CLIPRDR local message");
                                            }
                                            ClipboardMessage::SendInitiatePaste(fmt) => {
                                                info!(session_id = %sid, kind, format_id = fmt.0, "CLIPRDR local message");
                                            }
                                            _ => {}
                                        }
                                        let svc_msgs = match cb_msg {
                                            ClipboardMessage::SendInitiateCopy(formats) => cliprdr.initiate_copy(&formats),
                                            ClipboardMessage::SendInitiateFileCopy(files) => cliprdr.initiate_file_copy(files),
                                            ClipboardMessage::SendFormatData(resp) => cliprdr.submit_format_data(resp),
                                            ClipboardMessage::SendInitiatePaste(format) => cliprdr.initiate_paste(format),
                                            ClipboardMessage::SendFileContentsRequest(req) => cliprdr.request_file_contents(req),
                                            ClipboardMessage::SendFileContentsResponse(resp) => cliprdr.submit_file_contents(resp),
                                            ClipboardMessage::Error(e) => {
                                                warn!(session_id = %sid, %e, "Clipboard backend error");
                                                continue;
                                            }
                                        };
                                        match svc_msgs {
                                            Ok(msgs) => {
                                                match active_stage.process_svc_processor_messages(msgs) {
                                                    Ok(frame) => {
                                                        let write_ok = if frame.is_empty() {
                                                            true
                                                        } else if let Err(e) = writer.write_all(&frame).await {
                                                            warn!(session_id = %sid, kind, %e, "Failed writing CLIPRDR frame");
                                                            false
                                                        } else {
                                                            true
                                                        };
                                                        #[cfg(windows)]
                                                        if write_ok && is_copy_msg {
                                                            if let Some(ref gate) = win_clip_gate {
                                                                gate.sent_since_monitor_ready.store(true, Ordering::Release);
                                                                if let Some(seq) = forwarded_seq {
                                                                    gate.record_forwarded_seq(seq);
                                                                }
                                                            }
                                                        }
                                                        #[cfg(not(windows))]
                                                        let _ = (write_ok, is_copy_msg, from_protocol_reply);
                                                    }
                                                    Err(e) => {
                                                        warn!(session_id = %sid, kind, %e, "Failed encoding CLIPRDR SVC messages");
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                warn!(session_id = %sid, kind, %e, "CLIPRDR rejected outgoing clipboard message");
                                            }
                                        }
                                    }
                                }
                                SessionInput::Resize { width, height, scale } => {
                                    let scale = normalize_desktop_scale(scale);
                                    let w = u32::from(width.clamp(640, 4096) & !1);
                                    let h = u32::from(height.clamp(480, 2160) & !1);
                                    // The display-control channel opens a moment after the session
                                    // becomes active. A request made before that used to be dropped
                                    // silently; keep it and retry until the server has it.
                                    pending_resize = Some((w, h, scale));
                                    pending_resize_attempts = 0;
                                    match active_stage.encode_resize(w, h, Some(scale), None) {
                                        Some(Ok(frame)) => {
                                            if !frame.is_empty() {
                                                writer.write_all(&frame).await.context("寫入 RDP 資料失敗")?;
                                            }
                                            info!(session_id = %sid, w, h, "Resize request sent");
                                            pending_resize = None;
                                        }
                                        Some(Err(e)) => {
                                            warn!(session_id = %sid, w, h, %e, "Resize request could not be encoded; will retry");
                                        }
                                        None => {
                                            info!(session_id = %sid, w, h, "Display control channel not ready; resize queued");
                                        }
                                    }
                                }
                                SessionInput::Snapshot {
                                    region,
                                    hide_cursor,
                                    reply,
                                } => {
                                    let res = extract_region_rgba(image.data(), fb_w, fb_h, region)
                                        .map(|(rx, ry, rw, rh, mut rgba)| {
                                            if !hide_cursor && pointer_visible {
                                                if let (Some(ptr), Some((cx, cy))) =
                                                    (&cached_pointer, last_cursor_pos)
                                                {
                                                    blend_pointer_onto_rgba(
                                                        &mut rgba, rx, ry, rw, rh, ptr, cx, cy,
                                                    );
                                                }
                                            }
                                            FrameSnapshot {
                                                width: rw,
                                                height: rh,
                                                full_width: fb_w,
                                                full_height: fb_h,
                                                frame_seq: frame_seq.load(Ordering::Acquire),
                                                rgba,
                                            }
                                        });
                                    let _ = reply.send(res);
                                }
                                SessionInput::HashRegion { region, reply } => {
                                    let res = hash_region_rgba(image.data(), fb_w, fb_h, region)
                                        .map(|(rw, rh, hash)| RegionHash {
                                            width: rw,
                                            height: rh,
                                            frame_seq: frame_seq.load(Ordering::Acquire),
                                            hash,
                                        });
                                    let _ = reply.send(res);
                                }
                                SessionInput::FastPath(_) => unreachable!(),
                            }
                        }
                    }
                }
                write_fastpath(&mut writer, &pending_fp).await?;
            }

            _ = async {
                if let Some(deadline) = quality_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let reset = quality_reset.take().unwrap();
                warn!(session_id = %sid, "No graphics after EGFX quality reset");
                if let Some(reply) = reset.reply {
                    let _ = reply.send(reset.recovery);
                }
                if reset.recovery {
                    return Err(anyhow!("{NO_GRAPHICS_MARK} non-AVC reset produced no graphics"));
                }
                reset_abandoned = true;
            }
            _ = frame_flush_tick.tick(), if !is_auto && current_quality.is_some() && framebuffer_ready => {
                let area = dirty_batch.total_area();
                let recent_kbd = last_kbd_input_at
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(250));
                let elapsed = dirty_since.map_or(max_coalesce, |t| t.elapsed());
                if (dirty_batch.is_empty()
                    || should_flush_dirty_batch(area, recent_kbd, elapsed, max_coalesce))
                    && dirty_batch.flush(&hub, &sid, &image)
                {
                    dirty_since = None;
                }
            }

            frame_res = reader.read_pdu() => {
                let (action, payload) = match frame_res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(session_id = %sid, %e, "RDP read stream ended");
                        return Err(anyhow!("連線已中斷：{e}"));
                    }
                };

                let payload_len = payload.len();
                let received_at = reader.last_read_at();
                // Decode serially to preserve bulk-compression and graphics state. The socket
                // remains owned here, so input writes can finish while one server PDU decodes.
                let mut decode = tokio::task::spawn_blocking(move || {
                    let outputs = active_stage.process(&mut image, action, &payload, received_at);
                    (active_stage, image, outputs)
                });
                let (stage, decoded_image, outputs) = loop {
                    tokio::select! {
                        biased;
                        result = &mut decode => break result.context("RDP decoder worker failed")?,
                        Some(input) = input_rx.recv(), if deferred_input.is_none() => {
                            match input {
                                SessionInput::FastPath(events) => {
                                    track_input(&events, &mut last_kbd_input_at, &mut last_cursor_pos);
                                    let events = filter_supported_fastpath_events(events, input_flags);
                                    write_fastpath(&mut writer, &events).await?;
                                }
                                // A control or clipboard message is an ordering barrier.
                                // Leave everything after it in the input queue.
                                other => deferred_input = Some(other),
                            }
                        }
                    }
                };
                active_stage = stage;
                image = decoded_image;
                let outputs = match outputs {
                    Ok(outputs) => outputs,
                    Err(error) => {
                        if let Some(reset) = quality_reset.take() {
                            warn!(session_id = %sid, %error, "EGFX quality reset failed");
                            if let Some(reply) = reset.reply {
                                let _ = reply.send(reset.recovery);
                            }
                            if reset.recovery {
                                return Err(anyhow!("{NO_GRAPHICS_MARK} non-AVC reset failed"));
                            }
                            reset_abandoned = true;
                        }
                        if reset_abandoned {
                            continue 'outer;
                        }
                        return Err(error).context("RDP PDU processing failed");
                    }
                };
                let failed_avc = avc_failed.swap(false, Ordering::AcqRel);
                if !failed_avc && matches!(action, ironrdp_pdu::Action::X224)
                    && outputs.iter().any(|out| matches!(out, ActiveStageOutput::GraphicsUpdate(_)))
                    && quality_reset.as_ref().is_some_and(|reset| {
                        active_stage.get_dvc::<GraphicsPipelineClient>()
                            .is_some_and(|gfx| reset.accepts_frame(gfx.processor()))
                    })
                {
                    let reset = quality_reset.take().unwrap();
                    current_quality = Some(reset.lossless);
                    dirty_batch.displayed_peer = None;
                    if let Some(reply) = reset.reply {
                        let _ = reply.send(true);
                    }
                }
                // EGFX ResetGraphics resizes `image` in-place without a DeactivateAll cycle.
                if image.width() != fb_w || image.height() != fb_h {
                    fb_w = image.width();
                    fb_h = image.height();
                    dirty_batch.clear();
                    dirty_batch.displayed_peer = None;
                    framebuffer_ready = false;
                    dirty_since = None;
                    info!(session_id = %sid, fb_w, fb_h, "EGFX ResetGraphics resized framebuffer");
                    if let Some(ref obs) = params.observer {
                        obs(SessionLifecycleEvent::Resized {
                            width: fb_w,
                            height: fb_h,
                        });
                    }
                    if !is_auto {
                        hub.send_status(&SessionStatusPayload {
                            session_id: &sid,
                            state: "connected",
                            code: None,
                            message: "已連線",
                            width: fb_w,
                            height: fb_h,
                            rtt_ms: Some(rtt_ms),
                        });
                    }
                }
                stat_bytes += payload_len as u64;
                if matches!(action, ironrdp_pdu::Action::FastPath) {
                    stat_fastpath += 1;
                } else {
                    stat_x224 += 1;
                }
                if pdu_log_budget > 0 {
                    pdu_log_budget -= 1;
                    info!(
                        session_id = %sid,
                        action = ?action,
                        payload_len,
                        outputs = outputs.len(),
                        "PDU received"
                    );
                }

                // Keep Windows clipboard listener gate synchronized with CLIPRDR state machine so
                // WM_CLIPBOARDUPDATE is only forwarded once ServerCapabilities + MonitorReady +
                // FormatListResponse::Ok have completed.
                #[cfg(windows)]
                if let Some(ref gate) = win_clip_gate {
                    if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                        let is_ready = cliprdr.is_ready();
                        let prev = gate.ready.swap(is_ready, Ordering::Release);
                        if is_ready && !prev {
                            info!(session_id = %sid, "CLIPRDR channel is ready");
                        } else if !is_ready && prev {
                            info!(session_id = %sid, "CLIPRDR channel left ready state");
                        }
                    }
                }

                // If IronRDP discarded a malformed/truncated Fast-Path bitmap, immediately request
                // a full visual recovery redraw from the server.
                if active_stage.take_bitmap_recovery_request() {
                    warn!(session_id = %sid, "Bitmap recovery requested by IronRDP; sending full redraw");
                    if let Ok(frames) = active_stage.request_full_redraw(
                        fb_w,
                        fb_h,
                        refresh_rect_support,
                        suppress_output_support,
                    ) {
                        for frame in frames {
                            if !frame.is_empty() {
                                let _ = writer.write_all(&frame).await;
                            }
                        }
                    }
                }

                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) => {
                            if !frame.is_empty() {
                                writer.write_all(&frame).await.context("寫入 RDP 資料失敗")?;
                                // A non-empty response frame right after graphics updates (e.g. FrameMarker::End -> FrameAck)
                                // signals a complete remote frame boundary; flush immediately for lowest latency!
                                if !dirty_batch.is_empty() {
                                    if !is_auto && current_quality.is_some() && !failed_avc {
                                        if dirty_batch.flush(&hub, &sid, &image) {
                                            dirty_since = None;
                                        }
                                    } else {
                                        dirty_batch.clear();
                                        dirty_since = None;
                                    }
                                }
                            }
                        }
                        ActiveStageOutput::GraphicsUpdate(region) => {
                            framebuffer_ready = true;
                            graphics_updates_since_activate = graphics_updates_since_activate.saturating_add(1);
                            if is_auto {
                                frame_seq.fetch_add(1, Ordering::Release);
                                frame_notify.notify_waiters();
                            }
                            if graphics_updates_since_activate == 1 {
                                info!(
                                    session_id = %sid,
                                    left = region.left,
                                    top = region.top,
                                    right = region.right,
                                    bottom = region.bottom,
                                    "First graphics update received"
                                );
                            }
                            if !is_auto && current_quality.is_some() && !failed_avc {
                                if dirty_batch.is_empty() {
                                    dirty_since = Some(Instant::now());
                                }
                                dirty_batch.push(region.left, region.top, region.right, region.bottom);
                            }
                        }
                        ActiveStageOutput::PointerDefault => {
                            pointer_visible = true;
                            cached_pointer = None;
                            if !is_auto {
                                hub.send_pointer_default(&sid);
                            }
                        }
                        ActiveStageOutput::PointerHidden => {
                            pointer_visible = false;
                            if !is_auto {
                                hub.send_pointer_hidden(&sid);
                            }
                        }
                        ActiveStageOutput::PointerBitmap(pointer) => {
                            pointer_visible = true;
                            if is_auto {
                                cached_pointer = Some(CachedPointer {
                                    width: pointer.width,
                                    height: pointer.height,
                                    hotspot_x: pointer.hotspot_x,
                                    hotspot_y: pointer.hotspot_y,
                                    rgba: pointer.bitmap_data.clone(),
                                });
                            } else {
                                hub.send_pointer_bitmap(
                                    &sid,
                                    pointer.width,
                                    pointer.height,
                                    pointer.hotspot_x,
                                    pointer.hotspot_y,
                                    &pointer.bitmap_data,
                                );
                            }
                        }
                        ActiveStageOutput::SaveSessionInfo { logon_complete } => {
                            info!(
                                session_id = %sid,
                                logon_complete,
                                graphics_updates = graphics_updates_since_activate,
                                "Server SaveSessionInfo notification"
                            );
                            if logon_complete {
                                if let Some(ref obs) = params.observer {
                                    obs(SessionLifecycleEvent::LogonNotice { notice: None });
                                }
                            }
                            if logon_complete && graphics_updates_since_activate == 0 {
                                if let Ok(frames) = active_stage.request_full_redraw(
                                    fb_w,
                                    fb_h,
                                    refresh_rect_support,
                                    suppress_output_support,
                                ) {
                                    for frame in frames {
                                        if !frame.is_empty() {
                                            let _ = writer.write_all(&frame).await;
                                        }
                                    }
                                }
                            }
                        }
                        ActiveStageOutput::LogonErrors(err_info) => {
                            match logon_error_disposition(&err_info, params.automation) {
                                LogonErrorDisposition::WarnOnly => {
                                    // Manual GUI RDP sessions keep the original behaviour: just
                                    // log the PDU and keep the connection so the server-driven
                                    // logon UI (retry password, change password, prompts) stays.
                                    warn!(session_id = %sid, ?err_info, "Server sent LogonErrors notification");
                                }
                                LogonErrorDisposition::Notice(notice) => {
                                    info!(session_id = %sid, notice = %notice, ?err_info, "Server logon notice");
                                    if let Some(ref obs) = params.observer {
                                        obs(SessionLifecycleEvent::LogonNotice {
                                            notice: Some(notice),
                                        });
                                    }
                                }
                                LogonErrorDisposition::Clear => {
                                    info!(session_id = %sid, ?err_info, "Server logon notice cleared");
                                    if let Some(ref obs) = params.observer {
                                        obs(SessionLifecycleEvent::LogonNotice { notice: None });
                                    }
                                }
                                LogonErrorDisposition::ConsentDenied(msg) => {
                                    warn!(session_id = %sid, ?err_info, "Remote user refused logon (DisconnectRefused)");
                                    return Err(anyhow!("[LOGON_CONSENT_DENIED] {msg}"));
                                }
                                LogonErrorDisposition::Failure(code, msg) => {
                                    warn!(session_id = %sid, code, ?err_info, "Server logon error notification");
                                    return Err(anyhow!("[{code}] {msg}"));
                                }
                            }
                        }
                        ActiveStageOutput::AutoReconnectFailed => {
                            warn!(session_id = %sid, "Server reported AutoReconnectFailed");
                        }
                        ActiveStageOutput::ServerRedirection(redir) => {
                            let target = redir
                                .target_net_address
                                .or(redir.target_fqdn)
                                .unwrap_or_else(|| format!("session {}", redir.session_id));
                            warn!(session_id = %sid, %target, "Server sent post-activation ServerRedirection");
                            return Err(anyhow!("伺服器要求導向至 {target}"));
                        }
                        ActiveStageOutput::AutoDetect(
                            ironrdp_pdu::rdp::autodetect::AutoDetectRequest::NetworkCharacteristicsResult {
                                base_rtt_ms, bandwidth_kbps, average_rtt_ms, ..
                            },
                        ) => {
                            debug!(session_id = %sid, ?base_rtt_ms, ?bandwidth_kbps, average_rtt_ms,
                                "Server reported RDP network measurements");
                        }
                        ActiveStageOutput::WindowingOrders(orders) => {
                            debug!(session_id = %sid, count = orders.len(), "Received WindowingOrders (unused in desktop mode)");
                        }
                        ActiveStageOutput::WindowSurfaceUpdates(updates) => {
                            debug!(session_id = %sid, count = updates.len(), "Received WindowSurfaceUpdates (unused in desktop mode)");
                        }
                        ActiveStageOutput::DeactivateAll => {
                            info!(session_id = %sid, "Received Server DeactivateAll; starting reactivation");
                            dirty_batch.clear();
                            dirty_batch.displayed_peer = None;
                            framebuffer_ready = false;
                            dirty_since = None;
                            cached_pointer = None;
                            pointer_visible = true;
                            if !is_auto {
                                hub.send_pointer_default(&sid);
                            }
                            let mut connection_activation = activation_factory.create();
                            let mut buf = ironrdp_core::WriteBuf::new();
                            loop {
                                buf.clear();
                                let written = single_sequence_step_read(
                                    &mut reader,
                                    &mut connection_activation,
                                    &mut buf,
                                )
                                .await
                                .context("重新啟用連線失敗")?;

                                if written.size().is_some() {
                                    writer.write_all(buf.filled()).await?;
                                }
                                match connection_activation.connection_activation_state() {
                                    ironrdp_connector::connection_activation::ConnectionActivationState::Finalized {
                                        desktop_size,
                                        share_id,
                                        input_flags: new_input_flags,
                                        static_channel_chunk_size,
                                        enable_server_pointer,
                                        pointer_software_rendering,
                                        refresh_rect_support: new_refresh_rect,
                                        suppress_output_support: new_suppress_output,
                                        ..
                                    } => {
                                        fb_w = desktop_size.width;
                                        fb_h = desktop_size.height;
                                        input_flags = new_input_flags;
                                        refresh_rect_support = new_refresh_rect;
                                        suppress_output_support = new_suppress_output;
                                        graphics_updates_since_activate = 0;
                                        redraw_stage = 0;
                                        redraw_deadline = tokio::time::Instant::now() + Duration::from_millis(400);
                                        no_graphics_deadline = tokio::time::Instant::now() + Duration::from_secs(NO_GRAPHICS_WAIT_SECS);

                                        image = DecodedImage::new(PixelFormat::RgbA32, fb_w, fb_h);
                                        active_stage.reactivate(
                                            connection_activation.io_channel_id(),
                                            connection_activation.user_channel_id(),
                                            share_id,
                                            enable_server_pointer,
                                            pointer_software_rendering,
                                            static_channel_chunk_size,
                                        );
                                        info!(
                                            session_id = %sid,
                                            fb_w,
                                            fb_h,
                                            refresh_rect_support,
                                            suppress_output_support,
                                            input_flags = ?input_flags,
                                            "RDP session reactivated"
                                        );
                                        if let Some(ref obs) = params.observer {
                                            obs(SessionLifecycleEvent::Resized {
                                                width: fb_w,
                                                height: fb_h,
                                            });
                                        }
                                        if !is_auto {
                                            hub.send_status(&SessionStatusPayload {
                                                session_id: &sid,
                                                state: "connected",
                                                code: None,
                                                message: "已連線",
                                                width: fb_w,
                                                height: fb_h,
                                                rtt_ms: Some(rtt_ms),
                                            });
                                        }
                                        break;
                                    }
                                    ironrdp_connector::connection_activation::ConnectionActivationState::Redirected {
                                        redirection,
                                    } => {
                                        let target = redirection
                                            .target_net_address
                                            .or(redirection.target_fqdn)
                                            .unwrap_or_else(|| format!("session {}", redirection.session_id));
                                        warn!(session_id = %sid, %target, "Server redirected during reactivation");
                                        return Err(anyhow!("伺服器要求導向至 {target}"));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            let r_str = format!("{reason:?}");
                            info!(session_id = %sid, reason = %r_str, "Server terminated RDP session");
                            let lower = r_str.to_lowercase();
                            if lower.contains("logon")
                                || lower.contains("credential")
                                || lower.contains("password")
                                || lower.contains("locked")
                                || lower.contains("disabled")
                                || lower.contains("expired")
                                || lower.contains("denied")
                                || lower.contains("privileges")
                                || lower.contains("insufficient access")
                                || lower.contains("access denied")
                                || lower.contains("access_denied")
                            {
                                return Err(anyhow!("{r_str}"));
                            }
                            break 'outer;
                        }
                        _ => {}
                    }
                }
                if failed_avc {
                    let previous = quality_reset.take();
                    let already_recovering = previous.as_ref().is_some_and(|reset| reset.lossless);
                    let reply = previous.and_then(|reset| reset.reply);
                    warn!(session_id = %sid, "AVC decode failed; requesting non-AVC graphics");
                    let packet = if already_recovering { None } else {
                        encode_quality_reset(&mut active_stage, true)?
                    };
                    let Some(packet) = packet else {
                        if let Some(reply) = reply {
                            let _ = reply.send(true);
                        }
                        return Err(anyhow!("{NO_GRAPHICS_MARK} AVC decode failed"));
                    };
                    writer.write_all(&packet).await?;
                    advertise_avc.store(false, Ordering::Release);
                    current_quality = None;
                    quality_reset = Some(QualityReset { recovery: true, ..QualityReset::new(true, reply) });
                    dirty_batch.clear();
                }
            }

            _ = tokio::time::sleep_until(redraw_deadline), if graphics_updates_since_activate == 0 && redraw_stage < 2 => {
                let prefer_suppress = redraw_stage == 0;
                redraw_stage += 1;
                if redraw_stage == 1 {
                    redraw_deadline = tokio::time::Instant::now() + Duration::from_millis(1300);
                }
                let frames = if prefer_suppress {
                    active_stage.request_full_redraw(
                        fb_w,
                        fb_h,
                        refresh_rect_support,
                        suppress_output_support,
                    )
                } else if refresh_rect_support {
                    active_stage.request_full_redraw(fb_w, fb_h, true, false)
                } else {
                    active_stage.request_full_redraw(
                        fb_w,
                        fb_h,
                        refresh_rect_support,
                        suppress_output_support,
                    )
                };
                match frames {
                    Ok(frames) => {
                        let mut sent_bytes = 0usize;
                        for frame in frames {
                            if !frame.is_empty() {
                                sent_bytes += frame.len();
                                if let Err(e) = writer.write_all(&frame).await {
                                    warn!(session_id = %sid, %e, "Failed writing full-redraw request");
                                    break;
                                }
                            }
                        }
                        info!(
                            session_id = %sid,
                            stage = redraw_stage,
                            sent_bytes,
                            refresh_rect_support,
                            suppress_output_support,
                            "No graphics updates yet; requested full redraw from server"
                        );
                    }
                    Err(e) => {
                        warn!(session_id = %sid, %e, "Failed encoding full-redraw request");
                    }
                }
            }
            _ = tokio::time::sleep_until(no_graphics_deadline), if graphics_updates_since_activate == 0 && (!params.lossless_quality || enable_egfx) => {
                warn!(session_id = %sid, enable_egfx, lossless = params.lossless_quality, "No graphics from server; asking caller to retry in classic lossless mode without EGFX");
                return Err(anyhow!("{NO_GRAPHICS_MARK} server sent no graphics"));
            }
            _ = stat_tick.tick(), if stat_budget > 0 => {
                stat_budget -= 1;
                #[cfg(windows)]
                let clip_state = win_clip_gate
                    .as_ref()
                    .map(|g| format!(
                        "monitor_ready={} ready={}",
                        g.monitor_ready.load(Ordering::Acquire),
                        g.ready.load(Ordering::Acquire)
                    ))
                    .unwrap_or_else(|| "off".to_owned());
                #[cfg(windows)]
                info!(session_id = %sid, clipboard = %clip_state, "Clipboard state");
                info!(
                    session_id = %sid,
                    secs = session_started.elapsed().as_secs(),
                    x224_pdus = stat_x224,
                    fastpath_pdus = stat_fastpath,
                    bytes = stat_bytes,
                    graphics_updates = graphics_updates_since_activate,
                    "Traffic summary"
                );
            }

            _ = clip_timeout_tick.tick() => {
                // The channel only becomes Ready after the server answered our initial format
                // list. If MonitorReady arrived but that list never went out (host clipboard busy
                // or the local backend gave up), send an empty one ourselves so both directions
                // unlock instead of staying dead for the whole session.
                #[cfg(windows)]
                if let Some(ref gate) = win_clip_gate {
                    let seq = gate.monitor_ready_seq.load(Ordering::Acquire);
                    if seq != clip_init_seen_seq {
                        clip_init_seen_seq = seq;
                        clip_init_stall = 0;
                        clip_init_fallback_sent = false;
                    }
                    if gate.monitor_ready.load(Ordering::Acquire)
                        && !gate.ready.load(Ordering::Acquire)
                        && !gate.sent_since_monitor_ready.load(Ordering::Acquire)
                        && !clip_init_fallback_sent
                    {
                        clip_init_stall = clip_init_stall.saturating_add(1);
                        if clip_init_stall >= 3 {
                            clip_init_fallback_sent = true;
                            if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                                if !cliprdr.is_ready() {
                                    match cliprdr.initiate_copy(&[]) {
                                        Ok(msgs) => match active_stage.process_svc_processor_messages(msgs) {
                                            Ok(frame) => {
                                                if !frame.is_empty() {
                                                    let _ = writer.write_all(&frame).await;
                                                }
                                                info!(session_id = %sid, seq, "CLIPRDR initial format list was stalled; sent an empty one to finish initialization");
                                            }
                                            Err(e) => warn!(session_id = %sid, %e, "CLIPRDR fallback encode failed"),
                                        },
                                        Err(e) => warn!(session_id = %sid, %e, "CLIPRDR fallback initiate_copy rejected"),
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                    if let Ok(msgs) = cliprdr.drive_timeouts() {
                        if let Ok(frame) = active_stage.process_svc_processor_messages(msgs) {
                            if !frame.is_empty() {
                                let _ = writer.write_all(&frame).await;
                            }
                        }
                    }
                }
            }

            _ = resize_retry_tick.tick(), if pending_resize.is_some() => {
                if let Some((w, h, scale)) = pending_resize {
                    pending_resize_attempts += 1;
                    match active_stage.encode_resize(w, h, Some(scale), None) {
                        Some(Ok(frame)) => {
                            if !frame.is_empty() {
                                writer.write_all(&frame).await.context("寫入 RDP 資料失敗")?;
                            }
                            info!(session_id = %sid, w, h, attempts = pending_resize_attempts, "Queued resize request sent");
                            pending_resize = None;
                        }
                        // ~30 s of retries: a server without display control never resizes.
                        _ if pending_resize_attempts >= 75 => {
                            warn!(session_id = %sid, w, h, "Server never opened the display control channel; giving up on resize");
                            pending_resize = None;
                        }
                        _ => {}
                    }
                }
            }

            _ = rdpdr_poll_tick.tick(), if rdpdr_attached => {
                if let Some(rdpdr) = active_stage.get_svc_processor_mut::<ironrdp_rdpdr::Rdpdr>() {
                    if let Ok(msgs) = rdpdr.poll_deferred_messages() {
                        if !msgs.is_empty() {
                            let wrapped = ironrdp_svc::SvcProcessorMessages::<ironrdp_rdpdr::Rdpdr>::new(msgs);
                            if let Ok(frame) = active_stage.process_svc_processor_messages(wrapped) {
                                if !frame.is_empty() {
                                    let _ = writer.write_all(&frame).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Coalesces overlapping or adjacent RDP dirty rectangles into a compact batch so
/// window drags and full-screen switches are pushed as one atomic frame instead of
/// dozens of fragmented horizontal strips.
#[derive(Default)]
struct DirtyBatch {
    rects: Vec<(u16, u16, u16, u16)>, // inclusive (left, top, right, bottom)
    displayed_peer: Option<u64>,
}

impl DirtyBatch {
    const MAX_RECTS: usize = 6;

    fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    fn clear(&mut self) {
        self.rects.clear();
    }

    fn total_area(&self) -> u64 {
        self.rects.iter().map(|&r| Self::rect_area(r)).sum()
    }

    fn rect_area(r: (u16, u16, u16, u16)) -> u64 {
        u64::from(r.2 - r.0 + 1) * u64::from(r.3 - r.1 + 1)
    }

    fn rect_union(a: (u16, u16, u16, u16), b: (u16, u16, u16, u16)) -> (u16, u16, u16, u16) {
        (a.0.min(b.0), a.1.min(b.1), a.2.max(b.2), a.3.max(b.3))
    }

    fn should_merge(a: (u16, u16, u16, u16), b: (u16, u16, u16, u16)) -> bool {
        let u = Self::rect_union(a, b);
        let ua = Self::rect_area(u);
        let sum = Self::rect_area(a) + Self::rect_area(b);
        // Always merge touching/overlapping or tightly adjacent strips with <= 35% overhead
        let expanded_a = (
            a.0.saturating_sub(2),
            a.1.saturating_sub(2),
            a.2.saturating_add(2),
            a.3.saturating_add(2),
        );
        let touches = expanded_a.0 <= b.2
            && expanded_a.2 >= b.0
            && expanded_a.1 <= b.3
            && expanded_a.3 >= b.1;
        touches && ua <= (sum * 135 / 100) + 4096
    }

    fn push(&mut self, left: u16, top: u16, right: u16, bottom: u16) {
        if right < left || bottom < top {
            return;
        }
        let mut cur = (left, top, right, bottom);
        loop {
            let mut merged = false;
            for i in 0..self.rects.len() {
                if Self::should_merge(self.rects[i], cur) {
                    cur = Self::rect_union(self.rects[i], cur);
                    self.rects.swap_remove(i);
                    merged = true;
                    break;
                }
            }
            if !merged {
                break;
            }
        }
        self.rects.push(cur);

        // Bound maximum disjoint rects by merging the pair with minimum wasted area
        while self.rects.len() > Self::MAX_RECTS {
            let mut best = (0usize, 1usize, u64::MAX);
            for i in 0..self.rects.len() {
                for j in (i + 1)..self.rects.len() {
                    let u = Self::rect_union(self.rects[i], self.rects[j]);
                    let waste = Self::rect_area(u)
                        .saturating_sub(Self::rect_area(self.rects[i]) + Self::rect_area(self.rects[j]));
                    if waste < best.2 {
                        best = (i, j, waste);
                    }
                }
            }
            let merged = Self::rect_union(self.rects[best.0], self.rects[best.1]);
            self.rects.swap_remove(best.1);
            self.rects[best.0] = merged;
        }
    }

    fn flush(&mut self, hub: &StreamHub, sid: &str, image: &DecodedImage) -> bool {
        let Some(peer) = hub.display_ready(sid) else { return false };
        let (width, height) = (image.width(), image.height());
        if width == 0 || height == 0 {
            return false;
        }
        if self.displayed_peer != Some(peer) {
            self.rects.clear();
            self.rects.push((0, 0, width - 1, height - 1));
        }
        self.rects.retain(|&(left, top, _, _)| left < width && top < height);
        for (_, _, right, bottom) in &mut self.rects {
            *right = (*right).min(width - 1);
            *bottom = (*bottom).min(height - 1);
        }
        if hub.send_rgba_batch(peer, sid, (width, height), &self.rects, image.data()) {
            self.rects.clear();
            self.displayed_peer = Some(peer);
            true
        } else {
            false
        }
    }
}

/// Decide whether to flush accumulated dirty rectangles on the 4ms tick:
/// flush immediately for small/interactive updates (typing, IME popup, hover),
/// while coalescing large drag bursts up to `max_coalesce` to keep frames tear-free.
fn should_flush_dirty_batch(
    area: u64,
    recent_kbd: bool,
    elapsed: Duration,
    max_coalesce: Duration,
) -> bool {
    area <= 180_000 || (recent_kbd && area <= 350_000) || elapsed >= max_coalesce
}

#[cfg(all(test, windows))]
mod hwdec_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn performance_flags_allow_full_window_drag() {
        let flags = default_performance_flags();
        assert!(!flags.contains(PerformanceFlags::DISABLE_FULLWINDOWDRAG));
        assert!(flags.contains(PerformanceFlags::ENABLE_FONT_SMOOTHING));
        assert!(flags.contains(PerformanceFlags::ENABLE_DESKTOP_COMPOSITION));
    }

    #[test]
    fn bitmap_config_switches_between_lossless_and_remotefx() {
        assert!(bitmap_config_for_quality(true).is_none());
        let cfg = bitmap_config_for_quality(false).expect("RemoteFX bitmap config");
        assert_eq!(cfg.color_depth, 32);
        assert!(cfg.lossy_compression);
        assert!(!cfg.codecs.0.is_empty(), "RemoteFX codec should be advertised");
    }

    #[test]
    fn adaptive_dirty_flush_prioritizes_typing_and_coalesces_large_drags() {
        let max_w = Duration::from_millis(12);
        // Small Bopomofo / caret redraw flushes right away at 4ms
        assert!(should_flush_dirty_batch(16_000, false, Duration::from_millis(4), max_w));
        // Medium IME candidate window during typing flushes right away at 4ms
        assert!(should_flush_dirty_batch(260_000, true, Duration::from_millis(4), max_w));
        // Large window drag waits to coalesce until 12ms window elapses
        assert!(!should_flush_dirty_batch(900_000, false, Duration::from_millis(4), max_w));
        assert!(should_flush_dirty_batch(900_000, false, Duration::from_millis(12), max_w));
    }

    #[tokio::test]
    async fn dirty_batch_coalesces_behind_credit_and_refreshes_a_new_socket() {
        use futures_util::{SinkExt as _, StreamExt as _};
        use tokio_tungstenite::{connect_async, tungstenite::Message};

        tokio::time::timeout(Duration::from_secs(3), async {
            let hub = StreamHub::start().await.unwrap();
            let url = format!("ws://127.0.0.1:{}/?token={}", hub.port, hub.token);
            let (mut socket, _) = connect_async(&url).await.unwrap();
            let first = loop {
                if let Some(peer) = hub.display_ready("s") {
                    break peer;
                }
                tokio::task::yield_now().await;
            };
            let mut batch = DirtyBatch::default();
            let image = DecodedImage::new(PixelFormat::RgbA32, 16, 16);
            assert!(batch.flush(&hub, "s", &image));
            let initial = socket.next().await.unwrap().unwrap().into_data();
            assert_eq!(&initial[18..22], &[16, 0, 16, 0]);

            batch.push(0, 0, 0, 0);
            assert!(batch.flush(&hub, "s", &image));
            socket.next().await.unwrap().unwrap();
            batch.push(2, 3, 5, 3);
            assert!(!batch.flush(&hub, "s", &image));
            batch.push(2, 4, 5, 4);
            assert!(!batch.flush(&hub, "s", &image));
            assert_eq!(batch.rects, vec![(2, 3, 5, 4)]);

            hub.send_pointer_default("s");
            assert_eq!(socket.next().await.unwrap().unwrap().into_data()[0], 0x04);
            let mut ack = vec![0x13, 1, 0, b's'];
            ack.extend_from_slice(&initial[10..14]);
            socket.send(Message::Binary(ack.into())).await.unwrap();
            while hub.display_ready("s").is_none() {
                tokio::task::yield_now().await;
            }
            assert!(batch.flush(&hub, "s", &image));
            let delta = socket.next().await.unwrap().unwrap().into_data();
            assert_eq!(&delta[14..22], &[2, 0, 3, 0, 4, 0, 2, 0]);
            assert!(batch.is_empty());

            let (mut next_socket, _) = connect_async(&url).await.unwrap();
            while !hub.display_ready("s").is_some_and(|peer| peer != first) {
                tokio::task::yield_now().await;
            }
            assert!(batch.flush(&hub, "s", &image));
            let fresh = next_socket.next().await.unwrap().unwrap().into_data();
            assert_eq!(&fresh[14..22], &[0, 0, 0, 0, 16, 0, 16, 0]);
        })
        .await
        .expect("loopback presentation test timed out");
    }

    #[test]
    fn dirty_batch_merges_adjacent_strips_and_keeps_distant_updates_separate() {
        let mut batch = DirtyBatch::default();
        // Simulate 4 horizontal 64px scanline strips from a dragged window
        batch.push(100, 0, 899, 63);
        batch.push(100, 64, 899, 127);
        batch.push(100, 128, 899, 191);
        batch.push(100, 192, 899, 255);
        assert_eq!(batch.rects.len(), 1);
        assert_eq!(batch.rects[0], (100, 0, 899, 255));

        // Distant tiny taskbar clock tick should stay separate instead of full-screen blowup
        batch.push(1850, 1040, 1919, 1079);
        assert_eq!(batch.rects.len(), 2);
    }

    #[test]
    fn fastpath_input_flag_check_detects_supported_modes() {
        assert!(!supports_fastpath_input(InputFlags::empty()));
        assert!(!supports_fastpath_input(InputFlags::SCANCODES | InputFlags::UNICODE));
        assert!(supports_fastpath_input(InputFlags::FASTPATH_INPUT));
        assert!(supports_fastpath_input(InputFlags::FASTPATH_INPUT_2));
        assert!(supports_fastpath_input(
            InputFlags::FASTPATH_INPUT | InputFlags::FASTPATH_INPUT_2
        ));
    }

    #[test]
    fn build_mouse_fastpath_event_maps_buttons_and_side_buttons() {
        let expect_mouse = |ev: Option<FastPathInputEvent>| match ev {
            Some(FastPathInputEvent::MouseEvent(pdu)) => pdu,
            other => panic!("expected MouseEvent, got {other:?}"),
        };
        let expect_mouse_x = |ev: Option<FastPathInputEvent>| match ev {
            Some(FastPathInputEvent::MouseEventEx(pdu)) => pdu,
            other => panic!("expected MouseEventEx, got {other:?}"),
        };

        let moved = expect_mouse(build_mouse_fastpath_event(10, 20, 0, "move", 0));
        assert_eq!(
            moved,
            MousePdu {
                flags: PointerFlags::MOVE,
                number_of_wheel_rotation_units: 0,
                x_position: 10,
                y_position: 20,
            }
        );

        for (button, button_flag) in [
            (0u8, PointerFlags::LEFT_BUTTON),
            (1, PointerFlags::MIDDLE_BUTTON_OR_WHEEL),
            (2, PointerFlags::RIGHT_BUTTON),
        ] {
            let down = expect_mouse(build_mouse_fastpath_event(100, 200, button, "down", 0));
            assert_eq!(down.flags, button_flag | PointerFlags::DOWN);
            assert_eq!(down.number_of_wheel_rotation_units, 0);
            assert_eq!((down.x_position, down.y_position), (100, 200));

            let up = expect_mouse(build_mouse_fastpath_event(100, 200, button, "up", 0));
            assert_eq!(up.flags, button_flag);
            assert_eq!(up.number_of_wheel_rotation_units, 0);
            assert_eq!((up.x_position, up.y_position), (100, 200));
        }

        let x1_down = expect_mouse_x(build_mouse_fastpath_event(300, 400, 3, "down", 0));
        assert_eq!(
            x1_down,
            MouseXPdu {
                flags: PointerXFlags::DOWN | PointerXFlags::BUTTON1,
                x_position: 300,
                y_position: 400,
            }
        );
        let x1_up = expect_mouse_x(build_mouse_fastpath_event(300, 400, 3, "up", 0));
        assert_eq!(x1_up.flags, PointerXFlags::BUTTON1);
        assert_eq!((x1_up.x_position, x1_up.y_position), (300, 400));

        let x2_down = expect_mouse_x(build_mouse_fastpath_event(500, 600, 4, "down", 0));
        assert_eq!(
            x2_down,
            MouseXPdu {
                flags: PointerXFlags::DOWN | PointerXFlags::BUTTON2,
                x_position: 500,
                y_position: 600,
            }
        );
        let x2_up = expect_mouse_x(build_mouse_fastpath_event(500, 600, 4, "up", 0));
        assert_eq!(x2_up.flags, PointerXFlags::BUTTON2);
        assert_eq!((x2_up.x_position, x2_up.y_position), (500, 600));

        for action in ["down", "up"] {
            assert!(build_mouse_fastpath_event(1, 2, 5, action, 0).is_none());
            assert!(build_mouse_fastpath_event(1, 2, 255, action, 0).is_none());
        }
    }

    #[test]
    fn build_mouse_fastpath_event_maps_wheels() {
        let expect_mouse = |ev: Option<FastPathInputEvent>| match ev {
            Some(FastPathInputEvent::MouseEvent(pdu)) => pdu,
            other => panic!("expected MouseEvent, got {other:?}"),
        };

        let vertical = expect_mouse(build_mouse_fastpath_event(11, 22, 0, "wheel", 120));
        assert_eq!(vertical.flags, PointerFlags::VERTICAL_WHEEL);
        assert_eq!(vertical.number_of_wheel_rotation_units, 120);
        assert_eq!((vertical.x_position, vertical.y_position), (11, 22));

        let vertical_back = expect_mouse(build_mouse_fastpath_event(11, 22, 0, "wheel", -120));
        assert_eq!(
            vertical_back.flags,
            PointerFlags::VERTICAL_WHEEL | PointerFlags::WHEEL_NEGATIVE
        );
        assert_eq!(vertical_back.number_of_wheel_rotation_units, -120);

        let horizontal = expect_mouse(build_mouse_fastpath_event(33, 44, 0, "hwheel", 60));
        assert_eq!(horizontal.flags, PointerFlags::HORIZONTAL_WHEEL);
        assert_eq!(horizontal.number_of_wheel_rotation_units, 60);
        assert_eq!((horizontal.x_position, horizontal.y_position), (33, 44));

        let horizontal_clamped = expect_mouse(build_mouse_fastpath_event(33, 44, 0, "hwheel", -300));
        assert_eq!(
            horizontal_clamped.flags,
            PointerFlags::HORIZONTAL_WHEEL | PointerFlags::WHEEL_NEGATIVE
        );
        assert_eq!(horizontal_clamped.number_of_wheel_rotation_units, -255);

        assert!(build_mouse_fastpath_event(1, 2, 0, "wheel", 0).is_none());
        assert!(build_mouse_fastpath_event(1, 2, 0, "hwheel", 0).is_none());
        assert!(build_mouse_fastpath_event(1, 2, 0, "unknown", 0).is_none());
    }

    #[test]
    fn filter_supported_fastpath_events_respects_mousex_flag() {
        let sample_events = || {
            vec![
                FastPathInputEvent::MouseEvent(MousePdu {
                    flags: PointerFlags::MOVE,
                    number_of_wheel_rotation_units: 0,
                    x_position: 1,
                    y_position: 2,
                }),
                FastPathInputEvent::MouseEventEx(MouseXPdu {
                    flags: PointerXFlags::BUTTON1,
                    x_position: 1,
                    y_position: 2,
                }),
                FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1E),
            ]
        };

        let with_mousex = filter_supported_fastpath_events(
            sample_events(),
            InputFlags::FASTPATH_INPUT | InputFlags::MOUSEX,
        );
        assert_eq!(with_mousex.len(), 3);
        assert!(matches!(with_mousex[0], FastPathInputEvent::MouseEvent(_)));
        assert!(matches!(with_mousex[1], FastPathInputEvent::MouseEventEx(_)));
        assert!(matches!(with_mousex[2], FastPathInputEvent::KeyboardEvent(_, 0x1E)));

        let without_mousex =
            filter_supported_fastpath_events(sample_events(), InputFlags::FASTPATH_INPUT);
        assert_eq!(without_mousex.len(), 2);
        assert!(matches!(without_mousex[0], FastPathInputEvent::MouseEvent(_)));
        assert!(matches!(without_mousex[1], FastPathInputEvent::KeyboardEvent(_, 0x1E)));
        assert!(without_mousex
            .iter()
            .all(|ev| !matches!(ev, FastPathInputEvent::MouseEventEx(..))));

        let empty_flags = filter_supported_fastpath_events(sample_events(), InputFlags::empty());
        assert_eq!(empty_flags.len(), 2);
        assert!(matches!(empty_flags[0], FastPathInputEvent::MouseEvent(_)));
    }

    #[cfg(windows)]
    #[test]
    fn win_clip_gate_blocks_until_ready_and_blocks_self_and_inactive_tabs() {
        let active = Arc::new(AtomicU64::new(1));
        let foreground = Arc::new(AtomicBool::new(true));
        let tab1 = WinClipGate::new(1, active.clone(), foreground.clone());
        let tab2 = WinClipGate::new(2, active.clone(), foreground.clone());

        // 1) Before CLIPRDR MonitorReady + FormatListResponse::Ok, NEVER forward WM_CLIPBOARDUPDATE
        assert!(!tab1.should_forward_clipboard_update(false));
        assert!(!tab2.should_forward_clipboard_update(false));

        // 1b) MonitorReady alone (channel still initializing, e.g. the initial format list never
        //     went out) must already unlock host->remote copy; otherwise the channel deadlocks.
        tab1.monitor_ready.store(true, Ordering::Release);
        assert!(tab1.should_forward_clipboard_update(false));
        assert!(!tab2.should_forward_clipboard_update(false));
        tab1.monitor_ready.store(false, Ordering::Release);

        // 2) Mark both tabs ready
        tab1.ready.store(true, Ordering::Release);
        tab2.ready.store(true, Ordering::Release);

        // 3) External host update (screenshot / Notepad / Explorer): only active tab forwards
        assert!(tab1.should_forward_clipboard_update(false));
        assert!(!tab2.should_forward_clipboard_update(false));

        // 4) MistRDP's own clipboard write (SetClipboardData or OleSetClipboard for remote files):
        //    BOTH tabs MUST ignore it so remote->host files are never stolen or echoed back!
        assert!(!tab1.should_forward_clipboard_update(true));
        assert!(!tab2.should_forward_clipboard_update(true));

        // 5) Switching active tab to tab2 hands host->remote forwarding cleanly to tab2
        active.store(0, Ordering::Release);
        assert!(!tab1.should_forward_clipboard_update(false));
        assert!(!tab2.should_forward_clipboard_update(false));
        active.store(2, Ordering::Release);
        assert!(!tab1.should_forward_clipboard_update(false));
        assert!(tab2.should_forward_clipboard_update(false));

        // 6) Second MonitorReady resets ready + sent_since_monitor_ready and bumps monitor_ready_seq
        tab2.sent_since_monitor_ready.store(true, Ordering::Release);
        let seq1 = tab2.note_monitor_ready();
        assert_eq!(seq1, 1);
        assert!(!tab2.ready.load(Ordering::Acquire));
        assert!(!tab2.sent_since_monitor_ready.load(Ordering::Acquire));
        assert!(tab2.monitor_ready.load(Ordering::Acquire));
        assert!(tab2.should_forward_clipboard_update(false));
        let seq2 = tab2.note_monitor_ready();
        assert_eq!(seq2, 2);

        // 7) Focus loss blocks all forwarding; updates while unfocused are detected by resync
        //    only after focus returns.
        tab2.record_forwarded_seq(10);
        foreground.store(false, Ordering::Release);
        assert!(!tab2.should_forward_clipboard_update(false));
        assert!(!tab2.should_resync_clipboard(11, false));
        foreground.store(true, Ordering::Release);
        assert!(!tab2.should_resync_clipboard(10, false));
        assert!(tab2.should_resync_clipboard(11, false));
        assert!(!tab2.should_resync_clipboard(11, true));
        assert!(!tab1.should_resync_clipboard(11, false));

        // 8) A remote-origin write from another MistRDP process (child viewer / marker) is
        //    suppressed even when the owner PID differs from the RDP GUI process.
        assert!(clipboard_origin_is_mist(100, 200, true, false, false));
        assert!(clipboard_origin_is_mist(100, 200, false, true, false));
        assert!(clipboard_origin_is_mist(0, 200, false, false, true));
        assert!(clipboard_origin_is_mist(200, 200, false, false, false));
        assert!(!clipboard_origin_is_mist(300, 200, false, false, false));
        assert!(!clipboard_origin_is_mist(0, 200, false, false, false));

        // 9) CLIPRDR temporary directory must be an absolute path <= 259 UTF-16 code units
        let tmp = default_cliprdr_temp_dir();
        assert!(std::path::Path::new(&tmp).is_absolute(), "temp dir must be absolute: {tmp}");
        assert!(tmp.encode_utf16().count() <= 259);
    }

    #[cfg(windows)]
    #[test]
    fn cliprdr_callback_policy_separates_local_clipboard_io_from_protocol_replies() {
        use CliprdrCallback::*;
        use CliprdrCallbackPolicy::*;

        // Local clipboard reads/writes require active tab AND foreground for new remote content
        // and for local->remote reads.
        for cb in [RemoteFormatList, FormatDataRequest] {
            assert_eq!(cliprdr_callback_policy(cb, true, true), Run);
            assert_eq!(cliprdr_callback_policy(cb, false, true), expected_when_blocked(cb));
            assert_eq!(cliprdr_callback_policy(cb, true, false), expected_when_blocked(cb));
            assert_eq!(cliprdr_callback_policy(cb, false, false), expected_when_blocked(cb));
        }

        // Remote Copy while unfocused must not touch the local clipboard; the protocol still acks.
        assert_eq!(cliprdr_callback_policy(RemoteFormatList, true, false), Ignore);
        // Remote FormatDataRequest still receives an error PDU instead of a hang or clipboard read.
        assert_eq!(cliprdr_callback_policy(FormatDataRequest, true, false), ReplyError);

        // FormatDataResponse is the answer to a local WM_RENDERFORMAT (deferred rendering) that
        // the local clipboard itself requested for content already copied while foreground.
        // Pasting into Notepad/Chrome/Paint (foreground=false) or after switching tabs must still
        // receive it, otherwise the local paste hangs or yields an empty string. ironrdp-cliprdr
        // only forwards responses that match `pending_format_data_requests`, so this never lets
        // an unsolicited remote push overwrite the clipboard while unfocused or on another tab.
        for (active_tab, foreground) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(
                cliprdr_callback_policy(FormatDataResponse, active_tab, foreground),
                Run,
                "FormatDataResponse must always reach the protocol reply matcher \
                 (active_tab={active_tab}, foreground={foreground})"
            );
        }

        // MonitorReady must still complete: answer with an empty list when local clipboard IO is blocked.
        assert_eq!(cliprdr_callback_policy(MonitorReady, true, true), Run);
        assert_eq!(cliprdr_callback_policy(MonitorReady, true, false), SendEmptyFormatList);
        assert_eq!(cliprdr_callback_policy(MonitorReady, false, true), SendEmptyFormatList);

        // Native on_ready may offer local files (clipboard read), so defer it until focus returns.
        assert_eq!(cliprdr_callback_policy(Ready, true, true), Run);
        assert_eq!(cliprdr_callback_policy(Ready, true, false), DeferInnerReady);
        assert_eq!(cliprdr_callback_policy(Ready, false, true), DeferInnerReady);

        // File-stream callbacks operate on already-copied file bytes, not the OS clipboard:
        // they stay on the active tab even while unfocused, and error on inactive tabs.
        for cb in [FileContentsRequest, FileContentsResponse] {
            assert_eq!(cliprdr_callback_policy(cb, true, true), Run);
            assert_eq!(cliprdr_callback_policy(cb, true, false), Run);
            assert_eq!(cliprdr_callback_policy(cb, false, true), ReplyError);
        }
        assert_eq!(cliprdr_callback_policy(RemoteFileList, true, false), Run);
        assert_eq!(cliprdr_callback_policy(RemoteFileList, false, true), Ignore);

        fn expected_when_blocked(cb: CliprdrCallback) -> CliprdrCallbackPolicy {
            match cb {
                FormatDataRequest => ReplyError,
                _ => Ignore,
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn queued_protocol_empty_format_list_does_not_mark_clipboard_synced_after_refocus() {
        use ClipboardMessageOrigin::*;
        use CliprdrCallback::*;
        use CliprdrCallbackPolicy::*;

        let active = Arc::new(AtomicU64::new(7));
        let foreground = Arc::new(AtomicBool::new(false));
        let gate = WinClipGate::new(7, active, foreground.clone());
        gate.note_monitor_ready(); // MonitorReady arrived while the window was unfocused.

        // 1) on_request_format_list is blocked from clipboard IO and queues a protocol-only
        //    empty FormatList. The enqueue happens while foreground is false.
        assert_eq!(cliprdr_callback_policy(MonitorReady, true, false), SendEmptyFormatList);
        let origin = ProtocolFormatListReply;
        assert!(!should_record_forwarded_clipboard_seq(origin, true, true, false));

        // 2) The main window regains foreground BEFORE that queued SessionInput is dequeued.
        foreground.store(true, Ordering::Release);
        assert!(gate.can_use_local_clipboard());

        // 3) At dequeue all three old conditions are now true: active tab, is_copy_msg, and
        //    clipboard_io_allowed. The preserved protocol origin must still prevent recording
        //    the current OS sequence as forwarded.
        let record = should_record_forwarded_clipboard_seq(
            origin,
            true,
            true,
            gate.can_use_local_clipboard(),
        );
        assert!(!record, "protocol empty reply must never count as a synced local snapshot");
        if record {
            gate.record_forwarded_seq(42);
        }
        assert!(
            gate.should_resync_clipboard(42, false),
            "following SyncClipboard must still send the real local image after refocus"
        );

        // 4) A genuine local clipboard snapshot (including a legitimate empty clipboard clear
        //    arriving as SendInitiateCopy(empty)) keeps the existing behavior: when active and
        //    foreground it commits the sequence and a redundant resync is suppressed.
        let record = should_record_forwarded_clipboard_seq(
            LocalClipboardSnapshot,
            true,
            true,
            gate.can_use_local_clipboard(),
        );
        assert!(record);
        if record {
            gate.record_forwarded_seq(42);
        }
        assert!(!gate.should_resync_clipboard(42, false));
    }

    fn feed_gfx(gfx: &mut GraphicsPipelineClient, pdu: ironrdp_egfx::pdu::GfxPdu) {
        use ironrdp_dvc::DvcProcessor as _;
        let packet = ironrdp_core::encode_vec(&pdu).unwrap();
        gfx.process(1, &ironrdp_graphics::zgfx::wrap_uncompressed(&packet)).unwrap();
    }

    #[test]
    fn egfx_decodes_avc420_and_avc444_and_reports_failed_updates() {
        use ironrdp_dvc::DvcProcessor as _;
        use ironrdp_egfx::encode::{EncodeFrame, H264Encoder, OpenH264Encoder};
        use ironrdp_egfx::pdu::{
            Avc420BitmapStream, Avc444BitmapStream, CapabilitiesConfirmPdu, Codec1Type,
            CreateSurfacePdu, Encoding, EndFramePdu, GfxPdu, MapSurfaceToOutputPdu, QuantQuality,
            StartFramePdu, Timestamp,
            ResetGraphicsPdu, WireToSurface1Pdu, annex_b_to_avc,
        };
        use ironrdp_pdu::geometry::ExclusiveRectangle;

        let mut encoder = OpenH264Encoder::new().unwrap();
        let pixels = [170; 64 * 64 * 4];
        let make_frame = || EncodeFrame { data: &pixels, width: 64, height: 64 };
        let annex_b = encoder.encode(make_frame()).unwrap();
        let avc = annex_b_to_avc(&annex_b);
        let fail = Arc::new(AtomicBool::new(false));
        let mut gfx = GraphicsPipelineClient::new(Box::new(MistGfxHandler {
            session_id: "test-avc".to_string(),
            allow_avc: Arc::new(AtomicBool::new(true)),
            avc_failed: fail.clone(),
        }), Some(Box::new(SurfaceDecoders::default())));
        gfx.start(1).unwrap();
        feed_gfx(&mut gfx, GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(
            &MistGfxHandler::advertised_capabilities(true)[0],
        )));
        feed_gfx(&mut gfx, GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width: 64, height: 64, monitors: Vec::new(),
        }));
        let rect = ExclusiveRectangle { left: 0, top: 0, right: 64, bottom: 64 };
        let stream = |data| Avc420BitmapStream {
            rectangles: vec![rect.clone()],
            quant_qual_vals: vec![QuantQuality { quantization_parameter: 24, progressive: false, quality: 100 }],
            data,
        };
        for (surface_id, codec_id, bitmap_data) in [
            (1, Codec1Type::Avc420, ironrdp_core::encode_vec(&stream(&avc)).unwrap()),
            (2, Codec1Type::Avc444v2, ironrdp_core::encode_vec(&Avc444BitmapStream {
                encoding: Encoding::LUMA_AND_CHROMA,
                stream1: stream(&annex_b),
                stream2: Some(stream(&annex_b)),
            }).unwrap()),
        ] {
            feed_gfx(&mut gfx, GfxPdu::CreateSurface(CreateSurfacePdu {
                surface_id, width: 64, height: 64, pixel_format: ironrdp_egfx::pdu::PixelFormat::XRgb,
            }));
            feed_gfx(&mut gfx, GfxPdu::MapSurfaceToOutput(MapSurfaceToOutputPdu {
                surface_id, output_origin_x: 0, output_origin_y: 0,
            }));
            let _ = gfx.drain_output();
            let wire = |bitmap_data| GfxPdu::WireToSurface1(WireToSurface1Pdu {
                surface_id, codec_id, destination_rectangle: rect.clone(),
                pixel_format: ironrdp_egfx::pdu::PixelFormat::XRgb, bitmap_data,
            });
            let frame_id = u32::from(surface_id);
            feed_gfx(&mut gfx, GfxPdu::StartFrame(StartFramePdu {
                timestamp: Timestamp { hours: 0, minutes: 0, seconds: 0, milliseconds: 0 },
                frame_id,
            }));
            feed_gfx(&mut gfx, wire(bitmap_data));
            feed_gfx(&mut gfx, GfxPdu::EndFrame(EndFramePdu { frame_id }));
            assert!(!fail.load(Ordering::Acquire));
            assert!(!gfx.drain_output().is_empty());
            feed_gfx(&mut gfx, wire(vec![0xff]));
            assert!(fail.swap(false, Ordering::AcqRel));
            assert!(gfx.is_active());
        }
    }

    #[test]
    fn egfx_quality_reset_changes_wire_flags_and_waits_for_new_frames() {
        use ironrdp_dvc::DvcProcessor as _;
        use ironrdp_egfx::pdu::{CapabilitiesConfirmPdu, GfxPdu};
        let mut gfx = GraphicsPipelineClient::new(Box::new(MistGfxHandler {
            session_id: "test-reset".to_string(),
            allow_avc: Arc::new(AtomicBool::new(false)),
            avc_failed: Arc::new(AtomicBool::new(false)),
        }), Some(Box::new(SurfaceDecoders::default())));
        gfx.start(1).unwrap();
        assert!(quality_reset_pdu(&mut gfx, false).is_none());
        let initial = EgfxCapabilitySet::V10_6Err {
            flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
        };
        feed_gfx(&mut gfx, GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(&initial)));
        assert!(!gfx.codec_capabilities().avc420);
        let smooth = EgfxCapabilitySet::V10_6Err { flags: CapabilitiesV104Flags::SMALL_CACHE };
        let Some(GfxPdu::CapabilitiesAdvertise(offer)) = quality_reset_pdu(&mut gfx, false)
            else { panic!("expected an EGFX reset") };
        assert_eq!(offer.0[0].parsed().unwrap().unwrap(), smooth);
        let reset = QualityReset::new(false, None);
        assert!(!reset.accepts_frame(&gfx));
        assert!(quality_reset_pdu(&mut gfx, true).is_none());
        feed_gfx(&mut gfx, GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(&smooth)));
        assert!(gfx.codec_capabilities().avc420 && gfx.codec_capabilities().avc444);
        assert!(!reset.accepts_frame(&gfx));
        let Some(GfxPdu::CapabilitiesAdvertise(offer)) = quality_reset_pdu(&mut gfx, true)
            else { panic!("expected a non-AVC EGFX reset") };
        assert_eq!(offer.0[0].parsed().unwrap().unwrap(), initial);

        let mut legacy = GraphicsPipelineClient::new(Box::new(MistGfxHandler {
            session_id: "test-legacy".to_string(),
            allow_avc: Arc::new(AtomicBool::new(false)),
            avc_failed: Arc::new(AtomicBool::new(false)),
        }), None);
        legacy.start(1).unwrap();
        feed_gfx(&mut legacy, GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(
            &EgfxCapabilitySet::V8 { flags: CapabilitiesV8Flags::SMALL_CACHE },
        )));
        assert!(quality_reset_pdu(&mut legacy, false).is_none());
    }

    #[test]
    fn egfx_handler_advertises_non_avc_capabilities_and_disconnect_ultimatum_is_classified() {
        use ironrdp_dvc::DvcProcessor as _;
        let mut gfx = GraphicsPipelineClient::new(
            Box::new(MistGfxHandler {
                session_id: "test-egfx".to_string(),
                allow_avc: Arc::new(AtomicBool::new(false)),
                avc_failed: Arc::new(AtomicBool::new(false)),
            }),
            None,
        );
        let msgs = gfx.start(1).expect("EGFX start must emit CapabilitiesAdvertise");
        assert!(!msgs.is_empty());
        assert_eq!(MistGfxHandler::advertised_capabilities(false).len(), 8);

        let (code, msg) = classify_error_text(
            "Error { context: \"decode error\", kind: Decode(Error { context: \"decode_send_data_indication\", kind: Other { description: \"received disconnect provider ultimatum\" }, source: None }), source: None }",
        );
        assert_eq!(code, "DISCONNECTED_BY_SERVER");
        assert!(msg.contains("遠端伺服器主動關閉連線"));
    }

    #[cfg(windows)]
    #[test]
    fn win_clipboard_subclass_blocks_premature_updates_and_cleans_up_arc() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_CLIPBOARDUPDATE};

        let (tx, mut rx) = mpsc::unbounded_channel();
        let proxy = SessionClipboardProxy { tx };
        let active = Arc::new(AtomicU64::new(42));
        let foreground = Arc::new(AtomicBool::new(true));
        let gate = Arc::new(WinClipGate::new(42, active, foreground));
        let gate_for_thread = gate.clone();

        let join = std::thread::spawn(move || {
            let com_hr = unsafe {
                windows_sys::Win32::System::Com::CoInitializeEx(
                    std::ptr::null(),
                    windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32,
                )
            };
            let com_inited = com_hr >= 0;
            let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
            let win_cb = ironrdp_cliprdr_native::WinClipboard::with_file_transfer(proxy, true)
                .expect("WinClipboard should initialize on STA thread");
            let (hwnd, raw_gate) = patch_win_clipboard_always_listen(tid, gate_for_thread)
                .expect("IronRDPClipboardMonitor window should be found and subclassed");

            // While gate.ready == false (Initialization phase), WM_CLIPBOARDUPDATE MUST be absorbed
            // and never emit a premature SendInitiateCopy PDU.
            unsafe {
                SendMessageW(hwnd, WM_CLIPBOARDUPDATE, 0, 0);
            }

            unpatch_win_clipboard_always_listen(hwnd, raw_gate);
            drop(win_cb);

            if com_inited {
                unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
            }
        });

        join.join().expect("clipboard subclass test thread must not panic");
        assert!(
            rx.try_recv().is_err(),
            "Premature WM_CLIPBOARDUPDATE before CLIPRDR Ready must not emit ClipboardMessage"
        );
        assert_eq!(
            Arc::strong_count(&gate),
            1,
            "WinClipGate Arc reference must be reclaimed cleanly on unpatch"
        );
    }

    #[test]
    fn build_sync_flags_sets_requested_locks() {
        assert_eq!(build_sync_flags(false, false, false), SynchronizeFlags::empty());
        let f = build_sync_flags(true, true, false);
        assert!(f.contains(SynchronizeFlags::SCROLL_LOCK));
        assert!(f.contains(SynchronizeFlags::NUM_LOCK));
        assert!(!f.contains(SynchronizeFlags::CAPS_LOCK));
        let all = build_sync_flags(true, true, true);
        assert!(all.contains(SynchronizeFlags::CAPS_LOCK));
    }

    #[test]
    fn classify_auth_failure_errors() {
        let (code1, msg1) = classify_error_text("CredSSP error: STATUS_LOGON_FAILURE (0xC000006D)");
        assert_eq!(code1, "AUTH_FAILED");
        assert!(msg1.contains("帳號或密碼錯誤"));

        let (code2, msg2) = classify_error_text("NTSTATUS 0xc0000234 account_locked_out");
        assert_eq!(code2, "AUTH_FAILED");
        assert!(msg2.contains("鎖定"));

        let (code3, _) = classify_error_text("[AUTH_FAILED] unexpected eof");
        assert_eq!(code3, "AUTH_FAILED");

        let (code4, msg4) = classify_error_text("TLS 連線失敗：schannel handshake error | detail");
        assert_eq!(code4, "TLS_ERROR");
        assert!(msg4.contains("schannel handshake error"));
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn extract_spki_handles_windows_self_signed_v3_and_v1_certs() {
        let fake_pubkey: Vec<u8> = (0u8..140u8).collect();
        let mut bit_str = vec![0u8]; // 0 unused bits
        bit_str.extend_from_slice(&fake_pubkey);

        let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2A, 0x86, 0x48]);
        let spki = der_tlv(0x30, &[alg_id.clone(), der_tlv(0x03, &bit_str)].concat());

        // Non-canonical PrintableString containing '_' (common in Windows LAN NetBIOS CNs)
        let bad_cn = der_tlv(0x13, b"WIN_LAN_SERVER_01");
        let name = der_tlv(0x30, &bad_cn);
        let serial = der_tlv(0x02, &[0x01, 0x02, 0x03]);
        let validity = der_tlv(0x30, &[0x17, 0x02, b'0', b'0']);

        // v3 cert with explicit [0] version tag
        let version_v3 = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let tbs_v3 = der_tlv(
            0x30,
            &[
                version_v3,
                serial.clone(),
                alg_id.clone(),
                name.clone(),
                validity.clone(),
                name.clone(),
                spki.clone(),
            ]
            .concat(),
        );
        let cert_v3 = der_tlv(0x30, &[tbs_v3, alg_id.clone(), der_tlv(0x03, &[0x00, 0xAA])].concat());
        assert_eq!(
            extract_spki_public_key_from_cert_der(&cert_v3),
            Some(fake_pubkey.clone())
        );

        // v1 cert without optional [0] version tag
        let tbs_v1 = der_tlv(
            0x30,
            &[serial, alg_id.clone(), name.clone(), validity, name, spki].concat(),
        );
        let cert_v1 = der_tlv(0x30, &[tbs_v1, alg_id, der_tlv(0x03, &[0x00, 0xBB])].concat());
        assert_eq!(extract_spki_public_key_from_cert_der(&cert_v1), Some(fake_pubkey));

        // Reject garbage / truncated DER cleanly
        assert_eq!(extract_spki_public_key_from_cert_der(&[]), None);
        assert_eq!(extract_spki_public_key_from_cert_der(&[0x30, 0x80, 0x00]), None);
    }

    #[test]
    fn sanitize_drive_name_filters_to_safe_ascii() {
        assert_eq!(sanitize_drive_name(Path::new("/home/user/Downloads")), "Downloads");
        assert_eq!(sanitize_drive_name(Path::new("/tmp/我的資料夾")), "MistShare");
        assert_eq!(sanitize_drive_name(Path::new("/tmp/my share_01!")), "myshare_01");
    }

    #[test]
    fn normalize_share_folder_accepts_existing_temp_dir_and_rejects_missing() {
        let tmp = std::env::temp_dir();
        let norm = normalize_share_folder(&tmp.to_string_lossy()).expect("temp dir should exist");
        assert!(norm.is_dir());
        assert!(!norm.to_string_lossy().starts_with(r"\\?\"));
        assert!(normalize_share_folder("   ").is_none());
        assert!(normalize_share_folder("/path/that/does/not/exist/mistrdp_xyz").is_none());
    }

    #[test]
    fn rdp_connect_from_non_tokio_thread_does_not_panic() {
        let closed_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };

        let rt = tokio::runtime::Runtime::new().unwrap();
        let hub = rt.block_on(StreamHub::start()).unwrap();
        let mut rx = hub.subscribe_raw();
        let mgr = RdpManager::new(hub, rt.handle().clone());

        let mgr_clone = mgr.clone();
        let join = std::thread::spawn(move || {
            mgr_clone.connect(ConnectParams {
                session_id: "test-non-tokio".to_string(),
                host: "127.0.0.1".to_string(),
                port: closed_port,
                username: "tester".to_string(),
                domain: None,
                password: "pw".to_string(),
                width: 1280,
                height: 720,
                clipboard_enabled: false,
                audio_enabled: false,
                lossless_quality: true,
                shared_folder: None,
                accept_self_signed_tls: true,
                scale: 100,
                automation: false,
                cert_verifier: None,
                observer: None,
            })
        });

        let connect_res = join.join().expect("connect() must never panic off-runtime");
        assert!(connect_res.is_ok());

        let saw_error = rt.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if let Ok(Ok(frame)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await
                {
                    if frame.first() == Some(&0x03) {
                        let txt = String::from_utf8_lossy(&frame[1..]);
                        if txt.contains("\"test-non-tokio\"") && txt.contains("\"error\"") {
                            return true;
                        }
                    }
                }
            }
            false
        });
        assert!(saw_error, "expected RDP task to report TCP connect error over StreamHub");
    }

    #[test]
    fn fastpath_wire_keeps_mixed_input_in_order_across_packets() {
        use ironrdp_core::ReadCursor;
        let events: Vec<_> = (0..FastPathInput::MAX_EVENTS + 2).map(|i| match i % 3 {
            0 => FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1e),
            1 => FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::MOVE,
                number_of_wheel_rotation_units: 0,
                x_position: i as u16,
                y_position: 17,
            }),
            _ => FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1e),
        }).collect();
        let frames: Vec<_> = encode_fastpath(&events).collect::<Result<_>>().unwrap();
        assert_eq!(frames.len(), 2);
        let decoded: Vec<_> = frames.iter().flat_map(|frame| {
            use ironrdp_core::Decode as _;
            FastPathInput::decode(&mut ReadCursor::new(frame)).unwrap().input_events().to_vec()
        }).collect();
        assert_eq!(decoded, events);
    }

    #[test]
    fn ws_input_frames_become_ordered_key_events() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hub = rt.block_on(StreamHub::start()).unwrap();
        let mgr = RdpManager::new(hub, rt.handle().clone());
        let (tx, mut rx) = mpsc::unbounded_channel();
        mgr.sessions.lock().unwrap().insert(
            "s1".into(),
            SessionHandle {
                generation: 1,
                tx,
                audio_enabled: Arc::new(AtomicBool::new(true)),
                frame_seq: Arc::new(AtomicU64::new(0)),
                frame_notify: Arc::new(Notify::new()),
            },
        );
        mgr.handle_ws_input(&[0x10, 2, 0, b's', b'1', 0x1E, 2]);
        mgr.handle_ws_input(&[0x10, 2, 0, b's', b'1', 0x1E, 0]);
        mgr.handle_ws_input(&[0x11, 2, 0, b's', b'1', 0x41, 0x00, 1]);
        mgr.handle_ws_input(&[0x10, 9, 0, b's', b'1']); // truncated: ignored
        let mut got = Vec::new();
        while let Ok(SessionInput::FastPath(ev)) = rx.try_recv() {
            got.push(ev);
        }
        assert_eq!(got.len(), 3);
        assert!(matches!(got[0][0], FastPathInputEvent::KeyboardEvent(f, 0x1E) if !f.contains(KeyboardFlags::RELEASE)));
        assert!(matches!(got[1][0], FastPathInputEvent::KeyboardEvent(f, 0x1E) if f.contains(KeyboardFlags::RELEASE)));
        assert!(matches!(got[2][0], FastPathInputEvent::UnicodeKeyboardEvent(_, 0x41)));
    }

    #[test]
    fn late_registration_does_not_steal_clipboard() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hub = rt.block_on(StreamHub::start()).unwrap();
        let mgr = RdpManager::new(hub, rt.handle().clone());
        let (tx, mut rx) = mpsc::unbounded_channel();
        mgr.set_active_session(Some("B"));
        {
            let mut map = mgr.sessions.lock().unwrap();
            map.insert(
                "B".into(),
                SessionHandle {
                    generation: 2,
                    tx,
                    audio_enabled: Arc::new(AtomicBool::new(true)),
                    frame_seq: Arc::new(AtomicU64::new(0)),
                    frame_notify: Arc::new(Notify::new()),
                },
            );
            mgr.register_clipboard("B", 2);
            mgr.register_clipboard("A", 1);
        }
        assert_eq!(mgr.active_clip_gen.load(Ordering::Acquire), 2);
        mgr.set_active_session(None);
        assert!(matches!(rx.try_recv(), Ok(SessionInput::CancelPaste)));
        mgr.register_clipboard("B", 3);
        assert_eq!(mgr.active_clip_gen.load(Ordering::Acquire), 0);
    }

    #[test]
    fn same_session_id_generation_prevents_stale_eviction() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hub = rt.block_on(StreamHub::start()).unwrap();
        let mgr = RdpManager::new(hub, rt.handle().clone());

        let (tx1, _rx1) = mpsc::unbounded_channel();
        let (tx2, _rx2) = mpsc::unbounded_channel();
        let gen1 = NEXT_SESSION_GEN.fetch_add(1, Ordering::Relaxed);
        let gen2 = NEXT_SESSION_GEN.fetch_add(1, Ordering::Relaxed);

        let audio1 = Arc::new(AtomicBool::new(true));
        let audio2 = Arc::new(AtomicBool::new(true));
        {
            let mut map = mgr.sessions.lock().unwrap();
            map.insert(
                "dup-sid".into(),
                SessionHandle {
                    generation: gen1,
                    tx: tx1,
                    audio_enabled: audio1,
                    frame_seq: Arc::new(AtomicU64::new(0)),
                    frame_notify: Arc::new(Notify::new()),
                },
            );
            map.insert(
                "dup-sid".into(),
                SessionHandle {
                    generation: gen2,
                    tx: tx2,
                    audio_enabled: audio2.clone(),
                    frame_seq: Arc::new(AtomicU64::new(0)),
                    frame_notify: Arc::new(Notify::new()),
                },
            );
            // Stale gen1 cleanup MUST NOT remove gen2
            if map.get("dup-sid").is_some_and(|h| h.generation == gen1) {
                map.remove("dup-sid");
            }
            assert_eq!(map.get("dup-sid").map(|h| h.generation), Some(gen2));
        }
        mgr.set_audio_enabled("dup-sid", false);
        assert!(!audio2.load(Ordering::Relaxed));
        mgr.set_audio_enabled("dup-sid", true);
        assert!(audio2.load(Ordering::Relaxed));
        {
            let mut map = mgr.sessions.lock().unwrap();
            // Matching gen2 cleanup removes it cleanly
            if map.get("dup-sid").is_some_and(|h| h.generation == gen2) {
                map.remove("dup-sid");
            }
            assert!(!map.contains_key("dup-sid"));
        }
    }

    fn autodetect_test_config() -> ironrdp_connector::Config {
        ironrdp_connector::Config {
            desktop_size: DesktopSize { width: 1024, height: 768 },
            monitor_layout: None,
            desktop_scale_factor: 0,
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: None,
            monitor_extended_layout: None,
            relative_mouse_input: false,
            enable_tls: true,
            enable_credssp: false,
            enable_standard_rdp_security: false,
            credentials: Credentials::UsernamePassword { username: "test".into(), password: "test".into() },
            domain: None,
            client_build: 0,
            client_name: "test".into(),
            keyboard_type: KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            keyboard_layout: 0,
            connection_type: ConnectionType::Autodetect,
            ime_file_name: String::new(),
            bitmap: None,
            dig_product_id: String::new(),
            client_dir: String::new(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: RailSupportLevel::empty(),
            platform: MajorPlatformType::UNIX,
            hardware_id: None,
            request_data: None,
            autologon: false,
            enable_audio_playback: false,
            enable_audio_capture: false,
            performance_flags: Default::default(),
            license_cache: None,
            timezone_info: Default::default(),
            compression_type: None,
            enable_server_pointer: false,
            pointer_software_rendering: false,
            multitransport_flags: Some(MultiTransportFlags::empty()),
            support_dyn_vc_gfx_protocol: true,
        }
    }

    #[test]
    fn auto_detect_requests_are_answered_before_the_session_is_active() {
        use ironrdp_connector::connection_activation::{ConnectionActivationSequence, ConnectionActivationState};
        use ironrdp_connector::{ClientConnector, ClientConnectorState, Sequence as _};
        use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
        use ironrdp_pdu::rdp::autodetect::{
            AutoDetectReqPdu, AutoDetectRequest, AutoDetectResponse, AutoDetectRspPdu, BW_RESULTS_CONTINUOUS,
        };
        use ironrdp_pdu::x224::X224;

        const IO: u16 = 1003;
        const USER: u16 = 1007;
        const MESSAGE: u16 = 1010;

        let request = |request| {
            ironrdp_core::encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
                initiator_id: 1002,
                channel_id: MESSAGE,
                user_data: ironrdp_core::encode_vec(&AutoDetectReqPdu::new(request)).unwrap().into(),
            })))
            .unwrap()
        };
        let reply = |frame: &[u8]| {
            let X224(McsMessage::SendDataRequest(data)) = ironrdp_core::decode(frame).unwrap() else {
                panic!("expected a Send Data Request");
            };
            assert_eq!((data.initiator_id, data.channel_id), (USER, MESSAGE));
            ironrdp_core::decode::<AutoDetectRspPdu>(&data.user_data).unwrap().response
        };
        let cases = [
            (AutoDetectRequest::rtt_continuous(7), Some(AutoDetectResponse::RttResponse { sequence_number: 7 })),
            (AutoDetectRequest::bw_start_continuous(8), None),
            (
                AutoDetectRequest::bw_stop_continuous(9),
                Some(AutoDetectResponse::BandwidthMeasureResults {
                    sequence_number: 9,
                    response_type: BW_RESULTS_CONTINUOUS,
                    time_delta_ms: 1,
                    byte_count: 0,
                }),
            ),
        ];

        let mut connector = ClientConnector::new(autodetect_test_config(), "127.0.0.1:1".parse().unwrap());
        connector.message_channel_id = Some(MESSAGE);
        connector.state = ClientConnectorState::MultitransportBootstrapping {
            io_channel_id: IO,
            user_channel_id: USER,
            message_channel_id: Some(MESSAGE),
            requests_seen: 0,
        };
        let mut activation = ConnectionActivationSequence::new(autodetect_test_config(), IO, USER)
            .with_message_channel(Some(MESSAGE));

        for (sent, expected) in cases {
            let frame = request(sent);
            let mut output = ironrdp_core::WriteBuf::new();
            connector.step(&frame, None, &mut output).unwrap();
            assert!(matches!(connector.state, ClientConnectorState::MultitransportBootstrapping { .. }));
            assert_eq!((!output.filled().is_empty()).then(|| reply(output.filled())), expected);

            output.clear();
            activation.step(&frame, None, &mut output).unwrap();
            assert!(matches!(
                activation.connection_activation_state(),
                ConnectionActivationState::CapabilitiesExchange
            ));
            assert_eq!((!output.filled().is_empty()).then(|| reply(output.filled())), expected);
        }
    }
}
