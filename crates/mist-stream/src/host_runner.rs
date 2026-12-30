//! MistStream Host runtime (Windows):
//! - Runs both unified `MistRDP.exe` v2 6-digit room mode (`--mist-host-worker` / `--mist-host-service` /
//!   `--mist-host-install` / `--mist-host-start` / `--mist-host-stop` / `--mist-host-uninstall`)
//!   AND legacy standalone `mist_host.exe` v1 mode.
//! - Implements `BI_AUTH` dual authorization (Argon2id Home Password + per-IP rate limiting +
//!   native Win32 consent popup on active user desktop + View-Only enforcement) and Approach 1
//!   safe automatic Windows Lock Screen unlock with dark MistVDD privacy screen.

use anyhow::{Context, Result, bail};
use openh264::OpenH264API;
use openh264::encoder::{BitRate, Encoder as SwEncoder, EncoderConfig, FrameRate};
use openh264::formats::{BgraSliceU8, YUVBuffer};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::System::Power::{
    ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
use zeroize::Zeroize;

use crate::avc444::Avc444Splitter;
use crate::capture::*;
use crate::host_config::{
    self, AccessPolicy, ActiveViewerInfo, AuthClientMsg, AuthEvent, AuthRateLimiter, AuthRequest,
    HostConfig, HostRuntimeStatus, PublicHostConfig, RateLimitKey, ReconnectTokenStore,
    SessionMeta,
};
use crate::host_log::{herr, hlog};
use crate::keymap::{DecodedKeyAction, HostKeyState};
use crate::mf_dec::enable_d3d11_multithread;
use crate::mf_enc::{IntelEncoder, is_intel};
use crate::video_processor::{VideoProcessor, render_target};
use crate::net::*;
use crate::nvenc::*;
use crate::vdd::{self, VddSession};
use crate::win_consent::{self, ConsentCancelToken, ConsentOutcome, ConsentRequest, SpawnedConsent};
use crate::win_cursor;
use crate::win_desktop;
use crate::win_input::{InputCmd, InputInjector};
use crate::win_privacy::LocalInputBlocker;
use crate::win_service::{self, WorkerControlEvents};
use crate::win_session_bar::{SessionBarEvent, SessionBarHandle};
use crate::win_unlock;

#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(u_period: u32) -> u32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum DisconnectReason {
    Normal = 0,
    ReplacedByNewViewer = 1,
    OtherSessionLogin = 2,
    LocalTakeover = 3,
    ServiceStop = 4,
}

impl DisconnectReason {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ReplacedByNewViewer,
            2 => Self::OtherSessionLogin,
            3 => Self::LocalTakeover,
            4 => Self::ServiceStop,
            _ => Self::Normal,
        }
    }

    fn quic_code(self) -> u32 {
        match self {
            Self::Normal => ERR_NORMAL_CLOSE,
            Self::ReplacedByNewViewer => ERR_SESSION_REPLACED,
            Self::OtherSessionLogin => ERR_OTHER_SESSION,
            Self::LocalTakeover => ERR_LOCAL_TAKEOVER,
            Self::ServiceStop => ERR_SERVICE_STOP,
        }
    }

    fn should_lock_workstation(self) -> bool {
        matches!(self, Self::Normal | Self::LocalTakeover)
    }
}

#[derive(Default)]
struct InputStats {
    moves: Vec<u64>,
    reliable: Vec<u64>,
    key_events: u64,
    unicode_chars: u64,
    stuck_released: u64,
    keyframe_reqs: u64,
    resize_reqs: u64,
}

struct SessionDisplayState {
    window_size: Mutex<Option<(u32, u32)>>,
    vdd_resolution: AtomicI32,
    resolution: AtomicI32,
    stream_resolution_supported: bool,
    resolution_gen: AtomicU64,
    resize_gen: AtomicU64,
    desktop_gen: Arc<AtomicU64>,
    capture_rect: Mutex<(i32, i32, i32, i32)>,
    /// `-1` = default/auto (MistVDD or primary), `>= 0` = explicit physical monitor index
    selected_monitor_idx: AtomicI32,
    monitor_gen: AtomicU64,
    active_monitor_index: AtomicU32,
    active_monitor_count: AtomicU32,
    monitor_names: Mutex<Vec<String>>,
    /// `QUALITY_HIGH_444` (0), `QUALITY_BALANCED` (1), `QUALITY_LOW_BW` (2)
    quality_preset: AtomicI32,
    quality_gen: AtomicU64,
    /// `true` when the active video stream does NOT include the pointer (DXGI hardware cursor
    /// plane is active, or GDI/synthetic capture), so Viewer should render the local cursor.
    /// `false` when DXGI has no active hardware cursor plane (e.g. MistVDD or Windows software
    /// cursor / pointer shadow baked into the desktop texture), preventing double-cursor ghosting.
    send_local_cursor: AtomicBool,
    meta_notify: Arc<tokio::sync::Notify>,
}

impl SessionDisplayState {
    fn new(initial_444: bool, stream_resolution_supported: bool) -> Self {
        Self {
            window_size: Mutex::new(None),
            vdd_resolution: AtomicI32::new(0),
            resolution: AtomicI32::new(0),
            stream_resolution_supported,
            resolution_gen: AtomicU64::new(0),
            resize_gen: AtomicU64::new(0),
            desktop_gen: Arc::new(AtomicU64::new(0)),
            capture_rect: Mutex::new((0, 0, 0, 0)),
            selected_monitor_idx: AtomicI32::new(-1),
            monitor_gen: AtomicU64::new(0),
            active_monitor_index: AtomicU32::new(0),
            active_monitor_count: AtomicU32::new(1),
            monitor_names: Mutex::new(Vec::new()),
            quality_preset: AtomicI32::new(if initial_444 {
                QUALITY_HIGH_444
            } else {
                QUALITY_BALANCED
            }),
            quality_gen: AtomicU64::new(0),
            send_local_cursor: AtomicBool::new(false),
            meta_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn update_dxgi_pointer(&self, mouse_update_qpc: i64, hw_pointer_visible: bool) {
        if mouse_update_qpc != 0 {
            self.send_local_cursor
                .store(hw_pointer_visible, Ordering::Release);
        }
    }

    fn select_resolution(&self, preset: i32, view_only: bool) -> bool {
        if !self.stream_resolution_supported || !(0..STREAM_RESOLUTIONS.len() as i32).contains(&preset) {
            return false;
        }
        if !view_only
            && self.selected_monitor_idx.load(Ordering::Acquire) < 0
            && self.vdd_resolution.swap(preset, Ordering::AcqRel) != preset
        {
            self.resize_gen.fetch_add(1, Ordering::AcqRel);
        }
        if self.resolution.swap(preset, Ordering::AcqRel) == preset {
            return false;
        }
        self.resolution_gen.fetch_add(1, Ordering::AcqRel);
        self.quality_gen.fetch_add(1, Ordering::AcqRel);
        self.meta_notify.notify_waiters();
        true
    }

    fn resize_window(&self, size: (u32, u32)) -> bool {
        let mut current = self.window_size.lock().unwrap();
        if *current == Some(size) {
            return false;
        }
        *current = Some(size);
        if self.vdd_resolution.load(Ordering::Acquire) == 0 {
            self.resize_gen.fetch_add(1, Ordering::AcqRel);
        }
        true
    }

    fn snapshot_meta(&self, view_only: bool) -> SessionMeta {
        SessionMeta {
            monitor_count: self.active_monitor_count.load(Ordering::Acquire).max(1),
            active_monitor: self.active_monitor_index.load(Ordering::Acquire),
            monitor_names: self.monitor_names.lock().unwrap().clone(),
            view_only,
            quality: self.quality_preset.load(Ordering::Acquire),
            stream_resolution: self.stream_resolution_supported.then(|| self.resolution.load(Ordering::Acquire)),
        }
    }
}

fn quality_params(preset: i32, base_kbps: u32, base_fps: u32) -> (bool, u32, u32, f32) {
    match preset {
        QUALITY_HIGH_444 => (true, base_kbps.max(25_000), base_fps.max(30), 3.0),
        QUALITY_BALANCED => (false, base_kbps.min(12_000).max(6_000), base_fps.min(60).max(30), 2.0),
        _ => (false, 3_000, 30, 1.25),
    }
}

fn fit_stream_size((w, h): (u32, u32), bounds: Option<(u32, u32)>) -> (u32, u32) {
    let (mut out_w, mut out_h) = (w, h);
    if let Some((max_w, max_h)) = bounds {
        if w > max_w || h > max_h {
            if u64::from(w) * u64::from(max_h) >= u64::from(h) * u64::from(max_w) {
                out_w = max_w;
                out_h = (u64::from(h) * u64::from(max_w) / u64::from(w)) as u32;
            } else {
                out_w = (u64::from(w) * u64::from(max_h) / u64::from(h)) as u32;
                out_h = max_h;
            }
        }
    }
    ((out_w & !1).max(2), (out_h & !1).max(2))
}

fn software_size((w, h): (u32, u32), bounds: Option<(u32, u32)>) -> (u32, u32) {
    match bounds {
        None if w > 1920 => fit_stream_size((w / 2, h / 2), None),
        _ => fit_stream_size((w, h), bounds),
    }
}

struct BgraScaler {
    src: (usize, usize),
    dst: (usize, usize),
    pixels: Vec<u8>,
}

impl BgraScaler {
    fn new(src: (u32, u32), dst: (u32, u32)) -> Self {
        Self {
            src: (src.0 as usize, src.1 as usize),
            dst: (dst.0 as usize, dst.1 as usize),
            pixels: vec![0; dst.0 as usize * dst.1 as usize * 4],
        }
    }

    fn copy(&mut self, src: &[u8], pitch: usize) {
        let (src_w, src_h) = self.src;
        let (out_w, out_h) = self.dst;
        for (y, row) in self.pixels.chunks_exact_mut(out_w * 4).enumerate() {
            let start = y * src_h / out_h * pitch;
            let src_row = &src[start..start + src_w * 4];
            if src_w == out_w {
                row.copy_from_slice(src_row);
            } else {
                for (x, pixel) in row.chunks_exact_mut(4).enumerate() {
                    let i = x * src_w / out_w * 4;
                    pixel.copy_from_slice(&src_row[i..i + 4]);
                }
            }
        }
    }
}

struct SoftwarePipeline {
    scaler: BgraScaler,
    yuv: YUVBuffer,
    encoder: SwEncoder,
}

impl SoftwarePipeline {
    fn new(src: (u32, u32), dst: (u32, u32), kbps: u32, fps: u32) -> Result<Self> {
        Ok(Self {
            scaler: BgraScaler::new(src, dst),
            yuv: YUVBuffer::new(dst.0 as usize, dst.1 as usize),
            encoder: new_sw_encoder(kbps, fps)?,
        })
    }

    fn encode(&mut self, force_key: bool) -> Result<Vec<u8>> {
        if force_key {
            self.encoder.force_intra_frame();
        }
        self.yuv.read_bgra8(BgraSliceU8::new(&self.scaler.pixels, self.scaler.dst));
        let bs = self.encoder.encode(&self.yuv).map_err(|e| anyhow::anyhow!("openh264 encode: {e:?}"))?;
        Ok(bs.to_vec())
    }

    fn encode_packet(&mut self, n: u64, t_cap: u64, key: bool) -> Result<Option<Vec<u8>>> {
        let data = self.encode(key)?;
        Ok((!data.is_empty()).then(|| pack(n, t_cap, now_us(), key, &data)))
    }
}

fn read_texture(
    ctx: &ID3D11DeviceContext,
    staging: &ID3D11Texture2D,
    src: &ID3D11Texture2D,
    scaler: &mut BgraScaler,
) -> Result<()> {
    unsafe {
        ctx.CopyResource(staging, src);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        ctx.Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
        let pitch = mapped.RowPitch as usize;
        let bytes = std::slice::from_raw_parts(mapped.pData.cast(), pitch * scaler.src.1);
        scaler.copy(bytes, pitch);
        ctx.Unmap(staging, 0);
    }
    Ok(())
}

struct CpuSynthetic {
    w: usize,
    h: usize,
    bgra: Vec<u8>,
    yuv: YUVBuffer,
    n: u32,
}

impl CpuSynthetic {
    fn new(w: u32, h: u32) -> Self {
        let w = (w & !1).max(2) as usize;
        let h = (h & !1).max(2) as usize;
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let o = (y * w + x) * 4;
                bgra[o] = 200;
                bgra[o + 1] = ((y * 128) / h) as u8 + 100;
                bgra[o + 2] = ((x * 128) / w) as u8 + 100;
                bgra[o + 3] = 255;
            }
        }
        Self {
            w,
            h,
            bgra,
            yuv: YUVBuffer::new(w, h),
            n: 0,
        }
    }

    fn step_and_encode(&mut self, sw: &mut SwEncoder, force_key: bool) -> Result<Vec<u8>> {
        self.n += 1;
        let n = self.n as usize;
        let bw = 320.min(self.w);
        let bh = 180.min(self.h);
        let bx = (n * 9) % (self.w - bw).max(1);
        let by = (n * 5) % (self.h - bh).max(1);
        for y in 0..bh {
            for x in 0..bw {
                let o = ((by + y) * self.w + bx + x) * 4;
                let v = ((x + n * 3) ^ (y * 2)) as u8;
                self.bgra[o] = v;
                self.bgra[o + 1] = v.wrapping_add(80);
                self.bgra[o + 2] = 0x39;
            }
        }
        if force_key {
            sw.force_intra_frame();
        }
        self.yuv
            .read_bgra8(BgraSliceU8::new(&self.bgra, (self.w, self.h)));
        let bs = sw
            .encode(&self.yuv)
            .map_err(|e| anyhow::anyhow!("openh264 encode: {e:?}"))?;
        Ok(bs.to_vec())
    }
}

/// `(quality generation, packet)` for the sender task. A reserved slot travels with each frame,
/// so frames inside the encoder count against the same limit as frames waiting to be sent.
type PacketSlot = tokio::sync::mpsc::OwnedPermit<(u64, Vec<u8>)>;

/// One frame inside NVENC, on its way to the sender.
struct EncodeJob {
    n: u64,
    t_cap: u64,
    key: bool,
    quality_gen: u64,
    main: Pending,
    aux: Option<Pending>,
    slot: PacketSlot,
}

impl EncodeJob {
    fn finish(self) -> Result<()> {
        let main = self.main.collect();
        let aux = self.aux.map(Pending::collect).transpose();
        let (main, aux) = (main?, aux?);
        let packet = match aux {
            Some(aux) => pack_avc444(self.n, self.t_cap, now_us(), self.key, &main, &aux),
            None => pack(self.n, self.t_cap, now_us(), self.key, &main),
        };
        self.slot.send((self.quality_gen, packet));
        Ok(())
    }
}

/// Waits for bitstreams on its own thread so capture can already prepare the next frame.
struct Collector {
    jobs: Option<std::sync::mpsc::Sender<EncodeJob>>,
    done: std::sync::mpsc::Receiver<Result<()>>,
    in_flight: usize,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Collector {
    fn spawn() -> Result<Self> {
        let (jobs, job_rx) = std::sync::mpsc::channel::<EncodeJob>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let join = std::thread::Builder::new()
            .name("mist-nvenc-collect".into())
            .spawn(move || {
                for job in job_rx {
                    if done_tx.send(job.finish()).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { jobs: Some(jobs), done, in_flight: 0, join: Some(join) })
    }

    /// Wait until at most `limit` frames are still being encoded, reporting any that failed.
    fn wait_for(&mut self, limit: usize) -> Result<()> {
        while self.in_flight > limit {
            let done = self.done.recv().context("NVENC collector stopped")?;
            self.in_flight -= 1;
            done?;
        }
        Ok(())
    }

    fn push(&mut self, job: EncodeJob) -> Result<()> {
        self.jobs
            .as_ref()
            .and_then(|jobs| jobs.send(job).ok())
            .context("NVENC collector stopped")?;
        self.in_flight += 1;
        Ok(())
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.jobs.take();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

enum NvencMode {
    Avc444 {
        in_srv: ID3D11ShaderResourceView,
        slots: Vec<(Avc444Splitter, Registered, Registered)>,
        enc_main: Encoder,
        enc_aux: Encoder,
        active_444: bool,
    },
    Yuv420 {
        slots: Vec<(ID3D11Texture2D, Registered)>,
        enc: Encoder,
    },
}

struct NvencBackend {
    // Dropped first: it must finish with the encoders' output before they go away.
    collector: Collector,
    in_tex: ID3D11Texture2D,
    mode: NvencMode,
    next_slot: usize,
}

impl NvencBackend {
    fn try_new(
        device: &ID3D11Device,
        w: u32,
        h: u32,
        kbps: u32,
        fps: u32,
        vbv_frames: f32,
        prefer_444: bool,
    ) -> Result<(Self, &'static str)> {
        let _ = enable_d3d11_multithread(device);
        let in_tex = create_bgra_texture(device, w, h)?;
        let collector = Collector::spawn()?;
        if prefer_444 && (w & 1) == 0 && (h & 1) == 0 {
            let try_444 = (|| -> Result<NvencMode> {
                let in_srv = Avc444Splitter::create_src_srv(device, &in_tex)?;
                let aux_kbps = (kbps / 2).max(4000);
                let mut main_st = Settings::low_latency_nv12(Codec::H264, w, h, kbps, fps);
                main_st.vbv_frames = vbv_frames;
                let mut aux_st = Settings::low_latency_nv12(Codec::H264, w, h, aux_kbps, fps);
                aux_st.vbv_frames = vbv_frames;
                let enc_main = Encoder::new(device, main_st)?;
                let enc_aux = Encoder::new(device, aux_st)?;
                let slots = (0..IN_FLIGHT)
                    .map(|_| {
                        let splitter = Avc444Splitter::new(device, w, h)?;
                        let main = enc_main.register_nv12(&splitter.main_nv12)?;
                        let aux = enc_aux.register_nv12(&splitter.aux_nv12)?;
                        Ok((splitter, main, aux))
                    })
                    .collect::<Result<_>>()?;
                Ok(NvencMode::Avc444 { in_srv, slots, enc_main, enc_aux, active_444: true })
            })();
            match try_444 {
                Ok(mode) => {
                    return Ok((
                        Self { collector, in_tex, mode, next_slot: 0 },
                        "AVC444v2 4:4:4 Parallel-NVENC P4 VBR BT.709",
                    ));
                }
                Err(e) => herr!("AVC444 init failed ({e}), falling back to 4:2:0 NVENC"),
            }
        }
        let mut st = Settings::low_latency(Codec::H264, w, h);
        st.bitrate_kbps = kbps;
        st.fps = fps;
        st.vbv_frames = vbv_frames;
        let enc = Encoder::new(device, st)?;
        let slots = (0..IN_FLIGHT)
            .map(|_| {
                let tex = create_bgra_texture(device, w, h)?;
                let reg = enc.register(&tex)?;
                Ok((tex, reg))
            })
            .collect::<Result<_>>()?;
        let mode = NvencMode::Yuv420 { slots, enc };
        Ok((Self { collector, in_tex, mode, next_slot: 0 }, "H.264 4:2:0 P4 VBR BT.709"))
    }

    /// Switch quality preset in-place (< 1 ms) without tearing down DXGI capture or D3D11 resources.
    fn reconfigure_quality(
        &mut self,
        device: &ID3D11Device,
        w: u32,
        h: u32,
        kbps: u32,
        fps: u32,
        vbv_frames: f32,
        want_444: bool,
    ) -> Result<&'static str> {
        self.collector.wait_for(0)?;
        match &mut self.mode {
            NvencMode::Avc444 { enc_main, enc_aux, active_444, .. } => {
                enc_main.reconfigure(kbps, fps, vbv_frames)?;
                if want_444 {
                    enc_aux.reconfigure((kbps / 2).max(4000), fps, vbv_frames)?;
                }
                *active_444 = want_444;
                Ok(if want_444 {
                    "AVC444v2 4:4:4 Parallel-NVENC (live)"
                } else {
                    "H.264 4:2:0 Main-NVENC (live)"
                })
            }
            NvencMode::Yuv420 { enc, .. } if !want_444 => {
                enc.reconfigure(kbps, fps, vbv_frames)?;
                Ok("H.264 4:2:0 NVENC (live)")
            }
            NvencMode::Yuv420 { .. } => {
                let (next, label) = Self::try_new(device, w, h, kbps, fps, vbv_frames, true)?;
                *self = next;
                Ok(label)
            }
        }
    }

    /// Where the captured picture goes. It can be overwritten freely between `submit` calls.
    fn input_texture(&self) -> &ID3D11Texture2D {
        &self.in_tex
    }

    /// Start encoding the input texture. The packet reaches the sender once NVENC finishes it.
    fn submit(
        &mut self,
        ctx: &ID3D11DeviceContext,
        n: u64,
        t_cap: u64,
        key: bool,
        quality_gen: u64,
        slot: PacketSlot,
    ) -> Result<()> {
        self.collector.wait_for(IN_FLIGHT - 1)?;
        let i = self.next_slot;
        let (main, aux) = match &mut self.mode {
            NvencMode::Avc444 { in_srv, slots, enc_main, enc_aux, active_444 } => {
                let (splitter, reg_main, reg_aux) = &slots[i];
                splitter.split(ctx, in_srv);
                unsafe { ctx.Flush() };
                let main = enc_main.submit(reg_main, n, key)?;
                let aux = active_444.then(|| enc_aux.submit(reg_aux, n, key)).transpose()?;
                (main, aux)
            }
            NvencMode::Yuv420 { slots, enc } => {
                let (tex, reg) = &slots[i];
                unsafe { ctx.CopyResource(tex, &self.in_tex) };
                (enc.submit(reg, n, key)?, None)
            }
        };
        self.next_slot = (i + 1) % IN_FLIGHT;
        self.collector.push(EncodeJob { n, t_cap, key, quality_gen, main, aux, slot })
    }
}

struct CrossAdapterBridge {
    cap_staging: ID3D11Texture2D,
    enc_device: ID3D11Device,
    enc_ctx: ID3D11DeviceContext,
}

struct NvencPipeline {
    backend: NvencBackend,
    bridge: Option<CrossAdapterBridge>,
    scaled: Option<(VideoProcessor, ID3D11Texture2D)>,
}

impl NvencPipeline {
    fn try_new(
        cap: &Capture,
        size: (u32, u32),
        kbps: u32,
        fps: u32,
        vbv_frames: f32,
        prefer_444: bool,
    ) -> Result<Option<(Self, String)>> {
        let scaled = if size == (cap.width, cap.height) {
            None
        } else {
            Some((
                VideoProcessor::new(&cap.device, &cap.ctx, (cap.width, cap.height), size,
                    DXGI_FORMAT_B8G8R8A8_UNORM, fps)?,
                render_target(&cap.device, size, DXGI_FORMAT_B8G8R8A8_UNORM)?,
            ))
        };
        if cap.adapter_name.to_lowercase().contains("nvidia") {
            let (backend, label) = NvencBackend::try_new(
                &cap.device,
                size.0,
                size.1,
                kbps,
                fps,
                vbv_frames,
                prefer_444,
            )?;
            return Ok(Some((
                Self {
                    backend,
                    bridge: None,
                    scaled,
                },
                label.to_string(),
            )));
        }

        let Some(nv) = create_nvidia_encode_device()? else {
            return Ok(None);
        };
        if nv.adapter_luid == cap.adapter_luid {
            let (backend, label) = NvencBackend::try_new(
                &cap.device,
                size.0,
                size.1,
                kbps,
                fps,
                vbv_frames,
                prefer_444,
            )?;
            return Ok(Some((
                Self {
                    backend,
                    bridge: None,
                    scaled,
                },
                label.to_string(),
            )));
        }

        let cap_staging = create_staging_bgra_texture(&cap.device, size.0, size.1)?;
        let (backend, label) = NvencBackend::try_new(
            &nv.device,
            size.0,
            size.1,
            kbps,
            fps,
            vbv_frames,
            prefer_444,
        )?;
        let full_label = format!("{label} [cross-GPU: {} -> {}]", cap.adapter_name, nv.adapter_name);
        Ok(Some((
            Self {
                backend,
                bridge: Some(CrossAdapterBridge {
                    cap_staging,
                    enc_device: nv.device,
                    enc_ctx: nv.ctx,
                }),
                scaled,
            },
            full_label,
        )))
    }

    fn upload_frame(
        &self,
        cap_ctx: &ID3D11DeviceContext,
        src_tex: &ID3D11Texture2D,
    ) -> Result<()> {
        let src_tex = if let Some((processor, target)) = &self.scaled {
            processor.convert(src_tex, target)?;
            target
        } else {
            src_tex
        };
        match &self.bridge {
            None => {
                unsafe {
                    cap_ctx.CopyResource(self.backend.input_texture(), src_tex);
                }
                Ok(())
            }
            Some(bridge) => unsafe {
                cap_ctx.CopyResource(&bridge.cap_staging, src_tex);
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                cap_ctx
                    .Map(&bridge.cap_staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .context("map cross-GPU staging texture")?;
                bridge.enc_ctx.UpdateSubresource(
                    self.backend.input_texture(),
                    0,
                    None,
                    mapped.pData,
                    mapped.RowPitch,
                    0,
                );
                cap_ctx.Unmap(&bridge.cap_staging, 0);
                Ok(())
            },
        }
    }

    fn reconfigure_quality(
        &mut self,
        cap_device: &ID3D11Device,
        w: u32,
        h: u32,
        kbps: u32,
        fps: u32,
        vbv_frames: f32,
        want_444: bool,
    ) -> Result<&'static str> {
        let dev = self
            .bridge
            .as_ref()
            .map(|b| &b.enc_device)
            .unwrap_or(cap_device);
        self.backend
            .reconfigure_quality(dev, w, h, kbps, fps, vbv_frames, want_444)
    }

    fn submit(
        &mut self,
        cap_ctx: &ID3D11DeviceContext,
        n: u64,
        t_cap: u64,
        force_key: bool,
        quality_gen: u64,
        slot: PacketSlot,
    ) -> Result<()> {
        let ctx = self.bridge.as_ref().map(|b| &b.enc_ctx).unwrap_or(cap_ctx);
        self.backend.submit(ctx, n, t_cap, force_key, quality_gen, slot)
    }
}

struct IntelPipeline {
    encoder: IntelEncoder,
    bgra: ID3D11Texture2D,
    fps: u32,
}

impl IntelPipeline {
    fn new(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        source: (u32, u32),
        bounds: Option<(u32, u32)>,
        kbps: u32,
        requested_fps: u32,
        prefer_444: bool,
    ) -> Result<Self> {
        let requested = fit_stream_size(source, bounds.or(Some((1920, 1080))));
        let max_fps = if bounds.is_none() { requested_fps.min(60) } else { requested_fps };
        let bgra = create_bgra_texture(device, source.0, source.1)?;
        unsafe {
            // The driver can accept media types and still reject the first GPU sample.
            // Exercise the candidate before selecting it and before any desktop pixels are read.
            let mut target = None;
            device.CreateRenderTargetView(&bgra, None, Some(&mut target))?;
            ctx.ClearRenderTargetView(&target.context("Intel preflight render target")?, &[0.0, 0.0, 0.0, 1.0]);
        }
        let mut attempts = Vec::new();
        let mut last_error = anyhow::anyhow!("no Intel encode mode found");
        for size in [
            requested,
            fit_stream_size(requested, Some((2560, 1440))),
            fit_stream_size(requested, Some((1920, 1080))),
            fit_stream_size(requested, Some((1280, 720))),
        ] {
            for fps in [max_fps, max_fps.min(60), max_fps.min(30)] {
                if attempts.contains(&(size, fps)) { continue; }
                attempts.push((size, fps));
                let candidate = IntelEncoder::new(device, ctx, source, size, kbps, fps)
                    .and_then(|mut encoder| {
                        encoder.encode(&bgra, true).context("Intel GPU input preflight")?;
                        Ok(encoder)
                    });
                match candidate {
                    Ok(encoder) => {
                        if prefer_444 { hlog!("Intel Quick Sync outputs H.264 4:2:0 for the selected 4:4:4 preset"); }
                        hlog!("encoder: Intel Quick Sync H.264 4:2:0 ({}x{} -> {}x{}, {kbps} kbps, {requested_fps} -> {fps} fps)",
                            source.0, source.1, size.0, size.1);
                        return Ok(Self { encoder, bgra, fps });
                    }
                    Err(e) => {
                        herr!("Intel Quick Sync rejected {}x{} at {fps} fps ({e:#})", size.0, size.1);
                        last_error = e;
                    }
                }
            }
        }
        Err(last_error)
    }

    fn reconfigure_bitrate(&mut self, ctx: &ID3D11DeviceContext, kbps: u32) -> Result<()> {
        let rebuilt = self.encoder.reconfigure_bitrate(ctx, kbps)?;
        if rebuilt {
            hlog!("Intel Quick Sync driver did not confirm live bitrate; restarted the MFT at {kbps} kbps on the current stream");
        }
        Ok(())
    }

    fn encode_packet(&mut self, n: u64, t_cap: u64, force_key: bool) -> Result<Vec<u8>> {
        let (data, key) = self.encoder.encode(&self.bgra, force_key)?;
        Ok(pack(n, t_cap, now_us(), key, &data))
    }
}

enum CaptureEncoder {
    Nvenc(NvencPipeline),
    Intel(IntelPipeline),
    Cpu { staging: ID3D11Texture2D, sw: SoftwarePipeline },
}

/// Retries a hardware encoder after transient faults (driver reset, desktop switch),
/// but skips it for a while once it keeps failing.
#[derive(Clone, Copy, Default)]
struct Strikes {
    count: u32,
    last: Option<Instant>,
}

impl Strikes {
    const LIMIT: u32 = 3;
    const WINDOW: Duration = Duration::from_secs(60);

    fn recent(&self, now: Instant) -> bool {
        self.last.is_some_and(|last| now.duration_since(last) < Self::WINDOW)
    }

    fn blocked(&self, now: Instant) -> bool {
        self.count >= Self::LIMIT && self.recent(now)
    }

    fn record(&mut self, now: Instant) {
        self.count = if self.recent(now) { self.count + 1 } else { 1 };
        self.last = Some(now);
    }
}

#[derive(Default)]
struct FailedHardware {
    nvenc: Strikes,
    intel: std::collections::HashMap<(u32, i32), Strikes>,
}

impl FailedHardware {
    fn nvenc_blocked(&self) -> bool {
        self.nvenc.blocked(Instant::now())
    }

    fn nvenc_failed(&mut self) {
        self.nvenc.record(Instant::now());
    }

    fn intel_blocked(&self, luid: &(u32, i32)) -> bool {
        self.intel.get(luid).is_some_and(|s| s.blocked(Instant::now()))
    }

    fn intel_failed(&mut self, luid: (u32, i32)) {
        self.intel.entry(luid).or_default().record(Instant::now());
    }
}

impl CaptureEncoder {
    fn new(
        cap: &Capture,
        bounds: Option<(u32, u32)>,
        kbps: u32,
        fps: u32,
        vbv: f32,
        prefer_444: bool,
        force_sw: bool,
        failures: &mut FailedHardware,
    ) -> Result<Self> {
        let source = (cap.width, cap.height);
        if !force_sw {
            if !failures.nvenc_blocked() {
                let size = fit_stream_size(source, bounds);
                match NvencPipeline::try_new(cap, size, kbps, fps, vbv, prefer_444) {
                    Ok(Some((encoder, label))) => {
                        hlog!("encoder: NVENC {label} ({}x{} -> {}x{}, {kbps} kbps, {fps} fps)",
                            source.0, source.1, size.0, size.1);
                        return Ok(Self::Nvenc(encoder));
                    }
                    Ok(None) => hlog!("NVENC unavailable: no NVIDIA adapter"),
                    Err(e) => {
                        herr!("NVENC initialization failed ({e:#}), trying Intel Quick Sync");
                        failures.nvenc_failed();
                    }
                }
            }
            if !failures.intel_blocked(&cap.adapter_luid) && is_intel(&cap.device).unwrap_or(false) {
                match IntelPipeline::new(&cap.device, &cap.ctx, source, bounds, kbps, fps, prefer_444) {
                    Ok(encoder) => return Ok(Self::Intel(encoder)),
                    Err(e) => {
                        herr!("Intel Quick Sync initialization failed ({e:#}), using OpenH264");
                        failures.intel_failed(cap.adapter_luid);
                    }
                }
            }
        }
        let size = software_size(source, bounds);
        hlog!("encoder: OpenH264 software H.264 ({}x{} -> {}x{}, {kbps} kbps, {fps} fps)",
            source.0, source.1, size.0, size.1);
        Ok(Self::Cpu {
            staging: create_staging_bgra_texture(&cap.device, source.0, source.1)?,
            sw: SoftwarePipeline::new(source, size, kbps, fps)?,
        })
    }

    fn upload(&mut self, ctx: &ID3D11DeviceContext, texture: &ID3D11Texture2D) -> Result<()> {
        match self {
            Self::Nvenc(encoder) => encoder.upload_frame(ctx, texture),
            Self::Intel(encoder) => {
                unsafe { ctx.CopyResource(&encoder.bgra, texture); }
                Ok(())
            }
            Self::Cpu { staging, sw } => read_texture(ctx, staging, texture, &mut sw.scaler),
        }
    }

    /// Encode the uploaded picture for `slot`. Returns false if the encoder skipped it.
    fn encode(
        &mut self,
        ctx: &ID3D11DeviceContext,
        n: u64,
        t_cap: u64,
        key: bool,
        quality_gen: u64,
        slot: PacketSlot,
    ) -> Result<bool> {
        let packet = match self {
            Self::Nvenc(encoder) => {
                return encoder.submit(ctx, n, t_cap, key, quality_gen, slot).map(|()| true);
            }
            Self::Intel(encoder) => encoder.encode_packet(n, t_cap, key)?,
            Self::Cpu { sw, .. } => match sw.encode_packet(n, t_cap, key)? {
                Some(packet) => packet,
                None => return Ok(false),
            },
        };
        slot.send((quality_gen, packet));
        Ok(true)
    }

    fn hardware_failed(&self, lut: (u32, i32), failures: &mut FailedHardware, error: anyhow::Error) -> Result<()> {
        match self {
            Self::Nvenc(_) => {
                failures.nvenc_failed();
                herr!("NVENC failed ({error:#}), re-acquiring encoder");
            }
            Self::Intel(_) => {
                failures.intel_failed(lut);
                herr!("Intel Quick Sync failed ({error:#}), re-acquiring encoder");
            }
            Self::Cpu { .. } => return Err(error),
        }
        Ok(())
    }
}

enum GdiEncoder {
    Nvenc {
        device: ID3D11Device,
        ctx: ID3D11DeviceContext,
        encoder: NvencBackend,
        scaler: Option<BgraScaler>,
        size: (u32, u32),
    },
    Intel { ctx: ID3D11DeviceContext, encoder: IntelPipeline, luid: (u32, i32) },
    Cpu(SoftwarePipeline),
}

impl GdiEncoder {
    fn new(
        gdi: &GdiCapture,
        bounds: Option<(u32, u32)>,
        (prefer_444, kbps, fps, vbv): (bool, u32, u32, f32),
        force_sw: bool,
        failures: &mut FailedHardware,
    ) -> Result<Self> {
        let source = (gdi.width, gdi.height);
        if !force_sw {
            if !failures.nvenc_blocked() {
                let size = fit_stream_size(source, bounds);
                if let Ok((device, ctx, name)) = create_device("NVIDIA") {
                    match NvencBackend::try_new(&device, size.0, size.1, kbps, fps, vbv, prefer_444) {
                        Ok((encoder, label)) => {
                            hlog!("encoder: GDI + NVENC {label} on {name} ({}x{}, {kbps} kbps, {fps} fps)", size.0, size.1);
                            let scaler = (source != size).then(|| BgraScaler::new(source, size));
                            return Ok(Self::Nvenc { device, ctx, encoder, scaler, size });
                        }
                        Err(e) => {
                            failures.nvenc_failed();
                            herr!("GDI NVENC initialization failed ({e:#}), trying Intel Quick Sync");
                        }
                    }
                }
            }
            if let Ok((device, ctx, luid)) = create_intel_device_for_primary() {
                if !failures.intel_blocked(&luid) {
                    match IntelPipeline::new(&device, &ctx, source, bounds, kbps, fps, prefer_444) {
                        Ok(encoder) => return Ok(Self::Intel { ctx, encoder, luid }),
                        Err(e) => {
                            failures.intel_failed(luid);
                            herr!("GDI Intel Quick Sync initialization failed ({e:#}), using OpenH264");
                        }
                    }
                }
            }
        }
        let size = software_size(source, bounds);
        hlog!("encoder: GDI + OpenH264 ({}x{} -> {}x{}, {kbps} kbps, {fps} fps)", source.0, source.1, size.0, size.1);
        Ok(Self::Cpu(SoftwarePipeline::new(source, size, kbps, fps)?))
    }

    /// Encode the captured picture for `slot`. Returns false if the encoder skipped it.
    fn encode(
        &mut self,
        gdi: &GdiCapture,
        n: u64,
        t_cap: u64,
        key: bool,
        quality_gen: u64,
        slot: PacketSlot,
    ) -> Result<bool> {
        let packet = match self {
            Self::Nvenc { ctx, encoder, scaler, size, .. } => {
                if let Some(scaler) = scaler {
                    scaler.copy(gdi.bgra_bytes(), gdi.width as usize * 4);
                    unsafe {
                        ctx.UpdateSubresource(encoder.input_texture(), 0, None,
                            scaler.pixels.as_ptr().cast(), size.0 * 4, 0);
                    }
                } else {
                    gdi.upload_to_texture(ctx, encoder.input_texture());
                }
                return encoder.submit(ctx, n, t_cap, key, quality_gen, slot).map(|()| true);
            }
            Self::Intel { ctx, encoder, .. } => {
                gdi.upload_to_texture(ctx, &encoder.bgra);
                encoder.encode_packet(n, t_cap, key)?
            }
            Self::Cpu(sw) => {
                sw.scaler.copy(gdi.bgra_bytes(), gdi.width as usize * 4);
                match sw.encode_packet(n, t_cap, key)? {
                    Some(packet) => packet,
                    None => return Ok(false),
                }
            }
        };
        slot.send((quality_gen, packet));
        Ok(true)
    }

    fn fps(&self, requested: u32) -> u32 {
        match self {
            Self::Intel { encoder, .. } => encoder.fps,
            _ => requested,
        }
    }

    fn hardware_failed(&self, failures: &mut FailedHardware, error: anyhow::Error) -> Result<()> {
        match self {
            Self::Nvenc { .. } => {
                failures.nvenc_failed();
                herr!("GDI NVENC failed ({error:#}), re-acquiring encoder");
            }
            Self::Intel { luid, .. } => {
                failures.intel_failed(*luid);
                herr!("GDI Intel Quick Sync failed ({error:#}), re-acquiring encoder");
            }
            Self::Cpu(_) => return Err(error),
        }
        Ok(())
    }
}

fn should_open_vdd_session(
    no_vdd: bool,
    vdd_installed: bool,
    monitor_off: Option<bool>,
    physical_monitor_count: usize,
) -> bool {
    if no_vdd || !vdd_installed {
        return false;
    }
    if monitor_off == Some(false) && physical_monitor_count > 0 {
        return false;
    }
    true
}

pub(crate) fn new_sw_encoder(kbps: u32, fps: u32) -> Result<SwEncoder> {
    let cfg = EncoderConfig::new()
        .bitrate(BitRate::from_bps(kbps.saturating_mul(1000)))
        .max_frame_rate(FrameRate::from_hz(fps as f32))
        .skip_frames(false);
    SwEncoder::with_api_config(OpenH264API::from_source(), cfg)
        .map_err(|e| anyhow::anyhow!("openh264 init: {e:?}"))
}

#[derive(Clone)]
struct HostCfg {
    w: u32,
    h: u32,
    kbps: u32,
    fps: u32,
    secs: u64,
    keyint_secs: u64,
    force_synthetic: bool,
    force_sw: bool,
    enable_444: bool,
    view_only: bool,
    enable_clip: bool,
    enable_cursor: bool,
    no_vdd: bool,
    lock_on_disconnect: bool,
    block_local_input: bool,
    monitor_off: Option<bool>,
    local_takeover: bool,
    kick_existing: bool,
}

fn should_force_key(n: u64, fps: u32, keyint_secs: u64, req: &AtomicBool) -> bool {
    if n == 0 || req.swap(false, Ordering::AcqRel) {
        return true;
    }
    if keyint_secs > 0 {
        let interval = (fps as u64).max(1) * keyint_secs;
        return n % interval == 0;
    }
    false
}

fn run_capture_encode_loop(
    cfg: HostCfg,
    stop: Arc<AtomicBool>,
    key_req: Arc<AtomicBool>,
    disp: Arc<SessionDisplayState>,
    tx: tokio::sync::mpsc::Sender<(u64, Vec<u8>)>,
    preopened_vdd: Option<VddSession>,
    vdd_skip_restore: Arc<AtomicBool>,
) -> Result<()> {
    let min_interval = Duration::from_micros(1_000_000 / cfg.fps.max(1) as u64);
    let keepalive_interval = Duration::from_millis(250);
    let start = Instant::now();
    let mut n = 0u64;

    let still_running = |stop: &AtomicBool| -> bool {
        !stop.load(Ordering::Relaxed)
            && (cfg.secs == 0 || start.elapsed() < Duration::from_secs(cfg.secs))
    };

    if !cfg.force_synthetic {
        let requires_isolation = cfg.monitor_off == Some(true);
        let mut active_desktop_name =
            win_desktop::current_thread_desktop_name().unwrap_or_else(|| "Default".into());
        if let Ok(Some(switched)) = win_desktop::sync_thread_to_input_desktop() {
            hlog!("capture thread attached to desktop '{switched}'");
            active_desktop_name = switched;
            disp.desktop_gen.fetch_add(1, Ordering::AcqRel);
        }

        let initial_monitors = list_monitors().len();
        let mut vdd_session: Option<VddSession> = if let Some(existing) = preopened_vdd {
            Some(existing)
        } else if should_open_vdd_session(
            cfg.no_vdd,
            vdd::is_installed(),
            cfg.monitor_off,
            initial_monitors,
        ) {
            if !win_desktop::can_safely_use_vdd() {
                hlog!("MistVDD skipped: non-console session or active RDP session detected");
                None
            } else {
                let wait_until = Instant::now() + Duration::from_millis(350);
                while still_running(&stop)
                    && disp.window_size.lock().unwrap().is_none()
                    && Instant::now() < wait_until
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let t_open = Instant::now();
                match VddSession::open() {
                    Ok(s) => {
                        hlog!("MistVDD opened in {}ms", t_open.elapsed().as_millis());
                        Some(s)
                    }
                    Err(e) => {
                        herr!(
                            "MistVDD open failed after {}ms ({e:#}), using physical monitor",
                            t_open.elapsed().as_millis()
                        );
                        None
                    }
                }
            }
        } else {
            None
        };
        if requires_isolation && vdd_session.is_none() {
            bail!("Display privacy requires MistVDD on the active console");
        }
        if let Some(ref mut vdd) = vdd_session {
            vdd.bind_skip_topology_restore(vdd_skip_restore.clone());
        }

        let mut applied_resize_gen = u64::MAX;
        let mut applied_monitor_gen: u64;
        let mut applied_quality_gen: u64;
        let mut vdd_device_name: Option<String> = None;
        let mut vdd_dxgi_miss = 0u32;
        let mut dxgi_fail_streak = 0u32;
        let mut failures = FailedHardware::default();

        while still_running(&stop) {
            if let Ok(Some(new_desk)) = win_desktop::sync_thread_to_input_desktop() {
                let was_secure = win_desktop::is_secure_desktop_name(&active_desktop_name);
                let now_secure = win_desktop::is_secure_desktop_name(&new_desk);
                hlog!("capture desktop switched: '{active_desktop_name}' -> '{new_desk}'");
                active_desktop_name = new_desk;
                disp.desktop_gen.fetch_add(1, Ordering::AcqRel);
                dxgi_fail_streak = 0;
                if was_secure && !now_secure && vdd_session.is_some() {
                    let vdd_still_present = vdd_device_name.as_deref().is_some_and(|want| {
                        list_monitors()
                            .iter()
                            .any(|m| m.device_name.eq_ignore_ascii_case(want))
                    });
                    if !vdd_still_present {
                        disp.resize_gen.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }

            let on_secure = win_desktop::is_secure_desktop_name(&active_desktop_name);

            if let Some(ref vdd) = vdd_session {
                let cur_gen = disp.resize_gen.load(Ordering::Acquire);
                if vdd_device_name.is_none() || cur_gen != applied_resize_gen {
                    let (req_w, req_h) = stream_resolution_bounds(disp.vdd_resolution.load(Ordering::Acquire))
                        .or(*disp.window_size.lock().unwrap())
                        .unwrap_or((cfg.w, cfg.h));
                    let t_apply = Instant::now();
                    match vdd.apply_mode(req_w, req_h, cfg.fps, cfg.monitor_off) {
                        Ok(target) => {
                            hlog!(
                                "MistVDD active: {} ({}x{}@{}Hz, gen={}, apply={}ms)",
                                target.device_name,
                                target.width,
                                target.height,
                                target.refresh_hz,
                                target.generation,
                                t_apply.elapsed().as_millis()
                            );
                            vdd_device_name = Some(target.device_name);
                            applied_resize_gen = cur_gen;
                            vdd_dxgi_miss = 0;
                        }
                        Err(e) => {
                            if requires_isolation {
                                return Err(e.context("MistVDD display privacy could not be maintained"));
                            }
                            herr!(
                                "MistVDD apply_mode({req_w}x{req_h}) failed after {}ms ({e:#}), falling back to primary monitor",
                                t_apply.elapsed().as_millis()
                            );
                            vdd_device_name = None;
                            applied_resize_gen = cur_gen;
                        }
                    }
                }
            }

            let applied_resolution_gen = disp.resolution_gen.load(Ordering::Acquire);
            let bounds = stream_resolution_bounds(disp.resolution.load(Ordering::Acquire));
            let cur_mon_gen = disp.monitor_gen.load(Ordering::Acquire);
            let cur_qual_gen = disp.quality_gen.load(Ordering::Acquire);
            applied_monitor_gen = cur_mon_gen;
            applied_quality_gen = cur_qual_gen;

            let monitors = list_monitors();
            if requires_isolation {
                let virtual_only = vdd_device_name.as_deref().is_some_and(|device| {
                    monitors.len() == 1 && monitors[0].device_name.eq_ignore_ascii_case(device)
                });
                if !virtual_only {
                    bail!("Physical display topology changed while display privacy was enabled");
                }
            }
            let mon_count = (monitors.len() as u32).max(1);
            let sel_mon = disp.selected_monitor_idx.load(Ordering::Acquire);
            let explicit_dev: Option<String> = if sel_mon >= 0 && !monitors.is_empty() {
                let idx = (sel_mon as usize) % monitors.len();
                Some(monitors[idx].device_name.clone())
            } else {
                None
            };

            let want_dev_owned: Option<String> = if let Some(ed) = explicit_dev {
                Some(ed)
            } else if requires_isolation || vdd_dxgi_miss < 6 {
                vdd_device_name.clone()
            } else {
                None
            };
            let want_dev = want_dev_owned.as_deref();
            let cap_res = Capture::new_for_device(want_dev, None).or_else(|e| {
                if want_dev.is_some() && !requires_isolation {
                    vdd_dxgi_miss += 1;
                    if vdd_dxgi_miss >= 6 || sel_mon >= 0 {
                        herr!(
                            "DXGI could not attach to requested output ({e}), falling back to primary display"
                        );
                        return Capture::new(None);
                    }
                }
                Err(e)
            });

            let mut preset = disp.quality_preset.load(Ordering::Acquire);
            let (mut eff_444, mut eff_kbps, mut eff_fps, mut eff_vbv) =
                quality_params(preset, cfg.kbps, cfg.fps);
            let mut eff_min_interval = Duration::from_micros(1_000_000 / eff_fps.max(1) as u64);

            match cap_res {
                Ok(mut cap) => {
                    dxgi_fail_streak = 0;
                    // On a freshly attached DXGI output, only forward the local cursor once DXGI
                    // confirms an active hardware cursor plane (not software-baked into `f.tex`).
                    disp.send_local_cursor.store(false, Ordering::Release);
                    *disp.capture_rect.lock().unwrap() = cap.desktop_rect;
                    let active_idx = monitors
                        .iter()
                        .position(|m| m.device_name.eq_ignore_ascii_case(&cap.output_name))
                        .unwrap_or(0) as u32;
                    disp.active_monitor_count.store(mon_count, Ordering::Release);
                    disp.active_monitor_index.store(active_idx, Ordering::Release);
                    *disp.monitor_names.lock().unwrap() = monitors
                        .iter()
                        .map(|m| format!("{} ({}x{})", m.device_name, m.width, m.height))
                        .collect();
                    disp.meta_notify.notify_waiters();

                    key_req.store(true, Ordering::Release);
                    hlog!(
                        "capture: DXGI Desktop Duplication ({}x{} on {} / {}, mon {}/{}, desktop={}, rect={:?})",
                        cap.width,
                        cap.height,
                        cap.output_name,
                        cap.adapter_name,
                        active_idx + 1,
                        mon_count,
                        active_desktop_name,
                        cap.desktop_rect
                    );
                    let mut backend = CaptureEncoder::new(
                        &cap, bounds, eff_kbps, eff_fps, eff_vbv, eff_444, cfg.force_sw, &mut failures,
                    )?;
                    if let CaptureEncoder::Intel(intel) = &backend {
                        eff_min_interval = Duration::from_micros(1_000_000 / u64::from(intel.fps));
                    }
                    let mut last_desk_check = Instant::now();
                    let mut have_frame = false;
                    let mut dirty = false;
                    let mut last_sent = Instant::now() - Duration::from_secs(1);
                    let mut next_send_at = Instant::now();
                    while still_running(&stop) {
                        if (vdd_session.is_some()
                            && disp.selected_monitor_idx.load(Ordering::Acquire) < 0
                            && disp.resize_gen.load(Ordering::Acquire) != applied_resize_gen)
                            || disp.monitor_gen.load(Ordering::Acquire) != applied_monitor_gen
                            || disp.resolution_gen.load(Ordering::Acquire) != applied_resolution_gen
                        {
                            hlog!("display/monitor change requested, reconfiguring...");
                            break;
                        }
                        let cur_q = disp.quality_gen.load(Ordering::Acquire);
                        if cur_q != applied_quality_gen {
                            if disp.resolution_gen.load(Ordering::Acquire) != applied_resolution_gen {
                                break;
                            }
                            applied_quality_gen = cur_q;
                            preset = disp.quality_preset.load(Ordering::Acquire);
                            let previous_fps = eff_fps;
                            (eff_444, eff_kbps, eff_fps, eff_vbv) = quality_params(preset, cfg.kbps, cfg.fps);
                            let result = match &mut backend {
                                CaptureEncoder::Nvenc(nvenc) => {
                                    let size = fit_stream_size((cap.width, cap.height), bounds);
                                    nvenc.reconfigure_quality(&cap.device, size.0, size.1,
                                        eff_kbps, eff_fps, eff_vbv, eff_444).map(|label| {
                                        hlog!("encoder: instant quality switch -> {label} ({eff_kbps} kbps, {eff_fps} fps)");
                                    })
                                }
                                CaptureEncoder::Intel(intel) => {
                                    if previous_fps != eff_fps { break; }
                                    if eff_444 { hlog!("Intel Quick Sync retains H.264 4:2:0 for the selected 4:4:4 preset"); }
                                    intel.reconfigure_bitrate(&cap.ctx, eff_kbps)
                                }
                                CaptureEncoder::Cpu { sw, .. } => {
                                    sw.encoder = new_sw_encoder(eff_kbps, eff_fps)?;
                                    Ok(())
                                }
                            };
                            if let Err(error) = result {
                                backend.hardware_failed(cap.adapter_luid, &mut failures, error)?;
                                break;
                            }
                            let actual_fps = match &backend {
                                CaptureEncoder::Intel(intel) => intel.fps,
                                _ => eff_fps,
                            };
                            eff_min_interval = Duration::from_micros(1_000_000 / u64::from(actual_fps.max(1)));
                            key_req.store(true, Ordering::Release);
                            dirty = true;
                            next_send_at = Instant::now();
                        }
                        if last_desk_check.elapsed() >= Duration::from_millis(120) {
                            last_desk_check = Instant::now();
                            if let Some(cur_in) = win_desktop::query_input_desktop_name() {
                                if !cur_in.eq_ignore_ascii_case(&active_desktop_name) {
                                    hlog!("input desktop changed ({active_desktop_name} -> {cur_in}), re-attaching capture");
                                    break;
                                }
                            }
                        }
                        let now = Instant::now();
                        let key_pending = key_req.load(Ordering::Acquire);
                        let wait_ms = if !have_frame {
                            100
                        } else if dirty || key_pending {
                            if key_pending || now >= next_send_at {
                                0
                            } else {
                                let rem_us = next_send_at.duration_since(now).as_micros();
                                if rem_us >= 1500 { (rem_us / 1000) as u32 } else { 0 }
                            }
                        } else {
                            8
                        };

                        match cap.next_frame(wait_ms) {
                            Ok(Some(f)) => {
                                disp.update_dxgi_pointer(f.mouse_update_qpc, f.hw_pointer_visible);
                                let result = if f.present_qpc != 0 || !have_frame {
                                    have_frame = true;
                                    dirty = true;
                                    backend.upload(&cap.ctx, &f.tex)
                                } else {
                                    Ok(())
                                };
                                cap.release_frame();
                                if let Err(error) = result {
                                    backend.hardware_failed(cap.adapter_luid, &mut failures, error)?;
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                herr!("DXGI desktop changed/lost ({e}), re-acquiring...");
                                break;
                            }
                        }
                        if !have_frame { continue; }
                        let now = Instant::now();
                        let need_key = key_req.load(Ordering::Acquire);
                        let need_keepalive = now.duration_since(last_sent) >= keepalive_interval;
                        if !dirty && !need_key && !need_keepalive { continue; }
                        if !need_key && now < next_send_at {
                            if next_send_at.duration_since(now) < Duration::from_micros(1500) {
                                std::thread::yield_now();
                            }
                            continue;
                        }
                        if let Ok(slot) = tx.clone().try_reserve_owned() {
                            let t_cap = now_us();
                            let actual_fps = match &backend {
                                CaptureEncoder::Intel(intel) => intel.fps,
                                _ => eff_fps,
                            };
                            let force_key = should_force_key(n, actual_fps, cfg.keyint_secs, &key_req);
                            match backend.encode(&cap.ctx, n, t_cap, force_key, applied_quality_gen, slot) {
                                Ok(true) => {
                                    dirty = false;
                                    let sent_now = Instant::now();
                                    last_sent = sent_now;
                                    next_send_at = if sent_now > next_send_at + eff_min_interval * 2 {
                                        sent_now + eff_min_interval
                                    } else {
                                        next_send_at + eff_min_interval
                                    };
                                    n += 1;
                                }
                                Ok(false) => {}
                                Err(error) => {
                                    backend.hardware_failed(cap.adapter_luid, &mut failures, error)?;
                                    break;
                                }
                            }
                        } else {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                    if still_running(&stop) {
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
                Err(e) => {
                    dxgi_fail_streak += 1;
                    if dxgi_fail_streak == 1 || dxgi_fail_streak % 20 == 0 {
                        herr!(
                            "DXGI unavailable on '{active_desktop_name}' ({e}), waiting/retrying (attempt {dxgi_fail_streak})..."
                        );
                    }
                    let gdi_threshold = if on_secure { 2 } else { 4 };
                    if dxgi_fail_streak >= gdi_threshold {
                        if let Ok(mut gdi) = GdiCapture::new() {
                            disp.send_local_cursor.store(true, Ordering::Release);
                            *disp.capture_rect.lock().unwrap() = gdi.desktop_rect;
                            key_req.store(true, Ordering::Release);
                            hlog!(
                                "capture: GDI BitBlt fallback ({}x{}, desktop={active_desktop_name})",
                                gdi.width,
                                gdi.height
                            );
                            let mut backend = GdiEncoder::new(&gdi, bounds,
                                (eff_444, eff_kbps, eff_fps, eff_vbv), cfg.force_sw, &mut failures)?;
                            eff_min_interval = Duration::from_micros(1_000_000 / u64::from(backend.fps(eff_fps).max(1)));
                            let mut next = Instant::now();
                            let mut last_dxgi_probe = Instant::now();
                            let mut last_desk_check = Instant::now();
                            while still_running(&stop) {
                                if (vdd_session.is_some()
                                    && disp.resize_gen.load(Ordering::Acquire) != applied_resize_gen)
                                    || disp.monitor_gen.load(Ordering::Acquire) != applied_monitor_gen
                                    || disp.resolution_gen.load(Ordering::Acquire) != applied_resolution_gen
                                {
                                    break;
                                }
                                let cur_q = disp.quality_gen.load(Ordering::Acquire);
                                if cur_q != applied_quality_gen {
                                    if disp.resolution_gen.load(Ordering::Acquire) != applied_resolution_gen {
                                        break;
                                    }
                                    applied_quality_gen = cur_q;
                                    preset = disp.quality_preset.load(Ordering::Acquire);
                                    let previous_fps = eff_fps;
                                    (eff_444, eff_kbps, eff_fps, eff_vbv) = quality_params(preset, cfg.kbps, cfg.fps);
                                    let result = match &mut backend {
                                        GdiEncoder::Nvenc { device, encoder, size, .. } => encoder
                                            .reconfigure_quality(device, size.0, size.1, eff_kbps, eff_fps, eff_vbv, eff_444)
                                            .map(|_| ()),
                                        GdiEncoder::Intel { ctx, encoder, .. } => {
                                            if previous_fps != eff_fps { break; }
                                            if eff_444 { hlog!("GDI Intel Quick Sync retains H.264 4:2:0 for the selected 4:4:4 preset"); }
                                            encoder.reconfigure_bitrate(ctx, eff_kbps)
                                        }
                                        GdiEncoder::Cpu(sw) => {
                                            sw.encoder = new_sw_encoder(eff_kbps, eff_fps)?;
                                            Ok(())
                                        }
                                    };
                                    if let Err(error) = result {
                                        backend.hardware_failed(&mut failures, error)?;
                                        break;
                                    }
                                    eff_min_interval = Duration::from_micros(1_000_000 / u64::from(backend.fps(eff_fps).max(1)));
                                    key_req.store(true, Ordering::Release);
                                    next = Instant::now();
                                }
                                if last_desk_check.elapsed() >= Duration::from_millis(120) {
                                    last_desk_check = Instant::now();
                                    if let Some(cur_in) = win_desktop::query_input_desktop_name() {
                                        if !cur_in.eq_ignore_ascii_case(&active_desktop_name) {
                                            hlog!("GDI loop saw desktop switch ({active_desktop_name} -> {cur_in}), upgrading to DXGI");
                                            break;
                                        }
                                    }
                                }
                                if gdi.capture().is_err() { break; }
                                if let Ok(slot) = tx.clone().try_reserve_owned() {
                                    let t_cap = now_us();
                                    let key = should_force_key(n, backend.fps(eff_fps), cfg.keyint_secs, &key_req);
                                    match backend.encode(&gdi, n, t_cap, key, applied_quality_gen, slot) {
                                        Ok(true) => n += 1,
                                        Ok(false) => {}
                                        Err(error) => {
                                            backend.hardware_failed(&mut failures, error)?;
                                            break;
                                        }
                                    }
                                }
                                if last_dxgi_probe.elapsed() >= Duration::from_secs(2) {
                                    last_dxgi_probe = Instant::now();
                                    if Capture::new_for_device(vdd_device_name.as_deref(), None)
                                        .or_else(|_| Capture::new(None)).is_ok()
                                    {
                                        hlog!("DXGI became available again, upgrading from GDI!");
                                        break;
                                    }
                                }
                                next += eff_min_interval;
                                let now = Instant::now();
                                if next > now {
                                    std::thread::sleep(next - now);
                                } else {
                                    next = now;
                                }
                            }
                            continue;
                        }
                    }
                    let backoff_ms = if on_secure {
                        (80u64 << dxgi_fail_streak.saturating_sub(1).min(2)).min(320)
                    } else {
                        (120u64 << dxgi_fail_streak.saturating_sub(1).min(2)).min(500)
                    };
                    std::thread::sleep(Duration::from_millis(backoff_ms));
                }
            }
        }
        return Ok(());
    }

    // Synthetic benchmark mode (--synthetic)
    disp.send_local_cursor.store(true, Ordering::Release);
    let mut next = Instant::now();
    let nv_synth = if !cfg.force_sw {
        create_device("NVIDIA").ok().and_then(|(dev, ctx, name)| {
            let src = Synthetic::new(dev.clone(), ctx.clone(), cfg.w, cfg.h).ok()?;
            let (backend, label) =
                NvencBackend::try_new(&dev, cfg.w, cfg.h, cfg.kbps, cfg.fps, 3.0, cfg.enable_444).ok()?;
            hlog!(
                "synthetic + NVENC {label} on {name} ({}x{}, {} kbps, {} fps, keyint={}s)",
                cfg.w,
                cfg.h,
                cfg.kbps,
                cfg.fps,
                cfg.keyint_secs
            );
            Some((ctx, src, backend))
        })
    } else {
        None
    };

    if let Some((ctx, mut src, mut backend)) = nv_synth {
        while still_running(&stop) {
            if let Ok(slot) = tx.clone().try_reserve_owned() {
                let t_cap = now_us();
                src.step();
                unsafe {
                    ctx.CopyResource(backend.input_texture(), &src.tex);
                }
                let force_key = should_force_key(n, cfg.fps, cfg.keyint_secs, &key_req);
                backend.submit(&ctx, n, t_cap, force_key, 0, slot)?;
                n += 1;
            }
            next += min_interval;
            let now = Instant::now();
            if next > now {
                let rem = next - now;
                if rem >= Duration::from_micros(1500) {
                    std::thread::sleep(rem - Duration::from_micros(500));
                }
                while Instant::now() < next {
                    std::thread::yield_now();
                }
            } else {
                next = now;
            }
        }
    } else {
        let mut src = CpuSynthetic::new(cfg.w, cfg.h);
        let mut sw = new_sw_encoder(cfg.kbps, cfg.fps)?;
        hlog!(
            "synthetic + OpenH264 CPU ({}x{}, {} kbps, {} fps, keyint={}s)",
            src.w,
            src.h,
            cfg.kbps,
            cfg.fps,
            cfg.keyint_secs
        );
        while still_running(&stop) {
            if let Ok(slot) = tx.clone().try_reserve_owned() {
                let t_cap = now_us();
                let force_key = should_force_key(n, cfg.fps, cfg.keyint_secs, &key_req);
                let d = src.step_and_encode(&mut sw, force_key)?;
                if !d.is_empty() {
                    let pkt = pack(n, t_cap, now_us(), force_key, &d);
                    slot.send((0, pkt));
                    n += 1;
                }
            }
            next += min_interval;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            } else {
                next = now;
            }
        }
    }
    Ok(())
}

// =============================================================================
// Authorization decision engine (pure & unit-testable)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthPrecheck {
    /// Password verified! Immediately authorized (full control).
    ApprovedByPassword,
    /// Must prompt local user via consent popup.
    NeedsConsentPopup,
    /// Immediately denied with code + user-facing Traditional Chinese message.
    Denied { code: &'static str, message: String },
}

/// Evaluate `AccessPolicy`, Home Password (Argon2id), and per-peer rate limiter BEFORE touching UI.
pub fn evaluate_auth_precheck<K: Into<RateLimitKey>>(
    cfg: &HostConfig,
    rate_limiter: &mut AuthRateLimiter,
    rl_key: K,
    password: Option<&str>,
) -> AuthPrecheck {
    let rl_key = rl_key.into();
    let pw = password.map(str::trim).filter(|s| !s.is_empty());

    if let Some(candidate) = pw {
        if let Some(rem) = rate_limiter.check_locked(rl_key) {
            return AuthPrecheck::Denied {
                code: "rate_limited",
                message: format!("密碼錯誤次數過多，請於 {rem} 秒後再試"),
            };
        }
        if cfg.access_policy == AccessPolicy::ConsentOnly {
            return AuthPrecheck::Denied {
                code: "policy_consent_only",
                message: "此主機目前設定為「僅彈窗同意」，不接受家門密碼連線".into(),
            };
        }
        if !cfg.has_password() {
            return AuthPrecheck::Denied {
                code: "no_password_configured",
                message: "此主機尚未設定家門密碼".into(),
            };
        }
        if cfg.verify_password(candidate) {
            rate_limiter.record_success(rl_key);
            AuthPrecheck::ApprovedByPassword
        } else {
            if let Some(lock_secs) = rate_limiter.record_failure(rl_key) {
                AuthPrecheck::Denied {
                    code: "rate_limited",
                    message: format!("家門密碼連續錯誤過多，已鎖定 {lock_secs} 秒"),
                }
            } else {
                AuthPrecheck::Denied {
                    code: "wrong_password",
                    message: "家門密碼錯誤".into(),
                }
            }
        }
    } else {
        match cfg.access_policy {
            AccessPolicy::PasswordOnly => AuthPrecheck::Denied {
                code: "policy_password_only",
                message: "此主機僅允許使用家門密碼連線".into(),
            },
            AccessPolicy::ConsentOrPassword | AccessPolicy::ConsentOnly => {
                AuthPrecheck::NeedsConsentPopup
            }
        }
    }
}

struct AuthorizedViewer {
    conn: quinn::Connection,
    peer_ip: IpAddr,
    client_name: String,
    view_only: bool,
    used_password: bool,
    unlock_secret: Option<String>,
    auth_send: quinn::SendStream,
}

async fn send_denied_and_close(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    code: &str,
    message: String,
    close_code: u32,
) {
    let _ = host_config::write_auth_msg(
        send,
        &AuthEvent::Denied {
            code: code.to_string(),
            message,
        },
    )
    .await;
    let _ = send.finish();
    tokio::time::sleep(Duration::from_millis(120)).await;
    conn.close(close_code.into(), code.as_bytes());
}

async fn authenticate_incoming_v2(
    conn: quinn::Connection,
    sh_lookup: Option<HostShimHandle>,
    shared_cfg: Arc<RwLock<HostConfig>>,
    rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    consent_sem: Arc<tokio::sync::Semaphore>,
    reconnect_tokens: Arc<Mutex<ReconnectTokenStore>>,
) -> Option<AuthorizedViewer> {
    let accept_bi = tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await;
    let Ok(Ok((mut send, mut recv))) = accept_bi else {
        conn.close(ERR_AUTH_TIMEOUT.into(), b"auth handshake timeout");
        return None;
    };

    let mut tag = [0u8; 1];
    if tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut tag))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
        || tag[0] != BI_AUTH
    {
        conn.close(ERR_AUTH_FAILED.into(), b"expected BI_AUTH");
        return None;
    }

    let req: AuthRequest =
        match tokio::time::timeout(Duration::from_secs(5), host_config::read_auth_msg(&mut recv))
            .await
        {
            Ok(Ok(r)) => r,
            _ => {
                conn.close(ERR_AUTH_FAILED.into(), b"invalid auth request");
                return None;
            }
        };

    let client_name = if req.client_name.trim().is_empty() {
        "遠端裝置".to_string()
    } else {
        req.client_name.trim().chars().take(64).collect()
    };

    // Resolve real peer IP AFTER BI_AUTH arrived (>= 1 RTT) so relay QP has already populated the slot.
    let remote = conn.remote_address();
    let looked_up_ip = sh_lookup.as_ref().and_then(|shim| shim.lookup_peer_ip(remote.port()));
    let peer_ip = looked_up_ip.unwrap_or_else(|| remote.ip()).to_canonical();
    let rl_key = if sh_lookup.is_some() && looked_up_ip.is_none() && peer_ip.is_loopback() {
        RateLimitKey::LocalPort(remote.port())
    } else {
        RateLimitKey::Ip(peer_ip)
    };

    let cfg_snap = shared_cfg.read().unwrap().clone();
    if sh_lookup.is_none()
        && (!cfg_snap.lan_enabled || (cfg_snap.lan_private_only && !is_lan_ip(peer_ip)))
    {
        conn.close(ERR_AUTH_FAILED.into(), b"LAN direct unavailable for this source");
        return None;
    }

    // 0. Check short-lived Host-issued reconnect token first (seamless auto-reconnect after brief network drop).
    if let Some(ref tok) = req.reconnect_token {
        if let Some(grant) = reconnect_tokens.lock().unwrap().consume(tok) {
            let policy_ok = match cfg_snap.access_policy {
                AccessPolicy::ConsentOrPassword => true,
                AccessPolicy::PasswordOnly => grant.used_password,
                AccessPolicy::ConsentOnly => !grant.used_password,
            };
            if policy_ok {
                hlog!(
                    "auth OK via reconnect_token for '{}' ({peer_ip}, view_only={})",
                    client_name,
                    grant.view_only
                );
                return Some(AuthorizedViewer {
                    conn,
                    peer_ip,
                    client_name,
                    view_only: grant.view_only,
                    used_password: grant.used_password,
                    unlock_secret: req
                        .unlock_secret
                        .as_ref()
                        .filter(|s| !s.is_empty())
                        .cloned(),
                    auth_send: send,
                });
            }
        }
    }

    // 1. Check initial password if supplied (e.g. saved Vault password).
    let has_initial_pwd = req
        .password
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    let mut initial_pwd_err: Option<(&'static str, String, bool, u64)> = None;
    if has_initial_pwd {
        let precheck = {
            let mut rl = rate_limiter.lock().unwrap();
            rl.prune_stale();
            evaluate_auth_precheck(&cfg_snap, &mut rl, rl_key, req.password.as_deref())
        };
        match precheck {
            AuthPrecheck::ApprovedByPassword => {
                hlog!("auth OK via Home Password for '{client_name}' ({peer_ip})");
                let unlock = req
                    .unlock_secret
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .cloned();
                return Some(AuthorizedViewer {
                    conn,
                    peer_ip,
                    client_name,
                    view_only: false,
                    used_password: true,
                    unlock_secret: unlock,
                    auth_send: send,
                });
            }
            AuthPrecheck::Denied { code, message } => {
                if !req.interactive {
                    hlog!("auth DENIED ({code}) for '{client_name}' ({peer_ip}): {message}");
                    send_denied_and_close(&conn, &mut send, code, message, ERR_AUTH_FAILED).await;
                    return None;
                }
                let lock_secs = rate_limiter
                    .lock()
                    .unwrap()
                    .check_locked(rl_key)
                    .unwrap_or(0);
                let retryable = code == "wrong_password";
                initial_pwd_err = Some((code, message, retryable, lock_secs));
            }
            AuthPrecheck::NeedsConsentPopup => {}
        }
    } else if !req.interactive && cfg_snap.access_policy == AccessPolicy::PasswordOnly {
        send_denied_and_close(
            &conn,
            &mut send,
            "policy_password_only",
            "此主機僅允許使用家門密碼連線".into(),
            ERR_AUTH_FAILED,
        )
        .await;
        return None;
    }

    // 2. Determine what auth methods are currently available on this Host.
    let host_locked = win_unlock::is_workstation_locked();
    let host_name = host_config::local_device_name();
    let can_password =
        cfg_snap.has_password() && cfg_snap.access_policy != AccessPolicy::ConsentOnly;
    let can_consent = cfg_snap.access_policy != AccessPolicy::PasswordOnly && !host_locked;

    // Non-interactive legacy flow (direct consent popup without Challenge/live password race)
    if !req.interactive {
        if !can_consent {
            let (code, msg) = if host_locked {
                (
                    "host_locked_need_password",
                    "對方電腦目前處於鎖定畫面，無法顯示確認視窗，請改用家門密碼連線".to_string(),
                )
            } else {
                (
                    "policy_password_only",
                    "此主機僅允許使用家門密碼連線".to_string(),
                )
            };
            send_denied_and_close(&conn, &mut send, code, msg, ERR_AUTH_FAILED).await;
            return None;
        }
        let consent_limited = rate_limiter.lock().unwrap().check_consent_limited(rl_key);
        if let Some(rem) = consent_limited {
            send_denied_and_close(
                &conn,
                &mut send,
                "consent_rate_limited",
                format!("連線請求過於頻繁，請於 {rem} 秒後再試"),
                ERR_AUTH_FAILED,
            )
            .await;
            return None;
        }
        let Ok(_consent_guard) = consent_sem.try_acquire() else {
            send_denied_and_close(
                &conn,
                &mut send,
                "consent_busy",
                "對方正在處理另一個連線請求，請稍後再試".into(),
                ERR_AUTH_FAILED,
            )
            .await;
            return None;
        };
        rate_limiter.lock().unwrap().record_consent_request(rl_key);
        let timeout_secs = 30u32;
        if host_config::write_auth_msg(&mut send, &AuthEvent::PendingConsent { timeout_secs })
            .await
            .is_err()
        {
            return None;
        }
        let creq = ConsentRequest {
            client_name: client_name.clone(),
            peer_ip: peer_ip.to_string(),
            timeout_secs,
        };
        let outcome = tokio::task::spawn_blocking(move || {
            win_consent::request_user_consent_blocking(&creq)
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(ConsentOutcome::Denied);

        return match outcome {
            ConsentOutcome::ApprovedFullControl => {
                rate_limiter.lock().unwrap().record_success(rl_key);
                Some(AuthorizedViewer {
                    conn,
                    peer_ip,
                    client_name,
                    view_only: false,
                    used_password: false,
                    unlock_secret: None,
                    auth_send: send,
                })
            }
            ConsentOutcome::ApprovedViewOnly => {
                rate_limiter.lock().unwrap().record_success(rl_key);
                Some(AuthorizedViewer {
                    conn,
                    peer_ip,
                    client_name,
                    view_only: true,
                    used_password: false,
                    unlock_secret: None,
                    auth_send: send,
                })
            }
            ConsentOutcome::Timeout => {
                rate_limiter.lock().unwrap().record_consent_denied(rl_key);
                send_denied_and_close(
                    &conn,
                    &mut send,
                    "consent_timeout",
                    "等待對方同意逾時".into(),
                    ERR_AUTH_TIMEOUT,
                )
                .await;
                None
            }
            ConsentOutcome::HostLockedOrNoUser => {
                send_denied_and_close(
                    &conn,
                    &mut send,
                    "host_locked_need_password",
                    "對方電腦目前處於鎖定畫面，無法顯示確認視窗，請改用家門密碼連線".into(),
                    ERR_AUTH_FAILED,
                )
                .await;
                None
            }
            ConsentOutcome::Denied | ConsentOutcome::Cancelled => {
                rate_limiter.lock().unwrap().record_consent_denied(rl_key);
                send_denied_and_close(
                    &conn,
                    &mut send,
                    "user_denied",
                    "對方已拒絕您的連線請求".into(),
                    ERR_AUTH_FAILED,
                )
                .await;
                None
            }
        };
    }

    // 3. Interactive AnyDesk-style auth flow:
    //    Send Challenge immediately, concurrently open cancelable Host consent popup (when allowed),
    //    and race Host Allow/Deny against live Home Password submission or Cancel!
    if !can_password && !can_consent {
        let (code, msg) = if cfg_snap.access_policy == AccessPolicy::PasswordOnly
            && !cfg_snap.has_password()
        {
            (
                "no_password_configured",
                "對方主機設為僅家門密碼連線，但尚未設定家門密碼".to_string(),
            )
        } else if host_locked {
            (
                "host_locked_need_password",
                "對方電腦目前處於鎖定畫面，且未啟用家門密碼，無法顯示同意視窗".to_string(),
            )
        } else {
            (
                "auth_unavailable",
                "對方主機目前無法接受此連線請求".to_string(),
            )
        };
        send_denied_and_close(&conn, &mut send, code, msg, ERR_AUTH_FAILED).await;
        return None;
    }

    // Try acquiring consent popup slot if consent is allowed
    let mut consent_guard = None;
    let mut consent_cancel: Option<ConsentCancelToken> = None;
    let mut consent_rx: Option<tokio::sync::oneshot::Receiver<ConsentOutcome>> = None;
    let mut effective_can_consent = false;
    let timeout_secs = 60u32;

    if can_consent {
        let consent_limited = rate_limiter.lock().unwrap().check_consent_limited(rl_key);
        if let Some(rem) = consent_limited {
            if !can_password {
                send_denied_and_close(
                    &conn,
                    &mut send,
                    "consent_rate_limited",
                    format!("連線請求過於頻繁，請於 {rem} 秒後再試"),
                    ERR_AUTH_FAILED,
                )
                .await;
                return None;
            }
        } else if let Ok(permit) = consent_sem.try_acquire() {
            let creq = ConsentRequest {
                client_name: client_name.clone(),
                peer_ip: peer_ip.to_string(),
                timeout_secs,
            };
            match win_consent::spawn_user_consent(creq) {
                SpawnedConsent::Running(handle) => {
                    rate_limiter.lock().unwrap().record_consent_request(rl_key);
                    let (tok, rx) = handle.into_parts();
                    consent_guard = Some(permit);
                    consent_cancel = Some(tok);
                    consent_rx = Some(rx);
                    effective_can_consent = true;
                }
                SpawnedConsent::Immediate(ConsentOutcome::HostLockedOrNoUser) => {
                    if !can_password {
                        send_denied_and_close(
                            &conn,
                            &mut send,
                            "host_locked_need_password",
                            "對方電腦目前處於鎖定畫面，無法顯示確認視窗，請改用家門密碼連線".into(),
                            ERR_AUTH_FAILED,
                        )
                        .await;
                        return None;
                    }
                }
                SpawnedConsent::Immediate(_) => {}
            }
        } else if !can_password {
            send_denied_and_close(
                &conn,
                &mut send,
                "consent_busy",
                "對方正在處理另一個連線請求，請稍後再試".into(),
                ERR_AUTH_FAILED,
            )
            .await;
            return None;
        }
    }

    hlog!(
        "interactive auth challenge for '{client_name}' ({peer_ip}): can_password={can_password}, can_consent={effective_can_consent}, locked={host_locked}"
    );

    if host_config::write_auth_msg(
        &mut send,
        &AuthEvent::Challenge {
            can_password,
            can_consent: effective_can_consent,
            host_locked,
            timeout_secs,
            host_name: host_name.clone(),
        },
    )
    .await
    .is_err()
    {
        return None;
    }

    if effective_can_consent {
        if host_config::write_auth_msg(&mut send, &AuthEvent::PendingConsent { timeout_secs })
            .await
            .is_err()
        {
            return None;
        }
    }

    if let Some((code, message, retryable, lockout_secs)) = initial_pwd_err {
        if host_config::write_auth_msg(
            &mut send,
            &AuthEvent::PasswordRejected {
                code: code.to_string(),
                message,
                retryable,
                lockout_secs,
            },
        )
        .await
        .is_err()
        {
            return None;
        }
    }

    // Dedicated cancel-safe reader so selecting against `consent_wait` / `sleep_until`
    // never drops partial bytes from `quinn::RecvStream::read_exact`.
    let (mut client_msg_rx, _client_reader_guard) =
        host_config::spawn_auth_msg_reader::<AuthClientMsg>(recv);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs as u64 + 5);
    loop {
        let consent_wait = async {
            if let Some(ref mut rx) = consent_rx {
                rx.await.ok()
            } else {
                std::future::pending::<Option<ConsentOutcome>>().await
            }
        };

        tokio::select! {
            outcome_opt = consent_wait => {
                consent_rx = None;
                let _ = consent_guard.take();
                let outcome = outcome_opt.unwrap_or(ConsentOutcome::Denied);
                match outcome {
                    ConsentOutcome::ApprovedFullControl => {
                        rate_limiter.lock().unwrap().record_success(rl_key);
                        hlog!("auth APPROVED (Full Control) by local user for '{client_name}' ({peer_ip})");
                        return Some(AuthorizedViewer {
                            conn,
                            peer_ip,
                            client_name,
                            view_only: false,
                            used_password: false,
                            unlock_secret: None,
                            auth_send: send,
                        });
                    }
                    ConsentOutcome::ApprovedViewOnly => {
                        rate_limiter.lock().unwrap().record_success(rl_key);
                        hlog!("auth APPROVED (View-Only) by local user for '{client_name}' ({peer_ip})");
                        return Some(AuthorizedViewer {
                            conn,
                            peer_ip,
                            client_name,
                            view_only: true,
                            used_password: false,
                            unlock_secret: None,
                            auth_send: send,
                        });
                    }
                    ConsentOutcome::Denied => {
                        rate_limiter.lock().unwrap().record_consent_denied(rl_key);
                        hlog!("auth DENIED by local user for '{client_name}' ({peer_ip})");
                        send_denied_and_close(
                            &conn,
                            &mut send,
                            "user_denied",
                            "對方已拒絕您的連線請求".into(),
                            ERR_AUTH_FAILED,
                        )
                        .await;
                        return None;
                    }
                    ConsentOutcome::Timeout => {
                        rate_limiter.lock().unwrap().record_consent_denied(rl_key);
                        hlog!("auth TIMEOUT waiting for local user consent for '{client_name}' ({peer_ip})");
                        send_denied_and_close(
                            &conn,
                            &mut send,
                            "consent_timeout",
                            format!("等待對方同意逾時（{timeout_secs} 秒）"),
                            ERR_AUTH_TIMEOUT,
                        )
                        .await;
                        return None;
                    }
                    ConsentOutcome::HostLockedOrNoUser => {
                        if !can_password {
                            send_denied_and_close(
                                &conn,
                                &mut send,
                                "host_locked_need_password",
                                "對方電腦目前處於鎖定畫面，無法顯示確認視窗，請改用家門密碼連線".into(),
                                ERR_AUTH_FAILED,
                            )
                            .await;
                            return None;
                        }
                    }
                    ConsentOutcome::Cancelled => {}
                }
            }
            msg_opt = client_msg_rx.recv() => {
                let msg_res = msg_opt.unwrap_or_else(|| Err(anyhow::anyhow!("auth stream closed")));
                match msg_res {
                    Ok(AuthClientMsg::SubmitPassword { ref password, ref unlock_secret }) => {
                        let latest_cfg = shared_cfg.read().unwrap().clone();
                        let res = {
                            let mut rl = rate_limiter.lock().unwrap();
                            rl.prune_stale();
                            evaluate_auth_precheck(&latest_cfg, &mut rl, rl_key, Some(&password))
                        };
                        match res {
                            AuthPrecheck::ApprovedByPassword => {
                                if let Some(tok) = consent_cancel.take() {
                                    tok.cancel();
                                }
                                let _ = consent_guard.take();
                                hlog!("auth APPROVED via live interactive Home Password for '{client_name}' ({peer_ip})");
                                let unlock = unlock_secret.clone().filter(|s| !s.is_empty());
                                return Some(AuthorizedViewer {
                                    conn,
                                    peer_ip,
                                    client_name,
                                    view_only: false,
                                    used_password: true,
                                    unlock_secret: unlock,
                                    auth_send: send,
                                });
                            }
                            AuthPrecheck::Denied { code, message } => {
                                let lock_secs = rate_limiter
                                    .lock()
                                    .unwrap()
                                    .check_locked(rl_key)
                                    .unwrap_or(0);
                                let retryable = code == "wrong_password";
                                hlog!("interactive password rejected ({code}) for '{client_name}' ({peer_ip})");
                                if host_config::write_auth_msg(
                                    &mut send,
                                    &AuthEvent::PasswordRejected {
                                        code: code.to_string(),
                                        message: message.clone(),
                                        retryable,
                                        lockout_secs: lock_secs,
                                    },
                                )
                                .await
                                .is_err()
                                {
                                    if let Some(tok) = consent_cancel.take() {
                                        tok.cancel();
                                    }
                                    return None;
                                }
                                // If locked out and no consent popup is running, end auth cleanly
                                if !retryable && consent_rx.is_none() && code != "wrong_password" {
                                    send_denied_and_close(&conn, &mut send, code, message, ERR_AUTH_FAILED).await;
                                    return None;
                                }
                            }
                            AuthPrecheck::NeedsConsentPopup => {}
                        }
                    }
                    Ok(AuthClientMsg::Cancel) | Err(_) => {
                        if let Some(tok) = consent_cancel.take() {
                            tok.cancel();
                        }
                        hlog!("interactive auth cancelled/disconnected by '{client_name}' ({peer_ip})");
                        conn.close(ERR_NORMAL_CLOSE.into(), b"auth_cancelled");
                        return None;
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                if let Some(tok) = consent_cancel.take() {
                    tok.cancel();
                }
                send_denied_and_close(
                    &conn,
                    &mut send,
                    "auth_timeout",
                    "等待驗證逾時，請重新連線".into(),
                    ERR_AUTH_TIMEOUT,
                )
                .await;
                return None;
            }
        }
    }
}

async fn handle_session(
    conn: quinn::Connection,
    cfg: HostCfg,
    cancel_reason: Arc<AtomicU8>,
    cancel_notify: Arc<tokio::sync::Notify>,
    svc_events: Option<Arc<WorkerControlEvents>>,
    preopened_vdd: Option<VddSession>,
    session_bar_info: Option<(String, String)>,
    live_view_only: Arc<AtomicBool>,
) -> Result<()> {
    hlog!(
        "peer connected: {} (input={}, privacy={}, lock_on_exit={}, clip={}, cursor={}, 444={}, vdd={}, fps={})",
        conn.remote_address(),
        if cfg.view_only { "view-only" } else { "SendInput" },
        if cfg.block_local_input && !cfg.view_only && !cfg.force_synthetic { "on" } else { "off" },
        if cfg.lock_on_disconnect && !cfg.view_only && !cfg.force_synthetic { "on" } else { "off" },
        if cfg.enable_clip { "on" } else { "off" },
        if cfg.enable_cursor { "on" } else { "off" },
        if cfg.enable_444 { "on" } else { "off" },
        if cfg.no_vdd {
            "disabled"
        } else if vdd::is_installed() {
            "MistVDD"
        } else {
            "physical"
        },
        cfg.fps,
    );
    if win_desktop::has_active_rdp_session() {
        hlog!("active RDP / RdpIdd session detected at session start; MistVDD will stay on the physical display");
    } else if !win_desktop::current_session_state().is_some_and(|s| s.is_active_console()) {
        hlog!("host not on the active console session; MistVDD will be skipped");
    }

    unsafe {
        let _ = SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
    }

    let local_blocker: Arc<Mutex<Option<LocalInputBlocker>>> = Arc::new(Mutex::new(
        if cfg.block_local_input && !live_view_only.load(Ordering::Acquire) && !cfg.force_synthetic {
            match LocalInputBlocker::start() {
                Ok(b) => {
                    hlog!("local physical keyboard/mouse input blocked during remote session");
                    Some(b)
                }
                Err(e) => {
                    herr!("could not start local input blocker ({e:#}), continuing without input block");
                    None
                }
            }
        } else {
            None
        },
    ));

    let disp = Arc::new(SessionDisplayState::new(cfg.enable_444, !cfg.force_synthetic));
    // Always spawn lightweight InputInjector so the Host floating control bar can toggle
    // View-Only <-> Full Control live mid-session without restarting the stream.
    let injector = Some(InputInjector::spawn(disp.desktop_gen.clone()));
    if !live_view_only.load(Ordering::Acquire) {
        if let Some(ref inj) = injector {
            inj.send(InputCmd::WakeNudge);
        }
    }

    let last_remote_secure_ms = Arc::new(AtomicU64::new(0));

    let clip = crate::clip::Clip::with_paused_flag(live_view_only.clone());
    let allow_clip_cfg = cfg.enable_clip;
    if allow_clip_cfg {
        clip.spawn_sender(conn.clone());
    }

    let video_ready = Arc::new(tokio::sync::Notify::new());
    let key_req = Arc::new(AtomicBool::new(false));

    let bi_task = {
        let (cs, clip, ready, vo) = (
            conn.clone(),
            clip.clone(),
            video_ready.clone(),
            live_view_only.clone(),
        );
        tokio::spawn(async move {
            while let Ok((mut s, mut r)) = cs.accept_bi().await {
                let (clip, ready, vo) = (clip.clone(), ready.clone(), vo.clone());
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if r.read_exact(&mut tag).await.is_err() {
                        return;
                    }
                    match tag[0] {
                        BI_CLOCK_SYNC => {
                            let mut b = [0u8; 8];
                            if r.read_exact(&mut b).await.is_ok() {
                                let _ = s.write_all(&now_us().to_le_bytes()).await;
                                let _ = s.finish();
                            }
                        }
                        BI_START_VIDEO => {
                            let _ = s.write_all(VIDEO_ACK_ORDERED_POINTER).await;
                            let _ = s.finish();
                            ready.notify_one();
                        }
                        BI_FILE_FETCH if allow_clip_cfg && !vo.load(Ordering::Acquire) => {
                            clip.handle_file_fetch(s, r).await;
                        }
                        _ => {}
                    }
                });
            }
        })
    };

    let in_stats: Arc<Mutex<InputStats>> = Default::default();

    let dg_task = {
        let (c, st, disp, inj, vo) = (
            conn.clone(),
            in_stats.clone(),
            disp.clone(),
            injector.clone(),
            live_view_only.clone(),
        );
        tokio::spawn(async move {
            while let Ok(d) = c.read_datagram().await {
                if d.len() >= EV {
                    let (kind, t, a, bv) = unpack_ev(&d);
                    st.lock().unwrap().moves.push(now_us().saturating_sub(t));
                    if kind == EV_MOVE && !vo.load(Ordering::Acquire) {
                        if let Some(ref inj) = inj {
                            let rect = *disp.capture_rect.lock().unwrap();
                            inj.send(InputCmd::MouseMoveInRect {
                                norm_x: a,
                                norm_y: bv,
                                rect,
                            });
                        }
                    }
                }
            }
        })
    };

    let uni_task = {
        let (c, st, clip, key_req, disp, inj, last_sec, vo) = (
            conn.clone(),
            in_stats.clone(),
            clip.clone(),
            key_req.clone(),
            disp.clone(),
            injector.clone(),
            last_remote_secure_ms.clone(),
            live_view_only.clone(),
        );
        tokio::spawn(async move {
            while let Ok(mut s) = c.accept_uni().await {
                let (c, st, clip, key_req, disp, inj, last_sec, vo) = (
                    c.clone(),
                    st.clone(),
                    clip.clone(),
                    key_req.clone(),
                    disp.clone(),
                    inj.clone(),
                    last_sec.clone(),
                    vo.clone(),
                );
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if s.read_exact(&mut tag).await.is_err() {
                        return;
                    }
                    if tag[0] == UNI_CLIP {
                        if allow_clip_cfg {
                            clip.spawn_receiver(c, s);
                        }
                        return;
                    }
                    if tag[0] != UNI_INPUT {
                        return;
                    }
                    let mut host_keys = HostKeyState::default();
                    let mut win_held = false;
                    let mut next_button_point = None;
                    let mut held_buttons = [false; 5];
                    let mut b = [0u8; EV];
                    while s.read_exact(&mut b).await.is_ok() {
                        let (kind, t, a, bv) = unpack_ev(&b);
                        let button_point = next_button_point.take();
                        {
                            let mut guard = st.lock().unwrap();
                            guard.reliable.push(now_us().saturating_sub(t));
                        }
                        match kind {
                            EV_REQUEST_KEYFRAME => {
                                key_req.store(true, Ordering::Release);
                                st.lock().unwrap().keyframe_reqs += 1;
                            }
                            EV_SWITCH_MONITOR => {
                                let mons = list_monitors();
                                if !mons.is_empty() {
                                    let cur = disp.active_monitor_index.load(Ordering::Acquire) as i32;
                                    let next = if a < 0 {
                                        (cur + 1) % (mons.len() as i32)
                                    } else {
                                        a.clamp(0, (mons.len() as i32) - 1)
                                    };
                                    disp.selected_monitor_idx.store(next, Ordering::Release);
                                    disp.monitor_gen.fetch_add(1, Ordering::AcqRel);
                                    key_req.store(true, Ordering::Release);
                                    hlog!("viewer switched monitor to #{next} ({})", mons[next as usize].device_name);
                                }
                            }
                            EV_SET_QUALITY => {
                                let q = a.clamp(QUALITY_HIGH_444, QUALITY_LOW_BW);
                                if disp.quality_preset.swap(q, Ordering::AcqRel) != q {
                                    disp.quality_gen.fetch_add(1, Ordering::AcqRel);
                                    key_req.store(true, Ordering::Release);
                                    disp.meta_notify.notify_waiters();
                                    hlog!("viewer switched quality preset to {q}");
                                }
                            }
                            EV_SET_RESOLUTION => {
                                if disp.select_resolution(a, vo.load(Ordering::Acquire)) {
                                    key_req.store(true, Ordering::Release);
                                    hlog!("viewer requested stream resolution preset: {a}");
                                }
                            }
                            EV_RESIZE => {
                                if !vo.load(Ordering::Acquire) && a >= 320 && bv >= 240 {
                                    let (rw, rh) = vdd::clamp_vdd_dims(a as u32, bv as u32);
                                    if disp.resize_window((rw, rh)) {
                                        st.lock().unwrap().resize_reqs += 1;
                                        hlog!("viewer requested display size: {rw}x{rh}");
                                    }
                                }
                            }
                            // A move on this ordered stream supplies the position for the
                            // immediately following button. Datagram moves remain independent.
                            EV_MOVE => next_button_point = Some((a, bv)),
                            EV_BUTTON => {
                                let Some(held) = held_buttons.get_mut(a as usize) else {
                                    continue;
                                };
                                let down = bv != 0;
                                let can_control = !vo.load(Ordering::Acquire);
                                if let Some(ref inj) = inj {
                                    if can_control || (*held && !down) {
                                        *held = down;
                                        let point = button_point
                                            .filter(|_| can_control)
                                            .map(|(x, y)| (x, y, *disp.capture_rect.lock().unwrap()));
                                        inj.send(InputCmd::MouseButton { button: a, down, point });
                                    }
                                }
                            }
                            EV_WHEEL => {
                                if !vo.load(Ordering::Acquire) {
                                    if let Some(ref inj) = inj {
                                        inj.send(InputCmd::MouseWheel {
                                            delta_y: a,
                                            delta_x: bv,
                                        });
                                    }
                                }
                            }
                            EV_SPECIAL_COMBO => {
                                if !vo.load(Ordering::Acquire) {
                                    if let Some(ref inj) = inj {
                                        if a == COMBO_LOCK_WORKSTATION || a == COMBO_CTRL_ALT_DEL {
                                            last_sec
                                                .store(host_config::epoch_ms(), Ordering::Release);
                                        }
                                        inj.send(InputCmd::SpecialCombo(a));
                                    }
                                }
                            }
                            EV_KEY | EV_UNICODE | EV_RELEASE_ALL => {
                                if vo.load(Ordering::Acquire) {
                                    let rel = host_keys.on_disconnect();
                                    if !rel.is_empty() {
                                        win_held = false;
                                        if let Some(ref inj) = inj {
                                            inj.send(InputCmd::ReleaseAll(rel));
                                        }
                                    }
                                    continue;
                                }
                                if let Some(action) = host_keys.on_event(kind, a, bv) {
                                    match action {
                                        DecodedKeyAction::Key { scan, down } => {
                                            st.lock().unwrap().key_events += 1;
                                            if scan.ext && (scan.code == 0x5B || scan.code == 0x5C)
                                            {
                                                win_held = down;
                                            }
                                            if down && win_held && !scan.ext && scan.code == 0x26 {
                                                last_sec.store(
                                                    host_config::epoch_ms(),
                                                    Ordering::Release,
                                                );
                                            }
                                            if let Some(ref inj) = inj {
                                                inj.send(InputCmd::Key { scan, down });
                                            }
                                        }
                                        DecodedKeyAction::Unicode(ch) => {
                                            st.lock().unwrap().unicode_chars += 1;
                                            if let Some(ref inj) = inj {
                                                inj.send(InputCmd::Unicode(ch));
                                            }
                                        }
                                        DecodedKeyAction::Released(rel) => {
                                            win_held = false;
                                            st.lock().unwrap().stuck_released += rel.len() as u64;
                                            if let Some(ref inj) = inj {
                                                inj.send(InputCmd::ReleaseAll(rel));
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(ref inj) = inj {
                        for (button, held) in held_buttons.into_iter().enumerate() {
                            if held {
                                inj.send(InputCmd::MouseButton {
                                    button: button as i32,
                                    down: false,
                                    point: None,
                                });
                            }
                        }
                    }
                    let rel = host_keys.on_disconnect();
                    if !rel.is_empty() {
                        st.lock().unwrap().stuck_released += rel.len() as u64;
                        if let Some(ref inj) = inj {
                            inj.send(InputCmd::ReleaseAll(rel));
                        }
                    }
                });
            }
        })
    };

    let monitor_stop = Arc::new(AtomicBool::new(false));
    let monitor_task = if !cfg.force_synthetic {
        let conn_m = conn.clone();
        let cancel_reason_m = cancel_reason.clone();
        let cancel_notify_m = cancel_notify.clone();
        let disp_m = disp.clone();
        let last_sec_m = last_remote_secure_ms.clone();
        let m_stop = monitor_stop.clone();
        let svc_ev = svc_events.clone();
        let allow_local_takeover = cfg.local_takeover && cfg.block_local_input && !cfg.view_only;
        Some(tokio::spawn(async move {
            let initial_sess = win_desktop::current_session_state();
            let started_on_console = initial_sess.map(|s| s.is_active_console()).unwrap_or(false);
            let mut prev_secure = win_desktop::query_input_desktop_name()
                .map(|n| win_desktop::is_secure_desktop_name(&n))
                .unwrap_or(false);

            if let Some(ref ev) = svc_ev {
                let _ = ev.poll_kick();
            }

            while !m_stop.load(Ordering::Relaxed) && conn_m.close_reason().is_none() {
                if let Some(ref ev) = svc_ev {
                    if ev.is_stop_requested() {
                        hlog!("service stop requested -> closing active viewer");
                        cancel_reason_m
                            .store(DisconnectReason::ServiceStop as u8, Ordering::Release);
                        conn_m.close(
                            ERR_SERVICE_STOP.into(),
                            close_code_label(ERR_SERVICE_STOP).as_bytes(),
                        );
                        cancel_notify_m.notify_waiters();
                        break;
                    }
                    if ev.poll_kick() {
                        hlog!("service signaled session change -> kicking viewer");
                        cancel_reason_m
                            .store(DisconnectReason::OtherSessionLogin as u8, Ordering::Release);
                        conn_m.close(
                            ERR_OTHER_SESSION.into(),
                            close_code_label(ERR_OTHER_SESSION).as_bytes(),
                        );
                        cancel_notify_m.notify_waiters();
                        break;
                    }
                }

                if started_on_console {
                    if let Some(snap) = win_desktop::current_session_state() {
                        if !snap.is_active_console() {
                            hlog!("console session lost -> kicking viewer");
                            cancel_reason_m.store(
                                DisconnectReason::OtherSessionLogin as u8,
                                Ordering::Release,
                            );
                            conn_m.close(
                                ERR_OTHER_SESSION.into(),
                                close_code_label(ERR_OTHER_SESSION).as_bytes(),
                            );
                            cancel_notify_m.notify_waiters();
                            break;
                        }
                    }
                }

                if let Some(desk_name) = win_desktop::query_input_desktop_name() {
                    let now_secure = win_desktop::is_secure_desktop_name(&desk_name);
                    if now_secure != prev_secure {
                        disp_m.desktop_gen.fetch_add(1, Ordering::AcqRel);
                        if !prev_secure && now_secure {
                            tokio::time::sleep(Duration::from_millis(450)).await;
                            let recent_remote = host_config::epoch_ms()
                                .saturating_sub(last_sec_m.load(Ordering::Acquire))
                                < 4000;
                            let is_uac = win_desktop::is_uac_consent_running();
                            let is_locked = win_desktop::current_session_state()
                                .map(|s| s.is_locked)
                                .unwrap_or(false);
                            if is_uac {
                                hlog!("UAC secure desktop active -> streaming to viewer");
                            } else if recent_remote || is_locked {
                                hlog!("Lock/SAS secure desktop active -> streaming to viewer");
                            } else if allow_local_takeover {
                                hlog!("physical Ctrl+Alt+Del detected -> local takeover");
                                cancel_reason_m.store(
                                    DisconnectReason::LocalTakeover as u8,
                                    Ordering::Release,
                                );
                                conn_m.close(
                                    ERR_LOCAL_TAKEOVER.into(),
                                    close_code_label(ERR_LOCAL_TAKEOVER).as_bytes(),
                                );
                                cancel_notify_m.notify_waiters();
                                break;
                            }
                        }
                        prev_secure = now_secure;
                    }
                }

                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }))
    } else {
        None
    };

    let _ = tokio::time::timeout(Duration::from_millis(1500), video_ready.notified()).await;
    if conn.close_reason().is_some() {
        monitor_stop.store(true, Ordering::Release);
        if let Some(t) = monitor_task {
            t.abort();
        }
        bi_task.abort();
        dg_task.abort();
        uni_task.abort();
        unsafe {
            let _ = SetThreadExecutionState(ES_CONTINUOUS);
        }
        return Ok(());
    }

    let cursor_stop = Arc::new(AtomicBool::new(false));
    let cursor_task = if cfg.enable_cursor {
        let c = conn.clone();
        let c_stop = cursor_stop.clone();
        let disp_c = disp.clone();
        Some(tokio::spawn(async move {
            let Ok(mut s) = c.open_uni().await else { return };
            let _ = s.set_priority(5);
            if s.write_all(&[UNI_CURSOR]).await.is_err() {
                return;
            }
            let (cur_tx, mut cur_rx) = tokio::sync::mpsc::channel::<win_cursor::CursorShape>(4);
            let stop_thr = c_stop.clone();
            std::thread::Builder::new()
                .name("mist-cursor-poll".into())
                .spawn(move || {
                    let mut seen_gen = u64::MAX;
                    let mut last_key: Option<(isize, u64)> = None;
                    let _ = win_desktop::sync_thread_to_input_desktop();
                    while !stop_thr.load(Ordering::Relaxed) {
                        let g = disp_c.desktop_gen.load(Ordering::Acquire);
                        if g != seen_gen {
                            let _ = win_desktop::sync_thread_to_input_desktop();
                            seen_gen = g;
                        }
                        let next_cursor = if disp_c.send_local_cursor.load(Ordering::Acquire) {
                            win_cursor::capture_current_cursor()
                        } else {
                            Some((0, win_cursor::CursorShape::hidden()))
                        };
                        if let Some((handle_id, shape)) = next_cursor {
                            let key = (handle_id, shape.content_hash());
                            if last_key != Some(key) {
                                if cur_tx.blocking_send(shape).is_err() {
                                    break;
                                }
                                last_key = Some(key);
                            }
                        }
                        std::thread::sleep(Duration::from_millis(16));
                    }
                })
                .ok();
            while let Some(shape) = cur_rx.recv().await {
                if c.close_reason().is_some() || shape.write_to(&mut s).await.is_err() {
                    break;
                }
            }
            c_stop.store(true, Ordering::Release);
        }))
    } else {
        None
    };

    let meta_stop = Arc::new(AtomicBool::new(false));
    let meta_task = {
        let c = conn.clone();
        let disp_m = disp.clone();
        let vo_m = live_view_only.clone();
        let m_stop = meta_stop.clone();
        tokio::spawn(async move {
            let Ok(mut s) = c.open_uni().await else { return };
            let _ = s.set_priority(4);
            if s.write_all(&[UNI_SESSION_META]).await.is_err() {
                return;
            }
            let mut last_sent: Option<SessionMeta> = None;
            loop {
                if m_stop.load(Ordering::Acquire) || c.close_reason().is_some() {
                    break;
                }
                let snap = disp_m.snapshot_meta(vo_m.load(Ordering::Acquire));
                if last_sent.as_ref() != Some(&snap) {
                    if host_config::write_auth_msg(&mut s, &snap).await.is_err() {
                        break;
                    }
                    last_sent = Some(snap);
                }
                tokio::select! {
                    _ = disp_m.meta_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(800)) => {}
                }
            }
        })
    };

    // Host Active-Session Floating Control Bar on active user desktop
    let session_bar_task = if !cfg.force_synthetic {
        if let Some((ref cname, ref cip)) = session_bar_info {
            let init_vo = live_view_only.load(Ordering::Acquire);
            SessionBarHandle::spawn(cname, cip, init_vo).map(|mut bar| {
                let conn_b = conn.clone();
                let cr_b = cancel_reason.clone();
                let cn_b = cancel_notify.clone();
                let vo_b = live_view_only.clone();
                let disp_b = disp.clone();
                let inj_b = injector.clone();
                let blocker_b = local_blocker.clone();
                let block_local_cfg = cfg.block_local_input;
                tokio::spawn(async move {
                    while let Some(ev) = bar.recv().await {
                        match ev {
                            SessionBarEvent::ToggleViewOnly => {
                                let next_vo = !vo_b.load(Ordering::Acquire);
                                vo_b.store(next_vo, Ordering::Release);
                                bar.set_view_only(next_vo);
                                if next_vo {
                                    *blocker_b.lock().unwrap() = None;
                                    if let Some(ref inj) = inj_b {
                                        inj.send(InputCmd::ReleaseAll(vec![
                                            crate::keymap::Scan { code: 0x1D, ext: false },
                                            crate::keymap::Scan { code: 0x1D, ext: true },
                                            crate::keymap::Scan { code: 0x2A, ext: false },
                                            crate::keymap::Scan { code: 0x36, ext: false },
                                            crate::keymap::Scan { code: 0x38, ext: false },
                                            crate::keymap::Scan { code: 0x38, ext: true },
                                            crate::keymap::Scan { code: 0x5B, ext: true },
                                            crate::keymap::Scan { code: 0x5C, ext: true },
                                        ]));
                                    }
                                } else if block_local_cfg {
                                    let mut guard = blocker_b.lock().unwrap();
                                    if guard.is_none() {
                                        match LocalInputBlocker::start() {
                                            Ok(b) => *guard = Some(b),
                                            Err(e) => herr!("re-enable local input blocker failed: {e:#}"),
                                        }
                                    }
                                }
                                disp_b.meta_notify.notify_waiters();
                                hlog!(
                                    "host floating bar toggled session mode -> {}",
                                    if next_vo { "View-Only" } else { "Full Control" }
                                );
                            }
                            SessionBarEvent::Disconnect => {
                                hlog!("host user clicked Disconnect on floating session bar");
                                cr_b.store(DisconnectReason::LocalTakeover as u8, Ordering::Release);
                                conn_b.close(
                                    ERR_LOCAL_TAKEOVER.into(),
                                    close_code_label(ERR_LOCAL_TAKEOVER).as_bytes(),
                                );
                                cn_b.notify_waiters();
                                break;
                            }
                        }
                    }
                    drop(bar);
                })
            })
        } else {
            None
        }
    } else {
        None
    };

    let stop = Arc::new(AtomicBool::new(false));
    let vdd_skip_restore = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(u64, Vec<u8>)>(2);
    let stop_enc = stop.clone();
    let cfg_enc = cfg.clone();
    let key_req_enc = key_req.clone();
    let disp_enc = disp.clone();
    let vdd_skip_enc = vdd_skip_restore.clone();
    let enc_join = std::thread::Builder::new()
        .name("mist-capture-enc".into())
        .spawn(move || {
            if let Err(e) = run_capture_encode_loop(
                cfg_enc,
                stop_enc,
                key_req_enc,
                disp_enc,
                tx,
                preopened_vdd,
                vdd_skip_enc,
            ) {
                herr!("capture/encode exited with error: {e:#}");
            }
        })?;

    let mut sent_frames = 0u64;
    let mut slow_write_streak: u8 = 0;
    let mut last_auto_drop = Instant::now() - Duration::from_secs(10);
    if let Ok(mut vid_stream) = conn.open_uni().await {
        let _ = vid_stream.set_priority(0);
        if vid_stream.write_all(&[UNI_VIDEO]).await.is_ok() {
            loop {
                tokio::select! {
                    _ = conn.closed() => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    _ = cancel_notify.notified() => {
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    maybe_pkt = rx.recv() => {
                        let Some((pkt_qgen, pkt)) = maybe_pkt else { break };
                        let cur_qgen = disp.quality_gen.load(Ordering::Acquire);
                        if pkt_qgen < cur_qgen {
                            continue;
                        }
                        let hdr = (pkt.len() as u32).to_le_bytes();
                        let t_wr = Instant::now();
                        if vid_stream.write_all(&hdr).await.is_err()
                            || vid_stream.write_all(&pkt).await.is_err()
                        {
                            break;
                        }
                        let wr_ms = t_wr.elapsed().as_millis();
                        if wr_ms >= 180 {
                            slow_write_streak = slow_write_streak.saturating_add(1);
                        } else {
                            slow_write_streak = 0;
                        }
                        if (wr_ms >= 280 || slow_write_streak >= 2)
                            && disp.quality_preset.load(Ordering::Acquire) != QUALITY_LOW_BW
                            && last_auto_drop.elapsed() >= Duration::from_millis(1500)
                        {
                            slow_write_streak = 0;
                            last_auto_drop = Instant::now();
                            disp.quality_preset.store(QUALITY_LOW_BW, Ordering::Release);
                            disp.quality_gen.fetch_add(1, Ordering::AcqRel);
                            key_req.store(true, Ordering::Release);
                            disp.meta_notify.notify_waiters();
                            hlog!(
                                "host send backpressure ({wr_ms}ms write stall) -> instant switch to low-bandwidth mode"
                            );
                        }
                        sent_frames += 1;
                    }
                }
            }
            let _ = vid_stream.finish();
        }
    }

    let reason = DisconnectReason::from_u8(cancel_reason.load(Ordering::Acquire));
    let quic_reason = conn.close_reason();
    hlog!(
        "session ending: reason={reason:?}, quic={quic_reason:?}, frames_sent={sent_frames}"
    );

    if matches!(
        reason,
        DisconnectReason::OtherSessionLogin | DisconnectReason::ServiceStop
    ) {
        vdd_skip_restore.store(true, Ordering::Release);
    }

    // Tear down capture, NVENC, and MistVDD BEFORE locking the workstation so
    // display topology cleanup never collides with the Default -> Winlogon switch.
    stop.store(true, Ordering::Release);
    cursor_stop.store(true, Ordering::Release);
    meta_stop.store(true, Ordering::Release);
    monitor_stop.store(true, Ordering::Release);
    drop(rx);
    // The capture/encode thread owns the VddSession, so its Drop normally does the
    // remove_all. Give it 5 s; if the driver is wedged, abandon the wait and let the
    // driver's own 5 s keep-alive watchdog drop the virtual monitor. Timing out a
    // spawn_blocking handle does not cancel the closure, it just stops us waiting.
    let join_task = tokio::task::spawn_blocking(move || {
        let _ = enc_join.join();
    });
    match tokio::time::timeout(Duration::from_secs(5), join_task).await {
        Ok(Ok(())) => hlog!("capture/encode thread joined"),
        Ok(Err(e)) => herr!("capture/encode join task failed: {e}"),
        Err(_) => herr!(
            "enc_join timed out after 5s; abandoning capture thread and letting the MistVDD watchdog finish teardown"
        ),
    }

    if cfg.lock_on_disconnect
        && !cfg.view_only
        && !cfg.force_synthetic
        && reason.should_lock_workstation()
    {
        let locked = win_desktop::lock_active_session();
        hlog!("auto-lock workstation on disconnect ({reason:?}): ok={locked}");
        if locked {
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    if cfg.secs > 0 {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    if let Some(t) = cursor_task {
        t.abort();
    }
    meta_task.abort();
    if let Some(t) = session_bar_task {
        t.abort();
    }
    if let Some(t) = monitor_task {
        t.abort();
    }
    bi_task.abort();
    dg_task.abort();
    uni_task.abort();
    unsafe {
        let _ = SetThreadExecutionState(ES_CONTINUOUS);
    }
    *local_blocker.lock().unwrap() = None;

    let stats = std::mem::take(&mut *in_stats.lock().unwrap());
    hlog!(
        "session ended ({reason:?}, quic={quic_reason:?}): sent {sent_frames} frames (idr_reqs={}, resizes={})",
        stats.keyframe_reqs,
        stats.resize_reqs
    );
    Ok(())
}

struct ActiveSessionHandle {
    conn: quinn::Connection,
    cancel_reason: Arc<AtomicU8>,
    cancel_notify: Arc<tokio::sync::Notify>,
    join: tokio::task::JoinHandle<()>,
    viewer_info: ActiveViewerInfo,
    live_view_only: Arc<AtomicBool>,
}

impl ActiveSessionHandle {
    async fn kick_and_wait(self, reason: DisconnectReason) {
        self.cancel_reason.store(reason as u8, Ordering::Release);
        let code = reason.quic_code();
        self.conn
            .close(code.into(), close_code_label(code).as_bytes());
        self.cancel_notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(4), self.join).await;
    }
}

/// Legacy v1 accept loop (no BI_AUTH; keeps standalone Alpha 6 100% compatible).
async fn run_accept_loop_v1(
    ep: quinn::Endpoint,
    cfg: HostCfg,
    stay: bool,
    svc_events: Option<Arc<WorkerControlEvents>>,
) -> Result<()> {
    let mut active: Option<ActiveSessionHandle> = None;

    loop {
        if let Some(ref ev) = svc_events {
            if ev.is_stop_requested() {
                hlog!("service stop event signaled; shutting down worker");
                if let Some(act) = active.take() {
                    act.kick_and_wait(DisconnectReason::ServiceStop).await;
                }
                break;
            }
        }

        if active.as_ref().is_some_and(|a| a.join.is_finished()) {
            let finished = active.take().unwrap();
            let _ = finished.join.await;
            if !stay {
                break;
            }
            hlog!("waiting for next viewer connection...");
        }

        let accept_res = tokio::time::timeout(Duration::from_millis(250), ep.accept()).await;
        let inc = match accept_res {
            Ok(Some(inc)) => inc,
            Ok(None) => break,
            Err(_) => continue,
        };

        match inc.await {
            Ok(conn) => {
                if let Some(prev) = active.take() {
                    if !prev.join.is_finished() {
                        if cfg.kick_existing {
                            prev.kick_and_wait(DisconnectReason::ReplacedByNewViewer)
                                .await;
                        } else {
                            conn.close(ERR_SESSION_REPLACED.into(), b"host busy");
                            active = Some(prev);
                            continue;
                        }
                    } else {
                        let _ = prev.join.await;
                    }
                }

                let peer_ip = conn.remote_address().ip().to_string();
                let cancel_reason = Arc::new(AtomicU8::new(DisconnectReason::Normal as u8));
                let cancel_notify = Arc::new(tokio::sync::Notify::new());
                let conn_clone = conn.clone();
                let cfg_clone = cfg.clone();
                let cr_clone = cancel_reason.clone();
                let cn_clone = cancel_notify.clone();
                let svc_clone = svc_events.clone();
                let live_vo = Arc::new(AtomicBool::new(cfg.view_only));
                let vo_clone = live_vo.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) = handle_session(
                        conn_clone,
                        cfg_clone,
                        cr_clone,
                        cn_clone,
                        svc_clone,
                        None,
                        None,
                        vo_clone,
                    )
                    .await
                    {
                        herr!("session error: {e:#}");
                    }
                });
                active = Some(ActiveSessionHandle {
                    conn,
                    cancel_reason,
                    cancel_notify,
                    join,
                    viewer_info: ActiveViewerInfo {
                        peer_ip,
                        client_name: "Legacy Viewer".into(),
                        view_only: cfg.view_only,
                        connected_at_ms: host_config::epoch_ms(),
                    },
                    live_view_only: live_vo,
                });
            }
            Err(e) => herr!("accept error: {e}"),
        }
    }

    if let Some(act) = active.take() {
        act.kick_and_wait(DisconnectReason::ServiceStop).await;
    }
    Ok(())
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            ip.is_private()
                || ip.is_link_local()
                || ip.is_loopback()
                || (first == 100 && (64..=127).contains(&second))
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback(),
    }
}

fn start_lan_listener(port: u16) -> Option<quinn::Endpoint> {
    if port == 0 {
        herr!("LAN direct disabled: lan_port must be between 1 and 65535");
        return None;
    }

    match lan_server_endpoint(port) {
        Ok(endpoint) => {
            hlog!("LAN direct listening on UDP {:?}", endpoint.local_addr());
            Some(endpoint)
        }
        Err(error) => {
            herr!("LAN direct could not bind UDP {port}; relay remains available: {error:#}");
            None
        }
    }
}

fn active_lan_port(endpoint: &Option<quinn::Endpoint>) -> u16 {
    endpoint
        .as_ref()
        .and_then(|ep| ep.local_addr().ok())
        .map(|addr| addr.port())
        .unwrap_or(0)
}

fn start_lan_discovery(
    device_id: &str,
    lan_port: u16,
    enabled: bool,
) -> Option<crate::lan_discovery::LanDiscoveryHandle> {
    match crate::lan_discovery::LanDiscoveryHandle::start(device_id, lan_port, enabled) {
        Ok(handle) => {
            hlog!(
                "LAN discovery responder listening on UDP {:?} (enabled={enabled}, lan_port={lan_port})",
                handle.local_addr()
            );
            Some(handle)
        }
        Err(error) => {
            herr!(
                "LAN discovery responder could not bind UDP {}; host continues normally: {error:#}",
                crate::lan_discovery::DEFAULT_LAN_DISCOVERY_PORT
            );
            None
        }
    }
}

fn lan_addresses(endpoint: &quinn::Endpoint) -> Vec<SocketAddr> {
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred,
    };

    let Ok(bind) = endpoint.local_addr() else {
        return Vec::new();
    };
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    let mut addresses = Vec::new();
    // Windows allocates an aligned variable-length table and reports its row count.
    unsafe {
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table).is_ok() && !table.is_null() {
            let first = std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
            let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize);
            for row in rows {
                if row.DadState != IpDadStatePreferred {
                    continue;
                }
                let ip = match row.Address.si_family {
                    AF_INET => IpAddr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    AF_INET6 if bind.is_ipv6() => {
                        let ip = std::net::Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte);
                        // Link-local scope IDs belong to the viewer's interface.
                        if ip.is_unicast_link_local() {
                            continue;
                        }
                        IpAddr::from(ip)
                    }
                    _ => continue,
                };
                if is_lan_ip(ip) && !ip.is_loopback() {
                    addresses.push(SocketAddr::new(ip, bind.port()));
                }
            }
            FreeMibTable(table.cast());
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Stop an unselected relay registration when its attempt fails or is superseded.
struct PendingRegistration(Option<HostShimHandle>);

impl Drop for PendingRegistration {
    fn drop(&mut self) {
        if let Some(shim) = self.0.take() {
            shim.stop();
        }
    }
}

async fn register_host_relay(
    cfg: HostConfig,
    candidates: Vec<String>,
    probe: bool,
    quinn_addr: SocketAddr,
) -> (Vec<String>, Option<(String, HostShimHandle)>, bool) {
    let candidates: Vec<String> = if probe {
        crate::relay_settings::probe_addresses(candidates).await.into_iter().map(|node| node.address).collect()
    } else {
        candidates
    };
    let id = host_config::device_id_bytes(&cfg.device_id).unwrap_or(*b"00000000");
    let secret = host_config::decode_secret_hex(&cfg.host_secret).unwrap_or([0; 16]);
    let mut collision = false;
    for address in &candidates {
        let relay = match resolve_relay(address).await {
            Ok(relay) => relay,
            Err(err) => {
                herr!("中繼位址解析失敗 {address}: {err:#}");
                continue;
            }
        };
        let shim = match shim_host_v2(relay, id, secret, quinn_addr).await {
            Ok(shim) => shim,
            Err(err) => {
                herr!("中繼註冊連線失敗 {address}: {err:#}");
                continue;
            }
        };
        let mut pending = PendingRegistration(Some(shim));
        let status = pending.0.as_ref().unwrap().status();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if status.is_relay_online() {
                return (candidates.clone(), Some((address.clone(), pending.0.take().unwrap())), false);
            }
            if status.is_id_in_use() {
                collision = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    (candidates, None, collision)
}

/// Unified v2 MistRDP Host loop:
/// - Hot-reloads host.json (ID, policy, password hash, video options) and the shared relay list
/// - Maintains `shim_host_v2` registration + `status.json` heartbeat
/// - Runs non-blocking `BI_AUTH` gate before kicking any active session
/// - Supports dark-screen Approach 1 auto-unlock when Home Password + unlock_secret provided
async fn run_v2_host_loop(service_managed: bool) -> Result<()> {
    host_config::ensure_data_dir_secure(&host_config::data_dir());
    let initial_cfg = host_config::load_or_init_host_config()?;
    let _ = host_config::save_public_host_config(&PublicHostConfig::from(&initial_cfg));
    let shared_cfg = Arc::new(RwLock::new(initial_cfg.clone()));
    let rate_limiter = Arc::new(Mutex::new(AuthRateLimiter::new()));
    let consent_sem = Arc::new(tokio::sync::Semaphore::new(1));
    let pending_auth_sem = Arc::new(tokio::sync::Semaphore::new(16));
    let reconnect_tokens = Arc::new(Mutex::new(ReconnectTokenStore::new()));

    let svc_events = if service_managed {
        Some(Arc::new(WorkerControlEvents::open()))
    } else {
        None
    };

    let ep = shim_server_endpoint()?;
    let qa = ep.local_addr()?;
    let mut lan_port = initial_cfg.lan_enabled.then_some(initial_cfg.lan_port);
    let mut lan_endpoint = lan_port.and_then(start_lan_listener);
    let mut lan_discovery = if lan_endpoint.is_some() {
        start_lan_discovery(
            &initial_cfg.device_id,
            active_lan_port(&lan_endpoint),
            true,
        )
    } else {
        None
    };

    use crate::relay_settings::{LEGACY_HOST_SOURCE, RelayChange, RelaySettings};

    if !initial_cfg.relay.is_empty()
        && let Ok(settings) = RelaySettings::load()
        && !settings.has_migrated(LEGACY_HOST_SOURCE)
    {
        if let Err(err) = RelaySettings::update(&[RelayChange::Migrate {
            source: LEGACY_HOST_SOURCE.into(),
            addresses: vec![initial_cfg.relay.clone()],
        }]) {
            herr!("舊中繼設定遷移失敗: {err:#}");
        }
    }

    let mut cur_id = initial_cfg.device_id.clone();
    let mut cur_secret = initial_cfg.host_secret.clone();
    let mut cur_relay = String::new();
    let mut desired_relays = RelaySettings::load().map(|settings| settings.host_addresses(&initial_cfg.relay))
        .unwrap_or_default();
    let mut ranked_relays = desired_relays.clone();
    let mut shim_handle = None;
    let initial_probe = !desired_relays.is_empty();
    let mut pending_shim = initial_probe.then(|| Box::pin(
        register_host_relay(initial_cfg.clone(), ranked_relays.clone(), true, qa)
    ));
    let mut last_relay_attempt = Instant::now();
    let mut relay_collision = false;
    hlog!(
        "MistRDP Unified Host v{} ready | ID: {} | {} relay candidates | Policy: {:?} | Service: {}",
        env!("CARGO_PKG_VERSION"),
        host_config::format_device_id(&cur_id),
        desired_relays.len(),
        initial_cfg.access_policy,
        if service_managed { "SYSTEM" } else { "Standalone" }
    );

    let (auth_tx, mut auth_rx) = tokio::sync::mpsc::channel::<AuthorizedViewer>(8);
    let mut active: Option<ActiveSessionHandle> = None;
    let mut last_cfg_poll = Instant::now() - Duration::from_secs(5);
    let mut last_status_write = Instant::now() - Duration::from_secs(5);
    // MistVDD can be installed while the host worker is already running; refresh the
    // SetupAPI probe at most every few seconds instead of caching the boot-time answer.
    let mut vdd_installed_cache = (Instant::now() - Duration::from_secs(5), false);
    let pid = std::process::id();

    let mut write_status = |id: &str,
                        relay: &str,
                        relay_collision: bool,
                        sh: &Option<HostShimHandle>,
                        lan: &Option<quinn::Endpoint>,
                        act: &Option<ActiveSessionHandle>| {
        if vdd_installed_cache.0.elapsed() >= Duration::from_secs(3) {
            vdd_installed_cache = (Instant::now(), vdd::is_installed());
        }
        let st = sh.as_ref().map(HostShimHandle::status);
        let snap = HostRuntimeStatus {
            device_id: id.to_string(),
            relay: relay.to_string(),
            relay_online: st.as_ref().is_some_and(|st| st.is_relay_online()),
            lan_listening: lan.is_some(),
            lan_addresses: lan.as_ref().map(lan_addresses).unwrap_or_default(),
            id_in_use: relay_collision || st.as_ref().is_some_and(|st| st.is_id_in_use()),
            active_viewer: act.as_ref().map(|a| {
                let mut info = a.viewer_info.clone();
                info.view_only = a.live_view_only.load(Ordering::Acquire);
                info
            }),
            updated_at_ms: host_config::epoch_ms(),
            worker_pid: pid,
            vdd_installed: vdd_installed_cache.1,
            is_system_service: service_managed,
            host_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            uses_global_relays: true,
        };
        let _ = host_config::save_host_status(&snap);
    };

    loop {
        if let Some(ref ev) = svc_events {
            if ev.is_stop_requested() {
                hlog!("service stop event signaled; shutting down v2 host worker");
                reconnect_tokens.lock().unwrap().clear();
    if let Some(act) = active.take() {
                    act.kick_and_wait(DisconnectReason::ServiceStop).await;
                }
                break;
            }
        }

        if active.as_ref().is_some_and(|a| a.join.is_finished()) {
            let finished = active.take().unwrap();
            let _ = finished.join.await;
            write_status(&cur_id, &cur_relay, relay_collision, &shim_handle, &lan_endpoint, &active);
            hlog!("session finished; waiting for next viewer...");
        }

        // Hot-reload host.json every 2 seconds
        if last_cfg_poll.elapsed() >= Duration::from_secs(2) {
            last_cfg_poll = Instant::now();
            if let Ok(fresh) = host_config::load_host_config_from(&host_config::host_config_path())
            {
                let next_lan_port = fresh.lan_enabled.then_some(fresh.lan_port);
                let lan_changed = next_lan_port != lan_port;
                if lan_changed {
                    lan_port = next_lan_port;
                    lan_endpoint = lan_port.and_then(start_lan_listener);
                    last_status_write = Instant::now() - Duration::from_secs(2);
                }

                let identity_changed = fresh.device_id != cur_id || fresh.host_secret != cur_secret;
                if lan_changed || identity_changed || (lan_endpoint.is_some() && lan_discovery.is_none()) {
                    let listening_port = active_lan_port(&lan_endpoint);
                    let listening = lan_endpoint.is_some() && listening_port > 0;
                    if let Some(ref discovery) = lan_discovery {
                        discovery.update(&fresh.device_id, listening_port, listening);
                    } else if listening {
                        lan_discovery = start_lan_discovery(&fresh.device_id, listening_port, true);
                    }
                }
                {
                    let mut cfg_w = shared_cfg.write().unwrap();
                    if cfg_w.password_hash != fresh.password_hash
                        || cfg_w.access_policy != fresh.access_policy
                    {
                        reconnect_tokens.lock().unwrap().clear();
                    }
                    *cfg_w = fresh.clone();
                }
                let next_relays = RelaySettings::load().map(|settings| settings.host_addresses(&fresh.relay))
                    .unwrap_or_else(|_| desired_relays.clone());
                let list_changed = next_relays != desired_relays;
                if list_changed {
                    ranked_relays.retain(|address| next_relays.contains(address));
                    for address in &next_relays {
                        if !ranked_relays.contains(address) {
                            ranked_relays.push(address.clone());
                        }
                    }
                    desired_relays = next_relays;
                }
                if identity_changed || list_changed {
                    pending_shim = None;
                    if identity_changed || !desired_relays.contains(&cur_relay) {
                        if let Some(shim) = shim_handle.take() {
                            shim.stop();
                        }
                        cur_relay.clear();
                        cur_id = fresh.device_id.clone();
                        cur_secret = fresh.host_secret.clone();
                    }
                    relay_collision = false;
                    last_relay_attempt = Instant::now() - Duration::from_secs(15);
                }
                if pending_shim.is_none() && !ranked_relays.is_empty() {
                    let failed = shim_handle.as_ref().is_some_and(|shim: &HostShimHandle| {
                        let status = shim.status();
                        !status.is_relay_online() || status.is_id_in_use()
                    });
                    if failed || (shim_handle.is_none() && last_relay_attempt.elapsed() >= Duration::from_secs(15)) {
                        let mut candidates = ranked_relays.clone();
                        if failed {
                            if let Some(shim) = shim_handle.take() {
                                shim.stop();
                            }
                            if let Some(index) = candidates.iter().position(|address| address == &cur_relay) {
                                let after_current = (index + 1) % candidates.len();
                                candidates.rotate_left(after_current);
                            }
                            cur_relay.clear();
                        }
                        pending_shim = Some(Box::pin(register_host_relay(fresh, candidates, false, qa)));
                    }
                }
            }
        }

        // Hardware-bound 8-digit Device ID is NEVER auto-regenerated on transient relay collisions.

        if last_status_write.elapsed() >= Duration::from_secs(2) {
            last_status_write = Instant::now();
            write_status(&cur_id, &cur_relay, relay_collision, &shim_handle, &lan_endpoint, &active);
        }

        tokio::select! {
            (ordered, selected, collision) = async {
                match &mut pending_shim {
                    Some(pending) => pending.await,
                    None => std::future::pending().await,
                }
            } => {
                pending_shim = None;
                last_relay_attempt = Instant::now();
                ranked_relays = ordered;
                relay_collision = collision;
                if let Some((address, shim)) = selected {
                    cur_relay = address;
                    shim_handle = Some(shim);
                }
                write_status(&cur_id, &cur_relay, relay_collision, &shim_handle, &lan_endpoint, &active);
            }
            Some(mut viewer) = auth_rx.recv() => {
                // Only kick previous active viewer AFTER new viewer passed authentication!
                if let Some(prev) = active.take() {
                    if !prev.join.is_finished() {
                        hlog!(
                            "authenticated viewer '{}' ({}) replacing active viewer '{}' ({})",
                            viewer.client_name,
                            viewer.peer_ip,
                            prev.viewer_info.client_name,
                            prev.viewer_info.peer_ip
                        );
                        prev.kick_and_wait(DisconnectReason::ReplacedByNewViewer).await;
                    } else {
                        let _ = prev.join.await;
                    }
                }

                let hc = shared_cfg.read().unwrap().clone();
                let mut preopened_vdd: Option<VddSession> = None;
                if hc.monitor_off == Some(true) {
                    let fps = hc.fps;
                    let enable_vdd = hc.enable_vdd;
                    let prep = tokio::task::spawn_blocking(move || -> Result<VddSession> {
                        if !enable_vdd || !win_desktop::can_safely_use_vdd() {
                            bail!("Display privacy requires MistVDD on the active console");
                        }
                        let vdd = VddSession::open()?;
                        vdd.apply_mode(1920, 1080, fps, Some(true))?;
                        Ok(vdd)
                    })
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result);
                    match prep {
                        Ok(vdd) => preopened_vdd = Some(vdd),
                        Err(error) => {
                            herr!("could not isolate physical displays: {error:#}");
                            if let Some(secret) = viewer.unlock_secret.as_mut() {
                                secret.zeroize();
                            }
                            send_denied_and_close(
                                &viewer.conn,
                                &mut viewer.auth_send,
                                "privacy_display_unavailable",
                                "Unable to isolate the physical displays with MistVDD".into(),
                                ERR_AUTH_FAILED,
                            )
                            .await;
                            continue;
                        }
                    }
                }

                // Approach 1 safe auto-unlock: ONLY when authorized via Home Password + full control + locked.
                if viewer.used_password && !viewer.view_only {
                    if let Some(mut secret) = viewer.unlock_secret.take() {
                        if !secret.is_empty() && win_unlock::is_workstation_locked() {
                            hlog!("host is locked -> engaging MistVDD dark screen & attempting auto-unlock");
                            let _ = host_config::write_auth_msg(&mut viewer.auth_send, &AuthEvent::Unlocking).await;
                            let had_physical_monitors = !list_monitors().is_empty();
                            if preopened_vdd.is_none()
                                && hc.enable_vdd
                                && vdd::is_installed()
                                && win_desktop::can_safely_use_vdd()
                            {
                                if let Ok(v) = VddSession::open() {
                                    let _ = v.apply_mode(1920, 1080, hc.fps, None);
                                    preopened_vdd = Some(v);
                                }
                            }
                            let tmp_gen = Arc::new(AtomicU64::new(0));
                            let inj = InputInjector::spawn(tmp_gen);
                            let unlock_res = tokio::task::spawn_blocking(move || {
                                let out = win_unlock::try_auto_unlock_blocking(&secret, &inj);
                                secret.zeroize();
                                out
                            })
                            .await
                            .unwrap_or(win_unlock::UnlockOutcome::StillLocked);
                            hlog!("auto-unlock result: {unlock_res:?}");
                            if hc.monitor_off == Some(false) && had_physical_monitors {
                                drop(preopened_vdd.take());
                            }
                        } else {
                            secret.zeroize();
                        }
                    }
                }

                let rtok = reconnect_tokens.lock().unwrap().issue(
                    viewer.view_only,
                    viewer.used_password,
                    viewer.client_name.clone(),
                );
                let host_name = host_config::local_device_name();
                let send_ok = host_config::write_auth_msg(
                    &mut viewer.auth_send,
                    &AuthEvent::Approved {
                        view_only: viewer.view_only,
                        host_name,
                        reconnect_token: Some(rtok),
                    },
                )
                .await
                .is_ok();
                let _ = viewer.auth_send.finish();
                if !send_ok {
                    continue;
                }

                let session_cfg = HostCfg {
                    w: 1920,
                    h: 1080,
                    kbps: hc.bitrate_kbps,
                    fps: hc.fps,
                    secs: 0,
                    keyint_secs: 0,
                    force_synthetic: false,
                    force_sw: false,
                    enable_444: hc.enable_444,
                    view_only: viewer.view_only,
                    enable_clip: true,
                    enable_cursor: true,
                    no_vdd: !hc.enable_vdd,
                    lock_on_disconnect: hc.lock_on_disconnect,
                    block_local_input: hc.block_local_input,
                    monitor_off: hc.monitor_off,
                    local_takeover: true,
                    kick_existing: true,
                };

                let viewer_info = ActiveViewerInfo {
                    peer_ip: viewer.peer_ip.to_string(),
                    client_name: viewer.client_name.clone(),
                    view_only: viewer.view_only,
                    connected_at_ms: host_config::epoch_ms(),
                };
                let cancel_reason = Arc::new(AtomicU8::new(DisconnectReason::Normal as u8));
                let cancel_notify = Arc::new(tokio::sync::Notify::new());
                let conn_clone = viewer.conn.clone();
                let cr_clone = cancel_reason.clone();
                let cn_clone = cancel_notify.clone();
                let svc_clone = svc_events.clone();
                let live_vo = Arc::new(AtomicBool::new(viewer.view_only));
                let vo_clone = live_vo.clone();
                let bar_info = Some((viewer_info.client_name.clone(), viewer_info.peer_ip.clone()));
                let join = tokio::spawn(async move {
                    if let Err(e) = handle_session(
                        conn_clone,
                        session_cfg,
                        cr_clone,
                        cn_clone,
                        svc_clone,
                        preopened_vdd,
                        bar_info,
                        vo_clone,
                    )
                    .await
                    {
                        herr!("session error: {e:#}");
                    }
                });

                active = Some(ActiveSessionHandle {
                    conn: viewer.conn,
                    cancel_reason,
                    cancel_notify,
                    join,
                    viewer_info,
                    live_view_only: live_vo,
                });
                write_status(&cur_id, &cur_relay, relay_collision, &shim_handle, &lan_endpoint, &active);
            }
            incoming = async {
                tokio::select! {
                    inc = ep.accept() => (inc, false),
                    inc = async {
                        match &lan_endpoint {
                            Some(lan) => lan.accept().await,
                            None => std::future::pending().await,
                        }
                    } => (inc, true),
                }
            } => {
                if let (Some(inc), direct) = incoming {
                    let sh_lookup = if direct {
                        if shared_cfg.read().unwrap().lan_private_only && !is_lan_ip(inc.remote_address().ip()) {
                            inc.refuse();
                            continue;
                        }
                        None
                    } else if let Some(shim) = shim_handle.clone() {
                        Some(shim)
                    } else {
                        inc.refuse();
                        continue;
                    };
                    let Ok(permit) = pending_auth_sem.clone().try_acquire_owned() else {
                        inc.refuse();
                        continue;
                    };
                    let cfg_auth = shared_cfg.clone();
                    let rl_auth = rate_limiter.clone();
                    let cs_sem = consent_sem.clone();
                    let rt_auth = reconnect_tokens.clone();
                    let tx_auth = auth_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        match inc.await {
                            Ok(conn) => {
                                if let Some(auth_viewer) =
                                    authenticate_incoming_v2(conn, sh_lookup, cfg_auth, rl_auth, cs_sem, rt_auth).await
                                {
                                    let _ = tx_auth.send(auth_viewer).await;
                                }
                            }
                            Err(e) => herr!("accept error: {e}"),
                        }
                    });
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }

    if let Some(act) = active.take() {
        act.kick_and_wait(DisconnectReason::ServiceStop).await;
    }
    drop(lan_discovery);
    if let Some(shim) = shim_handle {
        shim.stop();
    }
    let _ = host_config::save_host_status(&HostRuntimeStatus {
        device_id: cur_id,
        relay: cur_relay,
        relay_online: false,
        lan_listening: false,
        lan_addresses: Vec::new(),
        id_in_use: false,
        active_viewer: None,
        updated_at_ms: host_config::epoch_ms(),
        worker_pid: 0,
        vdd_installed: vdd::is_installed(),
        is_system_service: service_managed,
        host_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        uses_global_relays: true,
    });
    Ok(())
}

/// Entry point for unified MistRDP Host CLI subcommands:
/// `--mist-host-install`, `--mist-host-uninstall`, `--mist-host-start`, `--mist-host-stop`,
/// `--mist-host-service`, `--mist-host-worker`.
pub fn run_unified_host_cli(args: &[String]) -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = timeBeginPeriod(1);
    }
    let has = |k: &str| args.iter().any(|x| x == k);

    if has("--mist-host-install") {
        let fwd = win_service::extract_forwarded_args(args);
        win_service::install_unified_mistrdp_service(&fwd, !has("--no-start"))?;
        if vdd::probe_driver().needs_upgrade {
            if let Err(e) = vdd::install_bundled_driver() {
                herr!("bundled MistVDD upgrade during host install failed (non-fatal): {e:#}");
            }
        }
        return Ok(());
    }
    if has("--mist-host-uninstall") {
        return win_service::uninstall_service();
    }
    if has("--mist-host-start") {
        return win_service::start_service();
    }
    if has("--mist-host-stop") {
        return win_service::stop_service();
    }
    if has("--mist-host-service") {
        let fwd = win_service::extract_forwarded_args(args);
        return win_service::run_service_dispatcher_mode(fwd, true);
    }

    // `--mist-host-worker` (either service-managed or standalone): set COM security before any
    // COM/OLE/Media Foundation initialization in the host process.
    crate::clip::win_ole::init_host_com_security();
    let service_managed = has("--service-managed");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_v2_host_loop(service_managed))
}

/// Legacy standalone `mist_host.exe` CLI entry point (preserves Alpha 6 flags + supports `--v2`).
pub fn run_legacy_host_cli(args: Vec<String>) -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = timeBeginPeriod(1);
    }
    let has = |k: &str| args.iter().any(|x| x == k);

    if has("--v2") {
        return run_unified_host_cli(&args);
    }
    if has("--install-service") {
        let fwd = win_service::extract_forwarded_args(&args);
        return win_service::install_service(&fwd, has("--start-service"));
    }
    if has("--uninstall-service") {
        return win_service::uninstall_service();
    }
    if has("--service") {
        let fwd = win_service::extract_forwarded_args(&args);
        return win_service::run_service_dispatcher(fwd);
    }

    // Legacy standalone host: apply COM security before any COM/OLE/Media Foundation startup.
    crate::clip::win_ole::init_host_com_security();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_legacy_host_async(args))
}

async fn run_legacy_host_async(a: Vec<String>) -> Result<()> {
    let has = |k: &str| a.iter().any(|x| x == k);
    let get = |k: &str, d: &str| {
        a.iter()
            .position(|x| x == k)
            .and_then(|i| a.get(i + 1).cloned())
            .unwrap_or(d.into())
    };

    let w: u32 = get("--w", "1920").parse()?;
    let h: u32 = get("--h", "1080").parse()?;
    let kbps: u32 = get("--bitrate", "20000").parse()?;
    let fps: u32 = get("--fps", "120").parse()?;
    let keyint_secs: u64 = get("--keyint", "0").parse()?;
    let addr: SocketAddr = get("--listen", "0.0.0.0:7700").parse()?;
    let dial = get("--dial", "");
    let relay = get("--relay", "");
    let force_synthetic = has("--synthetic");
    let force_sw = has("--sw");
    let enable_444 = !has("--420") && std::env::var("MIST_420").is_err();
    let view_only = has("--view-only") || std::env::var("MIST_VIEW_ONLY").is_ok();
    let enable_clip = !has("--no-clip") && std::env::var("MIST_NO_CLIP").is_err();
    let enable_cursor = !has("--no-cursor") && std::env::var("MIST_NO_CURSOR").is_err();
    let no_vdd = has("--no-vdd") || std::env::var("MIST_NO_VDD").is_ok();
    let service_managed = has("--service-managed");
    let lock_on_disconnect = !has("--no-lock-on-disconnect")
        && !has("--no-lock")
        && std::env::var("MIST_NO_LOCK").is_err();
    let block_local_input = !has("--no-privacy")
        && !has("--no-block-local")
        && std::env::var("MIST_NO_PRIVACY").is_err();
    let local_takeover = !has("--no-local-takeover");
    let kick_existing = !has("--no-kick-existing");

    let stay = has("--stay") || service_managed || (!relay.is_empty() && !has("--seconds"));
    let secs: u64 = if has("--seconds") {
        get("--seconds", "20").parse()?
    } else if stay {
        0
    } else {
        20
    };

    let cfg = HostCfg {
        w,
        h,
        kbps,
        fps,
        secs,
        keyint_secs,
        force_synthetic,
        force_sw,
        enable_444,
        view_only,
        enable_clip,
        enable_cursor,
        no_vdd,
        lock_on_disconnect,
        block_local_input,
        monitor_off: None,
        local_takeover,
        kick_existing,
    };

    let svc_events = if service_managed {
        Some(Arc::new(WorkerControlEvents::open()))
    } else {
        None
    };

    if !relay.is_empty() {
        let ep = shim_server_endpoint()?;
        let qa = ep.local_addr()?;
        shim(resolve_relay(&relay).await?, b'H', Some(qa)).await?;
        hlog!("MistStream Host legacy v1 ready via relay {relay}");
        run_accept_loop_v1(ep, cfg, stay, svc_events).await?;
    } else if dial.is_empty() {
        let ep = server_endpoint(addr)?;
        hlog!("listening on {addr}, {w}x{h} {kbps}kbps {fps}fps");
        run_accept_loop_v1(ep, cfg, stay, svc_events).await?;
    } else {
        hlog!("dialing viewer at {dial}, {w}x{h} {kbps}kbps {fps}fps");
        let conn = client_endpoint()?.connect(dial.parse()?, "mist")?.await?;
        let cr = Arc::new(AtomicU8::new(DisconnectReason::Normal as u8));
        let cn = Arc::new(tokio::sync::Notify::new());
        handle_session(conn, cfg, cr, cn, svc_events, None, None, Arc::new(AtomicBool::new(false))).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_resolution_preserves_aspect_ratio_and_even_dimensions() {
        assert_eq!(fit_stream_size((1601, 1201), Some((1280, 720))), (958, 720));
        assert_eq!(fit_stream_size((1001, 801), Some((1920, 1080))), (1000, 800));
        assert_eq!(fit_stream_size((3840, 2160), Some((2560, 1440))), (2560, 1440));
        assert_eq!(software_size((3840, 2160), None), (1920, 1080));
        assert_eq!(software_size((3840, 2160), Some((3840, 2160))), (3840, 2160));
    }

    #[test]
    fn view_only_resolution_does_not_change_vdd_mode() {
        let display = SessionDisplayState::new(false, true);
        assert!(display.select_resolution(3, false));
        assert_eq!(display.vdd_resolution.load(Ordering::Acquire), 3);
        let generation = display.resize_gen.load(Ordering::Acquire);
        assert!(display.resize_window((1500, 1000)));
        assert!(display.select_resolution(1, true));
        assert_eq!(display.snapshot_meta(true).stream_resolution, Some(1));
        assert_eq!(display.vdd_resolution.load(Ordering::Acquire), 3);
        assert_eq!(display.resize_gen.load(Ordering::Acquire), generation);
        assert!(display.select_resolution(0, false));
        assert_eq!(*display.window_size.lock().unwrap(), Some((1500, 1000)));
        assert_eq!(display.resize_gen.load(Ordering::Acquire), generation + 1);
        assert!(!display.select_resolution(5, false));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "captures the current desktop, without sending input or changing display settings"]
    async fn stream_resolution_switches_without_reconnecting() {
        test_live_resolution_switch(true).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "captures the current desktop and uses the NVIDIA encoder when available"]
    async fn stream_resolution_switches_without_reconnecting_nvenc() {
        test_live_resolution_switch(false).await;
    }

    async fn test_live_resolution_switch(force_sw: bool) {
        async fn next_size(
            video: &mut quinn::RecvStream,
            decoder: &mut openh264::decoder::Decoder,
            matches: impl Fn((usize, usize)) -> bool,
        ) -> Result<(usize, usize)> {
            use openh264::formats::YUVSource;
            tokio::time::timeout(Duration::from_secs(12), async {
                loop {
                    let mut header = [0; 4];
                    video.read_exact(&mut header).await?;
                    let mut packet = vec![0; u32::from_le_bytes(header) as usize];
                    video.read_exact(&mut packet).await?;
                    let (_, _, _, key, data) = unpack(&packet);
                    if key {
                        if let Ok(Some(frame)) = decoder.decode(data) {
                            let size = frame.dimensions();
                            if matches(size) { return Ok(size); }
                        }
                    }
                }
            }).await?
        }

        let server = server_endpoint((std::net::Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = server.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            handle_session(conn, HostCfg {
                w: 1920, h: 1080, kbps: 8000, fps: 30, secs: 30, keyint_secs: 1,
                force_synthetic: false, force_sw, enable_444: false, view_only: true,
                enable_clip: false, enable_cursor: false, no_vdd: true,
                lock_on_disconnect: false, block_local_input: false, monitor_off: None,
                local_takeover: false, kick_existing: false,
            }, Arc::new(AtomicU8::new(0)), Arc::new(tokio::sync::Notify::new()),
                None, None, None, Arc::new(AtomicBool::new(true))).await
        });
        let client = client_endpoint_for(addr).unwrap();
        let conn = client.connect(addr, "mist").unwrap().await.unwrap();
        let outcome = async {
            let (mut start, mut ack) = conn.open_bi().await?;
            start.write_all(&[BI_START_VIDEO]).await?;
            start.finish()?;
            assert_eq!(ack.read_to_end(32).await?, VIDEO_ACK_ORDERED_POINTER);
            let (mut meta, mut video) = tokio::time::timeout(Duration::from_secs(8), async {
                let mut meta = None;
                let mut video = None;
                loop {
                    let mut stream = conn.accept_uni().await?;
                    let mut tag = [0];
                    stream.read_exact(&mut tag).await?;
                    match tag[0] {
                        UNI_SESSION_META => meta = Some(stream),
                        UNI_VIDEO => video = Some(stream),
                        _ => {}
                    }
                    if meta.is_some() && video.is_some() {
                        return Ok::<_, anyhow::Error>((meta.unwrap(), video.unwrap()));
                    }
                }
            }).await??;
            let initial: SessionMeta = host_config::read_auth_msg(&mut meta).await?;
            assert!(initial.view_only);
            assert_eq!(initial.stream_resolution, Some(0));
            let mut input = conn.open_uni().await?;
            input.write_all(&[UNI_INPUT]).await?;
            let mut decoder = openh264::decoder::Decoder::new()?;
            input.write_all(&pack_set_resolution(now_us(), 4)).await?;
            let before = next_size(&mut video, &mut decoder, |(_, h)| h > 720).await?;
            input.write_all(&pack_set_resolution(now_us(), 1)).await?;
            let smaller = next_size(&mut video, &mut decoder, |(w, h)| w <= 1280 && h <= 720).await?;
            input.write_all(&pack_resize_ev(now_us(), 1280, 960)).await?;
            input.write_all(&pack_set_resolution(now_us(), 4)).await?;
            let restored = next_size(&mut video, &mut decoder, |size| size == before).await?;
            println!("one view-only QUIC connection: {before:?} -> {smaller:?} -> {restored:?}");
            Ok::<_, anyhow::Error>(())
        }.await;
        conn.close(ERR_NORMAL_CLOSE.into(), b"test complete");
        tokio::time::timeout(Duration::from_secs(5), worker).await.unwrap().unwrap().unwrap();
        outcome.unwrap();
    }

    #[test]
    #[ignore = "requires NVIDIA to own the primary output and reads the current desktop through GDI"]
    fn gdi_encoder_recovers_from_nvenc_failure() {
        use openh264::formats::YUVSource;
        // Establish the ordinary GDI NVENC path, inject an encode error into the same fallback
        // handler used by capture, and prove the next encoder sends a decodable scaled IDR.
        let gdi = GdiCapture::new().unwrap();
        let bounds = Some((1280, 720));
        let config = (false, 8_000, 30, 2.0);
        let mut failures = FailedHardware::default();
        let mut nvenc = GdiEncoder::new(&gdi, bounds, config, false, &mut failures).unwrap();
        assert!(matches!(nvenc, GdiEncoder::Nvenc { .. }));
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        assert!(nvenc.encode(&gdi, 0, now_us(), true, 0, tx.clone().try_reserve_owned().unwrap()).unwrap());
        assert!(rx.blocking_recv().is_some());
        nvenc.hardware_failed(&mut failures, anyhow::anyhow!("injected runtime encoder failure")).unwrap();
        assert!(!failures.nvenc_blocked(), "one transient fault must not disable NVENC");
        for _ in 1..Strikes::LIMIT {
            nvenc.hardware_failed(&mut failures, anyhow::anyhow!("injected runtime encoder failure")).unwrap();
        }
        assert!(failures.nvenc_blocked());
        drop(nvenc);
        let mut recovery = GdiEncoder::new(&gdi, bounds, config, false, &mut failures).unwrap();
        assert!(matches!(recovery, GdiEncoder::Cpu(_)));
        assert!(recovery.encode(&gdi, 1, now_us(), true, 0, tx.try_reserve_owned().unwrap()).unwrap());
        let (_, packet) = rx.blocking_recv().unwrap();
        let (id, _, _, key, data) = unpack(&packet);
        assert_eq!(id, 1);
        assert!(key);
        let mut decoder = openh264::decoder::Decoder::new().unwrap();
        let decoded = decoder.decode(data).unwrap().unwrap();
        let size = fit_stream_size((gdi.width, gdi.height), bounds);
        assert_eq!(decoded.dimensions(), (size.0 as usize, size.1 as usize));
        println!("GDI NVENC -> OpenH264 after injected failure: decoded IDR {}x{}", size.0, size.1);
    }

    #[tokio::test]
    async fn host_registration_uses_the_next_relay_without_an_ack() {
        use tokio::net::UdpSocket;

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup_address = backup.local_addr().unwrap().to_string();
        let reply = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            let (length, source) = backup.recv_from(&mut buffer).await.unwrap();
            assert!(length >= 26);
            assert_eq!(&buffer[..2], b"rh");
            backup.send_to(b"QK", source).await.unwrap();
        });
        let candidates = vec![silent.local_addr().unwrap().to_string(), backup_address.clone()];
        let endpoint = shim_server_endpoint().unwrap();
        let (_, registered, collision) = tokio::time::timeout(
            Duration::from_secs(6),
            register_host_relay(HostConfig::new_default(), candidates, false, endpoint.local_addr().unwrap()),
        ).await.expect("relay backup must be registered");
        let (address, shim) = registered.expect("a relay acknowledged registration");
        assert_eq!(address, backup_address);
        assert!(!collision);
        shim.stop();
        reply.await.unwrap();
    }
    use std::net::Ipv4Addr;

    #[test]
    fn lan_source_allowlist() {
        for addr in [
            "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.0.1",
            "169.254.1.1", "100.64.0.1", "100.127.255.255", "127.0.0.1",
            "::1", "fc00::1", "fd00::1", "fe80::1", "::ffff:192.168.0.1",
        ] {
            assert!(is_lan_ip(addr.parse().unwrap()), "{addr}");
        }
        for addr in [
            "0.0.0.0", "172.15.0.1", "172.32.0.1", "100.63.255.255", "100.128.0.1",
            "203.0.113.1", "::", "2001:db8::1", "::ffff:203.0.113.1",
        ] {
            assert!(!is_lan_ip(addr.parse().unwrap()), "{addr}");
        }
    }

    #[tokio::test]
    async fn lan_direct_quic_auth_without_relay() {
        let listener = lan_server_endpoint(0).unwrap();
        let bind = listener.local_addr().unwrap();
        assert!(start_lan_listener(bind.port()).is_none(), "an occupied LAN port must be skipped");
        let mut config = HostConfig::new_default();
        config.access_policy = AccessPolicy::PasswordOnly;
        config.set_password("lan-test-password").unwrap();
        let config = Arc::new(RwLock::new(config));
        let limiter = Arc::new(Mutex::new(AuthRateLimiter::new()));

        let ipv4 = IpAddr::from([127, 0, 0, 1]);
        let wrong_peer = if bind.is_ipv6() { IpAddr::from(std::net::Ipv6Addr::LOCALHOST) } else { ipv4 };
        for (ip, password, expected_success) in [
            (ipv4, "lan-test-password", true),
            (wrong_peer, "incorrect-password", false),
        ] {
            let target = SocketAddr::new(ip, bind.port());
            let endpoint = client_endpoint_for(target).unwrap();
            let exchange = async {
                let server = async {
                    let incoming = listener.accept().await.unwrap();
                    assert!(is_lan_ip(incoming.remote_address().ip()));
                    let authorized = authenticate_incoming_v2(
                        incoming.await.unwrap(),
                        None,
                        config.clone(),
                        limiter.clone(),
                        Arc::new(tokio::sync::Semaphore::new(1)),
                        Arc::new(Mutex::new(ReconnectTokenStore::new())),
                    )
                    .await;
                    if expected_success {
                        let authorized = authorized.expect("LAN password must authorize the viewer");
                        assert_eq!(authorized.peer_ip, ip);
                        assert!(authorized.used_password);
                    } else {
                        assert!(authorized.is_none());
                    }
                };
                let client = async {
                    let conn = endpoint.connect(target, "mist").unwrap().await.unwrap();
                    let (mut send, mut recv) = conn.open_bi().await.unwrap();
                    send.write_all(&[BI_AUTH]).await.unwrap();
                    host_config::write_auth_msg(&mut send, &AuthRequest {
                        client_name: "LAN integration test".into(),
                        password: Some(password.into()),
                        unlock_secret: None,
                        reconnect_token: None,
                        interactive: false,
                    })
                    .await
                    .unwrap();
                    if expected_success {
                        // Keep the viewer connected until the host has completed authorization.
                        let _ = recv.read_chunk(1, true).await;
                    } else {
                        let event = host_config::read_auth_msg::<AuthEvent>(&mut recv).await.unwrap();
                        assert!(matches!(event, AuthEvent::Denied { ref code, .. } if code == "wrong_password"), "{event:?}");
                    }
                };
                tokio::join!(server, client);
            };
            tokio::time::timeout(Duration::from_secs(10), exchange).await.unwrap();
            eprintln!("{target}: {}", if expected_success { "password accepted" } else { "wrong_password denied" });
        }
    }

    #[test]
    fn dxgi_pointer_state_tracks_hardware_vs_software_cursor() {
        let disp = SessionDisplayState::new(true, true);
        // Starts false until DXGI confirms an active hardware cursor plane
        assert!(!disp.send_local_cursor.load(Ordering::Acquire));
        // Video-only frame (mouse_update_qpc == 0) must not flip state
        disp.update_dxgi_pointer(0, true);
        assert!(!disp.send_local_cursor.load(Ordering::Acquire));
        // Hardware cursor active -> forward local cursor
        disp.update_dxgi_pointer(100, true);
        assert!(disp.send_local_cursor.load(Ordering::Acquire));
        // Subsequent video-only frame while mouse is still must keep local cursor enabled
        disp.update_dxgi_pointer(0, false);
        assert!(disp.send_local_cursor.load(Ordering::Acquire));
        // Hardware cursor hidden / switched to software cursor baked into desktop -> hide local cursor
        disp.update_dxgi_pointer(200, false);
        assert!(!disp.send_local_cursor.load(Ordering::Acquire));
    }

    #[test]
    fn auth_precheck_enforces_all_three_policies_and_rate_limit() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let mut rl = AuthRateLimiter::new();
        let mut cfg = HostConfig::new_default();
        cfg.set_password("CorrectHorse123").unwrap();

        // 1. ConsentOrPassword
        cfg.access_policy = AccessPolicy::ConsentOrPassword;
        assert_eq!(
            evaluate_auth_precheck(&cfg, &mut rl, ip, None),
            AuthPrecheck::NeedsConsentPopup
        );
        assert_eq!(
            evaluate_auth_precheck(&cfg, &mut rl, ip, Some("CorrectHorse123")),
            AuthPrecheck::ApprovedByPassword
        );

        // 2. PasswordOnly -> rejects passwordless immediately
        cfg.access_policy = AccessPolicy::PasswordOnly;
        match evaluate_auth_precheck(&cfg, &mut rl, ip, None) {
            AuthPrecheck::Denied { code, .. } => assert_eq!(code, "policy_password_only"),
            other => panic!("expected policy_password_only, got {other:?}"),
        }

        // 3. ConsentOnly -> rejects password attempts
        cfg.access_policy = AccessPolicy::ConsentOnly;
        match evaluate_auth_precheck(&cfg, &mut rl, ip, Some("CorrectHorse123")) {
            AuthPrecheck::Denied { code, .. } => assert_eq!(code, "policy_consent_only"),
            other => panic!("expected policy_consent_only, got {other:?}"),
        }
        assert_eq!(
            evaluate_auth_precheck(&cfg, &mut rl, ip, None),
            AuthPrecheck::NeedsConsentPopup
        );

        // 4. 5 wrong passwords -> rate_limited lockout
        cfg.access_policy = AccessPolicy::PasswordOnly;
        for _ in 0..4 {
            match evaluate_auth_precheck(&cfg, &mut rl, ip, Some("bad")) {
                AuthPrecheck::Denied { code, .. } => assert_eq!(code, "wrong_password"),
                other => panic!("expected wrong_password, got {other:?}"),
            }
        }
        match evaluate_auth_precheck(&cfg, &mut rl, ip, Some("bad")) {
            AuthPrecheck::Denied { code, .. } => assert_eq!(code, "rate_limited"),
            other => panic!("expected rate_limited on 5th fail, got {other:?}"),
        }
        // Even correct password is blocked while locked out!
        match evaluate_auth_precheck(&cfg, &mut rl, ip, Some("CorrectHorse123")) {
            AuthPrecheck::Denied { code, .. } => assert_eq!(code, "rate_limited"),
            other => panic!("expected rate_limited during lockout, got {other:?}"),
        }
    }

    #[test]
    fn should_open_vdd_session_respects_monitor_off_and_headless() {
        assert!(!should_open_vdd_session(true, true, Some(true), 0));
        assert!(!should_open_vdd_session(false, false, Some(true), 0));
        assert!(!should_open_vdd_session(false, true, Some(false), 1));
        assert!(!should_open_vdd_session(false, true, Some(false), 2));
        assert!(should_open_vdd_session(false, true, Some(false), 0));
        assert!(should_open_vdd_session(false, true, Some(true), 1));
        assert!(should_open_vdd_session(false, true, None, 1));
    }

    #[test]
    fn hardware_encoder_strikes_expire() {
        let now = Instant::now();
        let mut strikes = Strikes::default();
        for _ in 0..Strikes::LIMIT {
            assert!(!strikes.blocked(now));
            strikes.record(now);
        }
        assert!(strikes.blocked(now));
        let later = now + Strikes::WINDOW;
        assert!(!strikes.blocked(later));
        strikes.record(later);
        assert_eq!(strikes.count, 1);
    }
}
