//! Minimal NVENC wrapper over a D3D11 device (no CUDA). Windows only.
use crate::nvenc_sys::guid::*;
use crate::nvenc_sys::nvEncodeAPI::*;
use crate::nvenc_sys::version::*;
use anyhow::{Result, anyhow, bail};
use std::ffi::{CStr, c_void};
use std::mem::MaybeUninit;

/// All-zero init for FFI structs (some bindgen enums have no 0 variant, which mem::zeroed rejects).
unsafe fn zero<T>() -> T { unsafe { MaybeUninit::<T>::zeroed().assume_init() } }
use std::ptr::null_mut;
use std::sync::Arc;
use std::time::Instant;
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{Interface, PCSTR, w};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
    Hevc,
}

impl Codec {
    fn guid(self) -> GUID {
        match self {
            Codec::H264 => NV_ENC_CODEC_H264_GUID,
            Codec::Hevc => NV_ENC_CODEC_HEVC_GUID,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub codec: Codec,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// NVENC preset 1 (fastest) .. 7 (best quality)
    pub preset: u8,
    pub intra_refresh: bool,
    /// VBV buffer in frames worth of bits (3.0 gives crisp text without latency bloat)
    pub vbv_frames: f32,
    /// When true, register and encode D3D11 DXGI_FORMAT_NV12 textures directly without RGB->YUV conversion.
    pub input_nv12: bool,
}

impl Settings {
    pub fn low_latency(codec: Codec, width: u32, height: u32) -> Self {
        Self {
            codec,
            width,
            height,
            fps: 60,
            bitrate_kbps: 15000,
            preset: 4,
            intra_refresh: false,
            vbv_frames: 3.0,
            input_nv12: false,
        }
    }

    pub fn low_latency_nv12(codec: Codec, width: u32, height: u32, bitrate_kbps: u32, fps: u32) -> Self {
        Self {
            codec,
            width,
            height,
            fps,
            bitrate_kbps,
            preset: 4,
            intra_refresh: false,
            vbv_frames: 3.0,
            input_nv12: true,
        }
    }
}

struct Api {
    list: NV_ENCODE_API_FUNCTION_LIST,
}

fn load_api() -> Result<Api> {
    unsafe {
        let h = LoadLibraryW(w!("nvEncodeAPI64.dll")).map_err(|e| anyhow!("load nvEncodeAPI64.dll: {e}"))?;
        let create = GetProcAddress(h, PCSTR(b"NvEncodeAPICreateInstance\0".as_ptr()))
            .ok_or_else(|| anyhow!("NvEncodeAPICreateInstance missing"))?;
        let create: unsafe extern "C" fn(*mut NV_ENCODE_API_FUNCTION_LIST) -> NVENCSTATUS = std::mem::transmute(create);
        let mut list: NV_ENCODE_API_FUNCTION_LIST = zero();
        list.version = NV_ENCODE_API_FUNCTION_LIST_VER;
        let st = create(&mut list);
        if st != NVENCSTATUS::NV_ENC_SUCCESS {
            bail!("NvEncodeAPICreateInstance failed: {st:?}");
        }
        Ok(Api { list })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Timing {
    pub submit_us: u64,
    pub lock_us: u64,
}

pub struct Registered {
    ptr: NV_ENC_REGISTERED_PTR,
    _tex: ID3D11Texture2D,
}

unsafe impl Send for Registered {}

macro_rules! call {
    ($self:expr, $f:ident, $($a:expr),*) => {{
        let f = $self.api.list.$f.ok_or_else(|| anyhow!(concat!(stringify!($f), " missing")))?;
        let st = unsafe { f($($a),*) };
        if st != NVENCSTATUS::NV_ENC_SUCCESS {
            let msg = unsafe {
                let p = ($self.api.list.nvEncGetLastErrorString.unwrap())($self.enc);
                if p.is_null() { String::new() } else { CStr::from_ptr(p).to_string_lossy().into_owned() }
            };
            bail!("{} failed: {:?} {}", stringify!($f), st, msg);
        }
    }};
}

/// Frames that may be inside NVENC at once: one being encoded while the next is prepared.
pub const IN_FLIGHT: usize = 2;

/// An open NVENC session, kept alive by the encoder and by every frame still being encoded.
struct Session {
    api: Api,
    enc: *mut c_void,
    outs: Vec<NV_ENC_OUTPUT_PTR>,
}

// NVENC allows one thread to submit frames while another waits for their bitstreams.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}

pub struct Encoder {
    session: Arc<Session>,
    mapped: [NV_ENC_INPUT_PTR; IN_FLIGHT],
    pub settings: Settings,
    frame_idx: u32,
}

unsafe impl Send for Encoder {}

/// A submitted frame. `collect` blocks until its bitstream is ready.
pub struct Pending {
    session: Arc<Session>,
    out: NV_ENC_OUTPUT_PTR,
}

unsafe impl Send for Pending {}

impl Pending {
    pub fn collect(self) -> Result<Vec<u8>> {
        let s = &*self.session;
        let mut lock: NV_ENC_LOCK_BITSTREAM = unsafe { zero() };
        lock.version = NV_ENC_LOCK_BITSTREAM_VER;
        lock.outputBitstream = self.out;
        call!(s, nvEncLockBitstream, s.enc, &mut lock);
        let data = unsafe { std::slice::from_raw_parts(lock.bitstreamBufferPtr as *const u8, lock.bitstreamSizeInBytes as usize) }.to_vec();
        call!(s, nvEncUnlockBitstream, s.enc, self.out);
        Ok(data)
    }
}

/// What the GPU's NVENC can do (for the M0 report).
#[derive(Debug, Default)]
pub struct Caps {
    pub h264: bool,
    pub hevc: bool,
    pub av1: bool,
    pub yuv444_h264: bool,
    pub yuv444_hevc: bool,
    pub intra_refresh_h264: bool,
    pub ref_invalidation_h264: bool,
    pub max_width_h264: i32,
    pub input_formats: Vec<String>,
}

impl Encoder {
    fn open(device: &ID3D11Device) -> Result<Session> {
        let api = load_api()?;
        let mut p: NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS = unsafe { zero() };
        p.version = NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER;
        p.deviceType = NV_ENC_DEVICE_TYPE::NV_ENC_DEVICE_TYPE_DIRECTX;
        p.device = device.as_raw();
        p.apiVersion = NVENCAPI_VERSION;
        let mut enc: *mut c_void = null_mut();
        let st = unsafe { (api.list.nvEncOpenEncodeSessionEx.unwrap())(&mut p, &mut enc) };
        if st != NVENCSTATUS::NV_ENC_SUCCESS {
            bail!("nvEncOpenEncodeSessionEx failed: {st:?}");
        }
        Ok(Session { api, enc, outs: Vec::new() })
    }

    pub fn query_caps(device: &ID3D11Device) -> Result<Caps> {
        let me = Self::open(device)?;
        let r = (|| -> Result<Caps> {
            let mut c = Caps::default();
            let mut n = 0u32;
            call!(me, nvEncGetEncodeGUIDCount, me.enc, &mut n);
            let mut g = vec![GUID::default(); n as usize];
            let mut got = 0u32;
            call!(me, nvEncGetEncodeGUIDs, me.enc, g.as_mut_ptr(), n, &mut got);
            for x in &g[..got as usize] {
                if *x == NV_ENC_CODEC_H264_GUID { c.h264 = true }
                if *x == NV_ENC_CODEC_HEVC_GUID { c.hevc = true }
                if *x == NV_ENC_CODEC_AV1_GUID { c.av1 = true }
            }
            let q = |me: &Session, guid: GUID, cap: NV_ENC_CAPS| -> Result<i32> {
                let mut p: NV_ENC_CAPS_PARAM = unsafe { zero() };
                p.version = NV_ENC_CAPS_PARAM_VER;
                p.capsToQuery = cap;
                let mut v = 0i32;
                call!(me, nvEncGetEncodeCaps, me.enc, guid, &mut p, &mut v);
                Ok(v)
            };
            if c.h264 {
                c.yuv444_h264 = q(&me, NV_ENC_CODEC_H264_GUID, NV_ENC_CAPS::NV_ENC_CAPS_SUPPORT_YUV444_ENCODE)? != 0;
                c.intra_refresh_h264 = q(&me, NV_ENC_CODEC_H264_GUID, NV_ENC_CAPS::NV_ENC_CAPS_SUPPORT_INTRA_REFRESH)? != 0;
                c.ref_invalidation_h264 = q(&me, NV_ENC_CODEC_H264_GUID, NV_ENC_CAPS::NV_ENC_CAPS_SUPPORT_REF_PIC_INVALIDATION)? != 0;
                c.max_width_h264 = q(&me, NV_ENC_CODEC_H264_GUID, NV_ENC_CAPS::NV_ENC_CAPS_WIDTH_MAX)?;
            }
            if c.hevc {
                c.yuv444_hevc = q(&me, NV_ENC_CODEC_HEVC_GUID, NV_ENC_CAPS::NV_ENC_CAPS_SUPPORT_YUV444_ENCODE)? != 0;
            }
            if c.h264 {
                let mut n = 0u32;
                call!(me, nvEncGetInputFormatCount, me.enc, NV_ENC_CODEC_H264_GUID, &mut n);
                let mut f = vec![NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_UNDEFINED; n as usize];
                let mut got = 0u32;
                call!(me, nvEncGetInputFormats, me.enc, NV_ENC_CODEC_H264_GUID, f.as_mut_ptr(), n, &mut got);
                c.input_formats = f[..got as usize].iter().map(|x| format!("{x:?}").replace("NV_ENC_BUFFER_FORMAT_", "")).collect();
            }
            Ok(c)
        })();
        r
    }

    fn build_init_config(session: &Session, s: &Settings) -> Result<(NV_ENC_CONFIG, NV_ENC_INITIALIZE_PARAMS)> {
        let codec = s.codec.guid();
        let preset = match s.preset {
            1 => NV_ENC_PRESET_P1_GUID,
            2 => NV_ENC_PRESET_P2_GUID,
            3 => NV_ENC_PRESET_P3_GUID,
            4 => NV_ENC_PRESET_P4_GUID,
            5 => NV_ENC_PRESET_P5_GUID,
            6 => NV_ENC_PRESET_P6_GUID,
            _ => NV_ENC_PRESET_P7_GUID,
        };
        let tuning = NV_ENC_TUNING_INFO::NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY;
        let mut pc: NV_ENC_PRESET_CONFIG = unsafe { zero() };
        pc.version = NV_ENC_PRESET_CONFIG_VER;
        pc.presetCfg.version = NV_ENC_CONFIG_VER;
        call!(session, nvEncGetEncodePresetConfigEx, session.enc, codec, preset, tuning, &mut pc);
        let mut cfg = pc.presetCfg;
        cfg.version = NV_ENC_CONFIG_VER;
        cfg.gopLength = NVENC_INFINITE_GOPLENGTH;
        cfg.frameIntervalP = 1; // no B-frames
        cfg.rcParams.rateControlMode = NV_ENC_PARAMS_RC_MODE::NV_ENC_PARAMS_RC_VBR;
        let avg_bps = s.bitrate_kbps.saturating_mul(1000);
        let max_bps = ((s.bitrate_kbps as u64).saturating_mul(1600)).min(u32::MAX as u64) as u32;
        cfg.rcParams.averageBitRate = avg_bps;
        cfg.rcParams.maxBitRate = max_bps;
        let vbv = ((max_bps as f32 / s.fps.max(1) as f32) * s.vbv_frames.max(0.5)) as u32;
        cfg.rcParams.vbvBufferSize = vbv.max(16_384);
        cfg.rcParams.vbvInitialDelay = vbv.max(16_384);
        cfg.rcParams.set_zeroReorderDelay(1);
        cfg.rcParams.lookaheadDepth = 0;
        cfg.rcParams.set_enableLookahead(0);
        cfg.rcParams.set_enableAQ(1);
        cfg.rcParams.set_aqStrength(8);
        unsafe {
            match s.codec {
                Codec::H264 => {
                    let c = &mut cfg.encodeCodecConfig.h264Config;
                    c.idrPeriod = NVENC_INFINITE_GOPLENGTH;
                    c.set_repeatSPSPPS(1);
                    c.maxNumRefFrames = 1;
                    c.h264VUIParameters.videoSignalTypePresentFlag = 1;
                    c.h264VUIParameters.videoFormat =
                        _NV_ENC_VUI_VIDEO_FORMAT::NV_ENC_VUI_VIDEO_FORMAT_UNSPECIFIED;
                    c.h264VUIParameters.videoFullRangeFlag = 1;
                    c.h264VUIParameters.colourDescriptionPresentFlag = 1;
                    c.h264VUIParameters.colourPrimaries =
                        _NV_ENC_VUI_COLOR_PRIMARIES::NV_ENC_VUI_COLOR_PRIMARIES_BT709;
                    c.h264VUIParameters.transferCharacteristics =
                        _NV_ENC_VUI_TRANSFER_CHARACTERISTIC::NV_ENC_VUI_TRANSFER_CHARACTERISTIC_BT709;
                    c.h264VUIParameters.colourMatrix =
                        _NV_ENC_VUI_MATRIX_COEFFS::NV_ENC_VUI_MATRIX_COEFFS_BT709;
                    if s.intra_refresh {
                        c.set_enableIntraRefresh(1);
                        c.intraRefreshPeriod = 120;
                        c.intraRefreshCnt = 30;
                    }
                }
                Codec::Hevc => {
                    let c = &mut cfg.encodeCodecConfig.hevcConfig;
                    c.idrPeriod = NVENC_INFINITE_GOPLENGTH;
                    c.set_repeatSPSPPS(1);
                    c.maxNumRefFramesInDPB = 1;
                    if s.intra_refresh {
                        c.set_enableIntraRefresh(1);
                        c.intraRefreshPeriod = 120;
                        c.intraRefreshCnt = 30;
                    }
                }
            }
        }
        let mut ip: NV_ENC_INITIALIZE_PARAMS = unsafe { zero() };
        ip.version = NV_ENC_INITIALIZE_PARAMS_VER;
        ip.encodeGUID = codec;
        ip.presetGUID = preset;
        ip.encodeWidth = s.width;
        ip.encodeHeight = s.height;
        ip.darWidth = s.width;
        ip.darHeight = s.height;
        ip.frameRateNum = s.fps.max(1);
        ip.frameRateDen = 1;
        ip.enableEncodeAsync = 0;
        ip.enablePTD = 1;
        ip.tuningInfo = tuning;
        ip.bufferFormat = if s.input_nv12 {
            NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_NV12
        } else {
            NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_ARGB
        };
        Ok((cfg, ip))
    }

    pub fn new(device: &ID3D11Device, s: Settings) -> Result<Self> {
        let mut session = Self::open(device)?;
        let (mut cfg, mut ip) = Self::build_init_config(&session, &s)?;
        ip.encodeConfig = &mut cfg;
        call!(session, nvEncInitializeEncoder, session.enc, &mut ip);

        for _ in 0..IN_FLIGHT {
            let mut bs: NV_ENC_CREATE_BITSTREAM_BUFFER = unsafe { zero() };
            bs.version = NV_ENC_CREATE_BITSTREAM_BUFFER_VER;
            call!(session, nvEncCreateBitstreamBuffer, session.enc, &mut bs);
            session.outs.push(bs.bitstreamBuffer);
        }
        Ok(Encoder { session: Arc::new(session), mapped: [null_mut(); IN_FLIGHT], settings: s, frame_idx: 0 })
    }

    /// Reconfigure bitrate / FPS / VBV in-place (< 1 ms) without tearing down NVENC or D3D11 resources.
    /// Every submitted frame must have been collected first.
    pub fn reconfigure(&mut self, bitrate_kbps: u32, fps: u32, vbv_frames: f32) -> Result<()> {
        let mut next = self.settings.clone();
        next.bitrate_kbps = bitrate_kbps.max(500);
        next.fps = fps.max(1);
        next.vbv_frames = vbv_frames.max(0.5);
        let (mut cfg, mut ip) = Self::build_init_config(&self.session, &next)?;
        ip.encodeConfig = &mut cfg;
        let mut rp: NV_ENC_RECONFIGURE_PARAMS = unsafe { zero() };
        rp.version = NV_ENC_RECONFIGURE_PARAMS_VER;
        rp.reInitEncodeParams = ip;
        rp.set_resetEncoder(1);
        rp.set_forceIDR(1);
        call!(self.session, nvEncReconfigureEncoder, self.session.enc, &mut rp);
        self.settings = next;
        Ok(())
    }

    pub fn register(&self, tex: &ID3D11Texture2D) -> Result<Registered> {
        let fmt = if self.settings.input_nv12 {
            NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_NV12
        } else {
            NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_ARGB
        };
        self.register_with_format(tex, fmt)
    }

    pub fn register_nv12(&self, tex: &ID3D11Texture2D) -> Result<Registered> {
        self.register_with_format(tex, NV_ENC_BUFFER_FORMAT::NV_ENC_BUFFER_FORMAT_NV12)
    }

    fn register_with_format(&self, tex: &ID3D11Texture2D, fmt: NV_ENC_BUFFER_FORMAT) -> Result<Registered> {
        let mut r: NV_ENC_REGISTER_RESOURCE = unsafe { zero() };
        r.version = NV_ENC_REGISTER_RESOURCE_VER;
        r.resourceType = NV_ENC_INPUT_RESOURCE_TYPE::NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX;
        r.width = self.settings.width;
        r.height = self.settings.height;
        r.pitch = 0;
        r.subResourceIndex = 0;
        r.resourceToRegister = tex.as_raw();
        r.bufferFormat = fmt;
        r.bufferUsage = NV_ENC_BUFFER_USAGE::NV_ENC_INPUT_IMAGE;
        call!(self.session, nvEncRegisterResource, self.session.enc, &mut r);
        Ok(Registered { ptr: r.registeredResource, _tex: tex.clone() })
    }

    /// Start encoding a registered texture without waiting for it. The texture and output slot
    /// are reused every `IN_FLIGHT` frames, so the caller must collect older frames first.
    pub fn submit(&mut self, reg: &Registered, ts: u64, force_idr: bool) -> Result<Pending> {
        let slot = self.frame_idx as usize % IN_FLIGHT;
        self.unmap(slot)?;
        let mut m: NV_ENC_MAP_INPUT_RESOURCE = unsafe { zero() };
        m.version = NV_ENC_MAP_INPUT_RESOURCE_VER;
        m.registeredResource = reg.ptr;
        call!(self.session, nvEncMapInputResource, self.session.enc, &mut m);
        self.mapped[slot] = m.mappedResource;
        let out = self.session.outs[slot];
        let mut p: NV_ENC_PIC_PARAMS = unsafe { zero() };
        p.version = NV_ENC_PIC_PARAMS_VER;
        p.inputWidth = self.settings.width;
        p.inputHeight = self.settings.height;
        p.inputPitch = 0;
        p.inputBuffer = m.mappedResource;
        p.outputBitstream = out;
        p.bufferFmt = m.mappedBufferFmt;
        p.pictureStruct = NV_ENC_PIC_STRUCT::NV_ENC_PIC_STRUCT_FRAME;
        p.inputTimeStamp = ts;
        p.frameIdx = self.frame_idx;
        self.frame_idx = self.frame_idx.wrapping_add(1);
        if force_idr {
            p.encodePicFlags = 0x2 | 0x4; // FORCEIDR | OUTPUT_SPSPPS
        }
        call!(self.session, nvEncEncodePicture, self.session.enc, &mut p);
        Ok(Pending { session: self.session.clone(), out })
    }

    fn unmap(&mut self, slot: usize) -> Result<()> {
        let mapped = std::mem::replace(&mut self.mapped[slot], null_mut());
        if !mapped.is_null() {
            call!(self.session, nvEncUnmapInputResource, self.session.enc, mapped);
        }
        Ok(())
    }

    /// Encode one registered texture; returns the bitstream bytes.
    pub fn encode(&mut self, reg: &Registered, ts: u64, force_idr: bool) -> Result<(Vec<u8>, Timing)> {
        let t0 = Instant::now();
        let pending = self.submit(reg, ts, force_idr)?;
        let t1 = Instant::now();
        let data = pending.collect()?;
        Ok((data, Timing { submit_us: (t1 - t0).as_micros() as u64, lock_us: t1.elapsed().as_micros() as u64 }))
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        for slot in 0..IN_FLIGHT {
            let _ = self.unmap(slot);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            for out in &self.outs {
                let _ = (self.api.list.nvEncDestroyBitstreamBuffer.unwrap())(self.enc, *out);
            }
            let _ = (self.api.list.nvEncDestroyEncoder.unwrap())(self.enc);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{create_bgra_texture, create_device};
    use openh264::decoder::Decoder;
    use openh264::formats::YUVSource;

    #[test]
    fn nvenc_color_matrix_probe() {
        let Ok((dev, ctx, _)) = create_device("NVIDIA") else { return };
        let (w, h) = (320u32, 160u32);
        let tex = create_bgra_texture(&dev, w, h).unwrap();
        let mut enc = Encoder::new(&dev, Settings::low_latency(Codec::H264, w, h)).unwrap();
        let reg = enc.register(&tex).unwrap();
        let mut dec = Decoder::new().unwrap();

        // 5 vertical stripes: Black, White, Red, Green, Blue (each 64px wide)
        let mut buf = vec![0u8; (w * h * 4) as usize];
        let colors: [(u8, u8, u8); 5] = [
            (0, 0, 0),       // Black
            (255, 255, 255), // White
            (0, 0, 255),     // Red (BGRA)
            (0, 255, 0),     // Green
            (255, 0, 0),     // Blue
        ];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let (b, g, r) = colors[(x / 64).min(4)];
                let o = (y * w as usize + x) * 4;
                buf[o] = b;
                buf[o + 1] = g;
                buf[o + 2] = r;
                buf[o + 3] = 255;
            }
        }
        unsafe {
            ctx.UpdateSubresource(&tex, 0, None, buf.as_ptr() as *const _, w * 4, 0);
        }
        let (bs, t) = enc.encode(&reg, 0, true).unwrap();
        let yuv = dec.decode(&bs).unwrap().expect("decoded yuv");
        let (ys, us, vs) = yuv.strides();
        let names = ["Black", "White", "Red", "Green", "Blue"];
        for (i, name) in names.iter().enumerate() {
            let x = i * 64 + 32;
            let y = 80;
            let yv = yuv.y()[y * ys + x];
            let uv = yuv.u()[(y / 2) * us + (x / 2)];
            let vv = yuv.v()[(y / 2) * vs + (x / 2)];
            println!("{name:5}: Y={yv:3} U={uv:3} V={vv:3} (enc={}us)", t.submit_us + t.lock_us);
        }
    }

    /// Two frames in flight, collected on another thread, must come back in order and intact.
    #[test]
    fn overlapping_frames_decode_in_order() {
        let Ok((dev, ctx, _)) = create_device("NVIDIA") else { return };
        crate::mf_dec::enable_d3d11_multithread(&dev).unwrap();
        let (w, h) = (320u32, 160u32);
        let mut enc = Encoder::new(&dev, Settings::low_latency(Codec::H264, w, h)).unwrap();
        let slots: Vec<_> = (0..IN_FLIGHT)
            .map(|_| {
                let tex = create_bgra_texture(&dev, w, h).unwrap();
                let reg = enc.register(&tex).unwrap();
                (tex, reg)
            })
            .collect();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Pending>(IN_FLIGHT);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut dec = Decoder::new().unwrap();
            let mut luma = Vec::new();
            for pending in rx {
                let bs = pending.collect().unwrap();
                let yuv = dec.decode(&bs).unwrap().expect("decoded yuv");
                luma.push(yuv.y()[80 * yuv.strides().0 + 160]);
                done_tx.send(()).unwrap();
            }
            luma
        });
        let gray = |n: usize| (20 + n * 7) as u8;
        for n in 0..30 {
            if n >= IN_FLIGHT {
                done_rx.recv().unwrap();
            }
            let (tex, reg) = &slots[n % IN_FLIGHT];
            let buf = vec![gray(n); (w * h * 4) as usize];
            unsafe { ctx.UpdateSubresource(tex, 0, None, buf.as_ptr().cast(), w * 4, 0) };
            tx.send(enc.submit(reg, n as u64, n == 0).unwrap()).unwrap();
        }
        drop(tx);
        for (n, y) in reader.join().unwrap().into_iter().enumerate() {
            assert!(y.abs_diff(gray(n)) <= 4, "frame {n}: luma {y}, expected {}", gray(n));
        }
    }

    #[test]
    fn nvenc_live_reconfigure_succeeds() {
        let Ok((dev, _ctx, _)) = create_device("NVIDIA") else { return };
        let (w, h) = (320u32, 160u32);
        let tex = create_bgra_texture(&dev, w, h).unwrap();
        let mut enc = Encoder::new(&dev, Settings::low_latency(Codec::H264, w, h)).unwrap();
        let reg = enc.register(&tex).unwrap();
        let (bs1, _) = enc.encode(&reg, 0, true).unwrap();
        assert!(!bs1.is_empty());

        let t0 = Instant::now();
        enc.reconfigure(3_000, 30, 1.25).unwrap();
        let reconf_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(enc.settings.bitrate_kbps, 3_000);
        assert_eq!(enc.settings.fps, 30);

        let (bs2, _) = enc.encode(&reg, 1, true).unwrap();
        assert!(!bs2.is_empty());
        println!("nvenc live reconfigure took {reconf_ms:.2} ms");
    }
}
