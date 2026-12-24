//! Zero-copy Windows Media Foundation D3D11 DXVA hardware H.264 decoder (zero external DLLs).
//!
//! Uses Microsoft's built-in `CMSH264DecoderMFT` configured with `CODECAPI_AVLowLatencyMode = 1`
//! and `IMFDXGIDeviceManager` so every H.264 frame decodes directly into a D3D11 `DXGI_FORMAT_NV12`
//! GPU texture in ~0.5-1.5 ms with zero CPU readback ??enabling 120fps+ 1440p True 4:4:4 streaming.
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::Once;
use windows::Win32::Graphics::Direct3D10::ID3D10Multithread;
use windows::Win32::Graphics::Direct3D11::{ID3D11Device, ID3D11Texture2D};
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx};
use windows::core::Interface;

static MF_INIT: Once = Once::new();
const MFSTARTUP_NOSOCKET_FLAG: u32 = 1;

fn ensure_mf_started() -> Result<()> {
    let mut init_err: Option<String> = None;
    MF_INIT.call_once(|| unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        if let Err(e) = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET_FLAG) {
            init_err = Some(format!("MFStartup failed: {e}"));
        }
    });
    if let Some(e) = init_err {
        bail!("{e}");
    }
    Ok(())
}

/// Enable D3D11 multithread protection (required when DXVA decoder threads share the renderer's D3D11 device).
pub fn enable_d3d11_multithread(device: &ID3D11Device) -> Result<()> {
    unsafe {
        let mt: ID3D10Multithread = device.cast().context("ID3D10Multithread cast")?;
        let _ = mt.SetMultithreadProtected(true);
    }
    Ok(())
}

/// Shared DXGI Device Manager that can be passed to multiple `MfH264Decoder` instances (main + aux).
#[derive(Clone)]
pub struct MfDeviceManager {
    mgr: IMFDXGIDeviceManager,
}

unsafe impl Send for MfDeviceManager {}
unsafe impl Sync for MfDeviceManager {}

impl MfDeviceManager {
    pub(crate) fn raw(&self) -> usize {
        self.mgr.as_raw() as usize
    }

    pub fn new(device: &ID3D11Device) -> Result<Self> {
        ensure_mf_started()?;
        enable_d3d11_multithread(device)?;
        unsafe {
            let mut token = 0u32;
            let mut mgr = None;
            MFCreateDXGIDeviceManager(&mut token, &mut mgr).context("MFCreateDXGIDeviceManager")?;
            let mgr = mgr.context("IMFDXGIDeviceManager null")?;
            mgr.ResetDevice(device, token).context("ResetDevice")?;
            Ok(Self { mgr })
        }
    }
}

/// A hardware-decoded NV12 frame living directly in GPU VRAM.
/// Keeping `_sample` alive pins the DXVA decoder surface until copied by `CopySubresourceRegion`.
pub struct MfGpuFrame {
    pub tex: ID3D11Texture2D,
    pub subresource: u32,
    pub width: u32,
    pub height: u32,
    _sample: IMFSample,
}

unsafe impl Send for MfGpuFrame {}

pub struct MfH264Decoder {
    mft: IMFTransform,
    _mgr: MfDeviceManager,
    width: u32,
    height: u32,
    pts_100ns: i64,
    provides_samples: bool,
    streaming_started: bool,
}

unsafe impl Send for MfH264Decoder {}

impl MfH264Decoder {
    pub fn new(mgr: MfDeviceManager) -> Result<Self> {
        ensure_mf_started()?;
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let mft: IMFTransform = CoCreateInstance(&CMSH264DecoderMFT, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance CMSH264DecoderMFT")?;

            let attrs = mft.GetAttributes().context("MFT GetAttributes")?;
            let d3d11_aware = attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0);
            if d3d11_aware == 0 {
                bail!("CMSH264DecoderMFT is not D3D11 aware on this system");
            }
            // Ultra-low-latency 0-frame-reordering mode + explicit H.264 DXVA acceleration.
            let _ = attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1);
            let _ = attrs.SetUINT32(&CODECAPI_AVDecVideoAcceleration_H264, 1);

            mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.mgr.as_raw() as usize)
                .context("MFT_MESSAGE_SET_D3D_MANAGER")?;

            // Input media type: Annex-B H.264 progressive video.
            let in_type = MFCreateMediaType().context("MFCreateMediaType input")?;
            in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
            in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
            in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
            mft.SetInputType(0, &in_type, 0).context("SetInputType H264")?;

            let mut dec = Self {
                mft,
                _mgr: mgr,
                width: 0,
                height: 0,
                pts_100ns: 0,
                provides_samples: true,
                streaming_started: false,
            };
            dec.select_nv12_output()?;
            dec.start_streaming()?;
            Ok(dec)
        }
    }

    fn start_streaming(&mut self) -> Result<()> {
        if !self.streaming_started {
            unsafe {
                let _ = self.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                let _ = self.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
            }
            self.streaming_started = true;
        }
        Ok(())
    }

    fn select_nv12_output(&mut self) -> Result<()> {
        unsafe {
            let mut idx = 0u32;
            let mut chosen: Option<IMFMediaType> = None;
            while let Ok(mt) = self.mft.GetOutputAvailableType(0, idx) {
                idx += 1;
                if let Ok(sub) = mt.GetGUID(&MF_MT_SUBTYPE) {
                    if sub == MFVideoFormat_NV12 {
                        chosen = Some(mt);
                        break;
                    }
                }
            }
            let out_mt = chosen.context("CMSH264DecoderMFT has no NV12 output type")?;
            self.mft.SetOutputType(0, &out_mt, 0).context("SetOutputType NV12")?;

            let cur_mt = self.mft.GetOutputCurrentType(0).unwrap_or(out_mt);
            self.update_visible_dims(&cur_mt);

            let info = self.mft.GetOutputStreamInfo(0)?;
            let mask = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
            self.provides_samples = (info.dwFlags & mask) != 0;
            Ok(())
        }
    }

    fn update_visible_dims(&mut self, mt: &IMFMediaType) {
        unsafe {
            let read_area = |key: &windows::core::GUID| -> Option<(u32, u32)> {
                let mut buf = [0u8; std::mem::size_of::<MFVideoArea>()];
                let mut got = 0u32;
                if mt.GetBlob(key, &mut buf, Some(&mut got)).is_ok()
                    && got as usize >= std::mem::size_of::<MFVideoArea>()
                {
                    let area = std::ptr::read_unaligned(buf.as_ptr() as *const MFVideoArea);
                    if area.Area.cx > 0 && area.Area.cy > 0 {
                        return Some((area.Area.cx as u32, area.Area.cy as u32));
                    }
                }
                None
            };
            if let Some((w, h)) = read_area(&MF_MT_MINIMUM_DISPLAY_APERTURE)
                .or_else(|| read_area(&MF_MT_GEOMETRIC_APERTURE))
            {
                self.width = w;
                self.height = h;
                return;
            }
            if let Ok(packed) = mt.GetUINT64(&MF_MT_FRAME_SIZE) {
                let w = (packed >> 32) as u32;
                let h = (packed & 0xFFFF_FFFF) as u32;
                if w > 0 && h > 0 {
                    self.width = w;
                    self.height = h;
                }
            }
        }
    }

    /// Feed one Annex-B H.264 access unit and immediately drain any decoded GPU NV12 frame.
    pub fn decode(&mut self, annex_b: &[u8]) -> Result<Option<MfGpuFrame>> {
        if annex_b.is_empty() {
            return Ok(None);
        }
        unsafe {
            let sample = MFCreateSample().context("MFCreateSample")?;
            let buf = MFCreateMemoryBuffer(annex_b.len() as u32).context("MFCreateMemoryBuffer")?;
            let mut ptr: *mut u8 = std::ptr::null_mut();
            buf.Lock(&mut ptr, None, None).context("IMFMediaBuffer::Lock")?;
            std::ptr::copy_nonoverlapping(annex_b.as_ptr(), ptr, annex_b.len());
            buf.Unlock()?;
            buf.SetCurrentLength(annex_b.len() as u32)?;
            sample.AddBuffer(&buf)?;
            sample.SetSampleTime(self.pts_100ns)?;
            sample.SetSampleDuration(83_333)?; // 120 fps nominal step
            self.pts_100ns += 83_333;

            // Submit input (if MFT refuses because an old output is still pending, drain once and retry).
            if let Err(e) = self.mft.ProcessInput(0, &sample, 0) {
                let _ = self.drain_latest();
                self.mft.ProcessInput(0, &sample, 0).with_context(|| format!("ProcessInput failed: {e}"))?;
            }

            self.drain_latest()
        }
    }

    unsafe fn drain_latest(&mut self) -> Result<Option<MfGpuFrame>> {
        let mut latest: Option<MfGpuFrame> = None;
        for _ in 0..8 {
            let pre_sample = if self.provides_samples {
                None
            } else {
                let info = unsafe { self.mft.GetOutputStreamInfo(0)? };
                let s = unsafe { MFCreateSample()? };
                let b = unsafe { MFCreateMemoryBuffer(info.cbSize.max(4096))? };
                unsafe { s.AddBuffer(&b)? };
                Some(s)
            };

            let mut out_buf = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(pre_sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            };
            let mut status = 0u32;
            let res = unsafe { self.mft.ProcessOutput(0, std::slice::from_mut(&mut out_buf), &mut status) };

            // Always reclaim COM pointers from ManuallyDrop so we never leak.
            let sample_opt = ManuallyDrop::into_inner(out_buf.pSample);
            let _events_opt = ManuallyDrop::into_inner(out_buf.pEvents);

            match res {
                Ok(()) => {
                    if let Some(sample) = sample_opt {
                        if let Ok(frame) = unsafe { self.extract_gpu_frame(sample) } {
                            latest = Some(frame);
                        }
                    }
                    // Continue loop to see if another sample is queued; NEED_MORE_INPUT exits cleanly.
                }
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    self.select_nv12_output()?;
                    continue;
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    break;
                }
                Err(e) => {
                    return Err(e.into());
                }
            }
        }
        Ok(latest)
    }

    unsafe fn extract_gpu_frame(&self, sample: IMFSample) -> Result<MfGpuFrame> {
        let buf = unsafe { sample.GetBufferByIndex(0).context("GetBufferByIndex(0)")? };
        let dxgi_buf: IMFDXGIBuffer = buf.cast().context("buffer is not IMFDXGIBuffer (DXVA inactive)")?;
        let mut raw: *mut c_void = std::ptr::null_mut();
        unsafe { dxgi_buf.GetResource(&ID3D11Texture2D::IID, &mut raw).context("IMFDXGIBuffer::GetResource")? };
        if raw.is_null() {
            bail!("IMFDXGIBuffer::GetResource returned null");
        }
        let tex = unsafe { ID3D11Texture2D::from_raw(raw) };
        let subresource = unsafe { dxgi_buf.GetSubresourceIndex().context("GetSubresourceIndex")? };

        let mut w = self.width;
        let mut h = self.height;
        if w == 0 || h == 0 {
            let mut desc = windows::Win32::Graphics::Direct3D11::D3D11_TEXTURE2D_DESC::default();
            unsafe { tex.GetDesc(&mut desc) };
            w = desc.Width;
            h = desc.Height;
        }
        Ok(MfGpuFrame {
            tex,
            subresource,
            width: w,
            height: h,
            _sample: sample,
        })
    }

    pub fn flush(&mut self) {
        unsafe {
            let _ = self.mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avc444::Avc444Splitter;
    use crate::capture::{create_bgra_texture, create_device};
    use crate::nvenc::{Codec, Encoder, Settings};
    use std::time::Instant;

    #[test]
    fn mf_dxva_120fps_benchmark_1080p_and_1440p() {
        let Ok((dev, ctx, name)) = create_device("NVIDIA") else {
            eprintln!("no NVIDIA GPU, skipping MF DXVA benchmark");
            return;
        };
        let mgr = MfDeviceManager::new(&dev).expect("MfDeviceManager::new");

        for (w, h, kbps, preset) in [
            (1920u32, 1080u32, 20000u32, 2u8),
            (1920u32, 1080u32, 20000u32, 4u8),
            (2560u32, 1440u32, 25000u32, 2u8),
            (2560u32, 1440u32, 25000u32, 4u8),
        ] {
            let in_tex = create_bgra_texture(&dev, w, h).unwrap();
            let in_srv = Avc444Splitter::create_src_srv(&dev, &in_tex).unwrap();
            let splitter = Avc444Splitter::new(&dev, w, h).unwrap();

            let mut st_main = Settings::low_latency_nv12(Codec::H264, w, h, kbps, 120);
            st_main.preset = preset;
            let mut st_aux = Settings::low_latency_nv12(Codec::H264, w, h, kbps / 2, 120);
            st_aux.preset = preset;

            let mut enc_main = Encoder::new(&dev, st_main).unwrap();
            let mut enc_aux = Encoder::new(&dev, st_aux).unwrap();
            let reg_main = enc_main.register_nv12(&splitter.main_nv12).unwrap();
            let reg_aux = enc_aux.register_nv12(&splitter.aux_nv12).unwrap();

            let mut dec_main = MfH264Decoder::new(mgr.clone()).expect("MfH264Decoder main");
            let mut dec_aux = MfH264Decoder::new(mgr.clone()).expect("MfH264Decoder aux");

            // Fill a realistic textured pattern
            let mut bgra = vec![0u8; (w * h * 4) as usize];
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let o = (y * w as usize + x) * 4;
                    bgra[o] = ((x * 3) & 255) as u8;
                    bgra[o + 1] = ((y * 5) & 255) as u8;
                    bgra[o + 2] = (((x ^ y) * 7) & 255) as u8;
                    bgra[o + 3] = 255;
                }
            }
            unsafe {
                ctx.UpdateSubresource(&in_tex, 0, None, bgra.as_ptr() as *const _, w * 4, 0);
            }

            let mut enc_us = Vec::new();
            let mut dec_us = Vec::new();
            let mut decoded_ok = 0u32;

            for i in 0u64..40 {
                let t0 = Instant::now();
                splitter.split(&ctx, &in_srv);
                let (bs_m, _) = enc_main.encode(&reg_main, i, i == 0).unwrap();
                let (bs_a, _) = enc_aux.encode(&reg_aux, i, i == 0).unwrap();
                let e_us = t0.elapsed().as_micros() as u64;

                let d0 = Instant::now();
                let fm = dec_main.decode(&bs_m).unwrap();
                let fa = dec_aux.decode(&bs_a).unwrap();
                let d_us = d0.elapsed().as_micros() as u64;

                if let (Some(fm), Some(fa)) = (fm, fa) {
                    assert_eq!((fm.width, fm.height), (w, h), "visible aperture mismatch");
                    assert_eq!((fa.width, fa.height), (w, h), "aux visible aperture mismatch");
                    decoded_ok += 1;
                }
                if i >= 5 {
                    enc_us.push(e_us);
                    dec_us.push(d_us);
                }
            }
            enc_us.sort_unstable();
            dec_us.sort_unstable();
            let ep50 = enc_us[enc_us.len() / 2];
            let dp50 = dec_us[dec_us.len() / 2];
            println!(
                "[MF DXVA BENCH] {name} {w}x{h} P{preset} AVC444: decoded={decoded_ok}/40, enc_p50={:.2} ms ({:.0} fps), dec_p50={:.2} ms ({:.0} fps)",
                ep50 as f64 / 1000.0,
                1_000_000.0 / ep50.max(1) as f64,
                dp50 as f64 / 1000.0,
                1_000_000.0 / dp50.max(1) as f64,
            );
            assert!(decoded_ok >= 39, "expected zero-delay decode for >=39/40 frames, got {decoded_ok}");
        }
    }
}
