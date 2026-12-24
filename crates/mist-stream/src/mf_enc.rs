//! Adapter-bound Intel Media Foundation H.264 encoder.
use anyhow::{Context, Result, ensure};
use std::mem::ManuallyDrop;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{E_NOTIMPL, VARIANT_TRUE};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_NV12;
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::System::Variant::{VARIANT, VT_BOOL, VT_UI4};
use windows::core::{GUID, Interface, Ref, implement};

use crate::mf_dec::MfDeviceManager;
use crate::video_processor::{VideoProcessor, render_target};

const INTEL_VENDOR: u32 = 0x8086;
const EVENT_TIMEOUT: Duration = Duration::from_millis(250);

struct ComApartment;

impl ComApartment {
    fn new() -> Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

struct ActivatedEncoder(IMFActivate);

impl Drop for ActivatedEncoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.ShutdownObject();
        }
    }
}

#[implement(IMFAsyncCallback)]
struct EventCallback {
    source: IMFMediaEventGenerator,
    ready: Sender<windows::core::Result<u32>>,
}

impl IMFAsyncCallback_Impl for EventCallback_Impl {
    fn GetParameters(&self, _flags: *mut u32, _queue: *mut u32) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn Invoke(&self, result: Ref<'_, IMFAsyncResult>) -> windows::core::Result<()> {
        // Media Foundation calls this on its work queue. EndGetEvent belongs on
        // that callback; only the event code or HRESULT crosses to the encoder.
        let event = unsafe {
            self.source.EndGetEvent(result.ok()?).and_then(|event| {
                event.GetStatus()?.ok()?;
                event.GetType()
            })
        };
        let _ = self.ready.send(event);
        Ok(())
    }
}

pub(crate) struct IntelEncoder {
    mft: IMFTransform,
    events: IMFMediaEventGenerator,
    callback: IMFAsyncCallback,
    ready: Receiver<windows::core::Result<u32>>,
    codec: ICodecAPI,
    processor: VideoProcessor,
    device: ID3D11Device,
    source_size: (u32, u32),
    size: (u32, u32),
    fps: u32,
    kbps: u32,
    input_id: u32,
    output_id: u32,
    input_requests: u32,
    frame_duration: i64,
    pts: i64,
    sps: Vec<u8>,
    pps: Vec<u8>,
    nal_length_bytes: Option<usize>,
    _manager: MfDeviceManager,
    _activation: ActivatedEncoder,
    _com: ComApartment,
}

pub(crate) fn is_intel(device: &ID3D11Device) -> Result<bool> {
    let device: IDXGIDevice = device.cast()?;
    Ok(unsafe { device.GetAdapter()?.GetDesc()?.VendorId == INTEL_VENDOR })
}

impl IntelEncoder {
    pub(crate) fn new(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        source_size: (u32, u32),
        size: (u32, u32),
        kbps: u32,
        fps: u32,
    ) -> Result<Self> {
        ensure!(fps > 0, "Intel encoder requires a nonzero frame rate");
        ensure!(
            size.0 >= 2 && size.1 >= 2 && size.0.is_multiple_of(2) && size.1.is_multiple_of(2),
            "Intel NV12 encoder requires even output dimensions"
        );
        let com = ComApartment::new().context("Intel encoder COM MTA")?;
        let manager = MfDeviceManager::new(device)?;
        let processor = VideoProcessor::new(device, ctx, source_size, size, DXGI_FORMAT_NV12, fps)?;
        unsafe {
            let dxgi: IDXGIDevice = device.cast()?;
            let desc = dxgi.GetAdapter()?.GetDesc()?;
            ensure!(
                desc.VendorId == INTEL_VENDOR,
                "the capture device is not an Intel adapter"
            );

            let mut attrs = None;
            MFCreateAttributes(&mut attrs, 1)?;
            let attrs = attrs.context("create MFT enumeration attributes")?;
            let luid = (u64::from(desc.AdapterLuid.HighPart as u32) << 32)
                | u64::from(desc.AdapterLuid.LowPart);
            attrs.SetBlob(&MFT_ENUM_ADAPTER_LUID, &luid.to_le_bytes())?;
            let output = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };
            let mut list = std::ptr::null_mut();
            let mut count = 0;
            MFTEnum2(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
                None,
                Some(&output),
                &attrs,
                &mut list,
                &mut count,
            )
            .context("MFTEnum2 Intel H.264")?;
            let entries = if list.is_null() {
                Vec::new()
            } else {
                let entries = (0..count as usize)
                    .filter_map(|i| std::ptr::read(list.add(i)))
                    .map(ActivatedEncoder)
                    .collect::<Vec<_>>();
                CoTaskMemFree(Some(list.cast()));
                entries
            };
            let mut last_error =
                anyhow::anyhow!("Intel adapter {luid:#x} has no hardware H.264 MFT");
            for activation in entries {
                let setup = (|| -> Result<_> {
                    let mft: IMFTransform = activation.0.ActivateObject()?;
                    let attrs = mft.GetAttributes()?;
                    ensure!(
                        attrs.GetUINT32(&MF_TRANSFORM_ASYNC)? != 0,
                        "hardware encoder is not asynchronous"
                    );
                    attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)?;
                    ensure!(
                        attrs.GetUINT32(&MF_SA_D3D11_AWARE)? != 0,
                        "hardware encoder has no D3D11 support"
                    );
                    mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.raw())?;
                    let events: IMFMediaEventGenerator = mft.cast()?;
                    let codec: ICodecAPI = mft.cast()?;
                    let mut inputs = [0];
                    let mut outputs = [0];
                    if let Err(e) = mft.GetStreamIDs(&mut inputs, &mut outputs) {
                        if e.code() != E_NOTIMPL {
                            return Err(e.into());
                        }
                    }
                    set_u32(
                        &codec,
                        &CODECAPI_AVEncCommonRateControlMode,
                        eAVEncCommonRateControlMode_CBR.0 as u32,
                    )
                    .context("Intel rate control mode")?;
                    set_low_latency(&codec).context("Intel low-latency mode")?;
                    // Baseline forbids B pictures. Some drivers expose the B-picture setting only for Main/High.
                    let _ = set_u32(&codec, &CODECAPI_AVEncMPVDefaultBPictureCount, 0);
                    let output_mt = video_type(MFVideoFormat_H264, size, fps)?;
                    output_mt.SetUINT32(&MF_MT_AVG_BITRATE, kbps.saturating_mul(1000))?;
                    output_mt.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)?;
                    mft.SetOutputType(outputs[0], &output_mt, 0)
                        .context("Intel H.264 output type")?;
                    let input_mt = video_type(MFVideoFormat_NV12, size, fps)?;
                    mft.SetInputType(inputs[0], &input_mt, 0)
                        .context("Intel NV12 input type")?;
                    set_u32(
                        &codec,
                        &CODECAPI_AVEncCommonMeanBitRate,
                        kbps.saturating_mul(1000),
                    )
                    .context("Intel initial bitrate")?;
                    mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
                    mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
                    Ok((mft, events, codec, inputs[0], outputs[0]))
                })();
                match setup {
                    Ok((mft, events, codec, input_id, output_id)) => {
                        let (send, ready) = mpsc::channel();
                        let callback = EventCallback {
                            source: events.clone(),
                            ready: send,
                        }
                        .into();
                        let mut encoder = Self {
                            mft,
                            events,
                            callback,
                            ready,
                            codec,
                            processor,
                            device: device.clone(),
                            source_size,
                            size,
                            fps,
                            kbps,
                            input_id,
                            output_id,
                            input_requests: 0,
                            frame_duration: 10_000_000 / i64::from(fps),
                            pts: 0,
                            sps: Vec::new(),
                            pps: Vec::new(),
                            nal_length_bytes: None,
                            _manager: manager,
                            _activation: activation,
                            _com: com,
                        };
                        encoder.read_sequence_header()?;
                        return Ok(encoder);
                    }
                    Err(e) => last_error = e,
                }
            }
            Err(last_error)
        }
    }

    /// Driver support for live codec properties varies. If the driver does not
    /// confirm the value, renegotiate the output type on a fresh MFT, retaining
    /// the same D3D device and stream. The next frame starts with an IDR.
    pub(crate) fn reconfigure_bitrate(
        &mut self,
        ctx: &ID3D11DeviceContext,
        kbps: u32,
    ) -> Result<bool> {
        if kbps == self.kbps {
            return Ok(false);
        }
        let target = kbps.saturating_mul(1000);
        let changed = set_u32(&self.codec, &CODECAPI_AVEncCommonMeanBitRate, target)
            .and_then(|_| self.reported_bitrate());
        if changed.is_ok_and(|value| value == Some(target)) {
            self.kbps = kbps;
            return Ok(false);
        }
        *self = Self::new(
            &self.device,
            ctx,
            self.source_size,
            self.size,
            kbps,
            self.fps,
        )
        .context("reconfigure Intel H.264 output bitrate")?;
        Ok(true)
    }

    fn reported_bitrate(&self) -> Result<Option<u32>> {
        unsafe {
            let mut value = self.codec.GetValue(&CODECAPI_AVEncCommonMeanBitRate)?;
            let raw = &*value.Anonymous.Anonymous;
            let bitrate = (raw.vt == VT_UI4).then(|| raw.Anonymous.ulVal);
            windows::Win32::System::Variant::VariantClear(&mut value)?;
            Ok(bitrate)
        }
    }

    pub(crate) fn encode(
        &mut self,
        bgra: &ID3D11Texture2D,
        force_key: bool,
    ) -> Result<(Vec<u8>, bool)> {
        let deadline = Instant::now() + EVENT_TIMEOUT;
        while self.input_requests == 0 {
            ensure!(
                self.next_event(deadline)? != METransformHaveOutput.0 as u32,
                "unexpected Intel MFT output before frame submission"
            );
        }
        let texture = render_target(&self.device, self.size, DXGI_FORMAT_NV12)?;
        self.processor.convert(bgra, &texture)?;
        unsafe {
            let buffer = MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, &texture, 0, false)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(self.pts)?;
            sample.SetSampleDuration(self.frame_duration)?;
            // The first sample of a fresh stream is already an IDR.
            if force_key && self.pts != 0 {
                set_u32(&self.codec, &CODECAPI_AVEncVideoForceKeyFrame, 1)
                    .context("Intel force keyframe")?;
            }
            self.mft
                .ProcessInput(self.input_id, &sample, 0)
                .context("Intel MFT ProcessInput")?;
        }
        self.input_requests -= 1;
        self.pts += self.frame_duration;
        let deadline = Instant::now() + EVENT_TIMEOUT;
        loop {
            if self.next_event(deadline)? == METransformHaveOutput.0 as u32 {
                if let Some(data) = self.take_output()? {
                    let (data, key) = self.normalize(data)?;
                    ensure!(
                        !force_key || key,
                        "Intel encoder did not return an IDR when requested"
                    );
                    return Ok((data, key));
                }
            }
        }
    }

    fn next_event(&mut self, deadline: Instant) -> Result<u32> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Intel hardware encoder event timed out"
        );
        unsafe { self.events.BeginGetEvent(&self.callback, None)? };
        let kind = self
            .ready
            .recv_timeout(remaining)
            .context("Intel hardware encoder event timed out")??;
        ensure!(
            kind != MEError.0 as u32,
            "Intel hardware encoder raised MEError"
        );
        if kind == METransformNeedInput.0 as u32 {
            self.input_requests += 1;
        }
        Ok(kind)
    }

    fn take_output(&mut self) -> Result<Option<Vec<u8>>> {
        unsafe {
            let info = self.mft.GetOutputStreamInfo(self.output_id)?;
            let provides = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
                | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
            let sample = if info.dwFlags & provides == 0 {
                let sample = MFCreateSample()?;
                let buf = MFCreateAlignedMemoryBuffer(
                    info.cbSize.max(1),
                    info.cbAlignment.saturating_sub(1),
                )?;
                sample.AddBuffer(&buf)?;
                Some(sample)
            } else {
                None
            };
            let mut output = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.output_id,
                pSample: ManuallyDrop::new(sample),
                ..Default::default()
            };
            let result = self
                .mft
                .ProcessOutput(0, std::slice::from_mut(&mut output), &mut 0);
            let sample = ManuallyDrop::into_inner(output.pSample);
            drop(ManuallyDrop::into_inner(output.pEvents));
            if let Err(e) = result {
                if e.code() == MF_E_TRANSFORM_STREAM_CHANGE {
                    let mt = self.mft.GetOutputAvailableType(self.output_id, 0)?;
                    self.mft.SetOutputType(self.output_id, &mt, 0)?;
                    self.read_sequence_header()?;
                    return Ok(None);
                }
                return Err(e).context("Intel MFT ProcessOutput");
            }
            let Some(sample) = sample else {
                return Ok(None);
            };
            let buffer = sample.ConvertToContiguousBuffer()?;
            let mut ptr = std::ptr::null_mut();
            let mut len = 0;
            buffer.Lock(&mut ptr, None, Some(&mut len))?;
            let data = if len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(ptr, len as usize).to_vec()
            };
            buffer.Unlock()?;
            Ok((!data.is_empty()).then_some(data))
        }
    }

    fn read_sequence_header(&mut self) -> Result<()> {
        unsafe {
            let mt = self.mft.GetOutputCurrentType(self.output_id)?;
            let Ok(len) = mt.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) else {
                return Ok(());
            };
            let mut bytes = vec![0; len as usize];
            mt.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut bytes, None)?;
            if bytes.first() == Some(&1) && bytes.len() >= 7 {
                self.nal_length_bytes = Some(usize::from(bytes[4] & 3) + 1);
                let mut rest = &bytes[6..];
                let sps_count = bytes[5] & 31;
                for _ in 0..sps_count {
                    self.remember_parameter_set(read_nal(&mut rest, 2)?);
                }
                let (&pps_count, remaining) =
                    rest.split_first().context("missing AVC PPS count")?;
                rest = remaining;
                for _ in 0..pps_count {
                    self.remember_parameter_set(read_nal(&mut rest, 2)?);
                }
            } else {
                for nal in annex_b_nals(&bytes) {
                    self.remember_parameter_set(nal);
                }
            }
        }
        Ok(())
    }

    fn remember_parameter_set(&mut self, nal: &[u8]) {
        match nal.first().map(|b| b & 31) {
            Some(7) => {
                self.sps.clear();
                self.sps.extend_from_slice(nal);
            }
            Some(8) => {
                self.pps.clear();
                self.pps.extend_from_slice(nal);
            }
            _ => {}
        }
    }

    fn normalize(&mut self, data: Vec<u8>) -> Result<(Vec<u8>, bool)> {
        let mut normalized = Vec::new();
        let mut is_idr = false;
        let mut has_sps = false;
        let mut has_pps = false;
        let length_bytes = self.nal_length_bytes;
        let mut push = |nal: &[u8]| {
            match nal[0] & 31 {
                5 => is_idr = true,
                7 => has_sps = true,
                8 => has_pps = true,
                _ => {}
            }
            self.remember_parameter_set(nal);
            append_nal(&mut normalized, nal);
        };
        if data.starts_with(&[0, 0, 0, 1])
            || (length_bytes.is_none() && data.starts_with(&[0, 0, 1]))
        {
            for nal in annex_b_nals(&data) {
                push(nal);
            }
        } else {
            let mut remaining = data.as_slice();
            while !remaining.is_empty() {
                push(read_nal(&mut remaining, length_bytes.unwrap_or(4))?);
            }
        }
        ensure!(
            !normalized.is_empty(),
            "Intel hardware encoder produced no H.264 NAL units"
        );
        if is_idr && !(has_sps && has_pps) {
            ensure!(
                !self.sps.is_empty() && !self.pps.is_empty(),
                "Intel IDR lacks SPS/PPS"
            );
            let mut with_headers = Vec::new();
            append_nal(&mut with_headers, &self.sps);
            append_nal(&mut with_headers, &self.pps);
            with_headers.extend_from_slice(&normalized);
            normalized = with_headers;
        }
        Ok((normalized, is_idr))
    }
}

impl Drop for IntelEncoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .mft
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, self.input_id as usize);
            let _ = self.mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            let _ = self.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
            let _ = self.mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
        }
    }
}

fn read_nal<'a>(rest: &mut &'a [u8], length_bytes: usize) -> Result<&'a [u8]> {
    ensure!(rest.len() >= length_bytes, "truncated AVC NAL length");
    let len = rest[..length_bytes]
        .iter()
        .fold(0usize, |len, b| (len << 8) | usize::from(*b));
    *rest = &rest[length_bytes..];
    ensure!(len > 0 && rest.len() >= len, "invalid AVC NAL length {len}");
    let (nal, tail) = rest.split_at(len);
    *rest = tail;
    Ok(nal)
}

fn annex_b_nals(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    openh264::nal_units(data).filter_map(|nal| {
        let body = nal
            .strip_prefix(&[0, 0, 0, 1])
            .or_else(|| nal.strip_prefix(&[0, 0, 1]))?;
        (!body.is_empty()).then_some(body)
    })
}

fn append_nal(data: &mut Vec<u8>, nal: &[u8]) {
    data.extend_from_slice(&[0, 0, 0, 1]);
    data.extend_from_slice(nal);
}

fn video_type(subtype: GUID, (width, height): (u32, u32), fps: u32) -> Result<IMFMediaType> {
    unsafe {
        let mt = MFCreateMediaType()?;
        mt.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        mt.SetGUID(&MF_MT_SUBTYPE, &subtype)?;
        mt.SetUINT64(
            &MF_MT_FRAME_SIZE,
            (u64::from(width) << 32) | u64::from(height),
        )?;
        mt.SetUINT64(&MF_MT_FRAME_RATE, (u64::from(fps) << 32) | 1)?;
        mt.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1u64 << 32) | 1)?;
        mt.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
        mt.SetUINT32(&MF_MT_VIDEO_PRIMARIES, MFVideoPrimaries_BT709.0 as u32)?;
        mt.SetUINT32(&MF_MT_YUV_MATRIX, MFVideoTransferMatrix_BT709.0 as u32)?;
        mt.SetUINT32(&MF_MT_TRANSFER_FUNCTION, MFVideoTransFunc_709.0 as u32)?;
        mt.SetUINT32(&MF_MT_VIDEO_NOMINAL_RANGE, MFNominalRange_0_255.0 as u32)?;
        Ok(mt)
    }
}

fn set_u32(codec: &ICodecAPI, property: &GUID, value: u32) -> Result<()> {
    let mut variant = VARIANT::default();
    let mut raw = unsafe { std::mem::ManuallyDrop::take(&mut variant.Anonymous.Anonymous) };
    raw.vt = VT_UI4;
    raw.Anonymous.ulVal = value;
    variant.Anonymous.Anonymous = ManuallyDrop::new(raw);
    unsafe { codec.SetValue(property, &variant)? };
    Ok(())
}

fn set_low_latency(codec: &ICodecAPI) -> Result<()> {
    let mut variant = VARIANT::default();
    let mut raw = unsafe { std::mem::ManuallyDrop::take(&mut variant.Anonymous.Anonymous) };
    raw.vt = VT_BOOL;
    raw.Anonymous.boolVal = VARIANT_TRUE;
    variant.Anonymous.Anonymous = ManuallyDrop::new(raw);
    unsafe { codec.SetValue(&CODECAPI_AVLowLatencyMode, &variant)? };
    Ok(())
}
