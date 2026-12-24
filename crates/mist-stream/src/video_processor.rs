//! GPU-side scaling and color conversion for D3D11 capture textures.
use anyhow::{Context, Result, ensure};
use std::mem::ManuallyDrop;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::core::Interface;

pub(crate) struct VideoProcessor {
    video: ID3D11VideoDevice,
    ctx: ID3D11VideoContext1,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
}

impl VideoProcessor {
    pub(crate) fn new(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        src: (u32, u32),
        dst: (u32, u32),
        format: DXGI_FORMAT,
        fps: u32,
    ) -> Result<Self> {
        let rate = DXGI_RATIONAL {
            Numerator: fps,
            Denominator: 1,
        };
        let input_space = DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709;
        let output_space = if format == DXGI_FORMAT_NV12 {
            DXGI_COLOR_SPACE_YCBCR_FULL_G22_LEFT_P709
        } else {
            input_space
        };
        let rect = |(w, h): (u32, u32)| RECT {
            right: w as i32,
            bottom: h as i32,
            ..Default::default()
        };
        unsafe {
            let video: ID3D11VideoDevice = device.cast()?;
            let ctx: ID3D11VideoContext1 = ctx.cast()?;
            let enumerator =
                video.CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: rate,
                    InputWidth: src.0,
                    InputHeight: src.1,
                    OutputFrameRate: rate,
                    OutputWidth: dst.0,
                    OutputHeight: dst.1,
                    Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
                })?;
            let formats: ID3D11VideoProcessorEnumerator1 = enumerator.cast()?;
            ensure!(
                formats
                    .CheckVideoProcessorFormatConversion(
                        DXGI_FORMAT_B8G8R8A8_UNORM,
                        input_space,
                        format,
                        output_space,
                    )?
                    .as_bool(),
                "D3D11 video processor does not support BGRA to {format:?} ({output_space:?})"
            );
            let processor = video.CreateVideoProcessor(&enumerator, 0)?;
            ctx.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            ctx.VideoProcessorSetStreamFrameFormat(
                &processor,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );
            ctx.VideoProcessorSetStreamColorSpace1(&processor, 0, input_space);
            ctx.VideoProcessorSetOutputColorSpace1(&processor, output_space);
            ctx.VideoProcessorSetStreamSourceRect(&processor, 0, true, Some(&rect(src)));
            ctx.VideoProcessorSetStreamDestRect(&processor, 0, true, Some(&rect(dst)));
            ctx.VideoProcessorSetOutputTargetRect(&processor, true, Some(&rect(dst)));
            Ok(Self {
                video,
                ctx,
                enumerator,
                processor,
            })
        }
    }

    pub(crate) fn convert(&self, src: &ID3D11Texture2D, dst: &ID3D11Texture2D) -> Result<()> {
        unsafe {
            let mut input = None;
            self.video.CreateVideoProcessorInputView(
                src,
                &self.enumerator,
                &D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut input),
            )?;
            let mut output = None;
            self.video.CreateVideoProcessorOutputView(
                dst,
                &self.enumerator,
                &D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut output),
            )?;
            let output = output.context("missing D3D11 video processor output view")?;
            let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                pInputSurface: ManuallyDrop::new(input),
                ..Default::default()
            };
            let result = self.ctx.VideoProcessorBlt(
                &self.processor,
                &output,
                0,
                std::slice::from_ref(&stream),
            );
            ManuallyDrop::drop(&mut stream.pInputSurface);
            result.context("D3D11 VideoProcessorBlt")
        }
    }
}

pub(crate) fn render_target(
    device: &ID3D11Device,
    (width, height): (u32, u32),
    format: DXGI_FORMAT,
) -> Result<ID3D11Texture2D> {
    let mut texture = None;
    unsafe {
        device.CreateTexture2D(
            &D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
                ..Default::default()
            },
            None,
            Some(&mut texture),
        )?;
    }
    texture.context("missing D3D11 video processor render target")
}
