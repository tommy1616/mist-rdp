//! Low-latency Direct3D 11 GPU YUV420 / AVC444v2 -> RGB renderer for MistStream Windows viewer.
//! - Zero-copy Hardware DXVA path (`present_nv12_avc444` / `present_nv12_420`): takes GPU NV12
//!   textures directly from Windows Media Foundation (`IMFDXGIBuffer`), VRAM-copies via
//!   `CopySubresourceRegion`, reconstructs pixel-perfect BT.709 Full-Range 4:4:4 RGB via integer
//!   `Load()` (zero W/2 seam bleed, zero ClearType color fringing), and presents via Flip Model.
//! - Software fallback path (`present_avc444` / `present_yuv`): uploads I420 planes to R8_UNORM.
//! - DXGI Flip Model (FLIP_DISCARD) with SetMaximumFrameLatency(1) and ALLOW_TEARING (120fps+ ready).

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::c_void;
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP, D3D_FEATURE_LEVEL_11_0,
    D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST, D3D11_SRV_DIMENSION_TEXTURE2D, ID3DBlob,
};
use windows::Win32::Graphics::Direct3D10::ID3D10Multithread;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_FORMAT_R8_UNORM,
    DXGI_FORMAT_R8G8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    DXGI_FEATURE_PRESENT_ALLOW_TEARING, DXGI_MWA_NO_ALT_ENTER, DXGI_PRESENT,
    DXGI_PRESENT_ALLOW_TEARING, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1,
    DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING, DXGI_SWAP_EFFECT_FLIP_DISCARD,
    DXGI_USAGE_RENDER_TARGET_OUTPUT, IDXGIAdapter, IDXGIDevice1, IDXGIFactory2, IDXGIFactory5,
    IDXGISwapChain1,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{HRESULT, Interface, PCSTR, w};

const HLSL_SRC: &str = r#"
Texture2D<float> texY1 : register(t0);
Texture2D<float> texU1 : register(t1);
Texture2D<float> texV1 : register(t2);
Texture2D<float> texY2 : register(t3);
Texture2D<float> texU2 : register(t4);
Texture2D<float> texV2 : register(t5);

Texture2D<float2> texUV1 : register(t1);
Texture2D<float2> texUV2 : register(t4);

Texture2D<float4> texRGB : register(t0);
SamplerState samp0 : register(s0);

cbuffer Params : register(b0) {
    uint src_w;
    uint src_h;
    uint half_w;
    uint _pad;
};

struct VSOut {
    float4 pos : SV_Position;
    float2 uv  : TEXCOORD0;
};

VSOut VSMain(uint id : SV_VertexID) {
    VSOut o;
    float2 uv = float2((id << 1) & 2, id & 2);
    o.uv = uv;
    o.pos = float4(uv.x * 2.0 - 1.0, 1.0 - uv.y * 2.0, 0.0, 1.0);
    return o;
}

float4 yuv709_full_to_rgb(float y, float u, float v) {
    float r = y + 1.5748 * v;
    float g = y - 0.187324 * u - 0.468124 * v;
    float b = y + 1.8556 * u;
    return float4(saturate(float3(r, g, b)), 1.0);
}

float4 PS420(VSOut i) : SV_Target {
    float y = texY1.Sample(samp0, i.uv);
    float u = texU1.Sample(samp0, i.uv) - 0.5;
    float v = texV1.Sample(samp0, i.uv) - 0.5;
    return yuv709_full_to_rgb(y, u, v);
}

float4 PS420NV12(VSOut i) : SV_Target {
    uint2 p = uint2(i.pos.xy);
    float y = texY1.Load(int3(p, 0));
    float2 uv = texUV1.Load(int3(p >> 1, 0)) - 0.5;
    return yuv709_full_to_rgb(y, uv.x, uv.y);
}

float4 PSReconstruct444(VSOut i) : SV_Target {
    uint2 p = uint2(i.pos.xy);
    float y = texY1.Load(int3(p, 0));
    float u, v;
    if ((p.x & 1u) != 0u) {
        uint cx = p.x >> 1;
        u = texY2.Load(int3(cx, p.y, 0)) - 0.5;
        v = texY2.Load(int3(cx + half_w, p.y, 0)) - 0.5;
    } else if ((p.y & 1u) == 0u) {
        uint2 c = p >> 1;
        u = texU1.Load(int3(c, 0)) - 0.5;
        v = texV1.Load(int3(c, 0)) - 0.5;
    } else {
        uint2 c = p >> 1;
        u = texU2.Load(int3(c, 0)) - 0.5;
        v = texV2.Load(int3(c, 0)) - 0.5;
    }
    return yuv709_full_to_rgb(y, u, v);
}

float4 PSReconstruct444NV12(VSOut i) : SV_Target {
    uint2 p = uint2(i.pos.xy);
    float y = texY1.Load(int3(p, 0));
    float u, v;
    if ((p.x & 1u) != 0u) {
        uint cx = p.x >> 1;
        u = texY2.Load(int3(cx, p.y, 0)) - 0.5;
        v = texY2.Load(int3(cx + half_w, p.y, 0)) - 0.5;
    } else if ((p.y & 1u) == 0u) {
        float2 uv = texUV1.Load(int3(p >> 1, 0)) - 0.5;
        u = uv.x;
        v = uv.y;
    } else {
        float2 uv = texUV2.Load(int3(p >> 1, 0)) - 0.5;
        u = uv.x;
        v = uv.y;
    }
    return yuv709_full_to_rgb(y, u, v);
}

float4 PSBlit(VSOut i) : SV_Target {
    return texRGB.Sample(samp0, i.uv);
}
"#;

type D3DCompileFn = unsafe extern "system" fn(
    p_src_data: *const c_void,
    src_data_size: usize,
    p_source_name: PCSTR,
    p_defines: *const c_void,
    p_include: *const c_void,
    p_entrypoint: PCSTR,
    p_target: PCSTR,
    flags1: u32,
    flags2: u32,
    pp_code: *mut Option<ID3DBlob>,
    pp_error_msgs: *mut Option<ID3DBlob>,
) -> HRESULT;

fn compile_shader(entry: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    unsafe {
        let dll = LoadLibraryW(w!("d3dcompiler_47.dll"))
            .map_err(|e| anyhow!("load d3dcompiler_47.dll: {e}"))?;
        let proc = GetProcAddress(dll, PCSTR(b"D3DCompile\0".as_ptr()))
            .ok_or_else(|| anyhow!("D3DCompile symbol missing"))?;
        let d3d_compile: D3DCompileFn = std::mem::transmute(proc);
        let mut code: Option<ID3DBlob> = None;
        let mut errs: Option<ID3DBlob> = None;
        let hr = d3d_compile(
            HLSL_SRC.as_ptr() as *const c_void,
            HLSL_SRC.len(),
            PCSTR::null(),
            std::ptr::null(),
            std::ptr::null(),
            PCSTR(entry.as_ptr()),
            PCSTR(target.as_ptr()),
            1 << 15, // D3DCOMPILE_OPTIMIZATION_LEVEL3
            0,
            &mut code,
            &mut errs,
        );
        if hr.is_err() {
            let msg = errs
                .map(|b| {
                    std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize())
                        .to_vec()
                })
                .map(|v| String::from_utf8_lossy(&v).into_owned())
                .unwrap_or_default();
            bail!("D3DCompile failed ({hr:?}): {msg}");
        }
        let blob = code.context("D3DCompile returned null blob")?;
        let bytes = std::slice::from_raw_parts(
            blob.GetBufferPointer() as *const u8,
            blob.GetBufferSize(),
        )
        .to_vec();
        Ok(bytes)
    }
}

fn upload_plane(
    ctx: &ID3D11DeviceContext,
    tex: &ID3D11Texture2D,
    data: &[u8],
    w: usize,
    h: usize,
    stride: usize,
) -> Result<()> {
    unsafe {
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        ctx.Map(tex, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped))?;
        let dst_pitch = mapped.RowPitch as usize;
        let dst_base = mapped.pData as *mut u8;
        if dst_pitch == stride && stride == w {
            std::ptr::copy_nonoverlapping(data.as_ptr(), dst_base, w * h);
        } else {
            for row in 0..h {
                let src = data.as_ptr().add(row * stride);
                let dst = dst_base.add(row * dst_pitch);
                std::ptr::copy_nonoverlapping(src, dst, w);
            }
        }
        ctx.Unmap(tex, 0);
    }
    Ok(())
}

struct YuvSet {
    tex_y: ID3D11Texture2D,
    tex_u: ID3D11Texture2D,
    tex_v: ID3D11Texture2D,
    srv_y: ID3D11ShaderResourceView,
    srv_u: ID3D11ShaderResourceView,
    srv_v: ID3D11ShaderResourceView,
}

struct Nv12Set {
    tex: ID3D11Texture2D,
    srv_y: ID3D11ShaderResourceView,
    srv_uv: ID3D11ShaderResourceView,
}

struct FrameResources {
    w: u32,
    h: u32,
    main_cpu: Option<YuvSet>,
    aux_cpu: Option<YuvSet>,
    main_nv12: Option<Nv12Set>,
    aux_nv12: Option<Nv12Set>,
    rgb_rtv: ID3D11RenderTargetView,
    rgb_srv: ID3D11ShaderResourceView,
    cb: ID3D11Buffer,
    last_is_rgb: bool,
}

pub struct D3d11Renderer {
    device: ID3D11Device,
    ctx: ID3D11DeviceContext,
    swap: IDXGISwapChain1,
    rtv: Option<ID3D11RenderTargetView>,
    vs: ID3D11VertexShader,
    ps_420: ID3D11PixelShader,
    ps_420_nv12: ID3D11PixelShader,
    ps_444: ID3D11PixelShader,
    ps_444_nv12: ID3D11PixelShader,
    ps_blit: ID3D11PixelShader,
    samp_linear: ID3D11SamplerState,
    samp_point: ID3D11SamplerState,
    allow_tearing: bool,
    back_w: u32,
    back_h: u32,
    resize_preview: bool,
    present_enabled: bool,
    res: Option<FrameResources>,
}

impl D3d11Renderer {
    pub fn new(hwnd: HWND, width: u32, height: u32) -> Result<Self> {
        let width = width.max(2);
        let height = height.max(2);
        unsafe {
            let mut device = None;
            let mut ctx = None;
            let mut create = |driver| {
                D3D11CreateDevice(
                    None,
                    driver,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
                    Some(&[D3D_FEATURE_LEVEL_11_0]),
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut ctx),
                )
            };
            if create(D3D_DRIVER_TYPE_HARDWARE).is_err() {
                // Retry without VIDEO_SUPPORT if driver rejects it, then WARP.
                let mut create_novid = |driver| {
                    D3D11CreateDevice(
                        None,
                        driver,
                        HMODULE::default(),
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                        Some(&[D3D_FEATURE_LEVEL_11_0]),
                        D3D11_SDK_VERSION,
                        Some(&mut device),
                        None,
                        Some(&mut ctx),
                    )
                };
                if create_novid(D3D_DRIVER_TYPE_HARDWARE).is_err() {
                    create_novid(D3D_DRIVER_TYPE_WARP).context("D3D11CreateDevice hardware & WARP failed")?;
                }
            }
            let device = device.context("no d3d11 device")?;
            let ctx = ctx.context("no d3d11 ctx")?;
            if let Ok(mt) = device.cast::<ID3D10Multithread>() {
                let _ = mt.SetMultithreadProtected(true);
            }

            let dxgi_dev: IDXGIDevice1 = device.cast()?;
            let _ = dxgi_dev.SetMaximumFrameLatency(1);
            let adapter: IDXGIAdapter = dxgi_dev.GetAdapter()?;
            let factory: IDXGIFactory2 = adapter.GetParent()?;

            let mut allow_tearing = false;
            if let Ok(factory5) = factory.cast::<IDXGIFactory5>() {
                let mut val: u32 = 0;
                if factory5
                    .CheckFeatureSupport(
                        DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                        &mut val as *mut u32 as *mut c_void,
                        std::mem::size_of::<u32>() as u32,
                    )
                    .is_ok()
                {
                    allow_tearing = val != 0;
                }
            }

            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: width,
                Height: height,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                Stereo: false.into(),
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                Flags: if allow_tearing {
                    DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32
                } else {
                    0
                },
            };
            let swap = factory
                .CreateSwapChainForHwnd(&device, hwnd, &desc, None, None)
                .context("CreateSwapChainForHwnd")?;
            let _ = factory.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);

            let vs_bc = compile_shader(b"VSMain\0", b"vs_5_0\0")?;
            let ps420_bc = compile_shader(b"PS420\0", b"ps_5_0\0")?;
            let ps420nv12_bc = compile_shader(b"PS420NV12\0", b"ps_5_0\0")?;
            let ps444_bc = compile_shader(b"PSReconstruct444\0", b"ps_5_0\0")?;
            let ps444nv12_bc = compile_shader(b"PSReconstruct444NV12\0", b"ps_5_0\0")?;
            let psblit_bc = compile_shader(b"PSBlit\0", b"ps_5_0\0")?;

            let mut vs = None;
            device.CreateVertexShader(&vs_bc, None, Some(&mut vs))?;
            let mut ps_420 = None;
            device.CreatePixelShader(&ps420_bc, None, Some(&mut ps_420))?;
            let mut ps_420_nv12 = None;
            device.CreatePixelShader(&ps420nv12_bc, None, Some(&mut ps_420_nv12))?;
            let mut ps_444 = None;
            device.CreatePixelShader(&ps444_bc, None, Some(&mut ps_444))?;
            let mut ps_444_nv12 = None;
            device.CreatePixelShader(&ps444nv12_bc, None, Some(&mut ps_444_nv12))?;
            let mut ps_blit = None;
            device.CreatePixelShader(&psblit_bc, None, Some(&mut ps_blit))?;

            let mk_samp = |filter| -> Result<ID3D11SamplerState> {
                let samp_desc = D3D11_SAMPLER_DESC {
                    Filter: filter,
                    AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                    MaxLOD: f32::MAX,
                    ..Default::default()
                };
                let mut s = None;
                device.CreateSamplerState(&samp_desc, Some(&mut s))?;
                s.context("sampler")
            };
            let samp_linear = mk_samp(D3D11_FILTER_MIN_MAG_MIP_LINEAR)?;
            let samp_point = mk_samp(D3D11_FILTER_MIN_MAG_MIP_POINT)?;

            let mut renderer = Self {
                device,
                ctx,
                swap,
                rtv: None,
                vs: vs.context("vs")?,
                ps_420: ps_420.context("ps_420")?,
                ps_420_nv12: ps_420_nv12.context("ps_420_nv12")?,
                ps_444: ps_444.context("ps_444")?,
                ps_444_nv12: ps_444_nv12.context("ps_444_nv12")?,
                ps_blit: ps_blit.context("ps_blit")?,
                samp_linear,
                samp_point,
                allow_tearing,
                back_w: width,
                back_h: height,
                resize_preview: false,
                present_enabled: true,
                res: None,
            };
            renderer.create_rtv()?;
            Ok(renderer)
        }
    }

    pub fn device(&self) -> &ID3D11Device {
        &self.device
    }

    fn create_rtv(&mut self) -> Result<()> {
        unsafe {
            let back: ID3D11Texture2D = self.swap.GetBuffer(0)?;
            let mut rtv = None;
            self.device.CreateRenderTargetView(&back, None, Some(&mut rtv))?;
            self.rtv = rtv;
            Ok(())
        }
    }

    fn ensure_backbuffer(&mut self, cw: u32, ch: u32) -> Result<()> {
        let cw = cw.max(2);
        let ch = ch.max(2);
        if self.rtv.is_some()
            && (self.resize_preview || (cw == self.back_w && ch == self.back_h))
        {
            return Ok(());
        }
        unsafe {
            self.ctx.OMSetRenderTargets(None, None);
            self.rtv = None;
            let flags = if self.allow_tearing {
                DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32
            } else {
                0
            };
            self.swap.ResizeBuffers(
                2,
                cw,
                ch,
                DXGI_FORMAT_B8G8R8A8_UNORM,
                DXGI_SWAP_CHAIN_FLAG(flags as i32),
            )?;
            self.back_w = cw;
            self.back_h = ch;
            self.create_rtv()?;
        }
        Ok(())
    }

    fn create_r8_tex(&self, w: u32, h: u32) -> Result<(ID3D11Texture2D, ID3D11ShaderResourceView)> {
        unsafe {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: w.max(1),
                Height: h.max(1),
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_R8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
            };
            let mut tex = None;
            self.device.CreateTexture2D(&desc, None, Some(&mut tex))?;
            let tex = tex.context("r8 tex")?;
            let mut srv = None;
            self.device.CreateShaderResourceView(&tex, None, Some(&mut srv))?;
            let srv = srv.context("r8 srv")?;
            Ok((tex, srv))
        }
    }

    fn create_yuv_set(&self, w: u32, h: u32) -> Result<YuvSet> {
        let (tex_y, srv_y) = self.create_r8_tex(w, h)?;
        let (tex_u, srv_u) = self.create_r8_tex((w + 1) / 2, (h + 1) / 2)?;
        let (tex_v, srv_v) = self.create_r8_tex((w + 1) / 2, (h + 1) / 2)?;
        Ok(YuvSet { tex_y, tex_u, tex_v, srv_y, srv_u, srv_v })
    }

    fn create_nv12_set(&self, w: u32, h: u32) -> Result<Nv12Set> {
        let ew = (w & !1).max(2);
        let eh = (h & !1).max(2);
        unsafe {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: ew,
                Height: eh,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut tex = None;
            self.device.CreateTexture2D(&desc, None, Some(&mut tex))?;
            let tex = tex.context("nv12 tex")?;

            let srv_y_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
                Format: DXGI_FORMAT_R8_UNORM,
                ViewDimension: D3D11_SRV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_SRV { MostDetailedMip: 0, MipLevels: 1 },
                },
            };
            let mut srv_y = None;
            self.device.CreateShaderResourceView(&tex, Some(&srv_y_desc), Some(&mut srv_y))?;

            let srv_uv_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
                Format: DXGI_FORMAT_R8G8_UNORM,
                ViewDimension: D3D11_SRV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_SRV { MostDetailedMip: 0, MipLevels: 1 },
                },
            };
            let mut srv_uv = None;
            self.device.CreateShaderResourceView(&tex, Some(&srv_uv_desc), Some(&mut srv_uv))?;

            Ok(Nv12Set {
                tex,
                srv_y: srv_y.context("nv12 srv_y")?,
                srv_uv: srv_uv.context("nv12 srv_uv")?,
            })
        }
    }

    fn ensure_base_resources(&mut self, w: u32, h: u32) -> Result<()> {
        let reuse = self
            .res
            .as_ref()
            .map(|r| r.w == w && r.h == h)
            .unwrap_or(false);
        if reuse {
            return Ok(());
        }
        unsafe {
            let rgb_desc = D3D11_TEXTURE2D_DESC {
                Width: w.max(2),
                Height: h.max(2),
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut rgb_tex = None;
            self.device.CreateTexture2D(&rgb_desc, None, Some(&mut rgb_tex))?;
            let rgb_tex = rgb_tex.context("rgb_tex")?;
            let mut rgb_rtv = None;
            self.device.CreateRenderTargetView(&rgb_tex, None, Some(&mut rgb_rtv))?;
            let mut rgb_srv = None;
            self.device.CreateShaderResourceView(&rgb_tex, None, Some(&mut rgb_srv))?;

            let params: [u32; 4] = [w, h, w / 2, 0];
            let cb_desc = D3D11_BUFFER_DESC {
                ByteWidth: 16,
                Usage: D3D11_USAGE_IMMUTABLE,
                BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
                StructureByteStride: 0,
            };
            let init = D3D11_SUBRESOURCE_DATA {
                pSysMem: params.as_ptr() as *const c_void,
                SysMemPitch: 0,
                SysMemSlicePitch: 0,
            };
            let mut cb = None;
            self.device.CreateBuffer(&cb_desc, Some(&init), Some(&mut cb))?;

            self.res = Some(FrameResources {
                w,
                h,
                main_cpu: None,
                aux_cpu: None,
                main_nv12: None,
                aux_nv12: None,
                rgb_rtv: rgb_rtv.context("rgb_rtv")?,
                rgb_srv: rgb_srv.context("rgb_srv")?,
                cb: cb.context("cb")?,
                last_is_rgb: false,
            });
        }
        Ok(())
    }

    fn ensure_cpu_sets(&mut self, w: u32, h: u32, need_aux: bool) -> Result<()> {
        self.ensure_base_resources(w, h)?;
        if self.res.as_ref().unwrap().main_cpu.is_none() {
            let main = self.create_yuv_set(w, h)?;
            self.res.as_mut().unwrap().main_cpu = Some(main);
        }
        if need_aux && self.res.as_ref().unwrap().aux_cpu.is_none() {
            let aux = self.create_yuv_set(w, h)?;
            self.res.as_mut().unwrap().aux_cpu = Some(aux);
        }
        Ok(())
    }

    fn ensure_nv12_sets(&mut self, w: u32, h: u32, need_aux: bool) -> Result<()> {
        self.ensure_base_resources(w, h)?;
        if self.res.as_ref().unwrap().main_nv12.is_none() {
            let main = self.create_nv12_set(w, h)?;
            self.res.as_mut().unwrap().main_nv12 = Some(main);
        }
        if need_aux && self.res.as_ref().unwrap().aux_nv12.is_none() {
            let aux = self.create_nv12_set(w, h)?;
            self.res.as_mut().unwrap().aux_nv12 = Some(aux);
        }
        Ok(())
    }

    /// Zero-copy GPU path: present hardware-decoded NV12 AVC444v2 (main + aux GPU textures).
    #[allow(clippy::too_many_arguments)]
    pub fn present_nv12_avc444(
        &mut self,
        main_tex: &ID3D11Texture2D,
        main_sub: u32,
        aux_tex: &ID3D11Texture2D,
        aux_sub: u32,
        fw: u32,
        fh: u32,
        cw: u32,
        ch: u32,
        vx: f32,
        vy: f32,
        vw: f32,
        vh: f32,
    ) -> Result<()> {
        let ew = (fw & !1).max(2);
        let eh = (fh & !1).max(2);
        self.ensure_nv12_sets(ew, eh, true)?;
        let src_box = D3D11_BOX {
            left: 0,
            top: 0,
            front: 0,
            right: ew,
            bottom: eh,
            back: 1,
        };
        unsafe {
            let r = self.res.as_mut().unwrap();
            let main_nv12 = r.main_nv12.as_ref().unwrap();
            let aux_nv12 = r.aux_nv12.as_ref().unwrap();
            self.ctx.CopySubresourceRegion(&main_nv12.tex, 0, 0, 0, 0, main_tex, main_sub, Some(&src_box));
            self.ctx.CopySubresourceRegion(&aux_nv12.tex, 0, 0, 0, 0, aux_tex, aux_sub, Some(&src_box));
            r.last_is_rgb = true;
        }
        self.reconstruct_nv12_444_to_rgb();
        if !self.present_enabled {
            return Ok(());
        }
        self.ensure_backbuffer(cw, ch)?;
        self.draw_and_present(cw, ch, vx, vy, vw, vh)
    }

    /// Zero-copy GPU path: present hardware-decoded NV12 4:2:0 frame.
    #[allow(clippy::too_many_arguments)]
    pub fn present_nv12_420(
        &mut self,
        main_tex: &ID3D11Texture2D,
        main_sub: u32,
        fw: u32,
        fh: u32,
        cw: u32,
        ch: u32,
        vx: f32,
        vy: f32,
        vw: f32,
        vh: f32,
    ) -> Result<()> {
        let ew = (fw & !1).max(2);
        let eh = (fh & !1).max(2);
        self.ensure_nv12_sets(ew, eh, false)?;
        let src_box = D3D11_BOX {
            left: 0,
            top: 0,
            front: 0,
            right: ew,
            bottom: eh,
            back: 1,
        };
        unsafe {
            let r = self.res.as_mut().unwrap();
            let main_nv12 = r.main_nv12.as_ref().unwrap();
            self.ctx.CopySubresourceRegion(&main_nv12.tex, 0, 0, 0, 0, main_tex, main_sub, Some(&src_box));
            r.last_is_rgb = true;
        }
        self.reconstruct_nv12_420_to_rgb();
        if !self.present_enabled {
            return Ok(());
        }
        self.ensure_backbuffer(cw, ch)?;
        self.draw_and_present(cw, ch, vx, vy, vw, vh)
    }

    /// Software fallback: upload standard 4:2:0 YUV CPU planes and present immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn present_yuv(
        &mut self,
        y_plane: &[u8],
        u_plane: &[u8],
        v_plane: &[u8],
        fw: usize,
        fh: usize,
        ys: usize,
        us: usize,
        vs: usize,
        cw: u32,
        ch: u32,
        vx: f32,
        vy: f32,
        vw: f32,
        vh: f32,
    ) -> Result<()> {
        self.ensure_cpu_sets(fw as u32, fh as u32, false)?;
        {
            let ctx = &self.ctx;
            let r = self.res.as_mut().unwrap();
            let main = r.main_cpu.as_ref().unwrap();
            let cw2 = (fw + 1) / 2;
            let ch2 = (fh + 1) / 2;
            upload_plane(ctx, &main.tex_y, y_plane, fw, fh, ys)?;
            upload_plane(ctx, &main.tex_u, u_plane, cw2, ch2, us)?;
            upload_plane(ctx, &main.tex_v, v_plane, cw2, ch2, vs)?;
            r.last_is_rgb = false;
        }
        if !self.present_enabled {
            return Ok(());
        }
        self.ensure_backbuffer(cw, ch)?;
        self.draw_and_present(cw, ch, vx, vy, vw, vh)
    }

    /// Software fallback: upload AVC444v2 dual-stream CPU planes, reconstruct on GPU, and present.
    #[allow(clippy::too_many_arguments)]
    pub fn present_avc444(
        &mut self,
        my: &[u8],
        mu: &[u8],
        mv: &[u8],
        mys: usize,
        mus: usize,
        mvs: usize,
        ay: &[u8],
        au: &[u8],
        av: &[u8],
        ays: usize,
        aus: usize,
        avs: usize,
        fw: usize,
        fh: usize,
        cw: u32,
        ch: u32,
        vx: f32,
        vy: f32,
        vw: f32,
        vh: f32,
    ) -> Result<()> {
        self.ensure_cpu_sets(fw as u32, fh as u32, true)?;
        {
            let ctx = &self.ctx;
            let r = self.res.as_mut().unwrap();
            let main = r.main_cpu.as_ref().unwrap();
            let aux = r.aux_cpu.as_ref().unwrap();
            let cw2 = (fw + 1) / 2;
            let ch2 = (fh + 1) / 2;
            upload_plane(ctx, &main.tex_y, my, fw, fh, mys)?;
            upload_plane(ctx, &main.tex_u, mu, cw2, ch2, mus)?;
            upload_plane(ctx, &main.tex_v, mv, cw2, ch2, mvs)?;
            upload_plane(ctx, &aux.tex_y, ay, fw, fh, ays)?;
            upload_plane(ctx, &aux.tex_u, au, cw2, ch2, aus)?;
            upload_plane(ctx, &aux.tex_v, av, cw2, ch2, avs)?;
            r.last_is_rgb = true;
        }
        self.reconstruct_444_to_rgb();
        if !self.present_enabled {
            return Ok(());
        }
        self.ensure_backbuffer(cw, ch)?;
        self.draw_and_present(cw, ch, vx, vy, vw, vh)
    }

    fn reconstruct_nv12_444_to_rgb(&self) {
        let Some(ref r) = self.res else { return };
        let (Some(ref main), Some(ref aux)) = (r.main_nv12.as_ref(), r.aux_nv12.as_ref()) else { return };
        unsafe {
            let vp = D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: r.w as f32,
                Height: r.h as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            };
            self.ctx.RSSetViewports(Some(&[vp]));
            self.ctx.OMSetRenderTargets(Some(&[Some(r.rgb_rtv.clone())]), None);
            self.ctx.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            self.ctx.IASetInputLayout(None);
            self.ctx.VSSetShader(&self.vs, None);
            self.ctx.PSSetShader(&self.ps_444_nv12, None);
            let cbs = [Some(r.cb.clone())];
            self.ctx.PSSetConstantBuffers(0, Some(&cbs));
            // t0=Y1, t1=UV1, t2=unused, t3=Y2, t4=UV2
            let srvs = [
                Some(main.srv_y.clone()),
                Some(main.srv_uv.clone()),
                None,
                Some(aux.srv_y.clone()),
                Some(aux.srv_uv.clone()),
            ];
            self.ctx.PSSetShaderResources(0, Some(&srvs));
            self.ctx.Draw(3, 0);
            let nulls = [None, None, None, None, None];
            self.ctx.PSSetShaderResources(0, Some(&nulls));
            self.ctx.OMSetRenderTargets(None, None);
        }
    }

    fn reconstruct_nv12_420_to_rgb(&self) {
        let Some(ref r) = self.res else { return };
        let Some(ref main) = r.main_nv12 else { return };
        unsafe {
            let vp = D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: r.w as f32,
                Height: r.h as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            };
            self.ctx.RSSetViewports(Some(&[vp]));
            self.ctx.OMSetRenderTargets(Some(&[Some(r.rgb_rtv.clone())]), None);
            self.ctx.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            self.ctx.IASetInputLayout(None);
            self.ctx.VSSetShader(&self.vs, None);
            self.ctx.PSSetShader(&self.ps_420_nv12, None);
            let srvs = [Some(main.srv_y.clone()), Some(main.srv_uv.clone())];
            self.ctx.PSSetShaderResources(0, Some(&srvs));
            self.ctx.Draw(3, 0);
            let nulls = [None, None];
            self.ctx.PSSetShaderResources(0, Some(&nulls));
            self.ctx.OMSetRenderTargets(None, None);
        }
    }

    fn reconstruct_444_to_rgb(&self) {
        let Some(ref r) = self.res else { return };
        let (Some(ref main), Some(ref aux)) = (r.main_cpu.as_ref(), r.aux_cpu.as_ref()) else { return };
        unsafe {
            let vp = D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: r.w as f32,
                Height: r.h as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            };
            self.ctx.RSSetViewports(Some(&[vp]));
            self.ctx.OMSetRenderTargets(Some(&[Some(r.rgb_rtv.clone())]), None);
            self.ctx.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            self.ctx.IASetInputLayout(None);
            self.ctx.VSSetShader(&self.vs, None);
            self.ctx.PSSetShader(&self.ps_444, None);
            let cbs = [Some(r.cb.clone())];
            self.ctx.PSSetConstantBuffers(0, Some(&cbs));
            let srvs = [
                Some(main.srv_y.clone()),
                Some(main.srv_u.clone()),
                Some(main.srv_v.clone()),
                Some(aux.srv_y.clone()),
                Some(aux.srv_u.clone()),
                Some(aux.srv_v.clone()),
            ];
            self.ctx.PSSetShaderResources(0, Some(&srvs));
            self.ctx.Draw(3, 0);
            let nulls = [None, None, None, None, None, None];
            self.ctx.PSSetShaderResources(0, Some(&nulls));
            self.ctx.OMSetRenderTargets(None, None);
        }
    }

    /// Re-present the last uploaded frame (e.g. on WM_PAINT / window resize).
    pub fn redraw(&mut self, cw: u32, ch: u32, vx: f32, vy: f32, vw: f32, vh: f32) -> Result<()> {
        self.ensure_backbuffer(cw, ch)?;
        self.draw_and_present(cw, ch, vx, vy, vw, vh)
    }

    /// Keep the existing swap chain during drag-resize and let DWM scale it.
    pub fn set_resize_preview(&mut self, active: bool) {
        self.resize_preview = active;
    }

    pub fn backbuffer_size(&self) -> (u32, u32) {
        (self.back_w, self.back_h)
    }

    /// When false (window hidden/minimized), frames still upload & reconstruct to keep GPU
    /// textures fresh and release DXVA samples, while skipping swap chain resize/Present.
    pub fn set_present_enabled(&mut self, enabled: bool) {
        self.present_enabled = enabled;
    }

    pub fn has_frame(&self) -> bool {
        self.res.is_some()
    }

    fn draw_and_present(&self, cw: u32, ch: u32, vx: f32, vy: f32, vw: f32, vh: f32) -> Result<()> {
        unsafe {
            let Some(ref rtv) = self.rtv else { return Ok(()) };
            let clear = [0x12 as f32 / 255.0, 0x14 as f32 / 255.0, 0x17 as f32 / 255.0, 1.0];
            self.ctx.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None);
            self.ctx.ClearRenderTargetView(rtv, &clear);

            if let Some(ref r) = self.res {
                let sx = self.back_w as f32 / cw.max(2) as f32;
                let sy = self.back_h as f32 / ch.max(2) as f32;
                let vp = D3D11_VIEWPORT {
                    TopLeftX: vx * sx,
                    TopLeftY: vy * sy,
                    Width: (vw * sx).max(1.0),
                    Height: (vh * sy).max(1.0),
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                self.ctx.RSSetViewports(Some(&[vp]));
                self.ctx.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
                self.ctx.IASetInputLayout(None);
                self.ctx.VSSetShader(&self.vs, None);

                if r.last_is_rgb {
                    self.ctx.PSSetShader(&self.ps_blit, None);
                    let exact_1to1 =
                        (vp.Width.round() as u32 == r.w) && (vp.Height.round() as u32 == r.h);
                    let samp = if exact_1to1 { &self.samp_point } else { &self.samp_linear };
                    self.ctx.PSSetSamplers(0, Some(&[Some(samp.clone())]));
                    let srvs = [Some(r.rgb_srv.clone())];
                    self.ctx.PSSetShaderResources(0, Some(&srvs));
                    self.ctx.Draw(3, 0);
                    let nulls = [None];
                    self.ctx.PSSetShaderResources(0, Some(&nulls));
                } else if let Some(ref main) = r.main_cpu {
                    self.ctx.PSSetShader(&self.ps_420, None);
                    self.ctx.PSSetSamplers(0, Some(&[Some(self.samp_linear.clone())]));
                    let srvs = [
                        Some(main.srv_y.clone()),
                        Some(main.srv_u.clone()),
                        Some(main.srv_v.clone()),
                    ];
                    self.ctx.PSSetShaderResources(0, Some(&srvs));
                    self.ctx.Draw(3, 0);
                    let nulls = [None, None, None];
                    self.ctx.PSSetShaderResources(0, Some(&nulls));
                }
            }

            let flags = if self.allow_tearing {
                DXGI_PRESENT_ALLOW_TEARING
            } else {
                DXGI_PRESENT(0)
            };
            self.swap.Present(0, flags).ok()?;
        }
        Ok(())
    }
}
