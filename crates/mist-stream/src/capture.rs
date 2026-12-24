//! DXGI Desktop Duplication capture, GDI BitBlt fallback (for RDP sessions), and synthetic source.
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use windows::core::Interface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleDC,
    CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, HBITMAP, HDC, HGDIOBJ,
    ROP_CODE, ReleaseDC, SRCCOPY, SelectObject,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

pub struct Capture {
    pub device: ID3D11Device,
    pub ctx: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    pub width: u32,
    pub height: u32,
    pub adapter_name: String,
    pub adapter_luid: (u32, i32),
    pub output_name: String,
    /// Virtual desktop coordinates `(left, top, right, bottom)` of the captured monitor.
    pub desktop_rect: (i32, i32, i32, i32),
}

pub struct Frame {
    pub tex: ID3D11Texture2D,
    pub present_qpc: i64,
    pub accumulated: u32,
    pub dirty_rects: u32,
    /// Non-zero when DXGI updated the separate hardware cursor plane in this frame.
    pub mouse_update_qpc: i64,
    /// Valid only when `mouse_update_qpc != 0`: `true` if Windows is rendering the pointer on
    /// the hardware cursor plane (NOT baked into `tex`); `false` if hidden or software-composited.
    pub hw_pointer_visible: bool,
}

fn wide(s: &[u16]) -> String {
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..n])
}

/// Create a default-usage BGRA32 D3D11 texture suitable for NVENC registration.
pub fn create_bgra_texture(device: &ID3D11Device, width: u32, height: u32) -> Result<ID3D11Texture2D> {
    unsafe {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut t = None;
        device.CreateTexture2D(&desc, None, Some(&mut t))?;
        t.context("texture")
    }
}

/// Create a CPU-readable staging BGRA32 D3D11 texture for cross-GPU frame transfer (e.g. iGPU -> dGPU NVENC).
pub fn create_staging_bgra_texture(
    device: &ID3D11Device,
    width: u32,
    height: u32,
) -> Result<ID3D11Texture2D> {
    unsafe {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut t = None;
        device.CreateTexture2D(&desc, None, Some(&mut t))?;
        t.context("staging bgra texture")
    }
}

pub struct NvidiaEncodeDevice {
    pub device: ID3D11Device,
    pub ctx: ID3D11DeviceContext,
    pub adapter_name: String,
    pub adapter_luid: (u32, i32),
}

/// Locate the highest-VRAM hardware NVIDIA GPU (VendorId 0x10DE) and create a D3D11 device on it
/// so NVENC can encode frames captured from another adapter (such as an iGPU on hybrid laptops).
pub fn create_nvidia_encode_device() -> Result<Option<NvidiaEncodeDevice>> {
    unsafe {
        let f: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut best: Option<(IDXGIAdapter1, String, (u32, i32), usize)> = None;
        let mut i = 0;
        while let Ok(a) = f.EnumAdapters1(i) {
            i += 1;
            let Ok(desc) = a.GetDesc1() else {
                continue;
            };
            if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
                continue;
            }
            if desc.VendorId != 0x10DE {
                continue;
            }
            let vram = desc.DedicatedVideoMemory;
            let luid = (desc.AdapterLuid.LowPart, desc.AdapterLuid.HighPart);
            let replace = best.as_ref().is_none_or(|(_, _, _, prev_vram)| vram > *prev_vram);
            if replace {
                best = Some((a, wide(&desc.Description), luid, vram));
            }
        }
        let Some((adapter, adapter_name, adapter_luid, _)) = best else {
            return Ok(None);
        };
        let mut device = None;
        let mut ctx = None;
        D3D11CreateDevice(
            &adapter,
            D3D_DRIVER_TYPE_UNKNOWN,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut ctx),
        )?;
        let device = device.context("no nvidia d3d11 device")?;
        let ctx = ctx.context("no nvidia d3d11 ctx")?;
        Ok(Some(NvidiaEncodeDevice {
            device,
            ctx,
            adapter_name,
            adapter_luid,
        }))
    }
}

pub(crate) fn rect_contains_origin(rect: (i32, i32, i32, i32)) -> bool {
    rect.0 <= 0 && rect.2 > 0 && rect.1 <= 0 && rect.3 > 0
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorInfo {
    pub index: u32,
    pub device_name: String,
    pub adapter_name: String,
    pub width: u32,
    pub height: u32,
    pub rect: (i32, i32, i32, i32),
}

/// Enumerate all active DXGI display outputs across adapters (primary `(0,0)` first, then left-to-right).
pub fn list_monitors() -> Vec<MonitorInfo> {
    let mut out = Vec::new();
    let Ok(f) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
        return out;
    };
    let mut seen = std::collections::HashSet::<String>::new();
    let mut i = 0;
    while let Ok(a) = unsafe { f.EnumAdapters1(i) } {
        i += 1;
        let adapter_name = unsafe { a.GetDesc1() }
            .map(|d| wide(&d.Description))
            .unwrap_or_default();
        let mut j = 0;
        while let Ok(output) = unsafe { a.EnumOutputs(j) } {
            j += 1;
            let Ok(odesc) = (unsafe { output.GetDesc() }) else {
                continue;
            };
            if !odesc.AttachedToDesktop.as_bool() {
                continue;
            }
            let dev_name = wide(&odesc.DeviceName);
            let key = dev_name.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }
            let r = odesc.DesktopCoordinates;
            let w = (r.right - r.left).max(0) as u32;
            let h = (r.bottom - r.top).max(0) as u32;
            if w == 0 || h == 0 {
                continue;
            }
            out.push(MonitorInfo {
                index: 0,
                device_name: dev_name,
                adapter_name: adapter_name.clone(),
                width: w,
                height: h,
                rect: (r.left, r.top, r.right, r.bottom),
            });
        }
    }
    out.sort_by_key(|m| {
        let is_primary = m.rect.0 == 0 && m.rect.1 == 0;
        (!is_primary, m.rect.0, m.rect.1)
    });
    for (idx, m) in out.iter_mut().enumerate() {
        m.index = idx as u32;
    }
    out
}

/// List adapters as (index, name, has_output).
pub fn list_adapters() -> Result<Vec<(u32, String, bool)>> {
    unsafe {
        let f: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut v = vec![];
        let mut i = 0;
        while let Ok(a) = f.EnumAdapters1(i) {
            let d = a.GetDesc1()?;
            v.push((i, wide(&d.Description), { let r = a.EnumOutputs(0); if let Err(e) = &r { eprintln!("enum outputs err: {e}"); } r.is_ok() }));
            i += 1;
        }
        Ok(v)
    }
}

impl Capture {
    /// `adapter_hint`: substring of adapter name (e.g. "NVIDIA"); None = first adapter that has an output.
    pub fn new(adapter_hint: Option<&str>) -> Result<Self> {
        Self::new_for_device(None, adapter_hint)
    }

    /// Capture a specific display device by GDI name (e.g. `\\.\DISPLAY2` from MistVDD),
    /// or fall back to the primary output on the first adapter matching `adapter_hint`.
    pub fn new_for_device(device_name: Option<&str>, adapter_hint: Option<&str>) -> Result<Self> {
        unsafe {
            let f: IDXGIFactory1 = CreateDXGIFactory1()?;
            let mut chosen: Option<(IDXGIAdapter1, String, (u32, i32), IDXGIOutput, String, (i32, i32, i32, i32))> = None;
            let mut fallback: Option<(IDXGIAdapter1, String, (u32, i32), IDXGIOutput, String, (i32, i32, i32, i32))> = None;

            let mut i = 0;
            'adapters: while let Ok(a) = f.EnumAdapters1(i) {
                i += 1;
                let adesc = a.GetDesc1()?;
                let adapter_name = wide(&adesc.Description);
                let adapter_luid = (adesc.AdapterLuid.LowPart, adesc.AdapterLuid.HighPart);
                if device_name.is_none()
                    && !adapter_hint.map_or(true, |h| adapter_name.to_lowercase().contains(&h.to_lowercase()))
                {
                    continue;
                }

                let mut j = 0;
                while let Ok(output) = a.EnumOutputs(j) {
                    j += 1;
                    let odesc = output.GetDesc()?;
                    if !odesc.AttachedToDesktop.as_bool() {
                        continue;
                    }
                    let out_name = wide(&odesc.DeviceName);
                    let r = odesc.DesktopCoordinates;
                    let rect = (r.left, r.top, r.right, r.bottom);

                    if let Some(want) = device_name {
                        if out_name.eq_ignore_ascii_case(want) {
                            chosen = Some((a, adapter_name, adapter_luid, output, out_name, rect));
                            break 'adapters;
                        }
                    } else if rect_contains_origin(rect) {
                        chosen = Some((a, adapter_name, adapter_luid, output, out_name, rect));
                        break 'adapters;
                    } else if fallback.is_none() {
                        fallback = Some((a.clone(), adapter_name.clone(), adapter_luid, output, out_name, rect));
                    }
                }
            }

            let (adapter, adapter_name, adapter_luid, output, output_name, desktop_rect) = match chosen.or(fallback) {
                Some(c) => c,
                None => {
                    if let Some(want) = device_name {
                        bail!("no DXGI output matched display device {want}");
                    }
                    bail!("no adapter with an output matched");
                }
            };

            let output1: IDXGIOutput1 = output.cast()?;
            let (device, ctx) = if adapter.GetDesc1()?.VendorId == 0x8086 {
                open_adapter(&adapter, D3D11_CREATE_DEVICE_VIDEO_SUPPORT)
                    .or_else(|_| open_adapter(&adapter, D3D11_CREATE_DEVICE_FLAG::default()))?
            } else {
                open_adapter(&adapter, D3D11_CREATE_DEVICE_FLAG::default())?
            };
            let dup = output1.DuplicateOutput(&device).context("DuplicateOutput")?;
            let desc = dup.GetDesc();
            if desc.ModeDesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
                bail!("unexpected desktop format {:?}", desc.ModeDesc.Format);
            }
            Ok(Self {
                device,
                ctx,
                dup,
                width: desc.ModeDesc.Width,
                height: desc.ModeDesc.Height,
                adapter_name,
                adapter_luid,
                output_name,
                desktop_rect,
            })
        }
    }

    /// Wait up to `timeout_ms` for a new desktop frame. Ok(None) on timeout.
    pub fn next_frame(&mut self, timeout_ms: u32) -> Result<Option<Frame>> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res = None;
            match self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut res) {
                Ok(()) => {}
                Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
                Err(e) => return Err(e.into()),
            }
            let tex: ID3D11Texture2D = res.context("no resource")?.cast()?;
            Ok(Some(Frame {
                tex,
                present_qpc: info.LastPresentTime,
                accumulated: info.AccumulatedFrames,
                dirty_rects: 0,
                mouse_update_qpc: info.LastMouseUpdateTime,
                hw_pointer_visible: info.PointerPosition.Visible.as_bool(),
            }))
        }
    }

    pub fn release_frame(&self) {
        unsafe {
            let _ = self.dup.ReleaseFrame();
        }
    }

    /// Texture suitable for NVENC input registration (BGRA/ARGB, render target).
    pub fn create_input_texture(&self) -> Result<ID3D11Texture2D> {
        create_bgra_texture(&self.device, self.width, self.height)
    }
}

/// GDI BitBlt desktop capture fallback (works in RDP sessions where DXGI DuplicateOutput is unavailable).
pub struct GdiCapture {
    pub width: u32,
    pub height: u32,
    pub desktop_rect: (i32, i32, i32, i32),
    mem_dc: HDC,
    hbmp: HBITMAP,
    old_obj: HGDIOBJ,
    bits: *const u8,
}

unsafe impl Send for GdiCapture {}

impl GdiCapture {
    pub fn new() -> Result<Self> {
        unsafe {
            let raw_w = GetSystemMetrics(SM_CXSCREEN);
            let raw_h = GetSystemMetrics(SM_CYSCREEN);
            if raw_w < 2 || raw_h < 2 {
                bail!("invalid screen metrics {}x{}", raw_w, raw_h);
            }
            let width = ((raw_w as u32) & !1).max(2);
            let height = ((raw_h as u32) & !1).max(2);

            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                bail!("GetDC(None) failed");
            }
            let mem_dc = CreateCompatibleDC(Some(screen_dc));
            if mem_dc.is_invalid() {
                ReleaseDC(None, screen_dc);
                bail!("CreateCompatibleDC failed");
            }

            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32), // top-down BGRA32
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bits: *mut c_void = std::ptr::null_mut();
            let hbmp = CreateDIBSection(Some(screen_dc), &bmi, DIB_RGB_COLORS, &mut bits, None, 0)
                .context("CreateDIBSection")?;
            ReleaseDC(None, screen_dc);
            if hbmp.is_invalid() || bits.is_null() {
                let _ = DeleteDC(mem_dc);
                bail!("CreateDIBSection returned null");
            }
            let old_obj = SelectObject(mem_dc, HGDIOBJ(hbmp.0));
            let mut cap = Self {
                width,
                height,
                desktop_rect: (0, 0, width as i32, height as i32),
                mem_dc,
                hbmp,
                old_obj,
                bits: bits as *const u8,
            };
            // Verify one live BitBlt succeeds before accepting GDI capture.
            cap.capture().context("initial GDI BitBlt probe failed")?;
            Ok(cap)
        }
    }

    pub fn capture(&mut self) -> Result<()> {
        unsafe {
            let screen_dc = GetDC(None);
            if screen_dc.is_invalid() {
                bail!("GetDC(None) failed");
            }
            let res = BitBlt(
                self.mem_dc,
                0,
                0,
                self.width as i32,
                self.height as i32,
                Some(screen_dc),
                0,
                0,
                ROP_CODE(SRCCOPY.0 | CAPTUREBLT.0),
            );
            ReleaseDC(None, screen_dc);
            res.context("BitBlt")?;
            Ok(())
        }
    }

    pub fn bgra_bytes(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.bits, (self.width * self.height * 4) as usize) }
    }

    pub fn upload_to_texture(&self, ctx: &ID3D11DeviceContext, tex: &ID3D11Texture2D) {
        unsafe {
            ctx.UpdateSubresource(tex, 0, None, self.bits as *const _, self.width * 4, 0);
        }
    }
}

impl Drop for GdiCapture {
    fn drop(&mut self) {
        unsafe {
            if !self.mem_dc.is_invalid() {
                if !self.old_obj.is_invalid() {
                    let _ = SelectObject(self.mem_dc, self.old_obj);
                }
                let _ = DeleteDC(self.mem_dc);
            }
            if !self.hbmp.is_invalid() {
                let _ = DeleteObject(HGDIOBJ(self.hbmp.0));
            }
        }
    }
}

/// The GDI fallback captures the primary monitor. Only use an Intel adapter if it owns that output.
pub(crate) fn create_intel_device_for_primary() -> Result<(ID3D11Device, ID3D11DeviceContext, (u32, i32))> {
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut i = 0;
        while let Ok(adapter) = factory.EnumAdapters1(i) {
            i += 1;
            let desc = adapter.GetDesc1()?;
            if desc.VendorId != 0x8086 { continue; }
            let mut output_index = 0;
            while let Ok(output) = adapter.EnumOutputs(output_index) {
                output_index += 1;
                let output_desc = output.GetDesc()?;
                let rect = output_desc.DesktopCoordinates;
                if output_desc.AttachedToDesktop.as_bool()
                    && rect.left == 0 && rect.top == 0 && rect.right > 0 && rect.bottom > 0
                {
                    let (device, ctx) = open_adapter(&adapter, D3D11_CREATE_DEVICE_VIDEO_SUPPORT)?;
                    return Ok((device, ctx, (desc.AdapterLuid.LowPart, desc.AdapterLuid.HighPart)));
                }
            }
        }
        bail!("no Intel adapter owns the GDI capture output")
    }
}

fn open_adapter(adapter: &IDXGIAdapter1, flags: D3D11_CREATE_DEVICE_FLAG) -> Result<(ID3D11Device, ID3D11DeviceContext)> {
    let mut device = None;
    let mut ctx = None;
    unsafe {
        D3D11CreateDevice(
            adapter, D3D_DRIVER_TYPE_UNKNOWN, HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | flags, Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION, Some(&mut device), None, Some(&mut ctx),
        )?;
    }
    Ok((device.context("no D3D11 device")?, ctx.context("no D3D11 device context")?))
}

/// Create a D3D11 device on an adapter whose name contains `hint` (no output needed).
pub fn create_device(hint: &str) -> Result<(ID3D11Device, ID3D11DeviceContext, String)> {
    unsafe {
        let f: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut i = 0;
        while let Ok(a) = f.EnumAdapters1(i) {
            i += 1;
            let desc = a.GetDesc1()?;
            let name = wide(&desc.Description);
            if !name.to_lowercase().contains(&hint.to_lowercase()) {
                continue;
            }
            let flags = if desc.VendorId == 0x8086 {
                D3D11_CREATE_DEVICE_VIDEO_SUPPORT
            } else {
                D3D11_CREATE_DEVICE_FLAG::default()
            };
            let (device, ctx) = open_adapter(&a, flags)?;
            return Ok((device, ctx, name));
        }
        bail!("no adapter matching {hint}")
    }
}

/// Synthetic desktop-like source: busy background plus scrolling text-like blocks.
pub struct Synthetic {
    pub device: ID3D11Device,
    pub ctx: ID3D11DeviceContext,
    pub tex: ID3D11Texture2D,
    pub width: u32,
    pub height: u32,
    buf: Vec<u8>,
    n: u32,
}

impl Synthetic {
    pub fn new(device: ID3D11Device, ctx: ID3D11DeviceContext, width: u32, height: u32) -> Result<Self> {
        let tex = create_bgra_texture(&device, width, height)?;
        let mut s = Self { device, ctx, tex, width, height, buf: vec![0; (width * height * 4) as usize], n: 0 };
        s.draw_base();
        Ok(s)
    }

    fn draw_base(&mut self) {
        let w = self.width as usize;
        for y in 0..self.height as usize {
            for x in 0..w {
                let o = (y * w + x) * 4;
                let g = ((x * 255 / w) as u8, (y * 255 / self.height as usize) as u8);
                self.buf[o] = 200;
                self.buf[o + 1] = g.1 / 2 + 100;
                self.buf[o + 2] = g.0 / 2 + 100;
                self.buf[o + 3] = 255;
            }
        }
    }

    /// Advance one frame: moving box region (about 1/6 of the screen) + text-like stripes; upload to GPU.
    pub fn step(&mut self) {
        let w = self.width as usize;
        let h = self.height as usize;
        self.n += 1;
        let n = self.n as usize;
        // moving 640x360 patch of pseudo-random video-like texture
        let bw = 640.min(w);
        let bh = 360.min(h);
        let bx = (n * 7) % (w - bw).max(1);
        let by = (n * 3) % (h - bh).max(1);
        let mut seed = (n as u32).wrapping_mul(2654435761);
        for y in 0..bh {
            for x in 0..bw {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let v = ((x + n * 2) ^ (y * 2)) as u8;
                let o = ((by + y) * w + bx + x) * 4;
                self.buf[o] = v;
                self.buf[o + 1] = v.wrapping_add((seed >> 24) as u8 & 0x1f);
                self.buf[o + 2] = v.wrapping_mul(3);
            }
        }
        // static "text" lines that scroll slowly
        let off = (n / 2) % 40;
        for line in 0..20usize {
            let y0 = 40 + line * 40 + off % 4;
            for x in 20..(w / 2).min(1200) {
                if (x / 5 + line) % 3 != 0 {
                    for dy in 0..14usize {
                        let o = ((y0 + dy).min(h - 1) * w + x) * 4;
                        self.buf[o] = 30;
                        self.buf[o + 1] = 30;
                        self.buf[o + 2] = 30;
                    }
                }
            }
        }
        unsafe {
            self.ctx.UpdateSubresource(&self.tex, 0, None, self.buf.as_ptr() as *const _, self.width * 4, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_contains_origin_matches_primary_only() {
        assert!(rect_contains_origin((0, 0, 1920, 1080)));
        assert!(rect_contains_origin((-100, -100, 1820, 980)));
        assert!(!rect_contains_origin((1920, 0, 3840, 1080)));
        assert!(!rect_contains_origin((-1920, 0, 0, 1080)));
        assert!(!rect_contains_origin((0, 1080, 1920, 2160)));
    }
}
