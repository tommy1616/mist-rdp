//! Native Windows cursor shape capture (host) and HCURSOR reconstruction (viewer).
//! Keeps local mouse movement zero-latency by letting Windows DWM composite the cursor directly.

pub use crate::cursor_proto::{CursorShape, MAX_CURSOR_DIM};
use windows::Win32::Foundation::FALSE;
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateCompatibleDC,
    CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDIBits, GetObjectW, HBITMAP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CURSOR_SHOWING, CURSORINFO, CreateIconIndirect, DestroyIcon, GetCursorInfo, GetIconInfo,
    HCURSOR, HICON, ICONINFO,
};

/// Captures the current Windows desktop cursor shape as top-down BGRA + hotspot.
pub fn capture_current_cursor() -> Option<(isize, CursorShape)> {
    unsafe {
        let mut ci = CURSORINFO {
            cbSize: std::mem::size_of::<CURSORINFO>() as u32,
            ..Default::default()
        };
        if GetCursorInfo(&mut ci).is_err() {
            return None;
        }
        if (ci.flags.0 & CURSOR_SHOWING.0) == 0 || ci.hCursor.is_invalid() {
            return Some((
                0,
                CursorShape {
                    visible: false,
                    hot_x: 0,
                    hot_y: 0,
                    width: 0,
                    height: 0,
                    bgra: Vec::new(),
                },
            ));
        }
        let handle_id = ci.hCursor.0 as isize;
        let shape = extract_hcursor(ci.hCursor)?;
        Some((handle_id, shape))
    }
}

unsafe fn read_bitmap_bgra(hbm: HBITMAP, w: usize, h: usize) -> Option<Vec<u8>> {
    unsafe {
        let hdc = CreateCompatibleDC(None);
        if hdc.is_invalid() {
            return None;
        }
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w as i32;
        bmi.bmiHeader.biHeight = -(h as i32); // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB.0;

        let mut buf = vec![0u8; w * h * 4];
        let rows = GetDIBits(
            hdc,
            hbm,
            0,
            h as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut bmi,
            DIB_RGB_COLORS,
        );
        let _ = DeleteDC(hdc);
        if rows == 0 { None } else { Some(buf) }
    }
}

unsafe fn extract_hcursor(hcursor: HCURSOR) -> Option<CursorShape> {
    unsafe {
        let mut ii = ICONINFO::default();
        if GetIconInfo(HICON(hcursor.0), &mut ii).is_err() {
            return None;
        }
        let res = (|| -> Option<CursorShape> {
            let mut bm = BITMAP::default();
            if !ii.hbmColor.is_invalid() {
                if GetObjectW(
                    ii.hbmColor.into(),
                    std::mem::size_of::<BITMAP>() as i32,
                    Some(&mut bm as *mut _ as *mut _),
                ) == 0
                {
                    return None;
                }
                let w = bm.bmWidth.max(0) as usize;
                let h = bm.bmHeight.unsigned_abs() as usize;
                if w == 0 || h == 0 || w > MAX_CURSOR_DIM as usize || h > MAX_CURSOR_DIM as usize {
                    return None;
                }
                let mut bgra = read_bitmap_bgra(ii.hbmColor, w, h)?;
                // Legacy 24-bit color cursors leave all alpha bytes at 0 and rely on hbmMask.
                let all_zero_alpha = bgra.chunks_exact(4).all(|px| px[3] == 0);
                if all_zero_alpha && !ii.hbmMask.is_invalid() {
                    if let Some(mask) = read_bitmap_bgra(ii.hbmMask, w, h) {
                        for (dst, m) in bgra.chunks_exact_mut(4).zip(mask.chunks_exact(4)) {
                            // Mask pixel white (0xFF) means transparent, black (0x00) means opaque.
                            dst[3] = if m[0] > 127 { 0 } else { 255 };
                        }
                    } else {
                        for px in bgra.chunks_exact_mut(4) {
                            px[3] = 255;
                        }
                    }
                }
                Some(CursorShape {
                    visible: true,
                    hot_x: (ii.xHotspot as usize).min(w.saturating_sub(1)) as u16,
                    hot_y: (ii.yHotspot as usize).min(h.saturating_sub(1)) as u16,
                    width: w as u16,
                    height: h as u16,
                    bgra,
                })
            } else if !ii.hbmMask.is_invalid() {
                // Monochrome cursor (e.g. I-beam): top half = AND mask, bottom half = XOR mask.
                if GetObjectW(
                    ii.hbmMask.into(),
                    std::mem::size_of::<BITMAP>() as i32,
                    Some(&mut bm as *mut _ as *mut _),
                ) == 0
                {
                    return None;
                }
                let w = bm.bmWidth.max(0) as usize;
                let total_h = bm.bmHeight.unsigned_abs() as usize;
                let h = total_h / 2;
                if w == 0 || h == 0 || w > MAX_CURSOR_DIM as usize || h > MAX_CURSOR_DIM as usize {
                    return None;
                }
                let full = read_bitmap_bgra(ii.hbmMask, w, total_h)?;
                let stride = w * 4;
                let mut bgra = vec![0u8; w * h * 4];
                for y in 0..h {
                    for x in 0..w {
                        let o = y * stride + x * 4;
                        let and_bit = full[o] > 127;
                        let xor_bit = full[(y + h) * stride + x * 4] > 127;
                        let px = match (and_bit, xor_bit) {
                            (true, false) => [0, 0, 0, 0],         // transparent
                            (false, false) => [0, 0, 0, 255],      // black
                            (false, true) => [255, 255, 255, 255], // white
                            (true, true) => [24, 24, 24, 255],     // inverted (I-beam) -> visible dark
                        };
                        bgra[o..o + 4].copy_from_slice(&px);
                    }
                }
                // Give inverted monochrome shapes (like thin 1px I-beam) a crisp subtle white halo
                // on transparent neighbors so they remain visible on dark editors too.
                let orig = bgra.clone();
                for y in 0..h {
                    for x in 0..w {
                        let o = y * stride + x * 4;
                        if orig[o + 3] == 0 {
                            let has_dark_neighbor = [(-1i32, 0), (1, 0), (0, -1), (0, 1)]
                                .into_iter()
                                .any(|(dx, dy)| {
                                    let nx = x as i32 + dx;
                                    let ny = y as i32 + dy;
                                    if nx >= 0 && ny >= 0 && (nx as usize) < w && (ny as usize) < h {
                                        let no = (ny as usize) * stride + (nx as usize) * 4;
                                        orig[no + 3] == 255 && orig[no] < 64
                                    } else {
                                        false
                                    }
                                });
                            if has_dark_neighbor {
                                bgra[o..o + 4].copy_from_slice(&[245, 245, 245, 200]);
                            }
                        }
                    }
                }
                Some(CursorShape {
                    visible: true,
                    hot_x: (ii.xHotspot as usize).min(w.saturating_sub(1)) as u16,
                    hot_y: (ii.yHotspot as usize).min(h.saturating_sub(1)) as u16,
                    width: w as u16,
                    height: h as u16,
                    bgra,
                })
            } else {
                None
            }
        })();
        if !ii.hbmColor.is_invalid() {
            let _ = DeleteObject(ii.hbmColor.into());
        }
        if !ii.hbmMask.is_invalid() {
            let _ = DeleteObject(ii.hbmMask.into());
        }
        res
    }
}

/// Converts a received `CursorShape` into a real hardware-composited Win32 `HCURSOR`.
/// Caller owns the returned handle and must free it with `destroy_hcursor`.
pub fn create_hcursor(shape: &CursorShape) -> Option<HCURSOR> {
    if !shape.visible || shape.width == 0 || shape.height == 0 {
        return None;
    }
    let w = shape.width as usize;
    let h = shape.height as usize;
    if shape.bgra.len() != w * h * 4 {
        return None;
    }
    unsafe {
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w as i32;
        bmi.bmiHeader.biHeight = -(h as i32); // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB.0;

        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let hbm_color = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0).ok()?;
        if hbm_color.is_invalid() || bits.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(shape.bgra.as_ptr(), bits as *mut u8, shape.bgra.len());

        let hbm_mask = CreateBitmap(w as i32, h as i32, 1, 1, None);
        if hbm_mask.is_invalid() {
            let _ = DeleteObject(hbm_color.into());
            return None;
        }
        let ii = ICONINFO {
            fIcon: FALSE,
            xHotspot: shape.hot_x as u32,
            yHotspot: shape.hot_y as u32,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&ii).ok();
        let _ = DeleteObject(hbm_color.into());
        let _ = DeleteObject(hbm_mask.into());
        icon.map(|ic| HCURSOR(ic.0))
    }
}

pub fn destroy_hcursor(hcursor: HCURSOR) {
    if !hcursor.is_invalid() {
        unsafe {
            let _ = DestroyIcon(HICON(hcursor.0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cursor_shape_wire_roundtrip_and_hcursor_creation() {
        let shape = CursorShape {
            visible: true,
            hot_x: 2,
            hot_y: 3,
            width: 16,
            height: 16,
            bgra: vec![0xBB; 16 * 16 * 4],
        };
        let mut wire = Vec::new();
        shape.write_to(&mut wire).await.unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        let decoded = CursorShape::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, shape);

        let hc = create_hcursor(&decoded).expect("create_hcursor should succeed");
        assert!(!hc.is_invalid());
        destroy_hcursor(hc);
    }
}
