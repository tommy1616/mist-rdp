//! Lossless DIB <-> PNG conversion for Windows clipboard image sync.
//! Supports BITMAPINFOHEADER (40B), BITMAPV2/V3/V4/V5 headers, 24-bit BGR and 32-bit BGRA,
//! BI_RGB and BI_BITFIELDS, top-down (negative height) and bottom-up (positive height).

use anyhow::{Context, Result, bail};
use std::io::Cursor;

const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

fn r_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn r_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn extract_channel(v: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let raw = (v & mask) >> shift;
    if max_val == 255 {
        raw as u8
    } else {
        ((raw as u64 * 255 + (max_val as u64 / 2)) / max_val as u64) as u8
    }
}

/// Convert a Windows CF_DIB / CF_DIBV5 memory block (starting at BITMAPINFOHEADER) into PNG bytes.
pub fn dib_to_png(dib: &[u8]) -> Result<Vec<u8>> {
    if dib.len() < 40 {
        bail!("DIB too short: {} bytes", dib.len());
    }
    let hdr_size = r_u32(dib, 0) as usize;
    if hdr_size < 40 || hdr_size > dib.len() {
        bail!("invalid DIB header size: {hdr_size}");
    }
    let width = r_i32(dib, 4);
    let raw_height = r_i32(dib, 8);
    let planes = r_u16(dib, 12);
    let bpp = r_u16(dib, 14);
    let compression = r_u32(dib, 16);
    let clr_used = r_u32(dib, 32) as usize;

    if width <= 0 || raw_height == 0 || planes != 1 {
        bail!("unsupported DIB dimensions/planes: {width}x{raw_height} planes={planes}");
    }
    let top_down = raw_height < 0;
    let w = width as usize;
    let h = raw_height.unsigned_abs() as usize;
    if w > 16384 || h > 16384 {
        bail!("DIB dimensions too large: {w}x{h}");
    }

    let (mut pixel_off, masks) = if compression == BI_BITFIELDS {
        if hdr_size == 40 {
            if dib.len() < 52 {
                bail!("DIB BI_BITFIELDS missing color masks");
            }
            let r = r_u32(dib, 40);
            let g = r_u32(dib, 44);
            let b = r_u32(dib, 48);
            (52usize, Some((r, g, b, 0u32)))
        } else if hdr_size >= 56 {
            let r = r_u32(dib, 40);
            let g = r_u32(dib, 44);
            let b = r_u32(dib, 48);
            let a = r_u32(dib, 52);
            (hdr_size, Some((r, g, b, a)))
        } else if hdr_size >= 52 {
            let r = r_u32(dib, 40);
            let g = r_u32(dib, 44);
            let b = r_u32(dib, 48);
            (hdr_size, Some((r, g, b, 0u32)))
        } else {
            bail!("unsupported BI_BITFIELDS header size {hdr_size}");
        }
    } else if compression == BI_RGB {
        (hdr_size, None)
    } else {
        bail!("unsupported DIB compression: {compression}");
    };

    // CF_DIBV5 synthesized by Windows from CF_BITMAP repeats the three RGB masks after the V5
    // header, although the header already carries them. Reading pixels right after the header
    // shifts the whole picture by 12 bytes (3 pixels), so skip the repeated masks. Apps that write
    // CF_DIBV5 themselves usually omit them, hence the content check instead of a fixed offset.
    if compression == BI_BITFIELDS && hdr_size > 40 && dib.len() >= hdr_size + 12 && dib[hdr_size..hdr_size + 12] == dib[40..52] {
        pixel_off += 12;
    }

    // Palette entries if present (rare for 24/32bpp, but honor biClrUsed if nonzero).
    if bpp <= 8 {
        bail!("unsupported DIB bit depth: {bpp}");
    }
    pixel_off = pixel_off.saturating_add(clr_used.saturating_mul(4));

    let row_stride = match bpp {
        24 => ((w * 3) + 3) & !3,
        32 => w * 4,
        _ => bail!("unsupported DIB bit depth: {bpp}"),
    };
    let needed = pixel_off.checked_add(row_stride.checked_mul(h).context("DIB size overflow")?).context("DIB offset overflow")?;
    if dib.len() < needed {
        bail!("DIB pixel buffer truncated: have {}, need {}", dib.len(), needed);
    }

    let pixels = &dib[pixel_off..needed];
    let mut rgba = vec![0u8; w * h * 4];
    let mut any_nonzero_alpha = false;

    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let src_row = &pixels[src_y * row_stride..src_y * row_stride + row_stride];
        let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
        match bpp {
            24 => {
                any_nonzero_alpha = true;
                for x in 0..w {
                    dst_row[x * 4] = src_row[x * 3 + 2];
                    dst_row[x * 4 + 1] = src_row[x * 3 + 1];
                    dst_row[x * 4 + 2] = src_row[x * 3];
                    dst_row[x * 4 + 3] = 255;
                }
            }
            32 => {
                if let Some((rm, gm, bm, am)) = masks {
                    for x in 0..w {
                        let px = u32::from_le_bytes(src_row[x * 4..x * 4 + 4].try_into().unwrap());
                        let a = if am != 0 { extract_channel(px, am) } else { 255 };
                        if a != 0 {
                            any_nonzero_alpha = true;
                        }
                        dst_row[x * 4] = extract_channel(px, rm);
                        dst_row[x * 4 + 1] = extract_channel(px, gm);
                        dst_row[x * 4 + 2] = extract_channel(px, bm);
                        dst_row[x * 4 + 3] = a;
                    }
                } else {
                    for x in 0..w {
                        let a = src_row[x * 4 + 3];
                        if a != 0 {
                            any_nonzero_alpha = true;
                        }
                        dst_row[x * 4] = src_row[x * 4 + 2];
                        dst_row[x * 4 + 1] = src_row[x * 4 + 1];
                        dst_row[x * 4 + 2] = src_row[x * 4];
                        dst_row[x * 4 + 3] = a;
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    // Windows GDI screenshots often leave the alpha byte 0 for every pixel in 32-bit BI_RGB DIBs.
    if !any_nonzero_alpha {
        for px in rgba.chunks_exact_mut(4) {
            px[3] = 255;
        }
    }

    encode_rgba_png(w as u32, h as u32, &rgba)
}

/// Decode the first usable DIB from a fallback-ordered candidate list.
/// A present-but-unsupported CF_DIBV5 must not prevent trying a valid CF_DIB fallback.
pub fn dib_candidates_to_png(candidates: &[Vec<u8>]) -> Option<Vec<u8>> {
    candidates.iter().find_map(|dib| dib_to_png(dib).ok())
}

/// Encode raw RGBA8 pixels into PNG bytes.
pub fn encode_rgba_png(w: u32, h: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header()?;
        writer.write_image_data(rgba)?;
    }
    Ok(out)
}

/// Decode PNG bytes into (width, height, RGBA8 pixels).
pub fn decode_png_rgba(png_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>)> {
    let mut dec = png::Decoder::new(Cursor::new(png_bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = dec.read_info()?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf)?;
    let bytes = &buf[..info.buffer_size()];
    let w = info.width;
    let h = info.height;
    let n = (w as usize) * (h as usize);
    let rgba = match info.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(n * 4);
            for p in bytes.chunks_exact(3) {
                out.extend_from_slice(&[p[0], p[1], p[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(n * 4);
            for p in bytes.chunks_exact(2) {
                out.extend_from_slice(&[p[0], p[0], p[0], p[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(n * 4);
            for &g in bytes {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => bail!("unexpected decoded PNG color type: {other:?}"),
    };
    Ok((w, h, rgba))
}

/// Convert PNG bytes into a standard 32-bit bottom-up BGRA Windows CF_DIB block (BITMAPINFOHEADER + pixels).
pub fn png_to_dib(png_bytes: &[u8]) -> Result<Vec<u8>> {
    let (w, h, rgba) = decode_png_rgba(png_bytes)?;
    let w_us = w as usize;
    let h_us = h as usize;
    let img_size = w_us * h_us * 4;
    let mut dib = Vec::with_capacity(40 + img_size);
    // BITMAPINFOHEADER (40 bytes)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(w as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&(h as i32).to_le_bytes()); // biHeight (positive = bottom-up)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&BI_RGB.to_le_bytes()); // biCompression
    dib.extend_from_slice(&(img_size as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    for y in (0..h_us).rev() {
        let row = &rgba[y * w_us * 4..(y + 1) * w_us * 4];
        for px in row.chunks_exact(4) {
            dib.extend_from_slice(&[px[2], px[1], px[0], px[3]]); // BGRA
        }
    }
    Ok(dib)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_to_dib_and_back_preserves_pixels() {
        // 3x2 RGBA image with distinct colors and alpha values
        let rgba: Vec<u8> = vec![
            57, 197, 187, 255,  10, 20, 30, 128,  255, 0, 0, 255,
            0, 255, 0, 200,     0, 0, 255, 64,    240, 240, 240, 255,
        ];
        let png_in = encode_rgba_png(3, 2, &rgba).unwrap();
        let dib = png_to_dib(&png_in).unwrap();
        assert_eq!(dib.len(), 40 + 3 * 2 * 4);
        let png_out = dib_to_png(&dib).unwrap();
        let (w, h, rgba_out) = decode_png_rgba(&png_out).unwrap();
        assert_eq!((w, h), (3, 2));
        assert_eq!(rgba_out, rgba);
    }

    #[test]
    fn dib_24bit_padded_bottom_up() {
        // 3x2 24-bit BGR: each row is 9 bytes, padded to 12 bytes
        let mut dib = vec![0u8; 40 + 12 * 2];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&3i32.to_le_bytes());
        dib[8..12].copy_from_slice(&2i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&24u16.to_le_bytes());
        // bottom row (y=1): blue, green, red
        dib[40..49].copy_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0, 255]);
        // top row (y=0): miku teal #39C5BB (B=0xBB, G=0xC5, R=0x39), white, black
        dib[52..61].copy_from_slice(&[0xBB, 0xC5, 0x39, 255, 255, 255, 0, 0, 0]);

        let png = dib_to_png(&dib).unwrap();
        let (w, h, rgba) = decode_png_rgba(&png).unwrap();
        assert_eq!((w, h), (3, 2));
        assert_eq!(&rgba[0..12], &[0x39, 0xC5, 0xBB, 255, 255, 255, 255, 255, 0, 0, 0, 255]);
        assert_eq!(&rgba[12..24], &[0, 0, 255, 255, 0, 255, 0, 255, 255, 0, 0, 255]);
    }

    #[test]
    fn dib_32bit_all_zero_alpha_becomes_opaque_and_top_down_works() {
        let mut dib = vec![0u8; 40 + 2 * 2 * 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&2i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-2i32).to_le_bytes()); // top-down
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        // Row 0: red, green (alpha=0 as GDI leaves it)
        dib[40..48].copy_from_slice(&[0, 0, 255, 0, 0, 255, 0, 0]);
        // Row 1: blue, white (alpha=0)
        dib[48..56].copy_from_slice(&[255, 0, 0, 0, 255, 255, 255, 0]);

        let png = dib_to_png(&dib).unwrap();
        let (_, _, rgba) = decode_png_rgba(&png).unwrap();
        assert_eq!(rgba, vec![255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255]);
    }

    #[test]
    fn dib_bitfields_40b_header_with_masks() {
        let mut dib = vec![0u8; 52 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        dib[40..44].copy_from_slice(&0x00FF_0000u32.to_le_bytes()); // R
        dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes()); // G
        dib[48..52].copy_from_slice(&0x0000_00FFu32.to_le_bytes()); // B
        dib[52..56].copy_from_slice(&0x0039_C5BBu32.to_le_bytes());

        let png = dib_to_png(&dib).unwrap();
        let (_, _, rgba) = decode_png_rgba(&png).unwrap();
        assert_eq!(rgba, vec![0x39, 0xC5, 0xBB, 255]);
    }

    /// 4x1 CF_DIBV5 with BI_BITFIELDS; `repeat_masks` mimics what Windows synthesizes from CF_BITMAP.
    fn v5_bitfields_row(pixels: &[u32], repeat_masks: bool) -> Vec<u8> {
        let masks = [0x00FF_0000u32, 0x0000_FF00, 0x0000_00FF];
        let mut dib = vec![0u8; 124];
        dib[0..4].copy_from_slice(&124u32.to_le_bytes());
        dib[4..8].copy_from_slice(&(pixels.len() as i32).to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&BI_BITFIELDS.to_le_bytes());
        for (i, m) in masks.iter().enumerate() {
            dib[40 + i * 4..44 + i * 4].copy_from_slice(&m.to_le_bytes());
        }
        if repeat_masks {
            masks.iter().for_each(|m| dib.extend_from_slice(&m.to_le_bytes()));
        }
        pixels.iter().for_each(|p| dib.extend_from_slice(&p.to_le_bytes()));
        dib
    }

    #[test]
    fn dibv5_pixels_are_not_shifted_by_repeated_masks() {
        let px = [0x0011_2233u32, 0x0044_5566, 0x0077_8899, 0x00AA_BBCC];
        let want = vec![
            0x11, 0x22, 0x33, 255, 0x44, 0x55, 0x66, 255, 0x77, 0x88, 0x99, 255, 0xAA, 0xBB, 0xCC, 255,
        ];
        for repeat_masks in [true, false] {
            let png = dib_to_png(&v5_bitfields_row(&px, repeat_masks)).unwrap();
            assert_eq!(decode_png_rgba(&png).unwrap().2, want, "repeat_masks={repeat_masks}");
        }
    }

    #[test]
    fn invalid_dib_returns_error() {
        assert!(dib_to_png(&[0u8; 10]).is_err());
        let mut bad = vec![0u8; 40];
        bad[0..4].copy_from_slice(&40u32.to_le_bytes());
        assert!(dib_to_png(&bad).is_err());
    }

    #[test]
    fn unsupported_dibv5_falls_back_to_valid_cf_dib() {
        // Mimic a CF_DIBV5 whose compression (BI_JPEG=4) we cannot decode.
        let mut unsupported_v5 = vec![0u8; 124];
        unsupported_v5[0..4].copy_from_slice(&124u32.to_le_bytes());
        unsupported_v5[4..8].copy_from_slice(&1i32.to_le_bytes());
        unsupported_v5[8..12].copy_from_slice(&1i32.to_le_bytes());
        unsupported_v5[12..14].copy_from_slice(&1u16.to_le_bytes());
        unsupported_v5[14..16].copy_from_slice(&32u16.to_le_bytes());
        unsupported_v5[16..20].copy_from_slice(&4u32.to_le_bytes());
        assert!(dib_to_png(&unsupported_v5).is_err());

        // Valid 1x1 32-bit BI_RGB CF_DIB: bottom-up BGRA pink #FF66CC.
        let mut valid_dib = vec![0u8; 44];
        valid_dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        valid_dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        valid_dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        valid_dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        valid_dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        valid_dib[40..44].copy_from_slice(&[0xCC, 0x66, 0xFF, 0xFF]);

        let png = dib_candidates_to_png(&[unsupported_v5.clone(), valid_dib])
            .expect("valid CF_DIB fallback must be used");
        let (w, h, rgba) = decode_png_rgba(&png).unwrap();
        assert_eq!((w, h), (1, 1));
        assert_eq!(rgba, vec![0xFF, 0x66, 0xCC, 0xFF]);
        assert!(dib_candidates_to_png(&[unsupported_v5]).is_none());
    }
}
