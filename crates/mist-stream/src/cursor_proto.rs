//! Cross-platform cursor wire format (`UNI_CURSOR`), software BGRA->XRGB alpha-blending
//! compositor, and lightweight pixel-framebuffer HUD renderer used by the macOS Viewer.

use anyhow::{Result, bail};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_CURSOR_DIM: u16 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorShape {
    pub visible: bool,
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    /// Top-down 32-bit BGRA pixels (`width * height * 4` bytes). Empty when `!visible`.
    pub bgra: Vec<u8>,
}

impl CursorShape {
    /// Empty hidden cursor payload: instructs the Viewer to hide its local cursor
    /// (used both when the Host hides the pointer and when the cursor is already
    /// software-composited into the video stream, preventing double-cursor ghosting).
    pub fn hidden() -> Self {
        Self {
            visible: false,
            hot_x: 0,
            hot_y: 0,
            width: 0,
            height: 0,
            bgra: Vec::new(),
        }
    }

    pub fn content_hash(&self) -> u64 {
        let mut h = DefaultHasher::new();
        self.visible.hash(&mut h);
        self.hot_x.hash(&mut h);
        self.hot_y.hash(&mut h);
        self.width.hash(&mut h);
        self.height.hash(&mut h);
        self.bgra.hash(&mut h);
        h.finish()
    }

    pub fn encode(&self) -> Vec<u8> {
        let len = self.bgra.len() as u32;
        let mut out = Vec::with_capacity(13 + self.bgra.len());
        out.push(if self.visible { 1 } else { 0 });
        out.extend_from_slice(&self.hot_x.to_le_bytes());
        out.extend_from_slice(&self.hot_y.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&self.bgra);
        out
    }

    pub async fn write_to<W: AsyncWriteExt + Unpin>(&self, w: &mut W) -> Result<()> {
        let bytes = self.encode();
        w.write_all(&bytes).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 13];
        r.read_exact(&mut hdr).await?;
        let visible = hdr[0] != 0;
        let hot_x = u16::from_le_bytes([hdr[1], hdr[2]]);
        let hot_y = u16::from_le_bytes([hdr[3], hdr[4]]);
        let width = u16::from_le_bytes([hdr[5], hdr[6]]);
        let height = u16::from_le_bytes([hdr[7], hdr[8]]);
        let len = u32::from_le_bytes([hdr[9], hdr[10], hdr[11], hdr[12]]) as usize;
        if width > MAX_CURSOR_DIM || height > MAX_CURSOR_DIM {
            bail!("cursor dimensions too large: {width}x{height}");
        }
        let expected = if visible {
            width as usize * height as usize * 4
        } else {
            0
        };
        if len != expected {
            bail!("cursor payload mismatch: got {len}, expected {expected}");
        }
        let mut bgra = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut bgra).await?;
        }
        Ok(Self {
            visible,
            hot_x,
            hot_y,
            width,
            height,
            bgra,
        })
    }
}

/// Rendering decision for the macOS Viewer's pointer layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacCursorMode {
    /// Show the native macOS OS cursor (disconnected, hovering HUD, view-only, outside canvas,
    /// or before any `UNI_CURSOR` state arrives).
    ShowOsCursor,
    /// Hide the native macOS OS cursor and software-blend the remote `CursorShape`.
    BlendRemoteCursor,
    /// Hide the native macOS OS cursor without drawing a local cursor (Host hid the pointer
    /// or already composited a software cursor directly into the video stream).
    HideAll,
}

pub fn resolve_mac_cursor_mode(
    connected: bool,
    hovering_hud: bool,
    view_only: bool,
    mouse_inside: bool,
    shape: Option<&CursorShape>,
) -> MacCursorMode {
    if !connected || hovering_hud || view_only || !mouse_inside {
        return MacCursorMode::ShowOsCursor;
    }
    match shape {
        Some(s) if !s.visible => MacCursorMode::HideAll,
        Some(s) if s.width > 0 && s.height > 0 => MacCursorMode::BlendRemoteCursor,
        _ => MacCursorMode::ShowOsCursor,
    }
}

/// Software-composite a BGRA `CursorShape` onto a `0x00RRGGBB` framebuffer at pointer `(cx, cy)`,
/// anchored by `(cursor.hot_x, cursor.hot_y)` with full bounds clipping.
pub fn blend_cursor_bgra_onto_xrgb(
    frame: &mut [u32],
    fw: usize,
    fh: usize,
    cursor: &CursorShape,
    cx: i32,
    cy: i32,
) {
    if !cursor.visible || cursor.width == 0 || cursor.height == 0 || fw == 0 || fh == 0 {
        return;
    }
    let cw = cursor.width as usize;
    let ch = cursor.height as usize;
    if cursor.bgra.len() < cw * ch * 4 || frame.len() < fw * fh {
        return;
    }

    let dst_x0 = cx - cursor.hot_x as i32;
    let dst_y0 = cy - cursor.hot_y as i32;

    for sy in 0..ch {
        let dy = dst_y0 + sy as i32;
        if dy < 0 || dy >= fh as i32 {
            continue;
        }
        let dst_row = dy as usize * fw;
        let src_row = sy * cw * 4;
        for sx in 0..cw {
            let dx = dst_x0 + sx as i32;
            if dx < 0 || dx >= fw as i32 {
                continue;
            }
            let sp = src_row + sx * 4;
            let sb = cursor.bgra[sp] as u32;
            let sg = cursor.bgra[sp + 1] as u32;
            let sr = cursor.bgra[sp + 2] as u32;
            let sa = cursor.bgra[sp + 3] as u32;
            if sa == 0 {
                continue;
            }
            let dp = dst_row + dx as usize;
            if sa == 255 {
                frame[dp] = (sr << 16) | (sg << 8) | sb;
            } else {
                let dst = frame[dp];
                let dr = (dst >> 16) & 0xFF;
                let dg = (dst >> 8) & 0xFF;
                let db = dst & 0xFF;
                let inv = 255 - sa;
                let r = (sr * sa + dr * inv + 127) / 255;
                let g = (sg * sa + dg * inv + 127) / 255;
                let b = (sb * sa + db * inv + 127) / 255;
                frame[dp] = (r << 16) | (g << 8) | b;
            }
        }
    }
}

// =============================================================================
// Lightweight XRGB Top Hover HUD Overlay (used by macOS minifb Viewer)
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacHudAction {
    SwitchMonitor,
    CycleQuality,
    SendCtrlAltDel,
    SendScreenshot,
    SendWinL,
    ReleaseKeys,
    RefreshKeyframe,
    ToggleFullscreen,
    Disconnect,
}

#[derive(Clone, Debug)]
pub struct MacHudButton {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub label: String,
    pub bg: u32,
    pub fg: u32,
    pub action: MacHudAction,
}

#[derive(Clone, Debug)]
pub struct MacHudSpec {
    pub status_text: String,
    pub monitor_label: String,
    pub quality_label: String,
    pub view_only: bool,
    pub fullscreen: bool,
    pub is_p2p: bool,
}

/// Compute top-center HUD capsule layout & clickable button rectangles for a given framebuffer width.
pub fn layout_mac_hud(fw: usize, spec: &MacHudSpec) -> (i32, i32, i32, i32, Vec<MacHudButton>) {
    let scale = if fw >= 2200 { 2 } else { 1 };
    let bar_h = 34 * scale;
    let pad = 8 * scale;
    let btn_h = 22 * scale;
    let btn_y = (bar_h - btn_h) / 2;
    let char_w = 6 * scale;

    let mut items: Vec<(String, u32, u32, MacHudAction)> = vec![
        (spec.monitor_label.clone(), 0x1E2D38, 0xE6F4F3, MacHudAction::SwitchMonitor),
        (spec.quality_label.clone(), 0x1E2D38, 0x39C5BB, MacHudAction::CycleQuality),
    ];
    if !spec.view_only {
        items.push(("C+A+D".into(), 0x22303C, 0xE6F4F3, MacHudAction::SendCtrlAltDel));
        items.push(("SNIP".into(), 0x22303C, 0xE6F4F3, MacHudAction::SendScreenshot));
        items.push(("WIN+L".into(), 0x22303C, 0xE6F4F3, MacHudAction::SendWinL));
        items.push(("KEYS".into(), 0x22303C, 0xE6F4F3, MacHudAction::ReleaseKeys));
    }
    items.push(("IDR".into(), 0x22303C, 0xE6F4F3, MacHudAction::RefreshKeyframe));
    items.push((
        if spec.fullscreen { "WIN" } else { "FULL" }.into(),
        0x1E2D38,
        0xE6F4F3,
        MacHudAction::ToggleFullscreen,
    ));
    items.push(("EXIT".into(), 0xB83232, 0xFFFFFF, MacHudAction::Disconnect));

    let status_w = (spec.status_text.chars().count() as i32 * char_w) + 14 * scale;
    let btn_widths: Vec<i32> = items
        .iter()
        .map(|(lbl, _, _, _)| (lbl.chars().count() as i32 * char_w) + 12 * scale)
        .collect();
    let total_btn_w: i32 = btn_widths.iter().sum::<i32>() + (items.len() as i32) * (6 * scale);
    let bar_w = (pad + status_w + total_btn_w + pad).min(fw.saturating_sub(8) as i32).max(100);
    let bar_x = ((fw as i32 - bar_w) / 2).max(0);
    let bar_y = 6 * scale;

    let mut cur_x = bar_x + pad + status_w;
    let mut buttons = Vec::with_capacity(items.len());
    for ((label, bg, fg, action), bw) in items.into_iter().zip(btn_widths.into_iter()) {
        if cur_x + bw > bar_x + bar_w - pad / 2 {
            break;
        }
        buttons.push(MacHudButton {
            x: cur_x,
            y: bar_y + btn_y,
            w: bw,
            h: btn_h,
            label,
            bg,
            fg,
            action,
        });
        cur_x += bw + 6 * scale;
    }

    (bar_x, bar_y, bar_w, bar_h, buttons)
}

pub fn hit_test_mac_hud(buttons: &[MacHudButton], mx: i32, my: i32) -> Option<MacHudAction> {
    for b in buttons {
        if mx >= b.x && mx < b.x + b.w && my >= b.y && my < b.y + b.h {
            return Some(b.action);
        }
    }
    None
}

fn fill_rect_alpha(
    frame: &mut [u32],
    fw: usize,
    fh: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: u32,
    alpha: u32,
) {
    let x0 = x.max(0) as usize;
    let y0 = y.max(0) as usize;
    let x1 = (x + w).min(fw as i32).max(0) as usize;
    let y1 = (y + h).min(fh as i32).max(0) as usize;
    let sr = (color >> 16) & 0xFF;
    let sg = (color >> 8) & 0xFF;
    let sb = color & 0xFF;
    let inv = 255 - alpha;
    for py in y0..y1 {
        let row = py * fw;
        for px in x0..x1 {
            if alpha >= 255 {
                frame[row + px] = color;
            } else {
                let d = frame[row + px];
                let r = (sr * alpha + ((d >> 16) & 0xFF) * inv + 127) / 255;
                let g = (sg * alpha + ((d >> 8) & 0xFF) * inv + 127) / 255;
                let b = (sb * alpha + (d & 0xFF) * inv + 127) / 255;
                frame[row + px] = (r << 16) | (g << 8) | b;
            }
        }
    }
}

fn draw_rect_border(
    frame: &mut [u32],
    fw: usize,
    fh: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: u32,
) {
    fill_rect_alpha(frame, fw, fh, x, y, w, 1, color, 255);
    fill_rect_alpha(frame, fw, fh, x, y + h - 1, w, 1, color, 255);
    fill_rect_alpha(frame, fw, fh, x, y, 1, h, color, 255);
    fill_rect_alpha(frame, fw, fh, x + w - 1, y, 1, h, color, 255);
}

/// Compact 5x7 uppercase/ASCII bitmap glyphs for zero-dependency Retina HUD labels.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        ':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        '[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        ']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        _ => [0x00; 7],
    }
}

fn draw_text_5x7(
    frame: &mut [u32],
    fw: usize,
    fh: usize,
    mut x: i32,
    y: i32,
    scale: i32,
    text: &str,
    color: u32,
) {
    for ch in text.chars() {
        let g = glyph_5x7(ch);
        for (row_idx, bits) in g.iter().enumerate() {
            for col in 0..5 {
                if (bits & (1 << (4 - col))) != 0 {
                    fill_rect_alpha(
                        frame,
                        fw,
                        fh,
                        x + col * scale,
                        y + row_idx as i32 * scale,
                        scale,
                        scale,
                        color,
                        255,
                    );
                }
            }
        }
        x += 6 * scale;
    }
}

/// Render either the expanded top-center HUD capsule (when `expanded == true`)
/// or the subtle collapsed Miku-teal grip pill (when `expanded == false`).
pub fn render_mac_hud_xrgb(
    frame: &mut [u32],
    fw: usize,
    fh: usize,
    spec: &MacHudSpec,
    expanded: bool,
) -> Option<MacHudOverlay> {
    if fw < 160 || fh < 80 || frame.len() < fw * fh {
        return None;
    }
    let scale = if fw >= 2200 { 2 } else { 1 };
    if !expanded {
        let pill_w = 72 * scale;
        let pill_h = 8 * scale;
        let pill_x = ((fw as i32 - pill_w) / 2).max(0);
        fill_rect_alpha(frame, fw, fh, pill_x, 0, pill_w, pill_h, 0x131B22, 200);
        fill_rect_alpha(
            frame,
            fw,
            fh,
            pill_x + 16 * scale,
            3 * scale,
            pill_w - 32 * scale,
            2 * scale,
            0x39C5BB,
            245,
        );
        return None;
    }

    let (bx, by, bw, bh, buttons) = layout_mac_hud(fw, spec);
    fill_rect_alpha(frame, fw, fh, bx, by, bw, bh, 0x131B22, 235);
    draw_rect_border(frame, fw, fh, bx, by, bw, bh, 0x39C5BB);

    // Live connection status dot (Miku teal for P2P, amber for Relay)
    let dot_col = if spec.view_only {
        0xF59E0B
    } else if spec.is_p2p {
        0x39C5BB
    } else {
        0x60A5FA
    };
    let pad = 8 * scale;
    fill_rect_alpha(
        frame,
        fw,
        fh,
        bx + pad,
        by + (bh - 6 * scale) / 2,
        6 * scale,
        6 * scale,
        dot_col,
        255,
    );
    draw_text_5x7(
        frame,
        fw,
        fh,
        bx + pad + 10 * scale,
        by + (bh - 7 * scale) / 2,
        scale,
        &spec.status_text,
        0xE6F4F3,
    );

    for b in &buttons {
        fill_rect_alpha(frame, fw, fh, b.x, b.y, b.w, b.h, b.bg, 245);
        draw_rect_border(frame, fw, fh, b.x, b.y, b.w, b.h, 0x2F4654);
        let tw = b.label.chars().count() as i32 * 6 * scale;
        let tx = b.x + (b.w - tw) / 2;
        let ty = b.y + (b.h - 7 * scale) / 2;
        draw_text_5x7(frame, fw, fh, tx, ty, scale, &b.label, b.fg);
    }

    Some(MacHudOverlay {
        bounds: (bx, by, bw, bh),
        buttons,
    })
}

pub struct MacHudOverlay {
    bounds: (i32, i32, i32, i32),
    pub buttons: Vec<MacHudButton>,
}

impl MacHudOverlay {
    pub fn contains(&self, (x, y): (i32, i32)) -> bool {
        let (left, top, width, height) = self.bounds;
        (left..left + width).contains(&x) && (top..top + height).contains(&y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blend_cursor_respects_hotspot_alpha_and_clipping() {
        let mut frame = vec![0x0010_2030u32; 8 * 8];
        // 2x2 BGRA cursor: top-left opaque red (B=0,G=0,R=255,A=255), top-right 50% green,
        // bottom-left transparent, bottom-right opaque blue
        let cursor = CursorShape {
            visible: true,
            hot_x: 1,
            hot_y: 1,
            width: 2,
            height: 2,
            bgra: vec![
                0, 0, 255, 255, // (0,0) red
                0, 255, 0, 128, // (1,0) ~50% green
                0, 0, 0, 0,     // (0,1) transparent
                255, 0, 0, 255, // (1,1) blue
            ],
        };
        // Place hotspot at (1, 1) -> cursor covers (0..2, 0..2)
        blend_cursor_bgra_onto_xrgb(&mut frame, 8, 8, &cursor, 1, 1);
        assert_eq!(frame[0], 0x00FF_0000);
        // Blended pixel at (1,0) has green > 0x20
        assert!(((frame[1] >> 8) & 0xFF) > 0x80);
        // Transparent pixel at (0,1) untouched
        assert_eq!(frame[8], 0x0010_2030);
        // Opaque blue at (1,1)
        assert_eq!(frame[9], 0x0000_00FF);

        // Edge clipping at (0, 0) must not panic
        blend_cursor_bgra_onto_xrgb(&mut frame, 8, 8, &cursor, 0, 0);
        assert_eq!(frame[0], 0x0000_00FF);
    }

    #[test]
    fn mac_hud_layout_and_hit_testing_work() {
        let spec = MacHudSpec {
            status_text: "P2P 12MS 120FPS".into(),
            monitor_label: "MON 1/2".into(),
            quality_label: "4:4:4".into(),
            view_only: false,
            fullscreen: false,
            is_p2p: true,
        };
        let mut fb = vec![0u32; 1280 * 720];
        let hud = render_mac_hud_xrgb(&mut fb, 1280, 720, &spec, true).unwrap();
        assert!(!hud.contains((0, 0)));
        assert!(!hud.contains((1279, 12)));
        assert!(hud.contains((640, 12)));
        let btns = hud.buttons;
        assert!(btns.len() >= 6);
        let exit_btn = btns.iter().find(|b| b.action == MacHudAction::Disconnect).unwrap();
        assert_eq!(
            hit_test_mac_hud(&btns, exit_btn.x + 2, exit_btn.y + 2),
            Some(MacHudAction::Disconnect)
        );
        assert_eq!(hit_test_mac_hud(&btns, 0, 500), None);
    }

    #[test]
    fn hidden_cursor_hides_macos_os_cursor_inside_canvas_only() {
        let hidden = CursorShape::hidden();
        assert!(!hidden.visible);
        assert!(hidden.bgra.is_empty());

        let visible = CursorShape {
            visible: true,
            hot_x: 0,
            hot_y: 0,
            width: 1,
            height: 1,
            bgra: vec![255, 255, 255, 255],
        };

        assert_eq!(
            resolve_mac_cursor_mode(true, false, false, true, Some(&hidden)),
            MacCursorMode::HideAll
        );
        assert_eq!(
            resolve_mac_cursor_mode(true, false, false, true, Some(&visible)),
            MacCursorMode::BlendRemoteCursor
        );
        assert_eq!(
            resolve_mac_cursor_mode(true, false, false, true, None),
            MacCursorMode::ShowOsCursor
        );
        // Must always restore OS cursor when hovering HUD, view-only, outside canvas, or disconnected
        assert_eq!(
            resolve_mac_cursor_mode(true, true, false, true, Some(&hidden)),
            MacCursorMode::ShowOsCursor
        );
        assert_eq!(
            resolve_mac_cursor_mode(true, false, true, true, Some(&hidden)),
            MacCursorMode::ShowOsCursor
        );
        assert_eq!(
            resolve_mac_cursor_mode(true, false, false, false, Some(&hidden)),
            MacCursorMode::ShowOsCursor
        );
        assert_eq!(
            resolve_mac_cursor_mode(false, false, false, true, Some(&hidden)),
            MacCursorMode::ShowOsCursor
        );
    }
}
