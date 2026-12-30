//! Decode primitives shared by the windowed MistStream viewer and the headless
//! automation viewer: OpenH264 CPU main+aux decoding (4:2:0 and AVC444v2) and
//! on-demand YUV -> RGB conversion.

#![cfg(windows)]

use anyhow::Result;
use openh264::decoder::Decoder;
use openh264::formats::YUVSource;

#[derive(Default)]
pub struct YuvPlanes {
    pub width: usize,
    pub height: usize,
    pub y_stride: usize,
    pub u_stride: usize,
    pub v_stride: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

impl YuvPlanes {
    pub fn copy_from_decoded(
        &mut self,
        y_plane: &[u8],
        u_plane: &[u8],
        v_plane: &[u8],
        w: usize,
        h: usize,
        ys: usize,
        us: usize,
        vs: usize,
    ) {
        self.width = w;
        self.height = h;
        self.y_stride = w;
        let cw = (w + 1) / 2;
        let ch = (h + 1) / 2;
        self.u_stride = cw;
        self.v_stride = cw;
        self.y.resize(w * h, 0);
        self.u.resize(cw * ch, 128);
        self.v.resize(cw * ch, 128);
        if ys == w {
            self.y.copy_from_slice(&y_plane[..w * h]);
        } else {
            for r in 0..h {
                self.y[r * w..(r + 1) * w].copy_from_slice(&y_plane[r * ys..r * ys + w]);
            }
        }
        if us == cw {
            self.u.copy_from_slice(&u_plane[..cw * ch]);
        } else {
            for r in 0..ch {
                self.u[r * cw..(r + 1) * cw].copy_from_slice(&u_plane[r * us..r * us + cw]);
            }
        }
        if vs == cw {
            self.v.copy_from_slice(&v_plane[..cw * ch]);
        } else {
            for r in 0..ch {
                self.v[r * cw..(r + 1) * cw].copy_from_slice(&v_plane[r * vs..r * vs + cw]);
            }
        }
    }
}

#[derive(Default)]
pub struct DecodedFrame {
    pub main: YuvPlanes,
    pub aux: Option<YuvPlanes>,
}

impl DecodedFrame {
    pub fn new(main: YuvPlanes, aux: Option<YuvPlanes>) -> Self {
        Self { main, aux }
    }
}

pub struct AuxCpuDecoderWorker {
    pub req_tx: std::sync::mpsc::SyncSender<(Vec<u8>, YuvPlanes)>,
    pub res_rx: std::sync::mpsc::Receiver<Result<Option<YuvPlanes>, YuvPlanes>>,
}

impl AuxCpuDecoderWorker {
    pub fn spawn() -> Result<Self> {
        let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, YuvPlanes)>(1);
        let (res_tx, res_rx) =
            std::sync::mpsc::sync_channel::<Result<Option<YuvPlanes>, YuvPlanes>>(1);
        std::thread::Builder::new()
            .name("mist-aux-cpu-dec".into())
            .spawn(move || {
                let Ok(mut dec) = Decoder::new() else { return };
                while let Ok((bs, mut slot)) = req_rx.recv() {
                    let out = match dec.decode(&bs) {
                        Ok(Some(yuv)) => {
                            let (w, h) = yuv.dimensions();
                            let (ys, us, vs) = yuv.strides();
                            slot.copy_from_decoded(yuv.y(), yuv.u(), yuv.v(), w, h, ys, us, vs);
                            Ok(Some(slot))
                        }
                        Ok(None) => Ok(None),
                        Err(_) => Err(slot),
                    };
                    if res_tx.send(out).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { req_tx, res_rx })
    }
}

/// Result of feeding one H.264 payload (main, or main+aux for 4:4:4) to the CPU decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuPacketStatus {
    Frame {
        width: usize,
        height: usize,
        /// Both main and aux produced a picture (true AVC444v2 reconstruction possible).
        full_444: bool,
    },
    /// Decoder consumed the access unit but produced no picture yet.
    Pending,
    /// Main picture decode failed; caller should request a keyframe.
    Failed,
    /// AVC444 payload header was malformed; caller should request a keyframe.
    InvalidPayload,
}

/// Decode one encoded frame packet with the shared OpenH264 CPU decoder.
/// The caller-owned `slot` is reused (returned back with the data or untouched on failure).
pub fn decode_cpu_packet(
    dec_main: &mut Decoder,
    aux_worker: &AuxCpuDecoderWorker,
    data: &[u8],
    is_444: bool,
    mut slot: DecodedFrame,
) -> (DecodedFrame, CpuPacketStatus) {
    if is_444 {
        let Some((main_bs, aux_bs)) = crate::net::unpack_avc444_payload(data) else {
            return (slot, CpuPacketStatus::InvalidPayload);
        };
        let aux_slot = slot.aux.take().unwrap_or_default();
        let dispatched = aux_worker.req_tx.send((aux_bs.to_vec(), aux_slot)).is_ok();
        let main_res = dec_main.decode(main_bs);
        let aux_res = if dispatched {
            aux_worker.res_rx.recv().ok()
        } else {
            None
        };
        match (main_res, aux_res) {
            (Ok(Some(myuv)), Some(Ok(Some(aux_planes)))) => {
                let (w, h) = myuv.dimensions();
                let (ys, us, vs) = myuv.strides();
                slot.main
                    .copy_from_decoded(myuv.y(), myuv.u(), myuv.v(), w, h, ys, us, vs);
                slot.aux = Some(aux_planes);
                (
                    slot,
                    CpuPacketStatus::Frame {
                        width: w,
                        height: h,
                        full_444: true,
                    },
                )
            }
            (Ok(Some(myuv)), other) => {
                let (w, h) = myuv.dimensions();
                let (ys, us, vs) = myuv.strides();
                slot.main
                    .copy_from_decoded(myuv.y(), myuv.u(), myuv.v(), w, h, ys, us, vs);
                if let Some(Err(reclaimed)) = other {
                    slot.aux = Some(reclaimed);
                }
                (
                    slot,
                    CpuPacketStatus::Frame {
                        width: w,
                        height: h,
                        full_444: false,
                    },
                )
            }
            (Err(_), other) => {
                if let Some(Ok(Some(reclaimed)) | Err(reclaimed)) = other {
                    slot.aux = Some(reclaimed);
                }
                (slot, CpuPacketStatus::Failed)
            }
            (Ok(None), other) => {
                if let Some(Ok(Some(reclaimed)) | Err(reclaimed)) = other {
                    slot.aux = Some(reclaimed);
                }
                (slot, CpuPacketStatus::Pending)
            }
        }
    } else {
        match dec_main.decode(data) {
            Ok(Some(yuv)) => {
                let (w, h) = yuv.dimensions();
                let (ys, us, vs) = yuv.strides();
                slot.main
                    .copy_from_decoded(yuv.y(), yuv.u(), yuv.v(), w, h, ys, us, vs);
                slot.aux = None;
                (
                    slot,
                    CpuPacketStatus::Frame {
                        width: w,
                        height: h,
                        full_444: false,
                    },
                )
            }
            Ok(None) => (slot, CpuPacketStatus::Pending),
            Err(_) => (slot, CpuPacketStatus::Failed),
        }
    }
}

/// Build the 4:4:4 or 4:2:0 picture as BGRA (bytes `B,G,R,A`) using the shared
/// BT.709 full-range conversion. Used by the windowed viewer.
pub fn decoded_to_bgra_bt709_full(f: &DecodedFrame, out: &mut Vec<u8>) {
    decoded_to_rgb_bt709_full(f, out, true);
}

/// Build the 4:4:4 or 4:2:0 picture as RGBA (bytes `R,G,B,A`) using the same
/// BT.709 full-range conversion. Used by the headless automation viewer.
pub fn decoded_to_rgba_bt709_full(f: &DecodedFrame, out: &mut Vec<u8>) {
    decoded_to_rgb_bt709_full(f, out, false);
}

fn decoded_to_rgb_bt709_full(f: &DecodedFrame, out: &mut Vec<u8>, bgra: bool) {
    let m = &f.main;
    let (w, h) = (m.width, m.height);
    let half_w = w / 2;
    out.resize(w * h * 4, 255);
    #[inline(always)]
    fn clamp_u8(v: i32) -> u8 {
        if v < 0 {
            0
        } else if v > 255 {
            255
        } else {
            v as u8
        }
    }
    let aux_ok = f.aux.as_ref().filter(|a| a.width == w && a.height == h);
    for row in 0..h {
        let y_row = &m.y[row * m.y_stride..row * m.y_stride + w];
        let uv_row = row >> 1;
        let mu_row = &m.u[uv_row * m.u_stride..];
        let mv_row = &m.v[uv_row * m.v_stride..];
        let dst = &mut out[row * w * 4..(row + 1) * w * 4];
        for col in 0..w {
            let y = (y_row[col] as i32) << 8;
            let (u_raw, v_raw) = if let Some(a) = aux_ok {
                if (col & 1) != 0 {
                    let cx = col >> 1;
                    let ay_row = &a.y[row * a.y_stride..];
                    (ay_row[cx], ay_row[cx + half_w])
                } else if (row & 1) == 0 {
                    let cx = col >> 1;
                    (mu_row[cx], mv_row[cx])
                } else {
                    let cx = col >> 1;
                    (a.u[uv_row * a.u_stride + cx], a.v[uv_row * a.v_stride + cx])
                }
            } else {
                let cx = col >> 1;
                (mu_row[cx], mv_row[cx])
            };
            let u = (u_raw as i32) - 128;
            let v = (v_raw as i32) - 128;
            let r = clamp_u8((y + 403 * v + 128) >> 8);
            let g = clamp_u8((y - 48 * u - 120 * v + 128) >> 8);
            let b = clamp_u8((y + 475 * u + 128) >> 8);
            let o = col * 4;
            if bgra {
                dst[o] = b;
                dst[o + 1] = g;
                dst[o + 2] = r;
            } else {
                dst[o] = r;
                dst[o + 1] = g;
                dst[o + 2] = b;
            }
            dst[o + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid_planes(y: u8, u: u8, v: u8, w: usize, h: usize) -> YuvPlanes {
        YuvPlanes {
            width: w,
            height: h,
            y_stride: w,
            u_stride: w / 2,
            v_stride: w / 2,
            y: vec![y; w * h],
            u: vec![u; (w / 2) * (h / 2)],
            v: vec![v; (w / 2) * (h / 2)],
        }
    }

    #[test]
    fn rgba_and_bgra_conversion_match_for_420() {
        let frame = DecodedFrame::new(solid_planes(81, 90, 240, 4, 4), None);
        let mut rgba = Vec::new();
        let mut bgra = Vec::new();
        decoded_to_rgba_bt709_full(&frame, &mut rgba);
        decoded_to_bgra_bt709_full(&frame, &mut bgra);
        assert_eq!(rgba.len(), 4 * 4 * 4);
        assert_eq!(&rgba[0..3], &[bgra[2], bgra[1], bgra[0]]);
        assert_eq!(rgba[3], 255);
        // Saturated red-ish: R clearly dominates B.
        assert!(rgba[0] > rgba[2] + 100);
    }

    #[test]
    fn avc444_main_and_aux_planes_are_both_used() {
        // main 4:2:0 picture: flat Y, U/V sampled for even columns.
        let main = solid_planes(128, 128, 128, 4, 4);
        // aux: odd column x=1 packs U at [row][0] and V at [row][half_w+0].
        // Pick odd-column chroma so odd columns become red while even columns stay gray.
        let mut aux = solid_planes(128, 128, 128, 4, 4);
        aux.y[1 * 4 + 0] = 16; // U at odd col 1, row 1
        aux.y[1 * 4 + 2] = 240; // V at odd col 1, row 1
        let frame = DecodedFrame::new(main, Some(aux));
        let mut rgba = Vec::new();
        decoded_to_rgba_bt709_full(&frame, &mut rgba);
        let px = |x: usize, y: usize| {
            let o = (y * 4 + x) * 4;
            [rgba[o], rgba[o + 1], rgba[o + 2]]
        };
        assert_eq!(px(0, 0), [128, 128, 128]);
        let odd = px(1, 1);
        assert!(odd[0] > 220 && odd[1] < 130 && odd[2] < 40, "odd col = {odd:?}");
        // Without aux the odd column falls back to the 4:2:0 plane (gray).
        let plain = DecodedFrame::new(solid_planes(128, 128, 128, 4, 4), None);
        let mut plain_rgba = Vec::new();
        decoded_to_rgba_bt709_full(&plain, &mut plain_rgba);
        assert_eq!(&plain_rgba[(1 * 4 + 1) * 4..(1 * 4 + 1) * 4 + 3], &[128, 128, 128]);
    }
}
