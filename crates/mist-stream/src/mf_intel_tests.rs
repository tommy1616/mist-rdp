use std::time::Instant;

use openh264::formats::{BgraSliceU8, YUVBuffer};
use windows::Win32::Graphics::Direct3D11::*;

use crate::capture::{create_bgra_texture, create_device};
use crate::host_runner::new_sw_encoder;
use crate::mf_dec::{MfDeviceManager, MfGpuFrame, MfH264Decoder};
use crate::mf_enc::{IntelEncoder, is_intel};

const FPS: u32 = 60;
const KBPS: u32 = 25_000;

fn fill_pattern(bgra: &mut [u8], w: u32, h: u32, frame: u32) {
    let stripe = w / 4 + frame * 16;
    for (y, row) in bgra.chunks_exact_mut(w as usize * 4).enumerate() {
        for (x, pixel) in row.chunks_exact_mut(4).enumerate() {
            let color = match (x as u32 >= stripe, y as u32 >= h / 2) {
                (false, false) => [0, 0, 255, 255],
                (true, false) => [0, 255, 0, 255],
                (false, true) => [255, 0, 0, 255],
                (true, true) => [255, 255, 255, 255],
            };
            pixel.copy_from_slice(&color);
        }
    }
}

fn probes(
    device: &ID3D11Device,
    ctx: &ID3D11DeviceContext,
    frame: &MfGpuFrame,
    coords: &[(u32, u32)],
) -> Vec<[u8; 3]> {
    unsafe {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        frame.tex.GetDesc(&mut desc);
        desc.ArraySize = 1;
        desc.MipLevels = 1;
        desc.Usage = D3D11_USAGE_STAGING;
        desc.BindFlags = 0;
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        desc.MiscFlags = 0;
        let mut readback = None;
        device
            .CreateTexture2D(&desc, None, Some(&mut readback))
            .unwrap();
        let readback = readback.unwrap();
        ctx.CopySubresourceRegion(&readback, 0, 0, 0, 0, &frame.tex, frame.subresource, None);
        let mut map = D3D11_MAPPED_SUBRESOURCE::default();
        ctx.Map(&readback, 0, D3D11_MAP_READ, 0, Some(&mut map))
            .unwrap();
        let ptr = map.pData.cast::<u8>();
        let stride = map.RowPitch as usize;
        let uv_start = stride * desc.Height as usize;
        let result = coords
            .iter()
            .map(|&(x, y)| {
                let x = x as usize;
                let y = y as usize;
                let uv = uv_start + (y / 2) * stride + (x & !1);
                [*ptr.add(y * stride + x), *ptr.add(uv), *ptr.add(uv + 1)]
            })
            .collect();
        ctx.Unmap(&readback, 0);
        result
    }
}

fn percentile(values: &mut [u128], n: usize) -> f64 {
    values.sort_unstable();
    values[(values.len() * n).div_ceil(100) - 1] as f64 / 1000.0
}

#[test]
#[ignore = "requires an enabled Intel GPU; run explicitly for hardware verification"]
fn intel_dxva_existing_decoder() {
    let (device, ctx, name) = create_device("Intel").unwrap();
    assert!(is_intel(&device).unwrap());
    let (w, h) = (640, 480);
    let mut bgra = vec![0; (w * h * 4) as usize];
    let mut yuv = YUVBuffer::new(w as usize, h as usize);
    let mut sw = new_sw_encoder(4_000, FPS).unwrap();
    let mut decoder = MfH264Decoder::new(MfDeviceManager::new(&device).unwrap()).unwrap();
    for frame in 0..6 {
        fill_pattern(&mut bgra, w, h, frame);
        yuv.read_bgra8(BgraSliceU8::new(&bgra, (w as usize, h as usize)));
        let data = sw.encode(&yuv).unwrap().to_vec();
        let gpu = decoder.decode(&data).unwrap().expect("Intel DXVA output");
        assert_eq!((gpu.width, gpu.height), (w, h));
        let values = probes(
            &device,
            &ctx,
            &gpu,
            &[(20, 20), (w - 20, 20), (20, h - 20), (w - 20, h - 20)],
        );
        assert!(
            values[2][0] < values[0][0]
                && values[0][0] < values[1][0]
                && values[1][0] < values[3][0]
        );
        let changing = probes(&device, &ctx, &gpu, &[(200, 20)])[0][0];
        assert_eq!(
            changing > 100,
            frame <= 2,
            "moving color boundary for frame {frame}"
        );
    }
    println!("{name}: 6/6 NV12 DXVA samples, expected colors and moving boundary");
}

#[test]
#[ignore = "requires an enabled Intel GPU; run explicitly for hardware verification"]
fn intel_live_bitrate_changes_payload() {
    let (device, ctx, name) = create_device("Intel").unwrap();
    assert!(is_intel(&device).unwrap());
    let (w, h) = (1280u32, 720u32);
    let texture = create_bgra_texture(&device, w, h).unwrap();
    let mut intel = IntelEncoder::new(&device, &ctx, (w, h), (w, h), 20_000, 30).unwrap();
    let mut pixels = vec![0; (w * h * 4) as usize];
    let mut results = Vec::new();
    let mut restarts = 0;
    for (stage, target) in [20_000, 4_000, 20_000].into_iter().enumerate() {
        if stage != 0 {
            restarts += usize::from(intel.reconfigure_bitrate(&ctx, target).unwrap());
        }
        let mut bytes = 0;
        for frame in 0..12 {
            // Same high-motion workload at every rate, using deterministic 8x8 gray tiles.
            for (y, row) in pixels.chunks_exact_mut(w as usize * 4).enumerate() {
                for (x, tile_row) in row.chunks_exact_mut(8 * 4).enumerate() {
                    let seed = ((y / 8 * 160 + x) as u32 ^ (frame as u32).wrapping_mul(0x9e3779b9))
                        .wrapping_mul(0x85ebca6b);
                    let gray = (seed ^ (seed >> 13)) as u8;
                    for pixel in tile_row.chunks_exact_mut(4) {
                        pixel.copy_from_slice(&[gray, gray, gray, 255]);
                    }
                }
            }
            unsafe {
                ctx.UpdateSubresource(&texture, 0, None, pixels.as_ptr().cast(), w * 4, 0);
            }
            let (payload, _) = intel.encode(&texture, frame == 0).unwrap();
            if frame >= 4 {
                bytes += payload.len();
            }
        }
        results.push(bytes);
    }
    println!(
        "{name} live targets 20/4/20 Mbps, bytes over 8 frames each: {results:?}, MFT restarts: {restarts}"
    );
    assert!(results[1] * 10 < results[0] * 9 && results[1] * 10 < results[2] * 9);
}

#[test]
#[ignore = "requires an enabled Intel GPU; run explicitly for hardware verification"]
fn intel_quick_sync_round_trip() {
    let (device, ctx, name) = create_device("Intel").unwrap();
    assert!(is_intel(&device).unwrap());
    let mut decoder = MfH264Decoder::new(MfDeviceManager::new(&device).unwrap()).unwrap();
    for (src, size) in [
        ((1920, 1080), (1920, 1080)),
        ((2560, 1440), (2560, 1440)),
        ((3840, 2160), (3840, 2160)),
        ((1601, 1201), (958, 720)),
    ] {
        let (w, h) = src;
        let (out_w, out_h) = size;
        let texture = create_bgra_texture(&device, w, h).unwrap();
        let mut intel = IntelEncoder::new(&device, &ctx, src, size, KBPS, FPS)
            .unwrap_or_else(|e| panic!("{src:?} -> {size:?}: {e:#}"));
        let mut bgra = vec![0; (w * h * 4) as usize];
        let mut hw_us = Vec::new();
        let mut cpu_us = Vec::new();
        let mut keyframes = 0;
        for frame in 0..12 {
            fill_pattern(&mut bgra, w, h, frame);
            let key = matches!(frame, 0 | 6);
            let start = Instant::now();
            unsafe {
                ctx.UpdateSubresource(&texture, 0, None, bgra.as_ptr().cast(), w * 4, 0);
            }
            let (data, actual_key) = intel
                .encode(&texture, key)
                .unwrap_or_else(|e| panic!("{size:?} frame {frame}: {e:#}"));
            let elapsed = start.elapsed().as_micros();
            if frame >= 2 {
                hw_us.push(elapsed);
            }
            if key {
                assert!(actual_key);
                let nal_types: Vec<_> = openh264::nal_units(&data)
                    .map(|nal| nal.iter().copied().find(|&b| b != 0).unwrap())
                    .collect();
                assert!(nal_types.iter().all(|&b| b == 1));
                assert!(
                    data.windows(5)
                        .any(|n| n[..4] == [0, 0, 0, 1] && n[4] & 31 == 7)
                );
                assert!(
                    data.windows(5)
                        .any(|n| n[..4] == [0, 0, 0, 1] && n[4] & 31 == 8)
                );
                keyframes += 1;
            }
            let gpu = decoder.decode(&data).unwrap().expect("Intel DXVA output");
            assert_eq!((gpu.width, gpu.height), size);
            let boundary = (w / 4 + 80) * out_w / w;
            let pixels = probes(
                &device,
                &ctx,
                &gpu,
                &[
                    (out_w / 8, out_h / 4),
                    (7 * out_w / 8, out_h / 4),
                    (out_w / 8, 3 * out_h / 4),
                    (7 * out_w / 8, 3 * out_h / 4),
                    (boundary, out_h / 4),
                ],
            );
            let expected = [
                [54, 99, 255],
                [182, 30, 12],
                [18, 255, 116],
                [255, 128, 128],
            ];
            for (actual, expected) in pixels[..4].iter().zip(expected) {
                for (&value, target) in actual.iter().zip(expected) {
                    assert!(
                        i32::from(value).abs_diff(target) <= 12,
                        "{src:?} -> {size:?} frame {frame}: expected {expected:?}, got {actual:?}"
                    );
                }
            }
            if frame <= 3 || frame >= 8 {
                assert_eq!(
                    pixels[4][0] > 100,
                    frame <= 3,
                    "moving boundary frame {frame}"
                );
            }
        }
        // Run the software samples separately so the hardware timing is not affected
        // by a long CPU encode between two hardware submissions.
        if src == size {
            let mut sw = new_sw_encoder(KBPS, FPS).unwrap();
            let mut yuv = YUVBuffer::new(w as usize, h as usize);
            for frame in 0..12 {
                fill_pattern(&mut bgra, w, h, frame);
                let start = Instant::now();
                if matches!(frame, 0 | 6) {
                    sw.force_intra_frame();
                }
                yuv.read_bgra8(BgraSliceU8::new(&bgra, (w as usize, h as usize)));
                assert!(!sw.encode(&yuv).unwrap().to_vec().is_empty());
                if frame >= 2 {
                    cpu_us.push(start.elapsed().as_micros());
                }
            }
        }
        let p50 = percentile(&mut hw_us, 50);
        let p95 = percentile(&mut hw_us, 95);
        let cpu = if cpu_us.is_empty() {
            String::new()
        } else {
            format!(
                ", OpenH264 p50={:.2} ms p95={:.2} ms",
                percentile(&mut cpu_us, 50),
                percentile(&mut cpu_us, 95)
            )
        };
        println!(
            "{name} {src:?} -> {size:?} @{FPS}: Intel p50={p50:.2} ms p95={p95:.2} ms{cpu}, DXVA 12/12, IDR+SPS/PPS {keyframes}/2"
        );
    }
}
