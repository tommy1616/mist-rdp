use super::*;
use ironrdp_egfx::avc444::{Avc444Layout, Yuv444Frame};
use ironrdp_pdu::geometry::ExclusiveRectangle;
use openh264::encoder::{EncodedBitStream, Encoder, EncoderConfig, QpRange, RateControlMode};
use openh264::formats::{YUVBuffer, YUVSlices};

fn hardware(hint: Option<&str>) -> Option<SurfaceDecoders> {
    match MfHardwareContext::new_for_adapter(hint) {
        Ok(hw) => {
            println!("DXVA adapter: {}", hw.adapter_name());
            Some(SurfaceDecoders {
                hardware: RdpHardware::Available(hw),
                ..Default::default()
            })
        }
        Err(err) => {
            assert_ne!(
                std::env::var("MISTRDP_TEST_REQUIRE_HWDEC").as_deref(),
                Ok("1"),
                "required DXVA adapter {hint:?}: {err:#}"
            );
            eprintln!("skipping DXVA adapter {hint:?}: {err:#}");
            None
        }
    }
}

fn assert_hardware(decoders: &SurfaceDecoders, count: usize) {
    assert!(
        matches!(decoders.decoders.get(&decoders.surface),
            Some(SurfaceDecoder::Hardware { frames_decoded, .. }) if *frames_decoded == count),
        "surface {} did not decode {count} frames with DXVA",
        decoders.surface
    );
}

fn encoder() -> Encoder {
    Encoder::with_api_config(
        openh264::OpenH264API::from_source(),
        EncoderConfig::new()
            .rate_control_mode(RateControlMode::Off)
            .skip_frames(false)
            .qp(QpRange::new(10, 14)),
    )
    .unwrap()
}

fn color_bars(width: usize, height: usize, phase: usize) -> YUVBuffer {
    let pixels = width * height;
    let mut yuv = vec![0; pixels * 3 / 2];
    let (y, uv) = yuv.split_at_mut(pixels);
    let (u, v) = uv.split_at_mut(pixels / 4);
    for (row, luma) in y.chunks_exact_mut(width).enumerate() {
        for (col, value) in luma.iter_mut().enumerate() {
            *value = (68 + (row / 32 * 5 + col / 32 * 13 + phase * 3) % 100) as u8;
        }
    }
    for row in 0..height / 2 {
        let start = row * (width / 2);
        let end = start + width / 2;
        // Different chroma at each edge exposes offsets into the padded luma rows.
        let (cb, cr) = if row < height / 4 {
            (90, 168)
        } else {
            (174, 94)
        };
        u[start..end].fill(cb);
        v[start..end].fill(cr);
    }
    YUVBuffer::from_vec(yuv, width, height)
}

fn assert_pixels(actual: &[u8], expected: &[u8], tolerance: u8) {
    assert_eq!(actual.len(), expected.len());
    let (offset, max_error) = actual
        .iter()
        .zip(expected)
        .map(|(&a, &b)| a.abs_diff(b))
        .enumerate()
        .max_by_key(|&(_, error)| error)
        .unwrap();
    assert!(
        max_error <= tolerance,
        "channel mismatch at offset {offset}: {} versus {} (max delta {max_error})",
        actual[offset],
        expected[offset]
    );
}

fn assert_edges(gpu: &DecodedFrame, cpu: &DecodedFrame, width: u32, height: u32) {
    assert_eq!((gpu.width(), gpu.height()), (width, height));
    assert_eq!((cpu.width(), cpu.height()), (width, height));
    for row in [0, 1, height - 2, height - 1] {
        let offset = (row * width * 4) as usize;
        let end = offset + (width * 4) as usize;
        // NV12 and planar SIMD color conversion may round a channel differently.
        assert_pixels(&gpu.data()[offset..end], &cpu.data()[offset..end], 3);
    }
}

#[test]
fn avc420_visible_edges_on_intel_and_default() {
    for hint in [Some("Intel"), None] {
        let Some(mut gpu) = hardware(hint) else {
            continue;
        };
        for (surface, width, height) in [(1, 1920, 1080), (2, 640, 360)] {
            gpu.select_surface(surface);
            let au = encoder()
                .encode(&color_bars(width, height, 0))
                .unwrap()
                .to_vec();
            let actual = gpu.decode_egfx_avc420(&au).unwrap();
            assert_hardware(&gpu, 1);
            let expected = OpenH264Decoder::new().unwrap().decode(&au).unwrap();
            assert_edges(&actual, &expected, width as u32, height as u32);
            let RdpHardware::Available(hardware) = &gpu.hardware else {
                unreachable!()
            };
            let (texture_height, visible_height) = MfNv12Decoder::new(hardware)
                .unwrap()
                .decode_nv12(&au, |nv12| {
                    // Both slices point into the same mapping; the distance exposes luma padding.
                    let row_pitch = nv12.row_pitch as usize;
                    (
                        (nv12.uv.as_ptr() as usize - nv12.y.as_ptr() as usize) / row_pitch,
                        nv12.height,
                    )
                })
                .unwrap()
                .unwrap();
            assert_eq!(visible_height, height as u32);
            assert!(texture_height >= height);
            println!(
                "DXVA edge pixels match OpenH264 at {width}x{height}, texture height {texture_height}"
            );
        }
    }
}

fn encode_view(encoder: &mut Encoder, picture: &Yuv420Frame) -> Vec<u8> {
    let (width, height) = (picture.width() as usize, picture.height() as usize);
    let y: Vec<_> = (0..height)
        .flat_map(|row| picture.luma_row(row).unwrap().iter().copied())
        .collect();
    let u: Vec<_> = (0..height / 2)
        .flat_map(|row| picture.u_row(row).unwrap().iter().copied())
        .collect();
    let v: Vec<_> = (0..height / 2)
        .flat_map(|row| picture.v_row(row).unwrap().iter().copied())
        .collect();
    encoder
        .encode(&YUVSlices::new(
            (&y, &u, &v),
            (width, height),
            (width, width / 2, width / 2),
        ))
        .unwrap()
        .to_vec()
}

#[test]
fn avc444_v1_v2_pair_current_views_on_intel() {
    let Some(mut gpu) = hardware(Some("Intel")) else {
        return;
    };
    let (width, height) = (128, 96);
    let rect = ExclusiveRectangle {
        left: 0,
        top: 0,
        right: width,
        bottom: height,
    };
    for (surface, layout) in [(1, Avc444Layout::V1), (2, Avc444Layout::V2)] {
        gpu.select_surface(surface);
        let (mut encoder, mut software) = (encoder(), OpenH264Decoder::new().unwrap());
        for phase in 0..4 {
            let colors = [
                [185, 76, 88, 255],
                [49, 155, 173, 255],
                [105, 168, 61, 255],
                [121, 91, 185, 255],
            ];
            let mut rgba = Vec::new();
            for row in 0..height {
                let color = colors[(phase + (row >= height / 2) as usize) % colors.len()];
                for _ in 0..width {
                    rgba.extend_from_slice(&color);
                }
            }
            let image = Yuv444Frame::from_rgba(&rgba, width, height).unwrap();
            let (main, aux) = image.split(layout).unwrap();
            let main_au = encode_view(&mut encoder, &main);
            let aux_au = encode_view(&mut encoder, &aux);

            let actual_main = gpu.decode_yuv420(&main_au).unwrap();
            assert_hardware(&gpu, phase * 2 + 1);
            let actual_aux = gpu.decode_yuv420(&aux_au).unwrap();
            assert_hardware(&gpu, phase * 2 + 2);
            let expected_main = software.decode_yuv420(&main_au).unwrap();
            let expected_aux = software.decode_yuv420(&aux_au).unwrap();

            let combine = |main, aux| {
                let mut image = Yuv444Frame::new(width, height);
                image.apply_main_view(main, std::slice::from_ref(&rect));
                image.apply_auxiliary_view(layout, aux, std::slice::from_ref(&rect));
                image.to_rgba(&rect)
            };
            let actual = combine(&actual_main, &actual_aux);
            assert_pixels(&actual, &combine(&expected_main, &expected_aux), 3);
            // Check the source colors inside both bands, away from the compressed edge.
            for row in [8, height - 8] {
                let offset = (usize::from(row) * usize::from(width) + 8) * 4;
                assert_pixels(&actual[offset..offset + 4], &rgba[offset..offset + 4], 12);
            }
        }
        println!("Intel DXVA AVC444 {layout:?}: 4 matched main/aux pairs");
    }
}

fn length_prefixed(bitstream: &EncodedBitStream<'_>) -> Vec<u8> {
    let mut output = Vec::new();
    for layer in (0..bitstream.num_layers()).map(|i| bitstream.layer(i).unwrap()) {
        for i in 0..layer.nal_count() {
            let nal = layer.nal_unit(i).unwrap();
            let payload = nal
                .strip_prefix(&[0, 0, 0, 1])
                .or_else(|| nal.strip_prefix(&[0, 0, 1]))
                .unwrap();
            output.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            output.extend_from_slice(payload);
        }
    }
    output
}

#[test]
fn avc_length_prefix_and_resolution_change_on_nvidia() {
    let Some(mut gpu) = hardware(Some("NVIDIA")) else {
        return;
    };
    let mut cpu = OpenH264Decoder::new().unwrap();
    for (i, (width, height)) in [(640, 360), (1280, 720)].into_iter().enumerate() {
        let au = length_prefixed(&encoder().encode(&color_bars(width, height, i)).unwrap());
        assert!(is_avc_format(&au));
        let actual = gpu.decode_egfx_avc420(&au).unwrap();
        assert_hardware(&gpu, i + 1);
        assert_edges(
            &actual,
            &cpu.decode(&au).unwrap(),
            width as u32,
            height as u32,
        );
    }
    println!("NVIDIA DXVA length-prefixed AVC with 640x360 to 1280x720 stream change");
}

#[test]
fn surfaces_and_first_or_midstream_hardware_failure() {
    let Some(mut gpu) = hardware(Some("Intel")) else {
        return;
    };
    let mut enc = encoder();
    let first = enc.encode(&color_bars(640, 360, 0)).unwrap().to_vec();
    let next = enc.encode(&color_bars(640, 360, 1)).unwrap().to_vec();

    gpu.select_surface(1);
    gpu.decode_egfx_avc420(&first).unwrap();
    gpu.select_surface(2);
    gpu.decode_egfx_avc420(&first).unwrap();
    assert_hardware(&gpu, 1);
    // The RDP session is Send and an async worker can change between access units.
    let worker = std::thread::spawn(move || {
        gpu.select_surface(1);
        gpu.decode_egfx_avc420(&next).unwrap();
        assert_hardware(&gpu, 2);
        (gpu, next)
    });
    let (mut gpu, next) = worker.join().unwrap();
    gpu.forget_surface(2);
    assert!(!gpu.decoders.contains_key(&2));
    gpu.reset();
    assert!(gpu.decoders.is_empty());

    for failure in [Ok(None), Err(anyhow!("injected DXVA failure"))] {
        gpu.select_surface(2);
        let expected = OpenH264Decoder::new().unwrap().decode(&first).unwrap();
        let actual = gpu
            .decode_frame(&first, |_, _| failure, OpenH264Decoder::decode)
            .unwrap();
        assert_eq!(actual.data(), expected.data());
        assert!(matches!(gpu.decoders[&2], SurfaceDecoder::Software(_)));
        gpu.forget_surface(2);
    }

    gpu.select_surface(1);
    gpu.decode_egfx_avc420(&first).unwrap();
    assert_hardware(&gpu, 1);
    assert!(
        gpu.decode_frame(&next, |_, _| Ok(None), OpenH264Decoder::decode)
            .is_err()
    );
    assert!(matches!(gpu.decoders[&1], SurfaceDecoder::Failed));
    assert!(matches!(gpu.hardware, RdpHardware::Disabled));
    gpu.select_surface(2);
    gpu.decode_egfx_avc420(&first).unwrap();
    assert!(matches!(gpu.decoders[&2], SurfaceDecoder::Software(_)));
    gpu.reset();
    gpu.select_surface(1);
    gpu.decode_egfx_avc420(&first).unwrap();
    assert!(matches!(gpu.decoders[&1], SurfaceDecoder::Software(_)));
}

#[test]
fn forced_software() {
    // Spawn the same test with the application override; never mutate the multithreaded test process environment.
    if std::env::var("MISTRDP_RDP_SW_DECODE").as_deref() != Ok("1") {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rdp::hwdec_tests::forced_software",
                "--nocapture",
            ])
            .env("MISTRDP_RDP_SW_DECODE", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let mut software = SurfaceDecoders::default();
    let au = encoder().encode(&color_bars(640, 360, 0)).unwrap().to_vec();
    software.decode_egfx_avc420(&au).unwrap();
    assert!(matches!(software.hardware, RdpHardware::Disabled));
    assert!(matches!(software.decoders[&0], SurfaceDecoder::Software(_)));
}

#[test]
fn intel_1080p_decode_timing() {
    let Some(mut gpu) = hardware(Some("Intel")) else {
        return;
    };
    let mut enc = encoder();
    let frames: Vec<_> = (0..24)
        .map(|phase| enc.encode(&color_bars(1920, 1080, phase)).unwrap().to_vec())
        .collect();
    let mut cpu = OpenH264Decoder::new().unwrap();
    let (mut gpu_times, mut cpu_times) = (Vec::new(), Vec::new());
    for (i, au) in frames.iter().enumerate() {
        let start = Instant::now();
        let actual = gpu.decode_egfx_avc420(au).unwrap();
        let gpu_time = start.elapsed();
        assert_hardware(&gpu, i + 1);
        let start = Instant::now();
        let expected = cpu.decode(au).unwrap();
        let cpu_time = start.elapsed();
        assert_edges(&actual, &expected, 1920, 1080);
        if i >= 4 {
            gpu_times.push(gpu_time);
            cpu_times.push(cpu_time);
        }
    }
    gpu_times.sort_unstable();
    cpu_times.sort_unstable();
    println!(
        "1080p AVC420 decode to RGBA, 20 measured frames: Intel p50 {:.2} ms, p95 {:.2} ms; OpenH264 p50 {:.2} ms, p95 {:.2} ms",
        gpu_times[10].as_secs_f64() * 1_000.,
        gpu_times[18].as_secs_f64() * 1_000.,
        cpu_times[10].as_secs_f64() * 1_000.,
        cpu_times[18].as_secs_f64() * 1_000.,
    );
}
