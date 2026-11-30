use anyhow::Result;
use mist_stream::keymap::ClientKeyMapper;
use mist_stream::net::*;
use openh264::decoder::Decoder;
use openh264::formats::YUVSource;
use std::time::{Duration, Instant};

fn pct(v: &mut Vec<u64>, p: f64) -> u64 {
    v.sort();
    if v.is_empty() {
        return 0;
    }
    v[((v.len() as f64 - 1.0) * p) as usize]
}

type Slot = std::sync::Arc<std::sync::Mutex<Option<(u64, usize, usize, Vec<u32>)>>>;

fn main() -> Result<()> {
    let slot: Slot = Default::default();
    let pres: std::sync::Arc<std::sync::Mutex<Vec<u64>>> = Default::default();
    let (s2, show) = (slot.clone(), std::env::var("MIST_SHOW").is_ok());
    let h = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(s2, show))
    });
    #[cfg(target_os = "macos")]
    if show {
        let mut win: Option<minifb::Window> = None;
        let mut buf = None;
        while !h.is_finished() {
            let f = slot.lock().unwrap().take();
            if let Some((t_cap, w, hh, px)) = f {
                if win.is_none() {
                    let mut o = minifb::WindowOptions::default();
                    o.resize = true;
                    o.scale_mode = minifb::ScaleMode::AspectRatioStretch;
                    win = Some(minifb::Window::new("Mist", w, hh, o)?);
                }
                if let Some(wd) = win.as_mut() {
                    wd.update_with_buffer(&px, w, hh)?;
                }
                pres.lock().unwrap().push(now_us().saturating_sub(t_cap));
                buf = Some(px);
            } else if let Some(wd) = win.as_mut() {
                wd.update();
                std::thread::sleep(Duration::from_micros(500));
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        let _ = buf;
    }
    let r = h.join().unwrap();
    let mut v = std::mem::take(&mut *pres.lock().unwrap());
    if !v.is_empty() {
        println!(
            "{:28} n {} p50 {:>6} us  p95 {:>6} us  p99 {:>6} us  max {:>6} us",
            "capture -> window updated",
            v.len(),
            pct(&mut v, 0.5),
            pct(&mut v, 0.95),
            pct(&mut v, 0.99),
            pct(&mut v, 1.0)
        );
    }
    r
}

async fn run(slot: Slot, show: bool) -> Result<()> {
    let _ = (&slot, show);
    let a: Vec<String> = std::env::args().collect();
    let get = |k: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned());
    let secs: u64 = get("--seconds")
        .or_else(|| std::env::var("MIST_SECONDS").ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let conn = if a.get(1).map(|s| s.as_str()) == Some("--relay") {
        let relay = &a[2];
        println!("viewer dialing host via relay {relay}");
        let la = shim(resolve_relay(&relay).await?, b'V', None).await?;
        client_endpoint()?.connect(la, "mist")?.await?
    } else if a.get(1).map(|s| s.as_str()) == Some("--listen") {
        let port = a.get(2).cloned().unwrap_or("7700".into());
        let ep = server_endpoint(format!("0.0.0.0:{port}").parse()?)?;
        println!("viewer listening on {port}");
        ep.accept().await.unwrap().await?
    } else {
        let addr = a.get(1).cloned().unwrap_or("127.0.0.1:7700".into());
        client_endpoint()?.connect(addr.parse()?, "mist")?.await?
    };
    println!("connected, rtt {:?}", conn.rtt());

    // clock sync: offset = host_clock - client_clock, from the min-RTT sample of 12 pings
    let mut best = (u64::MAX, 0i64);
    for _ in 0..12 {
        let (mut s, mut r) = conn.open_bi().await?;
        let t0 = now_us();
        let mut req = [0u8; 9];
        req[0] = BI_CLOCK_SYNC;
        req[1..9].copy_from_slice(&t0.to_le_bytes());
        s.write_all(&req).await?;
        s.finish()?;
        let mut b = [0u8; 8];
        r.read_exact(&mut b).await?;
        let t3 = now_us();
        let th = u64::from_le_bytes(b);
        let rtt = t3 - t0;
        if rtt < best.0 {
            best = (rtt, th as i64 - (t0 + rtt / 2) as i64);
        }
    }
    let offset = best.1;
    println!("clock sync: min rtt {} us, host-client offset {} us", best.0, offset);

    // Signal host to start streaming video now that clock sync is complete.
    if let Ok((mut s, mut r)) = conn.open_bi().await {
        let _ = s.write_all(&[BI_START_VIDEO]).await;
        let _ = s.finish();
        let mut ack = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_millis(500), r.read_exact(&mut ack)).await;
    }

    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<[u8; EV]>(32);

    // Input channel: 125 Hz synthetic moves + buttons/keys mapped via ClientKeyMapper
    {
        let c = conn.clone();
        let keytest = std::env::var("MIST_KEYTEST").is_ok();
        tokio::spawn(async move {
            let Ok(mut s) = c.open_uni().await else { return };
            let _ = s.set_priority(10);
            if s.write_all(&[UNI_INPUT]).await.is_err() {
                return;
            }
            let mut mapper = ClientKeyMapper::default();
            if keytest {
                let th = || (now_us() as i64 + offset) as u64;
                let seq: &[(u16, bool)] = &[
                    (0x37, true),  // Cmd -> LCtrl down
                    (0x08, true),  // C down
                    (0x08, true),  // auto-repeat filtered
                    (0x08, false), // C up
                    (0x37, false), // Cmd up
                    (0x7C, true),  // Right arrow (ext) down
                    (0x7C, false), // Right arrow up
                ];
                for &(k, down) in seq {
                    if let Some(pkt) = mapper.on_mac_key(k, down, th()) {
                        let _ = s.write_all(&pkt).await;
                    }
                }
                for pkt in mapper.on_ime_text("小雪快捷鍵測試", th()) {
                    let _ = s.write_all(&pkt).await;
                }
                for pkt in mapper.on_blur(th()) {
                    let _ = s.write_all(&pkt).await;
                }
            }
            let mut n = 0u64;
            let mut tick = tokio::time::interval(Duration::from_millis(8));
            loop {
                tokio::select! {
                    Some(pkt) = ctrl_rx.recv() => {
                        if s.write_all(&pkt).await.is_err() {
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        let th = (now_us() as i64 + offset) as u64;
                        let (x, y) = (
                            32768.0 + (n as f64 * 0.05).cos() * 20000.0,
                            32768.0 + (n as f64 * 0.05).sin() * 20000.0,
                        );
                        let _ = c.send_datagram(pack_ev(EV_MOVE, th, x as i32, y as i32).to_vec().into());
                        if n % 62 == 0 {
                            let th = (now_us() as i64 + offset) as u64;
                            if s.write_all(&pack_ev(EV_BUTTON, th, 0, 1)).await.is_err()
                                || s.write_all(&pack_ev(EV_BUTTON, th, 0, 0)).await.is_err()
                            {
                                break;
                            }
                        }
                        n += 1;
                    }
                }
            }
        });
    }

    let hw = std::env::var("MIST_HW").is_ok();
    #[cfg(target_os = "macos")]
    let mut vt = mist_stream::vtdec::VtDecoder::new(show);
    let mut dec = Decoder::new()?;
    let mut dec_aux = Decoder::new()?;
    println!("decoder: {}", if hw { "VideoToolbox (hardware)" } else { "openh264 (software)" });

    let (mut net, mut decode, mut total) = (vec![], vec![], vec![]);
    let mut last_id = 0u64;
    let mut gaps = 0u64;
    let t_start = Instant::now();
    let mut frames = 0u64;
    let mut decoded_ok = 0u64;
    let mut bytes = 0u64;
    let mut last_dims: Option<(usize, usize)> = None;

    let clip = mist_stream::clip::Clip::new();
    if std::env::var("MIST_CLIP_SEND").is_ok() || std::env::var("MIST_CLIPTEST").is_ok() {
        clip.spawn_sender(conn.clone());
    }
    {
        let (c, clip) = (conn.clone(), clip.clone());
        tokio::spawn(async move {
            while let Ok((send, mut recv)) = c.accept_bi().await {
                let clip = clip.clone();
                tokio::spawn(async move {
                    let mut tag = [0u8; 1];
                    if recv.read_exact(&mut tag).await.is_ok() && tag[0] == BI_FILE_FETCH {
                        clip.handle_file_fetch(send, recv).await;
                    }
                });
            }
        });
    }

    let mut handle_frame = |buf: &[u8]| {
        if buf.len() < HDR {
            return;
        }
        let t_rx = now_us();
        let (id, t_cap, t_enc, flags, raw_data) = unpack_flags(buf);
        let (t_cap, t_enc) = ((t_cap as i64 - offset) as u64, (t_enc as i64 - offset) as u64);
        if frames > 0 && id != last_id + 1 {
            gaps += 1;
            let _ = ctrl_tx.try_send(pack_request_keyframe_ev((now_us() as i64 + offset) as u64));
        }
        last_id = id;
        let (data, aux_opt) = if (flags & FLAG_AVC444) != 0 {
            let Some((m, a)) = unpack_avc444_payload(raw_data) else { return };
            (m, Some(a))
        } else {
            (raw_data, None)
        };
        let d0 = Instant::now();
        #[cfg(target_os = "macos")]
        let ok = if hw {
            match vt.decode(data) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("vt: {e}");
                    false
                }
            }
        } else {
            match dec.decode(data) {
                Ok(Some(yuv)) => {
                    last_dims = Some(yuv.dimensions());
                    true
                }
                _ => false,
            }
        };
        #[cfg(target_os = "macos")]
        if ok && hw && show {
            let mut px = Vec::new();
            if let Some((w, hh)) = vt.copy_bgra(&mut px) {
                last_dims = Some((w, hh));
                *slot.lock().unwrap() = Some((t_cap, w, hh, px));
            }
        }
        #[cfg(not(target_os = "macos"))]
        let ok = match dec.decode(data) {
            Ok(Some(yuv)) => {
                last_dims = Some(yuv.dimensions());
                if let Some(aux_bs) = aux_opt {
                    let _ = dec_aux.decode(aux_bs);
                }
                true
            }
            _ => false,
        };
        let dd = d0.elapsed().as_micros() as u64;
        let t_done = now_us();
        if ok {
            decoded_ok += 1;
            if t_start.elapsed() >= Duration::from_secs(2) {
                net.push(t_rx.saturating_sub(t_enc));
                decode.push(dd);
                total.push(t_done.saturating_sub(t_cap));
            }
        }
        bytes += buf.len() as u64;
        frames += 1;
    };

    let deadline = if secs > 0 { Some(t_start + Duration::from_secs(secs)) } else { None };
    let mut vbuf = Vec::<u8>::with_capacity(512 * 1024);
    loop {
        let next_stream = if let Some(dl) = deadline {
            let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
            match tokio::time::timeout(rem, conn.accept_uni()).await {
                Ok(Ok(s)) => s,
                _ => break,
            }
        } else {
            match conn.accept_uni().await {
                Ok(s) => s,
                Err(_) => break,
            }
        };
        let mut s = next_stream;
        let mut tag = [0u8; 1];
        if s.read_exact(&mut tag).await.is_err() {
            continue;
        }
        match tag[0] {
            UNI_CLIP => {
                if std::env::var("MIST_CLIP_RECV").is_ok() || std::env::var("MIST_CLIPTEST").is_ok() {
                    clip.spawn_receiver(conn.clone(), s);
                }
            }
            UNI_CURSOR => {
                tokio::spawn(async move {
                    let mut discard = [0u8; 4096];
                    while let Ok(Some(_)) = s.read(&mut discard).await {}
                });
            }
            UNI_VIDEO => {
                let (c_aux, clip_aux) = (conn.clone(), clip.clone());
                let aux_task = tokio::spawn(async move {
                    while let Ok(mut aux) = c_aux.accept_uni().await {
                        let mut t = [0u8; 1];
                        if aux.read_exact(&mut t).await.is_err() {
                            continue;
                        }
                        match t[0] {
                            UNI_CLIP => {
                                if std::env::var("MIST_CLIP_RECV").is_ok()
                                    || std::env::var("MIST_CLIPTEST").is_ok()
                                {
                                    clip_aux.spawn_receiver(c_aux.clone(), aux);
                                }
                            }
                            UNI_CURSOR => {
                                tokio::spawn(async move {
                                    let mut discard = [0u8; 4096];
                                    while let Ok(Some(_)) = aux.read(&mut discard).await {}
                                });
                            }
                            _ => {}
                        }
                    }
                });
                let mut len_hdr = [0u8; 4];
                loop {
                    let res = if let Some(dl) = deadline {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                        tokio::time::timeout(rem, s.read_exact(&mut len_hdr)).await
                    } else {
                        Ok(s.read_exact(&mut len_hdr).await)
                    };
                    let Ok(Ok(())) = res else { break };
                    let plen = u32::from_le_bytes(len_hdr) as usize;
                    if plen == 0 || plen > (12 << 20) {
                        break;
                    }
                    vbuf.resize(plen, 0);
                    let r2 = if let Some(dl) = deadline {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                        tokio::time::timeout(rem, s.read_exact(&mut vbuf)).await
                    } else {
                        Ok(s.read_exact(&mut vbuf).await)
                    };
                    let Ok(Ok(())) = r2 else { break };
                    handle_frame(&vbuf);
                }
                aux_task.abort();
                break;
            }
            UNI_FRAME => {
                let buf = if let Some(dl) = deadline {
                    let Some(rem) = dl.checked_duration_since(Instant::now()) else { break };
                    match tokio::time::timeout(rem, s.read_to_end(12 << 20)).await {
                        Ok(Ok(b)) => b,
                        Ok(Err(_)) => continue,
                        Err(_) => break,
                    }
                } else {
                    match s.read_to_end(12 << 20).await {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                };
                handle_frame(&buf);
            }
            _ => {}
        }
    }

    conn.close(0u32.into(), b"done");
    let el = t_start.elapsed().as_secs_f64().max(0.001);
    println!(
        "--- client: {frames} frames ({decoded_ok} decoded, {:?}) in {el:.1}s ({:.1} fps), {:.0} kbps, gaps {gaps}, final_rtt {:?} ---",
        last_dims,
        frames as f64 / el,
        bytes as f64 * 8.0 / el / 1000.0,
        conn.rtt()
    );
    for (nm, v) in [
        ("transport (enc-done -> rx)", &mut net),
        ("decode", &mut decode),
        ("capture -> decoded", &mut total),
    ] {
        println!(
            "{nm:28} p50 {:>6} us  p95 {:>6} us  p99 {:>6} us  max {:>6} us",
            pct(v, 0.5),
            pct(v, 0.95),
            pct(v, 0.99),
            pct(v, 1.0)
        );
    }
    Ok(())
}
