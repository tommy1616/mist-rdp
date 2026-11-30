use anyhow::Result;
use mist_stream::{capture::*, nvenc::*};
use std::time::{Duration, Instant};

fn pct(v: &mut Vec<u64>, p: f64) -> u64 {
    v.sort();
    if v.is_empty() { return 0; }
    v[((v.len() as f64 - 1.0) * p) as usize]
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let get = |k: &str, d: &str| a.iter().position(|x| x == k).and_then(|i| a.get(i + 1).cloned()).unwrap_or(d.into());
    for (i, n, o) in list_adapters()? {
        println!("adapter {i}: {n} (output: {o})");
    }
    let (dev, ctx, name) = create_device("NVIDIA")?;
    println!("device on {name}");
    let caps = Encoder::query_caps(&dev)?;
    println!("{caps:#?}");
    if a.get(1).map(|s| s.as_str()) != Some("bench") {
        return Ok(());
    }
    let codec = if get("--codec", "h264") == "hevc" { Codec::Hevc } else { Codec::H264 };
    let secs: u64 = get("--seconds", "10").parse()?;
    let kbps: u32 = get("--bitrate", "8000").parse()?;
    let w: u32 = get("--w", "1920").parse()?;
    let h: u32 = get("--h", "1080").parse()?;
    let preset: u8 = get("--preset", "1").parse()?;
    let mut st = Settings::low_latency(codec, w, h);
    st.bitrate_kbps = kbps;
    st.preset = preset;
    let mut src = Synthetic::new(dev.clone(), ctx, w, h)?;
    let mut enc = Encoder::new(&dev, st)?;
    let reg = enc.register(&src.tex)?;
    let (mut up, mut sub, mut lock, mut tot, mut sizes) = (vec![], vec![], vec![], vec![], vec![]);
    let start = Instant::now();
    let tick = Duration::from_micros(16_667);
    let mut next = start;
    let mut n = 0u64;
    while start.elapsed() < Duration::from_secs(secs) {
        let t0 = Instant::now();
        src.step();
        let t1 = Instant::now();
        let (d, t) = enc.encode(&reg, n, n == 0)?;
        let t2 = Instant::now();
        up.push((t1 - t0).as_micros() as u64);
        sub.push(t.submit_us);
        lock.push(t.lock_us);
        tot.push((t2 - t1).as_micros() as u64);
        sizes.push(d.len() as u64);
        n += 1;
        next += tick;
        let now = Instant::now();
        if next > now { std::thread::sleep(next - now); } else { next = now; }
    }
    let el = start.elapsed().as_secs_f64();
    let bytes: u64 = sizes.iter().sum();
    println!("--- bench {codec:?} {w}x{h} target {kbps}kbps preset P{preset} ---");
    println!("frames {n} in {el:.1}s = {:.1} fps", n as f64 / el);
    println!("avg bitrate {:.0} kbps, frame size avg {} B max {} B", bytes as f64 * 8.0 / el / 1000.0, bytes / n.max(1), sizes.iter().max().unwrap());
    for (nm, v) in [("synthetic upload", &mut up), ("enc submit(map+encode)", &mut sub), ("enc lock(wait hw)", &mut lock), ("enc total", &mut tot)] {
        println!("{nm:24} p50 {:>6} us  p95 {:>6} us  max {:>6} us", pct(v, 0.5), pct(v, 0.95), pct(v, 1.0));
    }
    Ok(())
}
