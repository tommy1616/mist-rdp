use std::sync::{
    atomic::{AtomicBool, AtomicI64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[cfg(any(windows, target_os = "macos", test))]
const RELAY_LOOKUP_WINDOW: Duration = Duration::from_millis(1200);
#[cfg(any(windows, target_os = "macos", test))]
const RELAY_LOOKUP_RETRY_AFTER: Duration = Duration::from_millis(400);

/// Result of the lightweight parallel relay lookup for a target host ID.
#[cfg(any(windows, target_os = "macos", test))]
#[derive(Debug, Default)]
struct RelayRanking {
    /// Candidates ordered best-first: a `QP`-confirmed relay first when `online`,
    /// then unconfirmed candidates, then relays that explicitly replied `QO`.
    order: Vec<String>,
    /// At least one relay confirmed the target host with `QP`.
    #[cfg_attr(not(test), allow(dead_code))]
    online: bool,
    /// Every resolvable candidate explicitly replied `QO` without any `QP`.
    all_offline: bool,
}

/// Queries all candidate relays in parallel with `<reg_prefix> 'v' <id> <tag_le>`
/// and ranks them without waiting for silent relays once one answers `QP`.
#[cfg(any(windows, target_os = "macos", test))]
async fn rank_relays_for_host(candidates: &[String], id_bytes: &[u8]) -> RelayRanking {
    use crate::net;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    let unchanged = || RelayRanking {
        order: candidates.to_vec(),
        online: false,
        all_offline: false,
    };
    let Ok((reg_prefix, _)) = net::viewer_v2_prefixes(id_bytes) else {
        return unchanged();
    };

    // Resolve all candidates concurrently so one slow DNS lookup cannot hold up the rest.
    let mut set = tokio::task::JoinSet::new();
    for (index, relay) in candidates.iter().enumerate() {
        let relay = relay.clone();
        set.spawn(async move { (index, net::resolve_relay(&relay).await.ok()) });
    }
    let mut resolved: Vec<Option<SocketAddr>> = vec![None; candidates.len()];
    while let Some(joined) = set.join_next().await {
        if let Ok((index, Some(addr))) = joined {
            resolved[index] = Some(addr);
        }
    }
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
        return unchanged();
    };

    let mut by_addr: HashMap<SocketAddr, Vec<usize>> = HashMap::new();
    for (index, addr) in resolved.iter().enumerate() {
        if let Some(addr) = addr {
            by_addr.entry(*addr).or_default().push(index);
        }
    }
    if by_addr.is_empty() {
        return unchanged();
    }

    let tag: u16 = rand::Rng::gen_range(&mut rand::rngs::OsRng, 1..=u16::MAX);
    let mut query = Vec::with_capacity(2 + id_bytes.len() + 2);
    query.push(reg_prefix);
    query.push(b'v');
    query.extend_from_slice(id_bytes);
    query.extend_from_slice(&tag.to_le_bytes());
    for addr in by_addr.keys() {
        let _ = socket.send_to(&query, addr).await;
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Probe {
        Pending,
        Offline,
    }
    let mut status = vec![Probe::Pending; candidates.len()];
    let mut pending = by_addr.len();

    let ordered = |winner: Option<&[usize]>, status: &[Probe]| -> Vec<String> {
        let mut order = Vec::with_capacity(candidates.len());
        if let Some(winner) = winner {
            for &index in winner {
                order.push(candidates[index].clone());
            }
        }
        for (index, candidate) in candidates.iter().enumerate() {
            if winner.is_some_and(|w| w.contains(&index)) {
                continue;
            }
            if status[index] != Probe::Offline {
                order.push(candidate.clone());
            }
        }
        for (index, candidate) in candidates.iter().enumerate() {
            if winner.is_some_and(|w| w.contains(&index)) {
                continue;
            }
            if status[index] == Probe::Offline {
                order.push(candidate.clone());
            }
        }
        order
    };

    let start = Instant::now();
    let deadline = start + RELAY_LOOKUP_WINDOW;
    let retry_at = start + RELAY_LOOKUP_RETRY_AFTER;
    let mut retried = false;
    let mut buf = [0u8; 512];
    while pending > 0 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if !retried && now >= retry_at {
            for (addr, indices) in &by_addr {
                if indices.iter().any(|&i| status[i] == Probe::Pending) {
                    let _ = socket.send_to(&query, addr).await;
                }
            }
            retried = true;
        }
        let wake = if retried { deadline } else { deadline.min(retry_at) };
        let wait = wake.saturating_duration_since(Instant::now());
        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let Some(indices) = by_addr.get(&from) else {
                    continue;
                };
                if n < 2 || buf[0] != b'Q' {
                    continue;
                }
                match buf[1] {
                    b'P' if n >= 4 && u16::from_le_bytes([buf[2], buf[3]]) == tag => {
                        return RelayRanking {
                            order: ordered(Some(indices), &status),
                            online: true,
                            all_offline: false,
                        };
                    }
                    b'O' => {
                        let mut newly_offline = false;
                        for &index in indices {
                            if status[index] == Probe::Pending {
                                status[index] = Probe::Offline;
                                newly_offline = true;
                            }
                        }
                        if newly_offline {
                            pending = pending.saturating_sub(1);
                        }
                        if pending == 0 {
                            return RelayRanking {
                                order: ordered(None, &status),
                                online: false,
                                all_offline: true,
                            };
                        }
                    }
                    _ => {}
                }
            }
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }
    RelayRanking {
        order: ordered(None, &status),
        online: false,
        all_offline: false,
    }
}

/// Dial a literal MistStream direct target (`IP:port`). Shared by the windowed viewer and the
/// headless automation viewer. Cancellation commands arriving while connecting abort the dial.
#[cfg(any(windows, target_os = "macos", test))]
pub async fn dial_direct_host(
    direct: &str,
    commands: Option<&mut mpsc::UnboundedReceiver<crate::host_config::ViewerStdinCmd>>,
) -> Result<(quinn::Connection, quinn::Endpoint), (String, String)> {
    dial_direct_host_with_timeout(direct, commands, Duration::from_secs(12)).await
}

/// Same as [`dial_direct_host`] with an explicit connect timeout (the headless automation viewer
/// uses a tunable timeout so reconnect retries are not blocked for 12 s per attempt).
#[cfg(any(windows, target_os = "macos", test))]
pub async fn dial_direct_host_with_timeout(
    direct: &str,
    commands: Option<&mut mpsc::UnboundedReceiver<crate::host_config::ViewerStdinCmd>>,
    connect_timeout: Duration,
) -> Result<(quinn::Connection, quinn::Endpoint), (String, String)> {
    use crate::host_config::ViewerStdinCmd;

    let addr = direct.parse::<std::net::SocketAddr>().map_err(|_| {
        (
            "invalid_direct".to_string(),
            format!("無效的直連位址: {direct}"),
        )
    })?;
    let endpoint = crate::net::client_endpoint_for(addr).map_err(|e| {
        (
            "connect_failed".to_string(),
            format!("建立直連端點失敗: {e}"),
        )
    })?;
    let connecting = endpoint.connect(addr, "mist").map_err(|e| {
        (
            "connect_failed".to_string(),
            format!("建立直連端點失敗: {e}"),
        )
    })?;
    let dial_fut = async {
        match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(e)) => Err((
                "connect_failed".to_string(),
                format!("直連主機失敗: {e}"),
            )),
            Err(_) => Err((
                "connect_timeout".to_string(),
                "連線主機逾時，請確認目標電腦已開啟且網路可達".to_string(),
            )),
        }
    };
    if let Some(rx) = commands {
        tokio::select! {
            res = dial_fut => res.map(|conn| (conn, endpoint)),
            cmd = rx.recv() => match cmd {
                Some(ViewerStdinCmd::CancelAuth) | Some(ViewerStdinCmd::Disconnect) => {
                    endpoint.close(0u32.into(), b"cancelled");
                    Err(("cancelled".into(), "已取消連線".into()))
                }
                _ => Err(("connect_failed".into(), "連線已中止".into())),
            }
        }
    } else {
        dial_fut.await.map(|conn| (conn, endpoint))
    }
}

#[cfg(any(windows, target_os = "macos", test))]
pub async fn dial_relays(
    opts: &crate::host_config::ViewerLaunchOpts,
    commands: Option<&mut mpsc::UnboundedReceiver<crate::host_config::ViewerStdinCmd>>,
) -> Result<(quinn::Connection, crate::net::ShimStatus, quinn::Endpoint), (String, String)> {
    use crate::host_config::{self, ViewerStdinCmd};

    let cancel = async {
        if let Some(commands) = commands {
            while let Some(command) = commands.recv().await {
                if matches!(command, ViewerStdinCmd::CancelAuth | ViewerStdinCmd::Disconnect) {
                    return;
                }
            }
        }
        std::future::pending::<()>().await
    };
    let connect = async {
        let legacy = opts.relay.as_deref().into_iter().filter(|relay| !relay.trim().is_empty());
        let candidates: Vec<String> = if opts.relays.is_empty() {
            legacy.map(str::to_string).collect()
        } else {
            opts.relays.clone()
        };
        let mut last_error = ("invalid_relay".into(), "中繼清單為空，請輸入區網 IP".into());
        let id = opts.device_id.as_deref();
        let id_bytes = id.map(|raw| {
            host_config::connect_device_id_bytes(raw)
                .ok_or_else(|| ("invalid_device_id".into(), "裝置 ID 必須是 6 或 8 位數".into()))
        }).transpose()?;
        let ordered = if let Some(bytes) = id_bytes.as_deref()
            && candidates.len() > 1
        {
            let ranking = rank_relays_for_host(&candidates, bytes).await;
            if ranking.all_offline {
                return Err((
                    "host_offline".into(),
                    format!(
                        "裝置 {} 目前離線",
                        host_config::format_device_id(id.unwrap_or_default())
                    ),
                ));
            }
            ranking.order
        } else {
            candidates
        };
        for relay in &ordered {
            match dial_one_relay(relay, id, id_bytes.as_deref()).await {
                Ok(connection) => return Ok(connection),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    };
    tokio::select! {
        biased;
        _ = cancel => Err(("cancelled".into(), "已取消連線".into())),
        result = connect => result,
    }
}

#[cfg(any(windows, target_os = "macos", test))]
async fn dial_one_relay(
    relay: &str,
    id: Option<&str>,
    id_bytes: Option<&[u8]>,
) -> Result<(quinn::Connection, crate::net::ShimStatus, quinn::Endpoint), (String, String)> {
    use crate::net;

    let remote = net::resolve_relay(relay)
        .await
        .map_err(|err| ("invalid_relay".into(), format!("中繼伺服器 {relay}: {err}")))?;
    let (local, status) = match id_bytes {
        Some(id_bytes) => net::shim_viewer_v2_any(remote, id_bytes).await,
        None => net::shim_with_status(remote, b'V', None).await,
    }.map_err(|err| ("relay_error".into(), format!("中繼連線失敗: {err}")))?;
    let endpoint = net::shim_client_endpoint()
        .map_err(|err| ("connect_failed".into(), format!("建立 QUIC 端點失敗: {err}")))?;
    let connecting = endpoint.connect(local, "mist")
        .map_err(|err| ("connect_failed".into(), format!("建立 QUIC 端點失敗: {err}")))?;
    let offline = async {
        let mut since = None;
        loop {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if status.is_host_offline() {
                if since.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(1200) {
                    return;
                }
            } else {
                since = None;
            }
        }
    };
    let conn = tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(8), connecting) => match result {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(err)) => Err(("connect_failed".into(), format!("建立 QUIC 連線失敗: {err}"))),
            Err(_) => Err(("connect_timeout".into(), "無法連上目標電腦（逾時），請確認對方服務與裝置 ID".into())),
        },
        _ = offline => Err((
            "host_offline".into(),
            format!("裝置 {} 目前離線", crate::host_config::format_device_id(id.unwrap_or_default())),
        )),
    }?;
    Ok((conn, status, endpoint))
}

#[cfg(any(windows, target_os = "macos", test))]
/// Runs clock sync in the background so it never blocks the first video frame.
pub fn spawn_clock_sync(
    conn: quinn::Connection,
    host_offset_us: Arc<AtomicI64>,
) -> tokio::task::JoinHandle<()> {
    use crate::net;
    tokio::spawn(async move {
        let mut best = (u64::MAX, 0i64);
        for _ in 0..6 {
            let probe = async {
                let (mut s, mut r) = conn.open_bi().await.ok()?;
                let t0 = net::now_us();
                let mut req = [0u8; 9];
                req[0] = net::BI_CLOCK_SYNC;
                req[1..9].copy_from_slice(&t0.to_le_bytes());
                s.write_all(&req).await.ok()?;
                s.finish().ok()?;
                let mut b = [0u8; 8];
                r.read_exact(&mut b).await.ok()?;
                let t3 = net::now_us();
                let th = u64::from_le_bytes(b);
                let rtt = t3.saturating_sub(t0);
                Some((rtt, th as i64 - (t0 + rtt / 2) as i64))
            };
            match tokio::time::timeout(Duration::from_secs(2), probe).await {
                Ok(Some((rtt, offset))) => {
                    if rtt < best.0 {
                        best = (rtt, offset);
                    }
                }
                _ => break,
            }
        }
        if best.0 < u64::MAX {
            host_offset_us.store(best.1, Ordering::Relaxed);
            eprintln!("[viewer] clock sync: min rtt {} us, offset {} us", best.0, best.1);
        }
    })
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    /// Local UDP mock that replies to the first v2 lookup query and validates its format.
    async fn mock_relay(reply: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::net::UdpSocket;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            let (length, source) = socket.recv_from(&mut buffer).await.unwrap();
            assert!(length >= 12);
            assert_eq!(&buffer[..10], b"rv48291763");
            let tag = [buffer[10], buffer[11]];
            let mut packet = reply.to_vec();
            if reply.starts_with(b"QP") {
                packet.extend_from_slice(&tag);
            }
            socket.send_to(&packet, source).await.unwrap();
        });
        (address, task)
    }

    #[tokio::test]
    async fn silent_first_relay_ranks_online_second_first() {
        use tokio::net::UdpSocket;

        // Bound but never responding: stays silent for the whole lookup window.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = silent.local_addr().unwrap().to_string();
        let (second, second_task) = mock_relay(b"QP").await;
        let candidates = vec![first.clone(), second.clone()];
        let started = Instant::now();
        let ranking = rank_relays_for_host(&candidates, b"48291763").await;
        assert!(ranking.online);
        assert_eq!(ranking.order[0], second);
        assert_eq!(ranking.order[1], first);
        assert!(started.elapsed() < Duration::from_secs(1));
        second_task.await.unwrap();
        drop(silent);
    }

    #[tokio::test]
    async fn offline_first_relay_immediately_selects_online_second() {
        let (first, first_task) = mock_relay(b"QO").await;
        let (second, second_task) = mock_relay(b"QP").await;
        let candidates = vec![first.clone(), second.clone()];
        let started = Instant::now();
        let ranking = rank_relays_for_host(&candidates, b"48291763").await;
        assert!(ranking.online);
        assert!(!ranking.all_offline);
        assert_eq!(ranking.order[0], second);
        assert_eq!(ranking.order[1], first);
        assert!(started.elapsed() < Duration::from_millis(900));
        first_task.await.unwrap();
        second_task.await.unwrap();
    }

    #[tokio::test]
    async fn retry_recovers_after_dropped_first_lookup_packet() {
        use tokio::net::UdpSocket;

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = silent.local_addr().unwrap().to_string();

        let flaky = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = flaky.local_addr().unwrap().to_string();
        let flaky_task = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            // Drop first packet, answer the 400ms retry with QP.
            let _ = flaky.recv_from(&mut buffer).await.unwrap();
            let (length, source) = flaky.recv_from(&mut buffer).await.unwrap();
            assert!(length >= 12);
            let packet = [b'Q', b'P', buffer[10], buffer[11]];
            flaky.send_to(&packet, source).await.unwrap();
        });

        let candidates = vec![first.clone(), second.clone()];
        let ranking = rank_relays_for_host(&candidates, b"48291763").await;
        assert!(ranking.online);
        assert_eq!(ranking.order[0], second);
        flaky_task.await.unwrap();
        drop(silent);
    }

    #[tokio::test]
    async fn all_relays_offline_is_reported_fast() {
        let (first, first_task) = mock_relay(b"QO").await;
        let (second, second_task) = mock_relay(b"QO").await;
        let candidates = vec![first, second];
        let started = Instant::now();
        let ranking = rank_relays_for_host(&candidates, b"48291763").await;
        assert!(!ranking.online);
        assert!(ranking.all_offline);
        assert!(started.elapsed() < Duration::from_secs(1));
        first_task.await.unwrap();
        second_task.await.unwrap();
    }

    #[tokio::test]
    async fn offline_target_advances_to_the_next_relay() {
        use crate::host_config::ViewerLaunchOpts;

        let (first, first_task) = mock_relay(b"QO").await;
        let (second, second_task) = mock_relay(b"QO").await;
        let mut opts = ViewerLaunchOpts::default();
        opts.device_id = Some("48291763".into());
        opts.relays = vec![first, second];
        let result = tokio::time::timeout(Duration::from_secs(6), dial_relays(&opts, None))
            .await.expect("relay failover must not wait for QUIC timeouts");
        assert!(matches!(result, Err((ref code, _)) if code == "host_offline"));
        assert!(first_task.is_finished() && second_task.is_finished());
        first_task.await.unwrap();
        second_task.await.unwrap();
    }
}

// Each transport gets a fresh queue. Drop input until the new desktop has a frame.
pub(crate) struct Input<T>(Mutex<Option<(mpsc::UnboundedSender<T>, bool)>>);

impl<T> Input<T> {
    pub fn new() -> Self {
        Self(Mutex::new(None))
    }

    pub fn begin(&self) -> mpsc::UnboundedReceiver<T> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.0.lock().unwrap() = Some((tx, false));
        rx
    }

    pub fn ready(&self) -> bool {
        if let Some((_, ready)) = self.0.lock().unwrap().as_mut() {
            return !std::mem::replace(ready, true);
        }
        false
    }

    pub fn end(&self) {
        self.0.lock().unwrap().take();
    }

    pub fn send(&self, event: T) -> Result<(), ()> {
        match self.0.lock().unwrap().as_ref() {
            Some((tx, true)) => tx.send(event).map_err(|_| ()),
            _ => Err(()),
        }
    }
}

// Input failure must end the video loop too. A static desktop may be idle after
// its first frame, so only impose an initial-frame deadline and partial-read limits.
pub async fn supervise(
    mut input: tokio::task::JoinHandle<()>,
    video: impl std::future::Future<Output = ()>,
    frames: &std::sync::atomic::AtomicU64,
) {
    let initial = frames.load(Ordering::Relaxed);
    let deadline = async {
        tokio::time::sleep(Duration::from_secs(20)).await;
        if frames.load(Ordering::Relaxed) != initial {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = video => {}
        _ = deadline => eprintln!("[viewer] no initial frame"),
        _ = &mut input => {
            eprintln!("[viewer] input stream ended; closing session");
            return;
        }
    }
    input.abort();
    let _ = input.await;
}

pub async fn stopped(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Default)]
pub struct Recovery {
    misses: u8,
    last_request: Option<Instant>,
}

impl Recovery {
    pub fn fallback(&mut self, decoded: bool) -> bool {
        if decoded {
            self.misses = 0;
            return false;
        }
        self.misses += 1;
        if self.misses < 12 {
            return false;
        }
        self.misses = 0;
        self.last_request = None;
        true
    }

    pub fn request(&mut self, tx: &mpsc::Sender<[u8; crate::net::EV]>, now: u64) {
        if self
            .last_request
            .is_some_and(|t| t.elapsed() < Duration::from_millis(500))
        {
            return;
        }
        if tx
            .try_send(crate::net::pack_request_keyframe_ev(now))
            .is_ok()
        {
            self.last_request = Some(Instant::now());
        }
    }
}

#[test]
fn reconnect_discards_pending_and_offline_events() {
    let queue = Input::new();
    let _old = queue.begin();
    assert!(queue.ready());
    assert!(!queue.ready());
    queue.send(1).unwrap();
    queue.end();
    assert!(queue.send(2).is_err());
    let mut next = queue.begin();
    assert!(queue.send(3).is_err());
    queue.ready();
    queue.send(4).unwrap();
    assert_eq!(next.try_recv(), Ok(4));
    assert!(next.try_recv().is_err());
}

#[test]
fn decoder_fallback_needs_consecutive_misses() {
    let mut r = Recovery::default();
    for _ in 0..11 {
        assert!(!r.fallback(false));
    }
    assert!(!r.fallback(true));
    for _ in 0..11 {
        assert!(!r.fallback(false));
    }
    assert!(r.fallback(false));
}

#[tokio::test]
async fn broken_input_cancels_stalled_video() {
    let frames = std::sync::atomic::AtomicU64::new(0);
    tokio::time::timeout(
        Duration::from_secs(1),
        supervise(tokio::spawn(async {}), std::future::pending(), &frames),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_video_cancels_input() {
    let frames = std::sync::atomic::AtomicU64::new(0);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    supervise(
        tokio::spawn(async move {
            let _keep_alive = tx;
            std::future::pending::<()>().await;
        }),
        async {},
        &frames,
    )
    .await;
    assert!(rx.await.is_err());
}
