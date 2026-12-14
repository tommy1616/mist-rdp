use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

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
        let candidates = if opts.relays.is_empty() {
            legacy.collect::<Vec<_>>()
        } else {
            opts.relays.iter().map(String::as_str).collect()
        };
        let mut last_error = ("invalid_relay".into(), "中繼清單為空，請輸入區網 IP".into());
        let id = opts.device_id.as_deref();
        let id_bytes = id.map(|raw| {
            host_config::connect_device_id_bytes(raw)
                .ok_or_else(|| ("invalid_device_id".into(), "裝置 ID 必須是 6 或 8 位數".into()))
        }).transpose()?;
        for relay in candidates {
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
        result = tokio::time::timeout(Duration::from_secs(15), connecting) => match result {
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

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[tokio::test]
    async fn offline_target_advances_to_the_next_relay() {
        use crate::host_config::ViewerLaunchOpts;
        use tokio::net::UdpSocket;

        async fn offline_relay() -> (String, tokio::task::JoinHandle<()>) {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap().to_string();
            let task = tokio::spawn(async move {
                let mut buffer = [0u8; 128];
                let (length, source) = socket.recv_from(&mut buffer).await.unwrap();
                assert!(length >= 12);
                assert_eq!(&buffer[..10], b"rv48291763");
                socket.send_to(b"QO", source).await.unwrap();
            });
            (address, task)
        }

        let (first, first_task) = offline_relay().await;
        let (second, second_task) = offline_relay().await;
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
