use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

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
