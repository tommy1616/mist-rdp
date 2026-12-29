use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// High-throughput local loopback WebSocket hub that streams RGBA dirty rects,
/// server pointer shapes, and session status updates to the Tauri WebView with minimal latency.
#[derive(Clone)]
pub struct StreamHub {
    pub port: u16,
    pub token: String,
    tx: broadcast::Sender<Bytes>,
    display: Arc<Mutex<Option<DisplayPeer>>>,
    input: Arc<Mutex<Option<InputSink>>>,
}

struct DisplayPeer {
    id: u64,
    frames: mpsc::UnboundedSender<Bytes>,
    _stop: oneshot::Sender<()>,
    next_frame: u32,
    /// Frames sent but not yet presented, oldest first.
    pending: HashMap<String, VecDeque<(u32, Instant)>>,
}

impl DisplayPeer {
    fn acknowledge(&mut self, bytes: &[u8]) {
        let Some(len) = bytes.get(1..3) else { return };
        let end = 3 + usize::from(u16::from_le_bytes([len[0], len[1]]));
        let Some(sid) = bytes.get(3..end).and_then(|s| std::str::from_utf8(s).ok()) else { return };
        let Some(id) = bytes.get(end..).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes) else { return };
        // The UI presents the newest frame it has, so one acknowledgement covers older ones too.
        if let Some(pending) = self.pending.get_mut(sid) {
            if let Some(at) = pending.iter().position(|(sent, _)| *sent == id) {
                pending.drain(..=at);
            }
        }
    }
}

/// One frame being drawn and one ready behind it: full frame rate without a growing queue.
const MAX_IN_FLIGHT: usize = 2;
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Receives raw input frames sent by the WebView over the same ordered loopback socket.
pub type InputSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Debug, Serialize)]
pub struct SessionStatusPayload<'a> {
    pub session_id: &'a str,
    pub state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'a str>,
    pub message: &'a str,
    pub width: u16,
    pub height: u16,
    pub rtt_ms: Option<u32>,
}

impl StreamHub {
    pub fn set_input_sink(&self, sink: InputSink) {
        if let Ok(mut g) = self.input.lock() {
            *g = Some(sink);
        }
    }

    pub async fn start() -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let mut token_bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let token = token_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let (tx, _) = broadcast::channel::<Bytes>(256);
        let hub = Self {
            port,
            token: token.clone(),
            tx: tx.clone(),
            input: Arc::new(Mutex::new(None)),
            display: Arc::new(Mutex::new(None)),
        };
        let input_slot = hub.input.clone();
        let display = hub.display.clone();
        let peer_ids = Arc::new(AtomicU64::new(1));

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        // Critical for interactive typing/IME latency: disable Nagle's algorithm
                        // on loopback TCP so small dirty rects never stall 40-200ms on Windows.
                        let _ = stream.set_nodelay(true);
                        let expected_token = token.clone();
                        let tx = tx.clone();
                        let display = display.clone();
                        let peer_ids = peer_ids.clone();
                        let input_slot = input_slot.clone();
                        tokio::spawn(async move {
                            let mut authorized = false;
                            let ws_res = tokio_tungstenite::accept_hdr_async(
                                stream,
                                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                                 resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                                    if let Some(q) = req.uri().query() {
                                        for pair in q.split('&') {
                                            if let Some(val) = pair.strip_prefix("token=") {
                                                if constant_time_eq(
                                                    val.as_bytes(),
                                                    expected_token.as_bytes(),
                                                ) {
                                                    authorized = true;
                                                }
                                            }
                                        }
                                    }
                                    if authorized {
                                        Ok(resp)
                                    } else {
                                        let forbidden = tokio_tungstenite::tungstenite::http::Response::builder()
                                            .status(403)
                                            .body(Some("Forbidden".to_string()))
                                            .unwrap_or_else(|_| {
                                                tokio_tungstenite::tungstenite::http::Response::new(Some(
                                                    "Forbidden".to_string(),
                                                ))
                                            });
                                        Err(forbidden)
                                    }
                                },
                            )
                            .await;

                            let ws = match ws_res {
                                Ok(ws) => ws,
                                Err(e) => {
                                    debug!(%addr, %e, "WS handshake rejected or failed");
                                    return;
                                }
                            };

                            let mut rx = tx.subscribe();
                            let (frames, mut graphics) = mpsc::unbounded_channel();
                            let (stop, mut replaced) = oneshot::channel();
                            let id = {
                                let mut peer = display.lock().unwrap();
                                let id = peer_ids.fetch_add(1, Ordering::Relaxed);
                                *peer = Some(DisplayPeer {
                                    id, frames, _stop: stop, next_frame: 0, pending: HashMap::new(),
                                });
                                id
                            };
                            let (mut sink, mut source) = ws.split();
                            let read_display = display.clone();
                            let read = async {
                                while let Some(Ok(msg)) = source.next().await {
                                    match msg {
                                        Message::Binary(data) => {
                                            let mut peer = read_display.lock().unwrap();
                                            let Some(peer) = peer.as_mut().filter(|p| p.id == id) else { break };
                                            if data.first() == Some(&0x13) {
                                                peer.acknowledge(&data);
                                                continue;
                                            }
                                            let sink = input_slot.lock().ok().and_then(|g| g.clone());
                                            if let Some(sink) = sink {
                                                sink(&data);
                                            }
                                        }
                                        Message::Close(_) => break,
                                        _ => {}
                                    }
                                }
                            };
                            let write = async {
                                loop {
                                    let packet = tokio::select! {
                                        biased;
                                        status = rx.recv() => match status {
                                            Ok(packet) => packet,
                                            Err(broadcast::error::RecvError::Lagged(n)) => {
                                                warn!(skipped = n, "Frontend status stream lagged");
                                                continue;
                                            }
                                            Err(broadcast::error::RecvError::Closed) => break,
                                        },
                                        frame = graphics.recv() => match frame {
                                            Some(packet) => packet,
                                            None => break,
                                        },
                                    };
                                    if sink.send(Message::Binary(packet)).await.is_err() {
                                        break;
                                    }
                                }
                            };
                            tokio::select! {
                                _ = &mut replaced => {}
                                _ = read => {}
                                _ = write => {}
                            }
                            let mut peer = display.lock().unwrap();
                            if peer.as_ref().is_some_and(|p| p.id == id) {
                                *peer = None;
                            }
                        });
                    }
                    Err(e) => {
                        warn!(%e, "WS accept error");
                    }
                }
            }
        });

        Ok(hub)
    }

    #[cfg(test)]
    pub fn subscribe_raw(&self) -> broadcast::Receiver<Bytes> {
        self.tx.subscribe()
    }

    /// Returns the current consumer only when this session has display credit.
    pub fn display_ready(&self, session_id: &str) -> Option<u64> {
        let mut display = self.display.lock().unwrap();
        let peer = display.as_ref()?;
        match peer.pending.get(session_id).and_then(|p| p.front().map(|(_, sent)| (p.len(), sent))) {
            None => Some(peer.id),
            Some((_, sent)) if sent.elapsed() >= ACK_TIMEOUT => {
                // Drop the loopback connection so queued bytes from a stuck consumer
                // cannot build up. The next connection gets a complete framebuffer.
                *display = None;
                None
            }
            Some((queued, _)) => (queued < MAX_IN_FLIGHT).then_some(peer.id),
        }
    }

    /// Type 0x02: atomic batch, tagged with the ID acknowledged after presentation.
    pub fn send_rgba_batch(
        &self,
        peer_id: u64,
        session_id: &str,
        (width, height): (u16, u16),
        rects: &[(u16, u16, u16, u16)],
        rgba: &[u8],
    ) -> bool {
        if rects.is_empty() {
            return false;
        }
        let sid = session_id.as_bytes();
        let pixels: usize = rects.iter().map(|&(l, t, r, b)| {
            usize::from(r - l + 1) * usize::from(b - t + 1) * 4
        }).sum();
        let frame_stride = usize::from(width) * 4;
        let mut buf = Vec::with_capacity(13 + sid.len() + rects.len() * 8 + pixels);
        buf.push(0x02);
        buf.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        buf.extend_from_slice(sid);
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&(rects.len() as u16).to_le_bytes());
        let id_offset = buf.len();
        buf.extend_from_slice(&[0; 4]);
        for &(left, top, right, bottom) in rects {
            let rw = right - left + 1;
            let rh = bottom - top + 1;
            for value in [left, top, rw, rh] {
                buf.extend_from_slice(&value.to_le_bytes());
            }
            let row_bytes = usize::from(rw) * 4;
            let x = usize::from(left) * 4;
            for y in top..=bottom {
                let start = usize::from(y) * frame_stride + x;
                buf.extend_from_slice(&rgba[start..start + row_bytes]);
            }
        }
        let mut display = self.display.lock().unwrap();
        let Some(peer) = display.as_mut().filter(|peer| peer.id == peer_id) else {
            return false;
        };
        if peer.pending.get(session_id).is_some_and(|p| p.len() >= MAX_IN_FLIGHT) {
            return false;
        }
        let frame_id = peer.next_frame;
        peer.next_frame = peer.next_frame.wrapping_add(1);
        buf[id_offset..id_offset + 4].copy_from_slice(&frame_id.to_le_bytes());
        if peer.frames.send(buf.into()).is_err() {
            return false;
        }
        peer.pending.entry(session_id.to_owned()).or_default().push_back((frame_id, Instant::now()));
        true
    }

    /// Type 0x03: Session status JSON packet
    pub fn send_status(&self, payload: &SessionStatusPayload<'_>) {
        if let Ok(json) = serde_json::to_vec(payload) {
            let mut buf = Vec::with_capacity(1 + json.len());
            buf.push(0x03);
            buf.extend_from_slice(&json);
            let _ = self.tx.send(buf.into());
        }
    }

    /// Type 0x04 / subkind 0x00: Reset remote pointer to default system arrow
    pub fn send_pointer_default(&self, session_id: &str) {
        let sid = session_id.as_bytes();
        let mut buf = Vec::with_capacity(1 + 2 + sid.len() + 1);
        buf.push(0x04);
        buf.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        buf.extend_from_slice(sid);
        buf.push(0x00);
        let _ = self.tx.send(buf.into());
    }

    /// Type 0x04 / subkind 0x01: Hide remote pointer (e.g. while typing in text field / video fullscreen)
    pub fn send_pointer_hidden(&self, session_id: &str) {
        let sid = session_id.as_bytes();
        let mut buf = Vec::with_capacity(1 + 2 + sid.len() + 1);
        buf.push(0x04);
        buf.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        buf.extend_from_slice(sid);
        buf.push(0x01);
        let _ = self.tx.send(buf.into());
    }

    /// Type 0x04 / subkind 0x02: Custom server RGBA32 pointer bitmap (hand, I-beam, resize, busy, app cursors)
    pub fn send_pointer_bitmap(
        &self,
        session_id: &str,
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        rgba: &[u8],
    ) {
        let expected = usize::from(width) * usize::from(height) * 4;
        if width == 0 || height == 0 || rgba.len() < expected {
            self.send_pointer_hidden(session_id);
            return;
        }
        let sid = session_id.as_bytes();
        let mut buf = Vec::with_capacity(1 + 2 + sid.len() + 1 + 8 + expected);
        buf.push(0x04);
        buf.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        buf.extend_from_slice(sid);
        buf.push(0x02);
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&hotspot_x.to_le_bytes());
        buf.extend_from_slice(&hotspot_y.to_le_bytes());
        buf.extend_from_slice(&rgba[..expected]);
        let _ = self.tx.send(buf.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_credit_requires_matching_ack_and_resets_stalled_socket() {
        let hub = StreamHub::start().await.unwrap();
        let (frames, mut rx) = mpsc::unbounded_channel();
        let (stop, replaced) = oneshot::channel();
        *hub.display.lock().unwrap() = Some(DisplayPeer {
            id: 1, frames, _stop: stop, next_frame: 0, pending: HashMap::new(),
        });
        let rects = [(0, 0, 0, 0)];
        let pixels = [1, 2, 3, 4];
        assert!(hub.send_rgba_batch(1, "s", (1, 1), &rects, &pixels));
        assert_eq!(hub.display_ready("s"), Some(1));
        assert!(hub.send_rgba_batch(1, "s", (1, 1), &rects, &pixels));
        assert_eq!(hub.display_ready("s"), None);
        assert!(!hub.send_rgba_batch(1, "s", (1, 1), &rects, &pixels));
        assert_eq!(hub.display_ready("other"), Some(1));
        let packet = rx.try_recv().unwrap();
        assert_eq!(&packet[10..14], &[0; 4]);
        assert_eq!(&packet[22..], &pixels);
        assert_eq!(&rx.try_recv().unwrap()[10..14], &[1, 0, 0, 0]);
        assert!(rx.try_recv().is_err());

        {
            let mut display = hub.display.lock().unwrap();
            let peer = display.as_mut().unwrap();
            peer.acknowledge(&[0x13, 1, 0, b's', 9, 0, 0, 0]);
            assert_eq!(peer.pending["s"].len(), 2);
            peer.acknowledge(&[0x13, 1, 0, b's', 1, 0, 0, 0]);
            assert!(peer.pending["s"].is_empty());
        }
        assert_eq!(hub.display_ready("s"), Some(1));
        assert!(hub.send_rgba_batch(1, "s", (1, 1), &rects, &[5; 4]));
        hub.display.lock().unwrap().as_mut().unwrap().pending.get_mut("s").unwrap()[0].1 =
            Instant::now() - ACK_TIMEOUT;
        assert_eq!(hub.display_ready("s"), None);
        assert!(replaced.await.is_err());

        let (frames, _rx) = mpsc::unbounded_channel();
        let (stop, _replaced) = oneshot::channel();
        *hub.display.lock().unwrap() = Some(DisplayPeer {
            id: 2, frames, _stop: stop, next_frame: 0, pending: HashMap::new(),
        });
        assert_eq!(hub.display_ready("s"), Some(2));
        assert!(!hub.send_rgba_batch(1, "s", (1, 1), &rects, &pixels));
    }

    #[test]
    fn pointer_packets_encode_default_hidden_and_bitmap() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hub = rt.block_on(StreamHub::start()).unwrap();
        let mut rx = hub.subscribe_raw();

        hub.send_pointer_default("s1");
        let f0 = rx.try_recv().unwrap();
        assert_eq!(&*f0, &[0x04, 2, 0, b's', b'1', 0x00]);

        hub.send_pointer_hidden("s1");
        let f1 = rx.try_recv().unwrap();
        assert_eq!(&*f1, &[0x04, 2, 0, b's', b'1', 0x01]);

        // Invisible 0x0 bitmap should fall back to subkind 0x01 (hidden)
        hub.send_pointer_bitmap("s1", 0, 0, 0, 0, &[]);
        let f_inv = rx.try_recv().unwrap();
        assert_eq!(&*f_inv, &[0x04, 2, 0, b's', b'1', 0x01]);

        // 2x1 RGBA bitmap with hotspot (1, 0)
        let rgba = [10u8, 20, 30, 255, 40, 50, 60, 128];
        hub.send_pointer_bitmap("s1", 2, 1, 1, 0, &rgba);
        let f2 = rx.try_recv().unwrap();
        assert_eq!(f2[0], 0x04);
        assert_eq!(u16::from_le_bytes([f2[1], f2[2]]), 2);
        assert_eq!(&f2[3..5], b"s1");
        assert_eq!(f2[5], 0x02);
        assert_eq!(u16::from_le_bytes([f2[6], f2[7]]), 2); // w
        assert_eq!(u16::from_le_bytes([f2[8], f2[9]]), 1); // h
        assert_eq!(u16::from_le_bytes([f2[10], f2[11]]), 1); // hot_x
        assert_eq!(u16::from_le_bytes([f2[12], f2[13]]), 0); // hot_y
        assert_eq!(&f2[14..], &rgba);
    }
}
