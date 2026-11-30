use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

const MAX_LOG_HISTORY: usize = 300;
const MAX_SAMPLE_HISTORY: usize = 60;

#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    pub ts_ms: u64,
    pub level: String,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BandwidthSample {
    pub ts_ms: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub pps: u64,
    pub active_rooms: usize,
    pub active_viewers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_packets_total: u64,
    pub tx_packets_total: u64,
    pub v2_fwd_packets: u64,
    pub v2_hello_packets: u64,
    pub v2_drop_packets: u64,
    pub v1_fwd_packets: u64,
    pub v1_hello_packets: u64,
    pub v1_drop_packets: u64,
    pub send_errors: u64,
    pub bad_mac_drops: u64,
    pub hijack_drops: u64,
    pub rate_limit_blocks: u64,
    pub current_rx_bps: u64,
    pub current_tx_bps: u64,
    pub current_pps: u64,
    pub history: Vec<BandwidthSample>,
}

pub struct RelayStats {
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub v2_fwd: AtomicU64,
    pub v2_hello: AtomicU64,
    pub v2_drop: AtomicU64,
    pub v1_fwd: AtomicU64,
    pub v1_hello: AtomicU64,
    pub v1_drop: AtomicU64,
    pub send_err: AtomicU64,
    pub bad_mac_drops: AtomicU64,
    pub hijack_drops: AtomicU64,
    pub rate_limit_blocks: AtomicU64,

    logs: Mutex<VecDeque<LogEntry>>,
    log_tx: broadcast::Sender<LogEntry>,
    samples: Mutex<SampleTracker>,
}

struct SampleTracker {
    last_rx_bytes: u64,
    last_tx_bytes: u64,
    last_packets: u64,
    history: VecDeque<BandwidthSample>,
}

impl RelayStats {
    pub fn new() -> Self {
        let (log_tx, _) = broadcast::channel(256);
        Self {
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            v2_fwd: AtomicU64::new(0),
            v2_hello: AtomicU64::new(0),
            v2_drop: AtomicU64::new(0),
            v1_fwd: AtomicU64::new(0),
            v1_hello: AtomicU64::new(0),
            v1_drop: AtomicU64::new(0),
            send_err: AtomicU64::new(0),
            bad_mac_drops: AtomicU64::new(0),
            hijack_drops: AtomicU64::new(0),
            rate_limit_blocks: AtomicU64::new(0),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_HISTORY)),
            log_tx,
            samples: Mutex::new(SampleTracker {
                last_rx_bytes: 0,
                last_tx_bytes: 0,
                last_packets: 0,
                history: VecDeque::with_capacity(MAX_SAMPLE_HISTORY),
            }),
        }
    }

    pub fn log(&self, level: &str, category: &str, message: impl Into<String>) {
        let entry = LogEntry {
            ts_ms: now_epoch_ms(),
            level: level.to_string(),
            category: category.to_string(),
            message: message.into(),
        };
        {
            let mut guard = self.logs.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_LOG_HISTORY {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.log_tx.send(entry);
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LogEntry> {
        let guard = self.logs.lock().unwrap_or_else(|e| e.into_inner());
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.log_tx.subscribe()
    }

    pub fn record_second_sample(&self, active_rooms: usize, active_viewers: usize) {
        let rx = self.rx_bytes.load(Ordering::Relaxed);
        let tx = self.tx_bytes.load(Ordering::Relaxed);
        let pkts = self.rx_packets.load(Ordering::Relaxed) + self.tx_packets.load(Ordering::Relaxed);

        let mut tracker = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        let drx = rx.saturating_sub(tracker.last_rx_bytes);
        let dtx = tx.saturating_sub(tracker.last_tx_bytes);
        let dpkts = pkts.saturating_sub(tracker.last_packets);
        tracker.last_rx_bytes = rx;
        tracker.last_tx_bytes = tx;
        tracker.last_packets = pkts;

        let sample = BandwidthSample {
            ts_ms: now_epoch_ms(),
            rx_bps: drx.saturating_mul(8),
            tx_bps: dtx.saturating_mul(8),
            pps: dpkts,
            active_rooms,
            active_viewers,
        };
        if tracker.history.len() >= MAX_SAMPLE_HISTORY {
            tracker.history.pop_front();
        }
        tracker.history.push_back(sample);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let tracker = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        let (cur_rx, cur_tx, cur_pps) = tracker
            .history
            .back()
            .map(|s| (s.rx_bps, s.tx_bps, s.pps))
            .unwrap_or((0, 0, 0));
        MetricsSnapshot {
            rx_bytes_total: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes_total: self.tx_bytes.load(Ordering::Relaxed),
            rx_packets_total: self.rx_packets.load(Ordering::Relaxed),
            tx_packets_total: self.tx_packets.load(Ordering::Relaxed),
            v2_fwd_packets: self.v2_fwd.load(Ordering::Relaxed),
            v2_hello_packets: self.v2_hello.load(Ordering::Relaxed),
            v2_drop_packets: self.v2_drop.load(Ordering::Relaxed),
            v1_fwd_packets: self.v1_fwd.load(Ordering::Relaxed),
            v1_hello_packets: self.v1_hello.load(Ordering::Relaxed),
            v1_drop_packets: self.v1_drop.load(Ordering::Relaxed),
            send_errors: self.send_err.load(Ordering::Relaxed),
            bad_mac_drops: self.bad_mac_drops.load(Ordering::Relaxed),
            hijack_drops: self.hijack_drops.load(Ordering::Relaxed),
            rate_limit_blocks: self.rate_limit_blocks.load(Ordering::Relaxed),
            current_rx_bps: cur_rx,
            current_tx_bps: cur_tx,
            current_pps: cur_pps,
            history: tracker.history.iter().cloned().collect(),
        }
    }
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
