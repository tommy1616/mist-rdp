use crate::config::RelayConfig;
use crate::protocol::{
    compute_heartbeat_mac, OutPacket, OwnerPublicView, ProtocolLimits, RelayCore, RoomPublicView,
};
use crate::stats::{now_epoch_ms, RelayStats};
use anyhow::{bail, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize)]
pub struct RelayRuntimeStatus {
    pub running: bool,
    pub bind_addr: String,
    pub udp_port: u16,
    pub started_at_ms: Option<u64>,
    pub uptime_secs: u64,
    pub active_rooms: usize,
    pub active_viewers: usize,
    pub owner_count: usize,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfTestStep {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfTestResult {
    pub ok: bool,
    pub rtt_ms: f64,
    pub steps: Vec<SelfTestStep>,
}

struct RunningTask {
    bind_addr: SocketAddr,
    started_at_ms: u64,
    stop_tx: Option<oneshot::Sender<()>>,
    handle: JoinHandle<()>,
}

pub struct RelayEngine {
    pub stats: Arc<RelayStats>,
    pub core: Arc<Mutex<RelayCore>>,
    data_dir: PathBuf,
    owners_path: Mutex<PathBuf>,
    last_error: Mutex<Option<String>>,
    task: AsyncMutex<Option<RunningTask>>,
}

impl RelayEngine {
    pub fn new(cfg: &RelayConfig, data_dir: PathBuf) -> Arc<Self> {
        let stats = Arc::new(RelayStats::new());
        let limits = limits_from_config(cfg);
        let mut core = RelayCore::new(limits);
        let owners_path = cfg.effective_owners_path(&data_dir);
        let now = now_epoch_ms();
        match core.load_owners_file(&owners_path, now) {
            Ok(n) => {
                stats.log(
                    "INFO",
                    "system",
                    format!("已載入 {} 筆裝置 ID 記錄 ({})", n, owners_path.display()),
                );
            }
            Err(e) => {
                stats.log(
                    "WARN",
                    "system",
                    format!("讀取 owners 檔案失敗，將以空白狀態啟動: {}", e),
                );
            }
        }
        Arc::new(Self {
            stats,
            core: Arc::new(Mutex::new(core)),
            data_dir,
            owners_path: Mutex::new(owners_path),
            last_error: Mutex::new(None),
            task: AsyncMutex::new(None),
        })
    }

    pub fn current_owners_path(&self) -> PathBuf {
        self.owners_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn apply_config_limits(&self, cfg: &RelayConfig) {
        let limits = limits_from_config(cfg);
        let new_path = cfg.effective_owners_path(&self.data_dir);
        {
            let mut path_guard = self.owners_path.lock().unwrap_or_else(|e| e.into_inner());
            let changed = *path_guard != new_path;
            if changed {
                let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
                let now = now_epoch_ms();
                let _ = core.save_owners_if_dirty(&path_guard, now, false);
                *path_guard = new_path.clone();
                if let Err(e) = core.load_owners_file(&new_path, now) {
                    self.stats.log(
                        "WARN",
                        "system",
                        format!("切換 owners 檔案失敗: {}", e),
                    );
                }
            }
        }
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        core.update_limits(limits);
    }

    pub async fn start(&self, cfg: &RelayConfig) -> Result<()> {
        let mut guard = self.task.lock().await;
        if let Some(existing) = guard.as_ref() {
            if !existing.handle.is_finished() {
                return Ok(());
            }
        }
        *guard = None;

        let bind_addr = cfg.udp_socket_addr()?;
        let sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("UDP 綁定 {} 失敗: {}", bind_addr, e);
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                self.stats.log("ERROR", "relay", msg.clone());
                bail!("{}", msg);
            }
        };
        let actual_addr = sock.local_addr().unwrap_or(bind_addr);
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = None;

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let core = Arc::clone(&self.core);
        let stats = Arc::clone(&self.stats);
        let owners_path = self.current_owners_path();
        let started_at_ms = now_epoch_ms();

        let owner_count = core.lock().unwrap_or_else(|e| e.into_inner()).owner_count();
        stats.log(
            "INFO",
            "relay",
            format!(
                "MistRelay v{} (協定 v2.2) 已監聽 UDP {}（owners={}）",
                crate::config::APP_VERSION,
                actual_addr,
                owner_count
            ),
        );

        let handle = tokio::spawn(async move {
            let mut recv_buf = vec![0u8; 65_536];
            let mut out_packets: Vec<OutPacket> = Vec::with_capacity(4);
            let mut sample_tick = tokio::time::interval(Duration::from_secs(1));
            let mut save_tick = tokio::time::interval(Duration::from_secs(15));
            let mut cleanup_tick = tokio::time::interval(Duration::from_secs(30));

            loop {
                tokio::select! {
                    _ = &mut stop_rx => {
                        break;
                    }
                    res = sock.recv_from(&mut recv_buf) => {
                        match res {
                            Ok((len, src)) => {
                                let now = now_epoch_ms();
                                {
                                    let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.handle_packet(&recv_buf[..len], src, now, &stats, &mut out_packets);
                                }
                                for pkt in out_packets.drain(..) {
                                    match sock.send_to(&pkt.data, pkt.to).await {
                                        Ok(sent) => {
                                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats.tx_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                        }
                                        Err(_) => {
                                            stats.send_err.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let is_conn_reset = e.kind() == std::io::ErrorKind::ConnectionReset
                                    || e.raw_os_error() == Some(10054);
                                if !is_conn_reset {
                                    stats.send_err.fetch_add(1, Ordering::Relaxed);
                                    stats.log("WARN", "relay", format!("UDP 接收錯誤: {}", e));
                                }
                            }
                        }
                    }
                    _ = sample_tick.tick() => {
                        let now = now_epoch_ms();
                        let (rooms, viewers) = {
                            let guard = core.lock().unwrap_or_else(|e| e.into_inner());
                            guard.active_counts(now)
                        };
                        stats.record_second_sample(rooms, viewers);
                    }
                    _ = save_tick.tick() => {
                        let now = now_epoch_ms();
                        let res = {
                            let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
                            guard.save_owners_if_dirty(&owners_path, now, false)
                        };
                        if let Err(e) = res {
                            stats.log("WARN", "system", format!("寫入 owners.json 失敗: {}", e));
                        }
                    }
                    _ = cleanup_tick.tick() => {
                        let now = now_epoch_ms();
                        let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = guard.cleanup_stale(now, &stats);
                    }
                }
            }

            let now = now_epoch_ms();
            let res = {
                let mut guard = core.lock().unwrap_or_else(|e| e.into_inner());
                guard.save_owners_if_dirty(&owners_path, now, false)
            };
            if let Err(e) = res {
                stats.log("WARN", "system", format!("停止前寫入 owners.json 失敗: {}", e));
            }
            stats.log("INFO", "relay", format!("UDP 中繼 {} 已停止", actual_addr));
        });

        *guard = Some(RunningTask {
            bind_addr: actual_addr,
            started_at_ms,
            stop_tx: Some(stop_tx),
            handle,
        });
        Ok(())
    }

    pub async fn stop(&self) {
        let running = {
            let mut guard = self.task.lock().await;
            guard.take()
        };
        if let Some(mut task) = running {
            if let Some(tx) = task.stop_tx.take() {
                let _ = tx.send(());
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), task.handle).await;
        }
        self.flush_owners_now();
    }

    pub async fn restart(&self, cfg: &RelayConfig) -> Result<()> {
        self.stop().await;
        self.apply_config_limits(cfg);
        self.start(cfg).await
    }

    pub fn flush_owners_now(&self) {
        let path = self.current_owners_path();
        let now = now_epoch_ms();
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = core.save_owners_if_dirty(&path, now, false) {
            self.stats
                .log("WARN", "system", format!("刷盤 owners.json 失敗: {}", e));
        }
    }

    pub async fn status(&self, cfg: &RelayConfig) -> RelayRuntimeStatus {
        let now = now_epoch_ms();
        let (active_rooms, active_viewers, owner_count) = {
            let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            let (r, v) = core.active_counts(now);
            (r, v, core.owner_count())
        };
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let guard = self.task.lock().await;
        if let Some(task) = guard.as_ref() {
            if !task.handle.is_finished() {
                return RelayRuntimeStatus {
                    running: true,
                    bind_addr: task.bind_addr.to_string(),
                    udp_port: task.bind_addr.port(),
                    started_at_ms: Some(task.started_at_ms),
                    uptime_secs: now.saturating_sub(task.started_at_ms) / 1000,
                    active_rooms,
                    active_viewers,
                    owner_count,
                    last_error,
                };
            }
        }
        RelayRuntimeStatus {
            running: false,
            bind_addr: format!("{}:{}", cfg.udp_bind, cfg.udp_port),
            udp_port: cfg.udp_port,
            started_at_ms: None,
            uptime_secs: 0,
            active_rooms,
            active_viewers,
            owner_count,
            last_error,
        }
    }

    pub fn list_rooms(&self) -> Vec<RoomPublicView> {
        let now = now_epoch_ms();
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list_rooms(now)
    }

    pub fn list_owners(&self) -> Vec<OwnerPublicView> {
        let now = now_epoch_ms();
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .list_owners(now)
    }

    pub fn kick_room(&self, id6: &str) -> bool {
        let ok = self
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .kick_room(id6);
        if ok {
            self.stats
                .log("INFO", "admin", format!("已手動踢除房間 {}", id6));
        }
        ok
    }

    pub fn delete_owner(&self, id6: &str) -> bool {
        let path = self.current_owners_path();
        let now = now_epoch_ms();
        let ok = {
            let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            let removed = core.delete_owner(id6);
            if removed {
                let _ = core.save_owners_if_dirty(&path, now, true);
            }
            removed
        };
        if ok {
            self.stats
                .log("INFO", "admin", format!("已刪除裝置 ID {} 的歸屬記錄", id6));
        }
        ok
    }

    pub fn prune_owners(&self) -> usize {
        let path = self.current_owners_path();
        let now = now_epoch_ms();
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let n = core.prune_expired_owners(now);
        if n > 0 {
            let _ = core.save_owners_if_dirty(&path, now, true);
            self.stats
                .log("INFO", "admin", format!("已清理 {} 筆過期的裝置 ID 記錄", n));
        }
        n
    }

    pub async fn run_self_test(&self) -> Result<SelfTestResult> {
        let target_addr = {
            let guard = self.task.lock().await;
            let Some(task) = guard.as_ref() else {
                bail!("中繼目前未啟動，請先啟動後再執行連通測試");
            };
            if task.handle.is_finished() {
                bail!("中繼目前未運行");
            }
            let target_ip = match task.bind_addr.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                other => other,
            };
            SocketAddr::new(target_ip, task.bind_addr.port())
        };

        let bind_local: SocketAddr = match target_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            }
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
            }
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };

        let host_sock = UdpSocket::bind(bind_local)
            .await
            .context("建立自測 Host UDP socket 失敗")?;
        let viewer_sock = UdpSocket::bind(bind_local)
            .await
            .context("建立自測 Viewer UDP socket 失敗")?;

        let rng = SystemRandom::new();
        let mut secret = [0u8; 16];
        rng.fill(&mut secret)
            .map_err(|_| anyhow::anyhow!("產生測試金鑰失敗"))?;

        let test_id = {
            let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            let mut chosen = None;
            for _ in 0..32 {
                let mut r = [0u8; 4];
                let _ = rng.fill(&mut r);
                let num = 90_000_000 + (u32::from_le_bytes(r) % 9_999_999);
                let cand = format!("{:08}", num);
                let exists = core.list_owners(now_epoch_ms()).iter().any(|o| o.id6 == cand);
                if !exists {
                    chosen = Some(cand);
                    break;
                }
            }
            chosen.ok_or_else(|| anyhow::anyhow!("無法分配臨時自測 ID"))?
        };

        let mut steps = Vec::new();
        let started_epoch_ms = now_epoch_ms();
        let t0 = Instant::now();
        let mut buf = [0u8; 2048];
        let timeout = Duration::from_secs(2);

        let result: Result<()> = async {
            // Step 1: Rh register
            let mut rh = format!("rh{}", test_id).into_bytes();
            rh.extend_from_slice(&secret);
            rh.extend_from_slice(b"127.0.0.1:12345");
            host_sock.send_to(&rh, target_addr).await?;
            let (n, _) = tokio::time::timeout(timeout, host_sock.recv_from(&mut buf)).await??;
            if n != 10 || &buf[..2] != b"QK" {
                bail!("Rh 回應異常 ({} bytes)", n);
            }
            let nonce1 = buf[2..10].to_vec();
            steps.push(SelfTestStep {
                name: "Host 註冊 (rh -> QK)".into(),
                ok: true,
                detail: "成功取得 8B 挑戰 nonce".into(),
            });

            // Step 2: Ra HMAC signed heartbeat
            let mac = compute_heartbeat_mac(&secret, &test_id, &nonce1);
            let mut ra = format!("ra{}", test_id).into_bytes();
            ra.extend_from_slice(&nonce1);
            ra.extend_from_slice(&mac);
            host_sock.send_to(&ra, target_addr).await?;
            let (n, _) = tokio::time::timeout(timeout, host_sock.recv_from(&mut buf)).await??;
            if n != 10 || &buf[..2] != b"QK" || &buf[2..10] == nonce1.as_slice() {
                bail!("Ra 簽章心跳或 nonce 輪替驗證失敗");
            }
            steps.push(SelfTestStep {
                name: "HMAC-SHA256 簽章心跳 (ra -> QK)".into(),
                ok: true,
                detail: "驗簽通過且 nonce 已輪替".into(),
            });

            // Step 3: Rv viewer join
            let tag: u16 = 777;
            let mut rv = format!("rv{}", test_id).into_bytes();
            rv.extend_from_slice(&tag.to_le_bytes());
            viewer_sock.send_to(&rv, target_addr).await?;
            let (vn, _) = tokio::time::timeout(timeout, viewer_sock.recv_from(&mut buf)).await??;
            if vn < 4 || &buf[..2] != b"QP" {
                bail!("Viewer 未收到 QP 候選位址");
            }
            let (hn, _) = tokio::time::timeout(timeout, host_sock.recv_from(&mut buf)).await??;
            if hn < 4 || &buf[..2] != b"QP" {
                bail!("Host 未收到 Viewer QP 候選位址");
            }
            steps.push(SelfTestStep {
                name: "雙向打洞協商 (rv -> QP)".into(),
                ok: true,
                detail: "Host 與 Viewer 皆收到對端候選位址".into(),
            });

            // Step 4: Bidirectional data forward
            let mut xv = format!("xV{}", test_id).into_bytes();
            xv.extend_from_slice(&tag.to_le_bytes());
            xv.extend_from_slice(b"ping-from-viewer");
            viewer_sock.send_to(&xv, target_addr).await?;
            let (n, _) = tokio::time::timeout(timeout, host_sock.recv_from(&mut buf)).await??;
            if &buf[..2] != b"QD" || &buf[4..n] != b"ping-from-viewer" {
                bail!("Viewer -> Host 封包轉發內容不符");
            }

            let mut xh = format!("xH{}", test_id).into_bytes();
            xh.extend_from_slice(&tag.to_le_bytes());
            xh.extend_from_slice(b"pong-from-host");
            host_sock.send_to(&xh, target_addr).await?;
            let (n, _) = tokio::time::timeout(timeout, viewer_sock.recv_from(&mut buf)).await??;
            if buf[0] != b'D' || &buf[1..n] != b"pong-from-host" {
                bail!("Host -> Viewer 封包轉發內容不符");
            }
            steps.push(SelfTestStep {
                name: "雙向封包轉發 (xV/xH -> QD/D)".into(),
                ok: true,
                detail: "封包內容完整一致".into(),
            });

            Ok(())
        }
        .await;

        {
            let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            let src_ip = host_sock.local_addr().map(|a| a.ip()).unwrap_or_else(|_| target_addr.ip());
            let effective_ip = if src_ip.is_unspecified() { target_addr.ip() } else { src_ip };
            core.cleanup_self_test(&test_id, effective_ip, started_epoch_ms);
        }

        let rtt_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        match result {
            Ok(()) => {
                self.stats.log(
                    "INFO",
                    "selftest",
                    format!("一鍵連通自測通過（總耗時 {:.2} ms）", rtt_ms),
                );
                Ok(SelfTestResult {
                    ok: true,
                    rtt_ms,
                    steps,
                })
            }
            Err(e) => {
                steps.push(SelfTestStep {
                    name: "自測中斷".into(),
                    ok: false,
                    detail: e.to_string(),
                });
                self.stats
                    .log("WARN", "selftest", format!("一鍵連通自測失敗: {}", e));
                Ok(SelfTestResult {
                    ok: false,
                    rtt_ms,
                    steps,
                })
            }
        }
    }
}

pub fn limits_from_config(cfg: &RelayConfig) -> ProtocolLimits {
    ProtocolLimits {
        max_owners: cfg.max_owners,
        max_rooms: cfg.max_rooms,
        max_viewers_per_room: cfg.max_viewers_per_room,
        max_owners_per_ip: cfg.max_owners_per_ip,
        max_new_reg_per_ip: cfg.max_new_reg_per_ip,
        pin_host_heartbeat_ip: cfg.pin_host_heartbeat_ip,
    }
}
