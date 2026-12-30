//! 單一實例防重複雙開 + 喚醒背景中的主視窗。
//!
//! 只用標準庫：主實例在 `127.0.0.1:0` 開一個本機 TCP 監聽，把埠、隨機 token、pid 寫進
//! `<app_data_dir>/instance.json`。第二個實例啟動時只嘗試連線送出 `SHOW <token>`，
//! 收到 `OK` 就喚醒主視窗並立刻結束，不會啟動第二套 Tokio／WebView2／鍵盤 Hook。

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const INSTANCE_FILE_NAME: &str = "instance.json";
const LOCK_FILE_NAME: &str = "instance.lock";
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const IO_TIMEOUT: Duration = Duration::from_millis(500);
const LOCK_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
const STALE_LOCK_AGE: Duration = Duration::from_secs(5);
const MAX_REQUEST_BYTES: u64 = 256;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct InstanceInfo {
    port: u16,
    token: String,
    pid: u32,
}

type WakeCallback = Arc<dyn Fn() + Send + Sync>;
type WakeSlot = Arc<Mutex<Option<WakeCallback>>>;

/// 解析 Linux XDG 資料目錄：優先 `XDG_DATA_HOME`（空字串視為未設定），其次 `HOME/.local/share`。
/// 兩者皆不可用時回傳 `None`，由呼叫端退回暫存目錄。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn linux_app_data_dir(
    xdg_data_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg_data_home.filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(xdg).join("pw.shxj.mistrdp"));
    }
    home.filter(|value| !value.is_empty())
        .map(|value| PathBuf::from(value).join(".local/share/pw.shxj.mistrdp"))
}

/// 與 Tauri `app_data_dir()` 相同的預設位置，讓 `main()` 在建立 Tauri 之前就能防雙開。
pub fn default_app_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("pw.shxj.mistrdp");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Library/Application Support/pw.shxj.mistrdp");
    }
    #[cfg(target_os = "linux")]
    {
        let resolved = linux_app_data_dir(
            std::env::var_os("XDG_DATA_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        );
        if let Some(dir) = resolved {
            return dir;
        }
    }
    std::env::temp_dir().join("MistRDP")
}

pub enum AcquireResult {
    Primary(InstanceGuard),
    SecondaryNotified,
}

pub struct InstanceGuard {
    info_path: PathBuf,
    port: u16,
    on_wake: WakeSlot,
    pending_wake: Arc<AtomicBool>,
}

impl InstanceGuard {
    /// 註冊喚醒時要呼叫的函式（`.setup()` 傳入 `show_main_window`）。
    /// 若在啟動完成前就已有第二個實例送來喚醒請求，會立刻補呼叫一次。
    pub fn set_on_wake(&self, cb: WakeCallback) {
        let should_fire = if let Ok(mut slot) = self.on_wake.lock() {
            *slot = Some(cb.clone());
            self.pending_wake.swap(false, Ordering::SeqCst)
        } else {
            false
        };
        if should_fire {
            cb();
        }
    }

    /// 只有當 `instance.json` 還是自己寫入的那一份（同 pid、同埠）才刪除，
    /// 避免舊更新實例退出時誤刪新實例的檔案。
    pub fn cleanup(&self) {
        let Some(info) = read_instance_info(&self.info_path) else {
            return;
        };
        if info.pid == std::process::id() && info.port == self.port {
            let _ = fs::remove_file(&self.info_path);
        }
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct AcquireLockGuard(PathBuf);

impl Drop for AcquireLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// 透過 `create_new` 鎖檔序列化極短時間內的同時啟動競態；超過 `STALE_LOCK_AGE` 的殘留鎖檔會自動清理。
fn acquire_startup_lock(dir: &Path) -> Option<AcquireLockGuard> {
    if fs::create_dir_all(dir).is_err() {
        return None;
    }
    let lock_path = dir.join(LOCK_FILE_NAME);
    let deadline = std::time::Instant::now() + LOCK_WAIT_TIMEOUT;
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return Some(AcquireLockGuard(lock_path));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let is_stale = fs::metadata(&lock_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= STALE_LOCK_AGE);
                if is_stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

/// `allow_replace == true` 供自動更新 `--relaunch` 使用：不叫醒舊實例，直接接管。
pub fn acquire_or_notify(dir: &Path, allow_replace: bool) -> AcquireResult {
    let _startup_lock = acquire_startup_lock(dir);
    let info_path = dir.join(INSTANCE_FILE_NAME);
    if !allow_replace {
        if let Some(info) = read_instance_info(&info_path) {
            if notify_existing(info.port, &info.token) {
                return AcquireResult::SecondaryNotified;
            }
        }
    }

    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(listener) => Some(listener),
        Err(error) => {
            tracing::warn!(%error, "無法建立單一實例監聽埠，本次不提供喚醒");
            None
        }
    };
    let port = listener
        .as_ref()
        .and_then(|listener| listener.local_addr().ok())
        .map(|addr| addr.port())
        .unwrap_or(0);
    let token = generate_token();
    let on_wake: WakeSlot = Arc::new(Mutex::new(None));
    let pending_wake = Arc::new(AtomicBool::new(false));

    if let Some(listener) = listener {
        let info = InstanceInfo {
            port,
            token: token.clone(),
            pid: std::process::id(),
        };
        if let Err(error) = write_instance_file(dir, &info) {
            tracing::warn!(%error, "無法寫入 instance.json");
        }
        let wake_slot = on_wake.clone();
        let pending_for_loop = pending_wake.clone();
        let spawn_result = std::thread::Builder::new()
            .name("mistrdp-single-instance".into())
            .spawn(move || serve_loop(listener, token, wake_slot, pending_for_loop));
        if let Err(error) = spawn_result {
            tracing::warn!(%error, "無法啟動單一實例監聽執行緒");
        }
    }

    AcquireResult::Primary(InstanceGuard {
        info_path,
        port,
        on_wake,
        pending_wake,
    })
}

fn read_instance_info(path: &Path) -> Option<InstanceInfo> {
    let text = fs::read_to_string(path).ok()?;
    let info: InstanceInfo = serde_json::from_str(&text).ok()?;
    (info.port != 0).then_some(info)
}

fn write_instance_file(dir: &Path, info: &InstanceInfo) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(INSTANCE_FILE_NAME);
    let tmp = dir.join(format!("instance.json.{}.tmp", std::process::id()));
    fs::write(&tmp, serde_json::to_string(info).unwrap_or_default())?;
    if let Err(error) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

/// 第二個實例：在 300ms 逾時內叫醒主實例；任何失敗都回傳 false（改由自己當主實例）。
fn notify_existing(port: u16, token: &str) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    if stream
        .write_all(format!("SHOW {token}\n").as_bytes())
        .and_then(|_| stream.flush())
        .is_err()
    {
        return false;
    }
    let mut reply = [0u8; 16];
    matches!(stream.read(&mut reply), Ok(n) if reply[..n].starts_with(b"OK"))
}

fn serve_loop(
    listener: TcpListener,
    token: String,
    wake_slot: WakeSlot,
    pending_wake: Arc<AtomicBool>,
) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        handle_connection(stream, &token, &wake_slot, &pending_wake);
    }
}

fn handle_connection(
    mut stream: TcpStream,
    token: &str,
    wake_slot: &WakeSlot,
    pending_wake: &AtomicBool,
) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut line = String::new();
    let mut reader = BufReader::new(read_half);
    if reader
        .by_ref()
        .take(MAX_REQUEST_BYTES)
        .read_line(&mut line)
        .is_err()
    {
        return;
    }
    let Some(claimed) = line.trim_end().strip_prefix("SHOW ") else {
        return;
    };
    if !constant_time_eq(claimed.as_bytes(), token.as_bytes()) {
        return;
    }
    if stream.write_all(b"OK\n").and_then(|_| stream.flush()).is_err() {
        return;
    }
    let cb = match wake_slot.lock() {
        Ok(slot) => match slot.as_ref() {
            Some(cb) => Some(cb.clone()),
            None => {
                pending_wake.store(true, Ordering::SeqCst);
                None
            }
        },
        Err(_) => None,
    };
    if let Some(cb) = cb {
        cb();
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 16 bytes 隨機 hex（32 字元），來源是標準庫以作業系統隨機種子建立的 SipHash 金鑰。
fn generate_token() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut token = String::with_capacity(32);
    for round in 0..2u64 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(round);
        hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        token.push_str(&format!("{:016x}", hasher.finish()));
    }
    token
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mistrdp-single-instance-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn read_info(dir: &Path) -> InstanceInfo {
        serde_json::from_str(&fs::read_to_string(dir.join(INSTANCE_FILE_NAME)).unwrap()).unwrap()
    }

    #[test]
    fn token_is_32_hex_chars_and_unique() {
        let a = generate_token();
        let b = generate_token();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn primary_then_secondary_wakes_callback() {
        let dir = temp_dir("notify");
        let primary = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            AcquireResult::SecondaryNotified => panic!("第一個實例應成為 Primary"),
        };
        let info = read_info(&dir);
        assert_eq!(info.pid, std::process::id());
        assert_ne!(info.port, 0);
        assert_eq!(info.token.len(), 32);

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_cb = hits.clone();
        primary.set_on_wake(Arc::new(move || {
            hits_for_cb.fetch_add(1, Ordering::SeqCst);
        }));

        let second = acquire_or_notify(&dir, false);
        assert!(matches!(second, AcquireResult::SecondaryNotified));
        let deadline = Instant::now() + Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        primary.cleanup();
        assert!(!dir.join(INSTANCE_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_token_is_rejected_without_waking() {
        let dir = temp_dir("badtoken");
        let primary = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            _ => panic!("第一個實例應成為 Primary"),
        };
        let info = read_info(&dir);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_cb = hits.clone();
        primary.set_on_wake(Arc::new(move || {
            hits_for_cb.fetch_add(1, Ordering::SeqCst);
        }));

        let mut stream = TcpStream::connect(("127.0.0.1", info.port)).unwrap();
        stream.write_all(b"SHOW 00000000000000000000000000000000\n").unwrap();
        stream.flush().unwrap();
        let mut reply = [0u8; 8];
        let n = stream.read(&mut reply).unwrap_or(0);
        assert_eq!(&reply[..n], b"");
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        primary.cleanup();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_replace_takes_over_and_old_cleanup_keeps_new_file() {
        let dir = temp_dir("replace");
        let first = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            _ => panic!("第一個實例應成為 Primary"),
        };
        let first_info = read_info(&dir);

        let replacement = match acquire_or_notify(&dir, true) {
            AcquireResult::Primary(guard) => guard,
            AcquireResult::SecondaryNotified => panic!("allow_replace 應直接接管"),
        };
        let second_info = read_info(&dir);
        assert_ne!(second_info.token, first_info.token);
        assert_ne!(second_info.port, first_info.port);
        assert_eq!(second_info.pid, std::process::id());

        // 舊實例退出清理時不能刪掉新實例的 instance.json
        first.cleanup();
        assert!(dir.join(INSTANCE_FILE_NAME).exists());
        assert_eq!(read_info(&dir), second_info);

        // 新實例的檔案才是現在被叫醒的對象
        assert!(matches!(
            acquire_or_notify(&dir, false),
            AcquireResult::SecondaryNotified
        ));

        replacement.cleanup();
        assert!(!dir.join(INSTANCE_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_ignores_instance_file_from_another_process() {
        let dir = temp_dir("foreign");
        let guard = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            _ => panic!("第一個實例應成為 Primary"),
        };
        let path = dir.join(INSTANCE_FILE_NAME);
        let mut info = read_info(&dir);
        info.pid = std::process::id().wrapping_add(1);
        fs::write(&path, serde_json::to_string(&info).unwrap()).unwrap();

        guard.cleanup();
        assert!(path.exists(), "不可刪除其他行程的 instance.json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_instance_file_without_listener_starts_primary() {
        let dir = temp_dir("stale");
        // 先拿一個埠再關掉，模擬舊實例異常結束留下的資料
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let dead_port = listener.local_addr().unwrap().port();
        drop(listener);
        let stale = InstanceInfo {
            port: dead_port,
            token: "deadbeefdeadbeefdeadbeefdeadbeef".into(),
            pid: u32::MAX,
        };
        fs::write(
            dir.join(INSTANCE_FILE_NAME),
            serde_json::to_string(&stale).unwrap(),
        )
        .unwrap();

        let guard = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            AcquireResult::SecondaryNotified => panic!("沒有主實例在聽，應接管為 Primary"),
        };
        let current = read_info(&dir);
        assert_eq!(current.pid, std::process::id());
        assert_ne!(current.token, stale.token);
        assert_ne!(current.port, dead_port);

        guard.cleanup();
        assert!(!dir.join(INSTANCE_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_wake_before_callback_registration_is_replayed() {
        let dir = temp_dir("early-wake");
        let primary = match acquire_or_notify(&dir, false) {
            AcquireResult::Primary(guard) => guard,
            AcquireResult::SecondaryNotified => panic!("第一個實例應成為 Primary"),
        };

        // 尚未註冊 callback 前就收到第二個實例喚醒
        assert!(matches!(
            acquire_or_notify(&dir, false),
            AcquireResult::SecondaryNotified
        ));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !primary.pending_wake.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(primary.pending_wake.load(Ordering::SeqCst));

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_for_cb = hits.clone();
        primary.set_on_wake(Arc::new(move || {
            hits_for_cb.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        primary.cleanup();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_acquire_produces_single_primary_and_notifies_rest() {
        let dir = temp_dir("concurrent");
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = dir.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                acquire_or_notify(&d, false)
            }));
        }
        let mut primaries = Vec::new();
        let mut notified = 0usize;
        for h in handles {
            match h.join().unwrap() {
                AcquireResult::Primary(guard) => primaries.push(guard),
                AcquireResult::SecondaryNotified => notified += 1,
            }
        }
        assert_eq!(primaries.len(), 1, "同時啟動時只能有一個 Primary");
        assert_eq!(notified, 3, "其餘三個應喚醒主實例並退出");
        for p in primaries {
            p.cleanup();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_app_data_dir_prefers_xdg_then_home_then_fallback() {
        use std::ffi::OsStr;

        let base = PathBuf::from("/home/tester");
        let xdg = PathBuf::from("/var/lib/flatpak-data");

        // 1. XDG_DATA_HOME 有值時優先採用
        assert_eq!(
            linux_app_data_dir(Some(xdg.as_os_str()), Some(base.as_os_str())),
            Some(xdg.join("pw.shxj.mistrdp"))
        );
        // 2. XDG_DATA_HOME 為空字串時忽略，退回 $HOME/.local/share
        assert_eq!(
            linux_app_data_dir(Some(OsStr::new("")), Some(base.as_os_str())),
            Some(base.join(".local/share/pw.shxj.mistrdp"))
        );
        // 3. 未設定 XDG_DATA_HOME 同樣退回 $HOME/.local/share
        assert_eq!(
            linux_app_data_dir(None, Some(base.as_os_str())),
            Some(base.join(".local/share/pw.shxj.mistrdp"))
        );
        // 4. 兩者皆不可用時回傳 None，讓呼叫端退回暫存目錄
        assert_eq!(linux_app_data_dir(None, None), None);
        assert_eq!(linux_app_data_dir(Some(OsStr::new("")), Some(OsStr::new(""))), None);
    }
}
