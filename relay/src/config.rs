use anyhow::{bail, Context, Result};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: &str = "2.2";

const PBKDF2_ITERATIONS: u32 = 100_000;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RelayConfig {
    pub udp_bind: String,
    pub udp_port: u16,
    pub web_bind: String,
    pub web_port: u16,
    pub public_host: String,
    pub owners_file: String,
    pub auto_start_relay: bool,
    pub auto_open_browser: bool,
    pub pin_host_heartbeat_ip: bool,
    pub max_owners: usize,
    pub max_rooms: usize,
    pub max_viewers_per_room: usize,
    pub max_owners_per_ip: usize,
    pub max_new_reg_per_ip: usize,
    /// PBKDF2-HMAC-SHA256 hash ("pbkdf2-sha256$100000$<salt_hex>$<hash_hex>"). Empty = no password.
    pub admin_password_hash: String,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            udp_bind: "0.0.0.0".to_string(),
            udp_port: 7701,
            web_bind: "127.0.0.1".to_string(),
            web_port: 7702,
            public_host: String::new(),
            owners_file: String::new(),
            auto_start_relay: true,
            auto_open_browser: true,
            pin_host_heartbeat_ip: false,
            max_owners: 10_000,
            max_rooms: 2_000,
            max_viewers_per_room: 16,
            max_owners_per_ip: 50,
            max_new_reg_per_ip: 10,
            admin_password_hash: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicConfigView {
    pub udp_bind: String,
    pub udp_port: u16,
    pub web_bind: String,
    pub web_port: u16,
    pub public_host: String,
    pub owners_file: String,
    pub auto_start_relay: bool,
    pub auto_open_browser: bool,
    pub pin_host_heartbeat_ip: bool,
    pub max_owners: usize,
    pub max_rooms: usize,
    pub max_viewers_per_room: usize,
    pub max_owners_per_ip: usize,
    pub max_new_reg_per_ip: usize,
    pub password_enabled: bool,
    pub remote_web_enabled: bool,
}

impl RelayConfig {
    pub fn to_public_view(&self) -> PublicConfigView {
        PublicConfigView {
            udp_bind: self.udp_bind.clone(),
            udp_port: self.udp_port,
            web_bind: self.web_bind.clone(),
            web_port: self.web_port,
            public_host: self.public_host.clone(),
            owners_file: self.owners_file.clone(),
            auto_start_relay: self.auto_start_relay,
            auto_open_browser: self.auto_open_browser,
            pin_host_heartbeat_ip: self.pin_host_heartbeat_ip,
            max_owners: self.max_owners,
            max_rooms: self.max_rooms,
            max_viewers_per_room: self.max_viewers_per_room,
            max_owners_per_ip: self.max_owners_per_ip,
            max_new_reg_per_ip: self.max_new_reg_per_ip,
            password_enabled: !self.admin_password_hash.is_empty(),
            remote_web_enabled: !is_loopback_host(&self.web_bind),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.udp_port == 0 {
            bail!("UDP 連接埠不可為 0");
        }
        if self.web_port == 0 {
            bail!("管理介面連接埠不可為 0");
        }
        let _: IpAddr = self
            .udp_bind
            .parse()
            .with_context(|| format!("無效的 UDP 監聽位址: {}", self.udp_bind))?;
        let _: IpAddr = self
            .web_bind
            .parse()
            .with_context(|| format!("無效的管理介面監聽位址: {}", self.web_bind))?;
        if !self.public_host.is_empty() && !is_valid_public_host(&self.public_host) {
            bail!("公開位址只允許合法的網域名稱或 IP 位址");
        }
        if !is_loopback_host(&self.web_bind) && self.admin_password_hash.is_empty() {
            bail!("開放遠端存取管理介面（非 127.0.0.1）前，必須先設定管理密碼");
        }
        if self.max_owners < 1 || self.max_owners > 1_000_000 {
            bail!("max_owners 需介於 1 與 1,000,000 之間");
        }
        if self.max_rooms < 1 || self.max_rooms > 100_000 {
            bail!("max_rooms 需介於 1 與 100,000 之間");
        }
        if self.max_viewers_per_room < 1 || self.max_viewers_per_room > 256 {
            bail!("max_viewers_per_room 需介於 1 與 256 之間");
        }
        if self.max_owners_per_ip < 1 || self.max_owners_per_ip > 10_000 {
            bail!("max_owners_per_ip 需介於 1 與 10,000 之間");
        }
        if self.max_new_reg_per_ip < 1 || self.max_new_reg_per_ip > 1_000 {
            bail!("max_new_reg_per_ip 需介於 1 與 1,000 之間");
        }
        Ok(())
    }

    pub fn udp_socket_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr = self.udp_bind.parse()?;
        Ok(SocketAddr::new(ip, self.udp_port))
    }

    pub fn web_socket_addr(&self) -> Result<SocketAddr> {
        let ip: IpAddr = self.web_bind.parse()?;
        Ok(SocketAddr::new(ip, self.web_port))
    }

    pub fn effective_owners_path(&self, data_dir: &Path) -> PathBuf {
        if self.owners_file.trim().is_empty() {
            data_dir.join("owners.json")
        } else {
            PathBuf::from(self.owners_file.trim())
        }
    }

    pub fn password_required(&self) -> bool {
        !self.admin_password_hash.is_empty() || !is_loopback_host(&self.web_bind)
    }
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match trimmed.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

pub fn is_valid_public_host(host: &str) -> bool {
    let s = host.trim();
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Domain name validation: ASCII letters, digits, hyphens, dots; no whitespace or shell metachars
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("..")
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("MistRelay");
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("MistRelay");
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("mist-relay");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".config").join("mist-relay");
            }
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("mist-relay-data")
}

pub fn load_config(path: &Path) -> Result<RelayConfig> {
    if !path.exists() {
        return Ok(RelayConfig::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("讀取設定檔失敗: {}", path.display()))?;
    let cfg: RelayConfig = serde_json::from_str(&raw)
        .with_context(|| format!("解析設定檔 JSON 失敗: {}", path.display()))?;
    Ok(cfg)
}

pub fn save_config(path: &Path, cfg: &RelayConfig) -> Result<()> {
    let json = serde_json::to_string_pretty(cfg)?;
    atomic_write_bytes(path, json.as_bytes())
}

pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("data");
    let tmp = path.with_file_name(format!("{}.tmp.{}.{}", file_name, std::process::id(), seq));

    write_private_file(&tmp, data)?;

    let mut last_err = None;
    for attempt in 0..5u32 {
        match replace_file_atomic(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(20u64 << attempt));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(anyhow::anyhow!(
        "原子寫入檔案失敗 ({}): {}",
        path.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".into())
    ))
}

fn replace_file_atomic(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, dst)
    }
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
}

pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 {
        bail!("管理密碼長度至少需要 8 個字元");
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("產生隨機 salt 失敗"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    let iters = NonZeroU32::new(PBKDF2_ITERATIONS).unwrap();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        password.as_bytes(),
        out.as_mut(),
    );
    Ok(format!(
        "pbkdf2-sha256${}${}${}",
        PBKDF2_ITERATIONS,
        hex_encode(&salt),
        hex_encode(out.as_ref())
    ))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let iters: u32 = match parts[1].parse() {
        Ok(v) if v >= 10_000 && v <= 5_000_000 => v,
        _ => return false,
    };
    let salt = match hex_decode(parts[2]) {
        Some(v) if v.len() >= 8 => v,
        _ => return false,
    };
    let expected = match hex_decode(parts[3]) {
        Some(v) if v.len() == 32 => v,
        _ => return false,
    };
    let Some(nz) = NonZeroU32::new(iters) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        nz,
        &salt,
        password.as_bytes(),
        &expected,
    )
    .is_ok()
}

pub fn generate_random_password(len: usize) -> Result<Zeroizing<String>> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; len];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("產生隨機密碼失敗"))?;
    let s: String = buf
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    Ok(Zeroizing::new(s))
}

pub fn generate_random_hex(byte_len: usize) -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; byte_len];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("產生隨機亂數失敗"))?;
    Ok(hex_encode(&buf))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = from_hex_digit(chunk[0])?;
        let lo = from_hex_digit(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let h = hash_password("MyStrongPass123").unwrap();
        assert!(h.starts_with("pbkdf2-sha256$100000$"));
        assert!(verify_password("MyStrongPass123", &h));
        assert!(!verify_password("WrongPass123", &h));
        assert!(hash_password("short").is_err());
    }

    #[test]
    fn remote_bind_requires_password() {
        let mut cfg = RelayConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.web_bind = "0.0.0.0".to_string();
        assert!(cfg.validate().is_err());
        cfg.admin_password_hash = hash_password("StrongPass99").unwrap();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn loopback_and_host_validation() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.5"));
        assert!(is_valid_public_host("relay.example.com"));
        assert!(is_valid_public_host("203.0.113.10"));
        assert!(!is_valid_public_host("bad host; rm -rf /"));
    }
}
