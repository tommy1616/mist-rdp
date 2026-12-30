//! MistStream Host configuration, hardware-bound 8-digit Device ID helpers, Argon2id Home Password
//! hashing, per-peer password & consent rate limiting, interactive BI_AUTH wire messages,
//! reconnect tokens, and cross-platform viewer launch options & NDJSON stdin/stdout events.

use anyhow::{Context, Result, bail};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use rand::Rng;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_RELAY: &str = "";
pub const DEFAULT_LAN_PORT: u16 = 7700;

fn default_lan_port() -> u16 {
    DEFAULT_LAN_PORT
}

/// Parse a literal MistStream direct target. The caller has selected MistStream.
pub fn parse_direct_target(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    let address = raw
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("mist://"))
        .map_or(raw, |_| &raw[7..]);
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return (addr.port() != 0).then_some(addr);
    }
    let literal = address
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(address);
    literal.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, DEFAULT_LAN_PORT))
}
pub const MAX_AUTH_MSG_BYTES: usize = 16 * 1024;
pub const RATE_LIMIT_MAX_FAILS: usize = 5;
pub const RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const RATE_LIMIT_LOCKOUT_SECS: u64 = 60;
pub const CONSENT_RATE_LIMIT_MAX: usize = 3;
pub const CONSENT_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const CONSENT_DENY_COOLDOWN_SECS: u64 = 15;
pub const AUTH_FIRST_EVENT_TIMEOUT_SECS: u64 = 10;
pub const AUTH_CONSENT_WAIT_TIMEOUT_SECS: u64 = 70;
pub const RECONNECT_TOKEN_TTL_SECS: u64 = 300;
pub const MAX_RECONNECT_TOKENS: usize = 16;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Normalize any user-typed Device ID (strips spaces/hyphens) into 8 ASCII digits.
pub fn normalize_device_id(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 8 {
        Some(digits)
    } else {
        None
    }
}

/// Normalize a viewer target Device ID (strips spaces/hyphens) into 8 digits,
/// or legacy 6 digits for Relay v2.2 backward compatibility with v0.3.x Hosts.
pub fn normalize_connect_device_id(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 8 || digits.len() == 6 {
        Some(digits)
    } else {
        None
    }
}

/// Convert an 8-digit ID string to fixed `[u8; 8]` ASCII bytes.
pub fn device_id_bytes(id: &str) -> Option<[u8; 8]> {
    let norm = normalize_device_id(id)?;
    let b = norm.as_bytes();
    Some([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Convert an 8-digit or legacy 6-digit viewer target ID into ASCII bytes.
pub fn connect_device_id_bytes(id: &str) -> Option<Vec<u8>> {
    normalize_connect_device_id(id).map(|s| s.into_bytes())
}

/// Format `"48291763"` as `"4829 1763"` (and gracefully formats legacy 6-digit as `"482 917"`).
pub fn format_device_id(id: &str) -> String {
    let digits: String = id.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == 8 {
        format!("{} {}", &digits[..4], &digits[4..])
    } else if digits.len() == 6 {
        format!("{} {}", &digits[..3], &digits[3..])
    } else {
        id.to_string()
    }
}

/// Deterministically derive an 8-digit Device ID (`10000000..=99999999`) from a machine seed.
pub fn derive_device_id_from_seed(seed: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"mist-rdp:device-id:v2:");
    ctx.update(seed.trim().to_ascii_lowercase().as_bytes());
    let hash = ctx.finish();
    let val = u64::from_le_bytes(hash.as_ref()[0..8].try_into().unwrap());
    let num = 10_000_000 + (val % 90_000_000);
    format!("{num:08}")
}

/// Read the OS hardware/installation machine UUID so the Host's 8-digit Device ID
/// stays permanently bound to this computer across restarts and upgrades.
pub fn read_machine_uuid() -> Option<String> {
    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegOpenKeyExW,
            RegQueryValueExW,
        };
        use windows::core::w;

        unsafe {
            let mut hkey = HKEY::default();
            let err = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!("SOFTWARE\\Microsoft\\Cryptography"),
                Some(0),
                KEY_READ | KEY_WOW64_64KEY,
                &mut hkey,
            );
            if err.is_ok() {
                let mut byte_len: u32 = 0;
                let q1 = RegQueryValueExW(
                    hkey,
                    w!("MachineGuid"),
                    None,
                    None,
                    None,
                    Some(&mut byte_len),
                );
                let result = if q1.is_ok() && byte_len >= 2 && byte_len <= 1024 {
                    let mut buf = vec![0u8; byte_len as usize];
                    let q2 = RegQueryValueExW(
                        hkey,
                        w!("MachineGuid"),
                        None,
                        None,
                        Some(buf.as_mut_ptr()),
                        Some(&mut byte_len),
                    );
                    if q2.is_ok() {
                        let words: Vec<u16> = buf[..byte_len as usize]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .take_while(|&w| w != 0)
                            .collect();
                        let s = String::from_utf16_lossy(&words).trim().to_string();
                        if !s.is_empty() { Some(s) } else { None }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let _ = RegCloseKey(hkey);
                if result.is_some() {
                    return result;
                }
            }
        }
        // Fallback: COMPUTERNAME if registry read was blocked
        std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
        {
            if let Ok(text) = String::from_utf8(out.stdout) {
                for line in text.lines() {
                    if line.contains("IOPlatformUUID") {
                        if let Some((_, rhs)) = line.split_once('=') {
                            let val = rhs.trim().trim_matches('"').trim();
                            if !val.is_empty() {
                                return Some(val.to_string());
                            }
                        }
                    }
                }
            }
        }
        std::env::var("HOSTNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(path) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        std::env::var("HOSTNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Generate a CSPRNG 8-digit Device ID (`10000000..=99999999`) for manual collision recovery
/// (e.g., cloned Windows VMs sharing the same `MachineGuid`).
pub fn generate_random_device_id() -> String {
    let n: u32 = rand::rngs::OsRng.gen_range(10_000_000..=99_999_999);
    format!("{n:08}")
}

/// Generate this machine's hardware-bound deterministic 8-digit Device ID (`10000000..=99999999`).
/// Falls back to a CSPRNG 8-digit ID only if OS machine UUID is unavailable.
pub fn generate_device_id() -> String {
    if let Some(uuid) = read_machine_uuid() {
        return derive_device_id_from_seed(&uuid);
    }
    generate_random_device_id()
}

/// Generate a random 16-byte host secret encoded as 32 lowercase hex characters.
pub fn generate_host_secret_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill(&mut bytes);
    hex_encode(&bytes)
}

/// Generate a random 32-byte reconnect token encoded as 64 lowercase hex characters.
pub fn generate_reconnect_token_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill(&mut bytes);
    hex_encode(&bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode a 32-char hex string into `[u8; 16]`.
pub fn decode_secret_hex(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    let bytes = hex.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Three host authorization modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessPolicy {
    /// Allow unattended access via Home Password OR interactive popup consent.
    #[default]
    ConsentOrPassword,
    /// Require Home Password; reject passwordless requests immediately without popup.
    PasswordOnly,
    /// Require interactive popup consent every time (ignore Home Password).
    ConsentOnly,
}

fn default_relay() -> String {
    DEFAULT_RELAY.to_string()
}
fn default_fps() -> u32 {
    120
}
fn default_bitrate() -> u32 {
    20_000
}
fn default_true() -> bool {
    true
}

/// Persistent host configuration stored in `C:\ProgramData\MistStream\host.json`
/// (readable/writable ONLY by SYSTEM and Administrators).
/// Home Password is stored ONLY as an Argon2id PHC hash — never in plaintext.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostConfig {
    pub device_id: String,
    pub host_secret: String,
    #[serde(default)]
    pub access_policy: AccessPolicy,
    #[serde(default)]
    pub password_hash: Option<String>,
    #[serde(default = "default_relay")]
    pub relay: String,
    #[serde(default = "default_true")]
    pub lan_enabled: bool,
    #[serde(default = "default_lan_port")]
    pub lan_port: u16,
    #[serde(default = "default_true")]
    pub lan_private_only: bool,
    #[serde(default = "default_fps")]
    pub fps: u32,
    #[serde(default = "default_bitrate")]
    pub bitrate_kbps: u32,
    /// Default false (AnyDesk-style: do not lock workstation automatically on disconnect).
    #[serde(default)]
    pub lock_on_disconnect: bool,
    /// Default false (AnyDesk-style: allow local mouse/keyboard collaboration unless privacy enabled).
    #[serde(default)]
    pub block_local_input: bool,
    /// Older files omit this field and retain MistVDD's original display behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_off: Option<bool>,
    #[serde(default = "default_true")]
    pub enable_444: bool,
    #[serde(default = "default_true")]
    pub enable_vdd: bool,
}

/// Non-sensitive public projection of [`HostConfig`] stored in
/// `C:\ProgramData\MistStream\public\config.json` (read-only for standard users).
/// NEVER contains `host_secret` or `password_hash`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicHostConfig {
    pub device_id: String,
    #[serde(default)]
    pub access_policy: AccessPolicy,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default = "default_relay")]
    pub relay: String,
    #[serde(default = "default_true")]
    pub lan_enabled: bool,
    #[serde(default = "default_lan_port")]
    pub lan_port: u16,
    #[serde(default = "default_true")]
    pub lan_private_only: bool,
    #[serde(default = "default_fps")]
    pub fps: u32,
    #[serde(default = "default_bitrate")]
    pub bitrate_kbps: u32,
    #[serde(default)]
    pub lock_on_disconnect: bool,
    #[serde(default)]
    pub block_local_input: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_off: Option<bool>,
    #[serde(default = "default_true")]
    pub enable_444: bool,
    #[serde(default = "default_true")]
    pub enable_vdd: bool,
}

impl From<&HostConfig> for PublicHostConfig {
    fn from(c: &HostConfig) -> Self {
        Self {
            device_id: c.device_id.clone(),
            access_policy: c.access_policy,
            has_password: c.has_password(),
            relay: c.relay.clone(),
            lan_enabled: c.lan_enabled,
            lan_port: c.lan_port,
            lan_private_only: c.lan_private_only,
            fps: c.fps,
            bitrate_kbps: c.bitrate_kbps,
            lock_on_disconnect: c.lock_on_disconnect,
            block_local_input: c.block_local_input,
            monitor_off: c.monitor_off,
            enable_444: c.enable_444,
            enable_vdd: c.enable_vdd,
        }
    }
}

impl HostConfig {
    pub fn new_default() -> Self {
        Self {
            device_id: generate_device_id(),
            host_secret: generate_host_secret_hex(),
            access_policy: AccessPolicy::ConsentOrPassword,
            password_hash: None,
            relay: default_relay(),
            lan_enabled: true,
            lan_port: DEFAULT_LAN_PORT,
            lan_private_only: true,
            fps: default_fps(),
            bitrate_kbps: default_bitrate(),
            lock_on_disconnect: false,
            block_local_input: false,
            monitor_off: Some(false),
            enable_444: true,
            enable_vdd: true,
        }
    }

    pub fn has_password(&self) -> bool {
        self.password_hash
            .as_deref()
            .is_some_and(|h| !h.trim().is_empty())
    }

    pub fn set_password(&mut self, plaintext: &str) -> Result<()> {
        if plaintext.is_empty() {
            self.password_hash = None;
            return Ok(());
        }
        self.password_hash = Some(hash_password(plaintext)?);
        Ok(())
    }

    pub fn verify_password(&self, candidate: &str) -> bool {
        let Some(ref hash) = self.password_hash else {
            return false;
        };
        verify_password(hash, candidate)
    }

    /// Ensure `device_id` (8 digits) and `host_secret` are valid.
    /// Smoothly upgrades legacy 6-digit configs to the machine's deterministic 8-digit ID
    /// while preserving `host_secret`, `password_hash`, `access_policy`, and all preferences.
    pub fn sanitize(&mut self) -> bool {
        let mut changed = false;
        if let Some(norm) = normalize_device_id(&self.device_id) {
            if norm != self.device_id {
                self.device_id = norm;
                changed = true;
            }
        } else {
            self.device_id = generate_device_id();
            changed = true;
        }
        if decode_secret_hex(&self.host_secret).is_none() {
            self.host_secret = generate_host_secret_hex();
            changed = true;
        }
        if self.fps == 0 || self.fps > 240 {
            self.fps = default_fps();
            changed = true;
        }
        if self.bitrate_kbps < 1000 || self.bitrate_kbps > 100_000 {
            self.bitrate_kbps = default_bitrate();
            changed = true;
        }
        changed
    }
}

/// Active viewer summary exposed in `public/status.json` for MistRDP UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveViewerInfo {
    pub peer_ip: String,
    pub client_name: String,
    pub view_only: bool,
    pub connected_at_ms: u64,
}

/// Runtime heartbeat written by the Host worker to `C:\ProgramData\MistStream\public\status.json`.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct HostRuntimeStatus {
    pub device_id: String,
    pub relay: String,
    pub relay_online: bool,
    #[serde(default)]
    pub lan_listening: bool,
    #[serde(default)]
    pub lan_addresses: Vec<SocketAddr>,
    pub id_in_use: bool,
    pub active_viewer: Option<ActiveViewerInfo>,
    pub updated_at_ms: u64,
    pub worker_pid: u32,
    pub vdd_installed: bool,
    pub is_system_service: bool,
    #[serde(default)]
    pub host_version: Option<String>,
    #[serde(default)]
    pub uses_global_relays: bool,
}

/// Hash a Home Password with Argon2id (random 128-bit salt, PHC string format).
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

/// Constant-time verification of a password against a stored Argon2id PHC hash.
pub fn verify_password(phc_hash: &str, candidate: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok()
}

/// Short-lived Host-side reconnect token store (tokens stored as SHA-256 digests only).
/// Allows an already-authenticated viewer to seamlessly auto-reconnect after brief Wi-Fi/NAT
/// drops without re-prompting for consent or password (5-minute validity, rotated on every use).
#[derive(Clone, Debug)]
pub struct ReconnectGrant {
    pub view_only: bool,
    pub used_password: bool,
    pub client_name: String,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct ReconnectTokenStore {
    tokens: HashMap<[u8; 32], ReconnectGrant>,
}

impl ReconnectTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_token(token: &str) -> [u8; 32] {
        let d = digest::digest(&digest::SHA256, token.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    pub fn issue(&mut self, view_only: bool, used_password: bool, client_name: String) -> String {
        self.prune();
        if self.tokens.len() >= MAX_RECONNECT_TOKENS {
            if let Some(oldest_k) = self
                .tokens
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| *k)
            {
                self.tokens.remove(&oldest_k);
            }
        }
        let token = generate_reconnect_token_hex();
        let digest = Self::hash_token(&token);
        self.tokens.insert(
            digest,
            ReconnectGrant {
                view_only,
                used_password,
                client_name,
                expires_at: Instant::now() + Duration::from_secs(RECONNECT_TOKEN_TTL_SECS),
            },
        );
        token
    }

    /// Consume (single-use) a reconnect token if valid and unexpired.
    pub fn consume(&mut self, token: &str) -> Option<ReconnectGrant> {
        self.prune();
        if token.len() < 32 {
            return None;
        }
        let digest = Self::hash_token(token);
        let grant = self.tokens.remove(&digest)?;
        if Instant::now() < grant.expires_at {
            Some(grant)
        } else {
            None
        }
    }

    /// Revoke all outstanding reconnect tokens (e.g. when password/policy changes or host stops).
    pub fn clear(&mut self) {
        self.tokens.clear();
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.tokens.retain(|_, v| now < v.expires_at);
    }
}

/// Bucket key for auth and consent rate limiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RateLimitKey {
    Ip(IpAddr),
    LocalPort(u16),
}

impl From<IpAddr> for RateLimitKey {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

/// Per-peer rate limiter for both Home Password verification and interactive consent popups:
/// - Password: 5 consecutive failures within 60s -> 60s lockout.
/// - Consent popup: max 3 requests per 60s + 15s cooldown after local denial/timeout.
#[derive(Default)]
pub struct AuthRateLimiter {
    entries: HashMap<RateLimitKey, RateEntry>,
}

#[derive(Default)]
struct RateEntry {
    fails: Vec<Instant>,
    locked_until: Option<Instant>,
    consent_reqs: Vec<Instant>,
    consent_cooldown_until: Option<Instant>,
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_locked<K: Into<RateLimitKey>>(&mut self, key: K) -> Option<u64> {
        let key = key.into();
        let now = Instant::now();
        let entry = self.entries.get_mut(&key)?;
        if let Some(until) = entry.locked_until {
            if now < until {
                let rem = until.duration_since(now).as_secs().max(1);
                return Some(rem);
            }
            entry.locked_until = None;
            entry.fails.clear();
        }
        None
    }

    pub fn record_failure<K: Into<RateLimitKey>>(&mut self, key: K) -> Option<u64> {
        let key = key.into();
        let now = Instant::now();
        let window = Duration::from_secs(RATE_LIMIT_WINDOW_SECS);
        let entry = self.entries.entry(key).or_default();
        entry.fails.retain(|t| now.duration_since(*t) < window);
        entry.fails.push(now);
        if entry.fails.len() >= RATE_LIMIT_MAX_FAILS {
            entry.fails.clear();
            entry.locked_until = Some(now + Duration::from_secs(RATE_LIMIT_LOCKOUT_SECS));
            return Some(RATE_LIMIT_LOCKOUT_SECS);
        }
        None
    }

    pub fn record_success<K: Into<RateLimitKey>>(&mut self, key: K) {
        let key = key.into();
        self.entries.remove(&key);
    }

    pub fn check_consent_limited<K: Into<RateLimitKey>>(&mut self, key: K) -> Option<u64> {
        let key = key.into();
        let now = Instant::now();
        let window = Duration::from_secs(CONSENT_RATE_LIMIT_WINDOW_SECS);
        let entry = self.entries.get_mut(&key)?;
        if let Some(until) = entry.consent_cooldown_until {
            if now < until {
                return Some(until.duration_since(now).as_secs().max(1));
            }
            entry.consent_cooldown_until = None;
        }
        entry.consent_reqs.retain(|t| now.duration_since(*t) < window);
        if entry.consent_reqs.len() >= CONSENT_RATE_LIMIT_MAX {
            if let Some(oldest) = entry.consent_reqs.first() {
                let elapsed = now.duration_since(*oldest);
                let rem = window.saturating_sub(elapsed).as_secs().max(1);
                return Some(rem);
            }
            return Some(CONSENT_DENY_COOLDOWN_SECS);
        }
        None
    }

    pub fn record_consent_request<K: Into<RateLimitKey>>(&mut self, key: K) {
        let key = key.into();
        let now = Instant::now();
        let window = Duration::from_secs(CONSENT_RATE_LIMIT_WINDOW_SECS);
        let entry = self.entries.entry(key).or_default();
        entry.consent_reqs.retain(|t| now.duration_since(*t) < window);
        entry.consent_reqs.push(now);
    }

    pub fn record_consent_denied<K: Into<RateLimitKey>>(&mut self, key: K) {
        let key = key.into();
        let now = Instant::now();
        let entry = self.entries.entry(key).or_default();
        entry.consent_cooldown_until = Some(now + Duration::from_secs(CONSENT_DENY_COOLDOWN_SECS));
    }

    pub fn prune_stale(&mut self) {
        let now = Instant::now();
        let pw_win = Duration::from_secs(RATE_LIMIT_WINDOW_SECS);
        let cs_win = Duration::from_secs(CONSENT_RATE_LIMIT_WINDOW_SECS);
        self.entries.retain(|_, e| {
            let locked = e.locked_until.is_some_and(|u| now < u);
            let cooling = e.consent_cooldown_until.is_some_and(|u| now < u);
            e.fails.retain(|t| now.duration_since(*t) < pw_win);
            e.consent_reqs.retain(|t| now.duration_since(*t) < cs_win);
            locked || cooling || !e.fails.is_empty() || !e.consent_reqs.is_empty()
        });
    }
}

/// Client -> Host initial auth payload sent over QUIC `BI_AUTH`.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AuthRequest {
    #[zeroize(skip)]
    pub client_name: String,
    #[serde(default)]
    pub password: Option<String>,
    /// Optional Windows password or PIN for safe auto-unlock on Winlogon (never stored on host).
    #[serde(default)]
    pub unlock_secret: Option<String>,
    /// Optional Host-issued short-lived reconnect token for seamless auto-reconnect.
    #[serde(default)]
    pub reconnect_token: Option<String>,
    /// When true, client keeps `BI_AUTH` send-half open to submit live password retries or cancel.
    #[zeroize(skip)]
    #[serde(default)]
    pub interactive: bool,
}

/// Follow-up Client -> Host messages on an open interactive `BI_AUTH` stream.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthClientMsg {
    SubmitPassword {
        password: String,
        #[serde(default)]
        unlock_secret: Option<String>,
    },
    Cancel,
}

/// Host -> Client auth status stream over QUIC `BI_AUTH`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthEvent {
    Challenge {
        can_password: bool,
        can_consent: bool,
        host_locked: bool,
        timeout_secs: u32,
        #[serde(default)]
        host_name: String,
    },
    PendingConsent {
        timeout_secs: u32,
    },
    PasswordRejected {
        code: String,
        message: String,
        #[serde(default)]
        retryable: bool,
        #[serde(default)]
        lockout_secs: u64,
    },
    Unlocking,
    Approved {
        view_only: bool,
        #[serde(default)]
        host_name: String,
        #[serde(default)]
        reconnect_token: Option<String>,
    },
    Denied {
        code: String,
        message: String,
    },
}

/// Result returned when client authentication succeeds.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ApprovedAuth {
    #[zeroize(skip)]
    pub view_only: bool,
    #[zeroize(skip)]
    pub host_name: String,
    pub reconnect_token: Option<String>,
}

/// Live NDJSON commands written by MistRDP GUI into `--mist-viewer` stdin after line 1 (`ViewerLaunchOpts`).
/// Physical screen rectangle & visibility for embedding the native viewer inside a MistRDP tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedBounds {
    pub visible: bool,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ViewerStdinCmd {
    SubmitPassword {
        password: String,
        #[serde(default)]
        unlock_secret: Option<String>,
    },
    CancelAuth,
    Disconnect,
    SetEmbedBounds {
        #[zeroize(skip)]
        #[serde(flatten)]
        bounds: EmbedBounds,
    },
    /// Give foreground focus back to the active embedded viewer after the main window is restored.
    ActivateEmbed,
}

/// Cross-platform viewer launch payload passed via stdin JSON line 1 to `MistRDP --mist-viewer`
/// so secrets (`password`, `unlock_secret`) NEVER appear in command-line arguments.
#[derive(Clone, Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ViewerLaunchOpts {
    /// Target 8-digit Device ID (v2.2 multi-room mode).
    #[zeroize(skip)]
    #[serde(default)]
    pub device_id: Option<String>,
    /// Relay address for device-ID connections. The port defaults to 7701.
    #[zeroize(skip)]
    #[serde(default)]
    pub relay: Option<String>,
    /// Relay candidates in preferred order for connections initiated by the app.
    #[zeroize(skip)]
    #[serde(default)]
    pub relays: Vec<String>,
    /// Optional direct IP:port target (bypasses relay).
    #[zeroize(skip)]
    #[serde(default)]
    pub direct: Option<String>,
    /// Optional Home Password (zeroized on drop).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional Windows password/PIN for safe auto-unlock (zeroized on drop).
    #[serde(default)]
    pub unlock_secret: Option<String>,
    /// Display name sent to Host for consent popup & status display.
    #[zeroize(skip)]
    #[serde(default)]
    pub client_name: Option<String>,
    /// Friendly window title prefix (e.g. saved host label).
    #[zeroize(skip)]
    #[serde(default)]
    pub label: Option<String>,
    /// Whether to perform `BI_AUTH` handshake (true for v2 Device ID, optional for direct).
    #[zeroize(skip)]
    #[serde(default = "default_true")]
    pub use_auth: bool,
    #[zeroize(skip)]
    #[serde(default = "default_true")]
    pub enable_clip: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub no_punch: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub force_sw: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub hidden: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub seconds: u64,
    /// When true, emit JSON status lines to stdout for MistRDP GUI dialog & toast feedback.
    #[zeroize(skip)]
    #[serde(default)]
    pub emit_events: bool,
    /// Optional Windows owner HWND from MistRDP main window for seamless in-tab embedding.
    #[zeroize(skip)]
    #[serde(default)]
    pub embed_owner_hwnd: Option<isize>,
    /// Initial physical screen bounds & visibility when embedded in a MistRDP tab.
    #[zeroize(skip)]
    #[serde(default)]
    pub embed_bounds: Option<EmbedBounds>,
}

impl Default for ViewerLaunchOpts {
    fn default() -> Self {
        Self {
            device_id: None,
            relay: Some(DEFAULT_RELAY.to_string()),
            relays: Vec::new(),
            direct: None,
            password: None,
            unlock_secret: None,
            client_name: None,
            label: None,
            use_auth: true,
            enable_clip: true,
            no_punch: false,
            force_sw: false,
            hidden: false,
            seconds: 0,
            emit_events: false,
            embed_owner_hwnd: None,
            embed_bounds: None,
        }
    }
}

/// Structured status event printed as a single JSON line to stdout when `emit_events == true`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ViewerStatusEvent {
    Connecting {
        target: String,
    },
    AuthChallenge {
        can_password: bool,
        can_consent: bool,
        host_locked: bool,
        timeout_secs: u32,
        host_name: String,
    },
    WaitingConsent {
        timeout_secs: u32,
    },
    PasswordError {
        code: String,
        message: String,
        retryable: bool,
        lockout_secs: u64,
    },
    Unlocking,
    Connected {
        view_only: bool,
        #[serde(default)]
        host_name: String,
    },
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        delay_secs: u64,
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
    Closed {
        reason: String,
    },
}

pub fn emit_viewer_status(enabled: bool, ev: &ViewerStatusEvent) {
    if !enabled {
        return;
    }
    if let Ok(line) = serde_json::to_string(ev) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

/// Shared non-interactive client `BI_AUTH` handshake helper (kept for standalone CLI / tests).
pub async fn perform_client_auth<F>(
    conn: &quinn::Connection,
    req: &AuthRequest,
    on_progress: F,
) -> std::result::Result<ApprovedAuth, (String, String)>
where
    F: FnMut(&AuthEvent),
{
    perform_client_auth_interactive(conn, req, None, on_progress).await
}

/// Shared interactive client `BI_AUTH` handshake helper used by both Windows and macOS viewers.
/// When `cmd_rx` is `Some`, keeps the QUIC send stream open so the user can submit Home Password
/// retries or cancel mid-auth (canceling the Host's consent popup immediately).
pub async fn perform_client_auth_interactive<F>(
    conn: &quinn::Connection,
    req: &AuthRequest,
    mut cmd_rx: Option<&mut tokio::sync::mpsc::UnboundedReceiver<ViewerStdinCmd>>,
    mut on_progress: F,
) -> std::result::Result<ApprovedAuth, (String, String)>
where
    F: FnMut(&AuthEvent),
{
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| ("net_error".to_string(), format!("無法建立驗證通道: {e}")))?;

    send.write_all(&[crate::net::BI_AUTH])
        .await
        .map_err(|e| ("net_error".to_string(), format!("傳送驗證標頭失敗: {e}")))?;
    write_auth_msg(&mut send, req)
        .await
        .map_err(|e| ("net_error".to_string(), format!("傳送驗證資料失敗: {e}")))?;

    if !req.interactive {
        let _ = send.finish();
    }

    // Dedicated cancel-safe reader task: `quinn::RecvStream::read_exact` is NOT cancel-safe
    // when polled directly inside `tokio::select!`. Routing through an mpsc channel guarantees
    // partial frame reads are never dropped when a user stdin command wins the select race.
    let (mut ev_rx, _reader_guard) = spawn_auth_msg_reader::<AuthEvent>(recv);

    let mut waiting_extended = false;
    loop {
        let wait_secs = if waiting_extended {
            AUTH_CONSENT_WAIT_TIMEOUT_SECS
        } else {
            AUTH_FIRST_EVENT_TIMEOUT_SECS
        };

        let ev_res = if let Some(ref mut rx) = cmd_rx {
            tokio::select! {
                res = tokio::time::timeout(Duration::from_secs(wait_secs), ev_rx.recv()) => {
                    res.map(|opt| opt.unwrap_or_else(|| Err(anyhow::anyhow!("auth stream closed"))))
                }
                maybe_cmd = rx.recv() => {
                    match maybe_cmd {
                        Some(ViewerStdinCmd::SubmitPassword { ref password, ref unlock_secret }) => {
                            let msg = AuthClientMsg::SubmitPassword {
                                password: password.clone(),
                                unlock_secret: unlock_secret.clone(),
                            };
                            if let Err(e) = write_auth_msg(&mut send, &msg).await {
                                return Err(("net_error".to_string(), format!("傳送密碼失敗: {e}")));
                            }
                            waiting_extended = true;
                            continue;
                        }
                        Some(ViewerStdinCmd::CancelAuth) | Some(ViewerStdinCmd::Disconnect) => {
                            let _ = write_auth_msg(&mut send, &AuthClientMsg::Cancel).await;
                            let _ = send.finish();
                            return Err(("cancelled".to_string(), "已取消連線".to_string()));
                        }
                        Some(ViewerStdinCmd::SetEmbedBounds { .. })
                        | Some(ViewerStdinCmd::ActivateEmbed) => continue,
                        None => {
                            // Stdin closed (e.g. non-interactive single-shot pipe): stop polling stdin
                            // and continue waiting for Host auth response without false cancellation.
                            cmd_rx = None;
                            continue;
                        }
                    }
                }
            }
        } else {
            tokio::time::timeout(Duration::from_secs(wait_secs), ev_rx.recv())
                .await
                .map(|opt| opt.unwrap_or_else(|| Err(anyhow::anyhow!("auth stream closed"))))
        };

        let ev: AuthEvent = match ev_res {
            Ok(Ok(e)) => e,
            Ok(Err(_)) => {
                return Err((
                    "auth_closed".to_string(),
                    "主機中斷了驗證連線，請確認對方版本與狀態".to_string(),
                ));
            }
            Err(_) => {
                let msg = if waiting_extended {
                    "等待主機同意或密碼輸入逾時".to_string()
                } else {
                    "等待主機驗證回應逾時（若對方為舊版直連主機，請勿填寫密碼）".to_string()
                };
                return Err(("auth_timeout".to_string(), msg));
            }
        };

        on_progress(&ev);
        match ev {
            AuthEvent::Challenge { .. }
            | AuthEvent::PendingConsent { .. }
            | AuthEvent::PasswordRejected { .. }
            | AuthEvent::Unlocking => {
                waiting_extended = true;
                continue;
            }
            AuthEvent::Approved {
                view_only,
                host_name,
                reconnect_token,
            } => {
                let _ = send.finish();
                return Ok(ApprovedAuth {
                    view_only,
                    host_name,
                    reconnect_token,
                });
            }
            AuthEvent::Denied { code, message } => {
                let _ = send.finish();
                return Err((code, message));
            }
        }
    }
}

/// Write a length-prefixed JSON message (`[u32 le len][json]`) onto a QUIC SendStream.
pub async fn write_auth_msg<T: Serialize>(
    stream: &mut quinn::SendStream,
    msg: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_AUTH_MSG_BYTES {
        bail!("auth message too large ({} bytes)", bytes.len());
    }
    let len = (bytes.len() as u32).to_le_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

/// RAII guard that aborts a spawned background Tokio task on drop.
pub struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Live Host session metadata pushed to Viewer over `UNI_SESSION_META` (`b'H'`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMeta {
    pub monitor_count: u32,
    pub active_monitor: u32,
    #[serde(default)]
    pub monitor_names: Vec<String>,
    pub view_only: bool,
    pub quality: i32,
    /// Absent on older hosts. Zero is the automatic resolution option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_resolution: Option<i32>,
}

impl Default for SessionMeta {
    fn default() -> Self {
        Self {
            monitor_count: 1,
            active_monitor: 0,
            monitor_names: Vec::new(),
            view_only: false,
            quality: crate::net::QUALITY_HIGH_444,
            stream_resolution: None,
        }
    }
}

/// Read a length-prefixed JSON message (`[u32 le len][json]`) from a QUIC RecvStream.
/// NOTE: `quinn::RecvStream::read_exact` is NOT cancel-safe; do not poll directly inside `tokio::select!`.
/// Use [`spawn_auth_msg_reader`] whenever selecting alongside other futures.
pub async fn read_auth_msg<T: for<'de> Deserialize<'de>>(
    stream: &mut quinn::RecvStream,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AUTH_MSG_BYTES {
        bail!("invalid auth message length: {len}");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let val = serde_json::from_slice(&buf)?;
    Ok(val)
}

/// Spawn a dedicated cancel-safe framing reader for length-prefixed `BI_AUTH` JSON messages.
/// Calling `rx.recv()` inside `tokio::select!` is 100% cancel-safe without corrupting stream framing.
pub fn spawn_auth_msg_reader<T>(
    mut stream: quinn::RecvStream,
) -> (tokio::sync::mpsc::Receiver<Result<T>>, AbortOnDrop)
where
    T: for<'de> Deserialize<'de> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let handle = tokio::spawn(async move {
        loop {
            let item = read_auth_msg::<T>(&mut stream).await;
            let is_err = item.is_err();
            if tx.send(item).await.is_err() || is_err {
                break;
            }
        }
    });
    (rx, AbortOnDrop(handle))
}

pub fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Private host data directory (`C:\ProgramData\MistStream` on Windows).
/// Restricted to SYSTEM + Administrators only so standard local users CANNOT read
/// `host_secret` or tamper with `host.json` / `access_policy` / `relay`.
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        PathBuf::from(base).join("MistStream")
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home).join(".config").join("mist-stream")
    }
}

/// Read-only public status directory (`C:\ProgramData\MistStream\public` on Windows).
pub fn public_data_dir() -> PathBuf {
    data_dir().join("public")
}

pub fn host_config_path() -> PathBuf {
    data_dir().join("host.json")
}

pub fn public_host_config_path() -> PathBuf {
    public_data_dir().join("config.json")
}

pub fn host_status_path() -> PathBuf {
    public_data_dir().join("status.json")
}

pub fn action_error_file_path() -> PathBuf {
    public_data_dir().join("last-action-err.txt")
}

#[cfg(windows)]
fn run_icacls(args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    match std::process::Command::new("icacls.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            eprintln!(
                "[host_config] warning: icacls {:?} failed (exit {:?}): {}",
                args.first().copied().unwrap_or_default(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!(
                "[host_config] warning: failed to run icacls {:?}: {e}",
                args.first().copied().unwrap_or_default()
            );
            false
        }
    }
}

#[cfg(windows)]
fn reset_entry_acl(path: &Path) {
    let p = path.to_string_lossy();
    let reset_args = [p.as_ref(), "/reset", "/Q"];
    if run_icacls(&reset_args) {
        return;
    }
    // Recover entries whose DACL was wiped empty (e.g. by v0.5.0/v0.5.1 icacls /T)
    // and are owned by another privileged SID (handles both elevated Admin and SYSTEM callers).
    for owner in ["*S-1-5-32-544", "*S-1-5-18"] {
        if run_icacls(&[p.as_ref(), "/setowner", owner, "/Q"]) && run_icacls(&reset_args) {
            return;
        }
    }
}

#[cfg(windows)]
fn reset_children_recursive(dir: &Path, skip_child: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(skip) = skip_child {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(skip))
            {
                continue;
            }
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        reset_entry_acl(&path);
        if ft.is_dir() {
            reset_children_recursive(&path, None);
        }
    }
}

/// Apply explicit `(OI)(CI)` grants to `dir` ONLY (never `/T`, which on Windows strips
/// inherited ACEs from existing files and leaves them with an empty DACL), then `/reset`
/// every non-symlink child so existing files cleanly inherit `dir`'s ACL.
#[cfg(windows)]
fn apply_dir_acl_and_reset_children(dir: &Path, grants: &[&str], skip_child: Option<&str>) {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    let dir_str = dir.to_string_lossy().into_owned();
    let mut args: Vec<&str> = Vec::with_capacity(3 + grants.len() * 2);
    args.push(&dir_str);
    args.push("/inheritance:r");
    for grant in grants {
        args.push("/grant:r");
        args.push(grant);
    }
    args.push("/Q");
    let _ = run_icacls(&args);

    reset_children_recursive(dir, skip_child);
}

/// Lock down `C:\ProgramData\MistStream` (SYSTEM + Administrators ONLY) and create
/// `C:\ProgramData\MistStream\public` (SYSTEM + Administrators Full, Authenticated Users Read-Only).
#[cfg(windows)]
pub fn ensure_data_dir_secure(dir: &Path) {
    let pub_dir = dir.join("public");
    let _ = std::fs::create_dir_all(&pub_dir);

    apply_dir_acl_and_reset_children(
        dir,
        &["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
        Some("public"),
    );
    apply_dir_acl_and_reset_children(
        &pub_dir,
        &[
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-11:(OI)(CI)RX",
        ],
        None,
    );
}

#[cfg(not(windows))]
pub fn ensure_data_dir_secure(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let pub_dir = dir.join("public");
    let _ = std::fs::create_dir_all(&pub_dir);
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::set_permissions(&pub_dir, std::fs::Permissions::from_mode(0o755));
}

fn replace_file_atomic(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        use windows::core::PCWSTR;
        let src_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp, dst)
    }
}

pub(crate) fn atomic_write_json<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    atomic_write_json_mode(path, val, false)
}

fn atomic_write_json_private<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    atomic_write_json_mode(path, val, true)
}

fn atomic_write_json_mode<T: Serialize>(path: &Path, val: &T, private: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
    }
    let data = serde_json::to_vec_pretty(val)?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{}", std::process::id(), seq));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(not(windows))]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("open {}", tmp.display()))?;
        #[cfg(not(windows))]
        if private {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let _ = private;
        f.write_all(&data)
            .with_context(|| format!("write {}", tmp.display()))?;
        let _ = f.sync_all();
    }

    let mut last_err = None;
    for attempt in 0..5u32 {
        match replace_file_atomic(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(20u64 << attempt));
                }
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap())
        .with_context(|| format!("atomic replace {} -> {}", tmp.display(), path.display()))
}

pub fn load_host_config_from(path: &Path) -> Result<HostConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read host config {}", path.display()))?;
    let mut cfg: HostConfig = serde_json::from_str(&raw)
        .with_context(|| format!("parse host config {}", path.display()))?;
    if cfg.sanitize() {
        let _ = atomic_write_json_private(path, &cfg);
    }
    Ok(cfg)
}

/// Load existing `host.json` or initialize a new one ONLY if the file genuinely does not exist.
/// NEVER overwrites an existing `host.json` on transient read/permission/parse errors —
/// preventing accidental Device ID or Home Password wipes!
pub fn load_or_init_host_config_at(path: &Path) -> Result<HostConfig> {
    match std::fs::metadata(path) {
        Ok(_) => load_host_config_from(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let cfg = HostConfig::new_default();
            atomic_write_json_private(path, &cfg)?;
            Ok(cfg)
        }
        Err(e) => Err(anyhow::Error::new(e)
            .context(format!("cannot stat existing host config {}", path.display()))),
    }
}

pub fn load_or_init_host_config() -> Result<HostConfig> {
    let cfg = load_or_init_host_config_at(&host_config_path())?;
    let _ = save_public_host_config(&PublicHostConfig::from(&cfg));
    Ok(cfg)
}

pub fn save_host_config_at(path: &Path, cfg: &HostConfig) -> Result<()> {
    atomic_write_json_private(path, cfg)
}

pub fn save_host_config(cfg: &HostConfig) -> Result<()> {
    save_host_config_at(&host_config_path(), cfg)?;
    let _ = save_public_host_config(&PublicHostConfig::from(cfg));
    Ok(())
}

pub fn save_public_host_config(pub_cfg: &PublicHostConfig) -> Result<()> {
    atomic_write_json(&public_host_config_path(), pub_cfg)
}

pub fn load_public_host_config() -> Option<PublicHostConfig> {
    let raw = std::fs::read_to_string(public_host_config_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_host_status(status: &HostRuntimeStatus) -> Result<()> {
    atomic_write_json(&host_status_path(), status)
}

pub fn load_host_status() -> Option<HostRuntimeStatus> {
    if let Ok(raw) = std::fs::read_to_string(host_status_path()) {
        if let Ok(st) = serde_json::from_str(&raw) {
            return Some(st);
        }
    }
    let legacy_path = data_dir().join("status.json");
    let raw = std::fs::read_to_string(legacy_path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Determine the machine's friendly name for `AuthRequest.client_name` and `AuthEvent.host_name`.
pub fn local_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            #[cfg(target_os = "macos")]
            {
                std::process::Command::new("scutil")
                    .args(["--get", "ComputerName"])
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Mac".into())
            }
            #[cfg(not(target_os = "macos"))]
            {
                "MistRDP Client".into()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_direct_target_parsing() {
        for input in ["192.168.1.49", "192.168.1.49:7700", "MIST://192.168.1.49"] {
            assert_eq!(parse_direct_target(input).unwrap().to_string(), "192.168.1.49:7700");
        }
        for (input, output) in [
            ("mist://192.168.1.49:8800", "192.168.1.49:8800"),
            ("mist://fd00::1", "[fd00::1]:7700"),
            ("[fe80::1%3]:8800", "[fe80::1%3]:8800"),
        ] {
            assert_eq!(parse_direct_target(input).unwrap().to_string(), output);
        }
        for input in ["4829 1734", "mist://192.168.1.49:0", "mist://host.example", "192.168.1.999"] {
            assert_eq!(parse_direct_target(input), None, "{input}");
        }
    }
    use std::net::Ipv4Addr;

    #[test]
    fn device_id_normalize_format_and_deterministic_derivation() {
        assert_eq!(normalize_device_id("4829 1763").as_deref(), Some("48291763"));
        assert_eq!(normalize_device_id("4829-1763").as_deref(), Some("48291763"));
        assert_eq!(normalize_device_id("00012345").as_deref(), Some("00012345"));
        assert_eq!(normalize_device_id("482917"), None);
        assert_eq!(normalize_device_id("1234567"), None);
        assert_eq!(normalize_device_id("123456789"), None);
        assert_eq!(format_device_id("48291763"), "4829 1763");
        assert_eq!(format_device_id("482917"), "482 917");
        assert_eq!(normalize_connect_device_id("4829 1763").as_deref(), Some("48291763"));
        assert_eq!(normalize_connect_device_id("242 712").as_deref(), Some("242712"));
        assert_eq!(normalize_connect_device_id("12345"), None);
        assert_eq!(normalize_connect_device_id("1234567"), None);
        assert_eq!(connect_device_id_bytes("242712").as_deref(), Some(b"242712".as_slice()));
        assert_eq!(connect_device_id_bytes("48291763").as_deref(), Some(b"48291763".as_slice()));

        // Deterministic derivation produces identical 8-digit IDs for the same machine UUID
        let d1 = derive_device_id_from_seed("A1B2C3D4-E5F6-7890-ABCD-1234567890EF");
        let d2 = derive_device_id_from_seed("a1b2c3d4-e5f6-7890-abcd-1234567890ef");
        let d3 = derive_device_id_from_seed("00000000-0000-0000-0000-000000000001");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_eq!(d1.len(), 8);
        assert!(d1.chars().all(|c| c.is_ascii_digit()));
        assert!(!d1.starts_with('0'));

        let generated = generate_device_id();
        assert_eq!(generated.len(), 8);
        assert_eq!(generated, generate_device_id(), "machine ID must stay stable!");
    }

    #[test]
    fn host_secret_roundtrip() {
        let hex = generate_host_secret_hex();
        assert_eq!(hex.len(), 32);
        let raw = decode_secret_hex(&hex).expect("valid hex");
        assert_eq!(raw.len(), 16);
        assert!(decode_secret_hex("short").is_none());
        assert!(decode_secret_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_none());
    }

    #[test]
    fn argon2id_hash_and_verify() {
        let hash = hash_password("MyHomePass!2026").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(!hash.contains("MyHomePass!2026"));
        assert!(verify_password(&hash, "MyHomePass!2026"));
        assert!(!verify_password(&hash, "wrong"));
        assert!(!verify_password(&hash, ""));
    }

    #[test]
    fn reconnect_token_single_use_and_clear() {
        let mut store = ReconnectTokenStore::new();
        let tok = store.issue(false, true, "MacBook".into());
        assert_eq!(tok.len(), 64);
        let grant = store.consume(&tok).expect("first use succeeds");
        assert!(!grant.view_only);
        assert!(grant.used_password);
        assert_eq!(grant.client_name, "MacBook");
        assert!(store.consume(&tok).is_none(), "token must be single-use");

        let tok2 = store.issue(true, false, "iPad".into());
        store.clear();
        assert!(store.consume(&tok2).is_none(), "clear revokes all tokens");
    }

    #[test]
    fn rate_limiter_locks_after_five_failures() {
        let mut rl = AuthRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let other = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));
        for i in 0..4 {
            assert!(rl.check_locked(ip).is_none(), "attempt {i}");
            assert!(rl.record_failure(ip).is_none());
        }
        assert_eq!(rl.record_failure(ip), Some(RATE_LIMIT_LOCKOUT_SECS));
        assert!(rl.check_locked(ip).is_some());
        assert!(rl.check_locked(other).is_none());
        assert!(rl.check_locked(RateLimitKey::LocalPort(40001)).is_none());
        rl.record_success(ip);
        assert!(rl.check_locked(ip).is_none());
    }

    #[test]
    fn consent_rate_limiter_enforces_window_and_cooldown() {
        let mut rl = AuthRateLimiter::new();
        let ip = IpAddr::V4(Ipv4Addr::new(9, 8, 7, 6));
        for _ in 0..CONSENT_RATE_LIMIT_MAX {
            assert!(rl.check_consent_limited(ip).is_none());
            rl.record_consent_request(ip);
        }
        assert!(rl.check_consent_limited(ip).is_some());

        let ip2 = IpAddr::V4(Ipv4Addr::new(9, 8, 7, 7));
        assert!(rl.check_consent_limited(ip2).is_none());
        rl.record_consent_denied(ip2);
        assert!(rl.check_consent_limited(ip2).is_some());
    }

    #[test]
    fn public_host_config_strips_secrets() {
        let mut cfg = HostConfig::new_default();
        assert!(!cfg.lock_on_disconnect);
        assert!(!cfg.block_local_input);
        cfg.set_password("SuperSecret!99").expect("hash");
        let pub_cfg = PublicHostConfig::from(&cfg);
        assert_eq!(pub_cfg.device_id, cfg.device_id);
        assert!(pub_cfg.has_password);
        let serialized = serde_json::to_string(&pub_cfg).expect("ser");
        assert!(!serialized.contains(&cfg.host_secret));
        assert!(!serialized.contains("argon2id"));
        assert!(!serialized.contains("SuperSecret"));
    }

    #[test]
    fn host_config_roundtrip_and_never_overwrites_corrupt_file() {
        let dir = std::env::temp_dir().join(format!("mist_cfg_test_{}", std::process::id()));
        let path = dir.join("host.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = load_or_init_host_config_at(&path).expect("init");
        assert_eq!(cfg.device_id.len(), 8);
        assert!(!cfg.has_password());
        assert!(!cfg.lock_on_disconnect);
        assert!(!cfg.block_local_input);
        cfg.access_policy = AccessPolicy::PasswordOnly;
        cfg.set_password("secret-home-123").expect("set pw");
        save_host_config_at(&path, &cfg).expect("save");

        let raw = std::fs::read_to_string(&path).expect("read raw");
        assert!(!raw.contains("secret-home-123"), "plaintext password leaked!");

        let reloaded = load_host_config_from(&path).expect("reload");
        assert_eq!(reloaded.device_id, cfg.device_id);
        assert_eq!(reloaded.host_secret, cfg.host_secret);
        assert_eq!(reloaded.access_policy, AccessPolicy::PasswordOnly);
        assert!(reloaded.verify_password("secret-home-123"));
        assert!(!reloaded.verify_password("bad"));

        // Corrupt JSON must NOT be overwritten by load_or_init_host_config_at
        std::fs::write(&path, "{broken json").unwrap();
        assert!(load_or_init_host_config_at(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{broken json");

        // Legacy 6-digit config upgrades smoothly to 8-digit while preserving password & secret
        let legacy_json = serde_json::json!({
            "device_id": "156496",
            "host_secret": cfg.host_secret,
            "access_policy": "password_only",
            "password_hash": cfg.password_hash,
            "relay": DEFAULT_RELAY
        });
        std::fs::write(&path, serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();
        let migrated = load_or_init_host_config_at(&path).expect("migrate");
        assert_eq!(migrated.device_id.len(), 8);
        assert_eq!(migrated.host_secret, cfg.host_secret);
        assert!(migrated.verify_password("secret-home-123"));
        assert!(migrated.lan_enabled);
        assert_eq!(migrated.lan_port, DEFAULT_LAN_PORT);
        assert!(migrated.lan_private_only);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn viewer_launch_opts_roundtrip() {
        let mut opts = ViewerLaunchOpts::default();
        opts.device_id = Some("48291763".into());
        opts.relay = Some(DEFAULT_RELAY.into());
        opts.password = Some("home-pw".into());
        opts.unlock_secret = Some("1234".into());
        opts.client_name = Some("TestMac".into());
        opts.emit_events = true;
        let json = serde_json::to_string(&opts).expect("ser");
        let back: ViewerLaunchOpts = serde_json::from_str(&json).expect("de");
        assert_eq!(back.device_id.as_deref(), Some("48291763"));
        assert_eq!(back.password.as_deref(), Some("home-pw"));
        assert_eq!(back.unlock_secret.as_deref(), Some("1234"));
        assert!(back.emit_events);
        assert!(back.embed_owner_hwnd.is_none());
        assert!(back.embed_bounds.is_none());

        let bounds = EmbedBounds {
            visible: true,
            x: 120,
            y: 144,
            width: 1272,
            height: 772,
        };
        opts.embed_owner_hwnd = Some(0x123456);
        opts.embed_bounds = Some(bounds);
        let json2 = serde_json::to_string(&opts).expect("ser2");
        let back2: ViewerLaunchOpts = serde_json::from_str(&json2).expect("de2");
        assert_eq!(back2.embed_owner_hwnd, Some(0x123456));
        assert_eq!(back2.embed_bounds, Some(bounds));

        let cmd = ViewerStdinCmd::SetEmbedBounds { bounds };
        let cj = serde_json::to_string(&cmd).expect("cmd ser");
        let cback: ViewerStdinCmd = serde_json::from_str(&cj).expect("cmd de");
        match cback {
            ViewerStdinCmd::SetEmbedBounds { bounds: got } => assert_eq!(got, bounds),
            other => panic!("unexpected cmd: {other:?}"),
        }
    }

    #[test]
    fn session_meta_and_random_id_roundtrip() {
        let meta = SessionMeta {
            monitor_count: 3,
            active_monitor: 1,
            monitor_names: vec!["DISPLAY1".into(), "DISPLAY2".into(), "DISPLAY3".into()],
            view_only: true,
            quality: crate::net::QUALITY_BALANCED,
            stream_resolution: Some(3),
        };
        let j = serde_json::to_string(&meta).expect("ser");
        let back: SessionMeta = serde_json::from_str(&j).expect("de");
        assert_eq!(back.monitor_count, 3);
        assert_eq!(back.active_monitor, 1);
        assert!(back.view_only);
        assert_eq!(back.quality, crate::net::QUALITY_BALANCED);
        assert_eq!(back.stream_resolution, Some(3));
        #[derive(Deserialize)]
        struct LegacySessionMeta {
            monitor_count: u32,
            active_monitor: u32,
            monitor_names: Vec<String>,
            view_only: bool,
            quality: i32,
        }
        let old_reader: LegacySessionMeta = serde_json::from_str(&j).unwrap();
        assert_eq!(old_reader.monitor_count, meta.monitor_count);
        assert_eq!(old_reader.active_monitor, meta.active_monitor);
        assert_eq!(old_reader.monitor_names, meta.monitor_names);
        assert_eq!(old_reader.view_only, meta.view_only);
        assert_eq!(old_reader.quality, meta.quality);
        let old = r#"{"monitor_count":1,"active_monitor":0,"view_only":false,"quality":1}"#;
        assert_eq!(serde_json::from_str::<SessionMeta>(old).unwrap().stream_resolution, None);

        let r1 = generate_random_device_id();
        let r2 = generate_random_device_id();
        assert_eq!(r1.len(), 8);
        assert!(r1.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(r2.len(), 8);
        assert!(r2.bytes().all(|b| b.is_ascii_digit()));
    }

    #[tokio::test]
    async fn spawn_auth_msg_reader_is_cancel_safe_across_select_interruptions() {
        let srv = crate::net::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv.local_addr().unwrap();
        let cli = crate::net::client_endpoint().unwrap();

        let (srv_conn, cli_conn) = tokio::try_join!(
            async {
                let inc = srv.accept().await.ok_or_else(|| anyhow::anyhow!("no inc"))?;
                Ok::<_, anyhow::Error>(inc.await?)
            },
            async { Ok::<_, anyhow::Error>(cli.connect(addr, "mist")?.await?) }
        )
        .unwrap();

        let (mut send, _recv_unused) = cli_conn.open_bi().await.unwrap();
        // QUIC opens peer-visible streams lazily on first byte written
        send.write_all(&[crate::net::BI_AUTH]).await.unwrap();
        let (_send_unused, mut recv) = srv_conn.accept_bi().await.unwrap();
        let mut tag = [0u8; 1];
        recv.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag[0], crate::net::BI_AUTH);

        let (mut rx, _guard) = spawn_auth_msg_reader::<AuthClientMsg>(recv);

        // Interrupt select! multiple times with short timers BEFORE the client writes anything
        for _ in 0..5 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                msg = rx.recv() => panic!("unexpected early message: {msg:?}"),
            }
        }

        // Now send two framed messages with a split delay; framing must stay 100% intact
        write_auth_msg(
            &mut send,
            &AuthClientMsg::SubmitPassword {
                password: "first".into(),
                unlock_secret: None,
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        write_auth_msg(
            &mut send,
            &AuthClientMsg::SubmitPassword {
                password: "second".into(),
                unlock_secret: Some("pin".into()),
            },
        )
        .await
        .unwrap();

        let m1 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let m2 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        match &m1 {
            AuthClientMsg::SubmitPassword { password, .. } => assert_eq!(password, "first"),
            other => panic!("unexpected m1: {other:?}"),
        }
        match &m2 {
            AuthClientMsg::SubmitPassword { password, unlock_secret } => {
                assert_eq!(password, "second");
                assert_eq!(unlock_secret.as_deref(), Some("pin"));
            }
            other => panic!("unexpected m2: {other:?}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_helper_preserves_and_recovers_existing_files() {
        let user = std::env::var("USERNAME").expect("USERNAME");
        let user_grant = format!("{user}:(OI)(CI)F");
        let dir = std::env::temp_dir().join(format!("mist_acl_test_{}", std::process::id()));
        let pub_dir = dir.join("public");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&pub_dir).expect("mkdir");

        let host_path = dir.join("host.json");
        let cfg_path = pub_dir.join("config.json");
        let st_path = pub_dir.join("status.json");
        std::fs::write(&host_path, "host-secret").unwrap();
        std::fs::write(&cfg_path, "pub-cfg").unwrap();
        std::fs::write(&st_path, "pub-st").unwrap();

        // Reproduce the v0.5.0/v0.5.1 bug: /inheritance:r + (OI)(CI) + /T wipes file DACLs empty.
        let pub_str = pub_dir.to_string_lossy().into_owned();
        assert!(run_icacls(&[
            &pub_str,
            "/inheritance:r",
            "/grant:r",
            &user_grant,
            "/grant:r",
            "*S-1-5-11:(OI)(CI)RX",
            "/T",
            "/Q",
        ]));
        assert!(
            std::fs::read_to_string(&st_path).is_err(),
            "buggy icacls /T should have wiped existing file DACL"
        );

        // Apply the refactored helper: must preserve host.json and heal both public files.
        apply_dir_acl_and_reset_children(&dir, &[&user_grant], Some("public"));
        apply_dir_acl_and_reset_children(
            &pub_dir,
            &[&user_grant, "*S-1-5-11:(OI)(CI)RX"],
            None,
        );

        assert_eq!(std::fs::read_to_string(&host_path).unwrap(), "host-secret");
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "pub-cfg");
        assert_eq!(std::fs::read_to_string(&st_path).unwrap(), "pub-st");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
