use crate::config::{atomic_write_bytes, hex_decode, hex_encode};
use crate::stats::{suppressed_suffix, RelayStats};
use anyhow::Result;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::Ordering;

pub const LEGACY_TTL_MS: u64 = 5_000;
pub const HOST_TTL_MS: u64 = 12_000;
pub const VIEWER_TTL_MS: u64 = 12_000;
pub const OWNER_EXPIRE_MS: u64 = 30 * 24 * 3600 * 1000;
pub const NEW_REG_WINDOW_MS: u64 = 60_000;
pub const MAX_UDP_SEND_BYTES: usize = 64_000;
pub const MAX_LAN_LEN: usize = 64;
/// Hard cap on distinct source IPs tracked in the new-registration sliding window
/// (guards against memory growth under source-IP spoofing floods).
pub const MAX_IP_NEW_REG_TRACKED: usize = 4_096;

#[derive(Debug, Clone)]
pub struct ProtocolLimits {
    pub max_owners: usize,
    pub max_rooms: usize,
    pub max_viewers_per_room: usize,
    pub max_owners_per_ip: usize,
    pub max_new_reg_per_ip: usize,
    pub pin_host_heartbeat_ip: bool,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_owners: 10_000,
            max_rooms: 2_000,
            max_viewers_per_room: 16,
            max_owners_per_ip: 50,
            max_new_reg_per_ip: 10,
            pin_host_heartbeat_ip: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerRecord {
    pub secret: String,
    pub ts: u64,
    #[serde(default)]
    pub ip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerPublicView {
    /// Device ID (6-digit v2.1 or 8-digit v2.2; JSON key kept as `id6` for dashboard compat).
    pub id6: String,
    pub ts: u64,
    pub ip: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewerPublicView {
    pub tag: u16,
    pub addr: String,
    pub lan: String,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoomPublicView {
    /// Device ID (6-digit v2.1 or 8-digit v2.2; JSON key kept as `id6` for dashboard compat).
    pub id6: String,
    pub host_addr: String,
    pub host_lan: String,
    pub host_age_ms: u64,
    pub viewers: Vec<ViewerPublicView>,
    pub fwd_packets: u64,
    pub fwd_bytes: u64,
}

#[derive(Debug, Clone)]
struct LegacyPeer {
    addr: SocketAddr,
    lan: String,
    ts: u64,
}

#[derive(Debug, Clone)]
struct RoomHost {
    addr: SocketAddr,
    lan: String,
    secret_bytes: [u8; 16],
    ts: u64,
    nonce: [u8; 8],
    prev_nonce: Option<[u8; 8]>,
    /// Whether the offline event has already been logged for this host episode.
    offline_logged: bool,
}

#[derive(Debug, Clone)]
struct RoomViewer {
    tag: u16,
    addr: SocketAddr,
    lan: String,
    ts: u64,
}

#[derive(Debug, Default)]
struct Room {
    host: Option<RoomHost>,
    viewers: HashMap<u16, RoomViewer>,
    fwd_packets: u64,
    fwd_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPacket {
    pub to: SocketAddr,
    pub data: Vec<u8>,
}

pub struct RelayCore {
    limits: ProtocolLimits,
    rng: SystemRandom,
    legacy_host: Option<LegacyPeer>,
    legacy_viewer: Option<LegacyPeer>,
    owners: HashMap<String, OwnerRecord>,
    rooms: HashMap<String, Room>,
    ip_new_reg: HashMap<IpAddr, Vec<u64>>,
    owners_dirty: bool,
}

impl RelayCore {
    pub fn new(limits: ProtocolLimits) -> Self {
        Self {
            limits,
            rng: SystemRandom::new(),
            legacy_host: None,
            legacy_viewer: None,
            owners: HashMap::new(),
            rooms: HashMap::new(),
            ip_new_reg: HashMap::new(),
            owners_dirty: false,
        }
    }

    pub fn update_limits(&mut self, limits: ProtocolLimits) {
        self.limits = limits;
    }

    pub fn load_owners_file(&mut self, path: &Path, now_ms: u64) -> Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let raw = fs::read_to_string(path)?;
        let parsed: HashMap<String, OwnerRecord> = serde_json::from_str(&raw)?;
        self.owners.clear();
        for (device_id, entry) in parsed {
            if is_valid_device_id_str(&device_id)
                && entry.secret.len() == 32
                && hex_decode(&entry.secret).map(|b| b.len() == 16).unwrap_or(false)
                && now_ms.saturating_sub(entry.ts) < OWNER_EXPIRE_MS
            {
                self.owners.insert(
                    device_id,
                    OwnerRecord {
                        secret: entry.secret.to_ascii_lowercase(),
                        ts: entry.ts,
                        ip: entry.ip.chars().take(64).collect(),
                    },
                );
                if self.owners.len() >= self.limits.max_owners {
                    break;
                }
            }
        }
        self.owners_dirty = false;
        Ok(self.owners.len())
    }

    pub fn save_owners_if_dirty(&mut self, path: &Path, now_ms: u64, force: bool) -> Result<bool> {
        if !force && !self.owners_dirty {
            return Ok(false);
        }
        self.owners
            .retain(|_, entry| now_ms.saturating_sub(entry.ts) < OWNER_EXPIRE_MS);
        let ordered: BTreeMap<&String, &OwnerRecord> = self.owners.iter().collect();
        let json = serde_json::to_string_pretty(&ordered)?;
        atomic_write_bytes(path, json.as_bytes())?;
        self.owners_dirty = false;
        Ok(true)
    }

    pub fn owner_count(&self) -> usize {
        self.owners.len()
    }

    pub fn active_counts(&self, now_ms: u64) -> (usize, usize) {
        let mut active_rooms = 0usize;
        let mut active_viewers = 0usize;
        for room in self.rooms.values() {
            let host_fresh = room
                .host
                .as_ref()
                .map(|h| now_ms.saturating_sub(h.ts) <= HOST_TTL_MS)
                .unwrap_or(false);
            if host_fresh {
                active_rooms += 1;
            }
            for v in room.viewers.values() {
                if now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS {
                    active_viewers += 1;
                }
            }
        }
        (active_rooms, active_viewers)
    }

    pub fn list_rooms(&self, now_ms: u64) -> Vec<RoomPublicView> {
        let mut out = Vec::new();
        for (device_id, room) in &self.rooms {
            let Some(host) = &room.host else { continue };
            let host_age = now_ms.saturating_sub(host.ts);
            if host_age > HOST_TTL_MS * 2 {
                continue;
            }
            let mut viewers: Vec<ViewerPublicView> = room
                .viewers
                .values()
                .filter(|v| now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS * 2)
                .map(|v| ViewerPublicView {
                    tag: v.tag,
                    addr: v.addr.to_string(),
                    lan: v.lan.clone(),
                    age_ms: now_ms.saturating_sub(v.ts),
                })
                .collect();
            viewers.sort_by_key(|v| v.tag);
            out.push(RoomPublicView {
                id6: device_id.clone(),
                host_addr: host.addr.to_string(),
                host_lan: host.lan.clone(),
                host_age_ms: host_age,
                viewers,
                fwd_packets: room.fwd_packets,
                fwd_bytes: room.fwd_bytes,
            });
        }
        out.sort_by(|a, b| a.id6.cmp(&b.id6));
        out
    }

    pub fn list_owners(&self, now_ms: u64) -> Vec<OwnerPublicView> {
        let mut out: Vec<OwnerPublicView> = self
            .owners
            .iter()
            .filter(|(_, e)| now_ms.saturating_sub(e.ts) < OWNER_EXPIRE_MS)
            .map(|(device_id, e)| {
                let active = self
                    .rooms
                    .get(device_id)
                    .and_then(|r| r.host.as_ref())
                    .map(|h| now_ms.saturating_sub(h.ts) <= HOST_TTL_MS)
                    .unwrap_or(false);
                OwnerPublicView {
                    id6: device_id.clone(),
                    ts: e.ts,
                    ip: e.ip.clone(),
                    active,
                }
            })
            .collect();
        out.sort_by(|a, b| b.active.cmp(&a.active).then_with(|| b.ts.cmp(&a.ts)));
        out
    }

    pub fn kick_room(&mut self, device_id: &str) -> bool {
        self.rooms.remove(device_id).is_some()
    }

    pub fn delete_owner(&mut self, device_id: &str) -> bool {
        self.rooms.remove(device_id);
        let removed = self.owners.remove(device_id).is_some();
        if removed {
            self.owners_dirty = true;
        }
        removed
    }

    pub fn cleanup_self_test(&mut self, device_id: &str, src_ip: IpAddr, since_ms: u64) {
        self.rooms.remove(device_id);
        self.owners.remove(device_id);
        if let Some(arr) = self.ip_new_reg.get_mut(&src_ip) {
            if let Some(pos) = arr.iter().rposition(|t| *t >= since_ms) {
                arr.remove(pos);
            }
            if arr.is_empty() {
                self.ip_new_reg.remove(&src_ip);
            }
        }
    }

    pub fn prune_expired_owners(&mut self, now_ms: u64) -> usize {
        let before = self.owners.len();
        self.owners
            .retain(|_, entry| now_ms.saturating_sub(entry.ts) < OWNER_EXPIRE_MS);
        let pruned = before.saturating_sub(self.owners.len());
        if pruned > 0 {
            self.owners_dirty = true;
        }
        pruned
    }

    pub fn cleanup_stale(&mut self, now_ms: u64, stats: &RelayStats) -> (usize, usize) {
        for (device_id, room) in self.rooms.iter_mut() {
            if let Some(host) = room.host.as_mut() {
                let idle_ms = now_ms.saturating_sub(host.ts);
                if idle_ms > HOST_TTL_MS && !host.offline_logged {
                    host.offline_logged = true;
                    stats.log(
                        "INFO",
                        "room",
                        format!(
                            "主機 {} 離線（最後心跳 {} 秒前，最後位址 {}）",
                            device_id,
                            idle_ms / 1000,
                            host.addr
                        ),
                    );
                }
            }
        }
        self.rooms.retain(|_, room| {
            room.viewers
                .retain(|_, v| now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS * 2);
            let host_fresh = room
                .host
                .as_ref()
                .map(|h| now_ms.saturating_sub(h.ts) < HOST_TTL_MS * 2)
                .unwrap_or(false);
            host_fresh || !room.viewers.is_empty()
        });
        self.ip_new_reg.retain(|_, arr| {
            arr.retain(|t| now_ms.saturating_sub(*t) < NEW_REG_WINDOW_MS);
            !arr.is_empty()
        });
        stats.prune_throttle(now_ms);
        self.active_counts(now_ms)
    }

    pub fn handle_packet(
        &mut self,
        msg: &[u8],
        src: SocketAddr,
        now_ms: u64,
        stats: &RelayStats,
        out: &mut Vec<OutPacket>,
    ) {
        out.clear();
        if msg.is_empty() {
            return;
        }
        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
        stats
            .rx_bytes
            .fetch_add(msg.len() as u64, Ordering::Relaxed);

        match msg[0] {
            // v2.1 (6-digit Device ID)
            b'R' => self.handle_v2_register(msg, 6, src, now_ms, stats, out),
            b'X' => self.handle_v2_data(msg, 6, src, now_ms, stats, out),
            // v2.2 (8-digit Device ID)
            b'r' => self.handle_v2_register(msg, 8, src, now_ms, stats, out),
            b'x' => self.handle_v2_data(msg, 8, src, now_ms, stats, out),
            // Legacy v1
            b'H' | b'V' | b'h' | b'v' => self.handle_legacy(msg, src, now_ms, stats, out),
            _ => {}
        }
    }

    fn random_nonce(&self) -> [u8; 8] {
        let mut nonce = [0u8; 8];
        let _ = self.rng.fill(&mut nonce);
        nonce
    }

    fn check_new_owner_quota(&mut self, ip: IpAddr, now_ms: u64) -> Option<&'static [u8]> {
        // Guard against unbounded map growth under source-IP spoofing
        if !self.ip_new_reg.contains_key(&ip) && self.ip_new_reg.len() >= MAX_IP_NEW_REG_TRACKED {
            self.ip_new_reg.retain(|_, arr| {
                arr.retain(|t| now_ms.saturating_sub(*t) < NEW_REG_WINDOW_MS);
                !arr.is_empty()
            });
            if self.ip_new_reg.len() >= MAX_IP_NEW_REG_TRACKED {
                if let Some(oldest_ip) = self
                    .ip_new_reg
                    .iter()
                    .min_by_key(|(_, arr)| arr.last().copied().unwrap_or(0))
                    .map(|(k, _)| *k)
                {
                    self.ip_new_reg.remove(&oldest_ip);
                }
            }
        }

        // 1. Per-IP sliding window limit on new owner registrations
        let entry = self.ip_new_reg.entry(ip).or_default();
        entry.retain(|t| now_ms.saturating_sub(*t) < NEW_REG_WINDOW_MS);
        if entry.len() >= self.limits.max_new_reg_per_ip {
            return Some(b"QERATE_LIMITED");
        }

        // 2. Global owners cap
        if self.owners.len() >= self.limits.max_owners {
            self.prune_expired_owners(now_ms);
            if self.owners.len() >= self.limits.max_owners {
                return Some(b"QERELAY_FULL");
            }
        }

        // 3. Per-IP total owned IDs cap
        let ip_str = ip.to_string();
        let owned_by_ip = self
            .owners
            .values()
            .filter(|o| o.ip == ip_str && now_ms.saturating_sub(o.ts) < OWNER_EXPIRE_MS)
            .count();
        if owned_by_ip >= self.limits.max_owners_per_ip {
            return Some(b"QERATE_LIMITED");
        }

        self.ip_new_reg.entry(ip).or_default().push(now_ms);
        None
    }

    fn handle_legacy(
        &mut self,
        msg: &[u8],
        src: SocketAddr,
        now_ms: u64,
        stats: &RelayStats,
        out: &mut Vec<OutPacket>,
    ) {
        let is_host = matches!(msg[0], b'H' | b'h');
        let is_hello = matches!(msg[0], b'h' | b'v');

        let prev_lan = if is_host {
            self.legacy_host.as_ref().map(|p| p.lan.clone())
        } else {
            self.legacy_viewer.as_ref().map(|p| p.lan.clone())
        }
        .unwrap_or_default();

        let peer = LegacyPeer {
            addr: src,
            lan: if is_hello {
                sanitize_lan(&msg[1..])
            } else {
                prev_lan
            },
            ts: now_ms,
        };
        if is_host {
            self.legacy_host = Some(peer);
        } else {
            self.legacy_viewer = Some(peer);
        }

        let other = if is_host {
            self.legacy_viewer.as_ref()
        } else {
            self.legacy_host.as_ref()
        };
        let fresh = other
            .map(|o| now_ms.saturating_sub(o.ts) < LEGACY_TTL_MS)
            .unwrap_or(false);

        if is_hello {
            stats.v1_hello.fetch_add(1, Ordering::Relaxed);
            if fresh {
                if let Some(o) = other {
                    let s = format!("P{}", qp_candidate_list(o.addr, &o.lan, src));
                    push_safe(out, o_addr_src(src), s.into_bytes(), stats);
                }
            }
            return;
        }

        if msg.len() <= 1 || msg.len() > MAX_UDP_SEND_BYTES {
            return;
        }
        if !fresh {
            stats.v1_drop.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Some(o) = other {
            stats.v1_fwd.fetch_add(1, Ordering::Relaxed);
            let mut pkt = Vec::with_capacity(msg.len());
            pkt.push(b'D');
            pkt.extend_from_slice(&msg[1..]);
            push_safe(out, o.addr, pkt, stats);
        }
    }

    fn handle_v2_register(
        &mut self,
        msg: &[u8],
        id_len: usize,
        src: SocketAddr,
        now_ms: u64,
        stats: &RelayStats,
        out: &mut Vec<OutPacket>,
    ) {
        let id_end = 2 + id_len;
        if msg.len() < id_end + 2 || !is_digits_bytes(&msg[2..id_end], id_len) {
            return;
        }
        let sub = msg[1];
        let device_id = std::str::from_utf8(&msg[2..id_end])
            .unwrap_or_default()
            .to_string();

        match sub {
            b'h' => {
                // Host full register: 'R'|'r' 'h' id(6|8) secret(16) lan(...)
                let sec_end = id_end + 16;
                if msg.len() < sec_end {
                    return;
                }
                let mut secret_bytes = [0u8; 16];
                secret_bytes.copy_from_slice(&msg[id_end..sec_end]);
                let secret_hex = hex_encode(&secret_bytes);
                let lan = sanitize_lan(&msg[sec_end..]);

                let existing_active = self
                    .owners
                    .get(&device_id)
                    .filter(|o| now_ms.saturating_sub(o.ts) < OWNER_EXPIRE_MS);

                if let Some(existing) = existing_active {
                    let eq = ct_eq(existing.secret.as_bytes(), secret_hex.as_bytes());
                    if !eq {
                        stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                        stats.log_throttled(
                            "WARN",
                            "security",
                            &device_id,
                            "eid_in_use",
                            now_ms,
                            |n| {
                                format!(
                                    "主機 {} 註冊被拒：ID 已被其他 secret 佔用（來源 {}）{}",
                                    device_id,
                                    src,
                                    suppressed_suffix(n)
                                )
                            },
                        );
                        push_safe(out, src, b"QEID_IN_USE".to_vec(), stats);
                        return;
                    }
                }

                let is_new_owner = existing_active.is_none();
                let needs_owner_refresh = existing_active
                    .map(|e| now_ms.saturating_sub(e.ts) > 3600 * 1000)
                    .unwrap_or(true);

                if is_new_owner {
                    if let Some(err_pkt) = self.check_new_owner_quota(src.ip(), now_ms) {
                        stats.rate_limit_blocks.fetch_add(1, Ordering::Relaxed);
                        stats.log_throttled(
                            "WARN",
                            "security",
                            &device_id,
                            "reg_blocked",
                            now_ms,
                            |n| {
                                format!(
                                    "阻擋來源 {} 註冊新 ID {} ({}){}",
                                    src.ip(),
                                    device_id,
                                    String::from_utf8_lossy(&err_pkt[2..]),
                                    suppressed_suffix(n)
                                )
                            },
                        );
                        push_safe(out, src, err_pkt.to_vec(), stats);
                        return;
                    }
                }

                if is_new_owner || needs_owner_refresh {
                    self.owners.insert(
                        device_id.clone(),
                        OwnerRecord {
                            secret: secret_hex,
                            ts: now_ms,
                            ip: src.ip().to_string(),
                        },
                    );
                    self.owners_dirty = true;
                }

                if !self.rooms.contains_key(&device_id) && self.rooms.len() >= self.limits.max_rooms
                {
                    stats.rate_limit_blocks.fetch_add(1, Ordering::Relaxed);
                    stats.log_throttled(
                        "WARN",
                        "room",
                        &device_id,
                        "relay_full",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 註冊失敗：中繼房間數已滿 QERELAY_FULL（來源 {}）{}",
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QERELAY_FULL".to_vec(), stats);
                    return;
                }

                let next_nonce = self.random_nonce();
                let room = self.rooms.entry(device_id.clone()).or_default();
                let is_newly_online = room
                    .host
                    .as_ref()
                    .map(|h| now_ms.saturating_sub(h.ts) > HOST_TTL_MS)
                    .unwrap_or(true);
                let prev_nonce = room.host.as_ref().map(|h| h.nonce);
                room.host = Some(RoomHost {
                    addr: src,
                    lan,
                    secret_bytes,
                    ts: now_ms,
                    nonce: next_nonce,
                    prev_nonce,
                    offline_logged: false,
                });
                room.viewers
                    .retain(|_, v| now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS);

                if is_newly_online {
                    stats.log("INFO", "room", format!("主機 {} 已上線 ({})", device_id, src));
                }

                stats.v2_hello.fetch_add(1, Ordering::Relaxed);
                let mut qk = Vec::with_capacity(10);
                qk.extend_from_slice(b"QK");
                qk.extend_from_slice(&next_nonce);
                push_safe(out, src, qk, stats);
            }
            b'a' => {
                // Host signed heartbeat: 'R'|'r' 'a' id(6|8) nonce(8) mac(16) lan(...)
                let nonce_end = id_end + 8;
                let mac_end = nonce_end + 16;
                if msg.len() < mac_end {
                    return;
                }
                let owner_valid = self
                    .owners
                    .get(&device_id)
                    .map(|o| now_ms.saturating_sub(o.ts) < OWNER_EXPIRE_MS)
                    .unwrap_or(false);
                if !owner_valid {
                    stats.log_throttled(
                        "WARN",
                        "security",
                        &device_id,
                        "hb_no_owner",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 心跳被拒：裝置歸屬已過期或不存在（來源 {}）{}",
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QN".to_vec(), stats);
                    return;
                }

                let Some(room) = self.rooms.get_mut(&device_id) else {
                    stats.log_throttled(
                        "WARN",
                        "room",
                        &device_id,
                        "hb_no_room",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 心跳被拒：尚未建立房間（來源 {}）{}",
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QN".to_vec(), stats);
                    return;
                };
                let Some(host) = room.host.as_mut() else {
                    stats.log_throttled(
                        "WARN",
                        "room",
                        &device_id,
                        "hb_no_host",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 心跳被拒：房間內沒有主機紀錄（來源 {}）{}",
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QN".to_vec(), stats);
                    return;
                };

                if self.limits.pin_host_heartbeat_ip && host.addr.ip() != src.ip() {
                    let reg_addr = host.addr;
                    stats.hijack_drops.fetch_add(1, Ordering::Relaxed);
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    stats.log_throttled(
                        "WARN",
                        "security",
                        &device_id,
                        "hb_ip_pin",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 心跳遭丟棄：來源 IP 與註冊 IP 不符（註冊 {}，目前 {}）{}",
                                device_id,
                                reg_addr,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    return;
                }

                let nonce = &msg[id_end..nonce_end];
                let mac = &msg[nonce_end..mac_end];
                let matches_cur = ct_eq(nonce, &host.nonce);
                let matches_prev = !matches_cur
                    && host
                        .prev_nonce
                        .as_ref()
                        .map(|p| ct_eq(nonce, p))
                        .unwrap_or(false);

                if !matches_cur && !matches_prev {
                    stats.log_throttled(
                        "WARN",
                        "security",
                        &device_id,
                        "hb_bad_nonce",
                        now_ms,
                        |n| {
                            format!(
                                "主機 {} 心跳被拒：nonce 不符（來源 {}）{}",
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QN".to_vec(), stats);
                    return;
                }

                let expected = compute_heartbeat_mac(&host.secret_bytes, &device_id, nonce);
                if !ct_eq(mac, &expected) {
                    stats.bad_mac_drops.fetch_add(1, Ordering::Relaxed);
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    stats.log(
                        "WARN",
                        "security",
                        format!("丟棄主機 {} 的無效 HMAC 心跳 (來源 {})", device_id, src),
                    );
                    return;
                }

                let lan = sanitize_lan(&msg[mac_end..]);
                let mut next_nonce = [0u8; 8];
                let _ = self.rng.fill(&mut next_nonce);
                let prev_addr = host.addr;
                host.addr = src;
                if !lan.is_empty() {
                    host.lan = lan;
                }
                host.ts = now_ms;
                host.prev_nonce = Some(host.nonce);
                host.nonce = next_nonce;
                host.offline_logged = false;

                if prev_addr != src {
                    stats.log_throttled(
                        "INFO",
                        "room",
                        &device_id,
                        "host_addr",
                        now_ms,
                        |_n| {
                            format!(
                                "主機 {} 對外位址變更：{} → {}",
                                device_id,
                                prev_addr,
                                src
                            )
                        },
                    );
                }

                room.viewers
                    .retain(|_, v| now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS);

                if let Some(owner) = self.owners.get_mut(&device_id) {
                    if now_ms.saturating_sub(owner.ts) > 3600 * 1000 {
                        owner.ts = now_ms;
                        owner.ip = src.ip().to_string();
                        self.owners_dirty = true;
                    }
                }

                stats.v2_hello.fetch_add(1, Ordering::Relaxed);
                let mut qk = Vec::with_capacity(10);
                qk.extend_from_slice(b"QK");
                qk.extend_from_slice(&next_nonce);
                push_safe(out, src, qk, stats);
            }
            b'v' => {
                // Viewer hello: 'R'|'r' 'v' id(6|8) tag(2 le) lan(...)
                let tag = u16::from_le_bytes([msg[id_end], msg[id_end + 1]]);
                if tag == 0 {
                    return;
                }
                let lan = sanitize_lan(&msg[id_end + 2..]);
                stats.v2_hello.fetch_add(1, Ordering::Relaxed);

                let Some(room) = self.rooms.get_mut(&device_id) else {
                    stats.log_throttled(
                        "INFO",
                        "room",
                        &device_id,
                        "viewer_no_room",
                        now_ms,
                        |n| {
                            format!(
                                "檢視器 tag={} 請求房間 {} 失敗：房間從未註冊（來源 {}）{}",
                                tag,
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QO".to_vec(), stats);
                    return;
                };
                let Some(host) = room.host.as_ref() else {
                    stats.log_throttled(
                        "INFO",
                        "room",
                        &device_id,
                        "viewer_no_host",
                        now_ms,
                        |n| {
                            format!(
                                "檢視器 tag={} 請求房間 {} 失敗：房間沒有主機紀錄（來源 {}）{}",
                                tag,
                                device_id,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QO".to_vec(), stats);
                    return;
                };
                if now_ms.saturating_sub(host.ts) > HOST_TTL_MS {
                    let idle_secs = now_ms.saturating_sub(host.ts) / 1000;
                    stats.log_throttled(
                        "INFO",
                        "room",
                        &device_id,
                        "viewer_stale_host",
                        now_ms,
                        |n| {
                            format!(
                                "檢視器 tag={} 請求房間 {} 失敗：主機心跳已過期 {} 秒（來源 {}）{}",
                                tag,
                                device_id,
                                idle_secs,
                                src,
                                suppressed_suffix(n)
                            )
                        },
                    );
                    push_safe(out, src, b"QO".to_vec(), stats);
                    return;
                }
                let host_addr = host.addr;
                let host_lan = host.lan.clone();

                room.viewers
                    .retain(|_, v| now_ms.saturating_sub(v.ts) <= VIEWER_TTL_MS);

                // Anti-hijack: pin active viewer tag to its originating addr:port
                if let Some(existing) = room.viewers.get(&tag) {
                    if existing.addr != src {
                        stats.hijack_drops.fetch_add(1, Ordering::Relaxed);
                        stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                        stats.log(
                            "WARN",
                            "security",
                            format!(
                                "阻擋 viewer tag={} 劫持嘗試 (房間 {}, 來源 {})",
                                tag, device_id, src
                            ),
                        );
                        return;
                    }
                } else if room.viewers.len() >= self.limits.max_viewers_per_room {
                    if let Some(oldest_tag) = room
                        .viewers
                        .iter()
                        .min_by_key(|(_, v)| v.ts)
                        .map(|(t, _)| *t)
                    {
                        room.viewers.remove(&oldest_tag);
                    }
                }

                let is_new_viewer = !room.viewers.contains_key(&tag);
                room.viewers.insert(
                    tag,
                    RoomViewer {
                        tag,
                        addr: src,
                        lan: lan.clone(),
                        ts: now_ms,
                    },
                );
                if is_new_viewer {
                    stats.log(
                        "INFO",
                        "room",
                        format!("檢視器 tag={} 連入房間 {} ({})", tag, device_id, src),
                    );
                }

                // Send host candidates to viewer
                let host_cand = qp_candidate_list(host_addr, &host_lan, src);
                let mut vp = Vec::with_capacity(4 + host_cand.len());
                vp.extend_from_slice(b"QP");
                vp.extend_from_slice(&tag.to_le_bytes());
                vp.extend_from_slice(host_cand.as_bytes());
                push_safe(out, src, vp, stats);

                // Send viewer candidates to host
                push_viewer_cand_to_host(out, host_addr, tag, src, &lan, stats);
            }
            _ => {}
        }
    }

    fn handle_v2_data(
        &mut self,
        msg: &[u8],
        id_len: usize,
        src: SocketAddr,
        now_ms: u64,
        stats: &RelayStats,
        out: &mut Vec<OutPacket>,
    ) {
        let id_end = 2 + id_len;
        let hdr_len = id_end + 2;
        if msg.len() <= hdr_len
            || msg.len() > MAX_UDP_SEND_BYTES
            || !is_digits_bytes(&msg[2..id_end], id_len)
        {
            return;
        }
        let role = msg[1];
        let device_id = std::str::from_utf8(&msg[2..id_end]).unwrap_or_default();
        let tag = u16::from_le_bytes([msg[id_end], msg[id_end + 1]]);
        if tag == 0 {
            return;
        }
        let Some(room) = self.rooms.get_mut(device_id) else {
            stats.v2_drop.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let payload = &msg[hdr_len..];

        match role {
            b'V' => {
                let Some(host) = room.host.as_ref() else {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                if now_ms.saturating_sub(host.ts) > HOST_TTL_MS {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let host_addr = host.addr;

                let expired = room
                    .viewers
                    .get(&tag)
                    .map(|v| now_ms.saturating_sub(v.ts) > VIEWER_TTL_MS)
                    .unwrap_or(false);
                if expired {
                    room.viewers.remove(&tag);
                }

                if let Some(existing) = room.viewers.get_mut(&tag) {
                    if existing.addr != src {
                        stats.hijack_drops.fetch_add(1, Ordering::Relaxed);
                        stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    existing.ts = now_ms;
                } else if room.viewers.len() < self.limits.max_viewers_per_room {
                    room.viewers.insert(
                        tag,
                        RoomViewer {
                            tag,
                            addr: src,
                            lan: String::new(),
                            ts: now_ms,
                        },
                    );
                    push_viewer_cand_to_host(out, host_addr, tag, src, "", stats);
                } else {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }

                if 4 + payload.len() > MAX_UDP_SEND_BYTES {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                stats.v2_fwd.fetch_add(1, Ordering::Relaxed);
                room.fwd_packets += 1;
                room.fwd_bytes += payload.len() as u64;

                let mut pkt = Vec::with_capacity(4 + payload.len());
                pkt.extend_from_slice(b"QD");
                pkt.extend_from_slice(&tag.to_le_bytes());
                pkt.extend_from_slice(payload);
                push_safe(out, host_addr, pkt, stats);
            }
            b'H' => {
                let Some(host) = room.host.as_ref() else {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                if host.addr != src {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let Some(v) = room.viewers.get(&tag) else {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                if now_ms.saturating_sub(v.ts) > VIEWER_TTL_MS {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if 1 + payload.len() > MAX_UDP_SEND_BYTES {
                    stats.v2_drop.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                stats.v2_fwd.fetch_add(1, Ordering::Relaxed);
                room.fwd_packets += 1;
                room.fwd_bytes += payload.len() as u64;

                let mut pkt = Vec::with_capacity(1 + payload.len());
                pkt.push(b'D');
                pkt.extend_from_slice(payload);
                push_safe(out, v.addr, pkt, stats);
            }
            _ => {}
        }
    }
}

fn o_addr_src(src: SocketAddr) -> SocketAddr {
    src
}

fn push_safe(out: &mut Vec<OutPacket>, to: SocketAddr, data: Vec<u8>, stats: &RelayStats) {
    if data.is_empty() || data.len() > MAX_UDP_SEND_BYTES || to.port() == 0 {
        stats.v2_drop.fetch_add(1, Ordering::Relaxed);
        return;
    }
    out.push(OutPacket { to, data });
}

fn push_viewer_cand_to_host(
    out: &mut Vec<OutPacket>,
    host_addr: SocketAddr,
    tag: u16,
    viewer_addr: SocketAddr,
    viewer_lan: &str,
    stats: &RelayStats,
) {
    let cand = qp_candidate_list(viewer_addr, viewer_lan, host_addr);
    let mut hp = Vec::with_capacity(4 + cand.len());
    hp.extend_from_slice(b"QP");
    hp.extend_from_slice(&tag.to_le_bytes());
    hp.extend_from_slice(cand.as_bytes());
    push_safe(out, host_addr, hp, stats);
}

/// Candidate list for one side of a `QP` exchange: `public_ip:port,lan_candidates`.
/// A loopback public address is withheld unless the recipient is also loopback;
/// otherwise a remote peer would punch its own loopback and hit ICMP port-unreachable.
/// The packet is still sent (possibly empty after the tag) so legacy hosts create the slot.
fn qp_candidate_list(peer_addr: SocketAddr, peer_lan: &str, recipient: SocketAddr) -> String {
    let peer_loopback = peer_addr.ip().to_canonical().is_loopback();
    let recipient_loopback = recipient.ip().to_canonical().is_loopback();
    if peer_loopback && !recipient_loopback {
        peer_lan.to_string()
    } else {
        format!("{}:{},{}", peer_addr.ip(), peer_addr.port(), peer_lan)
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub fn compute_heartbeat_mac(secret_bytes: &[u8; 16], device_id: &str, nonce: &[u8]) -> [u8; 16] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret_bytes);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"mist-hb:");
    ctx.update(device_id.as_bytes());
    ctx.update(nonce);
    let tag = ctx.sign();
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

pub fn is_digits_bytes(slice: &[u8], expected_len: usize) -> bool {
    slice.len() == expected_len && slice.iter().all(|b| b.is_ascii_digit())
}

pub fn is_six_digits_bytes(slice: &[u8]) -> bool {
    is_digits_bytes(slice, 6)
}

pub fn is_six_digits_str(s: &str) -> bool {
    is_six_digits_bytes(s.as_bytes())
}

pub fn is_valid_device_id_str(s: &str) -> bool {
    (s.len() == 6 || s.len() == 8) && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn sanitize_lan(buf: &[u8]) -> String {
    if buf.is_empty() {
        return String::new();
    }
    let slice = &buf[..buf.len().min(MAX_LAN_LEN)];
    let mut out = String::with_capacity(slice.len());
    for &b in slice {
        if b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'[' | b']') {
            out.push(b as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn sa(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    #[test]
    fn v2_full_flow_signed_hb_and_anti_hijack() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;

        // Offline viewer -> QO
        let mut vhello = b"Rv482917".to_vec();
        vhello.extend_from_slice(&101u16.to_le_bytes());
        core.handle_packet(&vhello, sa(5001), now, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data, b"QO");

        // Host registers
        let sec_a = [0xAAu8; 16];
        let mut hhello = b"Rh482917".to_vec();
        hhello.extend_from_slice(&sec_a);
        hhello.extend_from_slice(b"192.168.1.10:5000");
        core.handle_packet(&hhello, sa(4001), now, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..2], b"QK");
        assert_eq!(out[0].data.len(), 10);
        let nonce1 = out[0].data[2..10].to_vec();

        // Wrong secret hijack -> QEID_IN_USE
        let mut hbad = b"Rh482917".to_vec();
        hbad.extend_from_slice(&[0xBBu8; 16]);
        core.handle_packet(&hbad, sa(4002), now, &stats, &mut out);
        assert_eq!(out[0].data, b"QEID_IN_USE");

        // Bad MAC signed heartbeat -> silent drop
        let mut bad_ra = b"Ra482917".to_vec();
        bad_ra.extend_from_slice(&nonce1);
        bad_ra.extend_from_slice(&[0x11u8; 16]);
        core.handle_packet(&bad_ra, sa(4002), now + 100, &stats, &mut out);
        assert!(out.is_empty());
        assert_eq!(stats.bad_mac_drops.load(Ordering::Relaxed), 1);

        // Valid signed heartbeat -> rotates nonce
        let mac1 = compute_heartbeat_mac(&sec_a, "482917", &nonce1);
        let mut good_ra = b"Ra482917".to_vec();
        good_ra.extend_from_slice(&nonce1);
        good_ra.extend_from_slice(&mac1);
        core.handle_packet(&good_ra, sa(4001), now + 200, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..2], b"QK");
        assert_ne!(&out[0].data[2..10], nonce1.as_slice());

        // Stale nonce -> QN
        let stale = [0xFEu8; 8];
        let mut stale_ra = b"Ra482917".to_vec();
        stale_ra.extend_from_slice(&stale);
        stale_ra.extend_from_slice(&compute_heartbeat_mac(&sec_a, "482917", &stale));
        core.handle_packet(&stale_ra, sa(4001), now + 300, &stats, &mut out);
        assert_eq!(out[0].data, b"QN");

        // Viewer connects -> both sides get QP
        core.handle_packet(&vhello, sa(5001), now + 400, &stats, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(&out[0].data[..2], b"QP");
        assert_eq!(&out[1].data[..2], b"QP");

        // Attacker tries to hijack viewer tag 101 from port 5099 -> silent drop
        core.handle_packet(&vhello, sa(5099), now + 450, &stats, &mut out);
        assert!(out.is_empty());
        assert_eq!(stats.hijack_drops.load(Ordering::Relaxed), 1);

        // Owners public view never leaks secret
        let owners = core.list_owners(now + 500);
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].id6, "482917");
        assert!(owners[0].active);
    }

    #[test]
    fn v2_2_eight_digit_full_flow_and_coexistence() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;

        // Offline 8-digit viewer -> QO
        let mut vhello = b"rv48291763".to_vec();
        vhello.extend_from_slice(&202u16.to_le_bytes());
        core.handle_packet(&vhello, sa(6001), now, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data, b"QO");

        // 8-digit Host registers with 'r''h'
        let sec = [0x55u8; 16];
        let mut hhello = b"rh48291763".to_vec();
        hhello.extend_from_slice(&sec);
        hhello.extend_from_slice(b"192.168.1.20:7000");
        core.handle_packet(&hhello, sa(4100), now, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..2], b"QK");
        let nonce1 = out[0].data[2..10].to_vec();

        // 8-digit signed heartbeat 'r''a'
        let mac = compute_heartbeat_mac(&sec, "48291763", &nonce1);
        let mut ra = b"ra48291763".to_vec();
        ra.extend_from_slice(&nonce1);
        ra.extend_from_slice(&mac);
        core.handle_packet(&ra, sa(4100), now + 100, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..2], b"QK");
        assert_ne!(&out[0].data[2..10], nonce1.as_slice());

        // 8-digit Viewer joins -> QP
        core.handle_packet(&vhello, sa(6001), now + 200, &stats, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(&out[0].data[..2], b"QP");
        assert_eq!(&out[1].data[..2], b"QP");

        // 8-digit bidirectional data 'x''V' and 'x''H'
        let mut xv = b"xV48291763".to_vec();
        xv.extend_from_slice(&202u16.to_le_bytes());
        xv.extend_from_slice(b"hello-8digit");
        core.handle_packet(&xv, sa(6001), now + 250, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..2], b"QD");
        assert_eq!(&out[0].data[4..], b"hello-8digit");

        let mut xh = b"xH48291763".to_vec();
        xh.extend_from_slice(&202u16.to_le_bytes());
        xh.extend_from_slice(b"reply-8digit");
        core.handle_packet(&xh, sa(4100), now + 260, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data, b"Dreply-8digit");

        // Coexists with 6-digit room
        let mut h6 = b"Rh482917".to_vec();
        h6.extend_from_slice(&[0x77u8; 16]);
        core.handle_packet(&h6, sa(4200), now + 300, &stats, &mut out);
        assert_eq!(&out[0].data[..2], b"QK");
        assert_eq!(core.owner_count(), 2);
    }

    #[test]
    fn ip_new_reg_map_stays_bounded_under_spoof_flood() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits {
            max_owners: 20_000,
            max_rooms: 20_000,
            ..Default::default()
        });
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;
        for i in 0..(MAX_IP_NEW_REG_TRACKED + 200) {
            let ip = Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            );
            let id = format!("{:08}", 10_000_000 + i);
            let mut pkt = format!("rh{}", id).into_bytes();
            pkt.extend_from_slice(&[0x33u8; 16]);
            core.handle_packet(
                &pkt,
                SocketAddr::new(IpAddr::V4(ip), 9000),
                now + i as u64,
                &stats,
                &mut out,
            );
        }
        assert!(core.ip_new_reg.len() <= MAX_IP_NEW_REG_TRACKED);
    }

    #[test]
    fn viewer_qo_logs_once_per_throttle_window() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;

        let mut vhello = b"Rv482917".to_vec();
        vhello.extend_from_slice(&101u16.to_le_bytes());

        core.handle_packet(&vhello, sa(5001), now, &stats, &mut out);
        assert_eq!(out[0].data, b"QO");
        assert_eq!(
            stats
                .recent_logs(10)
                .iter()
                .filter(|l| l.message.contains("房間從未註冊"))
                .count(),
            1
        );

        // Within 60s: throttled, no new line.
        core.handle_packet(&vhello, sa(5001), now + 1_000, &stats, &mut out);
        assert_eq!(
            stats
                .recent_logs(20)
                .iter()
                .filter(|l| l.message.contains("房間從未註冊"))
                .count(),
            1
        );

        // After the window: logged again with the suppressed count.
        core.handle_packet(&vhello, sa(5001), now + 62_000, &stats, &mut out);
        let logs = stats.recent_logs(20);
        let last = logs
            .iter()
            .rev()
            .find(|l| l.message.contains("房間從未註冊"))
            .unwrap();
        assert!(last.message.contains("期間另有 1 次"));
    }

    #[test]
    fn host_offline_logged_exactly_once() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;

        let mut hhello = b"Rh482917".to_vec();
        hhello.extend_from_slice(&[0xAAu8; 16]);
        hhello.extend_from_slice(b"192.168.1.10:5000");
        core.handle_packet(&hhello, sa(4001), now, &stats, &mut out);
        assert_eq!(&out[0].data[..2], b"QK");

        // Past HOST_TTL_MS but before the room is dropped (TTL * 2).
        core.cleanup_stale(now + 13_000, &stats);
        core.cleanup_stale(now + 14_000, &stats);
        // Room gets removed here; the offline event must not be emitted again.
        core.cleanup_stale(now + 25_000, &stats);

        let offline: Vec<_> = stats
            .recent_logs(50)
            .into_iter()
            .filter(|l| l.message.contains("離線"))
            .collect();
        assert_eq!(offline.len(), 1);
        assert!(offline[0].message.contains("482917"));
        assert!(offline[0].message.contains("最後位址"));
    }

    #[test]
    fn heartbeat_qn_reasons_are_logged() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;

        let nonce = [0x42u8; 8];
        let mut ra = b"Ra482917".to_vec();
        ra.extend_from_slice(&nonce);
        ra.extend_from_slice(&[0x11u8; 16]);

        // No owner record -> QN + "歸屬已過期或不存在".
        core.handle_packet(&ra, sa(4001), now, &stats, &mut out);
        assert_eq!(out[0].data, b"QN");
        assert!(stats
            .recent_logs(10)
            .iter()
            .any(|l| l.message.contains("歸屬已過期或不存在")));

        // Owner exists but no room -> QN + "尚未建立房間".
        let mut hhello = b"Rh482917".to_vec();
        hhello.extend_from_slice(&[0xAAu8; 16]);
        core.handle_packet(&hhello, sa(4001), now, &stats, &mut out);
        core.kick_room("482917");
        let mut ra2 = b"Ra482917".to_vec();
        ra2.extend_from_slice(&nonce);
        ra2.extend_from_slice(&[0x11u8; 16]);
        core.handle_packet(&ra2, sa(4001), now + 100, &stats, &mut out);
        assert_eq!(out[0].data, b"QN");
        assert!(stats
            .recent_logs(10)
            .iter()
            .any(|l| l.message.contains("尚未建立房間")));
    }

    #[test]
    fn sanitize_lan_strips_injection() {
        assert_eq!(
            sanitize_lan(b"192.168.1.10:7701,evil\r\n;rm"),
            "192.168.1.10:7701e"
        );
        assert_eq!(sanitize_lan(b"[::1]:8080"), "[::1]:8080");
    }

    fn remote_v2_host(core: &mut RelayCore, stats: &RelayStats, out: &mut Vec<OutPacket>, addr: SocketAddr, lan: &str, now: u64) {
        let mut hhello = b"Rh482917".to_vec();
        hhello.extend_from_slice(&[0xAAu8; 16]);
        hhello.extend_from_slice(lan.as_bytes());
        core.handle_packet(&hhello, addr, now, stats, out);
        assert_eq!(&out[0].data[..2], b"QK");
    }

    #[test]
    fn qp_hides_loopback_viewer_address_from_remote_host() {
        let stats = RelayStats::new();
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let now = 1_700_000_000_000u64;
        let host_addr: SocketAddr = "203.0.113.5:4001".parse().unwrap();
        remote_v2_host(&mut core, &stats, &mut out, host_addr, "192.168.1.10:5000", now);

        // Viewer hello from loopback, with a LAN candidate: host QP keeps only the LAN part.
        let mut vhello = b"Rv482917".to_vec();
        vhello.extend_from_slice(&101u16.to_le_bytes());
        vhello.extend_from_slice(b"192.168.1.20:6000");
        core.handle_packet(&vhello, sa(5001), now + 100, &stats, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].to, sa(5001));
        let expected_vp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"203.0.113.5:4001,192.168.1.10:5000"].concat();
        assert_eq!(out[0].data, expected_vp);
        assert_eq!(out[1].to, host_addr);
        let mut expected_hp = b"QP".to_vec();
        expected_hp.extend_from_slice(&101u16.to_le_bytes());
        expected_hp.extend_from_slice(b"192.168.1.20:6000");
        assert_eq!(out[1].data, expected_hp);
        assert!(!out[1].data.windows(9).any(|w| w == b"127.0.0.1"));

        // Data-path call site (new tag, no LAN): still sends QP, with nothing after the tag.
        let mut xv = b"XV482917".to_vec();
        xv.extend_from_slice(&102u16.to_le_bytes());
        xv.extend_from_slice(b"ping");
        core.handle_packet(&xv, sa(5002), now + 200, &stats, &mut out);
        let hp = out.iter().find(|p| p.to == host_addr && p.data.starts_with(b"QP")).expect("QP to host");
        assert_eq!(hp.data, [b"QP".as_slice(), &102u16.to_le_bytes()].concat());
        assert!(out.iter().any(|p| p.to == host_addr && p.data.starts_with(b"QD")));
    }

    #[test]
    fn qp_hides_ipv4_mapped_loopback_and_preserves_unchanged_cases() {
        let stats = RelayStats::new();
        let now = 1_700_000_000_000u64;

        // IPv4-mapped IPv6 loopback host -> remote viewer: mapped loopback public address hidden.
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        let mapped_host: SocketAddr = "[::ffff:127.0.0.1]:4001".parse().unwrap();
        remote_v2_host(&mut core, &stats, &mut out, mapped_host, "192.168.1.10:5000", now);
        let remote_viewer: SocketAddr = "198.51.100.7:5001".parse().unwrap();
        let mut vhello = b"Rv482917".to_vec();
        vhello.extend_from_slice(&101u16.to_le_bytes());
        vhello.extend_from_slice(b"192.168.1.20:6000");
        core.handle_packet(&vhello, remote_viewer, now + 100, &stats, &mut out);
        assert_eq!(out.len(), 2);
        let expected_vp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"192.168.1.10:5000"].concat();
        assert_eq!(out[0].data, expected_vp);
        assert!(!out[0].data.windows(9).any(|w| w == b"127.0.0.1"));

        // Both remote: exact old payloads, public address first then LAN.
        let mut core = RelayCore::new(ProtocolLimits::default());
        remote_v2_host(&mut core, &stats, &mut out, "203.0.113.5:4001".parse().unwrap(), "192.168.1.10:5000", now);
        core.handle_packet(&vhello, remote_viewer, now + 100, &stats, &mut out);
        assert_eq!(out.len(), 2);
        let expected_vp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"203.0.113.5:4001,192.168.1.10:5000"].concat();
        let expected_hp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"198.51.100.7:5001,192.168.1.20:6000"].concat();
        assert_eq!(out[0].data, expected_vp);
        assert_eq!(out[1].data, expected_hp);

        // Both loopback: unchanged, loopback public addresses remain usable for local tests.
        let mut core = RelayCore::new(ProtocolLimits::default());
        remote_v2_host(&mut core, &stats, &mut out, sa(4001), "127.0.0.1:5000", now);
        core.handle_packet(&vhello, sa(5001), now + 100, &stats, &mut out);
        assert_eq!(out.len(), 2);
        let expected_vp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"127.0.0.1:4001,127.0.0.1:5000"].concat();
        let expected_hp = [b"QP".as_slice(), &101u16.to_le_bytes(), b"127.0.0.1:5001,192.168.1.20:6000"].concat();
        assert_eq!(out[0].data, expected_vp);
        assert_eq!(out[1].data, expected_hp);
    }

    #[test]
    fn legacy_v1_candidate_exchange_hides_loopback_public_address() {
        let stats = RelayStats::new();
        let now = 1_700_000_000_000u64;

        // Loopback host -> remote viewer: P carries the host LAN candidate only.
        let mut core = RelayCore::new(ProtocolLimits::default());
        let mut out = Vec::new();
        core.handle_packet(b"h192.168.1.10:5000", sa(4001), now, &stats, &mut out);
        let remote_viewer: SocketAddr = "198.51.100.7:5001".parse().unwrap();
        core.handle_packet(b"v192.168.1.20:6000", remote_viewer, now + 100, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].to, remote_viewer);
        assert_eq!(out[0].data, b"P192.168.1.10:5000");

        // Loopback viewer -> remote host: P hides the viewer's 127.0.0.1 public address.
        let mut core = RelayCore::new(ProtocolLimits::default());
        core.handle_packet(b"v192.168.1.20:6000", sa(5001), now, &stats, &mut out);
        let remote_host: SocketAddr = "203.0.113.5:4001".parse().unwrap();
        core.handle_packet(b"h192.168.1.10:5000", remote_host, now + 100, &stats, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].to, remote_host);
        assert_eq!(out[0].data, b"P192.168.1.20:6000");
    }
}
