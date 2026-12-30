//! Local-network (LAN) 8-digit Device ID auto-discovery and nearby host browsing over UDP broadcast.
//!
//! Allows same-subnet MistRDP viewers to:
//! 1. Resolve an 8-digit (or legacy 6-digit) Device ID directly over LAN without a relay server,
//!    or prefer direct LAN connections even when relays are configured.
//! 2. Browse nearby MistStream hosts on the same subnet (`MDISC1\0\x03` / `MDISC1\0\x04`).
//!
//! All discovered peers still undergo the normal MistStream QUIC `BI_AUTH`
//! (Home Password / Win32 consent) authorization flow.
//!
//! Wire format (fixed/bounded binary, zero extra dependencies):
//! - Targeted query request  (24 bytes): `[b"MDISC1\0\x01"; 8] || [nonce; 8] || [target_id; 8]`
//! - Targeted query response (26 bytes): `[b"MDISC1\0\x02"; 8] || [nonce; 8] || [device_id; 8] || [lan_port: u16 BE]`
//! - Browse scan request     (16 bytes): `[b"MDISC1\0\x03"; 8] || [nonce; 8]`
//! - Browse scan response (27..=91 B)  : `[b"MDISC1\0\x04"; 8] || [nonce; 8] || [device_id; 8] || [lan_port: u16 BE] || [name_len: u8] || [host_name UTF-8]`
//!   where `target_id` / `device_id` is 8 ASCII digits (or 6 ASCII digits padded with two `0x00` bytes).

use crate::host_config;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// Default UDP port for MistStream LAN Device ID discovery.
pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 7703;

/// Fixed 8-byte magic header for targeted discovery requests.
pub const DISCOVERY_REQ_MAGIC: &[u8; 8] = b"MDISC1\0\x01";

/// Fixed 8-byte magic header for targeted discovery responses.
pub const DISCOVERY_RESP_MAGIC: &[u8; 8] = b"MDISC1\0\x02";

/// Fixed 8-byte magic header for LAN browse scan requests.
pub const DISCOVERY_BROWSE_REQ_MAGIC: &[u8; 8] = b"MDISC1\0\x03";

/// Fixed 8-byte magic header for LAN browse scan responses.
pub const DISCOVERY_BROWSE_RESP_MAGIC: &[u8; 8] = b"MDISC1\0\x04";

/// Fixed byte length of a targeted discovery request packet.
pub const DISCOVERY_REQ_LEN: usize = 24;

/// Fixed byte length of a targeted discovery response packet.
pub const DISCOVERY_RESP_LEN: usize = 26;

/// Fixed byte length of a LAN browse scan request packet.
pub const DISCOVERY_BROWSE_REQ_LEN: usize = 16;

/// Minimum byte length of a LAN browse scan response packet (when `name_len == 0`).
pub const DISCOVERY_BROWSE_RESP_MIN_LEN: usize = 27;

/// Maximum UTF-8 byte length of the host name carried in a browse response.
pub const MAX_DISCOVERY_HOST_NAME_BYTES: usize = 64;

/// Default per-second cap on responder replies to prevent UDP abuse/amplification.
pub const DEFAULT_MAX_REPLIES_PER_SEC: usize = 20;

/// Interval before the viewer sends its second broadcast probe.
const RETRY_SEND_AFTER: Duration = Duration::from_millis(120);

/// Decoded targeted LAN discovery request packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryRequest {
    pub nonce: [u8; 8],
    pub target_id: [u8; 8],
}

/// Decoded targeted LAN discovery response packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryResponse {
    pub nonce: [u8; 8],
    pub device_id: [u8; 8],
    pub lan_port: u16,
}

/// Decoded LAN browse scan request packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowseRequest {
    pub nonce: [u8; 8],
}

/// Decoded LAN browse scan response packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowseResponse {
    pub nonce: [u8; 8],
    pub device_id: [u8; 8],
    pub lan_port: u16,
    pub host_name: String,
}

/// Nearby MistStream host discovered via LAN broadcast scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredLanHost {
    pub device_id: String,
    pub formatted_device_id: String,
    pub name: String,
    pub addr: String,
    pub ip: String,
    pub port: u16,
}

/// Strip control characters, trim leading/trailing whitespace, and clamp to
/// `MAX_DISCOVERY_HOST_NAME_BYTES` (64 bytes) on a valid UTF-8 character boundary.
pub fn sanitize_host_name(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= MAX_DISCOVERY_HOST_NAME_BYTES {
        return trimmed.to_string();
    }
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > MAX_DISCOVERY_HOST_NAME_BYTES {
            break;
        }
        end = next;
    }
    trimmed[..end].trim_end().to_string()
}

/// Encode a normalized 8-digit (or legacy 6-digit) Device ID into a fixed 8-byte field.
/// Legacy 6-digit IDs are zero-padded in the trailing 2 bytes.
pub fn encode_id_field(raw_id: &str) -> Option<[u8; 8]> {
    let norm = host_config::normalize_connect_device_id(raw_id)?;
    let bytes = norm.as_bytes();
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(bytes);
    Some(out)
}

/// Validate and decode a fixed 8-byte ID field back to its 8-digit or 6-digit ASCII string.
pub fn decode_id_field(raw: &[u8; 8]) -> Option<String> {
    if raw.iter().all(|b| b.is_ascii_digit()) {
        std::str::from_utf8(raw).ok().map(str::to_string)
    } else if raw[..6].iter().all(|b| b.is_ascii_digit()) && raw[6] == 0 && raw[7] == 0 {
        std::str::from_utf8(&raw[..6]).ok().map(str::to_string)
    } else {
        None
    }
}

/// Serialize a 24-byte targeted discovery request packet.
pub fn encode_request(nonce: [u8; 8], target_id: [u8; 8]) -> [u8; DISCOVERY_REQ_LEN] {
    let mut out = [0u8; DISCOVERY_REQ_LEN];
    out[0..8].copy_from_slice(DISCOVERY_REQ_MAGIC);
    out[8..16].copy_from_slice(&nonce);
    out[16..24].copy_from_slice(&target_id);
    out
}

/// Strictly parse and validate a 24-byte targeted discovery request packet.
pub fn decode_request(buf: &[u8]) -> Option<DiscoveryRequest> {
    if buf.len() != DISCOVERY_REQ_LEN || &buf[0..8] != DISCOVERY_REQ_MAGIC {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&buf[8..16]);
    let mut target_id = [0u8; 8];
    target_id.copy_from_slice(&buf[16..24]);
    decode_id_field(&target_id)?;
    Some(DiscoveryRequest { nonce, target_id })
}

/// Serialize a 26-byte targeted discovery response packet.
pub fn encode_response(
    nonce: [u8; 8],
    device_id: [u8; 8],
    lan_port: u16,
) -> [u8; DISCOVERY_RESP_LEN] {
    let mut out = [0u8; DISCOVERY_RESP_LEN];
    out[0..8].copy_from_slice(DISCOVERY_RESP_MAGIC);
    out[8..16].copy_from_slice(&nonce);
    out[16..24].copy_from_slice(&device_id);
    out[24..26].copy_from_slice(&lan_port.to_be_bytes());
    out
}

/// Strictly parse and validate a 26-byte targeted discovery response packet.
pub fn decode_response(buf: &[u8]) -> Option<DiscoveryResponse> {
    if buf.len() != DISCOVERY_RESP_LEN || &buf[0..8] != DISCOVERY_RESP_MAGIC {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&buf[8..16]);
    let mut device_id = [0u8; 8];
    device_id.copy_from_slice(&buf[16..24]);
    decode_id_field(&device_id)?;
    let lan_port = u16::from_be_bytes([buf[24], buf[25]]);
    if lan_port == 0 {
        return None;
    }
    Some(DiscoveryResponse {
        nonce,
        device_id,
        lan_port,
    })
}

/// Serialize a 16-byte LAN browse scan request packet.
pub fn encode_browse_request(nonce: [u8; 8]) -> [u8; DISCOVERY_BROWSE_REQ_LEN] {
    let mut out = [0u8; DISCOVERY_BROWSE_REQ_LEN];
    out[0..8].copy_from_slice(DISCOVERY_BROWSE_REQ_MAGIC);
    out[8..16].copy_from_slice(&nonce);
    out
}

/// Strictly parse and validate a 16-byte LAN browse scan request packet.
pub fn decode_browse_request(buf: &[u8]) -> Option<BrowseRequest> {
    if buf.len() != DISCOVERY_BROWSE_REQ_LEN || &buf[0..8] != DISCOVERY_BROWSE_REQ_MAGIC {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&buf[8..16]);
    Some(BrowseRequest { nonce })
}

/// Serialize a LAN browse scan response packet (`27..=91` bytes).
pub fn encode_browse_response(
    nonce: [u8; 8],
    device_id: [u8; 8],
    lan_port: u16,
    host_name: &str,
) -> Vec<u8> {
    let clean_name = sanitize_host_name(host_name);
    let name_bytes = clean_name.as_bytes();
    let name_len = name_bytes.len().min(MAX_DISCOVERY_HOST_NAME_BYTES);
    let mut out = Vec::with_capacity(DISCOVERY_BROWSE_RESP_MIN_LEN + name_len);
    out.extend_from_slice(DISCOVERY_BROWSE_RESP_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&device_id);
    out.extend_from_slice(&lan_port.to_be_bytes());
    out.push(name_len as u8);
    out.extend_from_slice(&name_bytes[..name_len]);
    out
}

/// Strictly parse and validate a LAN browse scan response packet.
pub fn decode_browse_response(buf: &[u8]) -> Option<BrowseResponse> {
    if buf.len() < DISCOVERY_BROWSE_RESP_MIN_LEN || &buf[0..8] != DISCOVERY_BROWSE_RESP_MAGIC {
        return None;
    }
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&buf[8..16]);
    let mut device_id = [0u8; 8];
    device_id.copy_from_slice(&buf[16..24]);
    decode_id_field(&device_id)?;
    let lan_port = u16::from_be_bytes([buf[24], buf[25]]);
    if lan_port == 0 {
        return None;
    }
    let name_len = buf[26] as usize;
    if name_len > MAX_DISCOVERY_HOST_NAME_BYTES
        || buf.len() != DISCOVERY_BROWSE_RESP_MIN_LEN + name_len
    {
        return None;
    }
    let raw_name = std::str::from_utf8(&buf[DISCOVERY_BROWSE_RESP_MIN_LEN..]).ok()?;
    let host_name = sanitize_host_name(raw_name);
    Some(BrowseResponse {
        nonce,
        device_id,
        lan_port,
        host_name,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResponderState {
    device_id: Option<[u8; 8]>,
    lan_port: u16,
    enabled: bool,
    host_name: String,
}

struct SlidingRateLimiter {
    window: Duration,
    max_events: usize,
    timestamps: VecDeque<Instant>,
}

impl SlidingRateLimiter {
    fn new(window: Duration, max_events: usize) -> Self {
        Self {
            window,
            max_events,
            timestamps: VecDeque::with_capacity(max_events),
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        if self.max_events == 0 {
            return false;
        }
        while let Some(&front) = self.timestamps.front() {
            if now.saturating_duration_since(front) >= self.window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= self.max_events {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

/// Handle to the Host-side UDP LAN discovery responder background task.
///
/// Dropping this handle stops the background responder task and releases the UDP socket.
pub struct LanDiscoveryHandle {
    state: Arc<RwLock<ResponderState>>,
    stop_tx: watch::Sender<bool>,
    local_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl LanDiscoveryHandle {
    /// Start the responder on `0.0.0.0:7703` with `SO_REUSEADDR`.
    pub fn start(device_id: &str, lan_port: u16, enabled: bool) -> std::io::Result<Self> {
        Self::start_on_port(DEFAULT_LAN_DISCOVERY_PORT, device_id, lan_port, enabled)
    }

    /// Start the responder on `0.0.0.0:<port>` with `SO_REUSEADDR`.
    pub fn start_on_port(
        port: u16,
        device_id: &str,
        lan_port: u16,
        enabled: bool,
    ) -> std::io::Result<Self> {
        Self::start_on_addr(
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
            device_id,
            lan_port,
            enabled,
        )
    }

    /// Start the responder bound to a specific local address (for tests using `127.0.0.1:0`).
    pub fn start_on_addr(
        bind_addr: SocketAddr,
        device_id: &str,
        lan_port: u16,
        enabled: bool,
    ) -> std::io::Result<Self> {
        Self::start_on_addr_with_rate_limit(
            bind_addr,
            device_id,
            lan_port,
            enabled,
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
    }

    /// Start the responder with a custom per-second reply cap.
    pub fn start_on_addr_with_rate_limit(
        bind_addr: SocketAddr,
        device_id: &str,
        lan_port: u16,
        enabled: bool,
        max_replies_per_sec: usize,
    ) -> std::io::Result<Self> {
        let local_name = host_config::local_device_name();
        Self::start_on_addr_with_options(
            bind_addr,
            device_id,
            lan_port,
            enabled,
            &local_name,
            max_replies_per_sec,
        )
    }

    /// Start the responder with explicit host display name and per-second reply cap.
    pub fn start_on_addr_with_options(
        bind_addr: SocketAddr,
        device_id: &str,
        lan_port: u16,
        enabled: bool,
        host_name: &str,
        max_replies_per_sec: usize,
    ) -> std::io::Result<Self> {
        let std_sock = bind_responder_udp_socket(bind_addr)?;
        let socket = UdpSocket::from_std(std_sock)?;
        let local_addr = socket.local_addr()?;

        let state = Arc::new(RwLock::new(ResponderState {
            device_id: encode_id_field(device_id),
            lan_port,
            enabled,
            host_name: sanitize_host_name(host_name),
        }));
        let state_bg = state.clone();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut limiter =
                SlidingRateLimiter::new(Duration::from_secs(1), max_replies_per_sec);
            let mut buf = [0u8; 128];

            loop {
                let recv_res = tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = socket.recv_from(&mut buf) => res,
                };

                let (len, src) = match recv_res {
                    Ok(v) => v,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };

                let packet = &buf[..len];
                if let Some(req) = decode_request(packet) {
                    let snap = state_bg
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if !snap.enabled || snap.lan_port == 0 {
                        continue;
                    }
                    let Some(my_id) = snap.device_id else {
                        continue;
                    };
                    if req.target_id != my_id {
                        continue;
                    }
                    if !limiter.allow(Instant::now()) {
                        continue;
                    }

                    let resp = encode_response(req.nonce, my_id, snap.lan_port);
                    let _ = socket.send_to(&resp, src).await;
                } else if let Some(req) = decode_browse_request(packet) {
                    let snap = state_bg
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if !snap.enabled || snap.lan_port == 0 {
                        continue;
                    }
                    let Some(my_id) = snap.device_id else {
                        continue;
                    };
                    if !limiter.allow(Instant::now()) {
                        continue;
                    }

                    let resp =
                        encode_browse_response(req.nonce, my_id, snap.lan_port, &snap.host_name);
                    let _ = socket.send_to(&resp, src).await;
                }
            }
        });

        Ok(Self {
            state,
            stop_tx,
            local_addr,
            task,
        })
    }

    /// Hot-update the responder's Device ID, active LAN QUIC port, and enabled flag.
    pub fn update(&self, device_id: &str, lan_port: u16, enabled: bool) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.device_id = encode_id_field(device_id);
        g.lan_port = lan_port;
        g.enabled = enabled;
    }

    /// Hot-update the host name advertised in LAN browse responses.
    pub fn set_host_name(&self, host_name: &str) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.host_name = sanitize_host_name(host_name);
    }

    /// Actual local socket address the responder is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for LanDiscoveryHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

fn bind_responder_udp_socket(bind_addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    #[cfg(windows)]
    {
        let domain = if bind_addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&bind_addr.into())?;
        Ok(socket.into())
    }
    #[cfg(not(windows))]
    {
        let socket = std::net::UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// Compute directed broadcast IPv4 address for an interface address and prefix length.
fn ipv4_subnet_broadcast(ip: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return None;
    }
    let effective_prefix = match prefix_len {
        1..=30 => prefix_len,
        0 => 24,
        _ => return None, // /31 and /32 do not have a subnet broadcast address
    };
    let mask = u32::MAX << (32 - effective_prefix);
    let bcast = Ipv4Addr::from(u32::from(ip) | !mask);
    if bcast.is_unspecified() || bcast.is_loopback() || bcast.is_multicast() {
        return None;
    }
    Some(bcast)
}

/// Build deduplicated broadcast target `SocketAddr`s from `(ip, prefix_len)` pairs,
/// always including `255.255.255.255:port`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn build_broadcast_targets(interfaces: &[(Ipv4Addr, u8)], port: u16) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for &(ip, prefix_len) in interfaces {
        if let Some(bcast) = ipv4_subnet_broadcast(ip, prefix_len) {
            let sa = SocketAddr::new(IpAddr::V4(bcast), port);
            if !addrs.contains(&sa) {
                addrs.push(sa);
            }
        }
    }
    let limited = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port);
    if !addrs.contains(&limited) {
        addrs.push(limited);
    }
    addrs
}

/// Parse broadcast addresses from `ip -4 -o addr show` output.
///
/// Each interface line looks like `2: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope ...`;
/// lines without an `inet <ipv4>/<prefix>` pair or without `brd <ipv4>` are skipped, and
/// loopback / link-local / unspecified / multicast addresses are filtered out.
#[cfg_attr(windows, allow(dead_code))]
fn parse_ip_addr_broadcasts(text: &str) -> Vec<Ipv4Addr> {
    fn usable(addr: Ipv4Addr) -> bool {
        !addr.is_loopback() && !addr.is_link_local() && !addr.is_unspecified() && !addr.is_multicast()
    }

    let mut out: Vec<Ipv4Addr> = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut inet_ip: Option<Ipv4Addr> = None;
        let mut bcast_ip: Option<Ipv4Addr> = None;
        let mut i = 0;
        while i + 1 < tokens.len() {
            match tokens[i] {
                "inet" => {
                    if let Some((addr, prefix)) = tokens[i + 1].split_once('/') {
                        if prefix.parse::<u8>().is_ok_and(|p| p <= 32) {
                            inet_ip = addr.parse::<Ipv4Addr>().ok();
                        }
                    }
                    i += 2;
                }
                "brd" => {
                    bcast_ip = tokens[i + 1].parse::<Ipv4Addr>().ok();
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if let (Some(ip), Some(bcast)) = (inet_ip, bcast_ip) {
            if usable(ip) && usable(bcast) && !out.contains(&bcast) {
                out.push(bcast);
            }
        }
    }
    out
}

/// Enumerate local IPv4 subnet directed broadcast addresses plus `255.255.255.255`.
pub fn collect_broadcast_targets(port: u16) -> Vec<SocketAddr> {
    #[cfg(windows)]
    {
        use windows::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW,
            MIB_UNICASTIPADDRESS_TABLE,
        };
        use windows::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};

        let mut interfaces = Vec::new();
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        unsafe {
            if GetUnicastIpAddressTable(AF_INET, &mut table).is_ok() && !table.is_null() {
                let first =
                    std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
                let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize);
                for row in rows {
                    if row.DadState != IpDadStatePreferred {
                        continue;
                    }
                    if row.Address.si_family != AF_INET {
                        continue;
                    }
                    let ip = Ipv4Addr::from(
                        row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    );
                    interfaces.push((ip, row.OnLinkPrefixLength));
                }
                FreeMibTable(table.cast());
            }
        }
        build_broadcast_targets(&interfaces, port)
    }

    #[cfg(not(windows))]
    {
        // Best-effort subnet broadcast enumeration on macOS/Unix without extra crates:
        // 1. Prefer parsing `ip -4 -o addr show` (iproute2, present on Ubuntu/Debian by default).
        let mut addrs = Vec::new();
        if let Ok(output) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show"])
            .output()
        {
            if output.status.success() {
                if let Ok(text) = String::from_utf8(output.stdout) {
                    for bcast in parse_ip_addr_broadcasts(&text) {
                        let sa = SocketAddr::new(IpAddr::V4(bcast), port);
                        if !addrs.contains(&sa) {
                            addrs.push(sa);
                        }
                    }
                }
            }
        }
        // 2. Fallback to `broadcast <ipv4>` entries from `ifconfig` when `ip` gave nothing.
        if addrs.is_empty() {
            if let Ok(output) = std::process::Command::new("ifconfig").output() {
                if let Ok(text) = String::from_utf8(output.stdout) {
                    for line in text.lines() {
                        let tokens: Vec<&str> = line.split_whitespace().collect();
                        let mut inet_ip: Option<Ipv4Addr> = None;
                        let mut bcast_ip: Option<Ipv4Addr> = None;
                        let mut i = 0;
                        while i + 1 < tokens.len() {
                            if tokens[i] == "inet" {
                                inet_ip = tokens[i + 1].parse::<Ipv4Addr>().ok();
                            } else if tokens[i] == "broadcast" {
                                bcast_ip = tokens[i + 1].parse::<Ipv4Addr>().ok();
                            }
                            i += 1;
                        }
                        if let (Some(ip), Some(bcast)) = (inet_ip, bcast_ip) {
                            if !ip.is_loopback()
                                && !ip.is_link_local()
                                && !ip.is_unspecified()
                                && !bcast.is_unspecified()
                                && !bcast.is_loopback()
                                && !bcast.is_multicast()
                            {
                                let sa = SocketAddr::new(IpAddr::V4(bcast), port);
                                if !addrs.contains(&sa) {
                                    addrs.push(sa);
                                }
                            }
                        }
                    }
                }
            }
        }
        // 3. Fallback: probe default outbound interface IPv4 and assume /24.
        if addrs.is_empty() {
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                if sock.connect("192.0.2.1:9").is_ok() {
                    if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                        if let Some(bcast) = ipv4_subnet_broadcast(*v4.ip(), 24) {
                            addrs.push(SocketAddr::new(IpAddr::V4(bcast), port));
                        }
                    }
                }
            }
        }
        let limited = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), port);
        if !addrs.contains(&limited) {
            addrs.push(limited);
        }
        addrs
    }
}

fn is_valid_response_source(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
    }
}

/// Discover a same-LAN MistStream Host matching `device_id` on the default discovery port (`7703`).
pub async fn discover_lan_host(device_id: &str, timeout: Duration) -> Option<SocketAddr> {
    discover_lan_host_on_port(device_id, DEFAULT_LAN_DISCOVERY_PORT, timeout).await
}

/// Discover a same-LAN MistStream Host matching `device_id` on a custom discovery UDP port.
pub async fn discover_lan_host_on_port(
    device_id: &str,
    port: u16,
    timeout: Duration,
) -> Option<SocketAddr> {
    let targets = collect_broadcast_targets(port);
    discover_lan_host_with_targets(device_id, &targets, timeout).await
}

/// Discover a MistStream Host matching `device_id` by probing explicit UDP target addresses.
///
/// Sends one request at `t = 0ms` and a retry at `t = 120ms` (when `timeout > 120ms`),
/// returning immediately once a strictly validated response arrives.
pub async fn discover_lan_host_with_targets(
    device_id: &str,
    targets: &[SocketAddr],
    timeout: Duration,
) -> Option<SocketAddr> {
    let target_id = encode_id_field(device_id)?;
    if targets.is_empty() || timeout.is_zero() {
        return None;
    }

    let socket = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .await
        .ok()?;
    let _ = socket.set_broadcast(true);

    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill(&mut nonce);
    let req_pkt = encode_request(nonce, target_id);

    for &target in targets {
        let _ = socket.send_to(&req_pkt, target).await;
    }

    let start = Instant::now();
    let deadline = start + timeout;
    let retry_at = start + RETRY_SEND_AFTER;
    let mut retried = retry_at >= deadline;
    let mut buf = [0u8; 128];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if !retried && now >= retry_at {
            for &target in targets {
                let _ = socket.send_to(&req_pkt, target).await;
            }
            retried = true;
        }

        let wake = if retried {
            deadline
        } else {
            deadline.min(retry_at)
        };
        let wait = wake.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            if retried {
                return None;
            }
            continue;
        }

        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if !is_valid_response_source(src.ip()) {
                    continue;
                }
                let Some(resp) = decode_response(&buf[..len]) else {
                    continue;
                };
                if resp.nonce != nonce || resp.device_id != target_id {
                    continue;
                }
                return Some(SocketAddr::new(src.ip(), resp.lan_port));
            }
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Ok(Err(_)) => return None,
            Err(_) => continue,
        }
    }
}

/// Scan the local network for all nearby MistStream Hosts on the default discovery port (`7703`).
///
/// Hosts matching `exclude_device_id` (typically this computer's own Device ID) are omitted.
pub async fn scan_lan_hosts(
    exclude_device_id: Option<&str>,
    timeout: Duration,
) -> Vec<DiscoveredLanHost> {
    scan_lan_hosts_on_port(exclude_device_id, DEFAULT_LAN_DISCOVERY_PORT, timeout).await
}

/// Scan the local network for all nearby MistStream Hosts on a custom discovery UDP port.
pub async fn scan_lan_hosts_on_port(
    exclude_device_id: Option<&str>,
    port: u16,
    timeout: Duration,
) -> Vec<DiscoveredLanHost> {
    let targets = collect_broadcast_targets(port);
    scan_lan_hosts_with_targets(exclude_device_id, &targets, timeout).await
}

/// Scan explicit UDP targets for nearby MistStream Hosts using `MDISC1\0\x03` / `MDISC1\0\x04`.
///
/// Sends browse probes at `t = 0ms` and `t = 120ms` (when `timeout > 120ms`), collects all
/// valid nonce-matching responses within `timeout`, deduplicates by `device_id`, excludes
/// `exclude_device_id`, and returns a deterministically sorted list.
pub async fn scan_lan_hosts_with_targets(
    exclude_device_id: Option<&str>,
    targets: &[SocketAddr],
    timeout: Duration,
) -> Vec<DiscoveredLanHost> {
    if targets.is_empty() || timeout.is_zero() {
        return Vec::new();
    }

    let exclude_id = exclude_device_id.and_then(encode_id_field);
    let Ok(socket) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await else {
        return Vec::new();
    };
    let _ = socket.set_broadcast(true);

    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill(&mut nonce);
    let req_pkt = encode_browse_request(nonce);

    for &target in targets {
        let _ = socket.send_to(&req_pkt, target).await;
    }

    let start = Instant::now();
    let deadline = start + timeout;
    let retry_at = start + RETRY_SEND_AFTER;
    let mut retried = retry_at >= deadline;
    let mut buf = [0u8; 256];
    let mut found: HashMap<String, DiscoveredLanHost> = HashMap::new();

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if !retried && now >= retry_at {
            for &target in targets {
                let _ = socket.send_to(&req_pkt, target).await;
            }
            retried = true;
        }

        let wake = if retried {
            deadline
        } else {
            deadline.min(retry_at)
        };
        let wait = wake.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            if retried {
                break;
            }
            continue;
        }

        match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if !is_valid_response_source(src.ip()) {
                    continue;
                }
                let Some(resp) = decode_browse_response(&buf[..len]) else {
                    continue;
                };
                if resp.nonce != nonce {
                    continue;
                }
                if exclude_id == Some(resp.device_id) {
                    continue;
                }
                let Some(device_id) = decode_id_field(&resp.device_id) else {
                    continue;
                };
                let formatted_device_id = host_config::format_device_id(&device_id);
                let display_name = if resp.host_name.is_empty() {
                    formatted_device_id.clone()
                } else {
                    resp.host_name
                };
                let sock_addr = SocketAddr::new(src.ip(), resp.lan_port);
                found.entry(device_id.clone()).or_insert_with(|| DiscoveredLanHost {
                    device_id,
                    formatted_device_id,
                    name: display_name,
                    addr: sock_addr.to_string(),
                    ip: src.ip().to_string(),
                    port: resp.lan_port,
                });
            }
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }

    let mut list: Vec<DiscoveredLanHost> = found.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip_8_and_6_digit_and_rejects_corrupt() {
        let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

        // 8-digit formatted input
        let id8 = encode_id_field("4829 1763").expect("valid 8-digit ID");
        assert_eq!(&id8, b"48291763");
        assert_eq!(decode_id_field(&id8).as_deref(), Some("48291763"));

        let req_bytes = encode_request(nonce, id8);
        assert_eq!(req_bytes.len(), DISCOVERY_REQ_LEN);
        let req = decode_request(&req_bytes).expect("valid request");
        assert_eq!(req.nonce, nonce);
        assert_eq!(req.target_id, id8);

        let resp_bytes = encode_response(nonce, id8, 7700);
        assert_eq!(resp_bytes.len(), DISCOVERY_RESP_LEN);
        let resp = decode_response(&resp_bytes).expect("valid response");
        assert_eq!(resp.nonce, nonce);
        assert_eq!(resp.device_id, id8);
        assert_eq!(resp.lan_port, 7700);

        // Legacy 6-digit input (zero-padded in last 2 bytes)
        let id6 = encode_id_field("482-917").expect("valid 6-digit ID");
        assert_eq!(id6, [b'4', b'8', b'2', b'9', b'1', b'7', 0, 0]);
        assert_eq!(decode_id_field(&id6).as_deref(), Some("482917"));

        let req6_bytes = encode_request(nonce, id6);
        assert_eq!(
            decode_request(&req6_bytes),
            Some(DiscoveryRequest {
                nonce,
                target_id: id6,
            })
        );
        let resp6_bytes = encode_response(nonce, id6, 7788);
        assert_eq!(
            decode_response(&resp6_bytes),
            Some(DiscoveryResponse {
                nonce,
                device_id: id6,
                lan_port: 7788,
            })
        );

        // Invalid ID lengths
        assert!(encode_id_field("12345").is_none());
        assert!(encode_id_field("1234567").is_none());
        assert!(encode_id_field("123456789").is_none());
        assert!(decode_id_field(&[b'1', b'2', b'3', b'4', b'5', b'6', b'7', 0]).is_none());
        assert!(decode_id_field(&[b'1', b'2', b'3', b'4', b'5', b'a', 0, 0]).is_none());

        // Corrupt / wrong length / wrong magic / port 0
        assert!(decode_request(&req_bytes[..23]).is_none());
        assert!(decode_request(&resp_bytes).is_none());
        let mut bad_req = req_bytes;
        bad_req[7] = 0x09;
        assert!(decode_request(&bad_req).is_none());

        assert!(decode_response(&resp_bytes[..25]).is_none());
        assert!(decode_response(&req_bytes).is_none());
        let zero_port = encode_response(nonce, id8, 0);
        assert!(decode_response(&zero_port).is_none());
    }

    #[test]
    fn browse_packet_round_trip_sanitizes_name_and_rejects_corrupt() {
        let nonce = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
        let id8 = encode_id_field("7735 8427").unwrap();

        let breq = encode_browse_request(nonce);
        assert_eq!(breq.len(), DISCOVERY_BROWSE_REQ_LEN);
        assert_eq!(decode_browse_request(&breq), Some(BrowseRequest { nonce }));
        assert!(decode_browse_request(&breq[..15]).is_none());
        let mut bad_breq = breq;
        bad_breq[7] = 0x01;
        assert!(decode_browse_request(&bad_breq).is_none());

        // Control chars and leading/trailing spaces are stripped; UTF-8 Chinese is preserved.
        let bresp = encode_browse_response(nonce, id8, 7700, "  \t客廳\n工作站\x07  ");
        let parsed = decode_browse_response(&bresp).expect("valid browse response");
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.device_id, id8);
        assert_eq!(parsed.lan_port, 7700);
        assert_eq!(parsed.host_name, "客廳工作站");

        // Overly long UTF-8 host name is clamped cleanly on a char boundary <= 64 bytes.
        let long_name = "中".repeat(30); // 90 bytes
        let clamped_pkt = encode_browse_response(nonce, id8, 7700, &long_name);
        let clamped = decode_browse_response(&clamped_pkt).expect("clamped UTF-8 valid");
        assert!(clamped.host_name.len() <= MAX_DISCOVERY_HOST_NAME_BYTES);
        assert_eq!(clamped.host_name.chars().count(), 21); // 21 * 3 = 63 bytes

        // Corrupt browse responses rejected: truncated, trailing junk, invalid UTF-8, >64 name_len, port=0.
        assert!(decode_browse_response(&bresp[..bresp.len() - 1]).is_none());
        let mut extra = bresp.clone();
        extra.push(b'x');
        assert!(decode_browse_response(&extra).is_none());
        let mut bad_utf8 = encode_browse_response(nonce, id8, 7700, "AB");
        bad_utf8[27] = 0xFF;
        assert!(decode_browse_response(&bad_utf8).is_none());
        let mut huge_len = vec![0u8; DISCOVERY_BROWSE_RESP_MIN_LEN + 65];
        huge_len[0..8].copy_from_slice(DISCOVERY_BROWSE_RESP_MAGIC);
        huge_len[8..16].copy_from_slice(&nonce);
        huge_len[16..24].copy_from_slice(&id8);
        huge_len[24..26].copy_from_slice(&7700u16.to_be_bytes());
        huge_len[26] = 65;
        assert!(decode_browse_response(&huge_len).is_none());
        let zero_port = encode_browse_response(nonce, id8, 0, "HOST");
        assert!(decode_browse_response(&zero_port).is_none());
    }

    #[test]
    fn parse_ip_addr_broadcasts_reads_iproute2_output_and_filters() {
        let sample = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic eth0\\       valid_lft 86350sec preferred_lft 86350sec
3: wlan0    inet 10.0.50.7/23 brd 10.0.51.255 scope global dynamic wlan0\\       valid_lft 86300sec preferred_lft 86300sec
4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever
5: dummy0    inet 169.254.10.2/16 brd 169.254.255.255 scope link dummy0
6: p2p0    inet 192.168.99.2/32 scope global p2p0\\       valid_lft forever preferred_lft forever
7: eth1    inet 0.0.0.0/8 brd 255.255.255.255 scope global eth1
8: mesh0    inet 10.20.0.5/24 brd 224.0.0.1 scope global mesh0
";
        assert_eq!(
            parse_ip_addr_broadcasts(sample),
            vec![
                Ipv4Addr::new(192, 168, 1, 255),
                Ipv4Addr::new(10, 0, 51, 255),
                Ipv4Addr::new(172, 17, 255, 255),
            ]
        );
        assert!(parse_ip_addr_broadcasts("").is_empty());
        assert!(parse_ip_addr_broadcasts("garbage line\ninet not-an-ip/24 brd 1.2.3.4\n").is_empty());
    }

    #[test]
    fn subnet_broadcast_calculation_filters_and_dedups() {
        let targets = build_broadcast_targets(
            &[
                (Ipv4Addr::new(127, 0, 0, 1), 8),
                (Ipv4Addr::new(0, 0, 0, 0), 0),
                (Ipv4Addr::new(169, 254, 12, 34), 16),
                (Ipv4Addr::new(192, 168, 1, 10), 24),
                (Ipv4Addr::new(192, 168, 1, 20), 24),
                (Ipv4Addr::new(10, 68, 100, 5), 16),
                (Ipv4Addr::new(172, 16, 17, 5), 20),
                (Ipv4Addr::new(100, 64, 0, 1), 32),
            ],
            7703,
        );
        assert_eq!(
            targets,
            vec![
                SocketAddr::from(([192, 168, 1, 255], 7703)),
                SocketAddr::from(([10, 68, 255, 255], 7703)),
                SocketAddr::from(([172, 16, 31, 255], 7703)),
                SocketAddr::from(([255, 255, 255, 255], 7703)),
            ]
        );
    }

    #[test]
    fn response_source_validation() {
        assert!(is_valid_response_source(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))));
        assert!(is_valid_response_source(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_valid_response_source(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!is_valid_response_source(IpAddr::V4(Ipv4Addr::BROADCAST)));
        assert!(!is_valid_response_source(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    }

    #[tokio::test]
    async fn end_to_end_udp_discovery_matches_and_ignores_wrong_id() {
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let handle = LanDiscoveryHandle::start_on_addr(bind, "48291763", 7742, true)
            .expect("start responder on loopback ephemeral port");
        let target = handle.local_addr();

        // Matching 8-digit ID (including formatted spaces) succeeds immediately.
        let found = discover_lan_host_with_targets(
            "4829 1763",
            &[target],
            Duration::from_millis(400),
        )
        .await;
        assert_eq!(found, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 7742))));

        // Wrong ID receives silence and times out with None.
        let missed = discover_lan_host_with_targets(
            "99998888",
            &[target],
            Duration::from_millis(180),
        )
        .await;
        assert_eq!(missed, None);

        // Legacy 6-digit responder also works cleanly.
        handle.update("482917", 7766, true);
        let found6 = discover_lan_host_with_targets(
            "482 917",
            &[target],
            Duration::from_millis(400),
        )
        .await;
        assert_eq!(found6, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 7766))));
    }

    #[tokio::test]
    async fn browse_scan_collects_multiple_hosts_dedups_excludes_self_and_respects_disabled() {
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let host_a = LanDiscoveryHandle::start_on_addr_with_options(
            bind,
            "77358427",
            7700,
            true,
            "XYZ-PVE-WIN",
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
        .unwrap();
        let host_b = LanDiscoveryHandle::start_on_addr_with_options(
            bind,
            "48291763",
            7701,
            true,
            "Alpha-Workstation",
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
        .unwrap();
        // Duplicate responder with the same Device ID as host_a (simulates multi-NIC / retry response)
        let host_a_dup = LanDiscoveryHandle::start_on_addr_with_options(
            bind,
            "77358427",
            7700,
            true,
            "XYZ-PVE-WIN",
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
        .unwrap();
        // Local self host that should be excluded via exclude_device_id
        let host_self = LanDiscoveryHandle::start_on_addr_with_options(
            bind,
            "91046251",
            7700,
            true,
            "MY-LOCAL-PC",
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
        .unwrap();
        // Disabled host that must stay silent
        let host_disabled = LanDiscoveryHandle::start_on_addr_with_options(
            bind,
            "11223344",
            7700,
            false,
            "DISABLED-PC",
            DEFAULT_MAX_REPLIES_PER_SEC,
        )
        .unwrap();

        let targets = [
            host_a.local_addr(),
            host_b.local_addr(),
            host_a_dup.local_addr(),
            host_self.local_addr(),
            host_disabled.local_addr(),
        ];

        let list = scan_lan_hosts_with_targets(
            Some("9104 6251"),
            &targets,
            Duration::from_millis(240),
        )
        .await;

        assert_eq!(
            list,
            vec![
                DiscoveredLanHost {
                    device_id: "48291763".into(),
                    formatted_device_id: "4829 1763".into(),
                    name: "Alpha-Workstation".into(),
                    addr: "127.0.0.1:7701".into(),
                    ip: "127.0.0.1".into(),
                    port: 7701,
                },
                DiscoveredLanHost {
                    device_id: "77358427".into(),
                    formatted_device_id: "7735 8427".into(),
                    name: "XYZ-PVE-WIN".into(),
                    addr: "127.0.0.1:7700".into(),
                    ip: "127.0.0.1".into(),
                    port: 7700,
                },
            ]
        );

        // Hot-disabling host_b removes it from subsequent browse scans.
        host_b.update("48291763", 7701, false);
        let after_disable = scan_lan_hosts_with_targets(
            Some("91046251"),
            &targets,
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(after_disable.len(), 1);
        assert_eq!(after_disable[0].device_id, "77358427");
    }

    #[tokio::test]
    async fn ignores_spoofed_and_mismatched_nonce_responses() {
        // Fake peer replies first with bad magic, wrong nonce, wrong device_id, and port=0.
        let fake = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let fake_addr = fake.local_addr().unwrap();

        let spoofer = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((len, src)) =
                tokio::time::timeout(Duration::from_secs(2), fake.recv_from(&mut buf))
                    .await
                    .unwrap()
            {
                let req = decode_request(&buf[..len]).unwrap();
                // 1. Corrupt magic
                let _ = fake.send_to(b"NOT_MIST_PACKET_DATA_12345", src).await;
                // 2. Wrong nonce
                let mut bad_nonce = req.nonce;
                bad_nonce[0] ^= 0xFF;
                let bad1 = encode_response(bad_nonce, req.target_id, 7700);
                let _ = fake.send_to(&bad1, src).await;
                // 3. Wrong device ID
                let other_id = encode_id_field("11112222").unwrap();
                let bad2 = encode_response(req.nonce, other_id, 7700);
                let _ = fake.send_to(&bad2, src).await;
                // 4. Zero port
                let bad3 = encode_response(req.nonce, req.target_id, 0);
                let _ = fake.send_to(&bad3, src).await;
            }
        });

        let result = discover_lan_host_with_targets(
            "48291763",
            &[fake_addr],
            Duration::from_millis(220),
        )
        .await;
        assert_eq!(result, None);
        spoofer.await.unwrap();

        // Now verify that when both a spoofer AND a valid responder are probed,
        // the viewer ignores spoofed packets and accepts the valid responder.
        let fake2 = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let fake2_addr = fake2.local_addr().unwrap();
        let spoofer2 = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((len, src)) =
                tokio::time::timeout(Duration::from_secs(2), fake2.recv_from(&mut buf))
                    .await
                    .unwrap()
            {
                let req = decode_request(&buf[..len]).unwrap();
                let mut bad_nonce = req.nonce;
                bad_nonce[7] ^= 0xAA;
                let _ = fake2
                    .send_to(&encode_response(bad_nonce, req.target_id, 9999), src)
                    .await;
            }
        });

        let real = LanDiscoveryHandle::start_on_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            "48291763",
            7755,
            true,
        )
        .unwrap();
        let found = discover_lan_host_with_targets(
            "48291763",
            &[fake2_addr, real.local_addr()],
            Duration::from_millis(400),
        )
        .await;
        assert_eq!(found, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 7755))));
        spoofer2.await.unwrap();
    }

    #[tokio::test]
    async fn hot_updates_enabled_device_id_and_lan_port() {
        let handle = LanDiscoveryHandle::start_on_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            "12345678",
            7700,
            true,
        )
        .unwrap();
        let target = handle.local_addr();

        assert_eq!(
            discover_lan_host_with_targets("12345678", &[target], Duration::from_millis(300))
                .await,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 7700)))
        );

        // Disable responder -> goes silent immediately.
        handle.update("12345678", 7700, false);
        assert_eq!(
            discover_lan_host_with_targets("12345678", &[target], Duration::from_millis(160))
                .await,
            None
        );

        // Re-enable with a new Device ID and new LAN port -> old ID rejected, new ID returns new port.
        handle.update("87654321", 7799, true);
        assert_eq!(
            discover_lan_host_with_targets("12345678", &[target], Duration::from_millis(160))
                .await,
            None
        );
        assert_eq!(
            discover_lan_host_with_targets("87654321", &[target], Duration::from_millis(300))
                .await,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 7799)))
        );

        // Setting lan_port = 0 also silences responses.
        handle.update("87654321", 0, true);
        assert_eq!(
            discover_lan_host_with_targets("87654321", &[target], Duration::from_millis(160))
                .await,
            None
        );
    }

    #[tokio::test]
    async fn rate_limits_excessive_requests() {
        let limit = 5usize;
        let handle = LanDiscoveryHandle::start_on_addr_with_rate_limit(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            "55667788",
            7700,
            true,
            limit,
        )
        .unwrap();
        let target = handle.local_addr();
        let client = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();

        let id = encode_id_field("55667788").unwrap();
        let total_sent = 15u8;
        for i in 0..total_sent {
            let pkt = encode_request([i; 8], id);
            client.send_to(&pkt, target).await.unwrap();
        }

        let mut received = 0usize;
        let mut buf = [0u8; 64];
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, client.recv_from(&mut buf)).await {
                Ok(Ok((len, _))) => {
                    assert!(decode_response(&buf[..len]).is_some());
                    received += 1;
                }
                _ => break,
            }
        }
        assert_eq!(received, limit, "responder must cap replies at {limit}/sec");
    }
}
