//! QUIC helpers + UDP relay/hole-punch shims (legacy v1 + v2 6-digit multi-room with real peer IP).
use anyhow::{Context, Result, bail};
use quinn::{
    ClientConfig, Endpoint, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{DigitallySignedStruct, SignatureScheme, client::danger::*, pki_types::*};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::keymap::Scan;

pub fn relay_host_and_port(address: &str) -> Result<(&str, u16)> {
    let address = address.trim();
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().context("無效的中繼連接埠")?),
        None => (address, 7701),
    };
    if port == 0 {
        bail!("中繼連接埠必須介於 1 到 65535");
    }
    let hostname = host.strip_suffix('.').unwrap_or(host);
    if hostname.len() > 253 || !hostname.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        bail!("請輸入 IPv4 或網域，可加上 :連接埠");
    }
    Ok((host, port))
}

pub async fn resolve_relay(address: &str) -> Result<SocketAddr> {
    let (host, port) = relay_host_and_port(address)?;
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(SocketAddr::new(ip.into(), port));
    }
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .context("解析中繼網域逾時")?
    .with_context(|| format!("無法解析中繼網域 {host}"))?
    .find(SocketAddr::is_ipv4)
    .with_context(|| format!("中繼網域 {host} 沒有 IPv4 位址"))
}

/// Result of actively probing a MistRelay UDP server.
#[derive(Debug, Clone)]
pub struct RelayProbeResult {
    pub resolved_addr: SocketAddr,
    pub rtt_ms: u32,
}

/// Actively probe a MistRelay v2 UDP endpoint without registering a host room.
/// Sends a lightweight viewer lookup (`rv00000000<tag>`) and expects `QO` / `QP` back.
pub async fn probe_relay(address: &str) -> Result<RelayProbeResult> {
    let relay_addr = resolve_relay(address).await?;
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .context("無法建立 UDP 測試通訊端")?;
    let tag: u16 = ((now_us() ^ 0x5A3C) as u16).max(1);
    let tb = tag.to_le_bytes();
    let mut probe = [0u8; 12];
    probe[0] = b'r';
    probe[1] = b'v';
    probe[2..10].copy_from_slice(b"00000000");
    probe[10] = tb[0];
    probe[11] = tb[1];

    let mut buf = [0u8; 256];
    for _attempt in 0..3 {
        let sent_at = Instant::now();
        sock.send_to(&probe, relay_addr)
            .await
            .with_context(|| format!("無法送出測試封包至 {relay_addr}"))?;
        let deadline = sent_at + Duration::from_millis(750);
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if from != relay_addr || n < 2 || buf[0] != b'Q' {
                        continue;
                    }
                    let rtt_ms = sent_at.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    match buf[1] {
                        b'O' | b'P' => {
                            return Ok(RelayProbeResult {
                                resolved_addr: relay_addr,
                                rtt_ms,
                            });
                        }
                        b'E' => {
                            let msg = String::from_utf8_lossy(&buf[2..n]).trim().to_string();
                            bail!("中繼伺服器回應錯誤：{}", if msg.is_empty() { "unknown" } else { &msg });
                        }
                        _ => {}
                    }
                }
                Ok(Err(e)) => bail!("接收中繼回應失敗：{e}"),
                Err(_) => break,
            }
        }
    }
    bail!("中繼伺服器無回應（UDP {relay_addr} 逾時，請確認位址、連接埠與防火牆）")
}

/// Shared adaptive quality controller for Windows and macOS MistStream viewers.
/// Drops to `QUALITY_LOW_BW` quickly on stall (~500 ms) or sustained high RTT (~320 ms),
/// and steps back up cleanly (`LOW_BW -> BALANCED -> HIGH_444`) once the link stabilizes.
pub struct AdaptiveQuality {
    preferred: i32,
    active: i32,
    initial_frames: u64,
    frames: u64,
    last_progress: Instant,
    high_rtt_since: Option<Instant>,
    stable_since: Option<Instant>,
    ignore_until: Instant,
}

impl AdaptiveQuality {
    pub const STALL_TIMEOUT: Duration = Duration::from_millis(500);
    pub const HIGH_RTT_MS: f64 = 320.0;
    pub const HIGH_RTT_HOLD: Duration = Duration::from_millis(300);
    pub const STABLE_FRAME_GAP: Duration = Duration::from_millis(600);
    pub const STEP_UP_STABLE_TIME: Duration = Duration::from_secs(8);
    pub const DISPLAY_CHANGE_GRACE: Duration = Duration::from_millis(1200);

    pub fn new(preferred: i32, frames: u64, now: Instant) -> Self {
        let p = preferred.clamp(QUALITY_HIGH_444, QUALITY_LOW_BW);
        Self {
            preferred: p,
            active: p,
            initial_frames: frames,
            frames,
            last_progress: now,
            high_rtt_since: None,
            stable_since: None,
            ignore_until: now,
        }
    }

    pub fn is_reduced(&self) -> bool {
        self.active > self.preferred
    }

    pub fn active_preset(&self) -> i32 {
        self.active
    }

    pub fn preferred_preset(&self) -> i32 {
        self.preferred
    }

    pub fn display_changing(&mut self, now: Instant) {
        self.ignore_until = now + Self::DISPLAY_CHANGE_GRACE;
        self.stable_since = None;
        self.high_rtt_since = None;
        self.last_progress = self.ignore_until;
    }

    pub fn cycle(&mut self, now: Instant) -> i32 {
        self.preferred = (self.preferred + 1) % (QUALITY_LOW_BW + 1);
        self.active = self.preferred;
        self.display_changing(now);
        self.preferred
    }

    /// Observe quality changes initiated by the host (for example proactive send-backpressure drop).
    pub fn sync_from_host(&mut self, host_preset: i32, now: Instant) {
        let hp = host_preset.clamp(QUALITY_HIGH_444, QUALITY_LOW_BW);
        if hp != self.active {
            self.active = hp;
            self.high_rtt_since = None;
            if hp > self.preferred {
                self.stable_since = None;
                self.last_progress = now;
            }
        }
    }

    pub fn tick(&mut self, now: Instant, frames: u64, rtt_ms: Option<f64>) -> Option<i32> {
        let progressed = self.frames != frames;
        self.frames = frames;
        if frames == self.initial_frames || now < self.ignore_until {
            return None;
        }

        let gap = now.saturating_duration_since(self.last_progress);
        if progressed {
            self.last_progress = now;
        }

        let high_rtt = rtt_ms.is_some_and(|r| r >= Self::HIGH_RTT_MS);
        if high_rtt {
            self.high_rtt_since.get_or_insert(now);
        } else {
            self.high_rtt_since = None;
        }

        if self.active != QUALITY_LOW_BW {
            let stalled = !progressed && gap >= Self::STALL_TIMEOUT;
            let rtt_congested = self
                .high_rtt_since
                .is_some_and(|since| now.saturating_duration_since(since) >= Self::HIGH_RTT_HOLD);
            if stalled || rtt_congested {
                self.active = QUALITY_LOW_BW;
                self.stable_since = None;
                self.high_rtt_since = None;
                self.ignore_until = now + Duration::from_millis(400);
                self.last_progress = self.ignore_until;
                return Some(QUALITY_LOW_BW);
            }
        }

        if self.active > self.preferred {
            let high_rtt_rec = rtt_ms.is_some_and(|r| r >= 240.0);
            if gap >= Self::STABLE_FRAME_GAP || high_rtt_rec {
                self.stable_since = None;
            }
            if progressed && !high_rtt_rec {
                let since = *self.stable_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= Self::STEP_UP_STABLE_TIME {
                    let next = (self.active - 1).max(self.preferred);
                    self.active = next;
                    self.display_changing(now);
                    return Some(next);
                }
            }
        }
        None
    }
}

pub fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

/// QUIC application close codes used by Host to explain session kicks to Viewer.
pub const ERR_NORMAL_CLOSE: u32 = 0;
pub const ERR_SESSION_REPLACED: u32 = 1;
pub const ERR_OTHER_SESSION: u32 = 2;
pub const ERR_LOCAL_TAKEOVER: u32 = 3;
pub const ERR_SERVICE_STOP: u32 = 4;
pub const ERR_AUTH_FAILED: u32 = 5;
pub const ERR_AUTH_TIMEOUT: u32 = 6;

pub fn close_code_label(code: u32) -> &'static str {
    match code {
        ERR_NORMAL_CLOSE => "session closed",
        ERR_SESSION_REPLACED => "replaced by another MistStream viewer",
        ERR_OTHER_SESSION => "another Windows session logged in (RDP / local switch)",
        ERR_LOCAL_TAKEOVER => "local console takeover (Ctrl+Alt+Del at desk)",
        ERR_SERVICE_STOP => "host service stopping",
        ERR_AUTH_FAILED => "authentication denied",
        ERR_AUTH_TIMEOUT => "authentication timed out",
        _ => "disconnected",
    }
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    // Both ends share this config. Keep-alive every 2 s means a healthy idle link
    // still sends ~5 probes inside the 10 s window, so weak networks are not
    // misjudged as dead, while a killed viewer or dropped link is reaped quickly
    // enough that MistVDD / capture / NVENC teardown starts without the old 30 s lag.
    t.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
    t.keep_alive_interval(Some(Duration::from_secs(2)));
    t.initial_rtt(Duration::from_millis(15));
    t.max_concurrent_uni_streams(256u32.into());
    t.max_concurrent_bidi_streams(64u32.into());
    // The default (Cubic) reads every lost packet as congestion: 0.1% loss at 30 ms RTT cut a
    // 120 fps stream to under 50. BBR paces to the measured bandwidth instead.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t.send_window(640 * 1024);
    t.stream_receive_window((2 * 1024 * 1024u32).into());
    Arc::new(t)
}

fn server_config() -> Result<ServerConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["mist".into()])?;
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)?;
    cfg.alpn_protocols = vec![b"mist/1".to_vec()];
    let mut sc = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(cfg)?));
    sc.transport_config(transport());
    Ok(sc)
}

pub fn server_endpoint(addr: SocketAddr) -> Result<Endpoint> {
    Ok(Endpoint::server(server_config()?, addr)?)
}

/// Loopback hop between a relay shim and quinn. Every datagram carries one
/// leading marker byte so it does not look like QUIC: some WFP filters (seen
/// with AdGuard) silently drop raw QUIC on 127.0.0.1, which made every relay
/// handshake time out on affected hosts.
#[derive(Debug)]
struct ShimLoopSocket(tokio::net::UdpSocket);

#[derive(Debug)]
struct ShimLoopPoller(Arc<ShimLoopSocket>);

impl quinn::UdpPoller for ShimLoopPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0 .0.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for ShimLoopSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(ShimLoopPoller(self))
    }

    fn try_send(&self, t: &quinn::udp::Transmit) -> std::io::Result<()> {
        let mut v = Vec::with_capacity(t.contents.len() + 1);
        v.push(SHIM_LOOP_MARK);
        v.extend_from_slice(t.contents);
        self.0.try_send_to(&v, t.destination).map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        loop {
            let mut rb = tokio::io::ReadBuf::new(&mut bufs[0]);
            let addr = match self.0.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(addr)) => addr,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let n = rb.filled().len();
            if n < 2 {
                continue;
            }
            let len = n - 1;
            bufs[0].copy_within(1..n, 0);
            meta[0] = quinn::udp::RecvMeta {
                addr,
                len,
                stride: len,
                ..Default::default()
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

const SHIM_LOOP_MARK: u8 = b'M';

fn shim_loop_endpoint(server: Option<ServerConfig>) -> Result<Endpoint> {
    let s = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    s.set_nonblocking(true)?;
    let s = tokio::net::UdpSocket::from_std(s)?;
    Ok(Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server,
        Arc::new(ShimLoopSocket(s)),
        Arc::new(quinn::TokioRuntime),
    )?)
}

/// Host-side quinn endpoint that only talks to a relay shim over loopback.
pub fn shim_server_endpoint() -> Result<Endpoint> {
    shim_loop_endpoint(Some(server_config()?))
}

/// Viewer-side quinn endpoint that only talks to a relay shim over loopback.
pub fn shim_client_endpoint() -> Result<Endpoint> {
    let mut ep = shim_loop_endpoint(None)?;
    ep.set_default_client_config(client_config()?);
    Ok(ep)
}

#[cfg(windows)]
pub(crate) fn lan_server_endpoint(port: u16) -> Result<Endpoint> {
    let mut config = server_config()?;
    config.migration(false);
    let addr = SocketAddr::from(([0; 8], port));
    let dual_stack = || -> std::io::Result<std::net::UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        socket.set_only_v6(false)?;
        socket.bind(&addr.into())?;
        Ok(socket.into())
    };
    match dual_stack() {
        Ok(socket) => Ok(Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Err(error.into()),
        Err(error) => Endpoint::server(config, SocketAddr::from(([0; 4], port)))
            .with_context(|| format!("dual-stack bind failed: {error}")),
    }
}

#[derive(Debug)]
struct NoVerify;
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn client_endpoint() -> Result<Endpoint> {
    client_endpoint_at(SocketAddr::from(([0; 4], 0)))
}

pub fn client_endpoint_for(peer: SocketAddr) -> Result<Endpoint> {
    if peer.is_ipv6() {
        client_endpoint_at(SocketAddr::from(([0; 8], 0)))
    } else {
        client_endpoint()
    }
}

fn client_endpoint_at(bind: SocketAddr) -> Result<Endpoint> {
    let mut ep = Endpoint::client(bind)?;
    ep.set_default_client_config(client_config()?);
    Ok(ep)
}

fn client_config() -> Result<ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"mist/1".to_vec()];
    let mut cc = ClientConfig::new(Arc::new(QuicClientConfig::try_from(cfg)?));
    cc.transport_config(transport());
    Ok(cc)
}

/// Give the endpoint a bounded window to actually transmit the `CONNECTION_CLOSE`
/// frame queued by `conn.close()` before the viewer exits or reconnects.
///
/// `conn.close()` (and `Endpoint::close()`) only queues the close; if the process
/// exits immediately the packet may never leave the machine, so the host waits for
/// its idle timeout instead of tearing down MistVDD / capture / NVENC right away.
/// `wait_idle` returns once every connection on the endpoint has been drained.
pub async fn drain_endpoint_on_close(endpoint: Option<Endpoint>) {
    if let Some(ep) = endpoint {
        let _ = tokio::time::timeout(Duration::from_millis(1500), ep.wait_idle()).await;
    }
}

/// Bi-stream 1-byte tags so auth, clock-sync, start-video, and on-demand file fetches never collide.
pub const BI_AUTH: u8 = b'A';
pub const BI_CLOCK_SYNC: u8 = b'T';
pub const BI_FILE_FETCH: u8 = b'F';
pub const BI_START_VIDEO: u8 = b'S';
// Keep the original first byte for clients that only read a one-byte ACK.
pub const VIDEO_ACK_ORDERED_POINTER: &[u8] = b"KP";

pub fn ordered_pointer_supported(ack: &[u8]) -> bool {
    ack == VIDEO_ACK_ORDERED_POINTER
}

#[test]
fn legacy_video_ack_keeps_datagram_mouse_position() {
    assert!(!ordered_pointer_supported(b"K"));
    assert!(!ordered_pointer_supported(b""));
    assert!(ordered_pointer_supported(b"KP"));
    assert_eq!(VIDEO_ACK_ORDERED_POINTER[0], b'K');
}

/// Uni-stream 1-byte tags.
/// - `UNI_VIDEO`: single ordered length-prefixed (`[u32 le][frame_pkt]`) H.264 stream (zero reorder / zero IDR storm).
/// - `UNI_FRAME`: legacy one-stream-per-frame format (kept for backward compatibility).
pub const UNI_VIDEO: u8 = b'V';
pub const UNI_FRAME: u8 = b'F';
pub const UNI_INPUT: u8 = b'I';
pub const UNI_CLIP: u8 = b'C';
pub const UNI_CURSOR: u8 = b'M';
pub const UNI_SESSION_META: u8 = b'H';

/// Frame header flags.
pub const FLAG_KEYFRAME: u32 = 1 << 0;
/// Payload carries two H.264 bitstreams packed as `[u32 le main_len][main_bytes][aux_bytes]`
/// implementing Microsoft RDP-style AVC444v2 (exact full-resolution YUV 4:4:4 over two 4:2:0 streams).
pub const FLAG_AVC444: u32 = 1 << 1;

/// Frame header: id, capture time (us), encode-done time (us), flags (u32).
pub const HDR: usize = 8 + 8 + 8 + 4;

pub fn pack_flags(id: u64, t_cap: u64, t_enc: u64, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR + data.len());
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&t_cap.to_le_bytes());
    v.extend_from_slice(&t_enc.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(data);
    v
}

pub fn pack(id: u64, t_cap: u64, t_enc: u64, key: bool, data: &[u8]) -> Vec<u8> {
    pack_flags(id, t_cap, t_enc, if key { FLAG_KEYFRAME } else { 0 }, data)
}

pub fn pack_avc444(
    id: u64,
    t_cap: u64,
    t_enc: u64,
    key: bool,
    main: &[u8],
    aux: &[u8],
) -> Vec<u8> {
    let flags = FLAG_AVC444 | if key { FLAG_KEYFRAME } else { 0 };
    let mut v = Vec::with_capacity(HDR + 4 + main.len() + aux.len());
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&t_cap.to_le_bytes());
    v.extend_from_slice(&t_enc.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&(main.len() as u32).to_le_bytes());
    v.extend_from_slice(main);
    v.extend_from_slice(aux);
    v
}

pub fn unpack_flags(b: &[u8]) -> (u64, u64, u64, u32, &[u8]) {
    let r = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    (
        r(0),
        r(8),
        r(16),
        u32::from_le_bytes(b[24..28].try_into().unwrap()),
        &b[HDR..],
    )
}

pub fn unpack(b: &[u8]) -> (u64, u64, u64, bool, &[u8]) {
    let (id, t_cap, t_enc, flags, data) = unpack_flags(b);
    (id, t_cap, t_enc, (flags & FLAG_KEYFRAME) != 0, data)
}

pub fn unpack_avc444_payload(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 4 {
        return None;
    }
    let main_len = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    if 4 + main_len > data.len() {
        return None;
    }
    Some((&data[4..4 + main_len], &data[4 + main_len..]))
}

/// Input event: kind, time in HOST clock (us), a, b. 17 bytes.
pub const EV: usize = 17;
pub const EV_MOVE: u8 = 1;
pub const EV_BUTTON: u8 = 2;
pub const EV_KEY: u8 = 3;
pub const EV_WHEEL: u8 = 4;
pub const EV_UNICODE: u8 = 5;
pub const EV_RELEASE_ALL: u8 = 6;
pub const EV_REQUEST_KEYFRAME: u8 = 7;
pub const EV_SPECIAL_COMBO: u8 = 8;
pub const EV_RESIZE: u8 = 9;
pub const EV_SWITCH_MONITOR: u8 = 10;
pub const EV_SET_QUALITY: u8 = 11;
pub const EV_SET_RESOLUTION: u8 = 12;

pub const STREAM_RESOLUTIONS: [Option<(u32, u32)>; 5] =
    [None, Some((1280, 720)), Some((1920, 1080)), Some((2560, 1440)), Some((3840, 2160))];

pub fn stream_resolution_bounds(preset: i32) -> Option<(u32, u32)> {
    STREAM_RESOLUTIONS.get(preset as usize).copied().flatten()
}

pub fn pack_set_resolution(t_host_us: u64, preset: i32) -> [u8; EV] {
    pack_ev(EV_SET_RESOLUTION, t_host_us, preset, 0)
}

pub const QUALITY_HIGH_444: i32 = 0;
pub const QUALITY_BALANCED: i32 = 1;
pub const QUALITY_LOW_BW: i32 = 2;

pub const COMBO_LOCK_WORKSTATION: i32 = 1;
pub const COMBO_SHOW_DESKTOP: i32 = 2;
pub const COMBO_TASK_MANAGER: i32 = 3;
pub const COMBO_CTRL_ALT_DEL: i32 = 4;
pub const COMBO_DETACH_RDP: i32 = 5;

pub fn pack_ev(kind: u8, t_host_us: u64, a: i32, b: i32) -> [u8; EV] {
    let mut v = [0u8; EV];
    v[0] = kind;
    v[1..9].copy_from_slice(&t_host_us.to_le_bytes());
    v[9..13].copy_from_slice(&a.to_le_bytes());
    v[13..17].copy_from_slice(&b.to_le_bytes());
    v
}

pub fn unpack_ev(b: &[u8]) -> (u8, u64, i32, i32) {
    (
        b[0],
        u64::from_le_bytes(b[1..9].try_into().unwrap()),
        i32::from_le_bytes(b[9..13].try_into().unwrap()),
        i32::from_le_bytes(b[13..17].try_into().unwrap()),
    )
}

pub fn pack_scan(sc: Scan) -> i32 {
    (sc.code as i32) | if sc.ext { 0x1_0000 } else { 0 }
}

pub fn unpack_scan(a: i32) -> Scan {
    Scan {
        code: (a & 0xFFFF) as u16,
        ext: (a & 0x1_0000) != 0,
    }
}

pub fn pack_key_ev(t_host_us: u64, sc: Scan, down: bool) -> [u8; EV] {
    pack_ev(EV_KEY, t_host_us, pack_scan(sc), if down { 1 } else { 0 })
}

pub fn pack_key_repeat_ev(t_host_us: u64, sc: Scan) -> [u8; EV] {
    pack_ev(EV_KEY, t_host_us, pack_scan(sc), 2)
}

pub fn unpack_key_ev(a: i32, b: i32) -> (Scan, bool) {
    (unpack_scan(a), b != 0)
}

pub fn pack_unicode_evs(t_host_us: u64, text: &str) -> Vec<[u8; EV]> {
    text.chars()
        .map(|ch| pack_ev(EV_UNICODE, t_host_us, ch as u32 as i32, 0))
        .collect()
}

pub fn unpack_unicode_ev(a: i32) -> Option<char> {
    char::from_u32(a as u32)
}

pub fn pack_release_all_ev(t_host_us: u64) -> [u8; EV] {
    pack_ev(EV_RELEASE_ALL, t_host_us, 0, 0)
}

pub fn pack_request_keyframe_ev(t_host_us: u64) -> [u8; EV] {
    pack_ev(EV_REQUEST_KEYFRAME, t_host_us, 0, 0)
}

pub fn pack_special_combo_ev(t_host_us: u64, combo_id: i32) -> [u8; EV] {
    pack_ev(EV_SPECIAL_COMBO, t_host_us, combo_id, 0)
}

/// Pack Shift+Win+S (Windows Snipping Tool) as standard `EV_KEY` packets so it works across all host versions.
pub fn pack_screenshot_combo_evs(t_host_us: u64) -> Vec<[u8; EV]> {
    let lwin = Scan { code: 0x5B, ext: true };
    let lshift = Scan { code: 0x2A, ext: false };
    let key_s = Scan { code: 0x1F, ext: false };
    vec![
        pack_key_ev(t_host_us, lwin, true),
        pack_key_ev(t_host_us, lshift, true),
        pack_key_ev(t_host_us, key_s, true),
        pack_key_ev(t_host_us, key_s, false),
        pack_key_ev(t_host_us, lshift, false),
        pack_key_ev(t_host_us, lwin, false),
    ]
}

pub fn pack_resize_ev(t_host_us: u64, width: u32, height: u32) -> [u8; EV] {
    pack_ev(EV_RESIZE, t_host_us, width as i32, height as i32)
}

pub fn pack_switch_monitor_ev(t_host_us: u64, monitor_idx: i32) -> [u8; EV] {
    pack_ev(EV_SWITCH_MONITOR, t_host_us, monitor_idx, 0)
}

pub fn pack_set_quality_ev(t_host_us: u64, preset: i32) -> [u8; EV] {
    pack_ev(EV_SET_QUALITY, t_host_us, preset.clamp(QUALITY_HIGH_444, QUALITY_LOW_BW), 0)
}

/// Live transport path + v2 relay registration status exposed by shims for UI title bars / telemetry.
#[derive(Clone)]
pub struct ShimStatus {
    inner: Arc<Mutex<ShimStatusInner>>,
    relay_only: bool,
    relay: SocketAddr,
    viewer_tasks: Option<Arc<ViewerShimTasks>>,
}

struct ViewerShimTasks(Vec<tokio::task::AbortHandle>);

impl Drop for ViewerShimTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

#[derive(Default)]
struct ShimStatusInner {
    direct: Option<(SocketAddr, Instant)>,
    last_relay_ack: Option<Instant>,
    ever_acked: bool,
    id_in_use: bool,
    id_in_use_count: u32,
    host_offline: bool,
}

impl ShimStatus {
    fn new(relay_only: bool, relay: SocketAddr) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ShimStatusInner::default())),
            relay_only,
            relay,
            viewer_tasks: None,
        }
    }

    pub fn direct_peer(&self) -> Option<SocketAddr> {
        if self.relay_only {
            return None;
        }
        self.inner
            .lock()
            .unwrap()
            .direct
            .filter(|(_, t)| t.elapsed() < Duration::from_secs(2))
            .map(|(a, _)| a)
    }

    pub fn is_direct(&self) -> bool {
        self.direct_peer().is_some()
    }

    pub fn relay_only(&self) -> bool {
        self.relay_only
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay
    }

    /// True if Host received a `QK` registration ack from relay within the last 10 seconds.
    pub fn is_relay_online(&self) -> bool {
        let g = self.inner.lock().unwrap();
        !g.id_in_use
            && g.last_relay_ack
                .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
    }

    /// True if relay rejected our 6-digit Device ID because another host secret owns it.
    pub fn is_id_in_use(&self) -> bool {
        self.inner.lock().unwrap().id_in_use
    }

    /// True ONLY when this host has NEVER successfully registered the current ID and received
    /// repeated `ID_IN_USE` rejections (>= 3). Prevents transient/spoofed interference from
    /// silently wiping an already-established 6-digit Device ID.
    pub fn should_auto_regenerate_id(&self) -> bool {
        let g = self.inner.lock().unwrap();
        !g.ever_acked && g.id_in_use && g.id_in_use_count >= 3
    }

    /// True if relay told Viewer (`QO`) that the target 6-digit Host is offline.
    pub fn is_host_offline(&self) -> bool {
        self.inner.lock().unwrap().host_offline
    }

    pub fn label(&self) -> String {
        if let Some(peer) = self.direct_peer() {
            format!("直連 P2P ({peer})")
        } else if self.relay_only {
            format!("強制中繼 ({})", self.relay.ip())
        } else {
            format!("中繼 ({})", self.relay.ip())
        }
    }
}

fn detect_lan_candidate(relay: SocketAddr, port: u16, no_punch: bool) -> String {
    if no_punch || std::env::var("MIST_NO_LAN").is_ok() {
        return String::new();
    }
    let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") else {
        return String::new();
    };
    if s.connect(relay).is_err() {
        return String::new();
    }
    match s.local_addr() {
        Ok(a) => format!("{}:{}", a.ip(), port),
        Err(_) => String::new(),
    }
}

const SHIM_RECV_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Candidates usable through `relay`: a non-loopback relay must never hand out
/// loopback, unspecified, or port-0 addresses (the peer would punch itself).
/// Loopback relays are local tests and keep every candidate.
fn filter_relay_candidates(relay: SocketAddr, cands: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if relay.ip().to_canonical().is_loopback() {
        return cands;
    }
    cands
        .into_iter()
        .filter(|a| {
            let ip = a.ip().to_canonical();
            a.port() != 0 && !ip.is_loopback() && !ip.is_unspecified()
        })
        .collect()
}

/// Decide what a shim UDP receive loop does after a receive error. `ConnectionReset`
/// (Windows after an ICMP port-unreachable for an earlier send) is transient: retry at
/// once. Other errors only keep a loop with a stop flag alive, after a short pause so
/// they cannot busy-spin; loops without a stop flag end instead.
async fn shim_recv_error_retry(err: &std::io::Error, can_resume: bool) -> bool {
    if err.kind() == std::io::ErrorKind::ConnectionReset {
        return true;
    }
    if !can_resume {
        return false;
    }
    tokio::time::sleep(SHIM_RECV_ERROR_BACKOFF).await;
    true
}

/// Legacy v1 local shim (single default room; kept 100% compatible with Alpha 1-6).
pub async fn shim(
    relay: SocketAddr,
    role: u8,
    quinn_addr: Option<SocketAddr>,
) -> Result<SocketAddr> {
    let (addr, _) = shim_with_status(relay, role, quinn_addr).await?;
    Ok(addr)
}

pub async fn shim_with_status(
    relay: SocketAddr,
    role: u8,
    quinn_addr: Option<SocketAddr>,
) -> Result<(SocketAddr, ShimStatus)> {
    use tokio::net::UdpSocket;
    struct St {
        quinn: Option<SocketAddr>,
        direct: Option<(SocketAddr, Instant)>,
        cands: Vec<SocketAddr>,
    }
    let no_punch = std::env::var("MIST_NO_PUNCH").is_ok();
    let ext = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let port = ext.local_addr()?.port();
    let lan = detect_lan_candidate(relay, port, no_punch);
    let loc = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let loc_addr = loc.local_addr()?;
    let st = Arc::new(Mutex::new(St {
        quinn: quinn_addr,
        direct: None,
        cands: vec![],
    }));
    let status = ShimStatus::new(no_punch, relay);
    let live = |d: &Option<(SocketAddr, Instant)>| {
        d.filter(|(_, t)| t.elapsed() < Duration::from_secs(2))
            .map(|x| x.0)
    };
    if no_punch {
        eprintln!("[shim] relay-only mode enabled (MIST_NO_PUNCH=1)");
    }
    {
        let (ext, loc, st, status_inner) = (
            ext.clone(),
            loc.clone(),
            st.clone(),
            status.inner.clone(),
        );
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            loop {
                let (n, from) = match ext.recv_from(&mut b).await {
                    Ok(v) => v,
                    Err(e) => {
                        if !shim_recv_error_retry(&e, false).await {
                            break;
                        }
                        continue;
                    }
                };
                if n == 0 {
                    continue;
                }
                let mut fwd = None;
                {
                    let mut s = st.lock().unwrap();
                    match b[0] {
                        b'P' if from == relay && !no_punch => {
                            let t = String::from_utf8_lossy(&b[1..n]).to_string();
                            let new_cands = filter_relay_candidates(
                                relay,
                                t.split(',').filter_map(|x| x.parse().ok()).collect(),
                            );
                            if let Some((cur, _)) = s.direct {
                                if !new_cands.contains(&cur) {
                                    s.direct = None;
                                    status_inner.lock().unwrap().direct = None;
                                }
                            }
                            s.cands = new_cands;
                        }
                        b'K' if from != relay && !no_punch => {
                            let first = s.direct.map(|x| x.0 != from).unwrap_or(true);
                            if first {
                                eprintln!("[shim] direct path up: {from}");
                            }
                            let now = Instant::now();
                            s.direct = Some((from, now));
                            status_inner.lock().unwrap().direct = Some((from, now));
                            if n > 1 && b[1] == 0 {
                                let _ = ext.try_send_to(&[b'K', 1], from);
                            }
                        }
                        b'D' => {
                            if from != relay && !no_punch {
                                let now = Instant::now();
                                s.direct = Some((from, now));
                                status_inner.lock().unwrap().direct = Some((from, now));
                            }
                            fwd = s.quinn;
                        }
                        _ => {}
                    }
                }
                if let (Some(d), true) = (fwd, n > 1) {
                    let _ = loc.send_to(&b[..n], d).await;
                }
            }
        });
    }
    {
        let (ext, loc, st) = (ext.clone(), loc.clone(), st.clone());
        tokio::spawn(async move {
            let mut b = vec![0u8; 2049];
            // b[0] receives the loopback marker and is overwritten with the type byte.
            loop {
                let (n, from) = match loc.recv_from(&mut b).await {
                    Ok(v) => v,
                    Err(e) => {
                        if !shim_recv_error_retry(&e, false).await {
                            break;
                        }
                        continue;
                    }
                };
                let dst = {
                    let mut s = st.lock().unwrap();
                    if quinn_addr.is_none() {
                        s.quinn = Some(from);
                    }
                    let direct = if no_punch { None } else { live(&s.direct) };
                    match direct {
                        Some(a) => {
                            b[0] = b'D';
                            a
                        }
                        None => {
                            b[0] = role;
                            relay
                        }
                    }
                };
                let _ = ext.send_to(&b[..n], dst).await;
            }
        });
    }
    {
        let (ext, st, status_inner) = (ext.clone(), st.clone(), status.inner.clone());
        tokio::spawn(async move {
            let mut tick = 0u64;
            let mut hello = vec![role.to_ascii_lowercase()];
            hello.extend_from_slice(lan.as_bytes());
            let mut was_live = false;
            loop {
                if tick % 5 == 0 {
                    let _ = ext.send_to(&hello, relay).await;
                }
                if !no_punch {
                    let (cands, d) = {
                        let s = st.lock().unwrap();
                        (s.cands.clone(), live(&s.direct))
                    };
                    if was_live && d.is_none() {
                        eprintln!("[shim] direct path lost, falling back to relay");
                        status_inner.lock().unwrap().direct = None;
                    }
                    was_live = d.is_some();
                    match d {
                        Some(a) => {
                            if tick % 5 == 0 {
                                let _ = ext.send_to(&[b'K', 1], a).await;
                            }
                        }
                        None => {
                            for c in cands {
                                let _ = ext.send_to(&[b'K', 0], c).await;
                            }
                        }
                    }
                }
                tick += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
    }
    Ok((loc_addr, status))
}

// =============================================================================
// v2 6-digit multi-room shims (anti-hijack host secret + multi-viewer mux + real peer IP)
// =============================================================================

struct HostViewerSlot {
    tag: u16,
    loc: Arc<tokio::net::UdpSocket>,
    local_port: u16,
    real_ip: Option<IpAddr>,
    cands: Vec<SocketAddr>,
    direct: Option<(SocketAddr, Instant)>,
    last_seen: Instant,
    stop: Arc<AtomicBool>,
}

#[derive(Default)]
struct HostMuxState {
    slots: HashMap<u16, HostViewerSlot>,
    port_to_tag: HashMap<u16, u16>,
}

/// Handle returned by [`shim_host_v2`] so the Host can inspect relay status,
/// resolve the real public IP of any QUIC peer via `conn.remote_address().port()`,
/// and stop the shim cleanly when rotating Device ID or shutting down.
#[derive(Clone)]
pub struct HostShimHandle {
    state: Arc<Mutex<HostMuxState>>,
    status: ShimStatus,
    stop: Arc<AtomicBool>,
}

impl HostShimHandle {
    /// Look up the real IP address of the remote viewer whose QUIC connection arrived from
    /// loopback port `local_port`.
    pub fn lookup_peer_ip(&self, local_port: u16) -> Option<IpAddr> {
        let g = self.state.lock().unwrap();
        let tag = *g.port_to_tag.get(&local_port)?;
        let slot = g.slots.get(&tag)?;
        slot.real_ip.or_else(|| slot.direct.map(|(a, _)| a.ip()))
    }

    pub fn status(&self) -> ShimStatus {
        self.status.clone()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        let mut g = self.state.lock().unwrap();
        for (_, slot) in g.slots.drain() {
            slot.stop.store(true, Ordering::Release);
        }
        g.port_to_tag.clear();
    }
}

async fn get_or_create_host_slot(
    state: &Arc<Mutex<HostMuxState>>,
    ext: &Arc<tokio::net::UdpSocket>,
    relay: SocketAddr,
    device_id: [u8; 8],
    tag: u16,
    no_punch: bool,
    global_stop: &Arc<AtomicBool>,
) -> Option<Arc<tokio::net::UdpSocket>> {
    {
        let mut g = state.lock().unwrap();
        if let Some(slot) = g.slots.get_mut(&tag) {
            slot.last_seen = Instant::now();
            return Some(slot.loc.clone());
        }
    }
    let loc = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?);
    let local_port = loc.local_addr().ok()?.port();
    let slot_stop = Arc::new(AtomicBool::new(false));

    {
        let mut g = state.lock().unwrap();
        if let Some(existing) = g.slots.get_mut(&tag) {
            existing.last_seen = Instant::now();
            return Some(existing.loc.clone());
        }
        g.port_to_tag.insert(local_port, tag);
        g.slots.insert(
            tag,
            HostViewerSlot {
                tag,
                loc: loc.clone(),
                local_port,
                real_ip: None,
                cands: Vec::new(),
                direct: None,
                last_seen: Instant::now(),
                stop: slot_stop.clone(),
            },
        );
    }

    // Spawn per-viewer loopback -> external forwarder (Host QUIC -> Viewer)
    let state_tx = state.clone();
    let ext_tx = ext.clone();
    let loc_tx = loc.clone();
    let g_stop = global_stop.clone();
    tokio::spawn(async move {
        // Reserve 12 bytes header: ['x', 'H', id8(8), tag(2)]
        let mut buf = vec![0u8; 2064];
        loop {
            if g_stop.load(Ordering::Acquire) || slot_stop.load(Ordering::Acquire) {
                break;
            }
            let recv = tokio::time::timeout(
                Duration::from_millis(500),
                // buf[11] receives the loopback marker; n includes it.
                loc_tx.recv_from(&mut buf[11..]),
            )
            .await;
            let (n, _from) = match recv {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    let _ = shim_recv_error_retry(&e, true).await;
                    continue;
                }
                Err(_) => continue,
            };
            let direct = {
                let mut g = state_tx.lock().unwrap();
                if let Some(slot) = g.slots.get_mut(&tag) {
                    slot.last_seen = Instant::now();
                    if no_punch {
                        None
                    } else {
                        slot.direct
                            .filter(|(_, t)| t.elapsed() < Duration::from_secs(2))
                            .map(|(a, _)| a)
                    }
                } else {
                    break;
                }
            };
            if let Some(dst) = direct {
                // Host -> Viewer direct: ['D', quic_payload...]
                buf[11] = b'D';
                let _ = ext_tx.send_to(&buf[11..11 + n], dst).await;
            } else {
                // Host -> Relay -> Viewer: ['x', 'H', id8(8), tag(2 le), quic_payload...]
                buf[0] = b'x';
                buf[1] = b'H';
                buf[2..10].copy_from_slice(&device_id);
                buf[10..12].copy_from_slice(&tag.to_le_bytes());
                let _ = ext_tx.send_to(&buf[..11 + n], relay).await;
            }
        }
    });

    Some(loc)
}

/// v2 Host shim: registers a 6-digit Device ID + 16-byte secret on the relay,
/// muxes up to 16 concurrent viewer tags onto isolated loopback sockets to `quinn_addr`,
/// supports direct UDP hole punching per viewer, and tracks each viewer's real IP.
pub async fn shim_host_v2(
    relay: SocketAddr,
    device_id: [u8; 8],
    host_secret: [u8; 16],
    quinn_addr: SocketAddr,
) -> Result<HostShimHandle> {
    use tokio::net::UdpSocket;
    let no_punch = std::env::var("MIST_NO_PUNCH").is_ok();
    let ext = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let port = ext.local_addr()?.port();
    let lan = detect_lan_candidate(relay, port, no_punch);
    let state = Arc::new(Mutex::new(HostMuxState::default()));
    let status = ShimStatus::new(no_punch, relay);
    let stop = Arc::new(AtomicBool::new(false));

    // Build initial registration packet: 'r' 'h' <id8> <secret16> <lan>
    let mut hello = Vec::with_capacity(26 + lan.len());
    hello.push(b'r');
    hello.push(b'h');
    hello.extend_from_slice(&device_id);
    hello.extend_from_slice(&host_secret);
    hello.extend_from_slice(lan.as_bytes());
    let hello = Arc::new(hello);
    let hb_nonce: Arc<Mutex<Option<[u8; 8]>>> = Arc::new(Mutex::new(None));

    // Send initial registration immediately so host becomes discoverable right away.
    let _ = ext.send_to(&hello, relay).await;

    // External recv loop
    {
        let ext_r = ext.clone();
        let state_r = state.clone();
        let status_inner = status.inner.clone();
        let stop_r = stop.clone();
        let hb_nonce_r = hb_nonce.clone();
        let hello_r = hello.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2064];
            while !stop_r.load(Ordering::Acquire) {
                let recv =
                    tokio::time::timeout(Duration::from_millis(500), ext_r.recv_from(&mut b)).await;
                let (n, from) = match recv {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        let _ = shim_recv_error_retry(&e, true).await;
                        continue;
                    }
                    Err(_) => continue,
                };
                if n == 0 {
                    continue;
                }
                if from == relay {
                    if n >= 2 && b[0] == b'Q' {
                        match b[1] {
                            b'K' => {
                                {
                                    let mut s = status_inner.lock().unwrap();
                                    s.last_relay_ack = Some(Instant::now());
                                    s.ever_acked = true;
                                    s.id_in_use = false;
                                    s.id_in_use_count = 0;
                                }
                                if n >= 10 {
                                    let mut nonce = [0u8; 8];
                                    nonce.copy_from_slice(&b[2..10]);
                                    *hb_nonce_r.lock().unwrap() = Some(nonce);
                                }
                            }
                            b'N' => {
                                // Relay requested fresh nonce (e.g. after relay restart)
                                *hb_nonce_r.lock().unwrap() = None;
                                let _ = ext_r.try_send_to(&hello_r, relay);
                            }
                            b'E' => {
                                let err_txt = String::from_utf8_lossy(&b[2..n]);
                                if err_txt.contains("ID_IN_USE") {
                                    let mut s = status_inner.lock().unwrap();
                                    s.id_in_use = true;
                                    s.id_in_use_count = s.id_in_use_count.saturating_add(1);
                                }
                            }
                            b'P' if n >= 4 => {
                                let tag = u16::from_le_bytes([b[2], b[3]]);
                                if tag == 0 {
                                    continue;
                                }
                                let cand_str = String::from_utf8_lossy(&b[4..n]);
                                let cands = filter_relay_candidates(
                                    relay,
                                    cand_str
                                        .split(',')
                                        .filter_map(|x| x.trim().parse().ok())
                                        .collect(),
                                );
                                let pub_ip = cands.first().map(|a| a.ip());
                                // Ensure slot exists so lookup_peer_ip works even before first QUIC packet.
                                let _ = get_or_create_host_slot(
                                    &state_r,
                                    &ext_r,
                                    relay,
                                    device_id,
                                    tag,
                                    no_punch,
                                    &stop_r,
                                )
                                .await;
                                let mut g = state_r.lock().unwrap();
                                if let Some(slot) = g.slots.get_mut(&tag) {
                                    if let Some(ip) = pub_ip {
                                        slot.real_ip = Some(ip);
                                    }
                                    if !no_punch {
                                        if let Some((cur, _)) = slot.direct {
                                            if !cands.contains(&cur) {
                                                slot.direct = None;
                                            }
                                        }
                                        slot.cands = cands;
                                    }
                                    slot.last_seen = Instant::now();
                                }
                            }
                            b'D' if n > 4 => {
                                let tag = u16::from_le_bytes([b[2], b[3]]);
                                if tag == 0 {
                                    continue;
                                }
                                if let Some(loc) = get_or_create_host_slot(
                                    &state_r,
                                    &ext_r,
                                    relay,
                                    device_id,
                                    tag,
                                    no_punch,
                                    &stop_r,
                                )
                                .await
                                {
                                    let _ = loc.send_to(&b[3..n], quinn_addr).await;
                                }
                            }
                            _ => {}
                        }
                    }
                } else if !no_punch {
                    // Direct P2P packet from a viewer
                    match b[0] {
                        b'K' if n >= 4 => {
                            let ack = b[1];
                            let tag = u16::from_le_bytes([b[2], b[3]]);
                            if tag != 0 {
                                let mut g = state_r.lock().unwrap();
                                // Only an ack (K,1) proves our probes reach this viewer; a bare
                                // K,0 shows one direction only, and switching QUIC replies to an
                                // unproven path silently black-holes the handshake.
                                if ack != 0 {
                                    if let Some(slot) = g.slots.get_mut(&tag) {
                                        let now = Instant::now();
                                        if slot.direct.map(|x| x.0 != from).unwrap_or(true) {
                                            eprintln!("[shim-host] direct path up: tag={tag} {from}");
                                        }
                                        slot.direct = Some((from, now));
                                        slot.last_seen = now;
                                        if slot.real_ip.is_none() {
                                            slot.real_ip = Some(from.ip());
                                        }
                                        status_inner.lock().unwrap().direct = Some((from, now));
                                    }
                                }
                                if ack == 0 {
                                    let _ = ext_r.try_send_to(&[b'K', 1, b[2], b[3]], from);
                                }
                            }
                        }
                        b'D' if n > 3 => {
                            let tag = u16::from_le_bytes([b[1], b[2]]);
                            if tag == 0 {
                                continue;
                            }
                            if let Some(loc) = get_or_create_host_slot(
                                &state_r,
                                &ext_r,
                                relay,
                                device_id,
                                tag,
                                no_punch,
                                &stop_r,
                            )
                            .await
                            {
                                let now = Instant::now();
                                {
                                    let mut g = state_r.lock().unwrap();
                                    if let Some(slot) = g.slots.get_mut(&tag) {
                                        slot.direct = Some((from, now));
                                        slot.last_seen = now;
                                        if slot.real_ip.is_none() {
                                            slot.real_ip = Some(from.ip());
                                        }
                                    }
                                }
                                status_inner.lock().unwrap().direct = Some((from, now));
                                let _ = loc.send_to(&b[2..n], quinn_addr).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    // Heartbeat + hole-punch + stale slot GC loop
    {
        let ext_h = ext.clone();
        let state_h = state.clone();
        let stop_h = stop.clone();
        let hb_nonce_h = hb_nonce.clone();
        let hello_h = hello.clone();
        let lan_h = lan.clone();
        tokio::spawn(async move {
            let mut tick = 0u64;
            while !stop_h.load(Ordering::Acquire) {
                let maybe_nonce = *hb_nonce_h.lock().unwrap();
                if let Some(nonce) = maybe_nonce {
                    // Signed heartbeat every 3s (HOST_TTL is 12s) ? never retransmits plaintext host_secret
                    if tick % 30 == 0 && tick > 0 {
                        let pkt = build_signed_heartbeat(&device_id, &host_secret, &nonce, &lan_h);
                        let _ = ext_h.send_to(&pkt, relay).await;
                    }
                } else {
                    // Initial register / legacy v2 fallback: retry every 1s for first 5s, then every 3s
                    let interval = if tick < 50 { 10 } else { 30 };
                    if tick % interval == 0 && tick > 0 {
                        let _ = ext_h.send_to(&hello_h, relay).await;
                    }
                }

                // Collect punch probes + evict stale viewer slots (> 45s idle)
                let mut probes: Vec<([u8; 4], SocketAddr)> = Vec::new();
                {
                    let mut g = state_h.lock().unwrap();
                    let stale_tags: Vec<(u16, u16)> = g
                        .slots
                        .iter()
                        .filter(|(_, s)| s.last_seen.elapsed() > Duration::from_secs(45))
                        .map(|(&t, s)| (t, s.local_port))
                        .collect();
                    for (t, lp) in stale_tags {
                        if let Some(s) = g.slots.remove(&t) {
                            s.stop.store(true, Ordering::Release);
                        }
                        g.port_to_tag.remove(&lp);
                    }
                    if !no_punch {
                        for slot in g.slots.values() {
                            let tb = slot.tag.to_le_bytes();
                            let live_d = slot
                                .direct
                                .filter(|(_, t)| t.elapsed() < Duration::from_secs(2))
                                .map(|(a, _)| a);
                            match live_d {
                                Some(a) => {
                                    if tick % 5 == 0 {
                                        probes.push(([b'K', 1, tb[0], tb[1]], a));
                                    }
                                }
                                None => {
                                    for &c in &slot.cands {
                                        probes.push(([b'K', 0, tb[0], tb[1]], c));
                                    }
                                }
                            }
                        }
                    }
                }
                for (pkt, dst) in probes {
                    let _ = ext_h.send_to(&pkt, dst).await;
                }

                tick += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
    }

    Ok(HostShimHandle {
        state,
        status,
        stop,
    })
}

/// Helper returning the Relay v2.1/v2.2 `(register_prefix, data_prefix)` for a 6-byte or 8-byte ID.
pub(crate) fn viewer_v2_prefixes(device_id: &[u8]) -> Result<(u8, u8)> {
    match device_id.len() {
        8 => Ok((b'r', b'x')),
        6 => Ok((b'R', b'X')),
        n => anyhow::bail!("invalid viewer device_id length {n} (expected 6 or 8)"),
    }
}

/// v2 Viewer shim: dials an 8-digit Device ID room through the relay.
pub async fn shim_viewer_v2(
    relay: SocketAddr,
    device_id: [u8; 8],
) -> Result<(SocketAddr, ShimStatus)> {
    shim_viewer_v2_any(relay, &device_id).await
}

/// v2.1/v2.2 Viewer shim: dials an 8-digit (`'r'`/`'x'`) or legacy 6-digit (`'R'`/`'X'`)
/// Device ID room through the relay with a unique random `u16` tag and automatic UDP hole-punch upgrade.
pub async fn shim_viewer_v2_any(
    relay: SocketAddr,
    device_id: &[u8],
) -> Result<(SocketAddr, ShimStatus)> {
    use rand::Rng;
    use tokio::net::UdpSocket;

    let (reg_prefix, data_prefix) = viewer_v2_prefixes(device_id)?;
    let device_id_vec = device_id.to_vec();
    let id_len = device_id_vec.len();
    let hdr_len = 2 + id_len + 2; // 10 for 6-digit, 12 for 8-digit

    struct St {
        quinn: Option<SocketAddr>,
        direct: Option<(SocketAddr, Instant)>,
        cands: Vec<SocketAddr>,
    }

    let tag: u16 = rand::rngs::OsRng.gen_range(1..=u16::MAX);
    let tb = tag.to_le_bytes();
    let no_punch = std::env::var("MIST_NO_PUNCH").is_ok();
    let ext = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let port = ext.local_addr()?.port();
    let lan = detect_lan_candidate(relay, port, no_punch);
    let loc = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let loc_addr = loc.local_addr()?;

    let st = Arc::new(Mutex::new(St {
        quinn: None,
        direct: None,
        cands: Vec::new(),
    }));
    let mut status = ShimStatus::new(no_punch, relay);
    let mut tasks = Vec::new();
    let live = |d: &Option<(SocketAddr, Instant)>| {
        d.filter(|(_, t)| t.elapsed() < Duration::from_secs(2))
            .map(|x| x.0)
    };

    // Build hello: ('r'|'R') 'v' <id6|id8> <tag le> <lan>
    let mut hello = Vec::with_capacity(hdr_len + lan.len());
    hello.push(reg_prefix);
    hello.push(b'v');
    hello.extend_from_slice(&device_id_vec);
    hello.extend_from_slice(&tb);
    hello.extend_from_slice(lan.as_bytes());
    let _ = ext.send_to(&hello, relay).await;

    // External recv -> local Quinn
    {
        let (ext, loc, st, status_inner) = (
            ext.clone(),
            loc.clone(),
            st.clone(),
            status.inner.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let mut b = vec![0u8; 2064];
            loop {
                let (n, from) = match ext.recv_from(&mut b).await {
                    Ok(v) => v,
                    Err(e) => {
                        if !shim_recv_error_retry(&e, false).await {
                            break;
                        }
                        continue;
                    }
                };
                if n == 0 {
                    continue;
                }
                let mut fwd = None;
                {
                    let mut s = st.lock().unwrap();
                    if from == relay {
                        if n >= 2 && b[0] == b'Q' {
                            match b[1] {
                                b'O' => {
                                    status_inner.lock().unwrap().host_offline = true;
                                }
                                b'P' if n >= 4 => {
                                    let rtag = u16::from_le_bytes([b[2], b[3]]);
                                    if rtag == tag {
                                        status_inner.lock().unwrap().host_offline = false;
                                        if !no_punch {
                                            let t = String::from_utf8_lossy(&b[4..n]);
                                            let new_cands = filter_relay_candidates(
                                                relay,
                                                t.split(',')
                                                    .filter_map(|x| x.trim().parse().ok())
                                                    .collect(),
                                            );
                                            if let Some((cur, _)) = s.direct {
                                                if !new_cands.contains(&cur) {
                                                    s.direct = None;
                                                    status_inner.lock().unwrap().direct = None;
                                                }
                                            }
                                            s.cands = new_cands;
                                        }
                                    }
                                }
                                _ => {}
                            }
                        } else if b[0] == b'D' {
                            status_inner.lock().unwrap().host_offline = false;
                            fwd = s.quinn;
                        }
                    } else if !no_punch {
                        match b[0] {
                            b'K' if n >= 4 => {
                                let rtag = u16::from_le_bytes([b[2], b[3]]);
                                if rtag == tag {
                                    // Only K,1 proves the host receives our probes (see host shim).
                                    if b[1] != 0 {
                                        let first = s.direct.map(|x| x.0 != from).unwrap_or(true);
                                        if first {
                                            eprintln!("[shim-v2] direct path up: {from}");
                                        }
                                        let now = Instant::now();
                                        s.direct = Some((from, now));
                                        status_inner.lock().unwrap().direct = Some((from, now));
                                    }
                                    if b[1] == 0 {
                                        let _ = ext.try_send_to(&[b'K', 1, tb[0], tb[1]], from);
                                    }
                                }
                            }
                            b'D' => {
                                let now = Instant::now();
                                s.direct = Some((from, now));
                                status_inner.lock().unwrap().direct = Some((from, now));
                                fwd = s.quinn;
                            }
                            _ => {}
                        }
                    }
                }
                if let (Some(d), true) = (fwd, n > 1) {
                    let _ = loc.send_to(&b[..n], d).await;
                }
            }
        }).abort_handle());
    }

    // Local Quinn -> external (direct or relay)
    {
        let (ext, loc, st) = (ext.clone(), loc.clone(), st.clone());
        let dev_id = device_id_vec.clone();
        tasks.push(tokio::spawn(async move {
            // Reserve hdr_len bytes header: ['x'|'X', 'V', id(6|8), tag(2)]
            let mut b = vec![0u8; 2064];
            // b[hdr_len - 1] receives the loopback marker; n includes it.
            loop {
                let (n, from) = match loc.recv_from(&mut b[hdr_len - 1..]).await {
                    Ok(v) => v,
                    Err(e) => {
                        if !shim_recv_error_retry(&e, false).await {
                            break;
                        }
                        continue;
                    }
                };
                let direct = {
                    let mut s = st.lock().unwrap();
                    s.quinn = Some(from);
                    if no_punch { None } else { live(&s.direct) }
                };
                if let Some(a) = direct {
                    // Viewer -> Host direct: ['D', tag_lo, tag_hi, payload...]
                    let d_off = hdr_len - 3;
                    b[d_off] = b'D';
                    b[d_off + 1] = tb[0];
                    b[d_off + 2] = tb[1];
                    let _ = ext.send_to(&b[d_off..hdr_len - 1 + n], a).await;
                } else {
                    // Viewer -> Relay -> Host: ['x'|'X', 'V', id(6|8), tag_lo, tag_hi, payload...]
                    b[0] = data_prefix;
                    b[1] = b'V';
                    b[2..2 + id_len].copy_from_slice(&dev_id);
                    b[2 + id_len] = tb[0];
                    b[2 + id_len + 1] = tb[1];
                    let _ = ext.send_to(&b[..hdr_len - 1 + n], relay).await;
                }
            }
        }).abort_handle());
    }

    // Heartbeat + hole punch loop
    {
        let (ext, st, status_inner) = (ext.clone(), st.clone(), status.inner.clone());
        tasks.push(tokio::spawn(async move {
            let mut tick = 0u64;
            let mut was_live = false;
            loop {
                if tick % 5 == 0 {
                    let _ = ext.send_to(&hello, relay).await;
                }
                if !no_punch {
                    let (cands, d) = {
                        let s = st.lock().unwrap();
                        (s.cands.clone(), live(&s.direct))
                    };
                    if was_live && d.is_none() {
                        eprintln!("[shim-v2] direct path lost, falling back to relay");
                        status_inner.lock().unwrap().direct = None;
                    }
                    was_live = d.is_some();
                    match d {
                        Some(a) => {
                            if tick % 5 == 0 {
                                let _ = ext.send_to(&[b'K', 1, tb[0], tb[1]], a).await;
                            }
                        }
                        None => {
                            for c in cands {
                                let _ = ext.send_to(&[b'K', 0, tb[0], tb[1]], c).await;
                            }
                        }
                    }
                }
                tick += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }).abort_handle());
    }

    status.viewer_tasks = Some(Arc::new(ViewerShimTasks(tasks)));
    Ok((loc_addr, status))
}

/// Build a v2.1 signed host heartbeat packet: `'R' 'a' <id6(6)> <nonce(8)> <hmac16(16)> <lan>`.
/// Computes `HMAC-SHA256(host_secret, "mist-hb:" || id6 || nonce)[..16]` so the host secret is
/// never retransmitted in plaintext during steady-state heartbeats.
pub fn build_signed_heartbeat(
    device_id: &[u8; 8],
    host_secret: &[u8; 16],
    nonce: &[u8; 8],
    lan: &str,
) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, host_secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(b"mist-hb:");
    ctx.update(device_id);
    ctx.update(nonce);
    let tag = ctx.sign();
    let mut out = Vec::with_capacity(34 + lan.len());
    out.push(b'r');
    out.push(b'a');
    out.extend_from_slice(device_id);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag.as_ref()[..16]);
    out.extend_from_slice(lan.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn viewer_v2_prefixes_supports_6_and_8_digits() {
        assert_eq!(super::viewer_v2_prefixes(b"48291763").unwrap(), (b'r', b'x'));
        assert_eq!(super::viewer_v2_prefixes(b"242712").unwrap(), (b'R', b'X'));
        assert!(super::viewer_v2_prefixes(b"12345").is_err());
        assert!(super::viewer_v2_prefixes(b"1234567").is_err());
    }

    use super::*;

    #[tokio::test]
    async fn relay_resolves_ipv4_and_dns_with_default_or_explicit_port() {
        for (input, expected) in [
            ("127.0.0.1", "127.0.0.1:7701"),
            (" localhost ", "127.0.0.1:7701"),
            ("localhost:7788", "127.0.0.1:7788"),
            ("127.0.0.1:7788", "127.0.0.1:7788"),
        ] {
            assert_eq!(resolve_relay(input).await.unwrap().to_string(), expected);
        }
        for input in [
            "", "https://relay.example.com", "name:0", "name:99999", "[::1]:7701", "name:",
        ] {
            assert!(relay_host_and_port(input).is_err(), "{input}");
        }
    }

    #[test]
    fn signed_heartbeat_format_and_hmac() {
        let id = *b"48291763";
        let secret = [0xaa_u8; 16];
        let nonce = [0x11_u8; 8];
        let pkt = build_signed_heartbeat(&id, &secret, &nonce, "192.168.1.10:5000");
        assert_eq!(&pkt[0..2], b"ra");
        assert_eq!(&pkt[2..10], b"48291763");
        assert_eq!(&pkt[10..18], &nonce);
        assert_eq!(&pkt[34..], b"192.168.1.10:5000");
        let pkt2 = build_signed_heartbeat(&id, &secret, &[0x22_u8; 8], "");
        assert_ne!(&pkt[18..34], &pkt2[18..34]);
    }

    #[test]
    fn switch_monitor_and_quality_ev_roundtrip() {
        let pkt_m = pack_switch_monitor_ev(123456, 2);
        let (kind, ts, a, b) = unpack_ev(&pkt_m);
        assert_eq!(kind, EV_SWITCH_MONITOR);
        assert_eq!(ts, 123456);
        assert_eq!(a, 2);
        assert_eq!(b, 0);

        let pkt_q = pack_set_quality_ev(999, QUALITY_LOW_BW);
        let (qk, qts, qa, qb) = unpack_ev(&pkt_q);
        assert_eq!(qk, EV_SET_QUALITY);
        assert_eq!(qts, 999);
        assert_eq!(qa, QUALITY_LOW_BW);
        assert_eq!(qb, 0);

        // Out-of-range quality values must clamp safely
        let (_, _, clamped_hi, _) = unpack_ev(&pack_set_quality_ev(1, 99));
        let (_, _, clamped_lo, _) = unpack_ev(&pack_set_quality_ev(1, -5));
        assert_eq!(clamped_hi, QUALITY_LOW_BW);
        assert_eq!(clamped_lo, QUALITY_HIGH_444);
    }

    #[tokio::test]
    async fn probe_relay_accepts_qo_response() {
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = srv.recv_from(&mut buf).await {
                assert!(n >= 12 && &buf[0..2] == b"rv");
                let _ = srv.send_to(b"QO", from).await;
            }
        });
        let res = probe_relay(&addr.to_string()).await.unwrap();
        assert_eq!(res.resolved_addr, addr);
        let _ = task.await;
    }

    #[test]
    fn adaptive_quality_fast_drop_and_step_up_recovery() {
        let t0 = Instant::now();
        let mut aq = AdaptiveQuality::new(QUALITY_HIGH_444, 0, t0);
        assert_eq!(aq.tick(t0 + Duration::from_millis(50), 1, Some(15.0)), None);
        assert_eq!(
            aq.tick(t0 + Duration::from_millis(560), 1, Some(15.0)),
            Some(QUALITY_LOW_BW)
        );
        assert!(aq.is_reduced());
        let t_rec = t0 + Duration::from_secs(2);
        for i in 0..32u64 {
            assert_eq!(
                aq.tick(t_rec + Duration::from_millis(i * 250), 20 + i, Some(20.0)),
                None
            );
        }
        assert_eq!(
            aq.tick(t_rec + Duration::from_secs(8), 52, Some(20.0)),
            Some(QUALITY_BALANCED)
        );
        assert!(aq.is_reduced());
        let t_rec2 = t_rec + Duration::from_secs(10);
        for i in 0..32u64 {
            assert_eq!(
                aq.tick(t_rec2 + Duration::from_millis(i * 250), 100 + i, Some(20.0)),
                None
            );
        }
        assert_eq!(
            aq.tick(t_rec2 + Duration::from_secs(8), 132, Some(20.0)),
            Some(QUALITY_HIGH_444)
        );
        assert!(!aq.is_reduced());
    }

    #[test]
    fn adaptive_quality_drops_on_sustained_high_rtt() {
        let t0 = Instant::now();
        let mut aq = AdaptiveQuality::new(QUALITY_HIGH_444, 0, t0);
        assert_eq!(aq.tick(t0 + Duration::from_millis(50), 1, Some(20.0)), None);
        assert_eq!(aq.tick(t0 + Duration::from_millis(150), 2, Some(380.0)), None);
        assert_eq!(
            aq.tick(t0 + Duration::from_millis(460), 3, Some(380.0)),
            Some(QUALITY_LOW_BW)
        );
    }

    #[test]
    fn screenshot_combo_packs_win_shift_s_press_and_release() {
        let evs = pack_screenshot_combo_evs(42);
        assert_eq!(evs.len(), 6);
        let decoded: Vec<(u8, u64, Scan, bool)> = evs
            .iter()
            .map(|ev| {
                let (kind, ts, a, b) = unpack_ev(ev);
                let (sc, down) = unpack_key_ev(a, b);
                (kind, ts, sc, down)
            })
            .collect();
        let expected = vec![
            (EV_KEY, 42, Scan { code: 0x5B, ext: true }, true),
            (EV_KEY, 42, Scan { code: 0x2A, ext: false }, true),
            (EV_KEY, 42, Scan { code: 0x1F, ext: false }, true),
            (EV_KEY, 42, Scan { code: 0x1F, ext: false }, false),
            (EV_KEY, 42, Scan { code: 0x2A, ext: false }, false),
            (EV_KEY, 42, Scan { code: 0x5B, ext: true }, false),
        ];
        assert_eq!(decoded, expected);
    }

    #[test]
    fn remote_relay_filters_loopback_unspecified_and_zero_port_candidates() {
        let remote_relay: SocketAddr = "203.0.113.10:7701".parse().unwrap();
        let local_relay: SocketAddr = "127.0.0.1:7701".parse().unwrap();
        let cands: Vec<SocketAddr> = [
            "127.0.0.1:5000",
            "[::1]:5000",
            "[::ffff:127.0.0.1]:5000",
            "0.0.0.0:5000",
            "[::]:5000",
            "192.168.1.5:0",
            "192.168.1.5:5000",
            "198.51.100.7:6000",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let kept: Vec<String> = filter_relay_candidates(remote_relay, cands.clone())
            .iter()
            .map(|a| a.to_string())
            .collect();
        assert_eq!(kept, ["192.168.1.5:5000", "198.51.100.7:6000"]);
        assert_eq!(filter_relay_candidates(local_relay, cands.clone()), cands);
    }

    #[tokio::test]
    async fn host_shim_keeps_delivering_after_closed_loopback_candidate() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let quinn = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let quinn_addr = quinn.local_addr().unwrap();
        let handle = shim_host_v2(relay_addr, *b"12345678", [7u8; 16], quinn_addr)
            .await
            .unwrap();

        let mut b = [0u8; 2048];
        let host_addr = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                let (n, from) = relay.recv_from(&mut b).await.unwrap();
                if n >= 2 && &b[..2] == b"rh" {
                    return from;
                }
            }
        })
        .await
        .expect("host registration");

        // Closed loopback port: every hole-punch probe to it triggers ICMP port-unreachable.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        let tag = 0x0101u16;
        let mut qp = b"QP".to_vec();
        qp.extend_from_slice(&tag.to_le_bytes());
        qp.extend_from_slice(dead_addr.to_string().as_bytes());
        relay.send_to(&qp, host_addr).await.unwrap();
        // Let heartbeat probes hit the dead port so Windows queues ConnectionReset on the shim socket.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let started = Instant::now();
        let mut last_delivered = None;
        let mut late = 0u32;
        let mut q = [0u8; 2048];
        let mut tick = tokio::time::interval(Duration::from_millis(150));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while started.elapsed() < Duration::from_millis(2000) {
            tokio::select! {
                _ = tick.tick() => {
                    let mut qd = b"QD".to_vec();
                    qd.extend_from_slice(&tag.to_le_bytes());
                    qd.extend_from_slice(b"hello");
                    relay.send_to(&qd, host_addr).await.unwrap();
                }
                res = quinn.recv_from(&mut q) => {
                    if res.is_ok() {
                        let at = started.elapsed();
                        last_delivered = Some(at);
                        if at >= Duration::from_millis(1500) {
                            late += 1;
                        }
                    }
                }
            }
        }
        handle.stop();
        assert!(
            last_delivered.is_some_and(|at| at >= Duration::from_millis(1500)),
            "QD delivery stopped after transient receive error: last={last_delivered:?}"
        );
        assert!(late >= 2, "expected QD still arriving after 1.5 s, got {late} packets");
    }
}
