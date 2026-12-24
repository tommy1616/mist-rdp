//! Connection protocol auto-detection for the Quick Connect bar.
//!
//! Given a literal IPv4/IPv6 address and one port for each protocol, probe RDP
//! (TCP + X.224 Connection Request / Connection Confirm) and MistStream (QUIC
//! handshake with ALPN `mist/1`) concurrently within a single time budget.
//! Detection never authenticates: the RDP probe stops after Connection Confirm
//! and the MistStream probe closes the QUIC connection without opening any
//! stream or sending any `BI_AUTH` data.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use quinn::Endpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DETECT_TIMEOUT: Duration = Duration::from_millis(1000);
pub const MIST_ALPN: &[u8] = b"mist/1";

/// TPKT + X.224 Connection Request (rdpNegReq: SSL | HYBRID) sent by mstsc.
/// No cookie, routing token, user name, password or domain is included.
const RDP_CONNECTION_REQUEST: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, // TPKT v3, length 19
    0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR, src-ref 0
    0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ, length 8
    0x03, 0x00, 0x00, 0x00, // requested protocols: SSL | HYBRID
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DetectResult {
    pub rdp: bool,
    pub mist_stream: bool,
}

/// Probe RDP and MistStream on `host` using the supplied ports.
/// Total probing time is bounded by `DETECT_TIMEOUT` (plus a short bounded
/// wait for the close datagram after a successful MistStream handshake).
pub async fn detect_protocols(
    host: &str,
    rdp_port: u16,
    mist_port: u16,
) -> Result<DetectResult, String> {
    detect_protocols_with_timeout(host, rdp_port, mist_port, DETECT_TIMEOUT).await
}

pub async fn detect_protocols_with_timeout(
    host: &str,
    rdp_port: u16,
    mist_port: u16,
    timeout: Duration,
) -> Result<DetectResult, String> {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ip: IpAddr = host
        .parse()
        .map_err(|_| format!("protocol detection requires a literal IP address, got '{host}'"))?;
    if rdp_port == 0 || mist_port == 0 {
        return Err("protocol detection ports must be between 1 and 65535".into());
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let rdp_future = async {
        tokio::time::timeout_at(deadline, probe_rdp(SocketAddr::new(ip, rdp_port)))
            .await
            .unwrap_or(false)
    };
    let mist_future = async {
        tokio::time::timeout_at(
            deadline,
            probe_mist_handshake(SocketAddr::new(ip, mist_port)),
        )
        .await
        .ok()
        .flatten()
    };
    let (rdp, mist) = tokio::join!(rdp_future, mist_future);

    let mist_ok = mist.is_some();
    if let Some((conn, endpoint)) = mist {
        // Application close code 0; no stream was ever opened on this connection.
        conn.close(0u32.into(), b"detect");
        let _ = tokio::time::timeout(Duration::from_millis(120), endpoint.wait_idle()).await;
    }

    Ok(DetectResult {
        rdp,
        mist_stream: mist_ok,
    })
}

async fn probe_rdp(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return false;
    };
    if stream.write_all(&RDP_CONNECTION_REQUEST).await.is_err() {
        return false;
    }

    // TPKT header: version 3, reserved 0, big-endian total length.
    let mut tpkt = [0u8; 4];
    if stream.read_exact(&mut tpkt).await.is_err() {
        return false;
    }
    if tpkt[0] != 3 || tpkt[1] != 0 {
        return false;
    }
    let length = u16::from_be_bytes([tpkt[2], tpkt[3]]) as usize;
    if !(11..=4096).contains(&length) {
        return false;
    }

    // X.224 Connection Confirm: LI, CC (0xD0), DST-REF, SRC-REF, CLASS,
    // optionally followed by an RDP Negotiation Response (inside LI).
    let mut body = vec![0u8; length - 4];
    if stream.read_exact(&mut body).await.is_err() {
        return false;
    }
    body[0] >= 6
        && (body[0] as usize + 1) <= body.len()
        && body[1] == 0xd0
        && body[2] == 0
        && body[3] == 0
}

async fn probe_mist_handshake(addr: SocketAddr) -> Option<(quinn::Connection, Endpoint)> {
    let endpoint = crate::net::client_endpoint_for(addr).ok()?;
    let connecting = endpoint.connect(addr, "mist").ok()?;
    let conn = connecting.await.ok()?;
    let alpn_ok = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .is_some_and(|protocol| protocol.as_slice() == MIST_ALPN);
    if alpn_ok {
        Some((conn, endpoint))
    } else {
        conn.close(0u32.into(), b"detect");
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    fn rdp_connection_confirm() -> Vec<u8> {
        // TPKT (19) + X.224 CC (LI 14, D0, dst-ref 0, src-ref 0x1234, class 0)
        // + RDP Negotiation Response selecting HYBRID (0x02).
        vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08,
            0x00, 0x02, 0x00, 0x00, 0x00,
        ]
    }

    async fn spawn_fake_rdp(
        response: Option<Vec<u8>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 19];
            sock.read_exact(&mut req).await.unwrap();
            if let Some(bytes) = response {
                let _ = sock.write_all(&bytes).await;
            } else {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            req.to_vec()
        });
        (addr, handle)
    }

    /// Spawns a real MistStream QUIC endpoint (same server config/ALPN as a v0.8.0 host)
    /// and reports whether the client closed without opening an auth/video stream.
    async fn spawn_fake_mist_server() -> (SocketAddr, tokio::task::JoinHandle<bool>) {
        let endpoint = crate::net::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let Some(incoming) = endpoint.accept().await else {
                return false;
            };
            let Ok(conn) = incoming.await else {
                return false;
            };
            // A real viewer opens a bidirectional stream and sends BI_AUTH immediately.
            // Any stream opened by the probe would make this `Ok(Ok(_))`.
            let opened_stream =
                tokio::time::timeout(Duration::from_millis(250), conn.accept_bi()).await;
            !matches!(opened_stream, Ok(Ok(_)))
        });
        (addr, handle)
    }

    fn unused_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn unused_udp_port() -> u16 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn detects_both_protocols_concurrently() {
        let (rdp_addr, rdp_task) = spawn_fake_rdp(Some(rdp_connection_confirm())).await;
        let (mist_addr, mist_task) = spawn_fake_mist_server().await;

        let result = detect_protocols("127.0.0.1", rdp_addr.port(), mist_addr.port())
            .await
            .unwrap();
        assert_eq!(
            result,
            DetectResult {
                rdp: true,
                mist_stream: true
            }
        );
        assert_eq!(rdp_task.await.unwrap(), RDP_CONNECTION_REQUEST);
        assert!(
            mist_task.await.unwrap(),
            "MistStream probe must not send any auth stream"
        );
    }

    #[tokio::test]
    async fn detects_rdp_only_within_budget() {
        let (rdp_addr, rdp_task) = spawn_fake_rdp(Some(rdp_connection_confirm())).await;
        let mist_port = unused_udp_port();
        let start = Instant::now();
        let result = detect_protocols("127.0.0.1", rdp_addr.port(), mist_port)
            .await
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            result,
            DetectResult {
                rdp: true,
                mist_stream: false
            }
        );
        assert_eq!(rdp_task.await.unwrap(), RDP_CONNECTION_REQUEST);
        assert!(
            elapsed <= DETECT_TIMEOUT + Duration::from_millis(250),
            "took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn detects_mist_only_and_closes_without_auth_data() {
        let (mist_addr, mist_task) = spawn_fake_mist_server().await;
        let rdp_port = unused_tcp_port();
        let start = Instant::now();
        let result = detect_protocols("127.0.0.1", rdp_port, mist_addr.port())
            .await
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            result,
            DetectResult {
                rdp: false,
                mist_stream: true
            }
        );
        assert!(
            mist_task.await.unwrap(),
            "MistStream probe must not send any auth stream"
        );
        assert!(
            elapsed <= DETECT_TIMEOUT + Duration::from_millis(250),
            "took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn detects_neither_within_budget() {
        let rdp_port = unused_tcp_port();
        let mist_port = unused_udp_port();
        let start = Instant::now();
        let result = detect_protocols("127.0.0.1", rdp_port, mist_port)
            .await
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            result,
            DetectResult {
                rdp: false,
                mist_stream: false
            }
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "must wait for both probes: {elapsed:?}"
        );
        assert!(
            elapsed <= DETECT_TIMEOUT + Duration::from_millis(250),
            "took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn honors_custom_timeout_budget() {
        let rdp_port = unused_tcp_port();
        let mist_port = unused_udp_port();
        let start = Instant::now();
        let result = detect_protocols_with_timeout(
            "127.0.0.1",
            rdp_port,
            mist_port,
            Duration::from_millis(250),
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();
        assert!(!result.rdp && !result.mist_stream);
        assert!(
            elapsed >= Duration::from_millis(220),
            "returned too early: {elapsed:?}"
        );
        assert!(
            elapsed <= Duration::from_millis(500),
            "exceeded budget: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn tcp_listener_that_is_not_rdp_is_rejected() {
        // Case 1: plain HTTP-like garbage instead of TPKT/X.224.
        let (garbage_addr, _garbage_task) =
            spawn_fake_rdp(Some(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())).await;
        let result = detect_protocols_with_timeout(
            "127.0.0.1",
            garbage_addr.port(),
            unused_udp_port(),
            Duration::from_millis(400),
        )
        .await
        .unwrap();
        assert!(!result.rdp);

        // Case 2: accepts TCP and stays silent until the deadline.
        let (silent_addr, silent_task) = spawn_fake_rdp(None).await;
        let start = Instant::now();
        let result = detect_protocols_with_timeout(
            "127.0.0.1",
            silent_addr.port(),
            unused_udp_port(),
            Duration::from_millis(250),
        )
        .await
        .unwrap();
        assert!(!result.rdp);
        assert!(
            start.elapsed() <= Duration::from_millis(500),
            "took {:?}",
            start.elapsed()
        );
        silent_task.abort();
    }

    #[tokio::test]
    async fn rejects_invalid_input() {
        assert!(detect_protocols("example.com", 3389, 7700).await.is_err());
        assert!(detect_protocols("127.0.0.1", 0, 7700).await.is_err());
        assert!(detect_protocols("127.0.0.1", 3389, 0).await.is_err());
    }

    #[tokio::test]
    async fn mist_probe_closes_with_application_code_zero() {
        // The host's authenticate_incoming_v2 waits for accept_bi() on a spawned task;
        // a normal application close (code 0) makes accept_bi() return an error and the
        // task exits without touching consent, passwords or the active viewer.
        let endpoint = crate::net::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<Option<quinn::ConnectionError>>();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            // No stream is expected; wait until the probe's close arrives.
            let _ = conn.accept_bi().await;
            conn.closed().await;
            let _ = tx.send(conn.close_reason());
            endpoint.wait_idle().await;
        });
        let result = detect_protocols("127.0.0.1", unused_tcp_port(), addr.port())
            .await
            .unwrap();
        assert!(result.mist_stream);
        let reason = rx.await.unwrap();
        match reason {
            Some(quinn::ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code.into_inner(), 0);
            }
            other => panic!("expected normal application close, got {other:?}"),
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
    }
}
