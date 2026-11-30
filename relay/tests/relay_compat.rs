use mist_relay::config::{hash_password, RelayConfig};
use mist_relay::engine::RelayEngine;
use mist_relay::protocol::compute_heartbeat_mac;
use mist_relay::web::{build_router, AppState};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;

async fn recv_timeout(sock: &UdpSocket, ms: u64) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_millis(ms), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let has_custom_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut raw = format!(
        "{} {} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        method,
        path,
        payload.len()
    );
    if !has_custom_host {
        raw.push_str(&format!("Host: {}\r\n", addr));
    }
    for (k, v) in headers {
        raw.push_str(&format!("{}: {}\r\n", k, v));
    }
    if body.is_some() {
        raw.push_str("Content-Type: application/json\r\n");
    }
    raw.push_str("\r\n");
    raw.push_str(payload);
    stream.write_all(raw.as_bytes()).await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let (hdr, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdr.to_string(), b.to_string())
}

#[tokio::test]
async fn end_to_end_udp_v1_v2_and_security() {
    let tmp = std::env::temp_dir().join(format!(
        "mist-relay-it-udp-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    // Pick an ephemeral UDP port by binding then releasing, or start directly on 0 -> engine supports fixed port,
    // so let's bind a temp socket to discover a free port.
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg = RelayConfig::default();
    cfg.udp_bind = "127.0.0.1".into();
    cfg.udp_port = port;
    let engine = RelayEngine::new(&cfg, tmp.clone());
    engine.start(&cfg).await.unwrap();
    let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    // 1. Legacy v1
    let h1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    h1.send_to(b"h127.0.0.1:1111", relay_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    v1.send_to(b"v127.0.0.1:2222", relay_addr).await.unwrap();
    let p1 = recv_timeout(&v1, 1000).await.unwrap();
    assert!(p1.starts_with(b"P127.0.0.1:"));
    v1.send_to(b"Vhello-v1", relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&h1, 1000).await.unwrap(), b"Dhello-v1");

    // 2. v2 offline -> QO
    let v2a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut vhello = b"Rv482917".to_vec();
    vhello.extend_from_slice(&101u16.to_le_bytes());
    v2a.send_to(&vhello, relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&v2a, 1000).await.unwrap(), b"QO");

    // 3. Host register + hijack reject + signed heartbeat
    let h2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hbad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sec_a = [0xAAu8; 16];
    let sec_b = [0xBBu8; 16];
    let mut rh = b"Rh482917".to_vec();
    rh.extend_from_slice(&sec_a);
    rh.extend_from_slice(b"192.168.1.10:5000");
    h2.send_to(&rh, relay_addr).await.unwrap();
    let qk1 = recv_timeout(&h2, 1000).await.unwrap();
    assert_eq!(&qk1[..2], b"QK");
    assert_eq!(qk1.len(), 10);
    let nonce1 = &qk1[2..10];

    let mut rh_bad = b"Rh482917".to_vec();
    rh_bad.extend_from_slice(&sec_b);
    hbad.send_to(&rh_bad, relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&hbad, 1000).await.unwrap(), b"QEID_IN_USE");

    // Signed heartbeat bad MAC -> silent drop
    let mut ra_bad = b"Ra482917".to_vec();
    ra_bad.extend_from_slice(nonce1);
    ra_bad.extend_from_slice(&[0x11u8; 16]);
    hbad.send_to(&ra_bad, relay_addr).await.unwrap();
    assert!(recv_timeout(&hbad, 150).await.is_none());

    // Signed heartbeat valid -> nonce rotates
    let mac1 = compute_heartbeat_mac(&sec_a, "482917", nonce1);
    let mut ra = b"Ra482917".to_vec();
    ra.extend_from_slice(nonce1);
    ra.extend_from_slice(&mac1);
    h2.send_to(&ra, relay_addr).await.unwrap();
    let qk2 = recv_timeout(&h2, 1000).await.unwrap();
    assert_eq!(&qk2[..2], b"QK");
    assert_ne!(&qk2[2..10], nonce1);

    // 4. Viewer join + viewer tag anti-hijack
    v2a.send_to(&vhello, relay_addr).await.unwrap();
    let vp = recv_timeout(&v2a, 1000).await.unwrap();
    assert_eq!(&vp[..2], b"QP");
    let hp = recv_timeout(&h2, 1000).await.unwrap();
    assert_eq!(&hp[..2], b"QP");

    let v_attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    v_attacker.send_to(&vhello, relay_addr).await.unwrap();
    assert!(recv_timeout(&v_attacker, 150).await.is_none());

    // 5. Bidirectional data
    let mut xv = b"XV482917".to_vec();
    xv.extend_from_slice(&101u16.to_le_bytes());
    xv.extend_from_slice(b"fromA");
    v2a.send_to(&xv, relay_addr).await.unwrap();
    let qd = recv_timeout(&h2, 1000).await.unwrap();
    assert_eq!(&qd[..2], b"QD");
    assert_eq!(&qd[4..], b"fromA");

    let mut xh = b"XH482917".to_vec();
    xh.extend_from_slice(&101u16.to_le_bytes());
    xh.extend_from_slice(b"toA");
    h2.send_to(&xh, relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&v2a, 1000).await.unwrap(), b"DtoA");

    // 5b. v2.2 8-digit full E2E flow (rh -> ra -> rv -> xV/xH)
    let h8 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v8 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rv8 = b"rv88421905".to_vec();
    rv8.extend_from_slice(&303u16.to_le_bytes());
    v8.send_to(&rv8, relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&v8, 1000).await.unwrap(), b"QO");

    let mut rh8 = b"rh88421905".to_vec();
    rh8.extend_from_slice(&sec_a);
    rh8.extend_from_slice(b"192.168.1.25:5555");
    h8.send_to(&rh8, relay_addr).await.unwrap();
    let qk8 = recv_timeout(&h8, 1000).await.unwrap();
    assert_eq!(&qk8[..2], b"QK");
    let nonce8 = &qk8[2..10];

    let mac8 = compute_heartbeat_mac(&sec_a, "88421905", nonce8);
    let mut ra8 = b"ra88421905".to_vec();
    ra8.extend_from_slice(nonce8);
    ra8.extend_from_slice(&mac8);
    h8.send_to(&ra8, relay_addr).await.unwrap();
    let qk8_2 = recv_timeout(&h8, 1000).await.unwrap();
    assert_eq!(&qk8_2[..2], b"QK");
    assert_ne!(&qk8_2[2..10], nonce8);

    v8.send_to(&rv8, relay_addr).await.unwrap();
    assert_eq!(&recv_timeout(&v8, 1000).await.unwrap()[..2], b"QP");
    assert_eq!(&recv_timeout(&h8, 1000).await.unwrap()[..2], b"QP");

    let mut xv8 = b"xV88421905".to_vec();
    xv8.extend_from_slice(&303u16.to_le_bytes());
    xv8.extend_from_slice(b"v22-ping");
    v8.send_to(&xv8, relay_addr).await.unwrap();
    let qd8 = recv_timeout(&h8, 1000).await.unwrap();
    assert_eq!(&qd8[..2], b"QD");
    assert_eq!(&qd8[4..], b"v22-ping");

    let mut xh8 = b"xH88421905".to_vec();
    xh8.extend_from_slice(&303u16.to_le_bytes());
    xh8.extend_from_slice(b"v22-pong");
    h8.send_to(&xh8, relay_addr).await.unwrap();
    assert_eq!(recv_timeout(&v8, 1000).await.unwrap(), b"Dv22-pong");

    // 6. Self-test works cleanly (twice) without leaving lingering IDs or consuming quota
    let before_owners = engine.list_owners().len();
    for _ in 0..2 {
        let st = engine.run_self_test().await.unwrap();
        assert!(st.ok, "self-test should pass: {:?}", st);
        assert_eq!(engine.list_owners().len(), before_owners);
    }

    // 7. Per-IP new owner rate limit
    let hspam = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut got_limit = false;
    for i in 0..12 {
        let mut p = format!("Rh{:06}", 700_000 + i).into_bytes();
        p.extend_from_slice(&sec_a);
        hspam.send_to(&p, relay_addr).await.unwrap();
        if let Some(r) = recv_timeout(&hspam, 1000).await {
            if r == b"QERATE_LIMITED" {
                got_limit = true;
                break;
            }
        }
    }
    assert!(got_limit, "expected QERATE_LIMITED after 10 new IDs");

    engine.stop().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn web_api_auth_csrf_and_no_secret_leak() {
    let tmp = std::env::temp_dir().join(format!(
        "mist-relay-it-web-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut cfg = RelayConfig::default();
    cfg.udp_bind = "127.0.0.1".into();
    cfg.udp_port = udp_port;
    cfg.admin_password_hash = hash_password("TopSecret123").unwrap();

    let engine = RelayEngine::new(&cfg, tmp.clone());
    engine.start(&cfg).await.unwrap();

    // Register one host so owners has an entry with a secret
    let h = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rh = b"Rh123456".to_vec();
    rh.extend_from_slice(&[0xABu8; 16]);
    h.send_to(&rh, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port))
        .await
        .unwrap();
    let _ = recv_timeout(&h, 1000).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_addr = listener.local_addr().unwrap();
    let notify = Arc::new(Notify::new());
    let state = AppState::new(
        Arc::clone(&engine),
        cfg.clone(),
        tmp.join("relay-config.json"),
        "127.0.0.1".into(),
        web_addr.port(),
        Arc::clone(&notify),
    );
    let router = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    // 1. Unauthenticated /api/status -> 401 + security headers present
    let (code, hdrs, _) = http_req(web_addr, "GET", "/api/status", &[], None).await;
    assert_eq!(code, 401);
    assert!(hdrs.to_ascii_lowercase().contains("x-content-type-options: nosniff"));
    assert!(hdrs.to_ascii_lowercase().contains("x-frame-options: deny"));
    assert!(hdrs.to_ascii_lowercase().contains("cache-control: no-store"));

    // 1b. DNS rebinding defense: non-loopback Host header (even with matching Origin + X-Mist-Requested) -> 403
    let (code, _, _) = http_req(
        web_addr,
        "GET",
        "/api/status",
        &[("Host", "evil.test")],
        None,
    )
    .await;
    assert_eq!(code, 403);
    let (code, _, _) = http_req(
        web_addr,
        "POST",
        "/api/config",
        &[
            ("Host", "evil.test"),
            ("Origin", "http://evil.test"),
            ("X-Mist-Requested", "1"),
        ],
        Some(r#"{"udp_port":7799}"#),
    )
    .await;
    assert_eq!(code, 403);

    // 2. Missing CSRF header on POST -> 403
    let (code, _, _) = http_req(
        web_addr,
        "POST",
        "/api/auth/login",
        &[],
        Some(r#"{"password":"TopSecret123"}"#),
    )
    .await;
    assert_eq!(code, 403);

    // 3. Cross-origin POST -> 403
    let (code, _, _) = http_req(
        web_addr,
        "POST",
        "/api/auth/login",
        &[("X-Mist-Requested", "1"), ("Origin", "https://evil.example")],
        Some(r#"{"password":"TopSecret123"}"#),
    )
    .await;
    assert_eq!(code, 403);

    // 4. Valid login -> 200 + HttpOnly SameSite=Strict cookie
    let (code, hdrs, _) = http_req(
        web_addr,
        "POST",
        "/api/auth/login",
        &[("X-Mist-Requested", "1")],
        Some(r#"{"password":"TopSecret123"}"#),
    )
    .await;
    assert_eq!(code, 200);
    let cookie_line = hdrs
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("missing set-cookie");
    assert!(cookie_line.contains("HttpOnly"));
    assert!(cookie_line.contains("SameSite=Strict"));
    let cookie_val = cookie_line
        .split_once(':')
        .unwrap()
        .1
        .trim()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 5. Authenticated /api/owners returns ID but NEVER leaks host secret hex
    let (code, _, body) = http_req(
        web_addr,
        "GET",
        "/api/owners",
        &[("Cookie", &cookie_val)],
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert!(body.contains("123456"));
    assert!(!body.to_ascii_lowercase().contains("abababababababab"));
    assert!(!body.contains("secret"));

    // 6. Disabling password while setting web_bind=0.0.0.0 must be rejected (400)
    let (code, _, _) = http_req(
        web_addr,
        "POST",
        "/api/config",
        &[("X-Mist-Requested", "1"), ("Cookie", &cookie_val)],
        Some(r#"{"web_bind":"0.0.0.0","current_password":"TopSecret123","clear_password":true}"#),
    )
    .await;
    assert_eq!(code, 400);

    // 7. Wrong password lockout after 5 failures -> 429
    for i in 0..5 {
        let (code, _, _) = http_req(
            web_addr,
            "POST",
            "/api/auth/login",
            &[("X-Mist-Requested", "1")],
            Some(r#"{"password":"WrongPassword"}"#),
        )
        .await;
        assert_eq!(code, 401, "attempt {}", i);
    }
    let (code, _, _) = http_req(
        web_addr,
        "POST",
        "/api/auth/login",
        &[("X-Mist-Requested", "1")],
        Some(r#"{"password":"TopSecret123"}"#),
    )
    .await;
    assert_eq!(code, 429);

    server.abort();
    engine.stop().await;
    let _ = std::fs::remove_dir_all(&tmp);
}
