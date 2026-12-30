//! End-to-end automation API tests against a loopback-only fake MistStream host
//! (QUIC + BI_AUTH + pre-encoded tiny H.264 frames). Never touches any real device,
//! relay, installed MistStream service or the local desktop.

use super::*;
use mist_stream::host_config::{
    read_auth_msg, spawn_auth_msg_reader, write_auth_msg, AuthClientMsg, AuthEvent, AuthRequest,
    SessionMeta,
};
use mist_stream::net::*;
use openh264::encoder::Encoder;
use openh264::formats::YUVBuffer;
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq)]
enum HostEvent {
    AuthRequest {
        interactive: bool,
        has_password: bool,
    },
    /// Reconnect-host only: records whether the request carried a reconnect token.
    TokenAuth {
        interactive: bool,
        has_token: bool,
        has_password: bool,
    },
    ConsentPending,
    Approved {
        view_only: bool,
    },
    Denied(&'static str),
    ConsentCancelled,
    /// Reconnect-host only: an invalid reconnect token was answered with a Challenge first.
    TokenChallenge,
    /// Reconnect-host only: the client cancelled right after the token-rejected Challenge.
    ChallengeCancelled,
    Input {
        kind: u8,
        a: i32,
        b: i32,
    },
    ConnectionClosed,
}

enum HostCtl {
    Approve {
        view_only: bool,
    },
    Deny,
    SendFrame(u8, u8, u8),
    Close,
    /// Close the connection with a non-fatal application code (simulates an unexpected drop).
    AbruptClose(u32),
}

struct FakeHost {
    addr: std::net::SocketAddr,
    ctl: mpsc::UnboundedSender<HostCtl>,
    events: mpsc::UnboundedReceiver<HostEvent>,
    _task: tokio::task::JoinHandle<()>,
}

impl FakeHost {
    async fn start(expected_password: &'static str, consent_timeout_secs: u32) -> Self {
        Self::start_with_denial(expected_password, consent_timeout_secs, None).await
    }

    async fn start_with_denial(
        expected_password: &'static str,
        consent_timeout_secs: u32,
        rate_limit_secs: Option<u64>,
    ) -> Self {
        let ep = mist_stream::net::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = ep.local_addr().unwrap();
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            host_task(ep, expected_password, consent_timeout_secs, rate_limit_secs, ctl_rx, ev_tx)
                .await;
        });
        Self {
            addr,
            ctl: ctl_tx,
            events: ev_rx,
            _task: task,
        }
    }

    async fn next_event(&mut self, timeout_ms: u64) -> Option<HostEvent> {
        tokio::time::timeout(Duration::from_millis(timeout_ms), self.events.recv())
            .await
            .ok()
            .flatten()
    }

    async fn collect_input(&mut self, count: usize, timeout_ms: u64) -> Vec<(u8, i32, i32)> {
        let mut out = Vec::with_capacity(count);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while out.len() < count {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match self.next_event(rem.as_millis() as u64).await {
                Some(HostEvent::Input { kind, a, b }) => out.push((kind, a, b)),
                Some(_) => {}
                None => break,
            }
        }
        out
    }
}

async fn host_task(
    ep: quinn::Endpoint,
    expected_password: &'static str,
    consent_timeout_secs: u32,
    rate_limit_secs: Option<u64>,
    mut ctl_rx: mpsc::UnboundedReceiver<HostCtl>,
    ev_tx: mpsc::UnboundedSender<HostEvent>,
) {
    let Ok(Some(incoming)) = tokio::time::timeout(Duration::from_secs(10), ep.accept()).await
    else {
        return;
    };
    let Ok(conn) = incoming.await else {
        return;
    };
    let Ok(Ok((mut send, mut recv))) =
        tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await
    else {
        return;
    };
    let mut tag = [0u8; 1];
    if recv.read_exact(&mut tag).await.is_err() || tag[0] != BI_AUTH {
        return;
    }
    let req: AuthRequest = match read_auth_msg(&mut recv).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let has_password = req
        .password
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty());
    let _ = ev_tx.send(HostEvent::AuthRequest {
        interactive: req.interactive,
        has_password,
    });

    if has_password {
        let password = req.password.as_deref().unwrap_or("");
        if rate_limit_secs.is_none() && password == expected_password {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Approved {
                    view_only: false,
                    host_name: "FakeHost".into(),
                    reconnect_token: Some("tok-1".into()),
                },
            )
            .await;
            let _ = send.finish();
            let _ = ev_tx.send(HostEvent::Approved { view_only: false });
            serve_session(conn, false, ctl_rx, ev_tx).await;
        } else {
            let (code, message) = match rate_limit_secs {
                Some(secs) => ("rate_limited", format!("請於 {secs} 秒後再試")),
                None => ("wrong_password", "家門密碼錯誤".to_string()),
            };
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: code.into(),
                    message,
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(80)).await;
            conn.close(ERR_AUTH_FAILED.into(), b"denied");
            let _ = ev_tx.send(HostEvent::Denied(if rate_limit_secs.is_some() {
                "rate_limited"
            } else {
                "wrong_password"
            }));
        }
        return;
    }

    // Consent flow: Challenge + PendingConsent, then wait for the tester's decision, a
    // client Cancel, a closed stream / connection, or the consent timeout.
    let _ = write_auth_msg(
        &mut send,
        &AuthEvent::Challenge {
            can_password: true,
            can_consent: true,
            host_locked: false,
            timeout_secs: consent_timeout_secs,
            host_name: "FakeHost".into(),
        },
    )
    .await;
    let _ = write_auth_msg(
        &mut send,
        &AuthEvent::PendingConsent {
            timeout_secs: consent_timeout_secs,
        },
    )
    .await;
    let _ = ev_tx.send(HostEvent::ConsentPending);
    let (mut msg_rx, _guard) = spawn_auth_msg_reader::<AuthClientMsg>(recv);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(consent_timeout_secs));
    enum Decision {
        Approve(bool),
        Deny,
        Timeout,
        Cancelled,
    }
    let decision = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break Decision::Timeout,
            ctl = ctl_rx.recv() => match ctl {
                Some(HostCtl::Approve { view_only }) => break Decision::Approve(view_only),
                Some(HostCtl::Deny) => break Decision::Deny,
                Some(_) => continue,
                None => break Decision::Cancelled,
            },
            msg = msg_rx.recv() => match msg {
                Some(Ok(AuthClientMsg::SubmitPassword { .. })) => continue,
                _ => break Decision::Cancelled,
            },
            _ = conn.closed() => break Decision::Cancelled,
        }
    };
    match decision {
        Decision::Approve(view_only) => {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Approved {
                    view_only,
                    host_name: "FakeHost".into(),
                    reconnect_token: None,
                },
            )
            .await;
            let _ = send.finish();
            let _ = ev_tx.send(HostEvent::Approved { view_only });
            serve_session(conn, view_only, ctl_rx, ev_tx).await;
        }
        Decision::Deny => {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: "user_denied".into(),
                    message: "對方已拒絕您的連線請求".into(),
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(80)).await;
            conn.close(ERR_AUTH_FAILED.into(), b"denied");
            let _ = ev_tx.send(HostEvent::Denied("user_denied"));
        }
        Decision::Timeout => {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: "consent_timeout".into(),
                    message: "等待對方同意逾時".into(),
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(80)).await;
            conn.close(ERR_AUTH_TIMEOUT.into(), b"timeout");
            let _ = ev_tx.send(HostEvent::Denied("consent_timeout"));
        }
        Decision::Cancelled => {
            let _ = ev_tx.send(HostEvent::ConsentCancelled);
            conn.close(ERR_NORMAL_CLOSE.into(), b"auth_cancelled");
        }
    }
}

async fn send_video_frame(
    vs: &mut quinn::SendStream,
    enc: &mut Encoder,
    id: &mut u64,
    color: (u8, u8, u8),
) {
    let (w, h) = (64usize, 64usize);
    let (y, u, v) = color;
    let mut yuv = Vec::with_capacity(3 * w * h / 2);
    yuv.extend(std::iter::repeat(y).take(w * h));
    yuv.extend(std::iter::repeat(u).take(w * h / 4));
    yuv.extend(std::iter::repeat(v).take(w * h / 4));
    let src = YUVBuffer::from_vec(yuv, w, h);
    enc.force_intra_frame();
    let annexb = {
        let Ok(bs) = enc.encode(&src) else { return };
        let mut out = Vec::new();
        bs.write_vec(&mut out);
        out
    };
    let pkt = pack_flags(*id, 0, 0, FLAG_KEYFRAME, &annexb);
    *id += 1;
    let _ = vs.write_all(&(pkt.len() as u32).to_le_bytes()).await;
    let _ = vs.write_all(&pkt).await;
}

async fn serve_session(
    conn: quinn::Connection,
    view_only: bool,
    mut ctl_rx: mpsc::UnboundedReceiver<HostCtl>,
    ev_tx: mpsc::UnboundedSender<HostEvent>,
) {
    let video_ready = Arc::new(tokio::sync::Notify::new());
    let bi_task = {
        let c = conn.clone();
        let vr = video_ready.clone();
        tokio::spawn(async move {
            while let Ok((mut s, mut r)) = c.accept_bi().await {
                let mut tag = [0u8; 1];
                if r.read_exact(&mut tag).await.is_err() {
                    continue;
                }
                if tag[0] == BI_START_VIDEO {
                    let _ = s.write_all(VIDEO_ACK_ORDERED_POINTER).await;
                    let _ = s.finish();
                    vr.notify_waiters();
                }
            }
        })
    };
    // Session metadata stream (view_only flag).
    if let Ok(mut ms) = conn.open_uni().await {
        let _ = ms.write_all(&[UNI_SESSION_META]).await;
        let mut meta = SessionMeta::default();
        meta.view_only = view_only;
        let _ = write_auth_msg(&mut ms, &meta).await;
        let _ = ms.finish();
    }
    // Input stream reader.
    let input_task = {
        let c = conn.clone();
        let ev = ev_tx.clone();
        tokio::spawn(async move {
            while let Ok(mut s) = c.accept_uni().await {
                let mut tag = [0u8; 1];
                if s.read_exact(&mut tag).await.is_err() {
                    continue;
                }
                if tag[0] != UNI_INPUT {
                    continue;
                }
                let mut b = [0u8; EV];
                while s.read_exact(&mut b).await.is_ok() {
                    let (kind, _t, a, bv) = unpack_ev(&b);
                    let _ = ev.send(HostEvent::Input { kind, a, b: bv });
                }
            }
        })
    };
    // Datagram reader: pure pointer moves (and the move before a wheel) use unreliable QUIC datagrams.
    let dg_task = {
        let c = conn.clone();
        let ev = ev_tx.clone();
        tokio::spawn(async move {
            while let Ok(d) = c.read_datagram().await {
                if d.len() >= EV {
                    let (kind, _t, a, bv) = unpack_ev(&d);
                    let _ = ev.send(HostEvent::Input { kind, a, b: bv });
                }
            }
        })
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), video_ready.notified()).await;
    let mut enc = Encoder::new().unwrap();
    let mut frame_id = 1u64;
    if let Ok(mut vs) = conn.open_uni().await {
        let _ = vs.write_all(&[UNI_VIDEO]).await;
        // First frame: Y=88 U=102 V=199 -> RGB ≈ (200, 60, 40) under BT.709 full-range.
        send_video_frame(&mut vs, &mut enc, &mut frame_id, (88, 102, 199)).await;
        loop {
            tokio::select! {
                ctl = ctl_rx.recv() => match ctl {
                    Some(HostCtl::SendFrame(y, u, v)) => {
                        send_video_frame(&mut vs, &mut enc, &mut frame_id, (y, u, v)).await;
                    }
                    Some(HostCtl::Close) | None => {
                        let _ = conn.close(ERR_NORMAL_CLOSE.into(), b"host_close");
                        let _ = ev_tx.send(HostEvent::ConnectionClosed);
                        break;
                    }
                    Some(HostCtl::AbruptClose(code)) => {
                        conn.close(quinn::VarInt::from_u32(code), b"simulated_drop");
                        let _ = ev_tx.send(HostEvent::ConnectionClosed);
                        break;
                    }
                    _ => {}
                },
                _ = conn.closed() => {
                    let _ = ev_tx.send(HostEvent::ConnectionClosed);
                    break;
                }
            }
        }
    }
    bi_task.abort();
    input_task.abort();
    dg_task.abort();
}

async fn api_call_owned(
    port: u16,
    token: String,
    method: &'static str,
    path: String,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    api_call(port, token, method, &path, body).await
}

async fn api_call(
    port: u16,
    token: String,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let payload = body.map(|b| serde_json::to_vec(&b).unwrap()).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(&payload).await.unwrap();
    }
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let status = std::str::from_utf8(&resp[..pos])
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let val = serde_json::from_slice(&resp[pos..]).unwrap_or(serde_json::Value::Null);
    (status, val)
}

fn new_api(rt: &tokio::runtime::Runtime) -> (AutomationManager, AutomationRuntimeInfo, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("mistrdp-ms-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let hub = rt.block_on(crate::ws_stream::StreamHub::start()).unwrap();
    let rdp = RdpManager::new(hub, rt.handle().clone());
    let mut mgr = AutomationManager::load_with_autostart(
        dir.clone(),
        rdp,
        rt.handle().clone(),
        "headless",
        false,
    );
    let info = mgr.start_server(0).unwrap();
    (mgr, info, dir)
}

fn decode_png(bytes: &[u8]) -> (u32, u32, Vec<u8>) {
    let decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    let mut reader = decoder.read_info().unwrap();
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).unwrap();
    (info.width, info.height, buf[..info.buffer_size()].to_vec())
}

fn pixel(rgba: &[u8], w: u32, x: u32, y: u32) -> (u8, u8, u8) {
    let o = ((y * w + x) * 4) as usize;
    (rgba[o], rgba[o + 1], rgba[o + 2])
}

fn assert_near(actual: (u8, u8, u8), expected: (i32, i32, i32), tol: i32, what: &str) {
    let d = |a: u8, b: i32| (i32::from(a) - b).abs();
    assert!(
        d(actual.0, expected.0) <= tol && d(actual.1, expected.1) <= tol && d(actual.2, expected.2) <= tol,
        "{what}: expected ≈{expected:?}, got {actual:?}"
    );
}

async fn wait_state(port: u16, token: String, sid: &str, want: &str, timeout_ms: u64) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let (status, v) = api_call(port, token.clone(), "GET", &format!("/v1/sessions/{sid}"), None).await;
        if status == 200 && v["state"] == want {
            return v;
        }
        if Instant::now() >= deadline {
            panic!("state {want} not reached; last HTTP {status} body {v}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn ms_password_success_screenshot_pixels_frame_seq_and_waiters() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let mut host = FakeHost::start("secret123", 5).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "password": "secret123"
            })),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        assert_eq!(body["state"], "connected");
        assert_eq!(body["protocol"], "ms");
        assert_eq!(body["view_only"], false);
        let sid = body["session_id"].as_str().unwrap().to_string();
        assert_eq!(host.next_event(2000).await, Some(HostEvent::AuthRequest { interactive: false, has_password: true }));
        assert_eq!(host.next_event(2000).await, Some(HostEvent::Approved { view_only: false }));

        // Screenshot decodes lossless PNG from the compressed stream.
        let (status, shot) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/screenshot"),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(status, 200, "body={shot}");
        assert_eq!(shot["full_width"], 64);
        assert_eq!(shot["full_height"], 64);
        let seq1 = shot["frame_seq"].as_u64().unwrap();
        assert!(seq1 >= 1);
        let png_bytes = base64::engine::general_purpose::STANDARD
            .decode(shot["png_base64"].as_str().unwrap())
            .unwrap();
        let (w, h, rgba) = decode_png(&png_bytes);
        assert_eq!((w, h), (64, 64));
        let p = pixel(&rgba, w, 10, 10);
        assert_near(p, (200, 60, 40), 12, "first frame pixel");

        // Region crop uses remote pixel coordinates.
        let (status, crop) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/screenshot"),
            Some(serde_json::json!({"region": {"x": 4, "y": 8, "width": 10, "height": 6}})),
        )
        .await;
        assert_eq!(status, 200, "body={crop}");
        assert_eq!(crop["width"], 10);
        assert_eq!(crop["height"], 6);
        assert_eq!(crop["full_width"], 64);

        // A second frame (blue-ish) advances frame_seq and wakes wait_for_change.
        let wait_path = format!("/v1/sessions/{sid}/wait_for_change");
        let wait_call = tokio::spawn(api_call_owned(
            port,
            token.clone(),
            "POST",
            wait_path,
            Some(serde_json::json!({"since_seq": seq1, "timeout_ms": 4000})),
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        host.ctl.send(HostCtl::SendFrame(80, 193, 102)).unwrap();
        let (status, changed) = wait_call.await.unwrap();
        assert_eq!(status, 200, "body={changed}");
        assert_eq!(changed["changed"], true);
        let seq2 = changed["frame_seq"].as_u64().unwrap();
        assert!(seq2 > seq1, "frame_seq must increase: {seq1} -> {seq2}");

        let (status, shot2) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/screenshot"),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(status, 200, "body={shot2}");
        assert!(shot2["frame_seq"].as_u64().unwrap() >= seq2);
        let png2 = base64::engine::general_purpose::STANDARD
            .decode(shot2["png_base64"].as_str().unwrap())
            .unwrap();
        let (_, _, rgba2) = decode_png(&png2);
        assert_near(pixel(&rgba2, 64, 20, 20), (40, 80, 200), 12, "second frame pixel");

        // wait_stable reports stable on a static stream.
        let (status, stable) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/wait_stable"),
            Some(serde_json::json!({"stable_ms": 100, "timeout_ms": 2000})),
        )
        .await;
        assert_eq!(status, 200, "body={stable}");
        assert_eq!(stable["stable"], true);
        assert_eq!(stable["protocol"], "ms");

        let (status, _) = api_call(port, token.clone(), "DELETE", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 200);
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_password_rejections_map_to_auth_failed_and_locked_out_without_consent_popup() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let dir_async = dir.clone();
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let dir = dir_async;
        // Wrong password: non-interactive auth request so the host never opens a consent popup.
        let mut host = FakeHost::start("secret123", 5).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "password": "wrong"
            })),
        )
        .await;
        assert_eq!(status, 401, "body={body}");
        assert_eq!(body["error_code"], "auth_failed");
        assert_eq!(host.next_event(2000).await, Some(HostEvent::AuthRequest { interactive: false, has_password: true }));
        assert_eq!(host.next_event(2000).await, Some(HostEvent::Denied("wrong_password")));
        // No Challenge / PendingConsent preceded the denial (we would have seen ConsentPending first).
        let audit = std::fs::read_to_string(dir.join(AUDIT_LOG_FILE_NAME)).unwrap();
        assert!(audit.contains("\"protocol\":\"ms\""));
        assert!(audit.contains("password_rejected"));
        assert!(!audit.contains("wrong\""), "plaintext password must never reach the audit log: {audit}");

        // Rate-limited password attempt -> locked_out with remaining seconds.
        let mut host = FakeHost::start_with_denial("secret123", 5, Some(37)).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "password": "wrong"
            })),
        )
        .await;
        assert_eq!(status, 429, "body={body}");
        assert_eq!(body["error_code"], "locked_out");
        assert_eq!(body["retry_after_secs"], 37);
        assert!(body["message"].as_str().unwrap().contains("37"));
        let _ = host.next_event(1000).await;
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_consent_denied_and_timeout_are_distinct_errors() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        // Denied by remote user -> 403 consent_denied.
        let mut host = FakeHost::start("secret123", 10).await;
        let call = tokio::spawn(api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "timeout_ms": 8000
            })),
        ));
        assert_eq!(
            host.next_event(3000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(3000).await, Some(HostEvent::ConsentPending));
        host.ctl.send(HostCtl::Deny).unwrap();
        let (status, body) = call.await.unwrap();
        assert_eq!(status, 403, "body={body}");
        assert_eq!(body["error_code"], "consent_denied");
        assert_eq!(host.next_event(2000).await, Some(HostEvent::Denied("user_denied")));

        // Non-answer until the host consent timer expires -> 504 consent_timeout.
        let mut host = FakeHost::start("secret123", 1).await;
        let call = tokio::spawn(api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "timeout_ms": 5000
            })),
        ));
        assert_eq!(
            host.next_event(3000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(3000).await, Some(HostEvent::ConsentPending));
        let (status, body) = call.await.unwrap();
        assert_eq!(status, 504, "body={body}");
        assert_eq!(body["error_code"], "consent_timeout");
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_wait_extends_while_consent_pending_and_returns_view_only() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let mut host = FakeHost::start("secret123", 4).await;
        let started = Instant::now();
        let call = tokio::spawn(api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "timeout_ms": 2000
            })),
        ));
        assert_eq!(
            host.next_event(3000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(3000).await, Some(HostEvent::ConsentPending));
        // Client timeout_ms is 2s; approving after 2.4s must still succeed because the wait is
        // extended to the host's consent deadline (+ buffer).
        tokio::time::sleep(Duration::from_millis(2400)).await;
        host.ctl.send(HostCtl::Approve { view_only: true }).unwrap();
        let (status, body) = call.await.unwrap();
        assert_eq!(status, 200, "body={body}");
        assert_eq!(body["state"], "connected");
        assert_eq!(body["view_only"], true);
        assert!(started.elapsed() >= Duration::from_millis(2400));
        assert_eq!(host.next_event(2000).await, Some(HostEvent::Approved { view_only: true }));
        let sid = body["session_id"].as_str().unwrap().to_string();

        let (status, view) = api_call(port, token.clone(), "GET", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 200);
        assert_eq!(view["view_only"], true);
        assert_eq!(view["state"], "connected");
        // Screenshot is still available in view-only mode.
        let (status, shot) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/screenshot"),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(status, 200, "body={shot}");
        let _ = api_call(port, token.clone(), "DELETE", &format!("/v1/sessions/{sid}"), None).await;
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_wait_false_reports_progress_view_only_blocks_input_and_delete_cancels_consent() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        // --- wait=false progress + view_only enforcement ---
        let mut host = FakeHost::start("secret123", 20).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "wait": false
            })),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        assert_eq!(body["state"], "connecting");
        let sid = body["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            host.next_event(2000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(2000).await, Some(HostEvent::ConsentPending));
        let pending = wait_state(port, token.clone(), &sid, "awaiting_consent", 3000).await;
        let remain = pending["consent_expires_in_ms"].as_u64().unwrap();
        assert!(remain > 0 && remain <= 20_000, "consent_expires_in_ms={remain}");
        assert_eq!(pending["protocol"], "ms");

        host.ctl.send(HostCtl::Approve { view_only: true }).unwrap();
        let connected = wait_state(port, token.clone(), &sid, "connected", 3000).await;
        assert_eq!(connected["view_only"], true);

        // Input routes are refused with 403 view_only; screenshots still work.
        for (path, payload) in [
            ("mouse", serde_json::json!({"action": "click", "x": 5, "y": 5, "button": "left"})),
            ("keyboard/text", serde_json::json!({"text": "hi"})),
            ("keyboard/combo", serde_json::json!({"combo": "Alt+Tab"})),
        ] {
            let (status, err) = api_call(
                port,
                token.clone(),
                "POST",
                &format!("/v1/sessions/{sid}/{path}"),
                Some(payload),
            )
            .await;
            assert_eq!(status, 403, "{path}: {err}");
            assert_eq!(err["error_code"], "view_only");
        }
        let (status, shot) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/screenshot"),
            Some(serde_json::json!({})),
        )
        .await;
        assert_eq!(status, 200, "body={shot}");
        let (status, _) = api_call(port, token.clone(), "DELETE", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 200);
        let mut host_saw_close = false;
        for _ in 0..5 {
            match host.next_event(2000).await {
                Some(HostEvent::ConnectionClosed) => {
                    host_saw_close = true;
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
        assert!(host_saw_close, "host must observe the connection close after DELETE");

        // --- DELETE while awaiting consent really cancels the host-side request ---
        let mut host = FakeHost::start("secret123", 30).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "wait": false
            })),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let sid = body["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            host.next_event(2000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(2000).await, Some(HostEvent::ConsentPending));
        let _ = wait_state(port, token.clone(), &sid, "awaiting_consent", 3000).await;
        let (status, del) = api_call(port, token.clone(), "DELETE", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 200, "body={del}");
        let ev = host.next_event(2500).await;
        assert!(
            matches!(ev, Some(HostEvent::ConsentCancelled) | Some(HostEvent::ConnectionClosed)),
            "host must observe cancel/close, got {ev:?}"
        );
        let (status, _) = api_call(port, token.clone(), "GET", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 404);
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_mouse_keyboard_and_combo_packets_use_remote_pixels_and_existing_ms_packets() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let dir_async = dir.clone();
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let dir = dir_async;
        let mut host = FakeHost::start("secret123", 5).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "password": "secret123"
            })),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let sid = body["session_id"].as_str().unwrap().to_string();
        let _ = host.next_event(1000).await;
        let _ = host.next_event(1000).await;

        // Right-button click at remote pixel (32, 16) on a 64x64 frame.
        let nx = ((32.0f64 / 63.0) * 65535.0).round() as i32;
        let ny = ((16.0f64 / 63.0) * 65535.0).round() as i32;
        let (status, resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/mouse"),
            Some(serde_json::json!({"action": "click", "x": 32, "y": 16, "button": "right"})),
        )
        .await;
        assert_eq!(status, 200, "body={resp}");
        let evs = host.collect_input(4, 2000).await;
        assert_eq!(
            evs,
            vec![
                (EV_MOVE, nx, ny),
                (EV_BUTTON, 1, 1), // right button = 1 in MistStream, down
                (EV_MOVE, nx, ny),
                (EV_BUTTON, 1, 0),
            ],
            "click packets"
        );

        // Middle-button maps API "middle" -> MistStream button 2; wheel carries both deltas.
        let (status, _resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/mouse"),
            Some(serde_json::json!({"action": "wheel", "x": 0, "y": 0, "delta_y": -120, "delta_x": 60})),
        )
        .await;
        assert_eq!(status, 200);
        let evs = host.collect_input(2, 2000).await;
        assert_eq!(evs, vec![(EV_MOVE, 0, 0), (EV_WHEEL, -120, 60)]);

        // Plain move uses the datagram path and maps the far corner to 65535.
        let (status, _resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/mouse"),
            Some(serde_json::json!({"action": "move", "x": 63, "y": 63})),
        )
        .await;
        assert_eq!(status, 200);
        let evs = host.collect_input(1, 2000).await;
        assert_eq!(evs, vec![(EV_MOVE, 65535, 65535)]);

        // Unicode text (Chinese + ASCII + newline -> Enter key).
        let (status, resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/keyboard/text"),
            Some(serde_json::json!({"text": "你好A\n", "is_secret": true})),
        )
        .await;
        assert_eq!(status, 200, "body={resp}");
        let evs = host.collect_input(5, 2500).await;
        assert_eq!(
            evs,
            vec![
                (EV_UNICODE, '你' as i32, 0),
                (EV_UNICODE, '好' as i32, 0),
                (EV_UNICODE, 'A' as i32, 0),
                (EV_KEY, pack_scan(mist_stream::keymap::Scan { code: 0x1C, ext: false }), 1),
                (EV_KEY, pack_scan(mist_stream::keymap::Scan { code: 0x1C, ext: false }), 0),
            ],
            "unicode/enter packets"
        );
        let audit = std::fs::read_to_string(dir.join(AUDIT_LOG_FILE_NAME)).unwrap();
        assert!(audit.contains("[REDACTED]"));
        assert!(!audit.contains("你好A"), "secret text must not be logged");

        // Ctrl+Alt+Del uses the host special combo packet (not raw scancodes).
        let (status, _resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/keyboard/combo"),
            Some(serde_json::json!({"combo": "Ctrl+Alt+Del"})),
        )
        .await;
        assert_eq!(status, 200);
        let evs = host.collect_input(1, 2000).await;
        assert_eq!(evs, vec![(EV_SPECIAL_COMBO, COMBO_CTRL_ALT_DEL, 0)]);

        // Alt+Tab -> EV_KEY down Alt, down Tab, up Tab, up Alt.
        let (status, _resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/keyboard/combo"),
            Some(serde_json::json!({"keys": ["Alt", "Tab"]})),
        )
        .await;
        assert_eq!(status, 200);
        let scan = |code: u16, ext: bool| pack_scan(mist_stream::keymap::Scan { code, ext });
        let evs = host.collect_input(4, 2000).await;
        assert_eq!(
            evs,
            vec![
                (EV_KEY, scan(0x38, false), 1),
                (EV_KEY, scan(0x0F, false), 1),
                (EV_KEY, scan(0x0F, false), 0),
                (EV_KEY, scan(0x38, false), 0),
            ]
        );

        // Press-and-hold then connection loss: host-side stream closes; API state becomes disconnected.
        let (status, _resp) = api_call(
            port,
            token.clone(),
            "POST",
            &format!("/v1/sessions/{sid}/mouse"),
            Some(serde_json::json!({"action": "down", "x": 8, "y": 8, "button": "left"})),
        )
        .await;
        assert_eq!(status, 200);
        let evs = host.collect_input(2, 2000).await;
        assert_eq!(evs[1], (EV_BUTTON, 0, 1));
        host.ctl.send(HostCtl::Close).unwrap();
        let st = wait_state(port, token.clone(), &sid, "disconnected", 4000).await;
        assert_eq!(st["state"], "disconnected");
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_request_validation_rejects_wrong_protocol_fields_and_bad_targets() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (_mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let cases = [
            (
                serde_json::json!({"protocol": "ftp", "host": "127.0.0.1"}),
                "invalid_protocol",
            ),
            (
                serde_json::json!({"protocol": "ms", "direct": "127.0.0.1:9", "width": 1280}),
                "field_not_supported_for_ms",
            ),
            (
                serde_json::json!({"protocol": "ms", "direct": "127.0.0.1:9", "host": "127.0.0.1"}),
                "field_not_supported_for_ms",
            ),
            (
                serde_json::json!({"protocol": "rdp", "host": "127.0.0.1", "device_id": "12345678"}),
                "field_not_supported_for_rdp",
            ),
            (
                serde_json::json!({"protocol": "ms"}),
                "invalid_request",
            ),
            (
                serde_json::json!({"protocol": "ms", "device_id": "12345"}),
                "invalid_device_id",
            ),
            (
                serde_json::json!({"protocol": "ms", "direct": "not-an-ip"}),
                "invalid_direct",
            ),
            (
                serde_json::json!({"protocol": "ms", "device_id": "12345678", "direct": "127.0.0.1:9"}),
                "invalid_request",
            ),
        ];
        for (payload, want) in cases {
            let (status, body) = api_call(
                port,
                token.clone(),
                "POST",
                "/v1/sessions",
                Some(payload.clone()),
            )
            .await;
            assert_eq!(status, 400, "payload={payload} body={body}");
            assert_eq!(body["error_code"], want, "payload={payload} body={body}");
        }
        // Legacy RDP body without `protocol` still validates as RDP (missing host -> invalid_host).
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({"port": 3389})),
        )
        .await;
        assert_eq!(status, 400, "body={body}");
        assert_eq!(body["error_code"], "invalid_host");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ms_unreachable_direct_host_maps_to_host_unreachable() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (_mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async {
        // Bind then drop a UDP socket so the loopback port is almost certainly closed.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        drop(sock);
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": addr.to_string(),
                "timeout_ms": 3000
            })),
        )
        .await;
        assert_eq!(status, 502, "body={body}");
        assert_eq!(body["error_code"], "host_unreachable");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Reconnect fake host (multi-connection, token rotation, offline blackhole)
// ============================================================================

use mist_stream::headless_viewer::{MsConnectSpec, MsHeadlessSession, MsPhase};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::oneshot;

struct ReconnectShared {
    expected_password: &'static str,
    consent_timeout_secs: u32,
    tokens: Mutex<HashMap<String, bool>>,
    next_token: AtomicUsize,
    consent_requests: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    events: mpsc::UnboundedSender<HostEvent>,
    current_ctl: Mutex<Option<mpsc::UnboundedSender<HostCtl>>>,
    current_conn: Mutex<Option<quinn::Connection>>,
}

impl ReconnectShared {
    fn issue_token(&self, view_only: bool) -> String {
        let n = self.next_token.fetch_add(1, Ordering::SeqCst) + 1;
        let tok = format!("tok-{n}");
        self.tokens.lock().unwrap().insert(tok.clone(), view_only);
        tok
    }

    fn ctl_send(&self, ctl: HostCtl) -> bool {
        self.current_ctl
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|tx| tx.send(ctl).is_ok())
    }
}

enum FakeDecision {
    Approve(bool),
    Deny,
    Timeout,
    Cancelled,
}

async fn wait_consent_decision(
    conn: &quinn::Connection,
    ctl_rx: &mut mpsc::UnboundedReceiver<HostCtl>,
    msg_rx: &mut mpsc::Receiver<Result<AuthClientMsg>>,
    timeout_secs: u32,
) -> FakeDecision {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(timeout_secs));
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return FakeDecision::Timeout,
            ctl = ctl_rx.recv() => match ctl {
                Some(HostCtl::Approve { view_only }) => return FakeDecision::Approve(view_only),
                Some(HostCtl::Deny) => return FakeDecision::Deny,
                Some(_) => continue,
                None => return FakeDecision::Cancelled,
            },
            msg = msg_rx.recv() => match msg {
                Some(Ok(AuthClientMsg::SubmitPassword { .. })) => continue,
                _ => return FakeDecision::Cancelled,
            },
            _ = conn.closed() => return FakeDecision::Cancelled,
        }
    }
}

async fn handle_reconnect_incoming(incoming: quinn::Incoming, st: Arc<ReconnectShared>) {
    let Ok(conn) = incoming.await else { return };
    st.connections.fetch_add(1, Ordering::SeqCst);
    *st.current_conn.lock().unwrap() = Some(conn.clone());
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel();
    *st.current_ctl.lock().unwrap() = Some(ctl_tx);
    let Ok(Ok((mut send, mut recv))) =
        tokio::time::timeout(Duration::from_secs(5), conn.accept_bi()).await
    else {
        return;
    };
    let mut tag = [0u8; 1];
    if recv.read_exact(&mut tag).await.is_err() || tag[0] != BI_AUTH {
        return;
    }
    let req: AuthRequest = match read_auth_msg(&mut recv).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let has_password = req
        .password
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty());
    let has_token = req
        .reconnect_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty());
    let _ = st.events.send(HostEvent::AuthRequest {
        interactive: req.interactive,
        has_password,
    });
    let _ = st.events.send(HostEvent::TokenAuth {
        interactive: req.interactive,
        has_token,
        has_password,
    });

    // 1. Valid reconnect token: seamless approval without any challenge/consent step.
    if let Some(grant) = req
        .reconnect_token
        .as_deref()
        .and_then(|t| st.tokens.lock().unwrap().remove(t))
    {
        let new_tok = st.issue_token(grant);
        let _ = write_auth_msg(
            &mut send,
            &AuthEvent::Approved {
                view_only: grant,
                host_name: "FakeHost".into(),
                reconnect_token: Some(new_tok),
            },
        )
        .await;
        let _ = send.finish();
        let _ = st.events.send(HostEvent::Approved { view_only: grant });
        serve_session(conn, grant, ctl_rx, st.events.clone()).await;
        return;
    }

    // 2. Password path.
    if let Some(pw) = req.password.as_deref().filter(|p| !p.trim().is_empty()) {
        if pw == st.expected_password {
            let tok = st.issue_token(false);
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Approved {
                    view_only: false,
                    host_name: "FakeHost".into(),
                    reconnect_token: Some(tok),
                },
            )
            .await;
            let _ = send.finish();
            let _ = st.events.send(HostEvent::Approved { view_only: false });
            serve_session(conn, false, ctl_rx, st.events.clone()).await;
        } else {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: "wrong_password".into(),
                    message: "家門密碼錯誤".into(),
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(60)).await;
            conn.close(ERR_AUTH_FAILED.into(), b"denied");
            let _ = st.events.send(HostEvent::Denied("wrong_password"));
        }
        return;
    }

    // 3. No usable token/password: the host starts its interactive auth flow with Challenge.
    let _ = write_auth_msg(
        &mut send,
        &AuthEvent::Challenge {
            can_password: true,
            can_consent: true,
            host_locked: false,
            timeout_secs: st.consent_timeout_secs,
            host_name: "FakeHost".into(),
        },
    )
    .await;
    if has_token {
        let _ = st.events.send(HostEvent::TokenChallenge);
    }
    let (mut msg_rx, _guard) = spawn_auth_msg_reader::<AuthClientMsg>(recv);
    if has_token {
        // A rejected-token reconnect must cancel as soon as the Challenge arrives. Give the
        // Cancel a short window to arrive before counting this as a consent popup request.
        let cancelled = tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(150)) => false,
            msg = msg_rx.recv() => matches!(msg, Some(Ok(AuthClientMsg::Cancel)) | Some(Err(_)) | None),
            _ = conn.closed() => true,
        };
        if cancelled {
            let _ = st.events.send(HostEvent::ChallengeCancelled);
            conn.close(ERR_NORMAL_CLOSE.into(), b"challenge_cancelled");
            return;
        }
    }

    // Consent popup flow.
    st.consent_requests.fetch_add(1, Ordering::SeqCst);
    let _ = write_auth_msg(
        &mut send,
        &AuthEvent::PendingConsent {
            timeout_secs: st.consent_timeout_secs,
        },
    )
    .await;
    let _ = st.events.send(HostEvent::ConsentPending);
    let decision = wait_consent_decision(
        &conn,
        &mut ctl_rx,
        &mut msg_rx,
        st.consent_timeout_secs,
    )
    .await;
    match decision {
        FakeDecision::Approve(view_only) => {
            let tok = st.issue_token(view_only);
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Approved {
                    view_only,
                    host_name: "FakeHost".into(),
                    reconnect_token: Some(tok),
                },
            )
            .await;
            let _ = send.finish();
            let _ = st.events.send(HostEvent::Approved { view_only });
            serve_session(conn, view_only, ctl_rx, st.events.clone()).await;
        }
        FakeDecision::Deny => {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: "user_denied".into(),
                    message: "對方已拒絕您的連線請求".into(),
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.close(ERR_AUTH_FAILED.into(), b"denied");
            let _ = st.events.send(HostEvent::Denied("user_denied"));
        }
        FakeDecision::Timeout => {
            let _ = write_auth_msg(
                &mut send,
                &AuthEvent::Denied {
                    code: "consent_timeout".into(),
                    message: "等待對方同意逾時".into(),
                },
            )
            .await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.close(ERR_AUTH_TIMEOUT.into(), b"timeout");
            let _ = st.events.send(HostEvent::Denied("consent_timeout"));
        }
        FakeDecision::Cancelled => {
            let _ = st.events.send(HostEvent::ConsentCancelled);
            conn.close(ERR_NORMAL_CLOSE.into(), b"auth_cancelled");
        }
    }
}

fn spawn_reconnect_accept(
    ep: quinn::Endpoint,
    shared: Arc<ReconnectShared>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let st = shared.clone();
            tokio::spawn(async move {
                handle_reconnect_incoming(incoming, st).await;
            });
        }
    })
}

enum ReconnectCmd {
    Offline(oneshot::Sender<()>),
    Online(oneshot::Sender<bool>),
}

struct ReconnectHost {
    addr: std::net::SocketAddr,
    shared: Arc<ReconnectShared>,
    cmd_tx: mpsc::UnboundedSender<ReconnectCmd>,
    events: mpsc::UnboundedReceiver<HostEvent>,
    _task: tokio::task::JoinHandle<()>,
}

impl ReconnectHost {
    async fn start(expected_password: &'static str, consent_timeout_secs: u32) -> Self {
        let ep = mist_stream::net::server_endpoint("127.0.0.1:0".parse().unwrap())
            .expect("bind fake reconnect host");
        let addr = ep.local_addr().unwrap();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(ReconnectShared {
            expected_password,
            consent_timeout_secs,
            tokens: Mutex::new(HashMap::new()),
            next_token: AtomicUsize::new(0),
            consent_requests: Arc::new(AtomicUsize::new(0)),
            connections: Arc::new(AtomicUsize::new(0)),
            events: ev_tx,
            current_ctl: Mutex::new(None),
            current_conn: Mutex::new(None),
        });
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<ReconnectCmd>();
        let st_task = shared.clone();
        let task = tokio::spawn(async move {
            let mut ep_opt = Some(ep.clone());
            let mut accept_task = Some(spawn_reconnect_accept(ep, st_task.clone()));
            let mut blackhole: Option<std::net::UdpSocket> = None;
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    ReconnectCmd::Offline(ack) => {
                        if let Some(t) = accept_task.take() {
                            t.abort();
                        }
                        if let Some(conn) = st_task.current_conn.lock().unwrap().take() {
                            conn.close(quinn::VarInt::from_u32(77), b"offline");
                        }
                        drop(ep_opt.take());
                        // Let the aborted accept task drop its endpoint clone so the UDP port frees.
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let mut bound = None;
                        for _ in 0..120 {
                            if let Ok(sock) = std::net::UdpSocket::bind(addr) {
                                bound = Some(sock);
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        blackhole = bound;
                        let _ = ack.send(());
                    }
                    ReconnectCmd::Online(ack) => {
                        blackhole.take();
                        let mut ok = false;
                        for _ in 0..120 {
                            match mist_stream::net::server_endpoint(addr) {
                                Ok(new_ep) => {
                                    let accept =
                                        spawn_reconnect_accept(new_ep.clone(), st_task.clone());
                                    ep_opt = Some(new_ep);
                                    accept_task = Some(accept);
                                    ok = true;
                                    break;
                                }
                                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                            }
                        }
                        let _ = ack.send(ok);
                    }
                }
            }
        });
        Self {
            addr,
            shared,
            cmd_tx,
            events: ev_rx,
            _task: task,
        }
    }

    fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    fn ctl(&self, ctl: HostCtl) -> bool {
        self.shared.ctl_send(ctl)
    }

    fn clear_tokens(&self) {
        self.shared.tokens.lock().unwrap().clear();
    }

    fn consent_requests(&self) -> usize {
        self.shared.consent_requests.load(Ordering::SeqCst)
    }

    fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    async fn offline(&self) {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ReconnectCmd::Offline(tx));
        let _ = rx.await;
    }

    async fn online(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ReconnectCmd::Online(tx));
        rx.await.unwrap_or(false)
    }

    async fn next_event(&mut self, timeout_ms: u64) -> Option<HostEvent> {
        tokio::time::timeout(Duration::from_millis(timeout_ms), self.events.recv())
            .await
            .ok()
            .flatten()
    }

    async fn wait_for<F: Fn(&HostEvent) -> bool>(
        &mut self,
        pred: F,
        timeout_ms: u64,
    ) -> Option<HostEvent> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            match self.next_event(rem.as_millis() as u64).await {
                Some(ev) if pred(&ev) => return Some(ev),
                Some(_) => continue,
                None => return None,
            }
        }
    }
}

fn test_ms_spec(addr: std::net::SocketAddr, password: Option<&str>, backoff_ms: Vec<u64>, dial_timeout_ms: u64) -> MsConnectSpec {
    MsConnectSpec {
        device_id: None,
        direct: Some(addr.to_string()),
        relays: Vec::new(),
        password: password.map(str::to_string),
        client_name: Some("tester".into()),
        force_sw: false,
        reconnect_backoff_ms: Some(backoff_ms),
        dial_timeout_ms: Some(dial_timeout_ms),
    }
}

async fn wait_status<F: Fn(&mist_stream::headless_viewer::MsStatusSnapshot) -> bool>(
    session: &Arc<MsHeadlessSession>,
    pred: F,
    timeout_ms: u64,
) -> mist_stream::headless_viewer::MsStatusSnapshot {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let st = session.status();
        if pred(&st) {
            return st;
        }
        if Instant::now() >= deadline {
            panic!("status condition not reached; last={st:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn ms_no_password_reconnect_with_rejected_token_ends_disconnected_without_second_consent() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut host = ReconnectHost::start("secret123", 10).await;
        let session = MsHeadlessSession::launch(test_ms_spec(host.addr(), None, vec![30; 5], 120));
        assert!(host.wait_for(|e| matches!(e, HostEvent::ConsentPending), 3000).await.is_some());
        assert!(host.ctl(HostCtl::Approve { view_only: false }));
        let st = wait_status(&session, |s| s.phase == MsPhase::Connected && s.frame_seq > 0, 4000).await;
        assert_eq!(st.auth_result.as_deref(), Some("consent_approved_full"));
        assert_eq!(host.consent_requests(), 1);
        assert_eq!(host.connections(), 1);

        // Simulate token expiry / host restart: the host no longer accepts the token, then the
        // connection drops unexpectedly (application close code 77 is non-fatal for reconnect).
        host.clear_tokens();
        assert!(host.ctl(HostCtl::AbruptClose(77)));

        let st = wait_status(&session, |s| s.phase == MsPhase::Closed, 4000).await;
        assert_eq!(st.state_str(), "disconnected");
        assert!(
            st.error_message.as_deref().unwrap_or("").contains("同意"),
            "disconnect must explain that consent is required again: {:?}",
            st.error_message
        );
        assert_eq!(st.auth_result.as_deref(), Some("reconnect_token_rejected"));
        assert_eq!(st.error_code, None);

        // Host-side history: the reconnect request used interactive=true + token only, got a
        // Challenge (token rejected), and the client cancelled right there.
        let mut saw_token_auth = false;
        let mut saw_challenge = false;
        let mut saw_cancelled = false;
        while let Some(ev) = host.next_event(400).await {
            match ev {
                HostEvent::TokenAuth { interactive, has_token, has_password } if has_token => {
                    assert!(interactive, "password-less token reconnect must be interactive (Challenge first)");
                    assert!(!has_password);
                    saw_token_auth = true;
                }
                HostEvent::TokenChallenge => saw_challenge = true,
                HostEvent::ChallengeCancelled => saw_cancelled = true,
                _ => {}
            }
        }
        assert!(saw_token_auth && saw_challenge && saw_cancelled, "token_auth={saw_token_auth} challenge={saw_challenge} cancelled={saw_cancelled}");
        assert_eq!(host.consent_requests(), 1, "rejected-token reconnect must not start a second consent request");
        assert_eq!(host.connections(), 2, "exactly one reconnect attempt was made");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(host.connections(), 2, "no further reconnect attempts after token rejection");
        assert_eq!(session.status().phase, MsPhase::Closed);
    });
}

#[test]
fn ms_reconnect_keeps_retrying_dial_failures_with_backoff_until_host_returns() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut host = ReconnectHost::start("secret123", 10).await;
        let session = MsHeadlessSession::launch(test_ms_spec(host.addr(), None, vec![120, 70, 70, 70, 70], 100));
        assert!(host.wait_for(|e| matches!(e, HostEvent::ConsentPending), 3000).await.is_some());
        assert!(host.ctl(HostCtl::Approve { view_only: false }));
        let _ = wait_status(&session, |s| s.phase == MsPhase::Connected && s.frame_seq > 0, 4000).await;

        // Unexpected drop, then the host disappears (closed port answered by a black-hole socket),
        // so the first reconnect dial attempts time out.
        assert!(host.ctl(HostCtl::AbruptClose(77)));
        host.offline().await;
        // First retry: backoff 120 ms + dial timeout 100 ms; second retry: backoff 70 ms + dial.
        // By ~340 ms at least the first dial attempt failed and another is pending/in flight.
        tokio::time::sleep(Duration::from_millis(340)).await;
        let mid = session.status();
        assert_eq!(
            mid.phase,
            MsPhase::Reconnecting,
            "session must keep backing off/retrying after a failed reconnect dial: {mid:?}"
        );

        assert!(host.online().await, "fake host must be able to listen again");
        let st = wait_status(
            &session,
            |s| s.phase == MsPhase::Connected && s.frame_seq > 0,
            5000,
        )
        .await;
        assert_eq!(st.state_str(), "connected");
        assert_eq!(st.auth_result.as_deref(), Some("reconnect_token"));
        assert_eq!(st.error_code, None);
        assert_eq!(host.consent_requests(), 1, "token reconnect must not ask for consent again");
    });
}

#[test]
fn ms_reconnect_attempt_counter_resets_only_after_a_decoded_frame() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut host = ReconnectHost::start("secret123", 10).await;
        // Only two backoff slots: without resetting after a decoded frame, the third
        // unexpected disconnect could not reconnect at all.
        let session = MsHeadlessSession::launch(test_ms_spec(host.addr(), None, vec![15, 15], 300));
        assert!(host.wait_for(|e| matches!(e, HostEvent::ConsentPending), 3000).await.is_some());
        assert!(host.ctl(HostCtl::Approve { view_only: false }));
        let st = wait_status(&session, |s| s.phase == MsPhase::Connected && s.frame_seq > 0, 4000).await;
        let mut last_seq = st.frame_seq;

        for cycle in 1..=4 {
            assert!(host.ctl(HostCtl::AbruptClose(77)), "cycle {cycle}: host connection missing");
            let deadline = Instant::now() + Duration::from_millis(5000);
            let st = loop {
                let cur = session.status();
                if cur.phase == MsPhase::Connected && cur.frame_seq > last_seq {
                    break cur;
                }
                if Instant::now() >= deadline {
                    panic!("cycle {cycle}: no new decoded frame after reconnect; last={cur:?}");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert!(st.frame_seq > last_seq);
            assert_eq!(st.auth_result.as_deref(), Some("reconnect_token"), "cycle {cycle}");
            assert_eq!(st.error_code, None, "cycle {cycle}");
            last_seq = st.frame_seq;
        }
        assert_eq!(host.consent_requests(), 1, "reconnects must use the rotated token, never new consent");
        assert!(host.connections() >= 5, "initial + 4 reconnect connections, got {}", host.connections());
    });
}

#[test]
fn ms_no_password_without_token_does_not_reconnect() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let (mut mgr, info, dir) = new_api(&rt);
    let port = info.port;
    let token = info.token.clone();
    rt.block_on(async move {
        let mut host = FakeHost::start("secret123", 10).await;
        let (status, body) = api_call(
            port,
            token.clone(),
            "POST",
            "/v1/sessions",
            Some(serde_json::json!({
                "protocol": "ms",
                "direct": host.addr.to_string(),
                "wait": false
            })),
        )
        .await;
        assert_eq!(status, 200, "body={body}");
        let sid = body["session_id"].as_str().unwrap().to_string();
        assert_eq!(
            host.next_event(2000).await,
            Some(HostEvent::AuthRequest { interactive: true, has_password: false })
        );
        assert_eq!(host.next_event(2000).await, Some(HostEvent::ConsentPending));
        host.ctl.send(HostCtl::Approve { view_only: false }).unwrap();
        let _ = wait_state(port, token.clone(), &sid, "connected", 3000).await;

        // This fake host issued no reconnect token; with no password there is nothing to
        // reconnect with, so an unexpected drop must end as disconnected without retrying.
        host.ctl.send(HostCtl::AbruptClose(77)).unwrap();
        let st = wait_state(port, token.clone(), &sid, "disconnected", 3000).await;
        assert_eq!(st["state"], "disconnected");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let (status, st) = api_call(port, token.clone(), "GET", &format!("/v1/sessions/{sid}"), None).await;
        assert_eq!(status, 200);
        assert_eq!(st["state"], "disconnected");
    });
    mgr.stop_server();
    let _ = std::fs::remove_dir_all(&dir);
}
