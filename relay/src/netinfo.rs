use anyhow::{bail, Result};
use std::net::{IpAddr, UdpSocket};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Detect local LAN IPv4 addresses without external dependencies.
pub fn detect_lan_ips() -> Vec<String> {
    let mut ips = Vec::new();
    for target in ["1.1.1.1:80", "8.8.8.8:80", "192.168.1.1:80", "10.0.0.1:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        let s = ip.to_string();
                        if !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                }
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

/// Explicitly triggered by user click to discover external public IPv4 address.
/// Uses minimal HTTP/1.1 plain-text endpoints with strict IpAddr validation.
pub async fn detect_public_ip() -> Result<String> {
    let endpoints = [
        ("api.ipify.org", 80u16, "/"),
        ("ipv4.icanhazip.com", 80u16, "/"),
        ("ifconfig.me", 80u16, "/ip"),
    ];
    let mut last_err = String::new();
    for (host, port, path) in endpoints {
        match fetch_ip_from(host, port, path).await {
            Ok(ip) => return Ok(ip.to_string()),
            Err(e) => last_err = format!("{}: {}", host, e),
        }
    }
    bail!("無法偵測公網 IP（{}）", last_err)
}

async fn fetch_ip_from(host: &str, port: u16, path: &str) -> Result<IpAddr> {
    let timeout = Duration::from_secs(4);
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port))).await??;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: MistRelay/0.1\r\nConnection: close\r\n\r\n",
        path, host
    );
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes())).await??;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = tokio::time::timeout(timeout, stream.read(&mut chunk)).await??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() >= 4096 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        bail!("invalid HTTP response");
    };
    let candidate = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && line.parse::<IpAddr>().is_ok())
        .ok_or_else(|| anyhow::anyhow!("no valid IP in response"))?;
    let ip: IpAddr = candidate.parse()?;
    if ip.is_loopback() || ip.is_unspecified() {
        bail!("non-public IP returned");
    }
    Ok(ip)
}
