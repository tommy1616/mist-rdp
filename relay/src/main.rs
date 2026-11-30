#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod tray_win;

use mist_relay::config::{
    default_data_dir, generate_random_password, hash_password, is_loopback_host, load_config,
    save_config, RelayConfig, APP_VERSION, PROTOCOL_VERSION,
};
use mist_relay::engine::RelayEngine;
use mist_relay::netinfo::detect_lan_ips;
use mist_relay::web::{build_router, AppState};
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Notify;

struct CliArgs {
    udp_port: Option<u16>,
    udp_bind: Option<String>,
    web_bind: Option<String>,
    web_port: Option<u16>,
    data_dir: Option<PathBuf>,
    owners_file: Option<String>,
    headless: bool,
    no_browser: bool,
    no_tray: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut cli = CliArgs {
        udp_port: None,
        udp_bind: None,
        web_bind: None,
        web_port: None,
        data_dir: None,
        owners_file: None,
        headless: false,
        no_browser: false,
        no_tray: false,
        show_help: false,
        show_version: false,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => cli.show_help = true,
            "-V" | "--version" => cli.show_version = true,
            "--headless" => {
                cli.headless = true;
                cli.no_browser = true;
                cli.no_tray = true;
            }
            "--no-browser" => cli.no_browser = true,
            "--no-tray" => cli.no_tray = true,
            "-p" | "--port" | "--udp-port" => {
                i += 1;
                let v = args.get(i).context("--port 需要指定埠號")?;
                cli.udp_port = Some(v.parse().context("無效的 UDP 連接埠")?);
            }
            "--udp-bind" => {
                i += 1;
                cli.udp_bind = Some(args.get(i).context("--udp-bind 需要指定位址")?.clone());
            }
            "--web-bind" => {
                i += 1;
                cli.web_bind = Some(args.get(i).context("--web-bind 需要指定位址")?.clone());
            }
            "--web-port" => {
                i += 1;
                let v = args.get(i).context("--web-port 需要指定埠號")?;
                cli.web_port = Some(v.parse().context("無效的管理介面連接埠")?);
            }
            "--data-dir" => {
                i += 1;
                cli.data_dir = Some(PathBuf::from(
                    args.get(i).context("--data-dir 需要指定資料夾路徑")?,
                ));
            }
            "--owners" | "--owners-file" => {
                i += 1;
                cli.owners_file = Some(args.get(i).context("--owners 需要指定檔案路徑")?.clone());
            }
            other if other.starts_with('-') => {
                bail!("未知參數: {}（可用 --help 查看說明）", other);
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    // Legacy CLI compatibility: `mist-relay [udp_port] [owners_file]`
    if let Some(p0) = positional.first() {
        if cli.udp_port.is_none() {
            cli.udp_port = Some(p0.parse().context("第一個位置參數必須是 UDP 連接埠")?);
        }
    }
    if let Some(p1) = positional.get(1) {
        if cli.owners_file.is_none() {
            cli.owners_file = Some(p1.clone());
        }
    }
    Ok(cli)
}

fn print_help() {
    println!(
        "MistRelay v{APP_VERSION} (MistStream Relay Protocol v{PROTOCOL_VERSION})

用法:
  mist-relay [選項]
  mist-relay [UDP連接埠] [owners.json路徑]   (相容舊版 mist-relay.js 參數)

選項:
  -p, --port <PORT>          UDP 中繼監聽埠 (預設 7701)
      --udp-bind <IP>        UDP 監聽位址 (預設 0.0.0.0)
      --web-bind <IP>        管理介面監聽位址 (預設 127.0.0.1；設為 0.0.0.0 會強制啟用密碼)
      --web-port <PORT>      管理介面連接埠 (預設 7702)
      --data-dir <DIR>       設定檔與 owners.json 預設資料夾
      --owners <FILE>        指定 owners.json 檔案路徑
      --headless             無頭伺服器模式（不開啟瀏覽器、不建立托盤）
      --no-browser           啟動時不自動開啟瀏覽器
      --no-tray              不建立系統列托盤（僅 Windows）
  -V, --version              顯示版本資訊
  -h, --help                 顯示此說明"
    );
}

#[cfg(windows)]
fn attach_parent_console_if_present() {
    unsafe {
        let _ = windows_sys::Win32::System::Console::AttachConsole(u32::MAX);
    }
}

pub fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

fn has_desktop_session() -> bool {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        true
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
}

async fn check_existing_instance(web_port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], web_port));
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(std::time::Duration::from_millis(250), tokio::net::TcpStream::connect(addr)).await
    else {
        return false;
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        web_port
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(Ok(n)) =
        tokio::time::timeout(std::time::Duration::from_millis(250), stream.read(&mut buf)).await
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.contains("\"MistRelay\"")
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_present();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("無法建立 Tokio 執行環境");

    if let Err(e) = rt.block_on(async_main()) {
        eprintln!("MistRelay 啟動失敗: {:#}", e);
        std::process::exit(1);
    }
}

async fn async_main() -> Result<()> {
    let cli = parse_args()?;
    if cli.show_help {
        print_help();
        return Ok(());
    }
    if cli.show_version {
        println!("MistRelay v{} (protocol v{})", APP_VERSION, PROTOCOL_VERSION);
        return Ok(());
    }

    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let config_path = data_dir.join("relay-config.json");
    let mut cfg: RelayConfig = load_config(&config_path).unwrap_or_default();

    let mut cfg_modified_by_cli = false;
    if let Some(p) = cli.udp_port {
        cfg.udp_port = p;
        cfg_modified_by_cli = true;
    }
    if let Some(b) = cli.udp_bind {
        cfg.udp_bind = b;
        cfg_modified_by_cli = true;
    }
    if let Some(wb) = cli.web_bind {
        cfg.web_bind = wb;
        cfg_modified_by_cli = true;
    }
    if let Some(wp) = cli.web_port {
        cfg.web_port = wp;
        cfg_modified_by_cli = true;
    }
    if let Some(of) = cli.owners_file {
        cfg.owners_file = of;
        cfg_modified_by_cli = true;
    }

    // If remote web bind was requested without password, auto-generate a strong password once.
    let mut generated_password_once: Option<String> = None;
    let init_pw_path = data_dir.join("initial-admin-password.txt");
    if !is_loopback_host(&cfg.web_bind) && cfg.admin_password_hash.is_empty() {
        let pw = generate_random_password(16)?;
        cfg.admin_password_hash = hash_password(&pw)?;
        let note = format!(
            "MistRelay 首次遠端管理臨時密碼: {}\n登入並變更密碼後此檔案會自動刪除\n",
            pw.as_str()
        );
        let _ = mist_relay::config::atomic_write_bytes(&init_pw_path, note.as_bytes());
        generated_password_once = Some(pw.to_string());
        cfg_modified_by_cli = true;
    }

    cfg.validate()?;
    if !config_path.exists() || cfg_modified_by_cli {
        let _ = save_config(&config_path, &cfg);
    }

    let desktop = has_desktop_session();
    let web_addr = cfg.web_socket_addr()?;

    // Bind Web management UI listener (if already running MistRelay on same port, open its dashboard)
    let listener = match TcpListener::bind(web_addr).await {
        Ok(l) => l,
        Err(e) => {
            if check_existing_instance(cfg.web_port).await {
                let url = format!("http://127.0.0.1:{}", cfg.web_port);
                if desktop && !cli.no_browser {
                    open_url_in_browser(&url);
                }
                println!("MistRelay 已在執行中，已為您開啟管理介面: {}", url);
                return Ok(());
            }
            return Err(e).with_context(|| format!("無法監聽管理介面 {}", web_addr));
        }
    };
    let actual_web = listener.local_addr().unwrap_or(web_addr);

    let engine = RelayEngine::new(&cfg, data_dir.clone());
    if cfg.auto_start_relay {
        if let Err(e) = engine.start(&cfg).await {
            eprintln!("警告: UDP 中繼啟動失敗（可在管理介面調整連接埠後重啟）: {}", e);
        }
    }

    let shutdown_notify = Arc::new(Notify::new());
    let state = AppState::new(
        Arc::clone(&engine),
        cfg.clone(),
        config_path.clone(),
        cfg.web_bind.clone(),
        actual_web.port(),
        Arc::clone(&shutdown_notify),
    );

    let lan_ips = detect_lan_ips();
    let primary_ip = if !cfg.public_host.is_empty() {
        cfg.public_host.clone()
    } else {
        lan_ips
            .first()
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string())
    };
    let relay_display = format!("{}:{}", primary_ip, cfg.udp_port);
    let dashboard_url = format!("http://127.0.0.1:{}", actual_web.port());

    // Print clear, user-friendly deployment summary to terminal
    println!("==========================================================");
    println!("  MistRelay v{} (MistStream Relay Protocol v{})", APP_VERSION, PROTOCOL_VERSION);
    println!("----------------------------------------------------------");
    println!("  UDP 中繼監聽 : {}:{}", cfg.udp_bind, cfg.udp_port);
    println!("  建議填寫位址 : {}  (貼進 MistRDP -> 設定 -> 中繼伺服器)", relay_display);
    println!("  Web 管理介面 : http://{}:{}", cfg.web_bind, actual_web.port());
    if is_loopback_host(&cfg.web_bind) && !desktop {
        println!(
            "  遠端查看介面 : ssh -L {p}:127.0.0.1:{p} user@你的伺服器IP",
            p = actual_web.port()
        );
    }
    if let Some(pw) = generated_password_once {
        println!("  [重要] 已自動產生管理密碼（僅顯示本次）: {}", pw);
        println!("  [提示] 亦已安全寫入: {}", init_pw_path.display());
    }
    println!("  防火牆提醒   : 請放行 UDP {} 連入", cfg.udp_port);
    println!("==========================================================");

    #[cfg(windows)]
    if desktop && !cli.no_tray {
        tray_win::spawn_tray(
            dashboard_url.clone(),
            relay_display.clone(),
            Arc::clone(&shutdown_notify),
        );
    }

    if desktop && cfg.auto_open_browser && !cli.no_browser {
        open_url_in_browser(&dashboard_url);
    }

    let app = build_router(Arc::clone(&state));
    let shutdown_for_server = Arc::clone(&shutdown_notify);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
            _ = shutdown_for_server.notified() => {}
        }
    });

    server.await.context("Web 管理介面執行錯誤")?;

    engine.stop().await;
    #[cfg(windows)]
    tray_win::close_tray();
    Ok(())
}
