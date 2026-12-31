<div align="center">

<img src="frontend/brand-icon.png" width="96" alt="MistRDP">

# MistRDP

[繁體中文](README.md) · **English**

A cross-platform (Windows / macOS Apple Silicon) multi-tab remote desktop client built with **Rust + Tauri v2 + pure Rust IronRDP**, paired with **MistStream 120fps 4:4:4 low-latency streaming**.
It ships with a **zero-knowledge encrypted vault** that you can sync across devices through your own WebDAV server.

[Download](https://github.com/tommy1616/mist-rdp/releases/latest) · [Shortcuts](#keyboard-shortcuts) · [Features](#features) · [Self-hosting a relay](#self-hosting-a-miststream-relay) · [Security model](SECURITY.md)

<img src="docs/screenshots/hosts-en.png" alt="MistRDP v2 home: dual-pane source navigation, dual-protocol device list, and host sharing panel">

</div>

## Windows compatibility notice for the MistStream virtual display

> [!WARNING]
> On some Windows and GPU driver combinations, using MistStream's MistVDD virtual display alongside Windows Remote Desktop (RDP) may cause display compatibility issues. Observed symptoms include frozen screens and unresponsive remote sessions. Diagnostic dumps show timeouts in the Windows Remote Display driver. The trigger and affected configurations are still under investigation.
>
> If you encounter these symptoms, open the status summary under **This computer** at the bottom-left of the Windows host, click **Password & options**, clear **Use MistVDD virtual display**, then reconnect and test with a physical display. Keep another way to sign in before changing this setting on a remote-only host.
>
> This software is provided as is under the [MIT license](LICENSE), with no guarantee of compatibility across all Windows builds, GPUs, or drivers.

Please share your Windows build, GPU and driver version, and whether MistVDD and Windows RDP were active together in [Issues](https://github.com/tommy1616/mist-rdp/issues). [Pull requests](https://github.com/tommy1616/mist-rdp/pulls) for compatibility fixes, better diagnostics, and regression tests are especially welcome.

## Why MistRDP

- **One file, no installer**: the Windows build is a portable `.exe`. No OpenSSL, no extra runtime (it uses the built-in WebView2).
- **Pure Rust RDP engine + MistStream streaming**: standard RDP built on IronRDP (no C / OpenSSL dependencies), plus integrated MistStream (QUIC + NVENC / VideoToolbox, up to 120fps True 4:4:4) in the same window.
- **v2 dual-pane layout & dual-protocol device rows**: the frosted sidebar holds local and cloud sources, the "This computer" host-sharing card with quick privacy toggles, and the bottom relay bar; the main workspace shows monospace-aligned device rows where a single computer can hold both a MistStream ID and an RDP address—click the secondary address to connect with that protocol.
- **Unified search & quick connect**: one input bar filters saved devices live and launches quick connections; 6- or 8-digit IDs route to MistStream automatically, IP addresses and hostnames route to RDP, and `ms://` (or `mist://`) and `rdp://` prefixes force a specific protocol.
- **Shortcuts that feel like native mstsc**: `Win`, `Alt+Tab`, `Alt+F4` and `Ctrl+Esc` are forwarded to the remote machine, and mstsc-only combos such as `Ctrl+Alt+End` and `Ctrl+Alt+Break` work too.
- **Multiple tabs at once**: manage many hosts in one window. Connected RDP tabs show a green dot while MistStream tabs show a blue dot, and sessions stay alive in background tabs; middle-click a tab to close that connection.
- **Instant startup & inline vault unlock**: MistRDP opens directly to Home without blocking on a vault prompt. Keychain-remembered vaults unlock automatically, while locked cloud vaults collapse to a compact row with inline password unlock.
- **Zero-knowledge vaults with BYOS**: hosts and passwords are encrypted locally with Argon2id + AES-256-GCM before syncing through your own WebDAV / NAS (Nextcloud, Synology, Apache / nginx, etc.). No third-party cloud and zero plaintext on the server, plus in-app vault master password changes for both local and WebDAV vaults.
- **Shared multi-relay list with automatic failover**: incoming and outgoing MistStream connections share one local relay list, ranked automatically by measured latency with failover to the next relay. When empty, connect directly over LAN with `ms://IP`.
- **Host privacy controls**: Windows hosts can switch between consent popup and Home password, block local keyboard/mouse input, auto-lock Windows on disconnect, and turn off physical displays during sessions (with MistVDD).
- **In-app updates**: check for and install updates under *Settings → Advanced & Updates* (Windows and macOS). Releases are downloaded from GitHub, verified by SHA-256, and replaced in place; startup update checks can be turned off in Settings. Self-updated macOS builds do not receive the quarantine flag; the first install still needs manual approval.
- **App lock**: a separate app master password. Auto-lock is off by default; when enabled it is **suspended while any remote tab is open**.
- **Two-way clipboard, audio and folder sharing**: copy and paste text, images and files across both platforms (with foreground-window and active-tab isolation), play remote sound, and mount a local folder as a drive in the remote session.
- **Same experience on both platforms**: one UI and feature set on Windows and macOS (Apple Silicon), with Traditional Chinese and English built in.

## Screenshots

| Home (dual-pane & dual-protocol list) | Shared relay list & latency |
|---|---|
| <img src="docs/screenshots/hosts-en.png" alt="Home"> | <img src="docs/screenshots/mist-relay-en.png" alt="Shared relay list"> |
| **Settings (5-category sidebar & themes)** | **App lock** |
| <img src="docs/screenshots/settings-en.png" alt="Settings"> | <img src="docs/screenshots/lock-zh-TW.png" alt="App lock"> |
| **Traditional Chinese UI (Home)** | **Traditional Chinese UI (Settings)** |
| <img src="docs/screenshots/hosts-zh-TW.png" alt="Traditional Chinese home"> | <img src="docs/screenshots/settings-zh-TW.png" alt="Traditional Chinese settings"> |

> Screenshots use fictional sample data (RFC 5737 documentation addresses and RFC 2606 example domains).

## Self-hosting a MistStream relay

MistStream device-ID connections across networks use a self-hosted relay. Download the appropriate Linux MistRelay archive from GitHub Releases, extract it, run `sudo bash ./install-linux-systemd.sh`, and allow inbound UDP port 7701 on the VPS firewall. Follow the [MistRelay deployment guide](relay/README.md) to verify the service, configure systemd, and access the dashboard.

Open the relay bar at the bottom-left of the sidebar (or go to **Settings → Connection & Relays → Manage relays**) to add or remove IPv4 addresses and hostnames. The default port is UDP 7701; to specify a custom port, enter an address like `relay-a.example.com:8801`. Each machine keeps one shared local list used by both outgoing and incoming connections. On Windows, editing the list requests administrator authorization so the host service reads the same list.

MistRDP measures latency (RTT) at startup and when you open the relay popover. Device-ID connections automatically try the lowest-latency relay first and fail over to the next available node. Public builds ship with an empty relay list and no built-in third-party servers. For direct LAN connections without a relay, enter `ms://` followed by the MistStream host's LAN IP (optionally `:port`). Relays saved in older vault or host configs are migrated automatically into the shared list on startup.

## Download

Get the files from [Releases](https://github.com/tommy1616/mist-rdp/releases/latest):

| Platform | File |
|---|---|
| Windows x64 | `MistRDP-vX.Y.Z-windows-x64.exe` (portable, just run it) |
| macOS Apple Silicon | `MistRDP-vX.Y.Z-macos-arm64.dmg` or `.zip` |
| MistRelay (self-hosted relay) | `MistRelay-vX.Y.Z-linux-x86_64.tar.gz` / `linux-arm64.tar.gz` / Windows / macOS |

> **macOS**: the app is ad-hoc signed. On first launch, allow it in *System Settings → Privacy & Security*. To use system shortcuts such as `Cmd+Tab` inside a session, grant MistRDP access under *Privacy & Security → Accessibility*.
> **Windows**: the binary is not code-signed, so SmartScreen may warn you; choose *More info → Run anyway*. Verify the SHA-256 listed on the Release page.

## Keyboard shortcuts

MistRDP has two shortcut modes. Switch between them with the button on the right side of the title bar during a session:

- **Shortcuts: remote** (default): system shortcuts go to the remote desktop.
- **Shortcuts: local**: `Win`, `Alt+Tab`, `Alt+F4`, `Ctrl+Esc` and similar stay on your machine, while normal typing and IME input still go to the remote.

### Windows (same as native mstsc)

| Keys | Action |
|---|---|
| `Ctrl+Alt+End` | Send `Ctrl+Alt+Del` to the remote |
| `Ctrl+Alt+Break` (`Pause`) | Toggle fullscreen |
| `Ctrl+Alt+Home` | Show the top toolbar (HUD) |
| `Ctrl+Alt+Numpad +` | Remote screenshot (whole desktop) |
| `Ctrl+Alt+Numpad -` | Remote screenshot (active window) |
| `Alt+Home` | Remote Start menu (`Ctrl+Esc`) |
| `Alt+Delete` | Remote window system menu (`Alt+Space`) |
| `Alt+Insert` | Cycle remote windows in start order (`Alt+Esc`) |
| `Alt+PageUp` / `Alt+PageDown` | Switch remote apps (`Alt+Tab` / `Alt+Shift+Tab`) |
| `Pause` | Send the Pause key (never mistaken for NumLock) |
| `Ctrl+Alt+Tab` (in remote mode) | Switch **local** windows instead (a local `Alt+Tab`) |
| `Win`, `Win+E/R/D/L`, `Alt+Tab`, `Alt+F4`, `Ctrl+Esc`, `PrintScreen` | Forwarded to the remote in remote mode |

### macOS

| Keys | Action |
|---|---|
| `Ctrl+Option+Esc` | Emergency switch back to local shortcuts |
| `Cmd` → `Ctrl` | Enable "macOS: map Command to Ctrl" under *Settings → Connection & Relays* |
| `Ctrl+Alt+End` / `Home` | Remote `Ctrl+Alt+Del` / show the toolbar |

### In the interface

| Action | Result |
|---|---|
| Middle-click (scroll wheel) a tab | Close that remote connection |
| Double-click a device row (or hover and click **Connect**) | Connect with the primary protocol |
| Click a device row's secondary address | Connect immediately with the secondary protocol (MistStream or RDP) |
| Hover a device row and click `⋯` | Swap primary/secondary protocols, edit, or delete |
| `Enter` in the top search / connect bar | Quick connect (6/8-digit ID → MistStream, IP/hostname → RDP; override with `ms://`, `mist://`, or `rdp://`) |
| *Settings → Security & Lock → Lock now* | Lock the app immediately |

When you switch tabs or the window loses focus, MistRDP releases `Ctrl / Alt / Shift / Win` automatically so no key stays stuck on the remote machine.

## Features

- **Dual-pane Home & unified device list**:
  - Sidebar navigation combines *All devices*, *Recent Sessions*, and expandable per-vault group trees with live counts and a quick *Add sync source* action.
  - Each device entry can store both a MistStream ID (or LAN direct address) and an RDP address/port, with one-click protocol swapping.
  - *Recent Sessions* never stores passwords and lets you save any recent target directly into an unlocked vault.
- **Multi-tab RDP & MistStream**: connect to several hosts at once without dropping sessions when switching tabs or minimizing; green dots mark RDP tabs and blue dots mark MistStream tabs.
- **MistStream low-latency streaming**:
  - QUIC transport with NVENC / VideoToolbox hardware encode & decode, up to 120fps and True 4:4:4 crisp text.
  - Adaptive quality uses live NVENC reconfiguration (`nvEncReconfigureEncoder`, <1 ms switch) and low-buffer backpressure control for smooth recovery on constrained links.
  - Relayed sessions upgrade to direct UDP only after a confirmed hole-punch, with automatic reconnection and ghost-free remote cursor rendering.
  - Optional background Windows lock-screen auto-unlock (password/PIN stays encrypted only in the viewer's local vault and is never written to the host disk).
- **Windows Host sharing ("This computer" panel)**:
  - One switch installs, starts, or stops the unified Windows Host service, with one-click copy of the hardware-bound 8-digit Device ID (plus conflict recovery to regenerate IDs on cloned VMs).
  - Quick popover for incoming connection policy (consent popup or Home password / Home password only / consent popup only) and privacy controls (block local input, auto-lock Windows on disconnect, turn off physical displays via MistVDD), plus *Password & options* for Argon2id-hashed Home password, True 4:4:4, and MistVDD virtual display toggles.
- **Auto-hide toolbar (HUD) and true fullscreen**: the top toolbar collapses into a small pill during a session (pin it if you like) with lossless/RemoteFX toggle, audio mute, `Ctrl+Alt+Del`, remote screenshot (`Shift+Win+S`), live resolution selector, and fullscreen; fullscreen hides the custom title bar and stays in sync with OS fullscreen.
- **Dynamic resolution & HiDPI scaling**: `DRDYNVC` Display Control fits the remote desktop to window, Retina, or fullscreen dimensions with matching desktop scale factor; you can also fix a size from 1280×720 up to 4K or set custom dimensions.
- **Quality switch**: toggle between lossless 32-bit and RemoteFX low-bandwidth mode with one click.
- **Clipboard with foreground & tab isolation**: native OLE and MistStream transfer text, images, and files on Windows; macOS syncs text, PNG ↔ `CF_DIB` images, and files. Sync is restricted to the active tab while the window is in the foreground to prevent unintended background transfers.
- **Remote audio**: pure Rust `RDPSND` and `AUDIO_PLAYBACK_DVC` (PCM / ADPCM / G.711 via `cpal`), configurable per host.
- **Local folder sharing (RDPDR)**: Desktop, Downloads and Documents presets or a custom path, mounted as a remote drive.
- **5-category Settings sidebar**:
  - **General & Startup**: interface language (Traditional Chinese / English), appearance theme (System / Light / Dark), launch at login, and system tray behavior.
  - **Connection & Relays**: default RDP quick-connect port and resolution, self-signed TLS toggle, macOS Command-to-Ctrl mapping, and shared relay list management.
  - **Vaults & Sync**: per-vault OS keychain toggle, vault master password change (local and WebDAV), vault export/import, and WebDAV vault management & connection testing.
  - **Security & Lock**: App master password, idle auto-lock, Touch ID unlock (macOS), and Lock now.
  - **Advanced & Updates**: in-app GitHub Releases updater with SHA-256 verification, startup update check toggle, and local automation API settings.
- **Multiple vaults & master password changes**:
  - Client-side Argon2id + AES-256-GCM encryption, atomic writes, and up to 5 rolling local backups; optional OS keychain storage (Windows Credential Manager / macOS Keychain); per-host choice to remember password or ask on connect.
  - Change the master password of local or WebDAV vaults in place; when a remote vault's password changes, other devices prompt for the new password on sync and merge any pending local edits.
  - Create, rename and delete groups independently in each vault; hosts of a deleted group move to Ungrouped.
- **Zero-knowledge WebDAV sync**:
  - Create or connect any number of WebDAV vaults and test, sync, or lock each one independently.
  - Generate an encrypted share code: the recipient pastes it and enters the same vault password to restore the connection settings. You choose whether it includes the WebDAV password.
  - While the app is unlocked, every unlocked WebDAV vault syncs every 10 seconds, one sync per vault at a time.
  - First creation uses `If-None-Match: *`; updates use a strong `ETag` with `If-Match`. On a version conflict MistRDP fetches, merges again and retries.
  - Hosts and groups merge locally after decryption. Deleted items are kept as tombstones, so a device that was offline for a long time cannot revive deleted data.
- **Local vault & security file locations**:
  - On Windows, the local vault is stored at `%ProgramData%\MistRDP\mist-rdp.vault.json`. If empty, an existing encrypted vault is copied there while keeping the old file intact.
  - **App master password** is stored only as a hash in the local `app-security.json` and is **never synced** to WebDAV.
- **i18n**: Traditional Chinese and English built in; switch live under *Settings → General & Startup → Language*. To add a language, copy `frontend/locales/en.js`, translate it and register it. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Zero-knowledge sync flow

```text
Device A (Windows) ──┐                                ┌── Device B (macOS)
  Argon2id+AES-GCM   │    Encrypted Envelope Only     │   Argon2id+AES-GCM
  Host / Group Merge ├──────────► WebDAV ◄──────────┤   Host / Group Merge
  OS Keychain Secret ┘      (Zero Plaintext Ever)     └── OS Keychain Secret
```

See [SECURITY.md](SECURITY.md) for the full cryptographic and threat model.

## Project structure

```text
mist-rdp/
├── .github/workflows/         # CI and cross-platform release workflows
├── crates/mist-stream/        # MistStream QUIC engine (NVENC / D3D11 / VideoToolbox / adaptive quality)
├── relay/                     # Self-hosted MistRelay server (Linux systemd / Windows / macOS)
├── docs/screenshots/          # README screenshots (fictional sample data)
├── frontend/                  # Web UI (HTML / CSS / JS, no bundler)
│   ├── index.html
│   ├── style.css
│   ├── i18n.js                # tr() and language switching
│   ├── locales/               # zh-TW.js, en.js language packs
│   ├── app.js                 # main app, quick-connect parser, and RDP sessions
│   ├── mist-ui.js             # MistStream UI, host sharing card, and shared relay list
│   ├── vault-ui.js            # multi-vault UI, dual-protocol list, inline unlock, and sync
│   └── app-security.js        # app lock UI
├── src-tauri/                 # Tauri v2 + IronRDP Rust backend
│   └── src/
│       ├── main.rs            # Tauri commands & window lifecycle
│       ├── rdp.rs             # Multi-session IronRDP engine (display, audio, clipboard, RDPDR)
│       ├── mist_bridge.rs     # MistStream Host / Viewer bridge & embedded viewport layout
│       ├── relays.rs          # Shared relay list, migration and latency probes
│       ├── vault.rs           # Argon2id + AES-256-GCM vault, LWW merge & rolling backups
│       ├── profiles.rs        # WebDAV vault registry and isolated caches
│       ├── share_code.rs      # Encrypted WebDAV vault share codes
│       ├── sync.rs            # Zero-knowledge WebDAV sync engine
│       ├── app_security.rs    # App master password and idle-lock settings
│       ├── update.rs          # In-app GitHub Releases checker & SHA-256 verified updater
│       ├── ws_stream.rs       # Loopback binary RGBA dirty-rect stream (constant-time token auth)
│       ├── keyboard_hook.rs   # Windows WH_KEYBOARD_LL / macOS CGEventTap
│       ├── mac_clipboard.rs   # macOS NSPasteboard text, image & file sync
│       └── dib.rs             # Pure Rust BMP <-> Windows CF_DIB converter
├── LICENSE                    # MIT
└── SECURITY.md                # Zero-knowledge security model
```

## Building from source

Requirements: Rust `1.94+` (stable). Windows uses the built-in WebView2 runtime; macOS needs the Xcode Command Line Tools (`xcode-select --install`).

```bash
cd src-tauri
cargo test --bins
cargo build --release
```

- **Windows** produces a portable binary at `src-tauri/target/release/mist-rdp.exe`.
- **macOS** produces `src-tauri/target/release/mist-rdp`, which you can wrap in an `.app` or package with `cargo tauri build`.

## Building a release

Push a tag matching the app version, such as `v0.7.13`, to build Windows x64, macOS Apple Silicon and MistRelay (Linux x86_64 / ARM64, Windows, macOS) from the tagged public source. After the tests pass, GitHub Actions creates a release draft with the packages and SHA-256 checksums. The macOS packages are ad-hoc signed and are not notarized.

Use **Actions → Build release → Run workflow** to test packaging and download the build artifacts.

## Acknowledgements

The RDP protocol layer is built on Devolutions' [IronRDP](https://github.com/Devolutions/IronRDP). `src-tauri/vendor/` contains `ironrdp-connector` with one patch, submitted upstream as [PR #2529](https://github.com/Devolutions/IronRDP/pull/2529); the copy will be removed once it is merged.

## License

MIT — see [LICENSE](LICENSE).
