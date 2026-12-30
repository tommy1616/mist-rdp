# MistRDP Local AI Automation API & CLI

MistRDP provides a local loopback (`127.0.0.1`) HTTP JSON API and thin CLI (`--ctl`) for background RDP automation. All operations run directly against MistRDP's in-memory RDP session and framebuffer—windows can be minimized, occluded, hidden in the system tray, or omitted completely (`--automation-daemon`).

## Security & Isolation

- **Loopback + Bearer Token**: Binds strictly to `127.0.0.1` and verifies `Authorization: Bearer <token>` in constant time on every route (including `/v1/health`).
- **App Lock Enforcement**: When MistRDP GUI is locked via App Lock, all API endpoints return HTTP `423` (`app_locked`) until unlocked.
- **User-Only File Permissions**: Runtime info (`automation-api.json`), settings (`automation-settings.json`), TOFU known hosts (`automation-known-hosts.json`), and audit logs (`automation-audit.jsonl`) are locked to the current Windows user SID (+ `SYSTEM`) or Unix `0600`.
- **Session Isolation**: Automation sessions use `auto-*` IDs in an isolated registry. The API cannot see, screenshot, or control manual GUI tabs.
- **No Redirection by Default**: Clipboard, drive sharing, printer redirection, and audio are disabled by default.
- **Silent Certificate Pinning (TOFU)**: On first connection to `host:port`, the server's TLS certificate SHA-256 fingerprint is stored. Subsequent connections verify it before credentials leave the wire; any change fails immediately with `cert_fingerprint_mismatch`.
- **Redacted Audit Log**: Every action is logged to `automation-audit.jsonl`. Connection passwords and `is_secret: true` text are zeroized in memory and logged as `[REDACTED]`.

## Starting the API

1. **Inside MistRDP GUI**: Settings → Advanced & Updates → **Local AI Automation API** (off by default).
2. **Headless daemon (no GUI window)**:
   ```powershell
   MistRDP.exe --automation-daemon [--port 0] [--data-dir <dir>]
   ```
Runtime connection info is written to `%APPDATA%\pw.shxj.mistrdp\automation-api.json` (Windows) or `~/Library/Application Support/pw.shxj.mistrdp/automation-api.json` (macOS):
```json
{
  "api_version": "1",
  "url": "http://127.0.0.1:54321",
  "port": 54321,
  "token": "<64-hex>",
  "pid": 12345,
  "mode": "gui"
}
```

## HTTP API (`v1`)

All endpoints require `Authorization: Bearer <token>`.

| Method & Path | Description |
|---|---|
| `GET /v1/health` | Returns `api_version`, `app_version`, `pid`, `mode`, and open automation `sessions` |
| `GET /v1/sessions` | Lists open automation sessions |
| `POST /v1/sessions` | Connects RDP session (`host`, `port=3389`, `username`, `domain?`, `password_file` \| `credential_target` \| `password`, `width=1920`, `height=1080`, `scale=100`, `expected_fingerprint?`, `timeout_ms=20000`) |
| `GET /v1/sessions/{id}` | Returns session status, resolution, `frame_seq`, `cert_fingerprint`, or error |
| `DELETE /v1/sessions/{id}` | Disconnects and closes the session |
| `POST /v1/sessions/{id}/screenshot` | Captures remote framebuffer as lossless PNG (`region?: {x,y,width,height}`, `hide_cursor=true`, `output_path?`, `return_base64?`) in remote pixel coordinates |
| `POST /v1/sessions/{id}/wait_stable` | Waits until pixels are unchanged for `stable_ms` (default `400`, `timeout_ms=10000`, `region?`) |
| `POST /v1/sessions/{id}/wait_for_change` | Waits until pixels differ from baseline (`since_seq?`, `timeout_ms=10000`, `region?`) |
| `POST /v1/sessions/{id}/mouse` | `action`: `move`, `click`, `double_click`, `down`, `up`, `drag` (`to_x`, `to_y`, `steps?`, `duration_ms?`), `wheel` (`delta_y?`, `delta_x?`), `button`: `left`\|`right`\|`middle` |
| `POST /v1/sessions/{id}/keyboard/text` | Types UTF-16 Unicode text (including Chinese) directly over RDP (`text`, `is_secret=false`, `delay_ms=0`) |
| `POST /v1/sessions/{id}/keyboard/combo` | Sends remote-only key combos (`keys: ["Alt","Tab"]` or `combo: "Ctrl+Alt+End"`): supports `Win`, `Alt+Tab`, `Win+L`, `Ctrl+Alt+Del`, `Ctrl+Alt+End`, F1–F12, arrows, etc. |
| `DELETE /v1/known-hosts/{host:port}` | Clears a stored TOFU certificate fingerprint after intentional server cert rotation |

## Connection Error Codes

- `auth_failed`: Wrong username/password, expired password, or disabled account
- `account_locked`: Account locked out (`0xC0000234`)
- `no_remote_permission`: Account lacks Remote Desktop logon rights (`0xC000015B` / access denied)
- `host_unreachable`: DNS lookup failed, TCP refused, unreachable, or timed out
- `cert_fingerprint_mismatch`: Remote TLS certificate fingerprint changed
- `credential_error`: Missing or unreadable `password_file` / Windows Credential Manager entry
- `rdp_error`: Other RDP protocol error

## CLI Examples (`MistRDP.exe --ctl ...`)

Plaintext `--password` flags are rejected on the command line; always use `--password-file`, `--credential-target`, or `--password-stdin`.

```powershell
MistRDP.exe --ctl health
MistRDP.exe --ctl connect --host 192.168.1.50 --user testuser --credential-target MistRDP/test --width 1920 --height 1080 --scale 100
MistRDP.exe --ctl wait-stable --session auto-xxxxxxxxxxxx --stable-ms 400 --timeout-ms 10000
MistRDP.exe --ctl screenshot --session auto-xxxxxxxxxxxx --out shot.png --hide-cursor
MistRDP.exe --ctl screenshot --session auto-xxxxxxxxxxxx --out crop.png --region 100,120,640,480
MistRDP.exe --ctl mouse --session auto-xxxxxxxxxxxx --action click --x 420 --y 310 --button left
MistRDP.exe --ctl mouse --session auto-xxxxxxxxxxxx --action drag --x 100 --y 100 --to-x 500 --to-y 300
MistRDP.exe --ctl type --session auto-xxxxxxxxxxxx --text "你好 MistRDP"
"MySecretPass" | MistRDP.exe --ctl type --session auto-xxxxxxxxxxxx --text-stdin --secret
MistRDP.exe --ctl combo --session auto-xxxxxxxxxxxx Alt+Tab
MistRDP.exe --ctl combo --session auto-xxxxxxxxxxxx Ctrl+Alt+End
MistRDP.exe --ctl disconnect --session auto-xxxxxxxxxxxx
```
