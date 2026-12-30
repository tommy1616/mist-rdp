# MistRDP Local AI Automation API & CLI

MistRDP provides a local loopback (`127.0.0.1`) HTTP JSON API and thin CLI (`--ctl`) for background automation over two protocols:

- **`rdp`** (default): sessions use MistRDP's in-memory RDP connection and framebuffer—windows can be minimized, occluded, hidden in the system tray, or omitted completely (`--automation-daemon`).
- **`ms`** (MistStream, Windows only): a windowless viewer connects to a MistStream host and drives **the remote user's currently active desktop** over the same QUIC/MistStream protocol as the GUI viewer. No window, keyboard hook or local cursor movement is created; every pixel comes from the host's compressed video stream.

Both protocols share the same routes, session registry (`auto-*` IDs), authentication, audit log and error envelope.

## Security & Isolation

- **Loopback + Bearer Token**: Binds strictly to `127.0.0.1` and verifies `Authorization: Bearer <token>` in constant time on every route (including `/v1/health`).
- **App Lock Enforcement**: When MistRDP GUI is locked via App Lock, all API endpoints return HTTP `423` (`app_locked`) until unlocked. This includes `GET`/`DELETE` and requests that are waiting for consent; a consent wait already in flight in the headless task keeps its own host-side timer.
- **User-Only File Permissions**: Runtime info (`automation-api.json`), settings (`automation-settings.json`), TOFU known hosts (`automation-known-hosts.json`), and audit logs (`automation-audit.jsonl`) are locked to the current Windows user SID (+ `SYSTEM`) or Unix `0600`.
- **Session Isolation**: Automation sessions use `auto-*` IDs in an isolated registry. The API cannot see, screenshot, or control manual GUI tabs.
- **No Redirection by Default (RDP)**: Clipboard, drive sharing, printer redirection, and audio are disabled by default.
- **MistStream transport restrictions**: automation sessions never enable clipboard, file transfer, audio or privacy screen. Only the remote desktop video, cursor-shape/control metadata and input streams are used.
- **Silent Certificate Pinning (TOFU, RDP)**: On first connection to `host:port`, the server's TLS certificate SHA-256 fingerprint is stored. Subsequent connections verify it before credentials leave the wire; any change fails immediately with `cert_fingerprint_mismatch`.
- **Redacted Audit Log**: Every action is logged to `automation-audit.jsonl`. Connection passwords and `is_secret: true` text are zeroized in memory and logged as `[REDACTED]`. Connection audits record `protocol`, `password_source`, `consent_result` and `view_only`.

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
| `GET /v1/sessions` | Lists open automation sessions (each with `protocol`, `view_only`, state, errors and consent/logon fields) |
| `POST /v1/sessions` | Connects an RDP or MistStream session (see below). `protocol` defaults to `"rdp"` |
| `GET /v1/sessions/{id}` | Returns session `state`, `protocol`, `view_only`, dimensions, `frame_seq`, `logon_notice`, `consent_expires_in_ms`, error fields, etc. |
| `DELETE /v1/sessions/{id}` | Disconnects and closes the session. For MistStream this also cancels a pending consent popup on the remote host |
| `POST /v1/sessions/{id}/screenshot` | Captures the latest framebuffer as lossless PNG (`region?: {x,y,width,height}`, `hide_cursor=true`, `output_path?`, `return_base64?`) in remote pixel coordinates |
| `POST /v1/sessions/{id}/wait_stable` | Waits until pixels are unchanged for `stable_ms` (default `400`, `timeout_ms=10000`, `region?`) |
| `POST /v1/sessions/{id}/wait_for_change` | Waits until pixels differ from baseline (`since_seq?`, `timeout_ms=10000`, `region?`) |
| `POST /v1/sessions/{id}/mouse` | `action`: `move`, `click`, `double_click`, `down`, `up`, `drag` (`to_x`, `to_y`, `steps?`, `duration_ms?`), `wheel` (`delta_y?`, `delta_x?`), `button`: `left`\|`right`\|`middle` |
| `POST /v1/sessions/{id}/keyboard/text` | Types Unicode text (including Chinese) directly on the remote side (`text`, `is_secret=false`, `delay_ms=0`) |
| `POST /v1/sessions/{id}/keyboard/combo` | Sends remote-only key combos (`keys: ["Alt","Tab"]` or `combo: "Ctrl+Alt+End"`): supports `Win`, `Alt+Tab`, `Win+L`, `Ctrl+Alt+Del`, `Ctrl+Alt+End`, F1–F12, arrows, etc. |
| `DELETE /v1/known-hosts/{host:port}` | Clears a stored TOFU certificate fingerprint after intentional server cert rotation (RDP) |

### `POST /v1/sessions` body

Common fields:

- `protocol`: `"rdp"` (default) or `"ms"`.
- `wait`: default `true`. See “Waiting for connection / consent” below.
- `timeout_ms`: connect wait budget (default `20000`).
- `password_file` / `credential_target` / `password`: credential sources. `password` is accepted only in the local HTTP body, never on the CLI command line.

RDP fields (rejected with `field_not_supported_for_ms` when `protocol` is `"ms"`):
`host`, `port=3389`, `username`, `domain?`, `width=1920`, `height=1080`, `scale=100`, `expected_fingerprint?`, `clipboard_enabled`, `audio_enabled`.

MistStream fields (rejected with `field_not_supported_for_rdp` when `protocol` is `"rdp"`):
`device_id` (6 or 8 digits) **or** `direct` (`IP:port`; a bare IP uses port `7700`), `relays` (optional ordered relay candidates). Exactly one of `device_id` / `direct` is required.

- When `relays` is omitted for a `device_id`, the relay list configured in the app is used. A LAN discovery shortcut (same code path as the GUI) is tried before relays.
- `password_file` / `credential_target` / `password` are the optional Home Password. **Omitting all three selects the consent flow** (the remote user is asked to approve).
- When a Home Password is supplied and rejected, the API returns `auth_failed` (or `locked_out`) and never opens a consent popup on the remote host.

Response fields for `POST /v1/sessions` and `GET /v1/sessions/{id}` include:
`ok`, `session_id`, `protocol`, `state`, `host`, `port`, `username`, `width`, `height`, `scale`, `view_only`, `frame_seq`, `cert_fingerprint`, `logon_notice`, `consent_expires_in_ms`, `error_code`, `error_message`. `POST` also returns `ok: true` on success; errors use the standard envelope.

### Session states

| State | Meaning |
|---|---|
| `connecting` | Dialing / authenticating / opening the video stream (RDP connecting; MS initial or reconnect in progress) |
| `awaiting_consent` | MistStream only: the remote host is showing a consent popup; `consent_expires_in_ms` counts down the host-side timeout |
| `connected` | Session is usable. RDP `connected` may also carry `logon_notice` (see below) |
| `reconnecting` | MistStream only: the video link dropped after a successful session and is being re-established |
| `error` | Terminal failure; `error_code` and `error_message` are set. With `wait=false` the record stays queryable until `DELETE` |
| `disconnected` | Closed normally / by caller / by remote host |

### Waiting for connection / consent

- **RDP `wait=true` (default)**: behaves as before—waits until the RDP session reaches `connected` (then up to 3 s for the first frame) or fails/times out.
- **RDP `wait=false`**: returns immediately with `session_id` and `state: "connecting"`; poll `GET /v1/sessions/{id}`.
- **MistStream `wait=true`**: waits until approved (`connected`), denied (`consent_denied`), timed out (`consent_timeout`), or another terminal error. While the session is `awaiting_consent`, the wait deadline is automatically extended to the host's consent deadline plus a 2 s buffer (capped at 180 s from the request) even when the caller's `timeout_ms` is smaller.
- **MistStream `wait=false`**: returns immediately with `session_id` and the current state. Poll `GET /v1/sessions/{id}` to observe `awaiting_consent` → `connected` / `error`.
- **Cancellation**: in either mode `DELETE /v1/sessions/{id}` cancels a pending consent request. The API sends the client Cancel message, closes the QUIC connection, and the remote host dismisses its consent popup. For `wait=true` the caller does not receive `session_id` until the request settles, so use `wait=false` when it needs to cancel by ID.

## MistStream (`protocol: "ms"`) details

- **What it controls**: the desktop the remote user is currently using (their active MistStream session/monitor). Automation never asks the host to change resolution, switch monitors or toggle privacy screen; it is a passive viewer plus input injection.
- **Video & screenshots**: frames come from the host's compressed H.264 stream. The headless viewer decodes with Media Foundation DXVA (NV12 readback) when available and falls back automatically to OpenH264 software decoding if DXVA initialization fails or after repeated hardware decode misses (requesting a keyframe when it does). Both main and aux pictures of AVC444v2 streams are decoded and reconstructed; plain 4:2:0 streams work too. The latest complete picture is kept in YUV with a monotonically increasing `frame_seq`; RGBA conversion happens only when `screenshot`, `wait_stable` or `wait_for_change` needs pixels.
- **Quality / frame rate**: starts at the same default preset as the GUI viewer (full-quality 4:4:4). Frame rate is bounded by the remote host's own configured capture rate (typically 60 fps or lower); automation does not request a higher rate and never sends resize requests.
- **`hide_cursor` for MistStream**: the compressed desktop video does **not** include the cursor. MistStream sends cursor *shapes* on a separate control stream and does not send an absolute remote cursor position with frames, so automation screenshots never contain the cursor. `hide_cursor: true` and `hide_cursor: false` therefore return identical pixels for `ms`; the request field is accepted and echoed for compatibility but has no effect. (RDP keeps its existing cursor compositing/hiding behaviour.)
- **Input coordinates**: all mouse coordinates are **remote pixels** relative to the current video frame (`width` × `height` reported by the session, clamped to that range) and are converted to MistStream's normalized 0..65535 coordinates. Click/wheel batches put the `EV_MOVE` and `EV_BUTTON`/`EV_WHEEL` packets on the ordered input stream back-to-back so the host pairs the button with that coordinate.
- **Keyboard**: `keyboard/text` sends Unicode text as MistStream `EV_UNICODE` packets (CJK works); `\n`/`\r\n`/`\t` are sent as Enter/Tab key events. `keyboard/combo` sends scancode down/up packets in order; `Ctrl+Alt+Del` is sent as the host's special `EV_SPECIAL_COMBO` (same as the GUI HUD) because plain scancodes cannot reach the secure desktop.
- **Button mapping**: API buttons are `left`/`right`/`middle`; MistStream `EV_BUTTON` codes are `0=left, 1=right, 2=middle` (matching the GUI viewer).
- **Stuck key safety**: held keys and buttons are tracked per session and released (individual key-up/button-up packets plus `EV_RELEASE_ALL`) on `DELETE`, connection loss, and any mid-drag or mid-sequence input error. The host also releases anything held when the input stream closes.
- **View-only**: if the remote user chose “view only”, the session reports `view_only: true`; `screenshot`, `wait_stable` and `wait_for_change` keep working, while `mouse`, `keyboard/text` and `keyboard/combo` return HTTP `403` with `error_code: "view_only"`.
- **Reconnection**: after a session has connected, an unexpected drop (not a normal/host-requested close) starts the reconnect loop with backoff delays of 1, 2, 4, 8 and 10 seconds (five attempts; a password-based or token-based reconnect is possible only when there is a password or a host-issued reconnect token from the previous approval).
  - Failed dial attempts while reconnecting also consume the remaining backoff slots and retry; the session fails with `host_unreachable` only after all attempts are used. A failure on the very first connection is still reported immediately.
  - The attempt counter resets only when the reconnected stream produces a decoded frame (not merely when authentication succeeds), so repeated healthy reconnects get a fresh backoff budget while a session that authenticates but never renders cannot loop forever.
  - A password-less session reconnects with `interactive=true` and its reconnect token. If the host answers with `Challenge` or `PendingConsent`, the token was not accepted; the client immediately sends Cancel, closes the connection, and the session ends as `disconnected` with `error_message` saying a new connection and fresh consent are required (`auth_result: "reconnect_token_rejected"`). It does not keep retrying. Note: the existing host protocol spawns the consent popup just before sending `Challenge` (`host_runner.rs`), so the remote screen may still flash a consent popup briefly before the Cancel arrives; the host protocol is intentionally unchanged.
  - If a password-less session has no reconnect token (or a session has neither password nor token), an unexpected drop is not retried; it becomes `disconnected`.
- **Platform**: `ms` is implemented for Windows hosts. On macOS, `POST /v1/sessions` with `protocol: "ms"` returns HTTP `501` `unsupported_platform` (the binary still builds on macOS).

### MistStream error codes

| Code | HTTP | Meaning / extra fields |
|---|---|---|
| `consent_denied` | 403 | Remote user pressed Deny (or equivalent) |
| `consent_timeout` | 504 | Consent popup expired / host reported consent timeout |
| `auth_failed` | 401 | Home Password rejected, or host policy refuses this auth method (e.g. password-only / locked host) |
| `locked_out` | 429 | Too many wrong passwords or consent requests. Response carries `retry_after_secs` with the remaining seconds |
| `host_offline` | 502 | Relay reported the device offline |
| `host_unreachable` | 502 | Direct dial failed/timed out, relay connection failed, or device not found on LAN with no relay |
| `unsupported_platform` | 501 | `protocol: "ms"` on a non-Windows host |
| `invalid_request`, `invalid_device_id`, `invalid_direct`, `field_not_supported_for_ms`, `field_not_supported_for_rdp`, `invalid_protocol` | 400 | Request validation |
| `credential_error` | 400 | Unreadable `password_file` / Windows Credential Manager entry |

Consent requests are never retried automatically.

Audit `consent_result` values for `connect`: `password_ok`, `password_rejected`, `locked_out`, `auth_failed`, `consent_approved_full`, `consent_approved_view_only`, `consent_denied`, `consent_timeout`, `reconnect_token`, `host_offline`, `host_unreachable`.

## RDP: waiting for the remote user to allow logon

An RDP server has no MistStream-style consent popup API, but when another user is signed in on the remote Windows computer, a new logon can trigger a server-side notice/prompt (“Another user is signed in — continue?”) that the already signed-in user answers on the remote screen.

- The RDP session maps `ActiveStageOutput::LogonErrors` (`TS_LOGON_ERRORS_INFO`, MS-RDPBCGR 2.2.10.1.1.4.1.1) onto the session summary for **automation (`automation: true`) sessions only**. Manual GUI RDP tabs keep their original behaviour: the notification is only logged as a warning and the connection/screen stays up so the user can retry a password, change an expired password or answer a server prompt.
  - Waiting/informational notifications set `logon_notice`: `session_continue` (`LOGON_MSG_SESSION_CONTINUE`), `bump_options` (`LOGON_MSG_BUMP_OPTIONS`), `session_busy_options` (`LOGON_MSG_SESSION_BUSY_OPTIONS`), `reconnect_options` (`LOGON_MSG_RECONNECT_OPTIONS`).
  - Warnings, password-change and unclassified notifications stay connected and only update `logon_notice`: `LOGON_WARNING` / `error_data = LOGON_WARNING` → `logon_warning`; `LOGON_FAILED_UPDATE_PASSWORD` or `STATUS_PASSWORD_MUST_CHANGE` (`0xC0000224`) → `password_change_required`; `STATUS_PASSWORD_EXPIRED` (`0xC0000071`) → `password_expired`; `LOGON_FAILED_OTHER` → `logon_failed_other`; any other NTSTATUS → `ntstatus_0x........`. `error_data` (`LOGON_WARNING`, `LOGON_FAILED_BAD_PASSWORD`, `LOGON_FAILED_UPDATE_PASSWORD`, `LOGON_FAILED_OTHER`) is evaluated before the notification type, so warning-class data never ends the transfer.
  - Only definite rejections end an automation session: `LOGON_MSG_DISCONNECT_REFUSED` → error code `consent_denied` (HTTP 403 when observed during `POST /v1/sessions`); `LOGON_MSG_NO_PERMISSION`, `ERROR_CODE_ACCESS_DENIED` and `STATUS_LOGON_TYPE_NOT_GRANTED` (`0xC000015B`) / `STATUS_ACCESS_DENIED` (`0xC0000022`) → `no_remote_permission`; `STATUS_LOGON_FAILURE` (`0xC000006D`), `STATUS_WRONG_PASSWORD` (`0xC000006A`), `STATUS_ACCOUNT_DISABLED` (`0xC0000072`) and `ACCESS_DENIED` with `LOGON_FAILED_BAD_PASSWORD` → `auth_failed`; `STATUS_ACCOUNT_LOCKED_OUT` (`0xC0000234`) → `account_locked`.
  - `logon_notice` is cleared when the server reports logon complete (`SaveSessionInfo { logon_complete: true }`) or `LOGON_MSG_SESSION_TERMINATE`.
- The session state remains `connected` while `logon_notice` is set, so `screenshot`, `wait_stable`, `wait_for_change`, `mouse` and `keyboard/*` keep working; the caller can inspect the remote prompt and choose to click “Yes” itself. **The API never clicks “Yes” for you**, because that could sign out the user who is already working.
- `wait` applies to RDP as described above; the default behaviour is unchanged.

**Unverified detail**: the mapping above is derived from ironrdp-pdu's protocol types and has unit-test coverage, but which exact notifications Windows sends for the real “other user signed in” prompt (and whether some servers instead close with a generic error) has not been verified against a live RDP host in this work. Treat `logon_notice` values as best-effort until validated on a real multi-session Windows host.

## RDP error codes (existing)

- `auth_failed`: Wrong username/password, expired password, or disabled account
- `account_locked`: Account locked out (`0xC0000234`)
- `no_remote_permission`: Account lacks Remote Desktop logon rights (`0xC000015B` / access denied)
- `consent_denied`: RDP `DisconnectRefused` logon notification
- `host_unreachable`: DNS lookup failed, TCP refused, unreachable, or timed out
- `cert_fingerprint_mismatch`: Remote TLS certificate fingerprint changed
- `credential_error`: Missing or unreadable `password_file` / Windows Credential Manager entry
- `rdp_error`: Other RDP protocol error

## CLI Examples (`MistRDP.exe --ctl ...`)

Plaintext `--password` flags are rejected on the command line; always use `--password-file`, `--credential-target`, or `--password-stdin`.

```powershell
MistRDP.exe --ctl health
MistRDP.exe --ctl connect --host 192.168.1.50 --user testuser --credential-target MistRDP/test --width 1920 --height 1080 --scale 100
# MistStream: device ID using the app's configured relays, return immediately and poll
MistRDP.exe --ctl connect --protocol ms --device-id 12345678 --no-wait
# MistStream: direct LAN address with Home Password file (omit password flags to ask the remote user)
MistRDP.exe --ctl connect --protocol ms --direct 192.168.1.50:7700 --password-file pw.txt
# MistStream with explicit relays (repeatable) and consent flow (no password)
MistRDP.exe --ctl connect --protocol ms --device-id 12345678 --relay relay-a.invalid --relay relay-b.invalid
MistRDP.exe --ctl status --session auto-xxxxxxxxxxxx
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

`--ctl connect` options: `--protocol rdp|ms` (default `rdp`), `--host/--port/--user/--domain/--width/--height/--scale/--fingerprint` (RDP only), `--device-id/--direct/--relay` (MS only; `--relay` may be repeated), `--password-file`, `--credential-target`, `--password-stdin`, `--timeout-ms`, `--no-wait`.
