# MistVDD — Open-Source Virtual Display Driver for MistStream

`MistVDD` is a pure user-mode Windows Indirect Display Driver (**UMDF 2.27 + IddCx 1.4**, MIT licensed) built specifically for **MistStream**. It enables RDP-like dynamic arbitrary resolutions (`640x480` to `3840x2160`, `30–240 Hz`, any even pixel dimensions) without requiring physical monitors, HDMI dummy plugs, or Windows Test Signing mode.

## Safety & Design Principles

- **Pure user-mode (UMDF 2.27)**: Runs inside `WUDFHost.exe`, never in kernel space — a crash cannot BSOD Windows.
- **Zero ghost monitors on boot**: `MistVDD` starts with **0 monitors** attached. Monitors only appear while an active MistStream Viewer session requests one.
- **5-second dead-man watchdog**: The Host sends an IOCTL keepalive ping every 1 second. If the Host crashes or exits abnormally without cleanup, `MistVDD` automatically calls `IddCxMonitorDeparture` after 5 seconds so no orphan display is left behind.
- **Sleep / Resume (S3 / Modern Standby) safe**: Swapchain processing cleanly tears down on `EvtDeviceD0Exit` and resumes cleanly on `EvtDeviceD0Entry`.
- **Non-admin runtime control**: The INF applies `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;WD)` to the device interface so `mist_host.exe` can dynamically attach/resize/detach virtual displays without Administrator elevation once installed.

## Directory Layout

| File | Purpose |
| --- | --- |
| `mist_vdd_ioctl.h` | Shared C/Rust IOCTL ABI (`GUID_DEVINTERFACE_MIST_VDD`, `IOCTL_MIST_VDD_*`) |
| `mist_vdd.cpp` | UMDF 2.27 + IddCx 1.4 driver implementation |
| `mist_vdd_setup.cpp` | Minimal SetupAPI installer CLI (`install`, `uninstall`, `status`) |
| `MistVdd.inf` | INF package (`Class=Display`, `UpperFilters=IndirectKmd`, `DirId 13`) |
| `build-vdd.ps1` | Reproducible PowerShell build, `Inf2Cat`, and Authenticode signing script |
| `install-mist-vdd.bat` | One-click UAC installer (imports certificate + installs `MistVdd.inf`) |
| `uninstall-mist-vdd.bat` | One-click UAC uninstaller |

## Building Locally

Requires Visual Studio Build Tools (MSVC `x64`), Windows SDK, and Windows WDK (either installed or unpacked into `target\wdk-nuget\`):

```powershell
powershell -ExecutionPolicy Bypass -File drivers\mist-vdd\build-vdd.ps1
```

Outputs a ready-to-install package in `target\mist-vdd-out\pkg\`:

- `MistVdd.dll` (signed)
- `MistVdd.inf`
- `MistVdd.cat` (signed, `Inf2Cat /os:10_x64`)
- `MistVdd.cer` (local Code Signing cert for `Trusted Root` + `Trusted Publishers`)
- `mist_vdd_setup.exe` (signed)
- `install-mist-vdd.bat` / `uninstall-mist-vdd.bat`

## Installing (Windows 10 / 11 x64 — No Test Signing Needed)

1. Double-click `install-mist-vdd.bat` and approve the UAC prompt.
   - Installs `MistVdd.cer` into `LocalMachine\Root` and `LocalMachine\TrustedPublisher` (needed only for local/self-signed builds; not needed once signed by a publicly trusted CA / SignPath).
   - Creates the root-enumerated `Root\MistVdd` device and installs `MistVdd.inf`.
2. To uninstall cleanly at any time, double-click `uninstall-mist-vdd.bat`.

## Open-Source Code Signing (SignPath Foundation Ready)

Because `MistVDD` is a pure UMDF driver (`Class=Display` with Microsoft's inbox `IndirectKmd` filter), it does **not** require a kernel EV/WHQL attestation certificate to load cleanly on Windows 10/11 with Secure Boot enabled — a standard publicly trusted Authenticode Code Signing certificate (such as [SignPath Foundation](https://signpath.org/) for open-source projects) is sufficient.

To sign with an external CI certificate (skipping local cert generation):

```powershell
powershell -ExecutionPolicy Bypass -File drivers\mist-vdd\build-vdd.ps1 `
    -PfxPath path\to\cert.pfx `
    -PfxPassword $env:PFX_PASSWORD `
    -TimestampUrl http://timestamp.digicert.com
```

## License

MIT License — see repository root.
