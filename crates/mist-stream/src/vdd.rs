//! Rust userspace client for MistStream Virtual Display Driver (MistVDD).
//!
//! Communicates with the UMDF2 + IddCx 1.4 driver (`drivers/mist-vdd/mist_vdd.cpp`) via SetupAPI
//! device interface enumeration and `DeviceIoControl`.
//!
//! Safety guarantees:
//! - Maintains a 1-second background heartbeat (`IOCTL_MIST_VDD_PING`); if Host crashes or is
//!   killed, the driver's built-in 5-second watchdog automatically removes the virtual monitor.
//! - Switches to Virtual Display Only at `(0, 0)` while streaming (without `SDC_SAVE_TO_DATABASE`),
//!   so all open windows, taskbar, and desktop icons reflow cleanly onto the exact Viewer resolution
//!   instead of spawning an empty secondary extended screen.
//! - Cleanly removes the virtual monitor on `Drop` (`IOCTL_MIST_VDD_REMOVE_ALL`) and restores
//!   Windows' saved physical display configuration (`SDC_USE_DATABASE_CURRENT`).

use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_PROB, CM_PROB_DISABLED, CR_SUCCESS,
    DICD_GENERATE_ID, DICS_FLAG_GLOBAL, DIF_REGISTERDEVICE, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
    DIREG_DRV, DN_HAS_PROBLEM, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    SP_DEVINFO_DATA, SPDRP_CONFIGFLAGS, SPDRP_HARDWAREID, SetupDiCallClassInstaller,
    SetupDiCreateDeviceInfoList, SetupDiCreateDeviceInfoW, SetupDiDestroyDeviceInfoList,
    SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW, SetupDiGetINFClassW,
    SetupDiOpenDevRegKey, SetupDiSetDeviceRegistryPropertyW,
};
use windows::Win32::Devices::Display::{
    DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_HEADER,
    DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_SOURCE_DEVICE_NAME,
    DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS,
    QueryDisplayConfig, SDC_ALLOW_CHANGES, SDC_APPLY, SDC_TOPOLOGY_EXTEND,
    SDC_USE_DATABASE_CURRENT, SDC_USE_SUPPLIED_DISPLAY_CONFIG, SetDisplayConfig,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, FreeLibrary, GetLastError, HANDLE, HMODULE, HWND,
    INVALID_HANDLE_VALUE, POINTL, WIN32_ERROR,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, IDXGIFactory1,
};
use windows::Win32::Graphics::Gdi::{
    CDS_NORESET, CDS_SET_PRIMARY, CDS_TYPE, ChangeDisplaySettingsExW, DEVMODEW,
    DISP_CHANGE_SUCCESSFUL, DM_DISPLAYFREQUENCY, DM_PELSHEIGHT, DM_PELSWIDTH, DM_POSITION,
    ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Registry::{KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegQueryValueExW};
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use windows::core::{BOOL, GUID, PCSTR, PCWSTR, w};

use crate::host_log::{herr, hlog};

pub const BUNDLED_VDD_VERSION: &str = "1.0.7.0";

const EMBEDDED_VDD_DLL: &[u8] = include_bytes!("../assets/mist-vdd/MistVdd.dll");
const EMBEDDED_VDD_INF: &[u8] = include_bytes!("../assets/mist-vdd/MistVdd.inf");
const EMBEDDED_VDD_CAT: &[u8] = include_bytes!("../assets/mist-vdd/MistVdd.cat");
const EMBEDDED_VDD_CER: &[u8] = include_bytes!("../assets/mist-vdd/MistVdd.cer");

const GUID_DEVCLASS_DISPLAY: GUID =
    GUID::from_u128(0x4d36e968_e325_11ce_bfc1_08002be10318);
const MIST_VDD_HARDWARE_ID: &str = "Root\\MistVdd";
const INSTALLFLAG_FORCE: u32 = 0x0000_0001;
const CONFIGFLAG_DISABLED: u32 = 0x0000_0001;

const DISPLAYCONFIG_PATH_ACTIVE: u32 = 0x0000_0001;
const DISPLAYCONFIG_PATH_MODE_IDX_INVALID: u32 = 0xFFFF_FFFF;

/// Matches `GUID_DEVINTERFACE_MIST_VDD` in `drivers/mist-vdd/mist_vdd_ioctl.h`:
/// `{7E6A91C4-5B2F-4D88-9A1E-3F8C2D4A1B09}`
pub const GUID_DEVINTERFACE_MIST_VDD: GUID =
    GUID::from_u128(0x7e6a91c4_5b2f_4d88_9a1e_3f8c2d4a1b09);

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const METHOD_BUFFERED: u32 = 0;
const FILE_ANY_ACCESS: u32 = 0;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const IOCTL_MIST_VDD_PING: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_MIST_VDD_SET_DISPLAY: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);
pub const IOCTL_MIST_VDD_REMOVE_ALL: u32 =
    ctl_code(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS);

pub const MIST_VDD_ABI_VERSION: u32 = 1;
pub const MIST_VDD_FLAG_ENABLE: u32 = 1 << 0;
pub const MIST_VDD_FLAG_SET_RENDER_ADAPTER: u32 = 1 << 1;

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MistVddDisplayReq {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub flags: u32,
    pub reserved0: u32,
    pub reserved1: i32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MistVddStatus {
    pub version: u32,
    pub active: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub generation: u32,
    pub os_adapter_luid_low: u32,
    pub os_adapter_luid_high: i32,
    pub os_target_id: u32,
    pub reserved: u32,
}

#[derive(Clone, Debug)]
pub struct VddDisplayTarget {
    pub device_name: String,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub generation: u32,
}

/// Clamp arbitrary viewer dimensions into valid even MistVDD bounds (`640x480` .. `3840x2160`).
pub fn clamp_vdd_dims(w: u32, h: u32) -> (u32, u32) {
    let cw = (w.clamp(640, 3840) & !1).max(640);
    let ch = (h.clamp(480, 2160) & !1).max(480);
    (cw, ch)
}

/// Enumerate the MistVDD device interface path via SetupAPI (`\\?\root#mistvdd#...`).
pub fn find_device_path() -> Option<Vec<u16>> {
    unsafe {
        let dev_info = SetupDiGetClassDevsW(
            Some(&GUID_DEVINTERFACE_MIST_VDD),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
        .ok()?;
        if dev_info.is_invalid() {
            return None;
        }

        let mut iface = SP_DEVICE_INTERFACE_DATA {
            cbSize: std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };

        let result = if SetupDiEnumDeviceInterfaces(
            dev_info,
            None,
            &GUID_DEVINTERFACE_MIST_VDD,
            0,
            &mut iface,
        )
        .is_ok()
        {
            let mut req_bytes = 0u32;
            let _ = SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface,
                None,
                0,
                Some(&mut req_bytes),
                None,
            );
            if req_bytes >= std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 {
                let mut buf = vec![0u8; req_bytes as usize];
                let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
                (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                if SetupDiGetDeviceInterfaceDetailW(
                    dev_info,
                    &iface,
                    Some(detail),
                    req_bytes,
                    None,
                    None,
                )
                .is_ok()
                {
                    let path_ptr = &(*detail).DevicePath as *const u16;
                    let mut len = 0usize;
                    while *path_ptr.add(len) != 0 {
                        len += 1;
                    }
                    let mut wide = Vec::with_capacity(len + 1);
                    wide.extend_from_slice(std::slice::from_raw_parts(path_ptr, len));
                    wide.push(0);
                    Some(wide)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let _ = SetupDiDestroyDeviceInfoList(dev_info);
        result
    }
}

/// Fast non-intrusive check whether MistVDD is installed and active on this host.
pub fn is_installed() -> bool {
    find_device_path().is_some()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VddDriverProbe {
    pub device_present: bool,
    pub device_disabled: bool,
    pub interface_active: bool,
    pub installed_version: Option<String>,
    pub bundled_version: &'static str,
    pub needs_upgrade: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VddInstallOutcome {
    pub installed_version: Option<String>,
    pub interface_active: bool,
    pub reboot_required: bool,
}

pub fn parse_driver_version(version: &str) -> Option<[u32; 4]> {
    let trimmed = version.trim().trim_start_matches(['v', 'V']);
    let mut parts = [0u32; 4];
    let mut count = 0usize;
    for seg in trimmed.split('.') {
        if count >= 4 || seg.is_empty() {
            return None;
        }
        parts[count] = seg.parse::<u32>().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some(parts)
}

pub fn is_version_older(installed: &str, target: &str) -> bool {
    match (parse_driver_version(installed), parse_driver_version(target)) {
        (Some(cur), Some(want)) => cur < want,
        (None, Some(_)) => true,
        _ => false,
    }
}

pub fn parse_inf_driver_version(inf_text: &str) -> Option<String> {
    for line in inf_text.lines() {
        let code = line.split(';').next().unwrap_or("").trim();
        let Some((lhs, rhs)) = code.split_once('=') else {
            continue;
        };
        if lhs.trim().eq_ignore_ascii_case("DriverVer") {
            let ver = rhs.split(',').nth(1)?.trim();
            if parse_driver_version(ver).is_some() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

pub fn compute_needs_upgrade(
    device_present: bool,
    device_disabled: bool,
    interface_active: bool,
    installed_version: Option<&str>,
    bundled_version: &str,
) -> bool {
    let _ = interface_active;
    if !device_present || device_disabled {
        return false;
    }
    match installed_version {
        Some(v) => is_version_older(v, bundled_version),
        None => true,
    }
}

fn is_device_disabled(
    dev_info: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
) -> bool {
    unsafe {
        let mut status = CM_DEVNODE_STATUS_FLAGS(0);
        let mut problem = CM_PROB(0);
        if CM_Get_DevNode_Status(&mut status, &mut problem, dev_data.DevInst, 0) == CR_SUCCESS
            && (status.0 & DN_HAS_PROBLEM.0) != 0
            && problem == CM_PROB_DISABLED
        {
            return true;
        }
        let mut flags = 0u32;
        let bytes = std::slice::from_raw_parts_mut(
            &mut flags as *mut u32 as *mut u8,
            std::mem::size_of::<u32>(),
        );
        if SetupDiGetDeviceRegistryPropertyW(
            dev_info,
            dev_data,
            SPDRP_CONFIGFLAGS,
            None,
            Some(bytes),
            None,
        )
        .is_ok()
            && (flags & CONFIGFLAG_DISABLED) != 0
        {
            return true;
        }
        false
    }
}

fn device_has_mist_vdd_hwid(
    dev_info: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
) -> bool {
    let mut buf = vec![0u16; 512];
    let byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            dev_info,
            dev_data,
            SPDRP_HARDWAREID,
            None,
            Some(std::slice::from_raw_parts_mut(
                buf.as_mut_ptr() as *mut u8,
                byte_len as usize,
            )),
            None,
        )
        .is_ok()
    };
    if !ok {
        return false;
    }
    let mut i = 0usize;
    while i < buf.len() && buf[i] != 0 {
        let start = i;
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        let s = String::from_utf16_lossy(&buf[start..i]);
        if s.eq_ignore_ascii_case(MIST_VDD_HARDWARE_ID) {
            return true;
        }
        i += 1;
    }
    false
}

fn read_device_driver_version(
    dev_info: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    dev_data: &SP_DEVINFO_DATA,
) -> Option<String> {
    unsafe {
        let hkey = SetupDiOpenDevRegKey(
            dev_info,
            dev_data,
            DICS_FLAG_GLOBAL.0,
            0,
            DIREG_DRV,
            KEY_READ.0,
        )
        .ok()?;
        if hkey.is_invalid() {
            return None;
        }
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut buf = [0u16; 128];
        let mut cb = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let rc = RegQueryValueExW(
            hkey,
            w!("DriverVersion"),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut cb),
        );
        let _ = RegCloseKey(hkey);
        if rc != ERROR_SUCCESS || reg_type != REG_SZ || cb < 2 {
            return None;
        }
        let units = (cb as usize / 2).min(buf.len());
        let len = buf[..units]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(units);
        let s = String::from_utf16_lossy(&buf[..len]).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

/// Probe the local Windows PnP display class for `Root\MistVdd`, its installed driver version,
/// whether its UMDF device interface is online, and whether an upgrade to the bundled driver is needed.
pub fn probe_driver() -> VddDriverProbe {
    let interface_active = is_installed();
    let mut device_present = false;
    let mut all_present_disabled = true;
    let mut lowest_version: Option<String> = None;
    let mut missing_version = false;

    unsafe {
        if let Ok(dev_info) = SetupDiGetClassDevsW(
            Some(&GUID_DEVCLASS_DISPLAY),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT,
        ) {
            if !dev_info.is_invalid() {
                let mut dev_data = SP_DEVINFO_DATA {
                    cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                    ..Default::default()
                };
                let mut idx = 0u32;
                while SetupDiEnumDeviceInfo(dev_info, idx, &mut dev_data).is_ok() {
                    idx += 1;
                    if !device_has_mist_vdd_hwid(dev_info, &dev_data) {
                        continue;
                    }
                    device_present = true;
                    let disabled = is_device_disabled(dev_info, &dev_data);
                    if !disabled {
                        all_present_disabled = false;
                    }
                    if let Some(ver) = read_device_driver_version(dev_info, &dev_data) {
                        let replace = match lowest_version.as_deref() {
                            None => true,
                            Some(prev) => is_version_older(&ver, prev),
                        };
                        if replace {
                            lowest_version = Some(ver);
                        }
                    } else if !disabled {
                        missing_version = true;
                    }
                }
                let _ = SetupDiDestroyDeviceInfoList(dev_info);
            }
        }
    }

    if interface_active {
        device_present = true;
        all_present_disabled = false;
    }

    let device_disabled = device_present && all_present_disabled;
    let effective_version = if missing_version {
        None
    } else {
        lowest_version.as_deref()
    };

    let needs_upgrade = compute_needs_upgrade(
        device_present,
        device_disabled,
        interface_active,
        effective_version,
        BUNDLED_VDD_VERSION,
    );

    VddDriverProbe {
        device_present,
        device_disabled,
        interface_active,
        installed_version: lowest_version,
        bundled_version: BUNDLED_VDD_VERSION,
        needs_upgrade,
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct LibGuard(HMODULE);

impl Drop for LibGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_invalid() {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(name)
}

fn trust_vdd_certificate(cer_path: &Path) -> Result<()> {
    let certutil = system32_exe("certutil.exe");
    for store in ["Root", "TrustedPublisher"] {
        let output = Command::new(&certutil)
            .args(["-addstore", "-f", store])
            .arg(cer_path)
            .creation_flags(CREATE_NO_WINDOW.0)
            .output()
            .with_context(|| format!("無法執行 {} 匯入 MistVDD 憑證至 {store}", certutil.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "匯入 MistVDD 憑證至 {store} 失敗（exit {:?}）：{} {}",
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            );
        }
    }
    Ok(())
}

fn ensure_root_vdd_device_node(inf_wide: &[u16]) -> Result<()> {
    if probe_driver().device_present {
        return Ok(());
    }
    unsafe {
        let mut class_guid = GUID_DEVCLASS_DISPLAY;
        let mut class_name = [0u16; 64];
        for (dst, src) in class_name
            .iter_mut()
            .zip("Display".encode_utf16().chain(std::iter::once(0)))
        {
            *dst = src;
        }
        let _ = SetupDiGetINFClassW(
            PCWSTR(inf_wide.as_ptr()),
            &mut class_guid,
            &mut class_name,
            None,
        );

        let dev_info = SetupDiCreateDeviceInfoList(Some(&class_guid), None)
            .context("SetupDiCreateDeviceInfoList 失敗")?;
        if dev_info.is_invalid() {
            bail!("SetupDiCreateDeviceInfoList 回傳無效控制代碼");
        }

        let res = (|| -> Result<()> {
            let mut dev_data = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            SetupDiCreateDeviceInfoW(
                dev_info,
                PCWSTR(class_name.as_ptr()),
                &class_guid,
                w!("MistStream Virtual Display Adapter"),
                None,
                DICD_GENERATE_ID,
                Some(&mut dev_data),
            )
            .context("SetupDiCreateDeviceInfoW 失敗")?;

            // Double-null-terminated REG_MULTI_SZ hardware ID ("Root\MistVdd\0\0")
            let mut hwid_wide: Vec<u16> = MIST_VDD_HARDWARE_ID.encode_utf16().collect();
            hwid_wide.push(0);
            hwid_wide.push(0);
            let hwid_bytes = std::slice::from_raw_parts(
                hwid_wide.as_ptr() as *const u8,
                hwid_wide.len() * std::mem::size_of::<u16>(),
            );
            SetupDiSetDeviceRegistryPropertyW(
                dev_info,
                &mut dev_data,
                SPDRP_HARDWAREID,
                Some(hwid_bytes),
            )
            .context("SetupDiSetDeviceRegistryPropertyW(HARDWAREID) 失敗")?;

            SetupDiCallClassInstaller(DIF_REGISTERDEVICE, dev_info, Some(&mut dev_data))
                .context("SetupDiCallClassInstaller(DIF_REGISTERDEVICE) 失敗")?;
            Ok(())
        })();

        let _ = SetupDiDestroyDeviceInfoList(dev_info);
        res
    }
}

type UpdateDriverFn = unsafe extern "system" fn(
    hwnd_parent: HWND,
    hardware_id: PCWSTR,
    full_inf_path: PCWSTR,
    install_flags: u32,
    b_reboot_required: *mut BOOL,
) -> BOOL;

fn update_driver_for_pnp(inf_wide: &[u16]) -> Result<bool> {
    unsafe {
        let lib = LoadLibraryExW(w!("newdev.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
            .context("載入 System32\\newdev.dll 失敗")?;
        let _lib_guard = LibGuard(lib);
        let sym = GetProcAddress(lib, PCSTR(b"UpdateDriverForPlugAndPlayDevicesW\0".as_ptr()))
            .context("找不到 UpdateDriverForPlugAndPlayDevicesW")?;
        let update_fn: UpdateDriverFn = std::mem::transmute(sym);

        let hwid = to_wide_null(MIST_VDD_HARDWARE_ID);
        let mut reboot_required = BOOL(0);
        let ok = update_fn(
            HWND::default(),
            PCWSTR(hwid.as_ptr()),
            PCWSTR(inf_wide.as_ptr()),
            INSTALLFLAG_FORCE,
            &mut reboot_required,
        );
        if !ok.as_bool() {
            let err = GetLastError();
            bail!("UpdateDriverForPlugAndPlayDevicesW 失敗（錯誤碼 0x{:08X}）", err.0);
        }
        Ok(reboot_required.as_bool())
    }
}

/// Install or upgrade the bundled MistVDD driver (must be called from an elevated process).
pub fn install_bundled_driver() -> Result<VddInstallOutcome> {
    // Stage under admin/SYSTEM-only ProgramData\MistStream rather than user-writable %TEMP%
    // so an unprivileged process cannot swap MistVdd.cer or MistVdd.dll (TOCTOU LPE).
    let base_dir = crate::host_config::data_dir();
    crate::host_config::ensure_data_dir_secure(&base_dir);
    let stage_dir = base_dir.join(format!(
        "vdd-stage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    if let Ok(meta) = std::fs::symlink_metadata(&stage_dir) {
        if meta.file_type().is_symlink() {
            bail!("拒絕使用符號連結作為 MistVDD 暫存安裝目錄");
        }
        let _ = std::fs::remove_dir_all(&stage_dir);
    }
    std::fs::create_dir(&stage_dir).context("建立受保護的 MistVDD 暫存安裝目錄失敗")?;
    let meta = std::fs::symlink_metadata(&stage_dir).context("無法驗證 MistVDD 暫存安裝目錄")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("MistVDD 暫存安裝目錄類型異常");
    }
    let _cleanup = TempDirGuard(stage_dir.clone());

    let dll_path = stage_dir.join("MistVdd.dll");
    let inf_path = stage_dir.join("MistVdd.inf");
    let cat_path = stage_dir.join("MistVdd.cat");
    let cer_path = stage_dir.join("MistVdd.cer");

    std::fs::write(&dll_path, EMBEDDED_VDD_DLL).context("寫入 MistVdd.dll 失敗")?;
    std::fs::write(&inf_path, EMBEDDED_VDD_INF).context("寫入 MistVdd.inf 失敗")?;
    std::fs::write(&cat_path, EMBEDDED_VDD_CAT).context("寫入 MistVdd.cat 失敗")?;
    std::fs::write(&cer_path, EMBEDDED_VDD_CER).context("寫入 MistVdd.cer 失敗")?;

    trust_vdd_certificate(&cer_path)?;

    let full_inf = std::fs::canonicalize(&inf_path).unwrap_or(inf_path);
    // Strip extended \\?\ prefix because SetupAPI/INF APIs reject it on some Windows builds.
    let full_inf_str = full_inf.to_string_lossy();
    let clean_inf_str = full_inf_str.strip_prefix(r"\\?\").unwrap_or(&full_inf_str);
    let inf_wide = to_wide_null(clean_inf_str);

    ensure_root_vdd_device_node(&inf_wide)?;
    let reboot_required = update_driver_for_pnp(&inf_wide)?;

    let mut final_probe = probe_driver();
    let deadline = Instant::now() + Duration::from_secs(3);
    while (!final_probe.interface_active || final_probe.needs_upgrade) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(150));
        final_probe = probe_driver();
    }

    hlog!(
        "MistVDD bundled driver install finished: version={:?}, active={}, reboot_required={}",
        final_probe.installed_version,
        final_probe.interface_active,
        reboot_required
    );

    Ok(VddInstallOutcome {
        installed_version: final_probe.installed_version,
        interface_active: final_probe.interface_active,
        reboot_required,
    })
}

struct VddHandle(HANDLE);

unsafe impl Send for VddHandle {}

impl VddHandle {
    fn open() -> Result<Self> {
        let path = find_device_path().context("MistVDD device interface not found")?;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .context("CreateFileW(MistVDD) failed")?
        };
        if handle.is_invalid() || handle == INVALID_HANDLE_VALUE {
            bail!("CreateFileW(MistVDD) returned invalid handle");
        }
        Ok(Self(handle))
    }

    fn ping(&self) -> Result<MistVddStatus> {
        let mut status = MistVddStatus::default();
        let mut bytes = 0u32;
        unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_MIST_VDD_PING,
                None,
                0,
                Some(&mut status as *mut _ as *mut c_void),
                std::mem::size_of::<MistVddStatus>() as u32,
                Some(&mut bytes),
                None,
            )
            .context("IOCTL_MIST_VDD_PING failed")?;
        }
        Ok(status)
    }

    fn set_display(
        &self,
        width: u32,
        height: u32,
        refresh_hz: u32,
        preferred_render_luid: Option<(u32, i32)>,
    ) -> Result<MistVddStatus> {
        let (w, h) = clamp_vdd_dims(width, height);
        let hz = refresh_hz.clamp(30, 240);
        let (flags, reserved0, reserved1) = match preferred_render_luid {
            Some((low, high)) => (
                MIST_VDD_FLAG_ENABLE | MIST_VDD_FLAG_SET_RENDER_ADAPTER,
                low,
                high,
            ),
            None => (MIST_VDD_FLAG_ENABLE, 0, 0),
        };
        let req = MistVddDisplayReq {
            width: w,
            height: h,
            refresh_hz: hz,
            flags,
            reserved0,
            reserved1,
        };
        let mut status = MistVddStatus::default();
        let mut bytes = 0u32;
        unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_MIST_VDD_SET_DISPLAY,
                Some(&req as *const _ as *const c_void),
                std::mem::size_of::<MistVddDisplayReq>() as u32,
                Some(&mut status as *mut _ as *mut c_void),
                std::mem::size_of::<MistVddStatus>() as u32,
                Some(&mut bytes),
                None,
            )
            .context("IOCTL_MIST_VDD_SET_DISPLAY failed")?;
        }
        Ok(status)
    }

    fn remove_all(&self) -> Result<MistVddStatus> {
        let mut status = MistVddStatus::default();
        let mut bytes = 0u32;
        unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_MIST_VDD_REMOVE_ALL,
                None,
                0,
                Some(&mut status as *mut _ as *mut c_void),
                std::mem::size_of::<MistVddStatus>() as u32,
                Some(&mut bytes),
                None,
            )
            .context("IOCTL_MIST_VDD_REMOVE_ALL failed")?;
        }
        Ok(status)
    }
}

impl Drop for VddHandle {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_invalid() {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn query_active_config() -> Option<(Vec<DISPLAYCONFIG_PATH_INFO>, Vec<DISPLAYCONFIG_MODE_INFO>)> {
    unsafe {
        let mut path_count = 0u32;
        let mut mode_count = 0u32;
        if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut path_count, &mut mode_count)
            != ERROR_SUCCESS
        {
            return None;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        if QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut path_count,
            paths.as_mut_ptr(),
            &mut mode_count,
            modes.as_mut_ptr(),
            None,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        paths.truncate(path_count as usize);
        modes.truncate(mode_count as usize);
        Some((paths, modes))
    }
}

fn source_gdi_name(p: &DISPLAYCONFIG_PATH_INFO) -> Option<String> {
    unsafe {
        let mut src_name = DISPLAYCONFIG_SOURCE_DEVICE_NAME {
            header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME,
                size: std::mem::size_of::<DISPLAYCONFIG_SOURCE_DEVICE_NAME>() as u32,
                adapterId: p.sourceInfo.adapterId,
                id: p.sourceInfo.id,
            },
            ..Default::default()
        };
        if WIN32_ERROR(DisplayConfigGetDeviceInfo(&mut src_name.header) as u32) == ERROR_SUCCESS {
            let raw = &src_name.viewGdiDeviceName;
            let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            if len > 0 {
                return Some(String::from_utf16_lossy(&raw[..len]));
            }
        }
        None
    }
}

/// Resolve the active GDI display device name (e.g. `\\.\DISPLAY9`) matching `(luid, target_id)`,
/// along with whether it is cloned with another display and total active path count.
fn resolve_active_vdd(luid_low: u32, luid_high: i32, target_id: u32) -> Option<(String, bool, usize)> {
    let (paths, _) = query_active_config()?;
    for p in &paths {
        let tid_match = p.targetInfo.id == target_id;
        let luid_match = p.targetInfo.adapterId.LowPart == luid_low
            && p.targetInfo.adapterId.HighPart == luid_high;
        if tid_match && luid_match {
            let name = source_gdi_name(p)?;
            let cloned = paths.iter().any(|other| {
                (other.targetInfo.id != target_id
                    || other.targetInfo.adapterId.LowPart != luid_low
                    || other.targetInfo.adapterId.HighPart != luid_high)
                    && other.sourceInfo.adapterId.LowPart == p.sourceInfo.adapterId.LowPart
                    && other.sourceInfo.adapterId.HighPart == p.sourceInfo.adapterId.HighPart
                    && other.sourceInfo.id == p.sourceInfo.id
            });
            return Some((name, cloned, paths.len()));
        }
    }
    None
}

/// Switch Windows display topology to show ONLY the active MistVDD virtual display at `(0, 0)`
/// (without `SDC_SAVE_TO_DATABASE`), moving all open windows, taskbar, and desktop icons cleanly
/// onto the virtual display. Uses three layered fallbacks:
/// 1. CCD `SetDisplayConfig` with explicit `(0, 0)` source mode + target mode (gold standard)
/// 2. CCD `SetDisplayConfig` with `DISPLAYCONFIG_PATH_MODE_IDX_INVALID` + `SDC_ALLOW_CHANGES`
/// 3. GDI `ChangeDisplaySettingsExW` (`CDS_SET_PRIMARY` at `(0, 0)` + detach other displays)
fn switch_to_vdd_only(
    luid_low: u32,
    luid_high: i32,
    target_id: u32,
    width: u32,
    height: u32,
    refresh_hz: u32,
) -> bool {
    let Some((paths, modes)) = query_active_config() else {
        return false;
    };
    if paths.len() <= 1 {
        return true;
    }

    let Some(orig_vdd) = paths.iter().find(|p| {
        p.targetInfo.id == target_id
            && p.targetInfo.adapterId.LowPart == luid_low
            && p.targetInfo.adapterId.HighPart == luid_high
    }) else {
        return false;
    };

    // Method 1: Supply ONLY the MistVDD path with its valid targetMode & sourceMode repositioned to (0, 0).
    let t_idx = unsafe { orig_vdd.targetInfo.Anonymous.modeInfoIdx } as usize;
    let s_idx = unsafe { orig_vdd.sourceInfo.Anonymous.modeInfoIdx } as usize;
    if t_idx < modes.len() && s_idx < modes.len() {
        let mut solo_path = *orig_vdd;
        let t_mode = modes[t_idx];
        let mut s_mode = modes[s_idx];
        s_mode.Anonymous.sourceMode.position = POINTL { x: 0, y: 0 };
        s_mode.Anonymous.sourceMode.width = width;
        s_mode.Anonymous.sourceMode.height = height;
        solo_path.flags = DISPLAYCONFIG_PATH_ACTIVE;
        solo_path.targetInfo.Anonymous.modeInfoIdx = 0;
        solo_path.sourceInfo.Anonymous.modeInfoIdx = 1;
        let solo_modes = [t_mode, s_mode];
        let rc = unsafe {
            SetDisplayConfig(
                Some(&[solo_path]),
                Some(&solo_modes),
                SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES,
            )
        };
        if WIN32_ERROR(rc as u32) == ERROR_SUCCESS {
            println!("[vdd] switched to Virtual Display Only via CCD explicit (0,0) mode");
            return true;
        }
        eprintln!("[vdd] CCD explicit solo switch failed (rc={rc}), trying CCD auto-mode...");
    }

    // Method 2: Supply ONLY the MistVDD path with invalid mode indices so CCD picks preferred mode at (0, 0).
    {
        let mut solo_path = *orig_vdd;
        solo_path.flags = DISPLAYCONFIG_PATH_ACTIVE;
        solo_path.sourceInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
        solo_path.targetInfo.Anonymous.modeInfoIdx = DISPLAYCONFIG_PATH_MODE_IDX_INVALID;
        let rc = unsafe {
            SetDisplayConfig(
                Some(&[solo_path]),
                None,
                SDC_APPLY | SDC_USE_SUPPLIED_DISPLAY_CONFIG | SDC_ALLOW_CHANGES,
            )
        };
        if WIN32_ERROR(rc as u32) == ERROR_SUCCESS {
            println!("[vdd] switched to Virtual Display Only via CCD auto-mode");
            return true;
        }
        eprintln!("[vdd] CCD auto-mode solo switch failed (rc={rc}), trying GDI primary+detach...");
    }

    // Method 3: GDI ChangeDisplaySettingsExW ??move MistVDD to (0,0) as Primary and detach physical monitors.
    let Some(vdd_name) = source_gdi_name(orig_vdd) else {
        return false;
    };
    let other_names: Vec<String> = paths
        .iter()
        .filter_map(|p| {
            let name = source_gdi_name(p)?;
            if name.eq_ignore_ascii_case(&vdd_name) {
                None
            } else {
                Some(name)
            }
        })
        .collect();

    let vdd_wide: Vec<u16> = vdd_name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        if EnumDisplaySettingsW(PCWSTR(vdd_wide.as_ptr()), ENUM_CURRENT_SETTINGS, &mut dm).as_bool()
        {
            dm.Anonymous1.Anonymous2.dmPosition = POINTL { x: 0, y: 0 };
            dm.dmPelsWidth = width;
            dm.dmPelsHeight = height;
            dm.dmDisplayFrequency = refresh_hz;
            dm.dmFields = DM_POSITION | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            let _ = ChangeDisplaySettingsExW(
                PCWSTR(vdd_wide.as_ptr()),
                Some(&dm),
                None,
                CDS_SET_PRIMARY | CDS_NORESET,
                None,
            );
            for other in &other_names {
                let ow: Vec<u16> = other.encode_utf16().chain(std::iter::once(0)).collect();
                let mut odm = DEVMODEW {
                    dmSize: std::mem::size_of::<DEVMODEW>() as u16,
                    ..Default::default()
                };
                odm.dmPelsWidth = 0;
                odm.dmPelsHeight = 0;
                odm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_POSITION;
                let _ = ChangeDisplaySettingsExW(
                    PCWSTR(ow.as_ptr()),
                    Some(&odm),
                    None,
                    CDS_NORESET,
                    None,
                );
            }
            let commit = ChangeDisplaySettingsExW(
                PCWSTR::null(),
                None,
                None,
                windows::Win32::Graphics::Gdi::CDS_TYPE(0),
                None,
            );
            if commit == DISP_CHANGE_SUCCESSFUL {
                println!("[vdd] switched to Virtual Display Only via GDI ChangeDisplaySettingsExW");
                return true;
            }
            eprintln!("[vdd] GDI solo switch returned {:?}, keeping extended display", commit);
        }
    }
    false
}

/// Ensure the target GDI display device is running at `(width, height, refresh_hz)`.
fn ensure_display_mode(device_name: &str, width: u32, height: u32, refresh_hz: u32) {
    let wide_name: Vec<u16> = device_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut dm = DEVMODEW {
            dmSize: std::mem::size_of::<DEVMODEW>() as u16,
            ..Default::default()
        };
        if EnumDisplaySettingsW(PCWSTR(wide_name.as_ptr()), ENUM_CURRENT_SETTINGS, &mut dm).as_bool()
        {
            if dm.dmPelsWidth == width
                && dm.dmPelsHeight == height
                && dm.dmDisplayFrequency == refresh_hz
            {
                return;
            }
            dm.dmPelsWidth = width;
            dm.dmPelsHeight = height;
            dm.dmDisplayFrequency = refresh_hz;
            dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            let res = ChangeDisplaySettingsExW(
                PCWSTR(wide_name.as_ptr()),
                Some(&dm),
                None,
                CDS_TYPE(0),
                None,
            );
            if res != DISP_CHANGE_SUCCESSFUL {
                // Retry without forcing refresh rate in case OS caps refresh on fallback
                dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
                let _ = ChangeDisplaySettingsExW(
                    PCWSTR(wide_name.as_ptr()),
                    Some(&dm),
                    None,
                    CDS_TYPE(0),
                    None,
                );
            }
        }
    }
}

/// Detect the hardware GPU LUID currently driving the interactive desktop's primary display.
/// Runs in the interactive Console Session (Session 1+), where `IDXGIAdapter::EnumOutputs` works:
/// - Desktop with monitor on dGPU -> returns dGPU LUID (zero-copy NVENC)
/// - Hybrid laptop with built-in screen on iGPU -> returns iGPU LUID (prevents WPF/D3D9Ex blanking)
/// - Headless host (no attached displays) -> returns `None` so MistVDD uses OS/DWM default `{0, 0}`
fn pick_primary_display_render_luid() -> Option<(u32, i32)> {
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1().ok()?;
        let mut fallback_attached: Option<(u32, i32)> = None;
        let mut i = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(i) {
            i += 1;
            let Ok(desc) = adapter.GetDesc1() else {
                continue;
            };
            if (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32) != 0 {
                continue;
            }
            if desc.VendorId == 0x1414 && desc.DeviceId == 0x008c {
                continue;
            }
            let luid = (desc.AdapterLuid.LowPart, desc.AdapterLuid.HighPart);
            let mut j = 0u32;
            while let Ok(output) = adapter.EnumOutputs(j) {
                j += 1;
                let Ok(odesc) = output.GetDesc() else {
                    continue;
                };
                if !odesc.AttachedToDesktop.as_bool() {
                    continue;
                }
                let r = odesc.DesktopCoordinates;
                if crate::capture::rect_contains_origin((r.left, r.top, r.right, r.bottom)) {
                    return Some(luid);
                }
                if fallback_attached.is_none() {
                    fallback_attached = Some(luid);
                }
            }
        }
        fallback_attached
    }
}

/// Live MistVDD streaming session with automatic 1-second watchdog keepalive and clean teardown.
pub struct VddSession {
    handle: Arc<Mutex<VddHandle>>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    skip_topology_restore: Arc<AtomicBool>,
    preferred_render_luid: Option<(u32, i32)>,
    watchdog: Option<std::thread::JoinHandle<()>>,
}

impl VddSession {
    pub fn open() -> Result<Self> {
        // Capture primary physical display GPU LUID before any virtual monitor arrives.
        let preferred_render_luid = pick_primary_display_render_luid();
        let h = VddHandle::open()?;
        let st = h.ping()?;
        let ver = st.version;
        if ver != MIST_VDD_ABI_VERSION {
            bail!(
                "MistVDD ABI mismatch: expected {}, got {}",
                MIST_VDD_ABI_VERSION,
                ver
            );
        }
        let handle = Arc::new(Mutex::new(h));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let skip_topology_restore = Arc::new(AtomicBool::new(false));
        let h_bg = handle.clone();
        let stop_bg = stop_signal.clone();
        let watchdog = std::thread::Builder::new()
            .name("mist-vdd-ping".into())
            .spawn(move || {
                let (lock, cvar) = &*stop_bg;
                let mut stopped = lock.lock().unwrap();
                while !*stopped {
                    let (guard, _) = cvar
                        .wait_timeout(stopped, Duration::from_millis(1000))
                        .unwrap();
                    stopped = guard;
                    if *stopped {
                        break;
                    }
                    drop(stopped);
                    if let Ok(h_guard) = h_bg.lock() {
                        let _ = h_guard.ping();
                    }
                    stopped = lock.lock().unwrap();
                }
            })?;
        Ok(Self {
            handle,
            stop_signal,
            skip_topology_restore,
            preferred_render_luid,
            watchdog: Some(watchdog),
        })
    }

    /// Attach an external shared flag that `Drop` reads directly (so even early `?` returns
    /// or unwinds respect `skip_topology_restore` without relying on tail-end calls).
    pub fn bind_skip_topology_restore(&mut self, flag: Arc<AtomicBool>) {
        self.skip_topology_restore = flag;
    }

    /// When `true`, `Drop` still removes the virtual monitor via `IOCTL_MIST_VDD_REMOVE_ALL`,
    /// but skips `SetDisplayConfig(SDC_USE_DATABASE_CURRENT)` so we never fight `RdpIdd`
    /// or Windows shutdown display teardown.
    pub fn set_skip_topology_restore(&self, skip: bool) {
        self.skip_topology_restore.store(skip, Ordering::Release);
    }

    /// Create or resize the MistVDD virtual display and return its active GDI device.
    /// An explicit privacy request requires the virtual path to be the only active display.
    /// Legacy settings retain the original best-effort switch to a virtual-only topology.
    pub fn apply_mode(
        &self,
        width: u32,
        height: u32,
        refresh_hz: u32,
        monitor_off: Option<bool>,
    ) -> Result<VddDisplayTarget> {
        if !crate::win_desktop::can_safely_use_vdd() {
            bail!("aborting MistVDD apply_mode: active RDP session or non-console session detected");
        }
        let (w, h) = clamp_vdd_dims(width, height);
        let hz = refresh_hz.clamp(30, 240);
        let st = {
            let guard = self.handle.lock().unwrap();
            guard.set_display(w, h, hz, self.preferred_render_luid)?
        };
        let active = st.active;
        let luid_low = st.os_adapter_luid_low;
        let luid_high = st.os_adapter_luid_high;
        let target_id = st.os_target_id;
        let generation = st.generation;
        if active == 0 {
            bail!("MistVDD did not activate virtual monitor");
        }

        // Step 1: Wait until Windows activates the newly arrived MistVDD display path.
        let mut extend_tried = false;
        let deadline = Instant::now() + Duration::from_millis(3500);
        let mut resolved = None;
        while Instant::now() < deadline {
            if !crate::win_desktop::can_safely_use_vdd() {
                if let Ok(guard) = self.handle.lock() {
                    let _ = guard.remove_all();
                }
                bail!("aborting MistVDD wait: console lost or RDP session arrived");
            }
            if let Some((name, cloned, count)) = resolve_active_vdd(luid_low, luid_high, target_id)
            {
                if !cloned {
                    resolved = Some((name, count));
                    break;
                }
            }
            if !extend_tried && Instant::now() + Duration::from_millis(2300) < deadline {
                extend_tried = true;
                unsafe {
                    let _ = SetDisplayConfig(None, None, SDC_APPLY | SDC_TOPOLOGY_EXTEND);
                }
                std::thread::sleep(Duration::from_millis(150));
            } else {
                std::thread::sleep(Duration::from_millis(60));
            }
        }
        let (mut device_name, active_count) = resolved.context(
            "MistVDD monitor arrived, but Windows did not expose an active display path within 3.5s",
        )?;

        // Step 2: If physical monitor(s) are also active, switch to Virtual Display Only at (0,0)
        // so the user's open windows, taskbar, and desktop icons immediately move to the stream!
        if monitor_off != Some(false)
            && active_count > 1
            && crate::win_desktop::can_safely_use_vdd()
        {
            if switch_to_vdd_only(luid_low, luid_high, target_id, w, h, hz) {
                std::thread::sleep(Duration::from_millis(200));
                if let Some((new_name, _, _)) = resolve_active_vdd(luid_low, luid_high, target_id) {
                    device_name = new_name;
                }
            }
        }

        if crate::win_desktop::can_safely_use_vdd() {
            ensure_display_mode(&device_name, w, h, hz);
        }
        // Brief settle so DWM finishes mode commit before DXGI DuplicateOutput attaches.
        std::thread::sleep(Duration::from_millis(180));

        if monitor_off == Some(true) {
            device_name = resolve_active_vdd(luid_low, luid_high, target_id)
                .filter(|(_, cloned, count)| !cloned && *count == 1)
                .map(|(name, _, _)| name)
                .context("MistVDD could not isolate the physical displays")?;
        }

        Ok(VddDisplayTarget {
            device_name,
            width: w,
            height: h,
            refresh_hz: hz,
            generation,
        })
    }
}

impl Drop for VddSession {
    fn drop(&mut self) {
        {
            let (lock, cvar) = &*self.stop_signal;
            if let Ok(mut stopped) = lock.lock() {
                *stopped = true;
                cvar.notify_all();
            }
        }

        // `remove_all` is a synchronous IOCTL. If the driver is wedged it must not pin
        // session teardown forever, so run it on a helper thread holding its own Arc and
        // wait at most 2 s; on timeout we abandon it (no UAF: the Arc keeps the handle
        // alive, and the driver's own 5 s keep-alive watchdog removes the monitor).
        let t_remove = Instant::now();
        let handle = self.handle.clone();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("mist-vdd-remove".into())
            .spawn(move || {
                if let Ok(guard) = handle.lock() {
                    let _ = guard.remove_all();
                }
                let _ = tx.send(());
            });
        match spawned {
            Ok(_) => match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(()) => hlog!(
                    "MistVDD remove_all finished in {}ms",
                    t_remove.elapsed().as_millis()
                ),
                Err(_) => herr!(
                    "MistVDD remove_all still blocked after 2s; abandoning it to the driver 5s watchdog"
                ),
            },
            Err(e) => {
                herr!("could not spawn MistVDD remove thread ({e}); removing inline");
                if let Ok(guard) = self.handle.lock() {
                    let _ = guard.remove_all();
                }
            }
        }

        // Only restore physical display topology when still on the active physical console
        // with no RDP session taking over and not shutting down.
        let skip = self.skip_topology_restore.load(Ordering::Acquire)
            || !crate::win_desktop::can_safely_use_vdd();
        if !skip {
            std::thread::sleep(Duration::from_millis(150));
            unsafe {
                let _ = SetDisplayConfig(None, None, SDC_APPLY | SDC_USE_DATABASE_CURRENT);
            }
        }
        if let Some(j) = self.watchdog.take() {
            // Bounded join: a watchdog blocked behind a stuck `remove_all` must not
            // block this Drop. Dropping the JoinHandle detaches it instead.
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let spawned = std::thread::Builder::new()
                .name("mist-vdd-join".into())
                .spawn(move || {
                    let _ = j.join();
                    let _ = tx.send(());
                });
            if spawned.is_ok() && rx.recv_timeout(Duration::from_secs(1)).is_err() {
                herr!("MistVDD watchdog thread did not exit within 1s; detaching it");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_codes_match_c_header() {
        assert_eq!(IOCTL_MIST_VDD_PING, 0x0022_2000);
        assert_eq!(IOCTL_MIST_VDD_SET_DISPLAY, 0x0022_2004);
        assert_eq!(IOCTL_MIST_VDD_REMOVE_ALL, 0x0022_2008);
        assert_eq!(std::mem::size_of::<MistVddDisplayReq>(), 24);
        assert_eq!(std::mem::size_of::<MistVddStatus>(), 40);
    }

    #[test]
    fn clamp_dims_forces_even_and_bounds() {
        assert_eq!(clamp_vdd_dims(100, 100), (640, 480));
        assert_eq!(clamp_vdd_dims(1367, 769), (1366, 768));
        assert_eq!(clamp_vdd_dims(5000, 3000), (3840, 2160));
    }

    #[test]
    fn bundled_vdd_assets_match_version() {
        assert!(!EMBEDDED_VDD_DLL.is_empty());
        assert!(!EMBEDDED_VDD_CAT.is_empty());
        assert!(!EMBEDDED_VDD_CER.is_empty());
        let inf = std::str::from_utf8(EMBEDDED_VDD_INF).expect("MistVdd.inf must be UTF-8");
        assert_eq!(
            parse_inf_driver_version(inf).as_deref(),
            Some(BUNDLED_VDD_VERSION)
        );
    }

    fn inf_umdf_extension(inf: &str) -> Option<&str> {
        inf.lines()
            .map(|line| line.split(';').next().unwrap_or("").trim())
            .skip_while(|line| !line.eq_ignore_ascii_case("[MistVdd_Service_Install]"))
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .find_map(|line| {
                let (lhs, rhs) = line.split_once('=')?;
                lhs.trim()
                    .eq_ignore_ascii_case("UmdfExtensions")
                    .then(|| rhs.trim())
            })
    }

    #[test]
    fn bundled_vdd_inf_uses_registered_iddcx_extension() {
        // Windows registers IddCx0102 (IddCx 1.2); IddCx0104 leaves the device in Code 31.
        let asset_inf = std::str::from_utf8(EMBEDDED_VDD_INF).expect("MistVdd.inf must be UTF-8");
        let source_inf = include_str!("../../../drivers/mist-vdd/MistVdd.inf");
        for inf in [asset_inf, source_inf] {
            assert_eq!(inf_umdf_extension(inf), Some("IddCx0102"));
            assert_eq!(
                parse_inf_driver_version(inf).as_deref(),
                Some(BUNDLED_VDD_VERSION)
            );
        }
    }

    #[test]
    fn driver_version_parsing_and_comparison() {
        assert_eq!(parse_driver_version("1.0.6.0"), Some([1, 0, 6, 0]));
        assert_eq!(parse_driver_version("v1.0.6"), Some([1, 0, 6, 0]));
        assert_eq!(parse_driver_version("bad"), None);
        assert!(is_version_older("1.0.2.0", "1.0.6.0"));
        assert!(is_version_older("1.0.5.0", "1.0.6.0"));
        assert!(!is_version_older("1.0.6.0", "1.0.6.0"));
        assert!(!is_version_older("1.0.10.0", "1.0.6.0"));
        assert!(is_version_older("invalid", "1.0.6.0"));
    }

    #[test]
    fn compute_needs_upgrade_covers_all_states() {
        assert!(!compute_needs_upgrade(false, false, false, None, "1.0.6.0"));
        assert!(!compute_needs_upgrade(true, true, false, Some("1.0.2.0"), "1.0.6.0"));
        assert!(!compute_needs_upgrade(true, true, false, None, "1.0.6.0"));
        // Same bundled version installed but interface inactive (e.g. pending reboot) should NOT auto-loop UAC
        assert!(!compute_needs_upgrade(true, false, false, Some("1.0.6.0"), "1.0.6.0"));
        assert!(compute_needs_upgrade(true, false, false, Some("1.0.2.0"), "1.0.6.0"));
        assert!(compute_needs_upgrade(true, false, false, None, "1.0.6.0"));
        assert!(compute_needs_upgrade(true, false, true, Some("1.0.5.0"), "1.0.6.0"));
        assert!(compute_needs_upgrade(true, false, true, None, "1.0.6.0"));
        assert!(!compute_needs_upgrade(true, false, true, Some("1.0.6.0"), "1.0.6.0"));
        assert!(!compute_needs_upgrade(true, false, true, Some("1.0.8.0"), "1.0.6.0"));
    }
}
