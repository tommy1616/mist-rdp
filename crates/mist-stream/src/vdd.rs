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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows::Win32::Devices::Display::{
    DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME, DISPLAYCONFIG_DEVICE_INFO_HEADER,
    DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_SOURCE_DEVICE_NAME,
    DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS,
    QueryDisplayConfig, SDC_ALLOW_CHANGES, SDC_APPLY, SDC_TOPOLOGY_EXTEND,
    SDC_USE_DATABASE_CURRENT, SDC_USE_SUPPLIED_DISPLAY_CONFIG, SetDisplayConfig,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, POINTL, WIN32_ERROR,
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
use windows::core::{GUID, PCWSTR};

use crate::host_log::{herr, hlog};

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

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MistVddDisplayReq {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub flags: u32,
    pub reserved0: u32,
    pub reserved1: u32,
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

    fn set_display(&self, width: u32, height: u32, refresh_hz: u32) -> Result<MistVddStatus> {
        let (w, h) = clamp_vdd_dims(width, height);
        let hz = refresh_hz.clamp(30, 240);
        let req = MistVddDisplayReq {
            width: w,
            height: h,
            refresh_hz: hz,
            flags: MIST_VDD_FLAG_ENABLE,
            reserved0: 0,
            reserved1: 0,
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

/// Live MistVDD streaming session with automatic 1-second watchdog keepalive and clean teardown.
pub struct VddSession {
    handle: Arc<Mutex<VddHandle>>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    skip_topology_restore: Arc<AtomicBool>,
    watchdog: Option<std::thread::JoinHandle<()>>,
}

impl VddSession {
    pub fn open() -> Result<Self> {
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
            guard.set_display(w, h, hz)?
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
}
