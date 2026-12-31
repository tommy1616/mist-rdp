//! Windows clipboard integration:
//! - Sequence number polling (`GetClipboardSequenceNumber`) to avoid contending for the clipboard lock
//! - Text (CF_UNICODETEXT), Images (PNG + CF_DIB / CF_DIBV5), and File lists (CF_HDROP)
//! - Deferred file rendering via COM `IDataObject` (`FileGroupDescriptorW` + `FileContents` `IStream`)
//!   hosted on a dedicated OLE STA thread so Windows Explorer or any other process can paste files
//!   on demand without pre-downloading them.

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::c_void;
use std::io::{Read, Write};
use std::mem::{ManuallyDrop, size_of};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use windows::Win32::Foundation::{
    CLIPBRD_E_CANT_OPEN, CloseHandle, DATA_S_SAMEFORMATETC, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED, E_INVALIDARG,
    E_NOTIMPL, E_POINTER, ERROR_NO_TOKEN, FILETIME, HANDLE, HANDLE_FLAG_INHERIT, HGLOBAL, HLOCAL, HWND, LocalFree,
    LUID, RPC_E_CHANGED_MODE, RPC_E_TOO_LATE, S_FALSE, S_OK, WAIT_OBJECT_0, SetHandleInformation,
};
use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, DVASPECT_CONTENT, EOAC_NONE, FORMATETC, IAdviseSink,
    IDataObject, IDataObject_Impl, IEnumFORMATETC, IEnumFORMATETC_Impl, IEnumSTATDATA, ISequentialStream_Impl, IStream,
    IStream_Impl, LOCKTYPE, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_IMP_LEVEL_IDENTIFY, STATFLAG, STATSTG, STGC, STGM_READ,
    STGMEDIUM, STGMEDIUM_0, STGTY_STREAM, STREAM_SEEK, STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL,
    TYMED_ISTREAM,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    ACL, DuplicateTokenEx, GetTokenInformation, IsValidSecurityDescriptor, MakeAbsoluteSD, PSECURITY_DESCRIPTOR, PSID,
    RevertToSelf, SECURITY_ATTRIBUTES, SecurityIdentification, SecurityImpersonation, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER, TokenImpersonation, TokenPrimary, TokenStatistics,
    TokenUser,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData, GetClipboardOwner,
    GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::{
    DROPEFFECT_COPY, OleGetClipboard, OleInitialize, OleSetClipboard, OleUninitialize, ReleaseStgMedium,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE, WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK, WTSActive,
    WTSConnectState, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSQueryUserToken,
    WTSSessionInfoEx, WTSINFOEXW,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, OpenProcessToken,
    OpenThreadToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, SetThreadToken, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    CFSTR_PREFERREDDROPEFFECT, DragQueryFileW, FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE, FD_WRITESTIME, FILEDESCRIPTORW,
    FILEGROUPDESCRIPTORW, HDROP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetClassNameW, GetMessageW, MSG, PM_NOREMOVE, PeekMessageW,
    PostThreadMessageW, TranslateMessage, WM_APP, WM_QUIT,
};
use windows::core::{HRESULT, PCWSTR, PWSTR, Ref, implement, w};

use super::files::{ClipboardFiles, FileFetcher, FileOffer, FileStreamReader, safe_join};
use super::image::{dib_candidates_to_png, dib_to_png, png_to_dib};
use super::rich::{RichTextBundle, unwrap_cf_html, wrap_cf_html};
use crate::win_desktop;
use crate::win_session_bar::{quote_arg, to_wide};

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;

pub fn get_clipboard_seq() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

fn cf_html() -> u32 {
    unsafe { RegisterClipboardFormatW(w!("HTML Format")) }
}

fn cf_rtf() -> u32 {
    unsafe { RegisterClipboardFormatW(w!("Rich Text Format")) }
}

fn cf_png() -> u32 {
    unsafe { RegisterClipboardFormatW(w!("PNG")) }
}

fn cf_data_object() -> u32 {
    unsafe { RegisterClipboardFormatW(w!("DataObject")) }
}

/// Private clipboard format stamped on clipboard data written from a remote peer.
/// It lets the RDP side of MistRDP recognize a write from an embedded MistStream viewer
/// (which is a separate child process) and avoid echoing it back to the RDP host.
fn cf_remote_origin() -> u32 {
    unsafe { RegisterClipboardFormatW(w!("MistRDP.RemoteClipboard")) }
}

fn mark_remote_origin() {
    let fmt = cf_remote_origin();
    if fmt != 0 {
        if let Ok(g) = alloc_hglobal(&[1u8]) {
            let _ = unsafe { SetClipboardData(fmt, Some(HANDLE(g.0))) };
        }
    }
}

pub fn has_remote_origin_marker() -> bool {
    let fmt = cf_remote_origin();
    fmt != 0 && unsafe { IsClipboardFormatAvailable(fmt).is_ok() }
}

/// True when the Windows clipboard is owned by MistRDP's Windows RDP CLIPRDR window.
/// The RDP client writes remote data through that hidden window, so a MistStream viewer
/// must treat the clipboard as remote-origin and not bounce it back to its own host.
pub fn clipboard_owned_by_rdp_client() -> bool {
    unsafe {
        let Ok(owner) = GetClipboardOwner() else {
            return false;
        };
        if owner.0.is_null() {
            return false;
        }
        let mut class_name = [0u16; 64];
        let len = GetClassNameW(owner, &mut class_name);
        len > 0
            && String::from_utf16_lossy(&class_name[..len as usize])
                == "IronRDPClipboardMonitor"
    }
}

fn cf_file_descriptor_w() -> u16 {
    unsafe { RegisterClipboardFormatW(w!("FileGroupDescriptorW")) as u16 }
}

fn cf_file_contents() -> u16 {
    unsafe { RegisterClipboardFormatW(w!("FileContents")) as u16 }
}

fn open_clip_retry() -> bool {
    unsafe {
        for _ in 0..8 {
            if OpenClipboard(None).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

fn copy_hglobal_bytes(h: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let g = HGLOBAL(h.0);
        let sz = GlobalSize(g);
        if sz == 0 {
            return None;
        }
        let p = GlobalLock(g) as *const u8;
        if p.is_null() {
            return None;
        }
        let data = std::slice::from_raw_parts(p, sz).to_vec();
        let _ = GlobalUnlock(g);
        Some(data)
    }
}

fn alloc_hglobal(bytes: &[u8]) -> Result<HGLOBAL> {
    unsafe {
        let g = GlobalAlloc(GMEM_MOVEABLE, bytes.len()).context("GlobalAlloc failed")?;
        let p = GlobalLock(g) as *mut u8;
        if p.is_null() {
            bail!("GlobalLock returned null");
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        let _ = GlobalUnlock(g);
        Ok(g)
    }
}

pub fn get_text() -> Option<String> {
    if !open_clip_retry() {
        return None;
    }
    let r = unsafe {
        (|| {
            let h = GetClipboardData(CF_UNICODETEXT).ok()?;
            let g = HGLOBAL(h.0);
            let p = GlobalLock(g) as *const u16;
            if p.is_null() {
                return None;
            }
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            let _ = GlobalUnlock(g);
            Some(s.replace("\r\n", "\n"))
        })()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    r
}

pub fn set_text(t: &str) -> bool {
    let w: Vec<u16> = t
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    if !open_clip_retry() {
        return false;
    }
    let ok = unsafe {
        (|| {
            let g = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2).ok()?;
            let p = GlobalLock(g) as *mut u16;
            if p.is_null() {
                return None;
            }
            std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
            let _ = GlobalUnlock(g);
            let _ = EmptyClipboard();
            SetClipboardData(CF_UNICODETEXT, Some(HANDLE(g.0))).ok()?;
            mark_remote_origin();
            Some(())
        })()
        .is_some()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    ok
}

/// Read an image from the Windows clipboard as PNG bytes (tries PNG format, then CF_DIBV5, then CF_DIB).
pub fn get_image_png() -> Option<Vec<u8>> {
    let png_fmt = cf_png();
    unsafe {
        let has_png = png_fmt != 0 && IsClipboardFormatAvailable(png_fmt).is_ok();
        let has_dibv5 = IsClipboardFormatAvailable(CF_DIBV5).is_ok();
        let has_dib = IsClipboardFormatAvailable(CF_DIB).is_ok();
        if !has_png && !has_dibv5 && !has_dib {
            return None;
        }
    }
    if !open_clip_retry() {
        return None;
    }
    let r = unsafe {
        if png_fmt != 0 {
            if let Ok(h) = GetClipboardData(png_fmt) {
                if let Some(b) = copy_hglobal_bytes(h) {
                    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
                        let _ = CloseClipboard();
                        return Some(b);
                    }
                }
            }
        }
        // Keep both DIB fallbacks even when CF_DIBV5 exists: a present-but-unsupported V5
        // payload (e.g. BI_JPEG/BI_ALPHABITFIELDS) must not mask a valid CF_DIB copy.
        let mut candidates = Vec::new();
        if let Ok(h) = GetClipboardData(CF_DIBV5) {
            if let Some(bytes) = copy_hglobal_bytes(h) {
                candidates.push(bytes);
            }
        }
        if let Ok(h) = GetClipboardData(CF_DIB) {
            if let Some(bytes) = copy_hglobal_bytes(h) {
                candidates.push(bytes);
            }
        }
        dib_candidates_to_png(&candidates)
    };
    unsafe {
        let _ = CloseClipboard();
    }
    r
}

/// Read an image strictly via CF_DIB (useful for testing DIB <-> PNG clipboard fidelity).
pub fn get_image_png_from_dib_only() -> Option<Vec<u8>> {
    if !open_clip_retry() {
        return None;
    }
    let r = unsafe {
        GetClipboardData(CF_DIB)
            .ok()
            .and_then(copy_hglobal_bytes)
            .and_then(|d| dib_to_png(&d).ok())
    };
    unsafe {
        let _ = CloseClipboard();
    }
    r
}

/// Write PNG image bytes to the Windows clipboard as both CF_DIB (universal compatibility) and PNG.
pub fn set_image_png(png_bytes: &[u8]) -> bool {
    let Ok(dib) = png_to_dib(png_bytes) else {
        return false;
    };
    let png_fmt = cf_png();
    if !open_clip_retry() {
        return false;
    }
    let ok = unsafe {
        (|| -> Result<()> {
            let g_dib = alloc_hglobal(&dib)?;
            let _ = EmptyClipboard();
            SetClipboardData(CF_DIB, Some(HANDLE(g_dib.0)))?;
            mark_remote_origin();
            if png_fmt != 0 {
                if let Ok(g_png) = alloc_hglobal(png_bytes) {
                    let _ = SetClipboardData(png_fmt, Some(HANDLE(g_png.0)));
                }
            }
            Ok(())
        })()
        .is_ok()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    ok
}

fn get_hdrop_paths_direct() -> Option<Vec<PathBuf>> {
    unsafe {
        if IsClipboardFormatAvailable(CF_HDROP).is_err() {
            return None;
        }
    }
    if !open_clip_retry() {
        return None;
    }
    let r = unsafe {
        (|| {
            let h = GetClipboardData(CF_HDROP).ok()?;
            let hdrop = HDROP(h.0);
            let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, None);
            if count == 0 {
                return None;
            }
            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count {
                let len = DragQueryFileW(hdrop, i, None);
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; (len + 1) as usize];
                let got = DragQueryFileW(hdrop, i, Some(&mut buf));
                if got > 0 {
                    out.push(PathBuf::from(String::from_utf16_lossy(&buf[..got as usize])));
                }
            }
            if out.is_empty() { None } else { Some(out) }
        })()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    r
}

/// Whether this process runs under the LocalSystem account. Errors are returned so callers fail
/// closed instead of mistaking an unverifiable process identity for an ordinary interactive user.
pub(crate) fn process_is_system() -> Result<bool> {
    Ok(current_process_user_sid()? == "S-1-5-18")
}

/// Owns a Win32 handle and closes it on drop, so error paths in the helper launcher cannot leak it.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new() -> Self {
        Self(HANDLE::default())
    }

    fn raw(&self) -> HANDLE {
        self.0
    }

    fn is_valid(&self) -> bool {
        !self.0.is_invalid()
    }

    fn take(&mut self) -> HANDLE {
        std::mem::replace(&mut self.0, HANDLE::default())
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Set when Windows refused to revert a thread's impersonation token. Every later clipboard file
/// operation is then refused instead of ever running under a token that was left behind.
static IMPERSONATION_POISONED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Installs `token` as this thread's impersonation token for the guard's lexical scope only.
/// Never held across an await: callers only run synchronous file-system work under it.
struct ThreadImpersonation;

impl ThreadImpersonation {
    fn enter(token: HANDLE) -> Result<Self> {
        if IMPERSONATION_POISONED.load(std::sync::atomic::Ordering::Acquire) {
            bail!("thread impersonation previously failed to revert");
        }
        unsafe {
            // Do not stack impersonation on a thread whose existing token we cannot restore.
            let mut existing = HANDLE::default();
            match OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut existing) {
                Ok(()) => {
                    let _ = CloseHandle(existing);
                    bail!("thread already has an impersonation token");
                }
                Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) => {}
                Err(e) => return Err(e).context("OpenThreadToken failed"),
            }
            SetThreadToken(None, Some(token)).context("SetThreadToken failed")?;
        }
        Ok(Self)
    }
}

impl Drop for ThreadImpersonation {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() }.is_err() {
            IMPERSONATION_POISONED.store(true, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Identity of the interactive user whose Explorer clipboard supplied an HDROP file list.
/// The SYSTEM service only enumerates and opens those files while impersonating this token,
/// after confirming the same user and logon session are still active and unlocked.
pub struct ClipboardUser {
    token: OwnedHandle,
    session_id: u32,
    sid: String,
    authentication_id: LUID,
}

// HANDLE values are kernel object references that may be used from any thread.
unsafe impl Send for ClipboardUser {}
unsafe impl Sync for ClipboardUser {}

impl ClipboardUser {
    fn from_token(token: OwnedHandle, session_id: u32) -> Result<Self> {
        if !token.is_valid() {
            bail!("invalid impersonation token");
        }
        let sid = token_user_sid(token.raw())?;
        let stats = token_statistics(token.raw())?;
        Ok(Self { token, session_id, sid, authentication_id: stats.AuthenticationId })
    }

    /// Refuses when the active session switched, locked/disconnected, or now belongs to another logon.
    fn ensure_still_current(&self) -> Result<()> {
        let active = unsafe { WTSGetActiveConsoleSessionId() };
        if active == u32::MAX || active != self.session_id {
            bail!("interactive session changed");
        }
        ensure_session_active_and_unlocked(self.session_id)?;
        unsafe {
            let mut current = OwnedHandle::new();
            WTSQueryUserToken(self.session_id, &mut current.0).context("WTSQueryUserToken failed")?;
            if !current.is_valid() {
                bail!("WTSQueryUserToken returned no token");
            }
            let sid = token_user_sid(current.raw())?;
            let stats = token_statistics(current.raw())?;
            if !same_logon(&self.sid, self.authentication_id, &sid, stats.AuthenticationId) {
                bail!("interactive user or logon session changed");
            }
        }
        Ok(())
    }

    /// Runs a synchronous closure as the captured interactive user and reverts before returning.
    pub(crate) fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T> {
        self.ensure_still_current()?;
        let _guard = ThreadImpersonation::enter(self.token.raw())?;
        Ok(f())
    }
}

fn same_logon(expected_sid: &str, expected_auth: LUID, observed_sid: &str, observed_auth: LUID) -> bool {
    !expected_sid.is_empty() && expected_sid == observed_sid && expected_auth == observed_auth
}

/// Fail-closed check of the interactive user's session: the query must succeed, the session must
/// be active (not disconnected), and Windows must report it as unlocked.
fn ensure_session_active_and_unlocked(session_id: u32) -> Result<()> {
    if session_id == u32::MAX {
        bail!("no active interactive session");
    }
    unsafe {
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session_id, WTSConnectState, &mut buf, &mut bytes)
            .context("querying session state failed")?;
        if buf.is_null() || (bytes as usize) < size_of::<WTS_CONNECTSTATE_CLASS>() {
            if !buf.is_null() {
                WTSFreeMemory(buf.0 as *mut c_void);
            }
            bail!("session state unavailable");
        }
        let state = *(buf.0 as *const WTS_CONNECTSTATE_CLASS);
        WTSFreeMemory(buf.0 as *mut c_void);
        if state != WTSActive {
            bail!("interactive session is not active");
        }

        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session_id, WTSSessionInfoEx, &mut buf, &mut bytes)
            .context("querying session lock state failed")?;
        if buf.is_null() || (bytes as usize) < size_of::<WTSINFOEXW>() {
            if !buf.is_null() {
                WTSFreeMemory(buf.0 as *mut c_void);
            }
            bail!("session lock state unavailable");
        }
        let info = &*(buf.0 as *const WTSINFOEXW);
        // Only level 1 reports the per-session lock flag; any other value cannot confirm it.
        let flags = (info.Level == 1).then(|| info.Data.WTSInfoExLevel1.SessionFlags);
        WTSFreeMemory(buf.0 as *mut c_void);
        let Some(flags) = flags else {
            bail!("unexpected session info level");
        };
        if flags == WTS_SESSIONSTATE_LOCK as i32 {
            bail!("interactive session is locked");
        }
        if flags != WTS_SESSIONSTATE_UNLOCK as i32 {
            bail!("unrecognized session lock state: {flags}");
        }
    }
    Ok(())
}

/// A SYSTEM worker in Session 0 cannot read Explorer's CF_HDROP, but it can still see the
/// clipboard format list (CF_HDROP or an OLE DataObject). Only then is spawning a helper in
/// the active user session worthwhile; ordinary text/image copies must stay cheap.
fn clipboard_may_contain_hidden_hdrop() -> bool {
    if !open_clip_retry() {
        return false;
    }
    let data_object = cf_data_object();
    let mut has_hdrop = false;
    let mut has_data_object = false;
    unsafe {
        let mut fmt = 0u32;
        loop {
            fmt = EnumClipboardFormats(fmt);
            if fmt == 0 {
                break;
            }
            if fmt == CF_HDROP {
                has_hdrop = true;
            }
            if data_object != 0 && fmt == data_object {
                has_data_object = true;
            }
        }
        let _ = CloseClipboard();
    }
    if has_hdrop {
        return true;
    }
    if !has_data_object {
        return false;
    }
    let png = cf_png();
    let text_or_image_available = unsafe {
        IsClipboardFormatAvailable(CF_UNICODETEXT).is_ok()
            || IsClipboardFormatAvailable(CF_DIB).is_ok()
            || IsClipboardFormatAvailable(CF_DIBV5).is_ok()
            || (png != 0 && IsClipboardFormatAvailable(png).is_ok())
    };
    !text_or_image_available
}

const MAX_HDROP_HELPER_OUTPUT_BYTES: usize = 1024 * 1024;

fn encode_hdrop_helper_output(paths: &[PathBuf]) -> String {
    let items: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string())
}

fn parse_hdrop_helper_output(bytes: &[u8]) -> Option<Vec<PathBuf>> {
    let items: Vec<String> = serde_json::from_slice(bytes).ok()?;
    if items.is_empty() {
        return None;
    }
    Some(items.into_iter().map(PathBuf::from).collect())
}

/// Entry point for the short-lived `--mist-clip-read-files` child running in the interactive
/// user's session. It reads only CF_HDROP directly and never spawns another helper.
pub fn run_clip_read_files_helper() -> i32 {
    if clipboard_owned_by_rdp_client() || has_remote_origin_marker() {
        return 0;
    }
    let Some(paths) = get_hdrop_paths_direct() else {
        return 0;
    };
    let payload = encode_hdrop_helper_output(&paths);
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(payload.as_bytes());
    let _ = out.flush();
    0
}

fn read_hdrop_paths_via_user_session() -> Option<ClipboardFiles> {
    let exe = std::env::current_exe().ok()?;
    unsafe {
        let sid = WTSGetActiveConsoleSessionId();
        if sid == u32::MAX {
            return None;
        }
        // Validate the interactive user's session itself, not the service's session 0.
        ensure_session_active_and_unlocked(sid).ok()?;
        // Only when this worker shares that session can its input desktop be inspected; a
        // session-0 service has no view of the user's desktop and relies on the WTS lock state.
        if win_desktop::current_session_state().is_some_and(|s| s.my_sid == sid) {
            if let Some(desk) = win_desktop::query_input_desktop_name() {
                if win_desktop::is_secure_desktop_name(&desk) {
                    return None;
                }
            }
        }
        let mut user_tok = OwnedHandle::new();
        if WTSQueryUserToken(sid, &mut user_tok.0).is_err() || !user_tok.is_valid() {
            return None;
        }
        // Primary token: launches the short-lived helper that reads Explorer's CF_HDROP.
        let mut prim_tok = OwnedHandle::new();
        DuplicateTokenEx(
            user_tok.raw(),
            TOKEN_ALL_ACCESS,
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut prim_tok.0,
        )
        .ok()?;
        // Impersonation token: retained so enumeration and later fetches only ever run with
        // this interactive user's own file access, never with the SYSTEM service token.
        let mut imp_tok = OwnedHandle::new();
        DuplicateTokenEx(
            user_tok.raw(),
            TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE,
            None,
            SecurityImpersonation,
            TokenImpersonation,
            &mut imp_tok.0,
        )
        .ok()?;
        drop(user_tok);
        let clip_user = ClipboardUser::from_token(imp_tok, sid).ok()?;
        // Refuse to launch if the active session changed or locked while the token was duplicated.
        clip_user.ensure_still_current().ok()?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };
        let mut out_read = OwnedHandle::new();
        let mut out_write = OwnedHandle::new();
        if CreatePipe(&mut out_read.0, &mut out_write.0, Some(&sa), 0).is_err() {
            return None;
        }
        if SetHandleInformation(out_read.raw(), HANDLE_FLAG_INHERIT.0, Default::default()).is_err() {
            return None;
        }

        let cmdline = format!("{} --mist-clip-read-files", quote_arg(&exe.to_string_lossy()));
        let mut cmd_w = to_wide(&cmdline);
        let mut desk_w = to_wide("winsta0\\default");
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desk_w.as_mut_ptr()),
            dwFlags: STARTF_USESTDHANDLES,
            hStdOutput: out_write.raw(),
            hStdError: out_write.raw(),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            Some(prim_tok.raw()),
            PCWSTR::null(),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        // Close the write end in the parent so the pipe reaches EOF when the helper exits.
        drop(out_write);
        drop(prim_tok);
        if created.is_err() {
            return None;
        }
        let _ = CloseHandle(pi.hThread);
        let process = OwnedHandle(pi.hProcess);

        let mut out_reader = std::fs::File::from_raw_handle(out_read.take().0 as RawHandle);
        let reader = std::thread::Builder::new()
            .name("mist-clip-read-files".into())
            .spawn(move || -> Vec<u8> {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match out_reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let remaining = MAX_HDROP_HELPER_OUTPUT_BYTES.saturating_sub(buf.len());
                            if remaining > 0 {
                                buf.extend_from_slice(&chunk[..n.min(remaining)]);
                            }
                        }
                    }
                }
                buf
            });
        let Ok(reader) = reader else {
            let _ = TerminateProcess(process.raw(), 1);
            return None;
        };
        let wait = WaitForSingleObject(process.raw(), 3000);
        let completed = wait == WAIT_OBJECT_0;
        if !completed {
            let _ = TerminateProcess(process.raw(), 1);
        }
        let bytes = reader.join().unwrap_or_default();
        if !completed {
            return None;
        }
        let paths = parse_hdrop_helper_output(&bytes)?;
        // The user may have switched or locked the workstation while the helper was running.
        clip_user.ensure_still_current().ok()?;
        Some(ClipboardFiles::interactive_user(paths, Arc::new(clip_user)))
    }
}

/// Read local file paths from `CF_HDROP` if the clipboard currently holds copied files.
/// When running as SYSTEM in Session 0, has Explorer's data object rendered in the active
/// interactive user session instead, because Win32 hides CF_HDROP from a SYSTEM worker.
/// The returned paths stay bound to the identity that is allowed to enumerate/read them.
pub fn get_hdrop_paths() -> Option<ClipboardFiles> {
    let running_as_system = process_is_system().ok()?;
    if !running_as_system {
        // Ordinary interactive process: its own token is the clipboard owner.
        return get_hdrop_paths_direct().map(ClipboardFiles::current_user);
    }
    // SYSTEM never uses paths read under its own token, even if a direct read happens to work.
    // The sender retries a failed read every tick; ask the helper at most once per sequence.
    static HELPER_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let seq = get_clipboard_seq();
    if HELPER_SEQ.swap(seq, std::sync::atomic::Ordering::Relaxed) != seq
        && clipboard_may_contain_hidden_hdrop()
    {
        return read_hdrop_paths_via_user_session();
    }
    None
}

/// Read rich text (HTML and/or RTF) alongside plain-text fallback when HTML or RTF is on the clipboard.
pub fn get_rich_text() -> Option<RichTextBundle> {
    let html_fmt = cf_html();
    let rtf_fmt = cf_rtf();
    unsafe {
        let has_html = html_fmt != 0 && IsClipboardFormatAvailable(html_fmt).is_ok();
        let has_rtf = rtf_fmt != 0 && IsClipboardFormatAvailable(rtf_fmt).is_ok();
        if !has_html && !has_rtf {
            return None;
        }
    }
    if !open_clip_retry() {
        return None;
    }
    let res = unsafe {
        let html = if html_fmt != 0 {
            GetClipboardData(html_fmt)
                .ok()
                .and_then(copy_hglobal_bytes)
                .and_then(|b| unwrap_cf_html(&b))
        } else {
            None
        };
        let rtf = if rtf_fmt != 0 {
            GetClipboardData(rtf_fmt)
                .ok()
                .and_then(copy_hglobal_bytes)
                .map(|mut b| {
                    if let Some(nul) = b.iter().position(|&x| x == 0) {
                        b.truncate(nul);
                    }
                    b
                })
                .filter(|b| !b.is_empty())
        } else {
            None
        };
        let plain = GetClipboardData(CF_UNICODETEXT)
            .ok()
            .and_then(|h| {
                let g = HGLOBAL(h.0);
                let p = GlobalLock(g) as *const u16;
                if p.is_null() {
                    return None;
                }
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
                let _ = GlobalUnlock(g);
                Some(s.replace("\r\n", "\n"))
            })
            .unwrap_or_default();
        if html.is_none() && rtf.is_none() {
            None
        } else {
            Some(RichTextBundle { plain, html, rtf })
        }
    };
    unsafe {
        let _ = CloseClipboard();
    }
    res
}

/// Write plain text + HTML Format + Rich Text Format atomically to the Windows clipboard.
pub fn set_rich_text(b: &RichTextBundle) -> bool {
    let html_fmt = cf_html();
    let rtf_fmt = cf_rtf();
    let w: Vec<u16> = b
        .plain
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    if !open_clip_retry() {
        return false;
    }
    let ok = unsafe {
        (|| -> Result<()> {
            let _ = EmptyClipboard();
            let g_txt = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2)?;
            let p = GlobalLock(g_txt) as *mut u16;
            if p.is_null() {
                bail!("GlobalLock failed");
            }
            std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
            let _ = GlobalUnlock(g_txt);
            SetClipboardData(CF_UNICODETEXT, Some(HANDLE(g_txt.0)))?;
            mark_remote_origin();

            if let Some(html) = b.html.as_deref() {
                if html_fmt != 0 {
                    let framed = wrap_cf_html(html);
                    let g_html = alloc_hglobal(&framed)?;
                    let _ = SetClipboardData(html_fmt, Some(HANDLE(g_html.0)));
                }
            }
            if let Some(rtf) = b.rtf.as_deref() {
                if rtf_fmt != 0 {
                    let mut nul_rtf = rtf.to_vec();
                    if nul_rtf.last() != Some(&0) {
                        nul_rtf.push(0);
                    }
                    let g_rtf = alloc_hglobal(&nul_rtf)?;
                    let _ = SetClipboardData(rtf_fmt, Some(HANDLE(g_rtf.0)));
                }
            }
            Ok(())
        })()
        .is_ok()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    ok
}

/// Place local file paths onto the Windows clipboard as `CF_HDROP` (used by tests to simulate Explorer Copy).
pub fn set_hdrop_paths(paths: &[PathBuf]) -> bool {
    // DROPFILES header is 20 bytes: pFiles(u32=20), pt.x(i32=0), pt.y(i32=0), fNC(i32=0), fWide(i32=1).
    let mut wide: Vec<u16> = Vec::new();
    for p in paths {
        wide.extend(p.to_string_lossy().encode_utf16());
        wide.push(0);
    }
    wide.push(0);
    let mut raw = Vec::with_capacity(20 + wide.len() * 2);
    raw.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    raw.extend_from_slice(&0i32.to_le_bytes());  // pt.x
    raw.extend_from_slice(&0i32.to_le_bytes());  // pt.y
    raw.extend_from_slice(&0i32.to_le_bytes());  // fNC
    raw.extend_from_slice(&1i32.to_le_bytes());  // fWide = TRUE
    for u in wide {
        raw.extend_from_slice(&u.to_le_bytes());
    }
    if !open_clip_retry() {
        return false;
    }
    let ok = unsafe {
        (|| -> Result<()> {
            let g = alloc_hglobal(&raw)?;
            let _ = EmptyClipboard();
            SetClipboardData(CF_HDROP, Some(HANDLE(g.0)))?;
            Ok(())
        })()
        .is_ok()
    };
    unsafe {
        let _ = CloseClipboard();
    }
    ok
}

fn unix_sec_to_filetime(sec: i64) -> FILETIME {
    // 11644473600 seconds between 1601-01-01 and 1970-01-01
    let ticks = ((sec.max(0) as u64) + 11_644_473_600) * 10_000_000;
    FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    }
}

fn build_file_group_descriptor_hglobal(offer: &FileOffer) -> Result<HGLOBAL> {
    let count = offer.entries.len();
    let hdr_off = std::mem::offset_of!(FILEGROUPDESCRIPTORW, fgd);
    let total_bytes = hdr_off + count * size_of::<FILEDESCRIPTORW>();
    let mut raw = vec![0u8; total_bytes.max(size_of::<FILEGROUPDESCRIPTORW>())];
    raw[0..4].copy_from_slice(&(count as u32).to_le_bytes());

    for (i, entry) in offer.entries.iter().enumerate() {
        let mut fd: FILEDESCRIPTORW = unsafe { std::mem::zeroed() };
        fd.dwFlags = (FD_ATTRIBUTES.0 | FD_FILESIZE.0 | FD_WRITESTIME.0 | FD_PROGRESSUI.0
            | FD_UNICODE.0) as u32;
        fd.dwFileAttributes = if entry.is_dir { FILE_ATTRIBUTE_DIRECTORY.0 } else { FILE_ATTRIBUTE_NORMAL.0 };
        fd.nFileSizeHigh = (entry.size >> 32) as u32;
        fd.nFileSizeLow = (entry.size & 0xFFFF_FFFF) as u32;
        fd.ftLastWriteTime = unix_sec_to_filetime(entry.mtime_sec);
        let win_rel = entry.rel_path.replace('/', "\\");
        let mut name_buf = [0u16; 260];
        let utf16: Vec<u16> = win_rel.encode_utf16().take(name_buf.len() - 1).collect();
        name_buf[..utf16.len()].copy_from_slice(&utf16);
        fd.cFileName = name_buf;

        let dst_off = hdr_off + i * size_of::<FILEDESCRIPTORW>();
        let src_bytes = unsafe {
            std::slice::from_raw_parts((&fd as *const FILEDESCRIPTORW) as *const u8, size_of::<FILEDESCRIPTORW>())
        };
        raw[dst_off..dst_off + size_of::<FILEDESCRIPTORW>()].copy_from_slice(src_bytes);
    }

    alloc_hglobal(&raw)
}

// ---------------- COM IEnumFORMATETC ----------------

#[implement(IEnumFORMATETC)]
struct FormatEnum {
    formats: Vec<FORMATETC>,
    index: Mutex<usize>,
}

impl IEnumFORMATETC_Impl for FormatEnum_Impl {
    fn Next(&self, celt: u32, rgelt: *mut FORMATETC, pceltfetched: *mut u32) -> windows::core::HRESULT {
        if rgelt.is_null() {
            return E_POINTER;
        }
        let mut idx = self.index.lock().unwrap();
        let mut fetched = 0u32;
        while fetched < celt && *idx < self.formats.len() {
            unsafe {
                *rgelt.add(fetched as usize) = self.formats[*idx];
            }
            *idx += 1;
            fetched += 1;
        }
        if !pceltfetched.is_null() {
            unsafe {
                *pceltfetched = fetched;
            }
        }
        if fetched == celt { S_OK } else { S_FALSE }
    }

    fn Skip(&self, celt: u32) -> windows::core::Result<()> {
        let mut idx = self.index.lock().unwrap();
        let target = (*idx).saturating_add(celt as usize);
        if target <= self.formats.len() {
            *idx = target;
            Ok(())
        } else {
            *idx = self.formats.len();
            Err(S_FALSE.into())
        }
    }

    fn Reset(&self) -> windows::core::Result<()> {
        *self.index.lock().unwrap() = 0;
        Ok(())
    }

    fn Clone(&self) -> windows::core::Result<IEnumFORMATETC> {
        let idx = *self.index.lock().unwrap();
        Ok(FormatEnum { formats: self.formats.clone(), index: Mutex::new(idx) }.into())
    }
}

// ---------------- COM IStream (on-demand streaming reader) ----------------

struct LazyStreamState {
    reader: Option<Box<dyn FileStreamReader>>,
    pos: u64,
    eof: bool,
}

#[implement(IStream)]
struct LazyFileStream {
    offer_id: u64,
    file_index: u32,
    size: u64,
    fetcher: Arc<dyn FileFetcher>,
    state: Mutex<LazyStreamState>,
}

impl LazyFileStream {
    fn new(offer_id: u64, file_index: u32, size: u64, fetcher: Arc<dyn FileFetcher>) -> Self {
        Self {
            offer_id,
            file_index,
            size,
            fetcher,
            state: Mutex::new(LazyStreamState { reader: None, pos: 0, eof: false }),
        }
    }
}

impl ISequentialStream_Impl for LazyFileStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> windows::core::HRESULT {
        if pv.is_null() {
            return E_POINTER;
        }
        if cb == 0 {
            if !pcbread.is_null() {
                unsafe {
                    *pcbread = 0;
                }
            }
            return S_OK;
        }
        let mut st = self.state.lock().unwrap();
        if st.eof {
            if !pcbread.is_null() {
                unsafe {
                    *pcbread = 0;
                }
            }
            return S_FALSE;
        }
        if st.reader.is_none() {
            match self.fetcher.open_file(self.offer_id, self.file_index, st.pos) {
                Ok(r) => st.reader = Some(r),
                Err(_) => return windows::Win32::Foundation::E_FAIL,
            }
        }
        let dst = unsafe { std::slice::from_raw_parts_mut(pv as *mut u8, cb as usize) };
        let mut total = 0usize;
        while total < dst.len() {
            let res = st.reader.as_mut().unwrap().read_some(&mut dst[total..]);
            match res {
                Ok(0) => {
                    if st.pos < self.size {
                        st.reader = None;
                        if !pcbread.is_null() { unsafe { *pcbread = total as u32; } }
                        return windows::Win32::Foundation::E_FAIL;
                    }
                    st.eof = true;
                    break;
                }
                Ok(n) => {
                    total += n;
                    st.pos += n as u64;
                }
                Err(_) => {
                    // S_FALSE is a normal EOF to Explorer, even after a partial read.
                    st.reader = None;
                    if !pcbread.is_null() { unsafe { *pcbread = total as u32; } }
                    return windows::Win32::Foundation::E_FAIL;
                }
            }
        }
        if !pcbread.is_null() {
            unsafe {
                *pcbread = total as u32;
            }
        }
        if total < cb as usize { S_FALSE } else { S_OK }
    }

    fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> windows::core::HRESULT {
        E_NOTIMPL
    }
}

impl IStream_Impl for LazyFileStream_Impl {
    fn Seek(&self, dlibmove: i64, dworigin: STREAM_SEEK, plibnewposition: *mut u64) -> windows::core::Result<()> {
        let mut st = self.state.lock().unwrap();
        let base: i64 = match dworigin {
            STREAM_SEEK_SET => 0,
            STREAM_SEEK_CUR => st.pos as i64,
            STREAM_SEEK_END => self.size as i64,
            _ => return Err(E_INVALIDARG.into()),
        };
        let target = base.checked_add(dlibmove).ok_or_else(|| windows::core::Error::from(E_INVALIDARG))?;
        if target < 0 {
            return Err(E_INVALIDARG.into());
        }
        let target = target as u64;
        if target != st.pos {
            st.reader = None;
            st.pos = target;
            st.eof = target >= self.size;
        }
        if !plibnewposition.is_null() {
            unsafe {
                *plibnewposition = st.pos;
            }
        }
        Ok(())
    }

    fn SetSize(&self, _libnewsize: u64) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn CopyTo(&self, pstm: Ref<'_, IStream>, cb: u64, pcbread: *mut u64, pcbwritten: *mut u64) -> windows::core::Result<()> {
        let Some(dst) = pstm.as_ref() else {
            return Err(E_POINTER.into());
        };
        let mut rem = cb;
        let mut total_r = 0u64;
        let mut total_w = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        while rem > 0 {
            let chunk = (rem as usize).min(buf.len()) as u32;
            let mut got = 0u32;
            let hr = self.Read(buf.as_mut_ptr() as *mut c_void, chunk, &mut got);
            if hr.is_err() {
                return Err(hr.into());
            }
            if got == 0 {
                break;
            }
            total_r += got as u64;
            let mut written = 0u32;
            unsafe {
                let whr = dst.Write(buf.as_ptr() as *const c_void, got, Some(&mut written));
                if whr.is_err() {
                    return Err(whr.into());
                }
            }
            total_w += written as u64;
            rem = rem.saturating_sub(got as u64);
        }
        if !pcbread.is_null() {
            unsafe {
                *pcbread = total_r;
            }
        }
        if !pcbwritten.is_null() {
            unsafe {
                *pcbwritten = total_w;
            }
        }
        Ok(())
    }

    fn Commit(&self, _grfcommitflags: &STGC) -> windows::core::Result<()> {
        Ok(())
    }

    fn Revert(&self) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn LockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: &LOCKTYPE) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn UnlockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: u32) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, _grfstatflag: &STATFLAG) -> windows::core::Result<()> {
        if pstatstg.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *pstatstg = std::mem::zeroed();
            (*pstatstg).r#type = STGTY_STREAM.0 as u32;
            (*pstatstg).cbSize = self.size;
            (*pstatstg).grfMode = STGM_READ;
        }
        Ok(())
    }

    fn Clone(&self) -> windows::core::Result<IStream> {
        Err(E_NOTIMPL.into())
    }
}

// ---------------- COM IDataObject ----------------

#[implement(IDataObject)]
struct RemoteFilesDataObject {
    offer: FileOffer,
    fetcher: Arc<dyn FileFetcher>,
    cf_fgd: u16,
    cf_contents: u16,
    cf_drop_effect: u16,
    cf_remote_origin: u16,
}

impl RemoteFilesDataObject {
    fn new(offer: FileOffer, fetcher: Arc<dyn FileFetcher>) -> Self {
        Self {
            offer,
            fetcher,
            cf_fgd: cf_file_descriptor_w(),
            cf_contents: cf_file_contents(),
            cf_drop_effect: unsafe { RegisterClipboardFormatW(CFSTR_PREFERREDDROPEFFECT) as u16 },
            cf_remote_origin: cf_remote_origin() as u16,
        }
    }

    fn is_remote_origin(&self, cf_format: u16) -> bool {
        self.cf_remote_origin != 0 && cf_format == self.cf_remote_origin
    }

    fn supported_formats(&self) -> Vec<FORMATETC> {
        let mut formats = vec![
            FORMATETC {
                cfFormat: self.cf_fgd,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            },
            FORMATETC {
                cfFormat: self.cf_contents,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_ISTREAM.0 as u32,
            },
            FORMATETC {
                cfFormat: self.cf_drop_effect,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            },
        ];
        if self.cf_remote_origin != 0 {
            formats.push(FORMATETC {
                cfFormat: self.cf_remote_origin,
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: -1,
                tymed: TYMED_HGLOBAL.0 as u32,
            });
        }
        formats
    }
}

impl IDataObject_Impl for RemoteFilesDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> windows::core::Result<STGMEDIUM> {
        if pformatetcin.is_null() {
            return Err(E_POINTER.into());
        }
        let fe = unsafe { *pformatetcin };
        if fe.dwAspect != DVASPECT_CONTENT.0 {
            return Err(DV_E_FORMATETC.into());
        }
        if fe.cfFormat == self.cf_fgd || fe.cfFormat == self.cf_drop_effect || self.is_remote_origin(fe.cfFormat) {
            if (fe.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                return Err(DV_E_TYMED.into());
            }
            let data = if self.is_remote_origin(fe.cfFormat) {
                alloc_hglobal(&[1u8])
            } else if fe.cfFormat == self.cf_drop_effect {
                alloc_hglobal(&DROPEFFECT_COPY.0.to_le_bytes())
            } else {
                build_file_group_descriptor_hglobal(&self.offer)
            };
            let hglobal = data
                .map_err(|_| windows::core::Error::from(windows::Win32::Foundation::E_FAIL))?;
            return Ok(STGMEDIUM {
                tymed: TYMED_HGLOBAL.0 as u32,
                u: STGMEDIUM_0 { hGlobal: hglobal },
                pUnkForRelease: ManuallyDrop::new(None),
            });
        }
        if fe.cfFormat == self.cf_contents {
            if (fe.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                return Err(DV_E_TYMED.into());
            }
            if fe.lindex < 0 || (fe.lindex as usize) >= self.offer.entries.len() {
                return Err(DV_E_LINDEX.into());
            }
            let idx = fe.lindex as usize;
            let entry = &self.offer.entries[idx];
            if entry.is_dir {
                return Err(DV_E_LINDEX.into());
            }
            let stream: IStream =
                LazyFileStream::new(self.offer.offer_id, fe.lindex as u32, entry.size, self.fetcher.clone()).into();
            return Ok(STGMEDIUM {
                tymed: TYMED_ISTREAM.0 as u32,
                u: STGMEDIUM_0 { pstm: ManuallyDrop::new(Some(stream)) },
                pUnkForRelease: ManuallyDrop::new(None),
            });
        }
        Err(DV_E_FORMATETC.into())
    }

    fn GetDataHere(&self, _pformatetc: *const FORMATETC, _pmedium: *mut STGMEDIUM) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> windows::core::HRESULT {
        if pformatetc.is_null() {
            return E_POINTER;
        }
        let fe = unsafe { *pformatetc };
        if fe.dwAspect != DVASPECT_CONTENT.0 {
            return DV_E_FORMATETC;
        }
        if fe.cfFormat == self.cf_fgd || fe.cfFormat == self.cf_drop_effect || self.is_remote_origin(fe.cfFormat) {
            return if (fe.tymed & (TYMED_HGLOBAL.0 as u32)) != 0 { S_OK } else { DV_E_TYMED };
        }
        if fe.cfFormat == self.cf_contents {
            if (fe.tymed & (TYMED_ISTREAM.0 as u32)) == 0 {
                return DV_E_TYMED;
            }
            if fe.lindex == -1 || (fe.lindex >= 0 && (fe.lindex as usize) < self.offer.entries.len()) {
                return S_OK;
            }
            return DV_E_LINDEX;
        }
        DV_E_FORMATETC
    }

    fn GetCanonicalFormatEtc(&self, _pformatectin: *const FORMATETC, pformatetcout: *mut FORMATETC) -> windows::core::HRESULT {
        if !pformatetcout.is_null() {
            unsafe {
                (*pformatetcout).ptd = std::ptr::null_mut();
            }
        }
        DATA_S_SAMEFORMATETC
    }

    fn SetData(&self, _pformatetc: *const FORMATETC, _pmedium: *const STGMEDIUM, _frelease: windows::core::BOOL) -> windows::core::Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> windows::core::Result<IEnumFORMATETC> {
        // DATADIR_GET == 1
        if dwdirection != 1 {
            return Err(E_NOTIMPL.into());
        }
        Ok(FormatEnum { formats: self.supported_formats(), index: Mutex::new(0) }.into())
    }

    fn DAdvise(&self, _pformatetc: *const FORMATETC, _advf: u32, _padvsink: Ref<'_, IAdviseSink>) -> windows::core::Result<u32> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> windows::core::Result<()> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> windows::core::Result<IEnumSTATDATA> {
        Err(windows::Win32::Foundation::OLE_E_ADVISENOTSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clip::files::FileEntry;

    struct Interrupted(bool);

    impl FileFetcher for Interrupted {
        fn open_file(&self, _: u64, _: u32, _: u64) -> Result<Box<dyn FileStreamReader>> {
            Ok(Box::new(Interrupted(false)))
        }
    }

    impl FileStreamReader for Interrupted {
        fn total_size(&self) -> u64 { 2 }
        fn read_some(&mut self, dst: &mut [u8]) -> Result<usize> {
            if self.0 { bail!("cancelled"); }
            self.0 = true;
            dst[0] = 1;
            Ok(1)
        }
    }

    #[test]
    fn host_com_sddl_grants_user_system_admins_and_interactive_users() {
        let sddl = build_host_com_sddl("S-1-5-18");
        assert_eq!(
            sddl,
            "O:S-1-5-18G:S-1-5-18D:(A;;0x3;;;S-1-5-18)(A;;0x3;;;SY)(A;;0x3;;;BA)(A;;0x3;;;IU)S:(ML;;NW;;;ME)"
        );
        for part in ["O:S-1-5-18G:S-1-5-18", "(A;;0x3;;;SY)", "(A;;0x3;;;BA)", "(A;;0x3;;;IU)", "S:(ML;;NW;;;ME)"] {
            assert!(sddl.contains(part), "SDDL missing {part}: {sddl}");
        }
    }

    #[test]
    fn host_com_sddl_converts_to_a_valid_absolute_security_descriptor() {
        let sddl = build_host_com_sddl("S-1-5-18");
        let absolute = build_absolute_sd_from_sddl(&sddl).expect("absolute SD must build");
        assert!(unsafe { IsValidSecurityDescriptor(absolute.as_psd()) }.as_bool());
    }

    #[test]
    fn host_com_sddl_accepts_the_real_account_sid() {
        let sid = current_process_user_sid().expect("current process SID");
        let sddl = build_host_com_sddl(&sid);
        let absolute = build_absolute_sd_from_sddl(&sddl).expect("absolute SD for real user SID");
        assert!(unsafe { IsValidSecurityDescriptor(absolute.as_psd()) }.as_bool());
    }

    #[test]
    fn interrupted_paste_is_not_a_successful_short_read() {
        let stream: IStream = LazyFileStream::new(1, 0, 2, Arc::new(Interrupted(false))).into();
        let mut buf = [0u8; 2];
        let mut n = 0;
        let hr = unsafe { stream.Read(buf.as_mut_ptr().cast(), 2, Some(&mut n)) };
        assert!(hr.is_err());
        assert_eq!(n, 1);
    }

    struct UnusedFetcher;

    impl FileFetcher for UnusedFetcher {
        fn open_file(&self, _: u64, _: u32, _: u64) -> Result<Box<dyn FileStreamReader>> {
            bail!("file bytes should only be fetched when a stream is read");
        }
    }

    #[test]
    fn executable_offer_advertises_copy_and_a_deferred_file_stream() {
        let offer = FileOffer {
            offer_id: 1,
            entries: vec![FileEntry {
                rel_path: "測試.exe".into(),
                size: 24,
                is_dir: false,
                mtime_sec: 0,
            }],
        };
        let object = RemoteFilesDataObject::new(offer, Arc::new(UnusedFetcher));
        let formats = object.supported_formats();
        let cf_drop_effect = object.cf_drop_effect;
        let cf_contents = object.cf_contents;
        assert_ne!(cf_drop_effect, 0);
        let data: IDataObject = object.into();

        unsafe {
            let effect = formats.iter().find(|spec| spec.cfFormat == cf_drop_effect).unwrap();
            assert_eq!(data.QueryGetData(effect), S_OK);
            let mut medium = data.GetData(effect).unwrap();
            let bytes = copy_hglobal_bytes(HANDLE(medium.u.hGlobal.0)).unwrap();
            ReleaseStgMedium(&mut medium);
            assert_eq!(bytes[..4], DROPEFFECT_COPY.0.to_le_bytes());

            let mut contents = *formats.iter().find(|spec| spec.cfFormat == cf_contents).unwrap();
            contents.lindex = 0;
            assert_eq!(data.QueryGetData(&contents), S_OK);
            let mut medium = data.GetData(&contents).unwrap();
            assert_eq!(medium.tymed, TYMED_ISTREAM.0 as u32);
            ReleaseStgMedium(&mut medium);
        }
    }

    #[test]
    fn remote_files_offer_advertises_remote_origin_marker() {
        let offer = FileOffer {
            offer_id: 2,
            entries: vec![FileEntry {
                rel_path: "檔案.txt".into(),
                size: 5,
                is_dir: false,
                mtime_sec: 0,
            }],
        };
        let object = RemoteFilesDataObject::new(offer, Arc::new(UnusedFetcher));
        let cf_origin = object.cf_remote_origin;
        assert_ne!(cf_origin, 0);
        assert_eq!(cf_origin, cf_remote_origin() as u16);
        let origin = *object
            .supported_formats()
            .iter()
            .find(|spec| spec.cfFormat == cf_origin)
            .expect("remote origin format must be advertised");
        assert_eq!(origin.tymed, TYMED_HGLOBAL.0 as u32);
        assert_eq!(origin.lindex, -1);
        let data: IDataObject = object.into();

        unsafe {
            assert_eq!(data.QueryGetData(&origin), S_OK);
            let mut medium = data.GetData(&origin).unwrap();
            assert_eq!(medium.tymed, TYMED_HGLOBAL.0 as u32);
            let bytes = copy_hglobal_bytes(HANDLE(medium.u.hGlobal.0)).unwrap();
            ReleaseStgMedium(&mut medium);
            assert_eq!(bytes.first(), Some(&1u8));
        }
    }

    #[test]
    fn hdrop_helper_output_roundtrips_unicode_paths_and_rejects_empty_or_bad_json() {
        let paths = vec![
            PathBuf::from(r"C:\使用者\小雪\報告 2026.txt"),
            PathBuf::from(r"D:\資料\測試檔.bin"),
        ];
        let encoded = encode_hdrop_helper_output(&paths);
        assert!(encoded.contains("報告"));
        assert_eq!(parse_hdrop_helper_output(encoded.as_bytes()), Some(paths));

        assert_eq!(encode_hdrop_helper_output(&[]), "[]");
        assert_eq!(parse_hdrop_helper_output(b"[]"), None);
        assert_eq!(parse_hdrop_helper_output(b""), None);
        assert_eq!(parse_hdrop_helper_output(b"not json"), None);
        assert_eq!(parse_hdrop_helper_output(br#"["C:\\a""#), None);
        assert_eq!(parse_hdrop_helper_output(b"[1,2]"), None);
        assert_eq!(parse_hdrop_helper_output(b"[\"\xff\"]"), None);
    }

    #[test]
    fn captured_interactive_logon_only_matches_same_user_and_logon_session() {
        let auth = LUID { LowPart: 0x1234, HighPart: 0x5678 };
        let sid = "S-1-5-21-1-1001";
        // Same user, same logon: allowed.
        assert!(same_logon(sid, auth, sid, auth));
        // Same session but a different user switched in: refused.
        assert!(!same_logon(sid, auth, "S-1-5-21-1-1002", auth));
        // Same user logging on again (new logon LUID): the old captured logon is stale, refused.
        assert!(!same_logon(sid, auth, sid, LUID { LowPart: 0x1234, HighPart: 0x5679 }));
        // Missing identity is never accepted.
        assert!(!same_logon("", auth, "", auth));
    }
}

// ---------------- Host COM security (service LocalSystem -> interactive Explorer) ----------------

fn build_host_com_sddl(user_sid: &str) -> String {
    format!(
        "O:{user_sid}G:{user_sid}D:(A;;0x3;;;{user_sid})(A;;0x3;;;SY)(A;;0x3;;;BA)(A;;0x3;;;IU)S:(ML;;NW;;;ME)"
    )
}

/// Owns the absolute security descriptor and every buffer its sub-pointers reference, so all
/// memory stays alive and unmoved for as long as `CoInitializeSecurity` may read it.
struct AbsoluteSd {
    descriptor: Vec<u64>,
    _dacl: Vec<u64>,
    _sacl: Vec<u64>,
    _owner: Vec<u64>,
    _group: Vec<u64>,
}

impl AbsoluteSd {
    fn as_psd(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.descriptor.as_ptr() as *mut c_void)
    }
}

fn aligned_words(bytes: u32) -> usize {
    ((bytes as usize) + 7) / 8
}

fn build_absolute_sd_from_sddl(sddl: &str) -> Result<AbsoluteSd> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut relative = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            SDDL_REVISION_1,
            &mut relative,
            None,
        )
        .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")?;
    }
    let result = (|| -> Result<AbsoluteSd> {
        let mut abs_size = 0u32;
        let mut dacl_size = 0u32;
        let mut sacl_size = 0u32;
        let mut owner_size = 0u32;
        let mut group_size = 0u32;
        unsafe {
            // First call discovers the required sizes for each absolute-SD buffer.
            let _ = MakeAbsoluteSD(
                relative,
                None,
                &mut abs_size,
                None,
                &mut dacl_size,
                None,
                &mut sacl_size,
                None,
                &mut owner_size,
                None,
                &mut group_size,
            );
        }
        if abs_size == 0 {
            bail!("MakeAbsoluteSD did not report an absolute security descriptor size");
        }
        let mut descriptor = vec![0u64; aligned_words(abs_size)];
        let mut dacl = vec![0u64; aligned_words(dacl_size)];
        let mut sacl = vec![0u64; aligned_words(sacl_size)];
        let mut owner = vec![0u64; aligned_words(owner_size)];
        let mut group = vec![0u64; aligned_words(group_size)];

        let mut abs_cap = abs_size;
        let mut dacl_cap = dacl_size;
        let mut sacl_cap = sacl_size;
        let mut owner_cap = owner_size;
        let mut group_cap = group_size;
        let dacl_ptr = (dacl_cap > 0).then(|| dacl.as_mut_ptr().cast::<ACL>());
        let sacl_ptr = (sacl_cap > 0).then(|| sacl.as_mut_ptr().cast::<ACL>());
        let owner_ptr = (owner_cap > 0).then(|| PSID(owner.as_mut_ptr().cast()));
        let group_ptr = (group_cap > 0).then(|| PSID(group.as_mut_ptr().cast()));
        unsafe {
            MakeAbsoluteSD(
                relative,
                Some(PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast())),
                &mut abs_cap,
                dacl_ptr,
                &mut dacl_cap,
                sacl_ptr,
                &mut sacl_cap,
                owner_ptr,
                &mut owner_cap,
                group_ptr,
                &mut group_cap,
            )
            .context("MakeAbsoluteSD failed")?;
        }
        let absolute = AbsoluteSd {
            descriptor,
            _dacl: dacl,
            _sacl: sacl,
            _owner: owner,
            _group: group,
        };
        if !unsafe { IsValidSecurityDescriptor(absolute.as_psd()) }.as_bool() {
            bail!("IsValidSecurityDescriptor rejected the absolute security descriptor");
        }
        Ok(absolute)
    })();
    unsafe {
        // ConvertStringSecurityDescriptorToSecurityDescriptorW allocates with LocalAlloc.
        LocalFree(Some(HLOCAL(relative.0)));
    }
    result
}

fn token_user_sid(token: HANDLE) -> Result<String> {
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            bail!("GetTokenInformation(TokenUser) returned an empty size");
        }
        let mut buf = vec![0u64; aligned_words(needed)];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .context("GetTokenInformation(TokenUser) failed")?;
        let token_user = std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER);
        let mut raw = PWSTR::null();
        ConvertSidToStringSidW(token_user.User.Sid, &mut raw).context("ConvertSidToStringSidW failed")?;
        let text = raw
            .to_string()
            .map_err(|_| anyhow!("ConvertSidToStringSidW returned invalid UTF-16"));
        LocalFree(Some(HLOCAL(raw.0.cast())));
        text
    }
}

fn token_statistics(token: HANDLE) -> Result<TOKEN_STATISTICS> {
    unsafe {
        let mut stats: TOKEN_STATISTICS = std::mem::zeroed();
        let mut needed = 0u32;
        GetTokenInformation(
            token,
            TokenStatistics,
            Some(&mut stats as *mut TOKEN_STATISTICS as *mut c_void),
            size_of::<TOKEN_STATISTICS>() as u32,
            &mut needed,
        )
        .context("GetTokenInformation(TokenStatistics) failed")?;
        Ok(stats)
    }
}

fn current_process_user_sid() -> Result<String> {
    unsafe {
        let mut token = OwnedHandle::new();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token.0).context("OpenProcessToken failed")?;
        token_user_sid(token.raw())
    }
}

static HOST_COM_SECURITY: OnceLock<()> = OnceLock::new();

/// Configures COM security on the host process so an interactive Medium-Integrity process
/// (Explorer) can call the `IDataObject`/`IStream` hosted by the SYSTEM service's clipboard.
/// Safe to call before any COM/OLE/Media Foundation initialization; later calls are no-ops.
pub fn init_host_com_security() {
    let _ = HOST_COM_SECURITY.get_or_init(|| {
        // CoInitializeSecurity requires COM on this thread first. Keep the main thread in an
        // MTA for the process lifetime; the OLE clipboard host runs OleInitialize on its own STA.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr != S_OK && hr != S_FALSE && hr != RPC_E_CHANGED_MODE {
            eprintln!("[clip] CoInitializeEx(MTA) failed: {hr:?}");
            return;
        }
        let user_sid = match current_process_user_sid() {
            Ok(sid) => sid,
            Err(e) => {
                eprintln!("[clip] failed to query current user SID ({e}); falling back to SY for host COM security");
                "SY".to_string()
            }
        };
        let sddl = build_host_com_sddl(&user_sid);
        let absolute = match build_absolute_sd_from_sddl(&sddl) {
            Ok(sd) => sd,
            Err(e) => {
                eprintln!("[clip] failed to build host COM security descriptor: {e}");
                return;
            }
        };
        let res = unsafe {
            CoInitializeSecurity(
                Some(absolute.as_psd()),
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_CONNECT,
                RPC_C_IMP_LEVEL_IDENTIFY,
                None,
                EOAC_NONE,
                None,
            )
        };
        match res {
            Ok(()) => eprintln!("[clip] host COM security initialized for user {user_sid}"),
            Err(e) if e.code() == RPC_E_TOO_LATE => {
                eprintln!("[clip] host COM security was already initialized (RPC_E_TOO_LATE)");
            }
            Err(e) => eprintln!("[clip] CoInitializeSecurity failed: {e}"),
        }
    });
}

// ---------------- Dedicated OLE STA clipboard host thread ----------------

enum OleCmd {
    SetFiles {
        offer: FileOffer,
        fetcher: Arc<dyn FileFetcher>,
        reply: mpsc::SyncSender<Result<u32>>,
    },
    Clear {
        reply: mpsc::SyncSender<Result<()>>,
    },
}

/// Hosts `OleSetClipboard` on a dedicated STA thread pumping Win32 messages so cross-process COM
/// paste operations (Explorer, or another process calling `OleGetClipboard`) work smoothly.
pub struct OleFileClipboard {
    tid: u32,
    tx: mpsc::Sender<OleCmd>,
    join: Option<std::thread::JoinHandle<()>>,
}

fn publish_file_clipboard(obj: &IDataObject) -> windows::core::Result<()> {
    for _ in 0..7 {
        match unsafe { OleSetClipboard(obj) } {
            Err(e) if e.code() == CLIPBRD_E_CANT_OPEN => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
    unsafe { OleSetClipboard(obj) }
}

impl OleFileClipboard {
    pub fn spawn() -> Result<Self> {
        let (tx, rx) = mpsc::channel::<OleCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u32>>(1);

        let join = std::thread::Builder::new()
            .name("mist-ole-clip".into())
            .spawn(move || unsafe {
                if let Err(e) = OleInitialize(None) {
                    let _ = ready_tx.send(Err(anyhow!("OleInitialize failed: {e}")));
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                let _ = PeekMessageW(&mut msg, Some(HWND::default()), 0, 0, PM_NOREMOVE);
                let tid = GetCurrentThreadId();
                let _ = ready_tx.send(Ok(tid));

                let mut active_obj: Option<IDataObject> = None;

                while GetMessageW(&mut msg, Some(HWND::default()), 0, 0).as_bool() {
                    if msg.message == WM_APP {
                        while let Ok(cmd) = rx.try_recv() {
                            match cmd {
                                OleCmd::SetFiles { offer, fetcher, reply } => {
                                    let obj: IDataObject = RemoteFilesDataObject::new(offer, fetcher).into();
                                    let res = publish_file_clipboard(&obj)
                                        .map(|_| {
                                            active_obj = Some(obj);
                                            GetClipboardSequenceNumber()
                                        })
                                        .map_err(|e| anyhow!("OleSetClipboard failed: {e}"));
                                    let _ = reply.send(res);
                                }
                                OleCmd::Clear { reply } => {
                                    let res = OleSetClipboard(None)
                                        .map(|_| {
                                            active_obj = None;
                                        })
                                        .map_err(|e| anyhow!("OleSetClipboard(None) failed: {e}"));
                                    let _ = reply.send(res);
                                }
                            }
                        }
                    } else {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                if active_obj.take().is_some() {
                    let _ = OleSetClipboard(None);
                }
                OleUninitialize();
            })
            .context("failed to spawn OLE clipboard thread")?;

        let tid = ready_rx.recv().map_err(|_| anyhow!("OLE thread exited prematurely"))??;
        Ok(Self { tid, tx, join: Some(join) })
    }

    pub fn set_remote_files(&self, offer: FileOffer, fetcher: Arc<dyn FileFetcher>) -> Result<u32> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(OleCmd::SetFiles { offer, fetcher, reply })
            .map_err(|_| anyhow!("OLE thread gone"))?;
        unsafe {
            let _ = PostThreadMessageW(self.tid, WM_APP, Default::default(), Default::default());
        }
        rx.recv().map_err(|_| anyhow!("OLE thread dropped reply"))?
    }

    pub fn clear(&self) -> Result<()> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx.send(OleCmd::Clear { reply }).map_err(|_| anyhow!("OLE thread gone"))?;
        unsafe {
            let _ = PostThreadMessageW(self.tid, WM_APP, Default::default(), Default::default());
        }
        rx.recv().map_err(|_| anyhow!("OLE thread dropped reply"))?
    }
}

impl Drop for OleFileClipboard {
    fn drop(&mut self) {
        unsafe {
            let _ = PostThreadMessageW(self.tid, WM_QUIT, Default::default(), Default::default());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

// ---------------- Cross-process OLE paste consumer (same COM path as Windows Explorer) ----------------

#[derive(Debug, Clone)]
pub struct ParsedDescriptor {
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
}

fn read_descriptors_from_data_object(obj: &IDataObject) -> Result<Vec<ParsedDescriptor>> {
    unsafe {
        let fe = FORMATETC {
            cfFormat: cf_file_descriptor_w(),
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT.0,
            lindex: -1,
            tymed: TYMED_HGLOBAL.0 as u32,
        };
        let mut med = obj.GetData(&fe).context("IDataObject::GetData(FileGroupDescriptorW) failed")?;
        let res = (|| -> Result<Vec<ParsedDescriptor>> {
            if (med.tymed & (TYMED_HGLOBAL.0 as u32)) == 0 {
                bail!("unexpected tymed for FileGroupDescriptorW: {}", med.tymed);
            }
            let hg = med.u.hGlobal;
            let sz = GlobalSize(hg);
            let p = GlobalLock(hg) as *const u8;
            if p.is_null() {
                bail!("GlobalLock failed on FileGroupDescriptorW");
            }
            let bytes = std::slice::from_raw_parts(p, sz).to_vec();
            let _ = GlobalUnlock(hg);

            if bytes.len() < 4 {
                bail!("FileGroupDescriptorW too small");
            }
            let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
            let hdr_off = std::mem::offset_of!(FILEGROUPDESCRIPTORW, fgd);
            let need = hdr_off + count * size_of::<FILEDESCRIPTORW>();
            if bytes.len() < need {
                bail!("FileGroupDescriptorW truncated: have {}, need {need}", bytes.len());
            }
            let mut out = Vec::with_capacity(count);
            for i in 0..count {
                let off = hdr_off + i * size_of::<FILEDESCRIPTORW>();
                let mut fd: FILEDESCRIPTORW = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(
                    bytes[off..].as_ptr(),
                    (&mut fd as *mut FILEDESCRIPTORW) as *mut u8,
                    size_of::<FILEDESCRIPTORW>(),
                );
                let name_buf = fd.cFileName;
                let nul = name_buf.iter().position(|&c| c == 0).unwrap_or(name_buf.len());
                let rel_path = String::from_utf16_lossy(&name_buf[..nul]).replace('\\', "/");
                let size = ((fd.nFileSizeHigh as u64) << 32) | (fd.nFileSizeLow as u64);
                let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                out.push(ParsedDescriptor { rel_path, size, is_dir });
            }
            Ok(out)
        })();
        ReleaseStgMedium(&mut med);
        res
    }
}

/// Inspect the virtual file list currently on the Windows clipboard via `OleGetClipboard`
/// without triggering any file content transfer.
pub fn inspect_virtual_files_from_clipboard() -> Result<Vec<ParsedDescriptor>> {
    unsafe {
        OleInitialize(None).context("OleInitialize failed")?;
        let res = (|| {
            let obj = OleGetClipboard().context("OleGetClipboard failed")?;
            read_descriptors_from_data_object(&obj)
        })();
        OleUninitialize();
        res
    }
}

/// Open the first regular file via `CFSTR_FILECONTENTS` (`IStream`), read up to `max_bytes`,
/// then drop the stream to exercise cancellation mid-transfer.
pub fn partial_read_and_cancel_first_file(max_bytes: usize) -> Result<usize> {
    unsafe {
        OleInitialize(None).context("OleInitialize failed")?;
        let res = (|| -> Result<usize> {
            let obj = OleGetClipboard().context("OleGetClipboard failed")?;
            let list = read_descriptors_from_data_object(&obj)?;
            let (idx, _) = list
                .iter()
                .enumerate()
                .find(|(_, d)| !d.is_dir && d.size > 0)
                .ok_or_else(|| anyhow!("no non-empty file in clipboard"))?;
            let fe = FORMATETC {
                cfFormat: cf_file_contents(),
                ptd: std::ptr::null_mut(),
                dwAspect: DVASPECT_CONTENT.0,
                lindex: idx as i32,
                tymed: TYMED_ISTREAM.0 as u32,
            };
            let mut med = obj.GetData(&fe).context("GetData(FileContents) failed")?;
            let read_total = (|| -> Result<usize> {
                let stm = med
                    .u
                    .pstm
                    .as_ref()
                    .ok_or_else(|| anyhow!("null IStream"))?;
                let mut buf = vec![0u8; max_bytes.min(64 * 1024)];
                let mut total = 0usize;
                while total < max_bytes {
                    let want = (max_bytes - total).min(buf.len()) as u32;
                    let mut got = 0u32;
                    let hr = stm.Read(buf.as_mut_ptr() as *mut c_void, want, Some(&mut got));
                    if hr.is_err() {
                        bail!("IStream::Read failed: {hr:?}");
                    }
                    total += got as usize;
                    if got == 0 {
                        break;
                    }
                }
                Ok(total)
            })();
            ReleaseStgMedium(&mut med);
            read_total
        })();
        OleUninitialize();
        res
    }
}

/// Paste all deferred virtual files from the Windows clipboard into `dest_dir` via `OleGetClipboard`
/// + `CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` (`IStream`), streaming directly to disk.
pub fn paste_virtual_files_from_clipboard(dest_dir: &Path) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dest_dir)?;
    unsafe {
        OleInitialize(None).context("OleInitialize failed")?;
        let res = (|| -> Result<Vec<PathBuf>> {
            let obj = OleGetClipboard().context("OleGetClipboard failed")?;
            let list = read_descriptors_from_data_object(&obj)?;
            let mut written_paths = Vec::with_capacity(list.len());
            for (idx, desc) in list.iter().enumerate() {
                let target = safe_join(dest_dir, &desc.rel_path)?;
                if desc.is_dir {
                    std::fs::create_dir_all(&target)?;
                    written_paths.push(target);
                    continue;
                }
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let fe = FORMATETC {
                    cfFormat: cf_file_contents(),
                    ptd: std::ptr::null_mut(),
                    dwAspect: DVASPECT_CONTENT.0,
                    lindex: idx as i32,
                    tymed: TYMED_ISTREAM.0 as u32,
                };
                let mut med = obj
                    .GetData(&fe)
                    .with_context(|| format!("GetData(FileContents, idx={idx}) failed"))?;
                let copy_res = (|| -> Result<()> {
                    let stm = med
                        .u
                        .pstm
                        .as_ref()
                        .ok_or_else(|| anyhow!("null IStream for idx={idx}"))?;
                    let mut f = std::fs::File::create(&target)?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let mut got = 0u32;
                        let hr = stm.Read(buf.as_mut_ptr() as *mut c_void, buf.len() as u32, Some(&mut got));
                        if hr.is_err() {
                            bail!("IStream::Read failed: {hr:?}");
                        }
                        if got == 0 {
                            break;
                        }
                        f.write_all(&buf[..got as usize])?;
                    }
                    Ok(())
                })();
                ReleaseStgMedium(&mut med);
                copy_res?;
                written_paths.push(target);
            }
            Ok(written_paths)
        })();
        OleUninitialize();
        res
    }
}
