#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, OnceLock};
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostMessageW, PostQuitMessage,
    RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, IDI_APPLICATION,
    MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_CLOSE,
    WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_USER, WNDCLASSW,
};

const WM_TRAYICON: u32 = WM_USER + 42;
const CMD_OPEN_UI: usize = 1001;
const CMD_COPY_ADDR: usize = 1002;
const CMD_QUIT: usize = 1003;
const CF_UNICODETEXT: u32 = 13;

struct TrayContext {
    dashboard_url: String,
    relay_addr: String,
    shutdown: Arc<Notify>,
}

static TRAY_CTX: OnceLock<TrayContext> = OnceLock::new();
static TRAY_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn spawn_tray(dashboard_url: String, relay_addr: String, shutdown: Arc<Notify>) {
    let _ = TRAY_CTX.set(TrayContext {
        dashboard_url,
        relay_addr,
        shutdown,
    });
    std::thread::spawn(move || unsafe {
        run_tray_loop();
    });
}

pub fn close_tray() {
    let raw = TRAY_HWND.load(std::sync::atomic::Ordering::Relaxed);
    if raw != 0 {
        unsafe {
            PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
        }
    }
}

unsafe fn run_tray_loop() {
    let hinstance = GetModuleHandleW(std::ptr::null());
    let class_name = to_wide("MistRelayTrayWindowClass");
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(tray_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: std::ptr::null_mut(),
        hCursor: std::ptr::null_mut(),
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };
    RegisterClassW(&wc);

    let title = to_wide("MistRelay");
    let hwnd = CreateWindowExW(
        0,
        class_name.as_ptr(),
        title.as_ptr(),
        0,
        0,
        0,
        0,
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        hinstance,
        std::ptr::null(),
    );
    if hwnd.is_null() {
        return;
    }
    TRAY_HWND.store(hwnd as isize, std::sync::atomic::Ordering::Relaxed);

    // Load embedded resource icon #1 (from winresource) or fall back to default app icon
    let mut hicon = LoadIconW(hinstance, 1usize as *const u16);
    if hicon.is_null() {
        hicon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
    }

    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = hicon;

    let tip = to_wide("MistRelay — 雙擊開啟管理介面");
    for (dst, src) in nid.szTip.iter_mut().zip(tip.iter()) {
        *dst = *src;
    }
    Shell_NotifyIconW(NIM_ADD, &nid);

    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    Shell_NotifyIconW(NIM_DELETE, &nid);
    TRAY_HWND.store(0, std::sync::atomic::Ordering::Relaxed);
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAYICON => {
            let event = (lparam & 0xffff) as u32;
            if event == WM_LBUTTONDBLCLK {
                if let Some(ctx) = TRAY_CTX.get() {
                    crate::open_url_in_browser(&ctx.dashboard_url);
                }
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            }
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xffff;
            if let Some(ctx) = TRAY_CTX.get() {
                match cmd {
                    CMD_OPEN_UI => crate::open_url_in_browser(&ctx.dashboard_url),
                    CMD_COPY_ADDR => copy_text_to_clipboard(&ctx.relay_addr),
                    CMD_QUIT => {
                        ctx.shutdown.notify_one();
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let open_lbl = to_wide("打開管理介面 (Dashboard)");
    let copy_lbl = to_wide("複製中繼位址");
    let quit_lbl = to_wide("結束 MistRelay");

    AppendMenuW(menu, MF_STRING, CMD_OPEN_UI, open_lbl.as_ptr());
    AppendMenuW(menu, MF_STRING, CMD_COPY_ADDR, copy_lbl.as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
    AppendMenuW(menu, MF_STRING, CMD_QUIT, quit_lbl.as_ptr());

    let mut pt: POINT = std::mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(
        menu,
        TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null(),
    );
    DestroyMenu(menu);
}

unsafe fn copy_text_to_clipboard(text: &str) {
    let wide = to_wide(text);
    let byte_len = wide.len() * 2;
    if OpenClipboard(std::ptr::null_mut()) == 0 {
        return;
    }
    EmptyClipboard();
    let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
    if !hmem.is_null() {
        let ptr = GlobalLock(hmem) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, hmem);
        }
    }
    CloseClipboard();
}
