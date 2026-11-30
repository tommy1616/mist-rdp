//! Local physical keyboard/mouse input blocker during active remote MistStream sessions.
//!
//! Installs low-level `WH_KEYBOARD_LL` and `WH_MOUSE_LL` hooks on a dedicated Win32 message-pump
//! thread:
//! - Injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED`) — including all MistStream `SendInput`
//!   calls — pass through untouched.
//! - Real physical hardware keyboard & mouse events at the local desk are dropped so nobody
//!   sitting at the PC can interfere with the remote session.
//! - Windows kernel always intercepts physical `Ctrl+Alt+Del` before `WH_KEYBOARD_LL`, providing
//!   a built-in fail-safe and enabling intentional local console takeover.
//! - Dropping `LocalInputBlocker` immediately unhooks and restores local input; if the process
//!   terminates unexpectedly, Windows kernel automatically removes both hooks.

use anyhow::{Result, bail};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HHOOK, KBDLLHOOKSTRUCT, LLKHF_INJECTED, MSG,
    MSLLHOOKSTRUCT, PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
    WH_KEYBOARD_LL, WH_MOUSE_LL, WM_QUIT,
};

/// Magic `dwExtraInfo` tag stamped onto MistStream's own `SendInput` events.
pub const MIST_INPUT_EXTRA_INFO: usize = 0x4D49_5354;

const LLMHF_INJECTED_FLAG: u32 = 0x0000_0001;
const LLMHF_LOWER_IL_INJECTED_FLAG: u32 = 0x0000_0002;

static BLOCKING_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Pure helper for unit testing keyboard event filtering logic.
pub fn should_block_keyboard(flags: u32, extra_info: usize, blocking: bool) -> bool {
    if !blocking {
        return false;
    }
    if extra_info == MIST_INPUT_EXTRA_INFO {
        return false;
    }
    let injected = (flags & LLKHF_INJECTED.0) != 0;
    !injected
}

/// Pure helper for unit testing mouse event filtering logic.
pub fn should_block_mouse(flags: u32, extra_info: usize, blocking: bool) -> bool {
    if !blocking {
        return false;
    }
    if extra_info == MIST_INPUT_EXTRA_INFO {
        return false;
    }
    let injected = (flags & (LLMHF_INJECTED_FLAG | LLMHF_LOWER_IL_INJECTED_FLAG)) != 0;
    !injected
}

unsafe extern "system" fn kb_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        if should_block_keyboard(kb.flags.0, kb.dwExtraInfo, BLOCKING_ACTIVE.load(Ordering::Relaxed)) {
            return LRESULT(1);
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        if should_block_mouse(ms.flags, ms.dwExtraInfo, BLOCKING_ACTIVE.load(Ordering::Relaxed)) {
            return LRESULT(1);
        }
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

pub struct LocalInputBlocker {
    thread_id: AtomicU32,
    join: Option<std::thread::JoinHandle<()>>,
}

impl LocalInputBlocker {
    /// Start blocking physical desk keyboard & mouse input on the current desktop.
    /// MistStream's injected `SendInput` events continue to work normally.
    pub fn start() -> Result<Self> {
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u32>>(1);
        let join = std::thread::Builder::new()
            .name("mist-input-blocker".into())
            .spawn(move || unsafe {
                let tid = GetCurrentThreadId();
                let hmod = GetModuleHandleW(None).ok().map(Into::into);
                let kb: Result<HHOOK, _> = SetWindowsHookExW(WH_KEYBOARD_LL, Some(kb_hook_proc), hmod, 0);
                let ms: Result<HHOOK, _> = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hmod, 0);
                match (kb, ms) {
                    (Ok(kb_h), Ok(ms_h)) => {
                        BLOCKING_ACTIVE.store(true, Ordering::Release);
                        let _ = ready_tx.send(Ok(tid));
                        let mut msg = MSG::default();
                        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        BLOCKING_ACTIVE.store(false, Ordering::Release);
                        let _ = UnhookWindowsHookEx(kb_h);
                        let _ = UnhookWindowsHookEx(ms_h);
                    }
                    (kb_res, ms_res) => {
                        if let Ok(h) = kb_res {
                            let _ = UnhookWindowsHookEx(h);
                        }
                        if let Ok(h) = ms_res {
                            let _ = UnhookWindowsHookEx(h);
                        }
                        let _ = ready_tx.send(Err(anyhow::anyhow!(
                            "SetWindowsHookExW failed (kb={:?}, ms={:?})",
                            kb_res.err(),
                            ms_res.err()
                        )));
                    }
                }
            })?;

        let tid = match ready_rx.recv() {
            Ok(Ok(tid)) => tid,
            Ok(Err(e)) => {
                let _ = join.join();
                return Err(e);
            }
            Err(_) => {
                let _ = join.join();
                bail!("input blocker thread exited before initializing");
            }
        };

        Ok(Self {
            thread_id: AtomicU32::new(tid),
            join: Some(join),
        })
    }
}

impl Drop for LocalInputBlocker {
    fn drop(&mut self) {
        BLOCKING_ACTIVE.store(false, Ordering::Release);
        let tid = self.thread_id.swap(0, Ordering::AcqRel);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_physical_allows_injected_and_tagged() {
        // Physical hardware events (flags == 0, extra == 0) are blocked when active
        assert!(should_block_keyboard(0, 0, true));
        assert!(should_block_mouse(0, 0, true));

        // Disabled -> never block
        assert!(!should_block_keyboard(0, 0, false));
        assert!(!should_block_mouse(0, 0, false));

        // Injected events (SendInput) pass through
        assert!(!should_block_keyboard(LLKHF_INJECTED.0, 0, true));
        assert!(!should_block_mouse(LLMHF_INJECTED_FLAG, 0, true));

        // MistStream-tagged events always pass through
        assert!(!should_block_keyboard(0, MIST_INPUT_EXTRA_INFO, true));
        assert!(!should_block_mouse(0, MIST_INPUT_EXTRA_INFO, true));
    }
}
