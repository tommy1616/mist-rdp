//! Windows `SendInput` injection for MistStream host.
//! Maps normalized mouse coordinates (0..=65535) onto either primary or any virtual-desktop monitor
//! rectangle (e.g. MistVDD extended monitor), mouse buttons/wheels, physical Set-1 scancodes
//! (with E0 extended flag), UTF-16 IME Unicode characters, stuck-key release, display wake,
//! secure desktop (`Winlogon` / UAC / Lock Screen) following via dedicated `InputInjector` thread,
//! and special system combos (including real `SendSAS` Ctrl+Alt+Del and RDP -> Console handoff).

use crate::keymap::Scan;
use crate::net::{
    COMBO_CTRL_ALT_DEL, COMBO_DETACH_RDP, COMBO_LOCK_WORKSTATION, COMBO_SHOW_DESKTOP,
    COMBO_TASK_MANAGER,
};
use crate::win_desktop;
use crate::win_privacy::MIST_INPUT_EXTRA_INFO;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE,
    MOUSE_EVENT_FLAGS, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN, SW_HIDE,
};
use windows::core::{PCWSTR, w};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn send_inputs(inputs: &[INPUT]) {
    if inputs.is_empty() {
        return;
    }
    unsafe {
        let _ = SendInput(inputs, std::mem::size_of::<INPUT>() as i32);
    }
}

fn mouse_input(dx: i32, dy: i32, mouse_data: u32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: MIST_INPUT_EXTRA_INFO,
            },
        },
    }
}

fn key_scan_input(sc: Scan, down: bool) -> INPUT {
    let mut flags = KEYEVENTF_SCANCODE;
    if sc.ext {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: sc.code,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: MIST_INPUT_EXTRA_INFO,
            },
        },
    }
}

fn key_unicode_input(unit: u16, down: bool) -> INPUT {
    let mut flags = KEYEVENTF_UNICODE;
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: unit,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: MIST_INPUT_EXTRA_INFO,
            },
        },
    }
}

/// Zero-delta relative mouse nudge to wake a powered-off monitor without moving the cursor.
pub fn wake_display_nudge() {
    send_inputs(&[mouse_input(0, 0, 0, MOUSEEVENTF_MOVE)]);
}

/// Move cursor to normalized primary-monitor coordinates (`0..=65535`).
pub fn inject_mouse_move(norm_x: i32, norm_y: i32) {
    send_inputs(&[primary_mouse_move(norm_x, norm_y)]);
}

fn primary_mouse_move(norm_x: i32, norm_y: i32) -> INPUT {
    let x = norm_x.clamp(0, 65535);
    let y = norm_y.clamp(0, 65535);
    mouse_input(x, y, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE)
}

/// Map normalized `(0..=65535)` monitor-local coordinates onto a specific monitor rectangle
/// `(left, top, right, bottom)` within the Windows virtual desktop `(vx, vy, vw, vh)`.
pub fn map_norm_to_virtual_desktop(
    norm_x: i32,
    norm_y: i32,
    rect: (i32, i32, i32, i32),
    vscreen: (i32, i32, i32, i32),
) -> (i32, i32) {
    let (left, top, right, bottom) = rect;
    let (vx, vy, vw, vh) = vscreen;
    let rw = (right - left).max(1) as f64;
    let rh = (bottom - top).max(1) as f64;
    let nx = norm_x.clamp(0, 65535) as f64 / 65535.0;
    let ny = norm_y.clamp(0, 65535) as f64 / 65535.0;
    let px = left as f64 + nx * (rw - 1.0).max(0.0);
    let py = top as f64 + ny * (rh - 1.0).max(0.0);
    let v_denom_x = (vw - 1).max(1) as f64;
    let v_denom_y = (vh - 1).max(1) as f64;
    let abs_x = (((px - vx as f64) / v_denom_x).clamp(0.0, 1.0) * 65535.0).round() as i32;
    let abs_y = (((py - vy as f64) / v_denom_y).clamp(0.0, 1.0) * 65535.0).round() as i32;
    (abs_x, abs_y)
}

/// Move cursor accurately inside a specific captured monitor rectangle (essential for MistVDD
/// multi-monitor / extended virtual display sessions).
pub fn inject_mouse_move_in_rect(norm_x: i32, norm_y: i32, rect: (i32, i32, i32, i32)) {
    send_inputs(&[mouse_move_in_rect(norm_x, norm_y, rect)]);
}

fn mouse_move_in_rect(norm_x: i32, norm_y: i32, rect: (i32, i32, i32, i32)) -> INPUT {
    let (left, top, right, bottom) = rect;
    if right <= left || bottom <= top {
        return primary_mouse_move(norm_x, norm_y);
    }
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    if vw <= 0 || vh <= 0 {
        return primary_mouse_move(norm_x, norm_y);
    }
    let (abs_x, abs_y) = map_norm_to_virtual_desktop(norm_x, norm_y, rect, (vx, vy, vw, vh));
    mouse_input(
        abs_x,
        abs_y,
        0,
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
    )
}

/// Inject mouse button transition (`0` left, `1` right, `2` middle, `3` X1, `4` X2).
pub fn inject_mouse_button(button: i32, down: bool) {
    if let Some(input) = mouse_button_input(button, down) {
        send_inputs(&[input]);
    }
}

fn mouse_button_input(button: i32, down: bool) -> Option<INPUT> {
    let (flags, data) = match (button, down) {
        (0, true) => (MOUSEEVENTF_LEFTDOWN, 0),
        (0, false) => (MOUSEEVENTF_LEFTUP, 0),
        (1, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
        (1, false) => (MOUSEEVENTF_RIGHTUP, 0),
        (2, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
        (2, false) => (MOUSEEVENTF_MIDDLEUP, 0),
        (3, true) => (MOUSEEVENTF_XDOWN, 1),
        (3, false) => (MOUSEEVENTF_XUP, 1),
        (4, true) => (MOUSEEVENTF_XDOWN, 2),
        (4, false) => (MOUSEEVENTF_XUP, 2),
        _ => return None,
    };
    Some(mouse_input(0, 0, data, flags))
}

/// Inject vertical (`delta_y`) and/or horizontal (`delta_x`) mouse wheel deltas (120 = 1 notch).
pub fn inject_mouse_wheel(delta_y: i32, delta_x: i32) {
    let mut list = Vec::with_capacity(2);
    if delta_y != 0 {
        list.push(mouse_input(0, 0, delta_y as u32, MOUSEEVENTF_WHEEL));
    }
    if delta_x != 0 {
        list.push(mouse_input(0, 0, delta_x as u32, MOUSEEVENTF_HWHEEL));
    }
    send_inputs(&list);
}

/// Inject a physical Windows Set-1 scancode key transition.
pub fn inject_key(sc: Scan, down: bool) {
    send_inputs(&[key_scan_input(sc, down)]);
}

/// Inject a committed Unicode character (IME Chinese/CJK/symbols) via `KEYEVENTF_UNICODE`.
pub fn inject_unicode(ch: char) {
    let mut buf = [0u16; 2];
    let units = ch.encode_utf16(&mut buf);
    let mut inputs = Vec::with_capacity(units.len() * 2);
    for &u in units.iter() {
        inputs.push(key_unicode_input(u, true));
        inputs.push(key_unicode_input(u, false));
    }
    send_inputs(&inputs);
}

/// Release a set of held keys (called on viewer blur or session disconnect).
pub fn inject_release_all(scans: &[Scan]) {
    if scans.is_empty() {
        return;
    }
    let inputs: Vec<INPUT> = scans.iter().map(|&sc| key_scan_input(sc, false)).collect();
    send_inputs(&inputs);
}

/// Detach an active RDP session and seamlessly re-attach this user session to the physical
/// GPU Console (`tscon <sid> /dest:console`) without locking the screen.
/// Runs silently if Host is elevated, otherwise triggers a single UAC prompt via `runas`.
pub fn detach_rdp_to_console() {
    std::thread::spawn(|| unsafe {
        let pid = GetCurrentProcessId();
        let mut sid = 0u32;
        if ProcessIdToSessionId(pid, &mut sid).is_err() || sid == 0 {
            return;
        }
        let sid_str = sid.to_string();
        let direct_ok = std::process::Command::new("tscon.exe")
            .args([sid_str.as_str(), "/dest:console"])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !direct_ok {
            let params: Vec<u16> = format!("{sid} /dest:console")
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let _ = ShellExecuteW(
                None,
                w!("runas"),
                w!("tscon.exe"),
                PCWSTR(params.as_ptr()),
                None,
                SW_HIDE,
            );
        }
    });
}

/// Trigger a special system shortcut combo requested from the viewer menu.
pub fn inject_special_combo(combo_id: i32) {
    match combo_id {
        COMBO_LOCK_WORKSTATION => {
            let _ = win_desktop::lock_active_session();
        }
        COMBO_SHOW_DESKTOP => {
            let lwin = Scan { code: 0x5B, ext: true };
            let key_d = Scan { code: 0x20, ext: false };
            send_inputs(&[
                key_scan_input(lwin, true),
                key_scan_input(key_d, true),
                key_scan_input(key_d, false),
                key_scan_input(lwin, false),
            ]);
        }
        COMBO_TASK_MANAGER => {
            let lctrl = Scan { code: 0x1D, ext: false };
            let lshift = Scan { code: 0x2A, ext: false };
            let esc = Scan { code: 0x01, ext: false };
            send_inputs(&[
                key_scan_input(lctrl, true),
                key_scan_input(lshift, true),
                key_scan_input(esc, true),
                key_scan_input(esc, false),
                key_scan_input(lshift, false),
                key_scan_input(lctrl, false),
            ]);
        }
        COMBO_CTRL_ALT_DEL => {
            if !win_desktop::send_sas() {
                // Fallback when not running as SYSTEM / without SoftwareSASGeneration
                inject_special_combo(COMBO_TASK_MANAGER);
            }
        }
        COMBO_DETACH_RDP => {
            detach_rdp_to_console();
        }
        _ => {}
    }
}

/// Commands processed on the dedicated desktop-following `InputInjector` OS thread.
pub enum InputCmd {
    WakeNudge,
    MouseMoveInRect {
        norm_x: i32,
        norm_y: i32,
        rect: (i32, i32, i32, i32),
    },
    MouseButton {
        button: i32,
        down: bool,
        point: Option<(i32, i32, (i32, i32, i32, i32))>,
    },
    MouseWheel {
        delta_y: i32,
        delta_x: i32,
    },
    Key {
        scan: Scan,
        down: bool,
    },
    Unicode(char),
    ReleaseAll(Vec<Scan>),
    SpecialCombo(i32),
}

/// Dedicated single-threaded input injector that owns NO windows or hooks so `SetThreadDesktop`
/// always succeeds when switching between `Default` and `Winlogon` (UAC / Lock Screen).
#[derive(Clone)]
pub struct InputInjector {
    tx: mpsc::Sender<InputCmd>,
}

impl InputInjector {
    pub fn spawn(desktop_gen: Arc<AtomicU64>) -> Self {
        let (tx, rx) = mpsc::channel::<InputCmd>();
        let _ = std::thread::Builder::new()
            .name("mist-input-inject".into())
            .spawn(move || {
                let mut seen_gen = u64::MAX;
                let mut last_sync = Instant::now() - Duration::from_secs(1);
                let _ = win_desktop::sync_thread_to_input_desktop();

                while let Ok(cmd) = rx.recv() {
                    let cur_gen = desktop_gen.load(Ordering::Acquire);
                    let need_sync = cur_gen != seen_gen
                        || matches!(cmd, InputCmd::SpecialCombo(_) | InputCmd::MouseButton { down: true, .. })
                        || last_sync.elapsed() >= Duration::from_millis(120);
                    if need_sync {
                        let _ = win_desktop::sync_thread_to_input_desktop();
                        seen_gen = cur_gen;
                        last_sync = Instant::now();
                    }

                    match cmd {
                        InputCmd::WakeNudge => wake_display_nudge(),
                        InputCmd::MouseMoveInRect { norm_x, norm_y, rect } => {
                            inject_mouse_move_in_rect(norm_x, norm_y, rect);
                        }
                        InputCmd::MouseButton { button, down, point } => {
                            if let Some((x, y, rect)) = point {
                                if let Some(click) = mouse_button_input(button, down) {
                                    send_inputs(&[mouse_move_in_rect(x, y, rect), click]);
                                }
                            } else {
                                inject_mouse_button(button, down);
                            }
                        }
                        InputCmd::MouseWheel { delta_y, delta_x } => {
                            inject_mouse_wheel(delta_y, delta_x);
                        }
                        InputCmd::Key { scan, down } => inject_key(scan, down),
                        InputCmd::Unicode(ch) => inject_unicode(ch),
                        InputCmd::ReleaseAll(scans) => inject_release_all(&scans),
                        InputCmd::SpecialCombo(id) => inject_special_combo(id),
                    }
                }
            });
        Self { tx }
    }

    pub fn send(&self, cmd: InputCmd) {
        let _ = self.tx.send(cmd);
    }
}

/// Helper to build a keyboard flag check in unit tests without calling SendInput.
pub fn scan_flags(sc: Scan, down: bool) -> KEYBD_EVENT_FLAGS {
    let mut f = KEYEVENTF_SCANCODE;
    if sc.ext {
        f |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        f |= KEYEVENTF_KEYUP;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scancode_flags_encode_extended_and_keyup() {
        let down = scan_flags(Scan { code: 0x4D, ext: true }, true);
        assert!(down.contains(KEYEVENTF_SCANCODE));
        assert!(down.contains(KEYEVENTF_EXTENDEDKEY));
        assert!(!down.contains(KEYEVENTF_KEYUP));

        let up = scan_flags(Scan { code: 0x1E, ext: false }, false);
        assert!(up.contains(KEYEVENTF_SCANCODE));
        assert!(!up.contains(KEYEVENTF_EXTENDEDKEY));
        assert!(up.contains(KEYEVENTF_KEYUP));
    }

    #[test]
    fn virtual_desktop_mouse_mapping_handles_extended_vdd() {
        // Primary 2560x1440 at (0,0), MistVDD 1920x1080 extended at (2560,0..4480,1080)
        // Virtual desktop: x=0, y=0, w=4480, h=1440
        let vdd_rect = (2560, 0, 4480, 1080);
        let vscreen = (0, 0, 4480, 1440);
        let (x0, y0) = map_norm_to_virtual_desktop(0, 0, vdd_rect, vscreen);
        assert!((x0 - 37457).abs() <= 20, "x0={x0}");
        assert_eq!(y0, 0);

        let (x1, y1) = map_norm_to_virtual_desktop(65535, 65535, vdd_rect, vscreen);
        assert_eq!(x1, 65535);
        assert!((y1 - 49140).abs() <= 60, "y1={y1}");
    }
}
