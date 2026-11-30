//! Safe automatic Windows Lock Screen / Winlogon unlock (Approach 1).
//!
//! Security guarantees:
//! - The Windows password or PIN is NEVER stored on the Host disk.
//! - It is sent transiently over the authenticated QUIC `BI_AUTH` stream only when using Home Password.
//! - Host wakes the display, dismisses the lock curtain, clears any stray input (`Ctrl+A`, `Backspace`),
//!   types the secret via Set-1 scancodes (accounting for CapsLock state), waits for Windows Hello PIN
//!   auto-submit before pressing Enter, and falls back gracefully to streaming the live Lock Screen
//!   if unlock does not complete.

use crate::keymap::Scan;
use crate::win_desktop;
use crate::win_input::{InputCmd, InputInjector};
use std::time::{Duration, Instant};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CAPITAL};

const SCAN_LSHIFT: Scan = Scan { code: 0x2A, ext: false };
const SCAN_LCTRL: Scan = Scan { code: 0x1D, ext: false };
const SCAN_ENTER: Scan = Scan { code: 0x1C, ext: false };
const SCAN_BACKSPACE: Scan = Scan { code: 0x0E, ext: false };
const SCAN_SPACE: Scan = Scan { code: 0x39, ext: false };
const SCAN_A: Scan = Scan { code: 0x1E, ext: false };

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockOutcome {
    AlreadyUnlocked,
    Unlocked,
    StillLocked,
}

/// Map a printable US-ANSI ASCII character to `(Windows Set-1 scancode, needs_shift)`.
pub fn ascii_to_scan_shift(ch: char) -> Option<(Scan, bool)> {
    let (code, shift) = match ch {
        'a' => (0x1E, false), 'A' => (0x1E, true),
        'b' => (0x30, false), 'B' => (0x30, true),
        'c' => (0x2E, false), 'C' => (0x2E, true),
        'd' => (0x20, false), 'D' => (0x20, true),
        'e' => (0x12, false), 'E' => (0x12, true),
        'f' => (0x21, false), 'F' => (0x21, true),
        'g' => (0x22, false), 'G' => (0x22, true),
        'h' => (0x23, false), 'H' => (0x23, true),
        'i' => (0x17, false), 'I' => (0x17, true),
        'j' => (0x24, false), 'J' => (0x24, true),
        'k' => (0x25, false), 'K' => (0x25, true),
        'l' => (0x26, false), 'L' => (0x26, true),
        'm' => (0x32, false), 'M' => (0x32, true),
        'n' => (0x31, false), 'N' => (0x31, true),
        'o' => (0x18, false), 'O' => (0x18, true),
        'p' => (0x19, false), 'P' => (0x19, true),
        'q' => (0x10, false), 'Q' => (0x10, true),
        'r' => (0x13, false), 'R' => (0x13, true),
        's' => (0x1F, false), 'S' => (0x1F, true),
        't' => (0x14, false), 'T' => (0x14, true),
        'u' => (0x16, false), 'U' => (0x16, true),
        'v' => (0x2F, false), 'V' => (0x2F, true),
        'w' => (0x11, false), 'W' => (0x11, true),
        'x' => (0x2D, false), 'X' => (0x2D, true),
        'y' => (0x15, false), 'Y' => (0x15, true),
        'z' => (0x2C, false), 'Z' => (0x2C, true),

        '1' => (0x02, false), '!' => (0x02, true),
        '2' => (0x03, false), '@' => (0x03, true),
        '3' => (0x04, false), '#' => (0x04, true),
        '4' => (0x05, false), '$' => (0x05, true),
        '5' => (0x06, false), '%' => (0x06, true),
        '6' => (0x07, false), '^' => (0x07, true),
        '7' => (0x08, false), '&' => (0x08, true),
        '8' => (0x09, false), '*' => (0x09, true),
        '9' => (0x0A, false), '(' => (0x0A, true),
        '0' => (0x0B, false), ')' => (0x0B, true),

        '-' => (0x0C, false), '_' => (0x0C, true),
        '=' => (0x0D, false), '+' => (0x0D, true),
        '[' => (0x1A, false), '{' => (0x1A, true),
        ']' => (0x1B, false), '}' => (0x1B, true),
        '\\' => (0x2B, false), '|' => (0x2B, true),
        ';' => (0x27, false), ':' => (0x27, true),
        '\'' => (0x28, false), '"' => (0x28, true),
        '`' => (0x29, false), '~' => (0x29, true),
        ',' => (0x33, false), '<' => (0x33, true),
        '.' => (0x34, false), '>' => (0x34, true),
        '/' => (0x35, false), '?' => (0x35, true),
        ' ' => (0x39, false),
        _ => return None,
    };
    Some((Scan { code, ext: false }, shift))
}

/// Adjust `shift` for ASCII alphabetic letters when CapsLock is active.
pub fn adjust_shift_for_capslock(ch: char, shift: bool, capslock_on: bool) -> bool {
    if capslock_on && ch.is_ascii_alphabetic() {
        !shift
    } else {
        shift
    }
}

/// Returns `true` if the active console session is locked or currently showing the Winlogon
/// Lock/Sign-in screen (excluding UAC `consent.exe`).
pub fn is_workstation_locked() -> bool {
    if let Some(snap) = win_desktop::current_session_state() {
        if snap.is_locked {
            return true;
        }
    }
    if let Some(desk) = win_desktop::query_input_desktop_name() {
        if win_desktop::is_secure_desktop_name(&desk) && !win_desktop::is_uac_consent_running() {
            return true;
        }
    }
    false
}

fn is_capslock_on() -> bool {
    unsafe { (GetKeyState(VK_CAPITAL.0 as i32) & 1) != 0 }
}

fn tap_scan(injector: &InputInjector, scan: Scan) {
    injector.send(InputCmd::Key { scan, down: true });
    std::thread::sleep(Duration::from_millis(12));
    injector.send(InputCmd::Key { scan, down: false });
}

fn tap_scan_shifted(injector: &InputInjector, scan: Scan, shift: bool) {
    if shift {
        injector.send(InputCmd::Key {
            scan: SCAN_LSHIFT,
            down: true,
        });
        std::thread::sleep(Duration::from_millis(8));
    }
    tap_scan(injector, scan);
    if shift {
        std::thread::sleep(Duration::from_millis(8));
        injector.send(InputCmd::Key {
            scan: SCAN_LSHIFT,
            down: false,
        });
    }
}

/// Attempt to unlock Windows Lock Screen (`Winlogon`) using `secret` (Windows password or PIN).
/// Runs synchronously on a blocking thread; caller should invoke via `tokio::task::spawn_blocking`.
pub fn try_auto_unlock_blocking(secret: &str, injector: &InputInjector) -> UnlockOutcome {
    if !is_workstation_locked() {
        return UnlockOutcome::AlreadyUnlocked;
    }
    if secret.is_empty() {
        return UnlockOutcome::StillLocked;
    }

    // 1. Wake display & dismiss Windows lock screen curtain.
    injector.send(InputCmd::WakeNudge);
    std::thread::sleep(Duration::from_millis(180));
    tap_scan(injector, SCAN_SPACE);
    std::thread::sleep(Duration::from_millis(650));

    // If user had no password and Space unlocked it already, we're done!
    if !is_workstation_locked() {
        return UnlockOutcome::Unlocked;
    }

    // 2. Clear any stray character if the password/PIN box was already focused when Space fired.
    injector.send(InputCmd::Key {
        scan: SCAN_LCTRL,
        down: true,
    });
    std::thread::sleep(Duration::from_millis(10));
    tap_scan(injector, SCAN_A);
    std::thread::sleep(Duration::from_millis(10));
    injector.send(InputCmd::Key {
        scan: SCAN_LCTRL,
        down: false,
    });
    std::thread::sleep(Duration::from_millis(20));
    tap_scan(injector, SCAN_BACKSPACE);
    std::thread::sleep(Duration::from_millis(80));

    // 3. Inject password/PIN characters using physical Set-1 scancodes (CapsLock-aware).
    let caps = is_capslock_on();
    for ch in secret.chars() {
        if let Some((scan, raw_shift)) = ascii_to_scan_shift(ch) {
            let shift = adjust_shift_for_capslock(ch, raw_shift, caps);
            tap_scan_shifted(injector, scan, shift);
        } else {
            injector.send(InputCmd::Unicode(ch));
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    // 4. Wait briefly for Windows Hello PIN auto-submit (PIN unlocks automatically on final digit).
    let pin_wait = Instant::now() + Duration::from_millis(750);
    while Instant::now() < pin_wait {
        if !is_workstation_locked() {
            return UnlockOutcome::Unlocked;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    // 5. Still locked -> press Enter for regular Windows passwords and wait up to 3.5s.
    tap_scan(injector, SCAN_ENTER);
    let submit_wait = Instant::now() + Duration::from_millis(3500);
    while Instant::now() < submit_wait {
        if !is_workstation_locked() {
            return UnlockOutcome::Unlocked;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    UnlockOutcome::StillLocked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_printable_ascii_chars() {
        for b in 0x20u8..=0x7Eu8 {
            let ch = b as char;
            assert!(
                ascii_to_scan_shift(ch).is_some(),
                "missing scancode mapping for '{ch}' ({b:#x})"
            );
        }
        assert_eq!(ascii_to_scan_shift('a'), Some((Scan { code: 0x1E, ext: false }, false)));
        assert_eq!(ascii_to_scan_shift('A'), Some((Scan { code: 0x1E, ext: false }, true)));
        assert_eq!(ascii_to_scan_shift('0'), Some((Scan { code: 0x0B, ext: false }, false)));
        assert_eq!(ascii_to_scan_shift('!'), Some((Scan { code: 0x02, ext: false }, true)));
    }

    #[test]
    fn capslock_inverts_letters_only() {
        assert!(adjust_shift_for_capslock('a', false, true));
        assert!(!adjust_shift_for_capslock('A', true, true));
        assert!(!adjust_shift_for_capslock('1', false, true));
        assert!(adjust_shift_for_capslock('!', true, true));
        assert!(!adjust_shift_for_capslock('a', false, false));
    }
}
