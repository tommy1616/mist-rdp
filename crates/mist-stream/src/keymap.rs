//! Keyboard mapping: macOS virtual keycodes (physical keys, ANSI layout) -> Windows set-1 scancodes,
//! plus configurable modifier remapping (Cmd->Ctrl, Option->Alt, Ctrl->Win by default).
//! The wire carries physical scancodes, so remote Windows IME works natively at the real text caret.

use crate::net::{EV, pack_key_ev, pack_key_repeat_ev, pack_release_all_ev, pack_unicode_evs};

/// Windows scancode: (code, extended). Extended keys are sent with the E0 prefix flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scan {
    pub code: u16,
    pub ext: bool,
}

impl Scan {
    pub fn is_modifier(self) -> bool {
        matches!(
            (self.code, self.ext),
            (0x2A, false) // LShift
                | (0x36, false) // RShift
                | (0x1D, false) // LCtrl
                | (0x1D, true) // RCtrl
                | (0x38, false) // LAlt
                | (0x38, true) // RAlt
                | (0x5B, true) // LWin
                | (0x5C, true) // RWin
        )
    }
}

const fn s(code: u16) -> Option<Scan> {
    Some(Scan { code, ext: false })
}
const fn e(code: u16) -> Option<Scan> {
    Some(Scan { code, ext: true })
}

/// macOS virtual keycode -> Windows scancode (no modifier remap applied here).
pub fn mac_to_scan(k: u16) -> Option<Scan> {
    match k {
        0x00 => s(0x1E), 0x01 => s(0x1F), 0x02 => s(0x20), 0x03 => s(0x21), 0x04 => s(0x23), 0x05 => s(0x22),
        0x06 => s(0x2C), 0x07 => s(0x2D), 0x08 => s(0x2E), 0x09 => s(0x2F), 0x0B => s(0x30), 0x0C => s(0x10),
        0x0D => s(0x11), 0x0E => s(0x12), 0x0F => s(0x13), 0x10 => s(0x15), 0x11 => s(0x14),
        0x12 => s(0x02), 0x13 => s(0x03), 0x14 => s(0x04), 0x15 => s(0x05), 0x16 => s(0x07), 0x17 => s(0x06),
        0x18 => s(0x0D), 0x19 => s(0x0A), 0x1A => s(0x08), 0x1B => s(0x0C), 0x1C => s(0x09), 0x1D => s(0x0B),
        0x1E => s(0x1B), 0x1F => s(0x18), 0x20 => s(0x16), 0x21 => s(0x1A), 0x22 => s(0x17), 0x23 => s(0x19),
        0x24 => s(0x1C), 0x25 => s(0x26), 0x26 => s(0x24), 0x27 => s(0x28), 0x28 => s(0x25), 0x29 => s(0x27),
        0x2A => s(0x2B), 0x2B => s(0x33), 0x2C => s(0x35), 0x2D => s(0x31), 0x2E => s(0x32), 0x2F => s(0x34),
        0x30 => s(0x0F), 0x31 => s(0x39), 0x32 => s(0x29), 0x33 => s(0x0E), 0x35 => s(0x01),
        0x39 => s(0x3A),
        // F keys
        0x7A => s(0x3B), 0x78 => s(0x3C), 0x63 => s(0x3D), 0x76 => s(0x3E), 0x60 => s(0x3F), 0x61 => s(0x40),
        0x62 => s(0x41), 0x64 => s(0x42), 0x65 => s(0x43), 0x6D => s(0x44), 0x67 => s(0x57), 0x6F => s(0x58),
        // navigation (extended)
        0x75 => e(0x53), 0x73 => e(0x47), 0x77 => e(0x4F), 0x74 => e(0x49), 0x79 => e(0x51),
        0x7B => e(0x4B), 0x7C => e(0x4D), 0x7D => e(0x50), 0x7E => e(0x48),
        // modifiers (use `map_key` for the remapped form)
        0x38 => s(0x2A), 0x3C => s(0x36),
        0x3B => s(0x1D), 0x3E => e(0x1D),
        0x3A => s(0x38), 0x3D => e(0x38),
        0x37 => e(0x5B), 0x36 => e(0x5C),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mod {
    Shift,
    Ctrl,
    Alt,
    Win,
}

/// How Mac modifiers map onto Windows ones.
#[derive(Clone, Copy, Debug)]
pub struct ModMap {
    pub cmd: Mod,
    pub option: Mod,
    pub ctrl: Mod,
}

impl Default for ModMap {
    fn default() -> Self {
        ModMap { cmd: Mod::Ctrl, option: Mod::Alt, ctrl: Mod::Win }
    }
}

fn mod_scan(m: Mod, right: bool) -> Scan {
    match (m, right) {
        (Mod::Shift, false) => Scan { code: 0x2A, ext: false },
        (Mod::Shift, true) => Scan { code: 0x36, ext: false },
        (Mod::Ctrl, false) => Scan { code: 0x1D, ext: false },
        (Mod::Ctrl, true) => Scan { code: 0x1D, ext: true },
        (Mod::Alt, false) => Scan { code: 0x38, ext: false },
        (Mod::Alt, true) => Scan { code: 0x38, ext: true },
        (Mod::Win, false) => Scan { code: 0x5B, ext: true },
        (Mod::Win, true) => Scan { code: 0x5C, ext: true },
    }
}

/// Full mapping for one mac keycode, applying the modifier remap.
pub fn map_key(k: u16, mm: &ModMap) -> Option<Scan> {
    match k {
        0x37 => Some(mod_scan(mm.cmd, false)),
        0x36 => Some(mod_scan(mm.cmd, true)),
        0x3A => Some(mod_scan(mm.option, false)),
        0x3D => Some(mod_scan(mm.option, true)),
        0x3B => Some(mod_scan(mm.ctrl, false)),
        0x3E => Some(mod_scan(mm.ctrl, true)),
        _ => mac_to_scan(k),
    }
}

/// Tracks keys currently held on the remote side so they can be released on blur or disconnect.
#[derive(Default, Debug)]
pub struct HeldKeys {
    held: std::collections::BTreeSet<(u16, bool)>,
}

impl HeldKeys {
    /// Returns true if this is a real state change (filters local auto-repeat; the host generates repeat).
    pub fn update(&mut self, sc: Scan, down: bool) -> bool {
        let k = (sc.code, sc.ext);
        if down {
            self.held.insert(k)
        } else {
            self.held.remove(&k)
        }
    }

    pub fn is_held(&self, sc: Scan) -> bool {
        self.held.contains(&(sc.code, sc.ext))
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Key-up events to send when the window loses focus or the link drops.
    pub fn release_all(&mut self) -> Vec<Scan> {
        let v = self.held.iter().map(|&(code, ext)| Scan { code, ext }).collect();
        self.held.clear();
        v
    }
}

/// Client-side input mapper: turns local macOS keycodes (or raw scancodes) into wire events,
/// tracking held keys for clean blur/disconnect release.
#[derive(Default, Debug)]
pub struct ClientKeyMapper {
    pub mod_map: ModMap,
    held: HeldKeys,
}

impl ClientKeyMapper {
    pub fn new(mod_map: ModMap) -> Self {
        Self { mod_map, held: HeldKeys::default() }
    }

    /// Map a macOS keycode transition into a wire `EV_KEY` packet if it represents a real state change.
    pub fn on_mac_key(&mut self, mac_code: u16, down: bool, t_host_us: u64) -> Option<[u8; EV]> {
        let sc = map_key(mac_code, &self.mod_map)?;
        self.on_scan(sc, down, t_host_us)
    }

    /// Process a physical Windows scancode transition, filtering auto-repeat.
    pub fn on_scan(&mut self, sc: Scan, down: bool, t_host_us: u64) -> Option<[u8; EV]> {
        if self.held.update(sc, down) {
            Some(pack_key_ev(t_host_us, sc, down))
        } else {
            None
        }
    }

    /// Process a physical Windows scancode transition, forwarding auto-repeat for non-modifier keys
    /// (since Windows `SendInput` does not synthesize hardware keyboard repeat for Backspace/Arrows).
    pub fn on_scan_repeat(&mut self, sc: Scan, down: bool, t_host_us: u64) -> Option<[u8; EV]> {
        if self.held.update(sc, down) {
            Some(pack_key_ev(t_host_us, sc, down))
        } else if down && !sc.is_modifier() {
            Some(pack_key_repeat_ev(t_host_us, sc))
        } else {
            None
        }
    }

    /// Encode committed IME text as Unicode wire events.
    pub fn on_ime_text(&self, text: &str, t_host_us: u64) -> Vec<[u8; EV]> {
        pack_unicode_evs(t_host_us, text)
    }

    /// Emit key-up packets for all held keys plus a trailing `EV_RELEASE_ALL` fence.
    pub fn on_blur(&mut self, t_host_us: u64) -> Vec<[u8; EV]> {
        let mut out: Vec<[u8; EV]> = self.held.release_all().into_iter().map(|sc| pack_key_ev(t_host_us, sc, false)).collect();
        out.push(pack_release_all_ev(t_host_us));
        out
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }
}

/// Host-side keyboard state tracker: decodes incoming wire events and guarantees every held key
/// is released if the viewer blurs or the input stream drops unexpectedly.
#[derive(Default, Debug)]
pub struct HostKeyState {
    held: HeldKeys,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodedKeyAction {
    Key { scan: Scan, down: bool },
    Unicode(char),
    Released(Vec<Scan>),
}

impl HostKeyState {
    pub fn on_event(&mut self, kind: u8, a: i32, b: i32) -> Option<DecodedKeyAction> {
        match kind {
            crate::net::EV_KEY => {
                let (scan, down) = crate::net::unpack_key_ev(a, b);
                if b == 2 {
                    self.held.update(scan, true);
                    Some(DecodedKeyAction::Key { scan, down: true })
                } else if self.held.update(scan, down) {
                    Some(DecodedKeyAction::Key { scan, down })
                } else {
                    None
                }
            }
            crate::net::EV_UNICODE => crate::net::unpack_unicode_ev(a).map(DecodedKeyAction::Unicode),
            crate::net::EV_RELEASE_ALL => Some(DecodedKeyAction::Released(self.held.release_all())),
            _ => None,
        }
    }

    /// Called when the input stream closes (EOF or connection drop) to avoid stuck modifiers/keys.
    pub fn on_disconnect(&mut self) -> Vec<Scan> {
        self.held.release_all()
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    pub fn is_held(&self, sc: Scan) -> bool {
        self.held.is_held(sc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::unpack_ev;

    #[test]
    fn letters_and_digits() {
        assert_eq!(mac_to_scan(0x00), s(0x1E)); // A
        assert_eq!(mac_to_scan(0x06), s(0x2C)); // Z
        assert_eq!(mac_to_scan(0x12), s(0x02)); // 1
        assert_eq!(mac_to_scan(0x1D), s(0x0B)); // 0
        assert_eq!(mac_to_scan(0x24), s(0x1C)); // Return
    }

    #[test]
    fn extended_keys() {
        assert_eq!(mac_to_scan(0x7B), e(0x4B)); // Left
        assert_eq!(mac_to_scan(0x75), e(0x53)); // Forward Delete
    }

    #[test]
    fn modifiers_remap() {
        let mm = ModMap::default();
        assert_eq!(map_key(0x37, &mm), Some(Scan { code: 0x1D, ext: false })); // Cmd -> LCtrl
        assert_eq!(map_key(0x36, &mm), Some(Scan { code: 0x1D, ext: true })); // RCmd -> RCtrl
        assert_eq!(map_key(0x3A, &mm), Some(Scan { code: 0x38, ext: false })); // Option -> LAlt
        assert_eq!(map_key(0x3B, &mm), Some(Scan { code: 0x5B, ext: true })); // Ctrl -> LWin
        let swap = ModMap { cmd: Mod::Win, option: Mod::Alt, ctrl: Mod::Ctrl };
        assert_eq!(map_key(0x37, &swap), Some(Scan { code: 0x5B, ext: true }));
    }

    #[test]
    fn all_mapped_scancodes_unique() {
        let mm = ModMap::default();
        let mut seen = std::collections::HashMap::new();
        for k in 0u16..0x80 {
            if let Some(sc) = map_key(k, &mm) {
                if let Some(prev) = seen.insert((sc.code, sc.ext), k) {
                    panic!("mac keys {prev:#x} and {k:#x} both map to {sc:?}");
                }
            }
        }
        assert!(seen.len() >= 80, "only {} keys mapped", seen.len());
    }

    #[test]
    fn stuck_key_release() {
        let mut h = HeldKeys::default();
        let ctrl = Scan { code: 0x1D, ext: false };
        let c = Scan { code: 0x2E, ext: false };
        assert!(h.update(ctrl, true));
        assert!(h.update(c, true));
        assert!(!h.update(c, true)); // auto-repeat filtered
        assert!(h.update(c, false));
        let r = h.release_all();
        assert_eq!(r, vec![ctrl]);
        assert!(h.release_all().is_empty());
    }

    #[test]
    fn repeat_non_modifier_passes_through_and_releases_cleanly() {
        let mut cli = ClientKeyMapper::default();
        let mut host = HostKeyState::default();
        let bs = Scan { code: 0x0E, ext: false };
        let shift = Scan { code: 0x2A, ext: false };
        let p1 = cli.on_scan_repeat(bs, true, 1).unwrap();
        let p2 = cli.on_scan_repeat(bs, true, 2).unwrap();
        let p3 = cli.on_scan_repeat(bs, false, 3).unwrap();
        assert!(cli.on_scan_repeat(shift, true, 4).is_some());
        assert!(cli.on_scan_repeat(shift, true, 5).is_none()); // modifiers never repeat
        for (pkt, expected_down) in [(p1, true), (p2, true), (p3, false)] {
            let (kind, _, a, b) = unpack_ev(&pkt);
            assert_eq!(
                host.on_event(kind, a, b),
                Some(DecodedKeyAction::Key { scan: bs, down: expected_down })
            );
        }
        assert_eq!(host.held_count(), 0);
    }

    #[test]
    fn client_to_host_wire_roundtrip_and_disconnect_release() {
        let mut cli = ClientKeyMapper::default();
        let mut host = HostKeyState::default();
        let mut wire = Vec::new();
        // Cmd+C with an auto-repeated C, then Right arrow (extended), then IME Chinese text, then stuck Shift
        wire.extend(cli.on_mac_key(0x37, true, 100)); // Cmd -> LCtrl down
        wire.extend(cli.on_mac_key(0x08, true, 101)); // C down
        wire.extend(cli.on_mac_key(0x08, true, 102)); // auto-repeat C -> filtered
        wire.extend(cli.on_mac_key(0x08, false, 103)); // C up
        wire.extend(cli.on_mac_key(0x37, false, 104)); // Cmd up
        wire.extend(cli.on_mac_key(0x7C, true, 105)); // Right arrow (ext) down
        wire.extend(cli.on_mac_key(0x7C, false, 106)); // Right arrow up
        wire.extend(cli.on_ime_text("小雪測試", 107));
        wire.extend(cli.on_mac_key(0x38, true, 108)); // LShift left held on disconnect

        assert_eq!(wire.len(), 11); // 6 key events + 4 unicode chars + 1 stuck shift
        let mut actions = Vec::new();
        for pkt in wire {
            let (kind, _, a, b) = unpack_ev(&pkt);
            if let Some(act) = host.on_event(kind, a, b) {
                actions.push(act);
            }
        }
        assert_eq!(
            actions[0..6],
            [
                DecodedKeyAction::Key { scan: Scan { code: 0x1D, ext: false }, down: true },
                DecodedKeyAction::Key { scan: Scan { code: 0x2E, ext: false }, down: true },
                DecodedKeyAction::Key { scan: Scan { code: 0x2E, ext: false }, down: false },
                DecodedKeyAction::Key { scan: Scan { code: 0x1D, ext: false }, down: false },
                DecodedKeyAction::Key { scan: Scan { code: 0x4D, ext: true }, down: true },
                DecodedKeyAction::Key { scan: Scan { code: 0x4D, ext: true }, down: false },
            ]
        );
        let ime: String = actions[6..10]
            .iter()
            .filter_map(|a| match a {
                DecodedKeyAction::Unicode(c) => Some(*c),
                _ => None,
            })
            .collect();
        assert_eq!(ime, "小雪測試");
        assert!(host.is_held(Scan { code: 0x2A, ext: false }));
        let released = host.on_disconnect();
        assert_eq!(released, vec![Scan { code: 0x2A, ext: false }]);
        assert_eq!(host.held_count(), 0);
    }
}
