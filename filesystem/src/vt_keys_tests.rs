// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the keys of a keyboard type on a VT. Reference: Linux
//! drivers/tty/vt/keyboard.c and drivers/tty/vt/defkeymap.map.
use super::*;
use crate::console_tty::{ActKey, SwitchKey};
use alloc::vec::Vec;
use narf_console::vt::{KBD_CURSOR, KBD_KEYPAD, KBD_NEWLINE, KBD_REPEAT};
use narf_input::{KeyCode as K, KeyEvent, Modifiers as M};
use narf_kernel_test::{kernel_test_in, TestResult};

/// The VT that these tests type on.
const VT: u32 = 5;

/// A keyboard as the drivers report it, on VT [`VT`] with the state of the boot.
struct Keyboard {
    modifiers: M,
    typed: Vec<u8>,
    asked: Vec<ActKey>,
}

impl Keyboard {
    fn new() -> Self {
        *KBD.lock() = Kbd::new();
        Self {
            modifiers: M::EMPTY,
            typed: Vec::new(),
            asked: Vec::new(),
        }
    }

    fn event(&mut self, code: K, pressed: bool) {
        let modifier = match code {
            K::LeftShift | K::RightShift => M::SHIFT,
            K::LeftCtrl | K::RightCtrl => M::CTRL,
            K::LeftAlt | K::RightAlt => M::ALT,
            _ => M::EMPTY,
        };
        if pressed {
            self.modifiers.insert(modifier);
        } else {
            self.modifiers.remove(modifier);
        }
        let ev = KeyEvent {
            code,
            pressed,
            modifiers: self.modifiers,
        };
        self.asked.extend(press_key(VT, &ev, &mut self.typed));
    }

    /// Press the last of `keys` with the others held, and let go of them all.
    fn chord(&mut self, keys: &[K]) {
        for &key in keys {
            self.event(key, true);
        }
        for &key in keys.iter().rev() {
            self.event(key, false);
        }
    }

    /// Whether `keys`, one after the other, typed `want` and asked for nothing.
    fn types(&mut self, keys: &[&[K]], want: &[u8]) -> bool {
        for chord in keys {
            self.chord(chord);
        }
        core::mem::take(&mut self.typed) == want && self.asked.is_empty()
    }

    /// Whether `keys` typed nothing and asked for `want`.
    fn asks(&mut self, keys: &[K], want: ActKey) -> bool {
        self.chord(keys);
        core::mem::take(&mut self.asked) == [want] && self.typed.is_empty()
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        *KBD.lock() = Kbd::new();
    }
}

fn smoke_vt_keys_type_what_the_default_map_has() -> TestResult {
    let mut kb = Keyboard::new();
    let cases: &[(&[K], &[u8])] = &[
        (&[K::A], b"a"),
        (&[K::LeftShift, K::A], b"A"),
        (&[K::RightShift, K::Key1], b"!"),
        (&[K::Enter], b"\r"),
        (&[K::Backspace], b"\x7f"),
        (&[K::LeftCtrl, K::Backspace], b"\x08"),
        (&[K::LeftCtrl, K::C], b"\x03"),
        (&[K::LeftCtrl, K::LeftShift, K::C], b"\x03"),
        (&[K::LeftCtrl, K::Space], b"\0"),
        (&[K::LeftCtrl, K::Tab], b""),
        (&[K::LeftAlt, K::A], b"\x1ba"),
        (&[K::LeftCtrl, K::LeftAlt, K::A], b"\x1b\x01"),
        (&[K::RightAlt, K::Key7], b"{"),
        (&[K::Key102nd], b"<"),
        (&[K::Up], b"\x1b[A"),
        (&[K::Down], b"\x1b[B"),
        (&[K::Right], b"\x1b[C"),
        (&[K::Left], b"\x1b[D"),
        (&[K::Home], b"\x1b[1~"),
        (&[K::Insert], b"\x1b[2~"),
        (&[K::Delete], b"\x1b[3~"),
        (&[K::End], b"\x1b[4~"),
        (&[K::PageUp], b"\x1b[5~"),
        (&[K::PageDown], b"\x1b[6~"),
        (&[K::F1], b"\x1b[[A"),
        (&[K::F12], b"\x1b[24~"),
        (&[K::LeftShift, K::F1], b"\x1b[23~"),
        // The keypad moves the cursor until Num Lock is on.
        (&[K::Kp8], b"\x1b[A"),
        (&[K::Kp7], b"\x1b[1~"),
        (&[K::KpEnter], b"\r"),
        (&[K::NumLock], b""),
        (&[K::Kp8], b"8"),
        (&[K::KpDot], b"."),
        // Caps Lock changes letters, and nothing else.
        (&[K::CapsLock], b""),
        (&[K::A], b"A"),
        (&[K::LeftShift, K::A], b"a"),
        (&[K::Key1], b"1"),
        (&[K::CapsLock], b""),
        (&[K::A], b"a"),
        // 65 on the keypad with Alt held.
        (&[K::LeftAlt, K::Kp6], b"\x06"),
    ];
    for &(keys, want) in cases {
        if !kb.types(&[keys], want) {
            return TestResult::Fail("a key does not type what defkeymap.map has for it");
        }
    }
    kb.event(K::LeftAlt, true);
    kb.chord(&[K::Kp6]);
    kb.chord(&[K::Kp5]);
    kb.event(K::LeftAlt, false);
    if core::mem::take(&mut kb.typed) != b"A" {
        return TestResult::Fail("a code typed on the keypad with Alt held is no character");
    }
    let asked: &[(&[K], ActKey)] = &[
        (&[K::LeftAlt, K::F1], ActKey::Switch(SwitchKey::To(1))),
        (
            &[K::LeftCtrl, K::LeftAlt, K::F12],
            ActKey::Switch(SwitchKey::To(12)),
        ),
        (&[K::RightAlt, K::F1], ActKey::Switch(SwitchKey::To(13))),
        (&[K::LeftAlt, K::Left], ActKey::Switch(SwitchKey::Previous)),
        (&[K::LeftAlt, K::Right], ActKey::Switch(SwitchKey::Next)),
        (&[K::LeftCtrl, K::LeftAlt, K::Delete], ActKey::Boot),
    ];
    for &(keys, want) in asked {
        if !kb.asks(keys, want) {
            return TestResult::Fail("a key does not ask for what defkeymap.map has for it");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_keys_type_what_the_default_map_has);

fn smoke_vt_keys_follow_a_loaded_map() -> TestResult {
    let mut kb = Keyboard::new();
    // As `loadkeys` does it: `KDGKBENT`, `KDSKBENT`, `KDSKBSENT`, `KDSKBDIACR`.
    if get_kbent(VT, K::A as u8, 0) != 0x0b61
        || get_kbent(VT, 0, 0) != K_HOLE
        || get_kbent(VT, 0, 3) != K_NOSUCHMAP
        || get_func(20) != b"\x1b[1~"
        || accents().len() != 68
    {
        return TestResult::Fail("the tables do not read as at boot");
    }
    // y for z, a dead circumflex on Grave, AltGr with Shift for a map of its own,
    // the last VT on F2, and a string on F1.
    let entries: [(K, u8, u16); 7] = [
        (K::Z, 0, 0x0b79),
        (K::Grave, 0, 0x0402),
        (K::F2, 0, 0x0206),
        (K::F3, 0, 0x0212),
        (K::E, 3, 0xf000 ^ 0x20ac),
        (K::RightAlt, 3, 0x0701),
        (K::Q, 0, 0x0705),
    ];
    for (key, map, value) in entries {
        if set_kbent(VT, key as u8, map, value, true).is_err() {
            return TestResult::Fail("an entry of a key map was refused");
        }
    }
    set_func(0, b"hello".to_vec());
    if get_kbent(VT, 0, 3) != K_ALLOCATED || get_kbent(VT, K::A as u8, 3) != K_HOLE {
        return TestResult::Fail("a new key map is not empty");
    }
    if !kb.types(&[&[K::Z]], b"y")
        || !kb.types(&[&[K::F1]], b"hello")
        || !kb.types(&[&[K::LeftShift, K::RightAlt, K::E]], "\u{20ac}".as_bytes())
    {
        return TestResult::Fail("a key does not type what the loaded map has for it");
    }
    if !kb.types(&[&[K::Grave], &[K::E]], "\u{ea}".as_bytes())
        || !kb.types(&[&[K::Grave], &[K::Space]], b"^")
        || !kb.types(&[&[K::Grave], &[K::X]], b"^x")
    {
        return TestResult::Fail("a dead key does not combine with the next character");
    }
    if !kb.asks(&[K::F2], ActKey::Switch(SwitchKey::Last)) || !kb.asks(&[K::F3], ActKey::Spawn) {
        return TestResult::Fail("a key does not ask for what the loaded map has for it");
    }
    // Q is a modifier now, and no map is for it.
    if !kb.types(&[&[K::Q, K::A], &[K::A]], b"a") {
        return TestResult::Fail("a key that is a modifier in the loaded map types");
    }
    // Without `K_UNICODE` a character is one byte.
    if set_kbd_mode(VT, K_XLATE).is_err() || !kb.types(&[&[K::Grave], &[K::E]], b"\xea") {
        return TestResult::Fail("K_XLATE does not type single bytes");
    }
    set_accents(alloc::vec![DiacrUc {
        diacr: u32::from(b'^'),
        base: u32::from(b'x'),
        result: 0xd7,
    }]);
    if !kb.types(&[&[K::Grave], &[K::X]], b"\xd7") || !kb.types(&[&[K::Grave], &[K::E]], b"^e") {
        return TestResult::Fail("the accents are not those that KDSKBDIACR set");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_keys_follow_a_loaded_map);

fn smoke_vt_keyboard_modes_and_state() -> TestResult {
    let mut kb = Keyboard::new();
    if set_kbd_mode(VT, K_MEDIUMRAW).is_err()
        || !kb.types(&[&[K::A], &[K::Up]], &[30, 30 | 0x80, 103, 103 | 0x80])
        || !kb.types(&[&[K::MicMute]], &[0, 0x81, 0xf8, 0x80, 0x81, 0xf8])
    {
        return TestResult::Fail("K_MEDIUMRAW does not report the keycodes");
    }
    #[cfg(target_arch = "x86_64")]
    if set_kbd_mode(VT, K_RAW).is_err()
        || !kb.types(&[&[K::A], &[K::Up]], &[0x1e, 0x9e, 0xe0, 0x48, 0xe0, 0xc8])
    {
        return TestResult::Fail("K_RAW does not report the scancodes");
    }
    // While the keyboard is off no key does anything, but Shift counts as soon as
    // it is on again.
    if set_kbd_mode(VT, K_OFF).is_err()
        || !kb.types(&[&[K::A], &[K::LeftAlt, K::F2], &[K::CapsLock]], b"")
    {
        return TestResult::Fail("a key does something with the keyboard off");
    }
    kb.event(K::LeftShift, true);
    if set_kbd_mode(VT, K_UNICODE).is_err() {
        return TestResult::Fail("KDSKBMODE failed");
    }
    kb.chord(&[K::A]);
    kb.event(K::LeftShift, false);
    if core::mem::take(&mut kb.typed) != b"A" {
        return TestResult::Fail("a Shift that is held does not count in a new mode");
    }
    // A release that never came here: the drivers say that Ctrl is up.
    kb.event(K::LeftCtrl, true);
    kb.modifiers.remove(M::CTRL);
    if !kb.types(&[&[K::A]], b"a") {
        return TestResult::Fail("a modifier stays held that the keyboard has released");
    }
    // Each VT has its own lock keys.
    kb.chord(&[K::CapsLock]);
    if kbd_lock_flags(VT) != 4 || kbd_lock_flags(VT + 1) != 0 {
        return TestResult::Fail("Caps Lock is not that of the VT in the foreground");
    }
    if set_kbd_lock_flags(VT, 0x22).is_err()
        || kbd_lock_flags(VT) != 0x22
        || set_kbd_lock_flags(VT, 0x08).is_ok()
        || !kb.types(&[&[K::A], &[K::Kp1]], b"a1")
    {
        return TestResult::Fail("KDSKBLED does not set the lock flags");
    }
    // Alt with a character sets bit 7 of it instead, if the VT is told to.
    if kbd_meta(VT) != K_ESCPREFIX
        || set_kbd_meta(VT, K_METABIT).is_err()
        || !kb.types(&[&[K::LeftAlt, K::A]], &[b'a' | 0x80])
    {
        return TestResult::Fail("KDSKBMETA does not decide what Alt does");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_keyboard_modes_and_state);

/// DECCKM, DECKPAM, LNM and DECARM choose what the cursor keys, the keypad and Enter
/// type and whether a held key repeats, and the screen map what a byte of the key map is.
fn smoke_vt_keys_follow_the_modes_of_the_output() -> TestResult {
    use narf_console::vt::{screen_map, set_screen_map};
    let mut kb = Keyboard::new();
    set_kbd_modes(VT, KBD_CURSOR | KBD_KEYPAD | KBD_NEWLINE, 0);
    let cases: &[(&[K], &[u8])] = &[
        (&[K::Up], b"\x1bOA"),
        (&[K::Kp8], b"\x1bOx"),
        (&[K::KpEnter], b"\x1bOM"),
        (&[K::NumLock], b"\x1bOP"),
        (&[K::LeftShift, K::Kp8], b"\x1bOA"),
        (&[K::Enter], b"\r\n"),
    ];
    for &(keys, want) in cases {
        if !kb.types(&[keys], want) {
            return TestResult::Fail("a key does not type what the mode has for it");
        }
    }
    reset_keyboard(VT);
    if !kb.types(&[&[K::Up], &[K::Kp8], &[K::Enter]], b"\x1b[A\x1b[A\r") {
        return TestResult::Fail("a reset did not switch the modes off");
    }
    let mut held = |modes: (u8, u8)| {
        set_kbd_modes(VT, modes.0, modes.1);
        kb.event(K::A, true);
        kb.event(K::A, true);
        kb.event(K::A, false);
        core::mem::take(&mut kb.typed)
    };
    if held((0, KBD_REPEAT)) != b"a" || held((KBD_REPEAT, 0)) != b"aa" {
        return TestResult::Fail("DECARM does not decide whether a held key repeats");
    }
    let before = screen_map();
    let mut map = before;
    map[usize::from(b'a')] = 0x3b1;
    set_screen_map(&map);
    let greek = kb.types(&[&[K::A]], "\u{3b1}".as_bytes());
    let _ = set_kbd_mode(VT, K_XLATE);
    let byte = kb.types(&[&[K::A]], b"a");
    set_screen_map(&before);
    if !greek || !byte {
        return TestResult::Fail("the key map is not read through the screen map");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/vt",
    smoke_vt_keys_follow_the_modes_of_the_output
);
