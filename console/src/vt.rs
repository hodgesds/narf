// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the layer of the VT devices and the console that draws them share: neither
//! can call the other.

use narf_lib::sync::IrqSafeSpinLock;

/// `UNI_DIRECT_BASE`: a character that names a position in the font.
const DIRECT: u16 = 0xf000;

/// `translations[USER_MAP]`.
static SCREEN_MAP: IrqSafeSpinLock<[u16; 256]> = IrqSafeSpinLock::new(direct_map());

const fn direct_map() -> [u16; 256] {
    let mut map = [0u16; 256];
    let mut byte = 0;
    while byte < 256 {
        map[byte] = DIRECT | byte as u16;
        byte += 1;
    }
    map
}

/// The character set that `ESC ( K` chooses: the Unicode character for each byte
/// (`GIO_UNISCRNMAP`). At boot each is the glyph at its place in the font.
pub fn screen_map() -> [u16; 256] {
    *SCREEN_MAP.lock()
}

/// One entry of [`screen_map`].
pub fn screen_map_entry(byte: u8) -> u16 {
    SCREEN_MAP.lock()[usize::from(byte)]
}

/// `PIO_UNISCRNMAP`.
pub fn set_screen_map(map: &[u16; 256]) {
    *SCREEN_MAP.lock() = *map;
}

/// `conv_8bit_to_uni`: the character that `byte` is in the screen map.
pub fn byte_to_unicode(byte: u8) -> u32 {
    let c = screen_map_entry(byte);
    if c == DIRECT | u16::from(byte) {
        u32::from(byte)
    } else {
        u32::from(c)
    }
}

/// `conv_uni_to_8bit`: the byte that is `c` in the screen map.
pub fn unicode_to_byte(c: u32) -> Option<u8> {
    let map = SCREEN_MAP.lock();
    (0..=u8::MAX).find(|&byte| {
        let entry = u32::from(map[usize::from(byte)]);
        let direct = u32::from(DIRECT | u16::from(byte));
        entry == c || (entry == direct && c == u32::from(byte))
    })
}

/// Bits of [`VtEvent::Keyboard`]: `VC_APPLIC`, `VC_CKMODE`, `VC_REPEAT` and `VC_CRLF`.
pub const KBD_KEYPAD: u8 = 1 << 0;
pub const KBD_CURSOR: u8 = 1 << 1;
pub const KBD_REPEAT: u8 = 1 << 2;
pub const KBD_NEWLINE: u8 = 1 << 3;

/// A few characters that a VT types by itself (`respond_string`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VtAnswer {
    bytes: [u8; 24],
    len: u8,
}

impl VtAnswer {
    /// The first 24 bytes of `text`, which are more than an answer has.
    pub fn new(text: &[u8]) -> Self {
        let len = text.len().min(24);
        let mut bytes = [0; 24];
        bytes[..len].copy_from_slice(&text[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// What a control function in the output of a VT asks for that is not about its screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VtEvent {
    /// The answer to a question, which the program reads (DSR, DA).
    Answer(VtAnswer),
    /// Modes of the keyboard, `KBD_*`: those that are on from now on, and those that are
    /// off.
    Keyboard { on: u8, off: u8 },
    /// `vt_reset_keyboard`.
    ResetKeyboard,
    /// `vt_set_led_state`.
    Lamps(u8),
    /// `set_console`: show this VT, or the last one.
    Switch(Option<u32>),
    /// `kd_mksound`: a tone of so many hertz for so many milliseconds.
    Bell { pitch: u32, ms: u32 },
    /// `blankinterval`: blank the screen after so many seconds without a key, 0 for
    /// never.
    BlankAfter(u32),
    /// `vesa_off_interval`: and power it down after so many more.
    PowerDownAfter(u32),
    /// `poke_blanked_console`.
    Unblank,
}
