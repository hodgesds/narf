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
