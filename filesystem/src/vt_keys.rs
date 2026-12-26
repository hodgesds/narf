// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a key does on a virtual terminal: `kbd_keycode` and its handlers.
//!
//! Shift, Ctrl, Alt and AltGr are keys whose entry in the plain map says so.
//! Together they choose the key map in which a key is looked up, and the entry
//! says what the key does: type a character, a function string or a cursor
//! sequence, combine with the next character, or ask for something
//! ([`ActKey`]). In `K_RAW` and `K_MEDIUMRAW` it types its code instead.
//!
//! LINUX-GAP: `SAK`, the keys that dump registers, memory or
//! tasks to the kernel log, and the Braille keys do nothing.
//!
//! Linux ref: `drivers/tty/vt/keyboard.c`, `drivers/tty/vt/defkeymap.map`.

use super::{map_exists, DiacrUc, Kbd, K_HOLE, K_MEDIUMRAW, K_OFF, K_RAW, K_UNICODE};
use crate::console_tty::{ActKey, SwitchKey};
use alloc::vec::Vec;
use narf_console::vt::{
    byte_to_unicode, unicode_to_byte, KBD_CURSOR, KBD_KEYPAD, KBD_NEWLINE, KBD_REPEAT,
};
use narf_input::{KeyCode, KeyEvent, Modifiers};

/// `KT_*`, the types of the entries (`include/uapi/linux/keyboard.h`).
const KT_LATIN: u8 = 0;
const KT_FN: u8 = 1;
const KT_SPEC: u8 = 2;
const KT_PAD: u8 = 3;
const KT_DEAD: u8 = 4;
const KT_CONS: u8 = 5;
const KT_CUR: u8 = 6;
const KT_SHIFT: u8 = 7;
const KT_META: u8 = 8;
const KT_ASCII: u8 = 9;
const KT_LOCK: u8 = 10;
const KT_LETTER: u8 = 11;
const KT_SLOCK: u8 = 12;
const KT_DEAD2: u8 = 13;

/// `KG_SHIFT`, and `KG_CAPSSHIFT`, which undoes Caps Lock.
const KG_SHIFT: u8 = 0;
const KG_CAPSSHIFT: u8 = 8;
/// The shift bit of a map's number.
const SHIFT_BIT: u8 = 1 << KG_SHIFT;
/// `LED_NUM`, `LED_CAP`, as in `ledflagstate`.
const LED_NUM: u8 = 1 << 1;
const LED_CAP: u8 = 1 << 2;

/// `defkeymap.c::key_maps[]` for keycodes below 128, each entry as `KDGKBENT`
/// reports it. The keys from 128 on have none.
#[rustfmt::skip]
static DEFAULT_MAPS: [[u16; 128]; 7] = [
    // plain
    [
        0x0200, 0x001b, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036,
        0x0037, 0x0038, 0x0039, 0x0030, 0x002d, 0x003d, 0x007f, 0x0009,
        0x0b71, 0x0b77, 0x0b65, 0x0b72, 0x0b74, 0x0b79, 0x0b75, 0x0b69,
        0x0b6f, 0x0b70, 0x005b, 0x005d, 0x0201, 0x0702, 0x0b61, 0x0b73,
        0x0b64, 0x0b66, 0x0b67, 0x0b68, 0x0b6a, 0x0b6b, 0x0b6c, 0x003b,
        0x0027, 0x0060, 0x0700, 0x005c, 0x0b7a, 0x0b78, 0x0b63, 0x0b76,
        0x0b62, 0x0b6e, 0x0b6d, 0x002c, 0x002e, 0x002f, 0x0700, 0x030c,
        0x0703, 0x0020, 0x0207, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
        0x0105, 0x0106, 0x0107, 0x0108, 0x0109, 0x0208, 0x0209, 0x0307,
        0x0308, 0x0309, 0x030b, 0x0304, 0x0305, 0x0306, 0x030a, 0x0301,
        0x0302, 0x0303, 0x0300, 0x0310, 0x0206, 0x0200, 0x003c, 0x010a,
        0x010b, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x001c, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0601, 0x0602, 0x0117, 0x0600, 0x0119, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // shift
    [
        0x0200, 0x001b, 0x0021, 0x0040, 0x0023, 0x0024, 0x0025, 0x005e,
        0x0026, 0x002a, 0x0028, 0x0029, 0x005f, 0x002b, 0x007f, 0x0009,
        0x0b51, 0x0b57, 0x0b45, 0x0b52, 0x0b54, 0x0b59, 0x0b55, 0x0b49,
        0x0b4f, 0x0b50, 0x007b, 0x007d, 0x0201, 0x0702, 0x0b41, 0x0b53,
        0x0b44, 0x0b46, 0x0b47, 0x0b48, 0x0b4a, 0x0b4b, 0x0b4c, 0x003a,
        0x0022, 0x007e, 0x0700, 0x007c, 0x0b5a, 0x0b58, 0x0b43, 0x0b56,
        0x0b42, 0x0b4e, 0x0b4d, 0x003c, 0x003e, 0x003f, 0x0700, 0x030c,
        0x0703, 0x0020, 0x0207, 0x010a, 0x010b, 0x010c, 0x010d, 0x010e,
        0x010f, 0x0110, 0x0111, 0x0112, 0x0113, 0x0213, 0x0203, 0x0307,
        0x0308, 0x0309, 0x030b, 0x0304, 0x0305, 0x0306, 0x030a, 0x0301,
        0x0302, 0x0303, 0x0300, 0x0310, 0x0206, 0x0200, 0x003e, 0x010a,
        0x010b, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x0200, 0x0701, 0x0205, 0x0114, 0x0603,
        0x020b, 0x0601, 0x0602, 0x0117, 0x0600, 0x020a, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // altgr
    [
        0x0200, 0x0200, 0x0200, 0x0040, 0x0200, 0x0024, 0x0200, 0x0200,
        0x007b, 0x005b, 0x005d, 0x007d, 0x005c, 0x0200, 0x0200, 0x0200,
        0x0b71, 0x0b77, 0x0918, 0x0b72, 0x0b74, 0x0b79, 0x0b75, 0x0b69,
        0x0b6f, 0x0b70, 0x0200, 0x007e, 0x0201, 0x0702, 0x0914, 0x0b73,
        0x0917, 0x0919, 0x0b67, 0x0b68, 0x0b6a, 0x0b6b, 0x0b6c, 0x0200,
        0x0200, 0x0200, 0x0700, 0x0200, 0x0b7a, 0x0b78, 0x0916, 0x0b76,
        0x0915, 0x0b6e, 0x0b6d, 0x0200, 0x0200, 0x0200, 0x0700, 0x030c,
        0x0703, 0x0200, 0x0207, 0x050c, 0x050d, 0x050e, 0x050f, 0x0510,
        0x0511, 0x0512, 0x0513, 0x0514, 0x0515, 0x0208, 0x0202, 0x0911,
        0x0912, 0x0913, 0x030b, 0x090e, 0x090f, 0x0910, 0x030a, 0x090b,
        0x090c, 0x090d, 0x090a, 0x0310, 0x0206, 0x0200, 0x007c, 0x0516,
        0x0517, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x0200, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0601, 0x0602, 0x0117, 0x0600, 0x0119, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // ctrl
    [
        0x0200, 0x0200, 0x0200, 0x0000, 0x001b, 0x001c, 0x001d, 0x001e,
        0x001f, 0x007f, 0x0200, 0x0200, 0x001f, 0x0200, 0x0008, 0x0200,
        0x0011, 0x0017, 0x0005, 0x0012, 0x0014, 0x0019, 0x0015, 0x0009,
        0x000f, 0x0010, 0x001b, 0x001d, 0x0201, 0x0702, 0x0001, 0x0013,
        0x0004, 0x0006, 0x0007, 0x0008, 0x000a, 0x000b, 0x000c, 0x0200,
        0x0007, 0x0000, 0x0700, 0x001c, 0x001a, 0x0018, 0x0003, 0x0016,
        0x0002, 0x000e, 0x000d, 0x0200, 0x020e, 0x007f, 0x0700, 0x030c,
        0x0703, 0x0000, 0x0207, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
        0x0105, 0x0106, 0x0107, 0x0108, 0x0109, 0x0208, 0x0204, 0x0307,
        0x0308, 0x0309, 0x030b, 0x0304, 0x0305, 0x0306, 0x030a, 0x0301,
        0x0302, 0x0303, 0x0300, 0x0310, 0x0206, 0x0200, 0x0200, 0x010a,
        0x010b, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x001c, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0601, 0x0602, 0x0117, 0x0600, 0x0119, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // shift_ctrl
    [
        0x0200, 0x0200, 0x0200, 0x0000, 0x0200, 0x0200, 0x0200, 0x0200,
        0x0200, 0x0200, 0x0200, 0x0200, 0x001f, 0x0200, 0x0200, 0x0200,
        0x0011, 0x0017, 0x0005, 0x0012, 0x0014, 0x0019, 0x0015, 0x0009,
        0x000f, 0x0010, 0x0200, 0x0200, 0x0201, 0x0702, 0x0001, 0x0013,
        0x0004, 0x0006, 0x0007, 0x0008, 0x000a, 0x000b, 0x000c, 0x0200,
        0x0200, 0x0200, 0x0700, 0x0200, 0x001a, 0x0018, 0x0003, 0x0016,
        0x0002, 0x000e, 0x000d, 0x0200, 0x0200, 0x0200, 0x0700, 0x030c,
        0x0703, 0x0200, 0x0207, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0208, 0x0200, 0x0307,
        0x0308, 0x0309, 0x030b, 0x0304, 0x0305, 0x0306, 0x030a, 0x0301,
        0x0302, 0x0303, 0x0300, 0x0310, 0x0206, 0x0200, 0x0200, 0x0200,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x0200, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0601, 0x0602, 0x0117, 0x0600, 0x0119, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // alt
    [
        0x0200, 0x081b, 0x0831, 0x0832, 0x0833, 0x0834, 0x0835, 0x0836,
        0x0837, 0x0838, 0x0839, 0x0830, 0x082d, 0x083d, 0x087f, 0x0809,
        0x0871, 0x0877, 0x0865, 0x0872, 0x0874, 0x0879, 0x0875, 0x0869,
        0x086f, 0x0870, 0x085b, 0x085d, 0x080d, 0x0702, 0x0861, 0x0873,
        0x0864, 0x0866, 0x0867, 0x0868, 0x086a, 0x086b, 0x086c, 0x083b,
        0x0827, 0x0860, 0x0700, 0x085c, 0x087a, 0x0878, 0x0863, 0x0876,
        0x0862, 0x086e, 0x086d, 0x082c, 0x082e, 0x082f, 0x0700, 0x030c,
        0x0703, 0x0820, 0x0207, 0x0500, 0x0501, 0x0502, 0x0503, 0x0504,
        0x0505, 0x0506, 0x0507, 0x0508, 0x0509, 0x0208, 0x0209, 0x0907,
        0x0908, 0x0909, 0x030b, 0x0904, 0x0905, 0x0906, 0x030a, 0x0901,
        0x0902, 0x0903, 0x0900, 0x0310, 0x0206, 0x0200, 0x083c, 0x050a,
        0x050b, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x001c, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0210, 0x0211, 0x0117, 0x0600, 0x0119, 0x0115, 0x0116,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
    // ctrl_alt
    [
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x0811, 0x0817, 0x0805, 0x0812, 0x0814, 0x0819, 0x0815, 0x0809,
        0x080f, 0x0810, 0x0200, 0x0200, 0x0201, 0x0702, 0x0801, 0x0813,
        0x0804, 0x0806, 0x0807, 0x0808, 0x080a, 0x080b, 0x080c, 0x0200,
        0x0200, 0x0200, 0x0700, 0x0200, 0x081a, 0x0818, 0x0803, 0x0816,
        0x0802, 0x080e, 0x080d, 0x0200, 0x0200, 0x0200, 0x0700, 0x030c,
        0x0703, 0x0200, 0x0207, 0x0500, 0x0501, 0x0502, 0x0503, 0x0504,
        0x0505, 0x0506, 0x0507, 0x0508, 0x0509, 0x0208, 0x0200, 0x0307,
        0x0308, 0x0309, 0x030b, 0x0304, 0x0305, 0x0306, 0x030a, 0x0301,
        0x0302, 0x0303, 0x0300, 0x020c, 0x0206, 0x0200, 0x0200, 0x050a,
        0x050b, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
        0x030e, 0x0702, 0x030d, 0x0200, 0x0701, 0x0205, 0x0114, 0x0603,
        0x0118, 0x0601, 0x0602, 0x0117, 0x0600, 0x0119, 0x0115, 0x020c,
        0x011a, 0x010c, 0x010d, 0x011b, 0x011c, 0x0110, 0x0311, 0x011d,
        0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200, 0x0200,
    ],
];

/// Entry `idx` of the map `map` that the kernel has at boot.
pub(super) fn default_entry(map: u8, idx: u8) -> u16 {
    let at = match map {
        0..=2 => map,
        4 | 5 => map - 1,
        8 => 5,
        12 => 6,
        _ => return K_HOLE,
    };
    DEFAULT_MAPS[usize::from(at)]
        .get(usize::from(idx))
        .copied()
        .unwrap_or(K_HOLE)
}

/// `defkeymap.c::func_table[]`: F1 to F20, then `F_FIND` to `F_PAUSE`.
pub(super) fn default_func(func: u8) -> &'static [u8] {
    #[rustfmt::skip]
    const FUNCS: [&[u8]; 30] = [
        b"\x1b[[A", b"\x1b[[B", b"\x1b[[C", b"\x1b[[D", b"\x1b[[E",
        b"\x1b[17~", b"\x1b[18~", b"\x1b[19~", b"\x1b[20~", b"\x1b[21~",
        b"\x1b[23~", b"\x1b[24~", b"\x1b[25~", b"\x1b[26~", b"\x1b[28~",
        b"\x1b[29~", b"\x1b[31~", b"\x1b[32~", b"\x1b[33~", b"\x1b[34~",
        b"\x1b[1~", b"\x1b[2~", b"\x1b[3~", b"\x1b[4~", b"\x1b[5~",
        b"\x1b[6~", b"\x1b[M", b"", b"", b"\x1b[P",
    ];
    FUNCS.get(usize::from(func)).copied().unwrap_or(b"")
}

/// `defkeymap.c::accent_table[]`.
pub(super) fn default_accents() -> impl Iterator<Item = DiacrUc> {
    #[rustfmt::skip]
    static ACCENTS: [(&[u8; 2], u8); 68] = [
        (b"`A", 0xc0), (b"`a", 0xe0), (b"'A", 0xc1), (b"'a", 0xe1), (b"^A", 0xc2),
        (b"^a", 0xe2), (b"~A", 0xc3), (b"~a", 0xe3), (b"\"A", 0xc4), (b"\"a", 0xe4),
        (b"OA", 0xc5), (b"oa", 0xe5), (b"0A", 0xc5), (b"0a", 0xe5), (b"AA", 0xc5),
        (b"aa", 0xe5), (b"AE", 0xc6), (b"ae", 0xe6), (b",C", 0xc7), (b",c", 0xe7),
        (b"`E", 0xc8), (b"`e", 0xe8), (b"'E", 0xc9), (b"'e", 0xe9), (b"^E", 0xca),
        (b"^e", 0xea), (b"\"E", 0xcb), (b"\"e", 0xeb), (b"`I", 0xcc), (b"`i", 0xec),
        (b"'I", 0xcd), (b"'i", 0xed), (b"^I", 0xce), (b"^i", 0xee), (b"\"I", 0xcf),
        (b"\"i", 0xef), (b"-D", 0xd0), (b"-d", 0xf0), (b"~N", 0xd1), (b"~n", 0xf1),
        (b"`O", 0xd2), (b"`o", 0xf2), (b"'O", 0xd3), (b"'o", 0xf3), (b"^O", 0xd4),
        (b"^o", 0xf4), (b"~O", 0xd5), (b"~o", 0xf5), (b"\"O", 0xd6), (b"\"o", 0xf6),
        (b"/O", 0xd8), (b"/o", 0xf8), (b"`U", 0xd9), (b"`u", 0xf9), (b"'U", 0xda),
        (b"'u", 0xfa), (b"^U", 0xdb), (b"^u", 0xfb), (b"\"U", 0xdc), (b"\"u", 0xfc),
        (b"'Y", 0xdd), (b"'y", 0xfd), (b"TH", 0xde), (b"th", 0xfe), (b"ss", 0xdf),
        (b"\"y", 0xff), (b"sz", 0xdf), (b"ij", 0xff),
    ];
    ACCENTS.iter().map(|&(pair, result)| DiacrUc {
        diacr: u32::from(pair[0]),
        base: u32::from(pair[1]),
        result: u32::from(result),
    })
}

/// The keys that are held down and what is being composed: one state for all
/// VTs, as there is one keyboard.
pub(super) struct Keys {
    /// `key_down`, a bit for each keycode.
    down: [u64; 12],
    /// `shift_down`: how many keys hold each modifier.
    shift_down: [u8; 9],
    /// `shift_state`: the modifiers that are held.
    shift_state: u8,
    /// `diacr`: the accent for the next character, or 0.
    accent: u32,
    /// `dead_key_next`: the next character is an accent.
    compose: bool,
    /// `npadch_value`: the code that is typed on the keypad with Alt held.
    code: Option<u32>,
}

impl Keys {
    pub(super) const fn new() -> Self {
        Self {
            down: [0; 12],
            shift_down: [0; 9],
            shift_state: 0,
            accent: 0,
            compose: false,
            code: None,
        }
    }

    pub(super) fn shift_state(&self) -> u8 {
        self.shift_state
    }

    fn is_down(&self, code: u16) -> bool {
        self.down
            .get(usize::from(code / 64))
            .is_some_and(|bits| bits & (1 << (code % 64)) != 0)
    }

    fn set_down(&mut self, code: u16, down: bool) {
        if let Some(bits) = self.down.get_mut(usize::from(code / 64)) {
            let bit = 1 << (code % 64);
            if down {
                *bits |= bit;
            } else {
                *bits &= !bit;
            }
        }
    }
}

/// `KTYP`, `KVAL`.
fn split(entry: u16) -> (u8, u8) {
    ((entry >> 8) as u8, entry as u8)
}

/// The bit of modifier `value`, if it is one that chooses a map.
fn modifier_bit(value: u8) -> u8 {
    1u8.checked_shl(u32::from(value)).unwrap_or(0)
}

impl Kbd {
    /// `do_compute_shiftstate`: which modifiers are held, from the keys that are
    /// down.
    pub(super) fn compute_shift_state(&mut self) {
        self.keys.shift_down = [0; 9];
        self.keys.shift_state = 0;
        for code in 0..=u8::MAX {
            if !self.keys.is_down(u16::from(code)) {
                continue;
            }
            let (KT_SHIFT | KT_SLOCK, value) = split(self.entry(0, code)) else {
                continue;
            };
            let value = if value == KG_CAPSSHIFT {
                KG_SHIFT
            } else {
                value
            };
            self.keys.shift_down[usize::from(value)] += 1;
            self.keys.shift_state |= modifier_bit(value);
        }
    }

    /// Hold down the modifier keys that the keyboard drivers say are held. An
    /// event that never came here, because a passphrase prompt took it or the
    /// queue was full, leaves none stuck.
    fn sync_modifiers(&mut self, ev: &KeyEvent) {
        const KEYS: [(Modifiers, KeyCode, KeyCode); 3] = [
            (Modifiers::SHIFT, KeyCode::LeftShift, KeyCode::RightShift),
            (Modifiers::CTRL, KeyCode::LeftCtrl, KeyCode::RightCtrl),
            (Modifiers::ALT, KeyCode::LeftAlt, KeyCode::RightAlt),
        ];
        let mut changed = false;
        for (modifier, left, right) in KEYS {
            let held = ev.modifiers.contains(modifier);
            let down = self.keys.is_down(left as u16) || self.keys.is_down(right as u16);
            if held == down || ev.code == left || ev.code == right {
                continue;
            }
            self.keys.set_down(left as u16, held);
            self.keys.set_down(right as u16, false);
            changed = true;
        }
        if changed {
            self.compute_shift_state();
        }
    }

    /// `kbd_keycode`: a key was pressed or released with VT `vt` in the
    /// foreground. What it types goes to `out`; what else it asks for is the
    /// answer.
    pub(super) fn key(&mut self, vt: u32, ev: &KeyEvent, out: &mut Vec<u8>) -> Option<ActKey> {
        if ev.code == KeyCode::Unknown {
            return None;
        }
        let (code, up) = (ev.code as u16, !ev.pressed);
        self.sync_modifiers(ev);
        let mode = self.vt(vt).mode;
        if mode == K_RAW {
            emulate_raw(&self.keys, code, up, out);
        } else if mode == K_MEDIUMRAW {
            let release = u8::from(up) << 7;
            if code < 128 {
                out.push(code as u8 | release);
            } else {
                out.extend([release, (code >> 7) as u8 | 0x80, code as u8 | 0x80]);
            }
        }
        // Then only the modifiers count, for when the VT types again.
        let silent = matches!(mode, K_RAW | K_MEDIUMRAW | K_OFF);
        let rep = ev.pressed && self.keys.is_down(code);
        self.keys.set_down(code, ev.pressed);

        let kbd = *self.vt(vt);
        if rep && kbd.modes & KBD_REPEAT == 0 {
            return None;
        }
        let map = (self.keys.shift_state | kbd.slockstate) ^ kbd.lockstate;
        if !map_exists(self, map) {
            self.compute_shift_state();
            self.vt(vt).slockstate = 0;
            return None;
        }
        // The Braille keys and the buttons are above the maps.
        let idx = u8::try_from(code).ok()?;
        let entry = self.entry(map, idx);
        let (mut kind, mut value) = split(entry);
        if kind > 0x0f {
            // A Unicode character: `U(c)`, whose upper half is no type.
            if !up && !silent {
                self.unicode(vt, u32::from(entry ^ 0xf000), out);
            }
            return None;
        }
        if kind == KT_LETTER {
            kind = KT_LATIN;
            if kbd.leds & LED_CAP != 0 && map_exists(self, map ^ SHIFT_BIT) {
                value = split(self.entry(map ^ SHIFT_BIT, idx)).1;
            }
        }
        if silent && !matches!(kind, KT_SPEC | KT_SHIFT) {
            return None;
        }
        let mut act = None;
        if kind == KT_SHIFT || kind == KT_SLOCK {
            self.shift_key(vt, value, up, rep, out);
            if kind == KT_SLOCK && !up && !rep {
                self.sticky(vt, value);
            }
        } else if !up && !silent {
            act = self.press(vt, kind, value, rep, out);
        }
        if kind != KT_SLOCK {
            self.vt(vt).slockstate = 0;
        }
        act
    }

    /// The handlers (`k_handler[]`) of the keys that do something when they are
    /// pressed, and nothing when they are released.
    fn press(
        &mut self,
        vt: u32,
        kind: u8,
        value: u8,
        rep: bool,
        out: &mut Vec<u8>,
    ) -> Option<ActKey> {
        match kind {
            KT_LATIN => self.unicode(vt, byte_to_unicode(value), out),
            KT_FN => out.extend_from_slice(self.func(value)),
            KT_SPEC => return self.special(vt, value, rep, out),
            KT_PAD => self.keypad(vt, value, out),
            KT_DEAD => {
                const ACCENTS: &[u8; 27] = b"`'^~\",_U.*=cki#o!?+-)(:n;$@";
                if let Some(&accent) = ACCENTS.get(usize::from(value)) {
                    self.dead(vt, u32::from(accent), out);
                }
            }
            KT_DEAD2 => self.dead(vt, u32::from(value), out),
            KT_CONS => return Some(ActKey::Switch(SwitchKey::To(u32::from(value) + 1))),
            KT_CUR => cursor_key(value, self.vt(vt).modes, out),
            KT_META if self.vt(vt).meta_esc => out.extend([0x1b, value]),
            KT_META => out.push(value | 0x80),
            KT_ASCII => {
                // Decimal with Alt held, hexadecimal with AltGr.
                let (digit, base) = if value < 10 {
                    (value, 10)
                } else {
                    (value - 10, 16)
                };
                let code = self.keys.code.unwrap_or(0);
                self.keys.code = Some(code.wrapping_mul(base).wrapping_add(u32::from(digit)));
            }
            KT_LOCK if !rep => self.vt(vt).lockstate ^= modifier_bit(value),
            _ => {}
        }
        None
    }

    /// `k_spec`: `fn_handler[value]`.
    fn special(&mut self, vt: u32, value: u8, rep: bool, out: &mut Vec<u8>) -> Option<ActKey> {
        match value {
            0 => self.compute_shift_state(),
            1 => {
                let accent = core::mem::take(&mut self.keys.accent);
                if accent != 0 {
                    self.put(vt, accent, out);
                }
                out.push(b'\r');
                if self.vt(vt).modes & KBD_NEWLINE != 0 {
                    out.push(b'\n');
                }
            }
            5 => return Some(ActKey::Break),
            6 => return Some(ActKey::Switch(SwitchKey::Last)),
            7 if !rep => self.vt(vt).leds ^= LED_CAP,
            8 if self.vt(vt).modes & KBD_KEYPAD != 0 => application_key(b'P', out),
            8 | 19 if !rep => self.vt(vt).leds ^= LED_NUM,
            9 if !rep => return Some(ActKey::Hold),
            12 => return Some(ActKey::Boot),
            13 if !rep => self.vt(vt).leds |= LED_CAP,
            14 => self.keys.compose = true,
            16 => return Some(ActKey::Switch(SwitchKey::Previous)),
            17 => return Some(ActKey::Switch(SwitchKey::Next)),
            18 => return Some(ActKey::Spawn),
            _ => {}
        }
        None
    }

    /// `k_pad`.
    fn keypad(&mut self, vt: u32, value: u8, out: &mut Vec<u8>) {
        const CHARS: &[u8; 21] = b"0123456789+-*/\r,.?()#";
        const APPLICATION: &[u8; 21] = b"pqrstuvwxylSRQMnnmPQS";
        let modes = self.vt(vt).modes;
        // Shift forces what the keys are otherwise.
        if modes & KBD_KEYPAD != 0 && self.keys.shift_down[usize::from(KG_SHIFT)] == 0 {
            if let Some(&key) = APPLICATION.get(usize::from(value)) {
                application_key(key, out);
            }
            return;
        }
        let digits = self.vt(vt).leds & LED_NUM != 0;
        // Without Num Lock `F_INSERT`, `F_SELECT` and so on, or a cursor key.
        let func = match value {
            _ if digits => None,
            0 => Some(21),
            1 => Some(23),
            3 => Some(25),
            7 => Some(20),
            9 => Some(24),
            15 | 16 => Some(22),
            _ => None,
        };
        let cursor = match value {
            _ if digits => None,
            2 => Some(0),
            4 => Some(1),
            6 => Some(2),
            8 => Some(3),
            _ => None,
        };
        if let Some(func) = func {
            out.extend_from_slice(self.func(func));
        } else if let Some(cursor) = cursor {
            cursor_key(cursor, modes, out);
        } else if value == 5 && !digits {
            if modes & KBD_KEYPAD != 0 {
                application_key(b'G', out);
            } else {
                out.extend_from_slice(b"\x1b[G");
            }
        } else {
            out.extend(CHARS.get(usize::from(value)));
            // `K_PENTER`.
            if value == 14 && modes & KBD_NEWLINE != 0 {
                out.push(b'\n');
            }
        }
    }

    /// `k_shift`.
    fn shift_key(&mut self, vt: u32, value: u8, up: bool, rep: bool, out: &mut Vec<u8>) {
        if rep || value > KG_CAPSSHIFT {
            return;
        }
        let mut value = value;
        if value == KG_CAPSSHIFT {
            value = KG_SHIFT;
            if !up {
                self.vt(vt).leds &= !LED_CAP;
            }
        }
        let before = self.keys.shift_state;
        let held = &mut self.keys.shift_down[usize::from(value)];
        *held = if up {
            held.saturating_sub(1)
        } else {
            held.saturating_add(1)
        };
        if *held != 0 {
            self.keys.shift_state |= modifier_bit(value);
        } else {
            self.keys.shift_state &= !modifier_bit(value);
        }
        if up && self.keys.shift_state != before {
            // What was typed on the keypad with Alt held is a character now.
            if let Some(code) = self.keys.code.take() {
                if self.vt(vt).mode == K_UNICODE {
                    self.put(vt, code, out);
                } else {
                    out.push(code as u8);
                }
            }
        }
    }

    /// The part of `k_slock` that `k_shift` has not done.
    fn sticky(&mut self, vt: u32, value: u8) {
        let kbd = self.vt(vt);
        kbd.slockstate ^= modifier_bit(value);
        let map = kbd.lockstate ^ kbd.slockstate;
        if !map_exists(self, map) {
            self.vt(vt).slockstate = modifier_bit(value);
        }
    }

    /// `k_unicode`: type `c`, or combine it.
    fn unicode(&mut self, vt: u32, mut c: u32, out: &mut Vec<u8>) {
        if self.keys.accent != 0 {
            c = self.combine(vt, c, out);
        }
        if core::mem::take(&mut self.keys.compose) {
            self.keys.accent = c;
        } else {
            self.put(vt, c, out);
        }
    }

    /// `k_deadunicode`: an accent for the next character.
    fn dead(&mut self, vt: u32, accent: u32, out: &mut Vec<u8>) {
        self.keys.accent = if self.keys.accent != 0 {
            self.combine(vt, accent, out)
        } else {
            accent
        };
    }

    /// `handle_diacr`: `c` with the accent before it. If they do not go together,
    /// the accent is typed, and `c` is the answer.
    fn combine(&mut self, vt: u32, c: u32, out: &mut Vec<u8>) -> u32 {
        let accent = core::mem::take(&mut self.keys.accent);
        if let Some(found) = self.accented(accent, c) {
            return found;
        }
        if c == u32::from(b' ') || c == accent {
            return accent;
        }
        self.put(vt, accent, out);
        c
    }

    /// `put_queue_utf8`: `c` in the encoding of the VT's keyboard mode.
    fn put(&mut self, vt: u32, c: u32, out: &mut Vec<u8>) {
        if self.vt(vt).mode == K_UNICODE {
            if let Some(c) = char::from_u32(c).filter(|&c| c != '\u{ffff}') {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        } else {
            out.extend(unicode_to_byte(c));
        }
    }
}

/// `k_cur`: a cursor key, in application mode if that is in `modes` (DECCKM).
fn cursor_key(value: u8, modes: u8, out: &mut Vec<u8>) {
    match b"BDCA".get(usize::from(value)) {
        Some(&key) if modes & KBD_CURSOR != 0 => application_key(key, out),
        Some(&key) => out.extend([0x1b, b'[', key]),
        None => {}
    }
}

/// `applkey` with its mode on.
fn application_key(key: u8, out: &mut Vec<u8>) {
    out.extend([0x1b, b'O', key]);
}

/// `emulate_raw`: the scancodes of set 1 for `code`, `up` in bit 7.
#[cfg(target_arch = "x86_64")]
fn emulate_raw(keys: &Keys, code: u16, up: bool, out: &mut Vec<u8>) {
    /// `x86_keycodes`: 0x100 is a scancode with 0xe0 before it.
    #[rustfmt::skip]
    static SCANCODES: [u16; 240] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
        64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
        80, 81, 82, 83, 84, 118, 86, 87, 88, 115, 120, 119, 121, 112, 123, 92,
        284, 285, 309, 0, 312, 91, 327, 328, 329, 331, 333, 335, 336, 337, 338, 339,
        367, 288, 302, 304, 350, 89, 334, 326, 267, 126, 268, 269, 125, 347, 348, 349,
        360, 261, 262, 263, 268, 376, 100, 101, 321, 316, 373, 286, 289, 102, 351, 355,
        103, 104, 105, 275, 287, 279, 258, 106, 274, 107, 294, 364, 358, 363, 362, 361,
        291, 108, 381, 281, 290, 272, 292, 305, 280, 99, 112, 257, 306, 359, 113, 114,
        264, 117, 271, 374, 379, 265, 266, 93, 94, 95, 85, 259, 375, 260, 90, 116,
        377, 109, 111, 277, 278, 282, 283, 295, 296, 297, 299, 300, 301, 293, 303, 307,
        308, 310, 313, 314, 315, 317, 318, 319, 320, 357, 322, 323, 324, 325, 276, 330,
        332, 340, 365, 342, 343, 344, 345, 346, 356, 270, 341, 368, 369, 370, 371, 372,
    ];
    let release = u8::from(up) << 7;
    let alt = keys.is_down(KeyCode::LeftAlt as u16) || keys.is_down(KeyCode::RightAlt as u16);
    match code {
        // KEY_PAUSE.
        119 => out.extend([0xe1, 0x1d | release, 0x45 | release]),
        // KEY_HANGEUL and KEY_HANJA have no release.
        122 | 123 if up => {}
        122 => out.push(0xf2),
        123 => out.push(0xf1),
        // KEY_SYSRQ is another key while Alt is held.
        99 if alt => out.push(0x54 | release),
        99 => out.extend([0xe0, 0x2a | release, 0xe0, 0x37 | release]),
        _ => match SCANCODES.get(usize::from(code)) {
            None | Some(0) => {}
            Some(&scancode) => {
                if scancode & 0x100 != 0 {
                    out.push(0xe0);
                }
                out.push((scancode & 0x7f) as u8 | release);
            }
        },
    }
}

/// `emulate_raw` without PC keyboards: the keycode, `up` in bit 7.
#[cfg(not(target_arch = "x86_64"))]
fn emulate_raw(_keys: &Keys, code: u16, up: bool, out: &mut Vec<u8>) {
    if code < 128 {
        out.push(code as u8 | (u8::from(up) << 7));
    }
}
