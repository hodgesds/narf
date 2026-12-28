// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1999 Andreas Gal
// SPDX-FileCopyrightText: 2000-2005 Vojtech Pavlik
// SPDX-FileCopyrightText: 2005 Michael Haboustak
// SPDX-FileCopyrightText: 2006-2007 Jiri Kosina
// SPDX-FileCopyrightText: 2008 Jiri Slaby
// SPDX-FileCopyrightText: 2019 Paul Pawlowski
// Linux kernel credits: see LICENSES.md.

//! Apple's keyboards and the Mighty Mouse (Linux `drivers/hid/hid-apple.c`;
//! adapted December 2026): what Fn makes of a key, the number pad inside the
//! older laptops' letters, the two keys that ISO keyboards have swapped, and
//! the parameters `hid_apple.{fnmode,iso_layout,swap_opt_cmd,swap_ctrl_cmd,
//! swap_fn_leftctrl}`.
//!
//! LINUX-GAP: the keyboard backlight, the touch bar and the regular request
//! for a wired keyboard's battery are not here.

use alloc::format;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use narf_filesystem::sysfs::{add_builtin_param_rw, param_set_int};
use narf_hid::descriptor::Field;
use narf_hid::quirks::{Id, BUS_BLUETOOTH, BUS_USB};
use narf_input::evdev::key::*;
use narf_input::evdev::{led, rel, EventType};
use narf_input::hid_device::HidInfo;

use super::codes::*;
// The evdev module has one of this name too.
use super::codes::BTN_1;
use super::special::Special;
use super::{button_code, full, Draft, Frame, Target, Usage, BUTTON, GENERIC_DESKTOP};

/// The Fn key works.
const HAS_FN: u8 = 1 << 0;
/// An ISO keyboard has the key left of 1 and the one right of the left Shift
/// swapped.
const ISO_TILDE: u8 = 1 << 1;
/// Num Lock turns letters into a number pad.
const NUMLOCK: u8 = 1 << 2;
/// The function keys are on a touch bar.
const DISABLE_FKEYS: u8 = 1 << 3;
const MIGHTY_MOUSE: u8 = 1 << 4;
/// Of another maker, with Apple's ids.
const NOT_APPLE: u8 = 1 << 5;

const FOUNTAIN: &[u16] = &[
    0x020e, 0x020f, 0x0214, 0x0215, 0x0216, 0x0217, 0x0219, 0x021a, 0x021c, 0x0229, 0x022b,
];
const FOUNTAIN_ISO: &[u16] = &[0x0218, 0x021b, 0x022a];
const ALUMINIUM: &[u16] = &[
    0x021d, 0x021e, 0x021f, 0x0220, 0x0221, 0x0222, 0x024f, 0x0250, 0x0251,
];
/// The ANSI keyboard of each laptop with a glass trackpad. The ISO one has
/// the next product id and the Japanese one the one after.
const WELLSPRING: &[u16] = &[
    0x0223, 0x0230, 0x0236, 0x023f, 0x0242, 0x0245, 0x0249, 0x024c, 0x0252, 0x0259, 0x0262, 0x0272,
    0x0290,
];
const T2: &[u16] = &[0x027a, 0x0280];
/// With a touch bar in place of the function keys, and of Esc.
const T2_NO_ESC: &[u16] = &[0x0278, 0x027b, 0x027c, 0x027d];
/// With a touch bar and an Esc key.
const T2_ESC: &[u16] = &[0x027e, 0x027f, 0x0340];
const WIRELESS: &[u16] = &[0x022c, 0x022d, 0x022e, 0x0255, 0x0256, 0x0257];
const WIRELESS_2009: &[u16] = &[0x0239, 0x023a, 0x023b];
const MAGIC_2015: &[u16] = &[0x0267, 0x026c];
const MAGIC_2021: &[u16] = &[0x029a, 0x029c, 0x029f, 0x0320, 0x0321, 0x0322];
const MIGHTY_MOUSE_ID: u16 = 0x0304;

/// Names that keyboards of other makers with Apple's ids begin with
/// (`non_apple_keyboards`).
const NOT_APPLES: &[&str] = &[
    "SONiX KN85 Keyboard",
    "SONiX USB DEVICE",
    "SONiX AK870 PRO",
    "Keychron",
    "AONE",
    "GANSS",
    "Hailuck",
    "Jamesdonkey",
    "A3R",
    "hfd.cn",
    "WKB603",
    "TH87",
    "HFD Epomaker TH87",
    "2.4G Wireless Receiver",
    "Thock TKL Wireless",
    "USB Dongle",
];

/// `apple_devices`.
fn flags_of(id: Id) -> Option<u8> {
    let product = id.product;
    let magic = MAGIC_2015.contains(&product) || MAGIC_2021.contains(&product);
    match (id.bus, id.vendor) {
        (BUS_USB, 0x05ac) | (BUS_BLUETOOTH, 0x05ac | 0x004c) if magic => {
            return Some(HAS_FN | ISO_TILDE);
        }
        (BUS_USB, 0x05ac) => {}
        (BUS_BLUETOOTH, 0x05ac) => {
            let iso = if matches!(product, 0x022d | 0x023a | 0x0256) {
                ISO_TILDE
            } else {
                0
            };
            return if WIRELESS_2009.contains(&product) {
                Some(HAS_FN | NUMLOCK | iso)
            } else {
                WIRELESS.contains(&product).then_some(HAS_FN | iso)
            };
        }
        _ => return None,
    }
    let laptop = |offset: u16| {
        product
            .checked_sub(offset)
            .is_some_and(|ansi| WELLSPRING.contains(&ansi))
    };
    let known = [
        (product == MIGHTY_MOUSE_ID, MIGHTY_MOUSE),
        (FOUNTAIN.contains(&product), HAS_FN | NUMLOCK),
        (
            FOUNTAIN_ISO.contains(&product),
            HAS_FN | NUMLOCK | ISO_TILDE,
        ),
        (ALUMINIUM.contains(&product), HAS_FN),
        (laptop(0) || laptop(2), HAS_FN),
        (laptop(1), HAS_FN | ISO_TILDE),
        (T2.contains(&product), HAS_FN | ISO_TILDE),
        (
            T2_NO_ESC.contains(&product) || T2_ESC.contains(&product),
            HAS_FN | ISO_TILDE | DISABLE_FKEYS,
        ),
    ];
    known
        .iter()
        .find(|(matches, _)| *matches)
        .map(|&(_, flags)| flags)
}

/// When a key is the second one it has (`APPLE_FLAG_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum When {
    /// With Fn.
    Fn,
    /// A function key: as `fnmode` says.
    FunctionKey,
    /// A number key below a touch bar: with Fn.
    TouchBar,
}

type Pair = (u16, u16);

/// "Fn + key" on every keyboard, and on all but the oldest.
const EDITING: &[Pair] = &[
    (KEY_BACKSPACE, KEY_DELETE),
    (KEY_UP, KEY_PAGEUP),
    (KEY_DOWN, KEY_PAGEDOWN),
    (KEY_LEFT, KEY_HOME),
    (KEY_RIGHT, KEY_END),
];
const INSERT: &[Pair] = &[(KEY_ENTER, KEY_INSERT)];

/// `powerbook_fn_keys`.
const POWERBOOK: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, KEY_MUTE),
    (KEY_F4, KEY_VOLUMEDOWN),
    (KEY_F5, KEY_VOLUMEUP),
    (KEY_F6, KEY_NUMLOCK),
    (KEY_F7, SWITCHVIDEOMODE),
    (KEY_F8, KBDILLUMTOGGLE),
    (KEY_F9, KBDILLUMDOWN),
    (KEY_F10, KBDILLUMUP),
];

/// `apple_fn_keys`.
const LAPTOP: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, SCALE),
    (KEY_F4, DASHBOARD),
    (KEY_F5, KBDILLUMDOWN),
    (KEY_F6, KBDILLUMUP),
    (KEY_F7, KEY_PREVIOUSSONG),
    (KEY_F8, KEY_PLAYPAUSE),
    (KEY_F9, KEY_NEXTSONG),
    (KEY_F10, KEY_MUTE),
    (KEY_F11, KEY_VOLUMEDOWN),
    (KEY_F12, KEY_VOLUMEUP),
];

/// `macbookair_fn_keys`.
const MACBOOK_AIR: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, SCALE),
    (KEY_F4, DASHBOARD),
    (KEY_F6, KEY_PREVIOUSSONG),
    (KEY_F7, KEY_PLAYPAUSE),
    (KEY_F8, KEY_NEXTSONG),
    (KEY_F9, KEY_MUTE),
    (KEY_F10, KEY_VOLUMEDOWN),
    (KEY_F11, KEY_VOLUMEUP),
    (KEY_F12, EJECTCD),
];

/// `magic_keyboard_alu_fn_keys`.
const DESKTOP: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, SCALE),
    (KEY_F4, DASHBOARD),
    (KEY_F6, KEY_NUMLOCK),
    (KEY_F7, KEY_PREVIOUSSONG),
    (KEY_F8, KEY_PLAYPAUSE),
    (KEY_F9, KEY_NEXTSONG),
    (KEY_F10, KEY_MUTE),
    (KEY_F11, KEY_VOLUMEDOWN),
    (KEY_F12, KEY_VOLUMEUP),
];

/// `magic_keyboard_2015_fn_keys`.
const DESKTOP_2015: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, SCALE),
    (KEY_F4, DASHBOARD),
    (KEY_F7, KEY_PREVIOUSSONG),
    (KEY_F8, KEY_PLAYPAUSE),
    (KEY_F9, KEY_NEXTSONG),
    (KEY_F10, KEY_MUTE),
    (KEY_F11, KEY_VOLUMEDOWN),
    (KEY_F12, KEY_VOLUMEUP),
];

/// `magic_keyboard_2021_and_2024_fn_keys`.
const DESKTOP_2021: &[Pair] = &[
    (KEY_F1, KEY_BRIGHTNESSDOWN),
    (KEY_F2, KEY_BRIGHTNESSUP),
    (KEY_F3, SCALE),
    (KEY_F4, KEY_SEARCH),
    (KEY_F5, MICMUTE),
    (KEY_F6, SLEEP),
    (KEY_F7, KEY_PREVIOUSSONG),
    (KEY_F8, KEY_PLAYPAUSE),
    (KEY_F9, KEY_NEXTSONG),
    (KEY_F10, KEY_MUTE),
    (KEY_F11, KEY_VOLUMEDOWN),
    (KEY_F12, KEY_VOLUMEUP),
];

/// `macbookpro_no_esc_fn_keys`; without the first, `..._dedicated_esc_...`.
const TOUCH_BAR: &[Pair] = &[
    (KEY_GRAVE, KEY_ESC),
    (KEY_1, KEY_F1),
    (KEY_2, KEY_F2),
    (KEY_3, KEY_F3),
    (KEY_4, KEY_F4),
    (KEY_5, KEY_F5),
    (KEY_6, KEY_F6),
    (KEY_7, KEY_F7),
    (KEY_8, KEY_F8),
    (KEY_9, KEY_F9),
    (KEY_0, KEY_F10),
    (KEY_MINUS, KEY_F11),
    (KEY_EQUAL, KEY_F12),
];

/// `powerbook_numlock_keys`.
const NUMBER_PAD: &[Pair] = &[
    (KEY_J, KEY_KP1),
    (KEY_K, KEY_KP2),
    (KEY_L, KEY_KP3),
    (KEY_U, KEY_KP4),
    (KEY_I, KEY_KP5),
    (KEY_O, KEY_KP6),
    (KEY_7, KEY_KP7),
    (KEY_8, KEY_KP8),
    (KEY_9, KEY_KP9),
    (KEY_M, KEY_KP0),
    (KEY_DOT, KEY_KPDOT),
    (KEY_SLASH, KEY_KPPLUS),
    (KEY_SEMICOLON, KEY_KPMINUS),
    (KEY_P, KEY_KPASTERISK),
    (KEY_MINUS, KEY_KPEQUAL),
    (KEY_0, KEY_KPSLASH),
    (KEY_F6, KEY_NUMLOCK),
    (KEY_KPENTER, KEY_KPENTER),
    (KEY_BACKSPACE, KEY_BACKSPACE),
];

const ISO_KEYS: &[Pair] = &[(KEY_GRAVE, KEY_102ND), (KEY_102ND, KEY_GRAVE)];
const OPTION_COMMAND: &[Pair] = &[
    (KEY_LEFTALT, KEY_LEFTMETA),
    (KEY_LEFTMETA, KEY_LEFTALT),
    (KEY_RIGHTALT, KEY_RIGHTMETA),
    (KEY_RIGHTMETA, KEY_RIGHTALT),
];
const CONTROL_COMMAND: &[Pair] = &[
    (KEY_LEFTCTRL, KEY_LEFTMETA),
    (KEY_LEFTMETA, KEY_LEFTCTRL),
    (KEY_RIGHTCTRL, KEY_RIGHTMETA),
    (KEY_RIGHTMETA, KEY_RIGHTCTRL),
];
const FN_LEFT_CONTROL: &[Pair] = &[(FN, KEY_LEFTCTRL), (KEY_LEFTCTRL, FN)];

/// `apple_find_translation`.
fn find(table: &[Pair], code: u16) -> Option<u16> {
    table
        .iter()
        .find(|(from, _)| *from == code)
        .map(|&(_, to)| to)
}

/// The keys above the letters of keyboard `product`.
fn top_row(product: u16) -> (&'static [Pair], When) {
    let row = match product {
        0x022c..=0x022e | 0x0239..=0x023b | 0x0255..=0x0257 => DESKTOP,
        p if MAGIC_2015.contains(&p) => DESKTOP_2015,
        p if MAGIC_2021.contains(&p) => DESKTOP_2021,
        0x023f..=0x0244 => MACBOOK_AIR,
        p if T2_NO_ESC.contains(&p) => return (TOUCH_BAR, When::TouchBar),
        p if T2_ESC.contains(&p) => return (&TOUCH_BAR[1..], When::TouchBar),
        0x021d..=0x02ff => LAPTOP,
        _ => POWERBOOK,
    };
    (row, When::FunctionKey)
}

/// What `code` is as a second key, and when.
fn second(product: u16, code: u16) -> Option<(u16, When)> {
    let (row, when) = top_row(product);
    find(row, code)
        .map(|to| (to, when))
        .or_else(|| find(EDITING, code).map(|to| (to, When::Fn)))
        .or_else(|| {
            // The oldest have no Insert.
            find(INSERT, code)
                .filter(|_| product >= 0x021d)
                .map(|to| (to, When::Fn))
        })
}

// ── Parameters ────────────────────────────────────────────────────────

/// "Mode of fn key on Apple keyboards": 0 disabled, 1 media keys first, 2
/// function keys first, 3 as fits the keyboard, 4 no function keys.
static FNMODE: AtomicI32 = AtomicI32::new(3);
/// "Swap the backtick/tilde and greater-than/less-than keys": 0 no, 1 yes,
/// -1 as the keyboard says.
static ISO_LAYOUT: AtomicI32 = AtomicI32::new(-1);
/// "Swap the Option ("Alt") and Command ("Flag") keys": 2 for the left ones.
static SWAP_OPT_CMD: AtomicI32 = AtomicI32::new(0);
/// "Swap the Control ("Ctrl") and Command ("Flag") keys".
static SWAP_CTRL_CMD: AtomicI32 = AtomicI32::new(0);
/// "Swap the Fn and left Control keys".
static SWAP_FN_LEFTCTRL: AtomicI32 = AtomicI32::new(0);

/// `/sys/module/hid_apple/parameters/`.
pub(super) fn register_module_params() {
    let params: [(&'static str, &'static AtomicI32); 5] = [
        ("fnmode", &FNMODE),
        ("iso_layout", &ISO_LAYOUT),
        ("swap_opt_cmd", &SWAP_OPT_CMD),
        ("swap_ctrl_cmd", &SWAP_CTRL_CMD),
        ("swap_fn_leftctrl", &SWAP_FN_LEFTCTRL),
    ];
    for (name, value) in params {
        add_builtin_param_rw(
            "hid_apple",
            name,
            0o644,
            move || format!("{}\n", value.load(Ordering::Relaxed)),
            move |buf| {
                value.store(param_set_int(buf)?, Ordering::Relaxed);
                Ok(())
            },
        );
    }
}

// ── The driver ────────────────────────────────────────────────────────

/// `struct apple_sc`.
pub(super) struct Apple {
    product: u16,
    flags: u8,
    /// `HID_COUNTRY_INTERNATIONAL_ISO`.
    iso: bool,
    /// "Fn key not found (Apple Wireless Keyboard clone?), disabling Fn key
    /// handling"
    fn_found: AtomicBool,
    fn_on: bool,
    /// Keys that went down as keys of the number pad.
    number_pad: Vec<u16>,
}

pub(super) fn of(id: Id, info: &HidInfo) -> Option<Apple> {
    let mut flags = flags_of(id)?;
    // "Not a genuine one": its Fn does not do this.
    if id.product == 0x022c && info.name == "Bluetooth Keyboard" {
        flags &= !HAS_FN;
    }
    if NOT_APPLES.iter().any(|name| info.name.starts_with(name)) {
        flags |= NOT_APPLE;
    }
    Some(Apple {
        product: id.product,
        flags,
        iso: info.country == 13,
        fn_found: AtomicBool::new(false),
        fn_on: false,
        number_pad: Vec::new(),
    })
}

impl Apple {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn fn_mode(&self) -> i32 {
        match FNMODE.load(Ordering::Relaxed) {
            3 if self.has(DISABLE_FKEYS) => 4,
            3 if self.has(NOT_APPLE) => 2,
            3 => 1,
            mode => mode,
        }
    }

    /// `hidinput_apple_event`: the code for a key whose own is `code`.
    fn translate(&mut self, frame: &Frame<'_>, mut code: u16, pressed: bool) -> u16 {
        let on = |param: &AtomicI32| param.load(Ordering::Relaxed) > 0;
        if on(&SWAP_FN_LEFTCTRL) {
            code = find(FN_LEFT_CONTROL, code).unwrap_or(code);
        }
        let iso_layout = ISO_LAYOUT.load(Ordering::Relaxed);
        if iso_layout > 0 || (iso_layout < 0 && self.has(ISO_TILDE) && self.iso) {
            code = find(ISO_KEYS, code).unwrap_or(code);
        }
        if on(&SWAP_OPT_CMD) {
            let sides = if SWAP_OPT_CMD.load(Ordering::Relaxed) == 2 {
                &OPTION_COMMAND[..2]
            } else {
                OPTION_COMMAND
            };
            code = find(sides, code).unwrap_or(code);
        }
        if on(&SWAP_CTRL_CMD) {
            code = find(CONTROL_COMMAND, code).unwrap_or(code);
        }
        if code == FN {
            self.fn_on = pressed;
        }
        let mode = self.fn_mode();
        if mode == 0 {
            return code;
        }
        if let Some((to, when)) = second(self.product, code) {
            // A key is released as what it was pressed as.
            let down = |code| frame.node.is_key_down(code);
            let translated = !down(code)
                && (down(to)
                    || match (when, mode) {
                        (When::FunctionKey, 1) => !self.fn_on,
                        (When::FunctionKey, 2) => self.fn_on,
                        (When::FunctionKey, _) => false,
                        (When::TouchBar, 4) => false,
                        (When::TouchBar | When::Fn, _) => self.fn_on,
                    });
            if translated {
                code = to;
            }
        }
        if self.has(NUMLOCK) {
            let held = self.number_pad.contains(&code);
            let lit = frame.node.led_state() & (1 << led::LED_NUML) != 0;
            if let Some(to) = find(NUMBER_PAD, code).filter(|_| held || lit) {
                if pressed && !held {
                    self.number_pad.push(code);
                } else if !pressed {
                    self.number_pad.retain(|&key| key != code);
                }
                code = to;
            }
        }
        code
    }

    /// `apple_setup_input`: every key that this driver can make.
    fn declare(&self, draft: &mut Draft) {
        draft.repeats = true;
        let (row, _) = top_row(self.product);
        let tables = [
            row,
            EDITING,
            INSERT,
            NUMBER_PAD,
            ISO_KEYS,
            OPTION_COMMAND,
            CONTROL_COMMAND,
            FN_LEFT_CONTROL,
        ];
        for &(_, to) in tables.into_iter().flatten() {
            draft.caps.add_key(to);
        }
        draft.caps.add_key(KEY_NUMLOCK);
    }
}

impl Special for Apple {
    fn map(&self, draft: &mut Draft, field: &Field, hid: u32, _index: usize) -> Option<Target> {
        // "The fn key on Apple USB keyboards"
        if matches!(hid, 0x00ff_0003 | 0xff00_0003 | 0xff01_0003) {
            self.declare(draft);
            self.fn_found.store(true, Ordering::Relaxed);
            return Some(draft.key(hid, FN));
        }
        if !self.has(MIGHTY_MOUSE) {
            return None;
        }
        if hid == full(GENERIC_DESKTOP, 0x32) {
            draft.caps.add_rel(rel::REL_HWHEEL);
            return Some(Target::Rel(rel::REL_HWHEEL));
        }
        if (hid >> 16) as u16 != BUTTON {
            return None;
        }
        // The squeeze and the ball are the other way round.
        match button_code(field, hid as u16)? {
            BTN_1 => Some(draft.key(hid, BTN_1 + 1)),
            code if code == BTN_1 + 1 => Some(draft.key(hid, BTN_1)),
            _ => None,
        }
    }

    fn event(&mut self, frame: &mut Frame<'_>, layout: &Field, usage: &Usage, value: i32) -> bool {
        match usage.target {
            Target::Rel(rel::REL_HWHEEL) if self.has(MIGHTY_MOUSE) => {
                frame.emit(EventType::Rel, rel::REL_HWHEEL, value.saturating_neg());
                true
            }
            Target::Key(default) if self.has(HAS_FN) && self.fn_found.load(Ordering::Relaxed) => {
                let own = frame.node.keycode_for(usage.hid, default);
                if own == KEY_RESERVED {
                    return false;
                }
                let code = self.translate(frame, own, value != 0);
                if code == own {
                    return false;
                }
                frame.press(layout, (usage.hid, default), code, value != 0);
                true
            }
            _ => false,
        }
    }
}
