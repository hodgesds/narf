// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-device event queue with ring-buffer semantics — the NARF analogue of
//! Linux's evdev character-device layer.
//!
//! # Architecture
//!
//! ```text
//! Driver IRQ handler
//!        │  calls dispatch(DeviceId, EvdevEvent)
//!        ▼
//!   Router (global)
//!        │  fan-out to every Reader attached to that DeviceId, and to the
//!        │  device's `joydev` and `mousedev` side
//!        ▼
//!   one bounded ring per Reader (Linux `struct evdev_client`)
//!        │  Reader::poll_event() / wait_event_async()
//!        ▼
//!   Session manager / test harness
//! ```
//!
//! Linux refs:
//!   * `drivers/input/evdev.c` — per-client ring + SYN_DROPPED on overflow.
//!   * `include/uapi/linux/input.h` — `struct input_event` layout.
//!   * `include/uapi/linux/input-event-codes.h` — EV_* / SYN_* constants.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_lib::readiness::Readiness;
use narf_lib::shared_alloc::{shared_clone, SharedAllocScope};
use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_map::TcbChunks;
use narf_time::timer::{jiffies, msecs_to_jiffies, timer_reduce, TimerList, TimerRef};

use crate::ff::FfDevice;
use crate::joydev::Joydev;
use crate::mousedev::{self, Mousedev};

// ── Wire-format event type ────────────────────────────────────────────────────

/// Linux evdev event type codes.
/// Ref: `include/uapi/linux/input-event-codes.h` lines 39-58.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum EventType {
    /// Synchronisation marker (`EV_SYN = 0x00`).
    Syn = 0x00,
    /// Key / button state change (`EV_KEY = 0x01`).
    Key = 0x01,
    /// Relative axis change (`EV_REL = 0x02`).
    Rel = 0x02,
    /// Absolute axis value (`EV_ABS = 0x03`).
    Abs = 0x03,
    /// Miscellaneous event (`EV_MSC = 0x04`).
    Msc = 0x04,
    /// Switch state change (`EV_SW = 0x05`): lid, tablet mode, dock.
    Sw = 0x05,
    /// LED state change (`EV_LED = 0x11`).
    Led = 0x11,
    /// Sound state change (`EV_SND = 0x12`).
    Snd = 0x12,
    /// Autorepeat settings (`EV_REP = 0x14`).
    Rep = 0x14,
    /// Force feedback upload (`EV_FF = 0x15`).
    Ff = 0x15,
}

impl EventType {
    /// Decode a raw u16 event type (from wire or uinput injection).
    /// Returns `None` for unrecognised codes rather than panicking.
    pub const fn from_raw(v: u16) -> Option<Self> {
        Some(match v {
            0x00 => EventType::Syn,
            0x01 => EventType::Key,
            0x02 => EventType::Rel,
            0x03 => EventType::Abs,
            0x04 => EventType::Msc,
            0x05 => EventType::Sw,
            0x11 => EventType::Led,
            0x12 => EventType::Snd,
            0x14 => EventType::Rep,
            0x15 => EventType::Ff,
            _ => return None,
        })
    }
}

/// `EV_LED` codes. The bitmap the input core keeps per device
/// (`dev->led` in Linux) is indexed by these codes, and `EVIOCGLED`
/// returns it in this order: bit `LED_NUML` first.
/// Ref: `include/uapi/linux/input-event-codes.h` (`LED_*` block).
pub mod led {
    pub const LED_NUML: u16 = 0x00;
    pub const LED_CAPSL: u16 = 0x01;
    pub const LED_SCROLLL: u16 = 0x02;
    pub const LED_COMPOSE: u16 = 0x03;
    pub const LED_KANA: u16 = 0x04;
    pub const LED_SLEEP: u16 = 0x05;
    pub const LED_SUSPEND: u16 = 0x06;
    pub const LED_MUTE: u16 = 0x07;
    pub const LED_MISC: u16 = 0x08;
    pub const LED_MAIL: u16 = 0x09;
    pub const LED_CHARGING: u16 = 0x0a;
    /// Highest valid `EV_LED` code (`LED_MAX`).
    pub const LED_MAX: u16 = 0x0f;
}

/// `EV_REP` codes (Linux `REP_*`): autorepeat delay/period in ms.
/// Ref: `include/uapi/linux/input-event-codes.h`.
pub mod rep {
    pub const REP_DELAY: u16 = 0x00;
    pub const REP_PERIOD: u16 = 0x01;
    pub const REP_MAX: u16 = 0x01;
    /// Linux input-core defaults (`input_allocate_device`):
    /// 250 ms before the first repeat, then every 33 ms.
    pub const REP_DEFAULT_DELAY_MS: u32 = 250;
    pub const REP_DEFAULT_PERIOD_MS: u32 = 33;
}

/// `EV_MSC` codes (Linux `MSC_*`).
/// Ref: `include/uapi/linux/input-event-codes.h`.
pub mod msc {
    pub const MSC_SERIAL: u16 = 0x00;
    pub const MSC_PULSELED: u16 = 0x01;
    pub const MSC_GESTURE: u16 = 0x02;
    pub const MSC_RAW: u16 = 0x03;
    /// Raw scancode accompanying an `EV_KEY` (Linux keyboards
    /// report it in the same frame, before the key event).
    pub const MSC_SCAN: u16 = 0x04;
    pub const MSC_TIMESTAMP: u16 = 0x05;
    pub const MSC_MAX: u16 = 0x07;
}

/// `EV_SYN` sub-codes.
/// Ref: `include/uapi/linux/input-event-codes.h` lines 58-61.
pub mod syn {
    /// Normal end-of-report marker (`SYN_REPORT = 0`).
    pub const SYN_REPORT: u16 = 0;
    /// `SYN_CONFIG = 1`.
    pub const SYN_CONFIG: u16 = 1;
    /// End of one contact, in the protocol without slots (`SYN_MT_REPORT`).
    pub const SYN_MT_REPORT: u16 = 2;
    /// Ring overflow — oldest events were lost (`SYN_DROPPED = 3`).
    pub const SYN_DROPPED: u16 = 3;
}

/// `EV_REL` axis codes.
/// Ref: `include/uapi/linux/input-event-codes.h`.
pub mod rel {
    pub const REL_X: u16 = 0x00;
    pub const REL_Y: u16 = 0x01;
    pub const REL_Z: u16 = 0x02;
    pub const REL_RX: u16 = 0x03;
    pub const REL_RY: u16 = 0x04;
    pub const REL_RZ: u16 = 0x05;
    pub const REL_HWHEEL: u16 = 0x06;
    pub const REL_DIAL: u16 = 0x07;
    pub const REL_WHEEL: u16 = 0x08;
    pub const REL_MISC: u16 = 0x09;
    /// [`REL_WHEEL`] and [`REL_HWHEEL`] in 120ths of a detent.
    pub const REL_WHEEL_HI_RES: u16 = 0x0b;
    pub const REL_HWHEEL_HI_RES: u16 = 0x0c;
}

/// `EV_KEY` button codes for mouse buttons.
/// Ref: `include/uapi/linux/input-event-codes.h`.
pub mod key {
    pub const BTN_TOUCH: u16 = 0x14a;
    pub const BTN_TOOL_PEN: u16 = 0x140;
    pub const BTN_TOOL_RUBBER: u16 = 0x141;
    pub const BTN_TOOL_FINGER: u16 = 0x145;
    pub const BTN_STYLUS: u16 = 0x14b;
    pub const BTN_STYLUS2: u16 = 0x14c;
    // Direction buttons (0x100..) — Linux `BTN_0..BTN_3`,
    // reported by ALPS v1/v2 `ALPS_FOUR_BUTTONS` pads, and
    // extended buttons (`BTN_0`..`BTN_7`, 0x100..0x107): the
    // Synaptics PS/2 multi-button pads report up to 8 of them
    // (Linux `synaptics_report_ext_buttons`: `BTN_0 + i`).
    pub const BTN_0: u16 = 0x100;
    pub const BTN_1: u16 = 0x101;
    pub const BTN_2: u16 = 0x102;
    pub const BTN_3: u16 = 0x103;
    pub const BTN_4: u16 = 0x104;
    pub const BTN_5: u16 = 0x105;
    pub const BTN_6: u16 = 0x106;
    pub const BTN_7: u16 = 0x107;
    pub const BTN_LEFT: u16 = 0x110;
    pub const BTN_RIGHT: u16 = 0x111;
    pub const BTN_MIDDLE: u16 = 0x112;
    pub const BTN_SIDE: u16 = 0x113;
    pub const BTN_EXTRA: u16 = 0x114;
    pub const BTN_FORWARD: u16 = 0x115;
    pub const BTN_BACK: u16 = 0x116;
    pub const BTN_TASK: u16 = 0x117;

    // ── Full keyboard `KEY_*` set ─────────────────────────────────
    //
    // Values are the exact Linux `include/uapi/linux/input-event-codes.h`
    // constants — the same numbers the i8042 driver emits (scancode-set-1
    // make codes 1..=83 coincide with these for the ASCII cluster). The
    // i2c-HID keyboard driver maps HID Usage-page-0x07 usages onto these
    // codes so a laptop's internal keyboard produces the identical evdev
    // stream a PS/2 keyboard would.
    //
    // Only the codes the HID→KEY_* table references are declared, plus a
    // handful of neighbours for completeness; extend as new usages get
    // mapped. Kept minimal + localized per the coordinate-free constraint
    // with the parallel USB-HID-keyboard work (a merge may union these).

    pub const KEY_RESERVED: u16 = 0;
    /// What Linux reports for a HID key it has no keycode for.
    pub const KEY_UNKNOWN: u16 = 240;
    /// Highest valid `EV_KEY` code (`KEY_MAX`).
    pub const KEY_MAX: u16 = 0x2ff;
    pub const KEY_ESC: u16 = 1;
    pub const KEY_1: u16 = 2;
    pub const KEY_2: u16 = 3;
    pub const KEY_3: u16 = 4;
    pub const KEY_4: u16 = 5;
    pub const KEY_5: u16 = 6;
    pub const KEY_6: u16 = 7;
    pub const KEY_7: u16 = 8;
    pub const KEY_8: u16 = 9;
    pub const KEY_9: u16 = 10;
    pub const KEY_0: u16 = 11;
    pub const KEY_MINUS: u16 = 12;
    pub const KEY_EQUAL: u16 = 13;
    pub const KEY_BACKSPACE: u16 = 14;
    pub const KEY_TAB: u16 = 15;
    pub const KEY_Q: u16 = 16;
    pub const KEY_W: u16 = 17;
    pub const KEY_E: u16 = 18;
    pub const KEY_R: u16 = 19;
    pub const KEY_T: u16 = 20;
    pub const KEY_Y: u16 = 21;
    pub const KEY_U: u16 = 22;
    pub const KEY_I: u16 = 23;
    pub const KEY_O: u16 = 24;
    pub const KEY_P: u16 = 25;
    pub const KEY_LEFTBRACE: u16 = 26;
    pub const KEY_RIGHTBRACE: u16 = 27;
    pub const KEY_ENTER: u16 = 28;
    pub const KEY_LEFTCTRL: u16 = 29;
    /// KEY_A = 30 (matches Linux `include/uapi/linux/input-event-codes.h`).
    pub const KEY_A: u16 = 30;
    pub const KEY_S: u16 = 31;
    pub const KEY_D: u16 = 32;
    pub const KEY_F: u16 = 33;
    pub const KEY_G: u16 = 34;
    pub const KEY_H: u16 = 35;
    pub const KEY_J: u16 = 36;
    pub const KEY_K: u16 = 37;
    pub const KEY_L: u16 = 38;
    pub const KEY_SEMICOLON: u16 = 39;
    pub const KEY_APOSTROPHE: u16 = 40;
    pub const KEY_GRAVE: u16 = 41;
    pub const KEY_LEFTSHIFT: u16 = 42;
    pub const KEY_BACKSLASH: u16 = 43;
    pub const KEY_Z: u16 = 44;
    pub const KEY_X: u16 = 45;
    pub const KEY_C: u16 = 46;
    pub const KEY_V: u16 = 47;
    pub const KEY_B: u16 = 48;
    pub const KEY_N: u16 = 49;
    pub const KEY_M: u16 = 50;
    pub const KEY_COMMA: u16 = 51;
    pub const KEY_DOT: u16 = 52;
    pub const KEY_SLASH: u16 = 53;
    pub const KEY_RIGHTSHIFT: u16 = 54;
    pub const KEY_KPASTERISK: u16 = 55;
    pub const KEY_LEFTALT: u16 = 56;
    pub const KEY_SPACE: u16 = 57;
    pub const KEY_CAPSLOCK: u16 = 58;
    pub const KEY_F1: u16 = 59;
    pub const KEY_F2: u16 = 60;
    pub const KEY_F3: u16 = 61;
    pub const KEY_F4: u16 = 62;
    pub const KEY_F5: u16 = 63;
    pub const KEY_F6: u16 = 64;
    pub const KEY_F7: u16 = 65;
    pub const KEY_F8: u16 = 66;
    pub const KEY_F9: u16 = 67;
    pub const KEY_F10: u16 = 68;
    pub const KEY_NUMLOCK: u16 = 69;
    pub const KEY_SCROLLLOCK: u16 = 70;
    pub const KEY_KP7: u16 = 71;
    pub const KEY_KP8: u16 = 72;
    pub const KEY_KP9: u16 = 73;
    pub const KEY_KPMINUS: u16 = 74;
    pub const KEY_KP4: u16 = 75;
    pub const KEY_KP5: u16 = 76;
    pub const KEY_KP6: u16 = 77;
    pub const KEY_KPPLUS: u16 = 78;
    pub const KEY_KP1: u16 = 79;
    pub const KEY_KP2: u16 = 80;
    pub const KEY_KP3: u16 = 81;
    pub const KEY_KP0: u16 = 82;
    pub const KEY_KPDOT: u16 = 83;
    pub const KEY_102ND: u16 = 86;
    pub const KEY_F11: u16 = 87;
    pub const KEY_F12: u16 = 88;
    pub const KEY_KPENTER: u16 = 96;
    pub const KEY_RIGHTCTRL: u16 = 97;
    pub const KEY_KPSLASH: u16 = 98;
    pub const KEY_SYSRQ: u16 = 99;
    pub const KEY_RIGHTALT: u16 = 100;
    pub const KEY_HOME: u16 = 102;
    pub const KEY_UP: u16 = 103;
    pub const KEY_PAGEUP: u16 = 104;
    pub const KEY_LEFT: u16 = 105;
    pub const KEY_RIGHT: u16 = 106;
    pub const KEY_END: u16 = 107;
    pub const KEY_DOWN: u16 = 108;
    pub const KEY_PAGEDOWN: u16 = 109;
    pub const KEY_INSERT: u16 = 110;
    pub const KEY_DELETE: u16 = 111;
    pub const KEY_MUTE: u16 = 113;
    pub const KEY_VOLUMEDOWN: u16 = 114;
    pub const KEY_VOLUMEUP: u16 = 115;
    pub const KEY_POWER: u16 = 116;
    pub const KEY_WAKEUP: u16 = 143;
    pub const KEY_KPEQUAL: u16 = 117;
    pub const KEY_PAUSE: u16 = 119;
    pub const KEY_KPCOMMA: u16 = 121;
    pub const KEY_LEFTMETA: u16 = 125;
    pub const KEY_RIGHTMETA: u16 = 126;
    pub const KEY_COMPOSE: u16 = 127;
    pub const KEY_STOP: u16 = 128;
    pub const KEY_MENU: u16 = 139;
    pub const KEY_NEXTSONG: u16 = 163;
    pub const KEY_PLAYPAUSE: u16 = 164;
    pub const KEY_PREVIOUSSONG: u16 = 165;
    pub const KEY_STOPCD: u16 = 166;
    pub const KEY_BRIGHTNESSDOWN: u16 = 224;
    pub const KEY_BRIGHTNESSUP: u16 = 225;
    pub const KEY_CAMERA: u16 = 212;
    pub const KEY_SEARCH: u16 = 217;
}

/// Single evdev wire-format event.
///
/// Layout matches Linux `struct input_event` semantics on a 64-bit kernel
/// (`time` as two u64 = sec/usec, then type/code/value packed identically).
/// The `time` field here is a TSC-based `KernelInstant` so NARF doesn't
/// need a wall-clock reference at the driver level.
///
/// Ref: `include/uapi/linux/input.h` `struct input_event`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EvdevEvent {
    /// Timestamp in **nanoseconds**: kernel-monotonic
    /// (`narf_time::monotonic_ns`) as a driver dispatches it, on the
    /// client's own clock ([`EventClock`]) once queued for one. Maps to
    /// `time` in Linux
    /// `struct input_event`. The unit is load-bearing: libinput derives
    /// pointer velocity from inter-event time deltas — see
    /// `pack_linux_event` in `filesystem/src/devfs_input.rs`.
    pub time: u64,
    /// Event type — one of the `EventType` discriminants.
    pub type_: EventType,
    /// Per-type code (key scancode, axis id, …).
    pub code: u16,
    /// Signed value. Key: 0=release, 1=press, 2=repeat.
    /// Rel: signed delta. Abs: absolute position. Syn: 0.
    pub value: i32,
}

impl EvdevEvent {
    /// Is this the end of a frame?
    fn is_report(&self) -> bool {
        self.type_ == EventType::Syn && self.code == syn::SYN_REPORT
    }

    /// Construct an `EV_SYN SYN_REPORT` end-of-frame marker.
    pub fn syn_report(now: u64) -> Self {
        Self {
            time: now,
            type_: EventType::Syn,
            code: syn::SYN_REPORT,
            value: 0,
        }
    }

    /// Construct an `EV_SYN SYN_DROPPED` overflow marker.
    pub fn syn_dropped(now: u64) -> Self {
        Self {
            time: now,
            type_: EventType::Syn,
            code: syn::SYN_DROPPED,
            value: 0,
        }
    }
}

// Verify the in-memory size is what the ABI expects.
// 8 (time) + 2 (type) + 2 (code) + 4 (value) = 16 bytes.
const _SIZE_CHECK: [u8; 16] = [0u8; core::mem::size_of::<EvdevEvent>()];

// ── Capability bitmap ─────────────────────────────────────────────────────────

/// Maximum evdev code value we track in the capability bitmap.
/// Linux uses 0x1FF (KEY_MAX = 767) but we cover the common range.
/// Matches `KEY_MAX` for keys; independent per type.
const CAP_BITS: usize = 768;

/// Fixed-size bit array covering codes 0..CAP_BITS.
#[derive(Clone, Debug, Default)]
pub struct CapBitmap {
    pub words: [u64; CAP_BITS.div_ceil(64)],
}

impl CapBitmap {
    pub const fn new() -> Self {
        Self {
            words: [0u64; CAP_BITS.div_ceil(64)],
        }
    }

    /// Every bit set.
    pub const fn full() -> Self {
        Self {
            words: [u64::MAX; CAP_BITS.div_ceil(64)],
        }
    }

    pub fn set(&mut self, code: u16) {
        let c = code as usize;
        if c < CAP_BITS {
            self.words[c / 64] |= 1u64 << (c % 64);
        }
    }

    pub fn clear(&mut self, code: u16) {
        let c = code as usize;
        if c < CAP_BITS {
            self.words[c / 64] &= !(1u64 << (c % 64));
        }
    }

    pub fn get(&self, code: u16) -> bool {
        let c = code as usize;
        if c < CAP_BITS {
            self.words[c / 64] & (1u64 << (c % 64)) != 0
        } else {
            false
        }
    }

    /// View the bitmap as a little-endian byte slice, suitable for
    /// copying into an `EVIOCGBIT` user buffer.  Linux returns the
    /// bitmap in this exact layout (`unsigned long` array, LE on x86).
    /// Ref: `evdev.c::bits_to_user` / `evdev.c::handle_eviocgbit`.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `[u64; N]` is `repr(Rust)` but a plain POD array with
        // no padding; reinterpreting it as a byte slice of the same total
        // length is sound for read-only access on a little-endian target.
        unsafe {
            core::slice::from_raw_parts(
                self.words.as_ptr() as *const u8,
                core::mem::size_of_val(&self.words),
            )
        }
    }
}

/// One row of a device's scancode table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeymapEntry {
    /// What the hardware sends: an atkbd compat scancode, or a HID usage
    /// (`page << 16 | id`). The value `MSC_SCAN` reports.
    pub scancode: u32,
    /// The `KEY_*` / `BTN_*` it produces; `KEY_RESERVED` when unmapped.
    pub keycode: u16,
}

/// A device's scancode table, in `EVIOCGKEYCODE_V2` index order.
///
/// Linux has two shapes of this: the dense array of
/// `input_default_getkeycode` / atkbd, where the index is the scancode, and
/// hid-input's list of key usages, looked up by usage
/// (`hidinput_locate_usage`). Both are a list of rows here; a dense table is
/// one whose row `i` has scancode `i`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keymap {
    entries: Vec<KeymapEntry>,
}

impl Keymap {
    /// More rows than any keyboard has, and few enough to search: a HID
    /// report descriptor, which the device writes, decides how many it asks
    /// for.
    pub const MAX_ROWS: usize = 4096;

    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// A dense table: `table[scancode]` is the keycode.
    pub fn dense(table: &[u16]) -> Self {
        Self {
            entries: table
                .iter()
                .enumerate()
                .map(|(scancode, &keycode)| KeymapEntry {
                    scancode: scancode as u32,
                    keycode,
                })
                .collect(),
        }
    }

    /// Append one row. A scancode already present keeps its first row, the
    /// one a lookup finds. `keycode` past `KEY_MAX` is stored unmapped.
    /// Rows past [`Keymap::MAX_ROWS`] are left out.
    pub fn push(&mut self, scancode: u32, keycode: u16) {
        if self.entries.len() >= Self::MAX_ROWS || self.position(scancode).is_some() {
            return;
        }
        self.entries.push(KeymapEntry {
            scancode,
            keycode: if keycode > key::KEY_MAX {
                key::KEY_RESERVED
            } else {
                keycode
            },
        });
    }

    pub fn entries(&self) -> &[KeymapEntry] {
        &self.entries
    }

    fn position(&self, scancode: u32) -> Option<usize> {
        // A dense table answers at once; this runs per keystroke.
        if self
            .entries
            .get(scancode as usize)
            .is_some_and(|e| e.scancode == scancode)
        {
            return Some(scancode as usize);
        }
        self.entries.iter().position(|e| e.scancode == scancode)
    }

    fn locate(&self, selector: KeymapSelector) -> Option<usize> {
        match selector {
            KeymapSelector::Index(index) => {
                (usize::from(index) < self.entries.len()).then_some(usize::from(index))
            }
            KeymapSelector::Scancode(scancode) => self.position(scancode),
        }
    }
}

/// How `struct input_keymap_entry` names a row: by table index
/// (`INPUT_KEYMAP_BY_INDEX`) or by scancode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeymapSelector {
    Index(u16),
    Scancode(u32),
}

/// Clock an evdev client's timestamps are on (`EVIOCSCLOCKID`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventClock {
    /// `CLOCK_REALTIME`, what a Linux client gets until it asks otherwise.
    Realtime,
    /// `CLOCK_MONOTONIC`, what drivers stamp events with.
    Monotonic,
    /// `CLOCK_BOOTTIME`.
    Boottime,
}

impl EventClock {
    /// `evdev_set_clk_type`'s argument decode; `None` is its `-EINVAL`.
    pub const fn from_clockid(clockid: u32) -> Option<Self> {
        Some(match clockid {
            0 => EventClock::Realtime,
            1 => EventClock::Monotonic,
            7 => EventClock::Boottime,
            _ => return None,
        })
    }

    /// Nanoseconds to add to a monotonic stamp. Plain atomic loads, so the
    /// dispatch path may call it from an IRQ.
    fn offset_ns(self) -> i64 {
        match self {
            EventClock::Realtime => narf_time::wall::wall_offset_ns(),
            EventClock::Monotonic => 0,
            EventClock::Boottime => narf_time::boot_offset_ns() as i64,
        }
    }

    fn stamp(self, monotonic_ns: u64) -> u64 {
        monotonic_ns.saturating_add_signed(self.offset_ns())
    }
}

/// Highest event type (`EV_MAX`).
pub const EV_MAX: u16 = 0x1f;

/// Number of codes a client mask covers for one event type
/// (`evdev_get_mask_cnt`, `drivers/input/evdev.c`); 0 for a type masks do
/// not apply to. Type 0 is the mask of event *types*, not of `EV_SYN`
/// codes.
pub const fn mask_code_count(type_: u32) -> usize {
    match type_ {
        0x00 => EV_MAX as usize + 1,
        0x01 => key::KEY_MAX as usize + 1,
        0x02 => 0x10, // REL_CNT
        0x03 => 0x40, // ABS_CNT
        0x04 => 0x08, // MSC_CNT
        0x05 => 0x11, // SW_CNT
        0x11 => 0x10, // LED_CNT
        0x12 => 0x08, // SND_CNT
        0x15 => 0x80, // FF_CNT
        _ => 0,
    }
}

/// Per-type capability bitmaps for a device.
/// Mirrors `input_dev->keybit`, `->relbit`, `->absbit` in Linux
/// `include/linux/input.h`.
/// Linux `input_id::bustype` values used by NARF producers.
/// Ref: `include/uapi/linux/input.h`.
pub mod bus {
    pub const PCI: u16 = 0x01;
    pub const USB: u16 = 0x03;
    pub const BLUETOOTH: u16 = 0x05;
    pub const VIRTUAL: u16 = 0x06;
    pub const I8042: u16 = 0x11;
    pub const I2C: u16 = 0x18;
    pub const SPI: u16 = 0x1C;
    /// `BUS_HOST`: devices on the host platform itself (ACPI buttons).
    pub const HOST: u16 = 0x19;
}

/// Linux `INPUT_PROP_*` device-property codes.
/// Ref: `include/uapi/linux/input.h`.
pub mod prop {
    /// The device is a pointing device (relative or absolute pointer).
    pub const POINTER: u16 = 0x00;
    /// Direct input device (touchscreen / pen digitiser): positions map
    /// directly onto the surface rather than through a pointer cursor.
    pub const DIRECT: u16 = 0x01;
    /// Clickpad-style touchpad with an integrated primary button.
    pub const BUTTONPAD: u16 = 0x02;
    /// Semi-multitouch device (reports a bounding box, not contacts).
    pub const SEMI_MT: u16 = 0x03;
    /// The touchpad has buttons along its top edge.
    pub const TOPBUTTONPAD: u16 = 0x04;
    /// Relative pointing stick, including a ThinkPad TrackPoint.
    pub const POINTING_STICK: u16 = 0x05;
    /// The device is an accelerometer.
    pub const ACCELEROMETER: u16 = 0x06;
    /// Pressurepad: pressure triggers clicks (set in addition to
    /// `BUTTONPAD`, never instead of it).
    pub const PRESSUREPAD: u16 = 0x07;
}

/// Stable hardware identity for one evdev device — the in-kernel form of
/// Linux `struct input_id`. Producers fill this from the transport that
/// discovered the device (HID descriptor IDs over I2C, virtio-input
/// config, the i8042 port, uinput setup) instead of every device
/// collapsing onto one synthetic virtual identity.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

impl InputId {
    pub const fn new(bustype: u16, vendor: u16, product: u16, version: u16) -> Self {
        Self {
            bustype,
            vendor,
            product,
            version,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DeviceCaps {
    /// Human-readable device name (`EVIOCGNAME`, sysfs `name`,
    /// `/proc/bus/input/devices` `N:` line).
    pub name: String,
    /// Physical topology string (`EVIOCGPHYS`, sysfs `phys`): where the
    /// device hangs in the machine, e.g. `i2c-ELAN0001/input0`.
    pub phys: String,
    /// Unique per-instance string (`EVIOCGUNIQ`) when the transport
    /// exposes one; empty when it does not.
    pub uniq: String,
    /// Bus / vendor / product / version identity (`EVIOCGID`).
    pub id: InputId,
    /// `INPUT_PROP_*` property bitmap (`EVIOCGPROP`). libinput and
    /// udev's input classifier key touchpad-vs-touchscreen decisions
    /// off these bits, so they are part of the device contract, not
    /// decoration.
    pub propbit: CapBitmap,
    /// Supported `EV_KEY` codes.
    pub keybit: CapBitmap,
    /// Supported `EV_REL` axis codes.
    pub relbit: CapBitmap,
    /// Supported `EV_ABS` axis codes.
    pub absbit: CapBitmap,
    /// Supported `EV_LED` codes (`ledbit` in Linux `struct input_dev`).
    pub ledbit: CapBitmap,
    /// Supported `EV_SW` codes (`swbit` in Linux `struct input_dev`).
    pub swbit: CapBitmap,
    /// Supported `EV_SND` codes (`sndbit` in Linux `struct input_dev`).
    pub sndbit: CapBitmap,
    /// Supported `EV_REP` codes (`repbit`); keyboards set both
    /// `REP_DELAY` and `REP_PERIOD` via [`DeviceCaps::add_rep`].
    pub repbit: CapBitmap,
    /// The hardware repeats a key that is held, so the input core does not
    /// ([`DeviceCaps::add_hardware_rep`]).
    pub hardware_rep: bool,
    /// Supported `EV_MSC` codes (`mscbit` in Linux
    /// `struct input_dev`); keyboards set `MSC_SCAN` via
    /// [`DeviceCaps::add_msc`].
    pub mscbit: CapBitmap,
    /// Supported force-feedback effects, waveforms and controls (`ffbit`),
    /// the [`crate::ff::code`]s.
    pub ffbit: CapBitmap,
    /// Per-axis absolute-range info (`min`/`max`/…), keyed by ABS code.
    /// Reported to userspace via `EVIOCGABS` — libinput needs a non-zero
    /// range to map an absolute pointer's position onto the output.
    pub abs_info: Vec<(u16, crate::AxisInfo)>,
    /// Bitmask of supported event types (bit = `EventType as u16`).
    pub evbit: u32,
    /// Scancode table handed to the input core at registration (Linux
    /// `dev->keycode` / `keycodemax`). [`DeviceNode`] takes it over, so it
    /// reads back empty from a registered device; use
    /// [`DeviceNode::keymap_entry`].
    pub keymap: Keymap,
}

impl Default for DeviceCaps {
    /// The historical synthetic identity: producers that have not been
    /// plumbed with a transport identity still publish as a virtual
    /// `narf-input` device rather than an anonymous empty name.
    fn default() -> Self {
        Self {
            name: String::from("narf-input"),
            phys: String::new(),
            uniq: String::new(),
            id: InputId::new(bus::VIRTUAL, 0, 0, 0),
            propbit: CapBitmap::new(),
            keybit: CapBitmap::new(),
            relbit: CapBitmap::new(),
            absbit: CapBitmap::new(),
            ledbit: CapBitmap::new(),
            swbit: CapBitmap::new(),
            sndbit: CapBitmap::new(),
            repbit: CapBitmap::new(),
            hardware_rep: false,
            mscbit: CapBitmap::new(),
            ffbit: CapBitmap::new(),
            abs_info: Vec::new(),
            evbit: 0,
            keymap: Keymap::new(),
        }
    }
}

impl DeviceCaps {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare support for `EV_KEY` code `c`.
    pub fn add_key(&mut self, c: u16) {
        self.keybit.set(c);
        self.evbit |= 1 << (EventType::Key as u16);
        // Every evdev device that emits events also reports EV_SYN (the
        // kernel sets it unconditionally). libevdev/libinput reject a
        // device whose EVIOCGBIT(0) bitmap lacks EV_SYN — without this,
        // weston drops every input device after reading its (otherwise
        // correct) caps.
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Attach the producer's scancode table and declare every key it maps,
    /// as Linux keyboard drivers fill `keybit` from `dev->keycode`. This is
    /// what makes `EVIOCGKEYCODE` / `EVIOCSKEYCODE` work on the device.
    pub fn set_keymap(&mut self, keymap: Keymap) {
        for entry in keymap.entries() {
            if entry.keycode != key::KEY_RESERVED {
                self.add_key(entry.keycode);
            }
        }
        self.keymap = keymap;
    }

    /// Declare support for `EV_REL` axis `c`.
    pub fn add_rel(&mut self, c: u16) {
        self.relbit.set(c);
        self.evbit |= 1 << (EventType::Rel as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare support for `EV_ABS` axis `c`.
    pub fn add_abs(&mut self, c: u16) {
        self.absbit.set(c);
        self.evbit |= 1 << (EventType::Abs as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare support for `EV_LED` code `c` (a device-driven
    /// indicator, e.g. a keyboard lock LED).
    pub fn add_led(&mut self, c: u16) {
        self.ledbit.set(c);
        self.evbit |= 1 << (EventType::Led as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare support for `EV_SW` code `c` (lid / tablet / dock).
    pub fn add_sw(&mut self, c: u16) {
        self.swbit.set(c);
        self.evbit |= 1 << (EventType::Sw as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare support for `EV_SND` code `c`.
    pub fn add_snd(&mut self, c: u16) {
        self.sndbit.set(c);
        self.evbit |= 1 << (EventType::Snd as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare autorepeat (`EV_REP`): both `REP_DELAY` and `REP_PERIOD`. The
    /// input core repeats the key that was pressed last while it is held
    /// (`input_enable_softrepeat`). `EVIOCGREP`/`EVIOCSREP` answer `-ENOSYS`
    /// without it, matching `evdev_do_ioctl`.
    pub fn add_rep(&mut self) {
        self.repbit.set(rep::REP_DELAY);
        self.repbit.set(rep::REP_PERIOD);
        self.evbit |= 1 << (EventType::Rep as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// [`Self::add_rep`] for a keyboard that sends a held key again and again by
    /// itself, as one on a PS/2 port does.
    pub fn add_hardware_rep(&mut self) {
        self.add_rep();
        self.hardware_rep = true;
    }

    /// Declare support for `EV_MSC` code `c` (e.g. `MSC_SCAN`
    /// on a keyboard that reports raw scancodes).
    pub fn add_msc(&mut self, c: u16) {
        self.mscbit.set(c);
        self.evbit |= 1 << (EventType::Msc as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare support for `EV_FF` code `c`.
    pub fn add_ff(&mut self, c: u16) {
        self.ffbit.set(c);
        self.declare_ff();
    }

    /// Declare the `EV_FF` type alone, as `input_ff_create` does whatever
    /// the device's effects are.
    pub(crate) fn declare_ff(&mut self) {
        self.evbit |= 1 << (EventType::Ff as u16);
        self.evbit |= 1 << (EventType::Syn as u16);
    }

    /// Declare an `EV_ABS` axis `c` together with its range `info`. The range
    /// is what makes an absolute pointer usable: libinput maps the reported
    /// position onto the output using `min`/`max` from `EVIOCGABS`, and drops
    /// the axis entirely if the range is empty.
    pub fn add_abs_info(&mut self, c: u16, info: crate::AxisInfo) {
        self.add_abs(c);
        self.abs_info.retain(|(code, _)| *code != c);
        self.abs_info.push((c, info));
    }

    /// Look up the range info for ABS axis `c`, if declared.
    pub fn abs_info(&self, c: u16) -> Option<crate::AxisInfo> {
        self.abs_info
            .iter()
            .find(|(code, _)| *code == c)
            .map(|(_, i)| *i)
    }

    /// Return `true` if `(type_, code)` is in the capability set.
    pub fn has(&self, type_: EventType, code: u16) -> bool {
        match type_ {
            EventType::Key => self.keybit.get(code),
            EventType::Rel => self.relbit.get(code),
            EventType::Abs => self.absbit.get(code),
            EventType::Led => self.ledbit.get(code),
            EventType::Sw => self.swbit.get(code),
            EventType::Snd => self.sndbit.get(code),
            EventType::Rep => self.repbit.get(code),
            EventType::Msc => self.mscbit.get(code),
            EventType::Ff => self.ffbit.get(code),
            EventType::Syn => true, // every device supports EV_SYN
        }
    }

    /// Replace the synthetic default identity with the identity the
    /// producing transport discovered. Builder-style so existing
    /// `let mut caps = DeviceCaps::new(); caps.add_*()` call sites can
    /// attach identity in one statement.
    pub fn set_identity(&mut self, name: &str, phys: &str, uniq: &str, id: InputId) {
        self.name = String::from(name);
        self.phys = String::from(phys);
        self.uniq = String::from(uniq);
        self.id = id;
    }

    /// Declare an `INPUT_PROP_*` property (see [`prop`]).
    pub fn add_prop(&mut self, p: u16) {
        self.propbit.set(p);
    }

    /// Return `true` if the `INPUT_PROP_*` property `p` is declared.
    pub fn has_prop(&self, p: u16) -> bool {
        self.propbit.get(p)
    }
}

/// Where a device's output events go: Linux `input_dev::event`, for a
/// producer that wants them one by one rather than as an LED bitmap
/// ([`DeviceNode::set_led_sink`]).
pub trait OutputSink: Send + Sync {
    /// An LED or the repeat rate of the device changed, or a sound or
    /// force-feedback event was sent to it. May be called from an IRQ.
    fn output(&self, ev: EvdevEvent);

    /// A client opened the device, from task context. The first of them is
    /// Linux's `input_dev::open`.
    fn client_opened(&self) {}

    /// A client closed it; the last of them is `input_dev::close`.
    fn client_closed(&self) {}
}

/// The driver's half of a device that takes more than it gives.
#[derive(Default)]
pub struct DeviceOutputs {
    pub event: Option<Arc<dyn OutputSink>>,
    /// Made from the capabilities being registered, so that they agree.
    pub ff: Option<FfDevice>,
}

impl core::fmt::Debug for DeviceOutputs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceOutputs")
            .field("event", &self.event.is_some())
            .field("ff", &self.ff)
            .finish()
    }
}

// ── DeviceId + DeviceNode ─────────────────────────────────────────────────────

/// Opaque handle that identifies a registered input device.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceId(pub u32);

/// Capacity of one client's ring, and of a device's backlog (evdev
/// default `EVDEV_BUF_PACKETS * 64`
/// is typically 512; we use 256 to match the existing per-class rings).
const RING_CAP: usize = 256;
/// Linux `POLL*`; kept local because `narf-input` must not depend on the VFS
/// crate that consumes these readiness bits.
const POLL_IN: u32 = 0x0001;
const POLL_OUT: u32 = 0x0004;
const POLL_ERR: u32 = 0x0008;
const POLL_HUP: u32 = 0x0010;
const POLL_RDNORM: u32 = 0x0040;
const POLL_WRNORM: u32 = 0x0100;
/// `evdev_poll`: an event is queued.
pub(crate) const READABLE: u32 = POLL_IN | POLL_RDNORM;
/// `evdev_poll`: the device exists and the client is not revoked.
pub(crate) const WRITABLE: u32 = POLL_OUT | POLL_WRNORM;
/// `evdev_poll`: the device is gone or the client revoked.
pub(crate) const HUNG_UP: u32 = POLL_HUP | POLL_ERR;

/// Most slots a device can have: what `/dev/uinput` allows. (NARF's own
/// drivers advertise at most 32 contacts, see tracker #3723.)
pub const MT_SLOTS_MAX: usize = 100;
/// First MT axis (`ABS_MT_SLOT`); MT axes run to `ABS_MT_TOOL_Y`.
pub const ABS_MT_FIRST: u16 = 0x2f;
/// Last MT axis (`ABS_MT_TOOL_Y`), the `EVIOCGMTSLOTS` bound.
pub const ABS_MT_LAST: u16 = 0x3d;

/// Current device state the input core maintains for the
/// `EVIOCGKEY` / `EVIOCGSW` / `EVIOCGSND` / `EVIOCGABS` /
/// `EVIOCGMTSLOTS` ioctls (Linux `dev->key` / `dev->sw` /
/// `dev->snd` / `dev->absinfo[].value` / `dev->mt->slots[]`,
/// `drivers/input/input.c` `input_handle_event`). Before this
/// the devfs layer synthesised all-zero state, so a reader
/// joining after `SYN_DROPPED` (libevdev's resync) or polling
/// a held key / closed lid / live contact saw a device at
/// rest. Updated in [`DeviceNode::dispatch`] after the
/// secret-entry and SysRq filters, so withheld credential
/// keys never appear here either.
#[derive(Clone, Debug)]
pub struct DeviceState {
    /// Currently-pressed `EV_KEY` codes.
    pub key: CapBitmap,
    /// Currently-on `EV_SW` codes.
    pub sw: CapBitmap,
    /// Currently-on `EV_SND` codes.
    pub snd: CapBitmap,
    /// Latest value per `EV_ABS` axis (`ABS_CNT` entries).
    pub abs: [i32; 0x40],
    /// Latest MT axis values per slot, indexed
    /// `[slot][code - ABS_MT_FIRST]`. `ABS_MT_TRACKING_ID`
    /// starts at -1 (no contact), as in Linux.
    /// Empty on a device without `ABS_MT_SLOT`.
    pub mt: Vec<[i32; (ABS_MT_LAST - ABS_MT_FIRST + 1) as usize]>,
    /// `mt->slot`: the slot MT axes are about. `abs[ABS_MT_SLOT]` is the one
    /// clients were last told of.
    pub current_slot: usize,
    /// Autorepeat `[delay_ms, period_ms]` (Linux `dev->rep[]`),
    /// read by `EVIOCGREP`, written by `EVIOCSREP` (which Linux
    /// injects as `EV_REP` events; `note` folds those here).
    pub rep: [u32; 2],
}

impl DeviceState {
    /// At rest, with the slots `caps` declares.
    fn new(caps: &DeviceCaps) -> Self {
        let mut empty = [0i32; (ABS_MT_LAST - ABS_MT_FIRST + 1) as usize];
        empty[(crate::abs::ABS_MT_TRACKING_ID - ABS_MT_FIRST) as usize] = -1;
        let slots = if caps.absbit.get(crate::abs::ABS_MT_SLOT) {
            let last = caps.abs_info(crate::abs::ABS_MT_SLOT).map_or(0, |i| i.max);
            usize::try_from(last).map_or(1, |last| last.saturating_add(1).min(MT_SLOTS_MAX))
        } else {
            0
        };
        let mt = alloc::vec![empty; slots];
        Self {
            key: CapBitmap::new(),
            sw: CapBitmap::new(),
            snd: CapBitmap::new(),
            abs: [0; 0x40],
            mt,
            current_slot: 0,
            rep: [rep::REP_DEFAULT_DELAY_MS, rep::REP_DEFAULT_PERIOD_MS],
        }
    }

    /// Fold one dispatched event into the state (Linux
    /// `input_handle_event` disposition): key press/repeat
    /// sets, release clears; switch/sound carry absolute
    /// state; abs axes keep the latest value, with MT axes
    /// also recorded against the selected slot.
    fn note(&mut self, ev: EvdevEvent) {
        match ev.type_ {
            EventType::Key => match ev.value {
                0 => self.key.clear(ev.code),
                // Autorepeat says nothing about whether the key is down.
                2 => {}
                _ => self.key.set(ev.code),
            },
            EventType::Sw => {
                if ev.value == 0 {
                    self.sw.clear(ev.code);
                } else {
                    self.sw.set(ev.code);
                }
            }
            EventType::Snd => {
                if ev.value == 0 {
                    self.snd.clear(ev.code);
                } else {
                    self.snd.set(ev.code);
                }
            }
            EventType::Abs => {
                if (ev.code as usize) < self.abs.len() {
                    self.abs[ev.code as usize] = ev.value;
                }
                if ev.code == crate::abs::ABS_MT_SLOT {
                    if let Ok(slot) = usize::try_from(ev.value) {
                        self.current_slot = slot;
                    }
                } else if (ABS_MT_FIRST..=ABS_MT_LAST).contains(&ev.code) {
                    let idx = (ev.code - ABS_MT_FIRST) as usize;
                    if let Some(slot) = self.mt.get_mut(self.current_slot) {
                        slot[idx] = ev.value;
                    }
                }
            }
            EventType::Rep => {
                if (ev.code as usize) < self.rep.len() && ev.value >= 0 {
                    self.rep[ev.code as usize] = ev.value as u32;
                }
            }
            _ => {}
        }
    }

    /// What a new value of `axis` has to differ from: the axis's own, or for
    /// an MT axis that of the selected slot. `None` if every value counts, as
    /// those of contacts without slots do.
    fn last_abs(&self, axis: u16) -> Option<i32> {
        if !(ABS_MT_FIRST..=ABS_MT_LAST).contains(&axis) {
            return self.abs.get(usize::from(axis)).copied();
        }
        let slot = self.mt.get(self.current_slot)?;
        Some(slot[usize::from(axis - ABS_MT_FIRST)])
    }

    /// The slot clients have to be told of before an MT axis of the selected
    /// one.
    fn untold_slot(&self) -> Option<i32> {
        let slot = i32::try_from(self.current_slot).ok()?;
        let told = self.abs[usize::from(crate::abs::ABS_MT_SLOT)];
        (self.current_slot < self.mt.len() && slot != told).then_some(slot)
    }

    /// Per-slot values of MT axis `code` for `slots` slots
    /// (`EVIOCGMTSLOTS`); `None` when `code` is not an MT axis.
    pub fn mt_slot_values(&self, code: u16, slots: usize) -> Option<Vec<i32>> {
        if !(ABS_MT_FIRST..=ABS_MT_LAST).contains(&code) {
            return None;
        }
        let idx = (code - ABS_MT_FIRST) as usize;
        Some(self.mt.iter().take(slots).map(|slot| slot[idx]).collect())
    }
}

/// One client's ring (Linux `struct evdev_client`): every open fd gets its
/// own queue, so readers fan out instead of stealing each other's events
/// (#4139).
struct ClientRing {
    ring: alloc::collections::VecDeque<EvdevEvent>,
    waker: Option<Waker>,
    alive: bool,
    /// This client's readable level. Per client, as Linux's
    /// `evdev_client.wait` is: an event another client has yet to read must
    /// not make this one's poll return.
    readiness: Arc<Readiness>,
    clock: EventClock,
    /// `evmasks[]`: the types this client has set a mask for. A type with
    /// no entry passes everything.
    masks: Vec<(u16, CapBitmap)>,
    /// Events at the front of `ring` that belong to frames a `SYN_REPORT`
    /// has closed (`packet_head`), all that a file's read and poll go by.
    complete: usize,
    /// Something was queued since the last `SYN_REPORT`. Not the same as
    /// `ring` being longer than `complete`: an in-kernel reader may have
    /// taken the events already.
    frame_open: bool,
    revoked: bool,
}

impl ClientRing {
    fn new(ring: alloc::collections::VecDeque<EvdevEvent>, readiness: Arc<Readiness>) -> Self {
        let complete = Self::closed_events(&ring);
        let frame_open = ring.len() > complete;
        Self {
            ring,
            waker: None,
            alive: true,
            readiness,
            clock: EventClock::Monotonic,
            masks: Vec::new(),
            complete,
            frame_open,
            revoked: false,
        }
    }

    /// Events up to and including the last `SYN_REPORT`.
    fn closed_events(ring: &alloc::collections::VecDeque<EvdevEvent>) -> usize {
        ring.iter()
            .rposition(EvdevEvent::is_report)
            .map_or(0, |last| last + 1)
    }

    fn mask(&self, type_: u16) -> Option<&CapBitmap> {
        self.masks.iter().find(|(t, _)| *t == type_).map(|(_, m)| m)
    }

    /// `__evdev_is_filtered`.
    fn is_filtered(&self, type_: u16, code: u16) -> bool {
        // "EV_SYN and unknown codes are never filtered"
        if type_ == EventType::Syn as u16 || type_ > EV_MAX {
            return false;
        }
        if self.mask(0).is_some_and(|types| !types.get(type_)) {
            return true;
        }
        if usize::from(code) >= mask_code_count(u32::from(type_)) {
            return false;
        }
        self.mask(type_).is_some_and(|codes| !codes.get(code))
    }

    /// `evdev_pass_values` for one event: filter, stamp, queue.
    fn pass(&mut self, ev: EvdevEvent) {
        if self.is_filtered(ev.type_ as u16, ev.code) {
            return;
        }
        // "drop empty SYN_REPORT"
        if ev.is_report() && !self.frame_open {
            return;
        }
        self.frame_open = !ev.is_report();
        let ev = EvdevEvent {
            time: self.clock.stamp(ev.time),
            ..ev
        };
        if DeviceNodeInner::push_ring(&mut self.ring, ev) {
            self.set_complete(0);
        }
        if ev.is_report() {
            self.complete = self.ring.len();
            self.readiness.set_event(READABLE, 0, READABLE);
        }
        if let Some(w) = self.waker.take() {
            narf_lib::deferred_wake::push_pending(core::iter::once(Some(w)));
        }
    }

    fn set_complete(&mut self, events: usize) {
        self.complete = events;
        if events == 0 {
            self.readiness.set(0, READABLE);
        }
    }

    /// Take the oldest event, closed frame or not.
    fn pop(&mut self) -> Option<EvdevEvent> {
        let event = self.ring.pop_front()?;
        self.set_complete(self.complete.saturating_sub(1));
        Some(event)
    }

    /// `__evdev_flush_queue`: drop queued events of `type_`, and any
    /// `SYN_REPORT` that is left closing an empty frame.
    fn flush_type(&mut self, type_: EventType) {
        // "init to 1 so a leading SYN_REPORT will not be dropped"
        let mut kept = 1usize;
        self.ring.retain(|ev| {
            let is_report = ev.is_report();
            if ev.type_ == type_ || (is_report && kept == 0) {
                return false;
            }
            kept = if is_report { 0 } else { kept + 1 };
            true
        });
        self.set_complete(Self::closed_events(&self.ring));
        self.frame_open = self.ring.len() > self.complete;
    }

    /// Empty the queue and, if it held anything, leave the client a
    /// `SYN_DROPPED` so it resynchronises (`evdev_set_clk_type`).
    fn restart_stream(&mut self) {
        if self.ring.is_empty() {
            return;
        }
        self.ring.clear();
        self.set_complete(0);
        self.queue_syn_dropped();
    }

    /// `__evdev_queue_syn_dropped`: read together with the next frame, not
    /// before it.
    fn queue_syn_dropped(&mut self) {
        let now = self.clock.stamp(narf_time::monotonic_ns());
        if self.ring.len() + 1 >= RING_CAP {
            // "drop queue but keep our SYN_DROPPED event"
            self.ring.clear();
            self.set_complete(0);
        }
        self.ring.push_back(EvdevEvent::syn_dropped(now));
        self.frame_open = true;
    }
}

/// Internal mutable state of a device node's reader set + rings.
struct DeviceNodeInner {
    /// Events dispatched with no client open and no other handler
    /// following, inherited by the first client to open (boot-time
    /// key/lid priming).
    backlog: alloc::collections::VecDeque<EvdevEvent>,
    clients: TcbChunks<ClientRing>,
    /// The client holding `EVIOCGRAB` (`evdev->grab`), by slot.
    grab: Option<usize>,
    /// Input-core device state for the `EVIOCG*` state ioctls.
    state: DeviceState,
    /// `dev->keycode[]`, rewritten by `EVIOCSKEYCODE`.
    keymap: Keymap,
    /// `dev->keybit`, which follows the keymap.
    keybit: CapBitmap,
    /// `dev->absinfo[]`, rewritten by `EVIOCSABS`.
    abs_info: Vec<(u16, crate::AxisInfo)>,
    /// The frame has something in it for the handlers beside evdev.
    frame_has_news: bool,
    /// Opens of those handlers.
    handler_opens: u32,
    /// `dev->repeat_key`, and the jiffy at which it repeats.
    repeat: Option<(u16, u64)>,
}

impl DeviceNodeInner {
    fn new(caps: &mut DeviceCaps) -> Self {
        Self {
            backlog: alloc::collections::VecDeque::with_capacity(RING_CAP),
            clients: TcbChunks::new(),
            grab: None,
            state: DeviceState::new(caps),
            keymap: core::mem::take(&mut caps.keymap),
            keybit: caps.keybit.clone(),
            abs_info: caps.abs_info.clone(),
            frame_has_news: false,
            handler_opens: 0,
            repeat: None,
        }
    }

    /// Push one event. A full ring is emptied first: "this effectively
    /// "drops" all unconsumed events, leaving EV_SYN/SYN_DROPPED plus the
    /// newest event in the queue" (`__pass_event`). Returns whether that
    /// happened.
    ///
    /// The capacity is allocated at construction, on the client's side, and
    /// never outgrown here: this runs in IRQ context.
    fn push_ring(ring: &mut alloc::collections::VecDeque<EvdevEvent>, ev: EvdevEvent) -> bool {
        let overflow = ring.len() >= RING_CAP;
        if overflow {
            ring.clear();
            ring.push_back(EvdevEvent::syn_dropped(ev.time));
        }
        ring.push_back(ev);
        overflow
    }

    /// Fan one event out to every live client's ring, or to the grabbing
    /// client's alone (`evdev_events`), or to the backlog when nobody has
    /// the device open.
    fn push(&mut self, ev: EvdevEvent) {
        let grab = self.grab;
        let mut open = false;
        for (slot, client) in self.clients.iter_mut().enumerate() {
            if !client.alive {
                continue;
            }
            open = true;
            if client.revoked || grab.is_some_and(|holder| holder != slot) {
                continue;
            }
            client.pass(ev);
        }
        if self.handler_opens != 0 {
            // What a mouse or joystick node follows is no news to evdev,
            // and what came before it is out of date.
            self.backlog.clear();
        } else if !open {
            Self::push_ring(&mut self.backlog, ev);
        }
    }

    /// The live client in `slot`.
    fn client(&mut self, slot: usize) -> Option<&mut ClientRing> {
        self.clients.get_mut(slot).filter(|c| c.alive)
    }
}

/// The device as the handlers beside evdev see it, taken with its lock held.
pub(crate) struct HandlerView<'a> {
    inner: &'a DeviceNodeInner,
}

impl HandlerView<'_> {
    /// `test_bit(code, dev->keybit)`.
    pub(crate) fn has_key(&self, code: u16) -> bool {
        self.inner.keybit.get(code)
    }

    /// `test_bit(code, dev->key)`.
    pub(crate) fn is_down(&self, code: u16) -> bool {
        self.inner.state.key.get(code)
    }

    /// `input_abs_get_val`.
    pub(crate) fn axis_value(&self, axis: u16) -> i32 {
        let value = self.inner.state.abs.get(usize::from(axis));
        value.copied().unwrap_or(0)
    }

    /// `input_abs_get_min` and the like, all 0 for an axis without.
    pub(crate) fn axis_range(&self, axis: u16) -> crate::AxisInfo {
        let mut ranges = self.inner.abs_info.iter();
        ranges
            .find(|(code, _)| *code == axis)
            .map(|(_, info)| *info)
            .unwrap_or_default()
    }
}

/// A registered input device node. Shared between the Router (writer)
/// and every Reader (readers).
///
/// Analogous to Linux `struct evdev` (`evdev.c:27`).
pub struct DeviceNode {
    pub id: DeviceId,
    /// Capabilities as registered. [`DeviceNode::current_caps`] adds what
    /// `EVIOCSKEYCODE` and `EVIOCSABS` have changed since.
    pub caps: DeviceCaps,
    alive: AtomicBool,
    /// Written in the driver's protection domain, an interrupt or a worker of
    /// another, and read in that of each client.
    inner: SharedRegistryLock<DeviceNodeInner>,
    /// Count of push calls (diagnostic).
    pub push_count: AtomicU32,
    /// Count of dropped events (diagnostic).
    pub drop_count: AtomicU32,
    /// Open [`Reader`]s. A power button with no reader has no userspace
    /// consumer (no logind), which is when the kernel falls back to an
    /// orderly power-off itself.
    readers: AtomicU32,
    /// Alt / SysRq held on THIS keyboard — Linux keeps them in the per-handle
    /// `struct sysrq_state`, so a modifier held on one keyboard never arms
    /// another.
    sysrq: SysrqState,
    /// Current LED bitmap, indexed by `EV_LED` code (`dev->led` in
    /// Linux `struct input_dev`). Maintained by the input core in
    /// [`DeviceNode::dispatch`]: `EV_LED` events set/clear bits, those of
    /// clients and those of the console's lock keys ([`Router::set_leds`]).
    leds: AtomicU16,
    /// Producer output hook, invoked with the new bitmap whenever
    /// `leds` changes (Linux: `input_dev::event()` for `EV_LED`).
    /// A plain `fn` pointer: producers with global state (i8042)
    /// register a static function; pump-owned producers (I2C-HID)
    /// instead poll [`DeviceNode::led_state`] from their pump.
    led_sink: IrqSafeSpinLock<Option<fn(u16)>>,
    /// The same for the repeat rate, `EV_REP` ([`DeviceNode::set_rep_sink`]).
    rep_sink: IrqSafeSpinLock<Option<RepSink>>,
    outputs: DeviceOutputs,
    /// `/dev/input/jsN` and `/dev/input/mouseN`, for a device that has them.
    joystick: Option<Arc<Joydev>>,
    mouse: Option<Arc<Mousedev>>,
}

/// Has the hardware repeat after about `[delay_ms, period_ms]`, and says which
/// values it took instead.
pub type RepSink = fn([u32; 2]) -> [u32; 2];

impl core::fmt::Debug for DeviceNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceNode")
            .field("id", &self.id)
            .field("alive", &self.alive.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

// ── Magic SysRq ─────────────────────────────────────────────────────
//
// Linux `drivers/tty/sysrq.c`: while Alt and SysRq are held on a keyboard, its
// next key press is a SysRq command (Alt+SysRq+T dumps every task's state)
// and is not delivered to userspace. Recognised here, at the one event
// chokepoint every keyboard shares; the held-key state is per device
// (`sysrq_connect` allocates one `sysrq_state` per keyboard). The command runs OUTSIDE interrupt context: dispatch is
// called from IRQs, and a task dump takes locks the interrupted code may
// hold, so this only records the request; `take_sysrq_request` hands it to
// a sleep pump.

const KEY_LEFTALT: u16 = 56;
const KEY_RIGHTALT: u16 = 100;
const KEY_SYSRQ: u16 = 99;

/// Pending command key code (0 = none). Global: a command acts on the whole
/// system, whichever keyboard issued it.
static SYSRQ_PENDING: AtomicU32 = AtomicU32::new(0);

/// One keyboard's Alt / SysRq state (Linux `struct sysrq_state`).
struct SysrqState {
    /// Bit 0: left Alt held, bit 1: right Alt held.
    alt: AtomicU32,
    held: AtomicBool,
}

impl SysrqState {
    const fn new() -> Self {
        Self {
            alt: AtomicU32::new(0),
            held: AtomicBool::new(false),
        }
    }

    /// Whether `code` is a command key now.
    fn takes(&self, code: u16) -> bool {
        !matches!(code, KEY_LEFTALT | KEY_RIGHTALT | KEY_SYSRQ)
            && self.held.load(Ordering::Acquire)
            && self.alt.load(Ordering::Acquire) != 0
    }

    /// Track Alt/SysRq and record a command. Returns `true` when the event
    /// is a SysRq command key the caller must swallow.
    fn filter(&self, code: u16, value: i32) -> bool {
        match code {
            KEY_LEFTALT | KEY_RIGHTALT => {
                let bit = if code == KEY_LEFTALT { 1 } else { 2 };
                if value == 0 {
                    self.alt.fetch_and(!bit, Ordering::AcqRel);
                } else {
                    self.alt.fetch_or(bit, Ordering::AcqRel);
                }
                false
            }
            KEY_SYSRQ => {
                self.held.store(value != 0, Ordering::Release);
                false
            }
            _ if self.takes(code) => {
                if value == 1 {
                    SYSRQ_PENDING.store(u32::from(code), Ordering::Release);
                }
                true
            }
            _ => false,
        }
    }
}

/// Take a pending SysRq command, as the `KEY_*` code of its command key
/// (`KEY_T` = 20 for "show task states").
pub fn take_sysrq_request() -> Option<u16> {
    match SYSRQ_PENDING.swap(0, Ordering::AcqRel) {
        0 => None,
        c => Some(c as u16),
    }
}

/// Queue a SysRq command by key code (the `/proc/sysrq-trigger` path).
pub fn request_sysrq(code: u16) {
    SYSRQ_PENDING.store(u32::from(code), Ordering::Release);
}

/// `input_defuzz_abs_event`: small moves of an axis with noise are held back
/// or halved.
fn defuzzed(value: i32, last: i32, fuzz: i32) -> i32 {
    let (new, old, fuzz) = (i64::from(value), i64::from(last), i64::from(fuzz));
    let moved = (new - old).abs();
    // Between two `i32`s, and so one itself.
    if moved < fuzz / 2 {
        last
    } else if moved < fuzz {
        ((old * 3 + new) / 4) as i32
    } else if moved < fuzz * 2 {
        ((old + new) / 2) as i32
    } else {
        value
    }
}

impl DeviceNode {
    fn new(id: DeviceId, mut caps: DeviceCaps, outputs: DeviceOutputs) -> Self {
        let inner = DeviceNodeInner::new(&mut caps);
        let joystick = Joydev::connect(&caps);
        let mouse = Mousedev::connect(&caps);
        Self {
            id,
            caps,
            alive: AtomicBool::new(true),
            inner: SharedRegistryLock::new(inner),
            push_count: AtomicU32::new(0),
            drop_count: AtomicU32::new(0),
            readers: AtomicU32::new(0),
            sysrq: SysrqState::new(),
            leds: AtomicU16::new(0),
            led_sink: IrqSafeSpinLock::new(None),
            rep_sink: IrqSafeSpinLock::new(None),
            outputs,
            joystick,
            mouse,
        }
    }

    /// The device as a joystick, if it is one.
    pub fn joystick(&self) -> Option<&Arc<Joydev>> {
        self.joystick.as_ref()
    }

    /// The device as a PS/2 mouse, if it can be one.
    pub fn mouse(&self) -> Option<&Arc<Mousedev>> {
        self.mouse.as_ref()
    }

    pub(crate) fn with_view<R>(&self, f: impl FnOnce(&HandlerView<'_>) -> R) -> R {
        f(&HandlerView {
            inner: &self.inner.lock(),
        })
    }

    /// `input_open_device` and `input_close_device`, for the handlers beside
    /// evdev.
    pub(crate) fn handler_opened(&self) {
        self.inner.lock().handler_opens += 1;
        if let Some(output) = &self.outputs.event {
            output.client_opened();
        }
    }

    pub(crate) fn handler_closed(&self) {
        self.inner.lock().handler_opens -= 1;
        if let Some(output) = &self.outputs.event {
            output.client_closed();
        }
    }

    /// `input_get_disposition`, as far as those handlers rely on it: is this
    /// an event the device declares, and one that changes something? A
    /// `SYN_REPORT` is one after any other. evdev clients get what the driver
    /// sends.
    fn is_news(&self, inner: &mut DeviceNodeInner, ev: EvdevEvent) -> bool {
        if ev.is_report() {
            return core::mem::take(&mut inner.frame_has_news);
        }
        let is_news = match ev.type_ {
            EventType::Key => {
                let down = inner.state.key.get(ev.code);
                inner.keybit.get(ev.code) && (ev.value == 2 || down != (ev.value != 0))
            }
            EventType::Rel => ev.value != 0 && self.caps.relbit.get(ev.code),
            EventType::Abs => {
                let last = inner.state.last_abs(ev.code);
                self.caps.absbit.get(ev.code) && last != Some(ev.value)
            }
            _ => true,
        };
        inner.frame_has_news |= is_news;
        is_news
    }

    /// Pass `ev` to the handlers beside evdev. A grab keeps it from them.
    fn tell_handlers(&self, inner: &DeviceNodeInner, ev: EvdevEvent) {
        if inner.grab.is_some() {
            return;
        }
        if let Some(joystick) = &self.joystick {
            joystick.event(ev);
        }
        if let Some(mouse) = &self.mouse {
            mouse.event(&HandlerView { inner }, ev);
        }
    }

    /// The device's force-feedback effects, if it has any to play.
    pub fn ff(&self) -> Option<&FfDevice> {
        self.outputs.ff.as_ref()
    }

    /// `kbd_update_leds_helper`: have the LEDs in `changed` show `leds`. Those of a
    /// device that a client has to itself are that client's (`input_inject_event`).
    fn show_leds(&self, changed: u16, leds: u16) {
        if self.is_grabbed() {
            return;
        }
        let now = narf_time::monotonic_ns();
        let mut any = false;
        for code in [led::LED_NUML, led::LED_CAPSL, led::LED_SCROLLL] {
            if (changed >> code) & 1 != 0 && self.caps.ledbit.get(code) {
                any |= self.dispatch_change(EvdevEvent {
                    time: now,
                    type_: EventType::Led,
                    code,
                    value: i32::from((leds >> code) & 1),
                });
            }
        }
        if any {
            self.dispatch(EvdevEvent::syn_report(now));
        }
    }

    /// `kbd_start` after a grab: the LEDs show what those of the other keyboards do.
    fn show_console_leds(&self) {
        self.show_leds(u16::MAX, ROUTER.leds.load(Ordering::Acquire));
    }

    /// Current LED bitmap (`EVIOCGLED` state), indexed by `EV_LED`
    /// code — see [`led`].
    pub fn led_state(&self) -> u16 {
        self.leds.load(Ordering::Acquire)
    }

    /// Snapshot of the input-core device state (`EVIOCGKEY` /
    /// `EVIOCGSW` / `EVIOCGSND` / `EVIOCGABS` value /
    /// `EVIOCGMTSLOTS`).
    pub fn device_state(&self) -> DeviceState {
        self.inner.lock().state.clone()
    }

    /// Autorepeat `[delay_ms, period_ms]` (`EVIOCGREP`).
    pub fn rep(&self) -> [u32; 2] {
        self.inner.lock().state.rep
    }

    /// Current value of one axis (`EVIOCGABS`), 0 for one out of range.
    pub fn abs_value(&self, axis: u16) -> i32 {
        let g = self.inner.lock();
        g.state.abs.get(usize::from(axis)).copied().unwrap_or(0)
    }

    /// Range of one axis as it stands now.
    pub fn axis_info(&self, axis: u16) -> Option<crate::AxisInfo> {
        let g = self.inner.lock();
        g.abs_info
            .iter()
            .find(|(code, _)| *code == axis)
            .map(|(_, info)| *info)
    }

    /// [`DeviceState::mt_slot_values`] of the current state.
    pub fn mt_slot_values(&self, code: u16, slots: usize) -> Option<Vec<i32>> {
        self.inner.lock().state.mt_slot_values(code, slots)
    }

    /// Is `EV_KEY` code `code` down?
    pub fn is_key_down(&self, code: u16) -> bool {
        self.inner.lock().state.key.get(code)
    }

    /// Set autorepeat `[delay_ms, period_ms]` (`EVIOCSREP`, `kbd_rate_helper`):
    /// `EV_REP` events, of which clients and the driver get those that change
    /// something.
    pub fn set_rep(&self, delay_ms: u32, period_ms: u32) {
        let time = narf_time::monotonic_ns();
        for (code, ms) in [(rep::REP_DELAY, delay_ms), (rep::REP_PERIOD, period_ms)] {
            // An event's value is signed, and a negative one is ignored.
            if let Ok(value) = i32::try_from(ms) {
                self.dispatch_change(EvdevEvent {
                    time,
                    type_: EventType::Rep,
                    code,
                    value,
                });
            }
        }
    }

    /// Register the hook of a keyboard that repeats by itself
    /// ([`DeviceCaps::add_hardware_rep`]) for a new rate. As for
    /// [`DeviceNode::set_led_sink`], it must not wait.
    pub fn set_rep_sink(&self, sink: RepSink) {
        *self.rep_sink.lock() = Some(sink);
    }

    /// Register the producer's LED output hook. Called with the new
    /// LED bitmap each time it changes, from whatever context
    /// dispatched the triggering event (IRQ or task) — the hook must
    /// be cheap and non-blocking; producers that must perform a
    /// multi-step bus exchange (i8042) drive it from their receive
    /// path instead of waiting here. Called at once if an LED is on, which the
    /// device got when it was registered.
    pub fn set_led_sink(&self, sink: fn(u16)) {
        *self.led_sink.lock() = Some(sink);
        let leds = self.led_state();
        if leds != 0 {
            sink(leds);
        }
    }

    /// The effect of an `EV_LED` event on the LED bitmap: a userspace `write()`
    /// of such a record or [`Router::set_leds`], as in `input_handle_event`.
    /// Returns the new bitmap iff it changed.
    fn note_led(&self, bit: u16, on: bool) -> Option<u16> {
        if bit > led::LED_MAX {
            return None;
        }
        let mask = 1u16 << bit;
        let prev = if on {
            self.leds.fetch_or(mask, Ordering::AcqRel)
        } else {
            self.leds.fetch_and(!mask, Ordering::AcqRel)
        };
        let now = if on { prev | mask } else { prev & !mask };
        if now != prev {
            Some(now)
        } else {
            None
        }
    }

    /// Dispatch one evdev event to the node's ring and wake all readers.
    /// Called by drivers from IRQ context.
    ///
    /// Returns `false` if the device has been removed (so the caller can
    /// stop dispatching).
    pub fn dispatch(&self, ev: EvdevEvent) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        // Keystrokes typed at a boot credential prompt never enter a
        // node's ring, where a later reader could replay them.
        if crate::secret::withhold_evdev(ev.type_, ev.code) {
            // Only whether the key is down is kept, for `dispatch_change`. None
            // repeats.
            if ev.type_ == EventType::Key {
                let mut g = self.inner.lock();
                g.state.note(ev);
                g.repeat = None;
            }
            return true;
        }
        if ev.type_ == EventType::Key
            && self.sysrq.filter(ev.code, ev.value)
            && (ev.value != 0 || !self.is_key_down(ev.code))
        {
            // Linux's sysrq input handler swallows the command key, but passes the
            // release of a key that was pressed before.
            return true;
        }
        if ev.type_ == EventType::Ff {
            // `input_get_disposition`: "if (value >= 0)", on a device that
            // has the type at all.
            if ev.value < 0 || self.caps.evbit & (1 << (EventType::Ff as u16)) == 0 {
                return true;
            }
            // Both are Linux's `dev->event`, of which a device has one. A
            // producer that takes events one by one gets these as sent, too.
            if let Some(output) = &self.outputs.event {
                output.output(ev);
            } else if let Some(ff) = self.ff() {
                ff.event(ev.code, ev.value);
            }
        }
        // Before the ring push, so a reader woken by this event already observes
        // the new state via EVIOCGLED.
        let led_change = if ev.type_ == EventType::Led {
            let change = self.note_led(ev.code, ev.value != 0);
            if change.is_none() {
                // `input_get_disposition`: an LED that is so already is no event.
                return true;
            }
            change
        } else {
            None
        };
        let mut repeat_at = None;
        {
            let mut g = self.inner.lock();
            let is_news = self.is_news(&mut g, ev);
            g.state.note(ev);
            let full = g
                .clients
                .iter()
                .any(|c| c.alive && c.ring.len() >= RING_CAP)
                || (g.handler_opens == 0
                    && g.clients.iter().all(|c| !c.alive)
                    && g.backlog.len() >= RING_CAP);
            g.push(ev);
            if is_news {
                self.tell_handlers(&g, ev);
            }
            if ev.type_ == EventType::Key {
                repeat_at = self.schedule_repeat(&mut g, ev);
            }
            if full {
                self.drop_count.fetch_add(1, Ordering::Relaxed);
            }
            self.push_count.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(at) = repeat_at {
            arm_repeat_timer(at);
        }
        // Fire the producer's output hook outside the ring lock —
        // the hook may itself take producer locks (i8042's LED
        // exchange state).
        if let Some(bitmap) = led_change {
            let sink = *self.led_sink.lock();
            if let Some(sink) = sink {
                sink(bitmap);
            }
            if let Some(output) = &self.outputs.event {
                if self.caps.ledbit.get(ev.code) {
                    output.output(ev);
                }
            }
        }
        if ev.type_ == EventType::Rep {
            let sink = *self.rep_sink.lock();
            if let Some(sink) = sink {
                let taken = sink(self.rep());
                self.inner.lock().state.rep = taken;
            }
            if let Some(output) = &self.outputs.event {
                output.output(ev);
            }
        }
        // Every sound counts, not only a change: a tone's value is its pitch.
        if ev.type_ == EventType::Snd && self.caps.sndbit.get(ev.code) {
            if let Some(output) = &self.outputs.event {
                output.output(ev);
            }
        }
        true
    }

    /// `input_start_autorepeat` for a key that was pressed, whose answer is when it
    /// repeats, and `input_stop_autorepeat` for one that was released.
    fn schedule_repeat(&self, inner: &mut DeviceNodeInner, ev: EvdevEvent) -> Option<u64> {
        let repeats = self.caps.evbit & (1 << (EventType::Rep as u16)) != 0;
        if ev.value == 2 || self.caps.hardware_rep || !repeats {
            return None;
        }
        let [delay, period] = inner.state.rep;
        let at = (ev.value != 0 && delay != 0 && period != 0)
            .then(|| jiffies() + msecs_to_jiffies(u64::from(delay)));
        inner.repeat = at.map(|at| (ev.code, at));
        at
    }

    /// `input_repeat_key`, if it is time. Returns when it is next.
    fn repeat_key(&self) -> Option<u64> {
        let (code, next) = {
            let mut g = self.inner.lock();
            if crate::secret::secret_entry_active() {
                g.repeat = None;
                return None;
            }
            let (code, at) = g.repeat?;
            if at > jiffies() {
                return Some(at);
            }
            // Released, or it is no key of the device any more.
            let held = g.state.key.get(code) && g.keybit.get(code);
            let period = u64::from(g.state.rep[1]);
            g.repeat = (held && period != 0).then(|| (code, jiffies() + msecs_to_jiffies(period)));
            if !held {
                return None;
            }
            (code, g.repeat.map(|(_, at)| at))
        };
        let now = narf_time::monotonic_ns();
        self.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: 2,
        });
        self.dispatch(EvdevEvent {
            value: 1,
            ..EvdevEvent::syn_report(now)
        });
        // Under the lock, as Linux does it: a driver tells the node of a release
        // first and the console then, so no repeat comes after it.
        let g = self.inner.lock();
        if g.grab.is_none() && g.state.key.get(code) {
            crate::repeat_key(crate::KeyCode::from_evdev(code));
        }
        drop(g);
        next
    }

    /// Whether a client has the device to itself (`EVIOCGRAB`), so that the
    /// console does not see its keys.
    pub fn is_grabbed(&self) -> bool {
        self.inner.lock().grab.is_some()
    }

    /// [`DeviceNode::dispatch`] behind the filter `input_event` has: a key,
    /// switch, LED or axis already at `ev.value` is left out, an axis first
    /// smoothed by its fuzz. For producers that report everything they have
    /// every time, and for those not to be trusted with the stream. Returns
    /// whether the event went through.
    pub fn dispatch_change(&self, mut ev: EvdevEvent) -> bool {
        let on = ev.value != 0;
        let mut slot = None;
        let passes = {
            let mut g = self.inner.lock();
            match ev.type_ {
                // SYN_DROPPED is the core's own to say.
                EventType::Syn => matches!(
                    ev.code,
                    syn::SYN_REPORT | syn::SYN_CONFIG | syn::SYN_MT_REPORT
                ),
                EventType::Key => ev.value == 2 || g.state.key.get(ev.code) != on,
                EventType::Rel => on,
                // Held back until there is something to say about the slot.
                EventType::Abs if ev.code == crate::abs::ABS_MT_SLOT => {
                    if let Some(new) = usize::try_from(ev.value)
                        .ok()
                        .filter(|new| *new < g.state.mt.len())
                    {
                        g.state.current_slot = new;
                    }
                    false
                }
                EventType::Abs => {
                    let info = g.abs_info.iter().find(|(code, _)| *code == ev.code);
                    let info = info.map(|(_, info)| *info).unwrap_or_default();
                    let last = g.state.last_abs(ev.code);
                    if let Some(last) = last {
                        ev.value = defuzzed(ev.value, last, info.fuzz);
                    }
                    if (ABS_MT_FIRST..=ABS_MT_LAST).contains(&ev.code) {
                        slot = g.state.untold_slot();
                    }
                    last != Some(ev.value)
                }
                EventType::Sw => g.state.sw.get(ev.code) != on,
                EventType::Led => {
                    ev.code <= led::LED_MAX && (self.led_state() >> ev.code) & 1 != u16::from(on)
                }
                EventType::Rep => {
                    let current = g.state.rep.get(usize::from(ev.code));
                    u32::try_from(ev.value).is_ok_and(|new| current.is_some_and(|c| *c != new))
                }
                EventType::Msc | EventType::Snd | EventType::Ff => true,
            }
        };
        if !passes {
            return false;
        }
        if let Some(slot) = slot {
            self.dispatch(EvdevEvent {
                code: crate::abs::ABS_MT_SLOT,
                value: slot,
                ..ev
            });
        }
        self.dispatch(ev)
    }

    /// `input_dev_release_keys`: let go of every key that is down, for clients and
    /// for the console.
    fn release_keys(&self) {
        let state = self.device_state();
        let time = narf_time::monotonic_ns();
        let mut any = false;
        for code in (0..=key::KEY_MAX).filter(|&code| state.key.get(code)) {
            any |= self.dispatch_change(EvdevEvent {
                time,
                type_: EventType::Key,
                code,
                value: 0,
            });
            if !self.is_grabbed() {
                self.console_released(code);
            }
        }
        if any {
            self.dispatch(EvdevEvent {
                value: 1,
                ..EvdevEvent::syn_report(time)
            });
        }
    }

    /// Mark the device as removed. Future dispatches become no-ops;
    /// existing readers see a synthesised `SYN_DROPPED` to signal the
    /// stream ended. Mirrors Linux `evdev_cleanup` / `input_unregister_device`.
    pub fn remove(&self) {
        self.alive.store(false, Ordering::Release);
        let now = narf_time::monotonic_ns();
        let mut g = self.inner.lock();
        // `input_dev_release_keys`, for the console.
        let held: Vec<u16> = (1..=u16::from(u8::MAX))
            .filter(|&code| g.grab.is_none() && g.state.key.get(code))
            .collect();
        // Every client learns of the removal, a grab and masks aside.
        g.grab = None;
        g.push(EvdevEvent::syn_dropped(now));
        for client in g.clients.iter_mut().filter(|c| c.alive) {
            // `evdev_hangup`: wake every poller with EPOLLHUP | EPOLLERR.
            client.readiness.set(HUNG_UP, WRITABLE);
            if let Some(w) = client.waker.take() {
                narf_lib::deferred_wake::push_pending(core::iter::once(Some(w)));
            }
        }
        drop(g);
        for code in held {
            self.console_released(code);
        }
        if let Some(joystick) = &self.joystick {
            joystick.hang_up();
        }
        if let Some(mouse) = &self.mouse {
            mouse.hang_up();
        }
    }

    /// `true` while the device is registered.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Number of [`Reader`]s currently open on this device (Linux: the
    /// `evdev->client_list` length).
    pub fn reader_count(&self) -> u32 {
        self.readers.load(Ordering::Acquire)
    }

    /// Whether anyone at all follows the device: a [`Reader`], or an open
    /// `jsN`, `mouseN` or `mice` (`dev->users`).
    pub fn is_open(&self) -> bool {
        self.reader_count() != 0 || self.inner.lock().handler_opens != 0
    }

    /// Allocate a client ring for a new Reader and return its
    /// index. The first live client inherits the backlog.
    fn alloc_client(&self) -> (usize, Arc<Readiness>) {
        let readiness = shared_arc(Readiness::new(WRITABLE));
        let mut g = self.inner.lock();
        let backlog = if g.clients.iter().all(|c| !c.alive) {
            core::mem::replace(
                &mut g.backlog,
                alloc::collections::VecDeque::with_capacity(RING_CAP),
            )
        } else {
            alloc::collections::VecDeque::with_capacity(RING_CAP)
        };
        if ClientRing::closed_events(&backlog) != 0 {
            readiness.set(READABLE, 0);
        }
        let client = ClientRing::new(backlog, readiness.clone());
        // Reuse a dead slot so the table stays bounded by opens.
        let slot = match g.clients.iter().position(|c| !c.alive) {
            Some(slot) => {
                g.clients[slot] = client;
                slot
            }
            None => {
                g.clients.push(client);
                g.clients.len() - 1
            }
        };
        (slot, readiness)
    }

    /// `evdev_release`: the grab goes with its holder.
    fn release_client(&self, slot: usize) {
        let mut g = self.inner.lock();
        let held = g.grab == Some(slot);
        if held {
            g.grab = None;
        }
        if let Some(client) = g.clients.get_mut(slot) {
            client.alive = false;
            client.ring.clear();
            client.complete = 0;
            client.waker = None;
            client.masks.clear();
        }
        drop(g);
        if held {
            self.show_console_leds();
        }
    }

    /// Pop the oldest event for the client at `slot`, or
    /// return `Poll::Pending` + register `cx.waker()`.
    fn poll_for_reader(&self, slot: usize, cx: &mut Context<'_>) -> Poll<Option<EvdevEvent>> {
        let mut g = self.inner.lock();
        if let Some(client) = g.clients.get_mut(slot) {
            if let Some(ev) = client.pop() {
                return Poll::Ready(Some(ev));
            }
            client.waker = Some(cx.waker().clone());
        }
        if !self.alive.load(Ordering::Acquire) {
            return Poll::Ready(None);
        }
        Poll::Pending
    }

    // ── Keymap and axis parameters ─────────────────────────────────

    /// The capability set as it stands now: the registered one with the
    /// key bits `EVIOCSKEYCODE` moved and the ranges `EVIOCSABS` set.
    pub fn current_caps(&self) -> DeviceCaps {
        let mut caps = self.caps.clone();
        let g = self.inner.lock();
        caps.keybit = g.keybit.clone();
        caps.abs_info.clone_from(&g.abs_info);
        caps
    }

    /// `input_get_keycode`: the row `selector` names, with its index.
    /// `None` (Linux `-EINVAL`) when there is no such row, or the device
    /// has no keymap at all.
    pub fn keymap_entry(&self, selector: KeymapSelector) -> Option<(u16, KeymapEntry)> {
        let g = self.inner.lock();
        let index = g.keymap.locate(selector)?;
        Some((index as u16, g.keymap.entries[index]))
    }

    /// `input_set_keycode`: remap one row. `false` is Linux's `-EINVAL`: a
    /// keycode past `KEY_MAX`, or no such row.
    ///
    /// A key that no row produces any more leaves `keybit`, and if it is
    /// down it is released first, since its real release will now arrive
    /// under another code.
    pub fn set_keycode(&self, selector: KeymapSelector, keycode: u16) -> bool {
        if keycode > key::KEY_MAX {
            return false;
        }
        let released = {
            let mut g = self.inner.lock();
            let Some(index) = g.keymap.locate(selector) else {
                return false;
            };
            let old = core::mem::replace(&mut g.keymap.entries[index].keycode, keycode);
            if !g.keymap.entries.iter().any(|e| e.keycode == old) {
                g.keybit.clear(old);
            }
            g.keybit.set(keycode);
            // "Make sure KEY_RESERVED did not get enabled."
            g.keybit.clear(key::KEY_RESERVED);
            self.release_unmapped(&mut g, old).then_some(old)
        };
        if let Some(old) = released {
            self.console_released(old);
        }
        true
    }

    /// After a press of `code`, which was what `scancode` produced when it
    /// was looked up: if it was remapped since, its release will come under
    /// the new code, so `code` is let go here.
    pub fn settle_press(&self, scancode: u32, fallback: u16, code: u16) {
        if self.keycode_for(scancode, fallback) == code {
            return;
        }
        let released = self.release_unmapped(&mut self.inner.lock(), code);
        if released {
            self.console_released(code);
        }
    }

    /// "Simulate keyup event if keycode is not present in the keymap
    /// anymore" and `code` is down. Returns whether it did.
    fn release_unmapped(&self, inner: &mut DeviceNodeInner, code: u16) -> bool {
        if inner.keybit.get(code) || !inner.state.key.get(code) {
            return false;
        }
        // Straight to the clients, past the filters of `dispatch`: nothing
        // else will ever release it.
        let now = narf_time::monotonic_ns();
        let up = EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: 0,
        };
        let report = EvdevEvent {
            value: 1,
            ..EvdevEvent::syn_report(now)
        };
        inner.state.note(up);
        for ev in [up, report] {
            inner.push(ev);
            self.tell_handlers(inner, ev);
        }
        true
    }

    /// [`Self::release_unmapped`] for the handlers beside evdev.
    fn console_released(&self, code: u16) {
        // It may be the Alt or SysRq that is held.
        self.sysrq.filter(code, 0);
        match crate::KeyCode::from_evdev(code) {
            crate::KeyCode::Unknown => {}
            key => {
                let _ = crate::push_key(key, false);
            }
        }
    }

    /// The keycode `scancode` produces on this device. `fallback`, the
    /// producer's own translation, stands for a scancode the keymap has no
    /// row for.
    pub fn keycode_for(&self, scancode: u32, fallback: u16) -> u16 {
        let g = self.inner.lock();
        match g.keymap.position(scancode) {
            Some(index) => g.keymap.entries[index].keycode,
            None => fallback,
        }
    }

    /// [`DeviceNode::keycode_for`] for the in-kernel console, which takes
    /// [`crate::KeyCode`]s ([`DeviceNode::console_key`]).
    pub fn console_key_for(&self, scancode: u32, fallback: crate::KeyCode) -> crate::KeyCode {
        self.console_key(self.keycode_for(scancode, fallback as u16))
    }

    /// The key that `code` is for the in-kernel console: `Unknown` for none, while a
    /// client has the device to itself, and for one that SysRq takes. Drivers ask
    /// before they dispatch the event, since a key that is down when SysRq comes
    /// is released for the console too, and tell the console after it.
    pub fn console_key(&self, code: u16) -> crate::KeyCode {
        let g = self.inner.lock();
        let hidden = g.grab.is_some() || (self.sysrq.takes(code) && !g.state.key.get(code));
        if code == key::KEY_RESERVED || hidden {
            return crate::KeyCode::Unknown;
        }
        crate::KeyCode::from_evdev(code)
    }

    /// `EVIOCSABS`: replace an axis's value and range.
    pub fn set_abs(&self, axis: u16, value: i32, info: crate::AxisInfo) {
        let mut g = self.inner.lock();
        if let Some(slot) = g.state.abs.get_mut(usize::from(axis)) {
            *slot = value;
        }
        match g.abs_info.iter_mut().find(|(code, _)| *code == axis) {
            Some((_, current)) => *current = info,
            None => g.abs_info.push((axis, info)),
        }
    }
}

// ── Reader ────────────────────────────────────────────────────────────────────

/// An evdev reader handle attached to one `DeviceNode`.
///
/// Multiple readers can be attached to the same device; each has
/// its own ring and sees a fan-out of all dispatched events
/// (Linux per-client rings, #4139) — readers never steal each
/// other's events, and overflow drops per client with
/// SYN_DROPPED.
///
/// Analogous to Linux `struct evdev_client` (`evdev.c:36`).
pub struct Reader {
    node: Arc<DeviceNode>,
    slot: usize,
    readiness: Arc<Readiness>,
    /// Names this open for good, where `slot` is reused: what uploaded force-
    /// feedback effects are held under (Linux uses the `struct file`).
    client_id: u64,
}

/// Source of [`Reader::client_id`].
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// A grab request refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GrabError {
    /// The device is already grabbed (`-EBUSY`), by this client or another.
    Busy,
    /// This client does not hold the grab it wants to drop (`-EINVAL`).
    NotHeld,
}

impl core::fmt::Debug for Reader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("device", &self.node.id)
            .field("slot", &self.slot)
            .finish()
    }
}

impl Reader {
    fn new(node: Arc<DeviceNode>) -> Self {
        let (slot, readiness) = node.alloc_client();
        node.readers.fetch_add(1, Ordering::AcqRel);
        Self {
            node,
            slot,
            readiness,
            client_id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// An id no other open, past or present, has.
    pub fn client_id(&self) -> u64 {
        self.client_id
    }

    /// The device this reader is attached to.
    pub fn node(&self) -> &Arc<DeviceNode> {
        &self.node
    }

    /// Non-blocking poll: returns the oldest event or `None` if the ring
    /// is empty. Returns `None` permanently once the device is removed
    /// and the ring is drained.
    pub fn poll_event(&self) -> Option<EvdevEvent> {
        self.node.inner.lock().client(self.slot)?.pop()
    }

    /// [`Reader::poll_event`] for a file (`evdev_fetch_next_event`): only
    /// events of a frame whose `SYN_REPORT` has arrived.
    pub fn read_event(&self) -> Option<EvdevEvent> {
        let mut g = self.node.inner.lock();
        let client = g.client(self.slot).filter(|c| c.complete != 0)?;
        client.pop()
    }

    /// Non-destructive check: `true` iff the ring has at least one
    /// event pending. Used by `poll_readiness()` to avoid draining the
    /// ring as a side-effect of checking.
    pub fn has_pending(&self) -> bool {
        self.node
            .inner
            .lock()
            .client(self.slot)
            .is_some_and(|c| !c.ring.is_empty())
    }

    /// Is the underlying device still alive?
    pub fn is_valid(&self) -> bool {
        self.node.is_alive()
    }

    /// Async blocking wait. Returns the next event as soon as one
    /// arrives, or `None` if the device was removed.
    ///
    /// Ref: Linux `evdev_read` wait_event_interruptible (`evdev.c:441`).
    pub fn wait_event_async(&self) -> WaitEventFuture<'_> {
        WaitEventFuture { reader: self }
    }

    /// This client's poll level: readable while its ring holds an event,
    /// writable while the device exists, hung up afterwards (`evdev_poll`).
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// `EVIOCGRAB(1)`: from here on only this client gets the device's
    /// events. Linux refuses a second grab even from the holder.
    pub fn grab(&self) -> Result<(), GrabError> {
        let mut g = self.node.inner.lock();
        if g.grab.is_some() {
            return Err(GrabError::Busy);
        }
        g.grab = Some(self.slot);
        Ok(())
    }

    /// `EVIOCGRAB(0)`.
    pub fn ungrab(&self) -> Result<(), GrabError> {
        let mut g = self.node.inner.lock();
        if g.grab != Some(self.slot) {
            return Err(GrabError::NotHeld);
        }
        g.grab = None;
        drop(g);
        self.node.show_console_leds();
        Ok(())
    }

    /// `evdev_revoke`: this client gets no more events and drops its grab.
    pub fn revoke(&self) {
        let mut g = self.node.inner.lock();
        let held = g.grab == Some(self.slot);
        if held {
            g.grab = None;
        }
        if let Some(client) = g.client(self.slot) {
            client.revoked = true;
            client.ring.clear();
            client.complete = 0;
            client.readiness.set(HUNG_UP, READABLE | WRITABLE);
        }
        drop(g);
        if held {
            self.node.show_console_leds();
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.node
            .inner
            .lock()
            .client(self.slot)
            .is_some_and(|c| c.revoked)
    }

    /// Put a just-opened client on `clock`, restamping what it inherited
    /// from the backlog.
    pub fn start_on_clock(&self, clock: EventClock) {
        let mut g = self.node.inner.lock();
        if let Some(client) = g.client(self.slot) {
            let from = client.clock.offset_ns();
            for ev in client.ring.iter_mut() {
                ev.time = clock.stamp(ev.time.saturating_add_signed(-from));
            }
            client.clock = clock;
        }
    }

    /// `evdev_set_clk_type`: "Flush pending events and queue SYN_DROPPED
    /// event, but only if the queue is not empty."
    pub fn set_clock(&self, clock: EventClock) {
        let mut g = self.node.inner.lock();
        if let Some(client) = g.client(self.slot) {
            if client.clock != clock {
                client.clock = clock;
                client.restart_stream();
            }
        }
    }

    /// `evdev_set_mask` for a type [`mask_code_count`] covers.
    pub fn set_mask(&self, type_: u16, mask: CapBitmap) {
        let mut g = self.node.inner.lock();
        if let Some(client) = g.client(self.slot) {
            match client.masks.iter_mut().find(|(t, _)| *t == type_) {
                Some((_, current)) => *current = mask,
                None => client.masks.push((type_, mask)),
            }
        }
    }

    /// The mask set for `type_`; `None` while everything passes.
    pub fn mask(&self, type_: u16) -> Option<CapBitmap> {
        self.node
            .inner
            .lock()
            .client(self.slot)
            .and_then(|c| c.mask(type_).cloned())
    }

    /// `evdev_handle_get_val`: the current state bitmap of `type_`
    /// (key, LED, sound or switch), read together with dropping this
    /// client's queued events of that type, which it already reflects.
    /// `None` for any other type.
    pub fn sync_state(&self, type_: EventType) -> Option<CapBitmap> {
        let mut g = self.node.inner.lock();
        let bits = match type_ {
            EventType::Key => g.state.key.clone(),
            EventType::Sw => g.state.sw.clone(),
            EventType::Snd => g.state.snd.clone(),
            EventType::Led => {
                let mut bits = CapBitmap::new();
                bits.words[0] = u64::from(self.node.led_state());
                bits
            }
            _ => return None,
        };
        if let Some(client) = g.client(self.slot) {
            client.flush_type(type_);
        }
        Some(bits)
    }

    /// `evdev_queue_syn_dropped`: a state copy failed after the matching
    /// events were flushed, so the client has to resynchronise.
    pub fn queue_syn_dropped(&self) {
        if let Some(client) = self.node.inner.lock().client(self.slot) {
            client.queue_syn_dropped();
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // For in-kernel readers and drivers without effect memory. Where the
        // driver has to be told, whoever drops the reader calls
        // [`FfDevice::disown`] and then [`FfDevice::flush_closed`] before.
        if let Some(ff) = self.node.ff() {
            ff.abandon(self.client_id);
        }
        self.node.release_client(self.slot);
        self.node.readers.fetch_sub(1, Ordering::AcqRel);
        if let Some(output) = &self.node.outputs.event {
            output.client_closed();
        }
    }
}

/// Future that resolves to the next `EvdevEvent` from a `Reader`.
pub struct WaitEventFuture<'a> {
    reader: &'a Reader,
}

impl core::fmt::Debug for WaitEventFuture<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WaitEventFuture").finish_non_exhaustive()
    }
}

impl core::future::Future for WaitEventFuture<'_> {
    type Output = Option<EvdevEvent>;

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.reader.node.poll_for_reader(self.reader.slot, cx)
    }
}

// ── Router ────────────────────────────────────────────────────────────────────

/// Event router — owns the table of registered devices.
///
/// Analogous to Linux `input_dev` list in `input.c` + the `input_handle`
/// list per device (`input.c:input_register_handler`).
pub struct Router {
    inner: SharedRegistryLock<RouterInner>,
    device_change: IrqSafeSpinLock<Option<DeviceChangeHook>>,
    /// What [`Self::set_leds`] said last.
    leds: AtomicU16,
}

/// Registration changes, delivered after the router lock is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceChange {
    Added,
    Removed,
}

/// A synchronous observer may query the router, but must not sleep or await.
pub type DeviceChangeHook = fn(&Router, DeviceId, DeviceChange);

struct RouterInner {
    devices: Vec<Arc<DeviceNode>>,
    next_id: u32,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub const fn new() -> Self {
        Self {
            inner: SharedRegistryLock::new(RouterInner {
                devices: Vec::new(),
                next_id: 1,
            }),
            device_change: IrqSafeSpinLock::new(None),
            leds: AtomicU16::new(0),
        }
    }

    /// Install the device publication observer before taking the initial
    /// device snapshot, so registrations during that snapshot are not lost.
    pub fn set_device_change_hook(&self, hook: DeviceChangeHook) {
        *self.device_change.lock() = Some(hook);
    }

    fn notify_device_change(&self, id: DeviceId, change: DeviceChange) {
        let hook = *self.device_change.lock();
        if let Some(hook) = hook {
            hook(self, id, change);
        }
    }

    /// Register a new input device with the given capability set.
    /// Returns a `(DeviceId, Arc<DeviceNode>)` pair; the caller
    /// (driver) retains the `Arc` and calls `node.dispatch()` from
    /// its IRQ handler.
    pub fn register_device(&self, caps: DeviceCaps) -> (DeviceId, Arc<DeviceNode>) {
        self.register_device_with(caps, DeviceOutputs::default())
    }

    /// [`Router::register_device`] for a device that takes output.
    ///
    /// Whatever protection domain the driver is in, the device, its published
    /// names and its nodes are shared memory. `outputs` are called from any
    /// domain, so the driver builds them shared.
    pub fn register_device_with(
        &self,
        caps: DeviceCaps,
        outputs: DeviceOutputs,
    ) -> (DeviceId, Arc<DeviceNode>) {
        if let Some(event) = &outputs.event {
            narf_memory::debug_assert_shared(&**event);
        }
        let caps = shared_clone(&caps);
        // For what the observer publishes, too.
        let _shared = SharedAllocScope::enter();
        let (id, node) = {
            let mut g = self.inner.lock();
            let id = DeviceId(g.next_id);
            g.next_id += 1;
            let node = Arc::new(DeviceNode::new(id, caps, outputs));
            g.devices.push(Arc::clone(&node));
            (id, node)
        };
        mousedev::joined(&node);
        // `kbd_start`: a new keyboard shows what the others do.
        node.show_leds(u16::MAX, self.leds.load(Ordering::Acquire));
        self.notify_device_change(id, DeviceChange::Added);
        (id, node)
    }

    /// Remove a device by id. Calls `DeviceNode::remove` (synthesises
    /// SYN_DROPPED + wakes readers) and drops the router's reference.
    pub fn unregister_device(&self, id: DeviceId) {
        let removed = {
            let mut g = self.inner.lock();
            g.devices
                .iter()
                .position(|n| n.id == id)
                .map(|pos| g.devices.remove(pos))
        };
        if let Some(node) = removed {
            node.remove();
            mousedev::left(&node);
            self.notify_device_change(id, DeviceChange::Removed);
            // Only now, or the next device's nodes could get the names of
            // ones that are still published.
            if let Some(joystick) = &node.joystick {
                joystick.release_number();
            }
            if let Some(mouse) = &node.mouse {
                mouse.release_number();
            }
        }
    }

    /// Open a `Reader` on an existing device. Returns `None` if the
    /// device id is not found or is already dead.
    pub fn open_reader(&self, id: DeviceId) -> Option<Reader> {
        let g = self.inner.lock();
        let reader = g
            .devices
            .iter()
            .find(|n| n.id == id && n.is_alive())
            .map(|n| Reader::new(Arc::clone(n)))?;
        drop(g);
        if let Some(output) = &reader.node.outputs.event {
            output.client_opened();
        }
        Some(reader)
    }

    /// Dispatch one event to the node identified by `id`. Silently
    /// ignores unknown ids (device may have been unregistered).
    pub fn dispatch(&self, id: DeviceId, ev: EvdevEvent) {
        let g = self.inner.lock();
        if let Some(node) = g.devices.iter().find(|n| n.id == id) {
            // Release lock before dispatch (dispatch may internally
            // take the node's inner lock).
            let node = Arc::clone(node);
            drop(g);
            node.dispatch(ev);
        }
    }

    /// Return the number of registered (live) devices.
    pub fn device_count(&self) -> usize {
        self.inner.lock().devices.len()
    }

    /// Snapshot the list of currently-registered live device ids.
    /// The returned vec is a point-in-time view; devices may be added
    /// or removed after this call returns. Used by `DevInputDir` to
    /// enumerate `/dev/input/event*` entries.
    pub fn device_ids(&self) -> Vec<DeviceId> {
        self.inner
            .lock()
            .devices
            .iter()
            .filter(|n| n.is_alive())
            .map(|n| n.id)
            .collect()
    }

    /// The registered device `id` names.
    pub fn node(&self, id: DeviceId) -> Option<Arc<DeviceNode>> {
        let g = self.inner.lock();
        let mut devices = g.devices.iter().filter(|n| n.is_alive());
        devices.find(|n| n.id == id).cloned()
    }

    /// Every registered device, for finding one by another of its names.
    pub fn nodes(&self) -> Vec<Arc<DeviceNode>> {
        let g = self.inner.lock();
        g.devices.iter().filter(|n| n.is_alive()).cloned().collect()
    }

    /// `kbd_propagate_led_state`: have the LEDs in `changed`, a bit for each
    /// `LED_*`, show `leds` on every keyboard, and on those that come.
    pub fn set_leds(&self, changed: u16, leds: u16) {
        self.leds.store(leds, Ordering::Release);
        for node in self.nodes() {
            node.show_leds(changed, leds);
        }
    }

    /// `input_dev_suspend`: a key that is down now "is unlikely to be still pressed
    /// when we resume", and its release may never come.
    pub fn release_keys(&self) {
        for node in self.nodes() {
            node.release_keys();
        }
    }

    /// Clone the capability set of a registered device, or `None` if the
    /// id is unknown or already removed.  Used by `InputEventFile`'s
    /// `EVIOCG*` ioctl handlers, which need the device's keybit/relbit/
    /// absbit/evbit to answer capability queries.
    pub fn caps(&self, id: DeviceId) -> Option<DeviceCaps> {
        self.inner
            .lock()
            .devices
            .iter()
            .find(|n| n.id == id && n.is_alive())
            .map(|n| n.current_caps())
    }

    /// Current LED bitmap of a registered device, or `None` if the
    /// id is unknown or already removed. Used by `EVIOCGLED`.
    pub fn led_state(&self, id: DeviceId) -> Option<u16> {
        self.inner
            .lock()
            .devices
            .iter()
            .find(|n| n.id == id && n.is_alive())
            .map(|n| n.led_state())
    }

    /// Input-core device-state snapshot of a registered
    /// device, or `None` if unknown/removed. Used by the
    /// `EVIOCGKEY`/`GSW`/`GSND`/`GABS`/`GMTSLOTS` handlers.
    pub fn device_state(&self, id: DeviceId) -> Option<DeviceState> {
        self.inner
            .lock()
            .devices
            .iter()
            .find(|n| n.id == id && n.is_alive())
            .map(|n| n.device_state())
    }

    /// `EVIOCSREP` sink: set a device's autorepeat delay/period.
    /// `false` when the id is unknown or already removed.
    pub fn set_rep(&self, id: DeviceId, delay_ms: u32, period_ms: u32) -> bool {
        let node = self
            .inner
            .lock()
            .devices
            .iter()
            .find(|n| n.id == id && n.is_alive())
            .cloned();
        match node {
            Some(n) => {
                n.set_rep(delay_ms, period_ms);
                true
            }
            None => false,
        }
    }
}

impl core::fmt::Debug for Router {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Router").finish_non_exhaustive()
    }
}

// ── Global router ─────────────────────────────────────────────────────────────

/// Global input event router. Drivers call `ROUTER.dispatch()`;
/// consumers call `ROUTER.open_reader()`.
pub static ROUTER: Router = Router::new();

// ── Autorepeat ────────────────────────────────────────────────────────────────

/// `dev->timer`, one for every device of [`ROUTER`].
static REPEAT_TIMER: TimerList = TimerList::new(repeat_timer, 0);

fn repeat_timer(_: TimerRef) {
    let next = ROUTER
        .nodes()
        .iter()
        .filter_map(|node| node.repeat_key())
        .min();
    if let Some(at) = next {
        arm_repeat_timer(at);
    }
}

/// Have [`repeat_timer`] run at `at` or before.
fn arm_repeat_timer(at: u64) {
    // SAFETY: a static is never freed.
    unsafe { timer_reduce(&REPEAT_TIMER, at) };
}

// ── Re-export abs constants from the existing narf-input namespace ────────────

/// `EV_ABS` axis codes — re-export from the existing `narf_input::abs` module
/// so callers of this module have a single import path.
pub mod abs {
    pub use crate::abs::*;
}

// ── Driver dispatch helpers ───────────────────────────────────────────────────

/// Convenience helper for keyboard drivers: dispatch an `EV_KEY` press or
/// release to the given `DeviceNode`. A `EV_SYN SYN_REPORT` frame end is
/// appended automatically.
///
/// Used by `drivers/input/src/i8042.rs` and test smokes.
pub fn dispatch_key_to_node(node: &DeviceNode, code: u16, pressed: bool) {
    // Monotonic NANOSECONDS, matching `pack_linux_event`'s timeval split.
    // NOT `now_cycles()` (raw TSC): libinput derives pointer velocity from the
    // dt between consecutive events, and cycles (~3.3e9/s) packed as ns make
    // every dt ~3.3x too large, velocity ~3.3x too small, so the pointer-accel
    // curve maps real motion to ~0 px and the compositor's pointer never moves.
    let now = narf_time::monotonic_ns();
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Key,
        code,
        value: if pressed { 1 } else { 0 },
    });
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Keyboard helper with raw scancode: dispatch `EV_MSC MSC_SCAN`
/// (value = the raw make code) immediately before the `EV_KEY`
/// in the same frame, as Linux atkbd/hid do, then SYN_REPORT.
/// Keymap-from-scancode tools read the MSC_SCAN; consumers that
/// do not know it ignore it within the frame.
///
/// The node's keymap decides the keycode, so a remap through
/// `EVIOCSKEYCODE` takes effect here; `code` stands for a scancode the
/// keymap has no row for. A scancode that maps to nothing (`KEY_RESERVED`,
/// or past `KEY_MAX`) reports only its `MSC_SCAN`: that is how a user finds
/// out which scancode an unknown key sends.
pub fn dispatch_key_with_scan_to_node(node: &DeviceNode, code: u16, pressed: bool, scan: u32) {
    let now = narf_time::monotonic_ns();
    let fallback = code;
    let code = node.keycode_for(scan, fallback);
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Msc,
        code: msc::MSC_SCAN,
        value: scan as i32,
    });
    // A key remapped while down was released then, under its old code.
    let known = pressed || node.is_key_down(code);
    if known && code != key::KEY_RESERVED && code <= key::KEY_MAX {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            // A keyboard that repeats a held key by itself sends it again.
            value: match (pressed, node.is_key_down(code)) {
                (false, _) => 0,
                (true, false) => 1,
                (true, true) => 2,
            },
        });
        if pressed {
            node.settle_press(scan, fallback, code);
        }
    }
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Convenience helper for switch drivers (lid/tablet/dock): dispatch an
/// `EV_SW` state change to the given `DeviceNode`, followed by
/// `EV_SYN SYN_REPORT` (Linux `input_report_switch` + `input_sync`).
/// The node's switch state is what `EVIOCGSW` later reads back, so a
/// consumer joining late sees the primed state, not just transitions.
pub fn dispatch_sw_to_node(node: &DeviceNode, code: u16, on: bool) {
    let now = narf_time::monotonic_ns();
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Sw,
        code,
        value: if on { 1 } else { 0 },
    });
    node.dispatch(EvdevEvent::syn_report(now));
}

pub fn dispatch_abs_to_node(node: &DeviceNode, code: u16, value: i32) {
    let now = narf_time::monotonic_ns();
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Abs,
        code,
        value,
    });
}

pub fn dispatch_syn_report_to_node(node: &DeviceNode) {
    node.dispatch(EvdevEvent::syn_report(narf_time::monotonic_ns()));
}

/// Convenience helper for mouse drivers: dispatch `EV_REL REL_X` / `REL_Y`
/// deltas to the given `DeviceNode`, skipping zero axes.  A `EV_SYN
/// SYN_REPORT` frame end is appended.
///
/// Used by `drivers/input/src/i8042_mouse.rs` and test smokes.
pub fn dispatch_rel_to_node(node: &DeviceNode, dx: i32, dy: i32) {
    // Monotonic NANOSECONDS, matching `pack_linux_event`'s timeval split.
    // NOT `now_cycles()` (raw TSC): libinput derives pointer velocity from the
    // dt between consecutive events, and cycles (~3.3e9/s) packed as ns make
    // every dt ~3.3x too large, velocity ~3.3x too small, so the pointer-accel
    // curve maps real motion to ~0 px and the compositor's pointer never moves.
    let now = narf_time::monotonic_ns();
    if dx != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_X,
            value: dx,
        });
    }
    if dy != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_Y,
            value: dy,
        });
    }
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Dispatch one `EV_REL` axis delta (`REL_WHEEL`, `REL_HWHEEL`, …)
/// plus its `SYN_REPORT` frame end to `node`; a zero delta is
/// skipped entirely, frame included.
pub fn dispatch_rel_axis_to_node(node: &DeviceNode, code: u16, value: i32) {
    if value == 0 {
        return;
    }
    let now = narf_time::monotonic_ns();
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Rel,
        code,
        value,
    });
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Dispatch a full pointer frame — relative motion **plus** button
/// transitions — to `node` as a single evdev frame (one `SYN_REPORT`),
/// matching how a real mouse packet is reported. `btn_changes` carries
/// `(EV_KEY code, pressed)` for each button whose state changed this
/// packet (drivers must emit on edges only, like Linux). A fully-empty
/// frame (no motion, no button change) is skipped so idle packets don't
/// spam consumers.
///
/// Used by `drivers/input/src/i8042_mouse.rs` so the compositor sees
/// clicks, not just motion.
pub fn dispatch_pointer_to_node(node: &DeviceNode, dx: i32, dy: i32, btn_changes: &[(u16, bool)]) {
    if dx == 0 && dy == 0 && btn_changes.is_empty() {
        return;
    }
    // Monotonic NANOSECONDS, matching `pack_linux_event`'s timeval split.
    // NOT `now_cycles()` (raw TSC): libinput derives pointer velocity from the
    // dt between consecutive events, and cycles (~3.3e9/s) packed as ns make
    // every dt ~3.3x too large, velocity ~3.3x too small, so the pointer-accel
    // curve maps real motion to ~0 px and the compositor's pointer never moves.
    let now = narf_time::monotonic_ns();
    if dx != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_X,
            value: dx,
        });
    }
    if dy != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_Y,
            value: dy,
        });
    }
    for &(code, pressed) in btn_changes {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: if pressed { 1 } else { 0 },
        });
    }
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Dispatch a full pointer frame — relative motion, wheel deltas,
/// **plus** button transitions — to `node` as a single evdev frame
/// (one `SYN_REPORT`), matching how a real 4-byte PS/2 packet is
/// reported. `wheel` is the `EV_REL REL_WHEEL` delta (vertical
/// scroll), `hwheel` the `EV_REL REL_HWHEEL` delta (horizontal
/// scroll, Explorer 4.0 tilt). A fully-empty frame (no motion, no
/// wheel, no button change) is skipped so idle packets don't spam
/// consumers.
///
/// Used by `drivers/input/src/i8042_mouse.rs` so the compositor
/// sees wheel scrolls, not just motion and clicks.
pub fn dispatch_pointer_wheel_to_node(
    node: &DeviceNode,
    dx: i32,
    dy: i32,
    wheel: i32,
    hwheel: i32,
    btn_changes: &[(u16, bool)],
) {
    if dx == 0 && dy == 0 && wheel == 0 && hwheel == 0 && btn_changes.is_empty() {
        return;
    }
    // Monotonic NANOSECONDS — see the note in
    // `dispatch_pointer_to_node`.
    let now = narf_time::monotonic_ns();
    if dx != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_X,
            value: dx,
        });
    }
    if dy != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_Y,
            value: dy,
        });
    }
    if wheel != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_WHEEL,
            value: wheel,
        });
    }
    if hwheel != 0 {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Rel,
            code: rel::REL_HWHEEL,
            value: hwheel,
        });
    }
    for &(code, pressed) in btn_changes {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: if pressed { 1 } else { 0 },
        });
    }
    node.dispatch(EvdevEvent::syn_report(now));
}

/// Dispatch one Synaptics absolute-pointer frame — absolute
/// `ABS_X`/`ABS_Y` position (when `moved`), `ABS_PRESSURE`,
/// `BTN_TOUCH` on hysteresis edges, button transitions — to `node`
/// as a single evdev frame with one `SYN_REPORT`. This is how a
/// PS/2 Synaptics pad in absolute mode reports (Linux
/// `synaptics_process_packet`: `ABS_X`, `ABS_Y` inverted, `z > 30`
/// / `z < 25` for `BTN_TOUCH`, pressure on every packet). The
/// pressure event is emitted on every call: absolute mode streams
/// packets continuously while the finger is near the pad, and the
/// pressure value is the liveness signal.
pub fn dispatch_synaptics_abs_to_node(
    node: &DeviceNode,
    abs_x: i32,
    abs_y: i32,
    pressure: i32,
    moved: bool,
    touch: Option<bool>,
    btn_changes: &[(u16, bool)],
) {
    // Monotonic NANOSECONDS — see the note in `dispatch_pointer_to_node`.
    let now = narf_time::monotonic_ns();
    if moved {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Abs,
            code: abs::ABS_X,
            value: abs_x,
        });
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Abs,
            code: abs::ABS_Y,
            value: abs_y,
        });
    }
    node.dispatch(EvdevEvent {
        time: now,
        type_: EventType::Abs,
        code: abs::ABS_PRESSURE,
        value: pressure,
    });
    if let Some(pressed) = touch {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code: key::BTN_TOUCH,
            value: if pressed { 1 } else { 0 },
        });
    }
    for &(code, pressed) in btn_changes {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: if pressed { 1 } else { 0 },
        });
    }
    node.dispatch(EvdevEvent::syn_report(now));
}

// ── Multi-touch (slot protocol B) frame dispatch ────────────────────────────

/// One contact's state in a multi-touch frame, already resolved to an
/// MT slot by the producing driver (which owns the wire contact-id →
/// slot mapping for its transport).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MtContactUpdate {
    /// MT slot index (`ABS_MT_SLOT` value), `<` the device's slot count.
    pub slot: usize,
    /// `true` while the contact is down in this frame.
    pub active: bool,
    /// Wire contact identifier, reported as `ABS_MT_TRACKING_ID` while
    /// the contact is active. Ignored on release (the protocol reports
    /// `-1` for a released slot regardless of the id).
    pub tracking_id: i32,
    pub x: i32,
    pub y: i32,
    /// Contact pressure when the device reports it (`ABS_MT_PRESSURE`).
    pub pressure: Option<i32>,
    /// Contact width / touch major when the device reports it
    /// (`ABS_MT_TOUCH_MAJOR`, e.g. Goodix Berlin `w`). `None` when the
    /// device does not report a major (the emitter then sends nothing
    /// for the axis, as with pressure).
    pub touch_major: Option<i32>,
    /// Contact height / touch minor (`ABS_MT_TOUCH_MINOR`),
    /// same contract as `touch_major`.
    pub touch_minor: Option<i32>,
    /// Hover distance (`ABS_MT_DISTANCE`: 0 = touching, 1 =
    /// hovering in range). `Some` only when the producing device
    /// carries the `HOVERING` quirk and the descriptor exposes an
    /// In Range field; `None` elsewhere, and the emitter then
    /// sends nothing for the axis. A hovering contact is `active`
    /// with `distance == Some(1)` — the slot stays alive through
    /// hover, mirroring Linux `mt_process_slot`.
    pub distance: Option<i32>,
    /// Tool type for this contact (`ABS_MT_TOOL_TYPE`, Linux
    /// `MT_TOOL_FINGER` / `MT_TOOL_PEN` / `MT_TOOL_PALM`,
    /// `include/uapi/linux/input-event-codes.h`). `Some` when the
    /// producer distinguishes the tool (RMI4 / Elan finger
    /// pumps); `None` when it does not, and the emitter then
    /// sends nothing for the axis — Linux
    /// `input_mt_report_slot_state` likewise reports the tool
    /// type only when the device declares the axis.
    pub tool_type: Option<i32>,
}

#[derive(Copy, Clone, Debug, Default)]
struct MtSlotState {
    tracking_id: Option<i32>,
    x: i32,
    y: i32,
    pressure: Option<i32>,
    touch_major: Option<i32>,
    touch_minor: Option<i32>,
    distance: Option<i32>,
    /// Last tool type reported for this slot (`ABS_MT_TOOL_TYPE`),
    /// `None` when the producer carries none. The emitter re-sends
    /// the axis when a held contact's tool type changes (Linux
    /// `input_mt_report_slot_state` assigns a new tracking id and
    /// re-reports the tool type on a tool change).
    tool_type: Option<i32>,
    /// Contact age: the sequence number stamped when this contact
    /// went down (`MtEvdevState::next_age`). The live slot with the
    /// smallest age is the oldest contact and drives the
    /// single-touch compatibility axes (Linux
    /// `input_mt_report_pointer_emulation`, which picks the contact
    /// whose tracking id was issued earliest). Age is stamped by
    /// this emitter, not derived from the producer's tracking ids,
    /// so it stays correct for producers whose ids are not
    /// issuance-ordered (e.g. slot-index ids) and across the
    /// `TRKID_MAX` wrap.
    age: u64,
}

/// Optional per-frame tail for drivers whose Linux counterpart
/// reports frame-level axes/keys in the same `SYN_REPORT` as the
/// MT slots (Synaptics `synaptics_process_packet` tail,
/// `drivers/input/mouse/synaptics.c` v7.4-rc5): the frame pressure,
/// the pad-reported finger count for `BTN_TOOL_*`, the hysteresis
/// touch state, and the single-touch position. Every field is
/// `None` by default, which keeps the emitter's standing rules
/// (oldest live contact for `ABS_X/Y`, "any contact down" for
/// `BTN_TOUCH`, live-slot count for the tool keys, no
/// `ABS_PRESSURE`); a `Some` field overrides just that rule for
/// the frame.
#[derive(Copy, Clone, Debug, Default)]
pub struct MtFrameTail {
    /// `ABS_PRESSURE` for the frame, emitted on change only
    /// (the emitter keeps the last emitted value).
    pub pressure: Option<i32>,
    /// Finger count for `BTN_TOOL_*` — the pad-reported count,
    /// which may exceed the live slot count (image-sensor pads
    /// track up to 5 fingers in 2 slots; Linux
    /// `input_mt_report_finger_count`).
    pub tool_finger_count: Option<u8>,
    /// `BTN_TOUCH` state from the `z` hysteresis (`z > 30` on,
    /// `z < 25` off, held between).
    pub touch: Option<bool>,
    /// Single-touch position override (Linux: the SGM contact,
    /// not the oldest live contact). Only when the frame carries a
    /// live pointer contact (`num_fingers > 0`); `None` when the
    /// frame has none, so no `ABS_X/Y` is reported for it.
    pub primary: Option<(i32, i32)>,
    /// Extra integrated buttons (`BTN_SIDE`, `BTN_EXTRA`,
    /// `BTN_FORWARD`) for this frame — the RMI4 F$30 4th-6th
    /// mapped buttons (Linux `rmi_f30_attention` reports every
    /// mapped line in the same sync as the contacts). `None`
    /// holds the previous extra-button state.
    pub extra_buttons: Option<[bool; 3]>,
}

/// Stateful slot-protocol-B emitter shared by every multi-touch
/// producer (I2C-HID PTP / touchscreen today, USB HID when that lane
/// adopts it). The producer owns contact-id → slot allocation; this
/// state owns the evdev wire rules:
///
/// * per changed slot: `ABS_MT_SLOT`, `ABS_MT_TRACKING_ID` (the id on
///   down, `-1` on release), `ABS_MT_POSITION_X/Y`, optional
///   `ABS_MT_PRESSURE` / `ABS_MT_TOUCH_MAJOR` / `ABS_MT_DISTANCE`
///   (hover distance, only when the update carries it) /
///   `ABS_MT_TOOL_TYPE` (only when the update carries a tool type
///   and the node declares the axis) — unchanged values are not
///   re-sent;
/// * single-touch compatibility: `ABS_X`/`ABS_Y` follow the
///   oldest live contact and `BTN_TOUCH` tracks "any contact
///   down", exactly the shape libinput's touchpad/touchscreen paths
///   consume — Linux `input_mt_report_pointer_emulation`
///   (`drivers/input/input-mt.c`, torvalds/linux v7.4-rc5) reports
///   `ABS_X`/`ABS_Y` from the contact whose tracking id was issued
///   earliest, not from the lowest-numbered live slot — unless the
///   frame carries an [`MtFrameTail`], whose `primary` / `touch`
///   fields override those two rules (Linux
///   `synaptics_process_packet` tail: the SGM contact's position,
///   the `z` hysteresis);
/// * declared `BTN_TOOL_FINGER` through `BTN_TOOL_QUINTTAP` reflect exactly
///   one through five live contacts, with edge-only updates — or the
///   tail's pad-reported finger count when one is given, which may
///   exceed the live slot count (the Synaptics SGM count and the
///   Elantech semi-MT hardware count both ride here); nodes without
///   these capabilities (touchscreens) do not receive these keys;
/// * an optional tail `pressure` rides as frame `ABS_PRESSURE`,
///   emitted on change only;
/// * the device's integrated buttons ride as `BTN_LEFT`/`BTN_RIGHT`/
///   `BTN_MIDDLE` edge transitions (PTP clickpads, RMI4 F$30);
/// * exactly one `SYN_REPORT` terminates a frame that emitted
///   anything; a no-change frame emits nothing.
///
/// Deliberate divergence from Linux (issue #2850):
/// `elan_report_mt_slot` + `input_mt_report_slot_state` re-emit
/// every slot every frame (`hid-elan.c:272-280`, `:319-357` at
/// v7.4-rc5), while this emitter suppresses slots whose
/// id/position/pressure did not change and emits nothing for a
/// no-change frame. The emitted state is identical — only the
/// event-stream volume differs — so the dedupe stays as a
/// deliberate, documented divergence rather than a per-driver
/// fix; changing it would alter the event stream of every MT
/// producer sharing this emitter.
///
/// Ref: Linux `Documentation/input/multi-touch-protocol.txt` (type B).
#[derive(Clone, Debug)]
pub struct MtEvdevState {
    slots: Vec<MtSlotState>,
    btn_touch: bool,
    finger_count: usize,
    btn_left: bool,
    btn_right: bool,
    btn_middle: bool,
    /// Latched `BTN_SIDE` / `BTN_EXTRA` / `BTN_FORWARD` states
    /// from the frame tail's `extra_buttons`.
    btn_extra: [bool; 3],
    /// Next contact-age sequence number to stamp (see `MtSlotState::age`).
    next_age: u64,
    /// Last `ABS_X`/`ABS_Y` actually reported (the tail override
    /// when one was given, else the oldest live contact); `None`
    /// when no position is currently reported.
    last_primary: Option<(i32, i32)>,
    /// Last frame `ABS_PRESSURE` from a tail, for change gating.
    last_tail_pressure: Option<i32>,
}

impl MtEvdevState {
    /// State for a device with `max_slots` MT slots. `0` is clamped to
    /// 1 so a malformed profile cannot produce a permanently-dead node.
    pub fn new(max_slots: usize) -> Self {
        Self {
            slots: alloc::vec![MtSlotState::default(); max_slots.max(1)],
            btn_touch: false,
            finger_count: 0,
            btn_left: false,
            btn_right: false,
            btn_middle: false,
            btn_extra: [false; 3],
            next_age: 0,
            last_primary: None,
            last_tail_pressure: None,
        }
    }

    /// Number of live contacts after the frames dispatched so far.
    pub fn active_contacts(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.tracking_id.is_some())
            .count()
    }

    /// Currently latched integrated-button states, for callers
    /// that must dispatch a frame without button information
    /// (sticky-finger expiry): passing these back keeps the
    /// buttons untouched, as Linux `mt_release_contacts` does.
    pub fn button_states(&self) -> (bool, bool) {
        (self.btn_left, self.btn_right)
    }

    /// Dispatch one decoded frame. `button_primary` / `button_secondary`
    /// / `button_middle` are the device's integrated button states for
    /// this frame (PTP clickpad buttons, RMI4 F$30 mapped buttons;
    /// `false` for pure touchscreens). Returns the number of non-SYN
    /// events emitted. Equivalent to [`dispatch_frame_with_tail`] with
    /// no tail: the standing single-touch / tool-key rules apply.
    pub fn dispatch_frame(
        &mut self,
        node: &DeviceNode,
        updates: &[MtContactUpdate],
        button_primary: bool,
        button_secondary: bool,
        button_middle: bool,
    ) -> usize {
        self.dispatch_frame_with_tail(
            node,
            updates,
            button_primary,
            button_secondary,
            button_middle,
            None,
        )
    }

    /// Dispatch one decoded frame with an optional [`MtFrameTail`]:
    /// frame-level axes/keys that ride in the same `SYN_REPORT` as
    /// the MT slots. A tail field overrides the corresponding
    /// standing rule for this frame only (`primary` for the
    /// single-touch position, `touch` for `BTN_TOUCH`,
    /// `tool_finger_count` for the `BTN_TOOL_*` count, `pressure`
    /// for frame `ABS_PRESSURE`, change-gated). Returns the number
    /// of non-SYN events emitted.
    pub fn dispatch_frame_with_tail(
        &mut self,
        node: &DeviceNode,
        updates: &[MtContactUpdate],
        button_primary: bool,
        button_secondary: bool,
        button_middle: bool,
        tail: Option<MtFrameTail>,
    ) -> usize {
        // Monotonic NANOSECONDS — see the note in
        // `dispatch_pointer_to_node`.
        let now = narf_time::monotonic_ns();
        let mut emitted = 0usize;
        let mut push = |type_: EventType, code: u16, value: i32| {
            node.dispatch(EvdevEvent {
                time: now,
                type_,
                code,
                value,
            });
            emitted += 1;
        };

        for u in updates {
            if u.slot >= self.slots.len() {
                continue;
            }
            let slot = &mut self.slots[u.slot];
            if u.active {
                let is_new = slot.tracking_id != Some(u.tracking_id);
                let moved = is_new || slot.x != u.x || slot.y != u.y;
                let pressure_changed = is_new || slot.pressure != u.pressure;
                let touch_major_changed = is_new || slot.touch_major != u.touch_major;
                let touch_minor_changed = is_new || slot.touch_minor != u.touch_minor;
                let distance_changed = is_new || slot.distance != u.distance;
                // The tool type is reported only when the producer
                // carries one and the node declares the axis (Linux
                // `input_mt_report_slot_state`: the tool type is
                // only reported if the corresponding absbit is set).
                let tool_type_changed = u.tool_type.is_some()
                    && node.caps.has(EventType::Abs, abs::ABS_MT_TOOL_TYPE)
                    && (is_new || slot.tool_type != u.tool_type);
                if !is_new
                    && !moved
                    && !pressure_changed
                    && !touch_major_changed
                    && !touch_minor_changed
                    && !distance_changed
                    && !tool_type_changed
                {
                    continue;
                }
                push(EventType::Abs, abs::ABS_MT_SLOT, u.slot as i32);
                if is_new {
                    push(EventType::Abs, abs::ABS_MT_TRACKING_ID, u.tracking_id);
                }
                if tool_type_changed {
                    // `tool_type_changed` implies `Some`, so this
                    // unwrap cannot fail.
                    push(EventType::Abs, abs::ABS_MT_TOOL_TYPE, u.tool_type.unwrap());
                }
                if moved {
                    push(EventType::Abs, abs::ABS_MT_POSITION_X, u.x);
                    push(EventType::Abs, abs::ABS_MT_POSITION_Y, u.y);
                }
                if pressure_changed {
                    if let Some(p) = u.pressure {
                        push(EventType::Abs, abs::ABS_MT_PRESSURE, p);
                    }
                }
                if touch_major_changed {
                    if let Some(m) = u.touch_major {
                        push(EventType::Abs, abs::ABS_MT_TOUCH_MAJOR, m);
                    }
                }
                if touch_minor_changed {
                    if let Some(m) = u.touch_minor {
                        push(EventType::Abs, abs::ABS_MT_TOUCH_MINOR, m);
                    }
                }
                if distance_changed {
                    if let Some(d) = u.distance {
                        push(EventType::Abs, abs::ABS_MT_DISTANCE, d);
                    }
                }
                // A new contact takes the next age stamp; a held
                // contact keeps the stamp it went down with, so the
                // oldest live contact never changes while it stays
                // down. `next_age` is a field of `self`, disjoint
                // from the borrowed `slot`, so this is borrow-safe.
                let age = if is_new {
                    let age = self.next_age;
                    self.next_age = self.next_age.wrapping_add(1);
                    age
                } else {
                    slot.age
                };
                *slot = MtSlotState {
                    tracking_id: Some(u.tracking_id),
                    x: u.x,
                    y: u.y,
                    pressure: u.pressure,
                    touch_major: u.touch_major,
                    touch_minor: u.touch_minor,
                    distance: u.distance,
                    tool_type: u.tool_type,
                    age,
                };
            } else if slot.tracking_id.is_some() {
                push(EventType::Abs, abs::ABS_MT_SLOT, u.slot as i32);
                push(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1);
                *slot = MtSlotState::default();
            }
        }

        // Single-touch compatibility axes follow the primary (oldest
        // live contact, or the tail's override — the SGM contact on
        // Synaptics AGM pads). A primary hand-off (release of the
        // oldest contact while a younger one stays down) re-reports
        // the new primary's position. `last_primary` is the last
        // position actually reported, so an override that matches the
        // previous frame stays silent like an unmoved slot.
        let primary_before = self.last_primary;
        let primary_after = match tail.and_then(|t| t.primary) {
            Some(p) => Some(p),
            None => self.primary_position(),
        };
        if primary_after != primary_before {
            self.last_primary = primary_after;
            if let Some((x, y)) = primary_after {
                push(EventType::Abs, abs::ABS_X, x);
                push(EventType::Abs, abs::ABS_Y, y);
            }
        }
        let touch_after = match tail.and_then(|t| t.touch) {
            Some(t) => t,
            None => primary_after.is_some(),
        };
        if touch_after != self.btn_touch {
            self.btn_touch = touch_after;
            push(
                EventType::Key,
                key::BTN_TOUCH,
                if touch_after { 1 } else { 0 },
            );
        }
        // Frame pressure from the tail (Linux `synaptics_process_packet`
        // tail: the SGM `z`), change-gated like the per-slot values.
        if let Some(p) = tail.and_then(|t| t.pressure) {
            if self.last_tail_pressure != Some(p) {
                self.last_tail_pressure = Some(p);
                push(EventType::Abs, abs::ABS_PRESSURE, p);
            }
        }
        // Emit only finger-count keys declared by this node. Touchscreens
        // share this emitter but do not acquire touchpad tool semantics.
        // The count is the tail's pad-reported count when one is given
        // (it may exceed the live slot count); else the live contacts.
        let finger_count = match tail.and_then(|t| t.tool_finger_count) {
            Some(n) => n as usize,
            None => self.active_contacts(),
        };
        if finger_count != self.finger_count {
            for (at, code) in [
                crate::btn::BTN_TOOL_FINGER,
                crate::btn::BTN_TOOL_DOUBLETAP,
                crate::btn::BTN_TOOL_TRIPLETAP,
                crate::btn::BTN_TOOL_QUADTAP,
                crate::btn::BTN_TOOL_QUINTTAP,
            ]
            .into_iter()
            .enumerate()
            {
                let down = finger_count == at + 1;
                if down != (self.finger_count == at + 1) && node.caps.has(EventType::Key, code) {
                    push(EventType::Key, code, i32::from(down));
                }
            }
            self.finger_count = finger_count;
        }
        if button_primary != self.btn_left {
            self.btn_left = button_primary;
            push(
                EventType::Key,
                key::BTN_LEFT,
                if button_primary { 1 } else { 0 },
            );
        }
        if button_secondary != self.btn_right {
            self.btn_right = button_secondary;
            push(
                EventType::Key,
                key::BTN_RIGHT,
                if button_secondary { 1 } else { 0 },
            );
        }
        if button_middle != self.btn_middle {
            self.btn_middle = button_middle;
            push(
                EventType::Key,
                key::BTN_MIDDLE,
                if button_middle { 1 } else { 0 },
            );
        }
        // Extra integrated buttons from the tail, edge-only and
        // only on nodes that declare the key (a node without the
        // cap never receives a button it did not advertise).
        if let Some(extra) = tail.and_then(|t| t.extra_buttons) {
            for (at, code) in [key::BTN_SIDE, key::BTN_EXTRA, key::BTN_FORWARD]
                .into_iter()
                .enumerate()
            {
                if extra[at] != self.btn_extra[at] && node.caps.has(EventType::Key, code) {
                    push(EventType::Key, code, i32::from(extra[at]));
                }
                self.btn_extra[at] = extra[at];
            }
        }

        if emitted > 0 {
            node.dispatch(EvdevEvent::syn_report(now));
        }
        emitted
    }

    /// Position of the primary contact for single-touch
    /// compatibility: the oldest live contact (smallest `age`
    /// stamp), matching Linux `input_mt_report_pointer_emulation`,
    /// which reports `ABS_X`/`ABS_Y` from the contact whose
    /// tracking id was issued earliest. Age stamps are unique per
    /// contact, so the minimum is unambiguous; a contact that
    /// lands later on a lower-numbered slot never steals the
    /// pointer from an older contact on a higher slot.
    fn primary_position(&self) -> Option<(i32, i32)> {
        self.slots
            .iter()
            .filter(|s| s.tracking_id.is_some())
            .min_by_key(|s| s.age)
            .map(|s| (s.x, s.y))
    }
}

/// Dispatch an absolute-pointer frame — absolute `ABS_X`/`ABS_Y` position
/// plus button transitions — to `node` as a single evdev frame. This is how a
/// QEMU virtio-tablet reports: libinput maps the raw absolute values onto the
/// output via the device's `EVIOCGABS` range and emits
/// `POINTER_MOTION_ABSOLUTE`, so the compositor's pointer (and clicks) sit at
/// the true host-pointer position rather than an accumulated relative guess.
/// `moved` selects whether the axes are (re-)sent this frame; a button-only
/// frame carries no motion.
pub fn dispatch_abs_pointer_to_node(
    node: &DeviceNode,
    abs_x: i32,
    abs_y: i32,
    moved: bool,
    btn_changes: &[(u16, bool)],
) {
    if !moved && btn_changes.is_empty() {
        return;
    }
    // Monotonic NANOSECONDS — see the note in `dispatch_pointer_to_node`.
    let now = narf_time::monotonic_ns();
    if moved {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Abs,
            code: abs::ABS_X,
            value: abs_x,
        });
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Abs,
            code: abs::ABS_Y,
            value: abs_y,
        });
    }
    for &(code, pressed) in btn_changes {
        node.dispatch(EvdevEvent {
            time: now,
            type_: EventType::Key,
            code,
            value: if pressed { 1 } else { 0 },
        });
    }
    node.dispatch(EvdevEvent::syn_report(now));
}
