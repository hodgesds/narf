// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HID-over-I2C keyboard pump glue.
//!
//! What this module does
//! ---------------------
//! Turns the per-report state produced by
//! [`narf_hid::keyboard::decode_input`] into evdev `EV_KEY` events on
//! a per-device [`DeviceNode`], with press (1) / release (0) /
//! autorepeat (2) derived by diffing against the previous report —
//! exactly the model the i8042 PS/2 driver uses, but sourced from a
//! HID Keyboard collection over I2C instead of scancode-set-1 bytes.
//!
//! This is the transport for the built-in keyboard on modern laptops
//! (ultrabooks / 2-in-1s / Surface / many Dell/HP/Lenovo), whose
//! keyboard attaches over I2C-HID (PNP0C50) rather than USB or a
//! legacy i8042 controller.
//!
//! Report diffing
//! --------------
//! HID keyboard input reports are *level* state, not events: each
//! report lists every key currently held (an 8-bit modifier bitmap +
//! up to N array slots of held usage ids). We keep the previous
//! decoded report and emit:
//!   - press   (value 1) for a usage/modifier newly held,
//!   - release (value 0) for one no longer held,
//!   - repeat  (value 2) for a usage still held across reports (Linux
//!     input-core auto-repeats at the driver level for keyboards),
//!
//! then one `EV_SYN SYN_REPORT` to close the frame.
//!
//! Consumer (Fn / media) row
//! -------------------------
//! Laptop Fn keys (volume, brightness, transport) come through a
//! separate Consumer Control collection; [`pump_consumer_report`]
//! diffs that report the same way and emits the corresponding
//! `KEY_VOLUMEUP` / `KEY_BRIGHTNESSUP` / … codes.
//!
//! Reference: `drivers/input/src/i8042.rs` for the keycode-emission
//! shape, and Linux `drivers/hid/hid-input.c` for the HID-usage →
//! evdev mapping model.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_hid::keyboard::{consumer_usage_to_keycode, hid_usage_to_keycode, DecodedKeyboardReport};
use narf_input::evdev::{key, msc, DeviceNode, EvdevEvent, EventType, Keymap};

/// Per-device keyboard state carried between reports. Owns the
/// previous decoded report so the pump can diff press/release/repeat.
#[derive(Clone, Debug, Default)]
pub struct KeyboardPumpState {
    /// Modifier bitmap from the previous report.
    prev_modifiers: u8,
    /// HID keyboard usages held in the previous report.
    prev_keys: Vec<u16>,
}

impl KeyboardPumpState {
    pub const fn new() -> Self {
        Self {
            prev_modifiers: 0,
            prev_keys: Vec::new(),
        }
    }
}

/// One emitted evdev key transition — `(KEY_* code, value)` where
/// value is 1=press, 0=release, 2=autorepeat. Returned by the
/// test-only diff helper; the live pump feeds these straight into a
/// `DeviceNode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeyEmit {
    pub code: u16,
    pub value: i32,
}

/// One key usage changing state, before the keymap turns it into a
/// keycode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct UsageEmit {
    /// `page << 16 | usage`, Linux hid-input's scancode (`usage->hid`): the
    /// `MSC_SCAN` value and what `EVIOCSKEYCODE` looks a key up by.
    scan: u32,
    /// As in [`KeyEmit`].
    value: i32,
}

const PAGE_KEYBOARD: u32 = 0x07;
const PAGE_CONSUMER: u32 = 0x0C;

const fn hid_scancode(page: u32, usage: u16) -> u32 {
    (page << 16) | usage as u32
}

/// The keycode a usage has before any `EVIOCSKEYCODE`.
fn default_keycode(scan: u32) -> Option<u16> {
    let usage = scan as u16;
    match scan >> 16 {
        PAGE_KEYBOARD => hid_usage_to_keycode(usage),
        PAGE_CONSUMER => consumer_usage_to_keycode(usage),
        _ => None,
    }
}

/// The transitions of `usages` whose keys have a keycode by default.
fn default_key_emits(usages: &[UsageEmit]) -> Vec<KeyEmit> {
    usages
        .iter()
        .filter_map(|e| {
            default_keycode(e.scan).map(|code| KeyEmit {
                code,
                value: e.value,
            })
        })
        .collect()
}

/// Diff `decoded` against `state`'s previous report and produce the
/// ordered list of `(KEY_* code, value)` transitions. Updates `state`
/// to hold `decoded` as the new baseline.
///
/// Emission order matches Linux's evdev convention and keeps the frame
/// self-consistent: releases first (so a key can be released and its
/// slot reused in the same frame without a spurious double-press),
/// then modifiers, then key presses/repeats. Autorepeat (value 2) is
/// emitted for any key still held across the two reports.
pub fn diff_report(state: &mut KeyboardPumpState, decoded: &DecodedKeyboardReport) -> Vec<KeyEmit> {
    default_key_emits(&diff_report_usages(state, decoded))
}

/// [`diff_report`] in terms of usages, unmapped ones included.
fn diff_report_usages(
    state: &mut KeyboardPumpState,
    decoded: &DecodedKeyboardReport,
) -> Vec<UsageEmit> {
    let mut out = Vec::new();

    // ── Key array releases: previously held, now absent ──
    for &usage in &state.prev_keys {
        if !decoded.keys.contains(&usage) {
            out.push(UsageEmit {
                scan: hid_scancode(PAGE_KEYBOARD, usage),
                value: 0,
            });
        }
    }

    // ── Modifier transitions (per bit) ──
    let changed = state.prev_modifiers ^ decoded.modifiers;
    for bit in 0u8..8 {
        let mask = 1u8 << bit;
        if changed & mask == 0 {
            continue;
        }
        // Usages 0xE0..=0xE7 in bit order (`modifier_bit_to_keycode`).
        out.push(UsageEmit {
            scan: hid_scancode(PAGE_KEYBOARD, 0xE0 + u16::from(bit)),
            value: i32::from(decoded.modifiers & mask != 0),
        });
    }

    // ── Key array presses / repeats ──
    for &usage in &decoded.keys {
        let value = if state.prev_keys.contains(&usage) {
            2 // still held → autorepeat
        } else {
            1 // newly pressed
        };
        out.push(UsageEmit {
            scan: hid_scancode(PAGE_KEYBOARD, usage),
            value,
        });
    }

    // Latch the new baseline.
    state.prev_modifiers = decoded.modifiers;
    state.prev_keys.clear();
    state.prev_keys.extend_from_slice(&decoded.keys);

    out
}

/// Diff a decoded keyboard report against the previous one and
/// dispatch the resulting `EV_KEY` transitions (+ a closing
/// `EV_SYN SYN_REPORT`) to `node`. Returns the number of key events
/// emitted (excluding the scancodes and the SYN). A frame that changed
/// nothing emits no SYN — keeping idle polls off the evdev ring.
pub fn pump_report(
    node: &DeviceNode,
    state: &mut KeyboardPumpState,
    decoded: &DecodedKeyboardReport,
) -> usize {
    let emits = diff_report_usages(state, decoded);
    dispatch_emits(node, &emits)
}

/// Per-device consumer (Fn/media) state — the set of consumer usages
/// held in the previous report, so we can diff press/release.
#[derive(Clone, Debug, Default)]
pub struct ConsumerPumpState {
    prev: Vec<u16>,
}

impl ConsumerPumpState {
    pub const fn new() -> Self {
        Self { prev: Vec::new() }
    }
}

/// Diff a decoded consumer report (list of active consumer usage ids)
/// against the previous one, producing `(KEY_* code, value)` press/
/// release transitions. Consumer keys are momentary and don't
/// autorepeat, so only 1/0 are emitted.
pub fn diff_consumer(state: &mut ConsumerPumpState, active: &[u16]) -> Vec<KeyEmit> {
    default_key_emits(&diff_consumer_usages(state, active))
}

/// [`diff_consumer`] in terms of usages, unmapped ones included.
fn diff_consumer_usages(state: &mut ConsumerPumpState, active: &[u16]) -> Vec<UsageEmit> {
    let mut out = Vec::new();
    // Releases.
    for &usage in &state.prev {
        if !active.contains(&usage) {
            out.push(UsageEmit {
                scan: hid_scancode(PAGE_CONSUMER, usage),
                value: 0,
            });
        }
    }
    // Presses (newly active only).
    for &usage in active {
        if !state.prev.contains(&usage) {
            out.push(UsageEmit {
                scan: hid_scancode(PAGE_CONSUMER, usage),
                value: 1,
            });
        }
    }
    state.prev.clear();
    state.prev.extend_from_slice(active);
    out
}

/// Diff + dispatch a consumer report to `node`. Returns the number of
/// key events emitted (excluding the scancodes and the closing SYN).
pub fn pump_consumer_report(
    node: &DeviceNode,
    state: &mut ConsumerPumpState,
    active: &[u16],
) -> usize {
    let emits = diff_consumer_usages(state, active);
    dispatch_emits(node, &emits)
}

/// Dispatch a report's key transitions to `node` as one evdev frame, closed
/// by one `SYN_REPORT` if there were any. The node's keymap picks each
/// keycode; `MSC_SCAN` precedes a press or release, also of a usage mapped
/// to nothing. Shared by the keyboard + consumer pumps.
fn dispatch_emits(node: &DeviceNode, emits: &[UsageEmit]) -> usize {
    if emits.is_empty() {
        return 0;
    }
    let now = narf_time::monotonic_ns();
    let mut keys = 0;
    let mut sent = false;
    for e in emits {
        // Repeats are the input core's own in Linux, with no scancode.
        if e.value != 2 {
            node.dispatch(EvdevEvent {
                time: now,
                type_: EventType::Msc,
                code: msc::MSC_SCAN,
                value: e.scan as i32,
            });
            sent = true;
        }
        let fallback = default_keymap_code(e.scan);
        let code = node.keycode_for(e.scan, fallback);
        // A key remapped while down was released then, under its old code.
        let known = e.value == 1 || node.is_key_down(code);
        if known && code != key::KEY_RESERVED {
            node.dispatch(EvdevEvent {
                time: now,
                type_: EventType::Key,
                code,
                value: e.value,
            });
            if e.value == 1 {
                node.settle_press(e.scan, fallback, code);
            }
            keys += 1;
            sent = true;
        }
    }
    if sent {
        node.dispatch(EvdevEvent::syn_report(now));
    }
    keys
}

/// Build the evdev capability set for a HID keyboard: declare every
/// `KEY_*` code the HID-usage table can produce so `libevdev` /
/// `libinput` accept the device as a keyboard. Walks the whole
/// Keyboard usage page (0x04..=0xE7, modifiers included), gives each
/// usage a keymap row and declares each mapped code.
pub fn build_keyboard_caps() -> narf_input::evdev::DeviceCaps {
    let mut caps = narf_input::evdev::DeviceCaps::new();
    let mut keymap = Keymap::new();
    for usage in 0x04u16..=0xE7 {
        push_keymap_row(&mut keymap, hid_scancode(PAGE_KEYBOARD, usage));
    }
    caps.set_keymap(keymap);
    caps.add_msc(msc::MSC_SCAN);
    // Lock LEDs: the HID boot keyboard (and every descriptor
    // modelled on it) declares an LED-page Output report, so the
    // device advertises EV_LED. The pump only *sends* an output
    // report when `narf_hid::keyboard::detect_led_output` found the
    // profile in this device's actual descriptor.
    caps.add_led(narf_input::evdev::led::LED_NUML);
    caps.add_led(narf_input::evdev::led::LED_CAPSL);
    caps.add_led(narf_input::evdev::led::LED_SCROLLL);
    // Autorepeat (EV_REP): true keyboard collection.
    caps.add_rep();
    caps
}

/// The keycode of a usage's keymap row: `KEY_UNKNOWN` for one that has none,
/// as hid-input does.
fn default_keymap_code(scan: u32) -> u16 {
    default_keycode(scan).unwrap_or(key::KEY_UNKNOWN)
}

/// Give `scan` a keymap row, which `EVIOCSKEYCODE` can then change.
fn push_keymap_row(keymap: &mut Keymap, scan: u32) {
    keymap.push(scan, default_keymap_code(scan));
}

/// Encode the Output-report body for the input core's LED bitmap
/// (`DeviceNode::led_state` — bit order is the Linux LED-code
/// order) into the device's LED layout (HID usage order in the
/// report body). The transport (`I2cHidDriver::set_output_report`)
/// adds the report-ID framing.
pub fn led_report_body(profile: &narf_hid::keyboard::LedOutputProfile, leds: u16) -> Vec<u8> {
    use narf_input::evdev::led;
    narf_hid::keyboard::encode_led_output(
        profile,
        leds & (1 << led::LED_NUML) != 0,
        leds & (1 << led::LED_CAPSL) != 0,
        leds & (1 << led::LED_SCROLLL) != 0,
    )
}

/// Add the consumer (Fn/media) `KEY_*` codes to an existing caps set —
/// called when a device also presents a Consumer Control collection.
pub fn add_consumer_caps(caps: &mut narf_input::evdev::DeviceCaps) {
    // The consumer usages we map are sparse; probe the ones the table
    // knows about. 0x000..=0x2FF covers the volume/transport/brightness
    // cluster plus AC Search.
    let mut keymap = core::mem::take(&mut caps.keymap);
    for usage in 1u16..=0x2FF {
        push_keymap_row(&mut keymap, hid_scancode(PAGE_CONSUMER, usage));
    }
    caps.set_keymap(keymap);
    caps.add_msc(msc::MSC_SCAN);
}

/// Log a one-line boot summary describing the keyboard collection we
/// bound, matching the format the touch pump uses. `keys` is the
/// key-array slot count, `has_mods` whether a modifier field was
/// found, `consumer` whether a Fn/media collection is present.
pub fn log_boot_summary(path: &str, keys: u32, has_mods: bool, consumer: bool) {
    let _ = writeln!(
        narf_console::Writer,
        "  keyboard: {} HID keyboard, {} key slots, modifiers={}, consumer={}",
        path,
        keys,
        has_mods,
        consumer,
    );
}

// ── Test-only hooks ───────────────────────────────────────────────

#[doc(hidden)]
pub fn __new_state_for_test() -> KeyboardPumpState {
    KeyboardPumpState::new()
}

#[doc(hidden)]
pub fn __new_consumer_state_for_test() -> ConsumerPumpState {
    ConsumerPumpState::new()
}

/// Build a synthetic boot-style keyboard report: `modifiers` byte
/// followed by up to 6 usage ids (zero-padded). Matches the wire shape
/// of HID §B.1 (no report id). Keeps the smokes readable.
#[doc(hidden)]
pub fn __build_boot_report(modifiers: u8, keys: &[u16]) -> Vec<u8> {
    let mut report = alloc::vec![0u8; 8];
    report[0] = modifiers;
    // report[1] is the reserved byte (0). Six key slots follow.
    for (i, &k) in keys.iter().take(6).enumerate() {
        report[2 + i] = k as u8;
    }
    report
}
