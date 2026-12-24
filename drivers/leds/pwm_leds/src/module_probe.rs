// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable `leds-pwm` frontend (module build only).
//!
//! Lists the firmware PWM LEDs (`narf_led_fw_count` /
//! `narf_led_fw_describe`), claims each, registers it with the LED
//! class through `narf_led_register`, and programs its duty cycle
//! through `narf_led_fw_drive`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::desc::Desc;
use crate::pwm::{duty_ns, initial_level};

/// `narf_led_fw_*` kind: PWM LEDs.
const KIND: u32 = 1;

unsafe extern "C" {
    fn narf_led_fw_count(kind: u32) -> i32;
    fn narf_led_fw_describe(
        kind: u32,
        index: u32,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn narf_led_fw_claim(kind: u32, index: u32) -> i32;
    fn narf_led_fw_release(kind: u32, index: u32) -> i32;
    fn narf_led_fw_drive(kind: u32, index: u32, value: u64) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn narf_led_register(
        name: *const u8,
        name_len: usize,
        max_brightness: u32,
        set_brightness: usize,
        get_brightness: usize,
        set_trigger: usize,
        cookie: u64,
        default_trigger: *const u8,
        default_trigger_len: usize,
    ) -> i32;
    fn narf_led_unregister(name: *const u8, name_len: usize) -> i32;
}

/// Most LEDs one instance drives (entries past this are left alone).
const MAX_LEDS: usize = 32;

/// Descriptor scratch size.
const DESC_CAP: usize = 256;

/// Copy firmware LED `index`'s descriptor into `buf`.
fn describe(index: u32, buf: &mut [u8; DESC_CAP]) -> Option<&str> {
    let mut len = 0usize;
    // SAFETY: `buf` names DESC_CAP writable bytes; `len` is a local.
    let rc = unsafe { narf_led_fw_describe(KIND, index, buf.as_mut_ptr(), buf.len(), &mut len) };
    if rc != 0 {
        return None;
    }
    core::str::from_utf8(buf.get(..len)?).ok()
}

/// Drive firmware LED `index` (it must be claimed).
fn drive(index: u32, value: u64) {
    // SAFETY: takes no pointers.
    let _ = unsafe { narf_led_fw_drive(KIND, index, value) };
}

/// Register LED `name` for slot `index` with the LED class.
fn register_led(name: &str, max: u32, index: u32, trigger: &str) -> i32 {
    let (tp, tl) = if trigger.is_empty() {
        (core::ptr::null(), 0)
    } else {
        (trigger.as_ptr(), trigger.len())
    };
    // SAFETY: the name and trigger bytes outlive the call (the core
    // copies them); the callbacks stay mapped while registered (unload
    // removes them first).
    unsafe {
        narf_led_register(
            name.as_ptr(),
            name.len(),
            max,
            set_brightness as usize,
            get_brightness as usize,
            0,
            index as u64,
            tp,
            tl,
        )
    }
}

/// `get_brightness`: the last level the core set.
extern "C" fn get_brightness(cookie: u64) -> u32 {
    LEVEL
        .get(cookie as usize)
        .map_or(0, |l| l.load(Ordering::Acquire))
}

/// Register every firmware LED this driver can claim (module init).
pub fn register() {
    // SAFETY: takes no pointers.
    let n = unsafe { narf_led_fw_count(KIND) }.max(0) as usize;
    for (index, registered) in REGISTERED.iter().enumerate().take(n) {
        let mut buf = [0u8; DESC_CAP];
        let Some(text) = describe(index as u32, &mut buf) else {
            continue;
        };
        let Some(d) = Desc::parse(text) else {
            continue;
        };
        // SAFETY: takes no pointers.
        if unsafe { narf_led_fw_claim(KIND, index as u32) } != 0 {
            // Another driver holds it, or its controller is not there
            // yet (-EPROBE_DEFER): leave it for a later load.
            continue;
        }
        if add_led(index, &d) {
            registered.store(true, Ordering::Release);
        } else {
            // SAFETY: takes no pointers.
            let _ = unsafe { narf_led_fw_release(KIND, index as u32) };
        }
    }
}

/// Unregister every LED this driver registered (module exit). Each is
/// turned off first, as `led_classdev_unregister` does: the module is
/// already going, so the core can no longer call `set_brightness`
/// through the gate, and the driver drives its claimed line itself.
pub fn exit() {
    for (index, registered) in REGISTERED.iter().enumerate() {
        if !registered.swap(false, Ordering::AcqRel) {
            continue;
        }
        set_brightness(index as u64, 0);
        let mut buf = [0u8; DESC_CAP];
        if let Some(d) = describe(index as u32, &mut buf).and_then(Desc::parse) {
            // SAFETY: the name bytes are live for the call.
            let _ = unsafe { narf_led_unregister(d.name.as_ptr(), d.name.len()) };
        }
        // SAFETY: takes no pointers.
        let _ = unsafe { narf_led_fw_release(KIND, index as u32) };
    }
}

/// Per-slot state: the level the core last set, the scale, the period
/// and the polarity.
static LEVEL: [AtomicU32; MAX_LEDS] = [const { AtomicU32::new(0) }; MAX_LEDS];
static MAX: [AtomicU32; MAX_LEDS] = [const { AtomicU32::new(1) }; MAX_LEDS];
static PERIOD: [AtomicU64; MAX_LEDS] = [const { AtomicU64::new(0) }; MAX_LEDS];
static ACTIVE_LOW: [AtomicBool; MAX_LEDS] = [const { AtomicBool::new(false) }; MAX_LEDS];
static REGISTERED: [AtomicBool; MAX_LEDS] = [const { AtomicBool::new(false) }; MAX_LEDS];

/// Program slot `index` for `level`.
fn apply(index: usize, level: u32) {
    let duty = duty_ns(
        PERIOD[index].load(Ordering::Acquire),
        level,
        MAX[index].load(Ordering::Acquire),
        ACTIVE_LOW[index].load(Ordering::Acquire),
    );
    drive(index as u32, duty);
}

/// `set_brightness` (`led_pwm_set`).
extern "C" fn set_brightness(cookie: u64, level: u32) {
    let index = cookie as usize;
    let Some(l) = LEVEL.get(index) else {
        return;
    };
    l.store(level, Ordering::Release);
    apply(index, level);
}

/// Set slot `index` up from its descriptor and register it
/// (`led_pwm_add`): the default state is applied after registration,
/// and `keep` leaves the channel alone.
fn add_led(index: usize, d: &Desc<'_>) -> bool {
    if d.period_ns == 0 {
        return false;
    }
    MAX[index].store(d.max_brightness, Ordering::Release);
    PERIOD[index].store(d.period_ns, Ordering::Release);
    ACTIVE_LOW[index].store(d.active_low, Ordering::Release);
    if register_led(d.name, d.max_brightness, index as u32, d.trigger) != 0 {
        return false;
    }
    if let Some(level) = initial_level(d.default_state, d.max_brightness) {
        LEVEL[index].store(level, Ordering::Release);
        apply(index, level);
    }
    true
}
