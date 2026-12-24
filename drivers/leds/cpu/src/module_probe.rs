// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable `cpu` triggers frontend (module build only).
//!
//! Registers `cpu` and `cpu0` … `cpuN` through
//! `narf_led_register_trigger_attrs` (no attributes; the cookie is the
//! CPU, or [`ALL`] for `cpu`), and samples CPU idle time through
//! `narf_led_activity`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::cpu::{self, MAX_CPU_TRIGGERS};

unsafe extern "C" {
    fn narf_led_register_trigger_attrs(
        name: *const u8,
        name_len: usize,
        attrs: *const u8,
        attrs_len: usize,
        compute: usize,
        validate: usize,
        cookie: u64,
    ) -> i32;
    fn narf_led_unregister_trigger(name: *const u8, name_len: usize) -> i32;
    fn narf_led_trigger_param(
        led: u64,
        attr: *const u8,
        attr_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn narf_led_activity(source: u32, index: u32) -> u64;
}

/// Copy LED `led`'s `attr` into `buf`, returning the UTF-8 value or
/// `None` when unset, too long or not UTF-8.
#[allow(dead_code)]
fn param<'a>(led: u64, attr: &[u8], buf: &'a mut [u8]) -> Option<&'a str> {
    let mut len = 0usize;
    // SAFETY: `attr` and `buf` are live slices of the stated lengths;
    // `len` is a writable local.
    let rc = unsafe {
        narf_led_trigger_param(
            led,
            attr.as_ptr(),
            attr.len(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    core::str::from_utf8(buf.get(..len)?).ok()
}

/// One `narf_led_activity` counter.
fn activity(source: u32, index: u32) -> u64 {
    // SAFETY: takes no pointers.
    unsafe { narf_led_activity(source, index) }
}

/// The attribute bytes as text, for a validator.
///
/// # Safety
/// Both pointers must name live bytes of the stated lengths (the core
/// passes `&str` bytes).
#[allow(dead_code)]
unsafe fn attr_value<'a>(
    attr: *const u8,
    attr_len: usize,
    value: *const u8,
    value_len: usize,
) -> (&'a [u8], Option<&'a str>) {
    // SAFETY: per the function contract.
    let (attr, value) = unsafe {
        (
            core::slice::from_raw_parts(attr, attr_len),
            core::slice::from_raw_parts(value, value_len),
        )
    };
    (attr, core::str::from_utf8(value).ok())
}

/// Register trigger `name` with `attrs` (module init).
fn register_one(name: &[u8], attrs: &[u8], compute: usize, validate: usize, cookie: u64) -> i32 {
    // SAFETY: the name and attribute bytes outlive the call (the core
    // copies them); the callbacks stay mapped while registered (unload
    // removes them first).
    unsafe {
        narf_led_register_trigger_attrs(
            name.as_ptr(),
            name.len(),
            attrs.as_ptr(),
            attrs.len(),
            compute,
            validate,
            cookie,
        )
    }
}

/// Unregister trigger `name` (module exit).
fn unregister_one(name: &[u8]) {
    // SAFETY: the name bytes are live for the call.
    let _ = unsafe { narf_led_unregister_trigger(name.as_ptr(), name.len()) };
}

/// `narf_led_activity` sources (`modules/src/kabi_platform.rs`).
#[allow(dead_code)]
mod src {
    pub const POSSIBLE_CPUS: u32 = 0;
    pub const CPU_ONLINE: u32 = 1;
    pub const CPU_IDLE_NS: u32 = 2;
    pub const NOW_NS: u32 = 3;
    pub const INPUT_EVENTS: u32 = 4;
    pub const BACKLIGHT: u32 = 5;
}

/// Cookie of the all-CPUs `cpu` trigger.
const ALL: u64 = u64::MAX;

/// Resample at most this often; the engine calls `compute` once per
/// LED per 100 ms tick.
const SAMPLE_NS: u64 = 50_000_000;

const N: usize = MAX_CPU_TRIGGERS as usize;

/// When the CPUs were last sampled (monotonic ns).
static LAST_NOW: AtomicU64 = AtomicU64::new(0);
/// Each CPU's idle ns at the last sample.
static LAST_IDLE: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
/// Each CPU's busy state over the last sample.
static BUSY: [AtomicBool; N] = [const { AtomicBool::new(false) }; N];
/// How many per-CPU triggers were registered (`possible`, capped).
static CPUS: AtomicU32 = AtomicU32::new(0);

/// Resample every CPU when the last sample is stale.
fn sample() {
    let now = activity(src::NOW_NS, 0);
    let last = LAST_NOW.load(Ordering::Acquire);
    if now.saturating_sub(last) < SAMPLE_NS {
        return;
    }
    LAST_NOW.store(now, Ordering::Release);
    let wall = now - last;
    for i in 0..CPUS.load(Ordering::Acquire).min(MAX_CPU_TRIGGERS) {
        let idle = activity(src::CPU_IDLE_NS, i);
        let prev = LAST_IDLE[i as usize].swap(idle, Ordering::AcqRel);
        let online = activity(src::CPU_ONLINE, i) == 1;
        let busy = last != 0 && cpu::busy(online, idle.wrapping_sub(prev), wall);
        BUSY[i as usize].store(busy, Ordering::Release);
    }
}

/// Trigger compute: the CPU's LED on while it is busy; `cpu` lit in
/// proportion to the busy CPUs.
extern "C" fn compute(cookie: u64, _led: u64, max: u32, _elapsed_ms: u32) -> u32 {
    sample();
    let cpus = CPUS.load(Ordering::Acquire).min(MAX_CPU_TRIGGERS);
    if cookie == ALL {
        let busy = BUSY[..cpus as usize]
            .iter()
            .filter(|b| b.load(Ordering::Acquire))
            .count() as u32;
        return cpu::all_level(busy, cpus, max);
    }
    match BUSY.get(cookie as usize) {
        Some(b) if cookie < u64::from(cpus) && b.load(Ordering::Acquire) => max,
        _ => 0,
    }
}

/// Register `cpu` and one trigger per CPU (module init).
pub fn register() {
    let cpus = (activity(src::POSSIBLE_CPUS, 0) as u32).clamp(1, MAX_CPU_TRIGGERS);
    CPUS.store(cpus, Ordering::Release);
    let _ = register_one(b"cpu", b"", compute as usize, 0, ALL);
    for i in 0..cpus {
        let mut buf = [0u8; 16];
        let name = cpu::trigger_name(i, &mut buf);
        let _ = register_one(name, b"", compute as usize, 0, u64::from(i));
    }
}

/// Unregister every trigger (module exit); the loader backstop reverts
/// any LED still using one.
pub fn exit() {
    unregister_one(b"cpu");
    for i in 0..CPUS.load(Ordering::Acquire) {
        let mut buf = [0u8; 16];
        unregister_one(cpu::trigger_name(i, &mut buf));
    }
}
