// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable ACPI lid/buttons frontend (module build only).
//!
//! Registers one ACPI driver for the three HIDs through
//! `narf_register_acpi_driver` (one driver per module), classifies
//! each probed device by HID lookup (`narf_acpi_find_devices_by_hid`
//! — the probe callback receives a path, not a HID), subscribes to
//! its notifies with the kind as cookie, and reports through the
//! input-report KABI, presenting the generation minted by
//! `narf_input_register` on every report. `_LID` is evaluated
//! through the AML quad stream (`quad.rs`, shared by path with
//! thinkpad_led).
//!
//! Nothing allocates: statics for the generation, stack buffers for
//! HID lookup and the `_LID` path. The input sink is registered
//! lazily at the first probe — a module loaded on a machine with no
//! lid/buttons claims nothing and registers no sink. Unload runs
//! `exit`: unregister the ACPI driver (remove unsubscribes every
//! notify), then unregister the sink, which synthesizes releases
//! for anything still held; the loader backstop sweeps both again
//! if exit never ran, and the generation is stale from then on.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::defs::{Kind, DRIVER_NAME, HIDS, INPUT_NAME, KINDS};
use crate::driver::{self, Backend};
use crate::quad;

unsafe extern "C" {
    fn narf_register_acpi_driver(
        name: *const u8,
        name_len: usize,
        hids: *const u8,
        hids_len: usize,
        probe: usize,
        remove: usize,
        cookie: u64,
    ) -> i32;
    fn narf_unregister_acpi_driver() -> i32;
    fn narf_acpi_find_devices_by_hid(
        hid: *const u8,
        hid_len: usize,
        out_buf: *mut u8,
        out_buf_len: usize,
        out_count: *mut usize,
        out_needed: *mut usize,
    ) -> i32;
    fn narf_acpi_register_notify_handler(
        path: *const u8,
        path_len: usize,
        handler: usize,
        cookie: u64,
    ) -> i32;
    fn narf_acpi_unregister_notify_handler(path: *const u8, path_len: usize, handler: usize)
        -> i32;
    #[allow(clippy::too_many_arguments)]
    fn narf_aml_evaluate_method(
        path: *const u8,
        path_len: usize,
        arg_quads: *const u8,
        arg_quads_len: usize,
        arg_payload: *const u8,
        arg_payload_len: usize,
        out: *mut u8,
        out_len: usize,
        out_needed: *mut usize,
    ) -> i32;
    fn narf_input_register(name: *const u8, name_len: usize, generation_out: *mut u64) -> i32;
    fn narf_input_report_key(generation: u64, code: u32, pressed: u32) -> i32;
    fn narf_input_report_switch(generation: u64, code: u32, on: u32) -> i32;
    fn narf_input_unregister(generation: u64) -> i32;
}

/// Generation of this load's input sink; 0 = not registered yet.
/// Every report presents it, so a report racing unload (or from a
/// previous load's leftover state) is refused kernel-side.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Ensure the input sink exists, registering it on first probe.
/// Returns the generation, or the negative errno (e.g. `-EBUSY`
/// when another module owns the sink name — the probe then
/// declines the device rather than claiming it silently).
fn ensure_sink() -> Result<u64, i32> {
    let existing = GENERATION.load(Ordering::Acquire);
    if existing != 0 {
        return Ok(existing);
    }
    let mut generation = 0u64;
    // SAFETY: the name bytes are static; `generation` is a live local.
    let rc = unsafe { narf_input_register(INPUT_NAME.as_ptr(), INPUT_NAME.len(), &mut generation) };
    if rc != 0 {
        return Err(rc);
    }
    GENERATION.store(generation, Ordering::Release);
    Ok(generation)
}

/// Classify a probed path by looking it up under each HID. The
/// path lists are NUL-separated; a 512-byte stack buffer holds any
/// realistic lid/button enumeration (a handful of short paths).
fn classify_path(path: &[u8]) -> Option<Kind> {
    for kind in KINDS {
        let hid = kind.hid().as_bytes();
        let mut buf = [0u8; 512];
        let mut count = 0usize;
        let mut needed = 0usize;
        // SAFETY: the HID bytes are static; `buf` names 512 writable
        // bytes; the count/needed locals are live.
        let rc = unsafe {
            narf_acpi_find_devices_by_hid(
                hid.as_ptr(),
                hid.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut count,
                &mut needed,
            )
        };
        if rc != 0 {
            continue;
        }
        let filled = needed.min(buf.len());
        if buf[..filled].split(|b| *b == 0).any(|entry| entry == path) {
            return Some(kind);
        }
    }
    None
}

/// Evaluate `<lid_path>._LID` through the quad stream. The method
/// path is built in a stack buffer; an over-long device path is
/// `None` (unknown), never a truncation that could name another
/// device's method.
fn eval_lid(lid_path: &str) -> Option<u64> {
    let mut path = [0u8; 128];
    let suffix = b"._LID";
    if lid_path.len() + suffix.len() > path.len() {
        return None;
    }
    path[..lid_path.len()].copy_from_slice(lid_path.as_bytes());
    path[lid_path.len()..lid_path.len() + suffix.len()].copy_from_slice(suffix);
    let path_len = lid_path.len() + suffix.len();
    let mut out = [0u8; 256];
    let mut needed = 0usize;
    // SAFETY: the path bytes are live for the call; no arguments
    // (null quads/payload with length 0); `out` names 256 writable
    // bytes; `needed` is a live local.
    let rc = unsafe {
        narf_aml_evaluate_method(
            path.as_ptr(),
            path_len,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
            &mut needed,
        )
    };
    if rc != 0 || needed > out.len() {
        return None;
    }
    quad::decode_integer_result(&out[..needed]).ok()
}

// ── Backend ──────────────────────────────────────────────────────────

/// The module backend: the same operations as the builtin backend,
/// through the KABI exports.
#[derive(Debug)]
pub struct ModuleBackend;

impl Backend for ModuleBackend {
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()> {
        let generation = GENERATION.load(Ordering::Acquire);
        if generation == 0 {
            return Err(());
        }
        // SAFETY: no pointers cross; the generation is this load's.
        let rc = unsafe { narf_input_report_key(generation, u32::from(code), pressed as u32) };
        if rc == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    fn report_switch(&self, code: u16, on: bool) -> Result<(), ()> {
        let generation = GENERATION.load(Ordering::Acquire);
        if generation == 0 {
            return Err(());
        }
        // SAFETY: no pointers cross; the generation is this load's.
        let rc = unsafe { narf_input_report_switch(generation, u32::from(code), on as u32) };
        if rc == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_lid_closed(&self, lid_path: &str) -> Option<bool> {
        match eval_lid(lid_path)? {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    }
}

/// The single module backend instance.
static BACKEND: ModuleBackend = ModuleBackend;

// ── C callbacks ──────────────────────────────────────────────────────

/// Notify callback: cookie is the [`Kind`] discriminant.
extern "C" fn notify_c(cookie: u64, path: *const u8, path_len: usize, value: u64) {
    let Some(kind) = Kind::from_cookie(cookie) else {
        return;
    };
    if path.is_null() || path_len == 0 {
        return;
    }
    // SAFETY: the path bytes are core-owned and valid for the call.
    let path_bytes = unsafe { core::slice::from_raw_parts(path, path_len) };
    let Ok(path) = core::str::from_utf8(path_bytes) else {
        return;
    };
    driver::on_notify(&BACKEND, kind, path, value);
}

/// ACPI probe callback for each already-enumerated device matching
/// the HID table. Classifies the device, lazily registers the
/// input sink, subscribes to notifies, and primes the lid switch.
/// Returns 0 to claim, a negative errno to decline (unknown path,
/// or the sink name owned by another module).
extern "C" fn probe_c(_cookie: u64, path_ptr: *const u8, path_len: usize) -> i32 {
    if path_ptr.is_null() || path_len == 0 {
        return -22;
    }
    // SAFETY: the path bytes are live for the call.
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
    let Some(kind) = classify_path(path_bytes) else {
        return -19;
    };
    if let Err(rc) = ensure_sink() {
        return rc;
    }
    // SAFETY: the path bytes are live for the call; the handler
    // stays mapped while subscribed (unload removes it first).
    let rc = unsafe {
        narf_acpi_register_notify_handler(path_ptr, path_len, notify_c as usize, kind as u64)
    };
    if rc != 0 && rc != -17 {
        // -EEXIST: already subscribed (re-probe) — still claimed.
        return rc;
    }
    if kind == Kind::Lid {
        if let Ok(path) = core::str::from_utf8(path_bytes) {
            driver::refresh_lid(&BACKEND, path);
        }
    }
    0
}

/// ACPI remove callback: unsubscribe this device's notify handler.
/// The sink itself is unregistered in [`exit`], after every remove
/// has run, so synthesized releases are the last events reported.
extern "C" fn remove_c(_cookie: u64, path_ptr: *const u8, path_len: usize) {
    if path_ptr.is_null() || path_len == 0 {
        return;
    }
    // SAFETY: the path bytes are live for the call.
    let _ = unsafe { narf_acpi_unregister_notify_handler(path_ptr, path_len, notify_c as usize) };
}

// ── Registration ─────────────────────────────────────────────────────

/// Register the ACPI driver (module init). The kernel re-matches
/// already-enumerated devices and calls [`probe_c`] for each match.
pub fn register() {
    // SAFETY: the name and HID bytes are static; the callbacks stay
    // mapped while registered (unload removes them first).
    let _ = unsafe {
        narf_register_acpi_driver(
            DRIVER_NAME.as_ptr(),
            DRIVER_NAME.len(),
            HIDS.as_ptr(),
            HIDS.len(),
            probe_c as usize,
            remove_c as usize,
            0,
        )
    };
}

/// Unregister the ACPI driver and the input sink (module exit).
/// Order matters: removes unsubscribe the notifies first, then the
/// sink unregister synthesizes releases for anything still held.
pub fn exit() {
    // SAFETY: no pointers cross; the driver was registered by
    // `register` (or the call is a `-ENODEV` no-op).
    unsafe {
        narf_unregister_acpi_driver();
    }
    let generation = GENERATION.swap(0, Ordering::AcqRel);
    if generation != 0 {
        // SAFETY: no pointers cross; the generation is this load's.
        unsafe {
            narf_input_unregister(generation);
        }
    }
}
