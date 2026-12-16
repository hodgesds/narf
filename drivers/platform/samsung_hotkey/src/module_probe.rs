// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable Samsung hotkey frontend (module build only).
//!
//! Registers one ACPI driver for the three HIDs through
//! `narf_register_acpi_driver`, subscribes to each probed device's
//! notifies, and reports through the input-report KABI,
//! presenting the generation minted by `narf_input_register` on
//! every report.
//!
//! Nothing allocates: a static for the generation. The input sink
//! is registered lazily at the first probe — a module loaded on a
//! machine with no Samsung platform device claims nothing and
//! registers no sink. Unload runs `exit`: unregister the ACPI
//! driver (remove unsubscribes every notify), then unregister the
//! sink, which synthesizes releases for anything still held; the
//! loader backstop sweeps both again if exit never ran, and the
//! generation is stale from then on.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::defs::{DRIVER_NAME, HIDS, INPUT_NAME};
use crate::driver::{self, Backend};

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
    fn narf_acpi_register_notify_handler(
        path: *const u8,
        path_len: usize,
        handler: usize,
        cookie: u64,
    ) -> i32;
    fn narf_acpi_unregister_notify_handler(path: *const u8, path_len: usize, handler: usize)
        -> i32;
    fn narf_input_register(name: *const u8, name_len: usize, generation_out: *mut u64) -> i32;
    fn narf_input_report_key(generation: u64, code: u32, pressed: u32) -> i32;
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

// ── Backend ──────────────────────────────────────────────────────────

/// The module backend: the same operation as the builtin backend,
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
}

/// The single module backend instance.
static BACKEND: ModuleBackend = ModuleBackend;

// ── C callbacks ──────────────────────────────────────────────────────

/// Notify callback: the value is the hotkey event code.
extern "C" fn notify_c(_cookie: u64, _path: *const u8, _path_len: usize, value: u64) {
    driver::on_notify(&BACKEND, value);
}

/// ACPI probe callback for each already-enumerated device matching
/// the HID table. Lazily registers the input sink and subscribes
/// to notifies. Returns 0 to claim, a negative errno to decline
/// (e.g. the sink name owned by another module).
extern "C" fn probe_c(_cookie: u64, path_ptr: *const u8, path_len: usize) -> i32 {
    if path_ptr.is_null() || path_len == 0 {
        return -22;
    }
    if let Err(rc) = ensure_sink() {
        return rc;
    }
    // SAFETY: the path bytes are live for the call; the handler
    // stays mapped while subscribed (unload removes it first).
    let rc = unsafe { narf_acpi_register_notify_handler(path_ptr, path_len, notify_c as usize, 0) };
    if rc != 0 && rc != -17 {
        // -EEXIST: already subscribed (re-probe) — still claimed.
        return rc;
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
