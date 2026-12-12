// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2023 System76
// Linux sources for portions of this file:
// - drivers/platform/x86/system76_acpi.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/platform/x86/system76_acpi.c
//   Original authors: System76
// Modified for NARF. Attribution updated 2026-12-12.

//! Loadable System76 keyboard-backlight frontend (module build only).
//!
//! Registers an ACPI driver for HID `17761776` through the KABI
//! (`narf_register_acpi_driver`). The probe follows Linux
//! `system76_probe` for the keyboard backlight: `INIT`, then `GKBK`
//! (or, without it, `SKBC`) to pick the method pair and the maximum,
//! then `system76_acpi::kbd_backlight` through `narf_led_register`
//! and a notify subscription for the 0x80-0x84 hotkeys. Remove
//! unregisters both and calls `FINI`.
//!
//! There is no method-exists export, so Linux's two
//! `acpi_has_method` tests become evaluations whose `-ENODEV` means
//! "no such method": `GKBK` is a read, and `SKBC(0xFFFFFF)` is the
//! write Linux makes right after finding `SKBC`, so neither probe
//! touches the hardware in a way Linux would not.
//!
//! Everything here is panic-free and allocation-free: fixed stack
//! buffers, iterator copies, `.get()` instead of slicing (the
//! `nm -u` gate, see `drivers/usb/ftdi/README.md`).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use crate::defs::{
    method_path, MethodName, DEVICE_PATH_MAX, FINI, GKBK, HIDS, INIT, KBD_LED_NAME, KB_COLOR_WHITE,
    METHOD_PATH_MAX, SKBC,
};
use crate::kbd::{self, Hotkey, KbdSetup, KbdState, KbledType, Methods, Write};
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
    fn narf_acpi_register_notify_handler(
        path: *const u8,
        path_len: usize,
        handler: usize,
        cookie: u64,
    ) -> i32;
    fn narf_acpi_unregister_notify_handler(path: *const u8, path_len: usize, handler: usize)
        -> i32;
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

/// Driver name in the ACPI registry.
const DRIVER_NAME: &[u8] = b"system76-kbd";

/// `-ENODEV`: the method (or device) does not exist.
const ENODEV: i32 = -19;
/// `-EINVAL`.
const EINVAL: i32 = -22;

/// Whether a probe has claimed a device. The LED name is global, so
/// only the first `17761776` device is driven; Linux would fail the
/// second classdev registration the same way.
static PROBED: AtomicBool = AtomicBool::new(false);

/// The claimed device's path, for building method paths in the LED
/// and notify callbacks (which get no path of their own).
static DEV_PATH: [AtomicU8; DEVICE_PATH_MAX] = [const { AtomicU8::new(0) }; DEVICE_PATH_MAX];
/// Valid bytes in [`DEV_PATH`] (0 = no device).
static DEV_PATH_LEN: AtomicUsize = AtomicUsize::new(0);

/// `1` = `GKBB`/`SKBB`, `0` = `GKBL`/`SKBL`.
static METHODS_NEW: AtomicBool = AtomicBool::new(false);
/// [`KbledType`] as a byte (see [`kind_to_u8`]).
static KIND: AtomicU8 = AtomicU8::new(0);
/// `kb_brightness`.
static BRIGHTNESS: AtomicU32 = AtomicU32::new(0);
/// `kb_toggle_brightness`.
static TOGGLE: AtomicU32 = AtomicU32::new(0);
/// `kb_color`.
static COLOR: AtomicU32 = AtomicU32::new(0);

/// Whether the LED is registered with the LED class.
static LED_REGISTERED: AtomicBool = AtomicBool::new(false);
/// Whether the notify handler is subscribed.
static NOTIFY_REGISTERED: AtomicBool = AtomicBool::new(false);

// ── Cached state ─────────────────────────────────────────────────────

fn kind_to_u8(kind: KbledType) -> u8 {
    match kind {
        KbledType::None => 0,
        KbledType::White => 1,
        KbledType::Rgb => 2,
        KbledType::Other => 3,
    }
}

fn kind_from_u8(byte: u8) -> KbledType {
    match byte {
        1 => KbledType::White,
        2 => KbledType::Rgb,
        3 => KbledType::Other,
        _ => KbledType::None,
    }
}

fn methods() -> Methods {
    if METHODS_NEW.load(Ordering::Acquire) {
        Methods::New
    } else {
        Methods::Old
    }
}

fn load_state() -> KbdState {
    KbdState {
        brightness: BRIGHTNESS.load(Ordering::Acquire),
        toggle_brightness: TOGGLE.load(Ordering::Acquire),
        color: COLOR.load(Ordering::Acquire),
    }
}

fn store_state(state: &KbdState) {
    BRIGHTNESS.store(state.brightness, Ordering::Release);
    TOGGLE.store(state.toggle_brightness, Ordering::Release);
    COLOR.store(state.color, Ordering::Release);
}

/// Copy the probed device path into [`DEV_PATH`]. `false` when it is
/// empty or longer than [`DEVICE_PATH_MAX`].
fn store_dev_path(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > DEVICE_PATH_MAX {
        return false;
    }
    for (slot, byte) in DEV_PATH.iter().zip(path.iter()) {
        slot.store(*byte, Ordering::Relaxed);
    }
    DEV_PATH_LEN.store(path.len(), Ordering::Release);
    true
}

/// Read [`DEV_PATH`] into `buf`; returns the length (0 = no device).
fn load_dev_path(buf: &mut [u8; DEVICE_PATH_MAX]) -> usize {
    let len = DEV_PATH_LEN.load(Ordering::Acquire);
    for (byte, slot) in buf.iter_mut().zip(DEV_PATH.iter()).take(len) {
        *byte = slot.load(Ordering::Relaxed);
    }
    len
}

// ── AML evaluation ───────────────────────────────────────────────────

/// Evaluate `<device>.<method>` with at most one Integer argument and
/// an Integer result, through the KABI quad stream. Every method this
/// driver calls returns an Integer (32 bytes of quad), so a 256-byte
/// result scratch is ample; a larger result is reported as the
/// export's `-ENOSPC`. Returns the value or the negative errno
/// (`-ENODEV` when the method does not exist).
fn eval_int(method: &MethodName, arg: Option<u64>) -> Result<u64, i32> {
    let mut dev = [0u8; DEVICE_PATH_MAX];
    let dev_len = load_dev_path(&mut dev);
    let Some(dev) = dev.get(..dev_len) else {
        return Err(EINVAL);
    };
    let mut path = [0u8; METHOD_PATH_MAX];
    let Some(path_len) = method_path(dev, method, &mut path) else {
        return Err(ENODEV);
    };

    let mut quads = [0u8; quad::QUAD_LEN];
    let quads_len = quad::encode_integer_args(arg.as_slice(), &mut quads).map_err(|_| EINVAL)?;

    let mut out = [0u8; 256];
    let mut needed = 0usize;
    // SAFETY: `path` and `quads` are live locals and the lengths are
    // within them (`method_path` / `encode_integer_args` returned
    // them); `out` names 256 writable bytes; `needed` is a live local.
    let rc = unsafe {
        narf_aml_evaluate_method(
            path.as_ptr(),
            path_len,
            quads.as_ptr(),
            quads_len,
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
            &mut needed,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    let Some(result) = out.get(..needed) else {
        return Err(EINVAL);
    };
    quad::decode_integer_result(result).map_err(|_| EINVAL)
}

/// Make the write the state machine asked for. Failures are dropped,
/// as Linux drops them in the hotkey handlers.
fn apply(write: Write) {
    let _ = match write {
        Write::Brightness(value) => eval_int(&methods().set(), Some(u64::from(value))),
        Write::Color(color) => eval_int(&SKBC, Some(u64::from(color))),
    };
}

// ── C callbacks ──────────────────────────────────────────────────────

/// LED `set_brightness` (`kb_led_set`); the core has clamped `level`
/// to the registered maximum.
extern "C" fn led_set_brightness(_cookie: u64, level: u32) {
    // Only the brightness changes; storing it alone keeps a hotkey's
    // concurrent toggle/colour update.
    let mut state = load_state();
    let write = state.set_brightness(level);
    BRIGHTNESS.store(state.brightness, Ordering::Release);
    apply(write);
}

/// LED `get_brightness` (`kb_led_get`): the cached brightness.
extern "C" fn led_get_brightness(_cookie: u64) -> u32 {
    BRIGHTNESS.load(Ordering::Acquire)
}

/// Notify handler (`system76_notify`), keyboard hotkeys only.
extern "C" fn notify_c(_cookie: u64, _path: *const u8, _path_len: usize, value: u64) {
    let Some(key) = Hotkey::from_notify(value) else {
        return;
    };
    let mut state = load_state();
    if key == Hotkey::Hardware {
        if let Ok(raw) = eval_int(&methods().get(), None) {
            state.hardware_changed(raw);
            store_state(&state);
        }
        return;
    }
    let write = state.hotkey(key, kind_from_u8(KIND.load(Ordering::Acquire)));
    store_state(&state);
    if let Some(write) = write {
        apply(write);
    }
}

/// Probe the keyboard backlight (the `kb_led` half of
/// `system76_probe`).
fn probe_kbd() -> KbdSetup {
    let setup = match eval_int(&GKBK, None) {
        Ok(value) => kbd::setup_new(Some(value)),
        Err(ENODEV) => {
            // Linux: `acpi_has_method("SKBC")`, then `SKBC(0xFFFFFF)`.
            // Writing it is the presence test.
            let rc = eval_int(&SKBC, Some(u64::from(KB_COLOR_WHITE)));
            kbd::setup_old(rc != Err(ENODEV))
        }
        // `GKBK` exists but the read failed.
        Err(_) => kbd::setup_new(None),
    };
    if setup.write_white {
        let _ = eval_int(&SKBC, Some(u64::from(KB_COLOR_WHITE)));
    }
    setup
}

/// Drop the claimed device: forget its path and allow a re-probe.
fn release_device() {
    DEV_PATH_LEN.store(0, Ordering::Release);
    PROBED.store(false, Ordering::Release);
}

/// ACPI probe callback, called through the module call gate for each
/// enumerated `17761776` device. Returns 0 to claim the device, or a
/// negative errno to decline it.
extern "C" fn probe_c(_cookie: u64, path_ptr: *const u8, path_len: usize) -> i32 {
    if path_ptr.is_null() || path_len == 0 {
        return EINVAL;
    }
    if PROBED.swap(true, Ordering::AcqRel) {
        // One keyboard LED per machine; decline further devices.
        return -16; // -EBUSY
    }
    // SAFETY: the core passes `path_len` readable bytes naming the
    // probed device, live for this call.
    let path = unsafe { core::slice::from_raw_parts(path_ptr, path_len) };
    if !store_dev_path(path) {
        release_device();
        return -36; // -ENAMETOOLONG
    }

    // `err = system76_get(data, "INIT"); if (err) return err;` — a
    // missing method, a failed read or a non-zero result all fail.
    if eval_int(&INIT, None) != Ok(0) {
        release_device();
        return ENODEV;
    }

    let setup = probe_kbd();
    METHODS_NEW.store(setup.methods == Methods::New, Ordering::Release);
    KIND.store(kind_to_u8(setup.kind), Ordering::Release);
    store_state(&KbdState::after_probe(&setup));

    if setup.has_led() {
        // SAFETY: the name bytes are static; the callbacks stay mapped
        // while registered (unload removes them first).
        let rc = unsafe {
            narf_led_register(
                KBD_LED_NAME.as_ptr(),
                KBD_LED_NAME.len(),
                setup.max_brightness,
                led_set_brightness as usize,
                led_get_brightness as usize,
                0,
                0,
                core::ptr::null(),
                0,
            )
        };
        if rc != 0 {
            let _ = eval_int(&FINI, None);
            release_device();
            return rc;
        }
        LED_REGISTERED.store(true, Ordering::Release);
    }

    // SAFETY: the path bytes are live for the call; the handler stays
    // mapped while subscribed (unload removes it first).
    let rc = unsafe { narf_acpi_register_notify_handler(path_ptr, path_len, notify_c as usize, 0) };
    if rc != 0 {
        unregister_led();
        let _ = eval_int(&FINI, None);
        release_device();
        return rc;
    }
    NOTIFY_REGISTERED.store(true, Ordering::Release);
    0
}

fn unregister_led() {
    if LED_REGISTERED.swap(false, Ordering::AcqRel) {
        // SAFETY: the name bytes are static.
        let _ = unsafe { narf_led_unregister(KBD_LED_NAME.as_ptr(), KBD_LED_NAME.len()) };
    }
}

/// ACPI remove callback (`system76_remove`, keyboard half): drop the
/// notify subscription and the LED, then `FINI`. Invoked from
/// `narf_unregister_acpi_driver` on the exit path (module still Live),
/// and from the loader backstop's per-family sweep when it is not.
extern "C" fn remove_c(_cookie: u64, path_ptr: *const u8, path_len: usize) {
    if NOTIFY_REGISTERED.swap(false, Ordering::AcqRel) && !path_ptr.is_null() && path_len != 0 {
        // SAFETY: the core passes `path_len` readable bytes, live for
        // this call.
        let _ =
            unsafe { narf_acpi_unregister_notify_handler(path_ptr, path_len, notify_c as usize) };
    }
    unregister_led();
    if PROBED.load(Ordering::Acquire) {
        let _ = eval_int(&FINI, None);
    }
    release_device();
}

// ── Registration ─────────────────────────────────────────────────────

/// Register the ACPI driver (module init). The kernel re-matches
/// already-enumerated devices and calls [`probe_c`] for each match.
/// Returns the export's status, so a failed registration fails the
/// module load.
pub fn register() -> i32 {
    // SAFETY: the name and HID bytes are static; the callbacks stay
    // mapped while registered (unload removes them first).
    unsafe {
        narf_register_acpi_driver(
            DRIVER_NAME.as_ptr(),
            DRIVER_NAME.len(),
            HIDS.as_ptr(),
            HIDS.len(),
            probe_c as usize,
            remove_c as usize,
            0,
        )
    }
}

/// Unregister the ACPI driver (module exit). The kernel calls
/// [`remove_c`] for the claimed device first.
pub fn exit() {
    // SAFETY: no pointers cross; the driver was registered by
    // `register` (or the call is a `-ENODEV` no-op).
    unsafe {
        narf_unregister_acpi_driver();
    }
}
