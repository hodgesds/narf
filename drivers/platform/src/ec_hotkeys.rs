// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EC hotkey → input-ring bridge.
//!
//! Laptop Fn-key blocks (brightness, volume, airplane mode, kbd
//! backlight, ...) are delivered as ACPI Embedded Controller query
//! events: the EC raises SCI, the host issues `EC_CMD_QUERY` (0x84),
//! reads a single byte naming the event, and the firmware's `_Qxx`
//! method runs. Linux drivers/platform/x86/*.c maps a per-vendor
//! table from `_Qxx` index → input subsystem `KEY_*`.
//!
//! We can't ship a complete per-vendor mapping in tree (each OEM
//! ships a different one in their EC firmware), but the *common*
//! events have settled on a small set of codes across HP, Dell,
//! Acer, ASUS, and Lenovo on AMD platforms over the last few
//! generations. We register the union as defaults and let
//! vendor-specific drivers override with `register_ec_hotkey`.
//!
//! Only query bytes with a registered mapping are claimed: the
//! bridge registers its dispatcher for exactly the indices in the
//! default table (plus any index a vendor driver claims through
//! [`register_ec_hotkey`]). A query byte nothing claims is dropped
//! — no input event, no `KeyCode::Unknown` — like Linux, where a
//! query byte with no registered handler is dropped (`-ENODATA`,
//! drivers/acpi/ec.c) and never reaches the input layer. That keeps
//! battery/AC `_Qxx` bytes (and any other subsystem's query bytes)
//! out of the input ring: the bridge never claims their slots, and
//! the AML `_Qxx` method still runs for them because
//! `handle_ec_gpe` evaluates it unconditionally, whether or not a
//! Rust handler is registered.
//!
//! Which `_Qxx` bytes a given firmware uses for AC/battery is a
//! firmware question, not a code one — it needs that machine's DSDT
//! `_Qxx` inventory (outstanding for the P14s). Nothing here guesses
//! at firmware assignments: the default table keeps only the
//! cross-vendor hotkey codes, and any byte the firmware uses for
//! battery/AC that collides with one of them is a follow-up for
//! the DSDT inventory to settle, not for this bridge to guess.
//!
//! Reference (Linux, GPL-2.0-or-later, citable post-relicense):
//! - drivers/platform/x86/hp-wmi.c (HP_KEY_* table).
//! - drivers/platform/x86/dell-laptop.c.
//! - drivers/acpi/ec.c (acpi_ec_query / acpi_ec_event_handler).

extern crate alloc;

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_aml::ec_events::{lookup_qxx_handler, register_qxx_handler, unregister_qxx_handler};
use narf_input::{push_key, KeyCode};
use narf_lib::sync::IrqSafeSpinLock;

/// Per-query-byte translation table. `None` = unmapped (dropped by
/// [`on_query`], never pushed to the input ring).
static HOTKEY_MAP: IrqSafeSpinLock<[Option<KeyCode>; 256]> = IrqSafeSpinLock::new([None; 256]);

static FIRES: AtomicU64 = AtomicU64::new(0);
static UNMAPPED: AtomicU64 = AtomicU64::new(0);

/// Claim the dispatch slot for `idx` for the bridge and record `code`
/// as its translation. Returns true iff the bridge now owns the slot.
///
/// The `_Qxx` registry holds one handler per index, so claiming a
/// slot another subsystem already registered (e.g. an AC/battery
/// driver's `_Qxx` handler) would steal its events. The bridge
/// therefore only claims a free slot, or one it already owns
/// (re-init is idempotent). A slot owned by another subsystem keeps
/// its handler and gets no mapping entry.
fn claim_hotkey(idx: u8, code: KeyCode) -> bool {
    match lookup_qxx_handler(idx) {
        Some(f) if !core::ptr::fn_addr_eq(f, on_query as fn(u8)) => false,
        _ => {
            register_qxx_handler(idx, on_query);
            HOTKEY_MAP.lock()[idx as usize] = Some(code);
            true
        }
    }
}

/// Install a translation entry — for an OEM driver that knows
/// its DSDT's `_Qxx` mapping. Idempotent (last write wins).
/// Also registers the bridge dispatcher for the index, so a
/// vendor-claimed byte outside the default table dispatches.
/// Does not steal a slot another subsystem already owns: in that
/// case the mapping is not recorded and the existing handler
/// keeps the byte.
pub fn register_ec_hotkey(query_byte: u8, code: KeyCode) {
    let _ = claim_hotkey(query_byte, code);
}

/// Count of EC hotkey events the bridge has dispatched.
pub fn fire_count() -> u64 {
    FIRES.load(Ordering::Acquire)
}

/// Count of EC hotkey events dropped for want of a mapping (never
/// pushed to the input ring). Linux drops such query bytes with
/// `-ENODATA`; this is the bridge-side count of the same drop.
pub fn unmapped_count() -> u64 {
    UNMAPPED.load(Ordering::Acquire)
}

/// `_Qxx` handler for a mapped index. Pushes a synthetic key press
/// + release pair so consumers that only listen for press edges
///   still see the event. An unmapped index is dropped without
///   touching the input ring — this only runs for indices the bridge
///   claimed, so reaching here unmapped means the mapping was
///   withdrawn; dropping is still the correct behaviour.
fn on_query(idx: u8) {
    let mapped = HOTKEY_MAP.lock()[idx as usize];
    let Some(code) = mapped else {
        UNMAPPED.fetch_add(1, Ordering::Release);
        return;
    };
    FIRES.fetch_add(1, Ordering::Release);
    if code == KeyCode::RfKill {
        // The airplane-mode key also drives the rfkill core so it
        // changes actual radio state, not just the key ring.
        crate::rfkill::toggle_all();
    }
    // Hotkeys are momentary — synthesize press + release. The input
    // ring is FIFO; consumers see both transitions in order.
    let _ = push_key(code, true);
    let _ = push_key(code, false);
}

/// Default cross-vendor mapping. Codes here are the *most common*
/// AMD-laptop _Qxx assignments — they're correct on a substantial
/// fraction of Phoenix / Renoir designs and harmless on the rest
/// (the wrong key fires; users can correct via `register_ec_hotkey`
/// from an OEM driver). Specific entries:
///   0x10..=0x17 — function-key block A (brightness, kbd backlight).
///   0x20..=0x27 — function-key block B (volume / media).
///   0x30..=0x37 — wireless / airplane / display switch.
///   0x80..=0x87 — power / lid / dock signaling.
fn default_table() -> &'static [(u8, KeyCode)] {
    &[
        (0x10, KeyCode::BrightnessDown),
        (0x11, KeyCode::BrightnessUp),
        (0x12, KeyCode::KbdIlluminationDown),
        (0x13, KeyCode::KbdIlluminationUp),
        (0x14, KeyCode::KbdIlluminationToggle),
        (0x20, KeyCode::Mute),
        (0x21, KeyCode::VolumeDown),
        (0x22, KeyCode::VolumeUp),
        (0x23, KeyCode::PlayPause),
        (0x24, KeyCode::NextSong),
        (0x25, KeyCode::PreviousSong),
        (0x26, KeyCode::Stop),
        (0x30, KeyCode::WLan),
        (0x31, KeyCode::RfKill),
        (0x32, KeyCode::TouchpadToggle),
        (0x80, KeyCode::Power),
        (0x81, KeyCode::Sleep),
        (0x82, KeyCode::WakeUp),
    ]
}

/// Install the default hotkey mapping + the `_Qxx` handlers for
/// exactly the indices in [`default_table`] — no catch-all.
/// Called from the Subsys init pass after the EC driver registers
/// — so the EC has its ports + GPE, and our `_Qxx` handlers
/// replace any stub the AML interpreter might have installed.
/// A slot another subsystem already claimed keeps its handler.
pub fn init() {
    let mut claimed = 0;
    for &(idx, code) in default_table() {
        if claim_hotkey(idx, code) {
            claimed += 1;
        }
    }
    let _ = writeln!(
        narf_console::Writer,
        "  acpi-ec-hotkeys: _Qxx dispatcher armed for {} mapped indices ({} default mappings)",
        claimed,
        default_table().len(),
    );
}

#[doc(hidden)]
pub fn __test_reset() {
    *HOTKEY_MAP.lock() = [None; 256];
    for idx in 0u16..256 {
        if lookup_qxx_handler(idx as u8)
            .is_some_and(|f| core::ptr::fn_addr_eq(f, on_query as fn(u8)))
        {
            unregister_qxx_handler(idx as u8);
        }
    }
    FIRES.store(0, Ordering::Release);
    UNMAPPED.store(0, Ordering::Release);
}

/// Test entrypoint — invoke the on_query path without going
/// through the SCI / EC port read.
#[doc(hidden)]
pub fn __test_inject(idx: u8) {
    on_query(idx);
}
