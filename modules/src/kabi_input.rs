// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Input-report KABI family (tracker #3944, input/platform lane).
//!
//! The kernel-side implementation behind the `narf_input_register`,
//! `narf_input_report_key`, `narf_input_report_switch`, and
//! `narf_input_unregister` exports (see `kabi.rs` — the exports are
//! thin validation + delegation; the registry lives here). This is
//! the sink a loadable input leaf (first user:
//! `drivers/platform/acpi_input`, ACPI lid `PNP0C0D` + power/sleep
//! buttons `PNP0C0C`/`PNP0C0E`) reports through, the input analogue
//! of the LED family's `narf_led_register` in `kabi_platform.rs`.
//!
//! ## Owner + generation identity
//!
//! A sink is identified by the pair (owner module id, generation).
//! Registration mints a fresh monotonic generation and hands it to
//! the module; every report and the unregister must present it.
//! Unload (explicit unregister, the loader backstop in
//! `syscalls.rs`, or the init-failure unwind) removes the entry, so
//! a stale generation — held by a previous load of the same module,
//! whose owner id a reload may reuse — is refused with `-ENODEV`
//! instead of reporting into a sink it no longer owns. This is the
//! fleet generation-identity rule applied to a report sink: no
//! boolean "registered" flag a stale holder could ride.
//!
//! ## State, dedup, and synthesized releases
//!
//! The registry tracks each sink's currently-pressed keys and
//! currently-on switches (allocated lazily: the vectors stay empty
//! until the first press/on report, and the registry itself
//! allocates only on the first registration). A repeat press or a
//! release of a key that is not pressed is a no-op success — the
//! Linux input core filters the same way (`input_get_disposition`)
//! — so consumers never see a doubled edge. On unregister/unload,
//! every still-pressed key gets a synthesized release and every
//! still-on switch a synthesized off, so a module that unloads
//! mid-press (or with the lid reported closed) cannot leave a stuck
//! key or a permanently-closed lid in the input core.
//!
//! ## Validation
//!
//! Key codes must decode through `KeyCode::from_evdev` to a real
//! key (`Reserved`/`Unknown` are `-EINVAL`): a module cannot inject
//! codes the input core has no meaning for. Switch codes are
//! bounded by `sw::SW_MAX`. Sink names are exclusive across owners
//! (`-EBUSY`, the LED-name rule) and a same-owner re-registration of
//! the same name is `-EEXIST` — unregister first, so the old
//! generation is invalidated explicitly rather than silently
//! replaced under a holder that still reports with it.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_input::{push_global, push_key, sw, InputEvent, KeyCode, SwitchEvent};
use narf_lib::sync::IrqSafeSpinLock;

/// One registered module input sink.
#[derive(Debug)]
struct InputSink {
    owner: u64,
    generation: u64,
    name: narf_lib::tcb_arena::TcbString,
    /// Evdev key codes currently pressed through this sink.
    pressed_keys: narf_lib::tcb_arena::TcbVec<u16>,
    /// `SW_*` codes currently on through this sink.
    switches_on: narf_lib::tcb_arena::TcbVec<u16>,
}

/// All module input sinks. Empty (no allocation) until the first
/// module registers one.
static SINKS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<InputSink>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Next generation to mint. Starts at 1: generation 0 is the
/// module-side "no sink" sentinel and is never valid.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Register an input sink named `name` for `owner`, returning the
/// generation the module must present on every report. Errors:
/// `-EINVAL` for a kernel (0) owner or an empty name, `-EBUSY` when
/// another module owns the name, `-EEXIST` when this owner already
/// has a sink with the name.
pub fn register_input_sink(owner: u64, name: &str) -> Result<u64, i32> {
    if owner == 0 || name.is_empty() {
        return Err(-22);
    }
    let mut sinks = SINKS.lock();
    if sinks.iter().any(|s| s.name == name && s.owner != owner) {
        return Err(-16);
    }
    if sinks.iter().any(|s| s.name == name && s.owner == owner) {
        return Err(-17);
    }
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::AcqRel);
    sinks.push(InputSink {
        owner,
        generation,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(name),
        pressed_keys: narf_lib::tcb_arena::TcbVec::new(),
        switches_on: narf_lib::tcb_arena::TcbVec::new(),
    });
    Ok(generation)
}

/// Report a key press/release through `owner`'s sink `generation`.
/// Repeat edges are filtered (see the module doc). Errors:
/// `-EINVAL` for a code with no `KeyCode`, `-ENODEV` when no sink
/// matches (owner, generation) — including a stale generation from
/// a previous load.
pub fn report_key(owner: u64, generation: u64, code: u16, pressed: bool) -> i32 {
    let key = KeyCode::from_evdev(code);
    if matches!(key, KeyCode::Reserved | KeyCode::Unknown) {
        return -22;
    }
    {
        let mut sinks = SINKS.lock();
        let Some(sink) = sinks
            .iter_mut()
            .find(|s| s.owner == owner && s.generation == generation)
        else {
            return -19;
        };
        let held = sink.pressed_keys.contains(&code);
        if pressed == held {
            return 0;
        }
        if pressed {
            sink.pressed_keys.push(code);
        } else {
            sink.pressed_keys.retain(|c| *c != code);
        }
    }
    push_key(key, pressed);
    0
}

/// Report a switch's new absolute state through `owner`'s sink
/// `generation` (`SW_LID` on = lid closed, per `narf_input::sw`).
/// Repeat states are filtered. Errors: `-EINVAL` for a code past
/// `SW_MAX`, `-ENODEV` for an unmatched (owner, generation).
pub fn report_switch(owner: u64, generation: u64, code: u16, on: bool) -> i32 {
    if code > sw::SW_MAX {
        return -22;
    }
    {
        let mut sinks = SINKS.lock();
        let Some(sink) = sinks
            .iter_mut()
            .find(|s| s.owner == owner && s.generation == generation)
        else {
            return -19;
        };
        let held = sink.switches_on.contains(&code);
        if on == held {
            return 0;
        }
        if on {
            sink.switches_on.push(code);
        } else {
            sink.switches_on.retain(|c| *c != code);
        }
    }
    push_global(InputEvent::Switch(SwitchEvent { code, on }));
    0
}

/// Drop one sink and synthesize releases for everything it still
/// holds. The caller has already removed it from the registry, so
/// no report can interleave with the synthesized edges.
fn release_sink(sink: InputSink) {
    for code in sink.pressed_keys {
        push_key(KeyCode::from_evdev(code), false);
    }
    for code in sink.switches_on {
        push_global(InputEvent::Switch(SwitchEvent { code, on: false }));
    }
}

/// Unregister `owner`'s sink `generation`, synthesizing releases
/// for held keys/switches. `-ENODEV` when nothing matches.
pub fn unregister_input_sink(owner: u64, generation: u64) -> i32 {
    let removed = {
        let mut sinks = SINKS.lock();
        match sinks
            .iter()
            .position(|s| s.owner == owner && s.generation == generation)
        {
            Some(pos) => sinks.remove(pos),
            None => return -19,
        }
    };
    release_sink(removed);
    0
}

/// Loader backstop: drop every sink owned by `owner` (unload and
/// init-failure unwind in `syscalls.rs`), synthesizing releases.
/// After this, every generation the module held is stale.
pub fn unregister_module_input_sinks(owner: u64) {
    let removed: Vec<InputSink> = {
        let mut sinks = SINKS.lock();
        let mut removed = Vec::new();
        let mut i = 0;
        while i < sinks.len() {
            if sinks[i].owner == owner {
                removed.push(sinks.remove(i));
            } else {
                i += 1;
            }
        }
        removed
    };
    for sink in removed {
        release_sink(sink);
    }
}

// ── Fixtures ─────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Result of draining the global input rings: the event count plus
/// the last key (`code`, `pressed`) and last switch (`code`, `on`)
/// seen, if any.
type DrainedEvents = (u32, Option<(KeyCode, bool)>, Option<(u16, bool)>);

/// Drain the global input rings into a count of key/switch events,
/// returning the last key and switch seen. The fixtures share the
/// global rings, so each drains before and after itself.
fn drain_events() -> DrainedEvents {
    let mut count = 0;
    let mut last_key = None;
    let mut last_switch = None;
    while let Some(ev) = narf_input::pop_global() {
        count += 1;
        match ev {
            InputEvent::Key(k) => last_key = Some((k.code, k.pressed)),
            InputEvent::Switch(s) => last_switch = Some((s.code, s.on)),
            _ => {}
        }
    }
    (count, last_key, last_switch)
}

/// Registration identity: name exclusivity across owners, same-owner
/// `-EEXIST`, and a stale generation refused after unregister +
/// re-register (the reload case).
fn smoke_kabi_input_register_identity() -> TestResult {
    let owner_a = 0x1A00u64;
    let owner_b = 0x1B00u64;
    unregister_module_input_sinks(owner_a);
    unregister_module_input_sinks(owner_b);
    let gen = match register_input_sink(owner_a, "test::kabi-input") {
        Ok(g) if g != 0 => g,
        _ => return TestResult::Fail("first registration must mint a generation"),
    };
    if register_input_sink(owner_b, "test::kabi-input") != Err(-16) {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("another module's sink name must be -EBUSY");
    }
    if register_input_sink(owner_a, "test::kabi-input") != Err(-17) {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("same-owner re-registration must be -EEXIST");
    }
    if register_input_sink(0, "test::kabi-input-2") != Err(-22) {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("kernel owner must be -EINVAL");
    }
    if unregister_input_sink(owner_a, gen) != 0 {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("unregister by (owner, generation) must succeed");
    }
    // Reload: same owner id, same name — a fresh generation, and the
    // old one is stale even though the owner matches.
    let gen2 = match register_input_sink(owner_a, "test::kabi-input") {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("re-registration after unregister must succeed"),
    };
    if gen2 == gen {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("reload must mint a new generation");
    }
    if report_key(owner_a, gen, 116, true) != -19 {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("stale generation report must be -ENODEV");
    }
    if report_key(owner_b, gen2, 116, true) != -19 {
        unregister_module_input_sinks(owner_a);
        return TestResult::Fail("another owner's generation must be -ENODEV");
    }
    unregister_module_input_sinks(owner_a);
    TestResult::Pass
}
kernel_test_in!("modules/kabi-input", smoke_kabi_input_register_identity);

/// Report path: key/switch edges reach the input core, repeat edges
/// are filtered, invalid codes are refused, and unload synthesizes
/// releases for a held key and an on switch.
fn smoke_kabi_input_report_and_unload_release() -> TestResult {
    let owner = 0x1C00u64;
    unregister_module_input_sinks(owner);
    narf_input::init_global_ring(64);
    let _ = drain_events();
    let gen = match register_input_sink(owner, "test::kabi-input-report") {
        Ok(g) => g,
        Err(_) => return TestResult::Fail("registration must succeed"),
    };
    // KEY_POWER (116) press + repeat press: one event.
    if report_key(owner, gen, 116, true) != 0 || report_key(owner, gen, 116, true) != 0 {
        unregister_module_input_sinks(owner);
        return TestResult::Fail("key press must succeed");
    }
    // SW_LID on + repeat on: one event.
    if report_switch(owner, gen, sw::SW_LID, true) != 0
        || report_switch(owner, gen, sw::SW_LID, true) != 0
    {
        unregister_module_input_sinks(owner);
        return TestResult::Fail("switch on must succeed");
    }
    // Invalid codes: Reserved (0), an unmapped key, past SW_MAX.
    if report_key(owner, gen, 0, true) != -22
        || report_key(owner, gen, 999, true) != -22
        || report_switch(owner, gen, sw::SW_MAX + 1, true) != -22
    {
        unregister_module_input_sinks(owner);
        return TestResult::Fail("invalid codes must be -EINVAL");
    }
    let (count, last_key, last_switch) = drain_events();
    if count != 2
        || last_key != Some((KeyCode::Power, true))
        || last_switch != Some((sw::SW_LID, true))
    {
        unregister_module_input_sinks(owner);
        return TestResult::Fail("exactly the two deduped edges must reach the core");
    }
    // Unload with the key still pressed and the lid still closed:
    // both get synthesized releases, nothing stays stuck.
    unregister_module_input_sinks(owner);
    let (count, last_key, last_switch) = drain_events();
    if count != 2
        || last_key != Some((KeyCode::Power, false))
        || last_switch != Some((sw::SW_LID, false))
    {
        return TestResult::Fail("unload must synthesize key + switch releases");
    }
    // And the generation is dead afterwards.
    if report_switch(owner, gen, sw::SW_LID, false) != -19 {
        return TestResult::Fail("report after unload must be -ENODEV");
    }
    narf_input::__reset_global_ring_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "modules/kabi-input",
    smoke_kabi_input_report_and_unload_release
);
