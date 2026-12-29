// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/sysfs.c (acpi_irq_stats_init, counter_show,
// counter_set, get_status). Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/acpi/interrupts/`, created when the SCI handler is
//! installed (`acpi_os_install_interrupt_handler` → `acpi_irq_stats_init`).
//!
//! One 0644 file per FADT GPE (`gpe00` .. `gpeNN`, `%02X`), per fixed event
//! (`ff_pmtimer`, `ff_gbl_lock`, `ff_pwr_btn`, `ff_slp_btn`, `ff_rt_clk`)
//! and `gpe_all`, `sci`, `sci_not`, `error`. A read is the `%8u` count of
//! `narf_acpi::events`; for a GPE or fixed event it is followed by
//! `  EN`/`    `, ` STS`/`    `, the dispatch state (` invalid     `
//! without a handler, ` enabled     `, ` wake_enabled`, ` disabled    `)
//! and ` masked  `/` unmasked`. Writing `disable`, `enable`, `clear`,
//! `mask` or `unmask` (with the newline `echo` adds) acts on the event, a
//! number sets its count, and writing `sci` clears every counter; anything
//! else, or an event without a handler, is -EINVAL.
//!
//! LINUX-GAP: GPEs outside a byte-port FADT block, or numbered 128 and up,
//! have no register access in NARF (`narf_acpi::gpe_wake`), so their files
//! read -ENXIO where Linux shows their state.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_acpi::events::{
    self, Counter, ACPI_EVENT_FLAG_ENABLED, ACPI_EVENT_FLAG_ENABLE_SET,
    ACPI_EVENT_FLAG_HAS_HANDLER, ACPI_EVENT_FLAG_MASKED, ACPI_EVENT_FLAG_STATUS_SET,
    ACPI_EVENT_FLAG_WAKE_ENABLED, ACPI_NUM_FIXED_EVENTS,
};
use narf_acpi::gpe_wake;
use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_fallible_attr, kobject_add_writable_attr,
    register_provider, SysfsProvider,
};
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

/// The fixed-event file names, by `ACPI_EVENT_*`.
const FIXED_NAMES: [&str; ACPI_NUM_FIXED_EVENTS as usize] = [
    "ff_pmtimer",
    "ff_gbl_lock",
    "ff_pwr_btn",
    "ff_slp_btn",
    "ff_rt_clk",
];

/// Every counter `acpi_irq_stats_init` creates a file for, in its order.
fn counters(num_gpes: u32) -> impl Iterator<Item = Counter> {
    (0..num_gpes)
        .map(Counter::Gpe)
        .chain((0..ACPI_NUM_FIXED_EVENTS).map(Counter::Fixed))
        .chain([
            Counter::GpeAll,
            Counter::Sci,
            Counter::SciNot,
            Counter::Error,
        ])
}

/// The `gpe%02X` names, made once each.
fn gpe_name(n: u32) -> &'static str {
    static NAMES: SharedRegistryLock<Vec<&'static str>> = SharedRegistryLock::new(Vec::new());
    let mut names = NAMES.lock();
    while names.len() <= n as usize {
        let next = names.len();
        names.push(alloc::boxed::Box::leak(
            format!("gpe{next:02X}").into_boxed_str(),
        ));
    }
    names[n as usize]
}

fn name(c: Counter) -> &'static str {
    match c {
        Counter::Gpe(n) => gpe_name(n),
        Counter::Fixed(e) => FIXED_NAMES[usize::from(e)],
        Counter::GpeAll => "gpe_all",
        Counter::Sci => "sci",
        Counter::SciNot => "sci_not",
        Counter::Error => "error",
    }
}

/// `get_status`: the event's `ACPI_EVENT_FLAG_*`, `None` for the counters
/// that have none (`gpe_all`, `sci`, `sci_not`, `error`).
fn status(c: Counter) -> Option<Result<u32, FsError>> {
    match c {
        Counter::Gpe(n) => Some(
            // acpi_get_gpe_device: -ENXIO for a GPE in no block.
            gpe_wake::gpe_status(n)
                .map(|flags| {
                    let handled = narf_aml::gpe::has_handler(n)
                        || narf_power::acpi_device_pm::gpe_has_notify(n);
                    flags
                        | if handled {
                            ACPI_EVENT_FLAG_HAS_HANDLER
                        } else {
                            0
                        }
                })
                .ok_or(FsError::NoDeviceAddress),
        ),
        // Only without a parsed FADT, when no SCI (and so no file) exists.
        Counter::Fixed(e) => Some(events::fixed_event_status(e).ok_or(FsError::NoDevice)),
        _ => None,
    }
}

/// `counter_show`'s text after the count.
pub fn flags_text(flags: u32) -> String {
    let has = |flag| flags & flag != 0;
    let mut s = String::new();
    s.push_str(if has(ACPI_EVENT_FLAG_ENABLE_SET) {
        "  EN"
    } else {
        "    "
    });
    s.push_str(if has(ACPI_EVENT_FLAG_STATUS_SET) {
        " STS"
    } else {
        "    "
    });
    s.push_str(if !has(ACPI_EVENT_FLAG_HAS_HANDLER) {
        " invalid     "
    } else if has(ACPI_EVENT_FLAG_ENABLED) {
        " enabled     "
    } else if has(ACPI_EVENT_FLAG_WAKE_ENABLED) {
        " wake_enabled"
    } else {
        " disabled    "
    });
    s.push_str(if has(ACPI_EVENT_FLAG_MASKED) {
        " masked  "
    } else {
        " unmasked"
    });
    s
}

/// `counter_show`: a status read failure fails the read.
fn show(c: Counter) -> Result<String, FsError> {
    let mut s = format!("{:8}", events::count(c));
    if let Some(flags) = status(c) {
        s.push_str(&flags_text(flags?));
    }
    s.push('\n');
    Ok(s)
}

/// What a write to a GPE or fixed-event file asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Disable,
    Enable,
    Clear,
    Mask(bool),
    SetCount(u32),
}

/// `counter_set`'s choice for an event with status `flags`: a GPE is
/// disabled / enabled by its run-time enable (`ENABLED`), a fixed event by
/// its enable bit (`ENABLE_SET`); only a GPE masks; a number sets the
/// count (`kstrtoul(buf, 0)`, kept as `u32`). -EINVAL without a handler or
/// for anything else.
pub fn decide(gpe: bool, flags: u32, buf: &[u8]) -> Result<Action, FsError> {
    if flags & ACPI_EVENT_FLAG_HAS_HANDLER == 0 {
        return Err(FsError::InvalidData);
    }
    let on = flags
        & if gpe {
            ACPI_EVENT_FLAG_ENABLED
        } else {
            ACPI_EVENT_FLAG_ENABLE_SET
        }
        != 0;
    Ok(match buf {
        b"disable\n" if on => Action::Disable,
        b"enable\n" if !on => Action::Enable,
        b"clear\n" if flags & ACPI_EVENT_FLAG_STATUS_SET != 0 => Action::Clear,
        b"mask\n" if gpe => Action::Mask(true),
        b"unmask\n" if gpe => Action::Mask(false),
        _ => core::str::from_utf8(buf)
            .ok()
            .and_then(|s| narf_filesystem::fsopts::kstrtou64(s, 0))
            .map(|v| Action::SetCount(v as u32))
            .ok_or(FsError::InvalidData)?,
    })
}

/// `counter_set`.
fn store(c: Counter, buf: &[u8]) -> Result<(), FsError> {
    if c == Counter::Sci {
        events::clear_counts();
        return Ok(());
    }
    // get_status refuses gpe_all, sci_not and error.
    let flags = status(c).ok_or(FsError::InvalidData)??;
    let ok = match (c, decide(matches!(c, Counter::Gpe(_)), flags, buf)?) {
        (_, Action::SetCount(v)) => {
            events::set_count(c, v);
            true
        }
        (Counter::Gpe(n), Action::Disable) => gpe_wake::drop_runtime_reference(n).is_ok(),
        (Counter::Gpe(n), Action::Enable) => gpe_wake::acpi_enable_gpe(n).is_ok(),
        (Counter::Gpe(n), Action::Clear) => gpe_wake::acpi_clear_gpe(n).is_ok(),
        (Counter::Gpe(n), Action::Mask(m)) => gpe_wake::acpi_mask_gpe(n, m).is_ok(),
        (Counter::Fixed(e), Action::Disable) => events::set_fixed_event_enabled(e, false),
        (Counter::Fixed(e), Action::Enable) => events::set_fixed_event_enabled(e, true),
        (Counter::Fixed(e), Action::Clear) => {
            events::clear_fixed_event(e);
            true
        }
        _ => false,
    };
    // ACPI_FAILURE(result) → -EINVAL.
    if ok {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

fn populate() {
    let acpi = get_or_create_child(&get_or_create_child(&get_root(), "firmware"), "acpi");
    acpi.remove_child("interrupts");
    let dir = get_or_create_child(&acpi, "interrupts");
    for c in counters(events::num_gpes()) {
        let name = name(c);
        // 0644 with `counter_set`; the show replaces the infallible one so a
        // status read failure reaches the reader.
        kobject_add_writable_attr(&dir, name, String::new, move |buf| store(c, buf));
        kobject_add_fallible_attr(&dir, name, move || show(c));
    }
}

/// Publish `/sys/firmware/acpi/interrupts/` once the SCI handler is live,
/// and keep it across sysfs rebuilds.
pub fn publish() {
    populate();
    register_provider(SysfsProvider {
        name: "acpi-interrupts",
        populate,
    });
}

// ── Smoke tests ───────────────────────────────────────────────────────

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const HANDLER: u32 = ACPI_EVENT_FLAG_HAS_HANDLER;

    /// `counter_show`'s columns and `counter_set`'s choices, from Linux's
    /// `drivers/acpi/sysfs.c`.
    fn smoke_acpi_interrupts_text_and_writes() -> TestResult {
        let text = |parts: [&str; 4]| parts.concat();
        if flags_text(0) != text(["    ", "    ", " invalid     ", " unmasked"])
            || flags_text(HANDLER | ACPI_EVENT_FLAG_ENABLED | ACPI_EVENT_FLAG_ENABLE_SET)
                != text(["  EN", "    ", " enabled     ", " unmasked"])
            || flags_text(HANDLER | ACPI_EVENT_FLAG_WAKE_ENABLED | ACPI_EVENT_FLAG_STATUS_SET)
                != text(["    ", " STS", " wake_enabled", " unmasked"])
            || flags_text(HANDLER | ACPI_EVENT_FLAG_MASKED)
                != text(["    ", "    ", " disabled    ", " masked  "])
            || format!("{:8}", 42u32) != "      42"
        {
            return TestResult::Fail("counter_show columns");
        }
        let names: Vec<&str> = counters(2).map(name).collect();
        if names
            != [
                "gpe00",
                "gpe01",
                "ff_pmtimer",
                "ff_gbl_lock",
                "ff_pwr_btn",
                "ff_slp_btn",
                "ff_rt_clk",
                "gpe_all",
                "sci",
                "sci_not",
                "error",
            ]
            || gpe_name(0x6e) != "gpe6E"
        {
            return TestResult::Fail("acpi_irq_stats_init names");
        }
        let enabled = HANDLER | ACPI_EVENT_FLAG_ENABLED;
        let checks = [
            (decide(true, enabled, b"disable\n"), Ok(Action::Disable)),
            (
                decide(true, HANDLER, b"disable\n"),
                Err(FsError::InvalidData),
            ),
            (decide(true, HANDLER, b"enable\n"), Ok(Action::Enable)),
            (
                decide(true, enabled, b"enable\n"),
                Err(FsError::InvalidData),
            ),
            (decide(true, HANDLER, b"clear\n"), Err(FsError::InvalidData)),
            (
                decide(true, HANDLER | ACPI_EVENT_FLAG_STATUS_SET, b"clear\n"),
                Ok(Action::Clear),
            ),
            (decide(true, HANDLER, b"mask\n"), Ok(Action::Mask(true))),
            (decide(true, HANDLER, b"unmask\n"), Ok(Action::Mask(false))),
            (decide(true, HANDLER, b"disable"), Err(FsError::InvalidData)),
            (decide(true, HANDLER, b"0x10\n"), Ok(Action::SetCount(16))),
            (decide(true, HANDLER, b"017"), Ok(Action::SetCount(15))),
            (
                decide(true, HANDLER, b"0x100000001\n"),
                Ok(Action::SetCount(1)),
            ),
            (decide(true, 0, b"enable\n"), Err(FsError::InvalidData)),
            // A fixed event goes by its enable bit and does not mask.
            (
                decide(false, HANDLER | ACPI_EVENT_FLAG_ENABLE_SET, b"disable\n"),
                Ok(Action::Disable),
            ),
            (
                decide(false, enabled, b"disable\n"),
                Err(FsError::InvalidData),
            ),
            (decide(false, HANDLER, b"mask\n"), Err(FsError::InvalidData)),
        ];
        if checks.iter().any(|(got, want)| got != want) {
            return TestResult::Fail("counter_set choices");
        }
        // gpe_all, sci_not and error refuse writes; a number written to a
        // fixed event sets its count.
        if store(Counter::GpeAll, b"0\n") != Err(FsError::InvalidData)
            || store(Counter::Error, b"0\n") != Err(FsError::InvalidData)
        {
            return TestResult::Fail("get_status refuses the totals");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "platform/acpi-interrupts",
        smoke_acpi_interrupts_text_and_writes
    );

    /// A GPE file against the scoped GPE register model: the count and
    /// state columns follow the registers and `gpe_wake`'s slot, `mask`
    /// turns the enable bit off and `unmask` back on, `disable` drops the
    /// run-time enable.
    #[cfg(target_arch = "x86_64")]
    fn smoke_acpi_interrupts_gpe_file() -> TestResult {
        let block = narf_acpi::GpeBlockInfo {
            address: 0x700,
            byte_count: 4,
            base_gsi: 64,
            address_space: 1,
            bit_offset: 0,
            access_size: 1,
        };
        // GPE 65 latched.
        let mut bytes = [0x02, 0, 0, 0];
        // SAFETY: serialized smoke owning the scoped register model.
        let registers = match unsafe { gpe_wake::__test_registers(block, &mut bytes) } {
            Ok(model) => model,
            Err(_) => return TestResult::Fail("GPE byte model registration failed"),
        };
        let bare = status(Counter::Gpe(65))
            .and_then(Result::ok)
            .map(|f| f & !HANDLER);
        narf_acpi::enable_gpe(65);
        let on = status(Counter::Gpe(65))
            .and_then(Result::ok)
            .map(|f| f & !HANDLER);
        let masked = gpe_wake::acpi_mask_gpe(65, true).is_ok() && registers.byte(2) == 0;
        let remask = gpe_wake::acpi_mask_gpe(65, true).is_err();
        let mask_flags = gpe_wake::gpe_status(65);
        let unmasked = gpe_wake::acpi_mask_gpe(65, false).is_ok() && registers.byte(2) == 0x02;
        let dropped = gpe_wake::drop_runtime_reference(65).is_ok()
            && registers.byte(2) == 0
            && gpe_wake::drop_runtime_reference(65).is_err();
        let cleared = gpe_wake::acpi_clear_gpe(65).is_ok() && registers.byte(0) == 0;
        let outside = status(Counter::Gpe(90));
        drop(registers);
        if bare != Some(ACPI_EVENT_FLAG_STATUS_SET)
            || on
                != Some(
                    ACPI_EVENT_FLAG_ENABLED
                        | ACPI_EVENT_FLAG_ENABLE_SET
                        | ACPI_EVENT_FLAG_STATUS_SET,
                )
        {
            return TestResult::Fail("acpi_hw_get_gpe_status flags");
        }
        if !masked
            || !remask
            || mask_flags
                != Some(
                    ACPI_EVENT_FLAG_ENABLED | ACPI_EVENT_FLAG_MASKED | ACPI_EVENT_FLAG_STATUS_SET,
                )
            || !unmasked
        {
            return TestResult::Fail("acpi_mask_gpe differs from ACPICA");
        }
        if !dropped || !cleared {
            return TestResult::Fail("disable / clear differ from ACPICA");
        }
        if outside.is_some_and(|r| r.is_ok()) {
            // GPE 90 is outside the 16-GPE block at 64: -ENXIO.
            return TestResult::Fail("a GPE outside every block must read -ENXIO");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("platform/acpi-interrupts", smoke_acpi_interrupts_gpe_file);
}
