// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI's part of suspend-to-idle: which SCI wakes the machine. Linux
//! `drivers/acpi/sleep.c` (`acpi_s2idle_prepare`, `acpi_s2idle_wake`,
//! `acpi_s2idle_restore`), `drivers/acpi/ec.c` (`acpi_ec_dispatch_gpe`,
//! `acpi_ec_suspend_noirq`, `ec_no_wakeup`) and `drivers/acpi/x86/s2idle.c`
//! (`acpi_setup_ixx_gpes`, `acpi_x86_s2idle_check_ixx_gpes`), at 7.4-rc5.
//!
//! The SCI is a wake interrupt for the sleep. It fires for a button or an RTC
//! alarm, but the embedded controller (EC) raises it for the battery, the
//! charger and temperatures too. So before each halt [`wake`] finds out what it
//! was. A fixed event, or a GPE that is not the EC's, wakes the machine. The
//! EC's events are fetched and their `_Qxx` methods run right here, since no
//! task runs while the machine sleeps. The drivers those methods notify report
//! a wakeup event if theirs is one: an opened lid, a button, a battery at its
//! critical level. If none does, the SCI is armed again and the machine goes on
//! sleeping.
//!
//! For that time the suspend path holds the deferred ACPI work
//! ([`narf_power::acpi_work`]).
//!
//! A driver whose device shares the SCI's line says itself whether that device
//! woke the machine ([`narf_acpi::wakeup`]).

use super::*;
use narf_lib::tcb_arena::TcbArc;

use narf_acpi::gpe_wake;
use narf_bus::wakeup::set_acpi_s2idle_wakeup;
use narf_bus::wakeup_count::{pm_system_cancel_wakeup, pm_wakeup_pending};
use narf_firmware_smbios::{DmiField, DmiIdent};
use narf_power::acpi_device_pm::{AcpiPm, ACPI_STATE_S0};
use narf_power::device_pm::{self, DevicePmError, DevicePmOps};
use narf_power::pm_debug::debug_log;

/// How long [`prepare`] waits for the ACPI work of tasks. An EC command gives
/// up after 2.5 seconds.
const WORK_TIMEOUT_MS: u64 = 5000;

/// How often [`run_events`] looks for more. An event that comes again at once,
/// for ever, must not keep the suspend from going on.
const MAX_PASSES: u32 = 64;

/// `ec_no_wakeup`: the EC does not wake the machine.
static NO_WAKEUP: AtomicBool = AtomicBool::new(false);

/// `acpi_s2idle_ixx_gpe`, with `u32::MAX` for none.
static IXX_GPE: AtomicU32 = AtomicU32::new(u32::MAX);

/// `acpi_ec_no_wakeup`: machines whose EC would wake them again and again.
/// `DMI_MATCH`: every field contains its string.
const NO_WAKEUP_MACHINES: [&[(DmiField, &str)]; 8] = [
    &[
        (DmiField::SysVendor, "LENOVO"),
        (DmiField::ProductFamily, "Thinkpad X1 Carbon 6th"),
    ],
    &[
        (DmiField::SysVendor, "LENOVO"),
        (DmiField::ProductFamily, "ThinkPad X1 Yoga 3rd"),
    ],
    &[
        (DmiField::SysVendor, "HP"),
        (DmiField::ProductFamily, "103C_5336AN HP ZHAN 66 Pro"),
    ],
    // Lenovo Legion Go S: the touchscreen blocks hardware sleep after a wakeup
    // by the EC.
    &[
        (DmiField::BoardVendor, "LENOVO"),
        (DmiField::ProductName, "83L3"),
    ],
    &[
        (DmiField::BoardVendor, "LENOVO"),
        (DmiField::ProductName, "83N6"),
    ],
    &[
        (DmiField::BoardVendor, "LENOVO"),
        (DmiField::ProductName, "83Q2"),
    ],
    &[
        (DmiField::BoardVendor, "LENOVO"),
        (DmiField::ProductName, "83Q3"),
    ],
    // TUXEDO InfinityBook Pro AMD Gen9.
    &[(DmiField::BoardName, "GXxHRXx")],
];

/// `dmi_check_system(acpi_ec_no_wakeup)`, for a machine with these strings.
fn never_wakes<'a>(get: impl Fn(DmiField) -> Option<&'a [u8]>) -> bool {
    NO_WAKEUP_MACHINES.iter().any(|machine| {
        machine.iter().all(|&(field, wanted)| {
            get(field).is_some_and(|value| {
                value
                    .windows(wanted.len())
                    .any(|part| part == wanted.as_bytes())
            })
        })
    })
}

/// `s2idle_set_ops(&acpi_s2idle_ops)`, and the EC's own device PM.
pub(super) fn register() {
    if let Some(table) = narf_firmware_smbios::boot_table() {
        let ident = DmiIdent::decode(table);
        NO_WAKEUP.store(never_wakes(|field| ident.get(field)), Ordering::Release);
    }
    narf_filesystem::sysfs::add_builtin_param_rw(
        "acpi",
        "ec_no_wakeup",
        0o644,
        || narf_filesystem::sysfs::param_bool_text(NO_WAKEUP.load(Ordering::Acquire)),
        |buf| {
            NO_WAKEUP.store(
                narf_filesystem::sysfs::param_set_bool(buf)?,
                Ordering::Release,
            );
            Ok(())
        },
    );
    device_pm::register_device_pm_ops("acpi-ec", TcbArc::new(EcPm));
    narf_power::s2idle::s2idle_set_ops(narf_power::s2idle::S2idleOps {
        prepare,
        wake,
        restore,
    });
}

/// `acpi_setup_ixx_gpes`: a GPE with an `_Ixx` method is one the firmware uses
/// to wake the machine from suspend-to-idle without an EC. It stays on for the
/// sleep.
pub(super) fn setup_ixx_gpes() {
    for gpe in 0..=0xffu32 {
        let path = format!("\\_GPE._I{gpe:02X}");
        let method =
            narf_aml::find_node(&path).is_some_and(|n| n.kind == narf_aml::NodeKind::Method);
        // Its handler method also runs while the machine is awake.
        if !method || !narf_aml::gpe::enable_gpe_with_method(gpe) {
            continue;
        }
        let _ = gpe_wake::acpi_mark_gpe_for_wake(gpe);
        let _ = gpe_wake::acpi_set_gpe_wake_mask(gpe, true);
        let _ = IXX_GPE.compare_exchange(u32::MAX, gpe, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// `first_ec`: whether there is an EC, and its GPE.
fn first_ec() -> Option<Option<u32>> {
    FIRST_EC.lock().map(|(gpe, _)| gpe)
}

/// The EC's GPE, unless the EC may not wake the machine.
fn waking_ec_gpe() -> Option<u32> {
    first_ec()?.filter(|_| !NO_WAKEUP.load(Ordering::Acquire))
}

/// `acpi_ec_set_gpe_wake_mask`. "Some LPS0 systems require the EC GPE to be
/// enabled while suspended for certain wakeup devices to work"
/// (`lps0_device_attach`): only on such a machine does the EC wake
/// (`acpi_ec_mark_gpe_for_wake`).
fn set_ec_wake_mask(on: bool) {
    let Some(gpe) = waking_ec_gpe() else {
        return;
    };
    if narf_power::lps0::attached() {
        let _ = gpe_wake::acpi_mark_gpe_for_wake(gpe);
    }
    let _ = gpe_wake::acpi_set_gpe_wake_mask(gpe, on);
}

/// `acpi_os_wait_events_complete` and `acpi_ec_flush_work`, in a caller that
/// holds the ACPI work: run all that is pending, or up to the first wakeup.
/// Returns whether there is one, then, as [`pm_wakeup_pending`] may tell of an
/// event only once.
fn run_events(until_wakeup: bool) -> bool {
    for _ in 0..MAX_PASSES {
        if events_pending() {
            drain_events();
        }
        acpi_work::run_queued();
        if until_wakeup && pm_wakeup_pending() {
            return true;
        }
        if !events_pending() {
            break;
        }
    }
    false
}

/// `acpi_s2idle_prepare`.
fn prepare() {
    if let Some(sci) = narf_acpi::sci_vector() {
        if let Err(error) = narf_interrupts::wake::enable_irq_wake(sci) {
            let _ = writeln!(
                narf_console::Writer,
                "PM: Failed to enable wakeup from the ACPI interrupt: {error:?}"
            );
        }
        set_ec_wake_mask(true);
    }
    AcpiPm::firmware().acpi_enable_wakeup_devices(ACPI_STATE_S0);
    // Only the GPEs that may wake: no spurious wakeup.
    gpe_wake::enable_all_wakeup_gpes();
    // From here on nothing but this suspend runs the work. A task that is still
    // at it when the machine is about to sleep ends the sleep, in `wake`.
    acpi_work::hold();
    let _ = narf_aml::sync::wait_for_tasks(WORK_TIMEOUT_MS, || !acpi_work::task_running());
    // An EC that the storm guard gave up on brings no event until it has
    // answered a query. Its periodic look is a task, so ask it once here.
    if EC_STALLED_PASSES.load(Ordering::Acquire) > EC_STORM_THRESHOLD {
        EC_STALLED_PASSES.store(EC_STORM_THRESHOLD, Ordering::Release);
        queue_ec_gpe(EC_GPE.load(Ordering::Acquire));
    }
    run_events(false);
    set_acpi_s2idle_wakeup(true);
}

/// Run every ACPI event that has come by now, here and not in its task: the
/// suspend path keeps those from running until the last device has resumed.
pub(super) fn serve_events() {
    acpi_work::hold();
    let _ = narf_aml::sync::wait_for_tasks(WORK_TIMEOUT_MS, || !acpi_work::task_running());
    // The SCI may not have been delivered yet.
    narf_lib::sync::without_interrupts(|| record_pm1_irq() | record_gpes_irq());
    run_events(false);
    acpi_work::release();
    wake_drain_task();
}

/// What [`wake_up`] needs of the SCI.
trait Sci {
    /// `irqd_is_wakeup_armed`: it has not fired since it was armed.
    fn armed(&self) -> bool;
    /// `acpi_any_fixed_event_status_set`.
    fn fixed_event(&self) -> bool;
    /// `acpi_check_wakeup_handlers`.
    fn custom_handler(&self) -> bool;
    /// [`dispatch_gpe`].
    fn dispatch_gpe(&self) -> bool;
    /// [`run_events`], up to the first wakeup, and whether there was one.
    fn run_events(&self) -> bool;
    /// `pm_wakeup_clear(sci)` and `rearm_wake_irq(sci)`.
    fn rearm(&self);
}

/// The machine's SCI, on this vector.
struct AcpiSci(u8);

impl Sci for AcpiSci {
    fn armed(&self) -> bool {
        narf_interrupts::wake::is_wakeup_armed(self.0)
    }
    fn fixed_event(&self) -> bool {
        narf_acpi::events::any_fixed_event_status_set()
    }
    fn custom_handler(&self) -> bool {
        narf_acpi::wakeup::acpi_check_wakeup_handlers()
    }
    fn dispatch_gpe(&self) -> bool {
        dispatch_gpe()
    }
    fn run_events(&self) -> bool {
        run_events(true)
    }
    fn rearm(&self) {
        narf_interrupts::wake::pm_wakeup_clear(Some(self.0));
        narf_interrupts::wake::rearm_wake_irq(self.0);
    }
}

/// `acpi_s2idle_wake`: handle what the SCI was about, and say whether to wake
/// up. Interrupts are enabled.
fn wake() -> bool {
    let Some(sci) = narf_acpi::sci_vector() else {
        return pm_wakeup_pending();
    };
    // A task still at ACPI work has an event in its hands, and does not run now.
    acpi_work::task_running() || wake_up(&AcpiSci(sci))
}

fn wake_up(sci: &impl Sci) -> bool {
    // What came before the SCI turned into a wake interrupt, or was seen while
    // the platform's own methods used the EC.
    let mut pending = sci.run_events();
    while pending {
        // One that fired is off until it is rearmed.
        if sci.armed() {
            debug_log("PM: Wakeup unrelated to ACPI SCI\n");
            return true;
        }
        if sci.fixed_event() {
            debug_log("PM: ACPI fixed event wakeup\n");
            return true;
        }
        if sci.custom_handler() {
            debug_log("PM: ACPI custom handler wakeup\n");
            return true;
        }
        if sci.dispatch_gpe() {
            debug_log("PM: ACPI non-EC GPE wakeup\n");
            return true;
        }
        // The SCI brings nothing new before it is rearmed, so this comes from
        // the events just handled, or from another device.
        if sci.run_events() {
            debug_log("PM: Wakeup after ACPI Notify sync\n");
            return true;
        }
        debug_log("PM: Rearming ACPI SCI for wakeup\n");
        sci.rearm();
        pending = pm_wakeup_pending();
    }
    false
}

/// `acpi_ec_dispatch_gpe`, or without an EC `acpi_x86_s2idle_check_ixx_gpes`:
/// whether a GPE is a reason to wake up. If only the EC's, or the `_Ixx` one,
/// can have raised the SCI, the wakeup is taken back and that GPE's events are
/// queued for [`run_events`].
fn dispatch_gpe() -> bool {
    let ec = first_ec();
    let ixx = Some(IXX_GPE.load(Ordering::Acquire)).filter(|&gpe| gpe != u32::MAX);
    let own = ec.unwrap_or(ixx);
    if gpe_wake::any_gpe_status_set(own) {
        return true;
    }
    if ec.is_none() && own.is_none() {
        return false;
    }
    pm_system_cancel_wakeup();
    if ec.is_some() {
        ec_transaction::dispatch_in_band();
    } else {
        // acpi_dispatch_gpe: no other GPE is latched.
        narf_lib::sync::without_interrupts(record_gpes_irq);
    }
    false
}

/// `acpi_s2idle_restore`.
fn restore() {
    // The SCI is an ordinary interrupt again, but may not have been delivered
    // yet. The press that woke the machine has to be handled before the buttons
    // resume.
    narf_lib::sync::without_interrupts(|| record_pm1_irq() | record_gpes_irq());
    run_events(false);
    set_acpi_s2idle_wakeup(false);
    gpe_wake::enable_all_runtime_gpes();
    AcpiPm::firmware().acpi_disable_wakeup_devices(ACPI_STATE_S0);
    if let Some(sci) = narf_acpi::sci_vector() {
        set_ec_wake_mask(false);
        let _ = narf_interrupts::wake::disable_irq_wake(sci);
    }
    acpi_work::release();
    wake_drain_task();
}

/// `acpi_ec_pm`.
#[derive(Debug)]
struct EcPm;

impl EcPm {
    /// With `ec_no_wakeup` the EC's GPE is off for the sleep.
    fn set_gpe(on: bool) {
        if let (true, Some(Some(gpe))) = (NO_WAKEUP.load(Ordering::Acquire), first_ec()) {
            let _ = gpe_wake::acpi_set_gpe(gpe, on);
        }
    }
}

impl DevicePmOps for EcPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }

    fn suspend_noirq(&self) -> Result<(), DevicePmError> {
        Self::set_gpe(false);
        Ok(())
    }

    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        Self::set_gpe(true);
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
#[path = "ec_s2idle_tests.rs"]
mod tests;
