// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Power-service composition — wires this crate's real event sources
//! and state providers into `narf_power::service`, and installs the
//! action executor that owns the suspend authority.
//!
//! Before this glue, the platform lid driver and button driver
//! exposed subscriber APIs whose only subscribers were tests, the
//! suspend core had no production caller, and
//! `LaptopStateSnapshot` was never produced. The wiring:
//!
//! - lid transitions (`crate::lid`) → `service::on_lid_changed`
//! - button presses (`crate::buttons`) → `service::on_*_button_press`
//! - snapshot providers → live AML evaluation: battery `_BIX`-first
//!   with `_BIF` fallback + `_BST` (PNP0C0A, MSHW0146), AC `_PSR` (ACPI0003),
//!   the lid driver's cached state
//! - action executor → `PowerAction::Suspend` runs the suspend core
//!   with a freshly minted `Cap<Power, Invoke>` (this composition
//!   site is the authority owner; the service itself holds no cap),
//!   `PowerAction::Freeze` runs `s2idle::suspend_to_idle` under the
//!   same authority, and `PowerAction::PowerOff` defers to the
//!   orderly power-off worker.
//! - the `sleep_request` hook → userspace `/sys/power/state` stores
//!   land in the service's action queue (`freeze` → `Freeze`,
//!   `mem` → `Suspend`). Until this install runs, stores are refused
//!   with ENODEV by design (see `narf_power::sleep_request`).
//!
//! Providers re-walk the namespace and re-evaluate methods on every
//! snapshot, exactly like the platform drivers' own reads; snapshots
//! are UI/diagnostic-rate, not hot-path.

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_acpi::ac_adapter::AcAdapterState;
use narf_acpi::battery::{BatteryInfo, BatteryState, BatteryStatus, BatteryTech, PowerUnit};
use narf_capabilities::{Cap, Invoke};
use narf_lib::sync::SharedRegistryLock;
use narf_power::battery::{BatteryDevice, BatteryError};
use narf_power::service::{self, PowerAction, StateProviders};
use narf_power::sleep_request::{SleepRequestError, SleepState};

use crate::lid::LidEvent;

#[path = "power_service_sleep.rs"]
mod sleep;
pub(crate) use sleep::schedule_sleep;
pub use sleep::{last_sleep_request, SleepRequest};

/// The composition root's executor: owns the suspend authority and
/// runs actions from the power service's worker (task context).
#[derive(Debug)]
struct PlatformExecutor;

impl service::ActionExecutor for PlatformExecutor {
    fn execute(&self, action: PowerAction) {
        match action {
            PowerAction::Suspend | PowerAction::Freeze | PowerAction::Hibernate => {
                // This composition site owns minting. The service/sysfs
                // writer gets a queued acknowledgment; the retained request
                // exposes actual completion/refusal from the async task.
                let cap: Cap<narf_power::Power, Invoke> =
                    Cap::bootstrap_with(&crate::creator::creator())
                        .expect("creator-gated mint (#1538)");
                let _ = schedule_sleep(action, cap);
            }
            PowerAction::PowerOff => {
                // An explicit policy action: forced, so a missing poweroff
                // command still powers off (emergency sync + kernel
                // power-off), as Linux `orderly_poweroff(true)`.
                narf_power::orderly::orderly_poweroff(
                    narf_power::orderly::OrderlyReason::PowerService,
                    true,
                );
            }
        }
    }
}

/// The composition's `sleep_request` consumer: forward a parsed
/// userspace sleep request into the service's action queue. It only
/// queues — execution (and the `Cap<Power, Invoke>` it needs) is
/// the executor's, from the worker's task context — because the
/// sysfs writer whose context this runs in holds no Power
/// capability (see `narf_power::sleep_request` module docs).
/// Requests are never refused here: the cores' own gates (the S3
/// production gate, the s2idle arm/support gate) decide at
/// execution time whether a queued request actually sleeps the
/// machine, exactly as for event-driven requests.
fn forward_sleep_request(state: SleepState) -> Result<(), SleepRequestError> {
    service::request_action(match state {
        SleepState::Freeze => PowerAction::Freeze,
        SleepState::Mem => PowerAction::Suspend,
        SleepState::Disk => PowerAction::Hibernate,
    });
    Ok(())
}

/// One control-method battery's last good fused reading, by namespace path.
type LastGood = (alloc::string::String, (BatteryInfo, BatteryState));

/// The last good reading of every control-method battery (#2745).
static LAST_GOOD: SharedRegistryLock<alloc::vec::Vec<LastGood>> =
    SharedRegistryLock::new(alloc::vec::Vec::new());

/// Take one inventory per snapshot. Only use SBS when the platform has
/// no control-method battery nodes, not when a known pack failed a read.
fn battery_snapshot() -> alloc::vec::Vec<(BatteryInfo, BatteryState)> {
    let paths = narf_power::battery::enumerate()
        .into_iter()
        .map(|battery| battery.path)
        .collect();
    read_battery_inventory(
        paths,
        |path| {
            // Evaluate AML first; the cache lock only covers the merge.
            let read = control_method_battery_snapshot(path.clone());
            keep_last_good(&mut LAST_GOOD.lock(), path, read)
        },
        crate::sbs::snapshots,
    )
}

/// Linux keeps a battery's last good state across a failed update:
/// `acpi_battery_update` returns the error and leaves the old `_BIX` /
/// `_BST` state in place (drivers/acpi/battery.c). Do the same for a
/// transient failure ([`BatteryError::is_transient`], an EC timeout): the
/// pack keeps its last good reading instead of dropping out of the
/// snapshot for that poll. A removed battery (`NotPresent`) or a missing,
/// broken or malformed method drops the cached reading, so a stale
/// reading never outlives its battery or masks a firmware fault.
fn keep_last_good<T: Clone>(
    cache: &mut alloc::vec::Vec<(alloc::string::String, T)>,
    path: alloc::string::String,
    read: Result<T, BatteryError>,
) -> Option<T> {
    let slot = cache.iter().position(|(cached, _)| *cached == path);
    match (read, slot) {
        (Ok(reading), Some(index)) => {
            cache[index].1 = reading.clone();
            Some(reading)
        }
        (Ok(reading), None) => {
            cache.push((path, reading.clone()));
            Some(reading)
        }
        (Err(error), Some(index)) if error.is_transient() => Some(cache[index].1.clone()),
        (Err(_), Some(index)) => {
            cache.swap_remove(index);
            None
        }
        (Err(_), None) => None,
    }
}

fn read_battery_inventory<T>(
    mut paths: alloc::vec::Vec<alloc::string::String>,
    read: impl FnMut(alloc::string::String) -> Option<T>,
    sbs: impl FnOnce() -> alloc::vec::Vec<T>,
) -> alloc::vec::Vec<T> {
    if paths.is_empty() {
        return sbs();
    }
    // ThinkPad BAT0 is the conventional primary. Use the full AML path
    // to give all remaining packs a stable order across enumerations.
    let is_primary = |s: &str| s.rsplit(['.', '\\']).next() == Some("BAT0");
    paths.sort_unstable_by(|a, b| is_primary(b).cmp(&is_primary(a)).then_with(|| a.cmp(b)));
    paths.into_iter().filter_map(read).collect()
}

/// Saturating `u64` → `u32` for the snapshot conversion. Real
/// capacities are far below `u32::MAX`, and saturating keeps the
/// `0xFFFF_FFFF` unknown sentinel intact.
fn sat_u32(v: u64) -> u32 {
    v.min(u32::MAX as u64) as u32
}

/// Map a `power`-shape battery info onto the `narf_acpi` shape
/// the fused snapshot carries. Lossless for the fields the
/// snapshot uses: `_BIF`-sourced infos keep their unknown
/// markers (`0xFFFF_FFFF` for the `_BIX`-only fields), which the
/// `narf_acpi` shape also reads as unknown; `power_unit` /
/// `technology` follow Linux's `== 1` check (anything else reads
/// as the mW / primary default). The leniency stands: Linux
/// stores those ints raw with no range validation
/// (`drivers/acpi/battery.c:489-522`, pinned v7.4-rc5 `fe6ff8d5`)
/// and only maps the type string (`acpi_battery_technology`,
/// `:147-161`), so rejecting an out-of-range int here would drop
/// a battery Linux serves (Refs #2735).
pub(crate) fn power_info_to_acpi_info(info: &narf_power::battery::BatteryInfo) -> BatteryInfo {
    BatteryInfo {
        power_unit: if info.power_unit == 1 {
            PowerUnit::MilliAmp
        } else {
            PowerUnit::MilliWatt
        },
        design_capacity: sat_u32(info.design_capacity),
        last_full_capacity: sat_u32(info.last_full_charge),
        technology: if info.technology == 1 {
            BatteryTech::Secondary
        } else {
            BatteryTech::Primary
        },
        design_voltage_mv: sat_u32(info.design_voltage),
        design_capacity_warning: sat_u32(info.design_capacity_warning),
        design_capacity_low: sat_u32(info.design_capacity_low),
        model_number: info.model_number.clone(),
        serial_number: info.serial_number.clone(),
        battery_type: info.battery_type.clone(),
        oem_info: info.oem_info.clone(),
    }
}

/// One present control-method battery's fused info + state, or why
/// there is none (absent, timed out, missing / broken method), via the
/// shared info path (`narf_power::battery::BatteryDevice::info`:
/// `_BIX` first, `_BIF` fallback) and the live `_BST` read — the
/// same path the sysfs bridge reads, so the snapshot and sysfs
/// can no longer disagree about which method supplies the info
/// (Refs #2725), corrected by the same battery quirks
/// (`narf_power::battery_quirks`, #2744). The `power` info shape is
/// converted to the
/// `narf_acpi` shape the service's snapshot type carries (see
/// [`power_info_to_acpi_info`]).
///
/// Note: `_BST` comes through the same `BatteryDevice::status()`
/// the sysfs bridge uses, so its state word is masked to the
/// modelled bits (`KNOWN_MASK = 0b111`, dropping the reserved
/// upper bits and the unmodelled CHARGE_LIMIT bit) where the old
/// hand-rolled snapshot kept the raw word. The snapshot's
/// consumers only read DISCHARGING / CHARGING / CRITICAL, so no
/// consumer-visible field changes; the CHARGE_LIMIT mapping is
/// #2727's scope.
fn control_method_battery_snapshot(
    path: alloc::string::String,
) -> Result<(BatteryInfo, BatteryState), BatteryError> {
    let bat = BatteryDevice { path };
    if !bat.present()? {
        return Err(BatteryError::NotPresent);
    }
    let mut info = bat.info()?;
    let mut status = bat.status()?;
    // The battery DMI / firmware quirks, as the sysfs bridge renders
    // them (Linux `acpi_battery_quirks` after a successful update).
    narf_power::battery_quirks::apply(
        &mut info,
        &mut status,
        narf_power::battery_quirks::BatteryQuirkPlatform::boot(),
    );
    Ok((
        power_info_to_acpi_info(&info),
        BatteryState {
            status: BatteryStatus(status.state.0 as u32),
            present_rate: sat_u32(status.present_rate),
            remaining_capacity: sat_u32(status.remaining_capacity),
            present_voltage_mv: sat_u32(status.present_voltage),
        },
    ))
}

/// First probed AC adapter's live state (`_PSR`).
fn ac_snapshot() -> Option<AcAdapterState> {
    // Use the strict, full-width _PSR read used at probe. An invalid
    // method return is unknown, not a synthetic zero/offline reading.
    let adapter = narf_power::ac::adapters().into_iter().next()?;
    Some(if adapter.present().ok()? {
        AcAdapterState::Online
    } else {
        AcAdapterState::Offline
    })
}

/// The (first) lid's cached state, mapped onto the `narf_acpi` type
/// the shared snapshot uses. The lid driver maintains the cache
/// from EC events, so this read never evaluates AML.
fn lid_snapshot() -> Option<narf_acpi::lid::LidState> {
    match crate::lid::lids().first().map(|d| d.state()) {
        Some(crate::lid::LidState::Closed) => Some(narf_acpi::lid::LidState::Closed),
        Some(crate::lid::LidState::Open) => Some(narf_acpi::lid::LidState::Open),
        _ => None,
    }
}

fn providers() -> StateProviders {
    StateProviders {
        ac_adapter: Some(Arc::new(ac_snapshot)),
        lid: Some(Arc::new(lid_snapshot)),
        battery: Some(Arc::new(battery_snapshot)),
        cpu_temp_mc: None,
        gpu_temp_mc: None,
    }
}

/// Stage::Late composition: install the executor, the warning hook,
/// and the state providers; subscribe the event sources. Runs after
/// this crate's Stage::Subsys driver initcalls (lid, buttons) and
/// after narf-power's Stage::Late service-worker registration —
/// and even if the order flipped, queued requests and subscriptions
/// are order-tolerant (requests wait for an executor).
pub fn init() {
    let cap = narf_power::bootstrap_power_authority();
    let _ = narf_power::pci_wake::install_authority(&cap);
    let _ = service::install_action_executor(&cap, Arc::new(PlatformExecutor));
    // Userspace trigger composition: with the executor in place,
    // install the sleep-request hook so `/sys/power/state` stores
    // reach the service. Installing it here (and only here) is
    // what keeps the store's fail-closed shape honest — no
    // composition, no consumer, ENODEV.
    narf_power::sleep_request::set_sleep_request_hook(forward_sleep_request);
    // A log line only, by design: Linux has no in-kernel low-battery
    // warning or action. The hook fires at UPower's Critical level
    // (discharging at or below 5%, AC offline); suspending or powering
    // off at its Action level stays userspace policy.
    let _ = service::install_warning_hook(
        &cap,
        Arc::new(|| {
            let _ = writeln!(
                narf_console::Writer,
                "  power-service: WARNING: battery at or below 5% with AC offline — save your work"
            );
        }),
    );
    let _ = service::register_state_providers(&cap, providers());

    crate::lid::subscribe(|event| match event {
        LidEvent::Closed => service::on_lid_changed(true),
        LidEvent::Opened => service::on_lid_changed(false),
    });
    crate::buttons::subscribe_power(|_| service::on_power_button_press());
    crate::buttons::subscribe_sleep(|_| service::on_sleep_button_press());

    let _ = writeln!(
        narf_console::Writer,
        "  power-service: event/policy wiring installed"
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod inventory_tests {
    use super::{keep_last_good, read_battery_inventory};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_power::battery::BatteryError;

    /// #2745: a transient `_BST` / `_BIX` / `_STA` failure (EC timeout)
    /// used to drop the pack from the snapshot. It now keeps the last good
    /// reading; a removed battery or a permanent fault drops it.
    fn smoke_battery_snapshot_keeps_last_good_on_timeout() -> TestResult {
        let mut cache = alloc::vec::Vec::new();
        let bat0 = || alloc::string::String::from("\\_SB.BAT0");
        if keep_last_good(&mut cache, bat0(), Err::<u8, _>(BatteryError::Timeout)).is_some() {
            return TestResult::Fail("a timeout with nothing cached fabricated a reading");
        }
        if keep_last_good(&mut cache, bat0(), Ok(80)) != Some(80) {
            return TestResult::Fail("a good reading was not reported");
        }
        if keep_last_good(&mut cache, bat0(), Err(BatteryError::Timeout)) != Some(80) {
            return TestResult::Fail("an EC timeout dropped the last good reading");
        }
        if keep_last_good(&mut cache, "\\_SB.BAT1".into(), Err(BatteryError::Timeout)).is_some() {
            return TestResult::Fail("one pack's reading leaked to another");
        }
        if keep_last_good(&mut cache, bat0(), Ok(79)) != Some(79)
            || keep_last_good(&mut cache, bat0(), Err(BatteryError::Timeout)) != Some(79)
        {
            return TestResult::Fail("a newer good reading did not replace the cached one");
        }
        for error in [
            BatteryError::NotPresent,
            BatteryError::MethodMissing,
            BatteryError::EvalFailed,
            BatteryError::NotAPackage,
            BatteryError::InvalidField,
        ] {
            keep_last_good(&mut cache, bat0(), Ok(79));
            if keep_last_good(&mut cache, bat0(), Err(error)).is_some()
                || keep_last_good(&mut cache, bat0(), Err(BatteryError::Timeout)).is_some()
            {
                return TestResult::Fail("a removed or broken battery kept a stale reading");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers-platform",
        smoke_battery_snapshot_keeps_last_good_on_timeout
    );

    fn smoke_control_method_battery_inventory() -> TestResult {
        let paths = || alloc::vec!["EC.BAT1".into(), "EC.BAT0".into()];
        let all = read_battery_inventory(paths(), Some, alloc::vec::Vec::new);
        if all != ["EC.BAT0", "EC.BAT1"] {
            return TestResult::Fail("BAT0 not preferred or secondary lost");
        }
        // BAT0 has been removed or its status read failed. BAT1's
        // critical reading must survive, with no duplicate or SBS pack.
        let mut reads = 0;
        let packs = read_battery_inventory(
            paths(),
            |path| {
                reads += 1;
                (path == "EC.BAT1").then_some(true)
            },
            || alloc::vec![false],
        );
        if reads != 2 || packs != [true] {
            return TestResult::Fail("unreadable BAT0 hid or duplicated critical BAT1");
        }
        if !read_battery_inventory(paths(), |_| None, || alloc::vec![1]).is_empty() {
            return TestResult::Fail("failed control-method reads fell through to SBS");
        }
        if read_battery_inventory(alloc::vec![], |_| None, || alloc::vec![1, 2]) != [1, 2] {
            return TestResult::Fail("SBS-only inventory did not preserve both slots");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform", smoke_control_method_battery_inventory);
}
