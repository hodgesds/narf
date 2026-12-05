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
//!   with `_BIF` fallback + `_BST` (PNP0C0A), AC `_PSR` (ACPI0003),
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

use narf_acpi::ac_adapter::{decode_psr, AcAdapterState};
use narf_acpi::battery::{BatteryInfo, BatteryState, BatteryStatus, BatteryTech, PowerUnit};
use narf_aml::eval::evaluate_method;
use narf_aml::find_all_devices_by_hid;
use narf_capabilities::{Cap, Invoke};
use narf_power::battery::BatteryDevice;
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
                let cap: Cap<narf_power::Power, Invoke> = Cap::bootstrap();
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

/// Battery provider for the power service: one battery
/// abstraction over two transports. The ACPI control-method
/// battery (`PNP0C0A`) wins where one exists; machines whose
/// battery subsystem is an ACPI Smart Battery Subsystem
/// (`ACPI0002`) have no control-method battery at all, so the
/// provider falls back to the SBS driver's snapshot, which
/// returns the same `(BatteryInfo, BatteryState)` pair.
fn battery_snapshot() -> Option<(BatteryInfo, BatteryState)> {
    match control_method_battery_snapshot() {
        Some(pair) => Some(pair),
        None => crate::sbs::snapshot_first(),
    }
}

/// Batteries after the primary. Only the SBS transport has them
/// here: when a control-method battery exists, SBS batteries are not
/// the reporting transport (see [`battery_snapshot`]), so nothing is
/// added. Reads every remaining SBS slot, as Linux registers one
/// `power_supply` per battery.
fn extra_battery_snapshots() -> alloc::vec::Vec<(BatteryInfo, BatteryState)> {
    if !find_all_devices_by_hid("PNP0C0A").is_empty() {
        return alloc::vec::Vec::new();
    }
    crate::sbs::snapshot_rest()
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

/// First control-method battery's fused info + state, via the
/// shared info path (`narf_power::battery::BatteryDevice::info`:
/// `_BIX` first, `_BIF` fallback) and the live `_BST` read — the
/// same path the sysfs bridge reads, so the snapshot and sysfs
/// can no longer disagree about which method supplies the info
/// (Refs #2725). The `power` info shape is converted to the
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
fn control_method_battery_snapshot() -> Option<(BatteryInfo, BatteryState)> {
    let dev = find_all_devices_by_hid("PNP0C0A").into_iter().next()?;
    let bat = BatteryDevice { path: dev.path };
    let info = bat.info().ok()?;
    let status = bat.status().ok()?;
    Some((
        power_info_to_acpi_info(&info),
        BatteryState {
            status: BatteryStatus(status.state.0 as u32),
            present_rate: sat_u32(status.present_rate),
            remaining_capacity: sat_u32(status.remaining_capacity),
            present_voltage_mv: sat_u32(status.present_voltage),
        },
    ))
}

/// First AC adapter's live state (`_PSR`).
fn ac_snapshot() -> Option<AcAdapterState> {
    let dev = find_all_devices_by_hid("ACPI0003").into_iter().next()?;
    let v = evaluate_method(&alloc::format!("{}._PSR", dev.path), &[]).ok()?;
    decode_psr(v.as_integer() as u32).ok()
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
        extra_batteries: Some(Arc::new(extra_battery_snapshots)),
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
    let _ = service::install_warning_hook(
        &cap,
        Arc::new(|| {
            let _ = writeln!(
                narf_console::Writer,
                "  power-service: WARNING: battery critical with AC offline — save your work"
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
