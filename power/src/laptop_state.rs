// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Unified laptop power-state snapshot.
//!
//! Fuses the per-source state models added through the laptop
//! bring-up round into a single observable snapshot that the UI
//! (status bar, battery indicator) and diagnostics tooling can
//! read in one call.
//!
//! Each field reads through whatever subsystem owns the source
//! of truth; this module just aggregates. State is read-only
//! from here — writes (e.g. set backlight) go through the
//! per-source surface (e.g. AmdGpu::set_backlight).

extern crate alloc;

use narf_acpi::ac_adapter::AcAdapterState;
use narf_acpi::battery::{BatteryInfo, BatteryState, BatteryStatus, PowerUnit};
use narf_acpi::lid::LidState;

/// UPower's default `PercentageLow` (`up-daemon.c`): at or below this
/// the composite battery reads [`BatteryWarningLevel::Low`].
pub const WARNING_LOW_PERCENT: u64 = 20;
/// UPower's default `PercentageCritical`: at or below this the
/// composite battery reads [`BatteryWarningLevel::Critical`], the
/// level the power service's warning hook fires on.
pub const WARNING_CRITICAL_PERCENT: u64 = 5;
/// UPower's default `PercentageAction`: at or below this the
/// composite battery reads [`BatteryWarningLevel::Action`].
pub const WARNING_ACTION_PERCENT: u64 = 2;
/// The percentage UPower assigns a battery whose `capacity` reads 0
/// (unknown) but whose `capacity_level` reads `Critical`
/// (`up-device-supply.c`). Linux's ACPI `capacity_level` reads
/// `Critical` exactly when `_BST` sets the CRITICAL bit.
const CAPACITY_LEVEL_CRITICAL_PERCENT: u64 = 5;

/// The battery warning level, as UPower's
/// `up_daemon_compute_warning_level()` computes it with its default
/// percentage policy. Linux itself has no in-kernel battery warning:
/// it exposes `capacity`, `capacity_level`, `alarm` and change uevents,
/// and leaves this ladder to userspace. NARF mirrors the ladder so its
/// in-kernel warning hook agrees with what UPower concludes from the
/// same raw state.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BatteryWarningLevel {
    /// Not discharging on battery, or above [`WARNING_LOW_PERCENT`].
    None,
    /// At or below [`WARNING_LOW_PERCENT`].
    Low,
    /// At or below [`WARNING_CRITICAL_PERCENT`].
    Critical,
    /// At or below [`WARNING_ACTION_PERCENT`]. UPower runs its
    /// `CriticalPowerAction` here; NARF's kernel takes no action.
    Action,
}

/// A percentage kept as `num / den` so thresholds compare exactly,
/// without floating point.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Percentage {
    num: u64,
    den: u64,
}

impl Percentage {
    fn whole(pct: u64) -> Self {
        Percentage { num: pct, den: 1 }
    }

    /// `self <= pct`.
    fn at_or_below(self, pct: u64) -> bool {
        self.num <= pct.saturating_mul(self.den)
    }
}

/// A `_BIF` / `_BST` reading Linux treats as valid
/// (`ACPI_BATTERY_CAPACITY_VALID`: neither 0 nor the unknown marker).
fn reading_valid(value: u32) -> bool {
    value != 0 && value != u32::MAX
}

/// One battery's percentage as UPower reads it: the sysfs `capacity`
/// (Linux rounds `capacity_now * 100 / full`), and, when that reads 0
/// (unknown), the `capacity_level` fallback. Only a `Critical` level
/// maps at or below the critical threshold, so any other fallback is
/// left unknown here.
fn battery_percentage(info: &BatteryInfo, state: &BatteryState) -> Option<u64> {
    match state.percent_remaining(info) {
        Some(pct) if pct > 0 => Some(u64::from(pct)),
        _ if state.is_critical() => Some(CAPACITY_LEVEL_CRITICAL_PERCENT),
        _ => None,
    }
}

/// One battery's `(energy_now, energy_full)` in mWh, for the composite
/// percentage. mAh batteries are converted with the design voltage
/// (the present voltage when the design voltage is unknown), as UPower
/// converts charge to energy. `None` when any input is unknown.
fn battery_energy_mwh(info: &BatteryInfo, state: &BatteryState) -> Option<(u64, u64)> {
    if state.remaining_capacity == u32::MAX {
        return None;
    }
    let full = [info.last_full_capacity, info.design_capacity]
        .into_iter()
        .find(|&capacity| reading_valid(capacity))?;
    let (now, full) = (u64::from(state.remaining_capacity), u64::from(full));
    match info.power_unit {
        PowerUnit::MilliWatt => Some((now, full)),
        PowerUnit::MilliAmp => {
            let mv = [info.design_voltage_mv, state.present_voltage_mv]
                .into_iter()
                .find(|&mv| reading_valid(mv))?;
            let mv = u64::from(mv);
            Some((
                now.saturating_mul(mv) / 1000,
                full.saturating_mul(mv) / 1000,
            ))
        }
    }
}

/// What the host knows about the laptop's power + thermal state
/// at one moment. All fields are `Option<_>` so the snapshot is
/// usable on systems that don't expose every source (e.g., desktop
/// SKUs without a battery / lid).
#[derive(Clone, Debug, Default)]
pub struct LaptopStateSnapshot {
    /// AC adapter (wall-power) plug state.
    pub ac_adapter: Option<AcAdapterState>,
    /// Lid switch position.
    pub lid: Option<LidState>,
    /// Power-button presses observed since the last drain by the
    /// power service. Useful for the UI to debounce.
    pub power_button_presses: u8,
    /// Sleep-button presses since last drain.
    pub sleep_button_presses: u8,
    /// CPU package Tdie in milli-degrees Celsius (per k10temp).
    pub cpu_tdie_mc: Option<i32>,
    /// GPU package temperature in m°C (per SMU).
    pub gpu_temp_mc: Option<i32>,
    /// Battery info (static, from the shared `_BIX`-first /
    /// `_BIF`-fallback info path — see `battery::BatteryDevice::info`).
    pub battery_info: Option<BatteryInfo>,
    /// Battery state (dynamic, from _BST).
    pub battery_state: Option<BatteryState>,
    /// Batteries beyond the primary one in `battery_info` /
    /// `battery_state` (a second SBS slot, for example), in slot
    /// order. Empty on single-battery machines. Linux exposes one
    /// `power_supply` per battery; the critical-low check folds the
    /// extras into one composite battery, as UPower does, so a second
    /// battery cannot be missed.
    pub extra_batteries: alloc::vec::Vec<(BatteryInfo, BatteryState)>,
}

impl LaptopStateSnapshot {
    /// Every battery the snapshot carries: the primary (when both its
    /// info and state are known), then [`Self::extra_batteries`].
    fn batteries(&self) -> impl Iterator<Item = (&BatteryInfo, &BatteryState)> {
        self.battery_info
            .as_ref()
            .zip(self.battery_state.as_ref())
            .into_iter()
            .chain(self.extra_batteries.iter().map(|pair| (&pair.0, &pair.1)))
    }

    /// The batteries folded into one state, as UPower's composite
    /// display device does: charging if any battery charges, else
    /// discharging if any discharges. True only for the discharging
    /// case.
    fn composite_discharging(&self) -> bool {
        let mut discharging = false;
        for (_, state) in self.batteries() {
            if state.status.contains(BatteryStatus::CHARGING) {
                return false;
            }
            discharging |= state.is_discharging();
        }
        discharging
    }

    /// The composite battery percentage. One battery reads its own
    /// percentage ([`battery_percentage`]). Several batteries sum
    /// their energy and full energy, as UPower's composite device
    /// does; when any battery's energy is unknown, the known
    /// per-battery percentages are averaged instead.
    fn composite_percentage(&self) -> Option<Percentage> {
        let mut count: u64 = 0;
        let mut energy = Some((0u64, 0u64));
        let mut pct_sum: u64 = 0;
        let mut pct_count: u64 = 0;
        for (info, state) in self.batteries() {
            count += 1;
            energy = energy.zip(battery_energy_mwh(info, state)).map(
                |((now_sum, full_sum), (now, full))| {
                    (now_sum.saturating_add(now), full_sum.saturating_add(full))
                },
            );
            if let Some(pct) = battery_percentage(info, state) {
                pct_sum = pct_sum.saturating_add(pct);
                pct_count += 1;
            }
        }
        match count {
            0 => None,
            1 => (pct_count == 1).then_some(Percentage::whole(pct_sum)),
            _ => match energy {
                Some((now, full)) if full > 0 => Some(Percentage {
                    num: now.saturating_mul(100),
                    den: full,
                }),
                _ => (pct_count > 0).then_some(Percentage {
                    num: pct_sum,
                    den: pct_count,
                }),
            },
        }
    }

    /// UPower's warning level for this snapshot
    /// (`up_daemon_compute_warning_level()`, default percentage
    /// policy): [`BatteryWarningLevel::None`] unless the composite
    /// battery is discharging **and** the AC adapter is known to be
    /// offline, then the Low 20 / Critical 5 / Action 2 percentage
    /// ladder. An unknown AC state (`None`, e.g. a failed `_PSR`
    /// read) is not treated as running on battery.
    pub fn battery_warning_level(&self) -> BatteryWarningLevel {
        if self.ac_adapter != Some(AcAdapterState::Offline) || !self.composite_discharging() {
            return BatteryWarningLevel::None;
        }
        match self.composite_percentage() {
            None => BatteryWarningLevel::None,
            Some(p) if p.at_or_below(WARNING_ACTION_PERCENT) => BatteryWarningLevel::Action,
            Some(p) if p.at_or_below(WARNING_CRITICAL_PERCENT) => BatteryWarningLevel::Critical,
            Some(p) if p.at_or_below(WARNING_LOW_PERCENT) => BatteryWarningLevel::Low,
            Some(_) => BatteryWarningLevel::None,
        }
    }

    /// "Battery is running low and AC isn't connected": the warning
    /// level is [`BatteryWarningLevel::Critical`] or worse. Used by
    /// the power service to fire the critical-low warning.
    pub fn is_running_low_on_battery(&self) -> bool {
        self.battery_warning_level() >= BatteryWarningLevel::Critical
    }

    /// The snapshot positively shows a past critical-low episode is
    /// over: the AC adapter is known to be online, or the composite
    /// battery is back above [`WARNING_LOW_PERCENT`]. The power
    /// service re-arms its warning only on this, so a battery that
    /// hovers at the critical threshold, a flapping `_BST` state bit
    /// or an unknown AC read cannot re-fire the warning.
    pub fn has_recovered_from_low_battery(&self) -> bool {
        self.ac_adapter == Some(AcAdapterState::Online)
            || self
                .composite_percentage()
                .is_some_and(|p| !p.at_or_below(WARNING_LOW_PERCENT))
    }

    /// True iff any thermal sensor reports above `threshold_mc` —
    /// the throttle subsystem polls this every few hundred ms.
    pub fn any_temp_above(&self, threshold_mc: i32) -> bool {
        let cpu_hot = self.cpu_tdie_mc.is_some_and(|t| t > threshold_mc);
        let gpu_hot = self.gpu_temp_mc.is_some_and(|t| t > threshold_mc);
        cpu_hot || gpu_hot
    }

    /// "Lid is shut" — the power service uses this to gate
    /// suspend-on-close policy.
    pub fn lid_is_closed(&self) -> bool {
        matches!(self.lid, Some(LidState::Closed))
    }

    /// Battery percent remaining, fused from info + state. None
    /// when either isn't known yet.
    pub fn battery_percent(&self) -> Option<u8> {
        let info = self.battery_info.as_ref()?;
        let state = self.battery_state.as_ref()?;
        state.percent_remaining(info)
    }
}
