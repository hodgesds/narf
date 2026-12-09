// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMU temperature provider for the power service (#1186, #914 remainder).
//!
//! `LaptopStateSnapshot.gpu_temp_mc` ("GPU package temperature, per SMU")
//! is filled from the SMU owners: `amdgpu_navi22_power` (SMU11/Navi22),
//! `amdgpu_navi48_power` (SMU14/Navi48) and `amdgpu_smu_apu_telemetry`
//! (SMU 12/13 Renoir/Phoenix APUs). Navi31 has no runtime SMU owner yet.
//!
//! The power service snapshots its providers on its own period
//! (`narf_power::monitor::POLL_INTERVAL_MS`), and that period must not
//! become a sensor poll: Linux asks PMFW for the metrics table only when
//! a reader asks (hwmon, sysfs, `AMDGPU_INFO_SENSOR_*`), and so do the
//! owners here. This provider therefore sends PMFW nothing. It reports
//! the **edge** temperature of the last reading a sensor reader fetched,
//! while that reading is no older than one power-service period
//! ([`MAX_AGE_NS`]); otherwise the field is unknown (`None`), never a
//! stale or fabricated value (the hwmon class rule).
//!
//! Edge (`temp1`, `METRICS_TEMPERATURE_EDGE`) is the package sensor
//! the snapshot field is documented for — the same choice the hwmon
//! surface makes for `temp1_input`; hotspot (`temp2`, junction) is
//! the thermal-trip sensor, not the package temperature. The value
//! flows through unchanged: the discrete `Metrics` already carry
//! milli-degrees Celsius; the APU reading arrives in centi-Celsius and
//! its accessor converts (centi-C × 10).

use alloc::sync::Arc;

use narf_power::bootstrap_power_authority;
use narf_power::service::{register_state_providers, StateProviders};

use crate::amdgpu_navi22_power::Snapshot as Navi22Snapshot;
use crate::amdgpu_navi48_power::Snapshot as Navi48Snapshot;
use crate::amdgpu_smu_apu_telemetry::ApuSnapshot;

/// How old a reader's last reading may be and still be reported as the
/// current temperature: one power-service snapshot period. An older one
/// would repeat unchanged across two snapshots.
pub(crate) const MAX_AGE_NS: u64 = narf_power::monitor::POLL_INTERVAL_MS * 1_000_000;

/// First current edge reading across the SMU owners, in milli-degrees
/// Celsius, at `now_ns` (monotonic). Navi22 is consulted first, then
/// Navi48, then the APU owner; an owner without a current reading does
/// not shadow another's. `None` when no reader fetched one within
/// [`MAX_AGE_NS`].
pub(crate) fn gpu_temp_mc_from(
    navi22: Option<Navi22Snapshot>,
    navi48: Option<Navi48Snapshot>,
    apu: Option<ApuSnapshot>,
    now_ns: u64,
) -> Option<i32> {
    navi22
        .and_then(|s| s.edge_milli(now_ns, MAX_AGE_NS))
        .or_else(|| navi48.and_then(|s| s.edge_milli(now_ns, MAX_AGE_NS)))
        .or_else(|| apu.and_then(|s| s.edge_milli(now_ns, MAX_AGE_NS)))
}

/// Current GPU package temperature in milli-degrees Celsius: the edge
/// temperature of the last on-demand sensor reading, if current. Reads
/// three published snapshots and no hardware.
pub fn gpu_temp_mc() -> Option<i32> {
    gpu_temp_mc_from(
        crate::amdgpu_navi22_power::snapshot(),
        crate::amdgpu_navi48_power::snapshot(),
        crate::amdgpu_smu_apu_telemetry::snapshot(),
        narf_time::monotonic_ns(),
    )
}

/// Register the GPU temperature provider with the power service.
/// The merge semantics of `register_state_providers` make this
/// order-independent against the platform composition and the
/// hwmon CPU registration: it fills only `gpu_temp_mc` and leaves
/// every other field untouched.
pub fn register_gpu_temp_provider() {
    let cap = bootstrap_power_authority();
    let providers = StateProviders {
        ac_adapter: None,
        lid: None,
        battery: None,
        extra_batteries: None,
        cpu_temp_mc: None,
        gpu_temp_mc: Some(Arc::new(gpu_temp_mc)),
    };
    let _ = register_state_providers(&cap, providers);
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_smu_temp_tests.rs"]
mod tests;
