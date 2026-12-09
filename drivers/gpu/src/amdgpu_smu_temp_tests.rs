// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_navi22_power::Snapshot as Snapshot22;
use crate::amdgpu_navi48_power::Snapshot as Snapshot48;
use crate::amdgpu_smu::{SmuMetrics, SmuMetricsV12};
use crate::amdgpu_smu_apu_telemetry::{ApuMetrics, ApuSnapshot};
use crate::amdgpu_smu_navi22_telemetry::Metrics as Metrics22;
use crate::amdgpu_smu_navi48_telemetry::Metrics as Metrics48;
use narf_kernel_test::{kernel_test_in, TestResult};

/// When the fixture readings were fetched, and a `now` at which they are
/// current.
const READ_AT: u64 = 40_000_000_000;
const NOW: u64 = READ_AT + 1_000_000_000;

/// A Navi22 owner whose last reader fetched this reading at [`READ_AT`].
/// `Metrics.edge_milli` is milli-degrees Celsius
/// (`METRICS_TEMPERATURE_EDGE`), so the literal is the reading — the
/// provider must pass it through unchanged, never rescale it. Edge and
/// hotspot deliberately differ so the test proves the provider reads the
/// package (edge) sensor, not the junction one.
fn snapshot22(reading: Option<(i32, i32)>) -> Snapshot22 {
    Snapshot22 {
        limits: None,
        ppt_default_w: None,
        error: None,
        metrics: reading.map(|(edge_milli, hotspot_milli)| {
            (
                READ_AT,
                Metrics22 {
                    edge_milli,
                    hotspot_milli,
                    mem_milli: 60_000,
                    ..Metrics22::default()
                },
            )
        }),
        reads: reading.is_some().into(),
    }
}

fn snapshot48(reading: Option<(i32, i32)>) -> Snapshot48 {
    Snapshot48 {
        metrics: reading.map(|(edge_milli, hotspot_milli)| {
            (
                READ_AT,
                Metrics48 {
                    edge_milli,
                    hotspot_milli,
                    mem_milli: 64_000,
                    ..Metrics48::default()
                },
            )
        }),
        limits: None,
        ppt_limit_w: None,
        gfx_level: crate::amdgpu_smu_navi48::GfxLevel::Auto,
        profile: crate::amdgpu_smu_navi48::PowerProfile::BootupDefault,
        coefficients: None,
        error: None,
        reads: reading.is_some().into(),
    }
}

/// Renoir (SMU 12) APU reading: edge/hotspot in the firmware's own
/// centi-Celsius, as `parse_metrics_v12` decodes them — the provider
/// must apply the centi-to-milli conversion, never pass centi
/// through, and read the edge sensor, not the junction one.
fn snapshot_apu(edge_centi_c: u16, hotspot_centi_c: u16) -> ApuSnapshot {
    ApuSnapshot {
        metrics: Some((
            READ_AT,
            ApuMetrics::V12(SmuMetricsV12 {
                gfx_temperature_centi_c: edge_centi_c,
                soc_temperature_centi_c: hotspot_centi_c,
                ..SmuMetricsV12::default()
            }),
        )),
        error: None,
        reads: 1,
    }
}

/// Phoenix (SMU 13.0.4) APU reading, same centi-Celsius units.
fn snapshot_apu_v13(edge_centi_c: u16, hotspot_centi_c: u16) -> ApuSnapshot {
    ApuSnapshot {
        metrics: Some((
            READ_AT,
            ApuMetrics::V13(SmuMetrics {
                gfx_temperature_centi_c: edge_centi_c,
                soc_temperature_centi_c: hotspot_centi_c,
                ..SmuMetrics::default()
            }),
        )),
        error: None,
        reads: 1,
    }
}

/// Selection over the owners' last readings: edge, never hotspot; an owner
/// without a reading never shadows another's; no reading anywhere stays
/// unknown. The APU owner is consulted only after the discrete owners.
fn smu_temp_provider_reads_last_edge_reading() -> TestResult {
    if gpu_temp_mc_from(None, None, None, NOW).is_some() {
        return TestResult::Fail("no reading must stay unknown");
    }
    // A stopped owner's last reading is not the current temperature.
    let mut stopped = snapshot22(Some((52_000, 70_000)));
    stopped.error = Some(crate::amdgpu_smu_navi22::Error::Busy);
    assert_eq!(gpu_temp_mc_from(Some(stopped), None, None, NOW), None);
    assert_eq!(
        gpu_temp_mc_from(Some(stopped), None, Some(snapshot_apu(4200, 5000)), NOW),
        Some(42_000)
    );
    if gpu_temp_mc_from(Some(snapshot22(None)), None, None, NOW).is_some() {
        return TestResult::Fail("owner without a reading must stay unknown");
    }
    if gpu_temp_mc_from(Some(snapshot22(Some((52_000, 70_000)))), None, None, NOW) != Some(52_000) {
        return TestResult::Fail("Navi22 edge must pass through unchanged, not hotspot");
    }
    if gpu_temp_mc_from(None, Some(snapshot48(Some((61_000, 75_000)))), None, NOW) != Some(61_000) {
        return TestResult::Fail("Navi48 edge must pass through unchanged, not hotspot");
    }
    if gpu_temp_mc_from(
        Some(snapshot22(Some((52_000, 70_000)))),
        Some(snapshot48(Some((61_000, 75_000)))),
        None,
        NOW,
    ) != Some(52_000)
    {
        return TestResult::Fail("first owner with a reading wins");
    }
    if gpu_temp_mc_from(
        Some(snapshot22(None)),
        Some(snapshot48(Some((61_000, 75_000)))),
        None,
        NOW,
    ) != Some(61_000)
    {
        return TestResult::Fail("empty Navi22 owner must not shadow a Navi48 reading");
    }
    if gpu_temp_mc_from(None, None, Some(snapshot_apu(4875, 5500)), NOW) != Some(48_750) {
        return TestResult::Fail("APU edge must convert centi-C to milli-C, not hotspot");
    }
    if gpu_temp_mc_from(None, None, Some(snapshot_apu_v13(5235, 6100)), NOW) != Some(52_350) {
        return TestResult::Fail("Phoenix APU edge must convert centi-C to milli-C");
    }
    if gpu_temp_mc_from(
        None,
        None,
        Some(ApuSnapshot {
            metrics: None,
            error: None,
            reads: 1,
        }),
        NOW,
    )
    .is_some()
    {
        return TestResult::Fail("APU owner without a reading must stay unknown");
    }
    if gpu_temp_mc_from(
        Some(snapshot22(Some((52_000, 70_000)))),
        Some(snapshot48(Some((61_000, 75_000)))),
        Some(snapshot_apu(4875, 5500)),
        NOW,
    ) != Some(52_000)
    {
        return TestResult::Fail("a discrete reading must not be shadowed by the APU's");
    }
    if gpu_temp_mc_from(
        Some(snapshot22(None)),
        Some(snapshot48(None)),
        Some(snapshot_apu(4875, 5500)),
        NOW,
    ) != Some(48_750)
    {
        return TestResult::Fail("empty discrete owners must not shadow an APU reading");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-temp",
    smu_temp_provider_reads_last_edge_reading
);

/// The provider is a cache reader, not a sensor reader: it reports what a
/// sensor reader last fetched while that is no older than one power-service
/// period, and unknown after. Nothing it does can reach PMFW — it is given
/// three snapshots and a clock.
fn smu_temp_provider_reports_only_current_readings() -> TestResult {
    assert_eq!(
        MAX_AGE_NS,
        narf_power::monitor::POLL_INTERVAL_MS * 1_000_000
    );
    let all = |now| {
        gpu_temp_mc_from(
            Some(snapshot22(Some((52_000, 70_000)))),
            Some(snapshot48(Some((61_000, 75_000)))),
            Some(snapshot_apu(4875, 5500)),
            now,
        )
    };
    for (now, wanted) in [
        (READ_AT, Some(52_000)),
        (READ_AT + MAX_AGE_NS, Some(52_000)),
        (READ_AT + MAX_AGE_NS + 1, None),
        (READ_AT + 3_600_000_000_000, None),
    ] {
        if all(now) != wanted {
            return TestResult::Fail("reading reported outside its age bound");
        }
    }
    // An owner whose reading aged out does not shadow a current one.
    let mut fresh48 = snapshot48(Some((61_000, 75_000)));
    fresh48.metrics = fresh48.metrics.map(|(_, m)| (READ_AT + MAX_AGE_NS, m));
    if gpu_temp_mc_from(
        Some(snapshot22(Some((52_000, 70_000)))),
        Some(fresh48),
        None,
        READ_AT + MAX_AGE_NS + 1,
    ) != Some(61_000)
    {
        return TestResult::Fail("aged Navi22 reading shadowed a current Navi48 one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-temp",
    smu_temp_provider_reports_only_current_readings
);
