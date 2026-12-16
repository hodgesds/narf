// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the APU platform singleton attach (#1698, #2467).
//!
//! Spec-fixture discipline: the SMU is `MockSmu`, scripted with the
//! literal message id and driver-IF versions from the Linux
//! driver-IF headers (`smu12_driver_if.h`,
//! `smu13_driver_if_v13_0_4.h`) — the same source the production
//! constants were written from — so the fake and the code cannot
//! agree on a wrong constant. The end-to-end read fixture (publish
//! → read → snapshot → `gpu_temp_mc`) lives in
//! `amdgpu_smu_apu_telemetry_tests` beside the fake buffer and the
//! hand-built metrics tables; this file pins the version-detection
//! half of the attach (the step that refuses any SMU generation
//! outside the discovered Renoir/Phoenix IPs and their metrics ABIs)
//! and the hwmon node's on-demand reads.

use crate::amdgpu_smu::{
    detect_version, MockSmu, SmuVersion, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_MSG_REL,
    MP1_C2PMSG_RESP_REL, SMU_13_0_0_DRIVER_IF_VERSION, SMU_RESP_OK,
};
use narf_kernel_test::{kernel_test_in, TestResult};

const MP1_BASE: u32 = 0x16000;

/// Stage one `GetDriverIfVersion` answer: handshake idle, OK
/// response, the SMU's driver-IF version in ARG. The message id is
/// written out literally (0x03, `PPSMC_MSG_GET_DRIVER_IF_VERSION`,
/// the same id on SMU 12 and SMU 13) instead of reusing the
/// production constant, so the test checks the id rather than
/// echoing it.
fn stage_driver_if(smu: &mut MockSmu, mp1_base: u32, driver_if: u32) {
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;
    smu.stage_read(resp, 1);
    smu.stage_read(resp, SMU_RESP_OK);
    smu.stage_read(arg, driver_if);
}

fn apu_detect_version_phoenix_v13() -> TestResult {
    let mut smu = MockSmu::new();
    stage_driver_if(&mut smu, MP1_BASE, 0x07); // SMU_13_0_4_DRIVER_IF_VERSION
    match detect_version(&mut smu, MP1_BASE, (13, 0, 4)) {
        Some(SmuVersion::V13) => {}
        _ => return TestResult::Fail("driver-IF 0x07 must detect SMU 13.0.4 (Phoenix)"),
    }
    // The detection is one message: handshake clear, arg 0, id 0x03.
    let resp = MP1_BASE + MP1_C2PMSG_RESP_REL;
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    let expected: [(u32, u32); 3] = [(resp, 0), (arg, 0), (msg, 0x03)];
    if smu.writes.as_slice() != expected.as_slice() {
        return TestResult::Fail("detect must send GetDriverIfVersion (0x03) with arg 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_detect_version_phoenix_v13
);

fn apu_detect_version_renoir_v12() -> TestResult {
    let mut smu = MockSmu::new();
    stage_driver_if(&mut smu, MP1_BASE, 0x0F); // SMU12_DRIVER_IF_VERSION
    match detect_version(&mut smu, MP1_BASE, (12, 0, 0)) {
        Some(SmuVersion::V12) => TestResult::Pass,
        _ => TestResult::Fail("driver-IF 0x0F must detect SMU 12 (Renoir)"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_detect_version_renoir_v12
);

fn apu_detect_version_refuses_smu_13_0_0() -> TestResult {
    for ip in [(13, 0, 0), (13, 0, 5), (14, 0, 0)] {
        let mut smu = MockSmu::new();
        // Even a plausible IF reply cannot make a foreign mailbox safe.
        // On Raphael (13.0.5), opcode 3 would enable GFXOFF.
        stage_driver_if(&mut smu, MP1_BASE, 0x07);
        if detect_version(&mut smu, MP1_BASE, ip).is_some() || !smu.writes.is_empty() {
            return TestResult::Fail("telemetry sent a command to a foreign MP1");
        }
    }
    let mut smu = MockSmu::new();
    stage_driver_if(&mut smu, MP1_BASE, SMU_13_0_0_DRIVER_IF_VERSION);
    if detect_version(&mut smu, MP1_BASE, (13, 0, 11)).is_some() {
        return TestResult::Fail("incompatible metrics ABI accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_detect_version_refuses_smu_13_0_0
);

fn apu_detect_version_refuses_silent_smu() -> TestResult {
    // No staged reads: the handshake observes "busy" until the
    // bounded poll gives up, and detect returns None — a SMU that
    // never answers refuses the attach instead of hanging boot.
    let mut smu = MockSmu::new();
    match detect_version(&mut smu, MP1_BASE, (13, 0, 4)) {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("a silent SMU must not resolve to any version"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_detect_version_refuses_silent_smu
);

/// The owner as a hwmon reader sees it: every metrics read is counted.
struct Readings {
    metrics: Result<super::ApuMetrics, super::ApuError>,
    reads: u32,
}
impl super::Source for Readings {
    async fn metrics(&mut self) -> Result<super::ApuMetrics, super::ApuError> {
        self.reads += 1;
        self.metrics
    }
}

fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}

/// A hwmon measurement is one metrics read, made when the attribute is
/// read; labels ask the owner nothing. Units are Linux amdgpu_pm.c's.
fn apu_hwmon_reads_metrics_on_demand() -> TestResult {
    use super::{show, ApuError, ApuMetrics};
    use crate::amdgpu_smu::{SmuError, SmuMetrics, SmuMetricsV12};
    use narf_filesystem::FsError;
    let mut owner = Readings {
        metrics: Ok(ApuMetrics::V13(SmuMetrics {
            gfxclk_mhz: 2400,
            vddgfx_mv: 1100,
            vddsoc_mv: 950,
            gfx_temperature_centi_c: 5235,
            soc_temperature_centi_c: 6100,
            ..SmuMetrics::default()
        })),
        reads: 0,
    };
    for (name, text) in [
        ("temp1_label", "edge\n"),
        ("in0_label", "vddgfx\n"),
        ("in1_label", "vddnb\n"),
        ("freq1_label", "sclk\n"),
    ] {
        if run(show(&mut owner, name)).as_deref() != Ok(text) {
            return TestResult::Fail("APU hwmon label");
        }
    }
    if owner.reads != 0 {
        return TestResult::Fail("a label reached the SMU owner");
    }
    for (name, text) in [
        // METRICS_TEMPERATURE_EDGE is whole degrees: 52.35 C reads 52000.
        ("temp1_input", "52000\n"),
        ("in0_input", "1100\n"),
        ("in1_input", "950\n"),
        ("freq1_input", "2400000000\n"),
    ] {
        owner.reads = 0;
        if run(show(&mut owner, name)).as_deref() != Ok(text) || owner.reads != 1 {
            return TestResult::Fail("one metrics read per APU measurement, in hwmon units");
        }
    }
    // Every published attribute is one of the two kinds above.
    if super::attributes().len() != 8 {
        return TestResult::Fail("APU hwmon attribute set");
    }
    // Renoir reads the same attributes from its own layout.
    owner.metrics = Ok(ApuMetrics::V12(SmuMetricsV12 {
        gfxclk_mhz: 1800,
        vddgfx_mv: 1050,
        vddsoc_mv: 900,
        gfx_temperature_centi_c: 4875,
        ..SmuMetricsV12::default()
    }));
    if run(show(&mut owner, "temp1_input")).as_deref() != Ok("48000\n")
        || run(show(&mut owner, "freq1_input")).as_deref() != Ok("1800000000\n")
    {
        return TestResult::Fail("Renoir APU measurement");
    }
    // A failed read is that read's errno; labels still answer.
    for (cause, errno) in [
        (ApuError::NotPublished, FsError::NoDevice),
        (
            ApuError::Smu(SmuError::Rejected(0xff)),
            FsError::InvalidData,
        ),
        (
            ApuError::Smu(SmuError::ResponseTimeout),
            FsError::InvalidData,
        ),
    ] {
        owner.metrics = Err(cause);
        if run(show(&mut owner, "temp1_input")) != Err(errno)
            || run(show(&mut owner, "temp1_label")).as_deref() != Ok("edge\n")
        {
            return TestResult::Fail("failed APU read");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_hwmon_reads_metrics_on_demand
);

/// An APU card gets the device-directory hwmon node but no `pp_dpm_*`
/// files: no DPM-level enumeration exists for the V12/V13 SMU yet, and
/// the Linux APU set has no power caps either.
fn apu_dispatch_has_hwmon_but_no_pp_dpm_controls() -> TestResult {
    use crate::drm_registry::DrmCard;
    for did in [
        crate::amdgpu::RENOIR,
        crate::amdgpu::CEZANNE,
        crate::amdgpu::REMBRANDT,
        crate::amdgpu::RAPHAEL,
    ] {
        let card = crate::drm_devfs_bridge::AmdgpuCard::new(
            alloc::string::String::new(),
            crate::amdgpu::AMD_VENDOR,
            did,
            0,
            0,
            None,
        );
        if card.pp_dpm_clocks() {
            return TestResult::Fail("an APU DID must not get pp_dpm controls");
        }
        if card.pp_dpm_sclk() != Err(narf_filesystem::FsError::Unsupported)
            || card.pp_dpm_mclk() != Err(narf_filesystem::FsError::Unsupported)
        {
            return TestResult::Fail("an APU DID must refuse pp_dpm reads");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_dispatch_has_hwmon_but_no_pp_dpm_controls
);

/// Where table messages go: the native coordinator owns the mailbox on
/// Raphael (13.0.5), Strix Point (14.0.0) and native Phoenix, so telemetry
/// never drives it from the side; Renoir, Rembrandt and Phoenix without
/// native graphics use the register mailbox.
fn apu_telemetry_route_follows_the_mailbox_owner() -> TestResult {
    use super::MetricsLayout as L;
    for (layout, native, expected) in [
        (L::V12, false, false),
        (L::YellowCarp, false, false),
        (L::V13_0_4, false, false),
        (L::V13_0_4, true, true),
        (L::V13_0_5, false, true),
        (L::V14_0_0, false, true),
    ] {
        if super::coordinated(layout, native) != expected {
            return TestResult::Fail("telemetry route");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_telemetry_route_follows_the_mailbox_owner
);

/// Rembrandt's register route: `GetDriverIfVersion` (0x03) must answer
/// `SMU13_YELLOW_CARP_DRIVER_IF_VERSION` (4); the 13.0.4 table ids carry the
/// messages. Phoenix's 0x07 on a yellow-carp MP1 is refused.
fn apu_detect_rembrandt_yellow_carp() -> TestResult {
    let mut smu = MockSmu::new();
    stage_driver_if(&mut smu, MP1_BASE, 4);
    if super::detect(
        &mut smu,
        MP1_BASE,
        (13, 0, 1),
        super::MetricsLayout::YellowCarp,
    ) != Some(SmuVersion::V13)
    {
        return TestResult::Fail("yellow carp driver-IF 4 refused");
    }
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    if smu.writes.last() != Some(&(msg, 0x03)) {
        return TestResult::Fail("detect must send GetDriverIfVersion (0x03)");
    }
    let mut smu = MockSmu::new();
    stage_driver_if(&mut smu, MP1_BASE, 0x07);
    if super::detect(
        &mut smu,
        MP1_BASE,
        (13, 0, 3),
        super::MetricsLayout::YellowCarp,
    )
    .is_some()
    {
        return TestResult::Fail("a 13.0.4 interface accepted for yellow carp");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_detect_rembrandt_yellow_carp
);
