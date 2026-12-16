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
//! outside the discovered Renoir/Phoenix IPs and their metrics ABIs),
//! the hwmon node's on-demand reads (with Renoir's PMFW-dependent socket
//! power), and the perf-level owner's two mailbox routes and files.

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
        // amdgpu_hwmon_show_power_label: every APU but Van Gogh.
        ("power1_label", "PPT\n"),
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
    // Every published attribute is one of the two kinds above;
    // `power1_input` only once a Renoir PMFW version set its unit.
    let names = super::attributes();
    let renoir_power = super::SocketPower::published().is_some();
    if names.len() != 9 + usize::from(renoir_power)
        || names.contains(&"power1_input") != renoir_power
        || names.contains(&"power1_average")
    {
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

/// An APU card takes its `pp_dpm_*` files and perf level from the APU
/// perf-level owner, not the discrete `pp_dpm_sclk`/`pp_dpm_mclk` controls:
/// the files follow the discovered MP1 (none without an APU controller),
/// an unknown level spelling is refused before any message, and without an
/// attached owner a read or a level is `NoDevice`.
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
            return TestResult::Fail("an APU DID must refuse the discrete pp_dpm reads");
        }
        if !card.pp_dpm_names().is_empty()
            || card.set_performance_level("fastest") != Err(narf_filesystem::FsError::InvalidData)
            || card.pp_dpm("pp_dpm_sclk") != Err(narf_filesystem::FsError::NoDevice)
            || card.set_performance_level("high") != Err(narf_filesystem::FsError::NoDevice)
        {
            return TestResult::Fail("an APU card without an attached owner");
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

/// `pp_dpm_clk_default_attr_update` for the discovered MP1: Renoir has no
/// `pp_dpm_vclk`/`pp_dpm_dclk`, the SMU 13/14 APUs have all six files, a
/// discrete or unknown MP1 none.
fn apu_pp_dpm_files_follow_the_discovered_mp1() -> TestResult {
    use super::names_for_mp1;
    if names_for_mp1(Some((12, 0, 1))).len() != 4
        || names_for_mp1(Some((12, 0, 1))).contains(&"pp_dpm_vclk")
    {
        return TestResult::Fail("renoir/cezanne pp_dpm files");
    }
    for mp1 in [
        (13, 0, 1),
        (13, 0, 3),
        (13, 0, 4),
        (13, 0, 11),
        (13, 0, 5),
        (14, 0, 0),
    ] {
        if names_for_mp1(Some(mp1)).len() != 6 {
            return TestResult::Fail("SMU 13/14 APU pp_dpm files");
        }
    }
    if !names_for_mp1(Some((13, 0, 0))).is_empty() || !names_for_mp1(None).is_empty() {
        return TestResult::Fail("no APU, no APU pp_dpm files");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_pp_dpm_files_follow_the_discovered_mp1
);

/// A transfer buffer whose "device" lands `staged` on each transfer.
struct Page {
    bytes: alloc::vec::Vec<u8>,
    staged: alloc::vec::Vec<u8>,
}
impl crate::amdgpu_smu_apu_telemetry::MetricsBuffer for Page {
    fn dma_addr(&self) -> u64 {
        0x0000_0001_2345_6000
    }
    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
    fn sync_after_transfer(&mut self) {
        let n = self.staged.len();
        self.bytes[..n].copy_from_slice(&self.staged);
    }
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// `values` as little-endian `u32`s every `stride` bytes from `at`.
fn put(t: &mut [u8], at: usize, stride: usize, values: &[u32]) {
    for (index, value) in values.iter().enumerate() {
        let o = at + index * stride;
        t[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
}

/// Stage one accepted message answering `arg`.
fn stage(smu: &mut MockSmu, arg: u32) {
    smu.stage_read(MP1_BASE + MP1_C2PMSG_RESP_REL, 1);
    smu.stage_read(MP1_BASE + MP1_C2PMSG_RESP_REL, SMU_RESP_OK);
    smu.stage_read(MP1_BASE + MP1_C2PMSG_ARG_REL, arg);
}

/// Renoir's `high` over the register mailbox: the clocks table through the
/// telemetry owner's published buffer (`TransferTableSmu2Dram` 0x1C with
/// `TABLE_DPMCLOCKS` 4), then the `smu_v12_0_ppsmc.h` ids of
/// `renoir_force_dpm_limit_value`, and the file reads the new level.
fn apu_perf_level_through_the_register_mailbox() -> TestResult {
    use super::{on, ApuDpm, Op, RegisterSmu, LEVEL};
    use crate::amdgpu_dpm_level::apu_tables::Generation;
    use crate::amdgpu_dpm_level::ForcedLevel;
    use crate::amdgpu_smu_apu_telemetry::ApuTelemetryOwner;
    let mut table = alloc::vec![0u8; 328];
    put(&mut table, 64, 8, &[200, 300, 400, 500, 600, 700, 800, 900]);
    put(&mut table, 128, 8, &[1600, 1333, 1067, 933]);
    let buffer = Page {
        bytes: alloc::vec![0; 4096],
        staged: table,
    };
    let Ok(mut owner) = ApuTelemetryOwner::new(SmuVersion::V12, MP1_BASE, buffer) else {
        return TestResult::Fail("owner construction failed");
    };
    let mut smu = MockSmu::new();
    stage(&mut smu, 0);
    stage(&mut smu, 0);
    if super::publish(&mut owner, &mut smu).is_err() {
        return TestResult::Fail("publish failed");
    }
    for answer in [0, 1750, 200, 0, 0, 0, 0, 0, 0] {
        stage(&mut smu, answer);
    }
    let base = smu.writes.len();
    let mut dpm = ApuDpm::new(Generation::Renoir);
    let mut register = RegisterSmu {
        owner: &mut owner,
        mailbox: &mut smu,
    };
    let result = run(on(&mut dpm, &mut register, Op::Level(ForcedLevel::High)));
    let level = super::performance_level();
    LEVEL.store(
        ForcedLevel::Auto.code(),
        core::sync::atomic::Ordering::Release,
    );
    if result.is_err() || dpm.level() != ForcedLevel::High || level != "high" {
        return TestResult::Fail("renoir high over the register mailbox");
    }
    let sent: alloc::vec::Vec<(u32, u32)> = smu.writes[base..]
        .chunks(3)
        .map(|w| (w[2].1, w[1].1))
        .collect();
    if sent
        != [
            (0x1C, 4),
            (0x2D, 0),
            (0x2C, 0),
            (0x31, 1750),
            (0x30, 1750),
            (0x3F, 1600),
            (0x33, 1600),
            (0x21, 900),
            (0x32, 900),
        ]
    {
        return TestResult::Fail("renoir high message ids and arguments");
    }
    let (arg, msg) = (MP1_BASE + MP1_C2PMSG_ARG_REL, MP1_BASE + MP1_C2PMSG_MSG_REL);
    if smu.writes[base..]
        .chunks(3)
        .any(|w| w[1].0 != arg || w[2].0 != msg)
    {
        return TestResult::Fail("renoir high message ids and arguments");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_perf_level_through_the_register_mailbox
);

/// A coordinator's mailbox, answering the perf-level messages.
#[derive(Default)]
struct Mailbox {
    table: Option<u64>,
    features: u64,
    transfers: u32,
    sent: alloc::vec::Vec<(crate::amdgpu_dpm_level::apu_tables::DpmMsg, u32)>,
}
impl crate::amdgpu_smu_apu_telemetry::TableMailbox for Mailbox {
    fn driver_table(&self) -> Option<u64> {
        self.table
    }
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), super::ApuError> {
        self.table = Some(addr);
        Ok(())
    }
    async fn transfer_metrics(&mut self) -> Result<(), super::ApuError> {
        Ok(())
    }
    fn pmfw_version(&self) -> Option<u32> {
        Some(0)
    }
    async fn transfer_dpm_clocks(&mut self) -> Result<(), super::ApuError> {
        self.transfers += 1;
        Ok(())
    }
    async fn dpm(
        &mut self,
        msg: crate::amdgpu_dpm_level::apu_tables::DpmMsg,
        arg: u32,
    ) -> Result<u32, super::ApuError> {
        use crate::amdgpu_dpm_level::apu_tables::DpmMsg;
        self.sent.push((msg, arg));
        Ok(match msg {
            DpmMsg::GetEnabledSmuFeatures => (self.features >> (32 * arg)) as u32,
            _ => 0,
        })
    }
}

/// Strix's `high` through the coordinator's mailbox: the buffer published
/// and the clocks table transferred once for this PMFW lifetime, then the
/// feature query and the 14.0.0 setters; with no coordinator a level
/// change is refused and the level stays.
fn apu_perf_level_through_the_coordinator() -> TestResult {
    use super::{on, ApuDpm, CoordinatorSmu, Op};
    use crate::amdgpu_dpm_level::apu_tables::{DpmMsg as M, Generation};
    use crate::amdgpu_dpm_level::ForcedLevel;
    use crate::amdgpu_smu_apu_telemetry::ApuTelemetryOwner;
    let mut table = alloc::vec![0u8; 404];
    put(&mut table, 96, 4, &[400, 800, 1200]);
    put(&mut table, 128, 4, &[500, 900]);
    put(&mut table, 160, 4, &[400, 800]);
    put(&mut table, 224, 4, &[800, 1400, 2000]);
    put(&mut table, 324, 16, &[3200, 2400, 1600]);
    (table[386], table[387], table[389], table[390]) = (3, 2, 3, 3);
    put(&mut table, 396, 4, &[600, 2900]);
    let buffer = Page {
        bytes: alloc::vec![0; 4096],
        staged: table,
    };
    let layout = super::MetricsLayout::V14_0_0;
    let Ok(mut owner) = ApuTelemetryOwner::for_coordinator(layout, buffer) else {
        return TestResult::Fail("coordinator owner refused");
    };
    let mut mailbox = Mailbox {
        features: (1 << 20) | (1 << 12) | (1 << 13) | (1 << 10),
        ..Default::default()
    };
    let mut dpm = ApuDpm::new(Generation::Strix);
    let mut smu = CoordinatorSmu {
        owner: &mut owner,
        mailbox: Some(&mut mailbox),
    };
    let result = run(on(&mut dpm, &mut smu, Op::Level(ForcedLevel::High)));
    let mut none = CoordinatorSmu {
        owner: &mut owner,
        mailbox: None::<&mut Mailbox>,
    };
    let refused = run(on(&mut dpm, &mut none, Op::Level(ForcedLevel::Low)));
    super::LEVEL.store(
        ForcedLevel::Auto.code(),
        core::sync::atomic::Ordering::Release,
    );
    if refused != Err(narf_filesystem::FsError::InvalidData) || dpm.level() != ForcedLevel::High {
        return TestResult::Fail("no coordinator, no level change");
    }
    if result.is_err()
        || mailbox.table != Some(0x0000_0001_2345_6000)
        || mailbox.transfers != 1
        || mailbox.sent
            != [
                (M::GetEnabledSmuFeatures, 0),
                (M::GetEnabledSmuFeatures, 1),
                (M::SetHardMinGfxClk, 2900),
                (M::SetSoftMaxGfxClk, 2900),
                (M::SetHardMinFclkByFreq, 2000),
                (M::SetSoftMaxFclkByFreq, 2000),
                (M::SetHardMinSocclkByFreq, 1200),
                (M::SetSoftMaxSocclkByFreq, 1200),
                (M::SetHardMinVcn, 900),
                (M::SetSoftMaxVcn, 900),
                (M::SetHardMinVcn, 800),
                (M::SetSoftMaxVcn, 800),
            ]
    {
        return TestResult::Fail("strix high through the coordinator");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_perf_level_through_the_coordinator
);

/// `renoir_get_smu_metrics_data(METRICS_CURR_SOCKETPOWER)`: whole watts
/// from PMFW 0x40000f on MP1 12.0.1 and 0x373200 on 12.0.0, milliwatts
/// before (and on any other MP1), as 8.8 fixed point; then
/// `amdgpu_hwmon_get_power`'s microwatts. Not Renoir, no `power1_input`.
fn apu_renoir_socket_power_follows_the_pmfw_version() -> TestResult {
    use super::{microwatts, show, ApuMetrics, SocketPower};
    use crate::amdgpu_smu::{SmuMetrics, SmuMetricsV12};
    use narf_filesystem::FsError;
    for (mp1, fw_version, unit) in [
        ((12, 0, 1), 0x0040_000f, SocketPower::Watts),
        ((12, 0, 1), 0x0040_000e, SocketPower::Milliwatts),
        ((12, 0, 1), 0x0037_3200, SocketPower::Milliwatts),
        ((12, 0, 0), 0x0037_3200, SocketPower::Watts),
        ((12, 0, 0), 0x0037_31ff, SocketPower::Milliwatts),
        ((12, 0, 0), 0x0040_000f, SocketPower::Watts),
        ((13, 0, 4), 0x0050_0000, SocketPower::Milliwatts),
    ] {
        if SocketPower::for_pmfw(mp1, fw_version) != unit {
            return TestResult::Fail("socket-power unit by PMFW version");
        }
    }
    // 15 W from a new PMFW; 15000 mW from an old one truncates through
    // the 8.8 division exactly as Linux does: (15000 << 8) / 1000 = 3840.
    if microwatts(SocketPower::Watts.query(15)) != 15_000_000
        || SocketPower::Milliwatts.query(15_000) != 3840
        || microwatts(SocketPower::Milliwatts.query(15_000)) != 15_000_000
        || microwatts(SocketPower::Milliwatts.query(12_345)) != 12_088_000
    {
        return TestResult::Fail("socket power in microwatts");
    }
    // The file reads Renoir's metrics through the published unit and is
    // refused on any other layout.
    let unit = super::SOCKET_POWER.swap(2, core::sync::atomic::Ordering::AcqRel);
    let mut owner = Readings {
        metrics: Ok(ApuMetrics::V12(SmuMetricsV12 {
            current_socket_power_w: 23,
            ..SmuMetricsV12::default()
        })),
        reads: 0,
    };
    let renoir = run(show(&mut owner, "power1_input"));
    let listed = super::attributes().contains(&"power1_input");
    owner.metrics = Ok(ApuMetrics::V13(SmuMetrics::default()));
    let phoenix = run(show(&mut owner, "power1_input"));
    super::SOCKET_POWER.store(unit, core::sync::atomic::Ordering::Release);
    if renoir.as_deref() != Ok("23000000\n")
        || !listed
        || phoenix != Err(FsError::Unsupported)
        || owner.reads != 2
    {
        return TestResult::Fail("renoir power1_input");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/apu_platform",
    apu_renoir_socket_power_follows_the_pmfw_version
);
