// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::{vec, vec::Vec};
use core::{
    future::Future,
    task::{Context, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
pub(crate) fn firmware() -> Firmware {
    Firmware {
        profile: &crate::amdgpu_rdna2::NAVI22,
        bytes: container(),
    }
}
pub(crate) fn firmware_for(profile: &'static crate::amdgpu_rdna2::Profile) -> Firmware {
    Firmware {
        profile,
        bytes: container(),
    }
}
fn container() -> Vec<u8> {
    let mut bytes = vec![0; 278];
    for (offset, value) in [
        (0, 278),
        (4, 44),
        (8, 2),
        (12, 11),
        (16, 0x413f00),
        (20, 16),
        (24, 256),
        (32, 0x20000),
        (36, 272),
        (40, 6),
    ] {
        put(&mut bytes, offset, value);
    }
    bytes[256..272].fill(0xa5);
    bytes[272..].fill(0x5a);
    bytes
}
fn smc_container_separates_microcode_and_file_relative_ppt() -> TestResult {
    let bytes = container();
    let image = firmware::Image::parse(&bytes).unwrap();
    if image.payload() != [0xa5; 16]
        || image.powerplay() != Some(&[0x5a; 6][..])
        || image.version() != 0x413f00
    {
        return TestResult::Fail("header/PPT selected as microcode or wrong version");
    }
    for len in 0..bytes.len() {
        if firmware::Image::parse(&bytes[..len]).is_ok() {
            return TestResult::Fail("truncation accepted");
        }
    }
    for (offset, value) in [
        (0, 0),
        (4, 36),
        (8, 1),
        (8, 0x10002),
        (12, 13),
        (20, 0),
        (20, 15),
        (20, u32::MAX),
        (24, 32),
        (24, 255),
        (24, u32::MAX),
        (36, 0),
        (36, 256),
        (36, 268),
        (36, u32::MAX),
        (40, 0),
        (40, u32::MAX),
    ] {
        let mut bad = bytes.clone();
        put(&mut bad, offset, value);
        if firmware::Image::parse(&bad).is_ok() {
            return TestResult::Fail("invalid header or overlapping PPT accepted");
        }
    }
    let mut no_ppt = bytes;
    put(&mut no_ppt, 36, 0);
    put(&mut no_ppt, 40, 0);
    if firmware::Image::parse(&no_ppt)
        .unwrap()
        .powerplay()
        .is_some()
    {
        return TestResult::Fail("absent PPT fabricated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smc_container_separates_microcode_and_file_relative_ppt
);

struct Fake {
    response: u32,
    argument: u32,
    interface: u32,
    firmware: u32,
    stall: Option<u32>,
    reject: Option<(u32, u32)>,
    writes: Vec<(u32, u32)>,
    reads: usize,
    staged: Vec<u8>,
    stage_error: Option<Error>,
    /// PSP runtime DB SCPM status the staging reports.
    scpm: u32,
    revoke_on: Option<(u32, Cap<BusDeviceCap, Write>)>,
    running: u64,
    gfx_limits: (u32, u32),
    uclk_limits: (u32, u32),
    soc_limits: (u32, u32),
    dpm_count: u32,
    /// PMFW's activity-monitor tables, by workload bit.
    activity: Vec<[u8; ACTIVITY_MONITOR_BYTES]>,
    /// Retained transfer buffer contents and the PMFW metrics it receives.
    buffer: Vec<u8>,
    metrics: Vec<u8>,
    flushes: usize,
    table_flushed: bool,
    invalidates: usize,
    ppt_limit: u32,
    thm: [u32; 0x82],
    /// RCC_BIF_STRAP0.
    strap: u32,
    smuio_vid: u32,
    mp1_sw: [u32; 2],
    banks: bool,
    /// MP1_FIRMWARE_FLAGS reads before INTERRUPTS_ENABLED is reported.
    fw_not_ready: usize,
    fw_reads: usize,
    /// Feature bits PMFW refuses to change.
    sticky: u64,
    /// The monotonic clock the metrics cache reads.
    now_ns: u64,
}
impl Io for Fake {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn write_table(
        &mut self,
        _memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.buffer[..bytes.len()].copy_from_slice(bytes);
        self.flushes += 1;
        self.table_flushed = true;
        Ok(())
    }
    fn read_table(
        &mut self,
        _memory: &crate::amdgpu_vram::Reservation,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.invalidates += 1;
        out.copy_from_slice(&self.buffer[..out.len()]);
        Ok(())
    }
    fn thm(&mut self, register: u32) -> Result<u32, Error> {
        if !self.banks {
            return Err(Error::Unsupported);
        }
        Ok(self.thm[register as usize])
    }
    fn set_thm(&mut self, register: u32, value: u32) -> Result<(), Error> {
        if !self.banks {
            return Err(Error::Unsupported);
        }
        self.writes.push((0x1_0000 | register, value));
        self.thm[register as usize] = value;
        Ok(())
    }
    fn bif_strap0(&mut self) -> Result<u32, Error> {
        Ok(self.strap)
    }
    fn clear_bios_scratch(&mut self, base: u32) -> Result<(), Error> {
        self.writes.push((0x2_0000 | (base + 6), 0));
        self.writes.push((0x2_0000 | (base + 7), 0));
        Ok(())
    }
    fn smuio(&mut self, register: u32) -> Result<u32, Error> {
        assert_eq!(register, SVI0_TEL_PLANE0);
        if !self.banks {
            return Err(Error::Unsupported);
        }
        Ok(self.smuio_vid)
    }
    fn firmware_flags(&mut self) -> Result<u32, Error> {
        assert!(
            self.writes.is_empty(),
            "PPSMC message before firmware ready"
        );
        self.fw_reads += 1;
        Ok(if self.fw_reads > self.fw_not_ready {
            1
        } else {
            0
        })
    }
    fn stage_power(
        &mut self,
        _memory: &crate::amdgpu_vram::Reservation,
        bytes: &[u8],
    ) -> Result<u32, Error> {
        if bytes.len() != crate::amdgpu_power_navi22::SMC_BYTES {
            return Err(Error::Invalid);
        }
        if let Some(error) = self.stage_error {
            return Err(error);
        }
        self.staged.extend_from_slice(bytes);
        Ok(self.scpm)
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        // The model answers every message synchronously in write(), and
        // reports firmware ready after at most fw_not_ready withheld
        // flag reads (fixtures use at most 3, so the fourth poll
        // completes). A wait still incomplete after sixteen polls is a
        // designed non-completion (stall, or firmware never ready)
        // whose outcome is the timeout — reached by count instead of
        // burning the wall-clock deadline under the spin executor
        // (#879).
        Some(16)
    }
    fn read(&mut self, register: u32) -> u32 {
        self.reads += 1;
        match register {
            RESPONSE => self.response,
            ARGUMENT => self.argument,
            MP1_SW_INT => self.mp1_sw[0],
            MP1_SW_INT_CTRL => self.mp1_sw[1],
            _ => panic!("unexpected SMU read"),
        }
    }
    fn write(&mut self, register: u32, value: u32) {
        self.writes.push((register, value));
        match register {
            RESPONSE => self.response = value,
            ARGUMENT => self.argument = value,
            MP1_SW_INT => self.mp1_sw[0] = value,
            MP1_SW_INT_CTRL => self.mp1_sw[1] = value,
            MESSAGE => {
                assert_eq!(self.response, 0);
                if matches!(value, SET_DRIVER_HIGH | SET_DRIVER_LOW)
                    || (value == TRANSFER_TABLE && self.argument & 0xffff != 7)
                {
                    assert_eq!(self.staged.len(), crate::amdgpu_power_navi22::SMC_BYTES);
                } else if value == TRANSFER_TO_DRIVER {
                    // table id in the low 16 bits, argument above.
                    assert!(
                        core::mem::take(&mut self.table_flushed),
                        "staging not flushed before transfer"
                    );
                    if self.argument == METRICS_TABLE {
                        let metrics = self.metrics.clone();
                        self.buffer[..metrics.len()].copy_from_slice(&metrics);
                    } else {
                        // TABLE_ACTIVITY_MONITOR_COEFF for a workload bit.
                        assert_eq!(self.argument & 0xffff, 7);
                        let table = self.activity[(self.argument >> 16) as usize];
                        self.buffer[..ACTIVITY_MONITOR_BYTES].copy_from_slice(&table);
                    }
                } else if value == TRANSFER_TABLE && self.argument & 0xffff == 7 {
                    // Only the CUSTOM table is ever written.
                    assert_eq!(self.argument >> 16, 6);
                    assert!(
                        core::mem::take(&mut self.table_flushed),
                        "staging not flushed before transfer"
                    );
                    let mut table = [0; ACTIVITY_MONITOR_BYTES];
                    table.copy_from_slice(&self.buffer[..ACTIVITY_MONITOR_BYTES]);
                    self.activity[6] = table;
                } else if matches!(value, MIN_DPM_FREQ | MAX_DPM_FREQ) {
                    assert!(matches!(self.argument, 0 | 0x10000 | 0x20000));
                } else if value == DPM_FREQ_BY_INDEX {
                    assert!(matches!(self.argument >> 16, 0 | 2));
                } else if matches!(value, POWER_UP_VCN | POWER_DOWN_VCN) {
                    assert!(matches!(self.argument, 0 | 0x10000));
                } else if !matches!(
                    value,
                    ALLOWED_HIGH
                        | ALLOWED_LOW
                        | ENABLE_FEATURES_LOW
                        | ENABLE_FEATURES_HIGH
                        | DISABLE_FEATURES_LOW
                        | DISABLE_FEATURES_HIGH
                        | SET_SOFT_MIN_BY_FREQ
                        | SET_SOFT_MAX_BY_FREQ
                        | SET_WORKLOAD_MASK
                        | DISALLOW_GPO
                        | SET_GPO_FEATURE_PMASK
                        | OVERRIDE_PCIE_PARAMETERS
                        | ARM_D3
                ) {
                    assert_eq!(self.argument, 0);
                }
                if let Some((message, cap)) = self.revoke_on {
                    if message == value {
                        cap.revoke();
                    }
                }
                if self.stall != Some(value) {
                    self.response = self
                        .reject
                        .filter(|(msg, _)| *msg == value)
                        .map_or(1, |(_, result)| result);
                    self.argument = match value {
                        GET_INTERFACE => self.interface,
                        GET_VERSION => self.firmware,
                        SET_DRIVER_HIGH | SET_DRIVER_LOW | TRANSFER_TABLE => self.argument,
                        RUN_DC_BTC | ALLOWED_HIGH | ALLOWED_LOW | ENABLE_FEATURES => 0,
                        RUNNING_LOW => self.running as u32,
                        RUNNING_HIGH => (self.running >> 32) as u32,
                        MIN_DPM_FREQ if self.argument == 2 << 16 => self.uclk_limits.0,
                        MAX_DPM_FREQ if self.argument == 2 << 16 => self.uclk_limits.1,
                        MIN_DPM_FREQ if self.argument == 1 << 16 => self.soc_limits.0,
                        MAX_DPM_FREQ if self.argument == 1 << 16 => self.soc_limits.1,
                        MIN_DPM_FREQ => self.gfx_limits.0,
                        MAX_DPM_FREQ => self.gfx_limits.1,
                        DPM_FREQ_BY_INDEX if self.argument & 0xffff == 0xff => self.dpm_count,
                        DPM_FREQ_BY_INDEX if self.argument >> 16 == 2 => self.uclk_limits.1,
                        DPM_FREQ_BY_INDEX => self.gfx_limits.1,
                        TRANSFER_TO_DRIVER | REENABLE_ACDC_INTERRUPT => 0,
                        ENABLE_FEATURES_LOW
                        | ENABLE_FEATURES_HIGH
                        | DISABLE_FEATURES_LOW
                        | DISABLE_FEATURES_HIGH => {
                            let shift = if value & 1 == 0 { 0 } else { 32 };
                            let bits = u64::from(self.argument) << shift & !self.sticky;
                            if value < DISABLE_FEATURES_LOW {
                                self.running |= bits;
                            } else {
                                self.running &= !bits;
                            }
                            0
                        }
                        ALLOW_GFXOFF | DISALLOW_GFXOFF => 0,
                        POWER_UP_VCN | POWER_DOWN_VCN | POWER_UP_JPEG | POWER_DOWN_JPEG => 0,
                        SET_SOFT_MIN_BY_FREQ | SET_SOFT_MAX_BY_FREQ => 0,
                        SET_WORKLOAD_MASK | DISALLOW_GPO | SET_GPO_FEATURE_PMASK => 0,
                        GET_PPT_LIMIT => self.ppt_limit,
                        OVERRIDE_PCIE_PARAMETERS => 0,
                        ENTER_BACO | EXIT_BACO | ARM_D3 => 0,
                        DISABLE_ALL_FEATURES => {
                            self.running &= self.sticky;
                            0
                        }
                        _ => panic!("unexpected SMU command"),
                    };
                }
            }
            _ => panic!("wrong SMU register"),
        }
    }
}
fn engine() -> Engine<Fake> {
    Engine {
        profile: &crate::amdgpu_rdna2::NAVI22,
        io: Fake {
            response: 0,
            argument: 0xdeadbeef,
            // The host's RX 6750 XT: PMFW 0x413f00 reports interface 0x12
            // while the driver (smu11_driver_if_sienna_cichlid.h) is 0xe.
            interface: 0x12,
            firmware: 0x413f00,
            stall: None,
            reject: None,
            writes: Vec::new(),
            reads: 0,
            staged: Vec::new(),
            stage_error: None,
            scpm: 0,
            revoke_on: None,
            running: crate::amdgpu_power_navi22::BootPolicy::from_features(u64::MAX)
                .unwrap()
                .allowed(),
            gfx_limits: (500, 2600),
            uclk_limits: (96, 1000),
            soc_limits: (300, 1200),
            dpm_count: 0x8000_0002,
            activity: (0..8u8)
                .map(|bit| {
                    let mut table = [0; ACTIVITY_MONITOR_BYTES];
                    table[2] = 10 * (bit + 1); // Gfx_FPS
                    table
                })
                .collect(),
            buffer: vec![0x5a; 4096],
            metrics: Vec::new(),
            flushes: 0,
            table_flushed: false,
            invalidates: 0,
            ppt_limit: 186,
            thm: [0; 0x82],
            strap: 0,
            smuio_vid: 0x0040_0000,
            mp1_sw: [0, 1],
            banks: true,
            fw_not_ready: 0,
            fw_reads: 0,
            sticky: 0,
            now_ns: 0,
        },
        authority: Cap::bootstrap(),
        state: State::Prepared,
        runtime_error: None,
        power_memory: None,
        power_policy: None,
        versions: None,
        limits: None,
        protection: None,
        scpm: false,
        gating_allowed: 0,
        metrics: None,
        pstates: None,
        profiles: crate::amdgpu_workload_profile::ProfileRefs::new(),
        custom_profile: None,
        dpm_level: ForcedLevel::Auto,
        saved_level: ForcedLevel::Auto,
        umd_features: 0,
        pcie_overrides: [None; 2],
        device: 0x73df,
        baco_platform: false,
        scratch_base: None,
        boot_features: 0,
        baco: BacoState::Exit,
    }
}
fn run<T>(future: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(future)
}
fn smu_navi22_cold_mailbox_and_versions() -> TestResult {
    let mut e = engine();
    if run(e.verify())
        != Ok(Versions {
            firmware: 0x413f00,
            interface: 0x12,
        })
        || e.state != State::Ready
    {
        return TestResult::Fail("cold response=0 was not accepted or wrong versions returned");
    }
    if e.io.writes
        != [
            (0x29a, 0),
            (0x292, 0),
            (0x282, 3),
            (0x29a, 0),
            (0x292, 0),
            (0x282, 2),
        ]
    {
        return TestResult::Fail("used APU mailbox roles or sent a power-management command");
    }
    if run(e.verify()) != Err(Error::Busy) || e.io.writes.len() != 6 {
        return TestResult::Fail("handshake replayed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_cold_mailbox_and_versions
);

/// smu_v11_0_check_fw_status gates the first message on
/// MP1_FIRMWARE_FLAGS.INTERRUPTS_ENABLED; never message a PMFW still booting.
fn smu_navi22_waits_for_firmware_interrupts_before_first_message() -> TestResult {
    let mut e = engine();
    e.io.fw_not_ready = 3;
    if run(e.verify()).is_err() || e.io.fw_reads != 4 || e.io.writes.len() != 6 {
        return TestResult::Fail("first PPSMC message did not wait for INTERRUPTS_ENABLED");
    }
    let mut e = engine();
    e.io.fw_not_ready = usize::MAX;
    if run(e.verify()) != Err(Error::Timeout) || !e.io.writes.is_empty() || e.state != State::Failed
    {
        return TestResult::Fail("unready PMFW was messaged or wait unbounded");
    }
    if MESSAGE_TIMEOUT_MS < 2000 {
        return TestResult::Fail("SMU message deadline shorter than Linux's default_timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_waits_for_firmware_interrupts_before_first_message
);

fn smu_navi22_tolerates_interface_mismatch_rejects_absent_device() -> TestResult {
    // smu_cmn_check_fw_version only logs the interface pair: any value but
    // all-ones (device gone) proceeds to GET_VERSION and succeeds.
    for interface in [0, 0xd, DRIVER_INTERFACE, 0xf, 0x12, 0x40, u32::MAX] {
        let mut e = engine();
        e.io.interface = interface;
        let result = run(e.verify());
        if interface == u32::MAX {
            if result != Err(Error::DeviceGone)
                || e.state != State::Failed
                || e.io.writes.len() != 3
            {
                return TestResult::Fail("absent device accepted or second query issued");
            }
        } else if result
            != Ok(Versions {
                firmware: 0x413f00,
                interface,
            })
            || e.state != State::Ready
            || e.io.writes.len() != 6
        {
            return TestResult::Fail("PMFW interface mismatch was fatal");
        }
    }
    for message in [GET_INTERFACE, GET_VERSION] {
        for status in [0xfc, 0xfd, 0xfe, 0xff, u32::MAX] {
            let mut e = engine();
            e.io.reject = Some((message, status));
            let expected = if status == u32::MAX {
                Error::DeviceGone
            } else {
                Error::Rejected(status)
            };
            if run(e.verify()) != Err(expected) || e.state != State::Failed {
                return TestResult::Fail("SMU rejection/removal accepted as success");
            }
        }
    }
    for version in [0, u32::MAX] {
        let mut e = engine();
        e.io.firmware = version;
        let expected = if version == 0 {
            Error::Invalid
        } else {
            Error::DeviceGone
        };
        if run(e.verify()) != Err(expected) {
            return TestResult::Fail("invalid runtime firmware version accepted");
        }
    }
    let mut e = engine();
    e.io.response = u32::MAX;
    if run(e.verify()) != Err(Error::DeviceGone) || !e.io.writes.is_empty() {
        return TestResult::Fail("absent device received a command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_tolerates_interface_mismatch_rejects_absent_device
);

fn smu_navi22_timeout_cancellation_and_revocation() -> TestResult {
    for message in [GET_INTERFACE, GET_VERSION] {
        let mut e = engine();
        e.io.stall = Some(message);
        {
            let mut future = core::pin::pin!(e.verify());
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("stale argument completed unacknowledged query");
            }
        }
        let before = e.io.writes.len();
        if e.state != State::Querying
            || run(e.verify()) != Err(Error::Busy)
            || e.io.writes.len() != before
        {
            return TestResult::Fail("cancelled query replayed");
        }
    }
    let mut e = engine();
    e.authority.revoke();
    if run(e.verify()) != Err(Error::Revoked) || e.io.reads != 0 || !e.io.writes.is_empty() {
        return TestResult::Fail("revoked authority touched mailbox");
    }
    let mut e = engine();
    e.io.stall = Some(GET_INTERFACE);
    let authority = e.authority;
    {
        let mut future = core::pin::pin!(e.verify());
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return TestResult::Fail("query did not wait");
        }
        authority.revoke();
        if run(future) != Err(Error::Revoked) {
            return TestResult::Fail("suspended query ignored revocation");
        }
    }
    if e.io.reads != 2 || e.io.writes.len() != 3 {
        return TestResult::Fail("I/O continued after revoke");
    }
    let mut e = engine();
    e.io.stall = Some(GET_VERSION);
    if run(e.verify()) != Err(Error::Timeout) || e.state != State::Failed {
        return TestResult::Fail("SMU query lacked bounded timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_timeout_cancellation_and_revocation
);

fn gpu() -> AmdGpu {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 0x10000,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let ip = |id, version: (u8, u8, u8)| {
        let mut base_addrs = [0x10000; discovery::MAX_BASE_ADDRS];
        base_addrs[0] = 0x1000;
        discovery::IpBlock {
            hw_id: id,
            instance: 0,
            major: version.0,
            minor: version.1,
            revision: version.2,
            sub_revision: 0,
            variant: 0,
            base_addrs,
            num_bases: 2,
        }
    };
    AmdGpu {
        regs: map,
        fb_bar: map,
        chip: crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::NAVI22,
        )
        .unwrap(),
        vram: crate::amdgpu::VramInfo {
            base: 0,
            size: 12 << 30,
            visible_size: 256 << 20,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        vbios: None,
        ip_blocks: vec![
            ip(discovery::HW_ID_GC, (10, 3, 2)),
            ip(discovery::HW_ID_MP1, (11, 0, 11)),
        ],
    }
}
fn smu_navi22_exact_ip_selection_and_revoked_firmware_open() -> TestResult {
    let gpu = gpu();
    if mp1_bank(&gpu) != Ok(0x4000) {
        return TestResult::Fail("MP1 used base index 1");
    }
    // SAFETY: constructor performs no I/O; only the derived address is inspected.
    let smu = unsafe { Smu::after_upload(&gpu, Cap::bootstrap()) }.unwrap();
    if smu.engine.io.base != 0x4000 || smu.state() != State::Prepared {
        return TestResult::Fail("wrong SMU constructor state");
    }
    for case in 0..8 {
        let mut bad = self::gpu();
        match case {
            0 => bad.chip.did = crate::amdgpu::PHOENIX1,
            1 => bad.ip_blocks[0].revision = 1,
            2 => bad.ip_blocks[1].revision = 7,
            3 => bad.ip_blocks.push(bad.ip_blocks[0]),
            4 => bad.ip_blocks.push(bad.ip_blocks[1]),
            5 => bad.ip_blocks[1].num_bases = 0,
            6 => bad.regs.len = 0x4000 + u64::from(RESPONSE) * 4,
            _ => bad.ip_blocks.clear(),
        }
        if mp1_bank(&bad).is_ok() {
            return TestResult::Fail("unaudited MP1/GC or truncated window accepted");
        }
    }
    let authority = Cap::bootstrap();
    authority.revoke();
    if !matches!(Firmware::open(&gpu, &authority), Err(Error::Revoked)) {
        return TestResult::Fail("firmware registry read bypassed live authority");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_exact_ip_selection_and_revoked_firmware_open
);

fn power_pool() -> crate::amdgpu_vram::Pool {
    // SAFETY: fake IO only; address bookkeeping never dereferences this map.
    unsafe {
        crate::amdgpu_vram::Pool::from_owned_range(
            narf_bus::MmioRegion {
                phys: narf_memory::PhysAddr::new(0x9000_0000),
                virt: 0,
                len: 4096,
                kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
            },
            0x12_3456_0000,
        )
        .unwrap()
    }
}
fn ready_engine() -> Engine<Fake> {
    let mut engine = engine();
    run(engine.verify()).unwrap();
    engine.io.writes.clear();
    engine
}
fn smu_navi22_power_upload_orders_addresses_and_retains_buffer() -> TestResult {
    let mut engine = ready_engine();
    let pool = power_pool();
    let table = vec![0xa5; crate::amdgpu_power_navi22::SMC_BYTES];
    if run(engine.upload(&table, &pool)) != Ok(())
        || engine.state != State::PowerTableReady
        || engine.io.staged != table
        || engine.io.writes
            != [
                (RESPONSE, 0),
                (ARGUMENT, 0x12),
                (MESSAGE, SET_DRIVER_HIGH),
                (RESPONSE, 0),
                (ARGUMENT, 0x3456_0000),
                (MESSAGE, SET_DRIVER_LOW),
                (RESPONSE, 0),
                (ARGUMENT, 0),
                (MESSAGE, TRANSFER_TABLE),
            ]
        || engine
            .power_memory
            .as_ref()
            .is_none_or(|memory| memory.reusable_for_test())
        || run(engine.upload(&table, &pool)) != Err(Error::Busy)
    {
        return TestResult::Fail("SMU table publication/address/command ordering");
    }
    drop(engine);
    if pool.reserve(4096).is_ok() {
        return TestResult::Fail("SMU's retained driver address was recycled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_upload_orders_addresses_and_retains_buffer
);

fn smu_navi22_power_upload_faults_quarantine_every_published_address() -> TestResult {
    let table = vec![0; crate::amdgpu_power_navi22::SMC_BYTES];
    for (index, command) in [SET_DRIVER_HIGH, SET_DRIVER_LOW, TRANSFER_TABLE]
        .into_iter()
        .enumerate()
    {
        for cancel in [false, true] {
            let mut engine = ready_engine();
            let pool = power_pool();
            if cancel {
                engine.io.stall = Some(command);
                let mut future = core::pin::pin!(engine.upload(&table, &pool));
                let mut context = Context::from_waker(Waker::noop());
                if future.as_mut().poll(&mut context).is_ready() {
                    return TestResult::Fail("stalled SMU command completed");
                }
            } else {
                engine.io.reject = Some((command, 0xfe));
                if run(engine.upload(&table, &pool)) != Err(Error::Rejected(0xfe)) {
                    return TestResult::Fail("SMU table rejection ignored");
                }
            }
            let writes = engine.io.writes.len();
            if writes != (index + 1) * 3
                || engine.power_memory.is_none()
                || run(engine.upload(&table, &pool)) != Err(Error::Busy)
                || engine.io.writes.len() != writes
            {
                return TestResult::Fail("cancelled/failed SMU upload replayed");
            }
            drop(engine);
            if pool.reserve(4096).is_ok() {
                return TestResult::Fail("failed SMU address publication reused");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_upload_faults_quarantine_every_published_address
);

fn smu_navi22_power_upload_policy_and_revocation_precede_commands() -> TestResult {
    let table = vec![0; crate::amdgpu_power_navi22::SMC_BYTES];
    for revoked in [false, true] {
        let mut engine = ready_engine();
        let pool = power_pool();
        let error = if revoked {
            engine.authority.revoke();
            Error::Revoked
        } else {
            engine.io.stage_error = Some(Error::Invalid);
            Error::Invalid
        };
        if run(engine.upload(&table, &pool)) != Err(error)
            || !engine.io.writes.is_empty()
            || engine.power_memory.is_some()
            || pool.reserve(4096).is_err()
        {
            return TestResult::Fail("policy/revocation published an SMU address");
        }
    }
    let mut engine = ready_engine();
    let pool = power_pool();
    engine.io.revoke_on = Some((SET_DRIVER_HIGH, engine.authority));
    if run(engine.upload(&table, &pool)) != Err(Error::Revoked) || engine.io.writes.len() != 3 {
        return TestResult::Fail("revoked transfer continued after first address command");
    }
    drop(engine);
    if pool.reserve(4096).is_ok() {
        return TestResult::Fail("revoked transfer buffer freed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_upload_policy_and_revocation_precede_commands
);

fn smu_navi22_scpm_runtime_policy_reads_like_psp_sw_init() -> TestResult {
    let mut db = vec![0u8; 64];
    let read = |bytes: &[u8]| {
        power_policy(|offset, out| {
            out.copy_from_slice(
                bytes
                    .get(offset..offset + out.len())
                    .ok_or(crate::amdgpu_gddr6::Error::Invalid)?,
            );
            Ok(())
        })
    };
    if read(&db) != Ok(0) {
        return TestResult::Fail("absent runtime DB is not SCPM disabled");
    }
    db[..8].copy_from_slice(&[0xd5, 0xe, 0, 1, 1, 0, 0, 0]);
    db[8..16].copy_from_slice(&[6, 0, 0, 0, 32, 0, 4, 0]);
    // A nonzero status is scpm_enabled, never an error.
    for policy in [0, 1, 2, u32::MAX] {
        put(&mut db, 32, policy);
        if read(&db) != Ok(policy) {
            return TestResult::Fail("SCPM status misread or treated as fatal");
        }
    }
    // psp_sw_init: a malformed DB/entry is "no SCPM entry", i.e. SCPM
    // disabled and the driver uploads the PPTable. The version is ignored.
    let mut other = db.clone();
    other[2] = 1;
    if read(&other) != Ok(u32::MAX) {
        return TestResult::Fail("runtime DB version must not be checked");
    }
    for (offset, value) in [(4, 64), (12, 8), (12, 33), (14, 3)] {
        let mut bad = db.clone();
        bad[offset] = value;
        if read(&bad) != Ok(0) {
            return TestResult::Fail("malformed runtime policy must read as absent");
        }
    }
    db[4] = 2;
    db[16..24].copy_from_slice(&[6, 0, 0, 0, 40, 0, 4, 0]);
    put(&mut db, 40, 0);
    if read(&db) != Ok(u32::MAX) {
        return TestResult::Fail("duplicate SCPM entries did not use the first");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_scpm_runtime_policy_reads_like_psp_sw_init
);

/// smu_smc_hw_setup with scpm_enabled: the driver table location is still
/// set, but the PPTable transfer and SetAllowedFeaturesMask{High,Low} are
/// skipped ("not needed and permitted"); the boot continues.
fn smu_navi22_scpm_skips_pptable_and_allowed_mask() -> TestResult {
    let mut engine = ready_engine();
    let pool = power_pool();
    engine.io.scpm = 1;
    if run(engine.upload(&vec![0; crate::amdgpu_power_navi22::SMC_BYTES], &pool)).is_err()
        || !engine.scpm
        || commands(&engine.io.writes)
            .iter()
            .map(|c| c.0)
            .collect::<Vec<_>>()
            != [SET_DRIVER_HIGH, SET_DRIVER_LOW]
    {
        return TestResult::Fail("SCPM upload sent the PPTable or failed");
    }
    engine.power_policy =
        Some(crate::amdgpu_power_navi22::BootPolicy::from_features(u64::MAX).unwrap());
    engine.io.writes.clear();
    if run(engine.configure_power()).is_err()
        || commands(&engine.io.writes)
            .iter()
            .any(|c| c.0 == ALLOWED_HIGH || c.0 == ALLOWED_LOW)
    {
        return TestResult::Fail("SCPM boot sent the allowed-feature mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_scpm_skips_pptable_and_allowed_mask
);

fn uploaded_engine() -> (Engine<Fake>, crate::amdgpu_vram::Pool) {
    let mut engine = ready_engine();
    let pool = power_pool();
    run(engine.upload(&vec![0; crate::amdgpu_power_navi22::SMC_BYTES], &pool)).unwrap();
    engine.power_policy =
        Some(crate::amdgpu_power_navi22::BootPolicy::from_features(u64::MAX).unwrap());
    engine.io.writes.clear();
    (engine, pool)
}
fn smu_navi22_calibrates_protects_and_reports_board_limits() -> TestResult {
    use crate::amdgpu_navi22_power_policy::{SMU_DPM_FCLK, SMU_DPM_SOCCLK, SMU_DPM_UCLK};
    let (mut engine, _pool) = uploaded_engine();
    // PMFW enables every allowed feature on EnableAll: the cold-boot mask
    // (boot + display DPM bits), not the restricted boot mask.
    let policy = engine.power_policy.unwrap();
    engine.io.running = policy.cold_boot_allowed();
    let status = run(engine.configure_power()).unwrap();
    let commands: Vec<_> = engine
        .io
        .writes
        .chunks_exact(3)
        .map(|writes| (writes[2].1, writes[1].1))
        .collect();
    if commands
        != [
            (0x36, 0),
            (5, (status.allowed >> 32) as u32),
            (4, status.allowed as u32),
            (6, 0),
            (0xc, 0),
            (0xd, 0),
            (0x1d, 0),
            (0x1e, 0),
            // Linux-AUTO soft ranges, max before min: GFXCLK, SOCCLK, UCLK.
            (SET_SOFT_MAX_BY_FREQ, 0xffff),
            (SET_SOFT_MIN_BY_FREQ, 0),
            (SET_SOFT_MAX_BY_FREQ, 0x1_ffff),
            (SET_SOFT_MIN_BY_FREQ, 0x1_0000),
            (SET_SOFT_MAX_BY_FREQ, 0x2_ffff),
            (SET_SOFT_MIN_BY_FREQ, 0x2_0000),
        ]
        || status.enabled != status.allowed
        || status.allowed != policy.cold_boot_allowed()
        || status.enabled & (SMU_DPM_UCLK | SMU_DPM_FCLK | SMU_DPM_SOCCLK)
            != SMU_DPM_UCLK | SMU_DPM_FCLK | SMU_DPM_SOCCLK
        || status.gfx_min_mhz != 500
        || status.gfx_max_mhz != 2600
        || engine.state != State::PowerReady
        || run(engine.configure_power()) != Err(Error::Busy)
    {
        return TestResult::Fail("calibration/feature policy/clock limit protocol");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_calibrates_protects_and_reports_board_limits
);

/// Cold boot enables UCLK DPM and programs Linux-AUTO soft ranges, so
/// `memory_range` reports the live UCLK range before any modeset; the
/// display transition only verifies that the display DPM bits run.
fn smu_navi22_cold_boot_enables_uclk_dpm_and_auto_ranges() -> TestResult {
    use crate::amdgpu_navi22_power_policy::{SMU_DPM_SOCCLK, SMU_DPM_UCLK};
    let (mut engine, _pool) = uploaded_engine();
    let policy = engine.power_policy.unwrap();
    engine.io.running = policy.cold_boot_allowed();
    let status = run(engine.configure_power()).unwrap();
    if status.enabled & SMU_DPM_UCLK == 0 || status.enabled & SMU_DPM_SOCCLK == 0 {
        return TestResult::Fail("cold boot did not enable UCLK/SOCCLK DPM");
    }
    engine.io.writes.clear();
    if run(engine.memory_range(1_000_000)) != Ok((96_000, 1_000_000)) {
        return TestResult::Fail("UCLK range still the boot clock after cold boot");
    }
    let allowed = policy.display_allowed().unwrap();
    engine.io.running = allowed;
    engine.io.writes.clear();
    run(engine.enable_display_power()).unwrap();
    // The hw_init mask enabled the display DPM bits: DC sends no mask and
    // re-enables nothing, it only finds them running.
    if commands(&engine.io.writes) != [(12, 0), (13, 0)] || engine.state != State::DisplayPowerReady
    {
        return TestResult::Fail("display transition after cold-boot DPM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_cold_boot_enables_uclk_dpm_and_auto_ranges
);

/// `smu_smc_hw_setup` on the RX 6750 XT: `sienna_cichlid_init_allowed_features`
/// with every opt-in group (deep sleep, hub power gating, GFXOFF), link DPM
/// and no GPIO-signalled DC, masked by the board's `FeaturesToRun`, is
/// Linux's mask. `OverridePcieParameters` goes between the allowed mask and
/// `EnableAllSmuFeatures`. FEATURE_GFXOFF runs disallowed: nothing is sent
/// for it at init, and the controller's messages need no late enable.
fn smu_navi22_hw_init_follows_sienna_cichlid_init_allowed_features() -> TestResult {
    use crate::amdgpu_navi22_power_policy::{
        SMU_BACO, SMU_DEEP_SLEEP, SMU_DPM_UCLK, SMU_GFXOFF, SMU_HUB_PG,
    };
    use crate::amdgpu_pcie_info::Caps;
    use crate::amdgpu_power_navi22::{BootPolicy, Init};
    // The live board's FeaturesToRun.
    const FEATURES_TO_RUN: u64 = 0x0010_376b_a37f_fdff;
    let (mut e, _pool) = uploaded_engine();
    let all = Init {
        link_dpm: true,
        power_saving: SMU_GFXOFF | SMU_HUB_PG | SMU_DEEP_SLEEP,
        acdc: false,
    };
    e.power_policy = Some(
        BootPolicy::from_features(FEATURES_TO_RUN)
            .unwrap()
            .with_init(all),
    );
    // A Gen3 host under a Gen4 board table: link level 1 is overridden.
    e.pcie_overrides = pcie_overrides(
        [1, 3],
        [6, 6],
        Caps {
            gen: 2,
            width: 6,
            dpm: true,
        },
    );
    let allowed = e.power_policy.unwrap().cold_boot_allowed();
    // Linux: bits 0-8, 10-22, 24, 25, 29, 31, 32, 33, 37, 38, 40-42, 44, 45.
    if allowed != 0x0000_3763_a37f_fdff {
        return TestResult::Fail("hw_init mask differs from Linux's");
    }
    e.io.running = allowed;
    let status = run(e.configure_power()).unwrap();
    let sent = commands(&e.io.writes);
    if sent.len() < 6
        || sent[..6]
            != [
                (RUN_DC_BTC, 0),
                (ALLOWED_HIGH, 0x3763),
                (ALLOWED_LOW, 0xa37f_fdff),
                (OVERRIDE_PCIE_PARAMETERS, 1 << 16 | 2 << 8 | 6),
                (ENABLE_FEATURES, 0),
                (RUNNING_LOW, 0),
            ]
        || status.enabled != allowed
        || sent
            .iter()
            .any(|c| matches!(c.0, ALLOW_GFXOFF | DISALLOW_GFXOFF))
    {
        return TestResult::Fail("smu_smc_hw_setup order");
    }
    e.io.writes.clear();
    if run(e.gfx_off_control(true)).is_err() || commands(&e.io.writes) != [(ALLOW_GFXOFF, 0)] {
        return TestResult::Fail("GFXOFF control after hw_init");
    }
    // BACO always; link DPM only with PP_PCIE_DPM; ACDC only with GPIO DC;
    // power-saving bits outside the init groups are ignored.
    let board = BootPolicy::from_features(u64::MAX).unwrap();
    let bare = board.with_init(Init::default()).allowed();
    let link_acdc = (1 << 7) | (1 << 28);
    if bare & SMU_BACO == 0
        || bare & (link_acdc | SMU_GFXOFF | SMU_DEEP_SLEEP | SMU_HUB_PG) != 0
        || board
            .with_init(Init {
                link_dpm: true,
                acdc: true,
                ..Init::default()
            })
            .allowed()
            & link_acdc
            != link_acdc
        || board
            .with_init(Init {
                power_saving: SMU_DPM_UCLK,
                ..Init::default()
            })
            .allowed()
            != bare
    {
        return TestResult::Fail("init conditions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_hw_init_follows_sienna_cichlid_init_allowed_features
);

/// `sienna_cichlid_update_pcie_parameters`: which link levels PMFW is told
/// about, and with what.
fn smu_navi22_pcie_overrides_follow_update_pcie_parameters() -> TestResult {
    use crate::amdgpu_pcie_info::Caps;
    let caps = |gen, width, dpm| Caps { gen, width, dpm };
    // The table within the platform's caps: link DPM runs it unchanged.
    if pcie_overrides([1, 3], [6, 6], caps(3, 6, true)) != [None, None] {
        return TestResult::Fail("table within caps");
    }
    // A narrower platform: both levels clamped to it.
    if pcie_overrides([1, 3], [5, 6], caps(1, 4, true))
        != [Some(1 << 8 | 4), Some(1 << 16 | 1 << 8 | 4)]
    {
        return TestResult::Fail("narrow platform");
    }
    // No link DPM (PP_PCIE_DPM cleared): both levels at the platform maximum.
    if pcie_overrides([1, 3], [5, 6], caps(3, 6, false))
        != [Some(3 << 8 | 6), Some(1 << 16 | 3 << 8 | 6)]
    {
        return TestResult::Fail("link DPM off");
    }
    // The minimum lane count is at least x1.
    if pcie_overrides([4, 4], [0, 6], caps(3, 6, true))
        != [Some(3 << 8 | 1), Some(1 << 16 | 3 << 8 | 6)]
    {
        return TestResult::Fail("x1 floor");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_pcie_overrides_follow_update_pcie_parameters
);

/// A PowerReady owner with the board limits whose hw_init mask carried
/// FEATURE_BACO (Linux's init mask always does), on a PX-capable board with
/// BACO circuitry.
fn baco_engine() -> (Engine<Fake>, crate::amdgpu_vram::Pool) {
    let (mut e, pool) = powered_engine(0x413f00);
    e.io.running |= FEATURE_BACO;
    e.boot_features = e.io.running;
    e.io.strap = STRAP_PX_CAPABLE;
    e.check_bxco_support(PLATFORM_CAP_BACO, 0xc1);
    e.scratch_base = Some(0x5c0);
    e.io.writes.clear();
    (e, pool)
}

/// `smu_v11_0_get_bamaco_support` with `sienna_cichlid_check_bxco_support`.
fn smu_navi22_bamaco_support_follows_sienna_cichlid() -> TestResult {
    let (mut e, _pool) = baco_engine();
    if run(e.bamaco_support()) != Ok(BACO_SUPPORT)
        || commands(&e.io.writes) != [(RUNNING_LOW, 0), (RUNNING_HIGH, 0)]
    {
        return TestResult::Fail("BACO support with FEATURE_BACO running");
    }
    // FEATURE_BACO supported at hw_init but no longer enabled.
    e.io.running &= !FEATURE_BACO;
    if run(e.bamaco_support()) != Ok(0) {
        return TestResult::Fail("BACO support without FEATURE_BACO");
    }
    e.io.running |= FEATURE_BACO;
    // sienna_cichlid_check_bxco_support: the board cap and the PX_CAPABLE
    // strap, outside the excluded SKUs.
    e.io.strap = 0;
    e.check_bxco_support(PLATFORM_CAP_BACO, 0xc1);
    if run(e.bamaco_support()) != Ok(0) {
        return TestResult::Fail("BACO support without PX_CAPABLE");
    }
    e.io.strap = STRAP_PX_CAPABLE;
    e.check_bxco_support(0, 0xc1);
    if run(e.bamaco_support()) != Ok(0) {
        return TestResult::Fail("BACO support without the board cap");
    }
    e.device = 0x73a3;
    e.check_bxco_support(PLATFORM_CAP_BACO, 0);
    if run(e.bamaco_support()) != Ok(0) {
        return TestResult::Fail("BACO support on an excluded SKU");
    }
    // The SKUs Linux excludes; the RX 6750 XT (73df) is not one.
    if baco_sku_excluded(0x73df, 0xc1)
        || baco_sku_excluded(0x73a1, 0x01)
        || !baco_sku_excluded(0x73a1, 0x00)
        || !baco_sku_excluded(0x73bf, 0xcf)
        || !baco_sku_excluded(0x7422, 0x00)
        || !baco_sku_excluded(0x73a3, 0x00)
        || !baco_sku_excluded(0x73e3, 0x00)
    {
        return TestResult::Fail("sienna_cichlid_check_bxco_support SKUs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_bamaco_support_follows_sienna_cichlid
);

/// `smu_v11_0_baco_enter`/`_exit` and the ArmD3 path of
/// `sienna_cichlid_baco_enter`/`_exit`.
fn smu_navi22_baco_follows_smu_v11_0() -> TestResult {
    let (mut e, _pool) = baco_engine();
    if run(e.baco_enter(false)).is_err()
        || commands(&e.io.writes) != [(ENTER_BACO, BACO_SEQ_BACO)]
        || e.state != State::Baco
        || e.baco != BacoState::Enter
    {
        return TestResult::Fail("EnterBaco");
    }
    // In BACO: supported without a query; nothing else reaches PMFW.
    e.io.writes.clear();
    if run(e.bamaco_support()) != Ok(BACO_SUPPORT)
        || run(e.running_features()) != Err(Error::Busy)
        || !commands(&e.io.writes).is_empty()
    {
        return TestResult::Fail("owner in BACO");
    }
    // ExitBaco, the BIOS scratch 6/7 clear, then the exit poll; the owner
    // retires.
    e.io.thm[THM_BACO_CNTL as usize] = 0;
    if run(e.baco_exit(false)).is_err()
        || commands(&e.io.writes) != [(EXIT_BACO, 0)]
        || !e.io.writes.contains(&(0x2_0000 | 0x5c6, 0))
        || !e.io.writes.contains(&(0x2_0000 | 0x5c7, 0))
        || e.state != State::BacoExited
        || e.baco != BacoState::Exit
        || run(e.baco_enter(false)) != Err(Error::Busy)
    {
        return TestResult::Fail("ExitBaco");
    }
    // Without the scratch base nothing is sent.
    let (mut e, _pool) = baco_engine();
    run(e.baco_enter(false)).unwrap();
    e.scratch_base = None;
    e.io.writes.clear();
    if run(e.baco_exit(false)) != Err(Error::Invalid) || !e.io.writes.is_empty() {
        return TestResult::Fail("ExitBaco without the scratch base");
    }
    // Audio function enabled during runtime PM: ArmD3(BACO), and after D0
    // ArmD3(ULPS); smu_baco->state is untouched and no scratch is written.
    let (mut e, _pool) = baco_engine();
    run(e.baco_enter(true)).unwrap();
    run(e.baco_exit(true)).unwrap();
    if commands(&e.io.writes) != [(ARM_D3, BACO_SEQ_BACO), (ARM_D3, BACO_SEQ_ULPS)]
        || e.io.writes.iter().any(|w| w.0 >= 0x2_0000)
        || e.state != State::BacoExited
        || e.baco != BacoState::Exit
    {
        return TestResult::Fail("ArmD3 path");
    }
    // A rejected EnterBaco leaves the owner powered and reusable.
    let (mut e, _pool) = baco_engine();
    e.io.reject = Some((ENTER_BACO, 0xff));
    if run(e.baco_enter(false)) != Err(Error::Rejected(0xff))
        || e.state != State::PowerReady
        || e.baco != BacoState::Exit
    {
        return TestResult::Fail("rejected EnterBaco");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/smu-navi22", smu_navi22_baco_follows_smu_v11_0);

/// `smu_smc_hw_cleanup` before runtime BACO on navy_flounder (MP1 11.0.11):
/// thermal alert off (`smu_v11_0_set_irq_state(DISABLE)`), then every
/// feature but BACO off; sienna_cichlid (11.0.7) leaves the features to
/// PMFW.
fn smu_navi22_baco_suspend_follows_smu_smc_hw_cleanup() -> TestResult {
    let (mut e, _pool) = baco_engine();
    e.io.thm[THM_INT_CTRL as usize] = 0x1234;
    e.io.mp1_sw[1] = 0;
    let not_baco = !FEATURE_BACO;
    if run(e.suspend_for_baco()).is_err()
        || e.io.thm[THM_INT_CTRL as usize] != 0x1234 | INT_CTRL_INTH_MASK | INT_CTRL_INTL_MASK
        || e.io.thm[THM_INT_ENA as usize] != 0
        || e.io.mp1_sw[1] != SW_INT_CTRL_MASK
        || commands(&e.io.writes)
            != [
                (RUNNING_LOW, 0),
                (RUNNING_HIGH, 0),
                (DISABLE_FEATURES_LOW, not_baco as u32),
                (DISABLE_FEATURES_HIGH, (not_baco >> 32) as u32),
            ]
        || e.io.running & !e.io.sticky != FEATURE_BACO & !e.io.sticky
        || e.state != State::PowerReady
    {
        return TestResult::Fail("hw cleanup keeping BACO");
    }
    // BACO no longer running: DisableAllSmuFeatures.
    let (mut e, _pool) = baco_engine();
    e.io.running &= !FEATURE_BACO;
    run(e.suspend_for_baco()).unwrap();
    if commands(&e.io.writes)
        != [
            (RUNNING_LOW, 0),
            (RUNNING_HIGH, 0),
            (DISABLE_ALL_FEATURES, 0),
        ]
    {
        return TestResult::Fail("hw cleanup without BACO");
    }
    // sienna_cichlid: PMFW disables the features on BACO entry.
    let (mut e, _pool) = baco_engine();
    e.profile = &crate::amdgpu_rdna2::NAVI21;
    run(e.suspend_for_baco()).unwrap();
    if !commands(&e.io.writes).is_empty() {
        return TestResult::Fail("sienna_cichlid features left to PMFW");
    }
    // No thermal controller: no THM or MP1 interrupt writes.
    let (mut e, _pool) = baco_engine();
    e.limits.as_mut().unwrap().thermal_controller = 0;
    run(e.suspend_for_baco()).unwrap();
    if e.io
        .writes
        .iter()
        .any(|w| w.0 >= 0x1_0000 || w.0 == MP1_SW_INT_CTRL)
    {
        return TestResult::Fail("thermal alert touched without a controller");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_baco_suspend_follows_smu_smc_hw_cleanup
);

fn smu_navi22_power_setup_faults_never_replay_or_release() -> TestResult {
    for (index, message) in [0x36, 5, 4, 6, 0xc, 0xd, 0x1d, 0x1e, 0x1a, 0x19]
        .into_iter()
        .enumerate()
    {
        for fault in 0..3 {
            let (mut engine, pool) = uploaded_engine();
            match fault {
                0 => {
                    engine.io.reject = Some((message, 0xfd));
                    if run(engine.configure_power()) != Err(Error::Rejected(0xfd)) {
                        return TestResult::Fail("power setup rejection ignored");
                    }
                }
                1 => {
                    engine.io.stall = Some(message);
                    let mut future = core::pin::pin!(engine.configure_power());
                    if future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_ready()
                    {
                        return TestResult::Fail("stalled power setup finished");
                    }
                }
                _ => {
                    engine.io.revoke_on = Some((message, engine.authority));
                    if run(engine.configure_power()) != Err(Error::Revoked) {
                        return TestResult::Fail("power setup bypassed revocation");
                    }
                }
            }
            let writes = engine.io.writes.len();
            if writes != (index + 1) * 3
                || run(engine.configure_power()) != Err(Error::Busy)
                || engine.io.writes.len() != writes
            {
                return TestResult::Fail("power setup continued or replayed after a fault");
            }
            drop(engine);
            if pool.reserve(4096).is_ok() {
                return TestResult::Fail("SMU driver buffer released after power setup fault");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_setup_faults_never_replay_or_release
);

fn smu_navi22_power_setup_rejects_unprotected_dpm_and_bad_limits() -> TestResult {
    for case in 0..6 {
        let (mut engine, _pool) = uploaded_engine();
        match case {
            0 => engine.io.running &= !(1 << 33), // thermal protection absent
            1 => engine.io.running |= 1 << 20,    // GFXOFF transitions unowned
            2 => engine.io.running = u64::MAX,
            3 => engine.io.gfx_limits = (0, 2600),
            4 => engine.io.gfx_limits = (2600, 500),
            _ => engine.io.gfx_limits = (500, u32::MAX),
        }
        if run(engine.configure_power()).is_ok() || engine.state != State::Failed {
            return TestResult::Fail("bad feature acknowledgement or clock limits accepted");
        }
    }
    let mut engine = ready_engine();
    if run(engine.configure_power()) != Err(Error::Busy) || !engine.io.writes.is_empty() {
        return TestResult::Fail("power setup ran before table upload");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_setup_rejects_unprotected_dpm_and_bad_limits
);

fn smu_navi22_display_policy_requires_retained_protected_power() -> TestResult {
    let (mut e, _pool) = uploaded_engine();
    if run(e.enable_display_power()) != Err(Error::Busy) {
        return TestResult::Fail("display DPM before boot power");
    }
    run(e.configure_power()).unwrap();
    let allowed = e.power_policy.unwrap().display_allowed().unwrap();
    e.io.running = allowed;
    e.io.writes.clear();
    run(e.enable_display_power()).unwrap();
    let commands: Vec<_> =
        e.io.writes
            .chunks_exact(3)
            .map(|w| (w[2].1, w[1].1))
            .collect();
    if commands != [(12, 0), (13, 0)] || e.state != State::DisplayPowerReady {
        return TestResult::Fail("display power transition protocol");
    }
    let n = e.io.writes.len();
    if run(e.enable_display_power()).is_err() || e.io.writes.len() != n {
        return TestResult::Fail("display power replayed");
    }
    e.authority.revoke();
    if run(e.enable_display_power()) != Err(Error::Revoked) {
        return TestResult::Fail("revoked power token accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_display_policy_requires_retained_protected_power
);
fn smu_navi22_display_policy_failure_and_cancellation_are_terminal() -> TestResult {
    for fault in 0..5 {
        let (mut e, _pool) = uploaded_engine();
        run(e.configure_power()).unwrap();
        e.io.running = e.power_policy.unwrap().display_allowed().unwrap();
        match fault {
            0 => e.io.reject = Some((RUNNING_LOW, 0xfd)),
            1 => e.io.running &= !(1 << 8),
            2 => e.io.running |= 1 << 17,
            3 => e.io.revoke_on = Some((RUNNING_LOW, e.authority)),
            _ => e.io.stall = Some(RUNNING_HIGH),
        }
        if fault == 4 {
            let mut f = core::pin::pin!(e.enable_display_power());
            if f.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("stalled display DPM did not pend");
            }
        } else if run(e.enable_display_power()).is_ok() {
            return TestResult::Fail("bad display DPM accepted");
        }
        let n = e.io.writes.len();
        if run(e.enable_display_power()) != Err(Error::Busy) || e.io.writes.len() != n {
            return TestResult::Fail("uncertain display power replayed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_display_policy_failure_and_cancellation_are_terminal
);

/// PowerReady owner with the uploaded table's limits and a PMFW metrics table.
fn powered_engine(firmware: u32) -> (Engine<Fake>, crate::amdgpu_vram::Pool) {
    let mut engine = engine();
    engine.io.firmware = firmware;
    run(engine.verify()).unwrap();
    let pool = power_pool();
    run(engine.upload(&vec![0; crate::amdgpu_power_navi22::SMC_BYTES], &pool)).unwrap();
    engine.power_policy =
        Some(crate::amdgpu_power_navi22::BootPolicy::from_features(u64::MAX).unwrap());
    run(engine.configure_power()).unwrap();
    engine.limits = Some(Limits {
        edge_crit_milli: 100_000,
        edge_emergency_milli: 105_000,
        hotspot_crit_milli: 110_000,
        hotspot_emergency_milli: 115_000,
        mem_crit_milli: 100_000,
        mem_emergency_milli: 105_000,
        software_shutdown_c: 118,
        fan_max_rpm: Some(3300),
        ppt_table_w: 203,
        // Same board as the power-service fixture: PPT overdrive with a
        // 30% minimum (ppt_range(203, Some(30)) = (142, 203)) and a
        // fine-grained GFXCLK / discrete UCLK.
        ppt_min_w: 142,
        ppt_max_w: 203,
        gfx_fine_grained: true,
        uclk_fine_grained: false,
        socclk_fine_grained: false,
        fclk_fine_grained: false,
        thermal_controller: 0x13,
        dc_by_gpio: false,
    });
    let mut metrics = vec![0u8; METRICS_BYTES];
    metrics[68] = 88; // CurrSocVoltageOffset: 1000 mV, distinct from GFX
    metrics[76..78].copy_from_slice(&63u16.to_le_bytes()); // TemperatureHotspot
    metrics[122..124].copy_from_slice(&1350u16.to_le_bytes()); // V2 CurrFanSpeed
    metrics[102..104].copy_from_slice(&900u16.to_le_bytes()); // V1 CurrFanSpeed
    engine.io.metrics = metrics;
    engine.io.thm[CG_FDO_CTRL1 as usize] = 0xff;
    engine.io.thm[CG_THERMAL_STATUS as usize] = 0x80 << 9;
    engine.io.writes.clear();
    engine.io.flushes = 0;
    (engine, pool)
}

fn rdna2_vcn_runtime_power_obeys_running_features_and_cancellation() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.running &= !MM_DPM_PG;
    e.io.writes.clear();
    assert_eq!(run(e.set_vcn_power([true, true], false)), Ok(false));
    assert_eq!(
        commands(&e.io.writes),
        [(RUNNING_LOW, 0), (RUNNING_HIGH, 0)]
    );
    e.io.running |= MM_DPM_PG;
    for on in [false, true] {
        e.io.writes.clear();
        assert_eq!(run(e.set_vcn_power([true, true], on)), Ok(true));
        let cmd = if on { POWER_UP_VCN } else { POWER_DOWN_VCN };
        assert_eq!(
            commands(&e.io.writes),
            [
                (RUNNING_LOW, 0),
                (RUNNING_HIGH, 0),
                (cmd, 0),
                (cmd, 0x10000)
            ]
        );
        assert_eq!(e.state, State::PowerReady);
    }
    e.io.reject = Some((POWER_DOWN_VCN, 0xfd));
    assert_eq!(
        run(e.set_vcn_power([true, false], false)),
        Err(Error::Rejected(0xfd))
    );
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    e.io.stall = Some(POWER_DOWN_VCN);
    {
        let mut f = alloc::boxed::Box::pin(e.set_vcn_power([true, false], false));
        assert!(f
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    let writes = e.io.writes.len();
    assert_eq!(run(e.set_vcn_power([true, false], true)), Err(Error::Busy));
    assert_eq!(e.io.writes.len(), writes);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_vcn_runtime_power_obeys_running_features_and_cancellation
);

/// `sienna_cichlid_dpm_set_jpeg_enable`: PowerUpJpeg (0x2c) or PowerDownJpeg
/// (0x2d) with argument 0, only while MM_DPM_PG runs.
fn rdna2_jpeg_runtime_power_obeys_running_features() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.running &= !MM_DPM_PG;
    e.io.writes.clear();
    if run(e.set_jpeg_power(false)) != Ok(false)
        || commands(&e.io.writes) != [(RUNNING_LOW, 0), (RUNNING_HIGH, 0)]
    {
        return TestResult::Fail("JPEG power sent without MM_DPM_PG");
    }
    e.io.running |= MM_DPM_PG;
    for (on, id) in [(false, 0x2d), (true, 0x2c)] {
        e.io.writes.clear();
        if run(e.set_jpeg_power(on)) != Ok(true)
            || commands(&e.io.writes) != [(RUNNING_LOW, 0), (RUNNING_HIGH, 0), (id, 0)]
            || e.state != State::PowerReady
        {
            return TestResult::Fail("PowerUpJpeg/PowerDownJpeg");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_jpeg_runtime_power_obeys_running_features
);

/// `smu_switch_power_profile` / `smu_bump_power_profile_mode` on SMU
/// 11.0.7 (`PPSMC_MSG_SetWorkloadMask` 0x22): COMPLETE_INIT sends
/// BOOTUP_DEFAULT (0x1), first GFX use DEFAULT|3D (0x3), idle DEFAULT
/// again — never an empty mask — and an unchanged mask is not re-sent.
/// A refused send undoes the reference and leaves the owner reusable;
/// under `manual` nothing moves.
fn smu_navi22_workload_profile_refcounts_never_send_an_empty_mask() -> TestResult {
    use crate::amdgpu_workload_profile::{GFX_ACTIVE_MASK, GFX_IDLE_MASK};
    let (mut e, _pool) = powered_engine(0x413f00);
    let init = sent(&mut e, |e| run(e.complete_init()));
    let busy = sent(&mut e, |e| {
        run(e.switch_power_profile(PowerProfile::Fullscreen3d, true))
    });
    let again = sent(&mut e, |e| run(e.complete_init()));
    let idle = sent(&mut e, |e| {
        run(e.switch_power_profile(PowerProfile::Fullscreen3d, false))
    });
    if init != (Ok(()), vec![(SET_WORKLOAD_MASK, GFX_IDLE_MASK)])
        || busy != (Ok(()), vec![(SET_WORKLOAD_MASK, GFX_ACTIVE_MASK)])
        || again != (Ok(()), vec![])
        || idle != (Ok(()), vec![(SET_WORKLOAD_MASK, GFX_IDLE_MASK)])
        || e.state != State::PowerReady
    {
        return TestResult::Fail("workload mask sequence");
    }
    // A refused send undoes the reference: the retry sends again.
    e.io.reject = Some((SET_WORKLOAD_MASK, 0xfd));
    if run(e.switch_power_profile(PowerProfile::Fullscreen3d, true)) != Err(Error::Rejected(0xfd))
        || e.state != State::PowerReady
        || e.profiles.mask() != 1
    {
        return TestResult::Fail("refused send kept the reference");
    }
    e.io.reject = None;
    // CUSTOM and above are not driver profiles.
    if run(e.switch_power_profile(PowerProfile::Custom, true)) != Err(Error::Invalid) {
        return TestResult::Fail("custom switched by the driver");
    }
    // Under manual the hint is ignored (smu_switch_power_profile).
    e.dpm_level = ForcedLevel::Manual;
    let frozen = sent(&mut e, |e| {
        run(e.switch_power_profile(PowerProfile::Fullscreen3d, true))
    });
    if frozen != (Ok(()), vec![]) || e.profiles.mask() != 1 {
        return TestResult::Fail("manual moved the workload profile");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_workload_profile_refcounts_never_send_an_empty_mask
);

/// `pp_power_profile_mode` against PMFW's activity-monitor tables: a read
/// transfers table 7 for workload bits 0..=6, a selection swaps the user
/// profile in the mask, a CUSTOM write merges its clock into PMFW's CUSTOM
/// table (read, modify, write back, then the mask), CUSTOM always re-sends,
/// and leaving CUSTOM forgets the stored coefficients.
fn smu_navi22_power_profile_mode_follows_sienna_cichlid() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    run(e.complete_init()).unwrap();
    e.io.writes.clear();
    let Ok((tables, current)) = run(e.power_profiles()) else {
        return TestResult::Fail("profile tables unreadable");
    };
    let reads: Vec<_> = (0..7)
        .map(|bit| (TRANSFER_TO_DRIVER, 7 | bit << 16))
        .collect();
    if commands(&e.io.writes) != reads
        || current != PowerProfile::BootupDefault
        || tables.len() != 7
        || tables[5].row(0)[0] != 60
    {
        return TestResult::Fail("activity monitor reads");
    }
    // Selecting COMPUTE: DEFAULT is dropped, COMPUTE (bit 5) sent.
    e.io.writes.clear();
    if run(e.set_power_profile_mode(PowerProfile::Compute, &[])).is_err()
        || commands(&e.io.writes) != [(SET_WORKLOAD_MASK, 1 << 5)]
        || e.profiles.user() != PowerProfile::Compute
    {
        return TestResult::Fail("profile selection");
    }
    // The same selection again sends nothing.
    e.io.writes.clear();
    if run(e.set_power_profile_mode(PowerProfile::Compute, &[])).is_err()
        || !commands(&e.io.writes).is_empty()
    {
        return TestResult::Fail("unchanged selection re-sent");
    }
    // CUSTOM MEMCLK: FPS 30, step 5, type 1, 900 MHz, booster 2/1200,
    // PD 100/200/300.
    e.io.writes.clear();
    let params = [2, 30, 5, 1, 900, 2, 1200, 100, 200, 300];
    if run(e.set_power_profile_mode(PowerProfile::Custom, &params)).is_err()
        || commands(&e.io.writes)
            != [
                (TRANSFER_TO_DRIVER, 7 | 6 << 16),
                (TRANSFER_TABLE, 7 | 6 << 16),
                (SET_WORKLOAD_MASK, 1 << 6),
            ]
    {
        return TestResult::Fail("custom write sequence");
    }
    let custom = crate::amdgpu_navi22_power_profile::ActivityMonitor(e.io.activity[6]);
    if custom.row(2) != [30, 5, 1, 900, 2, 1200, 100, 200, 300] || custom.row(0)[0] != 70 {
        return TestResult::Fail("custom table contents");
    }
    // CUSTOM re-sends even when the mask is unchanged, keeping MEMCLK.
    e.io.writes.clear();
    if run(e.set_power_profile_mode(PowerProfile::Custom, &[])).is_err()
        || commands(&e.io.writes).len() != 3
        || e.custom_profile.map(|p| p[2][0]) != Some(1)
    {
        return TestResult::Fail("custom re-send");
    }
    // Bad CUSTOM arguments are refused before any message.
    e.io.writes.clear();
    for bad in [
        &[3, 1, 1, 1, 1, 1, 1, 1, 1, 1][..],
        &[-1; 10][..],
        &[0, 1, 2][..],
    ] {
        if run(e.set_power_profile_mode(PowerProfile::Custom, bad)) != Err(Error::Invalid) {
            return TestResult::Fail("bad custom arguments");
        }
    }
    if run(e.set_power_profile_mode(PowerProfile::Window3d, &[])) != Err(Error::Invalid)
        || !commands(&e.io.writes).is_empty()
        || e.state != State::PowerReady
    {
        return TestResult::Fail("unmapped profile or refusal state");
    }
    // A refused send restores the previous user profile.
    e.io.reject = Some((SET_WORKLOAD_MASK, 0xfd));
    if run(e.set_power_profile_mode(PowerProfile::Vr, &[])) != Err(Error::Rejected(0xfd))
        || e.profiles.user() != PowerProfile::Custom
        || e.profiles.mask() != 1 << 6
    {
        return TestResult::Fail("refused selection rollback");
    }
    e.io.reject = None;
    // Leaving CUSTOM forgets the coefficients (sienna_cichlid memset).
    if run(e.set_power_profile_mode(PowerProfile::BootupDefault, &[])).is_err()
        || e.custom_profile != Some([[0; 10]; 3])
    {
        return TestResult::Fail("custom coefficients kept");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_power_profile_mode_follows_sienna_cichlid
);

fn rdna2_pstates_use_profile_clocks_and_live_dpm_endpoints() -> TestResult {
    const DPM: u64 = (1 << 1) | (1 << 3); // FEATURE_DPM_GFXCLK | FEATURE_DPM_UCLK
    for (profile, gfx, memory) in [
        (&crate::amdgpu_rdna2::NAVI21, 1825, 1000),
        (&crate::amdgpu_rdna2::NAVI22, 1825, 1000),
        (&crate::amdgpu_rdna2::NAVI23, 1950, 676),
        (&crate::amdgpu_rdna2::NAVI24, 2200, 1000),
    ] {
        let (mut e, _pool) = powered_engine(0x413f00);
        e.profile = profile;
        e.io.running |= DPM;
        let before = e.io.writes.len();
        let p = run(e.read_pstates(None, None)).unwrap();
        assert_eq!(
            (p.gfx_standard, p.memory_standard, p.gfx_peak, p.memory_peak),
            (gfx, memory, 2600, 1000)
        );
        assert_eq!(
            commands(&e.io.writes[before..]),
            vec![
                (RUNNING_LOW, 0),
                (RUNNING_HIGH, 0),
                (DPM_FREQ_BY_INDEX, 0xff),
                (DPM_FREQ_BY_INDEX, 1),
                (DPM_FREQ_BY_INDEX, 0x200ff),
                (DPM_FREQ_BY_INDEX, 0x20001),
            ]
        );
        // `smu->pstate_table` is populated once: a later reader of the
        // stable/peak sensors asks PMFW nothing.
        let before = e.io.writes.len();
        e.io.running &= !DPM;
        assert_eq!(run(e.read_pstates(Some(600), Some(900))), Ok(p));
        assert_eq!(e.io.writes.len(), before);
        assert_eq!(e.state, State::PowerReady);

        // UCLK DPM off: the boot memory clock, and no UCLK level query.
        let (mut e, _pool) = powered_engine(0x413f00);
        e.profile = profile;
        e.io.running = (e.io.running | DPM) & !(1 << 3);
        let before = e.io.writes.len();
        assert_eq!(
            run(e.read_pstates(None, Some(900))).unwrap().memory_peak,
            900
        );
        assert!(!commands(&e.io.writes[before..])
            .iter()
            .any(|&(msg, arg)| msg == DPM_FREQ_BY_INDEX && arg >> 16 == 2));

        // Both off: boot clocks, and without them nothing is published.
        let (mut e, _pool) = powered_engine(0x413f00);
        e.profile = profile;
        e.io.running &= !DPM;
        assert_eq!(run(e.read_pstates(None, None)), Err(Error::Invalid));
        assert_eq!(e.state, State::PowerReady);
        let p = run(e.read_pstates(Some(600), Some(900))).unwrap();
        assert_eq!((p.gfx_peak, p.memory_peak), (600, 900));
        assert_eq!(e.state, State::PowerReady);
        // A fallback-derived table is not cached fill-once: DPM on, the
        // live table replaces the boot clocks on the next read.
        e.io.running |= DPM;
        let p = run(e.read_pstates(Some(600), Some(900))).unwrap();
        assert_eq!((p.gfx_peak, p.memory_peak), (2600, 1000));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_pstates_use_profile_clocks_and_live_dpm_endpoints
);

fn rdna2_pstate_failures_do_not_publish_or_replay_pending_commands() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.running |= 1 << 1;
    for count in [0, 0x8000_0000, 0x100, u32::MAX] {
        e.io.dpm_count = count;
        assert_eq!(run(e.read_pstates(None, Some(1000))), Err(Error::Invalid));
        assert_eq!(e.state, State::PowerReady);
    }
    e.io.dpm_count = 2;
    e.io.reject = Some((DPM_FREQ_BY_INDEX, 0xfd));
    assert_eq!(
        run(e.read_pstates(None, Some(1000))),
        Err(Error::Rejected(0xfd))
    );
    assert_eq!(e.state, State::PowerReady);
    e.io.reject = None;
    e.io.stall = Some(DPM_FREQ_BY_INDEX);
    {
        let mut future = alloc::boxed::Box::pin(e.read_pstates(None, Some(1000)));
        assert!(future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    let before = e.io.writes.len();
    assert_eq!(run(e.read_pstates(None, Some(1000))), Err(Error::Busy));
    assert_eq!(e.io.writes.len(), before);
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.revoke_on = Some((DPM_FREQ_BY_INDEX, e.authority));
    assert_eq!(run(e.read_pstates(None, Some(1000))), Err(Error::Revoked));
    assert_eq!(e.state, State::Failed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_pstate_failures_do_not_publish_or_replay_pending_commands
);

/// The `pp_dpm_*` level list is the count query plus one
/// `GetDpmFreqByIndex` per level, lowest first.
fn rdna2_dpm_levels_walk_the_full_table() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.dpm_count = 3;
    let before = e.io.writes.len();
    assert_eq!(run(e.dpm_levels(0)), Ok(alloc::vec![2600, 2600, 2600]));
    assert_eq!(
        commands(&e.io.writes[before..]),
        vec![
            (DPM_FREQ_BY_INDEX, 0xff),
            (DPM_FREQ_BY_INDEX, 0),
            (DPM_FREQ_BY_INDEX, 1),
            (DPM_FREQ_BY_INDEX, 2),
        ]
    );
    assert_eq!(e.state, State::PowerReady);
    // A bad count fails before any level is published.
    e.io.dpm_count = 0;
    assert_eq!(run(e.dpm_levels(0)), Err(Error::Invalid));
    assert_eq!(e.state, State::PowerReady);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_dpm_levels_walk_the_full_table
);

/// A `pp_dpm_*` pin is SoftMax then SoftMin on that domain, the order
/// `set_level_clocks` uses; an empty or inverted range is refused before
/// any message is sent.
fn rdna2_set_soft_range_pins_one_domain_max_before_min() -> TestResult {
    let (mut e, _pool) = powered_engine(0x413f00);
    let before = e.io.writes.len();
    assert_eq!(run(e.set_soft_range(2, 1000, 1000)), Ok(()));
    assert_eq!(
        commands(&e.io.writes[before..]),
        vec![
            (SET_SOFT_MAX_BY_FREQ, (2 << 16) | 1000),
            (SET_SOFT_MIN_BY_FREQ, (2 << 16) | 1000),
        ]
    );
    assert_eq!(e.state, State::PowerReady);
    let before = e.io.writes.len();
    assert_eq!(run(e.set_soft_range(2, 0, 1000)), Err(Error::Invalid));
    assert_eq!(run(e.set_soft_range(2, 1200, 1000)), Err(Error::Invalid));
    assert_eq!(e.io.writes.len(), before);
    assert_eq!(e.state, State::PowerReady);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    rdna2_set_soft_range_pins_one_domain_max_before_min
);
fn commands(writes: &[(u32, u32)]) -> Vec<(u32, u32)> {
    // (message, argument) of each RESPONSE/ARGUMENT/MESSAGE publication.
    writes
        .iter()
        .filter(|(r, _)| *r < 0x1_0000)
        .collect::<Vec<_>>()
        .windows(3)
        .filter(|w| w[0].0 == RESPONSE && w[1].0 == ARGUMENT && w[2].0 == MESSAGE)
        .map(|w| (w[2].1, w[1].1))
        .collect()
}

/// Run `f` on a cleared write log; its result and the messages it sent.
fn sent<T>(e: &mut Engine<Fake>, f: impl FnOnce(&mut Engine<Fake>) -> T) -> (T, Vec<(u32, u32)>) {
    e.io.writes.clear();
    let result = f(e);
    (result, commands(&e.io.writes))
}

fn sensor_metrics(engine: &mut Engine<Fake>) -> Result<Metrics, Error> {
    run(engine.read_sensor(Sensor::Metrics)).map(|value| match value {
        Value::Metrics(metrics) => metrics,
        other => panic!("metrics read returned {other:?}"),
    })
}

/// Nothing asks PMFW for sensors until a reader does; a read then fetches a
/// fresh metrics table, and readers inside `smu_cmn_get_metrics_table`'s
/// 1 ms window share it.
fn smu_navi22_sensors_are_read_on_demand_through_the_metrics_cache() -> TestResult {
    let (mut engine, _pool) = powered_engine(0x413f00);
    if !commands(&engine.io.writes).is_empty() || engine.io.flushes != 0 {
        return TestResult::Fail("sensor traffic without a reader");
    }
    engine.io.now_ns = 31_000_000_000;
    let m = match sensor_metrics(&mut engine) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("metrics read failed"),
    };
    // One table transfer and nothing else: no feature mask, no PPT query.
    if commands(&engine.io.writes) != [(TRANSFER_TO_DRIVER, METRICS_TABLE)] {
        return TestResult::Fail("smu_cmn_get_metrics_table is one message");
    }
    if engine.io.flushes != 1 || engine.io.invalidates != 1 {
        return TestResult::Fail("HDP flush before / invalidate after the transfer");
    }
    if m.hotspot_milli != 63_000
        || m.fan_rpm != 1350
        || m.vddsoc_mv != Some(1000)
        || engine.state != State::PowerReady
    {
        return TestResult::Fail("decoded metrics / state");
    }
    // PMFW's table moves on; readers inside the window get the cached one
    // and the mailbox, the transfer buffer and HDP are left alone.
    engine.io.metrics[76..78].copy_from_slice(&70u16.to_le_bytes());
    for age in [0, 1, METRICS_CACHE_NS / 2, METRICS_CACHE_NS] {
        engine.io.now_ns = 31_000_000_000 + age;
        if sensor_metrics(&mut engine).map(|m| m.hotspot_milli) != Ok(63_000) {
            return TestResult::Fail("read inside the cache window");
        }
    }
    if commands(&engine.io.writes).len() != 1
        || engine.io.flushes != 1
        || engine.io.invalidates != 1
    {
        return TestResult::Fail("cached read reached PMFW");
    }
    // The first reader past the window fetches a fresh table, once.
    engine.io.now_ns = 31_000_000_000 + METRICS_CACHE_NS + 1;
    if sensor_metrics(&mut engine).map(|m| m.hotspot_milli) != Ok(70_000)
        || sensor_metrics(&mut engine).map(|m| m.hotspot_milli) != Ok(70_000)
        || commands(&engine.io.writes)
            != [
                (TRANSFER_TO_DRIVER, METRICS_TABLE),
                (TRANSFER_TO_DRIVER, METRICS_TABLE),
            ]
    {
        return TestResult::Fail("stale table served or fetched twice");
    }
    // Register sensors (`smu_v11_0_get_gfx_vdd`,
    // `smu_v11_0_get_fan_speed_pwm`) send no message.
    let writes = engine.io.writes.len();
    if run(engine.read_sensor(Sensor::Vddgfx)) != Ok(Value::Vddgfx(1150))
        || run(engine.read_sensor(Sensor::FanPwm)) != Ok(Value::FanPwm(Some(128)))
        || engine.io.writes.len() != writes
        || engine.state != State::PowerReady
    {
        return TestResult::Fail("register sensors");
    }
    // `power1_cap`: Linux asks PMFW each time (`smu_get_power_limit`).
    if run(engine.read_sensor(Sensor::PowerLimit)) != Ok(Value::PowerLimit(186))
        || commands(&engine.io.writes[writes..])
            != [(RUNNING_LOW, 0), (RUNNING_HIGH, 0), (GET_PPT_LIMIT, 0)]
        || engine.state != State::PowerReady
    {
        return TestResult::Fail("sienna_cichlid_get_power_limit");
    }
    if !engine.protected(engine.io.running) || engine.protected(engine.io.running & !(1 << 31)) {
        return TestResult::Fail("protection mask");
    }
    // Old PMFW: V1 layout. PPT not running: the table's AC limit, no query.
    let (mut engine, _pool) = powered_engine(0x412c00);
    engine.io.running &= !(1 << 24);
    if sensor_metrics(&mut engine).map(|m| m.fan_rpm) != Ok(900)
        || run(engine.read_sensor(Sensor::PowerLimit)) != Ok(Value::PowerLimit(203))
        || commands(&engine.io.writes).contains(&(GET_PPT_LIMIT, 0))
    {
        return TestResult::Fail("V1 PMFW / PPT fallback");
    }
    // A rejected PPT query falls back as in sienna_cichlid_get_power_limit.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.reject = Some((GET_PPT_LIMIT, 0xfe));
    if run(engine.read_sensor(Sensor::PowerLimit)) != Ok(Value::PowerLimit(203))
        || engine.state != State::PowerReady
    {
        return TestResult::Fail("rejected GetPptLimit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_sensors_are_read_on_demand_through_the_metrics_cache
);

fn smu_navi22_sensor_rejection_cancellation_and_removal() -> TestResult {
    let mut engine = ready_engine();
    for sensor in [
        Sensor::Metrics,
        Sensor::FanPwm,
        Sensor::Vddgfx,
        Sensor::PowerLimit,
    ] {
        if run(engine.read_sensor(sensor)) != Err(Error::Invalid) {
            return TestResult::Fail("sensor before the board table");
        }
    }
    if !engine.io.writes.is_empty() {
        return TestResult::Fail("refused sensor read reached PMFW");
    }
    // Rejected transfer: idle mailbox, reusable owner, nothing cached.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.reject = Some((TRANSFER_TO_DRIVER, 0xff));
    if sensor_metrics(&mut engine) != Err(Error::Rejected(0xff))
        || engine.state != State::PowerReady
    {
        return TestResult::Fail("rejection made the owner unusable");
    }
    engine.io.reject = None;
    if sensor_metrics(&mut engine).map(|m| m.hotspot_milli) != Ok(63_000) {
        return TestResult::Fail("owner not reusable after rejection");
    }
    // Cancellation retains Runtime, even if a reply appears later.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.stall = Some(TRANSFER_TO_DRIVER);
    {
        let mut future = core::pin::pin!(engine.read_sensor(Sensor::Metrics));
        let mut cx = Context::from_waker(Waker::noop());
        if future.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("stalled transfer completed");
        }
    }
    engine.io.response = 1;
    if engine.state != State::Runtime || sensor_metrics(&mut engine) != Err(Error::Busy) {
        return TestResult::Fail("cancelled read replayable");
    }
    // A removed device (all-ones registers) is terminal, also for a reader
    // still inside the metrics cache window.
    let (mut engine, _pool) = powered_engine(0x413f00);
    if sensor_metrics(&mut engine).is_err() {
        return TestResult::Fail("metrics before removal");
    }
    engine.io.smuio_vid = u32::MAX;
    if run(engine.read_sensor(Sensor::Vddgfx)) != Err(Error::DeviceGone)
        || engine.state != State::Failed
        || sensor_metrics(&mut engine) != Err(Error::DeviceGone)
    {
        return TestResult::Fail("device loss accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_sensor_rejection_cancellation_and_removal
);

fn smu_navi22_late_telemetry_reply_requires_a_fresh_transfer() -> TestResult {
    for (message, sensor, reply, resume) in [
        (TRANSFER_TO_DRIVER, Sensor::Metrics, 1, State::PowerReady),
        (
            GET_PPT_LIMIT,
            Sensor::PowerLimit,
            0xfd,
            State::DisplayPowerReady,
        ),
    ] {
        let (mut engine, _pool) = powered_engine(0x413f00);
        engine.state = resume;
        engine.io.stall = Some(message);
        assert_eq!(
            run(engine.read_sensor(sensor)),
            Err(Error::TelemetryPending)
        );
        let writes = engine.io.writes.len();
        let reads = engine.io.reads;
        let flushes = engine.io.flushes;
        let invalidates = engine.io.invalidates;
        engine.io.buffer.fill(0xab);
        // Every mailbox user waits for the late reply, readers included.
        assert_eq!(sensor_metrics(&mut engine), Err(Error::TelemetryPending));
        assert_eq!(
            run(engine.force_performance_level(ForcedLevel::High)),
            Err(Error::TelemetryPending)
        );
        assert_eq!(
            run(engine.power_up_media([true, false])),
            Err(Error::TelemetryPending)
        );
        assert_eq!(
            run(engine.enable_display_power()),
            Err(Error::TelemetryPending)
        );
        // Each refused call pre-polled RESPONSE for the whole wait (the
        // first read and the fixture's sixteen polls), sending nothing.
        assert_eq!(engine.io.reads - reads, 4 * 17);
        assert_eq!(engine.io.writes.len(), writes);
        assert_eq!(engine.io.flushes, flushes);
        assert_eq!(engine.io.invalidates, invalidates);
        assert!(engine.io.buffer.iter().all(|byte| *byte == 0xab));

        engine.io.response = reply;
        engine.io.stall = None;
        engine.io.metrics[76..78].copy_from_slice(&72u16.to_le_bytes());
        assert_eq!(
            sensor_metrics(&mut engine).map(|m| m.hotspot_milli),
            Ok(72_000)
        );
        assert_eq!(
            commands(&engine.io.writes[writes..]),
            [(TRANSFER_TO_DRIVER, METRICS_TABLE)]
        );
        assert_eq!(engine.io.flushes, flushes + 1);
        assert_eq!(engine.io.invalidates, invalidates + 1);
        assert_eq!(engine.state, resume);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_late_telemetry_reply_requires_a_fresh_transfer
);

/// Linux's `SMU_FW_HANG`: an unknown reply, a lost device or a revoked
/// capability retires the owner; a timeout does not.
fn smu_navi22_invalid_reply_is_terminal_and_timeout_waits_for_late_reply() -> TestResult {
    for (response, error) in [
        (0x1234, Error::UnexpectedResponse(0x1234)),
        (u32::MAX, Error::DeviceGone),
        (1, Error::Revoked),
    ] {
        let (mut engine, _pool) = powered_engine(0x413f00);
        engine.io.stall = Some(TRANSFER_TO_DRIVER);
        assert_eq!(sensor_metrics(&mut engine), Err(Error::TelemetryPending));
        let writes = engine.io.writes.len();
        engine.io.response = response;
        if error == Error::Revoked {
            engine.authority.revoke();
        }
        assert_eq!(sensor_metrics(&mut engine), Err(error));
        assert_eq!(engine.state, State::Failed);
        engine.io.response = 1;
        assert_eq!(sensor_metrics(&mut engine), Err(error));
        assert_eq!(engine.io.writes.len(), writes);
        assert_eq!(engine.io.flushes, 1);
    }
    // A timed-out runtime command is not terminal (Linux's pre-poll): the
    // next command waits for its late reply, refuses without sending while
    // the mailbox is still busy, and proceeds once the reply lands.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.stall = Some(SET_SOFT_MIN_BY_FREQ);
    assert_eq!(
        run(engine.force_performance_level(ForcedLevel::High)),
        Err(Error::Timeout)
    );
    assert_eq!(
        engine.state,
        State::AwaitingReply {
            display_power_ready: false
        }
    );
    assert_eq!(engine.dpm_level, ForcedLevel::Auto);
    let writes = engine.io.writes.len();
    assert_eq!(sensor_metrics(&mut engine), Err(Error::TelemetryPending));
    assert_eq!(engine.io.writes.len(), writes);
    engine.io.stall = None;
    engine.io.response = 1;
    assert_eq!(
        run(engine.force_performance_level(ForcedLevel::High)),
        Ok(())
    );
    assert_eq!(engine.dpm_level, ForcedLevel::High);
    assert_eq!(engine.state, State::PowerReady);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_invalid_reply_is_terminal_and_timeout_waits_for_late_reply
);

fn smu_navi22_thermal_alert_programs_smu_v11_0_set_irq_state() -> TestResult {
    let (mut engine, _pool) = powered_engine(0x413f00);
    // Masked/disabled reset values plus unrelated TEMP_THRESHOLD/PROCHOT bits.
    engine.io.thm[THM_INT_CTRL as usize] = 0x0f12_3456 | (3 << 24) | (1 << 26);
    engine.io.mp1_sw = [0x1ab, 0x1];
    let alert = run(engine.enable_thermal_alert()).unwrap();
    if alert
        != (Alert {
            armed: true,
            window: (0, 118),
            acdc_rearmed: false,
        })
    {
        return TestResult::Fail("alert result");
    }
    // MAX_IH_CREDIT=5, IH_HW_ENA, INTH/INTL unmasked, TRIGGER unmasked,
    // DIG_THERM_INTH=118, INTL=0; TEMP_THRESHOLD and PROCHOT preserved.
    let ctrl = (5 << 29) | (1 << 28) | (1 << 27) | (0x12 << 16) | 118;
    if engine.io.writes
        != [
            (0x1_0000 | THM_INT_CTRL, ctrl),
            (0x1_0000 | THM_INT_ENA, 0x38),
            (MP1_SW_INT, 0xfe),
            (MP1_SW_INT_CTRL, 0),
        ]
    {
        return TestResult::Fail("THM window / MP1 SW interrupt programming");
    }
    if engine.state != State::PowerReady {
        return TestResult::Fail("alert left the owner busy");
    }
    // No thermal controller: Linux skips amdgpu_irq_get entirely.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.limits.as_mut().unwrap().thermal_controller = 0;
    if run(engine.enable_thermal_alert()).map(|a| a.armed) != Ok(false)
        || !engine.io.writes.is_empty()
    {
        return TestResult::Fail("alert programmed without a thermal controller");
    }
    // GPIO-signalled DC with ACDC running re-arms AC/DC delivery.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.limits.as_mut().unwrap().dc_by_gpio = true;
    engine.io.running |= crate::amdgpu_smu_navi22_telemetry::FEATURE_ACDC;
    let alert = run(engine.enable_thermal_alert()).unwrap();
    if !alert.acdc_rearmed
        || commands(&engine.io.writes)
            != [
                (RUNNING_LOW, 0),
                (RUNNING_HIGH, 0),
                (REENABLE_ACDC_INTERRUPT, 0),
            ]
    {
        return TestResult::Fail("process_pending_interrupt");
    }
    // Missing THM bank and absent device fail closed; before power, Busy.
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.banks = false;
    if run(engine.enable_thermal_alert()) != Err(Error::Unsupported) {
        return TestResult::Fail("missing THM bank");
    }
    let (mut engine, _pool) = powered_engine(0x413f00);
    engine.io.thm[THM_INT_CTRL as usize] = u32::MAX;
    if run(engine.enable_thermal_alert()) != Err(Error::DeviceGone) || engine.state != State::Failed
    {
        return TestResult::Fail("absent device armed");
    }
    let limits = powered_engine(0x413f00).0.limits;
    let mut engine = ready_engine();
    engine.limits = limits;
    if run(engine.enable_thermal_alert()) != Err(Error::Busy) {
        return TestResult::Fail("alert before boot power setup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_thermal_alert_programs_smu_v11_0_set_irq_state
);

/// `power_dpm_force_performance_level` follows
/// `smu_v11_0_set_performance_level` through
/// `smu_v11_0_set_soft_freq_limited_range`: SoftMax before SoftMin, PPCLK
/// index in the upper half, 0xffff/0 automatic bounds, only clocks whose
/// DPM runs. `auto` restores GFXCLK, UCLK and SOCCLK; `high`/`low` pin
/// all three at their table maximum/minimum, in that order; the profiling
/// levels enter the UMD stable pstate (DisallowGpo, ULV and DS off) and
/// `profile_exit` restores the saved level. Rejection keeps the owner
/// usable; nothing is sent before power setup completed.
fn smu_navi22_force_level_follows_smu_v11_set_performance_level() -> TestResult {
    use crate::amdgpu_navi22_power_policy::{SMU_DPM_SOCCLK, SMU_DPM_UCLK};
    let mut cold = engine();
    if run(cold.force_performance_level(ForcedLevel::High)) != Err(Error::Busy) {
        return TestResult::Fail("performance level accepted before power setup");
    }
    let (mut e, _pool) = powered_engine(0x413f00);
    run(e.complete_init()).unwrap();
    // GFXCLK, UCLK, SOCCLK DPM, GPO, GFX ULV and DS_GFXCLK running.
    e.io.running |= DPM_GFXCLK | SMU_DPM_UCLK | SMU_DPM_SOCCLK | DPM_GFX_GPO | 1 << 18 | 1 << 12;
    let running = (RUNNING_LOW, 0);
    let running_high = (RUNNING_HIGH, 0);
    let auto = |clk: u32| {
        [
            (SET_SOFT_MAX_BY_FREQ, clk << 16 | 0xffff),
            (SET_SOFT_MIN_BY_FREQ, clk << 16),
        ]
    };
    let pin = |clk: u32, mhz: u32| {
        [
            (SET_SOFT_MAX_BY_FREQ, clk << 16 | mhz),
            (SET_SOFT_MIN_BY_FREQ, clk << 16 | mhz),
        ]
    };
    let range = |clk: u32| [(MIN_DPM_FREQ, clk << 16), (MAX_DPM_FREQ, clk << 16)];
    let mut expect = |level, sequence: Vec<(u32, u32)>, want: ForcedLevel| {
        e.io.writes.clear();
        run(e.force_performance_level(level)).is_ok()
            && commands(&e.io.writes) == sequence
            && e.state == State::PowerReady
            && e.dpm_level == want
    };
    // smu_v11_0_set_performance_level: GFXCLK, UCLK, SOCCLK, each read
    // with GetMin/MaxDpmFreq and pinned at the level's end of its table.
    let pins = |clocks: [(u32, u32); 3]| {
        let mut sent = vec![running, running_high];
        for (clk, mhz) in clocks {
            sent.extend(range(clk));
            sent.extend(pin(clk, mhz));
        }
        sent
    };
    let high = pins([(0, 2600), (2, 1000), (1, 1200)]);
    let mut auto_all = vec![running, running_high];
    auto_all.extend(auto(0));
    auto_all.extend(auto(2));
    auto_all.extend(auto(1));
    let low = pins([(0, 500), (2, 96), (1, 300)]);
    // UMD entry: DisallowGpo(1), then ULV, then DS_GFXCLK off.
    let mut standard = vec![running, running_high, (DISALLOW_GPO, 1)];
    standard.extend([(DISABLE_FEATURES_LOW, 1 << 18), (DISABLE_FEATURES_HIGH, 0)]);
    standard.extend([(DISABLE_FEATURES_LOW, 1 << 12), (DISABLE_FEATURES_HIGH, 0)]);
    standard.extend(pin(0, 1825));
    standard.extend(pin(2, 1000));
    standard.extend(pin(1, 960));
    // Profile to profile: no UMD change; peak pins the maxima.
    let mut peak = vec![running, running_high];
    for (clk, mhz) in [(0, 2600), (2, 1000), (1, 1200)] {
        peak.extend(range(clk));
        peak.extend(pin(clk, mhz));
    }
    // profile_exit: DS_GFXCLK, ULV back on, GPO allowed, then the saved
    // level's (`low`) clocks.
    let mut exit = vec![running, running_high];
    exit.extend([(ENABLE_FEATURES_LOW, 1 << 12), (ENABLE_FEATURES_HIGH, 0)]);
    exit.extend([(ENABLE_FEATURES_LOW, 1 << 18), (ENABLE_FEATURES_HIGH, 0)]);
    exit.push((DISALLOW_GPO, 0));
    exit.extend(pins([(0, 500), (2, 96), (1, 300)]).into_iter().skip(2));
    if !expect(ForcedLevel::High, high.clone(), ForcedLevel::High)
        || !expect(ForcedLevel::High, vec![], ForcedLevel::High)
        || !expect(ForcedLevel::Auto, auto_all.clone(), ForcedLevel::Auto)
        || !expect(ForcedLevel::High, high, ForcedLevel::High)
        || !expect(ForcedLevel::Low, low, ForcedLevel::Low)
        || !expect(
            ForcedLevel::ProfileStandard,
            standard,
            ForcedLevel::ProfileStandard,
        )
        || !expect(ForcedLevel::ProfilePeak, peak, ForcedLevel::ProfilePeak)
        || !expect(ForcedLevel::ProfileExit, exit, ForcedLevel::Low)
        || !expect(
            ForcedLevel::Manual,
            vec![running, running_high],
            ForcedLevel::Manual,
        )
        || !expect(ForcedLevel::Auto, auto_all, ForcedLevel::Auto)
    {
        return TestResult::Fail("force-level protocol");
    }
    // min_sclk / min_mclk move one clock only.
    e.io.writes.clear();
    run(e.force_performance_level(ForcedLevel::ProfileMinMclk)).unwrap();
    let sent = commands(&e.io.writes);
    if !sent.ends_with(&[range(2)[0], range(2)[1], pin(2, 96)[0], pin(2, 96)[1]])
        || sent
            .iter()
            .any(|(m, a)| *m == SET_SOFT_MIN_BY_FREQ && a >> 16 != 2)
    {
        return TestResult::Fail("profile_min_mclk");
    }
    // Refusals before any message: profile_exit outside a profile,
    // perf_determinism.
    run(e.force_performance_level(ForcedLevel::Auto)).unwrap();
    e.io.writes.clear();
    if run(e.force_performance_level(ForcedLevel::ProfileExit)) != Err(Error::Invalid)
        || run(e.force_performance_level(ForcedLevel::PerfDeterminism)) != Err(Error::Invalid)
        || !e.io.writes.is_empty()
    {
        return TestResult::Fail("invalid level sent messages");
    }
    // A refused clock keeps the level and rolls the UMD entry back.
    e.io.reject = Some((SET_SOFT_MIN_BY_FREQ, 0xfe));
    if run(e.force_performance_level(ForcedLevel::ProfilePeak)) != Err(Error::Rejected(0xfe))
        || e.state != State::PowerReady
        || e.dpm_level != ForcedLevel::Auto
        || e.umd_features != 0
        || commands(&e.io.writes).last() != Some(&(DISALLOW_GPO, 0))
    {
        return TestResult::Fail("rejected level was fatal or kept the UMD state");
    }
    e.io.reject = None;
    if run(e.running_features()) != Ok(e.io.running) {
        return TestResult::Fail("running feature mask");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_force_level_follows_smu_v11_set_performance_level
);

/// Boot: COMPLETE_INIT then the default dGPU level (`high`) through the
/// same call a sysfs write makes; `auto` afterwards returns every clock to
/// PMFW's ramp, and the GFX workload hint still runs under `high`.
fn smu_navi22_boot_level_applies_after_complete_init() -> TestResult {
    use crate::amdgpu_dpm_level::{boot_level, GpuClass};
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.writes.clear();
    let boot = boot_level("quiet", GpuClass::Discrete).level;
    if boot != ForcedLevel::High
        || run(e.complete_init()).is_err()
        || run(e.force_performance_level(boot)).is_err()
        || e.dpm_level != ForcedLevel::High
    {
        return TestResult::Fail("boot level not applied");
    }
    let sent = commands(&e.io.writes);
    if sent.first() != Some(&(SET_WORKLOAD_MASK, 1))
        || !sent.contains(&(SET_SOFT_MIN_BY_FREQ, 2600))
    {
        return TestResult::Fail("boot sequence");
    }
    // `high` pins memory and SoC at their maxima too, whenever their DPM
    // runs (smu_v11_0_set_performance_level).
    {
        use crate::amdgpu_navi22_power_policy::{SMU_DPM_SOCCLK, SMU_DPM_UCLK};
        for (feature, clk, max) in [(SMU_DPM_UCLK, 2u32, 1000u32), (SMU_DPM_SOCCLK, 1, 1200)] {
            if (e.io.running & feature != 0)
                != sent.contains(&(SET_SOFT_MIN_BY_FREQ, clk << 16 | max))
            {
                return TestResult::Fail("high left memory or SoC automatic");
            }
        }
    }
    e.io.writes.clear();
    if run(e.switch_power_profile(PowerProfile::Fullscreen3d, true)).is_err()
        || commands(&e.io.writes) != [(SET_WORKLOAD_MASK, 3)]
    {
        return TestResult::Fail("workload hint under high");
    }
    let explicit = boot_level("amdgpu.performance_level=auto", GpuClass::Discrete).level;
    e.io.writes.clear();
    if run(e.force_performance_level(explicit)).is_err()
        || e.dpm_level != ForcedLevel::Auto
        || !commands(&e.io.writes).contains(&(SET_SOFT_MAX_BY_FREQ, 0xffff))
        || !commands(&e.io.writes).contains(&(SET_SOFT_MIN_BY_FREQ, 0))
    {
        return TestResult::Fail("auto round trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_boot_level_applies_after_complete_init
);

/// Opt-in gating bits: `smu_cmn_feature_update_enable_state` (Low then
/// High) after the allowed mask, running set read back; GFXOFF messages only
/// once FEATURE_GFXOFF is allowed (here: no hw_init opt-in, so after the
/// late enable); nothing outside GATING_FEATURES.
fn smu_navi22_gating_features_follow_smu_cmn() -> TestResult {
    use crate::amdgpu_navi22_power_policy::{SMU_DEEP_SLEEP, SMU_GFXOFF, SMU_HUB_PG};
    let (mut e, _pool) = powered_engine(0x413f00);
    // GFXOFF control is refused before the feature was enabled.
    if run(e.gfx_off_control(true)) != Err(Error::Invalid) || !e.io.writes.is_empty() {
        return TestResult::Fail("GFXOFF message before FEATURE_GFXOFF");
    }
    for bad in [0, 1 << 24, 1 << 33, SMU_GFXOFF | 1 << 1] {
        if run(e.update_features(bad, true)) != Err(Error::Invalid) || !e.io.writes.is_empty() {
            return TestResult::Fail("non-gating feature bits accepted");
        }
    }
    let base = e.power_policy.unwrap().cold_boot_allowed();
    let mask = SMU_GFXOFF | SMU_HUB_PG;
    let running = match run(e.update_features(mask, true)) {
        Ok(running) => running,
        Err(_) => return TestResult::Fail("enable failed"),
    };
    let allowed = base | mask;
    if commands(&e.io.writes)
        != [
            (ALLOWED_HIGH, (allowed >> 32) as u32),
            (ALLOWED_LOW, allowed as u32),
            (ENABLE_FEATURES_LOW, mask as u32),
            (ENABLE_FEATURES_HIGH, (mask >> 32) as u32),
            (RUNNING_LOW, 0),
            (RUNNING_HIGH, 0),
        ]
        || running & mask != mask
        || e.state != State::PowerReady
        || e.gating_allowed != mask
    {
        return TestResult::Fail("enable protocol");
    }
    e.io.writes.clear();
    run(e.gfx_off_control(false)).unwrap();
    run(e.gfx_off_control(true)).unwrap();
    if commands(&e.io.writes) != [(DISALLOW_GFXOFF, 0), (ALLOW_GFXOFF, 0)] {
        return TestResult::Fail("smu_v11_0_gfx_off_control messages");
    }
    e.io.writes.clear();
    run(e.update_features(SMU_HUB_PG, false)).unwrap();
    if commands(&e.io.writes)
        != [
            (DISABLE_FEATURES_LOW, 0),
            (DISABLE_FEATURES_HIGH, (SMU_HUB_PG >> 32) as u32),
            (RUNNING_LOW, 0),
            (RUNNING_HIGH, 0),
        ]
        || e.io.running & SMU_HUB_PG != 0
        || e.io.running & SMU_GFXOFF == 0
    {
        return TestResult::Fail("disable protocol");
    }
    // EnableSmuFeaturesLow accepted, High rejected: the Low half may now
    // run, so it is recorded for the opt-in's removal; the High half is not.
    let (mut half, _pool2) = powered_engine(0x413f00);
    half.io.reject = Some((ENABLE_FEATURES_HIGH, 0xfe));
    if run(half.update_features(SMU_GFXOFF | SMU_HUB_PG, true)) != Err(Error::Rejected(0xfe))
        || half.gating_allowed != SMU_GFXOFF & 0xffff_ffff
        || SMU_HUB_PG & 0xffff_ffff != 0
    {
        return TestResult::Fail("Low bits enabled before a High failure were not recorded");
    }
    // A clean PMFW rejection leaves the owner usable.
    e.io.reject = Some((ENABLE_FEATURES_LOW, 0xfe));
    if run(e.update_features(SMU_DEEP_SLEEP, true)) != Err(Error::Rejected(0xfe))
        || e.state != State::PowerReady
    {
        return TestResult::Fail("rejection");
    }
    e.io.reject = None;
    // A feature that does not come up is reported and terminal.
    // (The fake applied the rejected enable; PMFW would not have.)
    e.io.running &= !SMU_DEEP_SLEEP;
    e.io.sticky = SMU_DEEP_SLEEP;
    if !matches!(
        run(e.update_features(SMU_DEEP_SLEEP, true)),
        Err(Error::Features { .. })
    ) || e.state != State::Failed
    {
        return TestResult::Fail("feature mismatch was not terminal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_navi22_gating_features_follow_smu_cmn
);

fn rdna2_smc_preparation_requires_matching_gc_mp1_and_live_authority() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
        gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(0x1002, profile.pci_ids[0]).unwrap();
        for (index, version) in [(0, profile.gc_version), (1, profile.psp_version)] {
            let ip = &mut gpu.ip_blocks[index];
            (ip.major, ip.minor, ip.revision) = version;
        }
        let authority = Cap::bootstrap();
        authority.revoke();
        if !matches!(Firmware::open_rdna2(&gpu, &authority), Err(Error::Revoked)) {
            return TestResult::Fail("RDNA2 SMC did not check registry authority");
        }
        for block in 0..2 {
            let original = gpu.ip_blocks.clone();
            gpu.ip_blocks[block].revision ^= 0x80;
            if !matches!(
                Firmware::open_rdna2(&gpu, &authority),
                Err(Error::Unsupported)
            ) {
                return TestResult::Fail("RDNA2 SMC accepted a foreign GC/MP1 identity");
            }
            gpu.ip_blocks = original;
        }
        let prepared = firmware_for(profile);
        if prepared.profile() != profile || prepared.image().is_err() {
            return TestResult::Fail("RDNA2 SMC lost prepared ASIC identity");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_smc_preparation_requires_matching_gc_mp1_and_live_authority
);

fn rdna2_smc21_selects_exact_board_id_and_rejects_overlaps() -> TestResult {
    let mut bytes = vec![0; 92];
    for (at, word) in [
        (0, 92u32),
        (4, 44),
        (8, 0x10002),
        (12, 11),
        (16, 1),
        (20, 16),
        (24, 44),
        (36, 2),
        (40, 60),
        (60, 2380),
        (64, 84),
        (68, 4),
        (72, 2443),
        (76, 88),
        (80, 4),
    ] {
        bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[44..60].fill(0xa5);
    bytes[84..88].fill(0x5a);
    bytes[88..92].fill(0x7b);
    let image = firmware::Image::parse(&bytes).unwrap();
    if image.payload() != [0xa5; 16]
        || image.powerplay().is_some()
        || image.powerplay_for(2380) != Some(&[0x5a; 4][..])
        || image.powerplay_for(2443) != Some(&[0x7b; 4][..])
        || image.powerplay_for(1).is_some()
        || image.powerplay_ids().collect::<Vec<_>>() != [2380, 2443]
    {
        return TestResult::Fail("SMC2.1 board ID fell back or selected firmware bytes");
    }
    for (at, value) in [
        (36, 0),
        (36, 257),
        (40, 44),
        (60, 2443),
        (64, 40),
        (64, 44),
        (64, 60),
        (68, u32::MAX),
        (76, 84),
    ] {
        let mut bad = bytes.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        if firmware::Image::parse(&bad).is_ok() {
            return TestResult::Fail("SMC2.1 accepted malformed table directory");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_smc21_selects_exact_board_id_and_rejects_overlaps
);

fn rdna2_smu_mailbox_constructor_checks_profile_before_io() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        let mut gpu = crate::amdgpu_cp_navi22::tests::rdna2_gpu(profile, profile.pci_ids[0]);
        gpu.ip_blocks
            .iter_mut()
            .find(|b| b.hw_id == discovery::HW_ID_MP1)
            .unwrap()
            .revision = profile.psp_version.2;
        let cap = Cap::bootstrap();
        cap.revoke();
        // SAFETY: constructor performs no I/O; revoked authority stops verify.
        let mut smu = unsafe { Smu::after_upload_rdna2(&gpu, cap) }.unwrap();
        if run(smu.verify()) != Err(Error::Revoked) || smu.state() != State::Failed {
            return TestResult::Fail("family SMU bypassed live authority");
        }
        gpu.ip_blocks
            .iter_mut()
            .find(|b| b.hw_id == discovery::HW_ID_MP1)
            .unwrap()
            .revision = 0xff;
        // SAFETY: malformed discovery is rejected without I/O.
        if unsafe { Smu::after_upload_rdna2(&gpu, cap) }.is_ok() {
            return TestResult::Fail("foreign SMU accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_smu_mailbox_constructor_checks_profile_before_io
);

fn rdna2_runtime_banks_metrics_and_thermal_alerts() -> TestResult {
    for (profile, version, layout) in [
        (&crate::amdgpu_rdna2::NAVI21, 0x3a4900, Layout::V3),
        (&crate::amdgpu_rdna2::NAVI22, 0x412d00, Layout::V2),
        (&crate::amdgpu_rdna2::NAVI23, 0x3b2300, Layout::V2),
        (&crate::amdgpu_rdna2::NAVI24, 0x491100, Layout::V2),
    ] {
        let (mut e, _pool) = powered_engine(version);
        e.profile = profile;
        let pcie = if layout == Layout::V3 { 152 } else { 150 };
        e.io.metrics[pcie] = 3;
        e.io.metrics[pcie + 1] = 8;
        let m = sensor_metrics(&mut e).unwrap();
        if Layout::for_profile(profile, version) != layout
            || m.fan_rpm != 1350
            || m.pcie_rate != 3
            || m.pcie_width != 8
            || m.vddsoc_mv != Some(1000)
            || !run(e.enable_thermal_alert()).unwrap().armed
        {
            return TestResult::Fail("family telemetry/thermal alert");
        }
        let mut gpu = gpu();
        let template = gpu.ip_blocks[0];
        for id in [discovery::HW_ID_THM, discovery::HW_ID_SMUIO] {
            for revision in [0, 2, 4, 5, 6, 7, 10, 11] {
                gpu.ip_blocks.retain(|b| b.hw_id != id);
                let mut b = template;
                b.hw_id = id;
                (b.major, b.minor, b.revision) = (11, 0, revision);
                gpu.ip_blocks.push(b);
                if runtime_bank(&gpu, id, 0x6c).is_err() {
                    return TestResult::Fail("SMU11 compatible runtime bank");
                }
                gpu.ip_blocks.push(b);
                if runtime_bank(&gpu, id, 0x6c).is_ok() {
                    return TestResult::Fail("duplicate runtime bank");
                }
                gpu.ip_blocks.pop();
                gpu.ip_blocks.last_mut().unwrap().major = 13;
                if runtime_bank(&gpu, id, 0x6c).is_ok() {
                    return TestResult::Fail("foreign runtime backend");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_runtime_banks_metrics_and_thermal_alerts
);

fn rdna2_uclk_limits_follow_dpm_state() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        let (mut engine, _pool) = uploaded_engine();
        engine.profile = crate::amdgpu_rdna2::for_pci_id(0x1002, profile.pci_ids[0]).unwrap();
        run(engine.configure_power()).unwrap();
        engine.io.writes.clear();
        if run(engine.memory_range(0)) != Err(Error::Invalid) || engine.state != State::PowerReady {
            return TestResult::Fail("missing boot clock poisoned read-only SMU metadata query");
        }
        if run(engine.memory_range(1_000_000)) != Ok((1_000_000, 1_000_000))
            || commands(&engine.io.writes)
                .iter()
                .any(|c| matches!(c.0, MIN_DPM_FREQ | MAX_DPM_FREQ))
        {
            return TestResult::Fail("disabled UCLK DPM did not use boot MCLK");
        }
        engine.io.running |= crate::amdgpu_navi22_power_policy::SMU_DPM_UCLK;
        engine.io.writes.clear();
        if run(engine.memory_range(1_000_000)) != Ok((96_000, 1_000_000))
            || !commands(&engine.io.writes).contains(&(MIN_DPM_FREQ, 2 << 16))
            || !commands(&engine.io.writes).contains(&(MAX_DPM_FREQ, 2 << 16))
        {
            return TestResult::Fail("UCLK range queried wrong clock or units");
        }
        engine.io.reject = Some((MIN_DPM_FREQ, 0xfd));
        if run(engine.memory_range(1_000_000)) != Err(Error::Rejected(0xfd))
            || engine.state != State::PowerReady
        {
            return TestResult::Fail("unsupported UCLK query poisoned mailbox");
        }
        engine.io.reject = None;
        engine.io.uclk_limits = (1200, 1000);
        if run(engine.memory_range(1_000_000)) != Err(Error::Invalid) {
            return TestResult::Fail("inverted UCLK limits accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_uclk_limits_follow_dpm_state
);

/// Linux's Navi22 media power path is the boot default: `pg_flags` carry
/// `AMD_PG_SUPPORT_VCN`/`_JPEG`, so `sienna_cichlid_get_allowed_feature_mask`
/// allows MM_DPM_PG and PMFW runs it; `vcn_v3_0_start` then powers VCN up
/// through `amdgpu_dpm_enable_vcn` (PowerUpVcn per unharvested instance,
/// PowerUpJpeg) and `vcn_v3_0_stop` at the idle gate powers it down
/// (PowerDownVcn). `amdgpu.rdna2_vcn_smu_pg=0` turns that path off.
fn rdna2_vcn_media_power_is_linuxs_by_default() -> TestResult {
    use crate::amdgpu_rdna2::options::BootOptions;
    const MM_DPM_PG: u64 = 1 << 22;
    const BOARD: u64 = 0x3767_a37f_fdff; // RX 6750 XT PMFW feature mask
    let default = BootOptions::default();
    // As the fb boot applies the options before the SMU policy is built.
    crate::amdgpu_power_navi22::set_vcn_smu_pg(default.vcn_smu_pg);
    let policy = crate::amdgpu_power_navi22::BootPolicy::from_features(BOARD).unwrap();
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.writes.clear();
    let up = run(e.power_up_media([true, false]));
    let up_commands = commands(&e.io.writes);
    e.io.writes.clear();
    let down = run(e.set_vcn_power([true, false], false));
    let down_commands = commands(&e.io.writes);
    let off = BootOptions::parse("amdgpu.rdna2_vcn_smu_pg=0");
    crate::amdgpu_power_navi22::set_vcn_smu_pg(off.vcn_smu_pg);
    let off_policy = crate::amdgpu_power_navi22::BootPolicy::from_features(BOARD).unwrap();
    let (mut e, _pool) = powered_engine(0x413f00);
    e.io.writes.clear();
    let off_up = run(e.power_up_media([true, false]));
    crate::amdgpu_power_navi22::set_vcn_smu_pg(default.vcn_smu_pg);
    if !default.vcn_smu_pg
        || policy.allowed() & MM_DPM_PG == 0
        || !policy.validate_enabled(policy.allowed())
    {
        return TestResult::Fail("the default boot policy does not allow MM_DPM_PG");
    }
    if up != Ok(true)
        || up_commands
            != [
                (RUNNING_LOW, 0),
                (RUNNING_HIGH, 0),
                (POWER_UP_VCN, 0),
                (POWER_UP_JPEG, 0),
            ]
    {
        return TestResult::Fail("the default media start does not power VCN and JPEG up");
    }
    if down != Ok(true)
        || down_commands != [(RUNNING_LOW, 0), (RUNNING_HIGH, 0), (POWER_DOWN_VCN, 0)]
    {
        return TestResult::Fail("the default idle gate does not power VCN down");
    }
    if off.vcn_smu_pg || off_policy.allowed() & MM_DPM_PG != 0 || off_up != Ok(false) {
        return TestResult::Fail("amdgpu.rdna2_vcn_smu_pg=0 does not turn PMFW media power off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22/media-power",
    rdna2_vcn_media_power_is_linuxs_by_default
);

/// The mailbox wait's sleeps (`amdgpu_smu::MailboxPoll`, shared with SMU14).
/// Linux re-reads the response every microsecond (`__smu_msg_v1_poll_stat`);
/// the async wait holds the platform owner, so a fixed 1 ms sleep held it a
/// millisecond per message however fast PMFW answered. It now starts at
/// 10 us and doubles to 1 ms: a prompt reply is seen within about one step,
/// and a hung PMFW still costs about one wakeup per millisecond.
fn smu_mailbox_poll_sees_prompt_replies_without_a_millisecond_step() -> TestResult {
    use crate::amdgpu_smu::{MailboxPoll, MAILBOX_POLL_MAX_US, MAILBOX_POLL_MIN_US};
    let mut poll = MailboxPoll::new();
    let steps: Vec<u64> = (0..10).map(|_| poll.next_us()).collect();
    if steps != [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000] {
        return TestResult::Fail("10 us doubling to a 1 ms cap");
    }
    // When the wait first reads a reply that arrived `reply_us` after the
    // message (the read right after the write misses it).
    let seen = |reply_us: u64| {
        let mut poll = MailboxPoll::new();
        let mut at = 0;
        while at < reply_us {
            at += poll.next_us();
        }
        at
    };
    if seen(1) != MAILBOX_POLL_MIN_US || seen(50) != 70 || seen(300) != 310 {
        return TestResult::Fail("a prompt reply is seen within a step");
    }
    for reply_us in 1..=4_000 {
        if seen(reply_us)
            >= (2 * reply_us + MAILBOX_POLL_MIN_US).max(reply_us + MAILBOX_POLL_MAX_US)
        {
            return TestResult::Fail("a reply waits at most one step past it");
        }
    }
    // SMU11's 2 s bound with a PMFW that never answers.
    let mut poll = MailboxPoll::new();
    let (mut at, mut wakeups) = (0, 0);
    while at < MESSAGE_TIMEOUT_MS * 1000 {
        at += poll.next_us();
        wakeups += 1;
    }
    if wakeups > MESSAGE_TIMEOUT_MS + 8 {
        return TestResult::Fail("a hung PMFW wakes the wait about once per ms");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/smu-navi22",
    smu_mailbox_poll_sees_prompt_replies_without_a_millisecond_step
);
