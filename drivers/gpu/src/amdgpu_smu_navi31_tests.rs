// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMU13 PMFW fixtures, built from the Linux headers, not from the
//! production constants: message ids (smu_v13_0_0_ppsmc.h), mailbox
//! registers (mp_13_0_0_offset.h), feature bits
//! (smu13_driver_if_v13_0_0.h), combo offsets
//! (smu_v13_0_0_pptable.h) and metrics offsets
//! (smu13_driver_if_v13_0_0.h `SmuMetrics_t`) are all literal here,
//! so a wrong production constant cannot agree with the fake.

use super::*;
use core::future::Future;
use narf_kernel_test::{kernel_test_in, TestResult};

fn run<T>(f: impl Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}

/// The fake PMFW: an MP1 register file, a transfer buffer, and the
/// combo/metrics tables it hands over.
struct Pmfw {
    regs: Vec<u32>,
    buffer: Vec<u8>,
    board: Vec<u8>,
    metrics: Vec<u8>,
    commands: Vec<(u32, u32)>,
    /// Message id that never acknowledges.
    stall: Option<u32>,
    /// Message id PMFW rejects with PPSMC_Result_CmdRejectedBusy.
    reject: Option<u32>,
    /// (message, argument) PMFW rejects.
    reject_arg: Option<(u32, u32)>,
    /// CPU buffer writes the HDP flush has not drained yet.
    dirty: bool,
    /// A CPU buffer access without the required flush first.
    flush_violation: bool,
    /// Driver DRAM address PMFW was told.
    driver_address: u64,
    allowed: u64,
    /// Forced running mask, for SCPM/protection cases.
    enabled_override: Option<u64>,
    /// Allowed-mask messages are not permitted under SCPM.
    scpm: bool,
    scpm_violation: bool,
    ppt_limit_w: u32,
    interface: u32,
    /// DPM tables by PPCLK index: level MHz, fine-grained flag.
    dpm: Vec<(Vec<u32>, bool)>,
    now_ns: u64,
}
impl Pmfw {
    fn new() -> Self {
        Self {
            // Through RESPONSE (C2PMSG_90, dword 0x29a).
            regs: alloc::vec![0; 0x29b],
            buffer: alloc::vec![0; 0x4000],
            board: board_table(),
            metrics: metrics_table(),
            commands: Vec::new(),
            stall: None,
            reject: None,
            reject_arg: None,
            dirty: false,
            flush_violation: false,
            driver_address: 0,
            allowed: 0,
            enabled_override: None,
            scpm: false,
            scpm_violation: false,
            ppt_limit_w: 304,
            interface: 0x3d,
            dpm: alloc::vec![
                // PPCLK_GFXCLK 0: discrete levels.
                (alloc::vec![500, 1500, 2500], false),
                // PPCLK_SOCCLK 1: fine-grained.
                (alloc::vec![600, 1300], true),
                // PPCLK_UCLK 2.
                (alloc::vec![1000, 1250], false),
                // PPCLK_FCLK 3.
                (alloc::vec![1800, 2400], false),
                // PPCLK_DCLK_0 4, VCLK_0 5, DCLK_1 6, VCLK_1 7, DISPCLK 8,
                // DPPCLK 9, DPREFCLK 10.
                (alloc::vec![500, 1000], false),
                (alloc::vec![600, 1100], false),
                (alloc::vec![500, 1000], false),
                (alloc::vec![600, 1100], false),
                (alloc::vec![100, 1950], false),
                (alloc::vec![100, 1950], false),
                (alloc::vec![800], false),
                // PPCLK_DCFCLK 11.
                (alloc::vec![400, 800, 1200], false),
            ],
            now_ns: 1_000_000_000,
        }
    }
    fn set_reg(&mut self, reg: u32, value: u32) {
        self.regs[reg as usize] = value;
    }
}
/// The fake board's FeaturesToRun (smu13_driver_if_v13_0_0.h bits).
const BOARD_FEATURES: u64 = (1 << 0) // FW_DATA_READ
    | (1 << 1)                       // DPM_GFXCLK
    | (1 << 3)                       // DPM_UCLK
    | (1 << 4)                       // DPM_FCLK
    | (1 << 5)                       // DPM_SOCCLK
    | (1 << 7)                       // DPM_LINK
    | (1 << 8)                       // DPM_DCN
    | (1 << 11)                      // DS_GFXCLK
    | (1 << 13)                      // DS_FCLK
    | (1 << 15)                      // DS_DCFCLK
    | (1 << 16)                      // DS_UCLK
    | (1 << 17)                      // GFX_ULV
    | (1 << 18)                      // FW_DSTATE
    | (1 << 19)                      // GFXOFF
    | (1 << 20)                      // BACO
    | (1 << 21)                      // MM_DPM
    | (1 << 24)                      // THROTTLERS
    | (1 << 26)                      // GTHR
    | (1 << 27)                      // ACDC
    | (1 << 28)                      // VR0HOT
    | (1 << 29)                      // FW_CTF
    | (1 << 30)                      // FAN_CONTROL
    | (1u64 << 41)                   // DF_CSTATE
    | (1u64 << 47)                   // MEM_TEMP_READ
    | (1u64 << 48); // ATHUB_MMHUB_PG
/// Combo PPTable at the packed Linux offsets
/// (smu_v13_0_0_pptable.h + smu13_driver_if_v13_0_0.h).
fn board_table() -> Vec<u8> {
    let mut b = alloc::vec![0u8; 0x4000];
    b[0] = 15; // header.format_revision
    b[4] = 2; // table_revision
    b[6..8].copy_from_slice(&832u16.to_le_bytes()); // table_size
    b[16..18].copy_from_slice(&0x80u16.to_le_bytes()); // format_id
                                                       // platform_caps: HARDWAREDC (1 << 2) | BACO (1 << 3).
    b[18..22].copy_from_slice(&((1u32 << 2) | (1 << 3)).to_le_bytes());
    b[22] = 1; // thermal_controller_type
               // software_shutdown_temp at 29.
    b[29..31].copy_from_slice(&110u16.to_le_bytes());
    // Overdrive min POWERPERCENTAGE (entry 4): overdrive table at
    // 211, rev + reserved + 2*4 capability, then max[64] u32, then
    // min[64] u32; entry 4 is 211 + 44 + 256 + 16 = 527. -10 percent below the limit (unsigned on 13.0.0).
    b[527..531].copy_from_slice(&10u32.to_le_bytes());
    // SkuTable.Version at 832, FeaturesToRun[2] at 836/840: every
    // feature the board supports, including the ones boot withholds
    // (DPM_LINK 7, DS_FCLK 13, DS_DCFCLK 15, DS_UCLK 16, GFXOFF 19,
    // MM_DPM 21, DF_CSTATE 41).
    b[832..836].copy_from_slice(&1u32.to_le_bytes());
    b[836..840].copy_from_slice(&(BOARD_FEATURES as u32).to_le_bytes());
    b[840..844].copy_from_slice(&((BOARD_FEATURES >> 32) as u32).to_le_bytes());
    // SocketPowerLimitAc[PPT0] at 848: 304 W.
    b[848..850].copy_from_slice(&304u16.to_le_bytes());
    // TempLimit[NUM_TEMP] at 882: edge/hotspot/mem 100/110/108.
    b[882..884].copy_from_slice(&100u16.to_le_bytes());
    b[884..886].copy_from_slice(&110u16.to_le_bytes());
    b[890..892].copy_from_slice(&108u16.to_le_bytes());
    // FanMaximumRpm at 2162.
    b[2162..2164].copy_from_slice(&3300u16.to_le_bytes());
    // MsgLimits[PPT0].PptLimit at 3640: 340 W ceiling.
    b[3640..3642].copy_from_slice(&340u16.to_le_bytes());
    // OD feature mask at 3848: POWER_LIMIT bit 2.
    b[3848..3852].copy_from_slice(&(1u32 << 2).to_le_bytes());
    b
}
/// SmuMetricsExternal_t (392 bytes transferred; SmuMetrics_t first),
/// literal offsets from smu13_driver_if_v13_0_0.h.
fn metrics_table() -> Vec<u8> {
    let mut b = alloc::vec![0u8; 392];
    // CurrClock[PPCLK_COUNT] u32 at 0: SOCCLK 1, UCLK 2, FCLK 3,
    // DCFCLK 11.
    b[4..8].copy_from_slice(&1300u32.to_le_bytes());
    b[8..12].copy_from_slice(&1250u32.to_le_bytes());
    b[12..16].copy_from_slice(&2400u32.to_le_bytes());
    b[44..48].copy_from_slice(&1800u32.to_le_bytes());
    // GfxclkFrequencyPreDs at 54 / PostDs at 56, GfxActivity at 104.
    b[54..56].copy_from_slice(&2500u16.to_le_bytes());
    b[56..58].copy_from_slice(&2500u16.to_le_bytes());
    b[104..106].copy_from_slice(&87u16.to_le_bytes());
    // AvgSocketPower u16 watts at 116.
    b[116..118].copy_from_slice(&304u16.to_le_bytes());
    // AvgTemperature[TEMP_EDGE] u16 whole degrees at 120.
    b[120..122].copy_from_slice(&70u16.to_le_bytes());
    // FanPwm percent byte at 150, FanRpm u16 at 152.
    b[150] = 40;
    b[152..154].copy_from_slice(&1200u16.to_le_bytes());
    // VddcrVdd at 84, 1.1 V in mV.
    b[84..86].copy_from_slice(&1100u16.to_le_bytes());
    b
}
impl Io for Pmfw {
    fn now_ns(&self) -> u64 {
        self.now_ns
    }
    fn wait_poll_limit(&self) -> Option<u32> {
        Some(16)
    }
    fn check_scpm(&mut self) -> Result<bool, Error> {
        Ok(self.scpm)
    }
    fn write_buffer(&mut self, offset: usize, bytes: &[u8]) {
        self.buffer[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.dirty = true;
    }
    fn read_buffer(&mut self, offset: usize, bytes: &mut [u8]) {
        if self.dirty {
            self.flush_violation = true;
        }
        bytes.copy_from_slice(&self.buffer[offset..offset + bytes.len()]);
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.dirty = false;
        Ok(())
    }
    fn write(&mut self, register: u32, value: u32) {
        // Mailbox registers, mp_13_0_0_offset.h: message C2PMSG_66
        // (0x282), argument C2PMSG_82 (0x292), response C2PMSG_90
        // (0x29a).
        if register != 0x282 {
            self.set_reg(register, value);
            return;
        }
        let message = value;
        let parameter = self.regs[0x292];
        self.commands.push((message, parameter));
        if self.stall == Some(message) {
            // The response stays 0 until the test acknowledges it.
            return;
        }
        if self.reject == Some(message) || self.reject_arg == Some((message, parameter)) {
            self.set_reg(0x29a, 0xff); // PPSMC_Result_CmdRejectedFailed
            return;
        }
        // PPSMC message ids, smu_v13_0_0_ppsmc.h.
        let answer = match message {
            0x03 => self.interface, // GetDriverIfVersion
            0x02 => 0x0048_0001,    // GetSmuVersion
            0x04 => {
                if self.scpm {
                    self.scpm_violation = true;
                }
                self.allowed = (self.allowed & !0xffff_ffff) | u64::from(parameter);
                0
            }
            0x05 => {
                if self.scpm {
                    self.scpm_violation = true;
                }
                self.allowed = (self.allowed & 0xffff_ffff) | (u64::from(parameter) << 32);
                0
            }
            0x06 => 0, // EnableAllSmuFeatures
            0x0c => self.running() as u32,
            0x0d => (self.running() >> 32) as u32,
            0x0e => {
                self.driver_address =
                    (self.driver_address & 0xffff_ffff) | (u64::from(parameter) << 32);
                0
            }
            0x0f => {
                self.driver_address = (self.driver_address & !0xffff_ffff) | u64::from(parameter);
                0
            }
            0x12 => {
                // TransferTableSmu2Dram: TABLE_COMBO_PPTABLE 1,
                // TABLE_SMU_METRICS 5.
                if self.dirty {
                    self.flush_violation = true;
                }
                let table = match parameter {
                    1 => self.board.clone(),
                    5 => self.metrics.clone(),
                    _ => Vec::new(),
                };
                self.buffer[..table.len()].copy_from_slice(&table);
                0
            }
            0x19 | 0x1a | 0x24 | 0x34 | 0x36 => 0, // soft min/max, workload, ACDC, RunDcBtc
            0x1d | 0x1e => {
                // GetMin/MaxDpmFreq: PPCLK in the high half.
                let clock = (parameter >> 16) as usize;
                let levels = &self.dpm[clock].0;
                if message == 0x1d {
                    levels[0]
                } else {
                    *levels.last().unwrap()
                }
            }
            0x1f => {
                // GetDpmFreqByIndex: index 0xff is the count, bit 31
                // fine-grained.
                let clock = (parameter >> 16) as usize;
                let index = (parameter & 0xffff) as usize;
                let (levels, fine) = &self.dpm[clock];
                if index == 0xff {
                    levels.len() as u32 | if *fine { 0x8000_0000 } else { 0 }
                } else {
                    levels[index]
                }
            }
            0x32 => {
                self.ppt_limit_w = parameter;
                0
            }
            0x33 => self.ppt_limit_w,
            _ => {
                self.set_reg(0x29a, 0xfc); // PPSMC_Result_CmdRejectedBusy
                return;
            }
        };
        self.set_reg(0x292, answer);
        self.set_reg(0x29a, 1); // PPSMC_Result_OK
    }
    fn read(&mut self, register: u32) -> u32 {
        self.regs[register as usize]
    }
}
impl Pmfw {
    fn running(&self) -> u64 {
        self.enabled_override.unwrap_or(self.allowed)
    }
}
fn engine(variant: Variant) -> Engine<Pmfw> {
    let map = MmioRegion {
        phys: narf_memory::PhysAddr::new(0x1000),
        virt: 0x1000,
        len: 0x4000,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: model aperture, no hardware behind it.
    let pool = unsafe { Pool::from_owned_range(map, 0x1_0000_0000) }.unwrap();
    let memory = pool.reserve(0x4000).unwrap();
    Engine {
        variant,
        io: Pmfw::new(),
        authority: Cap::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        memory,
        state: State::Prepared,
        runtime_error: None,
        versions: None,
        board: alloc::vec![0; 0x4000],
        features: 0,
        platform_caps: 0,
        thermal_controller: 0,
        limits: None,
        power: None,
        pg_flags: variant.soc21_pg_flags(),
        dpm: Vec::new(),
        protection: 0,
        level: ForcedLevel::Auto,
        metrics: None,
    }
}
/// verify + read_board + configure_power, the ColdBoot SMU stage.
async fn boot(e: &mut Engine<Pmfw>) -> Result<PowerStatus, Error> {
    e.verify().await?;
    e.read_board().await?;
    e.configure_power().await
}
macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return TestResult::Fail($msg);
        }
    };
}

fn navi31_smu_boot_sequence() -> TestResult {
    run(navi31_smu_boot_sequence_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_boot_sequence);
async fn navi31_smu_boot_sequence_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    let power = match boot(&mut e).await {
        Ok(power) => power,
        Err(_) => return TestResult::Fail("boot failed"),
    };
    // The exact Linux-order command stream: interface, version,
    // driver DRAM address, combo transfer, RunDcBtc, allowed mask
    // high then low, EnableAll, running low/high, the DPM tables of
    // smu_v13_0_0_set_default_dpm_table (soc, gfx, uclk, fclk, dcef: MM_DPM
    // does not run), AUTO soft ranges for GFX/SOC/UCLK (soft-max 0xffff,
    // min 0).
    // Linux's every bit, less the withheld ones, on the board's
    // FeaturesToRun.
    let allowed: u64 = (1 << 0)
        | (1 << 1)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 8)
        | (1 << 11)
        | (1 << 17)
        | (1 << 18)
        | (1 << 20)
        | (1 << 24)
        | (1 << 26)
        | (1 << 27)
        | (1 << 28)
        | (1 << 29)
        | (1 << 30)
        | (1u64 << 47)
        | (1u64 << 48);
    let mut expected: Vec<(u32, u32)> = alloc::vec![
        (0x03, 0),
        (0x02, 0),
        (0x0e, 1),
        (0x0f, 0),
        (0x12, 1),
        (0x36, 0),
        (0x05, (allowed >> 32) as u32),
        (0x04, allowed as u32),
        (0x06, 0),
        (0x0c, 0),
        (0x0d, 0),
    ];
    // GetDpmFreqByIndex: the count (index 0xff), then every level.
    for (clock, count) in [(1, 2), (0, 3), (2, 2), (3, 2), (11, 3)] {
        expected.push((0x1f, clock << 16 | 0xff));
        expected.extend((0..count).map(|index| (0x1f, clock << 16 | index)));
    }
    expected.extend_from_slice(&[
        (0x1a, 0xffff),
        (0x19, 0),
        (0x1a, 1 << 16 | 0xffff),
        (0x19, 1 << 16),
        (0x1a, 2 << 16 | 0xffff),
        (0x19, 2 << 16),
    ]);
    check!(e.io.commands == expected, "boot command stream");
    check!(
        power.allowed == allowed,
        "Linux allowed mask less the withheld bits"
    );
    check!(power.enabled == allowed, "enabled mask");
    check!(
        power.gfx_min_mhz == 500 && power.gfx_max_mhz == 2500,
        "gfx limits"
    );
    check!(power.uclk_mhz == Some((1000, 1250)), "uclk limits");
    check!(!power.scpm, "no scpm");
    let limits = e.limits.unwrap();
    check!(limits.ppt_default_w == 304, "ppt default");
    check!(limits.ppt_max_w == 340, "ppt max");
    // min = 304 * (100 - 10) / 100 = 273.
    check!(limits.ppt_min_w == 273, "ppt min from OD percent");
    check!(limits.edge_crit_milli == 100_000, "temp crit");
    check!(limits.fan_max_rpm == Some(3300), "fan max");
    check!(e.platform_caps == (1 << 2) | (1 << 3), "platform caps");
    check!(e.state == State::PowerReady, "power ready");
    check!(!e.io.flush_violation, "flush discipline");
    check!(e.io.driver_address == 0x1_0000_0000, "driver DRAM address");
    // PPT read is the AC PPT0 query (argument 0).
    e.io.commands.clear();
    check!(e.read_ppt_limit().await == Ok(304), "ppt read");
    check!(e.io.commands == [(0x33, 0)], "ppt read command");
    // smu_v13_0_0_set_default_dpm_table: a GameClockAc below PMFW's maximum
    // caps the table's top level, which `high` pins.
    let mut e = engine(Variant::Navi31);
    e.io.board[3614..3616].copy_from_slice(&2400u16.to_le_bytes());
    let power = match boot(&mut e).await {
        Ok(power) => power,
        Err(_) => return TestResult::Fail("boot with GameClockAc failed"),
    };
    check!(power.gfx_max_mhz == 2400, "gfx max capped at GameClockAc");
    // The table itself is capped, so pp_dpm_sclk and pins see it too; other
    // clocks keep PMFW's levels.
    check!(
        e.dpm_levels(0).map(|t| t.levels) == Ok(alloc::vec![500, 1500, 2400]),
        "gfx table top capped at GameClockAc"
    );
    check!(
        e.dpm_levels(3).map(|t| t.levels) == Ok(alloc::vec![1800, 2400]),
        "fclk table uncapped"
    );
    // A GameClockAc at or above PMFW's top level, or unset, changes nothing.
    for game in [0u16, 2500, 3000] {
        let mut e = engine(Variant::Navi31);
        e.io.board[3614..3616].copy_from_slice(&game.to_le_bytes());
        check!(boot(&mut e).await.is_ok(), "boot with GameClockAc");
        check!(
            e.dpm_levels(0).map(|t| t.levels) == Ok(alloc::vec![500, 1500, 2500]),
            "gfx table without a lower GameClockAc"
        );
    }
    TestResult::Pass
}

fn navi32_smu_same_profile() -> TestResult {
    run(navi32_smu_same_profile_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi32_smu_same_profile);
async fn navi32_smu_same_profile_async() -> TestResult {
    // Linux routes MP1 13.0.10 to smu_v13_0_0_set_ppt_funcs: the
    // same wire profile boots the Navi32 variant.
    let mut e = engine(Variant::Navi32);
    check!(boot(&mut e).await.is_ok(), "navi32 boot");
    check!(e.state == State::PowerReady, "navi32 ready");
    TestResult::Pass
}

fn navi33_smu_13_0_7_profile() -> TestResult {
    run(navi33_smu_13_0_7_profile_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi33_smu_13_0_7_profile);
async fn navi33_smu_13_0_7_profile_async() -> TestResult {
    // Navi33 PMFW reports driver-IF 0x35; the same engine boots it,
    // and 0x3d (Navi31/32) is refused on this variant and vice versa.
    let mut e = engine(Variant::Navi33);
    e.io.interface = 0x35;
    check!(boot(&mut e).await.is_ok(), "navi33 boot");
    check!(e.state == State::PowerReady, "navi33 ready");
    check!(e.read_metrics().await.is_ok(), "navi33 metrics");
    let mut e = engine(Variant::Navi33);
    check!(
        e.verify().await == Err(Error::InterfaceMismatch(0x3d)),
        "navi33 refuses 13.0.0 driver-if"
    );
    let mut e = engine(Variant::Navi31);
    e.io.interface = 0x35;
    check!(
        e.verify().await == Err(Error::InterfaceMismatch(0x35)),
        "navi31 refuses 13.0.7 driver-if"
    );
    check!(Variant::Navi33.mp_version() == (13, 0, 7), "navi33 mp");
    check!(Variant::Navi33.driver_interface() == 0x35, "navi33 if");
    TestResult::Pass
}

fn navi31_smu_board_validation() -> TestResult {
    run(navi31_smu_board_validation_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_board_validation);
async fn navi31_smu_board_validation_async() -> TestResult {
    // Wrong driver-IF fails closed before any table decode.
    let mut e = engine(Variant::Navi31);
    e.io.reject_arg = None;
    e.io.board[0] = 14; // format revision
    check!(e.verify().await.is_ok(), "verify");
    check!(
        e.read_board().await == Err(Error::Unsupported),
        "bad format revision"
    );
    check!(e.state == State::Failed, "failed state");
    // Missing THROTTLERS in FeaturesToRun.
    let mut e = engine(Variant::Navi31);
    e.io.board[836..840].copy_from_slice(&((1u32 << 1) | (1 << 0)).to_le_bytes());
    check!(e.verify().await.is_ok(), "verify");
    check!(
        matches!(e.read_board().await, Err(Error::Features { .. })),
        "missing required feature"
    );
    // No temperature limits: Limits refuses the board.
    let mut e = engine(Variant::Navi31);
    e.io.board[882..892].copy_from_slice(&[0; 10]);
    check!(e.verify().await.is_ok(), "verify");
    check!(
        e.read_board().await == Err(Error::Invalid),
        "missing temp limits"
    );
    TestResult::Pass
}

fn navi31_smu_interface_mismatch() -> TestResult {
    run(navi31_smu_interface_mismatch_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_interface_mismatch);
async fn navi31_smu_interface_mismatch_async() -> TestResult {
    // A foreign driver-IF means a table layout this owner must not
    // decode: fail closed at verify.
    let mut e = engine(Variant::Navi31);
    e.io.interface = 0x3e;
    check!(
        e.verify().await == Err(Error::InterfaceMismatch(0x3e)),
        "interface mismatch"
    );
    check!(e.state == State::Failed, "failed state");
    TestResult::Pass
}

fn navi31_smu_metrics_cache_and_decode() -> TestResult {
    run(navi31_smu_metrics_cache_and_decode_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_metrics_cache_and_decode
);
async fn navi31_smu_metrics_cache_and_decode_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    e.io.commands.clear();
    let m = match e.read_metrics().await {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("metrics read"),
    };
    check!(m.gfx_mhz == 2500, "gfx clock");
    check!(m.gfx_activity == 87, "activity");
    check!(m.socket_power_w == 304, "socket power");
    check!(m.edge_milli == 70_000, "edge temp");
    check!(m.fan_rpm == 1200, "fan rpm");
    check!(m.vddgfx_mv == 1100, "vdd");
    // One transfer: address high/low + TABLE_SMU_METRICS (5).
    check!(
        e.io.commands == [(0x0e, 1), (0x0f, 0), (0x12, 5)],
        "metrics transfer"
    );
    // Within the 1 ms cache window: no message at all.
    e.io.commands.clear();
    check!(e.read_metrics().await.is_ok(), "cached metrics");
    check!(e.io.commands.is_empty(), "cache sends nothing");
    // Past the window: a fresh transfer.
    e.io.now_ns += 2_000_000;
    check!(e.read_metrics().await.is_ok(), "refreshed metrics");
    check!(e.io.commands.len() == 3, "refresh transfers");
    check!(!e.io.flush_violation, "flush discipline");
    TestResult::Pass
}

fn navi31_smu_ppt_set_and_rejection() -> TestResult {
    run(navi31_smu_ppt_set_and_rejection_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_ppt_set_and_rejection);
async fn navi31_smu_ppt_set_and_rejection_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    e.io.commands.clear();
    check!(e.set_ppt_limit(320).await.is_ok(), "ppt set");
    check!(e.io.commands == [(0x32, 320)], "ppt set command");
    check!(e.read_ppt_limit().await == Ok(320), "ppt readback");
    // Invalid watts are refused before the runtime state: no
    // message, owner still ready.
    e.io.commands.clear();
    check!(
        e.set_ppt_limit(0).await == Err(Error::Invalid),
        "zero watts"
    );
    check!(
        e.set_ppt_limit(0x1_0000).await == Err(Error::Invalid),
        "oversize watts"
    );
    check!(e.io.commands.is_empty(), "no message for invalid watts");
    check!(e.state == State::PowerReady, "still ready");
    // A clean PMFW rejection leaves the owner reusable.
    e.io.reject = Some(0x32);
    check!(
        e.set_ppt_limit(300).await == Err(Error::Rejected(0xff)),
        "rejected set"
    );
    check!(e.state == State::PowerReady, "reusable after rejection");
    e.io.reject = None;
    check!(e.set_ppt_limit(300).await.is_ok(), "set after rejection");
    TestResult::Pass
}

fn navi31_smu_dpm_levels_and_soft_range() -> TestResult {
    run(navi31_smu_dpm_levels_and_soft_range_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_dpm_levels_and_soft_range
);
async fn navi31_smu_dpm_levels_and_soft_range_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(e.dpm_levels(0) == Err(Error::Busy), "tables before boot");
    check!(boot(&mut e).await.is_ok(), "boot");
    e.io.commands.clear();
    // Reads are the boot-built tables: no PMFW message.
    let Ok(gfx) = e.dpm_levels(0) else {
        return TestResult::Fail("dpm levels");
    };
    check!(
        gfx.levels == [500, 1500, 2500] && !gfx.fine_grained,
        "gfx levels"
    );
    let Ok(soc) = e.dpm_levels(1) else {
        return TestResult::Fail("soc levels");
    };
    check!(
        soc.levels == [600, 1300] && soc.fine_grained,
        "fine-grained socclk"
    );
    check!(
        e.dpm_levels(11).map(|t| t.levels) == Ok(alloc::vec![400, 800, 1200]),
        "dcefclk table under DPM_DCN"
    );
    // MM_DPM does not run: Linux shows the VBIOS boot clock, NARF no table.
    check!(
        e.dpm_levels(5) == Err(Error::Unsupported),
        "vclk without MM_DPM"
    );
    check!(e.io.commands.is_empty(), "table reads send no message");
    // Pin GFXCLK to 1500: SoftMax rounds to 1501
    // (SMU_V13_SOFT_FREQ_ROUND), then SoftMin 1500.
    e.io.commands.clear();
    check!(e.set_soft_range(0, 1500, 1500).await.is_ok(), "pin");
    check!(
        e.io.commands == [(0x1a, 1501), (0x19, 1500)],
        "pin commands"
    );
    // Invalid ranges are refused before the runtime state.
    e.io.commands.clear();
    check!(
        e.set_soft_range(0, 2000, 1000).await == Err(Error::Invalid),
        "inverted range"
    );
    check!(
        e.set_soft_range(0, 0, 1000).await == Err(Error::Invalid),
        "zero min"
    );
    check!(e.io.commands.is_empty(), "no message for invalid range");
    check!(e.state == State::PowerReady, "still ready");
    TestResult::Pass
}

/// `(SoftMax, SoftMin)` for one PPCLK domain, as the fake records them.
fn soft(clock: u32, max: u32, min: u32) -> [(u32, u32); 2] {
    [(0x1a, clock << 16 | max), (0x19, clock << 16 | min)]
}
/// `smu_v13_0_set_performance_level`: after one running-mask read, every
/// clock whose DPM runs moves, in Linux's order GFXCLK, UCLK, SOCCLK,
/// (VCLK, DCLK under MM_DPM), FCLK, SoftMax (+1) then SoftMin, from the
/// boot-built tables: `low` the first level, `high` the top one, `auto`
/// PMFW's automatic bounds. The fixture withholds MM_DPM, so no media
/// clock moves.
fn navi31_smu_levels_move_every_running_clock() -> TestResult {
    run(navi31_smu_levels_move_every_running_clock_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_levels_move_every_running_clock
);
async fn navi31_smu_levels_move_every_running_clock_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    let running = [(0x0c, 0), (0x0d, 0)];
    let expect = |pairs: [[(u32, u32); 2]; 4]| {
        let mut all = running.to_vec();
        all.extend(pairs.iter().flatten());
        all
    };
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::Low).await.is_ok(),
        "low"
    );
    check!(
        e.io.commands
            == expect([
                soft(0, 501, 500),
                soft(2, 1001, 1000),
                soft(1, 601, 600),
                soft(3, 1801, 1800),
            ]),
        "low pins every running clock at its first level"
    );
    check!(e.level == ForcedLevel::Low, "low recorded");
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::High).await.is_ok(),
        "high"
    );
    check!(
        e.io.commands
            == expect([
                soft(0, 2501, 2500),
                soft(2, 1251, 1250),
                soft(1, 1301, 1300),
                soft(3, 2401, 2400),
            ]),
        "high pins every running clock at its top level"
    );
    // An unchanged level sends nothing (amdgpu_dpm_force_performance_level).
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::High).await.is_ok(),
        "high again"
    );
    check!(e.io.commands.is_empty(), "unchanged level is a no-op");
    check!(
        e.set_performance_level(ForcedLevel::Auto).await.is_ok(),
        "auto"
    );
    check!(
        e.io.commands
            == expect([
                soft(0, 0xffff, 0),
                soft(2, 0xffff, 0),
                soft(1, 0xffff, 0),
                soft(3, 0xffff, 0),
            ]),
        "auto restores every running clock's whole range"
    );
    // A profiling level is not implemented here: refused, nothing sent.
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::ProfilePeak).await == Err(Error::Unsupported),
        "profile level refused"
    );
    check!(e.io.commands.is_empty(), "no message for a refused level");
    TestResult::Pass
}

/// A clock whose DPM does not run is skipped (`smu_cmn_clk_dpm_is_enabled`
/// in `smu_v13_0_set_soft_freq_limited_range`); MM_DPM running puts VCLK
/// and DCLK back under `auto` even without a boot table; a rejected
/// message stops the walk with the level unchanged and the owner reusable.
fn navi31_smu_levels_skip_stopped_clocks() -> TestResult {
    run(navi31_smu_levels_skip_stopped_clocks_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_levels_skip_stopped_clocks
);
async fn navi31_smu_levels_skip_stopped_clocks_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    let booted = e.io.running();
    // UCLK and FCLK DPM stopped: only GFXCLK and SOCCLK move.
    e.io.enabled_override = Some(booted & !((1 << 3) | (1 << 4)));
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::High).await.is_ok(),
        "high"
    );
    let mut want = alloc::vec![(0x0c, 0), (0x0d, 0)];
    want.extend(soft(0, 2501, 2500));
    want.extend(soft(1, 1301, 1300));
    check!(e.io.commands == want, "stopped clocks skipped");
    // MM_DPM running: `auto` gives VCLK and DCLK their automatic range
    // too, after SOCCLK and before FCLK.
    e.io.enabled_override = Some(booted | (1 << 21));
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::Auto).await.is_ok(),
        "auto"
    );
    let mut want = alloc::vec![(0x0c, 0), (0x0d, 0)];
    for clock in [0, 2, 1, 5, 4, 3] {
        want.extend(soft(clock, 0xffff, 0));
    }
    check!(
        e.io.commands == want,
        "auto covers media clocks under MM_DPM"
    );
    // Under `low` they have no boot table (MM_DPM was withheld at boot),
    // so they keep their automatic range.
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::Low).await.is_ok(),
        "low"
    );
    check!(
        !e.io
            .commands
            .iter()
            .any(|&(_, arg)| matches!(arg >> 16, 4 | 5)),
        "no media pin without a table"
    );
    // A rejection mid-walk: the level stays, the owner stays usable.
    e.io.enabled_override = None;
    e.io.reject_arg = Some((0x1a, 2 << 16 | 1251));
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::High).await == Err(Error::Rejected(0xff)),
        "rejected"
    );
    check!(e.level == ForcedLevel::Low, "level unchanged");
    check!(e.state == State::PowerReady, "reusable");
    check!(
        e.io.commands.last() == Some(&(0x1a, 2 << 16 | 1251)),
        "walk stopped at the refusal"
    );
    TestResult::Pass
}

fn navi31_smu_workload_mask() -> TestResult {
    run(navi31_smu_workload_mask_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_workload_mask);
async fn navi31_smu_workload_mask_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    e.io.commands.clear();
    // FULLSCREEN_3D is workload bit 1 (smu13_driver_if_v13_0_0.h).
    check!(e.set_workload_mask(1 << 1).await.is_ok(), "fullscreen send");
    check!(e.io.commands == [(0x24, 2)], "workload command");
    check!(e.set_workload_mask(0).await.is_ok(), "clear send");
    // A clean rejection leaves the owner reusable.
    e.io.reject = Some(0x24);
    check!(
        e.set_workload_mask(2).await == Err(Error::Rejected(0xff)),
        "rejected workload"
    );
    check!(e.state == State::PowerReady, "reusable");
    TestResult::Pass
}

/// `manual` (`smu_v13_0_set_performance_level` returns at once for it)
/// sends nothing and keeps every clock's bounds; under it the GFX workload
/// hint is ignored (`smu_switch_power_profile` skips MANUAL); leaving it
/// moves every running clock again and the hint flows again.
fn navi31_smu_manual_sends_nothing_and_freezes_workload() -> TestResult {
    run(navi31_smu_manual_sends_nothing_and_freezes_workload_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_manual_sends_nothing_and_freezes_workload
);
async fn navi31_smu_manual_sends_nothing_and_freezes_workload_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    check!(
        e.set_performance_level(ForcedLevel::High).await.is_ok(),
        "high"
    );
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::Manual).await.is_ok(),
        "manual"
    );
    check!(e.io.commands.is_empty(), "manual sends nothing");
    check!(
        e.level == ForcedLevel::Manual && e.state == State::PowerReady,
        "manual recorded"
    );
    check!(e.set_workload_mask(0x3).await.is_ok(), "frozen hint");
    check!(e.io.commands.is_empty(), "hint ignored under manual");
    // A pin under manual is one soft range; the level is untouched.
    check!(e.set_soft_range(2, 1000, 1000).await.is_ok(), "pin");
    check!(e.level == ForcedLevel::Manual, "pin is not a level");
    e.io.commands.clear();
    check!(
        e.set_performance_level(ForcedLevel::Auto).await.is_ok(),
        "auto"
    );
    check!(
        e.io.commands.len() == 2 + 2 * 4,
        "leaving manual moves every running clock"
    );
    e.io.commands.clear();
    check!(e.set_workload_mask(0x3).await.is_ok(), "hint");
    check!(e.io.commands == [(0x24, 0x3)], "hint flows outside manual");
    TestResult::Pass
}

fn navi31_smu_metrics_timeout_late_ack() -> TestResult {
    run(navi31_smu_metrics_timeout_late_ack_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_metrics_timeout_late_ack
);
async fn navi31_smu_metrics_timeout_late_ack_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    check!(boot(&mut e).await.is_ok(), "boot");
    // The metrics transfer never acknowledges in time.
    e.io.stall = Some(0x12);
    check!(
        e.read_metrics().await == Err(Error::TelemetryPending),
        "sensor timeout"
    );
    check!(e.state == State::AwaitingTelemetry, "awaiting late ack");
    // While the mailbox is owned, another read is refused.
    check!(
        e.read_metrics().await == Err(Error::TelemetryPending),
        "still pending"
    );
    // PMFW finally acknowledges; the next read releases the owner
    // and completes.
    e.io.stall = None;
    e.io.set_reg(0x29a, 1);
    check!(e.read_metrics().await.is_ok(), "read after late ack");
    check!(e.state == State::PowerReady, "released");
    TestResult::Pass
}

fn navi31_smu_scpm_skips_allowed_mask() -> TestResult {
    run(navi31_smu_scpm_skips_allowed_mask_async())
}
kernel_test_in!("drivers/gpu/navi31-smu", navi31_smu_scpm_skips_allowed_mask);
async fn navi31_smu_scpm_skips_allowed_mask_async() -> TestResult {
    let mut e = engine(Variant::Navi31);
    e.io.scpm = true;
    // PSP configured a wider enabled set than the restricted mask:
    // under SCPM that is not a failure, but required features must
    // still run.
    e.io.enabled_override = Some((1 << 1) | (1 << 24) | (1 << 19));
    let power = match boot(&mut e).await {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("scpm boot"),
    };
    check!(power.scpm, "scpm reported");
    check!(!e.io.scpm_violation, "no allowed-mask message");
    check!(
        !e.io.commands.iter().any(|(m, _)| *m == 0x04 || *m == 0x05),
        "allowed mask skipped"
    );
    TestResult::Pass
}

fn navi31_smu_allowed_mask_follows_linux() -> TestResult {
    run(navi31_smu_allowed_mask_follows_linux_async())
}
kernel_test_in!(
    "drivers/gpu/navi31-smu",
    navi31_smu_allowed_mask_follows_linux
);
/// `init_allowed_features` per variant, and the boot mask NARF sends: Linux's
/// mask on the board's FeaturesToRun, less exactly the withheld bits.
async fn navi31_smu_allowed_mask_follows_linux_async() -> TestResult {
    use crate::amdgpu_gc11_gating::{pg, NAVI31_PG};
    let (old, new) = (GFXOFF_MIN_PMFW - 1, GFXOFF_MIN_PMFW);
    // 13.0.0: every bit; GFXOFF from PMFW 0x004e3a00; hub PG with both flags.
    check!(
        Variant::Navi31.linux_allowed(new, NAVI31_PG) == u64::MAX,
        "13.0.0 allows every bit"
    );
    check!(
        Variant::Navi31.linux_allowed(old, NAVI31_PG) == !FEATURE_GFXOFF,
        "13.0.0 GFXOFF PMFW floor"
    );
    check!(
        Variant::Navi31.linux_allowed(new, NAVI31_PG & !pg::MMHUB) == !FEATURE_ATHUB_MMHUB_PG,
        "hub PG needs ATHUB and MMHUB"
    );
    // Navi32 (GC 11.0.3) has no hub PG flags; Navi33 has 13.0.7's list.
    check!(
        Variant::Navi32.linux_allowed(new, Variant::Navi32.soc21_pg_flags())
            == !FEATURE_ATHUB_MMHUB_PG,
        "navi32 hub PG"
    );
    check!(
        Variant::Navi33.linux_allowed(old, Variant::Navi33.soc21_pg_flags())
            == LINUX_13_0_7 | FEATURE_ATHUB_MMHUB_PG,
        "13.0.7 list"
    );
    // Boot sends the board's bits Linux allows, less the withheld ones.
    let mut e = engine(Variant::Navi31);
    let Ok(power) = boot(&mut e).await else {
        return TestResult::Fail("boot");
    };
    let linux = Variant::Navi31.linux_allowed(0x0048_0001, NAVI31_PG);
    check!(
        power.allowed == BOARD_FEATURES & linux & !WITHHELD,
        "boot mask is Linux's less the withheld bits"
    );
    check!(
        power.allowed & WITHHELD == 0 && BOARD_FEATURES & WITHHELD != 0,
        "withheld bits on the board are not sent"
    );
    // amdgpu.pg_mask without ATHUB clears ATHUB_MMHUB_PG, as Linux's
    // masked pg_flags do.
    let mut e = engine(Variant::Navi31);
    e.pg_flags = NAVI31_PG & !pg::ATHUB;
    let Ok(power) = boot(&mut e).await else {
        return TestResult::Fail("boot without ATHUB PG");
    };
    check!(
        power.allowed & FEATURE_ATHUB_MMHUB_PG == 0,
        "pg_mask hub PG"
    );
    TestResult::Pass
}
