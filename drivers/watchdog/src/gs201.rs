// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/watchdog/s3c2410_wdt.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/watchdog/s3c2410_wdt.c
//   Register map, WTCON bits, keepalive/stop/start/set_heartbeat
//   sequences and the gs101 PMU variant table.
// - arch/arm64/boot/dts/exynos/google/gs101.dtsi (GPL-2.0-or-later)
//   watchdog_cl0/cl1 node shape: reg windows, GIC_SPI 765/766
//   (INTID 797/798), samsung,syscon-phandle, samsung,cluster-index.
// Modified for NARF. Attribution updated 2026-12-30.

//! Google GS201 cluster watchdogs (`google,gs201-cl0-wdt` /
//! `google,gs201-cl1-wdt`), the Pixel 7 (panther) instances of
//! the Samsung s3c2410 watchdog family (#5681, tracker #5676).
//!
//! DT facts (device image, via the programme audit): cl0 at
//! `0x1006_0000`, cl1 at `0x1007_0000`, interrupts INTID
//! 797/798 (the gs101 dtsi spells these `GIC_SPI 765/766`, i.e.
//! SPI number + 32), `timeout-sec = <30>`, and a
//! `samsung,syscon-phandle` to the PMU syscon at `0x1806_0000`
//! plus a cluster index. Mainline Linux has no gs201 watchdog
//! compatible; the register semantics below are the s3c2410
//! family's, pinned to `s3c2410_wdt.c`, and the PMU bits are the
//! gs101 variant's, applied to gs201 **by inference only** and
//! gated behind an explicit opt-in (see [`PmuInference`]).
//!
//! ## Register map (pinned to `s3c2410_wdt.c`)
//!
//! | Register | Offset | Notes |
//! |----------|--------|-------|
//! | WTCON    | 0x00   | RSTEN bit0, INTEN bit2, DIV bits4:3, ENABLE bit5, PRESCALE bits15:8, DBGACK_MASK bit16 |
//! | WTDAT    | 0x04   | reload value loaded into WTCNT on expiry |
//! | WTCNT    | 0x08   | current count; writing it is the pet |
//! | WTCLRINT | 0x0c   | write-only; any write clears the interrupt |
//!
//! The gs101 variant carries no 32-bit-counter quirk, so the
//! counter is treated as 16-bit (`MAX_COUNT = 0xffff`) until
//! silicon says otherwise.
//!
//! ## Safety posture (the point of this driver)
//!
//! - **Probe is read-only.** [`Gs201Watchdog::snapshot`] reads
//!   WTCON/WTDAT/WTCNT and writes nothing. Unlike Linux's probe
//!   (which stops a bootloader watchdog when `tmr_atboot` is
//!   clear), a watchdog the bootloader left armed is never
//!   silently stopped here: it is reported via [`ArmedState`],
//!   registered with the class so the keepalive task pets it,
//!   and left running.
//! - **Pet refuses when disarmed** ([`Gs201Watchdog::try_pet`]):
//!   reloading WTCNT on a stopped timer would invent state the
//!   hardware does not have. The reload value is the programmed
//!   count, or WTDAT as the bootloader left it; a zero reload
//!   value is refused rather than written.
//! - **Disable is explicit opt-in only.** Production policy
//!   ([`Gs201Watchdog::new`]) refuses [`Gs201Watchdog::disable`]
//!   and makes the class `stop()` a no-write refusal, so the
//!   shutdown/suspend/unregister halts in [`crate::dev`] cannot
//!   stop a bootloader watchdog behind anyone's back. Board
//!   bring-up code that really means it opts in with
//!   [`Gs201Watchdog::with_disable_opt_in`].
//! - **Timeout programming is gated on an explicit clock rate**
//!   (#5677 owns supplying it). Without one, `set_timeout`
//!   fails with [`WatchdogError::ClockRateUnknown`] and writes
//!   nothing; no rate is guessed from the gs101 `ext_24_5m`
//!   clock name or anywhere else.
//! - **PMU bits are inference, gated.** The mask-reset /
//!   counter-enable / reset-status bits are gs101's
//!   (`drv_data_gs101_cl0/cl1`); whether gs201 kept them is
//!   unverified. They are only ever written when the caller
//!   opted in with [`Gs201Watchdog::with_pmu_inference`] *and*
//!   supplied a PMU backend. Production probe does neither, so
//!   `status().no_reboot_control` is honestly `true`: expiry
//!   may be masked in the PMU and this driver does not claim
//!   otherwise.
//!
//! ## Board wiring (IRQ + clocks)
//!
//! Probe binds the DT interrupt through
//! `narf_interrupts::of_irq::request_of_gic_spi` (no-autoen) and
//! unmasks it only when the read-only snapshot shows
//! ENABLE+INTEN — a reset-only bootloader watchdog gets no IRQ
//! delivery it did not ask for, and the class keepalive remains
//! the pet path. The `watchdog`/`watchdog_src` clocks named in
//! DT are resolved through `narf_clk`, prepared/enabled and held
//! for the device's life; only the clock DT names
//! `watchdog_src` supplies the counter rate for timeout
//! programming. A node with no `watchdog_src`, or a provider
//! that has not registered / states no rate, leaves the rate
//! unknown and `set_timeout` refusing — the bus (`watchdog`)
//! clock rate is never substituted for the counter source, and
//! no rate is guessed from a clock name. Whether gs201's
//! counter source mux actually selects `watchdog_src` as wired
//! is silicon remainder, named below.
//!
//! ## Deliberate omissions (named remainder, #5681)
//! - DBGACK masking (Linux sets it at probe): a probe write,
//!   refused by the read-only-probe rule; the bit is preserved
//!   across every WTCON write this driver does make.
//! - Windowed-watchdog mode and WTMINCNT: present in vendor
//!   gs101/gs201 trees, dropped from the mainline series, not
//!   programmed or assumed here.
//! - Silicon validation: no device interaction in this lane;
//!   counter-source mux selection, PMU bits and DBGACK remain
//!   unverified on hardware.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;
use narf_firmware_fdt::interrupt_decode::{decode_gic_interrupt, Trigger};
use narf_lib::sync::IrqSafeSpinLock;

use crate::class::{WatchdogDevice, WatchdogError, WatchdogInfo, WatchdogStatus};

/// The compatibles this driver claims, by cluster.
pub const DT_COMPATIBLE_CL0: &str = "google,gs201-cl0-wdt";
pub const DT_COMPATIBLE_CL1: &str = "google,gs201-cl1-wdt";
pub const DT_COMPATIBLES: [&str; 2] = [DT_COMPATIBLE_CL0, DT_COMPATIBLE_CL1];

/// Expected panther register windows, by cluster (DT is the
/// source of truth at probe; these pin the fixture shape).
pub const EXPECTED_REG: [u64; 2] = [0x1006_0000, 0x1007_0000];
/// Expected GIC INTIDs, by cluster (DT `GIC_SPI 765/766`).
pub const EXPECTED_INTID: [u32; 2] = [797, 798];
/// Expected PMU syscon window base.
pub const EXPECTED_PMU_REG: u64 = 0x1806_0000;
/// `timeout-sec` on panther; also the default when absent.
pub const DEFAULT_TIMEOUT_SEC: u32 = 30;

/// WTCON: control (RSTEN/INTEN/DIV/ENABLE/PRESCALE/DBGACK).
pub const WTCON: u64 = 0x00;
/// WTDAT: reload value.
pub const WTDAT: u64 = 0x04;
/// WTCNT: current count; write to pet.
pub const WTCNT: u64 = 0x08;
/// WTCLRINT: write-only interrupt clear.
pub const WTCLRINT: u64 = 0x0c;

/// `S3C2410_WTCON_RSTEN`: expiry asserts reset.
pub const WTCON_RSTEN: u32 = 1 << 0;
/// `S3C2410_WTCON_INTEN`: expiry asserts the interrupt.
pub const WTCON_INTEN: u32 = 1 << 2;
/// Clock divider field, bits 4:3 (16/32/64/128).
pub const WTCON_DIV_MASK: u32 = 0b11 << 3;
/// `S3C2410_WTCON_DIV128`: the divider Linux start programs.
pub const WTCON_DIV128: u32 = 0b11 << 3;
/// `S3C2410_WTCON_ENABLE`: counter running.
pub const WTCON_ENABLE: u32 = 1 << 5;
/// Prescaler field, bits 15:8 (divisor = field + 1).
pub const WTCON_PRESCALE_MASK: u32 = 0xff << 8;
/// `S3C2410_WTCON_DBGACK_MASK`: mask outputs in debug mode.
/// Preserved, never set by this driver (see module docs).
pub const WTCON_DBGACK_MASK: u32 = 1 << 16;

/// 16-bit counter ceiling (no 32-bit quirk on the gs101
/// variant; gs201 silicon unverified).
pub const MAX_COUNT: u32 = 0xffff;
/// Largest prescaler divisor (`PRESCALE_MAX + 1`).
pub const MAX_PRESCALE_DIVISOR: u32 = 256;

/// PMU control bits for one cluster, **inferred from the gs101
/// variant** in `s3c2410_wdt.c` (`drv_data_gs101_cl0/cl1`).
/// Offsets are within the PMU syscon window. Nothing writes
/// these without the explicit inference opt-in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuInference {
    /// `CLUSTERx_NONCPU_INT_EN`: reset-mask register.
    pub mask_reset_reg: u64,
    /// Mask bit; inverted sense (`mask_reset_inv = true`):
    /// set = reset request enabled, clear = masked.
    pub mask_bit: u32,
    /// `RST_STAT`: reset-reason register.
    pub rst_stat_reg: u64,
    /// Bit set when the last reset was this watchdog.
    pub rst_stat_bit: u32,
    /// `CLUSTERx_NONCPU_OUT`: counter-enable register.
    pub cnt_en_reg: u64,
    /// Bit set = counter enabled in the PMU.
    pub cnt_en_bit: u32,
}

/// The gs101 PMU table, by cluster. Inference for gs201.
pub const GS101_PMU_INFERENCE: [PmuInference; 2] = [
    PmuInference {
        mask_reset_reg: 0x1244,
        mask_bit: 2,
        rst_stat_reg: 0x3b44,
        rst_stat_bit: 0,
        cnt_en_reg: 0x1220,
        cnt_en_bit: 8,
    },
    PmuInference {
        mask_reset_reg: 0x1444,
        mask_bit: 2,
        rst_stat_reg: 0x3b44,
        rst_stat_bit: 1,
        cnt_en_reg: 0x1420,
        cnt_en_bit: 7,
    },
];

/// One PMU read-modify-write the inference plan calls for:
/// `value` replaces the bits in `mask`, everything else in the
/// register is preserved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PmuWrite {
    pub offset: u64,
    pub mask: u32,
    pub value: u32,
}

/// The PMU writes Linux's `s3c2410wdt_enable` performs for the
/// gs101 variant, as a pure plan. `enable = true` unmasks the
/// reset request (inverted bit set) and enables the counter;
/// `false` masks the reset and disables the counter. Order is
/// Linux's: mask-reset first, then counter-enable.
pub fn pmu_enable_plan(cluster: u32, enable: bool) -> Option<[PmuWrite; 2]> {
    let pmu = GS101_PMU_INFERENCE.get(cluster as usize)?;
    let mask_bit = 1u32 << pmu.mask_bit;
    let cnt_bit = 1u32 << pmu.cnt_en_bit;
    Some([
        PmuWrite {
            offset: pmu.mask_reset_reg,
            mask: mask_bit,
            // mask_reset_inv: enabling the watchdog sets the bit.
            value: if enable { mask_bit } else { 0 },
        },
        PmuWrite {
            offset: pmu.cnt_en_reg,
            mask: cnt_bit,
            value: if enable { cnt_bit } else { 0 },
        },
    ])
}

/// Whether an `RST_STAT` sample says the last reset was this
/// cluster's watchdog (`WDIOF_CARDRESET` in Linux), under the
/// gs101 inference. Pure; reading the register is the caller's
/// gated decision.
pub fn pmu_bootstatus_cardreset(cluster: u32, rst_stat: u32) -> bool {
    match GS101_PMU_INFERENCE.get(cluster as usize) {
        Some(pmu) => rst_stat & (1u32 << pmu.rst_stat_bit) != 0,
        None => false,
    }
}

/// What the counter is doing, decoded from WTCON alone. This is
/// the armed-state determination probe reports; it needs no
/// clock rate and no PMU access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArmedState {
    /// ENABLE clear: counter stopped, whatever RSTEN/INTEN say.
    Disarmed,
    /// ENABLE + RSTEN, no INTEN: expiry resets. The state a
    /// bootloader watchdog is expected to be found in, and the
    /// state `set_timeout` programs.
    ArmedReset,
    /// ENABLE + INTEN, no RSTEN: expiry interrupts only
    /// (Linux `soft_noboot`).
    ArmedInterrupt,
    /// ENABLE + RSTEN + INTEN: expiry does both.
    ArmedResetAndInterrupt,
    /// ENABLE with neither output: counting toward an expiry
    /// that does nothing. Reported, petted, never "fixed"
    /// silently.
    EnabledNoOutput,
}

impl ArmedState {
    pub fn from_wtcon(wtcon: u32) -> Self {
        if wtcon & WTCON_ENABLE == 0 {
            return ArmedState::Disarmed;
        }
        match (wtcon & WTCON_RSTEN != 0, wtcon & WTCON_INTEN != 0) {
            (true, false) => ArmedState::ArmedReset,
            (false, true) => ArmedState::ArmedInterrupt,
            (true, true) => ArmedState::ArmedResetAndInterrupt,
            (false, false) => ArmedState::EnabledNoOutput,
        }
    }

    /// The counter is running (ENABLE set).
    pub fn is_armed(self) -> bool {
        self != ArmedState::Disarmed
    }

    /// Expiry asserts reset (subject to PMU masking this driver
    /// does not control by default).
    pub fn resets_on_expiry(self) -> bool {
        matches!(
            self,
            ArmedState::ArmedReset | ArmedState::ArmedResetAndInterrupt
        )
    }
}

/// One read-only probe snapshot. WTCLRINT is write-only and is
/// never read.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProbeSnapshot {
    pub wtcon: u32,
    pub wtdat: u32,
    pub wtcnt: u32,
    pub state: ArmedState,
}

/// Why a gs201 operation refused. Every refusal writes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Gs201Error {
    /// Pet/IRQ-pet on a stopped counter.
    Disarmed,
    /// Reload value (programmed count or WTDAT) is zero.
    ZeroReload,
    /// Timeout programming without an explicit clock rate.
    ClockRateUnknown,
    /// Timeout outside what the prescaler/counter can express.
    InvalidTimeout,
    /// Disable without the explicit opt-in (production policy).
    DisableRefused,
    /// PMU access without the inference opt-in.
    PmuInferenceNotOptedIn,
    /// PMU inference opted in but no PMU backend supplied.
    NoPmuBackend,
}

impl From<Gs201Error> for WatchdogError {
    fn from(e: Gs201Error) -> Self {
        match e {
            Gs201Error::ClockRateUnknown => WatchdogError::ClockRateUnknown,
            _ => WatchdogError::InvalidTimeout,
        }
    }
}

/// A computed timeout programming, Linux
/// `s3c2410wdt_set_heartbeat` arithmetic: the source clock is
/// divided by 128 (DIV128), then by the prescaler divisor, and
/// the counter counts `count` of those ticks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimeoutPlan {
    pub requested_secs: u32,
    /// WTDAT/WTCNT value.
    pub count: u32,
    /// PRESCALE field value (divisor - 1).
    pub prescale: u32,
    /// Prescaler divisor, 1..=256.
    pub divisor: u32,
    /// `ceil(clock_hz / 128)`, the tick rate before prescaling.
    pub freq_div128: u64,
    /// Whole seconds the programmed count actually spans
    /// (Linux recomputes `wdd->timeout` the same way).
    pub effective_secs: u32,
}

/// Plan a timeout. `clock_hz` must be explicit (#5677); `None`
/// or zero refuses. Out-of-range requests refuse, never clamp.
pub fn plan_timeout(clock_hz: Option<u64>, secs: u32) -> Result<TimeoutPlan, Gs201Error> {
    let clock_hz = match clock_hz {
        Some(hz) if hz != 0 => hz,
        _ => return Err(Gs201Error::ClockRateUnknown),
    };
    if secs == 0 {
        return Err(Gs201Error::InvalidTimeout);
    }
    let freq_div128 = clock_hz.div_ceil(128);
    let raw = u64::from(secs) * freq_div128;
    let divisor = if raw > u64::from(MAX_COUNT) {
        raw.div_ceil(u64::from(MAX_COUNT))
    } else {
        1
    };
    if divisor > u64::from(MAX_PRESCALE_DIVISOR) {
        return Err(Gs201Error::InvalidTimeout);
    }
    let count = raw.div_ceil(divisor);
    if count == 0 || count > u64::from(MAX_COUNT) {
        return Err(Gs201Error::InvalidTimeout);
    }
    let effective = count * divisor / freq_div128;
    Ok(TimeoutPlan {
        requested_secs: secs,
        count: count as u32,
        prescale: (divisor - 1) as u32,
        divisor: divisor as u32,
        freq_div128,
        effective_secs: effective.min(u64::from(u32::MAX)) as u32,
    })
}

/// Largest timeout the prescaler/counter can express at
/// `clock_hz` (Linux `s3c2410wdt_max_timeout`).
pub fn max_timeout_secs(clock_hz: u64) -> u32 {
    if clock_hz == 0 {
        return 0;
    }
    let n_max = u64::from(MAX_PRESCALE_DIVISOR) * 128 * u64::from(MAX_COUNT);
    (n_max / clock_hz).min(u64::from(u32::MAX)) as u32
}

/// One parsed DT watchdog node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DtWatchdog {
    /// Cluster from the compatible (0 or 1), cross-checked
    /// against `samsung,cluster-index` when present.
    pub cluster: u32,
    /// `reg[0]` translated through ancestor `ranges`.
    pub reg: u64,
    pub reg_size: u64,
    /// DT SPI number (765/766 on panther).
    pub spi: u32,
    /// GIC INTID (`spi + 32`; 797/798 on panther).
    pub intid: u32,
    pub trigger: Trigger,
    /// `timeout-sec`, defaulting to [`DEFAULT_TIMEOUT_SEC`].
    pub timeout_sec: u32,
    /// `samsung,syscon-phandle` target, when present.
    pub syscon_phandle: Option<u32>,
    /// Resolved PMU syscon window, when the phandle resolves.
    /// Parsed only: probe never claims or writes the shared
    /// syscon.
    pub pmu_reg: Option<u64>,
    pub pmu_reg_size: Option<u64>,
    /// `clocks`/`clock-names` specifiers as DT states them
    /// (`watchdog` bus clock, `watchdog_src` counter source on
    /// the gs101-shaped node). Empty when the node names none;
    /// resolution/rate are probe-time `narf_clk` verdicts.
    pub clocks: Vec<narf_clk::DtClockSpecifier>,
    clocks_raw: Option<Vec<u8>>,
    clock_names_raw: Option<Vec<u8>>,
}

/// The specifier DT names `watchdog_src`: the only clock whose
/// rate may program timeouts. `None` (unnamed clocks, or only
/// the `watchdog` bus clock) leaves the rate unknown.
pub fn source_clock_spec(
    clocks: &[narf_clk::DtClockSpecifier],
) -> Option<&narf_clk::DtClockSpecifier> {
    clocks
        .iter()
        .find(|spec| spec.name.as_deref() == Some("watchdog_src"))
}

/// Whether probe may unmask the bound IRQ line: only a counter
/// already running with INTEN set can deliver this interrupt.
/// A reset-only or disarmed watchdog stays masked; the class
/// keepalive pets it either way.
pub fn irq_should_enable(snapshot: &ProbeSnapshot) -> bool {
    snapshot.wtcon & WTCON_ENABLE != 0 && snapshot.wtcon & WTCON_INTEN != 0
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DtError {
    NotOurs,
    BadReg,
    BadInterrupt,
    BadClusterIndex,
    BadTimeout,
    BadSyscon,
    BadClocks,
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn be_cells(value: &[u8]) -> [Option<u32>; 4] {
    let mut cells = [None; 4];
    for (i, cell) in cells.iter_mut().enumerate() {
        let off = i * 4;
        if off + 4 <= value.len() {
            *cell = Some(u32::from_be_bytes([
                value[off],
                value[off + 1],
                value[off + 2],
                value[off + 3],
            ]));
        }
    }
    cells
}

/// Parse the watchdog node at `path` (the bus DT-match probe
/// contract: whole blob + node path).
pub fn parse_node(blob: &[u8], path: &str) -> Result<DtWatchdog, DtError> {
    let mut found: Option<Result<DtWatchdog, DtError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || path_string(node_path) != path {
            return;
        }
        found = Some(parse_props(props, cells, translator));
    });
    let mut dt = found.unwrap_or(Err(DtError::NotOurs))?;
    if let Some(phandle) = dt.syscon_phandle {
        // Resolve the PMU syscon window for the record. The
        // syscon is shared; claiming/writing it is gated board
        // wiring, not probe.
        let mut pmu = None;
        fdt::for_phandle(blob, phandle, |_, props, cells| {
            for (name, value) in props {
                if name == "reg" {
                    pmu = cells.read_one_reg(value, 0);
                }
            }
        });
        let (reg, size) = pmu.ok_or(DtError::BadSyscon)?;
        dt.pmu_reg = Some(reg);
        dt.pmu_reg_size = Some(size);
    }
    if let Some(raw) = dt.clocks_raw.take() {
        dt.clocks = narf_clk::parse_dt_clocks(&raw, dt.clock_names_raw.as_deref(), |phandle| {
            narf_clk::dt_provider_cells(blob, phandle)
        })
        .map_err(|_| DtError::BadClocks)?;
    }
    Ok(dt)
}

fn parse_props(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    translator: &fdt::Translator<'_>,
) -> Result<DtWatchdog, DtError> {
    if fdt::node_status(props) != fdt::Status::Okay {
        return Err(DtError::NotOurs);
    }
    let mut cluster = None;
    let mut reg = None;
    let mut interrupts = None;
    let mut timeout_sec = None;
    let mut syscon_phandle = None;
    let mut cluster_index = None;
    let mut clocks_raw = None;
    let mut clock_names_raw = None;
    for (name, value) in props {
        match name {
            "compatible" => {
                if fdt::compatible_matches(value, DT_COMPATIBLE_CL0) {
                    cluster = Some(0);
                } else if fdt::compatible_matches(value, DT_COMPATIBLE_CL1) {
                    cluster = Some(1);
                }
            }
            "reg" => reg = translator.translate_reg(cells, value, 0),
            "interrupts" => interrupts = Some(value),
            "timeout-sec" => timeout_sec = be_cells(value)[0],
            "samsung,syscon-phandle" => syscon_phandle = be_cells(value)[0],
            "samsung,cluster-index" => cluster_index = be_cells(value)[0],
            "clocks" => clocks_raw = Some(Vec::from(value)),
            "clock-names" => clock_names_raw = Some(Vec::from(value)),
            _ => {}
        }
    }
    let cluster = cluster.ok_or(DtError::NotOurs)?;
    if let Some(index) = cluster_index {
        if index != cluster {
            return Err(DtError::BadClusterIndex);
        }
    }
    // The window must cover WTCLRINT (+0x0c, 4 bytes).
    let (reg, reg_size) = reg
        .filter(|(_, size)| *size >= WTCLRINT + 4)
        .ok_or(DtError::BadReg)?;
    // GIC specifier: 3 cells, plus the affinity cell gs101's
    // 4-cell interrupt parent carries. Only SPIs are ours.
    let raw = interrupts.ok_or(DtError::BadInterrupt)?;
    if raw.len() != 12 && raw.len() != 16 {
        return Err(DtError::BadInterrupt);
    }
    let cells = be_cells(raw);
    let spec = [
        cells[0].ok_or(DtError::BadInterrupt)?,
        cells[1].ok_or(DtError::BadInterrupt)?,
        cells[2].ok_or(DtError::BadInterrupt)?,
    ];
    let decoded = decode_gic_interrupt(spec).map_err(|_| DtError::BadInterrupt)?;
    if decoded.per_cpu {
        return Err(DtError::BadInterrupt);
    }
    let timeout_sec = timeout_sec.unwrap_or(DEFAULT_TIMEOUT_SEC);
    if timeout_sec == 0 {
        return Err(DtError::BadTimeout);
    }
    Ok(DtWatchdog {
        cluster,
        reg,
        reg_size,
        spi: spec[1],
        intid: decoded.intid,
        trigger: decoded.trigger,
        timeout_sec,
        syscon_phandle,
        pmu_reg: None,
        pmu_reg_size: None,
        clocks: Vec::new(),
        clocks_raw,
        clock_names_raw,
    })
}

/// 32-bit MMIO backend. Production is the ioremapped window;
/// the fixture is a register model. Used for both the watchdog
/// window and (only under the inference opt-in) the PMU syscon.
pub trait Mmio32: Send + Sync + core::fmt::Debug {
    fn read32(&self, offset: u64) -> u32;
    fn write32(&self, offset: u64, value: u32);
}

/// Production backend over an ioremapped DT window.
#[derive(Debug)]
pub struct RealMmio {
    region: narf_bus::MmioRegion,
}

impl RealMmio {
    /// # Safety
    /// `region` must be this watchdog's exclusively-owned
    /// window, as described by its DT node. (The shared PMU
    /// syscon must never be wrapped this way by probe; PMU
    /// access is gated board wiring.)
    pub unsafe fn new(region: narf_bus::MmioRegion) -> Self {
        Self { region }
    }
}

impl Mmio32 for RealMmio {
    fn read32(&self, offset: u64) -> u32 {
        // SAFETY: offsets are WTCON/WTDAT/WTCNT/WTCLRINT, inside
        // the window parse_node validated; the probe owns the
        // node exclusively (bus DT-match binds it at most once).
        unsafe { self.region.read32(offset) }
    }
    fn write32(&self, offset: u64, value: u32) {
        // SAFETY: same ownership; writes are the pet, the
        // gated timeout program, WTCLRINT, or an opted-in
        // disable — never a probe write.
        unsafe { self.region.write32(offset, value) }
    }
}

/// No PMU backend. The production device's PMU type; any use
/// is refused before reaching the backend.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoPmu;

impl Mmio32 for NoPmu {
    fn read32(&self, _offset: u64) -> u32 {
        0
    }
    fn write32(&self, _offset: u64, _value: u32) {}
}

#[derive(Copy, Clone, Debug)]
struct Programmed {
    count: u32,
    plan: TimeoutPlan,
}

/// Outcome of [`Gs201Watchdog::handle_irq`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrqOutcome {
    /// Petted, then WTCLRINT written (Linux handler order).
    PettedAndCleared,
    /// Counter was disarmed (or reload was zero): nothing
    /// petted, WTCLRINT still written so a level interrupt
    /// cannot storm.
    ClearedOnly(Gs201Error),
}

/// The GS201 cluster watchdog device. `I` is the watchdog
/// window, `P` the PMU syscon backend (production: [`NoPmu`]).
#[derive(Debug)]
pub struct Gs201Watchdog<I: Mmio32, P: Mmio32 = NoPmu> {
    io: I,
    pmu: Option<P>,
    cluster: u32,
    timeout_sec: u32,
    /// Explicit source-clock rate; `None` until #5677 supplies
    /// one. Timeout programming refuses without it.
    clock_hz: Option<u64>,
    /// Explicit opt-in to ever disabling the timer.
    disable_opt_in: bool,
    /// Explicit opt-in to writing the inferred gs101 PMU bits.
    pmu_inference_opt_in: bool,
    programmed: IrqSafeSpinLock<Option<Programmed>>,
}

impl<I: Mmio32> Gs201Watchdog<I, NoPmu> {
    /// Production policy: no clock rate, disable refused, PMU
    /// inference not opted in, no PMU backend. Constructing
    /// touches no hardware.
    pub fn new(io: I, dt: &DtWatchdog) -> Self {
        Self {
            io,
            pmu: None,
            cluster: dt.cluster,
            timeout_sec: dt.timeout_sec,
            clock_hz: None,
            disable_opt_in: false,
            pmu_inference_opt_in: false,
            programmed: IrqSafeSpinLock::new(None),
        }
    }
}

impl<I: Mmio32, P: Mmio32> Gs201Watchdog<I, P> {
    /// Supply the explicit source-clock rate (#5677). Only
    /// then can timeouts be programmed.
    pub fn with_clock_hz(mut self, clock_hz: u64) -> Self {
        self.clock_hz = Some(clock_hz);
        self
    }

    /// Opt in to disabling the timer. Board bring-up only;
    /// production never calls this.
    pub fn with_disable_opt_in(mut self) -> Self {
        self.disable_opt_in = true;
        self
    }

    pub fn cluster(&self) -> u32 {
        self.cluster
    }

    /// Read-only probe snapshot: WTCON/WTDAT/WTCNT, no writes.
    pub fn snapshot(&self) -> ProbeSnapshot {
        let wtcon = self.io.read32(WTCON);
        ProbeSnapshot {
            wtcon,
            wtdat: self.io.read32(WTDAT),
            wtcnt: self.io.read32(WTCNT),
            state: ArmedState::from_wtcon(wtcon),
        }
    }

    pub fn armed_state(&self) -> ArmedState {
        ArmedState::from_wtcon(self.io.read32(WTCON))
    }

    /// Linux `s3c2410wdt_keepalive`: write the reload count to
    /// WTCNT. Refuses, writing nothing, when the counter is
    /// disarmed or the reload value is zero. The reload value
    /// is the programmed count, else WTDAT as firmware left it
    /// (the bootloader-watchdog case).
    pub fn try_pet(&self) -> Result<(), Gs201Error> {
        if !self.armed_state().is_armed() {
            return Err(Gs201Error::Disarmed);
        }
        let programmed_count = self.programmed.lock().as_ref().map(|p| p.count);
        let count = match programmed_count {
            Some(count) => count,
            None => self.io.read32(WTDAT) & MAX_COUNT,
        };
        if count == 0 {
            return Err(Gs201Error::ZeroReload);
        }
        self.io.write32(WTCNT, count);
        Ok(())
    }

    /// Linux `s3c2410wdt_irq`: pet, then write WTCLRINT. The
    /// clear happens even when the pet refuses, so a spurious
    /// or post-disable level interrupt cannot storm. GIC
    /// routing to this handler is M1 board wiring.
    pub fn handle_irq(&self) -> IrqOutcome {
        let pet = self.try_pet();
        self.io.write32(WTCLRINT, 1);
        match pet {
            Ok(()) => IrqOutcome::PettedAndCleared,
            Err(e) => IrqOutcome::ClearedOnly(e),
        }
    }

    /// Apply the inferred PMU enable/disable plan. Refuses,
    /// writing nothing, without the inference opt-in or a PMU
    /// backend.
    pub fn apply_pmu_enable(&self, enable: bool) -> Result<(), Gs201Error> {
        if !self.pmu_inference_opt_in {
            return Err(Gs201Error::PmuInferenceNotOptedIn);
        }
        let pmu = self.pmu.as_ref().ok_or(Gs201Error::NoPmuBackend)?;
        let plan = pmu_enable_plan(self.cluster, enable).ok_or(Gs201Error::NoPmuBackend)?;
        for write in plan {
            let cur = pmu.read32(write.offset);
            pmu.write32(write.offset, (cur & !write.mask) | write.value);
        }
        Ok(())
    }

    /// Disable the timer: Linux `__s3c2410wdt_stop` (clear
    /// ENABLE|RSTEN, preserve everything else), then the PMU
    /// disable plan when inference is opted in. Production
    /// policy refuses and writes nothing — a bootloader
    /// watchdog is never silently stopped.
    pub fn disable(&self) -> Result<(), Gs201Error> {
        if !self.disable_opt_in {
            return Err(Gs201Error::DisableRefused);
        }
        if self.pmu_inference_opt_in && self.pmu.is_none() {
            return Err(Gs201Error::NoPmuBackend);
        }
        let wtcon = self.io.read32(WTCON);
        self.io
            .write32(WTCON, wtcon & !(WTCON_ENABLE | WTCON_RSTEN));
        *self.programmed.lock() = None;
        if self.pmu_inference_opt_in {
            self.apply_pmu_enable(false)?;
        }
        Ok(())
    }

    /// Program and start the timer for `secs`: Linux
    /// `s3c2410wdt_set_heartbeat` + `s3c2410wdt_start` fused
    /// into one transcript — stop bits, WTDAT, WTCNT, then
    /// WTCON with ENABLE|DIV128|RSTEN and the planned
    /// prescaler (INTEN cleared, DBGACK and other bits
    /// preserved) — then the PMU enable plan when inference is
    /// opted in. Refuses, writing nothing, without an explicit
    /// clock rate or for an inexpressible timeout.
    pub fn program_timeout(&self, secs: u32) -> Result<TimeoutPlan, Gs201Error> {
        let plan = plan_timeout(self.clock_hz, secs)?;
        if self.pmu_inference_opt_in && self.pmu.is_none() {
            return Err(Gs201Error::NoPmuBackend);
        }
        let wtcon = self.io.read32(WTCON);
        self.io
            .write32(WTCON, wtcon & !(WTCON_ENABLE | WTCON_RSTEN));
        self.io.write32(WTDAT, plan.count);
        self.io.write32(WTCNT, plan.count);
        let start = (wtcon & !(WTCON_PRESCALE_MASK | WTCON_DIV_MASK | WTCON_INTEN))
            | WTCON_ENABLE
            | WTCON_DIV128
            | WTCON_RSTEN
            | (plan.prescale << 8);
        self.io.write32(WTCON, start);
        *self.programmed.lock() = Some(Programmed {
            count: plan.count,
            plan,
        });
        if self.pmu_inference_opt_in {
            self.apply_pmu_enable(true)?;
        }
        Ok(plan)
    }
}

impl<I: Mmio32> Gs201Watchdog<I, NoPmu> {
    /// Attach a PMU backend under the inference opt-in. The
    /// only way PMU bits are ever written; production probe
    /// never calls this.
    pub fn with_pmu_inference<P: Mmio32>(self, pmu: P) -> Gs201Watchdog<I, P> {
        Gs201Watchdog {
            io: self.io,
            pmu: Some(pmu),
            cluster: self.cluster,
            timeout_sec: self.timeout_sec,
            clock_hz: self.clock_hz,
            disable_opt_in: self.disable_opt_in,
            pmu_inference_opt_in: true,
            programmed: self.programmed,
        }
    }
}

impl<I: Mmio32, P: Mmio32> WatchdogDevice for Gs201Watchdog<I, P> {
    fn name(&self) -> &str {
        if self.cluster == 0 {
            "gs201-wdt-cl0"
        } else {
            "gs201-wdt-cl1"
        }
    }

    fn set_timeout(&self, secs: u32) -> Result<(), WatchdogError> {
        self.program_timeout(secs).map(|_| ()).map_err(Into::into)
    }

    fn pet(&self) {
        // Refusal (disarmed / zero reload) writes nothing; the
        // class keepalive only pets a timer it saw running.
        let _ = self.try_pet();
    }

    fn stop(&self) {
        // Production policy: disable refuses, nothing is
        // written, and a bootloader watchdog keeps running.
        // The class layer observes it still armed and reports
        // busy rather than claiming a stop that did not happen.
        let _ = self.disable();
    }

    fn info(&self) -> WatchdogInfo {
        WatchdogInfo {
            min_timeout: 1,
            max_timeout: self.clock_hz.map(max_timeout_secs).unwrap_or(0),
            timeout: self.timeout_sec,
            timeleft: self.clock_hz.is_some(),
            ..WatchdogInfo::new("Google GS201 Watchdog")
        }
    }

    fn status(&self) -> WatchdogStatus {
        let snap = self.snapshot();
        let armed = snap.state.is_armed();
        let programmed_plan = self.programmed.lock().as_ref().map(|p| p.plan);
        let timeleft_secs = match (programmed_plan, armed) {
            (Some(plan), true) => {
                let ticks = u64::from(snap.wtcnt & MAX_COUNT) * u64::from(plan.divisor);
                (ticks / plan.freq_div128).min(u64::from(u32::MAX)) as u32
            }
            _ => 0,
        };
        WatchdogStatus {
            armed,
            // No first/second-timeout latches are readable in
            // this register block; expiry is reset or interrupt.
            timed_out: false,
            second_timeout: false,
            timeleft_secs,
            // PMU reset-masking is inference-gated and not
            // controlled in production: expiry may be masked
            // there, and this driver does not claim otherwise.
            no_reboot_control: !self.pmu_inference_opt_in,
        }
    }
}

/// Register the DT matches. Called from the watchdog crate's
/// `watchdog-gs201` `Stage::Subsys` initcall; the
/// `Stage::Device` `probe_all_dt` walk binds enabled nodes.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-wdt-cl0",
        compatible: &[DT_COMPATIBLE_CL0],
        probe: dt_probe,
    });
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-wdt-cl1",
        compatible: &[DT_COMPATIBLE_CL1],
        probe: dt_probe,
    });
}

/// Bound devices, kept for the IRQ cookie's lifetime (the
/// class registry owns its own `Arc<dyn WatchdogDevice>`).
static DEVICES: IrqSafeSpinLock<Vec<Arc<Gs201Watchdog<RealMmio>>>> =
    IrqSafeSpinLock::new(Vec::new());
/// Bound GIC lines, kept for the binding's lifetime.
static IRQ_LINES: IrqSafeSpinLock<Vec<narf_interrupts::shared_intx::SharedLine>> =
    IrqSafeSpinLock::new(Vec::new());
/// Prepared/enabled DT clocks, held for the device's life
/// (Linux `devm_clk_get` + `clk_prepare_enable` at probe; this
/// driver has no unbind that would gate a watchdog clock).
static CLOCKS: IrqSafeSpinLock<Vec<narf_clk::Clock>> = IrqSafeSpinLock::new(Vec::new());

fn gs201_irq(cookie: u64) -> narf_interrupts::IrqStatus {
    // SAFETY: cookie is `Arc::as_ptr` of a device in DEVICES,
    // which is never removed; the handler only pets/clears.
    let dev = unsafe { &*(cookie as *const Gs201Watchdog<RealMmio>) };
    let _ = dev.handle_irq();
    narf_interrupts::IrqStatus::Handled
}

/// Resolve + prepare/enable the DT clocks and return the
/// `watchdog_src` rate when the provider states one. Every
/// failure is logged and leaves the rate unknown (timeout
/// programming keeps refusing); probe itself never fails on
/// clocks, because a bootloader watchdog must be petted
/// regardless.
fn acquire_clocks(dt: &DtWatchdog) -> Option<u64> {
    use core::fmt::Write as _;
    let mut rate = None;
    for spec in &dt.clocks {
        match narf_clk::resolve_dt_clock(spec) {
            Ok(clock) => {
                if let Err(e) = clock.prepare_enable() {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  gs201-wdt-cl{}: clock {:?} prepare_enable failed: {e:?}",
                        dt.cluster,
                        spec.name,
                    );
                    continue;
                }
                if spec.name.as_deref() == Some("watchdog_src") {
                    rate = clock.rate().ok().filter(|hz| *hz != 0);
                }
                CLOCKS.lock().push(clock);
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  gs201-wdt-cl{}: clock {:?} unresolved: {e:?} (rate unknown)",
                    dt.cluster,
                    spec.name,
                );
            }
        }
    }
    rate
}

fn dt_probe(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use core::fmt::Write as _;
    let dt = parse_node(blob, path).map_err(|e| match e {
        DtError::NotOurs => narf_bus::ProbeError::NotForThisDriver,
        _ => narf_bus::ProbeError::BadDevice,
    })?;
    // SAFETY: the DT node is this driver's exclusive claim (the
    // bus DT-match registry binds a node at most once) and `reg`
    // is the firmware-described register window. The shared
    // PMU syscon is deliberately not claimed.
    let mmio = unsafe { narf_bus::claim_mmio(dt.reg, dt.reg_size, path) }
        .map_err(|_| narf_bus::ProbeError::BadDevice)?
        .keep();
    let clock_hz = acquire_clocks(&dt);
    // SAFETY: mmio is the exclusively-claimed window above.
    let mut dev = Gs201Watchdog::new(unsafe { RealMmio::new(mmio) }, &dt);
    if let Some(hz) = clock_hz {
        dev = dev.with_clock_hz(hz);
    }
    let dev = narf_lib::sync::shared_arc(dev);
    // Read-only probe: report the armed state, write nothing.
    // Registration lets the class keepalive pet a bootloader
    // watchdog; production policy refuses every stop, and
    // set_timeout refuses without a watchdog_src rate above.
    let snap = dev.snapshot();
    let _ = writeln!(
        narf_console::Writer,
        "  {}: {} @ {:#x} intid {} timeout {}s state {:?} wtcon {:#x} wtdat {:#x} wtcnt {:#x} pmu {:?} src_hz {:?}",
        dev.name(),
        path,
        dt.reg,
        dt.intid,
        dt.timeout_sec,
        snap.state,
        snap.wtcon,
        snap.wtdat,
        snap.wtcnt,
        dt.pmu_reg,
        clock_hz,
    );
    DEVICES.lock().push(Arc::clone(&dev));
    // Bind the IRQ (no-autoen), unmasking only an already
    // interrupt-armed counter. Failure is logged, not fatal:
    // keepalive petting does not depend on IRQ delivery.
    // SAFETY: GIC init precedes Device-stage DT probes; cookie
    // names the DEVICES-owned device above, never removed.
    match unsafe {
        narf_interrupts::of_irq::request_of_gic_spi(
            blob,
            path,
            0,
            narf_interrupts::IrqAction {
                name: "gs201-wdt",
                cookie: Arc::as_ptr(&dev) as u64,
                handler: gs201_irq,
                domain: narf_lib::id::DomainId::DRIVER_3,
            },
            true,
        )
    } {
        Ok(line) => {
            if irq_should_enable(&snap) {
                line.enable();
            }
            IRQ_LINES.lock().push(line);
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  {}: IRQ {} not bound: {e:?} (keepalive pet only)",
                dev.name(),
                dt.intid,
            );
        }
    }
    crate::class::register_watchdog(dev);
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_tests.rs"]
mod tests;
