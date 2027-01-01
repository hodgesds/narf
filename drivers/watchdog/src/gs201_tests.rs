// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the GS201 cluster watchdogs (#5681): panther
//! shaped DT decode, the armed-state matrix, and pet / IRQ /
//! disable / timeout transcripts over a recording register
//! model. No silicon: every expectation is pinned to
//! `s3c2410_wdt.c` or the DT facts in the module docs.

extern crate alloc;

use alloc::vec::Vec;
use narf_firmware_fdt::interrupt_decode::Trigger;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    irq_should_enable, max_timeout_secs, parse_node, plan_timeout, pmu_bootstatus_cardreset,
    pmu_enable_plan, source_clock_spec, ArmedState, DtError, DtWatchdog, Gs201Error, Gs201Watchdog,
    IrqOutcome, Mmio32, ProbeSnapshot, DEFAULT_TIMEOUT_SEC, EXPECTED_INTID, EXPECTED_PMU_REG,
    EXPECTED_REG, WTCLRINT, WTCNT, WTCON, WTCON_DBGACK_MASK, WTCON_DIV128, WTCON_ENABLE,
    WTCON_INTEN, WTCON_RSTEN, WTDAT,
};
use crate::class::{WatchdogDevice, WatchdogError};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Panther shape: both cluster watchdogs plus the PMU syscon
/// they point at. `cluster_index_cl1` lets a fixture lie about
/// cl1's index.
fn panther_tree(cluster_index_cl1: u32) -> Vec<u8> {
    let one = be(&[1]);
    let reg_cl0 = be(&[0x1006_0000, 0x100]);
    let reg_cl1 = be(&[0x1007_0000, 0x100]);
    let reg_pmu = be(&[0x1806_0000, 0x4000]);
    // GIC_SPI 765/766, level-high, plus the affinity cell.
    let irq_cl0 = be(&[0, 765, 4, 0]);
    let irq_cl1 = be(&[0, 766, 4, 0]);
    let timeout = be(&[30]);
    let syscon = be(&[0x42]);
    let index0 = be(&[0]);
    let index1 = be(&[cluster_index_cl1]);
    let phandle = be(&[0x42]);
    build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "watchdog@10060000",
                props: &[
                    ("compatible", b"google,gs201-cl0-wdt\0" as &[u8]),
                    ("reg", &reg_cl0[..]),
                    ("interrupts", &irq_cl0[..]),
                    ("timeout-sec", &timeout[..]),
                    ("samsung,syscon-phandle", &syscon[..]),
                    ("samsung,cluster-index", &index0[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "watchdog@10070000",
                props: &[
                    ("compatible", b"google,gs201-cl1-wdt\0" as &[u8]),
                    ("reg", &reg_cl1[..]),
                    ("interrupts", &irq_cl1[..]),
                    ("timeout-sec", &timeout[..]),
                    ("samsung,syscon-phandle", &syscon[..]),
                    ("samsung,cluster-index", &index1[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "pmu@18060000",
                props: &[
                    ("compatible", b"samsung,exynos-pmu\0" as &[u8]),
                    ("reg", &reg_pmu[..]),
                    ("phandle", &phandle[..]),
                ],
                children: &[],
            },
        ],
    )
}

fn dt_fixture(cluster: u32) -> DtWatchdog {
    DtWatchdog {
        cluster,
        reg: EXPECTED_REG[cluster as usize],
        reg_size: 0x100,
        spi: 765 + cluster,
        intid: EXPECTED_INTID[cluster as usize],
        trigger: Trigger::LevelHigh,
        timeout_sec: DEFAULT_TIMEOUT_SEC,
        syscon_phandle: Some(0x42),
        pmu_reg: Some(EXPECTED_PMU_REG),
        pmu_reg_size: Some(0x4000),
        clocks: Vec::new(),
        clocks_raw: None,
        clock_names_raw: None,
    }
}

fn smoke_gs201_dt_decode() -> TestResult {
    let blob = panther_tree(1);
    let cl0 = match parse_node(&blob, "/watchdog@10060000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("cl0 node did not parse"),
    };
    if cl0.cluster != 0
        || cl0.reg != EXPECTED_REG[0]
        || cl0.reg_size != 0x100
        || cl0.spi != 765
        || cl0.intid != EXPECTED_INTID[0]
        || cl0.trigger != Trigger::LevelHigh
        || cl0.timeout_sec != 30
        || cl0.pmu_reg != Some(EXPECTED_PMU_REG)
        || cl0.pmu_reg_size != Some(0x4000)
    {
        return TestResult::Fail("cl0 DT decode mismatch");
    }
    let cl1 = match parse_node(&blob, "/watchdog@10070000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("cl1 node did not parse"),
    };
    if cl1.cluster != 1
        || cl1.reg != EXPECTED_REG[1]
        || cl1.spi != 766
        || cl1.intid != EXPECTED_INTID[1]
        || cl1.timeout_sec != 30
        || cl1.pmu_reg != Some(EXPECTED_PMU_REG)
    {
        return TestResult::Fail("cl1 DT decode mismatch");
    }
    // The PMU node is not a watchdog; a lying cluster-index is
    // refused rather than trusted over the compatible.
    if parse_node(&blob, "/pmu@18060000") != Err(DtError::NotOurs) {
        return TestResult::Fail("pmu node claimed as watchdog");
    }
    let lying = panther_tree(0);
    if parse_node(&lying, "/watchdog@10070000") != Err(DtError::BadClusterIndex) {
        return TestResult::Fail("cluster-index mismatch accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_dt_decode);

/// Sparse recording register model: reads default to 0,
/// writes are upserted and transcribed in order.
#[derive(Debug)]
struct Model {
    regs: IrqSafeSpinLock<Vec<(u64, u32)>>,
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
}

impl Model {
    fn new() -> Self {
        Self {
            regs: IrqSafeSpinLock::new(Vec::new()),
            writes: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn preset(&self, offset: u64, value: u32) {
        let mut regs = self.regs.lock();
        match regs.iter_mut().find(|(o, _)| *o == offset) {
            Some(slot) => slot.1 = value,
            None => regs.push((offset, value)),
        }
    }

    fn transcript(&self) -> Vec<(u64, u32)> {
        self.writes.lock().clone()
    }

    fn clear_transcript(&self) {
        self.writes.lock().clear();
    }
}

impl Mmio32 for Model {
    fn read32(&self, offset: u64) -> u32 {
        self.regs
            .lock()
            .iter()
            .find(|(o, _)| *o == offset)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
    fn write32(&self, offset: u64, value: u32) {
        self.writes.lock().push((offset, value));
        self.preset(offset, value);
    }
}

/// A device whose model looks like a bootloader left it:
/// armed for reset at DIV128, reload 0x8000, count running.
fn bootloader_armed() -> Gs201Watchdog<Model> {
    let io = Model::new();
    io.preset(WTCON, WTCON_ENABLE | WTCON_DIV128 | WTCON_RSTEN);
    io.preset(WTDAT, 0x8000);
    io.preset(WTCNT, 0x7f00);
    Gs201Watchdog::new(io, &dt_fixture(0))
}

fn smoke_gs201_armed_matrix() -> TestResult {
    // Every ENABLE/RSTEN/INTEN combination, other bits noise.
    let cases = [
        (0, ArmedState::Disarmed),
        (WTCON_RSTEN, ArmedState::Disarmed),
        (WTCON_INTEN, ArmedState::Disarmed),
        (WTCON_RSTEN | WTCON_INTEN, ArmedState::Disarmed),
        (WTCON_ENABLE, ArmedState::EnabledNoOutput),
        (WTCON_ENABLE | WTCON_RSTEN, ArmedState::ArmedReset),
        (WTCON_ENABLE | WTCON_INTEN, ArmedState::ArmedInterrupt),
        (
            WTCON_ENABLE | WTCON_RSTEN | WTCON_INTEN,
            ArmedState::ArmedResetAndInterrupt,
        ),
    ];
    for (bits, want) in cases {
        let wtcon = bits | WTCON_DIV128 | WTCON_DBGACK_MASK | (0x20 << 8);
        if ArmedState::from_wtcon(wtcon) != want {
            return TestResult::Fail("armed-state matrix mismatch");
        }
        if want.is_armed() != (bits & WTCON_ENABLE != 0) {
            return TestResult::Fail("is_armed mismatch");
        }
    }
    if !ArmedState::ArmedReset.resets_on_expiry()
        || ArmedState::ArmedInterrupt.resets_on_expiry()
        || ArmedState::EnabledNoOutput.resets_on_expiry()
    {
        return TestResult::Fail("resets_on_expiry mismatch");
    }
    // Probe is read-only: snapshot + status write nothing and
    // never stop the bootloader watchdog.
    let dev = bootloader_armed();
    let snap = dev.snapshot();
    if snap.state != ArmedState::ArmedReset || snap.wtdat != 0x8000 || snap.wtcnt != 0x7f00 {
        return TestResult::Fail("probe snapshot mismatch");
    }
    let status = dev.status();
    if !status.armed || !status.no_reboot_control || status.timeleft_secs != 0 {
        return TestResult::Fail("production status mismatch");
    }
    if !dev.io.transcript().is_empty() {
        return TestResult::Fail("probe/status wrote registers");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_armed_matrix);

fn smoke_gs201_pet_and_irq() -> TestResult {
    // Pet reloads WTCNT from WTDAT as the bootloader left it.
    let dev = bootloader_armed();
    if dev.try_pet().is_err() || dev.io.transcript() != alloc::vec![(WTCNT, 0x8000)] {
        return TestResult::Fail("pet transcript mismatch");
    }
    // IRQ: pet, then WTCLRINT (Linux handler order).
    dev.io.clear_transcript();
    if dev.handle_irq() != IrqOutcome::PettedAndCleared
        || dev.io.transcript() != alloc::vec![(WTCNT, 0x8000), (WTCLRINT, 1)]
    {
        return TestResult::Fail("irq transcript mismatch");
    }
    // Disarmed: pet refuses and writes nothing; the IRQ path
    // still clears the interrupt, and only that.
    let io = Model::new();
    io.preset(WTCON, WTCON_RSTEN);
    io.preset(WTDAT, 0x8000);
    let dev = Gs201Watchdog::new(io, &dt_fixture(0));
    if dev.try_pet() != Err(Gs201Error::Disarmed) || !dev.io.transcript().is_empty() {
        return TestResult::Fail("disarmed pet accepted or wrote");
    }
    dev.pet();
    if !dev.io.transcript().is_empty() {
        return TestResult::Fail("class pet on disarmed wrote");
    }
    if dev.handle_irq() != IrqOutcome::ClearedOnly(Gs201Error::Disarmed)
        || dev.io.transcript() != alloc::vec![(WTCLRINT, 1)]
    {
        return TestResult::Fail("disarmed irq transcript mismatch");
    }
    // Armed with a zero reload value: refuse, write nothing.
    let io = Model::new();
    io.preset(WTCON, WTCON_ENABLE | WTCON_RSTEN);
    let dev = Gs201Watchdog::new(io, &dt_fixture(0));
    if dev.try_pet() != Err(Gs201Error::ZeroReload) || !dev.io.transcript().is_empty() {
        return TestResult::Fail("zero-reload pet accepted or wrote");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_pet_and_irq);

fn smoke_gs201_disable_gating() -> TestResult {
    // Production policy: disable and class stop() refuse and
    // write nothing; the bootloader watchdog keeps running.
    let dev = bootloader_armed();
    if dev.disable() != Err(Gs201Error::DisableRefused) {
        return TestResult::Fail("production disable accepted");
    }
    dev.stop();
    if !dev.io.transcript().is_empty() || dev.armed_state() != ArmedState::ArmedReset {
        return TestResult::Fail("production stop wrote or disarmed");
    }
    // PMU plan is pure inference arithmetic (gs101 table):
    // enable sets the inverted mask bit and the counter bit.
    let plan = match pmu_enable_plan(0, true) {
        Some(p) => p,
        None => return TestResult::Fail("cl0 pmu plan missing"),
    };
    if plan[0].offset != 0x1244 || plan[0].mask != 1 << 2 || plan[0].value != 1 << 2 {
        return TestResult::Fail("cl0 pmu mask plan mismatch");
    }
    if plan[1].offset != 0x1220 || plan[1].mask != 1 << 8 || plan[1].value != 1 << 8 {
        return TestResult::Fail("cl0 pmu cnt_en plan mismatch");
    }
    let plan1 = match pmu_enable_plan(1, false) {
        Some(p) => p,
        None => return TestResult::Fail("cl1 pmu plan missing"),
    };
    if plan1[0].offset != 0x1444 || plan1[0].value != 0 || plan1[1].offset != 0x1420 {
        return TestResult::Fail("cl1 pmu disable plan mismatch");
    }
    if pmu_enable_plan(2, true).is_some()
        || !pmu_bootstatus_cardreset(0, 1)
        || pmu_bootstatus_cardreset(0, 2)
        || !pmu_bootstatus_cardreset(1, 2)
    {
        return TestResult::Fail("pmu inference helpers mismatch");
    }
    // Opted-in disable without PMU inference: WTCON only,
    // ENABLE|RSTEN cleared, INTEN/DBGACK/prescale preserved.
    let io = Model::new();
    let wtcon = WTCON_ENABLE | WTCON_RSTEN | WTCON_INTEN | WTCON_DBGACK_MASK | (0x20 << 8);
    io.preset(WTCON, wtcon);
    let dev = Gs201Watchdog::new(io, &dt_fixture(0)).with_disable_opt_in();
    if dev.disable().is_err()
        || dev.io.transcript() != alloc::vec![(WTCON, wtcon & !(WTCON_ENABLE | WTCON_RSTEN))]
    {
        return TestResult::Fail("opted-in disable transcript mismatch");
    }
    // Opted-in disable with PMU inference: PMU writes follow,
    // read-modify-write preserving unrelated bits.
    let io = Model::new();
    io.preset(WTCON, WTCON_ENABLE | WTCON_RSTEN);
    let pmu = Model::new();
    pmu.preset(0x1244, 0xffff_fffb);
    pmu.preset(0x1220, 0x0000_0101);
    let dev = Gs201Watchdog::new(io, &dt_fixture(0))
        .with_disable_opt_in()
        .with_pmu_inference(pmu);
    if dev.disable().is_err() {
        return TestResult::Fail("pmu disable refused");
    }
    // Mask bit (2) was already clear; counter bit (8) clears,
    // bit 0 preserved.
    if dev.pmu.as_ref().map(|p| p.transcript())
        != Some(alloc::vec![(0x1244, 0xffff_fffb), (0x1220, 0x0000_0001)])
    {
        return TestResult::Fail("pmu disable transcript mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_disable_gating);

fn smoke_gs201_timeout_plan() -> TestResult {
    // No explicit clock rate: refuse, never guess.
    if plan_timeout(None, 30) != Err(Gs201Error::ClockRateUnknown)
        || plan_timeout(Some(0), 30) != Err(Gs201Error::ClockRateUnknown)
    {
        return TestResult::Fail("timeout without clock accepted");
    }
    // Fixture clock 24 MHz (explicit, not a gs201 claim):
    // freq/128 = 187_500, 30 s raw count 5_625_000, divisor
    // ceil(5_625_000 / 65_535) = 86, count ceil(/86) = 65_407.
    let plan = match plan_timeout(Some(24_000_000), 30) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("30 s plan refused"),
    };
    if plan.freq_div128 != 187_500
        || plan.divisor != 86
        || plan.prescale != 85
        || plan.count != 65_407
        || plan.effective_secs != 30
    {
        return TestResult::Fail("timeout plan arithmetic mismatch");
    }
    // Short timeout needs no prescaling.
    let plan = match plan_timeout(Some(24_000_000), 1) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1 s plan refused"),
    };
    // raw = 187_500, divisor ceil(/65_535) = 3, count 62_500.
    if plan.divisor != 3 || plan.count != 62_500 || plan.effective_secs != 1 {
        return TestResult::Fail("short timeout plan mismatch");
    }
    if plan_timeout(Some(24_000_000), 0) != Err(Gs201Error::InvalidTimeout)
        || plan_timeout(Some(24_000_000), 10_000) != Err(Gs201Error::InvalidTimeout)
        || max_timeout_secs(24_000_000) != 89
        || max_timeout_secs(0) != 0
    {
        return TestResult::Fail("timeout bounds mismatch");
    }
    // Production device: set_timeout refuses on the unknown
    // clock and writes nothing; the bootloader watchdog is
    // neither stopped nor reprogrammed.
    let dev = bootloader_armed();
    if dev.set_timeout(30) != Err(WatchdogError::ClockRateUnknown)
        || !dev.io.transcript().is_empty()
        || dev.armed_state() != ArmedState::ArmedReset
    {
        return TestResult::Fail("clockless set_timeout wrote or stopped");
    }
    if dev.info().timeout != 30 || dev.info().max_timeout != 0 || dev.info().timeleft {
        return TestResult::Fail("clockless info mismatch");
    }
    // With an explicit clock: stop bits, WTDAT, WTCNT, start
    // (ENABLE|DIV128|RSTEN, INTEN cleared, DBGACK preserved).
    let io = Model::new();
    io.preset(WTCON, WTCON_INTEN | WTCON_DBGACK_MASK);
    let dev = Gs201Watchdog::new(io, &dt_fixture(1)).with_clock_hz(24_000_000);
    if dev.set_timeout(30).is_err() {
        return TestResult::Fail("clocked set_timeout refused");
    }
    let want = alloc::vec![
        (WTCON, WTCON_INTEN | WTCON_DBGACK_MASK),
        (WTDAT, 65_407),
        (WTCNT, 65_407),
        (
            WTCON,
            WTCON_DBGACK_MASK | WTCON_ENABLE | WTCON_DIV128 | WTCON_RSTEN | (85 << 8),
        ),
    ];
    if dev.io.transcript() != want || dev.armed_state() != ArmedState::ArmedReset {
        return TestResult::Fail("program transcript mismatch");
    }
    // Pet now reloads the programmed count, not WTDAT.
    dev.io.clear_transcript();
    dev.io.preset(WTDAT, 0x1111);
    if dev.try_pet().is_err() || dev.io.transcript() != alloc::vec![(WTCNT, 65_407)] {
        return TestResult::Fail("programmed pet mismatch");
    }
    if dev.info().max_timeout != 89 || !dev.info().timeleft {
        return TestResult::Fail("clocked info mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_timeout_plan);

fn smoke_gs201_clock_and_irq_wiring() -> TestResult {
    // gs101-shaped node: bus clock + named counter source.
    let one = be(&[1]);
    let zero = be(&[0]);
    let reg = be(&[0x1006_0000, 0x100]);
    let irq = be(&[0, 765, 4, 0]);
    let clocks = be(&[0x51, 72, 0x52]);
    let cmu_phandle = be(&[0x51]);
    let ext_phandle = be(&[0x52]);
    let blob = build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "watchdog@10060000",
                props: &[
                    ("compatible", b"google,gs201-cl0-wdt\0" as &[u8]),
                    ("reg", &reg[..]),
                    ("interrupts", &irq[..]),
                    ("clocks", &clocks[..]),
                    ("clock-names", b"watchdog\0watchdog_src\0" as &[u8]),
                ],
                children: &[],
            },
            TreeNode {
                name: "cmu-misc",
                props: &[("phandle", &cmu_phandle[..]), ("#clock-cells", &one[..])],
                children: &[],
            },
            TreeNode {
                name: "ext-clock",
                props: &[("phandle", &ext_phandle[..]), ("#clock-cells", &zero[..])],
                children: &[],
            },
        ],
    );
    let dt = match parse_node(&blob, "/watchdog@10060000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("clocked watchdog node did not parse"),
    };
    if dt.clocks.len() != 2
        || dt.clocks[0].name.as_deref() != Some("watchdog")
        || dt.clocks[0].cells != [72]
        || dt.clocks[1].name.as_deref() != Some("watchdog_src")
        || !dt.clocks[1].cells.is_empty()
    {
        return TestResult::Fail("watchdog clock specifiers mismatch");
    }
    // Only the named source supplies a rate; bus-only or
    // unnamed clocks leave it unknown.
    match source_clock_spec(&dt.clocks) {
        Some(spec) if spec.phandle == 0x52 => {}
        _ => return TestResult::Fail("watchdog_src not selected"),
    }
    if source_clock_spec(&dt.clocks[..1]).is_some() || source_clock_spec(&[]).is_some() {
        return TestResult::Fail("bus/unnamed clock accepted as counter source");
    }
    // IRQ unmask gate: ENABLE+INTEN only.
    let snap = |wtcon: u32| ProbeSnapshot {
        wtcon,
        wtdat: 0,
        wtcnt: 0,
        state: ArmedState::from_wtcon(wtcon),
    };
    if !irq_should_enable(&snap(WTCON_ENABLE | WTCON_INTEN))
        || irq_should_enable(&snap(WTCON_ENABLE | WTCON_RSTEN))
        || irq_should_enable(&snap(WTCON_INTEN))
        || irq_should_enable(&snap(0))
    {
        return TestResult::Fail("irq enable gate mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/watchdog/gs201", smoke_gs201_clock_and_irq_wiring);
