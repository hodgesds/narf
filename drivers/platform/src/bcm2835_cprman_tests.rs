// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: CPRMAN rate recalculation and gating
//! against a register model programmed the way firmware
//! leaves a Pi 4 (oscillator rate is a fixture input, as the
//! tree states it — nothing here asserts what real silicon
//! runs at), and DT discovery against a Pi 4 shaped tree
//! (Linux `bcm2711.dtsi` node values).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_clk::ClockError;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A CPRMAN register model: sparse word store; writes strip
/// the password byte the way hardware does (it is not
/// stored), and every write is logged for the gating
/// assertions.
#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

// Manual `Default`: `IrqSafeSpinLock` has no `Default` impl.
impl Default for Model {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ModelInner::default()),
        }
    }
}

#[derive(Debug, Default)]
struct ModelInner {
    regs: Vec<(usize, u32)>,
    writes: Vec<(usize, u32)>,
    /// `CM_BUSY` reads to report on the UART ctl before
    /// clearing, for the unprepare wait.
    uart_busy_reads: u32,
}

impl Model {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Program a register as firmware would have left it
    /// (no write log entry).
    fn preset(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = val,
            None => inner.regs.push((off, val)),
        }
    }

    fn writes(&self) -> Vec<(usize, u32)> {
        self.inner.lock().writes.clone()
    }
}

struct Shared(Arc<Model>);

impl CprmanIo for Shared {
    fn read32(&self, off: usize) -> u32 {
        let mut inner = self.0.inner.lock();
        let mut val = inner
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0);
        if off == 0x0f0 && inner.uart_busy_reads > 0 {
            inner.uart_busy_reads -= 1;
            val |= CM_BUSY;
        }
        val
    }

    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.0.inner.lock();
        inner.writes.push((off, val));
        let mut stored = val & !CM_PASSWORD;
        if off == 0x0f0 {
            // The generator's status bit, not a stored one.
            stored &= !CM_BUSY;
        }
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = stored,
            None => inner.regs.push((off, stored)),
        }
    }
}

/// A Pi 4 shaped register state at a fixture 54 MHz
/// oscillator (the rate the BCM2711 tree states for
/// `clk_osc`; a fixture input here, not a silicon claim):
///
/// - PLLC: ndiv 40, pdiv 1 → 2.16 GHz; PLLC_CORE0 div 4 →
///   540 MHz; VPU sourced from PLLC_CORE0 (src 5), divider
///   1.0 → 540 MHz.
/// - PLLD: ndiv 28, pdiv 1 → 1.512 GHz; PLLD_PER div 2 →
///   756 MHz; UART sourced from PLLD_PER (src 6), divider
///   15.75 → 48 MHz; EMMC2 sourced from PLLD_PER, divider
///   field 15482 (3.779…) → 200_140_641 Hz by the Linux
///   recalc (756 MHz << 8) / 967.
/// - TIMER sourced from the oscillator (src 1), divider
///   54.0 → 1 MHz.
/// - GP0 sourced from the oscillator, divider 2.0 → 27 MHz,
///   left disabled for the set_rate smoke.
fn pi4_model() -> Arc<Model> {
    let model = Model::new();
    // PLLC A2W ctrl: pdiv 1 (bits 12..14), ndiv 40.
    model.preset(0x1120, (1 << 12) | 40);
    // PLLC_CORE0 channel divider 4.
    model.preset(0x1620, 4);
    // CM_VPUCTL src 5 (pllc_core0), CM_VPUDIV 1.0.
    model.preset(0x008, 5);
    model.preset(0x00c, 1 << 12);
    // PLLD A2W ctrl: pdiv 1, ndiv 28.
    model.preset(0x1140, (1 << 12) | 28);
    // PLLD_PER channel divider 2.
    model.preset(0x1540, 2);
    // CM_UARTCTL src 6 (plld_per) + ENABLE|GATE (firmware
    // left it running), CM_UARTDIV 15.75 in 12.12.
    model.preset(0x0f0, 6 | CM_ENABLE | CM_GATE | CM_FRAC);
    model.preset(0x0f4, (15 << 12) | (3 << 10));
    // CM_EMMC2CTL src 6, CM_EMMC2DIV field 15482.
    model.preset(0x1d0, 6 | CM_ENABLE | CM_GATE | CM_FRAC);
    model.preset(0x1d4, 15482);
    // CM_TIMERCTL src 1 (osc), CM_TIMERDIV 54.0.
    model.preset(0x0e8, 1 | CM_ENABLE | CM_GATE);
    model.preset(0x0ec, 54 << 12);
    // CM_GP0CTL src 1, disabled; CM_GP0DIV 2.0.
    model.preset(0x070, 1);
    model.preset(0x074, 2 << 12);
    model
}

fn provider(model: &Arc<Model>, soc: Soc) -> CprmanProvider<Shared> {
    CprmanProvider::new(Shared(model.clone()), soc, Some(54_000_000))
}

fn rate(p: &CprmanProvider<Shared>, id: u32) -> Result<u64, ClockError> {
    narf_clk::ClockProvider::rate(p, &[id])
}

fn smoke_cprman_rates_pi4() -> TestResult {
    let model = pi4_model();
    let p = provider(&model, Soc::Bcm2711);
    // PLL and channel recalc.
    if rate(&p, 2) != Ok(2_160_000_000) {
        return TestResult::Fail("pllc rate from ndiv/pdiv");
    }
    if rate(&p, 8) != Ok(540_000_000) {
        return TestResult::Fail("pllc_core0 channel rate");
    }
    if rate(&p, 13) != Ok(756_000_000) {
        return TestResult::Fail("plld_per channel rate");
    }
    // The consumers that defer today: VPU (I2C/SPI core),
    // UART (PL011 uartclk — the divider the fixture
    // firmware programmed, reported, not assumed), EMMC2.
    if rate(&p, id::VPU) != Ok(540_000_000) {
        return TestResult::Fail("vpu rate");
    }
    if rate(&p, id::UART) != Ok(48_000_000) {
        return TestResult::Fail("uart rate from programmed divider");
    }
    if rate(&p, id::EMMC2) != Ok(200_140_641) {
        return TestResult::Fail("emmc2 rate");
    }
    if rate(&p, id::TIMER) != Ok(1_000_000) {
        return TestResult::Fail("timer rate from oscillator");
    }
    if rate(&p, id::PERI_IMAGE) != Ok(540_000_000) {
        return TestResult::Fail("peri_image rate is the vpu rate");
    }
    // SoC table discipline: no PLLH on BCM2711, no EMMC2 on
    // BCM2835, no invented ids.
    if rate(&p, 4) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("pllh must not resolve on bcm2711");
    }
    if rate(&p, 15) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("pllh_aux must not resolve on bcm2711");
    }
    let p2835 = provider(&model, Soc::Bcm2835);
    if rate(&p2835, id::EMMC2) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("emmc2 must not resolve on bcm2835");
    }
    if rate(&p, 999) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("unknown id must be refused");
    }
    if narf_clk::ClockProvider::rate(&p, &[]) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("empty specifier must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_cprman", smoke_cprman_rates_pi4);

fn smoke_cprman_rate_unknown_parents() -> TestResult {
    let model = pi4_model();
    // UART re-sourced to gnd (src 0): no statable rate.
    model.preset(0x0f0, CM_ENABLE | CM_GATE);
    let p = provider(&model, Soc::Bcm2711);
    if rate(&p, id::UART) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("gnd parent must be RateUnknown");
    }
    // UART re-sourced to pllh_aux (src 7) on BCM2711.
    model.preset(0x0f0, 7 | CM_ENABLE | CM_GATE);
    if rate(&p, id::UART) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("pllh parent on bcm2711 must be RateUnknown");
    }
    // No oscillator stated by the tree: nothing derives.
    let p_no_osc = CprmanProvider::new(Shared(model.clone()), Soc::Bcm2711, None);
    model.preset(0x0f0, 6 | CM_ENABLE | CM_GATE);
    if rate(&p_no_osc, id::UART) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("unstated oscillator must be RateUnknown");
    }
    // A zero divider field is not a rate.
    model.preset(0x0f4, 0);
    if rate(&p, id::UART) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("zero divider must be RateUnknown");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/bcm2835_cprman",
    smoke_cprman_rate_unknown_parents
);

fn smoke_cprman_predivider_bcm2835_only() -> TestResult {
    let model = Model::new();
    // PLLA at a fixture 19.2 MHz oscillator: ndiv 50, pdiv
    // 1, ANA1 predivider bit set. BCM2835 doubles to
    // 1.92 GHz; BCM2711 must not read the repurposed bit.
    model.preset(0x1100, (1 << 12) | 50);
    model.preset(0x1010 + 4, FB_PREDIV_DEFAULT);
    let p2835 = CprmanProvider::new(Shared(model.clone()), Soc::Bcm2835, Some(19_200_000));
    if rate(&p2835, 0) != Ok(1_920_000_000) {
        return TestResult::Fail("bcm2835 predivider doubles ndiv");
    }
    let p2711 = CprmanProvider::new(Shared(model.clone()), Soc::Bcm2711, Some(19_200_000));
    if rate(&p2711, 0) != Ok(960_000_000) {
        return TestResult::Fail("bcm2711 must ignore the predivider bit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/bcm2835_cprman",
    smoke_cprman_predivider_bcm2835_only
);

fn smoke_cprman_gating() -> TestResult {
    use narf_clk::ClockProvider as _;
    let model = pi4_model();
    let p = provider(&model, Soc::Bcm2711);
    // Prepare GP0 (disabled in the fixture): ENABLE|GATE set
    // with the password, source preserved.
    if p.prepare(&[id::GP0]).is_err() {
        return TestResult::Fail("gp0 prepare");
    }
    let writes = model.writes();
    if writes.last() != Some(&(0x070, CM_PASSWORD | 1 | CM_ENABLE | CM_GATE)) {
        return TestResult::Fail("gp0 prepare write carries password+enable+gate");
    }
    // Unprepare clears ENABLE and waits out BUSY. A running generator
    // reads as busy, and the read-modify-write puts that bit back as
    // Linux's does.
    model.inner.lock().uart_busy_reads = 3;
    p.unprepare(&[id::UART]);
    let writes = model.writes();
    if writes.last() != Some(&(0x0f0, CM_PASSWORD | 6 | CM_BUSY | CM_GATE | CM_FRAC)) {
        return TestResult::Fail("uart unprepare clears enable only");
    }
    if model.inner.lock().uart_busy_reads != 0 {
        return TestResult::Fail("uart unprepare did not wait out BUSY");
    }
    // Critical clocks are never gated off: VPU and GP1
    // unprepare write nothing.
    let before = model.writes().len();
    p.unprepare(&[id::VPU]);
    p.unprepare(&[39]); // gp1
    p.unprepare(&[11]); // pllc_per channel
    if model.writes().len() != before {
        return TestResult::Fail("critical clocks must not be gated off");
    }
    // peri_image gate bit through enable/disable.
    if p.enable(&[id::PERI_IMAGE]).is_err() {
        return TestResult::Fail("peri_image enable");
    }
    if model.writes().last() != Some(&(CM_PERIICTL, CM_PASSWORD | CM_GATE)) {
        return TestResult::Fail("peri_image enable sets gate bit");
    }
    p.disable(&[id::PERI_IMAGE]);
    if model.writes().last() != Some(&(CM_PERIICTL, CM_PASSWORD)) {
        return TestResult::Fail("peri_image disable clears gate bit");
    }
    // Channel prepare clears disable+hold (plla_per: a2w
    // 0x1500 bit 8, cm 0x104 hold bit 7).
    model.preset(0x1500, (1 << 8) | 2);
    model.preset(0x104, 1 << 7);
    if p.prepare(&[6]).is_err() {
        return TestResult::Fail("plla_per prepare");
    }
    let writes = model.writes();
    if writes[writes.len() - 2] != (0x1500, CM_PASSWORD | 2)
        || writes[writes.len() - 1] != (0x104, CM_PASSWORD)
    {
        return TestResult::Fail("channel prepare clears disable then hold");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_cprman", smoke_cprman_gating);

fn smoke_cprman_set_rate() -> TestResult {
    use narf_clk::ClockProvider as _;
    let model = pi4_model();
    let p = provider(&model, Soc::Bcm2711);
    // GP0 is disabled and oscillator-sourced: 54 MHz / 4 =
    // 13.5 MHz programs divider 4.0, no FRAC.
    if p.set_rate(&[id::GP0], 13_500_000) != Ok(13_500_000) {
        return TestResult::Fail("gp0 set_rate achieved rate");
    }
    let writes = model.writes();
    if writes[writes.len() - 1] != (0x074, CM_PASSWORD | (4 << 12)) {
        return TestResult::Fail("gp0 divider programmed");
    }
    // Fractional: 54 MHz to 20 MHz is divider 2.7; the
    // achieved rate is the recalc of the clamped field,
    // and FRAC is set.
    let achieved = p.set_rate(&[id::GP0], 20_000_000);
    if achieved != Ok(20_000_361) {
        return TestResult::Fail("gp0 fractional set_rate achieved rate");
    }
    // An enabled generator is refused, not glitched.
    if p.set_rate(&[id::UART], 48_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("enabled generator set_rate must be refused");
    }
    // PLL/channel rates are firmware-owned.
    if p.set_rate(&[2], 2_000_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("pll set_rate must be refused");
    }
    if p.set_rate(&[13], 750_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("channel set_rate must be refused");
    }
    // round_rate answers without writing.
    let before = model.writes().len();
    if p.round_rate(&[id::GP0], 13_500_000) != Ok(13_500_000) || model.writes().len() != before {
        return TestResult::Fail("round_rate must not write");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_cprman", smoke_cprman_set_rate);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Pi 4 shaped tree: CPRMAN under `/soc` behind `ranges`,
/// oscillator a fixed clock the tree states, a consumer
/// naming the CPRMAN by phandle.
fn pi_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let cprman_reg = be(&[0x7e10_1000, 0x2000]);
    let cprman_phandle = be(&[0xc001]);
    let osc_phandle = be(&[0xc002]);
    let osc_hz = be(&[54_000_000]);
    let cprman_clocks = be(&[0xc002]);
    let soc_children = [TreeNode {
        name: "cprman@7e101000",
        props: &[
            ("compatible", b"brcm,bcm2711-cprman\0"),
            ("reg", &cprman_reg[..]),
            ("#clock-cells", &one[..]),
            ("phandle", &cprman_phandle[..]),
            ("clocks", &cprman_clocks[..]),
            ("clock-names", b"osc\0"),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "clk-osc",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &osc_hz[..]),
                    ("phandle", &osc_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "soc",
                props: &[
                    ("#address-cells", &one[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", &soc_ranges[..]),
                ],
                children: &soc_children,
            },
        ],
    )
}

fn smoke_cprman_dt_parse_pi4() -> TestResult {
    let blob = pi_tree();
    let node = match find_dt(&blob) {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("pi4 cprman node must parse"),
    };
    if node.path != "/soc/cprman@7e101000"
        || node.reg != 0xfe10_1000
        || node.reg_size != 0x2000
        || node.phandle != 0xc001
        || node.soc != Soc::Bcm2711
        || node.osc != Some((0xc002, Vec::new()))
    {
        return TestResult::Fail("pi4 cprman dt fields");
    }
    // Registration through the framework: a consumer lookup
    // by (phandle, id) resolves and prepare/enables, the
    // exact path PL011/I2C/SPI/SDHCI take.
    let model = pi4_model();
    narf_clk::register_provider(node.phandle, Arc::new(provider(&model, Soc::Bcm2711)));
    let uart = match narf_clk::lookup(node.phandle, &[id::UART]) {
        Ok(clock) => clock,
        Err(_) => return TestResult::Fail("consumer lookup must resolve"),
    };
    if uart.prepare_enable().is_err() || uart.rate() != Ok(48_000_000) {
        return TestResult::Fail("consumer prepare_enable + rate");
    }
    uart.disable_unprepare();
    narf_clk::unregister_provider(node.phandle);
    if narf_clk::lookup(node.phandle, &[id::UART]).is_ok() {
        return TestResult::Fail("unregistered provider must defer again");
    }
    // A tree without the node declines cleanly.
    let bare = build_rooted(&[], &[]);
    if find_dt(&bare) != Err(DtError::NotFound) {
        return TestResult::Fail("missing node must be NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_cprman", smoke_cprman_dt_parse_pi4);
