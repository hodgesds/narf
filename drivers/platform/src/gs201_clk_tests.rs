// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: GS201/GS101 CMU rate recalculation,
//! gating and divider register programs against a register
//! model, the vendor node's never-gate contract, and DT
//! discovery against panther-shaped and mainline-shaped
//! trees. Register values are fixture inputs programmed the
//! way firmware might leave them — nothing here asserts what
//! real silicon runs at.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_clk::{ClockError, ClockProvider as _};
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A CMU register model: sparse word store, every write
/// logged for the gating assertions.
#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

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
}

impl Model {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn preset(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = val,
            None => inner.regs.push((off, val)),
        }
    }

    fn get(&self, off: usize) -> u32 {
        self.inner
            .lock()
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn writes(&self) -> Vec<(usize, u32)> {
        self.inner.lock().writes.clone()
    }
}

struct Shared(Arc<Model>);

impl CmuIo for Shared {
    fn read32(&self, off: usize) -> u32 {
        self.0.get(off)
    }

    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.0.inner.lock();
        inner.writes.push((off, val));
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = val,
            None => inner.regs.push((off, val)),
        }
    }
}

const OSC_HZ: u64 = 24_576_000;

fn top_provider(model: &Arc<Model>) -> CmuProvider<Shared> {
    CmuProvider::new(
        Shared(model.clone()),
        CmuKind::Top,
        vec![ParentClock::fixed("oscclk", OSC_HZ)],
    )
}

/// CMU_TOP model: shared0 PLL at mdiv=100, pdiv=2, sdiv=1
/// (24.576 MHz * 100 / 4 = 614.4 MHz), its mux selecting the
/// PLL, misc_bus mux selecting shared0_div4.
fn top_model() -> Arc<Model> {
    let model = Model::new();
    // PLL_CON3_PLL_SHARED0: mdiv 100 << 16 | pdiv 2 << 8 | sdiv 1
    model.preset(0x010c, (100 << 16) | (2 << 8) | 1);
    // PLL_CON0_PLL_SHARED0 mux field (bit 4): select PLL.
    model.preset(0x0100, 1 << 4);
    // MUX_CLKCMU_MISC_BUS (0x10cc): index 0 = shared0_div4.
    model.preset(0x10cc, 0);
    model
}

fn smoke_gs201_top_rates() -> TestResult {
    let model = top_model();
    let p = top_provider(&model);
    // fout_shared0_pll = 614.4 MHz.
    if p.rate(&[1]) != Ok(614_400_000) {
        return TestResult::Fail("shared0 PLL rate from CON3");
    }
    // mout_pll_shared0 follows the mux to the PLL.
    if p.rate(&[6]) != Ok(614_400_000) {
        return TestResult::Fail("pll mux rate");
    }
    // dout_cmu_shared0_div2: field 0 -> /1 of mout.
    if p.rate(&[142]) != Ok(614_400_000) {
        return TestResult::Fail("shared0_div2 field 0");
    }
    // Program div2 field 1 -> /2 = 307.2 MHz; div4 is /1 of
    // div2, misc_bus mux picks div4, gate passes it through,
    // dout_cmu_misc_bus field 3 -> /4 = 76.8 MHz.
    model.preset(0x1900, 1);
    model.preset(0x18c0, 3);
    if p.rate(&[126]) != Ok(76_800_000) {
        return TestResult::Fail("misc_bus divider chain");
    }
    if p.rate(&[209]) != Ok(307_200_000) {
        return TestResult::Fail("misc_bus gate rate");
    }
    // dout_cmu_otp is oscclk / 8.
    if p.rate(&[128]) != Ok(OSC_HZ / 8) {
        return TestResult::Fail("otp fixed factor");
    }
    // Unknown id and malformed specifier refuse.
    if p.rate(&[999]) != Err(ClockError::InvalidSpecifier)
        || p.rate(&[]) != Err(ClockError::InvalidSpecifier)
        || p.rate(&[1, 2]) != Err(ClockError::InvalidSpecifier)
    {
        return TestResult::Fail("invalid specifiers refuse");
    }
    // A PLL with pdiv 0 states no rate.
    model.preset(0x014c, 100 << 16);
    if p.rate(&[2]) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("pdiv 0 is RateUnknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_top_rates);

fn smoke_gs201_top_gating_ignore_unused() -> TestResult {
    let model = top_model();
    let p = top_provider(&model);
    // Enable gout_cmu_misc_bus (209): gate bit 21 at 0x20e8,
    // parent chain has no other gate to set.
    if p.enable(&[209]).is_err() {
        return TestResult::Fail("enable misc_bus gate");
    }
    if model.get(0x20e8) != 1 << GATE_BIT {
        return TestResult::Fail("gate bit set");
    }
    // Default policy: disable/unprepare never gate.
    p.disable(&[209]);
    p.unprepare(&[209]);
    if model.get(0x20e8) != 1 << GATE_BIT {
        return TestResult::Fail("ignore-unused keeps gate on");
    }
    // Enabling an unknown id refuses and writes nothing.
    let writes = model.writes().len();
    if p.enable(&[999]) != Err(ClockError::InvalidSpecifier) || model.writes().len() != writes {
        return TestResult::Fail("unknown enable refuses, no writes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_clk",
    smoke_gs201_top_gating_ignore_unused
);

fn smoke_gs201_is_running_reads_back() -> TestResult {
    let model = top_model();
    let p = top_provider(&model);
    // PLL enable bit clear in CON3: PLL, its mux and the
    // misc_bus gate chain all report not running, even with
    // the gate bit preset by "firmware".
    model.preset(0x20e8, 1 << GATE_BIT);
    if p.is_running(&[1]) || p.is_running(&[6]) || p.is_running(&[209]) {
        return TestResult::Fail("pll off means chain not running");
    }
    // Firmware left the PLL on: chain reports running, and
    // reading state wrote nothing.
    let writes = model.writes().len();
    model.preset(0x010c, (1 << PLL_ENABLE_BIT) | (100 << 16) | (2 << 8) | 1);
    if !p.is_running(&[1]) || !p.is_running(&[6]) || !p.is_running(&[209]) {
        return TestResult::Fail("pll+gate on means running");
    }
    if model.writes().len() != writes {
        return TestResult::Fail("is_running writes nothing");
    }
    // Gate bit clear: gate off even though its parent runs.
    model.preset(0x20e8, 0);
    if p.is_running(&[209]) {
        return TestResult::Fail("gate bit clear means not running");
    }
    // Unknown/malformed specifiers cannot be stated.
    if p.is_running(&[999]) || p.is_running(&[]) || p.is_running(&[1, 2]) {
        return TestResult::Fail("unknown is_running is false");
    }
    // Vendor ids: ACPM-owned state, never stated.
    let vendor = VendorProvider {
        acpm_ipc_channel: Some(0),
    };
    if vendor.is_running(&[1]) {
        return TestResult::Fail("vendor is_running unstated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_clk",
    smoke_gs201_is_running_reads_back
);

fn smoke_gs201_gate_known_unused_opt_in() -> TestResult {
    let model = top_model();
    let p = top_provider(&model).with_policy(UnusedPolicy::GateKnownUnused);
    // A gate firmware left on that we never enabled is not
    // ours to gate, even under the opt-in.
    model.preset(0x20e8, 1 << GATE_BIT);
    p.disable(&[209]);
    if model.get(0x20e8) != 1 << GATE_BIT {
        return TestResult::Fail("never gate a clock we did not enable");
    }
    // Once we enable it, disable may gate it.
    if p.enable(&[209]).is_err() {
        return TestResult::Fail("enable for opt-in");
    }
    p.disable(&[209]);
    if model.get(0x20e8) != 0 {
        return TestResult::Fail("opt-in gates known enabled gate");
    }
    // Unknown ids never gate under any policy.
    let writes = model.writes().len();
    p.disable(&[999]);
    if model.writes().len() != writes {
        return TestResult::Fail("unknown disable writes nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_clk",
    smoke_gs201_gate_known_unused_opt_in
);

fn smoke_gs201_divider_set_rate() -> TestResult {
    let model = top_model();
    let p = top_provider(&model);
    // dout_cmu_misc_bus parent is 614.4 MHz (div2 field 0).
    // Ask 100 MHz: closest divisor is 6 -> 102.4 MHz, field 5.
    // Unrelated bits in the divider register are preserved.
    model.preset(0x18c0, 0x8000_0000);
    if p.round_rate(&[126], 100_000_000) != Ok(102_400_000) {
        return TestResult::Fail("divider round_rate");
    }
    if model.get(0x18c0) != 0x8000_0000 {
        return TestResult::Fail("round_rate writes nothing");
    }
    if p.set_rate(&[126], 100_000_000) != Ok(102_400_000) {
        return TestResult::Fail("divider set_rate");
    }
    if model.get(0x18c0) != 0x8000_0005 {
        return TestResult::Fail("divider field written, bits preserved");
    }
    if p.rate(&[126]) != Ok(102_400_000) {
        return TestResult::Fail("rate after set_rate");
    }
    // Non-divider set_rate refuses.
    if p.set_rate(&[209], 100_000_000) != Err(ClockError::Unsupported)
        || p.set_rate(&[1], 100_000_000) != Err(ClockError::Unsupported)
    {
        return TestResult::Fail("gate/pll set_rate unsupported");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_divider_set_rate);

fn smoke_gs201_apm_rates_and_critical() -> TestResult {
    let model = Model::new();
    // func mux selects mout_apm_funcsrc (field bit4 = 1);
    // funcsrc mux selects pll_alv_div4_apm (field bit3 = 1
    // is index 1 of the 1-bit field as Linux declares it).
    model.preset(0x1000, 1 << 4);
    model.preset(0x1004, 1 << 3);
    let p = CmuProvider::new(
        Shared(model.clone()),
        CmuKind::Apm,
        vec![ParentClock::fixed("oscclk", OSC_HZ)],
    )
    .with_policy(UnusedPolicy::GateKnownUnused);
    // gout_apm_func = 196.608 MHz fixed-rate parent.
    if p.rate(&[11]) != Ok(196_608_000) {
        return TestResult::Fail("apm func rate");
    }
    // dout_apm_usi0_uart field 0 -> /1.
    if p.rate(&[4]) != Ok(196_608_000) {
        return TestResult::Fail("apm usi divider");
    }
    // CLK_IS_CRITICAL gate (65) never gates, even opt-in and
    // even after we enabled it.
    if p.enable(&[65]).is_err() {
        return TestResult::Fail("enable critical gate");
    }
    if model.get(0x20f0) & (1 << GATE_BIT) == 0 {
        return TestResult::Fail("critical gate bit set");
    }
    p.disable(&[65]);
    if model.get(0x20f0) & (1 << GATE_BIT) == 0 {
        return TestResult::Fail("critical gate never gated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_clk",
    smoke_gs201_apm_rates_and_critical
);

fn smoke_gs201_misc_rates() -> TestResult {
    let model = Model::new();
    // bus_user mux selects dout_cmu_misc_bus (bit4 = 1);
    // sss_user mux selects oscclk (bit4 = 0).
    model.preset(0x0600, 1 << 4);
    model.preset(0x0610, 0);
    // dout_misc_busp field 1 -> /2.
    model.preset(0x1800, 1);
    let p = CmuProvider::new(
        Shared(model.clone()),
        CmuKind::Misc,
        vec![
            ParentClock::fixed("oscclk", OSC_HZ),
            ParentClock::fixed("dout_cmu_misc_bus", 307_200_000),
            ParentClock::fixed("dout_cmu_misc_sss", 153_600_000),
        ],
    );
    // wdt_cluster0 pclk gate (72) = busp = 153.6 MHz.
    if p.rate(&[72]) != Ok(153_600_000) {
        return TestResult::Fail("misc wdt gate rate");
    }
    // Enabling it sets bit 21 at 0x2108.
    if p.enable(&[72]).is_err() || model.get(0x2108) != 1 << GATE_BIT {
        return TestResult::Fail("misc wdt gate enable");
    }
    // Id 13 has a gate register but no stated parent.
    if p.rate(&[13]) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("parentless misc gate rate unknown");
    }
    if p.enable(&[13]).is_err() || model.get(0x201c) != 1 << GATE_BIT {
        return TestResult::Fail("parentless misc gate still enables");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_misc_rates);

fn smoke_gs201_vendor_never_gates() -> TestResult {
    let p = VendorProvider {
        acpm_ipc_channel: Some(0),
    };
    // Vendor ids from the panther DTB (watchdog gate 1254,
    // UFS gate 665) resolve but state no rate.
    for id in [1u32, 665, 1254, 1419] {
        if p.rate(&[id]) != Err(ClockError::RateUnknown)
            || p.prepare(&[id]).is_err()
            || p.enable(&[id]).is_err()
        {
            return TestResult::Fail("vendor id resolves, rate unknown");
        }
        p.disable(&[id]);
        p.unprepare(&[id]);
    }
    if p.set_rate(&[665], 100_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("vendor set_rate unsupported");
    }
    if p.rate(&[]) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("vendor malformed specifier");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_vendor_never_gates);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Panther-shaped tree: stock vendor node + fixed clocks.
fn vendor_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let reg = be(&[0, 0x1e08_0000, 0x8000]);
    let phandle = be(&[116]);
    let acpm = be(&[0]);
    let osc_reg = be(&[24_576_000]);
    let osc_phandle = be(&[7]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "ext_24_5m",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &osc_reg[..]),
                    ("phandle", &osc_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@1e080000",
                props: &[
                    ("compatible", b"samsung,gs201-clock\0"),
                    ("reg", &reg[..]),
                    ("#clock-cells", &one[..]),
                    ("acpm-ipc-channel", &acpm[..]),
                    ("phandle", &phandle[..]),
                ],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_dt_vendor_parse() -> TestResult {
    let blob = vendor_tree();
    let nodes = find_dt(&blob);
    if nodes.len() != 1 {
        return TestResult::Fail("one vendor node");
    }
    let node = match &nodes[0].1 {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("vendor node parses"),
    };
    if node.path != "/clock-controller@1e080000"
        || node.reg != 0x1e08_0000
        || node.reg_size != 0x8000
        || node.phandle != 116
        || node.kind != CmuKind::Vendor
        || node.acpm_ipc_channel != Some(0)
    {
        return TestResult::Fail("vendor node fields");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_dt_vendor_parse);

/// Mainline-shaped tree: CMU_TOP + CMU_MISC with named
/// parents, plus a malformed CMU_APM (window too small).
fn mainline_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let osc_hz = be(&[24_576_000]);
    let osc_phandle = be(&[7]);
    let top_reg = be(&[0, 0x1e08_0000, 0x8000]);
    let top_phandle = be(&[10]);
    let top_clocks = be(&[7]);
    let misc_reg = be(&[0, 0x1001_0000, 0x8000]);
    let misc_phandle = be(&[11]);
    // misc parents: oscclk, bus = top dout_cmu_misc_bus (126)
    let misc_clocks = be(&[7, 10, 126]);
    let apm_reg = be(&[0, 0x1740_0000, 0x1000]);
    let apm_phandle = be(&[12]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "ext_24_5m",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &osc_hz[..]),
                    ("phandle", &osc_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@1e080000",
                props: &[
                    ("compatible", b"google,gs201-cmu-top\0"),
                    ("reg", &top_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("clocks", &top_clocks[..]),
                    ("clock-names", b"oscclk\0"),
                    ("phandle", &top_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@10010000",
                props: &[
                    ("compatible", b"google,gs101-cmu-misc\0"),
                    ("reg", &misc_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("clocks", &misc_clocks[..]),
                    ("clock-names", b"oscclk\0bus\0"),
                    ("phandle", &misc_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@17400000",
                props: &[
                    ("compatible", b"google,gs101-cmu-apm\0"),
                    ("reg", &apm_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("phandle", &apm_phandle[..]),
                ],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_dt_mainline_parse() -> TestResult {
    let blob = mainline_tree();
    let nodes = find_dt(&blob);
    if nodes.len() != 3 {
        return TestResult::Fail("three cmu nodes");
    }
    let top = match &nodes[0].1 {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("top parses"),
    };
    if top.kind != CmuKind::Top
        || top.reg != 0x1e08_0000
        || top.parents.len() != 1
        || top.parents[0].name != "oscclk"
    {
        return TestResult::Fail("top fields and osc parent");
    }
    let misc = match &nodes[1].1 {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("misc parses"),
    };
    if misc.kind != CmuKind::Misc
        || misc.parents.len() != 2
        || misc.parents[1].name != "dout_cmu_misc_bus"
    {
        return TestResult::Fail("misc bus parent mapped");
    }
    // APM window 0x1000 < REG_WINDOW_MIN refuses.
    if nodes[2].1 != Err(DtError::BadReg) {
        return TestResult::Fail("small apm window refuses");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_dt_mainline_parse);

fn smoke_gs201_table_shapes() -> TestResult {
    // Ids are dense and unique per table (google,gs101.h).
    for (kind, count) in [(CmuKind::Top, 223), (CmuKind::Apm, 71), (CmuKind::Misc, 74)] {
        let clocks = kind.clocks();
        if clocks.len() != count {
            return TestResult::Fail("table size");
        }
        for (i, desc) in clocks.iter().enumerate() {
            if desc.id != (i + 1) as u32 {
                return TestResult::Fail("ids dense from 1");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_table_shapes);

fn smoke_gs201_leaf_never_gates() -> TestResult {
    for kind in [
        CmuKind::Peric0,
        CmuKind::Peric1,
        CmuKind::Hsi0,
        CmuKind::Hsi2,
        CmuKind::Dpu,
    ] {
        let p = LeafProvider {
            kind,
            parents: vec![
                ParentClock::fixed("oscclk", 24_576_000),
                ParentClock::fixed("bus", 200_000_000),
            ],
            hwacg: HwacgSeam {
                sysreg_phandle: Some(0x88),
            },
        };
        for id in [0u32, 1, 42, 10_000] {
            if p.rate(&[id]) != Err(ClockError::RateUnknown)
                || p.prepare(&[id]).is_err()
                || p.enable(&[id]).is_err()
            {
                return TestResult::Fail("leaf id resolves, rate unknown");
            }
            p.disable(&[id]);
            p.unprepare(&[id]);
        }
        if p.set_rate(&[1], 100_000_000) != Err(ClockError::Unsupported)
            || p.rate(&[]) != Err(ClockError::InvalidSpecifier)
        {
            return TestResult::Fail("leaf set_rate/malformed refuse");
        }
        if p.parent_rate("bus") != Ok(200_000_000)
            || p.parent_rate("ip") != Err(ClockError::RateUnknown)
        {
            return TestResult::Fail("leaf parent rates by binding name");
        }
        // Descriptor evidence: GS101 bases on record,
        // GS201 table unproven, gating refused.
        let evidence = match p.descriptor_evidence() {
            Some(evidence) => evidence,
            None => return TestResult::Fail("leaf evidence present"),
        };
        if evidence.gs201_descriptor_proven || evidence.may_gate {
            return TestResult::Fail("leaf gating stays refused");
        }
        // HWACG: sysreg presence is not register evidence.
        if p.hwacg.request_auto() != Err(HwacgError::NoRegisterEvidence)
            || p.hwacg.request_manual() != Err(HwacgError::NoRegisterEvidence)
        {
            return TestResult::Fail("hwacg refuses without evidence");
        }
    }
    let bare = HwacgSeam {
        sysreg_phandle: None,
    };
    if bare.request_auto() != Err(HwacgError::MissingSysreg) {
        return TestResult::Fail("hwacg without sysreg refuses");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_leaf_never_gates);

/// Leaf-shaped tree: PERIC0 with sysreg, HSI2 without
/// (refused), DPU with unnamed parents in binding order.
fn leaf_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let osc_hz = be(&[24_576_000]);
    let osc_phandle = be(&[7]);
    let top_phandle = be(&[10]);
    let peric_reg = be(&[0, 0x1080_0000, 0x8000]);
    let peric_phandle = be(&[20]);
    let peric_sysreg = be(&[0x72]);
    let peric_clocks = be(&[7, 10, 126, 10, 127]);
    let hsi2_reg = be(&[0, 0x1440_0000, 0x8000]);
    let hsi2_phandle = be(&[21]);
    let dpu_reg = be(&[0, 0x1c20_0000, 0x8000]);
    let dpu_phandle = be(&[22]);
    let dpu_sysreg = be(&[0x73]);
    let dpu_clocks = be(&[7, 10, 130]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "ext_24_5m",
                props: &[
                    ("compatible", b"fixed-clock\0"),
                    ("#clock-cells", &zero[..]),
                    ("clock-frequency", &osc_hz[..]),
                    ("phandle", &osc_phandle[..]),
                ],
                children: &[],
            },
            // The leaves refer to CMU_TOP with one clock ID per specifier.
            // Its provider cells are needed even without probing CMU_TOP.
            TreeNode {
                name: "cmu-top",
                props: &[("#clock-cells", &one[..]), ("phandle", &top_phandle[..])],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@10800000",
                props: &[
                    ("compatible", b"google,gs101-cmu-peric0\0"),
                    ("reg", &peric_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("clocks", &peric_clocks[..]),
                    ("clock-names", b"oscclk\0bus\0ip\0"),
                    ("samsung,sysreg", &peric_sysreg[..]),
                    ("phandle", &peric_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@14400000",
                props: &[
                    ("compatible", b"google,gs201-cmu-hsi2\0"),
                    ("reg", &hsi2_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("phandle", &hsi2_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@1c200000",
                props: &[
                    ("compatible", b"google,gs201-cmu-dpu\0"),
                    ("reg", &dpu_reg[..]),
                    ("#clock-cells", &one[..]),
                    ("clocks", &dpu_clocks[..]),
                    ("samsung,sysreg", &dpu_sysreg[..]),
                    ("phandle", &dpu_phandle[..]),
                ],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_dt_leaf_parse() -> TestResult {
    let nodes = find_dt(&leaf_tree());
    if nodes.len() != 3 {
        return TestResult::Fail("three leaf nodes");
    }
    let peric = match &nodes[0].1 {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("peric0 parses"),
    };
    if peric.kind != CmuKind::Peric0
        || peric.sysreg_phandle != Some(0x72)
        || peric.parents.len() != 3
        || peric.parents[1] != ParentClock::dt("bus".into(), 10, vec![126])
        || peric.parents[2] != ParentClock::dt("ip".into(), 10, vec![127])
    {
        return TestResult::Fail("peric0 fields and parents");
    }
    // Leaf CMU without samsung,sysreg refuses.
    if nodes[1].1 != Err(DtError::MissingSysreg) {
        return TestResult::Fail("hsi2 without sysreg refuses");
    }
    let dpu = match &nodes[2].1 {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("dpu parses"),
    };
    if dpu.kind != CmuKind::Dpu
        || dpu.parents.len() != 2
        || dpu.parents[0].name != "oscclk"
        || dpu.parents[1] != ParentClock::dt("bus".into(), 10, vec![130])
    {
        return TestResult::Fail("dpu unnamed parents in binding order");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_clk", smoke_gs201_dt_leaf_parse);

fn smoke_gs201_leaf_evidence_bases() -> TestResult {
    // Upstream gs101.dtsi leaf bases (evidence for GS101
    // only; see leaf_descriptor_evidence).
    for (kind, cmu, sysreg) in [
        (CmuKind::Peric0, 0x1080_0000, 0x1082_0000),
        (CmuKind::Peric1, 0x10c0_0000, 0x10c2_0000),
        (CmuKind::Hsi0, 0x1100_0000, 0x1102_0000),
        (CmuKind::Hsi2, 0x1440_0000, 0x1442_0000),
        (CmuKind::Dpu, 0x1c00_0000, 0x1c02_0000),
    ] {
        let evidence = match leaf_descriptor_evidence(kind) {
            Some(evidence) => evidence,
            None => return TestResult::Fail("leaf evidence"),
        };
        if evidence.gs101_cmu_base != cmu
            || evidence.gs101_sysreg_base != sysreg
            || evidence.gs201_descriptor_proven
            || evidence.may_gate
        {
            return TestResult::Fail("leaf evidence fields");
        }
    }
    for kind in [CmuKind::Top, CmuKind::Apm, CmuKind::Misc, CmuKind::Vendor] {
        if leaf_descriptor_evidence(kind).is_some() {
            return TestResult::Fail("non-leaf has no leaf evidence");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_clk",
    smoke_gs201_leaf_evidence_bases
);
