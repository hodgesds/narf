// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
//
// Fixture values are the Pixel 7 (panther) factory-image DT:
// `gs201-1.dtb` base tree with the panther MP overlay
// (fragment@36 → `pcie_1`) applied, as parsed in the M0 audit
// (programme tracker #5676). No vendor source, no device.

//! Fixture tests for the GS201 PCIe host model (#5689): the
//! panther ch1 node shape, channel-matched SysMMU association,
//! seam-gated start, mandatory-translation DMA authorisation,
//! INTx/MSI planning, the link-training state machine, the
//! restricted-pool/BAR ledgers, config-seam bounds, and the
//! failure-classification mapping for every refusal.

extern crate alloc;

use super::{
    assess_start, authorize_dma, config_read32, config_write32, enumerate_endpoint, interrupt_plan,
    parse_node, parse_sysmmu, BarWindow, Error, FailureClass, Host, InterruptPlan, Ledger,
    LinkMachine, LinkObservation, LinkState, MemWindow, RestrictedPool, SeamVerdict, Seams, Supply,
    SysMmuUnit, TeardownReport, UnknownConfigSeam, UnprovidedSeams, WindowKind, PANTHER_CH1_ELBI,
    PANTHER_CH1_INTX_SPI, PANTHER_CH1_RANGES_BASE, PANTHER_CH1_RANGES_SIZE,
    PANTHER_CH1_SYSMMU_BASE, PANTHER_CH1_SYSMMU_SPI,
};
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_io::iommu::IommuMode;
use narf_kernel_test::{kernel_test_in, TestResult};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Knobs for negative fixtures; defaults are the panther shape.
#[derive(Copy, Clone)]
struct Shape {
    status: &'static [u8],
    use_sysmmu: &'static [u8],
    use_msi: &'static [u8],
    lanes: u32,
    speed: u32,
    reg_names: &'static [u8],
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            status: b"okay\0",
            use_sysmmu: b"true\0",
            use_msi: b"false\0",
            lanes: 1,
            speed: 2,
            reg_names: b"elbi\0udbg\0phy\0sysreg\0dbi\0pcs\0config\0ia\0",
        }
    }
}

/// Panther-shaped tree: GIC (phandle 1), the two S2MPG13 PCIE1
/// regulator nodes (phandles 0x35/0x36 as in the overlay), both
/// PCIe channels and both pcie-sysmmu units. Channel 0 is the
/// modem link (Gen3 x2, `use-msi` true); channel 1 is Wi-Fi
/// (Gen2 x1 after the overlay, `use-msi` false).
fn panther_tree(shape: Shape) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let three = be(&[3]);
    let zero = be(&[0]);

    // ch1 reg windows [image]: elbi/udbg/phy/sysreg/dbi/pcs/config/ia.
    let reg1 = be(&[
        0,
        0x1452_0000,
        0x2000, //
        0,
        0x1456_0000,
        0xd000, //
        0,
        0x1455_0000,
        0x2000, //
        0,
        0x1442_0000,
        0x2000, //
        0,
        0x1480_0000,
        0x30_1000, //
        0,
        0x1454_0000,
        0x1000, //
        0,
        0x60ff_e000,
        0x2000, //
        0,
        0x1450_0000,
        0x1000,
    ]);
    let ranges1 = be(&[0x8200_0000, 0, 0x6000_0000, 0, 0x6000_0000, 0, 0x00ff_0000]);
    let interrupts1 = be(&[
        0, 0x1ac, 4, 0, 0x1ad, 4, 0, 0x1ae, 4, 0, 0x1af, 4, 0, 0x1b0, 4, 0, 0x1b1, 4,
    ]);
    let int_map1 = be(&[0, 0, 0, 0, 1, 0, 0x1ac, 4]);
    let int_mask1 = be(&[0, 0, 0, 0]);
    let ch1 = be(&[1]);
    let lanes = be(&[shape.lanes]);
    let speed = be(&[shape.speed]);
    let ip_ver = be(&[0x98_4500]);
    let ep_type = be(&[1]);
    let gpios1 = be(&[0x190, 0, 1]);
    let wlan_gpio = be(&[0x190, 4, 1]);
    let pinctrl1 = be(&[0x191, 0x192]);
    let syscon = be(&[0xf3]);
    let pmu_offset = be(&[0x3ec4]);
    let vreg1 = be(&[0x35]);
    let vreg2 = be(&[0x36]);

    // ch0 (modem) minimal-but-valid shape.
    let reg0 = be(&[
        0,
        0x1192_0000,
        0x2000, //
        0,
        0x1196_0000,
        0xd000, //
        0,
        0x1195_0000,
        0x2000, //
        0,
        0x1182_0000,
        0x2000, //
        0,
        0x11c0_0000,
        0x30_1000, //
        0,
        0x1194_0000,
        0x1000, //
        0,
        0x40ff_e000,
        0x2000, //
        0,
        0x1190_0000,
        0x1000,
    ]);
    let ranges0 = be(&[0x8200_0000, 0, 0x14e0_0000, 0, 0x4000_0000, 0, 0x00ff_0000]);
    let interrupts0 = be(&[0, 0x184, 4, 0, 0x185, 4]);
    let lanes0 = be(&[2]);
    let speed0 = be(&[3]);

    let gic = TreeNode {
        name: "interrupt-controller@10400000",
        props: &[
            ("compatible", b"arm,gic-v3\0"),
            ("#interrupt-cells", &three[..]),
            ("interrupt-controller", b""),
            ("phandle", &one[..]),
        ],
        children: &[],
    };
    let ldo3 = TreeNode {
        name: "LDO3S",
        props: &[
            ("regulator-name", b"S2MPG13_LDO3\0"),
            ("schematic-name", b"L3S_PCIE1\0"),
            ("regulator-always-on", b""),
            ("phandle", &vreg1[..]),
        ],
        children: &[],
    };
    let ldo18 = TreeNode {
        name: "LDO18S",
        props: &[
            ("regulator-name", b"S2MPG13_LDO18\0"),
            ("schematic-name", b"L18S_PCIE1\0"),
            ("regulator-always-on", b""),
            ("phandle", &vreg2[..]),
        ],
        children: &[],
    };
    let sysmmu1_reg = be(&[0, 0x145c_0000, 0x1_0000]);
    let sysmmu1_irq = be(&[0, 0x1be, 4]);
    let hsi2 = be(&[2]);
    let sysmmu1 = TreeNode {
        name: "sysmmu@145C0000",
        props: &[
            ("compatible", b"samsung,pcie-sysmmu\0"),
            ("reg", &sysmmu1_reg[..]),
            ("interrupts", &sysmmu1_irq[..]),
            ("port-name", b"PCIe_CH1\0"),
            ("hsi-block-num", &hsi2[..]),
            ("pcie-vid-num", &one[..]),
            ("#iommu-cells", &zero[..]),
            ("use-map-once", b"false\0"),
            ("status", b"okay\0"),
        ],
        children: &[],
    };
    let sysmmu0_reg = be(&[0, 0x1186_0000, 0x1_0000]);
    let sysmmu0_irq = be(&[0, 0x196, 4]);
    let sysmmu0 = TreeNode {
        name: "sysmmu@11860000",
        props: &[
            ("compatible", b"samsung,pcie-sysmmu\0"),
            ("reg", &sysmmu0_reg[..]),
            ("interrupts", &sysmmu0_irq[..]),
            ("port-name", b"PCIe_CH0\0"),
            ("hsi-block-num", &one[..]),
            ("pcie-vid-num", &zero[..]),
            ("#iommu-cells", &zero[..]),
            ("use-map-once", b"false\0"),
            ("status", b"okay\0"),
        ],
        children: &[],
    };
    let pcie1 = TreeNode {
        name: "pcie@14520000",
        props: &[
            ("compatible", b"samsung,exynos-pcie-rc\0"),
            ("device_type", b"pci\0"),
            ("reg", &reg1[..]),
            ("reg-names", shape.reg_names),
            ("ranges", &ranges1[..]),
            ("#address-cells", &three[..]),
            ("#size-cells", &two[..]),
            ("#interrupt-cells", &one[..]),
            ("ch-num", &ch1[..]),
            ("num-lanes", &lanes[..]),
            ("max-link-speed", &speed[..]),
            ("ip-ver", &ip_ver[..]),
            ("ep-device-type", &ep_type[..]),
            ("interrupts", &interrupts1[..]),
            ("interrupt-map", &int_map1[..]),
            ("interrupt-map-mask", &int_mask1[..]),
            ("gpios", &gpios1[..]),
            ("pcie,wlan-gpio", &wlan_gpio[..]),
            ("pinctrl-0", &pinctrl1[..]),
            ("samsung,syscon-phandle", &syscon[..]),
            ("pmu-offset", &pmu_offset[..]),
            ("vreg1-supply", &vreg1[..]),
            ("vreg2-supply", &vreg2[..]),
            ("use-sysmmu", shape.use_sysmmu),
            ("use-msi", shape.use_msi),
            ("use-cache-coherency", b"false\0"),
            ("use-l1ss", b"true\0"),
            ("use-sicd", b"true\0"),
            ("use-ia", b"true\0"),
            ("use-secure-atu", b"true\0"),
            ("status", shape.status),
        ],
        children: &[],
    };
    let pcie0 = TreeNode {
        name: "pcie@11920000",
        props: &[
            ("compatible", b"samsung,exynos-pcie-rc\0"),
            ("device_type", b"pci\0"),
            ("reg", &reg0[..]),
            (
                "reg-names",
                b"elbi\0udbg\0phy\0sysreg\0dbi\0pcs\0config\0ia\0",
            ),
            ("ranges", &ranges0[..]),
            ("#address-cells", &three[..]),
            ("#size-cells", &two[..]),
            ("#interrupt-cells", &one[..]),
            ("ch-num", &zero[..]),
            ("num-lanes", &lanes0[..]),
            ("max-link-speed", &speed0[..]),
            ("interrupts", &interrupts0[..]),
            ("use-sysmmu", b"true\0"),
            ("use-msi", b"true\0"),
            ("separated-msi", b"true\0"),
            ("status", b"okay\0"),
        ],
        children: &[],
    };
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[gic, ldo3, ldo18, sysmmu0, pcie0, sysmmu1, pcie1],
    )
}

fn panther_host() -> Result<Host, TestResult> {
    parse_node(&panther_tree(Shape::default()), "/pcie@14520000")
        .map_err(|_| TestResult::Fail("panther ch1 host does not parse"))
}

fn panther_unit(blob: &[u8]) -> Result<SysMmuUnit, TestResult> {
    parse_sysmmu(blob, 1).map_err(|_| TestResult::Fail("panther ch1 sysmmu does not parse"))
}

/// Every seam verified: the state a completed Wave A/C stack
/// would present. Used to prove the gates open only then.
struct ReadySeams;
impl Seams for ReadySeams {
    fn supply(&self, _s: &Supply) -> SeamVerdict {
        SeamVerdict::BootloaderOwnedVerified
    }
    fn clocks(&self, _h: &Host) -> SeamVerdict {
        SeamVerdict::BootloaderOwnedVerified
    }
    fn power_domains(&self, _h: &Host) -> SeamVerdict {
        SeamVerdict::BootloaderOwnedVerified
    }
    fn phy(&self, _h: &Host) -> SeamVerdict {
        SeamVerdict::Ready
    }
    fn gpio(&self, _h: &Host) -> SeamVerdict {
        SeamVerdict::Ready
    }
    fn sysmmu(&self, _h: &Host, _u: &SysMmuUnit) -> SeamVerdict {
        SeamVerdict::Ready
    }
    fn msi(&self, _h: &Host) -> SeamVerdict {
        SeamVerdict::Ready
    }
}

fn smoke_gs201_pcie_parse_panther_ch1() -> TestResult {
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    if host.channel != 1 || host.max_link_speed != 2 || host.num_lanes != 1 {
        return TestResult::Fail("channel/link cap mismatch (want ch1 Gen2 x1)");
    }
    if host.window(WindowKind::Elbi).map(|w| w.base) != Some(PANTHER_CH1_ELBI) {
        return TestResult::Fail("elbi window mismatch");
    }
    if host.windows.len() != 8
        || host.window(WindowKind::Dbi).map(|w| (w.base, w.size)) != Some((0x1480_0000, 0x30_1000))
        || host.window(WindowKind::Config).map(|w| w.base) != Some(0x60ff_e000)
    {
        return TestResult::Fail("named windows mismatch");
    }
    if host.outbound.cpu != PANTHER_CH1_RANGES_BASE
        || host.outbound.pci != PANTHER_CH1_RANGES_BASE
        || host.outbound.size != PANTHER_CH1_RANGES_SIZE
        || host.outbound.mem64
        || host.outbound.prefetchable
    {
        return TestResult::Fail("outbound ranges mismatch");
    }
    if host.flags.sysmmu != Some(true)
        || host.flags.msi != Some(false)
        || host.flags.cache_coherency != Some(false)
        || host.coherent
    {
        return TestResult::Fail("use-* flags mismatch (sysmmu on, msi/coherency off)");
    }
    if host.supplies.len() != 2
        || host.supplies[0].regulator_name != "S2MPG13_LDO3"
        || host.supplies[0].schematic_name != "L3S_PCIE1"
        || host.supplies[1].regulator_name != "S2MPG13_LDO18"
        || !host.supplies.iter().all(|s| s.always_on)
    {
        return TestResult::Fail("PCIE1 supplies mismatch (want always-on LDO3/LDO18)");
    }
    if host.perst_gpio.map(|g| (g.controller, g.pin)) != Some((0x190, 0))
        || host.wlan_gpio.map(|g| g.pin) != Some(4)
        || host.pinctrl != [0x191, 0x192]
    {
        return TestResult::Fail("perst/wlan gpio or pinctrl mismatch");
    }
    if host.interrupts.len() != 6 || host.interrupts[0].spi != PANTHER_CH1_INTX_SPI {
        return TestResult::Fail("interrupt list mismatch");
    }
    // No clocks/PD/phys/resets described on panther: recorded as
    // absent, never invented.
    if !host.clocks.is_empty()
        || !host.power_domains.is_empty()
        || !host.phys.is_empty()
        || !host.resets.is_empty()
    {
        return TestResult::Fail("undescribed seams must parse as absent");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_parse_panther_ch1);

fn smoke_gs201_pcie_parse_refusals() -> TestResult {
    let disabled = Shape {
        status: b"disabled\0",
        ..Shape::default()
    };
    if parse_node(&panther_tree(disabled), "/pcie@14520000") != Err(Error::NotOurs) {
        return TestResult::Fail("disabled node must be NotOurs");
    }
    if parse_node(&panther_tree(Shape::default()), "/pcie@dead0000") != Err(Error::NotOurs) {
        return TestResult::Fail("absent node must be NotOurs");
    }
    let unknown_window = Shape {
        reg_names: b"elbi\0udbg\0phy\0sysreg\0dbi\0pcs\0config\0bogus\0",
        ..Shape::default()
    };
    if parse_node(&panther_tree(unknown_window), "/pcie@14520000") != Err(Error::UnknownWindow) {
        return TestResult::Fail("unknown window name must refuse");
    }
    let bad_lanes = Shape {
        lanes: 3,
        ..Shape::default()
    };
    if parse_node(&panther_tree(bad_lanes), "/pcie@14520000") != Err(Error::BadLinkCap) {
        return TestResult::Fail("non-power-of-two lanes must refuse");
    }
    let bad_flag = Shape {
        use_sysmmu: b"yes\0",
        ..Shape::default()
    };
    if parse_node(&panther_tree(bad_flag), "/pcie@14520000") != Err(Error::BadUseFlag) {
        return TestResult::Fail("non-true/false use-* string must refuse");
    }
    // Channel 0 parses as its own host (modem shape) and does not
    // leak into channel 1.
    match parse_node(&panther_tree(Shape::default()), "/pcie@11920000") {
        Ok(h) if h.channel == 0 && h.max_link_speed == 3 && h.num_lanes == 2 => {}
        _ => return TestResult::Fail("ch0 host shape mismatch"),
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_parse_refusals);

fn smoke_gs201_pcie_sysmmu_association() -> TestResult {
    let blob = panther_tree(Shape::default());
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    if unit.base != PANTHER_CH1_SYSMMU_BASE
        || unit.spi.spi != PANTHER_CH1_SYSMMU_SPI
        || unit.port_name != "PCIe_CH1"
        || unit.vid_num != 1
    {
        return TestResult::Fail("ch1 sysmmu unit mismatch");
    }
    match parse_sysmmu(&blob, 0) {
        Ok(u) if u.base == 0x1186_0000 && u.port_name == "PCIe_CH0" => {}
        _ => return TestResult::Fail("ch0 sysmmu association mismatch"),
    }
    if parse_sysmmu(&blob, 7) != Err(Error::NoSysMmuUnit) {
        return TestResult::Fail("unknown channel must have no sysmmu unit");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_sysmmu_association);

fn smoke_gs201_pcie_intx_and_msi_plan() -> TestResult {
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    // Mask is all zero: every INTx pin routes to SPI 0x1ac.
    for pin in 1..=4u8 {
        if host.intx_route(pin).map(|s| s.spi) != Some(PANTHER_CH1_INTX_SPI) {
            return TestResult::Fail("intx route mismatch under zero mask");
        }
    }
    if host.intx_route(0).is_some() || host.intx_route(5).is_some() {
        return TestResult::Fail("out-of-range pin must not route");
    }
    // use-msi=false: INTx plan even with no seams bound.
    match interrupt_plan(&host, &UnprovidedSeams) {
        Ok(InterruptPlan::Intx(spi)) if spi.spi == PANTHER_CH1_INTX_SPI && spi.level => {}
        _ => return TestResult::Fail("panther ch1 must plan INTx"),
    }
    // use-msi=true without an MSI seam refuses; with one, plans MSI.
    let msi_shape = Shape {
        use_msi: b"true\0",
        ..Shape::default()
    };
    let msi_host = match parse_node(&panther_tree(msi_shape), "/pcie@14520000") {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("msi host does not parse"),
    };
    if interrupt_plan(&msi_host, &UnprovidedSeams) != Err(Error::MsiSeamAbsent) {
        return TestResult::Fail("msi without seam must refuse");
    }
    if !matches!(
        interrupt_plan(&msi_host, &ReadySeams),
        Ok(InterruptPlan::Msi { .. })
    ) {
        return TestResult::Fail("msi with ready seam must plan MSI");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_intx_and_msi_plan);

fn smoke_gs201_pcie_start_assessment_gates() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    // Today: no providers. First blocker is the unverified supply.
    if assess_start(&host, &unit, &UnprovidedSeams) != Err(Error::SeamNotReady("regulator supply"))
    {
        return TestResult::Fail("unprovided seams must block start at supplies");
    }
    // Undescribed clocks/PD report NotDescribed, not Ready.
    if UnprovidedSeams.clocks(&host) != SeamVerdict::NotDescribed
        || UnprovidedSeams.power_domains(&host) != SeamVerdict::NotDescribed
    {
        return TestResult::Fail("undescribed clocks/PD must be NotDescribed");
    }
    // use-sysmmu=false is a policy refusal before seams.
    let no_sysmmu = Shape {
        use_sysmmu: b"false\0",
        ..Shape::default()
    };
    let host_no = match parse_node(&panther_tree(no_sysmmu), "/pcie@14520000") {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("no-sysmmu host does not parse"),
    };
    if assess_start(&host_no, &unit, &ReadySeams) != Err(Error::SysMmuNotDescribed) {
        return TestResult::Fail("use-sysmmu=false must refuse start");
    }
    // Wrong channel's unit refuses.
    let unit0 = match parse_sysmmu(&blob, 0) {
        Ok(u) => u,
        Err(_) => return TestResult::Fail("ch0 unit does not parse"),
    };
    if assess_start(&host, &unit0, &ReadySeams) != Err(Error::SysMmuChannelMismatch) {
        return TestResult::Fail("channel-mismatched sysmmu must refuse");
    }
    // All seams verified: start plan with INTx.
    match assess_start(&host, &unit, &ReadySeams) {
        Ok(plan) if plan.channel == 1 && matches!(plan.interrupt, InterruptPlan::Intx(_)) => {}
        _ => return TestResult::Fail("ready seams must produce a start plan"),
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_start_assessment_gates);

fn smoke_gs201_pcie_dma_authorisation() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let pool = match RestrictedPool::new(0x9000_0000, 0x40_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("restricted pool does not construct"),
    };
    // The one authorised configuration.
    match authorize_dma(&host, &unit, &ReadySeams, IommuMode::PerDomain, Some(&pool)) {
        Ok(auth)
            if auth.channel == 1
                && auth.sysmmu_base == PANTHER_CH1_SYSMMU_BASE
                && !auth.coherent => {}
        _ => return TestResult::Fail("translated+pool DMA must authorise"),
    }
    // Every weakening refuses, each with its own error.
    for mode in [IommuMode::Identity, IommuMode::Disabled, IommuMode::Blocked] {
        if authorize_dma(&host, &unit, &ReadySeams, mode, Some(&pool))
            != Err(Error::IommuNotTranslating)
        {
            return TestResult::Fail("non-translating iommu mode must refuse DMA");
        }
    }
    if authorize_dma(
        &host,
        &unit,
        &UnprovidedSeams,
        IommuMode::PerDomain,
        Some(&pool),
    ) != Err(Error::SeamNotReady("sysmmu domain"))
    {
        return TestResult::Fail("pool-only DMA (no sysmmu seam) must refuse");
    }
    if authorize_dma(&host, &unit, &ReadySeams, IommuMode::PerDomain, None)
        != Err(Error::NoRestrictedPool)
    {
        return TestResult::Fail("DMA without restricted pool must refuse");
    }
    let overlapping = match RestrictedPool::new(PANTHER_CH1_RANGES_BASE, 0x10_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("overlap pool does not construct"),
    };
    if authorize_dma(
        &host,
        &unit,
        &ReadySeams,
        IommuMode::PerDomain,
        Some(&overlapping),
    ) != Err(Error::PoolOverlapsWindow)
    {
        return TestResult::Fail("pool overlapping outbound window must refuse");
    }
    let elbi_pool = match RestrictedPool::new(0x1452_0000, 0x1_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("elbi pool does not construct"),
    };
    if authorize_dma(
        &host,
        &unit,
        &ReadySeams,
        IommuMode::PerDomain,
        Some(&elbi_pool),
    ) != Err(Error::PoolOverlapsWindow)
    {
        return TestResult::Fail("pool overlapping controller window must refuse");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_dma_authorisation);

fn drive_to_training(host: &Host, plan: &super::StartPlan) -> Result<LinkMachine, TestResult> {
    let mut machine = LinkMachine::new(host, 3)
        .map_err(|_| TestResult::Fail("link machine does not construct"))?;
    let steps = [
        machine.supplies_ready(),
        machine.clocks_ready(),
        machine.phy_ready(),
        machine.perst_asserted(),
        machine.perst_released(plan, host.channel),
    ];
    if steps.iter().any(|s| s.is_err()) {
        return Err(TestResult::Fail("ordered bring-up steps refused"));
    }
    Ok(machine)
}

fn smoke_gs201_pcie_link_training() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let plan = match assess_start(&host, &unit, &ReadySeams) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("start plan refused"),
    };
    // Out-of-order transitions refuse and leave state unchanged.
    let mut machine = match LinkMachine::new(&host, 3) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("link machine does not construct"),
    };
    if machine.phy_ready() != Err(Error::InvalidTransition)
        || machine.perst_released(&plan, 1) != Err(Error::InvalidTransition)
        || machine.state() != LinkState::Off
        || machine.usable()
    {
        return TestResult::Fail("out-of-order link steps must refuse in place");
    }
    if LinkMachine::new(&host, 0).is_ok() {
        return TestResult::Fail("zero poll budget must refuse");
    }
    // Happy path: Gen2 x1 after two not-up polls.
    let mut machine = match drive_to_training(&host, &plan) {
        Ok(m) => m,
        Err(f) => return f,
    };
    if machine.poll(LinkObservation::NotUp).is_err()
        || machine.poll(LinkObservation::NotUp).is_err()
        || machine.poll(LinkObservation::Up { speed: 2, width: 1 })
            != Ok(LinkState::LinkUp {
                speed: 2,
                width: 1,
                downgraded: false,
            })
        || !machine.usable()
    {
        return TestResult::Fail("Gen2 x1 training must come up usable");
    }
    if machine.link_lost().is_err() || machine.usable() {
        return TestResult::Fail("link loss must make the link unusable");
    }
    // Timeout: budget exhausted on NotUp.
    let mut machine = match drive_to_training(&host, &plan) {
        Ok(m) => m,
        Err(f) => return f,
    };
    let _ = machine.poll(LinkObservation::NotUp);
    let _ = machine.poll(LinkObservation::NotUp);
    if machine.poll(LinkObservation::NotUp) != Err(Error::LinkTimeout) {
        return TestResult::Fail("training timeout must classify as LinkTimeout");
    }
    // Unknown status can never declare the link up.
    let mut machine = match drive_to_training(&host, &plan) {
        Ok(m) => m,
        Err(f) => return f,
    };
    let _ = machine.poll(LinkObservation::Unknown);
    let _ = machine.poll(LinkObservation::Unknown);
    if machine.poll(LinkObservation::Unknown) != Err(Error::LinkStatusUnknown) || machine.usable() {
        return TestResult::Fail("unknown link status must fail closed");
    }
    // Above-cap negotiation is a protocol violation, not a bonus.
    let mut machine = match drive_to_training(&host, &plan) {
        Ok(m) => m,
        Err(f) => return f,
    };
    if machine.poll(LinkObservation::Up { speed: 3, width: 1 }) != Err(Error::LinkProtocolViolation)
    {
        return TestResult::Fail("Gen3 on a Gen2-capped link must refuse");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_link_training);

fn smoke_gs201_pcie_link_downgrade_retrain_once() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let plan = match assess_start(&host, &unit, &ReadySeams) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("start plan refused"),
    };
    let mut machine = match drive_to_training(&host, &plan) {
        Ok(m) => m,
        Err(f) => return f,
    };
    // Gen1 x1 first: downgrade earns exactly one retrain, and the
    // link is not usable until the retrain resolves.
    if machine.poll(LinkObservation::Up { speed: 1, width: 1 })
        != Ok(LinkState::RetrainRequired { speed: 1, width: 1 })
        || machine.usable()
    {
        return TestResult::Fail("downgraded first training must require retrain");
    }
    if machine.retrain().is_err() {
        return TestResult::Fail("the one retrain must be permitted");
    }
    // Still Gen1: accepted and reported downgraded, no flap loop.
    if machine.poll(LinkObservation::Up { speed: 1, width: 1 })
        != Ok(LinkState::LinkUp {
            speed: 1,
            width: 1,
            downgraded: true,
        })
        || machine.retrain() != Err(Error::RetrainNotWorthwhile)
    {
        return TestResult::Fail("second downgrade must accept-and-report");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bus/gs201-pcie",
    smoke_gs201_pcie_link_downgrade_retrain_once
);

fn smoke_gs201_pcie_ledgers() -> TestResult {
    // Restricted pool ledger: alignment, exhaustion, exact release.
    let mut pool = match RestrictedPool::new(0x9000_0000, 0x1_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("pool does not construct"),
    };
    if RestrictedPool::new(0x9000_0800, 0x1_0000).is_ok() {
        return TestResult::Fail("unaligned pool must refuse");
    }
    let a = pool.allocate(0x1000, 0x1000);
    let b = pool.allocate(0x800, 0x800);
    if a != Ok(0x9000_0000) || b != Ok(0x9000_1000) {
        return TestResult::Fail("pool allocation addresses mismatch");
    }
    if pool.allocate(0x1_0000, 0x1000) != Err(Error::Exhausted) {
        return TestResult::Fail("pool exhaustion must refuse, not wrap");
    }
    if pool.release(0x9000_0000, 0x800) != Err(Error::BadAllocation)
        || pool.release(0x9000_0000, 0x1000).is_err()
        || pool.release(0x9000_0000, 0x1000) != Err(Error::BadAllocation)
    {
        return TestResult::Fail("partial/double release must refuse");
    }
    // BAR window: PCI and CPU addresses track the ranges offset.
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let mut bars = match BarWindow::new(host.outbound) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("bar window does not construct"),
    };
    if bars.allocate(0x1_0000, 0x1_0000) != Ok((0x6000_0000, 0x6000_0000)) {
        return TestResult::Fail("first BAR allocation mismatch");
    }
    if bars.allocate(PANTHER_CH1_RANGES_SIZE, 0x1000) != Err(Error::Exhausted) {
        return TestResult::Fail("BAR window exhaustion must refuse");
    }
    // Generic ledger rejects nonsense requests.
    let mut ledger = match Ledger::new(0x1000, 0x1000) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("ledger does not construct"),
    };
    if ledger.allocate(0, 1) != Err(Error::BadAllocation)
        || ledger.allocate(16, 3) != Err(Error::BadAllocation)
    {
        return TestResult::Fail("zero/non-pow2 ledger requests must refuse");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_ledgers);

fn smoke_gs201_pcie_config_seam_bounds() -> TestResult {
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let mut seam = UnknownConfigSeam;
    // In-window access reaches the seam, which refuses on
    // unknown semantics — never an invented register value.
    if config_read32(&host, &mut seam, WindowKind::Dbi, 0) != Err(Error::UnknownSemantics)
        || config_write32(&host, &mut seam, WindowKind::Config, 0, 0)
            != Err(Error::UnknownSemantics)
    {
        return TestResult::Fail("unknown config semantics must refuse");
    }
    // Out-of-window and wrong-window access refuse before the seam.
    if config_read32(&host, &mut seam, WindowKind::Config, 0x2000) != Err(Error::OutOfWindow)
        || config_read32(&host, &mut seam, WindowKind::Dbi, 2) != Err(Error::OutOfWindow)
        || config_read32(&host, &mut seam, WindowKind::Elbi, 0) != Err(Error::OutOfWindow)
    {
        return TestResult::Fail("config bounds must refuse before the seam");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_config_seam_bounds);

fn smoke_gs201_pcie_failure_classification() -> TestResult {
    // Every error variant, classified. This table is the proof
    // the PR report cites: no refusal is unclassified.
    let table: [(Error, FailureClass); 26] = [
        (Error::NotOurs, FailureClass::NotOurs),
        (Error::BadReg, FailureClass::MalformedDt),
        (Error::UnknownWindow, FailureClass::UnsupportedShape),
        (Error::DuplicateWindow, FailureClass::MalformedDt),
        (Error::OverlappingWindows, FailureClass::MalformedDt),
        (Error::BadRanges, FailureClass::MalformedDt),
        (Error::BadInterrupts, FailureClass::MalformedDt),
        (Error::BadInterruptMap, FailureClass::MalformedDt),
        (Error::UnresolvedSupply, FailureClass::MalformedDt),
        (Error::BadUseFlag, FailureClass::MalformedDt),
        (Error::BadChannel, FailureClass::MalformedDt),
        (Error::BadLinkCap, FailureClass::UnsupportedShape),
        (Error::AmbiguousSysMmu, FailureClass::MalformedDt),
        (Error::NoSysMmuUnit, FailureClass::SeamAbsent),
        (Error::SysMmuChannelMismatch, FailureClass::SeamAbsent),
        (Error::SysMmuNotDescribed, FailureClass::PolicyRefused),
        (Error::IommuNotTranslating, FailureClass::PolicyRefused),
        (Error::NoRestrictedPool, FailureClass::PolicyRefused),
        (Error::PoolOverlapsWindow, FailureClass::PolicyRefused),
        (Error::SeamNotReady("clocks"), FailureClass::SeamAbsent),
        (Error::MsiSeamAbsent, FailureClass::SeamAbsent),
        (Error::NoInterruptRoute, FailureClass::SeamAbsent),
        (Error::UnknownSemantics, FailureClass::UnknownSemantics),
        (Error::LinkStatusUnknown, FailureClass::UnknownSemantics),
        (Error::LinkTimeout, FailureClass::LinkFailure),
        (Error::Exhausted, FailureClass::ResourceExhausted),
    ];
    for (error, class) in table {
        if error.class() != class {
            return TestResult::Fail("failure classification mismatch");
        }
    }
    if Error::LinkProtocolViolation.class() != FailureClass::LinkFailure
        || Error::LinkLost.class() != FailureClass::LinkFailure
        || Error::InvalidTransition.class() != FailureClass::PolicyRefused
        || Error::RetrainNotWorthwhile.class() != FailureClass::PolicyRefused
        || Error::OutOfWindow.class() != FailureClass::UnsupportedShape
        || Error::BadAllocation.class() != FailureClass::ResourceExhausted
        || Error::LinkNotUp.class() != FailureClass::LinkFailure
        || Error::NoEndpoint.class() != FailureClass::UnsupportedShape
        || Error::BadEndpointHeader.class() != FailureClass::UnsupportedShape
        || Error::BadBar.class() != FailureClass::ResourceExhausted
        || Error::BadCapabilityList.class() != FailureClass::UnsupportedShape
        || Error::BusMasterNotAuthorised.class() != FailureClass::PolicyRefused
        || Error::EndpointTornDown.class() != FailureClass::PolicyRefused
        || Error::DmaNotQuiesced.class() != FailureClass::PolicyRefused
    {
        return TestResult::Fail("failure classification mismatch (tail)");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_failure_classification);

/// BCM4389-shaped endpoint config image: 14e4:4441, class 0280,
/// INTx pin 1, capability list PM(0x40) -> PCIe(0x50) -> MSI(0x70).
fn endpoint_config() -> [u32; 64] {
    let mut config = [0u32; 64];
    config[0] = 0x4441_14e4;
    config[1] = 0x0010_0000; // status CAP_LIST
    config[2] = 0x0280_0001; // class 028000, revision 1
    config[3] = 0; // header type 0, single function
    config[13] = 0x40; // capabilities pointer
    config[15] = 0x0000_0100; // interrupt pin 1
    config[0x40 / 4] = 0x50_01; // PM, next 0x50
    config[0x50 / 4] = 0x70_10; // PCIe, next 0x70
    config[0x70 / 4] = 0x00_05; // MSI, end
    config
}

fn link_up(host: &Host, unit: &SysMmuUnit) -> Result<LinkMachine, TestResult> {
    let plan = assess_start(host, unit, &ReadySeams)
        .map_err(|_| TestResult::Fail("start plan refused"))?;
    let mut machine = drive_to_training(host, &plan)?;
    machine
        .poll(LinkObservation::Up { speed: 2, width: 1 })
        .map_err(|_| TestResult::Fail("link did not train"))?;
    Ok(machine)
}

fn smoke_gs201_pcie_enumerate_endpoint() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let config = endpoint_config();
    // BAR0: 4 MiB mem32 (the BCM4389 BAR shape); BAR2: 64 KiB
    // mem64 prefetchable; the rest unimplemented.
    let masks = [0xffc0_0000, 0, 0xffff_000c, 0xffff_ffff, 0, 0];
    let mut window = match BarWindow::new(host.outbound) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("bar window does not construct"),
    };
    // Enumeration before link-up refuses and allocates nothing.
    let down = match LinkMachine::new(&host, 3) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("link machine does not construct"),
    };
    if enumerate_endpoint(&host, &down, &config, masks, &mut window) != Err(Error::LinkNotUp) {
        return TestResult::Fail("enumeration without link must refuse");
    }
    let link = match link_up(&host, &unit) {
        Ok(m) => m,
        Err(f) => return f,
    };
    let mut plan = match enumerate_endpoint(&host, &link, &config, masks, &mut window) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("endpoint enumeration refused"),
    };
    if (plan.vendor, plan.device, plan.class, plan.revision) != (0x14e4, 0x4441, 0x028000, 1)
        || plan.multifunction
        || plan.interrupt_pin != 1
        || plan.intx.map(|s| s.spi) != Some(PANTHER_CH1_INTX_SPI)
        || plan.bars.len() != 2
        || plan.bars[0].index != 0
        || plan.bars[0].size != 0x40_0000
        || plan.bars[0].pci != PANTHER_CH1_RANGES_BASE
        || plan.bars[0].cpu != PANTHER_CH1_RANGES_BASE
        || plan.bars[1].index != 2
        || !plan.bars[1].mem64
        || !plan.bars[1].prefetchable
        || plan.bars[1].size != 0x1_0000
        || plan.bars[1].pci != PANTHER_CH1_RANGES_BASE + 0x40_0000
        || !plan.has_cap(0x10)
        || !plan.has_cap(0x05)
        || plan.has_cap(0x11)
    {
        return TestResult::Fail("enumerated endpoint plan differs");
    }
    // Bus mastering: off after enumeration, refused without a
    // channel-matched DMA authorisation, on only with one.
    if plan.bus_master()
        || plan.enable_bus_master(&host, &link, None) != Err(Error::BusMasterNotAuthorised)
        || plan.bus_master()
    {
        return TestResult::Fail("bus mastering granted without DMA authorisation");
    }
    let pool = match RestrictedPool::new(0x9000_0000, 0x40_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("restricted pool does not construct"),
    };
    let auth = match authorize_dma(&host, &unit, &ReadySeams, IommuMode::PerDomain, Some(&pool)) {
        Ok(a) => a,
        Err(_) => return TestResult::Fail("DMA authorisation refused"),
    };
    if plan.enable_bus_master(&host, &link, Some(&auth)).is_err() || !plan.bus_master() {
        return TestResult::Fail("bus mastering refused with authorisation");
    }
    plan.park_bus_master();
    if plan.bus_master()
        || plan.enable_bus_master(&host, &down, Some(&auth)) != Err(Error::LinkNotUp)
    {
        return TestResult::Fail("bus mastering must park and need a live link");
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_enumerate_endpoint);

fn smoke_gs201_pcie_enumerate_refusals() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let link = match link_up(&host, &unit) {
        Ok(m) => m,
        Err(f) => return f,
    };
    let good_masks = [0xffc0_0000, 0, 0, 0, 0, 0];
    let mut window = match BarWindow::new(host.outbound) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("bar window does not construct"),
    };
    // Absent endpoint, bridge header, bad pin.
    let mut config = endpoint_config();
    config[0] = 0xffff_ffff;
    if enumerate_endpoint(&host, &link, &config, good_masks, &mut window) != Err(Error::NoEndpoint)
    {
        return TestResult::Fail("absent endpoint must refuse");
    }
    let mut config = endpoint_config();
    config[3] = 0x0001_0000; // header type 1 (bridge)
    if enumerate_endpoint(&host, &link, &config, good_masks, &mut window)
        != Err(Error::BadEndpointHeader)
    {
        return TestResult::Fail("bridge header must refuse");
    }
    let mut config = endpoint_config();
    config[15] = 0x0000_0500; // pin 5
    if enumerate_endpoint(&host, &link, &config, good_masks, &mut window)
        != Err(Error::BadEndpointHeader)
    {
        return TestResult::Fail("bad interrupt pin must refuse");
    }
    // Capability loop and escape.
    let mut config = endpoint_config();
    config[0x70 / 4] = 0x40_05; // MSI next -> PM: loop
    if enumerate_endpoint(&host, &link, &config, good_masks, &mut window)
        != Err(Error::BadCapabilityList)
    {
        return TestResult::Fail("capability loop must refuse");
    }
    let mut config = endpoint_config();
    config[13] = 0xfc; // pointer near end, next escapes below
    config[0xfc / 4] = 0x04_01;
    if enumerate_endpoint(&host, &link, &config, good_masks, &mut window)
        != Err(Error::BadCapabilityList)
    {
        return TestResult::Fail("capability escape must refuse");
    }
    // I/O BAR, malformed mask, oversized BAR: refuse, and the
    // window is left untouched (rollback) — proven by the good
    // enumeration below landing at the window base.
    let config = endpoint_config();
    for masks in [
        [0xffff_ff01, 0, 0, 0, 0, 0],           // I/O BAR
        [0xff00_ff00, 0, 0, 0, 0, 0],           // non-contiguous mask
        [0xffc0_0004, 0, 0, 0, 0, 0],           // valid mem32 mask, truncated mem64
        [0xf000_0000, 0, 0, 0, 0, 0],           // 256 MiB > window
        [0xffc0_0000, 0, 0xf000_0000, 0, 0, 0], // second BAR oversized
    ] {
        if enumerate_endpoint(&host, &link, &config, masks, &mut window) != Err(Error::BadBar) {
            return TestResult::Fail("bad BAR must refuse");
        }
    }
    match enumerate_endpoint(&host, &link, &config, good_masks, &mut window) {
        Ok(plan) if plan.bars[0].pci == PANTHER_CH1_RANGES_BASE => {}
        _ => return TestResult::Fail("failed enumeration leaked BAR allocations"),
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_enumerate_refusals);

fn smoke_gs201_pcie_endpoint_teardown() -> TestResult {
    let blob = panther_tree(Shape::default());
    let host = match panther_host() {
        Ok(h) => h,
        Err(f) => return f,
    };
    let unit = match panther_unit(&blob) {
        Ok(u) => u,
        Err(f) => return f,
    };
    let link = match link_up(&host, &unit) {
        Ok(m) => m,
        Err(f) => return f,
    };
    let config = endpoint_config();
    let masks = [0xffc0_0000, 0, 0xffff_000c, 0xffff_ffff, 0, 0];
    let mut window = match BarWindow::new(host.outbound) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("bar window does not construct"),
    };
    let mut plan = match enumerate_endpoint(&host, &link, &config, masks, &mut window) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("endpoint enumeration refused"),
    };
    let pool = match RestrictedPool::new(0x9000_0000, 0x40_0000) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("restricted pool does not construct"),
    };
    let auth = match authorize_dma(&host, &unit, &ReadySeams, IommuMode::PerDomain, Some(&pool)) {
        Ok(a) => a,
        Err(_) => return TestResult::Fail("DMA authorisation refused"),
    };
    if plan.enable_bus_master(&host, &link, Some(&auth)).is_err() || !plan.bus_master() {
        return TestResult::Fail("bus mastering refused with authorisation");
    }
    let allocated = window.used();
    if allocated != 0x40_0000 + 0x1_0000 || plan.bars.len() != 2 {
        return TestResult::Fail("teardown fixture allocations differ");
    }
    // Without confirmed quiescence: mastering parks, BARs are
    // retained, plan is not torn down.
    if plan.teardown(&mut window, false) != Err(Error::DmaNotQuiesced)
        || plan.bus_master()
        || plan.torn_down()
        || plan.bars.len() != 2
        || window.used() != allocated
    {
        return TestResult::Fail("unquiesced teardown released BARs");
    }
    // Wrong window: release refuses, BARs retained for retry.
    let mut wrong = match BarWindow::new(MemWindow {
        cpu: 0x7000_0000,
        pci: 0x7000_0000,
        size: 0x00ff_0000,
        prefetchable: false,
        mem64: false,
    }) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("wrong bar window does not construct"),
    };
    if plan.teardown(&mut wrong, true) != Err(Error::BadAllocation)
        || plan.torn_down()
        || plan.bars.len() != 2
        || window.used() != allocated
    {
        return TestResult::Fail("wrong-window teardown lost BARs");
    }
    // Quiesced teardown releases both BARs; repeat is idempotent;
    // mastering cannot be re-enabled on the torn-down plan.
    match plan.teardown(&mut window, true) {
        Ok(report) if report.bars_released == 2 && !report.already_torn_down => {}
        _ => return TestResult::Fail("quiesced teardown differs"),
    }
    if !plan.torn_down()
        || plan.bus_master()
        || !plan.bars.is_empty()
        || window.used() != 0
        || plan.teardown(&mut window, true)
            != Ok(TeardownReport {
                bars_released: 0,
                already_torn_down: true,
            })
        || plan.enable_bus_master(&host, &link, Some(&auth)) != Err(Error::EndpointTornDown)
        || plan.bus_master()
    {
        return TestResult::Fail("teardown not idempotent/terminal");
    }
    // Freed window space is reusable: a fresh enumeration lands
    // at the window base again.
    match enumerate_endpoint(&host, &link, &config, masks, &mut window) {
        Ok(plan) if plan.bars[0].pci == PANTHER_CH1_RANGES_BASE => {}
        _ => return TestResult::Fail("teardown did not free the BAR window"),
    }
    TestResult::Pass
}
kernel_test_in!("bus/gs201-pcie", smoke_gs201_pcie_endpoint_teardown);
