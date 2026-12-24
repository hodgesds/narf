// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi (GPL-2.0)
//   Node shapes and values mirrored in the fixture tree.
// Modified for NARF. Attribution updated 2026-12-13.

//! Fixture tests: a Pi 4 shaped tree with the Linux
//! `bcm2711.dtsi` node values, the setup/window register
//! programming over a recording register model, and indexed
//! config-space translation.

extern crate alloc;

use super::{
    config_read16, config_read32, config_read8, config_write16, config_write32, config_write8,
    encode_ibar_size, enumerate, parse_node, program_bridge, setup, Error, Host, Regs, Window,
    EXT_CFG_INDEX, HARD_DEBUG, MEM_WIN_BASE_HI, MEM_WIN_BASE_LIMIT, MEM_WIN_HI, MEM_WIN_LIMIT_HI,
    MEM_WIN_LO, MISC_CTRL, PCIE_STATUS, RC_BAR_CONFIG_LO, RC_CFG_PRIV1_ID_VAL3,
    RC_CFG_VENDOR_SPECIFIC_REG1, RGR1_SW_INIT_1,
};
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

const EMPTY: &[u8] = &[];

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: root 2/1 cells; `/scb` 2/1 with the
/// `bcm2711.dtsi` ranges (peripherals `0x7c000000` → CPU
/// `0xfc000000`, PCIe outbound CPU window identity at
/// `0x6_00000000`) holding `pcie@7d500000` with the dtsi `reg`,
/// `ranges` (PCI mem32 `0xc0000000` → CPU `0x6_00000000`, 1 GiB),
/// `dma-ranges` (PCI 0 → CPU 0, 3 GiB — the wrapper limit),
/// `interrupts = <GIC_SPI 148 IRQ_TYPE_LEVEL_HIGH>`,
/// `brcm,enable-ssc`, enabled by the board file.
fn pi4_tree(status: &'static [u8]) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let three = be(&[3]);
    let scb_ranges = be(&[
        0x0,
        0x7c00_0000,
        0x0,
        0xfc00_0000,
        0x0380_0000, //
        0x6,
        0x0000_0000,
        0x6,
        0x0000_0000,
        0x4000_0000,
    ]);
    let reg = be(&[0x0, 0x7d50_0000, 0x9310]);
    let ranges = be(&[
        0x0200_0000,
        0x0,
        0xc000_0000,
        0x6,
        0x0000_0000,
        0x0,
        0x4000_0000,
    ]);
    let dma_ranges = be(&[
        0x0200_0000,
        0x0,
        0x0000_0000,
        0x0,
        0x0000_0000,
        0x0,
        0xc000_0000,
    ]);
    let interrupts = be(&[0, 148, 4]);
    let pcie_children = [TreeNode {
        name: "pcie@7d500000",
        props: &[
            ("compatible", b"brcm,bcm2711-pcie\0"),
            ("device_type", b"pci\0"),
            ("reg", &reg[..]),
            ("#address-cells", &three[..]),
            ("#size-cells", &two[..]),
            ("#interrupt-cells", &one[..]),
            ("interrupts", &interrupts[..]),
            ("ranges", &ranges[..]),
            ("dma-ranges", &dma_ranges[..]),
            ("brcm,enable-ssc", EMPTY),
            ("status", status),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "scb",
            props: &[
                ("compatible", b"simple-bus\0"),
                ("#address-cells", &two[..]),
                ("#size-cells", &one[..]),
                ("ranges", &scb_ranges[..]),
            ],
            children: &pcie_children,
        }],
    )
}

/// The host of [`pi4_tree`]. A parser that refuses it fails the test that asks,
/// not the whole boot.
fn pi4_host() -> Result<Host, TestResult> {
    parse_node(&pi4_tree(b"okay\0"), "/scb/pcie@7d500000")
        .map_err(|_| TestResult::Fail("the Pi 4 host bridge does not parse"))
}

fn smoke_brcmstb_dt_parse_pi4() -> TestResult {
    let host = match pi4_host() {
        Ok(host) => host,
        Err(failed) => return failed,
    };
    if host.reg != 0xfd50_0000 || host.reg_size != 0x9310 || host.domain != 0 || !host.enable_ssc {
        return TestResult::Fail("reg/domain/ssc mismatch");
    }
    if host.interrupts[..3] != [0, 148, 4] || host.interrupt_cells != 3 {
        return TestResult::Fail("interrupts mismatch");
    }
    let windows: Vec<Window> = host.outbound_windows().collect();
    if windows
        != [Window {
            cpu: 0x6_0000_0000,
            pci: 0xc000_0000,
            size: 0x4000_0000,
            prefetchable: false,
            mem64: false,
        }]
    {
        return TestResult::Fail("outbound window mismatch");
    }
    if host.inbound.pci_offset != 0
        || host.inbound.cpu != 0
        || host.inbound.size != 0xc000_0000
        || host.inbound.viewport != 0x1_0000_0000
    {
        return TestResult::Fail("inbound viewport mismatch");
    }
    // Disabled node (the dtsi default) and foreign nodes decline.
    if parse_node(&pi4_tree(b"disabled\0"), "/scb/pcie@7d500000") != Err(Error::NotOurs) {
        return TestResult::Fail("disabled node parsed as ours");
    }
    if parse_node(&pi4_tree(b"okay\0"), "/scb/missing") != Err(Error::NotOurs) {
        return TestResult::Fail("missing node parsed as ours");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_dt_parse_pi4);

/// Recording register model: a word array for the controller
/// block (root config at offset 0) plus per-index downstream
/// config images behind `EXT_CFG_DATA`.
#[derive(Debug)]
struct Fake {
    regs: Vec<u32>,
    downstream: Vec<(u32, Vec<u32>)>,
    delays: Vec<u32>,
}

impl Fake {
    fn new() -> Self {
        let mut fake = Self {
            regs: alloc::vec![0; 0x2500],
            downstream: Vec::new(),
            delays: Vec::new(),
        };
        // RC mode, link up.
        fake.regs[(PCIE_STATUS / 4) as usize] = 0x80 | 0x20 | 0x10;
        // Root bridge identity: Broadcom BCM2711 PCIe bridge.
        fake.regs[0] = 0x2711_14e4;
        fake.regs[2] = 0x0604_0000;
        fake.regs[3] = 0x0001_0000; // header type 1
        fake
    }

    fn add_downstream(&mut self, index: u32, image: &[(u64, u32)]) {
        let mut words = alloc::vec![0; 1024];
        for &(offset, value) in image {
            words[(offset / 4) as usize] = value;
        }
        self.downstream.push((index, words));
    }

    fn word(&self, offset: u64) -> u32 {
        if (0x8000..0x9000).contains(&offset) {
            let index = self.regs[(EXT_CFG_INDEX / 4) as usize];
            return self
                .downstream
                .iter()
                .find(|(i, _)| *i == index)
                .map_or(u32::MAX, |(_, words)| {
                    words[((offset - 0x8000) / 4) as usize]
                });
        }
        self.regs[(offset / 4) as usize]
    }

    fn set_word(&mut self, offset: u64, value: u32) {
        if (0x8000..0x9000).contains(&offset) {
            let index = self.regs[(EXT_CFG_INDEX / 4) as usize];
            if let Some((_, words)) = self.downstream.iter_mut().find(|(i, _)| *i == index) {
                words[((offset - 0x8000) / 4) as usize] = value;
            }
            return;
        }
        self.regs[(offset / 4) as usize] = value;
    }
}

impl Regs for Fake {
    fn read32(&mut self, offset: u64) -> u32 {
        self.word(offset)
    }
    fn write32(&mut self, offset: u64, value: u32) {
        self.set_word(offset, value);
    }
    fn read16(&mut self, offset: u64) -> u16 {
        (self.word(offset & !3) >> ((offset & 2) * 8)) as u16
    }
    fn write16(&mut self, offset: u64, value: u16) {
        let shift = (offset & 2) * 8;
        let old = self.word(offset & !3);
        self.set_word(
            offset & !3,
            (old & !(0xffffu32 << shift)) | (u32::from(value) << shift),
        );
    }
    fn read8(&mut self, offset: u64) -> u8 {
        (self.word(offset & !3) >> ((offset & 3) * 8)) as u8
    }
    fn write8(&mut self, offset: u64, value: u8) {
        let shift = (offset & 3) * 8;
        let old = self.word(offset & !3);
        self.set_word(
            offset & !3,
            (old & !(0xffu32 << shift)) | (u32::from(value) << shift),
        );
    }
    fn delay_us(&mut self, us: u32) {
        self.delays.push(us);
    }
}

fn smoke_brcmstb_setup_programming() -> TestResult {
    let host = match pi4_host() {
        Ok(host) => host,
        Err(failed) => return failed,
    };
    let mut fake = Fake::new();
    // SerDes starts in IDDQ; endian mode starts non-zero.
    fake.regs[(HARD_DEBUG / 4) as usize] = 0x0800_0000;
    fake.regs[(RC_CFG_VENDOR_SPECIFIC_REG1 / 4) as usize] = 0xc;
    if setup(&mut fake, &host).is_err() {
        return TestResult::Fail("setup failed with link up");
    }
    let at = |offset: u64| fake.regs[(offset / 4) as usize];
    // PERST# and generic reset both deasserted at the end.
    if at(RGR1_SW_INIT_1) & 0x3 != 0 {
        return TestResult::Fail("reset bits still asserted");
    }
    if at(HARD_DEBUG) & 0x0800_0000 != 0 {
        return TestResult::Fail("SERDES_IDDQ not cleared");
    }
    // MISC_CTRL: SCB_ACCESS_EN | CFG_READ_UR | RCB_MPS | RCB_64B,
    // burst 0, SCB0 size ilog2(4 GiB) - 15 = 17.
    let misc = at(MISC_CTRL);
    if misc & 0x1000 == 0
        || misc & 0x2000 == 0
        || misc & 0x400 == 0
        || misc & 0x80 == 0
        || misc & 0x0030_0000 != 0
        || misc >> 27 != 17
    {
        return TestResult::Fail("MISC_CTRL mismatch");
    }
    // Inbound: BAR1/BAR3 disabled, BAR2 = 4 GiB viewport at PCI 0
    // (encode_ibar_size(4 GiB) = 17).
    if at(RC_BAR_CONFIG_LO) != 0
        || at(RC_BAR_CONFIG_LO + 8) != 17
        || at(RC_BAR_CONFIG_LO + 12) != 0
        || at(RC_BAR_CONFIG_LO + 16) != 0
    {
        return TestResult::Fail("inbound BAR config mismatch");
    }
    if at(RC_CFG_PRIV1_ID_VAL3) & 0x00ff_ffff != 0x060400 {
        return TestResult::Fail("bridge class code not written");
    }
    if at(RC_CFG_VENDOR_SPECIFIC_REG1) & 0xc != 0 {
        return TestResult::Fail("inbound endian not little");
    }
    // Outbound window 0: PCI 0xc0000000, CPU 0x6_00000000..+1 GiB.
    // cpu_mb = 0x6000, limit_mb = 0x63ff; base/limit fields hold
    // the low 12 bits, BASE_HI/LIMIT_HI the rest (6).
    if at(MEM_WIN_LO) != 0xc000_0000
        || at(MEM_WIN_HI) != 0
        || at(MEM_WIN_BASE_LIMIT) != 0x3ff0_0000
        || at(MEM_WIN_BASE_HI) & 0xff != 6
        || at(MEM_WIN_LIMIT_HI) & 0xff != 6
    {
        return TestResult::Fail("outbound window 0 encoding mismatch");
    }
    // Linux delays: 100 us reset, 100 us SerDes, 100 ms PERST#.
    if fake.delays != [100, 100, 100_000] {
        return TestResult::Fail("setup delay sequence mismatch");
    }
    // Link down: setup refuses after the poll.
    let mut down = Fake::new();
    down.regs[(PCIE_STATUS / 4) as usize] = 0x80;
    if setup(&mut down, &host) != Err(Error::LinkDown) {
        return TestResult::Fail("link-down setup did not refuse");
    }
    // Endpoint mode refuses before link start.
    let mut ep = Fake::new();
    ep.regs[(PCIE_STATUS / 4) as usize] = 0x20 | 0x10;
    if setup(&mut ep, &host) != Err(Error::NotRootComplex) {
        return TestResult::Fail("endpoint mode did not refuse");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_setup_programming);

fn smoke_brcmstb_config_translation() -> TestResult {
    let mut fake = Fake::new();
    // VL805 xHCI at 01:00.0: index = 1 << 20.
    fake.add_downstream(
        1 << 20,
        &[
            (0x00, 0x3483_1106),
            (0x08, 0x0c03_3000),
            (0x10, 0x0000_0004),
        ],
    );
    // Root bus: devfn 0 is the RC registers, anything else absent.
    if config_read32(&mut fake, 0, 0, 0) != 0x2711_14e4 {
        return TestResult::Fail("root config read mismatch");
    }
    if config_read32(&mut fake, 0, 8, 0) != u32::MAX {
        return TestResult::Fail("root devfn != 0 answered");
    }
    // Downstream: index programmed, data window answers.
    if config_read32(&mut fake, 1, 0, 0) != 0x3483_1106
        || fake.regs[(EXT_CFG_INDEX / 4) as usize] != 1 << 20
    {
        return TestResult::Fail("downstream config read/index mismatch");
    }
    if config_read16(&mut fake, 1, 0, 0x02) != 0x3483 || config_read8(&mut fake, 1, 0, 0x0b) != 0x0c
    {
        return TestResult::Fail("downstream sub-dword read mismatch");
    }
    config_write32(&mut fake, 1, 0, 0x10, 0xc000_0004);
    config_write16(&mut fake, 1, 0, 0x04, 0x0006);
    config_write8(&mut fake, 1, 0, 0x3c, 0x1a);
    if config_read32(&mut fake, 1, 0, 0x10) != 0xc000_0004
        || config_read16(&mut fake, 1, 0, 0x04) != 0x0006
        || config_read8(&mut fake, 1, 0, 0x3c) != 0x1a
    {
        return TestResult::Fail("downstream config write mismatch");
    }
    // Absent downstream slot reads all-ones.
    if config_read32(&mut fake, 1, 8, 0) != u32::MAX {
        return TestResult::Fail("absent slot answered");
    }
    // Link down: downstream accesses refused (would abort on HW),
    // writes dropped; root still answers.
    fake.regs[(PCIE_STATUS / 4) as usize] = 0x80;
    config_write32(&mut fake, 1, 0, 0x10, 0xdead_0004);
    if config_read32(&mut fake, 1, 0, 0) != u32::MAX
        || config_read32(&mut fake, 0, 0, 0) != 0x2711_14e4
    {
        return TestResult::Fail("link-down config gate mismatch");
    }
    fake.regs[(PCIE_STATUS / 4) as usize] = 0x80 | 0x20 | 0x10;
    if config_read32(&mut fake, 1, 0, 0x10) != 0xc000_0004 {
        return TestResult::Fail("link-down write was not dropped");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_config_translation);

fn smoke_brcmstb_enumerate_and_bridge() -> TestResult {
    let host = match pi4_host() {
        Ok(host) => host,
        Err(failed) => return failed,
    };
    let mut fake = Fake::new();
    fake.add_downstream(
        1 << 20,
        &[
            (0x00, 0x3483_1106),
            (0x08, 0x0c03_3000),
            (0x0c, 0x0000_0000),
        ],
    );
    program_bridge(&mut fake, &host);
    // Bus numbers primary 0 / secondary 1 / subordinate 1, memory
    // window 0xc0000000..=0xffffffff, command MEM|BUS_MASTER.
    if fake.regs[0x18 / 4] != 0x0001_0100
        || fake.regs[0x20 / 4] != 0xfff0_c000
        || fake.regs[1] & 0x6 != 0x6
    // command register, offset 0x04
    {
        return TestResult::Fail("bridge header programming mismatch");
    }
    let devices = enumerate(&mut fake, &host);
    if devices.len() != 2 {
        return TestResult::Fail("expected root bridge + xHCI");
    }
    let (rc, xhci) = (devices[0], devices[1]);
    if rc.id.vendor != 0x14e4 || rc.id.device != 0x2711 || rc.id.class != 0x060400 {
        return TestResult::Fail("root bridge identity mismatch");
    }
    if xhci.id.vendor != 0x1106 || xhci.id.device != 0x3483 || xhci.id.class != 0x0c0330 {
        return TestResult::Fail("xHCI identity mismatch");
    }
    match xhci.kind {
        crate::BusKind::Pcie { addr, cfg_phys } => {
            if addr.bus != 1
                || addr.device != 0
                || addr.function != 0
                || cfg_phys.raw() != host.reg + (1 << 20)
            {
                return TestResult::Fail("xHCI address/cfg key mismatch");
            }
        }
        _ => return TestResult::Fail("xHCI is not a PCIe device"),
    }
    // IBAR size encoding table (Linux brcm_pcie_encode_ibar_size).
    if encode_ibar_size(0) != 0
        || encode_ibar_size(1 << 12) != 0x1c
        || encode_ibar_size(1 << 15) != 0x1f
        || encode_ibar_size(1 << 16) != 1
        || encode_ibar_size(1 << 32) != 17
        || encode_ibar_size(1 << 37) != 0
    {
        return TestResult::Fail("ibar size encoding mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_enumerate_and_bridge);

fn smoke_brcmstb_msi_controller() -> TestResult {
    use super::{
        compose_msi_msg, enable_msi_regs, msi_ack, msi_pending, msi_set_masked, msi_target_addr,
        Inbound, MsiLayout, INTR2_CPU_BASE, MISC_REVISION, MSI_BAR_CONFIG_HI, MSI_BAR_CONFIG_LO,
        MSI_DATA_CONFIG, MSI_INTR2_BASE, MSI_INT_CLR, MSI_INT_MASK_CLR, MSI_INT_MASK_SET,
        MSI_INT_STATUS,
    };
    let host = match pi4_host() {
        Ok(host) => host,
        Err(failed) => return failed,
    };
    // Pi 4 inbound: PCI 0, 4 GiB viewport -> ends at 4 GiB, not
    // below it, so Linux picks the >4 GiB target.
    if msi_target_addr(host.inbound) != 0xf_ffff_fffc {
        return TestResult::Fail("Pi 4 MSI target must be GT_4GB");
    }
    let lt = Inbound {
        pci_offset: 0,
        cpu: 0,
        size: 0x8000_0000,
        viewport: 0x8000_0000,
    };
    let above = Inbound {
        pci_offset: 0x1_0000_0000,
        ..lt
    };
    if msi_target_addr(lt) != 0x0_ffff_fffc || msi_target_addr(above) != 0x0_ffff_fffc {
        return TestResult::Fail("MSI LT_4GB target selection mismatch");
    }
    // Non-legacy (rev >= 0x0303): own INTR2 block, 32 vectors.
    let mut fake = Fake::new();
    fake.regs[(MISC_REVISION / 4) as usize] = 0x0303;
    let layout = enable_msi_regs(&mut fake, &host);
    let at = |offset: u64| fake.regs[(offset / 4) as usize];
    if layout != MsiLayout::for_revision(0x0303)
        || layout.intr_base != MSI_INTR2_BASE
        || layout.vectors != 32
        || at(MSI_INTR2_BASE + MSI_INT_MASK_CLR) != u32::MAX
        || at(MSI_INTR2_BASE + MSI_INT_CLR) != u32::MAX
        || at(MSI_BAR_CONFIG_LO) != 0xffff_fffd
        || at(MSI_BAR_CONFIG_HI) != 0xf
        || at(MSI_DATA_CONFIG) != 0xffe0_6540
    {
        return TestResult::Fail("MSI set_regs (non-legacy) mismatch");
    }
    if compose_msi_msg(0xf_ffff_fffc, 5) != (0xf_ffff_fffc, 0x6545) {
        return TestResult::Fail("MSI compose mismatch");
    }
    fake.regs[((MSI_INTR2_BASE + MSI_INT_STATUS) / 4) as usize] = (1 << 5) | (1 << 31);
    if msi_pending(&mut fake, layout) != (1 << 5) | (1u32 << 31) {
        return TestResult::Fail("MSI pending mismatch");
    }
    msi_ack(&mut fake, layout, 5);
    msi_set_masked(&mut fake, layout, 5, true);
    msi_set_masked(&mut fake, layout, 6, false);
    let at = |offset: u64| fake.regs[(offset / 4) as usize];
    if at(MSI_INTR2_BASE + MSI_INT_CLR) != 1 << 5
        || at(MSI_INTR2_BASE + MSI_INT_MASK_SET) != 1 << 5
        || at(MSI_INTR2_BASE + MSI_INT_MASK_CLR) != 1 << 6
    {
        return TestResult::Fail("MSI ack/mask mismatch");
    }
    // Legacy (rev < 0x0303): 8 vectors in bits 31:24 of INTR2_CPU.
    let mut legacy = Fake::new();
    legacy.regs[(MISC_REVISION / 4) as usize] = 0x0302;
    let layout = enable_msi_regs(&mut legacy, &host);
    let at = |offset: u64| legacy.regs[(offset / 4) as usize];
    if layout.intr_base != INTR2_CPU_BASE
        || layout.vectors != 8
        || layout.mask() != 0xff00_0000
        || at(INTR2_CPU_BASE + MSI_INT_MASK_CLR) != 0xff00_0000
        || at(MSI_DATA_CONFIG) != 0xfff8_6540
    {
        return TestResult::Fail("MSI set_regs (legacy) mismatch");
    }
    legacy.regs[((INTR2_CPU_BASE + MSI_INT_STATUS) / 4) as usize] = 0x8100_0001;
    if msi_pending(&mut legacy, layout) != 0x81 {
        return TestResult::Fail("legacy MSI pending shift mismatch");
    }
    msi_ack(&mut legacy, layout, 7);
    let at = |offset: u64| legacy.regs[(offset / 4) as usize];
    if at(INTR2_CPU_BASE + MSI_INT_CLR) != 1u32 << 31 {
        return TestResult::Fail("legacy MSI ack shift mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_msi_controller);

fn smoke_brcmstb_intx_routing() -> TestResult {
    use super::resolve_intx;
    // BCM2711 shape: pin A mapped to GIC_SPI 143 level-high,
    // interrupt-map-mask <0 0 0 7>; pins B-D unmapped in the DT.
    let one = be(&[1]);
    let three = be(&[3]);
    let gic_phandle = be(&[7]);
    let mask = be(&[0, 0, 0, 7]);
    let map = be(&[0, 0, 0, 1, 7, 0, 143, 4]);
    let children = [
        TreeNode {
            name: "interrupt-controller@40041000",
            props: &[
                ("compatible", b"arm,gic-400\0"),
                ("interrupt-controller", EMPTY),
                ("#interrupt-cells", &three[..]),
                ("phandle", &gic_phandle[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "pcie@7d500000",
            props: &[
                ("compatible", b"brcm,bcm2711-pcie\0"),
                ("device_type", b"pci\0"),
                ("#address-cells", &three[..]),
                ("#interrupt-cells", &one[..]),
                ("interrupt-map-mask", &mask[..]),
                ("interrupt-map", &map[..]),
            ],
            children: &[],
        },
    ];
    let blob = build_rooted(&[("interrupt-parent", &gic_phandle[..])], &children);
    // Downstream xHCI 01:00.0 pin A -> INTID 32 + 143, level.
    if resolve_intx(&blob, 0, 1, 0, 1) != Some((175, true)) {
        return TestResult::Fail("INTx pin A must resolve to GIC INTID 175");
    }
    // Pins B-D have no DT mapping: refuse, do not invent SPIs.
    if resolve_intx(&blob, 0, 1, 0, 2).is_some()
        || resolve_intx(&blob, 0, 1, 0, 4).is_some()
        || resolve_intx(&blob, 0, 1, 0, 0).is_some()
    {
        return TestResult::Fail("unmapped INTx pin resolved");
    }
    TestResult::Pass
}
kernel_test_in!("bus/brcmstb", smoke_brcmstb_intx_routing);
