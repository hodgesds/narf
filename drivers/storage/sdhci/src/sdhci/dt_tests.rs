// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DT probe fixtures: a Pi 4 shaped tree with the Linux
//! `bcm2711.dtsi` / `bcm283x.dtsi` node values, plus the
//! iproc32 access discipline over a recording transport.

extern crate alloc;
use super::super::{
    SdhciTransport, REG_BLOCK_COUNT, REG_BLOCK_SIZE, REG_COMMAND, REG_TRANSFER_MODE,
};
use super::{has_enabled_emmc2, parse_node, DtError, HostKind, Iproc32Transport};
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

const EMPTY: &[u8] = &[];
const CPRMAN_PHANDLE: u32 = 0x11;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: root 2/1 cells; `/soc` 1/1 with the three
/// `bcm2711.dtsi` ranges windows holding the Arasan host
/// (`mmc@7e300000`, `interrupts = <2 30>`, clocks
/// `BCM2835_CLOCK_EMMC`); root-level `emmc2bus` 2/1 with its own
/// ranges holding EMMC2 (`mmc@7e340000`,
/// `interrupts = <GIC_SPI 126 IRQ_TYPE_LEVEL_HIGH>` = `<0 126 4>`,
/// clocks `BCM2711_CLOCK_EMMC2`, `broken-cd`, `bus-width = <4>`).
/// Clock specifier cells are opaque to this driver (no clock
/// framework, #1052); the fixture round-trips them.
fn pi4_tree(emmc2_status: &'static [u8]) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000, //
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000, //
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let emmc2bus_ranges = be(&[0, 0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    // Linux `bcm2711.dtsi`: `dma-ranges = <0x0 0xc0000000 0x0
    // 0x00000000 0x40000000>` on emmc2bus (2-cell child/parent),
    // `<0xc0000000 0x0 0x00000000 0x40000000>` on /soc (1-cell
    // child). The firmware rewrites emmc2bus per SoC revision.
    let emmc2bus_dma_ranges = be(&[0, 0xc000_0000, 0, 0, 0x4000_0000]);
    let soc_dma_ranges = be(&[0xc000_0000, 0, 0, 0x4000_0000]);
    let phandle = be(&[CPRMAN_PHANDLE]);
    let sdhci_reg = be(&[0x7e30_0000, 0x100]);
    let sdhci_irq = be(&[2, 30]);
    let sdhci_clk = be(&[CPRMAN_PHANDLE, 28]);
    let emmc2_reg = be(&[0, 0x7e34_0000, 0x100]);
    let emmc2_irq = be(&[0, 126, 4]);
    let emmc2_clk = be(&[CPRMAN_PHANDLE, 51]);
    let bus_width = be(&[4]);
    let soc_children = [
        TreeNode {
            name: "cprman@7e101000",
            props: &[
                ("compatible", b"brcm,bcm2711-cprman\0"),
                ("phandle", &phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "mmc@7e300000",
            props: &[
                ("compatible", b"brcm,bcm2835-sdhci\0"),
                ("reg", &sdhci_reg[..]),
                ("interrupts", &sdhci_irq[..]),
                ("clocks", &sdhci_clk[..]),
            ],
            children: &[],
        },
    ];
    let emmc2_children = [TreeNode {
        name: "mmc@7e340000",
        props: &[
            ("compatible", b"brcm,bcm2711-emmc2\0"),
            ("reg", &emmc2_reg[..]),
            ("interrupts", &emmc2_irq[..]),
            ("clocks", &emmc2_clk[..]),
            ("broken-cd", EMPTY),
            ("bus-width", &bus_width[..]),
            ("status", emmc2_status),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "soc",
                props: &[
                    ("#address-cells", &one[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", &soc_ranges[..]),
                    ("dma-ranges", &soc_dma_ranges[..]),
                ],
                children: &soc_children,
            },
            TreeNode {
                name: "emmc2bus",
                props: &[
                    ("compatible", b"simple-bus\0"),
                    ("#address-cells", &two[..]),
                    ("#size-cells", &one[..]),
                    ("ranges", &emmc2bus_ranges[..]),
                    ("dma-ranges", &emmc2bus_dma_ranges[..]),
                ],
                children: &emmc2_children,
            },
        ],
    )
}

fn smoke_sdhci_dt_parse_pi4_emmc2() -> TestResult {
    let blob = pi4_tree(b"okay\0");
    let host = match parse_node(&blob, "/emmc2bus/mmc@7e340000") {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("emmc2 node did not parse"),
    };
    if host.kind != HostKind::Bcm2711Emmc2
        || host.reg != 0xfe34_0000
        || host.reg_size != 0x100
        || host.interrupts != [0, 126, 4]
        || host.interrupt_cells != 3
        || host.clock_phandle != CPRMAN_PHANDLE
        || host.clock_specifier != 51
        || !host.broken_cd
        || host.bus_width != Some(4)
    {
        return TestResult::Fail("emmc2 parse mismatch");
    }
    // The emmc2bus dma-ranges window: first GiB of CPU RAM at
    // bus offset 0xc0000000.
    match host.dma_range {
        Some(w) if w.bus_addr == 0xc000_0000 && w.cpu_addr == 0 && w.size == 0x4000_0000 => {}
        _ => return TestResult::Fail("emmc2 dma-ranges window mismatch"),
    }
    if !has_enabled_emmc2(&blob) {
        return TestResult::Fail("enabled emmc2 not detected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/sdhci/dt", smoke_sdhci_dt_parse_pi4_emmc2);

fn smoke_sdhci_dt_parse_bcm2835_sdhci() -> TestResult {
    let blob = pi4_tree(b"okay\0");
    let host = match parse_node(&blob, "/soc/mmc@7e300000") {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("bcm2835-sdhci node did not parse"),
    };
    if host.kind != HostKind::Bcm2835
        || host.reg != 0xfe30_0000
        || host.reg_size != 0x100
        || host.interrupts[..2] != [2, 30]
        || host.interrupt_cells != 2
        || host.clock_phandle != CPRMAN_PHANDLE
        || host.broken_cd
    {
        return TestResult::Fail("bcm2835-sdhci parse mismatch");
    }
    // The /soc window parses too (the probe still keeps the
    // legacy Arasan host PIO-only; parsing is not admission).
    match host.dma_range {
        Some(w) if w.bus_addr == 0xc000_0000 && w.cpu_addr == 0 && w.size == 0x4000_0000 => {}
        _ => return TestResult::Fail("bcm2835 dma-ranges window mismatch"),
    }
    let blob = pi4_tree(b"disabled\0");
    if has_enabled_emmc2(&blob) {
        return TestResult::Fail("disabled emmc2 counted as enabled");
    }
    if parse_node(&blob, "/emmc2bus/mmc@7e340000") != Err(DtError::NotOurs) {
        return TestResult::Fail("disabled emmc2 node parsed as ours");
    }
    if parse_node(&blob, "/soc/cprman@7e101000") != Err(DtError::NotOurs)
        || parse_node(&blob, "/soc/missing") != Err(DtError::NotOurs)
    {
        return TestResult::Fail("foreign/missing node parsed as ours");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/sdhci/dt",
    smoke_sdhci_dt_parse_bcm2835_sdhci
);

#[derive(Debug)]
struct Log {
    writes: narf_lib::sync::IrqSafeSpinLock<Vec<(u64, u32)>>,
    regs: narf_lib::sync::IrqSafeSpinLock<[u32; 64]>,
}

// IrqSafeSpinLock has no Default impl, so Log cannot derive it.
impl Default for Log {
    fn default() -> Self {
        Self {
            writes: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
            regs: narf_lib::sync::IrqSafeSpinLock::new([0; 64]),
        }
    }
}

impl SdhciTransport for Log {
    fn read8(&self, offset: u64) -> u8 {
        (self.read32(offset & !3) >> ((offset & 3) * 8)) as u8
    }
    fn read16(&self, offset: u64) -> u16 {
        (self.read32(offset & !3) >> ((offset & 2) * 8)) as u16
    }
    fn read32(&self, offset: u64) -> u32 {
        self.regs.lock()[(offset / 4) as usize]
    }
    fn write8(&self, offset: u64, value: u8) {
        let shift = (offset & 3) * 8;
        let old = self.read32(offset & !3);
        self.write32(
            offset & !3,
            (old & !(0xffu32 << shift)) | (u32::from(value) << shift),
        );
    }
    fn write16(&self, offset: u64, value: u16) {
        let shift = (offset & 2) * 8;
        let old = self.read32(offset & !3);
        self.write32(
            offset & !3,
            (old & !(0xffffu32 << shift)) | (u32::from(value) << shift),
        );
    }
    fn write32(&self, offset: u64, value: u32) {
        self.writes.lock().push((offset, value));
        self.regs.lock()[(offset / 4) as usize] = value;
    }
}

fn smoke_sdhci_dt_iproc32_shadowing() -> TestResult {
    let io = Iproc32Transport::new(Log::default());
    io.clock_changed(25_000_000);
    io.write16(REG_BLOCK_SIZE, 512);
    io.write16(REG_BLOCK_COUNT, 4);
    io.write16(REG_TRANSFER_MODE, 0x003a);
    if !io.inner.writes.lock().is_empty() {
        return TestResult::Fail("shadowed registers reached the bus early");
    }
    if io.read16(REG_BLOCK_SIZE) != 512
        || io.read16(REG_BLOCK_COUNT) != 4
        || io.read16(REG_TRANSFER_MODE) != 0x003a
    {
        return TestResult::Fail("shadow readback mismatch");
    }
    io.write16(REG_COMMAND, 0x1234);
    let writes = io.inner.writes.lock().clone();
    if writes
        != alloc::vec![
            (REG_BLOCK_SIZE, 512 | (4 << 16)),
            (REG_TRANSFER_MODE, 0x1234 << 16 | 0x003a)
        ]
    {
        return TestResult::Fail("command flush order/contents mismatch");
    }
    io.write8(0x29, 0x0f);
    if io.read8(0x29) != 0x0f || io.inner.read32(0x28) != 0x0f00 {
        return TestResult::Fail("8-bit synthesis mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/storage/sdhci/dt", smoke_sdhci_dt_iproc32_shadowing);
