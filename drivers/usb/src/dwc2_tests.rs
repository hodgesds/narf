// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: core identification and FIFO validation
//! against a register model, and DT discovery against a
//! Pi-shaped tree (Linux `bcm283x.dtsi` node shape; the
//! firmware DT's FIFO sizes and GIC specifiers).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A DWC2 register model: sparse word store, writes logged.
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

    fn writes(&self) -> Vec<(usize, u32)> {
        self.inner.lock().writes.clone()
    }
}

struct Shared(Arc<Model>);

impl Dwc2Io for Shared {
    fn read32(&self, off: usize) -> u32 {
        self.0
            .inner
            .lock()
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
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

/// `GHWCFG2` for a host-capable core: 8 host channels (field
/// 7), 8 device endpoints (field 7), internal DMA (2),
/// dynamic FIFO, HNP/SRP capable (op mode 0).
const HWCFG2_PI: u32 = (7 << 14) | (7 << 10) | (1 << 19) | (2 << 3);
/// `GHWCFG3` with the BCM2835 DFIFO depth of 4096 words.
const HWCFG3_PI: u32 = 4096 << 16;

fn smoke_dwc2_identify_and_refusals() -> TestResult {
    let model = Model::new();
    // A DWC2 core id (0x4f542xxx family), global interrupts
    // currently enabled alongside an unrelated AHB bit.
    model.preset(regs::GSNPSID, 0x4f54_280a);
    model.preset(regs::GHWCFG2, HWCFG2_PI);
    model.preset(regs::GHWCFG3, HWCFG3_PI);
    model.preset(regs::GAHBCFG, (1 << 5) | GAHBCFG_GLBL_INTR_EN);
    let core = match identify(&Shared(model.clone())) {
        Ok(core) => core,
        Err(_) => return TestResult::Fail("dwc2 core must identify"),
    };
    if core.host_channels != 8
        || core.dev_endpoints != 8
        || core.architecture != 2
        || !core.dynamic_fifo
        || core.dfifo_depth_words != 4096
        || !core.host_capable()
    {
        return TestResult::Fail("hwcfg decode");
    }
    // The only write masks the global interrupt enable and
    // preserves every other AHB bit.
    if model.writes() != alloc::vec![(regs::GAHBCFG, 1 << 5)] {
        return TestResult::Fail("identify masks global irq only");
    }
    // A non-DWC2 id is refused before any write.
    let alien = Model::new();
    alien.preset(regs::GSNPSID, 0x1234_5678);
    if identify(&Shared(alien.clone())) != Err(Dwc2Error::NotDwc2) || !alien.writes().is_empty() {
        return TestResult::Fail("alien core refused untouched");
    }
    // A device-only op mode (4) is not host-capable, and a
    // peripheral tree is declined while host/otg force host.
    let dev_only = decode_core(0x4f54_3000, (7 << 14) | 4, HWCFG3_PI);
    if !matches!(dev_only, Ok(c) if !c.host_capable()) {
        return TestResult::Fail("device-only op mode");
    }
    if force_mode_bits(DrMode::Host) != Ok(GUSBCFG_FORCEHOSTMODE)
        || force_mode_bits(DrMode::Otg) != Ok(GUSBCFG_FORCEHOSTMODE)
        || force_mode_bits(DrMode::Peripheral) != Err(Dwc2Error::PeripheralOnly)
    {
        return TestResult::Fail("force mode decision");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_identify_and_refusals);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Pi-shaped tree: DWC2 under `/soc` behind `ranges`, with
/// the firmware DT's FIFO sizes (RX 558, NP-TX 32, TX
/// 512x5 + 256x2 words) and two GIC specifiers.
fn pi_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let usb_reg = be(&[0x7e98_0000, 0x1_0000]);
    let interrupts = be(&[0, 73, 4, 0, 40, 4]);
    let rx = be(&[558]);
    let np_tx = be(&[32]);
    let tx = be(&[512, 512, 512, 512, 512, 256, 256]);
    let soc_children = [TreeNode {
        name: "usb@7e980000",
        props: &[
            ("compatible", b"brcm,bcm2835-usb\0"),
            ("reg", &usb_reg[..]),
            ("interrupts", &interrupts[..]),
            ("dr_mode", b"otg\0"),
            ("g-rx-fifo-size", &rx[..]),
            ("g-np-tx-fifo-size", &np_tx[..]),
            ("g-tx-fifo-size", &tx[..]),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_dwc2_dt_parse_and_fifo_plan() -> TestResult {
    let blob = pi_tree();
    let node = match find_dt(&blob) {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("pi dwc2 node must parse"),
    };
    if node.path != "/soc/usb@7e980000"
        || node.reg != 0xfe98_0000
        || node.reg_size != 0x1_0000
        || node.interrupts != [0, 73, 4]
        || node.interrupt_cells != 6
        || node.dr_mode != DrMode::Otg
        || node.rx_fifo_words != Some(558)
        || node.np_tx_fifo_words != Some(32)
        || node.tx_fifo_count != 7
        || node.tx_fifo_words[..7] != [512, 512, 512, 512, 512, 256, 256]
    {
        return TestResult::Fail("pi dwc2 dt fields");
    }
    let core = match decode_core(0x4f54_280a, HWCFG2_PI, HWCFG3_PI) {
        Ok(core) => core,
        Err(_) => return TestResult::Fail("core decode for fifo plan"),
    };
    let plan = match fifo_plan(&node, &core) {
        Ok(Some(plan)) => plan,
        _ => return TestResult::Fail("pi fifo partition must plan"),
    };
    // 558 + 32 + 3072 = 3662 words, inside the 4096 DFIFO;
    // NP-TX starts after RX, TX FIFOs after both.
    if plan.total_words != 3662
        || plan.grxfsiz != 558
        || plan.gnptxfsiz != (32 | (558 << 16))
        || plan.tx_start_words[0] != 590
        || plan.tx_start_words[6] != 590 + 5 * 512 + 256
    {
        return TestResult::Fail("fifo plan encodings");
    }
    // The same partition against a smaller DFIFO overflows,
    // and a tree stating no sizes plans nothing.
    let small = CoreInfo {
        dfifo_depth_words: 1024,
        ..core
    };
    if fifo_plan(&node, &small) != Err(Dwc2Error::FifoOverflow) {
        return TestResult::Fail("fifo overflow refused");
    }
    let bare_node = DtUsb {
        rx_fifo_words: None,
        ..node.clone()
    };
    if fifo_plan(&bare_node, &core) != Ok(None) {
        return TestResult::Fail("unstated fifo sizes plan nothing");
    }
    // A tree without the node declines cleanly.
    let bare = build_rooted(&[], &[]);
    if find_dt(&bare) != Err(Dwc2Error::NotFound) {
        return TestResult::Fail("missing node must be NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_dt_parse_and_fifo_plan);
