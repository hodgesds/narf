// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/irqchip/irq-bcm2835.c (GPL-2.0+)
//   Register offsets, shortcut table and priority order mirrored.
// - arch/arm/boot/dts/broadcom/bcm283x.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture tree.
// Modified for NARF. Attribution updated 2026-12-13.

//! Fixture tests over a recording register model and a
//! BCM283x-shaped tree.

extern crate alloc;

use super::{mask, next_pending, pending_hwirqs, unmask, xlate, Regs, REG_DISABLE, REG_ENABLE};
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

const EMPTY: &[u8] = &[];

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

#[derive(Debug)]
struct Fake {
    regs: [u32; 16],
}

impl Fake {
    fn new() -> Self {
        Self { regs: [0; 16] }
    }
    fn set(&mut self, offset: u64, value: u32) {
        self.regs[(offset / 4) as usize] = value;
    }
    fn at(&self, offset: u64) -> u32 {
        self.regs[(offset / 4) as usize]
    }
}

impl Regs for Fake {
    fn read32(&mut self, offset: u64) -> u32 {
        self.at(offset)
    }
    fn write32(&mut self, offset: u64, value: u32) {
        self.set(offset, value);
    }
}

fn smoke_bcm2835_intc_xlate_and_mask() -> TestResult {
    // armctrl_xlate: bank/irq range checks, hwirq = bank<<5|irq.
    if xlate(0, 7) != Some(7)
        || xlate(1, 16) != Some(48)
        || xlate(2, 30) != Some(94)
        || xlate(0, 8).is_some()
        || xlate(3, 0).is_some()
        || xlate(1, 32).is_some()
    {
        return TestResult::Fail("armctrl xlate mismatch");
    }
    // Mask/unmask write the bit to the source's own bank
    // disable/enable register (bank order 0x24/0x1c/0x20 disable,
    // 0x18/0x10/0x14 enable).
    let mut fake = Fake::new();
    mask(&mut fake, 94); // bank 2, irq 30 (Arasan SDIO)
    unmask(&mut fake, 48); // bank 1, irq 16 (DMA0)
    mask(&mut fake, 3); // bank 0
    if fake.at(REG_DISABLE[2]) != 1 << 30
        || fake.at(REG_ENABLE[1]) != 1 << 16
        || fake.at(REG_DISABLE[0]) != 1 << 3
        || REG_DISABLE != [0x24, 0x1c, 0x20]
        || REG_ENABLE != [0x18, 0x10, 0x14]
    {
        return TestResult::Fail("armctrl mask/unmask bank offsets mismatch");
    }
    // Out-of-range hwirq writes nothing.
    let mut fake = Fake::new();
    mask(&mut fake, 0x63);
    unmask(&mut fake, 8);
    if fake.regs != [0; 16] {
        return TestResult::Fail("invalid hwirq wrote a register");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_bcm2835_intc_xlate_and_mask);

fn smoke_bcm2835_intc_pending_priority() -> TestResult {
    let mut fake = Fake::new();
    if next_pending(&mut fake).is_some() {
        return TestResult::Fail("idle controller reported pending");
    }
    // Bank 2 summary only: lowest bank-2 pending bit.
    fake.set(0x00, 1 << 9);
    fake.set(0x08, (1 << 30) | (1 << 4));
    if next_pending(&mut fake) != Some((2 << 5) | 4) {
        return TestResult::Fail("bank2 pending priority mismatch");
    }
    // Bank 1 summary beats bank 2.
    fake.set(0x00, (1 << 9) | (1 << 8));
    fake.set(0x04, 1 << 16);
    if next_pending(&mut fake) != Some((1 << 5) | 16) {
        return TestResult::Fail("bank1 pending priority mismatch");
    }
    // Shortcut bits beat bank summaries: bit 15 is the first
    // bank-2 shortcut (irq 21), bit 10 the first bank-1 (irq 7).
    fake.set(0x00, (1 << 9) | (1 << 8) | (1 << 15));
    if next_pending(&mut fake) != Some((2 << 5) | 21) {
        return TestResult::Fail("bank2 shortcut translation mismatch");
    }
    fake.set(0x00, (1 << 15) | (1 << 10));
    if next_pending(&mut fake) != Some((1 << 5) | 7) {
        return TestResult::Fail("bank1 shortcut priority mismatch");
    }
    // Last shortcut: bit 20 -> bank 2 irq 30 (Arasan).
    fake.set(0x00, 1 << 20);
    if next_pending(&mut fake) != Some(94) {
        return TestResult::Fail("last shortcut translation mismatch");
    }
    // Bank 0 beats everything; unknown bits are masked off.
    fake.set(0x00, (1 << 20) | (1 << 3) | (1 << 31));
    if next_pending(&mut fake) != Some(3) {
        return TestResult::Fail("bank0 pending priority mismatch");
    }
    // Snapshot: bank0 + shortcut + bank pending, deduplicated
    // (bank-2 irq 30 via both shortcut and pending bit).
    let mut fake = Fake::new();
    fake.set(0x00, (1 << 3) | (1 << 20) | (1 << 9) | (1 << 8));
    fake.set(0x04, 1 << 16);
    fake.set(0x08, (1 << 30) | (1 << 4));
    let (pending, n) = pending_hwirqs(&mut fake);
    if pending[..n] != [3, 94, (1 << 5) | 16, (2 << 5) | 4] {
        return TestResult::Fail("pending snapshot mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_bcm2835_intc_pending_priority);

fn smoke_bcm2835_intc_dt_resolve() -> TestResult {
    use crate::of_irq::{resolve_armctrl_by_path, resolve_gic_spi_by_path};
    // BCM283x shape: root interrupt-parent is the ARMCTRL, the
    // Arasan host carries <2 30>, a bank-0 device <0 3>.
    let two = be(&[2]);
    let intc_phandle = be(&[5]);
    let reg = be(&[0x7e00_b200, 0x200]);
    let arasan_irq = be(&[2, 30]);
    let bank0_irq = be(&[0, 3]);
    let bad_irq = be(&[0, 8]);
    let children = [
        TreeNode {
            name: "interrupt-controller@7e00b200",
            props: &[
                ("compatible", b"brcm,bcm2836-armctrl-ic\0"),
                ("reg", &reg[..]),
                ("interrupt-controller", EMPTY),
                ("#interrupt-cells", &two[..]),
                ("phandle", &intc_phandle[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "mmc@7e300000",
            props: &[("interrupts", &arasan_irq[..])],
            children: &[],
        },
        TreeNode {
            name: "timer@7e003000",
            props: &[("interrupts", &bank0_irq[..])],
            children: &[],
        },
        TreeNode {
            name: "bad@0",
            props: &[("interrupts", &bad_irq[..])],
            children: &[],
        },
    ];
    let blob = build_rooted(&[("interrupt-parent", &intc_phandle[..])], &children);
    if resolve_armctrl_by_path(&blob, "/mmc@7e300000", 0) != Some(94)
        || resolve_armctrl_by_path(&blob, "/timer@7e003000", 0) != Some(3)
        || resolve_armctrl_by_path(&blob, "/bad@0", 0).is_some()
        || resolve_armctrl_by_path(&blob, "/mmc@7e300000", 1).is_some()
    {
        return TestResult::Fail("ARMCTRL DT resolution mismatch");
    }
    // The GIC resolver still refuses the two-cell specifier.
    if resolve_gic_spi_by_path(&blob, "/mmc@7e300000", 0).is_some() {
        return TestResult::Fail("legacy specifier misread as GIC SPI");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_bcm2835_intc_dt_resolve);
