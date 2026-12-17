// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/irqchip/irq-bcm2835-aux.c (GPL-2.0)
//   Status-bit decoding and child numbering mirrored.
// - arch/arm/boot/dts/broadcom/bcm2711.dtsi and
//   bcm283x.dtsi (GPL-2.0)
//   Node shapes mirrored in the fixture trees.
// Modified for NARF. Attribution updated 2026-12-16.

//! Fixture tests over a register model and
//! BCM2711/BCM283x-shaped trees.

extern crate alloc;

use super::{pending, pending_hwirqs, xlate, Regs, IRQ_SPI1, IRQ_SPI2, IRQ_UART};
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

const EMPTY: &[u8] = &[];

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

#[derive(Debug)]
struct Fake {
    status: u32,
}

impl Regs for Fake {
    fn read32(&mut self, offset: u64) -> u32 {
        if offset == 0 {
            self.status
        } else {
            0
        }
    }
    fn write32(&mut self, _offset: u64, _value: u32) {}
}

fn smoke_bcm2835_aux_intc_xlate_and_pending() -> TestResult {
    // One-cell xlate: UART/SPI1/SPI2 only.
    if xlate(0) != Some(IRQ_UART)
        || xlate(1) != Some(IRQ_SPI1)
        || xlate(2) != Some(IRQ_SPI2)
        || xlate(3).is_some()
        || xlate(u32::MAX).is_some()
    {
        return TestResult::Fail("aux xlate mismatch");
    }
    // Idle status reports nothing.
    let (_pending, n) = pending_hwirqs(0);
    if n != 0 {
        return TestResult::Fail("idle AUX_IRQ reported pending");
    }
    // All three children, in child order; unknown bits
    // above bit 2 are ignored.
    let (pending, n) = pending_hwirqs(0b111 | (1 << 31));
    if pending[..n] != [IRQ_UART, IRQ_SPI1, IRQ_SPI2] {
        return TestResult::Fail("AUX_IRQ pending decode mismatch");
    }
    // SPI2 alone, read through the register model.
    let mut fake = Fake { status: 1 << 2 };
    let (pending, n) = pending(&mut fake);
    if pending[..n] != [IRQ_SPI2] {
        return TestResult::Fail("AUX_IRQ register decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_bcm2835_aux_intc_xlate_and_pending);

fn smoke_bcm2835_aux_intc_dt_resolve() -> TestResult {
    use crate::of_irq::{resolve_aux_by_path, resolve_gic_spi_by_path};
    // BCM2711 shape: the aux-intc node's parent is the
    // GIC (SPI 29, level), children carry one-cell
    // specifiers through `interrupt-parent`.
    let one = be(&[1]);
    let three = be(&[3]);
    let gic_phandle = be(&[1]);
    let aux_phandle = be(&[2]);
    let aux_reg = be(&[0x7e21_5000, 0x4]);
    let aux_parent_irq = be(&[0, 29, 4]);
    let uart_irq = be(&[0]);
    let spi1_irq = be(&[1]);
    let spi2_irq = be(&[2]);
    let bad_irq = be(&[3]);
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
            name: "aux-intc@7e215000",
            props: &[
                ("compatible", b"brcm,bcm2835-aux-intc\0"),
                ("reg", &aux_reg[..]),
                ("interrupt-controller", EMPTY),
                ("#interrupt-cells", &one[..]),
                ("interrupt-parent", &gic_phandle[..]),
                ("interrupts", &aux_parent_irq[..]),
                ("phandle", &aux_phandle[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "serial@7e215040",
            props: &[
                ("interrupt-parent", &aux_phandle[..]),
                ("interrupts", &uart_irq[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "spi@7e215080",
            props: &[
                ("interrupt-parent", &aux_phandle[..]),
                ("interrupts", &spi1_irq[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "spi@7e2150c0",
            props: &[
                ("interrupt-parent", &aux_phandle[..]),
                ("interrupts", &spi2_irq[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "bad@0",
            props: &[
                ("interrupt-parent", &aux_phandle[..]),
                ("interrupts", &bad_irq[..]),
            ],
            children: &[],
        },
    ];
    let blob = build_rooted(&[("interrupt-parent", &gic_phandle[..])], &children);
    if resolve_aux_by_path(&blob, "/serial@7e215040", 0) != Some(IRQ_UART)
        || resolve_aux_by_path(&blob, "/spi@7e215080", 0) != Some(IRQ_SPI1)
        || resolve_aux_by_path(&blob, "/spi@7e2150c0", 0) != Some(IRQ_SPI2)
        || resolve_aux_by_path(&blob, "/bad@0", 0).is_some()
        || resolve_aux_by_path(&blob, "/serial@7e215040", 1).is_some()
    {
        return TestResult::Fail("AUX DT resolution mismatch");
    }
    // The aux-intc parent resolves to GIC SPI 29
    // (INTID 61, level); the one-cell child specifier
    // is refused by the GIC resolver, not misread.
    if resolve_gic_spi_by_path(&blob, "/aux-intc@7e215000", 0) != Some((61, true))
        || resolve_gic_spi_by_path(&blob, "/serial@7e215040", 0).is_some()
    {
        return TestResult::Fail("AUX parent GIC resolution mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts", smoke_bcm2835_aux_intc_dt_resolve);
