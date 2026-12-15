// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: DT discovery against a Pi 4 shaped
//! tree (Linux `bcm283x.dtsi` / `bcm2711.dtsi` node
//! values) and the gate sequences against a register
//! model, including the parent prepare/enable chain.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<Vec<(usize, u32)>>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl Model {
    fn reg(&self, off: usize) -> u32 {
        self.inner
            .lock()
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
}

impl AuxIo for Model {
    fn read32(&self, off: usize) -> u32 {
        self.reg(off)
    }
    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        if let Some(slot) = inner.iter_mut().find(|(o, _)| *o == off) {
            slot.1 = val;
        } else {
            inner.push((off, val));
        }
    }
}

impl AuxIo for Arc<Model> {
    fn read32(&self, off: usize) -> u32 {
        (**self).read32(off)
    }
    fn write32(&self, off: usize, val: u32) {
        (**self).write32(off, val)
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, the
/// CPRMAN provider, and the aux node as in
/// `bcm283x.dtsi` (`reg = <0x7e215000 0x8>`, parent the
/// VPU clock, specifier 20 as the Pi 4 tree states it).
fn pi4_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000,
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000,
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let cprman_phandle = be(&[0x08]);
    let aux_phandle = be(&[0x11]);
    let aux_reg = be(&[0x7e21_5000, 0x8]);
    let aux_parent = be(&[0x08, 20]);
    let soc_children = [
        TreeNode {
            name: "cprman@7e101000",
            props: &[
                ("compatible", b"brcm,bcm2711-cprman\0"),
                ("phandle", &cprman_phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "aux@7e215000",
            props: &[
                ("compatible", b"brcm,bcm2835-aux\0"),
                ("phandle", &aux_phandle[..]),
                ("reg", &aux_reg[..]),
                ("clocks", &aux_parent[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
    ];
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

fn smoke_bcm_aux_clk_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/aux@7e215000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("aux node did not parse"),
    };
    if node.reg != 0xfe21_5000
        || node.reg_size != 0x8
        || node.phandle != 0x11
        || node.parent != Some((0x08, 20))
    {
        return TestResult::Fail("aux parse mismatch");
    }
    if parse_node(&blob, "/soc/cprman@7e101000") != Err(DtError::NotOurs) {
        return TestResult::Fail("non-aux node claimed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_aux_clk_dt_parse_pi4);

fn smoke_bcm_aux_clk_gates() -> TestResult {
    // Parent at a fixture rate (not a hardware claim):
    // the gate passes it through and chains
    // prepare/enable to it.
    let parent = Clock::from_provider(Arc::new(narf_clk::FixedClock::new(250_000_000)), Vec::new());
    let model = Arc::new(Model::default());
    // Firmware left SPI2's bit set; enabling another
    // gate must preserve it.
    model.write32(REG_ENABLES, 1 << CLOCK_SPI2);
    model.write32(REG_IRQ, 0b101);
    let provider = AuxClkProvider::new(model.clone(), Some(parent.clone()));
    if provider.irq_status() != 0b101 {
        return TestResult::Fail("irq status mismatch");
    }
    for id in [CLOCK_UART, CLOCK_SPI1, CLOCK_SPI2] {
        if provider.rate(&[id]) != Ok(250_000_000) {
            return TestResult::Fail("gate rate is not the parent rate");
        }
    }
    // Undefined specifiers refuse everywhere.
    if provider.rate(&[CLOCK_COUNT]) != Err(ClockError::InvalidSpecifier)
        || provider.prepare(&[CLOCK_COUNT]) != Err(ClockError::InvalidSpecifier)
        || provider.enable(&[CLOCK_COUNT]) != Err(ClockError::InvalidSpecifier)
        || provider.enable(&[]) != Err(ClockError::InvalidSpecifier)
        || provider.is_enabled(&[CLOCK_COUNT]).is_some()
    {
        return TestResult::Fail("invalid specifier accepted");
    }
    // A gate cannot move its rate.
    if provider.set_rate(&[CLOCK_UART], 1_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("gate set_rate accepted");
    }
    // Prepare chains to the parent but sets no bit;
    // enable sets exactly the peripheral's bit.
    if provider.prepare(&[CLOCK_SPI1]).is_err() || !parent.is_prepared() {
        return TestResult::Fail("prepare did not chain to parent");
    }
    if model.reg(REG_ENABLES) != 1 << CLOCK_SPI2 {
        return TestResult::Fail("prepare touched AUX_ENABLES");
    }
    if provider.enable(&[CLOCK_SPI1]).is_err() || !parent.is_enabled() {
        return TestResult::Fail("enable did not chain to parent");
    }
    if model.reg(REG_ENABLES) != (1 << CLOCK_SPI2) | (1 << CLOCK_SPI1)
        || provider.is_enabled(&[CLOCK_SPI1]) != Some(true)
        || provider.is_enabled(&[CLOCK_UART]) != Some(false)
    {
        return TestResult::Fail("enable bit mismatch");
    }
    // Disable clears only its own bit and drops the
    // parent enable; unprepare drops the parent prepare.
    provider.disable(&[CLOCK_SPI1]);
    if model.reg(REG_ENABLES) != 1 << CLOCK_SPI2 || parent.is_enabled() {
        return TestResult::Fail("disable mismatch");
    }
    provider.unprepare(&[CLOCK_SPI1]);
    if parent.is_prepared() {
        return TestResult::Fail("unprepare did not chain to parent");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_aux_clk_gates);

fn smoke_bcm_aux_clk_no_parent_rate_unknown() -> TestResult {
    // No resolved parent: gates still work, but no rate
    // is invented for consumers to derive dividers from.
    let model = Arc::new(Model::default());
    let provider = AuxClkProvider::new(model.clone(), None);
    if provider.rate(&[CLOCK_UART]) != Err(ClockError::RateUnknown) {
        return TestResult::Fail("rate stated without a parent");
    }
    if provider.prepare(&[CLOCK_UART]).is_err() || provider.enable(&[CLOCK_UART]).is_err() {
        return TestResult::Fail("gate without parent failed");
    }
    if model.reg(REG_ENABLES) != 1 << CLOCK_UART {
        return TestResult::Fail("gate bit mismatch without parent");
    }
    provider.disable(&[CLOCK_UART]);
    provider.unprepare(&[CLOCK_UART]);
    if model.reg(REG_ENABLES) != 0 {
        return TestResult::Fail("disable mismatch without parent");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_aux_clk_no_parent_rate_unknown);
