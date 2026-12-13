// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835 SPI fixtures: a Pi 4 shaped DT node (Linux
//! `bcm2711.dtsi` values under the `/soc` ranges) plus a
//! full-duplex transfer over a loopback FIFO model.

extern crate alloc;

use super::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Loopback model: bytes written to the FIFO reappear on reads;
/// CS reports TXD/RXD/DONE. CS/DLEN/CLK writes are recorded.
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
    fifo: VecDeque<u8>,
    tx: Vec<u8>,
    cs_writes: Vec<u32>,
    dlen: u32,
    clk: u32,
}

impl BcmRegs for Model {
    fn read32(&self, off: u64) -> u32 {
        let mut inner = self.inner.lock();
        match off {
            REG_CS => CS_TXD | CS_RXD | CS_DONE,
            REG_FIFO => u32::from(inner.fifo.pop_front().unwrap_or(0)),
            REG_CLK => inner.clk,
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        let mut inner = self.inner.lock();
        match off {
            REG_CS => {
                inner.cs_writes.push(val);
                if val & (CS_CLEAR_RX | CS_CLEAR_TX) != 0 && val & CS_TA == 0 {
                    inner.fifo.clear();
                }
            }
            REG_FIFO => {
                inner.tx.push(val as u8);
                inner.fifo.push_back(val as u8);
            }
            REG_DLEN => inner.dlen = val,
            REG_CLK => inner.clk = val,
            _ => {}
        }
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, CPRMAN clock
/// provider, `spi@7e204000` (SPI0) with `num-cs = <2>`.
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
    let cprman_phandle = be(&[0x11]);
    let spi_reg = be(&[0x7e20_4000, 0x1000]);
    let spi_irq = be(&[0, 86, 4]);
    let spi_clk = be(&[0x11, 20]);
    let num_cs = be(&[2]);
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
            name: "spi@7e204000",
            props: &[
                ("compatible", b"brcm,bcm2835-spi\0"),
                ("reg", &spi_reg[..]),
                ("interrupts", &spi_irq[..]),
                ("clocks", &spi_clk[..]),
                ("num-cs", &num_cs[..]),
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

fn smoke_bcm_spi_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/spi@7e204000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("spi node did not parse"),
    };
    if node.reg != 0xfe20_4000
        || node.reg_size != 0x1000
        || node.interrupts != alloc::vec![0, 86, 4]
        || node.clock != Some((0x11, 20))
        || node.num_cs != 2
    {
        return TestResult::Fail("spi parse mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_spi_dt_parse_pi4);

fn smoke_bcm_spi_loopback_transfer() -> TestResult {
    let bus = BcmSpi::new(String::from("spi-test"), Model::default(), 2);
    if bus.set_cs(2) != Err(SpiError::InvalidCs) {
        return TestResult::Fail("cs beyond num-cs accepted");
    }
    if bus.set_cs(1).is_err() || bus.set_mode(SpiMode::Mode3).is_err() {
        return TestResult::Fail("cs/mode config failed");
    }
    let mut rx = [0u8; 4];
    if bus.transfer(&[0x9f, 0x00, 0x00, 0x00], &mut rx).is_err() || rx != [0x9f, 0, 0, 0] {
        return TestResult::Fail("loopback transfer mismatch");
    }
    let inner = bus.regs.inner.lock();
    // DLEN programmed; a TA write carried CS1 + CPOL + CPHA; the
    // final CS write is the reset (DONE + FIFO clears, no TA).
    let ta_write = inner.cs_writes.iter().find(|v| **v & CS_TA != 0);
    let last = inner.cs_writes.last().copied().unwrap_or(0);
    if inner.dlen != 0
        || inner.tx != alloc::vec![0x9f, 0, 0, 0]
        || ta_write != Some(&(1 | CS_CPOL | CS_CPHA | CS_CLEAR_RX | CS_CLEAR_TX | CS_TA))
        || last & CS_TA != 0
        || last & CS_DONE == 0
    {
        return TestResult::Fail("transfer programming mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_spi_loopback_transfer);

fn smoke_bcm_spi_freq_needs_core_clock() -> TestResult {
    // DT-probed shape: no core rate, set_freq refused rather than
    // programming a guessed divider.
    let bus = BcmSpi::new(String::from("spi-test"), Model::default(), 3);
    if bus.set_freq(1_000_000) != Err(SpiError::FrequencyOutOfRange) {
        return TestResult::Fail("set_freq without core clock not refused");
    }
    if divider_for(250_000_000, 125_000_000) != Some(2)
        || divider_for(250_000_000, 31_250_000) != Some(8)
        || divider_for(250_000_000, 100).is_some()
        || divider_for(0, 1_000_000).is_some()
    {
        return TestResult::Fail("divider computation mismatch");
    }
    let bus = BcmSpi::with_core_clock(String::from("spi-test"), Model::default(), 3, 250_000_000);
    if bus.set_freq(31_250_000).is_err() || bus.regs.read32(REG_CLK) != 8 {
        return TestResult::Fail("CLK divider not programmed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_spi_freq_needs_core_clock);
