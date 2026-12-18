// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM2835 AUX SPI fixtures: a Pi 4 shaped DT node (Linux
//! `bcm283x.dtsi` values under the `/soc` ranges) plus a
//! full-duplex transfer over a loopback FIFO model.

extern crate alloc;

use super::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Loopback model: variable-width chunks written to TXHOLD/IO
/// reappear, right-aligned per Linux `rd_fifo`, on IO reads;
/// STAT reports the RX level in chunks. CNTL writes and the
/// TXHOLD/IO choice are recorded.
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
    fifo: VecDeque<Vec<u8>>,
    tx: Vec<u8>,
    cntl0_writes: Vec<u32>,
    cntl1_writes: Vec<u32>,
    /// Register offsets of FIFO writes, in order.
    fifo_writes: Vec<u64>,
}

impl AuxRegs for Model {
    fn read32(&self, off: u64) -> u32 {
        let mut inner = self.inner.lock();
        match off {
            REG_CNTL1 => inner.cntl1_writes.last().copied().unwrap_or(0),
            REG_STAT => (inner.fifo.len() as u32) << 16,
            REG_IO => {
                let chunk = inner.fifo.pop_front().unwrap_or_default();
                let mut data = 0u32;
                for (i, byte) in chunk.iter().enumerate() {
                    data |= u32::from(*byte) << (8 * (chunk.len() - 1 - i));
                }
                data
            }
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        let mut inner = self.inner.lock();
        match off {
            REG_CNTL0 => {
                inner.cntl0_writes.push(val);
                if val & CNTL0_CLEARFIFO != 0 {
                    inner.fifo.clear();
                }
            }
            REG_CNTL1 => inner.cntl1_writes.push(val),
            REG_TXHOLD | REG_IO => {
                inner.fifo_writes.push(off);
                // Variable-width field: bit count in the top
                // byte, payload big-endian below it.
                let count = (val >> 27) as usize;
                let mut chunk = Vec::new();
                for i in 0..count {
                    let byte = (val >> (8 * (2 - i))) as u8;
                    inner.tx.push(byte);
                    chunk.push(byte);
                }
                inner.fifo.push_back(chunk);
            }
            _ => {}
        }
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, the aux
/// clock provider, and `spi@7e215080` (SPI1) as in
/// `bcm283x.dtsi`.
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
    let aux_phandle = be(&[0x12]);
    let spi_reg = be(&[0x7e21_5080, 0x40]);
    let spi_irq = be(&[0, 29, 4]);
    let spi_clk = be(&[0x12, 1]);
    let soc_children = [
        TreeNode {
            name: "aux@7e215000",
            props: &[
                ("compatible", b"brcm,bcm2835-aux-clock\0"),
                ("phandle", &aux_phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "spi@7e215080",
            props: &[
                ("compatible", b"brcm,bcm2835-aux-spi\0"),
                ("reg", &spi_reg[..]),
                ("interrupts", &spi_irq[..]),
                ("clocks", &spi_clk[..]),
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

fn smoke_bcm_aux_spi_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/spi@7e215080") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("aux spi node did not parse"),
    };
    if node.reg != 0xfe21_5080
        || node.reg_size != 0x40
        || node.interrupts != alloc::vec![0, 29, 4]
        || node.clock != Some((0x12, 1))
    {
        return TestResult::Fail("aux spi parse mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_aux_spi_dt_parse_pi4);

fn smoke_bcm_aux_spi_loopback_transfer() -> TestResult {
    let bus = AuxSpi::with_core_clock(String::from("spi-test"), Model::default(), 250_000_000);
    // Native CS is legacy CS0 only; CPHA modes are refused.
    if bus.set_cs(1) != Err(SpiError::InvalidCs)
        || bus.set_mode(SpiMode::Mode1) != Err(SpiError::BadHardware)
        || bus.set_mode(SpiMode::Mode3) != Err(SpiError::BadHardware)
    {
        return TestResult::Fail("cs/cpha refusal mismatch");
    }
    if bus.set_cs(0).is_err() || bus.set_mode(SpiMode::Mode2).is_err() {
        return TestResult::Fail("cs/mode config failed");
    }
    if bus.set_freq(1_000_000).is_err() {
        return TestResult::Fail("set_freq failed");
    }
    // 4 bytes: a 3-byte TXHOLD chunk, then a 1-byte IO chunk.
    let mut rx = [0u8; 4];
    if bus.transfer(&[0x9f, 0x01, 0x02, 0x03], &mut rx).is_err() || rx != [0x9f, 1, 2, 3] {
        return TestResult::Fail("loopback transfer mismatch");
    }
    let inner = bus.regs.inner.lock();
    // The transfer CNTL0 carries enable/var-width/MSB-first,
    // CPOL + out-rising for mode 2, and SPEED 124
    // (250 MHz / (2 * (124 + 1)) = 1 MHz); the final CNTL0
    // write is the reset (CLEARFIFO only) and CNTL1 ends at 0.
    let expected = CNTL0_ENABLE
        | CNTL0_VAR_WIDTH
        | CNTL0_MSBF_OUT
        | CNTL0_CPOL
        | CNTL0_OUT_RISING
        | (124 << CNTL0_SPEED_SHIFT);
    if inner.tx != alloc::vec![0x9f, 1, 2, 3]
        || inner.fifo_writes != alloc::vec![REG_TXHOLD, REG_IO]
        || !inner.cntl0_writes.contains(&expected)
        || inner.cntl0_writes.last() != Some(&CNTL0_CLEARFIFO)
        || inner.cntl1_writes.last() != Some(&0)
    {
        return TestResult::Fail("transfer programming mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_aux_spi_loopback_transfer);

fn smoke_bcm_aux_spi_freq_needs_core_clock() -> TestResult {
    // No core rate: set_freq refused rather than programming a
    // guessed divider.
    let bus = AuxSpi::new(String::from("spi-test"), Model::default());
    if bus.set_freq(1_000_000) != Err(SpiError::FrequencyOutOfRange) {
        return TestResult::Fail("set_freq without core clock not refused");
    }
    if speed_for(250_000_000, 125_000_000) != Some(0)
        || speed_for(250_000_000, 1_000_000) != Some(124)
        || speed_for(250_000_000, 200_000_000).is_some()
        || speed_for(250_000_000, 100).is_some()
        || speed_for(0, 1_000_000).is_some()
        || speed_for(250_000_000, 0).is_some()
    {
        return TestResult::Fail("speed computation mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_aux_spi_freq_needs_core_clock);

fn smoke_bcm_aux_spi_irq_helper() -> TestResult {
    // No transfer installed: helper refuses (IRQ_NONE shape).
    let bus = AuxSpi::new(String::from("spi-irq-test"), Model::default());
    if bus.irq_helper() {
        return TestResult::Fail("irq helper without transfer");
    }
    // Arm a 5-byte transfer; the loopback model returns TX
    // as RX. Drive the helper as deliveries would until done.
    bus.begin_irq_transfer(&[1, 2, 3, 4, 5], 5);
    for _ in 0..8 {
        if bus.xfer.lock().as_ref().is_some_and(|x| x.done) {
            break;
        }
        if !bus.irq_helper() {
            return TestResult::Fail("irq helper refused mid-transfer");
        }
    }
    let done_rx = bus
        .xfer
        .lock()
        .as_ref()
        .filter(|x| x.done)
        .map(|x| x.rx.clone());
    if done_rx.as_deref() != Some(&[1, 2, 3, 4, 5][..]) {
        return TestResult::Fail("irq transfer rx mismatch");
    }
    // Completion dropped both CNTL1 enables; a stale
    // delivery now refuses instead of touching the FIFO.
    if bus.irq_helper() {
        return TestResult::Fail("irq helper after completion");
    }
    // CNTL1 arming order: TXEMPTY|IDLE armed at begin.
    let cntl1 = bus.regs.inner.lock().cntl1_writes.clone();
    if !cntl1.contains(&(CNTL1_MSBF_IN | CNTL1_TXEMPTY | CNTL1_IDLE))
        || cntl1.last() != Some(&CNTL1_MSBF_IN)
    {
        return TestResult::Fail("cntl1 irq arming mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_bcm_aux_spi_irq_helper);
