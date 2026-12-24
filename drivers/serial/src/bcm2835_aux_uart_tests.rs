// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: DT discovery against a Pi 4 shaped
//! tree (Linux `bcm283x.dtsi` node values), divisor
//! derivation from a stated clock rate, and the
//! configure / polled I/O sequences against a register
//! model. Fixture clock rates are inputs the test
//! states, not hardware claims — the driver itself
//! hardcodes no rate.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

#[derive(Debug, Default)]
struct ModelInner {
    regs: Vec<(usize, u32)>,
    tx: Vec<u8>,
    rx: Vec<u8>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ModelInner::default()),
        }
    }
}

impl Model {
    fn reg(&self, off: usize) -> u32 {
        self.inner
            .lock()
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
}

impl UartIo for Model {
    fn read32(&self, off: usize) -> u32 {
        let mut inner = self.inner.lock();
        match off {
            // LSR: TX always empty; data-ready tracks RX.
            REG_LSR => {
                LSR_TX_EMPTY
                    | if inner.rx.is_empty() {
                        0
                    } else {
                        LSR_DATA_READY
                    }
            }
            REG_IO => {
                if inner.rx.is_empty() {
                    0
                } else {
                    u32::from(inner.rx.remove(0))
                }
            }
            _ => inner
                .regs
                .iter()
                .find(|(o, _)| *o == off)
                .map(|(_, v)| *v)
                .unwrap_or(0),
        }
    }
    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        if off == REG_IO {
            inner.tx.push(val as u8);
            return;
        }
        if let Some(slot) = inner.regs.iter_mut().find(|(o, _)| *o == off) {
            slot.1 = val;
        } else {
            inner.regs.push((off, val));
        }
    }
}

impl UartIo for Arc<Model> {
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
/// aux clock provider, and `serial@7e215040` as in
/// `bcm283x.dtsi` with the node enabled (an overlay's
/// doing on a real board) and a stated current-speed.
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
    let aux_phandle = be(&[0x11]);
    let uart_reg = be(&[0x7e21_5040, 0x40]);
    let uart_irq = be(&[0, 93, 4]);
    let uart_clk = be(&[0x11, 0]);
    let speed = be(&[115_200]);
    let soc_children = [
        TreeNode {
            name: "aux@7e215000",
            props: &[
                ("compatible", b"brcm,bcm2835-aux\0"),
                ("phandle", &aux_phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "serial@7e215040",
            props: &[
                ("compatible", b"brcm,bcm2835-aux-uart\0"),
                ("reg", &uart_reg[..]),
                ("interrupts", &uart_irq[..]),
                ("clocks", &uart_clk[..]),
                ("current-speed", &speed[..]),
                ("status", b"okay\0"),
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

fn smoke_bcm_aux_uart_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/serial@7e215040") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("mini-uart node did not parse"),
    };
    if node.reg != 0xfe21_5040
        || node.reg_size != 0x40
        || node.interrupts != alloc::vec![0, 93, 4]
        || node.clock != Some((0x11, 0))
        || node.current_speed != Some(115_200)
    {
        return TestResult::Fail("mini-uart parse mismatch");
    }
    if parse_node(&blob, "/soc/aux@7e215000") != Err(DtError::NotOurs) {
        return TestResult::Fail("non-uart node claimed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_bcm_aux_uart_dt_parse_pi4);

fn smoke_bcm_aux_uart_divisor() -> TestResult {
    // 250 MHz fixture clock at 115200: steps =
    // round(250e6 / (8 * 115200)) = 271, divisor 270,
    // achieved 250e6 / (8 * 271) = 115313, rounded down.
    if divisor_for(250_000_000, 115_200) != Some(270) || achieved_baud(250_000_000, 270) != 115_313
    {
        return TestResult::Fail("divisor mismatch at fixture rate");
    }
    // A different stated clock gives a different
    // divisor for the same baud — the rate comes from
    // the provider, never a constant in the driver.
    if divisor_for(500_000_000, 115_200) != Some(542) {
        return TestResult::Fail("divisor does not track clock rate");
    }
    // Exact division: 8 * 115200 * 100 = 92.16 MHz.
    if divisor_for(92_160_000, 115_200) != Some(99) || achieved_baud(92_160_000, 99) != 115_200 {
        return TestResult::Fail("exact divisor mismatch");
    }
    // 1 MHz / 8 is above 115200, so one step serves it. From there up
    // to clock/4 (460800 / 4 = 115200) one step is still the nearest.
    if divisor_for(1_000_000, 115_200) != Some(0)
        || divisor_for(460_800, 115_200) != Some(0)
        || achieved_baud(800_000, 0) != 100_000
    {
        return TestResult::Fail("one-step divisor mismatch");
    }
    for (clock, baud) in [
        (0, 115_200),
        (250_000_000, 0),
        // Baud above clock/4: the nearest step count is 0.
        (460_799, 115_200),
        // Divisor wider than the 16-bit register.
        (250_000_000, 100),
    ] {
        if divisor_for(clock, baud).is_some() {
            return TestResult::Fail("unrepresentable baud accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_bcm_aux_uart_divisor);

fn smoke_bcm_aux_uart_configure_and_io() -> TestResult {
    let model = Arc::new(Model::default());
    let uart = MiniUart::new(model.clone(), 250_000_000, None);
    if uart.baud().is_some() {
        return TestResult::Fail("baud stated before configure");
    }
    if uart.configure(115_200) != Ok(115_313) || uart.baud() != Some(115_200) {
        return TestResult::Fail("configure mismatch");
    }
    if model.reg(REG_LCR) != LCR_8BIT
        || model.reg(REG_BAUD) != 270
        || model.reg(REG_IER) != 0
        || model.reg(REG_CNTL) != CNTL_RXEN | CNTL_TXEN
    {
        return TestResult::Fail("configure programming mismatch");
    }
    // Unrepresentable baud refuses without reprogramming.
    if uart.configure(100) != Err(UartError::BadBaud) || model.reg(REG_BAUD) != 270 {
        return TestResult::Fail("bad baud reprogrammed the port");
    }
    uart.write_byte(b'N');
    uart.write_byte(b'\n');
    if model.inner.lock().tx != alloc::vec![b'N', b'\n'] {
        return TestResult::Fail("tx mismatch");
    }
    if uart.read_byte().is_some() {
        return TestResult::Fail("rx from empty fifo");
    }
    model.inner.lock().rx = alloc::vec![b'R', b'x'];
    if uart.read_byte() != Some(b'R') || uart.read_byte() != Some(b'x') {
        return TestResult::Fail("rx mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_bcm_aux_uart_configure_and_io);

fn smoke_bcm_aux_uart_irq_rx_ring() -> TestResult {
    let model = Arc::new(Model::default());
    let uart = MiniUart::new(model.clone(), 250_000_000, None);
    if uart.configure(115_200).is_err() || model.reg(REG_IER) != 0 {
        return TestResult::Fail("configure left IER armed");
    }
    // Arm receive only (IER bit 0); transmit stays
    // masked (polled TX).
    uart.enable_rx_irq();
    if model.reg(REG_IER) != IER_RX {
        return TestResult::Fail("IER receive arm mismatch");
    }
    // Handler drain moves the FIFO into the ring;
    // read_byte pops the ring in order.
    model.inner.lock().rx = alloc::vec![b'i', b'r', b'q'];
    if uart.irq_rx_drain() != 3 || uart.irq_rx_drain() != 0 {
        return TestResult::Fail("irq drain count mismatch");
    }
    if uart.read_byte() != Some(b'i')
        || uart.read_byte() != Some(b'r')
        || uart.read_byte() != Some(b'q')
        || uart.read_byte().is_some()
    {
        return TestResult::Fail("ring readback mismatch");
    }
    // Overflow drops newest and counts: capacity-1
    // usable slots, drain bound respected per call.
    model.inner.lock().rx = alloc::vec![b'x'; RX_RING_CAPACITY + 8];
    let mut moved = 0;
    while uart.irq_rx_drain() > 0 {
        moved += 1;
        if moved > 16 {
            return TestResult::Fail("irq drain did not terminate");
        }
    }
    if uart.rx_dropped() != 9 {
        return TestResult::Fail("ring overflow drop count mismatch");
    }
    uart.disable_irqs();
    if model.reg(REG_IER) != 0 {
        return TestResult::Fail("IER mask mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_bcm_aux_uart_irq_rx_ring);
