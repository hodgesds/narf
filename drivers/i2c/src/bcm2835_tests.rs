// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BSC I2C fixtures: a Pi 4 shaped DT node (Linux `bcm2711.dtsi`
//! values under the `/soc` ranges) plus write/read/NACK transfers
//! over a behavioural FIFO model.

extern crate alloc;

use super::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Behavioural BSC model: FIFO queues both ways; status reports
/// TXD/RXD/DONE ready unless `nack` is set, in which case ERR is
/// raised once a transfer starts. Control/address/length writes
/// are recorded for assertions.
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
    tx: Vec<u8>,
    rx: VecDeque<u8>,
    nack: bool,
    started: bool,
    addr: u32,
    dlen: u32,
    div: u32,
    starts: u32,
}

impl Model {
    fn queue_rx(&self, bytes: &[u8]) {
        self.inner.lock().rx.extend(bytes.iter().copied());
    }
}

impl BcmRegs for Model {
    fn read32(&self, off: u64) -> u32 {
        let mut inner = self.inner.lock();
        match off {
            REG_S => {
                if inner.nack && inner.started {
                    S_ERR | S_DONE
                } else {
                    S_TXD | S_RXD | S_DONE
                }
            }
            REG_FIFO => u32::from(inner.rx.pop_front().unwrap_or(0)),
            REG_DIV => inner.div,
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        let mut inner = self.inner.lock();
        match off {
            REG_C => {
                if val & C_ST != 0 {
                    inner.started = true;
                    inner.starts += 1;
                }
            }
            REG_FIFO => inner.tx.push(val as u8),
            REG_A => inner.addr = val,
            REG_DLEN => inner.dlen = val,
            REG_DIV => inner.div = val,
            _ => {}
        }
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, CPRMAN clock
/// provider, `i2c@7e205000` (BSC0) enabled with a 100 kHz
/// `clock-frequency`, and a disabled BSC3 node.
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
    let i2c_reg = be(&[0x7e20_5000, 0x1000]);
    let i2c_irq = be(&[0, 85, 4]);
    let i2c_clk = be(&[0x11, 20]);
    let freq = be(&[100_000]);
    let i2c3_reg = be(&[0x7e20_5600, 0x200]);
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
            name: "i2c@7e205000",
            props: &[
                ("compatible", b"brcm,bcm2835-i2c\0"),
                ("reg", &i2c_reg[..]),
                ("interrupts", &i2c_irq[..]),
                ("clocks", &i2c_clk[..]),
                ("clock-frequency", &freq[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "i2c@7e205600",
            props: &[
                ("compatible", b"brcm,bcm2835-i2c\0"),
                ("reg", &i2c3_reg[..]),
                ("status", b"disabled\0"),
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

fn smoke_bcm_i2c_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/i2c@7e205000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("i2c node did not parse"),
    };
    if node.reg != 0xfe20_5000
        || node.reg_size != 0x1000
        || node.interrupts != alloc::vec![0, 85, 4]
        || node.clock != Some((0x11, 20))
        || node.clock_frequency != Some(100_000)
    {
        return TestResult::Fail("i2c parse mismatch");
    }
    if parse_node(&blob, "/soc/i2c@7e205600") != Err(DtError::NotOurs) {
        return TestResult::Fail("disabled BSC3 not declined");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_bcm_i2c_dt_parse_pi4);

fn smoke_bcm_i2c_write_then_read() -> TestResult {
    let model = Model::default();
    model.queue_rx(&[0xde, 0xad]);
    let bus = BcmI2c::new(String::from("i2c-test"), model);
    let mut read = [0u8; 2];
    let mut ops = [I2cOp::Write(&[0x10]), I2cOp::Read(&mut read)];
    if bus.transfer_sync(0x50, &mut ops).is_err() || read != [0xde, 0xad] {
        return TestResult::Fail("write-then-read transfer failed");
    }
    let inner = bus.regs.inner.lock();
    // Two BSC transfers (STOP between; see module docs), the
    // register-address byte reached the FIFO, A/DLEN programmed
    // for the read.
    if inner.starts != 2 || inner.tx != alloc::vec![0x10] || inner.addr != 0x50 || inner.dlen != 2 {
        return TestResult::Fail("transfer programming mismatch");
    }
    drop(inner);
    if bus.transfer_sync(0x80, &mut []) != Err(I2cError::InvalidArgs) {
        return TestResult::Fail("10-bit address not refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_bcm_i2c_write_then_read);

fn smoke_bcm_i2c_nack_and_divider() -> TestResult {
    let model = Model::default();
    model.inner.lock().nack = true;
    let bus = BcmI2c::new(String::from("i2c-test"), model);
    let mut ops = [I2cOp::Write(&[0x00])];
    if bus.transfer_sync(0x50, &mut ops) != Err(I2cError::Nack) {
        return TestResult::Fail("ERR status not surfaced as Nack");
    }
    // Divider: ceil to even; unrepresentable rates refused.
    if divider_for(250_000_000, 100_000) != Some(2500)
        || divider_for(250_000_000, 400_000) != Some(626)
        || divider_for(250_000_000, 100).is_some()
        || divider_for(0, 100_000).is_some()
    {
        return TestResult::Fail("divider computation mismatch");
    }
    let bus = match BcmI2c::with_core_clock(
        String::from("i2c-test"),
        Model::default(),
        250_000_000,
        100_000,
    ) {
        Some(b) => b,
        None => return TestResult::Fail("with_core_clock refused a valid rate"),
    };
    if bus.regs.read32(REG_DIV) != 2500 {
        return TestResult::Fail("DIV not programmed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_bcm_i2c_nack_and_divider);
