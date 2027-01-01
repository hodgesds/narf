// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The i801 host against a model of its I/O ports.

use core::sync::atomic::AtomicU32;

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;
use narf_scheduler::block_on_spin;

const BASE: u16 = 0xEFA0;

/// The register file. A command ends at once, unless the bus hangs.
#[derive(Debug)]
struct Ports {
    regs: IrqSafeSpinLock<[u8; 32]>,
    hangs: AtomicBool,
}

impl Ports {
    fn reg(&self, off: u16) -> u8 {
        self.regs.lock()[usize::from(off)]
    }
}

impl PortIo for Ports {
    fn inb(&self, port: u16) -> u8 {
        self.reg(port - BASE)
    }

    fn outb(&self, port: u16, value: u8) {
        let off = port - BASE;
        let mut regs = self.regs.lock();
        if off == SMBHSTSTS {
            // Write 1 to clear; HOST_BUSY is read-only.
            regs[0] &= !(value & !SMBHSTSTS_HOST_BUSY);
            return;
        }
        regs[usize::from(off)] = value;
        if off != SMBHSTCNT {
            return;
        }
        if value & SMBHSTCNT_KILL != 0 {
            regs[0] = (regs[0] & !SMBHSTSTS_HOST_BUSY) | SMBHSTSTS_FAILED;
        } else if value & SMBHSTCNT_START != 0 {
            if self.hangs.load(Ordering::SeqCst) {
                regs[0] |= SMBHSTSTS_HOST_BUSY;
            } else {
                regs[0] |= SMBHSTSTS_INTR;
                if regs[usize::from(SMBHSTADD)] & 1 != 0 {
                    regs[usize::from(SMBHSTDAT0)] = 0x5A;
                    regs[usize::from(SMBHSTDAT1)] = 0xA5;
                }
            }
        }
    }
}

fn bar(idx: u8, kind: BarKind, phys: u64, size: u64) -> Option<Bar> {
    Some(Bar {
        idx,
        kind,
        phys: PhysAddr::new(phys),
        size,
    })
}

/// `i801_probe` takes the memory BAR when there is one, and the ports of BAR 4
/// on every other part.
fn smoke_i801_picks_the_register_bar() -> TestResult {
    let memory = BarKind::Mmio64 {
        prefetchable: false,
    };
    let io = bar(SMBBAR, BarKind::Io, 0xEFA0, 0x20);
    let mmio = bar(SMBBAR_MMIO, memory, 0x60_0000_0000, 0x100);
    let picked = |smbbar, mmio| register_bar(smbbar, mmio).map(|bar| bar.idx);
    if picked(io, mmio) != Some(SMBBAR_MMIO) {
        return TestResult::Fail("the memory BAR was not used");
    }
    if picked(io, None) != Some(SMBBAR)
        || picked(io, bar(0, BarKind::Io, 0x3000, 0x20)) != Some(SMBBAR)
        || picked(io, bar(0, memory, 0, 0x100)) != Some(SMBBAR)
    {
        return TestResult::Fail("BAR 4 was not used");
    }
    if picked(None, mmio).is_some() || picked(bar(4, BarKind::Io, 0, 0x20), mmio).is_some() {
        return TestResult::Fail("a host without a base address was used");
    }
    let ports = io.as_ref().and_then(port_range);
    let want = cfg!(target_arch = "x86_64").then_some((0xEFA0, 0xEFBF));
    if ports != want {
        return TestResult::Fail("the ports of BAR 4 are wrong");
    }
    if mmio.as_ref().and_then(port_range).is_some()
        || bar(4, BarKind::Io, 0x1_0000, 0x20)
            .as_ref()
            .and_then(port_range)
            .is_some()
    {
        return TestResult::Fail("a BAR without ports has some");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_i801_picks_the_register_bar);

/// Transfers through I/O ports, a bus that hangs, the way back to the settings
/// of the firmware, and AML that takes the host over.
fn smoke_i801_runs_through_io_ports() -> TestResult {
    let ports = Arc::new(Ports {
        regs: IrqSafeSpinLock::new([0; 32]),
        hangs: AtomicBool::new(false),
    });
    ports.outb(BASE + SMBAUXCTL, 0x83);
    ports.outb(BASE + SMBHSTCNT, 0x01);
    let window = Window::Ports {
        io: ports.clone(),
        base: BASE,
    };
    let smbus = Arc::new(I801Smbus::with_window(String::from("test-i801"), window));
    let config = Arc::new(AtomicU32::new(0));
    let written = config.clone();
    let pm = I801Pm::new(
        smbus.clone(),
        0x16,
        Box::new(move |value| written.store(value.into(), Ordering::SeqCst)),
    );
    if config.load(Ordering::SeqCst) != 0x13 || ports.reg(SMBAUXCTL) != 0x80 {
        return TestResult::Fail("the host was not set up");
    }

    let mut word = [0; 2];
    let read =
        block_on_spin(smbus.transfer(0x50, &mut [I2cOp::Write(&[0x22]), I2cOp::Read(&mut word)]));
    if read != Ok(())
        || word != [0x5A, 0xA5]
        || ports.reg(SMBHSTADD) != 0xA1
        || ports.reg(SMBHSTCMD) != 0x22
        || ports.reg(SMBHSTCNT) != I801_WORD_DATA | SMBHSTCNT_START
        || ports.reg(SMBHSTSTS) != 0
    {
        return TestResult::Fail("a word did not come through the ports");
    }
    let send = || block_on_spin(smbus.transfer(0x50, &mut [I2cOp::Write(&[0x33])]));
    if send() != Ok(()) || ports.reg(SMBHSTCNT) != I801_BYTE | SMBHSTCNT_START {
        return TestResult::Fail("Send Byte is wrong");
    }

    ports.hangs.store(true, Ordering::SeqCst);
    if send() != Err(I2cError::Timeout) || ports.reg(SMBHSTCNT) != 0 || ports.reg(SMBHSTSTS) != 0 {
        return TestResult::Fail("a hanging command was not stopped");
    }
    ports.hangs.store(false, Ordering::SeqCst);
    if send() != Ok(()) {
        return TestResult::Fail("the host did not work after a hanging command");
    }

    smbus.leave_to_firmware();
    ports.outb(BASE + SMBHSTCNT, 0x55 & !SMBHSTCNT_START);
    if send() != Err(I2cError::Busy) || ports.reg(SMBHSTCNT) != 0x15 {
        return TestResult::Fail("the driver used the registers of the firmware");
    }
    pm.shutdown();
    if config.load(Ordering::SeqCst) != 0x16 || ports.reg(SMBHSTCNT) != 0x01 {
        return TestResult::Fail("the firmware did not get its settings back");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-i2c", smoke_i801_runs_through_io_ports);
