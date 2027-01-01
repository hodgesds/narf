// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Debug)]
struct FakeRegs {
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
    utrstat: AtomicU32,
    rx: AtomicU32,
}

impl FakeRegs {
    fn new(utrstat: u32, rx: u8) -> Self {
        Self {
            writes: IrqSafeSpinLock::new(Vec::new()),
            utrstat: AtomicU32::new(utrstat),
            rx: AtomicU32::new(u32::from(rx)),
        }
    }
    fn write_log(&self) -> Vec<(u64, u32)> {
        self.writes.lock().clone()
    }
}

impl ExynosUartRegs for FakeRegs {
    fn read32(&self, off: u64) -> u32 {
        match off {
            REG_UTRSTAT => self.utrstat.load(Ordering::SeqCst),
            REG_URXH => self.rx.load(Ordering::SeqCst),
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        self.writes.lock().push((off, val));
    }
}

fn smoke_exynos_uart_divisor() -> TestResult {
    // 48 MHz / 115200: D = 26.041.., UBRDIV 25, frac 1
    // (d16 = 417 rounded, 417/16 = 26 rem 1).
    let Some(d) = divisor_for(48_000_000, 115_200) else {
        return TestResult::Fail("115200 divisor refused");
    };
    if d.ubrdiv != 25 || d.ufracval != 1 || d.achieved != 48_000_000 / 417 {
        return TestResult::Fail("115200 divisor mismatch");
    }
    // BT rate: 100 MHz / 3 Mbaud needs the fraction:
    // d16 = 33, UBRDIV 1, frac 1, achieved ~3.03 Mbaud.
    let Some(d) = divisor_for(100_000_000, 3_000_000) else {
        return TestResult::Fail("bt divisor refused");
    };
    if d.ubrdiv != 1 || d.ufracval != 1 || d.achieved != 100_000_000 / 33 {
        return TestResult::Fail("bt divisor mismatch");
    }
    // Unrepresentable rates refuse.
    if divisor_for(1_000_000, 3_000_000).is_some()
        || divisor_for(0, 115_200).is_some()
        || divisor_for(48_000_000, 0).is_some()
    {
        return TestResult::Fail("unrepresentable divisor accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_exynos_uart_divisor);

fn smoke_exynos_uart_configure() -> TestResult {
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE, 0), 48_000_000);
    if port.configure(115_200) != Some(48_000_000 / 417) {
        return TestResult::Fail("configure achieved mismatch");
    }
    let log = port.regs.write_log();
    if !log.contains(&(REG_ULCON, ULCON_CS8))
        || !log.contains(&(REG_UFCON, UFCON_FIFOMODE | UFCON_RESETRX | UFCON_RESETTX))
        || !log.contains(&(REG_UBRDIV, 25))
        || !log.contains(&(REG_UFRACVAL, 1))
    {
        return TestResult::Fail("configure register sequence mismatch");
    }
    // Unrepresentable baud programs nothing.
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE, 0), 1_000_000);
    if port.configure(3_000_000).is_some() || !port.regs.write_log().is_empty() {
        return TestResult::Fail("unrepresentable configure programmed registers");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_exynos_uart_configure);

fn smoke_exynos_uart_polled_tx_rx() -> TestResult {
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE | UTRSTAT_RXDR, 0x41), 48_000_000);
    if !port.tx_empty() || !port.write_byte(0x42) {
        return TestResult::Fail("polled tx failed");
    }
    if !port.regs.write_log().contains(&(REG_UTXH, 0x42)) || port.read_byte() != Some(0x41) {
        return TestResult::Fail("polled tx/rx mismatch");
    }
    let port = ExynosUart::new(FakeRegs::new(0, 0), 48_000_000);
    if port.tx_empty() || port.read_byte().is_some() {
        return TestResult::Fail("idle port reported ready");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-serial", smoke_exynos_uart_polled_tx_rx);
