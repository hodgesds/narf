// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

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

#[test]
fn divisor_exact_and_fractional() {
    // 48 MHz / 115200: D = 26.041.., UBRDIV 25, frac 1
    // (d16 = 417 rounded, 417/16 = 26 rem 1).
    let d = divisor_for(48_000_000, 115_200).expect("divisor");
    assert_eq!(d.ubrdiv, 25);
    assert_eq!(d.ufracval, 1);
    assert_eq!(d.achieved, 48_000_000 / 417);
    // BT rate: 100 MHz / 3 Mbaud needs the fraction:
    // d16 = 33, UBRDIV 1, frac 1, achieved ~3.03 Mbaud.
    let d = divisor_for(100_000_000, 3_000_000).expect("bt divisor");
    assert_eq!(d.ubrdiv, 1);
    assert_eq!(d.ufracval, 1);
    assert_eq!(d.achieved, 100_000_000 / 33);
    // Unrepresentable rates refuse.
    assert_eq!(divisor_for(1_000_000, 3_000_000), None);
    assert_eq!(divisor_for(0, 115_200), None);
    assert_eq!(divisor_for(48_000_000, 0), None);
}

#[test]
fn configure_programs_8n1_fifo_and_divisor() {
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE, 0), 48_000_000);
    let achieved = port.configure(115_200).expect("configure");
    assert_eq!(achieved, 48_000_000 / 417);
    let log = port.regs.write_log();
    assert!(log.contains(&(REG_ULCON, ULCON_CS8)), "{log:?}");
    assert!(log.contains(&(REG_UFCON, UFCON_FIFOMODE | UFCON_RESETRX | UFCON_RESETTX)));
    assert!(log.contains(&(REG_UBRDIV, 25)));
    assert!(log.contains(&(REG_UFRACVAL, 1)));
    // Unrepresentable baud programs nothing.
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE, 0), 1_000_000);
    assert_eq!(port.configure(3_000_000), None);
    assert!(port.regs.write_log().is_empty());
}

#[test]
fn polled_tx_rx() {
    let port = ExynosUart::new(FakeRegs::new(UTRSTAT_TXFE | UTRSTAT_RXDR, 0x41), 48_000_000);
    assert!(port.tx_empty());
    assert!(port.write_byte(0x42));
    assert!(port.regs.write_log().contains(&(REG_UTXH, 0x42)));
    assert_eq!(port.read_byte(), Some(0x41));

    let port = ExynosUart::new(FakeRegs::new(0, 0), 48_000_000);
    assert!(!port.tx_empty());
    assert_eq!(port.read_byte(), None);
}
