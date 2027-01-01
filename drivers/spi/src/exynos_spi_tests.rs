// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug)]
struct FakeRegs {
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
    status: AtomicU32,
    rx_bytes: IrqSafeSpinLock<Vec<u8>>,
}

impl FakeRegs {
    fn new(status: u32, rx: &[u8]) -> Self {
        Self {
            writes: IrqSafeSpinLock::new(Vec::new()),
            status: AtomicU32::new(status),
            rx_bytes: IrqSafeSpinLock::new(rx.to_vec()),
        }
    }
    fn write_log(&self) -> Vec<(u64, u32)> {
        self.writes.lock().clone()
    }
}

impl ExynosSpiRegs for FakeRegs {
    fn read32(&self, off: u64) -> u32 {
        match off {
            REG_STATUS => {
                self.status.load(Ordering::SeqCst) | ((self.rx_bytes.lock().len() as u32) << 15)
            }
            REG_RX_DATA => {
                let mut rx = self.rx_bytes.lock();
                if rx.is_empty() {
                    0
                } else {
                    u32::from(rx.remove(0))
                }
            }
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        self.writes.lock().push((off, val));
    }
}

#[test]
fn mode3_transfer_asserts_cs_and_clocks() {
    let bus = ExynosSpi::new(
        String::from("/spi@10a20000"),
        FakeRegs::new(ST_TX_DONE, &[0x11, 0x22]),
        1,
    );
    bus.set_mode(SpiMode::Mode3).expect("mode3");
    bus.set_feedback_delay(1).expect("feedback delay");
    let mut rx = [0u8; 2];
    bus.transfer(&[0xaa, 0xbb], &mut rx).expect("transfer");
    assert_eq!(rx, [0x11, 0x22]);
    let log = bus.regs.write_log();
    assert!(log.contains(&(REG_FB_CLK, 1)), "{log:?}");
    assert!(log.contains(&(REG_PACKET_CNT, PACKET_CNT_EN | 2)));
    assert!(log.contains(&(
        REG_CH_CFG,
        CH_HS_EN | CH_CPOL_L | CH_CPHA_B | CH_RXCH_ON | CH_TXCH_ON
    )));
    // CS asserted then deasserted.
    let cs: Vec<u32> = log
        .iter()
        .filter(|(off, _)| *off == REG_CS)
        .map(|(_, v)| *v)
        .collect();
    assert!(cs.contains(&(CS_NSC_CNT_2 | CS_AUTO)), "{cs:?}");
    assert_eq!(*cs.last().unwrap(), CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT);
    assert!(log.contains(&(REG_TX_DATA, 0xaa)));
    assert!(log.contains(&(REG_TX_DATA, 0xbb)));
}

#[test]
fn write_then_read_holds_cs() {
    let bus = ExynosSpi::new(
        String::from("x"),
        FakeRegs::new(ST_TX_DONE, &[0, 0, 0x99]),
        1,
    );
    assert!(bus.supports_messages());
    let mut read = [0u8; 1];
    bus.write_then_read(&[1, 2], &mut read).expect("wtr");
    assert_eq!(read, [0x99]);
    let log = bus.regs.write_log();
    assert!(log.contains(&(REG_PACKET_CNT, PACKET_CNT_EN | 3)));
}

#[test]
fn cs_and_freq_admission() {
    let bus = ExynosSpi::with_core_clock(
        String::from("x"),
        FakeRegs::new(ST_TX_DONE, &[]),
        2,
        104_000_000,
    );
    assert_eq!(bus.set_cs(0), Ok(()));
    assert_eq!(bus.set_cs(1), Err(SpiError::InvalidCs));
    assert_eq!(bus.max_speed_hz(), 26_000_000);
    assert_eq!(bus.set_freq(26_000_000), Ok(()));
    assert_eq!(bus.set_freq(26_000_001), Err(SpiError::FrequencyOutOfRange));
    assert_eq!(bus.set_freq(0), Err(SpiError::FrequencyOutOfRange));
    assert_eq!(bus.set_feedback_delay(4), Err(SpiError::HwError(4)));
}

#[test]
fn hw_error_surfaces_and_cs_releases() {
    let bus = ExynosSpi::new(String::from("x"), FakeRegs::new(ST_RX_OVERRUN, &[]), 1);
    let mut rx = [0u8; 1];
    assert_eq!(
        bus.transfer(&[1], &mut rx),
        Err(SpiError::HwError(ST_RX_OVERRUN))
    );
    let log = bus.regs.write_log();
    let cs: Vec<u32> = log
        .iter()
        .filter(|(off, _)| *off == REG_CS)
        .map(|(_, v)| *v)
        .collect();
    assert_eq!(*cs.last().unwrap(), CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT);
}
