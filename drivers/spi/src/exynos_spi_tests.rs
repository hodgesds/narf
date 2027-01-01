// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_kernel_test::{kernel_test_in, TestResult};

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

fn smoke_exynos_spi_mode3_transfer() -> TestResult {
    let bus = ExynosSpi::new(
        String::from("/spi@10a20000"),
        FakeRegs::new(ST_TX_DONE, &[0x11, 0x22]),
        1,
    );
    if bus.set_mode(SpiMode::Mode3).is_err() || bus.set_feedback_delay(1).is_err() {
        return TestResult::Fail("mode3/feedback-delay config failed");
    }
    let mut rx = [0u8; 2];
    if bus.transfer(&[0xaa, 0xbb], &mut rx).is_err() || rx != [0x11, 0x22] {
        return TestResult::Fail("mode3 transfer mismatch");
    }
    let log = bus.regs.write_log();
    if !log.contains(&(REG_FB_CLK, 1))
        || !log.contains(&(REG_PACKET_CNT, PACKET_CNT_EN | 2))
        || !log.contains(&(
            REG_CH_CFG,
            CH_HS_EN | CH_CPOL_L | CH_CPHA_B | CH_RXCH_ON | CH_TXCH_ON,
        ))
        || !log.contains(&(REG_TX_DATA, 0xaa))
        || !log.contains(&(REG_TX_DATA, 0xbb))
    {
        return TestResult::Fail("mode3 register sequence mismatch");
    }
    // CS asserted then deasserted.
    let cs: Vec<u32> = log
        .iter()
        .filter(|(off, _)| *off == REG_CS)
        .map(|(_, v)| *v)
        .collect();
    if !cs.contains(&(CS_NSC_CNT_2 | CS_AUTO))
        || cs.last() != Some(&(CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT))
    {
        return TestResult::Fail("cs assert/deassert mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_exynos_spi_mode3_transfer);

fn smoke_exynos_spi_write_then_read_holds_cs() -> TestResult {
    let bus = ExynosSpi::new(
        String::from("x"),
        FakeRegs::new(ST_TX_DONE, &[0, 0, 0x99]),
        1,
    );
    if !bus.supports_messages() {
        return TestResult::Fail("supports_messages false");
    }
    let mut read = [0u8; 1];
    if bus.write_then_read(&[1, 2], &mut read).is_err() || read != [0x99] {
        return TestResult::Fail("write_then_read mismatch");
    }
    if !bus
        .regs
        .write_log()
        .contains(&(REG_PACKET_CNT, PACKET_CNT_EN | 3))
    {
        return TestResult::Fail("packet count mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_exynos_spi_write_then_read_holds_cs);

fn smoke_exynos_spi_cs_and_freq_admission() -> TestResult {
    let bus = ExynosSpi::with_core_clock(
        String::from("x"),
        FakeRegs::new(ST_TX_DONE, &[]),
        2,
        104_000_000,
    );
    if bus.set_cs(0) != Ok(())
        || bus.set_cs(1) != Err(SpiError::InvalidCs)
        || bus.max_speed_hz() != 26_000_000
        || bus.set_freq(26_000_000) != Ok(())
        || bus.set_freq(26_000_001) != Err(SpiError::FrequencyOutOfRange)
        || bus.set_freq(0) != Err(SpiError::FrequencyOutOfRange)
        || bus.set_feedback_delay(4) != Err(SpiError::HwError(4))
    {
        return TestResult::Fail("cs/freq admission mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_exynos_spi_cs_and_freq_admission);

fn smoke_exynos_spi_hw_error_releases_cs() -> TestResult {
    let bus = ExynosSpi::new(String::from("x"), FakeRegs::new(ST_RX_OVERRUN, &[]), 1);
    let mut rx = [0u8; 1];
    if bus.transfer(&[1], &mut rx) != Err(SpiError::HwError(ST_RX_OVERRUN)) {
        return TestResult::Fail("hw error not surfaced");
    }
    let log = bus.regs.write_log();
    let cs: Vec<u32> = log
        .iter()
        .filter(|(off, _)| *off == REG_CS)
        .map(|(_, v)| *v)
        .collect();
    if cs.last() != Some(&(CS_NSC_CNT_2 | CS_AUTO | CS_SIG_INACT)) {
        return TestResult::Fail("cs not released after hw error");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-spi", smoke_exynos_spi_hw_error_releases_cs);
