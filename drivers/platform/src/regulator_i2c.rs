// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for the interface modelled here:
// - drivers/regulator/core.c (GPL-2.0) regmap-backed PMIC
//   providers; drivers/i2c/i2c-core-base.c (GPL-2.0-or-later)
//   combined write-then-read register access.
// Modified for NARF. Attribution updated 2026-12-19.

//! I2C adapter for the regulator framework's PMIC register
//! bus (issue #1053): a PMIC at one 7-bit target address on an
//! [`I2cBus`], exposing the one-byte register reads/writes
//! [`narf_regulator::PmicRegulator`] programs. SPMI PMICs adapt
//! the same [`RegBus`] seam over their controller; this is the
//! I2C half.
//!
//! The regulator provider surface is synchronous and the I2C
//! surface is async, so each register access bridges with
//! `block_on_any` — never under an `IrqSafeSpinLock` (the
//! framework runs provider transitions outside its state
//! lock for exactly this bridge; see the sync-wrapper rules
//! in the repo `AGENTS.md`). A PMIC driver constructs
//! one adapter per chip, shares it across its rails, and
//! registers each rail with
//! `narf_regulator::register_provider`.

extern crate alloc;

use alloc::sync::Arc;

use narf_drivers_i2c::{I2cBus, I2cOp};
use narf_regulator::{RegBus, RegulatorError};

/// A PMIC register bus over I2C: target address plus the
/// adapter that reaches it.
#[derive(Debug)]
pub struct I2cRegBus {
    bus: Arc<dyn I2cBus>,
    addr: u8,
}

impl I2cRegBus {
    pub fn new(bus: Arc<dyn I2cBus>, addr: u8) -> Self {
        Self { bus, addr }
    }

    pub fn addr(&self) -> u8 {
        self.addr
    }
}

impl RegBus for I2cRegBus {
    fn read_reg(&self, reg: u8) -> Result<u8, RegulatorError> {
        let mut value = [0u8; 1];
        let mut ops = [I2cOp::Write(&[reg]), I2cOp::Read(&mut value)];
        narf_scheduler::block_on_any(self.bus.transfer(self.addr, &mut ops))
            .map_err(|_| RegulatorError::Provider)?;
        Ok(value[0])
    }

    fn write_reg(&self, reg: u8, value: u8) -> Result<(), RegulatorError> {
        let mut ops = [I2cOp::Write(&[reg, value])];
        narf_scheduler::block_on_any(self.bus.transfer(self.addr, &mut ops))
            .map_err(|_| RegulatorError::Provider)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    //! Fixture: a register-model PMIC behind a fake I2C bus,
    //! driven through the real adapter + PMIC provider +
    //! consumer handle conversation.

    extern crate alloc;

    use super::*;
    use alloc::boxed::Box;
    use async_trait::async_trait;
    use narf_drivers_i2c::I2cError;
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_regulator::{Constraints, PmicRailDesc, PmicRegulator, Regulator};

    #[derive(Debug)]
    struct FakePmic {
        regs: IrqSafeSpinLock<[u8; 256]>,
        /// Register offset latched by the last write op.
        offset: IrqSafeSpinLock<u8>,
    }

    #[async_trait]
    impl I2cBus for FakePmic {
        async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
            if addr != 0x48 {
                return Err(I2cError::Nack);
            }
            for op in ops {
                match op {
                    I2cOp::Write(bytes) => {
                        if bytes.is_empty() {
                            return Err(I2cError::InvalidArgs);
                        }
                        *self.offset.lock() = bytes[0];
                        for (i, b) in bytes[1..].iter().enumerate() {
                            self.regs.lock()[bytes[0] as usize + i] = *b;
                        }
                    }
                    I2cOp::Read(buf) => {
                        let offset = *self.offset.lock();
                        for (i, slot) in buf.iter_mut().enumerate() {
                            *slot = self.regs.lock()[offset as usize + i];
                        }
                    }
                }
            }
            Ok(())
        }

        fn name(&self) -> &str {
            "fake-pmic-i2c"
        }
    }

    fn smoke_regulator_i2c_pmic_conversation() -> TestResult {
        let pmic = Arc::new(FakePmic {
            regs: IrqSafeSpinLock::new([0; 256]),
            offset: IrqSafeSpinLock::new(0),
        });
        let bus = Arc::new(I2cRegBus::new(pmic.clone(), 0x48));
        // 1.8-3.3 V, 100 mV steps, enable bit 2 of 0x10,
        // selector low nibble of 0x11 (the regulator crate's
        // fixture shape, now over the wire).
        let desc = PmicRailDesc {
            min_uv: 1_800_000,
            max_uv: 3_300_000,
            step_uv: 100_000,
            enable_reg: 0x10,
            enable_bit: 2,
            vsel_reg: 0x11,
            vsel_mask: 0x0f,
            vsel_shift: 0,
        };
        let provider = match PmicRegulator::new(bus, desc) {
            Ok(provider) => Arc::new(provider),
            Err(_) => return TestResult::Fail("valid PMIC descriptor refused"),
        };
        let rail = match Regulator::from_provider(
            "vqmmc-i2c-test",
            provider,
            Constraints {
                min_uv: desc.min_uv,
                max_uv: desc.max_uv,
                always_on: false,
                boot_on: false,
            },
        ) {
            Ok(rail) => rail,
            Err(_) => return TestResult::Fail("PMIC rail construction failed"),
        };
        if rail.set_voltage_exact_uv(1_800_000) != Ok(1_800_000) || pmic.regs.lock()[0x11] != 0x00 {
            return TestResult::Fail("1.8 V must reach the PMIC selector");
        }
        if rail.enable().is_err() || pmic.regs.lock()[0x10] != 0x04 || !rail.is_enabled() {
            return TestResult::Fail("enable must reach the PMIC enable bit");
        }
        if rail.set_voltage_exact_uv(3_300_000) != Ok(3_300_000) || pmic.regs.lock()[0x11] != 0x0f {
            return TestResult::Fail("3.3 V must reach the PMIC selector");
        }
        if rail.disable().is_err() || pmic.regs.lock()[0x10] != 0x00 {
            return TestResult::Fail("disable must clear the PMIC enable bit");
        }
        // A wrong target address NACKs and surfaces as a
        // provider refusal, never a silent success.
        let stray = I2cRegBus::new(pmic, 0x49);
        if stray.addr() != 0x49 || stray.read_reg(0x10) != Err(RegulatorError::Provider) {
            return TestResult::Fail("NACK must surface as Provider error");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/regulator_i2c",
        smoke_regulator_i2c_pmic_conversation
    );
}
