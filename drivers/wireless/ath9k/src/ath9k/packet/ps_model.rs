// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! Device-side RTC/clock behavior over actual register state. Uses the same
//! source power transition implementation as Native; never returns a fake
//! sleep/wake receipt to the driver.
use super::*;
use crate::ath9k::ps::hardware::Raw;
pub(super) struct RawModel<'a> {
    pub model: &'a Model,
    pub source: &'a crate::ath9k::ps::Grant,
}
impl Raw for RawModel<'_> {
    fn read(&self, register: u64) -> Result<u32, Error> {
        self.source.invoke(|| {
            self.model.access()?;
            Ok(*self.model.registers.borrow().get(&register).unwrap_or(&0))
        })
    }
    fn write(&self, register: u64, value: u32) -> Result<(), Error> {
        self.source.invoke(|| {
            self.model.access()?;
            self.model.ps_trace.borrow_mut().push((register, value));
            if self.model.ignore.get() == Some(register) {
                return Ok(());
            }
            self.model.registers.borrow_mut().insert(register, value);
            if register == 0x704c {
                if value & 1 != 0 {
                    self.model.registers.borrow_mut().insert(0x7044, 2);
                } else if value == 2 {
                    self.model.registers.borrow_mut().insert(0x7044, 4);
                }
            }
            Ok(())
        })
    }
    fn delay(&self, us: u64) {
        self.model.now.set(self.model.now.get() + us);
    }
    fn wait(&self, register: u64, mask: u32, expected: u32, budget_us: u64) -> Result<(), Error> {
        if self.read(register)? & mask == expected {
            Ok(())
        } else {
            self.delay(budget_us);
            Err(Error::Timeout)
        }
    }
}
impl Model {
    pub(super) fn power_awake(&self) -> Result<(), Error> {
        if !self.ps_bound.get() {
            return Ok(());
        }
        if self.ps_failed.get() {
            return Err(Error::Access);
        }
        let source = self.ps.borrow().clone().ok_or(Error::Access)?;
        source.check()?;
        let raw = RawModel {
            model: self,
            source: &source,
        };
        if self.ps_sleeping.get() {
            if let Err(error) = crate::ath9k::ps::hardware::awake(&raw) {
                self.ps_failed.set(true);
                return Err(error);
            }
            self.ps_sleeping.set(false);
        } else if raw.read(0x7044)? & 15 != 2 {
            self.ps_failed.set(true);
            return Err(Error::State);
        }
        // Ordinary Native::access rechecks the actual retained channel
        // synthesizer after waking. Mirror that physical fence here; the
        // minimal model H fixture otherwise checked only its static powers
        // and mode, making a corrupted synth invisible to S1 DATA admission.
        let base = { self.ht.borrow().clone().ok_or(Error::Access)? };
        let synth = { self.registers.borrow().get(&0x9874).copied().unwrap_or(0) };
        if synth & 0x3fff_ffff
            != (0x3000_0000 | (u32::from(base.geometry().center()) * 0x10000 / 15))
        {
            self.ps_failed.set(true);
            return Err(Error::Descriptor);
        }
        Ok(())
    }
}
impl Model {
    /// Actual device-side timer cause: RTC WakeOnInterrupt, secondary cause
    /// and RAC report, followed by the installed signal if one exists.
    pub(in crate::ath9k) fn fire_tim(&self) {
        self.registers.borrow_mut().insert(0xd8, 0x10);
        self.fire(0x1000_0000);
    }
    /// The interrupt for missed beacons (AR_ISR_BMISS), delivered the same way.
    pub(in crate::ath9k) fn fire_bmiss(&self) {
        self.fire(0x0004_0000);
    }
    fn fire(&self, cause: u32) {
        let mut registers = self.registers.borrow_mut();
        let cause = registers.get(&0x80).copied().unwrap_or(0) | cause;
        registers.insert(0x80, cause);
        registers.insert(0xc0, cause);
        registers.insert(0x4038, 2);
        if registers.get(&0x704c).is_some_and(|value| value & 2 != 0) {
            registers.insert(0x7044, 2);
        }
        drop(registers);
        if let Some(signal) = self.signal.borrow().clone() {
            signal.raise();
        }
    }
}
