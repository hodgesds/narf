// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the MAX77759 I2C binding: the bus
//! adapter over a register-file fake, read-only refusal, and
//! client binding by kind + TOP address.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::max77759::{
    probe_readonly, BusFault, GaugeConfig, Max77759Bus, ADDR_FUEL_GAUGE, ADDR_PMIC_TOP, FG_DEVNAME,
    PMIC_ID_MAX77759, REG_PMIC_ID,
};

use super::*;
use crate::max77759_i2c::I2cMax77759Bus;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// Register-file I2C fake: `(addr, reg) -> byte`, zero
/// elsewhere, writes recorded (and never expected).
#[derive(Debug)]
struct FakeBus {
    name: String,
    regs: IrqSafeSpinLock<Vec<(u8, u8, u8)>>,
    writes: IrqSafeSpinLock<Vec<(u8, u8, u8)>>,
}

impl FakeBus {
    fn new() -> Self {
        Self {
            name: String::from("/soc/i2c@10a00000"),
            regs: IrqSafeSpinLock::new(Vec::new()),
            writes: IrqSafeSpinLock::new(Vec::new()),
        }
    }

    fn set8(&self, addr: u8, reg: u8, value: u8) {
        self.regs.lock().push((addr, reg, value));
    }

    fn set16(&self, addr: u8, reg: u8, value: u16) {
        let [lo, hi] = value.to_le_bytes();
        self.set8(addr, reg, lo);
        self.set8(addr, reg.wrapping_add(1), hi);
    }

    fn get8(&self, addr: u8, reg: u8) -> u8 {
        self.regs
            .lock()
            .iter()
            .rev()
            .find(|(a, r, _)| *a == addr && *r == reg)
            .map_or(0, |(_, _, v)| *v)
    }
}

#[async_trait]
impl I2cBus for FakeBus {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let mut reg = 0u8;
        for op in ops.iter_mut() {
            match op {
                I2cOp::Write(bytes) => {
                    if bytes.len() == 1 {
                        reg = bytes[0];
                    } else {
                        for (i, b) in bytes.iter().enumerate().skip(1) {
                            self.writes
                                .lock()
                                .push((addr, reg.wrapping_add(i as u8 - 1), *b));
                        }
                    }
                }
                I2cOp::Read(buf) => {
                    for (i, slot) in buf.iter_mut().enumerate() {
                        *slot = self.get8(addr, reg.wrapping_add(i as u8));
                    }
                }
            }
        }
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

fn healthy_fake() -> Arc<FakeBus> {
    let fake = Arc::new(FakeBus::new());
    fake.set8(ADDR_PMIC_TOP, REG_PMIC_ID, PMIC_ID_MAX77759);
    fake.set16(ADDR_FUEL_GAUGE, FG_DEVNAME, 0x31 << 9);
    fake
}

/// The adapter drives the model's read-only probe over the
/// fake, refuses writes, and no write reaches the fake.
fn smoke_max77759_i2c_bus_adapter() -> TestResult {
    result((|| {
        let fake = healthy_fake();
        let mut bus = I2cMax77759Bus::new(fake.clone());
        let cfg = GaugeConfig { rsense_uohm: None };
        let report = probe_readonly(&mut bus, &cfg).map_err(|_| "probe refused healthy fake")?;
        check(
            report.identity.pmic_id == PMIC_ID_MAX77759,
            "identity through adapter",
        )?;
        check(
            bus.write8(ADDR_PMIC_TOP, REG_PMIC_ID, 0) == Err(BusFault::Other),
            "write refused by read-only adapter",
        )?;
        check(fake.writes.lock().is_empty(), "no write reached the part")?;
        Ok(())
    })())
}
kernel_test_in!("drivers/platform", smoke_max77759_i2c_bus_adapter);

/// Binding takes the `max77759` client at the TOP address
/// only, once; a second run binds nothing more.
fn smoke_max77759_i2c_bind_clients() -> TestResult {
    let _isolation = narf_drivers_i2c::registry::__isolate_for_test();
    __reset_for_test();
    let r = result((|| {
        let fake = healthy_fake();
        let bus: Arc<dyn I2cBus> = fake.clone();
        narf_drivers_i2c::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        // Wrong address: a sub-block client is not the TOP part.
        narf_drivers_i2c::client::new_client_device(&bus, 0x36, MAX77759_I2C_KIND)
            .map_err(|_| "sub-block client refused")?;
        check(bind_clients() == 0, "sub-block address must not bind")?;
        let client =
            narf_drivers_i2c::client::new_client_device(&bus, ADDR_PMIC_TOP, MAX77759_I2C_KIND)
                .map_err(|_| "top client refused")?;
        check(bind_clients() == 1, "top client binds")?;
        check(client.is_bound(), "client marked bound")?;
        check(
            bound_report().is_some_and(|r| r.identity.pmic_id == PMIC_ID_MAX77759),
            "bound report kept",
        )?;
        check(bind_clients() == 0, "second bind is a no-op")?;
        Ok(())
    })());
    __reset_for_test();
    r
}
kernel_test_in!("drivers/platform", smoke_max77759_i2c_bind_clients);
