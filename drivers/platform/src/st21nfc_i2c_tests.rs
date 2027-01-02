// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the ST21NFC I2C binding: the transport
//! over a recording fake, DT-identity gating, and the
//! unpowered session gate.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_nfc::st21nfc::{St21I2c, St21Session, ST21NFC_PANTHER_I2C_ADDR};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// Recording I2C fake: writes recorded, reads answered from
/// a queued byte string.
#[derive(Debug)]
struct FakeBus {
    name: String,
    writes: IrqSafeSpinLock<Vec<(u8, Vec<u8>)>>,
    read_data: IrqSafeSpinLock<Vec<u8>>,
}

impl FakeBus {
    fn new() -> Self {
        Self {
            name: String::from("/soc/hsi2c@10970000"),
            writes: IrqSafeSpinLock::new(Vec::new()),
            read_data: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

#[async_trait]
impl I2cBus for FakeBus {
    async fn transfer(
        &self,
        addr: u8,
        ops: &mut [I2cOp<'_>],
    ) -> Result<(), narf_drivers_i2c::I2cError> {
        for op in ops.iter_mut() {
            match op {
                I2cOp::Write(bytes) => {
                    self.writes.lock().push((addr, bytes.to_vec()));
                }
                I2cOp::Read(buf) => {
                    let data = self.read_data.lock();
                    for (slot, byte) in buf.iter_mut().zip(data.iter()) {
                        *slot = *byte;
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

/// The transport moves frames at the client address only,
/// and the IRQ line reads deasserted until wiring reports.
fn smoke_st21nfc_i2c_transport() -> TestResult {
    result((|| {
        let fake = Arc::new(FakeBus::new());
        *fake.read_data.lock() = alloc::vec![0x40, 0x00, 0x01, 0x00];
        let transport = I2cSt21Transport::new(fake.clone(), ST21NFC_PANTHER_I2C_ADDR);
        check(!transport.irq_asserted(), "irq deasserted by default")?;
        transport
            .write(ST21NFC_PANTHER_I2C_ADDR, &[0x20, 0x00, 0x01, 0x01])
            .map_err(|_| "write refused")?;
        check(
            transport.write(0x28, &[0x20]).is_err(),
            "foreign address refused",
        )?;
        let mut buf = [0u8; 4];
        let read = transport
            .read(ST21NFC_PANTHER_I2C_ADDR, &mut buf)
            .map_err(|_| "read refused")?;
        check(read == 4 && buf == [0x40, 0x00, 0x01, 0x00], "read bytes")?;
        transport.set_irq_asserted(true);
        check(transport.irq_asserted(), "irq reported by wiring")?;
        let writes = fake.writes.lock();
        check(
            writes.len() == 1 && writes[0].0 == ST21NFC_PANTHER_I2C_ADDR,
            "one write at the client address",
        )?;
        Ok(())
    })())
}
kernel_test_in!("drivers/platform", smoke_st21nfc_i2c_transport);

fn dt_present(_client: &I2cClient) -> Option<bool> {
    Some(true)
}

fn dt_absent(_client: &I2cClient) -> Option<bool> {
    None
}

/// Binding takes the DT-evidenced `st21nfc` client at the
/// panther address only, sends nothing, and the session
/// refuses to start until powered.
fn smoke_st21nfc_i2c_bind_clients() -> TestResult {
    let _isolation = narf_drivers_i2c::registry::__isolate_for_test();
    __reset_for_test();
    let r = result((|| {
        let fake = Arc::new(FakeBus::new());
        let bus: Arc<dyn I2cBus> = fake.clone();
        narf_drivers_i2c::registry::add_adapter(bus.clone()).ok_or("adapter refused")?;
        // Wrong address: not the panther NFCC node.
        narf_drivers_i2c::client::new_client_device(&bus, 0x28, ST21NFC_I2C_KIND)
            .map_err(|_| "foreign client refused")?;
        check(bind_clients_with(dt_present) == 0, "foreign address")?;
        let client = narf_drivers_i2c::client::new_client_device(
            &bus,
            ST21NFC_PANTHER_I2C_ADDR,
            ST21NFC_I2C_KIND,
        )
        .map_err(|_| "nfcc client refused")?;
        check(
            bind_clients_with(dt_absent) == 0,
            "no DT node, no bind: identity is DT-evidenced",
        )?;
        check(bind_clients_with(dt_present) == 1, "nfcc client binds")?;
        check(client.is_bound(), "client marked bound")?;
        check(is_bound(), "bound state kept")?;
        check(session() == Some(St21Session::Idle), "session idle at bind")?;
        check(power_on_plan().is_some(), "power-on plan available")?;
        check(fake.writes.lock().is_empty(), "bind sends nothing")?;
        check(start_session().is_err(), "unpowered session refused")?;
        check(fake.writes.lock().is_empty(), "refusal sends nothing")?;
        mark_powered();
        start_session().map_err(|_| "powered session refused")?;
        check(
            session() == Some(St21Session::AwaitResetRsp),
            "CORE_RESET sent once powered",
        )?;
        check(bind_clients_with(dt_present) == 0, "second bind no-op")?;
        Ok(())
    })());
    __reset_for_test();
    r
}
kernel_test_in!("drivers/platform", smoke_st21nfc_i2c_bind_clients);
