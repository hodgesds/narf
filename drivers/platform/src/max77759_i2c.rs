// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MAX77759 I2C client binding for panther (#5686, tracker
//! #5676).
//!
//! The register model lives in `narf_power::max77759` over a
//! sync [`Max77759Bus`] seam; `narf-power` cannot depend on
//! the I2C crate (the I2C core depends on power), so the
//! binding lives here, where both are visible — the same
//! split as the hwmon I2C consumers.
//!
//! What binds: an I2C client of kind `max77759` (the modalias
//! of `maxim,max77759`) at the TOP/MaxQ address
//! [`ADDR_PMIC_TOP`]. Binding runs the model's read-only
//! whole-part probe ([`probe_readonly`]: identity, gauge,
//! charger, Type-C, supply projection) over the client's
//! adapter and keeps the report; a part that does not answer
//! as a MAX77759 does not bind. The sub-block addresses
//! (charger `0x69`, fuel gauge `0x36`, TCPC `0x25`) are
//! reached through the same adapter, as the model addresses
//! them directly — they are not separate clients here.
//!
//! Read-only, structurally: the bus adapter refuses every
//! write, so nothing in this binding can start, re-rate or
//! stop charging. Charger control stays behind the model's
//! evidence gate, unexercised until silicon validation.
//! `rsense_uohm` is unknown for panther, so current/charge
//! readout stays `None`, never guessed.
//!
//! Named remainder: IRQ binding and clear semantics,
//! battery-model load, MaxQ GPIO/NVMEM, wireless charging,
//! PD/TCPM policy, JEITA programming, silicon validation.
//! Silicon UNRUN: no device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::{I2cBus, I2cError, I2cOp};
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::max77759::{
    probe_readonly, BusFault, GaugeConfig, Max77759Bus, ProbeReport, ADDR_PMIC_TOP,
};

/// I2C client kind this driver binds (modalias of
/// `maxim,max77759`).
pub const MAX77759_I2C_KIND: &str = "max77759";

/// [`Max77759Bus`] over one I2C adapter. Reads are
/// repeated-start register reads through the async adapter
/// API, bridged with `block_on_spin` (the adapter transfer
/// is polled PIO; the hwmon consumers bridge the same way).
/// Writes refuse: this binding is read-only (module docs).
#[derive(Debug)]
pub struct I2cMax77759Bus {
    bus: Arc<dyn I2cBus>,
}

impl I2cMax77759Bus {
    pub fn new(bus: Arc<dyn I2cBus>) -> Self {
        Self { bus }
    }

    fn read_regs(&self, addr: u8, reg: u8, buf: &mut [u8]) -> Result<(), BusFault> {
        let reg = [reg];
        let mut ops = [I2cOp::Write(&reg), I2cOp::Read(buf)];
        narf_scheduler::block_on_spin(self.bus.transfer(addr, &mut ops)).map_err(|e| match e {
            I2cError::Nack => BusFault::Nack,
            I2cError::Timeout => BusFault::Timeout,
            _ => BusFault::Other,
        })
    }
}

impl Max77759Bus for I2cMax77759Bus {
    fn read8(&mut self, addr: u8, reg: u8) -> Result<u8, BusFault> {
        let mut buf = [0u8; 1];
        self.read_regs(addr, reg, &mut buf)?;
        Ok(buf[0])
    }

    fn write8(&mut self, _addr: u8, _reg: u8, _value: u8) -> Result<(), BusFault> {
        // Read-only binding: no write reaches the part.
        Err(BusFault::Other)
    }

    fn read16(&mut self, addr: u8, reg: u8) -> Result<u16, BusFault> {
        // Fuel-gauge registers are little-endian on the wire
        // (model docs).
        let mut buf = [0u8; 2];
        self.read_regs(addr, reg, &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }
}

/// The bound part: its client and the probe report taken at
/// bind time.
#[derive(Debug)]
pub struct BoundMax77759 {
    pub client: Arc<I2cClient>,
    pub report: ProbeReport,
}

static BOUND: IrqSafeSpinLock<Option<BoundMax77759>> = IrqSafeSpinLock::new(None);

/// The bound MAX77759, if one probed successfully.
pub fn bound_report() -> Option<ProbeReport> {
    BOUND.lock().as_ref().map(|b| b.report)
}

/// Bind every unbound `max77759` client at the TOP address
/// whose read-only probe succeeds. Returns how many bound
/// (0 or 1: one PMIC per board). Idempotent; safe to re-run
/// as adapters appear.
pub fn bind_clients() -> usize {
    if BOUND.lock().is_some() {
        return 0;
    }
    for client in narf_drivers_i2c::client::clients_of_kind(MAX77759_I2C_KIND) {
        if client.is_bound() || client.addr() != ADDR_PMIC_TOP {
            continue;
        }
        let mut bus = I2cMax77759Bus::new(client.bus().clone());
        // Shunt value unknown for panther: current/charge
        // readout stays None (module docs).
        let cfg = GaugeConfig { rsense_uohm: None };
        match probe_readonly(&mut bus, &cfg) {
            Ok(report) => {
                client.mark_bound();
                let _ = writeln!(
                    narf_console::Writer,
                    "  max77759: bound on {} addr {:#04x} (PMIC_ID {}, rev {}, {}%, read-only)",
                    client.bus().name(),
                    client.addr(),
                    report.identity.pmic_id,
                    report.identity.pmic_revision,
                    report.gauge.capacity_percent,
                );
                *BOUND.lock() = Some(BoundMax77759 { client, report });
                return 1;
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  max77759: client on {} addr {:#04x} did not bind: {:?}",
                    client.bus().name(),
                    client.addr(),
                    e
                );
            }
        }
    }
    0
}

/// Register the deferred-probe hook and the Stage::Device
/// bind attempt. The hook re-offers clients as adapters (and
/// their DT children) appear after this crate's initcalls.
pub fn register() {
    narf_bus::register_deferred_probe("max77759-i2c", bind_clients);
    narf_init::register(narf_init::Stage::Device, "max77759-i2c", || {
        if bind_clients() == 0 {
            narf_init::InitResult::NotPresent
        } else {
            narf_init::InitResult::Ok
        }
    });
}

/// Test-only: forget the bound part so a fixture bind does
/// not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "max77759_i2c_tests.rs"]
mod tests;
