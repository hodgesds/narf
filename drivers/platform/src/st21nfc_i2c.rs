// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ST21NFC I2C client binding for panther (D4 tracker
//! #5694, tracker #5676).
//!
//! The NCI session model lives in
//! `narf_drivers_nfc::st21nfc` over a [`St21I2c`] seam; this
//! binding connects it to the I2C client registry now that
//! Devicetree child clients are instantiated at adapter
//! registration. It binds a client of kind `st21nfc` (the
//! modalias of `st,st21nfc`) at the panther address
//! [`ST21NFC_PANTHER_I2C_ADDR`] that came from a Devicetree
//! node: chip identity is the DT compatible, so a client
//! without a node (scanned or userspace-instantiated) does
//! not bind. `st,pidle_active_low` is read from that node;
//! no other property name is assumed here.
//!
//! Bound is not powered: the reference clock and the
//! irq/reset/clkreq/pidle GPIOs are not wired, so the
//! session cannot start. [`start_session`] refuses until
//! the wiring slice applies the model's power-on plan
//! through real clock/GPIO seams and calls
//! [`mark_powered`]. The transport itself is complete:
//! NCI frames move as single I2C transfers at the client
//! address, and the IRQ line state is whatever the wiring
//! slice last reported through [`set_irq_asserted`]
//! (deasserted until then, so no message is ever polled
//! spuriously).
//!
//! Named remainder: clock/GPIO wiring and full DT-shape
//! admission, IRQ binding, eSE (out of scope by design),
//! tag read/write surface, silicon validation. Silicon
//! UNRUN: no device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_i2c::client::I2cClient;
use narf_drivers_i2c::{I2cBus, I2cOp};
use narf_drivers_nfc::st21nfc::{
    St21Config, St21Driver, St21I2c, St21PowerStep, St21Session, ST21NFC_PANTHER_I2C_ADDR,
};
use narf_drivers_nfc::NfcError;
use narf_lib::sync::IrqSafeSpinLock;

/// I2C client kind this driver binds (modalias of
/// `st,st21nfc`).
pub const ST21NFC_I2C_KIND: &str = "st21nfc";

/// [`St21I2c`] over one I2C adapter. Transfers are single
/// ops at the client address through the async adapter API,
/// bridged with `block_on_spin` (the adapter transfer is
/// polled PIO; the other I2C consumers bridge the same
/// way). A transfer addressed anywhere else refuses: this
/// transport serves exactly one part.
#[derive(Debug)]
pub struct I2cSt21Transport {
    bus: Arc<dyn I2cBus>,
    addr: u8,
    irq_asserted: AtomicBool,
}

impl I2cSt21Transport {
    pub fn new(bus: Arc<dyn I2cBus>, addr: u8) -> Self {
        Self {
            bus,
            addr,
            irq_asserted: AtomicBool::new(false),
        }
    }

    /// Record the IRQ line state. The wiring slice owns the
    /// GPIO/EINT and reports edges here; until it exists the
    /// line reads deasserted.
    pub fn set_irq_asserted(&self, asserted: bool) {
        self.irq_asserted.store(asserted, Ordering::Release);
    }
}

impl St21I2c for I2cSt21Transport {
    fn write(&self, addr: u8, bytes: &[u8]) -> Result<(), NfcError> {
        if addr != self.addr {
            return Err(NfcError::Io);
        }
        let mut ops = [I2cOp::Write(bytes)];
        narf_scheduler::block_on_spin(self.bus.transfer(addr, &mut ops)).map_err(|_| NfcError::Io)
    }

    fn read(&self, addr: u8, buf: &mut [u8]) -> Result<usize, NfcError> {
        if addr != self.addr {
            return Err(NfcError::Io);
        }
        let len = buf.len();
        let mut ops = [I2cOp::Read(buf)];
        narf_scheduler::block_on_spin(self.bus.transfer(addr, &mut ops))
            .map_err(|_| NfcError::Io)?;
        Ok(len)
    }

    fn irq_asserted(&self) -> bool {
        self.irq_asserted.load(Ordering::Acquire)
    }
}

/// The bound NFCC: its client and session model. `powered`
/// stays false until the wiring slice has applied the
/// power-on plan; no NCI command may be sent before then.
#[derive(Debug)]
pub struct BoundSt21 {
    pub client: Arc<I2cClient>,
    driver: St21Driver<I2cSt21Transport>,
    powered: bool,
}

static BOUND: IrqSafeSpinLock<Option<BoundSt21>> = IrqSafeSpinLock::new(None);

/// Whether an ST21NFC client is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound session state, if bound.
pub fn session() -> Option<St21Session> {
    BOUND.lock().as_ref().map(|b| b.driver.session())
}

/// The power-on plan the wiring slice must apply (clock and
/// GPIO steps, in order) before [`mark_powered`].
pub fn power_on_plan() -> Option<alloc::vec::Vec<St21PowerStep>> {
    BOUND
        .lock()
        .as_ref()
        .map(|b| b.driver.config_power_on_plan())
}

/// Record that the wiring slice applied the power-on plan.
/// Only then may [`start_session`] send CORE_RESET.
pub fn mark_powered() {
    let mut guard = BOUND.lock();
    if let Some(bound) = guard.as_mut() {
        bound.powered = true;
    }
}

/// Report the IRQ line state to the bound transport.
pub fn set_irq_asserted(asserted: bool) {
    let guard = BOUND.lock();
    if let Some(bound) = guard.as_ref() {
        bound.driver.bus().set_irq_asserted(asserted);
    }
}

/// Begin the NCI session (CORE_RESET). Refuses while
/// unpowered: the NFCC is held by unwired clock/GPIO
/// sequencing, and a command into that state is exactly
/// what the gate exists to prevent.
pub fn start_session() -> Result<(), NfcError> {
    // Take the bound part out so no registry lock is held
    // across the transport transfer.
    let mut bound = BOUND.lock().take().ok_or(NfcError::Io)?;
    let result = if bound.powered {
        bound.driver.start_reset()
    } else {
        Err(NfcError::Io)
    };
    *BOUND.lock() = Some(bound);
    result
}

/// `st,pidle_active_low` on the client's Devicetree node,
/// when the node can be found in the boot blob. `None`
/// when there is no node or no blob: identity then is not
/// DT-evidenced and the client does not bind.
fn pidle_active_low(client: &I2cClient) -> Option<bool> {
    let path = client.of_path()?;
    let blob = narf_bus::of_bus::boot_blob()?;
    let parent = path.rsplit_once('/').map_or("/", |(parent, _)| parent);
    let parent = if parent.is_empty() { "/" } else { parent };
    narf_bus::of_bus::available_children(blob, parent)
        .into_iter()
        .find(|child| child.node.path == path)
        .map(|child| child.flag("st,pidle_active_low"))
}

/// Bind the unbound `st21nfc` client at the panther address
/// whose Devicetree node is present. Returns how many bound
/// (0 or 1: one NFCC per board). Idempotent; safe to re-run
/// as adapters appear. Binding sends nothing to the part.
pub fn bind_clients() -> usize {
    bind_clients_with(pidle_active_low)
}

/// [`bind_clients`] with the DT-node lookup injected, so
/// fixture clients without a boot blob can drive it.
fn bind_clients_with(lookup: fn(&I2cClient) -> Option<bool>) -> usize {
    if BOUND.lock().is_some() {
        return 0;
    }
    for client in narf_drivers_i2c::client::clients_of_kind(ST21NFC_I2C_KIND) {
        if client.is_bound() || client.addr() != ST21NFC_PANTHER_I2C_ADDR {
            continue;
        }
        let Some(pidle_active_low) = lookup(&client) else {
            continue;
        };
        let config = St21Config {
            i2c_addr: client.addr(),
            pidle_active_low,
        };
        let transport = I2cSt21Transport::new(client.bus().clone(), client.addr());
        client.mark_bound();
        let _ = writeln!(
            narf_console::Writer,
            "  st21nfc: bound on {} addr {:#04x} (unpowered, clock/GPIO wiring owed)",
            client.bus().name(),
            client.addr(),
        );
        *BOUND.lock() = Some(BoundSt21 {
            client,
            driver: St21Driver::new(transport, config),
            powered: false,
        });
        return 1;
    }
    0
}

/// Register the deferred-probe hook and the Stage::Device
/// bind attempt. The hook re-offers clients as adapters
/// (and their DT children) appear after this crate's
/// initcalls.
pub fn register() {
    narf_bus::register_deferred_probe("st21nfc-i2c", bind_clients);
    narf_init::register(narf_init::Stage::Device, "st21nfc-i2c", || {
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
#[path = "st21nfc_i2c_tests.rs"]
mod tests;
