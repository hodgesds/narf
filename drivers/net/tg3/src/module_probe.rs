// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/broadcom/. See LICENSES.md.

//! `tg3.ko`: the chip of [`crate::datapath`] on the shared wired-NIC module
//! platform, with its INTx line, `tg3_init_one` and `tg3_remove_one`.

use crate::datapath::{
    self, Tg3, PCI_COMMAND_INTX_DISABLE, PCI_COMMAND_MASTER, PCI_DEVICES, PCI_VENDOR_BROADCOM,
    TX_SLOTS,
};
use crate::host::{Host, Lock};
use crate::platform::{ffi, network, wake::WakeOnLan, BusDevice};
use alloc::{sync::Arc, vec::Vec};

const NAME: &[u8] = b"tg3";

static DEVICES: Lock<Vec<Arc<Tg3>>> = Lock::new(Vec::new());

fn lookup(token: u64) -> Option<Arc<Tg3>> {
    DEVICES
        .lock()
        .iter()
        .find(|nic| nic.host().token() == token)
        .cloned()
}

/// Linux `tg3_interrupt`, run in task context by the bound line; the work is
/// the NAPI pass Linux schedules from it.
fn interrupt(nic: &Tg3) -> i32 {
    if nic.halted() {
        // Of another function on the line: this one's are masked.
        return open_line(nic);
    }
    if !nic.running() {
        return 1;
    }
    if nic.claim_interrupt() {
        if nic.host().failed() {
            nic.fail("interrupt status unreadable");
            return 1;
        }
        if !nic.service() {
            nic.int_reenable();
        }
        if !nic.running() && !nic.halted() {
            return 1;
        }
    }
    open_line(nic)
}

/// Let the next interrupt of the line come.
fn open_line(nic: &Tg3) -> i32 {
    // SAFETY: this module bound the device's INTx line in probe.
    if unsafe { ffi::narf_pci_intx_unmask(nic.host().token()) } != 0 {
        log!("tg3: INTx unmask failed; polling");
        nic.use_line(false);
        return 1;
    }
    0
}

/// Bind the function's INTx line; without one the poller does all work
/// and the chip's interrupt stays masked.
fn bind_intx(nic: &Tg3) {
    let token = nic.host().token();
    let mut vector = 0u16;
    // SAFETY: `irq` has the KABI callback signature and stays mapped
    // until device teardown; the output is a live local.
    let rc =
        unsafe { ffi::narf_pci_intx_bind(token, irq as *const () as usize, token, &mut vector) };
    if rc != 0 {
        log!("tg3: INTx unavailable ({rc}); polling");
        return;
    }
    let enabled = nic.host().pci_command(PCI_COMMAND_INTX_DISABLE, 0);
    if !matches!(enabled, Ok(command) if command & PCI_COMMAND_INTX_DISABLE == 0) {
        // SAFETY: releases the line bound just above.
        let _ = unsafe { ffi::narf_pci_intx_release(token) };
        log!("tg3: INTx enable failed; polling");
        return;
    }
    nic.use_line(true);
    log!("tg3: INTx vector {vector}, interrupt-driven");
}

/// Module unload: halt the chip, drop the line, prove bus mastering off, and
/// only then let the kernel free the DMA mappings.
fn shutdown(nic: &Tg3) {
    let token = nic.host().token();
    let stopped = nic.close();
    if nic.has_line() {
        // SAFETY: the line was bound by this module in probe.
        let _ = unsafe { ffi::narf_pci_intx_release(token) };
    }
    let master_off = nic
        .host()
        .pci_command(PCI_COMMAND_MASTER, 0)
        .is_ok_and(|command| command & PCI_COMMAND_MASTER == 0);
    if stopped && master_off && !nic.host().failed() {
        // SAFETY: the chip was reset with every DMA engine stopped and
        // bus mastering is off, so nothing can still reach the rings,
        // the status block or the buffers.
        let _ = unsafe { ffi::narf_dma_retain_on_teardown(token, 0) };
    }
}

impl network::Nic for Tg3 {
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        Tg3::transmit(self, frame)
    }

    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI keeps one slot of `ring_len` free; all TX_SLOTS bounce
        // buffers may be in flight.
        Some(TX_SLOTS as u32 + 1)
    }

    fn poll(&self) {
        Tg3::poll_budget(self);
    }

    fn poll_budget(&self) -> bool {
        Tg3::poll_budget(self)
    }

    fn drain_rx(&self) -> bool {
        Tg3::drain_rx(self)
    }

    fn link_up(&self) -> bool {
        Tg3::link_up(self)
    }

    fn link_details(&self) -> (u32, u32) {
        Tg3::link_details(self)
    }

    fn failed(&self) -> bool {
        Tg3::failed(self)
    }

    fn sleeps(&self) -> bool {
        true
    }

    fn suspend(&self) {
        self.power_off();
    }

    fn resume(&self) -> Result<(), i32> {
        self.power_on()
    }

    fn wake_on_lan(&self) -> Option<&dyn WakeOnLan> {
        Some(self)
    }
}

impl WakeOnLan for Tg3 {
    fn wol(&self) -> (u32, u32) {
        self.wol_options()
    }

    fn set_wol(&self, wolopts: u32) -> Result<bool, i32> {
        Tg3::set_wol(self, wolopts)
    }
}

extern "C" fn irq(token: u64) -> i32 {
    match lookup(token) {
        Some(nic) => interrupt(&nic),
        None => 1,
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match init_one(token) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

/// Linux `tg3_init_one`.
fn init_one(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != PCI_VENDOR_BROADCOM || !PCI_DEVICES.contains(&device.device) {
        return Err(-19);
    }
    let nic = datapath::bring_up(Host::new(device)?, device.device)?;
    DEVICES.lock().push(nic.clone());
    if let Err(error) = network::publish(device, nic.mac, nic.clone()) {
        nic.fail("interface registration failed");
        DEVICES.lock().retain(|other| !Arc::ptr_eq(other, &nic));
        return Err(error);
    }
    bind_intx(&nic);
    Ok(())
}

/// Register every claimed Linux `tg3_pci_tbl` vendor/device pair.
pub fn register() -> i32 {
    for &device in PCI_DEVICES {
        // SAFETY: static match name and callback; the kernel owns the match
        // lifetime and removes it before the module text is unmapped.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                PCI_VENDOR_BROADCOM,
                device,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

/// Called by the macro-generated `narf_module_exit`.
pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        shutdown(&nic);
    }
}
