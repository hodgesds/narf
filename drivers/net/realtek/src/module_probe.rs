// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! RTL8125-family and RTL8127A module using the shared rings and PHY code.
use crate::{
    platform::{self, ffi, network, BusDevice},
    rtl8125,
};
use alloc::{sync::Arc, vec::Vec};

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

const PCI_IDS: &[(u16, &str)] = &[
    (0x8125, "rtl8125-module"),
    (0x3000, "rtl8125b-module"),
    (0x2502, "rtl8125-oem-module"),
    (0x8127, "rtl8127-module"),
];

static DEVICES: platform::Lock<Vec<Arc<Nic>>> = platform::Lock::new(Vec::new());
struct Nic {
    device: BusDevice,
    controller: narf_lib::tcb_arena::TcbArc<rtl8125::RtlNic>,
    // 0: waiting for firmware registry; 1: configured; 2: failed.
    state: AtomicU8,
    firmware_deadline: platform::time::Deadline,
    next_attempt: platform::Lock<Option<platform::time::Deadline>>,
    tx_errors: AtomicU32,
    irq: Option<u16>,
    servicing: AtomicBool,
}
struct ServiceGuard<'a>(&'a AtomicBool);
impl Drop for ServiceGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
impl Nic {
    fn enter_service(&self) -> Option<ServiceGuard<'_>> {
        self.servicing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| ServiceGuard(&self.servicing))
    }
    fn receive_one(&self) -> bool {
        let Some(mut frame) = self.controller.receive() else {
            return false;
        };
        if !frame.is_empty() {
            network::deliver(self.device.token, &mut frame);
        }
        true
    }
    fn complete_tx(&self) -> Result<bool, i32> {
        let completion = self.controller.reclaim_tx();
        network::tx_complete(self.device.token, completion.packets, completion.bytes)?;
        Ok(completion.stalled)
    }
}
impl network::Nic for Nic {
    fn supports_pm(&self) -> bool {
        true
    }
    fn power_event(&self, event: u32) -> i32 {
        let Some(_service) = self.enter_service() else {
            return -16;
        };
        if event == 0 && self.state.load(Ordering::Acquire) != 1 {
            return -16;
        }
        let transition = event == 1 || event & 0x100 != 0;
        if transition && network::tx_quiesce(self.device.token).is_err() {
            return -5;
        }
        let result = self.controller.power_event(event);
        if transition {
            let reset = if self.controller.module_running() {
                network::tx_reset(self.device.token, true)
            } else if self.controller.module_access_failed() {
                network::tx_reset(self.device.token, false)
            } else {
                network::tx_suspend(self.device.token)
            };
            if reset.is_err() {
                return -5;
            }
        }
        result
    }
    fn control_v1(&self) -> bool {
        true
    }
    fn control(&self, op: u32, data: &mut [u8]) -> i32 {
        let Some(_service) = self.enter_service() else {
            return -16;
        };
        self.controller
            .control_request(op, data)
            .map_or_else(|e| -e, |()| 0)
    }
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        self.transmit_meta(frame, platform::net::TxMeta::plain())
    }
    fn transmit_meta(&self, frame: &[u8], meta: platform::net::TxMeta) -> Result<(), i32> {
        self.controller.transmit(frame, &meta).map_err(|error| {
            if matches!(error, rtl8125::NicError::TxRingFull) {
                return -11;
            }
            // Failure path only, logarithmically rate-limited. A timeout
            // used to become an unobservable EIO above the module bridge.
            let count = self
                .tx_errors
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if count.is_power_of_two() {
                narf_module_rt::printkln!(
                    "rtl8125: TX failed: {error:?} (count={count}, PHYStatus={:#04x})",
                    self.controller.phy_status()
                );
            }
            -5
        })
    }
    fn irq_vector(&self) -> Option<u16> {
        self.irq
    }
    fn mask_irq(&self) {
        self.controller.mask_interrupts();
    }
    fn rearm_irq(&self) -> bool {
        self.state.load(Ordering::Acquire) == 1 && self.controller.rearm_interrupts()
    }
    fn drain_rx(&self) -> bool {
        if self.state.load(Ordering::Acquire) != 1 || !self.controller.module_running() {
            return false;
        }
        // Completion is short and nonblocking. A concurrent recovery owns
        // servicing and the receiver's own gate excludes DMA ring access.
        if let Some(_service) = self.enter_service() {
            if self.complete_tx().is_err() {
                self.controller.mask_interrupts();
                self.state.store(2, Ordering::Release);
                let _ = network::tx_quiesce(self.device.token);
                let _ = network::tx_reset(self.device.token, false);
                return false;
            }
        }
        self.receive_one()
    }
    fn tx_ring_len(&self) -> Option<u32> {
        Some(rtl8125::RING_LEN as u32)
    }
    fn poll(&self) {
        self.poll_budget();
    }
    fn poll_budget(&self) -> bool {
        if self.state.load(Ordering::Acquire) == 0 {
            {
                let mut next = self.next_attempt.lock();
                if next.is_some_and(|d| !d.expired()) {
                    return false;
                }
                *next = Some(platform::time::Deadline::after_ms(1000));
            }
            match self.controller.configure_module_phy() {
                Ok(()) => self.state.store(1, Ordering::Release),
                Err(-2 | -11 | -19) if !self.firmware_deadline.expired() => return false,
                Err(error) => {
                    narf_module_rt::printkln!(
                        "rtl8125: firmware/PHY setup failed ({error}); interface remains down"
                    );
                    self.state.store(2, Ordering::Release);
                    return false;
                }
            }
        }
        if self.state.load(Ordering::Acquire) != 1 || !self.controller.module_running() {
            return false;
        }
        let Some(service) = self.enter_service() else {
            return true;
        };
        let completed = self.complete_tx();
        if completed.is_err() {
            let _ = network::tx_quiesce(self.device.token);
            let _ = network::tx_reset(self.device.token, false);
            self.state.store(2, Ordering::Release);
            return false;
        }
        let isr = self.controller.ack_isr();
        // Linux only treats SYSErr as actionable on the old VER_02..06.
        // RTL8125B uses the TX watchdog; unknown causes are acknowledged.
        if completed == Ok(true) {
            narf_module_rt::printkln!(
                "rtl8125: recovering TX/MAC (stalled={}, ISR={isr:#x})",
                completed == Ok(true)
            );
            let quiesced = network::tx_quiesce(self.device.token);
            let recovered = quiesced.is_ok()
                && match self.controller.recover_module_tx_timeout() {
                    Ok(()) => true,
                    Err(error) => {
                        narf_module_rt::printkln!("rtl8125: MAC recovery error: {error:?}");
                        false
                    }
                };
            if network::tx_reset(self.device.token, recovered).is_err() || !recovered {
                self.state.store(2, Ordering::Release);
                narf_module_rt::printkln!("rtl8125: recovery failed; interface down, DMA retained");
                return false;
            }
            narf_module_rt::printkln!("rtl8125: MAC recovery complete");
        }
        let previous = self.controller.link_info();
        match self.controller.poll_link(isr & (1 << 5) != 0) {
            Ok(link) if link != previous => narf_module_rt::printkln!(
                "rtl8125: PHY {:?}, {} Mbps, full={}, pause rx/tx={}/{}, EEE={}",
                link.phase,
                link.speed_mbps,
                link.full_duplex,
                link.rx_pause,
                link.tx_pause,
                link.tx_lpi
            ),
            Err(error) if previous.phase != rtl8125::LinkPhase::Fault => {
                narf_module_rt::printkln!("rtl8125: PHY link read failed: {error:?}")
            }
            _ => {}
        }
        drop(service);
        // Release service before stack delivery: a synchronous kernel wait
        // may drain this same ring and reclaim TX on this CPU.
        for _ in 0..64 {
            if !self.receive_one() {
                return false;
            }
        }
        true
    }
    fn link_up(&self) -> bool {
        self.state.load(Ordering::Acquire) == 1
            && self.controller.link_info().carrier()
            && self.controller.phy_status() & 2 != 0
    }
    fn link_details(&self) -> (u32, u32) {
        let info = self.controller.link_info();
        if !info.carrier() {
            (0, 0)
        } else {
            (info.speed_mbps, if info.full_duplex { 2 } else { 1 })
        }
    }
    fn failed(&self) -> bool {
        self.state.load(Ordering::Acquire) == 2 || self.controller.module_access_failed()
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(e) => e,
    }
}
fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != 0x10ec || !PCI_IDS.iter().any(|&(id, _)| id == device.device) {
        return Err(-19);
    }
    device.prepare()?;
    // SAFETY: this probe owns the device context and both DMA and BAR grants.
    let controller = unsafe { rtl8125::RtlNic::bring_up(&device) }.map_err(|_| -5)?;
    let mac = controller.mac;
    let irq = match controller.claim_module_irq() {
        Ok(vector) => {
            narf_module_rt::printkln!("rtl8125: MSI-X vector {vector}, IRQ-driven poll");
            Some(vector)
        }
        Err(error) => {
            narf_module_rt::printkln!("rtl8125: IRQ setup unavailable ({error}); using polling");
            None
        }
    };
    let nic = Arc::new(Nic {
        device,
        controller,
        state: AtomicU8::new(0),
        firmware_deadline: platform::time::Deadline::after_ms(60_000),
        next_attempt: platform::Lock::new(None),
        tx_errors: AtomicU32::new(0),
        irq,
        servicing: AtomicBool::new(false),
    });
    // SAFETY: both callbacks use this probe's token and live in the module.
    let registered = unsafe {
        platform::result(ffi::narf_pci_register_remove(
            token,
            remove as *const () as usize,
            token,
        ))
        .and_then(|()| {
            platform::result(ffi::narf_pci_register_shutdown(
                token,
                shutdown as *const () as usize,
                token,
            ))
        })
    };
    if let Err(error) = registered.and_then(|()| network::publish(device, mac, nic.clone())) {
        network::forget(token);
        let _ = nic.controller.stop_module();
        return Err(error);
    }
    DEVICES.lock().push(nic);
    Ok(())
}

pub fn register() -> i32 {
    for &(id, name) in PCI_IDS {
        // SAFETY: static match name and callback; kernel owns match lifetime.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                0x10ec,
                id,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}

extern "C" fn remove(token: u64) -> i32 {
    let nic = {
        let mut devices = DEVICES.lock();
        devices
            .iter()
            .position(|nic| nic.device.token == token)
            .map(|index| devices.swap_remove(index))
    };
    network::forget(token);
    nic.map_or(0, |nic| {
        nic.controller.stop_module().map_or_else(|rc| rc, |()| 0)
    })
}

extern "C" fn shutdown(token: u64, _state: u32) -> i32 {
    remove(token)
}

pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for nic in devices {
        network::forget(nic.device.token);
        let _ = nic.controller.stop_module();
    }
}
