//! RTL8125 module: the built-in hardware/PHY code over the device KABI.
use crate::{
    platform::{self, ffi, network, BusDevice},
    rtl8125,
};
use alloc::sync::Arc;

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
struct Nic {
    device: BusDevice,
    controller: Arc<rtl8125::RtlNic>,
    // 0: waiting for firmware registry; 1: configured; 2: failed.
    state: AtomicU8,
    firmware_deadline: platform::time::Deadline,
    next_attempt: platform::Lock<Option<platform::time::Deadline>>,
    tx_errors: AtomicU32,
}
impl network::Nic for Nic {
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        self.controller
            .transmit(frame, &platform::net::TxMeta::plain())
            .map_err(|error| {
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
        if self.state.load(Ordering::Acquire) != 1 {
            return false;
        }
        let completed = self.controller.reclaim_tx();
        if network::tx_complete(self.device.token, completed.packets, completed.bytes).is_err() {
            let _ = network::tx_quiesce(self.device.token);
            let _ = network::tx_reset(self.device.token, false);
            self.state.store(2, Ordering::Release);
            return false;
        }
        let isr = self.controller.ack_isr();
        if completed.stalled || isr & (1 << 15) != 0 {
            narf_module_rt::printkln!(
                "rtl8125: recovering TX/MAC (stalled={}, ISR={isr:#x})",
                completed.stalled
            );
            let quiesced = network::tx_quiesce(self.device.token);
            let recovered = quiesced.is_ok()
                && match self.controller.recover() {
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
        // A per-callback bound prevents a continuously busy link starving boot.
        for _ in 0..64 {
            let Some(mut frame) = self.controller.receive() else {
                return false;
            };
            // The shared receive path strips FCS and returns an empty buffer
            // for a consumed invalid descriptor. Keep draining those drops.
            if !frame.is_empty() {
                network::deliver(self.device.token, &mut frame);
            }
        }
        true
    }
    fn link_up(&self) -> bool {
        self.state.load(Ordering::Acquire) == 1 && self.controller.phy_status() & 2 != 0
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
    if device.vendor != 0x10ec || ![0x8125, 0x3000].contains(&device.device) {
        return Err(-19);
    }
    device.prepare()?;
    // SAFETY: this probe owns the device context and both DMA and BAR grants.
    let controller = unsafe { rtl8125::RtlNic::bring_up(&device) }.map_err(|_| -5)?;
    let mac = controller.mac;
    network::publish(
        device,
        mac,
        Arc::new(Nic {
            device,
            controller,
            state: AtomicU8::new(0),
            firmware_deadline: platform::time::Deadline::after_ms(60_000),
            next_attempt: platform::Lock::new(None),
            tx_errors: AtomicU32::new(0),
        }),
    )
}

pub fn register() -> i32 {
    for (id, name) in [
        (0x8125, b"rtl8125".as_slice()),
        (0x3000, b"rtl8125b".as_slice()),
    ] {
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
