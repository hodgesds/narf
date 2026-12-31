// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_discover_or_reset_device,
//   xhci_free_dev, xhci_alloc_dev.
//   Original author: Sarah Sharp
// Linux kernel credits: see LICENSES.md.

//! A new hardware slot for a device that goes on after a reset.
//!
//! Everything in the USB stack names a device by its slot number and its
//! generation. Linux keeps `struct usb_device` in such a case and gives it
//! another slot. Here the device gets a slot with the same number and keeps
//! its generation, so that all of its records stay valid.

use alloc::vec::Vec;

use super::{bulk_owner, PortSpeed, Topology, Xhci, XhciError};

impl Xhci {
    /// `xhci_free_dev` for the device in `slot_id`: its endpoints and its DMA
    /// memory go, and the controller may give out the slot again.
    pub(crate) async fn give_back_slot(&self, slot_id: u8) -> Result<(), XhciError> {
        {
            // `reclaim_slot` looks the slot up in the table, also one that
            // never held a device.
            let mut devices = self.devices.lock();
            while devices.len() <= usize::from(slot_id) {
                devices.push(None);
            }
        }
        self.disable_slot(slot_id).await?;
        self.reclaim_slot(slot_id)
    }

    /// `xhci_alloc_dev` until the controller gives slot `wanted`, which has to
    /// be free. The controller chooses the number, so others may come first.
    /// They go back.
    pub(crate) async fn take_slot(&self, wanted: u8) -> Result<(), XhciError> {
        let mut others = Vec::new();
        let result = loop {
            match self.enable_slot().await {
                Ok(slot) if slot == wanted => break Ok(()),
                Ok(slot) if slot != 0 && others.len() < usize::from(self.caps.max_slots) => {
                    others.push(slot);
                }
                Ok(_) => break Err(XhciError::NotReady),
                Err(error) => break Err(error),
            }
        };
        for slot in others {
            // One that does not go back stays reserved, as after a failed
            // detach.
            let _ = self.give_back_slot(slot).await;
        }
        result
    }

    /// Address the device in the just enabled slot `slot_id` as the one that
    /// had `generation` before. Only for a device that stays registered and
    /// whose earlier transfers are all over. After an error the slot has to be
    /// given back.
    pub(crate) async fn readdress_device(
        &self,
        slot_id: u8,
        generation: u64,
        port: u8,
        speed: PortSpeed,
        topology: Topology,
    ) -> Result<(), XhciError> {
        // Receipts of earlier transfers name the generation too.
        bulk_owner::renew_serials();
        self.address_device_with(slot_id, port, speed, topology)
            .await?;
        let mut slots = self.lock_slots()?;
        let mut devices = self.devices.lock();
        let device = devices
            .get_mut(usize::from(slot_id))
            .and_then(Option::as_mut)
            .ok_or(XhciError::NotReady)?;
        if !slots.rename(slot_id, device.generation, generation) {
            return Err(XhciError::NotReady);
        }
        device.generation = generation;
        Ok(())
    }
}
