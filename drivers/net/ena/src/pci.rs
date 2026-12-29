// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.c
// Modified 2026-12-24: rewritten in Rust for NARF; the PCI side of the driver
// is separate from the device, so that a model can stand in for it.
// Linux kernel credits: see LICENSES.md.

//! The PCI function: its windows, its bus mastering and its MSI-X vectors.

use alloc::vec::Vec;

use narf_bus::msix::MsixSavedState;
use narf_bus::pci::{self, PciError, SavedPciConfig};
use narf_bus::{BusAddr, BusDevice, BusDeviceCap, MmioRegion, MsixTable};
use narf_capabilities::{Cap, Write};
use narf_interrupts::dispatch::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;

use crate::com::Bars;
use crate::hw;

/// What the adapter needs from the bus it sits on.
pub trait Function: Send + Sync + core::fmt::Debug {
    /// Whether the device may reach memory. Off is the last resort against
    /// one that does not answer any more.
    fn set_master(&self, on: bool);
    /// Whether its interrupts are delivered.
    fn set_interrupts(&self, on: bool);
}

/// The register window and, where there is one, the device memory.
#[derive(Debug)]
pub struct Windows {
    regs: MmioRegion,
    memory: Option<MmioRegion>,
}

impl Bars for Windows {
    fn read(&self, off: u32) -> u32 {
        if !self.has_register(off) {
            return u32::MAX;
        }
        // SAFETY: the offset is inside the mapped register BAR.
        unsafe { self.regs.read32(u64::from(off)) }
    }
    fn write(&self, off: u32, value: u32) {
        if self.has_register(off) {
            // SAFETY: as above.
            unsafe { self.regs.write32(u64::from(off), value) }
        }
    }
    fn has_register(&self, off: u32) -> bool {
        off % 4 == 0 && self.regs.contains(u64::from(off), 4)
    }
    fn memory(&self) -> u64 {
        self.memory.as_ref().map_or(0, |m| m.len)
    }
    fn push(&self, off: u64, data: &[u8]) {
        let Some(m) = &self.memory else {
            return;
        };
        if !m.contains(off, data.len() as u64) {
            return;
        }
        for (i, word) in data.chunks_exact(8).enumerate() {
            let mut b = [0; 8];
            b.copy_from_slice(word);
            // SAFETY: inside the mapped memory BAR, 8-byte aligned as the
            // entries are.
            unsafe { m.write64(off + i as u64 * 8, u64::from_le_bytes(b)) }
        }
    }
}

#[derive(Debug, Default)]
struct Vectors {
    table: Option<MsixTable>,
    saved: Option<MsixSavedState>,
}

/// The function a probe owns.
#[derive(Debug)]
pub struct PciFunction {
    pub device: BusDevice,
    pub cap: Cap<BusDeviceCap, Write>,
    vectors: IrqSafeSpinLock<Vectors>,
    saved: IrqSafeSpinLock<Option<SavedPciConfig>>,
}

fn on_interrupt(_: u64) -> IrqStatus {
    // The device keeps the vector quiet until it is unmasked; the poller
    // waits for the count.
    IrqStatus::Handled
}

impl PciFunction {
    /// `ena_probe` up to the first register: memory decoding and bus
    /// mastering on, both BARs mapped.
    pub fn open(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
    ) -> Result<(Self, Windows, u8), PciError> {
        pci::enable_upstream_bridges(&device);
        pci::set_command(&cap, &device, pci::cmd::MEM_SPACE)?;
        let revision = pci::read_config32(&cap, &device, 0x08)? as u8;
        // SAFETY: the probe owns the function; BAR 0 is its registers.
        let regs = unsafe { narf_bus::map_bar_control(&device, hw::REG_BAR) }
            .map_err(|_| PciError::CapNotPresent)?;
        // SAFETY: as above; the BAR is prefetchable, so it is mapped
        // write-combining.
        let memory = unsafe { narf_bus::map_bar(&device, hw::MEM_BAR) }.ok();
        pci::set_command(&cap, &device, pci::cmd::BUS_MASTER)?;
        let function = Self {
            device,
            cap,
            vectors: IrqSafeSpinLock::new(Vectors::default()),
            saved: IrqSafeSpinLock::new(None),
        };
        Ok((function, Windows { regs, memory }, revision))
    }

    /// Bus, device and function in one word (`pci_dev_id`).
    pub fn bdf(&self) -> u16 {
        match self.device.addr {
            BusAddr::Pcie(a) => {
                u16::from(a.bus) << 8 | u16::from(a.device) << 3 | u16::from(a.function)
            }
            BusAddr::Mmio(_) => 0,
        }
    }

    /// How many vectors the function has (`pci_msix_vec_count`).
    pub fn vectors(&self) -> Result<u16, narf_bus::MsixError> {
        let mut v = self.vectors.lock();
        if v.table.is_none() {
            let mut table = narf_bus::enable_msix(&self.cap, &self.device)?;
            // SAFETY: nothing is routed yet.
            unsafe { table.disable() };
            v.table = Some(table);
        }
        Ok(v.table.as_ref().map_or(0, MsixTable::size))
    }

    /// `ena_enable_msix`: up to `wanted` vectors, the first for the device
    /// itself. Fewer than two are no use.
    pub fn attach(&self, wanted: u16) -> Vec<u8> {
        let wanted = usize::from(wanted.min(self.vectors().unwrap_or(0)));
        let mut out = Vec::new();
        while out.len() < wanted {
            match narf_interrupts::vector::alloc() {
                Ok(v) => out.push(v),
                Err(_) => break,
            }
        }
        let mut held = self.vectors.lock();
        let routed = held.table.as_mut().is_some_and(|table| {
            table.alloc_block(out.len() as u16).is_ok()
                && out.iter().enumerate().all(|(i, &vector)| {
                    narf_interrupts::dispatch::install_handler_named_domain(
                        vector,
                        "ena",
                        u64::from(vector),
                        on_interrupt,
                        9,
                    );
                    // SAFETY: a reserved entry of a table that is off.
                    unsafe { table.activate_vector(i as u16, vector, None) }.is_ok()
                })
        });
        drop(held);
        if !routed || out.len() < 2 {
            self.detach(&out);
            out.clear();
        }
        out
    }

    /// The vectors go away; nobody waits on them any more.
    pub fn detach(&self, vectors: &[u8]) {
        let table = self.vectors.lock().table.take();
        if let Some(mut table) = table {
            // SAFETY: the device is reset or was never started.
            unsafe { table.disable() };
        }
        for &v in vectors {
            narf_interrupts::dispatch::remove_handler(v, "ena", u64::from(v));
            let _ = narf_interrupts::vector::free(v);
        }
    }

    /// Before the function loses its power.
    pub fn save(&self) -> Result<(), PciError> {
        let mut v = self.vectors.lock();
        if let Some(table) = v.table.as_mut() {
            // SAFETY: the device was reset and raises nothing.
            v.saved = unsafe { table.save_power_state() }.ok();
        }
        drop(v);
        // First, so that restoring does not give it back.
        pci::clear_command(&self.cap, &self.device, pci::cmd::BUS_MASTER)?;
        *self.saved.lock() = Some(pci::save_config(&self.cap, &self.device)?);
        Ok(())
    }

    /// The configuration as [`Self::save`] found it, but without access to
    /// memory: that is for whoever has reset the device.
    pub fn restore(&self) -> Result<(), PciError> {
        let saved = self.saved.lock().take();
        if let Some(saved) = saved {
            pci::restore_config(&self.cap, &self.device, &saved)?;
        }
        let mut v = self.vectors.lock();
        let v = &mut *v;
        if let (Some(table), Some(saved)) = (v.table.as_mut(), v.saved.take()) {
            // SAFETY: the BARs are back and the device raises nothing yet.
            unsafe { table.restore_power_state(&saved) }.map_err(|_| PciError::CapNotPresent)?;
        }
        Ok(())
    }
}

impl Function for PciFunction {
    fn set_master(&self, on: bool) {
        let change = if on {
            pci::set_command
        } else {
            pci::clear_command
        };
        let _ = change(&self.cap, &self.device, pci::cmd::BUS_MASTER);
    }
    fn set_interrupts(&self, on: bool) {
        if let Some(table) = self.vectors.lock().table.as_mut() {
            // SAFETY: the entries were written when the vectors were taken;
            // whoever turns them off has reset the device or is about to.
            unsafe {
                if on {
                    let _ = table.enable();
                } else {
                    table.disable();
                }
            }
        }
    }
}
