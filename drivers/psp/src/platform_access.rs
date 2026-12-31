// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Platform access: messages from other drivers to the PSP, by a mailbox or by a
//! doorbell. Linux v7.4 `drivers/crypto/ccp/platform-access.c`, with the register
//! tables and the choice of the device from `sp-pci.c`.
//!
//! The PSP is a part of the PCI function that also has the crypto coprocessor,
//! whose driver owns it. Only the registers of these two channels are used here.

use core::sync::atomic::{fence, Ordering};

use narf_bus::pci::{cmd, PciPowerState};
use narf_bus::{BusAddr, BusDevice, MmioRegion};
use narf_io::DmaBuffer;
use narf_lib::id::DomainId;
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::{PspMmio, PSP_CMDRESP_CMD_SHIFT, PSP_CMDRESP_RECOVERY, PSP_CMDRESP_RESP};
use crate::{FEATURE_REG, PSP_CMDRESP_STS_MASK};

/// `PSP_I2C_REQ_BUS_CMD` (`enum psp_platform_access_msg`).
pub const PSP_I2C_REQ_BUS_CMD: u8 = 0x64;

// `pa_v1` and `pa_v2`. The second has only the doorbell.
const CMDRESP: u32 = 0x10570; // linux: C2PMSG_28
const CMDBUFF_ADDR_LO: u32 = 0x10574; // linux: C2PMSG_29
const CMDBUFF_ADDR_HI: u32 = 0x10578; // linux: C2PMSG_30
const DOORBELL_BUTTON: u32 = 0x10a24; // linux: C2PMSG_73
const DOORBELL_CMD: u32 = 0x10a40; // linux: C2PMSG_80
/// `feature_reg` of the first PSP (`pspv1`).
const FEATURE_REG_PSPV1: u32 = 0x105fc;

const PSP_BAR: u8 = 2;
const DRBL_RING: u32 = 1 << 0; // linux: PSP_DRBL_RING
const DOORBELL_STS_MASK: u32 = 0xff; // linux: DOORBELL_CMDRESP_STS
const CMD_TIMEOUT_MS: u64 = 500; // linux: PSP_CMD_TIMEOUT_US
/// The room for a request.
const REQUEST_BYTES: usize = 4096;

/// What a message can fail with.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PlatformAccessError {
    /// `-ENODEV`: this PSP has no such channel.
    NoDevice,
    /// `-ENOMEM`.
    NoMemory,
    /// `-EBUSY`: the channel is in recovery or in use.
    Busy,
    /// `-ETIMEDOUT`: no answer in time.
    TimedOut,
    /// `-EIO`: the PSP answered with this status.
    Status(u32),
}

/// `struct psp_platform_access_device`. The methods take it for themselves, which
/// is what the two mutexes of Linux do.
pub struct PlatformAccess<M> {
    mmio: M,
    /// It has the mailbox too.
    mailbox: bool,
    /// The request in the mailbox. It is kept for good, since the PSP may still
    /// write to it after a timeout.
    request: Option<DmaBuffer>,
}

impl<M> core::fmt::Debug for PlatformAccess<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlatformAccess")
            .field("mailbox", &self.mailbox)
            .finish_non_exhaustive()
    }
}

impl<M: PspMmio> PlatformAccess<M> {
    pub const fn new(mmio: M, mailbox: bool) -> Self {
        Self {
            mmio,
            mailbox,
            request: None,
        }
    }

    /// `wait_cmd`: the PSP is done with the last command.
    fn wait_cmd(&mut self, reg: u32) -> bool {
        let mmio = &mut self.mmio;
        responsive_spin_until(
            || mmio.read(reg) & PSP_CMDRESP_RESP != 0,
            Deadline::after_ms(CMD_TIMEOUT_MS),
        )
    }

    /// `psp_send_platform_access_msg`. `request` starts with a
    /// `struct psp_req_buffer_hdr`: its size in bytes and the status, which the
    /// PSP writes.
    pub fn send_message(
        &mut self,
        message: u8,
        request: &mut [u32],
    ) -> Result<(), PlatformAccessError> {
        if !self.mailbox || request.len() < 2 || size_of_val(request) > REQUEST_BYTES {
            return Err(PlatformAccessError::NoDevice);
        }
        if self.request.is_none() {
            let buffer = narf_io::alloc_staging(REQUEST_BYTES, DomainId::HOST)
                .map_err(|_| PlatformAccessError::NoMemory)?;
            self.request = Some(buffer);
        }
        if self.mmio.read(CMDRESP) & PSP_CMDRESP_RECOVERY != 0 || !self.wait_cmd(CMDRESP) {
            return Err(PlatformAccessError::Busy);
        }
        let Some(buffer) = &self.request else {
            return Err(PlatformAccessError::NoMemory);
        };
        let shared = buffer.cpu_mut_ptr::<u32>();
        for (i, word) in request.iter().enumerate() {
            // SAFETY: the length was checked against the buffer, which the PSP
            // has finished with.
            unsafe { shared.add(i).write_volatile(*word) };
        }
        fence(Ordering::SeqCst);
        // The PSP takes a physical address (`__psp_pa`).
        let phys = buffer.phys_addr().raw();
        let (lo, hi) = (phys as u32, (phys >> 32) as u32);
        self.mmio.write(CMDBUFF_ADDR_LO, lo);
        self.mmio.write(CMDBUFF_ADDR_HI, hi);
        self.mmio
            .write(CMDRESP, u32::from(message) << PSP_CMDRESP_CMD_SHIFT);
        if !self.wait_cmd(CMDRESP) {
            return Err(PlatformAccessError::TimedOut);
        }
        // Somebody else, as the firmware, may use the mailbox too.
        if self.mmio.read(CMDBUFF_ADDR_LO) != lo || self.mmio.read(CMDBUFF_ADDR_HI) != hi {
            return Err(PlatformAccessError::Busy);
        }
        let status = self.mmio.read(CMDRESP) & PSP_CMDRESP_STS_MASK;
        fence(Ordering::SeqCst);
        for (i, word) in request.iter_mut().enumerate() {
            // SAFETY: as above.
            *word = unsafe { shared.add(i).read_volatile() };
        }
        if status != 0 {
            request[1] = status;
        }
        match request[1] {
            0 => Ok(()),
            status => Err(PlatformAccessError::Status(status)),
        }
    }

    /// `psp_ring_platform_doorbell`.
    pub fn ring_doorbell(&mut self, message: u8) -> Result<(), PlatformAccessError> {
        if !self.wait_cmd(DOORBELL_CMD) {
            return Err(PlatformAccessError::Busy);
        }
        self.mmio.write(DOORBELL_CMD, u32::from(message));
        self.mmio.write(DOORBELL_BUTTON, DRBL_RING);
        if !self.wait_cmd(DOORBELL_CMD) {
            return Err(PlatformAccessError::TimedOut);
        }
        match self.mmio.read(DOORBELL_CMD) & DOORBELL_STS_MASK {
            0 => Ok(()),
            status => Err(PlatformAccessError::Status(status)),
        }
    }
}

/// The registers of a PSP.
#[derive(Debug)]
pub struct PspBar(MmioRegion);

impl PspMmio for PspBar {
    fn read(&mut self, byte_offset: u32) -> u32 {
        // SAFETY: `open` checked that the window holds every register above.
        unsafe { self.0.read32(u64::from(byte_offset)) }
    }
    fn write(&mut self, byte_offset: u32, val: u32) {
        // SAFETY: as for `read`.
        unsafe { self.0.write32(u64::from(byte_offset), val) }
    }
}

/// What `sp_pci_table` says of a device: `feature_reg`, and for one with platform
/// access whether it has the mailbox. None for a device without a PSP.
fn psp_vdata(vendor: u16, device: u16) -> Option<(u32, Option<bool>)> {
    if vendor != 0x1022 {
        return None;
    }
    match device {
        0x1456 => Some((FEATURE_REG_PSPV1, None)),
        0x1486 | 0x15df | 0x15c7 | 0x1649 => Some((FEATURE_REG, Some(true))),
        0x1134 | 0x17e0 => Some((FEATURE_REG, Some(false))),
        0x14ca | 0x156e | 0x17d8 | 0x115a => Some((FEATURE_REG, None)),
        _ => None,
    }
}

/// Map the registers of `device`, which its own driver may drive already or bind
/// later.
fn map(device: &BusDevice) -> Option<MmioRegion> {
    let authority = narf_bus::bootstrap_registry_authority();
    let (_, cap) = narf_bus::claim_device_cap(&authority, device.addr).ok()?;
    let command = narf_bus::pci::read_command(&cap, device).ok()?;
    let asleep = matches!(
        narf_bus::pci::power_state(&cap, device),
        Ok(Some(state)) if state != PciPowerState::D0
    );
    if asleep || command & cmd::MEM_SPACE == 0 {
        narf_bus::pci::prepare_memory_probe(&cap, device).ok()?;
        narf_bus::pci::set_command(&cap, device, cmd::MEM_SPACE).ok()?;
    }
    // SAFETY: the function decodes its memory, and a map has no effect on it.
    // Its driver maps the same window in the same way.
    let bar = unsafe { narf_bus::map_bar(device, PSP_BAR) }.ok()?;
    bar.contains(u64::from(DOORBELL_CMD), 4).then_some(bar)
}

/// The platform access of `psp_get_master_device`, the PSP with the lowest
/// address among those that answer. None if it has none.
pub fn open() -> Option<PlatformAccess<PspBar>> {
    let mut found: alloc::vec::Vec<_> = narf_bus::devices()
        .into_iter()
        .filter_map(|device| match device.addr {
            BusAddr::Pcie(a) => {
                let vdata = psp_vdata(device.id.vendor, device.id.device)?;
                Some(((a.segment, a.bus, a.device, a.function), device, vdata))
            }
            BusAddr::Mmio(_) => None,
        })
        .collect();
    found.sort_unstable_by_key(|(at, ..)| *at);
    for (_, device, (feature_reg, access)) in found {
        let Some(bar) = map(&device) else {
            continue;
        };
        let mut mmio = PspBar(bar);
        // psp_get_capability: the firmware may keep the device for itself.
        if mmio.read(feature_reg) == u32::MAX {
            continue;
        }
        return Some(PlatformAccess::new(mmio, access?));
    }
    None
}
