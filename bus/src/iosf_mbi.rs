// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - arch/x86/platform/intel/iosf_mbi.c (GPL-2.0-only), Copyright (c) 2013,
//   Intel Corporation.
// - arch/x86/include/asm/iosf_mbi.h (GPL-2.0).
// Linux kernel credits: see LICENSES.md.

//! The mailbox to the units inside a Bay Trail or Cherry Trail (IOSF sideband).
//!
//! It is three registers in the configuration space of the host bridge: a
//! command, a data word and the high part of an address. They are one shared
//! resource, so a transaction holds a global lock.
//!
//! The other chips of the Linux driver are not here: Quark has a 32-bit CPU, and
//! nothing in NARF uses the mailbox of Tangier.

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::device::BusKind;

const INTEL: u16 = 0x8086;
/// The host bridges with the address of their P-Unit semaphore
/// (`iosf_mbi_pci_ids`).
const BAY_TRAIL: (u16, u32) = (0x0f00, 0x7);
const BRASWELL: (u16, u32) = (0x2280, 0x10e);

/// `MBI_MCR_OFFSET`, `MBI_MDR_OFFSET`, `MBI_MCRX_OFFSET`.
pub(crate) const MCR: u64 = 0xd0;
pub(crate) const MDR: u64 = 0xd4;
pub(crate) const MCRX: u64 = 0xd8;
/// `MBI_ENABLE`: all four bytes.
const ENABLE: u32 = 0xf0;
/// `MBI_WR_MASK`: the bit that makes a write opcode of a read opcode.
const WRITE_BIT: u32 = 0x0100_0000;

/// `BT_MBI_UNIT_PMC`: the P-Unit.
pub const UNIT_PMC: u8 = 0x04;
/// `BT_MBI_UNIT_GFX`, which is the business of a graphics driver.
const UNIT_GFX: u8 = 0x06;
/// `MBI_CFG_WRITE`, `MBI_CR_READ`, `MBI_CR_WRITE`.
pub const CFG_WRITE: u8 = 0x05;
pub const CR_READ: u8 = 0x06;
pub const CR_WRITE: u8 = 0x07;
/// `MBI_REG_READ`, `MBI_REG_WRITE`.
pub const REG_READ: u8 = 0x10;
pub const REG_WRITE: u8 = 0x11;

/// `iosf_mbi_lock`. No allocation, callback or wait happens while it is held.
static LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// The mailbox of this machine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    /// The configuration space of the host bridge.
    root: PhysAddr,
    /// `iosf_mbi_sem_address`: the P-Unit's register for the bus to the PMIC.
    pub semaphore: u32,
}

/// `iosf_mbi_probe`: the mailbox, if this chip has one.
pub fn find() -> Option<Mailbox> {
    crate::devices().iter().find_map(|device| {
        let BusKind::Pcie { cfg_phys, .. } = device.kind else {
            return None;
        };
        [BAY_TRAIL, BRASWELL]
            .into_iter()
            .find(|&(id, _)| device.id.vendor == INTEL && device.id.device == id)
            .map(|(_, semaphore)| Mailbox::new(cfg_phys, semaphore))
    })
}

/// `iosf_mbi_form_mcr`.
fn command(op: u8, port: u8, offset: u32) -> u32 {
    u32::from(op) << 24 | u32::from(port) << 16 | (offset & 0xff) << 8 | ENABLE
}

impl Mailbox {
    pub(crate) const fn new(root: PhysAddr, semaphore: u32) -> Self {
        Self { root, semaphore }
    }

    /// A register of the mailbox.
    fn register(&self, offset: u64) -> Option<*mut u32> {
        if self.root.raw() & 0xfff != 0 {
            return None;
        }
        // The whole word must be mapped before it is dereferenced.
        crate::ecam::ptr_for(self.root, offset + 3)?;
        Some(crate::ecam::ptr_for(self.root, offset)? as *mut u32)
    }

    /// `iosf_mbi_pci_read_mdr`, with the lock held.
    fn transact_read(&self, offset: u32, command: u32) -> Option<u32> {
        let (mcr, mdr) = (self.register(MCR)?, self.register(MDR)?);
        self.high(offset)?;
        // SAFETY: aligned words in the live ECAM mapping of the host bridge;
        // LOCK keeps the transaction together.
        unsafe {
            core::ptr::write_volatile(mcr, command);
            Some(core::ptr::read_volatile(mdr))
        }
    }

    /// `iosf_mbi_pci_write_mdr`, with the lock held.
    fn transact_write(&self, offset: u32, command: u32, value: u32) -> Option<()> {
        let (mcr, mdr) = (self.register(MCR)?, self.register(MDR)?);
        // SAFETY: as in `transact_read`.
        unsafe { core::ptr::write_volatile(mdr, value) };
        self.high(offset)?;
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(mcr, command) };
        Some(())
    }

    /// The part of the address that does not fit into the command.
    fn high(&self, offset: u32) -> Option<()> {
        let high = offset & !0xff;
        if high != 0 {
            let mcrx = self.register(MCRX)?;
            // SAFETY: as in `transact_read`.
            unsafe { core::ptr::write_volatile(mcrx, high) };
        }
        Some(())
    }

    /// `iosf_mbi_read`. `None` if the configuration space is not mapped, or for
    /// the graphics unit.
    pub fn read(&self, port: u8, op: u8, offset: u32) -> Option<u32> {
        if port == UNIT_GFX {
            return None;
        }
        let _guard = LOCK.lock();
        self.transact_read(offset, command(op, port, offset))
    }

    /// `iosf_mbi_write`. `None` as for [`Self::read`].
    pub fn write(&self, port: u8, op: u8, offset: u32, value: u32) -> Option<()> {
        if port == UNIT_GFX {
            return None;
        }
        let _guard = LOCK.lock();
        self.transact_write(offset, command(op, port, offset), value)
    }

    /// `iosf_mbi_modify`: set the bits of `mask` to those of `value`. `op` is the
    /// opcode for either direction.
    pub fn modify(&self, port: u8, op: u8, offset: u32, value: u32, mask: u32) -> Option<()> {
        if port == UNIT_GFX {
            return None;
        }
        let command = command(op, port, offset);
        let _guard = LOCK.lock();
        let old = self.transact_read(offset, command & !WRITE_BIT)?;
        self.transact_write(offset, command | WRITE_BIT, old & !mask | value & mask)
    }
}
