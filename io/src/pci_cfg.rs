// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): arch/x86/pci/early.c
//   (read_pci_config*, write_pci_config*), arch/x86/pci/direct.c
//   (pci_conf1_read / pci_conf1_write).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/pci/early.c

//! PCI configuration access through legacy configuration mechanism #1
//! (ports 0xCF8 / 0xCFC; segment 0, the first 256 bytes), the way Linux's
//! early IOMMU code reaches functions before or beside the PCI core: VT-d
//! scope resolution reads bridges, and AMD-Vi programs its own unit's MSI
//! capability (Linux `iommu_setup_msi`).

use narf_lib::sync::IrqSafeSpinLock;

/// Byte reads (VT-d scope resolution).
pub trait ConfigRead {
    fn read8(&self, bus: u8, devfn: u8, off: u8) -> u8;
}

/// Naturally aligned word and dword reads and writes.
pub trait ConfigSpace: ConfigRead + Sync {
    fn read16(&self, bus: u8, devfn: u8, off: u8) -> u16;
    fn read32(&self, bus: u8, devfn: u8, off: u8) -> u32;
    fn write16(&self, bus: u8, devfn: u8, off: u8, val: u16);
    fn write32(&self, bus: u8, devfn: u8, off: u8, val: u32);
}

/// Configuration mechanism #1. Every access is serialized here; nothing
/// else in NARF uses the ports.
#[derive(Debug)]
pub struct PortConfig;

static CF8_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn address(bus: u8, devfn: u8, off: u8) -> u32 {
    0x8000_0000 | (u32::from(bus) << 16) | (u32::from(devfn) << 8) | u32::from(off & 0xfc)
}

fn data_port(off: u8) -> u16 {
    0xcfc + u16::from(off & 3)
}

impl ConfigRead for PortConfig {
    fn read8(&self, bus: u8, devfn: u8, off: u8) -> u8 {
        let _g = CF8_LOCK.lock();
        // SAFETY: CPL 0; CONFIG_ADDRESS / CONFIG_DATA are the PCI
        // configuration ports, serialized by CF8_LOCK.
        unsafe {
            narf_arch::x86_64::io_port::outl(0xcf8, address(bus, devfn, off));
            narf_arch::x86_64::io_port::inb(data_port(off))
        }
    }
}

impl ConfigSpace for PortConfig {
    fn read16(&self, bus: u8, devfn: u8, off: u8) -> u16 {
        let _g = CF8_LOCK.lock();
        // SAFETY: as in `read8`; `off` is word aligned by the caller.
        unsafe {
            narf_arch::x86_64::io_port::outl(0xcf8, address(bus, devfn, off));
            narf_arch::x86_64::io_port::inw(data_port(off & !1))
        }
    }

    fn read32(&self, bus: u8, devfn: u8, off: u8) -> u32 {
        let _g = CF8_LOCK.lock();
        // SAFETY: as in `read8`.
        unsafe {
            narf_arch::x86_64::io_port::outl(0xcf8, address(bus, devfn, off));
            narf_arch::x86_64::io_port::inl(0xcfc)
        }
    }

    fn write16(&self, bus: u8, devfn: u8, off: u8, val: u16) {
        let _g = CF8_LOCK.lock();
        // SAFETY: as in `read8`; the caller owns the register it writes.
        unsafe {
            narf_arch::x86_64::io_port::outl(0xcf8, address(bus, devfn, off));
            narf_arch::x86_64::io_port::outw(data_port(off & !1), val);
        }
    }

    fn write32(&self, bus: u8, devfn: u8, off: u8, val: u32) {
        let _g = CF8_LOCK.lock();
        // SAFETY: as in `write16`.
        unsafe {
            narf_arch::x86_64::io_port::outl(0xcf8, address(bus, devfn, off));
            narf_arch::x86_64::io_port::outl(0xcfc, val);
        }
    }
}
