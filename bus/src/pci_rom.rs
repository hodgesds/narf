// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Expansion ROM access for the sysfs `rom` attribute.
//!
//! Linux: `__pci_read_base` for the ROM BAR (`drivers/pci/probe.c`),
//! `pci_enable_rom` / `pci_disable_rom` / `pci_map_rom` /
//! `pci_get_rom_size` / `pci_rom_header_valid` /
//! `pci_rom_data_struct_valid` (`drivers/pci/rom.c`), `pci_read_rom` /
//! `pci_write_rom` and the `rom` bin attribute (`drivers/pci/pci-sysfs.c`).
//!
//! The ROM BAR is sized once, the first time the projection asks, with the
//! ROM's address decoder off (the enable bit cleared for the probe), so the
//! function's other decoding is never disturbed. Reading requires a prior
//! write enabling it, as in Linux; each read enables the ROM decoder, maps
//! the window, measures the image chain and copies, then turns the decoder
//! back off unless firmware left it on.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::pci_cfg;
use crate::pci_driver_core::PciOpError;

/// `PCI_ROM_ADDRESS_MASK`.
const ROM_ADDRESS_MASK: u32 = 0xffff_f800;
/// `PCI_ROM_ADDRESS_ENABLE`.
const ROM_ADDRESS_ENABLE: u32 = 0x1;

#[derive(Copy, Clone, Debug)]
struct RomState {
    addr: BusAddr,
    /// Window size from the BAR probe; 0 = no ROM.
    size: u64,
    /// Firmware left the ROM decoder on (`IORESOURCE_ROM_ENABLE`).
    enabled_at_probe: bool,
    /// `pdev->rom_attr_enabled`.
    attr_enabled: bool,
}

static ROMS: IrqSafeSpinLock<Vec<RomState>> = IrqSafeSpinLock::new(Vec::new());

/// The ROM BAR register (`pdev->rom_base_reg`): 0x30 for a type-0 header,
/// 0x38 for a type-1 bridge, none for CardBus.
fn rom_reg(device: &BusDevice) -> Option<u64> {
    match pci_cfg::read8(device, 0x0e)? & 0x7f {
        0 => Some(0x30),
        1 => Some(0x38),
        _ => None,
    }
}

fn probe(device: &BusDevice) -> RomState {
    let mut st = RomState {
        addr: device.addr,
        size: 0,
        enabled_at_probe: false,
        attr_enabled: false,
    };
    let Some(reg) = rom_reg(device) else {
        return st;
    };
    let Some(orig) = pci_cfg::read32(device, reg) else {
        return st;
    };
    if orig == u32::MAX {
        return st;
    }
    st.enabled_at_probe = orig & ROM_ADDRESS_ENABLE != 0;
    // The `resource` file sized an assigned type-0 ROM already: no second
    // sizing.
    let recorded = crate::pci_resources::resources(device.addr)
        .map_or(0, |res| res[crate::pci_resources::PCI_ROM_RESOURCE].len());
    if reg == 0x30 && recorded != 0 {
        st.size = recorded;
        return st;
    }
    let off = orig & !ROM_ADDRESS_ENABLE;
    pci_cfg::write32(device, reg, off | ROM_ADDRESS_MASK);
    let sz = pci_cfg::read32(device, reg).unwrap_or(0);
    pci_cfg::write32(device, reg, orig);
    if pci_cfg::read32(device, reg) != Some(orig) {
        return st;
    }
    let mask = sz & ROM_ADDRESS_MASK;
    if mask != 0 && sz != u32::MAX {
        st.size = u64::from(!mask) + 1;
    }
    st
}

fn state(device: &BusDevice) -> RomState {
    if let Some(s) = ROMS.lock().iter().find(|s| s.addr == device.addr) {
        return *s;
    }
    let st = probe(device);
    let mut g = ROMS.lock();
    if let Some(s) = g.iter().find(|s| s.addr == device.addr) {
        return *s;
    }
    g.push(st);
    st
}

/// `pci_resource_len(pdev, PCI_ROM_RESOURCE)`: the `rom` attribute's size
/// and visibility (0 = no `rom` file).
pub fn rom_size(device: &BusDevice) -> u64 {
    state(device).size
}

/// `pdev->rom_attr_enabled`: whether `rom` reads are enabled.
pub fn rom_enabled(device: &BusDevice) -> bool {
    state(device).attr_enabled
}

/// `pci_write_rom`: `"0\n"`-style two-byte writes of `0` at offset 0
/// disable reading, anything else enables it.
pub fn rom_write(device: &BusDevice, offset: u64, buf: &[u8]) {
    let enable = !(offset == 0 && buf.len() == 2 && buf.first() == Some(&b'0'));
    let _ = state(device);
    if let Some(s) = ROMS.lock().iter_mut().find(|s| s.addr == device.addr) {
        s.attr_enabled = enable;
    }
}

/// `pci_get_rom_size` over an image the caller copied into `rom`.
fn image_chain_size(rom: &dyn Fn(u64, u8) -> u64, size: u64) -> u64 {
    const HEADER_SIZE: u64 = 0x1a;
    const PTR_TO_PDS: u64 = 0x18;
    const LAST_IMAGE: u64 = 0x15;
    const IMAGE_LEN: u64 = 0x10;
    const PDS_LEN: u64 = 0x0a;
    const PDS_MIN_LEN: u64 = 0x18;
    let header_valid = |image: u64| -> bool {
        image % 512 == 0 && image + HEADER_SIZE <= size && rom(image, 2) == 0xaa55
    };
    let mut image = 0u64;
    loop {
        if !header_valid(image) {
            break;
        }
        let pds = image + rom(image + PTR_TO_PDS, 2);
        if pds % 4 != 0 || pds + PDS_LEN + 2 > size || rom(pds, 4) != 0x5249_4350 {
            break;
        }
        let data_len = rom(pds + PDS_LEN, 2);
        if data_len < PDS_MIN_LEN || data_len == 0xffff || pds + data_len > size {
            break;
        }
        let last = rom(pds + LAST_IMAGE, 1) & 0x80 != 0;
        let length = rom(pds + IMAGE_LEN, 2);
        image += length * 512;
        if !last && !header_valid(image) {
            break;
        }
        if length == 0 || last {
            break;
        }
    }
    image.min(size)
}

/// `pci_read_rom`: `-EINVAL` until enabled through [`rom_write`]; `-EIO`
/// when the ROM cannot be mapped or carries no valid image; otherwise up
/// to `buf.len()` bytes from `offset`, short at the end of the image
/// chain.
pub fn rom_read(device: &BusDevice, offset: u64, buf: &mut [u8]) -> Result<usize, PciOpError> {
    let st = state(device);
    if !st.attr_enabled {
        return Err(PciOpError::Invalid);
    }
    if st.size == 0 {
        return Err(PciOpError::Io);
    }
    let reg = rom_reg(device).ok_or(PciOpError::Io)?;
    let _lock = crate::pci_driver_core::device_lock(device.addr)?;
    let orig = pci_cfg::read32(device, reg).ok_or(PciOpError::Io)?;
    let mut base = u64::from(orig & ROM_ADDRESS_MASK);
    if base == 0 {
        // pci_map_rom → pci_assign_resource for an unassigned ROM.
        if crate::vmd_domain::domain_for_device(device).is_some() {
            return Err(PciOpError::Io);
        }
        base = crate::bar::allocate_pci_mmio(st.size, st.size).ok_or(PciOpError::Io)?;
        if base > u64::from(u32::MAX) {
            return Err(PciOpError::Io);
        }
    }
    // pci_enable_rom
    pci_cfg::write32(device, reg, base as u32 | ROM_ADDRESS_ENABLE);
    // SAFETY: the function's own ROM window, decoded now; Device memory
    // type, unmapped again below.
    let map = unsafe {
        narf_memory::ioremap::ioremap(base, st.size, narf_memory::ioremap::MmioAttrs::Device)
    };
    let result = match map {
        Ok(m) => {
            let va = m.va();
            let read = |off: u64, width: u8| -> u64 {
                if off + u64::from(width) > st.size {
                    return 0;
                }
                // SAFETY: inside the mapped ROM window.
                unsafe {
                    match width {
                        1 => u64::from(narf_arch::mmio::read8(va + off)),
                        2 => u64::from(narf_arch::mmio::read16(va + off)),
                        _ => u64::from(narf_arch::mmio::read32(va + off)),
                    }
                }
            };
            let size = image_chain_size(&read, st.size);
            let r = if size == 0 {
                Err(PciOpError::Io)
            } else if offset >= size {
                Ok(0)
            } else {
                let n = buf.len().min((size - offset) as usize);
                for (i, b) in buf[..n].iter_mut().enumerate() {
                    *b = read(offset + i as u64, 1) as u8;
                }
                Ok(n)
            };
            // SAFETY: the mapping made above, no longer referenced.
            unsafe { narf_memory::ioremap::iounmap(m) };
            r
        }
        Err(_) => Err(PciOpError::Io),
    };
    // pci_unmap_rom → pci_disable_rom unless firmware enabled it.
    let keep = if st.enabled_at_probe {
        ROM_ADDRESS_ENABLE
    } else {
        0
    };
    pci_cfg::write32(
        device,
        reg,
        base as u32 | (orig & !ROM_ADDRESS_MASK & !ROM_ADDRESS_ENABLE) | keep,
    );
    result
}

/// Drop the ROM record of a removed function.
pub(crate) fn forget(addr: BusAddr) {
    ROMS.lock().retain(|s| s.addr != addr);
}
