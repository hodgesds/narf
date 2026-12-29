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
//! The ROM BAR is sized once per function at enumeration, as
//! `pci_read_bases` does — at boot ([`crate::registry::init`]) and for a
//! function a rescan adds, before any driver can bind it — with the ROM's
//! address decoder off (the enable bit cleared for the probe), so the
//! function's other decoding is never disturbed. Everything later (the
//! `resource` file, the `rom` file's visibility and size) reads that
//! record and never writes the BAR to size it again. Reading requires a
//! prior write enabling it, as in Linux; each read enables the ROM
//! decoder, maps the window, measures the image chain and copies, then
//! turns the decoder back off unless firmware left it on.
//!
//! LINUX-GAP: functions a bridge driver appends from its probe (VMD
//! children, [`crate::registry::append_devices`]) are not sized: the
//! append runs inside that driver's probe, and they report no ROM.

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

static ROMS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<RomState>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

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

/// `pci_read_bases` for the ROM: size the ROM BAR of each function not
/// sized yet. Call only at enumeration, before any driver can bind the
/// functions: the probe writes the BAR.
pub fn size_at_enumeration(devices: &[BusDevice]) {
    for d in devices {
        if !matches!(d.kind, crate::BusKind::Pcie { .. })
            || ROMS.lock().iter().any(|s| s.addr == d.addr)
        {
            continue;
        }
        let st = probe(d);
        let mut g = ROMS.lock();
        if !g.iter().any(|s| s.addr == d.addr) {
            g.push(st);
        }
    }
}

/// The enumeration record; a function never sized has no ROM.
fn state(device: &BusDevice) -> RomState {
    ROMS.lock()
        .iter()
        .find(|s| s.addr == device.addr)
        .copied()
        .unwrap_or(RomState {
            addr: device.addr,
            size: 0,
            enabled_at_probe: false,
            attr_enabled: false,
        })
}

/// `pci_resource_len(pdev, PCI_ROM_RESOURCE)`: the `rom` attribute's size
/// and visibility (0 = no `rom` file).
pub fn rom_size(device: &BusDevice) -> u64 {
    state(device).size
}

/// The ROM resource: `(start, size, IORESOURCE_ROM_ENABLE)` — the ROM
/// BAR's address (a config read), the window enumeration sized, and
/// whether firmware left the decoder on then. `None` without a sized ROM.
pub fn rom_resource(device: &BusDevice) -> Option<(u64, u64, bool)> {
    let st = state(device);
    if st.size == 0 {
        return None;
    }
    let reg = rom_reg(device)?;
    let start = u64::from(pci_cfg::read32(device, reg)? & ROM_ADDRESS_MASK);
    Some((start, st.size, st.enabled_at_probe))
}

/// `pdev->rom_attr_enabled`: whether `rom` reads are enabled.
pub fn rom_enabled(device: &BusDevice) -> bool {
    state(device).attr_enabled
}

/// `pci_write_rom`: `"0\n"`-style two-byte writes of `0` at offset 0
/// disable reading, anything else enables it.
pub fn rom_write(device: &BusDevice, offset: u64, buf: &[u8]) {
    let enable = !(offset == 0 && buf.len() == 2 && buf.first() == Some(&b'0'));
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
    let _lock = crate::pci_driver_core::device_lock(device.addr)?;
    with_rom(device, &st, |size, read| {
        if offset >= size {
            return 0;
        }
        let n = buf.len().min((size - offset) as usize);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = read(offset + i as u64, 1) as u8;
        }
        n
    })
}

/// The function's whole ROM image chain, for the driver that owns it
/// (`pci_map_rom`, `memcpy_fromio`, `pci_unmap_rom`): no more than `max`
/// bytes. `-EIO` without a valid image.
///
/// # Safety
/// The caller must hold the function's configuration space: it is the
/// bound driver, or probing. This takes no device lock, since a probe
/// already runs under it.
pub unsafe fn read_image(device: &BusDevice, max: usize) -> Result<Vec<u8>, PciOpError> {
    let st = state(device);
    if st.size == 0 {
        return Err(PciOpError::Io);
    }
    with_rom(device, &st, |size, read| {
        let n = max.min(size as usize);
        let mut image = Vec::with_capacity(n);
        // `memcpy_fromio`: the window is 32-bit aligned.
        while image.len() < n {
            let word = (read(image.len() as u64, 4) as u32).to_le_bytes();
            let take = (n - image.len()).min(word.len());
            image.extend_from_slice(&word[..take]);
        }
        image
    })
}

/// Decode the ROM, map it, hand `f` the image chain's size and a reader,
/// and put the decoder back. The caller serialises the function.
fn with_rom<R>(
    device: &BusDevice,
    st: &RomState,
    f: impl FnOnce(u64, &dyn Fn(u64, u8) -> u64) -> R,
) -> Result<R, PciOpError> {
    let reg = rom_reg(device).ok_or(PciOpError::Io)?;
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
        narf_memory::ioremap_cap::claim_device_window(base, st.size)
            .ok()
            .and_then(|window| {
                narf_memory::ioremap::ioremap_window(
                    &window,
                    narf_memory::ioremap::MmioAttrs::Device,
                )
                .ok()
            })
    };
    let result = match map {
        Some(m) => {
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
            } else {
                Ok(f(size, &read))
            };
            // SAFETY: the mapping made above, no longer referenced.
            unsafe { narf_memory::ioremap::iounmap(m) };
            r
        }
        None => Err(PciOpError::Io),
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

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn fixture(dev: u8) -> BusDevice {
        let addr = crate::addr::PcieAddr::new(0x7f46, 0, dev, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor: 0x1b36,
                device: 0x0005,
                class: 0x00ff00,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                // Unmapped: every config read is absent.
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        }
    }

    /// Only enumeration sizes a ROM: asking about a function it never
    /// sized answers "no ROM" and records nothing.
    fn smoke_pci_rom_sized_only_at_enumeration() -> TestResult {
        let d = fixture(3);
        if rom_size(&d) != 0 || rom_resource(&d).is_some() || rom_enabled(&d) {
            return TestResult::Fail("a never-sized function reports a ROM");
        }
        rom_write(&d, 0, b"1\n");
        if ROMS.lock().iter().any(|s| s.addr == d.addr) {
            forget(d.addr);
            return TestResult::Fail("asking about the ROM sized it");
        }
        // Every function boot enumeration found (a host-window function
        // with a mapped config window) has a record.
        let missing = crate::registry::devices().into_iter().any(|r| {
            crate::pci_remove::on_host_window(&r)
                && crate::pci_cfg::read32(&r, 0).is_some()
                && !ROMS.lock().iter().any(|s| s.addr == r.addr)
        });
        if missing {
            return TestResult::Fail("an enumerated function was not ROM-sized");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_rom_sized_only_at_enumeration);
}
