// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pci_enable_device` reference counting (`pdev->enable_cnt`) and the
//! sysfs `enable` attribute.
//!
//! Linux: `pci_enable_device_flags`, `pci_enable_bridge`,
//! `do_pci_enable_device`, `pci_disable_device`, `do_pci_disable_device`
//! (`drivers/pci/pci.c`), `enable_show` / `enable_store`
//! (`drivers/pci/pci-sysfs.c`).
//!
//! NARF drivers enable a function by turning on its decoding through
//! [`crate::pci::set_command`]; the first such enable while a driver owns
//! the function is the driver's `pci_enable_device` reference, dropped
//! when the driver is released ([`crate::driver_match::detach`]). Writes
//! of `1` to `enable` add references of their own. As in Linux, enabling a
//! function enables its upstream bridges once (`pci_enable_bridge`), and a
//! bridge's reference is never dropped by its children.

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::pci::cmd;
use crate::pci_cfg;
use crate::pci_driver_core::PciOpError;

#[derive(Copy, Clone, Debug)]
struct EnableState {
    addr: BusAddr,
    /// The bound driver enabled decoding.
    driver: bool,
    /// References taken through sysfs `enable`.
    sysfs: u32,
    /// Enabled as the upstream bridge of an enabled function.
    bridge: bool,
}

static STATE: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<EnableState>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

fn update(addr: BusAddr, f: impl FnOnce(&mut EnableState)) {
    let mut g = STATE.lock();
    let pos = match g.iter().position(|s| s.addr == addr) {
        Some(pos) => pos,
        None => {
            g.push(EnableState {
                addr,
                driver: false,
                sysfs: 0,
                bridge: false,
            });
            g.len() - 1
        }
    };
    f(&mut g[pos]);
}

/// `atomic_read(&pdev->enable_cnt)`.
pub fn enable_count(addr: BusAddr) -> u32 {
    STATE
        .lock()
        .iter()
        .find(|s| s.addr == addr)
        .map_or(0, |s| u32::from(s.driver) + s.sysfs + u32::from(s.bridge))
}

/// `pci_enable_bridge` for every bridge above `device`.
fn mark_upstream_bridges(device: &BusDevice) {
    let mut current = *device;
    for _ in 0..256 {
        let Some(bridge) = crate::pci::upstream_bridge(&current) else {
            return;
        };
        update(bridge.addr, |s| s.bridge = true);
        current = bridge;
    }
}

/// A driver turned on `device`'s decoding through `set_command`.
pub(crate) fn driver_enabled(device: &BusDevice) {
    update(device.addr, |s| s.driver = true);
    mark_upstream_bridges(device);
}

/// The driver bound at `addr` was released: its enable reference goes
/// (the driver's `pci_disable_device`).
pub(crate) fn driver_released(addr: BusAddr) {
    let mut g = STATE.lock();
    if let Some(s) = g.iter_mut().find(|s| s.addr == addr) {
        s.driver = false;
    }
}

/// Drop the record of a removed function.
pub(crate) fn forget(addr: BusAddr) {
    STATE.lock().retain(|s| s.addr != addr);
}

/// `pci_enable_resources`' Command bits from the BAR registers: I/O for an
/// assigned I/O BAR, memory for an assigned memory BAR or an enabled ROM.
/// A zero BAR register is unimplemented or unassigned and asks for
/// nothing.
// LINUX-GAP: a bridge's forwarding windows are not resources here; a
// bridge without BARs is enabled with the bits it already decodes.
fn resource_bits(device: &BusDevice) -> u16 {
    let header = pci_cfg::read8(device, 0x0e).unwrap_or(0) & 0x7f;
    let nbars = match header {
        0 => 6,
        1 => 2,
        _ => 0,
    };
    let mut bits = 0;
    let mut i = 0;
    while i < nbars {
        let v = pci_cfg::read32(device, 0x10 + 4 * i).unwrap_or(0);
        if v & 1 != 0 {
            if v & !3 != 0 {
                bits |= cmd::IO_SPACE;
            }
        } else {
            let is64 = v & 0x6 == 0x4;
            let hi = if is64 {
                pci_cfg::read32(device, 0x10 + 4 * (i + 1)).unwrap_or(0)
            } else {
                0
            };
            if v & !0xf != 0 || hi != 0 {
                bits |= cmd::MEM_SPACE;
            }
            if is64 {
                i += 1;
            }
        }
        i += 1;
    }
    let rom = if header == 1 { 0x38 } else { 0x30 };
    if pci_cfg::read32(device, rom).is_some_and(|v| v & 1 != 0 && v != u32::MAX) {
        bits |= cmd::MEM_SPACE;
    }
    bits
}

/// `pci_set_power_state(dev, PCI_D0)` without a capability: PMCSR back to
/// D0, then the PCI PM settle delay before the next config access.
fn power_on(device: &BusDevice) {
    let Some(pm) = pci_cfg::find_cap(device, pci_cfg::CAP_ID_PM) else {
        return;
    };
    let Some(pmcsr) = pci_cfg::read16(device, pm + 4) else {
        return;
    };
    let state = pmcsr & 3;
    if pmcsr == u16::MAX || state == 0 {
        return;
    }
    pci_cfg::write16(device, pm + 4, pmcsr & !3);
    // D3hot → D0 needs `d3hot_delay` (10 ms); D1/D2 → D0 200 µs.
    let ms = if state == 3 {
        crate::pci::PM_D3HOT_DELAY_MS
    } else {
        1
    };
    let _ = narf_scheduler::responsive_spin_until(|| false, narf_time::Deadline::after_ms(ms));
}

/// MSI or MSI-X enabled in the function's capability (`msi_enabled` /
/// `msix_enabled`).
fn msi_enabled(device: &BusDevice) -> bool {
    let msi = pci_cfg::find_cap(device, 0x05)
        .and_then(|c| pci_cfg::read16(device, c + 2))
        .is_some_and(|v| v != u16::MAX && v & 1 != 0);
    let msix = pci_cfg::find_cap(device, 0x11)
        .and_then(|c| pci_cfg::read16(device, c + 2))
        .is_some_and(|v| v != u16::MAX && v & 0x8000 != 0);
    msi || msix
}

/// `pci_enable_device(dev)` from sysfs: a further reference when already
/// enabled, else D0, upstream bridges, resource decoding, and INTx
/// re-enabled for a pin-using function without MSI.
fn enable_device(device: &BusDevice) -> Result<(), PciOpError> {
    if enable_count(device.addr) > 0 {
        update(device.addr, |s| s.sysfs += 1);
        return Ok(());
    }
    power_on(device);
    let bits = resource_bits(device);
    if bits != 0 {
        crate::pci::set_command_uncounted(device, bits).map_err(|_| PciOpError::Io)?;
    }
    mark_upstream_bridges(device);
    if !msi_enabled(device) && pci_cfg::read8(device, 0x3d).is_some_and(|p| p != 0 && p != 0xff) {
        if let Some(command) = pci_cfg::read16(device, 0x04) {
            if command != u16::MAX && command & cmd::INTX_DISABLE != 0 {
                pci_cfg::write16(device, 0x04, command & !cmd::INTX_DISABLE);
            }
        }
    }
    update(device.addr, |s| s.sysfs += 1);
    Ok(())
}

/// `pci_disable_device(dev)` from sysfs: drop one reference; the last one
/// clears Bus Master (`do_pci_disable_device`).
fn disable_device(device: &BusDevice) -> Result<(), PciOpError> {
    let mut busy = false;
    let mut last = false;
    update(device.addr, |s| {
        if s.sysfs == 0 {
            // LINUX-GAP: NARF binds no `pcieport` driver, so a bridge's
            // only reference is the one its enabled children hold through
            // `pci_enable_bridge`. Dropping it would clear the bridge's
            // Bus Master and cut its children's DMA; Linux refuses that
            // write with -EBUSY because pcieport is bound, and so does
            // NARF.
            busy = true;
            return;
        }
        s.sysfs -= 1;
        last = !s.driver && !s.bridge && s.sysfs == 0;
    });
    if busy {
        return Err(PciOpError::Busy);
    }
    if last {
        if let Some(command) = pci_cfg::read16(device, 0x04) {
            if command != u16::MAX && command & cmd::BUS_MASTER != 0 {
                pci_cfg::write16(device, 0x04, command & !cmd::BUS_MASTER);
            }
        }
    }
    Ok(())
}

/// `enable_store`: a nonzero value enables, zero disables an enabled
/// function (`-EIO` when it is not enabled); `-EBUSY` while a driver is
/// bound.
pub fn enable_store(device: &BusDevice, value: u64) -> Result<(), PciOpError> {
    let _lock = crate::pci_driver_core::device_lock(device.addr)?;
    if crate::pci_driver_core::bound_driver(device.addr).is_some() {
        return Err(PciOpError::Busy);
    }
    if value != 0 {
        enable_device(device)
    } else if enable_count(device.addr) > 0 {
        disable_device(device)
    } else {
        Err(PciOpError::Io)
    }
}
