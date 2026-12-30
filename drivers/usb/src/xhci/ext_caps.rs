// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! xHCI extended capabilities: the list walk and the platform devices some
//! vendor capabilities carry.
//!
//! Linux ref: `drivers/usb/host/xhci-ext-caps.h::xhci_find_next_ext_cap`,
//! `drivers/usb/host/xhci-ext-caps.c::xhci_ext_cap_init` and the
//! `XHCI_INTEL_USB_ROLE_SW` quirk in `drivers/usb/host/xhci-pci.c`.
//!
//! `Xhci::bring_up` keeps its own walk for the capabilities bring-up needs
//! (legacy hand-off, supported protocols); this one runs after the
//! controller is up and serves capabilities that become devices.

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::MmioRegion;

/// `XHCI_HCC_PARAMS_OFFSET`: HCCPARAMS1 within the capability registers.
pub const XHCI_HCC_PARAMS_OFFSET: u64 = 0x10;
/// `XHCI_EXT_CAPS_LEGACY`.
pub const XHCI_EXT_CAPS_LEGACY: u8 = 1;
/// `XHCI_EXT_CAPS_PROTOCOL`.
pub const XHCI_EXT_CAPS_PROTOCOL: u8 = 2;
/// `XHCI_EXT_CAPS_VENDOR_INTEL`: Intel's vendor-defined capability, whose
/// dual-role registers the Intel xHCI USB role switch drives.
pub const XHCI_EXT_CAPS_VENDOR_INTEL: u8 = 192;

/// `PCI_VENDOR_ID_INTEL`.
pub const PCI_VENDOR_ID_INTEL: u16 = 0x8086;
/// `PCI_DEVICE_ID_INTEL_CHERRYVIEW_XHCI`.
pub const PCI_DEVICE_ID_INTEL_CHERRYVIEW_XHCI: u16 = 0x22b5;
/// `PCI_DEVICE_ID_INTEL_SUNRISEPOINT_LP_XHCI`.
pub const PCI_DEVICE_ID_INTEL_SUNRISEPOINT_LP_XHCI: u16 = 0x9d2f;
/// `PCI_DEVICE_ID_INTEL_APOLLO_LAKE_XHCI`.
pub const PCI_DEVICE_ID_INTEL_APOLLO_LAKE_XHCI: u16 = 0x5aa8;

/// `XHCI_EXT_CAPS_ID`.
pub fn ext_caps_id(header: u32) -> u8 {
    (header & 0xff) as u8
}

/// `XHCI_EXT_CAPS_NEXT`: DWORDs to the next capability, 0 at the end.
pub fn ext_caps_next(header: u32) -> u32 {
    (header >> 8) & 0xff
}

/// `XHCI_HCC_EXT_CAPS`: xECP, DWORDs from the MMIO base.
pub fn hcc_ext_caps(hccparams1: u32) -> u32 {
    (hccparams1 >> 16) & 0xffff
}

/// Read access to the controller's capability space. `None` for an
/// offset outside the mapped window.
pub trait CapSpace {
    fn read32(&self, offset: u64) -> Option<u32>;
}

impl CapSpace for MmioRegion {
    fn read32(&self, offset: u64) -> Option<u32> {
        if offset % 4 != 0 || offset.checked_add(4)? > self.len {
            return None;
        }
        // SAFETY: in range and aligned (checked above); the controller's
        // BAR is mapped for the lifetime of the driver, and reads of the
        // capability registers have no side effects.
        Some(unsafe { MmioRegion::read32(self, offset) })
    }
}

/// `xhci_find_next_ext_cap(base, start, id)`: the offset of the next
/// capability after `start` (`0` = from the beginning) whose id is `id`
/// (`None` = any), or `None`. An all-ones read — a controller that fell off
/// the bus — ends the walk, as does a read outside the window.
pub fn find_next_ext_cap(base: &dyn CapSpace, start: u64, id: Option<u8>) -> Option<u64> {
    let mut offset = start;
    if start == 0 || start == XHCI_HCC_PARAMS_OFFSET {
        let val = base.read32(XHCI_HCC_PARAMS_OFFSET)?;
        if val == u32::MAX {
            return None;
        }
        offset = u64::from(hcc_ext_caps(val)) << 2;
        if offset == 0 {
            return None;
        }
    }
    loop {
        let val = base.read32(offset)?;
        if val == u32::MAX {
            return None;
        }
        if offset != start && id.is_none_or(|id| ext_caps_id(val) == id) {
            return Some(offset);
        }
        let next = ext_caps_next(val);
        if next == 0 {
            return None;
        }
        offset += u64::from(next) << 2;
    }
}

/// The `XHCI_INTEL_USB_ROLE_SW` quirk: the Intel controllers whose vendor
/// capability is a dual-role switch (Cherry Trail, Sunrise Point-LP,
/// Apollo Lake).
pub fn has_intel_usb_role_sw_quirk(vendor: u16, device: u16) -> bool {
    vendor == PCI_VENDOR_ID_INTEL
        && matches!(
            device,
            PCI_DEVICE_ID_INTEL_CHERRYVIEW_XHCI
                | PCI_DEVICE_ID_INTEL_SUNRISEPOINT_LP_XHCI
                | PCI_DEVICE_ID_INTEL_APOLLO_LAKE_XHCI
        )
}

/// `xhci_ext_cap_init`: for a controller with the Intel role-switch quirk,
/// create the `intel_xhci_usb_sw` device for its vendor capability.
///
/// Linux fails the controller probe when that device cannot be created;
/// NARF keeps the host controller and reports the failure, since the
/// switch is optional to host operation.
pub fn ext_cap_init(device: &narf_bus::BusDevice, xhci: &Arc<super::Xhci>) {
    if !has_intel_usb_role_sw_quirk(device.id.vendor, device.id.device) {
        return;
    }
    let narf_bus::BusAddr::Pcie(addr) = device.addr else {
        return;
    };
    let mmio = xhci.mmio;
    let mut offset = 0;
    while let Some(cap) = find_next_ext_cap(&mmio, offset, None) {
        offset = cap;
        if CapSpace::read32(&mmio, cap).map(ext_caps_id) != Some(XHCI_EXT_CAPS_VENDOR_INTEL) {
            continue;
        }
        let result = crate::roles::intel_xhci::xhci_create_intel_xhci_sw_pdev(
            crate::roles::intel_xhci::PciParent {
                addr,
                device_id: device.id.device,
            },
            Arc::new(crate::roles::intel_xhci::XhciWindow::new(mmio, cap)),
            mmio.phys.raw() + cap,
            narf_lib::tcb_arena::TcbArc::new(narf_power::runtime_pm::SchedulerEnv),
        );
        if let Err(e) = result {
            let _ = writeln!(
                narf_console::Writer,
                "  xhci{}: couldn't add intel_xhci_usb_sw device: errno {}",
                xhci.id(),
                e
            );
        }
    }
}
