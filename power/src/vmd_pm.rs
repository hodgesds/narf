// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! An Intel VMD bridge in a system sleep: `vmd_suspend` and `vmd_resume`
//! (`drivers/pci/controller/vmd.c`), for the built-in driver and the module.
//!
//! The devices behind the bridge suspend before it and resume after it
//! (`narf_bus::device_link::pci_parent_in`). The bus keeps its configuration
//! and its MSI-X table ([`crate::pci_bus_pm`]).

use alloc::format;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::vmd_domain::domain_for_bridge;
use narf_bus::vmd_irq;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};

use crate::device_pm::{device_pm_add_device, register_device_pm_ops, DevicePmError, DevicePmOps};

struct Bridge {
    cap: Cap<BusDeviceCap, Write>,
    device: BusDevice,
    /// The domain of its children.
    segment: u16,
}

impl Bridge {
    /// The child bus is still there: nobody removed the driver.
    fn is_published(&self) -> bool {
        domain_for_bridge(self.device.addr).is_some_and(|d| d.segment == self.segment)
    }
}

impl DevicePmOps for Bridge {
    fn suspend(&self) -> Result<(), DevicePmError> {
        vmd_irq::suspend_bridge_domain(self.segment);
        Ok(())
    }

    fn resume(&self) -> Result<(), DevicePmError> {
        if !self.is_published() {
            return Ok(());
        }
        // The handlers come back even when this fails, as in Linux.
        let remapping = vmd_irq::enable_msi_remapping(&self.cap, &self.device);
        vmd_irq::resume_bridge_domain(self.segment);
        remapping.map_err(|_| DevicePmError::DriverError)
    }
}

/// Give the bridge `device`, whose children are in `segment`, its callbacks.
pub fn register(cap: Cap<BusDeviceCap, Write>, device: BusDevice, segment: u16) {
    let name = format!("vmd-{:?}", device.addr);
    let bridge = Bridge {
        cap,
        device,
        segment,
    };
    register_device_pm_ops(&name, TcbArc::new(bridge));
    device_pm_add_device(&name, device.addr);
}
