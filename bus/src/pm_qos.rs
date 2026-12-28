// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device PM QoS flags: Linux `drivers/base/power/qos.c` (`DEV_PM_QOS_FLAGS`
//! requests, `__dev_pm_qos_flags` / `dev_pm_qos_flags`) for the one flag the
//! kernel defines, `PM_QOS_FLAG_NO_POWER_OFF` (`include/linux/pm_qos.h`).
//!
//! A [`DevPmQosFlagsRequest`] is one `struct dev_pm_qos_request` of type
//! `DEV_PM_QOS_FLAGS` on a bus device; the device's effective flags are the
//! union of its live requests (`pm_qos_update_flags`), and dropping the
//! request removes it (`dev_pm_qos_remove_request`). Readers ask
//! [`dev_pm_qos_flags`]: ACPI device PM keeps a device out of D3cold
//! (`acpi_pm_device_sleep_state`: `d_max_in` at most D2) and the PCI ACPI
//! platform refuses D3cold (`acpi_pci_set_power_state`: `-EBUSY`) when every
//! requested bit of the mask is set.

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;

/// `PM_QOS_FLAG_NO_POWER_OFF`: the device's power must not be removed.
pub const PM_QOS_FLAG_NO_POWER_OFF: u32 = 1 << 0;

/// `enum pm_qos_flags_status`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PmQosFlagsStatus {
    /// No flags request was ever added (`PM_QOS_FLAGS_UNDEFINED`).
    Undefined,
    /// None of the mask's bits is set (`PM_QOS_FLAGS_NONE`).
    None,
    /// Some of them (`PM_QOS_FLAGS_SOME`).
    Some,
    /// All of them (`PM_QOS_FLAGS_ALL`).
    All,
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Live requests: `(device, request id, flags)`.
static REQUESTS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(BusAddr, u64, u32)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// One `DEV_PM_QOS_FLAGS` request on a device, removed when dropped.
#[derive(Debug)]
pub struct DevPmQosFlagsRequest {
    device: BusAddr,
    id: u64,
}

/// `dev_pm_qos_add_request(dev, req, DEV_PM_QOS_FLAGS, flags)`.
pub fn dev_pm_qos_add_request(device: &BusDevice, flags: u32) -> DevPmQosFlagsRequest {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    REQUESTS.lock().push((device.addr, id, flags));
    DevPmQosFlagsRequest {
        device: device.addr,
        id,
    }
}

impl DevPmQosFlagsRequest {
    /// `dev_pm_qos_update_request(req, flags)`.
    pub fn update(&self, flags: u32) {
        if let Some(r) = REQUESTS.lock().iter_mut().find(|(_, id, _)| *id == self.id) {
            r.2 = flags;
        }
    }
}

impl Drop for DevPmQosFlagsRequest {
    /// `dev_pm_qos_remove_request(req)`.
    fn drop(&mut self) {
        REQUESTS
            .lock()
            .retain(|(dev, id, _)| !(*dev == self.device && *id == self.id));
    }
}

/// `dev_pm_qos_flags(dev, mask)` (`__dev_pm_qos_flags`): undefined without
/// a request, else how many of `mask`'s bits the union of the requests
/// sets.
pub fn dev_pm_qos_flags(device: &BusDevice, mask: u32) -> PmQosFlagsStatus {
    let requests = REQUESTS.lock();
    let mut any = false;
    let mut effective = 0u32;
    for (_, _, flags) in requests.iter().filter(|(dev, _, _)| *dev == device.addr) {
        any = true;
        effective |= *flags;
    }
    if !any {
        return PmQosFlagsStatus::Undefined;
    }
    let val = effective & mask;
    if val == 0 {
        PmQosFlagsStatus::None
    } else if val == mask {
        PmQosFlagsStatus::All
    } else {
        PmQosFlagsStatus::Some
    }
}

/// Whether `PM_QOS_FLAG_NO_POWER_OFF` is requested for the device
/// (`dev_pm_qos_flags(dev, PM_QOS_FLAG_NO_POWER_OFF) == PM_QOS_FLAGS_ALL`).
pub fn no_power_off(device: &BusDevice) -> bool {
    dev_pm_qos_flags(device, PM_QOS_FLAG_NO_POWER_OFF) == PmQosFlagsStatus::All
}
