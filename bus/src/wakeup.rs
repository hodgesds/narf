//! Device wakeup flags: Linux `drivers/base/power/wakeup.c`
//! (`device_set_wakeup_capable`, `device_wakeup_enable`,
//! `device_wakeup_disable`, `device_set_wakeup_enable`) and
//! `include/linux/pm_wakeup.h` (`device_can_wakeup`, `device_may_wakeup`,
//! `device_init_wakeup`).
//!
//! Per bus device (keyed by [`BusAddr`]) this keeps Linux's
//! `dev->power.can_wakeup` and whether a wakeup source is attached
//! (`dev->power.wakeup`). NARF keeps no wakeup-source statistics
//! (`/sys/class/wakeup`, `pm_wakeup_event`), so the source is a flag.
//! The PCI core sets `can_wakeup` from the PM capability
//! ([`crate::pci::pme::pm_init`]); a driver's ethtool WoL op enables it
//! (`aq_ethtool_set_wol` → `device_set_wakeup_enable`); the PCI PM layer
//! reads [`device_may_wakeup`] when it chooses the sleep state and arms
//! PME (`pci_prepare_to_sleep`, `pci_enable_wake`).
//!
//! Changing a flag needs the device's current `Cap<BusDeviceCap, Write>`
//! (the same caller-ownership contract as config space, `bus/` §3.4);
//! reading one needs nothing.

extern crate alloc;

use alloc::vec::Vec;

use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::registry::BusDeviceCap;

/// Errors of the wakeup-enable calls, with Linux's errno.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WakeupError {
    /// `-EINVAL`: the device is not wakeup-capable.
    NotCapable,
    /// `-EEXIST`: a wakeup source is already attached
    /// (`device_wakeup_attach`).
    Exists,
    /// The device capability was revoked.
    AuthorityRevoked,
}

impl WakeupError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            WakeupError::NotCapable => 22,
            WakeupError::Exists => 17,
            WakeupError::AuthorityRevoked => 1,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Flags {
    can_wakeup: bool,
    wakeup: bool,
}

static TABLE: IrqSafeSpinLock<Vec<(BusAddr, Flags)>> = IrqSafeSpinLock::new(Vec::new());

fn flags(device: &BusDevice) -> Flags {
    TABLE
        .lock()
        .iter()
        .find(|(addr, _)| *addr == device.addr)
        .map(|(_, f)| *f)
        .unwrap_or_default()
}

/// Apply `f` to `device`'s flags; an entry with both flags clear is
/// dropped, so a device that never became capable leaves no entry.
fn update<R>(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    f: impl FnOnce(&mut Flags) -> R,
) -> Result<R, WakeupError> {
    cap.check_live()
        .map_err(|_| WakeupError::AuthorityRevoked)?;
    let mut table = TABLE.lock();
    let index = match table.iter().position(|(addr, _)| *addr == device.addr) {
        Some(i) => i,
        None => {
            table.push((device.addr, Flags::default()));
            table.len() - 1
        }
    };
    let result = f(&mut table[index].1);
    if table[index].1 == Flags::default() {
        table.swap_remove(index);
    }
    Ok(result)
}

/// `device_set_wakeup_capable(dev, capable)`. Clearing the capability
/// leaves an attached source in place (Linux only drops the sysfs
/// attributes), so [`device_may_wakeup`] turns false until it is set again.
pub fn device_set_wakeup_capable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    capable: bool,
) -> Result<(), WakeupError> {
    update(cap, device, |f| f.can_wakeup = capable)
}

/// `device_wakeup_enable(dev)`: `-EINVAL` unless the device is
/// wakeup-capable, `-EEXIST` when a source is already attached.
pub fn device_wakeup_enable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), WakeupError> {
    update(cap, device, |f| {
        if !f.can_wakeup {
            return Err(WakeupError::NotCapable);
        }
        if f.wakeup {
            return Err(WakeupError::Exists);
        }
        f.wakeup = true;
        Ok(())
    })?
}

/// `device_wakeup_disable(dev)`: detach the source; nothing on a device
/// that is not wakeup-capable.
pub fn device_wakeup_disable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
) -> Result<(), WakeupError> {
    update(cap, device, |f| {
        if f.can_wakeup {
            f.wakeup = false;
        }
    })
}

/// `device_set_wakeup_enable(dev, enable)`: [`device_wakeup_enable`] or
/// [`device_wakeup_disable`] (which always succeeds).
pub fn device_set_wakeup_enable(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    enable: bool,
) -> Result<(), WakeupError> {
    if enable {
        return device_wakeup_enable(cap, device);
    }
    device_wakeup_disable(cap, device)
}

/// `device_init_wakeup(dev, enable)`: capable + enabled, or disabled +
/// not capable.
pub fn device_init_wakeup(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    enable: bool,
) -> Result<(), WakeupError> {
    if enable {
        device_set_wakeup_capable(cap, device, true)?;
        return device_wakeup_enable(cap, device);
    }
    device_wakeup_disable(cap, device)?;
    device_set_wakeup_capable(cap, device, false)
}

/// `device_can_wakeup(dev)`: `dev->power.can_wakeup`.
pub fn device_can_wakeup(device: &BusDevice) -> bool {
    flags(device).can_wakeup
}

/// `device_may_wakeup(dev)`: wakeup-capable and a source attached.
pub fn device_may_wakeup(device: &BusDevice) -> bool {
    let f = flags(device);
    f.can_wakeup && f.wakeup
}
