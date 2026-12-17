// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Software hot-remove and rescan of PCI functions (`remove`, `rescan`,
//! `/sys/bus/pci/rescan`).
//!
//! Linux: `remove_store` → `pci_stop_and_remove_bus_device_locked`
//! (`drivers/pci/remove.c`: children of a bridge first, deepest last-added
//! first; each function's driver released, then the device deleted),
//! `dev_rescan_store` / `rescan_store` → `pci_rescan_bus`
//! (`drivers/pci/probe.c`: scan for new functions, assign resources,
//! `pci_bus_add_devices` → driver attach), serialised by
//! `pci_lock_rescan_remove`.
//!
//! NARF records each host ECAM window the boot enumeration walked
//! ([`record_host_window`]); a rescan walks them again and adds functions
//! the registry does not hold. Functions a removal took out answer the
//! walk again, so a rescan brings them back, as in Linux.
//!
//! Removal refuses (`-EBUSY`) when a function in the removed subtree is
//! bound to a driver without a remove path: its driver would keep
//! driving hardware the registry no longer lists, and a later rescan
//! would hand the same function to a second driver. Linux always removes.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::device::{BusDevice, BusKind};
use crate::pci_cfg;
use crate::pci_driver_core::PciOpError;
use crate::pci_events::{emit, PciEvent};
use crate::registry::BusRegistryCap;

/// One host ECAM window: base (bus-0 origin), segment, bus range.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct HostWindow {
    base: u64,
    segment: u16,
    first_bus: u8,
    last_bus: u8,
}

static WINDOWS: IrqSafeSpinLock<Vec<HostWindow>> = IrqSafeSpinLock::new(Vec::new());

/// Record a host bridge's ECAM window as boot enumeration walked it.
pub(crate) fn record_host_window(base: PhysAddr, segment: u16, first_bus: u8, last_bus: u8) {
    let w = HostWindow {
        base: base.raw(),
        segment,
        first_bus,
        last_bus,
    };
    let mut g = WINDOWS.lock();
    if !g.contains(&w) {
        g.push(w);
    }
}

/// `pci_rescan_remove_lock`.
static RESCAN_REMOVE: AtomicBool = AtomicBool::new(false);

/// A held `pci_rescan_remove_lock`; dropping it unlocks.
#[derive(Debug)]
pub(crate) struct RescanRemoveGuard;

impl Drop for RescanRemoveGuard {
    fn drop(&mut self) {
        RESCAN_REMOVE.store(false, Ordering::Release);
    }
}

fn take_rescan_remove() -> bool {
    RESCAN_REMOVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// `pci_lock_rescan_remove()` without waiting: the guard if the lock was
/// free.
pub(crate) fn try_lock_rescan_remove() -> Option<RescanRemoveGuard> {
    if take_rescan_remove() {
        Some(RescanRemoveGuard)
    } else {
        None
    }
}

/// `pci_lock_rescan_remove()` as the PCIe hot-plug slot thread takes it
/// around a slot's driver bind or unbind (`pciehp_configure_device`,
/// `pciehp_unconfigure_device`): wait until the lock is free, however
/// long the holder takes, as `mutex_lock` does. On a kernel thread the
/// wait yields the CPU, so a holder descheduled on it runs and unlocks.
pub(crate) fn lock_rescan_remove_blocking() -> RescanRemoveGuard {
    loop {
        if let Some(guard) = try_lock_rescan_remove() {
            return guard;
        }
        if !narf_scheduler::cooperative_yield() {
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    }
}

fn lock_rescan_remove() -> Result<RescanRemoveGuard, PciOpError> {
    if take_rescan_remove() {
        return Ok(RescanRemoveGuard);
    }
    let mut taken = false;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            taken = take_rescan_remove();
            taken
        },
        narf_time::Deadline::after_ms(30_000),
    );
    if taken {
        Ok(RescanRemoveGuard)
    } else {
        Err(PciOpError::Busy)
    }
}

/// The subtree `pci_stop_and_remove_bus_device` takes down for `device`:
/// every function below it (when it is a bridge), deepest bus first and,
/// within a bus, last-added first; `device` itself last.
fn removal_order(device: &BusDevice) -> Vec<BusDevice> {
    let mut below = pci_cfg::subordinates(device);
    let registry = crate::registry::devices();
    let rank = |d: &BusDevice| registry.iter().position(|r| r.addr == d.addr).unwrap_or(0);
    below.sort_by_key(|d| {
        let bus = pci_cfg::pcie_addr(d).map_or(0, |a| a.bus);
        (core::cmp::Reverse(bus), core::cmp::Reverse(rank(d)))
    });
    below.push(*device);
    below
}

/// Take one function out: driver released, per-function state dropped,
/// registry record removed, sysfs told.
fn remove_one(authority: &Cap<BusRegistryCap, Grant>, d: &BusDevice) {
    let _ = crate::driver_match::detach(authority, d.addr);
    crate::pci_enable::forget(d.addr);
    crate::pci_reset::forget(d.addr);
    crate::pci_driver_core::forget(d.addr);
    crate::pcie_aer_stats::forget(d.addr);
    crate::pci_rom::forget(d.addr);
    crate::pci_resources::forget(d.addr);
    crate::pci_firmware::forget(d.addr);
    crate::iommu_group::remove_device(d.addr);
    crate::registry::remove_device(d.addr);
    crate::vgaarb::device_removed(d);
    emit(PciEvent::Removed(*d));
}

/// `remove_store` with a nonzero value: stop and remove the function and,
/// for a bridge, everything below it.
pub fn remove(
    authority: &Cap<BusRegistryCap, Grant>,
    device: &BusDevice,
) -> Result<(), PciOpError> {
    authority.check_live().map_err(|_| PciOpError::Permission)?;
    let _guard = lock_rescan_remove()?;
    if !crate::registry::devices()
        .iter()
        .any(|d| d.addr == device.addr)
    {
        return Err(PciOpError::NoDevice);
    }
    let order = removal_order(device);
    if order.iter().any(|d| {
        crate::pci_driver_core::bound_driver(d.addr).is_some()
            && !crate::pci_driver_core::can_unbind(d.addr)
    }) {
        return Err(PciOpError::Busy);
    }
    for d in &order {
        let _lock = crate::pci_driver_core::device_lock(d.addr)?;
        remove_one(authority, d);
    }
    Ok(())
}

/// Which part of the hierarchy a rescan covers.
#[derive(Copy, Clone, Debug)]
enum Scope {
    /// `/sys/bus/pci/rescan`: every root bus.
    All,
    /// `<BDF>/rescan`: the function's bus and the buses below it.
    Buses { segment: u16, first: u8, last: u8 },
}

fn rescan_scope(scope: Scope, authority: &Cap<BusRegistryCap, Grant>) -> usize {
    let windows = WINDOWS.lock().clone();
    let known = crate::registry::devices();
    let mut added: Vec<BusDevice> = Vec::new();
    for w in windows {
        let (first, last) = match scope {
            Scope::All => (w.first_bus, w.last_bus),
            Scope::Buses {
                segment,
                first,
                last,
            } => {
                if segment != w.segment {
                    continue;
                }
                (first.max(w.first_bus), last.min(w.last_bus))
            }
        };
        if first > last {
            continue;
        }
        // SAFETY: the window was walked by boot enumeration
        // (`record_host_window`), so it decodes config space for these
        // buses; the walk maps it (idempotently) and only reads.
        let found = unsafe {
            crate::pcie::enumerate_bus_range(PhysAddr::new(w.base), w.segment, first, last)
        };
        for d in found {
            if !known.iter().any(|k| k.addr == d.addr) && !added.iter().any(|a| a.addr == d.addr) {
                added.push(d);
            }
        }
    }
    if added.is_empty() {
        return 0;
    }
    for d in &added {
        // pci_assign_unassigned_bus_resources for the new functions; no
        // driver owns them yet.
        // SAFETY: a function the registry does not hold has no owner.
        let _ = unsafe { crate::bar::assign_unprogrammed_bars(d) };
    }
    crate::registry::append_devices(added.clone());
    // pci_read_bases' ROM sizing, before any driver can bind the functions.
    crate::pci_rom::size_at_enumeration(&added);
    for d in &added {
        if let Ok((_, cap)) = crate::registry::claim_device_cap(authority, d.addr) {
            let _ = crate::pci::pme::pm_init(&cap, d);
        }
        crate::iommu_group::add_device(d);
        crate::vgaarb::device_added(d);
        emit(PciEvent::Added(*d));
    }
    // pci_bus_add_devices → device_initial_probe.
    for d in &added {
        let _ = crate::pci_driver_core::device_initial_probe(authority, d);
    }
    added.len()
}

/// `rescan_store`: rescan every host bridge. Returns the number of
/// functions added.
pub fn rescan_all(authority: &Cap<BusRegistryCap, Grant>) -> Result<usize, PciOpError> {
    authority.check_live().map_err(|_| PciOpError::Permission)?;
    let _guard = lock_rescan_remove()?;
    Ok(rescan_scope(Scope::All, authority))
}

/// `dev_rescan_store`: rescan the bus `device` sits on (`pdev->bus`) and
/// the buses below it — for a function behind a bridge, the bridge's
/// secondary..=subordinate range; on a root bus, the whole host window.
pub fn rescan_device_bus(
    authority: &Cap<BusRegistryCap, Grant>,
    device: &BusDevice,
) -> Result<usize, PciOpError> {
    authority.check_live().map_err(|_| PciOpError::Permission)?;
    let addr = pci_cfg::pcie_addr(device).ok_or(PciOpError::NoDevice)?;
    let _guard = lock_rescan_remove()?;
    let scope =
        match crate::pci::upstream_bridge(device).and_then(|b| crate::pci::bridge_bus_range(&b)) {
            Some((secondary, subordinate)) => Scope::Buses {
                segment: addr.segment,
                first: secondary,
                last: subordinate,
            },
            None => Scope::Buses {
                segment: addr.segment,
                first: 0,
                last: 255,
            },
        };
    Ok(rescan_scope(scope, authority))
}

/// Whether `device` sits on a host bridge recorded by boot enumeration
/// (VMD children live in private domains a host rescan does not walk).
pub fn on_host_window(device: &BusDevice) -> bool {
    let BusKind::Pcie { addr, .. } = device.kind else {
        return false;
    };
    WINDOWS
        .lock()
        .iter()
        .any(|w| w.segment == addr.segment && addr.bus >= w.first_bus && addr.bus <= w.last_bus)
}
