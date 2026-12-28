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

static WINDOWS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<HostWindow>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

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

struct RescanRemoveGuard;

impl Drop for RescanRemoveGuard {
    fn drop(&mut self) {
        RESCAN_REMOVE.store(false, Ordering::Release);
    }
}

fn lock_rescan_remove() -> Result<RescanRemoveGuard, PciOpError> {
    let take = || {
        RESCAN_REMOVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    };
    if take() {
        return Ok(RescanRemoveGuard);
    }
    let mut taken = false;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            taken = take();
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

/// IOMMU teardown for one function (Linux `iommu_deinit_device` on
/// removal): block its requester ID, then release its default
/// domain so no mapping survives into a later rescan of the same
/// BDF — a re-added function must start from a fresh domain, not
/// inherit the removed generation's IOVAs. `NotMapped` (identity
/// mode, or the function never attached) is already torn down.
/// Any other failure means the device may still translate, so the
/// caller must keep the function registered (and unprobed on
/// rescan) rather than pretend removal completed.
fn teardown_iommu(d: &BusDevice) -> Result<(), PciOpError> {
    let Some(addr) = pci_cfg::pcie_addr(d) else {
        return Ok(());
    };
    if addr.segment != 0 {
        // No 16-bit requester ID: DMA was refused for this segment
        // in per-domain mode, so there is no domain to release.
        return Ok(());
    }
    let bdf = narf_io::iommu::Bdf::new(addr.bus, addr.device, addr.function);
    narf_io::iommu::block_device_dma(bdf).map_err(|_| PciOpError::Io)?;
    match narf_io::iommu::release_default_domain(bdf) {
        Ok(()) | Err(narf_io::IoError::NotMapped) => Ok(()),
        Err(_) => Err(PciOpError::Io),
    }
}

/// Take one function out: driver released, IOMMU domain torn down,
/// per-function state dropped, registry record removed, sysfs
/// told. On IOMMU teardown failure the function stays registered
/// (driver already detached) so removal can be retried and a
/// rescan cannot re-probe it over live mappings.
fn remove_one(authority: &Cap<BusRegistryCap, Grant>, d: &BusDevice) -> Result<(), PciOpError> {
    let _ = crate::driver_match::detach(authority, d.addr);
    teardown_iommu(d)?;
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
    Ok(())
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
        remove_one(authority, d)?;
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
    // Park inherited mastering on the new functions before
    // any probe below (#4158): a rescan after kexec/hotplug
    // can surface a function the previous owner left DMAing.
    crate::registry::append_devices_parked(added.clone());
    // pci_read_bases' ROM sizing, before any driver can bind the functions.
    crate::pci_rom::size_at_enumeration(&added);
    // A BDF the registry did not hold can still carry a default
    // domain from a previous generation (removed by a path that
    // skipped teardown, or hot-reinserted): tear it down before
    // any probe, or the new driver inherits the old mappings. A
    // function whose teardown fails stays registered and parked,
    // unprobed, rather than DMAing through stale translations.
    let mut blocked: Vec<crate::addr::BusAddr> = Vec::new();
    for d in &added {
        if teardown_iommu(d).is_err() {
            blocked.push(d.addr);
        }
    }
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
        if blocked.contains(&d.addr) {
            continue;
        }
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
