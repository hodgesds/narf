// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux bridge reset: drivers/pci/pci-sysfs.c (reset_subordinate_store),
// drivers/pci/pci.c (pci_try_reset_bridge, pci_reset_bridge,
// pci_try_reset_bus, pci_bus_resettable, pci_bus_trylock,
// pci_bus_save_and_disable_locked, pci_bus_restore_locked,
// pci_bridge_secondary_bus_reset, pci_bridge_wait_for_secondary_bus).
// Linux kernel credits: see LICENSES.md.

//! `reset_subordinate`: a secondary bus reset of a bridge, with every
//! function below it saved, disabled and restored around the reset.
//!
//! Like [`crate::pci_reset::reset_function`], a bound driver takes part
//! through its `reset_prepare` / `reset_done` hooks; a bound driver
//! without them keeps its device and the reset answers `-EBUSY` before
//! anything is touched.
//!
//! LINUX-GAP: NARF has no hotplug-slot reset (`pci_reset_bridge` tries
//! the bus's hotplug slots first), so the bus reset is always used. The
//! wait after the reset is the 100 ms plus readiness poll of
//! `pci_bridge_wait_for_secondary_bus` for a downstream port at up to
//! 5 GT/s, for every bridge (no link-active wait, no conventional-PCI
//! 1 s).

use alloc::vec::Vec;

use narf_capabilities::{Cap, Grant};

use crate::device::BusDevice;
use crate::pci_cfg;
use crate::pci_driver_core::{device_trylock, PciOpError};
use crate::pci_reset::{dev_wait, sleep_ms, RESET_READY_POLL_MS};
use crate::registry::BusRegistryCap;

/// `reset_subordinate_store` after its `CAP_SYS_ADMIN` check and
/// `kstrtoul`: a nonzero value resets the bridge's subordinate bus.
pub fn reset_subordinate_store(
    authority: &Cap<BusRegistryCap, Grant>,
    bridge: &BusDevice,
    value: u64,
) -> Result<(), PciOpError> {
    if value == 0 {
        return Ok(());
    }
    reset_bridge(authority, bridge)
}

/// The bridge's secondary and subordinate bus numbers (`bridge->
/// subordinate`), for a PCI-to-PCI or CardBus bridge with a bus below.
fn subordinate(bridge: &BusDevice) -> Option<(u8, u8)> {
    if !pci_cfg::is_bridge(bridge) {
        return None;
    }
    let secondary = pci_cfg::read8(bridge, 0x19)?;
    let subordinate = pci_cfg::read8(bridge, 0x1a)?;
    (secondary != 0 && secondary <= subordinate).then_some((secondary, subordinate))
}

/// The registered functions on buses `secondary..=subordinate` of the
/// bridge's segment, in bus / devfn order: a bridge below comes before
/// the functions behind it.
fn functions_below(bridge: &BusDevice, secondary: u8, subordinate: u8) -> Vec<BusDevice> {
    let Some(at) = pci_cfg::pcie_addr(bridge) else {
        return Vec::new();
    };
    let mut below: Vec<BusDevice> = crate::registry::devices()
        .into_iter()
        .filter(|d| {
            pci_cfg::pcie_addr(d).is_some_and(|a| {
                a.segment == at.segment && (secondary..=subordinate).contains(&a.bus)
            })
        })
        .collect();
    below.sort_by_key(|d| pci_cfg::pcie_addr(d).map(|a| (a.bus, a.device, a.function)));
    below
}

/// `pci_bridge_wait_for_secondary_bus`: nothing to wait for without a
/// function on the secondary bus; else 100 ms, then the first one's
/// readiness.
fn wait_for_secondary_bus(bridge: &BusDevice, below: &[BusDevice]) -> Result<(), PciOpError> {
    let Some((secondary, _)) = subordinate(bridge) else {
        return Ok(());
    };
    let Some(child) = below
        .iter()
        .find(|d| pci_cfg::pcie_addr(d).is_some_and(|a| a.bus == secondary))
    else {
        return Ok(());
    };
    sleep_ms(100);
    dev_wait(child, RESET_READY_POLL_MS - 100)
}

/// `pci_try_reset_bridge`: `-ENOTTY` without a subordinate bus or when a
/// function there (or the bridge) must not see a bus reset, `-EAGAIN`
/// when one of them is locked by another operation, `-EBUSY` for a bound
/// driver without reset hooks, else the reset's own result.
pub fn reset_bridge(
    authority: &Cap<BusRegistryCap, Grant>,
    bridge: &BusDevice,
) -> Result<(), PciOpError> {
    authority.check_live().map_err(|_| PciOpError::Permission)?;
    let (secondary, last) = subordinate(bridge).ok_or(PciOpError::NotSupported)?;
    let below = functions_below(bridge, secondary, last);
    // pci_bus_reset(PCI_RESET_PROBE) → pci_bus_resettable.
    if crate::pci_reset_quirks::no_bus_reset(bridge)
        || below.iter().any(crate::pci_reset_quirks::no_bus_reset)
    {
        return Err(PciOpError::NotSupported);
    }
    // pci_bus_trylock: the bridge and everything below, without waiting.
    let mut locks = Vec::with_capacity(below.len() + 1);
    for addr in core::iter::once(bridge.addr).chain(below.iter().map(|d| d.addr)) {
        locks.push(device_trylock(addr).ok_or(PciOpError::Again)?);
    }
    let mut parts = Vec::with_capacity(below.len());
    for d in &below {
        let hooks = crate::pci_reset::driver_hooks(d)?;
        let (_, cap) = crate::registry::claim_device_cap(authority, d.addr)
            .map_err(|_| PciOpError::NoDevice)?;
        parts.push((*d, hooks, cap));
    }
    // pci_bus_save_and_disable_locked. Every driver is asked first, so a
    // refusal leaves every function as it was (the ones already asked
    // are handed back through reset_done).
    for (i, (d, hooks, cap)) in parts.iter().enumerate() {
        if let Some((prepare, _)) = hooks {
            if let Err(e) = prepare(*d, cap) {
                for (d, hooks, cap) in &parts[..i] {
                    if let Some((_, done)) = hooks {
                        done(*d, cap);
                    }
                }
                return Err(e);
            }
        }
    }
    let saved: Vec<_> = parts
        .iter()
        .map(|(d, _, cap)| crate::pci_reset::save_and_disable(d, cap))
        .collect();

    // pci_bridge_secondary_bus_reset.
    let mut rc = crate::pci_reset::secondary_bus_reset(bridge);
    if rc.is_ok() {
        rc = wait_for_secondary_bus(bridge, &below);
    }

    // pci_bus_restore_locked: in bus order, each bridge below waited for
    // before the functions behind it are restored.
    for ((d, hooks, cap), state) in parts.iter().zip(&saved) {
        crate::pci_reset::restore(d, cap, state);
        if let Some((_, done)) = hooks {
            done(*d, cap);
        }
        if subordinate(d).is_some() {
            let _ = wait_for_secondary_bus(d, &below);
        }
    }
    drop(locks);
    rc
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A function without a readable bridge header has no subordinate bus
    /// to reset (`-ENOTTY`), and writing 0 resets nothing.
    fn smoke_pci_bus_reset_needs_a_bridge() -> TestResult {
        let addr = crate::addr::PcieAddr::new(0x7f48, 0, 1, 0);
        let fixture = BusDevice {
            addr: crate::addr::BusAddr::Pcie(addr),
            id: crate::device::DeviceId {
                vendor: 0x1b36,
                device: 0x000c,
                class: 0x060400,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
            kind: crate::BusKind::Pcie {
                addr,
                // Unmapped: every config read is absent.
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
        };
        let auth = crate::registry::bootstrap_registry_authority();
        if reset_subordinate_store(&auth, &fixture, 0) != Ok(()) {
            return TestResult::Fail("writing 0 must reset nothing");
        }
        if reset_subordinate_store(&auth, &fixture, 1) != Err(PciOpError::NotSupported) {
            return TestResult::Fail("a function without a subordinate bus must be ENOTTY");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_bus_reset_needs_a_bridge);

    /// A lock another operation holds on the bridge answers `-EAGAIN`
    /// (`pci_bus_trylock`), without touching the bus.
    fn smoke_pci_bus_reset_trylock() -> TestResult {
        let Some(bridge) = crate::registry::devices().into_iter().find(|d| {
            subordinate(d).is_some_and(|(s, l)| {
                !functions_below(d, s, l)
                    .iter()
                    .any(crate::pci_reset_quirks::no_bus_reset)
            }) && !crate::pci_reset_quirks::no_bus_reset(d)
        }) else {
            return TestResult::Skip("no bridge with a subordinate bus");
        };
        let Some(held) = device_trylock(bridge.addr) else {
            return TestResult::Skip("bridge locked by another operation");
        };
        let auth = crate::registry::bootstrap_registry_authority();
        let rc = reset_bridge(&auth, &bridge);
        drop(held);
        if rc != Err(PciOpError::Again) {
            return TestResult::Fail("a held bridge lock must be EAGAIN");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/pci_sysfs", smoke_pci_bus_reset_trylock);
}
