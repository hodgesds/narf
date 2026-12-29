// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Devicetree platform-driver match registry.
//!
//! The DT analogue of [`crate::driver_match`]: Linux's
//! `platform_driver_register` with an `of_match_table`, and the
//! `of_platform_populate` → `platform_match` → `of_match_device` walk
//! that binds a driver to each enabled node.
//!
//! A driver registers a [`DtMatch`] (its `compatible` table and a probe
//! fn) at `Stage::Subsys`. [`probe_blob`] walks a flattened Devicetree
//! once: for every enabled node (`status` absent, `"okay"` or `"ok"`)
//! it tries the node's own `compatible` strings in order — most
//! specific first, as `of_match_device` scores them — against every
//! registered table, and calls the first match's probe with the blob
//! and the node's full path. A node binds at most once: the binding is
//! recorded by path, so repeated walks (one per DT driver's
//! `Stage::Device` initcall, or a later re-walk) never re-probe it.
//! [`probe_all`] walks the boot blob ([`crate::boot_dtb`]).
//!
//! No capability is minted: a DT node is not a `BusDevice` in the
//! registry, and the probe owns the node's resources by reading them
//! from the blob (`reg`, `interrupts`, phandles) the way a Linux
//! platform driver does.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::driver_match::ProbeError;

/// Probe for one matched node: the whole blob (phandle targets live
/// elsewhere in it) and the node's full path (`/soc@0/wifi@c000000`).
pub type DtProbeFn = fn(blob: &'static [u8], path: &str) -> Result<(), ProbeError>;

/// One DT driver: `struct platform_driver` + its `of_match_table`.
#[derive(Copy, Clone)]
pub struct DtMatch {
    /// Driver name; the registration key.
    pub name: &'static str,
    /// The `of_device_id.compatible` strings this driver claims.
    pub compatible: &'static [&'static str],
    pub probe: DtProbeFn,
}

impl core::fmt::Debug for DtMatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DtMatch")
            .field("name", &self.name)
            .field("compatible", &self.compatible)
            .finish_non_exhaustive()
    }
}

static REGISTRY: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<DtMatch>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// `(node path, driver name)` of every node a probe bound.
static BOUND: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(narf_lib::tcb_arena::TcbString, &'static str)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register (or replace, keyed by `name`) a DT driver.
pub fn register(m: DtMatch) {
    let mut g = REGISTRY.lock();
    if let Some(pos) = g.iter().position(|e| e.name == m.name) {
        g[pos] = m;
    } else {
        g.push(m);
    }
}

/// Drop the driver registered under `name` and its bindings
/// (`platform_driver_unregister`; the probe's resources are the
/// driver's to release).
pub fn unregister(name: &str) {
    REGISTRY.lock().retain(|e| e.name != name);
    BOUND.lock().retain(|(_, n)| *n != name);
}

/// Snapshot of the registered DT drivers.
pub fn registered() -> Vec<DtMatch> {
    narf_lib::sync::tcb_vec_snapshot_pre_reserved(&REGISTRY)
}

/// Snapshot of `(node path, driver name)` bindings.
pub fn bound() -> Vec<(String, &'static str)> {
    // The paths go into one buffer that was allocated before the lock was
    // taken, and into strings of their own after it.
    let mut paths = String::new();
    let mut ends: Vec<(usize, &'static str)> = Vec::new();
    loop {
        let (count, bytes) = {
            let bound = BOUND.lock();
            (
                bound.len(),
                bound.iter().map(|(path, _)| path.as_str().len()).sum(),
            )
        };
        ends.reserve(count);
        paths.reserve(bytes);
        let bound = BOUND.lock();
        let bytes: usize = bound.iter().map(|(path, _)| path.as_str().len()).sum();
        if bound.len() > ends.capacity() || bytes > paths.capacity() {
            // A probe bound another node meanwhile.
            continue;
        }
        for (path, name) in bound.iter() {
            paths.push_str(path.as_str());
            ends.push((paths.len(), *name));
        }
        break;
    }
    let mut start = 0;
    ends.into_iter()
        .map(|(end, name)| {
            let path = String::from(&paths[start..end]);
            start = end;
            (path, name)
        })
        .collect()
}

/// Every registered driver claiming a node whose `compatible`
/// property is `value`, most specific compatible first, then
/// registration order, deduplicated by name. A probe declining
/// with `NotForThisDriver` falls through to the next claimant —
/// the SDHCI arbitration case (#2984): the storage host and the
/// SDIO host both claim `brcm,bcm2835-sdhci`, and which owns it
/// depends on the card behind it / the board shape, which only
/// the probe can tell.
fn matching_drivers(drivers: &[DtMatch], value: &[u8]) -> Vec<DtMatch> {
    let mut hits: Vec<DtMatch> = Vec::new();
    narf_firmware_fdt::for_each_compatible_string(value, |c| {
        for d in drivers.iter().filter(|d| d.compatible.contains(&c)) {
            if !hits.iter().any(|h| h.name == d.name) {
                hits.push(*d);
            }
        }
    });
    hits
}

/// Walk `blob` and probe every enabled, not yet bound node a registered
/// driver claims. Returns how many nodes this walk bound. A probe error
/// leaves the node unbound (a later walk retries it, like Linux's
/// deferred probe).
pub fn probe_blob(blob: &'static [u8]) -> usize {
    probe_blob_filtered(blob, None)
}

/// [`probe_blob`] restricted to nodes claiming `compatible`: a
/// late-registering driver (a loadable module) binds its own nodes
/// without retrying every other unbound node ahead of its stage.
pub fn probe_blob_for(blob: &'static [u8], compatible: &str) -> usize {
    probe_blob_filtered(blob, Some(compatible))
}

fn probe_blob_filtered(blob: &'static [u8], only: Option<&str>) -> usize {
    let drivers = registered();
    if drivers.is_empty() {
        return 0;
    }
    // Collect first: probes run outside the FDT walk and the locks.
    let mut todo: Vec<(String, Vec<DtMatch>)> = Vec::new();
    narf_firmware_fdt::walk_with_cells(blob, |path, props, _| {
        if narf_firmware_fdt::node_status(props) != narf_firmware_fdt::Status::Okay {
            return;
        }
        let Some(compat_value) = props
            .into_iter()
            .find(|(n, _)| *n == "compatible")
            .map(|(_, v)| v)
        else {
            return;
        };
        if let Some(only) = only {
            if !narf_firmware_fdt::compatible_matches(compat_value, only) {
                return;
            }
        }
        let m = matching_drivers(&drivers, compat_value);
        if m.is_empty() {
            return;
        }
        let mut p = String::new();
        for i in 0..path.depth() as usize {
            p.push('/');
            p.push_str(path.segment(i).unwrap_or(""));
        }
        if p.is_empty() {
            p.push('/');
        }
        todo.push((p, m));
    });
    let mut n = 0;
    for (path, claimants) in todo {
        if BOUND
            .lock()
            .iter()
            .any(|(p, _)| p.as_str() == path.as_str())
        {
            continue;
        }
        for m in claimants {
            // A network device is told of when its driver has set it up.
            let setup = narf_net::iface::DriverSetup::begin();
            let probed = (m.probe)(blob, &path);
            drop(setup);
            match probed {
                Ok(()) => {
                    BOUND
                        .lock()
                        .push((narf_lib::tcb_arena::TcbString::copy_from_str(&path), m.name));
                    n += 1;
                    break;
                }
                // Declined: offer the node to the next claimant.
                Err(ProbeError::NotForThisDriver) => continue,
                // A real failure leaves the node unbound for a
                // later walk (deferred probe), as before.
                Err(_) => break,
            }
        }
    }
    n
}

/// Offers the devices of one bus core that wait for a provider to their
/// drivers again. Returns how many bound.
pub type DeferredProbeFn = fn() -> usize;

static DEFERRED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(&'static str, DeferredProbeFn)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Have [`probe_all`], and a PCI walk that bound a device, call `retry` at the
/// end (`driver_deferred_probe_trigger`). For the bus cores whose devices are not
/// Devicetree platform devices; `name` keys the registration.
pub fn register_deferred_probe(name: &'static str, retry: DeferredProbeFn) {
    let mut deferred = DEFERRED.lock();
    if !deferred.iter().any(|(n, _)| *n == name) {
        deferred.push((name, retry));
    }
}

/// Run what [`register_deferred_probe`] registered. Returns how many devices
/// bound.
pub(crate) fn probe_deferred() -> usize {
    let deferred = DEFERRED.lock().clone();
    deferred.iter().map(|(_, retry)| retry()).sum()
}

/// [`probe_blob`] over the boot Devicetree, if there is one (not on x86_64
/// or a DTB-less boot), then the deferred probes of the other bus cores.
/// Returns how many devices bound.
pub fn probe_all() -> usize {
    let bound = probe_all_filtered(None);
    bound + probe_deferred()
}

/// [`probe_all`] restricted to nodes claiming `compatible`.
pub fn probe_all_for(compatible: &str) -> usize {
    probe_all_filtered(Some(compatible))
}

fn probe_all_filtered(only: Option<&str>) -> usize {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let Some(phys) = crate::boot_dtb() else {
        return 0;
    };
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by
    // the kernel direct map; `discover` validates the header and bounds
    // the slice by the blob's own `totalsize` (capped here).
    match unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) } {
        Some(blob) => probe_blob_filtered(blob, only),
        None => 0,
    }
}
