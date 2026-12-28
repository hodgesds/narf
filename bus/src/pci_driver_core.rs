// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI driver-core controls: `driver_override`, dynamic IDs
//! (`new_id` / `remove_id`), manual `bind` / `unbind`, and the per-device
//! lock that serialises them against reset and removal.
//!
//! Linux: `__device_set_driver_override` / `driver_override_show`
//! (`drivers/base/dd.c`, `drivers/base/bus.c`), `pci_match_device`,
//! `pci_match_one_device`, `new_id_store`, `remove_id_store`,
//! `pci_add_dynid` (`drivers/pci/pci-driver.c`, `drivers/pci/pci.h`),
//! `bind_store` / `unbind_store` (`drivers/base/bus.c`),
//! `device_driver_attach` / `__driver_probe_device` (`drivers/base/dd.c`).
//!
//! Matching: with a `driver_override` set, only the named driver matches
//! the function, and it matches whatever the function's IDs are (Linux's
//! `pci_device_id_any`). Without one, a driver's dynamic IDs match first,
//! then its static [`crate::MatchKind`] entries. [`matches`] is the
//! predicate [`crate::driver_match::probe_all`] filters candidates with.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::{BusDevice, BusKind};
use crate::driver_match::{PciMatch, ProbeError};
use crate::registry::BusRegistryCap;

/// Error of a sysfs-facing PCI operation, named after the Linux errno the
/// projection returns for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PciOpError {
    /// `-EINVAL`.
    Invalid,
    /// `-ENODEV`.
    NoDevice,
    /// `-EBUSY`.
    Busy,
    /// `-ENOMEM`.
    NoMemory,
    /// `-EEXIST`.
    Exists,
    /// `-EIO`.
    Io,
    /// `-ENOTTY` (no usable reset method).
    NotSupported,
    /// `-EPERM`.
    Permission,
    /// `-EAGAIN` (a lock another operation holds).
    Again,
    /// `-ETIMEDOUT`.
    TimedOut,
}

impl From<ProbeError> for PciOpError {
    /// `really_probe` hands a probe's errno back to `bind_store`.
    fn from(e: ProbeError) -> Self {
        match e {
            ProbeError::NoMemory => PciOpError::NoMemory,
            ProbeError::BadDevice | ProbeError::NotForThisDriver | ProbeError::NotDriven(_) => {
                PciOpError::NoDevice
            }
            ProbeError::Other(_) => PciOpError::Io,
        }
    }
}

// ── per-device lock (device_lock) ──────────────────────────────────

static LOCKED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<BusAddr>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Held `device_lock` of one function; released on drop.
#[derive(Debug)]
pub struct DeviceLockGuard {
    addr: BusAddr,
}

impl Drop for DeviceLockGuard {
    fn drop(&mut self) {
        LOCKED.lock().retain(|a| *a != self.addr);
    }
}

/// How long a sysfs writer waits for another holder of a function's
/// device lock (a reset, bind or removal in progress) before giving up
/// with `-EBUSY`. Linux sleeps on the mutex indefinitely; NARF's sysfs
/// stores run on the writer's thread without a sleeping mutex, so the
/// wait is bounded and keeps the pumps running.
const DEVICE_LOCK_WAIT_MS: u64 = 10_000;

/// Linux `device_trylock`: [`device_lock`] without waiting.
pub fn device_trylock(addr: BusAddr) -> Option<DeviceLockGuard> {
    let mut g = LOCKED.lock();
    if g.contains(&addr) {
        return None;
    }
    g.push(addr);
    Some(DeviceLockGuard { addr })
}

/// Linux `device_lock` for a PCI function: serialises bind, unbind,
/// driver_override, enable, reset and removal of the same function.
pub fn device_lock(addr: BusAddr) -> Result<DeviceLockGuard, PciOpError> {
    if let Some(guard) = device_trylock(addr) {
        return Ok(guard);
    }
    let mut taken = None;
    let _ = narf_scheduler::responsive_spin_until(
        || {
            taken = device_trylock(addr);
            taken.is_some()
        },
        narf_time::Deadline::after_ms(DEVICE_LOCK_WAIT_MS),
    );
    taken.ok_or(PciOpError::Busy)
}

// ── driver_override ────────────────────────────────────────────────

static OVERRIDES: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(BusAddr, narf_lib::tcb_arena::TcbString)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The function's `driver_override`, if set.
pub fn driver_override(addr: BusAddr) -> Option<String> {
    OVERRIDES
        .lock()
        .iter()
        .find(|(a, _)| *a == addr)
        .map(|(_, n)| String::from(n.as_str()))
}

/// `driver_override_show`: `sysfs_emit("%s\n")`, which prints a NULL
/// override as "(null)".
pub fn driver_override_show(addr: BusAddr) -> String {
    match driver_override(addr) {
        Some(name) => alloc::format!("{name}\n"),
        None => String::from("(null)\n"),
    }
}

/// `__device_set_driver_override`: the written bytes up to the first NUL
/// and the first newline; an empty result clears the override. A write
/// of `PAGE_SIZE - 1` bytes or more is `-EINVAL`. The new override only
/// affects later binds.
pub fn set_driver_override(addr: BusAddr, buf: &[u8]) -> Result<(), PciOpError> {
    const PAGE_SIZE: usize = 4096;
    if buf.len() >= PAGE_SIZE - 1 {
        return Err(PciOpError::Invalid);
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = &buf[..len];
    let len = s.iter().position(|&b| b == b'\n').unwrap_or(s.len());
    let name = String::from_utf8_lossy(&s[..len]).into_owned();
    let mut g = OVERRIDES.lock();
    g.retain(|(a, _)| *a != addr);
    if !name.is_empty() {
        g.push((addr, narf_lib::tcb_arena::TcbString::copy_from_str(&name)));
    }
    Ok(())
}

// ── dynamic IDs ────────────────────────────────────────────────────

/// `PCI_ANY_ID`.
pub const PCI_ANY_ID: u32 = !0;

/// One `struct pci_device_id` added through `new_id`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DynId {
    pub vendor: u32,
    pub device: u32,
    pub subvendor: u32,
    pub subdevice: u32,
    pub class: u32,
    pub class_mask: u32,
}

impl DynId {
    /// `pci_match_one_device`.
    pub fn matches(&self, d: &BusDevice) -> bool {
        if !matches!(d.kind, BusKind::Pcie { .. }) {
            return false;
        }
        (self.vendor == PCI_ANY_ID || self.vendor == u32::from(d.id.vendor))
            && (self.device == PCI_ANY_ID || self.device == u32::from(d.id.device))
            && (self.subvendor == PCI_ANY_ID || self.subvendor == u32::from(d.id.subsystem_vendor))
            && (self.subdevice == PCI_ANY_ID || self.subdevice == u32::from(d.id.subsystem_id))
            && (self.class ^ d.id.class) & self.class_mask == 0
    }
}

static DYNIDS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(&'static str, DynId)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The dynamic IDs of driver `name`, in insertion order.
pub fn dynids(name: &str) -> Vec<DynId> {
    DYNIDS
        .lock()
        .iter()
        .filter(|(n, _)| *n == name)
        .map(|(_, id)| *id)
        .collect()
}

/// `pci_match_device` reduced to a predicate over one match entry: the
/// override decides alone when set; otherwise the driver's dynamic IDs,
/// then the entry's static kind.
pub fn matches(m: &PciMatch, d: &BusDevice) -> bool {
    if let Some(name) = driver_override(d.addr) {
        return name == m.name && matches!(d.kind, BusKind::Pcie { .. });
    }
    if DYNIDS
        .lock()
        .iter()
        .any(|(n, id)| *n == m.name && id.matches(d))
    {
        return true;
    }
    m.kind.matches(d)
}

/// `sscanf(buf, "%x %x …")`: leading whitespace, optional `0x`, at least
/// one hex digit per field; stops at the first field that does not parse.
fn scan_hex(buf: &[u8], max: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    while out.len() < max {
        while i < buf.len() && buf[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut j = i;
        if j + 1 < buf.len() && buf[j] == b'0' && (buf[j + 1] | 0x20) == b'x' {
            // "0x" counts only when a hex digit follows (vsscanf).
            if j + 2 < buf.len() && buf[j + 2].is_ascii_hexdigit() {
                j += 2;
            }
        }
        let start = j;
        let mut v: u64 = 0;
        while j < buf.len() && buf[j].is_ascii_hexdigit() {
            let digit = (buf[j] as char).to_digit(16).unwrap_or(0);
            v = v.wrapping_mul(16).wrapping_add(u64::from(digit));
            j += 1;
        }
        if j == start {
            break;
        }
        out.push(v);
        i = j;
    }
    out
}

/// A synthetic function carrying only IDs, for `new_id_store`'s
/// duplicate check.
fn probe_device(id: &DynId) -> BusDevice {
    let addr = crate::PcieAddr::new(0, 0, 0, 0);
    BusDevice {
        addr: BusAddr::Pcie(addr),
        id: crate::DeviceId {
            vendor: id.vendor as u16,
            device: id.device as u16,
            class: id.class,
            subsystem_vendor: id.subvendor as u16,
            subsystem_id: id.subdevice as u16,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    }
}

/// `new_id_store` for driver `name`: `"vendor device [subvendor subdevice
/// class class_mask driver_data]"` in hex. Fewer than two fields is
/// `-EINVAL`; with fewer than seven, an ID the driver already matches is
/// `-EEXIST`. NARF match entries carry no `driver_data`, so (as for a
/// Linux id_table whose entries all have `driver_data == 0`) any other
/// value is `-EINVAL`. The new ID then attaches the driver to every
/// unbound function it matches (`driver_attach`).
pub fn new_id(
    authority: &Cap<BusRegistryCap, Grant>,
    name: &str,
    buf: &[u8],
) -> Result<(), PciOpError> {
    let entries = entries_of(name);
    let Some(first) = entries.first() else {
        return Err(PciOpError::NoDevice);
    };
    let name = first.name;
    let f = scan_hex(buf, 7);
    if f.len() < 2 {
        return Err(PciOpError::Invalid);
    }
    let field = |i: usize, default: u32| f.get(i).map_or(default, |&v| v as u32);
    let id = DynId {
        vendor: field(0, 0),
        device: field(1, 0),
        subvendor: field(2, PCI_ANY_ID),
        subdevice: field(3, PCI_ANY_ID),
        class: field(4, 0),
        class_mask: field(5, 0),
    };
    if f.len() != 7 {
        let fake = probe_device(&id);
        if entries.iter().any(|m| matches(m, &fake)) {
            return Err(PciOpError::Exists);
        }
    }
    if f.get(6).copied().unwrap_or(0) != 0 {
        return Err(PciOpError::Invalid);
    }
    DYNIDS.lock().push((name, id));
    driver_attach(authority, name);
    Ok(())
}

/// `remove_id_store`: the first dynamic ID with the same vendor and device
/// whose subvendor / subdevice / class agree with the written ones
/// (`PCI_ANY_ID` / mask 0 by default); `-ENODEV` when none does.
pub fn remove_id(name: &str, buf: &[u8]) -> Result<(), PciOpError> {
    let f = scan_hex(buf, 6);
    if f.len() < 2 {
        return Err(PciOpError::Invalid);
    }
    let field = |i: usize, default: u32| f.get(i).map_or(default, |&v| v as u32);
    let (vendor, device) = (field(0, 0), field(1, 0));
    let (subvendor, subdevice) = (field(2, PCI_ANY_ID), field(3, PCI_ANY_ID));
    let (class, class_mask) = (field(4, 0), field(5, 0));
    let mut g = DYNIDS.lock();
    let pos = g.iter().position(|(n, id)| {
        *n == name
            && id.vendor == vendor
            && id.device == device
            && (subvendor == PCI_ANY_ID || id.subvendor == subvendor)
            && (subdevice == PCI_ANY_ID || id.subdevice == subdevice)
            && (id.class ^ class) & class_mask == 0
    });
    match pos {
        Some(pos) => {
            g.remove(pos);
            Ok(())
        }
        None => Err(PciOpError::NoDevice),
    }
}

// ── bind / unbind ──────────────────────────────────────────────────

/// Every registered match entry of driver `name`, registration order.
fn entries_of(name: &str) -> Vec<PciMatch> {
    crate::driver_match::registered()
        .into_iter()
        .filter(|m| m.name == name)
        .collect()
}

/// The distinct registered PCI driver names, in registration order
/// (`/sys/bus/pci/drivers/`).
pub fn driver_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = Vec::new();
    for m in crate::driver_match::registered() {
        if !names.contains(&m.name) {
            names.push(m.name);
        }
    }
    names
}

/// The driver bound to `addr`, if any.
pub fn bound_driver(addr: BusAddr) -> Option<&'static str> {
    crate::driver_match::bound_devices()
        .into_iter()
        .find(|(d, _)| d.addr == addr)
        .map(|(_, n)| n)
}

/// Whether the function's driver can be released: it registered a remove
/// hook, or it is a loadable-module driver (whose own `remove` runs).
/// Built-in NARF drivers without a remove path keep their device: their
/// state (mapped BARs, DMA rings, published nodes) has no teardown, so
/// unbind, removal and a driver-visible reset answer `-EBUSY` instead.
pub fn can_unbind(addr: BusAddr) -> bool {
    crate::driver_match::has_remove_path(addr)
}

/// `__driver_probe_device` over `candidates` (already matched): the most
/// specific entry first, each distinct `(name, probe)` once; a
/// `NotForThisDriver` decline moves on, any other error stops.
pub(crate) fn attach_with(
    authority: &Cap<BusRegistryCap, Grant>,
    d: &BusDevice,
    mut candidates: Vec<PciMatch>,
) -> Result<&'static str, PciOpError> {
    candidates.sort_by_key(|m| core::cmp::Reverse(m.kind.specificity()));
    let mut tried: Vec<(&'static str, usize)> = Vec::new();
    crate::device_link::pci_fixup_final(d);
    crate::driver_match::clear_probe_failure(d.addr);
    let mut last = ProbeError::NotForThisDriver;
    for m in candidates {
        let key = (m.name, m.probe as usize);
        if tried.contains(&key) {
            continue;
        }
        tried.push(key);
        let Ok((_handle, cap)) = crate::registry::claim_device_cap(authority, d.addr) else {
            return Err(PciOpError::NoDevice);
        };
        let result = {
            let _probe = crate::device_link::enter_probe(d.addr);
            (m.probe)(*d, cap)
        };
        match result {
            Ok(()) => {
                crate::driver_match::record_bound(*d, m.name);
                return Ok(m.name);
            }
            Err(ProbeError::NotForThisDriver) => continue,
            Err(e) => {
                crate::driver_match::record_probe_failure(d, e);
                last = e;
                break;
            }
        }
    }
    Err(last.into())
}

/// `driver_attach`: offer driver `name` every unbound function it matches.
fn driver_attach(authority: &Cap<BusRegistryCap, Grant>, name: &str) {
    let entries = entries_of(name);
    for d in crate::registry::devices() {
        if bound_driver(d.addr).is_some() {
            continue;
        }
        let candidates: Vec<PciMatch> =
            entries.iter().copied().filter(|m| matches(m, &d)).collect();
        if candidates.is_empty() {
            continue;
        }
        let Ok(_lock) = device_lock(d.addr) else {
            continue;
        };
        if bound_driver(d.addr).is_none() {
            let _ = attach_with(authority, &d, candidates);
        }
    }
}

/// Attach any matching driver to `d` (`device_attach` for a newly added
/// function). Returns the bound driver's name.
pub(crate) fn device_attach(
    authority: &Cap<BusRegistryCap, Grant>,
    d: &BusDevice,
) -> Option<&'static str> {
    let candidates: Vec<PciMatch> = crate::driver_match::registered()
        .into_iter()
        .filter(|m| matches(m, d))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let _lock = device_lock(d.addr).ok()?;
    if bound_driver(d.addr).is_some() {
        return None;
    }
    attach_with(authority, d, candidates).ok()
}

/// The PCI bus's `subsys_private::drivers_autoprobe`: on at boot
/// (`bus_register`), read and written through `/sys/bus/pci/drivers_autoprobe`.
static DRIVERS_AUTOPROBE: AtomicBool = AtomicBool::new(true);

/// Whether a newly added function is offered to the drivers
/// (`drivers_autoprobe_show`).
pub fn drivers_autoprobe() -> bool {
    DRIVERS_AUTOPROBE.load(Ordering::Acquire)
}

/// `drivers_autoprobe_store`. Explicit binding (`bind`, `drivers_probe`,
/// `new_id`) ignores it, as in Linux.
pub fn set_drivers_autoprobe(on: bool) {
    DRIVERS_AUTOPROBE.store(on, Ordering::Release);
}

/// `device_initial_probe`: [`device_attach`] for a newly added function,
/// only while `drivers_autoprobe` is on.
pub(crate) fn device_initial_probe(
    authority: &Cap<BusRegistryCap, Grant>,
    d: &BusDevice,
) -> Option<&'static str> {
    if !drivers_autoprobe() {
        return None;
    }
    device_attach(authority, d)
}

/// `drivers_probe_store`: attach a driver to the function named
/// `dev_name` if it has none (`bus_rescan_devices_helper`). `-ENODEV` for
/// an unknown function; finding no driver is not an error.
pub fn drivers_probe(
    authority: &Cap<BusRegistryCap, Grant>,
    dev_name: &str,
) -> Result<(), PciOpError> {
    let d = crate::pci_cfg::find_by_name(dev_name).ok_or(PciOpError::NoDevice)?;
    if bound_driver(d.addr).is_none() {
        device_attach(authority, &d);
    }
    Ok(())
}

/// `bind_store`: bind driver `driver` to the function named `dev_name`.
/// `-ENODEV` for an unknown function or one the driver does not match,
/// `-EBUSY` when the function already has a driver, else the probe's
/// own error.
pub fn bind(
    authority: &Cap<BusRegistryCap, Grant>,
    driver: &str,
    dev_name: &str,
) -> Result<(), PciOpError> {
    let d = crate::pci_cfg::find_by_name(dev_name).ok_or(PciOpError::NoDevice)?;
    let candidates: Vec<PciMatch> = entries_of(driver)
        .into_iter()
        .filter(|m| matches(m, &d))
        .collect();
    if candidates.is_empty() {
        return Err(PciOpError::NoDevice);
    }
    let _lock = device_lock(d.addr)?;
    if bound_driver(d.addr).is_some() {
        return Err(PciOpError::Busy);
    }
    attach_with(authority, &d, candidates).map(|_| ())
}

/// `unbind_store`: release the function named `dev_name` from driver
/// `driver`. `-ENODEV` when the function is unknown or bound elsewhere;
/// `-EBUSY` when its driver has no remove path ([`can_unbind`]).
pub fn unbind(
    authority: &Cap<BusRegistryCap, Grant>,
    driver: &str,
    dev_name: &str,
) -> Result<(), PciOpError> {
    let d = crate::pci_cfg::find_by_name(dev_name).ok_or(PciOpError::NoDevice)?;
    if bound_driver(d.addr) != Some(driver) {
        return Err(PciOpError::NoDevice);
    }
    if !can_unbind(d.addr) {
        return Err(PciOpError::Busy);
    }
    let _lock = device_lock(d.addr)?;
    crate::driver_match::detach(authority, d.addr).map_err(|_| PciOpError::Permission)?;
    Ok(())
}

/// Drop every per-function driver-core record of a removed function.
pub(crate) fn forget(addr: BusAddr) {
    OVERRIDES.lock().retain(|(a, _)| *a != addr);
}

#[cfg(feature = "kernel-test")]
#[path = "pci_sysfs_tests.rs"]
mod sysfs_tests;
