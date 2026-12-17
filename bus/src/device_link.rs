// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device links and the probing device: the pieces of Linux
//! `drivers/base/core.c` that order system sleep.
//!
//! A device link says that a consumer device needs its supplier device
//! working (`device_link_add`). The device-PM fan-out (`narf_power`'s
//! `device_pm`) orders by it. A consumer suspends before its supplier
//! (`dpm_wait_for_consumers`) and resumes after it
//! (`dpm_wait_for_suppliers`), as a child does with its parent.
//!
//! Only stateless links (`DL_FLAG_STATELESS`) exist here. The caller
//! creates one and deletes it, as Linux's stateless links work. The PCI
//! final fixups that create links ([`pci_fixup_final`]) are the ones of
//! `drivers/pci/quirks.c`: a GPU's HD-audio, USB and UCSI functions
//! depend on its display function 0.
//!
//! LINUX-GAP: managed links (`DL_FLAG_AUTOREMOVE_*`,
//! `DL_FLAG_AUTOPROBE_CONSUMER`, the `DL_STATE_*` machine that follows
//! driver binding) are refused, since nothing here tracks probe state per
//! link. `DL_FLAG_PM_RUNTIME` is kept on the link, but the runtime-PM core
//! does not resume suppliers through links.
//!
//! [`probing_device`] names the device a [`crate::driver_match::probe_all`]
//! probe is binding. Registrations a driver makes from its probe (its
//! `dev_pm_ops` in `device_pm`) then belong to that device, as Linux's
//! belong to the `struct device` passed to `probe`.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::{BusAddr, BusDevice, BusKind, PcieAddr};

/// `DL_FLAG_STATELESS`: the caller manages the link.
pub const DL_FLAG_STATELESS: u32 = 1 << 0;
/// `DL_FLAG_AUTOREMOVE_CONSUMER` (managed links only).
pub const DL_FLAG_AUTOREMOVE_CONSUMER: u32 = 1 << 1;
/// `DL_FLAG_PM_RUNTIME`: runtime PM of the consumer resumes the supplier.
pub const DL_FLAG_PM_RUNTIME: u32 = 1 << 2;
/// `DL_FLAG_RPM_ACTIVE`: take a runtime-PM reference on the supplier now.
pub const DL_FLAG_RPM_ACTIVE: u32 = 1 << 3;
/// `DL_FLAG_AUTOREMOVE_SUPPLIER` (managed links only).
pub const DL_FLAG_AUTOREMOVE_SUPPLIER: u32 = 1 << 4;
/// `DL_FLAG_AUTOPROBE_CONSUMER` (managed links only).
pub const DL_FLAG_AUTOPROBE_CONSUMER: u32 = 1 << 5;
/// `DL_FLAG_SYNC_STATE_ONLY`: the link does not order PM.
pub const DL_FLAG_SYNC_STATE_ONLY: u32 = 1 << 7;

/// The flags a stateless link may carry here.
const STATELESS_FLAGS: u32 = DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME | DL_FLAG_RPM_ACTIVE;

/// One supplier → consumer link (`struct device_link`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceLink {
    pub supplier: BusAddr,
    pub consumer: BusAddr,
    pub flags: u32,
    /// `kref`: each `device_link_add` of a stateless link takes one.
    refs: u32,
}

/// Why [`device_link_add`] refused a link (its `NULL` returns).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceLinkError {
    /// The consumer and the supplier are the same device.
    SameDevice,
    /// The supplier already depends on the consumer
    /// (`device_is_dependent`): the link would close a cycle.
    Dependent,
    /// A managed-link flag, or no `DL_FLAG_STATELESS`.
    Unsupported,
}

static LINKS: IrqSafeSpinLock<Vec<DeviceLink>> = IrqSafeSpinLock::new(Vec::new());

/// `device_link_add(consumer, supplier, flags)` for a stateless link. An
/// existing link between the pair is returned with one more reference and
/// the new runtime-PM flags added, as Linux returns it.
pub fn device_link_add(
    consumer: BusAddr,
    supplier: BusAddr,
    flags: u32,
) -> Result<DeviceLink, DeviceLinkError> {
    if flags & DL_FLAG_STATELESS == 0 || flags & !STATELESS_FLAGS != 0 {
        return Err(DeviceLinkError::Unsupported);
    }
    if consumer == supplier {
        return Err(DeviceLinkError::SameDevice);
    }
    let devices = crate::registry::devices();
    let mut links = LINKS.lock();
    if let Some(link) = links
        .iter_mut()
        .find(|l| l.consumer == consumer && l.supplier == supplier)
    {
        link.refs = link.refs.saturating_add(1);
        link.flags |= flags;
        return Ok(*link);
    }
    if device_is_dependent(&links, &devices, consumer, supplier) {
        return Err(DeviceLinkError::Dependent);
    }
    let link = DeviceLink {
        supplier,
        consumer,
        flags,
        refs: 1,
    };
    links.push(link);
    Ok(link)
}

/// `device_link_remove(consumer, supplier)`: drop one reference; the link
/// goes with the last. `false` when there is no such link.
pub fn device_link_remove(consumer: BusAddr, supplier: BusAddr) -> bool {
    let mut links = LINKS.lock();
    let Some(i) = links
        .iter()
        .position(|l| l.consumer == consumer && l.supplier == supplier)
    else {
        return false;
    };
    links[i].refs -= 1;
    if links[i].refs == 0 {
        links.remove(i);
    }
    true
}

/// The suppliers whose links order `consumer`'s PM
/// (`dev_for_each_link_to_supplier`, without sync-state-only links).
pub fn suppliers_of(consumer: BusAddr) -> Vec<BusAddr> {
    LINKS
        .lock()
        .iter()
        .filter(|l| l.consumer == consumer && l.flags & DL_FLAG_SYNC_STATE_ONLY == 0)
        .map(|l| l.supplier)
        .collect()
}

/// The consumers whose links order `supplier`'s PM.
pub fn consumers_of(supplier: BusAddr) -> Vec<BusAddr> {
    LINKS
        .lock()
        .iter()
        .filter(|l| l.supplier == supplier && l.flags & DL_FLAG_SYNC_STATE_ONLY == 0)
        .map(|l| l.consumer)
        .collect()
}

/// Every link.
pub fn links() -> Vec<DeviceLink> {
    LINKS.lock().clone()
}

/// `device_is_dependent(dev, target)`: `target` is `dev`, below `dev` on
/// the PCI hierarchy (`device_is_ancestor`, the child walk), or a consumer
/// of `dev` or of one of its consumers.
fn device_is_dependent(
    links: &[DeviceLink],
    devices: &[BusDevice],
    dev: BusAddr,
    target: BusAddr,
) -> bool {
    let mut stack = alloc::vec![dev];
    let mut seen: Vec<BusAddr> = Vec::new();
    while let Some(d) = stack.pop() {
        if d == target || is_pci_ancestor(devices, d, target) {
            return true;
        }
        if seen.contains(&d) {
            continue;
        }
        seen.push(d);
        stack.extend(
            links
                .iter()
                .filter(|l| l.supplier == d && l.flags & DL_FLAG_SYNC_STATE_ONLY == 0)
                .map(|l| l.consumer),
        );
    }
    false
}

/// Whether the PCI function `ancestor` is a bridge above `addr`.
fn is_pci_ancestor(devices: &[BusDevice], ancestor: BusAddr, addr: BusAddr) -> bool {
    let mut current = addr;
    for _ in 0..256 {
        let Some(parent) = pci_parent_in(devices, current) else {
            return false;
        };
        if parent == ancestor {
            return true;
        }
        current = parent;
    }
    false
}

/// The PCI bridge above `addr` among `devices` (`pci_upstream_bridge`).
pub fn pci_parent_in(devices: &[BusDevice], addr: BusAddr) -> Option<BusAddr> {
    let device = devices.iter().find(|d| d.addr == addr)?;
    crate::pci::upstream_bridge(device).map(|b| b.addr)
}

// ── PCI final fixups (drivers/pci/quirks.c) ──────────────────────────

const PCI_VENDOR_ID_ATI: u16 = 0x1002;
const PCI_VENDOR_ID_AMD: u16 = 0x1022;
const PCI_VENDOR_ID_NVIDIA: u16 = 0x10de;
const PCI_VENDOR_ID_JMICRON: u16 = 0x197b;
const PCI_BASE_CLASS_DISPLAY: u32 = 0x03;
const PCI_CLASS_MULTIMEDIA_HD_AUDIO: u32 = 0x0403;
const PCI_CLASS_SERIAL_USB: u32 = 0x0c03;
/// `PCI_CLASS_SERIAL_UNKNOWN`, which quirks.c uses for UCSI over PCI.
const PCI_CLASS_SERIAL_UNKNOWN: u32 = 0x0c80;
const PCI_CLASS_STORAGE_IDE: u32 = 0x0101;
const PCI_CLASS_STORAGE_SATA_AHCI: u32 = 0x010601;
/// `PCI_CLASS_STORAGE_EXPRESS` (NVMe), the class Linux's VMD
/// ASPM/LTR quirk is registered for.
const PCI_CLASS_STORAGE_EXPRESS: u32 = 0x0108;
/// `PCI_EXT_CAP_ID_LTR`.
const PCI_EXT_CAP_ID_LTR: u16 = 0x0018;
/// `PCI_LTR_MAX_SNOOP_LAT` offset within the LTR capability; the
/// max non-snoop latency is the following word, so one dword
/// write programs both (Linux `quirk_intel_vmd`).
const PCI_LTR_MAX_SNOOP_LAT: u64 = 0x04;
/// `PCI_LTR_VALUE_MASK | PCI_LTR_SCALE_MASK` for one latency word.
const PCI_LTR_VALUE_SCALE_MASK: u32 = 0x03ff | 0x1c00;
/// Linux `VMD_BIOS_PM_QUIRK_LTR` / `VMD_DEVICE_LTR`: 0x1003,
/// 3145728 ns, the SoC maximum the quirk programs when BIOS left
/// the endpoint's LTR unset (Rocket Lake through Alder Lake;
/// Raptor Lake BIOS configures it).
pub const VMD_DEVICE_LTR: u16 = 0x1003;
/// VMD bridge IDs carrying `VMD_FEAT_BIOS_PM_QUIRK` in Linux
/// `drivers/pci/controller/vmd.c` (client parts; the server
/// 0x201d/0x28c0 do not).
pub const VMD_LTR_QUIRK_BRIDGES: &[u16] = &[0x467f, 0x4c3d, 0xa77f, 0x7d0b, 0xad0b, 0x9a0b];

/// The VMD LTR quirk decision (Linux `vmd_pm_enable_quirk` /
/// `quirk_intel_vmd`, LTR half): for a storage-express endpoint
/// behind a quirk-carrying VMD bridge whose max-snoop LTR word
/// is still zero (BIOS did not configure it), the dword to
/// write at `PCI_LTR_MAX_SNOOP_LAT` — snoop and non-snoop both
/// [`VMD_DEVICE_LTR`]. `None` leaves the device untouched:
/// non-NVMe class, non-VMD / non-quirk bridge, no LTR
/// capability (`ltr_reg` is `None`), or a BIOS-set LTR.
/// The ASPM half (`pci_enable_link_state(PCIE_LINK_STATE_ALL)`)
/// is not applied: NARF has no ASPM policy surface to enable
/// link states against, and forcing L1 on a shared root port
/// is a policy call, not a quirk transcription.
pub fn vmd_ltr_quirk_write(
    class: u32,
    vmd_bridge_device: Option<u16>,
    ltr_reg: Option<u32>,
) -> Option<u32> {
    if class >> 8 != PCI_CLASS_STORAGE_EXPRESS {
        return None;
    }
    if !vmd_bridge_device
        .map(|did| VMD_LTR_QUIRK_BRIDGES.contains(&did))
        .unwrap_or(false)
    {
        return None;
    }
    let ltr_reg = ltr_reg?;
    if ltr_reg & PCI_LTR_VALUE_SCALE_MASK != 0 {
        return None;
    }
    Some((u32::from(VMD_DEVICE_LTR) << 16) | u32::from(VMD_DEVICE_LTR))
}

/// Apply [`vmd_ltr_quirk_write`] to `dev` if it sits in a
/// registered VMD domain. Config access goes through the mapped
/// ECAM window (`pci_cfg`), bounded ext-cap walk.
fn apply_vmd_ltr_quirk(dev: &BusDevice) {
    let Some(domain) = crate::vmd_domain::domain_for_device(dev) else {
        return;
    };
    let bridge_did = crate::registry::devices()
        .iter()
        .find(|d| d.addr == domain.bridge)
        .map(|d| d.id.device);
    // Walk the extended capability list for LTR.
    let mut off: u64 = 0x100;
    let mut ltr_off = None;
    for _ in 0..256 {
        if !(0x100..0x1000).contains(&off) {
            break;
        }
        let Some(header) = crate::pci_cfg::read32(dev, off) else {
            break;
        };
        if header == 0 || header == u32::MAX {
            break;
        }
        if (header & 0xFFFF) as u16 == PCI_EXT_CAP_ID_LTR {
            ltr_off = Some(off);
            break;
        }
        let next = u64::from((header >> 20) & 0xFFF);
        if next == 0 {
            break;
        }
        off = next;
    }
    let ltr_reg = ltr_off.and_then(|o| crate::pci_cfg::read32(dev, o + PCI_LTR_MAX_SNOOP_LAT));
    if let (Some(o), Some(value)) = (
        ltr_off,
        vmd_ltr_quirk_write(dev.id.class, bridge_did, ltr_reg),
    ) {
        crate::pci_cfg::write32(dev, o + PCI_LTR_MAX_SNOOP_LAT, value);
    }
}

/// Devices the final fixups already ran for (`pci_fixup_device(
/// pci_fixup_final)` runs once per added device).
static FIXED_UP: IrqSafeSpinLock<Vec<BusAddr>> = IrqSafeSpinLock::new(Vec::new());
/// Devices `quirk_jmicron_async_suspend` took async suspend away from.
static ASYNC_QUIRKED: IrqSafeSpinLock<Vec<BusAddr>> = IrqSafeSpinLock::new(Vec::new());

/// `pci_fixup_device(pci_fixup_final, dev)` for the fixups that shape
/// system sleep, before a driver binds `dev`. Runs once per device.
pub fn pci_fixup_final(dev: &BusDevice) {
    if !matches!(dev.kind, BusKind::Pcie { .. }) {
        return;
    }
    {
        let mut fixed = FIXED_UP.lock();
        if fixed.contains(&dev.addr) {
            return;
        }
        fixed.push(dev.addr);
    }
    // Only the JMicron quirk reads the header type.
    let multifunction = dev.id.vendor == PCI_VENDOR_ID_JMICRON && crate::pci::is_multifunction(dev);
    apply_fixups(dev, multifunction, |function| {
        crate::pci::sibling_function(dev, function)
    });
    // Linux registers the VMD LTR quirk as a final fixup on the
    // storage endpoint; it runs before the NVMe driver binds.
    apply_vmd_ltr_quirk(dev);
}

/// The fixups of [`pci_fixup_final`], with the sibling lookup
/// (`pci_get_domain_bus_and_slot`) and the header's multi-function bit
/// passed in.
fn apply_fixups(dev: &BusDevice, multifunction: bool, sibling: impl Fn(u8) -> Option<BusDevice>) {
    let vendor = dev.id.vendor;
    let class = dev.id.class;
    // quirk_gpu_hda: ATI, AMD and NVIDIA HD-audio function 1 on a GPU.
    if matches!(
        vendor,
        PCI_VENDOR_ID_ATI | PCI_VENDOR_ID_AMD | PCI_VENDOR_ID_NVIDIA
    ) && class >> 8 == PCI_CLASS_MULTIMEDIA_HD_AUDIO
    {
        pci_create_device_link(dev, 1, 0, PCI_BASE_CLASS_DISPLAY, 16, &sibling);
    }
    // quirk_gpu_usb: the GPU's xHCI function 2.
    if matches!(vendor, PCI_VENDOR_ID_ATI | PCI_VENDOR_ID_NVIDIA)
        && class >> 8 == PCI_CLASS_SERIAL_USB
    {
        pci_create_device_link(dev, 2, 0, PCI_BASE_CLASS_DISPLAY, 16, &sibling);
    }
    // quirk_gpu_usb_typec_ucsi: the GPU's UCSI function 3.
    if matches!(vendor, PCI_VENDOR_ID_ATI | PCI_VENDOR_ID_NVIDIA)
        && class >> 8 == PCI_CLASS_SERIAL_UNKNOWN
    {
        pci_create_device_link(dev, 3, 0, PCI_BASE_CLASS_DISPLAY, 16, &sibling);
    }
    // quirk_jmicron_async_suspend: JMicron IDE / AHCI functions of a
    // multi-function device, and the 0x2362 / 0x236f parts.
    if vendor == PCI_VENDOR_ID_JMICRON
        && (class >> 8 == PCI_CLASS_STORAGE_IDE
            || class == PCI_CLASS_STORAGE_SATA_AHCI
            || matches!(dev.id.device, 0x2362 | 0x236f))
        && multifunction
    {
        let mut quirked = ASYNC_QUIRKED.lock();
        if !quirked.contains(&dev.addr) {
            quirked.push(dev.addr);
        }
    }
}

/// `pci_create_device_link`: when `pdev` is function `consumer`, link it
/// to function `supplier` of the same slot if that function's
/// `class >> class_shift` is `class` (`DL_FLAG_STATELESS |
/// DL_FLAG_PM_RUNTIME`).
///
/// LINUX-GAP: Linux then runs `pm_runtime_allow` on the consumer; NARF's
/// runtime-PM policy of a function is its driver's, so it is left alone.
fn pci_create_device_link(
    pdev: &BusDevice,
    consumer: u8,
    supplier: u8,
    class: u32,
    class_shift: u32,
    sibling: &impl Fn(u8) -> Option<BusDevice>,
) {
    let BusKind::Pcie { addr, .. } = pdev.kind else {
        return;
    };
    if addr.function != consumer {
        return;
    }
    let Some(supplier_dev) = sibling(supplier) else {
        return;
    };
    if supplier_dev.id.class >> class_shift != class {
        return;
    }
    let _ = device_link_add(
        pdev.addr,
        supplier_dev.addr,
        DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME,
    );
}

/// Whether a PCI fixup took async suspend away from `addr`
/// (`device_disable_async_suspend` in `quirk_jmicron_async_suspend`).
pub fn async_suspend_quirked(addr: BusAddr) -> bool {
    ASYNC_QUIRKED.lock().contains(&addr)
}

// ── The device a probe binds ─────────────────────────────────────────

/// The probes running, as (owner, device): each owner's innermost is its
/// last. The owner is [`probe_owner`].
static PROBING: IrqSafeSpinLock<Vec<(u64, BusAddr)>> = IrqSafeSpinLock::new(Vec::new());

/// Owner ids of probes outside any task carry this bit (task ids count up
/// from 1 and never reach it).
const CPU_OWNER: u64 = 1 << 63;

/// Whose probe this is: the task running it, or the CPU for a probe
/// outside any task (boot). A probe on a kernel thread (the PCIe hot-plug
/// slot's) may sleep and resume on another CPU while other tasks run on
/// its CPU: it keeps its device, and they do not see it — Linux hands the
/// device to `probe` itself.
fn probe_owner() -> u64 {
    let task = narf_scheduler::current_task_id().raw();
    if task != 0 {
        task
    } else {
        CPU_OWNER | narf_lib::percpu::current_cpu() as u64
    }
}

/// A probe of one device by one owner, from [`enter_probe`] to its drop.
#[must_use]
#[derive(Debug)]
pub struct ProbeScope {
    owner: u64,
}

impl Drop for ProbeScope {
    fn drop(&mut self) {
        let mut probing = PROBING.lock();
        if let Some(i) = probing.iter().rposition(|(owner, _)| *owner == self.owner) {
            probing.remove(i);
        }
    }
}

/// Enter a probe of `addr` by the running task (or this CPU outside any
/// task), until the scope drops. Other probes, and a probe nested inside
/// it, keep their own device.
pub fn enter_probe(addr: BusAddr) -> ProbeScope {
    let owner = probe_owner();
    PROBING.lock().push((owner, addr));
    ProbeScope { owner }
}

/// The device whose probe the running task (or this CPU outside any task)
/// is in, if any.
pub fn probing_device() -> Option<BusAddr> {
    let owner = probe_owner();
    PROBING
        .lock()
        .iter()
        .rev()
        .find(|(by, _)| *by == owner)
        .map(|(_, addr)| *addr)
}

/// A PCI function address (tests and callers that build links by B/D/F).
pub const fn pci(segment: u16, bus: u8, device: u8, function: u8) -> BusAddr {
    BusAddr::Pcie(PcieAddr::new(segment, bus, device, function))
}

#[doc(hidden)]
pub fn __remove_links_of_for_test(addr: BusAddr) {
    LINKS
        .lock()
        .retain(|l| l.consumer != addr && l.supplier != addr);
    FIXED_UP.lock().retain(|a| *a != addr);
    ASYNC_QUIRKED.lock().retain(|a| *a != addr);
}

#[cfg(feature = "kernel-test")]
#[path = "device_link_tests.rs"]
mod tests;
