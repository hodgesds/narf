// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCIe driver-match registry.
//!
//! Each PCIe driver registers a `PciMatch` describing which devices
//! it claims (by exact `(vendor, device)`, by class triple, or by
//! vendor-only) plus a probe function. At boot, a TCB-trusted entry
//! point — `probe_all` — walks `bus::devices()`, orders each
//! device's matches by specificity, mints a `Cap<BusDeviceCap,
//! Write>` per attempt, and invokes the probes in order until one
//! binds the device or the candidates run out.
//!
//! This is the bus-level analogue of Linux's `pci_driver` table +
//! `pci_register_driver`. It's distinct from `narf_drivers::Driver`,
//! which models a driver's *lifecycle* (start / quiesce). Match-based
//! probes can either complete synchronously (as the Stage-3 NVMe
//! probe does — bring up the controller and stash it in a static)
//! or hand off to the lifecycle framework.
//!
//! Cap-gating: `probe_all` requires a `Cap<BusRegistryCap, Grant>` —
//! the same authority `claim_device_cap` consults — because issuing
//! probes is the registry-wide action of binding drivers to
//! hardware. Individual probe entries don't need a cap to register
//! (they're statically declared by trusted in-tree drivers); they
//! receive a `Cap<BusDeviceCap, Write>` minted on their behalf.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[path = "module_tx.rs"]
mod module_tx;
pub use module_tx::{
    module_netif_enable_tx_queue, module_netif_tx_complete, module_netif_tx_quiesce,
    module_netif_tx_reset, module_netif_tx_suspend,
};

#[path = "module_power.rs"]
mod module_power;
pub use module_power::{module_pci_power, module_power_device};

#[path = "module_vmd.rs"]
mod module_vmd;
pub use module_vmd::{
    module_vmd_bridge, module_vmd_child_bus_publish, module_vmd_child_bus_unpublish,
    unregister_module_vmd_child_buses,
};

#[path = "module_poll.rs"]
mod module_poll;
pub use module_poll::{
    module_irq_mask_on_entry, module_netif_set_rx_drain, module_spawn_irq_poller,
};

use narf_capabilities::{Cap, CapError, CapOp, Grant, Write};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::{BusDevice, BusKind};
use crate::registry::{claim_device_cap, devices, BusDeviceCap, BusRegistryCap};

/// Why a probe failed. Drivers return this from their probe fn so
/// `probe_all` can log + continue with the next device, rather than
/// aborting the whole bus walk.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// Driver couldn't allocate memory needed to bring up the device.
    NoMemory,
    /// Device's cfg-space / BAR layout disagrees with what the driver
    /// expected (firmware bug, wrong device ID, etc.).
    BadDevice,
    /// Class-match backstops (e.g. amdgpu's `MatchKind::Class { 0x03 }`
    /// catching every PCI VGA controller) need to bail when the
    /// vendor / device specifics don't actually fit them. Returning
    /// this instead of `BadDevice` keeps the probe trace clean —
    /// `probe_log` skips this variant so a real-HW boot doesn't get
    /// flooded with `BadDevice` lines for every cross-vendor class
    /// match. Not a failure in any meaningful sense: the dispatcher
    /// returns the device to the candidate list and attempts the
    /// next-most-specific match (bus spec §9.3).
    NotForThisDriver,
    /// The device is known and works, and stays unbound on purpose: narf has
    /// no driver for it yet, or firmware keeps it from the OS. Ends the
    /// attempts like a failure and is logged with its reason, but it is not
    /// one: the boot header does not count it.
    NotDriven(&'static str),
    /// Generic free-form error message — useful when a probe wants to
    /// surface a one-line reason without a typed variant.
    Other(&'static str),
}

/// Predicate against a `BusDevice`. A `PciMatch` carries one of these
/// plus the probe fn that gets called when the predicate fires.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MatchKind {
    /// Exact `(vendor, device)` pair. Highest specificity — wins over
    /// `Class` / `Vendor` matches when a device matches multiple
    /// entries.
    VendorDevice { vendor: u16, device: u16 },
    /// PCIe base-class match. `class` is the high byte of the class
    /// triple (offset 0x0B); `mask` lets a driver match a class
    /// family (e.g. `class=0x01, mask=0xFF` = "all storage").
    Class { class: u8, mask: u8 },
    /// PCIe full class-triple match — `(class, subclass, prog_if)`
    /// pinned exactly. More specific than `Class` because virtio-blk
    /// (01:00:00), AHCI (01:06:01), and NVMe (01:08:02) all share
    /// `class == 0x01` but have to be distinguished by the lower
    /// bytes. Drivers that previously had to filter inside `probe`
    /// can use this to filter at match time, so the probe-trace
    /// no longer logs spurious `BadDevice` errors for devices the
    /// driver was never going to claim.
    ClassFull {
        class: u8,
        subclass: u8,
        prog_if: u8,
    },
    /// Match every device of a vendor. Lowest specificity.
    Vendor { vendor: u16 },
    /// Vendor + full class-triple match — Linux's
    /// `PCI_DEVICE(vendor, PCI_ANY_ID)` with `.class` / `.class_mask`
    /// (e.g. the generic HD-Audio entries at the tail of `azx_ids[]`:
    /// any NVIDIA/ATI/AMD/Intel function of class 040300). More
    /// specific than `ClassFull` alone, less than an exact
    /// `(vendor, device)` pair, so a named entry always wins over a
    /// vendor's generic class fallback.
    VendorClass {
        vendor: u16,
        class: u8,
        subclass: u8,
        prog_if: u8,
    },
}

impl MatchKind {
    /// `true` iff `device` matches this kind.
    pub fn matches(&self, device: &BusDevice) -> bool {
        // Match-based dispatch only makes sense for PCIe devices —
        // virtio-mmio uses its own discovery shape.
        if !matches!(device.kind, BusKind::Pcie { .. }) {
            return false;
        }
        match *self {
            MatchKind::VendorDevice {
                vendor,
                device: dev,
            } => device.id.vendor == vendor && device.id.device == dev,
            MatchKind::Class { class, mask } => {
                let dev_class = ((device.id.class >> 16) & 0xFF) as u8;
                (dev_class & mask) == (class & mask)
            }
            MatchKind::ClassFull {
                class,
                subclass,
                prog_if,
            } => {
                let dev_class = ((device.id.class >> 16) & 0xFF) as u8;
                let dev_subclass = ((device.id.class >> 8) & 0xFF) as u8;
                let dev_prog_if = (device.id.class & 0xFF) as u8;
                dev_class == class && dev_subclass == subclass && dev_prog_if == prog_if
            }
            MatchKind::Vendor { vendor } => device.id.vendor == vendor,
            MatchKind::VendorClass {
                vendor,
                class,
                subclass,
                prog_if,
            } => {
                device.id.vendor == vendor
                    && ((device.id.class >> 16) & 0xFF) as u8 == class
                    && ((device.id.class >> 8) & 0xFF) as u8 == subclass
                    && (device.id.class & 0xFF) as u8 == prog_if
            }
        }
    }

    /// Specificity rank — higher means "more specific." Used by
    /// `probe_all` to break ties when a device matches multiple
    /// entries; the more specific one wins.
    pub fn specificity(&self) -> u8 {
        match self {
            MatchKind::VendorDevice { .. } => 4,
            // Vendor + class triple beats the class triple alone.
            MatchKind::VendorClass { .. } => 3,
            // Full class triple beats base-class-only.
            MatchKind::ClassFull { .. } => 2,
            MatchKind::Class { .. } => 1,
            MatchKind::Vendor { .. } => 0,
        }
    }
}

/// Driver probe signature. The driver receives the discovered device
/// and a freshly-minted authority cap, and returns success / a typed
/// error. The cap is owned by the probe — it can stash it in a
/// static, hand it to a long-lived task, etc.
pub type PciProbeFn =
    fn(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), ProbeError>;

/// One entry in the driver-match registry.
#[derive(Copy, Clone)]
pub struct PciMatch {
    /// Human-readable driver name. Used in diagnostics + as a
    /// duplicate-registration key.
    pub name: &'static str,
    /// Predicate against discovered devices.
    pub kind: MatchKind,
    /// Probe fn invoked when a matching device is discovered.
    pub probe: PciProbeFn,
}

impl core::fmt::Debug for PciMatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PciMatch")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Backing store for registered drivers. Wave-3a single global
/// list — registration is a boot-time event, so a `IrqSafeSpinLock`
/// is fine.
static REGISTRY: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<PciMatch>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register a driver with the match table. Idempotent on
/// `(name, kind)` — re-registering the same predicate replaces the
/// prior entry, so the test harness can drive multiple smokes that
/// re-add the same driver without leaking entries. Drivers like
/// k10temp that push multiple (vendor, device) entries under one
/// name retain all of them because the kind differs.
pub fn register(m: PciMatch) {
    {
        let mut g = REGISTRY.lock();
        if let Some(pos) = g.iter().position(|e| e.name == m.name && e.kind == m.kind) {
            g[pos] = m;
        } else {
            g.push(m);
        }
    }
    crate::pci_events::emit(crate::pci_events::PciEvent::DriversChanged);
}

/// Snapshot of currently-registered drivers. The bus crate clones
/// out of the lock so callers can iterate without holding it.
pub fn registered() -> Vec<PciMatch> {
    narf_lib::sync::tcb_vec_snapshot_pre_reserved(&REGISTRY)
}

/// Number of registered drivers — handy for tests + diagnostics.
pub fn count() -> usize {
    REGISTRY.lock().len()
}

/// Driver remove signature — the detach counterpart of
/// [`PciProbeFn`]. The driver receives the device it bound at probe
/// time and a freshly-minted authority cap, and tears the device
/// down (stop hardware, withdraw publications, release DMA). Removal
/// is best-effort and cannot fail: the device may already be gone,
/// which is precisely when this runs. Linux `pci_driver::remove`.
pub type PciRemoveFn = fn(device: BusDevice, cap: Cap<BusDeviceCap, Write>);

/// Remove hooks, keyed by the registering match's `name` (the same
/// key `register` idempotency uses). A companion registry rather
/// than a field on [`PciMatch`]: the match struct is constructed at
/// ~90 in-tree sites, and a remove hook is the rare exception — only
/// drivers with real teardown register one. A driver with several
/// match entries (e.g. NVMe's per-SKU ids plus its class backstop)
/// registers the same hook under each of its names.
static REMOVE_FNS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(&'static str, PciRemoveFn)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register (or replace) the remove hook for match `name`.
pub fn register_remove(name: &'static str, remove: PciRemoveFn) {
    let mut g = REMOVE_FNS.lock();
    if let Some(pos) = g.iter().position(|e| e.0 == name) {
        g[pos] = (name, remove);
    } else {
        g.push((name, remove));
    }
}

/// What the system is going down to when [`shutdown_bound`] runs —
/// Linux's `system_state` at `device_shutdown()` (`SYSTEM_RESTART` /
/// `SYSTEM_POWER_OFF`; NARF powers off on `SYSTEM_HALT`, so a halt
/// reports `PowerOff`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SystemState {
    Restart,
    PowerOff,
}

/// Driver shutdown signature — Linux `pci_driver::shutdown`, run once
/// per bound function before the platform resets or powers off. The
/// driver receives the device it bound at probe time, a freshly minted
/// authority cap and the target [`SystemState`] (Linux drivers read the
/// `system_state` global). It quiesces DMA and may arm wake; it must be
/// bounded and must not sleep on the scheduler.
pub type PciShutdownFn = fn(device: BusDevice, cap: Cap<BusDeviceCap, Write>, state: SystemState);

/// Shutdown hooks, keyed by match `name` like [`register_remove`]'s
/// companion registry. A match without one is shut down as a no-op
/// (Linux `pci_device_shutdown` with no `drv->shutdown`).
static SHUTDOWN_FNS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(&'static str, PciShutdownFn)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register (or replace) the shutdown hook for match `name`.
pub fn register_shutdown(name: &'static str, shutdown: PciShutdownFn) {
    let mut g = SHUTDOWN_FNS.lock();
    if let Some(pos) = g.iter().position(|e| e.0 == name) {
        g[pos] = (name, shutdown);
    } else {
        g.push((name, shutdown));
    }
}

/// One device a successful probe bound: the device as discovered
/// plus the name of the match that claimed it. Recorded by
/// `probe_all` so a later detach can route the remove hook to the
/// driver that owns the device — the bound-driver record the
/// hot-plug dispatcher clears on Detach (bus spec §9.6).
struct BoundDevice {
    device: BusDevice,
    name: &'static str,
}

static BOUND: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<BoundDevice>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Devices whose last probe failed: a driver took the device on and could
/// not start it (bus spec §9.3).
static FAILED: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<BusAddr>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Number of devices present whose driver failed to start. A decline
/// (`NotForThisDriver`), a device left alone on purpose (`NotDriven`) and a
/// device with no driver are not failures.
pub fn failed_count() -> usize {
    let failed = FAILED.lock().clone();
    devices()
        .iter()
        .filter(|device| failed.contains(&device.addr))
        .count()
}

/// Forget an earlier failure of the device at `addr`: it is about to be
/// probed again.
pub(crate) fn clear_probe_failure(addr: BusAddr) {
    FAILED.lock().retain(|failed| *failed != addr);
}

/// Record that a driver took `device` on and failed with `error`, for
/// [`failed_count`]. A walk can offer a device that is already bound, and its
/// driver then fails on it; that device works.
pub(crate) fn record_probe_failure(device: &BusDevice, error: ProbeError) {
    if matches!(error, ProbeError::NotDriven(_))
        || BOUND.lock().iter().any(|b| b.device.addr == device.addr)
    {
        return;
    }
    FAILED.lock().push(device.addr);
}

fn record_binding(device: BusDevice, name: &'static str) {
    {
        let mut g = BOUND.lock();
        if let Some(pos) = g.iter().position(|b| b.device.addr == device.addr) {
            g[pos] = BoundDevice { device, name };
        } else {
            g.push(BoundDevice { device, name });
        }
    }
    crate::pci_events::emit(crate::pci_events::PciEvent::Bound(device, name));
}

/// [`record_binding`] for the driver-core bind path
/// (`crate::pci_driver_core`).
pub(crate) fn record_bound(device: BusDevice, name: &'static str) {
    record_binding(device, name);
}

/// Whether the driver bound at `addr` can release it: a module-bound
/// function (its module `remove` runs) or a match that registered a
/// remove hook. `false` for an unbound function.
pub(crate) fn has_remove_path(addr: BusAddr) -> bool {
    if module_context_at(addr).is_some() {
        return true;
    }
    let Some(name) = BOUND
        .lock()
        .iter()
        .find(|b| b.device.addr == addr)
        .map(|b| b.name)
    else {
        return false;
    };
    REMOVE_FNS.lock().iter().any(|e| e.0 == name)
}

/// Number of devices currently recorded as bound — tests +
/// diagnostics.
pub fn bound_count() -> usize {
    BOUND.lock().len()
}

/// Snapshot of every recorded binding as `(device, driver name)`.
///
/// The filesystem's sysfs layer consumes this to publish
/// `/sys/bus/pci/drivers/<driver>/` + the per-device `driver` symlink
/// (Linux driver-core shape, `pciutils`' "Kernel driver in use" line):
/// the bus crate cannot depend on sysfs, so the snapshot — not a
/// callback into sysfs — is the publication path. The snapshot is
/// taken under the same lock as [`bound_count`]; callers that need
/// the bindings after a probe round re-read it (the Late initcall in
/// `frame` does exactly that, because early sysfs population runs
/// before `Stage::Device` probing binds anything).
pub fn bound_devices() -> Vec<(BusDevice, &'static str)> {
    narf_lib::sync::collect_pre_reserved(&BOUND, |bound| bound.as_slice(), |b| (b.device, b.name))
}

/// Detach the device at `addr`: drop its binding record and, when
/// the driver that bound it registered a remove hook, invoke the
/// hook with a freshly minted `Cap<BusDeviceCap, Write>` (the same
/// mint `probe_all` performs). Returns `true` when a binding was
/// dropped. A device whose driver registered no hook is simply
/// unbound — module-owned devices keep their own context teardown,
/// and hookless drivers have nothing to release. When the registry
/// no longer offers the device (its record is already gone), the
/// binding is still dropped but the hook cannot be minted a cap and
/// does not run; enumeration removes a device from the registry
/// only after detaching it, so the production hot-plug path always
/// mints.
///
/// Cap-gated on the registry authority, like `probe_all`: unbinding
/// drivers from hardware is a registry-wide action.
pub fn detach(authority: &Cap<BusRegistryCap, Grant>, addr: BusAddr) -> Result<bool, CapError> {
    authority.check_live()?;
    let bound = {
        let mut g = BOUND.lock();
        g.iter()
            .position(|b| b.device.addr == addr)
            .map(|pos| g.remove(pos))
    };
    let Some(bound) = bound else {
        return Ok(false);
    };
    crate::pci_enable::driver_released(addr);
    crate::pci_events::emit(crate::pci_events::PciEvent::Unbound(
        bound.device,
        bound.name,
    ));
    // A detached VMD child's remap mappings die with the binding
    // (issue #933 item 4, spec §9.7): the bridge demux must never
    // dispatch to a vector whose driver is gone. No-op for devices
    // that were never remapped.
    crate::vmd_irq::release_device(addr);
    // A module-bound function: Linux `pci_device_remove` runs the module
    // driver's own `remove` (never a built-in hook sharing its match name),
    // then the function's device context goes with the device.
    if let Some((owner, token)) = module_context_at(addr) {
        let _ = call_module_remove(owner, token);
        remove_device_ctx(token);
        park_after_detach(authority, &bound.device);
        return Ok(true);
    }
    let remove = REMOVE_FNS
        .lock()
        .iter()
        .find(|e| e.0 == bound.name)
        .map(|e| e.1);
    if let Some(remove) = remove {
        if let Ok((_handle, cap)) = claim_device_cap(authority, addr) {
            remove(bound.device, cap);
        }
    }
    park_after_detach(authority, &bound.device);
    Ok(true)
}

/// Re-park mastering and MSI/MSI-X/PME delivery after detach
/// (#4268): a detached function must not keep DMA or interrupt
/// delivery armed into a rebind, and the audit record keeps its
/// armed evidence so the re-probe gate applies again.
fn park_after_detach(authority: &Cap<BusRegistryCap, Grant>, device: &BusDevice) {
    if !matches!(device.kind, BusKind::Pcie { .. }) {
        return;
    }
    if let Ok((_, cap)) = claim_device_cap(authority, device.addr) {
        let mastering = crate::pci::park_inherited_mastering(&cap, device);
        let interrupts = crate::pci::park_inherited_interrupts(&cap, device);
        let drain = if mastering == Ok(true) {
            crate::pci::drain_inherited_dma(&cap, device)
        } else {
            crate::reset_audit::DrainVerdict::NotChecked
        };
        crate::reset_audit::record_inherited(
            device,
            mastering == Ok(true),
            interrupts == Ok(true),
            mastering.is_ok() && interrupts.is_ok(),
            drain,
        );
    }
}

/// `device_shutdown()` for bound PCI functions: every recorded binding,
/// newest first (Linux shuts devices down in reverse probe order),
/// whose match registered a shutdown hook has it invoked with the bound
/// device, a freshly minted `Cap<BusDeviceCap, Write>` (the same mint
/// as probing) and `state`. Bindings stay recorded. The binding list and
/// the hook table are copied out first, so no bus lock is held while a
/// driver runs. Returns the number of hooks run; a device the registry
/// no longer offers is skipped. Cap-gated on the registry authority.
pub fn shutdown_bound(
    authority: &Cap<BusRegistryCap, Grant>,
    state: SystemState,
) -> Result<usize, CapError> {
    authority.check_live()?;
    let bound = bound_devices();
    let hooks = SHUTDOWN_FNS.lock().clone();
    let mut ran = 0;
    for (device, name) in bound.into_iter().rev() {
        // A module-bound function runs the module's own shutdown callback
        // (the match name may be shared with a built-in driver's hook).
        if let Some((owner, token)) = module_context_at(device.addr) {
            if call_module_shutdown(owner, token, state) {
                ran += 1;
            }
            continue;
        }
        let Some(&(_, shutdown)) = hooks.iter().find(|e| e.0 == name) else {
            continue;
        };
        if let Ok((_handle, cap)) = claim_device_cap(authority, device.addr) {
            shutdown(device, cap, state);
            ran += 1;
        }
    }
    Ok(ran)
}

/// Linux attaches a newly registered PCI driver to the devices already on the
/// bus. Our modules register before Stage::Device, so replay their attachment
/// order for PCI network controllers. A ConnectX-3 Ethernet port can report
/// subclass 0x80 ("other network controller"). Keep other devices in their
/// walk slots and preserve PCI order between ports owned by the same module.
fn order_module_network_devices(devices: &mut [BusDevice], matches: &[ModuleThunk]) {
    let ports: Vec<_> = devices
        .iter_mut()
        .filter_map(|device| {
            if device.id.class >> 16 != 0x02 || !matches!(device.kind, BusKind::Pcie { .. }) {
                return None;
            }
            let module = matches
                .iter()
                .filter(|entry| entry.kind.matches(device))
                .max_by_key(|entry| entry.kind.specificity())?;
            let rank = matches.iter().position(|m| m.owner == module.owner)?;
            Some((device, rank))
        })
        .collect();
    let mut ordered: Vec<_> = ports
        .iter()
        .map(|(device, rank)| (*rank, **device))
        .collect();
    ordered.sort_by_key(|(rank, _)| *rank);
    for ((slot, _), (_, device)) in ports.into_iter().zip(ordered) {
        *slot = device;
    }
}

/// Vendor+class fallback (Linux `PCI_DEVICE(vendor, PCI_ANY_ID)` +
/// class mask): matches any device id of that vendor in the exact
/// class triple, nothing else, and ranks below an exact
/// `(vendor, device)` entry but above the bare class triple — so a
/// named HDA controller keeps its entry and only unknown functions
/// (e.g. an NVIDIA GPU's HDMI audio, class 040300) fall through.
#[cfg(feature = "kernel-test")]
fn smoke_vendor_class_match() -> narf_kernel_test::TestResult {
    let device = |vendor, id, class| {
        let addr = crate::addr::PcieAddr::new(0, 1, 0, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            kind: BusKind::Pcie {
                addr,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
            id: crate::DeviceId {
                vendor,
                device: id,
                class,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
        }
    };
    let generic = MatchKind::VendorClass {
        vendor: 0x10de,
        class: 0x04,
        subclass: 0x03,
        prog_if: 0x00,
    };
    if !generic.matches(&device(0x10de, 0x228b, 0x040300)) {
        return narf_kernel_test::TestResult::Fail("vendor+class must match any device id");
    }
    // Wrong vendor, wrong subclass, and the DSP prog-if (040380)
    // presentation all stay out.
    if generic.matches(&device(0x8086, 0x228b, 0x040300))
        || generic.matches(&device(0x10de, 0x228b, 0x040100))
        || generic.matches(&device(0x10de, 0x228b, 0x040380))
    {
        return narf_kernel_test::TestResult::Fail("vendor+class matched outside its triple");
    }
    let exact = MatchKind::VendorDevice {
        vendor: 0x10de,
        device: 0x228b,
    };
    let bare_class = MatchKind::ClassFull {
        class: 0x04,
        subclass: 0x03,
        prog_if: 0x00,
    };
    if !(exact.specificity() > generic.specificity()
        && generic.specificity() > bare_class.specificity())
    {
        return narf_kernel_test::TestResult::Fail("vendor+class specificity order is wrong");
    }
    narf_kernel_test::TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("bus", smoke_vendor_class_match);

#[cfg(feature = "kernel-test")]
fn smoke_module_network_attach_order() -> narf_kernel_test::TestResult {
    extern "C" fn probe(_: u64, _: u64) -> i32 {
        0
    }
    let driver = |owner, vendor, device| ModuleThunk {
        owner,
        kind: MatchKind::VendorDevice { vendor, device },
        name: "fixture",
        thunk: probe,
    };
    let device = |bus, vendor, id, class| {
        let addr = crate::addr::PcieAddr::new(0, bus, 0, 0);
        BusDevice {
            addr: BusAddr::Pcie(addr),
            kind: BusKind::Pcie {
                addr,
                cfg_phys: narf_memory::PhysAddr::new(0),
            },
            id: crate::DeviceId {
                vendor,
                device: id,
                class,
                subsystem_vendor: 0,
                subsystem_id: 0,
            },
        }
    };
    let mut devices = [
        device(1, 0x15b3, 0x1003, 0x028000), // ConnectX-3 in Ethernet mode
        device(2, 0x144d, 0xa808, 0x010802), // NVMe
        device(3, 0x8086, 0x100e, 0x020000), // built-in Ethernet driver
        device(5, 0x10ec, 0x8125, 0x020000), // RTL8125
        device(6, 0x10ec, 0x8126, 0x020000),
    ];
    // Module order is Realtek then mlx4. Keep PCI order within Realtek,
    // independent of the ID table, and leave NVMe and the built-in NIC in place.
    let drivers = [
        driver(10, 0x10ec, 0x8126),
        driver(10, 0x10ec, 0x8125),
        driver(11, 0x15b3, 0x1003),
    ];
    order_module_network_devices(&mut devices, &drivers);
    if devices.map(|dev| dev.id.device) != [0x8125, 0xa808, 0x100e, 0x8126, 0x1003] {
        return narf_kernel_test::TestResult::Fail("unexpected network probe order");
    }
    narf_kernel_test::TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("bus", smoke_module_network_attach_order);

/// Walk every device in the bus registry and bind a driver to it.
///
/// For each device, the matching `PciMatch` entries form a
/// candidate list ordered by specificity — highest first,
/// registration order breaking ties (bus spec §9.2). Candidates
/// are attempted in order, each with a freshly minted
/// `Cap<BusDeviceCap, Write>`: a probe returning `Ok(())` binds
/// the device; a probe returning `Err(ProbeError::NotForThisDriver)`
/// declines it, and the next-most-specific candidate is attempted
/// (bus spec §9.3); any other error is recorded via
/// `record_probe_failure` and ends the attempts for
/// that device — the driver engaged the hardware and failed, so
/// handing the same device to a second driver in the same walk
/// is not arbitrated (bus spec §9.3). Returns the count of
/// devices bound by a successful probe.
///
/// A device with no matching driver is silently skipped —
/// drivers can be loaded later, and a re-run of `probe_all`
/// will pick it up.
///
/// The walk is live with respect to the device registry: a
/// probe may append devices while the walk is running — bridge
/// drivers do this, notably Intel VMD enumerating the functions
/// behind the bridge (issue #933). Devices appended by an
/// earlier probe in the same call are attempted as a fresh batch
/// (including network module ordering) before the call returns (bus spec §9.5). Every
/// device is attempted at most once per call: the registry is
/// append-only during a walk (probes append via
/// `append_devices`; `install` is an enumeration / test-setup
/// operation), so the walked prefix never reorders.
pub fn probe_all(
    authority: &Cap<BusRegistryCap, Grant>,
) -> Result<u32, narf_capabilities::CapError> {
    authority.check_live()?;
    let drivers = registered();
    let mut devs = devices();
    order_module_network_devices(&mut devs, &MODULE_THUNKS.lock());
    if narf_io::iommu::dma_blocked() {
        // Fail-closed DMA entry: a virtio-iommu endpoint
        // (1af4:1057) is the one device that can lift `Blocked`
        // by flipping to per-domain mode, so it probes before
        // every DMA consumer that would otherwise fail its probe
        // in this walk and never be retried.
        devs.sort_by_key(|d| u8::from(!(d.id.vendor == 0x1AF4 && d.id.device == 0x1057)));
    }
    let mut bound = 0u32;

    // Index-based walk over a refreshable snapshot (bus spec
    // §9.5): when the walk catches up with the snapshot it
    // re-reads the registry once, so devices a bridge probe
    // appended mid-walk (Intel VMD children, issue #933) are
    // attempted by this same call instead of waiting for a
    // hot-plug re-run that, at boot, never comes.
    let mut idx = 0usize;
    while idx < devs.len() {
        let d = &devs[idx];
        idx += 1;
        // Candidate matches in arbitration order. `sort_by_key`
        // is stable, so equal-specificity candidates keep their
        // registration order — the pre-existing tie behaviour.
        // pci_bus_add_device: the final fixups run before a driver binds.
        crate::device_link::pci_fixup_final(d);
        clear_probe_failure(d.addr);
        let mut candidates: Vec<&PciMatch> = drivers
            .iter()
            .filter(|m| crate::pci_driver_core::matches(m, d))
            .collect();
        candidates.sort_by_key(|m| core::cmp::Reverse(m.kind.specificity()));

        for m in candidates {
            // Inherited-state reset gate (#4268): after a kexec, an
            // armed reset-first function (storage/network/display)
            // may only be probed by a reset-declared driver;
            // bus-reset declarations reset + re-park first.
            match crate::reset_audit::probe_gate(d, m.name) {
                crate::reset_audit::GateDecision::Allow => {}
                crate::reset_audit::GateDecision::Refuse => {
                    probe_refused(m.name, d);
                    continue;
                }
                crate::reset_audit::GateDecision::AllowAfterBusReset => {
                    let reset = crate::pci_reset::reset_function(authority, d);
                    let ok = reset.is_ok()
                        && claim_device_cap(authority, d.addr).is_ok_and(|(_, cap)| {
                            crate::pci::park_inherited_mastering(&cap, d).is_ok()
                                && crate::pci::park_inherited_interrupts(&cap, d).is_ok()
                        });
                    crate::reset_audit::note_bus_reset(d.addr, ok);
                    if !ok {
                        probe_refused(m.name, d);
                        continue;
                    }
                }
            }
            // Mint the per-device cap. We're inside a TCB-trusted
            // entry point (probe_all itself is cap-gated), so calling
            // claim_device_cap with our authority is the canonical
            // path. A fresh cap per attempt: a declining probe drops
            // its cap unconsumed, exactly as a failed probe did when
            // only the best match was attempted.
            let (_handle, cap) = match claim_device_cap(authority, d.addr) {
                Ok(ok) => ok,
                Err(e) => {
                    let _ = e;
                    break;
                }
            };
            // Per-device probe trace through the optional `LogHook`.
            // Off by default; the kernel-test runner / bring-up
            // path enables it via `set_probe_log` to localise hangs
            // inside an individual driver's probe.
            let _name = m.name;
            let _vid = d.id.vendor;
            let _did = d.id.device;
            if PROBE_LOG.load(core::sync::atomic::Ordering::Acquire) {
                probe_log(_name, _vid, _did, /*pre=*/ true, None);
            }
            // Registrations the probe makes belong to `d`.
            let result = {
                let _probe = crate::device_link::enter_probe(d.addr);
                // A network device is told of when its driver has set it up.
                let _setup = narf_net::iface::DriverSetup::begin();
                (m.probe)(*d, cap)
            };
            if PROBE_LOG.load(core::sync::atomic::Ordering::Acquire) {
                // NotForThisDriver = class-backstop saw a device the
                // driver isn't responsible for. Suppress the post-call
                // log line so the trace stays useful on real HW where
                // every VGA / NIC / class-matched device would otherwise
                // emit a `BadDevice`-flavour line per backstop.
                if !matches!(result, Err(ProbeError::NotForThisDriver)) {
                    let err_dbg: Option<ProbeError> = result.err();
                    probe_log(_name, _vid, _did, /*pre=*/ false, err_dbg);
                }
            }
            crate::reset_audit::note_probe(d.addr);
            match result {
                Ok(()) => {
                    record_binding(*d, m.name);
                    bound += 1;
                    break;
                }
                // Declined: return the device to the candidate
                // list and attempt the next-most-specific match.
                Err(ProbeError::NotForThisDriver) => continue,
                Err(e) => {
                    record_probe_failure(d, e);
                    break;
                }
            }
        }

        if idx == devs.len() {
            // Caught up with the snapshot: pick up anything the
            // probes above appended before declaring the walk
            // done. The registry is append-only during a walk,
            // so a longer snapshot extends the tail in registry
            // order and the walked prefix is never re-attempted;
            // a same-length one ends the walk, and a shorter one
            // (not reachable today) defensively keeps the
            // snapshot already in hand.
            let mut fresh = devices();
            if fresh.len() > devs.len() {
                order_module_network_devices(&mut fresh[idx..], &MODULE_THUNKS.lock());
                devs = fresh;
            }
        }
    }
    if bound > 0 {
        // driver_bound: a device that waits may find its provider now.
        crate::dt_match::probe_deferred();
    }
    Ok(bound)
}

// ── Per-probe trace (verbose-mode boot diagnostic) ───────────────

use core::sync::atomic::AtomicBool;

/// Optional log hook for emitting "probe: <name> [VVVV:DDDD] ..."
/// breadcrumbs. Wired up by the bring-up path (frame::bare_main)
/// when verbose tracing is on.
pub type ProbeLogHook = fn(&str);
static PROBE_LOG_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PROBE_LOG: AtomicBool = AtomicBool::new(false);

pub fn set_probe_log_hook(h: ProbeLogHook) {
    PROBE_LOG_HOOK.store(h as usize, core::sync::atomic::Ordering::Release);
}

pub fn set_probe_log(on: bool) {
    PROBE_LOG.store(on, core::sync::atomic::Ordering::Release);
}

fn probe_log(name: &str, vid: u16, did: u16, pre: bool, err: Option<ProbeError>) {
    let h = PROBE_LOG_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: `h` was stored as `ProbeLogHook as usize` via
    // `set_probe_log_hook`.
    // SAFETY: Valid memory or trusted environment
    let f: ProbeLogHook = unsafe { core::mem::transmute(h) };
    let mut buf = [0u8; 256];
    let mut w = TruncatingWriter::new(&mut buf);
    use core::fmt::Write;
    if pre {
        let _ = write!(&mut w, "probe: {} [{:04x}:{:04x}] ...", name, vid, did);
    } else {
        match err {
            None => {
                let _ = write!(&mut w, "probe: {} [{:04x}:{:04x}] -> ok", name, vid, did);
            }
            Some(e) => {
                let _ = write!(
                    &mut w,
                    "probe: {} [{:04x}:{:04x}] -> err: {:?}",
                    name, vid, did, e
                );
            }
        }
    }
    f(w.as_str());
}

/// The probe trace's line for a match the reset gate turned down, so that
/// a device without its driver has a reason in the log.
fn probe_refused(name: &str, device: &BusDevice) {
    if !PROBE_LOG.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    let h = PROBE_LOG_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: `h` was stored as `ProbeLogHook as usize` via
    // `set_probe_log_hook`.
    let f: ProbeLogHook = unsafe { core::mem::transmute(h) };
    let mut buf = [0u8; 256];
    let mut w = TruncatingWriter::new(&mut buf);
    use core::fmt::Write;
    let _ = write!(
        &mut w,
        "probe: {} [{:04x}:{:04x}] refused: armed before kexec, and not reset",
        name, device.id.vendor, device.id.device
    );
    f(w.as_str());
}

/// Print that `name` did not get `window`, and who holds it
/// (`__devm_ioremap_resource`'s "can't request region for resource").
/// `window` is what `%pR` prints: `[mem 0x...-0x...]` or `[io 0x...-0x...]`.
pub(crate) fn claim_refused(
    name: &str,
    window: core::fmt::Arguments<'_>,
    holder: narf_memory::iomem::HolderName,
) {
    let h = PROBE_LOG_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if h == 0 {
        return;
    }
    // SAFETY: `h` was stored as `ProbeLogHook as usize` via
    // `set_probe_log_hook`.
    let f: ProbeLogHook = unsafe { core::mem::transmute(h) };
    let mut buf = [0u8; 256];
    let mut w = TruncatingWriter::new(&mut buf);
    use core::fmt::Write;
    let _ = write!(&mut w, "{name}: can't claim {window}: held by {holder}");
    f(w.as_str());
}

struct TruncatingWriter<'a> {
    buf: &'a mut [u8],
    cur: usize,
}
impl<'a> TruncatingWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, cur: 0 }
    }
    fn as_str(&self) -> &str {
        // SAFETY: `cur` only advances over written ASCII via
        // `write_str`, which performs UTF-8 validation.
        // SAFETY: Valid memory or trusted environment
        unsafe { core::str::from_utf8_unchecked(&self.buf[..self.cur]) }
    }
}
impl<'a> core::fmt::Write for TruncatingWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let room = self.buf.len().saturating_sub(self.cur);
        let n = room.min(bytes.len());
        self.buf[self.cur..self.cur + n].copy_from_slice(&bytes[..n]);
        self.cur += n;
        Ok(())
    }
}

// ── Loadable-module PCI drivers ──────────────────────────────────
//
// A driver built as a `.ko` cannot be handed a `PciProbeFn`: its probe is a
// separately-compiled C-ABI thunk, and `BusDevice` / `Cap` are `repr(Rust)`
// and cannot cross an ABI boundary. So a module registers through
// `register_module_pci_driver` (reached from the kernel-ABI export
// `narf_register_pci_driver`) or registers a full PCI class match. Each
// registration records a thunk keyed by its match and installs a kernel
// trampoline. The trampoline calls the thunk with a stable device token.

/// C-ABI probe thunk a loadable module supplies. `dev_token` encodes the
/// device's bus address (see [`addr_token`]); `reserved` is 0 today. A `0`
/// return means the module bound the device; a negative errno means it did not.
pub type ModuleProbeFn = extern "C" fn(dev_token: u64, reserved: u64) -> i32;

/// Kernel-installed call gate for entering the effective isolation domain of
/// `owner` before invoking module text. `bus` deliberately knows module
/// owners only as opaque ids; the module subsystem owns the id -> domain map.
pub type ModuleProbeCallGate = fn(u64, ModuleProbeFn, u64, u64) -> i32;

/// Synchronous module callback used by the IRQ and timer-poller bridges. The
/// callback itself is never invoked from hard-IRQ context: an in-tree task
/// observes the interrupt/timer and enters module text through the call gate.
pub type ModuleCallbackFn = extern "C" fn(cookie: u64) -> i32;

/// Kernel-installed gate that pins a live module and enters its effective
/// load-time domain before calling a non-probe callback.
pub type ModuleCallbackCallGate = fn(u64, ModuleCallbackFn, u64) -> i32;

/// Module transmit callback. The frame pointer is borrowed only for the
/// duration of the call and names kernel-owned, read-only bytes.
pub type ModuleTxFn = extern "C" fn(frame: *const u8, len: usize) -> i32;

/// Transmit callback that receives the device token it was registered against.
pub type ModuleTxCtxFn = extern "C" fn(dev_token: u64, frame: *const u8, len: usize) -> i32;

/// Transmit callback that also receives the frame's offload requests
/// ([`pack_module_tx_meta`]): installed by `narf_netif_set_tx_meta_callback`
/// for an interface that advertises TX offloads.
pub type ModuleTxMetaFn =
    extern "C" fn(dev_token: u64, frame: *const u8, len: usize, meta: u64) -> i32;

/// Legacy and device-aware callbacks share the same lifecycle/domain gate.
/// `WithMeta` carries the packed `TxMeta` of the frame being sent (0 in
/// the stored registration).
#[derive(Clone, Copy, Debug)]
pub enum ModuleTxCallback {
    Metadata(extern "C" fn(u64, *const u8, usize, u64) -> i32),
    Legacy(ModuleTxFn),
    WithDevice(ModuleTxCtxFn),
    WithMeta(ModuleTxMetaFn, u64),
}

impl ModuleTxCallback {
    fn supports_metadata(self) -> bool {
        matches!(self, Self::Metadata(_) | Self::WithMeta(..))
    }

    fn accepts_metadata(self, meta: narf_net::TxMeta) -> bool {
        // `more` is an optional doorbell hint, not an offload request. A
        // legacy callback sends/queues the complete frame immediately and
        // may ignore it, just as a Linux ndo_start_xmit may ignore xmit_more.
        // Actual checksum, segmentation and VLAN work still needs a callback
        // that can receive the request; never send partial checksums as data.
        self.supports_metadata() || meta.with_more(false) == narf_net::TxMeta::plain()
    }
}

/// A `TxMeta` as the `u64` a [`ModuleTxMetaFn`] receives: bits 0..1 the L4
/// checksum (0 none, 1 TCP, 2 UDP, 3 SCTP), bit 2 `more`, bits 16..31 the
/// TSO MSS (0 none), bit 32 a VLAN tag to insert, bits 48..63 its TCI.
pub fn pack_module_tx_meta(meta: &narf_net::TxMeta) -> u64 {
    let csum = match meta.csum_l4 {
        None => 0u64,
        Some(narf_net::L4CsumKind::Tcp) => 1,
        Some(narf_net::L4CsumKind::Udp) => 2,
        Some(narf_net::L4CsumKind::Sctp) => 3,
    };
    let mut packed = csum | (u64::from(meta.more) << 2);
    packed |= u64::from(meta.tso_mss.unwrap_or(0)) << 16;
    if let Some(tci) = meta.vlan_tag {
        packed |= (1 << 32) | (u64::from(tci) << 48);
    }
    packed
}

/// Domain/lifecycle gate for network-stack transmit callbacks.
pub type ModuleTxCallGate = fn(u64, ModuleTxCallback, u64, &[u8], narf_net::TxMeta) -> i32;

/// Wireless control-plane event callback. The native cfg80211 stack delivers
/// scan/connect/key requests to a loadable Wi-Fi frontend through this
/// per-session callback (family `WIFI`) instead of tunnelling them
/// through the netif `tx_callback`. `dev_token` is the device token the
/// session was opened against; `event` is one of the
/// `narf_wireless::module_host` event ids; `payload` names kernel-owned,
/// read-only bytes borrowed only for the duration of the call. The callback
/// itself is never invoked from hard-IRQ context: an in-tree task enters
/// module text through the call gate, exactly like the transmit callback.
pub type ModuleWirelessEventFn =
    extern "C" fn(dev_token: u64, event: u32, payload: *const u8, len: usize) -> i32;

/// Domain/lifecycle gate for wireless control-plane event callbacks.
pub type ModuleWirelessEventCallGate = fn(u64, ModuleWirelessEventFn, u64, u32, &[u8]) -> i32;

static MODULE_PROBE_CALL_GATE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static MODULE_CALLBACK_CALL_GATE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static MODULE_TX_CALL_GATE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static MODULE_WIRELESS_EVENT_CALL_GATE: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the module subsystem's probe call gate. Idempotent; boot and test
/// reset paths may publish the same function repeatedly.
pub fn set_module_probe_call_gate(gate: ModuleProbeCallGate) {
    MODULE_PROBE_CALL_GATE.store(gate as usize, core::sync::atomic::Ordering::Release);
}

/// Install the module subsystem's task-context callback gate. Idempotent for
/// the same reason as [`set_module_probe_call_gate`].
pub fn set_module_callback_call_gate(gate: ModuleCallbackCallGate) {
    MODULE_CALLBACK_CALL_GATE.store(gate as usize, core::sync::atomic::Ordering::Release);
}

/// Install the module subsystem's network transmit call gate.
pub fn set_module_tx_call_gate(gate: ModuleTxCallGate) {
    MODULE_TX_CALL_GATE.store(gate as usize, core::sync::atomic::Ordering::Release);
}

/// Install the module subsystem's wireless control-plane event call gate.
/// Idempotent for the same reason as [`set_module_probe_call_gate`].
pub fn set_module_wireless_event_call_gate(gate: ModuleWirelessEventCallGate) {
    MODULE_WIRELESS_EVENT_CALL_GATE.store(gate as usize, core::sync::atomic::Ordering::Release);
}

pub(crate) fn call_module_probe(
    owner: u64,
    thunk: ModuleProbeFn,
    dev_token: u64,
    reserved: u64,
) -> i32 {
    let gate = MODULE_PROBE_CALL_GATE.load(core::sync::atomic::Ordering::Acquire);
    if gate == 0 {
        return -19; // -ENODEV: never execute module text without its gate.
    }
    // SAFETY: only `set_module_probe_call_gate` writes this atomic and it
    // stores exactly a `ModuleProbeCallGate` function address.
    let gate: ModuleProbeCallGate = unsafe { core::mem::transmute(gate) };
    let _setup = narf_net::iface::DriverSetup::begin();
    gate(owner, thunk, dev_token, reserved)
}

/// Told `(owner, token)` whenever a module's device context, PCI or USB,
/// is retired: unplug, reprobe, declined probe or unload. Sinks living
/// outside the bus (module block disks in `narf-modules`) withdraw what
/// they published for that device. Runs outside every context lock.
pub type ModuleContextRetiredHook = fn(owner: u64, token: u64);

static MODULE_CONTEXT_RETIRED_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the module-context retirement hook (the module subsystem does).
pub fn set_module_context_retired_hook(hook: ModuleContextRetiredHook) {
    MODULE_CONTEXT_RETIRED_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// `pci_driver.shutdown` of a module-bound function: told `(owner, token)`
/// and the target state by [`shutdown_bound`]; `true` when the module had
/// a shutdown callback for it. Runs outside every context lock.
pub type ModuleShutdownHook = fn(owner: u64, token: u64, state: SystemState) -> bool;

static MODULE_SHUTDOWN_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the module shutdown hook (the module subsystem does).
pub fn set_module_shutdown_hook(hook: ModuleShutdownHook) {
    MODULE_SHUTDOWN_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// `pci_driver.remove` of a module-bound function: told `(owner, token)` by
/// [`detach`] (Linux `pci_device_remove` → `drv->remove(pci_dev)`) before
/// the function's device context is retired; `true` when the module had a
/// remove callback for it. Runs outside every context lock.
pub type ModuleRemoveHook = fn(owner: u64, token: u64) -> bool;

static MODULE_REMOVE_HOOK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the module remove hook (the module subsystem does).
pub fn set_module_remove_hook(hook: ModuleRemoveHook) {
    MODULE_REMOVE_HOOK.store(hook as usize, core::sync::atomic::Ordering::Release);
}

/// Run the module remove hook for a module-bound function.
fn call_module_remove(owner: u64, token: u64) -> bool {
    let hook = MODULE_REMOVE_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        return false;
    }
    // SAFETY: only `set_module_remove_hook` stores here, and it stores a
    // `ModuleRemoveHook` address.
    let hook: ModuleRemoveHook = unsafe { core::mem::transmute(hook) };
    hook(owner, token)
}

/// The module context bound to `addr`, as `(owner, token)`.
fn module_context_at(addr: BusAddr) -> Option<(u64, u64)> {
    DEVICE_CTXS
        .lock()
        .iter()
        .find(|c| c.device.addr == addr)
        .map(|c| (c.owner, c.token))
}

/// Run the module shutdown hook for a module-bound function.
fn call_module_shutdown(owner: u64, token: u64, state: SystemState) -> bool {
    let hook = MODULE_SHUTDOWN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        return false;
    }
    // SAFETY: only `set_module_shutdown_hook` stores here, and it stores a
    // `ModuleShutdownHook` address.
    let hook: ModuleShutdownHook = unsafe { core::mem::transmute(hook) };
    hook(owner, token, state)
}

/// Report a retired module device context to the installed hook, if any.
pub fn module_context_retired(owner: u64, token: u64) {
    let hook = MODULE_CONTEXT_RETIRED_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_module_context_retired_hook` stores here, and it
        // stores a `ModuleContextRetiredHook` address.
        let hook: ModuleContextRetiredHook = unsafe { core::mem::transmute(hook) };
        hook(owner, token);
    }
}

pub(crate) fn call_module_callback(owner: u64, callback: ModuleCallbackFn, cookie: u64) -> i32 {
    let gate = MODULE_CALLBACK_CALL_GATE.load(core::sync::atomic::Ordering::Acquire);
    if gate == 0 {
        return -19;
    }
    // SAFETY: only `set_module_callback_call_gate` writes this atomic and it
    // stores exactly a `ModuleCallbackCallGate` function address.
    let gate: ModuleCallbackCallGate = unsafe { core::mem::transmute(gate) };
    gate(owner, callback, cookie)
}

/// Deliver one wireless control-plane event to a loadable frontend through
/// the installed call gate. `pub` (unlike `call_module_tx`) because the
/// caller lives outside `bus`: the native wireless family host in
/// `narf-wireless` owns the session and its stored callback. Returns
/// `-ENODEV` when no gate is installed; the gate itself pins the live module
/// and enters its effective domain, so a retired module is never entered.
pub fn call_module_wireless_event(
    owner: u64,
    callback: ModuleWirelessEventFn,
    token: u64,
    event: u32,
    payload: &[u8],
) -> i32 {
    let gate = MODULE_WIRELESS_EVENT_CALL_GATE.load(core::sync::atomic::Ordering::Acquire);
    if gate == 0 {
        return -19;
    }
    // SAFETY: only `set_module_wireless_event_call_gate` writes this atomic
    // and it stores exactly a `ModuleWirelessEventCallGate` function address.
    let gate: ModuleWirelessEventCallGate = unsafe { core::mem::transmute(gate) };
    gate(owner, callback, token, event, payload)
}

fn call_module_tx(
    owner: u64,
    callback: ModuleTxCallback,
    token: u64,
    frame: &[u8],
    meta: narf_net::TxMeta,
) -> i32 {
    let callback = match callback {
        ModuleTxCallback::WithMeta(f, _) => {
            ModuleTxCallback::WithMeta(f, pack_module_tx_meta(&meta))
        }
        other => other,
    };
    let gate = MODULE_TX_CALL_GATE.load(core::sync::atomic::Ordering::Acquire);
    if gate == 0 {
        return -19;
    }
    // SAFETY: only `set_module_tx_call_gate` writes this atomic and stores a
    // `ModuleTxCallGate` function address.
    let gate: ModuleTxCallGate = unsafe { core::mem::transmute(gate) };
    gate(owner, callback, token, frame, meta)
}

struct ModuleThunk {
    owner: u64,
    name: &'static str,
    kind: MatchKind,
    thunk: ModuleProbeFn,
}

static MODULE_THUNKS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<ModuleThunk>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Whether an explicitly loaded module registered this exact PCI match.
/// Permanent host engines can decline their ordinary built-in match before
/// binding so the module frontend reaches the same real native engine. This
/// does not detach or transfer an already bound device.
pub fn module_pci_driver_registered(vendor: u16, device: u16) -> bool {
    MODULE_THUNKS
        .lock()
        .iter()
        .any(|entry| entry.kind == MatchKind::VendorDevice { vendor, device })
}

/// Kernel-owned intern table for module-supplied driver names. A module's
/// `.rodata` is unmapped on unload, so a `&str` borrowed from it cannot be
/// stored `'static` in the registry; interning copies it into a kernel-owned
/// allocation that outlives the module. Dedups so repeated registrations of
/// the same name don't grow the table without bound.
static INTERNED_NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub(crate) fn intern_name(name: &str) -> &'static str {
    let mut g = INTERNED_NAMES.lock();
    if let Some(found) = g.iter().copied().find(|n| *n == name) {
        return found;
    }
    let leaked: &'static str = crate::leak_tcb_str(name);
    g.push(leaked);
    leaked
}

/// Encode a bus address into a stable 64-bit device token for the module ABI.
/// PCIe packs segment/bus/device/function; MMIO passes its physical base.
/// Opaque to the module today.
fn addr_token(addr: crate::addr::BusAddr) -> u64 {
    match addr {
        crate::addr::BusAddr::Pcie(a) => {
            ((a.segment as u64) << 24)
                | ((a.bus as u64) << 16)
                | ((a.device as u64) << 8)
                | (a.function as u64)
        }
        crate::addr::BusAddr::Mmio(p) => p.raw(),
    }
}

// ── Device datapath context (datapath C-ABI, Stages 0–4) ─────────────
//
// For the module's probe to actually DRIVE the device (not just register), the
// kernel keeps the rich objects — the per-device `Cap<BusDeviceCap, Write>` and
// the mapped BAR `MmioRegion`s — and hands the module only opaque `u64`
// handles. Every datapath export (below) looks the context up by the device
// token, re-validates the cap by using it, and performs the hardware op in the
// kernel. The module never holds a kernel pointer or a `repr(Rust)` object.
//
// The context is installed by the trampoline before the module's probe runs
// and removed if the probe declines; on success it persists (the module now
// owns the device) until unload tears it down.
struct DeviceCtx {
    owner: u64,
    token: u64,
    device: BusDevice,
    /// The per-device authority minted for the probe. Held so every datapath
    /// op can go through the cap-gated `bus::pci` / `bus::bar` entry points.
    cap: Cap<BusDeviceCap, Write>,
    /// Mapped BARs; the module refers to them by 1-based handle (index + 1).
    bars: narf_lib::tcb_arena::TcbVec<crate::bar::MmioRegion>,
    /// Coherent DMA buffers retained behind revocable capabilities. Slots stay
    /// stable for the lifetime of the context and are never reused, so a
    /// handle remains stale after free instead of aliasing a later allocation.
    dmabufs: narf_lib::tcb_arena::TcbVec<Option<Cap<narf_io::DmaBuffer, Write>>>,
    retain_dma_on_teardown: bool,
    power: Option<narf_lib::tcb_arena::TcbArc<crate::pci::device_power::DevicePower>>,
    saved_msix: Option<crate::msix::MsixSavedState>,
    power_parked: bool,
    /// MSI-X objects remain kernel-owned; modules see only bounded vector
    /// numbers and callback cookies.
    msix: Option<crate::msix::MsixTable>,
    /// Plain multi-message MSI, programmed by `module_msi_enable`. Exclusive
    /// with `msix`; its vectors are in `irqs` like MSI-X claims.
    msi: Option<crate::msi::MsiConfig>,
    irqs: narf_lib::tcb_arena::TcbVec<ModuleIrq>,
    /// At most one periodic poller per device. A unique id prevents a task
    /// from an old registration from matching a replacement.
    poller: Option<ModulePoller>,
    net_iface: Option<ModuleNetIface>,
    next_callback_id: u64,
    callback_invocations: u64,
    callback_failures: u64,
    net_tx_callbacks: u64,
    net_tx_failures: u64,
    net_rx_frames: u64,
    /// Command-register bits enabled through this context. Teardown clears
    /// them before dropping the device capability.
    enabled_bits: u16,
    /// Devicetree node identity for a DT platform context (`module_dt`);
    /// `None` for PCI/USB-shaped contexts. The node's first `reg` window
    /// is pre-mapped as BAR handle 1, so every MMIO/DMA/netif/poller
    /// export works on a DT token exactly as on a PCI token.
    dt: Option<DtCtxInfo>,
    /// The register window of `dt`, held until the context is torn down.
    _window: Option<crate::bar::MmioClaim>,
}

/// What a module DT context remembers about its node: enough to answer
/// `narf_dt_property` / `narf_dt_phandle_property` / `narf_dt_phandle`
/// without handing the module the blob. The blob is `'static` by the
/// DT probe contract (boot DTB in reserved RAM, or a leaked fixture).
#[derive(Clone, Debug)]
pub struct DtCtxInfo {
    pub blob: &'static [u8],
    pub path: narf_lib::tcb_arena::TcbString,
    pub compatible: &'static str,
    pub phandle: u32,
    pub reg_phys: u64,
    pub reg_len: u64,
    /// Kernel VA of the ioremapped `reg` window (BAR handle 1's
    /// mapping); filled by `install_dt_device_ctx`, 0 before.
    pub reg_virt: u64,
}

#[derive(Copy, Clone)]
struct ModuleIrq {
    table_idx: u16,
    vector: u8,
    callback: Option<ModuleCallbackFn>,
    cookie: u64,
    callback_id: u64,
    mask: Option<(u64, u64)>,
}

#[derive(Copy, Clone)]
struct ModulePoller {
    callback: ModuleCallbackFn,
    cookie: u64,
    callback_id: u64,
}

struct ModuleNetIface {
    name: narf_lib::tcb_arena::TcbString,
    /// What the module calls the interface: the ifindex that it was registered with.
    /// The device may have another one since, after a move between namespaces.
    ifindex: u32,
    tx_callback: ModuleTxCallback,
    tx_queue: Option<narf_lib::tcb_arena::TcbArc<module_tx::ModuleTxQueue>>,
    rx_drain: Option<ModuleCallbackFn>,
}

const MODULE_IRQ_HANDLER_NAME: &str = "module-msix";

fn module_irq_claim_stub(cookie: u64) -> narf_interrupts::IrqStatus {
    // No module text in hard IRQ context. Optional validated device-mask
    // writes suppress further interrupts until the task finishes its budget.
    let Some(vector) = narf_lib::context::current_irq_vector() else {
        return narf_interrupts::IrqStatus::None;
    };
    let contexts = DEVICE_CTXS.lock();
    if let Some(ctx) = contexts
        .iter()
        .find(|ctx| ctx.token == cookie && !ctx.power_parked)
    {
        for irq in ctx.irqs.iter().filter(|irq| irq.vector == vector) {
            if let Some((bar, offset)) = irq.mask {
                if let Some(mmio) = ctx.bars.get(bar as usize - 1) {
                    let _ = ctx.cap.invoke(DeviceOp(|| {
                        // SAFETY: mask registration validated this live BAR/range.
                        unsafe {
                            mmio.write32(offset, 0);
                        }
                    }));
                }
            }
        }
    }
    narf_interrupts::IrqStatus::Handled
}

/// The hard half of a module's interrupt on the device behind `token`.
///
/// Its domain is FRAME, not the module's: the module's own handler is not
/// called from it, but later from the poller, which is a task inside the
/// module's call gate. What the hard half reads (`DEVICE_CTXS`, the BARs and
/// vectors of a context) is in TCB memory, which every handler scope reaches,
/// and its one write goes to a device register. A module's domain would only
/// add the module's memory to what an interrupt can touch.
fn module_irq_action(token: u64) -> narf_interrupts::IrqAction {
    narf_interrupts::IrqAction {
        name: MODULE_IRQ_HANDLER_NAME,
        cookie: token,
        handler: module_irq_claim_stub,
        domain: narf_lib::id::DomainId::FRAME,
    }
}

struct DeviceOp<F>(F);

impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for DeviceOp<F> {
    type Output = T;

    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

struct DmaOp<F>(F);

impl<F: FnOnce(&narf_io::DmaBuffer) -> T, T> CapOp<narf_io::DmaBuffer, Write> for DmaOp<F> {
    type Output = T;

    fn execute(self, cap: &Cap<narf_io::DmaBuffer, Write>) -> Result<Self::Output, CapError> {
        let buffer = narf_io::resolve(cap.slot().index).ok_or(CapError::Revoked)?;
        Ok((self.0)(&buffer))
    }
}

static DEVICE_CTXS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<DeviceCtx>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

#[path = "module_wireless_tests.rs"]
mod module_wireless_tests;

#[cfg(feature = "kernel-test")]
#[path = "module_probe_tests.rs"]
mod module_probe_tests;

#[cfg(feature = "kernel-test")]
#[path = "module_pci_ext_tests.rs"]
mod module_pci_ext_tests;

#[cfg(feature = "kernel-test")]
#[path = "module_dt_tests.rs"]
mod module_dt_tests;

fn install_device_ctx(owner: u64, token: u64, device: BusDevice, cap: Cap<BusDeviceCap, Write>) {
    // A reprobe replaces the old ownership record only after disabling the
    // command bits it enabled.
    remove_device_ctx(token);
    let mut g = DEVICE_CTXS.lock();
    g.push(DeviceCtx {
        owner,
        token,
        device,
        cap,
        bars: narf_lib::tcb_arena::TcbVec::new(),
        dmabufs: narf_lib::tcb_arena::TcbVec::new(),
        retain_dma_on_teardown: false,
        power: None,
        saved_msix: None,
        power_parked: false,
        msix: None,
        msi: None,
        irqs: narf_lib::tcb_arena::TcbVec::new(),
        poller: None,
        net_iface: None,
        next_callback_id: 1,
        callback_invocations: 0,
        callback_failures: 0,
        net_tx_callbacks: 0,
        net_tx_failures: 0,
        net_rx_frames: 0,
        enabled_bits: 0,
        dt: None,
        _window: None,
    });
}

/// Install the datapath context for a module DT probe: mint the device
/// cap, ioremap the node's first `reg` window as BAR handle 1, and
/// return the opaque token the probe receives (the translated `reg`
/// base, the `BusAddr::Mmio` token encoding). `None` when the node has
/// no translatable `reg`, the window is empty/oversized, or the
/// ioremap fails — the caller declines the node rather than handing
/// the module a token no export accepts.
///
/// The cap mint is the DT analogue of `claim_device_cap`'s: the claim
/// is the DT-match registry's exclusive binding of this node to this
/// compatible (a node binds at most once), checked by the caller
/// before this runs. No registry entry exists for a DT node, so there
/// is no `claim_device` step to consult.
pub fn install_dt_device_ctx(owner: u64, info: DtCtxInfo) -> Option<u64> {
    if info.reg_len == 0 || info.reg_len > 16 * 1024 * 1024 {
        return None;
    }
    let token = info.reg_phys;
    // A reprobe replaces the old record, which still holds the window.
    remove_device_ctx(token);
    // SAFETY: the DT node is this driver's exclusive claim (the bus
    // DT-match registry binds a node at most once) and `reg` is the
    // firmware-described register window, translated by the caller.
    let window =
        unsafe { crate::claim_mmio(info.reg_phys, info.reg_len, info.path.as_str()) }.ok()?;
    let region = window.region();
    let device = BusDevice {
        addr: BusAddr::Mmio(narf_memory::PhysAddr::new(info.reg_phys)),
        id: crate::device::DeviceId {
            vendor: 0,
            device: 0,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::DtPlatform {
            base: narf_memory::PhysAddr::new(info.reg_phys),
            len: info.reg_len,
        },
    };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    install_device_ctx(owner, token, device, cap);
    let mut g = DEVICE_CTXS.lock();
    let ctx = g
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)?;
    ctx.bars.push(region);
    let mut info = info;
    info.reg_virt = region.virt;
    ctx.dt = Some(info);
    ctx._window = Some(window);
    Some(token)
}

/// The DT identity of a module-owned context, if it is a DT context.
pub fn module_dt_info(owner: u64, token: u64) -> Option<DtCtxInfo> {
    let g = DEVICE_CTXS.lock();
    let ctx = g.iter().find(|c| c.owner == owner && c.token == token)?;
    if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
        return None;
    }
    ctx.dt.clone()
}

/// Raw bytes of property `name` on the context's DT node (Linux
/// `of_get_property`). `None` for a non-DT/foreign context or an
/// absent property.
pub fn module_dt_property(owner: u64, token: u64, name: &str) -> Option<Vec<u8>> {
    let info = module_dt_info(owner, token)?;
    dt_node_property(info.blob, &info.path, name)
}

/// Raw bytes of property `name` on the node at `path` in `blob`.
pub fn dt_node_property(blob: &[u8], path: &str, name: &str) -> Option<Vec<u8>> {
    let mut out = None;
    narf_firmware_fdt::walk_with_cells(blob, |p, props, _| {
        if out.is_some() {
            return;
        }
        let mut full = String::new();
        for i in 0..p.depth() as usize {
            full.push('/');
            full.push_str(p.segment(i).unwrap_or(""));
        }
        if full != path {
            return;
        }
        for (n, v) in props {
            if n == name {
                out = Some(Vec::from(v));
            }
        }
    });
    out
}

/// Raw bytes of property `name` on the node the context's
/// `handle_name` property references by phandle (its first cell) —
/// e.g. `phy-handle` → the PHY node's `reg`, `clocks` → the clock
/// provider's `#clock-cells`. The module can only reach nodes its
/// own node references, never an arbitrary phandle.
pub fn module_dt_phandle_property(
    owner: u64,
    token: u64,
    handle_name: &str,
    name: &str,
) -> Option<Vec<u8>> {
    let info = module_dt_info(owner, token)?;
    let handle = dt_node_property(info.blob, &info.path, handle_name)?;
    let phandle = u32::from_be_bytes([
        *handle.first()?,
        *handle.get(1)?,
        *handle.get(2)?,
        *handle.get(3)?,
    ]);
    if phandle == 0 {
        return None;
    }
    let mut out = None;
    narf_firmware_fdt::for_phandle(info.blob, phandle, |_, props, _| {
        for (n, v) in props {
            if n == name {
                out = Some(Vec::from(v));
            }
        }
    });
    out
}

/// Tear down every DT context owned by one module (unload backstop;
/// the PCI unregister path tears down all of an owner's contexts,
/// this one only the DT ones so a module holding both kinds loses
/// each through its own registry).
pub fn remove_module_dt_contexts(owner: u64) {
    let contexts = {
        let mut all = DEVICE_CTXS.lock();
        let mut owned = Vec::new();
        let mut idx = 0;
        while idx < all.len() {
            if all[idx].owner == owner && all[idx].dt.is_some() {
                owned.push(all.remove(idx));
            } else {
                idx += 1;
            }
        }
        owned
    };
    for ctx in contexts {
        teardown_device_ctx(ctx);
    }
}

/// Remove one DT context by token (a declined module probe).
pub fn remove_dt_device_ctx(token: u64) {
    remove_device_ctx(token);
}

fn remove_device_ctx(token: u64) {
    let removed = {
        let mut g = DEVICE_CTXS.lock();
        g.iter()
            .position(|c| c.token == token)
            .map(|idx| g.remove(idx))
    };
    if let Some(ctx) = removed {
        teardown_device_ctx(ctx);
    }
}

fn teardown_device_ctx(mut ctx: DeviceCtx) {
    // Sinks outside the bus (module disks) go first: a request still
    // running copies through this context's DMA buffers.
    module_context_retired(ctx.owner, ctx.token);
    // A wireless host retains its native futures/DMA independently of module
    // text. Withdraw it while the original probe authority is still current.
    crate::module_wireless::retire_device(ctx.owner, ctx.token);
    // A monitor token is bound to this owner's netdev: drop it with the
    // device, so no handle outlives the interface it published for.
    MONITOR_TOKENS
        .lock()
        .retain(|entry| entry.owner != ctx.owner);
    if let Some(iface) = ctx.net_iface.take() {
        if let Some(queue) = iface.tx_queue {
            queue.reset(false);
        }
        let _ = narf_net::iface::unregister(&iface.name);
    }
    // Stop new MSI-X delivery before detaching handlers. The module lifecycle
    // gate has already rejected new callbacks when unload reaches here.
    if let Some(msix) = ctx.msix.as_mut() {
        for irq in &ctx.irqs {
            // SAFETY: this context exclusively owns the table and the index
            // was allocated from this exact table.
            let _ = unsafe { msix.mask_vector(irq.table_idx) };
        }
        // SAFETY: same exclusive config-space ownership; every allocated
        // entry was function-masked above.
        unsafe { msix.disable() };
    }
    if let Some(cfg) = ctx.msi.as_ref() {
        // Stop plain-MSI delivery before detaching the block's handlers.
        // SAFETY: the context exclusively owns this function's config space.
        let _ = ctx
            .cap
            .invoke(DeviceOp(|| unsafe { crate::msi::disable(cfg) }));
    }
    if ctx.enabled_bits != 0 {
        // Best effort: a revoked cap already prevents further access, which
        // is precisely when clearing config space is no longer possible.
        let _ = ctx.cap.invoke(DeviceOp(|| {
            crate::pci::clear_command(&ctx.cap, &ctx.device, ctx.enabled_bits)
        }));
    }
    for irq in &ctx.irqs {
        narf_interrupts::disable_irq(irq.vector);
        let _ = narf_interrupts::remove_handler(irq.vector, MODULE_IRQ_HANDLER_NAME, ctx.token);
        narf_interrupts::synchronize_irq(irq.vector);
        let _ = narf_interrupts::vector::free(irq.vector);
    }
    // Bus mastering and MSI-X are off before backing frames are returned.
    // Full DMA-ring teardown must additionally drain device-owned descriptors
    // once a module begins submitting them to hardware.
    for cap in ctx.dmabufs.iter().flatten().copied() {
        if !ctx.retain_dma_on_teardown {
            narf_io::unregister(cap);
        }
    }
    // Epoch revocation invalidates every copied token retained after this
    // device context is removed.
    ctx.cap.revoke();
}

/// Retain coherent allocations when a module cannot prove terminal DMA
/// completion. Set before posting addresses; clear only after a hardware
/// drain/reset. Retained registry objects outlive context revocation.
pub fn module_dma_retain_on_teardown(owner: u64, token: u64, retain: bool) -> i32 {
    let mut contexts = DEVICE_CTXS.lock();
    let Some(ctx) = contexts
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)
    else {
        return -19;
    };
    if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
        return -19;
    }
    ctx.retain_dma_on_teardown = retain;
    0
}

/// Borrow the existing module probe grant; this never claims another device
/// or manufactures authority from an address. Service adapters retain this
/// exact revocable cap and invoke it again before each operation/publication.
pub(crate) fn module_device_authority(
    owner: u64,
    token: u64,
) -> Result<(BusDevice, Cap<BusDeviceCap, Write>), i32> {
    let (device, cap) = {
        let contexts = DEVICE_CTXS.lock();
        let ctx = contexts
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
            .ok_or(-19)?;
        (ctx.device, ctx.cap)
    };
    cap.invoke(DeviceOp(|| ())).map_err(|_| -19)?;
    Ok((device, cap))
}

/// Non-reentrant copy publication only. Hold context presence and its exact
/// current probe grant through the copy; never call a host or module callback
/// from `publish`. Device removal cannot interleave this terminal copy.
pub fn module_device_publish<T>(
    owner: u64,
    token: u64,
    expected: Cap<BusDeviceCap, Write>,
    publish: impl FnOnce() -> T,
) -> Result<T, i32> {
    let contexts = DEVICE_CTXS.lock();
    let ctx = contexts
        .iter()
        .find(|ctx| ctx.owner == owner && ctx.token == token && ctx.cap.slot() == expected.slot())
        .ok_or(-19)?;
    ctx.cap.invoke(DeviceOp(publish)).map_err(|_| -19)
}

/// Claim/reset a fresh ConnectX-3 PF while retaining kernel-owned PCI state.
pub fn module_mlx4_reset(owner: u64, token: u64, resuming: bool) -> i32 {
    let (device, cap) = {
        let contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter()
            .find(|c| c.owner == owner && c.token == token)
        else {
            return -19;
        };
        let live = !ctx.bars.is_empty()
            || !ctx.dmabufs.is_empty()
            || ctx.msix.is_some()
            || ctx.poller.is_some()
            || ctx.net_iface.is_some();
        if live && !resuming {
            return -16;
        }
        (ctx.device, ctx.cap)
    };
    match crate::mlx4_reset::reset_pf(&cap, &device) {
        Ok(()) => 0,
        Err(_) => -5,
    }
}

/// Normalize a fresh module context before its initial BAR/DMA setup.
pub fn module_pci_prepare_probe(owner: u64, token: u64) -> i32 {
    let (device, cap) = {
        let contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter()
            .find(|c| c.owner == owner && c.token == token)
        else {
            return -19;
        };
        // Initial probe only. A live module owner must use its own stop /
        // recovery sequence, not park an active context through this entry.
        if !ctx.bars.is_empty()
            || !ctx.dmabufs.is_empty()
            || ctx.msix.is_some()
            || ctx.poller.is_some()
            || ctx.net_iface.is_some()
        {
            return -16;
        }
        (ctx.device, ctx.cap)
    };
    // D0 transition waits must not retain DEVICE_CTXS's IRQ spinlock.
    match cap.invoke(DeviceOp(|| {
        crate::pci::prepare_memory_probe(&cap, &device)?;
        // This opt-in preparation is for the kernel's cached coherent DMA
        // allocations. Preserve other PCIe controls and RW1C Device Status.
        // SAFETY: the exact current function invocation encloses this walk.
        let express = match unsafe { crate::pci_cap::find_cap(&device, 0x10) } {
            Ok(capability) => capability,
            Err(crate::pci_cap::CapError::NoCapList) => None,
            Err(_) => return Err(crate::pci::PciError::NotReady),
        };
        if let Some(express) = express {
            if !(0x40..=0xf4).contains(&express) || express % 4 != 0 {
                return Err(crate::pci::PciError::NotReady);
            }
            let offset = (express + 8) as u16;
            let before = crate::pci::read_config32(&cap, &device, offset)?;
            if before == u32::MAX {
                return Err(crate::pci::PciError::NotReady);
            }
            let wanted = before as u16 & !0x0800;
            if wanted != before as u16 {
                crate::pci::write_config32(&cap, &device, offset, u32::from(wanted))?;
            }
            let after = crate::pci::read_config32(&cap, &device, offset)?;
            if after == u32::MAX || after as u16 != wanted {
                return Err(crate::pci::PciError::NotReady);
            }
        }
        Ok::<_, crate::pci::PciError>(())
    })) {
        Ok(Ok(())) => 0,
        _ => -5,
    }
}

/// Whether `owner` holds a probe context for `token` whose device cap still
/// validates. Subsystem sinks that live outside the bus (the module block
/// sink in `narf-modules`) gate registration on it.
pub fn module_device_live(owner: u64, token: u64) -> bool {
    let cap = {
        let g = DEVICE_CTXS.lock();
        match g.iter().find(|c| c.owner == owner && c.token == token) {
            Some(ctx) => ctx.cap,
            None => return false,
        }
    };
    cap.invoke(DeviceOp(|| ())).is_ok()
}

/// Enable PCI command bits through the module's current device authority.
pub fn module_pci_enable(owner: u64, token: u64, bits: u16) -> i32 {
    if bits & crate::pci::cmd::BUS_MASTER != 0 {
        if let Err(error) = module_prepare_bus_master(owner, token) {
            return error;
        }
    }
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return -19; // -ENODEV
    };
    match ctx.cap.invoke(DeviceOp(|| {
        crate::pci::set_command(&ctx.cap, &ctx.device, bits)?;
        let command = crate::pci::read_command(&ctx.cap, &ctx.device)?;
        if command == u16::MAX || command & bits != bits {
            return Err(crate::pci::PciError::NotReady);
        }
        Ok(())
    })) {
        Ok(Ok(_)) => {
            ctx.enabled_bits |= bits;
            0
        }
        _ => -5, // -EIO
    }
}

/// Attach outside DEVICE_CTXS: domain construction may allocate page tables
/// and wait for IOMMU invalidation. The caller revalidates its live grant
/// under that lock before changing the PCI command register.
fn module_prepare_bus_master(owner: u64, token: u64) -> Result<(), i32> {
    let (device, _) = module_device_authority(owner, token)?;
    crate::dma::configure(&device).map_err(|_| -5)?;
    Ok(())
}

// ── PCI command register read/clear (mt76.ko) ───────────────────────────

/// Command bits [`module_pci_command`] may change: memory decode, bus
/// mastering and the INTx disable. I/O decode, SERR, parity and the rest stay
/// the kernel's.
const MODULE_COMMAND_BITS: u16 =
    crate::pci::cmd::MEM_SPACE | crate::pci::cmd::BUS_MASTER | crate::pci::cmd::INTX_DISABLE;

/// Clear, then set, command bits of a module-owned function and return the
/// register read back (`clear = set = 0` only reads it). A driver whose
/// stop/reset sequence must prove bus mastering is off (Linux
/// `pci_clear_master`, then reading `PCI_COMMAND`) needs both the clear and
/// the read, which [`module_pci_enable`] lacks. Bits outside
/// [`MODULE_COMMAND_BITS`] are refused with `-EINVAL`. Reached from
/// `narf_pci_command`.
pub fn module_pci_command(owner: u64, token: u64, clear: u16, set: u16) -> Result<u16, i32> {
    if (clear | set) & !MODULE_COMMAND_BITS != 0 || clear & set != 0 {
        return Err(-22);
    }
    if set & crate::pci::cmd::BUS_MASTER != 0 {
        module_prepare_bus_master(owner, token)?;
    }
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return Err(-19);
    };
    if !matches!(ctx.device.addr, BusAddr::Pcie(_)) {
        return Err(-95);
    }
    let result = ctx.cap.invoke(DeviceOp(|| {
        if clear != 0 {
            crate::pci::clear_command(&ctx.cap, &ctx.device, clear)?;
        }
        if set != 0 {
            crate::pci::set_command(&ctx.cap, &ctx.device, set)?;
        }
        crate::pci::read_command(&ctx.cap, &ctx.device)
    }));
    match result {
        Ok(Ok(command)) => {
            // Teardown clears the decode and mastering still enabled
            // through this context; INTx disable is not a grant to undo.
            const TRACKED: u16 = crate::pci::cmd::MEM_SPACE | crate::pci::cmd::BUS_MASTER;
            ctx.enabled_bits = (ctx.enabled_bits & !(clear & TRACKED)) | (set & TRACKED);
            Ok(command)
        }
        Ok(Err(_)) => Err(-5),
        Err(_) => Err(-19),
    }
}

/// Map a BAR of a module-owned device and return a 1-based handle (0 = fail).
/// Reached from `narf_bar_map`.
pub fn module_bar_map(owner: u64, token: u64, idx: u8) -> u64 {
    // Resolve the device under the lock, then map OUTSIDE it (ioremap may take
    // other locks / allocate page tables).
    let (device, cap) = {
        let g = DEVICE_CTXS.lock();
        match g.iter().find(|c| c.owner == owner && c.token == token) {
            Some(c) => (c.device, c.cap),
            None => return 0,
        }
    };
    // SAFETY: the module owns this device — its live `Cap<BusDeviceCap, Write>`
    // is held in the context, giving the exclusive cfg-space ownership
    // `map_bar` requires.
    let region = match cap.invoke(DeviceOp(|| {
        // SAFETY: the live device cap gates the exclusive cfg-space ownership
        // required by `map_bar`.
        unsafe { crate::bar::map_bar(&device, idx) }
    })) {
        Ok(Ok(region)) => region,
        _ => return 0,
    };
    let mut g = DEVICE_CTXS.lock();
    match g.iter_mut().find(|c| c.owner == owner && c.token == token) {
        Some(c) => {
            c.bars.push(region);
            c.bars.len() as u64
        }
        None => 0,
    }
}

fn with_bar<R>(
    owner: u64,
    token: u64,
    handle: u64,
    f: impl FnOnce(&crate::bar::MmioRegion) -> R,
) -> Option<R> {
    let (cap, region) = {
        let g = DEVICE_CTXS.lock();
        let ctx = g.iter().find(|c| c.owner == owner && c.token == token)?;
        let idx = handle.checked_sub(1)? as usize;
        (ctx.cap, *ctx.bars.get(idx)?)
    };
    cap.invoke(DeviceOp(|| f(&region))).ok()
}

/// Length in bytes of BAR handle `handle` mapped by `module_bar_map`. A
/// driver bounds its register accesses and sizes its windows by it (ath11k
/// MHI's `regs` length); the mapping itself never leaves the kernel.
pub fn module_bar_len(owner: u64, token: u64, handle: u64) -> Option<u64> {
    let g = DEVICE_CTXS.lock();
    let ctx = g.iter().find(|c| c.owner == owner && c.token == token)?;
    let index = usize::try_from(handle.checked_sub(1)?).ok()?;
    ctx.bars.get(index).map(|region| region.len)
}

/// Read a 32-bit device register from a mapped BAR of a module-owned device.
/// Reached from `narf_mmio_read32`. `None` on a bad token/handle/offset.
pub fn module_mmio_read32(owner: u64, token: u64, handle: u64, off: u64) -> Option<u32> {
    with_bar(owner, token, handle, |region| {
        if off.checked_add(4)? > region.len {
            return None;
        }
        // SAFETY: offset bounds-checked against the mapped region length; the
        // region was produced by `map_bar` for this device.
        Some(unsafe { region.read32(off) })
    })
    .flatten()
}

/// Write a 32-bit device register to a mapped BAR of a module-owned device.
/// Reached from `narf_mmio_write32`. Returns 0 or a negative errno.
pub fn module_mmio_write32(owner: u64, token: u64, handle: u64, off: u64, val: u32) -> i32 {
    with_bar(owner, token, handle, |region| {
        if off.checked_add(4).map(|e| e > region.len).unwrap_or(true) {
            return -22; // -EINVAL
        }
        // SAFETY: offset bounds-checked against the mapped region length.
        unsafe { region.write32(off, val) };
        0
    })
    .unwrap_or(-22)
}

/// Responsively wait until `(read32(off) & mask) == expected`, bounded by a
/// wall-clock timeout. This keeps wait-loop policy in the kernel scheduler
/// instead of asking separately compiled drivers to hand-roll register spins.
pub fn module_mmio_wait32(
    owner: u64,
    token: u64,
    handle: u64,
    off: u64,
    mask: u32,
    expected: u32,
    timeout_ns: u64,
) -> i32 {
    if timeout_ns == 0 || timeout_ns > 1_000_000_000 {
        return -22;
    }
    with_bar(owner, token, handle, |region| {
        if off
            .checked_add(4)
            .map(|end| end > region.len)
            .unwrap_or(true)
        {
            return -22;
        }
        let ready = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: the offset was bounds-checked above; the caller owns
                // this device and selected a register safe to poll.
                (unsafe { region.read32(off) } & mask) == expected
            },
            narf_time::Deadline::after_ns(timeout_ns),
        );
        if ready {
            0
        } else {
            -110
        } // -ETIMEDOUT
    })
    .unwrap_or(-19)
}

// ── rtlwifi (rtl.ko): control-BAR mapping and 8/16-bit MMIO ────────────
//
// Additive, for byte- and word-addressed register files (Realtek's SYS /
// EFUSE / power-sequence registers): a read-modify-write of the enclosing
// dword would also write back neighbouring write-1-to-clear and trigger
// bytes. Same owner/token/handle resolution and bounds rules as the 32-bit
// accessors above.

/// Map a BAR of a module-owned device with Device attributes even when the
/// BAR is prefetchable (`bar::map_bar_control`, what built-in drivers use
/// for control registers), and return a 1-based handle shared with
/// `module_bar_map` (0 = fail). Reached from `narf_bar_map_control`.
pub fn module_bar_map_control(owner: u64, token: u64, idx: u8) -> u64 {
    let (device, cap) = {
        let g = DEVICE_CTXS.lock();
        match g.iter().find(|c| c.owner == owner && c.token == token) {
            Some(c) => (c.device, c.cap),
            None => return 0,
        }
    };
    let region = match cap.invoke(DeviceOp(|| {
        // SAFETY: the live device cap gates the exclusive cfg-space ownership
        // required by `map_bar_control`.
        unsafe { crate::bar::map_bar_control(&device, idx) }
    })) {
        Ok(Ok(region)) => region,
        _ => return 0,
    };
    let mut g = DEVICE_CTXS.lock();
    match g.iter_mut().find(|c| c.owner == owner && c.token == token) {
        Some(c) => {
            c.bars.push(region);
            c.bars.len() as u64
        }
        None => 0,
    }
}

/// `off..off + width` lies inside the region and `off` is width-aligned.
fn sized_access_ok(region: &crate::bar::MmioRegion, off: u64, width: u64) -> bool {
    off % width == 0 && off.checked_add(width).is_some_and(|end| end <= region.len)
}

/// Read an 8-bit register. Reached from `narf_mmio_read8`. `None` on a bad
/// token/handle/offset.
pub fn module_mmio_read8(owner: u64, token: u64, handle: u64, off: u64) -> Option<u8> {
    with_bar(owner, token, handle, |region| {
        // SAFETY: offset bounds-checked against the mapped region length.
        sized_access_ok(region, off, 1).then(|| unsafe { region.read8(off) })
    })
    .flatten()
}

/// Read a naturally aligned 16-bit register. Reached from `narf_mmio_read16`.
pub fn module_mmio_read16(owner: u64, token: u64, handle: u64, off: u64) -> Option<u16> {
    with_bar(owner, token, handle, |region| {
        // SAFETY: aligned, bounds-checked against the mapped region length.
        sized_access_ok(region, off, 2).then(|| unsafe { region.read16(off) })
    })
    .flatten()
}

/// Write an 8-bit register. Reached from `narf_mmio_write8`. 0 or `-EINVAL`.
pub fn module_mmio_write8(owner: u64, token: u64, handle: u64, off: u64, val: u8) -> i32 {
    with_bar(owner, token, handle, |region| {
        if !sized_access_ok(region, off, 1) {
            return -22;
        }
        // SAFETY: offset bounds-checked against the mapped region length.
        unsafe { region.write8(off, val) };
        0
    })
    .unwrap_or(-22)
}

/// Write a naturally aligned 16-bit register. Reached from
/// `narf_mmio_write16`. 0 or `-EINVAL`.
pub fn module_mmio_write16(owner: u64, token: u64, handle: u64, off: u64, val: u16) -> i32 {
    with_bar(owner, token, handle, |region| {
        if !sized_access_ok(region, off, 2) {
            return -22;
        }
        // SAFETY: aligned, bounds-checked against the mapped region length.
        unsafe { region.write16(off, val) };
        0
    })
    .unwrap_or(-22)
}

/// Read a naturally aligned 64-bit register as one access (`readq`).
/// Reached from `narf_mmio_read64`. `None` on a bad token/handle/offset.
pub fn module_mmio_read64(owner: u64, token: u64, handle: u64, off: u64) -> Option<u64> {
    with_bar(owner, token, handle, |region| {
        // SAFETY: aligned, bounds-checked against the mapped region length.
        sized_access_ok(region, off, 8).then(|| unsafe { region.read64(off) })
    })
    .flatten()
}

/// Write a naturally aligned 64-bit register as one access (`writeq`).
/// Reached from `narf_mmio_write64`. 0 or `-EINVAL`.
pub fn module_mmio_write64(owner: u64, token: u64, handle: u64, off: u64, val: u64) -> i32 {
    with_bar(owner, token, handle, |region| {
        if !sized_access_ok(region, off, 8) {
            return -22;
        }
        // SAFETY: aligned, bounds-checked against the mapped region length.
        unsafe { region.write64(off, val) };
        0
    })
    .unwrap_or(-22)
}

// ── end rtl.ko block ───────────────────────────────────────────────────

/// Allocate coherent DMA memory in the module's effective domain and return a
/// 1-based opaque handle (`0` on failure). The module never receives the CPU
/// pointer; subsequent copies go through the bounded accessors below.
pub fn module_dma_alloc(owner: u64, token: u64, len: usize, domain: narf_lib::id::DomainId) -> u64 {
    let dma = match module_dma_device(owner, token, 32) {
        Ok(dma) => dma,
        Err(_) => return 0,
    };
    let buffer = match dma.alloc_coherent(len, domain) {
        Ok(buffer) => buffer,
        Err(_) => return 0,
    };
    let dma_cap = narf_io::register_with_cap(buffer);

    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        drop(g);
        narf_io::unregister(dma_cap);
        return 0;
    };
    ctx.dmabufs.push(Some(dma_cap));
    ctx.dmabufs.len() as u64
}

fn with_dma<R>(
    owner: u64,
    token: u64,
    handle: u64,
    f: impl FnOnce(&narf_io::DmaBuffer) -> R,
) -> Option<R> {
    // Copy both caps out and release the IRQ-safe context lock before a
    // potentially large memcpy. A concurrent free/unload revokes the copied
    // cap; if it races after resolution, the registry's Arc keeps the backing
    // allocation live until this operation returns.
    let (device_cap, dma_cap) = {
        let g = DEVICE_CTXS.lock();
        let ctx = g.iter().find(|c| c.owner == owner && c.token == token)?;
        let idx = handle.checked_sub(1)? as usize;
        (ctx.cap, *ctx.dmabufs.get(idx)?.as_ref()?)
    };
    device_cap
        .invoke(DeviceOp(|| dma_cap.invoke(DmaOp(f))))
        .ok()?
        .ok()
}

/// Resolve a byte offset in a module-owned DMA buffer to the address the
/// device must consume. Returns `None` for stale handles or out-of-range
/// offsets.
pub fn module_dma_addr(owner: u64, token: u64, handle: u64, off: u64) -> Option<u64> {
    with_dma(owner, token, handle, |buffer| {
        if off >= buffer.len() as u64 {
            return None;
        }
        Some(buffer.dma_addr_at(off).raw())
    })
    .flatten()
}

/// Perform cache maintenance on an owner-scoped module buffer.
pub fn module_dma_sync(
    owner: u64,
    token: u64,
    handle: u64,
    offset: usize,
    len: usize,
    from_device: bool,
) -> i32 {
    use narf_io::DmaDirection;
    with_dma(owner, token, handle, |buffer| {
        if offset.checked_add(len).is_none_or(|end| end > buffer.len()) {
            return -22;
        }
        if from_device {
            buffer.sync_for_cpu(offset, len, DmaDirection::FromDevice);
        } else {
            buffer.sync_for_device(offset, len, DmaDirection::ToDevice);
        }
        0
    })
    .unwrap_or(-22)
}

/// Copy bytes from module memory into a coherent DMA buffer. Returns 0 or a
/// negative errno; the entire range is checked before any byte is written.
pub fn module_dma_write(owner: u64, token: u64, handle: u64, off: u64, src: &[u8]) -> i32 {
    with_dma(owner, token, handle, |buffer| {
        let Some(start) = usize::try_from(off).ok() else {
            return -22;
        };
        let Some(end) = start.checked_add(src.len()) else {
            return -22;
        };
        if end > buffer.len() {
            return -22;
        }
        // Each call is ordered after the ones before it, so a module that
        // writes a payload and then its descriptor needs no barrier.
        narf_arch::barrier::dma_wmb();
        // SAFETY: `[start, end)` was checked against the live buffer length;
        // `src` is a disjoint module slice for the duration of this call.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), buffer.as_mut_ptr().add(start), src.len())
        };
        0
    })
    .unwrap_or(-22)
}

/// Copy bytes from a coherent DMA buffer into module memory. Returns 0 or a
/// negative errno; the entire range is checked before any byte is read.
pub fn module_dma_read(owner: u64, token: u64, handle: u64, off: u64, dst: &mut [u8]) -> i32 {
    with_dma(owner, token, handle, |buffer| {
        let Some(start) = usize::try_from(off).ok() else {
            return -22;
        };
        let Some(end) = start.checked_add(dst.len()) else {
            return -22;
        };
        if end > buffer.len() {
            return -22;
        }
        // SAFETY: `[start, end)` was checked against the live buffer length;
        // `dst` is a disjoint module slice for the duration of this call.
        unsafe {
            core::ptr::copy_nonoverlapping(buffer.as_ptr().add(start), dst.as_mut_ptr(), dst.len())
        };
        // A module reads the status that completes a slot, then in a later
        // call what came with it: keep the calls in that order.
        narf_arch::barrier::dma_rmb();
        0
    })
    .unwrap_or(-22)
}

/// Responsively wait for one device-owned DMA status byte. Used for bounded
/// synchronous TX completion without exposing the CPU mapping to the module.
pub fn module_dma_wait8(
    owner: u64,
    token: u64,
    handle: u64,
    off: u64,
    mask: u8,
    expected: u8,
    timeout_ns: u64,
) -> i32 {
    if timeout_ns == 0 || timeout_ns > 1_000_000_000 {
        return -22;
    }
    with_dma(owner, token, handle, |buffer| {
        let Some(offset) = usize::try_from(off).ok().filter(|off| *off < buffer.len()) else {
            return -22;
        };
        let ready = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: `offset < buffer.len()` above and the allocation is
                // retained by the resolved DMA-cap Arc for this whole wait.
                (unsafe { buffer.as_ptr().add(offset).read_volatile() } & mask) == expected
            },
            narf_time::Deadline::after_ns(timeout_ns),
        );
        if ready {
            narf_arch::barrier::dma_rmb();
            0
        } else {
            -110
        }
    })
    .unwrap_or(-22)
}

/// Revoke and free one module-owned DMA buffer. Handles are 1-based and their
/// slots are never reused during this device context's lifetime, so stale
/// handles cannot alias a later allocation.
pub fn module_dma_free(owner: u64, token: u64, handle: u64) -> i32 {
    let cap = {
        let mut g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
            return -19; // -ENODEV
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        let Some(idx) = handle
            .checked_sub(1)
            .and_then(|idx| usize::try_from(idx).ok())
        else {
            return -22;
        };
        let Some(slot) = ctx.dmabufs.get_mut(idx) else {
            return -22;
        };
        let Some(cap) = slot.take() else {
            return -22;
        };
        cap
    };
    narf_io::unregister(cap);
    0
}

/// Give a module's coherent buffer to the kernel: handle `handle` of
/// `(owner, token)`'s DMA table leaves the table and the I/O registry,
/// owned (`narf_io::unregister_take`), when it is at least `min_len` bytes
/// and nothing else holds it. For a buffer the device no longer sees (a
/// ring consumer's copy). `None` leaves everything as it was.
pub fn module_dma_take(
    owner: u64,
    token: u64,
    handle: u64,
    min_len: usize,
) -> Option<narf_io::DmaBuffer> {
    let mut g = DEVICE_CTXS.lock();
    let ctx = g
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)?;
    ctx.cap.invoke(DeviceOp(|| ())).ok()?;
    let idx = usize::try_from(handle.checked_sub(1)?).ok()?;
    let slot = ctx.dmabufs.get_mut(idx)?;
    let cap = (*slot)?;
    if narf_io::resolve_cap(&cap)?.len() < min_len {
        return None;
    }
    let buf = narf_io::unregister_take(cap)?;
    *slot = None;
    Some(buf)
}

/// Discover and retain the MSI-X table for a module-owned device.
pub fn module_msix_enable(owner: u64, token: u64) -> i32 {
    let (device, cap) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return -19; // -ENODEV
        };
        if ctx.msix.is_some() {
            return 0;
        }
        if ctx.msi.is_some() {
            return -16; // -EBUSY: plain MSI owns this function's interrupts
        }
        (ctx.device, ctx.cap)
    };
    let table = match cap.invoke(DeviceOp(|| crate::msix::enable_msix(&cap, &device))) {
        Ok(Ok(table)) => table,
        Ok(Err(crate::msix::MsixError::CapabilityNotFound | crate::msix::MsixError::NotPcie)) => {
            return -95; // -EOPNOTSUPP
        }
        _ => return -5, // -EIO
    };
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return -19;
    };
    if ctx.msix.is_none() {
        ctx.msix = Some(table);
    }
    0
}

fn restore_msix_table(owner: u64, token: u64, table: crate::msix::MsixTable) {
    let mut g = DEVICE_CTXS.lock();
    if let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) {
        if ctx.msix.is_none() {
            ctx.msix = Some(table);
        }
    }
}

/// Allocate an interrupt vector, program one MSI-X table entry, install the
/// in-tree hard-IRQ stub, and enable MSI-X. Returns the kernel vector number.
pub fn module_msix_claim(owner: u64, token: u64) -> Result<u16, i32> {
    let (cap, mut table) = {
        let mut g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        let Some(table) = ctx.msix.take() else {
            return Err(-22);
        };
        (ctx.cap, table)
    };

    let vector = match narf_interrupts::vector::alloc() {
        Ok(vector) => vector,
        Err(_) => {
            restore_msix_table(owner, token, table);
            return Err(-28); // -ENOSPC
        }
    };
    let Some(entry) = table.alloc_vector() else {
        let _ = narf_interrupts::vector::free(vector);
        restore_msix_table(owner, token, table);
        return Err(-28);
    };

    let programmed = cap.invoke(DeviceOp(|| {
        let was_enabled = table.is_enabled();
        // Function-mask the table before writing an unmasked entry. This is
        // required on the second and later claims because `activate_vector`
        // writes vector-control last; otherwise the device could target the
        // new vector before its hard handler exists.
        // SAFETY: the context exclusively owns device config space.
        unsafe { table.disable() };
        // SAFETY: the context exclusively owns the MSI-X table; `entry` came
        // from this table and the vector allocator owns `vector`.
        (was_enabled, unsafe {
            table.activate_vector(entry.vector, vector, None)
        })
    }));
    match programmed {
        Ok((_, Ok(_))) => {}
        Ok((was_enabled, Err(_))) => {
            if was_enabled {
                let _ = cap.invoke(DeviceOp(|| {
                    // SAFETY: restore the pre-claim global enable state.
                    unsafe { table.enable() }
                }));
            }
            let _ = narf_interrupts::vector::free(vector);
            restore_msix_table(owner, token, table);
            return Err(-5);
        }
        Err(_) => {
            let _ = narf_interrupts::vector::free(vector);
            restore_msix_table(owner, token, table);
            return Err(-5);
        }
    }

    module_irq_action(token).install(vector);
    let enabled = cap.invoke(DeviceOp(|| {
        // SAFETY: the table entry and hard handler are installed before
        // delivery is enabled, and this context owns device config space.
        unsafe { table.enable() }
    }));
    if !matches!(enabled, Ok(Ok(()))) {
        narf_interrupts::disable_irq(vector);
        let _ = narf_interrupts::remove_handler(vector, MODULE_IRQ_HANDLER_NAME, token);
        narf_interrupts::synchronize_irq(vector);
        let _ = narf_interrupts::vector::free(vector);
        restore_msix_table(owner, token, table);
        return Err(-5);
    }

    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        drop(g);
        // SAFETY: we still exclusively own this detached table.
        unsafe { table.disable() };
        narf_interrupts::disable_irq(vector);
        let _ = narf_interrupts::remove_handler(vector, MODULE_IRQ_HANDLER_NAME, token);
        narf_interrupts::synchronize_irq(vector);
        let _ = narf_interrupts::vector::free(vector);
        return Err(-19);
    };
    ctx.irqs.push(ModuleIrq {
        table_idx: entry.vector,
        vector,
        callback: None,
        cookie: 0,
        callback_id: 0,
        mask: None,
    });
    ctx.msix = Some(table);
    Ok(vector as u16)
}

fn irq_callback_is_live(
    owner: u64,
    token: u64,
    vector: u8,
    callback: ModuleCallbackFn,
    cookie: u64,
    callback_id: u64,
) -> bool {
    let cap = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return false;
        };
        let live = ctx.irqs.iter().any(|irq| {
            irq.vector == vector
                && irq.callback.map(|cb| cb as usize) == Some(callback as usize)
                && irq.cookie == cookie
                && irq.callback_id == callback_id
        });
        if !live {
            return false;
        }
        ctx.cap
    };
    cap.invoke(DeviceOp(|| ())).is_ok()
}

fn poller_is_live(
    owner: u64,
    token: u64,
    callback: ModuleCallbackFn,
    cookie: u64,
    callback_id: u64,
) -> bool {
    let cap = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return false;
        };
        let live = ctx.poller.is_some_and(|poller| {
            poller.callback as usize == callback as usize
                && poller.cookie == cookie
                && poller.callback_id == callback_id
        });
        if !live {
            return false;
        }
        ctx.cap
    };
    cap.invoke(DeviceOp(|| ())).is_ok()
}

fn record_callback_result(owner: u64, token: u64, result: i32) {
    if let Some(ctx) = DEVICE_CTXS
        .lock()
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)
    {
        ctx.callback_invocations = ctx.callback_invocations.saturating_add(1);
        if result < 0 {
            ctx.callback_failures = ctx.callback_failures.saturating_add(1);
        }
    }
}

fn clear_poller(owner: u64, token: u64, callback_id: u64) {
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return;
    };
    if ctx.poller.map(|p| p.callback_id) == Some(callback_id) {
        ctx.poller = None;
        for irq in &mut ctx.irqs {
            if irq.callback_id == callback_id {
                irq.callback = None;
                irq.cookie = 0;
                irq.callback_id = 0;
            }
        }
    }
}

fn clear_irq_callback(owner: u64, token: u64, vector: u8, callback_id: u64) {
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return;
    };
    let Some(irq) = ctx
        .irqs
        .iter_mut()
        .find(|irq| irq.vector == vector && irq.callback_id == callback_id)
    else {
        return;
    };
    irq.callback = None;
    irq.cookie = 0;
    irq.callback_id = 0;
}

/// Preserve the worker's pre-arm observation: an IRQ between its comparison
/// and construction of WaitForIrq must not become an unseen new baseline.
///
/// Linux reference b90c984d615e8ce2af96f5b1411a962d83fed2ad:
/// drivers/net/wireless/ath/ath11k/pcic.c::{ath11k_pcic_ce_interrupt_handler,
/// ath11k_pcic_ext_interrupt_handler} schedule owned tasklet/NAPI work from
/// the interrupt, and kernel/softirq.c::__tasklet_schedule preserves that
/// notification. NARF adapts the notification to its counter/wait future;
/// this arm/recheck sequence copies no Linux C implementation.
fn module_irq_wait_if_unchanged(
    vector: u8,
    observed: u64,
) -> Option<narf_time::Timeout<narf_interrupts::WaitForIrq>> {
    let wait = narf_interrupts::wait_for_irq_until(vector, narf_time::Deadline::after_ms(10));
    (narf_interrupts::fire_count(vector) == observed).then_some(wait)
}

/// One lock per module that has tasks which call into it.
type UpcallTurn = Arc<Mutex<()>>;
static UPCALL_TURNS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, UpcallTurn)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// The lock that the pollers, the interrupt tasks and the USB completion tasks
/// of module `owner` hold for one upcall. These tasks run on any CPUs, but a
/// module sees them one at a time: its executor turns a second caller away,
/// and its callbacks share state without a lock of their own. Not held across
/// a wait between upcalls.
/// The callbacks inside a call of the module or a system call do not take it,
/// since their caller may hold it: probe, transmit and control upcalls, the
/// completion of a request that the module cancels, a serial or video node's
/// kick, and the receive drain of a network wait
/// ([`module_netif_set_rx_drain`]).
/// They come from any CPU at any time.
pub fn module_upcall_turn(owner: u64) -> Arc<Mutex<()>> {
    let mut turns = UPCALL_TURNS.lock();
    if let Some((_, turn)) = turns.iter().find(|(o, _)| *o == owner) {
        return turn.clone();
    }
    // Forget the modules that have no such task any more.
    turns.retain(|(_, turn)| Arc::strong_count(turn) > 1);
    let turn = narf_lib::sync::shared_arc(Mutex::new(()));
    turns.push((owner, turn.clone()));
    turn
}

/// Attach a task-context callback to a vector claimed from this device's
/// MSI-X table. The hard handler only accounts/wakes; module code runs here,
/// on the CPU that the vector is delivered to.
pub fn module_irq_set_handler(
    owner: u64,
    token: u64,
    vector: u16,
    callback: ModuleCallbackFn,
    cookie: u64,
) -> i32 {
    let Ok(vector) = u8::try_from(vector) else {
        return -22;
    };
    let callback_id = {
        let mut g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
            return -19;
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        let Some(irq_idx) = ctx.irqs.iter().position(|irq| irq.vector == vector) else {
            return -22;
        };
        if ctx.irqs[irq_idx].callback.is_some() {
            return -16;
        }
        let callback_id = ctx.next_callback_id;
        ctx.next_callback_id = ctx.next_callback_id.saturating_add(1);
        ctx.irqs[irq_idx].callback = Some(callback);
        ctx.irqs[irq_idx].cookie = cookie;
        ctx.irqs[irq_idx].callback_id = callback_id;
        callback_id
    };

    let turn = module_upcall_turn(owner);
    // Sampled here, so that an interrupt before the task's first poll counts.
    let mut observed = narf_interrupts::fire_count(vector);
    let task = async move {
        loop {
            if !irq_callback_is_live(owner, token, vector, callback, cookie, callback_id) {
                return;
            }
            if narf_interrupts::fire_count(vector) != observed {
                let upcall = turn.lock().await;
                // The device may have gone while this waited for its turn.
                if !irq_callback_is_live(owner, token, vector, callback, cookie, callback_id) {
                    return;
                }
                observed = narf_interrupts::fire_count(vector);
                let result = call_module_callback(owner, callback, cookie);
                drop(upcall);
                record_callback_result(owner, token, result);
                if result != 0 {
                    clear_irq_callback(owner, token, vector, callback_id);
                    return;
                }
                // A busy vector can advance during every callback. Return
                // to the scheduler between callbacks even when the next
                // interrupt is already pending.
                narf_scheduler::yield_now().await;
                continue;
            }
            // Construct before rechecking the pre-arm count. An IRQ between
            // the earlier sample and construction is handled on the next loop
            // immediately, rather than after the 10-ms teardown fallback.
            if let Some(wait) = module_irq_wait_if_unchanged(vector, observed) {
                let _ = wait.await;
            }
        }
    };
    // As the poller of a module, not before the initcalls are done.
    narf_scheduler::run_after_initcalls(move || {
        narf_interrupts::irq_thread::spawn_irq_thread(vector, task);
    });
    0
}

/// The tasks of one module share one lock, those of two modules do not, and a
/// module without tasks leaves nothing behind.
fn smoke_module_upcalls_take_turns_per_module() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const ONE: u64 = 0xffff_ffc0;
    const OTHER: u64 = 0xffff_ffc1;
    let poller = module_upcall_turn(ONE);
    let irq = module_upcall_turn(ONE);
    let other = module_upcall_turn(OTHER);
    let Some(upcall) = poller.try_lock() else {
        return TestResult::Fail("a free module refused an upcall");
    };
    if irq.try_lock().is_some() {
        return TestResult::Fail("two upcalls entered one module at once");
    }
    if other.try_lock().is_none() {
        return TestResult::Fail("one module's upcall kept another module waiting");
    }
    drop(upcall);
    if irq.try_lock().is_none() {
        return TestResult::Fail("the next upcall of the module did not get its turn");
    }
    drop((poller, irq));
    // A new module's first task forgets the ones that are gone.
    drop(other);
    let _new = module_upcall_turn(OTHER + 1);
    if UPCALL_TURNS
        .lock()
        .iter()
        .any(|(owner, _)| *owner == ONE || *owner == OTHER)
    {
        return TestResult::Fail("the turn of a module without tasks was kept");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus/module-irq", smoke_module_upcalls_take_turns_per_module);

/// Drive both IRQ arm races through the production worker's wait helper:
/// an earlier edge bypasses parking; a later edge completes the armed future.
fn smoke_module_irq_worker_preserves_prearm_fire_count() -> narf_kernel_test::TestResult {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use narf_kernel_test::TestResult;
    let Ok(vector) = narf_interrupts::vector::alloc() else {
        return TestResult::Fail("IRQ arm fixture has no vector");
    };
    let result = (|| {
        let observed = narf_interrupts::fire_count(vector);
        // The caller already compared this count, then the hard IRQ ran
        // before the wait could snapshot its baseline.
        narf_interrupts::on_irq(vector);
        if module_irq_wait_if_unchanged(vector, observed).is_some() {
            return TestResult::Fail("pre-arm IRQ was hidden in a newer wait baseline");
        }
        let observed = narf_interrupts::fire_count(vector);
        let Some(wait) = module_irq_wait_if_unchanged(vector, observed) else {
            return TestResult::Fail("unchanged IRQ counter unexpectedly skipped parking");
        };
        let mut wait = alloc::boxed::Box::pin(wait);
        // An edge after construction but before the first poll belongs to
        // this existing future and must complete it without a timeout.
        narf_interrupts::on_irq(vector);
        let mut cx = Context::from_waker(Waker::noop());
        if !matches!(wait.as_mut().poll(&mut cx), Poll::Ready(Ok(count)) if count != observed) {
            return TestResult::Fail("post-arm IRQ did not complete the worker's wait");
        }
        TestResult::Pass
    })();
    let _ = narf_interrupts::vector::free(vector);
    result
}
narf_kernel_test::kernel_test_in!(
    "bus/module-irq",
    smoke_module_irq_worker_preserves_prearm_fire_count
);

// ── Device datapath: identity, plain MSI, ASPM, mapped DMA ──────────────

/// Bytes in the record [`module_pci_identity`] fills.
pub const MODULE_PCI_IDENTITY_LEN: usize = 16;

/// The PCI identity of a module-owned function, as the fixed little-endian
/// record `narf_pci_identity` hands the module:
///
/// | off | size | field |
/// |---|---|---|
/// | 0 | 2 | vendor |
/// | 2 | 2 | device |
/// | 4 | 2 | subsystem vendor |
/// | 6 | 2 | subsystem device |
/// | 8 | 1 | revision |
/// | 9 | 3 | class code (prog-if, subclass, base class) |
/// | 12 | 2 | segment |
/// | 14 | 1 | bus |
/// | 15 | 1 | devfn (`device << 3 \| function`) |
///
/// Board-data and calibration names need these (ath11k:
/// `bus=pci,vendor=…,subsystem-device=…`), and a driver registering one
/// probe for several device ids needs to know which one it got.
pub fn module_pci_identity(owner: u64, token: u64) -> Result<[u8; MODULE_PCI_IDENTITY_LEN], i32> {
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        (ctx.cap, ctx.device)
    };
    let BusAddr::Pcie(addr) = device.addr else {
        return Err(-95);
    };
    // Revision + class share dword 0x08; DeviceId keeps class, not revision.
    let rev_class = match cap.invoke(DeviceOp(|| crate::pci::read_config32(&cap, &device, 0x08))) {
        Ok(Ok(v)) => v,
        _ => return Err(-19),
    };
    let mut out = [0u8; MODULE_PCI_IDENTITY_LEN];
    out[0..2].copy_from_slice(&device.id.vendor.to_le_bytes());
    out[2..4].copy_from_slice(&device.id.device.to_le_bytes());
    out[4..6].copy_from_slice(&device.id.subsystem_vendor.to_le_bytes());
    out[6..8].copy_from_slice(&device.id.subsystem_id.to_le_bytes());
    out[8] = rev_class as u8;
    out[9..12].copy_from_slice(&(rev_class >> 8).to_le_bytes()[..3]);
    out[12..14].copy_from_slice(&addr.segment.to_le_bytes());
    out[14] = addr.bus;
    out[15] = (addr.device << 3) | (addr.function & 7);
    Ok(out)
}

/// What [`module_msi_enable`] granted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModuleMsiGrant {
    /// Vectors in the block (the `want` asked for).
    pub count: u16,
    /// First kernel vector; vector `i` of the device is `base_vector + i`.
    /// Each one takes `narf_irq_set_handler` like an MSI-X claim.
    pub base_vector: u16,
    /// Programmed Message Address.
    pub addr: u64,
    /// Message Data of vector 0 (Linux `ep_base_data`); the device signals
    /// vector `i` with `data + i`. Drivers that program their own interrupt
    /// sources (ath11k's SRNG and CE rings) need both values.
    pub data: u32,
}

/// Set up multi-message MSI for a module-owned function: exactly `want`
/// vectors (a power of two, 1..=32), in an aligned block, with the message
/// programmed and delivery left **disabled** — the module enables it with
/// [`module_msi_set_enabled`] once its handlers are attached. A smaller grant
/// is a different interrupt layout, so it is refused (`-ENOSPC`) rather than
/// silently substituted; the module asks again with fewer.
///
/// Exclusive with MSI-X on the same context (`-EBUSY`).
pub fn module_msi_enable(owner: u64, token: u64, want: u16) -> Result<ModuleMsiGrant, i32> {
    if want == 0 || want > 32 || !want.is_power_of_two() {
        return Err(-22);
    }
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        if ctx.msi.is_some() || ctx.msix.is_some() {
            return Err(-16);
        }
        (ctx.cap, ctx.device)
    };
    let mut cfg = match cap.invoke(DeviceOp(|| crate::msi::enable_msi(&cap, &device, want))) {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(crate::msi::MsiError::CapabilityNotFound | crate::msi::MsiError::NotPcie)) => {
            return Err(-95);
        }
        Ok(Err(crate::msi::MsiError::TooManyVectors)) => return Err(-28),
        _ => return Err(-5),
    };
    if cfg.vectors_enabled() != want {
        return Err(-28);
    }
    let n = want as u8;
    let Ok(base) = narf_interrupts::vector::alloc_block_aligned(n, n) else {
        return Err(-28);
    };
    let free_block = || {
        for i in 0..n {
            let _ = narf_interrupts::vector::free(base + i);
        }
    };
    let programmed = cap.invoke(DeviceOp(|| {
        // SAFETY: the context exclusively owns this function's config space,
        // and `base..base+n` was just reserved for it.
        unsafe { crate::msi::activate_msi(&mut cfg, base, None) }
    }));
    let addr = match programmed {
        Ok(Ok(addr)) => addr,
        _ => {
            free_block();
            return Err(-5);
        }
    };
    let parked = cap.invoke(DeviceOp(|| {
        // SAFETY: same exclusive config-space ownership.
        unsafe { crate::msi::disable(&cfg) }
    }));
    if !matches!(parked, Ok(Ok(()))) {
        free_block();
        return Err(-5);
    }
    // Device-side MSI producers need the programmed remapping message,
    // while callbacks below remain keyed by the allocated CPU vectors.
    let data = match cfg.message_data(&cap) {
        Ok(data) => data,
        Err(_) => {
            free_block();
            return Err(-5);
        }
    };
    for i in 0..n {
        module_irq_action(token).install(base + i);
    }
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token && c.msi.is_none() && c.msix.is_none())
    else {
        drop(g);
        for i in 0..n {
            let _ = narf_interrupts::remove_handler(base + i, MODULE_IRQ_HANDLER_NAME, token);
            narf_interrupts::synchronize_irq(base + i);
        }
        free_block();
        return Err(-19);
    };
    for i in 0..n {
        ctx.irqs.push(ModuleIrq {
            table_idx: u16::MAX,
            vector: base + i,
            callback: None,
            cookie: 0,
            callback_id: 0,
            mask: None,
        });
    }
    ctx.msi = Some(cfg);
    Ok(ModuleMsiGrant {
        count: want,
        base_vector: base as u16,
        addr,
        data,
    })
}

/// Flip MSI delivery for the block [`module_msi_enable`] programmed. ath11k
/// toggles it around power-up and reset (Linux `ath11k_pci_msi_enable` /
/// `_disable`).
pub fn module_msi_set_enabled(owner: u64, token: u64, enabled: bool) -> i32 {
    let g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
        return -19;
    };
    let Some(cfg) = ctx.msi.as_ref() else {
        return -22;
    };
    let cap = ctx.cap;
    // SAFETY: the context exclusively owns config space; the block's
    // handlers were installed before the context recorded it.
    let result = cap.invoke(DeviceOp(|| unsafe {
        if enabled {
            crate::msi::enable(cfg)
        } else {
            crate::msi::disable(cfg)
        }
    }));
    match result {
        Ok(Ok(())) => 0,
        Ok(Err(_)) => -5,
        Err(_) => -19,
    }
}

/// Set the PCIe Link Control ASPM field (L0s/L1, bits 1:0) of a module-owned
/// function and return the previous field. Only that field: a module has no
/// general config-space write. ath11k disables ASPM for firmware download and
/// restores it afterwards (Linux `ath11k_pci_aspm_disable` / `_restore`).
pub fn module_pcie_aspm(owner: u64, token: u64, aspmc: u16) -> Result<u16, i32> {
    if aspmc & !crate::pci_express::LNKCTL_ASPMC != 0 {
        return Err(-22);
    }
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        (ctx.cap, ctx.device)
    };
    match cap.invoke(DeviceOp(|| {
        crate::pci_express::clear_and_set_link_control(
            &cap,
            &device,
            crate::pci_express::LNKCTL_ASPMC,
            aspmc,
        )
    })) {
        Ok(Ok(previous)) => Ok(previous & crate::pci_express::LNKCTL_ASPMC),
        Ok(Err(_)) => Err(-95),
        Err(_) => Err(-19),
    }
}

// ── ath9k.ko: PCIe link state and a read-only config dword (additive) ──
//
// A softMAC driver reads the upstream link's ASPM policy to choose its
// SerDes workarounds (`ath_pci_aspm_init`) and one device-specific config
// word (AR9462's L1-entry latency). Both are read-only; there is still no
// general config-space write. (Its bus-master gating uses the shared
// `module_pci_command`.)

/// Length of the [`module_pcie_state`] record.
pub const MODULE_PCIE_STATE_LEN: usize = 20;

/// The function's PCI Express state as a 20-byte little-endian record:
///
/// | Offset | Size | Field |
/// |---|---|---|
/// | 0 | 4 | Device Capabilities |
/// | 4 | 2 | Device Control |
/// | 6 | 2 | Device Status |
/// | 8 | 4 | Link Capabilities |
/// | 12 | 2 | Link Status |
/// | 14 | 2 | upstream bridge's Link Control (0 when absent) |
/// | 16 | 1 | flags: bit 0 = the upstream Link Control is present |
/// | 17 | 3 | reserved, zero |
///
/// Read only. `-EOPNOTSUPP` for a function without a PCI Express capability.
pub fn module_pcie_state(owner: u64, token: u64) -> Result<[u8; MODULE_PCIE_STATE_LEN], i32> {
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        (ctx.cap, ctx.device)
    };
    let read = cap.derive::<narf_capabilities::Read>().map_err(|_| -19)?;
    let status = match cap.invoke(DeviceOp(|| crate::pci_express::read_status(&read, &device))) {
        Ok(Ok(status)) => status,
        Ok(Err(_)) => return Err(-95),
        Err(_) => return Err(-19),
    };
    let parent = crate::pci_express::parent_link_control(&read, &device).map_err(|_| -19)?;
    let mut out = [0u8; MODULE_PCIE_STATE_LEN];
    out[0..4].copy_from_slice(&status.device_caps.to_le_bytes());
    out[4..6].copy_from_slice(&status.device_control.to_le_bytes());
    out[6..8].copy_from_slice(&status.device_status.to_le_bytes());
    out[8..12].copy_from_slice(&status.link_caps.to_le_bytes());
    out[12..14].copy_from_slice(&status.link_status.to_le_bytes());
    if let Some(control) = parent {
        out[14..16].copy_from_slice(&control.to_le_bytes());
        out[16] = 1;
    }
    Ok(out)
}
/// First config offset [`module_pci_config_read32`] reads: the
/// device-dependent region and PCI Express extended space only. The
/// standard header is the bus's (identity, BARs, Command).
pub const MODULE_PCI_CONFIG_READ_FIRST: u16 = 0x40;

/// Read one aligned config dword at `offset` (0x40 ..= 0xffc) of a
/// module-owned function. Read only: there is still no general config-space
/// write. ath9k reads AR9462's L1-entry-latency word at `0x70c`
/// (`ath_pci_aspm_init`). `-EINVAL` for a header, unaligned or out-of-range
/// offset; `-EIO` when the function's config window does not reach it.
pub fn module_pci_config_read32(owner: u64, token: u64, offset: u16) -> Result<u32, i32> {
    if !(MODULE_PCI_CONFIG_READ_FIRST..=0xffc).contains(&offset) || offset % 4 != 0 {
        return Err(-22);
    }
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
            return Err(-19);
        };
        (ctx.cap, ctx.device)
    };
    match cap.invoke(DeviceOp(|| {
        crate::pci::read_config32(&cap, &device, offset)
    })) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(-5),
        Err(_) => Err(-19),
    }
}
// ── end ath9k.ko block ─────────────────────────────────────────────────

/// A coherent DMA buffer whose CPU mapping the module may dereference.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModuleMappedDma {
    /// Handle for `narf_dma_free` / `narf_dma_addr` (same namespace as
    /// `narf_dma_alloc`).
    pub handle: u64,
    /// CPU address of byte 0.
    pub cpu: usize,
    /// Device-visible address of byte 0.
    pub bus: u64,
    /// Bytes actually reserved (a power-of-two page count ≥ the request).
    pub len: usize,
}

/// [`module_dma_alloc`] for a driver whose rings the CPU walks word by word:
/// the same coherent allocation in the module's effective domain, under a
/// device addressing limit (`addr_bits`, 32..=64), returned together with its
/// CPU mapping. The mapping stays valid until `narf_dma_free` of the handle
/// or device teardown (or, with `narf_dma_retain_on_teardown`, until the
/// retained buffer is released by the kernel).
///
/// Reachability: module scope keeps the kernel's domain — which holds the
/// direct map these frames live in — reachable (`modules/DESIGN.md`, "What
/// this does NOT do"), so the pointer grants no access the module's domain
/// did not already have. The export is the contract that lets a later
/// per-domain DMA keying narrow exactly these pages.
pub fn module_dma_alloc_mapped(
    owner: u64,
    token: u64,
    len: usize,
    addr_bits: u32,
    domain: narf_lib::id::DomainId,
) -> Result<ModuleMappedDma, i32> {
    module_alloc_mapped(owner, token, |device| {
        if len == 0 || !(32..=64).contains(&addr_bits) {
            return Err(-22);
        }
        crate::dma::configure_masked(device, narf_io::dma_bit_mask(addr_bits))
            .map_err(|_| -19)?
            .alloc_coherent(len, domain)
            .map_err(|_| -12)
    })
}

/// Resolve a DMA context through the module's existing live device grant.
/// This does not claim a device or infer authority from a BDF/CPU domain.
/// The caller must revalidate device liveness before publishing work.
pub fn module_dma_device(
    owner: u64,
    token: u64,
    addr_bits: u32,
) -> Result<narf_io::DmaDevice, i32> {
    if !(32..=64).contains(&addr_bits) {
        return Err(-22);
    }
    let (device, _) = module_device_authority(owner, token)?;
    crate::dma::configure_masked(&device, narf_io::dma_bit_mask(addr_bits)).map_err(|_| -19)
}

/// Allocate for a module that requires a per-requester IOMMU mapping.
pub fn module_dma_alloc_translated(
    owner: u64,
    token: u64,
    len: usize,
    domain: narf_lib::id::DomainId,
) -> Result<ModuleMappedDma, i32> {
    module_alloc_mapped(owner, token, |device| {
        use narf_io::iommu::{self, Bdf, IommuMode};
        let BusAddr::Pcie(addr) = device.addr else {
            return Err(-95);
        };
        if iommu::mode() != IommuMode::PerDomain
            || addr.segment != 0
            || iommu::device_dma_blocked(Bdf::new(addr.bus, addr.device, addr.function))
        {
            return Err(-95);
        }
        let mut dma = crate::dma::configure(device).map_err(|_| -19)?;
        dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(48))
            .map_err(|_| -22)?;
        narf_io::dma_alloc_coherent(&dma, len, domain).map_err(|_| -12)
    })
}

fn module_alloc_mapped(
    owner: u64,
    token: u64,
    alloc: impl FnOnce(&BusDevice) -> Result<narf_io::DmaBuffer, i32>,
) -> Result<ModuleMappedDma, i32> {
    let (device, _) = module_device_authority(owner, token)?;
    let buffer = alloc(&device)?;
    let cpu = buffer.cpu_mut_ptr::<u8>() as usize;
    let bus = buffer.dma_addr().raw();
    let reserved = buffer.len();
    let dma_cap = narf_io::register_with_cap(buffer);
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        drop(g);
        narf_io::unregister(dma_cap);
        return Err(-19);
    };
    ctx.dmabufs.push(Some(dma_cap));
    Ok(ModuleMappedDma {
        handle: ctx.dmabufs.len() as u64,
        cpu,
        bus,
        len: reserved,
    })
}

/// Spawn one periodic task-context callback for a module-owned device. It
/// polls immediately, then roughly every 1 ms while the callback returns zero.
/// A non-zero return retires the poller.
pub fn module_spawn_poller(owner: u64, token: u64, callback: ModuleCallbackFn, cookie: u64) -> i32 {
    spawn_poller(owner, token, callback, cookie, false, None)
}

/// Budgeted variant: 1 yields and polls again, 0 sleeps 1 ms; other values stop.
pub fn module_spawn_budgeted_poller(
    owner: u64,
    token: u64,
    callback: ModuleCallbackFn,
    cookie: u64,
) -> i32 {
    spawn_poller(owner, token, callback, cookie, true, None)
}

fn spawn_poller(
    owner: u64,
    token: u64,
    callback: ModuleCallbackFn,
    cookie: u64,
    budgeted: bool,
    irq: Option<u8>,
) -> i32 {
    let callback_id = {
        let mut g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
            return -19;
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        if ctx.poller.is_some() {
            return -16;
        }
        if let Some(vector) = irq {
            let Some(claim) = ctx.irqs.iter_mut().find(|i| i.vector == vector) else {
                return -22;
            };
            if claim.callback.is_some() {
                return -16;
            }
            claim.callback = Some(callback);
            claim.cookie = cookie;
            claim.callback_id = ctx.next_callback_id;
        }
        let callback_id = ctx.next_callback_id;
        ctx.next_callback_id = ctx.next_callback_id.saturating_add(1);
        ctx.poller = Some(ModulePoller {
            callback,
            cookie,
            callback_id,
        });
        callback_id
    };

    let turn = module_upcall_turn(owner);
    let task = async move {
        loop {
            let upcall = turn.lock().await;
            if !poller_is_live(owner, token, callback, cookie, callback_id) {
                return;
            }
            let observed = irq.map(narf_interrupts::fire_count);
            // fire_count increments before the device's hard mask handler.
            // Yield until a previously observed dispatch finishes; otherwise
            // it could mask the NIC after this callback has rearmed it.
            if irq.is_some_and(|v| narf_interrupts::dispatch::in_flight(v) != 0) {
                drop(upcall);
                narf_scheduler::yield_now().await;
                continue;
            }
            let result = call_module_callback(owner, callback, cookie);
            drop(upcall);
            record_callback_result(
                owner,
                token,
                if budgeted && result == 1 { 0 } else { result },
            );
            if budgeted && result == 1 {
                narf_scheduler::yield_now().await;
                continue;
            }
            if result != 0 {
                clear_poller(owner, token, callback_id);
                return;
            }
            if let Some(vector) = irq {
                // Construct the wait before rechecking the pre-poll counter:
                // neither an IRQ during rearm nor during waiter setup is lost.
                let wait =
                    narf_interrupts::wait_for_irq_until(vector, narf_time::Deadline::after_ms(100));
                if Some(narf_interrupts::fire_count(vector)) == observed {
                    let _ = wait.await;
                }
            } else {
                narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
            }
        }
    };
    // This is the NAPI of a module's NIC: on the CPU of its vector, and
    // without one on a CPU that it keeps, or flows would be reordered. It may
    // drive a driver's start, which looks for firmware that the root filesystem
    // brings: not before the initcalls are done.
    narf_scheduler::run_after_initcalls(move || match irq {
        Some(vector) => {
            narf_interrupts::irq_thread::spawn_irq_thread(vector, task);
        }
        None => {
            narf_scheduler::spawn_with_spec(task, narf_net::napi::polled_pump_spec());
        }
    });
    0
}

fn module_net_tx_bridge(token: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let (owner, cap, callback, queue) = {
        let g = DEVICE_CTXS.lock();
        let ctx = g.iter().find(|ctx| ctx.token == token).ok_or(())?;
        let iface = ctx.net_iface.as_ref().ok_or(())?;
        (
            ctx.owner,
            ctx.cap,
            iface.tx_callback,
            iface.tx_queue.clone(),
        )
    };
    if let Some(queue) = queue {
        return queue.send(frame, meta, &mut None, false).map_err(|_| ());
    }
    if !callback.accepts_metadata(meta) {
        return Err(());
    }
    if cap.invoke(DeviceOp(|| ())).is_err() {
        return Err(());
    }
    let result = call_module_tx(owner, callback, token, frame, meta);
    record_module_tx(owner, token, result);
    if result == 0 {
        Ok(())
    } else {
        Err(())
    }
}

/// Ordinary software-checksummed burst frames reach a module with the
/// legacy WithDevice ABI. xmit_more is optional; actual offloads are not.
#[cfg(feature = "kernel-test")]
fn smoke_module_tx_burst_hint_reaches_legacy_callback() -> narf_kernel_test::TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_kernel_test::{kt_assert_eq, TestResult};
    use narf_net::{L4CsumKind, TxMeta};
    const OWNER: u64 = 0xffff_ffda;
    const TOKEN: u64 = 0xffff_ffdb;
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn receive(token: u64, frame: *const u8, len: usize) -> i32 {
        if token != TOKEN || frame.is_null() || len != 60 {
            return -22;
        }
        // SAFETY: the actual bridge lends these 60 frame bytes for this call.
        let bytes = unsafe { core::slice::from_raw_parts(frame, len) };
        if bytes[12..14] != [0x08, 0x00] || bytes[23] != 6 {
            return -22;
        }
        CALLS.fetch_add(1, Ordering::Relaxed);
        0
    }
    fn gate(owner: u64, callback: ModuleTxCallback, token: u64, frame: &[u8], _: TxMeta) -> i32 {
        if owner != OWNER || token != TOKEN {
            return -19;
        }
        match callback {
            ModuleTxCallback::WithDevice(f) => f(token, frame.as_ptr(), frame.len()),
            _ => -22,
        }
    }
    let Some((_, index)) = __install_module_netif_for_test(OWNER, TOKEN, [2, 5, 6, 8, 10, 13])
    else {
        return TestResult::Fail("module burst fixture unavailable");
    };
    DEVICE_CTXS
        .lock()
        .iter_mut()
        .find(|c| c.token == TOKEN)
        .unwrap()
        .net_iface
        .as_mut()
        .unwrap()
        .tx_callback = ModuleTxCallback::WithDevice(receive);
    let saved_gate = MODULE_TX_CALL_GATE.swap(gate as usize, Ordering::AcqRel);
    CALLS.store(0, Ordering::Relaxed);
    let result = (|| {
        // One complete Ethernet/IPv4/TCP packet with six payload bytes and
        // software-generated IPv4 and TCP checksums; no offload is needed.
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        frame[6..12].copy_from_slice(&[2, 5, 6, 8, 10, 13]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&46u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = 6;
        let src = [10, 0, 2, 15];
        let dst = [10, 0, 2, 2];
        frame[26..30].copy_from_slice(&src);
        frame[30..34].copy_from_slice(&dst);
        frame[34..36].copy_from_slice(&31_127u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443u16.to_be_bytes());
        frame[46] = 5 << 4;
        frame[47] = 0x18;
        frame[48..50].copy_from_slice(&4096u16.to_be_bytes());
        frame[54..].copy_from_slice(b"stream");
        let csum = narf_net::pkt_tcp::ipv4_pseudo_checksum(src, dst, &frame[34..]);
        frame[50..52].copy_from_slice(&csum.to_be_bytes());
        narf_net::pkt::set_ipv4_checksum(&mut frame[14..34]);
        let more = TxMeta::plain().with_more(true);
        let offloads = [
            TxMeta::with_csum(L4CsumKind::Tcp).with_more(true),
            TxMeta::with_tso(1460).with_more(true),
            TxMeta {
                vlan_tag: Some(7),
                ..more
            },
        ];
        kt_assert_eq!(module_net_tx_bridge(TOKEN, &frame, more), Ok(()));
        kt_assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        for meta in offloads {
            kt_assert_eq!(module_net_tx_bridge(TOKEN, &frame, meta), Err(()));
        }
        kt_assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        kt_assert_eq!(module_netif_enable_tx_queue(OWNER, TOKEN, index, 4), 0);
        kt_assert_eq!(module_net_tx_bridge(TOKEN, &frame, more), Ok(()));
        kt_assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        for meta in offloads {
            kt_assert_eq!(module_net_tx_bridge(TOKEN, &frame, meta), Err(()));
        }
        kt_assert_eq!(CALLS.load(Ordering::Relaxed), 2);
        kt_assert_eq!(module_netif_tx_complete(OWNER, TOKEN, index, 1, 60), 0);
        TestResult::Pass
    })();
    MODULE_TX_CALL_GATE.store(saved_gate, Ordering::Release);
    __remove_module_device_for_test(TOKEN);
    result
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "bus/module-tx",
    smoke_module_tx_burst_hint_reaches_legacy_callback
);

fn record_module_tx(owner: u64, token: u64, result: i32) {
    if let Some(ctx) = DEVICE_CTXS
        .lock()
        .iter_mut()
        .find(|ctx| ctx.owner == owner && ctx.token == token)
    {
        ctx.net_tx_callbacks = ctx.net_tx_callbacks.saturating_add(1);
        if result != 0 {
            ctx.net_tx_failures = ctx.net_tx_failures.saturating_add(1);
        }
    }
}

/// Register one copy-mode Ethernet interface for a module-owned device. The
/// permanent in-tree send trampoline carries `token` back to this context and
/// enters module text only through the lifecycle/domain gate.
pub fn module_netif_register(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    tx_callback: ModuleTxFn,
) -> Result<u32, i32> {
    module_netif_register_inner(owner, token, mac, ModuleTxCallback::Legacy(tx_callback))
}

/// Device-aware variant; the callback receives this context's validated token.
pub fn module_netif_register_with_context(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    tx_callback: ModuleTxCtxFn,
) -> Result<u32, i32> {
    module_netif_register_inner(owner, token, mac, ModuleTxCallback::WithDevice(tx_callback))
}

/// Metadata TX ABI: csum bits0..1 (none/TCP/UDP), bit2 MSS valid,
/// bit3 VLAN valid, bit4 more; MSS bits16..31, VLAN bits32..47.
pub fn module_netif_register_with_metadata(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    callback: extern "C" fn(u64, *const u8, usize, u64) -> i32,
) -> Result<u32, i32> {
    module_netif_register_inner(owner, token, mac, ModuleTxCallback::Metadata(callback))
}

fn module_netif_register_inner(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    tx_callback: ModuleTxCallback,
) -> Result<u32, i32> {
    let (cap, device) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return Err(-19);
        };
        if ctx.net_iface.is_some() {
            return Err(-16);
        }
        (ctx.cap, ctx.device)
    };
    if cap.invoke(DeviceOp(|| ())).is_err() {
        return Err(-19);
    }

    // A device with an open wireless session is a Wi-Fi interface: nl80211
    // binds a wiphy to its netdev by name, and userspace (NetworkManager,
    // udev's DEVTYPE=wlan) recognises Wi-Fi by the `wlan` name.
    let pattern = if crate::module_wireless::has_session(owner, token) {
        "wlan%d"
    } else {
        "eth%d"
    };
    let _setup = narf_net::iface::DriverSetup::begin();
    let name = narf_net::iface::register_with_context(pattern, mac, token, module_net_tx_bridge);
    let bus_info = match device.addr {
        crate::BusAddr::Pcie(address) => alloc::format!("{address:?}"),
        crate::BusAddr::Mmio(_) => alloc::string::String::new(),
    };
    let driver = MODULE_THUNKS
        .lock()
        .iter()
        .filter(|thunk| thunk.owner == owner && thunk.kind.matches(&device))
        .max_by_key(|thunk| thunk.kind.specificity())
        .map_or("module", |thunk| thunk.name);
    narf_net::iface::set_driver_info(&name, driver, None, bus_info);
    let Some(ifindex) = narf_net::iface::ifindex_of(&name) else {
        let _ = narf_net::iface::unregister(&name);
        return Err(-5);
    };

    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g
        .iter_mut()
        .find(|ctx| ctx.owner == owner && ctx.token == token)
    else {
        drop(g);
        let _ = narf_net::iface::unregister(&name);
        return Err(-19);
    };
    if ctx.net_iface.is_some() {
        drop(g);
        let _ = narf_net::iface::unregister(&name);
        return Err(-16);
    }
    ctx.net_iface = Some(ModuleNetIface {
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        ifindex,
        tx_callback,
        tx_queue: None,
        rx_drain: None,
    });
    Ok(ifindex)
}

/// Deregister one module-owned Ethernet interface: the explicit counterpart
/// of [`module_netif_register_inner`]. Takes the interface out of the bus
/// context (resetting its TX queue first) and out of the net registry, so
/// no new frame reaches module text through the TX bridge afterwards.
///
/// The unload sweep still tears the interface down without this call:
/// `teardown_device_ctx` unregisters whatever `net_iface` remains. This
/// export exists so a module's own exit (or a per-device remove) can drop
/// the interface deterministically before the sweep, in the same order
/// teardown uses. `-ENODEV` for a foreign device or no interface on it,
/// `-EINVAL` when the device has an interface under another ifindex.
pub fn module_netif_unregister(owner: u64, token: u64, ifindex: u32) -> i32 {
    let iface = {
        let mut g = DEVICE_CTXS.lock();
        let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
            return -19;
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        match ctx.net_iface.take() {
            None => return -19,
            Some(iface) if iface.ifindex != ifindex => {
                ctx.net_iface = Some(iface);
                return -22;
            }
            Some(iface) => iface,
        }
    };
    if let Some(queue) = iface.tx_queue {
        queue.reset(false);
    }
    let _ = narf_net::iface::unregister(&iface.name);
    0
}

/// Switch this module interface's transmit callback to a
/// [`ModuleTxMetaFn`], so frames reach the module with their offload
/// requests. `-ENODEV` / `-EINVAL` for a foreign device or ifindex.
pub fn module_netif_set_tx_meta_callback(
    owner: u64,
    token: u64,
    ifindex: u32,
    callback: ModuleTxMetaFn,
) -> i32 {
    let mut g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter_mut().find(|c| c.owner == owner && c.token == token) else {
        return -19;
    };
    if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
        return -19;
    }
    match ctx.net_iface.as_mut().filter(|i| i.ifindex == ifindex) {
        Some(iface) => {
            iface.tx_callback = ModuleTxCallback::WithMeta(callback, 0);
            0
        }
        None => -22,
    }
}

/// Whether this module interface transmits through a [`ModuleTxMetaFn`].
pub fn module_netif_tx_meta(owner: u64, token: u64, ifindex: u32) -> bool {
    DEVICE_CTXS
        .lock()
        .iter()
        .find(|c| c.owner == owner && c.token == token)
        .and_then(|c| c.net_iface.as_ref())
        .is_some_and(|i| {
            i.ifindex == ifindex && matches!(i.tx_callback, ModuleTxCallback::WithMeta(..))
        })
}

/// The PCI function and live device authority behind a module probe token,
/// for kernel-side services the module asks to act on its device (the PCI
/// bus PM layer of `narf_pci_pm_*`). `None` for a foreign or retired token.
pub fn module_pci_device(owner: u64, token: u64) -> Option<(BusDevice, Cap<BusDeviceCap, Write>)> {
    let (device, cap) = {
        let g = DEVICE_CTXS.lock();
        let ctx = g.iter().find(|c| c.owner == owner && c.token == token)?;
        (ctx.device, ctx.cap)
    };
    cap.invoke(DeviceOp(|| ())).ok()?;
    Some((device, cap))
}

/// The name of the netdev module `owner` registered on device `token`, if
/// its ifindex is `ifindex`. Lets a wireless family host bind its wiphy to
/// exactly that interface.
pub fn module_netif_has_metadata(owner: u64, token: u64, ifindex: u32) -> bool {
    let contexts = DEVICE_CTXS.lock();
    contexts
        .iter()
        .find(|c| c.owner == owner && c.token == token)
        .and_then(|c| c.net_iface.as_ref())
        .is_some_and(|i| {
            i.ifindex == ifindex && matches!(i.tx_callback, ModuleTxCallback::Metadata(_))
        })
}
pub fn module_netif_name(owner: u64, token: u64, ifindex: u32) -> Option<alloc::string::String> {
    DEVICE_CTXS
        .lock()
        .iter()
        .find(|ctx| ctx.owner == owner && ctx.token == token)
        .and_then(|ctx| ctx.net_iface.as_ref())
        .filter(|iface| iface.ifindex == ifindex)
        .map(|iface| alloc::string::String::from(iface.name.as_str()))
}

/// Publish carrier for exactly this module-owned device/interface.
/// Administrative interface state is unchanged.
pub fn module_netif_set_link(owner: u64, token: u64, ifindex: u32, carrier: bool) -> i32 {
    module_netif_set_link_info(owner, token, ifindex, carrier, 0, 0)
}

/// Publish negotiated speed/duplex. Zero means unknown; duplex 1=half, 2=full.
pub fn module_netif_set_link_info(
    owner: u64,
    token: u64,
    ifindex: u32,
    carrier: bool,
    speed: u32,
    duplex: u32,
) -> i32 {
    let duplex = match duplex {
        0 => None,
        1 => Some(narf_net::iface::LinkDuplex::Half),
        2 => Some(narf_net::iface::LinkDuplex::Full),
        _ => return -22,
    };

    let (cap, name) = {
        let contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return -19;
        };
        let Some(iface) = ctx
            .net_iface
            .as_ref()
            .filter(|iface| iface.ifindex == ifindex)
        else {
            return -22;
        };
        (ctx.cap, iface.name.clone())
    };
    match cap.invoke(DeviceOp(|| {
        narf_net::iface::set_link_metadata(
            &name,
            carrier,
            (carrier && speed != 0).then_some(speed),
            if carrier { duplex } else { None },
        )
    })) {
        Ok(true) => 0,
        Ok(false) => -19,
        Err(_) => -19,
    }
}

/// Deliver one copied receive frame from module memory into the kernel stack.
pub fn module_netif_rx(owner: u64, token: u64, ifindex: u32, frame: &mut [u8]) -> i32 {
    let (cap, name) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return -19;
        };
        let Some(iface) = ctx
            .net_iface
            .as_ref()
            .filter(|iface| iface.ifindex == ifindex)
        else {
            return -22;
        };
        (ctx.cap, iface.name.clone())
    };
    if cap.invoke(DeviceOp(|| ())).is_err() {
        return -19;
    }
    narf_net::iface::on_rx_frame_from(&name, frame);
    if let Some(ctx) = DEVICE_CTXS
        .lock()
        .iter_mut()
        .find(|ctx| ctx.owner == owner && ctx.token == token)
    {
        ctx.net_rx_frames = ctx.net_rx_frames.saturating_add(1);
    }
    0
}

/// Administrative state bits reported by [`module_netif_link_state`]:
/// link-up, carrier, radiotap link layer.
pub const MODULE_NETIF_LINK_UP: u32 = 1;
pub const MODULE_NETIF_CARRIER: u32 = 1 << 1;
pub const MODULE_NETIF_RADIOTAP: u32 = 1 << 2;

/// Link-layer values for [`module_netif_set_link_layer`]: Ethernet (the
/// station default) and radiotap (a monitor interface).
pub const MODULE_NETIF_LINK_ETHERNET: u32 = 0;
pub const MODULE_NETIF_LINK_RADIOTAP: u32 = 1;

/// Administrative state of exactly this module-owned device/interface, as
/// one flags word ([`MODULE_NETIF_LINK_UP`] / [`MODULE_NETIF_CARRIER`] /
/// [`MODULE_NETIF_RADIOTAP`]). A module's service pass reads it to learn
/// admin-UP/DOWN — the trigger the built-in monitor worker reads from the
/// netdev entry — without any netdev record crossing the KABI.
pub fn module_netif_link_state(owner: u64, token: u64, ifindex: u32) -> Result<u32, i32> {
    let (cap, name) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return Err(-19);
        };
        let Some(iface) = ctx
            .net_iface
            .as_ref()
            .filter(|iface| iface.ifindex == ifindex)
        else {
            return Err(-22);
        };
        (ctx.cap, iface.name.clone())
    };
    if cap.invoke(DeviceOp(|| ())).is_err() {
        return Err(-19);
    }
    let Some(entry) = narf_net::iface::lookup(&name) else {
        return Err(-19);
    };
    let mut state = 0u32;
    if entry.link_up {
        state |= MODULE_NETIF_LINK_UP;
    }
    if entry.carrier {
        state |= MODULE_NETIF_CARRIER;
    }
    if entry.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap {
        state |= MODULE_NETIF_RADIOTAP;
    }
    Ok(state)
}

/// Switch a down, carrier-free module interface's link representation (the
/// KABI form of `narf_net::iface::set_link_layer`). A real change bumps the
/// packet generation and retires bound packet hooks, so an old monitor token
/// cannot publish under the new representation.
pub fn module_netif_set_link_layer(owner: u64, token: u64, ifindex: u32, layer: u32) -> i32 {
    let layer = match layer {
        MODULE_NETIF_LINK_ETHERNET => narf_net::iface::LinkLayer::Ethernet,
        MODULE_NETIF_LINK_RADIOTAP => narf_net::iface::LinkLayer::Ieee80211Radiotap,
        _ => return -22,
    };
    let (cap, name) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return -19;
        };
        let Some(iface) = ctx
            .net_iface
            .as_ref()
            .filter(|iface| iface.ifindex == ifindex)
        else {
            return -22;
        };
        (ctx.cap, iface.name.clone())
    };
    match cap.invoke(DeviceOp(|| {
        narf_net::iface::set_link_layer(&name, layer).is_ok()
    })) {
        Ok(true) => 0,
        Ok(false) => -16,
        Err(_) => -19,
    }
}

/// One issued monitor-capture token: the kernel's `MonitorRxToken` behind
/// an opaque, owner-scoped, never-reused handle. The module holds only the
/// handle; every frame/end call re-validates the token's currency against
/// the live netdev (generation / namespace / mode rebind), exactly as
/// `narf_net::iface::on_monitor_frame_from` does for built-in drivers. A
/// handle survives no device teardown: [`teardown_device_ctx`] drops the
/// owner's tokens, and a token whose interface was rebound or removed
/// simply refuses its frames.
struct MonitorToken {
    handle: u64,
    owner: u64,
    /// The module probe device token the capture was begun against.
    dev: u64,
    /// The module monitor injection callback, once registered for this
    /// capture generation (`module_netif_monitor_enable_tx`).
    tx: Option<ModuleTxCtxFn>,
    token: narf_net::iface::MonitorRxToken,
}

static MONITOR_TOKENS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<MonitorToken>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_MONITOR_HANDLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Begin AF_PACKET monitor publication on exactly this module-owned
/// device/interface, after the module's native sniffer receipts. The
/// snapshot is taken here, in the kernel, so the token binds the same
/// generation / namespace / identity the built-in `begin_monitor_rx`
/// requires; the returned handle is the only thing that crosses to the
/// module. Fails `-16` when the interface is not an admin-UP radiotap
/// netdev or already has a live capture.
pub fn module_netif_monitor_begin(owner: u64, token: u64, ifindex: u32) -> Result<u64, i32> {
    let (cap, name) = {
        let g = DEVICE_CTXS.lock();
        let Some(ctx) = g
            .iter()
            .find(|ctx| ctx.owner == owner && ctx.token == token)
        else {
            return Err(-19);
        };
        let Some(iface) = ctx
            .net_iface
            .as_ref()
            .filter(|iface| iface.ifindex == ifindex)
        else {
            return Err(-22);
        };
        (ctx.cap, iface.name.clone())
    };
    if cap.invoke(DeviceOp(|| ())).is_err() {
        return Err(-19);
    }
    let Some(snapshot) = narf_net::iface::lookup(&name) else {
        return Err(-19);
    };
    let Some(rx_token) = narf_net::iface::begin_monitor_rx(&snapshot) else {
        return Err(-16);
    };
    let handle = NEXT_MONITOR_HANDLE
        .fetch_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |id| id.checked_add(1),
        )
        .map_err(|_| -75)?;
    MONITOR_TOKENS.lock().push(MonitorToken {
        handle,
        owner,
        dev: token,
        tx: None,
        token: rx_token,
    });
    Ok(handle)
}

/// Publish one validated radiotap+MPDU buffer only to AF_PACKET, under a
/// token [`module_netif_monitor_begin`] issued. `dev` is the module's probe
/// token: the device context must still be live, so a handle cannot publish
/// after its device retired. `-19` when the device, the handle, or the
/// owner is unknown, the token is stale after a rebind, or the frame fails
/// the radiotap validation `on_monitor_frame_from` performs.
pub fn module_netif_monitor_frame(owner: u64, dev: u64, token: u64, frame: &[u8]) -> i32 {
    if !DEVICE_CTXS
        .lock()
        .iter()
        .any(|ctx| ctx.owner == owner && ctx.token == dev)
    {
        return -19;
    }
    let rx_token = {
        let g = MONITOR_TOKENS.lock();
        match g.iter().find(|t| t.handle == token && t.owner == owner) {
            Some(entry) => entry.token,
            None => return -19,
        }
    };
    if narf_net::iface::on_monitor_frame_from(rx_token, frame) {
        0
    } else {
        -19
    }
}

/// End the capture a token [`module_netif_monitor_begin`] issued and drop
/// its handle. `dev` is the module's probe token: the device context must
/// still be live. Returns 0 whenever the handle belonged to the caller — a
/// token already retired by a rebind has nothing left to stop.
pub fn module_netif_monitor_end(owner: u64, dev: u64, token: u64) -> i32 {
    if !DEVICE_CTXS
        .lock()
        .iter()
        .any(|ctx| ctx.owner == owner && ctx.token == dev)
    {
        return -19;
    }
    let rx_token = {
        let mut g = MONITOR_TOKENS.lock();
        match g
            .iter()
            .position(|t| t.handle == token && t.owner == owner)
            .map(|index| g.remove(index).token)
        {
            Some(token) => token,
            None => return -19,
        }
    };
    let _ = narf_net::iface::end_monitor_rx(rx_token);
    0
}

/// The `narf_net` injection hook for a module monitor capture: the cookie
/// is the capture handle, so a retired generation hook finds no token
/// (or a token with no callback) and drops the frame, exactly as the
/// built-in hook drops a stale cookie. The frame reaches module text only
/// through the transmit call gate, which pins the live module and enters
/// its effective domain; no lock is held across that call.
fn module_monitor_tx_trampoline(cookie: u64, frame: &[u8]) -> Result<(), ()> {
    let (owner, dev, callback) = {
        let g = MONITOR_TOKENS.lock();
        match g.iter().find(|t| t.handle == cookie) {
            Some(entry) => (entry.owner, entry.dev, entry.tx.ok_or(())?),
            None => return Err(()),
        }
    };
    if !DEVICE_CTXS
        .lock()
        .iter()
        .any(|ctx| ctx.owner == owner && ctx.token == dev)
    {
        return Err(());
    }
    let rc = call_module_tx(
        owner,
        ModuleTxCallback::WithDevice(callback),
        dev,
        frame,
        narf_net::TxMeta::plain(),
    );
    if rc == 0 {
        Ok(())
    } else {
        Err(())
    }
}

/// Register the module monitor injection callback for the capture
/// generation `token` names: radiotap transmits on the monitor netdev
/// (`ieee80211_monitor_start_xmit`) reach `callback(dev, frame, len)`
/// through the transmit call gate for exactly that generation - DOWN,
/// mode, namespace, rebind or `module_netif_monitor_end` retire it with
/// the capture, and a fresh capture starts with no hook. This is the
/// module counterpart of the built-in `narf_net::iface::enable_monitor_tx`.
/// `-19` when the device, handle or owner is unknown or the handle was
/// begun against another device; `-16` when the generation is no longer
/// current (not admin-UP radiotap with carrier).
pub fn module_netif_monitor_enable_tx(
    owner: u64,
    dev: u64,
    token: u64,
    callback: ModuleTxCtxFn,
) -> i32 {
    if !DEVICE_CTXS
        .lock()
        .iter()
        .any(|ctx| ctx.owner == owner && ctx.token == dev)
    {
        return -19;
    }
    let rx_token = {
        let mut g = MONITOR_TOKENS.lock();
        match g
            .iter_mut()
            .find(|t| t.handle == token && t.owner == owner && t.dev == dev)
        {
            Some(entry) => {
                entry.tx = Some(callback);
                entry.token
            }
            None => return -19,
        }
    };
    if narf_net::iface::enable_monitor_tx(rx_token, token, module_monitor_tx_trampoline) {
        0
    } else {
        let mut g = MONITOR_TOKENS.lock();
        if let Some(entry) = g.iter_mut().find(|t| t.handle == token && t.owner == owner) {
            entry.tx = None;
        }
        -16
    }
}

fn module_probe_trampoline(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), ProbeError> {
    probe_module_match(
        MatchKind::VendorDevice {
            vendor: device.id.vendor,
            device: device.id.device,
        },
        device,
        cap,
    )
}

fn module_class_probe_trampoline(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), ProbeError> {
    let class = device.id.class;
    probe_module_match(
        MatchKind::ClassFull {
            class: (class >> 16) as u8,
            subclass: (class >> 8) as u8,
            prog_if: class as u8,
        },
        device,
        cap,
    )
}

fn probe_module_match(
    kind: MatchKind,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<(), ProbeError> {
    let thunk = MODULE_THUNKS
        .lock()
        .iter()
        .find(|t| t.kind == kind)
        .map(|t| (t.owner, t.thunk));
    let Some((owner, f)) = thunk else {
        return Err(ProbeError::NotForThisDriver);
    };
    // Install the datapath context (device + cap) so the module's probe can
    // drive the device through the datapath exports, then call the thunk.
    let token = addr_token(device.addr);
    install_device_ctx(owner, token, device, cap);
    // 0 => the module bound the device; keep the context (module owns it). A
    // negative errno => it declined; release the context + cap.
    match call_module_probe(owner, f, token, 0) {
        0 => Ok(()),
        error => {
            remove_device_ctx(token);
            if error == -19 {
                Err(ProbeError::NotForThisDriver)
            } else {
                Err(ProbeError::Other("module probe failed"))
            }
        }
    }
}

/// Register a PCI driver supplied by a loadable module. Reached from the
/// `narf_register_pci_driver` kernel-ABI export. `probe` is a [`ModuleProbeFn`]
/// passed as a raw address. Returns 0, or `-EINVAL` for a null probe.
///
/// # Safety
/// `probe` must be a valid [`ModuleProbeFn`] pointer that stays mapped for as
/// long as the match is registered.
pub unsafe fn register_module_pci_driver(
    owner: u64,
    name: &str,
    vendor: u16,
    device: u16,
    probe: usize,
) -> i32 {
    // SAFETY: the caller supplies the probe thunk and keeps it mapped.
    unsafe {
        register_module_match(
            owner,
            name,
            MatchKind::VendorDevice { vendor, device },
            probe,
            module_probe_trampoline,
        )
    }
}

/// Register a loadable module for one exact PCI class triple.
///
/// # Safety
/// `probe` must be a valid [`ModuleProbeFn`] and stay mapped for the
/// lifetime of the registration.
pub unsafe fn register_module_pci_class_driver(
    owner: u64,
    name: &str,
    class: u8,
    subclass: u8,
    prog_if: u8,
    probe: usize,
) -> i32 {
    // SAFETY: the caller supplies the probe thunk and keeps it mapped.
    unsafe {
        register_module_match(
            owner,
            name,
            MatchKind::ClassFull {
                class,
                subclass,
                prog_if,
            },
            probe,
            module_class_probe_trampoline,
        )
    }
}

unsafe fn register_module_match(
    owner: u64,
    name: &str,
    kind: MatchKind,
    probe: usize,
    trampoline: PciProbeFn,
) -> i32 {
    if probe == 0 {
        return -22; // -EINVAL
    }
    // SAFETY: the caller promises `probe` is a valid `ModuleProbeFn` address;
    // mirrors the `set_probe_log_hook` round-trip in this file.
    let thunk: ModuleProbeFn = unsafe { core::mem::transmute(probe) };
    let name = intern_name(name);
    {
        let mut g = MODULE_THUNKS.lock();
        if let Some(pos) = g.iter().position(|t| t.kind == kind) {
            if g[pos].owner != owner {
                return -16; // -EBUSY: another module owns this match.
            }
            g[pos].owner = owner;
            g[pos].name = name;
            g[pos].thunk = thunk;
        } else {
            g.push(ModuleThunk {
                owner,
                name,
                kind,
                thunk,
            });
        }
    }
    register(PciMatch {
        name,
        kind,
        probe: trampoline,
    });
    0
}

/// Remove every PCI match, callback and device context owned by one loadable
/// module. The caller must run the module's exit hook first so it can quiesce
/// hardware while its resources are still reachable, and must call this
/// before unmapping module text.
pub fn unregister_module_pci_drivers(owner: u64) {
    let owned_matches = {
        let mut thunks = MODULE_THUNKS.lock();
        let mut owned = Vec::new();
        for thunk in thunks.iter().filter(|t| t.owner == owner) {
            owned.push((thunk.name, thunk.kind));
        }
        thunks.retain(|t| t.owner != owner);
        owned
    };

    if !owned_matches.is_empty() {
        // The module's bindings go with its matches: a device it bound is
        // unbound, so diagnostics stop counting it and a later probe (a
        // reload, another driver) finds it free.
        let released: Vec<(BusDevice, &'static str)> = {
            let mut g = BOUND.lock();
            let released = g
                .iter()
                .filter(|b| owned_matches.iter().any(|(name, _)| b.name == *name))
                .map(|b| (b.device, b.name))
                .collect();
            g.retain(|b| !owned_matches.iter().any(|(name, _)| b.name == *name));
            released
        };
        for (device, name) in released {
            crate::pci_enable::driver_released(device.addr);
            crate::pci_events::emit(crate::pci_events::PciEvent::Unbound(device, name));
        }
        REGISTRY.lock().retain(|entry| {
            !owned_matches.iter().any(|(name, kind)| {
                entry.name == *name
                    && entry.kind == *kind
                    && (entry.probe as usize == module_probe_trampoline as usize
                        || entry.probe as usize == module_class_probe_trampoline as usize)
            })
        });
        crate::pci_events::emit(crate::pci_events::PciEvent::DriversChanged);
    }

    let contexts = {
        let mut all = DEVICE_CTXS.lock();
        let mut owned = Vec::new();
        let mut idx = 0;
        while idx < all.len() {
            if all[idx].owner == owner {
                owned.push(all.remove(idx));
            } else {
                idx += 1;
            }
        }
        owned
    };
    for ctx in contexts {
        teardown_device_ctx(ctx);
    }
}

#[doc(hidden)]
/// Test-only: look up a module-registered thunk, so a smoke can confirm the
/// registration round-trip reaches the module's probe. A real module's thunk
/// is called through the call gate, never bare.
pub fn __module_thunk_for_test(vendor: u16, device: u16) -> Option<ModuleProbeFn> {
    MODULE_THUNKS
        .lock()
        .iter()
        .find(|t| t.kind == MatchKind::VendorDevice { vendor, device })
        .map(|t| t.thunk)
}

#[doc(hidden)]
/// Test-only: devices currently recorded as bound by the match `name`.
pub fn __bound_count_for_test(name: &str) -> usize {
    BOUND.lock().iter().filter(|b| b.name == name).count()
}

#[doc(hidden)]
pub fn __module_device_context_count_for_test(owner: u64) -> usize {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .count()
}

#[doc(hidden)]
pub fn __module_dma_buffer_count_for_test(owner: u64) -> usize {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.dmabufs.iter().flatten().count())
        .sum()
}

#[doc(hidden)]
pub fn __module_callback_invocation_count_for_test(owner: u64) -> u64 {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.callback_invocations)
        .sum()
}

#[doc(hidden)]
pub fn __module_callback_failure_count_for_test(owner: u64) -> u64 {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.callback_failures)
        .sum()
}

#[doc(hidden)]
pub fn __module_irq_vector_count_for_test(owner: u64) -> usize {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.irqs.len())
        .sum()
}

#[doc(hidden)]
pub fn __module_netif_count_for_test(owner: u64) -> usize {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner && ctx.net_iface.is_some())
        .count()
}

/// Device tokens and interface indices retained by one module's registrations.
#[doc(hidden)]
pub fn __module_netif_instances_for_test(owner: u64) -> Vec<(u64, u32)> {
    DEVICE_CTXS
        .lock()
        .iter()
        .filter(|ctx| ctx.owner == owner)
        .filter_map(|ctx| {
            ctx.net_iface
                .as_ref()
                .map(|iface| (ctx.token, iface.ifindex))
        })
        .collect()
}

#[doc(hidden)]
pub fn __module_netif_stats_for_test(owner: u64) -> (u64, u64, u64) {
    let g = DEVICE_CTXS.lock();
    g.iter()
        .filter(|ctx| ctx.owner == owner)
        .fold((0, 0, 0), |(tx, tx_err, rx), ctx| {
            (
                tx.saturating_add(ctx.net_tx_callbacks),
                tx_err.saturating_add(ctx.net_tx_failures),
                rx.saturating_add(ctx.net_rx_frames),
            )
        })
}

#[doc(hidden)]
pub fn __module_netif_mac_for_test(owner: u64) -> Option<[u8; 6]> {
    let name = {
        let g = DEVICE_CTXS.lock();
        g.iter()
            .find(|ctx| ctx.owner == owner)
            .and_then(|ctx| ctx.net_iface.as_ref())
            .map(|iface| iface.name.clone())
    };
    narf_net::iface::lookup(&name?).map(|iface| iface.mac)
}

#[doc(hidden)]
pub fn __module_dma_read_for_test(owner: u64, handle: u64, offset: u64, dst: &mut [u8]) -> bool {
    let token = DEVICE_CTXS
        .lock()
        .iter()
        .find(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.token);
    token.is_some_and(|token| module_dma_read(owner, token, handle, offset, dst) == 0)
}

#[doc(hidden)]
pub fn __module_dma_write_for_test(owner: u64, handle: u64, offset: u64, src: &[u8]) -> bool {
    let token = DEVICE_CTXS
        .lock()
        .iter()
        .find(|ctx| ctx.owner == owner)
        .map(|ctx| ctx.token);
    token.is_some_and(|token| module_dma_write(owner, token, handle, offset, src) == 0)
}

#[doc(hidden)]
pub fn __module_netif_send_for_test(owner: u64, frame: &[u8]) -> bool {
    let name = {
        let g = DEVICE_CTXS.lock();
        g.iter()
            .find(|ctx| ctx.owner == owner)
            .and_then(|ctx| ctx.net_iface.as_ref())
            .map(|iface| iface.name.clone())
    };
    name.is_some_and(|name| narf_net::iface::send_on(&name, frame).is_ok())
}

#[doc(hidden)]
pub fn __module_netif_send_for_device_for_test(owner: u64, token: u64, frame: &[u8]) -> bool {
    let name = DEVICE_CTXS
        .lock()
        .iter()
        .find(|ctx| ctx.owner == owner && ctx.token == token)
        .and_then(|ctx| ctx.net_iface.as_ref())
        .map(|iface| iface.name.clone());
    name.is_some_and(|name| narf_net::iface::send_on(&name, frame).is_ok())
}

#[doc(hidden)]
/// Test-only: give `(owner, token)` a module device context (a fabricated
/// virtio-mmio function no hardware backs) and a module netdev registered the
/// way `narf_netif_register_with_context` does, returning its name and
/// ifindex. Lets a wireless family host's tests bind a wiphy to a real
/// netdev. [`__remove_module_device_for_test`] tears it down.
pub fn __install_module_netif_for_test(
    owner: u64,
    token: u64,
    mac: [u8; 6],
) -> Option<(alloc::string::String, u32)> {
    let device = BusDevice {
        addr: crate::BusAddr::Mmio(narf_memory::PhysAddr::new(0)),
        kind: BusKind::VirtioMmio {
            base: narf_memory::PhysAddr::new(0),
            len: 0x200,
            device_id: 1,
        },
        id: crate::DeviceId {
            vendor: 0xffff,
            device: 0xffff,
            class: 0x028000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
    };
    install_netif_fixture(owner, token, mac, device)
}

#[doc(hidden)]
/// Test-only: as [`__install_module_netif_for_test`], for a PCI function of
/// segment 0. A Devicetree boot has DMA facts for PCI functions alone
/// (`crate::dma::configure`), so a smoke whose netdev transmits owned frames
/// needs this one. Nothing answers at the address: config reads are all-ones.
pub fn __install_module_pci_netif_for_test(
    owner: u64,
    token: u64,
    mac: [u8; 6],
) -> Option<(alloc::string::String, u32)> {
    let addr = crate::PcieAddr::new(0, 0xfe, 0x1f, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
        id: crate::DeviceId {
            vendor: 0xffff,
            device: 0xffff,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
    };
    install_netif_fixture(owner, token, mac, device)
}

fn install_netif_fixture(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    device: BusDevice,
) -> Option<(alloc::string::String, u32)> {
    extern "C" fn discard_tx(_token: u64, _frame: *const u8, _len: usize) -> i32 {
        0
    }
    install_device_ctx(
        owner,
        token,
        device,
        Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    );
    let ifindex = module_netif_register_with_context(owner, token, mac, discard_tx).ok()?;
    Some((module_netif_name(owner, token, ifindex)?, ifindex))
}

#[doc(hidden)]
/// Test-only: tear down a context [`__install_module_netif_for_test`] made.
pub fn __remove_module_device_for_test(token: u64) {
    remove_device_ctx(token);
}

/// Install an exact PCI endpoint and retained grant for native KABI fixtures.
#[cfg(feature = "kernel-test")]
#[doc(hidden)]
pub fn __install_module_pci_device_for_test(
    owner: u64,
    token: u64,
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) {
    assert!(matches!(device.kind, BusKind::Pcie { .. }));
    install_device_ctx(owner, token, device, cap);
}

#[doc(hidden)]
/// Test-only: reset the registry between smokes. Keeps tests
/// hermetic without exposing a public clear path.
pub fn __reset_for_test() {
    let contexts = {
        let mut contexts = DEVICE_CTXS.lock();
        core::mem::take(&mut *contexts)
    };
    for ctx in contexts {
        teardown_device_ctx(ctx);
    }
    REGISTRY.lock().clear();
    MODULE_THUNKS.lock().clear();
    INTERNED_NAMES.lock().clear();
    REMOVE_FNS.lock().clear();
    SHUTDOWN_FNS.lock().clear();
    BOUND.lock().clear();
    FAILED.lock().clear();
    MONITOR_TOKENS.lock().clear();
}

fn smoke_module_dma_quarantine_survives_context_teardown() -> narf_kernel_test::TestResult {
    use crate::{BusAddr, BusKind, DeviceId};
    use narf_kernel_test::TestResult;
    use narf_memory::PhysAddr;
    let owner = 0x1_2250;
    let token = 0x1_2251;
    // A PCI function that is not there, in the domain of the host bridge: that is
    // where a function's DMA configuration comes from on aarch64.
    let addr = crate::PcieAddr::new(0, 0x7d, 0, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
        id: DeviceId {
            vendor: 0xffff,
            device: 0xffff,
            class: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
    };
    // No address from this test is ever exposed to hardware. Therefore it is
    // safe to clean up the deliberately quarantined allocation after checking
    // the real teardown path retained it.
    for retain in [false, true] {
        install_device_ctx(
            owner,
            token,
            device,
            Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
        );
        let handle = module_dma_alloc(owner, token, 4096, narf_lib::id::DomainId::DRIVER_0);
        if handle == 0 {
            return TestResult::Fail("module DMA fixture allocation");
        }
        let cap = {
            let contexts = DEVICE_CTXS.lock();
            contexts.iter().find(|c| c.token == token).unwrap().dmabufs[(handle - 1) as usize]
                .unwrap()
        };
        if module_dma_retain_on_teardown(owner + 1, token, true) != -19 {
            return TestResult::Fail("foreign module changed DMA retention");
        }
        if module_dma_retain_on_teardown(owner, token, retain) != 0 {
            return TestResult::Fail("owner cannot set DMA retention");
        }
        remove_device_ctx(token);
        let kept = narf_io::resolve(cap.slot().index).is_some();
        if retain {
            narf_io::unregister(cap);
        }
        if kept != retain {
            return TestResult::Fail("DMA quarantine did not survive context teardown");
        }
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus", smoke_module_dma_quarantine_survives_context_teardown);

// ── Device-specific PCI configuration window (FullMAC PCIe drivers) ──────
//
// brcmfmac selects its BAR0 backplane window, rings the SBMBX doorbell and
// parks/enables decode through PCI configuration space (Linux
// `brcmf_pcie_select_core`, `brcmf_pcie_send_mb_data`, `brcmf_pcie_probe`).
// These entries give a module exactly that: dword access to the
// device-specific region 0x40..0x100, never the standard header (BARs, the
// capability pointer), and never a write into the structures the kernel owns
// there — the PM, MSI, MSI-X and PCI Express capabilities and every
// capability header (the list links). Vendor-specific capability bodies,
// where Broadcom's window registers live, stay writable. The Command
// register is reachable only for decode, bus mastering and INTx disable.
// Reached from `narf_pci_config_write32` /
// `narf_pci_command`.

/// First and one-past-last offsets of the module configuration window.
const MODULE_CFG_START: u16 = 0x40;
const MODULE_CFG_END: u16 = 0x100;

fn module_cfg_ctx(owner: u64, token: u64) -> Result<(Cap<BusDeviceCap, Write>, BusDevice), i32> {
    let g = DEVICE_CTXS.lock();
    let Some(ctx) = g.iter().find(|c| c.owner == owner && c.token == token) else {
        return Err(-19);
    };
    if !matches!(ctx.device.addr, BusAddr::Pcie(_)) {
        return Err(-95);
    }
    Ok((ctx.cap, ctx.device))
}

/// Whether a dword write at `offset` stays clear of every kernel-owned
/// capability structure (see the block comment). Walks the standard
/// capability list through the cap-gated config accessors; called inside
/// the device invocation.
fn module_cfg_write_allowed(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
) -> Result<bool, crate::pci::PciError> {
    let status = crate::pci::read_config32(cap, device, 0x04)? >> 16;
    if status == 0xFFFF {
        return Err(crate::pci::PciError::NotReady);
    }
    if status & (1 << 4) == 0 {
        return Ok(true);
    }
    let mut next = (crate::pci::read_config32(cap, device, 0x34)? & 0xFC) as u16;
    let (lo, hi) = (offset, offset + 4);
    for _ in 0..48 {
        if next < MODULE_CFG_START {
            break;
        }
        let header = crate::pci::read_config32(cap, device, next)?;
        if header == u32::MAX {
            return Err(crate::pci::PciError::NotReady);
        }
        let id = header as u8;
        let control = (header >> 16) as u16;
        let len: u16 = match id {
            crate::pci_cap::id::POWER_MGMT => 8,
            crate::pci_cap::id::MSI => match (control & (1 << 7) != 0, control & (1 << 8) != 0) {
                (false, false) => 12,
                (true, false) => 16,
                (false, true) => 20,
                (true, true) => 24,
            },
            crate::pci_cap::id::MSI_X => 12,
            crate::pci_cap::id::PCI_EXPRESS => 0x3C,
            // Every other capability: its header dword (id, next, and the
            // vendor-specific length byte) stays the kernel's.
            _ => 4,
        };
        if lo < next + len && next < hi {
            return Ok(false);
        }
        next = ((header >> 8) & 0xFC) as u16;
    }
    Ok(true)
}

fn module_cfg_offset_ok(offset: u16) -> bool {
    offset % 4 == 0 && (MODULE_CFG_START..MODULE_CFG_END).contains(&offset)
}

/// Write config dword `offset` of a module-owned PCI function: inside
/// 0x40..0x100, dword-aligned, and outside every kernel-owned capability
/// structure (`-EPERM` otherwise).
pub fn module_pci_config_write32(
    owner: u64,
    token: u64,
    offset: u16,
    value: u32,
) -> Result<(), i32> {
    if !module_cfg_offset_ok(offset) {
        return Err(-22);
    }
    let (cap, device) = module_cfg_ctx(owner, token)?;
    match cap.invoke(DeviceOp(|| {
        if !module_cfg_write_allowed(&cap, &device, offset)? {
            return Ok(false);
        }
        crate::pci::write_config32(&cap, &device, offset, value).map(|()| true)
    })) {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err(-1),
        _ => Err(-5),
    }
}

#[cfg(feature = "kernel-test")]
fn smoke_module_pci_cfg_window_validates() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const UNKNOWN: u64 = (0x57u64 << 56) | 0xFEFF;
    // Offsets outside the window or unaligned, and bits outside the allowed
    // Command set, are refused before the context lookup; an unknown token
    // after it.
    if module_pci_config_write32(1, UNKNOWN, 0x10, 0) != Err(-22)
        || module_pci_config_write32(1, UNKNOWN, 0x100, 0) != Err(-22)
        || module_pci_config_write32(1, UNKNOWN, 0x82, 0) != Err(-22)
        || module_pci_config_write32(1, UNKNOWN, 0x80, 0) != Err(-19)
        || module_pci_command(1, UNKNOWN, 0x0001, 0) != Err(-22)
        || module_pci_command(1, UNKNOWN, 0x0004, 0x0004) != Err(-22)
        || module_pci_command(1, UNKNOWN, 0, 0x0004) != Err(-19)
    {
        return TestResult::Fail("module PCI config window accepted a bad offset, bit or token");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("bus", smoke_module_pci_cfg_window_validates);

/// A module monitor token is generation-bound: a link-layer rebind retires
/// it, and only a fresh begin on the new generation publishes again.
/// The radiotap frame is built from the Linux layout (version 0, FLAGS +
/// CHANNEL present, a 24-byte management MPDU), not from production output.
fn smoke_module_netif_monitor_token_generation_fence() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let owner = 0x1_2260;
    let token = 0x1_2261;
    let mac = [0x02, 0x00, 0x5e, 0x00, 0x53, 0x99];
    let Some((name, ifindex)) = __install_module_netif_for_test(owner, token, mac) else {
        return TestResult::Fail("monitor token fixture netdev install");
    };
    let cleanup = |name: &str| {
        narf_net::iface::set_link_state(name, false);
        __remove_module_device_for_test(token);
    };
    // A version-0 radiotap header (FLAGS + CHANNEL present) + a beacon MPDU.
    let mut frame = alloc::vec![0u8; 14 + 28];
    frame[2..4].copy_from_slice(&14u16.to_le_bytes());
    frame[4..8].copy_from_slice(&0x2au32.to_le_bytes());
    frame[10..12].copy_from_slice(&5180u16.to_le_bytes());
    frame[12..14].copy_from_slice(&0x0100u16.to_le_bytes());
    frame[14] = 0x80;
    if module_netif_link_state(owner, token, ifindex) != Ok(0)
        || module_netif_link_state(owner + 1, token, ifindex) != Err(-19)
        || module_netif_link_state(owner, token, ifindex + 1) != Err(-22)
        || module_netif_set_link_layer(owner, token, ifindex, 2) != -22
        || module_netif_set_link_layer(owner, token, ifindex, MODULE_NETIF_LINK_RADIOTAP) != 0
        || module_netif_link_state(owner, token, ifindex) != Ok(MODULE_NETIF_RADIOTAP)
        || module_netif_monitor_begin(owner, token, ifindex) != Err(-16)
    {
        cleanup(&name);
        return TestResult::Fail("monitor link-state query or radiotap switch");
    }
    narf_net::iface::set_link_state(&name, true);
    if module_netif_link_state(owner, token, ifindex)
        != Ok(MODULE_NETIF_LINK_UP | MODULE_NETIF_RADIOTAP)
    {
        cleanup(&name);
        return TestResult::Fail("admin-UP did not reach the module link-state query");
    }
    let handle = match module_netif_monitor_begin(owner, token, ifindex) {
        Ok(handle) => handle,
        Err(_) => {
            cleanup(&name);
            return TestResult::Fail("monitor begin on an admin-UP radiotap netdev");
        }
    };
    if module_netif_monitor_begin(owner, token, ifindex) != Err(-16)
        || module_netif_monitor_frame(owner, token, handle, &frame) != 0
        || module_netif_monitor_frame(owner + 1, token, handle, &frame) != -19
        || module_netif_monitor_frame(owner, token, handle + 1000, &frame) != -19
        || module_netif_monitor_frame(owner, token, handle, &[0u8; 4]) != -19
        || !narf_net::iface::lookup(&name).is_some_and(|entry| entry.carrier)
    {
        cleanup(&name);
        return TestResult::Fail("monitor publication or foreign/stale handle checks");
    }
    // Injection: no hook drops radiotap transmits; registering the
    // module callback for this generation delivers them through the tx
    // call gate, and a foreign owner/device cannot register.
    {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static INJECTED: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn inject_cb(dev: u64, frame: *const u8, len: usize) -> i32 {
            if dev != 0x1_2261 || frame.is_null() || len != 42 {
                return -22;
            }
            INJECTED.fetch_add(1, Ordering::Relaxed);
            0
        }
        fn gate(
            owner: u64,
            callback: ModuleTxCallback,
            dev: u64,
            frame: &[u8],
            _: narf_net::TxMeta,
        ) -> i32 {
            if owner != 0x1_2260 {
                return -19;
            }
            match callback {
                ModuleTxCallback::WithDevice(f) => f(dev, frame.as_ptr(), frame.len()),
                _ => -22,
            }
        }
        let Some(dev) = narf_net::iface::lookup(&name) else {
            cleanup(&name);
            return TestResult::Fail("monitor injection snapshot");
        };
        if dev.xmit(&frame).is_ok()
            || module_netif_monitor_enable_tx(owner + 1, token, handle, inject_cb) != -19
            || module_netif_monitor_enable_tx(owner, token + 1, handle, inject_cb) != -19
            || module_netif_monitor_enable_tx(owner, token, handle + 1000, inject_cb) != -19
            || module_netif_monitor_enable_tx(owner, token, handle, inject_cb) != 0
        {
            cleanup(&name);
            return TestResult::Fail("monitor injection registration checks");
        }
        let saved_gate = MODULE_TX_CALL_GATE.swap(gate as usize, Ordering::AcqRel);
        INJECTED.store(0, Ordering::Relaxed);
        let delivered = dev.xmit(&frame).is_ok() && INJECTED.load(Ordering::Relaxed) == 1;
        MODULE_TX_CALL_GATE.store(saved_gate, Ordering::Release);
        if !delivered {
            cleanup(&name);
            return TestResult::Fail("monitor injection did not reach the module callback");
        }
    }
    // Rebind: DOWN, back to Ethernet — the generation bump retires the token.
    narf_net::iface::set_link_state(&name, false);
    if module_netif_set_link_layer(owner, token, ifindex, MODULE_NETIF_LINK_ETHERNET) != 0
        || module_netif_monitor_frame(owner, token, handle, &frame) != -19
        || module_netif_monitor_begin(owner, token, ifindex) != Err(-16)
    {
        cleanup(&name);
        return TestResult::Fail("stale monitor token published after a mode rebind");
    }
    if module_netif_monitor_end(owner, token, handle) != 0
        || module_netif_monitor_frame(owner, token, handle, &frame) != -19
    {
        cleanup(&name);
        return TestResult::Fail("ended monitor token still published");
    }
    // A fresh begin on the new generation publishes again.
    if module_netif_set_link_layer(owner, token, ifindex, MODULE_NETIF_LINK_RADIOTAP) != 0 {
        cleanup(&name);
        return TestResult::Fail("radiotap switch after a rebind");
    }
    narf_net::iface::set_link_state(&name, true);
    let fresh = match module_netif_monitor_begin(owner, token, ifindex) {
        Ok(handle) => handle,
        Err(_) => {
            cleanup(&name);
            return TestResult::Fail("monitor re-begin after a rebind");
        }
    };
    if fresh == handle
        || module_netif_monitor_frame(owner, token, fresh, &frame) != 0
        || module_netif_monitor_end(owner, token, fresh) != 0
        || module_netif_monitor_frame(owner, token, fresh, &frame) != -19
        || narf_net::iface::lookup(&name).is_some_and(|entry| entry.carrier)
    {
        cleanup(&name);
        return TestResult::Fail("monitor re-begin reused a retired handle or left carrier up");
    }
    // Device teardown drops a live handle with the interface.
    narf_net::iface::set_link_state(&name, true);
    let live = match module_netif_monitor_begin(owner, token, ifindex) {
        Ok(handle) => handle,
        Err(_) => {
            cleanup(&name);
            return TestResult::Fail("monitor begin for the teardown check");
        }
    };
    __remove_module_device_for_test(token);
    if module_netif_monitor_frame(owner, token, live, &frame) != -19 {
        return TestResult::Fail("monitor token outlived its device teardown");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus", smoke_module_netif_monitor_token_generation_fence);

/// Autoload matching for modalias-driven module loading: a device already
/// bound to a built-in driver never autoloads, an exact id match beats a
/// class match, a class match only autoloads when a module is actually
/// available, and no modalias means no match at all.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleAutoloadMatchInput {
    /// modalias present.
    pub modalias_present: bool,
    /// exact id match.
    pub exact_id_match: bool,
    /// class match.
    pub class_match: bool,
    /// builtin bound.
    pub builtin_bound: bool,
    /// module available.
    pub module_available: bool,
}

/// Outcome of the module autoload match decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleAutoloadMatchDecision {
    /// AutoloadExact.
    AutoloadExact,
    /// AutoloadClass.
    AutoloadClass,
    /// SkipBuiltin.
    SkipBuiltin,
    /// NoModule.
    NoModule,
    /// NoMatch.
    NoMatch,
}

/// Decide the module autoload match outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_module_autoload_match(
    input: ModuleAutoloadMatchInput,
) -> ModuleAutoloadMatchDecision {
    if input.builtin_bound {
        return ModuleAutoloadMatchDecision::SkipBuiltin;
    }
    if !input.modalias_present {
        return ModuleAutoloadMatchDecision::NoMatch;
    }
    if input.exact_id_match && input.module_available {
        return ModuleAutoloadMatchDecision::AutoloadExact;
    }
    if input.class_match && input.module_available {
        return ModuleAutoloadMatchDecision::AutoloadClass;
    }
    if input.exact_id_match || input.class_match {
        return ModuleAutoloadMatchDecision::NoModule;
    }
    ModuleAutoloadMatchDecision::NoMatch
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn module_autoload_match_decision_code(decision: ModuleAutoloadMatchDecision) -> u32 {
    match decision {
        ModuleAutoloadMatchDecision::AutoloadExact => 0,
        ModuleAutoloadMatchDecision::AutoloadClass => 1,
        ModuleAutoloadMatchDecision::SkipBuiltin => 2,
        ModuleAutoloadMatchDecision::NoModule => 3,
        ModuleAutoloadMatchDecision::NoMatch => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn module_autoload_match_is_refusal(decision: ModuleAutoloadMatchDecision) -> bool {
    let _ = decision;
    false
}

#[cfg(feature = "kernel-test")]
mod module_autoload_match_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_module_autoload_match_wave3700() -> TestResult {
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: true,
            exact_id_match: true,
            class_match: true,
            builtin_bound: true,
            module_available: true,
        }) != ModuleAutoloadMatchDecision::SkipBuiltin
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: false,
            exact_id_match: true,
            class_match: false,
            builtin_bound: false,
            module_available: true,
        }) != ModuleAutoloadMatchDecision::NoMatch
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: true,
            exact_id_match: true,
            class_match: true,
            builtin_bound: false,
            module_available: true,
        }) != ModuleAutoloadMatchDecision::AutoloadExact
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: true,
            exact_id_match: false,
            class_match: true,
            builtin_bound: false,
            module_available: true,
        }) != ModuleAutoloadMatchDecision::AutoloadClass
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: true,
            exact_id_match: true,
            class_match: false,
            builtin_bound: false,
            module_available: false,
        }) != ModuleAutoloadMatchDecision::NoModule
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if decide_module_autoload_match(ModuleAutoloadMatchInput {
            modalias_present: true,
            exact_id_match: false,
            class_match: false,
            builtin_bound: false,
            module_available: true,
        }) != ModuleAutoloadMatchDecision::NoMatch
        {
            return TestResult::Fail("module-autoload-match decision wrong");
        }
        if module_autoload_match_decision_code(ModuleAutoloadMatchDecision::AutoloadExact) != 0 {
            return TestResult::Fail("module-autoload-match decision code wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/src", smoke_module_autoload_match_wave3700);
}
