// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Read-only device registry.
//!
//! Stage-2-side-track: a single `Vec<BusDevice>` behind an
//! `IrqSafeSpinLock<Option<...>>`, populated once by `init` and then
//! only read. Stage-3 Wave 2 rewires this on top of `rcu/` so
//! `devices()` is lock-free while hot-plug appends in parallel (spec
//! §3.2, §4 invariant: "registry is read-mostly and uses RCU for
//! lookups").
//!
//! The claim API is the cap-gated `Cap<BusRegistry, Claim>` →
//! `Cap<BusDevice, _>` flow per `bus/` §3.3. That whole surface depends
//! on the Wave-2 cap table, which isn't in this worktree. We expose a
//! placeholder `claim_device(BusAddr)` that returns a plain
//! `BusDeviceHandle` — structurally the right shape, missing the
//! capability typing. The main agent rewires this in Wave 2; see
//! `STAGE3.md` critical path "bus side track supplies claim".

use alloc::vec::Vec;
use core::fmt;

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;

/// Cap-type marker for a specific claimed bus device. `Cap<BusDeviceCap,
/// Write>` is the Stage-3 counterpart of the spec §3.3 `Cap<BusDevice, _>`
/// bundle — the bus crate hands it out on successful `claim_device_cap`
/// and both `msix::enable_msix` and the Stage-4 BAR / IRQ / DMA flow
/// gate on it. The `Cap` kind is `CapKind::BusDevice` so it dovetails
/// with the workspace registry.
#[derive(Debug)]
pub struct BusDeviceCap;
impl CapType for BusDeviceCap {
    const KIND: CapKind = CapKind::BusDevice;
}

/// Cap-type marker for the bus-level registry authority. Held by the
/// subsystem that's allowed to subscribe to hot-plug events, walk the
/// whole registry, or mint `Cap<BusDeviceCap, _>` on behalf of another
/// domain. TCB-only mint path via `bootstrap_registry_authority`.
#[derive(Debug)]
pub struct BusRegistryCap;
impl CapType for BusRegistryCap {
    const KIND: CapKind = CapKind::BusRegistry;
}

/// Registry error surface. Today `NotFound` / `NotInitialised` are the
/// boot-time-enumeration cases; `AuthorityRevoked` surfaces when the
/// caller's authority cap fails its epoch check.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    NotFound,
    NotInitialised,
    AuthorityRevoked,
}

impl From<CapError> for ClaimError {
    fn from(_: CapError) -> Self {
        ClaimError::AuthorityRevoked
    }
}

/// Handle returned by `claim_device`. Wave-2 placeholder — once
/// `Cap<BusDevice, _>` exists, this becomes
/// `Cap<BusDevice, Map | Irq | Dma>` (spec §3.3 bundle). For now it
/// simply carries the `BusDevice` snapshot out by value.
#[derive(Copy, Clone)]
pub struct BusDeviceHandle {
    pub device: BusDevice,
}

impl fmt::Debug for BusDeviceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusDeviceHandle")
            .field("device", &self.device)
            .finish()
    }
}

/// Arena-backed: hotplug/VMD appends can run inside a driver
/// domain, and the registry buffer must not key itself to that
/// domain for FRAME/syscall readers. The `Vec` handed to
/// `install`/`append_devices` is a transient caller buffer;
/// entries are copied into arena storage here.
static REGISTRY: IrqSafeSpinLock<Option<narf_lib::tcb_arena::TcbVec<BusDevice>>> =
    IrqSafeSpinLock::new(None);

/// Install the registry from a vector of enumerated devices. The
/// canonical callers are `bus::x86_64::enumerate` and
/// `bus::aarch64::enumerate`; tests may call this directly with a
/// synthetic set. A second call replaces the registry — the intent
/// is that only `init` (called once by each arch backend) calls this,
/// but leaving it idempotent keeps per-arch tests independent.
pub fn install(devices: Vec<BusDevice>) {
    let mut stored = narf_lib::tcb_arena::TcbVec::new();
    stored.extend_from_slice(&devices);
    let mut g = REGISTRY.lock();
    *g = Some(stored);
}

/// Append additional devices to the existing registry. Used by the
/// Intel VMD driver to inject children discovered behind a VMD bridge
/// into the same registry the host PCIe walk feeds, so existing
/// drivers (NVMe, etc.) can find them through `devices()`.
///
/// VMD children get a synthetic non-zero `segment` (the VMD instance
/// number, offset by `VMD_SEGMENT_BASE`) so the addr key is unique
/// even when their bus/device/function coordinates collide with the
/// host PCIe domain. No-op when the registry hasn't been initialised.
pub fn append_devices(extra: Vec<BusDevice>) {
    let mut g = REGISTRY.lock();
    match g.as_mut() {
        Some(v) => v.extend_from_slice(&extra),
        None => {
            let mut stored = narf_lib::tcb_arena::TcbVec::new();
            stored.extend_from_slice(&extra);
            *g = Some(stored);
        }
    }
}

/// [`append_devices`] for real hardware discovery (hotplug
/// rescan, VMD children, SR-IOV VFs, brcmstb enumeration):
/// after appending, park inherited PCI bus mastering on the
/// functions that were not already registered, before any
/// driver can probe them (#4158 slice 2 remainder — the
/// boot sweep in `park_inherited_state_all` only covers
/// the initial enumeration). A function the previous owner
/// (Linux, across kexec; firmware; a PF driver that left a
/// VF mastering) left with `BUS_MASTER` set must not DMA
/// into RAM this kernel has reused while it waits for
/// probe; the probing driver re-enables mastering only
/// after it owns its rings, the existing probe contract.
///
/// Already-registered addresses are never parked: a repeat
/// append of a live, driver-owned function must not cut
/// mastering under it. Synthetic/test appends keep plain
/// [`append_devices`] — their `cfg_phys` is not real config
/// space and must not be touched.
pub fn append_devices_parked(extra: Vec<BusDevice>) {
    let fresh: Vec<BusDevice> = {
        let g = REGISTRY.lock();
        let known: &[BusDevice] = g.as_ref().map_or(&[], |v| v.as_slice());
        let mut fresh: Vec<BusDevice> = Vec::new();
        for d in &extra {
            if !known.iter().any(|k| k.addr == d.addr) && !fresh.iter().any(|f| f.addr == d.addr) {
                fresh.push(*d);
            }
        }
        fresh
    };
    append_devices(extra);
    park_inherited_state_for(&fresh);
}

/// Park inherited bus mastering and MSI/MSI-X delivery on
/// `devices` (PCIe functions only; failures ignored — an absent
/// function reads all-ones and is never written, see
/// [`crate::pci::park_inherited_mastering`] and
/// [`crate::pci::park_inherited_interrupts`]). Callers must
/// have appended the devices first: `claim_device_cap`
/// resolves through the registry.
fn park_inherited_state_for(devices: &[BusDevice]) {
    let authority = bootstrap_registry_authority();
    for device in devices {
        if !matches!(device.kind, crate::BusKind::Pcie { .. }) {
            continue;
        }
        if let Ok((_, cap)) = claim_device_cap(&authority, device.addr) {
            let mastering = crate::pci::park_inherited_mastering(&cap, device);
            let interrupts = crate::pci::park_inherited_interrupts(&cap, device);
            // Per-driver reset audit (#4268): record what was
            // inherited armed, whether parking read back clear,
            // and the DMA-drain verdict the probe gate consumes.
            let parked = mastering.is_ok() && interrupts.is_ok();
            let drain = if mastering == Ok(true) {
                crate::pci::drain_inherited_dma(&cap, device)
            } else {
                crate::reset_audit::DrainVerdict::NotChecked
            };
            crate::reset_audit::record_inherited(
                device,
                mastering == Ok(true),
                interrupts == Ok(true),
                parked,
                drain,
            );
        }
    }
}

/// Remove the function at `addr` from the registry (`pci_destroy_dev`).
/// Returns whether a record was removed. The caller has released its
/// driver first (`crate::pci_remove`).
pub fn remove_device(addr: BusAddr) -> bool {
    crate::bar::forget_bars(addr);
    let mut g = REGISTRY.lock();
    let Some(list) = g.as_mut() else {
        return false;
    };
    let before = list.len();
    list.retain(|d| d.addr != addr);
    list.len() != before
}

/// Boot-time initialisation. Calls into the arch-appropriate enumerate
/// routine and installs its result. Safe to call multiple times — the
/// most recent call wins. Returns the number of devices discovered.
///
/// # Safety
/// - Bootloader handoff invariants hold (memory map parsed, allocator
///   online).
/// - On aarch64 the caller supplies the DTB physical address as handed
///   in via `RawBootInfo`. Passing a bogus pointer aborts the FDT walk
///   cleanly and yields an empty registry rather than UB.
pub unsafe fn init(
    #[cfg(target_arch = "x86_64")] ecam_base: narf_memory::PhysAddr,
    #[cfg(target_arch = "aarch64")] dtb: Option<narf_memory::PhysAddr>,
) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: caller-provided ECAM base; the enumerator only reads
        // 4-byte config-space words and rejects all-1s (unpopulated).
        // SAFETY: Valid memory or trusted environment
        let devs = unsafe { crate::x86_64::enumerate(ecam_base) };
        let n = devs.len();
        install(devs);
        park_inherited_state_all();
        crate::pci_rom::size_at_enumeration(&devices());
        pci_pm_init_all();
        crate::vgaarb::enumerated();
        n
    }
    #[cfg(target_arch = "aarch64")]
    {
        // ITS / redistributor / msi-map discovery has to precede the ITS
        // bring-up, which the boot path runs after bus enumeration. No-op
        // once the ITS is up, and a `None` DTB keeps earlier results.
        // SAFETY: same live DTB contract as the enumerator below.
        unsafe {
            narf_interrupts::aarch64::its::discover_firmware(dtb);
        }
        // SAFETY: FDT walker tolerates null / bad magic by returning
        // an empty Vec (same tolerance as `boot/src/aarch64` §parse_raw).
        // SAFETY: Valid memory or trusted environment
        let devs = unsafe { crate::aarch64::enumerate(dtb) };
        if let Some(dtb) = dtb {
            BOOT_DTB.store(dtb.raw(), core::sync::atomic::Ordering::Release);
        }
        let n = devs.len();
        install(devs);
        park_inherited_state_all();
        crate::pci_rom::size_at_enumeration(&devices());
        pci_pm_init_all();
        crate::vgaarb::enumerated();
        n
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// Park inherited PCI bus mastering and MSI/MSI-X delivery on
/// every enumerated function
/// before any driver probes (#4158 slice 2, kexec device-state
/// tolerance): after a Linux kexec handoff a function the previous
/// kernel left mastering — or one no driver here ever claims —
/// must not DMA into RAM this kernel has reused while it waits
/// for probe. First `init` only: `init` may be re-called (test
/// harness), and re-parking then would cut mastering under live
/// drivers that legitimately enabled it after owning their rings.
/// Functions discovered later (VMD children, hotplug rescan,
/// SR-IOV VFs, brcmstb) park at discovery via
/// [`append_devices_parked`] instead.
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code)
)]
fn park_inherited_state_all() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static PARKED: AtomicBool = AtomicBool::new(false);
    if PARKED.swap(true, Ordering::AcqRel) {
        return;
    }
    park_inherited_state_for(&devices());
}

/// `pci_init_capabilities` → `pci_pm_init` for every enumerated PCI
/// function, as `pci_device_add` runs it: a PME-capable function becomes
/// wakeup-capable at enumeration, with PME off (`pci::pme::pm_init`), not
/// only once a driver probes.
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code)
)]
fn pci_pm_init_all() {
    let authority = bootstrap_registry_authority();
    for device in devices() {
        if !matches!(device.kind, crate::BusKind::Pcie { .. }) {
            continue;
        }
        if let Ok((_, cap)) = claim_device_cap(&authority, device.addr) {
            let _ = crate::pci::pme::pm_init(&cap, &device);
        }
    }
}

/// Physical address of the firmware Devicetree blob handed to `init`
/// (aarch64); 0 = none.
static BOOT_DTB: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The boot Devicetree blob's physical address, recorded by the aarch64
/// `init` (Linux's `initial_boot_params` equivalent for drivers that need
/// `of_node` facts such as ath11k `qcom,calibration-variant`). The blob
/// lies in boot-reserved RAM covered by the kernel direct map; drivers
/// read it with `narf_firmware_fdt::discover`. `None` on x86_64 and on a
/// DTB-less boot.
pub fn boot_dtb() -> Option<narf_memory::PhysAddr> {
    match BOOT_DTB.load(core::sync::atomic::Ordering::Acquire) {
        0 => None,
        raw => Some(narf_memory::PhysAddr::new(raw)),
    }
}

/// Iterate every discovered device.
///
/// Returns an empty slice if `init` has not been called (Stage-2
/// flavour binaries may not call it; the kernel-test harness calls
/// into `init` from its per-arch test before asserting on the
/// results).
pub fn devices() -> Vec<BusDevice> {
    // We intentionally clone out of the lock: the Stage-2 backing store
    // is allocation-backed and Wave-2 will swap this for an RCU-protected
    // reader with no copy. Keeping the signature Vec-by-value lets that
    // rewire be a drop-in change for callers.
    narf_lib::sync::collect_pre_reserved(
        &REGISTRY,
        |table| table.as_ref().map_or(&[], |devices| devices.as_slice()),
        |device| *device,
    )
}

/// Snapshot semantics per spec §3.2 — the boot-time-only view. Today
/// it's identical to `devices()` because hot-plug hasn't landed; once
/// it does, `snapshot` stays pinned at the Stage-2-end set and
/// `devices()` tracks hot-plug deltas.
pub fn snapshot() -> Vec<BusDevice> {
    devices()
}

/// Placeholder for the spec §3.3 claim API. Wave-2 rewires this to
/// take a `&Cap<BusRegistry, Claim>` and return `Cap<BusDevice, _>`.
///
/// The signature here is deliberately the non-cap variant; see the
/// report-back for the rewire contract.
pub fn claim_device(addr: BusAddr) -> Result<BusDeviceHandle, ClaimError> {
    let g = REGISTRY.lock();
    let list = match g.as_ref() {
        Some(v) => v,
        None => return Err(ClaimError::NotInitialised),
    };
    for d in list.iter() {
        if d.addr == addr {
            return Ok(BusDeviceHandle { device: *d });
        }
    }
    Err(ClaimError::NotFound)
}

/// Cap-gated variant of `claim_device`. Requires a live
/// `Cap<BusRegistryCap, Grant>` authority and hands back the same
/// `BusDeviceHandle` plus a freshly-minted `Cap<BusDeviceCap, Write>`
/// over the specific device. Stage-4 will grow the `Cap<BusDeviceCap,_>`
/// into a bundle of BAR-map / IRQ-request / DMA-context permissions per
/// `bus/` §3.3; Stage-3 keeps the single write-authority cap and uses
/// it to gate `msix::enable_msix`.
pub fn claim_device_cap(
    authority: &Cap<BusRegistryCap, Grant>,
    addr: BusAddr,
) -> Result<(BusDeviceHandle, Cap<BusDeviceCap, Write>), ClaimError> {
    authority.check_live()?;
    let handle = claim_device(addr)?;
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    Ok((handle, cap))
}

/// Bootstrap the registry authority. TCB-only path; the kernel calls
/// this at boot and hands the result to whichever subsystem is meant
/// to broker `claim_device_cap` + hot-plug listener registration.
pub fn bootstrap_registry_authority() -> Cap<BusRegistryCap, Grant> {
    Cap::<BusRegistryCap, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}
