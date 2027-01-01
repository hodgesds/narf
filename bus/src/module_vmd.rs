// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel VMD child-bus publication for loadable modules (#3955,
//! #3944 lane 3 remainder).
//!
//! The built-in VMD driver (`drivers/storage/vmd`) enumerates the
//! functions behind a bridge, registers the MEMBAR resource domain
//! and the MSI remap domain, and appends the children to the device
//! registry, where the same `probe_all` walk binds them. A module
//! cannot do any of that through the existing exports — there was
//! no child-bus KABI — so the vmd `.ko` was registration-only
//! (`-ENOSYS` probe) even though every piece of the datapath is
//! kernel-side already.
//!
//! This module is that KABI's kernel half, reached from
//! `narf_pci_vmd_child_bus_publish` /
//! `narf_pci_vmd_child_bus_unpublish`. The sequence mirrors the
//! built-in driver's `Vmd::bring_up` step for step (Linux
//! `drivers/pci/controller/vmd.c`): enable MEM_SPACE+BUS_MASTER,
//! map BAR0 (CFGBAR), decode BAR2/BAR4 MEMBAR apertures, walk the
//! CFGBAR as ECAM, program the bridge MSI-X table + clear
//! VMCONFIG.MSI_RMP_DIS + register the remap domain, register the
//! resource domain last (the point of no return), then append the
//! children. Authority is the module's existing probe grant
//! ([`super::module_device_authority`]) — publish never claims a
//! device or manufactures authority from an address, and only the
//! eight Intel VMD ids in Linux's `vmd_ids[]` are accepted, so a
//! module cannot publish a child bus behind arbitrary hardware.
//!
//! Identity is (owner, generation): generations are minted here,
//! monotonic and never reused. Unpublish refuses with `-EBUSY`
//! while any child is bound — the bridge must not vanish under a
//! bound child driver. The unload backstop tears an unbound bus
//! down; a bus with bound children is left registered (all state
//! is kernel-side, so nothing dangles into module text) with its
//! owner cleared, rather than stranding the child drivers.
//!
//! Segment allocation scans upward from the built-in driver's
//! `VMD_SEGMENT_BASE` (0x8000) for a segment with no registered
//! domain, so module and built-in bridges coexist without
//! colliding synthetic segments. Allocation happens only at
//! publish: nothing registers or allocates at load time.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_capabilities::{Cap, Write};
use narf_lib::sync::IrqSafeSpinLock;

use crate::addr::BusAddr;
use crate::device::BusDevice;
use crate::registry::BusDeviceCap;
use crate::vmd_domain::{MembarWindow, VmdDomainInfo};

/// Intel PCI vendor ID.
const INTEL_VENDOR: u16 = 0x8086;

/// Linux `vmd_ids[]` (drivers/pci/controller/vmd.c): every device
/// ID Intel ships VMD bridges under. Same table as the built-in
/// driver's `VMD_DEVICE_IDS`; publish refuses anything else.
pub const VMD_MODULE_DEVICE_IDS: &[u16] = &[
    0x201D, // VMD (older)
    0x28C0, // Skylake-X
    0x467F, // Comet Lake
    0x4C3D, // Rocket/Alder Lake-P
    0x7D0B, // Raptor Lake
    0x9A0B, // Tiger Lake
    0xA77F, // Meteor Lake
    0xAD0B, // Tiger Lake-H
];

/// BAR indices (Linux `vmd.c`): CFGBAR, MEMBAR1, MEMBAR2.
const VMD_CFGBAR: u8 = 0;
const VMD_MEMBAR1: u8 = 2;
const VMD_MEMBAR2: u8 = 4;

/// Cap on host vectors one bridge's remap domain owns (the
/// built-in driver's `VMD_MAX_BRIDGE_VECTORS`).
const VMD_MAX_BRIDGE_VECTORS: u16 = 64;

/// Synthetic segment base, shared with the built-in driver.
const VMD_SEGMENT_BASE: u16 = 0x8000;

/// Per-ID feature bits (Linux `vmd_ids[]` driver_data, distilled
/// exactly as the built-in driver's `features_for`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct VmdFeatures {
    /// `VMD_FEAT_OFFSET_FIRST_VECTOR` (client parts): bridge
    /// entry 0 stays unassigned, child entries start at 1.
    offset_first_vector: bool,
    /// `VMD_FEAT_HAS_MEMBAR_SHADOW` (0x28C0): MEMBAR2 reserve
    /// head extends to 0x2010.
    membar_shadow: bool,
}

fn features_for(device_id: u16) -> VmdFeatures {
    match device_id {
        0x28C0 => VmdFeatures {
            offset_first_vector: false,
            membar_shadow: true,
        },
        0x467F | 0x4C3D | 0x7D0B | 0x9A0B | 0xA77F | 0xAD0B => VmdFeatures {
            offset_first_vector: true,
            membar_shadow: false,
        },
        _ => VmdFeatures {
            offset_first_vector: false,
            membar_shadow: false,
        },
    }
}

impl VmdFeatures {
    fn membar2_reserve(&self) -> u64 {
        if self.membar_shadow {
            crate::vmd_domain::VMD_MEMBAR2_RESERVE_SHADOW
        } else {
            crate::vmd_domain::VMD_MEMBAR2_RESERVE_DEFAULT
        }
    }

    fn first_vec(&self) -> u16 {
        if self.offset_first_vector {
            1
        } else {
            0
        }
    }
}

/// Child buses a CFGBAR of `size` bytes covers (1 MiB ECAM stride
/// per bus, Linux `resource_size(BAR0) >> 20`); `None` outside
/// 1..=256.
fn n_buses_for(size: u64) -> Option<u16> {
    let n = size >> 20;
    if n == 0 || n > 256 {
        None
    } else {
        Some(n as u16)
    }
}

/// One published module child bus.
#[derive(Debug)]
struct ChildBusEntry {
    owner: u64,
    token: u64,
    generation: u64,
    segment: u16,
    bridge: BusAddr,
    children: narf_lib::tcb_arena::TcbVec<BusAddr>,
}

/// Live module child buses; unallocated until the first publish.
static CHILD_BUSES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<ChildBusEntry>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Next generation. Monotonic, never reused; 0 is never minted.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Publish the child bus behind the VMD bridge `owner` probed as
/// `token`. On success returns `(generation, segment, children)`.
/// `-ENODEV` when the token is not this owner's live probe grant
/// or the device is not a known VMD bridge, `-EBUSY` when this
/// token or this bridge already published, `-EIO` when bring-up
/// fails (BAR not mappable, no MEMBAR aperture, CFGBAR size out
/// of range, IRQ domain setup or domain registration failed —
/// every partial step is rolled back before returning).
pub fn module_vmd_child_bus_publish(owner: u64, token: u64) -> Result<(u64, u16, u32), i32> {
    let (device, cap) = super::module_device_authority(owner, token)?;
    if device.id.vendor != INTEL_VENDOR || !VMD_MODULE_DEVICE_IDS.contains(&device.id.device) {
        return Err(-19); // -ENODEV: not a VMD bridge.
    }
    if CHILD_BUSES
        .lock()
        .iter()
        .any(|e| (e.owner == owner && e.token == token) || e.bridge == device.addr)
    {
        return Err(-16); // -EBUSY: already published.
    }
    // Enable MEM_SPACE + BUS_MASTER so the bridge BARs decode and
    // children can DMA (the built-in probe's first step).
    crate::pci::set_command(
        &cap,
        &device,
        crate::pci::cmd::MEM_SPACE | crate::pci::cmd::BUS_MASTER,
    )
    .map_err(|_| -5)?;

    // SAFETY: the probe grant gives exclusive cfg-space/BAR
    // ownership of the bridge for this call.
    let cfgbar = unsafe { crate::bar::map_bar(&device, VMD_CFGBAR) }.map_err(|_| -5)?;
    let features = features_for(device.id.device);
    // SAFETY: same exclusive ownership; read_bar is the standard
    // sizing dance on the bridge's own BAR slots.
    let membar1 = unsafe { decode_membar(&device, VMD_MEMBAR1, 0) };
    // SAFETY: same.
    let membar2 = unsafe { decode_membar(&device, VMD_MEMBAR2, features.membar2_reserve()) };
    if membar1.is_none() && membar2.is_none() {
        return Err(-5); // No aperture: children could not DMA.
    }
    let n_buses = n_buses_for(cfgbar.len).ok_or(-5)?;

    // Allocate a synthetic segment no domain (built-in or module)
    // has registered. The scan and the domain registration below
    // are not atomic against a concurrent built-in probe, but
    // registration itself refuses duplicates, and that refusal
    // rolls the IRQ domain back — a lost race is -EIO, never a
    // shared segment.
    let segment = (VMD_SEGMENT_BASE..=u16::MAX)
        .find(|s| crate::vmd_domain::domain_info(*s).is_none())
        .ok_or(-28)?; // -ENOSPC: segment space exhausted.

    // Walk the CFGBAR as ECAM. SAFETY: cfgbar is the live mapping
    // of the bridge's config window made above.
    let children = unsafe { crate::pcie::enumerate_segment(cfgbar.phys, n_buses, segment) };

    // MSI remap domain, then resource domain last (point of no
    // return), mirroring the built-in assembly order.
    let first_vec = features.first_vec();
    // SAFETY: exclusive bridge ownership via the probe grant.
    let msix_entries = unsafe { setup_irq_domain(&device, &cap, segment, first_vec) }?;
    if crate::vmd_domain::register_domain(VmdDomainInfo {
        segment,
        bridge: device.addr,
        membar1,
        membar2,
        msix_entries,
        first_vec,
    })
    .is_err()
    {
        crate::vmd_irq::unregister_bridge_domain(segment);
        return Err(-5);
    }

    let generation = NEXT_GENERATION.fetch_add(1, Ordering::AcqRel);
    let child_addrs: narf_lib::tcb_arena::TcbVec<BusAddr> =
        children.iter().map(|c| c.addr).collect();
    let child_count = child_addrs.len() as u32;
    CHILD_BUSES.lock().push(ChildBusEntry {
        owner,
        token,
        generation,
        segment,
        bridge: device.addr,
        children: child_addrs,
    });
    // Append last: a child probe in the same probe_all walk (or
    // the next one) observes the full domain.
    crate::registry::append_devices_parked(children);
    Ok((generation, segment, child_count))
}

/// The bridge of `owner`'s live child bus `generation`, with the probe grant of
/// it and the segment of its children, for its power management.
pub fn module_vmd_bridge(
    owner: u64,
    generation: u64,
) -> Option<(BusDevice, Cap<BusDeviceCap, Write>, u16)> {
    let (token, segment) = CHILD_BUSES
        .lock()
        .iter()
        .find(|e| e.owner == owner && e.generation == generation)
        .map(|e| (e.token, e.segment))?;
    let (device, cap) = super::module_device_authority(owner, token).ok()?;
    Some((device, cap, segment))
}

/// Decode one MEMBAR aperture; unprogrammed/I/O/failed BARs yield
/// `None` (one fewer aperture, as in the built-in driver).
///
/// # Safety
/// Caller owns the bridge's cfg space for the sizing dance.
unsafe fn decode_membar(device: &BusDevice, idx: u8, reserve_head: u64) -> Option<MembarWindow> {
    // SAFETY: forwarded by caller.
    let bar = unsafe { crate::bar::read_bar(device, idx) }.ok()?;
    match bar.kind {
        crate::bar::BarKind::Mmio32 { .. } | crate::bar::BarKind::Mmio64 { .. } => {
            if bar.phys.raw() == 0 || bar.size == 0 {
                None
            } else {
                Some(MembarWindow::new(bar.phys.raw(), bar.size, reserve_head))
            }
        }
        crate::bar::BarKind::Io => None,
    }
}

/// Program the bridge MSI-X table, enable remapping in VMCONFIG,
/// register the demux domain. Returns bridge entries owned (0 =
/// no MSI-X capability: children bind, interrupts unremapped).
/// Mirrors the built-in driver's `setup_irq_domain`, including
/// handing host vectors back on every failure path.
///
/// # Safety
/// Caller owns the bridge exclusively.
unsafe fn setup_irq_domain(
    device: &BusDevice,
    cap: &Cap<BusDeviceCap, Write>,
    segment: u16,
    first_vec: u16,
) -> Result<u16, i32> {
    let mut table = match crate::msix::enable_msix(cap, device) {
        Ok(t) => t,
        Err(_) => return Ok(0),
    };
    let entries = table.size().min(VMD_MAX_BRIDGE_VECTORS);
    if entries == 0 {
        return Ok(0);
    }
    let mut vectors = Vec::with_capacity(entries as usize);
    for _ in 0..entries {
        match narf_interrupts::vector::alloc() {
            Ok(v) => vectors.push(v),
            Err(_) => {
                for v in &vectors {
                    let _ = narf_interrupts::vector::free(*v);
                }
                return Err(-5);
            }
        }
    }
    let mut registered = false;
    let outcome = (|| -> Result<(), i32> {
        for (i, &v) in vectors.iter().enumerate() {
            // SAFETY: this publish owns the bridge MSI-X table;
            // the bridge is on the host segment, so activate_vector
            // takes the native path (no remap interposition), as in
            // the built-in VMD driver.
            unsafe { table.activate_vector(i as u16, v, None) }.map_err(|_| -5)?;
        }
        // This driver always remaps, as Linux does for every ID in the
        // table.
        crate::vmd_irq::enable_msi_remapping(cap, device).map_err(|_| -5)?;
        crate::vmd_irq::register_bridge_domain(segment, first_vec, &vectors).map_err(|_| -5)?;
        registered = true;
        // SAFETY: entries programmed, demux installed; enable last.
        unsafe { table.enable() }.map_err(|_| -5)?;
        Ok(())
    })();
    if outcome.is_err() {
        if registered {
            crate::vmd_irq::unregister_bridge_domain(segment);
        } else {
            for v in &vectors {
                let _ = narf_interrupts::vector::free(*v);
            }
        }
        return Err(-5);
    }
    Ok(entries)
}

/// Whether any child of `entry` is currently bound to a driver.
fn any_child_bound(entry: &ChildBusEntry) -> bool {
    let bound = super::bound_devices();
    entry
        .children
        .iter()
        .any(|addr| bound.iter().any(|(d, _)| d.addr == *addr))
}

/// Tear one entry down: domains unregistered, unbound children
/// removed from the registry. Caller has checked bound-ness (or
/// accepted the orphan path in the backstop).
fn teardown(entry: &ChildBusEntry) {
    crate::vmd_domain::unregister_domain(entry.segment);
    crate::vmd_irq::unregister_bridge_domain(entry.segment);
    for addr in &entry.children {
        crate::registry::remove_device(*addr);
    }
}

/// Unpublish `owner`'s child bus `generation`. `-ENODEV` for an
/// unknown/stale/cross-owner generation, `-EBUSY` while any child
/// is bound (unbind children first; the bridge must not vanish
/// under them).
pub fn module_vmd_child_bus_unpublish(owner: u64, generation: u64) -> i32 {
    // Bound-check and removal under one lock hold: a child binding
    // concurrently must not slip between the check and teardown.
    // Lock order is CHILD_BUSES -> BOUND (bound_devices); no path
    // takes them in the reverse order.
    let entry = {
        let mut g = CHILD_BUSES.lock();
        let Some(pos) = g
            .iter()
            .position(|e| e.owner == owner && e.generation == generation)
        else {
            return -19; // -ENODEV
        };
        if any_child_bound(&g[pos]) {
            return -16; // -EBUSY
        }
        g.remove(pos)
    };
    teardown(&entry);
    0
}

/// Loader backstop: drop every child bus `owner` published. An
/// unbound bus is torn down; a bus with bound children stays
/// registered with its owner cleared (kernel-side state only —
/// stranding bound child drivers would be worse than the leak,
/// and the generation can never be presented again). Called
/// before the module's text is unmapped.
pub fn unregister_module_vmd_child_buses(owner: u64) {
    let mut teardown_list = Vec::new();
    {
        let mut g = CHILD_BUSES.lock();
        let mut i = 0;
        while i < g.len() {
            if g[i].owner != owner {
                i += 1;
                continue;
            }
            if any_child_bound(&g[i]) {
                // Orphan: keep the domain, clear the owner so the
                // generation is stale for every future caller.
                g[i].owner = 0;
                i += 1;
            } else {
                teardown_list.push(g.remove(i));
            }
        }
    }
    for entry in &teardown_list {
        teardown(entry);
    }
}

// ── Fixtures ──────────────────────────────────────────────────────────

fn smoke_module_vmd_identity() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Table + feature distillation match the built-in driver.
    if VMD_MODULE_DEVICE_IDS.len() != 8 || !VMD_MODULE_DEVICE_IDS.contains(&0x9A0B) {
        return TestResult::Fail("vmd id table drift");
    }
    let shadow = features_for(0x28C0);
    if shadow.offset_first_vector || shadow.membar2_reserve() != 0x2010 {
        return TestResult::Fail("0x28C0 must be shadow, first_vec 0");
    }
    let client = features_for(0x9A0B);
    if client.first_vec() != 1 || client.membar2_reserve() != 0x2000 {
        return TestResult::Fail("client part must offset first vector");
    }
    if n_buses_for(0).is_some()
        || n_buses_for(0x10_0000) != Some(1)
        || n_buses_for(256 << 20) != Some(256)
        || n_buses_for(257 << 20).is_some()
    {
        return TestResult::Fail("CFGBAR bus-count bounds");
    }
    // Unknown generation / cross-owner unpublish is -ENODEV, and
    // the backstop on an owner with no bus is a no-op.
    if module_vmd_child_bus_unpublish(0xBEEF, 0xFFFF_FFFF) != -19 {
        return TestResult::Fail("stale generation must be -ENODEV");
    }
    unregister_module_vmd_child_buses(0xBEEF);
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus/module-vmd", smoke_module_vmd_identity);
