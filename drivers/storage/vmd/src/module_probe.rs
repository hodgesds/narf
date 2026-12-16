// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable-module datapath for vmd (#3955): register every Linux
//! `vmd_ids[]` bridge id and publish its child bus through the
//! child-bus KABI (`narf_pci_vmd_child_bus_publish`), which runs
//! the built-in driver's bring-up sequence kernel-side — CFGBAR
//! enumeration, MEMBAR domain, MSI remap domain, child append —
//! so children bind to their own drivers (NVMe behind VMD) in the
//! same `probe_all` walk. No `"m"` config row yet: autoload
//! before root is unproven for a boot disk behind VMD, so the
//! built-in fallback stays until that is demonstrated (#3944
//! boot-disk caution).
//!
//! Lifecycle: each probed bridge's generation is kept in a fixed
//! slot table (never recycled while the module is live, so a
//! stale generation cannot alias a later bridge). `exit`
//! unpublishes every slot; `-EBUSY` (children still bound) is
//! left to the loader backstop, which keeps the kernel-side
//! domain registered rather than stranding bound children.

use core::sync::atomic::{AtomicU64, Ordering};

const VENDOR: u16 = 0x8086;
/// Linux `vmd_ids[]` (drivers/pci/controller/vmd.c), same table
/// as the built-in driver and the KABI's acceptance list.
const DEVICES: &[u16] = &[
    0x201D, 0x28C0, 0x467F, 0x4C3D, 0x7D0B, 0x9A0B, 0xA77F, 0xAD0B,
];

/// Published bridges: generation per slot, 0 = empty/burned.
/// Slots are never recycled while module text is live.
const MAX_BRIDGES: usize = 8;
static GENERATIONS: [AtomicU64; MAX_BRIDGES] = [const { AtomicU64::new(0) }; MAX_BRIDGES];

unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    fn narf_pci_vmd_child_bus_publish(
        dev_token: u64,
        generation_out: *mut u64,
        segment_out: *mut u32,
        children_out: *mut u32,
    ) -> i32;
    fn narf_pci_vmd_child_bus_unpublish(generation: u64) -> i32;
}

extern "C" fn probe_c(dev_token: u64) -> i32 {
    // Claim a slot first: a failed publish burns it, so slot
    // identity never aliases across bridges.
    let slot = GENERATIONS.iter().position(|g| {
        g.compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    });
    let Some(slot) = slot else {
        return -28; // -ENOSPC: more bridges than slots.
    };
    let mut generation = 0u64;
    let mut segment = 0u32;
    let mut children = 0u32;
    // SAFETY: out pointers name live stack storage; dev_token is
    // this probe's grant, presented back to the kernel.
    let rc = unsafe {
        narf_pci_vmd_child_bus_publish(dev_token, &mut generation, &mut segment, &mut children)
    };
    if rc != 0 {
        return rc;
    }
    GENERATIONS[slot].store(generation, Ordering::Release);
    0
}

pub fn register() {
    const NAME: &[u8] = b"intel-vmd";
    for device in DEVICES {
        // SAFETY: `NAME` is 'static; `probe_c` stays mapped while
        // registered (unload removes the match first).
        unsafe {
            narf_register_pci_driver(NAME.as_ptr(), NAME.len(), VENDOR, *device, probe_c as usize);
        }
    }
}

pub fn exit() {
    for slot in &GENERATIONS {
        let generation = slot.swap(0, Ordering::AcqRel);
        if generation != 0 && generation != u64::MAX {
            // SAFETY: generation minted by publish for this module;
            // -EBUSY (bound children) falls to the loader backstop.
            unsafe {
                narf_pci_vmd_child_bus_unpublish(generation);
            }
        }
    }
}
