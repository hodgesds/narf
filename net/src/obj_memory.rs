// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The kernel memory of what a program has the network keep: addresses, routes,
//! rules, devices and the like (Linux `GFP_KERNEL_ACCOUNT`, `SLAB_ACCOUNT`).
//!
//! An object keeps an [`ObjMemory`] of its size, taken before any lock by the
//! request that makes it. What the kernel makes by itself, for a frame that came
//! in or at boot, keeps an empty one.

use narf_memory::KernelCharge;

/// Memory charged to the cgroup of the task that had an object made, for as
/// long as the object is there. A copy of the object is no second object: the
/// clone holds nothing.
#[derive(Debug, Default)]
pub(crate) struct ObjMemory {
    _charge: KernelCharge,
}

impl ObjMemory {
    /// Charge `bytes` to the cgroup of the current task; `refused` is the errno
    /// when a `memory.max` has no room for them.
    pub(crate) fn take(bytes: usize, refused: i32) -> Result<Self, i32> {
        KernelCharge::current(bytes as u64)
            .map(|charge| Self { _charge: charge })
            .ok_or(refused)
    }
}

impl Clone for ObjMemory {
    fn clone(&self) -> Self {
        Self::default()
    }
}
