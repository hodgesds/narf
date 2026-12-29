// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The three barriers follow Linux
// `Documentation/memory-barriers.txt` and `arch/arm64/include/asm/barrier.h`.

//! Barriers that order CPU accesses to coherent DMA memory as a device sees
//! them.
//!
//! A compiler fence keeps the compiler from moving an access; the CPU may
//! still make it visible to a device late or early. x86_64 (TSO) reorders
//! only a store with a later load, so there `dma_wmb` and `dma_rmb` need no
//! instruction. aarch64 reorders all four pairs, and a bus-mastering device
//! is an outer-shareable observer, so each barrier is a `dmb osh*` there.
//!
//! - [`dma_wmb`]: descriptor fields before the ownership bit or index that
//!   hands them to the device.
//! - [`dma_rmb`]: the ownership bit or index the device wrote before the
//!   fields and payload that came with it.
//! - [`dma_mb`]: also a store before a later load, as in "publish an index,
//!   then look whether the device sleeps".
//!
//! A doorbell needs no barrier of its own when it goes through
//! `narf_arch::mmio`, whose writes come after every earlier store and whose
//! reads come before every later load.
//!
//! The file depends on nothing: `narf-driver-macros` compiles it too, for
//! drivers that also build as a loadable module and link no kernel crate.

use core::sync::atomic::{compiler_fence, Ordering};

/// Order every earlier store to DMA memory before every later one, as a
/// device observes them (Linux `dma_wmb`).
#[inline(always)]
pub fn dma_wmb() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier accesses no memory and is legal at every level.
    unsafe {
        core::arch::asm!("dmb oshst", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Order every earlier load from DMA memory before every later load and
/// store (Linux `dma_rmb`).
#[inline(always)]
pub fn dma_rmb() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier accesses no memory and is legal at every level.
    unsafe {
        core::arch::asm!("dmb oshld", options(nostack, preserves_flags));
    }
    compiler_fence(Ordering::SeqCst);
}

/// Order every earlier access before every later one, a store before a load
/// included (Linux `dma_mb`; `mb` on x86_64).
#[inline(always)]
pub fn dma_mb() {
    compiler_fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier accesses no memory and is legal at every level.
    unsafe {
        core::arch::asm!("dmb osh", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(Ordering::SeqCst);
    compiler_fence(Ordering::SeqCst);
}
