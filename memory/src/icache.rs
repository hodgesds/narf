// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4): arch/arm64/mm/flush.c.
// Linux kernel credits: see LICENSES.md.

//! What a program runs is what was written to its pages.
//!
//! On aarch64 instruction caches do not see what a CPU stores until it is told to
//! pass it on. The kernel fills a program's pages through its own mapping, so before
//! a leaf that a program can run is written, the page it maps is made known to the
//! instruction caches ([`sync_icache_dcache`]). The frame remembers it
//! (`PG_dcache_clean`), and other mappings of the same contents have nothing to do.
//!
//! A frame forgets it when it is freed, so new contents in a new frame need nothing
//! more: a page of a program or a file that was read in, zeroed, or copied by `fork`,
//! migration or KSM. Who changes a page that may be mapped already calls
//! [`flush_dcache_page`] after that, and the next leaf that can run it does the work
//! again. A page that can be run at this moment is dealt with at once
//! ([`flush_written`]).
//!
//! A program that stores instructions through its own mapping does its own
//! maintenance, as on Linux: it may use `DC CVAU` and `IC IVAU`. What a debugger stores
//! into its data is treated like its own stores.
//!
//! x86_64 keeps instruction fetches coherent, and nothing here does anything there.

use crate::PhysAddr;

/// The kernel has written to the page at `phys`, which may be mapped by a program
/// (Linux `flush_dcache_page`). The caller holds the page. Not needed for a frame
/// that nothing has mapped since it was allocated.
#[inline]
pub fn flush_dcache_page(phys: PhysAddr) {
    #[cfg(target_arch = "aarch64")]
    crate::frame::set_icache_synced(phys, false);
    #[cfg(not(target_arch = "aarch64"))]
    let _ = phys;
}

/// [`flush_dcache_page`] for each page of `[phys, phys + len)`.
pub fn flush_dcache_range(phys: PhysAddr, len: u64) {
    #[cfg(target_arch = "aarch64")]
    for page in (phys.raw() & !4095..phys.raw() + len).step_by(4096) {
        flush_dcache_page(PhysAddr::new(page));
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (phys, len);
}

/// The kernel has written the `len` bytes at `ptr`, in its direct map, for a debugger or
/// `process_vm_writev`, to a page that a program has mapped (Linux
/// `flush_ptrace_access`). `runs` tells whether it can be run through that mapping,
/// where no new leaf will make the bytes known. A store into data changes nothing here,
/// like a store of the program itself.
///
/// # Safety
/// The bytes lie in one page of RAM that the caller holds.
#[inline]
pub unsafe fn flush_written(ptr: *const u8, len: usize, runs: bool) {
    #[cfg(target_arch = "aarch64")]
    if runs {
        // SAFETY: the caller's contract.
        unsafe { narf_arch::aarch64::asm::sync_icache_aliases(ptr as u64, len as u64) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (ptr, len, runs);
}

/// The kernel has written `[start, start + len)` of the address space of `root`, through
/// its own mapping, with what a new program starts with (Linux `copy_strings`). Pages
/// that can be run through their leaves are dealt with at once, the others when they are
/// mapped so ([`flush_dcache_page`]).
///
/// # Safety
/// `root` is a live root whose leaves and pages stay as they are for the call.
pub unsafe fn flush_written_user(root: PhysAddr, start: u64, len: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        use crate::aarch64::paging::{leaf_flags_at, translate, PtFlags};

        let end = start + len;
        let mut at = start;
        while at < end {
            let next = ((at & !4095) + 4096).min(end);
            let page = crate::VirtAddr::new(at & !4095);
            // SAFETY: the caller's contract.
            let leaf = unsafe { leaf_flags_at(root, page).zip(translate(root, page)) };
            if let Some(((flags, _), phys)) = leaf {
                if flags.bits() & PtFlags::UXN.bits() == 0 {
                    let ptr = PhysAddr::new(phys.raw() + (at & 4095)).kernel_ptr::<u8>();
                    // SAFETY: the caller's contract; the bytes are in one page.
                    unsafe { flush_written(ptr, (next - at) as usize, true) };
                } else {
                    flush_dcache_page(phys);
                }
            }
            at = next;
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = (root, start, len);
}

/// Make the contents of `[phys, phys + len)` known to the instruction caches of all
/// CPUs, but for the pages that are already (Linux `__sync_icache_dcache`). Returns
/// how many pages needed it. Device memory needs none (`pte_special`).
///
/// # Safety
/// Both ends are page-aligned. What is RAM there is held by the caller, who has
/// filled it and is about to map it.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn sync_icache_dcache(phys: PhysAddr, len: u64) -> u64 {
    use crate::frame::{icache_synced, is_system_ram, set_icache_synced};

    let end = phys.raw() + len;
    let mut at = phys.raw();
    let mut pages = 0;
    while at < end {
        if icache_synced(PhysAddr::new(at)) {
            at += 4096;
            continue;
        }
        // A leaf maps either RAM or a device.
        if !is_system_ram(PhysAddr::new(at)) || !is_system_ram(PhysAddr::new(end - 1)) {
            break;
        }
        let start = at;
        while at < end && !icache_synced(PhysAddr::new(at)) {
            at += 4096;
        }
        // SAFETY: RAM is in the direct map, and the caller holds it.
        unsafe {
            narf_arch::aarch64::asm::sync_icache_aliases(
                PhysAddr::new(start).kernel_ptr::<u8>() as u64,
                at - start,
            );
        }
        for page in (start..at).step_by(4096) {
            set_icache_synced(PhysAddr::new(page), true);
            pages += 1;
        }
    }
    pages
}

/// Test-only: deal with the page at `phys`, which the caller holds, as a leaf that a
/// program can run would.
#[cfg(target_arch = "aarch64")]
#[doc(hidden)]
pub fn __sync_for_test(phys: PhysAddr) {
    // SAFETY: a page of RAM that the test holds.
    unsafe { sync_icache_dcache(phys, 4096) };
}

/// Test-only: whether the instruction caches are known to hold the page at `phys`.
#[cfg(target_arch = "aarch64")]
#[doc(hidden)]
pub fn __is_synced_for_test(phys: PhysAddr) -> bool {
    crate::frame::icache_synced(phys)
}
