// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - mm/memory.c (`do_wp_page`, `wp_pfn_shared`, `finish_mkwrite_fault`),
//   mm/mmap.c (`vma_wants_writenotify`), mm/mprotect.c
//   (`can_change_pte_writable`), kernel/events/core.c (`map_range`,
//   `perf_mmap_pfn_mkwrite`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/memory.c
// Linux kernel credits: see LICENSES.md.

//! [`RegionPerms::PFN_MKWRITE`]: a mapping whose driver hears of the first
//! store to each page (`vm_ops->pfn_mkwrite`) maps its pages read-only, puts
//! that store to the driver, and gives `VM_FAULT_SIGBUS` when it refuses.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::address_space::{
    install_pfn_mkwrite_hook, AddressSpace, Region, RegionPerms, WriteFault,
};
use crate::paging::flags_at;
#[cfg(target_arch = "aarch64")]
use crate::paging::PtFlags;
use crate::{PhysAddr, VirtAddr};

const BASE: u64 = 0x0000_0071_2500_0000;
const PAGE: u64 = 4096;

/// The identity of the address space this test asks for, 0 outside of it.
static SPACE: AtomicU64 = AtomicU64::new(0);
/// How often the driver was asked.
static ASKED: AtomicU32 = AtomicU32::new(0);
/// The hook this test displaced, which every other address space still gets.
static DISPLACED: IrqSafeSpinLock<Option<super::PfnMkwriteHook>> = IrqSafeSpinLock::new(None);

/// A driver that, like `perf_mmap_pfn_mkwrite`, lets only its first page be
/// written.
fn first_page_only(address_space_id: u64, vaddr: u64) -> bool {
    if address_space_id == 0 || address_space_id != SPACE.load(Ordering::Acquire) {
        let displaced = *DISPLACED.lock();
        return displaced.is_none_or(|hook| hook(address_space_id, vaddr));
    }
    ASKED.fetch_add(1, Ordering::AcqRel);
    vaddr == BASE
}

fn va(page: u64) -> VirtAddr {
    VirtAddr::new(BASE + page * PAGE)
}

/// Whether the leaf of `page` lets a store through; `None` without a leaf.
fn writable(space: &AddressSpace, page: u64) -> Option<bool> {
    // SAFETY: the test's live inactive root.
    let flags = unsafe { flags_at(space.root, va(page)) }?;
    #[cfg(target_arch = "x86_64")]
    let store = flags.writable();
    #[cfg(target_arch = "aarch64")]
    let store = !flags.contains(PtFlags::AP_RO_EL1);
    Some(store)
}

fn asked() -> u32 {
    ASKED.load(Ordering::Acquire)
}

/// `map_range` maps the ring read-only and `wp_pfn_shared` asks the driver at
/// the first store to a page: the page it agrees to is dirty and writable
/// from then on, also after an `mprotect` round trip
/// (`can_change_pte_writable` keeps a dirty shared page writable), while the
/// one it refuses is `VM_FAULT_SIGBUS` and stays read-only. A store to a page
/// the mapping does not allow never reaches the driver.
fn smoke_memory_pfn_mkwrite_asks_the_driver_once() -> TestResult {
    // SAFETY: paging is live in kernel tests.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("AddressSpace::new_for_user not available");
    };
    let mut frames: alloc::vec::Vec<PhysAddr> = alloc::vec::Vec::new();
    for _ in 0..3 {
        match crate::alloc_frame() {
            Ok(frame) => frames.push(frame.start_address()),
            Err(_) => break,
        }
    }
    let result = (|| {
        if frames.len() != 3 {
            return Err("no frames for the mapping");
        }
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: 3 * PAGE,
                perms: RegionPerms::READ
                    | RegionPerms::WRITE
                    | RegionPerms::SHARED
                    | RegionPerms::LOCK_EXEMPT
                    | RegionPerms::PFN_MKWRITE,
                phys: frames.clone().into(),
            })
            .map_err(|_| "map the mapping")?;
        // SAFETY: the test owns the root, and the frames outlive the space.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        if (0..3).any(|page| writable(&space, page) != Some(false)) {
            return Err("a page no store reached was mapped writable");
        }
        *DISPLACED.lock() = install_pfn_mkwrite_hook(first_page_only);
        SPACE.store(space.identity(), Ordering::Release);
        let before = asked();
        // SAFETY: the test's own root; nobody runs in it.
        if unsafe { space.write_fault(va(1)) } != WriteFault::Bus
            || writable(&space, 1) != Some(false)
            || asked() != before + 1
        {
            return Err("the driver's refusal was not VM_FAULT_SIGBUS");
        }
        // SAFETY: as above.
        if unsafe { space.resolve_write_fault(va(1)) } || asked() != before + 2 {
            return Err("a refused page took a store the second time");
        }
        // SAFETY: as above.
        if unsafe { space.write_fault(va(0)) } != WriteFault::Retry
            || writable(&space, 0) != Some(true)
            || asked() != before + 3
        {
            return Err("the page the driver agreed to was not made writable");
        }
        // SAFETY: as above.
        if unsafe { space.write_fault(va(0)) } != WriteFault::Retry || asked() != before + 3 {
            return Err("the driver was asked about a page already written");
        }
        space
            .mprotect_range(va(0), 3 * PAGE, RegionPerms::READ)
            .map_err(|_| "mprotect(PROT_READ)")?;
        // SAFETY: as above.
        if unsafe { space.write_fault(va(2)) } != WriteFault::Refused || asked() != before + 3 {
            return Err("a store the mapping does not allow reached the driver");
        }
        space
            .mprotect_range(va(0), 3 * PAGE, RegionPerms::READ | RegionPerms::WRITE)
            .map_err(|_| "mprotect(PROT_READ | PROT_WRITE)")?;
        if writable(&space, 0) != Some(true)
            || writable(&space, 1) != Some(false)
            || writable(&space, 2) != Some(false)
        {
            return Err("mprotect did not keep the written page writable, and only it");
        }
        Ok(())
    })();
    SPACE.store(0, Ordering::Release);
    drop(space);
    // SHARED regions borrow their frames; the test owns them.
    for frame in frames {
        crate::free_frame(crate::PhysFrame::new(frame));
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("memory", smoke_memory_pfn_mkwrite_asks_the_driver_once);
