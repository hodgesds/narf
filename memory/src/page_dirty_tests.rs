// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! That a page stays accessed, dirty and soft-dirty for as long as Linux keeps
//! it so, whatever becomes of the leaf that said it: `mm/memory.c`,
//! `mm/mprotect.c`, `mm/mremap.c`, `mm/migrate.c`, `mm/swapfile.c`,
//! `mm/ksm.c` and `fs/proc/task_mmu.c`.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use alloc::sync::Arc;

use crate::paging::{leaf_flags_at, PtFlags};
use crate::{AddressSpace, PageAccess, PhysAddr, Region, RegionPerms, VirtAddr};
use crate::{ClearRefs, PageView};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const READ: RegionPerms = RegionPerms::READ;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
const NONE: RegionPerms = RegionPerms(0);

type Check = Result<(), &'static str>;

fn map(space: &AddressSpace, base: u64, pages: u64, perms: RegionPerms) -> Check {
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: pages * PAGE,
            perms,
            phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
        })
        .map_err(|_| "map")
}

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

fn with_space(body: impl FnOnce(&Arc<AddressSpace>) -> Check) -> TestResult {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    let space = Arc::new(space);
    match body(&space) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn fork(space: &AddressSpace) -> Result<AddressSpace, &'static str> {
    // SAFETY: fork's contract; paging is up, and nobody runs in `space`.
    unsafe { space.clone_for_fork() }.map_err(|_| "fork")
}

fn leaf(space: &AddressSpace, at: VirtAddr) -> Option<PtFlags> {
    // SAFETY: `space` keeps its root alive, and nobody else changes it.
    unsafe { leaf_flags_at(space.root, at) }.map(|(flags, _)| flags)
}

fn view(space: &AddressSpace, at: VirtAddr) -> PageView {
    let mut page = [PageView::default()];
    space.page_views(at, &mut page);
    page[0]
}

fn has(space: &AddressSpace, base: u64, flag: u16) -> [bool; 3] {
    let mut pages = [PageView::default(); 3];
    space.page_views(VirtAddr::new(base), &mut pages);
    pages.map(|page| page.is(flag))
}

/// A store that faults: what the trap path does with one.
fn fault(space: &AddressSpace, at: VirtAddr, write: bool) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        use crate::aarch64::paging::AccessFault;
        match space.record_access(at, write) {
            AccessFault::Resolved => return true,
            AccessFault::WriteProtected => {
                // SAFETY: a live user root with the frame tables up; nobody
                // runs in it.
                return unsafe { space.resolve_write_fault(at) };
            }
            AccessFault::Unmapped => {}
        }
    }
    #[cfg(target_arch = "x86_64")]
    if leaf(space, at).is_some() {
        // SAFETY: as above.
        return write && unsafe { space.resolve_write_fault(at) };
    }
    // SAFETY: as above.
    unsafe { space.demand_alloc_page_for_fault(at, PageAccess::from_write(write), 0) }.is_ok()
}

/// A load or a store of the user's: the CPU records it in a leaf that allows
/// it, and the trap path does the rest. The instruction runs again until it got
/// through: in a child of fork that has no leaf yet, a store faults once for the
/// page and once more for a copy.
fn touch(space: &AddressSpace, at: VirtAddr, write: bool) -> Check {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        let mut done = false;
        // SAFETY: the live root of a space that nobody runs in; only what the
        // page walker sets is set.
        let walked = unsafe {
            update_4kb_range_existing(
                space.root,
                at,
                1,
                true,
                |_, _, old| {
                    done = !write || old.writable();
                    if done && write {
                        LeafUpdate::Flags(old | PtFlags::ACCESSED | PtFlags::DIRTY)
                    } else if done {
                        LeafUpdate::Flags(old | PtFlags::ACCESSED)
                    } else {
                        LeafUpdate::Keep
                    }
                },
                |_, _, _| {},
            )
        };
        if walked.is_ok() && done {
            return Ok(());
        }
    }
    let allows = |flags: PtFlags| {
        #[cfg(target_arch = "x86_64")]
        let store = flags.writable();
        #[cfg(target_arch = "aarch64")]
        let store = !flags.contains(PtFlags::AP_RO_EL1);
        !write || store
    };
    for _ in 0..4 {
        if !fault(space, at, write) {
            return Err("an access that the mapping allows failed");
        }
        if leaf(space, at).is_some_and(allows) {
            return Ok(());
        }
    }
    Err("an access faults for ever")
}

fn load(space: &AddressSpace, at: VirtAddr) -> Check {
    touch(space, at, false)
}

fn store(space: &AddressSpace, at: VirtAddr) -> Check {
    touch(space, at, true)
}

/// `do_anonymous_page` and `do_swap_page`: a page is dirty from the fault on
/// if a store had it made, and then the store runs into no second fault; after
/// a load it is clean.
fn smoke_memory_fault_access_decides_dirty() -> TestResult {
    const BASE: u64 = 0x0000_0080_1000_0000;
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        load(space, va(BASE, 0))?;
        store(space, va(BASE, 1))?;
        if has(space, BASE, PageView::YOUNG) != [true, true, false]
            || has(space, BASE, PageView::DIRTY) != [false, true, false]
        {
            return Err("a load leaves a clean page, a store a dirty one");
        }
        let read = leaf(space, va(BASE, 0)).ok_or("no leaf after a load")?;
        let written = leaf(space, va(BASE, 1)).ok_or("no leaf after a store")?;
        if read.dirty() || !written.dirty() || !written.writable() {
            return Err("the leaves have to say the same");
        }
        #[cfg(target_arch = "aarch64")]
        if !read.contains(PtFlags::AP_RO_EL1) || written.contains(PtFlags::AP_RO_EL1) {
            return Err("only the clean page may be read-only in hardware");
        }
        store(space, va(BASE, 0))?;
        if !view(space, va(BASE, 0)).is(PageView::DIRTY) {
            return Err("the first store to a clean page makes it dirty");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_fault_access_decides_dirty);

/// `ptep_test_and_clear_young`, and `handle_pte_fault` with
/// `ptep_set_access_flags`: clear_refs makes a page old, the next access makes
/// it young, and neither touches its dirty state.
fn smoke_memory_accessed_state_clears_and_comes_back() -> TestResult {
    const BASE: u64 = 0x0000_0080_1020_0000;
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        load(space, va(BASE, 0))?;
        store(space, va(BASE, 1))?;
        store(space, va(BASE, 2))?;
        space.clear_refs(ClearRefs::All);
        if has(space, BASE, PageView::YOUNG) != [false; 3] {
            return Err("clear_refs left a page accessed");
        }
        if leaf(space, va(BASE, 1)).is_none_or(|flags| flags.young()) {
            return Err("clear_refs has to reach the leaf");
        }
        if has(space, BASE, PageView::DIRTY) != [false, true, true] {
            return Err("clear_refs 1 touched the dirty state");
        }
        load(space, va(BASE, 0))?;
        store(space, va(BASE, 1))?;
        if has(space, BASE, PageView::YOUNG) != [true, true, false]
            || has(space, BASE, PageView::DIRTY) != [false, true, true]
        {
            return Err("an access makes the page accessed, and that page only");
        }
        // It stays so when the leaf goes.
        for perms in [NONE, RW] {
            space
                .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, perms)
                .map_err(|_| "mprotect")?;
            if has(space, BASE, PageView::YOUNG) != [true, true, false] {
                return Err("mprotect forgot an access");
            }
        }
        space.clear_refs(ClearRefs::Anonymous);
        if has(space, BASE, PageView::YOUNG) != [false; 3] {
            return Err("what the leaf does not know has to be cleared too");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_accessed_state_clears_and_comes_back);

/// `ptep_set_wrprotect`, `pte_modify`: a page that was written stays dirty when
/// it is write-protected, by mprotect or by fork, and one that was not stays
/// clean.
fn smoke_memory_dirty_survives_write_protection() -> TestResult {
    const BASE: u64 = 0x0000_0080_1040_0000;
    const WRITTEN: [bool; 3] = [false, true, false];
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        for page in 0..3 {
            load(space, va(BASE, page))?;
        }
        store(space, va(BASE, 1))?;
        for perms in [READ, RW, NONE, READ, NONE, RW] {
            space
                .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, perms)
                .map_err(|_| "mprotect")?;
            if has(space, BASE, PageView::DIRTY) != WRITTEN {
                return Err("mprotect changed which pages are dirty");
            }
            let writable =
                [0, 1, 2].map(|page| leaf(space, va(BASE, page)).is_some_and(|f| f.writable()));
            if writable != [perms == RW; 3] {
                return Err("a leaf allows something else than the mapping");
            }
        }
        // The second fork finds pages that are read-only already.
        let child = fork(space)?;
        let grandchild = fork(&child)?;
        let second = fork(space)?;
        // `__copy_present_ptes`: what a child has not touched is old.
        if has(&child, BASE, PageView::YOUNG) != [false; 3] {
            return Err("a page of the child is accessed before it was touched");
        }
        for process in [&child, &grandchild, &second] {
            // SAFETY: a live root that nobody runs in.
            unsafe { process.materialize() }.map_err(|_| "materialize")?;
        }
        for process in [&**space, &child, &grandchild, &second] {
            if has(process, BASE, PageView::DIRTY) != WRITTEN {
                return Err("fork changed which pages are dirty");
            }
            if (0..3).any(|page| leaf(process, va(BASE, page)).is_some_and(|f| f.writable())) {
                return Err("a shared page is writable");
            }
        }
        // `wp_page_copy`: the copy is dirty, the original is what it was.
        store(&child, va(BASE, 0))?;
        if has(&child, BASE, PageView::DIRTY) != [true, true, false]
            || has(space, BASE, PageView::DIRTY) != WRITTEN
        {
            return Err("a store of the child's counts for the child alone");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_dirty_survives_write_protection);

/// `madvise_free_pte_range` and `try_to_unmap_one`: MADV_FREE leaves the page
/// clean, old and writable; one that is written after that is kept, one that is
/// read gets another round (`folio_check_references`), and the others go.
fn smoke_memory_lazy_free_keeps_the_rewritten_page() -> TestResult {
    const BASE: u64 = 0x0000_0080_1060_0000;
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        for page in 0..3 {
            store(space, va(BASE, page))?;
        }
        space
            .madvise_free(VirtAddr::new(BASE), 3 * PAGE)
            .map_err(|_| "madvise_free")?;
        if has(space, BASE, PageView::DIRTY) != [false; 3]
            || has(space, BASE, PageView::YOUNG) != [false; 3]
            || has(space, BASE, PageView::LAZY_FREE) != [true; 3]
        {
            return Err("MADV_FREE leaves clean, old, lazily freed pages");
        }
        if !leaf(space, va(BASE, 1)).is_some_and(|flags| flags.writable()) {
            return Err("MADV_FREE does not write-protect");
        }
        store(space, va(BASE, 1))?;
        load(space, va(BASE, 2))?;
        // All of that has to reach the decision from the marks as well.
        for perms in [READ, RW] {
            space
                .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, perms)
                .map_err(|_| "mprotect")?;
        }
        if space.discard_lazyfree_pages(16) != 1
            || has(space, BASE, PageView::PRESENT) != [false, true, true]
        {
            return Err("only the page that was left alone goes at once");
        }
        if space.discard_lazyfree_pages(16) != 1
            || has(space, BASE, PageView::PRESENT) != [false, true, false]
        {
            return Err("the page that was read goes next, the written one stays");
        }
        if space.discard_lazyfree_pages(16) != 0 {
            return Err("a page written again is an ordinary one");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_lazy_free_keeps_the_rewritten_page);

/// `move_ptes` and `remove_migration_pte`: a page that moves, to another address
/// or to another frame, is as accessed and as dirty as before.
fn smoke_memory_moved_page_keeps_accessed_and_dirty() -> TestResult {
    const BASE: u64 = 0x0000_0080_1080_0000;
    const TO: u64 = BASE + 0x100_0000;
    const DIRTY: [bool; 3] = [false, true, true];
    const YOUNG: [bool; 3] = [true, false, true];
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        load(space, va(BASE, 0))?;
        store(space, va(BASE, 1))?;
        store(space, va(BASE, 2))?;
        space.clear_refs(ClearRefs::All);
        load(space, va(BASE, 0))?;
        store(space, va(BASE, 2))?;
        let same = |base| {
            has(space, base, PageView::DIRTY) == DIRTY && has(space, base, PageView::YOUNG) == YOUNG
        };
        if !same(BASE) {
            return Err("fixture");
        }
        // Only x86_64 has compaction; a NUMA move shares its leaf code.
        #[cfg(target_arch = "x86_64")]
        for page in 0..3 {
            // SAFETY: the live root of a space that nobody runs in.
            unsafe { space.relocate_page(va(BASE, page)) }.map_err(|_| "relocate_page")?;
        }
        if !same(BASE) {
            return Err("a page changed its state with its frame");
        }
        // SAFETY: the live root of a space that nobody runs in; the destination
        // is free.
        unsafe { space.relocate_region(va(BASE, 0), 3 * PAGE, va(TO, 0), 3 * PAGE) }
            .map_err(|_| "mremap")?;
        if !same(TO) {
            return Err("a page changed its state with its address");
        }
        // The leaf has to agree, or the next write-protection loses it.
        if [0, 1, 2].map(|page| leaf(space, va(TO, page)).is_some_and(|f| f.dirty())) != DIRTY {
            return Err("the leaf of a moved page does not say what the page is");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_moved_page_keeps_accessed_and_dirty);

/// The CPU itself records a load and a store: x86_64 always, aarch64 with
/// FEAT_HAFDBS, and there a fault does it otherwise.
fn smoke_memory_cpu_records_access_and_store() -> TestResult {
    const BASE: u64 = 0x0000_0080_10A0_0000;
    #[cfg(target_arch = "aarch64")]
    let (accessed, dirty) = {
        use narf_arch::aarch64::{hafdbs, sysreg};
        // SAFETY: the kernel runs at EL1.
        let tcr = unsafe { sysreg::read_tcr_el1() };
        (tcr & hafdbs::TCR_HA != 0, tcr & hafdbs::TCR_HD != 0)
    };
    #[cfg(target_arch = "x86_64")]
    let (accessed, dirty) = (true, true);
    if !accessed {
        return TestResult::Skip("this CPU leaves the access flag to the fault handler");
    }
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        for page in 0..3 {
            load(space, va(BASE, page))?;
        }
        space.clear_refs(ClearRefs::All);
        run_in(space, || {
            let page = |index| va(BASE, index).as_u64() as *mut u64;
            // SAFETY: the space is active, its three pages are mapped, and the
            // leaf of each allows the access: its access flag and dirty state
            // are all that is missing, which this CPU sets by itself.
            unsafe {
                core::ptr::read_volatile(page(0));
                if dirty {
                    core::ptr::write_volatile(page(1), 7);
                }
            }
        })?;
        if has(space, BASE, PageView::YOUNG) != [true, dirty, false] {
            return Err("the CPU did not mark what it touched, or it marked more");
        }
        if has(space, BASE, PageView::DIRTY) != [false, dirty, false] {
            return Err("the CPU did not mark what it wrote, or it marked more");
        }
        space
            .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, READ)
            .map_err(|_| "mprotect")?;
        if has(space, BASE, PageView::DIRTY) != [false, dirty, false] {
            return Err("write protection lost what the CPU recorded");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_cpu_records_access_and_store);

/// Run `body` with `space` active on this CPU and its pages open to the kernel.
fn run_in(space: &AddressSpace, body: impl FnOnce()) -> Check {
    narf_lib::sync::without_interrupts(|| {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::{cr, smap};
            // SAFETY: CPL 0. The root that is put back is the one that ran.
            unsafe {
                let previous = cr::read_cr3();
                space.activate().map_err(|_| "activate")?;
                smap::with_user_access(body);
                cr::write_cr3(previous);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            use narf_arch::aarch64::sysreg;
            // SAFETY: EL1; the kernel runs from TTBR1, and the register gets
            // its old value back.
            unsafe {
                let previous = sysreg::read_ttbr0_el1();
                space.activate().map_err(|_| "activate")?;
                body();
                sysreg::write_ttbr0_el1(previous);
                sysreg::isb();
            }
        }
        Ok(())
    })
}

/// `can_follow_write_pte`: whoever pins a page to write has one that a store
/// would reach. After fork that is a page of its own, for what a device writes
/// must not show up in the child.
fn smoke_memory_pin_to_write_takes_a_page_of_its_own() -> TestResult {
    const BASE: u64 = 0x0000_0080_1050_0000;
    with_space(|space| {
        map(space, BASE, 3, RW)?;
        for page in 0..3 {
            store(space, va(BASE, page))?;
        }
        let child = fork(space)?;
        let frame = |space: &AddressSpace, page| space.page_backing(va(BASE, page)).map(|b| b.1);
        let read = space
            .pin_user_page(va(BASE, 0), PageAccess::Read)
            .ok_or("pin to read")?;
        if Some(read.phys()) != frame(&child, 0) {
            return Err("a pin to read has to leave the page shared");
        }
        let write = space
            .pin_user_page(va(BASE, 1), PageAccess::Write)
            .ok_or("pin to write")?;
        if Some(write.phys()) == frame(&child, 1) {
            return Err("pinned to write what the child has as well");
        }
        if Some(write.phys()) != frame(space, 1)
            || leaf(space, va(BASE, 1)).is_none_or(|flags| !flags.writable())
        {
            return Err("the pinned page is not the one that is mapped");
        }
        space
            .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, READ)
            .map_err(|_| "mprotect")?;
        if space
            .pin_user_page(va(BASE, 2), PageAccess::Write)
            .is_some()
        {
            return Err("pinned a read-only page to write");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_pin_to_write_takes_a_page_of_its_own);

/// `CONFIG_MEM_SOFT_DIRTY`, which arm64 does not have either.
#[cfg(target_arch = "x86_64")]
mod soft_dirty {
    use super::*;

    fn soft(space: &AddressSpace, base: u64) -> [bool; 3] {
        has(space, base, PageView::SOFT_DIRTY)
    }

    /// Three written pages, none of them since clear_refs 4.
    fn cleared(space: &AddressSpace, base: u64) -> Check {
        map(space, base, 3, RW)?;
        for page in 0..3 {
            store(space, va(base, page))?;
        }
        space.clear_refs(ClearRefs::SoftDirty);
        if soft(space, base) != [false; 3] {
            return Err("clear_refs 4 left a page soft-dirty");
        }
        Ok(())
    }

    /// No leaf may let a store through that tracking has to see.
    fn closed(space: &AddressSpace, base: u64) -> Check {
        for page in 0..3 {
            if !view(space, va(base, page)).is(PageView::SOFT_DIRTY)
                && leaf(space, va(base, page)).is_some_and(|flags| flags.writable())
            {
                return Err("a page that is not soft-dirty is writable");
            }
        }
        Ok(())
    }

    /// `__copy_present_ptes` copies the bit, and `dup_mmap` VM_SOFTDIRTY: a
    /// child's page is soft-dirty if the parent's is. Then each goes its way.
    fn smoke_memory_soft_dirty_fork_copies_the_state() -> TestResult {
        const BASE: u64 = 0x0000_0080_1100_0000;
        with_space(|space| {
            map(space, BASE, 3, RW)?;
            store(space, va(BASE, 0))?;
            let untracked = fork(space)?;
            if soft(&untracked, BASE) != [true; 3] {
                return Err("a child of a process without tracking starts soft-dirty");
            }
            drop(untracked);
            store(space, va(BASE, 1))?;
            space.clear_refs(ClearRefs::SoftDirty);
            store(space, va(BASE, 1))?;
            let child = fork(space)?;
            let grandchild = fork(&child)?;
            for process in [&child, &grandchild] {
                if soft(process, BASE) != [false, true, false] {
                    return Err("the child's pages are not soft-dirty as the parent's are");
                }
                closed(process, BASE)?;
            }
            // Into the copied page, and into one that was never there.
            store(&child, va(BASE, 0))?;
            store(&child, va(BASE, 2))?;
            closed(&child, BASE)?;
            if soft(&child, BASE) != [true; 3] {
                return Err("a store of the child's was missed");
            }
            if soft(space, BASE) != [false, true, false] {
                return Err("the child's stores are not the parent's");
            }
            load(&grandchild, va(BASE, 0))?;
            load(&grandchild, va(BASE, 2))?;
            closed(&grandchild, BASE)?;
            if soft(&grandchild, BASE) != [false, true, false] {
                return Err("a load made a page soft-dirty");
            }
            // The parent has the page alone again: a store copies nothing, and
            // still has to be seen.
            drop(child);
            drop(grandchild);
            store(space, va(BASE, 0))?;
            if soft(space, BASE) != [true, true, false] {
                return Err("the parent's store after the child was gone was missed");
            }
            Ok(())
        })
    }
    kernel_test_in!("memory", smoke_memory_soft_dirty_fork_copies_the_state);

    /// `pte_modify`, `move_soft_dirty_pte`, `remove_migration_pte`: protection
    /// and migration keep the bit, and every page that mremap moves gets it.
    fn smoke_memory_soft_dirty_across_moves() -> TestResult {
        const BASE: u64 = 0x0000_0080_1110_0000;
        const TO: u64 = BASE + 0x100_0000;
        const KEPT: u64 = BASE + 0x200_0000;
        with_space(|space| {
            cleared(space, BASE)?;
            for perms in [READ, RW, NONE, RW] {
                space
                    .mprotect_range(VirtAddr::new(BASE), 3 * PAGE, perms)
                    .map_err(|_| "mprotect")?;
                if soft(space, BASE) != [false; 3] {
                    return Err("mprotect made a page soft-dirty");
                }
                closed(space, BASE)?;
            }
            store(space, va(BASE, 1))?;
            for page in 0..3 {
                // SAFETY: the live root of a space that nobody runs in.
                unsafe { space.relocate_page(va(BASE, page)) }.map_err(|_| "relocate_page")?;
            }
            if soft(space, BASE) != [false, true, false] {
                return Err("another frame changed what is soft-dirty");
            }
            closed(space, BASE)?;
            space
                .madvise_free(VirtAddr::new(BASE), 3 * PAGE)
                .map_err(|_| "madvise_free")?;
            if soft(space, BASE) != [false, true, false] {
                return Err("MADV_FREE changed what is soft-dirty");
            }
            closed(space, BASE)?;
            // More of the same mapping, in place: no page there is new to
            // whoever looks.
            space
                .grow_region(VirtAddr::new(BASE), 4 * PAGE)
                .map_err(|_| "grow in place")?;
            load(space, va(BASE, 3))?;
            if view(space, va(BASE, 3)).is(PageView::SOFT_DIRTY) {
                return Err("growth in place is not a new mapping");
            }
            // SAFETY: as above; the destination is free.
            unsafe { space.relocate_region(va(BASE, 0), 4 * PAGE, va(TO, 0), 3 * PAGE) }
                .map_err(|_| "mremap")?;
            if soft(space, TO) != [true; 3] {
                return Err("a moved page has to be soft-dirty");
            }
            space.clear_refs(ClearRefs::SoftDirty);
            if soft(space, TO) != [false; 3] {
                return Err("clear_refs 4 after the move");
            }
            closed(space, TO)?;
            // SAFETY: as above.
            unsafe {
                space.with_vma_transaction(|| {
                    space.dontunmap_region_locked_limited(
                        va(TO, 0),
                        3 * PAGE,
                        va(KEPT, 0),
                        crate::MremapLimits::UNLIMITED,
                    )
                })
            }
            .map_err(|_| "MREMAP_DONTUNMAP")?;
            if soft(space, KEPT) != [true; 3] || soft(space, TO) != [false; 3] {
                return Err("MREMAP_DONTUNMAP moves the pages and keeps the mapping's flag");
            }
            Ok(())
        })
    }
    kernel_test_in!("memory", smoke_memory_soft_dirty_across_moves);

    /// `pte_is_pinned`: a page that a device may write stays soft-dirty, for
    /// its stores make no fault.
    fn smoke_memory_soft_dirty_keeps_pinned_pages() -> TestResult {
        const BASE: u64 = 0x0000_0080_1120_0000;
        with_space(|space| {
            cleared(space, BASE)?;
            let pin = space
                .pin_user_page(va(BASE, 1), PageAccess::Write)
                .ok_or("pin")?;
            if soft(space, BASE) != [false, true, false] {
                return Err("a pin to write counts as a store");
            }
            space.clear_refs(ClearRefs::SoftDirty);
            if soft(space, BASE) != [false, true, false] {
                return Err("clear_refs 4 has to leave a pinned page alone");
            }
            drop(pin);
            space.clear_refs(ClearRefs::SoftDirty);
            if soft(space, BASE) != [false; 3] {
                return Err("the page stays soft-dirty without its pin");
            }
            closed(space, BASE)
        })
    }
    kernel_test_in!("memory", smoke_memory_soft_dirty_keeps_pinned_pages);

    fn swap_ready() -> Result<(), TestResult> {
        if crate::swap_stats().resident != 0 {
            return Err(TestResult::Skip("another swap lifecycle is active"));
        }
        crate::install_swap_backend(crate::ZramBackend::new());
        Ok(())
    }

    fn swap_out(space: &AddressSpace, base: u64, pages: usize) -> Check {
        // SAFETY: the test's live root and private resident run.
        match unsafe { space.swap_out_private_batch(VirtAddr::new(base), pages) } {
            Ok(out) if out == pages => Ok(()),
            _ => Err("swap-out"),
        }
    }

    fn fill(space: &AddressSpace, at: VirtAddr, byte: u8) -> Check {
        store(space, at)?;
        let (_, frame) = space.page_backing(at).ok_or("no backing")?;
        // SAFETY: a frame of the test's own address space.
        unsafe { core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
        Ok(())
    }

    fn shows(space: &AddressSpace, at: VirtAddr, byte: u8) -> Check {
        load(space, at)?;
        let mut page = [0u8; PAGE as usize];
        if space.copy_user_bytes_nofault(at, &mut page) == page.len()
            && page.iter().all(|b| *b == byte)
        {
            Ok(())
        } else {
            Err("the page lost its contents")
        }
    }

    /// `pte_swp_mksoft_dirty`, `pte_swp_clear_soft_dirty`, `do_swap_page`: the
    /// swap entry has the bit of the page, and gives it back.
    fn smoke_memory_soft_dirty_through_swap() -> TestResult {
        const BASE: u64 = 0x0000_0080_1130_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        with_space(|space| {
            cleared(space, BASE)?;
            store(space, va(BASE, 1))?;
            swap_out(space, BASE, 3)?;
            if has(space, BASE, PageView::SWAPPED) != [true; 3] {
                return Err("pagemap has to show pages in swap");
            }
            if soft(space, BASE) != [false, true, false] {
                return Err("swap changed what is soft-dirty");
            }
            for page in 0..3 {
                load(space, va(BASE, page))?;
            }
            if soft(space, BASE) != [false, true, false] {
                return Err("a load from swap changed what is soft-dirty");
            }
            closed(space, BASE)?;
            if has(space, BASE, PageView::DIRTY) != [true; 3] {
                return Err("a page that left its slot is dirty");
            }
            swap_out(space, BASE, 3)?;
            space.clear_refs(ClearRefs::SoftDirty);
            if soft(space, BASE) != [false; 3] {
                return Err("clear_refs 4 has to reach the swap entries");
            }
            store(space, va(BASE, 2))?;
            if soft(space, BASE) != [false, false, true] {
                return Err("a store to a page in swap is a store");
            }
            closed(space, BASE)
        })
    }
    kernel_test_in!("memory/swap", smoke_memory_soft_dirty_through_swap);

    /// `copy_nonpresent_pte`: fork copies swap entries with the bit and makes
    /// the child an owner of the slots. Each process reads the page as it was,
    /// and the slot goes with the last.
    fn smoke_memory_fork_shares_swapped_pages() -> TestResult {
        const BASE: u64 = 0x0000_0080_1140_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        let result = with_space(|space| {
            cleared(space, BASE)?;
            for page in 0..3 {
                fill(space, va(BASE, page), 0x40 + page as u8)?;
            }
            space.clear_refs(ClearRefs::SoftDirty);
            store(space, va(BASE, 1))?;
            swap_out(space, BASE, 3)?;
            let child = fork(space)?;
            let idle = fork(space)?;
            for process in [&**space, &child, &idle] {
                if soft(process, BASE) != [false, true, false]
                    || has(process, BASE, PageView::SWAPPED) != [true; 3]
                {
                    return Err("fork has to copy the swap entries as they are");
                }
                let swapped = process
                    .regions_metadata_snapshot()
                    .iter()
                    .map(|region| process.mem_size_stats(region))
                    .fold((0, 0), |sum, stats| {
                        (sum.0 + stats.swap, sum.1 + stats.swap_pss)
                    });
                let third = (PAGE << crate::MemSizeStats::PSS_SHIFT) / 3;
                if swapped != (3 * PAGE, 3 * third) {
                    return Err("SwapPss counts a third of a slot with three owners");
                }
            }
            if crate::swap_stats().resident != 3 {
                return Err("a slot with three owners is one slot");
            }
            // The child's store must not show in the others.
            fill(&child, va(BASE, 0), 0x99)?;
            shows(space, va(BASE, 0), 0x40)?;
            shows(&child, va(BASE, 0), 0x99)?;
            if crate::swap_stats().resident != 3 {
                return Err("a slot went while a process still needed it");
            }
            if soft(&child, BASE) != [true, true, false]
                || soft(space, BASE) != [false, true, false]
                || soft(&idle, BASE) != [false, true, false]
            {
                return Err("only the child wrote");
            }
            for process in [&**space, &child] {
                shows(process, va(BASE, 1), 0x41)?;
                shows(process, va(BASE, 2), 0x42)?;
            }
            if crate::swap_stats().resident != 3 {
                return Err("the idle child still has all three pages in swap");
            }
            drop(idle);
            if crate::swap_stats().resident != 0 {
                return Err("a slot outlived its last owner");
            }
            Ok(())
        });
        if crate::swap_stats().resident != 0 {
            return TestResult::Fail("an address space kept a slot when it went");
        }
        result
    }
    kernel_test_in!("memory/swap", smoke_memory_fork_shares_swapped_pages);

    /// `move_ptes` moves swap entries too, which become soft-dirty as every page
    /// that moves; a truncated tail and an unmapped part give their slots up.
    fn smoke_memory_swapped_pages_move_and_go() -> TestResult {
        const BASE: u64 = 0x0000_0080_1150_0000;
        const TO: u64 = BASE + 0x100_0000;
        const KEPT: u64 = BASE + 0x200_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        let result = with_space(|space| {
            map(space, BASE, 4, RW)?;
            for page in 0..4 {
                fill(space, va(BASE, page), 0x50 + page as u8)?;
            }
            space.clear_refs(ClearRefs::SoftDirty);
            swap_out(space, BASE, 4)?;
            shows(space, va(BASE, 3), 0x53)?;
            swap_out(space, va(BASE, 3).as_u64(), 1)?;
            // Four pages go, three arrive.
            // SAFETY: the live root of a space that nobody runs in; the
            // destination is free.
            unsafe { space.relocate_region(va(BASE, 0), 4 * PAGE, va(TO, 0), 3 * PAGE) }
                .map_err(|_| "mremap of swapped pages")?;
            if crate::swap_stats().resident != 3 {
                return Err("the tail's slot had to go, and no other");
            }
            if has(space, TO, PageView::SWAPPED) != [true; 3] || soft(space, TO) != [true; 3] {
                return Err("a moved swap entry is soft-dirty");
            }
            space.clear_refs(ClearRefs::SoftDirty);
            // SAFETY: as above.
            unsafe {
                space.with_vma_transaction(|| {
                    space.dontunmap_region_locked_limited(
                        va(TO, 0),
                        3 * PAGE,
                        va(KEPT, 0),
                        crate::MremapLimits::UNLIMITED,
                    )
                })
            }
            .map_err(|_| "MREMAP_DONTUNMAP of swapped pages")?;
            if soft(space, KEPT) != [true; 3] || has(space, TO, PageView::SWAPPED) != [false; 3] {
                return Err("MREMAP_DONTUNMAP leaves nothing behind");
            }
            // The middle of the mapping.
            space
                .punch_fixed(va(KEPT, 1), PAGE)
                .map_err(|_| "munmap of a swapped page")?;
            if crate::swap_stats().resident != 2 {
                return Err("an unmapped page keeps its slot");
            }
            shows(space, va(KEPT, 0), 0x50)?;
            shows(space, va(KEPT, 2), 0x52)
        });
        if crate::swap_stats().resident != 0 {
            return TestResult::Fail("a slot outlived its address space");
        }
        result
    }
    kernel_test_in!("memory/swap", smoke_memory_swapped_pages_move_and_go);

    /// `free_pgtables` frees the tables of a range that no mapping needs. A table
    /// whose other pages are all in swap is needed.
    fn smoke_memory_unmap_keeps_a_neighbours_swap_entries() -> TestResult {
        const BASE: u64 = 0x0000_0080_1160_0000;
        const NEXT: u64 = BASE + 0x10_0000;
        if let Err(result) = swap_ready() {
            return result;
        }
        with_space(|space| {
            map(space, BASE, 3, RW)?;
            map(space, NEXT, 3, RW)?;
            for page in 0..3 {
                fill(space, va(BASE, page), 0x60 + page as u8)?;
                store(space, va(NEXT, page))?;
            }
            swap_out(space, BASE, 3)?;
            space
                .punch_fixed(va(NEXT, 0), 3 * PAGE)
                .map_err(|_| "munmap")?;
            for page in 0..3 {
                shows(space, va(BASE, page), 0x60 + page as u8)?;
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/swap",
        smoke_memory_unmap_keeps_a_neighbours_swap_entries
    );
}
