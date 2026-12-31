// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Swapped-out pages keep their contents through the VMA operations.
//!
//! A swapped-out page is named only by the swap entry in its leaf, so fork
//! has to give the child a second reference to the slot (Linux
//! `swap_duplicate`), mremap has to carry the entry along (`move_ptes`), and
//! munmap or MAP_FIXED has to release the entries of the range it removes
//! and no others (`free_swap_and_cache`).
//!
//! The fixtures are inactive address spaces: a page is written through its
//! frame's kernel alias, and read back through the swap fault path.

mod spaces {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::address_space::{
        AddressSpace, AddressSpaceError, MremapLimits, Region, RegionPerms,
    };
    use crate::swap::swap_entry_at;
    use crate::{PhysAddr, VirtAddr, ZramBackend};

    const PAGE: u64 = 0x1000;
    type Check = Result<(), TestResult>;

    fn va(base: u64, page: u64) -> VirtAddr {
        VirtAddr::new(base + page * PAGE)
    }

    fn check(ok: bool, why: &'static str) -> Check {
        if ok {
            Ok(())
        } else {
            Err(TestResult::Fail(why))
        }
    }

    fn swap_ready() -> Check {
        if crate::swap_stats().resident != 0 {
            return Err(TestResult::Skip("another swap lifecycle is active"));
        }
        crate::install_swap_backend(ZramBackend::new());
        Ok(())
    }

    /// Run a test body, then require that it left no slot in use.
    fn run(body: impl FnOnce() -> Check) -> TestResult {
        if let Err(result) = swap_ready().and_then(|()| body()) {
            return result;
        }
        let stats = crate::swap_stats();
        if stats.resident != 0 || stats.slots_high_water != 0 {
            return TestResult::Fail("the test leaked swap slots");
        }
        TestResult::Pass
    }

    fn fill(phys: PhysAddr, byte: u8) {
        // SAFETY: a frame the fixture's address space owns, through its
        // kernel alias; no Rust reference is formed over it.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
    }

    /// Map `patterns.len()` resident private pages at `base`, page `i`
    /// holding `patterns[i]`.
    fn map(space: &AddressSpace, base: u64, patterns: &[u8]) -> Check {
        let mut frames = Vec::new();
        for &pattern in patterns {
            let phys = crate::alloc_frame()
                .map_err(|_| TestResult::Skip("frame allocator drained"))?
                .start_address();
            fill(phys, pattern);
            frames.push(phys);
        }
        space
            .map_region(Region {
                base: VirtAddr::new(base),
                len: frames.len() as u64 * PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: frames.into(),
            })
            .map_err(|_| TestResult::Fail("fixture mapping"))?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))
    }

    fn space() -> Result<AddressSpace, TestResult> {
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user unavailable"))
    }

    fn swap_out(space: &AddressSpace, base: u64, page: u64, pages: usize) -> Check {
        // SAFETY: the fixture's live root and private resident run.
        let done = unsafe { space.swap_out_private_batch(va(base, page), pages) };
        check(done == Ok(pages), "swap-out did not take the whole run")
    }

    fn swapped(space: &AddressSpace, at: VirtAddr) -> bool {
        space.is_page_swapping(at) && swap_entry_at(space.root, at).is_some()
    }

    /// Fault the page in and compare every byte. Not inlined: the page buffer
    /// must not add up in the callers' frames.
    #[inline(never)]
    fn reads(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
        let mut page = [0u8; PAGE as usize];
        if space.copy_user_bytes_nofault(at, &mut page) != page.len() {
            // SAFETY: the fixture's live root; the ordinary fault path.
            let faulted = unsafe { space.demand_alloc_page(at) };
            if faulted.is_err() || space.copy_user_bytes_nofault(at, &mut page) != page.len() {
                return false;
            }
        }
        page.iter().all(|b| *b == byte)
    }

    fn resident() -> u64 {
        crate::swap_stats().resident
    }

    // ── fork ─────────────────────────────────────────────────────────────

    /// Parent and child each read a swapped page back, whichever comes first, and
    /// the slot lives until both have. What one writes to it the other does not see.
    fn smoke_swap_fork_shares_slots() -> TestResult {
        const BASE: u64 = 0x0000_0080_3300_0000;
        run(|| {
            let parent = space()?;
            map(&parent, BASE, &[0x31, 0x32, 0x33, 0x34])?;
            swap_out(&parent, BASE, 0, 3)?;
            check(resident() == 3, "swap-out count")?;
            // SAFETY: the parent is a live, inactive address space.
            let child = unsafe { parent.clone_for_fork() }
                .map_err(|_| TestResult::Fail("fork refused swapped pages"))?;
            check(resident() == 3, "fork used more slots")?;
            for page in 0..3 {
                check(
                    swapped(&child, va(BASE, page)) && swapped(&parent, va(BASE, page)),
                    "fork lost a swap entry",
                )?;
            }
            // The child pages everything in first; the parent's references
            // must keep the slots.
            for (page, byte) in [(0, 0x31), (1, 0x32), (2, 0x33), (3, 0x34)] {
                check(reads(&child, va(BASE, page), byte), "child contents")?;
            }
            check(resident() == 3, "the child freed the parent's slots")?;
            // SAFETY: the fixture's live root.
            unsafe { child.cow_split_on_write(va(BASE, 0)) }
                .map_err(|_| TestResult::Fail("the child's store"))?;
            let (_, frame) = child
                .page_backing(va(BASE, 0))
                .ok_or(TestResult::Fail("child page has no backing"))?;
            fill(frame, 0x77);
            check(
                reads(&parent, va(BASE, 0), 0x31),
                "parent sees child's store",
            )?;
            drop(child);
            for (page, byte) in [(1, 0x32), (2, 0x33), (3, 0x34)] {
                check(reads(&parent, va(BASE, page), byte), "parent contents")?;
            }
            check(resident() == 0, "a slot outlived both owners")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_fork_shares_slots);

    /// A child that inherits swapped pages keeps them when the parent exits,
    /// and an exit releases only its own references.
    fn smoke_swap_fork_parent_exits_first() -> TestResult {
        const BASE: u64 = 0x0000_0080_3310_0000;
        run(|| {
            let parent = space()?;
            map(&parent, BASE, &[0x41, 0x42])?;
            swap_out(&parent, BASE, 0, 2)?;
            // SAFETY: the parent is a live, inactive address space.
            let child = unsafe { parent.clone_for_fork() }
                .map_err(|_| TestResult::Fail("fork refused swapped pages"))?;
            // SAFETY: as above.
            let grandchild = unsafe { child.clone_for_fork() }
                .map_err(|_| TestResult::Fail("second fork refused"))?;
            drop(parent);
            check(resident() == 2, "the parent's exit freed shared slots")?;
            check(reads(&child, va(BASE, 0), 0x41), "child contents")?;
            drop(child);
            check(resident() == 2, "the child's exit freed shared slots")?;
            check(reads(&grandchild, va(BASE, 1), 0x42), "grandchild contents")?;
            drop(grandchild);
            Ok(())
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_fork_parent_exits_first);

    /// After a fork the region is copy-on-write. A page both processes still
    /// map stays resident; once one owner is left it can be swapped, and it
    /// comes back writable.
    fn smoke_swap_out_after_fork() -> TestResult {
        const BASE: u64 = 0x0000_0080_3320_0000;
        run(|| {
            let parent = space()?;
            map(&parent, BASE, &[0x51, 0x52])?;
            // SAFETY: the parent is a live, inactive address space.
            let child =
                unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork failed"))?;
            // SAFETY: the fixture's live root and private resident run.
            let shared = unsafe { parent.swap_out_private_batch(va(BASE, 0), 2) };
            check(shared == Ok(0), "a page fork shares was swapped out")?;
            check(reads(&parent, va(BASE, 0), 0x51), "refused page lost")?;
            drop(child);
            swap_out(&parent, BASE, 0, 2)?;
            check(reads(&parent, va(BASE, 1), 0x52), "contents after fork")?;
            // SAFETY: the fixture's live root.
            let writable = unsafe { crate::paging::flags_at(parent.root, va(BASE, 1)) }
                .is_some_and(|flags| flags.may_write());
            check(writable, "a solely owned page came back read-only")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_out_after_fork);

    /// A write fault gives a page its private copy first and installs the leaf
    /// second. Between the two nothing maps the shared original any more, for
    /// its other owner may free it, and reclaim leaves the page alone.
    fn smoke_swap_skips_unfinished_cow_break() -> TestResult {
        const BASE: u64 = 0x0000_0080_3328_0000;
        run(|| {
            let parent = space()?;
            map(&parent, BASE, &[0x55])?;
            // SAFETY: the parent is a live, inactive address space.
            let child =
                unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork failed"))?;
            // SAFETY: the fixture's live root and shared page.
            unsafe { parent.cow_split_on_write(va(BASE, 0)) }
                .map_err(|_| TestResult::Fail("COW split"))?;
            // SAFETY: the fixture's live root.
            let leaf = unsafe { crate::paging::translate(parent.root, va(BASE, 0)) };
            check(leaf.is_none(), "the split left a leaf to the shared frame")?;
            // SAFETY: the fixture's live root and private resident page.
            let done = unsafe { parent.swap_out_private_batch(va(BASE, 0), 1) };
            check(done == Ok(0), "swapped a page that has no leaf")?;
            // SAFETY: as above.
            unsafe { parent.remap_page(va(BASE, 0)) }
                .map_err(|_| TestResult::Fail("remap after the split"))?;
            swap_out(&parent, BASE, 0, 1)?;
            check(reads(&parent, va(BASE, 0), 0x55), "the private copy")?;
            check(reads(&child, va(BASE, 0), 0x55), "the shared original")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_skips_unfinished_cow_break);

    // ── swapoff ──────────────────────────────────────────────────────────

    fn add_area(slots: u64) -> Result<u8, TestResult> {
        crate::activate_swap_area(crate::SwapAreaSpec {
            backend: alloc::sync::Arc::new(ZramBackend::new()),
            priority: 100,
            tier: crate::SwapTier::CompressedRam,
            capacity_pages: slots,
            bad_slots: &[],
            discard_clusters: false,
        })
        .map_err(|_| TestResult::Fail("swap area activation"))
    }

    fn unuse(space: &AddressSpace, area: u8) -> Check {
        let mut cursor = 0;
        for _ in 0..64 {
            match space.unuse_swap_area(area, &mut cursor) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(_) => return Err(TestResult::Fail("swapoff could not read a page")),
            }
        }
        Err(TestResult::Fail("the swapoff walk does not end"))
    }

    /// Emptying one area reads back exactly its pages, in every address
    /// space that names them, and then the area can go. A page of a
    /// PROT_NONE mapping comes back without becoming accessible.
    fn smoke_swap_unuse_area() -> TestResult {
        const BASE: u64 = 0x0000_0080_33a0_0000;
        const HIDDEN: u64 = 0x0000_0080_33b0_0000;
        run(|| {
            let parent = space()?;
            map(&parent, BASE, &[0x61, 0x62, 0x63, 0x64])?;
            map(&parent, HIDDEN, &[0x6a])?;
            // Page 3 goes to the area that stays.
            swap_out(&parent, BASE, 3, 1)?;
            let area = add_area(16)?;
            swap_out(&parent, BASE, 0, 2)?;
            swap_out(&parent, HIDDEN, 0, 1)?;
            parent
                .mprotect_range(va(HIDDEN, 0), PAGE, RegionPerms(0))
                .map_err(|_| TestResult::Fail("mprotect of a swapped page"))?;
            // SAFETY: the parent is a live, inactive address space.
            let child = unsafe { parent.clone_for_fork() }
                .map_err(|_| TestResult::Fail("fork refused swapped pages"))?;
            check(
                crate::set_swap_area_writable(area, false),
                "the area did not stop",
            )?;
            unuse(&parent, area)?;
            check(
                crate::swap_area_used(area) == Some(3),
                "the child's pages were dropped",
            )?;
            unuse(&child, area)?;
            check(
                crate::swap_area_used(area) == Some(0),
                "pages were left behind",
            )?;
            check(crate::remove_swap_area(area).is_ok(), "removal refused")?;
            for owner in [&parent, &child] {
                check(
                    !owner.is_page_swapping(va(BASE, 0)) && swapped(owner, va(BASE, 3)),
                    "the wrong pages were read back",
                )?;
                // SAFETY: the fixture's live root.
                let leaf = unsafe { crate::paging::translate(owner.root, va(HIDDEN, 0)) };
                check(leaf.is_none(), "a PROT_NONE page became accessible")?;
                owner
                    .mprotect_range(va(HIDDEN, 0), PAGE, RegionPerms::READ)
                    .map_err(|_| TestResult::Fail("mprotect back"))?;
                for (at, byte) in [
                    (va(BASE, 0), 0x61),
                    (va(BASE, 1), 0x62),
                    (va(BASE, 2), 0x63),
                    (va(BASE, 3), 0x64),
                    (va(HIDDEN, 0), 0x6a),
                ] {
                    check(reads(owner, at, byte), "contents after swapoff")?;
                }
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_unuse_area);

    // ── mremap ───────────────────────────────────────────────────────────

    /// Moving a mapping moves its swapped pages; a truncated tail's slots
    /// are freed, and pages outside the moved interval stay where they are.
    fn smoke_swap_mremap_moves_entries() -> TestResult {
        const BASE: u64 = 0x0000_0080_3330_0000;
        const DEST: u64 = 0x0000_0080_3390_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0x61, 0x62, 0x63, 0x64, 0x65, 0x66])?;
            swap_out(&space, BASE, 0, 3)?;
            swap_out(&space, BASE, 4, 2)?;
            // Pages 1..5 move, and shrink to three: 1 and 2 are swapped,
            // 3 is resident, and swapped page 4 is cut off.
            // SAFETY: the fixture's live, inactive root.
            unsafe { space.relocate_region(va(BASE, 1), 4 * PAGE, VirtAddr::new(DEST), 3 * PAGE) }
                .map_err(|_| TestResult::Fail("mremap refused swapped pages"))?;
            check(resident() == 4, "the truncated page kept its slot")?;
            check(
                swapped(&space, va(DEST, 0)) && swapped(&space, va(DEST, 1)),
                "the entries did not move",
            )?;
            check(
                !space.is_page_swapping(va(BASE, 1))
                    && swap_entry_at(space.root, va(BASE, 1)).is_none(),
                "the source kept an entry",
            )?;
            for (at, byte) in [
                (va(DEST, 0), 0x62),
                (va(DEST, 1), 0x63),
                (va(DEST, 2), 0x64),
                (va(BASE, 0), 0x61),
                (va(BASE, 5), 0x66),
            ] {
                check(reads(&space, at, byte), "contents after mremap")?;
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_mremap_moves_entries);

    /// MREMAP_DONTUNMAP: the swapped pages go to the new mapping and the old
    /// one reads as zeroes.
    fn smoke_swap_mremap_dontunmap() -> TestResult {
        const BASE: u64 = 0x0000_0080_33A0_0000;
        const DEST: u64 = 0x0000_0080_33B0_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0x71, 0x72])?;
            swap_out(&space, BASE, 0, 1)?;
            space
                .with_vma_transaction(|| {
                    // SAFETY: the VMA transaction is held over a live root.
                    unsafe {
                        space.dontunmap_region_locked_limited(
                            VirtAddr::new(BASE),
                            2 * PAGE,
                            VirtAddr::new(DEST),
                            MremapLimits::UNLIMITED,
                        )
                    }
                })
                .map_err(|_| TestResult::Fail("DONTUNMAP refused a swapped page"))?;
            check(reads(&space, va(DEST, 0), 0x71), "swapped page after move")?;
            check(reads(&space, va(DEST, 1), 0x72), "resident page after move")?;
            check(
                reads(&space, va(BASE, 0), 0),
                "the source kept its contents",
            )
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_mremap_dontunmap);

    // ── munmap / MAP_FIXED ───────────────────────────────────────────────

    /// A hole punched through swapped pages frees exactly the slots in it.
    fn smoke_swap_partial_unmap() -> TestResult {
        const BASE: u64 = 0x0000_0080_33C0_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0x81, 0x82, 0x83, 0x84, 0x85])?;
            swap_out(&space, BASE, 0, 4)?;
            space
                .punch_fixed(va(BASE, 1), 2 * PAGE)
                .map_err(|_| TestResult::Fail("punch refused swapped pages"))?;
            check(resident() == 2, "the hole's slots were not freed")?;
            for (page, byte) in [(0, 0x81), (3, 0x84), (4, 0x85)] {
                check(reads(&space, va(BASE, page), byte), "a neighbour was lost")?;
            }
            check(
                space.lookup(va(BASE, 1)).is_none() && !space.is_page_swapping(va(BASE, 1)),
                "the hole is still mapped",
            )?;
            // The whole-VMA path.
            swap_out(&space, BASE, 3, 2)?;
            space
                .punch_fixed(va(BASE, 3), 2 * PAGE)
                .map_err(|_| TestResult::Fail("munmap refused swapped pages"))?;
            check(resident() == 0, "whole-VMA munmap leaked slots")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_partial_unmap);

    /// Unmapping a mapping's neighbour frees the page table only if no swap
    /// entry is left in it: a table without a present leaf can still hold
    /// the only reference to a swapped page.
    fn smoke_swap_entries_keep_their_page_table() -> TestResult {
        const BASE: u64 = 0x0000_0080_33E0_0000;
        const NEXT: u64 = BASE + 8 * PAGE;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0x91])?;
            map(&space, NEXT, &[0x92])?;
            swap_out(&space, BASE, 0, 1)?;
            // The last present leaf of this page table goes.
            space
                .punch_fixed(VirtAddr::new(NEXT), PAGE)
                .map_err(|_| TestResult::Fail("munmap of the neighbour"))?;
            check(
                swap_entry_at(space.root, va(BASE, 0)).is_some(),
                "the neighbour's unmap dropped a swap entry",
            )?;
            check(reads(&space, va(BASE, 0), 0x91), "contents after unmap")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_entries_keep_their_page_table);

    /// MADV_DONTNEED drops swapped pages, but like resident ones not those of
    /// a locked mapping, where it ends. MADV_DONTNEED_LOCKED drops them too, and
    /// MADV_FREE does not keep a swapped page either.
    fn smoke_swap_dontneed_ends_at_locked() -> TestResult {
        const BASE: u64 = 0x0000_0080_33E8_0000;
        const NEXT: u64 = BASE + 0x10_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0x95, 0x96])?;
            swap_out(&space, BASE, 0, 2)?;
            space
                .mlock_range_onfault(va(BASE, 1), PAGE)
                .map_err(|_| TestResult::Fail("mlock2(MLOCK_ONFAULT)"))?;
            let both = space.madvise_dontneed(va(BASE, 0), 2 * PAGE);
            check(
                both == Err(AddressSpaceError::OutOfRange) && resident() == 1,
                "MADV_DONTNEED did not end at the locked page",
            )?;
            check(reads(&space, va(BASE, 0), 0), "dropped page is not zero")?;
            check(
                space.madvise_dontneed_locked(va(BASE, 1), PAGE) == Ok(()) && resident() == 0,
                "MADV_DONTNEED_LOCKED kept the slot of a locked page",
            )?;
            check(reads(&space, va(BASE, 1), 0), "locked page was not dropped")?;

            map(&space, NEXT, &[0x97, 0x98])?;
            swap_out(&space, NEXT, 0, 1)?;
            check(
                space.madvise_free(va(NEXT, 0), PAGE) == Ok(()) && resident() == 0,
                "MADV_FREE kept the slot of a swapped page",
            )?;
            check(reads(&space, va(NEXT, 0), 0), "freed page is not zero")?;
            check(
                reads(&space, va(NEXT, 1), 0x98),
                "MADV_FREE took another page",
            )
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_dontneed_ends_at_locked);

    // ── core dumps ───────────────────────────────────────────────────────

    /// A core dump reads a swapped-out page back.
    fn smoke_swap_dump_reads_page_back() -> TestResult {
        const BASE: u64 = 0x0000_0080_33F8_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0xB1])?;
            swap_out(&space, BASE, 0, 1)?;
            let mut bytes = [0u8; 4];
            check(
                space.read_dump_page(BASE + 8, &mut bytes) && bytes == [0xB1; 4],
                "a swapped-out page is missing from the dump",
            )?;
            check(!space.is_page_swapping(va(BASE, 0)), "page still in swap")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_dump_reads_page_back);

    // ── VMA operations exclude swap I/O ──────────────────────────────────

    /// While swap is quiesced for a VMA operation, reclaim takes nothing from
    /// the address space and a swap fault waits; here, where it cannot, it fails.
    fn smoke_swap_waits_for_vma_operation() -> TestResult {
        const BASE: u64 = 0x0000_0080_33F0_0000;
        run(|| {
            let space = space()?;
            map(&space, BASE, &[0xA1, 0xA2])?;
            swap_out(&space, BASE, 0, 1)?;
            {
                let _quiesced = space.quiesce_swap();
                // SAFETY: the fixture's live root and private resident page.
                let done = unsafe { space.swap_out_private_batch(va(BASE, 1), 1) };
                check(done == Ok(0), "reclaim ran inside a VMA operation")?;
                // SAFETY: the fixture's live root.
                let fault = unsafe { space.demand_alloc_page(va(BASE, 0)) };
                check(
                    fault == Err(AddressSpaceError::InSwap) && swapped(&space, va(BASE, 0)),
                    "a swap-in started inside a VMA operation",
                )?;
            }
            check(reads(&space, va(BASE, 0), 0xA1), "contents afterwards")?;
            check(reads(&space, va(BASE, 1), 0xA2), "resident page afterwards")
        })
    }
    kernel_test_in!("memory/swap", smoke_swap_waits_for_vma_operation);

    /// A page that comes back from swap soon counts, and is active.
    fn smoke_swap_page_back_soon_is_active() -> TestResult {
        use crate::vmstat::{events, VmEvent};

        const BASE: u64 = 0x0000_0080_3b00_0000;
        // There is a page of a file that could make way for it. It is in
        // use, and on its list: one still in a batch counts for nothing
        // yet, and the page that comes back would not be recent.
        let Ok(other) = crate::alloc_cache_frame() else {
            return TestResult::Skip("no memory");
        };
        crate::active::mark_accessed(other.start_address(), 1);
        crate::active::mark_accessed(other.start_address(), 1);
        crate::lru::drain_all();
        let result = run(|| {
            let space = space()?;
            map(&space, BASE, &[0xB1])?;
            let counted = [
                VmEvent::WorkingsetRefaultAnon,
                VmEvent::WorkingsetActivateAnon,
            ];
            let before = counted.map(events);
            swap_out(&space, BASE, 0, 1)?;
            check(counted.map(events) == before, "a page counts as it goes")?;
            check(reads(&space, va(BASE, 0), 0xB1), "contents")?;
            let after = counted.map(events);
            check(
                after == before.map(|count| count + 1),
                "a page that comes back soon does not count",
            )?;
            let (_, frame) = space
                .page_backing(va(BASE, 0))
                .ok_or(TestResult::Fail("the page has no backing"))?;
            check(crate::active::is_active(frame), "it is not active")
        });
        crate::frame::free_frame(other);
        result
    }
    kernel_test_in!("memory/swap", smoke_swap_page_back_soon_is_active);
}
