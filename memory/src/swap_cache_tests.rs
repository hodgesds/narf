// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`].

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

fn verdict(result: Check) -> TestResult {
    result.err().unwrap_or(TestResult::Pass)
}

fn entry(offset: u64) -> SwapPte {
    SwapPte {
        swap_type: 0,
        offset,
    }
}

/// Each page is found under its own address, wherever in memory it lies, also when others
/// were taken out before it and the table has grown.
fn smoke_swap_cache_finds_each_page() -> TestResult {
    const PAGES: u64 = 100;
    let mut index = FrameIndex::new();
    // Some lie close together, and the last ones far up.
    let phys = |page: u64| PhysAddr::new((page * page * page + 1) * PAGE_SIZE);
    verdict((|| {
        for page in 0..PAGES {
            let at = phys(page);
            check(index.get(at).is_none(), "a page is there before it came")?;
            while let Some(lack) = index.lacks(at) {
                let part = Part::new(lack).ok_or(TestResult::Skip("no memory for the table"))?;
                drop(index.add(at, part));
            }
            check(index.insert(at, entry(page)), "no place for a page")?;
        }
        for page in (0..PAGES).step_by(3) {
            index.remove(phys(page));
        }
        for page in 0..PAGES {
            let wanted = (page % 3 != 0).then_some(entry(page));
            check(
                index.get(phys(page)) == wanted,
                "a page is not under its address",
            )?;
            let beside = PhysAddr::new(phys(page).raw() + PAGE_SIZE);
            check(
                page < 2 || index.get(beside).is_none(),
                "a page is under another one's address",
            )?;
        }
        // One that somebody else added meanwhile is given back.
        let leaf = Part::new(Lack::Leaf).ok_or(TestResult::Skip("no memory for the table"))?;
        check(
            index.add(phys(1), leaf).is_some() && index.get(phys(1)) == Some(entry(1)),
            "a table replaces the one that is there",
        )
    })())
}
kernel_test_in!("memory/swap_cache", smoke_swap_cache_finds_each_page);

/// More is read ahead the more of it was of use, and it lies where the faults go.
fn smoke_swap_readahead_window_follows_faults() -> TestResult {
    const AT: u64 = 0x4000_0000 + 100 * PAGE_SIZE;
    let saved = page_cluster();
    set_page_cluster(3);
    let result = (|| {
        check(
            pages_to_read(10, 50, 0, 8, 0) == 1,
            "a lone fault reads ahead",
        )?;
        check(
            pages_to_read(10, 11, 0, 8, 0) == 2,
            "the next page starts nothing",
        )?;
        check(pages_to_read(10, 50, 1, 8, 0) == 4, "one hit")?;
        check(pages_to_read(10, 50, 9, 8, 0) == 8, "more than all of it")?;
        check(pages_to_read(10, 50, 0, 8, 8) == 4, "it shrinks at once")?;

        let vma = 0x4000_0000..0x4000_0000 + 512 * PAGE_SIZE;
        let mut info = 0;
        check(
            addresses_around(&mut info, AT, vma.clone())
                == Some(AT - 3 * PAGE_SIZE..AT + 5 * PAGE_SIZE),
            "the first window does not lie around the fault",
        )?;
        let next = AT + PAGE_SIZE;
        check(
            addresses_around(&mut info, next, vma) == Some(next..next + 4 * PAGE_SIZE),
            "faults that go up do not read upwards",
        )?;
        let mut info = 0;
        check(
            addresses_around(&mut info, AT, AT..AT + 2 * PAGE_SIZE) == Some(AT..AT + 2 * PAGE_SIZE),
            "the window leaves the mapping",
        )?;
        set_page_cluster(0);
        check(
            addresses_around(&mut info, AT, AT..AT + 2 * PAGE_SIZE).is_none(),
            "page-cluster 0 reads ahead",
        )
    })();
    set_page_cluster(saved);
    verdict(result)
}
kernel_test_in!(
    "memory/swap_cache",
    smoke_swap_readahead_window_follows_faults
);

/// Swapped-out pages of address spaces. These are inactive: a page is read through the swap
/// fault path and its frame's kernel alias.
mod spaces {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;

    use super::super::*;
    use super::{check, entry, Check};
    use crate::address_space::{AddressSpace, AddressSpaceError, Region, RegionPerms};
    use crate::paging::flags_at;
    use crate::swap::swap_entry_at;
    use crate::vmstat::{events, node_pages};
    use crate::zpool::ZPAGE_SIZE;
    use crate::{VirtAddr, ZramBackend};

    /// Pages that were read from and written to [`SlowArea`], and requests to read.
    static READ: AtomicUsize = AtomicUsize::new(0);
    static REQUESTS: AtomicUsize = AtomicUsize::new(0);
    static WRITTEN: AtomicUsize = AtomicUsize::new(0);
    /// A slot of it that can't be read.
    static BROKEN: AtomicU64 = AtomicU64::new(u64::MAX);
    /// Runs once, when a read is on its way.
    static DURING_READ: IrqSafeSpinLock<Option<fn()>> = IrqSafeSpinLock::new(None);
    static LEAVES: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

    /// An area that is not of memory, as far as the kernel can tell.
    struct SlowArea(ZramBackend);

    impl SwapBackend for SlowArea {
        fn name(&self) -> &'static str {
            "test-slow"
        }
        fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
            WRITTEN.fetch_add(pages.len(), Ordering::Relaxed);
            self.0.write_batch(slots, pages)
        }
        fn read(&self, slot: SwapSlot, out: &mut [u8; ZPAGE_SIZE]) -> Result<(), SwapError> {
            self.0.read(slot, out)
        }
        fn read_batch_into(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
            let hook = DURING_READ.lock().take();
            if let Some(hook) = hook {
                hook();
            }
            REQUESTS.fetch_add(1, Ordering::Relaxed);
            let broken = BROKEN.load(Ordering::Relaxed);
            if slots.iter().any(|slot| slot.raw() == broken) {
                return Err(SwapError::BackendFull);
            }
            READ.fetch_add(slots.len(), Ordering::Relaxed);
            self.0.read_batch_into(slots, pages)
        }
        fn discard(&self, slot: SwapSlot) {
            self.0.discard(slot);
        }
        fn discard_batch(&self, slots: &[SwapSlot]) {
            self.0.discard_batch(slots);
        }
    }

    fn resident() -> u64 {
        crate::swap_stats().resident
    }

    fn cached() -> u64 {
        node_pages(None, NodeItem::SwapCached)
    }

    /// The page that the cache has for `entry`.
    fn page_of(entry: SwapPte) -> Option<PhysAddr> {
        slot_state(&mut SWAP.lock(), entry).and_then(|(word, _)| page_in(word))
    }

    /// Run `body` with an empty [`SlowArea`] and without readahead. After it no slot is in
    /// use, and the cache has no page.
    fn run(body: impl FnOnce() -> Check) -> TestResult {
        if resident() != 0 || has_pages() {
            return TestResult::Skip("another swap lifecycle is active");
        }
        crate::install_swap_backend(SlowArea(ZramBackend::new()));
        for counter in [&READ, &REQUESTS, &WRITTEN] {
            counter.store(0, Ordering::Relaxed);
        }
        let saved = (page_cluster(), vma_readahead());
        set_page_cluster(0);
        set_vma_readahead(true);
        let result = body();
        set_page_cluster(saved.0);
        set_vma_readahead(saved.1);
        BROKEN.store(u64::MAX, Ordering::Relaxed);
        *DURING_READ.lock() = None;
        one_leaves();
        let left = resident() != 0 || has_pages() || cached() != 0;
        crate::install_swap_backend(ZramBackend::new());
        match result {
            Err(result) => result,
            Ok(()) if left => TestResult::Fail("a slot or a page of the cache is left over"),
            Ok(()) => TestResult::Pass,
        }
    }

    fn at(base: u64, page: u64) -> VirtAddr {
        VirtAddr::new(base + page * PAGE_SIZE)
    }

    /// An address space with a private page for each of `patterns` at `base`, all of them
    /// swapped out.
    fn swapped(base: u64, patterns: &[u8]) -> Result<Arc<AddressSpace>, TestResult> {
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let space = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
        let mut frames = Vec::new();
        for &pattern in patterns {
            let frame = crate::frame::alloc_user_frame()
                .map_err(|_| TestResult::Skip("frame allocator drained"))?
                .start_address();
            // SAFETY: a fresh frame of this test, through its kernel alias.
            unsafe {
                core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), pattern, PAGE_SIZE as usize)
            };
            frames.push(frame);
        }
        space
            .map_region(Region {
                base: VirtAddr::new(base),
                len: frames.len() as u64 * PAGE_SIZE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: frames.into(),
            })
            .map_err(|_| TestResult::Fail("fixture mapping"))?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
        swap_out(&space, base, patterns.len())?;
        Ok(Arc::new(space))
    }

    fn swap_out(space: &AddressSpace, base: u64, pages: usize) -> Check {
        // SAFETY: the fixture's live root and private resident run.
        let done = unsafe { space.swap_out_private_batch(at(base, 0), pages) };
        check(done == Ok(pages), "swap-out did not take the whole run")
    }

    fn fork(parent: &AddressSpace) -> Result<Arc<AddressSpace>, TestResult> {
        // SAFETY: the parent is a live, inactive address space.
        unsafe { parent.clone_for_fork() }
            .map(Arc::new)
            .map_err(|_| TestResult::Fail("fork"))
    }

    fn fault(space: &AddressSpace, page: VirtAddr, write: bool) -> Result<(), AddressSpaceError> {
        // SAFETY: the fixture's live root; the ordinary fault path.
        unsafe { space.demand_alloc_page_for_fault(page, write, 0) }
    }

    /// Whether the page has `byte` at its start, in memory.
    fn holds(space: &AddressSpace, page: VirtAddr, byte: u8) -> bool {
        let mut got = [0u8; 16];
        space.copy_user_bytes_nofault(page, &mut got) == got.len() && got == [byte; 16]
    }

    fn reads(space: &AddressSpace, page: VirtAddr, byte: u8) -> bool {
        holds(space, page, byte) || (fault(space, page, false).is_ok() && holds(space, page, byte))
    }

    fn frame(space: &AddressSpace, page: VirtAddr) -> PhysAddr {
        space
            .page_backing(page)
            .map_or(PhysAddr::new(0), |(_, phys)| phys)
    }

    fn is_writable(space: &AddressSpace, page: VirtAddr) -> bool {
        // SAFETY: the fixture's live root.
        unsafe { flags_at(space.root, page) }.is_some_and(|flags| flags.may_write())
    }

    /// What the write-protection fault of a store does.
    fn store_fault(space: &AddressSpace, page: VirtAddr) -> Check {
        // SAFETY: the fixture's live root.
        unsafe {
            space
                .cow_split_on_write(page)
                .and_then(|()| space.remap_page(page))
        }
        .map_err(|_| TestResult::Fail("a store is refused"))
    }

    fn entries(space: &AddressSpace, base: u64, pages: u64) -> Vec<SwapPte> {
        (0..pages)
            .filter_map(|page| swap_entry_at(space.root, at(base, page)))
            .collect()
    }

    /// Parent and child have the same swapped page. It is read once, for whoever comes
    /// first, and both have it in one frame that neither can write to.
    fn smoke_swap_cache_fork_reads_a_page_once() -> TestResult {
        const BASE: u64 = 0x0000_0080_3500_0000;
        run(|| {
            let parent = swapped(BASE, &[0x11])?;
            let child = fork(&parent)?;
            let page = at(BASE, 0);
            check(reads(&child, page, 0x11), "the child's contents")?;
            check(cached() == 1, "the page is not in the cache")?;
            check(reads(&parent, page, 0x11), "the parent's contents")?;
            check(READ.load(Ordering::Relaxed) == 1, "it was read twice")?;
            check(
                crate::swap_stats().pages_in == 1,
                "pages that are read are miscounted",
            )?;
            check(
                frame(&parent, page) == frame(&child, page),
                "there are two of it",
            )?;
            check(
                !is_writable(&parent, page) && !is_writable(&child, page),
                "a page of the cache can be written to",
            )?;
            check(resident() == 1, "the slot does not stay with its page")?;
            drop(child);
            check(cached() == 1, "it left while it is mapped")?;
            check(holds(&parent, page, 0x11), "the child took it along")
        })
    }
    kernel_test_in!("memory/swap_cache", smoke_swap_cache_fork_reads_a_page_once);

    /// A store to a page that came back: if only the mapping and the cache have it, it is
    /// written to where it is, and its slot is freed. If another process has it, or an entry
    /// for its slot, it is copied, and the other finds what it had.
    fn smoke_swap_cache_write_after_read_back() -> TestResult {
        const BASE: u64 = 0x0000_0080_3501_0000;
        run(|| {
            let parent = swapped(BASE, &[0x21, 0x22])?;
            let (page, other) = (at(BASE, 0), at(BASE, 1));
            check(reads(&parent, page, 0x21), "contents")?;
            let phys = frame(&parent, page);
            store_fault(&parent, page)?;
            check(
                frame(&parent, page) == phys,
                "a page of one owner is copied",
            )?;
            check(is_writable(&parent, page), "it can't be written to")?;
            check(resident() == 1 && cached() == 0, "its slot is still in use")?;
            // The store itself brings the page in.
            fault(&parent, other, true).map_err(|_| TestResult::Fail("a store's fault"))?;
            check(
                is_writable(&parent, other) && resident() == 0,
                "a store faults twice on a page of one owner",
            )?;

            swap_out(&parent, BASE, 2)?;
            let child = fork(&parent)?;
            // The parent's entry still names the slot.
            check(reads(&child, page, 0x21), "the child's contents")?;
            store_fault(&child, page)?;
            check(reads(&parent, page, 0x21), "the parent's contents")?;
            check(
                frame(&parent, page) != frame(&child, page),
                "the child writes to what the parent reads",
            )?;
            // Both have the page mapped.
            check(
                reads(&child, other, 0x22) && reads(&parent, other, 0x22),
                "contents of the second page",
            )?;
            store_fault(&parent, other)?;
            check(
                frame(&parent, other) != frame(&child, other),
                "the parent writes to what the child reads",
            )?;
            check(holds(&child, other, 0x22), "the child lost its page")
        })
    }
    kernel_test_in!("memory/swap_cache", smoke_swap_cache_write_after_read_back);

    /// A page that one process alone has can be written to as soon as it is back, though it
    /// keeps its slot. (On aarch64 its first write faults.) If it was, it is written to swap
    /// again, and else it is not. A child never sees what the parent writes after the fork.
    #[cfg(target_arch = "x86_64")]
    fn smoke_swap_cache_sole_owner_writes_at_once() -> TestResult {
        const BASE: u64 = 0x0000_0080_350e_0000;
        run(|| {
            let space = swapped(BASE, &[0x37, 0x38, 0x39])?;
            let before = entries(&space, BASE, 3);
            for (page, byte) in [(0, 0x37), (1, 0x38), (2, 0x39)] {
                check(reads(&space, at(BASE, page), byte), "contents")?;
                check(is_writable(&space, at(BASE, page)), "a store faults")?;
            }
            check(cached() == 3 && resident() == 3, "the slots did not stay")?;
            let store = |page: VirtAddr, byte: u8| {
                let phys = frame(&space, page);
                // SAFETY: the fixture's live root, and a frame that it alone has.
                unsafe {
                    core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE_SIZE as usize);
                    crate::x86_64::paging::__test_write_through_4kb(space.root, page)
                }
            };
            check(store(at(BASE, 1), 0x3a), "the store faults")?;
            swap_out(&space, BASE, 3)?;
            check(
                WRITTEN.load(Ordering::Relaxed) == 4,
                "not only the page that was written to goes to swap again",
            )?;
            let after = entries(&space, BASE, 3);
            check(
                (after[0], after[2]) == (before[0], before[2]),
                "a page did not go back to its slot",
            )?;
            check(cached() == 0 && resident() == 3, "the cache kept a page")?;
            check(reads(&space, at(BASE, 1), 0x3a), "the store is lost")?;

            check(reads(&space, at(BASE, 0), 0x37), "contents after that")?;
            check(store(at(BASE, 1), 0x3b), "the store faults")?;
            let child = fork(&space)?;
            for page in [at(BASE, 0), at(BASE, 1)] {
                check(!is_writable(&space, page), "the parent writes to the child")?;
            }
            for (page, byte) in [(0, 0x37), (1, 0x3b)] {
                let shared = frame(&child, at(BASE, page));
                // SAFETY: a frame that both have, through its kernel alias.
                let first = unsafe { shared.kernel_ptr::<u8>().read_volatile() };
                check(first == byte, "the child has something else")?;
            }
            store_fault(&space, at(BASE, 1))?;
            check(
                frame(&space, at(BASE, 1)) != frame(&child, at(BASE, 1)),
                "a page that both have is not copied",
            )
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_sole_owner_writes_at_once
    );

    /// A page that its process may have written to since it was read leaves the cache when KSM
    /// merges it, for its slot can have something else.
    fn smoke_swap_cache_lets_go_of_a_page_that_ksm_merges() -> TestResult {
        use crate::ksm_tests::{merge, space_with, with_ksm};
        const BASE: u64 = 0x0000_0080_350f_0000;
        const OTHER: u64 = 0x0000_0080_3510_0000;
        let body = || {
            // ksmd comes to this one first, so the page that was in swap is the one that stays.
            let other = space_with(OTHER, &[0x3d])?;
            let space = swapped(BASE, &[0x3c])?;
            crate::ksm::madvise(&space, BASE, PAGE_SIZE, true)
                .map_err(|_| TestResult::Fail("MADV_MERGEABLE failed"))?;
            let page = at(BASE, 0);
            check(reads(&space, page, 0x3c), "contents")?;
            check(cached() == 1, "fixture")?;
            if !is_writable(&space, page) {
                // On aarch64 a store has to fault first, and the cache lets go of the page then.
                store_fault(&space, page)?;
            }
            let phys = frame(&space, page);
            // SAFETY: a frame that the mapping alone has, through its kernel alias.
            unsafe {
                core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x3d, PAGE_SIZE as usize)
            };
            let merged = merge(&[(&*space, BASE), (&*other, OTHER)])?;
            check(merged == phys, "the page that was in swap is not the one")?;
            check(
                cached() == 0 && resident() == 0,
                "the page stays in the cache with the slot of what it was",
            )?;
            check(
                holds(&space, page, 0x3d) && holds(&other, at(OTHER, 0), 0x3d),
                "contents after the merge",
            )
        };
        run(|| match with_ksm(body) {
            TestResult::Pass => Ok(()),
            result => Err(result),
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_lets_go_of_a_page_that_ksm_merges
    );

    /// A page that nobody wrote to goes back to its slot, and is not written again.
    fn smoke_swap_cache_clean_page_is_not_written() -> TestResult {
        const BASE: u64 = 0x0000_0080_3502_0000;
        run(|| {
            let space = swapped(BASE, &[0x31, 0x32])?;
            let before = entries(&space, BASE, 2);
            check(reads(&space, at(BASE, 0), 0x31), "contents")?;
            check(reads(&space, at(BASE, 1), 0x32), "contents")?;
            store_fault(&space, at(BASE, 1))?;
            swap_out(&space, BASE, 2)?;
            check(
                WRITTEN.load(Ordering::Relaxed) == 3,
                "not only the page that could change was written",
            )?;
            check(
                entries(&space, BASE, 1)[..] == before[..1],
                "the page did not go back to its slot",
            )?;
            check(cached() == 0 && resident() == 2, "the cache kept a page")?;
            check(reads(&space, at(BASE, 0), 0x31), "contents after that")?;
            check(reads(&space, at(BASE, 1), 0x32), "contents after that")
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_clean_page_is_not_written
    );

    /// A page can be read ahead from the slot of one that was just written and stays after
    /// all. The slot is freed, and nothing of it is left in the cache.
    fn smoke_swap_cache_page_that_stays_leaves_no_slot() -> TestResult {
        const BASE: u64 = 0x0000_0080_350c_0000;
        run(|| {
            let space = swapped(BASE, &[0x35])?;
            let page = at(BASE, 0);
            check(reads(&space, page, 0x35), "contents")?;
            store_fault(&space, page)?;
            let phys = frame(&space, page);
            check(resident() == 0, "fixture")?;
            let victim = crate::SwapVictim {
                pml4_phys: space.root,
                virt: page,
            };
            let mut read = false;
            // SAFETY: the fixture's live root. The page stays with its mapping.
            let gone = unsafe {
                crate::swap::swap_out_batch_owned(&[victim], None, |_, keep| {
                    let slot = entries(&space, BASE, 1);
                    read = read_in(&[], &slot, Beside::Asked).is_ok() && cached() == 1;
                    keep.fill(true);
                })
            };
            check(gone == Ok(0) && read, "the page did not stay")?;
            check(resident() == 0 && cached() == 0, "its slot is in use")?;
            check(
                frame(&space, page) == phys && holds(&space, page, 0x35),
                "the page is another one",
            )
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_page_that_stays_leaves_no_slot
    );

    /// An area can go while the cache is full of its pages: those that are mapped stay so,
    /// and what an entry still names is read back first.
    fn smoke_swap_cache_swapoff_with_full_cache() -> TestResult {
        const BASE: u64 = 0x0000_0080_3503_0000;
        run(|| {
            let area = crate::activate_swap_area(crate::SwapAreaSpec {
                backend: Arc::new(SlowArea(ZramBackend::new())),
                priority: 100,
                tier: crate::SwapTier::CompressedRam,
                capacity_pages: 64,
                bad_slots: &[],
                discard_clusters: false,
            })
            .map_err(|_| TestResult::Fail("swap area activation"))?;
            let bytes = [0x41, 0x42, 0x43, 0x44];
            let parent = swapped(BASE, &bytes)?;
            let child = fork(&parent)?;
            for (page, byte) in (0..).zip(bytes) {
                check(reads(&parent, at(BASE, page), byte), "contents")?;
            }
            check(cached() == 4, "the pages are not in the cache")?;
            check(
                crate::set_swap_area_writable(area, false),
                "the area did not stop",
            )?;
            check(
                release_area(area) == 0 && crate::swap_area_used(area) == Some(4),
                "a slot was freed that the child needs",
            )?;
            check(reads(&child, at(BASE, 0), 0x41), "the child's contents")?;
            for space in [&parent, &child] {
                let mut cursor = 0;
                while space
                    .unuse_swap_area(area, &mut cursor)
                    .map_err(|_| TestResult::Fail("swapoff could not read a page"))?
                {
                }
            }
            check(release_area(area) == 1, "the slot of a mapped page stayed")?;
            check(
                crate::swap_area_used(area) == Some(0) && cached() == 0,
                "the area is still in use",
            )?;
            check(crate::remove_swap_area(area).is_ok(), "removal refused")?;
            check(READ.load(Ordering::Relaxed) == 4, "a page was read twice")?;
            for (page, byte) in (0..).zip(bytes) {
                for space in [&parent, &child] {
                    check(holds(space, at(BASE, page), byte), "contents after it")?;
                }
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_swapoff_with_full_cache
    );

    fn one_leaves() {
        let space = LEAVES.lock().take();
        drop(space);
    }

    /// A process can exit while a page that it has an entry for is read. The page is there
    /// for the others, and if there is none it goes when it was read, with its slot.
    fn smoke_swap_cache_exit_while_a_read_is_on_its_way() -> TestResult {
        const BASE: u64 = 0x0000_0080_3504_0000;
        run(|| {
            let parent = swapped(BASE, &[0x51, 0x52])?;
            *LEAVES.lock() = Some(fork(&parent)?);
            *DURING_READ.lock() = Some(one_leaves);
            check(reads(&parent, at(BASE, 0), 0x51), "contents")?;
            check(LEAVES.lock().is_none(), "nobody left meanwhile")?;
            check(resident() == 2, "the exit took the parent's slots")?;

            // Now the only one that has the second page.
            let wanted = entries(&parent, BASE, 2);
            check(wanted.len() == 1, "the first page has an entry still")?;
            *LEAVES.lock() = Some(parent);
            *DURING_READ.lock() = Some(one_leaves);
            read_in(&[], &wanted, Beside::Asked)
                .map_err(|_| TestResult::Fail("reading for nobody"))?;
            check(LEAVES.lock().is_none(), "nobody left meanwhile")?;
            check(
                resident() == 0 && cached() == 0,
                "a page that nobody can ask for stays",
            )
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_exit_while_a_read_is_on_its_way
    );

    /// If a page can't be read, everybody who needs it gets `SIGBUS`, now and later. The
    /// pages beside it are none the worse.
    fn smoke_swap_cache_read_error_is_bus_for_each() -> TestResult {
        const BASE: u64 = 0x0000_0080_3505_0000;
        run(|| {
            let parent = swapped(BASE, &[0x61, 0x62])?;
            let child = fork(&parent)?;
            let both = entries(&parent, BASE, 2);
            check(both.len() == 2, "fixture")?;
            BROKEN.store(both[0].offset, Ordering::Relaxed);
            read_in(&[], &both, Beside::Asked).map_err(|_| TestResult::Fail("advice fails"))?;
            check(
                !has_up_to_date(both[0]) && has_up_to_date(both[1]),
                "the page beside a bad one was not read",
            )?;
            for space in [&parent, &child, &parent] {
                check(
                    fault(space, at(BASE, 0), false) == Err(AddressSpaceError::Bus),
                    "a page that can't be read is no SIGBUS",
                )?;
                check(
                    space.is_page_swapping(at(BASE, 0)),
                    "the page has no entry any more",
                )?;
                check(reads(space, at(BASE, 1), 0x62), "the page beside it")?;
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_read_error_is_bus_for_each
    );

    /// An area can go though a page of it can't be read. Everybody who has the page gets
    /// `SIGBUS` for it then, and so does a child that is forked later.
    fn smoke_swap_cache_swapoff_passes_unreadable_page() -> TestResult {
        const BASE: u64 = 0x0000_0080_350d_0000;
        run(|| {
            let area = crate::activate_swap_area(crate::SwapAreaSpec {
                backend: Arc::new(SlowArea(ZramBackend::new())),
                priority: 100,
                tier: crate::SwapTier::CompressedRam,
                capacity_pages: 64,
                bad_slots: &[],
                discard_clusters: false,
            })
            .map_err(|_| TestResult::Fail("swap area activation"))?;
            let bytes = [0x64, 0x65, 0x66];
            let parent = swapped(BASE, &bytes)?;
            let child = fork(&parent)?;
            let slots = entries(&parent, BASE, 3);
            check(slots.len() == 3, "fixture")?;
            BROKEN.store(slots[1].offset, Ordering::Relaxed);
            crate::set_swap_area_writable(area, false);
            for space in [&parent, &child] {
                let mut cursor = 0;
                while space
                    .unuse_swap_area(area, &mut cursor)
                    .map_err(|_| TestResult::Fail("swapoff ends at a page"))?
                {}
            }
            release_area(area);
            check(
                crate::swap_area_used(area) == Some(0) && cached() == 0,
                "the area is still in use",
            )?;
            check(crate::remove_swap_area(area).is_ok(), "removal refused")?;
            let late = fork(&parent)?;
            for space in [&parent, &child, &late] {
                check(
                    fault(space, at(BASE, 1), false) == Err(AddressSpaceError::Bus),
                    "a page that was lost is no SIGBUS",
                )?;
                check(
                    holds(space, at(BASE, 0), 0x64) && holds(space, at(BASE, 2), 0x66),
                    "the pages beside it",
                )?;
                check(
                    space.memory_stats().swapped_pages == 0,
                    "a page that was lost counts as swapped out",
                )?;
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_swapoff_passes_unreadable_page
    );

    /// Reclaim frees pages that nobody has mapped, and each keeps its slot. They are read
    /// again when they are needed.
    fn smoke_swap_cache_reclaim_frees_idle_pages() -> TestResult {
        const BASE: u64 = 0x0000_0080_3506_0000;
        run(|| {
            let space = swapped(BASE, &[0x71, 0x72, 0x73])?;
            let wanted = entries(&space, BASE, 3);
            read_in(&[], &wanted, Beside::Asked).map_err(|_| TestResult::Fail("read"))?;
            let idle = || node_pages(None, NodeItem::SwapCacheOnly);
            check(cached() == 3 && idle() == 3, "the pages are miscounted")?;
            check(reads(&space, at(BASE, 0), 0x71), "contents")?;
            check(cached() == 3 && idle() == 2, "a mapped page counts as idle")?;
            let pages: Vec<PhysAddr> = wanted.iter().filter_map(|entry| page_of(*entry)).collect();
            check(pages.len() == 3, "the pages are not in the cache")?;
            check(
                crate::vmscan::__test_reclaim(&pages[1..]) == 2,
                "the idle pages did not go",
            )?;
            check(cached() == 1 && idle() == 0, "the mapped page went")?;
            check(resident() == 3, "a page went with its slot")?;
            check(reads(&space, at(BASE, 1), 0x72), "contents after that")?;
            check(reads(&space, at(BASE, 2), 0x73), "contents after that")
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_reclaim_frees_idle_pages
    );

    /// Slots that only the cache needs can be had by others. Its pages stay mapped, and are
    /// their mapping's alone.
    fn smoke_swap_cache_gives_up_slots() -> TestResult {
        const BASE: u64 = 0x0000_0080_3507_0000;
        run(|| {
            let space = swapped(BASE, &[0x81, 0x82, 0x83])?;
            check(reads(&space, at(BASE, 0), 0x81), "contents")?;
            check(reads(&space, at(BASE, 1), 0x82), "contents")?;
            check(resident() == 3, "the slots did not stay")?;
            check(free_slots(1) == 1 && resident() == 2, "more than was asked")?;
            check(
                free_slots(9) == 1 && resident() == 1,
                "the slot of a page that is swapped out went",
            )?;
            for (page, byte) in [(0, 0x81), (1, 0x82)] {
                let page = at(BASE, page);
                let phys = frame(&space, page);
                store_fault(&space, page)?;
                check(
                    holds(&space, page, byte) && frame(&space, page) == phys,
                    "a page without a slot is copied",
                )?;
            }
            check(reads(&space, at(BASE, 2), 0x83), "contents of the last")?;
            drop(space);

            // An area of three slots, two of them in use, and no other.
            let area = crate::activate_swap_area(crate::SwapAreaSpec {
                backend: Arc::new(SlowArea(ZramBackend::new())),
                priority: 100,
                tier: crate::SwapTier::CompressedRam,
                capacity_pages: 3,
                bad_slots: &[],
                discard_clusters: false,
            })
            .map_err(|_| TestResult::Fail("swap area activation"))?;
            let space = swapped(BASE, &[0x84, 0x85])?;
            check(
                crate::set_swap_area_writable(0, false),
                "the other area did not stop",
            )?;
            let read = reads(&space, at(BASE, 0), 0x84);
            let used = crate::swap_area_used(area);
            drop(space);
            crate::set_swap_area_writable(0, true);
            check(crate::remove_swap_area(area).is_ok(), "removal refused")?;
            check(read, "contents")?;
            check(used == Some(1), "a slot stays though swap is half full")
        })
    }
    kernel_test_in!("memory/swap_cache", smoke_swap_cache_gives_up_slots);

    /// A fault has the pages around it read with the same request, by address or by slot,
    /// and each that is needed afterwards is a hit, once.
    fn smoke_swap_readahead_reads_around_the_fault() -> TestResult {
        const BASE: u64 = 0x0000_0080_3520_0000;
        run(|| {
            let bytes = [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98];
            let space = swapped(BASE, &bytes)?;
            set_page_cluster(3);
            let ahead = events(VmEvent::SwapRa);
            let hits = events(VmEvent::SwapRaHit);
            check(reads(&space, at(BASE, 0), 0x91), "contents")?;
            check(
                READ.load(Ordering::Relaxed) == 5 && REQUESTS.load(Ordering::Relaxed) == 1,
                "the first window is not read at once",
            )?;
            check(events(VmEvent::SwapRa) == ahead + 4, "swap_ra")?;
            check(
                space.is_page_swapping(at(BASE, 1)),
                "a page that no access needed is mapped",
            )?;
            check(reads(&space, at(BASE, 1), 0x92), "contents")?;
            check(READ.load(Ordering::Relaxed) == 5, "a hit is read again")?;
            check(events(VmEvent::SwapRaHit) == hits + 1, "swap_ra_hit")?;

            set_vma_readahead(false);
            HITS.store(4, Ordering::Relaxed);
            LAST_PAGES.store(0, Ordering::Relaxed);
            let seventh = entries(&space, at(BASE, 6).as_u64(), 1);
            check(seventh == [entry(6)], "the slots are not in order")?;
            // The page of the header lies in the same block.
            check(
                slots_around(seventh[0])
                    == Some(SlotWindow {
                        area: 0,
                        slots: 0..7,
                    }),
                "the window is not the block that the slot lies in",
            )?;
            HITS.store(4, Ordering::Relaxed);
            check(reads(&space, at(BASE, 6), 0x97), "contents")?;
            check(
                READ.load(Ordering::Relaxed) == 7,
                "what the cache lacks of the block is not read",
            )?;
            for (page, byte) in (0..).zip(bytes) {
                check(reads(&space, at(BASE, page), byte), "contents at last")?;
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_readahead_reads_around_the_fault
    );

    /// `MADV_WILLNEED` has swapped-out pages read, which mincore(2) then shows, and maps
    /// none.
    fn smoke_swap_cache_advice_reads_pages() -> TestResult {
        const BASE: u64 = 0x0000_0080_3508_0000;
        run(|| {
            let space = swapped(BASE, &[0xa1, 0xa2, 0xa3])?;
            let shown = || space.residency_range(at(BASE, 0), 3 * PAGE_SIZE);
            check(
                shown() == Ok(alloc::vec![0, 0, 0]),
                "swapped out, but there",
            )?;
            space.read_swapped_pages(at(BASE, 1), 2 * PAGE_SIZE);
            check(READ.load(Ordering::Relaxed) == 2, "not what was asked for")?;
            check(shown() == Ok(alloc::vec![0, 1, 1]), "mincore")?;
            check(space.is_page_swapping(at(BASE, 1)), "advice maps a page")?;
            check(reads(&space, at(BASE, 1), 0xa2), "contents")?;
            check(READ.load(Ordering::Relaxed) == 2, "it was read again")
        })
    }
    kernel_test_in!("memory/swap_cache", smoke_swap_cache_advice_reads_pages);

    /// The address spaces of a test whose pages move.
    static MOVED: IrqSafeSpinLock<Vec<Arc<AddressSpace>>> = IrqSafeSpinLock::new(Vec::new());

    struct ByRoot;

    impl crate::migrate::AddressSpaceResolver for ByRoot {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            let spaces = MOVED.lock();
            spaces.iter().find(|space| space.root == root).cloned()
        }
    }

    /// Move the page at `phys`, which only pages of `owners` name.
    fn migrate(phys: PhysAddr, owners: &[&Arc<AddressSpace>]) -> Result<PhysAddr, TestResult> {
        crate::migrate::__reset_resolver_for_test();
        *MOVED.lock() = owners.iter().map(|owner| (*owner).clone()).collect();
        crate::migrate::register_address_space_resolver(&ByRoot);
        let moved = crate::migrate::migrate_frame(phys);
        crate::migrate::__reset_resolver_for_test();
        let owners = core::mem::take(&mut *MOVED.lock());
        drop(owners);
        moved.map_err(|_| TestResult::Fail("the page can't move"))
    }

    /// A page that moves to another frame takes its place in the cache along, whether it is
    /// mapped once, by several, or not at all.
    fn smoke_swap_cache_page_moves_with_its_slot() -> TestResult {
        const BASE: u64 = 0x0000_0080_3509_0000;
        run(|| {
            let space = swapped(BASE, &[0xb1, 0xb2, 0xb3])?;
            let child = fork(&space)?;
            let slots = entries(&space, BASE, 3);
            // The first is mapped by one, the second by both, the third by nobody.
            check(reads(&space, at(BASE, 0), 0xb1), "contents")?;
            for owner in [&space, &child] {
                check(reads(owner, at(BASE, 1), 0xb2), "contents of the second")?;
            }
            read_in(&[], &slots[2..], Beside::Asked).map_err(|_| TestResult::Fail("read"))?;
            let at_slot = |slot: SwapPte| {
                let state = slot_state(&mut SWAP.lock(), slot);
                state.and_then(|(word, _)| page_in(word))
            };
            for &slot in &slots {
                let phys = at_slot(slot).ok_or(TestResult::Fail("fixture"))?;
                let moved = migrate(phys, &[&space, &child])?;
                check(
                    moved != phys && at_slot(slot) == Some(moved),
                    "the slot has another page",
                )?;
                check(
                    is_cached(moved) && !is_cached(phys),
                    "the cache has the old frame",
                )?;
            }
            let idle = node_pages(None, NodeItem::SwapCacheOnly);
            check(cached() == 3 && idle == 1, "the pages are miscounted")?;
            check(
                !is_writable(&space, at(BASE, 0)),
                "a page of the cache can be written to",
            )?;
            for owner in [&space, &child] {
                for (page, byte) in (0..).zip([0xb1, 0xb2, 0xb3]) {
                    check(reads(owner, at(BASE, page), byte), "contents after that")?;
                }
            }
            check(READ.load(Ordering::Relaxed) == 3, "a page was read again")?;
            check(resident() == 3, "a slot went")
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_page_moves_with_its_slot
    );

    /// A page that zswap has compressed is not kept twice: its slot is freed when it is
    /// back, unless `exclusive_loads` is off.
    fn smoke_swap_cache_frees_compressed_copy() -> TestResult {
        const BASE: u64 = 0x0000_0080_350b_0000;
        run(|| {
            for (exclusive, slots) in [("Y", 0), ("N", 1)] {
                let area = crate::ZswapBackend::new(SlowArea(ZramBackend::new()), 1000);
                area.set_sysfs_parameter("exclusive_loads", exclusive)
                    .map_err(|_| TestResult::Fail("exclusive_loads"))?;
                crate::install_swap_backend(area);
                let space = swapped(BASE, &[0xd1])?;
                check(
                    WRITTEN.load(Ordering::Relaxed) == 0,
                    "the page is not in the pool",
                )?;
                check(reads(&space, at(BASE, 0), 0xd1), "contents")?;
                check(resident() == slots, "exclusive_loads does not count")?;
                check(cached() == slots, "the page and its slot differ")?;
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/swap_cache", smoke_swap_cache_frees_compressed_copy);

    /// Where pages come from memory a slot is freed with its last entry, and nothing is
    /// read ahead.
    fn smoke_swap_cache_keeps_nothing_of_memory() -> TestResult {
        const BASE: u64 = 0x0000_0080_350a_0000;
        run(|| {
            crate::install_swap_backend(ZramBackend::new());
            set_page_cluster(3);
            let ahead = events(VmEvent::SwapRa);
            let space = swapped(BASE, &[0xc1, 0xc2])?;
            check(reads(&space, at(BASE, 0), 0xc1), "contents")?;
            check(is_writable(&space, at(BASE, 0)), "it can't be written to")?;
            check(resident() == 1 && cached() == 0, "its slot is still in use")?;
            check(events(VmEvent::SwapRa) == ahead, "a page was read ahead")?;
            check(reads(&space, at(BASE, 1), 0xc2), "contents")
        })
    }
    kernel_test_in!(
        "memory/swap_cache",
        smoke_swap_cache_keeps_nothing_of_memory
    );
}
