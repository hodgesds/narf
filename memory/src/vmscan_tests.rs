// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`], on the lists of cgroups that no controller knows (see
//! [`crate::lru::tests`]): a pass for such a cgroup takes pages of the test alone.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::active::is_active;
use crate::address_space::{Region, RegionPerms};
use crate::commit::SharedCommit;
use crate::frame::{alloc_user_frame, free_frame, node_for_phys};
use crate::leaf::__set_accessed_for_test;
use crate::lru::tests::{charge_to, check, on_list, Check, Groups};
use crate::shmem_object::ShmemObject;
use crate::vmstat::events;
use crate::{ClearRefs, PhysFrame, VirtAddr, VmaAdvice, ZramBackend};

/// Run `body` with an empty swap area, which has to be empty again after it.
fn run(body: impl FnOnce() -> Check) -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    crate::install_swap_backend(ZramBackend::new());
    let outcome = crate::shmem::__test_with_reclaim(body);
    if let Err(result) = outcome {
        return result;
    }
    if crate::swap_stats().resident != 0 {
        return TestResult::Fail("the test leaked swap slots");
    }
    TestResult::Pass
}

/// An address space with `count` private pages at `base`, charged to cgroup `id` one after
/// the other and not used since.
fn space_with(base: u64, count: usize, id: u32) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    let mut frames = Vec::new();
    for index in 0..count {
        let frame = alloc_user_frame().map_err(|_| TestResult::Skip("no memory"))?;
        let phys = frame.start_address();
        // SAFETY: a fresh frame of this test, through its kernel alias.
        unsafe {
            let byte = 0x40 + index as u8;
            core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE_SIZE as usize);
        }
        frames.push(phys);
    }
    let region = Region {
        base: VirtAddr::new(base),
        len: count as u64 * PAGE_SIZE,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: frames.clone().into(),
    };
    // They go with the address space.
    space
        .map_region(region)
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    let space = Arc::new(space);
    crate::migrate::__resolve_for_test(&space);
    // A page counts as used when it is mapped on aarch64.
    space.clear_refs(ClearRefs::All);
    // A pass keeps an address space only while a task has it.
    space.scheduler_attach_user_task();
    for phys in frames {
        if let Err(result) = charge_to(phys, id) {
            space.scheduler_detach_user_task();
            return Err(result);
        }
    }
    Ok(space)
}

/// Done with what [`space_with`] made.
fn leave(space: Arc<AddressSpace>) {
    space.scheduler_detach_user_task();
}

fn page(base: u64, index: u64) -> VirtAddr {
    VirtAddr::new(base + index * PAGE_SIZE)
}

/// Whether the page at `at` is in memory.
fn is_here(space: &AddressSpace, at: VirtAddr) -> bool {
    space
        .page_backing(at)
        .is_some_and(|(_, phys)| phys.raw() != 0)
}

/// A pass for cgroup `id` that wants `pages` pages. Returns how many went.
fn take(id: u32, pages: usize, swappiness: u64) -> usize {
    crate::lru::drain_all();
    shrink(&ReclaimCtx::for_memcg(id, pages), swappiness).freed
}

/// Below 1 GiB as many pages have to be inactive as are active, and with ten times 1 GiB one
/// in eleven: the share falls with the square root of the size.
fn smoke_vmscan_inactive_ratio() -> TestResult {
    const GIB: u64 = 1 << (30 - 12);
    let cases = [
        (10, 10, false),
        (9, 10, true),
        // The square root of 10, and of 100.
        (GIB / 4, 3 * GIB / 4, false),
        (GIB / 4 - 1, 3 * GIB / 4 + 1, true),
        (GIB, 9 * GIB, false),
        (GIB / 2, 9 * GIB + GIB / 2, true),
    ];
    for (inactive, active, low) in cases {
        if is_low(inactive, active) != low {
            return TestResult::Fail("the wrong part of the pages has to be inactive");
        }
    }
    TestResult::Pass
}

kernel_test_in!("memory/vmscan", smoke_vmscan_inactive_ratio);

/// `vm.swappiness` 100 weighs both kinds the same, 0 and 200 name one kind alone, and what
/// one kind cost lately moves the balance to the other.
fn smoke_vmscan_balance_by_swappiness_and_cost() -> TestResult {
    let [anon, file] = pressure_balance(100, [0, 0]);
    if anon != file || anon == 0 {
        return TestResult::Fail("swappiness 100 is not even");
    }
    if pressure_balance(0, [7, 9])[0] != 0 || pressure_balance(200, [7, 9])[1] != 0 {
        return TestResult::Fail("swappiness 0 or 200 takes the other kind");
    }
    let [anon, file] = pressure_balance(100, [3000, 0]);
    if file <= anon || file >= 3 * anon {
        return TestResult::Fail("what one kind cost does not move the balance as it should");
    }
    TestResult::Pass
}
kernel_test_in!("memory/vmscan", smoke_vmscan_balance_by_swappiness_and_cost);

/// How much a pass looks at of each list follows its priority and `vm.swappiness`. For a
/// cgroup, 0 leaves programs alone.
fn smoke_vmscan_scan_counts() -> TestResult {
    const PAGES: usize = 16;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let mut pages: Vec<PhysFrame> = Vec::new();
        let outcome = (|| {
            for _ in 0..PAGES {
                for page in [alloc_user_frame(), crate::alloc_cache_frame()] {
                    let page = page.map_err(|_| TestResult::Skip("no memory"))?;
                    pages.push(page);
                    charge_to(page.start_address(), id)?;
                }
            }
            let node = node_for_phys(pages[0].start_address().raw());
            let elsewhere = |page: &PhysFrame| node_for_phys(page.start_address().raw()) != node;
            if pages.iter().any(elsewhere) {
                return Err(TestResult::Skip("the pages are on several nodes"));
            }
            crate::lru::drain_all();
            let ctx = ReclaimCtx::for_memcg(id, 1);
            let counts = |swappiness, priority| {
                let mut pass = Pass::new(&ctx, swappiness);
                pass.priority = priority;
                pass.scan_counts(id, node)
            };
            check(
                counts(0, 1) == [0, 0, 8, 0],
                "swappiness 0 looks at programs",
            )?;
            check(
                counts(200, 1) == [8, 0, 0, 0],
                "swappiness 200 looks at files",
            )?;
            check(counts(100, 1) == [4, 0, 4, 0], "swappiness 100 is not even")?;
            check(
                counts(SWAPPINESS_ANON_ONLY, 0) == [16, 0, 0, 0],
                "a pass for programs alone looks at files",
            )?;
            check(
                counts(60, 0) == [16, 0, 16, 0],
                "the last priority does not look at everything",
            )?;
            check(
                counts(60, 12) == [0; 4],
                "the first one looks at a small list",
            )?;
            let ctx = ReclaimCtx {
                flags: ctx.flags.union(ReclaimFlags::NO_SWAP),
                ..ctx
            };
            let mut pass = Pass::new(&ctx, 200);
            pass.priority = 0;
            check(
                pass.scan_counts(id, node) == [0, 0, 16, 0],
                "a pass without swap looks at programs",
            )
        })();
        pages.into_iter().for_each(free_frame);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_scan_counts);

/// Pages go by their age, whoever has them: those of two programs and one of shared memory
/// take turns as they came.
fn smoke_vmscan_takes_the_oldest_of_all_owners() -> TestResult {
    const ONE: u64 = 0x0000_0080_3a00_0000;
    const OTHER: u64 = 0x0000_0080_3a10_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let one = space_with(ONE, 1, id)?;
        let object = ShmemObject::new(1, SharedCommit::by_page());
        let shared = match object.hold(0) {
            Ok(held) => {
                let phys = held.phys();
                held.let_go(true);
                charge_to(phys, id)
            }
            Err(_) => Err(TestResult::Skip("no memory")),
        };
        let outcome = shared.and_then(|()| {
            let other = space_with(OTHER, 1, id)?;
            let there = || {
                [
                    is_here(&one, page(ONE, 0)),
                    object.usage(0, 1).0 == 1,
                    is_here(&other, page(OTHER, 0)),
                ]
            };
            let seen = [
                there(),
                (take(id, 1, 200), there()).1,
                (take(id, 1, 200), there()).1,
            ];
            let last = (take(id, 1, 200), there());
            leave(other);
            check(seen[0] == [true; 3], "a page is gone before any pass")?;
            check(seen[1] == [false, true, true], "the oldest page did not go")?;
            check(seen[2] == [false, false, true], "the next one is not next")?;
            check(last == (1, [false; 3]), "the newest page did not go last")
        });
        leave(one);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_takes_the_oldest_of_all_owners);

/// While others have more pages off the lists than an eighth of what is on them, a task takes
/// no more, whether it may wait for them or not. kswapd goes on.
fn smoke_vmscan_leaves_pages_while_many_are_off_the_lists() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a80_0000;
    const MANY: i64 = 1 << 30;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 2, id)?;
        let node = space
            .page_backing(page(BASE, 0))
            .map_or(0, |(_, phys)| node_for_phys(phys.raw()));
        let take = |flags| {
            let ctx = ReclaimCtx {
                flags,
                ..ReclaimCtx::for_memcg(id, 1)
            };
            let _scope = crate::context::MemallocScope::reclaim();
            Pass::new(&ctx, 200).shrink_inactive(id, node, Lru::InactiveAnon, 1)
        };
        let gentle = ReclaimFlags::DIRECT.union(ReclaimFlags::NO_UNMAP);
        mod_node(node, NodeItem::IsolatedAnon, MANY);
        let crowded = [ReclaimFlags::DIRECT, gentle, ReclaimFlags::KSWAPD].map(take);
        mod_node(node, NodeItem::IsolatedAnon, -MANY);
        let alone = take(ReclaimFlags::DIRECT);
        leave(space);
        check(
            crowded[..2] == [0, 0],
            "a task took pages beside too many others",
        )?;
        check(crowded[2] == 1, "kswapd waited for others")?;
        check(alone == 1, "a task takes nothing although nobody else does")
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_leaves_pages_while_many_are_off_the_lists
);

/// The use of a page keeps it only if it tells that the page will be used again: not if the
/// program goes through the mapping once or reads here and there, and in a pass for a cgroup
/// not if the process is in another one.
fn smoke_vmscan_use_that_tells_nothing_keeps_no_page() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a70_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        // What the pages were advised, the process that has them, and whether use keeps them.
        let cases = [
            (VmaAdvice::Normal, 0, true),
            (VmaAdvice::Sequential, 0, false),
            (VmaAdvice::Random, 0, false),
            // No cgroup has a process of this number.
            (VmaAdvice::Normal, u64::MAX, false),
        ];
        for (advice, pid, keeps) in cases {
            let space = space_with(BASE, 1, id)?;
            crate::migrate::__resolve_with_process_for_test(&space, pid);
            let at = page(BASE, 0);
            let node = space
                .page_backing(at)
                .map_or(0, |(_, phys)| node_for_phys(phys.raw()));
            let ctx = ReclaimCtx::for_memcg(id, 1);
            let outcome = (|| {
                // SAFETY: the transaction is held.
                let advised = space.with_vma_transaction(|| unsafe {
                    space.advise_vmas_locked(BASE, BASE + PAGE_SIZE, advice)
                });
                check(advised.is_ok(), "the advice was refused")?;
                // SAFETY: the fixture's live root.
                let used = unsafe { __set_accessed_for_test(space.root, at) };
                check(used, "the page cannot be marked used")?;
                let _scope = crate::context::MemallocScope::reclaim();
                Pass::new(&ctx, 200).shrink_inactive(id, node, Lru::InactiveAnon, 1);
                check(
                    is_here(&space, at) == keeps,
                    if keeps {
                        "a page went that was used"
                    } else {
                        "a page stays for a use that tells nothing"
                    },
                )
            })();
            leave(space);
            outcome?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_use_that_tells_nothing_keeps_no_page
);

/// A page that was used since the last look stays, and is active if it was used twice.
fn smoke_vmscan_used_page_stays() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a20_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 3, id)?;
        let frame = |index| {
            space
                .page_backing(page(BASE, index))
                .map_or(PhysAddr::new(0), |(_, phys)| phys)
        };
        let first = frame(0);
        // SAFETY: the fixture's live root.
        let touch = |index| unsafe { __set_accessed_for_test(space.root, page(BASE, index)) };
        let node = node_for_phys(first.raw());
        let ctx = ReclaimCtx::for_memcg(id, 1);
        // One look at up to `pages` pages; a whole pass looks again until it has its goal.
        let look = |pages| {
            let _scope = crate::context::MemallocScope::reclaim();
            Pass::new(&ctx, 200).shrink_inactive(id, node, Lru::InactiveAnon, pages)
        };
        let outcome = (|| {
            check(touch(0) && touch(1), "the pages cannot be marked used")?;
            let looked = events(VmEvent::PgscanAnon);
            check(look(3) == 1, "not just the unused page went")?;
            check(
                is_here(&space, page(BASE, 0))
                    && is_here(&space, page(BASE, 1))
                    && !is_here(&space, page(BASE, 2)),
                "a page went that was used",
            )?;
            check(
                events(VmEvent::PgscanAnon) >= looked + 3,
                "pgscan_anon does not count what a pass looks at",
            )?;
            check(!is_active(first), "a page that was used once is active")?;
            check(
                touch(0) && look(2) == 1,
                "the page that was not used again did not go",
            )?;
            check(
                frame(0) == first && !is_here(&space, page(BASE, 1)),
                "the page that was used again went",
            )?;
            check(
                on_list(id, node, Lru::ActiveAnon) == [first] && is_active(first),
                "a page that was used twice is not active",
            )
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_used_page_stays);

/// A mapping of shared pages that ends tells which of them were used through it, however it
/// ends, unless the program said that its use tells nothing.
fn smoke_vmscan_use_counts_after_the_mapping() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a80_0000;
    const LEN: u64 = 2 * PAGE_SIZE;
    #[derive(Clone, Copy)]
    enum End {
        Mapping,
        Pages,
        Guard,
        Dontneed,
        Space,
    }
    let cases = [
        (End::Mapping, VmaAdvice::Normal, true),
        (End::Pages, VmaAdvice::Normal, true),
        (End::Guard, VmaAdvice::Normal, true),
        (End::Dontneed, VmaAdvice::Normal, true),
        (End::Space, VmaAdvice::Normal, true),
        (End::Mapping, VmaAdvice::Sequential, false),
    ];
    let one = |end: End, advice: VmaAdvice, counts: bool, frames: [PhysAddr; 2]| -> Check {
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let space = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
        let shared = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::SHARED;
        let perms = match end {
            // It takes pages that a file has and hands out again.
            End::Dontneed => shared | RegionPerms::EXTERNAL_REFS | RegionPerms::FILE_DEMAND,
            _ => shared,
        };
        let mapped = space.map_region(Region {
            base: VirtAddr::new(BASE),
            len: LEN,
            perms,
            phys: frames.to_vec().into(),
        });
        check(mapped.is_ok(), "fixture mapping")?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        let there = unsafe { space.materialize_range(VirtAddr::new(BASE), LEN) };
        check(there.is_ok(), "materialize")?;
        // A page counts as used when it is mapped on aarch64.
        space.clear_refs(ClearRefs::All);
        // SAFETY: the transaction is held.
        let advised = space
            .with_vma_transaction(|| unsafe { space.advise_vmas_locked(BASE, BASE + LEN, advice) });
        check(advised.is_ok(), "the advice was refused")?;
        // SAFETY: the fixture's live root.
        let used = unsafe { __set_accessed_for_test(space.root, page(BASE, 1)) };
        check(used, "the page cannot be marked used")?;
        match end {
            End::Mapping => check(space.unmap_region(page(BASE, 0)).is_ok(), "munmap")?,
            End::Pages => check(space.punch_fixed(page(BASE, 1), PAGE_SIZE).is_ok(), "punch")?,
            End::Guard => {
                let guarded = space.madvise_guard_install(page(BASE, 1), PAGE_SIZE);
                check(guarded.is_ok(), "MADV_GUARD_INSTALL")?;
            }
            End::Dontneed => {
                let gone = space.madvise_dontneed(page(BASE, 1), PAGE_SIZE);
                check(
                    gone.is_ok() && !is_here(&space, page(BASE, 1)),
                    "MADV_DONTNEED",
                )?;
            }
            End::Space => {}
        }
        drop(space);
        let known = frames
            .map(|phys| crate::frame::cow::frame_memcg_word(phys) & crate::vmstat::REFERENCED != 0);
        check(!known[0], "a page counts as used that was not")?;
        check(
            known[1] == counts,
            if counts {
                "the use of a page is forgotten with its mapping"
            } else {
                "a use counts that tells nothing"
            },
        )
    };
    for (end, advice, counts) in cases {
        let (Ok(first), Ok(second)) = (alloc_user_frame(), alloc_user_frame()) else {
            return TestResult::Skip("no memory");
        };
        let outcome = one(
            end,
            advice,
            counts,
            [first.start_address(), second.start_address()],
        );
        free_frame(first);
        free_frame(second);
        if let Err(result) = outcome {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/vmscan", smoke_vmscan_use_counts_after_the_mapping);

/// Pages that `mremap` moves were used if they were before.
fn smoke_vmscan_moved_pages_stay_used() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a90_0000;
    const TO: u64 = 0x0000_0080_3aa0_0000;
    const LEN: u64 = 2 * PAGE_SIZE;
    run(|| {
        let groups = Groups::new(&[None])?;
        let space = space_with(BASE, 2, groups.id(0))?;
        let outcome = (|| {
            // SAFETY: the fixture's live root.
            let used = unsafe { __set_accessed_for_test(space.root, page(BASE, 1)) };
            check(used, "the page cannot be marked used")?;
            // SAFETY: two ranges of whole pages apart from each other in this address space.
            let moved =
                unsafe { space.relocate_region(VirtAddr::new(BASE), LEN, VirtAddr::new(TO), LEN) };
            check(moved.is_ok(), "mremap")?;
            let used = |index| {
                let at = page(TO, index);
                let phys = space.page_backing(at).map(|(_, phys)| phys);
                phys.is_some_and(|phys| space.page_use(at, phys, true).used)
            };
            check(used(1), "the use of a page is forgotten with its place")?;
            // A page counts as used when it is mapped on aarch64.
            check(
                cfg!(target_arch = "aarch64") || !used(0),
                "a page counts as used that was not",
            )
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_moved_pages_stay_used);

/// `MADV_COLD` makes pages the next to go but one's own, `MADV_PAGEOUT` has them go at once,
/// and both tell of a hole. What a mapping keeps locked they leave.
fn smoke_vmscan_madvise_cold_and_pageout() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a30_0000;
    const LEN: u64 = 2 * PAGE_SIZE;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 2, id)?;
        let frame = |index| {
            space
                .page_backing(page(BASE, index))
                .map_or(PhysAddr::new(0), |(_, phys)| phys)
        };
        let node = node_for_phys(frame(0).raw());
        let outcome = (|| {
            for _ in 0..2 {
                crate::active::mark_accessed(frame(0), 1);
            }
            check(
                on_list(id, node, Lru::ActiveAnon) == [frame(0)],
                "a used page is not active",
            )?;
            check(
                space.madvise_cold(page(BASE, 0), LEN, None).is_ok(),
                "MADV_COLD is refused",
            )?;
            check(
                on_list(id, node, Lru::ActiveAnon).is_empty()
                    && on_list(id, node, Lru::InactiveAnon) == [frame(1), frame(0)],
                "a cold page is still active",
            )?;
            let hole = space.madvise_cold(page(BASE, 1), LEN, Some(&|_| false));
            check(
                hole == Err(crate::AddressSpaceError::Unmapped),
                "a hole is not told of",
            )?;
            check(
                !is_here(&space, page(BASE, 1)) && is_here(&space, page(BASE, 0)),
                "MADV_PAGEOUT did not take just the page it is for",
            )?;
            let locked = space.mlock_range_onfault(page(BASE, 0), PAGE_SIZE);
            check(locked.is_ok(), "mlock")?;
            let refused = space.madvise_cold(page(BASE, 0), PAGE_SIZE, Some(&|_| true));
            check(
                refused == Err(crate::AddressSpaceError::OutOfRange)
                    && is_here(&space, page(BASE, 0)),
                "a locked page went",
            )
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_madvise_cold_and_pageout);

/// `MADV_COLD` and `MADV_PAGEOUT` leave a page alone that a fork shares, also if the child has
/// not touched it and the parent alone has it mapped.
fn smoke_vmscan_advice_spares_pages_of_a_fork_child() -> TestResult {
    const BASE: u64 = 0x0000_0080_3ab0_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 1, id)?;
        let at = page(BASE, 0);
        let phys = space
            .page_backing(at)
            .map_or(PhysAddr::new(0), |(_, phys)| phys);
        let active = || on_list(id, node_for_phys(phys.raw()), Lru::ActiveAnon) == [phys];
        let outcome = (|| {
            for _ in 0..2 {
                crate::active::mark_accessed(phys, 1);
            }
            check(active(), "a used page is not active")?;
            // SAFETY: the parent is a live, inactive address space.
            let child = unsafe { space.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
            check(
                crate::rmap::owner_count(phys) == 1,
                "setup: the child has the page mapped",
            )?;
            for one in [&*space, &child] {
                check(
                    one.madvise_cold(at, PAGE_SIZE, None).is_ok()
                        && one.madvise_cold(at, PAGE_SIZE, Some(&|_| true)).is_ok(),
                    "the advice is refused",
                )?;
                check(active(), "a page went that the other one has too")?;
            }
            drop(child);
            check(space.madvise_cold(at, PAGE_SIZE, None).is_ok(), "MADV_COLD")?;
            check(!active(), "a page of one program alone stays active")
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_advice_spares_pages_of_a_fork_child
);

/// A fork of `parent` that touches nothing, with a user as that of a program has one.
fn fork_untouched(parent: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    let child = Arc::new(child);
    AddressSpace::join_fork_family(parent, &child);
    child.scheduler_attach_user_task();
    Ok(child)
}

/// The use of a page by the parent keeps it for a child that has not touched it, and the child
/// adds none. Once the parent has ended, nobody maps the page: it is on its list all the same,
/// and goes from there when its turn comes.
fn smoke_vmscan_takes_a_page_that_nobody_maps() -> TestResult {
    const BASE: u64 = 0x0000_0080_3ac0_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let parent = space_with(BASE, 1, id)?;
        let at = page(BASE, 0);
        let phys = parent
            .page_backing(at)
            .map_or(PhysAddr::new(0), |(_, phys)| phys);
        let node = node_for_phys(phys.raw());
        let child = match fork_untouched(&parent) {
            Ok(child) => child,
            Err(result) => {
                leave(parent);
                return Err(result);
            }
        };
        // SAFETY: the fixture's live root.
        let used = unsafe { __set_accessed_for_test(parent.root, at) };
        let ctx = ReclaimCtx::for_memcg(id, 1);
        let look = || {
            let _scope = crate::context::MemallocScope::reclaim();
            Pass::new(&ctx, 200).shrink_inactive(id, node, Lru::InactiveAnon, 1)
        };
        let kept = look() == 0 && is_here(&parent, at) && is_here(&child, at);
        leave(parent);
        let outcome = (|| {
            check(used, "the page cannot be marked used")?;
            check(kept, "a page went that the parent has used")?;
            check(
                crate::rmap::owner_count(phys) == 0 && cow::count(phys) <= 1,
                "setup: somebody maps the page, or has it beside the child",
            )?;
            check(
                on_list(id, node, Lru::InactiveAnon) == [phys],
                "a page that nobody maps is not on its list, or counts as used twice",
            )?;
            check(
                look() == 1 && child.is_page_swapping(at),
                "a page that nobody maps stayed",
            )
        })();
        leave(child);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_takes_a_page_that_nobody_maps);

/// `MADV_COLD` and `MADV_PAGEOUT` are for a page that the program has alone, also if that is a
/// child which has not touched it and whose parent has ended.
fn smoke_vmscan_advice_is_for_the_last_who_has_a_page() -> TestResult {
    const BASE: u64 = 0x0000_0080_3ad0_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let parent = space_with(BASE, 1, id)?;
        let at = page(BASE, 0);
        let phys = parent
            .page_backing(at)
            .map_or(PhysAddr::new(0), |(_, phys)| phys);
        let node = node_for_phys(phys.raw());
        let child = fork_untouched(&parent);
        leave(parent);
        let child = child?;
        let outcome = (|| {
            for _ in 0..2 {
                crate::active::mark_accessed(phys, 1);
            }
            check(
                on_list(id, node, Lru::ActiveAnon) == [phys],
                "a used page is not active",
            )?;
            check(
                child.madvise_cold(at, PAGE_SIZE, None).is_ok(),
                "MADV_COLD is refused",
            )?;
            check(
                on_list(id, node, Lru::InactiveAnon) == [phys],
                "a cold page is still active",
            )?;
            check(
                child.madvise_cold(at, PAGE_SIZE, Some(&|_| true)).is_ok(),
                "MADV_PAGEOUT is refused",
            )?;
            check(child.is_page_swapping(at), "MADV_PAGEOUT left the page")
        })();
        leave(child);
        outcome
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_advice_is_for_the_last_who_has_a_page
);

/// What a program gave up with `MADV_FREE` goes with the pages of files, without swap, and a
/// page that it wrote to since is one of its pages again.
fn smoke_vmscan_given_up_pages_need_no_swap() -> TestResult {
    const BASE: u64 = 0x0000_0080_3a40_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 2, id)?;
        let frame = |index| {
            space
                .page_backing(page(BASE, index))
                .map_or(PhysAddr::new(0), |(_, phys)| phys)
        };
        let node = node_for_phys(frame(0).raw());
        let outcome = (|| {
            check(
                space.madvise_free(page(BASE, 0), PAGE_SIZE).is_ok(),
                "MADV_FREE",
            )?;
            check(
                on_list(id, node, Lru::InactiveFile) == [frame(0)]
                    && on_list(id, node, Lru::InactiveAnon) == [frame(1)],
                "a page that was given up is not among those of files",
            )?;
            let ctx = ReclaimCtx {
                flags: ReclaimFlags::DIRECT.union(ReclaimFlags::NO_SWAP),
                ..ReclaimCtx::for_memcg(id, 8)
            };
            let taken = events(VmEvent::Pglazyfreed);
            check(
                shrink(&ctx, 60).freed == 1,
                "not just the page given up went",
            )?;
            check(
                events(VmEvent::Pglazyfreed) == taken + 1
                    && !is_here(&space, page(BASE, 0))
                    && is_here(&space, page(BASE, 1)),
                "the wrong page went",
            )?;
            check(
                crate::swap_stats().resident == 0,
                "a page that was given up went to swap",
            )
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_given_up_pages_need_no_swap);

/// What a program gave up goes without swap too while it is behind `PROT_NONE`, or once the
/// program can use it again. What it wrote to since stays.
fn smoke_vmscan_given_up_page_goes_behind_prot_none() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b10_0000;
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let space = space_with(BASE, 3, id)?;
        let outcome = (|| {
            check(
                space.madvise_free(page(BASE, 0), 3 * PAGE_SIZE).is_ok(),
                "MADV_FREE",
            )?;
            // As a write of the kernel does.
            // SAFETY: the fixture's live root.
            let written = unsafe { crate::leaf::lazyfree_cancel_4kb(space.root, page(BASE, 1)) };
            check(written, "the page was not given up")?;
            let write = RegionPerms::READ | RegionPerms::WRITE;
            let protect = |index: u64, perms: RegionPerms| {
                let done = space.mprotect_range(page(BASE, index), 2 * PAGE_SIZE, perms);
                check(done.is_ok(), "mprotect")
            };
            // The last one stays usable all the time.
            protect(0, RegionPerms(0))?;
            let gone = events(VmEvent::Pglazyfreed);
            check(
                take_without_swap(id) == 2 && events(VmEvent::Pglazyfreed) == gone + 2,
                "not just the pages went that were given up",
            )?;
            protect(0, write)?;
            check(
                begins_with(&space, page(BASE, 0), 0) && begins_with(&space, page(BASE, 1), 0x41),
                "not zeroes and the page that was written to",
            )?;
            // Given up behind it, and there again when its turn comes.
            protect(0, RegionPerms(0))?;
            check(
                space.madvise_free(page(BASE, 1), PAGE_SIZE).is_ok(),
                "MADV_FREE of a hidden page",
            )?;
            protect(0, write)?;
            check(
                take_without_swap(id) == 1 && begins_with(&space, page(BASE, 1), 0),
                "a page stayed that was given up while hidden",
            )?;
            check(
                crate::swap_stats().resident == 0,
                "a page that was given up went to swap",
            )
        })();
        leave(space);
        outcome
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_given_up_page_goes_behind_prot_none
);

/// The frame of page `index` of the mapping at `base`.
fn frame_of(space: &AddressSpace, base: u64, index: u64) -> PhysAddr {
    space
        .page_backing(page(base, index))
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

/// Whether the page at `at` begins with `byte`, which faults it in.
fn begins_with(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
    let mut got = [!byte; 1];
    if space.copy_user_bytes_nofault(at, &mut got) != 1 {
        // SAFETY: the fixture's live root; the ordinary fault path.
        let faulted = unsafe { space.demand_alloc_page(at) };
        if faulted.is_err() || space.copy_user_bytes_nofault(at, &mut got) != 1 {
            return false;
        }
    }
    got == [byte]
}

/// A pass for cgroup `id` that may not write to swap.
fn take_without_swap(id: u32) -> usize {
    let ctx = ReclaimCtx {
        flags: ReclaimFlags::DIRECT.union(ReclaimFlags::NO_SWAP),
        ..ReclaimCtx::for_memcg(id, 8)
    };
    shrink(&ctx, 60).freed
}

/// Run `body` with a program that has two pages in cgroup `id`, and with a fork of it that
/// touches nothing, made once `before` is done with the parent.
fn with_fork(
    base: u64,
    before: impl FnOnce(&AddressSpace) -> Check,
    body: impl FnOnce(u32, &AddressSpace, &AddressSpace) -> Check,
) -> TestResult {
    run(|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let parent = space_with(base, 2, id)?;
        let child = match before(&parent).and_then(|()| fork_untouched(&parent)) {
            Ok(child) => child,
            Err(result) => {
                leave(parent);
                return Err(result);
            }
        };
        crate::migrate::__resolve_for_test(&child);
        let outcome = body(id, &parent, &child);
        leave(child);
        leave(parent);
        outcome
    })
}

/// A page that a program gave up before it forked is there for the child as it was, and goes
/// without swap for both. One that was written to since stays.
fn smoke_vmscan_given_up_page_goes_after_a_fork() -> TestResult {
    const BASE: u64 = 0x0000_0080_3ae0_0000;
    let give_up = |parent: &AddressSpace| {
        let given_up = parent.madvise_free(page(BASE, 0), 2 * PAGE_SIZE).is_ok();
        // As a write of the kernel does.
        // SAFETY: the fixture's live root.
        let written = unsafe { crate::leaf::lazyfree_cancel_4kb(parent.root, page(BASE, 1)) };
        check(
            given_up && written,
            "setup: two pages given up, one written to",
        )
    };
    with_fork(BASE, give_up, |id, parent, child| {
        let frames = [0, 1].map(|index| frame_of(parent, BASE, index));
        check(
            [0, 1].map(|index| frame_of(child, BASE, index)) == frames
                && frames.iter().all(|phys| cow::count(*phys) == 2),
            "the fork does not share a page that was given up",
        )?;
        check(
            begins_with(child, page(BASE, 0), 0x40),
            "the child does not find what the parent had",
        )?;
        let node = node_for_phys(frames[0].raw());
        check(
            on_list(id, node, Lru::InactiveFile).len() == 2,
            "a page that was given up is not among those of files",
        )?;
        // It was read just now.
        child.clear_refs(ClearRefs::All);
        let gone = events(VmEvent::Pglazyfreed);
        check(
            take_without_swap(id) == 1 && events(VmEvent::Pglazyfreed) == gone + 1,
            "not just the page that was given up went",
        )?;
        for space in [parent, child] {
            check(
                !is_here(space, page(BASE, 0)) && frame_of(space, BASE, 1) == frames[1],
                "one of them kept the page, or lost the one that was written to",
            )?;
            check(
                begins_with(space, page(BASE, 0), 0) && begins_with(space, page(BASE, 1), 0x41),
                "not zeroes and the page that was written to",
            )?;
        }
        check(
            crate::swap_stats().resident == 0,
            "a page that was given up went to swap",
        )
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_given_up_page_goes_after_a_fork
);

/// A page that a fork shares goes without swap once both gave it up, though the child never
/// touched it. One that only the parent gave up is a page like any other again.
fn smoke_vmscan_page_goes_that_all_gave_up() -> TestResult {
    const BASE: u64 = 0x0000_0080_3af0_0000;
    with_fork(
        BASE,
        |_| Ok(()),
        |id, parent, child| {
            let kept = frame_of(parent, BASE, 1);
            let node = node_for_phys(kept.raw());
            check(
                parent.madvise_free(page(BASE, 0), 2 * PAGE_SIZE).is_ok(),
                "MADV_FREE of the parent",
            )?;
            crate::lru::drain_all();
            // The page counts once, whoever else gives it up.
            let given_up = events(VmEvent::Pglazyfree);
            check(
                child.madvise_free(page(BASE, 0), PAGE_SIZE).is_ok()
                    && events(VmEvent::Pglazyfree) == given_up,
                "MADV_FREE of the child",
            )?;
            check(
                take_without_swap(id) == 1,
                "not just the page went that both gave up",
            )?;
            for space in [parent, child] {
                check(
                    !is_here(space, page(BASE, 0)) && frame_of(space, BASE, 1) == kept,
                    "one of them kept the page, or lost the one that the child wants",
                )?;
                check(
                    begins_with(space, page(BASE, 0), 0) && begins_with(space, page(BASE, 1), 0x41),
                    "not zeroes and the page that the child wants",
                )?;
            }
            check(
                !on_list(id, node, Lru::InactiveFile).contains(&kept)
                    && !on_list(id, node, Lru::ActiveFile).contains(&kept),
                "a page that somebody wants counts as given up",
            )
        },
    )
}
kernel_test_in!("memory/vmscan", smoke_vmscan_page_goes_that_all_gave_up);

/// The child writes to a page that the parent gave up before the fork. It has a copy then, which
/// stays, and the page of the parent goes.
fn smoke_vmscan_write_after_the_fork_keeps_the_copy() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b00_0000;
    let at = page(BASE, 0);
    let give_up = |parent: &AddressSpace| {
        (parent.madvise_free(at, PAGE_SIZE)).map_err(|_| TestResult::Fail("MADV_FREE"))
    };
    with_fork(BASE, give_up, |id, parent, child| {
        // SAFETY: the fixture's live root; what a store does.
        unsafe {
            child
                .cow_split_on_write(at)
                .and_then(|()| child.remap_page(at))
        }
        .map_err(|_| TestResult::Fail("the copy of the child"))?;
        let copy = frame_of(child, BASE, 0);
        check(
            copy != frame_of(parent, BASE, 0),
            "the child wrote to the page of the parent",
        )?;
        check(
            take_without_swap(id) == 1 && !is_here(parent, at),
            "the page that the parent gave up stayed",
        )?;
        check(
            frame_of(child, BASE, 0) == copy && begins_with(child, at, 0x40),
            "the copy went, or is another one",
        )
    })
}
kernel_test_in!(
    "memory/vmscan",
    smoke_vmscan_write_after_the_fork_keeps_the_copy
);

/// A pass for a cgroup takes from the cgroups below it as well, and nothing from others; one
/// that may not unmap leaves what is mapped.
fn smoke_vmscan_keeps_to_its_cgroup() -> TestResult {
    const MINE: u64 = 0x0000_0080_3a50_0000;
    const BELOW: u64 = 0x0000_0080_3a60_0000;
    const BESIDE: u64 = 0x0000_0080_3a70_0000;
    run(|| {
        let groups = Groups::new(&[None, Some(0), None])?;
        let mut spaces: Vec<Arc<AddressSpace>> = Vec::new();
        let outcome = (|| {
            for (place, base) in [MINE, BELOW, BESIDE].into_iter().enumerate() {
                spaces.push(space_with(base, 2, groups.id(place))?);
            }
            let pages = [MINE, BELOW, BESIDE].map(|base| [page(base, 0), page(base, 1)]);
            let here = |of: usize| {
                (pages[of].iter())
                    .filter(|at| is_here(&spaces[of], **at))
                    .count()
            };
            let ctx = ReclaimCtx {
                flags: ReclaimFlags::DIRECT.union(ReclaimFlags::NO_UNMAP),
                ..ReclaimCtx::for_memcg(groups.id(0), 16)
            };
            check(
                shrink(&ctx, 200).freed == 0 && here(0) == 2,
                "a pass that may not unmap took a mapped page",
            )?;
            check(
                take(groups.id(0), 16, 200) == 4,
                "not all pages of a cgroup went",
            )?;
            check(
                (here(0), here(1), here(2)) == (0, 0, 2),
                "a pass for one cgroup took pages of another",
            )
        })();
        spaces.into_iter().for_each(leave);
        outcome
    })
}
kernel_test_in!("memory/vmscan", smoke_vmscan_keeps_to_its_cgroup);
