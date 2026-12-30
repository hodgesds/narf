// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`], on pages of cgroups that no controller knows, so that the pages of
//! whatever else runs are on other lists.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::active::mark_accessed;
use crate::frame::{alloc_shmem_frame, alloc_user_frame, free_frame, free_pages, AllocContext};
use crate::vmstat::{events, MEMCG_MASK};
use crate::PhysFrame;

pub(crate) type Check = Result<(), TestResult>;

pub(crate) fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

/// The first of the numbers that these tests give their cgroups; no controller comes as far.
const FIRST_ID: u32 = 0x700;

/// Cgroups of a test: `parents[n]` is the place here of the one above the `n`th, or `None`
/// for the root. They go with this, and what is left on their lists is the root's then.
pub(crate) struct Groups(usize);

impl Groups {
    pub(crate) fn new(parents: &[Option<usize>]) -> Result<Self, TestResult> {
        for (place, parent) in parents.iter().enumerate() {
            let parent = parent.map_or(0, |parent| FIRST_ID + parent as u32);
            let id = FIRST_ID + place as u32;
            if !is_left(id) || !memcg_online(id, parent) {
                return Err(TestResult::Skip("no memory for the lists of a cgroup"));
            }
        }
        Ok(Self(parents.len()))
    }

    pub(crate) fn id(&self, place: usize) -> u32 {
        assert!(place < self.0);
        FIRST_ID + place as u32
    }
}

impl Drop for Groups {
    fn drop(&mut self) {
        for place in (0..self.0).rev() {
            memcg_offline(FIRST_ID + place as u32);
        }
    }
}

/// Whether nobody walks where cgroup `id` was any more. Reclaim on another CPU may come by for a
/// moment.
fn is_left(id: u32) -> bool {
    (0..1_000_000).any(|_| {
        core::hint::spin_loop();
        !is_walked(id)
    })
}

/// The number `id` of a cgroup that is gone is that of a new one below `parent`.
fn reuse(id: u32, parent: u32) -> Check {
    check(is_left(id), "a cgroup is held although no walk is there")?;
    check(memcg_online(id, parent), "no lists for a new cgroup")
}

/// Give the page at `phys`, which nobody is charged for, to cgroup `id`, as its newest one.
pub(crate) fn charge_to(phys: PhysAddr, id: u32) -> Check {
    drain_all();
    let page = isolate_page(phys).ok_or(TestResult::Fail("a new page is on no list"))?;
    let charged = loop {
        let word = cow::frame_memcg_word(phys);
        if word & MEMCG_MASK != 0 {
            break false;
        }
        if cow::replace_frame_word(phys, word, word | id) {
            break true;
        }
    };
    #[cfg(feature = "cgroup")]
    if charged {
        crate::cgroup_charge::__add_user_bytes_for_test(u64::from(page.pages) * crate::PAGE_SIZE);
    }
    put_back([&page], 0, 0, |_| false);
    charged
        .then_some(())
        .ok_or(TestResult::Skip("the test runs in a cgroup"))
}

/// Pages of a test, which are freed with this.
struct Pages(Vec<PhysFrame>);

impl Pages {
    /// `count` pages of a file for cgroup `id`, one after the other.
    fn of_files(count: usize, id: u32) -> Result<Self, TestResult> {
        let mut pages = Self(Vec::new());
        for _ in 0..count {
            let page = crate::alloc_cache_frame().map_err(|_| TestResult::Skip("no memory"))?;
            pages.0.push(page);
            charge_to(page.start_address(), id)?;
        }
        let node = |page: &PhysFrame| node_for_phys(page.start_address().raw());
        if pages.0.iter().any(|page| node(page) != pages.node()) {
            return Err(TestResult::Skip("the pages are on several nodes"));
        }
        Ok(pages)
    }

    fn at(&self, index: usize) -> PhysAddr {
        self.0[index].start_address()
    }

    fn node(&self) -> usize {
        node_for_phys(self.at(0).raw())
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        self.0.drain(..).for_each(free_frame);
    }
}

/// The pages on list `lru` of cgroup `id` on `node`, the oldest first. Those that are
/// unevictable have no order.
pub(crate) fn on_list(id: u32, node: usize, lru: Lru) -> Vec<PhysAddr> {
    let mut pages = Vec::with_capacity(64);
    drain_all();
    let held = Held::lock(id, node);
    let mut pfn = held.guard.0[lru as usize].oldest;
    while pfn != 0 && pages.len() < pages.capacity() {
        pages.push(phys_of(pfn));
        pfn = links_on_list(pfn).newer.load(Ordering::Relaxed);
    }
    pages
}

/// A look at `wanted` pages, wherever they are, for the whole machine.
const fn all(wanted: usize) -> Scan {
    Scan {
        zone: Zone::Normal,
        target: 0,
        wanted,
    }
}

fn result(outcome: Check) -> TestResult {
    outcome.err().unwrap_or(TestResult::Pass)
}

/// New pages come behind those that are there, one that is used twice is among the active
/// ones, and one that is not needed any more comes back as the newest of the others.
fn smoke_lru_keeps_the_order_of_use() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let pages = Pages::of_files(4, id)?;
        let node = pages.node();
        let inactive = || on_list(id, node, Lru::InactiveFile);
        let active = || on_list(id, node, Lru::ActiveFile);
        let [a, b, c, d] = [0, 1, 2, 3].map(|index| pages.at(index));
        check(inactive() == [a, b, c, d], "new pages are not in order")?;
        mark_accessed(a, 1);
        check(
            inactive() == [a, b, c, d] && active().is_empty(),
            "a page that was used once moved",
        )?;
        mark_accessed(a, 1);
        check(
            inactive() == [b, c, d] && active() == [a],
            "a page that was used twice is not active",
        )?;
        check(
            lruvec(id, node).size(Lru::InactiveFile) == 3
                && pages_within(id, node, Lru::ActiveFile) == 1,
            "the lists are miscounted",
        )?;
        queue(Move::ToTail, d);
        drain_all();
        check(
            inactive() == [d, b, c],
            "a page to go next is not the oldest",
        )?;
        queue(Move::Deactivate, a);
        drain_all();
        check(
            inactive() == [d, b, c, a] && active().is_empty(),
            "a page that is not needed any more is still active",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_keeps_the_order_of_use);

/// A page of each kind is on the list for its kind, and on none once it is freed, also when
/// it waited in a batch or was off its list.
fn smoke_lru_freed_page_leaves_its_list() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let no_memory = |_| TestResult::Skip("no memory");
        for (lru, page) in [
            (Lru::InactiveAnon, alloc_user_frame().map_err(no_memory)?),
            (
                Lru::InactiveFile,
                crate::alloc_cache_frame().map_err(no_memory)?,
            ),
            (
                Lru::Unevictable,
                alloc_shmem_frame(None, 0).map_err(no_memory)?,
            ),
        ] {
            let phys = page.start_address();
            let node = node_for_phys(phys.raw());
            let charged = charge_to(phys, id);
            let listed = if lru == Lru::Unevictable {
                lruvec(id, node).size(lru) == 1
            } else {
                on_list(id, node, lru) == [phys]
            };
            free_frame(page);
            charged?;
            check(listed, "a page is not on the list for its kind")?;
            check(
                (Lru::ALL.iter()).all(|lru| lruvec(id, node).size(*lru) == 0)
                    && (lru == Lru::Unevictable || on_list(id, node, lru).is_empty()),
                "a freed page is still on a list",
            )?;
        }
        let pages = Pages::of_files(2, id)?;
        let node = pages.node();
        let taken = isolate_page(pages.at(0)).ok_or(TestResult::Fail("no page to take"))?;
        drop(pages);
        check(
            put_back([&taken], 0, 0, |_| false) == (0, 0),
            "a page came back that was freed meanwhile",
        )?;
        // This one waits in a batch, if nothing else empties that. Somebody else may have the
        // frame by now.
        let page = alloc_user_frame().map_err(no_memory)?;
        free_frame(page);
        drain_all();
        let word = cow::frame_memcg_word(page.start_address());
        check(
            word & LRU == 0 || split_frame_word(word).is_some(),
            "a free page is on a list",
        )?;
        check(
            on_list(id, node, Lru::InactiveFile).is_empty(),
            "a freed page is still on a list",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_freed_page_leaves_its_list);

/// Pages of several cgroups that are freed together leave the lists of each, whether they are
/// on one or off it, and those that stay keep their order.
fn smoke_lru_pages_freed_together_leave_their_lists() -> TestResult {
    /// More than leave under one hold of a lock.
    const EACH: usize = BATCH + 3;
    result((|| {
        let groups = Groups::new(&[None, Some(0)])?;
        let ids = [groups.id(0), groups.id(1)];
        let mut stay = [Pages::of_files(2, ids[0])?, Pages::of_files(2, ids[1])?];
        let node = stay[0].node();
        let mut go = Pages(Vec::new());
        for _ in 0..EACH {
            for (id, stay) in ids.into_iter().zip(&mut stay) {
                go.0.append(&mut Pages::of_files(1, id)?.0);
                if stay.0.len() < 4 {
                    stay.0.append(&mut Pages::of_files(1, id)?.0);
                }
            }
        }
        if (go.0.iter()).any(|page| node_for_phys(page.start_address().raw()) != node) {
            return Err(TestResult::Skip("the pages are on several nodes"));
        }
        let off = isolate_page(go.at(1)).ok_or(TestResult::Fail("no page to take"))?;
        crate::frame::free_frame_batch(&core::mem::take(&mut go.0));
        check(
            put_back([&off], 0, 0, |_| false) == (0, 0),
            "a page came back that was freed meanwhile",
        )?;
        let left = [0, 1].map(|at| {
            let there = on_list(ids[at], node, Lru::InactiveFile);
            let stays = (stay[at].0.iter()).map(|page| page.start_address());
            there.into_iter().eq(stays) && lruvec(ids[at], node).size(Lru::InactiveFile) == 4
        });
        check(
            left == [true; 2],
            "the lists do not have just the pages that stay",
        )
    })())
}
kernel_test_in!(
    "memory/lru",
    smoke_lru_pages_freed_together_leave_their_lists
);

/// A page that is locked in memory is out of the way of reclaim, and is not active however
/// often it is used. It is the newest of the others when it is not locked any more.
fn smoke_lru_locked_page_is_out_of_the_way() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let pages = Pages::of_files(2, id)?;
        let node = pages.node();
        let (locked, other) = (pages.at(0), pages.at(1));
        set_unevictable(locked, true);
        for _ in 0..4 {
            mark_accessed(locked, 1);
        }
        check(
            lruvec(id, node).size(Lru::Unevictable) == 1
                && on_list(id, node, Lru::InactiveFile) == [other]
                && on_list(id, node, Lru::ActiveFile).is_empty(),
            "a locked page is among those that can go",
        )?;
        let mut taken = Cluster::new();
        isolate((id, node), Lru::InactiveFile, all(CLUSTER), &mut taken);
        let found = taken.pages().iter().map(|page| page.phys);
        let only_other = found.eq([other]);
        put_back(taken.pages(), 0, 0, |_| false);
        check(only_other, "a pass takes a locked page")?;
        set_unevictable(locked, false);
        check(
            on_list(id, node, Lru::InactiveFile) == [other, locked],
            "a page that is not locked any more is not back",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_locked_page_is_out_of_the_way);

/// Who needs memory below 4 GiB gets nothing from pages above that: they are passed over, and
/// go to the new end of their list.
fn smoke_lru_pass_for_low_memory_skips_the_rest() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let mut pages = Pages::of_files(2, id)?;
        let low = crate::frame::alloc_pages_zoned(Zone::Dma32, 0)
            .map_err(|_| TestResult::Skip("no memory below 4 GiB"))?;
        crate::frame::count_uncharged(low, 0, PageKind::File);
        pages.0.push(low);
        let [first, second, low] = [0, 1, 2].map(|index| pages.at(index));
        charge_to(low, id)?;
        let node = pages.node();
        let zone = |phys: PhysAddr| Zone::of_phys(phys.raw());
        if zone(first) != Zone::Normal
            || zone(second) != Zone::Normal
            || node_for_phys(low.raw()) != node
        {
            return Err(TestResult::Skip("not a node with memory on both sides"));
        }
        let skipped = events(VmEvent::PgskipNormal);
        let mut taken = Cluster::new();
        let scan = Scan {
            zone: Zone::Dma32,
            ..all(CLUSTER)
        };
        let looked = isolate((id, node), Lru::InactiveFile, scan, &mut taken);
        let only_low = taken.pages().iter().map(|page| page.phys).eq([low]);
        put_back(taken.pages(), 0, 0, |_| false);
        check(only_low, "not just the page below 4 GiB was taken")?;
        check(
            looked == 3 && events(VmEvent::PgskipNormal) >= skipped + 2,
            "the pages that were passed over do not count",
        )?;
        check(
            on_list(id, node, Lru::InactiveFile) == [first, second, low],
            "the pages that were passed over are not in order",
        )?;
        let size = |zone| pages_within_up_to(id, node, Lru::InactiveFile, zone);
        check(
            size(Zone::Dma32) == 1 && size(Zone::Normal) == 3,
            "the pages of a zone are not counted",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_pass_for_low_memory_skips_the_rest);

/// Each cgroup has lists of its own. Those of one that is removed go to the one above it, as
/// its oldest pages, also a page that was off its list just then.
fn smoke_lru_removed_cgroup_leaves_its_pages_above() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None, Some(0)])?;
        let (above, below) = (groups.id(0), groups.id(1));
        let theirs = Pages::of_files(1, above)?;
        let ours = Pages::of_files(3, below)?;
        let node = theirs.node();
        if ours.node() != node {
            return Err(TestResult::Skip("the pages are on several nodes"));
        }
        let files = |id| on_list(id, node, Lru::InactiveFile);
        let [a, b, c] = [0, 1, 2].map(|index| ours.at(index));
        check(
            files(above) == [theirs.at(0)] && files(below) == [a, b, c],
            "the pages of two cgroups are on one list",
        )?;
        check(
            pages_within(above, node, Lru::InactiveFile) == 4 && Walk::below(above).eq([below]),
            "a cgroup does not have what is below it",
        )?;
        let taken = isolate_page(c).ok_or(TestResult::Fail("no page to take"))?;
        memcg_offline(below);
        check(
            files(above) == [a, b, theirs.at(0)],
            "the pages are not the oldest ones above",
        )?;
        put_back([&taken], 0, 0, |_| false);
        check(
            files(above) == [a, b, theirs.at(0), c]
                && lruvec(above, node).size(Lru::InactiveFile) == 4,
            "a page that was off its list did not find the way",
        )?;
        drop(ours);
        check(
            files(above) == [theirs.at(0)] && lruvec(above, node).size(Lru::InactiveFile) == 1,
            "a page of a removed cgroup did not leave the lists above",
        )?;
        // The number may be given out again.
        reuse(below, above)?;
        let new = Pages::of_files(1, below)?;
        check(
            files(below) == [new.at(0)] && files(above) == [theirs.at(0)],
            "a new cgroup with the number of an old one has no lists of its own",
        )
    })())
}
kernel_test_in!(
    "memory/lru",
    smoke_lru_removed_cgroup_leaves_its_pages_above
);

/// A walk meets each cgroup below another once, before those below it, in the order that they
/// were made, and goes on past one that is removed meanwhile.
fn smoke_lru_walk_goes_through_the_tree() -> TestResult {
    result((|| {
        let groups = Groups::new(&[
            None,
            Some(0),
            Some(0),
            Some(1),
            Some(3),
            Some(1),
            None,
            Some(6),
        ])?;
        let id = |place| groups.id(place);
        let below = |place| Walk::below(id(place));
        check(
            below(0).eq([1, 3, 4, 5, 2].map(id)) && below(1).eq([3, 4, 5].map(id)),
            "a walk is not in the order of the tree",
        )?;
        check(
            below(4).next().is_none() && below(6).eq([id(7)]),
            "a walk leaves what is below its cgroup",
        )?;
        check(
            [0, 1, 6]
                .map(id)
                .iter()
                .all(|id| Walk::below(0).any(|met| met == *id)),
            "a walk through all does not meet a cgroup",
        )?;
        check(
            Walk::after(id(0), id(4)).eq([5, 2].map(id)),
            "a walk does not go on from the middle",
        )?;

        // One goes while a walk is there, and what is above it too.
        let mut walk = below(0);
        check(
            walk.nth(2) == Some(id(4)),
            "the third cgroup is another one",
        )?;
        memcg_offline(id(4));
        memcg_offline(id(3));
        check(
            walk.next() == Some(id(5)),
            "a walk does not go on past a removed cgroup",
        )?;
        memcg_offline(id(5));
        check(
            walk.eq([id(2)]) && below(0).eq([1, 2].map(id)),
            "a removed cgroup is still in the tree",
        )?;

        // A number that is given out again is another cgroup, and the newest one. It is not
        // given out as long as a walk is there.
        reuse(id(3), id(0))?;
        check(
            below(0).eq([1, 2, 3].map(id)) && below(1).next().is_none(),
            "a new cgroup is where the old one with its number was",
        )?;
        let mut walk = below(0);
        check(
            walk.next() == Some(id(1)),
            "the first cgroup is another one",
        )?;
        memcg_offline(id(1));
        check(
            is_walked(id(1)) && !memcg_online(id(1), id(6)),
            "a number was given out again under a walk",
        )?;
        check(
            below(0).eq([2, 3].map(id)) && walk.next() == Some(id(2)),
            "a walk does not go on from a removed cgroup",
        )?;
        check(is_left(id(1)), "a walk left a cgroup and still holds it")?;
        drop(walk);
        reuse(id(1), id(6))?;
        check(
            below(6).eq([7, 1].map(id)),
            "a new cgroup is not below its parent",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_walk_goes_through_the_tree);

/// A walk that stands at the last of many levels when all of them are removed goes on with what
/// comes after them, and lets go of each. It climbs further than it does in one step.
fn smoke_lru_walk_survives_a_deep_tree() -> TestResult {
    const LEVELS: usize = 2 * HOPS + 3;
    result((|| {
        // The top, a chain below it, and a second cgroup below the top.
        let parents: Vec<Option<usize>> = (0..=LEVELS)
            .map(|place| place.checked_sub(1))
            .chain([Some(0)])
            .collect();
        let groups = Groups::new(&parents)?;
        let last = groups.id(LEVELS + 1);
        let mut walk = Walk::below(groups.id(0));
        check(
            walk.nth(LEVELS - 1) == Some(groups.id(LEVELS)),
            "a walk does not come to the last level",
        )?;
        for place in (1..=LEVELS).rev() {
            memcg_offline(groups.id(place));
        }
        check(
            (1..=LEVELS).all(|place| is_walked(groups.id(place))),
            "a removed cgroup above a walk is not held",
        )?;
        check(
            Walk::below(groups.id(0)).eq([last]),
            "another walk meets a cgroup that is gone",
        )?;
        check(
            walk.next() == Some(last) && walk.next().is_none(),
            "a walk does not find out of a removed tree",
        )?;
        check(
            (1..=LEVELS).all(|place| is_left(groups.id(place))),
            "a removed cgroup is held after the walk left it",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_walk_survives_a_deep_tree);

/// Passes that take a part of the cgroups each go on where the last one stopped. One that began
/// before others came to the end ends there too, and a new one begins at the root. The cgroup
/// that a pass is at keeps its number.
fn smoke_lru_partial_walks_take_turns() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None, Some(0), Some(0), Some(0)])?;
        let ids = [0, 1, 2, 3].map(|place| groups.id(place));
        let pass = || Turns::new(ids[0], 0);
        let (mut first, mut second) = (pass(), pass());
        check(
            first.next() == Some(ids[0])
                && second.next() == Some(ids[1])
                && first.next() == Some(ids[2]),
            "two passes do not share their way",
        )?;
        check(
            second.next() == Some(ids[3]) && second.next().is_none(),
            "a pass does not end with the last cgroup",
        )?;
        check(first.next().is_none(), "a pass goes on into the next round")?;
        let mut third = pass();
        check(
            third.next() == Some(ids[0]) && third.next() == Some(ids[1]),
            "a new pass does not begin with the first cgroup",
        )?;
        // Where it stopped is gone.
        memcg_offline(ids[1]);
        check(
            is_walked(ids[1]),
            "a pass does not hold the cgroup it is at",
        )?;
        drop(third);
        check(
            pass().next() == Some(ids[0]),
            "a pass goes on from a removed cgroup",
        )?;
        for id in [ids[2], ids[3], ids[0]] {
            check(
                pass().next() == Some(id),
                "a pass that comes at the end meets nobody",
            )?;
        }
        Ok(())
    })())
}
kernel_test_in!("memory/lru", smoke_lru_partial_walks_take_turns);

/// The objects of a cgroup are counted for it by node, and those of one that is removed for the
/// one above it, as is what passes still have to ask for.
fn smoke_lru_objects_go_to_the_cgroup_above() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None, Some(0)])?;
        let (above, below) = (groups.id(0), groups.id(1));
        for _ in 0..3 {
            count_object(below, 0, true);
        }
        count_object(above, 0, true);
        lruvec(below, 0).deferred.store(5, Ordering::Relaxed);
        lruvec(above, 0).deferred.store(2, Ordering::Relaxed);
        check(
            (objects_of(above, 0), objects_of(below, 0)) == (1, 3),
            "an object does not count for its cgroup alone",
        )?;
        memcg_offline(below);
        count_object(below, 0, false);
        check(
            (objects_of(above, 0), objects_of(below, 0)) == (3, 0)
                && lruvec(above, 0).deferred.load(Ordering::Relaxed) == 7,
            "the objects of a removed cgroup are not those of the one above it",
        )?;
        for _ in 0..2 {
            count_object(below, 0, false);
        }
        count_object(above, 0, false);
        check(objects_of(above, 0) == 0, "an object is still counted")
    })())
}
kernel_test_in!("memory/lru", smoke_lru_objects_go_to_the_cgroup_above);

/// A folio is one entry on its list, and counts with all its pages.
fn smoke_lru_folio_counts_with_all_pages() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let folio = crate::alloc_cache_pages(2, AllocContext::KernelAboveMin)
            .map_err(|_| TestResult::Skip("no memory in one piece"))?;
        let phys = folio.start_address();
        let node = node_for_phys(phys.raw());
        let charged = charge_to(phys, id);
        let sizes = || [Lru::InactiveFile, Lru::ActiveFile].map(|lru| lruvec(id, node).size(lru));
        let new = (on_list(id, node, Lru::InactiveFile) == [phys], sizes());
        mark_accessed(phys, 4);
        mark_accessed(phys, 4);
        drain_all();
        let used = sizes();
        free_pages(folio, 2);
        charged?;
        check(new == (true, [4, 0]), "a new folio does not count as four")?;
        check(
            used == [0, 4],
            "a folio that was used did not move as a whole",
        )?;
        check(sizes() == [0, 0], "a freed folio counts")
    })())
}
kernel_test_in!("memory/lru", smoke_lru_folio_counts_with_all_pages);

/// A page that moves to another frame is on its list there, with its name, and the frame it
/// left is on none.
fn smoke_lru_moved_page_keeps_its_name() -> TestResult {
    result((|| {
        let groups = Groups::new(&[None])?;
        let id = groups.id(0);
        let pages = Pages::of_files(1, id)?;
        let from = pages.at(0);
        let name = [5 << 56, 6, 7];
        set_file_key(from, name);
        let target = crate::alloc_frame().map_err(|_| TestResult::Skip("no memory"))?;
        let to = target.start_address();
        crate::frame::transfer_frame_memcg(from, to);
        drain_all();
        let moved = isolate_page(to).map(|page| page.key);
        let left = isolate_page(from).is_some();
        free_frame(target);
        check(moved == Some(name), "the page has another name")?;
        check(!left, "the frame that the page left is on a list")?;
        check(
            lruvec(id, node_for_phys(to.raw())).size(Lru::InactiveFile) == 0,
            "the page is counted twice",
        )
    })())
}
kernel_test_in!("memory/lru", smoke_lru_moved_page_keeps_its_name);
