// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`]: a page that several have goes to another frame for all of them or for
//! none, and nobody loses anything on the way.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{AddressSpace, __test_while_moving, move_page, Effort, To, MOVING};
use crate::address_space::{
    pagemap, AddressSpaceError, ClearRefs, HoldFor, MemSizeStats, PageView, PinRefusal, Region,
    RegionPerms, UserPagePin,
};
use crate::frame::cow;
use crate::leaf::{__set_accessed_for_test, test_and_clear_accessed, walk_to_leaf};
use crate::migrate::{
    __resolve_for_test, migrate_frame_to, migrate_shared_private_page, MigrateError,
};
use crate::paging::{flags_at, translate};
use crate::vmstat::{kind_of, PageKind};
use crate::{PhysAddr, VirtAddr};

const PAGE: u64 = 0x1000;
type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

/// Run `body`. No page moves any more after it.
fn run(body: impl FnOnce() -> Check) -> TestResult {
    let result = body();
    __test_while_moving(None);
    *RACE.lock() = None;
    if let Err(result) = result {
        return result;
    }
    let left = MOVING
        .iter()
        .any(|slot| slot.load(super::Ordering::Relaxed) != 0);
    if left {
        return TestResult::Fail("a page moves still");
    }
    TestResult::Pass
}

/// An address space with a private page full of `byte` at `at`.
fn space_with(at: VirtAddr, byte: u8) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    let phys = crate::frame::alloc_user_frame()
        .map_err(|_| TestResult::Skip("frame allocator drained"))?
        .start_address();
    // SAFETY: a fresh frame of this test, through its kernel alias.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE as usize) };
    space
        .map_region(Region {
            base: at,
            len: PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        })
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok(Arc::new(space))
}

/// A fork that nobody knows of.
fn stray(parent: &AddressSpace) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    Ok(Arc::new(child))
}

/// A fork that touches nothing.
fn fork(parent: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, TestResult> {
    let child = stray(parent)?;
    AddressSpace::join_fork_family(parent, &child);
    Ok(child)
}

/// A page full of `byte` at `at`: the one who made it, a fork that has it mapped too, and one
/// that has not touched it.
fn family(at: VirtAddr, byte: u8) -> Result<[Arc<AddressSpace>; 3], TestResult> {
    let parent = space_with(at, byte)?;
    let (child, sibling) = (fork(&parent)?, fork(&parent)?);
    touch(&child, at)?;
    Ok([parent, child, sibling])
}

fn touch(space: &AddressSpace, at: VirtAddr) -> Check {
    // SAFETY: the ordinary fault path on the fixture's live root.
    unsafe { space.demand_alloc_page(at) }.map_err(|_| TestResult::Fail("a fault failed"))
}

fn frame(space: &AddressSpace, at: VirtAddr) -> PhysAddr {
    space
        .page_backing(at)
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn node_of(phys: PhysAddr) -> usize {
    // SAFETY: a live frame; the kernel provides the topology hook.
    unsafe { crate::frame::narf_phys_node(phys.raw()) }
}

/// The frame that the leaf at `at` names.
fn mapped(space: &AddressSpace, at: VirtAddr) -> Option<PhysAddr> {
    // SAFETY: the fixture's live root.
    unsafe { translate(space.root, at) }
}

/// What stands in the leaf of `at`, 0 also without a page table.
fn raw_leaf(space: &AddressSpace, at: VirtAddr) -> u64 {
    let _regions = space.regions.lock();
    // SAFETY: the region lock keeps the tables of the fixture's live root, and no CPU has it
    // loaded.
    walk_to_leaf(space.root, at).map_or(0, |slot| unsafe { slot.read_volatile() })
}

fn first_byte(phys: PhysAddr) -> u8 {
    // SAFETY: a frame that the test keeps, through the direct map.
    unsafe { *phys.kernel_ptr::<u8>() }
}

/// Move the page of `space` at `at` to another frame of its node.
fn migrate(space: &AddressSpace, at: VirtAddr) -> Result<PhysAddr, MigrateError> {
    let phys = frame(space, at);
    migrate_shared_private_page(space, at, phys, node_of(phys))
}

/// Everything about the page of `spaces` at `at` that a move may change.
#[derive(PartialEq)]
struct State {
    leaves: Vec<u64>,
    frames: Vec<PhysAddr>,
    references: u32,
    owners: usize,
    /// The cgroup that is charged for it, and what it holds.
    charge: (u32, Option<PageKind>),
    byte: u8,
}

fn state(spaces: &[Arc<AddressSpace>], at: VirtAddr) -> State {
    let phys = frame(&spaces[0], at);
    State {
        leaves: spaces.iter().map(|space| raw_leaf(space, at)).collect(),
        frames: spaces.iter().map(|space| frame(space, at)).collect(),
        references: cow::count(phys),
        owners: crate::rmap::owner_count(phys),
        charge: (crate::memcg::of_frame(phys), kind_of(phys)),
        byte: first_byte(phys),
    }
}

/// What a hook works on: address spaces, and the page of them.
type Race = (Vec<Arc<AddressSpace>>, VirtAddr);
static RACE: IrqSafeSpinLock<Option<Race>> = IrqSafeSpinLock::new(None);
/// What the hook found wrong.
static WRONG: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);
static HELD: IrqSafeSpinLock<Option<UserPagePin>> = IrqSafeSpinLock::new(None);

/// Have `hook` run once while the page of `spaces` at `at` moves.
fn while_moving(spaces: &[Arc<AddressSpace>], at: VirtAddr, hook: fn()) {
    *RACE.lock() = Some((spaces.to_vec(), at));
    *WRONG.lock() = None;
    __test_while_moving(Some(hook));
}

fn race() -> Option<Race> {
    RACE.lock().take()
}

/// Whether the hook ran and found nothing wrong.
fn ran() -> Check {
    check(RACE.lock().is_none(), "nothing ran while the page moved")?;
    WRONG
        .lock()
        .take()
        .map_or(Ok(()), |why| Err(TestResult::Fail(why)))
}

/// Everybody goes to the new frame with what the leaves say of the use of the page, and none of
/// them may write there without asking.
fn smoke_move_shared_page_for_all() -> TestResult {
    run(|| {
        let at = VirtAddr::new(0x0000_0080_3600_0000);
        let spaces = family(at, 0x81)?;
        let [parent, child, sibling] = &spaces;
        for space in [parent, child] {
            // SAFETY: the fixture's live root.
            unsafe { test_and_clear_accessed(space.root, at) };
        }
        // SAFETY: as above.
        unsafe { __set_accessed_for_test(child.root, at) };
        let before = state(&spaces, at);
        let old = before.frames[0];
        // The one without a leaf asks.
        let new = migrate(sibling, at).map_err(|_| TestResult::Fail("the page did not move"))?;
        check(new != old, "it is where it was")?;
        let after = state(&spaces, at);
        check(after.frames == [new; 3], "it did not move for all of them")?;
        check(
            mapped(parent, at) == Some(new) && mapped(child, at) == Some(new),
            "a leaf shows another frame",
        )?;
        check(after.leaves[2] == 0, "one got a leaf that had none")?;
        check(
            after.references == 3 && after.owners == 2 && after.byte == 0x81,
            "the references, the owners or the contents did not go along",
        )?;
        check(
            after.charge == before.charge && kind_of(old).is_none(),
            "the charge did not go along",
        )?;
        check(
            cow::count(old) == 0 && crate::rmap::owner_count(old) == 0,
            "the old frame is in use",
        )?;
        for (space, used) in [(parent, false), (child, true)] {
            // SAFETY: the fixture's live root.
            let (flags, accessed) = unsafe {
                (
                    flags_at(space.root, at),
                    test_and_clear_accessed(space.root, at),
                )
            };
            check(
                flags.is_some_and(|flags| !flags.may_write()),
                "a shared page can be written to",
            )?;
            check(accessed == Some(used), "whether it was used is forgotten")?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_for_all);

/// One of those who have the page cannot come: it is in no family and no process has it, or it
/// changes its mappings just now. Then the page stays for all of them just as it was, and
/// moves for all once that has changed.
fn smoke_move_shared_page_stays_for_all() -> TestResult {
    run(|| {
        let at = VirtAddr::new(0x0000_0080_3610_0000);
        let parent = space_with(at, 0x82)?;
        let stray = stray(&parent)?;
        touch(&stray, at)?;
        let spaces = [parent, stray];
        let [parent, stray] = &spaces;
        let before = state(&spaces, at);
        check(before.owners == 2, "not two owners")?;
        check(
            migrate(parent, at) == Err(MigrateError::NoAddressSpace),
            "it moved without the one whom nobody knows",
        )?;
        check(state(&spaces, at) == before, "it is not as it was")?;
        __resolve_for_test(stray);
        {
            let _quiesced = stray.quiesce_swap();
            check(
                migrate(parent, at) == Err(MigrateError::Raced),
                "it moved from under a change of the mapping",
            )?;
            check(state(&spaces, at) == before, "it is not as it was then")?;
        }
        let new = migrate(parent, at).map_err(|_| TestResult::Fail("the page did not move"))?;
        check(
            state(&spaces, at).frames == [new; 2],
            "it did not move for both",
        )?;
        check(
            kind_of(new) == Some(PageKind::Anon),
            "it does not count as anonymous memory",
        )
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_stays_for_all);

/// Somebody gets hold of the frame after every leaf was taken out. The page goes back to all of
/// them, with the very leaves that it had.
fn smoke_move_shared_page_goes_back_to_all() -> TestResult {
    fn hold() {
        let Some((spaces, at)) = race() else {
            return;
        };
        if spaces.iter().any(|space| mapped(space, at).is_some()) {
            *WRONG.lock() = Some("a leaf was left while the page moved");
        }
        // SAFETY: the fixture has the frame mapped, and keeps it.
        *HELD.lock() = Some(unsafe { UserPagePin::retain_ram(frame(&spaces[0], at)) });
    }

    run(|| {
        let at = VirtAddr::new(0x0000_0080_3620_0000);
        let spaces = family(at, 0x83)?;
        // SAFETY: the fixture's live root.
        unsafe { __set_accessed_for_test(spaces[1].root, at) };
        let before = state(&spaces, at);
        while_moving(&spaces, at, hold);
        let moved = migrate(&spaces[0], at);
        let held = HELD.lock().take();
        ran()?;
        check(held.is_some(), "nobody held the frame")?;
        // The second try found the pin.
        check(moved == Err(MigrateError::Pinned), "it moved all the same")?;
        drop(held);
        check(state(&spaces, at) == before, "it is not as it was")?;
        check(migrate(&spaces[0], at).is_ok(), "it does not move any more")
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_goes_back_to_all);

/// While a page moves nobody maps, pins, copies, swaps out or frees it, forks it or moves it to
/// yet another frame. What cannot sleep is told so.
fn smoke_move_shared_page_keeps_others_away() -> TestResult {
    fn try_everything() {
        let Some((spaces, at)) = race() else {
            return;
        };
        let old = frame(&spaces[0], at);
        let wrong = |why| *WRONG.lock() = Some(why);
        for space in &spaces {
            for hold in [HoldFor::Get, HoldFor::Read] {
                if !matches!(space.pin_page(at, hold), Err(PinRefusal::Moving)) {
                    wrong("a page that moves was pinned");
                }
            }
            // SAFETY: the fixture's live root, here and below.
            if unsafe { space.cow_split_mode(at, true) } != Err(AddressSpaceError::InSwap) {
                wrong("a page that moves was copied for a write");
            }
            // SAFETY: as above.
            if unsafe { space.remap_page(at) } != Err(AddressSpaceError::InSwap)
                || mapped(space, at).is_some()
            {
                wrong("a page that moves was mapped");
            }
            // SAFETY: as above.
            let _ = unsafe { space.materialize() };
            if mapped(space, at).is_some() {
                wrong("a page that moves was mapped with the rest");
            }
            // SAFETY: as above.
            let swapped = unsafe { space.swap_out_private_batch(at, 1) };
            if matches!(swapped, Ok(pages) if pages != 0) {
                wrong("a page that moves went to swap");
            }
            if space.reap_anonymous_owned() != crate::oom::ReapOutcome::Blocked {
                wrong("a page that moves was freed");
            }
            let reads = RegionPerms::READ;
            if space.mprotect_range(at, PAGE, reads) != Err(AddressSpaceError::NotImplemented) {
                wrong("the protection of a page that moves was changed");
            }
            // SAFETY: as above.
            if unsafe { space.clone_for_fork() }.is_ok() {
                wrong("a page that moves was given to a child");
            }
        }
        let seen = Some((&*spaces[0], at));
        let again = move_page(old, To::Node(node_of(old)), seen, Effort::FAULT);
        if again != Err(MigrateError::Raced) {
            wrong("a page moves to two frames");
        }
    }

    run(|| {
        let at = VirtAddr::new(0x0000_0080_3630_0000);
        let spaces = family(at, 0x84)?;
        while_moving(&spaces, at, try_everything);
        let moved = migrate(&spaces[0], at);
        ran()?;
        let new = moved.map_err(|_| TestResult::Fail("the page did not move"))?;
        let after = state(&spaces, at);
        check(after.frames == [new; 3], "it did not move for all of them")?;
        check(
            after.references == 3 && after.owners == 2 && after.byte == 0x84,
            "something came of what was refused",
        )?;
        // Nothing keeps them away any more.
        for space in &spaces {
            let pin = space.pin_user_page(at);
            check(
                pin.is_some_and(|pin| first_byte(pin.phys()) == 0x84),
                "the page cannot be pinned any more",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_keeps_others_away);

/// Take the page out of the mappings of the last two address spaces of the race, as the
/// truncation of its file does.
fn truncate() {
    let Some((spaces, at)) = race() else {
        return;
    };
    for space in &spaces[1..] {
        let zapped = space.with_vma_transaction(|| {
            // SAFETY: the VMA transaction is held, and the mapping is private.
            unsafe { space.zap_mapping_range_locked_for_syscall_with_shared(at, PAGE, false) }
        });
        if zapped.is_err() || frame(space, at).raw() != 0 || raw_leaf(space, at) != 0 {
            *WRONG.lock() = Some("the page is there still for one that lost its file");
        }
    }
}

/// [`truncate`], and somebody gets hold of the frame.
fn truncate_and_hold() {
    let old = RACE
        .lock()
        .as_ref()
        .map(|(spaces, at)| frame(&spaces[0], *at));
    truncate();
    if let Some(old) = old {
        // SAFETY: the mover keeps the frame, and then the first address space.
        *HELD.lock() = Some(unsafe { UserPagePin::retain_ram(old) });
    }
}

/// The file of a private mapping is truncated while the page moves. Those who lost it have
/// neither the page nor anything in its place, also if the page stays where it was, and
/// the next access brings a new one.
fn smoke_move_shared_page_of_a_truncated_file() -> TestResult {
    run(|| {
        let at = VirtAddr::new(0x0000_0080_3640_0000);
        for (hook, moves) in [(truncate as fn(), true), (truncate_and_hold as fn(), false)] {
            let spaces = family(at, 0x85)?;
            let old = frame(&spaces[0], at);
            while_moving(&spaces, at, hook);
            let moved = migrate(&spaces[0], at);
            drop(HELD.lock().take());
            ran()?;
            check(moved.is_ok() == moves, "it moved, or did not")?;
            let left = frame(&spaces[0], at);
            check(left == moved.unwrap_or(old), "it is somewhere else")?;
            check(mapped(&spaces[0], at) == Some(left), "it has no leaf")?;
            check(
                cow::count(left) <= 1 && crate::rmap::owner_count(left) == 1,
                "who lost the page counts still",
            )?;
            check(
                left == old || (cow::count(old) == 0 && crate::rmap::owner_count(old) == 0),
                "the old frame is in use",
            )?;
            check(first_byte(left) == 0x85, "the contents")?;
            for space in &spaces[1..] {
                check(frame(space, at).raw() == 0, "the page came back")?;
                touch(space, at)?;
                let new = frame(space, at);
                check(
                    new != left && mapped(space, at) == Some(new) && first_byte(new) == 0,
                    "the next access brings no new page",
                )?;
            }
        }
        Ok(())
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_of_a_truncated_file);

/// What `/proc/<pid>/pagemap` says of the page at `at`, but for its frame, and its frame.
fn shown(space: &AddressSpace, at: VirtAddr) -> (u64, u64) {
    let mut view = [PageView::default()];
    space.page_views(at, &mut view);
    let entry = pagemap::entry(&view[0], true);
    (entry & !pagemap::PFRAME_MASK, entry & pagemap::PFRAME_MASK)
}

/// `/proc/<pid>/pagemap` and `smaps` show a page that moves as Linux does: as an entry of swap
/// that names its frame, in memory nevertheless, and maybe shared, also for one that has not
/// touched it. Whether it was written to stays known, and can be asked for anew just then.
fn smoke_move_shared_page_shows_in_pagemap() -> TestResult {
    /// Only there are writes tracked.
    const TRACKED: u64 = if cfg!(target_arch = "x86_64") {
        pagemap::SOFT_DIRTY
    } else {
        0
    };

    fn look() {
        let Some((spaces, at)) = race() else {
            return;
        };
        let wrong = |why| *WRONG.lock() = Some(why);
        let number = pagemap::MIGRATION_READ | (frame(&spaces[0], at).raw() / PAGE) << 5;
        if shown(&spaces[0], at) != (pagemap::SWAP, number)
            || shown(&spaces[1], at) != (pagemap::SWAP | TRACKED, number)
            || shown(&spaces[2], at) != (pagemap::SWAP | TRACKED, number)
        {
            wrong("it does not show as a page that moves");
        }
        for region in spaces[1].regions_metadata_snapshot() {
            let stats = spaces[1].mem_size_stats(&region);
            if stats.resident != PAGE
                || stats.shared_dirty != PAGE
                || stats.anonymous != PAGE
                || stats.pss != PAGE << MemSizeStats::PSS_SHIFT
                || stats.swap != 0
            {
                wrong("it does not count as in memory");
            }
        }
        spaces[1].clear_refs(ClearRefs::SoftDirty);
        if shown(&spaces[1], at) != (pagemap::SWAP, number) {
            wrong("it counts as written to still");
        }
    }

    run(|| {
        let at = VirtAddr::new(0x0000_0080_3680_0000);
        let spaces = family(at, 0x88)?;
        spaces[0].clear_refs(ClearRefs::SoftDirty);
        let old = frame(&spaces[0], at).raw() / PAGE;
        check(
            shown(&spaces[0], at) == (pagemap::PRESENT, old)
                && shown(&spaces[1], at) == (pagemap::PRESENT | TRACKED, old)
                && shown(&spaces[2], at) == (pagemap::PRESENT | TRACKED, old),
            "it does not show before it moves",
        )?;
        while_moving(&spaces, at, look);
        let new = migrate(&spaces[0], at).map_err(|_| TestResult::Fail("it did not move"))?;
        ran()?;
        for space in &spaces[..2] {
            check(
                shown(space, at) == (pagemap::PRESENT, new.raw() / PAGE),
                "it does not show in its new frame, or as written to",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_shows_in_pagemap);

/// A page of several goes to the very frame that the caller has for it, and that is the
/// caller's still if the page stays.
fn smoke_move_shared_page_to_a_given_frame() -> TestResult {
    run(|| {
        let at = VirtAddr::new(0x0000_0080_3650_0000);
        let spaces = family(at, 0x86)?;
        for space in &spaces {
            __resolve_for_test(space);
            space.scheduler_attach_user_task();
        }
        let result = (|| {
            let old = frame(&spaces[0], at);
            let given = crate::frame::alloc_pages_on(node_of(old), 0)
                .map_err(|_| TestResult::Skip("frame allocator drained"))?
                .start_address();
            // SAFETY: the fixture has the frame mapped, and keeps it.
            let pin = unsafe { UserPagePin::retain_ram(old) };
            let before = state(&spaces, at);
            check(
                migrate_frame_to(old, given) == Err(MigrateError::Pinned),
                "a pinned page moved",
            )?;
            check(
                state(&spaces, at) == before && cow::count(given) == 0,
                "a page that stays is not as it was, or neither is the frame",
            )?;
            drop(pin);
            check(migrate_frame_to(old, given).is_ok(), "it did not move")?;
            let after = state(&spaces, at);
            check(after.frames == [given; 3], "it is not where it was to go")?;
            check(
                after.references == 3 && after.owners == 2 && after.byte == 0x86,
                "the references, the owners or the contents did not go along",
            )
        })();
        for space in &spaces {
            space.scheduler_detach_user_task();
        }
        result
    })
}
kernel_test_in!("memory/migrate", smoke_move_shared_page_to_a_given_frame);

/// One address space has a page at two addresses, and both move at once.
fn smoke_move_page_that_one_has_twice() -> TestResult {
    run(|| {
        let from = VirtAddr::new(0x0000_0080_3660_0000);
        let to = VirtAddr::new(0x0000_0080_3670_0000);
        let one = space_with(from, 0x87)?;
        let phys = frame(&one, from);
        cow::inc_ref(phys);
        let region = Region {
            base: to,
            len: PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::COW,
            phys: alloc::vec![phys].into(),
        };
        one.map_region(region)
            .map_err(|_| TestResult::Fail("the second mapping"))?;
        touch(&one, to)?;
        check(crate::rmap::owner_count(phys) == 2, "not two owners")?;
        let new = migrate(&one, to).map_err(|_| TestResult::Fail("the page did not move"))?;
        for at in [from, to] {
            check(
                frame(&one, at) == new && mapped(&one, at) == Some(new),
                "it moved at one address",
            )?;
        }
        check(
            new != phys && cow::count(new) == 2 && cow::count(phys) == 0,
            "the references did not go along",
        )
    })
}
kernel_test_in!("memory/migrate", smoke_move_page_that_one_has_twice);
