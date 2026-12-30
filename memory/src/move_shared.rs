// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/migrate.c (`migrate_folio_unmap`, `__folio_migrate_mapping`,
// `remove_migration_ptes`), mm/rmap.c (`try_to_migrate`).

//! Moves a private page to another frame for all who have it, or for nobody.
//!
//! After a fork, or because KSM merged it, a page has several holders: private mappings, with a
//! leaf or, as fork leaves them, without. A move goes in these steps:
//!
//! 1. The holders are written down ([`Found`]): the owners in the reverse map, and those that
//!    [`super::fork_family`] finds. They have to be as many as the references of the frame.
//! 2. The frame is named in [`MOVING`], every holder's address space registers with its
//!    `vma_lock`, and each holder is marked under its region lock
//!    ([`AddressSpace::begin_move`]). From there on none of them changes and no other comes:
//!    whoever would write to the page through the kernel, pin, copy, merge, swap out or drop it,
//!    or make a leaf for it, finds the mark ([`super::RegionTable::moving_at`]) and waits, tries
//!    later or leaves the page alone. Fork, munmap, mremap, mprotect and the others that change
//!    mappings wait for the registration to end. If the references are still as many as the
//!    holders, those are all (`folio_ref_freeze`).
//! 3. The leaves are taken out, each CPU forgets them, and then the page is copied, once.
//! 4. The new frame gets a reference for each holder, the owners, the charge and the slot in
//!    the swap cache. Nothing in this step can fail.
//! 5. Every holder gets the new frame, and a leaf like its old one if it had one, under its
//!    region lock, with the mark taken back.
//!
//! What fails before step 4 puts the old leaves back, and the page is where it was for
//! everybody, with the same references, owners and charge.
//!
//! The truncation of a file cannot wait. It takes a marked page out of its mapping, and leaves
//! the reference and the owner to the mover, who drops them in step 5.
//!
//! Lock order: the lock of a merged page ([`crate::ksm_pages::try_lock`]), then one region lock
//! at a time, and under that the locks of the page tables and of the reverse map. Nothing is
//! allocated under a region lock.

#[cfg(feature = "kernel-test")]
#[path = "move_shared_tests.rs"]
mod tests;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::fork_family;
use super::{vma_lock, AddressSpace, LateUser, RegionPerms};
use crate::frame::{cow, PhysFrame};
use crate::leaf::{put_moving_leaf, take_moving_leaf};
use crate::migrate::MigrateError;
use crate::move_room::{Lists, Room};
use crate::paging::{translate, PageTableEntry};
use crate::rmap::{self, Owner};
use crate::{PhysAddr, VirtAddr};

/// How many pages can move at the same time. One more has to be tried again.
const MOVES: usize = u32::BITS as usize;

/// The frames that pages move from now, 0 for none.
static MOVING: [AtomicU64; MOVES] = [const { AtomicU64::new(0) }; MOVES];

/// An entry in [`MOVING`].
#[derive(Debug)]
struct Claim(usize);

impl Claim {
    /// Name `phys`. `None` if another move does, or all entries are in use.
    fn of(phys: PhysAddr) -> Option<Self> {
        let free = |slot: &AtomicU64| {
            slot.compare_exchange(0, phys.raw(), Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
        };
        let claim = Self(MOVING.iter().position(free)?);
        // Of two that name the same page at once, at least one sees the other.
        let mut others = MOVING.iter().enumerate().filter(|(at, _)| *at != claim.0);
        let alone = others.all(|(_, slot)| slot.load(Ordering::SeqCst) != phys.raw());
        alone.then_some(claim)
    }

    /// The mark of its holders, in `RegionTable::moving`.
    fn mark(&self) -> u32 {
        1 << self.0
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        MOVING[self.0].store(0, Ordering::Release);
    }
}

/// Whether the page in `phys` is one of those that `marks` of a region table stand for. The
/// region lock is held, so none of them ends meanwhile.
#[inline]
pub(super) fn is_marked(marks: u32, phys: PhysAddr) -> bool {
    marks != 0
        && (MOVING.iter().enumerate())
            .any(|(at, slot)| marks & (1 << at) != 0 && slot.load(Ordering::Relaxed) == phys.raw())
}

/// Where a page moves to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum To {
    /// A new frame of this node.
    Node(usize),
    /// This frame, which the caller has. It is the page's if the move succeeds, and still the
    /// caller's if not.
    Frame(PhysAddr),
}

/// What is done for a move.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Effort<'a> {
    /// How many address spaces, and addresses in them, are asked at most for the page.
    pub(crate) asks: usize,
    /// How often it is tried while others are at work on the page.
    pub(crate) tries: u32,
    /// The caller is a task that may sleep, and does between two tries.
    pub(crate) waits: bool,
    /// It is for compaction, which runs in the middle of anything: with memory for its lists if
    /// there is some, and for programs that live.
    pub(crate) compacts: bool,
    pub(crate) room: Option<&'a Room>,
}

impl<'a> Effort<'a> {
    /// For a system call (`NR_MAX_MIGRATE_PAGES_RETRY`).
    pub(crate) const CALL: Self = Self {
        asks: fork_family::ASK_DIRECT,
        tries: 10,
        waits: true,
        compacts: false,
        room: None,
    };

    /// For a page fault, which asks `asks` times at most and does not keep the program for long
    /// (`NR_MAX_MIGRATE_ASYNC_RETRY`).
    pub(crate) const fn fault(asks: usize) -> Self {
        Self {
            asks,
            tries: 3,
            waits: false,
            ..Self::CALL
        }
    }

    /// For compaction, with the memory in `room`.
    pub(crate) const fn compaction(room: Option<&'a Room>) -> Self {
        Self {
            asks: fork_family::ASK_DIRECT,
            tries: 3,
            waits: false,
            compacts: true,
            room,
        }
    }
}

/// An address space that has the page, kept while that moves.
#[derive(Debug)]
enum Kept<'s> {
    /// The caller keeps it.
    Seen(&'s AddressSpace),
    /// It does not exit meanwhile.
    User(LateUser),
    /// It has no user, as one that a fork is making.
    Space(Arc<AddressSpace>),
}

impl Kept<'_> {
    /// Keep what `find` gives, for compaction only if a program uses it.
    fn of(find: impl FnOnce() -> Option<Arc<AddressSpace>>, compacts: bool) -> Option<Self> {
        if compacts {
            return LateUser::take_ready(find).map(Self::User);
        }
        let space = find()?;
        Some(match LateUser::of(&space) {
            Some(user) => Self::User(user),
            None => Self::Space(space),
        })
    }
}

impl core::ops::Deref for Kept<'_> {
    type Target = AddressSpace;

    fn deref(&self) -> &AddressSpace {
        match self {
            Self::Seen(space) => space,
            Self::User(user) => user,
            Self::Space(space) => space,
        }
    }
}

/// A private mapping that has the page.
#[derive(Clone, Copy, Debug)]
struct Holder {
    root: u64,
    va: u64,
    /// The leaf that was taken out, 0 for none.
    leaf: u64,
    /// Its address space among those kept, or [`Self::UNKNOWN`].
    space: u32,
}

impl Holder {
    const UNKNOWN: u32 = u32::MAX;

    fn at(owner: Owner) -> Self {
        Self {
            root: owner.root.as_u64(),
            va: owner.va.as_u64(),
            leaf: 0,
            space: Self::UNKNOWN,
        }
    }

    fn place(&self) -> (u64, u64) {
        (self.root, self.va)
    }

    fn virt(&self) -> VirtAddr {
        VirtAddr::new(self.va)
    }

    fn in_same_space(&self, other: &Self) -> bool {
        self.space == other.space
    }
}

/// Who has a page.
struct Found<'a, 's> {
    lists: Lists<'a>,
    compacts: bool,
    /// How often an address space may still be asked for the page.
    asks: usize,
    /// Somebody who has the page, and at which address.
    seen: Option<(&'s AddressSpace, VirtAddr)>,
    spaces: Vec<Kept<'s>, Lists<'a>>,
    /// The first ones, by [`Holder::place`], are those that were known from the beginning.
    holders: Vec<Holder, Lists<'a>>,
    known: usize,
}

impl<'a, 's> Found<'a, 's> {
    fn new(effort: &Effort<'a>, seen: Option<(&'s AddressSpace, VirtAddr)>) -> Self {
        let lists = Lists(effort.room);
        Self {
            lists,
            compacts: effort.compacts,
            asks: effort.asks,
            seen,
            spaces: Vec::new_in(lists),
            holders: Vec::new_in(lists),
            known: 0,
        }
    }

    /// Find all holders of the page in `src` (`rmap_walk`), each once.
    ///
    /// Those are the owners in the reverse map, the one that was seen, and whoever has it without
    /// a leaf, in the fork families of these and where the page itself or ksmd says that it may
    /// be. If they are not as many as the references of the frame, somebody has it who is not
    /// known, and it cannot move.
    fn all_of(&mut self, src: PhysAddr) -> Result<(), MigrateError> {
        let references = cow::count_beside_cache(src).max(1) as usize;
        let owners = rmap::owner_count(src);
        if owners > references || references - owners > self.asks {
            return Err(MigrateError::Raced);
        }
        // A program decides how many there are, so there may be no memory for it.
        let fits = self.holders.try_reserve_exact(references + 1).is_ok()
            && self.spaces.try_reserve_exact(references).is_ok()
            && rmap::owners_into(src, &mut self.holders, Holder::at);
        if !fits {
            return Err(MigrateError::Failed);
        }
        self.holders.sort_unstable_by_key(Holder::place);
        if let Some((space, va)) = self.seen {
            let seen = Holder::at(Owner {
                root: space.root,
                va,
            });
            if let Err(at) = (self.holders).binary_search_by_key(&seen.place(), Holder::place) {
                self.holders.insert(at, seen);
            }
        }
        self.known = self.holders.len();
        if self.known > references {
            return Err(MigrateError::Raced);
        }
        self.keep_known()?;
        if self.known < references {
            self.look_for_others(src, references);
        }
        if self.holders.len() != references {
            // Pages that were unmapped, and wait for a flush, have their reference still.
            for space in &self.spaces {
                space.flush_deferred();
            }
            return Err(MigrateError::Raced);
        }
        // Those of one address space beside each other.
        self.holders
            .sort_unstable_by_key(|holder| (holder.space, holder.va));
        Ok(())
    }

    /// Keep `space` for the known holders in it, if they have none yet. Whether there are some.
    /// If not, it is let go of.
    fn keep(&mut self, space: Kept<'s>) -> bool {
        let root = space.root.as_u64();
        let index = self.spaces.len() as u32;
        let known = &mut self.holders[..self.known];
        let first = known.partition_point(|holder| holder.root < root);
        let mut there = false;
        for holder in known[first..].iter_mut() {
            if holder.root != root || holder.space != Holder::UNKNOWN {
                break;
            }
            holder.space = index;
            there = true;
        }
        if there {
            self.spaces.push(space);
        }
        there
    }

    /// Keep the address spaces of the known holders.
    fn keep_known(&mut self) -> Result<(), MigrateError> {
        let mut last = 0;
        if let Some((space, _)) = self.seen {
            self.keep(Kept::Seen(space));
            last = space.fork_family();
            self.keep_family(last);
        }
        for index in 0..self.known {
            if self.holders[index].space == Holder::UNKNOWN {
                let root = PhysAddr::new(self.holders[index].root);
                let find = || crate::migrate::resolve_address_space(root);
                let space = Kept::of(find, self.compacts).ok_or(MigrateError::NoAddressSpace)?;
                let family = space.fork_family();
                if !self.keep(space) {
                    return Err(MigrateError::NoAddressSpace);
                }
                if family != last {
                    last = family;
                    self.keep_family(family);
                }
            }
            // The frame of a shared mapping is somebody else's, who does not count references,
            // so it stays where it is for a private mapping of it too.
            let holder = self.holders[index];
            if self.spaces[holder.space as usize].is_shared_at(holder.va) {
                return Err(MigrateError::Failed);
            }
        }
        Ok(())
    }

    /// Keep the known holders of `family`. Mostly that is all of them, so that they need not
    /// be looked for one by one among all tasks.
    fn keep_family(&mut self, family: u64) {
        /// Members that are looked at for each holder that is missing, and at least.
        const LOOK: usize = 4;
        const LEAST: usize = 64;

        let known = self.holders[..self.known].iter();
        let missing = known.filter(|holder| holder.space == Holder::UNKNOWN);
        let missing = missing.count();
        if family == 0 || missing == 0 {
            return;
        }
        let most = missing.saturating_mul(LOOK).max(LEAST).min(self.asks);
        let compacts = self.compacts;
        fork_family::for_each_member(family, most, |space| {
            if let Some(space) = Kept::of(|| space.upgrade(), compacts) {
                self.keep(space);
            }
        });
    }

    /// Look for those that have the page in `src` without an owner in the reverse map, until
    /// there are as many holders as `references`.
    #[inline(never)]
    fn look_for_others(&mut self, src: PhysAddr, references: usize) {
        let mut last = None;
        let known = self.holders.iter().filter_map(|holder| {
            let place = (self.spaces[holder.space as usize].fork_family(), holder.va);
            // Pages of a family are mostly at one address.
            (last.replace(place) != Some(place)).then_some((place.0, VirtAddr::new(place.1)))
        });
        let (places, asked) = fork_family::places_in(src, known, self.asks, self.lists);
        self.asks = self.asks.saturating_sub(asked);
        for (family, places) in fork_family::by_family(&places) {
            if self.holders.len() >= references {
                break;
            }
            let (most, compacts) = (self.asks, self.compacts);
            fork_family::for_each_member(family, most, |space| {
                if self.holders.len() < references {
                    if let Some(space) = Kept::of(|| space.upgrade(), compacts) {
                        self.look_in(space, places, src, references);
                    }
                }
            });
        }
    }

    /// Whether `space`, one that was not asked yet, has the page in `src` at one of `places`.
    fn look_in(
        &mut self,
        space: Kept<'s>,
        places: &[(u64, u64)],
        src: PhysAddr,
        references: usize,
    ) {
        let root = space.root.as_u64();
        let known = &self.holders[..self.known];
        let first = known.partition_point(|holder| holder.root < root);
        let before = (known.get(first)).filter(|holder| holder.root == root);
        let is_new = before.is_none();
        let index = before.map_or(self.spaces.len() as u32, |holder| holder.space);
        let mut found = false;
        for &(_, va) in places {
            // What was reserved is enough for these.
            if self.holders.len() == references || self.asks == 0 {
                break;
            }
            self.asks -= 1;
            let known = &self.holders[..self.known];
            if known
                .binary_search_by_key(&(root, va), Holder::place)
                .is_err()
                && space.has_private_page(va, src)
            {
                self.holders.push(Holder {
                    root,
                    va,
                    leaf: 0,
                    space: index,
                });
                found = true;
            }
        }
        if found && is_new {
            self.spaces.push(space);
        }
    }
}

impl AddressSpace {
    /// Whether the page at `va` belongs to a shared mapping.
    fn is_shared_at(&self, va: u64) -> bool {
        let table = self.regions.lock();
        let region = table.containing(va);
        region.is_some_and(|region| region.perms.contains(RegionPerms::SHARED))
    }

    /// Mark the pages of `holders`, all that this address space has of `phys`, if each of them
    /// is there and nobody is at work on it. Otherwise none is marked.
    fn begin_move(&self, holders: &[Holder], phys: PhysAddr, mark: u32) -> bool {
        if self.root.as_u64() == 0 {
            return false;
        }
        let mut table = self.regions.lock();
        let ready = |holder: &Holder| {
            let va = holder.va;
            let there = table.containing(va).is_some_and(|region| {
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                !region.perms.contains(RegionPerms::SHARED) && region.phys.get(index) == Some(&phys)
            });
            there
                && !table.swap_pages.contains_key(&va)
                && !table.cow_pages.contains_key(&va)
                // SAFETY: the region lock keeps the tables of this live root.
                && unsafe { translate(self.root, holder.virt()) }.is_none_or(|leaf| leaf == phys)
        };
        if !holders.iter().all(ready) {
            return false;
        }
        table.moving |= mark;
        true
    }

    /// Take out the leaves of `holders`, whose pages are marked, and have every CPU forget them
    /// before the region lock goes (`try_to_migrate_one`).
    fn take_leaves(&self, holders: &mut [Holder], phys: PhysAddr) {
        let _table = self.regions.lock();
        for holder in holders {
            // SAFETY: the region lock keeps the tables of this live root.
            let leaf = unsafe { take_moving_leaf(self.root, holder.virt(), phys) };
            let Some(leaf) = leaf else {
                continue;
            };
            holder.leaf = leaf.raw();
            // Not only for a CPU that runs this program now.
            #[cfg(target_arch = "x86_64")]
            self.flush_range_all_cpus(holder.virt(), 1);
            #[cfg(target_arch = "aarch64")]
            crate::paging::forget_unmapped(core::iter::once(holder.virt()));
        }
    }

    /// The pages of `holders`, which are marked, lie in `to` from now on (`remove_migration_pte`).
    /// They have the leaves that they had, for `to`, or the very same if that is `from`. The mark
    /// goes. Returns how many of them are gone, because their file was truncated
    /// ([`Self::leave_to_mover`]). They have no owner in the reverse map any more, and the caller
    /// has their references.
    fn end_move(&self, holders: &[Holder], from: PhysAddr, to: PhysAddr, mark: u32) -> usize {
        let mut gone = 0;
        let mut table = self.regions.lock();
        for holder in holders {
            let region = table.containing_backing_mut(holder.va);
            let there = region.and_then(|region| {
                let index = ((holder.va - region.base.as_u64()) >> 12) as usize;
                (region.phys.get(index) == Some(&from)).then_some((region, index))
            });
            let Some((region, index)) = there else {
                rmap::remove_without_shrink(to, self.root, holder.virt());
                gone += 1;
                continue;
            };
            let mut leaf = PageTableEntry::from_raw(holder.leaf);
            if from != to {
                self.notify_invalidate(
                    holder.va,
                    holder.va + 4096,
                    crate::mmu_notifier::MmuNotifierEvent::Migrate,
                );
                region.store_backing(index, to);
                leaf = leaf.moved_to(to);
            }
            if holder.leaf != 0 {
                // SAFETY: the region lock keeps the tables of this live root, and the mapping has
                // the page in `to`.
                let put = unsafe { put_moving_leaf(self.root, holder.virt(), Some(leaf)) };
                debug_assert!(put, "somebody changed the leaf of a page that moves");
            }
        }
        table.moving &= !mark;
        gone
    }

    /// [`Self::wait_while_evicted`] for the page at `va`, which moves.
    pub(super) fn wait_while_moving(&self, va: VirtAddr) -> bool {
        self.wait_while_evicted(va.as_u64() & !0xFFF)
    }

    /// The file of the marked private page at `va` is truncated, and its mapping lets go of it
    /// under the region lock, which the caller holds. The page has no leaf from now on, nor
    /// anything in its place (`zap_nonpresent_ptes`). Its reference and its owner in the reverse
    /// map are left to the mover.
    pub(super) fn leave_to_mover(&self, va: VirtAddr) {
        // SAFETY: the region lock keeps the tables of this live root. If the mover has not taken
        // the leaf out yet, the caller has, and there is nothing to do.
        unsafe { put_moving_leaf(self.root, va, None) };
    }
}

/// Move the page in `src` for all who have it (`migrate_pages` for one folio), and return where it
/// is. `seen` is somebody who has it, and the address. If one of the holders cannot come, or is
/// not found, the page stays for all of them.
///
/// The caller holds no lock that spins. An address space that ended meanwhile may go here, except
/// for compaction.
///
/// A pinned page stays: a device would go on writing to a frame that no mapping shows. The pin
/// is looked for once all holders are marked, and none can take one from there on
/// (`folio_maybe_dma_pinned` in `try_to_migrate_one`). The zero page is KSM's, and stays too.
pub(crate) fn move_page(
    src: PhysAddr,
    to: To,
    seen: Option<(&AddressSpace, VirtAddr)>,
    effort: Effort<'_>,
) -> Result<PhysAddr, MigrateError> {
    let mut tries = 1;
    loop {
        let moved = try_to_move(src, to, seen, &effort);
        let again = matches!(
            moved,
            Err(MigrateError::Raced | MigrateError::NoAddressSpace)
        );
        if !again || tries >= effort.tries {
            return moved;
        }
        if effort.waits {
            vma_lock::pause(tries);
        }
        tries += 1;
    }
}

/// [`move_page`] once.
#[inline(never)]
fn try_to_move(
    src: PhysAddr,
    to: To,
    seen: Option<(&AddressSpace, VirtAddr)>,
    effort: &Effort<'_>,
) -> Result<PhysAddr, MigrateError> {
    if cow::is_pinned(src) || crate::ksm::is_zero_page(src) {
        return Err(MigrateError::Pinned);
    }
    // ksmd finds a page that it merged by its frame. While this has it locked ksmd maps it
    // nowhere else, and a reference that ksmd has already counts below.
    let Some(_ksm) = crate::ksm_pages::try_lock(src) else {
        return Err(MigrateError::Raced);
    };
    let mut found = Found::new(effort, seen);
    found.all_of(src)?;
    let dst = match to {
        To::Frame(dst) => dst,
        To::Node(node) => crate::frame::alloc_user_frame_on_strict(node)
            .map_err(|_| MigrateError::Failed)?
            .start_address(),
    };
    let moved = carry(&found.spaces, &mut found.holders, (src, dst), found.lists);
    // The reference that the frame came with: each holder has one of its own by now.
    if moved.is_ok() || matches!(to, To::Node(_)) {
        crate::frame::free_frame(PhysFrame::new(dst));
    }
    moved.map(|()| dst)
}

/// Move the page of `holders`, whose address spaces are `spaces`, from the first frame to the
/// second. If that fails nothing has changed, neither for them nor for the second frame.
#[inline(never)]
fn carry(
    spaces: &[Kept<'_>],
    holders: &mut [Holder],
    (src, dst): (PhysAddr, PhysAddr),
    lists: Lists<'_>,
) -> Result<(), MigrateError> {
    let space_of = |part: &[Holder]| &*spaces[part[0].space as usize];
    // Until no page is marked any more.
    let mut transitions = Vec::new_in(lists);
    if transitions.try_reserve_exact(spaces.len()).is_err() {
        return Err(MigrateError::Failed);
    }
    let claim = Claim::of(src).ok_or(MigrateError::Raced)?;
    for space in spaces {
        // `None`: somebody is about to change mappings there.
        let transition = space.vma_transaction.begin_swap_transition();
        transitions.push(transition.ok_or(MigrateError::Raced)?);
    }
    let mut begun = 0;
    for part in holders.chunk_by(Holder::in_same_space) {
        if !space_of(part).begin_move(part, src, claim.mark()) {
            break;
        }
        begun += part.len();
    }
    let moved = if begun == holders.len() {
        take_over(spaces, holders, src, dst)
    } else {
        Err(MigrateError::Raced)
    };
    let to = if moved.is_ok() { dst } else { src };
    let mut gone = 0;
    for part in holders[..begun].chunk_by(Holder::in_same_space) {
        gone += space_of(part).end_move(part, src, to, claim.mark());
    }
    drop(claim);
    drop(transitions);
    for _ in 0..gone {
        crate::frame::free_frame(PhysFrame::new(to));
    }
    if moved.is_ok() {
        // The last one frees the frame, unless the swap cache had to give the page up and
        // somebody still looks at it there.
        for _ in 0..holders.len() {
            crate::frame::free_frame(PhysFrame::new(src));
        }
    }
    moved
}

/// With all `holders` marked: take their leaves, copy the page from `src` to `dst`, and have
/// `dst` take over the references, the owners, the charge and the slot in the swap cache.
/// The leaves and the backing of the mappings are for the caller to set, also after a failure.
fn take_over(
    spaces: &[Kept<'_>],
    holders: &mut [Holder],
    src: PhysAddr,
    dst: PhysAddr,
) -> Result<(), MigrateError> {
    let count = holders.len() as u32;
    // They can take no pin any more, nor hand on a reference. So these are final, but for the
    // swap cache, where somebody can still find the page.
    if cow::is_pinned(src) {
        return Err(MigrateError::Pinned);
    }
    if cow::count_beside_cache(src).max(1) != count {
        return Err(MigrateError::Raced);
    }
    if rmap::try_prepare_owner_slots(dst, 1).is_err() {
        return Err(MigrateError::Failed);
    }
    for part in holders.chunk_by_mut(Holder::in_same_space) {
        spaces[part[0].space as usize].take_leaves(part, src);
    }

    #[cfg(feature = "kernel-test")]
    run_while_moving();

    // The slot goes with the page, or, if it cannot, the page leaves the cache.
    let cached = crate::swap_cache::start_move(src, dst, count);
    if cached.is_none() {
        crate::swap_cache::give_up(src);
    }
    let settled = cached.is_some() || cow::count(src).max(1) == count;
    if settled {
        // SAFETY: both frames are live, distinct 4 KiB ranges of the direct map. Nobody writes to
        // `src`: no CPU has a translation of it for a program, the marks keep the kernel from it,
        // and no device has it pinned. `dst` is known to nobody else.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.kernel_ptr::<u8>(),
                dst.kernel_mut_ptr::<u8>(),
                crate::frame::PAGE_SIZE as usize,
            );
        }
    }
    // In the first case somebody found it in the cache just now, and is about to map it.
    if !settled || !rmap::move_all(src, dst) {
        rmap::release_reserved_owner_slots(dst, 1);
        if let Some(cached) = cached {
            cached.failed();
        }
        return Err(MigrateError::Raced);
    }
    // From here on nothing fails.
    for _ in 0..count {
        cow::inc_ref(dst);
    }
    // As `mem_cgroup_migrate`: when the last reference to `src` goes it uncharges nothing.
    crate::frame::transfer_frame_memcg(src, dst);
    if let Some(cached) = cached {
        cached.done();
    }
    Ok(())
}

/// Test hook: called once, while a page moves and has no leaf anywhere, with no lock held.
#[cfg(feature = "kernel-test")]
static WHILE_MOVING: narf_lib::sync::IrqSafeSpinLock<Option<fn()>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_while_moving(hook: Option<fn()>) {
    *WHILE_MOVING.lock() = hook;
}

#[cfg(feature = "kernel-test")]
fn run_while_moving() {
    let hook = WHILE_MOVING.lock().take();
    if let Some(hook) = hook {
        hook();
    }
}
