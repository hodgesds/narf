// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): include/linux/mmzone.h (`enum lru_list`, `struct lruvec`),
// include/linux/mm_inline.h (`folio_lru_list`, `lruvec_add_folio`), mm/folio.c (`lru_add`,
// `lru_activate`, `lru_deactivate`, `lru_deactivate_file`, `lru_lazyfree`, `lru_move_tail`,
// `folio_batch_move_lru`, `lru_add_drain`), mm/vmscan.c (`isolate_lru_folios`,
// `move_folios_to_lru`), mm/memcontrol.c (`mem_cgroup_update_lru_size`,
// `lru_reparent_memcg`, `mem_cgroup_iter`, `invalidate_reclaim_iterators`),
// kernel/cgroup/cgroup.c (`css_next_descendant_pre`).

//! The pages of programs and of files, in the order of their last use.
//!
//! Each node has five lists for each memory cgroup, and five for the pages that no cgroup
//! is charged for: inactive and active anonymous pages, inactive and active pages of files,
//! and the pages that reclaim leaves alone. Shared memory goes to swap, so it is among the
//! anonymous ones. A list has the page that came last at its head; reclaim takes from its
//! tail ([`crate::vmscan`]).
//!
//! **Where a page is.** The word of a frame ([`crate::vmstat::frame_word`]) says on which
//! list it belongs: what it holds, its cgroup, and whether it is active or unevictable. Two
//! more bits say where it is now: [`LRU`], on that list; [`PENDING`], in the batch of a CPU
//! that puts it there. With neither somebody has isolated it. The neighbours on a list stand
//! in the descriptor of the frame, in the part that a frame of the heap uses for something
//! else, so the lists take no memory of their own.
//!
//! **Who may change it.** A page with [`LRU`] set keeps the bits that name its list for as
//! long as nobody holds the lock of its lists, and it is freed only under that lock. So who
//! holds the lock may follow the links. A page that is isolated belongs to whoever owns it:
//! the lists know its frame number only, and whoever isolated it finds the page again
//! through its owner, or does not, if it was freed meanwhile. Putting such a page back does
//! nothing, since a page that has the frame now is on its way to a list by itself.
//!
//! **Batches.** What puts a page on a list, or moves it there, writes it into a batch of its
//! CPU. A full batch goes to the lists under one hold of the lock. So the fault path takes
//! the shared lock once for [`BATCH`] pages. A page that waits in a batch is counted on no
//! list, and reclaim empties the batches first ([`drain`]).
//!
//! The lock of the lists is taken with those of the owners held, and nothing but atomic
//! operations happens under it. Nothing here allocates but [`memcg_online`], [`node_added`]
//! and [`make_batches`].

use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

use crate::buddy::{Zone, MAX_ORDER, NUM_ZONES};
use crate::frame::{cow, node_for_phys, MAX_NUMA_NODES, PAGE_SHIFT, PAGE_SIZE};
use crate::vmstat::{
    count_event, mod_node_of, split_frame_word, NodeItem, PageKind, VmEvent, ACTIVE, KIND_BITS,
    LAZYFREE, LRU, PENDING, REFERENCED, SHMEM_STAYS, SWAPCACHE, UNEVICTABLE,
};
use crate::PhysAddr;

/// `enum lru_list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Lru {
    InactiveAnon,
    ActiveAnon,
    InactiveFile,
    ActiveFile,
    /// Pages that are locked in memory, or of shared memory that never goes to swap. They
    /// are counted, and have no order.
    Unevictable,
}

/// `NR_LRU_LISTS`.
pub(crate) const LISTS: usize = Lru::Unevictable as usize + 1;

impl Lru {
    pub const ALL: [Self; LISTS] = [
        Self::InactiveAnon,
        Self::ActiveAnon,
        Self::InactiveFile,
        Self::ActiveFile,
        Self::Unevictable,
    ];

    /// `folio_lru_list`: where the page with the word `word` belongs. `None` for one of the
    /// kernel, or a free one.
    pub(crate) fn of_word(word: u32) -> Option<Self> {
        let (_, kind) = split_frame_word(word)?;
        if word & UNEVICTABLE != 0 {
            return Some(Self::Unevictable);
        }
        let active = word & ACTIVE != 0;
        Some(match kind {
            PageKind::Shmem if word & SHMEM_STAYS != 0 => Self::Unevictable,
            PageKind::Anon if word & LAZYFREE == 0 => Self::evictable(false, active),
            PageKind::Shmem => Self::evictable(false, active),
            PageKind::File | PageKind::Anon => Self::evictable(true, active),
        })
    }

    pub(crate) const fn evictable(file: bool, active: bool) -> Self {
        match (file, active) {
            (false, false) => Self::InactiveAnon,
            (false, true) => Self::ActiveAnon,
            (true, false) => Self::InactiveFile,
            (true, true) => Self::ActiveFile,
        }
    }

    pub(crate) const fn is_file(self) -> bool {
        matches!(self, Self::InactiveFile | Self::ActiveFile)
    }

    pub(crate) const fn is_active(self) -> bool {
        matches!(self, Self::ActiveAnon | Self::ActiveFile)
    }

    /// The counter of it.
    pub const fn item(self) -> NodeItem {
        match self {
            Self::InactiveAnon => NodeItem::InactiveAnon,
            Self::ActiveAnon => NodeItem::ActiveAnon,
            Self::InactiveFile => NodeItem::InactiveFile,
            Self::ActiveFile => NodeItem::ActiveFile,
            Self::Unevictable => NodeItem::Unevictable,
        }
    }
}

/// What finds the owner of a page of a file again: three numbers that its cache chose.
pub type FileKey = [u64; 3];

/// What the lists keep of the page in a frame, in its descriptor. Zero while no page of a
/// program or of a file is there.
#[repr(C)]
pub(crate) struct PageLinks {
    /// The frame number of the neighbour that came later, and of the one that came before;
    /// 0 for none. Under the lock of the lists. While a pass has the page off its list, `older`
    /// is the cgroup that the pass is for ([`taken_for`]).
    newer: AtomicU32,
    older: AtomicU32,
    /// How many pages the folio has.
    pages: AtomicU32,
    /// Another number for each page that is in the frame one after the other.
    stamp: AtomicU32,
    /// Set by the owner of the page, or for a private one by [`note_fork`].
    key: [AtomicU64; 3],
}

impl PageLinks {
    fn clear(&self) {
        for word in [&self.newer, &self.older, &self.pages, &self.stamp] {
            word.store(0, Ordering::Relaxed);
        }
        for word in &self.key {
            word.store(0, Ordering::Relaxed);
        }
    }

    fn key(&self) -> FileKey {
        [0, 1, 2].map(|at| self.key[at].load(Ordering::Relaxed))
    }

    fn set_key(&self, key: FileKey) {
        for (word, value) in self.key.iter().zip(key) {
            word.store(value, Ordering::Relaxed);
        }
    }
}

fn phys_of(pfn: u32) -> PhysAddr {
    PhysAddr::new(u64::from(pfn) << PAGE_SHIFT)
}

/// The number of the frame at `phys` and its links. `None` for memory without a descriptor,
/// whose pages are on no list.
fn links_of(phys: PhysAddr) -> Option<(u32, &'static PageLinks)> {
    let pfn = u32::try_from(phys.raw() >> PAGE_SHIFT).ok()?;
    cow::page_links(phys)
        .filter(|_| pfn != 0)
        .map(|links| (pfn, links))
}

/// The links of a page that is on a list.
fn links_on_list(pfn: u32) -> &'static PageLinks {
    cow::page_links(phys_of(pfn)).expect("a page on a list has a descriptor")
}

// ── The lists of one node and cgroup ───────────────────────────────

#[derive(Clone, Copy)]
struct Ends {
    newest: u32,
    oldest: u32,
}

/// The four lists that have an order.
pub(crate) struct Lists([Ends; LISTS - 1]);

/// What a cgroup counts of its lists that only grows, for the balance of a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum Counted {
    /// `PGROTATE_ANON`, `PGROTATE_FILE`.
    RotatedAnon,
    RotatedFile,
    /// `WORKINGSET_RESTORE_ANON`, `WORKINGSET_RESTORE_FILE`.
    RestoredAnon,
    RestoredFile,
    /// `WORKINGSET_ACTIVATE_ANON`, `WORKINGSET_ACTIVATE_FILE`.
    ActivatedAnon,
    ActivatedFile,
    /// `NR_VMSCAN_WRITE`.
    Written,
}

const COUNTED: usize = Counted::Written as usize + 1;

/// `struct lru_cost` for one kind.
#[derive(Clone, Copy, Default)]
pub(crate) struct Cost {
    pub count: u64,
    pub last_rotated: u64,
    pub last_io: u64,
}

/// `struct lruvec`.
pub(crate) struct Lruvec {
    lists: IrqSafeSpinLock<Lists>,
    /// `lru_zone_size`, by list and zone.
    sizes: [[AtomicI64; NUM_ZONES]; LISTS],
    /// Whose lists the pages are on since the cgroup is gone. Changes under both locks.
    moved_to: AtomicPtr<Lruvec>,
    /// `nonresident_age`.
    pub(crate) age: AtomicU64,
    counted: [AtomicU64; COUNTED],
    /// `refaults`, of anonymous pages and of files.
    pub(crate) refaults: [AtomicU64; 2],
    /// `cost`, likewise.
    pub(crate) cost: IrqSafeSpinLock<[Cost; 2]>,
    /// The cgroup that partial walks through those below met last (`position` and `generation`
    /// of `mem_cgroup_reclaim_iter`), and how often they came to the end ([`Turns`]).
    cursor: AtomicU32,
    cycle: AtomicU32,
    /// `LRUVEC_CGROUP_CONGESTED`: reclaim for the cgroup met no dirty page that is not being
    /// written already.
    pub(crate) congested: AtomicBool,
}

impl Lruvec {
    /// `cursor` of a walk that comes to its root next.
    const START: u32 = u32::MAX;

    const fn new() -> Self {
        const NONE: Ends = Ends {
            newest: 0,
            oldest: 0,
        };
        const NO_COST: Cost = Cost {
            count: 0,
            last_rotated: 0,
            last_io: 0,
        };
        Self {
            lists: IrqSafeSpinLock::new(Lists([NONE; LISTS - 1])),
            sizes: [const { [const { AtomicI64::new(0) }; NUM_ZONES] }; LISTS],
            moved_to: AtomicPtr::new(core::ptr::null_mut()),
            age: AtomicU64::new(0),
            counted: [const { AtomicU64::new(0) }; COUNTED],
            refaults: [const { AtomicU64::new(0) }; 2],
            cost: IrqSafeSpinLock::new([NO_COST; 2]),
            cursor: AtomicU32::new(Self::START),
            cycle: AtomicU32::new(0),
            congested: AtomicBool::new(false),
        }
    }

    /// `lruvec_lru_size` over all zones.
    pub(crate) fn size(&self, lru: Lru) -> u64 {
        self.size_up_to(lru, Zone::Normal)
    }

    /// `lruvec_lru_size` over `zone` and those below it.
    pub(crate) fn size_up_to(&self, lru: Lru, zone: Zone) -> u64 {
        (self.sizes[lru as usize][..=zone.index()].iter())
            .map(|pages| pages.load(Ordering::Relaxed))
            .sum::<i64>()
            .max(0) as u64
    }

    /// `update_lru_size`.
    fn resize(&self, lru: Lru, phys: PhysAddr, pages: i64) {
        let zone = Zone::of_phys(phys.raw()).index();
        self.sizes[lru as usize][zone].fetch_add(pages, Ordering::Relaxed);
        mod_node_of(phys, lru.item(), pages);
    }

    /// `lruvec_add_folio`, or with `oldest` `lruvec_add_folio_tail`.
    fn link(&self, lists: &mut Lists, lru: Lru, pfn: u32, links: &PageLinks, oldest: bool) {
        self.resize(
            lru,
            phys_of(pfn),
            i64::from(links.pages.load(Ordering::Relaxed)),
        );
        let Some(ends) = lists.0.get_mut(lru as usize) else {
            return;
        };
        let (newer, older) = if oldest {
            (core::mem::replace(&mut ends.oldest, pfn), 0)
        } else {
            (0, core::mem::replace(&mut ends.newest, pfn))
        };
        links.newer.store(newer, Ordering::Relaxed);
        links.older.store(older, Ordering::Relaxed);
        if newer != 0 {
            links_on_list(newer).older.store(pfn, Ordering::Relaxed);
        } else if oldest {
            ends.newest = pfn;
        }
        if older != 0 {
            links_on_list(older).newer.store(pfn, Ordering::Relaxed);
        } else if !oldest {
            ends.oldest = pfn;
        }
    }

    /// `lruvec_del_folio`.
    fn unlink(&self, lists: &mut Lists, lru: Lru, pfn: u32, links: &PageLinks) {
        self.resize(
            lru,
            phys_of(pfn),
            -i64::from(links.pages.load(Ordering::Relaxed)),
        );
        let Some(ends) = lists.0.get_mut(lru as usize) else {
            return;
        };
        let newer = links.newer.swap(0, Ordering::Relaxed);
        let older = links.older.swap(0, Ordering::Relaxed);
        if newer != 0 {
            links_on_list(newer).older.store(older, Ordering::Relaxed);
        } else {
            ends.newest = older;
        }
        if older != 0 {
            links_on_list(older).newer.store(newer, Ordering::Relaxed);
        } else {
            ends.oldest = newer;
        }
    }
}

// ── The lists of all cgroups ───────────────────────────────────────

/// The lists of what no cgroup is charged for, and of the cgroups that are gone and were at
/// the top.
static ROOT: [Lruvec; MAX_NUMA_NODES] = [const { Lruvec::new() }; MAX_NUMA_NODES];

const GROUPS_IN_TABLE: usize = 256;

/// The lists of one cgroup (`mem_cgroup_per_node`). They are never freed: the next cgroup
/// with its number has them.
struct Group {
    /// The cgroup above, 0 for the root.
    parent: AtomicU32,
    /// It was not removed (`mem_cgroup_online`).
    online: AtomicU32,
    /// Who needs its place in the tree though it may be gone (`css_get`): each [`Walk`] that
    /// is there, and each cgroup below it that is gone and has its place still. Changed under
    /// [`TREE`], as is all below.
    refs: AtomicU32,
    /// The cgroups with the same parent that were made next and before, 0 for none.
    next: AtomicU32,
    before: AtomicU32,
    children: Children,
    nodes: [AtomicPtr<Lruvec>; MAX_NUMA_NODES],
}

/// The cgroups right below one, the oldest first (`children` of a `cgroup_subsys_state`), also
/// those that are gone and still have [`Group::refs`]. 0 for none.
struct Children {
    first: AtomicU32,
    last: AtomicU32,
}

impl Children {
    const fn new() -> Self {
        Self {
            first: AtomicU32::new(0),
            last: AtomicU32::new(0),
        }
    }
}

/// The cgroups right below the root.
static TOP: Children = Children::new();
/// Held for each change of the tree of cgroups, and by a [`Walk`] for at most [`HOPS`] from one
/// cgroup to the next, however large the tree is. No other lock is taken under it.
static TREE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
const HOPS: usize = 32;

type GroupTable = [AtomicPtr<Group>; GROUPS_IN_TABLE];

static GROUPS: [AtomicPtr<GroupTable>; GROUPS_IN_TABLE] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; GROUPS_IN_TABLE];
/// The highest number that a cgroup with lists has had.
static HIGHEST: AtomicU32 = AtomicU32::new(0);
/// The nodes whose memory came after boot, as a mask. [`node_added`] sets a bit here before it
/// goes through the cgroups, and [`memcg_online`] looks here after its cgroup can be found
/// there. So a cgroup that is made meanwhile has lists on the node by one or the other.
static ADDED_NODES: AtomicU64 = AtomicU64::new(0);

/// Memory for one `T` that is kept for good. `None` if there is none.
fn keep<T: 'static>(value: T) -> Option<&'static T> {
    let kept = narf_lib::tcb_arena::TcbBox::try_new(value).ok()?;
    let kept = core::mem::ManuallyDrop::new(kept);
    let value: &T = &kept;
    let value: *const T = value;
    // SAFETY: the box is never dropped, so what it holds stays where it is, and nobody has
    // a reference to it but the one that is made here.
    Some(unsafe { &*value })
}

/// What `slot` has, or if it is empty what `make` gives, which it has from then on.
fn get_or_keep<T: 'static>(slot: &AtomicPtr<T>, make: impl FnOnce() -> T) -> Option<&'static T> {
    let there = slot.load(Ordering::Acquire);
    // SAFETY: only this stores there, what `keep` gave.
    if let Some(there) = unsafe { there.as_ref() } {
        return Some(there);
    }
    let made = keep(make())?;
    let null = core::ptr::null_mut();
    let new = core::ptr::from_ref(made).cast_mut();
    match slot.compare_exchange(null, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(made),
        // SAFETY: as above. What was made here is lost, which happens to one of two that
        // make the first cgroup of a table at once.
        Err(there) => unsafe { there.as_ref() },
    }
}

fn group(id: u32) -> Option<&'static Group> {
    let id = id as usize;
    if id == 0 {
        return None;
    }
    let table = GROUPS.get(id / GROUPS_IN_TABLE)?.load(Ordering::Acquire);
    // SAFETY: only `get_or_keep` stores there, a table that is kept for good.
    let table = unsafe { table.as_ref() }?;
    // SAFETY: the same for a group.
    unsafe { table[id % GROUPS_IN_TABLE].load(Ordering::Acquire).as_ref() }
}

/// What is right below cgroup `id`, or below the root for 0. `None` if it never had lists.
fn children(id: u32) -> Option<&'static Children> {
    if id == 0 {
        return Some(&TOP);
    }
    group(id).map(|group| &group.children)
}

impl Group {
    /// The cgroup with these lists, `id`, is there from now on, as the newest one below
    /// `parent`, whose cgroups are `siblings` (`online_css`). Nobody has a reference to it.
    fn join(&self, id: u32, parent: u32, siblings: &Children) {
        let _tree = TREE.lock();
        if self.online.load(Ordering::Relaxed) != 0 {
            self.unlink();
        }
        self.parent.store(parent, Ordering::Release);
        let before = siblings.last.swap(id, Ordering::Relaxed);
        self.before.store(before, Ordering::Relaxed);
        self.next.store(0, Ordering::Relaxed);
        group(before)
            .map_or(&siblings.first, |before| &before.next)
            .store(id, Ordering::Release);
        self.online.store(1, Ordering::Release);
    }

    /// The cgroup is gone from now on. It keeps its place, and that of the one above it, for
    /// as long as a walk is there. `false` if it was gone already.
    fn leave(&self) -> bool {
        let _tree = TREE.lock();
        let was_there = self.online.swap(0, Ordering::AcqRel) != 0;
        if was_there && self.refs.load(Ordering::Relaxed) == 0 {
            self.unlink();
        } else if was_there {
            hold(self.parent.load(Ordering::Relaxed));
        }
        was_there
    }

    /// Take it out from among its siblings. Under [`TREE`].
    fn unlink(&self) {
        let Some(siblings) = children(self.parent.load(Ordering::Relaxed)) else {
            return;
        };
        let next = self.next.swap(0, Ordering::Relaxed);
        let before = self.before.swap(0, Ordering::Relaxed);
        group(before)
            .map_or(&siblings.first, |before| &before.next)
            .store(next, Ordering::Release);
        group(next)
            .map_or(&siblings.last, |next| &next.before)
            .store(before, Ordering::Relaxed);
    }
}

/// `css_get`: cgroup `id`, which has a place in the tree, keeps it. Under [`TREE`].
fn hold(id: u32) {
    if let Some(group) = group(id) {
        group.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// `css_put` after [`hold`]. If that was the last reference to a cgroup that is gone, it loses
/// its place. The cgroup above it, 0 for none, is to be let go of next then ([`let_go`]).
/// Under [`TREE`].
fn put(id: u32) -> u32 {
    let Some(group) = group(id) else {
        return 0;
    };
    let left = group.refs.load(Ordering::Relaxed).saturating_sub(1);
    group.refs.store(left, Ordering::Release);
    if left != 0 || group.online.load(Ordering::Relaxed) != 0 {
        return 0;
    }
    group.unlink();
    group.parent.load(Ordering::Relaxed)
}

/// [`put`] cgroup `id`, and those above it that nobody else needs. Takes [`TREE`] for each.
fn let_go(mut id: u32) {
    while id != 0 {
        let _tree = TREE.lock();
        id = put(id);
    }
}

/// Whether a walk still needs the place in the tree that cgroup `id` had: so long the number
/// is not free for another one. That does not begin for one that is gone.
pub fn is_walked(id: u32) -> bool {
    group(id).is_some_and(|group| group.refs.load(Ordering::Acquire) != 0)
}

/// A walk through all that is below a cgroup and not gone, each before what is below it
/// (`css_next_descendant_pre`). Cgroups may come and go meanwhile: one that is there from the
/// first step to the last is met. It takes as many steps as there are cgroups below, however
/// deep they are and however many there are elsewhere.
pub(crate) struct Walk {
    root: u32,
    /// Where it is: `root` at first, and then a cgroup that it has [`hold`] of.
    at: u32,
}

impl Walk {
    /// Through all below cgroup `root`, everything for 0.
    pub(crate) fn below(root: u32) -> Self {
        Self { root, at: root }
    }

    /// The rest of [`Self::below`] `root` once it met `at`; all of it if that is gone.
    pub(crate) fn after(root: u32, at: u32) -> Self {
        let _tree = TREE.lock();
        if at == root || !is_online(at) {
            return Self::below(root);
        }
        hold(at);
        Self { root, at }
    }

    /// Go to `next`, which has a place in the tree. What is to be [`let_go`] of. Under
    /// [`TREE`].
    fn go_to(&mut self, next: u32) -> u32 {
        hold(next);
        let last = core::mem::replace(&mut self.at, next);
        if last == self.root {
            0
        } else {
            put(last)
        }
    }
}

impl Iterator for Walk {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let below = &children(self.at)?.first;
        // Most cgroups have none below them.
        if self.at == self.root && below.load(Ordering::Acquire) == 0 {
            return None;
        }
        // What is below `up` comes next, or if it is done with, what comes after it. Cgroups
        // above the one where the walk is keep their places.
        let (mut up, mut done) = (self.at, false);
        loop {
            let tree = TREE.lock();
            let mut next = 0;
            for _ in 0..HOPS {
                if !done {
                    next = children(up)?.first.load(Ordering::Relaxed);
                    done = true;
                } else if up != self.root {
                    let group = group(up)?;
                    next = group.next.load(Ordering::Relaxed);
                    if next == 0 {
                        up = group.parent.load(Ordering::Relaxed);
                    }
                }
                if next != 0 || up == self.root {
                    break;
                }
            }
            if next == 0 {
                if up == self.root {
                    return None;
                }
                continue;
            }
            let rest = self.go_to(next);
            // One that is gone has nobody below it any more, and is there for walks alone.
            let is_there = is_online(next);
            drop(tree);
            let_go(rest);
            if is_there {
                return Some(next);
            }
            up = next;
        }
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        if self.at != self.root {
            let_go(self.at);
        }
    }
}

/// `mem_cgroup_iter` for a pass over a node that goes through a part of the cgroups, a root
/// first and then what is below it: it goes on where the last such pass stopped, and passes at
/// the same time share the walk. It ends when all were met since it began, by it or by others.
pub(crate) struct Turns {
    root: u32,
    node: usize,
    /// `generation` of the `mem_cgroup_reclaim_cookie`: [`Lruvec::cycle`] when it began.
    cycle: Option<u32>,
    /// Holds the cgroup that it met last (`css_tryget`).
    _there: Walk,
}

impl Turns {
    pub(crate) fn new(root: u32, node: usize) -> Self {
        Self {
            root,
            node,
            cycle: None,
            _there: Walk::below(root),
        }
    }
}

impl Iterator for Turns {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let root = self.root;
        let lists = lruvec(root, self.node);
        let is_first = self.cycle.is_none();
        loop {
            let now = lists.cycle.load(Ordering::Acquire);
            if is_first {
                self.cycle = Some(now);
            } else if self.cycle != Some(now) {
                return None;
            }
            let at = lists.cursor.load(Ordering::Acquire);
            // One that is gone is no place to go on from. One that is held stays below `root`.
            let mut walk = Walk::after(root, at);
            let goes_on = at == root || (walk.at == at && is_within(at, root));
            let (next, walk) = if goes_on {
                (walk.next(), walk)
            } else {
                (Some(root), Walk::below(root))
            };
            let new = next.unwrap_or(Lruvec::START);
            let (order, failed) = (Ordering::AcqRel, Ordering::Acquire);
            let moved = lists.cursor.compare_exchange(at, new, order, failed);
            if moved.is_err() {
                continue;
            }
            if new != root && !is_online(new) {
                // Removed just now, maybe after [`forget_place`].
                let start = Lruvec::START;
                let _ = lists.cursor.compare_exchange(new, start, order, failed);
            }
            self._there = walk;
            if next.is_none() {
                lists.cycle.fetch_add(1, Ordering::AcqRel);
                if is_first {
                    // Who comes at the end begins the next round, so that it meets somebody.
                    continue;
                }
            }
            return next;
        }
    }
}

/// `mem_cgroup_lruvec`: the lists of cgroup `id` on `node`, those of the root if it has
/// none.
pub(crate) fn lruvec(id: u32, node: usize) -> &'static Lruvec {
    let node = node.min(MAX_NUMA_NODES - 1);
    let own = group(id).map_or(core::ptr::null_mut(), |group| {
        group.nodes[node].load(Ordering::Acquire)
    });
    // SAFETY: only `get_or_keep` stores there, lists that are kept for good.
    unsafe { own.as_ref() }.unwrap_or(&ROOT[node])
}

/// Make lists for cgroup `id`, which is new and below `parent`, 0 for the root. `false`:
/// there is no memory for them, `parent` has none, or `id` [`is_walked`], and the cgroup cannot
/// be. Nobody is charged for `id` yet, or any more.
pub fn memcg_online(id: u32, parent: u32) -> bool {
    let at = id as usize;
    let Some(siblings) = children(parent).filter(|_| !is_walked(id)) else {
        return false;
    };
    let Some(slot) = GROUPS.get(at / GROUPS_IN_TABLE).filter(|_| id != 0) else {
        return false;
    };
    let empty = || [const { AtomicPtr::new(core::ptr::null_mut()) }; GROUPS_IN_TABLE];
    let Some(table) = get_or_keep(slot, empty) else {
        return false;
    };
    let made = get_or_keep(&table[at % GROUPS_IN_TABLE], || Group {
        parent: AtomicU32::new(0),
        online: AtomicU32::new(0),
        refs: AtomicU32::new(0),
        next: AtomicU32::new(0),
        before: AtomicU32::new(0),
        children: Children::new(),
        nodes: [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_NUMA_NODES],
    });
    let Some(group) = made else {
        return false;
    };
    HIGHEST.fetch_max(id, Ordering::SeqCst);
    let nodes = ADDED_NODES.load(Ordering::SeqCst) | crate::frame::online_node_mask() | 1;
    for (node, slot) in group.nodes.iter().enumerate() {
        if (nodes >> node) & 1 == 0 && slot.load(Ordering::Acquire).is_null() {
            continue;
        }
        let Some(lists) = get_or_keep(slot, Lruvec::new) else {
            return false;
        };
        lists
            .moved_to
            .store(core::ptr::null_mut(), Ordering::Release);
        for count in &lists.counted {
            count.store(0, Ordering::Relaxed);
        }
        for count in &lists.refaults {
            count.store(0, Ordering::Relaxed);
        }
        *lists.cost.lock() = [Cost::default(); 2];
        lists.cursor.store(Lruvec::START, Ordering::Relaxed);
    }
    group.join(id, parent, siblings);
    true
}

/// `node` gets its first memory: make lists there for the cgroups that are there. `false`
/// if there is no memory for them. Before a page of the node is given out.
pub(crate) fn node_added(node: usize) -> bool {
    ADDED_NODES.fetch_or(1 << node, Ordering::SeqCst);
    (1..=HIGHEST.load(Ordering::SeqCst))
        .filter_map(group)
        .all(|group| get_or_keep(&group.nodes[node], Lruvec::new).is_some())
}

/// The cgroup above `id`, 0 for the root and for what is right below it.
pub fn parent_of(id: u32) -> u32 {
    group(id).map_or(0, |group| group.parent.load(Ordering::Acquire))
}

/// `mem_cgroup_is_descendant`: whether cgroup `id` is `root` or below it. Everything is
/// below 0.
pub(crate) fn is_within(mut id: u32, root: u32) -> bool {
    loop {
        if id == root {
            return true;
        }
        if id == 0 {
            return false;
        }
        id = parent_of(id);
    }
}

/// `mem_cgroup_online`.
pub(crate) fn is_online(id: u32) -> bool {
    id == 0 || group(id).is_some_and(|group| group.online.load(Ordering::Acquire) != 0)
}

/// `f` of the lists of `root` and of all cgroups below it on `node`, added up.
fn sum_within(root: u32, node: usize, f: impl Fn(&Lruvec) -> u64) -> u64 {
    let mut sum = f(lruvec(root, node));
    for id in Walk::below(root) {
        let lists = lruvec(id, node);
        // One without lists of its own has the root's.
        if !core::ptr::eq(lists, &ROOT[node.min(MAX_NUMA_NODES - 1)]) {
            sum = sum.wrapping_add(f(lists));
        }
    }
    sum
}

/// `lruvec_page_state` of a list for cgroup `root` and those below it on `node`; everything
/// there for 0.
pub fn pages_within(root: u32, node: usize, lru: Lru) -> u64 {
    if root == 0 {
        return crate::vmstat::node_pages(Some(node), lru.item());
    }
    sum_within(root, node, |lists| lists.size(lru))
}

/// [`pages_within`] for pages in `zone` and those below it.
pub(crate) fn pages_within_up_to(root: u32, node: usize, lru: Lru, zone: Zone) -> u64 {
    if zone == Zone::Normal {
        return pages_within(root, node, lru);
    }
    sum_within(root, node, |lists| lists.size_up_to(lru, zone))
}

/// `lruvec_page_state` of what `what` counts, likewise.
pub(crate) fn counted_within(root: u32, node: usize, what: Counted) -> u64 {
    if root == 0 {
        let event = match what {
            Counted::RotatedAnon => VmEvent::PgrotateAnon,
            Counted::RotatedFile => VmEvent::PgrotateFile,
            Counted::RestoredAnon => VmEvent::WorkingsetRestoreAnon,
            Counted::RestoredFile => VmEvent::WorkingsetRestoreFile,
            Counted::ActivatedAnon => VmEvent::WorkingsetActivateAnon,
            Counted::ActivatedFile => VmEvent::WorkingsetActivateFile,
            Counted::Written => VmEvent::VmscanWrite,
        };
        return crate::vmstat::node_events(node, event);
    }
    sum_within(root, node, |lists| {
        lists.counted[what as usize].load(Ordering::Relaxed)
    })
}

/// `event` happened to `pages` pages of cgroup `id` on `node`: remember it, if it is one that
/// a pass goes by. [`crate::memcg::count_event`] says so of all.
pub(crate) fn count(id: u32, node: usize, event: VmEvent, pages: u64) {
    let what = match event {
        VmEvent::PgrotateAnon => Counted::RotatedAnon,
        VmEvent::PgrotateFile => Counted::RotatedFile,
        VmEvent::WorkingsetRestoreAnon => Counted::RestoredAnon,
        VmEvent::WorkingsetRestoreFile => Counted::RestoredFile,
        VmEvent::WorkingsetActivateAnon => Counted::ActivatedAnon,
        VmEvent::WorkingsetActivateFile => Counted::ActivatedFile,
        VmEvent::VmscanWrite => Counted::Written,
        _ => return,
    };
    if id != 0 {
        settled(id, node).counted[what as usize].fetch_add(pages, Ordering::Relaxed);
    }
}

/// The lists that the pages of cgroup `id` on `node` are on: its own, or if it is gone those
/// of the nearest one above that is not.
fn settled(id: u32, node: usize) -> &'static Lruvec {
    let mut lists = lruvec(id, node);
    // SAFETY: only `memcg_offline` stores there, lists that are kept for good.
    while let Some(next) = unsafe { lists.moved_to.load(Ordering::Acquire).as_ref() } {
        lists = next;
    }
    lists
}

/// `workingset_age_nonresident`: `pages` pages of cgroup `id` were taken from `node`, or
/// became active.
pub(crate) fn age(id: u32, node: usize, pages: usize) {
    let mut id = nearest_online(id);
    loop {
        settled(id, node)
            .age
            .fetch_add(pages as u64, Ordering::Relaxed);
        if id == 0 {
            return;
        }
        // The lists of a cgroup that is gone are its parent's.
        id = nearest_online(parent_of(id));
    }
}

/// `nonresident_age` of the lists of cgroup `id` on `node`.
pub(crate) fn now(id: u32, node: usize) -> u64 {
    settled(id, node).age.load(Ordering::Relaxed)
}

/// Cgroup `id`, or if it is gone the nearest one above it that is not.
pub fn nearest_online(mut id: u32) -> u32 {
    while id != 0 && !is_online(id) {
        id = parent_of(id);
    }
    id
}

/// `invalidate_reclaim_iterators`: no pass over `node` goes on from cgroup `id`, which is gone,
/// or later from another one with its number ([`Turns`]).
fn forget_place(id: u32, node: usize) {
    let mut above = id;
    while above != 0 {
        above = parent_of(above);
        let (order, failed) = (Ordering::AcqRel, Ordering::Relaxed);
        let cursor = &lruvec(above, node).cursor;
        let _ = cursor.compare_exchange(id, Lruvec::START, order, failed);
    }
}

/// `memcg_reparent_objcgs`, as far as it is about the lists: cgroup `id` is removed. Its
/// pages are on the lists of the one above it from now on.
pub fn memcg_offline(id: u32) {
    let Some(group) = group(id) else {
        return;
    };
    if !group.leave() {
        return;
    }
    let parent = group.parent.load(Ordering::Acquire);
    for (node, own) in group.nodes.iter().enumerate() {
        // SAFETY: only `get_or_keep` stores there, lists that are kept for good.
        if let Some(from) = unsafe { own.load(Ordering::Acquire).as_ref() } {
            forget_place(id, node);
            loop {
                let to = settled(parent, node);
                if move_all(from, to) {
                    break;
                }
            }
        }
    }
}

/// `lru_reparent_memcg`: `to` has the pages of `from` from now on, as its oldest ones.
/// `false`, and nothing is done, if `to` is moved itself meanwhile.
fn move_all(from: &'static Lruvec, to: &'static Lruvec) -> bool {
    let mut theirs = from.lists.lock();
    let mut ours = to.lists.lock_nested(1);
    if !to.moved_to.load(Ordering::Acquire).is_null() {
        return false;
    }
    for (from, to) in theirs.0.iter_mut().zip(ours.0.iter_mut()) {
        let Ends { newest, oldest } = core::mem::replace(
            from,
            Ends {
                newest: 0,
                oldest: 0,
            },
        );
        if newest == 0 {
            continue;
        }
        links_on_list(newest)
            .newer
            .store(to.oldest, Ordering::Relaxed);
        if to.oldest != 0 {
            links_on_list(to.oldest)
                .older
                .store(newest, Ordering::Relaxed);
        } else {
            to.newest = newest;
        }
        to.oldest = oldest;
    }
    for (from, to) in from.sizes.iter().zip(&to.sizes) {
        for (from, to) in from.iter().zip(to) {
            to.fetch_add(from.swap(0, Ordering::Relaxed), Ordering::Relaxed);
        }
    }
    for (from, to) in from.counted.iter().zip(&to.counted) {
        to.fetch_add(from.swap(0, Ordering::Relaxed), Ordering::Relaxed);
    }
    let to = core::ptr::from_ref(to).cast_mut();
    from.moved_to.store(to, Ordering::Release);
    true
}

/// The lists that a page belongs to, locked.
pub(crate) struct Held {
    lists: &'static Lruvec,
    guard: IrqSafeSpinLockGuard<'static, Lists>,
    /// The cgroup and the node that this was looked up for.
    id: u32,
    node: usize,
}

impl Held {
    /// `folio_lruvec_lock` for a page of cgroup `id` on `node`.
    fn lock(id: u32, node: usize) -> Self {
        loop {
            let lists = settled(id, node);
            let guard = lists.lists.lock();
            if lists.moved_to.load(Ordering::Acquire).is_null() {
                return Self {
                    lists,
                    guard,
                    id,
                    node,
                };
            }
        }
    }

    fn is_for(&self, id: u32, node: usize) -> bool {
        self.id == id && self.node == node
    }

    /// `folio_lruvec_relock_irqsave`: the lists of a page with the word `word` at `phys`,
    /// with `held` let go of if it has others.
    fn relock(held: &mut Option<Self>, word: u32, phys: PhysAddr) -> Option<&mut Self> {
        let (id, _) = split_frame_word(word)?;
        let node = node_for_phys(phys.raw());
        if !held.as_ref().is_some_and(|held| held.is_for(id, node)) {
            // Before the next one is taken.
            *held = None;
            *held = Some(Self::lock(id, node));
        }
        held.as_mut()
    }

    /// The page at `phys` with the number `pfn` becomes one of these lists, with its word
    /// `after` in place of `before`, which says that it is on none. `false` if it has
    /// another word by now.
    fn put(
        &mut self,
        (pfn, links): (u32, &PageLinks),
        (before, after): (u32, u32),
        oldest: bool,
    ) -> bool {
        let Some(lru) = Lru::of_word(after) else {
            return false;
        };
        if !cow::replace_frame_word(phys_of(pfn), before, after) {
            return false;
        }
        self.lists.link(&mut self.guard, lru, pfn, links, oldest);
        true
    }

    /// Give the page at `phys`, which is on one of these lists, the word that `change` says,
    /// and move it to where it belongs then, also if that is the same list. `None` if it is
    /// on none of these lists any more, or `change` says so.
    fn rewrite(
        &mut self,
        (pfn, links): (u32, &PageLinks),
        oldest: bool,
        always: bool,
        change: &mut dyn FnMut(u32) -> Option<u32>,
    ) -> Option<(u32, u32)> {
        let phys = phys_of(pfn);
        loop {
            let before = cow::frame_memcg_word(phys);
            let (id, _) = split_frame_word(before)?;
            if before & LRU == 0 || id != self.id {
                return None;
            }
            let after = change(before)?;
            if !cow::replace_frame_word(phys, before, after) {
                continue;
            }
            let from = Lru::of_word(before)?;
            let to = Lru::of_word(after)?;
            if from != to || always {
                self.lists.unlink(&mut self.guard, from, pfn, links);
                self.lists.link(&mut self.guard, to, pfn, links, oldest);
            }
            return Some((before, after));
        }
    }
}

/// Give the page at `phys` the word that `change` says, whether it is on a list or not, and
/// have it on the list that this names. Returns the word before and after; `None` if
/// `change` does. The caller has the page. For any context.
pub(crate) fn change_word(
    phys: PhysAddr,
    mut change: impl FnMut(u32) -> Option<u32>,
) -> Option<(u32, u32)> {
    loop {
        let before = cow::frame_memcg_word(phys);
        if before & LRU == 0 || before & KIND_BITS == 0 {
            let after = change(before)?;
            if cow::replace_frame_word(phys, before, after) {
                return Some((before, after));
            }
            continue;
        }
        change(before)?;
        let page = links_of(phys)?;
        let (id, _) = split_frame_word(before)?;
        let mut held = Held::lock(id, node_for_phys(phys.raw()));
        if let Some(changed) = held.rewrite(page, false, false, &mut change) {
            return Some(changed);
        }
    }
}

// ── Batches ────────────────────────────────────────────────────────

/// `FOLIO_BATCH_SIZE`.
pub(crate) const BATCH: usize = 31;

/// Pages that are to come on their lists (`cpu_fbatches.lru_add`).
#[derive(Clone, Copy)]
struct NewPages {
    len: usize,
    pages: [u32; BATCH],
}

impl NewPages {
    const EMPTY: Self = Self {
        len: 0,
        pages: [0; BATCH],
    };
}

/// Taken by its CPU, and by who empties the batches of all, for a few instructions.
#[repr(align(64))]
struct NewPagesOfCpu(IrqSafeSpinLock<NewPages>);

static NEW_PAGES: [NewPagesOfCpu; MAX_CPUS] =
    [const { NewPagesOfCpu(IrqSafeSpinLock::new(NewPages::EMPTY)) }; MAX_CPUS];

/// The last stamp of each CPU.
static STAMPS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
const CPU_BITS: u32 = MAX_CPUS.ilog2();
const _: () = assert!(MAX_CPUS.is_power_of_two());

/// A number that no other page has had for as long as anybody remembers one.
fn next_stamp() -> u32 {
    let cpu = current_cpu() % MAX_CPUS;
    let count = STAMPS[cpu].fetch_add(1, Ordering::Relaxed);
    (count << CPU_BITS) | cpu as u32
}

/// Before the folio of `pages` pages at `phys`, which is new, gets a word with [`PENDING`]:
/// fill in what its lists will need. `key` is that of [`set_file_key`].
#[inline]
pub(crate) fn prepare(phys: PhysAddr, pages: u64, key: FileKey) {
    if let Some((_, links)) = links_of(phys) {
        links.pages.store(pages as u32, Ordering::Relaxed);
        links.stamp.store(next_stamp(), Ordering::Relaxed);
        links.set_key(key);
    }
}

/// `folio_add_lru`: the folio at `phys`, which [`prepare`] knows and whose word has
/// [`PENDING`] now, is to come on its list. For any context.
#[inline]
pub(crate) fn add(phys: PhysAddr, pages: u64) {
    let Some((pfn, _)) = links_of(phys) else {
        return;
    };
    let full = {
        let mut batch = NEW_PAGES[current_cpu() % MAX_CPUS].0.lock();
        let at = batch.len;
        batch.pages[at] = pfn;
        batch.len += 1;
        // `folio_may_be_lru_cached`: one that is large does not wait.
        (batch.len == BATCH || pages > 1).then(|| core::mem::replace(&mut *batch, NewPages::EMPTY))
    };
    if let Some(full) = full {
        add_all(&full);
    }
}

/// `folio_batch_move_lru` with `lru_add`.
fn add_all(batch: &NewPages) {
    let mut held: Option<Held> = None;
    for &pfn in &batch.pages[..batch.len] {
        let phys = phys_of(pfn);
        loop {
            // It was freed, or came on its list by another batch, if this is not set.
            let word = cow::frame_memcg_word(phys);
            if word & PENDING == 0 || word & KIND_BITS == 0 {
                break;
            }
            let Some(lists) = Held::relock(&mut held, word, phys) else {
                break;
            };
            let after = (word & !PENDING) | LRU;
            if lists.put((pfn, links_on_list(pfn)), (word, after), false) {
                break;
            }
        }
    }
}

/// What a batch does with the pages on the lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum Move {
    /// `lru_activate`.
    Activate,
    /// `lru_deactivate`.
    Deactivate,
    /// `lru_deactivate_file` of a page that is dirty or being written.
    DeactivateBusy,
    /// `lru_deactivate_file` of a page that can go at once.
    DeactivateToTail,
    /// `lru_lazyfree`.
    LazyFree,
    /// `lru_move_tail`.
    ToTail,
}

const MOVES: usize = Move::ToTail as usize + 1;

impl Move {
    const ALL: [Self; MOVES] = [
        Self::Activate,
        Self::Deactivate,
        Self::DeactivateBusy,
        Self::DeactivateToTail,
        Self::LazyFree,
        Self::ToTail,
    ];

    /// The word of a page with the word `word` afterwards; `None` if the page stays where
    /// it is.
    fn change(self, word: u32) -> Option<u32> {
        if Lru::of_word(word)? == Lru::Unevictable {
            return None;
        }
        let used = ACTIVE | REFERENCED;
        match self {
            Self::Activate => (word & ACTIVE == 0).then_some(word | ACTIVE),
            Self::Deactivate => (word & ACTIVE != 0).then_some(word & !used),
            Self::DeactivateBusy => Some((word & !used) | crate::vmstat::RECLAIM),
            Self::DeactivateToTail => Some(word & !used),
            Self::LazyFree => {
                let anon = split_frame_word(word)?.1 == PageKind::Anon;
                (anon && word & (LAZYFREE | SWAPCACHE) == 0).then_some((word & !used) | LAZYFREE)
            }
            Self::ToTail => Some(word & !ACTIVE),
        }
    }

    const fn to_tail(self) -> bool {
        matches!(self, Self::DeactivateToTail | Self::ToTail)
    }

    /// What is counted when it turned `before` into something else.
    fn events(self, before: u32) -> [Option<VmEvent>; 2] {
        let was_active = (before & ACTIVE != 0).then_some(VmEvent::Pgdeactivate);
        match self {
            Self::Activate => [Some(VmEvent::Pgactivate), None],
            Self::Deactivate | Self::DeactivateBusy => [was_active, None],
            Self::DeactivateToTail => [Some(VmEvent::Pgrotated), was_active],
            // `PGLAZYFREE` is counted where the page is given up.
            Self::LazyFree => [None, None],
            Self::ToTail => [Some(VmEvent::Pgrotated), None],
        }
    }
}

/// Pages that are to move, each with its stamp.
#[derive(Clone, Copy)]
struct Moving {
    len: usize,
    pages: [(u32, u32); BATCH],
}

impl Moving {
    const EMPTY: Self = Self {
        len: 0,
        pages: [(0, 0); BATCH],
    };
}

/// The other batches of `cpu_fbatches`.
struct MovingOfCpu(IrqSafeSpinLock<[Moving; MOVES]>);

/// Each CPU has them once [`make_batches`] made them. Until then the pages move at once.
static MOVING: [AtomicPtr<MovingOfCpu>; MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];
/// CPUs that have been seen to by [`make_batches`].
static CPUS_WITH_BATCHES: AtomicUsize = AtomicUsize::new(0);

fn moving(cpu: usize) -> Option<&'static MovingOfCpu> {
    // SAFETY: only `get_or_keep` stores there, batches that are kept for good.
    unsafe { MOVING[cpu % MAX_CPUS].load(Ordering::Acquire).as_ref() }
}

/// Make the batches of the CPUs that came since this was last called. May allocate, so
/// kswapd does it.
pub fn make_batches() {
    let cpus = narf_lib::smp::cpu_id_bound().min(MAX_CPUS);
    for slot in &MOVING[CPUS_WITH_BATCHES.load(Ordering::Acquire).min(cpus)..cpus] {
        let empty = || MovingOfCpu(IrqSafeSpinLock::new([Moving::EMPTY; MOVES]));
        if get_or_keep(slot, empty).is_none() {
            return;
        }
    }
    CPUS_WITH_BATCHES.fetch_max(cpus, Ordering::AcqRel);
}

/// `folio_batch_add_and_move`: `how` is to happen to the page at `phys`, if it is on a list
/// when its batch is full. The caller has the page. For any context.
pub(crate) fn queue(how: Move, phys: PhysAddr) {
    let Some((pfn, links)) = links_of(phys) else {
        return;
    };
    let page = (pfn, links.stamp.load(Ordering::Relaxed));
    let large = links.pages.load(Ordering::Relaxed) > 1;
    let Some(batches) = moving(current_cpu()) else {
        move_all_of(how, &[page]);
        return;
    };
    let full = {
        let mut batches = batches.0.lock();
        let batch = &mut batches[how as usize];
        batch.pages[batch.len] = page;
        batch.len += 1;
        (batch.len == BATCH || large).then(|| core::mem::replace(batch, Moving::EMPTY))
    };
    if let Some(full) = full {
        move_all_of(how, &full.pages[..full.len]);
    }
}

/// `folio_batch_move_lru` with one of the others.
fn move_all_of(how: Move, pages: &[(u32, u32)]) {
    let mut held: Option<Held> = None;
    for &(pfn, stamp) in pages {
        let phys = phys_of(pfn);
        // A page that is still in a batch on its way to a list has no list to move
        // on yet, but what the move says of it is not lost: it is written into its
        // word, which still says [`PENDING`], and the batch that adds it puts it on
        // the list that word then names. Without this a page given up with
        // `MADV_FREE` before it reached a list stayed an ordinary anonymous page,
        // which a pass without swap never looks at.
        loop {
            let word = cow::frame_memcg_word(phys);
            if word & KIND_BITS == 0 || word & LRU != 0 {
                break;
            }
            if word & PENDING == 0 {
                break;
            }
            let Some((_, links)) = links_of(phys) else {
                break;
            };
            if links.stamp.load(Ordering::Relaxed) != stamp {
                break;
            }
            let Some(after) = how.change(word) else {
                break;
            };
            if cow::replace_frame_word(phys, word, after) {
                let pages = u64::from(links.pages.load(Ordering::Relaxed));
                let (id, node) = (
                    split_frame_word(word).map_or(0, |(id, _)| id),
                    node_for_phys(phys.raw()),
                );
                for event in how.events(word).into_iter().flatten() {
                    count_event(event, pages);
                    crate::memcg::count_event(id, node, event, pages);
                }
                break;
            }
        }
        let word = cow::frame_memcg_word(phys);
        if word & LRU == 0 || word & KIND_BITS == 0 {
            continue;
        }
        let Some(lists) = Held::relock(&mut held, word, phys) else {
            continue;
        };
        let links = links_on_list(pfn);
        // Another page has the frame by now if that is not its stamp. It is on one of these
        // lists if the word still says so, and then it stays while the lock is held.
        let mut change = |word: u32| {
            let same = links.stamp.load(Ordering::Relaxed) == stamp;
            same.then(|| how.change(word)).flatten()
        };
        let moved = lists.rewrite((pfn, links), how.to_tail(), true, &mut change);
        if let Some((before, _)) = moved {
            let pages = u64::from(links.pages.load(Ordering::Relaxed));
            let (id, node) = (lists.id, lists.node);
            for event in how.events(before).into_iter().flatten() {
                count_event(event, pages);
                crate::memcg::count_event(id, node, event, pages);
            }
        }
    }
}

/// Empty the batches of one CPU.
fn drain_of(cpu: usize) {
    let new = {
        let mut batch = NEW_PAGES[cpu].0.lock();
        core::mem::replace(&mut *batch, NewPages::EMPTY)
    };
    add_all(&new);
    let Some(batches) = moving(cpu) else {
        return;
    };
    for how in Move::ALL {
        let pages = {
            let mut batches = batches.0.lock();
            core::mem::replace(&mut batches[how as usize], Moving::EMPTY)
        };
        if pages.len != 0 {
            move_all_of(how, &pages.pages[..pages.len]);
        }
    }
}

/// `lru_add_drain`: the batches of this CPU go to the lists. For any context.
#[inline(never)]
pub fn drain() {
    drain_of(current_cpu() % MAX_CPUS);
}

/// `lru_add_drain_all`: those of all CPUs do.
pub fn drain_all() {
    for cpu in 0..narf_lib::smp::cpu_id_bound().clamp(1, MAX_CPUS) {
        drain_of(cpu);
    }
}

// ── Pages that leave ───────────────────────────────────────────────

/// The page at `phys` moves to another frame. Its word, which was `word`, is gone already.
/// Before anything else has the frame. Returns what found its owner. For any context.
pub(crate) fn remove(phys: PhysAddr, word: u32) -> FileKey {
    let key = links_of(phys).map_or([0; 3], |(_, links)| links.key());
    remove_all([(phys, word)]);
    key
}

/// `__page_cache_release`, for several pages as `folios_put_refs` does it: they are freed.
/// Each comes with what its word was, which is gone already; those of the kernel are passed
/// over. Before anything else has their frames, and before the charges for them end.
/// For any context.
#[inline]
pub(crate) fn remove_all(pages: impl IntoIterator<Item = (PhysAddr, u32)>) {
    let mut held: Option<Held> = None;
    for (phys, word) in pages {
        let Some((pfn, links)) = links_of(phys) else {
            continue;
        };
        if word & KIND_BITS == 0 {
            // One of the kernel, which has emptied its part of the descriptor; or a page moved
            // out of the frame just when a fork left its note there ([`note_fork`]).
            if links.key[0].load(Ordering::Relaxed) != 0 {
                links.set_key([0; 3]);
            }
            continue;
        }
        if let Some(lru) = Lru::of_word(word).filter(|_| word & LRU != 0) {
            if let Some(Held { lists, guard, .. }) = Held::relock(&mut held, word, phys) {
                lists.unlink(guard, lru, pfn, links);
            }
        }
        links.clear();
    }
}

/// The page of a file at `phys` is found by `key`, for who reclaims
/// ([`crate::vmscan::register_file_owner`]). Its owner calls this once it has the page, before
/// anybody can look for it there.
pub fn set_file_key(phys: PhysAddr, key: FileKey) {
    if let Some((_, links)) = links_of(phys) {
        links.set_key(key);
    }
}

/// What a fork said of a page that it left to its child ([`note_fork`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForkNote {
    /// The fork family that has it (`folio->mapping`).
    pub(crate) family: u64,
    /// The address where it belongs in all of these (`folio->index`). See
    /// [`crate::region_backing::RegionBacking::home_offset`].
    pub(crate) home: u64,
    /// [`crate::AddressSpace::identity`] of the first of the family that left it to a child. A
    /// page goes to children only, and these have larger numbers. So whoever has it, and is not
    /// known to the reverse map, has none that is smaller. 0 if that is not certain.
    pub(crate) oldest: u64,
}

/// A fork of the address space `own`, which is in the fork family `family`, leaves the private
/// page at `phys` to its child, where nothing but a reference tells of it until the child
/// touches the page. Say so where reclaim finds the page, for
/// [`crate::address_space::fork_family`]. It belongs at `home` in both. `alone`: the parent
/// alone had it until now.
///
/// A page that KSM merged can belong at several places. Then the first stays, since ksmd knows
/// them all.
///
/// The caller has the page, whose word is `word`. Takes no lock and allocates nothing. Who
/// frees the frame clears the note, also if the page has just moved to another one.
#[inline]
pub(crate) fn note_fork(phys: PhysAddr, word: u32, family: u64, home: u64, alone: bool, own: u64) {
    if !matches!(split_frame_word(word), Some((_, PageKind::Anon))) {
        return;
    }
    let Some((_, links)) = links_of(phys) else {
        return;
    };
    if alone {
        links.set_key([family, home, own]);
    } else if links.key[0].load(Ordering::Relaxed) != family {
        // It came from swap, or another family has it too. Somebody else may have left it to a
        // child already.
        links.set_key([family, home, 0]);
    } else if links.key[2].load(Ordering::Relaxed) > own {
        links.key[2].fetch_min(own, Ordering::Relaxed);
    }
}

/// Whether a page with the word `word` is one that its program gave up with `MADV_FREE`
/// (`!folio_test_swapbacked`). It may have been written to since.
#[inline]
pub(crate) fn is_given_up(word: u32) -> bool {
    word & LAZYFREE != 0 && matches!(split_frame_word(word), Some((_, PageKind::Anon)))
}

/// What [`note_fork`] said of the page at `phys`. A hint: the page may be another one by now.
pub(crate) fn fork_note(phys: PhysAddr) -> Option<ForkNote> {
    let word = cow::frame_memcg_word(phys);
    split_frame_word(word).filter(|&(_, kind)| kind == PageKind::Anon)?;
    let [family, home, oldest] = links_of(phys)?.1.key();
    (family != 0).then_some(ForkNote {
        family,
        home,
        oldest,
    })
}

/// Whether reclaim leaves the page at `phys` alone from now on, because it is locked in
/// memory (`mlock_folio`, `munlock_folio`). For any context.
pub(crate) fn set_unevictable(phys: PhysAddr, stays: bool) {
    change_word(phys, |word| {
        let changes = word & KIND_BITS != 0 && (word & UNEVICTABLE != 0) != stays;
        // `mlock_folio_batch` and `lru_add`: one that stays is not active.
        changes.then_some(if stays {
            (word | UNEVICTABLE) & !ACTIVE
        } else {
            word & !UNEVICTABLE
        })
    });
}

// ── Isolation ──────────────────────────────────────────────────────

/// `SWAP_CLUSTER_MAX`: pages that are taken off the lists at a time.
pub(crate) const CLUSTER: usize = 32;

/// A page that was taken off its list.
#[derive(Clone, Copy, Debug)]
pub struct Isolated {
    /// The first frame of the folio.
    pub phys: PhysAddr,
    /// Its pages.
    pub pages: u32,
    /// Its word when it was taken.
    pub(crate) word: u32,
    /// See [`set_file_key`].
    pub key: FileKey,
}

impl Isolated {
    pub(crate) const NONE: Self = Self {
        phys: PhysAddr::new(0),
        pages: 0,
        word: 0,
        key: [0; 3],
    };
}

/// Pages off the lists, up to [`CLUSTER`] of them.
pub(crate) struct Cluster {
    len: usize,
    pages: [Isolated; CLUSTER],
}

impl Cluster {
    pub(crate) const fn new() -> Self {
        Self {
            len: 0,
            pages: [Isolated::NONE; CLUSTER],
        }
    }

    pub(crate) fn pages(&self) -> &[Isolated] {
        &self.pages[..self.len]
    }

    /// `false` if it is full.
    pub(crate) fn push(&mut self, page: Isolated) -> bool {
        let Some(slot) = self.pages.get_mut(self.len) else {
            return false;
        };
        *slot = page;
        self.len += 1;
        true
    }

    /// How many pages the folios have together.
    pub(crate) fn count(&self) -> u64 {
        self.pages().iter().map(|page| u64::from(page.pages)).sum()
    }
}

/// `SWAP_CLUSTER_MAX_SKIPPED`: so many folios of other zones are passed over under one hold of
/// the lock. Those that come then are taken, whether they are of use or not.
const MAX_SKIPPED: usize = CLUSTER << 10;

/// What pages a pass takes off a list.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scan {
    /// The highest zone (`reclaim_idx`).
    pub zone: Zone,
    /// The cgroup that the pass is for, 0 for none (`target_mem_cgroup`).
    pub target: u32,
    /// How many.
    pub wanted: usize,
}

/// `isolate_lru_folios`: take folios with as many pages as `scan` says, or a cluster if that
/// is less, from the old end of list `lru` of cgroup `id` on `node`, and put them into `taken`,
/// which is empty. Those of a higher zone go to the new end. Returns how many pages were
/// looked at, with those.
pub(crate) fn isolate((id, node): (u32, usize), lru: Lru, scan: Scan, taken: &mut Cluster) -> u64 {
    let Scan {
        zone,
        target,
        wanted,
    } = scan;
    let mut held = Held::lock(id, node);
    let Held { lists, guard, .. } = &mut held;
    let mut scanned = 0u64;
    let wanted = wanted.min(CLUSTER) as u64;
    let (mut first_skipped, mut skipped, mut skipped_pages) = (0, 0, 0);
    while scanned < wanted {
        let Some(pfn) = (guard.0.get(lru as usize))
            .map(|ends| ends.oldest)
            // Once around: only pages that were passed over are left.
            .filter(|pfn| *pfn != 0 && *pfn != first_skipped)
        else {
            break;
        };
        let phys = phys_of(pfn);
        let links = links_on_list(pfn);
        let pages = links.pages.load(Ordering::Relaxed);
        if Zone::of_phys(phys.raw()).index() > zone.index() && skipped < MAX_SKIPPED {
            lists.unlink(guard, lru, pfn, links);
            lists.link(guard, lru, pfn, links, false);
            if skipped == 0 {
                first_skipped = pfn;
            }
            skipped += 1;
            skipped_pages += u64::from(pages);
            continue;
        }
        scanned += u64::from(pages.max(1));
        let word = cow::frame_memcg_word(phys);
        lists.unlink(guard, lru, pfn, links);
        if word & LRU != 0 && cow::replace_frame_word(phys, word, word & !LRU) {
            links.older.store(target, Ordering::Relaxed);
            taken.push(Isolated {
                phys,
                pages,
                word: word & !LRU,
                key: links.key(),
            });
        } else {
            // Somebody frees it and waits for the lock, or sets a mark in its word just now.
            lists.link(guard, lru, pfn, links, false);
        }
    }
    drop(held);
    if skipped_pages != 0 {
        count_event(VmEvent::PgskipNormal, skipped_pages);
    }
    scanned + skipped_pages
}

/// The cgroup that the pass is for which has the page at `phys` off its list just now; 0 if
/// that is for all, or if there is none.
pub(crate) fn taken_for(phys: PhysAddr) -> u32 {
    let word = cow::frame_memcg_word(phys);
    links_of(phys)
        .filter(|_| word & KIND_BITS != 0 && word & (LRU | PENDING) == 0)
        .map_or(0, |(_, links)| links.older.load(Ordering::Relaxed))
}

/// `folio_nr_pages` of the folio at `phys`, which is on a list or on its way there.
pub(crate) fn folio_pages(phys: PhysAddr) -> u64 {
    let pages = |(_, links): (u32, &PageLinks)| links.pages.load(Ordering::Relaxed);
    u64::from(links_of(phys).map_or(1, pages).max(1))
}

/// `page_folio`: the first frame of the folio that has the one at `phys`. `None` if it is of
/// none that belongs on a list. The caller has the page.
pub(crate) fn folio_of(phys: PhysAddr) -> Option<PhysAddr> {
    links_of(phys)?;
    // A folio lies at a multiple of its size, and only its first frame has a word.
    (0..=MAX_ORDER)
        .map(|order| PhysAddr::new(phys.raw() & !((PAGE_SIZE << order) - 1)))
        .find(|&first| {
            links_of(first).is_some()
                && cow::frame_memcg_word(first) & KIND_BITS != 0
                && (phys.raw() - first.raw()) / PAGE_SIZE < folio_pages(first)
        })
}

/// `folio_isolate_lru`: take the page at `phys` off its list. `None` if it is on none. The
/// caller has the page.
pub(crate) fn isolate_page(phys: PhysAddr) -> Option<Isolated> {
    let page = links_of(phys)?;
    let mut held = None;
    loop {
        let word = cow::frame_memcg_word(phys);
        if word & LRU == 0 {
            return None;
        }
        let lru = Lru::of_word(word)?;
        let locked = Held::relock(&mut held, word, phys)?;
        if cow::replace_frame_word(phys, word, word & !LRU) {
            let Held { lists, guard, .. } = locked;
            lists.unlink(guard, lru, page.0, page.1);
            return Some(Isolated {
                phys,
                pages: page.1.pages.load(Ordering::Relaxed),
                word: word & !LRU,
                key: page.1.key(),
            });
        }
    }
}

/// Put `page`, which was just isolated, back if it is one that reclaim leaves alone. Whether
/// it is.
pub(crate) fn put_back_if_unevictable(page: &Isolated) -> bool {
    let stays = Lru::of_word(page.word) == Some(Lru::Unevictable);
    if stays {
        put_back([page], 0, 0, |_| false);
    }
    stays
}

/// `move_folios_to_lru`: put `pages` on their lists again, each with the marks `clear` taken
/// from its word and `set` added, as the oldest one if `oldest` says so of it. One that was
/// freed meanwhile stays off. Returns how many pages came back, and how many of them are
/// active.
pub(crate) fn put_back<'a>(
    pages: impl IntoIterator<Item = &'a Isolated>,
    clear: u32,
    set: u32,
    oldest: impl Fn(u32) -> bool,
) -> (u64, u64) {
    let mut held: Option<Held> = None;
    let (mut back, mut active) = (0, 0);
    for page in pages {
        let Some(place) = links_of(page.phys) else {
            continue;
        };
        loop {
            let word = cow::frame_memcg_word(page.phys);
            // Another page, or somebody was quicker.
            if word & (LRU | PENDING) != 0 || word & KIND_BITS == 0 {
                break;
            }
            let Some(lists) = Held::relock(&mut held, word, page.phys) else {
                break;
            };
            let mut after = (word & !clear) | set | LRU;
            if Lru::of_word(after) == Some(Lru::Unevictable) {
                after &= !ACTIVE;
            }
            if lists.put(place, (word, after), oldest(after)) {
                back += u64::from(page.pages);
                if after & ACTIVE != 0 {
                    active += u64::from(page.pages);
                    // `workingset_age_nonresident`
                    let (id, node) = (lists.id, lists.node);
                    age(id, node, page.pages as usize);
                }
                break;
            }
        }
    }
    (back, active)
}

/// `mod_lruvec_state`: `event` counts for `pages` pages of cgroup `id` on `node`, in
/// `/proc/vmstat` and in the `memory.stat` of the cgroup.
pub(crate) fn count_state(id: u32, node: usize, event: VmEvent, pages: u64) {
    crate::vmstat::count_node_event(node, event, pages);
    crate::memcg::count_event(id, node, event, pages);
}

#[cfg(feature = "kernel-test")]
#[path = "lru_tests.rs"]
pub(crate) mod tests;
