// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): arch/arm64/include/asm/pgtable.h, include/linux/pgtable.h.

//! Leaves of user pages: how a page is aged, given up, and replaced by a swap entry.
//!
//! x86_64 and aarch64 have the same tables here, four levels of 512 entries, so the steps are
//! the same for both. What differs is behind [`crate::paging`]: which bits a leaf has, and who
//! has to forget what about it. Leaves of 2 MiB and more are left alone.
//!
//! A leaf changes with one atomic update, because the hardware may set its accessed or dirty
//! bit at any moment and does not know the lock of the page tables.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::paging::{self, FlushRun, MapError, PageTable, PageTableEntry, PtFlags};
use crate::swap::SwapPte;
use crate::{PhysAddr, VirtAddr};

/// The entry for `virt` in a table with `level` levels of tables below it.
const fn index(virt: VirtAddr, level: u32) -> usize {
    ((virt.as_u64() >> (12 + 9 * level)) & 0x1ff) as usize
}

/// The table with the 4 KiB leaf of `virt`. `None` if there is none, or a huge leaf in its
/// place. The caller keeps the tables under `root`, which is live, in place.
fn leaf_table(root: PhysAddr, virt: VirtAddr) -> Option<*mut PageTable> {
    let mut table = root;
    for level in (1..=3).rev() {
        let entries = table.kernel_ptr::<PageTable>();
        // SAFETY: the root by the caller's contract, and below it a table that an entry
        // of the one above names. The kernel's map of memory covers them.
        let entry = unsafe { (&raw const (*entries).entries[index(virt, level)]).read_volatile() };
        table = entry.next_table()?;
    }
    Some(table.kernel_mut_ptr::<PageTable>())
}

/// The slot of the 4 KiB leaf of `virt`, whatever it holds. The caller keeps the tables
/// under `root`, which is live, in place.
///
/// Nothing is allocated: a swap entry only ever stands where a page was mapped, so its tables
/// are there.
pub(crate) fn walk_to_leaf(root: PhysAddr, virt: VirtAddr) -> Option<*mut u64> {
    let table = leaf_table(root, virt)?;
    // SAFETY: `leaf_table` returned a live table, and the index is within it.
    Some(unsafe { (&raw mut (*table).entries[index(virt, 0)]).cast::<u64>() })
}

/// Run `f` on the present 4 KiB leaf that maps `virt`, with the lock of the page tables held,
/// so that no unmap frees the page or a table meanwhile. `None` if there is none.
///
/// # Safety
/// `root` must be live and identity-reachable.
pub(crate) unsafe fn with_leaf<R>(
    root: PhysAddr,
    virt: VirtAddr,
    f: impl FnOnce(&AtomicU64) -> R,
) -> Option<R> {
    if !paging::is_canonical(virt) {
        return None;
    }
    let _tables = paging::pt_lock_for(root).lock();
    let leaf = walk_to_leaf(root, virt)?;
    // SAFETY: a leaf is an aligned `u64` in a live table, which the lock keeps in place.
    let slot = unsafe { &*(leaf as *const AtomicU64) };
    PageTableEntry::from_raw(slot.load(Ordering::Relaxed))
        .is_present()
        .then(|| f(slot))
}

/// Run `f` on each present 4 KiB leaf of the `pages` pages from `base` on, with its page index
/// and address, all under one hold of the lock of the page tables.
///
/// # Safety
/// As [`with_leaf`].
unsafe fn for_each_leaf(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut f: impl FnMut(u64, VirtAddr, &AtomicU64),
) -> Result<(), MapError> {
    if base.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let last = (pages.max(1) - 1)
        .checked_mul(4096)
        .and_then(|span| base.as_u64().checked_add(span))
        .ok_or(MapError::NonCanonical)?;
    // Both ends in the same half of the address space.
    if !paging::is_canonical(base)
        || !paging::is_canonical(VirtAddr::new(last))
        || (base.as_u64() ^ last) >> 47 != 0
    {
        return Err(MapError::NonCanonical);
    }
    let _tables = paging::pt_lock_for(root).lock();
    let mut table = None;
    for page in 0..pages {
        let virt = VirtAddr::new(base.as_u64() + page * 4096);
        let slot = index(virt, 0);
        if page == 0 || slot == 0 {
            table = leaf_table(root, virt);
        }
        let Some(table) = table else {
            continue;
        };
        // SAFETY: a live table, which the lock keeps in place; a leaf is an aligned `u64`.
        let slot = unsafe { &*(&raw const (*table).entries[slot]).cast::<AtomicU64>() };
        if PageTableEntry::from_raw(slot.load(Ordering::Relaxed)).is_present() {
            f(page, virt, slot);
        }
    }
    Ok(())
}

/// `ptep_test_and_clear_young`: whether the page at `virt` was used since this was last asked.
/// `None` without a present 4 KiB leaf.
///
/// The bit is a hint, so nobody is made to forget a translation, and none is waited for: a CPU
/// that still has it may use the page without setting the bit again. The page then looks idle
/// for a while. If it is swapped out for that, its next use reads it back.
///
/// # Safety
/// As [`with_leaf`].
pub unsafe fn test_and_clear_accessed(root: PhysAddr, virt: VirtAddr) -> Option<bool> {
    let accessed = PtFlags::ACCESSED.bits();
    // SAFETY: forwarded.
    unsafe {
        with_leaf(root, virt, |leaf| {
            leaf.fetch_and(!accessed, Ordering::Relaxed) & accessed != 0
        })
    }
}

/// `ptep_clear_flush_young`: [`test_and_clear_accessed`] for reclaim, which asks again soon.
/// Where the architecture asks for it, the CPUs are told to forget a page that was used. Nobody
/// waits until they have.
///
/// # Safety
/// As [`with_leaf`].
pub unsafe fn test_and_clear_accessed_for_reclaim(root: PhysAddr, virt: VirtAddr) -> Option<bool> {
    // SAFETY: forwarded.
    let accessed = unsafe { test_and_clear_accessed(root, virt) };
    if accessed == Some(true) {
        paging::forget_accessed(virt);
    }
    accessed
}

/// Pages that [`used_pages`] and [`mark_used`] know of at once.
pub(crate) const USED_PAGES: usize = u64::BITS as usize;

/// `pte_young` for the `pages` pages from `base` on, [`USED_PAGES`] at most: whether each was
/// used since that was last asked, the first one in the lowest bit.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn used_pages(root: PhysAddr, base: VirtAddr, pages: usize) -> u64 {
    let mut used = 0;
    let look = |page: u64, _: VirtAddr, leaf: &AtomicU64| {
        let accessed = leaf.load(Ordering::Relaxed) & PtFlags::ACCESSED.bits() != 0;
        used |= u64::from(accessed) << page;
    };
    // SAFETY: forwarded.
    let walked = unsafe { for_each_leaf(root, base, pages.min(USED_PAGES) as u64, look) };
    walked.map_or(0, |()| used)
}

/// `pte_mkyoung` for those of the pages from `base` on that `used` names as [`used_pages`]
/// does, if they are mapped.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn mark_used(root: PhysAddr, base: VirtAddr, used: u64) {
    let mark = |page: u64, _: VirtAddr, leaf: &AtomicU64| {
        if (used >> page) & 1 != 0 {
            leaf.fetch_or(PtFlags::ACCESSED.bits(), Ordering::Relaxed);
        }
    };
    if used != 0 {
        let pages = u64::from(u64::BITS - used.leading_zeros());
        // SAFETY: forwarded.
        let _ = unsafe { for_each_leaf(root, base, pages, mark) };
    }
}

/// Test-only: have the page at `virt` look used, as an access does that kernel tests cannot
/// make through page tables no CPU has loaded. Returns whether it has a present 4 KiB leaf.
///
/// # Safety
/// As [`with_leaf`].
#[doc(hidden)]
pub unsafe fn __set_accessed_for_test(root: PhysAddr, virt: VirtAddr) -> bool {
    // SAFETY: forwarded.
    unsafe {
        with_leaf(root, virt, |leaf| {
            leaf.fetch_or(PtFlags::ACCESSED.bits(), Ordering::Relaxed);
        })
    }
    .is_some()
}

/// Store software-defined non-present leaves (swap entries) for user pages
/// that have no leaf yet, building the page tables above them: `fork` copying
/// a swap entry to the child, and mremap moving one. All of them are stored,
/// or none: a failure clears the ones already written. Tables that a failed
/// call built stay, empty, until the address space or a later unmap frees
/// them.
///
/// A page whose leaf is not empty fails the call with
/// [`MapError::AlreadyMapped`]. No invalidation is needed: a not-present
/// translation is never cached.
///
/// # Safety
/// `root` must be a live, identity-reachable user root, and the caller
/// must keep every named page's mapping stable (the owning region lock).
pub(crate) unsafe fn install_nonpresent_leaves(
    root: PhysAddr,
    leaves: &[(VirtAddr, u64)],
) -> Result<(), MapError> {
    let _tables = paging::pt_lock_for(root).lock();
    let mut failure = None;
    let mut stored = 0usize;
    for &(virt, raw) in leaves {
        debug_assert!(raw != 0 && !PageTableEntry::from_raw(raw).is_present());
        // SAFETY: forwarded live-root contract, with the root lock held.
        match unsafe { user_leaf_slot(root, virt, None) } {
            Ok(slot) if slot.raw() == 0 => *slot = PageTableEntry::from_raw(raw),
            Ok(_) => {
                failure = Some(MapError::AlreadyMapped);
                break;
            }
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
        stored += 1;
    }
    let Some(error) = failure else {
        return Ok(());
    };
    for &(virt, _) in &leaves[..stored] {
        // SAFETY: as above; this call stored the leaf, so its tables exist.
        if let Ok(slot) = unsafe { user_leaf_slot(root, virt, None) } {
            *slot = PageTableEntry::EMPTY;
        }
    }
    Err(error)
}

/// [`install_nonpresent_leaves`] for one page in the address space of anybody. The current
/// task may have nothing to do with the page tables that this needs, so whoever is charged for
/// `space` is charged for those.
///
/// # Safety
/// `root` must be a live, identity-reachable user root, and the owning region lock must keep
/// everybody else from the leaf.
pub(crate) unsafe fn install_swap_leaf(
    root: PhysAddr,
    virt: VirtAddr,
    raw: u64,
    space: &crate::KernelCharge,
) -> Result<(), MapError> {
    debug_assert!(raw != 0 && !PageTableEntry::from_raw(raw).is_present());
    let _tables = paging::pt_lock_for(root).lock();
    // SAFETY: forwarded live-root contract, with the root lock held.
    let slot = unsafe { user_leaf_slot(root, virt, Some(space)) }?;
    if slot.raw() != 0 {
        return Err(MapError::AlreadyMapped);
    }
    *slot = PageTableEntry::from_raw(raw);
    Ok(())
}

/// The level-1 slot of user page `virt`, building the tables above it, for which the
/// current task is charged, or whoever is for `space` if there is one.
///
/// # Safety
/// `root` is a live, identity-reachable root whose [`paging::pt_lock_for`] lock
/// the caller holds for as long as it uses the slot.
unsafe fn user_leaf_slot<'a>(
    root: PhysAddr,
    virt: VirtAddr,
    space: Option<&crate::KernelCharge>,
) -> Result<&'a mut PageTableEntry, MapError> {
    if !paging::is_canonical(virt) {
        return Err(MapError::NonCanonical);
    }
    if virt.as_u64() & 0xFFF != 0 {
        return Err(MapError::UnalignedVirt);
    }
    let mut table = root;
    for level in (1..=3).rev() {
        // SAFETY: `table` is the root, or a table a present entry of its
        // parent names; both are identity-reachable, and the root lock
        // excludes every other mutator.
        let entries = unsafe { &mut *table.kernel_mut_ptr::<PageTable>() };
        let slot = &mut entries.entries[index(virt, level)];
        // SAFETY: a live slot under the root lock.
        table = unsafe { paging::ensure_user_table(slot, virt, space)? };
    }
    // SAFETY: as above, for the level-1 table.
    let leaves = unsafe { &mut *table.kernel_mut_ptr::<PageTable>() };
    Ok(&mut leaves.entries[index(virt, 0)])
}

/// What stands in the leaf of a page while it moves (`make_readable_migration_entry`), with what
/// the leaf said of its use. No swap area has its type ([`crate::swap::MAX_SWAP_AREAS`]), and the
/// lowest bit of its offset tells it from [`crate::swap::POISONED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MovingLeaf {
    /// Nothing was written since `/proc/<pid>/clear_refs` (the opposite of
    /// `pte_swp_soft_dirty`).
    pub(crate) soft_clean: bool,
    pub(crate) given_up: bool,
    pub(crate) written: bool,
}

impl MovingLeaf {
    fn of(leaf: PageTableEntry) -> Self {
        Self {
            soft_clean: leaf.is_soft_clean(),
            given_up: leaf.is_given_up(),
            written: leaf.is_written(),
        }
    }

    const fn encode(self) -> u64 {
        SwapPte {
            swap_type: SwapPte::MAX_TYPE,
            offset: 1
                | (self.soft_clean as u64) << 1
                | (self.given_up as u64) << 2
                | (self.written as u64) << 3,
        }
        .encode()
    }

    const fn decode(raw: u64) -> Option<Self> {
        match SwapPte::decode(raw) {
            Some(SwapPte {
                swap_type: SwapPte::MAX_TYPE,
                offset,
            }) if offset & 1 != 0 => Some(Self {
                soft_clean: offset & 1 << 1 != 0,
                given_up: offset & 1 << 2 != 0,
                written: offset & 1 << 3 != 0,
            }),
            _ => None,
        }
    }
}

/// What [`take_moving_leaf`] left in the leaf of `virt`. `None` if the page has another leaf or
/// none.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn moving_leaf(root: PhysAddr, virt: VirtAddr) -> Option<MovingLeaf> {
    let _tables = paging::pt_lock_for(root).lock();
    // SAFETY: a leaf is an aligned `u64` in a live table, which the lock keeps in place.
    let slot = unsafe { &*(walk_to_leaf(root, virt)? as *const AtomicU64) };
    MovingLeaf::decode(slot.load(Ordering::Relaxed))
}

/// The page at `virt`, which moves, counts as not written from now on, also with the leaf that
/// it gets (`pte_swp_clear_soft_dirty`).
///
/// # Safety
/// As [`with_leaf`].
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn mark_moving_soft_clean(root: PhysAddr, virt: VirtAddr) {
    let _tables = paging::pt_lock_for(root).lock();
    let Some(slot) = walk_to_leaf(root, virt) else {
        return;
    };
    // SAFETY: a leaf is an aligned `u64` in a live table, which the lock keeps in place.
    let slot = unsafe { &*(slot as *const AtomicU64) };
    if let Some(leaf) = MovingLeaf::decode(slot.load(Ordering::Relaxed)) {
        let clean = MovingLeaf {
            soft_clean: true,
            ..leaf
        };
        // The hardware does not write to a leaf that is not present.
        slot.store(clean.encode(), Ordering::Release);
    }
}

/// Take away the present 4 KiB leaf that maps `virt` to `phys`, because the page moves, and
/// return it (`try_to_migrate_one`). A [`MovingLeaf`] keeps its place, and its page table. `None`
/// if there is no such leaf.
///
/// The caller MUST have every CPU forget the page before it is copied.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn take_moving_leaf(
    root: PhysAddr,
    virt: VirtAddr,
    phys: PhysAddr,
) -> Option<PageTableEntry> {
    // SAFETY: forwarded.
    unsafe {
        with_leaf(root, virt, |leaf| {
            // Software changes a leaf under the lock alone, and the hardware its bits of use.
            let taken = leaf.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |now| {
                let now = PageTableEntry::from_raw(now);
                (now.addr() == phys).then(|| MovingLeaf::of(now).encode())
            });
            taken.ok().map(PageTableEntry::from_raw)
        })
    }
    .flatten()
}

/// Put `leaf` where [`take_moving_leaf`] took one away (`remove_migration_pte`), or with `None`
/// nothing. Whether its place was still kept.
///
/// # Safety
/// As [`with_leaf`]. `leaf` names a live frame, which the mapping of `virt` has.
pub(crate) unsafe fn put_moving_leaf(
    root: PhysAddr,
    virt: VirtAddr,
    leaf: Option<PageTableEntry>,
) -> bool {
    if let Some(leaf) = leaf {
        // SAFETY: forwarded.
        unsafe { paging::before_user_leaf(virt, leaf) };
    }
    let put = |raw| {
        let moving = MovingLeaf::decode(raw)?;
        Some(match leaf {
            Some(leaf) if moving.soft_clean => leaf.soft_clean().raw(),
            Some(leaf) => leaf.raw(),
            None => 0,
        })
    };
    let kept = {
        let _tables = paging::pt_lock_for(root).lock();
        walk_to_leaf(root, virt).is_some_and(|slot| {
            // SAFETY: a leaf is an aligned `u64` in a live table, which the lock keeps in place.
            let slot = unsafe { &*(slot as *const AtomicU64) };
            slot.fetch_update(Ordering::AcqRel, Ordering::Relaxed, put)
                .is_ok()
        })
    };
    if kept && leaf.is_some() {
        paging::settle_absent(1, core::iter::once(virt));
    }
    kept
}

/// `folio_mark_lazyfree` for the page in `phys`, of which its program has no leaf: it counts, if
/// nobody gave it up before.
pub(crate) fn count_given_up(phys: PhysAddr) {
    if !crate::lru::is_given_up(crate::frame::cow::frame_memcg_word(phys)) {
        crate::vmstat::count_event(crate::vmstat::VmEvent::Pglazyfree, 1);
        count_lazyfree((crate::memcg::of_frame(phys), 1));
    }
}

/// `count_memcg_events` in `lru_lazyfree`, for so many pages of a memory cgroup, 0 being
/// none.
fn count_lazyfree((id, pages): (u32, u64)) {
    crate::memcg::count_event(id, 0, crate::vmstat::VmEvent::Pglazyfree, pages);
}

/// Mark every present 4 KiB leaf in the run as MADV_FREE'd: set the software
/// [`PtFlags::LAZYFREE`] bit and make the page look neither used nor written, while the
/// leaf stays present. A page that is not written afterwards can go
/// without IO ([`lazyfree_take_clean_4kb_range`]). How a store shows is up to the
/// architecture: on x86_64 the CPU sets the dirty bit of the leaf, without a fault; on
/// aarch64 the leaf is read-only, and the fault that a store takes makes it writable
/// again (`AddressSpace::serve_present_leaf`).
///
/// This CPU has forgotten the old translations when this returns, on aarch64 every CPU has.
/// The caller MUST have the others forget them (`flush_region_broadcast`) before it relies on
/// the marks: a CPU that still knows the page as written would write to it without a trace.
///
/// A leaf at a page index (from `base`) that `markable` rejects is left
/// exactly as it is: the address-space caller rejects frames pinned for
/// device access, whose device writes never show in the leaf (see
/// [`lazyfree_cancel_4kb`]). `markable` runs under the root lock, so it must
/// take no lock; callers decide from state they gathered beforehand.
///
/// Returns the number of leaves marked.
///
/// # Safety
/// As [`with_leaf`], and the run lies inside a bookkept region of this address space.
pub unsafe fn lazyfree_mark_4kb_range(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut markable: impl FnMut(u64) -> bool,
) -> Result<u64, MapError> {
    let mut marked = 0;
    let mut given_up = 0;
    let mut of_cgroup = (0, 0);
    let mut flush = FlushRun::new(pages);
    let mark = |page: u64, virt: VirtAddr, leaf: &AtomicU64| {
        if !markable(page) {
            return;
        }
        let given = |raw| Some(PageTableEntry::from_raw(raw).given_up().raw());
        let Ok(old) = leaf.fetch_update(Ordering::AcqRel, Ordering::Relaxed, given) else {
            return;
        };
        let old = PageTableEntry::from_raw(old);
        marked += 1;
        let word = crate::frame::cow::frame_memcg_word(old.addr());
        if !old.is_given_up() && !crate::lru::is_given_up(word) {
            given_up += 1;
            // Pages beside each other are mostly of one cgroup.
            let id = crate::memcg::of_frame(old.addr());
            if id != of_cgroup.0 {
                count_lazyfree(of_cgroup);
                of_cgroup = (id, 0);
            }
            of_cgroup.1 += 1;
        }
        flush.page(virt);
    };
    // SAFETY: forwarded.
    unsafe { for_each_leaf(root, base, pages, mark)? };
    flush.finish();
    // `folio_mark_lazyfree`: one that was given up before, by whomever, counts no more.
    crate::vmstat::count_event(crate::vmstat::VmEvent::Pglazyfree, given_up);
    count_lazyfree(of_cgroup);
    Ok(marked)
}

/// Drop the marks of the present 4 KiB leaf mapping `virt` which say that the page was not
/// written ([`PtFlags::UNWRITTEN`]), returning whether [`PtFlags::LAZYFREE`] was among them.
/// Called when a page is pinned or written through the kernel alias: that
/// write never shows in this leaf, which is what Linux covers by
/// taking a writable, dirty PTE for a `FOLL_WRITE` pin (`follow_page_pte`,
/// `FOLL_TOUCH`). Only software bits change, atomically, so a concurrent
/// hardware update is kept and no TLB invalidation is needed.
///
/// # Safety
/// As [`with_leaf`].
pub unsafe fn lazyfree_cancel_4kb(root: PhysAddr, virt: VirtAddr) -> bool {
    let marks = PtFlags::UNWRITTEN.bits();
    // SAFETY: forwarded.
    unsafe {
        with_leaf(root, virt, |leaf| {
            leaf.fetch_and(!marks, Ordering::AcqRel) & PtFlags::LAZYFREE.bits() != 0
        })
    }
    .unwrap_or(false)
}

/// Whether MADV_FREE gave up the page of `leaf`, and nothing was written to it through this
/// leaf since.
fn is_unwanted(leaf: PageTableEntry) -> bool {
    leaf.is_given_up() && !leaf.is_written()
}

/// The pages from `base` on, [`USED_PAGES`] of `pages` at most, whose leaves `is` takes, the
/// first one in the lowest bit.
///
/// # Safety
/// As [`with_leaf`].
unsafe fn pages_where(
    root: PhysAddr,
    base: VirtAddr,
    pages: usize,
    is: impl Fn(PageTableEntry) -> bool,
) -> u64 {
    let mut found = 0;
    let look = |page: u64, _: VirtAddr, leaf: &AtomicU64| {
        let leaf = PageTableEntry::from_raw(leaf.load(Ordering::Acquire));
        found |= u64::from(is(leaf)) << page;
    };
    // SAFETY: forwarded.
    let walked = unsafe { for_each_leaf(root, base, pages.min(USED_PAGES) as u64, look) };
    walked.map_or(0, |()| found)
}

/// Those of the `pages` pages from `base` on, [`USED_PAGES`] at most, that have a leaf, as
/// [`used_pages`] names them.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn mapped_pages(root: PhysAddr, base: VirtAddr, pages: usize) -> u64 {
    // SAFETY: forwarded.
    unsafe { pages_where(root, base, pages, |_| true) }
}

/// Those that MADV_FREE gave up, and to which nothing was written through their leaves since.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn given_up_pages(root: PhysAddr, base: VirtAddr, pages: usize) -> u64 {
    // SAFETY: forwarded.
    unsafe { pages_where(root, base, pages, is_unwanted) }
}

/// Take `leaf`, a present one, away if [`is_unwanted`] says so, and return what it was. See
/// [`lazyfree_take_clean_4kb_range`] for a store that comes at the same time. The lock of the
/// tables is held.
fn take_unwanted(leaf: &AtomicU64) -> Option<u64> {
    if !is_unwanted(PageTableEntry::from_raw(leaf.load(Ordering::Acquire))) {
        return None;
    }
    let old = leaf.swap(0, Ordering::AcqRel);
    if is_unwanted(PageTableEntry::from_raw(old)) {
        return Some(old);
    }
    leaf.store(old, Ordering::Release);
    None
}

/// Take the leaf of `virt` away if MADV_FREE gave the page up and nothing was written to it
/// through the leaf since. Returns what the leaf was, for [`put_back`]. `None` if it is not so,
/// and then it stays as it is. The caller has every CPU forget the page.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn take_given_up(root: PhysAddr, virt: VirtAddr) -> Option<u64> {
    // SAFETY: forwarded.
    unsafe { with_leaf(root, virt, take_unwanted) }.flatten()
}

/// [`take_given_up`] for the pages that [`given_up_pages`] names. Returns which leaves went.
/// Whoever takes them keeps what they said somewhere else.
///
/// As for [`lazyfree_mark_4kb_range`], the caller has the other CPUs forget the run.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn take_given_up_pages(root: PhysAddr, base: VirtAddr, pages: usize) -> u64 {
    let pages = pages.min(USED_PAGES) as u64;
    let mut taken = 0;
    let mut flush = FlushRun::new(pages);
    let take = |page: u64, virt: VirtAddr, leaf: &AtomicU64| {
        if take_unwanted(leaf).is_some() {
            taken |= 1 << page;
            flush.page(virt);
        }
    };
    // SAFETY: forwarded. An error comes before the first page.
    let _ = unsafe { for_each_leaf(root, base, pages, take) };
    flush.finish();
    taken
}

/// Put `leaf`, which [`take_given_up`] took from `virt`, back. The page is where it was, and
/// nobody else changed the leaf since.
///
/// # Safety
/// As [`with_leaf`].
pub(crate) unsafe fn put_back(root: PhysAddr, virt: VirtAddr, leaf: u64) {
    let _tables = paging::pt_lock_for(root).lock();
    if let Some(slot) = walk_to_leaf(root, virt) {
        // SAFETY: a leaf is an aligned `u64` in a live table, which the lock keeps in place.
        unsafe { &*(slot as *const AtomicU64) }.store(leaf, Ordering::Release);
    }
    // As after `swap::restore_swap_out_leaves`.
    paging::settle_absent(0, core::iter::empty());
}

/// What [`lazyfree_take_clean_4kb_range`] does with a page that MADV_FREE gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LazyFree {
    /// Retire it.
    Take,
    /// It is in use after all: it stays, and is not given up any more.
    Keep,
}

/// Retire the still-clean [`PtFlags::LAZYFREE`] leaves in the run: each such
/// leaf is atomically swapped to EMPTY and reported through `take(phys, va)`;
/// a leaf of a page that was stored to after MADV_FREE
/// instead has its LAZYFREE bit cleared and stays mapped. The atomic swap
/// orders against the page walker's locked D-bit assist on x86_64: an assist that
/// lands first is visible in the swapped-out entry (the page is kept), one
/// that starts after the swap finds the leaf empty and takes the ordinary
/// demand-fault path instead of writing. Non-LAZYFREE leaves are untouched.
///
/// What becomes of the clean leaf at a page index (from `base`) is for `verdict` to
/// say. With [`LazyFree::Keep`] it is never retired: its LAZYFREE bit is cleared and
/// it stays mapped, as for a dirty leaf. The address-space caller has frames kept that
/// are pinned for device access; like `markable` above, the callback runs under the
/// root lock and must take no lock. Linux backs off such a page in `try_to_unmap_one`
/// (`ref_count != 1 + map_count`) and relies on the pinner marking the folio
/// dirty; a device write never shows in this leaf and NARF pins
/// carry no dirty mark, so the mark is dropped instead.
///
/// As for [`lazyfree_mark_4kb_range`], the caller MUST have the other CPUs forget the
/// run before freeing any reported frame: they may still hold a read translation for it.
///
/// Returns the number of leaves retired.
///
/// # Safety
/// As [`lazyfree_mark_4kb_range`].
pub unsafe fn lazyfree_take_clean_4kb_range(
    root: PhysAddr,
    base: VirtAddr,
    pages: u64,
    mut verdict: impl FnMut(u64) -> LazyFree,
    mut take: impl FnMut(PhysAddr, VirtAddr),
) -> Result<u64, MapError> {
    let given_up = PtFlags::LAZYFREE.bits();
    let mut taken = 0;
    let mut flush = FlushRun::new(pages);
    let retire = |page: u64, virt: VirtAddr, leaf: &AtomicU64| {
        let now = PageTableEntry::from_raw(leaf.load(Ordering::Relaxed));
        if !now.is_given_up() {
            return;
        }
        let what = if now.is_written() {
            // Since MADV_FREE: the page is live again.
            LazyFree::Keep
        } else {
            verdict(page)
        };
        if what == LazyFree::Keep {
            // The MMU ignores the bit, so no translation needs to be forgotten.
            leaf.fetch_and(!given_up, Ordering::AcqRel);
            return;
        }
        let old = PageTableEntry::from_raw(leaf.swap(0, Ordering::AcqRel));
        if old.is_written() {
            // A store came between the look and the swap: the page is live. The lock of
            // the tables is still held, so no software changed the leaf since.
            leaf.store(old.raw() & !given_up, Ordering::Release);
            return;
        }
        take(old.addr(), virt);
        taken += 1;
        flush.page(virt);
    };
    // SAFETY: forwarded.
    unsafe { for_each_leaf(root, base, pages, retire)? };
    flush.finish();
    Ok(taken)
}
