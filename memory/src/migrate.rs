// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Physical-frame migration — the compaction primitive that relocates a frame
//! and repoints every mapping of it.
//!
//! It composes two pieces this crate now has: the reverse map ([`crate::rmap`],
//! frame → owner `(root, va)`) and — because `memory` cannot enumerate address
//! spaces without a dependency cycle — a pluggable **resolver** that maps a
//! page-table `root` back to its live `Arc<AddressSpace>`. The task/scheduler
//! layer implements [`AddressSpaceResolver`] and installs it at boot, exactly
//! like the [`oom::OomKiller`](crate::oom::OomKiller) seam. Reclaim finds the mappings of a
//! page the same way ([`crate::vmscan`]).
//!
//! `migrate_frame` (a later change) walks a frame's rmap owners, resolves each
//! owning address space through this seam, and relocates via
//! [`AddressSpace::relocate_page`](crate::address_space::AddressSpace::relocate_page).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use narf_lib::sync::IrqSafeSpinLock;

use crate::address_space::fork_family::{self, Places};
use crate::address_space::{AddressSpace, RegionPerms};
use crate::rmap::Owner;
use crate::vmstat::{count_event, VmEvent};
use crate::{PhysAddr, VirtAddr};

/// Resolve a page-table root (`pml4` phys) to its live address space. Implemented
/// by the layer that owns the `Arc<AddressSpace>`es (the task/scheduler layer)
/// and installed with [`register_address_space_resolver`]. Returns `None` for a
/// root with no live address space (already torn down, or a kernel-only root).
pub trait AddressSpaceResolver: Sync {
    fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>>;

    /// [`Self::resolve`], with a process that has it (`mm->owner`), 0 if that is not known.
    fn resolve_with_process(&self, root: PhysAddr) -> Option<(Arc<AddressSpace>, u64)> {
        self.resolve(root).map(|space| (space, 0))
    }
}

static RESOLVER: IrqSafeSpinLock<Option<&'static dyn AddressSpaceResolver>> =
    IrqSafeSpinLock::new(None);

/// Install the root→AddressSpace resolver. Intended to be called once at boot;
/// last registration wins.
pub fn register_address_space_resolver(resolver: &'static dyn AddressSpaceResolver) {
    *RESOLVER.lock() = Some(resolver);
}

/// True once a resolver is installed.
pub fn resolver_armed() -> bool {
    RESOLVER.lock().is_some()
}

/// Resolve `root` to its live address space, or `None` if no resolver is
/// installed or the root is unknown (already torn down).
pub fn resolve_address_space(root: PhysAddr) -> Option<Arc<AddressSpace>> {
    resolve_with_process(root).map(|(space, _)| space)
}

/// [`resolve_address_space`], with a process that has it, 0 if that is not known.
pub(crate) fn resolve_with_process(root: PhysAddr) -> Option<(Arc<AddressSpace>, u64)> {
    if cfg!(feature = "kernel-test") {
        if let Some(found) = test_space(root) {
            return Some(found);
        }
    }
    // `&'static dyn` is Copy, so drop the registry lock before calling the
    // task-enumerating resolver.
    let resolver = (*RESOLVER.lock())?;
    resolver.resolve_with_process(root)
}

/// Address spaces of tests, which no task has.
static TEST_SPACES: IrqSafeSpinLock<alloc::vec::Vec<(alloc::sync::Weak<AddressSpace>, u64)>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Test-only: `space` is found by its root as long as it is there, as that of a task is.
#[doc(hidden)]
pub fn __resolve_for_test(space: &Arc<AddressSpace>) {
    __resolve_with_process_for_test(space, 0);
}

/// Test-only: [`__resolve_for_test`], as the address space of process `pid`.
#[doc(hidden)]
pub fn __resolve_with_process_for_test(space: &Arc<AddressSpace>, pid: u64) {
    let mut spaces = narf_lib::sync::lock_with_spare(|| TEST_SPACES.lock(), 1);
    spaces.retain(|(other, _)| other.strong_count() != 0 && other.as_ptr() != Arc::as_ptr(space));
    spaces.push((Arc::downgrade(space), pid));
}

fn test_space(root: PhysAddr) -> Option<(Arc<AddressSpace>, u64)> {
    let mut index = 0;
    loop {
        // One at a time: what this drops may be the last one, and not under the lock.
        let (space, pid) = {
            let spaces = TEST_SPACES.lock();
            let (space, pid) = spaces.get(index)?;
            (space.upgrade(), *pid)
        };
        if let Some(space) = space.filter(|space| space.root == root) {
            return Some((space, pid));
        }
        index += 1;
    }
}

/// Why a physical-frame migration could not proceed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MigrateError {
    /// The frame has no recorded mapping (untracked, or already free).
    NotMapped,
    /// Several mappings have the page, and compaction, which asks, moves only what one has.
    MultiOwner,
    /// No live address space owns the frame's root (torn down, or no resolver
    /// installed).
    NoAddressSpace,
    /// The frame moved out from under us between the rmap read and the
    /// relocation (a concurrent fault/unmap/COW) — a no-op; a caller should
    /// re-scan and retry.
    Raced,
    /// The relocation itself failed (frame allocation or page-table install).
    Failed,
    /// The frame is pinned for device or kernel access (a `UserPagePin`), so
    /// it stays where it is, as Linux refuses folios that are
    /// `folio_maybe_dma_pinned` or carry extra references (`move_pages`
    /// reports `-EBUSY`). Or the kernel keeps it, as a page of the vDSO or the zero page.
    Pinned,
}

/// Relocate physical frame `src` to a fresh frame, repointing every mapping of
/// it, and return the new frame — the compaction primitive that evacuates a
/// specific frame so its buddy block can coalesce.
///
/// Single-owner frames take the fast path ([`AddressSpace::relocate_frame_at`],
/// which re-checks under the region lock that `src` is still mapped where rmap
/// named it → [`MigrateError::Raced`] rather than moving the wrong page). A
/// COW-shared frame (more than one reference beside that of the swap cache, of which a
/// fork child that has not touched the page yet has one without an rmap owner) is
/// migrated by [`migrate_frame_multi`].
pub fn migrate_frame(src: PhysAddr) -> Result<PhysAddr, MigrateError> {
    match crate::rmap::owner_count(src) {
        0 => migrate_frame_cached(src),
        1 if crate::frame::cow::count_beside_cache(src) <= 1 => migrate_frame_single(src),
        _ => migrate_frame_multi(src, None, None).inspect_err(|error| count_failed(*error)),
    }
}

/// The frame of the private page at `va` of `space`, if other mappings have the page too
/// (`folio_maybe_mapped_shared`), after a fork or because KSM merged it. What else holds
/// the page does not count.
pub fn shared_private_page(space: &AddressSpace, va: VirtAddr) -> Option<PhysAddr> {
    use crate::frame::cow;
    let (perms, phys) = space.page_backing(va)?;
    if phys.raw() == 0 || perms.contains(RegionPerms::SHARED) {
        return None;
    }
    let references = cow::count_beside_cache(phys);
    (references > 1 && references > cow::holds(phys).saturating_add(1)).then_some(phys)
}

/// Move the page that [`shared_private_page`] gave for `va` of `space`, in frame `src`, to
/// `node`, for everybody who has it (`MPOL_MF_MOVE_ALL`, `migrate_misplaced_folio`). The kernel
/// keeps its own pages, as those of the vDSO and the zero page: [`MigrateError::Pinned`]
/// (`folio_isolate_lru`).
///
/// The caller holds no lock: a holder that has ended meanwhile may go here, and others get the
/// CPU if there are many.
pub fn migrate_shared_private_page(
    space: &AddressSpace,
    va: VirtAddr,
    src: PhysAddr,
    node: usize,
) -> Result<PhysAddr, MigrateError> {
    if node >= crate::frame::MAX_NUMA_NODES {
        return Err(MigrateError::Failed);
    }
    let va = VirtAddr::new(va.as_u64() & !0xFFF);
    let moved = migrate_frame_multi(src, Some((space, va)), Some(node));
    if moved == Err(MigrateError::Raced) && space.maps_kernel_pages(va) {
        return Err(MigrateError::Pinned);
    }
    moved.inspect_err(|error| count_failed(*error))
}

/// Count a page that was to move and did not (`PGMIGRATE_FAIL`). One that moves counts
/// where its new frame takes over what is known of it
/// ([`crate::frame::transfer_frame_memcg`]).
fn count_failed(error: MigrateError) {
    if !matches!(error, MigrateError::NotMapped | MigrateError::MultiOwner) {
        crate::vmstat::count_event(crate::vmstat::VmEvent::PgmigrateFail, 1);
    }
}

/// Migrate a page that only the swap cache has.
fn migrate_frame_cached(src: PhysAddr) -> Result<PhysAddr, MigrateError> {
    if !crate::swap_cache::is_cached(src) {
        return Err(MigrateError::NotMapped);
    }
    // ksmd finds a page that it merged by its frame.
    let Some(_ksm) = crate::ksm_pages::try_lock(src) else {
        return Err(MigrateError::Raced);
    };
    // SAFETY: `src` is a live frame naming its node.
    let node = unsafe { crate::frame::narf_phys_node(src.raw()) };
    let frame = crate::frame::alloc_user_frame_on_strict(node).map_err(|_| MigrateError::Failed)?;
    let dst = frame.start_address();
    let Some(moving) = crate::swap_cache::start_move(src, dst, 0) else {
        crate::frame::free_frame(frame);
        return Err(MigrateError::Raced);
    };
    // SAFETY: the cache holds both frames, which are distinct 4 KiB direct-map ranges, and
    // nobody else has either.
    unsafe {
        core::ptr::copy_nonoverlapping(
            src.kernel_ptr::<u8>(),
            dst.kernel_mut_ptr::<u8>(),
            crate::frame::PAGE_SIZE as usize,
        );
    }
    crate::frame::transfer_frame_memcg(src, dst);
    moving.done();
    // Then the cache is the only one to have it, unless somebody found it there.
    crate::frame::free_frame(frame);
    Ok(dst)
}

/// Migrate only a single-owner frame, without allocating an owner snapshot.
///
/// Direct compaction runs on the allocator-failure path and may call this with
/// free frames from its candidate block held aside.  It must therefore reject
/// a COW-shared frame instead of falling through to [`migrate_frame_multi`],
/// whose ownership snapshot deliberately uses a `Vec` for the ordinary,
/// non-compaction migration API.
fn migrate_frame_single(src: PhysAddr) -> Result<PhysAddr, MigrateError> {
    match crate::rmap::owner_count(src) {
        0 => return migrate_frame_cached(src),
        1 => {}
        _ => return Err(MigrateError::MultiOwner),
    }
    let owner = crate::rmap::sole_owner(src).ok_or(MigrateError::Raced)?;
    let aspace = resolve_address_space(owner.root).ok_or(MigrateError::NoAddressSpace)?;
    // SAFETY: `aspace` is a live, Arc-pinned root; `relocate_frame_at`
    // re-validates the page under the region lock and only moves it if it
    // still maps `src`.
    let moved = match unsafe { aspace.relocate_frame_at(owner.va, src) } {
        Ok(new) => Ok(new),
        Err(crate::address_space::AddressSpaceError::Unmapped) => Err(MigrateError::Raced),
        Err(crate::address_space::AddressSpaceError::Pinned) => Err(MigrateError::Pinned),
        Err(_) => Err(MigrateError::Failed),
    };
    moved.inspect_err(|error| count_failed(*error))
}

/// Who has a page that moves.
struct Holders {
    owners: Vec<Owner>,
    /// Their address spaces, by page-table root.
    spaces: BTreeMap<u64, Arc<AddressSpace>>,
}

impl Holders {
    /// Those whom the reverse map names for the page in `src`, and `seen`.
    fn known(src: PhysAddr, seen: Option<(&AddressSpace, VirtAddr)>) -> Self {
        let mut owners: Vec<Owner> = Vec::new();
        crate::rmap::for_each_owner(src, |owner| owners.push(owner));
        if let Some((space, va)) = seen {
            let seen = Owner {
                root: space.root,
                va,
            };
            if !owners.contains(&seen) {
                owners.push(seen);
            }
        }
        let mut holders = Self {
            owners,
            spaces: BTreeMap::new(),
        };
        if let Some((space, _)) = seen {
            // Mostly the others are of its family.
            holders.meet(space.fork_family());
        }
        holders
    }

    /// Have the address spaces of those owners who are in `family`. One by one each would be
    /// looked for among all tasks.
    fn meet(&mut self, family: u64) {
        let mut roots: Vec<u64> = (self.owners.iter())
            .map(|owner| owner.root.as_u64())
            .filter(|root| !self.spaces.contains_key(root))
            .collect();
        if family == 0 || roots.is_empty() {
            return;
        }
        roots.sort_unstable();
        roots.dedup();
        let mut left = roots.len();
        let spaces = &mut self.spaces;
        let wants = |root: PhysAddr| roots.binary_search(&root.as_u64()).is_ok();
        fork_family::for_each_member(family, 0, wants, |root, space| {
            if let Some(space) = space.upgrade() {
                spaces.insert(root.as_u64(), space);
            }
            left = left.saturating_sub(1);
            if left == 0 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
    }

    /// The address space of `owner`.
    fn space(&mut self, owner: Owner) -> Option<Arc<AddressSpace>> {
        let root = owner.root.as_u64();
        if let Some(space) = self.spaces.get(&root) {
            return Some(space.clone());
        }
        let space = resolve_address_space(owner.root)?;
        self.spaces.insert(root, space.clone());
        Some(space)
    }

    /// Whether one of them has the page in a shared mapping. Has the address spaces of all.
    fn has_shared_mapping(&mut self) -> bool {
        for index in 0..self.owners.len() {
            let owner = self.owners[index];
            let known = self.spaces.contains_key(&owner.root.as_u64());
            let Some(space) = self.space(owner) else {
                continue;
            };
            if (space.perms_covering(owner.va, 1))
                .is_some_and(|perms| perms.contains(RegionPerms::SHARED))
            {
                return true;
            }
            if !known {
                self.meet(space.fork_family());
            }
        }
        false
    }

    /// Add those who have the page in `src` without a leaf (`rmap_walk`), until there are as many
    /// as `references`. Those who have unmapped it let go of it: their references may wait for a
    /// batch only.
    fn find_others(&mut self, src: PhysAddr, references: impl Fn() -> usize) {
        let Self { owners, spaces } = self;
        for space in spaces.values() {
            space.flush_deferred();
        }
        let known = (owners.iter())
            .filter_map(|owner| Some((&**spaces.get(&owner.root.as_u64())?, owner.va)));
        let places = Places::of(src, known);
        places.find_others(src, owners, references, |root, space, look| {
            let Some(space) = space.upgrade() else {
                return;
            };
            space.flush_deferred();
            if look(&space) {
                spaces.insert(root.as_u64(), space);
            }
        });
    }
}

/// Migrate a COW-shared frame to a fresh shared frame, on `node` or where it is.
///
/// Its holders are the rmap owners, `seen`, who is known to have it, and those that have
/// it without a leaf, in their fork families and in those that ksmd knows of a merged page
/// ([`crate::address_space::fork_family`]; Linux `rmap_walk`). If they are fewer than the
/// references of the frame, it stays (`folio_migrate_mapping`). So does the zero page, which
/// KSM keeps.
///
/// Copies `src` into a new `dst`, pre-counts `dst`'s COW refcount to the holder
/// count BEFORE any owner can reach it — so a write during migration faults into
/// a proper COW split against `dst` rather than corrupting a co-owner — then
/// repoints each owner atomically under its own region lock with a READ-ONLY
/// leaf, or none where there was none ([`AddressSpace::repoint_shared_page`]). An
/// owner that raced (COW-split / unmapped `src` first, or wrote to it as the only owner
/// left) fails its
/// repoint; its pre-counted `dst` reference is dropped and it keeps the frame it
/// has, which is a page of its own then ([`crate::frame::keep_page_that_moved`]).
/// `src`'s refcount is then released once per
/// moved owner, and the physical frame is freed by whichever caller drops its
/// last reference (the atomic `dec_ref` 1→0 transition, so never double-freed).
///
/// A pinned `src` is refused ([`MigrateError::Pinned`]): repointing its owners
/// would leave a device writing through the pin into a frame no mapping
/// shows. Linux refuses the same folio twice, in `try_to_migrate_one`
/// (`folio_try_share_anon_rmap_pte` sees `folio_maybe_dma_pinned`) and in
/// `folio_migrate_mapping`'s expected-refcount test. Here the frame-level
/// test runs before any copy, and each owner rechecks under its own region
/// lock, the lock its pins are taken under, before it is repointed.
#[inline(never)]
fn migrate_frame_multi(
    src: PhysAddr,
    seen: Option<(&AddressSpace, VirtAddr)>,
    node: Option<usize>,
) -> Result<PhysAddr, MigrateError> {
    if crate::frame::cow::is_pinned(src) || crate::ksm::is_zero_page(src) {
        return Err(MigrateError::Pinned);
    }
    // ksmd finds a page that it merged by its frame. While this has it locked ksmd maps it
    // nowhere else, and a reference that ksmd has already counts below.
    let Some(_ksm) = crate::ksm_pages::try_lock(src) else {
        return Err(MigrateError::Raced);
    };
    let mut holders = Holders::known(src, seen);

    // Refuse to migrate a frame ANY owner maps SHARED (MAP_SHARED, SysV/native
    // shmem, device buffers, the vvar page): those frames are owned by an external
    // registry, not the COW refcount, so `free_frame(src)` below would dec_ref an
    // unregistered frame straight to the buddy while the registry still owns it —
    // a cross-owner double-free and use-after-free — and repointing a SHARED owner
    // to a private copy silently breaks MAP_SHARED coherence. The single-owner
    // path (`relocate_page_inner`) refuses SHARED for the same reason; the
    // multi-owner path must too. Refuse the WHOLE migration (not per owner) so a
    // mixed owner set never leaves a SHARED owner mapping a freed `src`. The
    // compactor treats this as an unmovable block and moves on.
    if holders.has_shared_mapping() {
        return Err(MigrateError::Failed);
    }

    let references = || crate::frame::cow::count_beside_cache(src).max(1) as usize;
    if holders.owners.len() < references() {
        holders.find_others(src, references);
    }
    let n = holders.owners.len();
    if n != references() {
        // Somebody has the page who is neither a holder that is known nor the swap cache
        // (`folio_migrate_mapping`), or the count changed under us between the gate and
        // the snapshot. One holder may be left by now, and has the page moved like several.
        return Err(MigrateError::Raced);
    }

    // Allocate `dst` on `src`'s node, if no other is wanted, and copy the contents.
    // SAFETY: `src` is a live frame naming its node.
    let node = node.unwrap_or_else(|| unsafe { crate::frame::narf_phys_node(src.raw()) });
    let dst_frame =
        crate::frame::alloc_user_frame_on_strict(node).map_err(|_| MigrateError::Failed)?;
    let dst = dst_frame.start_address();
    // SAFETY: both frames are live, distinct 4 KiB direct-map ranges.
    unsafe {
        core::ptr::copy_nonoverlapping(
            src.kernel_ptr::<u8>(),
            dst.kernel_mut_ptr::<u8>(),
            crate::frame::PAGE_SIZE as usize,
        );
    }

    // Pre-count `dst` BEFORE installing any leaf, so a write during the
    // migration faults into cow_split against a shared `dst`: a reference for each
    // owner, and one that keeps the frame until it has the charge of `src`.
    for _ in 0..n {
        crate::frame::cow::inc_ref(dst);
    }

    // The slot of a page of the swap cache goes with it, or, if it cannot, the page leaves.
    let moving = crate::swap_cache::start_move(src, dst, n as u32);
    if moving.is_none() {
        crate::swap_cache::give_up(src);
        if crate::frame::cow::count(src).max(1) as usize != n {
            // Somebody found it in the cache just now, and is about to map it.
            for _ in 0..n {
                crate::frame::cow::dec_ref(dst);
            }
            crate::frame::free_frame(dst_frame);
            return Err(MigrateError::Raced);
        }
    }

    // Repoint each owner atomically under its region lock.
    let mut moved = 0usize;
    for index in 0..n {
        let owner = holders.owners[index];
        let ok = match holders.space(owner) {
            // SAFETY: `dst` holds a copy of `src`; the AS is a live pinned root.
            Some(aspace) => unsafe { aspace.repoint_shared_page(owner.va, src, dst) }.is_ok(),
            None => false,
        };
        if ok {
            moved += 1;
        } else {
            // This owner did not move (raced / AS gone) → drop its pre-counted
            // `dst` reference.
            crate::frame::cow::dec_ref(dst);
        }
    }

    if moved == 0 {
        // Nobody moved; `dst` has only our reference, and `src` keeps its charge.
        if let Some(moving) = moving {
            moving.failed();
        }
        crate::frame::free_frame(dst_frame);
        return Err(if crate::frame::cow::is_pinned(src) {
            MigrateError::Pinned
        } else {
            MigrateError::Raced
        });
    }

    // `dst` takes over `src`'s memory-cgroup charge (Linux `mem_cgroup_migrate`), while
    // the references of the owners that moved keep `src`. If all of them have let go of
    // `dst` meanwhile, it goes here and uncharges.
    crate::frame::transfer_frame_memcg(src, dst);
    if let Some(moving) = moving {
        moving.done();
    }
    // Beside those that moved, whose references are still there, somebody has `src`.
    if moved != n && crate::frame::cow::count(src) as usize > moved {
        crate::frame::keep_page_that_moved(src, dst);
    }
    crate::frame::free_frame(dst_frame);

    // Release `src`: one `free_frame` per owner we moved off it (repoint did not
    // touch the refcount). `free_frame` dec_refs and returns the physical frame
    // only from the caller that wins the atomic 1→0 transition, so it composes
    // with a racing owner's own COW-split/unmap `free_frame` — exactly one caller
    // frees the physical frame, and it is never double-freed or leaked.
    for _ in 0..moved {
        crate::frame::free_frame(crate::frame::PhysFrame::new(src));
    }
    Ok(dst)
}

/// Why a compaction attempt on a physical block could not free it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CompactError {
    /// The block holds an allocated frame that is not a migratable user page
    /// (kernel / slab / DMA — no rmap owner), so it can't be fully freed.
    Unmovable,
    /// A movable page could not be migrated out (relocation failed, raced, or
    /// COW-shared / multi-owner).
    MigrateFailed,
    /// A frame was taken by a concurrent allocation before it could be reserved;
    /// the attempt is abandoned cleanly, leaving the block as found.
    Raced,
}

/// Frames in the largest buddy block compaction can be asked to free.
const COMPACT_MAX_BLOCK_FRAMES: usize = 1usize << crate::buddy::MAX_ORDER;

/// One bit per frame of a block under compaction: set ⇔ the frame is currently
/// held out of the free lists by this compaction attempt.
///
/// A fixed-size stack bitmap rather than a `Vec`: compaction is the
/// allocation-failure slow path (`alloc_pages_on_ctx` → `direct_compact`), so
/// it must not itself allocate. The old `Vec<PhysAddr>` grew to `8 << order`
/// bytes while pass 1 was pulling the block's free frames out of the pool, and
/// that nested heap allocation ran with IRQs masked (inside
/// [`crate::frame::with_node_cache_bypassed`]) where it could neither compact
/// nor reclaim — under memory pressure it returned null and the kernel panicked
/// in `handle_alloc_error`. Linux's compactor likewise works off fixed
/// per-`compact_control` lists, never the slab, for exactly this reason.
struct BlockFrameSet([u64; COMPACT_MAX_BLOCK_FRAMES / 64]);

impl BlockFrameSet {
    const fn new() -> Self {
        Self([0; COMPACT_MAX_BLOCK_FRAMES / 64])
    }
    fn insert(&mut self, i: usize) {
        self.0[i / 64] |= 1u64 << (i % 64);
    }
    fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & (1u64 << (i % 64)) != 0
    }
    /// Return every held frame of the block based at `base` to the buddy.
    fn release(&self, base: PhysAddr, count: usize) {
        for i in 0..count {
            if self.contains(i) {
                crate::frame::free_movable_range(PhysAddr::new(base.raw() + (i as u64) * 4096), 1);
            }
        }
    }
}

/// Compact the naturally-aligned order-`order` physical block based at `base` (a
/// run of `2^order` frames): migrate every movable user page out of it so the
/// whole block becomes free and the buddy coalesces it back to order `order`.
/// Returns the number of pages migrated.
///
/// [`crate::rmap`] is the movability oracle — a frame with an rmap owner is a
/// migratable user page; an allocated frame WITHOUT one is unmovable
/// (kernel/slab/DMA) → [`CompactError::Unmovable`]. Free frames in the block are
/// reserved up front, and each migrated frame is re-reserved the moment it
/// frees, so every migration destination lands OUTSIDE the block. On any failure
/// the reservations are released, leaving the block as it was found; on success
/// the whole run is released as one coalescing free.
///
/// Allocation-free: bookkeeping is a fixed stack bitmap ([`BlockFrameSet`]).
/// An order above the buddy's `MAX_ORDER` is not a block the buddy can
/// coalesce, so it is refused as [`CompactError::Unmovable`].
pub fn compact_block(base: PhysAddr, order: usize) -> Result<usize, CompactError> {
    if order > crate::buddy::MAX_ORDER as usize {
        return Err(CompactError::Unmovable);
    }
    let count = 1usize << order;
    let node = crate::frame::node_for_phys(base.raw());
    let frame_at = |i: usize| PhysAddr::new(base.raw() + (i as u64) * 4096);

    // Under a cache drain + bypass so the block's currently-free frames are
    // visible in the zone free lists (reservable), and every alloc/free below
    // routes straight to the zone rather than a per-CPU cache — so a just-
    // migrated frame is immediately reservable and no destination allocation
    // comes from the block.
    crate::frame::with_node_cache_bypassed(node, || {
        // Frames pulled out of the free lists (released at the end / on failure).
        // Every frame NOT in this set after pass 1 is an rmap-owned movable page.
        let mut reserved = BlockFrameSet::new();

        // Pass 1: classify each frame; reserve the free ones.
        let mut movable = 0;
        for i in 0..count {
            let phys = frame_at(i);
            count_event(VmEvent::CompactMigrateScanned, 1);
            if crate::rmap::owner_count(phys) >= 1 || crate::swap_cache::is_cached(phys) {
                // Movable: evacuated in pass 2.
                movable += 1;
            } else if crate::frame::reserve_frame_range(phys, 1) {
                reserved.insert(i); // was free, now held
            } else {
                // Allocated but not an rmap-owned user page → unmovable.
                reserved.release(base, count);
                return Err(CompactError::Unmovable);
            }
        }

        count_event(VmEvent::CompactIsolated, movable);

        // Pass 2: migrate movable pages out. Destinations can be neither our
        // reserved frames (out of the free lists) nor the not-yet-migrated
        // movable frames (still allocated), so they land outside the block.
        // Re-reserve each frame the instant migration frees it.
        let mut migrated = 0usize;
        for i in 0..count {
            if reserved.contains(i) {
                continue;
            }
            let phys = frame_at(i);
            match migrate_frame_single(phys) {
                Ok(_new) => {
                    if crate::frame::reserve_frame_range(phys, 1) {
                        reserved.insert(i);
                        migrated += 1;
                    } else {
                        reserved.release(base, count);
                        return Err(CompactError::Raced);
                    }
                }
                // No memory for another frame. A page that only the swap cache has can be
                // read again.
                Err(_)
                    if crate::swap_cache::free_unmapped(phys)
                        && crate::frame::reserve_frame_range(phys, 1) =>
                {
                    reserved.insert(i);
                }
                Err(_) => {
                    reserved.release(base, count);
                    return Err(CompactError::MigrateFailed);
                }
            }
        }

        // Pass 3: the whole block is now reserved → release it, coalescing to
        // order.
        reserved.release(base, count);
        Ok(migrated)
    })
}

/// Proactive compaction driver: consolidate free memory by compacting up to
/// `max_blocks` order-`order` blocks that currently hold movable (user-mapped)
/// pages, returning the number of pages migrated. Candidate blocks are the
/// order-`order` blocks containing rmap-tracked frames, so the scan is directed
/// at movable memory instead of walking all of RAM.
///
/// Bounded by `max_blocks` so a background caller (kswapd) does a little gentle
/// consolidation per pass rather than a full sweep. This is a first-cut policy:
/// it does not yet order candidates by yield or use Linux's dual (free/migrate)
/// scanner, so it can migrate a page more than once across passes; the sound
/// per-block mechanism is [`compact_block`].
pub fn compact_scan(order: usize, max_blocks: usize) -> usize {
    compact_scan_filtered(order, max_blocks, None)
}

/// Node-targeted compaction: like [`compact_scan`] but only considers order-
/// `order` blocks whose base lies on `node`. Direct compaction uses this so a
/// higher-order allocation that failed on a node compacts that node's own
/// movable memory rather than a remote node's (which would not help the local
/// allocation).
pub fn compact_scan_node(node: usize, order: usize, max_blocks: usize) -> usize {
    compact_scan_filtered(order, max_blocks, Some(node))
}

/// Most candidate blocks one scan collects. A caller's `max_blocks` is clamped
/// to this so the candidate list can live on the stack.
const COMPACT_SCAN_MAX_BLOCKS: usize = 64;

/// Shared candidate-collect + compact loop for [`compact_scan`] /
/// [`compact_scan_node`]. `node_filter` restricts candidates to one node.
///
/// Allocation-free (a fixed candidate array, `max_blocks` clamped to
/// [`COMPACT_SCAN_MAX_BLOCKS`]): direct compaction reaches here from a failed
/// allocation, so a heap allocation here could recurse into the allocator
/// that just failed.
fn compact_scan_filtered(order: usize, max_blocks: usize, node_filter: Option<usize>) -> usize {
    if order == 0 || max_blocks == 0 || order > crate::buddy::MAX_ORDER as usize {
        return 0;
    }
    let max_blocks = max_blocks.min(COMPACT_SCAN_MAX_BLOCKS);
    let block_bytes = (1u64 << order) << 12;
    let block_mask = !(block_bytes - 1);
    // Distinct order-`order` block bases covering the tracked (movable) frames.
    let mut candidates = [0u64; COMPACT_SCAN_MAX_BLOCKS];
    let mut n = 0usize;
    crate::rmap::try_for_each_tracked_frame(|phys| {
        use core::ops::ControlFlow;
        if let Some(node) = node_filter {
            if crate::frame::node_for_phys(phys.raw()) != node {
                return ControlFlow::Continue(());
            }
        }
        let base = phys.raw() & block_mask;
        if !candidates[..n].contains(&base) {
            candidates[n] = base;
            n += 1;
        }
        if n >= max_blocks {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    let mut migrated = 0usize;
    for &base in &candidates[..n] {
        if let Ok(k) = compact_block(PhysAddr::new(base), order) {
            migrated = migrated.saturating_add(k);
        }
    }
    migrated
}

/// Upper bound on blocks compacted per direct-compaction attempt — a failed
/// allocation pays a bounded latency to consolidate memory before giving up.
const DIRECT_COMPACT_MAX_BLOCKS: usize = 16;

/// Count of direct-compaction attempts (a higher-order allocation failed and
/// triggered synchronous compaction) and of pages those attempts migrated.
static DIRECT_COMPACT_EVENTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DIRECT_COMPACT_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Number of direct-compaction attempts so far.
pub fn direct_compact_events() -> u64 {
    DIRECT_COMPACT_EVENTS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Number of pages migrated by direct compaction so far.
pub fn direct_compact_pages() -> u64 {
    DIRECT_COMPACT_PAGES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Orders above this are "costly" (Linux `PAGE_ALLOC_COSTLY_ORDER`).
const PAGE_ALLOC_COSTLY_ORDER: usize = 3;

/// Free order-0 headroom compaction needs for an order-`order` request — Linux
/// `compact_gap()`: the block being evacuated holds up to `1 << order` free
/// frames out of the pool while every migration destination is allocated
/// elsewhere, so twice the block size is required.
const fn compact_gap(order: usize) -> u64 {
    2u64 << order
}

/// Linux `__compaction_suitable()`: compaction is only worth running when the
/// node has enough free base pages to stay above its watermark while the
/// target block's free frames are held out of the pool and its movable pages
/// are copied elsewhere — `free > min + compact_gap(order)`, and for costly
/// orders additionally the `low - min` band. Below that the failure is real
/// memory shortage, not fragmentation: compacting would only drain the
/// reserve the caller's own fallback (and every other kernel allocation)
/// depends on, so the allocation is left to fail.
pub fn compaction_suitable(node: usize, order: usize) -> bool {
    compaction_suitable_for(
        crate::frame::node_free(node) as u64,
        crate::reclaim::watermark_min_node(node),
        crate::reclaim::watermark_low_node(node),
        order,
    )
}

/// Pure core of [`compaction_suitable`] over explicit free/min/low page counts.
fn compaction_suitable_for(free: u64, min: u64, low: u64, order: usize) -> bool {
    let mut watermark = min.saturating_add(compact_gap(order));
    if order > PAGE_ALLOC_COSTLY_ORDER {
        watermark = watermark.saturating_add(low.saturating_sub(min));
    }
    free > watermark
}

/// Synchronous "direct" compaction for a higher-order allocation that just
/// failed on `node`: compact up to [`DIRECT_COMPACT_MAX_BLOCKS`] of that node's
/// movable blocks and return the pages migrated. The frame allocator calls this
/// once before giving a higher-order (`order > 0`) allocation up, then retries
/// the allocation if this migrated anything. A no-op for `order == 0` (order-0
/// allocations never need contiguity, so they never compact — which also keeps
/// the migration path, whose destination frames are order-0 allocations, from
/// recursing into compaction) or while the caller may hold a spinlock. The latter
/// is the allocator's GFP_ATOMIC-style boundary: an IRQ-safe lock may protect
/// metadata whose growth reaches the higher-order allocator, and compaction
/// must not synchronously re-enter that metadata while its lock is held.
/// It is also skipped when [`compaction_suitable`] finds too little free
/// headroom (a real shortage rather than fragmentation). The scan itself is
/// allocation-free: it runs on the failure path of an allocation.
pub fn direct_compact(node: usize, order: usize) -> usize {
    try_direct_compact(node, order).unwrap_or(0)
}

/// [`direct_compact`]; `None` when it was skipped (`COMPACT_SKIPPED`).
pub(crate) fn try_direct_compact(node: usize, order: usize) -> Option<usize> {
    use core::sync::atomic::Ordering;
    // A system call on aarch64 runs with interrupts off: there the counts of the locks
    // say it alone.
    let masked = cfg!(target_arch = "x86_64") && !crate::context::irqs_enabled();
    if order == 0 || masked || crate::context::inline_reclaim_unsafe() {
        return None;
    }
    // Atomic, memalloc and `NO_IO` allocations never compact (`gfp_compaction_allowed`):
    // migration takes region/pt locks and allocates destinations, which recurses for
    // reclaim itself. It moves pages of programs alone, none of a file, so a scope of a
    // filesystem does not matter.
    if !crate::context::alloc_flags().may_start_io() || !compaction_suitable(node, order) {
        return None;
    }
    DIRECT_COMPACT_EVENTS.fetch_add(1, Ordering::Relaxed);
    // What is allocated for it neither compacts nor reclaims again
    // (`memalloc_noreclaim_save` in `__alloc_pages_direct_compact`).
    let _scope = crate::context::MemallocScope::reclaim();
    let migrated = compact_scan_node(node, order, DIRECT_COMPACT_MAX_BLOCKS);
    DIRECT_COMPACT_PAGES.fetch_add(migrated as u64, Ordering::Relaxed);
    Some(migrated)
}

/// Migrate the single-owner private frame `src` into the caller-reserved `dst`
/// frame (no allocation) — the per-page step of the compaction dual-scanner,
/// whose free-scanner supplies `dst`. Only single-owner pages are moved; a
/// COW-shared frame is left in place ([`MigrateError::MultiOwner`]) and the
/// scanner skips it. `dst` is consumed only on `Ok`; on any error the caller
/// still owns `dst` and must release its reservation.
pub fn migrate_frame_to(src: PhysAddr, dst: PhysAddr) -> Result<(), MigrateError> {
    match crate::rmap::owner_count(src) {
        0 => return Err(MigrateError::NotMapped),
        1 => {}
        _ => return Err(MigrateError::MultiOwner),
    }
    let owner = crate::rmap::sole_owner(src).ok_or(MigrateError::Raced)?;
    let aspace = resolve_address_space(owner.root).ok_or(MigrateError::NoAddressSpace)?;
    // SAFETY: `aspace` is a live, Arc-pinned root; `relocate_frame_to` re-validates
    // the page under the region lock and only moves it if it still maps `src`.
    let moved = match unsafe { aspace.relocate_frame_to(owner.va, src, dst) } {
        Ok(()) => Ok(()),
        Err(crate::address_space::AddressSpaceError::Unmapped) => Err(MigrateError::Raced),
        Err(crate::address_space::AddressSpaceError::Pinned) => Err(MigrateError::Pinned),
        Err(_) => Err(MigrateError::Failed),
    };
    moved.inspect_err(|error| count_failed(*error))
}

/// Number of NUMA nodes the compaction cursors are sized for.
const COMPACT_NODES: usize = crate::frame::MAX_NUMA_NODES;

/// Frames either scanner may examine per background dual-scanner call, bounding
/// its latency; the persistent cursors resume the sweep on the next call.
const DUALSCAN_MAX_SCAN: usize = 8192;

/// Persistent per-node dual-scanner cursors (frame numbers). `u64::MAX` means
/// "no pass in flight — (re)start from the node bounds". The migrate scanner
/// climbs from the low end, the free scanner descends from the high end; a pass
/// completes when they meet, resetting both to the sentinel.
static COMPACT_MIGRATE_CURSOR: [core::sync::atomic::AtomicU64; COMPACT_NODES] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; COMPACT_NODES];
static COMPACT_FREE_CURSOR: [core::sync::atomic::AtomicU64; COMPACT_NODES] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; COMPACT_NODES];
/// Per-node "compaction in progress" guard so concurrent callers on one node
/// don't share cursors or double-migrate; a busy node yields 0 for the round.
static COMPACT_IN_PROGRESS: [core::sync::atomic::AtomicBool; COMPACT_NODES] =
    [const { core::sync::atomic::AtomicBool::new(false) }; COMPACT_NODES];

/// One bounded pass of Linux-style dual-scanner compaction on `node`.
///
/// A migrate scanner sweeps UP from the node's low frame collecting single-owner
/// movable pages; a free scanner sweeps DOWN from the high frame reserving free
/// frames; each movable source is migrated into a reserved destination
/// ([`migrate_frame_to`]). Because every destination is above every source and
/// the scanners never cross, no page is migrated twice within a pass. The
/// cursors persist across calls (resuming mid-sweep) and reset only once the
/// scanners meet, so a page is not re-migrated across the calls of a single pass
/// either — unlike [`compact_scan`], whose arbitrary destinations can re-migrate
/// a page. Returns the number of pages migrated.
///
/// `budget` bounds migrations per call so a background caller (kswapd/kcompactd)
/// consolidates gently. COW/multi-owner and unmovable frames are skipped.
pub fn compact_node_dualscan(node: usize, budget: usize) -> usize {
    use core::sync::atomic::Ordering;
    if node >= COMPACT_NODES || budget == 0 {
        return 0;
    }
    let Some((lo, hi)) = crate::frame::node_frame_bounds(node) else {
        return 0;
    };
    // Serialize per node: a busy node simply yields 0 this round.
    if COMPACT_IN_PROGRESS[node].swap(true, Ordering::Acquire) {
        return 0;
    }
    // Restores the in-progress flag on every exit path.
    struct Guard(usize);
    impl Drop for Guard {
        fn drop(&mut self) {
            COMPACT_IN_PROGRESS[self.0].store(false, core::sync::atomic::Ordering::Release);
        }
    }
    let _guard = Guard(node);

    // Load cursors; (re)start a pass if unset, crossed, or out of current bounds.
    let mut migrate_cur = COMPACT_MIGRATE_CURSOR[node].load(Ordering::Relaxed);
    let mut free_cur = COMPACT_FREE_CURSOR[node].load(Ordering::Relaxed);
    if migrate_cur == u64::MAX
        || free_cur == u64::MAX
        || migrate_cur >= free_cur
        || migrate_cur < lo
        || free_cur > hi
    {
        migrate_cur = lo;
        free_cur = hi;
    }

    let (migrated, migrate_cur, free_cur) =
        compact_span(node, migrate_cur, free_cur, budget, DUALSCAN_MAX_SCAN);

    // Persist cursors: reset to the sentinel once the pass completed (scanners
    // met), else save progress for the next call.
    if migrate_cur >= free_cur {
        COMPACT_MIGRATE_CURSOR[node].store(u64::MAX, Ordering::Relaxed);
        COMPACT_FREE_CURSOR[node].store(u64::MAX, Ordering::Relaxed);
    } else {
        COMPACT_MIGRATE_CURSOR[node].store(migrate_cur, Ordering::Relaxed);
        COMPACT_FREE_CURSOR[node].store(free_cur, Ordering::Relaxed);
    }
    migrated
}

/// Stateless core of the dual-scanner: sweep the frame span `[migrate_cur,
/// free_cur)` once, migrating single-owner movable sources (climbing from
/// `migrate_cur`) into reserved free destinations (descending from `free_cur`),
/// up to `budget` migrations. `max_scan` bounds the total frames either scanner
/// examines this call, so a single pass over a large, sparsely-movable node
/// stays bounded in latency (the persistent cursors resume it next call).
/// Returns `(migrated, migrate_cur, free_cur)` — the final cursor positions let
/// the caller persist progress or detect a completed pass (`migrate_cur >=
/// free_cur`). All allocator side effects (frame reserve / migrate / free) stay
/// within the span.
fn compact_span(
    node: usize,
    mut migrate_cur: u64,
    mut free_cur: u64,
    budget: usize,
    max_scan: usize,
) -> (usize, u64, u64) {
    let mut migrated = 0usize;
    let mut scanned = 0usize;
    // Of `scanned`, what the free scanner looked at; and pages taken aside.
    let mut free_scanned = 0usize;
    let mut isolated = 0u64;
    'sweep: while migrated < budget && migrate_cur < free_cur {
        // Advance the migrate scanner to the next single-owner movable source.
        loop {
            if migrate_cur >= free_cur || scanned >= max_scan {
                break 'sweep;
            }
            scanned += 1;
            let phys = PhysAddr::new(migrate_cur << 12);
            if crate::frame::node_for_phys(phys.raw()) == node
                && crate::rmap::owner_count(phys) == 1
            {
                break;
            }
            migrate_cur += 1;
        }
        let src = PhysAddr::new(migrate_cur << 12);
        isolated += 1;

        // Advance the free scanner DOWN to the next reservable free frame on this
        // node, strictly above the migrate cursor.
        let mut dst: Option<PhysAddr> = None;
        while free_cur > migrate_cur {
            if scanned >= max_scan {
                break;
            }
            scanned += 1;
            free_scanned += 1;
            let cand = PhysAddr::new(free_cur << 12);
            let claimed = crate::frame::node_for_phys(cand.raw()) == node
                && crate::frame::reserve_frame_range(cand, 1);
            free_cur -= 1;
            if claimed {
                isolated += 1;
                dst = Some(cand);
                break;
            }
        }
        let Some(dst) = dst else {
            break; // scanners met (or scan budget spent) without a destination
        };

        // Migrate the source into the reserved destination; release the
        // reservation if the source raced / turned COW / failed.
        match migrate_frame_to(src, dst) {
            Ok(()) => migrated += 1,
            Err(_) => crate::frame::free_movable_range(dst, 1),
        }
        migrate_cur += 1;
    }
    count_event(
        VmEvent::CompactMigrateScanned,
        (scanned - free_scanned) as u64,
    );
    count_event(VmEvent::CompactFreeScanned, free_scanned as u64);
    count_event(VmEvent::CompactIsolated, isolated);
    (migrated, migrate_cur, free_cur)
}

/// Test-only: reset the dual-scanner cursors so a test starts from a clean pass.
#[doc(hidden)]
pub fn __reset_dualscan_for_test() {
    use core::sync::atomic::Ordering;
    for node in 0..COMPACT_NODES {
        COMPACT_MIGRATE_CURSOR[node].store(u64::MAX, Ordering::Relaxed);
        COMPACT_FREE_CURSOR[node].store(u64::MAX, Ordering::Relaxed);
        COMPACT_IN_PROGRESS[node].store(false, Ordering::Relaxed);
    }
}

/// Test-only: clear the installed resolver so a test's mock never leaks.
#[doc(hidden)]
pub fn __reset_resolver_for_test() {
    *RESOLVER.lock() = None;
}

// ── Tests ────────────────────────────────────────────────────────
// Always compiled so they register + run under `cargo narf test test`.
mod tests {
    use super::{
        __reset_resolver_for_test, register_address_space_resolver, resolve_address_space,
        resolver_armed, AddressSpaceResolver,
    };
    use crate::address_space::AddressSpace;
    use crate::PhysAddr;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static ASKED_ROOT: AtomicU64 = AtomicU64::new(0);

    /// Records the root it was asked to resolve and returns `None` (a real AS is
    /// not needed to prove the dispatch forwards the query).
    struct RecordingResolver;
    impl AddressSpaceResolver for RecordingResolver {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            ASKED_ROOT.store(root.raw(), Ordering::Relaxed);
            None
        }
    }
    static RECORDING_RESOLVER: RecordingResolver = RecordingResolver;

    fn smoke_migrate_resolver_dispatch() -> TestResult {
        __reset_resolver_for_test();
        let result = (|| {
            // Unregistered: resolve is a no-op returning None.
            if resolver_armed() || resolve_address_space(PhysAddr::new(0x1000)).is_some() {
                return TestResult::Fail("unregistered resolver should yield None");
            }
            register_address_space_resolver(&RECORDING_RESOLVER);
            if !resolver_armed() {
                return TestResult::Fail("register_address_space_resolver did not arm the seam");
            }
            // The queried root is forwarded to the installed resolver.
            ASKED_ROOT.store(0, Ordering::Relaxed);
            let _ = resolve_address_space(PhysAddr::new(0x00AB_C000));
            if ASKED_ROOT.load(Ordering::Relaxed) != 0x00AB_C000 {
                return TestResult::Fail("resolve did not forward the root to the resolver");
            }
            TestResult::Pass
        })();
        __reset_resolver_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_resolver_dispatch);

    // A resolver backed by a single test-owned address space (stored in a static
    // so the `&'static dyn` resolver can reach it).
    static TEST_AS: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(None);

    struct SingleAsResolver;
    impl AddressSpaceResolver for SingleAsResolver {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            TEST_AS.lock().as_ref().filter(|a| a.root == root).cloned()
        }
    }
    static SINGLE_AS_RESOLVER: SingleAsResolver = SingleAsResolver;

    /// The same, and asks for a block of its own meanwhile, once.
    struct NestingResolver;
    static ASKS: AtomicBool = AtomicBool::new(false);
    static NESTED: AtomicBool = AtomicBool::new(false);
    impl AddressSpaceResolver for NestingResolver {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            if ASKS.swap(false, Ordering::Relaxed) {
                let node = crate::frame::node_for_phys(root.raw());
                let nested = super::try_direct_compact(node, 1).is_some();
                NESTED.store(nested, Ordering::Relaxed);
            }
            SINGLE_AS_RESOLVER.resolve(root)
        }
    }
    static NESTING_RESOLVER: NestingResolver = NestingResolver;

    fn smoke_migrate_frame_relocates() -> TestResult {
        use super::{migrate_frame, MigrateError};
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let p = match crate::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // SAFETY: identity-mapped fresh frame, sole owner.
        unsafe { *(p.kernel_mut_ptr::<u32>()) = 0x5EED_1111 };
        let va = VirtAddr::new(0x0000_0080_0090_0000);
        if aspace
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![p].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { aspace.materialize() }.is_err() {
            return TestResult::Fail("materialize failed");
        }
        *TEST_AS.lock() = Some(aspace.clone());
        register_address_space_resolver(&SINGLE_AS_RESOLVER);

        let result = (|| {
            // Phys-driven migration finds the owner via rmap, resolves the AS,
            // and relocates the frame.
            let new_p = match migrate_frame(p) {
                Ok(x) => x,
                Err(e) => {
                    let _ = e;
                    return TestResult::Fail("migrate_frame failed for a live single-owner frame");
                }
            };
            if new_p == p {
                return TestResult::Fail("migrate_frame must move to a different frame");
            }
            // SAFETY: new_p is the live frame; identity-mapped.
            if unsafe { *(new_p.kernel_ptr::<u32>()) } != 0x5EED_1111 {
                return TestResult::Fail("migrate_frame did not preserve contents");
            }
            if aspace.regions_snapshot()[0].phys[0] != new_p {
                return TestResult::Fail("migrate_frame did not update Region.phys");
            }
            if crate::rmap::owner_count(p) != 0 || crate::rmap::owner_count(new_p) != 1 {
                return TestResult::Fail("migrate_frame did not move the rmap entry");
            }
            // An untracked frame is a clean NotMapped (never a wrong-page move).
            if migrate_frame(PhysAddr::new(0x0099_0000)) != Err(MigrateError::NotMapped) {
                return TestResult::Fail("untracked frame should yield NotMapped");
            }
            TestResult::Pass
        })();

        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_frame_relocates);

    // A frame mapped SHARED by multiple owners (SysV/native shmem, wl_shm, a device
    // buffer, the vvar page) must NOT be migrated: it is owned by an external
    // registry, not the COW refcount, so freeing it during migration would return a
    // registry-owned frame to the buddy — a cross-owner double-free / use-after-free
    // — and repointing a SHARED owner to a private copy breaks MAP_SHARED coherence.
    // The multi-owner path must refuse it, just as the single-owner path refuses a
    // SHARED region.
    fn smoke_migrate_multi_refuses_shared_owner() -> TestResult {
        use super::migrate_frame;
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let p = match crate::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // Two SHARED regions backing the SAME borrowed frame (one segment attached
        // at two addresses) → two rmap owners → migrate_frame routes to the
        // multi-owner path.
        let va1 = VirtAddr::new(0x0000_0080_00B0_0000);
        let va2 = VirtAddr::new(0x0000_0080_00B1_0000);
        for va in [va1, va2] {
            if aspace
                .map_region(Region {
                    base: va,
                    len: 4096,
                    perms: RegionPerms::READ | RegionPerms::SHARED,
                    phys: alloc::vec![p].into(),
                })
                .is_err()
            {
                crate::frame::free_frame(crate::frame::PhysFrame::new(p));
                return TestResult::Fail("map_region(SHARED) failed");
            }
        }
        crate::rmap::add(p, aspace.root, va1);
        crate::rmap::add(p, aspace.root, va2);
        *TEST_AS.lock() = Some(aspace.clone());
        register_address_space_resolver(&SINGLE_AS_RESOLVER);

        let result = (|| {
            // owner_count == 2 → migrate_frame_multi, which must refuse a SHARED frame.
            if migrate_frame(p).is_ok() {
                return TestResult::Fail(
                    "migrate_frame migrated a SHARED frame (double-free / UAF risk)",
                );
            }
            // Refused before any copy/repoint/free: both owners still map `p`.
            if crate::rmap::owner_count(p) != 2 {
                return TestResult::Fail("SHARED refusal must leave the frame's owners intact");
            }
            TestResult::Pass
        })();

        // Cleanup: drop the rmap owners, then leak the AS (its SHARED regions borrow
        // `p`, so its teardown must not touch `p`) and free the frame exactly once.
        crate::rmap::remove(p, aspace.root, va1);
        crate::rmap::remove(p, aspace.root, va2);
        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        core::mem::forget(aspace);
        crate::frame::free_frame(crate::frame::PhysFrame::new(p));
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_multi_refuses_shared_owner);

    // A user store that lands right as the migration invalidates the page must
    // survive the move: the leaf teardown + cross-CPU flush has to PRECEDE the
    // copy (Linux `try_to_migrate` → copy → `remove_migration_ptes`). The test
    // observes completion of the tagged shootdown: at that rendezvous boundary
    // the observer plays the last racing writer and stores a marker into the OLD
    // frame. A copy taken after the flush carries the marker; a copy taken before
    // it (the torn-write bug that corrupted the KDE greeter's heap under SMP)
    // does not.
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    static RACE_VA: u64 = 0x0000_0080_00A0_0000;
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    static RACE_OLD_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    static RACE_HOOK_CALLS: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    const RACE_MARKER: u32 = 0xA5A5_5A5A;

    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    fn racing_writer_hook(req: crate::tlb_shootdown::ShootdownRequest) {
        use core::sync::atomic::Ordering;
        if req.addr == Some(RACE_VA) {
            let old = RACE_OLD_PHYS.load(Ordering::Acquire);
            if old != 0 {
                // SAFETY: `old` is the test's live, identity-mapped source frame.
                unsafe { *(PhysAddr::new(old).kernel_mut_ptr::<u32>().add(2)) = RACE_MARKER };
                RACE_HOOK_CALLS.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    fn smoke_migrate_frame_flushes_before_copy() -> TestResult {
        use super::migrate_frame;
        use crate::{Region, RegionPerms, VirtAddr};
        use core::sync::atomic::Ordering;

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let p = match crate::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // SAFETY: identity-mapped fresh frame, sole owner.
        unsafe {
            *(p.kernel_mut_ptr::<u32>()) = 0x5EED_2222;
            *(p.kernel_mut_ptr::<u32>().add(2)) = 0;
        }
        let va = VirtAddr::new(RACE_VA);
        if aspace
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![p].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { aspace.materialize() }.is_err() {
            return TestResult::Fail("materialize failed");
        }
        *TEST_AS.lock() = Some(aspace.clone());
        register_address_space_resolver(&SINGLE_AS_RESOLVER);

        let previous_hook =
            crate::tlb_shootdown::replace_completion_hook_for_test(Some(racing_writer_hook));
        RACE_HOOK_CALLS.store(0, Ordering::Release);
        RACE_OLD_PHYS.store(p.raw(), Ordering::Release);

        let result = (|| {
            let new_p = match migrate_frame(p) {
                Ok(x) => x,
                Err(_) => return TestResult::Fail("migrate_frame failed for a live frame"),
            };
            if RACE_HOOK_CALLS.load(Ordering::Acquire) == 0 {
                return TestResult::Fail(
                    "migration must invalidate the page on every CPU (broadcast) before copying",
                );
            }
            // SAFETY: new_p is the live frame; identity-mapped.
            let (seed, marker) = unsafe {
                (
                    *(new_p.kernel_ptr::<u32>()),
                    *(new_p.kernel_ptr::<u32>().add(2)),
                )
            };
            if seed != 0x5EED_2222 {
                return TestResult::Fail("migration did not preserve the page contents");
            }
            if marker != RACE_MARKER {
                return TestResult::Fail(
                    "a store racing the migration was lost: the copy ran before the flush",
                );
            }
            TestResult::Pass
        })();

        RACE_OLD_PHYS.store(0, Ordering::Release);
        crate::tlb_shootdown::replace_completion_hook_for_test(previous_hook);
        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        result
    }
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel-test")))]
    kernel_test_in!("memory/migrate", smoke_migrate_frame_flushes_before_copy);

    // A resolver backed by several test-owned address spaces, so a fork-shared
    // frame's owners (parent + child) both resolve.
    static TEST_AS_LIST: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<Arc<AddressSpace>>> =
        narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

    struct ListAsResolver;
    impl AddressSpaceResolver for ListAsResolver {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            TEST_AS_LIST.lock().iter().find(|a| a.root == root).cloned()
        }
    }
    static LIST_AS_RESOLVER: ListAsResolver = ListAsResolver;

    /// Multi-owner (COW) migration: a fork-shared frame must move to a fresh
    /// shared frame carried by BOTH owners, preserving contents, freeing the
    /// source, and keeping the copy COW so a later write still splits privately.
    fn smoke_migrate_frame_multi_owner() -> TestResult {
        use super::migrate_frame;
        use crate::frame::cow;
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        cow::__test_clear();
        TEST_AS_LIST.lock().clear();

        // SAFETY: paging + frame allocator live in the kernel suite.
        let parent = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let p = match crate::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // SAFETY: identity-mapped fresh frame, sole owner.
        unsafe { *(p.kernel_mut_ptr::<u32>()) = 0xC0FE_D00D };
        let va = VirtAddr::new(0x0000_0080_00B0_0000);
        if parent
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![p].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region parent failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { parent.materialize() }.is_err() {
            return TestResult::Fail("materialize parent failed");
        }
        // SAFETY: fork's documented contract; paging is live.
        let child = match unsafe { parent.clone_for_fork() } {
            Ok(c) => Arc::new(c),
            Err(_) => return TestResult::Fail("clone_for_fork failed"),
        };
        // SAFETY: child owns a fresh root; materialize maps its COW-shared page.
        if unsafe { child.materialize() }.is_err() {
            return TestResult::Fail("materialize child failed");
        }
        *TEST_AS_LIST.lock() = alloc::vec![parent.clone(), child.clone()];
        register_address_space_resolver(&LIST_AS_RESOLVER);

        let result = (|| {
            if crate::rmap::owner_count(p) != 2 || cow::count(p) != 2 {
                return TestResult::Fail("setup: fork-shared frame should have 2 owners/refs");
            }
            // Phys-driven migration walks BOTH owners and repoints them.
            let new = match migrate_frame(p) {
                Ok(x) => x,
                Err(e) => {
                    let _ = e;
                    return TestResult::Fail("migrate_frame failed for a live COW-shared frame");
                }
            };
            if new == p {
                return TestResult::Fail("migrate must move to a different frame");
            }
            // SAFETY: new is the live frame; identity-mapped.
            if unsafe { *(new.kernel_ptr::<u32>()) } != 0xC0FE_D00D {
                return TestResult::Fail("migrate did not preserve the shared page contents");
            }
            // Both owners now carry `new`; the source is fully released.
            if crate::rmap::owner_count(new) != 2 || cow::count(new) != 2 {
                return TestResult::Fail("migrated frame should be shared by both owners");
            }
            if crate::rmap::owner_count(p) != 0 || cow::count(p) != 0 {
                return TestResult::Fail("source frame should be fully released after migration");
            }
            if parent.regions_snapshot()[0].phys[0] != new
                || child.regions_snapshot()[0].phys[0] != new
            {
                return TestResult::Fail("both owners' Region.phys must point at the new frame");
            }
            // The copy is still COW: a child write must split to a private frame,
            // leaving the parent as the lone owner of `new`.
            // SAFETY: `va` names the child's present COW mapping of `new`.
            if unsafe { child.cow_split_on_write(va) }.is_err() {
                return TestResult::Fail("post-migrate cow_split_on_write failed");
            }
            // SAFETY: pairs with the split to rewrite the leaf PTE.
            if unsafe { child.remap_page(va) }.is_err() {
                return TestResult::Fail("post-migrate remap_page failed");
            }
            let c_priv = child.regions_snapshot()[0].phys[0];
            if c_priv == new {
                return TestResult::Fail("post-migrate write should split to a private frame");
            }
            if crate::rmap::owner_count(new) != 1 || cow::count(new) > 1 {
                return TestResult::Fail("after the split, only the parent should own `new`");
            }
            TestResult::Pass
        })();

        TEST_AS_LIST.lock().clear();
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        cow::__test_clear();
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_frame_multi_owner);

    /// A page that KSM merged moves for all who have it. It is a merged page at its new
    /// place, and ksmd merges others into it there.
    fn smoke_migrate_merged_page_for_all() -> TestResult {
        use super::migrate_shared_private_page;
        use crate::frame::cow;
        use crate::ksm::is_merged;
        use crate::ksm_tests::{check, merge, space_with, with_ksm};
        use crate::VirtAddr;

        const ONE: u64 = 0x0000_0080_00B4_0000;
        const OTHER: u64 = 0x0000_0080_00B8_0000;
        const THIRD: u64 = 0x0000_0080_00BC_0000;
        let result = with_ksm(|| {
            let one = space_with(ONE, &[0x63])?;
            let other = space_with(OTHER, &[0x63])?;
            let from = merge(&[(&*one, ONE), (&*other, OTHER)])?;
            __reset_resolver_for_test();
            *TEST_AS_LIST.lock() = alloc::vec![one.clone(), other.clone()];
            register_address_space_resolver(&LIST_AS_RESOLVER);
            // SAFETY: a live frame naming its node.
            let node = unsafe { crate::frame::narf_phys_node(from.raw()) };
            let to = migrate_shared_private_page(&one, VirtAddr::new(ONE), from, node)
                .map_err(|_| TestResult::Fail("a merged page does not move"))?;
            check(to != from, "it did not move")?;
            check(
                is_merged(to) && crate::rmap::owner_count(to) == 2 && cow::count(to) == 2,
                "it is not the merged page of both at its new place",
            )?;
            check(
                !is_merged(from) && cow::count(from) == 0,
                "the old frame is a merged page still",
            )?;
            let third = space_with(THIRD, &[0x63])?;
            let merged = merge(&[(&*one, ONE), (&*other, OTHER), (&*third, THIRD)])?;
            check(merged == to, "ksmd does not find a page that moved")
        });
        TEST_AS_LIST.lock().clear();
        __reset_resolver_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_merged_page_for_all);

    /// A merged page that two families have, and that nobody maps, moves for both, each at an
    /// address of its own, and without a leaf.
    fn smoke_migrate_merged_page_that_nobody_maps() -> TestResult {
        use super::{migrate_shared_private_page, shared_private_page};
        use crate::frame::cow;
        use crate::ksm::is_merged;
        use crate::ksm_tests::{check, fork_untouched, merge, space_with, with_ksm};
        use crate::VirtAddr;

        const ONE: u64 = 0x0000_0080_00C0_0000;
        const OTHER: u64 = 0x0000_0080_00C4_0000;
        with_ksm(|| {
            let one = space_with(ONE, &[0x64])?;
            let other = space_with(OTHER, &[0x64])?;
            let from = merge(&[(&*one, ONE), (&*other, OTHER)])?;
            let (child, cousin) = (fork_untouched(&one)?, fork_untouched(&other)?);
            drop((one, other));
            let places = [
                (&child, VirtAddr::new(ONE)),
                (&cousin, VirtAddr::new(OTHER)),
            ];
            for (space, at) in places {
                check(
                    shared_private_page(space, at) == Some(from),
                    "the page does not count as shared",
                )?;
            }
            // SAFETY: a live frame naming its node.
            let node = unsafe { crate::frame::narf_phys_node(from.raw()) };
            let to = migrate_shared_private_page(&child, VirtAddr::new(ONE), from, node)
                .map_err(|_| TestResult::Fail("the page does not move"))?;
            check(to != from, "it did not move")?;
            for (space, at) in places {
                let phys = space.page_backing(at).map(|(_, phys)| phys);
                check(phys == Some(to), "one of them did not move")?;
            }
            check(
                is_merged(to) && cow::count(to) == 2 && crate::rmap::owner_count(to) == 0,
                "it is not the merged page of both at its new place, or somebody maps it",
            )?;
            check(
                !is_merged(from) && cow::count(from) == 0,
                "the old frame is a merged page still",
            )
        })
    }
    kernel_test_in!("memory/migrate", smoke_migrate_merged_page_that_nobody_maps);

    /// A COW-shared frame pinned for device access is not migrated: the
    /// frame-level refusal leaves both owners, the refcount and the leaves
    /// alone, and an owner's repoint refuses the pinned source on its own.
    /// The device's writes through the pin stay visible to the owners, and
    /// once the pin is gone the frame migrates with those bytes.
    fn smoke_migrate_frame_multi_refuses_pinned() -> TestResult {
        use super::{migrate_frame, MigrateError};
        use crate::frame::cow;
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        TEST_AS_LIST.lock().clear();
        // SAFETY: paging + frame allocator live in the kernel suite.
        let parent = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let p = match crate::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // SAFETY: identity-mapped fresh frame, sole owner.
        unsafe { *(p.kernel_mut_ptr::<u32>()) = 0x0BAD_F00D };
        let va = VirtAddr::new(0x0000_0080_00B4_0000);
        if parent
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![p].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region parent failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { parent.materialize() }.is_err() {
            return TestResult::Fail("materialize parent failed");
        }
        // SAFETY: fork's documented contract; paging is live.
        let child = match unsafe { parent.clone_for_fork() } {
            Ok(c) => Arc::new(c),
            Err(_) => return TestResult::Fail("clone_for_fork failed"),
        };
        // SAFETY: child owns a fresh root; materialize maps its COW-shared page.
        if unsafe { child.materialize() }.is_err() {
            return TestResult::Fail("materialize child failed");
        }
        *TEST_AS_LIST.lock() = alloc::vec![parent.clone(), child.clone()];
        register_address_space_resolver(&LIST_AS_RESOLVER);

        let result = (|| {
            // Pinned as a frame and not at an address, which would give the
            // parent a page of its own first.
            // SAFETY: both spaces map this allocator frame, which nothing
            // releases meanwhile.
            let pin = unsafe { crate::address_space::UserPagePin::retain_ram(p) };
            if crate::rmap::owner_count(p) != 2 || cow::count(p) != 3 || !cow::is_pinned(p) {
                return TestResult::Fail("setup: a pinned frame with two owners");
            }
            if migrate_frame(p) != Err(MigrateError::Pinned) {
                return TestResult::Fail("a pinned COW-shared frame was not refused");
            }
            if crate::rmap::owner_count(p) != 2
                || cow::count(p) != 3
                || parent.regions_snapshot()[0].phys[0] != p
                || child.regions_snapshot()[0].phys[0] != p
                // SAFETY: both roots are live test roots.
                || unsafe { crate::paging::translate(parent.root, va) } != Some(p)
                // SAFETY: as above.
                || unsafe { crate::paging::translate(child.root, va) } != Some(p)
            {
                return TestResult::Fail("the refusal changed an owner");
            }
            // The per-owner recheck, which covers a pin landing after the
            // frame-level test: the owner keeps the pinned source.
            let dst = match crate::alloc_frame() {
                Ok(f) => f,
                Err(_) => return TestResult::Skip("frame allocator drained"),
            };
            // SAFETY: live child root; `dst` is a fresh frame the call would
            // only map, and the refusal leaves it with this test.
            let repointed = unsafe { child.repoint_shared_page(va, p, dst.start_address()) };
            crate::frame::free_frame(dst);
            if repointed.is_ok() || child.regions_snapshot()[0].phys[0] != p {
                return TestResult::Fail("an owner was repointed off a pinned frame");
            }
            // SAFETY: the pin retains `p`; the device-side store.
            unsafe { *(pin.phys().kernel_mut_ptr::<u32>()) = 0xD5D5_D5D5 };
            drop(pin);
            let new = match migrate_frame(p) {
                Ok(new) => new,
                Err(_) => return TestResult::Fail("the unpinned frame did not migrate"),
            };
            // SAFETY: `new` is the live migrated frame.
            if unsafe { *(new.kernel_ptr::<u32>()) } != 0xD5D5_D5D5
                || parent.regions_snapshot()[0].phys[0] != new
                || child.regions_snapshot()[0].phys[0] != new
            {
                return TestResult::Fail("the device's bytes did not migrate with the frame");
            }
            TestResult::Pass
        })();

        TEST_AS_LIST.lock().clear();
        __reset_resolver_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_migrate_frame_multi_refuses_pinned);

    /// The resolver of `TEST_AS_LIST`. On the last look-up of `LOOKUPS_LEFT` the
    /// second space there unmaps `WRITTEN_VA`, and the first one, now alone with
    /// the page, writes to it.
    struct WritingResolver;
    static WRITING_RESOLVER: WritingResolver = WritingResolver;
    static LOOKUPS_LEFT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    const WRITTEN_VA: u64 = 0x0000_0080_00B8_0000;
    const WRITTEN: u32 = 0x5EE0_57A2;

    impl AddressSpaceResolver for WritingResolver {
        fn resolve(&self, root: PhysAddr) -> Option<Arc<AddressSpace>> {
            let spaces = TEST_AS_LIST.lock().clone();
            let found = spaces.iter().find(|space| space.root == root)?.clone();
            let left = LOOKUPS_LEFT.load(Ordering::Acquire);
            LOOKUPS_LEFT.store(left.saturating_sub(1), Ordering::Release);
            if let (1, [writer, leaver]) = (left, spaces.as_slice()) {
                let va = crate::VirtAddr::new(WRITTEN_VA);
                let _ = leaver.unmap_region(va);
                // What a store to the page does.
                // SAFETY: the test's own live root maps the page.
                let faulted = unsafe {
                    writer.cow_split_on_write(va).is_ok() && writer.remap_page(va).is_ok()
                };
                if let (true, Some((_, phys))) = (faulted, writer.page_backing(va)) {
                    // SAFETY: the frame behind the page, in the direct map.
                    unsafe { *phys.kernel_mut_ptr::<u32>() = WRITTEN };
                }
            }
            Some(found)
        }
    }

    /// An owner that is left alone with the page while it migrates writes to it in
    /// place, and what it wrote stays.
    fn smoke_migrate_frame_multi_keeps_last_write() -> TestResult {
        use super::migrate_frame;
        use crate::{Region, RegionPerms, VirtAddr};

        // SAFETY: paging + frame allocator live in the kernel suite.
        let Ok(parent) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        let Ok(frame) = crate::alloc_frame() else {
            return TestResult::Skip("frame allocator drained");
        };
        let p = frame.start_address();
        // SAFETY: a fresh frame of this test, in the direct map.
        unsafe { core::ptr::write_bytes(p.kernel_mut_ptr::<u8>(), 0x11, 4096) };
        let va = VirtAddr::new(WRITTEN_VA);
        if parent
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![p].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: the test's own live root.
        if unsafe { parent.materialize() }.is_err() {
            return TestResult::Fail("materialize parent failed");
        }
        // SAFETY: an inactive address space of this test.
        let Ok(child) = (unsafe { parent.clone_for_fork() }) else {
            return TestResult::Fail("clone_for_fork failed");
        };
        // SAFETY: as for the parent.
        if unsafe { child.materialize() }.is_err() {
            return TestResult::Fail("materialize child failed");
        }
        if crate::rmap::owner_count(p) != 2 {
            return TestResult::Fail("setup: a page with two owners");
        }
        let parent = Arc::new(parent);
        *TEST_AS_LIST.lock() = alloc::vec![parent.clone(), Arc::new(child)];
        // Two look-ups come before the contents are copied, one for each owner.
        LOOKUPS_LEFT.store(3, Ordering::Release);
        __reset_resolver_for_test();
        register_address_space_resolver(&WRITING_RESOLVER);
        let migrated = migrate_frame(p);
        __reset_resolver_for_test();
        let ran = LOOKUPS_LEFT.swap(0, Ordering::AcqRel) == 0;
        // The child ends here, not under the lock.
        let spaces = core::mem::take(&mut *TEST_AS_LIST.lock());
        drop(spaces);

        if !ran {
            return TestResult::Fail("the page was not written while it migrated");
        }
        let Some((_, phys)) = parent.page_backing(va) else {
            return TestResult::Fail("the page is gone");
        };
        // SAFETY: the frame behind the parent's page, in the direct map.
        if unsafe { *phys.kernel_ptr::<u32>() } != WRITTEN {
            return TestResult::Fail("migration lost a write by the last owner");
        }
        // SAFETY: the test's own live root.
        if unsafe { crate::paging::translate(parent.root, va) } != Some(phys) {
            return TestResult::Fail("the page has no leaf, or that of another frame");
        }
        if migrated.is_ok() || phys != p {
            return TestResult::Fail("a page that changed since its copy was moved");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/migrate", smoke_migrate_frame_multi_keeps_last_write);

    fn smoke_compact_block_evacuates_movable() -> TestResult {
        use super::{compact_block, CompactError};
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let f = match crate::alloc_frame() {
            Ok(x) => x.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let va = VirtAddr::new(0x0000_0080_00A0_0000);
        if aspace
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![f].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { aspace.materialize() }.is_err() {
            return TestResult::Fail("materialize failed");
        }
        *TEST_AS.lock() = Some(aspace.clone());
        register_address_space_resolver(&SINGLE_AS_RESOLVER);

        let result = (|| {
            // The order-0 "block" is the single movable frame: compaction must
            // migrate it out (dest from elsewhere) and free the frame.
            match compact_block(f, 0) {
                Ok(1) => {}
                other => {
                    let _ = other;
                    return TestResult::Fail("compact_block should migrate the one movable frame");
                }
            }
            if aspace.regions_snapshot()[0].phys[0] == f {
                return TestResult::Fail("compaction did not move the page off its frame");
            }
            if crate::rmap::owner_count(f) != 0 {
                return TestResult::Fail("compaction left an rmap entry on the evacuated frame");
            }
            // An unmovable allocated frame (raw alloc, no rmap owner) cannot be
            // compacted and must not be touched.
            let g = match crate::alloc_frame() {
                Ok(x) => x.start_address(),
                Err(_) => return TestResult::Skip("frame allocator drained"),
            };
            let verdict = compact_block(g, 0);
            crate::frame::free_frame(crate::frame::PhysFrame::new(g));
            if verdict != Err(CompactError::Unmovable) {
                return TestResult::Fail("an unmovable allocated frame must yield Unmovable");
            }
            TestResult::Pass
        })();

        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_compact_block_evacuates_movable);

    fn smoke_compact_scan_guards_and_runs() -> TestResult {
        use super::compact_scan;
        // Degenerate arguments do nothing.
        if compact_scan(0, 4) != 0 || compact_scan(3, 0) != 0 {
            return TestResult::Fail("compact_scan must no-op on order 0 / max_blocks 0");
        }
        // With no resolver installed, any candidate blocks fail to migrate, so a
        // scan is a safe no-op returning 0 rather than panicking.
        __reset_resolver_for_test();
        if compact_scan(3, 4) != 0 {
            return TestResult::Fail("compact_scan with no resolver should migrate nothing");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/migrate", smoke_compact_scan_guards_and_runs);

    /// Heap backend that delegates to the slab and counts `alloc` calls made
    /// on one armed CPU, so a test can prove a code path never enters
    /// `GlobalAlloc` (allocations racing in from other CPUs are not counted).
    struct CpuCountingHeap {
        armed_cpu: core::sync::atomic::AtomicUsize,
        allocs: AtomicU64,
    }
    const COUNTING_DISARMED: usize = usize::MAX;
    impl crate::HeapBackend for CpuCountingHeap {
        fn name(&self) -> &'static str {
            "migrate-alloc-counting-test"
        }
        unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
            if self.armed_cpu.load(Ordering::Relaxed) == narf_lib::percpu::current_cpu() {
                self.allocs.fetch_add(1, Ordering::Relaxed);
            }
            match crate::slab::alloc(layout) {
                Ok(p) => p.as_ptr(),
                Err(_) => core::ptr::null_mut(),
            }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
            if let Some(p) = core::ptr::NonNull::new(ptr) {
                // SAFETY: every pointer this backend hands out came from
                // `slab::alloc` with the same layout.
                unsafe { crate::slab::dealloc(p, layout) };
            }
        }
        fn try_alloc_atomic(&self, layout: core::alloc::Layout) -> Option<core::ptr::NonNull<u8>> {
            crate::slab::try_alloc_atomic(layout)
        }
    }
    static COUNTING_HEAP: CpuCountingHeap = CpuCountingHeap {
        armed_cpu: core::sync::atomic::AtomicUsize::new(COUNTING_DISARMED),
        allocs: AtomicU64::new(0),
    };

    /// Run `f` with the counting heap installed and armed on this CPU; return
    /// `f`'s result and the number of heap allocations it made here. `None`
    /// if the backend could not be installed or restored.
    fn count_heap_allocs<R>(f: impl FnOnce() -> R) -> Option<(R, u64)> {
        use crate::{install_heap_backend, HeapAuthority, SLAB_BACKEND};
        use narf_capabilities::{Cap, Grant};
        let cap: Cap<HeapAuthority, Grant> =
            Cap::<HeapAuthority, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
        install_heap_backend(&cap, &COUNTING_HEAP).ok()?;
        // IRQs masked for the window so this task stays on the armed CPU.
        let (r, n) = narf_lib::sync::without_interrupts(|| {
            let before = COUNTING_HEAP.allocs.load(Ordering::Relaxed);
            COUNTING_HEAP
                .armed_cpu
                .store(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
            let r = f();
            COUNTING_HEAP
                .armed_cpu
                .store(COUNTING_DISARMED, Ordering::Relaxed);
            (r, COUNTING_HEAP.allocs.load(Ordering::Relaxed) - before)
        });
        install_heap_backend(&cap, &SLAB_BACKEND).ok()?;
        Some((r, n))
    }

    /// Regression for the YouTube-playback kernel panic: a failed higher-order
    /// allocation runs direct compaction, and compaction used to grow `Vec`s
    /// (the rmap tracked-frame snapshot, the block's reserved/movable lists, the
    /// owner snapshot) on the heap — with IRQs masked, while the block's free
    /// frames were held out of the pool. Under memory pressure that nested
    /// allocation failed and `handle_alloc_error` panicked the kernel
    /// ("memory allocation of 8192 bytes failed" from `compact_scan_filtered`).
    /// The whole compaction slow path must not touch the heap.
    fn smoke_compaction_slow_path_is_allocation_free() -> TestResult {
        use super::{compact_block, compact_scan_node, CompactError};
        use crate::VirtAddr;

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        // An order-2 block: frame 0 is COW-shared by two tracked owners. Direct
        // compaction must reject it without falling through to the ordinary
        // multi-owner migration (which takes a Vec snapshot). Frames 1..=3 are
        // free so pass 1 must reserve them.
        let blk = match crate::frame::alloc_pages_on(0, 2) {
            Ok(f) => {
                // Freed frame by frame below: split it first (`split_page`).
                crate::frame::split_block(f, 2);
                f.start_address()
            }
            Err(_) => return TestResult::Skip("could not allocate an order-2 block"),
        };
        for i in 1..4u64 {
            crate::frame::free_movable_range(PhysAddr::new(blk.raw() + i * 4096), 1);
        }
        let root = PhysAddr::new(0x7_7000);
        let va = VirtAddr::new(0x0000_0080_00E0_0000);
        let other_root = PhysAddr::new(0x7_8000);
        let other_va = VirtAddr::new(0x0000_0080_00F0_0000);
        crate::rmap::add(blk, root, va);
        crate::rmap::add(blk, other_root, other_va);
        let node = crate::frame::node_for_phys(blk.raw());

        let block = count_heap_allocs(|| compact_block(blk, 2));
        let scan = count_heap_allocs(|| compact_scan_node(node, 2, 8));

        crate::rmap::remove(blk, root, va);
        crate::rmap::remove(blk, other_root, other_va);
        crate::rmap::__reset_for_test();
        crate::frame::free_movable_range(blk, 1);

        let Some((verdict, block_allocs)) = block else {
            return TestResult::Fail("could not install/restore the counting heap");
        };
        let Some((migrated, scan_allocs)) = scan else {
            return TestResult::Fail("could not install/restore the counting heap");
        };
        if verdict != Err(CompactError::MigrateFailed) {
            return TestResult::Fail("a COW-shared page must fail direct compaction");
        }
        if migrated != 0 {
            return TestResult::Fail("a scan with no resolver must migrate nothing");
        }
        if block_allocs != 0 {
            return TestResult::Fail("compact_block entered GlobalAlloc");
        }
        if scan_allocs != 0 {
            return TestResult::Fail("compact_scan entered GlobalAlloc");
        }
        // The failed attempt must have returned the reserved frames: the
        // block's free frames are allocatable again.
        if !crate::frame::reserve_frame_range(PhysAddr::new(blk.raw() + 4096), 3) {
            return TestResult::Fail("failed compaction leaked its reserved frames");
        }
        crate::frame::free_movable_range(PhysAddr::new(blk.raw() + 4096), 3);
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/migrate",
        smoke_compaction_slow_path_is_allocation_free
    );

    /// Linux `__compaction_suitable`: direct compaction only runs with enough
    /// free headroom (`min + compact_gap(order)`, plus `low - min` for costly
    /// orders) — otherwise the failure is a real shortage and compacting would
    /// only drain the reserve the fallback path needs.
    fn smoke_compaction_suitable_requires_headroom() -> TestResult {
        use super::compaction_suitable_for;
        // order 1: gap = 4.
        if compaction_suitable_for(104, 100, 150, 1) {
            return TestResult::Fail("free == min + gap must not compact");
        }
        if !compaction_suitable_for(105, 100, 150, 1) {
            return TestResult::Fail("free > min + gap must compact");
        }
        // order 4 is costly: needs low + gap = 150 + 32.
        if compaction_suitable_for(182, 100, 150, 4) {
            return TestResult::Fail("costly order must also clear the low band");
        }
        if !compaction_suitable_for(183, 100, 150, 4) {
            return TestResult::Fail("costly order above low + gap must compact");
        }
        // Unset watermarks: only the gap applies.
        if compaction_suitable_for(1 << 11, 0, 0, 10)
            || !compaction_suitable_for((1 << 11) + 1, 0, 0, 10)
        {
            return TestResult::Fail("unset watermarks must still require compact_gap");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/migrate",
        smoke_compaction_suitable_requires_headroom
    );

    /// Direct compaction: a higher-order block holding one movable page and one
    /// free frame must be consolidated — `direct_compact` migrates the page out
    /// (freeing the whole block), counts the attempt + migrated page, and no-ops
    /// for order 0.
    fn smoke_direct_compaction_consolidates_block() -> TestResult {
        use super::{direct_compact, direct_compact_events, direct_compact_pages};
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();

        // An order-1 block gives us two contiguous frames we control: map the
        // first as a movable user page, free the second so it is reservable.
        let blk = match crate::frame::alloc_pages_on(0, 1) {
            Ok(f) => {
                // Freed frame by frame below: split it first (`split_page`).
                crate::frame::split_block(f, 1);
                f.start_address()
            }
            Err(_) => return TestResult::Skip("could not allocate an order-1 block"),
        };
        let f0 = blk;
        let f1 = PhysAddr::new(blk.raw() + 4096);
        let node = crate::frame::node_for_phys(blk.raw());
        // Free the buddy so compaction can reserve it (keeping the destination
        // for f0's migration outside the block).
        crate::frame::free_movable_range(f1, 1);

        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => {
                crate::frame::free_movable_range(f0, 1);
                return TestResult::Skip("new_for_user failed");
            }
        };
        // SAFETY: f0 is a live frame we hold; identity-mapped.
        unsafe { *(f0.kernel_mut_ptr::<u32>()) = 0xD1E5_0007 };
        let va = VirtAddr::new(0x0000_0080_00C0_0000);
        if aspace
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![f0].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { aspace.materialize() }.is_err() {
            return TestResult::Fail("materialize failed");
        }
        *TEST_AS.lock() = Some(aspace.clone());
        ASKS.store(true, Ordering::Relaxed);
        NESTED.store(false, Ordering::Relaxed);
        register_address_space_resolver(&NESTING_RESOLVER);

        let result = (|| {
            if crate::rmap::owner_count(f0) != 1 {
                return TestResult::Fail("setup: the movable page should have one owner");
            }
            let ev0 = direct_compact_events();
            let pg0 = direct_compact_pages();
            // Order 0 never compacts and never counts as an attempt.
            if direct_compact(node, 0) != 0 || direct_compact_events() != ev0 {
                return TestResult::Fail("direct_compact must no-op (uncounted) for order 0");
            }
            // Nor may direct compaction run while an IRQ-safe metadata lock can
            // be held. In particular, rmap Vec growth can reach the higher-order
            // allocator while holding its shard lock; recursively scanning rmap
            // there deadlocks the current CPU and eventually every peer.
            static METADATA: narf_lib::sync::IrqSafeSpinLock<()> =
                narf_lib::sync::IrqSafeSpinLock::new(());
            let metadata = METADATA.lock();
            let locked = direct_compact(node, 1);
            drop(metadata);
            if locked != 0 || direct_compact_events() != ev0 {
                return TestResult::Fail("direct_compact must no-op (uncounted) under a spinlock");
            }
            // Order 1: migrate the movable page out, consolidating the block. On aarch64
            // as in a system call, which runs with interrupts off.
            #[cfg(target_arch = "aarch64")]
            let migrated = narf_lib::sync::without_interrupts(|| direct_compact(node, 1));
            // The kernel-test harness deliberately reaches this suite before
            // enabling the BSP's interrupt flag. Temporarily unmask here so
            // the positive case exercises direct_compact's sleepable-context
            // path, then restore the exact state before making assertions or
            // returning to the next test. The interrupt controller and IDT
            // are already initialized at this point.
            #[cfg(target_arch = "x86_64")]
            let migrated = {
                let irqs_were_enabled = narf_arch::interrupts_enabled();
                if !irqs_were_enabled {
                    // SAFETY: the test holds no IRQ-safe lock, and boot has already
                    // initialized the IDT and interrupt controller.
                    unsafe { narf_arch::enable_interrupts() };
                }
                let migrated = direct_compact(node, 1);
                if !irqs_were_enabled {
                    // SAFETY: restore the kernel-test harness's incoming IRQ state.
                    unsafe { narf_arch::disable_interrupts() };
                }
                migrated
            };
            if migrated != 1 {
                return TestResult::Fail("direct_compact should migrate the one movable page");
            }
            if ASKS.load(Ordering::Relaxed) || NESTED.load(Ordering::Relaxed) {
                return TestResult::Fail("an allocation for a compaction began another one");
            }
            if direct_compact_events() != ev0 + 1 || direct_compact_pages() != pg0 + 1 {
                return TestResult::Fail(
                    "direct_compact did not count the attempt + migrated page",
                );
            }
            let moved = aspace.regions_snapshot()[0].phys[0];
            if moved == f0 {
                return TestResult::Fail("direct_compact did not move the page off its frame");
            }
            if crate::rmap::owner_count(f0) != 0 {
                return TestResult::Fail("direct_compact left an rmap entry on the freed frame");
            }
            // SAFETY: `moved` is the live destination frame; identity-mapped.
            if unsafe { *(moved.kernel_ptr::<u32>()) } != 0xD1E5_0007 {
                return TestResult::Fail("direct_compact did not preserve the page contents");
            }
            TestResult::Pass
        })();

        // Compaction released the whole order-1 block back to the buddy; the
        // migrated destination is owned by `aspace` and freed on drop. Nothing
        // else to reclaim here.
        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_direct_compaction_consolidates_block);

    /// Dual-scanner sweep: a movable page at the low end of a span migrates UP
    /// into a free frame the free-scanner reserves at the high end — proving
    /// destinations land above sources (the non-thrashing invariant), contents
    /// are preserved, and the source frame is released.
    fn smoke_compact_dualscan_moves_page_upward() -> TestResult {
        use super::compact_span;
        use crate::vmstat::{events, VmEvent};
        use crate::{Region, RegionPerms, VirtAddr};

        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        super::__reset_dualscan_for_test();

        // A contiguous order-4 block (16 frames) is our controlled sweep span.
        let blk = match crate::frame::alloc_pages_on(0, 4) {
            Ok(f) => {
                // Freed frame by frame below: split it first (`split_page`).
                crate::frame::split_block(f, 4);
                f.start_address()
            }
            Err(_) => return TestResult::Skip("could not allocate an order-4 block"),
        };
        let base = blk.raw();
        let node = crate::frame::node_for_phys(base);
        let lo_frame = base >> 12;
        let hi_frame = lo_frame + 15;
        // Free every frame but the first, so the free-scanner has high targets.
        for i in 1..16u64 {
            crate::frame::free_movable_range(PhysAddr::new(base + i * 4096), 1);
        }

        // SAFETY: paging + frame allocator live in the kernel suite.
        let aspace = match unsafe { AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => {
                crate::frame::free_movable_range(blk, 1);
                return TestResult::Skip("new_for_user failed");
            }
        };
        // SAFETY: `base` is a live frame we hold; identity-mapped.
        unsafe { *(blk.kernel_mut_ptr::<u32>()) = 0xDA15_CA20u32 };
        let va = VirtAddr::new(0x0000_0080_00D0_0000);
        if aspace
            .map_region(Region {
                base: va,
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![blk].into(),
            })
            .is_err()
        {
            return TestResult::Fail("map_region failed");
        }
        // SAFETY: aspace owns a live root and the validated region.
        if unsafe { aspace.materialize() }.is_err() {
            return TestResult::Fail("materialize failed");
        }
        *TEST_AS.lock() = Some(aspace.clone());
        register_address_space_resolver(&SINGLE_AS_RESOLVER);

        let result = (|| {
            if crate::rmap::owner_count(blk) != 1 {
                return TestResult::Fail("setup: source page should have one owner");
            }
            // Sweep the span; only the one movable source should migrate.
            let counted = [
                VmEvent::CompactMigrateScanned,
                VmEvent::CompactFreeScanned,
                VmEvent::CompactIsolated,
            ];
            let before = counted.map(events);
            let (migrated, _mc, _fc) = compact_span(node, lo_frame, hi_frame, 8, 64);
            let after = counted.map(events);
            // One page and its new place at least, and no more than there are.
            if !(after.iter().zip(&before).zip([1, 1, 2]))
                .all(|((after, before), least)| (least..=64).contains(&(after - before)))
            {
                return TestResult::Fail("compaction does not count what it looks at and takes");
            }
            if migrated != 1 {
                return TestResult::Fail("dual-scanner should migrate exactly one page");
            }
            let moved = aspace.regions_snapshot()[0].phys[0];
            // Destination must be ABOVE the source and within the span.
            if moved.raw() <= base || (moved.raw() >> 12) > hi_frame {
                return TestResult::Fail("destination must be above the source, within the span");
            }
            if crate::rmap::owner_count(blk) != 0 {
                return TestResult::Fail("source frame should be released after migration");
            }
            if crate::rmap::owner_count(moved) != 1 {
                return TestResult::Fail("destination frame should carry the single owner");
            }
            // SAFETY: `moved` is the live destination frame; identity-mapped.
            if unsafe { *(moved.kernel_ptr::<u32>()) } != 0xDA15_CA20u32 {
                return TestResult::Fail("migration did not preserve the page contents");
            }
            TestResult::Pass
        })();

        // The migrated destination is owned by `aspace` (freed on drop); the
        // source and the other freed frames returned to the buddy. Nothing else
        // to reclaim.
        *TEST_AS.lock() = None;
        __reset_resolver_for_test();
        crate::rmap::__reset_for_test();
        super::__reset_dualscan_for_test();
        result
    }
    kernel_test_in!("memory/migrate", smoke_compact_dualscan_moves_page_upward);
}
