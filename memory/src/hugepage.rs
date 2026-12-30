// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hugepage pool — 2 MiB and 1 GiB pages, separate from the buddy.
//!
//! The buddy's `MAX_ORDER = 10` caps it at 4 MiB blocks. Workloads
//! that legitimately want larger naturally-aligned pages —
//! virtualization guest backing, large DMA buffers, kernel
//! direct-map extensions — use this module instead.
//!
//! Reservation policy (see `memory/specification/heap-migration.md`
//! §3.1.2 / §4.6): at boot, `reserve_from_regions()` walks the
//! usable memory map and carves naturally-aligned 1 GiB and 2 MiB
//! chunks out of each region, up to the cmdline-bounded targets.
//! Caller-protected ranges (most importantly the loaded kernel image)
//! and the architecture-reserved low-memory window are skipped. Whatever
//! leading misalignment + protected holes + tail remains is handed to the
//! buddy via the normal `init_from_map` path, reported as a list of
//! byte-range excludes.
//!
//! The pool is also Linux's hugetlb `hstate` (`mm/hugetlb.c`): it keeps
//! `nr_huge_pages`, `free_huge_pages`, `resv_huge_pages`,
//! `surplus_huge_pages` and `nr_overcommit_huge_pages` per size (and the
//! per-node splits), and [`crate::hugetlb`] resizes it at runtime —
//! fresh 2 MiB pages come from the buddy (order 9), fresh 1 GiB pages from a
//! fully free, naturally aligned range pulled out of the buddy
//! (`alloc_contig_pages` without migration). A page that leaves the pool goes
//! back where it came from: a buddy page to the buddy, a boot-carved page to
//! the buddy as newly released reserved RAM (`free_reserved_area`).
//!
//! The allocation entry points below do not take a reservation: they leave
//! `resv_huge_pages` pages free for the mappings that reserved them
//! (`available_huge_pages`), and they do not overcommit. `mmap(MAP_HUGETLB)`
//! reserves first ([`crate::hugetlb::reserve_pages`], which gathers surplus
//! pages under `nr_overcommit_hugepages`) and then dequeues against its
//! reservation.
//!
//! Provenance: pool layout patterned on Bonwick's observation (USENIX 1994
//! §4) that fixed-class object pools collapse into trivial stack-pop /
//! stack-push when no coalescing is needed. The hstate accounting follows
//! Linux `mm/hugetlb.c` (cited per function in `hugetlb.rs`).

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbMap, TcbSet};

use crate::frame::{self, UsableRegion, MAX_NUMA_NODES};
use crate::mempolicy::{
    Mempolicy, MPOL_BIND, MPOL_INTERLEAVE, MPOL_PREFERRED, MPOL_PREFERRED_MANY,
    MPOL_WEIGHTED_INTERLEAVE,
};

/// 2 MiB hugepage size in bytes.
pub const HUGEPAGE_2M_BYTES: u64 = 2 * 1024 * 1024;
/// 1 GiB hugepage size in bytes.
pub const HUGEPAGE_1G_BYTES: u64 = 1024 * 1024 * 1024;

/// Hugepage size discriminator. `M2` = 2 MiB, `G1` = 1 GiB.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HugeSize {
    M2,
    G1,
}

/// A reserved hugepage. The phys address is naturally aligned to
/// the corresponding size. Returned by `alloc_hugepage_*`, freed
/// via `free_hugepage`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HugeFrame {
    phys: u64,
    size: HugeSize,
}

impl HugeFrame {
    /// Physical base address of the hugepage. Naturally aligned to
    /// `size_bytes()`.
    #[inline]
    pub fn phys(&self) -> u64 {
        self.phys
    }
    /// Hugepage size class.
    #[inline]
    pub fn size(&self) -> HugeSize {
        self.size
    }
    /// Hugepage size in bytes.
    #[inline]
    pub fn size_bytes(&self) -> u64 {
        match self.size {
            HugeSize::M2 => HUGEPAGE_2M_BYTES,
            HugeSize::G1 => HUGEPAGE_1G_BYTES,
        }
    }

    /// SRAT proximity node containing this hugepage.
    #[inline]
    pub fn node(&self) -> usize {
        // SAFETY: the frame was carved from a usable physical-memory region.
        unsafe { frame::narf_phys_node(self.phys) }
    }
}

/// Hugepage allocator error. Only failure mode is pool exhaustion —
/// hugepages don't fall back to the buddy (see module docs).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HugeAllocError {
    Empty,
}

/// Index of a size class in [`HugePool::hs`].
impl HugeSize {
    #[inline]
    pub(crate) const fn idx(self) -> usize {
        match self {
            HugeSize::M2 => 0,
            HugeSize::G1 => 1,
        }
    }

    /// Bytes in one page of this size.
    #[inline]
    pub const fn bytes(self) -> u64 {
        match self {
            HugeSize::M2 => HUGEPAGE_2M_BYTES,
            HugeSize::G1 => HUGEPAGE_1G_BYTES,
        }
    }

    /// Base (4 KiB) frames in one page of this size.
    #[inline]
    pub const fn base_frames(self) -> u64 {
        self.bytes() >> 12
    }
}

/// One size class's pool: Linux `struct hstate` (`include/linux/hugetlb.h`).
pub(crate) struct HState {
    /// Free pages are partitioned by physical NUMA node. Strict-node
    /// allocation is therefore one stack pop instead of a reverse scan over
    /// every reserved huge page (and one SRAT lookup per candidate).
    ///
    /// Each stack's capacity is kept at least `nr_by_node[node]`, so
    /// `free_hugepage` never reallocates while holding `POOL`.
    pub(crate) free: [TcbChunks<u64>; MAX_NUMA_NODES],
    /// `nr_huge_pages_node`: pool pages on each node, free or in use.
    pub(crate) nr_by_node: [usize; MAX_NUMA_NODES],
    /// `surplus_huge_pages_node`.
    pub(crate) surplus_by_node: [usize; MAX_NUMA_NODES],
    /// `nr_huge_pages`.
    pub(crate) nr: usize,
    /// `surplus_huge_pages`.
    pub(crate) surplus: usize,
    /// `resv_huge_pages`: pages promised to mappings and not yet handed out.
    pub(crate) resv: usize,
    /// `nr_overcommit_huge_pages`.
    pub(crate) overcommit: usize,
    /// `max_huge_pages`: the persistent pool size the last resize settled on,
    /// which `/proc/sys/vm/nr_hugepages` reports.
    pub(crate) max_huge_pages: usize,
    /// `next_nid_to_alloc` / `next_nid_to_free` round-robin cursors.
    pub(crate) next_nid_to_alloc: usize,
    pub(crate) next_nid_to_free: usize,
}

impl HState {
    const fn new() -> Self {
        const NONE: TcbChunks<u64> = TcbChunks::new();
        Self {
            free: [NONE; MAX_NUMA_NODES],
            nr_by_node: [0; MAX_NUMA_NODES],
            surplus_by_node: [0; MAX_NUMA_NODES],
            nr: 0,
            surplus: 0,
            resv: 0,
            overcommit: 0,
            max_huge_pages: 0,
            next_nid_to_alloc: 0,
            next_nid_to_free: 0,
        }
    }

    /// `free_huge_pages`.
    #[inline]
    pub(crate) fn free_total(&self) -> usize {
        self.free.iter().map(|v| v.len()).sum()
    }

    /// `persistent_huge_pages(h)`.
    #[inline]
    pub(crate) fn persistent(&self) -> usize {
        self.nr - self.surplus
    }

    /// `available_huge_pages(h)`: free pages no reservation has claimed.
    #[inline]
    pub(crate) fn available(&self) -> usize {
        self.free_total().saturating_sub(self.resv)
    }

    /// Count one more pool page on `node` (`account_new_hugetlb_folio`),
    /// growing that node's free stack first so a later free never
    /// reallocates under the pool lock.
    pub(crate) fn account_new(&mut self, node: usize) {
        self.nr += 1;
        self.nr_by_node[node] += 1;
        let want = self.nr_by_node[node];
        let have = self.free[node].len();
        self.free[node]
            .try_reserve(want.saturating_sub(have))
            .expect("room for a free huge page");
    }

    /// Forget one pool page on `node` that is no longer on a free list
    /// (`remove_hugetlb_folio`).
    pub(crate) fn account_removed(&mut self, node: usize, surplus: bool) {
        self.nr -= 1;
        self.nr_by_node[node] -= 1;
        if surplus {
            self.surplus -= 1;
            self.surplus_by_node[node] -= 1;
        }
    }
}

/// Where a pool page came from, which decides where it goes when the pool
/// releases it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum PageOrigin {
    /// Carved out of boot RAM before the buddy existed.
    Boot,
    /// An order-9 buddy block (a fresh 2 MiB page).
    BuddyBlock,
    /// A free range pulled out of the buddy frame by frame (a fresh 1 GiB
    /// page, or a piece of a demoted one).
    BuddyRange,
    /// Handed to [`reserve_from_regions`] after the buddy was up (tests
    /// inject synthetic ranges this way). Nothing proves it is RAM the buddy
    /// may own, so it never leaves the pool.
    Foreign,
}

pub(crate) struct HugePool {
    pub(crate) hs: [HState; 2],
    /// Pool pages carved from boot RAM and not yet released to the buddy.
    pub(crate) boot_carved: TcbSet<u64>,
    /// Pool pages that are order-9 buddy blocks.
    pub(crate) from_buddy_block: TcbSet<u64>,
    /// Pool pages pulled out of the buddy as frame ranges: base → frames.
    pub(crate) from_buddy_range: TcbMap<u64, u64>,
    /// `h->demote_order` of the 1 GiB hstate.
    pub(crate) demote_to: Option<HugeSize>,
}

impl HugePool {
    const fn new() -> Self {
        Self {
            hs: [HState::new(), HState::new()],
            boot_carved: TcbSet::new(),
            from_buddy_block: TcbSet::new(),
            from_buddy_range: TcbMap::new(),
            demote_to: Some(HugeSize::M2),
        }
    }

    #[inline]
    pub(crate) fn free_mut(&mut self, size: HugeSize, node: usize) -> &mut TcbChunks<u64> {
        &mut self.hs[size.idx()].free[node]
    }

    #[inline]
    pub(crate) fn origin(&self, phys: u64) -> PageOrigin {
        if self.from_buddy_block.contains(&phys) {
            PageOrigin::BuddyBlock
        } else if self.from_buddy_range.contains_key(&phys) {
            PageOrigin::BuddyRange
        } else if self.boot_carved.contains(&phys) {
            PageOrigin::Boot
        } else {
            PageOrigin::Foreign
        }
    }

    /// Record where a page entering the pool came from.
    pub(crate) fn record_origin(&mut self, phys: u64, size: HugeSize, origin: PageOrigin) {
        match origin {
            PageOrigin::Boot => {
                self.boot_carved.insert(phys);
            }
            PageOrigin::BuddyBlock => {
                self.from_buddy_block.insert(phys);
            }
            PageOrigin::BuddyRange => {
                self.from_buddy_range.insert(phys, size.base_frames());
            }
            PageOrigin::Foreign => {}
        }
    }

    /// Drop the origin record of a page leaving the pool.
    pub(crate) fn forget_origin(&mut self, phys: u64) {
        self.from_buddy_block.remove(&phys);
        self.from_buddy_range.remove(&phys);
        self.boot_carved.remove(&phys);
    }
}

pub(crate) static POOL: IrqSafeSpinLock<HugePool> = IrqSafeSpinLock::new(HugePool::new());

/// References to a hugepage BEYOND the one its allocation created.
///
/// Linux refcounts the hugetlb folio, so a `MAP_SHARED | MAP_HUGETLB` mapping
/// inherited across fork maps the same pages in both processes: the child must
/// not copy them, and the parent's exit must not free them while the child
/// still has them mapped.
///
/// Only the EXCESS is stored. A frame absent from this map has exactly one
/// owner, which is every private mapping — so the ordinary alloc/free path
/// stays a plain pool operation with no map traffic, and the table only ever
/// holds entries for genuinely shared frames.
static EXTRA_REFS: IrqSafeSpinLock<TcbMap<u64, u32>> = IrqSafeSpinLock::new(TcbMap::new());

/// Take another reference to `frame`, so the next [`free_hugepage`] returns it
/// to a sharer rather than to the pool.
pub fn retain_hugepage(frame: HugeFrame) {
    *EXTRA_REFS.lock().get_or_insert(frame.phys, 0) += 1;
}

/// How many owners `frame` has. 1 unless it is shared; used by tests to prove
/// a fork aliased rather than copied, and that an exit released rather than
/// freed.
pub fn hugepage_refs(frame: HugeFrame) -> u32 {
    1 + EXTRA_REFS.lock().get(&frame.phys).copied().unwrap_or(0)
}

/// Carve naturally-aligned hugepages out of `usable` regions, up to the
/// requested counts, and stash them in the pool. `protected` contains
/// half-open byte ranges which may be inside otherwise-usable memory but must
/// never enter either allocator, such as the loaded kernel image. Returns the
/// byte-range excludes that the buddy must skip when it donates the same
/// regions.
///
/// Algorithm (per region, processed in order):
///   1. Skip head bytes until 1 GiB-aligned. While we still want
///      1 GiB pages and the region has ≥ 1 GiB remaining, skip any
///      candidate intersecting `protected`, otherwise claim it and advance.
///   2. Then, while we still want 2 MiB pages and the region has
///      ≥ 2 MiB remaining (with 2 MiB-aligned cursor), apply the same
///      protected-range check, claim a 2 MiB chunk, and advance.
///   3. The leading misalignment + trailing remainder stay with
///      the region; the buddy will pick those up.
///
/// Each successful claim adds a `(start_byte, end_byte)` exclude
/// so init_from_map's donate path skips that range.
///
/// Idempotency: this is a one-shot boot call. Calling twice
/// would push duplicate phys addresses into the pool and is a
/// caller bug.
///
/// # Safety
///
/// Every unprotected byte in `usable` must be real, kernel-reachable RAM which
/// is not owned by firmware, the loaded kernel, boot metadata, or another
/// allocator. The caller must include every live subrange in `protected` and
/// call this exactly once before the buddy allocator accepts the same regions.
pub unsafe fn reserve_from_regions(
    usable: &[UsableRegion],
    protected: &[(u64, u64)],
    want_2m: usize,
    want_1g: usize,
) -> Vec<(u64, u64)> {
    let mut excludes: Vec<(u64, u64)> = Vec::new();
    let mut claims: Vec<(u64, HugeSize, usize)> = Vec::new();
    claims.reserve_exact(want_2m.saturating_add(want_1g));
    let mut left_2m = want_2m;
    let mut left_1g = want_1g;

    for r in usable {
        let region_start = r.start.raw();
        let Some(region_end) = region_start.checked_add(r.len) else {
            continue;
        };
        // Keep the same low-memory reservation policy as the buddy. Without
        // this, a bootloader map which calls 0..1 MiB usable could let the
        // huge pool capture the BIOS data area or SMP trampoline.
        let mut cursor = region_start.max(frame::LOW_RESERVED_BYTES);

        // Phase 1: claim 1 GiB chunks while available + wanted.
        while left_1g > 0 {
            let Some(aligned) = next_unprotected(cursor, region_end, HUGEPAGE_1G_BYTES, protected)
            else {
                break;
            };
            let chunk_end = aligned + HUGEPAGE_1G_BYTES;
            // SAFETY: `aligned` lies within a caller-supplied usable region.
            let node = unsafe { frame::narf_phys_node(aligned) }.min(MAX_NUMA_NODES - 1);
            claims.push((aligned, HugeSize::G1, node));
            excludes.push((aligned, chunk_end));
            cursor = chunk_end;
            left_1g -= 1;
        }

        // Phase 2: claim 2 MiB chunks while available + wanted.
        while left_2m > 0 {
            let Some(aligned) = next_unprotected(cursor, region_end, HUGEPAGE_2M_BYTES, protected)
            else {
                break;
            };
            let chunk_end = aligned + HUGEPAGE_2M_BYTES;
            // SAFETY: `aligned` lies within a caller-supplied usable region.
            let node = unsafe { frame::narf_phys_node(aligned) }.min(MAX_NUMA_NODES - 1);
            claims.push((aligned, HugeSize::M2, node));
            excludes.push((aligned, chunk_end));
            cursor = chunk_end;
            left_2m -= 1;
        }

        if left_2m == 0 && left_1g == 0 {
            break;
        }
    }

    // The one boot call runs before the buddy exists; those pages are boot
    // RAM the pool may later release to the buddy. A call made once the
    // buddy is up (tests hand in synthetic ranges) proves nothing about the
    // range, so its pages never leave the pool.
    let boot = !frame::allocator_initialised();
    let mut pool = POOL.lock();
    for (phys, size, node) in claims {
        let hs = &mut pool.hs[size.idx()];
        hs.account_new(node);
        hs.max_huge_pages += 1;
        hs.free[node].push(phys);
        if boot {
            pool.boot_carved.insert(phys);
        }
    }
    excludes
}

/// Find the first naturally aligned `size` chunk at or after `cursor` which
/// fits below `region_end` and does not intersect a protected range.
fn next_unprotected(
    mut cursor: u64,
    region_end: u64,
    size: u64,
    protected: &[(u64, u64)],
) -> Option<u64> {
    debug_assert!(size.is_power_of_two());
    loop {
        let aligned = cursor.checked_add(size - 1)? & !(size - 1);
        let chunk_end = aligned.checked_add(size)?;
        if chunk_end > region_end {
            return None;
        }
        let overlap_end = protected
            .iter()
            .filter(|&&(lo, hi)| lo < chunk_end && aligned < hi)
            .map(|&(_, hi)| hi)
            .max();
        match overlap_end {
            Some(end) if end > cursor => cursor = end,
            Some(_) => cursor = chunk_end,
            None => return Some(aligned),
        }
    }
}

/// Allocate one 2 MiB hugepage from the pool.
/// Returns `Err(Empty)` if the pool has no unreserved free page — does NOT
/// fall back to the buddy (only an overcommitting reservation does).
pub fn alloc_hugepage_2m() -> Result<HugeFrame, HugeAllocError> {
    alloc_hugepage_local(HugeSize::M2)
}

/// Allocate one 1 GiB hugepage from the boot-reserved pool.
/// Returns `Err(Empty)` if the pool is exhausted.
pub fn alloc_hugepage_1g() -> Result<HugeFrame, HugeAllocError> {
    alloc_hugepage_local(HugeSize::G1)
}

/// Allocate a 2 MiB hugepage strictly from `node`.
///
/// Unlike the local-first convenience allocator, this never spills to
/// another node. It is the primitive used by NUMA memory-policy callers.
pub fn alloc_hugepage_2m_on(node: usize) -> Result<HugeFrame, HugeAllocError> {
    alloc_hugepage_on(HugeSize::M2, node)
}

/// Allocate a 1 GiB hugepage strictly from `node`.
pub fn alloc_hugepage_1g_on(node: usize) -> Result<HugeFrame, HugeAllocError> {
    alloc_hugepage_on(HugeSize::G1, node)
}

/// Allocate a hardware hugepage under the same NUMA policy semantics used by
/// demand-paged base frames.
pub fn alloc_hugepage_with(
    size: HugeSize,
    policy: Mempolicy,
    local: usize,
) -> Result<HugeFrame, HugeAllocError> {
    let plan = plan_policy(policy, local)?;
    let mut pool = POOL.lock();
    // `dequeue_hugetlb_folio_vma` without a reservation: leave every
    // reserved page for the mapping that reserved it.
    if pool.hs[size.idx()].available() == 0 {
        return Err(HugeAllocError::Empty);
    }
    let (frame, node) = alloc_from_pool(&mut pool, size, &plan)?;
    drop(pool);
    account_policy_allocation(&plan, node, frame.size_bytes() >> 12);
    Ok(frame)
}

/// Allocate a complete hugepage vector under precomputed NUMA policies.
///
/// The operation takes the pool lock once and is all-or-nothing: exhaustion
/// returns every frame popped by this call before exposing an error. Callers
/// can therefore build a multi-leaf mapping without lock/unlock and policy
/// ordering work once per leaf or a partial-allocation cleanup path.
pub fn alloc_hugepages_with(
    size: HugeSize,
    policies: &[Mempolicy],
    local: usize,
) -> Result<Vec<HugeFrame>, HugeAllocError> {
    alloc_batch(size, policies, local, false)
}

/// [`alloc_hugepages_with`] for a caller that holds a reservation for
/// `policies.len()` pages (taken with [`crate::hugetlb::reserve_pages`]):
/// the pages come out of the reserved part of the pool and the reservation
/// is consumed (`alloc_hugetlb_folio` with `vma_has_reserves`). On failure
/// the reservation is left for the caller to return.
pub fn alloc_reserved_hugepages_with(
    size: HugeSize,
    policies: &[Mempolicy],
    local: usize,
) -> Result<Vec<HugeFrame>, HugeAllocError> {
    alloc_batch(size, policies, local, true)
}

fn alloc_batch(
    size: HugeSize,
    policies: &[Mempolicy],
    local: usize,
    reserved: bool,
) -> Result<Vec<HugeFrame>, HugeAllocError> {
    let mut plans = Vec::new();
    plans
        .try_reserve_exact(policies.len())
        .map_err(|_| HugeAllocError::Empty)?;
    for &policy in policies {
        plans.push(plan_policy(policy, local)?);
    }
    let mut frames: Vec<HugeFrame> = Vec::new();
    frames
        .try_reserve_exact(plans.len())
        .map_err(|_| HugeAllocError::Empty)?;

    let mut pool = POOL.lock();
    {
        let hs = &pool.hs[size.idx()];
        let enough = if reserved {
            hs.resv >= plans.len()
        } else {
            hs.available() >= plans.len()
        };
        if !enough {
            return Err(HugeAllocError::Empty);
        }
    }
    for plan in &mut plans {
        let Some((frame, node)) = alloc_from_pool(&mut pool, size, plan).ok() else {
            // Each pop created at least one free slot in its original node
            // stack, so rollback cannot grow a vector under the pool lock.
            for (frame, completed) in frames.drain(..).zip(plans.iter()) {
                pool.free_mut(size, completed.selected_node)
                    .push(frame.phys);
            }
            return Err(HugeAllocError::Empty);
        };
        plan.selected_node = node;
        frames.push(frame);
    }
    if reserved {
        pool.hs[size.idx()].resv -= frames.len();
    }
    drop(pool);

    let pages = match size {
        HugeSize::M2 => HUGEPAGE_2M_BYTES >> 12,
        HugeSize::G1 => HUGEPAGE_1G_BYTES >> 12,
    };
    for plan in &plans {
        account_policy_allocation(plan, plan.selected_node, pages);
    }
    Ok(frames)
}

struct HugePolicyPlan {
    order: [usize; MAX_NUMA_NODES],
    count: usize,
    preferred: usize,
    interleave: bool,
    selected_node: usize,
}

fn plan_policy(policy: Mempolicy, local: usize) -> Result<HugePolicyPlan, HugeAllocError> {
    let all_nodes = (1u64 << MAX_NUMA_NODES) - 1;
    let allowed = policy.allowed & all_nodes;
    if allowed == 0 {
        return Err(HugeAllocError::Empty);
    }
    let requested = policy.nodemask & allowed;
    let anchor = if policy.home_node == u32::MAX {
        local.min(MAX_NUMA_NODES - 1)
    } else {
        policy.home_node as usize
    };
    let preferred = match policy.mode {
        MPOL_PREFERRED if requested != 0 => requested.trailing_zeros() as usize,
        MPOL_BIND => crate::mempolicy::nearest_node(requested, anchor).unwrap_or(anchor),
        MPOL_PREFERRED_MANY if requested != 0 => anchor,
        MPOL_INTERLEAVE if requested != 0 => {
            crate::mempolicy::next_interleave_node(requested, policy.interleave_index)
        }
        MPOL_WEIGHTED_INTERLEAVE if requested != 0 => {
            crate::mempolicy::next_weighted_interleave_node(requested, policy.interleave_index)
        }
        _ => anchor,
    };
    // `huge_node`: only a binding filters the nodes. An interleave policy
    // names the first one to try.
    let candidates = if policy.mode == MPOL_BIND {
        requested
    } else {
        allowed
    };
    if candidates == 0 {
        return Err(HugeAllocError::Empty);
    }

    let mut order = [0usize; MAX_NUMA_NODES];
    let mut count = 0usize;
    for node in 0..MAX_NUMA_NODES {
        if (candidates >> node) & 1 != 0 {
            order[count] = node;
            count += 1;
        }
    }
    order[..count].sort_unstable_by_key(|&node| {
        let preference_class =
            u8::from(policy.mode == MPOL_PREFERRED_MANY && (requested >> node) & 1 == 0);
        (
            preference_class,
            frame::node_distance(preferred, node),
            node,
        )
    });
    if let Some(pos) = order[..count].iter().position(|&node| node == preferred) {
        order[..count].swap(0, pos);
    }
    Ok(HugePolicyPlan {
        order,
        count,
        preferred,
        interleave: matches!(policy.mode, MPOL_INTERLEAVE | MPOL_WEIGHTED_INTERLEAVE),
        selected_node: MAX_NUMA_NODES,
    })
}

fn alloc_from_pool(
    pool: &mut HugePool,
    size: HugeSize,
    plan: &HugePolicyPlan,
) -> Result<(HugeFrame, usize), HugeAllocError> {
    for &node in &plan.order[..plan.count] {
        if let Some(phys) = pool.free_mut(size, node).pop() {
            return Ok((HugeFrame { phys, size }, node));
        }
    }
    Err(HugeAllocError::Empty)
}

fn account_policy_allocation(plan: &HugePolicyPlan, node: usize, pages: u64) {
    frame::account_numa_allocation(plan.preferred, node, pages);
    if plan.interleave && node == plan.preferred {
        frame::account_interleave_hit(node, pages);
    }
}

fn alloc_hugepage_local(size: HugeSize) -> Result<HugeFrame, HugeAllocError> {
    let local = frame::current_cpu_node();
    if let Ok(frame) = alloc_hugepage_on(size, local) {
        return Ok(frame);
    }

    let mut candidates = [0usize; MAX_NUMA_NODES];
    let mut count = 0usize;
    for node in 0..MAX_NUMA_NODES {
        if node != local {
            candidates[count] = node;
            count += 1;
        }
    }
    candidates[..count].sort_unstable_by_key(|&node| (frame::node_distance(local, node), node));
    for &node in &candidates[..count] {
        if let Ok(frame) = alloc_hugepage_on(size, node) {
            return Ok(frame);
        }
    }
    Err(HugeAllocError::Empty)
}

pub(crate) fn alloc_hugepage_on(size: HugeSize, node: usize) -> Result<HugeFrame, HugeAllocError> {
    if node >= MAX_NUMA_NODES {
        return Err(HugeAllocError::Empty);
    }
    let mut pool = POOL.lock();
    if pool.hs[size.idx()].available() == 0 {
        return Err(HugeAllocError::Empty);
    }
    let phys = pool
        .free_mut(size, node)
        .pop()
        .ok_or(HugeAllocError::Empty)?;
    Ok(HugeFrame { phys, size })
}

/// Charge freshly allocated hugetlb pages to the current task's hugetlb
/// cgroup (`hugetlb_cgroup_charge_cgroup` + `hugetlb_cgroup_charge_cgroup_rsvd`
/// with `hugetlb_cgroup_commit_charge`). `true` when charged, or when there is
/// no controller or no attributable task; `false` when a `hugetlb.<size>.max`
/// or `.rsvd.max` on the chain refused them, or when the heap cannot hold the
/// list of them, in which case nothing is charged and the caller returns the
/// frames with [`free_hugepage`].
///
/// LINUX-GAP: NARF populates a `MAP_HUGETLB` mapping in its `mmap`, so the
/// fault charge Linux takes at the first touch (refused with `SIGBUS`) is
/// taken here with the reservation charge, and a refusal of either fails the
/// `mmap` with `-ENOMEM`. Both counters are uncharged when the page returns
/// to the pool.
pub fn charge_hugetlb_cgroup(frames: &[HugeFrame]) -> bool {
    #[cfg(feature = "cgroup")]
    {
        let Some(first) = frames.first() else {
            return true;
        };
        let mut pages: Vec<(u64, usize)> = Vec::new();
        if pages.try_reserve_exact(frames.len()).is_err() {
            return false;
        }
        pages.extend(
            frames
                .iter()
                .map(|f| (f.phys, f.node().min(MAX_NUMA_NODES - 1))),
        );
        crate::cgroup_charge::hugetlb_charge_current(first.size_bytes(), &pages)
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = frames;
        true
    }
}

/// Return a hugepage to the pool. Caller asserts the frame came
/// from a prior `alloc_hugepage_*` of the matching size.
pub fn free_hugepage(frame: HugeFrame) {
    // Drop a shared reference rather than the frame itself. The guard is
    // released before POOL is taken so the two locks are never held together
    // — every other path takes POOL alone, so there is one order, not two.
    {
        let mut refs = EXTRA_REFS.lock();
        if let Some(extra) = refs.get_mut(&frame.phys) {
            *extra -= 1;
            if *extra == 0 {
                refs.remove(&frame.phys);
            }
            return;
        }
    }
    // The last owner is gone: the page leaves the hugetlb cgroup that charged
    // it (`free_huge_folio` -> `hugetlb_cgroup_uncharge_folio`), before POOL is
    // taken so the controller's own lock never nests inside it.
    #[cfg(feature = "cgroup")]
    crate::cgroup_charge::hugetlb_uncharge(frame.phys);
    // The page may stay in the pool, and its next owner fills it anew
    // (`arch_clear_hugetlb_flags`).
    crate::icache::flush_dcache_range(crate::PhysAddr::new(frame.phys), frame.size_bytes());
    let node = frame.node().min(MAX_NUMA_NODES - 1);
    let release = {
        let mut pool = POOL.lock();
        // `free_huge_folio`: a page freed on a node that carries surplus
        // pages leaves the pool instead of rejoining the free list, which is
        // how a pool shrunk below its in-use count, or grown by overcommit,
        // settles back to its persistent size.
        let origin = pool.origin(frame.phys);
        let hs = &mut pool.hs[frame.size.idx()];
        if hs.surplus_by_node[node] > 0 && origin != PageOrigin::Foreign {
            hs.account_removed(node, true);
            pool.forget_origin(frame.phys);
            Some(origin)
        } else {
            hs.free[node].push(frame.phys);
            None
        }
    };
    if let Some(origin) = release {
        crate::hugetlb::release_page(frame.phys, frame.size, origin);
    }
}

/// Snapshot of pool state for diagnostics + tests.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HugeStats {
    /// Pool pages of each size, free or in use (`nr_huge_pages`).
    pub reserved_2m: usize,
    pub reserved_1g: usize,
    pub free_2m: usize,
    pub free_1g: usize,
}

/// Per-node free hugepage counts.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HugeNodeStats {
    pub free_2m: usize,
    pub free_1g: usize,
}

/// Snapshot of pool state. Lock-acquiring; do not call from IRQ.
pub fn stats() -> HugeStats {
    let pool = POOL.lock();
    HugeStats {
        reserved_2m: pool.hs[0].nr,
        reserved_1g: pool.hs[1].nr,
        free_2m: pool.hs[0].free_total(),
        free_1g: pool.hs[1].free_total(),
    }
}

/// Snapshot the free hugepages physically located on `node`.
pub fn node_stats(node: usize) -> HugeNodeStats {
    if node >= MAX_NUMA_NODES {
        return HugeNodeStats {
            free_2m: 0,
            free_1g: 0,
        };
    }
    let pool = POOL.lock();
    HugeNodeStats {
        free_2m: pool.hs[0].free[node].len(),
        free_1g: pool.hs[1].free[node].len(),
    }
}

/// Test seam: drop an in-use page that [`reserve_from_regions`] took from a
/// synthetic range after boot (so it can never be released) from the pool's
/// accounting, after the test has drained it. `false` for any other page.
pub fn __forget_foreign_for_test(frame: HugeFrame) -> bool {
    let node = frame.node().min(MAX_NUMA_NODES - 1);
    let mut pool = POOL.lock();
    if pool.origin(frame.phys) != PageOrigin::Foreign {
        return false;
    }
    let hs = &mut pool.hs[frame.size.idx()];
    if hs.nr_by_node[node] == 0 || hs.free[node].contains(&frame.phys) {
        return false;
    }
    hs.account_removed(node, false);
    hs.max_huge_pages = hs.max_huge_pages.saturating_sub(1);
    true
}

/// A fork shares every private huge page of its parent, however many.
fn smoke_hugepage_many_can_be_shared() -> narf_kernel_test::TestResult {
    // No memory has these addresses.
    let frames = || {
        (0..5000u64).map(|n| HugeFrame {
            phys: (1 << 50) + n * HugeSize::M2.bytes(),
            size: HugeSize::M2,
        })
    };
    frames().for_each(retain_hugepage);
    frames().take(100).for_each(retain_hugepage);
    let refs: u64 = frames().map(|frame| u64::from(hugepage_refs(frame))).sum();
    // Each of these gives back a shared reference only.
    frames().for_each(free_hugepage);
    frames().take(100).for_each(free_hugepage);
    if refs != 2 * 5000 + 100 || frames().any(|frame| hugepage_refs(frame) != 1) {
        return narf_kernel_test::TestResult::Fail("a reference was lost");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!("memory/hugepage", smoke_hugepage_many_can_be_shared);

fn smoke_hugepage_pool_can_grow_under_its_lock() -> narf_kernel_test::TestResult {
    match crate::tcb_arena::grows_under(|| POOL.lock()) {
        narf_kernel_test::TestResult::Pass => crate::tcb_arena::grows_under(|| EXTRA_REFS.lock()),
        other => other,
    }
}
narf_kernel_test::kernel_test_in!(
    "memory/tcb_arena",
    smoke_hugepage_pool_can_grow_under_its_lock
);
