// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! hugetlb pool control: Linux `mm/hugetlb.c`'s `hstate` operations over
//! [`crate::hugepage`]'s pool.
//!
//! - **Resize** ([`set_max_huge_pages`]): `nr_hugepages` writes grow the pool
//!   with fresh pages and shrink it by releasing free pages, turning in-use
//!   ones into surplus pages that leave when they are freed
//!   (`set_max_huge_pages`, `adjust_pool_surplus`).
//! - **Reservations** ([`reserve_pages`] / [`unreserve_pages`]):
//!   `hugetlb_acct_memory`. A reservation larger than the free pool gathers
//!   surplus pages, up to `nr_overcommit_hugepages`
//!   (`gather_surplus_pages`, `return_unused_surplus_pages`).
//! - **Demotion** ([`demote`]): split free 1 GiB pages into 2 MiB pages
//!   (`demote_pool_huge_page`).
//!
//! Fresh 2 MiB pages are order-9 buddy blocks. Fresh 1 GiB pages are fully
//! free, naturally aligned ranges pulled out of the buddy
//! (`frame::reserve_frame_range`) — Linux's `alloc_contig_pages` without
//! the migration step, so a range with any allocated frame is skipped.
//!
//! LINUX-GAP: NARF populates a `MAP_HUGETLB` mapping when it is created (as
//! `MAP_POPULATE` would), so a reservation is consumed in the same `mmap`;
//! `resv_hugepages` is non-zero only while such an `mmap` is in flight.
//! hugetlbfs files are not backed by the pool.

extern crate alloc as alloc_crate;

use alloc_crate::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::frame::{self, AllocContext, PhysFrame, MAX_NUMA_NODES};
use crate::hugepage::{HugeAllocError, HugeSize, PageOrigin, POOL};
use crate::PhysAddr;

/// Why a pool operation was refused.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HugeTlbError {
    /// `-EINVAL`.
    Invalid,
    /// `-ENOMEM`.
    NoMemory,
    /// `-EBUSY`.
    Busy,
}

/// Snapshot of one hstate's counters.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct HstateStats {
    /// `nr_huge_pages`: pool pages, free or in use, surplus included.
    pub nr: usize,
    /// `free_huge_pages`.
    pub free: usize,
    /// `resv_huge_pages`.
    pub resv: usize,
    /// `surplus_huge_pages`.
    pub surplus: usize,
    /// `nr_overcommit_huge_pages`.
    pub overcommit: usize,
    /// `max_huge_pages`.
    pub max_huge_pages: usize,
}

/// One hstate's per-node counters.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct HstateNodeStats {
    pub nr: usize,
    pub free: usize,
    pub surplus: usize,
}

/// `default_hstate`: 2 MiB (`HPAGE_SIZE` on x86_64 and arm64 with 4 KiB
/// pages).
pub const DEFAULT_HSTATE: HugeSize = HugeSize::M2;

/// Whether the CPU maps 1 GiB pages: x86 `X86_FEATURE_GBPAGES`
/// (`CPUID.80000001H:EDX[26]`); arm64 with a 4 KiB granule always has level-1
/// blocks (`pud_sect_supported`).
pub fn gigantic_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID leaf 0x8000_0000 is defined on every x86_64 CPU.
        let max_ext = unsafe { narf_arch::x86_64::cpuid::cpuid(0x8000_0000, 0).0 };
        if max_ext < 0x8000_0001 {
            return false;
        }
        // SAFETY: the extended leaf exists (checked above).
        let edx = unsafe { narf_arch::x86_64::cpuid::cpuid(0x8000_0001, 0).3 };
        edx & (1 << 26) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

/// Whether `size` has an hstate (`size_to_hstate`): 2 MiB always; 1 GiB when
/// the CPU maps it or the boot reservation carved some.
pub fn hstate_present(size: HugeSize) -> bool {
    match size {
        HugeSize::M2 => true,
        HugeSize::G1 => gigantic_supported() || POOL.lock().hs[1].nr > 0,
    }
}

/// The present hstates, smallest first.
pub fn hstates() -> Vec<HugeSize> {
    [HugeSize::M2, HugeSize::G1]
        .into_iter()
        .filter(|&s| hstate_present(s))
        .collect()
}

/// `size_to_hstate`.
pub fn size_to_hstate(bytes: u64) -> Option<HugeSize> {
    [HugeSize::M2, HugeSize::G1]
        .into_iter()
        .find(|s| s.bytes() == bytes && hstate_present(*s))
}

/// Snapshot `size`'s counters.
pub fn hstate_stats(size: HugeSize) -> HstateStats {
    let pool = POOL.lock();
    let hs = &pool.hs[size.idx()];
    HstateStats {
        nr: hs.nr,
        free: hs.free_total(),
        resv: hs.resv,
        surplus: hs.surplus,
        overcommit: hs.overcommit,
        max_huge_pages: hs.max_huge_pages,
    }
}

/// Snapshot `size`'s counters on `node`.
pub fn hstate_node_stats(size: HugeSize, node: usize) -> HstateNodeStats {
    if node >= MAX_NUMA_NODES {
        return HstateNodeStats::default();
    }
    let pool = POOL.lock();
    let hs = &pool.hs[size.idx()];
    HstateNodeStats {
        nr: hs.nr_by_node[node],
        free: hs.free[node].len(),
        surplus: hs.surplus_by_node[node],
    }
}

/// `hugetlb_total_pages() * PAGE_SIZE`: every pool page of every size, the
/// `Hugetlb:` line of `/proc/meminfo`.
pub fn hugetlb_total_bytes() -> u64 {
    let pool = POOL.lock();
    pool.hs[0].nr as u64 * HugeSize::M2.bytes() + pool.hs[1].nr as u64 * HugeSize::G1.bytes()
}

/// Base frames the pool holds that it took from the buddy (the rest are
/// boot-carved and counted as `Reserved`).
pub fn buddy_backed_frames() -> u64 {
    let pool = POOL.lock();
    pool.from_buddy_block.len() as u64 * HugeSize::M2.base_frames()
        + pool.from_buddy_range.values().sum::<u64>()
}

// ── the writer's memory policy ────────────────────────────────────

/// `init_nodemask_of_mempolicy` for the calling task, installed by the
/// syscall layer that owns task memory policies.
static POLICY_NODES_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the calling task's policy-nodes lookup: `Some(mask)` for a task
/// with a non-default memory policy, `None` otherwise.
pub fn install_policy_nodes_hook(f: fn() -> Option<u64>) {
    POLICY_NODES_HOOK.store(f as usize, Ordering::Release);
}

/// The nodes `nr_hugepages_mempolicy` restricts a resize to:
/// `init_nodemask_of_mempolicy`, or every node with memory when the caller
/// has the default policy.
pub fn mempolicy_nodes() -> u64 {
    let v = POLICY_NODES_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return memory_nodes();
    }
    // SAFETY: only `install_policy_nodes_hook` stores here, a
    // `fn() -> Option<u64>`.
    let f: fn() -> Option<u64> = unsafe { core::mem::transmute(v) };
    f().map_or_else(memory_nodes, |mask| mask & memory_nodes())
}

// ── resize lock ───────────────────────────────────────────────────

/// `h->resize_lock`, one for both sizes (demotion takes both in Linux). It
/// is held across buddy allocations, never across a sleep, and its holder is not
/// preempted: a task that wants it spins, and if that one ran in the holder's
/// place the holder would not go on.
static RESIZE: AtomicBool = AtomicBool::new(false);

struct ResizeGuard {
    // Dropped after `drop` below has released the lock.
    _pin: narf_lib::sync::HolderPin,
}

impl ResizeGuard {
    fn lock() -> Self {
        let pin = narf_lib::sync::pin_holder();
        while RESIZE
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // The holder allocates and may flush this CPU's TLB.
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
        Self { _pin: pin }
    }
}

impl Drop for ResizeGuard {
    fn drop(&mut self) {
        RESIZE.store(false, Ordering::Release);
    }
}

// ── buddy traffic ─────────────────────────────────────────────────

/// Nodes with memory, as a mask (`node_states[N_MEMORY]`).
pub fn memory_nodes() -> u64 {
    let all = if MAX_NUMA_NODES >= 64 {
        u64::MAX
    } else {
        (1u64 << MAX_NUMA_NODES) - 1
    };
    frame::online_node_mask().max(1) & all
}

/// Next node in `mask` after `*cursor`, advancing it
/// (`hstate_next_node_to_alloc` / `_to_free`).
fn next_node(cursor: &mut usize, mask: u64) -> Option<usize> {
    if mask == 0 {
        return None;
    }
    for step in 0..MAX_NUMA_NODES {
        let node = (*cursor + step) % MAX_NUMA_NODES;
        if (mask >> node) & 1 != 0 {
            *cursor = (node + 1) % MAX_NUMA_NODES;
            return Some(node);
        }
    }
    None
}

/// A fresh page off the buddy on `node` (`alloc_fresh_hugetlb_folio`).
/// Returns the page, the node it landed on and its origin.
fn alloc_fresh(
    size: HugeSize,
    node: usize,
    nodes_allowed: u64,
) -> Option<(u64, usize, PageOrigin)> {
    match size {
        HugeSize::M2 => {
            let block = frame::alloc_pages_on_ctx(node, 9, AllocContext::KernelAboveMin).ok()?;
            let phys = block.start_address().raw();
            let landed = frame::node_for_phys(phys).min(MAX_NUMA_NODES - 1);
            if (nodes_allowed >> landed) & 1 == 0 {
                frame::free_pages(block, 9);
                return None;
            }
            Some((phys, landed, PageOrigin::BuddyBlock))
        }
        HugeSize::G1 => {
            alloc_contig_gigantic(node).map(|phys| (phys, node, PageOrigin::BuddyRange))
        }
    }
}

/// `alloc_contig_pages(1 GiB)` restricted to ranges that are already free:
/// walk the managed RAM for a naturally aligned GiB on `node` and pull it out
/// of the buddy whole.
fn alloc_contig_gigantic(node: usize) -> Option<u64> {
    let size = HugeSize::G1.bytes();
    // Per-CPU caches hold free frames off the free lists; a range with one
    // of them would be refused.
    frame::drain_all_frame_caches();
    for (start, len) in frame::managed_ram_ranges() {
        let end = start.saturating_add(len);
        let mut base = start.checked_add(size - 1)? & !(size - 1);
        while base.checked_add(size).is_some_and(|e| e <= end) {
            if frame::node_for_phys(base) == node
                && frame::node_for_phys(base + size - 1) == node
                && frame::reserve_frame_range(PhysAddr::new(base), HugeSize::G1.base_frames())
            {
                return Some(base);
            }
            base += size;
        }
    }
    None
}

/// Return a page that has left the pool to where it came from
/// (`update_and_free_hugetlb_folio`). Called without the pool lock.
pub(crate) fn release_page(phys: u64, size: HugeSize, origin: PageOrigin) {
    match origin {
        PageOrigin::Boot => {
            // A refused frame stays out of both allocators; the checked free
            // already logged it.
            let _ = frame::release_reserved_range(PhysAddr::new(phys), size.bytes());
        }
        PageOrigin::BuddyBlock => frame::free_pages(PhysFrame::new(PhysAddr::new(phys)), 9),
        PageOrigin::BuddyRange => {
            frame::free_movable_range(PhysAddr::new(phys), size.base_frames())
        }
        PageOrigin::Foreign => {}
    }
}

/// `remove_pool_hugetlb_folio`: take one free page that can leave the pool
/// off a node in `mask`, round-robin. With `acct_surplus` only nodes with
/// surplus pages are examined and the page leaves as a surplus page.
/// Pages that cannot be released (see [`PageOrigin::Foreign`]) stay.
fn remove_pool_page(
    pool: &mut crate::hugepage::HugePool,
    size: HugeSize,
    mask: u64,
    acct_surplus: bool,
) -> Option<(u64, PageOrigin)> {
    let idx = size.idx();
    let mut cursor = pool.hs[idx].next_nid_to_free;
    for _ in 0..MAX_NUMA_NODES {
        let node = next_node(&mut cursor, mask)?;
        if acct_surplus && pool.hs[idx].surplus_by_node[node] == 0 {
            continue;
        }
        let free = &pool.hs[idx].free[node];
        let pos = (0..free.len())
            .rev()
            .find(|&at| pool.origin(free[at]) != PageOrigin::Foreign);
        if let Some(pos) = pos {
            let phys = pool.hs[idx].free[node].swap_remove(pos);
            let origin = pool.origin(phys);
            pool.forget_origin(phys);
            pool.hs[idx].account_removed(node, acct_surplus);
            pool.hs[idx].next_nid_to_free = cursor;
            return Some((phys, origin));
        }
    }
    pool.hs[idx].next_nid_to_free = cursor;
    None
}

/// `adjust_pool_surplus(h, nodes_allowed, delta)` for `delta` = ±1.
fn adjust_pool_surplus(hs: &mut crate::hugepage::HState, mask: u64, delta: i32) -> bool {
    let mut cursor = if delta < 0 {
        hs.next_nid_to_alloc
    } else {
        hs.next_nid_to_free
    };
    for _ in 0..MAX_NUMA_NODES {
        let Some(node) = next_node(&mut cursor, mask) else {
            return false;
        };
        let found = if delta < 0 {
            hs.surplus_by_node[node] > 0
        } else {
            hs.surplus_by_node[node] < hs.nr_by_node[node]
        };
        if found {
            if delta < 0 {
                hs.surplus -= 1;
                hs.surplus_by_node[node] -= 1;
                hs.next_nid_to_alloc = cursor;
            } else {
                hs.surplus += 1;
                hs.surplus_by_node[node] += 1;
                hs.next_nid_to_free = cursor;
            }
            return true;
        }
    }
    false
}

/// `set_max_huge_pages(h, count, nid, nodes_allowed)`: settle `size`'s
/// persistent pool at `count` pages, or at `count` on `nid` when given.
///
/// Growth stops quietly at the first failed allocation, as Linux's does;
/// the caller reads back how far it got.
pub fn set_max_huge_pages(
    size: HugeSize,
    count: u64,
    nid: Option<usize>,
    nodes_allowed: u64,
) -> Result<(), HugeTlbError> {
    if !hstate_present(size) {
        return Err(HugeTlbError::Invalid);
    }
    if let Some(n) = nid {
        if n >= MAX_NUMA_NODES {
            return Err(HugeTlbError::Invalid);
        }
    }
    let mask = nodes_allowed & memory_nodes();
    let _resize = ResizeGuard::lock();
    let idx = size.idx();
    let mut pool = POOL.lock();
    let mut count = usize::try_from(count).unwrap_or(usize::MAX);
    if let Some(n) = nid {
        // A node-specific request moves the global target by that node's
        // persistent delta; an overflow means "as many as possible".
        let hs = &pool.hs[idx];
        let node_persistent = hs.nr_by_node[n] - hs.surplus_by_node[n];
        count = count.saturating_add(hs.persistent() - node_persistent);
    }

    // Increase: first take pages out of surplus state.
    while pool.hs[idx].surplus > 0 && count > pool.hs[idx].persistent() {
        if !adjust_pool_surplus(&mut pool.hs[idx], mask, -1) {
            break;
        }
    }
    // Then make up the difference with fresh pages.
    while count > pool.hs[idx].persistent() {
        let mut cursor = pool.hs[idx].next_nid_to_alloc;
        drop(pool);
        let mut got = None;
        for _ in 0..MAX_NUMA_NODES {
            let Some(node) = next_node(&mut cursor, mask) else {
                break;
            };
            if let Some(page) = alloc_fresh(size, node, mask) {
                got = Some(page);
                break;
            }
        }
        pool = POOL.lock();
        pool.hs[idx].next_nid_to_alloc = cursor;
        let Some((phys, node, origin)) = got else {
            break;
        };
        pool.record_origin(phys, size, origin);
        let hs = &mut pool.hs[idx];
        hs.account_new(node);
        hs.free[node].push(phys);
    }

    // Decrease: release free pages, keeping enough to back reservations.
    let hs = &pool.hs[idx];
    let mut persistent_free = hs.free_total();
    if hs.free_total() > hs.persistent() {
        persistent_free = hs.free_total().saturating_sub(hs.surplus);
    }
    let min_count = (hs.resv + hs.persistent())
        .saturating_sub(persistent_free)
        .max(count);
    let mut released: Vec<(u64, PageOrigin)> = Vec::new();
    while min_count < pool.hs[idx].persistent() {
        let Some(page) = remove_pool_page(&mut pool, size, mask, false) else {
            break;
        };
        released.push(page);
    }
    drop(pool);
    for (phys, origin) in released {
        release_page(phys, size, origin);
    }
    let mut pool = POOL.lock();
    // What is still in use becomes surplus, released as it is freed.
    while count < pool.hs[idx].persistent() {
        if !adjust_pool_surplus(&mut pool.hs[idx], mask, 1) {
            break;
        }
    }
    let persistent = pool.hs[idx].persistent();
    pool.hs[idx].max_huge_pages = persistent;
    Ok(())
}

/// `nr_overcommit_hugepages_store`.
pub fn set_nr_overcommit(size: HugeSize, value: u64) -> Result<(), HugeTlbError> {
    if !hstate_present(size) {
        return Err(HugeTlbError::Invalid);
    }
    POOL.lock().hs[size.idx()].overcommit = usize::try_from(value).unwrap_or(usize::MAX);
    Ok(())
}

/// `alloc_surplus_hugetlb_folio`: a fresh page counted as surplus, unless
/// the surplus already reached `nr_overcommit_hugepages`.
fn alloc_surplus(size: HugeSize, mask: u64) -> Option<(u64, usize)> {
    let idx = size.idx();
    let mut cursor = {
        let pool = POOL.lock();
        let hs = &pool.hs[idx];
        if hs.surplus >= hs.overcommit {
            return None;
        }
        hs.next_nid_to_alloc
    };
    let mut got = None;
    let local = frame::current_cpu_node().min(MAX_NUMA_NODES - 1);
    if (mask >> local) & 1 != 0 {
        got = alloc_fresh(size, local, mask);
    }
    if got.is_none() {
        for _ in 0..MAX_NUMA_NODES {
            let Some(node) = next_node(&mut cursor, mask) else {
                break;
            };
            if let Some(page) = alloc_fresh(size, node, mask) {
                got = Some(page);
                break;
            }
        }
    }
    let (phys, node, origin) = got?;
    let mut pool = POOL.lock();
    pool.record_origin(phys, size, origin);
    let hs = &mut pool.hs[idx];
    hs.account_new(node);
    if hs.surplus >= hs.overcommit {
        // Raced with a pool change: hand it straight back.
        hs.account_removed(node, false);
        pool.forget_origin(phys);
        drop(pool);
        release_page(phys, size, origin);
        return None;
    }
    hs.surplus += 1;
    hs.surplus_by_node[node] += 1;
    Some((phys, node))
}

/// Release surplus pages gathered for a reservation that are not needed.
fn release_gathered(size: HugeSize, pages: Vec<(u64, usize)>) {
    for (phys, node) in pages {
        let origin = {
            let mut pool = POOL.lock();
            let origin = pool.origin(phys);
            pool.hs[size.idx()].account_removed(node, true);
            pool.forget_origin(phys);
            origin
        };
        release_page(phys, size, origin);
    }
}

/// `hugetlb_acct_memory(h, delta)` for `delta > 0`: reserve `delta` pages
/// of `size` for a new mapping, gathering surplus pages when the free pool
/// is short (`gather_surplus_pages`). All or nothing.
pub fn reserve_pages(size: HugeSize, delta: usize) -> Result<(), HugeAllocError> {
    if delta == 0 {
        return Ok(());
    }
    let idx = size.idx();
    let mask = memory_nodes();
    let mut gathered: Vec<(u64, usize)> = Vec::new();
    let mut alloc_ok = true;
    loop {
        let mut pool = POOL.lock();
        let hs = &pool.hs[idx];
        // `surplus_pages_needed(h, delta, allocated)`.
        let needed = (hs.resv + delta) as isize - (hs.free_total() + gathered.len()) as isize;
        if needed <= 0 {
            // Commit the whole reservation before the gathered pages join
            // the free lists, so nobody else can take them first; keep as
            // many of them as the reservation needs and let the rest go.
            let keep = (needed + gathered.len() as isize).max(0) as usize;
            pool.hs[idx].resv += delta;
            let extra = gathered.split_off(keep.min(gathered.len()));
            for (phys, node) in gathered {
                pool.hs[idx].free[node].push(phys);
            }
            // `allowed_mems_nr`: the reservation must fit the free pool.
            let short = delta > pool.hs[idx].free_total();
            drop(pool);
            release_gathered(size, extra);
            if short {
                unreserve_pages(size, delta);
                return Err(HugeAllocError::Empty);
            }
            return Ok(());
        }
        drop(pool);
        if !alloc_ok {
            release_gathered(size, gathered);
            return Err(HugeAllocError::Empty);
        }
        for _ in 0..needed {
            match alloc_surplus(size, mask) {
                Some(page) => gathered.push(page),
                None => {
                    alloc_ok = false;
                    break;
                }
            }
        }
    }
}

/// `hugetlb_acct_memory(h, -delta)`: drop `delta` unused reserved pages and
/// release as many surplus pages (`return_unused_surplus_pages`).
pub fn unreserve_pages(size: HugeSize, delta: usize) {
    if delta == 0 {
        return;
    }
    let idx = size.idx();
    let mut released = Vec::new();
    {
        let mut pool = POOL.lock();
        let hs = &mut pool.hs[idx];
        hs.resv = hs.resv.saturating_sub(delta);
        let mut nr = delta.min(hs.surplus);
        while nr > 0 {
            let Some(page) = remove_pool_page(&mut pool, size, memory_nodes(), true) else {
                break;
            };
            released.push(page);
            nr -= 1;
        }
    }
    for (phys, origin) in released {
        release_page(phys, size, origin);
    }
}

/// The hstate `size` demotes into (`h->demote_order`): the largest smaller
/// present hstate of at least `HUGETLB_PAGE_ORDER`. 1 GiB → 2 MiB.
pub fn demote_size(size: HugeSize) -> Option<HugeSize> {
    match size {
        HugeSize::G1 if hstate_present(HugeSize::G1) => POOL.lock().demote_to,
        _ => None,
    }
}

/// `demote_size_store`: `memparse` the size, which must name a present
/// hstate of at least 2 MiB and smaller than `size`.
pub fn set_demote_size(size: HugeSize, bytes: u64) -> Result<(), HugeTlbError> {
    let target = size_to_hstate(bytes).ok_or(HugeTlbError::Invalid)?;
    if target.bytes() >= size.bytes() {
        return Err(HugeTlbError::Invalid);
    }
    let _resize = ResizeGuard::lock();
    POOL.lock().demote_to = Some(target);
    Ok(())
}

/// `demote_store`: split up to `count` free, unreserved pages of `size`
/// (on `nid`, or any node) into pages of its demote size. Returns how many
/// were demoted.
pub fn demote(size: HugeSize, count: u64, nid: Option<usize>) -> Result<u64, HugeTlbError> {
    let Some(dst) = demote_size(size) else {
        return Err(HugeTlbError::Invalid);
    };
    if let Some(n) = nid {
        if n >= MAX_NUMA_NODES {
            return Err(HugeTlbError::Invalid);
        }
    }
    let mask = nid.map_or_else(memory_nodes, |n| 1u64 << n);
    let pieces = (size.bytes() / dst.bytes()) as usize;
    let step = dst.bytes();
    let _resize = ResizeGuard::lock();
    let mut pool = POOL.lock();
    let (si, di) = (size.idx(), dst.idx());
    let mut done = 0u64;
    let mut nr_persistent = 0usize;
    while done < count {
        let mut available = pool.hs[si].available();
        if let Some(n) = nid {
            available = available.min(pool.hs[si].free[n].len());
        }
        if available == 0 {
            break;
        }
        let mut cursor = pool.hs[si].next_nid_to_free;
        let mut picked = None;
        for _ in 0..MAX_NUMA_NODES {
            let Some(node) = next_node(&mut cursor, mask) else {
                break;
            };
            if let Some(phys) = pool.hs[si].free[node].pop() {
                picked = Some((phys, node));
                break;
            }
        }
        pool.hs[si].next_nid_to_free = cursor;
        let Some((phys, node)) = picked else {
            break;
        };
        // Surplus accounting is per node, not per page.
        let surplus = pool.hs[si].surplus_by_node[node] > 0;
        let origin = pool.origin(phys);
        pool.forget_origin(phys);
        pool.hs[si].account_removed(node, surplus);
        if !surplus {
            nr_persistent += 1;
        }
        for i in 0..pieces {
            let piece = phys + i as u64 * step;
            // A boot-carved or buddy-range page splits into pieces of the
            // same origin; both release any page-aligned subrange.
            pool.record_origin(piece, dst, origin);
            let hs = &mut pool.hs[di];
            hs.account_new(node);
            hs.free[node].push(piece);
        }
        done += 1;
    }
    pool.hs[si].max_huge_pages = pool.hs[si].max_huge_pages.saturating_sub(nr_persistent);
    pool.hs[di].max_huge_pages += done as usize * pieces;
    Ok(done)
}

/// `lib/cmdline.c::memparse`: a number (base prefix as `simple_strtoull(.., 0)`)
/// with an optional K/M/G/T/P/E suffix. Returns the value and the unparsed rest.
pub fn memparse(s: &[u8]) -> (u64, &[u8]) {
    let (mut v, mut rest) = simple_strtoull0(s);
    let shift = match rest.first() {
        Some(b'E' | b'e') => 60,
        Some(b'P' | b'p') => 50,
        Some(b'T' | b't') => 40,
        Some(b'G' | b'g') => 30,
        Some(b'M' | b'm') => 20,
        Some(b'K' | b'k') => 10,
        _ => 0,
    };
    if shift != 0 {
        v = v.wrapping_shl(shift);
        rest = &rest[1..];
    }
    (v, rest)
}

/// `simple_strtoull(s, &end, 0)`: `0x`/`0` prefixes select hex/octal.
fn simple_strtoull0(s: &[u8]) -> (u64, &[u8]) {
    let (base, mut i) = if s.len() >= 2 && s[0] == b'0' && (s[1] | 0x20) == b'x' {
        (16u64, 2)
    } else if s.first() == Some(&b'0') {
        (8, 1)
    } else {
        (10, 0)
    };
    let mut v = 0u64;
    while let Some(&c) = s.get(i) {
        let d = match c {
            b'0'..=b'9' => u64::from(c - b'0'),
            b'a'..=b'f' => u64::from(c - b'a' + 10),
            b'A'..=b'F' => u64::from(c - b'A' + 10),
            _ => break,
        };
        if d >= base {
            break;
        }
        v = v.wrapping_mul(base).wrapping_add(d);
        i += 1;
    }
    (v, &s[i..])
}
