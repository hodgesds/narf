// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel page attributes of System RAM: write-combining pages that a device
//! reads without snooping and a user maps write-combining.
//!
//! Spec: `memory/specification/spec.md` §3 ("Kernel page attributes") and §4
//! ("User memory types never alias System RAM").
//!
//! Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad: `arch/x86/mm/pat/set_memory.c`
//! (`_set_pages_array`, `cpa_flush`, `__split_large_page`),
//! `arch/x86/mm/pat/memtype.c` (`reserve_ram_pages_type`,
//! `free_ram_pages_type`, `lookup_memtype`) and
//! `drivers/gpu/drm/ttm/ttm_pool.c` (`ttm_pool_apply_caching`,
//! `ttm_pool_free_page`).
//!
//! The kernel maps every RAM page write-back in the direct map (and, for the
//! kernel image, in the higher-half window). A user write-combining alias of
//! such a page would be an architectural mixed-attribute alias, so
//! [`crate::memtype`] refuses it. A display engine or GPU that fetches
//! without snooping needs exactly that alias, though: the CPU must write
//! around its caches. Linux's answer, which TTM applies to every
//! `ttm_write_combined` page, is to retype the *kernel's* aliases first
//! (`set_pages_array_wc`) and record the page's memtype, after which a user
//! PFN insert takes the recorded type (`lookup_memtype`). This module is that
//! answer:
//!
//! * [`set_pages_wc`] reserves each page's type ([`ram_memory_type`] answers
//!   `WriteCombining` from then on), rewrites every kernel alias to UC-,
//!   flushes all CPUs' TLBs and the pages' cache lines, then rewrites them
//!   to WC and flushes again — Linux's "If WC, set to UC- first and then WC".
//!   A huge alias leaf is split first (identical translation, all-CPU
//!   flush, then the attribute change) by `text_poke`'s `__split_large_page`.
//! * [`set_pages_wb`] restores write-back before a page may be freed (TTM
//!   frees `set_pages_wb` pages only).
//! * [`WcPages`] owns zeroed pages for that lifetime: it allocates, zeroes,
//!   retypes, and on drop restores write-back before freeing. A page whose
//!   restore fails is leaked, never returned to the allocator retyped.
//!
//! Only x86_64 retypes. aarch64 Linux never changes the linear map's
//! attributes for a write-combining buffer; NARF's aarch64 kernel window is
//! built with 2 MiB blocks that cannot be split without break-before-make on
//! live memory (see `text_poke`), so every operation there is
//! [`PageAttrError::Unsupported`].
//!
//! The same alias walk carries protection-key tagging
//! ([`set_pages_protection_key`], #4011 S5): every kernel alias of a
//! TCB page (kernel-image window and direct map) gets the
//! `FRAME_TCB` key in its leaf, splitting huge leaves on the way,
//! so no untagged alias is left as a hole. Tagging is recorded per
//! page and refused twice, exactly like a memtype record.
//!
//! [`CPA_LOCK`] serialises every rewrite of the shared kernel windows, here
//! and in `text_poke` (Linux `cpa_lock`). It is an `IrqSafeSpinLock` held
//! across all-CPU flushes; a peer spinning on it with interrupts masked
//! drains pending shootdowns (`narf_lib::sync`), so the flush cannot strand.
//! Growing `RAM_TYPES` can take the frame allocator's locks, `KEYED_LOCK`
//! and `CPA_LOCK` through the TCB arena. Take `RAM_TYPES` before any of
//! those. `CPA_LOCK` may itself nest the frame allocator for a leaf split.
//! A user leaf build may take `RAM_TYPES` under a page-table root lock.
//! Nothing here takes a root lock.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;

use crate::frame::PhysFrame;
use crate::memtype::MemoryType;
use crate::PhysAddr;

/// Why a retype was refused. Every refusal leaves every page unchanged.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageAttrError {
    /// A page is not System RAM. Device memory is typed by its mapping.
    NotRam,
    /// A page already has a recorded type (Linux `reserve_ram_pages_type`
    /// -EBUSY), appears twice in one request, or — when restoring — was never
    /// retyped.
    Busy,
    /// Not available here: aarch64, no live direct map, or no recorded kernel
    /// root yet.
    Unsupported,
    /// A page-table split could not allocate a table, or no page was left to
    /// allocate.
    NoFrame,
    /// A protection key outside the 16-key hardware budget.
    BadKey,
}

/// Serialises rewrites of the kernel's shared RAM windows (Linux `cpa_lock`).
pub(crate) static CPA_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Page frame number → recorded type of every retyped RAM page (Linux
/// `set_page_memtype`). Absent means write-back.
/// A tree: a program decides how many there are, by the size of a buffer.
static RAM_TYPES: IrqSafeSpinLock<TcbMap<u64, MemoryType>> = IrqSafeSpinLock::new(TcbMap::new());
/// How many pages of a request are looked at with [`RAM_TYPES`] locked once.
const TYPES_AT_ONCE: usize = 256;

fn ram_type_of(types: &TcbMap<u64, MemoryType>, pfn: u64) -> Option<MemoryType> {
    types.get(&pfn).copied()
}
/// Entries in [`RAM_TYPES`]; zero keeps [`ram_memory_type`] lock-free on
/// machines with no retyped page.
static RETYPED: AtomicUsize = AtomicUsize::new(0);
/// Pages [`WcPages`] could not restore and therefore never freed.
static LEAKED: AtomicU64 = AtomicU64::new(0);

/// Page frame number → protection key of every page
/// [`set_pages_protection_key`] tagged. Absent means key 0 (FRAME)
/// or a leaf keyed by its own allocator (module text, domain
/// stacks), which this registry does not own.
///
/// Fixed static open-addressed table, not a heap map: keying a
/// TCB-arena chunk can happen inside a driver domain, and a
/// `BTreeMap` node allocated there would key this registry to
/// that domain (and re-enter keying if it grew from the arena).
/// Registration therefore allocates nothing, whoever
/// registers — the PT-registry shape. Entries pack
/// `((pfn + 1) << 8) | key`; 0 is empty, 1 a tombstone. The bound
/// is the stated overflow: past 3/4 full, tagging refuses with
/// `Busy` and the arena refuses the allocation. There is no
/// fallback to the global heap.
const KEYED_LEN: usize = 131_072;
const KEYED_TOMBSTONE: u64 = 1;
#[repr(align(4096))]
struct KeyedTable([core::sync::atomic::AtomicU64; KEYED_LEN]);
static KEYED: KeyedTable = {
    const Z: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    KeyedTable([Z; KEYED_LEN])
};
/// Serialises KEYED probes/inserts (the table itself is atomic
/// only so its range can be TCB-tagged like the PT registry).
static KEYED_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn keyed_start(pfn: u64) -> usize {
    (pfn.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize & (KEYED_LEN - 1)
}

/// Recorded key for `pfn`. Caller holds `KEYED_LOCK` (or accepts
/// a racy snapshot, as `protection_key_of_page` does not).
fn keyed_get(pfn: u64) -> Option<u8> {
    let want = (pfn + 1) << 8;
    let mut at = keyed_start(pfn);
    for _ in 0..KEYED_LEN {
        let entry = KEYED.0[at].load(Ordering::Acquire);
        if entry == 0 {
            return None;
        }
        if entry & !0xFF == want {
            return Some(entry as u8);
        }
        at = (at + 1) & (KEYED_LEN - 1);
    }
    None
}

/// Insert `(pfn, key)`; false when the table is past its load
/// bound. Caller holds `KEYED_LOCK` and has checked absence.
fn keyed_insert(pfn: u64, key: u8) -> bool {
    if KEYED_COUNT.load(Ordering::Acquire) >= KEYED_LEN * 3 / 4 {
        return false;
    }
    let mut at = keyed_start(pfn);
    for _ in 0..KEYED_LEN {
        let entry = KEYED.0[at].load(Ordering::Acquire);
        if entry == 0 || entry == KEYED_TOMBSTONE {
            KEYED.0[at].store(((pfn + 1) << 8) | u64::from(key), Ordering::Release);
            return true;
        }
        at = (at + 1) & (KEYED_LEN - 1);
    }
    false
}

fn keyed_remove(pfn: u64) {
    let want = (pfn + 1) << 8;
    let mut at = keyed_start(pfn);
    for _ in 0..KEYED_LEN {
        let entry = KEYED.0[at].load(Ordering::Acquire);
        if entry == 0 {
            return;
        }
        if entry & !0xFF == want {
            KEYED.0[at].store(KEYED_TOMBSTONE, Ordering::Release);
            return;
        }
        at = (at + 1) & (KEYED_LEN - 1);
    }
}

/// KEYED table range for FRAME_TCB tagging.
pub fn keyed_registry_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(KEYED) as u64,
        core::mem::size_of_val(&KEYED) as u64,
    )
}
/// Entries in [`KEYED`]; zero keeps [`protection_key_of_page`]
/// lock-free before any tagging.
static KEYED_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Pages per `CPA_LOCK` hold. Each chunk costs two all-CPU TLB flushes and
/// `CHUNK * 4 KiB` of cache-line flushes with interrupts masked.
#[cfg(target_arch = "x86_64")]
const CHUNK: usize = 256;

/// The recorded type of RAM page `phys`, if [`set_pages_wc`] retyped it
/// (Linux `lookup_memtype` for a RAM pfn). Every kernel alias of such a page
/// has this type, so a user leaf must use it too.
pub fn ram_memory_type(phys: PhysAddr) -> Option<MemoryType> {
    if RETYPED.load(Ordering::Acquire) == 0 {
        return None;
    }
    ram_type_of(&RAM_TYPES.lock(), phys.raw() >> 12)
}

/// Pages currently retyped.
pub fn retyped_pages() -> usize {
    RETYPED.load(Ordering::Acquire)
}

/// Pages a [`WcPages`] drop could not restore to write-back and leaked.
pub fn leaked_pages() -> u64 {
    LEAKED.load(Ordering::Relaxed)
}

/// Whether this kernel can retype RAM now.
pub fn supported() -> bool {
    kernel_root().is_ok()
}

#[cfg(target_arch = "x86_64")]
fn kernel_root() -> Result<PhysAddr, PageAttrError> {
    if !crate::addr::direct_map_live() {
        return Err(PageAttrError::Unsupported);
    }
    crate::bpf_text::kernel_root_for_mapping().ok_or(PageAttrError::Unsupported)
}

#[cfg(not(target_arch = "x86_64"))]
fn kernel_root() -> Result<PhysAddr, PageAttrError> {
    Err(PageAttrError::Unsupported)
}

/// Page frame numbers of `pages`, or `Busy` if one repeats.
fn distinct_pfns(pages: &[PhysFrame]) -> Result<narf_lib::tcb_arena::TcbVec<u64>, PageAttrError> {
    // TcbVec, not Vec: tagging can run inside a domain (arena
    // chunk growth), and a transient buffer grown there would
    // key itself to that domain for FRAME to fault on.
    let mut pfns: narf_lib::tcb_arena::TcbVec<u64> = pages
        .iter()
        .map(|page| page.start_address().raw() >> 12)
        .collect();
    pfns.sort_unstable();
    if pfns.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PageAttrError::Busy);
    }
    Ok(pfns)
}

/// Record `memory_type` for every page, all or nothing.
fn reserve(pages: &[PhysFrame], memory_type: MemoryType) -> Result<(), PageAttrError> {
    // The RAM registry takes its own locks; consult it before RAM_TYPES.
    if pages
        .iter()
        .any(|page| !crate::frame::is_system_ram(page.start_address()))
    {
        return Err(PageAttrError::NotRam);
    }
    let pfns = distinct_pfns(pages)?;
    for (step, run) in pfns.chunks(TYPES_AT_ONCE).enumerate() {
        let is_free = {
            let mut types = RAM_TYPES.lock();
            let is_free = run.iter().all(|pfn| ram_type_of(&types, *pfn).is_none());
            if is_free {
                types.extend(run.iter().map(|pfn| (*pfn, memory_type)));
            }
            is_free
        };
        if !is_free {
            forget(pfns[..step * TYPES_AT_ONCE].iter().copied());
            return Err(PageAttrError::Busy);
        }
    }
    RETYPED.fetch_add(pages.len(), Ordering::AcqRel);
    Ok(())
}

/// Forget the records of `pages`, which must all be recorded.
fn unreserve(pages: &[PhysFrame]) {
    forget(pages.iter().map(|page| page.start_address().raw() >> 12));
    RETYPED.fetch_sub(pages.len(), Ordering::AcqRel);
}

/// Take the records of `pfns` out, a run at a time.
fn forget(mut pfns: impl ExactSizeIterator<Item = u64>) {
    while pfns.len() != 0 {
        let mut types = RAM_TYPES.lock();
        for pfn in pfns.by_ref().take(TYPES_AT_ONCE) {
            types.remove(&pfn);
        }
    }
}

/// Make every kernel alias of `pages` write-combining (Linux
/// `set_pages_array_wc`). Each page must be System RAM with no recorded type.
/// On error nothing changes — except if undoing a partial rewrite itself
/// fails, when every page stays recorded and must never be freed.
///
/// # Safety
/// The caller owns every page exclusively: no other kernel pointer, user
/// mapping or device access reaches them until this returns, and
/// [`set_pages_wb`] runs before they are freed. Bytes the caller wrote before
/// the call reach memory (the cache lines are written back).
pub unsafe fn set_pages_wc(pages: &[PhysFrame]) -> Result<(), PageAttrError> {
    let root = kernel_root()?;
    if pages.is_empty() {
        return Ok(());
    }
    reserve(pages, MemoryType::WriteCombining)?;
    #[cfg(target_arch = "x86_64")]
    for (index, chunk) in pages.chunks(CHUNK).enumerate() {
        // SAFETY: forwarded contract; `root` is the recorded kernel root.
        let done = unsafe { x86::retype(root, chunk, MemoryType::Uncached) }
            .and_then(|()| unsafe { x86::retype(root, chunk, MemoryType::WriteCombining) });
        if let Err(error) = done {
            let touched = ((index + 1) * CHUNK).min(pages.len());
            // SAFETY: the same pages, still exclusively owned. Restoring never
            // splits, so it does not fail where the walk above succeeded.
            if unsafe { x86::restore(root, &pages[..touched]) }.is_ok() {
                unreserve(pages);
            }
            return Err(error);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = root;
    Ok(())
}

/// Restore write-back on every kernel alias of `pages` (Linux
/// `set_pages_array_wb`). Each page must have been retyped by
/// [`set_pages_wc`]; otherwise nothing changes and the result is
/// [`PageAttrError::Busy`]. If an alias cannot be rewritten the pages stay
/// recorded and must not be freed.
///
/// # Safety
/// The caller owns every page exclusively and no user mapping or device
/// access to them remains.
pub unsafe fn set_pages_wb(pages: &[PhysFrame]) -> Result<(), PageAttrError> {
    let root = kernel_root()?;
    let pfns = distinct_pfns(pages)?;
    let is_typed = pfns.chunks(TYPES_AT_ONCE).all(|run| {
        let types = RAM_TYPES.lock();
        run.iter().all(|pfn| ram_type_of(&types, *pfn).is_some())
    });
    if !is_typed {
        return Err(PageAttrError::Busy);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: forwarded contract.
    unsafe {
        x86::restore(root, pages)?
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = root;
    unreserve(pages);
    Ok(())
}

/// The protection key [`set_pages_protection_key`] recorded for
/// RAM page `phys`, if any.
pub fn protection_key_of_page(phys: PhysAddr) -> Option<u8> {
    if KEYED_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let _guard = KEYED_LOCK.lock();
    keyed_get(phys.raw() >> 12)
}

/// Pages currently key-tagged through this module.
pub fn keyed_pages() -> usize {
    KEYED_COUNT.load(Ordering::Acquire)
}

/// Tag every kernel alias of `pages` with protection key `key`
/// (#4011 S5 TCB tagging): the kernel-image window and the direct
/// map both get the key in their 4 KiB leaf, splitting a huge
/// alias leaf first, then every CPU's TLB is flushed. An untagged
/// alias would be a hole in the tagging, so the alias set is the
/// same derived set the memtype retype rewrites.
///
/// Each page must be System RAM, appear once, and not already be
/// key-tagged or memtype-retyped here. On error nothing is
/// recorded; leaves already split stay split (identical
/// translation), and a partial key rewrite is rolled back to
/// key 0 on the pages it touched.
///
/// # Safety
/// The caller owns every page for the tagging's lifetime (TCB
/// pages are leaked, never freed): no page may be freed or reused
/// while tagged, and [`clear_pages_protection_key`] must run
/// before any reuse. Every scope that touches the pages must
/// allow `key` (or run all-allow) once this returns.
pub unsafe fn set_pages_protection_key(pages: &[PhysFrame], key: u8) -> Result<(), PageAttrError> {
    if key >= 16 {
        return Err(PageAttrError::BadKey);
    }
    let root = kernel_root()?;
    if pages.is_empty() {
        return Ok(());
    }
    if pages
        .iter()
        .any(|page| !crate::frame::is_system_ram(page.start_address()))
    {
        return Err(PageAttrError::NotRam);
    }
    let pfns = distinct_pfns(pages)?;
    {
        let types = RAM_TYPES.lock();
        let _guard = KEYED_LOCK.lock();
        if pfns
            .iter()
            .any(|pfn| keyed_get(*pfn).is_some() || ram_type_of(&types, *pfn).is_some())
        {
            return Err(PageAttrError::Busy);
        }
        // Refuse up front what the static registry cannot
        // record: keying pages without a record would let them
        // be reused under a key nobody recorded.
        if KEYED_COUNT.load(Ordering::Acquire) + pfns.len() > KEYED_LEN * 3 / 4 {
            return Err(PageAttrError::Busy);
        }
    }
    #[cfg(target_arch = "x86_64")]
    for (index, chunk) in pages.chunks(CHUNK).enumerate() {
        // SAFETY: forwarded contract; `root` is the recorded kernel root.
        if let Err(error) = unsafe { x86::rekey(root, chunk, key, true) } {
            let touched = ((index + 1) * CHUNK).min(pages.len());
            // Roll the touched pages back to key 0. Restoring never
            // splits, so it does not fail where the walk succeeded;
            // if it does, record the pages as keyed so they are
            // never reused under a key nobody recorded.
            // SAFETY: same pages, still exclusively owned.
            if unsafe { x86::rekey(root, &pages[..touched], 0, false) }.is_err() {
                record_keyed(&pfns[..touched], key);
            }
            return Err(error);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = root;
    record_keyed(&pfns, key);
    Ok(())
}

/// Most frames one [`key_fresh_frames`] call takes.
pub(crate) const FRESH_BATCH: usize = 16;

/// [`set_pages_protection_key`] for frames the frame allocator has just
/// handed out: at most [`FRESH_BATCH`], each once.
///
/// The TCB arena keys its chunks while a growing registry may be locked,
/// so this must neither allocate from the arena nor lock such a registry. The
/// page numbers stay on the stack, and the RAM and memory-type registries,
/// which grow in the arena, are not asked. They have nothing to say here.
/// A frame from the allocator is System RAM, and a retyped one never goes
/// back to it.
///
/// # Safety
/// As [`set_pages_protection_key`].
pub(crate) unsafe fn key_fresh_frames(frames: &[PhysFrame], key: u8) -> Result<(), PageAttrError> {
    if key >= 16 {
        return Err(PageAttrError::BadKey);
    }
    let root = kernel_root()?;
    let mut numbers = [0u64; FRESH_BATCH];
    let Some(pfns) = numbers.get_mut(..frames.len()) else {
        return Err(PageAttrError::Unsupported);
    };
    for (pfn, frame) in pfns.iter_mut().zip(frames) {
        *pfn = frame.start_address().raw() >> 12;
    }
    {
        let _guard = KEYED_LOCK.lock();
        if pfns.iter().any(|pfn| keyed_get(*pfn).is_some())
            || KEYED_COUNT.load(Ordering::Acquire) + pfns.len() > KEYED_LEN * 3 / 4
        {
            return Err(PageAttrError::Busy);
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: forwarded contract; `root` is the recorded kernel root.
        if let Err(error) = unsafe { x86::rekey(root, frames, key, true) } {
            // Back to key 0, as `set_pages_protection_key` does. A frame that
            // cannot go back is recorded, so its reuse is refused.
            // SAFETY: same frames, still exclusively owned.
            if unsafe { x86::rekey(root, frames, 0, false) }.is_err() {
                record_keyed(pfns, key);
            }
            return Err(error);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = root;
    record_keyed(pfns, key);
    Ok(())
}

fn record_keyed(pfns: &[u64], key: u8) {
    let _guard = KEYED_LOCK.lock();
    let mut recorded = 0;
    for pfn in pfns {
        if keyed_insert(*pfn, key) {
            recorded += 1;
        }
    }
    KEYED_COUNT.fetch_add(recorded, Ordering::AcqRel);
}

/// Remove the protection-key tagging of `pages`, restoring key 0
/// on every kernel alias. Each page must be recorded by
/// [`set_pages_protection_key`]; otherwise nothing changes.
///
/// # Safety
/// As [`set_pages_protection_key`]: the caller owns the pages and
/// no scope depends on the key once this returns.
pub unsafe fn clear_pages_protection_key(pages: &[PhysFrame]) -> Result<(), PageAttrError> {
    let root = kernel_root()?;
    let pfns = distinct_pfns(pages)?;
    if !{
        let _guard = KEYED_LOCK.lock();
        pfns.iter().all(|pfn| keyed_get(*pfn).is_some())
    } {
        return Err(PageAttrError::Busy);
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: forwarded contract.
    unsafe {
        x86::rekey(root, pages, 0, false)?
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = root;
    let _guard = KEYED_LOCK.lock();
    for pfn in &pfns {
        keyed_remove(*pfn);
    }
    KEYED_COUNT.fetch_sub(pfns.len(), Ordering::AcqRel);
    Ok(())
}

/// Tag the pages backing kernel VA range `[va, va + len)` with
/// protection key `key`, resolving each page through the live
/// kernel root. Pages already tagged with `key` are skipped, so
/// boot tagging of overlapping table ranges is idempotent; a page
/// tagged with a different key refuses the whole range. Returns
/// how many pages this call tagged.
///
/// # Safety
/// As [`set_pages_protection_key`], for every page the range
/// touches — including neighbours sharing a page with the range,
/// which is why callers tag dedicated table pages or accept the
/// co-location explicitly.
pub unsafe fn set_va_range_protection_key(
    va: u64,
    len: u64,
    key: u8,
) -> Result<usize, PageAttrError> {
    if key >= 16 {
        return Err(PageAttrError::BadKey);
    }
    let root = kernel_root()?;
    if len == 0 {
        return Ok(0);
    }
    let first = va & !0xFFF;
    let last = va.checked_add(len - 1).ok_or(PageAttrError::Unsupported)? & !0xFFF;
    let mut pages = narf_lib::tcb_arena::TcbVec::new();
    let mut page_va = first;
    loop {
        // SAFETY: read-only walk of the live kernel root.
        let phys = unsafe { crate::paging::translate(root, crate::VirtAddr::new(page_va)) }
            .ok_or(PageAttrError::Unsupported)?;
        let frame = PhysFrame::containing(phys);
        match protection_key_of_page(frame.start_address()) {
            Some(existing) if existing == key => {}
            Some(_) => return Err(PageAttrError::Busy),
            None => {
                if !pages.contains(&frame) {
                    pages.push(frame);
                }
            }
        }
        if page_va == last {
            break;
        }
        page_va += 4096;
    }
    let tagged = pages.len();
    // SAFETY: forwarded contract for the resolved pages.
    unsafe { set_pages_protection_key(&pages, key)? };
    Ok(tagged)
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{PageAttrError, CHUNK, CPA_LOCK};
    use crate::frame::PhysFrame;
    use crate::memtype::MemoryType;
    use crate::x86_64::paging::{PageTable, PageTableEntry, PtFlags, WalkIndices};
    use crate::{PhysAddr, VirtAddr};
    use core::sync::atomic::{compiler_fence, fence, Ordering};

    fn from_poke(error: crate::text_poke::PokeError) -> PageAttrError {
        match error {
            crate::text_poke::PokeError::NoFrame => PageAttrError::NoFrame,
            _ => PageAttrError::Unsupported,
        }
    }

    /// The 4 KiB leaf mapping `va`. Huge leaves are split on the way down when
    /// `split`; otherwise a huge leaf answers `None` (this module never
    /// retypes one, so it is still write-back).
    ///
    /// # Safety
    /// `root` is the live kernel root and the caller holds `CPA_LOCK`.
    unsafe fn leaf(
        root: PhysAddr,
        va: u64,
        split: bool,
    ) -> Result<Option<*mut PageTableEntry>, PageAttrError> {
        // At most two splits (1 GiB → 2 MiB → 4 KiB).
        loop {
            let idx = WalkIndices::from_virt(VirtAddr::new(va));
            // SAFETY: page tables are reached through the direct map; the
            // windows walked here are built by `init_mmu` or by a split.
            unsafe {
                let pml4 = &mut *root.kernel_mut_ptr::<PageTable>();
                let e = pml4.entries[idx.pml4];
                if !e.is_present() {
                    return Err(PageAttrError::Unsupported);
                }
                let pdpt = &mut *e.addr().kernel_mut_ptr::<PageTable>();
                let pe = pdpt.entries[idx.pdpt];
                if !pe.is_present() {
                    return Err(PageAttrError::Unsupported);
                }
                if pe.flags().contains(PtFlags::HUGE_PAGE) {
                    if !split {
                        return Ok(None);
                    }
                    crate::text_poke::split_leaf(&mut pdpt.entries[idx.pdpt], va, true)
                        .map_err(from_poke)?;
                    continue;
                }
                let pd = &mut *pe.addr().kernel_mut_ptr::<PageTable>();
                let de = pd.entries[idx.pd];
                if !de.is_present() {
                    return Err(PageAttrError::Unsupported);
                }
                if de.flags().contains(PtFlags::HUGE_PAGE) {
                    if !split {
                        return Ok(None);
                    }
                    crate::text_poke::split_leaf(&mut pd.entries[idx.pd], va, false)
                        .map_err(from_poke)?;
                    continue;
                }
                let pt = &mut *de.addr().kernel_mut_ptr::<PageTable>();
                if !pt.entries[idx.pt].is_present() {
                    return Err(PageAttrError::Unsupported);
                }
                return Ok(Some(&mut pt.entries[idx.pt] as *mut PageTableEntry));
            }
        }
    }

    /// Rewrite every kernel alias of `pages` to `memory_type` (splitting as
    /// needed), then invalidate every CPU's TLB and, for a non-write-back
    /// target, write back and invalidate the pages' cache lines (`cpa_flush`).
    /// The flush runs even after a partial failure so no CPU keeps a stale
    /// translation of what was rewritten.
    ///
    /// # Safety
    /// `root` is the live kernel root; the caller owns `pages` exclusively.
    pub(super) unsafe fn retype(
        root: PhysAddr,
        pages: &[PhysFrame],
        memory_type: MemoryType,
    ) -> Result<(), PageAttrError> {
        debug_assert!(pages.len() <= CHUNK);
        let bits = crate::memtype::x86_leaf_bits_4k(memory_type).bits();
        let split = memory_type != MemoryType::WriteBack;
        let _cpa = CPA_LOCK.lock();
        let mut global = false;
        let mut result = Ok(());
        'pages: for page in pages {
            let (vas, n) = crate::text_poke::alias_vas(page.start_address().raw());
            for &va in vas.iter().take(n) {
                // SAFETY: CPA_LOCK held; forwarded root contract.
                match unsafe { leaf(root, va, split) } {
                    Ok(Some(entry)) => {
                        // SAFETY: a present leaf of a live kernel table. One
                        // aligned 8-byte store; the CPA lock excludes other
                        // writers of these windows.
                        unsafe {
                            let raw = core::ptr::read_volatile(entry).raw();
                            global |= raw & PtFlags::GLOBAL.bits() != 0;
                            let next = (raw & !PtFlags::CACHE_MASK_4K.bits()) | bits;
                            core::ptr::write_volatile(entry, PageTableEntry::from_raw(next));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        result = Err(error);
                        break 'pages;
                    }
                }
            }
        }
        // SAFETY: CPL=0; every VA is a mapped kernel alias.
        unsafe { flush(pages, global, split) };
        result
    }

    /// Write-back on every alias, without splitting. Does not fail on a range
    /// [`retype`] walked: split leaves stay split and an unsplit huge leaf is
    /// already write-back. Every chunk is attempted; the first error returns.
    ///
    /// # Safety
    /// As [`retype`].
    pub(super) unsafe fn restore(root: PhysAddr, pages: &[PhysFrame]) -> Result<(), PageAttrError> {
        // Retire this CPU's write-combining buffers before the pages become
        // cacheable; peers' buffers drain with the shootdown interrupt.
        // SAFETY: SFENCE has no preconditions.
        unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
        let mut result = Ok(());
        for chunk in pages.chunks(CHUNK) {
            // SAFETY: forwarded. Without splitting the walk only fails on a
            // non-present window, which `retype` would have refused first.
            let done = unsafe { retype(root, chunk, MemoryType::WriteBack) };
            result = result.and(done);
        }
        result
    }

    /// Rewrite the protection-key field of every kernel alias of
    /// `pages` to `key`, splitting huge alias leaves when `split`,
    /// then invalidate every CPU's TLB. The key field is the only
    /// bits touched; permissions and memory type are preserved.
    ///
    /// # Safety
    /// `root` is the live kernel root; the caller owns `pages`
    /// exclusively for the tagging's lifetime.
    pub(super) unsafe fn rekey(
        root: PhysAddr,
        pages: &[PhysFrame],
        key: u8,
        split: bool,
    ) -> Result<(), PageAttrError> {
        let _cpa = CPA_LOCK.lock();
        let mut global = false;
        let mut result = Ok(());
        'pages: for page in pages {
            let (vas, n) = crate::text_poke::alias_vas(page.start_address().raw());
            for &va in vas.iter().take(n) {
                // SAFETY: CPA_LOCK held; forwarded root contract.
                match unsafe { leaf(root, va, split) } {
                    Ok(Some(entry)) => {
                        // SAFETY: a present leaf of a live kernel table. One
                        // aligned 8-byte store; the CPA lock excludes other
                        // writers of these windows.
                        unsafe {
                            let raw = core::ptr::read_volatile(entry).raw();
                            global |= raw & PtFlags::GLOBAL.bits() != 0;
                            let next = (raw & !PtFlags::PK_MASK.bits()) | PtFlags::pk(key).bits();
                            core::ptr::write_volatile(entry, PageTableEntry::from_raw(next));
                        }
                    }
                    Ok(None) => {
                        // A huge alias leaf with splitting declined:
                        // the page keeps its old key there, which
                        // would leave an untagged alias. Refuse
                        // rather than record a tagging that is not
                        // alias-complete.
                        result = Err(PageAttrError::Unsupported);
                        break 'pages;
                    }
                    Err(error) => {
                        result = Err(error);
                        break 'pages;
                    }
                }
            }
        }
        // SAFETY: CPL=0; every VA is a mapped kernel alias. No cache
        // maintenance: the memory type does not change.
        unsafe { flush(pages, global, false) };
        result
    }

    /// `cpa_flush`: TLBs first, then (for a non-cacheable target) every cache
    /// line of every page, bracketed by full fences.
    unsafe fn flush(pages: &[PhysFrame], global: bool, cache: bool) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: CPL=0.
        unsafe {
            if global {
                // Kernel RAM aliases are not GLOBAL today; if one is, a full
                // non-global flush would not retire it.
                for page in pages {
                    let (vas, n) = crate::text_poke::alias_vas(page.start_address().raw());
                    for &va in vas.iter().take(n) {
                        crate::x86_64::paging::invlpg_global_range(VirtAddr::new(va), 1);
                    }
                }
            }
            crate::x86_64::paging::flush_user_tlb_all_cpus();
        }
        compiler_fence(Ordering::SeqCst);
        if !cache {
            return;
        }
        let caps = narf_arch::x86_64::cache::caps();
        let line = match caps.line_bytes {
            0 => 64,
            bytes => usize::from(bytes),
        };
        fence(Ordering::SeqCst);
        for page in pages {
            let base = page.start_address().kernel_ptr::<u8>();
            for offset in (0..4096).step_by(line) {
                // SAFETY: a mapped kernel alias of an owned page; CLFLUSH is
                // architectural on x86_64, CLFLUSHOPT used only when present.
                unsafe {
                    if caps.clflushopt {
                        narf_arch::x86_64::cache::clflushopt(base.add(offset));
                    } else {
                        narf_arch::x86_64::cache::clflush(base.add(offset));
                    }
                }
            }
        }
        fence(Ordering::SeqCst);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Zeroed System RAM pages that every kernel alias maps write-combining, for
/// write-combining user mappings and non-snooped device access (a TTM
/// `ttm_write_combined` allocation). Drop restores write-back, then frees.
#[derive(Debug)]
pub struct WcPages {
    frames: Vec<PhysFrame>,
}

impl WcPages {
    /// Allocate, zero and retype `count` pages. The zeroes are in memory when
    /// this returns, so a non-snooping reader sees them. A program can ask for
    /// them, so they leave the kernel the `min` reserve.
    pub fn allocate(count: usize) -> Result<Self, PageAttrError> {
        kernel_root()?;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(count)
            .map_err(|_| PageAttrError::NoFrame)?;
        for _ in 0..count {
            let Ok(frame) = crate::frame::alloc_frame_above_min() else {
                crate::frame::free_frame_batch(&frames);
                return Err(PageAttrError::NoFrame);
            };
            // SAFETY: a fresh, exclusively owned frame, still write-back.
            unsafe {
                core::ptr::write_bytes(frame.start_address().kernel_mut_ptr::<u8>(), 0, 4096)
            };
            frames.push(frame);
        }
        // SAFETY: every frame is freshly allocated and unpublished; the drop
        // below restores write-back before freeing.
        if let Err(error) = unsafe { set_pages_wc(&frames) } {
            if frames
                .first()
                .is_some_and(|frame| ram_memory_type(frame.start_address()).is_some())
            {
                // The rollback could not restore: never free retyped pages.
                LEAKED.fetch_add(frames.len() as u64, Ordering::Relaxed);
            } else {
                crate::frame::free_frame_batch(&frames);
            }
            return Err(error);
        }
        Ok(Self { frames })
    }

    pub fn frames(&self) -> &[PhysFrame] {
        &self.frames
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

impl Drop for WcPages {
    fn drop(&mut self) {
        // SAFETY: the holder drops this only after every user mapping and
        // device access through the pages has ended.
        match unsafe { set_pages_wb(&self.frames) } {
            Ok(()) => crate::frame::free_frame_batch(&self.frames),
            Err(_) => {
                LEAKED.fetch_add(self.frames.len() as u64, Ordering::Relaxed);
            }
        }
        self.frames.clear();
    }
}

/// A buffer of many pages is recorded page by page, all of them or none.
fn smoke_ram_types_of_a_long_buffer() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const ORDER: u8 = 8;
    const BLOCKS: usize = 12;
    let mut blocks = Vec::new();
    for _ in 0..BLOCKS {
        if let Ok(block) = crate::frame::alloc_pages(ORDER) {
            blocks.push(block);
        }
    }
    let pages: Vec<PhysFrame> = blocks
        .iter()
        .flat_map(|block| {
            let base = block.start_address().raw();
            (0..1u64 << ORDER).map(move |at| PhysFrame::new(PhysAddr::new(base + (at << 12))))
        })
        .collect();
    let typed = || {
        let types = RAM_TYPES.lock();
        let is_typed =
            |page: &&PhysFrame| ram_type_of(&types, page.start_address().raw() >> 12).is_some();
        pages.iter().filter(is_typed).count()
    };
    let verdict = (|| {
        if blocks.len() != BLOCKS {
            return TestResult::Skip("no memory");
        }
        // The last page is taken already.
        let last = &pages[pages.len() - 1..];
        if reserve(last, MemoryType::WriteCombining).is_err() {
            return TestResult::Fail("a page was refused");
        }
        let refused = reserve(&pages, MemoryType::WriteCombining);
        let left = typed();
        unreserve(last);
        if refused != Err(PageAttrError::Busy) || left != 1 {
            return TestResult::Fail("a request that failed left records");
        }
        if reserve(&pages, MemoryType::WriteCombining).is_err() || typed() != pages.len() {
            return TestResult::Fail("not every page was recorded");
        }
        unreserve(&pages);
        if typed() != 0 {
            return TestResult::Fail("records were left");
        }
        TestResult::Pass
    })();
    for block in blocks.iter() {
        crate::frame::free_pages(*block, ORDER);
    }
    verdict
}
narf_kernel_test::kernel_test_in!("memory/pageattr", smoke_ram_types_of_a_long_buffer);

fn smoke_ram_types_can_grow_under_their_lock() -> narf_kernel_test::TestResult {
    crate::tcb_arena::grows_under(|| RAM_TYPES.lock())
}
narf_kernel_test::kernel_test_in!(
    "memory/tcb_arena",
    smoke_ram_types_can_grow_under_their_lock
);
