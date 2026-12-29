// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `Pager` policy seam and its compressed-RAM implementation.
//!
//! A `Pager` stashes the bytes of one 4 KiB physical page somewhere
//! and hands back an opaque [`SwapSlot`] token; `page_in` exchanges
//! the token for a fresh frame carrying the same bytes and
//! `discard` drops the stash. Installation is gated on
//! `Cap<PagerAuthority, Grant>` and dispatch goes through
//! [`page_out_via_installed`] / [`page_in_via_installed`] /
//! [`discard_via_installed`].
//!
//! Two implementations ship:
//!
//!   * [`NoopPager`] — the default. Refuses every page-out, which
//!     preserves the no-pager behaviour exactly.
//!   * [`ZpoolPager`] — a real compressed-RAM pager backed by
//!     [`crate::zpool::Zpool`] (LZ4 via `crate::compress`), the same
//!     pool the live batched swap path in `crate::swap` builds its
//!     `ZramBackend` on. This is the Wave C+1 implementation the
//!     original Wave-C stub deferred: a per-instance pool, a
//!     slot-id → `ZpoolHandle` table, an optional capacity bound in
//!     pages (the installer's analogue of a zram `disksize` /
//!     zswap `max_pool_percent` budget), and counters.
//!
//! # Relationship to live swap and reclaim
//!
//! The live, batched swap path is `crate::swap` plus
//! `AddressSpace::swap_out_reclaim_plan`: it owns PTE/Region
//! ownership transfer, so it can actually free the evicted frame.
//! The per-phys `ReclaimOutcome::DeferToPager` seam in
//! `crate::reclaim` has no reverse mapping, so it cannot free the
//! frame or tell the owner where the bytes went; reclaim therefore
//! discards any slot this pager mints for it rather than leaking
//! the compressed copy (see the `DeferToPager` handling in
//! `reclaim.rs`). Owners that hold their own slot tokens — the
//! contract this trait was designed for — get the full
//! page-out / page-in / discard round-trip through the installed
//! dispatch functions or a directly held pager instance.
//!
//! # Slot type
//!
//! `Arc<dyn Pager>` behind `IrqSafeSpinLock<Option<...>>`, mirroring
//! `power::GOVERNOR`. Dispatch clones the `Arc` and drops the slot
//! lock before calling into the pager, so a pager that allocates
//! (compressing a page allocates) never runs under the global slot
//! lock and cannot deadlock against a re-entrant install or
//! dispatch on the same CPU.
//!
//! # Cap kind
//!
//! Reserved at `CapKind::Pager = 0x0202` (Wave 0). The cap marker is
//! `PagerAuthority` to avoid colliding with the `Pager` trait name.

extern crate alloc as alloc_crate;

use alloc_crate::sync::Arc;
use core::fmt;

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::frame::{alloc_frame_anywhere, free_frame, PhysFrame};
use crate::zpool::{Zpool, ZpoolHandle, ZPAGE_SIZE};
use crate::PhysAddr;

/// Stable opaque handle to a page that's been paged out. Owners
/// store this in place of the physical address; `page_in` exchanges
/// it back for a fresh `PhysAddr` carrying the same bytes.
///
/// The wire format is implementation-defined; callers must not
/// assume any structure beyond `Copy + Eq`. The `NoopPager` never
/// mints slots; `ZpoolPager`'s encoding is a monotonic counter
/// (starting at 1, never reused) that indexes its internal table,
/// so a stale slot can never alias a later page.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SwapSlot(pub u64);

/// What the caller of [`Pager::page_out`] says about the page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct PageFlags(u8);

impl PageFlags {
    /// The page is pinned: it can not go.
    pub const LOCKED: PageFlags = PageFlags(1 << 0);

    /// Nothing to say.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Are all of `other`'s bits set in `self`?
    #[inline]
    pub const fn contains(self, other: PageFlags) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Reasons `Pager` operations can fail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PagerError {
    /// Pager refused — no room in the backing store, or this pager
    /// implementation does not provide backing at all (`NoopPager`).
    /// Also returned when `page_in` cannot allocate a destination
    /// frame; the slot is left intact so the caller may retry.
    NoBacking,
    /// `page_in` (or `discard`) given a handle that this pager did
    /// not mint, or that has already been paged in / discarded.
    SlotNotFound,
    /// `page_out` was requested for a page whose flags forbid it
    /// (e.g. `PageFlags::LOCKED`).
    BadFlags,
    /// `page_out` was given a physical address that is not the
    /// page-aligned start of a 4 KiB frame.
    BadAddress,
    /// `install_pager` was called with a cap whose epoch has been
    /// revoked between mint and call.
    AuthorityRevoked,
    /// `current_pager_*` was consulted before
    /// `install_default_if_unset` had a chance to land `NoopPager`.
    /// Should never escape into a steady-state kernel; flagged for
    /// completeness so the slot type can express "empty".
    NotInstalled,
}

impl From<CapError> for PagerError {
    fn from(_: CapError) -> Self {
        PagerError::AuthorityRevoked
    }
}

impl fmt::Display for PagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            PagerError::NoBacking => "pager has no backing store available",
            PagerError::SlotNotFound => "swap slot is unknown to this pager",
            PagerError::BadFlags => "page flags forbid page-out (locked / pinned)",
            PagerError::BadAddress => "page-out address is not a page-aligned frame",
            PagerError::AuthorityRevoked => "pager-authority cap was revoked",
            PagerError::NotInstalled => "no pager installed",
        };
        f.write_str(s)
    }
}

/// A pluggable swap / page-out policy.
///
/// Implementations are responsible for *bytes*: stash the contents
/// of a 4 KiB physical page somewhere (compressed RAM, a disk-backed
/// swap area, a network-backed page-store, …) and hand back an
/// opaque `SwapSlot` token. The caller is responsible for *frames*
/// (freeing the physical page after a successful `page_out`, and
/// freeing the frame `page_in` returns once it is done with it)
/// and for *page tables* (replacing PTEs that referenced the
/// now-evicted page with a fault-on-touch encoding).
pub trait Pager: Send + Sync + 'static {
    /// Stable identifier (`"noop"`, `"zpool"`, …). Surfaces in
    /// `current_pager_name()` for diagnostics and tests.
    fn name(&self) -> &'static str;

    /// Page out `phys`. On `Ok`, the caller may free the underlying
    /// frame; the bytes are preserved in the pager's backing store
    /// and recoverable through `page_in(slot)`.
    ///
    /// `phys` must be the page-aligned start of a live 4 KiB RAM
    /// frame that stays exclusively borrowed for the duration of
    /// the call — the same contract `crate::swap`'s batched backend
    /// write documents for its pages. Implementations must reject
    /// pages flagged `LOCKED` with `BadFlags`: a pinned page cannot
    /// be safely paged out.
    fn page_out(&self, phys: PhysAddr, flags: PageFlags) -> Result<SwapSlot, PagerError>;

    /// Page in `slot`. Allocates a fresh physical frame (the new
    /// frame is *not* the same one originally paged out), populates
    /// it with the saved bytes, returns the new `PhysAddr`. The
    /// caller owns the returned frame and must eventually release
    /// it with `free_frame`. On `Err(NoBacking)` (destination frame
    /// allocation failed) the slot is left intact for a retry; on
    /// `Err(SlotNotFound)` the slot is gone.
    fn page_in(&self, slot: SwapSlot) -> Result<PhysAddr, PagerError>;

    /// Drop `slot` without paging it in. The owner has decided the
    /// page was no longer needed (the mapping was torn down before
    /// touch, the process exited, …) and the pager may reclaim the
    /// backing.
    ///
    /// Idempotent on already-unknown slots — callers may race a
    /// stale handle in.
    fn discard(&self, slot: SwapSlot);
}

/// Cap-marker type for `install_pager`. Reserved at
/// `CapKind::Pager = 0x0202` (Wave 0).
///
/// Named `PagerAuthority` rather than `Pager` so the cap marker
/// does not collide with the trait of the same conceptual name.
/// The trait is the policy contract; this type is the installation
/// right.
#[derive(Copy, Clone, Debug)]
pub struct PagerAuthority;
impl CapType for PagerAuthority {
    const KIND: CapKind = CapKind::Pager;
}

/// The default pager: refuses everything. Equivalent to having no
/// pager at all.
///
/// Installing `NoopPager` is the install-time signal "I do not want
/// the reclaim path to attempt any paging-out — owner callbacks
/// only."
#[derive(Copy, Clone, Debug, Default)]
pub struct NoopPager;

impl Pager for NoopPager {
    fn name(&self) -> &'static str {
        "noop"
    }
    fn page_out(&self, _phys: PhysAddr, _flags: PageFlags) -> Result<SwapSlot, PagerError> {
        Err(PagerError::NoBacking)
    }
    fn page_in(&self, _slot: SwapSlot) -> Result<PhysAddr, PagerError> {
        Err(PagerError::SlotNotFound)
    }
    fn discard(&self, _slot: SwapSlot) {
        // No backing to release.
    }
}

/// Counters for a [`ZpoolPager`], mirroring the shape of
/// `crate::zpool::ZpoolStats` plus the pager-level operation counts.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ZpoolPagerStats {
    /// Pages currently held in the compressed pool.
    pub stored_pages: u64,
    /// Sum of compressed-payload bytes across live slots.
    pub compressed_bytes: u64,
    /// Sum of raw-input bytes across live slots.
    pub raw_bytes: u64,
    /// Capacity bound in pages, when the installer set one.
    pub capacity_pages: Option<usize>,
    /// Successful `page_out` calls.
    pub page_outs: u64,
    /// Successful `page_in` calls.
    pub page_ins: u64,
    /// `discard` calls that actually dropped a live slot.
    pub discards: u64,
    /// `page_out` / `page_in` calls refused with `NoBacking`
    /// (capacity bound reached, pool allocation failed, slot-id
    /// space exhausted, or destination frame allocation failed).
    pub rejected: u64,
}

fn take_slot(slots: &mut TcbVec<(u64, ZpoolHandle)>, id: u64) -> Option<ZpoolHandle> {
    let at = slots
        .binary_search_by_key(&id, |&(slot_id, _)| slot_id)
        .ok()?;
    Some(slots.remove(at).1)
}

#[derive(Debug)]
struct ZpoolPagerInner {
    pool: Zpool,
    /// Live slot id → pool handle. Ids are monotonic and never
    /// reused, so this table is also the stale-slot check.
    /// Sorted by slot id (ids are monotonic, so appends keep order).
    slots: TcbVec<(u64, ZpoolHandle)>,
    /// Next slot id to mint. Starts at 1: 0 is never a live slot.
    next_slot: u64,
    capacity_pages: Option<usize>,
    page_outs: u64,
    page_ins: u64,
    discards: u64,
    rejected: u64,
}

/// A compressed-RAM pager backed by [`crate::zpool::Zpool`].
///
/// `page_out` compresses the frame into the pool and mints a
/// monotonic slot id; `page_in` allocates a fresh frame anywhere,
/// decompresses into it, and releases the pool entry; `discard`
/// releases the pool entry without allocating. Each instance owns
/// its pool — installing one as the global pager gives the kernel
/// a kernel-wide compressed page store whose lifetime is the
/// install, and dropping a pager drops every page it still holds
/// (installs are therefore expected at well-defined boundaries;
/// see [`install_pager`]).
///
/// Capacity: [`ZpoolPager::new`] is unbounded apart from heap
/// allocation failure, which surfaces as `Err(NoBacking)` — the
/// same contract `Zpool` documents for its consumers.
/// [`ZpoolPager::with_capacity_pages`] bounds the number of live
/// pages, refusing further page-outs with `Err(NoBacking)` once
/// the bound is reached, for installers that need a hard budget
/// under memory pressure.
#[derive(Debug)]
pub struct ZpoolPager {
    inner: IrqSafeSpinLock<ZpoolPagerInner>,
}

impl ZpoolPager {
    /// An unbounded compressed-RAM pager.
    pub const fn new() -> Self {
        Self::with_capacity(None)
    }

    /// A compressed-RAM pager holding at most `capacity_pages`
    /// live pages. A capacity of 0 refuses every page-out.
    pub const fn with_capacity_pages(capacity_pages: usize) -> Self {
        Self::with_capacity(Some(capacity_pages))
    }

    const fn with_capacity(capacity_pages: Option<usize>) -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ZpoolPagerInner {
                pool: Zpool::new(),
                slots: TcbVec::new(),
                next_slot: 1,
                capacity_pages,
                page_outs: 0,
                page_ins: 0,
                discards: 0,
                rejected: 0,
            }),
        }
    }

    /// Snapshot of this pager's counters.
    pub fn stats(&self) -> ZpoolPagerStats {
        let inner = self.inner.lock();
        let pool = inner.pool.stats();
        ZpoolPagerStats {
            stored_pages: pool.stored_pages,
            compressed_bytes: pool.compressed_bytes,
            raw_bytes: pool.raw_bytes,
            capacity_pages: inner.capacity_pages,
            page_outs: inner.page_outs,
            page_ins: inner.page_ins,
            discards: inner.discards,
            rejected: inner.rejected,
        }
    }
}

impl Default for ZpoolPager {
    fn default() -> Self {
        Self::new()
    }
}

impl Pager for ZpoolPager {
    fn name(&self) -> &'static str {
        "zpool"
    }

    fn page_out(&self, phys: PhysAddr, flags: PageFlags) -> Result<SwapSlot, PagerError> {
        if flags.contains(PageFlags::LOCKED) {
            return Err(PagerError::BadFlags);
        }
        if phys.raw() & (ZPAGE_SIZE as u64 - 1) != 0 {
            return Err(PagerError::BadAddress);
        }
        // Read the frame through the kernel RAM window (identity on
        // x86_64 before the direct map, direct-map offset after;
        // TTBR1 window on aarch64) — the same accessor
        // `crate::swap`'s zram backend reads its pages through.
        let src = phys.kernel_ptr::<u8>();
        // SAFETY: the trait contract requires `phys` to be a live,
        // exclusively-borrowed, page-aligned 4 KiB RAM frame for the
        // duration of the call; `kernel_ptr` yields a mapping valid
        // for a 4 KiB read of that frame.
        let page: &[u8; ZPAGE_SIZE] = unsafe { &*(src as *const [u8; ZPAGE_SIZE]) };

        let mut inner = self.inner.lock();
        if let Some(capacity) = inner.capacity_pages {
            if inner.slots.len() >= capacity {
                inner.rejected = inner.rejected.saturating_add(1);
                return Err(PagerError::NoBacking);
            }
        }
        let slot_id = inner.next_slot;
        let Some(next_slot) = slot_id.checked_add(1) else {
            inner.rejected = inner.rejected.saturating_add(1);
            return Err(PagerError::NoBacking);
        };
        // Compress and store under the pager lock, mirroring
        // `ZramBackend::write_batch`: the pool and the slot table
        // must publish together, and the global dispatch lock is
        // not held here (see `installed`).
        let handle = match inner.pool.store(page) {
            Ok(handle) => handle,
            Err(_) => {
                inner.rejected = inner.rejected.saturating_add(1);
                return Err(PagerError::NoBacking);
            }
        };
        if inner.slots.iter().any(|(id, _)| *id == slot_id) {
            // Unreachable while ids are monotonic; never leak the
            // compressed copy if the invariant is ever broken.
            inner.pool.free(handle);
            inner.rejected = inner.rejected.saturating_add(1);
            return Err(PagerError::NoBacking);
        }
        inner.slots.push((slot_id, handle));
        inner.next_slot = next_slot;
        inner.page_outs = inner.page_outs.saturating_add(1);
        Ok(SwapSlot(slot_id))
    }

    fn page_in(&self, slot: SwapSlot) -> Result<PhysAddr, PagerError> {
        // Allocate the destination before claiming the slot, so an
        // allocation failure leaves the slot intact for a retry and
        // no frame allocation happens under the pager lock.
        let frame = match alloc_frame_anywhere() {
            Ok(frame) => frame,
            Err(_) => {
                let mut inner = self.inner.lock();
                inner.rejected = inner.rejected.saturating_add(1);
                return Err(PagerError::NoBacking);
            }
        };
        let phys = frame.start_address();
        let mut inner = self.inner.lock();
        let Some(handle) = take_slot(&mut inner.slots, slot.0) else {
            drop(inner);
            free_frame(frame);
            return Err(PagerError::SlotNotFound);
        };
        // SAFETY: `frame` was just allocated and is exclusively
        // owned here until it is returned to the caller;
        // `kernel_mut_ptr` yields a mapping valid for a 4 KiB write.
        let out = unsafe { &mut *phys.kernel_mut_ptr::<[u8; ZPAGE_SIZE]>() };
        let loaded = inner.pool.load(handle, out);
        // The slot is claimed either way: on success the bytes now
        // live in the returned frame, on failure the stored copy is
        // corrupt and keeping it would only fail again.
        inner.pool.free(handle);
        match loaded {
            Ok(()) => {
                inner.page_ins = inner.page_ins.saturating_add(1);
                Ok(phys)
            }
            Err(_) => {
                drop(inner);
                free_frame(PhysFrame::new(phys));
                Err(PagerError::SlotNotFound)
            }
        }
    }

    fn discard(&self, slot: SwapSlot) {
        let mut inner = self.inner.lock();
        if let Some(handle) = take_slot(&mut inner.slots, slot.0) {
            inner.pool.free(handle);
            inner.discards = inner.discards.saturating_add(1);
        }
    }
}

// `Arc<dyn Pager>` slot. `IrqSafeSpinLock<Option<...>>` so
// `install_default_if_unset` can land `NoopPager` and
// `install_pager` can swap it without an extra allocation per
// dispatched call. Mirrors `power::GOVERNOR`.
/// TCB-arena leftover, justified: `TcbArc` has no unsized
/// coercion, so `Arc<dyn Pager>` cannot migrate until lib grows
/// one. The slot itself is a fixed static.
static PAGER: IrqSafeSpinLock<Option<Arc<dyn Pager>>> = IrqSafeSpinLock::new(None);

/// Install a `Pager` impl. Cap-gated on `Cap<PagerAuthority, Grant>`.
///
/// The previous installed pager is dropped once no dispatch is
/// holding it. Any `SwapSlot` minted by the displaced pager becomes
/// unrecoverable — installs are expected to happen at well-defined
/// boundaries (boot, test setup / teardown), not as a hot-path
/// policy switch. Callers that need a live swap migration are out
/// of scope.
pub fn install_pager<P: Pager>(cap: &Cap<PagerAuthority, Grant>, p: P) -> Result<(), PagerError> {
    cap.check_live()?;
    *PAGER.lock() = Some(Arc::new(p));
    Ok(())
}

/// Install `NoopPager` if no pager has been installed yet. Called
/// from the dispatch functions on first miss so the lookup always
/// succeeds, and from `current_pager_name()` for the diagnostic
/// path. Idempotent: a slot already holding `Some(_)` is left
/// alone, which is what makes a later `install_pager` installation
/// stick.
pub(crate) fn install_default_if_unset() {
    let mut slot = PAGER.lock();
    if slot.is_none() {
        *slot = Some(Arc::new(NoopPager));
    }
}

/// The installed pager, with the slot lock already dropped.
/// Dispatch clones the `Arc` so the pager call itself — which may
/// allocate — never runs under the global slot lock.
fn installed() -> Option<Arc<dyn Pager>> {
    install_default_if_unset();
    PAGER.lock().clone()
}

/// Snapshot the active pager's `name()`. Returns `Some("noop")`
/// after `install_default_if_unset` has run; in steady-state kernel
/// boot this is always non-`None`.
pub fn current_pager_name() -> Option<&'static str> {
    installed().map(|pager| pager.name())
}

/// Page `phys` out through the installed pager. Crate-internal
/// hook called by the reclaim loop when an owner's `ReclaimFn`
/// returns `ReclaimOutcome::DeferToPager`; see the module docs for
/// why reclaim discards the minted slot instead of freeing the
/// frame. Ensures the default `NoopPager` is installed if no pager
/// has been set yet, so the reclaim loop never has to special-case
/// a missing pager.
pub(crate) fn page_out_via_installed(
    phys: PhysAddr,
    flags: PageFlags,
) -> Result<SwapSlot, PagerError> {
    let pager = installed().ok_or(PagerError::NotInstalled)?;
    pager.page_out(phys, flags)
}

/// Page `slot` back in through the installed pager. The returned
/// frame is owned by the caller; see [`Pager::page_in`].
pub fn page_in_via_installed(slot: SwapSlot) -> Result<PhysAddr, PagerError> {
    let pager = installed().ok_or(PagerError::NotInstalled)?;
    pager.page_in(slot)
}

/// Discard `slot` through the installed pager. Idempotent on
/// unknown slots; see [`Pager::discard`].
pub fn discard_via_installed(slot: SwapSlot) {
    if let Some(pager) = installed() {
        pager.discard(slot);
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn reset_for_test() {
    *PAGER.lock() = None;
    install_default_if_unset();
}
