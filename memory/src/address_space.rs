// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-process address space.
//!
//! Spec: `memory/specification/spec.md` (Stage-4 — user-mode address
//! spaces). A kernel thread always runs in the shared high-half
//! address space; a user process needs its own page table so
//! user-mode mappings in the low half don't collide across
//! processes.
//!
//! This module pins the `AddressSpace` shape + a region table + the
//! entry points the Stage-4 ELF loader calls (`map_region`,
//! `activate`, `unmap_region`). The per-arch primitives
//! (`arch::x86_64::paging::new_pml4_from_kernel`,
//! `arch::aarch64::paging::new_ttbr0`) don't yet exist — the stubs
//! return `Err(AddressSpaceError::NotImplemented)` until they do,
//! but the shape is stable enough that Stage-4 loader code can
//! compile and test against it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::Cell;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

#[path = "demand_wait.rs"]
mod demand_wait;
#[path = "device_revoke.rs"]
mod device_revoke;
pub use demand_wait::{install_demand_page_wait_hook, DemandPageWait, DemandPageWaitHook};
#[path = "guard_ranges.rs"]
mod guard_ranges;
#[path = "huge_remap.rs"]
mod huge_remap;
#[path = "ksm_vm.rs"]
mod ksm_vm;
#[path = "late_put.rs"]
mod late_put;
#[path = "map_count.rs"]
mod map_count;
#[path = "mlock.rs"]
mod mlock;
#[path = "nofault.rs"]
mod nofault;
#[path = "page_monitor.rs"]
mod page_monitor;
#[path = "region_index.rs"]
mod region_index;
#[path = "remote_access.rs"]
mod remote_access;
#[path = "shared_relocation.rs"]
mod shared_relocation;
#[cfg(target_arch = "x86_64")]
#[path = "shmem_unmap.rs"]
mod shmem_unmap;
#[path = "stack_growth.rs"]
mod stack_growth;
#[cfg(target_arch = "x86_64")]
#[path = "swap_shared.rs"]
mod swap_shared;
#[path = "vma_advice.rs"]
mod vma_advice;
#[path = "vma_lock.rs"]
mod vma_lock;
use crate::commit::Committed;
use crate::region_backing::RegionBacking;
pub use device_revoke::{
    install_refault_wait, is_revoked as is_device_frame_revoked, revoke_device_frames,
    DeviceAliasCensus, DeviceFrameRefault, DeviceFrameRevocation, DeviceRefaultError,
    DeviceRefaultFuture, DeviceRefaultWait, MAX_DEVICE_REVOCATIONS,
};
use guard_ranges::GuardRanges;
pub(crate) use ksm_vm::{ksm_compatible, KsmCursor};
pub use late_put::{put_last_users, set_last_user_hook, LateUser};
pub use map_count::{max_map_count, set_max_map_count, DEFAULT_MAX_MAP_COUNT};
pub use nofault::{kernel_page_size, kernel_phys_addr, NofaultReader};
pub use page_monitor::{pagemap, ClearRefs, LockedPage, MemSizeStats, PageView};
use region_index::RegionIndex;
pub use remote_access::{RemoteAccess, RemoteBuf};
#[cfg(feature = "kernel-test")]
pub(crate) use shared_relocation::{
    __shared_alias_census, __test_fail_shared_revocation_prepare_at,
};
pub use shared_relocation::{migrate_shared_frame_locked, with_revoked_shared_frames};
pub use stack_growth::{set_stack_guard_gap, stack_guard_gap};
#[cfg(target_arch = "x86_64")]
pub use swap_shared::SharedSwapOut;
pub use vma_advice::VmaAdvice;
pub use vma_lock::{install_vma_wait_hook, SwapQuiesced, VmaWaitHook};
pub(crate) use vma_lock::{pause as swap_pause, NO_TASK_SPINS as SWAP_PAUSES_WITHOUT_TASK};

/// Serializes creation and replacement of externally-owned shared aliases.
///
/// Ordinary VMA mutations need exclude only a cross-address-space shared-page
/// migration, so they lock the shard selected by their address-space
/// incarnation. A migration locks every shard in ascending order. This
/// preserves the old global exclusion contract for migration while allowing
/// unrelated processes to publish and retire shared mappings concurrently,
/// matching Linux's per-`mm` mmap-lock scope.
const SHARED_MAPPING_TRANSACTION_SHARDS: usize = 64;

#[repr(align(64))]
struct SharedMappingTransactionShard {
    lock: IrqSafeSpinLock<()>,
}

impl SharedMappingTransactionShard {
    const fn new() -> Self {
        Self {
            lock: IrqSafeSpinLock::new(()),
        }
    }
}

static SHARED_MAPPING_TRANSACTIONS: [SharedMappingTransactionShard;
    SHARED_MAPPING_TRANSACTION_SHARDS] =
    [const { SharedMappingTransactionShard::new() }; SHARED_MAPPING_TRANSACTION_SHARDS];
type SharedFrameHooks = (fn(u64), fn(u64));
static SHARED_FRAME_HOOKS: IrqSafeSpinLock<Option<SharedFrameHooks>> = IrqSafeSpinLock::new(None);
type AddressSpaceDropHook = fn(u64);
static ADDRESS_SPACE_DROP_HOOK: IrqSafeSpinLock<Option<AddressSpaceDropHook>> =
    IrqSafeSpinLock::new(None);
type AddressSpaceUnusedHook = fn(u64) -> bool;
static ADDRESS_SPACE_UNUSED_HOOK: IrqSafeSpinLock<Option<AddressSpaceUnusedHook>> =
    IrqSafeSpinLock::new(None);
type AddressSpaceForkHook = fn(&AddressSpace, &AddressSpace) -> Result<(), AddressSpaceError>;
static ADDRESS_SPACE_FORK_HOOK: IrqSafeSpinLock<Option<AddressSpaceForkHook>> =
    IrqSafeSpinLock::new(None);
/// Monotonic address-space incarnation allocator. Zero remains the lazy,
/// unassigned sentinel used by `AddressSpace::empty()`.
static NEXT_ADDRESS_SPACE_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn allocate_address_space_id() -> u64 {
    NEXT_ADDRESS_SPACE_ID
        .fetch_update(
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
            |current| current.checked_add(1),
        )
        .expect("address-space incarnation exhausted")
}

#[cfg(feature = "kernel-test")]
static PRIVATE_UNMAP_FAST_PATHS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "kernel-test")]
static SHARED_UNMAP_TRANSACTIONS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "kernel-test")]
static FAIL_SHARED_ALIAS_AFTER_INSTALL: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static FAIL_SHARED_RELOCATION_AFTER_INSTALL: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static FAIL_FIXED_RELOCATION_AFTER_SHRINK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static FAIL_FIXED_RELOCATION_AFTER_PUNCH: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "kernel-test")]
static FAIL_FORK_CHILD_REGION_RESERVE_AFTER: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// Runs once on the parent at the point where the next fork has reopened the
/// parent's VMA transaction and still has the child's huge pages to build.
#[cfg(feature = "kernel-test")]
static FORK_AFTER_VMA_TRANSACTION: IrqSafeSpinLock<Option<fn(&AddressSpace)>> =
    IrqSafeSpinLock::new(None);
#[cfg(any(test, feature = "kernel-test"))]
static FAIL_REGION_BACKING_WINDOW_AFTER: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fail_next_shared_alias_after_install() {
    FAIL_SHARED_ALIAS_AFTER_INSTALL.store(true, core::sync::atomic::Ordering::Release);
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fail_next_shared_relocation_after_install() {
    FAIL_SHARED_RELOCATION_AFTER_INSTALL.store(true, core::sync::atomic::Ordering::Release);
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fail_next_fixed_relocation_after_shrink() {
    FAIL_FIXED_RELOCATION_AFTER_SHRINK.store(true, core::sync::atomic::Ordering::Release);
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fail_next_fixed_relocation_after_punch() {
    FAIL_FIXED_RELOCATION_AFTER_PUNCH.store(true, core::sync::atomic::Ordering::Release);
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fail_fork_child_region_reserve_after(calls: usize) {
    assert!(calls != 0);
    FAIL_FORK_CHILD_REGION_RESERVE_AFTER.store(calls, core::sync::atomic::Ordering::Release);
}
/// Runs once on the address space of the next write pin, between the point
/// where the page is made writable and the one where it is pinned.
#[cfg(feature = "kernel-test")]
static WRITE_PIN_AFTER_RESOLVE: IrqSafeSpinLock<Option<fn(&AddressSpace)>> =
    IrqSafeSpinLock::new(None);
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_on_next_write_pin_after_resolve(hook: fn(&AddressSpace)) {
    *WRITE_PIN_AFTER_RESOLVE.lock() = Some(hook);
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_on_next_fork_after_vma_transaction(hook: fn(&AddressSpace)) {
    *FORK_AFTER_VMA_TRANSACTION.lock() = Some(hook);
}
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn __test_fail_region_backing_window_after(calls: usize) {
    assert!(calls != 0);
    FAIL_REGION_BACKING_WINDOW_AFTER.store(calls, core::sync::atomic::Ordering::Release);
}
/// Cumulative count of parent pages selected for fork write-protection
/// (newly shared and writable). Repeated forks of an unchanged parent must
/// not select settled pages again; tests assert on deltas of this counter.
#[cfg(feature = "kernel-test")]
static FORK_WRITE_PROTECTED_PAGES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_fork_write_protected_pages() -> u64 {
    FORK_WRITE_PROTECTED_PAGES.load(core::sync::atomic::Ordering::Relaxed)
}
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_unmap_path_counts() -> (usize, usize) {
    use core::sync::atomic::Ordering;

    (
        PRIVATE_UNMAP_FAST_PATHS.load(Ordering::Relaxed),
        SHARED_UNMAP_TRANSACTIONS.load(Ordering::Relaxed),
    )
}

#[inline]
fn record_unmap_path(shared: bool) {
    #[cfg(feature = "kernel-test")]
    {
        use core::sync::atomic::Ordering;

        if shared {
            SHARED_UNMAP_TRANSACTIONS.fetch_add(1, Ordering::Relaxed);
        } else {
            PRIVATE_UNMAP_FAST_PATHS.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[cfg(not(feature = "kernel-test"))]
    let _ = shared;
}

pub fn install_shared_frame_hooks(retain: fn(u64), release: fn(u64)) {
    *SHARED_FRAME_HOOKS.lock() = Some((retain, release));
}

/// Dirty tracking for the frames of `SHARED | EXTERNAL_REFS` regions (the
/// generic file page cache above this crate), as Linux tracks a shared file
/// folio through its write-notify fault (`do_wp_page` → `page_mkwrite` /
/// `folio_mark_dirty`).
///
/// * `write_enabled(phys)` — may a PTE for `phys` in a writable shared
///   region carry the write bit now? The owner answers "yes" only for a
///   frame it has recorded as dirty; every other such PTE is installed
///   read-only, so the first store to it faults.
/// * `write_notify(phys)` — a store hit a read-only PTE for `phys` in a
///   writable shared region. The owner records the frame dirty and returns
///   `true`; the fault path then re-installs the PTE, now writable. `false`
///   (not the owner's frame, or one whose file refuses the store) makes the
///   fault a `SIGBUS`.
///
/// Both are called with this address space's region lock held: they must
/// not call back into the memory crate. Uninstalled, every such PTE stays
/// writable as before.
static SHARED_PAGE_WRITE_ENABLED: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static SHARED_PAGE_WRITE_NOTIFY: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the dirty-tracking hooks for `SHARED | EXTERNAL_REFS` frames.
pub fn install_shared_page_write_hooks(
    write_enabled: fn(u64) -> bool,
    write_notify: fn(u64) -> bool,
) {
    use core::sync::atomic::Ordering;
    SHARED_PAGE_WRITE_ENABLED.store(write_enabled as usize, Ordering::Release);
    SHARED_PAGE_WRITE_NOTIFY.store(write_notify as usize, Ordering::Release);
}

fn shared_page_write_enabled(phys: PhysAddr) -> bool {
    let raw = SHARED_PAGE_WRITE_ENABLED.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 || phys.raw() == 0 {
        return true;
    }
    // SAFETY: only `install_shared_page_write_hooks` stores here, a
    // `fn(u64) -> bool`.
    let hook: fn(u64) -> bool = unsafe { core::mem::transmute(raw) };
    hook(phys.raw())
}

fn shared_page_write_notify(phys: PhysAddr) -> bool {
    let raw = SHARED_PAGE_WRITE_NOTIFY.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 || phys.raw() == 0 {
        return false;
    }
    // SAFETY: only `install_shared_page_write_hooks` stores here, a
    // `fn(u64) -> bool`.
    let hook: fn(u64) -> bool = unsafe { core::mem::transmute(raw) };
    hook(phys.raw())
}

#[inline]
fn is_external_shared(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED) && perms.contains(RegionPerms::EXTERNAL_REFS)
}

/// Install the callback which retires ownership metadata kept above the
/// memory crate when nothing is mapped in an address space any more: at the end
/// of [`AddressSpace::exit_mmap`], and again at its last reference.
pub fn install_address_space_drop_hook(hook: AddressSpaceDropHook) {
    *ADDRESS_SPACE_DROP_HOOK.lock() = Some(hook);
}

/// Install the callback which gives back what an address space holds on files for
/// its users alone ([`AddressSpace::release_unused`]). It says whether the
/// address space must be torn down before its last user goes on.
pub fn install_address_space_unused_hook(hook: AddressSpaceUnusedHook) {
    *ADDRESS_SPACE_UNUSED_HOOK.lock() = Some(hook);
}

/// Install the callback which clones upper-layer VMA ownership into a fork
/// child while the parent's VMA transaction still excludes mutation. An error
/// ends the fork.
pub fn install_address_space_fork_hook(hook: AddressSpaceForkHook) {
    *ADDRESS_SPACE_FORK_HOOK.lock() = Some(hook);
}

fn retain_shared_frames(region: &Region) {
    if !region.perms.contains(RegionPerms::EXTERNAL_REFS) {
        return;
    }
    // Copy the hooks out first: an `if let` scrutinee's guard lives for the
    // whole body, which would hold the global hook lock (IRQs masked) across
    // the userspace callback.
    let hooks = *SHARED_FRAME_HOOKS.lock();
    if let Some((retain, _)) = hooks {
        for phys in region
            .phys
            .indexed()
            .map(|(_, p)| p)
            .filter(|phys| phys.raw() != 0)
        {
            retain(phys.raw());
        }
    }
}

/// Whether a page without a frame in a region of these `perms` lies past the end
/// of the object that the region maps. The frames of a shared region belong to
/// its object (a SysV segment, a device buffer), and unless the region asks its
/// file for a missing one (`FILE_DEMAND`) it was mapped with all there are:
/// `mremap` grew it. A fault there is SIGBUS (`shmem_fault`), never a new
/// anonymous page, which no owner of the region's frames would free.
fn past_shared_object(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED) && !perms.contains(RegionPerms::FILE_DEMAND)
}

/// Whether a region of these `perms` maps a file that hands out its pages one by one, in
/// ordinary memory. The file has a reference of its own to each page and knows since the
/// first store that it is dirty, so the region need not have one: the next fault finds the
/// same page there.
fn shared_on_demand(perms: RegionPerms) -> bool {
    RegionAcct::shared_resident_accountable(perms)
        && perms
            .contains(RegionPerms::SHARED | RegionPerms::EXTERNAL_REFS | RegionPerms::FILE_DEMAND)
}

/// [`shared_on_demand`] for shared memory: a file of a tmpfs, a memfd, a System V segment
/// or a shared anonymous mapping.
fn shmem_on_demand(perms: RegionPerms) -> bool {
    RegionAcct::is_shmem(perms) && shared_on_demand(perms)
}

/// The most pages one batch of [`AddressSpace::demand_alloc_range`] claims: a page
/// table's worth. The claims are made with interrupts off.
const DEMAND_BATCH_PAGES: u64 = 512;

/// How much of a range [`AddressSpace::madvise_dontneed`] releases, and
/// [`AddressSpace::madvise_guard_install`] takes out of shared mappings, at a time;
/// a power of two.
const DONTNEED_WINDOW: u64 = 256 << 20;

/// `[lo, hi)` in parts that each end at a multiple of [`DONTNEED_WINDOW`], or at
/// `hi`.
fn dontneed_windows(lo: u64, hi: u64) -> impl Iterator<Item = (u64, u64)> {
    let mut from = lo;
    core::iter::from_fn(move || {
        let start = from;
        from = dontneed_window_end(start, hi);
        (start < hi).then_some((start, from))
    })
}

/// Where the part of [`dontneed_windows`] that begins at `from` ends.
fn dontneed_window_end(from: u64, hi: u64) -> u64 {
    (from | (DONTNEED_WINDOW - 1)).saturating_add(1).min(hi)
}

/// `slots` (backing for the pages from `base`) with every guard-marked page
/// zeroed. Leaf installers treat a zero slot as lazy and leave it unmapped,
/// so a guarded SHARED page — which keeps its borrowed frame until
/// MADV_GUARD_REMOVE, unless its file has it ([`shared_on_demand`]) — is never
/// mapped again by materialize or mprotect.
/// In a SHARED region (`shared`) a frame of a live device revocation is
/// zeroed too: it is mapped again only by a fault after the revocation ends.
fn guard_masked<'a>(
    guards: &GuardRanges,
    base: u64,
    slots: &'a [PhysAddr],
    shared: bool,
) -> alloc::borrow::Cow<'a, [PhysAddr]> {
    let end = base.saturating_add((slots.len() as u64) << 12);
    let masked = if guards.overlapping(base, end).next().is_none() {
        alloc::borrow::Cow::Borrowed(slots)
    } else {
        let mut masked = slots.to_vec();
        for (lo, hi) in guards.overlapping(base, end) {
            masked[((lo - base) >> 12) as usize..((hi - base) >> 12) as usize]
                .fill(PhysAddr::new(0));
        }
        alloc::borrow::Cow::Owned(masked)
    };
    if shared {
        device_revoke::masked(masked)
    } else {
        masked
    }
}

/// `slots` (backing for the pages from `base`) with every page zeroed that a
/// swap-out batch holds, so that no installer maps it over the swap entry.
#[cfg(target_arch = "x86_64")]
fn evicting_masked<'a>(
    swap_pages: &BTreeMap<u64, SwapPageState>,
    base: u64,
    slots: alloc::borrow::Cow<'a, [PhysAddr]>,
) -> alloc::borrow::Cow<'a, [PhysAddr]> {
    let end = base.saturating_add((slots.len() as u64) << 12);
    if swap_pages.range(base..end).next().is_none() {
        return slots;
    }
    let mut masked = slots.into_owned();
    for (&page, _) in swap_pages.range(base..end) {
        masked[((page - base) >> 12) as usize] = PhysAddr::new(0);
    }
    alloc::borrow::Cow::Owned(masked)
}

/// True when `new` removes READ or WRITE that `old` grants: the protection
/// changes interval notifiers report, because a device mirror may no longer
/// read, or write through, pages it collected under the old protection.
fn access_downgrade(old: RegionPerms, new: RegionPerms) -> bool {
    (old.contains(RegionPerms::READ) && !new.contains(RegionPerms::READ))
        || (old.contains(RegionPerms::WRITE) && !new.contains(RegionPerms::WRITE))
}

fn release_shared_phys(phys: PhysAddr) {
    if phys.raw() != 0 {
        // Not `if let Some(..) = *LOCK.lock()`: that guard would stay held,
        // IRQs masked, across the userspace release callback.
        let hooks = *SHARED_FRAME_HOOKS.lock();
        if let Some((_, release)) = hooks {
            release(phys.raw());
        }
    }
}

#[inline]
fn shared_mapping_transaction_index(address_space_id: u64) -> usize {
    address_space_id as usize & (SHARED_MAPPING_TRANSACTION_SHARDS - 1)
}

#[inline]
fn lock_address_space_shared_mapping_transaction(
    address_space_id: u64,
) -> narf_lib::sync::IrqSafeSpinLockGuard<'static, ()> {
    SHARED_MAPPING_TRANSACTIONS[shared_mapping_transaction_index(address_space_id)]
        .lock
        .lock()
}

/// Run an ordinary shared-mapping mutation for one address space.
///
/// The closure must not await or recursively enter either shared-mapping
/// transaction helper. Callers take their per-address-space VMA transaction
/// before entering this helper.
pub fn with_address_space_shared_mapping_transaction<R>(
    address_space_id: u64,
    f: impl FnOnce() -> R,
) -> R {
    let _guard = lock_address_space_shared_mapping_transaction(address_space_id);
    f()
}

/// Run a transaction excluding shared-mapping mutations in every address
/// space. This is reserved for operations such as NUMA migration which must
/// replace all aliases of an externally-owned frame atomically.
pub fn with_shared_mapping_transaction<R>(f: impl FnOnce() -> R) -> R {
    let shards = SHARED_MAPPING_TRANSACTIONS.each_ref();
    let _guards = narf_lib::sync::lock_all(shards.map(|shard| &shard.lock));
    f()
}

fn release_rmap_alias_reservations<'a>(frames: impl IntoIterator<Item = &'a PhysAddr>) {
    for phys in frames {
        crate::rmap::release_reserved_owner_slots(*phys, 1);
    }
}

/// Reserve one rmap owner slot for each leaf of a shared-mremap Duplicate
/// alias, or none.
///
/// No shard-grouped batch counterpart is warranted here: it would only
/// collapse frames that happen to share one of the 64 shards, and it would
/// need cross-shard failure rollback (the prefix release below) duplicated in
/// the rmap layer for a single one-shot setup caller. The per-leaf commit that
/// follows already uses `add_reserved_multi`.
fn reserve_rmap_alias_slots(frames: &TcbChunks<PhysAddr>) -> Result<(), ()> {
    for (at, phys) in frames.iter().enumerate() {
        if crate::rmap::try_reserve_owner_slots(*phys, 1).is_err() {
            release_rmap_alias_reservations(frames.iter().take(at));
            return Err(());
        }
    }
    Ok(())
}

/// Resolves a fault on an unbacked page of a `RegionPerms::FILE_DEMAND`
/// mapping to the frame the backing file wants there. Takes the stable
/// address-space identity plus the faulting (page-aligned) user VA, and
/// returns a page-aligned physical address.
///
/// A `fn` pointer rather than a filesystem dependency: `narf-memory` sits
/// below `narf-filesystem`, and the region table deliberately holds frames
/// and no file objects (see `userspace/src/mapped_file.rs`). This is the same
/// seam shape as [`install_shared_frame_hooks`] and `install_pager`.
type FileFaultHook = fn(u64, u64) -> Result<u64, FileFaultError>;

/// Why the backing file could not supply a frame for a demand fault —
/// Linux's `vm_fault_t` outcomes for a file-backed `->fault`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FileFaultError {
    /// No mapping owner covers the address (a NARF-internal inconsistency or
    /// a racing unmap): the fault is unresolved, delivered as SIGSEGV.
    NoOwner,
    /// `VM_FAULT_SIGBUS`: the page lies at or past end-of-file, the file is
    /// out of space or quota, or reading it failed (`vmf_error` maps every
    /// error other than `-ENOMEM` here).
    Bus,
    /// `VM_FAULT_OOM`: no frame could be allocated. The fault waits for
    /// reclaim and retries, as an anonymous fault under reserve pressure does:
    /// for the cycle that the refused allocation asked for, or, when nobody
    /// knows it, for one where the mapping's memory policy puts the page.
    NoMemory(Option<crate::reclaim::ReclaimTicket>),
}
static FILE_FAULT_HOOK: IrqSafeSpinLock<Option<FileFaultHook>> = IrqSafeSpinLock::new(None);

/// Install the demand-paging callback for `RegionPerms::FILE_DEMAND` regions,
/// returning whatever it displaced.
///
/// Idempotent, and callable at any time: a `FILE_DEMAND` region cannot exist
/// before the syscall layer creates one, and the syscall layer installs this
/// on the same path. There is therefore no boot-order requirement — unlike
/// `bpf_text::reserve_kernel_slots`, whose top-level page-table entries must
/// predate the first user address space.
///
/// The displaced hook is returned so a test can chain to it rather than
/// silently blackholing a real mapping's faults for the duration.
pub fn install_file_fault_hook(hook: FileFaultHook) -> Option<FileFaultHook> {
    FILE_FAULT_HOOK.lock().replace(hook)
}

/// Ask the backing file for the frame at `vaddr` in `address_space_id`. Must
/// be called with **no** address-space lock held — the hook re-enters the
/// filesystem, which allocates, takes its own locks, and (for a BPF arena)
/// installs a kernel page-table entry.
fn file_fault_frame(address_space_id: u64, vaddr: u64) -> Result<u64, FileFaultError> {
    let hook = (*FILE_FAULT_HOOK.lock()).ok_or(FileFaultError::NoOwner)?;
    let phys = hook(address_space_id, vaddr)?;
    // A zero or misaligned answer would be stored in a `phys` slot where zero
    // *means* "unbacked" and every consumer assumes page alignment, so it is
    // rejected here rather than corrupting the region table.
    if phys != 0 && phys & 0xFFF == 0 {
        Ok(phys)
    } else {
        Err(FileFaultError::NoOwner)
    }
}

/// Batch sibling of [`FileFaultHook`]: fills frames for a contiguous run
/// of pages in one call — the fill half of [`AddressSpace::demand_alloc_range`].
///
/// The hook is handed the address-space identity, the run's first
/// (page-aligned) VA, and one output slot per page in the run. It writes
/// the physical address of the frame supplying each page into that page's
/// slot, or leaves the slot zero when it cannot supply the page; a zero
/// (or misaligned) answer is a per-page refusal the batch skips, never
/// an error for the whole run.
///
/// Fill-only contract: the hook supplies frames exactly as
/// [`FileFaultHook`] does (same ownership transfer per frame — one
/// reference the caller balances), but it must not install leaves, must
/// not publish address-space state, and must not call back into any
/// demand entry point ([`AddressSpace::demand_alloc_page`] or
/// [`AddressSpace::demand_alloc_range`]). Bulk faulting is therefore
/// acyclic by construction: a fault may expand into one batch operation,
/// and the batch's fill cannot expand in turn, so no recursion guard is
/// needed anywhere in the composition.
type FileBatchFaultHook = fn(u64, u64, &mut [u64]);
static FILE_BATCH_FAULT_HOOK: IrqSafeSpinLock<Option<FileBatchFaultHook>> =
    IrqSafeSpinLock::new(None);

/// Install the batch demand-paging callback used by
/// [`AddressSpace::demand_alloc_range`], returning whatever it displaced.
///
/// Same seam discipline as [`install_file_fault_hook`]: idempotent,
/// callable at any time, and the displaced hook is returned so a test
/// can chain to it.
pub fn install_file_batch_fault_hook(hook: FileBatchFaultHook) -> Option<FileBatchFaultHook> {
    FILE_BATCH_FAULT_HOOK.lock().replace(hook)
}

/// Ask the backing file for the frames of a whole run of pages. Must be
/// called with **no** address-space lock held, for the same reason as
/// [`file_fault_frame`]: the hook re-enters the filesystem. Slots the
/// hook does not fill stay zero (no hook installed, or a per-page
/// refusal); the caller validates alignment before trusting an answer,
/// exactly as `file_fault_frame` does for the single-page hook.
fn file_fault_frames_batch(address_space_id: u64, first_vaddr: u64, out: &mut [u64]) {
    let hook = *FILE_BATCH_FAULT_HOOK.lock();
    if let Some(hook) = hook {
        hook(address_space_id, first_vaddr, out);
    }
}

/// The `AddressSpaceError` a failed file fault surfaces as. `NoMemory` asks the
/// fault path to wait for reclaim and retry (`VM_FAULT_OOM`); with no reclaim
/// to wait for it stays unresolved, as an exhausted anonymous fault does. The
/// page at `va` of address space `space` was refused. Without the refusal's own
/// ticket, the memory policy there says which node has to make room.
fn file_fault_error(space: u64, va: u64, error: FileFaultError) -> AddressSpaceError {
    match error {
        FileFaultError::NoOwner => AddressSpaceError::Unmapped,
        FileFaultError::Bus => AddressSpaceError::Bus,
        FileFaultError::NoMemory(ticket) => ticket
            .or_else(|| crate::mempolicy::request_mapping_room(space, va))
            .map_or(
                AddressSpaceError::OutOfRange,
                AddressSpaceError::ReclaimPressure,
            ),
    }
}

use crate::addr::{PhysAddr, VirtAddr};

/// Region permission flags. Mirrors ELF `PF_*` so the loader doesn't
/// need a translation step.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RegionPerms(pub u64);

impl RegionPerms {
    pub const EXEC: RegionPerms = RegionPerms(1 << 0);
    pub const WRITE: RegionPerms = RegionPerms(1 << 1);
    pub const READ: RegionPerms = RegionPerms(1 << 2);

    /// Linux `VM_DONTCOPY`, as `madvise(MADV_DONTFORK)` sets it: a fork child
    /// does not get the mapping. Bit 3 is preserved by VMA splits, mprotect,
    /// mremap, and fork like the other internal flags.
    pub const DONT_FORK: RegionPerms = RegionPerms(1 << 3);

    /// Linux `VM_WIPEONFORK` (`MADV_WIPEONFORK`): a fork child gets the mapping
    /// without its contents. Bit 4, preserved as [`Self::DONT_FORK`] is.
    pub const WIPE_ON_FORK: RegionPerms = RegionPerms(1 << 4);

    /// Linux `VM_DONTDUMP`, as `madvise(MADV_DONTDUMP)` sets it: a core dump
    /// leaves the contents out. Bit 5, preserved as [`Self::DONT_FORK`] is.
    pub const DONT_DUMP: RegionPerms = RegionPerms(1 << 5);

    /// The opposite of Linux `VM_MAYWRITE`: `mprotect` may not make this
    /// mapping writable. Bit 6, preserved by VMA splits, mprotect, mremap, and
    /// fork like the other internal flags.
    pub const NO_MAY_WRITE: RegionPerms = RegionPerms(1 << 6);

    /// The opposite of Linux `VM_MAYEXEC`, as [`Self::NO_MAY_WRITE`]. Bit 7.
    pub const NO_MAY_EXEC: RegionPerms = RegionPerms(1 << 7);

    /// Internal flag: this region is `mlock`'d and a future swap /
    /// page-reclaim pass must leave it alone. Plain `mlock` eagerly backs
    /// every page; `mlock2(MLOCK_ONFAULT)` may leave zero entries that become
    /// resident on first access and remain pinned thereafter.
    /// Stored in `RegionPerms` rather than as a separate `Region`
    /// field so existing `Region { ... }` constructors keep
    /// compiling — the bit lives outside the POSIX prot range
    /// (READ/WRITE/EXEC = bits 0..2) so it never confuses the
    /// `materialize` flag-translation paths.
    pub const LOCKED: RegionPerms = RegionPerms(1 << 8);

    /// Internal flag: this region's frames are *borrowed*, not owned directly
    /// by the address space. A VMA-level object or an external frame registry
    /// owns their lifetime. Two regions in the same AS may legitimately alias
    /// the same borrowed frames, so `map_region` skips its duplicate-phys guard,
    /// and neither live-range unmap nor AS drop frees the frames. Backing which
    /// additionally needs a per-frame registry reference carries
    /// [`EXTERNAL_REFS`](Self::EXTERNAL_REFS). Bit 10; stripped by the POSIX
    /// prot mask like the other internal flags.
    pub const SHARED: RegionPerms = RegionPerms(1 << 10);

    /// Internal flag: this region's unbacked pages are filled by the *backing
    /// file*, not by the frame allocator.
    ///
    /// A zero `phys[i]` normally means "anonymous, demand-allocate a fresh
    /// zeroed frame". In a `FILE_DEMAND` region it instead means "ask
    /// [`install_file_fault_hook`]'s callback". With
    /// [`SHARED`](Self::SHARED), this makes a device or generic file mapping
    /// track externally-owned backing and teardown releases an external
    /// mapping hold. Without `SHARED`, the callback supplies a fresh private
    /// frame owned by this address space; fork and teardown then use the
    /// ordinary private/COW rules. Bit 11; stripped by the POSIX prot mask like
    /// the other internal flags.
    pub const FILE_DEMAND: RegionPerms = RegionPerms(1 << 11);

    /// Internal flag: at least one resident page in this private region may
    /// still be shared with a fork sibling.  The POSIX WRITE bit remains the
    /// authoritative permission; COW only forces a hardware read-only leaf
    /// while that page's frame refcount is greater than one.  Keeping the two
    /// states separate is load-bearing: `mprotect(PROT_READ)` must not be
    /// mistaken for a recoverable COW write fault, while a later
    /// `mprotect(PROT_WRITE)` on a fork-shared page must still split first.
    /// Bit 12; stripped by the POSIX prot mask.
    pub const COW: RegionPerms = RegionPerms(1 << 12);

    /// Internal flag: pages in this locked region become resident only when
    /// faulted.  Linux represents this as `VM_LOCKONFAULT` in addition to
    /// `VM_LOCKED`; keeping a distinct bit lets a future-lock policy survive
    /// VMA splits and growth without accidentally turning lazy locking into
    /// eager population.  The invariant is `LOCK_ONFAULT => LOCKED`.
    pub const LOCK_ONFAULT: RegionPerms = RegionPerms(1 << 13);

    /// Internal ownership marker for `brk(2)` heap fragments. Future-lock
    /// policy changes may split the heap into adjacent VMAs; this prevents a
    /// later grow from annexing an unrelated MAP_FIXED replacement that merely
    /// happens to end at the current break.
    pub const BRK_HEAP: RegionPerms = RegionPerms(1 << 14);

    /// Internal Linux `VM_SPECIAL` analogue. Device/PFN mappings, vDSO/vvar,
    /// guards, and kernel-created control rings are not eligible for mlock;
    /// they already have bespoke lifetime/backing rules that eager population
    /// must not enter.
    pub const LOCK_EXEMPT: RegionPerms = RegionPerms(1 << 15);

    /// `VM_GROWSDOWN`: a stack. An access below it makes it grow down to there
    /// ([`AddressSpace::try_grow_stack_with_limits`]).
    pub const STACK_SEGMENT: RegionPerms = RegionPerms(1 << 16);

    /// Internal provenance marker for ordinary private anonymous `mmap`
    /// regions which may be coalesced with exact-adjacent compatible regions.
    /// File, shared, heap, stack, and kernel-created mappings never set this
    /// bit; fixed mappings set it only for private anonymous backing. Matching
    /// POSIX permissions alone therefore cannot mix backing or lifetime rules.
    /// The stale COW marker is ignored for merge compatibility and preserved
    /// on the result: per-page refcounts remain authoritative.
    pub const ANON_MERGEABLE: RegionPerms = RegionPerms(1 << 17);

    /// Internal provenance marker for a System V `shmat(2)` VMA. The generic
    /// SHARED bit describes frame ownership but cannot distinguish SysV from
    /// anonymous or file mappings. Syscall teardown uses this marker to invoke
    /// attachment/nattch close accounting only for an overlapping SysV VMA,
    /// mirroring Linux's per-VMA `shm_vm_ops.close`. Bit 18; preserved by VMA
    /// splits, mprotect, mremap, and fork like the other internal flags.
    pub const SYSV_SHM: RegionPerms = RegionPerms(1 << 18);

    /// Mask isolating the POSIX prot bits (READ | WRITE | EXEC).
    /// Used by callers that want to compare permissions without
    /// caring about the internal LOCKED bit.
    /// The mapping's executable pages may be marked Guarded, enabling aarch64
    /// Branch Target Identification on them.
    ///
    /// Set by the ELF loader only when the image's `PT_GNU_PROPERTY` note
    /// declares `GNU_PROPERTY_AARCH64_FEATURE_1_BTI` *and* the CPU implements
    /// FEAT_BTI. It cannot be set by policy: BTI faults an indirect branch that
    /// does not land on a `BTI` instruction, so guarding a binary built without
    /// landing pads kills it on its first PLT call. A binary that did not ask for
    /// it must never get it.
    ///
    /// Ignored on x86_64, whose equivalent (CET/IBT) needs MSR state and a
    /// shadow stack rather than a page attribute.
    pub const GUARDED: RegionPerms = RegionPerms(1 << 19);

    /// Externally owned file backing is ordinary frame-allocator RAM. Allows
    /// independent pins even when LOCK_EXEMPT excludes generic mlock handling.
    pub const PINNABLE_RAM: RegionPerms = RegionPerms(1 << 20);

    /// Internal lifetime marker for SHARED mappings whose backing owner keeps
    /// a per-frame alias count through [`install_shared_frame_hooks`]. SHARED
    /// mappings without this bit are retained by their VMA-level owner (or by
    /// another in-memory owner such as the huge-page pool) and must not probe
    /// every external frame registry on fork and teardown.
    ///
    /// The invariant is `EXTERNAL_REFS => SHARED`. Bit 21 is preserved by VMA
    /// splits, mprotect, mremap, and fork with the other internal flags.
    pub const EXTERNAL_REFS: RegionPerms = RegionPerms(1 << 21);

    /// Linux `VM_MERGEABLE`: `madvise(MADV_MERGEABLE)` or
    /// `PR_SET_MEMORY_MERGE` let ksmd merge this region's identical
    /// anonymous pages (`crate::ksm`). Bit 22 is preserved by VMA splits,
    /// mprotect, mremap, and fork like the other internal flags.
    pub const MERGEABLE: RegionPerms = RegionPerms(1 << 22);

    /// The opposite of Linux `VM_SOFTDIRTY`: the mapping was there when
    /// `/proc/<pid>/clear_refs` last cleared the soft-dirty state. A new
    /// mapping does not have it, and one that grows or merges with a mapping
    /// without it loses it (`VM_STICKY`). Bit 23 is preserved by VMA splits,
    /// mprotect and fork like the other internal flags.
    pub const SOFT_CLEAN: RegionPerms = RegionPerms(1 << 23);

    /// A SHARED mapping of shmem: tmpfs, a memfd or shared anonymous memory.
    /// Its pages are Linux's `MM_SHMEMPAGES`, those of other files
    /// `MM_FILEPAGES`. (SysV shared memory has [`Self::SYSV_SHM`].) Bit 27 is
    /// preserved by VMA splits, mprotect, mremap, and fork like the other
    /// internal flags.
    pub const SHMEM: RegionPerms = RegionPerms(1 << 27);

    /// The protection key of the mapping (Linux `VM_PKEY_BIT0` to `3`), in bits
    /// 28 to 31. See [`crate::pkeys`]. Preserved by VMA splits, mprotect,
    /// mremap, and fork like the other internal flags.
    const PKEY_SHIFT: u32 = 28;

    // Bits 24..=26 hold the requested `MemoryType` (see `crate::memtype`,
    // `RegionPerms::memory_type` / `with_memory_type`). Zero is write-back,
    // so every constructor that predates memory types requests write-back.

    /// Linux `VM_ACCOUNT`: the mapping counts in `vm_committed_as`
    /// ([`crate::commit`]). Bit 32 is preserved by VMA splits, mprotect, mremap,
    /// and fork like the other internal flags.
    pub const ACCOUNT: RegionPerms = RegionPerms(1 << 32);

    /// Linux `VM_NORESERVE`: made with `MAP_NORESERVE` where
    /// `vm.overcommit_memory` allows that. The mapping never gets
    /// [`Self::ACCOUNT`]. Bit 33 is preserved as that one is.
    pub const NORESERVE: RegionPerms = RegionPerms(1 << 33);

    /// Linux `vma_has_anon_rmap` for a mapping with [`Self::ACCOUNT`] that has given
    /// back pages of its own, or was cut from one that has some: it goes on counting
    /// when it stops being writable. A mapping that still has pages need not have the
    /// bit. Bit 34 is preserved by VMA splits, mprotect, mremap, and fork like the
    /// other internal flags.
    pub const HAD_PAGES: RegionPerms = RegionPerms(1 << 34);

    /// A private mapping of `/dev/zero`: anonymous memory in every respect
    /// (`vma_set_anonymous`), which has a file all the same (`vma->vm_file`) for the few
    /// that ask for one. Bit 35 is preserved by VMA splits, mprotect, mremap, and fork like
    /// the other internal flags.
    pub const ZERO_FILE: RegionPerms = RegionPerms(1 << 35);

    /// The mapping shows ordinary RAM that belongs to the BPF domain (`VM_MIXEDMAP`): an
    /// arena or a ring buffer. What reads or writes it for another process, or for a
    /// core dump, goes through the kernel's alias of the frame, and needs the rights of
    /// that domain there (`remote_access::with_alias_rights`). Such a page is never
    /// pinned: whoever has a pin goes through the alias with rights of its own. Bit 40 is
    /// preserved by VMA splits, mprotect and mremap like the other internal flags.
    pub const BPF_RAM: RegionPerms = RegionPerms(1 << 40);

    pub const PROT_MASK: RegionPerms = RegionPerms(0b111);

    /// `accountable_mapping`: whether a new mapping with these flags counts in
    /// `vm_committed_as`: one that the program can fill with pages of its own.
    #[inline]
    pub const fn accountable(self) -> bool {
        self.contains(Self::WRITE)
            && !self.contains(Self::SHARED)
            && !self.contains(Self::NORESERVE)
    }

    #[inline]
    pub const fn contains(self, o: RegionPerms) -> bool {
        self.0 & o.0 == o.0
    }

    /// Whether `mprotect` may give a mapping that has these flags `prot`.
    #[inline]
    pub const fn may(self, prot: RegionPerms) -> bool {
        !(self.contains(Self::NO_MAY_WRITE) && prot.contains(Self::WRITE)
            || self.contains(Self::NO_MAY_EXEC) && prot.contains(Self::EXEC))
    }

    #[inline]
    pub const fn prot_only(self) -> RegionPerms {
        RegionPerms(self.0 & Self::PROT_MASK.0)
    }

    /// `vma_is_anonymous`: no mapping of a file, of shared memory or of the kernel's own
    /// pages. (A hugetlb mapping is never anonymous in this sense.)
    #[inline]
    pub const fn is_anonymous(self) -> bool {
        self.0 & (Self::SHARED.0 | Self::FILE_DEMAND.0 | Self::LOCK_EXEMPT.0) == 0
    }

    /// `vma_pkey`.
    #[inline]
    pub const fn pkey(self) -> u8 {
        (self.0 >> Self::PKEY_SHIFT) as u8 & 0xF
    }

    #[inline]
    pub const fn with_pkey(self, key: u8) -> RegionPerms {
        let others = self.0 & !(0xF << Self::PKEY_SHIFT);
        RegionPerms(others | (key as u64 & 0xF) << Self::PKEY_SHIFT)
    }
}

/// Lock mode inherited by mappings created after `mlockall(MCL_FUTURE)`.
///
/// This belongs to the address space (Linux's `mm_struct`), so CLONE_VM
/// threads share it while a fork child starts with [`Self::None`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum FutureLockPolicy {
    #[default]
    None,
    Eager,
    OnFault,
}

/// Faulting task's Linux resource limits used by automatic stack expansion.
/// Kept as an explicit call argument because CLONE_VM does not necessarily
/// imply a shared thread group or shared rlimit table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StackGrowthLimits {
    pub memlock_bytes: u64,
    pub stack_bytes: u64,
    pub address_space_bytes: u64,
    pub bypass_memlock: bool,
}

impl StackGrowthLimits {
    pub const UNLIMITED: Self = Self {
        memlock_bytes: u64::MAX,
        stack_bytes: u64::MAX,
        address_space_bytes: u64::MAX,
        bypass_memlock: true,
    };
}

impl FutureLockPolicy {
    #[inline]
    const fn region_bits(self) -> RegionPerms {
        match self {
            Self::None => RegionPerms(0),
            Self::Eager => RegionPerms::LOCKED,
            Self::OnFault => RegionPerms(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0),
        }
    }
}

impl core::ops::BitOr for RegionPerms {
    type Output = RegionPerms;
    fn bitor(self, rhs: RegionPerms) -> Self {
        RegionPerms(self.0 | rhs.0)
    }
}

/// Whether a user leaf may carry a hardware writable bit.
///
/// Normal and externally shared mappings take their authority directly from
/// the POSIX WRITE bit.  Fork-private mappings additionally remain read-only
/// while their particular backing frame has more than one COW owner.  A page
/// pinned for a device has one, whatever its reference count is.  A zero
/// backing slot is independently demand-allocated in each address space and
/// therefore needs no split.
#[inline]
fn user_page_writable(perms: RegionPerms, phys: PhysAddr) -> bool {
    let cow_count = if perms.contains(RegionPerms::COW) && phys.raw() != 0 {
        crate::frame::cow::sharers(phys)
    } else {
        0
    };
    user_page_writable_at_count(perms, phys, cow_count)
}

/// Batch-aware counterpart used when the caller already holds a stable COW
/// count snapshot for the region.
#[inline]
fn user_page_writable_at_count(perms: RegionPerms, phys: PhysAddr, cow_count: u32) -> bool {
    perms.contains(RegionPerms::WRITE)
        && (!perms.contains(RegionPerms::COW) || phys.raw() == 0 || cow_count <= 1)
        // A shared file-cache page is writable only once its owner has
        // recorded it dirty (see `install_shared_page_write_hooks`).
        && (!is_external_shared(perms) || shared_page_write_enabled(phys))
}

/// A contiguous user virtual mapping with block-indexed physical backing.
/// `backing_at(i)` names the frame at `base + i * 4096`; zero or a missing
/// block means unbacked. Demand faults reserve only the touched 64-page block.
/// The backing's logical length preserves exact-scatter admission for ordinary
/// regions and an implicit lazy tail for heap, stack, file and anonymous VMAs.
/// It is independent of allocated storage. `mlock` still covers the full VMA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    /// Sparse metadata, not an owner that retains or frees physical frames.
    pub phys: RegionBacking,
}

impl Region {
    #[inline]
    fn allows_sparse_backing(&self) -> bool {
        self.perms.contains(RegionPerms::BRK_HEAP)
            || self.perms.contains(RegionPerms::STACK_SEGMENT)
            || self.perms.contains(RegionPerms::FILE_DEMAND)
            || self.perms.contains(RegionPerms::ANON_MERGEABLE)
    }

    /// The frame backing page `index` of this region, or a zero `PhysAddr` when
    /// that page has no backing.
    ///
    /// Missing blocks and offsets beyond the logical prefix both return zero.
    #[inline]
    pub fn backing_at(&self, index: usize) -> PhysAddr {
        self.phys.get(index).copied().unwrap_or(PhysAddr::new(0))
    }

    /// Whether page `index` has backing.
    #[inline]
    pub fn has_backing(&self, index: usize) -> bool {
        self.backing_at(index).raw() != 0
    }

    /// Slots allocated in backing blocks, including unused zeros in the final
    /// block. This is neither logical prefix length nor resident page count.
    #[inline]
    pub fn materialized_pages(&self) -> usize {
        self.phys.allocated_slots()
    }

    /// Iterate in-range slots from allocated blocks, including zero values.
    /// This skips absent blocks; enumeration does NOT recover virtual offsets.
    #[inline]
    pub fn backing_iter(&self) -> impl Iterator<Item = PhysAddr> + '_ {
        self.phys.indexed().map(|(_, phys)| *phys)
    }

    /// Publish into a slot reserved before entering the allocator/filesystem,
    /// or clear existing backing. Never allocates; a nonzero store into an
    /// absent block is a broken reservation invariant. Clearing a hole is a no-op.
    fn store_backing(&mut self, index: usize, phys: PhysAddr) {
        if let Some(slot) = self.phys.get_mut(index) {
            let gone = slot.raw() != 0 && phys.raw() == 0;
            *slot = phys;
            if gone {
                self.note_pages_gone();
            }
        } else {
            assert_eq!(
                phys.raw(),
                0,
                "nonzero backing publication without reservation"
            );
        }
    }

    /// A page of this mapping went, and the mapping stays
    /// ([`RegionPerms::HAD_PAGES`]).
    #[inline]
    fn note_pages_gone(&mut self) {
        if self.perms.contains(RegionPerms::ACCOUNT) {
            self.perms.0 |= RegionPerms::HAD_PAGES.0;
        }
    }

    /// The flags of a piece that is cut from this mapping, which may have none of its
    /// pages (`__split_vma`: `anon_vma_clone`).
    fn piece_perms(&self) -> RegionPerms {
        let counts = self.perms.contains(RegionPerms::ACCOUNT);
        if counts && self.phys.indexed().any(|(_, phys)| phys.raw() != 0) {
            self.perms | RegionPerms::HAD_PAGES
        } else {
            self.perms
        }
    }

    /// Ensure page `index` has a backing slot, without publishing a frame into
    /// it. The demand-fault path reserves the slot before entering the
    /// filesystem, so that a metadata failure happens while nothing outside
    /// `memory` has observed the fault yet.
    fn reserve_backing_slot(&mut self, index: usize) -> Result<(), AddressSpaceError> {
        self.phys
            .reserve_slot(index)
            .map_err(|_| AddressSpaceError::AllocationFailed)
    }

    /// Number of virtual pages which can possibly have a leaf PTE. Sparse
    /// demand-zero tails have never faulted, so walking them during teardown
    /// cannot remove a mapping and only turns an O(1) reservation into an
    /// O(virtual pages) operation.
    #[inline]
    fn pte_span_pages(&self) -> u64 {
        if self.allows_sparse_backing() {
            self.phys.len() as u64
        } else {
            (self.len + 0xFFF) >> 12
        }
    }
}

/// Deferred remote-TLB-flush batch — see the `AddressSpace::deferred_flush`
/// field doc for the full contract. Regions keep OWNERSHIP of their data
/// frames while parked here; `page_tables` holds detached (already
/// unregistered) page-table frames. `pages` counts the 4 KiB pages of the
/// unmapped mappings themselves for the drain threshold; `ranges` are the
/// page-aligned `[lo, hi)` virtual spans whose remote invalidation is still
/// pending. The two differ: emptying a page table widens the span to whole
/// 2 MiB granules, but the memory held back is still only the mapping's.
#[derive(Default)]
struct DeferredFlush {
    ranges: Vec<(u64, u64)>,
    regions: Vec<Region>,
    page_tables: Vec<crate::frame::PhysFrame>,
    /// Data frames extracted by the splitting punch path or by
    /// MADV_DONTNEED (no owning region survives them); freed COW-aware at
    /// drain, after the batch flush.
    loose_frames: TcbChunks<crate::frame::PhysFrame>,
    pages: u64,
}

impl DeferredFlush {
    /// Drain threshold in 4 KiB pages: one tag-wide broadcast per this much
    /// quarantined memory. 512 pages (2 MiB) is well past the longest ranged
    /// flush, so a single unmap of that size is tag-wide as well and batching
    /// N unmaps into one costs no extra invalidation breadth. Charged with
    /// the pages of the unmapped mappings, never with the invalidation
    /// span: a span is at least one 512-page granule whenever the unmap
    /// emptied a page table, so charging it drained every such unmap at
    /// once and the batch never formed.
    const DRAIN_PAGES: u64 = 512;
    /// Range-list cap so the overlap probe stays O(small).
    const MAX_RANGES: usize = 64;

    fn overlaps(&self, lo: u64, hi: u64) -> bool {
        self.ranges.iter().any(|&(rlo, rhi)| lo < rhi && rlo < hi)
    }
}

impl core::fmt::Debug for DeferredFlush {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeferredFlush")
            .field("ranges", &self.ranges.len())
            .field("regions", &self.regions.len())
            .field("page_tables", &self.page_tables.len())
            .field("loose_frames", &self.loose_frames.len())
            .field("pages", &self.pages)
            .finish()
    }
}

/// Copy the explicit portion of one virtual-page window out of a sparse
/// backing prefix. Omitted trailing slots remain implicit demand-zero pages in
/// the returned fragment. Allocation failure is part of the VMA transaction's
/// ordinary error path: callers prepare every window before removing or
/// changing a live region.
fn try_backing_window(
    backing: &RegionBacking,
    first: usize,
    pages: usize,
) -> Result<RegionBacking, AddressSpaceError> {
    #[cfg(any(test, feature = "kernel-test"))]
    if FAIL_REGION_BACKING_WINDOW_AFTER
        .fetch_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |remaining| remaining.checked_sub(1),
        )
        .is_ok_and(|remaining| remaining == 1)
    {
        return Err(AddressSpaceError::AllocationFailed);
    }
    backing
        .try_window(first, pages)
        .map_err(|_| AddressSpaceError::AllocationFailed)
}

/// A partial-VMA replacement prepared while the source is still authoritative.
/// Backing metadata owns no frame references, so these copies can be discarded
/// on preflight failure without changing physical ownership. Publication first
/// removes `source_base`, then consumes the already-allocated fragments.
struct PreparedRegionSplit {
    source_base: u64,
    head: Option<Region>,
    middle: Region,
    tail: Option<Region>,
}

fn prepare_region_split(
    region: &Region,
    split_lo: u64,
    split_hi: u64,
    middle_perms: RegionPerms,
) -> Result<PreparedRegionSplit, AddressSpaceError> {
    let rb = region.base.as_u64();
    let re = rb.saturating_add(region.len);
    debug_assert!(rb <= split_lo && split_lo < split_hi && split_hi <= re);
    let perms = region.piece_perms();
    let middle_perms = RegionPerms(middle_perms.0 | perms.0 & RegionPerms::HAD_PAGES.0);
    let head_pages = ((split_lo - rb) >> 12) as usize;
    let middle_pages = ((split_hi - split_lo) >> 12) as usize;
    let tail_pages = ((re - split_hi) >> 12) as usize;
    let head = if head_pages == 0 {
        None
    } else {
        Some(Region {
            base: region.base,
            len: head_pages as u64 * 4096,
            perms,
            phys: try_backing_window(&region.phys, 0, head_pages)?,
        })
    };
    let middle = Region {
        base: VirtAddr::new(split_lo),
        len: middle_pages as u64 * 4096,
        perms: middle_perms,
        phys: try_backing_window(&region.phys, head_pages, middle_pages)?,
    };
    let tail = if tail_pages == 0 {
        None
    } else {
        Some(Region {
            base: VirtAddr::new(split_hi),
            len: tail_pages as u64 * 4096,
            perms,
            phys: try_backing_window(
                &region.phys,
                head_pages.saturating_add(middle_pages),
                tail_pages,
            )?,
        })
    };
    Ok(PreparedRegionSplit {
        source_base: rb,
        head,
        middle,
        tail,
    })
}

/// Proof that a particular VMA publication is still current.
///
/// The generation is intentionally opaque. Any structural replacement,
/// split, merge, or relocation invalidates old receipts, even when a peer
/// publishes an identical-looking range at the same address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MappingReceipt {
    address_space_id: u64,
    base: VirtAddr,
    len: u64,
    mapping_id: u64,
    shared: bool,
}

impl MappingReceipt {
    #[inline]
    pub const fn base(self) -> VirtAddr {
        self.base
    }

    #[inline]
    pub const fn len(self) -> u64 {
        self.len
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
}

/// A no-hint mmap interval chosen by [`AddressSpace::place_mmap_va`] and held
/// for one mapping attempt: every gap search in the address space treats it
/// as occupied until this drops. Publish the mapping at [`Self::base`] while
/// it is alive; dropping it after a failed attempt gives the interval back,
/// and after publication merely retires the hold the VMA now supersedes.
#[must_use = "dropping the placement releases its interval"]
#[derive(Debug)]
pub struct MmapPlacement<'a> {
    space: &'a AddressSpace,
    base: u64,
    end: u64,
}

impl MmapPlacement<'_> {
    /// Page-aligned base of the held interval.
    #[inline]
    pub const fn base(&self) -> u64 {
        self.base
    }
}

impl Drop for MmapPlacement<'_> {
    fn drop(&mut self) {
        let mut held = self.space.mmap_placements.lock();
        if let Some(index) = held.iter().position(|r| *r == (self.base, self.end)) {
            held.swap_remove(index);
        }
    }
}

/// Inline demand-claim slots of a new address space: one per CPU id that
/// exists (`cpu_id_bound`, Linux `nr_cpu_ids`), which bounds how many of
/// its faults can be in flight at once in the common case. Claims past them
/// go to the overflow map, so this is a fast-path size, not a capacity; it
/// is not `MAX_CPUS`, which at 1024 would cost every process 16 KiB.
fn inline_demand_claims() -> usize {
    narf_lib::smp::cpu_id_bound()
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct DemandClaimEntry {
    vaddr: u64,
    ticket: u64,
}

/// Allocation-free common-case ownership for concurrent demand faults in one
/// address space. Claims are not CPU-owned: a fault may migrate in future, and
/// nested fault contexts must not alias a per-CPU slot. The overflow map keeps
/// capacity exhaustion correct instead of turning it into an ownerless retry.
#[derive(Debug)]
struct DemandClaims {
    /// Distinguishes identical virtual addresses/tickets in different mms.
    wait_id: u64,
    /// Preallocated separately so this per-CPU-sized fast path does not make
    /// every by-value `AddressSpace` temporary consume another KiB of kernel
    /// stack. Fault handling still performs no allocation until overflow.
    inline: Box<[DemandClaimEntry]>,
    len: usize,
    overflow: BTreeMap<u64, u64>,
    next_ticket: u64,
}

impl DemandClaims {
    fn try_new() -> Result<Self, AddressSpaceError> {
        let slots = inline_demand_claims();
        let mut inline = Vec::new();
        inline
            .try_reserve_exact(slots)
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        inline.resize(
            slots,
            DemandClaimEntry {
                vaddr: 0,
                ticket: 0,
            },
        );
        Ok(Self {
            wait_id: demand_wait::new_id(),
            inline: inline.into_boxed_slice(),
            len: 0,
            overflow: BTreeMap::new(),
            next_ticket: 1,
        })
    }

    /// A valid-but-empty table that performs NO allocation. Used only as
    /// the throwaway placeholder [`RegionTable::empty_placeholder`] swaps
    /// into a dying address space during teardown: an empty boxed slice
    /// has no heap backing, so this never touches the allocator and is
    /// safe to construct in an atomic (IRQ-masked) context.
    fn empty_placeholder() -> Self {
        Self {
            wait_id: 0,
            inline: Vec::new().into_boxed_slice(),
            len: 0,
            overflow: BTreeMap::new(),
            next_ticket: 1,
        }
    }

    fn new() -> Self {
        Self::try_new().expect("allocate pre-sized demand-claim table")
    }

    fn get(&self, vaddr: u64) -> Option<u64> {
        self.inline[..self.len]
            .iter()
            .find_map(|entry| (entry.vaddr == vaddr).then_some(entry.ticket))
            .or_else(|| self.overflow.get(&vaddr).copied())
    }

    fn insert_new(&mut self, vaddr: u64) -> Result<u64, AddressSpaceError> {
        debug_assert!(self.get(vaddr).is_none());
        let ticket = self.next_ticket;
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or(AddressSpaceError::OutOfRange)?;
        if self.len < self.inline.len() {
            self.inline[self.len] = DemandClaimEntry { vaddr, ticket };
            self.len += 1;
        } else {
            self.overflow.insert(vaddr, ticket);
        }
        Ok(ticket)
    }

    fn remove(&mut self, vaddr: u64) -> Option<u64> {
        let removed = if let Some(index) = self.inline[..self.len]
            .iter()
            .position(|entry| entry.vaddr == vaddr)
        {
            let ticket = self.inline[index].ticket;
            self.len -= 1;
            self.inline[index] = self.inline[self.len];
            self.inline[self.len] = DemandClaimEntry::default();
            Some(ticket)
        } else {
            self.overflow.remove(&vaddr)
        };
        if let Some(ticket) = removed {
            demand_wait::notify(self.wait_id, vaddr, ticket);
        }
        removed
    }

    fn retain_outside(&mut self, lo: u64, hi: u64) {
        let mut index = 0;
        while index < self.len {
            let vaddr = self.inline[index].vaddr;
            if vaddr >= lo && vaddr < hi {
                let ticket = self.inline[index].ticket;
                self.len -= 1;
                self.inline[index] = self.inline[self.len];
                self.inline[self.len] = DemandClaimEntry::default();
                demand_wait::notify(self.wait_id, vaddr, ticket);
            } else {
                index += 1;
            }
        }
        self.overflow.retain(|&vaddr, &mut ticket| {
            if vaddr < lo || vaddr >= hi {
                true
            } else {
                demand_wait::notify(self.wait_id, vaddr, ticket);
                false
            }
        });
    }
}

impl Clone for DemandClaims {
    fn clone(&self) -> Self {
        Self {
            wait_id: demand_wait::new_id(),
            inline: self.inline.clone(),
            len: self.len,
            overflow: self.overflow.clone(),
            next_ticket: self.next_ticket,
        }
    }
}

impl Default for DemandClaims {
    fn default() -> Self {
        Self::new()
    }
}

/// Ordered base-page VMA index.
///
/// The virtual base is stored both as the tree key and in [`Region`] because
/// `Region` is part of the public snapshot/interface shape. All structural
/// mutation goes through this wrapper so those values cannot diverge. The
/// tree replaces the previous sorted `Vec`: lookup and random `MAP_FIXED`
/// insertion are O(log VMA), while ordered iteration remains linear.
#[derive(Debug)]
struct RegionTable {
    by_base: RegionIndex<RegionEntry>,
    /// Opaque publication generation for the VMA currently rooted at each
    /// base. A syscall may leave the VMA transaction only by carrying the
    /// matching receipt; replacement/splitting assigns a fresh generation so
    /// stale materialize or rollback work cannot act on a peer's mapping.
    next_mapping_id: u64,
    /// Default locking mode for subsequently-created ordinary VMAs.
    future_lock: FutureLockPolicy,
    /// Page-scoped demand-fault ownership.  The thread holding a ticket may
    /// drop the region lock while it allocates/zeros anonymous backing or
    /// calls into a demand-pageable file.  Structural VMA removal cancels
    /// every ticket in the removed region before a replacement can appear.
    demand_pages: DemandClaims,
    /// Page-scoped COW-copy ownership. The owner pins the source frame before
    /// dropping the region lock, so unrelated write faults can copy in
    /// parallel without letting VMA teardown recycle either source.
    cow_pages: BTreeMap<u64, u64>,
    /// Per-page swap ownership transitions, keyed by page-aligned user VA.
    /// Kept under the same lock as `Region::phys` so the two authorities can
    /// never disagree at a visible transaction boundary.
    swap_pages: BTreeMap<u64, SwapPageState>,
    /// How many of these could not be read when their area went away
    /// ([`crate::swap::POISONED`]).
    swap_poisoned: usize,
    /// The user pages carrying an `MADV_GUARD_INSTALL` marker — the
    /// analogue of Linux's guard PTE marker. A guarded page has no backing
    /// (private) or no leaf (shared) and every fault on it is `GuardPage`.
    /// Keyed by VA like `swap_pages`, but unlike swap it cannot make the
    /// structural paths refuse: fork copies markers, mremap moves them and
    /// munmap drops them, exactly as Linux treats the PTE markers. Splits,
    /// merges, mprotect and MADV_DONTNEED keep VAs, so they leave it alone.
    guard_pages: GuardRanges,
    /// Maintained Linux mm-counters (total_vm/locked_vm/data_vm/RSS). See
    /// [`RegionAcct`] for the maintenance contract. Replaces the former lazy
    /// `mapped_bytes_cache`: the cache was invalidated by every mutation, so
    /// a mutate-then-read pattern (the stress-ng --mlock loop, one mmap+mlock
    /// then one /proc status read per bogo op) recomputed an O(regions) walk
    /// per op — quadratic as the table grew.
    acct: RegionAcct,
    /// What of `vm_committed_as` the mappings hold: `acct.account_bytes`, but
    /// between [`Self::enough_memory`] and [`Self::settle_commit`]. It goes with
    /// the table.
    commit: Committed,
    /// While a mapping takes the place of others: what [`Self::commit`] is to hold
    /// once it is there, and does not go below in between; else 0
    /// ([`AddressSpace::hold_commit_for`]).
    commit_floor: u64,
    /// The program goes and its mappings hold nothing of `vm_committed_as` any more
    /// ([`AddressSpace::count_committed`]).
    commit_given_up: bool,
    /// Counts the calls that may change a VMA or the table's topology.
    changes: Cell<u64>,
    /// For the check against `vm.max_map_count` ([`map_count`]).
    settled: map_count::Settled,
    /// Next virtual page examined by anonymous CLOCK reclaim.
    ///
    /// Reclaim must rotate through the address space instead of restarting at
    /// its first VMA on every wake.  Once an early prefix has been swapped,
    /// repeatedly walking those zero slots makes sustained pressure quadratic
    /// in RSS and can prevent a faulting process from reaching its timeout or
    /// the OOM path.  The cursor is protected by the region-table lock and is
    /// only an approximate policy hint: VMA mutations may leave it in a hole,
    /// which the ordered scan handles by seeking to the next region.
    #[cfg(target_arch = "x86_64")]
    anon_reclaim_cursor: Cell<u64>,
    /// The same for the pages that other address spaces share (`swap_shared`).
    #[cfg(target_arch = "x86_64")]
    shared_reclaim_cursor: Cell<u64>,
    /// Pages may be left that `MADV_FREE` gave up. Without it a pass of reclaim need
    /// not look for them in all of the address space.
    #[cfg(target_arch = "x86_64")]
    lazyfree: Cell<bool>,
    /// For each mapping that had a page read back from swap, by its base, what
    /// [`crate::swap_cache::addresses_around`] remembers (`vma->swap_readahead_info`).
    #[cfg(target_arch = "x86_64")]
    swap_readahead: BTreeMap<u64, u64>,
}

#[derive(Debug)]
struct RegionEntry {
    region: Region,
    mapping_id: u64,
    /// `vm_area_alloc`: who made or split the mapping is charged for it.
    _memory: crate::KernelCharge,
}

impl RegionEntry {
    /// The caller holds the locks of the address space, and had room made before
    /// ([`VMA_BYTES`]).
    #[inline]
    fn new(region: Region, mapping_id: u64) -> Self {
        Self {
            region,
            mapping_id,
            _memory: crate::KernelCharge::current_anyway(VMA_BYTES),
        }
    }
}

/// What a memory cgroup is charged for each mapping. `mmap` and `mremap` have as much ready
/// before they take a lock ([`crate::kmem::charge_first`]).
pub const VMA_BYTES: u64 = core::mem::size_of::<RegionEntry>() as u64;

/// Maintained Linux mm-counter equivalents (`mm->total_vm`, `locked_vm`,
/// `data_vm`, and the RSS counter). Every region insert/remove and every
/// in-place mutation of a region's `len`, `perms`, or backing adjusts these,
/// so `/proc` status/stat/statm renders and RLIMIT admission checks are O(1)
/// instead of a full table walk. stress-ng --mlock reads /proc/self/status
/// after every mlock while growing the table by ~4 regions per op — the walk
/// made that quadratic (measured 103→768 µs/op over 8k ops; Linux is flat).
///
/// Maintenance contract: regions enter and leave the table ONLY through
/// `insert_reserved`/`push_sorted_reserved`/`remove` (splits and punches
/// detach, mutate, reinsert — automatic). The residual in-place mutation
/// sites (brk tail growth, mremap in-place resize, anonymous coalescing,
/// mlockall/munlockall sweeps, whole-region perms changes, and the
/// 0↔frame backing-slot writes) each apply their own delta; the
/// kernel-test recount assert (`debug_recount_acct`) pins the invariant.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct RegionAcct {
    /// Sum of every region's `len` (Linux `mm->total_vm`, in bytes).
    mapped_bytes: u64,
    /// Bytes in LOCKED regions, excluding LOCK_EXEMPT
    /// (Linux `mm->locked_vm`, in bytes).
    locked_bytes: u64,
    /// Bytes in writable, non-executable regions (Linux `mm->data_vm`).
    wnx_bytes: u64,
    /// Count of nonzero backing slots (Linux RSS).
    resident_pages: u64,
    /// Resident externally owned RAM (file cache/shmem), not private COW
    /// sharers or device PFNs. Linux statm's FILEPAGES + SHMEMPAGES.
    shared_resident_pages: u64,
    /// Those of them that are shmem: Linux's SHMEMPAGES alone.
    shmem_resident_pages: u64,
    /// Linux data_vm + stack_vm: private writable mappings and stacks.
    data_stack_bytes: u64,
    /// Linux `mm->stack_vm`, in bytes.
    stack_bytes: u64,
    /// Linux `mm->exec_vm`, in bytes.
    exec_bytes: u64,
    /// Bytes in ACCOUNT regions, which count in `vm_committed_as`.
    account_bytes: u64,
    /// Linux `mm->hiwater_rss`: the most `resident_pages` has been, noted
    /// before it goes down.
    peak_resident_pages: u64,
    /// Linux `mm->hiwater_vm`, the same for `mapped_bytes`.
    peak_mapped_bytes: u64,
}

/// Nonzero backing slots in a phys list — a region's resident-page count.
#[inline]
fn resident_count(phys: &RegionBacking) -> u64 {
    phys.indexed().filter(|(_, phys)| phys.raw() != 0).count() as u64
}

/// A fresh private copy of a pinned page for a fork child. The copy is a
/// snapshot: concurrent DMA into the pinned page after this point is the
/// parent's, exactly as Linux's copy_present_page.
fn copy_pinned_for_child(source: PhysAddr) -> Result<PhysAddr, AddressSpaceError> {
    // Under the region lock, so it cannot wait as `copy_present_page` does. Pinned
    // pages are few: what is missing comes from the kernel's reserve.
    let frame = crate::frame::alloc_user_frame_urgent()
        .or_else(|_| crate::frame::alloc_frame())
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    let copy = frame.start_address();
    // SAFETY: both frames are resident RAM reached through the kernel map; the
    // source is retained by its pin and the destination is exclusively ours.
    unsafe {
        core::ptr::copy_nonoverlapping(
            source.kernel_ptr::<u8>(),
            copy.kernel_mut_ptr::<u8>(),
            crate::frame::PAGE_SIZE as usize,
        );
    }
    Ok(copy)
}

fn rollback_backing_retain(phys: &RegionBacking, end: usize) {
    for (_, slots) in phys.chunks(0, end) {
        crate::frame::cow::rollback_inc_ref_batch(slots);
    }
}

impl RegionAcct {
    fn shared_resident_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::SHARED)
            && (!perms.contains(RegionPerms::LOCK_EXEMPT)
                || perms.contains(RegionPerms::PINNABLE_RAM)
                || perms.contains(RegionPerms::BPF_RAM))
    }

    fn data_stack_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::STACK_SEGMENT)
            || (perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::SHARED))
    }

    fn add_resident(&mut self, perms: RegionPerms, pages: u64) {
        self.resident_pages = self.resident_pages.saturating_add(pages);
        if Self::shared_resident_accountable(perms) {
            self.shared_resident_pages = self.shared_resident_pages.saturating_add(pages);
            if Self::is_shmem(perms) {
                self.shmem_resident_pages = self.shmem_resident_pages.saturating_add(pages);
            }
        }
    }

    fn sub_resident(&mut self, perms: RegionPerms, pages: u64) {
        self.note_peak();
        self.resident_pages = self.resident_pages.saturating_sub(pages);
        if Self::shared_resident_accountable(perms) {
            self.shared_resident_pages = self.shared_resident_pages.saturating_sub(pages);
            if Self::is_shmem(perms) {
                self.shmem_resident_pages = self.shmem_resident_pages.saturating_sub(pages);
            }
        }
    }

    /// `update_hiwater_rss`.
    #[inline]
    fn note_peak(&mut self) {
        self.peak_resident_pages = self.peak_resident_pages.max(self.resident_pages);
    }

    /// `get_mm_hiwater_rss`.
    #[inline]
    fn peak(&self) -> u64 {
        self.peak_resident_pages.max(self.resident_pages)
    }

    /// `reset_mm_hiwater_rss`.
    fn reset_peak(&mut self) {
        self.peak_resident_pages = self.resident_pages;
    }

    /// `vma_is_shmem`.
    fn is_shmem(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::SHMEM) || perms.contains(RegionPerms::SYSV_SHM)
    }

    /// `is_stack_mapping`.
    #[inline]
    fn stack_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::STACK_SEGMENT)
    }

    /// `is_exec_mapping`.
    #[inline]
    fn exec_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::EXEC)
            && !perms.contains(RegionPerms::WRITE)
            && !perms.contains(RegionPerms::STACK_SEGMENT)
    }

    /// A mapping changed its permissions: `add` is what the new ones count for
    /// and `sub` what the old ones did.
    fn exchange(&mut self, add: &Self, sub: &Self) {
        for (field, add, sub) in [
            (&mut self.mapped_bytes, add.mapped_bytes, sub.mapped_bytes),
            (&mut self.locked_bytes, add.locked_bytes, sub.locked_bytes),
            (&mut self.wnx_bytes, add.wnx_bytes, sub.wnx_bytes),
            (
                &mut self.data_stack_bytes,
                add.data_stack_bytes,
                sub.data_stack_bytes,
            ),
            (&mut self.stack_bytes, add.stack_bytes, sub.stack_bytes),
            (&mut self.exec_bytes, add.exec_bytes, sub.exec_bytes),
            (
                &mut self.account_bytes,
                add.account_bytes,
                sub.account_bytes,
            ),
            (
                &mut self.shared_resident_pages,
                add.shared_resident_pages,
                sub.shared_resident_pages,
            ),
            (
                &mut self.shmem_resident_pages,
                add.shmem_resident_pages,
                sub.shmem_resident_pages,
            ),
        ] {
            *field = field.saturating_add(add).saturating_sub(sub);
        }
    }

    #[inline]
    fn locked_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::LOCKED) && !perms.contains(RegionPerms::LOCK_EXEMPT)
    }

    #[inline]
    fn wnx_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::EXEC)
    }

    /// Add the len/perms-derived contribution (everything except resident).
    #[inline]
    fn add_flat(&mut self, perms: RegionPerms, len: u64) {
        self.mapped_bytes = self.mapped_bytes.saturating_add(len);
        if Self::locked_accountable(perms) {
            self.locked_bytes = self.locked_bytes.saturating_add(len);
        }
        if Self::wnx_accountable(perms) {
            self.wnx_bytes = self.wnx_bytes.saturating_add(len);
        }
        if Self::data_stack_accountable(perms) {
            self.data_stack_bytes = self.data_stack_bytes.saturating_add(len);
        }
        if Self::stack_accountable(perms) {
            self.stack_bytes = self.stack_bytes.saturating_add(len);
        }
        if Self::exec_accountable(perms) {
            self.exec_bytes = self.exec_bytes.saturating_add(len);
        }
        if perms.contains(RegionPerms::ACCOUNT) {
            self.account_bytes = self.account_bytes.saturating_add(len);
        }
    }

    #[inline]
    fn sub_flat(&mut self, perms: RegionPerms, len: u64) {
        // `update_hiwater_vm`.
        self.peak_mapped_bytes = self.peak_mapped_bytes.max(self.mapped_bytes);
        self.mapped_bytes = self.mapped_bytes.saturating_sub(len);
        if Self::locked_accountable(perms) {
            self.locked_bytes = self.locked_bytes.saturating_sub(len);
        }
        if Self::wnx_accountable(perms) {
            self.wnx_bytes = self.wnx_bytes.saturating_sub(len);
        }
        if Self::data_stack_accountable(perms) {
            self.data_stack_bytes = self.data_stack_bytes.saturating_sub(len);
        }
        if Self::stack_accountable(perms) {
            self.stack_bytes = self.stack_bytes.saturating_sub(len);
        }
        if Self::exec_accountable(perms) {
            self.exec_bytes = self.exec_bytes.saturating_sub(len);
        }
        if perms.contains(RegionPerms::ACCOUNT) {
            self.account_bytes = self.account_bytes.saturating_sub(len);
        }
    }

    #[inline]
    fn add_region(&mut self, region: &Region) {
        self.add_flat(region.perms, region.len);
        self.add_resident(region.perms, resident_count(&region.phys));
    }

    #[inline]
    fn sub_region(&mut self, region: &Region) {
        self.sub_flat(region.perms, region.len);
        self.sub_resident(region.perms, resident_count(&region.phys));
    }
}

impl Default for RegionTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
enum SwapPageState {
    /// A swap-out batch holds the page; the region still owns `phys`. Its
    /// leaf may already be a committed swap entry whose backend write is in
    /// flight, so a fault waits (retries) until the batch publishes
    /// `Swapped` or restores the leaf, and the VMA operations
    /// (munmap, mprotect, MADV_DONTNEED, mremap, fork) wait for the batch
    /// before they start (see `vma_lock`); migration, `remap_page` and the
    /// OOM reaper refuse the page. `refused` is set when a pin or a kernel
    /// write reaches `phys` through this metadata after the batch selected
    /// the page: the snapshot may predate it, so publication keeps the page
    /// resident.
    Evicting { phys: PhysAddr, refused: bool },
    /// PTE owns a swap slot and the corresponding `Region::phys` entry is 0.
    Swapped,
    /// Backend read is in progress; another fault should retry.
    Loading,
}

impl RegionTable {
    fn try_new() -> Result<Self, AddressSpaceError> {
        Ok(Self {
            by_base: RegionIndex::new(),
            next_mapping_id: 1,
            future_lock: FutureLockPolicy::None,
            demand_pages: DemandClaims::try_new()?,
            cow_pages: BTreeMap::new(),
            swap_pages: BTreeMap::new(),
            swap_poisoned: 0,
            guard_pages: GuardRanges::new(),
            acct: RegionAcct::default(),
            commit: Committed::new(),
            commit_floor: 0,
            commit_given_up: false,
            changes: Cell::new(0),
            settled: map_count::Settled::default(),
            #[cfg(target_arch = "x86_64")]
            anon_reclaim_cursor: Cell::new(0),
            #[cfg(target_arch = "x86_64")]
            shared_reclaim_cursor: Cell::new(0),
            #[cfg(target_arch = "x86_64")]
            lazyfree: Cell::new(false),
            #[cfg(target_arch = "x86_64")]
            swap_readahead: BTreeMap::new(),
        })
    }

    fn new() -> Self {
        Self::try_new().expect("allocate pre-sized address-space metadata")
    }

    /// Made here for every address space, so that all these locks are of one class
    /// for the checker of lock orders: `with_revoked_shared_frames` holds many.
    fn into_lock(self) -> IrqSafeSpinLock<Self> {
        IrqSafeSpinLock::new(self)
    }

    /// A valid-but-empty table that performs NO allocation — every field
    /// is either a zero-capacity collection or a plain scalar. Teardown
    /// ([`AddressSpace::drop`]) swaps this in for the real table under the
    /// `regions` `IrqSafeSpinLock`; because that guard masks IRQs, the
    /// global allocator would be forced onto its magazine-only atomic path
    /// there, which returns null once the per-CPU magazine drains under a
    /// concurrent fork/exit storm. `RegionTable::default()`'s pre-sized
    /// `DemandClaims` allocation did exactly that and panicked an otherwise
    /// healthy kernel (gigabytes free) at `address_space.rs` teardown.
    /// Replacing with this allocation-free placeholder keeps `drop`
    /// allocation-free. See [`DemandClaims::empty_placeholder`].
    fn empty_placeholder() -> Self {
        Self {
            by_base: RegionIndex::new(),
            next_mapping_id: 1,
            future_lock: FutureLockPolicy::None,
            demand_pages: DemandClaims::empty_placeholder(),
            cow_pages: BTreeMap::new(),
            swap_pages: BTreeMap::new(),
            swap_poisoned: 0,
            guard_pages: GuardRanges::new(),
            acct: RegionAcct::default(),
            commit: Committed::new(),
            commit_floor: 0,
            commit_given_up: false,
            changes: Cell::new(0),
            settled: map_count::Settled::default(),
            #[cfg(target_arch = "x86_64")]
            anon_reclaim_cursor: Cell::new(0),
            #[cfg(target_arch = "x86_64")]
            shared_reclaim_cursor: Cell::new(0),
            #[cfg(target_arch = "x86_64")]
            lazyfree: Cell::new(false),
            #[cfg(target_arch = "x86_64")]
            swap_readahead: BTreeMap::new(),
        }
    }

    #[inline]
    fn invalidate_region_caches(&self) {
        self.changes.set(self.changes.get().wrapping_add(1));
    }

    /// Make an in-flight swap-out keep the page at `va`. Called, under this
    /// lock, by every path that reaches a page's frame through `Region::phys`
    /// to pin it or to write it through the kernel alias: while the page is
    /// `Evicting` its leaf no longer maps the frame, the backend snapshot may
    /// already be taken, and the batch would otherwise free the frame with
    /// the pinned view or the store still in it. A no-op for any other state
    /// (aarch64 never has a swap record).
    #[inline]
    fn refuse_swap_out(&mut self, va: u64) {
        if let Some(SwapPageState::Evicting { refused, .. }) = self.swap_pages.get_mut(&va) {
            *refused = true;
        }
    }

    /// Whether a swap batch holds a page of `[lo, hi)`. A VMA operation sees
    /// one only if its caller did not wait for the batches in flight
    /// ([`AddressSpace::quiesce_swap`]), and then refuses the range.
    fn swap_in_transit(&self, lo: u64, hi: u64) -> bool {
        self.swap_pages.range(lo..hi).any(|(_, state)| {
            matches!(
                state,
                SwapPageState::Evicting { .. } | SwapPageState::Loading
            )
        })
    }

    /// Test invariant: recompute [`RegionAcct`] from a full walk. Any
    /// divergence from the maintained counters means an in-place mutation
    /// site is missing its accounting delta.
    #[allow(dead_code)]
    fn debug_recount_acct(&self) -> RegionAcct {
        let mut acct = RegionAcct {
            // History, which no walk can tell.
            peak_resident_pages: self.acct.peak_resident_pages,
            peak_mapped_bytes: self.acct.peak_mapped_bytes,
            ..RegionAcct::default()
        };
        for region in self.iter() {
            acct.add_region(region);
        }
        acct
    }

    #[inline]
    fn len(&self) -> usize {
        self.by_base.len()
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &Region> + '_ {
        self.by_base.iter().map(|(_, entry)| &entry.region)
    }

    fn for_each_mut(&mut self, mut visit: impl FnMut(&mut Region)) {
        self.invalidate_region_caches();
        self.by_base.for_each_mut(|entry| visit(&mut entry.region));
    }

    #[inline]
    fn get(&self, base: u64) -> Option<&Region> {
        self.by_base.get(base).map(|entry| &entry.region)
    }

    #[inline]
    fn get_mut(&mut self, base: u64) -> Option<&mut Region> {
        self.invalidate_region_caches();
        self.by_base.get_mut(base).map(|entry| &mut entry.region)
    }

    #[inline]
    fn predecessor(&self, base: u64) -> Option<&Region> {
        self.by_base
            .predecessor(base)
            .map(|(_, entry)| &entry.region)
    }

    #[inline]
    fn successor(&self, base: u64) -> Option<&Region> {
        self.by_base
            .successor_or_equal(base)
            .map(|(_, entry)| &entry.region)
    }

    fn containing(&self, address: u64) -> Option<&Region> {
        self.by_base
            .predecessor_or_equal(address)
            .map(|(_, entry)| &entry.region)
            .filter(|region| address < region.base.as_u64().saturating_add(region.len))
    }

    /// Mutable lookup for changes to physical backing only. Callers must not
    /// alter the region's base, length, or permissions: those fields feed the
    /// VMA accounting caches and require a structural mutable accessor.
    fn containing_backing_mut(&mut self, address: u64) -> Option<&mut Region> {
        let base = self.by_base.predecessor_or_equal(address)?.0;
        let region = &mut self.by_base.get_mut(base)?.region;
        (address < region.base.as_u64().saturating_add(region.len)).then_some(region)
    }

    /// Find the first eligible resident private page at or after `start`.
    ///
    /// The old iterator pipeline visited every page in every VMA and selected
    /// the minimum qualifying address. Since VMAs and their backing vectors
    /// are already ordered, seek to the containing/successor VMA and stop at
    /// the first resident slot instead. This bounds the IRQ-disabled timer
    /// path by the forward distance from its persistent scan cursor.
    fn next_numa_hint_candidate(&self, start: u64) -> Option<VirtAddr> {
        let first_base = self
            .by_base
            .predecessor_or_equal(start)
            .filter(|(_, entry)| {
                start < entry.region.base.as_u64().saturating_add(entry.region.len)
            })
            .map_or(start, |(base, _)| base);

        for (_, entry) in self.by_base.range(first_base, u64::MAX) {
            let region = &entry.region;
            if region.perms.contains(RegionPerms::SHARED)
                || region.perms.contains(RegionPerms::LOCKED)
                || region.perms.prot_only().0 == 0
            {
                continue;
            }
            let rb = region.base.as_u64();
            let first_index = if start > rb {
                ((start - rb) >> 12) as usize
            } else {
                0
            };
            let Some((index, _)) = region
                .phys
                .indexed_range(first_index, region.phys.len())
                .find(|(_, phys)| phys.raw() != 0)
            else {
                continue;
            };
            return Some(VirtAddr::new(rb + (index as u64) * 4096));
        }
        None
    }

    /// Find the first lazy page in an eagerly locked ordinary VMA at or after
    /// `start`. Seek directly into the ordered VMA index so a population pass
    /// is O(log VMAs + visited pages), not a restart from the first VMA for
    /// every page it backs.
    fn next_eager_unbacked(&self, start: u64, hi: u64) -> Option<u64> {
        let first_base = self
            .by_base
            .predecessor_or_equal(start)
            .filter(|(_, entry)| {
                start < entry.region.base.as_u64().saturating_add(entry.region.len)
            })
            .map_or(start, |(base, _)| base);

        for (_, entry) in self.by_base.range(first_base, hi) {
            let region = &entry.region;
            if !region.perms.contains(RegionPerms::LOCKED)
                || region.perms.contains(RegionPerms::LOCK_ONFAULT)
                || region.perms.contains(RegionPerms::LOCK_EXEMPT)
                || region.perms.prot_only().0 == 0
            {
                continue;
            }
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len).min(hi);
            let page = start.max(rb);
            if page >= re {
                continue;
            }
            let first = ((page - rb) >> 12) as usize;
            let count = ((re - page) >> 12) as usize;
            // A demand-paged region's phys list may be SHORTER than its page
            // count; a page past the materialized prefix is unbacked (demand-zero)
            // exactly like an in-range `phys[i] == 0`. `phys.get(i)` treats both
            // uniformly (and can't panic on `first > phys.len()`).
            // A guard page is never populated: Linux's populate walk faults it
            // (VM_FAULT_SIGSEGV) and ignores the error, so mlock/MAP_POPULATE
            // step over it.
            if let Some(i) = (first..first + count).find(|&i| {
                region.phys.get(i).is_none_or(|p| p.raw() == 0)
                    && !self.guard_pages.contains(rb + (i as u64) * 4096)
            }) {
                return Some(page + ((i - first) as u64) * 4096);
            }
        }
        None
    }

    /// Drop the guard markers in `[lo, hi)` — the range stopped being
    /// mapped (munmap, MAP_FIXED replacement, an mremap source or a
    /// truncated tail), which takes Linux's PTE markers with it.
    fn drop_guards(&mut self, lo: u64, hi: u64) {
        self.guard_pages.remove(lo, hi);
    }

    /// Move the guard markers of `[lo, hi)` by `new_lo - lo` (mremap moves
    /// the PTE markers with the pages).
    fn move_guards(&mut self, lo: u64, hi: u64, new_lo: u64) {
        if lo >= hi || self.guard_pages.is_empty() {
            return;
        }
        for (start, end) in self.guard_pages.take(lo, hi) {
            self.guard_pages
                .insert(start - lo + new_lo, end - lo + new_lo);
        }
    }

    fn try_reserve_nodes(&mut self, additional: usize) -> Result<(), AddressSpaceError> {
        self.by_base
            .try_reserve_nodes(additional)
            .map_err(|_| AddressSpaceError::AllocationFailed)
    }

    fn insert(&mut self, region: Region) -> Result<Option<Region>, AddressSpaceError> {
        let base = region.base.as_u64();
        if self.by_base.get(base).is_none() {
            self.try_reserve_nodes(1)?;
        }
        Ok(self.insert_reserved(region))
    }

    fn insert_reserved(&mut self, region: Region) -> Option<Region> {
        self.invalidate_region_caches();
        self.acct.add_region(&region);
        let base = region.base.as_u64();
        let id = self.next_mapping_id;
        self.next_mapping_id = self
            .next_mapping_id
            .checked_add(1)
            .expect("VMA publication generation exhausted");
        let replaced = self
            .by_base
            .insert_reserved(base, RegionEntry::new(region, id))
            .map(|entry| entry.region);
        if let Some(replaced) = &replaced {
            self.acct.sub_region(replaced);
        }
        replaced
    }

    fn push_sorted_reserved(&mut self, region: Region) {
        self.invalidate_region_caches();
        self.acct.add_region(&region);
        let base = region.base.as_u64();
        let id = self.next_mapping_id;
        self.next_mapping_id = self
            .next_mapping_id
            .checked_add(1)
            .expect("VMA publication generation exhausted");
        self.by_base
            .push_sorted_reserved(base, RegionEntry::new(region, id));
    }

    fn finish_sorted_build(&mut self) {
        self.by_base.finish_sorted_build();
    }

    #[inline]
    fn remove(&mut self, base: u64) -> Option<Region> {
        self.invalidate_region_caches();
        let region = self.by_base.remove(base)?.region;
        self.acct.sub_region(&region);
        let end = region.base.as_u64().saturating_add(region.len);
        self.demand_pages.retain_outside(region.base.as_u64(), end);
        self.cow_pages
            .retain(|&vaddr, _| vaddr < region.base.as_u64() || vaddr >= end);
        Some(region)
    }

    #[inline]
    fn mapping_id(&self, base: u64) -> Option<u64> {
        self.by_base.get(base).map(|entry| entry.mapping_id)
    }

    /// Whether the anonymous mapping at `base` never had a page: it needs none as
    /// long as it is not writable (`mprotect_fixup`, "!vma->anon_vma").
    fn is_untouched(&self, base: u64) -> bool {
        self.get(base).is_some_and(|region| {
            let end = base.saturating_add(region.len);
            !region.perms.contains(RegionPerms::FILE_DEMAND)
                && !region.perms.contains(RegionPerms::HAD_PAGES)
                && region.phys.indexed().all(|(_, phys)| phys.raw() == 0)
                && self.swap_pages.range(base..end).next().is_none()
        })
    }

    /// Assign a fresh publication generation and cancel every deferred page
    /// claim for an existing VMA whose backing identity changed in place.
    fn invalidate_mapping(&mut self, base: u64) {
        let end = base.saturating_add(
            self.by_base
                .get(base)
                .expect("cannot invalidate a missing VMA")
                .region
                .len,
        );
        let id = self.next_mapping_id;
        self.next_mapping_id = self
            .next_mapping_id
            .checked_add(1)
            .expect("VMA publication generation exhausted");
        self.by_base
            .get_mut(base)
            .expect("cannot invalidate a missing VMA")
            .mapping_id = id;
        self.demand_pages.retain_outside(base, end);
        self.cow_pages
            .retain(|&vaddr, _| vaddr < base || vaddr >= end);
    }

    #[inline]
    fn anonymous_merge_compatible(first: RegionPerms, second: RegionPerms) -> bool {
        let special = RegionPerms::SHARED.0
            | RegionPerms::FILE_DEMAND.0
            | RegionPerms::BRK_HEAP.0
            | RegionPerms::LOCK_EXEMPT.0
            | RegionPerms::STACK_SEGMENT.0;
        // Linux VM_IGNORE_MERGE has VM_SOFTDIRTY too, and one without an anon rmap
        // joins one that has it.
        let ignored = RegionPerms::COW.0 | RegionPerms::SOFT_CLEAN.0 | RegionPerms::HAD_PAGES.0;
        first.contains(RegionPerms::ANON_MERGEABLE)
            && second.contains(RegionPerms::ANON_MERGEABLE)
            && first.0 & special == 0
            && second.0 & special == 0
            && first.0 & !ignored == second.0 & !ignored
    }

    /// Best-effort metadata coalescing around a freshly inserted private
    /// anonymous VMA. No mapping fails merely because growing the destination
    /// backing vector cannot reserve memory; in that case the adjacent VMAs
    /// remain separate and semantically equivalent.
    fn coalesce_anonymous_around(&mut self, base: u64) {
        let Some(current) = self.get(base) else {
            return;
        };
        let current_end = current.base.as_u64().saturating_add(current.len);
        let current_perms = current.perms;
        if !current_perms.contains(RegionPerms::ANON_MERGEABLE) {
            return;
        }

        let predecessor_base = self
            .by_base
            .predecessor(base)
            .filter(|(_, entry)| {
                entry.region.base.as_u64().saturating_add(entry.region.len) == base
                    && Self::anonymous_merge_compatible(entry.region.perms, current_perms)
            })
            .map(|(predecessor_base, _)| predecessor_base);
        let successor_base = self.get(current_end).and_then(|successor| {
            Self::anonymous_merge_compatible(current_perms, successor.perms).then_some(current_end)
        });
        if predecessor_base.is_none() && successor_base.is_none() {
            return;
        }

        // Preserve the existing merge policy: only neighbours whose logical
        // prefixes cover the full VMA are eligible. This does not imply every
        // page is resident; zero-filled logical prefixes remain mergeable.
        // Backing allocation and copying below depend only on stored blocks.
        let sparse = |region: &Region| region.phys.len() != (region.len >> 12) as usize;
        if sparse(current)
            || predecessor_base
                .and_then(|predecessor_base| self.get(predecessor_base))
                .is_some_and(sparse)
            || successor_base
                .and_then(|successor_base| self.get(successor_base))
                .is_some_and(sparse)
        {
            return;
        }

        // Appended blocks may straddle a destination block boundary. Reserve
        // twice the sources' allocated slots before removing either VMA; gaps
        // and fully lazy prefixes consume no metadata capacity.
        let page_count = |len: u64| (len >> 12) as usize;
        let destination_base = predecessor_base.unwrap_or(base);
        let current_slots = if predecessor_base.is_some() {
            current.phys.allocated_slots()
        } else {
            0
        };
        let successor_slots = successor_base
            .and_then(|key| self.get(key))
            .map_or(0, |r| r.phys.allocated_slots());
        let Some(additional_entries) = current_slots
            .checked_add(successor_slots)
            .and_then(|slots| slots.checked_mul(2))
        else {
            return;
        };
        if self
            .get_mut(destination_base)
            .expect("anonymous merge destination disappeared")
            .phys
            .try_reserve(additional_entries)
            .is_err()
        {
            return;
        }

        let mut current = predecessor_base.map(|_| {
            self.remove(base)
                .expect("fresh anonymous merge source disappeared")
        });
        let mut successor = successor_base.map(|successor_base| {
            self.remove(successor_base)
                .expect("anonymous merge successor disappeared")
        });
        // The sources' contributions were subtracted when `remove` detached
        // them; absorbing transfers their length and backing into the
        // (in-table) destination, so re-add them here. The merge-compatibility
        // gate guarantees identical accountable perms (COW aside, which does
        // not affect any counter).
        if let Some(source) = current.as_ref() {
            self.acct.add_region(source);
        }
        if let Some(source) = successor.as_ref() {
            self.acct.add_region(source);
        }
        let destination = self
            .get_mut(destination_base)
            .expect("anonymous merge destination disappeared after source removal");
        let absorb = |destination: &mut Region, source: &mut Region| {
            debug_assert_eq!(
                destination.base.as_u64().saturating_add(destination.len),
                source.base.as_u64()
            );
            if !source.phys.is_empty() {
                // Zero-pad a short destination prefix to its page count so
                // the appended source entries keep their virtual offsets.
                // The reservation above covers this growth, so neither the
                // resize nor the append can allocate here.
                let destination_pages = page_count(destination.len);
                if destination.phys.len() < destination_pages {
                    destination.phys.resize(destination_pages, PhysAddr::new(0));
                }
                destination.phys.append(&mut source.phys);
            }
            destination.len = destination.len.saturating_add(source.len);
            destination.perms.0 |= source.perms.0 & (RegionPerms::COW.0 | RegionPerms::HAD_PAGES.0);
            destination.perms.0 &= source.perms.0 | !RegionPerms::SOFT_CLEAN.0;
        };
        if let Some(source) = current.as_mut() {
            absorb(destination, source);
        }
        if let Some(source) = successor.as_mut() {
            absorb(destination, source);
        }
        self.invalidate_mapping(destination_base);
    }

    /// Every mapping there is now counts as unwritten.
    fn mark_soft_clean(&mut self) {
        self.by_base.for_each_range_mut(0, u64::MAX, |entry| {
            entry.region.perms.0 |= RegionPerms::SOFT_CLEAN.0;
        });
    }

    fn has_overlap(&self, lo: u64, hi: u64) -> bool {
        self.predecessor(lo)
            .is_some_and(|region| region.base.as_u64().saturating_add(region.len) > lo)
            || self.by_base.range(lo, hi).next().is_some()
    }

    fn overlapping_any(&self, lo: u64, hi: u64, predicate: impl Fn(&Region) -> bool) -> bool {
        if self.predecessor(lo).is_some_and(|region| {
            region.base.as_u64().saturating_add(region.len) > lo && predicate(region)
        }) {
            return true;
        }
        self.by_base
            .range(lo, hi)
            .any(|(_, entry)| predicate(&entry.region))
    }

    /// Visit only VMAs intersecting `[lo, hi)`, in virtual order.
    fn for_each_overlapping(&self, lo: u64, hi: u64, mut visit: impl FnMut(&Region)) {
        if let Some(region) = self.predecessor(lo) {
            if region.base.as_u64().saturating_add(region.len) > lo {
                visit(region);
            }
        }
        for (_, entry) in self.by_base.range(lo, hi) {
            visit(&entry.region);
        }
    }

    /// Iterate only VMAs intersecting `[lo, hi)`, in virtual order.
    ///
    /// Range-scoped materialization uses this instead of walking
    /// every VMA in the address space. The predecessor seek is necessary when
    /// `lo` lands in the middle of a VMA; otherwise the ordered range begins at
    /// the first VMA whose base is at or above `lo`.
    fn overlapping(&self, lo: u64, hi: u64) -> impl Iterator<Item = &Region> {
        let start = self
            .by_base
            .predecessor_or_equal(lo)
            .filter(|(_, entry)| entry.region.base.as_u64().saturating_add(entry.region.len) > lo)
            .map_or(lo, |(base, _)| base);
        self.by_base
            .range(start, hi)
            .map(|(_, entry)| &entry.region)
    }

    /// Mutable counterpart of [`Self::for_each_overlapping`].
    fn for_each_overlapping_mut(&mut self, lo: u64, hi: u64, mut visit: impl FnMut(&mut Region)) {
        self.invalidate_region_caches();
        let start = self
            .by_base
            .predecessor(lo)
            .filter(|(_, entry)| entry.region.base.as_u64().saturating_add(entry.region.len) > lo)
            .map_or(lo, |(base, _)| base);
        self.by_base
            .for_each_range_mut(start, hi, |entry| visit(&mut entry.region));
    }

    fn snapshot(&self) -> Vec<Region> {
        self.iter().cloned().collect()
    }

    fn locked_bytes(&self) -> u64 {
        self.acct.locked_bytes
    }

    fn locked_overlap_bytes(&self, lo: u64, hi: u64) -> u64 {
        let mut total = 0u64;
        self.for_each_overlapping(lo, hi, |region| {
            if region.perms.contains(RegionPerms::LOCKED)
                && !region.perms.contains(RegionPerms::LOCK_EXEMPT)
            {
                let begin = lo.max(region.base.as_u64());
                let end = hi.min(region.base.as_u64().saturating_add(region.len));
                total = total.saturating_add(end.saturating_sub(begin));
            }
        });
        total
    }

    /// The part of `[lo, hi)` that counts in `vm_committed_as` (`vms->nr_accounted`).
    fn account_overlap_bytes(&self, lo: u64, hi: u64) -> u64 {
        let mut total = 0u64;
        self.for_each_overlapping(lo, hi, |region| {
            if region.perms.contains(RegionPerms::ACCOUNT) {
                let begin = lo.max(region.base.as_u64());
                let end = hi.min(region.base.as_u64().saturating_add(region.len));
                total = total.saturating_add(end.saturating_sub(begin));
            }
        });
        total
    }

    /// `total_vm` in bytes, without the hugetlb mappings.
    fn mapped_bytes(&self) -> u64 {
        self.acct.mapped_bytes
    }

    /// `security_vm_enough_memory_mm` for `bytes` more in mappings with `perms`,
    /// which hold nothing unless they are ACCOUNT. What it returns goes to
    /// [`Self::settle_commit`] once the mappings are in the table, or is given back
    /// when the operation fails.
    fn enough_memory(
        &self,
        perms: RegionPerms,
        bytes: u64,
    ) -> Result<Committed, AddressSpaceError> {
        let mut charge = Committed::new();
        if perms.contains(RegionPerms::ACCOUNT) {
            charge
                .charge(bytes >> 12, Some(self.mapped_bytes() >> 12))
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
        }
        Ok(charge)
    }

    /// The table has changed: hold as much of `vm_committed_as` as its mappings
    /// count for, `charge` being a part of it already. Every operation that adds,
    /// removes or resizes mappings ends with this, through
    /// [`AddressSpace::settle_commit`].
    fn settle_commit(&mut self, charge: Committed) {
        self.commit.join(charge);
        self.commit.settle(if self.commit_given_up {
            0
        } else {
            (self.acct.account_bytes >> 12).max(self.commit_floor)
        });
    }

    /// Linux `data_vm`: private writable mappings which are not stacks.
    fn data_mapped_bytes(&self) -> u64 {
        self.acct
            .data_stack_bytes
            .saturating_sub(self.acct.stack_bytes)
    }
}

/// Result of taking page-scoped ownership of a demand fault.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DemandPageClaim {
    /// The leaf was already present or was repaired while the region lock was
    /// held; the faulting instruction can retry immediately.
    Resolved,
    /// A peer owns this page. Wait for its exact ticket outside the region
    /// lock before retrying; returning to an absent leaf would busy-fault.
    InProgress(u64),
    /// The page's SHARED backing frame is in a live device revocation: the
    /// caller waits for the driver's refault with no lock held, then retries.
    Revoked(PhysAddr),
    /// Reclaim took the page after the caller had looked: its leaf is a swap
    /// entry, or about to become one. Look again.
    InSwap,
    /// This caller owns the slow path and may leave the region lock.
    Owner {
        ticket: u64,
        file_backed: bool,
        externally_owned: bool,
        external_refs: bool,
    },
}

/// One page claimed by [`AddressSpace::claim_demand_range`]: the batch
/// analogue of [`DemandPageClaim::Owner`], carried as data because a
/// batch owns many tickets at once. The ticket grants exactly the
/// single claim's rights — publish through `finish_demand_page` or
/// cancel — and no more.
struct DemandRangeClaim {
    v: u64,
    ticket: u64,
    file_backed: bool,
    externally_owned: bool,
}

static NEXT_COW_TICKET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// An owned hardware huge-page mapping. Each backing entry is installed as
/// one architecture block/huge leaf; it is never represented as base-page
/// PTEs.
#[derive(Debug, PartialEq, Eq)]
pub struct HugeRegion {
    pub base: VirtAddr,
    /// Which huge page of the mapped file `base` shows (`vm_pgoff`): a part
    /// cut off keeps its pages' places, which an interleave policy goes by.
    pub index: u64,
    pub len: u64,
    pub perms: RegionPerms,
    pub size: crate::hugepage::HugeSize,
    pub frames: Vec<crate::hugepage::HugeFrame>,
}

/// The huge mappings a fork found in the parent, holding one reference to
/// every backing frame, so the frames outlive an unmap by a sibling thread
/// while the child is built (`copy_hugetlb_page_range`, which takes the folio
/// reference under the page-table locks). A reference leaves with the frame
/// taken out of its region; the others are released on drop.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct ForkHugeRegions(Vec<HugeRegion>);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl ForkHugeRegions {
    /// Snapshot those of `regions`, whose table lock the caller holds, that
    /// the child gets.
    fn retain_from(regions: &[HugeRegion]) -> Self {
        Self(
            regions
                .iter()
                .filter(|region| !region.perms.contains(RegionPerms::DONT_FORK))
                .map(|region| {
                    for frame in &region.frames {
                        crate::hugepage::retain_hugepage(*frame);
                    }
                    HugeRegion {
                        base: region.base,
                        index: region.index,
                        len: region.len,
                        perms: region.perms,
                        size: region.size,
                        frames: region.frames.clone(),
                    }
                })
                .collect(),
        )
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Drop for ForkHugeRegions {
    fn drop(&mut self) {
        for frame in self.0.iter().flat_map(|region| &region.frames) {
            crate::hugepage::free_hugepage(*frame);
        }
    }
}

/// A retained base-page view of resident user RAM. This is a lifetime hold,
/// not an immutable Rust borrow: userspace may continue modifying the page.
#[derive(Debug)]
pub struct UserPagePin {
    phys: PhysAddr,
    owner: UserPageOwner,
}

#[derive(Debug)]
enum UserPageOwner {
    /// `FOLL_PIN`.
    Base,
    /// `FOLL_GET`: see [`AddressSpace::get_user_page`].
    Got,
    /// A page of hugetlb, with `true` for `FOLL_PIN`.
    Huge(crate::hugepage::HugeFrame, bool),
}

/// What a page is held for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HoldFor {
    /// [`AddressSpace::get_user_page`].
    Get,
    /// [`AddressSpace::pin_user_page`].
    Read,
    /// [`AddressSpace::pin_user_page_for_write`].
    Write,
}

/// How often a pin makes its page this process's own before it gives up. GUP
/// faults the page in again as often as it finds it shared. Every round that
/// fails took another thread's fork, merge, writeback or unfinished COW copy
/// of this page, so a bound is enough.
const PIN_ROUNDS: u32 = 1024;

/// Why [`AddressSpace::pin_user_page`] and its variants take no pin.
#[derive(Debug)]
enum PinRefusal {
    /// No resident page of ordinary RAM that the process may read.
    NoPage,
    /// A write pin of a page that the process may not write as it is mapped
    /// now: a read-only mapping, a COW-shared page or a clean file page.
    NotWritable,
    /// A read pin of a private page that a fork or a merge shares.
    Shared,
}

impl UserPagePin {
    /// Retain an ordinary allocator page independently of a file or mapping.
    ///
    /// # Safety
    /// The caller owns a live, page-aligned allocator frame at `phys` and must
    /// exclude its final release until this retain completes. Its owner must
    /// retire the allocation via free_frame; device/PFN addresses are invalid.
    pub unsafe fn retain_ram(phys: PhysAddr) -> Self {
        assert_eq!(phys.raw() & 4095, 0);
        crate::frame::cow::pin_ref(phys);
        Self {
            phys,
            owner: UserPageOwner::Base,
        }
    }

    /// The retained page's physical address, for device DMA mappings that
    /// live no longer than this pin.
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Raw kernel alias of retained RAM. Valid while this pin is alive; the
    /// contents may change concurrently. Do not form Rust references to it.
    pub fn kernel_pointer(&self) -> *const u8 {
        self.phys.kernel_ptr()
    }

    /// Copy through the guarded assembly path without creating a Rust slice
    /// over concurrently writable user memory.
    pub fn copy_into(&self, offset: usize, dst: &mut [u8]) {
        assert!(offset <= 4096 && dst.len() <= 4096 - offset);
        let source = PhysAddr::new(self.phys.raw() + offset as u64).kernel_ptr::<u8>();
        // SAFETY: the pin retains the backing RAM independently of the VMA;
        // dst is exclusively borrowed and disjoint kernel staging storage.
        #[cfg(target_arch = "x86_64")]
        unsafe { narf_arch::x86_64::smap::copy_user_guarded(dst.as_mut_ptr(), source, dst.len()) }
            .expect("retained RAM is accessible through the kernel map");
        #[cfg(target_arch = "aarch64")]
        // SAFETY: the pin retains the source RAM; dst is disjoint live storage.
        unsafe {
            narf_arch::aarch64::uaccess::copy_user_guarded(dst.as_mut_ptr(), source, dst.len())
        }
        .expect("retained RAM is accessible through the kernel map");
    }
}

impl Drop for UserPagePin {
    fn drop(&mut self) {
        match self.owner {
            UserPageOwner::Base => crate::frame::cow::unpin_ref(self.phys),
            UserPageOwner::Got => crate::frame::cow::put_ref(self.phys),
            UserPageOwner::Huge(frame, pinned) => {
                if pinned {
                    let event = crate::vmstat::VmEvent::FollPinReleased;
                    crate::frame::cow::count_pin(self.phys, event);
                }
                crate::hugepage::free_hugepage(frame);
            }
        }
    }
}

/// Pin markers of up to 64 consecutive backing slots (bit `i` for
/// `slots[i]`), gathered under the region lock before a page-table walk:
/// the walk's predicate runs under the root lock, where reading a spill pin
/// marker (behind its own lock) is not allowed.
#[cfg(target_arch = "x86_64")]
fn pinned_slots_mask(slots: &[PhysAddr]) -> u64 {
    debug_assert!(slots.len() <= 64);
    slots
        .iter()
        .enumerate()
        .filter(|(_, phys)| phys.raw() != 0 && crate::frame::cow::is_pinned(**phys))
        .fold(0, |mask, (index, _)| mask | 1 << index)
}

/// Non-owning VMA metadata. Contains no backing-frame references or residency
/// information; copying this must never walk, clone, or retain physical pages.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegionMetadata {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    /// Hardware translation leaf size.
    pub kernel_page_kb: u64,
}

/// Non-owning NUMA residency summary for one registered virtual region.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NumaRegionSnapshot {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    /// Hardware leaf size in KiB (4, 2048, or 1048576).
    pub kernel_page_kb: u64,
    /// Resident base-page equivalents, excluding lazy/unbacked slots.
    pub resident_pages: u64,
    /// Resident base-page equivalents per SRAT node.
    pub node_pages: [u64; crate::frame::MAX_NUMA_NODES],
}

/// Allocation-free process memory totals used by procfs and exit accounting.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressSpaceMemoryStats {
    pub mapped_bytes: u64,
    pub resident_pages: u64,
    pub shared_resident_pages: u64,
    /// Those of them that are shmem: RssShmem.
    pub shmem_resident_pages: u64,
    pub data_stack_bytes: u64,
    /// `mm->stack_vm`: VmStk.
    pub stack_bytes: u64,
    /// `mm->exec_vm`: VmExe and VmLib together.
    pub exec_bytes: u64,
    pub writable_nonexec_bytes: u64,
    /// Pages in swap, the ones under way included: VmSwap.
    pub swapped_pages: u64,
    /// HugetlbPages.
    pub hugetlb_bytes: u64,
    /// Linux `mm->locked_vm` equivalent — feeds `/proc/<pid>/status` VmLck.
    pub locked_bytes: u64,
    /// The most `resident_pages` has been: `/proc/<pid>/status` VmHWM.
    pub peak_resident_pages: u64,
    /// The most `mapped_bytes` has been: VmPeak.
    pub peak_mapped_bytes: u64,
}

const MAX_NUMA_HINTS: usize = 64;

#[derive(Debug)]
struct NumaHints {
    pages: [u64; MAX_NUMA_HINTS],
    len: usize,
}

impl NumaHints {
    const fn new() -> Self {
        Self {
            pages: [0; MAX_NUMA_HINTS],
            len: 0,
        }
    }
}

/// Translate a leaf-install failure on the demand path into an address-space
/// error, faithfully.
///
/// Every one of these sites used to collapse the whole `MapError` enum into
/// `NotImplemented`, which is both wrong and actively misleading: a frame
/// allocator that could not supply an intermediate page table reported "not
/// implemented", so a diagnosable resource failure looked like a missing
/// feature. That cost real debugging time on a demand fault 4 GiB into a
/// multi-gigabyte mapping.
#[cfg(target_arch = "x86_64")]
fn demand_map_error(error: crate::x86_64::paging::MapError) -> AddressSpaceError {
    use crate::x86_64::paging::MapError;
    match error {
        // No frame for an intermediate table — the same shape as any other
        // metadata allocation failure, and `ENOMEM` at the syscall boundary.
        MapError::FrameExhausted => AddressSpaceError::AllocationFailed,
        // As for the page itself: wait for room below `memory.max`, and try again.
        MapError::TableRefused(ticket) => AddressSpaceError::ReclaimPressure(ticket),
        // A 4 KiB leaf under a live 1 GiB/2 MiB page needs an explicit demote,
        // which this path does not do.
        MapError::EncounteredHugePage => AddressSpaceError::NotImplemented,
        MapError::NonCanonical | MapError::UnalignedVirt | MapError::UnalignedPhys => {
            AddressSpaceError::OutOfRange
        }
        // A peer CPU installed the leaf between the claim and the install; the
        // caller's view of this page is stale rather than unsupported.
        MapError::AlreadyMapped => AddressSpaceError::StaleMapping,
        MapError::NotMapped => AddressSpaceError::Unmapped,
    }
}

/// [`demand_map_error`] for aarch64's own `MapError`.
#[cfg(target_arch = "aarch64")]
fn demand_map_error(error: crate::aarch64::paging::MapError) -> AddressSpaceError {
    use crate::aarch64::paging::MapError;
    match error {
        MapError::NoFrame => AddressSpaceError::AllocationFailed,
        MapError::TableRefused(ticket) => AddressSpaceError::ReclaimPressure(ticket),
        MapError::EncounteredBlock => AddressSpaceError::NotImplemented,
        MapError::NonCanonical | MapError::UnalignedVirt | MapError::UnalignedPhys => {
            AddressSpaceError::OutOfRange
        }
        MapError::AlreadyMapped => AddressSpaceError::StaleMapping,
        MapError::NotMapped => AddressSpaceError::Unmapped,
    }
}

/// Batched leaf installer for one publish chunk of [`Self::demand_range_in`].
///
/// Installs the chunk's leaves with one `map_4kb_scatter_range` call —
/// one per-root lock hold and one shared upper-level walk — instead of one
/// `map_4kb_demand` call per page. `pages` is VA-ordered, each entry
/// `(va, phys, perms)` for a claimed, filled, ticket-valid page; a chunk
/// spans at most 64 pages, so the dense backing array stays small.
///
/// Returns one installed flag per input page. On a scatter failure the
/// helper reconciles by probing each leaf with `translate`: a leaf
/// present and pointing at the claim's frame counts as installed (the
/// batched attempt put it there — the frame is exclusively owned by this
/// batch until publish, so a peer cannot have installed the same frame),
/// anything else counts as not installed. `Err` is returned ONLY when no
/// leaf was installed — a span failure or a backing/outcomes allocation
/// failure before the scatter call — so the caller may safely fall back
/// to the per-page install path for the whole chunk.
///
/// Leaf flags are derived exactly as the per-page install closure in
/// [`Self::demand_alloc_range`] derives them (`user_leaf_flags` over
/// `user_page_writable`), so a batched install and a per-page install of
/// the same page produce the same leaf. The scatter helper's local
/// invalidation (one INVLPG per page in the span) is a small tax the
/// per-page path does not pay — a fresh leaf has no stale TLB entry —
/// accepted because the lock/walk saving dominates it.
///
/// # Safety
/// As [`Self::demand_alloc_range`]: `root` is a live root for this
/// address space, every `phys` is a frame this batch owns, and every `va`
/// lies in the region whose perms are given. `translate` equality implies
/// a 4 KiB leaf: demand regions never carry huge leaves (a huge leaf in
/// the way makes the scatter call fail, and the probe then reports the
/// page not installed).
#[cfg(target_arch = "x86_64")]
fn install_demand_range(
    root: PhysAddr,
    pages: &[(u64, PhysAddr, RegionPerms)],
) -> Result<Vec<bool>, AddressSpaceError> {
    use crate::x86_64::paging::{map_4kb_scatter_range, translate};
    if pages.is_empty() {
        return Ok(Vec::new());
    }
    let base = pages[0].0;
    let last = pages[pages.len() - 1].0;
    let span = last
        .checked_sub(base)
        .and_then(|delta| delta.checked_add(4096))
        .map(|bytes| (bytes >> 12) as usize)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let mut backing: Vec<PhysAddr> = Vec::new();
    let mut perms: Vec<RegionPerms> = Vec::new();
    let mut installed: Vec<bool> = Vec::new();
    if backing.try_reserve_exact(span).is_err()
        || perms.try_reserve_exact(span).is_err()
        || installed.try_reserve_exact(pages.len()).is_err()
    {
        return Err(AddressSpaceError::AllocationFailed);
    }
    backing.resize(span, PhysAddr::new(0));
    // Holes carry the first page's perms; flags_for never runs for a
    // zero entry, so the value is never used.
    perms.resize(span, pages[0].2);
    installed.resize(pages.len(), false);
    for &(va, phys, p) in pages.iter() {
        let slot = ((va - base) >> 12) as usize;
        backing[slot] = phys;
        perms[slot] = p;
    }
    // SAFETY: root is live per the caller contract; every non-zero
    // backing entry is a frame this batch owns; base is page-aligned
    // (claim VAs are page-aligned) and the span lies in the user half
    // (claimed inside regions there).
    let scatter = unsafe {
        map_4kb_scatter_range(root, VirtAddr::new(base), &backing, |index, phys| {
            user_leaf_flags(perms[index], user_page_writable(perms[index], phys), phys)
        })
    };
    match scatter {
        Ok(()) => installed.fill(true),
        Err(_) => {
            // Partial progress: reconcile by probing. A leaf present
            // with our phys was installed by this call; anything else
            // was not reached, or a peer's leaf is in the way.
            for (i, &(va, phys, _)) in pages.iter().enumerate() {
                // SAFETY: as above; translate is a lock-free read walk.
                installed[i] = unsafe { translate(root, VirtAddr::new(va)) } == Some(phys);
            }
        }
    }
    Ok(installed)
}

/// aarch64 twin of [`install_demand_range`]; see its documentation.
#[cfg(target_arch = "aarch64")]
fn install_demand_range(
    root: PhysAddr,
    pages: &[(u64, PhysAddr, RegionPerms)],
) -> Result<Vec<bool>, AddressSpaceError> {
    use crate::aarch64::paging::{map_4kb_scatter_range, translate};
    if pages.is_empty() {
        return Ok(Vec::new());
    }
    let base = pages[0].0;
    let last = pages[pages.len() - 1].0;
    let span = last
        .checked_sub(base)
        .and_then(|delta| delta.checked_add(4096))
        .map(|bytes| (bytes >> 12) as usize)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let mut backing: Vec<PhysAddr> = Vec::new();
    let mut perms: Vec<RegionPerms> = Vec::new();
    let mut installed: Vec<bool> = Vec::new();
    if backing.try_reserve_exact(span).is_err()
        || perms.try_reserve_exact(span).is_err()
        || installed.try_reserve_exact(pages.len()).is_err()
    {
        return Err(AddressSpaceError::AllocationFailed);
    }
    backing.resize(span, PhysAddr::new(0));
    // Holes carry the first page's perms; flags_for never runs for a
    // zero entry, so the value is never used.
    perms.resize(span, pages[0].2);
    installed.resize(pages.len(), false);
    for &(va, phys, p) in pages.iter() {
        let slot = ((va - base) >> 12) as usize;
        backing[slot] = phys;
        perms[slot] = p;
    }
    // SAFETY: root is live per the caller contract; every non-zero
    // backing entry is a frame this batch owns; base is page-aligned
    // (claim VAs are page-aligned) and the span lies in the user half
    // (claimed inside regions there).
    let scatter = unsafe {
        map_4kb_scatter_range(root, VirtAddr::new(base), &backing, |index, phys| {
            user_leaf_flags(perms[index], user_page_writable(perms[index], phys), phys)
        })
    };
    match scatter {
        Ok(()) => installed.fill(true),
        Err(_) => {
            // Partial progress: reconcile by probing. A leaf present
            // with our phys was installed by this call; anything else
            // was not reached, or a peer's leaf is in the way.
            for (i, &(va, phys, _)) in pages.iter().enumerate() {
                // SAFETY: as above; translate is a lock-free read walk.
                installed[i] = unsafe { translate(root, VirtAddr::new(va)) } == Some(phys);
            }
        }
    }
    Ok(installed)
}

/// Whether swap-out from one address space has to leave a resident private frame
/// where it is: it is pinned (Linux `folio_maybe_dma_pinned`), or it has another
/// owner and evicting it here would free nothing. A page that a fork or KSM shares
/// goes for all its owners at once ([`SharedSwapOut`]), and so does a KSM page that
/// one mapping has left, since ksmd can find another one for it at any time.
#[cfg(target_arch = "x86_64")]
fn swap_must_keep(phys: PhysAddr) -> bool {
    crate::frame::cow::is_pinned(phys)
        || crate::frame::cow::count_beside_cache(phys) > 1
        || crate::ksm::is_merged(phys)
}

/// Translate a region's permissions into the leaf flags for one USER page.
///
/// This was open-coded at sixteen call sites — `materialize`, the demand-paging
/// and COW-break faults, huge-leaf installs, `mprotect`, the fork copy — each
/// repeating `USER`, a writable predicate, and `NO_EXEC`. They agreed, but
/// nothing made them agree, and any permission bit that must reach the page
/// tables had to be added sixteen times or it would apply to some of a mapping's
/// pages and not others. For a *security* attribute that is worse than not
/// having it: enforcement covering part of a binary's text enforces nothing on
/// the rest while looking enabled.
///
/// `writable` stays a caller-supplied predicate rather than being derived from
/// `perms` here, because the callers genuinely differ: some consult only
/// `RegionPerms::WRITE`, some `user_page_writable` (which folds in COW), and some
/// a COW refcount they already have in hand.
///
/// `phys` is the frame this leaf will map. It selects the leaf's memory type
/// through [`crate::memtype::effective_memory_type`]: the region's requested
/// type, unless the region may not request one or `phys` is System RAM, in
/// which case write-back. Write-back contributes no bits, so a region that
/// never requested a type produces exactly the flags it did before memory
/// types existed. The result is a **4 KiB** encoding; large leaves go
/// through [`user_huge_leaf_flags`].
#[cfg(target_arch = "x86_64")]
fn user_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::x86_64::paging::PtFlags {
    use crate::x86_64::paging::PtFlags;
    let mut flags = PtFlags::USER;
    if writable {
        flags |= PtFlags::WRITABLE;
    }
    if !perms.contains(RegionPerms::EXEC) {
        flags |= PtFlags::NO_EXEC;
    }
    flags |= PtFlags::pk(perms.pkey());
    flags | crate::memtype::x86_leaf_bits_4k(crate::memtype::effective_memory_type(perms, phys))
}

/// [`user_leaf_flags`] for a 2 MiB / 1 GiB leaf: the PAT bit moves from 7 to
/// 12 (Linux `protval_4k_2_large`) so it cannot collide with `HUGE_PAGE`.
#[cfg(target_arch = "x86_64")]
fn user_huge_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::x86_64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys).protval_4k_2_large()
}

/// [`user_leaf_flags`] for aarch64's descriptor bits.
///
/// aarch64 spells the same three decisions differently — EL0 access is an AP
/// field rather than a USER bit, and "not executable" is UXN rather than NX,
/// with PXN on every user page — which is why the two arches' sites never
/// shared code and each accumulated its own dozen-odd copies.
///
/// The memory type comes from `phys` exactly as on x86_64. Write-back is
/// `AttrIndx` 0, which the paging layer's `ATTR_NORMAL` default already is,
/// so it contributes no bits; the other types select their `AttrIndx` and
/// force UXN|PXN. User leaves never select `ATTR_TAGGED`.
#[cfg(target_arch = "aarch64")]
fn user_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::aarch64::paging::PtFlags {
    use crate::aarch64::paging::PtFlags;
    let mut flags = if writable {
        PtFlags::AP_RW_EL0
    } else {
        PtFlags::AP_RO_EL0
    };
    // No user page is executable at EL1, whatever EL0 may do with it, and none is
    // global, so that it is known by the ASID of its address space alone: Linux's
    // user protections all carry `PTE_PXN` and `PTE_NG` (`asm/pgtable-prot.h`).
    flags = flags | PtFlags::PXN | PtFlags::NOT_GLOBAL;
    if !perms.contains(RegionPerms::EXEC) {
        flags = flags | PtFlags::UXN;
    } else if perms.contains(RegionPerms::GUARDED) {
        // Guarded Page: an indirect branch into this page must land on a `BTI`
        // (or `PACIASP`/`PACIBSP`) instruction or the CPU takes a Branch Target
        // Exception. Only meaningful on an executable page, hence the `else`.
        flags = flags | PtFlags::GUARDED;
    }
    flags | crate::memtype::aarch64_leaf_bits(crate::memtype::effective_memory_type(perms, phys))
}

/// aarch64 block descriptors carry the same attribute fields as pages.
#[cfg(target_arch = "aarch64")]
fn user_huge_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::aarch64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys)
}

/// Kernel-test view of the leaf encoder: the 4 KiB flags `perms` produces for
/// `phys`, exactly as every installer computes them.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn __user_leaf_flags_for_test(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::x86_64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys)
}

/// Kernel-test view of the large-leaf encoder.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn __user_huge_leaf_flags_for_test(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::x86_64::paging::PtFlags {
    user_huge_leaf_flags(perms, writable, phys)
}

/// Kernel-test view of the leaf encoder.
#[cfg(all(feature = "kernel-test", target_arch = "aarch64"))]
#[doc(hidden)]
pub fn __user_leaf_flags_for_test(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::aarch64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys)
}

/// Kernel-test view of the block-leaf encoder.
#[cfg(all(feature = "kernel-test", target_arch = "aarch64"))]
#[doc(hidden)]
pub fn __user_huge_leaf_flags_for_test(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::aarch64::paging::PtFlags {
    user_huge_leaf_flags(perms, writable, phys)
}

/// Zero all of `page` (`folio_zero_user`). `runs`: a program has it mapped so that it can
/// run it, and must not run what was there before. If interrupts are off, the CPUs that wait
/// for this one are answered in between.
///
/// # Safety
/// The page must not go back to the pool before this returns.
unsafe fn zero_huge_page(page: crate::hugepage::HugeFrame, runs: bool) {
    const PART: u64 = crate::hugepage::HUGEPAGE_2M_BYTES;
    for at in (0..page.size_bytes()).step_by(PART as usize) {
        let part = PhysAddr::new(page.phys() + at).kernel_mut_ptr::<u8>();
        // SAFETY: the kernel's direct map has the page, and by the caller's contract it
        // stays what it is.
        unsafe { core::ptr::write_bytes(part, 0, PART as usize) };
        if runs {
            // SAFETY: as above.
            unsafe { crate::icache::flush_written(part, PART as usize, true) };
        } else {
            crate::icache::flush_dcache_range(PhysAddr::new(page.phys() + at), PART);
        }
        narf_lib::sync::service_masked_work();
    }
}

/// An empty page from the pool, of `node` if that has one, charged to the calling task's
/// hugetlb cgroup. Called without a lock.
fn empty_huge_page(
    size: crate::hugepage::HugeSize,
    node: usize,
) -> Option<crate::hugepage::HugeFrame> {
    let page = crate::hugepage::alloc_hugepage_on(size, node)
        .or_else(|_| match size {
            crate::hugepage::HugeSize::M2 => crate::hugepage::alloc_hugepage_2m(),
            crate::hugepage::HugeSize::G1 => crate::hugepage::alloc_hugepage_1g(),
        })
        .ok()?;
    if !crate::hugepage::charge_hugetlb_cgroup(&[page]) {
        crate::hugepage::free_hugepage(page);
        return None;
    }
    // SAFETY: the page is this call's alone.
    unsafe { zero_huge_page(page, false) };
    Some(page)
}

fn release_failed_huge_region(
    region: HugeRegion,
    error: AddressSpaceError,
) -> Result<(), AddressSpaceError> {
    for frame in region.frames {
        crate::hugepage::free_hugepage(frame);
    }
    Err(error)
}

/// Errors from the address-space surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AddressSpaceError {
    /// A file-backed demand fault the file refused (`VM_FAULT_SIGBUS`): past
    /// end-of-file, out of space, or an I/O error. Delivered as SIGBUS
    /// (`BUS_ADRERR`), not SIGSEGV — the address IS mapped.
    Bus,
    /// The page carries an `MADV_GUARD_INSTALL` guard marker
    /// (`VM_FAULT_SIGSEGV`): any access faults, and a kernel user copy over
    /// it is EFAULT.
    GuardPage,
    NotImplemented,
    Overlap,
    OutOfRange,
    AlignmentMismatch,
    Unmapped,
    /// A mapping in the range may not have the access asked for: `mprotect`
    /// is `EACCES`. See [`RegionPerms::may`].
    AccessDenied,
    /// A mapping receipt was invalidated by a structural VMA mutation.
    StaleMapping,
    /// Kernel metadata for the requested VMA shape could not be allocated.
    /// Syscall boundaries normally expose this as `ENOMEM`.
    AllocationFailed,
    /// An eager `mlock` population pass could not obtain or install backing.
    /// Linux exposes this separately from an unmapped range: population-time
    /// failure is `EAGAIN`, a coverage hole is `ENOMEM`, and malformed range
    /// arithmetic is `EINVAL`.
    LockFailed,
    /// Virtual locked-byte accounting would exceed RLIMIT_MEMLOCK.
    LockLimit,
    /// Linux virtual-address or data-mapping accounting would exceed the
    /// caller's RLIMIT_AS or applicable RLIMIT_DATA, or the address space has
    /// `vm.max_map_count` mappings and the call would add one.
    MappingLimit,
    /// Automatic stack growth would exceed RLIMIT_STACK or RLIMIT_AS.
    StackLimit,
    /// Anonymous demand backing hit the protected userspace-allocation
    /// reserve. The fault path may wake reclaim, park outside every
    /// address-space/allocator lock, and retry; this is distinct from a
    /// missing VMA (`Unmapped`) or invalid placement (`OutOfRange`).
    ReclaimPressure(crate::reclaim::ReclaimTicket),
    /// The requested NUMA node is outside the allocator's node table.
    InvalidNode,
    /// The mapping borrows externally-owned backing and cannot be migrated.
    SharedMapping,
    /// An external physical-page pin, or an in-flight swap-out batch,
    /// prevents migration of the backing (move_pages reports it -EBUSY).
    Pinned,
    /// No online, allowed node exists in a strictly slower memory tier.
    NoDemotionTarget,
    /// The page is in swap, or on its way there or back. Its leaf is not a
    /// mapping: an access faults and pages it in.
    InSwap,
}

/// Failure from a fixed-target relocation after Linux-style destructive
/// replacement may have occurred.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FixedRelocationError {
    pub error: AddressSpaceError,
    pub target_punched: bool,
    /// Linux fixed shrinking retires the target, truncates the source tail,
    /// then attempts the move. Upper file/SysV owners must mirror this second
    /// independently committed topology transition before unlocking.
    pub source_shrunk: bool,
}

/// How a [`AddressSpace::zap_mapping_range_locked_for_syscall_with_shared`]
/// call disposed of its window. The two outcomes are NOT interchangeable for
/// the caller: upper file-owner tables must mirror them differently (a
/// retained VMA keeps its owner row and loses only the window's backing
/// entries; a removed range retires the row exactly like a punch).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ZapOutcome {
    /// Every overlapping region survived with its base, length, perms and
    /// backing descriptor intact; only the window's resident leaves were
    /// torn down and their frames released. The range can fault back in
    /// place as soon as its backing source serves it again.
    Retained,
    /// Retention was impossible for this window (it intersects swap-backed
    /// pages or a huge leaf), so the call delegated to the full MAP_FIXED
    /// punch and the window's regions were removed, exactly as
    /// [`AddressSpace::punch_fixed`] would have removed them.
    RangeRemoved,
}

/// Linux resource limits applied atomically to one `mremap` growth.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MremapLimits {
    pub memlock_bytes: u64,
    pub address_space_bytes: u64,
    pub data_bytes: u64,
    pub data_max_bytes: u64,
    pub bypass_memlock: bool,
}

/// Linux operation which creates a second VMA over shared base-page backing.
///
/// Both modes preserve the source backing. `Duplicate` clones resident
/// translations; `DontUnmap` moves them to the destination so the retained
/// source VMA faults its shared backing back in, and pages of shared memory
/// go there with them. The other distinction is
/// resource accounting and the source VMA's lock state:
/// `Duplicate` is the historical `old_len == 0` shared-map duplication and
/// therefore admits locked growth before a fixed target is retired;
/// `DontUnmap` skips MEMLOCK admission, performs full-length AS/DATA admission
/// after a fixed punch, and clears `LOCKED|LOCK_ONFAULT` on the source VMA.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SharedMremapMode {
    Duplicate,
    DontUnmap,
}

impl MremapLimits {
    pub const UNLIMITED: Self = Self {
        memlock_bytes: u64::MAX,
        address_space_bytes: u64::MAX,
        data_bytes: u64::MAX,
        data_max_bytes: u64::MAX,
        bypass_memlock: true,
    };
}

/// Where [`AddressSpace::conform_range_to_nodes`] moves the page at an address,
/// which has this [`HugeRegion::index`] if it is a hugetlb page: the node to try
/// first, and the mask of nodes to fall back on.
pub type PlacePage<'a> = dyn Fn(VirtAddr, Option<u64>) -> (usize, u64) + 'a;

/// How [`AddressSpace::conform_range_to_nodes`] moves a page of shared memory,
/// which belongs to its owner: to try the page at an address on a node, and to
/// say whether it is there now.
pub type MoveShared<'a> = dyn Fn(VirtAddr, usize) -> bool + 'a;

/// What [`AddressSpace::conform_range_to_nodes`] does with a page on the wrong
/// node.
#[derive(Copy, Clone)]
pub enum Conform<'a> {
    /// Count it.
    Audit,
    /// Count it if it cannot be moved, and move none.
    CountUnmovable,
    /// Move it to where the first says, or count it if that fails. The second
    /// is for the base pages of shared mappings.
    Move(&'a PlacePage<'a>, &'a MoveShared<'a>),
}

impl core::fmt::Debug for Conform<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Audit => "Audit",
            Self::CountUnmovable => "CountUnmovable",
            Self::Move(..) => "Move",
        })
    }
}

/// Outcome of one serialized `brk(2)` address-space transaction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BrkUpdateResult {
    /// The request either succeeded or was rejected with Linux's `brk`
    /// convention; the contained value is the break to return to userspace.
    Complete(u64),
    /// The caller must prepare this many lazy page descriptors outside the
    /// IRQ-safe VMA lock and retry. No address-space state was changed.
    NeedPages(usize),
}

#[inline]
fn anonymous_demand_alloc_error(error: crate::FrameAllocError) -> AddressSpaceError {
    match error {
        crate::FrameAllocError::ReservePressure(ticket) => {
            AddressSpaceError::ReclaimPressure(ticket)
        }
        _ => AddressSpaceError::OutOfRange,
    }
}

/// `demand_alloc_page` serves both page faults and eager `mlock`. Once mlock
/// has validated complete VMA coverage, its allocation-flavoured errors no
/// longer describe malformed virtual-address input; Linux reports them as a
/// population failure (`EAGAIN`).
#[inline]
fn mlock_population_error(error: AddressSpaceError) -> AddressSpaceError {
    match error {
        AddressSpaceError::OutOfRange => AddressSpaceError::LockFailed,
        AddressSpaceError::ReclaimPressure(ticket) => {
            // While a task waits for `ticket`, its waiter-scoped OOM authority
            // stays live until kswapd finishes the matching cycle. This one is
            // done waiting (`retry_at_limit`), or could not, and returns
            // EAGAIN. Promote this genuine reserve refusal to the
            // explicitly scoped non-fault OOM path before returning, otherwise
            // the waiter requirement expires and repeated mlock failures can
            // leave every hog resident while kernel work drains the reserve.
            crate::reclaim::request_reclaim_with_oom(ticket.node, 1);
            AddressSpaceError::LockFailed
        }
        error => error,
    }
}

/// Per-process address space. Stage-4 body: holds the region table +
/// a placeholder for the root paging structure; `activate()` is the
/// per-arch `MOV CR3, …` / `TTBR0_EL1 = …` operation that makes
/// this the live address space.
///
/// The region table lives behind an `IrqSafeSpinLock` so syscall
/// handlers holding `Arc<AddressSpace>` can mutate it without
/// exclusive ownership — the typical shape for per-task ASes
/// shared across a trap handler + the executor's poll path.
#[derive(Debug)]
pub struct AddressSpace {
    /// Root page-table physical frame. Filled in by the per-arch
    /// `new_table` primitive once it lands; `PhysAddr::new(0)`
    /// acts as "not-yet-initialised" sentinel.
    pub root: PhysAddr,
    /// `mm_struct` (`allocate_mm`): the memory cgroup of the task that made it.
    _memory: crate::KernelCharge,
    /// Stable, never-reused identity for metadata owned outside `memory` and
    /// for binding opaque mapping receipts to this exact address space.
    /// Const-created empty spaces allocate it lazily on first observation.
    address_space_id: core::sync::atomic::AtomicU64,
    /// Lifetime-scoped process PCID. Tag 0 is the safe fallback and
    /// selects the flushing context-switch path.
    #[cfg(target_arch = "x86_64")]
    context_tag: crate::asid_alloc::DomainTag,
    /// `mm_context_t.id`: the ASID and its generation, 0 before this address
    /// space first runs (`crate::aarch64::context`).
    #[cfg(target_arch = "aarch64")]
    context_id: core::sync::atomic::AtomicU64,
    regions: IrqSafeSpinLock<RegionTable>,
    /// [`Self::total_vm_hint`]; written with the lock of `regions` held.
    total_vm_pages: core::sync::atomic::AtomicU64,
    huge_regions: IrqSafeSpinLock<Vec<HugeRegion>>,
    /// Per-address-space VMA write transaction. Linux serializes mmap, mlock,
    /// stack growth, and mremap through the mm's mmap write lock. Keeping the
    /// equivalent lock per AS (rather than global) lets unrelated processes
    /// mutate their VMAs concurrently while making limit admission +
    /// MAP_FIXED replacement + publication indivisible to CLONE_VM peers.
    /// It does not keep swap batches out; see `vma_lock`.
    vma_transaction: vma_lock::VmaLock,
    /// Deferred remote-TLB-flush quarantine — the mmu_gather-across-
    /// operations batching Linux uses for unmap storms. An eligible unmap
    /// (whole-VMA munmap / exact punch) clears its leaves LOCALLY, then
    /// parks the removed region (its data frames still owned) and any
    /// detached page-table frames here instead of paying a cross-CPU
    /// broadcast per call; one coalesced tag-wide invalidation retires the
    /// whole batch and only then do the frames free. A 1000-thread exit
    /// storm (musl `pthread_exit` munmaps its own stack) previously fired
    /// 1000 broadcasts × 15 busy vCPUs — ~60 µs per exit under KVM, 3x
    /// Linux — and now pays one broadcast per ~512 quarantined pages.
    ///
    /// Correctness contract: a quarantined frame is never reused before the
    /// batch flush (frames free only at drain), and no VA inside a pending
    /// range may be re-mapped before a drain (every publisher of a mapping
    /// calls [`Self::flush_deferred_if_overlapping`] first: `map_region`,
    /// huge mappings, in-place and relocating mremap, brk and stack
    /// growth). A remote CPU with a stale translation can still touch the
    /// OLD frame during the window — undefined behaviour for the program
    /// (access after munmap) but never corruption of anyone else's memory,
    /// the same window Linux's batched reclaim flush accepts.
    ///
    /// A detached page table parks the same way. It is empty when it is
    /// detached and unreachable from the root afterwards, so nothing can
    /// write an entry into it; a CPU whose paging-structure cache still
    /// names it can only walk into a not-present entry. That walk cannot
    /// stick: a page fault drops the cached entries used for the faulting
    /// address (Intel SDM Vol. 3A §4.10.4.1), and AMD processors flush them
    /// and repeat the walk from memory before reporting the fault (AMD APM
    /// Vol. 2 §5.5, "Use of Cached Entries When Reporting a Page Fault
    /// Exception"). A neighbour that later faults a page in under a new
    /// table therefore costs such a CPU at most one spurious fault, which
    /// `demand_page_in`'s already-backed branch answers with an INVLPG and
    /// a retry. The frame returns to the allocator after the drain's
    /// tag-wide invalidation, like the data frames.
    ///
    /// The unmapping CPU retires its own translations before the unmap
    /// returns, so the thread that called munmap faults on its next access:
    /// by the drain when the unmap filled the batch, otherwise by an INVLPG
    /// per page up to Linux's `tlb_single_page_flush_ceiling` and one full
    /// flush past it (`x86_64::paging::invalidate_local_range`).
    deferred_flush: IrqSafeSpinLock<DeferredFlush>,
    /// Per-AS mmap cursor: next free virt for a no-hint mmap.
    /// Lives here (not on a single global) so each process gets its
    /// own monotonically-increasing arena instead of a shared race.
    /// Initial value 0x4080_0000_0000 matches the prior global —
    /// well above the ELF + brk regions and below the user stack.
    mmap_cursor: core::sync::atomic::AtomicU64,
    /// Per-address-space floor of the mmap arena — Linux's `mm->mmap_base`.
    ///
    /// Randomized once per fresh address space and inherited across fork, so
    /// the gap search in `find_unmapped_area` starts somewhere different in
    /// each process. Searching from the CONSTANT floor is what kept
    /// `mmap(NULL, ...)` landing at one fixed address everywhere even after
    /// the cursor itself was randomized.
    ///
    /// Linux ref: `arch_get_unmapped_area` searches from `mm->mmap_base`,
    /// which `arch_pick_mmap_base` randomizes at exec.
    mmap_floor: core::sync::atomic::AtomicU64,
    /// No-hint intervals [`Self::place_mmap_va`] handed out whose mapping is
    /// not published yet, as `[base, end)`. Linux holds `mmap_lock` from
    /// `get_unmapped_area` through `mmap_region`; NARF's mmap paths prepare
    /// file, device and SysV backing between choosing the address and
    /// publishing the VMA, so the choice is held here instead and every gap
    /// search treats it as occupied until its [`MmapPlacement`] drops. Lock
    /// order: a leaf below `vma_transaction` → `huge_regions` → `regions`.
    mmap_placements: IrqSafeSpinLock<Vec<(u64, u64)>>,
    /// Program break (top of the `brk(2)` heap), owned by the ADDRESS SPACE —
    /// not per-task. The heap is AS state: every `CLONE_VM` thread shares it and
    /// a real fork inherits it (see `clone_for_fork`). Keying it per-task let a
    /// worker thread with no entry answer `brk(0)` with the arena base, which
    /// glibc latched into its process-global `__curbrk`; the main thread's next
    /// `sbrk` then computed a mid-heap break and `sys_brk` unmapped live heap
    /// (kwin's deterministic heap-UAF SIGSEGV). `0` = unset; first use seeds it
    /// to the brk arena base.
    brk_top: core::sync::atomic::AtomicU64,
    /// Exclusive high end of this AS's initial user stack, as the loader
    /// placed it. AS-scoped (like `brk_top`) so every CLONE_VM thread
    /// reports the same `[stack]` end. 0 until a loader sets it — the
    /// stack top is randomised per exec (`kaslr::user_stack_top`), so
    /// `/proc/<pid>/stat`'s startstack cannot be a fixed constant.
    stack_top: core::sync::atomic::AtomicU64,
    /// Linux `RLIMIT_DATA` charges the file-backed program data span in
    /// addition to growth above `start_brk`. The ELF loader publishes that
    /// immutable span before the new task becomes runnable; fork inherits it.
    program_data_bytes: core::sync::atomic::AtomicU64,
    /// Set once this AS is shared by a `CLONE_VM` clone (a thread). This still
    /// governs operations that require concurrent owners to be absent, but it
    /// does not gate x86 TLB invalidation: a lifetime PCID retains translations
    /// on CPUs where even a single-threaded process ran previously.
    vm_shared: core::sync::atomic::AtomicBool,
    /// Resident base pages temporarily made inaccessible by automatic NUMA
    /// balancing. The next access is a NUMA hint fault, not demand paging.
    numa_hints: IrqSafeSpinLock<NumaHints>,
    /// Packed `membarrier(2)` registration and scheduler-lifecycle state.
    /// The low eight bits are Linux's `mm->membarrier_state`; the high 24 bits
    /// count scheduler task slots which may still execute through this address
    /// space. Unlike the `Arc` count, this excludes passive kernel lifetime
    /// owners such as active-mm handoffs and `/proc` snapshots. Packing these
    /// independent monotonic/counting fields preserves the deliberately bounded
    /// inline size of `AddressSpace`.
    ///
    /// Owned by the ADDRESS SPACE, not the task: Linux is explicit that the
    /// registration covers "threads belonging to different thread groups
    /// which use the same mm (CLONE_VM but not CLONE_THREAD)"
    /// (`membarrier_register_private_expedited`). Sharing the `Arc` gives
    /// that for free, and a fresh AS — fork, or the one `execve` installs —
    /// starts unregistered, matching `membarrier_exec_mmap`.
    membarrier_task_state: core::sync::atomic::AtomicU32,
    /// Which protection keys the program has allocated.
    protection_keys: crate::pkeys::ProtectionKeys,
    /// `/proc/<pid>/clear_refs` has write-protected pages here to find out
    /// which are written ([`Self::clear_refs`]). Set once, and from then on a
    /// write fault in a writable mapping is one to resolve.
    soft_dirty: core::sync::atomic::AtomicBool,
}

/// A user reference to an address space (Linux `mmget`/`mmput`), from
/// [`AddressSpace::mmget_not_zero`]. Its memory and page tables stay in place
/// while it lives; dropping the last user runs `exit_mmap`.
#[derive(Debug)]
pub struct MmUser {
    space: alloc::sync::Arc<AddressSpace>,
    /// The count has it no more.
    put: bool,
}

impl MmUser {
    /// The address space, as an `Arc` (`mm_count`) a caller may keep.
    pub fn arc(&self) -> &alloc::sync::Arc<AddressSpace> {
        &self.space
    }

    /// `mmput`, unless this is the last user. Returns whether it is done.
    fn put_unless_last(&mut self) -> bool {
        let counted = self.space.membarrier_task_state.fetch_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
            |state| {
                let count = state >> LIVE_USER_TASKS_SHIFT;
                (count > 1).then(|| {
                    (state & MEMBARRIER_STATE_MASK) | ((count - 1) << LIVE_USER_TASKS_SHIFT)
                })
            },
        );
        self.put = counted.is_ok();
        self.put
    }
}

impl core::ops::Deref for MmUser {
    type Target = AddressSpace;

    fn deref(&self) -> &AddressSpace {
        &self.space
    }
}

impl Drop for MmUser {
    fn drop(&mut self) {
        if !self.put && self.space.scheduler_detach_user_task() {
            self.space.exit_mmap();
        }
    }
}

// `clone_for_fork` is intentionally a by-value interface today. Keep the
// value small enough that nested syscall/fork frames cannot silently consume
// a material fraction of the 32 KiB kernel-task stack again. Large bounded
// tables belong behind preallocated stable storage, not inline here.
// (1056: the maintained mm-counters [`RegionAcct`] added 40 inline bytes,
// net +24 after the retired mapped_bytes_cache Cell; statm's file/shmem RSS
// and data+stack counters add another 16 bytes; the demand-wait identity
// adds 8 more, for a 1080-byte ceiling. 1112: the in-flight no-hint mmap
// placements add a lock and a Vec header, 32 bytes; the intervals
// themselves live on the heap. 1248: the peak RSS and size, and the shmem,
// stack and code counters of `/proc/<pid>/status`. 1264: what a memory cgroup
// is charged for it. 1296: the header of the map with what swap readahead
// remembers for each mapping, and the count of the pages that swap lost.) A
// kernel that checks its lock orders keeps a few words more in each lock.
const _: () = assert!(narf_lib::lockdep::CHECKED || core::mem::size_of::<AddressSpace>() <= 1296);

/// How many address spaces give their memory back right now.
static EXITS_UNDERWAY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Whether the memory of some program that has ended comes back right now
/// ([`AddressSpace::exit_mmap`]). Its mappings leave the tables that
/// [`AddressSpace::memory_stats`] counts in before their pages are free.
pub fn exits_underway() -> bool {
    EXITS_UNDERWAY.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// One of the [`exits_underway`], while it lives.
pub(crate) struct ExitUnderway;

impl ExitUnderway {
    pub(crate) fn begin() -> Self {
        EXITS_UNDERWAY.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Self
    }
}

impl Drop for ExitUnderway {
    fn drop(&mut self) {
        EXITS_UNDERWAY.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
}

const MEMBARRIER_STATE_MASK: u32 = 0xFF;
const LIVE_USER_TASKS_SHIFT: u32 = 8;
const LIVE_USER_TASKS_MASK: u32 = !MEMBARRIER_STATE_MASK;

/// Whether a mutation of an address space must run the remote invalidation
/// half. Always: Linux `flush_tlb_mm_range` consults `mm_cpumask` for every
/// mm, because the mutator need not be the address space's own thread
/// (`process_madvise`, writeback refreshing a shared file page in every
/// mapper, swap-out, NUMA hinting, the OOM reaper), so even a single-threaded
/// tag-0 address space can be live on another CPU while it is changed. The
/// remote half interrupts only CPUs whose CR3 holds the owner's root
/// (`tlb_shootdown::shootdown_owned`), so an address space changing itself
/// with no other CPU holding its root sends no IPI.
#[cfg(target_arch = "x86_64")]
#[inline]
const fn ordinary_mutation_needs_remote_tlb(tag: u16, vm_shared: bool) -> bool {
    let _ = (tag, vm_shared);
    true
}

impl AddressSpace {
    /// This address space's randomized mmap floor — Linux's `mm->mmap_base`.
    /// Test-only: a case that builds its own layout in the mmap arena has to
    /// start from this, not from `MMAP_CURSOR_BASE`, or the gap scanner will
    /// place relocations somewhere the case did not predict.
    pub fn __test_mmap_floor(&self) -> u64 {
        self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// The live mmap cursor. Test-only: lets a case observe that fresh
    /// address spaces are randomized rather than all starting at the floor.
    pub fn __test_mmap_cursor(&self) -> u64 {
        self.mmap_cursor.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Floor of the per-AS mmap arena. Every fresh address space starts its
    /// cursor at a randomized offset above this, via
    /// [`crate::kaslr::user_mmap_slot`] — so this is the bottom of the window,
    /// not the first address handed out.
    ///
    /// It used to BE the first address handed out, identically in every
    /// process: `user_mmap_slot` existed, was tested, and had no caller, so
    /// `kaslr.rs` described "kernel + userspace ASLR" while user mappings
    /// landed at a fixed address in every address space.
    ///
    /// Randomization happens in the fresh-AS constructors only.
    /// `clone_for_fork` inherits the parent's cursor, which is what Linux
    /// does: `arch_pick_mmap_base` runs at exec, and fork keeps the layout it
    /// was given.
    pub const MMAP_CURSOR_BASE: u64 = 0x0000_4080_0000_0000;

    /// Ceiling of the no-hint mmap window. The user stack lives at the
    /// TOP of the user half (below `DEFAULT_USER_STACK_TOP`)
    /// and grows down, so the mmap arena must stop well below it: this
    /// leaves ~1 TiB of stack-growth headroom above the window while
    /// still giving mmap a ~63 TiB arena. `bump_mmap_cursor_past`
    /// ignores regions at/above this ceiling (the stack), so
    /// registering the high-addressed stack region can't drag the cursor
    /// up into the stack. Without that, the cursor climbed to the stack
    /// top and subsequent no-hint mmaps (notably 2nd+ thread stacks)
    /// were handed VAs that overlapped the stack and then straddled the
    /// 0x0000_8000_0000_0000 canonical boundary — a non-canonical store
    /// there #GP-kills the faulting thread, silently wedging every
    /// multithreaded process that spawned a second thread.
    pub const MMAP_WINDOW_TOP: u64 = 0x0000_7F00_0000_0000;

    /// End of an IA-32 (compat) task's address space — Linux's
    /// `IA32_PAGE_OFFSET`, which `TASK_SIZE`/`STACK_TOP` are for a task with
    /// `TIF_ADDR32` (`arch/x86/include/asm/page_64_types.h`). The last page
    /// below 4 GiB stays unmapped, as it does under a 64-bit kernel. Every
    /// address a 32-bit pointer can name and the kernel may hand out lies
    /// below this.
    pub const COMPAT32_TASK_SIZE: u64 = 0xFFFF_E000;

    /// Floor of an IA-32 address space's mmap window:
    /// `__TASK_UNMAPPED_BASE(TASK_SIZE_32)` = `PAGE_ALIGN(TASK_SIZE_32 / 3)`,
    /// Linux's `mmap_compat_legacy_base` before randomization. NARF lays a
    /// compat address space out bottom-up from here — the layout Linux uses
    /// under `vm.legacy_va_layout` or `ADDR_COMPAT_LAYOUT` — as it lays the
    /// 64-bit one out bottom-up from [`Self::MMAP_CURSOR_BASE`].
    pub const COMPAT32_MMAP_BASE: u64 = 0x5555_5000;

    /// Ceiling of an IA-32 address space's no-hint mmap window. The stack begins
    /// below [`Self::COMPAT32_TASK_SIZE`] and grows down; this leaves the default
    /// RLIMIT_STACK of 8 MiB free of kernel-chosen mappings, whatever the stack
    /// was randomized by, and `stack_guard_gap` with it.
    pub const COMPAT32_MMAP_WINDOW_TOP: u64 = 0xFE00_0000;

    /// Linux's default `vm.mmap_min_addr` (`CONFIG_DEFAULT_MMAP_MIN_ADDR`):
    /// the lowest address a user `MAP_FIXED` may name in an IA-32 address
    /// space, whose whole layout lies below 4 GiB.
    pub const COMPAT32_MMAP_MIN_ADDR: u64 = 0x1_0000;

    /// The `[base, top)` mmap window for an address space whose floor is
    /// `floor`. A compat floor lies below 4 GiB, which no 64-bit floor can
    /// (those start at [`Self::MMAP_CURSOR_BASE`]), so the floor alone says
    /// which layout an address space has — and fork, which copies it,
    /// inherits that layout with it.
    #[inline]
    const fn mmap_window_for_floor(floor: u64) -> (u64, u64) {
        if floor < Self::COMPAT32_TASK_SIZE {
            (Self::COMPAT32_MMAP_BASE, Self::COMPAT32_MMAP_WINDOW_TOP)
        } else {
            (Self::MMAP_CURSOR_BASE, Self::MMAP_WINDOW_TOP)
        }
    }

    /// This address space's `[base, top)` no-hint mmap window.
    #[inline]
    fn mmap_window(&self) -> (u64, u64) {
        Self::mmap_window_for_floor(self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed))
    }

    /// Was this address space laid out for an IA-32 task
    /// ([`Self::new_for_user_compat32`])? Linux keeps the same fact as
    /// `TIF_ADDR32` / `mmap_is_ia32()`; here it is the address space's
    /// mmap floor lying under [`Self::COMPAT32_TASK_SIZE`].
    #[inline]
    pub fn is_compat32_layout(&self) -> bool {
        self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed) < Self::COMPAT32_TASK_SIZE
    }

    /// This address space's randomized mmap floor — Linux's `mm->mmap_base`
    /// (bottom-up). Fixed for the address space's life and inherited by fork.
    #[inline]
    pub fn mmap_floor(&self) -> u64 {
        self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// End of the mappable user half: 1 << 47 is the first
    /// non-canonical low address on x86_64, and NARF's user layout
    /// (binary / interp / mmap arena / stack) tops out below it on
    /// both arches. `map_region` / `grow_region` reject anything
    /// crossing this so a user-controlled base (MAP_FIXED hint,
    /// shmat addr, mremap grow) can never register a region the
    /// paging layer can't legally install — x86_64 `map_4kb` returns
    /// `NonCanonical` for such a VA, which `materialize` treats as a
    /// can't-happen invariant violation and panics on.
    ///
    /// On x86_64 this is Linux's `TASK_SIZE_MAX`, one page below 1 << 47: an
    /// instruction that ended at 1 << 47 would have a return address that is
    /// not canonical, which `sysretq` and `iretq` fault on.
    #[cfg(not(target_arch = "aarch64"))]
    pub const USER_HALF_END: u64 = 0x0000_7FFF_FFFF_F000;
    #[cfg(target_arch = "aarch64")]
    pub const USER_HALF_END: u64 = 0x0000_8000_0000_0000;

    /// Floor of the window where a *user-directed* fixed mapping may
    /// land: Linux's default `vm.mmap_min_addr`
    /// (`CONFIG_DEFAULT_MMAP_MIN_ADDR`), the same 64 KiB boundary
    /// [`Self::COMPAT32_MMAP_MIN_ADDR`] uses for IA-32 address spaces.
    /// It used to be 512 GiB, guarding PML4[0] while that slot carried
    /// the kernel low identity map shared into every user PML4: a user
    /// mapping there would either hit a kernel huge page
    /// (`EncounteredHugePage`) or plant user PTEs inside KERNEL-SHARED
    /// page tables, leaking the mapping into every address space. That
    /// rationale is gone: since e9011c1 PML4[0] is left empty and
    /// address-space-private in user PML4s (`new_user_pml4_on`), the
    /// kernel reaches RAM through the high-half direct map instead, and
    /// the loader already places stock ET_EXEC images at 0x400000
    /// there; on aarch64 the user TTBR0 root starts empty with the
    /// kernel in TTBR1, so the rationale never applied. What remains is
    /// the low-address hardening Linux gets from `mmap_min_addr` — the
    /// null page and the first 64 KiB stay unmappable so a null
    /// dereference faults instead of landing in user-controlled memory.
    /// Policy is enforced where a user names an address (`sys_mmap`
    /// MAP_FIXED, `sys_mremap` MREMAP_FIXED, `sys_shmat`, the ELF
    /// loader's `PT_LOAD` segments and the IA-32 heap that starts after
    /// them), not in `map_region` —
    /// kernel-internal callers and unit tests still place structural
    /// regions at low VAs.
    pub const USER_FIXED_FLOOR: u64 = 0x1_0000;

    /// Fresh address space with no regions. Stage-4 arch backend
    /// must assign `root` to a freshly-allocated page-table frame.
    pub fn empty() -> Self {
        let floor = crate::kaslr::user_mmap_slot(Self::MMAP_CURSOR_BASE);
        Self {
            root: PhysAddr::new(0),
            _memory: crate::KernelCharge::NONE,
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            #[cfg(target_arch = "x86_64")]
            context_tag: crate::asid_alloc::DomainTag::RESERVED,
            #[cfg(target_arch = "aarch64")]
            context_id: core::sync::atomic::AtomicU64::new(0),
            regions: RegionTable::new().into_lock(),
            total_vm_pages: core::sync::atomic::AtomicU64::new(0),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            vma_transaction: vma_lock::VmaLock::new(),
            deferred_flush: IrqSafeSpinLock::new(DeferredFlush::default()),
            mmap_cursor: core::sync::atomic::AtomicU64::new(floor),
            mmap_floor: core::sync::atomic::AtomicU64::new(floor),
            mmap_placements: IrqSafeSpinLock::new(Vec::new()),
            brk_top: core::sync::atomic::AtomicU64::new(0),
            stack_top: core::sync::atomic::AtomicU64::new(0),
            program_data_bytes: core::sync::atomic::AtomicU64::new(0),
            vm_shared: core::sync::atomic::AtomicBool::new(false),
            numa_hints: IrqSafeSpinLock::new(NumaHints::new()),
            membarrier_task_state: core::sync::atomic::AtomicU32::new(0),
            protection_keys: crate::pkeys::ProtectionKeys::new(),
            soft_dirty: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The protection keys that this address space has allocated.
    pub fn protection_keys(&self) -> &crate::pkeys::ProtectionKeys {
        &self.protection_keys
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn __test_fail_next_region_index_reserve(&self) {
        self.regions.lock().by_base.fail_next_reserve_for_test();
    }

    /// Does `[base, base+len)` overlap any HUGE mapping?
    ///
    /// Huge mappings live in their own `huge_regions` vector, not in
    /// `regions`, so [`Self::perms_intersecting`] cannot see them. A caller
    /// that asks "is anything already here?" and consults only the base-page
    /// VMAs gets the wrong answer over a hugetlb mapping — which is exactly
    /// what made `MAP_FIXED_NOREPLACE` replace one instead of reporting
    /// -EEXIST. The admission path already scans this vector for overlap
    /// (see `map_huge_region_locked`); this exposes the same predicate to
    /// the syscall layer instead of leaving it to re-derive it.
    pub fn huge_intersects(&self, base: VirtAddr, len: u64) -> bool {
        let lo = base.as_u64();
        let Some(hi) = lo.checked_add(len) else {
            return false;
        };
        self.huge_regions.lock().iter().any(|r| {
            let rb = r.base.as_u64();
            rb < hi && lo < rb + r.len
        })
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn __test_huge_region_perms(&self, base: VirtAddr) -> Option<RegionPerms> {
        self.huge_regions
            .lock()
            .iter()
            .find(|region| region.base == base)
            .map(|region| region.perms)
    }

    /// Stable identity of this address-space incarnation.
    ///
    /// The value is unique for the kernel lifetime and is allocated once per
    /// address space, never once per mapping operation.
    pub fn identity(&self) -> u64 {
        use core::sync::atomic::Ordering;

        let current = self.address_space_id.load(Ordering::Acquire);
        if current != 0 {
            return current;
        }
        let candidate = allocate_address_space_id();
        match self.address_space_id.compare_exchange(
            0,
            candidate,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => candidate,
            Err(installed) => installed,
        }
    }

    /// Fire the interval notifiers registered on this address space over
    /// `[start, end)` (see [`crate::mmu_notifier`]). Callers hold the mapping
    /// lock that serializes the translation change they are making and fire
    /// before releasing any frame that change retires.
    #[inline]
    fn notify_invalidate(
        &self,
        start: u64,
        end: u64,
        event: crate::mmu_notifier::MmuNotifierEvent,
    ) {
        if crate::mmu_notifier::active() {
            crate::mmu_notifier::invalidate_range(self.identity(), start, end, event);
        }
    }

    /// Fire `Release` on every interval notifier of this address space and
    /// retire them; see [`crate::mmu_notifier`].
    #[inline]
    fn notify_release(&self) {
        if crate::mmu_notifier::active() {
            crate::mmu_notifier::release_address_space(self.identity());
        }
    }

    /// Register one scheduler task which may execute through this address
    /// space. The scheduler calls this before publishing the task.
    pub fn scheduler_attach_user_task(&self) {
        self.membarrier_task_state
            .fetch_update(
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
                |state| {
                    let count = state >> LIVE_USER_TASKS_SHIFT;
                    count
                        .checked_add(1)
                        .filter(|next| *next <= (u32::MAX >> LIVE_USER_TASKS_SHIFT))
                        .map(|next| {
                            (state & MEMBARRIER_STATE_MASK) | (next << LIVE_USER_TASKS_SHIFT)
                        })
                },
            )
            .expect("address-space live-task count overflow");
    }

    /// Retire one scheduler task after its final poll. The zero transition is
    /// the OOM reaper's quiescence event: no task can newly fault or contend a
    /// VMA lock through this address space after it becomes visible.
    ///
    /// Returns `true` for that zero transition — Linux `mmput` dropping the
    /// last `mm_users` reference — after which the caller runs
    /// [`Self::exit_mmap`] once it holds no lock the teardown cannot run
    /// under.
    pub fn scheduler_detach_user_task(&self) -> bool {
        let previous = self
            .membarrier_task_state
            .fetch_update(
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
                |state| {
                    let count = state >> LIVE_USER_TASKS_SHIFT;
                    count.checked_sub(1).map(|next| {
                        (state & MEMBARRIER_STATE_MASK) | (next << LIVE_USER_TASKS_SHIFT)
                    })
                },
            )
            .expect("address-space live-task count underflow");
        if previous >> LIVE_USER_TASKS_SHIFT == 1 {
            crate::oom::wake_reaper_if_pending();
            return true;
        }
        false
    }

    /// The caller was the last user (`mm_users`), or is the only one and will not
    /// use this address space again: what its mappings hold for a user goes now, and
    /// not with the last reference. Does nothing while there are others. No lock may
    /// be held. Returns whether the caller must run [`Self::exit_mmap`] itself, and
    /// not leave it for later.
    pub fn release_unused(&self) -> bool {
        let state = self
            .membarrier_task_state
            .load(core::sync::atomic::Ordering::Acquire);
        let id = self
            .address_space_id
            .load(core::sync::atomic::Ordering::Acquire);
        if state >> LIVE_USER_TASKS_SHIFT > 1 || id == 0 {
            return false;
        }
        // Not called under its lock, like the drop hook.
        let hook = *ADDRESS_SPACE_UNUSED_HOOK.lock();
        hook.is_some_and(|hook| hook(id))
    }

    /// Run the drop hook: nothing is mapped here any more, so what the mappings
    /// held can go (Linux `exit_mmap`'s `remove_vma`). No lock may be held, since a
    /// file or a driver's buffer may go for good.
    fn release_owners(&self) {
        let id = self
            .address_space_id
            .load(core::sync::atomic::Ordering::Acquire);
        if id == 0 {
            return;
        }
        // Copy the hook out and drop the guard BEFORE calling it. As
        // `if let Some(hook) = *ADDRESS_SPACE_DROP_HOOK.lock()` the guard
        // lived through the call, so `mapped_file::drop_address_space` —
        // which drops every file owner, i.e. arbitrary destructors — ran
        // holding this GLOBAL IrqSafeSpinLock with IRQs masked. Once
        // teardown moved into a stackful reclaim task, a destructor that
        // cooperatively yielded parked with the lock held and every CPU
        // tearing down another address space spun on it forever.
        let hook = *ADDRESS_SPACE_DROP_HOOK.lock();
        if let Some(hook) = hook {
            hook(id);
        }
    }

    /// Linux `mm->total_vm`, in pages.
    pub fn total_vm(&self) -> u64 {
        self.regions.lock().mapped_bytes() >> 12
    }

    /// [`Self::total_vm`] as the last operation on the mappings left it, for a caller
    /// that may hold any lock.
    pub fn total_vm_hint(&self) -> u64 {
        self.total_vm_pages
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Whether what is mapped, hugetlb mappings aside, stays within `RLIMIT_AS` and
    /// `RLIMIT_DATA`: `may_expand_vm` for a program whose mappings were made without
    /// asking for each.
    pub fn is_within(&self, limits: MremapLimits) -> bool {
        let regions = self.regions.lock();
        let data = regions.data_mapped_bytes() >> 12;
        let data_limit = match limits.data_bytes {
            // "Workaround for Valgrind": a soft limit of 0 leaves the hard one.
            0 => limits.data_max_bytes,
            soft => soft,
        };
        regions.mapped_bytes() >> 12 <= limits.address_space_bytes >> 12 && data <= data_limit >> 12
    }

    /// [`RegionTable::settle_commit`] of this space's `regions`, whose lock is held.
    fn settle_commit(&self, regions: &mut RegionTable, charge: Committed) {
        regions.settle_commit(charge);
        self.total_vm_pages.store(
            regions.mapped_bytes() >> 12,
            core::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Whether the mappings count in `vm_committed_as`. execve has the new program's
    /// memory counted as if the old one was unmapped by then (`setup_new_exec`), which
    /// it is once the new one is complete. Nobody but a program that ends may run in
    /// a space that does not count: who finds that another one does has it count
    /// again, for which `vm.overcommit_memory` is not asked.
    pub fn count_committed(&self, counts: bool) {
        let mut regions = self.regions.lock();
        regions.commit_given_up = !counts;
        regions.settle_commit(Committed::new());
    }

    /// How many pages the mappings hold of `vm_committed_as` ([`crate::commit`]).
    pub fn committed_pages(&self) -> u64 {
        self.regions.lock().commit.pages()
    }

    /// Linux `mmget_not_zero`: take a user reference (`mm_users`) for the
    /// duration of an access to another task's memory, unless the last user
    /// is already gone — then `exit_mmap` has run or is running, and the
    /// caller must fail as Linux does (`-ESRCH`, `-EIO`, a short or empty
    /// read). While the returned [`MmUser`] lives, `exit_mmap` cannot start;
    /// dropping it is `mmput`, and the drop that ends the last user runs
    /// `exit_mmap` itself. An `Arc` alone (`mm_count`) keeps only the struct.
    pub fn mmget_not_zero(self: &alloc::sync::Arc<Self>) -> Option<MmUser> {
        self.membarrier_task_state
            .fetch_update(
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
                |state| {
                    let count = state >> LIVE_USER_TASKS_SHIFT;
                    if count == 0 || count >= u32::MAX >> LIVE_USER_TASKS_SHIFT {
                        return None;
                    }
                    Some((state & MEMBARRIER_STATE_MASK) | ((count + 1) << LIVE_USER_TASKS_SHIFT))
                },
            )
            .ok()
            .map(|_| MmUser {
                space: self.clone(),
                put: false,
            })
    }

    /// Users of this address space (Linux `mm_users`): scheduler tasks which
    /// may still execute through it plus [`MmUser`] references held by
    /// accessors of its memory — as opposed to the `Arc` count, `mm_count`.
    pub fn scheduler_user_tasks(&self) -> u32 {
        self.membarrier_task_state
            .load(core::sync::atomic::Ordering::Acquire)
            >> LIVE_USER_TASKS_SHIFT
    }

    /// Whether every scheduler task which could execute through this address
    /// space has completed its final poll.
    pub(crate) fn user_tasks_quiesced(&self) -> bool {
        self.membarrier_task_state
            .load(core::sync::atomic::Ordering::Acquire)
            & LIVE_USER_TASKS_MASK
            == 0
    }

    /// Temporarily remove one private resident 4 KiB leaf so its next access
    /// reports the accessing CPU's NUMA locality through a hint fault.
    ///
    /// Returns `Ok(false)` when the address is not an eligible resident base
    /// page (hole, lazy page, shared/locked mapping, or already sampled).
    ///
    /// # Safety
    /// `self.root` must be a live user page-table root and address-space
    /// teardown must not race this operation.
    pub unsafe fn protect_numa_hint_page(
        &self,
        vaddr: VirtAddr,
    ) -> Result<bool, AddressSpaceError> {
        let page = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let regions = self.regions.lock();
        let Some(region) = regions.containing(page.as_u64()) else {
            return Ok(false);
        };
        if region.perms.contains(RegionPerms::SHARED) || region.perms.contains(RegionPerms::LOCKED)
        {
            return Ok(false);
        }
        let index = ((page.as_u64() - region.base.as_u64()) >> 12) as usize;
        if region.phys.get(index).is_none_or(|phys| phys.raw() == 0) {
            return Ok(false);
        }
        let mut hints = self.numa_hints.lock();
        if hints.pages[..hints.len].contains(&page.as_u64()) || hints.len == MAX_NUMA_HINTS {
            return Ok(false);
        }
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: page belongs to the live private region resolved above.
            let removed = unsafe { crate::x86_64::paging::unmap_4kb_local(self.root, page) };
            if removed.is_err() {
                return Ok(false);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: page belongs to the live private region resolved above.
            let removed = unsafe { crate::aarch64::paging::unmap_4kb(self.root, page) };
            if removed.is_err() {
                return Ok(false);
            }
        }
        let index = hints.len;
        hints.pages[index] = page.as_u64();
        hints.len += 1;
        drop(hints);
        // Before the region lock goes: whoever holds it next takes an absent
        // leaf for a flushed one, and may free the frame.
        self.flush_region_broadcast(page, 1);
        drop(regions);
        Ok(true)
    }

    /// Consume a recorded NUMA hint for `vaddr`.
    ///
    /// A true result gives the fault handler exclusive responsibility for
    /// restoring or migrating the still-owned backing page.
    /// Drop recorded NUMA hints overlapping `[lo, hi)`. Hints are
    /// keyed by VA only, so an unmap must retire them before the
    /// VA can be reused by an unrelated mapping.
    pub fn clear_numa_hints_range(&self, lo: u64, hi: u64) {
        let mut hints = self.numa_hints.lock();
        let mut i = 0;
        while i < hints.len {
            if hints.pages[i] >= lo && hints.pages[i] < hi {
                hints.len -= 1;
                let last = hints.len;
                hints.pages[i] = hints.pages[last];
                hints.pages[last] = 0;
            } else {
                i += 1;
            }
        }
    }

    pub fn take_numa_hint(&self, vaddr: VirtAddr) -> bool {
        let page = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let mut hints = self.numa_hints.lock();
        let Some(index) = hints.pages[..hints.len]
            .iter()
            .position(|candidate| *candidate == page.as_u64())
        else {
            return false;
        };
        hints.len -= 1;
        let last = hints.len;
        hints.pages[index] = hints.pages[last];
        hints.pages[last] = 0;
        true
    }

    /// Find the first eligible resident base page at or after `start`.
    /// This is allocation-free so a timer-return sampling hook can use it.
    pub fn next_numa_hint_candidate(&self, start: VirtAddr) -> Option<VirtAddr> {
        let start = start.as_u64() & !0xFFF;
        let regions = self.regions.lock();
        regions.next_numa_hint_candidate(start)
    }

    /// Mark this AS as shared by a `CLONE_VM` clone (thread creation).
    /// One-way: once multi-resident, lifecycle operations must continue to
    /// account for possible concurrent owners even after threads exit.
    pub fn mark_vm_shared(&self) {
        self.vm_shared
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// Whether this AS has ever had concurrent `CLONE_VM` owners.
    #[inline]
    pub fn is_vm_shared(&self) -> bool {
        self.vm_shared.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Whether a mutation of this address space can leave a stale translation
    /// on another x86 CPU: always (see `ordinary_mutation_needs_remote_tlb`).
    /// A nonzero lifetime PCID may remain cached on every CPU in its residency
    /// history; any root, tag 0 included, may be live on another CPU while a
    /// foreign mutator changes it.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    fn needs_remote_tlb_invalidation(&self) -> bool {
        ordinary_mutation_needs_remote_tlb(self.translation_tag(), self.is_vm_shared())
    }

    /// The PCID or ASID of this address space, or zero. A PCID is owned until
    /// final `Drop` retires it, and zero is the flushing fallback. An ASID can
    /// change whenever the address space is activated, and zero means that it
    /// never was.
    #[inline]
    pub fn translation_tag(&self) -> u16 {
        #[cfg(target_arch = "x86_64")]
        {
            self.context_tag.tag
        }
        #[cfg(target_arch = "aarch64")]
        {
            crate::aarch64::context::asid_of(&self.context_id)
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            0
        }
    }

    /// Test-only: give up this address space's lifetime PCID and run it
    /// on the tag-0 flushing fallback, the context `allocate_process_context`
    /// hands out on tag exhaustion and to every address space on a machine
    /// without PCIDE+INVPCID. Lets SMP cases cover that path where process
    /// PCIDs are available.
    ///
    /// # Safety
    /// No CPU may have activated this address space yet.
    #[cfg(target_arch = "x86_64")]
    #[doc(hidden)]
    pub unsafe fn __test_use_flushing_context(&mut self) {
        crate::asid_alloc::release_process_context(self.context_tag);
        self.context_tag = crate::asid_alloc::DomainTag::RESERVED;
    }

    /// `membarrier(2)` registration state for this address space — Linux's
    /// `atomic_read(&mm->membarrier_state)`.
    ///
    /// Bit values are the `MEMBARRIER_STATE_*` enum from
    /// `include/linux/sched/mm.h`; the syscall layer owns their meaning, this
    /// is only the storage.
    #[inline]
    pub fn membarrier_state(&self) -> u32 {
        self.membarrier_task_state
            .load(core::sync::atomic::Ordering::Acquire)
            & MEMBARRIER_STATE_MASK
    }

    /// Set `bits` in the `membarrier(2)` registration state, returning the
    /// state as it was before. Linux's `atomic_or`: registration is
    /// monotonic within an address space's lifetime, and concurrent
    /// registration from two CLONE_VM peers must not lose either bit.
    #[inline]
    pub fn membarrier_state_or(&self, bits: u32) -> u32 {
        assert_eq!(bits & !MEMBARRIER_STATE_MASK, 0);
        self.membarrier_task_state
            .fetch_or(bits, core::sync::atomic::Ordering::AcqRel)
            & MEMBARRIER_STATE_MASK
    }

    /// Keep pages of this address space from going to or coming back from
    /// swap until the guard is dropped, after waiting for those on their way.
    /// The wait may sleep.
    ///
    /// Taken around a VMA operation (`mprotect`, `munmap`, a destructive
    /// `MAP_FIXED`, `mremap`, ...), just before its first spinlock: the
    /// operation refuses a range with a page in transit, and cannot wait for
    /// the page itself. The caller must not hold a spinlock, and must not
    /// touch user memory or fault a page in before it drops the guard, since
    /// a swapped-out page could not come back.
    pub fn quiesce_swap(&self) -> SwapQuiesced<'_> {
        self.vma_transaction.quiesce_swap()
    }

    /// Run one compound VMA mutation while excluding CLONE_VM peers.
    ///
    /// Callers that must snapshot externally-owned shared backing use this as
    /// the outer transaction, then take
    /// [`with_address_space_shared_mapping_transaction`] before calling a
    /// `*_shared_region_locked` method. The lock order is therefore always AS
    /// VMA -> shared-owner shard -> huge table -> regular table.
    pub fn with_vma_transaction<R>(&self, body: impl FnOnce() -> R) -> R {
        let _guard = self.vma_transaction.lock();
        body()
    }

    /// Return permissions for an exact base-page VMA without cloning its
    /// proportional backing metadata.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] while using the
    /// result to authorize a subsequent structural operation.
    pub unsafe fn exact_region_perms_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Option<RegionPerms> {
        self.regions
            .lock()
            .get(base.as_u64())
            .filter(|region| region.len == len)
            .map(|region| region.perms)
    }

    /// Make `[base, base + len)` its own base-page VMA and return that VMA's
    /// permissions. An exact-fit region is returned as-is. A wider covering
    /// region — the product of anonymous coalescing — is split metadata-only
    /// at the interval's edges, exactly like Linux splits a VMA for an
    /// `mremap` of an interior range. Backing pages keep their virtual
    /// addresses, PTEs, reverse-map owners, and COW refcounts; each fragment
    /// owns the `phys` prefix slice for its own pages, so no TLB or
    /// page-table work happens here.
    ///
    /// Only ordinary mergeable private-anonymous VMAs are split: every other
    /// kind (`SHARED`, file-backed, brk, stack, special) never coalesces
    /// beyond what its owner published, so exact fit remains their only
    /// legal shape and anything else reports `Unmapped`. Deferred demand and
    /// COW page claims inside the original VMA are cancelled with the same
    /// replacement semantics as any other structural split, and every
    /// fragment receives a fresh publication generation.
    ///
    /// The caller has room for the two more mappings this may leave
    /// ([`Self::admit_more_mappings`]).
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`].
    pub unsafe fn carve_exact_private_region_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<RegionPerms, AddressSpaceError> {
        let lo = base.as_u64();
        let hi = lo.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;
        if len == 0 {
            return Err(AddressSpaceError::Unmapped);
        }
        let mut regions = self.regions.lock();
        let (rb, re, perms, head_pages, mid_phys, tail_phys) = {
            let covering = regions
                .containing(lo)
                .filter(|region| hi <= region.base.as_u64().saturating_add(region.len))
                .ok_or(AddressSpaceError::Unmapped)?;
            let rb = covering.base.as_u64();
            let re = rb.saturating_add(covering.len);
            if rb == lo && re == hi {
                return Ok(covering.perms);
            }
            if !covering.perms.contains(RegionPerms::ANON_MERGEABLE)
                && !covering.perms.contains(RegionPerms::STACK_SEGMENT)
            {
                return Err(AddressSpaceError::Unmapped);
            }
            // Build the detached backing fragments before any structural
            // mutation so an allocation failure leaves the VMA untouched.
            // `Region::phys` is a materialized prefix — slots past its
            // length are demand-zero — so a fragment starting past the
            // prefix simply owns an empty (all-lazy) list.
            let head_pages = ((lo - rb) >> 12) as usize;
            let mid_pages = ((hi - lo) >> 12) as usize;
            let suffix = |start: usize, count: usize| {
                covering
                    .phys
                    .try_window(start, count)
                    .map_err(|_| AddressSpaceError::AllocationFailed)
            };
            let mid_phys = suffix(head_pages, mid_pages)?;
            let tail_phys = suffix(head_pages + mid_pages, usize::MAX)?;
            (rb, re, covering.perms, head_pages, mid_phys, tail_phys)
        };
        // At most two additional index nodes: the original node is reused by
        // whichever fragment is inserted first.
        regions.try_reserve_nodes(2)?;
        let mut head = regions
            .remove(rb)
            .expect("carved VMA disappeared under the region lock");
        if head_pages > 0 {
            head.len = lo - rb;
            head.phys.truncate(head_pages);
            assert!(regions.insert_reserved(head).is_none());
        }
        assert!(regions
            .insert_reserved(Region {
                base: VirtAddr::new(lo),
                len: hi - lo,
                perms,
                phys: mid_phys,
            })
            .is_none());
        if re > hi {
            assert!(regions
                .insert_reserved(Region {
                    base: VirtAddr::new(hi),
                    len: re - hi,
                    perms,
                    phys: tail_phys,
                })
                .is_none());
        }
        Ok(perms)
    }

    /// Return permissions for the one base-page VMA covering `[base, base +
    /// len)` without cloning proportional backing metadata. A zero-length
    /// query identifies the VMA containing `base`, as required by Linux's
    /// `old_len == 0` shared-mremap duplication path.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] while using the
    /// result to authorize a subsequent structural operation.
    pub unsafe fn region_perms_covering_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Option<RegionPerms> {
        let lo = base.as_u64();
        let hi = lo.checked_add(len)?;
        self.regions
            .lock()
            .containing(lo)
            .filter(|region| hi <= region.base.as_u64().saturating_add(region.len))
            .map(|region| region.perms)
    }

    /// Whether any base-page VMA overlapping `[base, base + len)` carries
    /// `perms`, without cloning proportional backing metadata.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] while using the
    /// answer to choose a subsequent structural operation.
    pub unsafe fn range_intersects_perms_locked(
        &self,
        base: VirtAddr,
        len: u64,
        perms: RegionPerms,
    ) -> bool {
        let lo = base.as_u64();
        let hi = lo.saturating_add(len);
        self.regions
            .lock()
            .overlapping_any(lo, hi, |region| region.perms.contains(perms))
    }

    /// Atomically reserve `bytes` of contiguous virtual address
    /// from the per-AS mmap cursor and return the base. Bytes are
    /// page-rounded by the caller; this routine just bumps.
    ///
    /// The bump is the whole reservation, so it outlives the call but never
    /// returns VA: it serves the exec-time loader, which places the
    /// interpreter in a fresh address space. A runtime no-hint mapping uses
    /// [`Self::place_mmap_va`], which reuses what munmap returned.
    #[inline]
    pub fn reserve_mmap_va(&self, bytes: u64) -> u64 {
        use core::sync::atomic::Ordering;
        // O(1): the cursor is kept past every region ever mapped into the
        // mmap range (see `bump_mmap_cursor_past`, called from
        // `map_region`), so a plain bump never collides with an existing
        // mapping — including regions placed out-of-band (bootstrap
        // channel buffers, MAP_FIXED overlays) that didn't go through here.
        //
        // The cursor is monotonic (munmap does not reclaim VA), so it can
        // only climb. CAS the bump against `MMAP_WINDOW_TOP` so it FAILS
        // CLOSED at the ceiling: returning 0 (an invalid base the caller
        // maps to -ENOMEM) instead of marching into the stack reserve and
        // then across the non-canonical boundary — which would silently
        // re-create the #GP-kill the window was introduced to prevent.
        let bytes = bytes.max(0x1000);
        let (_, window_top) = self.mmap_window();
        let mut cur = self.mmap_cursor.load(Ordering::Relaxed);
        loop {
            let end = cur.saturating_add(bytes);
            if end > window_top {
                return 0; // arena exhausted → caller returns -ENOMEM
            }
            match self.mmap_cursor.compare_exchange_weak(
                cur,
                end,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return cur,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Read the current default mmap candidate without consuming it: the
    /// high-water cursor when the interval there is free, otherwise the first
    /// free hole above the floor, as [`Self::place_mmap_va`] chooses.
    /// Publication paths which must prepare file/SysV ownership for the exact
    /// destination use this under the VMA transaction, then rely on the
    /// successful map/alias operation to advance the cursor. `MappingLimit`
    /// means no gap of `len` is free in the window.
    ///
    /// # Safety
    /// The caller must hold this address space's VMA transaction continuously
    /// from this read through either publication or abandonment of the plan.
    pub unsafe fn mmap_cursor_candidate_locked(
        &self,
        len: u64,
    ) -> Result<VirtAddr, AddressSpaceError> {
        if len == 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let placements = self.mmap_placements.lock();
        let floor = self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed);
        let cursor = self.mmap_cursor.load(core::sync::atomic::Ordering::Relaxed);
        Self::find_unmapped_area_locked(
            &regions,
            &huge,
            &placements,
            self.mmap_window(),
            floor,
            cursor,
            len,
            4096,
        )
        .map(VirtAddr::new)
    }

    /// Choose where a no-hint mapping of `bytes` aligned to `align` goes —
    /// Linux's `get_unmapped_area` for `mmap(NULL, ...)`, `shmat(id, NULL)`:
    /// the high-water candidate when the interval there is free, else the
    /// first aligned hole above the floor. Address space that munmap returned
    /// is therefore used again, and the only failure (`None`, which callers
    /// report as ENOMEM) is that no free gap of that length lies in the
    /// window — Linux's condition. A monotonic bump made the 2.6 GiB IA-32
    /// window run out after that much mapping and unmapping, however little
    /// stayed mapped (pressure-vessel's i386 `capsule-capture-libs` maps and
    /// unmaps several GiB of libraries one at a time).
    ///
    /// `bytes` is rounded up to whole pages (at least one). The interval is
    /// held until the returned [`MmapPlacement`] drops: publish the mapping
    /// at its base first; on any failure dropping it gives the VA back.
    pub fn place_mmap_va(&self, bytes: u64, align: u64) -> Option<MmapPlacement<'_>> {
        use core::sync::atomic::Ordering;
        if align < 4096 || !align.is_power_of_two() {
            return None;
        }
        let len = bytes.max(4096).checked_add(0xFFF)? & !0xFFF;
        let _vma = self.vma_transaction.lock();
        let base = {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let mut placements = self.mmap_placements.lock();
            placements.try_reserve(1).ok()?;
            let base = Self::find_unmapped_area_locked(
                &regions,
                &huge,
                &placements,
                self.mmap_window(),
                self.mmap_floor.load(Ordering::Relaxed),
                self.mmap_cursor.load(Ordering::Relaxed),
                len,
                align,
            )
            .ok()?;
            placements.push((base, base + len));
            base
        };
        // Keep the high-water fast path ahead of this interval, as the bump
        // did, so the next placement does not try it first.
        self.bump_mmap_cursor_past(base, len);
        Some(MmapPlacement {
            space: self,
            base,
            end: base + len,
        })
    }

    /// Select the first aligned free interval in the ordinary mmap window
    /// without consuming the monotonic compatibility cursor. Linux uses its
    /// regular unmapped-area search when `mremap(MREMAP_MAYMOVE)` must choose
    /// a destination; doing the same lets repeated moves reuse holes instead
    /// of spreading sparse VMAs and page tables across the high arena.
    ///
    /// # Safety
    /// The caller must hold this address space's VMA transaction continuously
    /// through publication or abandonment of the selected interval.
    pub unsafe fn mmap_unmapped_candidate_locked(
        &self,
        len: u64,
        align: u64,
    ) -> Result<VirtAddr, AddressSpaceError> {
        if len == 0 || len & 0xFFF != 0 || align < 4096 || !align.is_power_of_two() {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let placements = self.mmap_placements.lock();
        let floor = self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed);
        let window = self.mmap_window();
        Self::find_unmapped_area_locked(&regions, &huge, &placements, window, floor, 0, len, align)
            .map(VirtAddr::new)
    }

    /// Reserve an mmap window with an aligned base. Any alignment padding is
    /// consumed from the monotonic arena, preventing a later mapping from
    /// colliding with the gap.
    pub fn reserve_mmap_va_aligned(&self, bytes: u64, align: u64) -> u64 {
        use core::sync::atomic::Ordering;
        if align < 4096 || !align.is_power_of_two() {
            return 0;
        }
        let (_, window_top) = self.mmap_window();
        let mut cur = self.mmap_cursor.load(Ordering::Relaxed);
        loop {
            let Some(aligned) = cur.checked_add(align - 1).map(|v| v & !(align - 1)) else {
                return 0;
            };
            let Some(next) = aligned.checked_add(bytes.max(4096)) else {
                return 0;
            };
            if next > window_top {
                return 0;
            }
            match self
                .mmap_cursor
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return aligned,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Keep the mmap-allocation cursor past `region_end` when a region is
    /// mapped into the mmap window, so the next `reserve_mmap_va` can't
    /// hand back a colliding VA. No-op for regions that live outside the
    /// window: below it (program image / interp / brk) OR at/above it
    /// (the user stack, which sits at the very top of the
    /// user half). The latter exclusion is load-bearing — without it,
    /// registering the high-addressed stack region dragged the cursor up
    /// to the stack top, so subsequent (e.g. thread-stack) mmaps climbed
    /// into the stack and across the canonical boundary.
    fn bump_mmap_cursor_past(&self, region_base: u64, region_len: u64) {
        use core::sync::atomic::Ordering;
        let (window_base, window_top) = self.mmap_window();
        if !(window_base..window_top).contains(&region_base) {
            return;
        }
        let region_end = region_base.saturating_add(region_len);
        let mut cur = self.mmap_cursor.load(Ordering::Relaxed);
        while region_end > cur {
            match self.mmap_cursor.compare_exchange(
                cur,
                region_end,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Current program break (top of the `brk(2)` heap) for this address space,
    /// or `0` if `brk` has not been called yet (caller seeds the arena base).
    /// AS-scoped so `CLONE_VM` threads share it; see the `brk_top` field.
    pub fn brk_top(&self) -> u64 {
        self.brk_top.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Exclusive high end of the initial user stack, or 0 if no loader
    /// has recorded one. See the `stack_top` field.
    pub fn stack_top(&self) -> u64 {
        self.stack_top.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Record the initial user-stack top. Called once by the process
    /// loader, after stack-top randomisation has picked the value.
    pub fn set_stack_top(&self, top: u64) {
        self.stack_top
            .store(top, core::sync::atomic::Ordering::Release);
    }

    /// Publish the main executable's Linux `end_data - start_data` charge.
    /// The ELF loader calls this before making the task runnable.
    pub fn set_program_data_bytes(&self, bytes: u64) {
        self.program_data_bytes
            .store(bytes, core::sync::atomic::Ordering::Release);
    }

    /// Main executable bytes charged by Linux `RLIMIT_DATA`.
    pub fn program_data_bytes(&self) -> u64 {
        self.program_data_bytes
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Apply a Linux `brk(2)` request under one address-space VMA transaction.
    ///
    /// Policy rejection and mutation failure both return the unchanged break,
    /// as the raw Linux syscall does. Lazy page descriptors must be allocated
    /// by the caller outside this IRQ-safe transaction; if a CLONE_VM peer
    /// changed the break after that preparation, `NeedPages` requests an exact
    /// retry without publishing partial state.
    #[allow(clippy::too_many_arguments)]
    pub fn update_brk_limited(
        &self,
        heap_base: VirtAddr,
        arena_top: u64,
        requested: u64,
        lazy_pages: Vec<PhysAddr>,
        data_limit_bytes: u64,
        address_space_limit_bytes: u64,
        memlock_limit_bytes: u64,
        bypass_memlock_limit: bool,
    ) -> BrkUpdateResult {
        let vma_guard = self.vma_transaction.lock();
        let mut current = self.brk_top.load(core::sync::atomic::Ordering::Acquire);
        if current == 0 {
            current = heap_base.as_u64();
            self.brk_top
                .store(current, core::sync::atomic::Ordering::Release);
        }

        if requested == 0 {
            return BrkUpdateResult::Complete(current);
        }
        if requested < heap_base.as_u64() || requested > arena_top {
            return BrkUpdateResult::Complete(current);
        }

        // Linux performs RLIMIT_DATA admission before comparing page-aligned
        // breaks, so a same-page request cannot escape a non-page-aligned
        // limit. `requested >= heap_base` was established above.
        if data_limit_bytes != u64::MAX
            && requested
                .saturating_sub(heap_base.as_u64())
                .saturating_add(self.program_data_bytes())
                > data_limit_bytes
        {
            return BrkUpdateResult::Complete(current);
        }

        let current_aligned = current.saturating_add(0xFFF) & !0xFFF;
        let requested_aligned = requested.saturating_add(0xFFF) & !0xFFF;

        if requested <= current {
            if requested_aligned < current_aligned {
                // Linux rejects a shrink when no VMA intersects the old heap
                // tail. Generic MAP_FIXED punching treats an empty interval as
                // success, so retain this syscall-specific check here.
                let regions = self.regions.lock();
                let has_tail = regions.has_overlap(requested_aligned, current_aligned);
                drop(regions);
                if !has_tail
                    || self
                        .punch_fixed_locked(
                            VirtAddr::new(requested_aligned),
                            current_aligned - requested_aligned,
                        )
                        .is_err()
                {
                    return BrkUpdateResult::Complete(current);
                }
            }
            self.brk_top
                .store(requested, core::sync::atomic::Ordering::Release);
            return BrkUpdateResult::Complete(requested);
        }

        let pages = (requested_aligned - current_aligned) >> 12;
        if pages == 0 {
            self.brk_top
                .store(requested, core::sync::atomic::Ordering::Release);
            return BrkUpdateResult::Complete(requested);
        }
        let Ok(page_count) = usize::try_from(pages) else {
            return BrkUpdateResult::Complete(current);
        };
        // Demand-paged grow: the region's length is extended without materializing
        // any per-page phys slot, so the caller's `lazy_pages` pre-allocation is
        // no longer needed (pages fault in individually). Kept in the signature
        // for ABI stability with the fork/exec brk-inheritance paths.
        let _ = lazy_pages;

        // `do_brk_flags`: "if (mm->map_count > sysctl_max_map_count)".
        if self.admit_more_mappings(0).is_err() {
            return BrkUpdateResult::Complete(current);
        }

        // Linux compares total_vm + requested pages against RLIMIT_AS in
        // pages, effectively rounding a non-page-aligned byte limit down.
        if address_space_limit_bytes != u64::MAX {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let huge_bytes = huge
                .iter()
                .fold(0u64, |total, region| total.saturating_add(region.len));
            let accounted_pages = regions.mapped_bytes().saturating_add(huge_bytes) >> 12;
            drop(regions);
            drop(huge);
            if accounted_pages.saturating_add(pages) > (address_space_limit_bytes >> 12) {
                return BrkUpdateResult::Complete(current);
            }
        }

        let Ok((grow_hi, tail_perms)) = self.brk_extend_region_limited_locked(
            heap_base,
            current_aligned,
            page_count,
            memlock_limit_bytes,
            bypass_memlock_limit,
        ) else {
            return BrkUpdateResult::Complete(current);
        };
        self.brk_top
            .store(requested, core::sync::atomic::Ordering::Release);
        self.bump_mmap_cursor_past(current_aligned, grow_hi - current_aligned);
        drop(vma_guard);
        if tail_perms.contains(RegionPerms::LOCKED)
            && !tail_perms.contains(RegionPerms::LOCK_ONFAULT)
        {
            self.populate_locked_range_best_effort(current_aligned, grow_hi);
        }
        BrkUpdateResult::Complete(requested)
    }

    /// Extend the growable `brk(2)` heap at `heap_base` by `add_pages` pages at
    /// `[grow_lo, grow_lo + add_pages * 4096)`.
    ///
    /// Demand-paged: only the region's LENGTH is extended (O(1)); the backing
    /// `phys` list stays at its faulted prefix and each page materializes its
    /// slot on first fault. Nothing is pre-allocated, so an unused grown range
    /// costs nothing.
    ///
    /// Adjacent growth with identical permissions extends the last heap VMA in
    /// place. If `mlockall(MCL_FUTURE)` changed the inherited lock mode (or a
    /// fork left the old tail COW), a distinct tail VMA is required: extending
    /// the old one would retroactively change the status of earlier heap pages.
    ///
    /// `grow_lo` must be page-aligned and equal to the current end of the heap
    /// VMA (`heap_base + len`) when a heap VMA exists, or `heap_base` for the
    /// first grow. The appended tail must not overlap the successor VMA.
    pub fn brk_extend_region(
        &self,
        heap_base: VirtAddr,
        grow_lo: u64,
        add_pages: usize,
    ) -> Result<(), AddressSpaceError> {
        self.brk_extend_region_limited(heap_base, grow_lo, add_pages, u64::MAX, true)
    }

    /// Limit-enforcing `brk` growth transaction used by the Linux syscall.
    /// Demand-paged: extends the heap by `add_pages` pages of length; the pages
    /// materialize their backing individually on first fault.
    pub fn brk_extend_region_limited(
        &self,
        heap_base: VirtAddr,
        grow_lo: u64,
        add_pages: usize,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        let vma_guard = self.vma_transaction.lock();
        let (grow_hi, tail_perms) = self.brk_extend_region_limited_locked(
            heap_base,
            grow_lo,
            add_pages,
            limit_bytes,
            bypass_limit,
        )?;
        self.bump_mmap_cursor_past(grow_lo, grow_hi - grow_lo);
        drop(vma_guard);
        if tail_perms.contains(RegionPerms::LOCKED)
            && !tail_perms.contains(RegionPerms::LOCK_ONFAULT)
        {
            self.populate_locked_range_best_effort(grow_lo, grow_hi);
        }
        Ok(())
    }

    /// `brk_extend_region_limited` with the VMA transaction already held.
    fn brk_extend_region_limited_locked(
        &self,
        heap_base: VirtAddr,
        grow_lo: u64,
        add_pages: usize,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(u64, RegionPerms), AddressSpaceError> {
        if grow_lo & 0xFFF != 0 || add_pages == 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let add_len = (add_pages as u64) * 0x1000;
        let grow_hi = grow_lo
            .checked_add(add_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;

        // Deferred-flush publisher gate (see `map_region_inner`). A brk
        // shrink tail-punches the heap, and a small punch parks in the
        // quarantine with no cross-CPU invalidation; growing the break again
        // publishes the same VA. Without the drain a CPU that cached a
        // trimmed heap page keeps reaching its parked frame while every other
        // CPU faults a fresh one in: two threads then see different memory
        // at one heap address (glibc trims and regrows the main arena this
        // way). Linux has no quarantine: `do_brk_flags` runs only after the
        // shrinking `do_vmi_align_munmap` finished its `tlb_finish_mmu`.
        self.flush_deferred_if_overlapping(grow_lo, add_pages as u64);
        let mut regions = self.regions.lock();
        let mut tail_perms =
            RegionPerms::READ | RegionPerms::WRITE | RegionPerms::BRK_HEAP | RegionPerms::ACCOUNT;
        tail_perms.0 |= regions.future_lock.region_bits().0;
        if regions.future_lock != FutureLockPolicy::None
            && !bypass_limit
            && regions.locked_bytes().saturating_add(add_len) > limit_bytes
        {
            return Err(AddressSpaceError::LockLimit);
        }
        // The successor VMA (first base strictly above the growing region) must
        // start at or after the new tail end, or the heap would overlap it.
        if regions
            .successor(grow_lo)
            .is_some_and(|successor| successor.base.as_u64() < grow_hi)
        {
            return Err(AddressSpaceError::Overlap);
        }

        // Linux vm_brk shape: growth publishes `[grow_lo, grow_hi)` as heap
        // and is indifferent to what earlier heap pages have since become —
        // userspace may punch or replace them wholesale. musl's mallocng does
        // exactly that on its first metadata allocation (a `MAP_FIXED`
        // `PROT_NONE` guard page over the heap base), and the old "heap must
        // still be rooted at `heap_base` with `BRK_HEAP` perms" gate then
        // permanently wedged every later brk grow in every dynamically linked
        // musl process. Only the target interval itself must be free: nothing
        // may be based at `grow_lo` (extending over a foreign `MAP_FIXED`
        // would silently annex it into brk ownership, and a later brk-shrink
        // could free its pages) and no predecessor may span past it; the
        // successor bound was checked above.
        let _ = heap_base;
        if regions.get(grow_lo).is_some() {
            return Err(AddressSpaceError::Overlap);
        }
        let predecessor_base = regions.by_base.predecessor(grow_lo).map(|(base, _)| base);
        let extend_in_place = match predecessor_base.and_then(|base| regions.get(base)) {
            Some(p) if p.base.as_u64().saturating_add(p.len) > grow_lo => {
                return Err(AddressSpaceError::Overlap);
            }
            // In-place O(1) extension only for an exactly-adjacent heap tail
            // with compatible perms (`tail_perms` includes `BRK_HEAP`, so a
            // foreign anonymous neighbour never matches). After fork(), the
            // existing heap tail has `RegionPerms::COW` set; in-place growth
            // must still succeed so the heap remains a single contiguous VMA
            // rather than fragmenting into distinct VMAs across forks. A real
            // perms mismatch — e.g. `mlockall(MCL_FUTURE)` changed the future-lock
            // bits — gets a distinct tail VMA instead, so earlier heap pages never
            // change status retroactively.
            Some(p) => {
                let adjacent = p.base.as_u64().saturating_add(p.len) == grow_lo;
                let ignored =
                    RegionPerms::COW.0 | RegionPerms::SOFT_CLEAN.0 | RegionPerms::HAD_PAGES.0;
                let perms_match = (p.perms.0 & !ignored) == (tail_perms.0 & !ignored);
                adjacent && perms_match
            }
            None => false,
        };
        let charge = regions.enough_memory(tail_perms, add_len)?;
        if extend_in_place {
            let base = predecessor_base.expect("in-place extension has a predecessor");
            let heap_tail = regions.get_mut(base).ok_or(AddressSpaceError::Overlap)?;
            // Extend the length only; phys stays at its faulted prefix and
            // grows lazily on fault (see the demand-paged insert below).
            heap_tail.len += add_len;
            // `do_brk_flags`: "vm_flags |= VM_SOFTDIRTY".
            heap_tail.perms.0 &= !RegionPerms::SOFT_CLEAN.0;
            // In-place growth bypasses the insert/remove accounting
            // primitives; the tail's perms are exactly `tail_perms` (the
            // extend_in_place gate requires it).
            regions.acct.add_flat(tail_perms, add_len);
        } else {
            // Demand-paged: publish the tail with an EMPTY phys list. Each
            // page materializes its slot on first fault (finish_demand_page),
            // so the grow is O(1) instead of O(pages) (no per-page zero-fill
            // up front), and pages the program never touches cost nothing.
            assert!(regions
                .insert(Region {
                    base: VirtAddr::new(grow_lo),
                    len: add_len,
                    perms: tail_perms,
                    phys: Vec::new().into(),
                })?
                .is_none());
        }
        self.settle_commit(&mut regions, charge);
        drop(regions);
        Ok((grow_hi, tail_perms))
    }

    /// Allocate a fresh user-mode PML4 (x86_64) or TTBR0 page-table
    /// root (aarch64) inheriting every kernel-half entry from the
    /// currently-active root. The returned `AddressSpace` can be
    /// populated with user regions via `map_region` and activated
    /// via `activate()` (real `MOV CR3` on x86_64; real
    /// `MSR TTBR0_EL1` on aarch64).
    ///
    /// # Safety
    /// Caller must run with paging enabled. Post-construction the
    /// AS is safe to build up and activate per the normal flow.
    #[cfg(target_arch = "x86_64")]
    #[track_caller]
    pub unsafe fn new_for_user() -> Result<Self, AddressSpaceError> {
        let floor = crate::kaslr::user_mmap_slot(Self::MMAP_CURSOR_BASE);
        // SAFETY: forwarded from this function's caller; `floor` is the fresh
        // page-aligned layout selected for this address space.
        unsafe { Self::new_for_user_with_mmap_floor(floor) }
    }

    /// [`Self::new_for_user`] laid out for an IA-32 (compat) task — the
    /// address space `load_elf_binary` gives an ELFCLASS32 image once
    /// `SET_PERSONALITY` has set `TIF_ADDR32`.
    ///
    /// Its mmap window is `[COMPAT32_MMAP_BASE, COMPAT32_MMAP_WINDOW_TOP)`
    /// with the floor randomized above the base (Linux `arch_rnd` added to
    /// `mmap_compat_legacy_base`), so every address the kernel picks for it —
    /// no-hint mmap, mremap moves, the interpreter — is below
    /// `COMPAT32_TASK_SIZE`. Fork inherits the layout with the floor.
    ///
    /// # Safety
    /// Same as [`Self::new_for_user`].
    #[cfg(target_arch = "x86_64")]
    #[track_caller]
    pub unsafe fn new_for_user_compat32() -> Result<Self, AddressSpaceError> {
        let floor = crate::kaslr::user_mmap_slot(Self::COMPAT32_MMAP_BASE);
        // SAFETY: forwarded from this function's caller; `floor` is a
        // page-aligned address inside the compat mmap window (the slot adds
        // at most 16 MiB to a base far below the window's top).
        unsafe { Self::new_for_user_with_mmap_floor(floor) }
    }

    /// Construct a fresh x86_64 user root with a caller-selected mmap floor.
    /// Fork uses the parent's immutable floor, matching Linux `dup_mm`; exec
    /// and other fresh-address-space callers go through [`Self::new_for_user`]
    /// and receive a newly randomized layout.
    ///
    /// # Safety
    /// Same paging contract as [`Self::new_for_user`]. `floor` must be a
    /// page-aligned address in the ordinary mmap randomization window.
    #[cfg(target_arch = "x86_64")]
    #[track_caller]
    unsafe fn new_for_user_with_mmap_floor(floor: u64) -> Result<Self, AddressSpaceError> {
        // SAFETY: forwarded from this function's caller.
        let aspace = unsafe { Self::new_user_root(floor) }?;
        crate::as_origin::record(aspace.root.raw(), core::panic::Location::caller());
        Ok(aspace)
    }

    /// [`Self::new_for_user_with_mmap_floor`] without the record of its caller. Not
    /// `#[track_caller]`: the locks made here would all have that caller as the place
    /// that made them, and be one class for the checker of lock orders.
    ///
    /// # Safety
    /// That of [`Self::new_for_user_with_mmap_floor`].
    #[cfg(target_arch = "x86_64")]
    unsafe fn new_user_root(floor: u64) -> Result<Self, AddressSpaceError> {
        debug_assert_eq!(floor & 0xFFF, 0);
        debug_assert!({
            let (base, top) = Self::mmap_window_for_floor(floor);
            (base..top).contains(&floor)
        });
        // Allocate fallible metadata before the paging root so ENOMEM cannot
        // strand an otherwise-unpublished page-table frame.
        let regions = RegionTable::try_new()?;
        // SAFETY: contract documented on the function.
        let phys = unsafe { crate::x86_64::paging::new_user_pml4() }
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        Ok(Self {
            root: phys,
            _memory: crate::KernelCharge::current_anyway(core::mem::size_of::<Self>() as u64),
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            context_tag: crate::asid_alloc::allocate_process_context(),
            regions: regions.into_lock(),
            total_vm_pages: core::sync::atomic::AtomicU64::new(0),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            vma_transaction: vma_lock::VmaLock::new(),
            deferred_flush: IrqSafeSpinLock::new(DeferredFlush::default()),
            mmap_cursor: core::sync::atomic::AtomicU64::new(floor),
            mmap_floor: core::sync::atomic::AtomicU64::new(floor),
            mmap_placements: IrqSafeSpinLock::new(Vec::new()),
            brk_top: core::sync::atomic::AtomicU64::new(0),
            stack_top: core::sync::atomic::AtomicU64::new(0),
            program_data_bytes: core::sync::atomic::AtomicU64::new(0),
            vm_shared: core::sync::atomic::AtomicBool::new(false),
            numa_hints: IrqSafeSpinLock::new(NumaHints::new()),
            membarrier_task_state: core::sync::atomic::AtomicU32::new(0),
            protection_keys: crate::pkeys::ProtectionKeys::new(),
            soft_dirty: core::sync::atomic::AtomicBool::new(false),
        })
    }

    /// # Safety
    /// Caller must run with the MMU enabled. The fresh `TTBR0_EL1` root
    /// starts empty (the kernel half lives behind `TTBR1_EL1` and is
    /// unaffected); post-construction the AS is safe to build up via
    /// `map_region` and install via `activate()`.
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn new_for_user() -> Result<Self, AddressSpaceError> {
        let floor = crate::kaslr::user_mmap_slot(Self::MMAP_CURSOR_BASE);
        // SAFETY: forwarded from this function's caller; `floor` is the fresh
        // page-aligned layout selected for this address space.
        unsafe { Self::new_for_user_with_mmap_floor(floor) }
    }

    /// AArch64 counterpart of the inherited-layout constructor above.
    ///
    /// # Safety
    /// Same MMU contract as [`Self::new_for_user`]. `floor` must be a
    /// page-aligned address in the ordinary mmap randomization window.
    #[cfg(target_arch = "aarch64")]
    unsafe fn new_for_user_with_mmap_floor(floor: u64) -> Result<Self, AddressSpaceError> {
        debug_assert_eq!(floor & 0xFFF, 0);
        debug_assert!({
            let (base, top) = Self::mmap_window_for_floor(floor);
            (base..top).contains(&floor)
        });
        // Allocate fallible metadata before the paging root so ENOMEM cannot
        // strand an otherwise-unpublished page-table frame.
        let regions = RegionTable::try_new()?;
        // SAFETY: contract documented on the function. aarch64's
        // split translation means the user root starts empty —
        // the kernel sits behind TTBR1 and is unaffected.
        // SAFETY: Valid memory or trusted environment
        let phys = unsafe { crate::aarch64::paging::new_user_ttbr0() }
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        Ok(Self {
            root: phys,
            _memory: crate::KernelCharge::current_anyway(core::mem::size_of::<Self>() as u64),
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            context_id: core::sync::atomic::AtomicU64::new(0),
            regions: regions.into_lock(),
            total_vm_pages: core::sync::atomic::AtomicU64::new(0),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            vma_transaction: vma_lock::VmaLock::new(),
            deferred_flush: IrqSafeSpinLock::new(DeferredFlush::default()),
            mmap_cursor: core::sync::atomic::AtomicU64::new(floor),
            mmap_floor: core::sync::atomic::AtomicU64::new(floor),
            mmap_placements: IrqSafeSpinLock::new(Vec::new()),
            brk_top: core::sync::atomic::AtomicU64::new(0),
            stack_top: core::sync::atomic::AtomicU64::new(0),
            program_data_bytes: core::sync::atomic::AtomicU64::new(0),
            vm_shared: core::sync::atomic::AtomicBool::new(false),
            numa_hints: IrqSafeSpinLock::new(NumaHints::new()),
            membarrier_task_state: core::sync::atomic::AtomicU32::new(0),
            protection_keys: crate::pkeys::ProtectionKeys::new(),
            soft_dirty: core::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn new_for_user() -> Result<Self, AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Attach a region description to the address-space table. Checks for
    /// overlap and 4 KiB alignment. Ordinarily leaf installation remains an
    /// explicit materialize/fault operation; an eager MCL_FUTURE policy (or an
    /// incoming eager LOCKED region) best-effort populates lazy accessible
    /// pages after publication.
    pub fn map_region(&self, region: Region) -> Result<(), AddressSpaceError> {
        self.map_region_if(region, || Ok(()))
    }

    /// [`Self::map_region`] if `admit` says so under the same VMA transaction.
    fn map_region_if(
        &self,
        region: Region,
        admit: impl FnOnce() -> Result<(), AddressSpaceError>,
    ) -> Result<(), AddressSpaceError> {
        let vma_guard = self.vma_transaction.lock();
        admit()?;
        let shared_guard = region
            .perms
            .contains(RegionPerms::SHARED)
            .then(|| lock_address_space_shared_mapping_transaction(self.identity()));
        let (receipt, eager) = self.map_region_inner(region, None, None)?;
        drop(shared_guard);
        drop(vma_guard);
        if eager {
            // Linux treats population triggered by an inherited future-lock
            // policy as best effort after publishing the mapping.  In
            // particular, allocation failure must not leave a half-created
            // VMA or resurrect locking after a concurrent munlockall.
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(())
    }

    /// Preflight Linux locked-mapping admission before a destructive
    /// MAP_FIXED replacement. The final insertion repeats this check under
    /// the same region transaction that publishes the VMA.
    pub fn check_locked_mapping_limit(
        &self,
        len: u64,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        let regions = self.regions.lock();
        let mode = match (explicit_lock, regions.future_lock) {
            // Linux ORs MAP_LOCKED into mm->def_flags. An inherited
            // VM_LOCKONFAULT therefore remains on-fault rather than being
            // converted into eager locking by explicit MAP_LOCKED.
            (true, FutureLockPolicy::OnFault) => FutureLockPolicy::OnFault,
            (true, _) => FutureLockPolicy::Eager,
            (false, future) => future,
        };
        if mode != FutureLockPolicy::None
            && !bypass_limit
            && regions.locked_bytes().saturating_add(len) > limit_bytes
        {
            return Err(AddressSpaceError::LockLimit);
        }
        Ok(())
    }

    /// Register a user-created VMA with an atomic final RLIMIT_MEMLOCK check.
    pub fn map_region_limited(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        self.map_region_limited_receipt(region, explicit_lock, limit_bytes, bypass_limit)
            .map(|_| ())
    }

    /// [`Self::map_region_limited`] with an opaque receipt that scopes later
    /// materialization or rollback to this exact publication.
    pub fn map_region_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        let vma_guard = self.vma_transaction.lock();
        let shared_guard = region
            .perms
            .contains(RegionPerms::SHARED)
            .then(|| lock_address_space_shared_mapping_transaction(self.identity()));
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) =
            self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))?;
        drop(shared_guard);
        drop(vma_guard);
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(receipt)
    }

    fn mark_private_anonymous_mergeable(region: &mut Region) -> Result<(), AddressSpaceError> {
        let forbidden = RegionPerms::SHARED.0
            | RegionPerms::FILE_DEMAND.0
            | RegionPerms::BRK_HEAP.0
            | RegionPerms::LOCK_EXEMPT.0;
        if region.perms.0 & forbidden != 0 {
            return Err(AddressSpaceError::NotImplemented);
        }
        // A stack that somebody maps (`MAP_GROWSDOWN`) stays one mapping, which can
        // grow.
        if !region.perms.contains(RegionPerms::STACK_SEGMENT) {
            region.perms = region.perms | RegionPerms::ANON_MERGEABLE;
        }
        Ok(())
    }

    /// Register an ordinary private anonymous mapping and merge it with
    /// exact-adjacent compatible anonymous VMAs when possible.
    ///
    /// Coalescing is metadata-only: virtual addresses, PTEs, per-page backing,
    /// lock accounting, and COW refcounts do not change. A stale region-wide
    /// COW marker does not prevent a merge because hardware writability is
    /// derived from each page's current refcount; the marker is retained on
    /// the combined VMA. Allocation failure in the merge itself leaves the
    /// successfully published mapping as a separate VMA.
    pub fn map_private_anonymous_region_limited(
        &self,
        mut region: Region,
        explicit_lock: bool,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        let vma_guard = self.vma_transaction.lock();
        self.admit_new_mapping(region.base, region.len, region.perms, false, limits)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) = self.map_region_inner(
            region,
            requested,
            Some((limits.memlock_bytes, limits.bypass_memlock)),
        )?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64());
        drop(vma_guard);
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(())
    }

    /// Select and publish an ordinary private-anonymous VMA in one VMA
    /// transaction, using the mmap high-water mark as the hot candidate and
    /// falling back to the first aligned hole in the mmap window.
    ///
    /// This is the Linux `get_unmapped_area()` shape: a non-zero hint is used
    /// when that complete interval is free, otherwise placement searches the
    /// live VMA topology from the mmap base. Unlike the monotonic reservation
    /// compatibility API, holes created by `munmap` are therefore reusable.
    /// Selection and publication share the VMA transaction, so a CLONE_VM
    /// peer cannot claim the selected hole between those two steps.
    pub fn map_private_anonymous_region_anywhere_limited(
        &self,
        mut region: Region,
        hint: VirtAddr,
        align: u64,
        explicit_lock: bool,
        limits: MremapLimits,
    ) -> Result<VirtAddr, AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        if align < 4096 || !align.is_power_of_two() || region.len == 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }

        let vma_guard = self.vma_transaction.lock();
        self.admit_new_mapping(hint, region.len, region.perms, false, limits)?;
        let selected = {
            // Match the global address-space lock order used by publication
            // and range mutation. The outer VMA transaction makes the
            // allocation-free topology walk stable until map_region_inner
            // publishes the selected interval.
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let caller_hint = hint.as_u64();
            let window = self.mmap_window();
            let placement_hint = if caller_hint >= window.0 {
                caller_hint
            } else if regions.len() == 0 {
                // Preserve the first-fit/reuse shape for an otherwise empty
                // address space. Real processes retain image/stack VMAs and
                // take the high-water fast path below.
                self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed)
            } else {
                self.mmap_cursor.load(core::sync::atomic::Ordering::Relaxed)
            };
            let floor = self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed);
            let placements = self.mmap_placements.lock();
            Self::find_unmapped_area_locked(
                &regions,
                &huge,
                &placements,
                window,
                floor,
                placement_hint,
                region.len,
                align,
            )?
        };
        region.base = VirtAddr::new(selected);
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) = self.map_region_inner(
            region,
            requested,
            Some((limits.memlock_bytes, limits.bypass_memlock)),
        )?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64());
        drop(vma_guard);
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(VirtAddr::new(selected))
    }

    /// Linux-style bottom-up unmapped-area search over the authoritative base
    /// and huge VMA sets. The caller holds the VMA transaction and both table
    /// locks, so the returned gap cannot disappear before publication.
    ///
    /// `window` is the address space's `[base, top)` mmap window
    /// ([`Self::mmap_window`]): a hint is honoured only inside it and the
    /// search never returns an interval ending above `top` — for an IA-32
    /// address space that is what keeps every kernel-chosen address
    /// representable in a 32-bit pointer. `placements` are the in-flight
    /// [`Self::place_mmap_va`] intervals, occupied as surely as a VMA.
    #[allow(clippy::too_many_arguments)]
    fn find_unmapped_area_locked(
        regions: &RegionTable,
        huge: &[HugeRegion],
        placements: &[(u64, u64)],
        window: (u64, u64),
        floor: u64,
        hint: u64,
        len: u64,
        align: u64,
    ) -> Result<u64, AddressSpaceError> {
        let (window_base, window_top) = window;
        let align_up = |value: u64| {
            value
                .checked_add(align - 1)
                .map(|rounded| rounded & !(align - 1))
        };
        let next_obstacle = |candidate: u64, end: u64| {
            let regular = regions
                .containing(candidate)
                .or_else(|| regions.successor(candidate))
                .map(|region| {
                    // `vm_start_gap`: room for a stack to grow.
                    let gap = if region.perms.contains(RegionPerms::STACK_SEGMENT) {
                        stack_guard_gap()
                    } else {
                        0
                    };
                    (
                        region.base.as_u64().saturating_sub(gap).max(candidate),
                        region.base.as_u64().saturating_add(region.len),
                    )
                })
                .filter(|(start, _)| *start < end);
            let huge_region = huge
                .iter()
                .filter(|region| region.base.as_u64().saturating_add(region.len) > candidate)
                .min_by_key(|region| region.base.as_u64().max(candidate))
                .map(|region| {
                    (
                        region.base.as_u64().max(candidate),
                        region.base.as_u64().saturating_add(region.len),
                    )
                })
                .filter(|(start, _)| *start < end);
            let placed = placements
                .iter()
                .filter(|(_, placed_end)| *placed_end > candidate)
                .map(|(placed_base, placed_end)| ((*placed_base).max(candidate), *placed_end))
                .filter(|(start, _)| *start < end)
                .min_by_key(|(start, _)| *start);

            // The earliest obstacle decides where the search resumes; on a
            // tie the regular VMA wins, as before placements existed.
            [regular, huge_region, placed]
                .into_iter()
                .flatten()
                .min_by_key(|(start, _)| *start)
                .map(|(_, obstacle_end)| obstacle_end)
        };
        let interval_is_free = |candidate: u64| {
            candidate
                .checked_add(len)
                .filter(|end| *end <= window_top)
                .is_some_and(|end| next_obstacle(candidate, end).is_none())
        };

        // Linux treats a non-fixed address as a hint: align and accept it only
        // when the entire interval is legal and currently free, then fall back
        // to the normal search rather than reporting overlap.
        if hint >= window_base {
            if let Some(candidate) = align_up(hint) {
                if interval_is_free(candidate) {
                    return Ok(candidate);
                }
            }
        }

        // Search from THIS address space's floor, not the shared constant.
        // Starting at the constant is what kept `mmap(NULL, ...)` returning
        // one fixed address in every process: randomizing the cursor alone
        // does not move this scan, and this scan is what anonymous placement
        // uses. Linux searches from `mm->mmap_base` for the same reason.
        let mut candidate = floor;
        loop {
            candidate = align_up(candidate).ok_or(AddressSpaceError::MappingLimit)?;
            let end = candidate
                .checked_add(len)
                .filter(|end| *end <= window_top)
                .ok_or(AddressSpaceError::MappingLimit)?;
            let Some(obstacle_end) = next_obstacle(candidate, end) else {
                return Ok(candidate);
            };
            candidate = obstacle_end;
        }
    }

    /// Transaction-held exact-address private-anonymous publication.
    ///
    /// Unlike the replacement form, this never punches an existing mapping:
    /// overlap is reported atomically while the caller keeps the VMA
    /// transaction held. This is the memory-side primitive required by
    /// `MAP_FIXED_NOREPLACE`; an earlier unlocked probe alone cannot prevent a
    /// CLONE_VM peer from claiming the address before publication.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`].
    pub unsafe fn map_private_anonymous_region_locked_limited(
        &self,
        mut region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) =
            self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64());
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(())
    }

    /// Replace a `MAP_FIXED` private-anonymous window and best-effort merge
    /// the newly published VMA with exact-adjacent compatible anonymous VMAs.
    /// Admission still precedes destructive target retirement.
    ///
    /// Unlike the receipt-returning generic replacement API, this method
    /// completes coalescing before it returns; coalescing changes the VMA's
    /// publication generation, so no stale receipt escapes to a deferred
    /// materialization or rollback step. Lazy anonymous mappings need neither.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`]. It must also keep
    /// every external mapping-owner transaction that can describe the target
    /// locked until that owner has committed the corresponding fixed punch.
    /// `shared_transaction_held` is what [`Self::with_shared_transaction_over`]
    /// said of the target.
    pub unsafe fn replace_private_anonymous_region_locked_limited(
        &self,
        mut region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
        shared_transaction_held: bool,
    ) -> Result<(), AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) =
            self.replace_region_inner(region, requested, shared_transaction_held)?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64());
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(())
    }

    /// Transaction-held counterpart of [`Self::map_region_limited_receipt`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`]. If `region` is
    /// shared it must then hold
    /// [`with_address_space_shared_mapping_transaction`].
    pub unsafe fn map_region_locked_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))
            .map(|(receipt, _)| receipt)
    }

    /// Replace a MAP_FIXED base-page window after performing Linux's full-new-
    /// length memlock admission against the pre-replacement address space.
    /// Admission, target retirement, and new VMA publication share the per-AS
    /// VMA transaction, so a CLONE_VM peer cannot consume the allowance or
    /// insert into the hole between those phases.
    pub fn replace_region_limited(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        self.replace_region_limited_receipt(region, explicit_lock, limit_bytes, bypass_limit)
            .map(|_| ())
    }

    /// [`Self::replace_region_limited`] with an opaque receipt for the newly
    /// published mapping.
    pub fn replace_region_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        if region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        let vma_guard = self.vma_transaction.lock();
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        // The authoritative pre-replacement check above remains valid while
        // `vma_guard` is held. Rechecking after the punch would use the wrong
        // (smaller) locked total and would not add safety.
        let (receipt, eager) = self.replace_region_inner(region, requested, false)?;
        drop(vma_guard);
        if eager {
            self.populate_locked_range_best_effort(
                receipt.base.as_u64(),
                receipt.base.as_u64().saturating_add(receipt.len),
            );
        }
        Ok(receipt)
    }

    /// Transaction-held counterpart of
    /// [`Self::replace_region_limited_receipt`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`]. Shared regions
    /// additionally require [`with_address_space_shared_mapping_transaction`].
    /// `shared_transaction_held` says whether that is held, as
    /// [`Self::with_shared_transaction_over`] the target takes it.
    pub unsafe fn replace_region_locked_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
        shared_transaction_held: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        debug_assert!(shared_transaction_held || !region.perms.contains(RegionPerms::SHARED));
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.replace_region_inner(region, requested, shared_transaction_held)
            .map(|(receipt, _)| receipt)
    }

    /// Put `region` in the place of what is mapped there, in the order of
    /// `__mmap_setup`: what the new mapping has to hold of `vm_committed_as` is held
    /// before anything goes. A refusal leaves everything as it was, and nobody can
    /// take the room between the two steps.
    ///
    /// The caller holds the VMA transaction. `shared_transaction_held` is what
    /// [`Self::with_shared_transaction_over`] said of the range.
    fn replace_region_inner(
        &self,
        region: Region,
        requested_lock: Option<FutureLockPolicy>,
        shared_transaction_held: bool,
    ) -> Result<(MappingReceipt, bool), AddressSpaceError> {
        self.hold_commit_for(&region)?;
        let replaced = self
            .punch_fixed_locked_with_shared_reserving(
                region.base,
                region.len,
                shared_transaction_held,
                1,
            )
            .and_then(|()| self.map_region_inner(region, requested_lock, None));
        if replaced.is_err() {
            self.drop_commit_floor();
        }
        replaced
    }

    /// "Charge only what's not already charged by mappings we replace": hold what
    /// `region` counts for in `vm_committed_as` before it takes the place of others.
    /// The caller holds the VMA transaction, and ends with [`Self::map_region_inner`],
    /// which gives the pages to the mapping, or with [`Self::drop_commit_floor`].
    fn hold_commit_for(&self, region: &Region) -> Result<(), AddressSpaceError> {
        if !region.perms.accountable() {
            return Ok(());
        }
        let (lo, hi) = (
            region.base.as_u64(),
            region.base.as_u64().saturating_add(region.len),
        );
        let mut regions = self.regions.lock();
        let more = region
            .len
            .saturating_sub(regions.account_overlap_bytes(lo, hi));
        let charge = regions.enough_memory(RegionPerms::ACCOUNT, more)?;
        regions.commit_floor = (regions.acct.account_bytes >> 12) + (more >> 12);
        regions.settle_commit(charge);
        Ok(())
    }

    /// The mapping that [`Self::hold_commit_for`] was for did not come about.
    fn drop_commit_floor(&self) {
        let mut regions = self.regions.lock();
        if core::mem::take(&mut regions.commit_floor) != 0 {
            regions.settle_commit(Committed::new());
        }
    }

    fn map_region_inner(
        &self,
        mut region: Region,
        requested_lock: Option<FutureLockPolicy>,
        lock_admission: Option<(u64, bool)>,
    ) -> Result<(MappingReceipt, bool), AddressSpaceError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(region.base.as_u64(), region.len.div_ceil(0x1000));
        if region.perms.contains(RegionPerms::LOCK_ONFAULT) {
            region.perms.0 |= RegionPerms::LOCKED.0;
        }
        // `ksm_vma_flags`: a PR_SET_MEMORY_MERGE process's new VMAs.
        region.perms = crate::ksm::vma_flags(self, region.perms);
        // `mmap_region`: "Private writable mapping: check memory availability".
        region.perms.0 &= !RegionPerms::ACCOUNT.0;
        if region.perms.accountable() {
            region.perms.0 |= RegionPerms::ACCOUNT.0;
        }
        if region.perms.contains(RegionPerms::EXTERNAL_REFS)
            && !region.perms.contains(RegionPerms::SHARED)
        {
            return Err(AddressSpaceError::SharedMapping);
        }
        if region.base.as_u64() & 0xFFF != 0 || region.len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        // Per-page scatter list must cover every page in the region —
        // anything else means the caller computed `len` and `phys` out of sync,
        // which would silently leave pages unbacked or leak frames during
        // materialize.
        //
        // Demand-backed heap, stack, file, and ordinary private-anonymous
        // regions may carry a shorter phys list than their page count.
        // Publication/growth records only the VMA length; each page
        // materializes its slot on first fault. Pages past the prefix are
        // demand-zero/file-absent, so teardown has no frame to release.
        let region_pages = region.len >> 12;
        let phys_covers = if region.allows_sparse_backing() {
            region.phys.len() as u64 <= region_pages
        } else {
            region.phys.len() as u64 == region_pages
        };
        if !phys_covers {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let end = region
            .base
            .as_u64()
            .checked_add(region.len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        // Reject regions crossing out of the user half. A base at or
        // past 1 << 47 is non-canonical (or kernel-half) — `map_4kb`
        // can never install its PTEs, and on x86_64 `materialize`
        // panics on the resulting `NonCanonical` error. stress-ng
        // --mmapfixed feeds exactly such bases as MAP_FIXED hints
        // (walking down from 1 << 63); fail typed instead.
        if end > Self::USER_HALF_END {
            return Err(AddressSpaceError::OutOfRange);
        }
        for r in self.huge_regions.lock().iter() {
            let r_end = r.base.as_u64() + r.len;
            if region.base.as_u64() < r_end && r.base.as_u64() < end {
                return Err(AddressSpaceError::Overlap);
            }
        }
        let mut regions = self.regions.lock();
        // Base-page VMAs are keyed by base. A new interval can overlap only
        // its immediate predecessor or successor, so both admission and
        // insertion remain O(log VMA) under random MAP_FIXED churn.
        if let Some(predecessor) = regions.predecessor(region.base.as_u64()) {
            if predecessor.base.as_u64().saturating_add(predecessor.len) > region.base.as_u64() {
                return Err(AddressSpaceError::Overlap);
            }
        }
        if regions
            .successor(region.base.as_u64())
            .is_some_and(|successor| successor.base.as_u64() < end)
        {
            return Err(AddressSpaceError::Overlap);
        }
        #[cfg(debug_assertions)]
        for r in regions.iter() {
            // Diagnostic double-free guard (debug builds only): a non-SHARED
            // region must not point at a phys frame already mapped by another
            // region in this AS, or `AddressSpace::drop` would unmap it twice
            // and double-free the phys. This is O(pages^2) per region pair —
            // catastrophic on an mmap-heavy workload where one AS faults in
            // hundreds of DSOs (a Plasma/Wayland session), which dominated the
            // CPU and stalled `narf-plasma` startup. The double-free it hunted
            // is fixed (frame-zero-on-free repro), so it is now debug-only; the
            // overlap check above stays in every build. SHARED regions borrow
            // registry-owned frames (aliasing is expected + safe), so skip them.
            if !region.perms.contains(RegionPerms::SHARED) {
                for (_, new_p) in region.phys.indexed() {
                    if new_p.raw() == 0 {
                        continue;
                    }
                    for (_, existing_p) in r.phys.indexed() {
                        if existing_p.raw() == new_p.raw() {
                            panic!(
                                "map_region: duplicate phys {:#x} new-base={:#x} existing-base={:#x}",
                                new_p.raw(),
                                region.base.as_u64(),
                                r.base.as_u64(),
                            );
                        }
                    }
                }
            }
        }
        let mode = match (requested_lock, regions.future_lock) {
            (Some(FutureLockPolicy::Eager), FutureLockPolicy::OnFault) => FutureLockPolicy::OnFault,
            (Some(mode), _) => mode,
            (None, future) => future,
        };
        // Linux performs admission before mmap_region identifies hugetlb,
        // DAX, PFNMAP, and other VM_SPECIAL mappings and clears their lock
        // bits. An ultimately-exempt mapping can therefore still fail with a
        // memlock-limit error before it replaces a MAP_FIXED target.
        if let Some((limit_bytes, bypass_limit)) = lock_admission {
            if mode != FutureLockPolicy::None
                && !bypass_limit
                && regions.locked_bytes().saturating_add(region.len) > limit_bytes
            {
                return Err(AddressSpaceError::LockLimit);
            }
        }
        if !region.perms.contains(RegionPerms::LOCK_EXEMPT) {
            match mode {
                FutureLockPolicy::None => {}
                FutureLockPolicy::Eager => {
                    region.perms.0 |= RegionPerms::LOCKED.0;
                    region.perms.0 &= !RegionPerms::LOCK_ONFAULT.0;
                }
                FutureLockPolicy::OnFault => {
                    region.perms.0 |= RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0;
                }
            }
        }
        let eager = region.perms.contains(RegionPerms::LOCKED)
            && !region.perms.contains(RegionPerms::LOCK_ONFAULT)
            && !region.perms.contains(RegionPerms::LOCK_EXEMPT)
            && region.perms.prot_only().0 != 0;
        let (base, rb, rl) = (region.base, region.base.as_u64(), region.len);
        // One that takes the place of others holds its part already.
        let charge = match regions.commit_floor {
            0 => regions.enough_memory(region.perms, rl)?,
            _ => Committed::new(),
        };
        let shared = region.perms.contains(RegionPerms::SHARED);
        // A shared mapping acquires external frame ownership below. Prepare
        // its index slot first so an ENOMEM result cannot leak those retains.
        // MAP_FIXED callers preserve this slot across the target punch.
        regions.try_reserve_nodes(1)?;
        regions.commit_floor = 0;
        if region.perms.contains(RegionPerms::SHARED) {
            retain_shared_frames(&region);
        }
        assert!(regions.insert_reserved(region).is_none());
        self.settle_commit(&mut regions, charge);
        let mapping_id = regions
            .mapping_id(rb)
            .expect("newly inserted VMA must have a publication generation");
        drop(regions);
        // Keep the mmap-allocation cursor past anything mapped into the
        // mmap range so a later `reserve_mmap_va` can't collide with it.
        self.bump_mmap_cursor_past(rb, rl);
        Ok((
            MappingReceipt {
                address_space_id: self.identity(),
                base,
                len: rl,
                mapping_id,
                shared,
            },
            eager,
        ))
    }

    /// Register a SHARED region while the caller already holds this address
    /// space's [`Self::with_vma_transaction`] and then
    /// [`with_address_space_shared_mapping_transaction`].
    ///
    /// # Safety
    /// The caller must hold both transactions, in that order, across
    /// acquisition of the external owner's frame snapshot and this call.
    pub unsafe fn map_shared_region_locked(&self, region: Region) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded from this method's transaction contract.
        unsafe { self.map_shared_region_locked_receipt(region) }.map(|_| ())
    }

    /// Receipt-returning counterpart of [`Self::map_shared_region_locked`].
    ///
    /// # Safety
    /// The caller must hold the per-AS VMA transaction followed by the shared
    /// mapping transaction.
    pub unsafe fn map_shared_region_locked_receipt(
        &self,
        region: Region,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        if !region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        self.map_region_inner(region, None, None)
            .map(|(receipt, _)| receipt)
    }

    /// Limit-enforcing shared mapping insertion with both the per-AS VMA and
    /// shared-owner transactions already held by the caller.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and then
    /// [`with_address_space_shared_mapping_transaction`] across the backing
    /// snapshot and this call.
    pub unsafe fn map_shared_region_locked_limited(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        self.admit_more_mappings(0)?;
        // SAFETY: forwarded from this method's transaction contract.
        unsafe {
            self.map_shared_region_locked_limited_receipt(
                region,
                explicit_lock,
                limit_bytes,
                bypass_limit,
            )
        }
        .map(|_| ())
    }

    /// Receipt-returning counterpart of
    /// [`Self::map_shared_region_locked_limited`].
    ///
    /// # Safety
    /// The caller must hold the per-AS VMA transaction followed by the shared
    /// mapping transaction.
    pub unsafe fn map_shared_region_locked_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        if !region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))
            .map(|(receipt, _)| receipt)
    }

    /// Replace a shared MAP_FIXED window when the caller already owns a stable
    /// backing snapshot (for example a file/device `Arc`). This acquires the
    /// per-AS VMA transaction before the shared-frame transaction.
    ///
    /// # Safety
    /// Every nonzero frame in `region` must remain owned by the external
    /// backing object through this call and subsequent mapping lifetime.
    pub unsafe fn replace_shared_region_limited(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded from this method's external-backing contract.
        unsafe {
            self.replace_shared_region_limited_receipt(
                region,
                explicit_lock,
                limit_bytes,
                bypass_limit,
            )
        }
        .map(|_| ())
    }

    /// Receipt-returning counterpart of
    /// [`Self::replace_shared_region_limited`].
    ///
    /// # Safety
    /// Every nonzero frame in `region` must remain externally owned for the
    /// complete mapping lifetime.
    pub unsafe fn replace_shared_region_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
        // SAFETY: both required transactions are held in documented order and
        // the caller supplies the external-backing lifetime contract.
        unsafe {
            self.replace_shared_region_locked_limited_receipt(
                region,
                explicit_lock,
                limit_bytes,
                bypass_limit,
            )
        }
    }

    /// Shared counterpart of [`Self::replace_region_limited`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and then
    /// [`with_address_space_shared_mapping_transaction`] across the backing
    /// snapshot and this call.
    pub unsafe fn replace_shared_region_locked_limited(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded from this method's transaction contract.
        unsafe {
            self.replace_shared_region_locked_limited_receipt(
                region,
                explicit_lock,
                limit_bytes,
                bypass_limit,
            )
        }
        .map(|_| ())
    }

    /// Receipt-returning counterpart of
    /// [`Self::replace_shared_region_locked_limited`].
    ///
    /// # Safety
    /// The caller must hold the per-AS VMA transaction followed by the shared
    /// mapping transaction.
    pub unsafe fn replace_shared_region_locked_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        if !region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.replace_region_inner(region, requested, true)
            .map(|(receipt, _)| receipt)
    }

    /// Install an owned hardware huge-page region and transfer ownership of
    /// every backing frame to this address space.
    ///
    /// This programs L2/PD 2 MiB leaves or L1/PDPT 1 GiB leaves directly.
    /// On failure, all leaves installed by this call are rolled back and all
    /// backing is returned to the hugepage pool.
    ///
    /// # Safety
    /// `self.root` must be a live, identity-reachable user page-table root
    /// owned by this address space and not concurrently destroyed.
    pub unsafe fn map_huge_region(&self, region: HugeRegion) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        // SAFETY: caller's contract is forwarded while the VMA transaction
        // excludes concurrent topology changes.
        unsafe { self.map_huge_region_locked(region) }
    }

    /// Linux syscall commit for an explicit hugetlb mapping. Memlock
    /// admission uses the full requested length before hugetlb exemption
    /// clears the lock bits; MAP_FIXED replacement and publication remain in
    /// the same per-AS VMA transaction.
    ///
    /// # Safety
    /// Same live-root and backing-ownership contract as
    /// [`Self::map_huge_region`].
    pub unsafe fn map_huge_region_limited(
        &self,
        region: HugeRegion,
        fixed: bool,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        // SAFETY: caller's contract is forwarded while the VMA transaction
        // excludes concurrent topology changes.
        unsafe {
            self.map_huge_region_locked_limited(
                region,
                fixed,
                explicit_lock,
                limit_bytes,
                bypass_limit,
                false,
            )
        }
    }

    /// Transaction-held counterpart of [`Self::map_huge_region_limited`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and uphold the live
    /// root/backing ownership contract of [`Self::map_huge_region`].
    /// `shared_transaction_held` is what [`Self::with_shared_transaction_over`]
    /// said of the target of a `fixed` mapping.
    pub unsafe fn map_huge_region_locked_limited(
        &self,
        mut region: HugeRegion,
        fixed: bool,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
        shared_transaction_held: bool,
    ) -> Result<(), AddressSpaceError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(region.base.as_u64(), region.len.div_ceil(0x1000));
        if let Err(error) =
            self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)
        {
            return release_failed_huge_region(region, error);
        }
        if fixed {
            if let Err(error) = self.punch_fixed_locked_with_shared(
                region.base,
                region.len,
                shared_transaction_held,
            ) {
                return release_failed_huge_region(region, error);
            }
        }
        // Explicit hugetlb VMAs are mlock-fixup exempt on Linux. Admission
        // above still happens, but successful VMAs carry neither lock bit.
        region.perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
        // SAFETY: caller's contract is forwarded; the VMA transaction is held.
        unsafe { self.map_huge_region_locked(region) }
    }

    /// [`Self::map_huge_region`] with the per-AS VMA transaction held.
    unsafe fn map_huge_region_locked(&self, region: HugeRegion) -> Result<(), AddressSpaceError> {
        if self.root.as_u64() == 0 {
            return release_failed_huge_region(region, AddressSpaceError::OutOfRange);
        }
        let page_size = match region.size {
            crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
            crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
        };
        if region.base.as_u64() & (page_size - 1) != 0
            || region.len == 0
            || region.len & (page_size - 1) != 0
            || region.frames.len() as u64 != region.len / page_size
        {
            return release_failed_huge_region(region, AddressSpaceError::AlignmentMismatch);
        }
        let end = region
            .base
            .as_u64()
            .checked_add(region.len)
            .ok_or(AddressSpaceError::OutOfRange);
        let end = match end {
            Ok(end) => end,
            Err(error) => return release_failed_huge_region(region, error),
        };
        if end > Self::USER_HALF_END {
            return release_failed_huge_region(region, AddressSpaceError::OutOfRange);
        }
        let mut huge = self.huge_regions.lock();
        if huge.iter().any(|r| {
            let r_end = r.base.as_u64() + r.len;
            region.base.as_u64() < r_end && r.base.as_u64() < end
        }) {
            drop(huge);
            return release_failed_huge_region(region, AddressSpaceError::Overlap);
        }
        {
            // Keep the global address-space lock order huge -> regular,
            // matching map_region and range-mutating operations.
            let regular = self.regions.lock();
            if regular.iter().any(|r| {
                let r_end = r.base.as_u64() + r.len;
                region.base.as_u64() < r_end && r.base.as_u64() < end
            }) {
                drop(regular);
                drop(huge);
                return release_failed_huge_region(region, AddressSpaceError::Overlap);
            }
        }

        if let Err((installed, error)) = self.map_new_huge_leaves(&region, page_size) {
            // The x86 batch helper has released the page-table lock before
            // rollback, so these ordinary unmap helpers cannot self-deadlock.
            for j in 0..installed {
                let rollback_va = VirtAddr::new(region.base.as_u64() + j as u64 * page_size);
                let _ = self.unmap_huge_leaf(rollback_va, region.size);
            }
            for frame in region.frames {
                crate::hugepage::free_hugepage(frame);
            }
            return Err(error);
        }
        let (base, len) = (region.base.as_u64(), region.len);
        huge.push(region);
        drop(huge);
        self.bump_mmap_cursor_past(base, len);
        Ok(())
    }

    /// Install every fresh huge leaf in a region, reporting how many leaves
    /// need rollback if an installation fails.
    #[cfg(target_arch = "x86_64")]
    fn map_new_huge_leaves(
        &self,
        region: &HugeRegion,
        page_size: u64,
    ) -> Result<(), (usize, AddressSpaceError)> {
        // One per-root page-table lock covers the complete region rather than
        // disabling IRQs and reacquiring the same shard once per huge leaf.
        let _pt_guard = crate::x86_64::paging::pt_lock_for(self.root).lock();
        for (i, frame) in region.frames.iter().enumerate() {
            let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
            if let Err(error) =
                self.map_huge_leaf_locked(va, frame.phys(), region.size, region.perms)
            {
                return Err((i, error));
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn map_new_huge_leaves(
        &self,
        region: &HugeRegion,
        page_size: u64,
    ) -> Result<(), (usize, AddressSpaceError)> {
        for (i, frame) in region.frames.iter().enumerate() {
            let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
            let phys = PhysAddr::new(frame.phys());
            let writable = region.perms.contains(RegionPerms::WRITE);
            let flags = user_huge_leaf_flags(region.perms, writable, phys);
            // SAFETY: the region owns its aligned huge frames.
            unsafe { crate::aarch64::paging::sync_user_exec(va, phys, page_size, flags) };
        }
        let _pt_guard = crate::aarch64::paging::pt_lock_for(self.root).lock();
        for (i, frame) in region.frames.iter().enumerate() {
            let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
            if let Err(error) =
                self.map_huge_leaf_locked(va, frame.phys(), region.size, region.perms)
            {
                return Err((i, error));
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn map_huge_leaf_locked(
        &self,
        va: VirtAddr,
        phys: u64,
        size: crate::hugepage::HugeSize,
        perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_1gb_locked, map_2mb_locked};
        let flags = user_huge_leaf_flags(
            perms,
            perms.contains(RegionPerms::WRITE),
            PhysAddr::new(phys),
        );
        // SAFETY: map_new_huge_leaves holds this root's page-table mutation
        // lock; map_huge_region validated the live-root and alignment contract.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => {
                    map_2mb_locked(self.root, va, PhysAddr::new(phys), flags)
                }
                crate::hugepage::HugeSize::G1 => {
                    map_1gb_locked(self.root, va, PhysAddr::new(phys), flags)
                }
            }
        };
        result.map_err(|_| AddressSpaceError::Overlap)
    }

    #[cfg(target_arch = "x86_64")]
    fn map_huge_leaf(
        &self,
        va: VirtAddr,
        phys: u64,
        size: crate::hugepage::HugeSize,
        perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_1gb, map_2mb};
        let flags = user_huge_leaf_flags(
            perms,
            perms.contains(RegionPerms::WRITE),
            PhysAddr::new(phys),
        );
        // SAFETY: map_huge_region validated both alignments and its caller
        // guarantees a live root owned by this address space.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => map_2mb(self.root, va, PhysAddr::new(phys), flags),
                crate::hugepage::HugeSize::G1 => map_1gb(self.root, va, PhysAddr::new(phys), flags),
            }
        };
        result.map_err(|_| AddressSpaceError::Overlap)
    }

    #[cfg(target_arch = "aarch64")]
    fn map_huge_leaf_locked(
        &self,
        va: VirtAddr,
        phys: u64,
        size: crate::hugepage::HugeSize,
        perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_1gb_locked, map_2mb_locked};
        let flags = user_huge_leaf_flags(
            perms,
            perms.contains(RegionPerms::WRITE),
            PhysAddr::new(phys),
        );
        // SAFETY: map_new_huge_leaves holds the root mutation lock.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => {
                    map_2mb_locked(self.root, va, PhysAddr::new(phys), flags)
                }
                crate::hugepage::HugeSize::G1 => {
                    map_1gb_locked(self.root, va, PhysAddr::new(phys), flags)
                }
            }
        };
        result.map_err(|_| AddressSpaceError::Overlap)
    }

    #[cfg(target_arch = "aarch64")]
    fn map_huge_leaf(
        &self,
        va: VirtAddr,
        phys: u64,
        size: crate::hugepage::HugeSize,
        perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_1gb, map_2mb};
        let flags = user_huge_leaf_flags(
            perms,
            perms.contains(RegionPerms::WRITE),
            PhysAddr::new(phys),
        );
        // SAFETY: map_huge_region validated both alignments and its caller
        // guarantees a live root owned by this address space.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => map_2mb(self.root, va, PhysAddr::new(phys), flags),
                crate::hugepage::HugeSize::G1 => map_1gb(self.root, va, PhysAddr::new(phys), flags),
            }
        };
        result.map_err(|_| AddressSpaceError::Overlap)
    }

    #[cfg(target_arch = "x86_64")]
    fn unmap_huge_leaf(
        &self,
        va: VirtAddr,
        size: crate::hugepage::HugeSize,
    ) -> Result<PhysAddr, AddressSpaceError> {
        // SAFETY: callers only remove leaves recorded in this address
        // space's owned huge-region table while its root remains live.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => crate::x86_64::paging::unmap_2mb(self.root, va),
                crate::hugepage::HugeSize::G1 => crate::x86_64::paging::unmap_1gb(self.root, va),
            }
        };
        let phys = result.map_err(|_| AddressSpaceError::Unmapped)?;
        // The generic paging helper can only invalidate the current hardware
        // context plus the legacy PCID-0 hook. A process lifetime PCID may be
        // cached on a different CPU (or be inactive on this one), so retire the
        // complete huge-leaf range under this address space's actual tag before
        // any caller can reuse its backing or install stricter permissions.
        let pages = match size {
            crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES >> 12,
            crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES >> 12,
        };
        self.flush_range_all_cpus(va, pages);
        Ok(phys)
    }

    #[cfg(target_arch = "aarch64")]
    fn unmap_huge_leaf(
        &self,
        va: VirtAddr,
        size: crate::hugepage::HugeSize,
    ) -> Result<PhysAddr, AddressSpaceError> {
        // SAFETY: callers only remove leaves recorded in this address
        // space's owned huge-region table while its root remains live.
        let result = unsafe {
            match size {
                crate::hugepage::HugeSize::M2 => crate::aarch64::paging::unmap_2mb(self.root, va),
                crate::hugepage::HugeSize::G1 => crate::aarch64::paging::unmap_1gb(self.root, va),
            }
        };
        result.map_err(|_| AddressSpaceError::Unmapped)
    }

    /// Remove a huge region at exactly `base`, returning all backing to the
    /// boot-reserved hugepage pool.
    pub fn unmap_huge_region(&self, base: VirtAddr) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let region = {
            let mut huge = self.huge_regions.lock();
            let idx = huge
                .iter()
                .position(|r| r.base == base)
                .ok_or(AddressSpaceError::Unmapped)?;
            // Huge pins are taken under this lock; fire before the leaves and
            // backing are released below.
            let lo = huge[idx].base.as_u64();
            self.notify_invalidate(
                lo,
                lo.saturating_add(huge[idx].len),
                crate::mmu_notifier::MmuNotifierEvent::Unmap,
            );
            huge.swap_remove(idx)
        };
        let page_size = match region.size {
            crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
            crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
        };
        for i in 0..region.frames.len() {
            let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
            let _ = self.unmap_huge_leaf(va, region.size);
        }
        for frame in region.frames {
            crate::hugepage::free_hugepage(frame);
        }
        Ok(())
    }

    /// Grow an existing region in place to `new_len` (the `mremap(2)`
    /// no-move path). Demand-zero mappings extend only `len`, so the appended
    /// implicit-zero tail faults in like a fresh anonymous `mmap`; mapping
    /// kinds which require an exact scatter list append explicit zero slots.
    /// No copy or extra `materialize` is needed — the original pages keep
    /// their frames at the same virtual address.
    ///
    /// Fails with `Overlap` if the grown tail would intersect another
    /// region, a hugetlb region, or an interval an in-flight mmap holds
    /// (Linux `vma_expandable`), `Unmapped` if no region starts at `base`, or
    /// `AlignmentMismatch` if `new_len` isn't page-aligned. Shrinking
    /// is a no-op here (returns `Ok` leaving the region unchanged).
    pub fn grow_region(&self, base: VirtAddr, new_len: u64) -> Result<(), AddressSpaceError> {
        self.grow_region_limited(base, new_len, MremapLimits::UNLIMITED)
    }

    /// Linux-limit-enforcing locked-VMA growth used by `mremap`.
    pub fn grow_region_limited(
        &self,
        base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            self.grow_region_locked(base, None, new_len, limits)?
        };
        if let Some((lo, hi)) = eager_range {
            self.populate_locked_range_best_effort(lo, hi);
        }
        Ok(())
    }

    /// [`Self::grow_region_limited`] with the VMA transaction held.
    fn grow_region_locked(
        &self,
        base: VirtAddr,
        expected_old_len: Option<u64>,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        if new_len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        // Deferred-flush publisher gate (see `map_region_inner`): the grown
        // tail is published below without any invalidation of its own, so an
        // unmap of that VA still parked in the quarantine must be retired
        // first. Otherwise a CPU that cached the old mapping keeps reaching
        // the old frames through the new one, and its stores to the tail are
        // lost when the stale entry is evicted. The extension lies inside
        // `[base, base + new_len)`, and the held VMA transaction keeps any new
        // unmap from parking there before publication.
        self.flush_deferred_if_overlapping(base.as_u64(), new_len >> 12);
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let (region_base, region_len, selected_old_len) = if let Some(expected) = expected_old_len {
            let selected_end = base
                .as_u64()
                .checked_add(expected)
                .ok_or(AddressSpaceError::OutOfRange)?;
            let region = regions
                .containing(base.as_u64())
                .filter(|region| selected_end == region.base.as_u64().saturating_add(region.len))
                .ok_or(AddressSpaceError::Unmapped)?;
            (region.base.as_u64(), region.len, expected)
        } else {
            let region = regions
                .get(base.as_u64())
                .ok_or(AddressSpaceError::Unmapped)?;
            (region.base.as_u64(), region.len, region.len)
        };
        if new_len <= selected_old_len {
            return Ok(None);
        }
        let source_perms = regions
            .get(region_base)
            .ok_or(AddressSpaceError::Unmapped)?
            .perms;
        Self::check_mremap_growth_limits_locked(
            &regions,
            &huge,
            source_perms,
            new_len - selected_old_len,
            limits,
        )?;
        let new_end = base
            .as_u64()
            .checked_add(new_len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        // Same user-half ceiling as `map_region`: a grow must not
        // push the region into non-canonical / kernel-half space.
        if new_end > Self::USER_HALF_END {
            return Err(AddressSpaceError::OutOfRange);
        }
        // Linux `vma_expandable`: the whole extension must be free, which is
        // what `find_unmapped_area_locked` requires of a fresh mapping. Since
        // the tree is non-overlapping and keyed by base, only the immediate
        // successor can collide with the grown tail; hugetlb regions and the
        // intervals in-flight mmaps hold (they drop the VMA transaction
        // between placement and publication) are separate obstacles. Lock
        // order: huge -> regions -> placements.
        let old_end = region_base.saturating_add(region_len);
        if regions
            .successor(region_base.saturating_add(1))
            .is_some_and(|successor| successor.base.as_u64() < new_end)
            || huge.iter().any(|region| {
                let rb = region.base.as_u64();
                rb < new_end && rb.saturating_add(region.len) > old_end
            })
            || self
                .mmap_placements
                .lock()
                .iter()
                .any(|&(placed_base, placed_end)| placed_base < new_end && placed_end > old_end)
        {
            return Err(AddressSpaceError::Overlap);
        }
        let add_pages = ((new_len - selected_old_len) >> 12) as usize;
        let charge = regions.enough_memory(source_perms, new_len - selected_old_len)?;
        let region = regions
            .get_mut(region_base)
            .ok_or(AddressSpaceError::Unmapped)?;
        let eager_locked = region.perms.contains(RegionPerms::LOCKED)
            && !region.perms.contains(RegionPerms::LOCK_ONFAULT)
            && !region.perms.contains(RegionPerms::LOCK_EXEMPT)
            && region.perms.prot_only().0 != 0;
        if !region.allows_sparse_backing() {
            let new_slots = region
                .phys
                .len()
                .checked_add(add_pages)
                .ok_or(AddressSpaceError::AllocationFailed)?;
            region.phys.resize(new_slots, PhysAddr::new(0));
        }
        region.len = region_len
            .checked_add(new_len - selected_old_len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let (rb, rl) = (region_base, region.len);
        let region_perms = region.perms;
        // In-place growth bypasses the insert/remove accounting primitives
        // (appended backing slots are zero, so only the flat part moves).
        regions
            .acct
            .add_flat(region_perms, rl.saturating_sub(region_len));
        self.settle_commit(&mut regions, charge);
        drop(regions);
        drop(huge);
        // Keep the mmap-allocation cursor past the grown region, exactly as
        // `map_region` does for a fresh mapping. Without this, an in-place
        // `mremap` grow extends the region past the monotonic bump cursor;
        // a later `reserve_mmap_va` then hands back a VA *inside* the grown
        // tail, and `map_region` rejects it as Overlap — surfacing as a
        // spurious `mmap`/`malloc` failure (musl's mallocng grows arenas
        // this way, so a heavy client like weston's desktop-shell hits it).
        self.bump_mmap_cursor_past(rb, rl);
        Ok(eager_locked.then_some((base.as_u64().saturating_add(selected_old_len), new_end)))
    }

    /// Transaction-held exact-VMA growth used by the Linux `mremap` syscall.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`].
    pub unsafe fn grow_region_locked_limited(
        &self,
        base: VirtAddr,
        old_len: u64,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        self.grow_region_locked(base, Some(old_len), new_len, limits)
    }

    fn check_mremap_growth_limits_locked(
        regions: &RegionTable,
        huge: &[HugeRegion],
        source_perms: RegionPerms,
        charge_bytes: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        if charge_bytes == 0 || limits == MremapLimits::UNLIMITED {
            return Ok(());
        }
        if source_perms.contains(RegionPerms::LOCKED)
            && !limits.bypass_memlock
            && regions.locked_bytes().saturating_add(charge_bytes) > limits.memlock_bytes
        {
            return Err(AddressSpaceError::LockLimit);
        }
        let huge_mapped = huge
            .iter()
            .fold(0u64, |total, region| total.saturating_add(region.len));
        let mapped_pages = regions.mapped_bytes().saturating_add(huge_mapped) >> 12;
        if mapped_pages.saturating_add(charge_bytes >> 12) > (limits.address_space_bytes >> 12) {
            return Err(AddressSpaceError::MappingLimit);
        }
        let data_mapping = source_perms.contains(RegionPerms::WRITE)
            && !source_perms.contains(RegionPerms::SHARED)
            && !source_perms.contains(RegionPerms::STACK_SEGMENT);
        if data_mapping {
            let huge_data = huge
                .iter()
                .filter(|region| {
                    region.perms.contains(RegionPerms::WRITE)
                        && !region.perms.contains(RegionPerms::SHARED)
                        && !region.perms.contains(RegionPerms::STACK_SEGMENT)
                })
                .fold(0u64, |total, region| total.saturating_add(region.len));
            let data_pages = regions.data_mapped_bytes().saturating_add(huge_data) >> 12;
            let grown_data_pages = data_pages.saturating_add(charge_bytes >> 12);
            let exceeds_soft = grown_data_pages > (limits.data_bytes >> 12);
            let zero_soft_compat =
                limits.data_bytes == 0 && grown_data_pages <= (limits.data_max_bytes >> 12);
            if exceeds_soft && !zero_soft_compat {
                return Err(AddressSpaceError::MappingLimit);
            }
        }
        Ok(())
    }

    /// Move one private base-page interval contained by a single region to a
    /// disjoint virtual range, optionally resizing it at the same time
    /// (`mremap(MREMAP_MAYMOVE)`). Unselected head and tail fragments retain
    /// their original backing offsets.
    ///
    /// Resident frames are re-addressed, not copied. A grown tail remains
    /// lazily unbacked; a truncated tail is released only after the old leaf
    /// translations have been removed and cross-CPU invalidation has
    /// completed. The target must already be free (the `MREMAP_FIXED` syscall
    /// path punches its replacement window first).
    ///
    /// Linux can also move a source spanning multiple VMA fragments. That
    /// cross-VMA shape remains unsupported rather than silently losing
    /// per-fragment permissions or backing metadata.
    ///
    /// # Safety
    /// If `self.root` is non-zero it must remain a live user page-table root;
    /// the normal direct-map prerequisites for materialization and teardown
    /// apply.
    pub unsafe fn relocate_region(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: caller's contract is forwarded to the limit-enforcing form.
        unsafe {
            self.relocate_region_limited(
                old_base,
                old_len,
                new_base,
                new_len,
                MremapLimits::UNLIMITED,
            )
        }
    }

    /// Limit-enforcing relocation/resize used by Linux `mremap`.
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn relocate_region_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            // SAFETY: caller's contract is forwarded while topology is excluded.
            unsafe { self.relocate_region_locked(old_base, old_len, new_base, new_len, limits) }?
        };
        if let Some((lo, hi)) = eager_range {
            self.populate_locked_range_best_effort(lo, hi);
        }
        Ok(())
    }

    /// Transaction-held relocation used by the Linux `mremap` syscall.
    /// Eager locked-tail population must be completed after releasing the VMA
    /// transaction through [`Self::finish_relocation_population`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and uphold the
    /// live-root contract from [`Self::relocate_region`].
    pub unsafe fn relocate_region_locked_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        // SAFETY: the caller provides the transaction and live-root contract.
        unsafe { self.relocate_region_locked(old_base, old_len, new_base, new_len, limits) }
    }

    /// Fixed-target relocation with source-growth admission checked before
    /// target replacement under one VMA transaction.
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn relocate_region_fixed_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), FixedRelocationError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            // SAFETY: the VMA transaction is held while target classification
            // remains stable.
            let shared =
                unsafe { self.fixed_relocation_needs_shared_transaction_locked(new_base, new_len) }
                    .map_err(|error| FixedRelocationError {
                        error,
                        target_punched: false,
                        source_shrunk: false,
                    })?;
            let relocate = || {
                // SAFETY: this wrapper holds the VMA transaction, conditionally
                // holds the shared transaction, and forwards its live root.
                unsafe {
                    self.relocate_region_fixed_locked_limited(
                        old_base, old_len, new_base, new_len, limits, shared,
                    )
                }
            };
            if shared {
                let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
                relocate()
            } else {
                relocate()
            }?
        };
        self.finish_relocation_population(eager_range);
        Ok(())
    }

    /// Transaction-held fixed relocation which independently reports whether
    /// its target was retired and whether a shrinking source was truncated
    /// before a later failure. Upper layers mirror both Linux-visible topology
    /// transitions in file/SysV owner metadata before releasing the locks. The
    /// supported private source is one interval contained by one Region;
    /// Linux cross-VMA move-only relocation remains an explicit unsupported
    /// shape.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`]. If
    /// `shared_transaction_held` is true it must additionally hold
    /// [`with_address_space_shared_mapping_transaction`]; if false, target
    /// classification under the VMA transaction must have proven no shared
    /// overlap. The live-root contract from [`Self::relocate_region`]
    /// continues to apply.
    pub unsafe fn relocate_region_fixed_locked_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
        shared_transaction_held: bool,
    ) -> Result<Option<(u64, u64)>, FixedRelocationError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(new_base.as_u64(), new_len.div_ceil(0x1000));
        let early = |error| FixedRelocationError {
            error,
            target_punched: false,
            source_shrunk: false,
        };
        // Validate every request property that is independent of target
        // contents before MAP_FIXED irreversibly retires that target. Whether
        // `vm.overcommit_memory` allows the growth is not one of them: `mremap_to`
        // unmaps the target first, and `move_vma` asks for it then.
        Self::relocation_bounds(old_base, old_len, new_base, new_len).map_err(early)?;
        self.check_relocation_limits(old_base, old_len, new_len, limits)
            .map_err(early)?;
        self.punch_fixed_locked_with_shared_reserving(
            new_base,
            new_len,
            shared_transaction_held,
            1,
        )
        .map_err(early)?;
        #[cfg(feature = "kernel-test")]
        if FAIL_FIXED_RELOCATION_AFTER_PUNCH.swap(false, core::sync::atomic::Ordering::AcqRel) {
            return Err(FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            });
        }
        let mut source_shrunk = false;
        let move_old_len = if old_len > new_len {
            let tail_base = VirtAddr::new(old_base.as_u64() + new_len);
            self.punch_fixed_locked_with_shared_reserving(
                tail_base,
                old_len - new_len,
                shared_transaction_held,
                1,
            )
            .map_err(|error| FixedRelocationError {
                error,
                target_punched: true,
                source_shrunk: false,
            })?;
            source_shrunk = true;

            #[cfg(feature = "kernel-test")]
            if FAIL_FIXED_RELOCATION_AFTER_SHRINK.swap(false, core::sync::atomic::Ordering::AcqRel)
            {
                return Err(FixedRelocationError {
                    error: AddressSpaceError::AllocationFailed,
                    target_punched: true,
                    source_shrunk: true,
                });
            }
            new_len
        } else {
            old_len
        };
        // The authoritative pre-punch admission remains valid while the VMA
        // transaction is held. Do not recompute against the smaller
        // post-replacement total.
        // SAFETY: caller's contract is forwarded and both ranges are excluded
        // from concurrent topology mutation.
        unsafe {
            self.relocate_region_locked(
                old_base,
                move_old_len,
                new_base,
                new_len,
                MremapLimits::UNLIMITED,
            )
        }
        .map_err(|error| FixedRelocationError {
            error,
            target_punched: true,
            source_shrunk,
        })
    }

    /// Whether a fixed target overlaps borrowed/shared base-page backing.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] through the
    /// subsequent fixed relocation so the classification cannot go stale.
    pub unsafe fn fixed_relocation_needs_shared_transaction_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<bool, AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 || len == 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let lo = base.as_u64();
        let hi = lo.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;
        let regions = self.regions.lock();
        Ok(regions.overlapping_any(lo, hi, |region| region.perms.contains(RegionPerms::SHARED)))
    }

    /// Run `f` with this address space's shared-mapping transaction held if a
    /// borrowed/shared mapping overlaps `[base, base + len)`, and tell `f` whether
    /// it is. For a caller about to lock what must come after that transaction,
    /// such as the file owners of its mappings, and then retire the range: nothing
    /// that `f` calls may take the transaction by itself.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`], so that the mappings
    /// in the range stay what they are until `f` changes them.
    pub unsafe fn with_shared_transaction_over<R>(
        &self,
        base: VirtAddr,
        len: u64,
        f: impl FnOnce(bool) -> R,
    ) -> R {
        let (lo, hi) = (base.as_u64(), base.as_u64().saturating_add(len));
        let shared = self
            .regions
            .lock()
            .overlapping_any(lo, hi, |region| region.perms.contains(RegionPerms::SHARED));
        let _transaction =
            shared.then(|| lock_address_space_shared_mapping_transaction(self.identity()));
        f(shared)
    }

    /// Complete eager locked-tail population after the caller releases every
    /// IRQ-safe VMA/external-owner transaction.
    pub fn finish_relocation_population(&self, eager_range: Option<(u64, u64)>) {
        if let Some((lo, hi)) = eager_range {
            self.populate_locked_range_best_effort(lo, hi);
        }
    }

    fn relocation_bounds(
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
    ) -> Result<(u64, u64, u64, u64), AddressSpaceError> {
        let old_lo = old_base.as_u64();
        let new_lo = new_base.as_u64();
        if old_lo & 0xFFF != 0
            || new_lo & 0xFFF != 0
            || old_len == 0
            || new_len == 0
            || old_len & 0xFFF != 0
            || new_len & 0xFFF != 0
        {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let old_hi = old_lo
            .checked_add(old_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let new_hi = new_lo
            .checked_add(new_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        if old_lo < new_hi && new_lo < old_hi {
            return Err(AddressSpaceError::Overlap);
        }
        Ok((old_lo, old_hi, new_lo, new_hi))
    }

    fn check_relocation_limits(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let old_lo = old_base.as_u64();
        let old_hi = old_lo
            .checked_add(old_len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        if regions.swap_in_transit(old_lo, old_hi) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source = regions
            .containing(old_lo)
            .filter(|region| old_hi <= region.base.as_u64().saturating_add(region.len))
            .ok_or(AddressSpaceError::Unmapped)?;
        if source.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if new_len > old_len {
            Self::check_mremap_growth_limits_locked(
                &regions,
                &huge,
                source.perms,
                new_len - old_len,
                limits,
            )?;
        }
        Ok(())
    }

    /// [`Self::relocate_region_limited`] with the VMA transaction held.
    unsafe fn relocate_region_locked(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        let (old_lo, old_hi, new_lo, new_hi) =
            Self::relocation_bounds(old_base, old_len, new_base, new_len)?;

        // Deferred-flush publisher gate (see `map_region_inner`). A movable
        // mremap lands in the first hole the unmapped-area search finds,
        // which is very often the VA of a mapping the program just unmapped
        // and whose unmap is still parked. The move invalidates the source
        // range only, so without the drain a CPU that cached the previous
        // mapping keeps reaching its parked frames through the relocated
        // one. Linux `move_vma` needs no such step: the earlier munmap's
        // `tlb_finish_mmu` completed before the hole could be found.
        self.flush_deferred_if_overlapping(new_lo, (new_hi - new_lo) >> 12);
        // Preserve the established huge -> regular lock ordering. Keeping
        // both tables locked through leaf installation makes the region table
        // the authority for the entire move: no sibling can map or tear down
        // either range between validation and publication.
        let huge = self.huge_regions.lock();
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < new_hi && new_lo < re
        }) {
            return Err(AddressSpaceError::Overlap);
        }
        let mut regions = self.regions.lock();
        if regions.swap_in_transit(old_lo, old_hi) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source = regions
            .containing(old_lo)
            .filter(|region| old_hi <= region.base.as_u64().saturating_add(region.len))
            .ok_or(AddressSpaceError::Unmapped)?;
        let source_region_base = source.base.as_u64();
        let source_region_end = source_region_base
            .checked_add(source.len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let source_perms = source.piece_perms();
        if new_len > old_len {
            Self::check_mremap_growth_limits_locked(
                &regions,
                &huge,
                source_perms,
                new_len - old_len,
                limits,
            )?;
        }
        if source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if regions.has_overlap(new_lo, new_hi) {
            return Err(AddressSpaceError::Overlap);
        }
        let charge = regions.enough_memory(source_perms, new_len.saturating_sub(old_len))?;

        let first = usize::try_from((old_lo - source_region_base) >> 12)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let old_pages =
            usize::try_from(old_len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let kept_pages = core::cmp::min(old_len, new_len) as usize >> 12;
        let new_pages =
            usize::try_from(new_len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let clone_backing = |backing: &RegionBacking, start: usize, pages: usize| {
            backing
                .try_window(start, pages)
                .map_err(|_| AddressSpaceError::AllocationFailed)
        };
        let source_phys = clone_backing(&source.phys, first, old_pages)?;
        let source_view = Region {
            base: old_base,
            len: old_len,
            perms: source_perms,
            phys: source_phys,
        };
        let head_pages = first;
        let tail_first = first
            .checked_add(old_pages)
            .ok_or(AddressSpaceError::AllocationFailed)?;
        let tail_pages = usize::try_from((source_region_end - old_hi) >> 12)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let head_region = if head_pages == 0 {
            None
        } else {
            Some(Region {
                base: VirtAddr::new(source_region_base),
                len: old_lo - source_region_base,
                perms: source_perms,
                phys: clone_backing(&source.phys, 0, head_pages)?,
            })
        };
        let tail_region = if tail_pages == 0 {
            None
        } else {
            Some(Region {
                base: VirtAddr::new(old_hi),
                len: source_region_end - old_hi,
                perms: source_perms,
                phys: clone_backing(&source.phys, tail_first, tail_pages)?,
            })
        };
        // Preserve only the materialized prefix for a demand-zero mapping;
        // growth remains an implicit lazy tail instead of allocating one
        // descriptor per virtual page. Other mapping kinds retain their exact
        // full-vector invariant. Every required allocation still completes
        // before source/PTE mutation.
        let sparse = source_view.allows_sparse_backing();
        let mut moved_phys = source_view
            .phys
            .try_window(0, kept_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        if !sparse {
            moved_phys.resize(new_pages, PhysAddr::new(0));
        }
        let moved = Region {
            base: new_base,
            len: new_len,
            perms: source_perms,
            phys: moved_phys,
        };
        // Prepare the destination index node before any leaf or source
        // mutation. `insert_reserved` below is therefore allocation-free.
        regions.try_reserve_nodes(
            1 + usize::from(head_region.is_some()) + usize::from(tail_region.is_some()),
        )?;
        let _source = regions
            .get(source_region_base)
            .filter(|region| region.len == source_region_end - source_region_base)
            .expect("validated relocation source disappeared under region lock");

        if self.root.as_u64() != 0 {
            // Preinstall the complete destination while the source remains
            // valid. Region removal and MAP_FIXED punching retire their leaves
            // before deleting metadata, so the validated-free destination is
            // also PTE-free; an unexpected stale leaf makes installation fail
            // loudly instead of paying an absent-range page-table walk on
            // every move. If page-table allocation fails, removing the partial
            // destination is a lossless rollback because source bookkeeping
            // and leaves have not changed yet.
            // Swapped-out pages move with the resident ones: their entries
            // are copied here, and leave the source once the move commits.
            // SAFETY: `moved` is the validated, disjoint destination region
            // and the address space owns the live page-table root.
            let installed = unsafe { self.install_region_leaves_local(&moved) }.and_then(|()| {
                // SAFETY: as above, for the kept part of the source.
                unsafe {
                    self.copy_swap_leaves(
                        &regions,
                        old_lo,
                        old_lo + (kept_pages as u64) * 4096,
                        new_lo,
                    )
                }
            });
            if let Err(error) = installed {
                // SAFETY: only leaves belonging to the validated destination
                // region can have been installed by the failed operation.
                unsafe { self.unmap_region_leaves_local(&moved) };
                self.flush_region_broadcast(new_base, new_len >> 12);
                return Err(error);
            }
            // A present source leaf maps the frame its region names. A resident
            // page may have no leaf, as after fork, and then no reverse-map
            // owner either: it gains both at the destination.
            for (index, &phys) in source_view.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let old_va = VirtAddr::new(old_lo + (index as u64) * 4096);
                #[cfg(target_arch = "x86_64")]
                // SAFETY: this address space owns the live root and `old_va`
                // lies in the validated source VMA held by the region lock.
                let present = unsafe { crate::x86_64::paging::translate(self.root, old_va) };
                #[cfg(target_arch = "aarch64")]
                // SAFETY: same live-root and source-VMA contract as x86_64.
                let present = unsafe { crate::aarch64::paging::translate(self.root, old_va) };
                if let Some(mapped) = present {
                    assert_eq!(mapped, phys, "relocation source leaf/backing mismatch");
                }
            }
            // Destination is complete; retire the source leaves before
            // publishing the new region coordinates.
            // SAFETY: `source` remains owned by this address space under the
            // region locks, and its validated user range is still mapped.
            unsafe { self.unmap_region_leaves_local(&source_view) };

            // Move the reverse-map authority in the same region transaction.
            // Reclaim and migration resolve a resident frame through rmap;
            // leaving the old VA recorded after moving the PTE makes them
            // operate on an absent source leaf and miss the live destination.
            // The region lock also excludes COW/swap mutations while each
            // retained frame changes coordinates. Truncated frames lose their
            // old owner here before the post-flush free below.
            for (index, &phys) in source_view.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let old_va = VirtAddr::new(old_lo + (index as u64) * 4096);
                if index < kept_pages {
                    let new_va = VirtAddr::new(new_lo + (index as u64) * 4096);
                    if !crate::rmap::move_owner(phys, self.root, old_va, new_va)
                        && source_perms.prot_only().0 != 0
                    {
                        crate::rmap::add(phys, self.root, new_va);
                        self.mark_if_locked(source_perms, phys, new_va.as_u64());
                    }
                } else {
                    crate::rmap::remove(phys, self.root, old_va);
                }
            }
        }
        // The move is committed (the only fallible step, destination leaf
        // installation, has succeeded). The source range stops translating
        // here, in the same region-lock hold, before truncated backing is
        // freed below (Linux move_page_tables' MMU_NOTIFY_UNMAP).
        self.notify_invalidate(old_lo, old_hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        let kept = (old_hi - old_lo).min(new_hi - new_lo);
        // `move_ptes` for swap entries. A truncated tail's are dropped, as
        // the shrinking munmap in Linux `mremap_to` does.
        self.discard_swap_range(&mut regions, old_lo + kept, old_hi);
        self.move_swap_records(&mut regions, old_lo, old_lo + kept, new_lo);
        let _source = regions
            .remove(source_region_base)
            .expect("relocation source disappeared under region lock");
        if let Some(head) = head_region {
            assert!(regions.insert_reserved(head).is_none());
        }
        if let Some(tail) = tail_region {
            assert!(regions.insert_reserved(tail).is_none());
        }
        assert!(regions.insert_reserved(moved).is_none());
        self.settle_commit(&mut regions, charge);
        // `move_ptes` carries guard markers with the pages: what is kept
        // moves to the destination, a truncated tail's markers go with it.
        regions.drop_guards(old_lo + kept, old_hi);
        regions.move_guards(old_lo, old_lo + kept, new_lo);
        // No CPU keeps the old address past the region lock (Linux `move_ptes`
        // flushes before it drops the page-table locks): from then on the pages
        // are found at the new address, and whoever takes, copies or
        // write-protects one there invalidates that address only.
        self.flush_region_broadcast(old_base, old_len >> 12);
        drop(regions);
        drop(huge);

        // The destination flush discards any stale logically-unmapped entry a
        // CLONE_VM peer might have cached before this move.
        self.flush_region_broadcast(new_base, new_len >> 12);
        if self.root.as_u64() != 0 {
            for (_, &phys) in source_view
                .phys
                .indexed_range(kept_pages, source_view.phys.len())
            {
                if phys.raw() != 0 {
                    crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
                }
            }
        }
        self.bump_mmap_cursor_past(new_lo, new_len);
        let eager_range = (new_len > old_len
            && source_perms.contains(RegionPerms::LOCKED)
            && !source_perms.contains(RegionPerms::LOCK_ONFAULT)
            && !source_perms.contains(RegionPerms::LOCK_EXEMPT)
            && source_perms.prot_only().0 != 0)
            .then_some((new_lo + old_len, new_hi));
        Ok(eager_range)
    }

    /// Move one interval of an ordinary SHARED base-page VMA to a disjoint
    /// destination, optionally resizing it at the same time. Unlike
    /// [`Self::alias_shared_region_locked_limited`], this operation transfers
    /// the source VMA's backing ownership: kept resident PTE/rmap owners move
    /// to the destination, a grown tail remains lazy, and truncated shared
    /// backing is released only after the source TLB invalidation completes.
    ///
    /// The source interval must be contained by one Region. A prefix and/or
    /// suffix outside that interval is preserved as a separate Region with its
    /// original backing. Swap, huge-page, and cross-Region moves return
    /// [`AddressSpaceError::NotImplemented`] rather than approximating Linux
    /// with lost backing or permissions.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] followed by
    /// [`with_address_space_shared_mapping_transaction`], and `self.root` must
    /// satisfy the live-root contract from [`Self::relocate_region`]. External
    /// file/SysV ownership must be moved in the same outer transaction before
    /// faults can observe a lazy `FILE_DEMAND` destination.
    pub unsafe fn relocate_shared_region_locked_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(new_base.as_u64(), new_len.div_ceil(0x1000));
        let (old_lo, old_hi, new_lo, new_hi) =
            Self::relocation_bounds(old_base, old_len, new_base, new_len)?;

        let huge = self.huge_regions.lock();
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < old_hi && old_lo < re
        }) {
            return Err(AddressSpaceError::NotImplemented);
        }
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < new_hi && new_lo < re
        }) {
            return Err(AddressSpaceError::Overlap);
        }

        let mut regions = self.regions.lock();
        if regions.swap_pages.range(old_lo..old_hi).next().is_some() {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source_region = regions
            .containing(old_lo)
            .ok_or(AddressSpaceError::Unmapped)?;
        let source_region_base = source_region.base.as_u64();
        let source_region_end = source_region_base
            .checked_add(source_region.len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        if old_hi > source_region_end {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source_perms = source_region.perms;
        if !source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source_perms.contains(RegionPerms::STACK_SEGMENT) {
            return Err(AddressSpaceError::NotImplemented);
        }
        if new_len > old_len {
            // Normal FILE_DEMAND VMAs are LOCK_EXEMPT because their backing is
            // externally owned, but remain expandable. The non-file form is
            // the closest Region analogue of VM_DONTEXPAND/VM_PFNMAP, for
            // which Linux reports EFAULT on growth.
            if source_perms.contains(RegionPerms::LOCK_EXEMPT)
                && !source_perms.contains(RegionPerms::FILE_DEMAND)
            {
                return Err(AddressSpaceError::Unmapped);
            }
            Self::check_mremap_growth_limits_locked(
                &regions,
                &huge,
                source_perms,
                new_len - old_len,
                limits,
            )?;
        }
        if regions.has_overlap(new_lo, new_hi) {
            return Err(AddressSpaceError::Overlap);
        }

        let first = usize::try_from((old_lo - source_region_base) >> 12)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let old_pages =
            usize::try_from(old_len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let new_pages =
            usize::try_from(new_len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let kept_pages = core::cmp::min(old_pages, new_pages);
        let sparse_file = source_perms.contains(RegionPerms::FILE_DEMAND);
        let requested_end = first
            .checked_add(old_pages)
            .ok_or(AddressSpaceError::AllocationFailed)?;
        if !sparse_file && requested_end > source_region.phys.len() {
            return Err(AddressSpaceError::Unmapped);
        }
        // FILE_DEMAND backing is a materialized prefix. A selected interval
        // may begin or end in its implicit absent tail, so copy only the
        // prefix portion relative to the destination.
        let source_phys = source_region
            .phys
            .try_window(first, old_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut destination_phys = source_phys
            .try_window(0, kept_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let destination_slots = if sparse_file {
            destination_phys.len()
        } else {
            new_pages
        };
        destination_phys.resize(destination_slots, PhysAddr::new(0));
        let head_pages = first;
        let tail_first = first
            .checked_add(old_pages)
            .ok_or(AddressSpaceError::AllocationFailed)?;
        let tail_len = source_region_end - old_hi;
        let head_phys = source_region
            .phys
            .try_window(0, head_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let tail_phys = source_region
            .phys
            .try_window(tail_first, usize::MAX)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let truncated_phys = source_phys
            .try_window(kept_pages, usize::MAX)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;

        let destination_region = Region {
            base: new_base,
            len: new_len,
            perms: source_perms,
            phys: destination_phys,
        };
        let tail_region = (tail_len != 0).then(|| Region {
            base: VirtAddr::new(old_hi),
            len: tail_len,
            perms: source_perms,
            phys: tail_phys,
        });

        // Only resident source leaves move. A nonresident shared page retains
        // its backing metadata and faults at the destination instead of being
        // accidentally made resident by the metadata transfer.
        let tracks_resident_leaves = self.root.as_u64() != 0 && source_perms.prot_only().0 != 0;
        let mut leaf_phys = RegionBacking::new();
        if tracks_resident_leaves {
            for (index, &phys) in source_phys.indexed_range(0, kept_pages) {
                if phys.raw() == 0 {
                    continue;
                }
                let source_va = VirtAddr::new(old_lo + index as u64 * 4096);
                #[cfg(target_arch = "x86_64")]
                // SAFETY: both structural transactions and the regions lock
                // keep the source PTE/backing pair stable through commit.
                let mapped = unsafe { crate::x86_64::paging::translate(self.root, source_va) };
                #[cfg(target_arch = "aarch64")]
                // SAFETY: same live-root/source-transaction proof as x86_64.
                let mapped = unsafe { crate::aarch64::paging::translate(self.root, source_va) };
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                let mapped = Some(phys);
                match mapped {
                    Some(mapped)
                        if mapped == phys
                            && crate::rmap::contains_owner(phys, self.root, source_va) =>
                    {
                        leaf_phys
                            .reserve_slot(index)
                            .map_err(|_| AddressSpaceError::AllocationFailed)?;
                        *leaf_phys.get_mut(index).unwrap() = phys;
                    }
                    Some(_) => return Err(AddressSpaceError::NotImplemented),
                    None => {}
                }
            }
            leaf_phys.resize(destination_slots, PhysAddr::new(0));
        }
        let destination_leaf_view = Region {
            base: new_base,
            len: new_len,
            perms: source_perms,
            phys: leaf_phys,
        };

        // A contained sub-VMA move publishes the destination and, when the
        // selected interval has a suffix, one preserved tail. Reserve both
        // arena slots before installing any destination leaf.
        regions.try_reserve_nodes(1 + usize::from(tail_len != 0))?;

        // Publish the provisional tree nodes before the first PTE mutation.
        // They temporarily overlap the old source only inside this locked
        // table and are removed on every recoverable exit below. Their arena
        // capacity was fallibly prepared above, so publication cannot enter
        // the allocator's abort path.
        if let Some(tail) = tail_region {
            assert!(regions.insert_reserved(tail).is_none());
        }
        assert!(regions.insert_reserved(destination_region).is_none());

        if self.root.as_u64() != 0 {
            // SAFETY: destination is validated, disjoint, and free; caller
            // supplies the live-root contract.
            if let Err(error) = unsafe { self.install_region_leaves_local(&destination_leaf_view) }
            {
                let _destination = regions
                    .remove(new_lo)
                    .expect("failed shared relocation lost provisional destination");
                if tail_len != 0 {
                    let _tail = regions
                        .remove(old_hi)
                        .expect("failed shared relocation lost provisional suffix");
                }
                // SAFETY: removes only the partial destination leaves installed
                // by the failed operation above.
                unsafe { self.unmap_region_leaves_local(&destination_leaf_view) };
                self.flush_region_broadcast(new_base, new_len >> 12);
                return Err(error);
            }

            #[cfg(feature = "kernel-test")]
            if FAIL_SHARED_RELOCATION_AFTER_INSTALL
                .swap(false, core::sync::atomic::Ordering::AcqRel)
            {
                let _destination = regions
                    .remove(new_lo)
                    .expect("injected shared relocation lost provisional destination");
                if tail_len != 0 {
                    let _tail = regions
                        .remove(old_hi)
                        .expect("injected shared relocation lost provisional suffix");
                }
                // SAFETY: injection occurs before source/rmap/ownership commit.
                unsafe { self.unmap_region_leaves_local(&destination_leaf_view) };
                self.flush_region_broadcast(new_base, new_len >> 12);
                return Err(AddressSpaceError::AllocationFailed);
            }

            // SAFETY: names exactly the validated source interval; kept
            // translations are already installed at their new coordinates.
            unsafe { self.unmap_virtual_range_local(old_base, old_len >> 12) };
            // Every owner leaves the source with its page, that of a page
            // without a leaf (PROT_NONE) too: no VMA is left there that could
            // retire it.
            for (index, &phys) in source_phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let old_va = VirtAddr::new(old_lo + index as u64 * 4096);
                if index < kept_pages {
                    let new_va = VirtAddr::new(new_lo + index as u64 * 4096);
                    let moved = crate::rmap::move_owner(phys, self.root, old_va, new_va);
                    assert!(
                        moved
                            || !tracks_resident_leaves
                            || destination_leaf_view.phys[index].raw() == 0,
                        "resident shared relocation source missing rmap owner"
                    );
                } else {
                    crate::rmap::remove(phys, self.root, old_va);
                }
            }
        }

        // Retire the old VMA generation and publish its optional prefix. The
        // suffix and destination nodes were already published before the PTE
        // commit, so no operation returning a recoverable error follows.
        // The source interval stops translating in this region-lock hold,
        // before truncated shared backing is released below.
        self.notify_invalidate(old_lo, old_hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        if head_pages == 0 {
            let _source = regions
                .remove(source_region_base)
                .expect("shared relocation source disappeared under region lock");
        } else {
            regions
                .demand_pages
                .retain_outside(source_region_base, source_region_end);
            regions
                .cow_pages
                .retain(|&vaddr, _| vaddr < source_region_base || vaddr >= source_region_end);
            let source = regions
                .get_mut(source_region_base)
                .expect("shared relocation source disappeared under region lock");
            let acct_perms = source.perms;
            let acct_old_len = source.len;
            let acct_old_resident = resident_count(&source.phys);
            source.len = old_lo - source_region_base;
            source.phys = head_phys;
            let acct_new_len = source.len;
            let acct_new_resident = resident_count(&source.phys);
            // In-place truncation bypasses the insert/remove accounting
            // primitives: the tail's length and its (relocated or released)
            // backing leave this region here.
            regions.acct.sub_flat(acct_perms, acct_old_len);
            regions.acct.add_flat(acct_perms, acct_new_len);
            regions.acct.sub_resident(acct_perms, acct_old_resident);
            regions.acct.add_resident(acct_perms, acct_new_resident);
            regions.invalidate_mapping(source_region_base);
        }
        // As for a private relocation: the kept span's guard markers move
        // to the destination, a truncated tail's are dropped.
        let kept = (old_hi - old_lo).min(new_hi - new_lo);
        regions.drop_guards(old_lo + kept, old_hi);
        regions.move_guards(old_lo, old_lo + kept, new_lo);
        // Before the region lock goes, as for a private relocation: write-back
        // of a shared page write-protects it at the new address only.
        self.flush_region_broadcast(old_base, old_len >> 12);
        drop(regions);
        drop(huge);

        self.flush_region_broadcast(new_base, new_len >> 12);
        if source_perms.contains(RegionPerms::EXTERNAL_REFS) {
            for (_, &phys) in truncated_phys.indexed() {
                release_shared_phys(phys);
            }
        }
        self.bump_mmap_cursor_past(new_lo, new_len);
        let eager_range = (new_len > old_len
            && source_perms.contains(RegionPerms::LOCKED)
            && !source_perms.contains(RegionPerms::LOCK_ONFAULT)
            && !source_perms.contains(RegionPerms::LOCK_EXEMPT)
            && source_perms.prot_only().0 != 0)
            .then_some((new_lo + old_len, new_hi));
        Ok(eager_range)
    }

    /// Acquire the VMA/shared transactions around an ordinary shared move and
    /// finish eager locked-tail population after releasing both IRQ-safe locks.
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn relocate_shared_region_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
            // SAFETY: wrapper supplies both required transactions and forwards
            // the caller's live-root contract.
            unsafe {
                self.relocate_shared_region_locked_limited(
                    old_base, old_len, new_base, new_len, limits,
                )
            }?
        };
        self.finish_relocation_population(eager_range);
        Ok(())
    }

    fn check_shared_relocation_source_and_limits_locked(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let old_lo = old_base.as_u64();
        let old_hi = old_lo
            .checked_add(old_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let huge = self.huge_regions.lock();
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < old_hi && old_lo < re
        }) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let regions = self.regions.lock();
        if regions.swap_pages.range(old_lo..old_hi).next().is_some() {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source = regions
            .containing(old_lo)
            .ok_or(AddressSpaceError::Unmapped)?;
        if old_hi > source.base.as_u64().saturating_add(source.len) {
            return Err(AddressSpaceError::NotImplemented);
        }
        if !source.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source.perms.contains(RegionPerms::STACK_SEGMENT) {
            return Err(AddressSpaceError::NotImplemented);
        }
        if new_len > old_len {
            if source.perms.contains(RegionPerms::LOCK_EXEMPT)
                && !source.perms.contains(RegionPerms::FILE_DEMAND)
            {
                return Err(AddressSpaceError::Unmapped);
            }
            Self::check_mremap_growth_limits_locked(
                &regions,
                &huge,
                source.perms,
                new_len - old_len,
                limits,
            )?;
        }
        Ok(())
    }

    /// Fixed-target shared relocation. Source eligibility and growth limits
    /// are admitted before the destructive target punch. A shrinking move then
    /// truncates the source before attempting the move, matching Linux's
    /// `mremap_to()` ordering. Later failures report both committed topology
    /// changes so upper file/SysV ownership can match memory exactly.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] followed by
    /// [`with_address_space_shared_mapping_transaction`] and uphold the
    /// live-root contract.
    pub unsafe fn relocate_shared_region_fixed_locked_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
        shared_transaction_held: bool,
    ) -> Result<Option<(u64, u64)>, FixedRelocationError> {
        let early = |error| FixedRelocationError {
            error,
            target_punched: false,
            source_shrunk: false,
        };
        Self::relocation_bounds(old_base, old_len, new_base, new_len).map_err(early)?;
        if !shared_transaction_held {
            return Err(early(AddressSpaceError::SharedMapping));
        }
        self.check_shared_relocation_source_and_limits_locked(old_base, old_len, new_len, limits)
            .map_err(early)?;
        self.punch_fixed_locked_with_shared_reserving(new_base, new_len, true, 2)
            .map_err(early)?;
        #[cfg(feature = "kernel-test")]
        if FAIL_FIXED_RELOCATION_AFTER_PUNCH.swap(false, core::sync::atomic::Ordering::AcqRel) {
            return Err(FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            });
        }
        let mut source_shrunk = false;
        let move_old_len = if old_len > new_len {
            let tail_base = VirtAddr::new(old_base.as_u64() + new_len);
            self.punch_fixed_locked_with_shared_reserving(tail_base, old_len - new_len, true, 1)
                .map_err(|error| FixedRelocationError {
                    error,
                    target_punched: true,
                    source_shrunk: false,
                })?;
            source_shrunk = true;

            #[cfg(feature = "kernel-test")]
            if FAIL_FIXED_RELOCATION_AFTER_SHRINK.swap(false, core::sync::atomic::Ordering::AcqRel)
            {
                return Err(FixedRelocationError {
                    error: AddressSpaceError::AllocationFailed,
                    target_punched: true,
                    source_shrunk: true,
                });
            }
            new_len
        } else {
            old_len
        };
        // SAFETY: caller's VMA/shared/root contracts are forwarded. The
        // pre-punch admission remains authoritative while the VMA transaction
        // is held, so it must not be recomputed against the smaller mapping.
        unsafe {
            self.relocate_shared_region_locked_limited(
                old_base,
                move_old_len,
                new_base,
                new_len,
                MremapLimits::UNLIMITED,
            )
        }
        .map_err(|error| FixedRelocationError {
            error,
            target_punched: true,
            source_shrunk,
        })
    }

    /// Transaction-acquiring counterpart of
    /// [`Self::relocate_shared_region_fixed_locked_limited`].
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn relocate_shared_region_fixed_limited(
        &self,
        old_base: VirtAddr,
        old_len: u64,
        new_base: VirtAddr,
        new_len: u64,
        limits: MremapLimits,
    ) -> Result<(), FixedRelocationError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
            // SAFETY: wrapper supplies both structural transactions and
            // forwards the caller's live-root contract.
            unsafe {
                self.relocate_shared_region_fixed_locked_limited(
                    old_base, old_len, new_base, new_len, limits, true,
                )
            }?
        };
        self.finish_relocation_population(eager_range);
        Ok(())
    }

    /// Move an exact private anonymous VMA's resident backing to a second VMA
    /// while leaving the source range mapped as lazy anonymous memory. This is
    /// Linux `MREMAP_DONTUNMAP`: the old range faults fresh backing (or can be
    /// intercepted by userfaultfd once that facility exists), never aliases
    /// the moved private frames.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and uphold the live
    /// root contract from [`Self::relocate_region`].
    pub unsafe fn dontunmap_region_locked_limited(
        &self,
        old_base: VirtAddr,
        len: u64,
        new_base: VirtAddr,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let (old_lo, old_hi, new_lo, new_hi) =
            Self::relocation_bounds(old_base, len, new_base, len)?;
        // Deferred-flush publisher gate (see `map_region_inner`): the
        // hinted and cursor-chosen destinations reach here without passing
        // the fixed wrapper's gate, and the pages move to a VA whose earlier
        // unmap may still be parked.
        self.flush_deferred_if_overlapping(new_lo, (new_hi - new_lo) >> 12);
        self.check_dontunmap_source_locked(old_base, len)?;
        let huge = self.huge_regions.lock();
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < new_hi && new_lo < re
        }) {
            return Err(AddressSpaceError::Overlap);
        }
        let mut regions = self.regions.lock();
        if regions.swap_in_transit(old_lo, old_hi) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source_perms = regions
            .get(old_lo)
            .filter(|region| region.len == len)
            .map(|region| region.perms)
            .ok_or(AddressSpaceError::Unmapped)?;
        if source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source_perms.contains(RegionPerms::LOCK_EXEMPT) {
            return Err(AddressSpaceError::NotImplemented);
        }
        // DONTUNMAP retains the old VMA, so AS/DATA charge the complete new
        // mapping. Locked pages move rather than duplicate: the destination
        // retains LOCKED and the source loses it, keeping locked_vm constant.
        Self::check_mremap_growth_limits_locked(
            &regions,
            &huge,
            source_perms,
            len,
            MremapLimits {
                bypass_memlock: true,
                ..limits
            },
        )?;
        if regions.has_overlap(new_lo, new_hi) {
            return Err(AddressSpaceError::Overlap);
        }
        let charge = regions.enough_memory(source_perms, len)?;
        let pages = usize::try_from(len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut lazy_source = RegionBacking::new();
        let sparse_source = source_perms.contains(RegionPerms::BRK_HEAP)
            || source_perms.contains(RegionPerms::STACK_SEGMENT)
            || source_perms.contains(RegionPerms::ANON_MERGEABLE);
        if !sparse_source {
            lazy_source.resize(pages, PhysAddr::new(0));
        }

        // DONTUNMAP changes the source backing in place below. Prepare the
        // destination node first so index ENOMEM leaves both VMAs untouched.
        // A fixed wrapper preserves this slot across target retirement.
        regions.try_reserve_nodes(1)?;

        let source = regions
            .get_mut(old_lo)
            .expect("DONTUNMAP source disappeared under region lock");
        let moved_phys = core::mem::replace(&mut source.phys, lazy_source);
        // The moved backing leaves the (in-table) source in place — an
        // in-place mutation the insert/remove accounting primitives can't
        // see. The destination's own insert re-adds it.
        let acct_moved_resident = resident_count(&moved_phys);
        regions.acct.sub_resident(source_perms, acct_moved_resident);
        let mut moved = Region {
            base: new_base,
            len,
            perms: source_perms,
            phys: moved_phys,
        };
        if self.root.as_u64() != 0 {
            // SAFETY: the destination is validated free and the address space
            // owns the live root. Restore source metadata on the only fallible
            // page-table step.
            let installed = unsafe { self.install_region_leaves_local(&moved) }.and_then(|()| {
                // SAFETY: as above; the source and destination are disjoint.
                unsafe { self.copy_swap_leaves(&regions, old_lo, old_hi, new_lo) }
            });
            if let Err(error) = installed {
                // SAFETY: remove only a partial destination installed above.
                unsafe { self.unmap_region_leaves_local(&moved) };
                regions
                    .get_mut(old_lo)
                    .expect("DONTUNMAP rollback source disappeared")
                    .phys = core::mem::take(&mut moved.phys);
                regions.acct.add_resident(source_perms, acct_moved_resident);
                // x86 leaf removal above is deliberately local so normal
                // teardown can batch shootdowns. Rollback is returning now,
                // so invalidate every temporary destination translation
                // before a CLONE_VM peer can retain a stale alias.
                self.flush_region_broadcast(new_base, len >> 12);
                return Err(error);
            }
            // SAFETY: the validated interval names exactly the source leaves;
            // backing stays owned by `moved` throughout the transition.
            unsafe { self.unmap_virtual_range_local(old_base, len >> 12) };
            for (index, &phys) in moved.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let old_va = VirtAddr::new(old_lo + index as u64 * 4096);
                let new_va = VirtAddr::new(new_lo + index as u64 * 4096);
                // A page that had no leaf, as after fork, had no owner to
                // move: the leaf installed above is its first.
                if !crate::rmap::move_owner(phys, self.root, old_va, new_va)
                    && source_perms.prot_only().0 != 0
                {
                    crate::rmap::add(phys, self.root, new_va);
                    self.mark_if_locked(source_perms, phys, new_va.as_u64());
                }
            }
        }
        self.move_swap_records(&mut regions, old_lo, old_hi, new_lo);
        // Committed: the source keeps its VMA but no longer translates to the
        // moved frames. Fire in the same region-lock hold.
        self.notify_invalidate(old_lo, old_hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        let source = regions
            .get_mut(old_lo)
            .expect("DONTUNMAP source disappeared before publication");
        source.perms = RegionPerms(
            source.perms.0
                & !(RegionPerms::LOCKED.0
                    | RegionPerms::LOCK_ONFAULT.0
                    | RegionPerms::COW.0
                    // `unlink_anon_vmas`: it is a mapping without pages from now on.
                    | RegionPerms::HAD_PAGES.0),
        );
        regions.invalidate_mapping(old_lo);
        assert!(regions.insert_reserved(moved).is_none());
        self.settle_commit(&mut regions, charge);
        // MREMAP_DONTUNMAP moves the page tables, guard markers included; the
        // source stays mapped but empty.
        regions.move_guards(old_lo, old_hi, new_lo);
        // Before the region lock goes, as for a relocation. Here a fault may
        // also back the old address again at once.
        self.flush_region_broadcast(old_base, len >> 12);
        drop(regions);
        drop(huge);
        self.flush_region_broadcast(new_base, len >> 12);
        self.bump_mmap_cursor_past(new_lo, len);
        Ok(())
    }

    /// Apply non-fixed DONTUNMAP using Linux's fifth argument as a preferred
    /// address. An occupied hint falls back to the default mmap candidate (the
    /// high-water cursor, else the first free hole). The cursor advances only
    /// when publication succeeds, so allocation or resource-limit failures
    /// cannot consume virtual address space.
    ///
    /// # Safety
    /// Same VMA-transaction/live-root contract as
    /// [`Self::dontunmap_region_locked_limited`].
    pub unsafe fn dontunmap_region_hint_locked_limited(
        &self,
        old_base: VirtAddr,
        len: u64,
        hint: Option<VirtAddr>,
        limits: MremapLimits,
    ) -> Result<VirtAddr, AddressSpaceError> {
        if let Some(preferred) = hint {
            // SAFETY: the caller provides the transaction/root contract.
            match unsafe { self.dontunmap_region_locked_limited(old_base, len, preferred, limits) }
            {
                Ok(()) => return Ok(preferred),
                Err(AddressSpaceError::Overlap) => {}
                Err(error) => return Err(error),
            }
        }
        // SAFETY: this API requires the same caller-held VMA transaction as
        // the cursor candidate helper.
        let destination = unsafe { self.mmap_cursor_candidate_locked(len) }?;
        // SAFETY: the candidate overlaps no VMA and no in-flight placement;
        // the caller's VMA transaction prevents a concurrent publication in
        // this address space before the operation bumps the cursor on success.
        unsafe { self.dontunmap_region_locked_limited(old_base, len, destination, limits) }?;
        Ok(destination)
    }

    /// Validate DONTUNMAP source properties that Linux checks before a fixed
    /// target is retired. Resource-limit admission is deliberately excluded:
    /// Linux performs that after the fixed punch and can therefore return
    /// ENOMEM with the target already gone.
    fn check_dontunmap_source_locked(
        &self,
        old_base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError> {
        let old_lo = old_base.as_u64();
        let old_hi = old_lo
            .checked_add(len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let regions = self.regions.lock();
        if regions.swap_in_transit(old_lo, old_hi) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source_perms = regions
            .get(old_lo)
            .filter(|region| region.len == len)
            .map(|region| region.perms)
            .ok_or(AddressSpaceError::Unmapped)?;
        if source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source_perms.contains(RegionPerms::LOCK_EXEMPT) {
            return Err(AddressSpaceError::NotImplemented);
        }
        if self.root.as_u64() != 0 && source_perms.prot_only().0 != 0 {
            let source = regions
                .get(old_lo)
                .expect("validated DONTUNMAP source disappeared under region lock");
            for (index, &phys) in source.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let va = VirtAddr::new(old_lo + index as u64 * 4096);
                #[cfg(target_arch = "x86_64")]
                // SAFETY: the caller's live-root contract and VMA transaction
                // keep this source leaf stable for the eligibility check.
                let mapped = unsafe { crate::x86_64::paging::translate(self.root, va) };
                #[cfg(target_arch = "aarch64")]
                // SAFETY: same live-root/source-transaction proof as x86_64.
                let mapped = unsafe { crate::aarch64::paging::translate(self.root, va) };
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                let mapped = Some(phys);
                // A resident page without a leaf moves like any other.
                if mapped.is_some_and(|mapped| mapped != phys) {
                    return Err(AddressSpaceError::NotImplemented);
                }
            }
        }
        Ok(())
    }

    /// Fixed-target wrapper for [`Self::dontunmap_region_locked_limited`].
    /// Linux retires the fixed target before DONTUNMAP's full-length AS/DATA
    /// admission, so every later failure reports the destructive state.
    ///
    /// # Safety
    /// Same transaction/shared-target/live-root contract as
    /// [`Self::relocate_region_fixed_locked_limited`].
    pub unsafe fn dontunmap_region_fixed_locked_limited(
        &self,
        old_base: VirtAddr,
        len: u64,
        new_base: VirtAddr,
        limits: MremapLimits,
        shared_transaction_held: bool,
    ) -> Result<(), FixedRelocationError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(new_base.as_u64(), len.div_ceil(0x1000));
        let early = |error| FixedRelocationError {
            error,
            target_punched: false,
            source_shrunk: false,
        };
        Self::relocation_bounds(old_base, len, new_base, len).map_err(early)?;
        self.check_dontunmap_source_locked(old_base, len)
            .map_err(early)?;
        self.punch_fixed_locked_with_shared_reserving(new_base, len, shared_transaction_held, 1)
            .map_err(early)?;
        // SAFETY: caller's transaction/root contract is forwarded; limits
        // are intentionally admitted after the target punch.
        unsafe { self.dontunmap_region_locked_limited(old_base, len, new_base, limits) }.map_err(
            |error| FixedRelocationError {
                error,
                target_punched: true,
                source_shrunk: false,
            },
        )
    }

    /// Create a second base-page VMA over one interval of an existing SHARED
    /// region. Source backing remains installed and every non-zero backing slot
    /// receives exactly one additional external-owner retain for the new VMA.
    /// `Duplicate` clones each resident source leaf/rmap owner; `DontUnmap`
    /// moves each resident leaf/rmap owner to the destination and leaves the
    /// source translation absent until its normal shared-backing refault.
    /// No region has a page of shared memory without an rmap owner: `Duplicate`
    /// leaves out what has no leaf, and `DontUnmap` empties the source.
    ///
    /// The interval may begin inside a Region but must remain wholly within
    /// that one Region. File/SysV ownership above the memory crate must be
    /// cloned in the same outer transaction before faults may observe lazy
    /// `FILE_DEMAND` slots at the destination.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] followed by
    /// [`with_address_space_shared_mapping_transaction`], and `self.root` must
    /// satisfy the live-root contract from [`Self::relocate_region`].
    pub unsafe fn alias_shared_region_locked_limited(
        &self,
        source: VirtAddr,
        len: u64,
        destination: VirtAddr,
        mode: SharedMremapMode,
        limits: MremapLimits,
    ) -> Result<Option<(u64, u64)>, AddressSpaceError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(destination.as_u64(), len.div_ceil(0x1000));
        let (source_lo, source_hi, destination_lo, destination_hi) =
            Self::relocation_bounds(source, len, destination, len)?;

        // Keep the established huge -> regular order through validation,
        // destination leaf installation, lifetime retention, and publication.
        // The caller's VMA/shared transactions exclude topology and external
        // backing changes while these IRQ-safe table locks are held.
        let huge = self.huge_regions.lock();
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            rb < destination_hi && destination_lo < re
        }) {
            return Err(AddressSpaceError::Overlap);
        }
        let mut regions = self.regions.lock();
        if regions
            .swap_pages
            .range(source_lo..source_hi)
            .next()
            .is_some()
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source_region = regions
            .containing(source_lo)
            .filter(|region| source_hi <= region.base.as_u64().saturating_add(region.len))
            .ok_or(AddressSpaceError::Unmapped)?;
        let source_region_base = source_region.base.as_u64();
        let source_perms = source_region.perms;
        if !source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if (mode == SharedMremapMode::DontUnmap
            && source_perms.contains(RegionPerms::LOCK_EXEMPT)
            && !source_perms.contains(RegionPerms::FILE_DEMAND))
            || source_perms.contains(RegionPerms::STACK_SEGMENT)
        {
            return Err(AddressSpaceError::NotImplemented);
        }

        // old_len==0 duplication is ordinary locked growth: MEMLOCK precedes
        // AS/DATA. DONTUNMAP moves the lock contract to the destination, so it
        // deliberately bypasses MEMLOCK while charging the complete new VMA.
        let admitted_limits = match mode {
            SharedMremapMode::Duplicate => limits,
            SharedMremapMode::DontUnmap => MremapLimits {
                bypass_memlock: true,
                ..limits
            },
        };
        Self::check_mremap_growth_limits_locked(
            &regions,
            &huge,
            source_perms,
            len,
            admitted_limits,
        )?;
        if regions.has_overlap(destination_lo, destination_hi) {
            return Err(AddressSpaceError::Overlap);
        }

        let first = usize::try_from((source_lo - source_region_base) >> 12)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let pages = usize::try_from(len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let sparse_file = source_perms.contains(RegionPerms::FILE_DEMAND);
        let requested_end = first
            .checked_add(pages)
            .ok_or(AddressSpaceError::AllocationFailed)?;
        if !sparse_file && requested_end > source_region.phys.len() {
            return Err(AddressSpaceError::Unmapped);
        }
        let alias_phys = source_region
            .phys
            .try_window(first, pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut alias = Region {
            base: destination,
            len,
            perms: source_perms,
            phys: alias_phys,
        };

        let tracks_resident_leaves = self.root.as_u64() != 0 && source_perms.prot_only().0 != 0;
        let mut leaf_phys = RegionBacking::new();
        let mut reserved_phys = TcbChunks::new();
        if tracks_resident_leaves {
            if mode == SharedMremapMode::Duplicate {
                reserved_phys
                    .try_reserve(alias.phys.allocated_slots())
                    .map_err(|_| AddressSpaceError::AllocationFailed)?;
            }
            for (index, &phys) in alias.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                let source_va = VirtAddr::new(source_lo + index as u64 * 4096);
                #[cfg(target_arch = "x86_64")]
                // SAFETY: caller's live-root contract and both structural
                // transactions keep this source leaf stable through commit.
                let mapped = unsafe { crate::x86_64::paging::translate(self.root, source_va) };
                #[cfg(target_arch = "aarch64")]
                // SAFETY: same live-root/source-transaction proof as x86_64.
                let mapped = unsafe { crate::aarch64::paging::translate(self.root, source_va) };
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                let mapped = Some(phys);
                if let Some(mapped) = mapped {
                    if mapped != phys || !crate::rmap::contains_owner(phys, self.root, source_va) {
                        return Err(AddressSpaceError::NotImplemented);
                    }
                    leaf_phys
                        .reserve_slot(index)
                        .map_err(|_| AddressSpaceError::AllocationFailed)?;
                    *leaf_phys.get_mut(index).unwrap() = phys;
                    if mode == SharedMremapMode::Duplicate {
                        reserved_phys.push(phys);
                    }
                }
            }
            if mode == SharedMremapMode::Duplicate {
                reserve_rmap_alias_slots(&reserved_phys)
                    .map_err(|_| AddressSpaceError::AllocationFailed)?;
            }
        }

        let shmem = shmem_on_demand(source_perms);
        if shmem && mode == SharedMremapMode::Duplicate {
            alias.phys.for_each_chunk_mut(0, pages, |at, slots| {
                for (index, slot) in (at..).zip(slots) {
                    *slot = leaf_phys.get(index).copied().unwrap_or(PhysAddr::new(0));
                }
            });
        }

        let leaf_view = Region {
            base: destination,
            len,
            perms: source_perms,
            phys: leaf_phys,
        };

        regions.try_reserve_nodes(1)?;

        // Allocate and publish both VMA-tree nodes before changing a PTE. The
        // region lock keeps the provisional destination invisible; rollback
        // removes it without releasing backing because no retain exists yet.
        assert!(regions.insert_reserved(alias).is_none());

        if self.root.as_u64() != 0 {
            // The source remains authoritative and unchanged until this sole
            // fallible page-table step has completed. A partial install owns no
            // rmap or external retain yet, so clearing the destination and its
            // provisional VMA is a complete rollback.
            // SAFETY: destination is a validated free user range and the caller
            // provides the live-root contract.
            let install_result = unsafe { self.install_region_leaves_local(&leaf_view) };
            if let Err(error) = install_result {
                let _alias = regions
                    .remove(destination_lo)
                    .expect("failed shared alias lost its provisional VMA");
                // SAFETY: removes only leaves installed into the validated
                // destination by the failed operation above.
                unsafe { self.unmap_region_leaves_local(&leaf_view) };
                release_rmap_alias_reservations(&reserved_phys);
                self.flush_region_broadcast(destination, len >> 12);
                return Err(error);
            }

            #[cfg(feature = "kernel-test")]
            if FAIL_SHARED_ALIAS_AFTER_INSTALL.swap(false, core::sync::atomic::Ordering::AcqRel) {
                let _alias = regions
                    .remove(destination_lo)
                    .expect("injected shared alias failure lost its provisional VMA");
                // SAFETY: the injection runs immediately after successful
                // installation and before any rmap/retain/source mutation.
                unsafe { self.unmap_region_leaves_local(&leaf_view) };
                release_rmap_alias_reservations(&reserved_phys);
                self.flush_region_broadcast(destination, len >> 12);
                return Err(AddressSpaceError::AllocationFailed);
            }

            if mode == SharedMremapMode::DontUnmap {
                // `move_page_tables`: before a leaf of the source goes.
                self.notify_invalidate(
                    source_lo,
                    source_hi,
                    crate::mmu_notifier::MmuNotifierEvent::Unmap,
                );
            }
            if tracks_resident_leaves {
                match mode {
                    SharedMremapMode::Duplicate => {
                        // Commit the reserved alias owners as one batch —
                        // one lock hold per touched shard instead of one
                        // per duplicated leaf. The entries vector is
                        // best-effort: if it cannot be allocated, fall
                        // back to the per-leaf commit.
                        let mut entries = Vec::new();
                        if entries
                            .try_reserve_exact(leaf_view.phys.allocated_slots())
                            .is_ok()
                        {
                            for (index, &phys) in leaf_view.phys.indexed() {
                                if phys.raw() != 0 {
                                    entries.push((
                                        phys,
                                        self.root,
                                        VirtAddr::new(destination_lo + index as u64 * 4096),
                                    ));
                                }
                            }
                            crate::rmap::add_reserved_multi(&entries);
                        } else {
                            for (index, &phys) in leaf_view.phys.indexed() {
                                if phys.raw() != 0 {
                                    crate::rmap::add_reserved(
                                        phys,
                                        self.root,
                                        VirtAddr::new(destination_lo + index as u64 * 4096),
                                    );
                                }
                            }
                        }
                    }
                    SharedMremapMode::DontUnmap => {
                        // SAFETY: the validated interval names exactly the
                        // source leaves. Their backing remains owned by the
                        // source Region and the newly retained alias.
                        unsafe { self.unmap_virtual_range_local(source, len >> 12) };
                        for (index, &phys) in leaf_view.phys.indexed() {
                            if phys.raw() == 0 {
                                continue;
                            }
                            let old_va = VirtAddr::new(source_lo + index as u64 * 4096);
                            let new_va = VirtAddr::new(destination_lo + index as u64 * 4096);
                            assert!(
                                crate::rmap::move_owner(phys, self.root, old_va, new_va),
                                "resident shared DONTUNMAP source missing rmap owner"
                            );
                        }
                    }
                }
            }
        }

        // No fallible work follows this retain. It is therefore impossible to
        // expose an extra external hold without the corresponding VMA, or a VMA
        // without its hold. Region teardown performs the exact inverse once.
        if shmem && mode == SharedMremapMode::DontUnmap {
            // The holds of the source are the destination's from here on.
            let mut moved = 0u64;
            let source_region = regions
                .containing_backing_mut(source_lo)
                .expect("shared mremap source disappeared under region lock");
            let backing = &mut source_region.phys;
            backing.for_each_chunk_mut(first, requested_end, |at, slots| {
                for (index, slot) in (at - first..).zip(slots) {
                    if slot.raw() == 0 {
                        continue;
                    }
                    let offset = index as u64 * 4096;
                    let old_va = VirtAddr::new(source_lo + offset);
                    let new_va = VirtAddr::new(destination_lo + offset);
                    // Behind PROT_NONE it has not gone with a leaf.
                    let _ = crate::rmap::move_owner(*slot, self.root, old_va, new_va);
                    *slot = PhysAddr::new(0);
                    moved += 1;
                }
            });
            regions.acct.sub_resident(source_perms, moved);
        } else {
            retain_shared_frames(
                regions
                    .get(destination_lo)
                    .expect("committed shared alias lost its VMA"),
            );
        }
        if mode == SharedMremapMode::DontUnmap {
            let source_region = regions
                .get_mut(source_region_base)
                .expect("shared mremap source disappeared under region lock");
            source_region.perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
            regions.invalidate_mapping(source_region_base);
            // The page tables (guard markers included) moved to the alias;
            // the source stays mapped but empty. A Duplicate alias copies no
            // page tables, so it starts without markers.
            regions.move_guards(source_lo, source_hi, destination_lo);
            // Before the region lock goes, as for a relocation.
            self.flush_region_broadcast(source, len >> 12);
        }
        drop(regions);
        drop(huge);

        self.flush_region_broadcast(destination, len >> 12);
        self.mark_locked_pages(destination_lo, destination_hi);
        if mode == SharedMremapMode::DontUnmap {
            // The source is not locked any more. Its pages without a leaf keep
            // their owners there.
            self.mark_locked_pages(source_lo, source_hi);
        }
        self.bump_mmap_cursor_past(destination_lo, len);
        let eager = source_perms.contains(RegionPerms::LOCKED)
            && !source_perms.contains(RegionPerms::LOCK_ONFAULT)
            && !source_perms.contains(RegionPerms::LOCK_EXEMPT)
            && source_perms.prot_only().0 != 0;
        Ok(eager.then_some((destination_lo, destination_hi)))
    }

    /// Create a non-fixed shared alias using `hint` as a preferred address and
    /// the current mmap cursor as the fallback/default. Neither path reserves
    /// virtual address space up front: the cursor advances only after the VMA,
    /// PTEs, rmap owners, and backing retains have committed successfully.
    ///
    /// Returns the selected destination and any eager locked-population range;
    /// the caller must finish that range after releasing both transactions.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] followed by
    /// [`with_address_space_shared_mapping_transaction`] and uphold the
    /// live-root contract.
    pub unsafe fn alias_shared_region_hint_locked_limited(
        &self,
        source: VirtAddr,
        len: u64,
        hint: Option<VirtAddr>,
        mode: SharedMremapMode,
        limits: MremapLimits,
    ) -> Result<(VirtAddr, Option<(u64, u64)>), AddressSpaceError> {
        if let Some(preferred) = hint {
            // SAFETY: caller supplies both structural transactions and the
            // live-root contract.
            match unsafe {
                self.alias_shared_region_locked_limited(source, len, preferred, mode, limits)
            } {
                Ok(eager) => return Ok((preferred, eager)),
                Err(AddressSpaceError::Overlap) => {}
                Err(error) => return Err(error),
            }
        }

        let candidate = self.mmap_cursor.load(core::sync::atomic::Ordering::Relaxed);
        let (_, window_top) = self.mmap_window();
        let end = candidate
            .checked_add(len)
            .filter(|end| *end <= window_top)
            .ok_or(AddressSpaceError::MappingLimit)?;
        debug_assert!(end > candidate);
        let destination = VirtAddr::new(candidate);
        // SAFETY: the cursor remains beyond every VMA in its arena, and the
        // caller-held VMA transaction excludes publication before this call
        // either commits and bumps the cursor or returns without consuming it.
        let eager = unsafe {
            self.alias_shared_region_locked_limited(source, len, destination, mode, limits)
        }?;
        Ok((destination, eager))
    }

    /// Acquire the VMA/shared-owner transactions around
    /// [`Self::alias_shared_region_locked_limited`] and finish any eager locked
    /// population after releasing both IRQ-safe locks.
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn alias_shared_region_limited(
        &self,
        source: VirtAddr,
        len: u64,
        destination: VirtAddr,
        mode: SharedMremapMode,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
            // SAFETY: this wrapper supplies both required transactions and
            // forwards the caller's live-root contract.
            unsafe {
                self.alias_shared_region_locked_limited(source, len, destination, mode, limits)
            }?
        };
        self.finish_relocation_population(eager_range);
        Ok(())
    }

    /// Fixed-target shared alias transaction. Source eligibility always
    /// precedes target retirement. `Duplicate` also performs MEMLOCK/AS/DATA
    /// admission before the punch; `DontUnmap` performs full-length AS/DATA
    /// admission afterwards, matching Linux `mremap_to()`.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] followed by
    /// [`with_address_space_shared_mapping_transaction`] and uphold the
    /// live-root contract.
    pub unsafe fn alias_shared_region_fixed_locked_limited(
        &self,
        source: VirtAddr,
        len: u64,
        destination: VirtAddr,
        mode: SharedMremapMode,
        limits: MremapLimits,
        shared_transaction_held: bool,
    ) -> Result<Option<(u64, u64)>, FixedRelocationError> {
        let early = |error| FixedRelocationError {
            error,
            target_punched: false,
            source_shrunk: false,
        };
        Self::relocation_bounds(source, len, destination, len).map_err(early)?;
        if !shared_transaction_held {
            return Err(early(AddressSpaceError::SharedMapping));
        }
        self.check_shared_mremap_source_locked(source, len, mode)
            .map_err(early)?;
        if mode == SharedMremapMode::Duplicate {
            self.check_shared_mremap_limits_locked(source, len, mode, limits)
                .map_err(early)?;
        }
        self.punch_fixed_locked_with_shared_reserving(destination, len, true, 1)
            .map_err(early)?;
        let post_punch_limits = if mode == SharedMremapMode::Duplicate {
            MremapLimits::UNLIMITED
        } else {
            limits
        };
        // SAFETY: caller's VMA/shared/root contracts are forwarded. Every
        // failure from this point observes the already-retired target.
        unsafe {
            self.alias_shared_region_locked_limited(
                source,
                len,
                destination,
                mode,
                post_punch_limits,
            )
        }
        .map_err(|error| FixedRelocationError {
            error,
            target_punched: true,
            source_shrunk: false,
        })
    }

    /// Transaction-acquiring counterpart of
    /// [`Self::alias_shared_region_fixed_locked_limited`].
    ///
    /// # Safety
    /// Same live-root contract as [`Self::relocate_region`].
    pub unsafe fn alias_shared_region_fixed_limited(
        &self,
        source: VirtAddr,
        len: u64,
        destination: VirtAddr,
        mode: SharedMremapMode,
        limits: MremapLimits,
    ) -> Result<(), FixedRelocationError> {
        let eager_range = {
            let _vma_guard = self.vma_transaction.lock();
            let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());
            // SAFETY: this wrapper supplies both required transactions and
            // forwards the caller's live-root contract.
            unsafe {
                self.alias_shared_region_fixed_locked_limited(
                    source,
                    len,
                    destination,
                    mode,
                    limits,
                    true,
                )
            }?
        };
        self.finish_relocation_population(eager_range);
        Ok(())
    }

    fn check_shared_mremap_source_locked(
        &self,
        source: VirtAddr,
        len: u64,
        mode: SharedMremapMode,
    ) -> Result<RegionPerms, AddressSpaceError> {
        let source_lo = source.as_u64();
        if source_lo & 0xFFF != 0 || len == 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let source_hi = source_lo
            .checked_add(len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let regions = self.regions.lock();
        if regions
            .swap_pages
            .range(source_lo..source_hi)
            .next()
            .is_some()
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        let source = regions
            .containing(source_lo)
            .filter(|region| source_hi <= region.base.as_u64().saturating_add(region.len))
            .ok_or(AddressSpaceError::Unmapped)?;
        if !source.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if (mode == SharedMremapMode::DontUnmap
            && source.perms.contains(RegionPerms::LOCK_EXEMPT)
            && !source.perms.contains(RegionPerms::FILE_DEMAND))
            || source.perms.contains(RegionPerms::STACK_SEGMENT)
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        Ok(source.perms)
    }

    fn check_shared_mremap_limits_locked(
        &self,
        source: VirtAddr,
        len: u64,
        mode: SharedMremapMode,
        limits: MremapLimits,
    ) -> Result<(), AddressSpaceError> {
        let source_perms = self.check_shared_mremap_source_locked(source, len, mode)?;
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let admitted_limits = match mode {
            SharedMremapMode::Duplicate => limits,
            SharedMremapMode::DontUnmap => MremapLimits {
                bypass_memlock: true,
                ..limits
            },
        };
        Self::check_mremap_growth_limits_locked(&regions, &huge, source_perms, len, admitted_limits)
    }

    /// Remove a region whose base address matches `base` AND release
    /// every page it owned: walk the per-page PTEs via the per-arch
    /// `unmap_4kb`, and return each underlying physical frame to the
    /// allocator via `frame::free_frame` (which dec_refs on the COW
    /// path so shared frames survive until the last owner drops).
    ///
    /// Pre-fix this only popped the bookkeeping entry — the PTEs and
    /// the frames stayed live, leaking until the AS itself was
    /// dropped (which itself didn't free anything either). This
    /// closes both leaks for the `munmap` / `brk`-shrink paths;
    /// process-exit teardown rides on the new `Drop for AddressSpace`
    /// (below) which calls into the same primitive for every
    /// surviving region plus the page-table pages themselves.
    pub fn unmap_region(&self, base: VirtAddr) -> Result<Region, AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        // Private regions have no externally-owned aliases, so unrelated
        // address spaces may tear them down concurrently. Keep the region
        // lock from classification through removal: dropping it between the
        // SHARED check and swap_remove would let a racing MAP_FIXED replace a
        // private mapping with a shared one and bypass the transaction.
        //
        // Shared regions retain the transaction ordering: drop the region
        // lock, acquire this address space's shared-owner shard -> region lock,
        // re-find the mapping, and hold both through TLB invalidation and the
        // owner's release hook below.
        let mut regions = self.regions.lock();
        let shared = regions
            .get(base.as_u64())
            .ok_or(AddressSpaceError::Unmapped)?
            .perms
            .contains(RegionPerms::SHARED);
        let _shared_transaction = if shared {
            drop(regions);
            let transaction = lock_address_space_shared_mapping_transaction(self.identity());
            regions = self.regions.lock();
            Some(transaction)
        } else {
            None
        };
        record_unmap_path(shared);
        {
            let region = regions
                .get(base.as_u64())
                .ok_or(AddressSpaceError::Unmapped)?;
            let lo = region.base.as_u64();
            let hi = lo.saturating_add(region.len);
            if regions.swap_in_transit(lo, hi) {
                return Err(AddressSpaceError::NotImplemented);
            }
            self.discard_swap_range(&mut regions, lo, hi);
        }
        if let Some(region) = regions.get(base.as_u64()) {
            // Same region-lock hold as the removal below; before any frame
            // of the region is released.
            let lo = region.base.as_u64();
            let hi = lo.saturating_add(region.len);
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        }
        let region = {
            let region = regions
                .remove(base.as_u64())
                .ok_or(AddressSpaceError::Unmapped)?;
            self.settle_commit(&mut regions, Committed::new());
            // munmap takes the guard markers with the mapping.
            regions.drop_guards(
                region.base.as_u64(),
                region.base.as_u64().saturating_add(region.len),
            );
            self.clear_numa_hints_range(
                region.base.as_u64(),
                region.base.as_u64().saturating_add(region.len),
            );
            // Tear down the leaf PTEs BEFORE dropping the lock (local
            // invalidation only; the batched cross-CPU flush follows below,
            // and the frame frees outside the lock). Deferring the whole walk
            // past the lock drop — the previous shape — left a window where
            // the table said "unmapped" while live PTEs lingered: a racing
            // MAP_FIXED mmap re-registered the range, its materialize() saw
            // the stale PTE (AlreadyMapped) and skipped installing its own,
            // and the deferred teardown then stripped the page out from
            // under the new region — leaving "backed" bookkeeping over an
            // absent PTE (stress-ng --vma's concurrent mmap/munmap churn).
            // The walk is allocation-free and bounded, so holding the
            // IrqSafeSpinLock across it is safe; frame frees (buddy locks)
            // stay outside.
            if self.root.as_u64() != 0 {
                // SAFETY: same identity-mapping precondition as
                // `materialize`; the pages lie inside `region`, which this
                // AS owned until the `remove` above.
                unsafe { self.unmap_region_leaves_local(&region) };
            }
            region
        };
        // ONE cross-CPU invalidation before any frame is freed for reuse, and
        // before the region lock goes: the page of a SHARED region lives on in
        // its object, and write-back that finds it unmapped here takes it that
        // no CPU stores to it any more (Linux `zap_pte_range`: "Do the actual
        // TLB flush before dropping ptl").
        let page_tables = self.detach_tables_and_flush(region.base, region.pte_span_pages());
        drop(regions);
        if self.root.as_u64() != 0 {
            self.free_region_frames(&region);
        }
        if let Some(frames) = page_tables {
            // SAFETY: every detached table was unhooked from this root and
            // unregistered, and the broadcast above retired stale walks.
            // Page tables are never COW-shared.
            unsafe { crate::frame::free_unique_frame_batch(&frames) };
        }
        Ok(region)
    }

    /// Retire every user mapping of an address space whose final process is
    /// exiting, while leaving the root table and lifetime translation tag
    /// alive for the scheduler's pending switch back to its kernel root.
    /// Returns the number of base pages removed.
    ///
    /// This is intentionally stronger than the OOM reaper: it removes VMA
    /// metadata, shared/locked backing, huge mappings, and empty intermediate
    /// page tables through the ordinary unmap paths. The later final `Drop`
    /// sees empty region tables and releases only the root, tag, and remaining
    /// address-space-wide owner metadata, so repeated calls are harmless.
    ///
    /// A `CLONE_VM` address space is refused even if its process's last thread
    /// is exiting. A distinct process may still use that mm, and this layer
    /// cannot prove otherwise from `Arc` counts because observers and
    /// introspection also retain `Arc`s.
    ///
    /// # Safety
    /// The caller must prove that no task can execute user code in this
    /// address space again and that all exit-time user-memory accesses have
    /// completed. Kernel execution may continue briefly: the architecture
    /// root and its lifetime PCID/ASID remain owned until final `Drop`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn reclaim_unshared_on_exit(&self) -> usize {
        if self.root.as_u64() == 0 || self.is_vm_shared() {
            return 0;
        }
        self.unmap_all_regions()
    }

    /// Linux `exit_mmap`, run by `mmput` when the last user of the mm
    /// (`mm_users`) is gone: here, when the last scheduler task attached to
    /// this address space detaches ([`Self::scheduler_detach_user_task`]
    /// returned `true`). Every mapping, its backing and every user page table
    /// below the root go back now; only the root and this struct remain until
    /// the last `Arc` (Linux `mm_count`, `mmdrop`) drops. Passive holders —
    /// `/proc` readers, futex keys, a lazily active root on a CPU that has not
    /// switched away yet, or a reference nobody released — see an empty
    /// address space and keep no memory alive with it.
    ///
    /// Unlike [`Self::reclaim_unshared_on_exit`] this needs no `CLONE_VM`
    /// refusal: a zero `mm_users` count proves no task of any process can
    /// execute, fault or map through this space again. Idempotent; regions an
    /// unmap could not take (a swap transition in flight) stay for `Drop`,
    /// together with the tables that map them. Returns the base pages removed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn exit_mmap(&self) -> usize {
        self.release_unused();
        if self.root.as_u64() == 0 {
            return 0;
        }
        debug_assert!(self.user_tasks_quiesced());
        let _underway = ExitUnderway::begin();
        let pages = self.unmap_all_regions();
        #[cfg(target_arch = "x86_64")]
        if self.regions.lock().iter().next().is_none() && self.huge_regions.lock().is_empty() {
            // Linux free_pgtables: the empty tables the unmaps left (every
            // PDPT, and anything a partial path kept) go too. Quarantined
            // unmaps first, so no detached table is freed twice.
            self.flush_deferred();
            let root = self.root;
            let tag = self.translation_tag();
            // SAFETY: no scheduler task can use this space any more and every
            // region is gone, so no walk can create a table under the root
            // again; the invalidation retires every cached walk of the root,
            // which may still be some CPU's lazy active root, before a table
            // frame is freed. Such a CPU may be idle, so the invalidation is
            // the table-freeing one, which interrupts an idle holder instead
            // of leaving it a deferred flush. A leftover leaf has no region
            // backing it; only its reverse-map entry is retired, as final
            // teardown does.
            unsafe {
                crate::x86_64::paging::free_user_subtrees_keep_root(
                    root,
                    || {
                        crate::tlb_shootdown::shootdown_owned_freeing_tables(
                            root.as_u64(),
                            crate::tlb_shootdown::ShootdownRequest::for_tag(tag),
                        )
                    },
                    |phys, va| {
                        crate::rmap::remove(phys, root, va);
                    },
                );
            }
        }
        // Passive holders keep this struct; what its mappings held must not
        // stay with it. A region that is still here keeps its owner until Drop.
        let empty = self.regions.lock().iter().next().is_none();
        if empty && self.huge_regions.lock().is_empty() {
            self.release_owners();
        }
        pages
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn exit_mmap(&self) -> usize {
        0
    }

    /// Unmap every huge and ordinary region through the ordinary unmap
    /// paths (leaf invalidation, backing release, emptied PT/PD detach).
    /// Stops at a region whose unmap fails (a swap transition) and leaves it
    /// and later regions for final `Drop`. Returns the base pages removed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn unmap_all_regions(&self) -> usize {
        // Linux exit_mmap's mmu_notifier_release, before any frame below is
        // released. Device mirrors of this address space are retired.
        self.notify_release();

        // A deferred-unmap quarantine owns regions and detached table frames
        // which are absent from the live region tables. Drain it first so this
        // exit pass returns those frames as well.
        self.flush_deferred();

        let mut pages = 0usize;
        loop {
            let next = self.huge_regions.lock().first().map(|region| {
                let page_bytes = region.frames.first().map_or(0, |frame| frame.size_bytes());
                let resident = region
                    .frames
                    .len()
                    .saturating_mul((page_bytes >> 12) as usize);
                (region.base, resident)
            });
            let Some((base, resident)) = next else {
                break;
            };
            if self.unmap_huge_region(base).is_err() {
                break;
            }
            pages = pages.saturating_add(resident);
        }

        loop {
            let next = self.regions.lock().iter().next().map(|region| region.base);
            let Some(base) = next else {
                break;
            };
            let Ok(region) = self.unmap_region(base) else {
                // Swap transitions are the only expected obstruction. Leave
                // this and later regions for final Drop instead of spinning.
                break;
            };
            pages = pages.saturating_add(((region.len + 0xFFF) >> 12) as usize);
        }

        pages
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn reclaim_unshared_on_exit(&self) -> usize {
        0
    }

    /// MAP_FIXED "punch": drop the `[base, base+len)` sub-range from any
    /// overlapping region — unmapping + freeing ONLY those pages — while
    /// preserving the rest of each region (prefix `[rb, base)` and suffix
    /// `[base+len, re)`) with their existing frames and PTEs intact.
    ///
    /// After this the window is unmapped and free, so the caller can
    /// `map_region` a fresh mapping over it. The dynamic linker relies on
    /// exactly this: it maps a whole DSO file, then `MAP_FIXED`-overlays
    /// individual segments — the non-overlaid pages (e.g. the ELF header)
    /// must survive.
    pub fn punch_fixed(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        self.punch_fixed_locked(base, len)
    }

    /// [`Self::punch_fixed`] with the per-AS VMA transaction already held.
    fn punch_fixed_locked(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.punch_fixed_locked_with_shared(base, len, false)
    }

    /// MAP_FIXED punch used by syscall operations which must update external
    /// ownership before releasing the VMA transaction.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and, when
    /// `shared_transaction_held` is true,
    /// [`with_address_space_shared_mapping_transaction`], taken in that order.
    /// It says what [`Self::with_shared_transaction_over`] says of the range.
    pub unsafe fn punch_fixed_locked_for_syscall_with_shared(
        &self,
        base: VirtAddr,
        len: u64,
        shared_transaction_held: bool,
    ) -> Result<(), AddressSpaceError> {
        self.punch_fixed_locked_with_shared(base, len, shared_transaction_held)
    }

    /// MAP_FIXED punch with the VMA transaction held and, when
    /// `shared_transaction_held` is true, the shared-owner transaction held
    /// after it. This form lets a shared replacement keep its backing
    /// snapshot, target retirement, and alias publication in one lock order.
    fn punch_fixed_locked_with_shared(
        &self,
        base: VirtAddr,
        len: u64,
        shared_transaction_held: bool,
    ) -> Result<(), AddressSpaceError> {
        self.punch_fixed_locked_with_shared_reserving(base, len, shared_transaction_held, 0)
    }

    /// Punch while preserving allocation-free capacity for a caller's later
    /// VMA publications in the same outer VMA transaction.
    fn punch_fixed_locked_with_shared_reserving(
        &self,
        base: VirtAddr,
        len: u64,
        shared_transaction_held: bool,
        preserve_nodes: usize,
    ) -> Result<(), AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let lo = base.as_u64();
        let hi = lo.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;

        // Keep huge -> regular as the address-space lock order. Holding both
        // locks from classification through table mutation prevents a racing
        // shared MAP_FIXED from entering the range after we decide it is
        // private. If a shared alias is present, reacquire in transaction ->
        // huge -> regular order and keep the transaction through PTE
        // invalidation and the external owner's release hook.
        let mut huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let shared =
            regions.overlapping_any(lo, hi, |region| region.perms.contains(RegionPerms::SHARED));
        let _shared_transaction = if shared && !shared_transaction_held {
            drop(regions);
            drop(huge);
            let transaction = lock_address_space_shared_mapping_transaction(self.identity());
            huge = self.huge_regions.lock();
            regions = self.regions.lock();
            Some(transaction)
        } else {
            None
        };
        record_unmap_path(shared);
        if regions.swap_in_transit(lo, hi) {
            return Err(AddressSpaceError::NotImplemented);
        }

        // `vms_gather_munmap_vmas` asks `hugetlb_vm_op_split` before anything is
        // unmapped: a huge page goes whole or not at all.
        let huge_cuts = huge_remap::cuts(&huge, lo, hi)?;

        // `munmap(addr, vma_len)` is overwhelmingly the common case (glibc
        // malloc arenas and short-lived file mappings both use it). Once the
        // exact node and an empty huge intersection are known under the
        // same locks, no split can occur and therefore none of the fallible
        // scratch plan below is needed. This is the same semantic operation
        // as `unmap_region`, kept here so syscall-side file-owner retirement
        // remains in the enclosing VMA transaction.
        let exact_regular = !huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            re > lo && rb < hi
        }) && regions.get(lo).is_some_and(|region| region.len == len);
        if exact_regular {
            // Interval notifiers learn of the removal in the same region-lock
            // hold as the table change, before any frame below is released.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
            let region = regions
                .remove(lo)
                .expect("exact VMA disappeared under region lock");
            self.settle_commit(&mut regions, Committed::new());
            // The punched range stops being mapped: its guard markers and
            // its swapped-out pages go too.
            regions.drop_guards(lo, hi);
            self.discard_swap_range(&mut regions, lo, hi);
            // Private anonymous whole-VMA munmap — the malloc/free and
            // thread-stack-exit hot shape — joins the deferred-flush batch
            // instead of paying a broadcast per call (see `deferred_flush`).
            // SHARED regions keep the synchronous path: their frames may
            // return to an external owner's cache, which must not observe a
            // deferred release.
            let deferred = !region.perms.contains(RegionPerms::SHARED)
                && !region.perms.contains(RegionPerms::FILE_DEMAND);
            // The deferred path clears its leaves with no invalidation and
            // retires this CPU's translations once, after it knows whether
            // the unmap filled the batch: a drain's flush covers this CPU
            // too, so an INVLPG per leaf ahead of it would be wasted, and
            // past Linux's `tlb_single_page_flush_ceiling` one flush is
            // cheaper than the INVLPGs. The VMA transaction keeps interrupts
            // off until then, so this CPU runs no user code in between.
            #[cfg(target_arch = "x86_64")]
            let cleared = if self.root.as_u64() == 0 {
                None
            } else if deferred {
                // SAFETY: as in the other arm; the local invalidation this
                // variant leaves out is issued after the deferral decision.
                unsafe { self.unmap_region_leaves_unflushed(&region) }
            } else {
                // SAFETY: the removed node's authoritative backing remains
                // owned by `region`, and both structural locks still exclude
                // a replacement until every local leaf has been retired.
                unsafe { self.unmap_region_leaves_local(&region) };
                None
            };
            #[cfg(not(target_arch = "x86_64"))]
            {
                if self.root.as_u64() != 0 {
                    // SAFETY: the removed node's authoritative backing
                    // remains owned by `region`, and both structural locks
                    // still exclude a replacement until every local leaf has
                    // been retired.
                    unsafe { self.unmap_region_leaves_local(&region) };
                }
            }
            // Not deferred: before the region lock goes, as in `unmap_region`.
            let page_tables = if deferred {
                None
            } else {
                self.detach_tables_and_flush(region.base, region.len >> 12)
            };
            drop(regions);
            drop(huge);
            if deferred {
                let reclaimed = self.detach_empty_page_tables(region.base, region.len >> 12);
                #[cfg(target_arch = "x86_64")]
                let detached = reclaimed.is_some();
                let (pt_frames, span_lo, span_pages) = match reclaimed {
                    Some((frames, rlo, rspan)) => (frames, rlo.as_u64(), rspan),
                    None => (Vec::new(), region.base.as_u64(), region.len >> 12),
                };
                let broadcast = self.defer_unmap_flush(span_lo, span_pages, region, pt_frames);
                // Parked: no cross-CPU invalidation ran, so this CPU's own
                // translations are still to retire. With no leaf cleared, a
                // detached table still leaves this CPU's paging-structure
                // cache naming it; one INVLPG drops those entries (Intel SDM
                // Vol. 3A §4.10.4.1).
                #[cfg(target_arch = "x86_64")]
                {
                    let local = if broadcast {
                        None
                    } else {
                        cleared.or(detached.then_some((lo, lo + 0x1000)))
                    };
                    if let Some((clo, chi)) = local {
                        // SAFETY: CPL=0; the cross-CPU half stays owed by
                        // the quarantine, which holds the frames until then.
                        unsafe {
                            crate::x86_64::paging::invalidate_local_range(
                                VirtAddr::new(clo),
                                (chi - clo) >> 12,
                            )
                        };
                    }
                }
                #[cfg(not(target_arch = "x86_64"))]
                let _ = broadcast;
                return Ok(());
            }
            if self.root.as_u64() != 0 {
                self.free_region_frames(&region);
            }
            if let Some(frames) = page_tables {
                // SAFETY: detached from this root + unregistered above; the
                // broadcast retired stale walks; tables are never COW-shared.
                unsafe { crate::frame::free_unique_frame_batch(&frames) };
            }
            return Ok(());
        }

        regions.admit_hole(&huge, lo, hi)?;
        if huge_cuts != 0 {
            // What is left of a mapping that the range cuts is a mapping of its own from
            // here on.
            huge_remap::cut(&mut huge, lo, hi)?;
        }

        // Build the complete proportional scratch plan before retiring a huge
        // leaf, removing a VMA, or touching a PTE. GlobalAlloc cannot recover
        // synchronously and an infallible Vec growth while these IRQ-safe locks
        // are held would abort the kernel after a partially destructive punch.
        // Every push in the commit phase below is covered by one of these exact
        // reservations, while every retained prefix/suffix already owns its
        // fallibly-cloned backing.
        let removed_huge_count = huge
            .iter()
            .filter(|region| {
                let rb = region.base.as_u64();
                let re = rb + region.len;
                re > lo && rb < hi
            })
            .count();
        let mut overlap_count = 0usize;
        regions.for_each_overlapping(lo, hi, |_| overlap_count += 1);
        if removed_huge_count == 0 && overlap_count == 0 {
            drop(regions);
            drop(huge);
            return Ok(());
        }

        let mut removed_huge = Vec::new();
        removed_huge
            .try_reserve_exact(removed_huge_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut kept_huge = Vec::new();
        if removed_huge_count != 0 {
            kept_huge
                .try_reserve_exact(huge.len() - removed_huge_count)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
        }

        let mut overlap_keys = Vec::new();
        overlap_keys
            .try_reserve_exact(overlap_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        regions.for_each_overlapping(lo, hi, |region| {
            overlap_keys.push(region.base.as_u64());
        });

        let mut replacement_count = 0usize;
        let mut private_release_count = 0usize;
        let mut shared_release_count = 0usize;
        let mut punched_pages = 0u64;
        for &key in &overlap_keys {
            let old = regions
                .get(key)
                .expect("preflight overlap key disappeared under region lock");
            let rb = old.base.as_u64();
            let re = rb + old.len;
            replacement_count = replacement_count
                .checked_add(usize::from(rb < lo) + usize::from(re > hi))
                .ok_or(AddressSpaceError::AllocationFailed)?;
            let total = (old.len >> 12) as usize;
            let first = ((lo.max(rb) - rb) >> 12) as usize;
            let last = (((hi.min(re) - rb) >> 12) as usize).min(total);
            punched_pages = punched_pages
                .checked_add((last - first) as u64)
                .ok_or(AddressSpaceError::OutOfRange)?;
            // A demand-paged region may carry a phys list shorter
            // than its page count; pages past the materialized prefix are
            // demand-zero with no frame. Clamp the range to that prefix — the
            // rest have nothing to release.
            let p_last = last.min(old.phys.len());
            let p_first = first.min(p_last);
            let resident = old
                .phys
                .indexed_range(p_first, p_last)
                .filter(|(_, phys)| phys.raw() != 0)
                .count();
            punched_pages = punched_pages
                .checked_add(resident as u64)
                .ok_or(AddressSpaceError::OutOfRange)?;
            if old.perms.contains(RegionPerms::EXTERNAL_REFS) {
                shared_release_count = shared_release_count
                    .checked_add(resident)
                    .ok_or(AddressSpaceError::AllocationFailed)?;
            } else if !old.perms.contains(RegionPerms::SHARED) {
                private_release_count = private_release_count
                    .checked_add(resident)
                    .ok_or(AddressSpaceError::AllocationFailed)?;
            }
        }
        let mut kept_regions = Vec::new();
        kept_regions
            .try_reserve_exact(replacement_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut to_free: TcbChunks<crate::frame::PhysFrame> = TcbChunks::new();
        to_free
            .try_reserve(private_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut shared_to_release: TcbChunks<PhysAddr> = TcbChunks::new();
        shared_to_release
            .try_reserve(shared_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        // Every preserved prefix/suffix is published only after the original
        // nodes and leaves have been retired. Prepare their arena capacity
        // while the old topology is still authoritative.
        regions.try_reserve_nodes(replacement_count.saturating_add(preserve_nodes))?;

        // Prepare every fragment before retiring any reverse-map owner.
        for &key in &overlap_keys {
            let old = regions.get(key).expect("preflight overlap key disappeared");
            let rb = old.base.as_u64();
            let re = rb + old.len;
            let perms = old.piece_perms();
            if rb < lo {
                let n = ((lo - rb) >> 12) as usize;
                // Kept head keeps its materialized prefix; the region stays
                // demand-paged (BRK_HEAP/STACK_SEGMENT permits a short phys
                // list).
                kept_regions.push(Region {
                    base: VirtAddr::new(rb),
                    len: (n as u64) * 4096,
                    perms,
                    phys: old
                        .phys
                        .try_window(0, n)
                        .map_err(|_| AddressSpaceError::AllocationFailed)?,
                });
            }
            if re > hi {
                let start = ((hi - rb) >> 12) as usize;
                kept_regions.push(Region {
                    base: VirtAddr::new(hi),
                    len: old.len - (start as u64) * 4096,
                    perms,
                    phys: old
                        .phys
                        .try_window(start, usize::MAX)
                        .map_err(|_| AddressSpaceError::AllocationFailed)?,
                });
            }
        }
        // Every fallible step is behind us. Interval notifiers learn of the
        // punch while both table locks still exclude pins and before any
        // reverse-map owner, leaf or frame of the window is retired.
        self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        for &key in &overlap_keys {
            let old = regions
                .get(key)
                .expect("preflight overlap key disappeared under region lock");
            let rb = old.base.as_u64();
            let re = rb + old.len;
            let total = (old.len >> 12) as usize;
            let first = ((lo.max(rb) - rb) >> 12) as usize;
            let last = (((hi.min(re) - rb) >> 12) as usize).min(total);
            // Clamp to the materialized phys prefix — a demand-paged heap or
            // stack region's unmaterialized tail has no frame to release.
            let p_last = last.min(old.phys.len());
            let p_first = first.min(p_last);
            if old.perms.contains(RegionPerms::SHARED) {
                // Retire each punched page's rmap owner before releasing the
                // borrowed frame, exactly as `free_region_frames` does for
                // SHARED regions (rmap::remove runs there before
                // `release_shared_phys`). The frame itself belongs to an
                // external registry and is not returned to the buddy here, but
                // its per-AS (root, va) reverse-map entry must still be dropped —
                // otherwise a later registry free finds a stale owner.
                // Clamp to the materialized phys prefix (like the release
                // `extend`s below): a demand-paged heap or stack region's
                // unmaterialized tail has no frame/rmap owner to retire, and
                // slicing past its short phys list would panic.
                for (off, phys) in old.phys.indexed_range(p_first, p_last) {
                    if phys.raw() != 0 {
                        let va = VirtAddr::new(rb + (off as u64) * 4096);
                        crate::rmap::remove(*phys, self.root, va);
                    }
                }
                if old.perms.contains(RegionPerms::EXTERNAL_REFS) {
                    shared_to_release.extend(
                        old.phys
                            .indexed_range(p_first, p_last)
                            .map(|(_, p)| *p)
                            .filter(|phys| phys.raw() != 0),
                    );
                }
            } else {
                // Drop each punched page's rmap entry before its frame returns
                // to the buddy, mirroring `free_region_frames`: a MAP_FIXED
                // punch / munmap that frees resident private backing must not
                // leave a stale (root, va) owner on the reclaimed frame (Linux
                // free_pages_prepare's "nonzero mapcount" invariant).
                // Clamp to the materialized phys prefix (like the release
                // `extend`s below): a demand-paged heap or stack region's
                // unmaterialized tail has no frame/rmap owner to retire, and
                // slicing past its short phys list would panic.
                for (off, phys) in old.phys.indexed_range(p_first, p_last) {
                    if phys.raw() != 0 {
                        let va = VirtAddr::new(rb + (off as u64) * 4096);
                        crate::rmap::remove(*phys, self.root, va);
                    }
                }
                to_free.extend(
                    old.phys
                        .indexed_range(p_first, p_last)
                        .map(|(_, p)| *p)
                        .filter(|phys| phys.raw() != 0)
                        .map(crate::frame::PhysFrame::new),
                );
            }
        }

        // Commit the huge-table partition using only the pre-reserved buffers.
        // A base-page-only punch leaves the huge Vec and its allocation alone.
        if removed_huge_count != 0 {
            for region in core::mem::take(&mut *huge) {
                let rb = region.base.as_u64();
                let re = rb + region.len;
                if re <= lo || rb >= hi {
                    kept_huge.push(region);
                } else {
                    removed_huge.push(region);
                }
            }
            *huge = kept_huge;
        }
        drop(huge);
        for region in removed_huge {
            let page_size = match region.size {
                crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
            };
            for i in 0..region.frames.len() {
                let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
                let _ = self.unmap_huge_leaf(va, region.size);
            }
            for frame in region.frames {
                crate::hugepage::free_hugepage(frame);
            }
        }

        // The ordered VMA index makes a hole query logarithmic. This is
        // the dominant MAP_FIXED stress pattern: after a large unmap,
        // stress-ng recreates its pages in random order. Rebuilding every
        // existing VMA for each still-empty page made that phase quadratic.
        if overlap_count == 0 {
            drop(regions);
            return Ok(());
        }

        // Frames to free once the punched window's PTEs are gone from every
        // CPU. Snapshotted from each region's AUTHORITATIVE backing list
        // (`old.phys[pg]`) under the lock — NEVER read back from the PTE
        // walk. The previous shape deferred the PTE walk until AFTER the
        // lock was dropped and freed whatever frame the leaf pointed at BY
        // THEN: a sibling thread's racing MAP_FIXED mmap (punch → map_region
        // → materialize/demand-fault) could repopulate the window inside
        // that gap, and the deferred walk then tore down the NEW mapping's
        // PTE and freed ITS frame while the new region still owned it —
        // a double-free / use-after-free of a live frame, plus a region
        // whose bookkeeping says "backed" over a genuinely absent PTE
        // (an infinite-#PF trap for the old spurious-fault heuristic).
        // stress-ng --vma's concurrent mmap/munmap threads (CLONE_VM AS on
        // SMP) hit this window continuously.
        // Committed from here on (every fallible reservation is behind us):
        // the punched range stops being mapped, guard markers included.
        // Preserved head/tail fragments keep theirs — they lie outside it —
        // and keep their swapped-out pages, which are recorded by address.
        regions.drop_guards(lo, hi);
        self.discard_swap_range(&mut regions, lo, hi);
        {
            for key in overlap_keys {
                let old = regions
                    .remove(key)
                    .expect("preflight overlap VMA disappeared under region lock");
                let rb = old.base.as_u64();
                let re = rb + old.len;
                let total = (old.len >> 12) as usize;
                let first = ((lo.max(rb) - rb) >> 12) as usize;
                let last = (((hi.min(re) - rb) >> 12) as usize).min(total);
                let leaf_last = last.min(old.phys.len());
                let leaf_first = first.min(leaf_last);
                if self.root.as_u64() != 0 && leaf_first < leaf_last {
                    // SAFETY: this is the page-aligned intersection of the
                    // live region's authoritative backing and the punch
                    // window. The region lock prevents replacement while the
                    // helper clears each resident run.
                    unsafe { self.unmap_region_window_local(&old, leaf_first, leaf_last) };
                }
            }
            for region in kept_regions {
                assert!(regions.insert_reserved(region).is_none());
            }
        }
        self.settle_commit(&mut regions, Committed::new());
        // A punch that touched NO shared region (the common case — musl's
        // thread-stack teardown spans a PROT_NONE guard plus the stack, two
        // private regions) joins the deferred-flush batch: one quarantined
        // entry instead of a broadcast per call.
        if punched_pages > 0 && !shared && shared_to_release.is_empty() {
            drop(regions);
            let reclaimed = self.detach_empty_page_tables(base, (hi - lo) >> 12);
            let (pt_frames, span_lo, span_pages) = match reclaimed {
                Some((frames, rlo, rspan)) => (frames, rlo.as_u64(), rspan),
                None => (Vec::new(), base.as_u64(), (hi - lo) >> 12),
            };
            self.defer_punch_flush(span_lo, span_pages, (hi - lo) >> 12, to_free, pt_frames);
            return Ok(());
        }
        // ONE cross-CPU invalidation covering the punched window, BEFORE any
        // frame is freed for reuse and before the region lock goes (same
        // shape as the live `unmap_region` path). This also replaces the
        // previous PER-PAGE broadcast+ack-wait (`unmap_4kb`) a CLONE_VM AS
        // paid here — an IPI round-trip per punched page under MAP_FIXED
        // churn.
        let page_tables = if punched_pages > 0 {
            self.detach_tables_and_flush(base, (hi - lo) >> 12)
        } else {
            None
        };
        drop(regions);
        // Shared owners may return their last frame to an external cache, so
        // release them only after the same remote invalidation that protects
        // private backing reuse. The shared-owner transaction remains held.
        for phys in shared_to_release {
            release_shared_phys(phys);
        }
        if self.root.as_u64() != 0 {
            // `to_free` comes exclusively from `Region.phys`, whose backing
            // lists contain data frames only. The range flush above completed
            // before this batched owner drop.
            to_free.pieces().for_each(crate::frame::free_frame_batch);
        }
        if let Some(frames) = page_tables {
            // SAFETY: detached from this root + unregistered above; the
            // broadcast retired stale walks; tables are never COW-shared.
            unsafe { crate::frame::free_unique_frame_batch(&frames) };
        }
        Ok(())
    }

    /// Truncate-only zap with both the VMA and shared-owner transactions
    /// already held in that order: tear down the resident leaves in
    /// `[base, base+len)` while KEEPING every overlapping region alive.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and, when
    /// `shared_transaction_held` is true,
    /// [`with_address_space_shared_mapping_transaction`].
    pub unsafe fn zap_mapping_range_locked_for_syscall_with_shared(
        &self,
        base: VirtAddr,
        len: u64,
        shared_transaction_held: bool,
    ) -> Result<ZapOutcome, AddressSpaceError> {
        self.zap_mapping_range_locked_with_shared(base, len, shared_transaction_held)
    }

    /// The retention half of Linux `unmap_mapping_range`: the PTEs (and the
    /// frames behind them) go away, the VMA stays. A shrink-truncate revokes
    /// a file mapping's past-EOF tail through here so that re-extending the
    /// file lets the SAME mapping fault the range back in — [`Self::punch_fixed`]
    /// cannot express that, because its contract is range removal (the
    /// region node goes away, and with it any chance to re-serve the VA).
    ///
    /// Zap semantics, per overlapping region: base/len/perms, the backing
    /// descriptor, guard markers and page tables all survive; each resident
    /// leaf in the window is cleared locally, its rmap owner retired, its
    /// `phys` slot zeroed in place, and its frame released through the same
    /// owner-aware paths the punch uses (external release hook for SHARED
    /// frames, batched buddy free for private ones), after ONE cross-CPU
    /// invalidation covering the window. Resident accounting is adjusted by
    /// hand, as in [`Self::madvise_dontneed`], whose in-place slot writes
    /// are likewise invisible to the insert/remove accounting primitives.
    ///
    /// In-flight demand claims in the window are cancelled under the same
    /// lock hold (`DemandClaims::retain_outside`, the removal paths'
    /// discipline): a claimed page has no leaf or slot to retire, and its
    /// lock-free fill may hold a frame fetched against the pre-truncate
    /// file, so the claim's ticket is the only thing standing between the
    /// zap and a stale post-EOF publication. A cancelled claim makes the
    /// fault's finish refuse and release the fetched frame through the
    /// fault path's balanced false path.
    ///
    /// Two window shapes cannot be retained and delegate to the full punch
    /// ([`ZapOutcome::RangeRemoved`]): windows intersecting swap-backed
    /// pages (no phys slot to zero; slot-aware teardown is the punch's
    /// refusing path) and windows touching a huge leaf (a retained 4 KiB
    /// region cannot describe a torn huge leaf, and file windows — the
    /// zap's reason to exist — are regular regions). Callers mirror the
    /// outcome in their own owner tables.
    ///
    /// LOCKED regions are NOT exempt. `madvise_dontneed` refuses them;
    /// truncate is destructive in the munmap family (whose punch also
    /// ignores LOCKED), and a locked file mapping must still stop serving
    /// past-EOF frames. The LOCKED bit survives on the retained region, so
    /// pages re-faulted after re-extension re-enter under the lock policy.
    fn zap_mapping_range_locked_with_shared(
        &self,
        base: VirtAddr,
        len: u64,
        shared_transaction_held: bool,
    ) -> Result<ZapOutcome, AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let lo = base.as_u64();
        let hi = lo.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;
        if len == 0 {
            // Nothing to retire; retention is vacuous. (Also keeps an
            // empty window away from the punch fallback, whose overlap
            // predicates are not meaningful for a zero-length range.)
            return Ok(ZapOutcome::Retained);
        }

        // Keep huge -> regular as the address-space lock order, and run the
        // punch's shared-transaction dance verbatim: if a SHARED region
        // overlaps while the caller does not already hold the shared-owner
        // transaction, drop both table locks, acquire the transaction, and
        // reclassify under transaction -> huge -> regular order, holding it
        // through leaf teardown and the external owner's release hook.
        let mut huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let shared =
            regions.overlapping_any(lo, hi, |region| region.perms.contains(RegionPerms::SHARED));
        let _shared_transaction = if shared && !shared_transaction_held {
            drop(regions);
            drop(huge);
            let transaction = lock_address_space_shared_mapping_transaction(self.identity());
            huge = self.huge_regions.lock();
            regions = self.regions.lock();
            Some(transaction)
        } else {
            None
        };
        // The transaction is held from here on iff the caller already held
        // it or the dance just acquired it; the punch fallback below must
        // be told the truth, because it re-runs this same classification
        // and would deadlock re-acquiring a transaction we already hold.
        let transaction_held = shared_transaction_held || _shared_transaction.is_some();

        let huge_overlap = huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            re > lo && rb < hi
        });
        let swap_overlap = regions.swap_pages.range(lo..hi).next().is_some();
        if huge_overlap || swap_overlap {
            drop(regions);
            drop(huge);
            self.punch_fixed_locked_with_shared_reserving(base, len, transaction_held, 0)?;
            return Ok(ZapOutcome::RangeRemoved);
        }

        // Preflight: count the resident pages the zap would retire, split
        // by release path, and reserve both release batches BEFORE touching
        // a leaf — the punch's no-allocation-after-commit discipline (a Vec
        // growth under these IRQ-safe locks could otherwise abort the
        // kernel mid-teardown).
        let mut shared_release_count = 0usize;
        let mut private_release_count = 0usize;
        regions.for_each_overlapping(lo, hi, |region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            if rb >= hi || re <= lo {
                return;
            }
            let total = (region.len >> 12) as usize;
            let first = ((lo.max(rb) - rb) >> 12) as usize;
            let last = (((hi.min(re) - rb) >> 12) as usize).min(total);
            // A demand region may carry a phys list shorter than its page
            // count; pages past the materialized prefix have no frame, no
            // leaf and no rmap owner to retire.
            let p_last = last.min(region.phys.len());
            let p_first = first.min(p_last);
            let resident = region
                .phys
                .indexed_range(p_first, p_last)
                .filter(|(_, phys)| phys.raw() != 0)
                .count();
            if region.perms.contains(RegionPerms::SHARED) {
                shared_release_count = shared_release_count.saturating_add(resident);
            } else {
                private_release_count = private_release_count.saturating_add(resident);
            }
        });
        let mut to_free: TcbChunks<crate::frame::PhysFrame> = TcbChunks::new();
        to_free
            .try_reserve(private_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut shared_to_release: TcbChunks<PhysAddr> = TcbChunks::new();
        shared_to_release
            .try_reserve(shared_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;

        // Commit: per overlapping region, clear the window's leaves locally
        // from the AUTHORITATIVE backing — never a deferred PTE walk, the
        // stale-walk use-after-free the punch's snapshot discipline exists
        // to prevent — then zero each resident slot in place while retiring
        // its rmap owner and collecting its frame for release. The pass
        // runs under the region lock end to end, so it is a serialization
        // point for racing faults in this AS, exactly like the punch's
        // commit. A fault whose publication completes before the pass is
        // retired whole: leaf, slot and rmap owner together. A fault that
        // starts after the pass sees zeroed slots over a live region and
        // re-enters the ordinary demand path (SIGBUS while the file is
        // still shrunk, fresh content once it grows again). The third
        // case — a fault that CLAIMED before the pass and finishes after
        // it — is handled by the claim cancellation below, not by this
        // pass: a claimed page's slot is still zero here, so there is no
        // leaf to retire, and its lock-free fill may already have fetched
        // a pre-shrink frame it would otherwise publish past the new EOF.
        // Both release batches are reserved; the commit below cannot fail.
        // Fire in the same lock hold, before any leaf, slot or frame retires.
        self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Clear);
        let mut retired = 0u64;
        let mut shared_retired = 0u64;
        let mut shmem_retired = 0u64;
        regions.for_each_overlapping_mut(lo, hi, |region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            if rb >= hi || re <= lo {
                return;
            }
            let total = (region.len >> 12) as usize;
            let first = ((lo.max(rb) - rb) >> 12) as usize;
            let last = (((hi.min(re) - rb) >> 12) as usize).min(total);
            let p_last = last.min(region.phys.len());
            let p_first = first.min(p_last);
            if p_first >= p_last {
                return;
            }
            if self.root.as_u64() != 0 {
                // SAFETY: the region lock pins this region's backing for
                // the whole walk; the interval is its page-aligned
                // intersection with the zap window.
                unsafe { self.unmap_region_window_local(region, p_first, p_last) };
            }
            let shared_region = region.perms.contains(RegionPerms::SHARED);
            let shared_rss = RegionAcct::shared_resident_accountable(region.perms);
            let shmem_rss = shared_rss && RegionAcct::is_shmem(region.perms);
            region
                .phys
                .for_each_chunk_mut(p_first, p_last, |chunk_first, slots| {
                    for (offset, slot) in slots.iter_mut().enumerate() {
                        let phys = *slot;
                        if phys.raw() == 0 {
                            continue;
                        }
                        let va = VirtAddr::new(rb + ((chunk_first + offset) as u64) * 4096);
                        // Retire the reverse-map entry before the frame is
                        // released, exactly as the punch and
                        // `free_region_frames` do: a stale (root, va) owner
                        // on a released frame breaks the mapcount invariant.
                        crate::rmap::remove(phys, self.root, va);
                        if shared_region {
                            shared_to_release.push(phys);
                        } else {
                            to_free.push(crate::frame::PhysFrame::new(phys));
                        }
                        *slot = PhysAddr::new(0);
                        retired += 1;
                        shared_retired += u64::from(shared_rss);
                        shmem_retired += u64::from(shmem_rss);
                    }
                });
        });
        // Cancel every in-flight demand claim the window covers, inside
        // the same lock hold, before the flush/release phase below. A
        // claimed page's slot is zero, so the commit pass cannot retire
        // it, and its fill runs lock-free (the hook contract forbids
        // holding this lock across it), with its only EOF check taken at
        // fill entry against the pre-shrink size. Left alone, the
        // straddling fault's `finish_demand_page` would find its ticket
        // intact — retention guarantees the region, the slot's zeroness
        // and the ticket all survive — and publish the stale fetched
        // frame past the new EOF. This is the `retain_outside` discipline
        // the structural paths already apply (`RegionTable::remove`,
        // `RegionTable::invalidate_mapping`), scoped to the retained
        // window instead of a removed region: the cancelled finish
        // returns `false`, and the fault path releases the fetched frame
        // through its balanced false path (reserved rmap slots released,
        // then the shared release hook or the buddy free), with resident
        // accounting untouched because a claimed slot was never counted.
        // Both claim producers — the single fault and
        // `claim_demand_range` — insert into this same table and finish
        // through `finish_demand_page`, so cancelling tickets here
        // covers the batch paths (fault-around, bulk page-in) as well.
        // (COW claims need no such step: the COW finish revalidates its
        // source slot's contents under this lock, so a copy whose slot
        // the commit pass zeroed or replaced discards itself.)
        regions.demand_pages.retain_outside(lo, hi);
        regions.acct.note_peak();
        regions.acct.resident_pages = regions.acct.resident_pages.saturating_sub(retired);
        regions.acct.shared_resident_pages = regions
            .acct
            .shared_resident_pages
            .saturating_sub(shared_retired);
        regions.acct.shmem_resident_pages = regions
            .acct
            .shmem_resident_pages
            .saturating_sub(shmem_retired);
        if retired > 0 {
            // ONE cross-CPU invalidation covering the window, BEFORE any
            // frame is released for reuse and before the region lock goes —
            // the punch's ordering. The zap detaches no page tables (a
            // retained region may re-fault immediately), so the invalidation
            // spans exactly the window.
            // Unlike the punch this release is never deferred: truncate is
            // not the munmap hot path, and shared file frames — the zap's
            // common case — require the synchronous ordering anyway.
            self.flush_region_broadcast(base, (hi - lo) >> 12);
        }
        drop(regions);
        drop(huge);

        // Shared owners may return their last frame to an external cache,
        // so release them only after the remote invalidation that protects
        // private backing reuse. The shared-owner transaction remains held.
        for phys in shared_to_release {
            release_shared_phys(phys);
        }
        if self.root.as_u64() != 0 && !to_free.is_empty() {
            // `to_free` comes exclusively from retained regions' phys lists
            // snapshotted under the lock above; the range flush completed
            // before this batched owner drop.
            to_free.pieces().for_each(crate::frame::free_frame_batch);
        }
        Ok(ZapOutcome::Retained)
    }

    /// Detach emptied page-table pages covering the just-unmapped
    /// `[base, base + pages * 4096)` — Linux's `free_pgtables` step at
    /// munmap. Without this, mmap/munmap churn accumulated page-table pages
    /// in a live address space without bound (one PT page per 2 MiB of
    /// churned VA, at a monotonically advancing mmap cursor): invisible to
    /// resident-page accounting and unreachable by the OOM reaper, a single
    /// stress-ng malloc pass turned hundreds of MB of RAM into orphaned page
    /// tables until process exit.
    ///
    /// mmu_gather split, sharing the caller's ONE cross-CPU invalidation:
    /// call after the range's leaves are torn down LOCALLY but BEFORE the
    /// batched broadcast. Empty PTs (and PDs they empty) are detached under
    /// the page-table lock; `Some((frames, lo, span))` hands back the
    /// detached frames plus the PT-granule-rounded window the caller's
    /// broadcast must cover INSTEAD of the bare region span — a peer CPU
    /// walking any VA in a detached granule (even an unmapped neighbour of
    /// the region) may have cached the PD entry, so the invalidation has to
    /// span whole granules. Only after that broadcast may the caller free
    /// the frames (`free_unique_frame_batch`); freeing earlier would let a
    /// stale cached walk descend into a reused frame and write A/D bits into
    /// it (see `detach_empty_pt`).
    ///
    /// Returns `None` (caller broadcasts its own span, nothing to free) when
    /// nothing was detached or the scratch allocation failed — the tables
    /// then persist until AS teardown, the old behaviour, which is safe.
    #[must_use]
    fn detach_empty_page_tables(
        &self,
        base: VirtAddr,
        pages: u64,
    ) -> Option<(Vec<crate::frame::PhysFrame>, VirtAddr, u64)> {
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (base, pages);
            None
        }
        #[cfg(target_arch = "x86_64")]
        {
            if self.root.as_u64() == 0 || pages == 0 {
                return None;
            }
            const PT_SPAN: u64 = 2 * 1024 * 1024;
            let lo = base.as_u64() & !(PT_SPAN - 1);
            let end = base
                .as_u64()
                .checked_add(pages << 12)?
                .checked_next_multiple_of(PT_SPAN)?;
            let granules = end.saturating_sub(lo).div_ceil(PT_SPAN) as usize;
            let mut detached: Vec<crate::frame::PhysFrame> = Vec::new();
            // One slot per candidate PT plus headroom for cascaded PDs.
            if detached.try_reserve(granules + granules / 512 + 1).is_err() {
                return None;
            }
            let mut granule = lo;
            while granule < end {
                // SAFETY: the caller has already torn down every leaf in the
                // range locally; detach_empty_pt re-validates emptiness under
                // the per-root page-table lock, so a granule shared with live
                // neighbouring mappings is left untouched.
                unsafe {
                    crate::x86_64::paging::detach_empty_pt(
                        self.root,
                        VirtAddr::new(granule),
                        &mut detached,
                    );
                }
                granule = granule.saturating_add(PT_SPAN);
                // Interrupts are off for the whole range: answer the CPUs that
                // wait for this one to acknowledge a shootdown.
                if granule & (512 * PT_SPAN - 1) == 0 {
                    narf_lib::sync::service_masked_work();
                }
            }
            if detached.is_empty() {
                return None;
            }
            Some((detached, VirtAddr::new(lo), (end - lo) >> 12))
        }
    }

    /// The rest of an unmap that is not deferred, once the leaves of the range
    /// are cleared: [`Self::detach_empty_page_tables`], then the one cross-CPU
    /// invalidation, which covers whole granules where a table was detached and
    /// so retires its cached walks too (mmu_gather: detach, flush, free). Returns
    /// the detached tables for the caller to free.
    #[must_use]
    fn detach_tables_and_flush(
        &self,
        base: VirtAddr,
        pages: u64,
    ) -> Option<Vec<crate::frame::PhysFrame>> {
        if let Some((frames, lo, span)) = self.detach_empty_page_tables(base, pages) {
            self.flush_region_broadcast_tables(lo, span, true);
            Some(frames)
        } else {
            self.flush_region_broadcast(base, pages);
            None
        }
    }

    /// Park an eligible unmap's aftermath in the deferred-flush quarantine
    /// instead of paying a per-call cross-CPU broadcast: the region keeps
    /// owning its data frames, detached page tables ride along, and one
    /// coalesced tag-wide invalidation retires the whole batch at the
    /// threshold. Callers must already have cleared the range's leaves.
    /// Falls back to an immediate drain when the batch is full.
    ///
    /// `[base, base + pages)` is the span the pending invalidation must
    /// cover — whole page-table granules when `page_tables` is not empty —
    /// and is what a later publication is checked against. The drain
    /// threshold is charged with the region's own pages instead.
    ///
    /// Returns whether a cross-CPU invalidation ran before returning (the
    /// batch drained, or could not be queued). That invalidation covers the
    /// calling CPU as well. `false` means the unmap is parked and the
    /// caller still owes this CPU's own invalidation of the range.
    #[must_use]
    fn defer_unmap_flush(
        &self,
        base: u64,
        pages: u64,
        region: Region,
        page_tables: Vec<crate::frame::PhysFrame>,
    ) -> bool {
        enum Outcome {
            Queued,
            Drain(DeferredFlush),
            // Reservation failed: hand the values back for a synchronous
            // flush. The deferral is an optimization, never a requirement.
            Fallback(Region, Vec<crate::frame::PhysFrame>),
        }
        let outcome = {
            let mut d = self.deferred_flush.lock();
            let reserved = d.ranges.try_reserve(1).is_ok()
                && d.regions.try_reserve(1).is_ok()
                && d.page_tables.try_reserve(page_tables.len()).is_ok();
            if !reserved {
                Outcome::Fallback(region, page_tables)
            } else {
                d.ranges.push((base, base.saturating_add(pages << 12)));
                d.pages = d.pages.saturating_add(region.len.div_ceil(0x1000));
                d.regions.push(region);
                d.page_tables.extend(page_tables);
                if d.pages >= DeferredFlush::DRAIN_PAGES
                    || d.ranges.len() >= DeferredFlush::MAX_RANGES
                {
                    Outcome::Drain(core::mem::take(&mut *d))
                } else {
                    Outcome::Queued
                }
            }
        };
        match outcome {
            Outcome::Queued => false,
            Outcome::Drain(batch) => {
                self.drain_deferred_batch(batch);
                true
            }
            Outcome::Fallback(region, page_tables) => {
                // Detached tables are freed below, so CPUs idling on this
                // root are interrupted rather than deferred, as on every
                // other path that frees tables.
                self.flush_region_broadcast_tables(
                    VirtAddr::new(base),
                    pages,
                    !page_tables.is_empty(),
                );
                if self.root.as_u64() != 0 {
                    self.free_region_frames(&region);
                }
                if !page_tables.is_empty() {
                    // SAFETY: detached + unregistered by the caller; the
                    // broadcast above retired stale walks.
                    unsafe { crate::frame::free_unique_frame_batch(&page_tables) };
                }
                true
            }
        }
    }

    /// Splitting-punch sibling of [`Self::defer_unmap_flush`]: park a
    /// punched range's extracted data frames (plus detached page tables)
    /// without an owning region. Same threshold-drain behaviour, charged
    /// with the `punched_pages` of the punch window rather than the
    /// invalidation span `[base, base + pages)`; falls back to a
    /// synchronous flush + free when the quarantine cannot reserve. The
    /// caller has already retired the calling CPU's own translations.
    fn defer_punch_flush(
        &self,
        base: u64,
        pages: u64,
        punched_pages: u64,
        frames: TcbChunks<crate::frame::PhysFrame>,
        page_tables: Vec<crate::frame::PhysFrame>,
    ) {
        enum Outcome {
            Queued,
            Drain(DeferredFlush),
            Fallback(
                TcbChunks<crate::frame::PhysFrame>,
                Vec<crate::frame::PhysFrame>,
            ),
        }
        let outcome = {
            let mut d = self.deferred_flush.lock();
            let reserved = d.ranges.try_reserve(1).is_ok()
                && d.loose_frames.try_reserve(frames.len()).is_ok()
                && d.page_tables.try_reserve(page_tables.len()).is_ok();
            if !reserved {
                Outcome::Fallback(frames, page_tables)
            } else {
                d.ranges.push((base, base.saturating_add(pages << 12)));
                d.loose_frames.extend(frames);
                d.page_tables.extend(page_tables);
                d.pages = d.pages.saturating_add(punched_pages);
                if d.pages >= DeferredFlush::DRAIN_PAGES
                    || d.ranges.len() >= DeferredFlush::MAX_RANGES
                {
                    Outcome::Drain(core::mem::take(&mut *d))
                } else {
                    Outcome::Queued
                }
            }
        };
        match outcome {
            Outcome::Queued => {}
            Outcome::Drain(batch) => self.drain_deferred_batch(batch),
            Outcome::Fallback(frames, page_tables) => {
                // As in `defer_unmap_flush`: freed tables interrupt idlers.
                self.flush_region_broadcast_tables(
                    VirtAddr::new(base),
                    pages,
                    !page_tables.is_empty(),
                );
                if self.root.as_u64() != 0 {
                    frames.pieces().for_each(crate::frame::free_frame_batch);
                }
                if !page_tables.is_empty() {
                    // SAFETY: detached + unregistered by the caller; the
                    // broadcast above retired stale walks.
                    unsafe { crate::frame::free_unique_frame_batch(&page_tables) };
                }
            }
        }
    }

    /// Retire one taken quarantine batch: a single tag-wide invalidation,
    /// then the frame releases the broadcast was protecting.
    fn drain_deferred_batch(&self, batch: DeferredFlush) {
        if batch.regions.is_empty() && batch.page_tables.is_empty() && batch.loose_frames.is_empty()
        {
            return;
        }
        self.flush_region_broadcast_tables(
            VirtAddr::new(0),
            Self::USER_HALF_END >> 12,
            !batch.page_tables.is_empty(),
        );
        if self.root.as_u64() != 0 {
            for region in &batch.regions {
                self.free_region_frames(region);
            }
        }
        if !batch.page_tables.is_empty() {
            // SAFETY: every parked table was detached from this root and
            // unregistered before it entered the batch; the broadcast above
            // retired stale walks. Page tables are never COW-shared.
            unsafe { crate::frame::free_unique_frame_batch(&batch.page_tables) };
        }
        if self.root.as_u64() != 0 && !batch.loose_frames.is_empty() {
            // Extracted data frames from splitting punches: COW-aware batch
            // free, same as the synchronous path's `free_frame_batch`.
            let loose = batch.loose_frames.pieces();
            loose.for_each(crate::frame::free_frame_batch);
        }
    }

    /// Drain the deferred-flush quarantine unconditionally. Reclaim calls
    /// this to turn parked frames into free memory; teardown calls it so no
    /// frame outlives its address space's final invalidation.
    pub fn flush_deferred(&self) {
        let batch = core::mem::take(&mut *self.deferred_flush.lock());
        self.drain_deferred_batch(batch);
    }

    /// Test-only: whether an unmap of any part of `[base, base + len)` is
    /// still parked in the deferred-flush quarantine.
    #[doc(hidden)]
    pub(crate) fn __test_deferred_flush_overlaps(&self, base: VirtAddr, len: u64) -> bool {
        self.deferred_flush
            .lock()
            .overlaps(base.as_u64(), base.as_u64().saturating_add(len))
    }

    /// Drain the quarantine IF `[base, base + pages*4096)` intersects a
    /// pending range. Every path that PUBLISHES a mapping calls this before
    /// insertion — the single choke point that keeps a re-mapped VA from
    /// aliasing a stale remote translation of its previous life.
    fn flush_deferred_if_overlapping(&self, base: u64, pages: u64) {
        let hi = base.saturating_add(pages << 12);
        let batch = {
            let mut d = self.deferred_flush.lock();
            if !d.overlaps(base, hi) {
                return;
            }
            core::mem::take(&mut *d)
        };
        self.drain_deferred_batch(batch);
    }

    /// One batched cross-CPU TLB invalidation for `pages` pages starting at
    /// `base`. A lifetime PCID can remain cached on CPUs this AS previously
    /// ran on even when it is single-threaded, so nonzero tags target the
    /// conservative residency history. A tag-0 root is cached only by the CPUs
    /// whose CR3 holds it, which includes a CPU that keeps it loaded after its
    /// task stopped running (lazy TLB); those are the CPUs the remote half
    /// reaches. `tlb_shootdown` makes a long range tag-wide. Callers
    /// MUST have already torn down / rewritten the covered leaves and must call
    /// this before frame reuse, and before they release the region lock when a
    /// page of the range stays in use, in this address space or in a shared
    /// object: the next holder of the lock takes an absent leaf for an
    /// invalidated one. The wait is allowed there, also with interrupts masked.
    /// A CPU that spins for the lock answers from its spin loop.
    fn flush_region_broadcast(&self, base: VirtAddr, pages: u64) {
        self.flush_region_broadcast_tables(base, pages, false);
    }

    /// [`Self::flush_region_broadcast`] when `freed_tables`: the caller
    /// detached page-table pages in the range and frees them after this
    /// returns (Linux `mmu_gather.freed_tables`), so CPUs idling with this
    /// root loaded are interrupted instead of deferred.
    fn flush_region_broadcast_tables(&self, base: VirtAddr, pages: u64, freed_tables: bool) {
        #[cfg(target_arch = "x86_64")]
        {
            if pages == 0 || !self.needs_remote_tlb_invalidation() {
                return;
            }
            let req = crate::tlb_shootdown::ShootdownRequest::for_range(
                self.translation_tag(),
                base.as_u64(),
                pages,
            );
            if freed_tables {
                crate::tlb_shootdown::shootdown_owned_freeing_tables(self.root.as_u64(), req);
            } else {
                crate::tlb_shootdown::shootdown_owned(self.root.as_u64(), req);
            }
        }
        // aarch64: `unmap_4kb`'s TLBI already covers the shareability
        // domain in hardware — no software broadcast needed.
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (base, pages, freed_tables);
        }
    }

    /// Cross-CPU invalidation used by foreign mutation (compaction and
    /// `migrate_pages(2)`). Like `flush_region_broadcast`, it applies a local
    /// tagged invalidation as well because the edited root need not be current
    /// on the writer CPU.
    #[cfg(target_arch = "x86_64")]
    fn flush_range_all_cpus(&self, base: VirtAddr, pages: u64) {
        if pages == 0 {
            return;
        }
        crate::tlb_shootdown::shootdown_owned(
            self.root.as_u64(),
            crate::tlb_shootdown::ShootdownRequest::for_range(
                self.translation_tag(),
                base.as_u64(),
                pages,
            ),
        );
    }

    /// Reclaim the resident private anonymous frames of this address
    /// space out from under a victim the OOM killer has already SIGKILLed,
    /// without waiting for it to schedule and run its own exit teardown.
    /// Returns the number of base pages freed. The address space's scheduler-
    /// maintained live-task count must already be zero; passive `Arc` owners
    /// do not block reaping.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn reap_anonymous(&self) -> usize {
        match self.reap_anonymous_owned() {
            crate::oom::ReapOutcome::Reaped(n) => n,
            crate::oom::ReapOutcome::Nothing | crate::oom::ReapOutcome::Blocked => 0,
        }
    }

    /// Reclaim the resident private anonymous frames of a SIGKILLed
    /// victim, reporting whether the pass made progress, found nothing, or was
    /// temporarily blocked and should be retried. See `crate::oom` for the whole
    /// soundness argument; in brief:
    ///
    ///   * The reaper holds an `Arc` to this AS, so the last-`Arc` `Drop`
    ///     teardown (which frees the same frames) cannot run concurrently —
    ///     no double free.
    ///   * No victim thread may still execute or enter a region-table critical
    ///     section. The scheduler increments the packed live-task count before
    ///     task publication and decrements it only at final slot drop; observing
    ///     zero therefore proves task quiescence without conflating passive
    ///     kernel `Arc` owners with executable users. This is required even for
    ///     an address space that was never `vm_shared`: a still-running victim
    ///     can otherwise contend the IRQ-disabling region lock and withhold the
    ///     shootdown acknowledgement. A live victim returns `Blocked`.
    ///   * A forced full user-TLB shootdown lands before any frame is freed, so
    ///     no CPU retains a stale translation from the exited task that could
    ///     alias a subsequently reused frame.
    ///
    /// SHARED (borrowed) regions, huge regions, and swap slots are left for the
    /// victim's own exit. While a swap-out batch holds any page (`Evicting`)
    /// the call returns `Blocked`: that batch still owns those frames and
    /// frees them itself. LOCKED does not exempt a condemned process: like
    /// Linux's OOM reaper, this path may tear down private `mlock` mappings
    /// after SIGKILL. `mlock` prevents ordinary reclaim, not final OOM teardown.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn reap_anonymous_owned(&self) -> crate::oom::ReapOutcome {
        use crate::oom::ReapOutcome;
        if self.root.as_u64() == 0 {
            return ReapOutcome::Nothing;
        }
        // Reap only after the scheduler has retired every task capable of
        // executing through this root. Passive Arc owners may remain, notably
        // the active-mm handoff which pins a just-completed task's root until a
        // safe hardware transition; they do not execute user code or contend
        // the VMA lock. Counting Arcs here both delays reclaim and can prevent
        // it forever.
        if !self.user_tasks_quiesced() {
            return ReapOutcome::Blocked;
        }
        let Some(mut regions) = self.regions.try_lock() else {
            // Lock transiently held; a later pass retries.
            return ReapOutcome::Blocked;
        };
        // A swap-out batch in flight still names its victims' frames in
        // `Region::phys` (Evicting) while it writes them to the backend, and
        // frees them itself after publishing. Freeing them here would hand
        // the batch freed frames to read and free again. The batch is
        // bounded and needs no task of this space, so retry after it.
        if regions
            .swap_pages
            .values()
            .any(|state| matches!(state, SwapPageState::Evicting { .. }))
        {
            return ReapOutcome::Blocked;
        }

        // Pass 1: tear down every reapable leaf PTE with local invalidation.
        let mut reaped_any = false;
        for r in regions.iter() {
            if r.perms.contains(RegionPerms::SHARED) {
                continue;
            }
            // Linux __oom_reap_task_mm's non-blocking MMU_NOTIFY_UNMAP, in the
            // same lock hold as the pass-2 frees below.
            let lo = r.base.as_u64();
            self.notify_invalidate(
                lo,
                lo.saturating_add(r.len),
                crate::mmu_notifier::MmuNotifierEvent::Unmap,
            );
            // SAFETY: identity-mapped root; the region was materialized through
            // it and the table lock pins its backing during the walk.
            unsafe { self.unmap_region_leaves_local(r) };
            reaped_any = true;
        }
        if !reaped_any {
            return ReapOutcome::Nothing;
        }

        // ONE tag-wide shootdown across every CPU in this AS's conservative
        // residency history. The reaper runs cross-task and the lifetime PCID
        // can remain cached on a CPU where even a single-threaded victim ran
        // previously. No CPU can be spinning on this region lock: the zero
        // live-task count proves there is no victim that can begin contending
        // after our `try_lock`, so the ack-wait cannot deadlock.
        #[cfg(target_arch = "x86_64")]
        {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag()),
            );
        }

        // Pass 2: free the backing frames (allocation-free) and zero the
        // entries so the victim's own `Drop` teardown skips them — idempotent.
        let mut freed = 0usize;
        let root = self.root;
        regions.for_each_mut(|r| {
            if !r.perms.contains(RegionPerms::SHARED) {
                let pages = ((r.len + 0xFFF) >> 12) as usize;
                let n = pages.min(r.phys.len());
                // Drop each page's reverse-map entry BEFORE its frame returns to
                // the buddy, exactly as `free_region_frames` does on the ordinary
                // teardown path. Zeroing `phys[i]` below makes the later `Drop`
                // skip these pages, so this is the reaper's only opportunity to
                // retire their rmap owners: omitting it leaked a stale (root, va)
                // onto every reaped frame, which its next allocation inherited —
                // the invariant Linux enforces in `free_pages_prepare` via the
                // "nonzero mapcount" `bad_page` check.
                for (i, p) in r.phys.indexed_range(0, n) {
                    if p.raw() != 0 {
                        let va = VirtAddr::new(r.base.as_u64() + (i as u64) * 4096);
                        crate::rmap::remove(*p, root, va);
                    }
                }
                r.phys.for_each_chunk_mut(0, n, |_, slots| {
                    crate::frame::free_phys_batch(slots);
                    for p in slots {
                        if p.raw() != 0 {
                            freed += 1;
                            *p = PhysAddr::new(0);
                        }
                    }
                });
            }
        });
        ReapOutcome::Reaped(freed)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn reap_anonymous(&self) -> usize {
        0
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn reap_anonymous_owned(&self) -> crate::oom::ReapOutcome {
        crate::oom::ReapOutcome::Nothing
    }

    /// Run `body` while holding this AS's region-table lock, so the crate's own
    /// tests can exercise the reaper's `try_lock`-failure (requeue) path — while
    /// the lock is held, [`reap_anonymous_owned`](Self::reap_anonymous_owned)
    /// returns [`ReapOutcome::Blocked`](crate::oom::ReapOutcome::Blocked).
    /// Test-support only; consumed by x86_64-only reaper smokes.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn with_regions_locked<R>(&self, body: impl FnOnce() -> R) -> R {
        let _guard = self.regions.lock();
        body()
    }

    /// Test-only: whether the region lock and the VMA transaction are held now,
    /// by whomever.
    #[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
    pub(crate) fn __test_locks_held(&self) -> (bool, bool) {
        (
            self.regions.try_lock().is_none(),
            self.vma_transaction.is_held(),
        )
    }

    /// Tear down every leaf PTE of `region` with LOCAL invalidation only
    /// (x86_64; aarch64's TLBI broadcasts in hardware). The cross-CPU
    /// shootdown is batched into ONE broadcast by the caller
    /// (`flush_region_broadcast`) — the historical per-page `unmap_4kb`
    /// broadcast + ack-wait cost thousands of IPI round-trips for a large
    /// region's teardown, seconds per exiting process.
    ///
    /// Allocation-free and bounded, so callers may hold the regions
    /// IrqSafeSpinLock across this walk (unmap_region does, to close the
    /// stale-PTE-after-table-update race).
    ///
    /// # Safety
    /// Same identity-mapping precondition as `materialize`; `self.root`
    /// must be a valid root and `region`'s pages were installed via it.
    #[cfg(target_arch = "x86_64")]
    unsafe fn unmap_region_leaves_local(&self, region: &Region) {
        // SAFETY: contract documented on the function; `region.phys` is the
        // authoritative list of leaves which can exist.
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            // SAFETY: chunk inherits the caller's stable region/root contract.
            unsafe { self.unmap_backing_leaves_local(base, slots) };
        }
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn unmap_region_leaves_local(&self, region: &Region) {
        // SAFETY: see the x86_64 variant.
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            // SAFETY: chunk inherits the caller's stable region/root contract.
            unsafe { self.unmap_backing_leaves_local(base, slots) };
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn unmap_region_leaves_local(&self, _region: &Region) {}

    /// [`Self::unmap_region_leaves_local`] with NO invalidation, not even
    /// this CPU's: every resident leaf of `region` is cleared and nothing
    /// else happens. Returns the page-aligned `[lo, hi)` span enclosing every
    /// run that had a leaf to clear — Linux's `mmu_gather` `start`/`end`
    /// (`__tlb_adjust_range`, include/asm-generic/tlb.h) — or `None` when no
    /// leaf was present, in which case this CPU holds no translation of the
    /// region to retire.
    ///
    /// # Safety
    /// Same contract as [`Self::unmap_region_leaves_local`], PLUS: before
    /// this CPU can run user code of this address space again, the caller
    /// must retire its translations for the returned span, either with
    /// `x86_64::paging::invalidate_local_range` or with a cross-CPU
    /// invalidation that covers the span.
    #[cfg(target_arch = "x86_64")]
    unsafe fn unmap_region_leaves_unflushed(&self, region: &Region) -> Option<(u64, u64)> {
        let mut cleared: Option<(u64, u64)> = None;
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            Self::for_each_resident_run(base, slots, |run, pages| {
                // SAFETY: the run is page-aligned, names authoritative live
                // backing, and inherits the caller's live-root contract.
                let removed = unsafe {
                    crate::x86_64::paging::unmap_4kb_range_unflushed(self.root, run, pages)
                };
                // An error is treated as "may have cleared leaves": the
                // span then errs towards invalidating too much.
                if removed != Ok(0) {
                    let (lo, hi) = (run.as_u64(), run.as_u64() + (pages << 12));
                    cleared = Some(match cleared {
                        Some((clo, chi)) => (clo.min(lo), chi.max(hi)),
                        None => (lo, hi),
                    });
                }
            });
        }
        cleared
    }

    /// Clear only allocated backing blocks in a region-relative interval.
    ///
    /// # Safety
    /// The caller pins the live root and region backing for the whole walk.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn unmap_region_window_local(&self, region: &Region, first: usize, end: usize) {
        for (index, slots) in region.phys.chunks(first, end) {
            let base = VirtAddr::new(region.base.as_u64() + index as u64 * 4096);
            // SAFETY: the chunk is inside the caller's pinned interval.
            unsafe { self.unmap_backing_leaves_local(base, slots) };
        }
    }

    /// Tear down only runs whose authoritative backing contains a resident
    /// frame. Sparse anonymous mappings may have a long zero-filled metadata
    /// prefix when their first fault lands far from the VMA base; walking a
    /// page-table leaf for every such zero made `munmap` proportional to the
    /// virtual allocation size. Linux's unmap walk skips absent upper-level
    /// tables and consecutive empty PTEs. Grouping the non-zero slots gives
    /// NARF the same shape while retaining the existing range helpers and TLB
    /// ordering for every leaf that can actually be present.
    ///
    /// # Safety
    /// `self.root` must be live and identity-reachable, and `backing` must stay
    /// authoritative for the supplied virtual window through the call.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn unmap_backing_leaves_local(&self, base: VirtAddr, backing: &[PhysAddr]) {
        Self::for_each_resident_run(base, backing, |run, pages| {
            // SAFETY: the run is page-aligned, names authoritative live
            // backing, and inherits the caller's live-root contract.
            unsafe { self.unmap_virtual_range_local(run, pages) };
        });
    }

    /// Call `visit(run_base, pages)` for each maximal run of resident
    /// (non-zero) slots in `backing`, the backing of the virtual window that
    /// starts at `base`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn for_each_resident_run(
        base: VirtAddr,
        backing: &[PhysAddr],
        mut visit: impl FnMut(VirtAddr, u64),
    ) {
        let mut cursor = 0usize;
        while cursor < backing.len() {
            while cursor < backing.len() && backing[cursor].raw() == 0 {
                cursor += 1;
            }
            let start = cursor;
            while cursor < backing.len() && backing[cursor].raw() != 0 {
                cursor += 1;
            }
            if start == cursor {
                break;
            }
            let Some(offset) = (start as u64).checked_mul(4096) else {
                return;
            };
            let Some(run_base) = base.as_u64().checked_add(offset) else {
                return;
            };
            visit(VirtAddr::new(run_base), (cursor - start) as u64);
        }
    }

    /// Tear down every leaf descriptor in an explicit virtual interval. This
    /// is distinct from [`Self::unmap_backing_leaves_local`]: relocation paths
    /// can transfer backing out of their source metadata before retiring its
    /// still-live leaves, so a synthetic empty backing vector cannot describe
    /// whether the source page table is populated.
    ///
    /// # Safety
    /// `self.root` must be live and identity-reachable, and the interval must
    /// remain owned by this address-space transaction through the call.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn unmap_virtual_range_local(&self, base: VirtAddr, pages: u64) {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: caller supplies the live-root and interval proof.
            let _ = unsafe { crate::x86_64::paging::unmap_4kb_local_range(self.root, base, pages) };
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: same contract as the x86_64 arm; the architecture
            // helper supplies the shareable invalidation.
            let _ = unsafe { crate::aarch64::paging::unmap_4kb_range(self.root, base, pages) };
        }
    }

    /// Install every resident leaf of one already-validated region without
    /// consulting or locking the region table. Callers hold the table lock so
    /// backing, permissions, and ownership cannot change during the walk.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn paging_install_error(
        error: crate::x86_64::paging::MapError,
    ) -> AddressSpaceError {
        use crate::x86_64::paging::MapError;

        match error {
            MapError::FrameExhausted => AddressSpaceError::AllocationFailed,
            // For a page fault alone.
            MapError::TableRefused(ticket) => AddressSpaceError::ReclaimPressure(ticket),
            MapError::NonCanonical => AddressSpaceError::OutOfRange,
            MapError::UnalignedVirt | MapError::UnalignedPhys => {
                AddressSpaceError::AlignmentMismatch
            }
            MapError::AlreadyMapped | MapError::EncounteredHugePage => AddressSpaceError::Overlap,
            // Only `protect_4kb` raises this, and the install path never
            // calls it — a leaf it is about to create cannot already be
            // absent. Mapped for exhaustiveness.
            MapError::NotMapped => AddressSpaceError::Unmapped,
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn paging_install_error(
        error: crate::aarch64::paging::MapError,
    ) -> AddressSpaceError {
        use crate::aarch64::paging::MapError;

        match error {
            MapError::NoFrame => AddressSpaceError::AllocationFailed,
            MapError::TableRefused(ticket) => AddressSpaceError::ReclaimPressure(ticket),
            MapError::NonCanonical => AddressSpaceError::OutOfRange,
            MapError::UnalignedVirt | MapError::UnalignedPhys => {
                AddressSpaceError::AlignmentMismatch
            }
            MapError::AlreadyMapped | MapError::EncounteredBlock => AddressSpaceError::Overlap,
            // See the x86_64 twin: unreachable from the install path.
            MapError::NotMapped => AddressSpaceError::Unmapped,
        }
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn install_region_leaves_local(&self, region: &Region) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::map_4kb_scatter_range;
        if region.perms.prot_only().0 == 0 {
            return Ok(());
        }
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            let cow_counts = region
                .perms
                .contains(RegionPerms::COW)
                .then(|| crate::frame::cow::sharers_batch(slots));
            // SAFETY: caller guarantees a live root and validated disjoint region;
            // the scatter list is authoritative backing and the paging helper
            // serialises the complete run with one per-root lock acquisition.
            unsafe {
                map_4kb_scatter_range(self.root, base, slots, |index, phys| {
                    let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                    user_leaf_flags(
                        region.perms,
                        user_page_writable_at_count(region.perms, phys, cow_count),
                        phys,
                    )
                })
            }
            .map_err(Self::paging_install_error)?;
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn install_region_leaves_local(&self, region: &Region) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::map_4kb_scatter_range;
        if region.perms.prot_only().0 == 0 {
            return Ok(());
        }
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            let cow_counts = region
                .perms
                .contains(RegionPerms::COW)
                .then(|| crate::frame::cow::sharers_batch(slots));
            // SAFETY: same contract as the x86_64 implementation; the helper
            // holds the root lock and publishes the complete scatter run once.
            unsafe {
                map_4kb_scatter_range(self.root, base, slots, |index, phys| {
                    let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                    user_leaf_flags(
                        region.perms,
                        user_page_writable_at_count(region.perms, phys, cow_count),
                        phys,
                    )
                })
            }
            .map_err(Self::paging_install_error)?;
        }
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn install_region_leaves_local(
        &self,
        _region: &Region,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Free the frames `region` owns, consulting the region's OWN backing
    /// list. We deliberately IGNORE what the PTE walk returned and free
    /// `region.phys[i]` instead — the region's backing list is
    /// authoritative, the PTE can lag it. `cow_split_on_write` repoints
    /// `region.phys[i]` to the fresh private frame, but the PTE is only
    /// rewritten by the SEPARATE `remap_page` (the #PF handler calls both;
    /// between the two the page has no leaf). Freeing the PTE target there would
    /// double-free the old frame — the root of the "marginal-buddy"
    /// corruption. Freeing `region.phys[i]` frees exactly the frame this
    /// region owns, regardless of PTE drift.
    ///
    /// Drop every reverse-map owner described by authoritative region backing.
    /// Live-range teardown uses this complete walk because it may retire an
    /// arbitrary subrange independently of page-table-tree lifetime.
    fn remove_region_rmaps(&self, region: &Region) {
        // Same batched retirement as the tree-walk path in `Drop`:
        // one shard lock per flush instead of one per page.
        // Without memory for the batch, one page at a time and without
        // shrinking the table, which allocates: this gives memory back.
        let mut batch: Vec<(PhysAddr, PhysAddr, VirtAddr)> = Vec::new();
        let pages = region.phys.allocated_slots().min(RETIRE_BATCH_PAGES);
        let batched = batch.try_reserve_exact(pages).is_ok();
        for (i, p) in region.phys.indexed() {
            if p.raw() != 0 {
                let va = VirtAddr::new(region.base.as_u64() + (i as u64) * 4096);
                if !batched {
                    crate::rmap::remove_without_shrink(*p, self.root, va);
                    continue;
                }
                batch.push((*p, self.root, va));
                if batch.len() >= RETIRE_BATCH_PAGES {
                    crate::rmap::remove_batch(&batch);
                    batch.clear();
                }
            }
        }
        if !batch.is_empty() {
            crate::rmap::remove_batch(&batch);
        }
    }

    /// Release a region's authoritative backing after every translation and
    /// reverse-map owner has retired.
    ///
    /// Borrowed (SHARED) frames belong to an external registry — never freed
    /// here. Callers must have completed the cross-CPU flush first.
    fn release_region_frames(&self, region: &Region) {
        if region.perms.contains(RegionPerms::SHARED) {
            if region.perms.contains(RegionPerms::EXTERNAL_REFS) {
                for (_, phys) in region.phys.indexed() {
                    release_shared_phys(*phys);
                }
            }
            return;
        }
        let pages = ((region.len + 0xFFF) >> 12) as usize;
        // Hand the backing list straight to the allocation-free batched free.
        // Collecting a region-sized `Vec<PhysFrame>` here allocated memory
        // proportional to the region in order to *free* memory, and panicked
        // the kernel when a large teardown ran with the frame pool already
        // exhausted. `free_phys_batch` windows the list with bounded stack
        // storage and skips zero/low-reserved entries internally.
        //
        // No `__pagetable_is_registered` guard here: a region's backing list
        // only ever holds DATA frames. Leaf retirement and the cross-CPU TLB
        // flush completed before this call, so the allocator may now drop all
        // owners while locking each touched COW shard once per window.
        // Always release through the COW-aware batch, which decrements each
        // frame's refcount and returns it to the buddy only at zero.
        //
        // The old fast path took the ABSENCE of the COW provenance bit as proof
        // that every resident frame was uniquely owned and freed them outright
        // (`free_unique_phys_batch`, no refcount decrement). That proof does not
        // hold: a frame can be shared (COW refcount > 1) in a region whose perms
        // never carried the COW bit, and freeing it outright returns a frame
        // another owner still maps straight to the buddy — a cross-owner
        // double-free and use-after-free. The surviving owner's `phys[idx]` then
        // dangles; its own later teardown re-frees the recycled frame, and any
        // demand-fault self-heal in between re-maps freed memory (a desktop app's
        // heap silently zeroed under it). Linux never bypasses the refcount here:
        // `zap_pte_range` always `folio_put`s and frees only at zero.
        //
        // `dec_ref` treats an unregistered frame as the implicit sole owner, so a
        // genuinely unique page still frees in a single decrement — the fast
        // path only ever saved a per-frame COW-registry probe, never correctness.
        for (_, phys) in region.phys.chunks(0, pages) {
            crate::frame::free_phys_batch(phys);
        }
    }

    /// Retire a live range's complete reverse-map ownership, then release its
    /// authoritative backing.
    fn free_region_frames(&self, region: &Region) {
        self.remove_region_rmaps(region);
        self.release_region_frames(region);
    }

    /// What a memory cgroup is charged at least for a copy of this
    /// ([`Self::clone_for_fork`]): the mappings and the first tables. `fork` has as much
    /// ready before it takes a lock ([`crate::kmem::charge_first`]).
    pub fn fork_bytes(&self) -> u64 {
        const TABLES: u64 = 4 * crate::frame::PAGE_SIZE;
        let mappings = self.region_count() as u64 * VMA_BYTES;
        TABLES + core::mem::size_of::<Self>() as u64 + mappings
    }

    /// Number of mapped regions.
    #[inline]
    pub fn region_count(&self) -> usize {
        // `huge_regions` first, as everywhere.
        let huge = self.huge_regions.lock();
        self.regions.lock().len() + huge.len()
    }

    /// Return whether `vaddr` belongs to a registered base-page or hardware
    /// huge-page region.
    /// Diagnostic: describe the VMA bookkeeping and per-page backing state at
    /// `vaddr` (region bounds/perms, the `phys` slot, and any swap transition)
    /// as one line. Read-only; intended for one-shot fault forensics.
    pub fn debug_page_backing(&self, vaddr: VirtAddr) -> alloc::string::String {
        use core::fmt::Write as _;
        let v = vaddr.as_u64() & !0xFFFu64;
        let mut out = alloc::string::String::new();
        if let Some(region) = self
            .huge_regions
            .lock()
            .iter()
            .find(|r| v >= r.base.as_u64() && v < r.base.as_u64().saturating_add(r.len))
        {
            let _ = write!(
                out,
                "huge base={:#x} len={:#x} perms={:?}",
                region.base.as_u64(),
                region.len,
                region.perms
            );
            return out;
        }
        let table = self.regions.lock();
        match table.containing(v) {
            Some(region) => {
                let index = ((v - region.base.as_u64()) >> 12) as usize;
                let slot = region.phys.get(index).map(|p| p.raw());
                let _ = write!(
                    out,
                    "region base={:#x} len={:#x} perms={:?} slot={:x?}",
                    region.base.as_u64(),
                    region.len,
                    region.perms,
                    slot
                );
            }
            None => {
                let _ = write!(out, "region=<none>");
            }
        }
        let _ = write!(out, " swap={:?}", table.swap_pages.get(&v));
        out
    }

    pub fn contains_address(&self, vaddr: VirtAddr) -> bool {
        let v = vaddr.as_u64();
        if self.huge_regions.lock().iter().any(|region| {
            let base = region.base.as_u64();
            v >= base && v < base.saturating_add(region.len)
        }) {
            return true;
        }
        self.regions.lock().containing(v).is_some()
    }

    /// The key that forbids a thread with `pkru` this access to the mapping at
    /// `vaddr` (`arch_vma_access_permitted`). Not for instruction fetches, nor
    /// for access from another address space: keys do not restrict those.
    #[cfg(target_arch = "x86_64")]
    pub fn refusing_key(&self, vaddr: VirtAddr, write: bool, pkru: u32) -> Option<u8> {
        if !self.protection_keys.in_use() {
            return None;
        }
        let v = vaddr.as_u64();
        let huge = self
            .huge_regions
            .lock()
            .iter()
            .find(|region| v.wrapping_sub(region.base.as_u64()) < region.len)
            .map(|region| region.perms);
        let key = huge
            .or_else(|| self.regions.lock().containing(v).map(|region| region.perms))?
            .pkey();
        (!narf_arch::x86_64::pku::allows(pkru, key, write)).then_some(key)
    }

    /// Return the hardware leaf size covering `vaddr`.
    ///
    /// This reports registered mapping metadata without exposing physical
    /// backing or transferring frame ownership.
    pub fn mapped_page_size(&self, vaddr: VirtAddr) -> Option<u64> {
        let v = vaddr.as_u64();
        if let Some(region) = self.huge_regions.lock().iter().find(|region| {
            let base = region.base.as_u64();
            v >= base && v < base.saturating_add(region.len)
        }) {
            return Some(match region.size {
                crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
            });
        }
        self.regions.lock().containing(v).map(|_| 4096)
    }

    /// Return one Linux-mincore-shaped residency byte per base page.
    ///
    /// The complete rounded range is sampled under the huge -> regular region
    /// locks, so a racing VMA operation cannot mix metadata generations.
    /// Hardware huge leaves are resident for every base-page equivalent.
    /// Ordinary non-PROT_NONE VMAs consult the actual leaf as well as backing
    /// metadata so a retained MREMAP_DONTUNMAP source reports nonresident until
    /// its shared backing faults back in. A page that is swapped out is resident if
    /// the swap cache has it (`mincore_swap`). Any unmapped page rejects the whole
    /// request without exposing a partial vector.
    pub fn residency_range(&self, base: VirtAddr, len: u64) -> Result<Vec<u8>, AddressSpaceError> {
        let lo = base.as_u64();
        if lo & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let rounded_len = len
            .checked_add(0xFFF)
            .map(|value| value & !0xFFF)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let hi = lo
            .checked_add(rounded_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let pages: usize = (rounded_len >> 12)
            .try_into()
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        // Bit 7 is an internal "mapped" marker; bit 0 is the Linux residency
        // result. Keeping both in one vector avoids a second pages-sized
        // allocation on this observability path.
        let mut state = alloc::vec![0u8; pages];
        let huge = self.huge_regions.lock();
        let regular = self.regions.lock();
        regular.for_each_overlapping(lo, hi, |region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let begin = lo.max(rb);
            let end = hi.min(re);
            if begin >= end {
                return;
            }
            let first = ((begin - rb) >> 12) as usize;
            let last = ((end - rb) >> 12) as usize;
            for index in first..last {
                let out = ((rb + index as u64 * 4096 - lo) >> 12) as usize;
                let phys = region.phys.get(index).copied().unwrap_or(PhysAddr::new(0));
                let va = VirtAddr::new(rb + index as u64 * 4096);
                let resident = if phys.raw() == 0 {
                    self.is_in_swap_cache(&regular, va)
                } else if self.root.as_u64() == 0 || region.perms.prot_only().0 == 0 {
                    // Metadata-only construction and NARF's PROT_NONE
                    // representation have no leaf to consult.
                    true
                } else {
                    #[cfg(target_arch = "x86_64")]
                    // SAFETY: `self` keeps the root live; the region lock keeps
                    // this VA/backing generation stable during the walk.
                    let mapped = unsafe { crate::x86_64::paging::translate(self.root, va) };
                    #[cfg(target_arch = "aarch64")]
                    // SAFETY: same live-root and stable-region proof as x86_64.
                    let mapped = unsafe { crate::aarch64::paging::translate(self.root, va) };
                    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                    let mapped = Some(phys);
                    mapped == Some(phys)
                };
                state[out] = 0x80 | u8::from(resident);
            }
        });
        for region in huge.iter() {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let begin = lo.max(rb);
            let end = hi.min(re);
            if begin >= end {
                continue;
            }
            let first = ((begin - lo) >> 12) as usize;
            let last = ((end - lo) >> 12) as usize;
            state[first..last].fill(0x81);
        }
        drop(regular);
        drop(huge);
        if state.iter().any(|value| value & 0x80 == 0) {
            return Err(AddressSpaceError::Unmapped);
        }
        for value in &mut state {
            *value &= 1;
        }
        Ok(state)
    }

    /// Copy only VMA metadata for `/proc/PID/maps`, like Linux show_map_vma.
    /// Reserve outside the locks and recheck capacity after acquiring them:
    /// neither allocation nor page-level accounting runs under these locks.
    /// Base and huge tables are observed separately, as for NUMA snapshots;
    /// this is a diagnostic view, not a transaction spanning concurrent mmap.
    pub fn regions_metadata_snapshot(&self) -> Vec<RegionMetadata> {
        let mut out = Vec::new();
        loop {
            let huge = self.huge_regions.lock();
            let needed = huge.len();
            if out.capacity() < needed {
                drop(huge);
                if out.try_reserve(needed).is_err() {
                    return out;
                }
                continue;
            }
            out.extend(huge.iter().map(|r| RegionMetadata {
                base: r.base,
                len: r.len,
                perms: r.perms,
                kernel_page_kb: r.size.bytes() >> 10,
            }));
            break;
        }
        loop {
            let regions = self.regions.lock();
            let needed = regions.len();
            if out.capacity() - out.len() < needed {
                drop(regions);
                if out.try_reserve(needed).is_err() {
                    break;
                }
                continue;
            }
            out.extend(regions.iter().map(|r| RegionMetadata {
                base: r.base,
                len: r.len,
                perms: r.perms,
                kernel_page_kb: 4,
            }));
            break;
        }
        out.sort_unstable_by_key(|r| r.base.as_u64());
        out
    }

    /// The first `limit` regions starting at or after `from`, in base
    /// order: one bounded step of a `/proc/<pid>/maps` traversal, the
    /// `m_next` walk of Linux's `fs/proc/task_mmu.c` seq_file. A maps
    /// read resumes from the last base it rendered instead of
    /// snapshotting every VMA of a many-mapping process before the
    /// first byte. Base regions seek through the ordered index, so
    /// their cost is the chunk, not the table; the huge table is
    /// unordered, so its candidates are collected and sorted (huge
    /// regions are at least 2 MiB each, so that table stays short
    /// next to the base one). Tables are observed separately, as in
    /// [`Self::regions_metadata_snapshot`]: a diagnostic view, not a
    /// transaction spanning concurrent mmap. A short return (fewer
    /// than `limit`) means the traversal is exhausted, barring a
    /// failed reserve, which degrades to a short chunk the caller
    /// treats as the end rather than aborting a diagnostic read.
    pub fn regions_metadata_snapshot_from(&self, from: u64, limit: usize) -> Vec<RegionMetadata> {
        let mut out = Vec::new();
        if limit == 0 || out.try_reserve(limit).is_err() {
            return out;
        }
        // Huge candidates at or after `from`, sorted and cut to the
        // chunk: only the `limit` smallest can survive the merge.
        let mut huge_candidates = Vec::new();
        {
            let huge = self.huge_regions.lock();
            if huge_candidates.try_reserve(huge.len()).is_ok() {
                huge_candidates.extend(huge.iter().filter(|r| r.base.as_u64() >= from).map(|r| {
                    RegionMetadata {
                        base: r.base,
                        len: r.len,
                        perms: r.perms,
                        kernel_page_kb: r.size.bytes() >> 10,
                    }
                }));
            }
        }
        huge_candidates.sort_unstable_by_key(|r| r.base.as_u64());
        huge_candidates.truncate(limit);
        // Merge the two base-ordered streams, taking `limit` in all.
        let regions = self.regions.lock();
        let mut base_iter = regions
            .by_base
            .range(from, u64::MAX)
            .map(|(_, entry)| &entry.region)
            .peekable();
        let mut huge_iter = huge_candidates.iter().peekable();
        while out.len() < limit {
            let take_huge = match (base_iter.peek(), huge_iter.peek()) {
                (Some(base), Some(huge)) => huge.base.as_u64() < base.base.as_u64(),
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => break,
            };
            if take_huge {
                out.push(*huge_iter.next().expect("peeked huge region"));
            } else {
                let r = base_iter.next().expect("peeked base region");
                out.push(RegionMetadata {
                    base: r.base,
                    len: r.len,
                    perms: r.perms,
                    kernel_page_kb: 4,
                });
            }
        }
        out
    }

    /// Snapshot region-level NUMA residency without cloning or transferring
    /// ownership of any physical backing.
    pub fn numa_regions_snapshot(&self) -> Vec<NumaRegionSnapshot> {
        let mut out = Vec::new();
        {
            let huge = self.huge_regions.lock();
            // Fallible: this snapshot is taken on the fatal-fault diagnostic path,
            // where the kernel heap may already be exhausted. A failed reserve
            // degrades to a partial (or empty) snapshot rather than aborting the
            // whole kernel — a userspace fault must never panic the kernel via a
            // diagnostic allocation. Callers already tolerate a short list.
            if out.try_reserve(huge.len()).is_err() {
                return out;
            }
            for region in huge.iter() {
                let page_bytes = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                let pages_per_leaf = page_bytes >> 12;
                let mut node_pages = [0u64; crate::frame::MAX_NUMA_NODES];
                for frame in &region.frames {
                    let node = frame.node();
                    node_pages[node] = node_pages[node].saturating_add(pages_per_leaf);
                }
                let resident_pages = region.frames.len() as u64 * pages_per_leaf;
                out.push(NumaRegionSnapshot {
                    base: region.base,
                    len: region.len,
                    perms: region.perms,
                    kernel_page_kb: page_bytes >> 10,
                    resident_pages,
                    node_pages,
                });
            }
        }
        {
            let regions = self.regions.lock();
            // Fallible (see the huge-region reserve above): never abort on OOM.
            if out.try_reserve(regions.len()).is_err() {
                return out;
            }
            for region in regions.iter() {
                let mut node_pages = [0u64; crate::frame::MAX_NUMA_NODES];
                let mut resident_pages = 0u64;
                for (_, slots) in region.phys.chunks(0, region.phys.len()) {
                    for phys in slots {
                        if phys.raw() == 0 {
                            continue;
                        }
                        // SAFETY: a non-zero Region backing slot denotes a live
                        // physical frame owned or borrowed by this address space.
                        let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
                        node_pages[node] = node_pages[node].saturating_add(1);
                        resident_pages += 1;
                    }
                }
                out.push(NumaRegionSnapshot {
                    base: region.base,
                    len: region.len,
                    perms: region.perms,
                    kernel_page_kb: 4,
                    resident_pages,
                    node_pages,
                });
            }
        }
        out.sort_by_key(|region| region.base.as_u64());
        out
    }

    /// Claim the slow portion of one anonymous/file demand fault.
    ///
    /// `repair_backed` runs under the region lock when metadata already owns a
    /// frame but the leaf is absent or stale.  An unbacked page receives a
    /// unique ticket; allocation, zeroing, and filesystem callbacks then run
    /// without this address space's IRQ-disabling lock.  A peer faulting the
    /// same page observes `InProgress`, while a different page gets its own
    /// ticket and can progress concurrently.
    fn claim_demand_page(
        &self,
        v: u64,
        repair_backed: impl FnOnce(PhysAddr, RegionPerms) -> Result<(), AddressSpaceError>,
    ) -> Result<DemandPageClaim, AddressSpaceError> {
        self.claim_demand_page_mode(v, false, repair_backed)
    }

    /// [`Self::claim_demand_page`] with Linux's `FOLL_FORCE` admission:
    /// `force` also claims a page of a `PROT_NONE` VMA, which GUP's
    /// `check_vma_flags` admits for a forced access (`VM_MAYREAD`). Only the
    /// remote-access path passes `true`; a hardware fault never does.
    fn claim_demand_page_mode(
        &self,
        v: u64,
        force: bool,
        repair_backed: impl FnOnce(PhysAddr, RegionPerms) -> Result<(), AddressSpaceError>,
    ) -> Result<DemandPageClaim, AddressSpaceError> {
        let mut regions = self.regions.lock();
        let (index, phys, perms) = {
            let region = regions.containing(v).ok_or(AddressSpaceError::Unmapped)?;
            let rb = region.base.as_u64();
            if region.perms.prot_only().0 == 0 && !force {
                return Err(AddressSpaceError::Unmapped);
            }
            // `handle_pte_marker` -> VM_FAULT_SIGSEGV. Checked before the
            // backed-page repair: a guarded SHARED page may keep its frame (the
            // data outlives the guard, as page-cache data does on Linux) but
            // must not be mapped again until MADV_GUARD_REMOVE.
            if regions.guard_pages.contains(v) {
                return Err(AddressSpaceError::GuardPage);
            }
            let index = ((v - rb) >> 12) as usize;
            // `containing(v)` proved the page lies in this region, so `index`
            // is valid. A sparse demand region treats a missing prefix entry
            // exactly like an explicit zero slot.
            let phys = region.phys.get(index).copied().unwrap_or(PhysAddr::new(0));
            (index, phys, region.perms)
        };
        // Neither repairing the leaf from `phys` nor filling the page as a
        // new one may overwrite a swap entry.
        if regions.swap_pages.contains_key(&(v & !0xFFF)) {
            return Ok(DemandPageClaim::InSwap);
        }
        if phys.raw() != 0 {
            // xe_bo_cpu_fault: a revoked device page is mapped again only
            // through its driver, which resumes the device first.
            if perms.contains(RegionPerms::SHARED) && device_revoke::is_revoked(phys) {
                return Ok(DemandPageClaim::Revoked(phys));
            }
            repair_backed(phys, perms)?;
            return Ok(DemandPageClaim::Resolved);
        }
        if past_shared_object(perms) {
            return Err(AddressSpaceError::Bus);
        }
        if let Some(ticket) = regions.demand_pages.get(v) {
            return Ok(DemandPageClaim::InProgress(ticket));
        }
        // Reserve the authoritative slot before the filesystem hook can take
        // an external page-cache reference. If metadata growth fails, no
        // owner outside memory has observed the fault; once the hook returns,
        // finish_demand_page is allocation-free and can publish or reject it.
        let region = regions
            .containing_backing_mut(v)
            .ok_or(AddressSpaceError::Unmapped)?;
        // Reserve this page's backing slot. `set_backing` owns the growth policy
        // (fallible and geometric — see its doc), so the fault path no longer
        // reaches into the representation to do it.
        region.reserve_backing_slot(index)?;
        let ticket = regions.demand_pages.insert_new(v)?;
        Ok(DemandPageClaim::Owner {
            ticket,
            file_backed: perms.contains(RegionPerms::FILE_DEMAND),
            externally_owned: perms.contains(RegionPerms::SHARED),
            external_refs: perms.contains(RegionPerms::EXTERNAL_REFS),
        })
    }

    /// Publish a claimed frame and install its leaf as one region-lock
    /// transaction.  `false` means a concurrent VMA removal cancelled the
    /// ticket; the caller still owns anonymous backing and must free it.
    ///
    /// The caller must have reserved one reverse-map owner slot for `phys`.
    /// Success consumes it without allocation, for a page of a suspended device,
    /// which gets no leaf, by giving it back; either `false` or `Err` leaves
    /// it for the caller to release with `release_reserved_owner_slots`.
    fn finish_demand_page(
        &self,
        v: u64,
        ticket: u64,
        phys: PhysAddr,
        install: impl FnOnce(PhysAddr, RegionPerms) -> Result<(), AddressSpaceError>,
    ) -> Result<bool, AddressSpaceError> {
        let mut regions = self.regions.lock();
        if regions.demand_pages.get(v) != Some(ticket) {
            return Ok(false);
        }
        let Some(region) = regions.containing_backing_mut(v) else {
            regions.demand_pages.remove(v);
            return Ok(false);
        };
        let rb = region.base.as_u64();
        let index = ((v - rb) >> 12) as usize;
        // claim_demand_page reserved this slot before it dropped the lock and
        // entered an allocator or filesystem callback.
        let Some(slot) = region.phys.get_mut(index) else {
            regions.demand_pages.remove(v);
            return Ok(false);
        };
        if slot.raw() != 0 {
            regions.demand_pages.remove(v);
            return Ok(false);
        }
        let perms = region.perms;
        // The device that has the frame may have been suspended since it named
        // it. The page then belongs to the mapping without a leaf, and the access
        // that is made again finds the revocation and waits for the device.
        let revoked = perms.contains(RegionPerms::SHARED) && device_revoke::is_revoked(phys);
        let installed = if revoked {
            Ok(())
        } else {
            install(phys, perms)
        };
        if let Err(error) = installed {
            // The frame is still owned by the fault path. Keep metadata lazy
            // so a later fault can retry, and let the caller release the
            // unpublished frame after this lock is dropped.
            regions.demand_pages.remove(v);
            return Err(error);
        }
        *slot = phys;
        // Demand fill: one more resident page (the slot was verified zero
        // above; in-place backing writes bypass the insert/remove accounting).
        regions.acct.add_resident(perms, 1);
        // Publication, reverse-map ownership, and ticket retirement are one
        // region-lock transaction. An overlapping unmap cannot free `phys`
        // between the leaf install and rmap registration. The owner of a
        // revoked page follows its leaf, as in `revoke_device_frames`: the
        // fault that maps it later adds both.
        if revoked {
            crate::rmap::release_reserved_owner_slots(phys, 1);
        } else {
            crate::rmap::add_reserved(phys, self.root, VirtAddr::new(v));
            self.mark_if_locked(perms, phys, v);
        }
        regions.demand_pages.remove(v);
        Ok(true)
    }

    fn cancel_demand_page(&self, v: u64, ticket: u64) {
        let mut regions = self.regions.lock();
        if regions.demand_pages.get(v) == Some(ticket) {
            regions.demand_pages.remove(v);
        }
    }

    /// Claim the slow path for every claimable page of
    /// `[first, first + pages * 4096)` in **one** region-lock acquisition
    /// — the claim half of [`Self::demand_alloc_range`].
    ///
    /// Each page is classified exactly as [`Self::claim_demand_page_mode`]
    /// classifies a single fault, minus the parts that belong to the
    /// faulting page alone: no backed-page repair (a peer's stale leaf is
    /// that peer fault's business) and no `force` admission (a batch
    /// never backs a `PROT_NONE` page). A page is claimed — slot
    /// reserved, ticket issued — only when a single fault on it would
    /// have become the slow-path owner. Everything else is skipped, per
    /// page and silently: outside every region, `PROT_NONE` or guard
    /// pages, pages carrying a swap state (the swap transaction owns
    /// them; the single-fault path serves them), pages already backed,
    /// and pages a peer is already faulting — including the faulting
    /// page whose own fault may have triggered this batch, whose ticket
    /// its fault still holds.
    ///
    /// The caller asks for at most [`DEMAND_BATCH_PAGES`]. No closure runs under
    /// the lock, and nothing is allocated under it but what those pages need in
    /// the region table (a reservation failure skips the page) and the claim
    /// table, so taking the whole set atomically cannot deadlock
    /// against the per-page paths: a ticket means the same thing to
    /// every observer however many were issued beside it.
    fn claim_demand_range(&self, first: u64, pages: u64) -> Vec<DemandRangeClaim> {
        debug_assert!(pages <= DEMAND_BATCH_PAGES);
        let mut claimed = Vec::new();
        if pages == 0 || claimed.try_reserve_exact(pages as usize).is_err() {
            return claimed;
        }
        let mut regions = self.regions.lock();
        for index in 0..pages {
            let Some(v) = first.checked_add(index.saturating_mul(4096)) else {
                break;
            };
            let Some((slot_index, perms)) = regions.containing(v).and_then(|region| {
                let rb = region.base.as_u64();
                let slot_index = ((v - rb) >> 12) as usize;
                let phys = region
                    .phys
                    .get(slot_index)
                    .copied()
                    .unwrap_or(PhysAddr::new(0));
                (phys.raw() == 0).then_some((slot_index, region.perms))
            }) else {
                continue;
            };
            // `handle_pte_marker` and the PROT_NONE admission, as in
            // claim_demand_page_mode with force = false.
            if perms.prot_only().0 == 0
                || regions.guard_pages.contains(v)
                || past_shared_object(perms)
            {
                continue;
            }
            if regions.swap_pages.contains_key(&v) || regions.demand_pages.get(v).is_some() {
                continue;
            }
            let Some(region) = regions.containing_backing_mut(v) else {
                continue;
            };
            if region.reserve_backing_slot(slot_index).is_err() {
                continue;
            }
            let Ok(ticket) = regions.demand_pages.insert_new(v) else {
                continue;
            };
            claimed.push(DemandRangeClaim {
                v,
                ticket,
                file_backed: perms.contains(RegionPerms::FILE_DEMAND),
                externally_owned: perms.contains(RegionPerms::SHARED),
            });
        }
        claimed
    }

    /// Append cold private-anonymous reclaim candidates from this address
    /// space to `out`, stopping once the emitted runs cover at least
    /// `max_pages` resident pages (or a fixed per-call run cap is hit).
    ///
    /// Emits page-aligned contiguous runs of resident (`phys != 0`),
    /// non-transitioning pages drawn only from regions the swap executor
    /// accepts — private anonymous mappings (not `SHARED` / `FILE_DEMAND` /
    /// `LOCKED`) with non-zero prot, and in them the pages no other address
    /// space or KSM shares — so the runs feed
    /// [`crate::reclaim::plan_reclaim_ranges`] and then
    /// [`Self::swap_out_reclaim_plan`] without the executor rejecting them.
    /// `mapcount` is 1 and `expected_free_pages` equals the run length because
    /// a private anonymous page has a single mapping, so evicting it frees its
    /// frame.
    ///
    /// Aging is a rotating CLOCK / second-chance pass over the leaf accessed
    /// (A) bits
    /// (see [`crate::x86_64::paging::test_and_clear_accessed`]): a page whose A
    /// bit is set was touched since the previous scan, so it is spared and its
    /// bit cleared; only a page still cold (A clear) since the last pass becomes
    /// a candidate. Every emitted candidate is therefore in the coldest tier, so
    /// `age` is 0 and the planner orders by yield then address. Because the scan
    /// clears A bits it is NOT read-only — it mutates leaf PTEs (an approximate
    /// hint, no TLB shootdown; see the helper) — but it only reads the region
    /// table and fills a fixed stack buffer under the region lock, copying into
    /// `out` after releasing it, so it never allocates while holding that lock.
    /// A per-address-space virtual cursor resumes after the last inspected page
    /// and wraps once, avoiding repeated scans of an already-swapped prefix.
    ///
    /// `scan` narrows the pages down and bounds this call; `walk` goes on where
    /// the call before ended, and says when it has been everywhere. Pages of a
    /// cgroup that may take no more swap (`memory.swap.max`) are always left
    /// alone.
    #[cfg(target_arch = "x86_64")]
    pub fn collect_anon_reclaim_candidates_in(
        &self,
        out: &mut Vec<crate::reclaim::ReclaimRangeCandidate>,
        max_pages: usize,
        scan: crate::reclaim::AnonScan,
        walk: &mut crate::reclaim::AnonWalk,
    ) {
        use crate::reclaim::ReclaimRangeCandidate;
        if max_pages == 0 || walk.done {
            return;
        }
        // Per-call cap on distinct runs. Anonymous regions are usually
        // contiguous so a handful of runs cover them; a heavily fragmented
        // space is bounded here and revisited on kswapd's next pass. A fixed
        // buffer keeps the scan allocation-free under the region lock.
        const MAX_RUNS: usize = 64;
        let mut scratch: [Option<ReclaimRangeCandidate>; MAX_RUNS] = [None; MAX_RUNS];
        let mut n = 0usize;
        let mut collected = 0usize;
        let mut looked = 0usize;
        let mut scope = crate::memcg::SwapScope::new(scan.memcg);
        let mut tally = scan.tally();
        {
            let table = self.regions.lock();
            let cursor = table.anon_reclaim_cursor.get() & !0xFFF;
            let (first, start) = walk.at.unwrap_or((cursor, cursor));
            let next_cursor = core::cell::Cell::new(start);
            let mut scan_interval = |lo: u64, hi: u64| {
                let first_base = table
                    .by_base
                    .predecessor_or_equal(lo)
                    .filter(|(_, entry)| {
                        lo < entry.region.base.as_u64().saturating_add(entry.region.len)
                    })
                    .map_or(lo, |(base, _)| base);

                for (_, entry) in table.by_base.range(first_base, hi) {
                    let region = &entry.region;
                    if !Self::may_swap_out(region.perms) {
                        continue;
                    }
                    let rb = region.base.as_u64();
                    let explicit_end = rb.saturating_add((region.phys.len() as u64) * 4096);
                    let begin = lo.max(rb);
                    let end = hi.min(explicit_end);
                    if begin >= end {
                        continue;
                    }
                    let root = self.root;
                    let mut i = ((begin - rb) >> 12) as usize;
                    let last = ((end - rb) >> 12) as usize;
                    while let Some((next, _)) = region.phys.indexed_range(i, last).next() {
                        if looked >= scan.max_pages {
                            return true;
                        }
                        looked += 1;
                        i = next;
                        let va = rb + (i as u64) * 4096;
                        next_cursor.set(va.saturating_add(4096));
                        // Skip holes (unbacked) and pages mid-swap-transition — no
                        // agable PTE there — and the pages the swap executor
                        // keeps resident.
                        if !Self::reclaim_looks_at(&table, region, i, &scan, &mut scope) {
                            i += 1;
                            continue;
                        }
                        // CLOCK reference step: clear+read the leaf accessed bit. A
                        // warm page (A was set) is given a second chance — its bit is
                        // cleared and it is skipped this pass; only a cold page
                        // (untouched since the previous pass) starts a reclaim run.
                        tally.scanned(region.phys[i], 1);
                        // SAFETY: `root` is this space's live identity-reachable root.
                        let cold = unsafe {
                            crate::x86_64::paging::test_and_clear_accessed(root, VirtAddr::new(va))
                        };
                        if !scan.takes(region.phys[i], cold) {
                            i += 1;
                            continue;
                        }
                        // Extend a maximal cold run, ageing each page as we go.
                        let run_base = va;
                        let mut run_len = 1usize;
                        i += 1;
                        while i < last && collected + run_len < max_pages {
                            let cva = rb + (i as u64) * 4096;
                            if !Self::reclaim_looks_at(&table, region, i, &scan, &mut scope) {
                                break;
                            }
                            looked += 1;
                            tally.scanned(region.phys[i], 1);
                            next_cursor.set(cva.saturating_add(4096));
                            // SAFETY: `root` is this space's live identity-reachable root.
                            let cold = unsafe {
                                crate::x86_64::paging::test_and_clear_accessed(
                                    root,
                                    VirtAddr::new(cva),
                                )
                            };
                            if !scan.takes(region.phys[i], cold) {
                                // Warm page: its A-bit was just cleared (second
                                // chance). Consume it so the outer loop doesn't
                                // re-examine the now-cold bit and wrongly include it.
                                i += 1;
                                break;
                            }
                            run_len += 1;
                            i += 1;
                        }
                        scratch[n] = Some(ReclaimRangeCandidate {
                            address_space_root: self.root,
                            base: VirtAddr::new(run_base),
                            pages: run_len,
                            mapcount: 1,
                            expected_free_pages: run_len,
                            age: 0,
                            locked: false,
                        });
                        n += 1;
                        collected += run_len;
                        if n == MAX_RUNS || collected >= max_pages {
                            return true;
                        }
                    }
                }
                false
            };

            let mut stopped = !walk.wrapped && scan_interval(start, u64::MAX);
            if !stopped {
                let from = if walk.wrapped { start } else { 0 };
                walk.wrapped = true;
                next_cursor.set(from);
                stopped = from < first && scan_interval(from, first);
            }
            if stopped {
                if next_cursor.get() >= Self::USER_HALF_END {
                    next_cursor.set(0);
                    walk.wrapped = true;
                }
                table.anon_reclaim_cursor.set(next_cursor.get());
            }
            walk.at = Some((first, next_cursor.get()));
            walk.done = !stopped;
        }
        out.extend(scratch.iter().take(n).filter_map(|c| *c));
    }

    /// Whether reclaim may swap out pages of a mapping. Matches the eligibility of
    /// `swap_out_private_batch` exactly.
    #[cfg(target_arch = "x86_64")]
    fn may_swap_out(perms: RegionPerms) -> bool {
        !perms.contains(RegionPerms::LOCKED)
            && !perms.contains(RegionPerms::SHARED)
            && !perms.contains(RegionPerms::FILE_DEMAND)
            && perms.prot_only().0 != 0
    }

    /// Whether `scan` looks at page `index` of `region`, which has a slot for it.
    #[cfg(target_arch = "x86_64")]
    fn reclaim_looks_at(
        table: &RegionTable,
        region: &Region,
        index: usize,
        scan: &crate::reclaim::AnonScan,
        scope: &mut crate::memcg::SwapScope,
    ) -> bool {
        let phys = region.phys[index];
        let va = region.base.as_u64() + (index as u64) * 4096;
        phys.raw() != 0
            && !table.swap_pages.contains_key(&va)
            && !swap_must_keep(phys)
            && scan.covers(phys)
            && scope.takes(phys)
    }

    /// [`Self::collect_anon_reclaim_candidates_in`] for the pages at `pages`,
    /// addresses in ascending order that the reverse map gave, instead of a walk
    /// through the address space. An address with no such page any more is passed
    /// over.
    #[cfg(target_arch = "x86_64")]
    pub fn collect_anon_reclaim_candidates_at(
        &self,
        out: &mut Vec<crate::reclaim::ReclaimRangeCandidate>,
        pages: &[u64],
        scan: crate::reclaim::AnonScan,
    ) {
        /// Pages looked at under one hold of the region lock.
        const CHUNK: usize = 512;
        let mut scope = crate::memcg::SwapScope::new(scan.memcg);
        let mut tally = scan.tally();
        for chunk in pages.chunks(CHUNK) {
            // Nothing is allocated under the region lock.
            if out.try_reserve(chunk.len()).is_err() {
                return;
            }
            let table = self.regions.lock();
            for &va in chunk {
                let Some(region) = table
                    .by_base
                    .predecessor_or_equal(va)
                    .map(|(_, entry)| &entry.region)
                    .filter(|region| Self::may_swap_out(region.perms))
                else {
                    continue;
                };
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                if index >= region.phys.len()
                    || !Self::reclaim_looks_at(&table, region, index, &scan, &mut scope)
                {
                    continue;
                }
                tally.scanned(region.phys[index], 1);
                // SAFETY: `root` is this space's live identity-reachable root.
                let cold = unsafe {
                    crate::x86_64::paging::test_and_clear_accessed(self.root, VirtAddr::new(va))
                };
                if !scan.takes(region.phys[index], cold) {
                    continue;
                }
                let follows = |run: &crate::reclaim::ReclaimRangeCandidate| {
                    run.base.as_u64() + (run.pages as u64) * 4096 == va
                };
                if let Some(run) = out.last_mut().filter(|run| follows(run)) {
                    run.pages += 1;
                    run.expected_free_pages += 1;
                } else {
                    out.push(crate::reclaim::ReclaimRangeCandidate {
                        address_space_root: self.root,
                        base: VirtAddr::new(va),
                        pages: 1,
                        mapcount: 1,
                        expected_free_pages: 1,
                        age: 0,
                        locked: false,
                    });
                }
            }
        }
    }

    /// [`Self::collect_anon_reclaim_candidates_in`] for pages of any memory
    /// cgroup, looking at the whole address space if need be.
    #[cfg(target_arch = "x86_64")]
    pub fn collect_anon_reclaim_candidates(
        &self,
        out: &mut Vec<crate::reclaim::ReclaimRangeCandidate>,
        max_pages: usize,
    ) {
        self.collect_anon_reclaim_candidates_in(
            out,
            max_pages,
            crate::reclaim::AnonScan::ALL,
            &mut crate::reclaim::AnonWalk::default(),
        );
    }

    /// Whether `va` is swapped out or on its way to or from swap.
    pub fn is_page_swapping(&self, va: VirtAddr) -> bool {
        self.regions
            .lock()
            .swap_pages
            .contains_key(&(va.as_u64() & !0xFFF))
    }

    /// Swap one bounded run of private resident pages with a single backend
    /// vector operation and one TLB retirement.
    ///
    /// The region table records `Evicting` before the swap layer touches a
    /// leaf. The swap layer then commits the swap entries, completes the TLB
    /// shootdown and only then writes the frames to the backend, so no store
    /// can land in a victim after its snapshot (Linux `shrink_folio_list`:
    /// unmap, flush, `pageout`). A fault in that window sees `Evicting` and
    /// waits for the batch. After a successful write the swap layer calls
    /// back before any frame is freed, allowing this method to clear
    /// authoritative `Region::phys` ownership and publish `Swapped`
    /// atomically under the region lock; a failed write restores every leaf
    /// and the records are dropped. Shared, file-backed, locked, lazy, and
    /// already-transitioning pages are rejected, and nothing is swapped out
    /// (`Ok(0)`) while swap is quiesced for a VMA operation (see `vma_lock`).
    ///
    /// Some pages of the run are skipped and stay resident with their leaves;
    /// the count returned excludes them:
    /// - a page pinned for device or kernel access, whether the pin predates
    ///   the batch or arrives before its publication (Linux
    ///   `folio_maybe_dma_pinned`);
    /// - a page that a pin or a kernel write (`access_remote`) reached while
    ///   it was `Evicting`, even if the pin is already gone;
    /// - a page whose frame another address space still maps after a fork:
    ///   evicting it here would free nothing;
    /// - a page that KSM merged, which goes for all who have it at once;
    /// - a page whose leaf does not map its frame (yet);
    /// - the end of the run, if swap space is too fragmented to hold it all.
    ///
    /// # Safety
    ///
    /// `self.root` must be a live identity-reachable root and every selected
    /// page must remain owned by this address space for the transaction. The
    /// internal transition records enforce the latter against VMA operations.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn swap_out_private_batch(
        &self,
        base: VirtAddr,
        pages: usize,
    ) -> Result<usize, crate::swap::SwapError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.swap_out_counted_batch(base, pages, None) }
    }

    /// [`Self::swap_out_private_batch`] for a pass of reclaim whose pages `tally`
    /// counts.
    ///
    /// # Safety
    ///
    /// As there.
    #[cfg(target_arch = "x86_64")]
    unsafe fn swap_out_counted_batch(
        &self,
        base: VirtAddr,
        pages: usize,
        tally: Option<&mut crate::vmstat::ReclaimTally>,
    ) -> Result<usize, crate::swap::SwapError> {
        use crate::swap::{SwapError, SwapVictim};

        if pages == 0 || pages > crate::swap::swap_batch_pages() || base.as_u64() & 0xfff != 0 {
            return Err(SwapError::InvalidBatch);
        }
        // Held until every record below is settled.
        let Some(_transition) = self.vma_transaction.begin_swap_transition() else {
            return Ok(0);
        };
        let mut victims = Vec::with_capacity(pages);
        {
            let mut table = self.regions.lock();
            for page in 0..pages {
                let offset = (page as u64)
                    .checked_mul(4096)
                    .ok_or(SwapError::InvalidBatch)?;
                let va = base
                    .as_u64()
                    .checked_add(offset)
                    .ok_or(SwapError::InvalidBatch)?;
                if table.swap_pages.contains_key(&va) {
                    return Err(SwapError::InvalidBatch);
                }
                let region = table.containing(va).ok_or(SwapError::MapFailed)?;
                if region.perms.contains(RegionPerms::LOCKED)
                    || region.perms.contains(RegionPerms::SHARED)
                    || region.perms.contains(RegionPerms::FILE_DEMAND)
                    || region.perms.prot_only().0 == 0
                {
                    return Err(SwapError::InvalidBatch);
                }
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                let phys = *region.phys.get(index).ok_or(SwapError::MapFailed)?;
                if phys.raw() == 0 {
                    return Err(SwapError::InvalidBatch);
                }
                // Linux shrink_folio_list: a folio_maybe_dma_pinned folio is
                // kept resident (`keep_locked`) and the rest of the batch
                // proceeds. A pinned frame's later device writes would never
                // reach the swapped copy. Pins are taken under this lock, so
                // the test is exact here; a pin that arrives while the batch
                // is in flight marks the record below `refused`. A frame that
                // fork or KSM shares is skipped the same way; it cannot
                // become shared during the batch, which excludes both.
                if swap_must_keep(phys) {
                    continue;
                }
                // A write fault that just gave the page a private copy has
                // not installed its leaf yet (`remap_page`). From the record
                // below on, only this batch changes the leaf.
                // SAFETY: the region lock keeps this live root's tables.
                if unsafe { crate::x86_64::paging::translate(self.root, VirtAddr::new(va)) }
                    != Some(phys)
                {
                    continue;
                }
                victims.push((
                    SwapVictim {
                        pml4_phys: self.root,
                        virt: VirtAddr::new(va),
                    },
                    phys,
                ));
            }
            for (victim, phys) in &victims {
                table.swap_pages.insert(
                    victim.virt.as_u64(),
                    SwapPageState::Evicting {
                        phys: *phys,
                        refused: false,
                    },
                );
            }
        }
        if victims.is_empty() {
            return Ok(0);
        }

        let bare_victims: Vec<SwapVictim> = victims.iter().map(|(victim, _)| *victim).collect();
        // SAFETY: the transition table above pins metadata ownership. The
        // callback clears it before the swap primitive frees any frame.
        let result = unsafe {
            crate::swap::swap_out_batch_owned(
                &bare_victims,
                Some(self.translation_tag()),
                |resolved, keep| {
                    let mut table = self.regions.lock();
                    // Linux try_to_unmap_one backs off after the PTE is
                    // cleared when folio_try_share_anon_rmap_pte finds a DMA
                    // pin. A pin is taken under this lock from the Region
                    // slot, which still names the frame while it is Evicting,
                    // so this is the last point one can arrive; after the
                    // slot is cleared below no pin can reach the frame. The
                    // backend snapshot was taken before this point, so a
                    // victim that a pin or a kernel write reached at any time
                    // since its selection is kept too (`refused`), even if
                    // that pin is already gone. A refused victim keeps its
                    // slot, rmap owner and frame, and the swap layer restores
                    // its leaf.
                    for ((victim, phys), keep) in resolved.iter().zip(keep.iter_mut()) {
                        let reached = matches!(
                            table.swap_pages.get(&victim.virt.as_u64()),
                            Some(SwapPageState::Evicting { refused: true, .. })
                        );
                        *keep = reached || crate::frame::cow::is_pinned(*phys);
                    }
                    let swapped = || {
                        resolved
                            .iter()
                            .zip(keep.iter())
                            .filter(|(_, keep)| !**keep)
                            .map(|((victim, _), _)| victim.virt.as_u64())
                    };
                    // Before the slots are cleared below and before the swap
                    // primitive frees any victim frame.
                    if let (Some(lo), Some(hi)) = (swapped().min(), swapped().max()) {
                        self.notify_invalidate(
                            lo,
                            hi.saturating_add(4096),
                            crate::mmu_notifier::MmuNotifierEvent::Clear,
                        );
                    }
                    // Evicted to swap → no longer resident here; drop their
                    // rmaps as one batch (one shard lock per touched shard
                    // instead of one per victim) once every victim's slot
                    // is cleared and marked Swapped. The regions lock is
                    // held across the whole callback and the swap primitive
                    // frees no frame until the callback returns, so the
                    // deferred removal is invisible to every other path.
                    // Best-effort: if the batch vector cannot be allocated,
                    // fall back to the per-victim remove.
                    let mut rmap_batch = Vec::new();
                    let batched = rmap_batch.try_reserve_exact(resolved.len()).is_ok();
                    for ((victim, phys), _) in
                        resolved.iter().zip(keep.iter()).filter(|(_, keep)| !**keep)
                    {
                        let va = victim.virt.as_u64();
                        assert_eq!(
                            table.swap_pages.get(&va),
                            Some(&SwapPageState::Evicting {
                                phys: *phys,
                                refused: false,
                            }),
                            "swap ownership transition changed before publication"
                        );
                        {
                            let region = table
                                .containing_backing_mut(va)
                                .expect("swap victim region disappeared during transaction");
                            let index = ((va - region.base.as_u64()) >> 12) as usize;
                            assert_eq!(region.phys[index], *phys);
                            region.store_backing(index, PhysAddr::new(0));
                        }
                        // Swapped out: one fewer resident page (in-place
                        // backing write, invisible to the insert/remove
                        // accounting primitives).
                        table.acct.note_peak();
                        table.acct.resident_pages = table.acct.resident_pages.saturating_sub(1);
                        if batched {
                            rmap_batch.push((*phys, self.root, VirtAddr::new(va)));
                        } else {
                            crate::rmap::remove(*phys, self.root, VirtAddr::new(va));
                        }
                        table.swap_pages.insert(va, SwapPageState::Swapped);
                    }
                    if batched {
                        crate::rmap::remove_batch(&rmap_batch);
                    }
                    if let Some(tally) = tally {
                        for ((_, phys), _) in
                            resolved.iter().zip(keep.iter()).filter(|(_, keep)| !**keep)
                        {
                            tally.stolen(*phys, 1);
                        }
                    }
                },
            )
        };

        // Remove the records of an aborted transaction (including a failed
        // backend write, whose leaves are already restored), of a refused
        // victim, or of a backed page whose leaf was already absent and
        // therefore was skipped.
        let mut table = self.regions.lock();
        for (victim, phys) in victims {
            if matches!(
                table.swap_pages.get(&victim.virt.as_u64()),
                Some(SwapPageState::Evicting { phys: held, .. }) if *held == phys
            ) {
                table.swap_pages.remove(&victim.virt.as_u64());
            }
        }
        result
    }

    /// Execute this address space's selected PSS reclaim ranges with live VMA
    /// ownership integration and explicit partial progress.
    ///
    /// Large ranges are split at the runtime swap batch ceiling. A plan that
    /// names another root, shared/COW/locked backing, or malformed metadata
    /// stops at the first such submission and reports the pages already
    /// completed; earlier batches remain valid swap entries. The pages count for
    /// the pass of `ctx`.
    ///
    /// # Safety
    ///
    /// `self.root` must remain a live identity-reachable root for the pass.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn swap_out_reclaim_plan(
        &self,
        plan: &crate::reclaim::ReclaimBatchPlan,
        ctx: &crate::reclaim::ReclaimCtx,
    ) -> crate::swap::SwapBatchReport {
        let mut tally = crate::vmstat::ReclaimTally::new(ctx, false);
        let mut report = crate::swap::SwapBatchReport {
            planned_pages: plan
                .ranges
                .iter()
                .fold(0usize, |sum, range| sum.saturating_add(range.pages)),
            ..crate::swap::SwapBatchReport::default()
        };
        let batch_pages = crate::swap::swap_batch_pages();
        for range in &plan.ranges {
            if range.address_space_root != self.root {
                report.error = Some(crate::swap::SwapError::InvalidBatch);
                return report;
            }
            let mut offset = 0usize;
            while offset < range.pages {
                let pages = (range.pages - offset).min(batch_pages);
                let byte_offset = match (offset as u64).checked_mul(4096) {
                    Some(offset) => offset,
                    None => {
                        report.error = Some(crate::swap::SwapError::InvalidBatch);
                        return report;
                    }
                };
                let base = match range.base.as_u64().checked_add(byte_offset) {
                    Some(base) => VirtAddr::new(base),
                    None => {
                        report.error = Some(crate::swap::SwapError::InvalidBatch);
                        return report;
                    }
                };
                report.attempted_pages = report.attempted_pages.saturating_add(pages);
                report.submissions = report.submissions.saturating_add(1);
                // SAFETY: forwarded live-root contract; the callee validates
                // and transactionally pins every Region backing slot.
                match unsafe { self.swap_out_counted_batch(base, pages, Some(&mut tally)) } {
                    Ok(done) => report.swapped_pages = report.swapped_pages.saturating_add(done),
                    Err(error) => {
                        report.error = Some(error);
                        return report;
                    }
                }
                offset += pages;
            }
        }
        report
    }

    /// Demand-paging entry point — called from the user-mode #PF
    /// handler when CR2 (x86_64) / FAR_EL1 (aarch64) lands inside
    /// a known region whose `phys[i]` is the zero sentinel
    /// (lazy-allocated). Allocates a fresh zeroed frame, records
    /// it in the region's `phys` slot, and installs the leaf PTE
    /// with the region's perms.
    ///
    /// In a [`RegionPerms::FILE_DEMAND`] region the frame comes from the
    /// backing file instead — see [`install_file_fault_hook`] — and the
    /// region does not own it.
    ///
    /// Returns `Ok(())` on a successful page-in (caller resumes
    /// the faulting instruction). Returns `Unmapped` if no
    /// region contains `vaddr` (genuine SEGV — caller falls
    /// through to its panic / signal path), which is also how a
    /// file that refuses the fault surfaces. Returns
    /// `AlignmentMismatch` if the slot was already backed
    /// (spurious fault — usually a TLB shootdown race; safe to
    /// retry from the trap). Anonymous allocation refused by the protected
    /// user reserve returns `ReclaimPressure` after its ticket is cancelled;
    /// the frame fault path may park and retry it once.
    ///
    /// # Safety
    /// - Identity-map of low 4 GiB must be live (used to zero
    ///   the fresh frame and walk the page tables).
    /// - `self.root` must be a valid page-table root for the AS currently
    ///   active on this CPU (the normal fault path), or for a ptrace-stopped
    ///   tracee which cannot execute concurrently with this operation.
    /// - Frame allocator must be initialised.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn demand_alloc_page(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.demand_page_in(vaddr, false, false, 0) }
    }

    /// The fault-serving twin of [`Self::demand_alloc_page`]: identical,
    /// except the faulting task's id is carried through so the resolution
    /// can be counted as a minor or major fault for that task (see
    /// `demand_page_in`'s `fault_task`). Used only by the trap paths, via
    /// `frame::reclaim_wait::try_demand_page`; every other caller (mlock,
    /// GUP, tests) is not a fault and keeps the unattributed entry point.
    /// `write`: the access was a store.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn demand_alloc_page_for_fault(
        &self,
        vaddr: VirtAddr,
        write: bool,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        let served = unsafe { self.demand_page_in(vaddr, false, write, fault_task) };
        self.or_huge_page(served, vaddr, write)
    }

    /// The answer to a fault at `vaddr`, `served` but for a huge page that the program may
    /// read, or with `write` write to. A hugetlb mapping has all of its pages, so the access
    /// met one whose leaf was being changed or replaced. That is over once the lock is free,
    /// and the access is made again.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn or_huge_page(
        &self,
        served: Result<(), AddressSpaceError>,
        vaddr: VirtAddr,
        write: bool,
    ) -> Result<(), AddressSpaceError> {
        if served != Err(AddressSpaceError::Unmapped) {
            return served;
        }
        let needed = if write {
            RegionPerms::WRITE
        } else {
            RegionPerms::READ
        };
        let huge = self.huge_regions.lock();
        let there = huge.iter().any(|region| {
            region.perms.contains(needed)
                && vaddr.as_u64().wrapping_sub(region.base.as_u64()) < region.len
        });
        if there {
            Ok(())
        } else {
            served
        }
    }

    /// Count a fault that was resolved. `task` is 0 if the kernel fills the
    /// page for itself (mlock, GUP, remote access).
    #[inline]
    fn note_fault(task: u64, major: bool) {
        narf_lib::kstat::account_fault(task, major);
    }

    /// A page that was there already, and missed only its leaf.
    #[inline]
    fn note_repair(task: u64) {
        // The kernel would have found it, and not faulted.
        if task != 0 {
            Self::note_fault(task, false);
        }
    }

    /// The body of [`Self::demand_alloc_page`]. `force` is Linux's
    /// `FOLL_FORCE` for a remote access (`access_remote_vm`): it also backs a
    /// page of a `PROT_NONE` VMA. Such a page receives its frame but NO leaf
    /// — a present user leaf would make it accessible to the owner, which
    /// `PROT_NONE` forbids — exactly as `mprotect(PROT_NONE)` leaves resident
    /// pages backed but unmapped.
    ///
    /// `write`: the page is needed for a store. One that comes back from swap is then
    /// this mapping's alone, if there is memory for a copy; else the store faults again.
    /// Without it a page that nobody else needs is writable too, though its slot is kept.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn demand_page_in(
        &self,
        vaddr: VirtAddr,
        force: bool,
        write: bool,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_4kb_demand, MapError};
        let v = vaddr.as_u64() & !0xFFFu64;
        // Swap faults are resolved before anonymous/file demand allocation.
        let mut wait = vma_lock::SwapWait::new(&self.vma_transaction);
        let claim = loop {
            loop {
                match self.claim_swap_in(v, force, write, None)? {
                    SwapInClaim::Resident => break,
                    // Wait here rather than by retrying the access: a fault of
                    // the kernel's own access has interrupts masked, and the
                    // batch or VMA operation it waits for may need this CPU.
                    SwapInClaim::Busy if wait.pause() => {}
                    // Not a task, or one that may not sleep: the owner of the
                    // batch may need this very CPU, so do not wait for ever.
                    // The access fails, as Linux's does with page faults
                    // disabled.
                    SwapInClaim::Busy if wait.gave_up() => return Err(AddressSpaceError::InSwap),
                    SwapInClaim::Busy => {}
                    SwapInClaim::Batch(batch) => {
                        // SAFETY: forwarded caller contract.
                        let served = unsafe { self.serve_swap_fault(v, batch, write, fault_task) };
                        match served {
                            // The swap cache has another page for it by now: look anew.
                            // Who is no task has waited for as long as it may.
                            Err(AddressSpaceError::InSwap) if wait.pause() => {}
                            served => return served,
                        }
                    }
                }
            }
            let claim = self.claim_demand_page_mode(v, force, |phys, perms| {
                // A forced remote access to a backed PROT_NONE page needs the
                // frame, never a leaf (see `demand_page_in`).
                if perms.prot_only().0 == 0 {
                    return Ok(());
                }
                // Already backed, yet this CPU took a not-present #PF for it.
                // There are two causes, distinguished by `map_4kb_demand`'s result
                // in a single root-locked walk:
                //
                // (a) AlreadyMapped — a peer CPU demand-faulted this page
                //     and, installing its leaf, allocated a fresh
                //     intermediate page-table page; THIS CPU's paging-
                //     structure cache still holds the pre-fault "not
                //     present" intermediate entry (x86 issues no shootdown
                //     for a not-present→present transition). INVLPG flushes
                //     this CPU's TLB + walk caches; the retry re-walks and
                //     observes the present PTE. (Before this branch existed
                //     the spurious fault fell through to try_grow_stack →
                //     fatal — the SMP-only mallocng heap crash.)
                //
                // (b) Ok — the bookkeeping says "backed" but the
                //     page table genuinely has no entry. Reachable when a
                //     racing VMA op strips the leaf after this region (or a
                //     replacement mapping) was registered — e.g. the
                //     map_region→materialize gap in sys_mmap, or a sibling
                //     thread's munmap/MAP_FIXED overlapping teardown.
                //     Blindly returning Ok here (the old shape) made the
                //     faulting instruction retry against a still-absent PTE
                //     forever: an unkillable, silent infinite-#PF loop —
                //     the stress-ng --vma SMP wedge. Self-heal instead:
                //     install the leaf for the frame the region owns.
                let va = VirtAddr::new(v);
                // HUNT: the self-heal is about to install a leaf + rmap owner for
                // region.phys[idx]. If that frame has already been returned to the
                // buddy, this is the stale-backing use-after-free. Panic and name
                // the op that leaked it (freed the frame without clearing phys[idx]).
                #[cfg(feature = "frame-alloc-audit")]
                if let Some((allocated, (pf, pl), (af, al))) = crate::buddy::frame_audit_state(phys)
                {
                    if !allocated {
                        panic!(
                            "demand self-heal about to re-map FREED phys {:?} at va={:#x} \
                         (root={:#x}): stale phys[idx]. leaked-free @ {}:{}; last-alloc @ {}:{}",
                            phys,
                            v,
                            self.root.raw(),
                            pf,
                            pl,
                            af,
                            al
                        );
                    }
                }
                let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
                // SAFETY: identity map + AS live (active CR3's #PF handler);
                // `phys` is the frame this region owns for the page, and this is
                // the repair-capable user not-present fault path required by
                // `map_4kb_demand`.
                match unsafe { map_4kb_demand(self.root, va, phys, flags) } {
                    Ok(()) => {
                        // A leaf a PROT_NONE re-protect or a device revocation
                        // left absent may still have its owner: add it once.
                        if !crate::rmap::contains_owner(phys, self.root, va) {
                            crate::rmap::add(phys, self.root, va);
                            self.mark_if_locked(perms, phys, v);
                        }
                        Ok(())
                    }
                    Err(MapError::AlreadyMapped) => {
                        // SAFETY: INVLPG is always safe; `v` is the page-aligned
                        // faulting VA whose leaf PTE this AS owns.
                        unsafe {
                            crate::x86_64::paging::invlpg(va);
                        }
                        Ok(())
                    }
                    Err(error) => Err(demand_map_error(error)),
                }
            })?;
            if claim != DemandPageClaim::InSwap {
                break claim;
            }
        };
        drop(wait);
        if let DemandPageClaim::Revoked(phys) = claim {
            // A device-revoked page refaults without I/O: a minor fault.
            let result = device_revoke::await_refault(phys);
            if result.is_ok() {
                Self::note_fault(fault_task, false);
            }
            return result;
        }
        if let DemandPageClaim::InProgress(ticket) = claim {
            demand_wait::wait(self, v, ticket)?;
            // `FAULT_FLAG_TRIED`: a fault that waited for a file page to be
            // read is a major one, whoever read it.
            let file = self
                .regions
                .lock()
                .containing(v)
                .is_some_and(|region| region.perms.contains(RegionPerms::FILE_DEMAND));
            Self::note_fault(fault_task, file);
            return Ok(());
        }
        let DemandPageClaim::Owner {
            ticket,
            file_backed,
            externally_owned,
            external_refs,
        } = claim
        else {
            Self::note_repair(fault_task);
            return Ok(());
        };

        // The ticket, not the region lock, excludes a duplicate slow path for
        // this page. Other pages in the same CLONE_VM address space can now
        // allocate/zero or enter their backing file in parallel.
        let phys = if file_backed {
            match file_fault_frame(self.identity(), v) {
                Ok(phys) => PhysAddr::new(phys),
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(file_fault_error(self.identity(), v, error));
                }
            }
        } else {
            let allocated = if fault_task == 0 {
                crate::mempolicy::alloc_filled_frame(self.identity(), v)
            } else {
                // The fault published the policy.
                crate::mempolicy::alloc_frame_policied(crate::frame::local_node())
            };
            let frame = match allocated {
                Ok(frame) => frame,
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(anonymous_demand_alloc_error(error));
                }
            };
            let phys = frame.start_address();
            // SAFETY: identity-mapped DMA-equivalent; the frame is exclusively
            // owned by this ticket until finish_demand_page publishes it.
            unsafe {
                core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096);
            }
            phys
        };

        // Rmap publication is part of the leaf/backing transaction below and
        // therefore cannot allocate after the PTE becomes visible. Prepare the
        // hash row (and, for an existing alias, its owner slot) while this fault
        // still owns `phys` exclusively. A fresh frame remains inline: the
        // reservation allocates only when the shard table itself must grow.
        if crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
            self.cancel_demand_page(v, ticket);
            if file_backed && external_refs {
                release_shared_phys(phys);
            } else if !file_backed || !externally_owned {
                crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
            }
            return Err(AddressSpaceError::AllocationFailed);
        }

        let published = match self.finish_demand_page(v, ticket, phys, |phys, perms| {
            if perms.prot_only().0 == 0 {
                // Forced PROT_NONE backing: frame only (see `demand_page_in`).
                return Ok(());
            }
            let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
            // SAFETY: finish_demand_page holds the authoritative region lock;
            // `phys` has just become this page's backing and the root is live.
            match unsafe { map_4kb_demand(self.root, VirtAddr::new(v), phys, flags) } {
                Ok(()) => Ok(()),
                Err(error) => Err(demand_map_error(error)),
            }
        }) {
            Ok(published) => published,
            Err(error) => {
                crate::rmap::release_reserved_owner_slots(phys, 1);
                if file_backed && external_refs {
                    release_shared_phys(phys);
                } else if !file_backed || !externally_owned {
                    crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
                }
                return Err(error);
            }
        };
        if published {
            // The fresh frame, leaf, and reverse map were published together
            // by finish_demand_page while the region lock was held.
        } else {
            // The ticket was cancelled before publication, so ownership never
            // left this fault path. Registry-backed files supply an alias
            // reference balanced through the shared release hook. A plain
            // SHARED file keeps the frame in its VMA-owned backing object.
            crate::rmap::release_reserved_owner_slots(phys, 1);
            if file_backed && external_refs {
                release_shared_phys(phys);
            } else if !file_backed || !externally_owned {
                crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
            }
        }
        if published && !file_backed {
            // An anonymous page is a fresh zeroed frame: a minor fault,
            // counted once the leaf is published (the fault healed).
            // File-backed fills count at their fill decision inside
            // `demand_frame_inner` instead.
            Self::note_fault(fault_task, false);
        }
        Ok(())
    }

    /// Bulk demand paging: claim, fill, and install every claimable page
    /// of `[vaddr, vaddr + pages * 4096)` as **one operation**, returning
    /// how many pages were installed.
    ///
    /// The batch contract, against [`Self::demand_alloc_page`]'s
    /// all-or-nothing single page:
    ///
    /// - The range is worked off [`DEMAND_BATCH_PAGES`] at a time, whatever its
    ///   length. The claim set of each part is taken atomically
    ///   ([`Self::claim_demand_range`]): one region-lock acquisition reserves a ticket for every page a
    ///   single fault would own, and skips the rest. The range is an
    ///   arbitrary contiguous VA span — it may cross regions, run past
    ///   the end of every region, or cover the page whose fault triggered
    ///   it (that page's own ticket is held by its fault, so it is
    ///   skipped and finished by the fault itself).
    /// - Fill sources differ, the batch shape does not: a
    ///   `FILE_DEMAND` page is filled by the batch file hook
    ///   ([`install_file_batch_fault_hook`]) — one call per contiguous
    ///   claimed run — and any other page is a demand-zero frame from
    ///   the allocator, zeroed while the batch owns it. Neither fill
    ///   runs under the address-space lock.
    /// - Publication is not new machinery: every filled page goes
    ///   through the same `finish_demand_page` transaction, rmap
    ///   reservation, and release idioms as a single fault, so a
    ///   batch-installed page is indistinguishable from a faulted one.
    /// - Advisory throughout: the batch reports a count, never an
    ///   error. A page that cannot be claimed, filled, or published is
    ///   skipped and faults later through the unchanged single-page
    ///   path, which keeps its fatal semantics — that split is the
    ///   contract, and it is why this entry point must never be used to
    ///   serve the faulting page itself.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`]: the batch installs real leaves,
    /// so `self.root` must be the root live on this CPU (the normal
    /// fault path) or a ptrace-stopped tracee's.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn demand_alloc_range(&self, vaddr: VirtAddr, pages: u64) -> usize {
        use crate::x86_64::paging::map_4kb_demand;
        // SAFETY: forwarded caller contract.
        unsafe {
            self.demand_range_in(vaddr.as_u64() & !0xFFF, pages, |phys, perms, va| {
                if perms.prot_only().0 == 0 {
                    // Unreachable (the batch never claims a PROT_NONE
                    // page); kept so the installer is total, as in
                    // demand_page_in's finish closure.
                    return Ok(());
                }
                let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
                // SAFETY: identity map + AS live (the demand_alloc_range
                // contract); `phys` is the frame this claim owns. The
                // enclosing unsafe block covers this closure body, which
                // is defined inside it.
                match map_4kb_demand(self.root, VirtAddr::new(va), phys, flags) {
                    Ok(()) => Ok(()),
                    Err(error) => Err(demand_map_error(error)),
                }
            })
        }
    }

    /// [`Self::demand_alloc_range`] in parts of [`DEMAND_BATCH_PAGES`], with the
    /// per-arch leaf installer as `install`.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_range`].
    unsafe fn demand_range_in(
        &self,
        first: u64,
        pages: u64,
        install: impl Fn(PhysAddr, RegionPerms, u64) -> Result<(), AddressSpaceError>,
    ) -> usize {
        let mut installed = 0;
        let mut done = 0;
        while done < pages {
            let part = (pages - done).min(DEMAND_BATCH_PAGES);
            let Some(at) = first.checked_add(done * 4096) else {
                break;
            };
            // SAFETY: forwarded caller contract.
            installed += unsafe { self.demand_batch_in(at, part, &install) };
            done += part;
        }
        installed
    }

    /// One part of [`Self::demand_alloc_range`]: everything but
    /// the per-arch leaf installer, which arrives as `install` and is
    /// invoked by `finish_demand_page` under the region lock exactly as
    /// in the single-fault twins.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_range`].
    unsafe fn demand_batch_in(
        &self,
        first: u64,
        pages: u64,
        install: &impl Fn(PhysAddr, RegionPerms, u64) -> Result<(), AddressSpaceError>,
    ) -> usize {
        let release = |claim: &DemandRangeClaim, phys: PhysAddr| {
            // The single fault's release rule: a shared file hook frame
            // balances through the shared release hook; every other
            // frame is the caller's to free.
            if claim.file_backed && claim.externally_owned {
                release_shared_phys(phys);
            } else {
                crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
            }
        };
        let claimed = self.claim_demand_range(first, pages);
        if claimed.is_empty() {
            return 0;
        }
        // Fill phase. No address-space lock is held anywhere in it: the
        // tickets, not the lock, exclude duplicate slow paths, exactly
        // as a single fault's fill runs outside the lock.
        let mut frames: Vec<Option<PhysAddr>> = Vec::new();
        if frames.try_reserve_exact(claimed.len()).is_err() {
            for claim in &claimed {
                self.cancel_demand_page(claim.v, claim.ticket);
            }
            return 0;
        }
        frames.resize(claimed.len(), None);
        let mut index = 0;
        while index < claimed.len() {
            if !claimed[index].file_backed {
                // Demand-zero fill source: a fresh frame, zeroed while
                // this batch owns it exclusively — the anonymous half
                // of demand_page_in, per page.
                if let Ok(frame) =
                    crate::mempolicy::alloc_demand_frame(self.identity(), claimed[index].v)
                {
                    let phys = frame.start_address();
                    // SAFETY: the frame is exclusively owned by this
                    // claim until finish_demand_page publishes it, and
                    // is reachable through the kernel RAM map.
                    unsafe {
                        core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096);
                    }
                    frames[index] = Some(phys);
                }
                index += 1;
                continue;
            }
            // File fill source: one batch-hook call per contiguous
            // claimed run, so the hook sees the run as one fill.
            let run_start = index;
            let mut run_end = index + 1;
            while run_end < claimed.len()
                && claimed[run_end].file_backed
                && claimed[run_end].v == claimed[run_end - 1].v.saturating_add(4096)
            {
                run_end += 1;
            }
            let mut supplied = Vec::new();
            if supplied.try_reserve_exact(run_end - run_start).is_ok() {
                supplied.resize(run_end - run_start, 0u64);
                file_fault_frames_batch(self.identity(), claimed[run_start].v, &mut supplied);
                for (slot, phys) in supplied.iter().enumerate() {
                    // A zero or misaligned answer is a per-page refusal,
                    // under the same rule file_fault_frame applies to
                    // the single hook.
                    if *phys != 0 && phys & 0xFFF == 0 {
                        frames[run_start + slot] = Some(PhysAddr::new(*phys));
                    }
                }
            }
            index = run_end;
        }
        // A page without a frame was refused and is nobody's to finish. Give
        // its claim back, or every later fault on it waits for this one.
        if frames.iter().any(Option::is_none) {
            let mut regions = self.regions.lock();
            for (claim, frame) in claimed.iter().zip(&frames) {
                if frame.is_none() && regions.demand_pages.get(claim.v) == Some(claim.ticket) {
                    regions.demand_pages.remove(claim.v);
                }
            }
        }
        // Publish phase, chunked: validate + install + publish one
        // 64-page chunk per region-lock hold, instead of one
        // `finish_demand_page` (one region-lock hold, one pt-lock hold,
        // one full 4-level walk) per page. The batched installer puts
        // the chunk's leaves in with one scatter call — one pt-lock hold
        // and one shared upper-level walk — and the slot write, resident
        // accounting, rmap registration, and ticket retirement for the
        // installed pages happen in the same hold, so an overlapping
        // unmap cannot free a frame between its leaf install and its
        // rmap registration: the same transaction `finish_demand_page`
        // performs per page. Every failure is final only for its page.
        // The rmap preparation for the whole range runs first as one
        // batch — one lock hold per touched shard instead of one per
        // page — and leaves no reservation behind if it fails, so the
        // loop below falls back to the single-page preparation for
        // every page. A chunk whose batched install reports nothing
        // installed, and pages the scatter call did not reach, fall
        // back to the per-page loop below, which is the old publish
        // loop restricted to those pages.
        let mut filled = Vec::new();
        let batch_prepared = if filled
            .try_reserve_exact(frames.iter().filter(|frame| frame.is_some()).count())
            .is_ok()
        {
            filled.extend(frames.iter().flatten().copied());
            crate::rmap::try_prepare_owner_slots_multi(&filled).is_ok()
        } else {
            false
        };
        const PUBLISH_CHUNK_PAGES: u64 = 64;
        let mut installed = 0usize;
        let mut cursor = 0usize;
        while cursor < claimed.len() {
            let chunk_base = claimed[cursor].v;
            let mut end = cursor + 1;
            while end < claimed.len() && claimed[end].v - chunk_base < PUBLISH_CHUNK_PAGES * 4096 {
                end += 1;
            }
            let chunk = &claimed[cursor..end];
            let chunk_frames = &mut frames[cursor..end];

            // Step 0 — per-page rmap preparation when the whole-range
            // batch prep failed (today's fallback, unchanged): a page
            // whose slot cannot be prepared is cancelled now and never
            // reaches the installer. Runs without the region lock,
            // exactly as the old loop did.
            for (claim, frame) in chunk.iter().zip(chunk_frames.iter_mut()) {
                let Some(phys) = *frame else { continue };
                if !batch_prepared && crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
                    self.cancel_demand_page(claim.v, claim.ticket);
                    release(claim, phys);
                    *frame = None;
                }
            }

            // Steps 1–3 run under one region-lock hold per chunk.
            // `pending` records pages step 1 cancelled: (chunk position,
            // frame, whether this batch still owns the ticket and must
            // retire it — false when the ticket is already gone).
            // `scalar` records chunk positions the per-page loop below
            // must still finish: the whole chunk when the batched
            // install reports nothing installed, or only the pages the
            // scatter call did not reach or was not given. `to_release` records frames
            // the caller releases after the hold, exactly as the old
            // loop did.
            let mut pending: Vec<(usize, PhysAddr, bool)> = Vec::new();
            let mut scalar: Vec<usize> = Vec::new();
            let mut to_release: Vec<(usize, PhysAddr)> = Vec::new();
            if pending.try_reserve_exact(chunk.len()).is_err()
                || scalar.try_reserve_exact(chunk.len()).is_err()
                || to_release.try_reserve_exact(chunk.len()).is_err()
            {
                // Bookkeeping allocation failed before anything was
                // installed: run the whole chunk through the per-page
                // loop below.
                scalar.extend(0..chunk.len());
            } else {
                let mut regions = self.regions.lock();
                // Step 1 — validate + capture: ticket still ours, region
                // and slot still present, slot still zero. Capture the
                // perms and a raw pointer to the slot for step 3; the
                // pointer stays valid for the rest of this hold, because
                // every RegionTable mutation requires this lock and the
                // scatter install does not touch the region table.
                let mut pages: Vec<(u64, PhysAddr, RegionPerms)> = Vec::new();
                let mut slots: Vec<*mut PhysAddr> = Vec::new();
                let mut positions: Vec<usize> = Vec::new();
                if pages.try_reserve_exact(chunk.len()).is_err()
                    || slots.try_reserve_exact(chunk.len()).is_err()
                    || positions.try_reserve_exact(chunk.len()).is_err()
                {
                    // As above: nothing installed yet, per-page loop.
                    scalar.extend(0..chunk.len());
                } else {
                    for (pos, (claim, frame)) in chunk.iter().zip(chunk_frames.iter()).enumerate() {
                        let Some(phys) = *frame else { continue };
                        if regions.demand_pages.get(claim.v) != Some(claim.ticket) {
                            // Ticket already gone (concurrent cancel): it
                            // is not ours to retire; the frame still is.
                            pending.push((pos, phys, false));
                            continue;
                        }
                        match regions.containing_backing_mut(claim.v) {
                            None => pending.push((pos, phys, true)),
                            Some(region) => {
                                let index = ((claim.v - region.base.as_u64()) >> 12) as usize;
                                match region.phys.get_mut(index) {
                                    None => pending.push((pos, phys, true)),
                                    Some(slot) => {
                                        if slot.raw() != 0 {
                                            pending.push((pos, phys, true));
                                        } else if region.perms.contains(RegionPerms::SHARED)
                                            && device_revoke::is_revoked(phys)
                                        {
                                            // It gets no leaf now: see
                                            // `finish_demand_page`.
                                            scalar.push(pos);
                                        } else {
                                            // SAFETY: the borrow ends
                                            // here; only the raw pointer
                                            // (valid for this hold, see
                                            // above) and the Copy perms
                                            // escape it.
                                            slots.push(slot as *mut PhysAddr);
                                            pages.push((claim.v, phys, region.perms));
                                            positions.push(pos);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Step 2 — one scatter install for the chunk.
                    match install_demand_range(self.root, &pages) {
                        Ok(outcomes) => {
                            // Step 3 — publish installed pages; record
                            // the rest for the scalar loop; retire
                            // cancelled tickets.
                            for (i, &pos) in positions.iter().enumerate() {
                                let (va, phys, perms) = pages[i];
                                if outcomes[i] {
                                    // SAFETY: slot validated above under
                                    // this same hold; no other writer can
                                    // run while it is live, so the slot
                                    // is still zero.
                                    unsafe {
                                        *slots[i] = phys;
                                    }
                                    regions.acct.add_resident(perms, 1);
                                    crate::rmap::add_reserved(phys, self.root, VirtAddr::new(va));
                                    self.mark_if_locked(perms, phys, va);
                                    regions.demand_pages.remove(va);
                                    installed += 1;
                                } else {
                                    scalar.push(pos);
                                }
                            }
                            for (pos, phys, retire) in pending.drain(..) {
                                if retire {
                                    regions.demand_pages.remove(chunk[pos].v);
                                }
                                to_release.push((pos, phys));
                            }
                        }
                        Err(_) => {
                            // Nothing was installed; the scalar loop
                            // below finishes the whole chunk per page.
                            // `pending` is discarded — its tickets were
                            // never touched, so the loop re-validates
                            // those pages exactly as before.
                            scalar.clear();
                            scalar.extend(0..chunk.len());
                        }
                    }
                }
            }
            // Step 4 — releases after the hold, exactly as the old loop
            // did: the rmap reservation goes back, then the frame.
            for (pos, phys) in to_release {
                crate::rmap::release_reserved_owner_slots(phys, 1);
                release(&chunk[pos], phys);
            }
            // Step 5 — scalar loop: the install_range-Err fallback
            // (whole chunk) or the scatter-reconciled retry set
            // (uninstalled pages only). This is the old per-page loop,
            // restricted to `scalar`.
            for &pos in &scalar {
                let Some(phys) = chunk_frames[pos].take() else {
                    continue;
                };
                let claim = &chunk[pos];
                match self.finish_demand_page(claim.v, claim.ticket, phys, |phys, perms| {
                    install(phys, perms, claim.v)
                }) {
                    Ok(true) => installed += 1,
                    Ok(false) => {
                        // A concurrent VMA removal cancelled the ticket, so
                        // ownership never left this batch (the single
                        // fault's !published branch, per page).
                        crate::rmap::release_reserved_owner_slots(phys, 1);
                        release(claim, phys);
                    }
                    Err(_) => {
                        // finish_demand_page already retired the ticket.
                        crate::rmap::release_reserved_owner_slots(phys, 1);
                        release(claim, phys);
                    }
                }
            }
            cursor = end;
        }
        installed
    }

    /// # Safety
    /// - The low-memory identity map must be live (used to zero the fresh
    ///   frame and walk the translation tables).
    /// - `self.root` must be a valid `TTBR0_EL1` root for the AS currently
    ///   active on this CPU (the normal fault path), or for a ptrace-stopped
    ///   tracee which cannot execute concurrently with this operation.
    /// - The frame allocator must be initialised.
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn demand_alloc_page(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.demand_page_in(vaddr, false, false, 0) }
    }

    /// aarch64 twin of [`Self::demand_alloc_page_for_fault`]; see its
    /// documentation.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn demand_alloc_page_for_fault(
        &self,
        vaddr: VirtAddr,
        write: bool,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        let served = unsafe { self.demand_page_in(vaddr, false, write, fault_task) };
        self.or_huge_page(served, vaddr, write)
    }

    /// aarch64 twin of the x86_64 `demand_page_in`; see its documentation.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "aarch64")]
    pub(crate) unsafe fn demand_page_in(
        &self,
        vaddr: VirtAddr,
        force: bool,
        _write: bool,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_4kb_demand, MapError};
        let v = vaddr.as_u64() & !0xFFFu64;
        let claim = self.claim_demand_page_mode(v, force, |phys, perms| {
            // Forced PROT_NONE backing: frame only (see the x86_64 twin).
            if perms.prot_only().0 == 0 {
                return Ok(());
            }
            // Already backed, yet this CPU faulted. Attempt the leaf install
            // directly so the common lazy-fork case takes one table walk.
            // AlreadyMapped means a peer installed it while this CPU's TLB /
            // walk caches retained the miss, so invalidate and retry. Ok means
            // a racing VMA operation had stripped the leaf, now repaired from
            // the region's authoritative backing. See the x86_64 twin for the
            // full rationale.
            let va = VirtAddr::new(v);
            let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
            // SAFETY: root valid + frame owned by this region (same
            // contract as the fresh-allocation path below).
            match unsafe { map_4kb_demand(self.root, va, phys, flags) } {
                Ok(()) => {
                    // As the x86_64 twin: add a surviving owner only once.
                    if !crate::rmap::contains_owner(phys, self.root, va) {
                        crate::rmap::add(phys, self.root, va);
                        self.mark_if_locked(perms, phys, v);
                    }
                    Ok(())
                }
                Err(MapError::AlreadyMapped) => {
                    // SAFETY: TLBI VAAE1IS at EL1 is always legal; `v` is the
                    // page-aligned faulting VA owned by this address space.
                    unsafe {
                        crate::aarch64::paging::tlb_invalidate_va_all_asids_inner_shareable(va);
                    }
                    Ok(())
                }
                Err(error) => Err(demand_map_error(error)),
            }
        })?;
        if let DemandPageClaim::Revoked(phys) = claim {
            // A device-revoked page refaults without I/O: a minor fault.
            let result = device_revoke::await_refault(phys);
            if result.is_ok() {
                Self::note_fault(fault_task, false);
            }
            return result;
        }
        if let DemandPageClaim::InProgress(ticket) = claim {
            demand_wait::wait(self, v, ticket)?;
            // `FAULT_FLAG_TRIED`: a fault that waited for a file page to be
            // read is a major one, whoever read it.
            let file = self
                .regions
                .lock()
                .containing(v)
                .is_some_and(|region| region.perms.contains(RegionPerms::FILE_DEMAND));
            Self::note_fault(fault_task, file);
            return Ok(());
        }
        let DemandPageClaim::Owner {
            ticket,
            file_backed,
            externally_owned,
            external_refs,
        } = claim
        else {
            Self::note_repair(fault_task);
            return Ok(());
        };

        let phys = if file_backed {
            match file_fault_frame(self.identity(), v) {
                Ok(phys) => PhysAddr::new(phys),
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(file_fault_error(self.identity(), v, error));
                }
            }
        } else {
            let allocated = if fault_task == 0 {
                crate::mempolicy::alloc_filled_frame(self.identity(), v)
            } else {
                // The fault published the policy.
                crate::mempolicy::alloc_frame_policied(crate::frame::local_node())
            };
            let frame = match allocated {
                Ok(frame) => frame,
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(anonymous_demand_alloc_error(error));
                }
            };
            let phys = frame.start_address();
            // SAFETY: the frame is exclusively owned and reachable through
            // the kernel TTBR1 RAM window while the ticket is outstanding.
            unsafe {
                core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096);
            }
            phys
        };

        if crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
            self.cancel_demand_page(v, ticket);
            if file_backed && external_refs {
                release_shared_phys(phys);
            } else if !file_backed || !externally_owned {
                crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
            }
            return Err(AddressSpaceError::AllocationFailed);
        }

        let published = match self.finish_demand_page(v, ticket, phys, |phys, perms| {
            if perms.prot_only().0 == 0 {
                return Ok(());
            }
            let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
            // SAFETY: as on x86_64, publication and leaf installation are one
            // region-lock transaction against this live TTBR0 root.
            match unsafe { map_4kb_demand(self.root, VirtAddr::new(v), phys, flags) } {
                Ok(()) => Ok(()),
                Err(error) => Err(demand_map_error(error)),
            }
        }) {
            Ok(published) => published,
            Err(error) => {
                crate::rmap::release_reserved_owner_slots(phys, 1);
                if file_backed && external_refs {
                    release_shared_phys(phys);
                } else if !file_backed || !externally_owned {
                    crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
                }
                return Err(error);
            }
        };
        if !published {
            crate::rmap::release_reserved_owner_slots(phys, 1);
            if file_backed && external_refs {
                release_shared_phys(phys);
            } else if !file_backed || !externally_owned {
                crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
            }
        }
        if published && !file_backed {
            // An anonymous page is a fresh zeroed frame: a minor fault,
            // counted once the leaf is published (the fault healed).
            // File-backed fills count at their fill decision inside
            // `demand_frame_inner` instead.
            // NOTE: this twin has no swap-in arm (swap-in batching lives
            // only in the x86_64 twin), so a major fault on a swapped page
            // has no counting site on aarch64 yet — see the design record.
            Self::note_fault(fault_task, false);
        }
        Ok(())
    }

    /// aarch64 twin of the x86_64 [`Self::demand_alloc_range`]; see its
    /// documentation for the batch contract.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn demand_alloc_range(&self, vaddr: VirtAddr, pages: u64) -> usize {
        use crate::aarch64::paging::map_4kb_demand;
        // SAFETY: forwarded caller contract.
        unsafe {
            self.demand_range_in(vaddr.as_u64() & !0xFFF, pages, |phys, perms, va| {
                if perms.prot_only().0 == 0 {
                    return Ok(());
                }
                let flags = user_leaf_flags(perms, user_page_writable(perms, phys), phys);
                // SAFETY: as on x86_64, publication and leaf installation
                // are one region-lock transaction against this live
                // TTBR0 root. The enclosing unsafe block covers this
                // closure body, which is defined inside it.
                match map_4kb_demand(self.root, VirtAddr::new(va), phys, flags) {
                    Ok(()) => Ok(()),
                    Err(error) => Err(demand_map_error(error)),
                }
            })
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn demand_alloc_page(&self, _vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn demand_alloc_range(&self, _vaddr: VirtAddr, _pages: u64) -> usize {
        0
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) unsafe fn demand_page_in(
        &self,
        _vaddr: VirtAddr,
        _force: bool,
        _write: bool,
        _fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Is every byte of `[base, base + len)` backed by a mapping — ordinary
    /// or hugetlb?
    ///
    /// `mm/madvise.c::madvise_walk_vmas` reports a hole two ways, and both
    /// end in -ENOMEM:
    ///
    ///     if (!vma)
    ///             return -ENOMEM;
    ///     ...
    ///     if (range->start < vma->vm_start) {
    ///             /* This indicates a gap between VMAs ... */
    ///             unmapped_error = -ENOMEM;
    ///
    /// Hugetlb VMAs count as coverage, so a range that straddles an ordinary
    /// and a huge mapping is not a hole — checking only the base-page tree
    /// would report ENOMEM for a perfectly well-formed range.
    pub fn range_fully_mapped(&self, base: VirtAddr, len: u64) -> bool {
        let lo = base.as_u64();
        let Some(hi) = lo.checked_add(len) else {
            return false;
        };
        if lo == hi {
            return true;
        }
        // Huge before regular — the lock order every mixed walk here uses.
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        Self::mappings_covered_prefix_end(&huge, &regions, lo, hi) >= hi
    }

    /// Does any mapping, ordinary or hugetlb, reach into
    /// `[base, base + len)`?
    pub fn range_any_mapped(&self, base: VirtAddr, len: u64) -> bool {
        let lo = base.as_u64();
        let hi = lo.saturating_add(len);
        let huge = self.huge_regions.lock().iter().any(|region| {
            region.base.as_u64() < hi && lo < region.base.as_u64().saturating_add(region.len)
        });
        huge || self.regions.lock().overlapping(lo, hi).next().is_some()
    }

    /// The first address in `[lo, hi)` that lies in a mapping, ordinary or
    /// hugetlb (`find_vma`). `None` where there is no mapping.
    pub fn next_mapped(&self, lo: u64, hi: u64) -> Option<u64> {
        let huge = self
            .huge_regions
            .lock()
            .iter()
            .filter(|region| {
                region.base.as_u64() < hi && lo < region.base.as_u64().saturating_add(region.len)
            })
            .map(|region| region.base.as_u64())
            .min();
        let regular = self
            .regions
            .lock()
            .overlapping(lo, hi)
            .next()
            .map(|region| region.base.as_u64());
        huge.into_iter().chain(regular).min().map(|at| at.max(lo))
    }

    /// The first page in `[lo, hi)` of an ordinary mapping that has a frame. What a
    /// mapping has no block of backing for is stepped over at once.
    pub fn next_resident(&self, lo: u64, hi: u64) -> Option<u64> {
        let regions = self.regions.lock();
        let found = regions.overlapping(lo, hi).find_map(|region| {
            let base = region.base.as_u64();
            let end = hi.min(base.saturating_add(region.len));
            let first = (lo.max(base) - base) >> 12;
            let last = (end - base).div_ceil(4096);
            region
                .phys
                .indexed_range(first as usize, last as usize)
                .find(|(_, phys)| phys.raw() != 0)
                .map(|(index, _)| base + index as u64 * 4096)
        });
        found
    }

    /// End of the contiguous mapped prefix across ordinary and explicit
    /// hugetlb VMAs. Hugetlb is a successful no-op for mlock fixup, but still
    /// fills coverage so a mixed regular/huge range is not reported as a hole.
    /// Caller holds huge -> regular locks.
    fn mappings_covered_prefix_end(
        huge: &[HugeRegion],
        regular: &RegionTable,
        lo: u64,
        hi: u64,
    ) -> u64 {
        let mut cursor = lo;
        while cursor < hi {
            let regular_end = regular
                .containing(cursor)
                .map(|region| region.base.as_u64().saturating_add(region.len));
            let huge_end = huge
                .iter()
                .find(|region| {
                    region.base.as_u64() <= cursor
                        && cursor < region.base.as_u64().saturating_add(region.len)
                })
                .map(|region| region.base.as_u64().saturating_add(region.len));
            let Some(end) = regular_end.into_iter().chain(huge_end).max() else {
                break;
            };
            if end <= cursor {
                break;
            }
            cursor = end.min(hi);
        }
        cursor
    }

    /// Split every base-page region intersecting `[lo, hi)` and set or clear
    /// `flag` on only the middle fragments.  Physical backing is moved into
    /// the new vectors rather than cloned, so ownership/refcounts are
    /// unchanged even for SHARED and COW mappings.
    fn set_region_flag_range(
        regions: &mut RegionTable,
        huge: usize,
        lo: u64,
        hi: u64,
        flag: RegionPerms,
        set: bool,
    ) -> Result<(), AddressSpaceError> {
        // Only a VMA crossing `lo` or `hi` needs new backing metadata; every
        // fully-covered VMA can change this internal bit in place. Prepare the
        // at-most-two boundary replacements while the original table is still
        // authoritative. If any sparse-window allocation fails, no region,
        // accounting value, or publication generation has changed.
        let count_splits = |regions: &RegionTable| {
            let mut split_count = 0usize;
            let mut additional_nodes = 0usize;
            regions.for_each_overlapping(lo, hi, |region| {
                let rb = region.base.as_u64();
                let re = rb.saturating_add(region.len);
                let exempt = region.perms.contains(RegionPerms::LOCK_EXEMPT)
                    && (flag == RegionPerms::LOCKED || flag == RegionPerms::LOCK_ONFAULT);
                if !exempt && region.perms.contains(flag) != set {
                    let split_lo = lo.max(rb);
                    let split_hi = hi.min(re);
                    if rb < split_lo || split_hi < re {
                        split_count = split_count.saturating_add(1);
                        additional_nodes = additional_nodes.saturating_add(
                            usize::from(rb < split_lo) + usize::from(split_hi < re),
                        );
                    }
                }
            });
            (split_count, additional_nodes)
        };
        // Joining neighbours to make room moves the boundaries: count again.
        let (_, additional_nodes) = count_splits(regions);
        if additional_nodes != 0 && !regions.room_for(huge, additional_nodes) {
            return Err(AddressSpaceError::MappingLimit);
        }
        let (split_count, additional_nodes) = count_splits(regions);
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(split_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        for region in regions.overlapping(lo, hi) {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let exempt = region.perms.contains(RegionPerms::LOCK_EXEMPT)
                && (flag == RegionPerms::LOCKED || flag == RegionPerms::LOCK_ONFAULT);
            if exempt || region.perms.contains(flag) == set {
                continue;
            }
            let split_lo = lo.max(rb);
            let split_hi = hi.min(re);
            if rb == split_lo && split_hi == re {
                continue;
            }
            let middle_perms = if set {
                RegionPerms(region.perms.0 | flag.0)
            } else {
                RegionPerms(region.perms.0 & !flag.0)
            };
            prepared.push(prepare_region_split(
                region,
                split_lo,
                split_hi,
                middle_perms,
            )?);
        }
        regions.try_reserve_nodes(additional_nodes)?;

        // Publication is allocation-free after the preflight above. Removing
        // each source supplies its existing index node; `additional_nodes`
        // covers only the extra head/tail keys.
        for split in prepared {
            assert!(regions.remove(split.source_base).is_some());
            if let Some(head) = split.head {
                assert!(regions.insert_reserved(head).is_none());
            }
            assert!(regions.insert_reserved(split.middle).is_none());
            if let Some(tail) = split.tail {
                assert!(regions.insert_reserved(tail).is_none());
            }
        }

        // Boundary middles already carry the requested bit. Apply it to every
        // whole VMA in the range without allocating. LOCKED is the only flag
        // handled here that participates in maintained mm accounting.
        let mut locked_add = 0u64;
        let mut locked_sub = 0u64;
        regions.for_each_overlapping_mut(lo, hi, |region| {
            let exempt = region.perms.contains(RegionPerms::LOCK_EXEMPT)
                && (flag == RegionPerms::LOCKED || flag == RegionPerms::LOCK_ONFAULT);
            if exempt || region.perms.contains(flag) == set {
                return;
            }
            let was_locked = RegionAcct::locked_accountable(region.perms);
            if set {
                region.perms.0 |= flag.0;
            } else {
                region.perms.0 &= !flag.0;
            }
            let is_locked = RegionAcct::locked_accountable(region.perms);
            match (was_locked, is_locked) {
                (false, true) => locked_add = locked_add.saturating_add(region.len),
                (true, false) => locked_sub = locked_sub.saturating_add(region.len),
                _ => {}
            }
        });
        regions.acct.locked_bytes = regions
            .acct
            .locked_bytes
            .saturating_add(locked_add)
            .saturating_sub(locked_sub);
        Ok(())
    }

    /// Linux accepts an unaligned mlock address and rounds the complete byte
    /// interval out to pages.  Keep that validation identical for mlock,
    /// mlock2(MLOCK_ONFAULT), and munlock.
    fn rounded_lock_range(base: VirtAddr, len: u64) -> Result<(u64, u64), AddressSpaceError> {
        let requested_hi = base
            .as_u64()
            .checked_add(len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let lo = base.as_u64() & !0xFFF;
        let hi = requested_hi
            .checked_add(0xFFF)
            .map(|end| end & !0xFFF)
            .ok_or(AddressSpaceError::OutOfRange)?;
        Ok((lo, hi))
    }

    /// Current default inherited by subsequently-created ordinary mappings.
    pub fn future_lock_policy(&self) -> FutureLockPolicy {
        self.regions.lock().future_lock
    }

    /// Apply one `mlockall(2)` state transition atomically with respect to
    /// mapping insertion by CLONE_VM peers.
    ///
    /// `current` is `None` when MCL_CURRENT was absent, or the requested mode
    /// for every existing ordinary VMA. `future` always replaces the previous
    /// MCL_FUTURE mode; this is why a CURRENT-only call disables an older
    /// future policy while leaving it possible for a FUTURE-only call to leave
    /// current VMA flags untouched.
    pub fn update_mlockall(
        &self,
        current: Option<FutureLockPolicy>,
        future: FutureLockPolicy,
    ) -> Result<(), AddressSpaceError> {
        self.update_mlockall_limited(current, future, u64::MAX, true)
    }

    /// Limit-enforcing counterpart used by the Linux syscall boundary. A
    /// failed CURRENT admission leaves both current flags and the prior future
    /// policy unchanged.
    pub fn update_mlockall_limited(
        &self,
        current: Option<FutureLockPolicy>,
        future: FutureLockPolicy,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        self.update_mlockall_limited_interruptible(
            current,
            future,
            limit_bytes,
            bypass_limit,
            || false,
        )
    }

    /// [`Self::update_mlockall_limited`] with a caller-owned fatal-signal
    /// cancellation probe. The probe runs only after every address-space lock
    /// has been released and before each eager page population, matching
    /// Linux's `fatal_signal_pending(current)` check in the GUP loop.
    pub fn update_mlockall_limited_interruptible(
        &self,
        current: Option<FutureLockPolicy>,
        future: FutureLockPolicy,
        limit_bytes: u64,
        bypass_limit: bool,
        mut should_abort: impl FnMut() -> bool,
    ) -> Result<(), AddressSpaceError> {
        // Not held for the population below, which pages in.
        let quiesced = self.quiesce_swap();
        let vma_guard = self.vma_transaction.lock();
        {
            let huge = self.huge_regions.lock();
            let mut regions = self.regions.lock();
            if current.is_some() && !bypass_limit {
                let huge_bytes = huge
                    .iter()
                    .fold(0u64, |total, region| total.saturating_add(region.len));
                if regions.mapped_bytes().saturating_add(huge_bytes) > limit_bytes {
                    return Err(AddressSpaceError::LockLimit);
                }
            }
            regions.future_lock = future;
            if let Some(mode) = current {
                let bits = mode.region_bits().0;
                // In-place lock-bit sweep bypasses the insert/remove
                // accounting primitives — accumulate the locked_vm delta
                // (only lock bits change; the other counters are untouched).
                let mut locked_add = 0u64;
                let mut locked_sub = 0u64;
                regions.for_each_mut(|region| {
                    if region.perms.contains(RegionPerms::LOCK_EXEMPT) {
                        return;
                    }
                    let was = region.perms.contains(RegionPerms::LOCKED);
                    region.perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                    region.perms.0 |= bits;
                    match (was, region.perms.contains(RegionPerms::LOCKED)) {
                        (false, true) => locked_add = locked_add.saturating_add(region.len),
                        (true, false) => locked_sub = locked_sub.saturating_add(region.len),
                        _ => {}
                    }
                });
                regions.acct.locked_bytes = regions
                    .acct
                    .locked_bytes
                    .saturating_add(locked_add)
                    .saturating_sub(locked_sub);
            }
            drop(regions);
            drop(huge);
        }
        if current.is_some() {
            self.settle_locked_pages(0, Self::USER_HALF_END);
        }
        drop(vma_guard);
        drop(quiesced);
        if current == Some(FutureLockPolicy::Eager)
            && !self.populate_locked_range_until(0, Self::USER_HALF_END, &mut should_abort)
        {
            return Err(AddressSpaceError::LockFailed);
        }
        Ok(())
    }

    /// Clear existing locks and the inherited future policy in one address-
    /// space transaction. Resident pages remain backed.
    pub fn munlock_all(&self) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let mut regions = self.regions.lock();
        regions.future_lock = FutureLockPolicy::None;
        regions.for_each_mut(|region| {
            region.perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
        });
        // Every LOCKED bit is now clear, so locked_vm is exactly zero
        // (guard/exempt regions never carry accountable lock bytes).
        regions.acct.locked_bytes = 0;
        drop(regions);
        self.settle_locked_pages(0, Self::USER_HALF_END);
        Ok(())
    }

    /// Best-effort eager population for flags already published by mlockall
    /// or an inherited MCL_FUTURE policy. This helper never changes lock bits,
    /// so a racing munlockall cannot be undone after the region lock is
    /// dropped for allocation or a file-demand callback.
    fn populate_locked_range_best_effort(&self, lo: u64, hi: u64) {
        let _ = self.populate_locked_range_until(lo, hi, &mut || false);
    }

    /// Populate eager locked pages until the range is exhausted or the caller's
    /// fatal-signal probe asks us to stop. Returns `false` only for cancellation;
    /// ordinary population failures retain this helper's best-effort contract.
    fn populate_locked_range_until(
        &self,
        lo: u64,
        hi: u64,
        should_abort: &mut impl FnMut() -> bool,
    ) -> bool {
        // `AddressSpace::empty` is intentionally metadata-only and is heavily
        // used by unit tests. A real user address space always owns a root.
        if self.root.raw() == 0 {
            return true;
        }
        let mut va = lo & !0xFFF;
        // Reclaim could not make room for one page, so the rest don't wait.
        let mut gave_up = false;
        while va < hi {
            if should_abort() {
                return false;
            }
            let candidate = {
                let regions = self.regions.lock();
                regions.next_eager_unbacked(va, hi)
            };
            let Some(page) = candidate else {
                break;
            };
            crate::reclaim::make_room_first(crate::reclaim::RoomFor::Page {
                space: self.identity(),
                va: page,
            });
            let fill = || {
                // Where a fault on the page would put it.
                crate::mempolicy::with_mapping_policy(self.identity(), page, || {
                    // SAFETY: this is the same live-root population operation
                    // as an ordinary user page fault.
                    unsafe { self.demand_alloc_page(VirtAddr::new(page)) }
                })
            };
            // Failure is deliberately ignored.
            let filled = if gave_up {
                fill()
            } else {
                crate::reclaim::retry_at_limit(fill)
            };
            gave_up |= matches!(filled, Err(AddressSpaceError::ReclaimPressure(_)));
            va = page.saturating_add(4096);
        }
        true
    }

    /// `mlock(base, len)` — force-back every lazy page in the rounded
    /// `[base, base + len)` range and set LOCKED on exactly that range.
    /// Returns Unmapped if any page in the request is unmapped. As on Linux,
    /// LOCKED is published before eager population and is not rolled back if
    /// a later page cannot be populated.
    pub fn mlock_range(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.mlock_range_limited(base, len, u64::MAX, true)
    }

    /// Linux-limit-enforcing eager lock operation. Locked accounting counts
    /// virtual pages (including lazy pages), subtracting overlap that is
    /// already locked before checking RLIMIT_MEMLOCK.
    pub fn mlock_range_limited(
        &self,
        base: VirtAddr,
        len: u64,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        self.mlock_range_limited_interruptible(base, len, limit_bytes, bypass_limit, || false)
    }

    /// [`Self::mlock_range_limited`] with Linux's fatal-signal escape from the
    /// eager GUP loop. `should_abort` is called with no address-space or
    /// allocator lock held; returning true preserves the already-published
    /// LOCKED flags and stops with `LockFailed` before allocating another page.
    pub fn mlock_range_limited_interruptible(
        &self,
        base: VirtAddr,
        len: u64,
        limit_bytes: u64,
        bypass_limit: bool,
        mut should_abort: impl FnMut() -> bool,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::rounded_lock_range(base, len)?;
        // For a page-aligned address Linux treats zero bytes as a no-op. An
        // unaligned zero-byte request rounds over its containing page and is
        // validated normally.
        if lo == hi {
            return Ok(());
        }
        let transitioning = {
            // Not held for the population below, which pages in.
            let _quiesced = self.quiesce_swap();
            let _vma_guard = self.vma_transaction.lock();
            let huge = self.huge_regions.lock();
            let mut g = self.regions.lock();
            if !bypass_limit {
                let requested = hi.saturating_sub(lo);
                let additional = requested.saturating_sub(g.locked_overlap_bytes(lo, hi));
                if g.locked_bytes().saturating_add(additional) > limit_bytes {
                    return Err(AddressSpaceError::LockLimit);
                }
            }
            let covered_hi = Self::mappings_covered_prefix_end(&huge, &g, lo, hi);
            let transitioning = g.swap_pages.range(lo..covered_hi).any(|(_, state)| {
                matches!(
                    state,
                    SwapPageState::Evicting { .. } | SwapPageState::Loading
                )
            });
            // Linux's do_mlock applies VM_LOCKED before __mm_populate and does
            // not roll it back when population later fails. Publishing the
            // flag in this coverage-validation transaction also avoids a
            // reclaim window between validation and the first allocation.
            Self::set_region_flag_range(
                &mut g,
                huge.len(),
                lo,
                covered_hi,
                RegionPerms::LOCKED,
                true,
            )?;
            Self::set_region_flag_range(
                &mut g,
                huge.len(),
                lo,
                covered_hi,
                RegionPerms::LOCK_ONFAULT,
                false,
            )?;
            drop(g);
            drop(huge);
            self.settle_locked_pages(lo, covered_hi);
            if covered_hi < hi {
                return Err(AddressSpaceError::Unmapped);
            }
            transitioning
        };
        if transitioning {
            return Err(AddressSpaceError::LockFailed);
        }

        // Populate page-by-page through the ordinary ticketed fault path. It
        // already distinguishes anonymous, file-demand, and swapped backing,
        // installs the leaf and reverse map transactionally, and releases an
        // unpublished frame on races. No proportional snapshot/allocation is
        // needed merely to enumerate the range under memory pressure.
        let mut cursor = lo;
        loop {
            // Linux `__get_user_pages`: do not keep faulting and allocating
            // memory after SIGKILL has condemned the caller. This O(1) probe is
            // outside every address-space/allocator lock, so signal lookup
            // cannot introduce a lock-order edge.
            if should_abort() {
                return Err(AddressSpaceError::LockFailed);
            }
            let candidate = {
                let regions = self.regions.lock();
                regions.next_eager_unbacked(cursor, hi)
            };
            let Some(va) = candidate else {
                break;
            };
            crate::reclaim::make_room_first(crate::reclaim::RoomFor::Page {
                space: self.identity(),
                va,
            });
            crate::reclaim::retry_at_limit(|| {
                crate::mempolicy::with_mapping_policy(self.identity(), va, || {
                    // SAFETY: mlock operates on this live address-space root and
                    // the same allocator/MMU prerequisites as a user page fault.
                    unsafe { self.demand_alloc_page(VirtAddr::new(va)) }
                })
            })
            .map_err(mlock_population_error)?;
            // `demand_alloc_page` returns Ok when a peer owns this page's
            // ticket. mlock cannot claim eager population completed until
            // backing is visible.
            let backed = {
                let regions = self.regions.lock();
                let Some(region) = regions.containing(va) else {
                    return Err(AddressSpaceError::LockFailed);
                };
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                region.phys.get(index).is_some_and(|phys| phys.raw() != 0)
            };
            if !backed {
                return Err(AddressSpaceError::LockFailed);
            }
            cursor = va.saturating_add(4096);
        }
        Ok(())
    }

    /// `mlock2(base, len, MLOCK_ONFAULT)` — mark exactly the rounded range
    /// LOCKED without populating lazy pages.  A later demand fault supplies
    /// the backing normally, while reclaim observes LOCKED and leaves it
    /// resident.  This differs intentionally from [`Self::mlock_range`],
    /// whose eager population is the defining `mlock(2)` behaviour.
    pub fn mlock_range_onfault(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.mlock_range_onfault_limited(base, len, u64::MAX, true)
    }

    /// Linux-limit-enforcing MLOCK_ONFAULT operation.
    pub fn mlock_range_onfault_limited(
        &self,
        base: VirtAddr,
        len: u64,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::rounded_lock_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        // A page on its way out would leave although it is locked.
        let _quiesced = self.quiesce_swap();
        let _vma_guard = self.vma_transaction.lock();
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        if !bypass_limit {
            let requested = hi.saturating_sub(lo);
            let additional = requested.saturating_sub(regions.locked_overlap_bytes(lo, hi));
            if regions.locked_bytes().saturating_add(additional) > limit_bytes {
                return Err(AddressSpaceError::LockLimit);
            }
        }
        let covered_hi = Self::mappings_covered_prefix_end(&huge, &regions, lo, hi);
        Self::set_region_flag_range(
            &mut regions,
            huge.len(),
            lo,
            covered_hi,
            RegionPerms::LOCKED,
            true,
        )?;
        Self::set_region_flag_range(
            &mut regions,
            huge.len(),
            lo,
            covered_hi,
            RegionPerms::LOCK_ONFAULT,
            true,
        )?;
        drop(regions);
        drop(huge);
        self.settle_locked_pages(lo, covered_hi);
        if covered_hi < hi {
            return Err(AddressSpaceError::Unmapped);
        }
        Ok(())
    }

    /// `munlock(base, len)` — clear LOCKED on exactly the rounded range.
    /// Frames stay backed, and may be swapped out from now on. Returns
    /// Unmapped if any page in the request is unmapped.
    pub fn munlock_range(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::rounded_lock_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let _vma_guard = self.vma_transaction.lock();
        let huge = self.huge_regions.lock();
        let mut g = self.regions.lock();
        let covered_hi = Self::mappings_covered_prefix_end(&huge, &g, lo, hi);
        Self::set_region_flag_range(
            &mut g,
            huge.len(),
            lo,
            covered_hi,
            RegionPerms::LOCK_ONFAULT,
            false,
        )?;
        Self::set_region_flag_range(
            &mut g,
            huge.len(),
            lo,
            covered_hi,
            RegionPerms::LOCKED,
            false,
        )?;
        drop(g);
        drop(huge);
        self.settle_locked_pages(lo, covered_hi);
        if covered_hi < hi {
            return Err(AddressSpaceError::Unmapped);
        }
        Ok(())
    }

    /// Change permissions on every region whose base lies in
    /// `[base, base + len)`. The active PTEs are rewritten in
    /// place via the same primitives `materialize` uses, so the
    /// next user-mode access to the affected pages observes the
    /// new flags. Does NOT split a region — the caller must align
    /// `base` to a region's existing base and `len` to that
    /// region's `len` if they want surgical control. For the
    /// per-page regions installed by `sys_brk`-grow / `sys_mmap`'s
    /// per-page form, that means callers can change perms at any
    /// page granularity.
    ///
    /// The new permissions replace every flag that a region has, and
    /// [`RegionPerms::may`] is not asked: this is not for a request from
    /// userspace, which [`Self::mprotect_range`] is.
    ///
    /// Returns `Unmapped` if no regions intersect the requested
    /// range. Otherwise returns `Ok(())` after applying perms to
    /// every matching region.
    pub fn change_perms_range(
        &self,
        base: VirtAddr,
        len: u64,
        new_perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let lo = base.as_u64();
        let hi = lo.saturating_add(len);
        // Mutate the bookkeeping AND rewrite the PTEs under one hold of
        // the regions lock. Rewriting after dropping the lock (the
        // previous shape) let a racing munmap/MAP_FIXED overlap complete
        // in the gap and FREE the snapshot's frames — the deferred
        // rewrite then re-installed PTEs over frames the buddy had
        // already re-handed out (use-after-free / cross-AS aliasing;
        // stress-ng --vma's concurrent mprotect+munmap threads).
        // The rewrite is allocation-light (map_4kb may allocate an
        // intermediate table page — regions→buddy lock order, same as
        // demand_alloc_page) and its batched cross-CPU flush is
        // deadlock-safe under an IrqSafeSpinLock: peers spinning on this
        // lock drain pending shootdowns via the spin hook, and the
        // ack-wait itself services peer shootdowns (see `remap_page`,
        // which has always broadcast under this lock).
        let mut g = self.regions.lock();
        if g.swap_pages.range(lo..hi).any(|(_, state)| {
            matches!(
                state,
                SwapPageState::Evicting { .. } | SwapPageState::Loading
            )
        }) {
            // A page-in commit has already captured the old PTE flags, and a
            // page-out batch has captured the old leaf it restores on a
            // failed write or a refused page. Let that bounded transaction
            // finish rather than publish those old flags after this
            // permission change. (Rewriting an Evicting page's leaf here
            // would also map a frame the batch then frees.)
            return Err(AddressSpaceError::NotImplemented);
        }
        let mut total_pages = 0;
        // Wholesale in-place perms replacement bypasses the insert/remove
        // accounting primitives — replay each hit's flat contribution.
        let mut acct_delta = RegionAcct::default();
        let mut acct_sub = RegionAcct::default();
        let mut downgrade = false;
        g.for_each_overlapping_mut(lo, hi, |r| {
            let rb = r.base.as_u64();
            let re = rb.saturating_add(r.len);
            if rb >= hi || re <= lo {
                return;
            }
            acct_sub.add_flat(r.perms, r.len);
            if RegionAcct::shared_resident_accountable(r.perms)
                != RegionAcct::shared_resident_accountable(new_perms)
            {
                let resident = resident_count(&r.phys);
                acct_sub.add_resident(r.perms, resident);
                acct_delta.add_resident(new_perms, resident);
            }
            downgrade |= access_downgrade(r.perms, new_perms);
            r.perms = new_perms;
            acct_delta.add_flat(r.perms, r.len);
            total_pages += r.len.div_ceil(0x1000);
        });
        g.acct.exchange(&acct_delta, &acct_sub);
        self.settle_commit(&mut g, Committed::new());
        if total_pages == 0 {
            return Err(AddressSpaceError::Unmapped);
        }
        if downgrade {
            // Linux change_protection's MMU_NOTIFY_PROTECTION_VMA, limited to
            // READ/WRITE removal: same region-lock hold as the new perms.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::ProtectionVma);
        }
        // Each touched region's pages were previously installed with
        // map_4kb; their leaves are rewritten in place with the new flag
        // set, straight from the table, as a copy of its rows would be made
        // with the lock held.
        let changed = g.overlapping(lo, hi);
        // SAFETY: the regions lock pins every backing slot, and `self.root`
        // satisfies the same live identity-map contract as `materialize`.
        unsafe { self.rewrite_perms_pages(changed, total_pages, &g.guard_pages, false) };
        drop(g);
        Ok(())
    }

    /// Linux-compat `mprotect(base, len, new_perms)` — change
    /// permissions on `[base, base + len)` with region split where
    /// the range partially overlaps an existing region.
    ///
    /// Unlike [`change_perms_range`] (which is whole-region only),
    /// this surface implements POSIX `mprotect(2)` semantics:
    ///
    /// 1. Walk the AS's region list and pick every region that
    ///    intersects `[lo, hi)`.
    /// 2. For each hit region `[rb, re)`, split it at the request
    ///    boundaries:
    ///    - `[rb, lo)` keeps the old perms (head fragment).
    ///    - `[max(rb, lo), min(re, hi))` gets the new perms (middle).
    ///    - `[hi, re)` keeps the old perms (tail fragment).
    ///
    ///    Each fragment carries its own slice of the original
    ///    region's `phys` Vec, so `Drop for AddressSpace` doesn't
    ///    double-free.
    /// 3. W^X check: reject if `new_perms` carries BOTH WRITE and
    ///    EXEC. Same policy as [`wx::check_mmap_perms`] — JIT code
    ///    must take RW → RX via the cap path, never directly.
    /// 4. Re-materialise the affected (post-split) region's PTEs.
    ///
    /// `new_perms` is interpreted as a POSIX-prot mask only — any
    /// internal flags (LOCKED, STACK_SEGMENT) in `new_perms.0` are
    /// stripped before the assignment.
    /// The head and tail fragments preserve the original region's
    /// full perms field including those flags.
    ///
    /// The mappings change one after the other, in address order, and the first
    /// error ends the call with those before it changed (`do_mprotect_pkey`).
    ///
    /// Returns:
    /// - `Ok(())` on a successful change or zero-length no-op.
    /// - `Err(Unmapped)` at a page that is not mapped.
    /// - `Err(AccessDenied)` at a mapping that may not have that access
    ///   ([`RegionPerms::may`]).
    /// - `Err(MappingLimit)` or `Err(AllocationFailed)` at one that a limit or
    ///   `vm.overcommit_memory` refuses.
    /// - `Err(AlignmentMismatch)` if `base` is not page-aligned, or if
    ///   `new_perms` carries `WRITE | EXEC` (W^X). Length rounds upward.
    /// - `Err(NotImplemented)`, with nothing changed, while a page of the range is
    ///   on its way to swap or back.
    pub fn mprotect_range(
        &self,
        base: VirtAddr,
        len: u64,
        new_perms: impl Into<crate::pkeys::Protection>,
    ) -> Result<(), AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        if len == 0 {
            return Ok(());
        }
        let new_perms = new_perms.into();
        // W^X: reject WRITE | EXEC outright. This is sys_mprotect's cap-free
        // fast path; the `Cap<Jit, Grant>`-gated transitions go through
        // `wx::jit_mprotect`, which classifies the change and then calls
        // `mprotect_range_wx_checked` below.
        let prot = new_perms.prot();
        if prot.contains(RegionPerms::WRITE | RegionPerms::EXEC) {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        self.mprotect_range_wx_checked(base, len, new_perms.without_jit())
    }

    /// Permissions of the region covering `[base, base + len)`, or `None` if
    /// no single region covers the whole request.
    ///
    /// `wx::jit_mprotect` needs the *old* permission set to classify the
    /// transition, and "one region or nothing" is the right shape for that:
    /// a request straddling two regions with different permissions has no
    /// single `old` to classify, and silently classifying against the first
    /// one would let a JIT grant cover a region it was never meant to.
    ///
    /// **Not** a precondition for `mprotect(2)` in general — see
    /// [`Self::perms_intersecting`]. Making it one narrowed the syscall to
    /// single-region ranges and broke every multi-region `mprotect` that used
    /// to work.
    pub fn perms_covering(&self, base: VirtAddr, len: u64) -> Option<RegionPerms> {
        let lo = base.as_u64();
        let hi = lo.checked_add(len)?;
        self.regions
            .lock()
            .iter()
            .find(|r| {
                let rb = r.base.as_u64();
                rb <= lo && hi <= rb + r.len
            })
            .map(|r| r.perms)
    }

    /// Permissions of **every** region intersecting `[base, base + len)`.
    ///
    /// `mprotect_range` splits across every intersecting region, so the W^X
    /// classification has to see every one of them too. Using
    /// [`Self::perms_covering`] for that instead was a real regression: it
    /// returns `None` unless a *single* region spans the whole request, so a
    /// range crossing two adjacent mappings — or one an earlier `mprotect`
    /// had already split — was refused outright rather than classified.
    ///
    /// Returns them in region order. An empty result means nothing is mapped
    /// there, which is `mprotect_range`'s error to report, not this one's.
    pub fn perms_intersecting(&self, base: VirtAddr, len: u64) -> alloc::vec::Vec<RegionPerms> {
        let lo = base.as_u64();
        let Some(hi) = lo.checked_add(len) else {
            return alloc::vec::Vec::new();
        };
        narf_lib::sync::snapshot_pre_reserved(
            || self.regions.lock(),
            |regions| regions.overlapping(lo, hi).count(),
            |regions, perms| perms.extend(regions.overlapping(lo, hi).map(|r| r.perms)),
        )
    }

    /// The mappings of base pages that `[base, base+len)` touches, in address
    /// order.
    pub fn regions_metadata_intersecting(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> alloc::vec::Vec<RegionMetadata> {
        let lo = base.as_u64();
        let Some(hi) = lo.checked_add(len) else {
            return alloc::vec::Vec::new();
        };
        narf_lib::sync::snapshot_pre_reserved(
            || self.regions.lock(),
            |regions| regions.overlapping(lo, hi).count(),
            |regions, found| {
                found.extend(regions.overlapping(lo, hi).map(|r| RegionMetadata {
                    base: r.base,
                    len: r.len,
                    perms: r.perms,
                    kernel_page_kb: 4,
                }));
            },
        )
    }

    /// `mprotect_range` **without** the W^X end-state rejection.
    ///
    /// Not public: the only caller is `wx::jit_mprotect`, which has already
    /// classified the `old → new` transition through
    /// [`wx::classify_mprotect`](crate::wx::classify_mprotect) and verified a
    /// live `Cap<Jit, Grant>`. Splitting it out this way keeps exactly one
    /// place where a W|X mapping can come into existence, and that place is
    /// capability-gated.
    pub(crate) fn mprotect_range_wx_checked(
        &self,
        base: VirtAddr,
        len: u64,
        new_perms: crate::pkeys::Protection,
    ) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let prot = new_perms.prot();
        // Linux requires `addr` to be page-aligned and rounds length upward.
        if base.as_u64() & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        if len == 0 {
            return Ok(());
        }
        let lo = base.as_u64();
        let rounded_len = len
            .checked_add(0xFFF)
            .map(|value| value & !0xFFF)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let hi = lo
            .checked_add(rounded_len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        // Both topology locks are held from the first mapping to the last leaf, so
        // the checks of a mapping are for the state that its change is published
        // in. VMA operations use huge -> regular order consistently.
        let mut huge = self.huge_regions.lock();
        let mut g = self.regions.lock();
        // As in `change_perms_range`: an in-flight swap-in or swap-out has
        // captured leaf flags it may republish.
        if g.swap_in_transit(lo, hi) {
            return Err(AddressSpaceError::NotImplemented);
        }
        // Room for the cuts at both ends, if joining neighbours can make it. No
        // neighbours are joined once a mapping has changed: whether there is room is
        // asked again at each cut.
        let _ = g.admit_cuts(huge.len(), lo, hi, |perms| new_perms.of(perms) != perms);
        // Linux change_protection's MMU_NOTIFY_PROTECTION_VMA, limited to
        // READ/WRITE removal. Both table locks are held from here through
        // the leaf rewrite. (An error on the way makes a part of this a
        // spurious, harmless invalidation.)
        if g.overlapping(lo, hi)
            .any(|region| access_downgrade(region.perms, prot))
            || huge.iter().any(|region| {
                let rb = region.base.as_u64();
                rb < hi
                    && lo < rb.saturating_add(region.len)
                    && access_downgrade(region.perms, prot)
            })
        {
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::ProtectionVma);
        }

        // "for_each_vma_range(vmi, vma, end)".
        let mut charge = Committed::new();
        let mut done = lo;
        let mut result = Ok(());
        while done < hi {
            let huge_index = huge.iter().position(|region| {
                let rb = region.base.as_u64();
                rb <= done && done < rb.saturating_add(region.len)
            });
            let changed = match huge_index {
                Some(index) => {
                    self.mprotect_huge_mapping(&mut huge, &g, index, (done, hi), &new_perms)
                }
                None => Self::mprotect_mapping(&mut g, &huge, (done, hi), &new_perms, &mut charge),
            };
            match changed {
                Ok(end) => done = end,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        self.settle_commit(&mut g, charge);

        // One pass over the leaves of all that changed, as Linux gathers the flushes
        // of the whole call (`tlb_gather_mmu`). The changed mappings lie inside
        // `[lo, done)`: only one that has the access already crosses an end of it.
        let changed = || {
            g.overlapping(lo, done).filter(move |region| {
                let base = region.base.as_u64();
                lo <= base && base.saturating_add(region.len) <= done
            })
        };
        let total_pages: u64 = changed().map(|region| (region.len + 0xFFF) >> 12).sum();
        if total_pages != 0 {
            // SAFETY: same identity-mapping precondition as
            // `change_perms_range`. The regions lock pins every iterated backing
            // slot, and `self.root` is the live root accepted by this mprotect path.
            unsafe { self.rewrite_perms_pages(changed(), total_pages, &g.guard_pages, false) };
        }
        result
    }

    /// `mprotect_fixup` for the base-page mapping at `at`, up to `hi` at most. Returns
    /// where the part that has the new access ends.
    ///
    /// After an error the mapping is as it was. The caller holds the VMA transaction,
    /// settles `charge`, and rewrites the leaves.
    fn mprotect_mapping(
        g: &mut RegionTable,
        huge: &[HugeRegion],
        (at, hi): (u64, u64),
        new_perms: &crate::pkeys::Protection,
        charge: &mut Committed,
    ) -> Result<u64, AddressSpaceError> {
        let prot = new_perms.prot();
        let region = g.containing(at).ok_or(AddressSpaceError::Unmapped)?;
        let (rb, len, old) = (region.base.as_u64(), region.len, region.perms);
        let re = rb.saturating_add(len);
        let end = re.min(hi);
        // `if ((newflags & ~(newflags >> 4)) & VM_ACCESS_FLAGS)
        //          error = -EACCES;`
        if !old.may(prot) || new_perms.needs_jit(old) {
            return Err(AddressSpaceError::AccessDenied);
        }
        // "if (newflags == oldflags) return 0;": a mapping that has the access
        // already is not cut.
        let mut perms = new_perms.of(old);
        if perms == old {
            return Ok(end);
        }
        // "Check space limits when area turns into data."
        Self::check_becoming_data(g, huge, (at, end), new_perms)?;
        // "If we make a private mapping writable we increase our commit".
        let held = if perms.0 & !old.0 & RegionPerms::ACCOUNT.0 != 0 {
            g.enough_memory(RegionPerms::ACCOUNT, end - at)?
        } else {
            Committed::new()
        };
        // "... cannot reduce our commit if we make it unwritable again except in the
        // anonymous case where the VMA's anon rmap has yet to be assigned." Only for
        // these is it worth a look at every page. The whole mapping is asked, not the
        // part that is cut from it.
        if perms.contains(RegionPerms::ACCOUNT)
            && !perms.contains(RegionPerms::WRITE)
            && g.is_untouched(rb)
        {
            perms.0 &= !RegionPerms::ACCOUNT.0;
        }
        let cuts = usize::from(rb < at) + usize::from(end < re);
        if cuts == 0 {
            let mut acct_add = RegionAcct::default();
            let mut acct_sub = RegionAcct::default();
            acct_sub.add_flat(old, len);
            acct_add.add_flat(perms, len);
            g.get_mut(rb)
                .expect("mprotect mapping disappeared under region lock")
                .perms = perms;
            g.acct.exchange(&acct_add, &acct_sub);
            // Refresh the mapping generation and cancel deferred page claims.
            g.invalidate_mapping(rb);
        } else {
            if !g.has_room(huge.len(), cuts) {
                return Err(AddressSpaceError::MappingLimit);
            }
            let region = g
                .get(rb)
                .expect("mprotect mapping disappeared under region lock");
            let split = prepare_region_split(region, at, end, perms)?;
            g.try_reserve_nodes(cuts)?;
            // Every allocation has succeeded.
            assert!(g.remove(split.source_base).is_some());
            if let Some(head) = split.head {
                assert!(g.insert_reserved(head).is_none());
            }
            assert!(g.insert_reserved(split.middle).is_none());
            if let Some(tail) = split.tail {
                assert!(g.insert_reserved(tail).is_none());
            }
        }
        charge.join(held);
        Ok(end)
    }

    /// [`Self::mprotect_mapping`] for the hugetlb mapping `huge[index]`, whose leaves
    /// it changes itself.
    fn mprotect_huge_mapping(
        &self,
        huge: &mut Vec<HugeRegion>,
        g: &RegionTable,
        index: usize,
        (at, hi): (u64, u64),
        new_perms: &crate::pkeys::Protection,
    ) -> Result<u64, AddressSpaceError> {
        let region = &huge[index];
        let (rb, size, old) = (region.base.as_u64(), region.size, region.perms);
        let re = rb.saturating_add(region.len);
        let end = re.min(hi);
        if !old.may(new_perms.prot()) || new_perms.needs_jit(old) {
            return Err(AddressSpaceError::AccessDenied);
        }
        let mut perms = new_perms.of(old);
        // `VM_HUGETLB`: the pool's reservation counts, not this.
        perms.0 &= !RegionPerms::ACCOUNT.0;
        if perms == old {
            return Ok(end);
        }
        Self::check_becoming_data(g, huge, (at, end), new_perms)?;
        let page_size = match size {
            crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
            crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
        };
        let cuts = usize::from(rb < at) + usize::from(end < re);
        if cuts != 0 && !g.has_room(huge.len(), cuts) {
            return Err(AddressSpaceError::MappingLimit);
        }
        // `hugetlb_vm_op_split`.
        if (at - rb) & (page_size - 1) != 0 || (end - rb) & (page_size - 1) != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let head = ((at - rb) / page_size) as usize;
        let middle = ((end - at) / page_size) as usize;
        let mut middle_frames = Vec::new();
        let mut tail_frames = Vec::new();
        if huge.try_reserve(cuts).is_err()
            || middle_frames.try_reserve_exact(middle).is_err()
            || tail_frames
                .try_reserve_exact(((re - end) / page_size) as usize)
                .is_err()
        {
            return Err(AddressSpaceError::AllocationFailed);
        }

        // The mapping leaves the table and comes back in up to three parts, which
        // own all of its frames whatever becomes of a leaf.
        let mut region = huge.remove(index);
        tail_frames.extend(region.frames.drain(head + middle..));
        middle_frames.extend(region.frames.drain(head..));
        let mut leaves = Ok(());
        for (i, frame) in middle_frames.iter().enumerate() {
            let va = VirtAddr::new(at + i as u64 * page_size);
            let _ = self.unmap_huge_leaf(va, size);
            leaves = leaves.and(self.map_huge_leaf(va, frame.phys(), size, perms));
        }
        let file_index = region.index;
        let mut place = index;
        if head != 0 {
            region.len = at - rb;
            huge.insert(place, region);
            place += 1;
        }
        huge.insert(
            place,
            HugeRegion {
                base: VirtAddr::new(at),
                index: file_index.wrapping_add(head as u64),
                len: end - at,
                perms,
                size,
                frames: middle_frames,
            },
        );
        if end < re {
            huge.insert(
                place + 1,
                HugeRegion {
                    base: VirtAddr::new(end),
                    index: file_index.wrapping_add((head + middle) as u64),
                    len: re - end,
                    perms: old,
                    size,
                    frames: tail_frames,
                },
            );
        }
        leaves.map(|()| end)
    }

    /// `mprotect_fixup`'s `may_expand_vm` for the part `[lo, hi)` of one mapping.
    fn check_becoming_data(
        g: &RegionTable,
        huge: &[HugeRegion],
        (lo, hi): (u64, u64),
        new_perms: &crate::pkeys::Protection,
    ) -> Result<(), AddressSpaceError> {
        if !new_perms.bounds_data() {
            return Ok(());
        }
        let mapped = huge.iter().fold(g.mapped_bytes(), |total, region| {
            total.saturating_add(region.len)
        });
        if !new_perms.address_space_holds(mapped.saturating_add(hi - lo)) {
            return Ok(());
        }
        let prot = new_perms.prot();
        Self::check_mremap_growth_limits_locked(
            g,
            huge,
            prot,
            g.bytes_becoming_data(huge, lo, hi, prot),
            new_perms.data_limits(),
        )
    }

    /// Linux-compat `madvise(base, len, advice)` for MADV_DONTNEED
    /// (4) and MADV_FREE (8). For every page in `[base, base + len)`
    /// whose backing frame is non-zero, this routine:
    ///
    /// 1. Tears down the leaf PTE for that page (invlpg fires).
    /// 2. Synchronously shoots down remote TLB translations for the span
    ///    (after the region lock, as Linux `zap_pte_range` does for
    ///    anonymous pages), then releases the underlying
    ///    frames through the COW-aware batched free (which honours the
    ///    refcount table — a frame still shared with another address
    ///    space stays live; only sole-owner frames return to the buddy
    ///    allocator). Unlike `munmap`, `madvise_dontneed` leaves the VMA
    ///    live and accessible without a subsequent `mmap`, so remote TLBs
    ///    must be invalidated before returning (otherwise a peer CPU with
    ///    a stale writable TLB entry can silently write to the retired
    ///    frame without faulting while `phys[i] == 0`, losing those
    ///    writes when the TLB entry later evicts and faults in a fresh
    ///    zero page).
    /// 3. Sets the per-page `phys[i]` slot back to the zero sentinel,
    ///    so the next user-mode access takes the demand-paging path
    ///    in `demand_alloc_page` and gets a freshly-zeroed frame.
    ///
    /// A shared mapping of a file lets go of its pages too (`zap_vma_range_batched`), and
    /// the next access finds them in the file ([`shared_on_demand`]). Other SHARED mappings,
    /// and those of the kernel's own pages (`LOCK_EXEMPT`), keep what they have, since
    /// nothing would bring it back. What a private hugetlb mapping has in the range reads
    /// as zero afterwards; a part of a huge page at the end stays as it is.
    ///
    /// The mappings of the range are gone through in order ([`Self::discard_walk`]):
    /// - `Err(OutOfRange)` at the first one that is locked, or that `base` lies in inside a
    ///   huge page. The ones before it have given their pages back.
    /// - `Err(Unmapped)` if there is a hole. What is mapped has given its pages back.
    /// - `Err(AllocationFailed)` if a huge page that others hold could not be replaced
    ///   ([`Self::clear_huge_pages`]). The rest is done.
    /// - `Err(AlignmentMismatch)` for misaligned `base`; length rounds up.
    ///
    /// MADV_FREE takes the lazy path instead, see [`Self::madvise_free`].
    pub fn madvise_dontneed(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        self.discard(lo, hi, false, |perms| perms.contains(RegionPerms::LOCKED))
    }

    /// [`Self::madvise_dontneed`] for locked mappings as well (`MADV_DONTNEED_LOCKED`). They
    /// stay locked, and a page that comes back is locked again.
    pub fn madvise_dontneed_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        self.discard(lo, hi, false, |_| false)
    }

    /// What `madvise` returns for `MADV_COLD` and `MADV_PAGEOUT`, hints that change nothing
    /// here: they are not for locked and hugetlb mappings (`can_madv_lru_vma`).
    pub fn madvise_cold(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let locked = |perms: RegionPerms| perms.contains(RegionPerms::LOCKED);
        Self::discard_walk(&huge, &regions, lo, hi, true, locked).1
    }

    /// `mm/madvise.c::madvise_walk_vmas` for the advice that gives pages back: how far into
    /// `[lo, hi)` it gets, and its result. The first mapping that the advice is not for ends
    /// the walk with EINVAL (`OutOfRange`): one of base pages that `refuses` picks, or a
    /// hugetlb one (`madvise_dontneed_free_valid_vma`) if `no_huge`, or if the walk would
    /// begin inside one of its pages. A hole is ENOMEM (`Unmapped`) after all the rest.
    fn discard_walk(
        huge: &[HugeRegion],
        regions: &RegionTable,
        lo: u64,
        hi: u64,
        no_huge: bool,
        refuses: impl Fn(RegionPerms) -> bool,
    ) -> (u64, Result<(), AddressSpaceError>) {
        if lo == hi {
            return (lo, Ok(()));
        }
        let refused_huge = huge
            .iter()
            .filter(|r| r.base.as_u64() < hi && lo < r.base.as_u64().saturating_add(r.len))
            .map(|r| (r.base.as_u64().max(lo), r.size.bytes()))
            .filter(|(at, size)| no_huge || at & (size - 1) != 0)
            .map(|(at, _)| at);
        let refused = regions
            .overlapping(lo, hi)
            .find(|r| refuses(r.perms))
            .map(|r| r.base.as_u64().max(lo));
        match refused_huge.chain(refused).min() {
            Some(stop) => (stop, Err(AddressSpaceError::OutOfRange)),
            None if Self::mappings_covered_prefix_end(huge, regions, lo, hi) < hi => {
                (hi, Err(AddressSpaceError::Unmapped))
            }
            None => (hi, Ok(())),
        }
    }

    /// Give back the pages of `[lo, hi)`, as far as [`Self::discard_walk`] gets.
    fn discard(
        &self,
        lo: u64,
        hi: u64,
        no_huge: bool,
        refuses: impl Fn(RegionPerms) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let quiesced = self.quiesce_swap();
        let vma_guard = self.vma_transaction.lock();
        let (stop, walked) = {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            Self::discard_walk(&huge, &regions, lo, hi, no_huge, refuses)
        };
        // A part at a time, so that neither the time with the regions locked nor
        // the list of released frames grows with the length (Linux zaps in
        // batches), and from one mapping to the next. The VMA transaction keeps
        // interrupts off in between: answer the CPUs that wait for this one to
        // acknowledge a shootdown.
        let mut next = lo;
        while next < stop {
            let Some(from) = self.next_mapped(next, stop) else {
                break;
            };
            next = dontneed_window_end(from, stop);
            self.dontneed_window(from, next)?;
            if self.root.as_u64() != 0 {
                self.zap_shared_window(from, next, shared_on_demand)?;
            }
            narf_lib::sync::service_masked_work();
        }
        drop(vma_guard);
        drop(quiesced);
        self.clear_huge_pages(lo, stop).and(walked)
    }

    /// `__unmap_hugepage_range` for the huge pages that lie in `[at, hi)` as a whole: those
    /// of private mappings read as zero from now on. Those of a shared mapping belong to its
    /// file, which still has them.
    ///
    /// A private mapping has all of its pages from the start, so it has the empty ones at
    /// once. A page that it alone has is cleared where it is. One that a device has pinned,
    /// or that a fork has yet to copy, stays as it is for them, and the mapping gets another.
    /// Pins and forks take their references under the lock that is held here from the look at
    /// the references until the page is done. It is let go of after each page, and the VMA
    /// transaction is not held, since this takes time.
    ///
    /// LINUX-GAP: the mapping keeps the pages, which Linux gives back to the pool, reserved
    /// for it. If the pool has none for one that others have, that one stays where it is, and
    /// this is `AllocationFailed`; on Linux the next access is SIGBUS.
    fn clear_huge_pages(&self, mut at: u64, hi: u64) -> Result<(), AddressSpaceError> {
        let mut result = Ok(());
        // For the next page that others have too.
        let mut spare: Option<crate::hugepage::HugeFrame> = None;
        loop {
            let mut huge = self.huge_regions.lock();
            let next = huge
                .iter()
                .enumerate()
                .filter(|(_, region)| !region.perms.contains(RegionPerms::SHARED))
                .filter_map(|(place, region)| {
                    let (base, size) = (region.base.as_u64(), region.size.bytes());
                    let index = at.saturating_sub(base).div_ceil(size);
                    region.frames.get(index as usize)?;
                    let page = base + index * size;
                    (page + size <= hi).then_some((page, place, index as usize))
                })
                .min();
            let Some((page, place, index)) = next else {
                break;
            };
            let region = &mut huge[place];
            let (old, size, perms) = (region.frames[index], region.size, region.perms);
            let end = page + size.bytes();
            if crate::hugepage::hugepage_refs(old) == 1 {
                // SAFETY: the mapping has the page, and the lock keeps it there. A program
                // that stores to it at the same time loses the store or keeps it, as it would
                // with a page that is unmapped.
                unsafe { zero_huge_page(old, perms.contains(RegionPerms::EXEC)) };
                at = end;
                continue;
            }
            let Some(new) = spare.take_if(|spare| spare.size() == size) else {
                drop(huge);
                let unfit = core::mem::replace(&mut spare, empty_huge_page(size, old.node()));
                unfit.into_iter().for_each(crate::hugepage::free_hugepage);
                if spare.is_none() {
                    result = Err(AddressSpaceError::AllocationFailed);
                    at = end;
                }
                continue;
            };
            let va = VirtAddr::new(page);
            self.notify_invalidate(page, end, crate::mmu_notifier::MmuNotifierEvent::Clear);
            let _ = self.unmap_huge_leaf(va, size);
            let gone = match self.map_huge_leaf(va, new.phys(), size, perms) {
                Ok(()) => {
                    region.frames[index] = new;
                    old
                }
                Err(error) => {
                    // The page tables that the old leaf was in are still there.
                    let _ = self.map_huge_leaf(va, old.phys(), size, perms);
                    result = Err(error);
                    new
                }
            };
            drop(huge);
            crate::hugepage::free_hugepage(gone);
            at = end;
        }
        spare.into_iter().for_each(crate::hugepage::free_hugepage);
        result
    }

    /// [`Self::madvise_dontneed`] for the private pages of `[lo, hi)`, locked ones
    /// included. The caller holds the VMA transaction and keeps swap transitions out.
    fn dontneed_window(&self, lo: u64, hi: u64) -> Result<(), AddressSpaceError> {
        let mut to_release: TcbChunks<crate::frame::PhysFrame> = TcbChunks::new();
        // Collect the frames to free outside the lock. We stamp
        // `phys[i] = 0` AND tear down the leaf PTE while we hold the
        // lock, so a concurrent demand-fault observes a consistent
        // (unbacked, unmapped) page. The previous shape deferred the
        // PTE teardown past the lock drop, where the deferred walk
        // could strip a leaf a racing thread had just re-installed —
        // the same stale-walk family as the old `punch_fixed`, with
        // the same "backed bookkeeping over an absent PTE" terminal
        // state (an infinite-#PF loop before `demand_alloc_page`
        // learned to self-heal it).
        {
            let mut g = self.regions.lock();
            if g.swap_in_transit(lo, hi) {
                return Err(AddressSpaceError::NotImplemented);
            }
            self.discard_swap_range(&mut g, lo, hi);
            // Nothing below fails. Fire in this
            // region-lock hold, before any leaf or frame of the range retires.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Clear);
            g.for_each_overlapping_mut(lo, hi, |r| {
                let rb = r.base.as_u64();
                let re = rb.saturating_add(r.len);
                if rb >= hi || re <= lo {
                    return;
                }
                // The vDSO, or a ring that the kernel uses too: a fault would
                // put an empty page in the place of theirs.
                if r.perms.contains(RegionPerms::LOCK_EXEMPT) {
                    return;
                }
                // SHARED region (vDSO / vvar / SysV shmem) — its frames
                // are BORROWED from a global singleton / external
                // registry, not allocated by this AS. Freeing them here
                // returns a live, externally-owned frame to the buddy,
                // which re-hands it out as another task's page table →
                // the cross-AS double-free behind the "marginal-buddy"
                // corruption. Every sibling teardown path
                // (`unmap_region`, `punch_fixed`) skips SHARED for
                // exactly this reason; MADV_DONTNEED must too. What it does
                // to the pages of files is up to `zap_shared_window`.
                if r.perms.contains(RegionPerms::SHARED) {
                    return;
                }
                let start_v = lo.max(rb);
                let end_v = hi.min(re);
                let start_i = ((start_v - rb) >> 12) as usize;
                let end_i = ((end_v - rb) >> 12) as usize;
                let backed_end = end_i.min(r.phys.len());
                let backed_start = start_i.min(backed_end);
                // Clear the whole page-aligned intersection under ONE root lock
                // and a single upper-level walk, rather than re-locking the root
                // and walking PML4→PT for every resident page. This is the
                // intersection with one live private VMA; the region lock keeps
                // its ownership stable while the helper clears the run. Missing
                // leaves (unfaulted holes) are benign.
                // LOCAL invalidation only — the extracted frames are parked
                // in the deferred-flush quarantine below, whose broadcast
                // runs before any parked backing can be reused.
                // An implicit sparse tail cannot contain a leaf: faulting one
                // would first extend `phys` through that index while holding
                // this same region lock. Limit the walk to the explicit prefix,
                // matching Linux's page-table walk over allocated tables.
                if self.root.as_u64() != 0 && backed_start < backed_end {
                    // SAFETY: the region lock pins backing until the broadcast below.
                    unsafe { self.unmap_region_window_local(r, backed_start, backed_end) };
                }
                // The implicit sparse tail is already demand-zero: it has no
                // leaf, frame, rmap owner, or metadata slot to retire.
                let released = to_release.len();
                r.phys
                    .for_each_chunk_mut(backed_start, backed_end, |first, slots| {
                        for (offset, slot) in slots.iter_mut().enumerate() {
                            let i = first + offset;
                            let p = *slot;
                            if p.raw() == 0 {
                                continue;
                            }
                            // Retire the reverse-map entry before the frame returns to
                            // the buddy, exactly as `free_region_frames` does on the
                            // ordinary unmap path. Zeroing `phys[i]` makes the later
                            // teardown skip this page, so MADV_DONTNEED/FREE is the only
                            // place to drop its rmap owner; omitting it leaked a stale
                            // (root, va) onto every reclaimed frame (Linux
                            // free_pages_prepare's "nonzero mapcount" invariant).
                            let va = VirtAddr::new(rb + (i as u64) * 4096);
                            crate::rmap::remove(p, self.root, va);
                            to_release.push(crate::frame::PhysFrame::new(p));
                            *slot = PhysAddr::new(0);
                        }
                    });
                if to_release.len() != released {
                    r.note_pages_gone();
                }
            });
            // Every frame queued for release above left a backing slot in
            // this table (in-place writes, invisible to the insert/remove
            // accounting primitives).
            g.acct.note_peak();
            g.acct.resident_pages = g
                .acct
                .resident_pages
                .saturating_sub(to_release.len() as u64);
        }
        if !to_release.is_empty() {
            // Shoot down remote TLB entries after releasing `regions` (an
            // `IrqSafeSpinLock`) and before returning frames to the buddy or
            // returning to userspace while the VMA remains live.
            self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) >> 12);
        }
        if !to_release.is_empty() && self.root.as_u64() != 0 {
            // `to_release` is authoritative data backing only. The batched
            // allocator path consults COW ownership once per touched shard;
            // frames shared with another AS remain live.
            to_release.pieces().for_each(crate::frame::free_frame_batch);
        }
        Ok(())
    }

    /// Page-align `[base, base + len)` for `madvise`. `AlignmentMismatch` /
    /// `OutOfRange` are EINVAL. What lies above user memory is a hole.
    fn advised_range(base: VirtAddr, len: u64) -> Result<(u64, u64), AddressSpaceError> {
        if base.as_u64() & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let lo = base.as_u64();
        let rounded = len
            .checked_add(0xFFF)
            .map(|value| value & !0xFFF)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let hi = lo
            .checked_add(rounded)
            .ok_or(AddressSpaceError::OutOfRange)?;
        Ok((lo, hi))
    }

    /// `mm/madvise.c::madvise_walk_vmas` for the guard advice: the mapped
    /// spans of `[lo, hi)` the walk reaches, and its result. VMAs are visited
    /// in address order; one failing `is_valid_guard_vma` (`VM_SPECIAL` —
    /// here LOCK_EXEMPT — hugetlb, or `VM_LOCKED` unless `allow_locked`)
    /// stops the walk with EINVAL (`OutOfRange`) AFTER the earlier VMAs were
    /// processed; a hole only records ENOMEM (`Unmapped`) and the walk
    /// carries on, so the mapped parts are still processed.
    ///
    /// `huge_stop` is [`Self::guard_huge_stop`], taken before the region lock
    /// (huge -> regular is the lock order).
    fn guard_walk(
        g: &RegionTable,
        lo: u64,
        hi: u64,
        huge_stop: u64,
        allow_locked: bool,
    ) -> (TcbChunks<(u64, u64)>, Result<(), AddressSpaceError>) {
        let mut spans: TcbChunks<(u64, u64)> = TcbChunks::new();
        let mut cursor = lo;
        let mut hole = false;
        let mut no_room = false;
        let mut invalid = huge_stop < hi;
        for r in g.overlapping(lo, hi) {
            let rb = r.base.as_u64().max(lo);
            let re = r.base.as_u64().saturating_add(r.len).min(hi);
            if rb >= huge_stop {
                break;
            }
            if r.perms.contains(RegionPerms::LOCK_EXEMPT)
                || (!allow_locked && r.perms.contains(RegionPerms::LOCKED))
            {
                invalid = true;
                break;
            }
            if rb > cursor {
                hole = true;
            }
            if let Some(last) = spans.last_mut().filter(|last| last.1 == rb) {
                last.1 = re;
            } else if spans.try_reserve(1).is_err() {
                no_room = true;
                break;
            } else {
                spans.push((rb, re));
            }
            cursor = re;
        }
        let result = if no_room {
            Err(AddressSpaceError::AllocationFailed)
        } else if invalid {
            Err(AddressSpaceError::OutOfRange)
        } else if hole || cursor < hi {
            Err(AddressSpaceError::Unmapped)
        } else {
            Ok(())
        };
        (spans, result)
    }

    /// Start of the first hugetlb VMA in `[lo, hi)` (clamped to `lo`), or
    /// `hi`: hugetlb VMAs live in their own table, and the first one is where
    /// an otherwise valid guard walk stops with EINVAL.
    fn guard_huge_stop(&self, lo: u64, hi: u64) -> u64 {
        self.huge_regions
            .lock()
            .iter()
            .filter(|r| r.base.as_u64() < hi && lo < r.base.as_u64() + r.len)
            .map(|r| r.base.as_u64().max(lo))
            .min()
            .unwrap_or(hi)
    }

    /// `madvise(MADV_GUARD_INSTALL)` (`mm/madvise.c::madvise_guard_install`):
    /// every page of the range faults with SIGSEGV until
    /// `MADV_GUARD_REMOVE`, and its current contents are gone — private
    /// pages are released exactly as `MADV_DONTNEED` releases them; shared
    /// pages only lose their leaves (the frames belong to the page cache or a
    /// shared object, whose data comes back once the guard is removed). Pages that
    /// their file hands out again are let go of, as for `MADV_DONTNEED`.
    ///
    /// Errors and partial progress follow [`Self::guard_walk`]. An address
    /// space has at most `vm.max_map_count` separate runs of guard pages; a call
    /// that would make more is `AllocationFailed` and changes nothing.
    ///
    /// No page is mapped under a marker once this returned, whatever other
    /// threads do meanwhile. The markers go in BEFORE the pages are released, so
    /// a fault that starts later sees them, and one that is on its way already
    /// loses its claim with them. The VMA transaction is held from the first
    /// marker to the last page, as Linux holds the lock of the VMA: no `mremap` or
    /// `munmap` comes between a marker and its page.
    pub fn madvise_guard_install(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let _quiesced = self.quiesce_swap();
        let _vma_guard = self.vma_transaction.lock();
        let huge_stop = self.guard_huge_stop(lo, hi);
        let (spans, walk) = {
            let mut g = self.regions.lock();
            let (spans, walk) = Self::guard_walk(&g, lo, hi, huge_stop, false);
            let new = spans
                .iter()
                .filter(|(start, end)| !g.guard_pages.joins(*start, *end))
                .count();
            if new != 0 && (g.guard_pages.len() + new) as u64 > max_map_count() {
                return Err(AddressSpaceError::AllocationFailed);
            }
            for &(start, end) in &spans {
                g.guard_pages.insert(start, end);
                // A fault that has its claim fills the page without this lock.
                // It finds the claim gone and gives the frame back.
                g.demand_pages.retain_outside(start, end);
                // A marked page refuses pins from here on and loses its leaf
                // below (Linux MADV_GUARD_INSTALL zaps the range).
                self.notify_invalidate(start, end, crate::mmu_notifier::MmuNotifierEvent::Clear);
            }
            (spans, walk)
        };
        let windows = spans
            .iter()
            .flat_map(|&(start, end)| dontneed_windows(start, end));
        for (from, to) in windows {
            // Private pages, swapped ones included.
            let mut zapped = self.dontneed_window(from, to);
            if zapped.is_ok() && self.root.as_u64() != 0 {
                zapped =
                    self.zap_shared_window(from, to, |perms| perms.contains(RegionPerms::SHARED));
            }
            if let Err(error) = zapped {
                // Never leave a marker over a page that is still mapped.
                let mut g = self.regions.lock();
                for &(start, end) in &spans {
                    g.drop_guards(start, end);
                }
                return Err(error);
            }
            narf_lib::sync::service_masked_work();
        }
        walk
    }

    /// Take the leaves of the pages in `[lo, hi)` of the shared regions that `takes`
    /// picks by their permissions, and their reverse-map owners (Linux
    /// `zap_vma_range`). The regions let go of pages that come back from their file
    /// ([`shared_on_demand`]) and keep other borrowed frames. The root is live and the
    /// VMA transaction is held. `AllocationFailed` has changed nothing.
    fn zap_shared_window(
        &self,
        lo: u64,
        hi: u64,
        takes: fn(RegionPerms) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let taken = |r: &Region| takes(r.perms);
        if !self.regions.lock().overlapping_any(lo, hi, taken) {
            return Ok(());
        }
        // The pages of a region in the window, as far as they may have frames.
        let window = |r: &Region| {
            let rb = r.base.as_u64();
            let last = ((hi.min(rb.saturating_add(r.len)) - rb) >> 12) as usize;
            let last = last.min(r.phys.len());
            let first = ((lo.max(rb) - rb) >> 12) as usize;
            (first.min(last), last)
        };
        // Who moves a page counts the references to it, and holds this too.
        let _owners = lock_address_space_shared_mapping_transaction(self.identity());
        let mut g = self.regions.lock();
        let leaving: usize = g
            .overlapping(lo, hi)
            .filter(|r| taken(r) && shared_on_demand(r.perms))
            .map(|r| {
                let (first, last) = window(r);
                let slots = r.phys.indexed_range(first, last);
                slots.filter(|(_, phys)| phys.raw() != 0).count()
            })
            .sum();
        let mut released: TcbChunks<PhysAddr> = TcbChunks::new();
        released
            .try_reserve(leaving)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        // Nothing below fails.
        self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Clear);
        let (mut zapped, mut shmem) = (false, 0);
        g.for_each_overlapping_mut(lo, hi, |r| {
            let (first, last) = window(r);
            if !taken(r) || first == last {
                return;
            }
            // SAFETY: the region lock pins the shared region's backing; the
            // broadcast below runs before it is released.
            unsafe { self.unmap_region_window_local(r, first, last) };
            let rb = r.base.as_u64();
            let lets_go = shared_on_demand(r.perms);
            let before = released.len();
            r.phys.for_each_chunk_mut(first, last, |at, slots| {
                for (index, slot) in (at..).zip(slots) {
                    let phys = *slot;
                    if phys.raw() == 0 {
                        continue;
                    }
                    let page = VirtAddr::new(rb + index as u64 * 4096);
                    crate::rmap::remove(phys, self.root, page);
                    if lets_go {
                        released.push(phys);
                        *slot = PhysAddr::new(0);
                    }
                }
            });
            if RegionAcct::is_shmem(r.perms) {
                shmem += released.len() - before;
            }
            zapped = true;
        });
        // What is let go of counts as shared, and that of shared memory as that too.
        let kind = RegionPerms::SHARED | RegionPerms::SHMEM;
        g.acct.sub_resident(kind, shmem as u64);
        g.acct
            .sub_resident(RegionPerms::SHARED, (released.len() - shmem) as u64);
        // Before the region lock goes: whoever holds it next takes a page
        // without leaf and owner for one that no CPU can reach.
        if zapped {
            self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) >> 12);
        }
        drop(g);
        for phys in released {
            release_shared_phys(phys);
        }
        Ok(())
    }

    /// `madvise(MADV_GUARD_REMOVE)` (`madvise_guard_remove`): drop the guard
    /// markers in the range and nothing else — an unguarded page faults in
    /// as it would have (zero-fill, or the file/shared data). Locked VMAs are
    /// allowed here, unlike install. Errors as for install.
    pub fn madvise_guard_remove(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let huge_stop = self.guard_huge_stop(lo, hi);
        let mut g = self.regions.lock();
        let (spans, walk) = Self::guard_walk(&g, lo, hi, huge_stop, true);
        // Only a hole in the middle of a run makes one more of them.
        if spans
            .iter()
            .any(|(start, end)| g.guard_pages.splits(*start, *end))
            && g.guard_pages.len() as u64 >= max_map_count()
        {
            return Err(AddressSpaceError::AllocationFailed);
        }
        for (start, end) in spans {
            g.drop_guards(start, end);
        }
        walk
    }

    /// Whether the page at `va` carries a guard marker.
    pub fn is_guard_page(&self, va: VirtAddr) -> bool {
        self.regions.lock().guard_pages.contains(va.as_u64())
    }

    /// Linux-shaped lazy `madvise(MADV_FREE)`: mark the range's resident
    /// pages discardable WITHOUT unmapping them. Each present leaf gets the
    /// software `LAZYFREE` bit with DIRTY + ACCESSED cleared and stays
    /// present and writable, so a later store re-dirties it purely in
    /// hardware — no fault, no refault, no zero-fill. Pages still clean when
    /// memory pressure looks are discarded without IO by
    /// [`Self::discard_lazyfree_pages`].
    ///
    /// The prior implementation collapsed MADV_FREE into MADV_DONTNEED
    /// (eager release), which made every freed-then-reused page pay the full
    /// demand-fault + zero path: 1.44 ms per freed-and-rewritten 4 MiB
    /// against Linux's 0.40 ms, the whole stress-ng --madvise gap.
    ///
    /// Errors and partial progress are those of [`Self::madvise_dontneed`], but this is
    /// for anonymous memory only (`madvise_free_single_vma`): a mapping of a file, of shared
    /// memory or of huge pages ends it with `OutOfRange` like a locked one. A page that is
    /// swapped out is dropped, which costs less than reading it back. aarch64 keeps the
    /// eager collapse until its paging helper lands.
    pub fn madvise_free(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advised_range(base, len)?;
        let refuses =
            |perms: RegionPerms| perms.contains(RegionPerms::LOCKED) || !perms.is_anonymous();
        #[cfg(not(target_arch = "x86_64"))]
        return self.discard(lo, hi, true, refuses);
        #[cfg(target_arch = "x86_64")]
        {
            let _quiesced = self.quiesce_swap();
            let mut marked = 0u64;
            let (stop, walked) = {
                let huge = self.huge_regions.lock();
                let mut regions = self.regions.lock();
                let (stop, walked) = Self::discard_walk(&huge, &regions, lo, hi, true, refuses);
                if !regions.swap_in_transit(lo, stop) {
                    self.discard_swap_range(&mut regions, lo, stop);
                }
                regions.for_each_overlapping(lo, stop, |r| {
                    let rb = r.base.as_u64();
                    let re = rb.saturating_add(r.len);
                    let start_v = lo.max(rb);
                    let end_v = stop.min(re);
                    let start_i = ((start_v - rb) >> 12) as usize;
                    let end_i = ((end_v - rb) >> 12) as usize;
                    for (first, slots) in r.phys.chunks(start_i, end_i) {
                        if self.root.as_u64() == 0 {
                            break;
                        }
                        for (window, run) in slots.chunks(64).enumerate() {
                            let backed_v = rb + (first + window * 64) as u64 * 4096;
                            // A pinned page is not marked: a device may write
                            // it after this call without setting DIRTY, and
                            // the pin carries no dirty mark for its release
                            // (Linux's unpinner marks the folio dirty
                            // instead). Pins are taken under the region lock
                            // held here.
                            let pinned = pinned_slots_mask(run);
                            for &phys in run {
                                crate::swap_cache::before_lazy_free(phys);
                            }
                            // SAFETY: identity-mapped; the run lies in a
                            // bookkept region of this AS and the region lock
                            // keeps it stable through the batched walk.
                            marked += unsafe {
                                crate::x86_64::paging::lazyfree_mark_4kb_local_range(
                                    self.root,
                                    VirtAddr::new(backed_v),
                                    run.len() as u64,
                                    |page| pinned & (1 << page) == 0,
                                )
                            }
                            .unwrap_or(0);
                        }
                    }
                });
                if marked != 0 {
                    regions.lazyfree.set(true);
                }
                (stop, walked)
            };
            // Remote CPUs may cache these leaves with DIRTY already set,
            // letting stores skip the D-bit assist that records a rewrite.
            // One broadcast retires those entries before the mark means
            // anything to the discard pass.
            if marked > 0 {
                self.flush_region_broadcast(base, (stop - lo) >> 12);
            }
            walked
        }
    }

    /// Discard still-clean `MADV_FREE` pages — the IO-free first tier of
    /// anonymous reclaim, run before swap-based eviction. Walks this
    /// space's private anonymous regions and retires every leaf whose
    /// `LAZYFREE` bit survives with DIRTY still clear (see
    /// `lazyfree_take_clean_4kb_range` for the walker-race contract);
    /// rewritten pages lose the mark and stay resident, and so do pages
    /// pinned for device or kernel access, which a device may have written
    /// without setting DIRTY. Returns the number of pages freed, stopping
    /// once `max_pages` have been collected.
    #[cfg(target_arch = "x86_64")]
    pub fn discard_lazyfree_pages(&self, max_pages: usize) -> usize {
        self.discard_lazyfree_pages_for(&crate::reclaim::ReclaimCtx::global(max_pages))
    }

    /// [`Self::discard_lazyfree_pages`] for the pass of `ctx`: up to its target, of
    /// the pages that lie on its node if it has one.
    #[cfg(target_arch = "x86_64")]
    pub fn discard_lazyfree_pages_for(&self, ctx: &crate::reclaim::ReclaimCtx) -> usize {
        use crate::x86_64::paging::LazyFree;

        let (node, max_pages) = (ctx.node, ctx.target_pages);
        if self.root.as_u64() == 0 || max_pages == 0 || !self.regions.lock().lazyfree.get() {
            return 0;
        }
        let mut freed: Vec<crate::frame::PhysFrame> = Vec::new();
        if freed.try_reserve(max_pages.min(4096)).is_err() {
            return 0;
        }
        {
            let mut g = self.regions.lock();
            let root = self.root;
            let mut budget = max_pages;
            // Given-up pages may be left, or there may be some once a mapping is
            // not locked any more.
            let mut left = false;
            g.for_each_overlapping_mut(0, Self::USER_HALF_END, |r| {
                left |= budget == 0 || r.perms.contains(RegionPerms::LOCKED);
                if budget == 0 {
                    return;
                }
                if r.perms.contains(RegionPerms::LOCKED)
                    || r.perms.contains(RegionPerms::SHARED)
                    || r.perms.contains(RegionPerms::FILE_DEMAND)
                    || r.phys.is_empty()
                {
                    return;
                }
                let rb = r.base.as_u64();
                // Collect (phys, va) pairs under the same region lock that
                // keeps the phys slots stable, then retire bookkeeping for
                // exactly the taken pages.
                let mut taken: Vec<(PhysAddr, u64)> = Vec::new();
                if taken.try_reserve(r.phys.allocated_slots()).is_err() {
                    left = true;
                    return;
                }
                for (first, slots) in r.phys.chunks(0, r.phys.len()) {
                    for (window, run) in slots.chunks(64).enumerate() {
                        // Never discard a page pinned for device access
                        // (Linux try_to_unmap_one: an extra reference
                        // restores the PTE). Pins are taken under the region
                        // lock held here, so the mask is exact.
                        let pinned = pinned_slots_mask(run);
                        // SAFETY: identity-mapped; this allocated backing
                        // block stays stable under the region lock.
                        let _ = unsafe {
                            crate::x86_64::paging::lazyfree_take_clean_4kb_range(
                                root,
                                VirtAddr::new(rb + (first + window * 64) as u64 * 4096),
                                run.len() as u64,
                                |page| {
                                    let phys = run[page as usize].raw();
                                    if pinned & (1 << page) != 0 {
                                        LazyFree::Keep
                                    } else if node.is_some_and(|node| {
                                        crate::frame::node_for_phys(phys) != node
                                    }) {
                                        left = true;
                                        LazyFree::Leave
                                    } else {
                                        LazyFree::Take
                                    }
                                },
                                |phys, va| taken.push((phys, va.as_u64())),
                            )
                        };
                    }
                }
                // The discarded pages leave this region's translation in the
                // same lock hold that zeroes their slots; their frames are
                // freed only after the lock drops.
                let first = taken.iter().map(|&(_, va)| va).min();
                let last = taken.iter().map(|&(_, va)| va).max();
                if let (Some(first), Some(last)) = (first, last) {
                    self.notify_invalidate(
                        first,
                        last.saturating_add(4096),
                        crate::mmu_notifier::MmuNotifierEvent::Clear,
                    );
                }
                // Every taken page must be retired — the helper walks whole
                // regions, and leaving one unmapped but bookkept would strand
                // a "backed" slot over an absent PTE. The budget therefore
                // only limits which regions are visited, not this loop.
                for &(phys, va) in taken.iter() {
                    let index = ((va - rb) >> 12) as usize;
                    // Mirror madvise_dontneed's per-page retirement: drop the
                    // rmap owner before the frame can return to the buddy and
                    // stamp the slot demand-zero.
                    crate::rmap::remove(phys, root, VirtAddr::new(va));
                    r.store_backing(index, PhysAddr::new(0));
                    freed.push(crate::frame::PhysFrame::new(phys));
                }
                budget = budget.saturating_sub(taken.len());
            });
            g.lazyfree.set(left);
            // Every discarded lazyfree page zeroed a backing slot above
            // (in-place writes, invisible to the insert/remove accounting
            // primitives).
            g.acct.note_peak();
            g.acct.resident_pages = g.acct.resident_pages.saturating_sub(freed.len() as u64);
            // Before the region lock goes: a fault may give a discarded page a
            // new frame at once, and then no CPU may read the old one any more.
            // No VMA transaction keeps others from the range here.
            if !freed.is_empty() {
                self.flush_region_broadcast(VirtAddr::new(0), Self::USER_HALF_END >> 12);
            }
        }
        if freed.is_empty() {
            return 0;
        }
        // Linux has them on the lists of file pages, which need no swap either.
        let mut tally = crate::vmstat::ReclaimTally::new(ctx, true);
        for frame in &freed {
            tally.scanned(frame.start_address(), 1);
            tally.stolen(frame.start_address(), 1);
            let event = crate::vmstat::VmEvent::Pglazyfreed;
            crate::memcg::count_event_at(frame.start_address(), event, 1);
        }
        crate::vmstat::count_event(crate::vmstat::VmEvent::Pglazyfreed, freed.len() as u64);
        crate::frame::free_frame_batch(&freed);
        freed.len()
    }

    /// PTE-walk helper for `change_perms_range`. For each page in
    /// each region: unmap_4kb to recover the phys + clear the
    /// leaf PTE, then map_4kb with the new perms to reinstall.
    /// invlpg is issued by both calls, so the CPU's TLB observes
    /// the new flags on the next access.
    ///
    /// # Safety
    /// Identity-map contract identical to `unmap_region_leaves_local`.
    /// Region.phys must remain valid for the duration of the
    /// call; we only re-target the same phys.
    #[cfg(target_arch = "x86_64")]
    unsafe fn rewrite_perms_pages<'a>(
        &self,
        regions: impl Iterator<Item = &'a Region>,
        total_pages: u64,
        guards: &GuardRanges,
        cow_readonly: bool,
    ) {
        use crate::x86_64::paging::{rewrite_4kb_scatter_range, TLB_SINGLE_PAGE_FLUSH_CEILING};
        if self.root.as_u64() == 0 {
            return;
        }
        // Batched-shootdown shape (Linux `flush_tlb_mm_range`): every
        // leaf-PTE rewrite below is followed by a tagged invalidation, either
        // ONE ranged request per region (small
        // batches — mprotect) or ONE full non-global flush for the whole
        // call (large batches — fork's whole-AS COW WRITE-strip via
        // `rematerialize`). The previous per-page `unmap_4kb` broadcast +
        // ack-wait cost thousands of IPI round-trips per fork of a large
        // process (~0.5 s each, unbounded when an AP acked slowly) — the
        // stress-ng --sigrt fork-phase crawl.
        // A nonzero lifetime PCID can remain cached on any CPU where this AS
        // ran. Tag 0 flushes on context switch and needs remote invalidation
        // only while CLONE_VM permits concurrent execution.
        let broadcast = self.needs_remote_tlb_invalidation();
        let use_full_flush = broadcast && total_pages > TLB_SINGLE_PAGE_FLUSH_CEILING;
        for r in regions {
            // Fork rematerialize (`cow_readonly`) only re-marks the COW regions
            // clone_for_fork touched; every other region's perms are unchanged,
            // so its live PTEs are already correct — skip it entirely.
            if cow_readonly && !r.perms.contains(RegionPerms::COW) {
                continue;
            }
            // PROT_NONE: tear down the leaf PTEs without freeing
            // the underlying frames (region.phys still owns them).
            // The next mprotect-back-to-RW just re-installs.
            if r.perms.prot_only().0 == 0 {
                // SAFETY: same identity-map invariant. The range helper holds
                // the root lock once and completes local invalidation.
                unsafe { self.unmap_region_leaves_local(r) };
            } else {
                // Fork rematerialize: clone_for_fork inc_ref'd every private
                // page, so ALL of them must become read-only — skip the O(pages)
                // per-page COW refcount lookup and force RO. mprotect and the
                // other callers keep the exact per-page writability decision.
                for (first, slots) in r.phys.chunks(0, r.phys.len()) {
                    let base = VirtAddr::new(r.base.as_u64() + first as u64 * 4096);
                    let slots = guard_masked(
                        guards,
                        base.as_u64(),
                        slots,
                        r.perms.contains(RegionPerms::SHARED),
                    );
                    let slots: &[PhysAddr] = &slots;
                    let cow_counts = if cow_readonly {
                        None
                    } else {
                        r.perms
                            .contains(RegionPerms::COW)
                            .then(|| crate::frame::cow::sharers_batch(slots))
                    };
                    // A backing chunk has at most 64 pages.
                    let mut installed = 0u64;
                    // SAFETY: region ownership remains stable under the caller's
                    // region lock. The helper skips zero lazy sentinels, holds the
                    // page-table root lock once, and completes local invalidation.
                    // Its one possible error is no memory for a page table that
                    // is missing: those pages have no leaf, as before, and fault
                    // in.
                    let _ = unsafe {
                        rewrite_4kb_scatter_range(
                            self.root,
                            base,
                            slots,
                            |i, p| {
                                let writable = if cow_readonly {
                                    false
                                } else {
                                    let cow_count =
                                        cow_counts.as_ref().map_or(0, |counts| counts[i]);
                                    user_page_writable_at_count(r.perms, p, cow_count)
                                };
                                user_leaf_flags(r.perms, writable, p)
                            },
                            |i| installed |= 1 << i,
                        )
                    };
                    if installed != 0 {
                        self.record_owners(r.perms, base, slots, installed);
                    }
                }
            }
            let region_pages = (r.len + 0xFFF) >> 12;
            if broadcast && !use_full_flush && region_pages > 0 {
                crate::tlb_shootdown::shootdown_owned(
                    self.root.as_u64(),
                    crate::tlb_shootdown::ShootdownRequest::for_range(
                        self.translation_tag(),
                        r.base.as_u64(),
                        region_pages,
                    ),
                );
            }
        }
        if use_full_flush {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag()),
            );
        }
    }

    /// Record the reverse-map owner of every page in `installed`, a bit for each
    /// of `slots` (the backing of the pages from `base`), whose leaf the caller
    /// has just installed in a region with `perms`. The caller holds the region
    /// lock and no page-table lock.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn record_owners(
        &self,
        perms: RegionPerms,
        base: VirtAddr,
        slots: &[PhysAddr],
        installed: u64,
    ) {
        debug_assert!(slots.len() <= 64);
        let pages = || {
            slots
                .iter()
                .enumerate()
                .filter(move |(i, _)| (installed >> i) & 1 != 0)
                .map(move |(i, &phys)| (phys, VirtAddr::new(base.as_u64() + i as u64 * 4096)))
        };
        // Best-effort batch, as in `materialize_window`.
        let mut entries = Vec::new();
        if entries
            .try_reserve_exact(installed.count_ones() as usize)
            .is_ok()
        {
            entries.extend(pages().map(|(phys, page)| (phys, self.root, page)));
            crate::rmap::add_multi(&entries);
        } else {
            for (phys, page) in pages() {
                crate::rmap::add(phys, self.root, page);
            }
        }
        for (phys, page) in pages() {
            self.mark_if_locked(perms, phys, page.as_u64());
        }
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn rewrite_perms_pages<'a>(
        &self,
        regions: impl Iterator<Item = &'a Region>,
        _total_pages: u64,
        guards: &GuardRanges,
        cow_readonly: bool,
    ) {
        use crate::aarch64::paging::rewrite_4kb_scatter_range;
        if self.root.as_u64() == 0 {
            return;
        }
        for r in regions {
            // Fork rematerialize (`cow_readonly`): only the COW regions
            // clone_for_fork touched need re-marking; skip the rest.
            if cow_readonly && !r.perms.contains(RegionPerms::COW) {
                continue;
            }
            if r.perms.prot_only().0 == 0 {
                // SAFETY: see x86_64 variant. The helper clears every leaf
                // under one root lock and one inner-shareable TLBI sequence.
                unsafe { self.unmap_region_leaves_local(r) };
                continue;
            }
            // Fork rematerialize: every private page was inc_ref'd, so all become
            // read-only — skip the per-page COW refcount lookup and force RO.
            for (first, slots) in r.phys.chunks(0, r.phys.len()) {
                let base = VirtAddr::new(r.base.as_u64() + first as u64 * 4096);
                let slots = guard_masked(
                    guards,
                    base.as_u64(),
                    slots,
                    r.perms.contains(RegionPerms::SHARED),
                );
                let slots: &[PhysAddr] = &slots;
                let cow_counts = if cow_readonly {
                    None
                } else {
                    r.perms
                        .contains(RegionPerms::COW)
                        .then(|| crate::frame::cow::sharers_batch(slots))
                };
                // A backing chunk has at most 64 pages.
                let (mut cleared, mut installed) = (0u64, 0u64);
                // SAFETY: region ownership stays stable under the caller's region
                // lock. The helper performs one complete break-before-make
                // transaction and leaves zero backing sentinels unmapped. Its one
                // possible error is no memory for a page table that is missing:
                // the pages from there on have no leaf then, keep the owner they
                // had, as after PROT_NONE, and fault in.
                let _ = unsafe {
                    rewrite_4kb_scatter_range(
                        self.root,
                        base,
                        slots,
                        |i, p| {
                            let writable = if cow_readonly {
                                false
                            } else {
                                let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[i]);
                                user_page_writable_at_count(r.perms, p, cow_count)
                            };
                            user_leaf_flags(r.perms, writable, p)
                        },
                        |i| cleared |= 1 << i,
                        |i| installed |= 1 << i,
                    )
                };
                if installed & !cleared != 0 {
                    self.record_owners(r.perms, base, slots, installed & !cleared);
                }
            }
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn rewrite_perms_pages<'a>(
        &self,
        _regions: impl Iterator<Item = &'a Region>,
        _total_pages: u64,
        _guards: &GuardRanges,
        _cow_readonly: bool,
    ) {
    }

    /// One fused fork pass building the child address space region by
    /// region: each parent region's metadata and backing list are cloned
    /// once, straight into the child's index, while every resident private
    /// page has the child's COW owner retained and the parent leaf
    /// write-protected when this fork's retain is the frame's sole→shared
    /// transition. Pages already shared were made read-only by the fork
    /// that first shared them and are skipped entirely, so repeated forks
    /// never re-touch settled leaves (Linux `copy_page_range`'s wrprotect
    /// shape); absent lazy leaves need no descriptor update. The child's
    /// clones drop the LOCKED bits (Linux clears VM_LOCKED_MASK in the
    /// child), and SHARED regions retain either their VMA-level owner or their
    /// explicitly registry-owned frames instead of COW owners. The child's
    /// mappings of shared memory start without a page: a fault gets it from the
    /// file, as in Linux, whose `vma_needs_copy` skips them. Runs of
    /// adjacent newly-shared writable pages
    /// are protected with one descriptor walk per run, and a broadcast
    /// fork that restricts more than a small ceiling of pages coalesces
    /// remote invalidation into one full flush.
    ///
    /// `reserve_per_region` publishes through a per-region index
    /// reservation instead of the caller's whole-index reservation, so the
    /// kernel-test failure hook can fail the Nth region's reservation.
    ///
    /// Failure contract: regions already inserted into `child_regions` are
    /// owned by the child — its Drop balances their retains — while the
    /// region being built has exactly its already-retained prefix rolled
    /// back here before the error returns; later regions are untouched.
    ///
    /// # Safety
    /// The caller must hold the VMA transaction, the `parent` region lock,
    /// and the shared-owner transaction; keep every backing frame stable;
    /// and `self.root` must be zero (metadata-only address space) or a
    /// live identity-reachable page-table root.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn fork_share_regions_into(
        &self,
        parent: &RegionTable,
        child_regions: &mut RegionTable,
        reserve_per_region: bool,
    ) -> Result<(), AddressSpaceError> {
        // `dup_mmap` leaves a VM_DONTCOPY mapping out, and copies no page of a
        // VM_WIPEONFORK one.
        let copied = |region: &&Region| !region.perms.contains(RegionPerms::DONT_FORK);
        // `dup_mmap` asks for each accounted mapping. It takes no walk where all of
        // them together are allowed.
        let account = RegionPerms::ACCOUNT;
        let mut charge = Committed::new();
        let total_vm = Some(parent.mapped_bytes() >> 12);
        if charge
            .try_charge(parent.acct.account_bytes >> 12, total_vm)
            .is_err()
        {
            for region in parent.iter().filter(copied) {
                if region.perms.contains(account) {
                    charge.join(parent.enough_memory(account, region.len)?);
                }
            }
        }
        let mut retain = crate::frame::cow::begin_fork_retain();
        let root_live = self.root.as_u64() != 0;

        #[cfg(target_arch = "x86_64")]
        use crate::x86_64::paging::TLB_SINGLE_PAGE_FLUSH_CEILING;
        #[cfg(target_arch = "x86_64")]
        let broadcast = self.needs_remote_tlb_invalidation();
        #[cfg(target_arch = "x86_64")]
        let mut changed_pages = 0u64;
        #[cfg(target_arch = "x86_64")]
        let mut protect_run = |base: VirtAddr, pages: u64| {
            #[cfg(feature = "kernel-test")]
            FORK_WRITE_PROTECTED_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            if !root_live {
                return Ok(());
            }
            // SAFETY: the run is inside stable, ordinary Region backing and
            // `self.root` is live.
            let changed = unsafe {
                crate::x86_64::paging::write_protect_4kb_range_existing(self.root, base, pages)
            }
            .map_err(|_| AddressSpaceError::OutOfRange)?;
            changed_pages += changed;
            // Per-run remote invalidation up to the ceiling; past it, the
            // single full flush after the walk covers every restricted leaf.
            if broadcast && changed != 0 && changed_pages <= TLB_SINGLE_PAGE_FLUSH_CEILING {
                crate::tlb_shootdown::shootdown_owned(
                    self.root.as_u64(),
                    crate::tlb_shootdown::ShootdownRequest::for_range(
                        self.translation_tag(),
                        base.as_u64(),
                        pages,
                    ),
                );
            }
            Ok::<(), AddressSpaceError>(())
        };
        #[cfg(target_arch = "aarch64")]
        let protect_run = |base: VirtAddr, pages: u64| {
            #[cfg(feature = "kernel-test")]
            FORK_WRITE_PROTECTED_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            if !root_live {
                return Ok(());
            }
            // SAFETY: same stable ordinary-region contract. The architecture
            // helper publishes the AP changes and performs inner-shareable
            // invalidation before returning.
            unsafe {
                crate::aarch64::paging::write_protect_4kb_range_existing(self.root, base, pages)
            }
            .map(|_| ())
            .map_err(|_| AddressSpaceError::OutOfRange)
        };

        for region in parent.iter().filter(copied) {
            let phys = if vma_advice::wiped_on_fork(region.perms) {
                Ok(crate::region_backing::RegionBacking::new())
            } else if shmem_on_demand(region.perms) {
                // As if reclaim had taken every page from the child.
                let mut untouched = crate::region_backing::RegionBacking::new();
                untouched.resize(region.phys.len(), PhysAddr::new(0));
                Ok(untouched)
            } else {
                region.phys.share_area();
                region.phys.try_clone()
            };
            let mut phys = match phys {
                Ok(phys) => phys,
                Err(_) => {
                    if !reserve_per_region {
                        child_regions.finish_sorted_build();
                    }
                    return Err(AddressSpaceError::AllocationFailed);
                }
            };
            let mut perms = region.perms;
            perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
            let shared = perms.contains(RegionPerms::SHARED);
            // Linux page_needs_cow_for_dma: a pinned private page is copied
            // for the child now. The parent keeps it exclusive (and writable
            // if it was), so a GPU/DMA pin keeps aliasing the parent's memory
            // instead of a frame left shared with the child. Like Linux, whose
            // test is the COW mapping and not the PTE write bit, this ignores
            // the region's current protection: after mprotect(PROT_READ), a
            // later PROT_WRITE would otherwise split the parent away from its
            // pin. Every resident private frame is owned by this address space
            // (private FILE_DEMAND faults install private copies), and special
            // mappings cannot be pinned. Copies are not COW retains: they are
            // installed only after the region succeeds.
            let mut copies: Vec<(usize, PhysAddr)> = Vec::new();
            // (retained prefix, error) of a failed region.
            let mut failure = None;
            if !shared {
                let writable = perms.contains(RegionPerms::WRITE);
                'chunks: for (chunk_first, slots) in phys.chunks(0, phys.len()) {
                    let mut run_start = None;
                    for (offset, page) in slots.iter().enumerate() {
                        let page_index = chunk_first + offset;
                        let selected = if page.raw() == 0 {
                            false
                        } else {
                            // Sample both markers before retain, the pin
                            // first: a pin on its way out becomes a hold, and
                            // a hold publishes its owner decrement before it
                            // clears its marker, so no unprotected mapping is
                            // missed.
                            let pinned = crate::frame::cow::is_dma_pinned(*page);
                            let got = crate::frame::cow::is_got(*page);
                            if pinned {
                                match copy_pinned_for_child(*page) {
                                    Ok(copy) => copies.push((page_index, copy)),
                                    Err(error) => {
                                        failure = Some((page_index, error));
                                        break 'chunks;
                                    }
                                }
                                false
                            } else {
                                // A page a pipe holds is shared like any
                                // other. The pipe is an owner beside the
                                // mapping, so more than one owner does not say
                                // that the parent's leaf is read-only already.
                                (retain.retain(*page) || got) && writable
                            }
                        };
                        if selected {
                            run_start.get_or_insert(page_index);
                        } else if let Some(start) = run_start.take() {
                            let pages = (page_index - start) as u64;
                            let base = VirtAddr::new(region.base.as_u64() + start as u64 * 4096);
                            if let Err(error) = protect_run(base, pages) {
                                failure = Some((page_index + 1, error));
                                break 'chunks;
                            }
                        }
                    }
                    if let Some(start) = run_start {
                        let pages = (chunk_first + slots.len() - start) as u64;
                        let base = VirtAddr::new(region.base.as_u64() + start as u64 * 4096);
                        if let Err(error) = protect_run(base, pages) {
                            failure = Some((chunk_first + slots.len(), error));
                            break 'chunks;
                        }
                    }
                }
            }
            if failure.is_none()
                && reserve_per_region
                && child_regions.try_reserve_nodes(1).is_err()
            {
                failure = Some((phys.len(), AddressSpaceError::AllocationFailed));
            }
            if let Some((retained, error)) = failure {
                // Copied slots were never retained: clear them so the retain
                // rollback skips them, then release the copies.
                for (index, copy) in copies {
                    *phys.get_mut(index).expect("copied slot") = PhysAddr::new(0);
                    crate::frame::free_frame(crate::frame::PhysFrame::new(copy));
                }
                if !shared {
                    rollback_backing_retain(&phys, retained);
                }
                if !reserve_per_region {
                    child_regions.finish_sorted_build();
                }
                return Err(error);
            }
            for (index, copy) in copies {
                *phys.get_mut(index).expect("copied slot") = copy;
            }
            let child_region = Region {
                base: region.base,
                len: region.len,
                perms,
                phys,
            };
            if shared {
                retain_shared_frames(&child_region);
            }
            if reserve_per_region {
                assert!(child_regions.insert_reserved(child_region).is_none());
            } else {
                child_regions.push_sorted_reserved(child_region);
            }
        }
        if !reserve_per_region {
            child_regions.finish_sorted_build();
        }
        child_regions.settle_commit(charge);

        #[cfg(target_arch = "x86_64")]
        if broadcast && changed_pages > TLB_SINGLE_PAGE_FLUSH_CEILING {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag()),
            );
        }
        Ok(())
    }

    /// Snapshot of the region list — returns an owned `Vec<Region>`
    /// so callers can iterate without holding the lock.
    pub fn regions_snapshot(&self) -> Vec<Region> {
        self.regions.lock().snapshot()
    }

    /// Total virtual bytes covered by base-page and hardware-huge regions.
    ///
    /// Unlike [`Self::regions_snapshot`], this does not clone each region's
    /// per-page backing vector. It is safe to use from exit/OOM accounting,
    /// where allocating metadata proportional to a dying task's address space
    /// can otherwise turn memory pressure into a kernel allocator panic.
    pub fn mapped_bytes(&self) -> u64 {
        self.memory_stats().mapped_bytes
    }

    /// Page-table frames this address space owns: its root and every marked
    /// table in the user half (Linux `mm_pgtables_bytes(mm) / PAGE_SIZE`).
    /// Walked, not counted, so it is diagnostic; 0 off x86_64.
    pub fn page_table_frames(&self) -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            if self.root.raw() == 0 {
                return 0;
            }
            crate::x86_64::paging::count_marked_tables(self.root, 0..256)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }

    /// Allocation-free aggregate virtual/resident memory accounting.
    ///
    /// The result includes base-page and hardware-huge regions. Lazy base-page
    /// slots whose physical entry is zero contribute virtual bytes but not
    /// resident pages.
    pub fn memory_stats(&self) -> AddressSpaceMemoryStats {
        let mut stats = AddressSpaceMemoryStats::default();
        {
            let huge = self.huge_regions.lock();
            for region in huge.iter() {
                stats.mapped_bytes = stats.mapped_bytes.saturating_add(region.len);
                let page_bytes = region.frames.first().map_or(0, |frame| frame.size_bytes());
                stats.resident_pages = stats
                    .resident_pages
                    .saturating_add((region.frames.len() as u64).saturating_mul(page_bytes >> 12));
                if RegionAcct::shared_resident_accountable(region.perms) {
                    stats.shared_resident_pages = stats.shared_resident_pages.saturating_add(
                        (region.frames.len() as u64).saturating_mul(page_bytes >> 12),
                    );
                }
                if RegionAcct::data_stack_accountable(region.perms) {
                    stats.data_stack_bytes = stats.data_stack_bytes.saturating_add(region.len);
                }
                if RegionAcct::exec_accountable(region.perms) {
                    stats.exec_bytes = stats.exec_bytes.saturating_add(region.len);
                }
                stats.hugetlb_bytes = stats
                    .hugetlb_bytes
                    .saturating_add((region.frames.len() as u64).saturating_mul(page_bytes));
                if region.perms.contains(RegionPerms::WRITE)
                    && !region.perms.contains(RegionPerms::EXEC)
                {
                    stats.writable_nonexec_bytes =
                        stats.writable_nonexec_bytes.saturating_add(region.len);
                }
            }
        }
        {
            // Base-page regions come from the maintained mm-counters — O(1),
            // not a table walk. /proc status/stat/statm reads hit this on
            // every render (stress-ng --mlock does one per bogo op).
            let regions = self.regions.lock();
            stats.mapped_bytes = stats.mapped_bytes.saturating_add(regions.acct.mapped_bytes);
            stats.resident_pages = stats
                .resident_pages
                .saturating_add(regions.acct.resident_pages);
            stats.shared_resident_pages = stats
                .shared_resident_pages
                .saturating_add(regions.acct.shared_resident_pages);
            stats.data_stack_bytes = stats
                .data_stack_bytes
                .saturating_add(regions.acct.data_stack_bytes);
            stats.shmem_resident_pages = regions.acct.shmem_resident_pages;
            stats.stack_bytes = regions.acct.stack_bytes;
            stats.exec_bytes = stats.exec_bytes.saturating_add(regions.acct.exec_bytes);
            let swapped = regions.swap_pages.len();
            stats.swapped_pages = swapped.saturating_sub(regions.swap_poisoned) as u64;
            stats.writable_nonexec_bytes = stats
                .writable_nonexec_bytes
                .saturating_add(regions.acct.wnx_bytes);
            stats.locked_bytes = stats.locked_bytes.saturating_add(regions.acct.locked_bytes);
            // Huge mappings come and go whole, and are in both.
            stats.peak_resident_pages = stats
                .resident_pages
                .saturating_add(regions.acct.peak() - regions.acct.resident_pages);
            let shrunk = regions
                .acct
                .peak_mapped_bytes
                .saturating_sub(regions.acct.mapped_bytes);
            stats.peak_mapped_bytes = stats.mapped_bytes.saturating_add(shrunk);
        }
        stats
    }

    /// Length of the region whose start address is exactly `base`.
    pub fn region_len_at_base(&self, base: VirtAddr) -> Option<u64> {
        let base = base.as_u64();
        if let Some(len) = self
            .huge_regions
            .lock()
            .iter()
            .find(|region| region.base.as_u64() == base)
            .map(|region| region.len)
        {
            return Some(len);
        }
        // Exact-base lookup through the ordered index — O(log n). The former
        // linear `.iter().find()` made every /proc status/stat read walk the
        // whole table (proc_task_info resolves the stack VMA's length per
        // read; stress-ng --mlock reads status once per bogo op while growing
        // the table, turning the stressor quadratic).
        self.regions.lock().get(base).map(|region| region.len)
    }

    /// Materialise all pending regions into actual page-table entries.
    ///
    /// This full walk is intended for address-space construction (exec/fork).
    /// Incremental mapping paths should use [`Self::materialize_range`] so one
    /// mmap does not revisit every page installed by every earlier mmap.
    ///
    /// # Safety
    /// The AS must have been constructed via `new_for_user`; its architecture
    /// page-table root must remain live for the duration of the call.
    pub unsafe fn materialize(&self) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded from this method's contract.
        let result = unsafe { self.materialize_window(None) };
        self.mark_locked_pages(0, Self::USER_HALF_END);
        result
    }

    /// Materialize only the VMA named by `receipt` if that exact publication
    /// remains current. A racing replacement invalidates the receipt and is
    /// left completely untouched.
    ///
    /// # Safety
    /// The address-space root must remain live for the duration of the call.
    pub unsafe fn materialize_mapping(
        &self,
        receipt: MappingReceipt,
    ) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        // SAFETY: the transaction is held and the live-root requirement is
        // forwarded from this method's contract.
        unsafe { self.materialize_mapping_locked(receipt) }
    }

    /// Transaction-held counterpart of [`Self::materialize_mapping`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`], and the
    /// address-space root must remain live.
    pub unsafe fn materialize_mapping_locked(
        &self,
        receipt: MappingReceipt,
    ) -> Result<(), AddressSpaceError> {
        if !self.mapping_receipt_current_locked(receipt) {
            return Err(AddressSpaceError::StaleMapping);
        }
        // SAFETY: the receipt supplies a validated aligned user range and the
        // caller supplies the live-root contract.
        unsafe { self.materialize_range(receipt.base, receipt.len) }
    }

    /// Remove only the VMA named by `receipt`. If a peer replaced, split, or
    /// moved it, return `StaleMapping` without touching the peer's mapping.
    pub fn rollback_mapping(&self, receipt: MappingReceipt) -> Result<(), AddressSpaceError> {
        let _vma_guard = self.vma_transaction.lock();
        let _shared_guard = receipt
            .shared
            .then(|| lock_address_space_shared_mapping_transaction(self.identity()));
        // SAFETY: both structural transactions required by the receipt's
        // sharedness are held in canonical VMA -> shared order.
        unsafe { self.rollback_mapping_locked(receipt) }
    }

    /// Transaction-held counterpart of [`Self::rollback_mapping`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`]. If `receipt` names
    /// a shared VMA, it must then hold
    /// [`with_address_space_shared_mapping_transaction`].
    pub unsafe fn rollback_mapping_locked(
        &self,
        receipt: MappingReceipt,
    ) -> Result<(), AddressSpaceError> {
        if !self.mapping_receipt_current_locked(receipt) {
            return Err(AddressSpaceError::StaleMapping);
        }
        self.punch_fixed_locked_with_shared(receipt.base, receipt.len, receipt.shared)
    }

    /// The caller holds the VMA transaction, making this validation stable
    /// until that transaction is released.
    fn mapping_receipt_current_locked(&self, receipt: MappingReceipt) -> bool {
        if receipt.address_space_id != self.identity() {
            return false;
        }
        let regions = self.regions.lock();
        regions.mapping_id(receipt.base.as_u64()) == Some(receipt.mapping_id)
            && regions.get(receipt.base.as_u64()).is_some_and(|region| {
                region.len == receipt.len
                    && region.perms.contains(RegionPerms::SHARED) == receipt.shared
            })
    }

    /// Materialise only recorded base-page mappings intersecting
    /// `[base, base + len)`.
    ///
    /// The region lock stays held while current backing metadata is translated
    /// into PTEs. This is load-bearing under `CLONE_VM`: taking a cloned Region
    /// snapshot and installing it after dropping the lock would let a racing
    /// munmap free its frames before this walk used them.
    ///
    /// # Safety
    /// Same live-root requirement as [`Self::materialize`]. `base` and `len`
    /// must describe a non-empty, page-aligned range in the user half.
    pub unsafe fn materialize_range(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError> {
        let lo = base.as_u64();
        if lo & 0xFFF != 0 || len == 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let hi = lo
            .checked_add(len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        // SAFETY: range validation above plus the caller's live-root contract.
        let result = unsafe { self.materialize_window(Some((lo, hi))) };
        self.mark_locked_pages(lo, hi);
        result
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn materialize_window(
        &self,
        window: Option<(u64, u64)>,
    ) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_4kb, map_4kb_scatter_range, MapError};
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let regions = self.regions.lock();
        let scan = window.unwrap_or((0, Self::USER_HALF_END));
        for r in regions.overlapping(scan.0, scan.1) {
            // PROT_NONE region: bookkeeping is recorded but no PTE
            // installed. User-mode access faults with P=0 (page
            // not present), which `frame::x86_64::trap` reports
            // as a clean SEGV-equivalent. Used for stack guard
            // pages + post-mprotect(PROT_NONE) regions.
            if r.perms.prot_only().0 == 0 {
                continue;
            }
            let rb = r.base.as_u64();
            let re = rb + r.len;
            let (first, last) = match window {
                Some((lo, hi)) => {
                    let first = core::cmp::max(rb, lo);
                    let last = core::cmp::min(re, hi);
                    if first >= last {
                        continue;
                    }
                    (((first - rb) >> 12) as usize, ((last - rb) >> 12) as usize)
                }
                None => (0, r.phys.len()),
            };
            // Clamp to the materialized phys prefix: a demand-paged region has no
            // phys slot (and no PTE to install) for pages past it — they fault in
            // individually. Keeps a windowed materialize from slicing a short list.
            let last = last.min(r.phys.len());
            let first = first.min(last);

            for (first, slice) in r.phys.chunks(first, last) {
                let slice = guard_masked(
                    &regions.guard_pages,
                    r.base.as_u64() + ((first as u64) << 12),
                    slice,
                    r.perms.contains(RegionPerms::SHARED),
                );
                // A swap-out batch still owns the frames it is writing: the
                // leaf holds its swap entry.
                let slice = evicting_masked(
                    &regions.swap_pages,
                    r.base.as_u64() + ((first as u64) << 12),
                    slice,
                );
                let slice: &[PhysAddr] = &slice;
                let cow_counts = r
                    .perms
                    .contains(RegionPerms::COW)
                    .then(|| crate::frame::cow::sharers_batch(slice));

                let window_base = crate::VirtAddr::new(r.base.as_u64() + ((first as u64) << 12));
                // Batched PTE install: ONE root-lock acquisition + ONE 4-level walk
                // per 512-page group (the helper caches the PT across a group),
                // versus a per-page lock + full walk. This is the dominant cost of
                // constructing a forked child AS; the parent rematerialize path
                // already uses the same helper via `install_region_leaves_local`.
                // Lazy (phys == 0) slots are skipped by the helper so their PTE
                // stays absent and first access demand-faults with P=0.
                // SAFETY: `self.root` is a valid PML4 per the `new_for_user`
                // contract; every VA lies within this region whose backing was
                // length-checked at map_region.
                let install = unsafe {
                    map_4kb_scatter_range(self.root, window_base, slice, |index, phys| {
                        let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                        user_leaf_flags(
                            r.perms,
                            user_page_writable_at_count(r.perms, phys, cow_count),
                            phys,
                        )
                    })
                };
                if install.is_err() {
                    // The batched helper deliberately has partial-progress
                    // semantics: a later allocation/collision failure leaves the
                    // successfully installed prefix present. Recover through the
                    // old scalar path so every installed leaf gains its rmap entry
                    // and `AlreadyMapped` remains idempotent. Fresh fork children
                    // stay on the all-batched fast path; only error/re-materialize
                    // cases pay the repeated walks. The rmap commit is batched
                    // like the fast path below — one lock hold per touched shard
                    // instead of one per leaf — and flushed before any error
                    // return so the installed prefix keeps its owners; the
                    // entries vector is best-effort and falls back to the
                    // per-leaf add if it cannot be allocated.
                    let mut entries = Vec::new();
                    let batched = entries.try_reserve_exact(slice.len()).is_ok();
                    let mut failed = None;
                    for (index, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                        let flags = user_leaf_flags(
                            r.perms,
                            user_page_writable_at_count(r.perms, p, cow_count),
                            p,
                        );
                        let v = crate::VirtAddr::new(window_base.as_u64() + ((index as u64) << 12));
                        // SAFETY: same validated root/range/backing contract as the
                        // batched attempt above.
                        match unsafe { map_4kb(self.root, v, p, flags) } {
                            Ok(()) | Err(MapError::AlreadyMapped) => {
                                if batched {
                                    entries.push((p, self.root, v));
                                } else {
                                    crate::rmap::add(p, self.root, v);
                                }
                            }
                            Err(MapError::EncounteredHugePage) => {
                                failed = Some(AddressSpaceError::Overlap);
                                break;
                            }
                            // No memory for a page table.
                            Err(MapError::FrameExhausted) => {
                                failed = Some(AddressSpaceError::AllocationFailed);
                                break;
                            }
                            Err(MapError::NonCanonical) => {
                                failed = Some(AddressSpaceError::OutOfRange);
                                break;
                            }
                            Err(_) => {
                                failed = Some(AddressSpaceError::Overlap);
                                break;
                            }
                        }
                    }
                    if batched {
                        crate::rmap::add_multi(&entries);
                    }
                    if let Some(error) = failed {
                        return Err(error);
                    }
                    continue;
                }
                // Record the reverse mapping for every installed leaf. rmap shards
                // by phys — a separate lock from the page tables — so the expensive
                // 4-level walk was already amortised above; this is an O(1) insert
                // per page. Lazy (phys == 0) slots are not installed, so skip them.
                // One batch commit per touched shard instead of one lock hold per
                // leaf; the entries vector is best-effort and falls back to the
                // per-leaf add if it cannot be allocated.
                let mut entries = Vec::new();
                if entries.try_reserve_exact(slice.len()).is_ok() {
                    for (k, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        entries.push((
                            p,
                            self.root,
                            crate::VirtAddr::new(window_base.as_u64() + ((k as u64) << 12)),
                        ));
                    }
                    crate::rmap::add_multi(&entries);
                } else {
                    for (k, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        let v = crate::VirtAddr::new(window_base.as_u64() + ((k as u64) << 12));
                        crate::rmap::add(p, self.root, v);
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn materialize_window(
        &self,
        window: Option<(u64, u64)>,
    ) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_4kb, map_4kb_scatter_range, MapError};
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let regions = self.regions.lock();
        let scan = window.unwrap_or((0, Self::USER_HALF_END));
        for r in regions.overlapping(scan.0, scan.1) {
            // PROT_NONE region: no PTE installed. See x86_64
            // counterpart for rationale.
            if r.perms.prot_only().0 == 0 {
                continue;
            }
            let rb = r.base.as_u64();
            let re = rb + r.len;
            let (first, last) = match window {
                Some((lo, hi)) => {
                    let first = core::cmp::max(rb, lo);
                    let last = core::cmp::min(re, hi);
                    if first >= last {
                        continue;
                    }
                    (((first - rb) >> 12) as usize, ((last - rb) >> 12) as usize)
                }
                None => (0, r.phys.len()),
            };
            // Clamp to the materialized phys prefix: a demand-paged region has no
            // phys slot (and no PTE to install) for pages past it — they fault in
            // individually. Keeps a windowed materialize from slicing a short list.
            let last = last.min(r.phys.len());
            let first = first.min(last);
            for (first, slice) in r.phys.chunks(first, last) {
                let slice = guard_masked(
                    &regions.guard_pages,
                    r.base.as_u64() + ((first as u64) << 12),
                    slice,
                    r.perms.contains(RegionPerms::SHARED),
                );
                let slice: &[PhysAddr] = &slice;
                let cow_counts = r
                    .perms
                    .contains(RegionPerms::COW)
                    .then(|| crate::frame::cow::sharers_batch(slice));
                let window_base = crate::VirtAddr::new(r.base.as_u64() + ((first as u64) << 12));
                // Batched PTE install: ONE root-lock + ONE table walk per 512-page
                // group, versus per-page. Mirrors the x86_64 counterpart and the
                // parent `install_region_leaves_local`; the dominant cost of a
                // forked child AS. Lazy (phys == 0) slots are skipped by the helper.
                // SAFETY: root is valid per `new_for_user`; every VA lies within
                // this region whose backing was length-checked at map_region.
                let install = unsafe {
                    map_4kb_scatter_range(self.root, window_base, slice, |index, phys| {
                        let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                        user_leaf_flags(
                            r.perms,
                            user_page_writable_at_count(r.perms, phys, cow_count),
                            phys,
                        )
                    })
                };
                if install.is_err() {
                    // Preserve the scalar materialize contract on the batched
                    // helper's partial-progress/error path. This records rmaps for
                    // an installed prefix and keeps repeat materialization
                    // idempotent without penalising a fresh child address space.
                    // The rmap commit is batched like the fast path below and
                    // flushed before any error return so the installed prefix
                    // keeps its owners; the entries vector is best-effort and
                    // falls back to the per-leaf add if it cannot be allocated.
                    let mut entries = Vec::new();
                    let batched = entries.try_reserve_exact(slice.len()).is_ok();
                    let mut failed = None;
                    for (index, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        let cow_count = cow_counts.as_ref().map_or(0, |counts| counts[index]);
                        let flags = user_leaf_flags(
                            r.perms,
                            user_page_writable_at_count(r.perms, p, cow_count),
                            p,
                        );
                        let v = crate::VirtAddr::new(window_base.as_u64() + ((index as u64) << 12));
                        // SAFETY: same validated root/range/backing contract as the
                        // batched attempt above.
                        match unsafe { map_4kb(self.root, v, p, flags) } {
                            Ok(()) | Err(MapError::AlreadyMapped) => {
                                if batched {
                                    entries.push((p, self.root, v));
                                } else {
                                    crate::rmap::add(p, self.root, v);
                                }
                            }
                            // No memory for a page table.
                            Err(MapError::NoFrame) => {
                                failed = Some(AddressSpaceError::AllocationFailed);
                                break;
                            }
                            Err(MapError::NonCanonical) => {
                                failed = Some(AddressSpaceError::OutOfRange);
                                break;
                            }
                            Err(_) => {
                                failed = Some(AddressSpaceError::Overlap);
                                break;
                            }
                        }
                    }
                    if batched {
                        crate::rmap::add_multi(&entries);
                    }
                    if let Some(error) = failed {
                        return Err(error);
                    }
                    continue;
                }
                // Reverse-map every installed leaf (rmap shards by phys, a separate
                // lock from the page tables; the costly walk was amortised above).
                // One batch commit per touched shard instead of one lock hold per
                // leaf; the entries vector is best-effort and falls back to the
                // per-leaf add if it cannot be allocated.
                let mut entries = Vec::new();
                if entries.try_reserve_exact(slice.len()).is_ok() {
                    for (k, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        entries.push((
                            p,
                            self.root,
                            crate::VirtAddr::new(window_base.as_u64() + ((k as u64) << 12)),
                        ));
                    }
                    crate::rmap::add_multi(&entries);
                } else {
                    for (k, &p) in slice.iter().enumerate() {
                        if p.raw() == 0 {
                            continue;
                        }
                        let v = crate::VirtAddr::new(window_base.as_u64() + ((k as u64) << 12));
                        crate::rmap::add(p, self.root, v);
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn materialize_window(
        &self,
        _window: Option<(u64, u64)>,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Force-rewrite every existing PTE to match the current region
    /// permission and per-page COW metadata. Unlike [`materialize`] (which
    /// skips already-mapped pages), this tears down and reinstalls every leaf
    /// PTE so writable leaves shared by a new fork child become read-only.
    ///
    /// This remains an explicit whole-address-space repair/revalidation helper.
    /// [`clone_for_fork`] performs its own transition-based parent
    /// write-protection and does not require a caller-side rematerialize pass.
    ///
    /// # Safety
    /// - Identity map of the low 4 GiB must be live.
    /// - `self.root` must be a valid page-table root allocated by
    ///   `new_for_user`.
    /// - May be called while `self` is the active translation root — the
    ///   architecture permission-rewrite helper invalidates every changed
    ///   leaf before installing its replacement.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn rematerialize(&self) -> Result<(), AddressSpaceError> {
        // Hold the regions lock across the rewrite: cloning a snapshot and
        // rewriting after the drop (the previous shape) let a racing
        // munmap/MAP_FIXED overlap from a sibling thread free a frame and
        // then have the deferred rewrite re-install a PTE over it. See
        // `change_perms_range` for why the under-lock batched flush is
        // deadlock-safe.
        let g = self.regions.lock();
        let snapshot = g.snapshot();
        // SAFETY: identity-map live; `root` valid from `new_for_user`.
        // `cow_readonly = true`: fork-COW WRITE-strip. Every private page was
        // inc_ref'd by clone_for_fork so all become read-only; skip the per-page
        // refcount lookup and leave non-COW (e.g. MAP_SHARED) regions untouched.
        let total_pages = snapshot
            .iter()
            .map(|region| (region.len + 0xFFF) >> 12)
            .sum();
        // SAFETY: the held regions lock keeps `snapshot` backing stable, and
        // the method's contract requires a live identity-reachable root.
        unsafe { self.rewrite_perms_pages(snapshot.iter(), total_pages, &g.guard_pages, true) };
        drop(g);
        Ok(())
    }

    /// # Safety
    /// Unsupported-architecture stub: a no-op that never touches page tables,
    /// so it has no preconditions. Present only to keep the API uniform.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn rematerialize(&self) -> Result<(), AddressSpaceError> {
        Ok(())
    }

    /// Duplicate this address space for a `fork(2)`-style child.
    ///
    /// **Copy-on-write.** Per region, the child shares the
    /// parent's physical frames — `frame::cow::inc_ref(phys)` is called on
    /// every resident page so the frame allocator knows two owners (or more,
    /// for nested forks) share the page. The returned `AddressSpace` carries
    /// the same `Region.phys` Vec, except for shared memory, whose pages the
    /// child faults in from the file, and both regions retain their authoritative
    /// POSIX WRITE permission while gaining the internal COW marker. Page-table
    /// materialization combines that marker with the per-frame refcount and
    /// installs read-only leaves until each page has a sole owner.
    ///
    /// On the first user-mode write to a shared page, the page-
    /// fault handler calls [`Self::cow_split_on_write`] which
    /// allocates a fresh frame, memcpys the contents, repoints
    /// the faulting AS's PTE at the new frame, and `dec_ref`s the
    /// old shared frame.
    ///
    /// # Safety
    /// - Paging is live (same Stage-4 contract `materialize`
    ///   rides on).
    /// - The frame allocator + the COW refcount table are
    ///   initialised.
    /// - This function write-protects every present parent leaf whose frame
    ///   becomes newly shared before returning. The returned child's ordinary
    ///   base-page leaves may either be installed eagerly with `materialize()`
    ///   or left absent for `demand_alloc_page()` to install from retained
    ///   `Region::phys` backing on first access. Private huge mappings are
    ///   copied and installed eagerly by this function.
    /// - Every base-page `SHARED` region without `EXTERNAL_REFS` has backing
    ///   that intrinsically outlives both aliases, or the installed address-
    ///   space fork hook clones its VMA-level owner before this function
    ///   releases the parent VMA transaction.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[track_caller]
    pub unsafe fn clone_for_fork(&self) -> Result<Self, AddressSpaceError> {
        // Linux `dup_mm` copies `mm_struct`, including `mmap_base`; ASLR is
        // chosen for a fresh layout at exec, not redrawn at fork. Besides
        // preserving that ABI-visible placement policy, passing the inherited
        // floor into construction avoids consuming serialized entropy for a
        // value that fork would immediately overwrite.
        let parent_floor = self.mmap_floor.load(core::sync::atomic::Ordering::Relaxed);
        // SAFETY: caller's contract says paging is live. The parent's floor is
        // immutable after address-space construction and satisfies the helper's
        // mmap-window invariant.
        let child = unsafe { Self::new_for_user_with_mmap_floor(parent_floor) }?;
        let fork_child_reserve_failure_injected = {
            #[cfg(feature = "kernel-test")]
            {
                let fail_after = FAIL_FORK_CHILD_REGION_RESERVE_AFTER
                    .swap(0, core::sync::atomic::Ordering::AcqRel);
                if fail_after != 0 {
                    child
                        .regions
                        .lock()
                        .by_base
                        .fail_reserve_after_for_test(fail_after);
                }
                fail_after != 0
            }
            #[cfg(not(feature = "kernel-test"))]
            {
                false
            }
        };
        // Both before the first spinlock: one may sleep, the other allocates
        // a record per swapped-out page.
        let quiesced = self.quiesce_swap();
        let swap_records = self.fork_swap_records();
        // Linearize the parent topology snapshot before taking the shared-
        // owner transaction. The child is not scheduler-visible during
        // construction. Release the VMA transaction once regular/huge
        // metadata and upper-layer VMA owners are stable child snapshots;
        // backing allocation/copy below must not run with this lock held.
        let vma_guard = self.vma_transaction.lock();
        let _shared_guard = lock_address_space_shared_mapping_transaction(self.identity());

        // Mark every private region as potentially COW-shared. Keep its POSIX
        // WRITE permission authoritative; the PTE derivation consults this
        // marker plus each frame's refcount to force only shared pages RO.
        // Complete the huge metadata snapshot before publishing any base-page
        // COW retain. Huge backing itself remains parent-owned and is copied
        // eagerly below.
        let mut parent_huge = ForkHugeRegions::retain_from(&self.huge_regions.lock());
        // Build the child's regions directly from the parent's, in one
        // fused retain/write-protect/publish pass — no intermediate
        // whole-address-space snapshot or side frame vector.
        {
            let mut g = self.regions.lock();
            if g.swap_in_transit(0, u64::MAX) {
                return Err(AddressSpaceError::NotImplemented);
            }
            g.for_each_mut(|r| {
                // MAP_SHARED regions (POSIX shm AND borrowed device
                // frames — framebuffers, DRM dumb buffers) are genuinely
                // shared across fork: parent and child map the SAME
                // physical frames, shared memory once the child has touched
                // it, both writable, each seeing the other's
                // writes (Linux MAP_SHARED). They must NOT be COW'd —
                // the frames are VMA-owned or registry-owned, not
                // COW-refcounted (the drop path likewise skips SHARED),
                // and stripping WRITE would silently fault the writer
                // into a private copy that never reaches the device.
                if r.perms.contains(RegionPerms::SHARED) {
                    return;
                }
                // Private region: bump the COW refcount on every backing
                // frame, then mark the region so both ASes start shared pages
                // read-only and split on first authorized write.
                //
                // Skip unbacked (phys == 0) demand-paged slots: there is no
                // frame to share yet, so COW doesn't apply. `materialize`
                // already skips phys == 0, and each AS independently demand-
                // faults its own zeroed frame on first access (equivalent for
                // anonymous zero-fill pages until written). Calling inc_ref(0)
                // registered a bogus "frame 0" refcount entry that climbed into
                // the thousands across a large demand-paged region's fork, and
                // the matching dec_ref(0) on teardown risked free_frame(0) /
                // frame-0 reuse — corruption surfacing far away.
                r.perms = r.perms | RegionPerms::COW;
            });
            // The child's regions are a deep clone of the parent's
            // (post-mark) — same vaddr base, phys list, and logical
            // permissions. They already passed alignment, range, overlap,
            // and backing-shape validation in the parent, so they publish
            // through direct reserved insertion. Retaining inside the
            // region transaction keeps munmap from freeing a source before
            // the child's ownership is retained; the injected kernel-test
            // failure path reserves per region so a chosen reservation can
            // fail mid-publication to prove prefix/suffix COW rollback.
            // Under the parent's: no other task has the child yet.
            let mut child_regions = child.regions.lock_nested(1);
            if !fork_child_reserve_failure_injected {
                child_regions.try_reserve_nodes(g.len())?;
            }
            // SAFETY: the VMA transaction, region lock, and shared-owner
            // transaction are held, and `self.root` is live by the function
            // contract.
            let shared = unsafe {
                self.fork_share_regions_into(
                    &g,
                    &mut child_regions,
                    fork_child_reserve_failure_injected,
                )
            };
            if shared.is_err() {
                // It may have stopped short of the one flush at its end, and the
                // next fork takes a read-only leaf for one that no CPU writes
                // through any more. Linux `dup_mmap` flushes in both cases.
                self.flush_region_broadcast(VirtAddr::new(0), Self::USER_HALF_END >> 12);
            }
            shared?;
            child.settle_commit(&mut child_regions, Committed::new());
            // A swapped-out page has no frame to share above: the child gets
            // its own reference to the swap slot instead.
            // SAFETY: the parent's region lock is held with nothing in
            // transit, and the child is unpublished.
            unsafe { self.fork_swap_pages_into(&g, &child, &mut child_regions, swap_records) }?;
            // `copy_page_range` copies guard PTE markers into the child. Only
            // markers inside a region whose pages the child received carry
            // over.
            if child_regions.len() == g.len()
                && !child_regions
                    .iter()
                    .any(|region| vma_advice::wiped_on_fork(region.perms))
            {
                child_regions.guard_pages = g.guard_pages.clone();
            } else {
                let mut copied = GuardRanges::new();
                for (start, end) in g.guard_pages.iter() {
                    for region in child_regions
                        .overlapping(start, end)
                        .filter(|region| !vma_advice::wiped_on_fork(region.perms))
                    {
                        let base = region.base.as_u64();
                        copied.insert(base.max(start), base.saturating_add(region.len).min(end));
                    }
                }
                child_regions.guard_pages = copied;
            }
        }
        // Every registry-owned regular alias is now retained by the child.
        // Huge allocations and multi-megabyte copies below neither consult nor
        // publish shared-owner state and must not run with this IRQ-safe shard
        // held.
        drop(_shared_guard);

        // VMA-level owners (notably MAP_SHARED|MAP_ANONYMOUS shmem objects)
        // must be cloned before the parent VMA transaction opens again. A
        // CLONE_VM sibling could otherwise munmap the parent in the interval
        // between this memory snapshot and userspace's old post-clone owner
        // copy, dropping the final backing Arc while the child already names
        // its frames. Copy the hook out so arbitrary Arc drops/allocations run
        // without the global hook lock or the IRQ-safe shared-owner shard.
        let fork_hook = *ADDRESS_SPACE_FORK_HOOK.lock();
        if let Some(fork_hook) = fork_hook {
            fork_hook(self, &child)?;
        }
        child.protection_keys.copy_from(&self.protection_keys);
        drop(vma_guard);
        drop(quiesced);

        #[cfg(feature = "kernel-test")]
        {
            let hook = FORK_AFTER_VMA_TRANSACTION.lock().take();
            if let Some(hook) = hook {
                hook(self);
            }
        }

        // A sibling thread may unmap any of `parent_huge` from here on; its
        // references keep the frames allocated until they are aliased or
        // copied.
        //
        // Private hugetlb mappings are copied eagerly. The hugepage pool has
        // no sub-page COW metadata, so sharing a writable hardware block leaf
        // would violate fork isolation. Preserve each frame's NUMA placement.
        //
        // SHARED ones are the opposite case and must NOT be copied: a
        // `MAP_SHARED | MAP_HUGETLB` region is one object mapped twice, and
        // copying it would silently give parent and child private snapshots
        // that diverge on the first write — the failure would surface as lost
        // updates in whatever data structure the region holds, arbitrarily far
        // from the fork. Alias the frames and hand the child the snapshot's
        // reference to each, so the first address space to exit releases
        // rather than frees them.
        for region in &mut parent_huge.0 {
            if region.perms.contains(RegionPerms::SHARED) {
                // SAFETY: the child root is fresh and the region is aligned
                // and non-overlapping by construction; `map_huge_region`
                // takes over the snapshot's references, and releases them
                // itself when it fails.
                unsafe {
                    let mut child_perms = region.perms;
                    child_perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                    child.map_huge_region(HugeRegion {
                        base: region.base,
                        index: region.index,
                        len: region.len,
                        perms: child_perms,
                        size: region.size,
                        frames: core::mem::take(&mut region.frames),
                    })?;
                }
                continue;
            }
            let mut frames = Vec::with_capacity(region.frames.len());
            for source in &region.frames {
                let replacement_result = match source.size() {
                    crate::hugepage::HugeSize::M2 => {
                        crate::hugepage::alloc_hugepage_2m_on(source.node())
                    }
                    crate::hugepage::HugeSize::G1 => {
                        crate::hugepage::alloc_hugepage_1g_on(source.node())
                    }
                };
                let replacement = match replacement_result {
                    Ok(frame) => frame,
                    Err(_) => {
                        for frame in frames {
                            crate::hugepage::free_hugepage(frame);
                        }
                        return Err(AddressSpaceError::OutOfRange);
                    }
                };
                // SAFETY: the snapshot holds a reference to the source and this
                // loop owns the replacement; their equal size bounds the copy.
                // Addressed through `kernel_ptr` / `kernel_mut_ptr`, NOT as raw physical
                // addresses: a bare `phys as *const u8` is only dereferenceable
                // where the identity map makes physical equal virtual, which is
                // x86_64 (and only below `LOW_IDENTITY_LIMIT`). On aarch64 a
                // physical address resolves through TTBR0 — user space — so
                // every private huge fork faulted. The 4 KiB COW path below
                // already resolves this correctly and says so; this one was
                // missed.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        crate::PhysAddr::new(source.phys()).kernel_ptr::<u8>(),
                        crate::PhysAddr::new(replacement.phys()).kernel_mut_ptr::<u8>(),
                        source.size_bytes() as usize,
                    );
                }
                frames.push(replacement);
            }
            // SAFETY: the child root is fresh and the cloned region is
            // aligned and non-overlapping by construction.
            unsafe {
                let mut child_perms = region.perms;
                child_perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                child.map_huge_region(HugeRegion {
                    base: region.base,
                    index: region.index,
                    len: region.len,
                    perms: child_perms,
                    size: region.size,
                    frames,
                })?;
            }
        }
        drop(parent_huge);
        // Wave-49fu: inherit the parent's mmap_cursor. Without this
        // the child's first malloc-driven mmap (heap grow_heap) picks
        // MMAP_CURSOR_BASE — which already overlaps a parent-mmap'd
        // region the child just cloned — and map_region fails with
        // Overlap, breaking libc's malloc in the post-fork child.
        let parent_cursor = self.mmap_cursor.load(core::sync::atomic::Ordering::Relaxed);
        child
            .mmap_cursor
            .store(parent_cursor, core::sync::atomic::Ordering::Relaxed);
        // The floor travels with the cursor. `new_for_user` gave the child a
        // fresh random floor, but its regions are the parent's clones, so a
        // different floor would make the child's gap search disagree with the
        // layout it inherited. Linux's `dup_mm` copies `mmap_base` for the
        // same reason; re-randomizing belongs at exec, not fork.
        debug_assert_eq!(
            child.mmap_floor.load(core::sync::atomic::Ordering::Relaxed),
            parent_floor
        );
        // A real fork inherits the parent's program break: the child clones the
        // heap regions, so its break must start where the parent's is (a fresh
        // `0` would let the first child brk mass-unmap the cloned heap on the
        // shrink path). `CLONE_VM` threads need no copy — they share this AS.
        child
            .brk_top
            .store(self.brk_top(), core::sync::atomic::Ordering::Release);
        child.program_data_bytes.store(
            self.program_data_bytes(),
            core::sync::atomic::Ordering::Release,
        );

        Ok(child)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn clone_for_fork(&self) -> Result<Self, AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Split a COW-shared page on first write.
    ///
    /// Find the region containing `vaddr`, allocate a fresh frame,
    /// memcpy the old shared frame's contents into it, replace the
    /// region's per-page phys entry with the new frame,
    /// `dec_ref` the old frame. A leaf that still maps the old
    /// frame is removed first. The caller is responsible for re-materialising
    /// the affected page in the live page-table tree (a real
    /// page-fault handler would do that on the way back out of
    /// the trap).
    ///
    /// Returns `Unmapped` if no region contains `vaddr`, if WRITE is not an
    /// authoritative permission, or if the region was not fork-COW marked, and
    /// `Bus` if the owner of a shared file page refuses the store.
    /// Returns `Ok(())` if the split succeeded OR if the frame
    /// already had refcount 1 (sole owner — no split needed,
    /// just regain WRITE). `ReclaimPressure`: no page for the copy above the
    /// `min` watermark; the caller waits for reclaim and tries again.
    ///
    /// The x86_64 #PF handler in `frame/src/x86_64/trap.rs` calls
    /// this routine on user-mode write-to-RO faults (P+W+U bits
    /// set in the error code), then calls [`Self::remap_page`] to
    /// install the new PTE; production fork() callers therefore
    /// observe true split-on-write semantics. Aarch64 page-fault
    /// integration lands alongside the EL0 ↔ EL1 trap pipeline.
    ///
    /// # Safety
    /// - The low-4-GiB identity map must be live (used to memcpy
    ///   the old frame's bytes into the new one).
    /// - The frame allocator + COW refcount table are
    ///   initialised.
    pub unsafe fn cow_split_on_write(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        let split = unsafe { self.cow_split_mode(vaddr, false) };
        if split != Err(AddressSpaceError::InSwap) {
            return split;
        }
        // The access is made again, and faults the page in once it has left.
        #[cfg(target_arch = "x86_64")]
        self.wait_while_evicted(vaddr.as_u64() & !0xFFF);
        Ok(())
    }

    /// [`Self::cow_split_mode`] outside a page fault (`get_user_pages`): waits for
    /// memory as the fault does.
    ///
    /// # Safety
    /// As [`Self::cow_split_mode`].
    pub(crate) unsafe fn cow_split_waiting(
        &self,
        vaddr: VirtAddr,
        force: bool,
    ) -> Result<(), AddressSpaceError> {
        let mut waits = 0;
        loop {
            // SAFETY: the caller's contract.
            match unsafe { self.cow_split_mode(vaddr, force) } {
                // Once reclaim is done with the page it may be here still. A caller
                // that cannot sleep that long looks for it again itself.
                #[cfg(target_arch = "x86_64")]
                Err(AddressSpaceError::InSwap) => {
                    if !self.wait_while_evicted(vaddr.as_u64() & !0xFFF) {
                        return Ok(());
                    }
                }
                Err(AddressSpaceError::ReclaimPressure(ticket))
                    if crate::reclaim::wait_to_retry(
                        crate::FrameAllocError::ReservePressure(ticket),
                        waits,
                    ) =>
                {
                    waits += 1;
                }
                result => return result,
            }
        }
    }

    /// [`Self::cow_split_on_write`] with Linux's `FOLL_FORCE | FOLL_WRITE`
    /// admission (`check_vma_flags`: a forced write to a `!VM_WRITE` VMA is
    /// allowed when `is_cow_mapping`, i.e. any private mapping). `force`
    /// therefore splits a shared frame in ANY non-`SHARED` region —
    /// read-only text after fork, a `PROT_NONE` page — which is how a
    /// debugger plants a breakpoint without writing through to the frame the
    /// tracee's parent (or the vDSO master) still maps.
    ///
    /// `InSwap`: reclaim is about to take the shared page from all its owners.
    ///
    /// # Safety
    /// As [`Self::cow_split_on_write`].
    pub(crate) unsafe fn cow_split_mode(
        &self,
        vaddr: VirtAddr,
        force: bool,
    ) -> Result<(), AddressSpaceError> {
        let splittable = |perms: RegionPerms| {
            if force {
                !perms.contains(RegionPerms::SHARED)
            } else {
                perms.contains(RegionPerms::WRITE) && perms.contains(RegionPerms::COW)
            }
        };
        // Tickets are page-scoped: faults at different byte offsets in one
        // page must serialize behind the same copy operation.
        let v = vaddr.as_u64() & !0xFFFu64;
        let (ticket, old_phys) = {
            use core::sync::atomic::Ordering;

            let mut regions = self.regions.lock();
            let region = regions.containing(v).ok_or(AddressSpaceError::Unmapped)?;
            // Write-notify: a store to a clean shared file-cache page, which
            // is mapped read-only until its owner records it dirty. Nothing
            // is copied — the page is the file's — and the trap path's
            // `remap_page` then installs the PTE writable.
            if !force && is_external_shared(region.perms) {
                if !region.perms.contains(RegionPerms::WRITE) {
                    return Err(AddressSpaceError::Unmapped);
                }
                let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
                let phys = region
                    .phys
                    .get(page_idx)
                    .map(|phys| phys.raw())
                    .unwrap_or(0);
                // Taken out of the mapping since the access: that is no refusal.
                // It is made again, and faults the page in (`pte_same` in
                // `wp_page_shared`).
                if phys == 0 {
                    return Ok(());
                }
                // Refused: `do_page_mkwrite`'s `VM_FAULT_SIGBUS`.
                return if shared_page_write_notify(PhysAddr::new(phys)) {
                    Ok(())
                } else {
                    Err(AddressSpaceError::Bus)
                };
            }
            // A store to a page that clear_refs write-protected to see it, or
            // one that raced with a peer's. Nothing is copied, and the trap
            // path's `remap_page` installs a writable leaf without the mark.
            if !force
                && self.tracks_soft_dirty()
                && region.perms.contains(RegionPerms::WRITE)
                && !region.perms.contains(RegionPerms::COW)
            {
                return Ok(());
            }
            // A present write fault is otherwise recoverable only when fork
            // made this logically-writable private mapping COW. In particular,
            // mprotect(PROT_READ) must fall through to SIGSEGV.
            if !splittable(region.perms) {
                return Err(AddressSpaceError::Unmapped);
            }
            let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
            let old_phys = *region
                .phys
                .get(page_idx)
                .ok_or(AddressSpaceError::OutOfRange)?;
            // A pinned page is this mapping's alone. A copy would part the
            // process from what the device writes.
            if crate::frame::cow::sharers(old_phys) <= 1 {
                // `wp_page_reuse`.
                crate::vmstat::count_event(crate::vmstat::VmEvent::Pgreuse, 1);
                return Ok(());
            }
            // Reclaim swaps the page out for all its owners (`swap_shared`).
            if regions.swap_pages.contains_key(&v) {
                return Err(AddressSpaceError::InSwap);
            }
            // Nobody but this mapping and the swap cache has it. It leaves that, since it
            // will no longer be as it is in its slot.
            if crate::swap_cache::reuse(old_phys) {
                crate::vmstat::count_event(crate::vmstat::VmEvent::Pgreuse, 1);
                return Ok(());
            }
            if regions.cow_pages.contains_key(&v) {
                // A peer owns this exact copy. The trap path retries the
                // still-read-only leaf while unrelated pages keep progressing.
                return Ok(());
            }
            let ticket = NEXT_COW_TICKET.fetch_add(1, Ordering::Relaxed);
            regions.cow_pages.insert(v, ticket);
            // VMA teardown may now remove its owner, but this temporary
            // reference keeps the source alive until the copy completes.
            crate::frame::cow::inc_ref(old_phys);
            (ticket, old_phys)
        };

        // As `wp_page_copy`, the copy leaves the kernel its reserve, and goes where
        // the mapping's memory policy puts it. The caller waits for reclaim and tries
        // again: the page is there, so a shortage of memory is no reason for a signal.
        let new_frame = match crate::mempolicy::alloc_cow_frame(self.identity(), v) {
            Ok(frame) => frame,
            Err(error) => {
                let mut regions = self.regions.lock();
                if regions.cow_pages.get(&v).copied() == Some(ticket) {
                    regions.cow_pages.remove(&v);
                }
                drop(regions);
                crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
                return Err(anonymous_demand_alloc_error(error));
            }
        };
        let new_phys = new_frame.start_address();
        // SAFETY: kernel_ptr / kernel_mut_ptr resolve through the
        // kernel's identity map (x86_64) or TTBR1 high-half RAM
        // window (aarch64), so the access stays valid even when
        // the calling thread has swapped TTBR0/CR3 to a user
        // root. Source/dest ranges are non-overlapping (distinct
        // freshly-allocated frames).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::ptr::copy_nonoverlapping(
                old_phys.kernel_ptr::<u8>(),
                new_phys.kernel_mut_ptr::<u8>(),
                crate::frame::PAGE_SIZE as usize,
            );
        }

        let published = {
            let mut regions = self.regions.lock();
            let owns_ticket = regions.cow_pages.get(&v).copied() == Some(ticket);
            let current_matches = regions.containing(v).is_some_and(|region| {
                let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
                splittable(region.perms) && region.phys.get(page_idx).copied() == Some(old_phys)
            });
            // A page of a mapping without the COW mark can be pinned while a
            // forced write copies it. The writer then retries in place.
            let pinned = crate::frame::cow::is_dma_pinned(old_phys);
            if owns_ticket && current_matches && !pinned {
                // Linux wp_page_copy's MMU_NOTIFY_CLEAR: the page is about to
                // translate to its private copy. Same region-lock hold as the
                // backing update, before the old frame's references drop.
                self.notify_invalidate(v, v + 4096, crate::mmu_notifier::MmuNotifierEvent::Clear);
                let region = regions
                    .containing_backing_mut(v)
                    .expect("COW region disappeared under its lock");
                let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
                region.store_backing(page_idx, new_phys);
                // This owner's page now maps its private copy: move its rmap
                // entry (other COW sharers of `old_phys` keep theirs).
                let perms = region.perms;
                crate::rmap::remove(old_phys, self.root, VirtAddr::new(v));
                crate::rmap::add(new_phys, self.root, VirtAddr::new(v));
                self.mark_if_locked(perms, new_phys, v);
                regions.cow_pages.remove(&v);
                // wp_page_copy's ptep_clear_flush: once this owner's
                // reference is gone the other may be reclaimed or unmapped,
                // so no translation of `old_phys` may survive here. The
                // caller's `remap_page`, or a fault, maps the copy.
                #[cfg(target_arch = "x86_64")]
                {
                    let page_va = VirtAddr::new(v);
                    // SAFETY: live root (caller contract) under its region
                    // lock; the flush below precedes the frame's release.
                    unsafe {
                        if crate::x86_64::paging::translate(self.root, page_va) == Some(old_phys) {
                            let _ = crate::x86_64::paging::unmap_4kb_local(self.root, page_va);
                            self.flush_region_broadcast(page_va, 1);
                        }
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let page_va = VirtAddr::new(v);
                    // SAFETY: live root (caller contract) under its region
                    // lock; `unmap_4kb` broadcasts the invalidation itself.
                    unsafe {
                        if crate::aarch64::paging::translate(self.root, page_va) == Some(old_phys) {
                            let _ = crate::aarch64::paging::unmap_4kb(self.root, page_va);
                        }
                    }
                }
                true
            } else {
                if owns_ticket {
                    regions.cow_pages.remove(&v);
                }
                false
            }
        };

        if published {
            if crate::frame::cow::frame_memcg_word(old_phys) & crate::vmstat::KSM != 0 {
                crate::vmstat::count_event(crate::vmstat::VmEvent::CowKsm, 1);
            }
            // Release both the region's old ownership and the temporary pin.
            // Only the final decrement can actually return the source frame.
            crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
            crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        } else {
            crate::frame::free_frame(new_frame);
            crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        }
        Ok(())
    }

    /// Move one resident, privately-owned 4 KiB page to `target_node`.
    ///
    /// The backing-list update and leaf-PTE replacement are serialized by
    /// the region lock. The old frame is not released until the replacement
    /// PTE is installed and any required cross-CPU TLB invalidation has
    /// completed, so no CPU can retain access to a frame returned to the
    /// buddy allocator.
    ///
    /// Returns the page's previous NUMA node. An already-local page succeeds
    /// without copying. Lazy/unmapped pages return [`AddressSpaceError::Unmapped`];
    /// externally-owned shared mappings return
    /// [`AddressSpaceError::SharedMapping`].
    ///
    /// # Safety
    /// The address-space root and direct-map/identity-map prerequisites are
    /// the same as [`Self::remap_page`].
    pub unsafe fn migrate_page_to_node(
        &self,
        vaddr: VirtAddr,
        target_node: usize,
    ) -> Result<usize, AddressSpaceError> {
        if target_node >= crate::frame::MAX_NUMA_NODES || self.root.as_u64() == 0 {
            return Err(AddressSpaceError::InvalidNode);
        }
        if let Some(result) = self.migrate_huge_page_to_node(vaddr, target_node) {
            return result;
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let mut regions = self.regions.lock();
        let v = page_va.as_u64();
        // A swap-out batch holds a resident page it is evicting (its leaf may
        // already be the swap entry, and the batch frees the frame itself
        // once it publishes).
        let in_swap_transition = regions.swap_pages.contains_key(&v);
        let region = regions
            .containing_backing_mut(v)
            .ok_or(AddressSpaceError::Unmapped)?;
        if region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        let old_phys = *region
            .phys
            .get(page_idx)
            .ok_or(AddressSpaceError::Unmapped)?;
        if old_phys.raw() == 0 {
            return Err(AddressSpaceError::Unmapped);
        }
        // SAFETY: narf-frame supplies the topology hook in kernel binaries.
        let old_node = unsafe { crate::frame::narf_phys_node(old_phys.raw()) };
        if old_node == target_node {
            return Ok(old_node);
        }

        if crate::frame::cow::is_pinned(old_phys) {
            return Err(AddressSpaceError::Pinned);
        }
        // Moving a page a swap-out batch holds would free its frame under the
        // batch and overwrite its swap entry. Linux cannot isolate a folio
        // reclaim holds (`__add_folio_for_migration`: `folio_isolate_lru`
        // fails after the node check), so move_pages reports it busy
        // (-EBUSY), as for a pin.
        if in_swap_transition {
            return Err(AddressSpaceError::Pinned);
        }
        // `folio_trylock`: ksmd must not map a page that is about to move.
        let Some(_ksm) = crate::ksm_pages::try_lock(old_phys) else {
            return Err(AddressSpaceError::Pinned);
        };
        let merged = crate::ksm::is_merged(old_phys);
        if merged {
            if crate::rmap::owner_count(old_phys) > 1 {
                return Err(AddressSpaceError::SharedMapping);
            }
            if crate::frame::cow::count_beside_cache(old_phys) > 1 {
                return Err(AddressSpaceError::Pinned);
            }
        }

        let new_frame = crate::frame::alloc_user_frame_on_strict(target_node)
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        let new_phys = new_frame.start_address();
        let perms = region.perms;
        let moving = Self::start_move_in_cache(old_phys, new_phys);
        if merged && moving.is_none() && crate::frame::cow::count(old_phys) > 1 {
            // Somebody found it in the swap cache just now, and is about to map it.
            crate::frame::free_frame(new_frame);
            return Err(AddressSpaceError::Pinned);
        }
        // Invalidate-everywhere → copy → install, via the shared relocation
        // core (see `relocate_leaf` for why the order is load-bearing).
        // SAFETY: live root; `page_va` maps `old_phys` in this private region;
        // `new_phys` is a fresh, exclusively-owned frame.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let relocated = unsafe { self.relocate_leaf(page_va, perms, old_phys, new_phys) };
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let relocated: Result<(), ()> = Err(());
        if relocated.is_err() {
            if let Some(moving) = moving {
                moving.failed();
            }
            crate::frame::free_frame(new_frame);
            return Err(AddressSpaceError::NotImplemented);
        }
        // The destination takes over the source's memory-cgroup charge
        // (Linux `mem_cgroup_migrate`); the source's final free then
        // uncharges nothing.
        crate::frame::transfer_frame_memcg(old_phys, new_phys);
        if let Some(moving) = moving {
            moving.done();
        }
        region.phys[page_idx] = new_phys;
        // The page has a fresh frame on the target node: its rmap entry goes
        // along, so a later reverse-map walk finds the live frame. Before the
        // region lock goes, or an unmap could release the frame in between.
        // Every CPU's translation of `page_va` was already invalidated before
        // the copy.
        self.hand_on_owner(perms, page_va, old_phys, new_phys);
        drop(regions);
        crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        Ok(old_node)
    }

    /// The page at `from`, which one mapping has, is about to move to the new frame at `to`.
    /// If the swap cache has it, it stays there with its slot, or, if it cannot, leaves it.
    /// The region lock is held.
    fn start_move_in_cache(from: PhysAddr, to: PhysAddr) -> Option<crate::swap_cache::Moving> {
        let moving = crate::swap_cache::start_move(from, to, 1);
        if moving.is_none() {
            crate::swap_cache::give_up(from);
        }
        moving
    }

    /// The page at `page_va` moved from frame `old` to `new`: so does its
    /// reverse-map owner. A page without one, which fork left without a leaf,
    /// stays without. The mapping has `perms`, and the caller holds the region
    /// lock.
    fn hand_on_owner(&self, perms: RegionPerms, page_va: VirtAddr, old: PhysAddr, new: PhysAddr) {
        if crate::rmap::contains_owner(old, self.root, page_va) {
            crate::rmap::remove_without_shrink(old, self.root, page_va);
            crate::rmap::add(new, self.root, page_va);
            self.mark_if_locked(perms, new, page_va.as_u64());
        }
    }

    /// Move the page at `page_va` from `old_phys` to `new_phys`: tear the
    /// leaf down and invalidate it on every CPU, THEN copy the contents, then
    /// install the new leaf — rolling the leaf back to `old_phys` if the
    /// replacement cannot be installed. A page without a leaf (after fork,
    /// `PROT_NONE`, a NUMA hint) gets none. Returns `Ok` when `new_phys` has
    /// taken over, `Err(())` (mapping restored to `old_phys`) otherwise.
    ///
    /// The relocation core of [`Self::relocate_page`]. It does NOT touch
    /// `Region.phys`, the reverse map, or free either frame; it does complete
    /// the cross-CPU invalidation before copying.
    /// `perms` is copied out of the region so no borrow is held across the call.
    /// Shared by `relocate_page_inner` (compaction) and `migrate_page_to_node`
    /// (NUMA migration / hint faults).
    ///
    /// # Safety
    /// `self.root` must be a live root; `page_va` must currently have `old_phys`
    /// in a private region, and `new_phys` must be a fresh, exclusively-owned
    /// frame; the direct map must be live.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn relocate_leaf(
        &self,
        page_va: VirtAddr,
        perms: RegionPerms,
        old_phys: PhysAddr,
        new_phys: PhysAddr,
    ) -> Result<(), ()> {
        // ORDER MATTERS (Linux `migrate_pages` → `try_to_migrate` → copy →
        // `remove_migration_ptes`): the leaf is torn down and invalidated on
        // EVERY CPU that may cache it BEFORE the contents are copied, so no
        // CPU can store into `old_phys` after the snapshot is taken. A user
        // access that lands in the window takes a not-present fault, spins on
        // the region lock the caller holds (servicing shootdown IPIs while it
        // spins — see `IrqSafeSpinLock::lock`), and retries against the new
        // leaf once it is published.
        //
        // The previous copy-then-swap shape (plus a LOCAL-only invalidation)
        // lost every user store that raced the copy — a torn string write
        // showed up as heap garbage — and, for a victim process resident on
        // ANOTHER CPU (compaction runs from the reclaim thread), left that
        // CPU translating to a frame already returned to the allocator: the
        // SMP-only cross-process corruption behind the KDE greeter aborts.
        //
        // The broadcast is deliberately NOT gated on `vm_shared`: that gate
        // assumes the caller is a thread of this AS, which the migrator is not.
        // SAFETY: the live AS owns the root; `page_va` + both frames validated
        // by the caller from the private region.
        let mapped = unsafe {
            #[cfg(target_arch = "x86_64")]
            {
                // Remove under the root lock, then invalidate this logical
                // address space's lifetime PCID on every resident CPU before
                // copying from the old frame.
                let removed = crate::x86_64::paging::unmap_4kb_local(self.root, page_va);
                self.flush_range_all_cpus(page_va, 1);
                removed.is_ok()
            }
            #[cfg(target_arch = "aarch64")]
            {
                // `unmap_4kb`'s TLBI is inner-shareable: hardware broadcast.
                crate::aarch64::paging::unmap_4kb(self.root, page_va).is_ok()
            }
        };
        // SAFETY: both frames are live, distinct 4 KiB direct-map ranges, and
        // no CPU can reach `old_phys` through `page_va` any more.
        unsafe {
            core::ptr::copy_nonoverlapping(
                old_phys.kernel_ptr::<u8>(),
                new_phys.kernel_mut_ptr::<u8>(),
                crate::frame::PAGE_SIZE as usize,
            );
        }
        // `new_phys` is not known to the instruction caches of aarch64 yet, whatever was
        // known of `old_phys`, so the next leaf that can run it deals with it: the one
        // below, or a later one if the page cannot be run now (`crate::icache`).
        let map_result = if mapped {
            // A page that KSM merged is one at its new place too, once that has the word of
            // its frame.
            let writable = user_page_writable(perms, new_phys) && !crate::ksm::is_merged(old_phys);
            let flags = user_leaf_flags(perms, writable, new_phys);
            // SAFETY: as above; the leaf slot is empty and the root is live.
            unsafe {
                #[cfg(target_arch = "x86_64")]
                {
                    crate::x86_64::paging::map_4kb(self.root, page_va, new_phys, flags)
                        .map_err(|_| ())
                }
                #[cfg(target_arch = "aarch64")]
                {
                    crate::aarch64::paging::map_4kb(self.root, page_va, new_phys, flags)
                        .map_err(|_| ())
                }
            }
        } else {
            Ok(())
        };
        if map_result.is_err() {
            // Best-effort rollback: restore the original mapping so the page
            // stays valid at `old_phys` (which the caller then keeps + frees the
            // unused `new_phys`).
            // SAFETY: same root/page/backing invariants as above.
            unsafe {
                #[cfg(target_arch = "x86_64")]
                {
                    use crate::x86_64::paging::map_4kb;
                    let flags =
                        user_leaf_flags(perms, user_page_writable(perms, old_phys), old_phys);
                    let _ = map_4kb(self.root, page_va, old_phys, flags);
                }
                #[cfg(target_arch = "aarch64")]
                {
                    use crate::aarch64::paging::map_4kb;
                    let flags =
                        user_leaf_flags(perms, user_page_writable(perms, old_phys), old_phys);
                    let _ = map_4kb(self.root, page_va, old_phys, flags);
                }
            }
            return Err(());
        }
        // Every caller holds the region lock and updates `Region.phys` to
        // `new_phys` in the same hold, then frees `old_phys` after it drops.
        self.notify_invalidate(
            page_va.as_u64(),
            page_va.as_u64() + 4096,
            crate::mmu_notifier::MmuNotifierEvent::Migrate,
        );
        Ok(())
    }

    /// Relocate one resident private page at `vaddr` to a FRESH frame on its own
    /// NUMA node — the compaction primitive. Unlike [`Self::migrate_page_to_node`]
    /// it always moves the page to a new physical frame (there is no "already on
    /// the target node" short-circuit), so a caller defragmenting physical
    /// memory can evacuate a specific frame. Returns the new backing frame.
    ///
    /// Rejects SHARED, huge, lazy/unmapped, and COW-shared pages (a COW-shared
    /// frame has other owners whose PTEs this single-AS call cannot rewrite —
    /// that is the multi-owner migration follow-up). Serialized by the region
    /// lock against concurrent faults/unmaps in this address space.
    ///
    /// # Safety
    /// Same address-space-root / direct-map prerequisites as
    /// [`Self::migrate_page_to_node`].
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn relocate_page(&self, vaddr: VirtAddr) -> Result<PhysAddr, AddressSpaceError> {
        // SAFETY: forwarded to the caller's live-root / direct-map contract.
        unsafe { self.relocate_page_inner(vaddr, None, None) }
    }

    /// Relocate the private page at `vaddr` to the caller-provided `dst` frame
    /// (instead of a freshly-allocated one), only if it still maps
    /// `expected_src`. The compaction dual-scanner uses this to move a movable
    /// source into a specific free frame its free-scanner reserved, so migrated
    /// pages always land at the high end of the zone. On any failure `dst` is
    /// left untouched (the caller owns its reservation and releases it); on
    /// success `dst` becomes the page's live backing and must NOT be freed by
    /// the caller.
    ///
    /// # Safety
    /// Same prerequisites as [`Self::relocate_page`]; additionally `dst` must be
    /// a live, caller-owned frame (e.g. reserved out of the buddy) distinct from
    /// `expected_src`.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn relocate_frame_to(
        &self,
        vaddr: VirtAddr,
        expected_src: PhysAddr,
        dst: PhysAddr,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded to the caller's live-root / direct-map contract.
        unsafe {
            self.relocate_page_inner(vaddr, Some(expected_src), Some(dst))
                .map(|_| ())
        }
    }

    /// Like [`Self::relocate_page`] but relocates ONLY if the page still maps
    /// `expected_src`; returns [`AddressSpaceError::Unmapped`] if it moved out
    /// from under the caller (a concurrent fault/unmap). Used by
    /// [`crate::migrate::migrate_frame`] to evacuate one specific physical frame
    /// race-safely.
    ///
    /// # Safety
    /// Same prerequisites as [`Self::relocate_page`].
    pub unsafe fn relocate_frame_at(
        &self,
        vaddr: VirtAddr,
        expected_src: PhysAddr,
    ) -> Result<PhysAddr, AddressSpaceError> {
        // SAFETY: forwarded to the caller's live-root / direct-map contract.
        unsafe { self.relocate_page_inner(vaddr, Some(expected_src), None) }
    }

    unsafe fn relocate_page_inner(
        &self,
        vaddr: VirtAddr,
        expected: Option<PhysAddr>,
        dst: Option<PhysAddr>,
    ) -> Result<PhysAddr, AddressSpaceError> {
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let v = page_va.as_u64();
        let mut regions = self.regions.lock();
        let region = regions
            .containing_backing_mut(v)
            .ok_or(AddressSpaceError::Unmapped)?;
        if region.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        let old_phys = *region
            .phys
            .get(page_idx)
            .ok_or(AddressSpaceError::Unmapped)?;
        if old_phys.raw() == 0 {
            return Err(AddressSpaceError::Unmapped);
        }
        // Migration of a SPECIFIC frame (compaction) bails if the page moved out
        // from under us since rmap named it (a concurrent fault/unmap/COW), so it
        // never relocates the wrong page.
        if let Some(exp) = expected {
            if old_phys != exp {
                return Err(AddressSpaceError::Unmapped);
            }
        }
        // A pinned frame stays put (its pin reference would also fail the
        // single-owner test below; name the reason).
        if crate::frame::cow::is_pinned(old_phys) {
            return Err(AddressSpaceError::Pinned);
        }
        // ksmd has a page that it merged by its frame too, and must not map one that is
        // about to move.
        let Some(_ksm) = crate::ksm_pages::try_lock(old_phys) else {
            return Err(AddressSpaceError::NotImplemented);
        };
        // A COW-shared frame has other owners; relocating it here would leave
        // their PTEs pointing at the freed source. Refuse — multi-owner
        // migration (rmap-walk every owner) is a follow-up.
        if crate::frame::cow::count_beside_cache(old_phys) > 1 {
            return Err(AddressSpaceError::NotImplemented);
        }
        // Also refuse a page mid-swap-transition.
        if regions.swap_pages.contains_key(&v) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let region = regions
            .containing_backing_mut(v)
            .ok_or(AddressSpaceError::Unmapped)?;
        let perms = region.perms;
        // Destination: the caller-provided frame (dual-scanner), else a fresh
        // frame allocated on `old_phys`'s own node to keep the copy local.
        let (new_frame, new_phys) = match dst {
            Some(d) => (None, d),
            None => {
                // SAFETY: page_va maps old_phys; sample its node for a local alloc.
                let node = unsafe { crate::frame::narf_phys_node(old_phys.raw()) };
                let frame = crate::frame::alloc_user_frame_on_strict(node)
                    .map_err(|_| AddressSpaceError::OutOfRange)?;
                let phys = frame.start_address();
                (Some(frame), phys)
            }
        };
        let moving = Self::start_move_in_cache(old_phys, new_phys);
        // Somebody found it in the swap cache just now, and is about to map it.
        let shared = moving.is_none() && crate::frame::cow::count(old_phys) > 1;
        // SAFETY: live root; page_va maps old_phys; new_phys is a live frame.
        if shared || unsafe { self.relocate_leaf(page_va, perms, old_phys, new_phys) }.is_err() {
            if let Some(moving) = moving {
                moving.failed();
            }
            // Free only a frame WE allocated; a caller-provided `dst` is left for
            // the caller to release.
            if let Some(frame) = new_frame {
                crate::frame::free_frame(frame);
            }
            return Err(AddressSpaceError::NotImplemented);
        }
        // The destination takes over the source's memory-cgroup charge
        // (Linux `mem_cgroup_migrate`); the source's final free then
        // uncharges nothing.
        crate::frame::transfer_frame_memcg(old_phys, new_phys);
        if let Some(moving) = moving {
            moving.done();
        }
        region.phys[page_idx] = new_phys;
        // Move the reverse mapping to the live frame before the region lock
        // goes, or an unmap could release that frame in between. Then release
        // the source: `relocate_leaf` already invalidated every CPU's
        // translation of `page_va` before it copied, so nothing can reach
        // `old_phys` now.
        self.hand_on_owner(perms, page_va, old_phys, new_phys);
        drop(regions);
        crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        Ok(new_phys)
    }

    /// Repoint one owner's shared COW page at `vaddr` from `expected_src` to the
    /// pre-copied, shared `dst` frame — one step of multi-owner
    /// [`crate::migrate::migrate_frame`]. Under the region lock: verifies the
    /// page still maps `expected_src` (else the owner raced — COW-split or
    /// unmapped — and `Err(())` is returned so the caller drops this owner),
    /// that `expected_src` is not pinned (same `Err(())`) and that `dst` still
    /// has the same contents: an owner that the others left writes to the page in
    /// place, and keeps it (same `Err(())`). Then installs a READ-ONLY leaf for
    /// `dst` where there was one (so a later write
    /// still faults into a proper COW split against `dst`'s shared refcount; a
    /// page without a leaf gets none) and repoints `Region.phys`
    /// and the reverse map. Every CPU has forgotten the old leaf before the
    /// contents are compared. Does NOT copy, allocate, free, or touch
    /// the COW refcount — the caller owns `dst`'s content and the src→dst
    /// refcount move.
    ///
    /// # Safety
    /// `self.root` must be a live root; `dst` must be a live frame holding a copy
    /// of `expected_src`'s contents; the direct map must be live.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn repoint_shared_page(
        &self,
        vaddr: VirtAddr,
        expected_src: PhysAddr,
        dst: PhysAddr,
    ) -> Result<(), ()> {
        use crate::x86_64::paging::{map_4kb, unmap_4kb_local};

        if self.root.as_u64() == 0 {
            return Err(());
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let v = page_va.as_u64();
        let mut regions = self.regions.lock();
        let (page_idx, perms) = {
            let region = regions.containing(v).ok_or(())?;
            let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
            if region.phys.get(page_idx).copied() != Some(expected_src) {
                return Err(()); // raced: no longer maps the source
            }
            // A swap-out batch took the page once its other owners were gone:
            // its leaf is the batch's swap entry, not a mapping of the source.
            if regions.swap_pages.contains_key(&v) {
                return Err(());
            }
            // A pin taken through this space since the caller's check: this
            // owner keeps the pinned frame (Linux try_to_migrate_one backs
            // off a folio_maybe_dma_pinned page). Pins are taken under this
            // lock, so none can arrive before the repoint commits.
            if crate::frame::cow::is_pinned(expected_src) {
                return Err(());
            }
            (page_idx, region.perms)
        };
        // Off every CPU before the contents are compared, and so before the
        // region lock goes: whoever finds `dst` here next takes it that no CPU
        // reads the source through this page any more.
        // SAFETY: live root; page_va currently has expected_src.
        let mapped = unsafe { unmap_4kb_local(self.root, page_va) }.is_ok();
        if mapped {
            self.flush_region_broadcast(page_va, 1);
        }
        // The caller copied the source while every owner still mapped it. If the
        // others are gone since, this one may have written to it. Linux takes the
        // page from every owner before it copies (`try_to_migrate`).
        // SAFETY: two live 4 KiB frames in the direct map. No CPU writes to the
        // source: this owner has no leaf, others have read-only ones, and it is
        // not pinned. `dst` has no writable mapping before every owner moved.
        let unchanged = unsafe {
            let size = crate::frame::PAGE_SIZE as usize;
            core::slice::from_raw_parts(expected_src.kernel_ptr::<u8>(), size)
                == core::slice::from_raw_parts(dst.kernel_ptr::<u8>(), size)
        };
        // Install a READ-ONLY leaf for `dst`: the page stays COW-shared, so a
        // write must fault into cow_split against dst's refcount.
        let flags = user_leaf_flags(perms, false, dst);
        // SAFETY: live root; the leaf was removed above.
        let installed =
            unchanged && (!mapped || unsafe { map_4kb(self.root, page_va, dst, flags) }.is_ok());
        if !installed {
            if mapped {
                // Best-effort restore of the original mapping so the page stays
                // valid.
                let flags =
                    user_leaf_flags(perms, user_page_writable(perms, expected_src), expected_src);
                // SAFETY: same live-root / backing contract.
                let _ = unsafe { map_4kb(self.root, page_va, expected_src, flags) };
            }
            return Err(());
        }
        // Same region-lock hold as the backing update; the caller drops the
        // source's references only after every owner has been repointed.
        self.notify_invalidate(v, v + 4096, crate::mmu_notifier::MmuNotifierEvent::Migrate);
        regions
            .containing_backing_mut(v)
            .expect("region vanished under its own lock")
            .phys[page_idx] = dst;
        // Before the region lock goes, or an unmap could release `dst` first.
        self.hand_on_owner(perms, page_va, expected_src, dst);
        Ok(())
    }

    /// Move one resident private page to the closest node in the next slower
    /// memory tier.
    ///
    /// `allowed_nodes` is the caller's cpuset/mempolicy boundary. The source
    /// node is resolved from the authoritative backing list, then
    /// [`crate::numa_tier::demotion_target`] selects only a strictly lower
    /// tier. The actual ownership transfer, copy, PTE replacement, rollback,
    /// and TLB invalidation are delegated to [`Self::migrate_page_to_node`].
    ///
    /// # Safety
    /// Same address-space root and mapping-lifetime requirements as
    /// [`Self::migrate_page_to_node`].
    pub unsafe fn demote_page(
        &self,
        vaddr: VirtAddr,
        allowed_nodes: u64,
    ) -> Result<usize, AddressSpaceError> {
        let v = vaddr.as_u64();
        let source = {
            let huge = self.huge_regions.lock();
            huge.iter().find_map(|region| {
                let base = region.base.as_u64();
                if v < base || v >= base.saturating_add(region.len) {
                    return None;
                }
                let leaf_bytes = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                region
                    .frames
                    .get(((v - base) / leaf_bytes) as usize)
                    .map(|frame| frame.node())
            })
        }
        .or_else(|| {
            let regions = self.regions.lock();
            let source = regions.iter().find_map(|region| {
                let base = region.base.as_u64();
                if v < base || v >= base.saturating_add(region.len) {
                    return None;
                }
                let phys = *region.phys.get(((v - base) >> 12) as usize)?;
                if phys.raw() == 0 {
                    None
                } else {
                    // SAFETY: non-zero backing entries name live frames.
                    Some(unsafe { crate::frame::narf_phys_node(phys.raw()) })
                }
            });
            source
        })
        .ok_or(AddressSpaceError::Unmapped)?;

        let target = crate::numa_tier::demotion_target(source, allowed_nodes)
            .ok_or(AddressSpaceError::NoDemotionTarget)?;
        // SAFETY: inherited from this method's contract.
        unsafe { self.migrate_page_to_node(vaddr, target) }
    }

    /// Migrate the hardware huge leaf containing `vaddr`, if any.
    ///
    /// Huge mappings cannot be split into 4 KiB PTEs without changing their
    /// ABI and TLB behavior, so Linux-compatible migration of any constituent
    /// address moves the complete 2 MiB or 1 GiB leaf.
    fn migrate_huge_page_to_node(
        &self,
        vaddr: VirtAddr,
        target_node: usize,
    ) -> Option<Result<usize, AddressSpaceError>> {
        let mut huge = self.huge_regions.lock();
        let v = vaddr.as_u64();
        let (region_idx, frame_idx, leaf_va, size, perms) =
            huge.iter().enumerate().find_map(|(region_idx, region)| {
                let base = region.base.as_u64();
                if v < base || v >= base.saturating_add(region.len) {
                    return None;
                }
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                let frame_idx = ((v - base) / page_size) as usize;
                Some((
                    region_idx,
                    frame_idx,
                    VirtAddr::new(base + frame_idx as u64 * page_size),
                    region.size,
                    region.perms,
                ))
            })?;
        if perms.contains(RegionPerms::SHARED) {
            return Some(Err(AddressSpaceError::SharedMapping));
        }
        let old = huge[region_idx].frames[frame_idx];
        let old_node = old.node();
        if old_node == target_node {
            return Some(Ok(old_node));
        }
        if crate::hugepage::hugepage_refs(old) > 1 {
            return Some(Err(AddressSpaceError::Pinned));
        }
        let new = match crate::hugepage::alloc_hugepage_on(size, target_node) {
            Ok(frame) => frame,
            Err(_) => return Some(Err(AddressSpaceError::OutOfRange)),
        };
        let bytes = new.size_bytes();
        // Tear the leaf down and invalidate it on EVERY CPU before the copy,
        // so no store can land in the old frame after the snapshot (same
        // order as `relocate_leaf`; a copy-first shape loses racing writes).
        if self.unmap_huge_leaf(leaf_va, size).is_err() {
            crate::hugepage::free_hugepage(new);
            return Some(Err(AddressSpaceError::Unmapped));
        }
        // SAFETY: both huge frames are live, distinct, naturally aligned
        // direct-map ranges of the same size; the region lock prevents a
        // concurrent unmap from returning the source frame to the pool, and
        // no CPU can reach it through `leaf_va` any more.
        unsafe {
            core::ptr::copy_nonoverlapping(
                PhysAddr::new(old.phys()).kernel_ptr::<u8>(),
                PhysAddr::new(new.phys()).kernel_mut_ptr::<u8>(),
                bytes as usize,
            );
        }
        if let Err(error) = self.map_huge_leaf(leaf_va, new.phys(), size, perms) {
            // The old leaf's page-table ancestors remain allocated, so
            // restoring the same-size leaf cannot require new memory.
            let rollback = self.map_huge_leaf(leaf_va, old.phys(), size, perms);
            crate::hugepage::free_hugepage(new);
            return Some(match rollback {
                Ok(()) => Err(error),
                Err(_) => Err(AddressSpaceError::NotImplemented),
            });
        }
        // Same huge-lock hold as the backing update; before the old frame is
        // returned to the pool.
        self.notify_invalidate(
            leaf_va.as_u64(),
            leaf_va.as_u64().saturating_add(bytes),
            crate::mmu_notifier::MmuNotifierEvent::Migrate,
        );
        huge[region_idx].frames[frame_idx] = new;
        drop(huge);

        crate::hugepage::free_hugepage(old);
        crate::frame::account_numa_allocation(target_node, target_node, bytes >> 12);
        Some(Ok(old_node))
    }

    /// Migrate all resident private pages whose current node is in
    /// `old_nodes` onto `new_nodes`, distributing pages round-robin across
    /// the destination mask. Returns the number of pages that could not be
    /// moved, matching `migrate_pages(2)`'s success return convention.
    ///
    /// # Safety
    /// Same address-space and direct-map prerequisites as
    /// [`Self::migrate_page_to_node`].
    pub unsafe fn migrate_pages_between(
        &self,
        old_nodes: u64,
        new_nodes: u64,
    ) -> Result<usize, AddressSpaceError> {
        if old_nodes == 0 || new_nodes == 0 {
            return Err(AddressSpaceError::InvalidNode);
        }
        let destinations: Vec<usize> = (0..crate::frame::MAX_NUMA_NODES)
            .filter(|node| (new_nodes >> node) & 1 != 0)
            .collect();
        if destinations.is_empty() {
            return Err(AddressSpaceError::InvalidNode);
        }
        // In pieces: as many as there are pages, listed with the table locked.
        let mut candidates: TcbChunks<(VirtAddr, usize)> = {
            let regions = self.regions.lock();
            let mut out = TcbChunks::new();
            for region in regions.iter() {
                if region.perms.contains(RegionPerms::SHARED) {
                    continue;
                }
                for (idx, phys) in region.phys.indexed() {
                    if phys.raw() == 0 {
                        continue;
                    }
                    // SAFETY: narf-frame supplies the topology hook.
                    let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
                    if (old_nodes >> node) & 1 != 0 {
                        out.push((VirtAddr::new(region.base.as_u64() + (idx as u64) * 4096), 1));
                    }
                }
            }
            out
        };
        {
            let huge = self.huge_regions.lock();
            for region in huge.iter() {
                if region.perms.contains(RegionPerms::SHARED) {
                    continue;
                }
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                for (idx, frame) in region.frames.iter().enumerate() {
                    if (old_nodes >> frame.node()) & 1 != 0 {
                        candidates.push((
                            VirtAddr::new(region.base.as_u64() + idx as u64 * page_size),
                            (page_size >> 12) as usize,
                        ));
                    }
                }
            }
        }
        let mut failed = 0usize;
        for (idx, (va, pages)) in candidates.into_iter().enumerate() {
            // SAFETY: forwarded contract; each VA came from this AS's live
            // backing list and migrate_page_to_node revalidates it under lock.
            if unsafe { self.migrate_page_to_node(va, destinations[idx % destinations.len()]) }
                .is_err()
            {
                failed += pages;
            }
        }
        Ok(failed)
    }

    /// Count, or migrate, the resident pages in `[start, start + len)` whose
    /// backing lies outside `keep_nodes` (Linux `queue_pages_range` with
    /// `MPOL_MF_INVERT`, then `migrate_pages`). Holes are passed over.
    ///
    /// The return value is the number of base pages counted ([`Conform`]).
    ///
    /// # Safety
    /// Same address-space and direct-map prerequisites as
    /// [`Self::migrate_page_to_node`].
    pub unsafe fn conform_range_to_nodes(
        &self,
        start: VirtAddr,
        len: u64,
        keep_nodes: u64,
        conform: Conform<'_>,
    ) -> usize {
        let begin = start.as_u64();
        let end = begin.saturating_add(len);
        // Address, index of a hugetlb page, base pages, shared.
        let mut candidates: TcbChunks<(VirtAddr, Option<u64>, usize, bool)> = TcbChunks::new();
        let mut failed = 0usize;
        let audit = matches!(conform, Conform::Audit);
        let moves = matches!(conform, Conform::Move(..));
        self.regions
            .lock()
            .for_each_overlapping(begin, end, |region| {
                let rbase = region.base.as_u64();
                let lo = begin.max(rbase);
                let hi = end.min(rbase.saturating_add(region.len));
                if lo >= hi {
                    return;
                }
                let first = ((lo - rbase) >> 12) as usize;
                let last = ((hi - rbase + 4095) >> 12) as usize;
                for (idx, &phys) in region.phys.indexed_range(first, last) {
                    if phys.raw() == 0 {
                        continue;
                    }
                    // SAFETY: narf-frame supplies the topology hook.
                    let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
                    if (keep_nodes >> node) & 1 != 0 {
                        continue;
                    }
                    let shared = region.perms.contains(RegionPerms::SHARED);
                    if moves {
                        let va = VirtAddr::new(rbase + (idx as u64) * 4096);
                        candidates.push((va, None, 1, shared));
                    } else if audit || shared {
                        failed += 1;
                    }
                }
            });
        for region in self.huge_regions.lock().iter() {
            let rbase = region.base.as_u64();
            let lo = begin.max(rbase);
            let hi = end.min(rbase.saturating_add(region.len));
            if lo >= hi {
                continue;
            }
            let page_size = match region.size {
                crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
            };
            let first = ((lo - rbase) / page_size) as usize;
            let last = (hi - rbase).div_ceil(page_size) as usize;
            for idx in first..last.min(region.frames.len()) {
                if (keep_nodes >> region.frames[idx].node()) & 1 != 0 {
                    continue;
                }
                let index = idx as u64;
                let covered_lo = lo.max(rbase + index * page_size);
                let covered_hi = hi.min(rbase + (index + 1) * page_size);
                let pages = ((covered_hi - covered_lo + 4095) >> 12) as usize;
                if audit || region.perms.contains(RegionPerms::SHARED) {
                    failed += pages;
                } else if moves {
                    let va = VirtAddr::new(rbase + index * page_size);
                    let index = region.index.wrapping_add(index);
                    candidates.push((va, Some(index), pages, false));
                }
            }
        }

        let Conform::Move(place, move_shared) = conform else {
            return failed;
        };
        for (va, index, pages, shared) in candidates {
            let (first, others) = place(va, index);
            // The policy's node first, then the rest of its mask, as
            // `folio_alloc_mpol` falls back.
            let moved = core::iter::once(first)
                .chain(
                    (0..crate::frame::MAX_NUMA_NODES)
                        .filter(|&node| node != first && (others >> node) & 1 != 0),
                )
                .any(|node| {
                    if shared {
                        return move_shared(va, node);
                    }
                    // SAFETY: each VA came from this AS's locked backing
                    // snapshot and migrate_page_to_node revalidates it under
                    // the same region lock.
                    unsafe { self.migrate_page_to_node(va, node) }.is_ok()
                });
            if !moved {
                failed += pages;
            }
        }
        failed
    }

    /// Re-install the PTE for the page containing `vaddr` to
    /// reflect the region's current `phys[i]` + `perms`. Used by
    /// the page-fault handler after `cow_split_on_write` has
    /// repointed the per-page phys entry and restored WRITE — the
    /// PTE in the live page table still says RO until we walk it.
    ///
    /// Implementation: unmap the page (so map_4kb's "AlreadyMapped"
    /// guard doesn't reject), then map it again with the
    /// post-split phys + flags. A page that had no leaf gets its
    /// reverse-map owner with it. A page of a `PROT_NONE` region
    /// gets no leaf: `Unmapped`.
    ///
    /// # Safety
    /// - `self.root` must be a valid PML4 (per `new_for_user`).
    /// - The caller must serialise this against any concurrent
    ///   mutation of the same region.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn remap_page(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_4kb, MapError};
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let g = self.regions.lock();
        let v = page_va.as_u64();
        // Never reinstall a leaf over a guard marker.
        if g.guard_pages.contains(v) {
            return Err(AddressSpaceError::GuardPage);
        }
        // Nor over a swap entry: map_4kb overwrites any non-present leaf, so
        // this would drop a Swapped page's slot (mapping its zero backing
        // sentinel) or give an Evicting page back a translation of a frame
        // its swap-out batch is about to free. The swap fault path owns
        // those pages; a NUMA hint fault that lands here falls back to it.
        if g.swap_pages.contains_key(&v) {
            return Err(AddressSpaceError::InSwap);
        }
        let region = g.containing(v).ok_or(AddressSpaceError::Unmapped)?;
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        let phys = *region
            .phys
            .get(page_idx)
            .ok_or(AddressSpaceError::Unmapped)?;
        // phys 0 is the lazy/unbacked sentinel, never a frame to
        // install. A stale NUMA hint consumed after munmap+mmap
        // of a lazy page at the same VA reached here and mapped
        // frame 0 user-accessible.
        if phys.raw() == 0 || region.perms.prot_only().0 == 0 {
            return Err(AddressSpaceError::Unmapped);
        }

        let flags = user_leaf_flags(region.perms, user_page_writable(region.perms, phys), phys);

        // COW-break hot path (one call per first-write #PF). Lifetime PCIDs
        // retain entries on prior CPUs even for a single-threaded process, so
        // remove locally and retire this AS's tagged translation everywhere.
        // SAFETY: root is a valid PML4; the page we're touching
        // sits inside `region` per the lookup above.
        // SAFETY: Valid memory or trusted environment
        let replaced =
            unsafe { crate::x86_64::paging::unmap_4kb_local(self.root, page_va) }.is_ok();
        // SAFETY: `self.root` is this AS's live PML4 (same root just
        // passed to `unmap_4kb`); `page_va` is the page-aligned VA of a
        // page that belongs to `region` (the lookup above resolved it),
        // and `phys` is `region.phys[page_idx]`, the frame this AS owns
        // for that page. `flags` mirror the region's perms, so the new
        // PTE re-installs exactly the mapping we just tore down.
        // SAFETY: Valid memory or trusted environment
        let result = match unsafe { map_4kb(self.root, page_va, phys, flags) } {
            Ok(()) | Err(MapError::AlreadyMapped) => Ok(()),
            Err(_) => Err(AddressSpaceError::NotImplemented),
        };
        if replaced {
            self.flush_region_broadcast(page_va, 1);
        } else {
            // The absent leaf does not tell whether there is an owner: the copy
            // of a write fault and a NUMA hint have theirs, an inherited page
            // has none. `add` keeps the one that is there.
            if result.is_ok() {
                crate::rmap::add(phys, self.root, page_va);
                self.mark_if_locked(region.perms, phys, v);
            }
            // Whoever removed the leaf flushed it (`cow_split_mode`). Only
            // this CPU's walk caches may remember its absence.
            // SAFETY: INVLPG is always safe at CPL=0.
            unsafe { crate::x86_64::paging::invlpg(page_va) };
        }
        result
    }

    /// Re-install the PTE for `vaddr` from the region's current state, but
    /// only while it still maps `expected` in a `SHARED | EXTERNAL_REFS`
    /// region. A page without a PTE stays without (`page_vma_mkclean_one` visits
    /// present entries). Returns whether it did.
    ///
    /// The owner of such frames calls it after changing its answer to
    /// `write_enabled` (see `install_shared_page_write_hooks`): to
    /// write-protect a page before writing it back (Linux `folio_mkclean`)
    /// every mapper's PTE is re-installed read-only, and the TLB entries of
    /// every CPU that may hold one are invalidated before this returns
    /// (`remap_page`: `flush_region_broadcast` on x86_64, the broadcast
    /// `TLBI` of `unmap_4kb` on aarch64). A store after that faults and is
    /// recorded.
    ///
    /// # Safety
    /// As [`Self::remap_page`]; `self.root` is this address space's live
    /// root. The region lock taken here re-resolves the page, so a region
    /// unmapped or replaced concurrently is either skipped or re-installed
    /// with its own current frame and permissions.
    pub unsafe fn refresh_shared_page(
        &self,
        vaddr: VirtAddr,
        expected: PhysAddr,
    ) -> Result<bool, AddressSpaceError> {
        let v = vaddr.as_u64() & !0xFFF;
        {
            let regions = self.regions.lock();
            let Some(region) = regions.containing(v) else {
                return Ok(false);
            };
            if !is_external_shared(region.perms) {
                return Ok(false);
            }
            let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
            let current = region
                .phys
                .get(page_idx)
                .map(|phys| phys.raw())
                .unwrap_or(0);
            if current == 0 || current != expected.raw() {
                return Ok(false);
            }
            // SAFETY: the caller's live root, under its region lock.
            if self.root.as_u64() == 0 || unsafe { self.mapped_frame(v) } != Some(expected) {
                return Ok(false);
            }
        }
        // SAFETY: forwarded caller contract; `remap_page` re-resolves the
        // page under the region lock and installs exactly what the region
        // now says for it.
        unsafe { self.remap_page(VirtAddr::new(v)) }.map(|()| true)
    }

    /// The frame that the leaf at `v` maps, if there is one.
    ///
    /// # Safety
    /// `self.root` is a live root and the region lock is held.
    unsafe fn mapped_frame(&self, v: u64) -> Option<PhysAddr> {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the caller's contract.
        let mapped = unsafe { crate::x86_64::paging::translate(self.root, VirtAddr::new(v)) };
        #[cfg(target_arch = "aarch64")]
        // SAFETY: the caller's contract.
        let mapped = unsafe { crate::aarch64::paging::translate(self.root, VirtAddr::new(v)) };
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let mapped = {
            let _ = v;
            None
        };
        mapped
    }

    /// aarch64 sibling of the x86_64 `remap_page`. Same contract:
    /// look up the region containing `vaddr`, install a fresh PTE
    /// for that 4 KiB page reflecting the region's current
    /// `phys[i]` + `perms`. Used by the data-abort handler after
    /// `cow_split_on_write` repointed the per-page phys entry.
    ///
    /// # Safety
    /// - `self.root` must be a valid `TTBR0_EL1` L0 table (per `new_for_user`).
    /// - The caller must serialise this against any concurrent mutation of
    ///   the same region.
    #[cfg(target_arch = "aarch64")]
    pub unsafe fn remap_page(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_4kb, unmap_4kb, MapError};
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let g = self.regions.lock();
        let v = page_va.as_u64();
        // Never reinstall a leaf over a guard marker.
        if g.guard_pages.contains(v) {
            return Err(AddressSpaceError::GuardPage);
        }
        let region = g.containing(v).ok_or(AddressSpaceError::Unmapped)?;
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        let phys = *region
            .phys
            .get(page_idx)
            .ok_or(AddressSpaceError::Unmapped)?;
        // phys 0 is the lazy/unbacked sentinel, never a frame to
        // install. A stale NUMA hint consumed after munmap+mmap
        // of a lazy page at the same VA reached here and mapped
        // frame 0 user-accessible.
        if phys.raw() == 0 || region.perms.prot_only().0 == 0 {
            return Err(AddressSpaceError::Unmapped);
        }

        // Mirror the materialize() flag derivation for aarch64.
        let flags = user_leaf_flags(region.perms, user_page_writable(region.perms, phys), phys);

        // SAFETY: `self.root` is a valid `TTBR0_EL1` table (checked non-zero
        // above); `page_va` was just located inside `region`. unmap_4kb
        // invalidates the stale local TLB entry for that page.
        // SAFETY: Valid memory or trusted environment
        let replaced = unsafe { unmap_4kb(self.root, page_va) }.is_ok();
        // SAFETY: same `self.root`/`page_va` validity as above; `phys` is
        // `region.phys[page_idx]` for this page and `flags` derive from the
        // region's perms. map_4kb installs the fresh leaf PTE.
        // SAFETY: Valid memory or trusted environment
        match unsafe { map_4kb(self.root, page_va, phys, flags) } {
            Ok(()) | Err(MapError::AlreadyMapped) => {
                if !replaced {
                    // As the x86_64 twin: the owner may be there already.
                    crate::rmap::add(phys, self.root, page_va);
                    self.mark_if_locked(region.perms, phys, v);
                }
                Ok(())
            }
            Err(_) => Err(AddressSpaceError::NotImplemented),
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn remap_page(&self, _vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Ensure a *present* user page at `vaddr` can accept a supervisor-mode
    /// write (signal-frame placement, `copy_to_user`), resolving a COW copy in
    /// place. Returns `false` for a genuinely read-only mapping — e.g. an
    /// `mprotect(PROT_READ)` region or a bad `sigaltstack` — so the caller can
    /// force the signal's default action instead of taking an unrecoverable
    /// CPL=0 write fault that panics the kernel. Presence is the caller's job
    /// (back demand / guard pages via `demand_alloc_page` / `try_grow_stack`
    /// first); this checks writability, which presence alone does not imply.
    ///
    /// # Safety
    /// Same identity-map / active-frame contract as [`Self::cow_split_on_write`]
    /// and [`Self::remap_page`]: the low-4-GiB identity map must be live and the
    /// frame allocator + COW refcount table initialised.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn user_page_writable_or_resolve(&self, vaddr: VirtAddr) -> bool {
        let Some(region) = self.mapping_at(vaddr) else {
            // Unmapped: nothing to write to.
            return false;
        };
        if !region.perms.contains(RegionPerms::WRITE) {
            // Genuinely read-only mapping — not writable, not recoverable.
            return false;
        }
        if region.perms.contains(RegionPerms::COW)
            || is_external_shared(region.perms)
            || self.tracks_soft_dirty()
        {
            // Writable-but-COW: resolve the private copy and rewrite the leaf so
            // the upcoming supervisor write lands on a private, writable page.
            // A clean shared file-cache page is read-only until its owner
            // records it dirty: the same call takes its write-notify path.
            // SAFETY: forwarded to the callees' documented contract.
            if unsafe { self.cow_split_waiting(vaddr, false) }.is_err() {
                return false;
            }
            // SAFETY: cow_split_waiting just touched this region's page.
            match unsafe { self.remap_page(vaddr) } {
                // Reclaim took the private copy: the write faults it back in,
                // writable.
                Ok(()) | Err(AddressSpaceError::InSwap) => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Where the mapping of base pages that covers `vaddr` lies, and its
    /// permissions; `None` for a hole and for a hugetlb mapping. Allocates
    /// nothing. [`Self::page_backing`] has the page itself.
    pub fn mapping_at(&self, vaddr: VirtAddr) -> Option<RegionMetadata> {
        self.regions
            .lock()
            .containing(vaddr.as_u64())
            .map(|region| RegionMetadata {
                base: region.base,
                len: region.len,
                perms: region.perms,
                kernel_page_kb: 4,
            })
    }

    /// Find the region covering `vaddr`, if any. Returns a copy, since the
    /// region table lives behind an interior lock. The copy has the list of all
    /// the region's pages: it is not for a caller that asks page by page, or for
    /// a region of any size; see [`Self::mapping_at`].
    pub fn lookup(&self, vaddr: VirtAddr) -> Option<Region> {
        let a = vaddr.as_u64();
        self.regions.lock().containing(a).cloned()
    }

    /// Permissions of the VMA covering `vaddr` and the resident 4 KiB frame
    /// backing its page (`PhysAddr(0)` when the page is not resident).
    ///
    /// Read-only and allocation-free — unlike [`Self::lookup`], which clones
    /// the whole backing vector. This is what `get_futex_key` needs to tell a
    /// private mapping (keyed by mm + address) from a `SHARED` one (keyed by
    /// the backing object), on the futex hot path. A `SHARED` frame is never
    /// migrated (`relocate_page_inner` / `migrate_frame_multi` refuse it) nor
    /// swapped (`swap_out_private_batch` refuses it), so the frame returned
    /// for a SHARED page is stable for as long as any VMA maps it. A page
    /// of the shared-memory registry (System V) is the exception: `move_pages`
    /// moves it with every mapping.
    pub fn page_backing(&self, vaddr: VirtAddr) -> Option<(RegionPerms, PhysAddr)> {
        let address = vaddr.raw();
        {
            let regions = self.regions.lock();
            if let Some(region) = regions.containing(address) {
                let index = ((address - region.base.raw()) / 4096) as usize;
                return Some((region.perms, region.backing_at(index)));
            }
        }
        let huge = self.huge_regions.lock();
        let region = huge.iter().find(|region| {
            address >= region.base.raw() && address - region.base.raw() < region.len
        })?;
        let offset = address - region.base.raw();
        let phys = region.frames.first().and_then(|first| {
            let size = first.size_bytes();
            region
                .frames
                .get((offset / size) as usize)
                .map(|frame| PhysAddr::new(frame.phys() + ((offset % size) & !4095)))
        });
        Some((region.perms, phys.unwrap_or(PhysAddr::new(0))))
    }

    /// Retain the resident RAM page covering `vaddr` while its authoritative
    /// mapping lock still excludes unmap, replacement, COW and reclaim.
    /// Lazy pages must first be faulted in by the caller's guarded user access.
    /// Device/PFN and other special mappings cannot become pipe-owned RAM.
    ///
    /// For a device or a guest (`FOLL_PIN`): fork copies the page for the
    /// child, and the pin keeps showing what the process has at the address.
    /// A private page that fork or KSM shares is copied first, also for a
    /// device that only reads (`gup_must_unshare`): the process's next write
    /// would go to a copy that the device doesn't see.
    pub fn pin_user_page(&self, vaddr: VirtAddr) -> Option<UserPagePin> {
        for _ in 0..PIN_ROUNDS {
            match self.pin_page(vaddr, HoldFor::Read) {
                Ok(pin) => return Some(pin),
                Err(PinRefusal::Shared) => {}
                Err(PinRefusal::NoPage | PinRefusal::NotWritable) => return None,
            }
            // SAFETY: `pin_page` reports a shared page only for a live root,
            // which `self` keeps, and such a page came from the allocator
            // through a fork or a merge, so both and the direct map are up.
            if unsafe { self.cow_split_waiting(vaddr, true) }.is_err() {
                return None;
            }
            // SAFETY: as above. Without a leaf the next access faults the
            // copy in, so what this returns doesn't matter.
            let _ = unsafe { self.remap_page(vaddr) };
            core::hint::spin_loop();
        }
        None
    }

    /// [`Self::pin_user_page`] for a holder that keeps the bytes and not the
    /// address (`FOLL_GET`), as `vmsplice` does (`iter_to_pipe`,
    /// `fs/splice.c`). Fork shares the page and makes it read-only in the
    /// parent. The holder is one more owner, so the next write there goes to a
    /// copy (`wp_can_reuse_anon_folio`, `mm/memory.c`), and the holder keeps
    /// the page as it was. LINUX-GAP: a private huge page is still copied for
    /// the child, as for a pin.
    pub fn get_user_page(&self, vaddr: VirtAddr) -> Option<UserPagePin> {
        self.pin_page(vaddr, HoldFor::Get).ok()
    }

    /// [`Self::pin_user_page`] for a device or a guest that will write to the
    /// page (`FOLL_WRITE`). The page is found writable for its owner under the
    /// lock hold that takes the pin, as `can_follow_write_pte` looks at the
    /// very entry whose page it returns: a write through the pin reaches only
    /// a page that the process itself may write at that moment, never one that
    /// a fork, a merge or another mapping put there after a look at the
    /// address. COW is resolved first, again if the page is shared once more
    /// by the time of the pin. `None` also for a read-only mapping.
    ///
    /// # Safety
    /// As [`Self::user_page_writable_or_resolve`].
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn pin_user_page_for_write(&self, vaddr: VirtAddr) -> Option<UserPagePin> {
        for _ in 0..PIN_ROUNDS {
            // SAFETY: the caller's contract.
            if !unsafe { self.user_page_writable_or_resolve(vaddr) } {
                return None;
            }
            #[cfg(feature = "kernel-test")]
            {
                let hook = WRITE_PIN_AFTER_RESOLVE.lock().take();
                if let Some(hook) = hook {
                    hook(self);
                }
            }
            match self.pin_page(vaddr, HoldFor::Write) {
                Ok(pin) => return Some(pin),
                Err(PinRefusal::NotWritable) => core::hint::spin_loop(),
                Err(PinRefusal::NoPage | PinRefusal::Shared) => return None,
            }
        }
        None
    }

    /// The pin and, for a write, the look at the page's writability, in one
    /// hold of the lock that serializes every change to either.
    fn pin_page(&self, vaddr: VirtAddr, hold: HoldFor) -> Result<UserPagePin, PinRefusal> {
        let write = hold == HoldFor::Write;
        // A shared-page migration locks all transaction shards. Exclude pin
        // acquisition until its complete cross-address-space move commits.
        let _shared = lock_address_space_shared_mapping_transaction(self.identity());
        let address = vaddr.raw();
        let mut regions = self.regions.lock();
        if let Some(region) = regions.containing(address) {
            if !region.perms.contains(RegionPerms::READ)
                || (region.perms.contains(RegionPerms::LOCK_EXEMPT)
                    && !region.perms.contains(RegionPerms::PINNABLE_RAM))
            {
                return Err(PinRefusal::NoPage);
            }
            // GUP fails on a guard marker (no present PTE, and the fault it
            // would take is VM_FAULT_SIGSEGV).
            if regions.guard_pages.contains(address) {
                return Err(PinRefusal::NoPage);
            }
            let index = ((address - region.base.raw()) / 4096) as usize;
            let phys = *region.phys.get(index).ok_or(PinRefusal::NoPage)?;
            if phys.raw() == 0 {
                return Err(PinRefusal::NoPage);
            }
            // The rule the hardware leaf follows.
            if write && !user_page_writable(region.perms, phys) {
                return Err(PinRefusal::NotWritable);
            }
            // `cow::sharers` takes a pinned page for this mapping's alone, so
            // a pin starts only on such a page. A space without a root shares
            // no page.
            if hold == HoldFor::Read
                && self.root.raw() != 0
                && region.perms.contains(RegionPerms::COW)
                && !region.perms.contains(RegionPerms::SHARED)
                && crate::frame::cow::sharers(phys) > 1
            {
                return Err(PinRefusal::Shared);
            }
            // A pinned page is never a clean MADV_FREE page: the device may
            // write it without setting the leaf's DIRTY bit, so drop the
            // mark now, under the lock lazy-free discard also holds (Linux
            // marks the folio dirty at a FOLL_WRITE pin). Only private
            // regions are ever marked.
            #[cfg(target_arch = "x86_64")]
            if self.root.raw() != 0
                && (!region.perms.contains(RegionPerms::SHARED) || self.tracks_soft_dirty())
            {
                // SAFETY: this live root owns the region found above and the
                // region lock keeps its leaf-table path stable.
                unsafe {
                    crate::x86_64::paging::lazyfree_cancel_4kb(
                        self.root,
                        VirtAddr::new(address & !0xFFF),
                    )
                };
            }
            // A swap-out batch may hold this page with its backend snapshot
            // already taken. The pin reaches the frame through this slot, so
            // the batch must keep the page even if the pin is dropped before
            // it publishes: the device may write through the pin meanwhile
            // (Linux: GUP on the swap entry refaults the swap-cache folio,
            // which reclaim then keeps).
            regions.refuse_swap_out(address & !0xFFF);
            // Shared-memory/file owners also retire RAM via free_frame. Hold
            // the physical allocation itself, independent of their mapping
            // registries (which may disappear after close + munmap).
            let owner = if hold == HoldFor::Get {
                if !crate::frame::cow::get_ref(phys) {
                    return Err(PinRefusal::NoPage);
                }
                UserPageOwner::Got
            } else {
                crate::frame::cow::pin_ref(phys);
                UserPageOwner::Base
            };
            return Ok(UserPagePin { phys, owner });
        }
        drop(regions);
        let huge = self.huge_regions.lock();
        let region = huge
            .iter()
            .find(|region| address >= region.base.raw() && address - region.base.raw() < region.len)
            .ok_or(PinRefusal::NoPage)?;
        if !region.perms.contains(RegionPerms::READ)
            || region.perms.contains(RegionPerms::LOCK_EXEMPT)
        {
            return Err(PinRefusal::NoPage);
        }
        if write && !region.perms.contains(RegionPerms::WRITE) {
            return Err(PinRefusal::NotWritable);
        }
        let offset = address - region.base.raw();
        let size = region
            .frames
            .first()
            .ok_or(PinRefusal::NoPage)?
            .size_bytes();
        let frame = *region
            .frames
            .get((offset / size) as usize)
            .ok_or(PinRefusal::NoPage)?;
        crate::hugepage::retain_hugepage(frame);
        let phys = PhysAddr::new(frame.phys() + ((offset % size) & !4095));
        let pinned = hold != HoldFor::Get;
        if pinned {
            crate::frame::cow::count_pin(phys, crate::vmstat::VmEvent::FollPinAcquired);
        }
        Ok(UserPagePin {
            phys,
            owner: UserPageOwner::Huge(frame, pinned),
        })
    }

    /// Make this address-space the active one. On x86_64, a nonzero lifetime
    /// PCID uses CR3.NOFLUSH; tag-0 exhaustion and unsupported-hardware
    /// fallbacks flush on root changes. On aarch64 the root is loaded with an
    /// ASID of the current generation, which it gets here if it has none
    /// (Linux `check_and_switch_context`).
    ///
    /// # Safety invariants (x86_64)
    /// - `self.root` must have been constructed via `new_for_user`,
    ///   which copies the currently-active kernel-half entries.
    ///   Activating a PML4 without kernel mappings triple-faults
    ///   on the next instruction fetch.
    ///
    /// # Safety invariants (aarch64)
    /// - `self.root` must point at a valid L0 table (the only
    ///   safe path is `new_for_user` → `new_user_ttbr0`).
    /// - The kernel must run on a TTBR1-resolved stack and
    ///   reach all phys-as-virt sites through `kernel_ptr` /
    ///   `kernel_mut_ptr`. Both invariants land at boot — the
    ///   `_start_rust_entry` switch to `stack_top_virt` and the
    ///   tree-wide migration of phys-as-virt accessors —
    ///   so callers in the Stage-4 scheduler / fork path don't
    ///   need to re-establish them.
    #[inline]
    pub fn activate(&self) -> Result<(), AddressSpaceError> {
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        #[cfg(target_arch = "x86_64")]
        {
            // Publish logical-AS residency before loading the root. This uses
            // the allocated tag even on a CPU taking the PCID-0 fallback, so a
            // mixed-feature sibling remains a target of this AS's shootdowns.
            //
            // The begin/finish pair also implements lazy remote invalidation
            // (see `tlb_shootdown`'s lazy-residency notes): a CPU that owes a
            // deferred flush for this tag's bucket pays it here, before the
            // CR3 write can expose a stale translation. Interrupts stay off
            // so the CPU id, the claim and the CR3 write cannot be split.
            let tag = self.context_tag.tag;
            let root = self.root.as_u64();
            narf_lib::sync::without_interrupts(|| {
                let cpu = narf_lib::percpu::current_cpu() as u32;
                if crate::tlb_shootdown::begin_context_load(cpu, tag, root) {
                    // SAFETY: CPL=0 with interrupts disabled; dropping every
                    // non-global entry is always a correct (over-)invalidation.
                    unsafe { crate::x86_64::paging::flush_user_tlb_local() };
                }
                // Allocation returns a nonzero tag only after the post-SMP
                // gate proved PCIDE+INVPCID on every online CPU. The tag
                // therefore is the hot-path proof; do not execute CPUID on
                // every switch.
                let value = root
                    | if tag != crate::asid_alloc::TAG_RESERVED {
                        tag as u64 | (1u64 << 63)
                    } else {
                        0
                    };
                // SAFETY: `new_for_user` (the only safe path to a non-zero
                // `root`) populated the kernel-half entries from the current
                // PML4, so the next instruction fetch after the CR3 swap still
                // resolves against a valid kernel mapping. A nonzero low tag
                // is issued only after PCIDE is globally ready.
                unsafe { narf_arch::x86_64::cr::write_cr3(value) };
                crate::tlb_shootdown::finish_context_load(cpu, tag, root);
                Ok(())
            })
        }
        #[cfg(target_arch = "aarch64")]
        {
            // aarch64 split translation: TTBR1 (high-half) carries
            // the kernel; TTBR0 (low-half) is per-AS. Every
            // kernel-side phys-as-virt access in the tree now
            // goes through `PhysAddr::kernel_ptr` /
            // `kernel_mut_ptr`, which OR-in `KERNEL_PHYS_OFFSET`
            // so reads land in TTBR1's high-half RAM window. The
            // boot stack is also aliased into TTBR1 via the
            // `stack_top_virt` symbol installed in
            // `build/linker/aarch64.ld`; `_start_rust_entry`
            // installs that high-VA stack pointer immediately
            // after the MMU is enabled. Swapping TTBR0 to
            // `self.root` therefore leaves all kernel reads/writes
            // valid; user code's low-half mappings come from the
            // regions we materialise into `self.root`.
            //
            // Install this address space's low-half root. The scheduler keeps
            // a strongly-owned active-mm handoff across adjacent user polls,
            // skips an exact same-MM switch, and restores its incoming TTBR0
            // before a kernel task or maintenance boundary; the kernel itself
            // executes and accesses physical memory through TTBR1's shared
            // high half.
            // The ASID keeps this address space's cached translations across
            // switches.
            // SAFETY: `new_for_user` created `self.root` as a live L0
            // table; TTBR1 carries the executing kernel across this
            // low-half switch.
            unsafe { crate::aarch64::context::activate(self.root, &self.context_id) };
            Ok(())
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Err(AddressSpaceError::NotImplemented)
        }
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::empty()
    }
}

/// Swap entries handled per page-table and swap-registry transaction. The
/// batches live on the stack: see [`AddressSpace::discard_swap_range`].
#[cfg(target_arch = "x86_64")]
const SWAP_LEAF_BATCH: usize = 64;

/// Swapped-out pages in VMA operations. Their contents are named only by the
/// swap entry in the page-table leaf, with a `Swapped` record beside it under
/// the region lock, so whatever moves, copies or drops the page has to do the
/// same with both.
#[cfg(target_arch = "x86_64")]
impl AddressSpace {
    /// The next batch of `Swapped` pages of `[lo, hi)`, lowest first.
    fn swapped_pages_from(
        regions: &RegionTable,
        lo: u64,
        hi: u64,
        pages: &mut [VirtAddr; SWAP_LEAF_BATCH],
    ) -> usize {
        let mut count = 0;
        if lo < hi {
            for (&va, state) in regions.swap_pages.range(lo..hi).take(SWAP_LEAF_BATCH) {
                assert_eq!(
                    *state,
                    SwapPageState::Swapped,
                    "VMA operation on a page in transit to or from swap"
                );
                pages[count] = VirtAddr::new(va);
                count += 1;
            }
        }
        count
    }

    /// Drop the swapped-out pages of `[lo, hi)`: munmap, MAP_FIXED,
    /// MADV_DONTNEED and address-space teardown (Linux `zap_pte_range`'s
    /// `free_swap_and_cache`). The caller has checked, under the same region
    /// lock hold, that no page of the range is in transit.
    ///
    /// A large pressure victim can own hundreds of thousands of swap entries.
    /// Teardown must free them without first allocating region-sized VA and
    /// SwapPte vectors from the already exhausted heap, so it works in fixed
    /// on-stack batches, each one root-lock transaction and one backend
    /// retirement. Out of line and kept small (64 pages, 2 KiB of batch state):
    /// `Drop` can run from the scheduler's wake path when a parked slot holds
    /// the last `Arc<AddressSpace>`, and a 512-page batch inlined into `Drop`
    /// made its frame 18 KiB — over half a kernel stack, paid by every drop
    /// whether or not anything was swapped.
    #[cold]
    #[inline(never)]
    fn discard_swap_batches(&self, regions: &mut RegionTable, lo: u64, hi: u64) {
        let mut pages = [VirtAddr::new(0); SWAP_LEAF_BATCH];
        let mut entries = [crate::swap::SwapPte::NONE; SWAP_LEAF_BATCH];
        let mut slots = [crate::swap::SwapSlot::NONE; SWAP_LEAF_BATCH];
        loop {
            let count = Self::swapped_pages_from(regions, lo, hi, &mut pages);
            if count == 0 {
                return;
            }
            // SAFETY: the region lock, or Drop's exclusive ownership, keeps
            // these records and this live root's leaves stable.
            unsafe {
                crate::swap::take_swap_entries_into(
                    self.root,
                    &pages[..count],
                    &mut entries[..count],
                )
            }
            .expect("swapped page lost its swap PTE");
            for page in &pages[..count] {
                regions.swap_pages.remove(&page.as_u64());
            }
            regions.swap_poisoned -= Self::count_poisoned(&entries[..count]);
            crate::swap::swap_discard_batch_noalloc(&mut entries[..count], &mut slots[..count]);
            // Interrupts stay off for the whole range, as they do while the
            // resident pages of a range are unmapped: answer the CPUs that
            // wait for this one to acknowledge a shootdown.
            narf_lib::sync::service_masked_work();
        }
    }

    /// How many of `entries` are of pages that could not be read.
    fn count_poisoned(entries: &[crate::swap::SwapPte]) -> usize {
        let poisoned = |entry: &&crate::swap::SwapPte| **entry == crate::swap::POISONED;
        entries.iter().filter(poisoned).count()
    }

    /// See [`Self::discard_swap_batches`].
    #[inline]
    fn discard_swap_range(&self, regions: &mut RegionTable, lo: u64, hi: u64) {
        if !regions.swap_pages.is_empty() {
            self.discard_swap_batches(regions, lo, hi);
        }
    }

    /// Store copies of the swap entries of `[lo, hi)` at `new_lo`, the first
    /// half of moving them (Linux `move_ptes`). The records and the source
    /// leaves are untouched; [`Self::move_swap_records`] completes the move
    /// once it can no longer fail. On error no copy is left.
    ///
    /// # Safety
    /// The root is live, the region lock is held, and the destination range
    /// is unmapped, disjoint from the source and free of leaves apart from
    /// those of the source's resident pages.
    #[inline(never)]
    unsafe fn copy_swap_leaves(
        &self,
        regions: &RegionTable,
        lo: u64,
        hi: u64,
        new_lo: u64,
    ) -> Result<(), AddressSpaceError> {
        let mut pages = [VirtAddr::new(0); SWAP_LEAF_BATCH];
        let mut leaves = [(VirtAddr::new(0), 0u64); SWAP_LEAF_BATCH];
        let mut cursor = lo;
        loop {
            let count = Self::swapped_pages_from(regions, cursor, hi, &mut pages);
            let Some(last) = pages[..count].last().copied() else {
                return Ok(());
            };
            for (page, leaf) in pages[..count].iter().zip(&mut leaves) {
                let entry = crate::swap::swap_entry_at(self.root, *page)
                    .expect("swapped page lost its swap PTE");
                *leaf = (VirtAddr::new(page.as_u64() - lo + new_lo), entry.encode());
            }
            // SAFETY: forwarded caller contract.
            let stored = unsafe {
                crate::x86_64::paging::install_nonpresent_leaves(self.root, &leaves[..count])
            };
            if stored.is_err() {
                // The failed batch took its own leaves back; take back the
                // earlier ones. They hold no slot reference of their own.
                let mut undone = lo;
                while undone < cursor {
                    let count = Self::swapped_pages_from(regions, undone, cursor, &mut pages);
                    let Some(last) = pages[..count].last().copied() else {
                        break;
                    };
                    undone = last.as_u64() + 4096;
                    for page in &mut pages[..count] {
                        *page = VirtAddr::new(page.as_u64() - lo + new_lo);
                    }
                    self.clear_swap_leaves(&pages[..count]);
                }
                return Err(AddressSpaceError::AllocationFailed);
            }
            cursor = last.as_u64() + 4096;
        }
    }

    /// Empty leaves known to hold swap entries, whose slot references live on
    /// elsewhere.
    #[inline(never)]
    fn clear_swap_leaves(&self, pages: &[VirtAddr]) {
        let mut entries = [crate::swap::SwapPte::NONE; SWAP_LEAF_BATCH];
        // SAFETY: callers hold the region lock over this live root, and just
        // read or stored each of these leaves.
        unsafe { crate::swap::take_swap_entries_into(self.root, pages, &mut entries) }
            .expect("swap leaf vanished under the region lock");
    }

    /// Complete the move that [`Self::copy_swap_leaves`] prepared: the
    /// records of `[lo, hi)` go to `new_lo` and the source leaves empty.
    #[inline(never)]
    fn move_swap_records(&self, regions: &mut RegionTable, lo: u64, hi: u64, new_lo: u64) {
        let mut pages = [VirtAddr::new(0); SWAP_LEAF_BATCH];
        loop {
            let count = Self::swapped_pages_from(regions, lo, hi, &mut pages);
            if count == 0 {
                return;
            }
            self.clear_swap_leaves(&pages[..count]);
            for page in &pages[..count] {
                regions.swap_pages.remove(&page.as_u64());
                regions
                    .swap_pages
                    .insert(page.as_u64() - lo + new_lo, SwapPageState::Swapped);
            }
        }
    }

    /// The keys a fork child's swap records will need, inserted before the
    /// fork takes its spinlocks: under them the allocator may not reclaim,
    /// and a heavily swapped process forks when memory is short. The records
    /// say `Loading` until [`Self::fork_swap_pages_into`] stores the entry.
    #[inline(never)]
    fn fork_swap_records(&self) -> BTreeMap<u64, SwapPageState> {
        let mut records = BTreeMap::new();
        let mut keys = [0u64; SWAP_LEAF_BATCH];
        let mut cursor = 0;
        loop {
            let count = {
                let regions = self.regions.lock();
                let mut count = 0;
                for (&va, _) in regions.swap_pages.range(cursor..).take(SWAP_LEAF_BATCH) {
                    keys[count] = va;
                    count += 1;
                }
                count
            };
            for &key in &keys[..count] {
                records.insert(key, SwapPageState::Loading);
                cursor = key + 4096;
            }
            if count < SWAP_LEAF_BATCH {
                return records;
            }
        }
    }

    /// Give a fork child this address space's swapped-out pages (the swap
    /// half of Linux `copy_nonpresent_pte`): each slot gains a reference and
    /// the child a leaf naming it. Whichever of the two touches the page
    /// first has it read into the swap cache, where the other finds it; the slot
    /// is freed when neither needs it any more. Pages the child already received stay its own to release
    /// if this fails. `records` is [`Self::fork_swap_records`]'s.
    ///
    /// # Safety
    /// The caller holds this address space's region lock over `regions` with
    /// no page in transit, and `child` is a fresh, unpublished fork child
    /// whose region table is `child_regions`.
    unsafe fn fork_swap_pages_into(
        &self,
        regions: &RegionTable,
        child: &AddressSpace,
        child_regions: &mut RegionTable,
        records: BTreeMap<u64, SwapPageState>,
    ) -> Result<(), AddressSpaceError> {
        child_regions.swap_pages = records;
        // SAFETY: forwarded caller contract.
        let copied = unsafe { self.copy_swap_pages_into(regions, child, child_regions) };
        // Pages the child did not receive, or that left swap meanwhile.
        child_regions
            .swap_pages
            .retain(|_, state| *state == SwapPageState::Swapped);
        copied
    }

    /// The loop of [`Self::fork_swap_pages_into`].
    ///
    /// # Safety
    /// As there.
    #[inline(never)]
    unsafe fn copy_swap_pages_into(
        &self,
        regions: &RegionTable,
        child: &AddressSpace,
        child_regions: &mut RegionTable,
    ) -> Result<(), AddressSpaceError> {
        let mut pages = [VirtAddr::new(0); SWAP_LEAF_BATCH];
        let mut entries = [crate::swap::SwapPte::NONE; SWAP_LEAF_BATCH];
        let mut leaves = [(VirtAddr::new(0), 0u64); SWAP_LEAF_BATCH];
        let mut slots = [crate::swap::SwapSlot::NONE; SWAP_LEAF_BATCH];
        let mut cursor = 0;
        loop {
            let found = Self::swapped_pages_from(regions, cursor, u64::MAX, &mut pages);
            let Some(last) = pages[..found].last().copied() else {
                return Ok(());
            };
            cursor = last.as_u64() + 4096;
            let mut count = 0;
            for page in &pages[..found] {
                if child_regions
                    .containing(page.as_u64())
                    .is_none_or(|region| vma_advice::wiped_on_fork(region.perms))
                {
                    continue;
                }
                let entry = crate::swap::swap_entry_at(self.root, *page)
                    .expect("swapped page lost its swap PTE");
                entries[count] = entry;
                leaves[count] = (*page, entry.encode());
                count += 1;
            }
            crate::swap::swap_duplicate_batch(&entries[..count])
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            // SAFETY: the child's root is live and nothing else can reach it;
            // it has no leaves for pages its regions do not back.
            let stored = unsafe {
                crate::x86_64::paging::install_nonpresent_leaves(child.root, &leaves[..count])
            };
            if stored.is_err() {
                crate::swap::swap_discard_batch_noalloc(&mut entries[..count], &mut slots[..count]);
                return Err(AddressSpaceError::AllocationFailed);
            }
            child_regions.swap_poisoned += Self::count_poisoned(&entries[..count]);
            for (page, _) in &leaves[..count] {
                child_regions
                    .swap_pages
                    .insert(page.as_u64(), SwapPageState::Swapped);
            }
        }
    }

    /// Look up the swap record of the page at `v` and, if the page is swapped
    /// out, take it out of the table to be read back.
    ///
    /// Evicting/Loading means another CPU owns the transition, which ends
    /// when that bounded batch publishes a leaf. An Evicting page's leaf may
    /// already be its swap entry while the backend write is still pending
    /// (the swap-out snapshots the frame only after unmapping it and retiring
    /// every translation). Its slot is not readable yet, so a fault must not
    /// page in: it waits, as a Linux fault waits on the locked swap-cache
    /// folio, and retries until the batch publishes Swapped (the slot then
    /// holds the data) or restores the leaf (a failed write or a refused
    /// page). A VMA operation in progress makes the fault retry too: the page
    /// must not be in transit under it (see `vma_lock`).
    ///
    /// The pages of a `PROT_NONE` region are readable only with `force`; they
    /// come back resident without a leaf. A fault takes one page out of the table,
    /// and has some around it read into the swap cache; `write` says that it is a
    /// store. `only_type` is for swapoff, which takes a batch of pages, all from that
    /// area.
    ///
    /// The region is marked COW: others may find the page in the swap cache, or have
    /// it already, so a store has to look for them ([`Self::cow_split_mode`]).
    #[inline(never)]
    fn claim_swap_in(
        &self,
        v: u64,
        force: bool,
        write: bool,
        only_type: Option<u8>,
    ) -> Result<SwapInClaim<'_>, AddressSpaceError> {
        let mut table = self.regions.lock();
        // A guard marker wins over any swap state (see claim_demand_page).
        if table.guard_pages.contains(v) {
            return Err(AddressSpaceError::GuardPage);
        }
        match table.swap_pages.get(&v) {
            None => return Ok(SwapInClaim::Resident),
            Some(SwapPageState::Evicting { .. } | SwapPageState::Loading) => {
                return Ok(SwapInClaim::Busy)
            }
            Some(SwapPageState::Swapped) => {}
        }
        let Some(transition) = self.vma_transaction.begin_swap_transition() else {
            return Ok(SwapInClaim::Busy);
        };
        let region = table.containing(v).ok_or(AddressSpaceError::Unmapped)?;
        // A leaf published with the VMA's permissions would, for PROT_NONE,
        // be an accessible user leaf.
        let map = region.perms.prot_only().0 != 0;
        if !map && !force {
            return Err(AddressSpaceError::NotImplemented);
        }
        let index = ((v - region.base.as_u64()) >> 12) as usize;
        if region.phys.get(index).is_none_or(|phys| phys.raw() != 0) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let perms = region.perms;
        let place = region.phys.anon_place(index);
        let base = region.base.as_u64();
        let region_end = base.saturating_add(region.len);
        // The page is always allocator RAM, so this leaf is write-back whatever
        // the region requested. A zero frame makes `effective_memory_type` answer
        // write-back without a RAM lookup; the request could only have been refused.
        // One that is shared is mapped without the writable bit all the same.
        let flags = user_leaf_flags(perms, perms.contains(RegionPerms::WRITE), PhysAddr::new(0));
        let most = if only_type.is_some() {
            crate::swap::swap_batch_pages()
        } else {
            1
        };
        let mut requests = Vec::with_capacity(most);
        // The slots of a batch. KSM can have put two pages of one address space into one
        // slot; the second then comes with the next batch.
        let mut slots: Vec<u64> = Vec::new();
        let mut cursor = v;
        while cursor < region_end && requests.len() < most {
            let virt = VirtAddr::new(cursor);
            if table.swap_pages.get(&cursor) != Some(&SwapPageState::Swapped) {
                break;
            }
            if let Some(ty) = only_type {
                match crate::swap::swap_entry_at(self.root, virt) {
                    Some(entry) if entry.swap_type == ty && !slots.contains(&entry.offset) => {
                        slots.push(entry.offset);
                    }
                    _ => break,
                }
            }
            requests.push(crate::swap::SwapInRequest {
                pml4_phys: self.root,
                virt,
                flags,
            });
            cursor = cursor.saturating_add(4096);
        }
        let ahead = if only_type.is_none() {
            self.swap_readahead(&mut table, v, base..region_end)
        } else {
            SwapReadahead::default()
        };
        if !perms.contains(RegionPerms::COW) {
            if let Some(region) = table.get_mut(base) {
                region.perms = perms | RegionPerms::COW;
            }
        }
        for request in &requests {
            table
                .swap_pages
                .insert(request.virt.as_u64(), SwapPageState::Loading);
        }
        Ok(SwapInClaim::Batch(SwapInBatch {
            requests,
            map,
            // `should_try_to_free_swap`.
            free: write || only_type.is_some() || perms.contains(RegionPerms::LOCKED),
            unuse: only_type.is_some(),
            ahead,
            owner: crate::swap::SwapInOwner {
                space: self.identity(),
                place,
                for_swapoff: only_type.is_some(),
            },
            _transition: transition,
        }))
    }

    /// What to read into the swap cache beside the swapped-out page at `v`, of the
    /// mapping `vma` (`swapin_readahead`). Nothing if the cache has the page.
    fn swap_readahead(
        &self,
        table: &mut RegionTable,
        v: u64,
        vma: core::ops::Range<u64>,
    ) -> SwapReadahead {
        use crate::swap_cache::{addresses_around, found_in_cache, slots_around};

        let mut ahead = SwapReadahead::default();
        let Some(entry) = crate::swap::swap_entry_at(self.root, VirtAddr::new(v)) else {
            return ahead;
        };
        if crate::swap_cache::is_synchronous(entry.swap_type) {
            return ahead;
        }
        let known = table.swap_readahead.get(&vma.start).copied();
        let mut info = known.unwrap_or(0);
        if !found_in_cache(entry, Some((&mut info, v))) {
            if crate::swap_cache::uses_vma_readahead() {
                let window = addresses_around(&mut info, v, vma.clone());
                for va in window.into_iter().flat_map(|range| range.step_by(4096)) {
                    if va != v && table.swap_pages.get(&va) == Some(&SwapPageState::Swapped) {
                        ahead
                            .entries
                            .extend(crate::swap::swap_entry_at(self.root, VirtAddr::new(va)));
                    }
                }
            } else {
                ahead.slots = slots_around(entry);
                if let Some(window) = &mut ahead.slots {
                    ahead.entries = window.next_chunk(crate::swap::SWAP_BATCH_PAGES_MAX);
                }
            }
        }
        if Some(info) != known && info != 0 {
            // Mappings that are gone leave their words behind.
            if known.is_none() && table.swap_readahead.len() > table.by_base.len() {
                let mut words = core::mem::take(&mut table.swap_readahead);
                words.retain(|&base, _| {
                    (table.containing(base)).is_some_and(|region| region.base.as_u64() == base)
                });
                table.swap_readahead = words;
            }
            table.swap_readahead.insert(vma.start, info);
        }
        ahead
    }

    /// Whether the page at `va` is swapped out, but in memory.
    fn is_in_swap_cache(&self, table: &RegionTable, va: VirtAddr) -> bool {
        table.swap_pages.get(&va.as_u64()) == Some(&SwapPageState::Swapped)
            && crate::swap::swap_entry_at(self.root, va)
                .is_some_and(crate::swap_cache::has_up_to_date)
    }

    /// `swapin_walk_pmd_entry`: have the swapped-out pages of `[base, base + len)` in the
    /// swap cache, because the program will need them soon. Advice: it ends without an
    /// error where there is no memory for more.
    pub fn read_swapped_pages(&self, base: VirtAddr, len: u64) {
        let hi = base.as_u64().saturating_add(len);
        let mut cursor = base.as_u64();
        while cursor < hi {
            // Pages looked at under one hold of the lock.
            const LOOK: usize = 64;
            let mut entries = Vec::with_capacity(LOOK);
            let mut looked = 0;
            {
                let table = self.regions.lock();
                for (&va, state) in table.swap_pages.range(cursor..hi).take(LOOK) {
                    looked += 1;
                    cursor = va + 4096;
                    if *state == SwapPageState::Swapped {
                        entries.extend(crate::swap::swap_entry_at(self.root, VirtAddr::new(va)));
                    }
                }
            }
            let read = crate::swap_cache::read_in(&[], &entries, crate::swap_cache::Beside::Asked);
            if looked < LOOK || read.is_err() {
                return;
            }
        }
    }

    /// The rest of a fault on the swapped-out page at `v`, which `batch` has.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[inline(never)]
    unsafe fn serve_swap_fault(
        &self,
        v: u64,
        mut batch: SwapInBatch<'_>,
        write: bool,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        use crate::swap::SwapError;

        let loaded = self
            .load_swapped_pages(&batch)
            .map_err(|error| match error {
                SwapError::ReclaimPressure(ticket) => AddressSpaceError::ReclaimPressure(ticket),
                // `VM_FAULT_SIGBUS`: the page could not be read.
                SwapError::Io => AddressSpaceError::Bus,
                SwapError::Busy => AddressSpaceError::InSwap,
                _ => AddressSpaceError::OutOfRange,
            })?;
        let more = batch.ahead.slots.take();
        drop(batch);
        // Only a page that had to be read makes the fault a major one, and not those that
        // were read beside it.
        Self::note_fault(fault_task, loaded.major);
        if let Some(mut window) = more {
            loop {
                let chunk = window.next_chunk(crate::swap::SWAP_BATCH_PAGES_MAX);
                let ahead = crate::swap_cache::Beside::Ahead;
                if chunk.is_empty() || crate::swap_cache::read_in(&[], &chunk, ahead).is_err() {
                    break;
                }
            }
        }
        // `do_wp_page` at the end of `do_swap_page`. Whatever stands in the way now, the
        // store meets it again and deals with it.
        let shared = |phys: &PhysAddr| crate::frame::cow::sharers(*phys) > 1;
        if write && loaded.pages.first().is_some_and(shared) {
            let page = VirtAddr::new(v);
            // SAFETY: forwarded caller contract.
            unsafe {
                if self.cow_split_mode(page, false).is_ok() {
                    let _ = self.remap_page(page);
                }
            }
        }
        Ok(())
    }

    /// The swap area the entry at `page` names.
    fn swapped_to(&self, page: VirtAddr) -> Option<u8> {
        crate::swap::swap_entry_at(self.root, page).map(|entry| entry.swap_type)
    }

    /// Read a claimed batch back. On failure its pages are swapped out as
    /// before; so are the last of them when there is no memory for all.
    #[inline(never)]
    fn load_swapped_pages(
        &self,
        batch: &SwapInBatch<'_>,
    ) -> Result<crate::swap::SwappedIn, crate::swap::SwapError> {
        let how = crate::swap::SwapIn {
            map: batch.map,
            free: batch.free,
            ahead: &batch.ahead.entries,
            owner: Some(batch.owner),
        };
        let loaded = crate::swap::swap_in_batch_owned(&batch.requests, how, |frames| {
            let mut table = self.regions.lock();
            for (request, phys) in batch.requests.iter().zip(frames) {
                let va = request.virt.as_u64();
                assert_eq!(
                    table.swap_pages.get(&va),
                    Some(&SwapPageState::Loading),
                    "swap-in ownership transition changed before publish"
                );
                let perms = {
                    let region = table
                        .containing_backing_mut(va)
                        .expect("swap-in region disappeared during transaction");
                    let index = ((va - region.base.as_u64()) >> 12) as usize;
                    assert_eq!(region.phys[index], PhysAddr::new(0));
                    region.store_backing(index, *phys);
                    region.perms
                };
                // Swapped back in: one more resident page (in-place
                // backing write, invisible to the insert/remove
                // accounting primitives).
                table.acct.resident_pages = table.acct.resident_pages.saturating_add(1);
                // Faulted back in and resident again → re-record its rmap.
                // A page without a leaf has one too, as after
                // mprotect(PROT_NONE).
                crate::rmap::add(*phys, self.root, VirtAddr::new(va));
                self.mark_if_locked(perms, *phys, va);
                table.swap_pages.remove(&va);
            }
        });
        let count = loaded.as_ref().map_or(0, |loaded| loaded.pages.len());
        if count == batch.requests.len() {
            return loaded;
        }
        // `unuse_pte`: the area can go all the same. Whoever needs the page gets `SIGBUS`.
        let unreadable = batch.unuse
            && matches!(loaded, Err(crate::swap::SwapError::Io))
            && (batch.requests.first()).is_some_and(|request| crate::swap::poison(request).is_ok());
        let mut table = self.regions.lock();
        for request in &batch.requests {
            let va = request.virt.as_u64();
            if table.swap_pages.get(&va) == Some(&SwapPageState::Loading) {
                table.swap_pages.insert(va, SwapPageState::Swapped);
            }
        }
        if unreadable {
            table.swap_poisoned += 1;
            return Ok(crate::swap::SwappedIn::default());
        }
        loaded
    }

    /// Read one batch of this address space's pages back from the swap area
    /// `swap_type`, for swapoff (Linux `unuse_mm`). `cursor` is where to look
    /// from, and is moved on; start at 0. Returns whether there is more to
    /// look at: `false` once the end was reached. A page that is in transit
    /// is passed over, so the caller repeats the walk until the area has no
    /// slot in use. One that cannot be read is `SIGBUS` for its owner from now on.
    pub fn unuse_swap_area(
        &self,
        swap_type: u8,
        cursor: &mut u64,
    ) -> Result<bool, crate::swap::SwapError> {
        /// Records looked at under one hold of the region lock.
        const SCAN: usize = 256;
        let found = {
            let table = self.regions.lock();
            let mut seen = 0;
            let mut found = None;
            for (&va, state) in table.swap_pages.range(*cursor..).take(SCAN) {
                seen += 1;
                *cursor = va + 4096;
                if *state == SwapPageState::Swapped
                    && self.swapped_to(VirtAddr::new(va)) == Some(swap_type)
                {
                    found = Some(va);
                    break;
                }
            }
            match found {
                Some(va) => va,
                None => return Ok(seen == SCAN),
            }
        };
        match self.claim_swap_in(found, true, false, Some(swap_type)) {
            Ok(SwapInClaim::Batch(batch)) => {
                if let (Some(first), Some(last)) = (batch.requests.first(), batch.requests.last()) {
                    *cursor = last.virt.as_u64() + 4096;
                    let loaded = self.load_swapped_pages(&batch)?;
                    // Go on behind what came back, or behind the one that can't be read.
                    *cursor = first.virt.as_u64() + loaded.pages.len().max(1) as u64 * 4096;
                }
            }
            // The page moved on since the scan, or a VMA operation has the
            // address space.
            Ok(SwapInClaim::Resident | SwapInClaim::Busy) => {}
            // It was marked as a guard, or unmapped, since the scan: whoever
            // did that is about to drop its slot.
            Err(AddressSpaceError::GuardPage | AddressSpaceError::Unmapped) => {}
            // A page whose region the claim refuses cannot be read back
            // through a fault either.
            Err(_) => return Err(crate::swap::SwapError::MapFailed),
        }
        Ok(true)
    }
}

/// Pages claimed to be read back from swap, marked `Loading`.
#[cfg(target_arch = "x86_64")]
struct SwapInBatch<'a> {
    requests: Vec<crate::swap::SwapInRequest>,
    /// Map the pages; clear for `PROT_NONE`.
    map: bool,
    /// Free the slots that nobody else needs.
    free: bool,
    /// For swapoff.
    unuse: bool,
    ahead: SwapReadahead,
    owner: crate::swap::SwapInOwner,
    /// Held until every record is settled again.
    _transition: vma_lock::SwapTransition<'a>,
}

/// What is to be read into the swap cache beside a page.
#[cfg(target_arch = "x86_64")]
#[derive(Default)]
struct SwapReadahead {
    /// With the page.
    entries: Vec<crate::swap::SwapPte>,
    /// After it: the rest of a window of slots.
    slots: Option<crate::swap_cache::SlotWindow>,
}

/// What [`AddressSpace::claim_swap_in`] found.
#[cfg(target_arch = "x86_64")]
enum SwapInClaim<'a> {
    /// The page is not in swap.
    Resident,
    /// The page is in transit, or a VMA operation excludes swap-in for now.
    Busy,
    Batch(SwapInBatch<'a>),
}

/// Pages are never swapped out where the page tables have no swap entries.
#[cfg(not(target_arch = "x86_64"))]
impl AddressSpace {
    /// Nothing to read back.
    pub fn unuse_swap_area(
        &self,
        _swap_type: u8,
        _cursor: &mut u64,
    ) -> Result<bool, crate::swap::SwapError> {
        Ok(false)
    }

    fn is_in_swap_cache(&self, _table: &RegionTable, _va: VirtAddr) -> bool {
        false
    }

    /// Nothing to read.
    pub fn read_swapped_pages(&self, _base: VirtAddr, _len: u64) {}

    fn discard_swap_range(&self, _regions: &mut RegionTable, _lo: u64, _hi: u64) {}

    fn fork_swap_records(&self) -> BTreeMap<u64, SwapPageState> {
        BTreeMap::new()
    }

    unsafe fn copy_swap_leaves(
        &self,
        _regions: &RegionTable,
        _lo: u64,
        _hi: u64,
        _new_lo: u64,
    ) -> Result<(), AddressSpaceError> {
        Ok(())
    }

    fn move_swap_records(&self, _regions: &mut RegionTable, _lo: u64, _hi: u64, _new_lo: u64) {}

    unsafe fn fork_swap_pages_into(
        &self,
        _regions: &RegionTable,
        _child: &AddressSpace,
        _child_regions: &mut RegionTable,
        _records: BTreeMap<u64, SwapPageState>,
    ) -> Result<(), AddressSpaceError> {
        Ok(())
    }
}

/// Entries per `rmap::remove_batch` flush during address-space teardown.
/// Bounds the buffer the tree walk accumulates before retiring a batch of
/// reverse-map owners under one lock per touched shard.
const RETIRE_BATCH_PAGES: usize = 128;

impl Drop for AddressSpace {
    /// Process-exit teardown: log + (eventually) release every
    /// still-mapped region's data frames, free the per-AS page-
    /// table pages, and return the root PML4 (x86_64) / L0
    /// (aarch64) frame to the allocator. Called automatically when
    /// the last `Arc<AddressSpace>` for a retiring user task drops.
    ///
    /// Pre-fix the AS struct dropping was a silent leak — `root`
    /// is a `PhysAddr` (no destructor), so the user-private page
    /// tables + every data frame the task had mapped stayed live
    /// until reboot. Final teardown walks the per-arch user-half tree once,
    /// retiring reverse-map ownership for present base leaves while reclaiming
    /// intermediate tables and the root, then releases authoritative region
    /// backing. Unlike a live `munmap`, it does not clear or look up every
    /// absent child leaf first: no CPU can walk the root.
    ///
    /// Safety: the scheduler's active-mm handoff strongly owns every installed
    /// root. Reaching Drop therefore proves every CPU has switched away. Its
    /// nonzero PCID or ASID is invalidated below before backing or the PCID
    /// can be reused; tag-0 switches flush on root changes.
    /// Kernel-half PML4 entries on x86_64 are never reclaimed.
    fn drop(&mut self) {
        // Retire interval notifiers before any frame is released (Linux
        // mmu_notifier_release). Idempotent after reclaim_unshared_on_exit.
        self.notify_release();
        // Release any deferred-flush quarantine first: its regions own data
        // frames (and detached page tables) that the region-table walk below
        // will never see — without this drain they would leak at every
        // process exit. The tag retirement below already provides
        // the final invalidation ordering the quarantine's own drain also
        // performs.
        self.flush_deferred();
        // Nonzero process tags preserve translations across context switches.
        // Last-Arc ownership proves the root is inactive; retire the complete
        // tag BEFORE any data or table frame can be reused. Releasing
        // the allocator bit here also prevents a second call at the end.
        #[cfg(target_arch = "x86_64")]
        {
            crate::asid_alloc::release_process_context(self.context_tag);
            self.context_tag = crate::asid_alloc::DomainTag::RESERVED;
        }
        #[cfg(target_arch = "aarch64")]
        // SAFETY: last-Arc ownership, as above.
        unsafe {
            crate::aarch64::context::retire(&mut self.context_id);
        }
        {
            // Serialize externally owned aliases only through authoritative
            // leaf retirement and backing release. After both region tables
            // have been drained, last-Arc ownership prevents any new alias
            // from appearing and intermediate page-table reclaim needs no
            // shared-mapping exclusion.
            let _shared_transaction =
                lock_address_space_shared_mapping_transaction(self.identity());
            let huge_regions = core::mem::take(&mut *self.huge_regions.lock());
            for region in huge_regions {
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                for i in 0..region.frames.len() {
                    let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
                    let _ = self.unmap_huge_leaf(va, region.size);
                }
                for frame in region.frames {
                    crate::hugepage::free_hugepage(frame);
                }
            }
            // Take ownership of the region list to avoid borrowing
            // through &mut self below; the list is about to be
            // dropped anyway. Swap in the allocation-free placeholder
            // rather than `mem::take` (which would construct a
            // `RegionTable::default()` — a pre-sized `DemandClaims`
            // allocation — WHILE the `regions` IrqSafeSpinLock masks IRQs,
            // forcing the global allocator onto its magazine-only atomic
            // path; under a concurrent fork/exit storm that magazine
            // drains and the allocation returns null, panicking teardown
            // on an otherwise-healthy kernel with gigabytes free).
            let placeholder = RegionTable::empty_placeholder();
            let mut regions = core::mem::replace(&mut *self.regions.lock(), placeholder);
            self.discard_swap_range(&mut regions, 0, u64::MAX);

            if self.root.as_u64() != 0 {
                // A fork child installs ordinary leaves lazily. Walk only the
                // descriptors that actually exist and retire their rmap owners
                // before any authoritative backing can be reused. Resolve the
                // frame through Region metadata when available: it is the
                // ownership authority even if a failed/partial leaf rewrite
                // left the descriptor lagging behind it. Removing the mapped
                // frame as well makes stale descriptor/rmap state fail closed.
                // Batched rmap retirement (exit_mmap-style): the tree walk
                // visits one present leaf at a time, but retiring each
                // owner's rmap entry under its own shard lock costs a lock
                // acquisition per page. Buffer the retirements and flush
                // them through `rmap::remove_batch`, which locks each
                // touched shard once per flush. The flush threshold bounds
                // the buffer; the remainder is flushed after the walk.
                let mut retire_batch: Vec<(PhysAddr, PhysAddr, VirtAddr)> = Vec::new();
                let mut retire_leaf = |mapped_phys: PhysAddr, va: VirtAddr| {
                    let authoritative = regions.containing(va.as_u64()).and_then(|region| {
                        let index = ((va.as_u64() - region.base.as_u64()) >> 12) as usize;
                        region.phys.get(index).copied()
                    });
                    if let Some(phys) = authoritative.filter(|phys| phys.raw() != 0) {
                        retire_batch.push((phys, self.root, va));
                        if phys != mapped_phys {
                            retire_batch.push((mapped_phys, self.root, va));
                        }
                    } else {
                        retire_batch.push((mapped_phys, self.root, va));
                    }
                    if retire_batch.len() >= RETIRE_BATCH_PAGES {
                        crate::rmap::remove_batch(&retire_batch);
                        retire_batch.clear();
                    }
                };
                #[cfg(target_arch = "x86_64")]
                // SAFETY: last-Arc ownership and PCID retirement are proven in
                // the Drop contract above; backing stays live through every
                // callback and the callback takes no page-table lock.
                unsafe {
                    crate::x86_64::paging::free_user_pml4_tree_with_4kb_leaves(
                        self.root,
                        &mut retire_leaf,
                    );
                }
                #[cfg(target_arch = "aarch64")]
                // SAFETY: the lifetime ASID was retired before entering this
                // transaction; all other conditions match the x86_64 arm.
                unsafe {
                    crate::aarch64::paging::free_user_ttbr0_tree_with_4kb_leaves(
                        self.root,
                        &mut retire_leaf,
                    );
                }
                // Flush the buffered remainder (see above).
                if !retire_batch.is_empty() {
                    crate::rmap::remove_batch(&retire_batch);
                }
            }

            // Some rmap owners have no present descriptor, and the walk above
            // did not see them: a private page whose copy-on-write copy was
            // made but not mapped yet (`cow_split_mode`; Linux `wp_page_copy`
            // does both under one page-table lock), mprotect(PROT_NONE), so
            // mprotect-back can reinstall the same backing, and NUMA hint
            // sampling, so its next access identifies the executing node. An
            // owner left behind would be taken for a mapping of whoever gets
            // the frame next. Nothing tells the first case from a fork leaf
            // that was never installed, so every resident page is looked up,
            // of a SHARED region too, as `unmap_region` does. Most processes
            // end in `exit_mmap` and leave no region for this.
            for region in regions.iter() {
                self.remove_region_rmaps(region);
            }
            for r in regions.iter() {
                // Present and intentionally non-present rmap owners have been
                // retired above. Release every authoritative backing owner.
                self.release_region_frames(r);
            }
        }
        // External VMA owners must outlive leaf invalidation and backing
        // release above, but belong to the address space rather than to any
        // particular PID (CLONE_VM may give several processes the same mm).
        // Call with no VMA/shared-owner lock held so dropping a filesystem
        // object cannot invert either transaction order. `exit_mmap` did this
        // already for an address space whose last user it unmapped completely.
        self.release_owners();
    }
}

// ── In-kernel smokes: FILE_DEMAND routing ──────────────────────────────
//
// The arena's end-to-end tests live where the file is (`bpf/src/arena.rs`,
// `userspace/src/handlers/sys_mmap.rs`). These pin the *routing* — the part
// that lives here and is identical for any demand-pageable file — and they are
// arch-generic on purpose: the leaf install and its invalidation differ per
// architecture, and the syscall-layer tests that would exercise them are
// x86_64-only, so without these the aarch64 arm would ship unrun.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_user_page_pin_lifetime_and_special_mapping_rejection() -> TestResult {
    let base = VirtAddr::new(AddressSpace::USER_FIXED_FLOOR);
    for special in [false, true] {
        let frame = match crate::alloc_frame() {
            Ok(frame) => frame,
            Err(_) => return TestResult::Fail("pin fixture allocation"),
        };
        let phys = frame.start_address();
        // SAFETY: exclusive allocator-owned frame, initialized before mapping.
        unsafe {
            core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x5a, 4096);
        }
        // SAFETY: kernel-test runs after paging initialization; the root stays
        // inactive and the migration rejection below precedes any PTE change.
        let space = match unsafe { AddressSpace::new_for_user() } {
            Ok(space) => space,
            Err(_) => {
                crate::free_frame(frame);
                return TestResult::Fail("pin fixture root");
            }
        };
        let perms = if special {
            RegionPerms::READ | RegionPerms::LOCK_EXEMPT
        } else {
            RegionPerms::READ
        };
        if space
            .map_region(Region {
                base,
                len: 4096,
                perms,
                phys: alloc::vec![phys].into(),
            })
            .is_err()
        {
            crate::free_frame(frame);
            return TestResult::Fail("pin fixture mapping");
        }
        let pin = space.pin_user_page(base);
        if special {
            if pin.is_some() {
                return TestResult::Fail("special mapping was pinnable");
            }
            drop(space);
            continue;
        }
        let Some(pin) = pin else {
            return TestResult::Fail("ordinary RAM pin refused");
        };
        if crate::frame::cow::count(phys) != 2 || !crate::frame::cow::is_pinned(phys) {
            return TestResult::Fail("pin was not independently retained");
        }
        // SAFETY: the inactive root is live. Choose a different valid node
        // index; the pin must reject migration before any target allocation.
        let source_node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
        let target_node = (source_node + 1) % crate::frame::MAX_NUMA_NODES;
        if !matches!(
            // SAFETY: live inactive root; pinned backing is rejected before remap.
            unsafe { space.migrate_page_to_node(base, target_node) },
            Err(AddressSpaceError::Pinned)
        ) {
            return TestResult::Fail("pinned page migration was not refused");
        }
        drop(space);
        let mut bytes = [0u8; 16];
        pin.copy_into(4080, &mut bytes);
        if bytes != [0x5a; 16] || crate::frame::cow::count(phys) != 1 {
            return TestResult::Fail("pin did not survive address-space teardown");
        }
        drop(pin);
        if crate::frame::cow::is_pinned(phys) {
            return TestResult::Fail("pin marker leaked");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_user_page_pin_lifetime_and_special_mapping_rejection
);

/// Chained behind the test hook so a real demand mapping faulting while a test
/// holds the slot is still served.
///
/// **Never the test hook itself.** It was, briefly: the first test's restore
/// was `if let Some(prev)`, which does nothing when nothing had been installed
/// yet, so the test hook stayed in the slot and the second test's install
/// chained it to itself — an unconditional infinite recursion the moment it
/// was asked about an address it did not own. It hung the aarch64 memory run
/// (`qemu-system-aarch64 timed out after 600s`) and would have hung any
/// arch. [`arm_test_file_fault_hook`] is now the only way to set this.
static FILE_FAULT_HOOK_UNDER_TEST: IrqSafeSpinLock<Option<FileFaultHook>> =
    IrqSafeSpinLock::new(None);
/// Page the test hook answers for, and the frame it answers with.
static TEST_FAULT_PAGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TEST_FAULT_FRAME: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TEST_FAULT_CALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Identity supplied to the test fault hook. This makes the hook boundary's
/// target-AS routing observable: a tracer must never resolve a FILE_DEMAND
/// page through the tracer's currently active address space.
static TEST_FAULT_ADDRESS_SPACE_ID: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
/// Error the test hook answers `TEST_FAULT_PAGE` with instead of a frame:
/// 0 = none (serve the frame), 1 = `Bus`, 2 = `NoMemory`.
static TEST_FAULT_ERROR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Address space (raw pointer) whose window the test fault hooks zap
/// mid-fill, modelling a truncate that lands between a fault's claim and
/// its finish — the fill is "parked" while the zap runs. 0 = disarmed.
/// The owning test keeps the address space alive at this address for the
/// whole fault and clears this before dropping it; the hooks run
/// synchronously on the faulting stack, so the pointer is live exactly
/// while it can be dereferenced.
static TEST_ZAP_AS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Window the armed zap strikes: first page and page count.
static TEST_ZAP_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TEST_ZAP_PAGES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Zap outcome latch: 0 = not fired, 4 = firing, 1 = `Retained`,
/// 2 = `RangeRemoved`, 3 = error. Doubles as the fire-once latch — the
/// zap models one truncate landing inside one fill, however many faults
/// the armed hooks go on to serve.
static TEST_ZAP_OUTCOME: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Fire the armed test zap, if any, exactly once. Called by the test
/// fault hooks from inside the fill, after the claim and before the
/// frame is handed back — the one point in the fault lifecycle where a
/// real truncate's zap can land while a claimed page is still unfilled.
fn fire_armed_test_zap() {
    use core::sync::atomic::Ordering;
    let target = TEST_ZAP_AS.load(Ordering::Acquire);
    if target == 0
        || TEST_ZAP_OUTCOME
            .compare_exchange(0, 4, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return;
    }
    let base = TEST_ZAP_BASE.load(Ordering::Acquire);
    let pages = TEST_ZAP_PAGES.load(Ordering::Acquire);
    // SAFETY: `TEST_ZAP_AS` is armed only by a test that keeps the
    // address space alive at this address until after the fault returns
    // (see the static's contract), and this runs synchronously inside
    // that fault.
    let aspace = unsafe { &*(target as *const AddressSpace) };
    // SAFETY: the demand fill runs with no address-space lock and no
    // VMA transaction held (the hook contract), and the fixture runs no
    // concurrent VMA operation against this address space — the call
    // models the transaction-held truncate zap landing mid-fill. The
    // fixture's regions are not SHARED, so no shared-owner transaction
    // is owed.
    let outcome = unsafe {
        aspace.zap_mapping_range_locked_for_syscall_with_shared(
            VirtAddr::new(base),
            pages.saturating_mul(4096),
            false,
        )
    };
    TEST_ZAP_OUTCOME.store(
        match outcome {
            Ok(ZapOutcome::Retained) => 1,
            Ok(ZapOutcome::RangeRemoved) => 2,
            Err(_) => 3,
        },
        Ordering::Release,
    );
}

/// What the test hook's refused allocation asked for, on no real node.
const TEST_FAULT_TICKET: crate::reclaim::ReclaimTicket = crate::reclaim::ReclaimTicket {
    node: crate::frame::MAX_NUMA_NODES - 1,
    sequence: 77,
    memcg: false,
    constraint: crate::reclaim::Constraint::None,
};

fn test_file_fault_hook(address_space_id: u64, vaddr: u64) -> Result<u64, FileFaultError> {
    use core::sync::atomic::Ordering;
    let page = TEST_FAULT_PAGE.load(Ordering::Relaxed);
    if page != 0 && vaddr == page {
        TEST_FAULT_CALLS.fetch_add(1, Ordering::Relaxed);
        TEST_FAULT_ADDRESS_SPACE_ID.store(address_space_id, Ordering::Relaxed);
        match TEST_FAULT_ERROR.load(Ordering::Relaxed) {
            1 => return Err(FileFaultError::Bus),
            2 => return Err(FileFaultError::NoMemory(None)),
            3 => return Err(FileFaultError::NoMemory(Some(TEST_FAULT_TICKET))),
            _ => {}
        }
        // A truncate landing mid-fill strikes here: after this fault's
        // claim, before its finish sees the frame.
        fire_armed_test_zap();
        return Ok(TEST_FAULT_FRAME.load(Ordering::Relaxed));
    }
    let chained = *FILE_FAULT_HOOK_UNDER_TEST.lock();
    chained.map_or(Err(FileFaultError::NoOwner), |h| h(address_space_id, vaddr))
}

/// Put the test hook in front of whatever is installed, chaining to it.
///
/// The chain is only updated when the displaced hook is *not* the test hook,
/// which is what keeps the recursion above impossible however many times this
/// is called and whatever the syscall layer installed in between. Nothing
/// restores the previous hook: with `TEST_FAULT_PAGE` back at zero the test
/// hook is a pure delegate, and `sys_mmap` reinstalls the real hook on every
/// path that can create a region needing it — so leaving it in front is inert,
/// while a restore has to get an `Option` right in a teardown that also runs on
/// the failure paths.
fn arm_test_file_fault_hook() {
    if let Some(displaced) = install_file_fault_hook(test_file_fault_hook) {
        if !core::ptr::fn_addr_eq(displaced, test_file_fault_hook as FileFaultHook) {
            *FILE_FAULT_HOOK_UNDER_TEST.lock() = Some(displaced);
        }
    }
}

/// Batch twin of [`FILE_FAULT_HOOK_UNDER_TEST`]: whatever
/// [`install_file_batch_fault_hook`] displaced when the test hook was
/// armed. Same discipline as the single hook — never restored, the
/// test hook stays in front as a pure delegate once disarmed.
static FILE_BATCH_FAULT_HOOK_UNDER_TEST: IrqSafeSpinLock<Option<FileBatchFaultHook>> =
    IrqSafeSpinLock::new(None);
/// First page of the run the test batch hook serves, and the frames it
/// serves there (one per page, at most 8).
static TEST_BATCH_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TEST_BATCH_FRAMES: IrqSafeSpinLock<[u64; 8]> = IrqSafeSpinLock::new([0; 8]);
/// Page inside the served run whose slot the hook leaves zero (a
/// per-page refusal); 0 = refuse nothing.
static TEST_BATCH_FAIL_PAGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TEST_BATCH_CALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn test_file_batch_fault_hook(address_space_id: u64, first_vaddr: u64, out: &mut [u64]) {
    use core::sync::atomic::Ordering;
    let base = TEST_BATCH_BASE.load(Ordering::Relaxed);
    if base != 0 && first_vaddr >= base && first_vaddr < base + 8 * 4096 {
        TEST_BATCH_CALLS.fetch_add(1, Ordering::Relaxed);
        // As in the single-page hook: an armed zap lands after the
        // batch's claims and before any of its finishes.
        fire_armed_test_zap();
        let frames = *TEST_BATCH_FRAMES.lock();
        let fail = TEST_BATCH_FAIL_PAGE.load(Ordering::Relaxed);
        for (index, slot) in out.iter_mut().enumerate() {
            let va = first_vaddr + (index as u64) * 4096;
            let frame_index = ((va - base) / 4096) as usize;
            if va != fail && frame_index < frames.len() && frames[frame_index] != 0 {
                *slot = frames[frame_index];
            }
        }
        return;
    }
    let chained = *FILE_BATCH_FAULT_HOOK_UNDER_TEST.lock();
    if let Some(hook) = chained {
        hook(address_space_id, first_vaddr, out);
    }
}

/// Put the test batch hook in front of whatever is installed, chaining
/// to it — the same self-chaining guard as [`arm_test_file_fault_hook`].
fn arm_test_file_batch_fault_hook() {
    if let Some(displaced) = install_file_batch_fault_hook(test_file_batch_fault_hook) {
        if !core::ptr::fn_addr_eq(displaced, test_file_batch_fault_hook as FileBatchFaultHook) {
            *FILE_BATCH_FAULT_HOOK_UNDER_TEST.lock() = Some(displaced);
        }
    }
}

/// Does `v` have a leaf translation in `a`? Per-arch because the walkers are.
fn translate_is_mapped(a: &AddressSpace, v: VirtAddr) -> bool {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `a.root` is a valid user root; `translate` only reads the tables
    // through the identity map.
    unsafe {
        crate::x86_64::paging::translate(a.root, v).is_some()
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: same.
    unsafe {
        crate::aarch64::paging::translate(a.root, v).is_some()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (a, v);
        true
    }
}

/// Like [`translate_is_mapped`], but returns the leaf's frame when present.
fn translate_leaf(a: &AddressSpace, v: VirtAddr) -> Option<PhysAddr> {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: as in `translate_is_mapped`.
    unsafe {
        crate::x86_64::paging::translate(a.root, v)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as in `translate_is_mapped`.
    unsafe {
        crate::aarch64::paging::translate(a.root, v)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (a, v);
        None
    }
}

/// Install one leaf out of band, the way a peer CPU would: a test-only
/// injection for the batched publish collision case. The frame stays
/// owned by the caller — it has no region slot and no rmap entry — so
/// the caller frees it after teardown.
fn install_test_leaf(
    a: &AddressSpace,
    v: VirtAddr,
    phys: PhysAddr,
    perms: RegionPerms,
) -> Result<(), AddressSpaceError> {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `a.root` is a valid user root; `map_4kb` only writes the
    // leaf the caller owns the frame for.
    unsafe {
        crate::x86_64::paging::map_4kb(
            a.root,
            v,
            phys,
            user_leaf_flags(perms, user_page_writable(perms, phys), phys),
        )
        .map_err(demand_map_error)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: same.
    unsafe {
        crate::aarch64::paging::map_4kb(
            a.root,
            v,
            phys,
            user_leaf_flags(perms, user_page_writable(perms, phys), phys),
        )
        .map_err(demand_map_error)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (a, v, phys, perms);
        Ok(())
    }
}

/// The maintained mm-counters ([`RegionAcct`]) are exact across inserts,
/// detach-mutate-reinsert topology changes, permission rewrites, backing-slot
/// publication, and removal — verified against a full-walk recount at every
/// step. This is the correctness boundary that lets /proc renders and RLIMIT
/// admission read O(1) counters instead of walking a fragmented table.
fn smoke_memory_region_accounting_caches_track_mutation() -> TestResult {
    let mut table = RegionTable::new();
    let base = 0x0000_0080_1000_0000u64;
    let stack_perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT;
    let consistent = |table: &RegionTable| table.debug_recount_acct() == table.acct;
    assert!(table
        .insert(Region {
            base: VirtAddr::new(base),
            len: 0x1000,
            perms: stack_perms,
            phys: alloc::vec![PhysAddr::new(0)].into(),
        })
        .expect("cache test RegionIndex reservation")
        .is_none());
    if table.mapped_bytes() != 0x1000 {
        return TestResult::Fail("initial VMA accounting is wrong");
    }
    if table.acct.resident_pages != 0 || !consistent(&table) {
        return TestResult::Fail("lazy insert accounted resident pages");
    }

    // Backing-slot publication (the demand-fault shape): the flat counters
    // are untouched; resident accounting is the fault
    // path's job (`finish_demand_page` — exercised at the AddressSpace layer).
    let region = table
        .containing_backing_mut(base)
        .expect("cache test backing region");
    region
        .reserve_backing_slot(0)
        .expect("cache test backing reservation");
    region.store_backing(0, PhysAddr::new(0x4000));
    table.acct.resident_pages += 1; // what finish_demand_page does
    if !consistent(&table) {
        return TestResult::Fail("backing-only mutation broke topology accounting");
    }

    // Topology mutation follows the detach-mutate-reinsert contract; the
    // primitives carry the counters.
    let mut grown = table.remove(base).expect("cache test stack region");
    grown.len = 0x2000;
    assert!(table
        .insert(grown)
        .expect("cache test regrow reservation")
        .is_none());
    if table.mapped_bytes() != 0x2000 || table.acct.resident_pages != 1 || !consistent(&table) {
        return TestResult::Fail("VMA length mutation retained stale accounting");
    }
    assert!(table
        .insert(Region {
            base: VirtAddr::new(base + 0x2000),
            len: 0x1000,
            perms: stack_perms,
            phys: alloc::vec![PhysAddr::new(0)].into(),
        })
        .expect("cache test successor reservation")
        .is_none());
    if table.mapped_bytes() != 0x3000 {
        return TestResult::Fail("VMA insertion retained stale accounting");
    }
    if table.acct.wnx_bytes != 0x3000 || !consistent(&table) {
        return TestResult::Fail("writable-nonexec accounting is wrong after inserts");
    }

    let mut successor = table.remove(base + 0x2000).expect("cache test successor");
    successor.perms = RegionPerms::READ;
    assert!(table
        .insert(successor)
        .expect("cache test reperm reservation")
        .is_none());
    if table.acct.wnx_bytes != 0x2000 || !consistent(&table) {
        return TestResult::Fail("permission mutation retained stale wnx accounting");
    }
    let _ = table.remove(base + 0x2000);
    if table.mapped_bytes() == 0x2000 && consistent(&table) {
        TestResult::Pass
    } else {
        TestResult::Fail("VMA removal retained stale mapped-byte accounting")
    }
}
kernel_test_in!(
    "memory",
    smoke_memory_region_accounting_caches_track_mutation
);

fn smoke_memory_proc_metadata_and_statm_accounting() -> TestResult {
    let space = AddressSpace::empty();
    let base = 0x0000_0082_0000_0000;
    let cases = [
        // Private RWX is data; a read-only stack still counts as stack.
        (
            RegionPerms::READ | RegionPerms::WRITE | RegionPerms::EXEC | RegionPerms::COW,
            0,
        ),
        (RegionPerms::READ | RegionPerms::STACK_SEGMENT, 0),
        (
            RegionPerms::READ | RegionPerms::SHARED | RegionPerms::FILE_DEMAND,
            1,
        ),
        // Device PFNs/vDSO are not file/shmem RSS; pinnable file RAM is.
        (
            RegionPerms::READ | RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT,
            0,
        ),
        (
            RegionPerms::READ
                | RegionPerms::SHARED
                | RegionPerms::LOCK_EXEMPT
                | RegionPerms::PINNABLE_RAM,
            1,
        ),
    ];
    // Only the RegionTable owns these synthetic slot values. Remove them
    // before dropping the AS: no frame ownership or page table is fabricated.
    {
        let mut table = space.regions.lock();
        for (i, &(perms, _)) in cases.iter().enumerate() {
            table
                .insert(Region {
                    base: VirtAddr::new(base + i as u64 * 0x10000),
                    len: 0x4000,
                    perms,
                    phys: alloc::vec![PhysAddr::new(0x4000), PhysAddr::new(0)].into(),
                })
                .expect("proc accounting fixture insertion");
        }
    }
    let metadata = space.regions_metadata_snapshot();
    let stats = space.memory_stats();
    let mut table = space.regions.lock();
    let initial_correct = metadata.len() == 5
        && metadata
            .iter()
            .zip(cases)
            .enumerate()
            .all(|(i, (r, (perms, _)))| {
                r.base.as_u64() == base + i as u64 * 0x10000 && r.len == 0x4000 && r.perms == perms
            })
        && stats.resident_pages == 5
        && stats.shared_resident_pages == 2
        && stats.data_stack_bytes == 0x8000;
    let mut removals_correct = true;
    let mut shared = 2;
    for (i, &(_, contribution)) in cases.iter().enumerate() {
        table.remove(base + i as u64 * 0x10000);
        shared -= contribution;
        removals_correct &=
            table.acct.shared_resident_pages == shared && table.acct == table.debug_recount_acct();
    }
    let emptied = RegionAcct {
        peak_resident_pages: 5,
        peak_mapped_bytes: 5 * 0x4000,
        ..RegionAcct::default()
    };
    if initial_correct && removals_correct && table.acct == emptied {
        TestResult::Pass
    } else {
        TestResult::Fail("proc metadata or file/shmem/data counters diverged")
    }
}
kernel_test_in!("memory", smoke_memory_proc_metadata_and_statm_accounting);

/// LOCKED-flag accounting: `locked_bytes` tracks `set_region_flag_range`
/// splits (drain + reinsert) and the in-place mlockall/munlockall sweeps,
/// verified against a full recount.
fn smoke_memory_region_locked_bytes_accounting() -> TestResult {
    let space = AddressSpace::empty();
    let base = 0x0000_0080_2000_0000u64;
    // Three pages, all lazy — the mlock metadata paths don't need backing.
    if space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: 0x3000,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: alloc::vec![PhysAddr::new(0); 3].into(),
        })
        .is_err()
    {
        return TestResult::Fail("mapping the lock test region failed");
    }
    // Lock the middle page: the split must move exactly one page into
    // locked_vm.
    if space
        .mlock_range_onfault(VirtAddr::new(base + 0x1000), 0x1000)
        .is_err()
    {
        return TestResult::Fail("mlock_range_onfault failed");
    }
    {
        let regions = space.regions.lock();
        if regions.locked_bytes() != 0x1000 || regions.debug_recount_acct() != regions.acct {
            return TestResult::Fail("mlock split miscounted locked_vm");
        }
    }
    if space.memory_stats().locked_bytes != 0x1000 {
        return TestResult::Fail("memory_stats does not surface locked_vm");
    }
    if space.munlock_range(VirtAddr::new(base), 0x3000).is_err() {
        return TestResult::Fail("munlock_range failed");
    }
    {
        let regions = space.regions.lock();
        if regions.locked_bytes() != 0 || regions.debug_recount_acct() != regions.acct {
            return TestResult::Fail("munlock retained stale locked_vm");
        }
    }
    // munlock_all's whole-table sweep resets the counter exactly.
    if space
        .mlock_range_onfault(VirtAddr::new(base), 0x3000)
        .is_err()
    {
        return TestResult::Fail("re-lock for munlock_all failed");
    }
    if space.munlock_all().is_err() {
        return TestResult::Fail("munlock_all failed");
    }
    let regions = space.regions.lock();
    if regions.locked_bytes() == 0 && regions.debug_recount_acct() == regions.acct {
        TestResult::Pass
    } else {
        TestResult::Fail("munlock_all retained stale locked_vm")
    }
}
kernel_test_in!("memory", smoke_memory_region_locked_bytes_accounting);

fn smoke_memory_numa_candidate_seeks_from_cursor() -> TestResult {
    let mut table = RegionTable::new();
    let mut add = |base: u64, perms: RegionPerms, phys: Vec<PhysAddr>| {
        assert!(table
            .insert(Region {
                base: VirtAddr::new(base),
                len: phys.len() as u64 * 4096,
                perms,
                phys: phys.into(),
            })
            .expect("test RegionIndex reservation")
            .is_none());
    };
    add(
        0x1000,
        RegionPerms::READ | RegionPerms::WRITE,
        alloc::vec![
            PhysAddr::new(0),
            PhysAddr::new(0x20_000),
            PhysAddr::new(0x21_000)
        ],
    );
    add(0x5000, RegionPerms(0), alloc::vec![PhysAddr::new(0x22_000)]);
    add(
        0x7000,
        RegionPerms::READ | RegionPerms::LOCKED,
        alloc::vec![PhysAddr::new(0x23_000)],
    );
    add(0x8000, RegionPerms::READ, alloc::vec![PhysAddr::new(0)]);
    add(
        0xA000,
        RegionPerms::READ,
        alloc::vec![PhysAddr::new(0), PhysAddr::new(0x24_000)],
    );

    if table.next_numa_hint_candidate(0) != Some(VirtAddr::new(0x2000)) {
        return TestResult::Fail("NUMA cursor did not seek to first resident page");
    }
    if table.next_numa_hint_candidate(0x3000) != Some(VirtAddr::new(0x3000)) {
        return TestResult::Fail("NUMA cursor skipped resident page at cursor");
    }
    if table.next_numa_hint_candidate(0x4000) != Some(VirtAddr::new(0xB000)) {
        return TestResult::Fail("NUMA cursor did not skip holes and ineligible VMAs");
    }
    if table.next_numa_hint_candidate(0xC000).is_some() {
        return TestResult::Fail("NUMA cursor wrapped instead of reporting end of tree");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_numa_candidate_seeks_from_cursor);

/// Merge-eligible private-anonymous region for the coalescing smokes below.
/// `phys` may be any materialized prefix of `pages`: shorter than `pages`
/// (sparse), empty (fully lazy), or exactly `pages` (fully materialized).
fn merge_test_region(base: u64, pages: u64, phys: Vec<PhysAddr>) -> Region {
    Region {
        base: VirtAddr::new(base),
        len: pages * 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
        phys: phys.into(),
    }
}

/// Every resident frame paired with the virtual page that reaches it, in
/// ascending virtual order. Missing-tail and explicit-zero prefix slots are
/// demand-zero, not frames, so they carry no placement to preserve.
fn resident_frame_placement(table: &RegionTable) -> Vec<(u64, u64)> {
    let mut placement = Vec::new();
    for region in table.iter() {
        for (index, phys) in region.phys.indexed() {
            if phys.raw() != 0 {
                placement.push((phys.raw(), region.base.as_u64() + index as u64 * 4096));
            }
        }
    }
    placement
}

/// Insert `regions`, coalesce around `merge_base`, and require every resident
/// frame to still be reachable at its pre-merge virtual page. Placement
/// preservation is the coalescing invariant: `phys` is a positional prefix,
/// so a merge that concatenates prefixes without padding a short destination
/// would silently retarget the source's frames.
fn coalesce_preserving_placement(
    regions: Vec<Region>,
    merge_base: u64,
) -> Result<RegionTable, &'static str> {
    let mut table = RegionTable::new();
    for region in regions {
        if table
            .insert(region)
            .expect("merge test RegionIndex reservation")
            .is_some()
        {
            return Err("merge test regions share a base");
        }
    }
    let before = resident_frame_placement(&table);
    table.coalesce_anonymous_around(merge_base);
    if resident_frame_placement(&table) != before {
        return Err("coalescing moved a resident frame to a different virtual page");
    }
    Ok(table)
}

/// `(region count, len, raw phys prefix)` of the region at `base`.
/// Every region in the table as `(base, len, phys)`, in ascending base order.
///
/// `merged_shape` reports only the region at one base, which is enough when the
/// expected outcome is a single merged region. A DECLINED merge has to pin both
/// participants: a partial mutation that resized the neighbour while leaving the
/// region count alone would otherwise pass.
fn table_shape(table: &RegionTable) -> Vec<(u64, u64, Vec<u64>)> {
    let mut shape: Vec<(u64, u64, Vec<u64>)> = table
        .iter()
        .map(|region| {
            (
                region.base.as_u64(),
                region.len,
                region.phys.iter().map(|p| p.raw()).collect(),
            )
        })
        .collect();
    shape.sort_unstable_by_key(|entry| entry.0);
    shape
}

fn merged_shape(table: &RegionTable, base: u64) -> Option<(usize, u64, Vec<u64>)> {
    let count = table.iter().count();
    table.get(base).map(|region| {
        (
            count,
            region.len,
            region.phys.iter().map(|p| p.raw()).collect(),
        )
    })
}

/// `coalesce_anonymous_around` declines when the SUCCESSOR is sparse.
///
/// A sparse neighbour's `phys` is a materialized prefix shorter than its page
/// count, and absorbing one makes every later fault and punch in the combined
/// region pay for the whole merged span — the malloc-scaling collapse the
/// guard exists to prevent. Each of the three tests below pins one of the
/// positions the guard inspects, so narrowing it re-breaks a test rather than
/// only a benchmark.
fn smoke_memory_anon_merge_skips_sparse_successor() -> TestResult {
    let base = 0x0000_0081_0000_0000u64;
    let table = match coalesce_preserving_placement(
        alloc::vec![
            merge_test_region(
                base,
                2,
                alloc::vec![PhysAddr::new(0x41_000), PhysAddr::new(0x42_000)],
            ),
            // 3 pages, 1 materialized entry — sparse.
            merge_test_region(base + 0x2000, 3, alloc::vec![PhysAddr::new(0x43_000)]),
        ],
        base + 0x2000,
    ) {
        Ok(table) => table,
        Err(reason) => return TestResult::Fail(reason),
    };
    if table_shape(&table)
        != alloc::vec![
            (base, 2 * 4096, alloc::vec![0x41_000, 0x42_000]),
            (base + 0x2000, 3 * 4096, alloc::vec![0x43_000]),
        ]
    {
        return TestResult::Fail("a sparse successor was absorbed into the destination");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_anon_merge_skips_sparse_successor);

/// Same rule with the sparse region as the CURRENT (just-inserted) one, and a
/// fully materialized successor that would otherwise be absorbed.
fn smoke_memory_anon_merge_skips_sparse_current() -> TestResult {
    let base = 0x0000_0081_0300_0000u64;
    let table = match coalesce_preserving_placement(
        alloc::vec![
            // 2 pages, 1 materialized entry — sparse.
            merge_test_region(base, 2, alloc::vec![PhysAddr::new(0x48_000)]),
            merge_test_region(
                base + 0x2000,
                2,
                alloc::vec![PhysAddr::new(0x49_000), PhysAddr::new(0x4A_000)],
            ),
        ],
        base,
    ) {
        Ok(table) => table,
        Err(reason) => return TestResult::Fail(reason),
    };
    if table_shape(&table)
        != alloc::vec![
            (base, 2 * 4096, alloc::vec![0x48_000]),
            (base + 0x2000, 2 * 4096, alloc::vec![0x49_000, 0x4A_000]),
        ]
    {
        return TestResult::Fail("a sparse current region absorbed its successor");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_anon_merge_skips_sparse_current);

/// Same rule in the PREDECESSOR direction: a dense insert must not be folded
/// backwards into a sparse predecessor.
fn smoke_memory_anon_merge_skips_sparse_predecessor() -> TestResult {
    let base = 0x0000_0081_0400_0000u64;
    let table = match coalesce_preserving_placement(
        alloc::vec![
            // 2 pages, empty prefix — fully lazy, therefore sparse.
            merge_test_region(base, 2, Vec::new()),
            merge_test_region(base + 0x2000, 1, alloc::vec![PhysAddr::new(0x4B_000)]),
        ],
        base + 0x2000,
    ) {
        Ok(table) => table,
        Err(reason) => return TestResult::Fail(reason),
    };
    if table_shape(&table)
        != alloc::vec![
            (base, 2 * 4096, Vec::new()),
            (base + 0x2000, 4096, alloc::vec![0x4B_000]),
        ]
    {
        return TestResult::Fail("a dense insert was folded into its sparse predecessor");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_anon_merge_skips_sparse_predecessor);

/// The win the guard deliberately keeps: neighbours whose prefixes are FULLY
/// materialized still coalesce, so the region count stays low for touched
/// mappings. Without this, narrowing `coalesce_anonymous_around` to "never
/// merge" would pass every test above.
fn smoke_memory_anon_merge_joins_dense_neighbours() -> TestResult {
    let base = 0x0000_0081_0500_0000u64;
    let table = match coalesce_preserving_placement(
        alloc::vec![
            merge_test_region(
                base,
                2,
                alloc::vec![PhysAddr::new(0x51_000), PhysAddr::new(0x52_000)],
            ),
            merge_test_region(
                base + 0x2000,
                2,
                alloc::vec![PhysAddr::new(0x53_000), PhysAddr::new(0x54_000)],
            ),
        ],
        base + 0x2000,
    ) {
        Ok(table) => table,
        Err(reason) => return TestResult::Fail(reason),
    };
    if merged_shape(&table, base)
        != Some((
            1,
            4 * 4096,
            alloc::vec![0x51_000, 0x52_000, 0x53_000, 0x54_000],
        ))
    {
        return TestResult::Fail("fully materialized neighbours no longer coalesce");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_anon_merge_joins_dense_neighbours);

/// Demand ownership is page-scoped, and removing/replacing a VMA cancels an
/// outstanding ticket before its slow path can publish into the new mapping.
fn smoke_memory_demand_tickets_are_page_scoped() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0000_0000u64;
    let lazy_region = || Region {
        base: VirtAddr::new(base),
        len: 0x2000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0); 2].into(),
    };
    if a.map_region(lazy_region()).is_err() {
        return TestResult::Fail("failed to install lazy ticket-test region");
    }

    let first = match a.claim_demand_page(base, |_, _| Err(AddressSpaceError::NotImplemented)) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("first page did not grant a demand ticket"),
    };
    if a.claim_demand_page(base, |_, _| Ok(())) != Ok(DemandPageClaim::InProgress(first)) {
        return TestResult::Fail("same page admitted two demand owners");
    }
    let second = match a.claim_demand_page(base + 0x1000, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("unrelated page was serialized behind first page"),
    };
    if first == second {
        return TestResult::Fail("different pages received the same live demand ticket");
    }

    if a.unmap_region(VirtAddr::new(base)).is_err() || a.map_region(lazy_region()).is_err() {
        return TestResult::Fail("failed to replace ticket-test region");
    }
    let cancelled_phys = PhysAddr::new(0x1000);
    if crate::rmap::try_prepare_owner_slots(cancelled_phys, 1).is_err() {
        return TestResult::Fail("failed to prepare cancelled demand-rmap owner slot");
    }
    let published = a.finish_demand_page(base, first, cancelled_phys, |_, _| Ok(()));
    crate::rmap::release_reserved_owner_slots(cancelled_phys, 1);
    let replacement_stayed_lazy = a
        .lookup(VirtAddr::new(base))
        .is_some_and(|region| region.phys[0].raw() == 0);
    a.cancel_demand_page(base + 0x1000, second);

    if published != Ok(false) {
        TestResult::Fail("cancelled ticket published into a replacement VMA")
    } else if !replacement_stayed_lazy {
        TestResult::Fail("cancelled ticket changed replacement backing")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("memory", smoke_memory_demand_tickets_are_page_scoped);

/// Reclaim may take a page between a fault's look at its swap state and its
/// demand claim. The claim must not then treat the page as a new one, or
/// repair its leaf: either would overwrite the swap entry.
fn smoke_memory_demand_claim_leaves_swap_entries() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0008_0000u64;
    let lazy = Region {
        base: VirtAddr::new(base),
        len: 0x2000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0); 2].into(),
    };
    if a.map_region(lazy).is_err() {
        return TestResult::Fail("failed to install the lazy region");
    }
    for state in [SwapPageState::Swapped, SwapPageState::Loading] {
        // Metadata only, and taken out again below: there is no slot to free.
        a.regions.lock().swap_pages.insert(base, state);
        let claim = a.claim_demand_page(base, |_, _| Err(AddressSpaceError::NotImplemented));
        a.regions.lock().swap_pages.remove(&base);
        if claim != Ok(DemandPageClaim::InSwap) {
            return TestResult::Fail("a page in swap was claimed as a new one");
        }
    }
    match a.claim_demand_page(base, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => {
            a.cancel_demand_page(base, ticket);
            TestResult::Pass
        }
        _ => TestResult::Fail("a page that is not in swap was refused"),
    }
}
kernel_test_in!("memory", smoke_memory_demand_claim_leaves_swap_entries);

/// A leaf-install failure must not publish backing metadata or consume the
/// page's ability to be claimed again. The fault path still owns and releases
/// the rejected frame.
fn smoke_memory_demand_install_error_stays_lazy() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0010_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(base),
        len: 0x1000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0)].into(),
    })
    .is_err()
    {
        return TestResult::Fail("failed to install demand-error test region");
    }
    let first = match a.claim_demand_page(base, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("failed to claim demand-error page"),
    };
    let rejected_phys = PhysAddr::new(0x31_000);
    if crate::rmap::try_prepare_owner_slots(rejected_phys, 1).is_err() {
        return TestResult::Fail("failed to prepare rejected demand-rmap owner slot");
    }
    if a.finish_demand_page(base, first, rejected_phys, |_, _| {
        Err(AddressSpaceError::NotImplemented)
    }) != Err(AddressSpaceError::NotImplemented)
    {
        crate::rmap::release_reserved_owner_slots(rejected_phys, 1);
        return TestResult::Fail("leaf-install error was not preserved");
    }
    crate::rmap::release_reserved_owner_slots(rejected_phys, 1);
    if a.lookup(VirtAddr::new(base))
        .is_none_or(|region| region.phys[0].raw() != 0)
    {
        return TestResult::Fail("failed leaf install published backing metadata");
    }
    let second = match a.claim_demand_page(base, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("failed leaf install stranded the demand ticket"),
    };
    a.cancel_demand_page(base, second);
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_demand_install_error_stays_lazy);

/// Successful demand publication records reverse ownership before the region
/// lock is released, on the architecture-independent transaction path.
fn smoke_memory_demand_publish_registers_rmap() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0020_0000u64;
    let phys = PhysAddr::new(0x32_000);
    if a.map_region(Region {
        base: VirtAddr::new(base),
        len: 0x1000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0)].into(),
    })
    .is_err()
    {
        return TestResult::Fail("failed to install demand-rmap test region");
    }
    let ticket = match a.claim_demand_page(base, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("failed to claim demand-rmap page"),
    };
    if crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
        return TestResult::Fail("failed to prepare demand-rmap owner slot");
    }
    if a.finish_demand_page(base, ticket, phys, |_, _| Ok(())) != Ok(true) {
        crate::rmap::release_reserved_owner_slots(phys, 1);
        return TestResult::Fail("failed to publish demand-rmap page");
    }
    let recorded = crate::rmap::owner_count(phys) == 1;
    crate::rmap::remove(phys, a.root, VirtAddr::new(base));
    // `phys` is a synthetic test address, not allocator-owned backing.
    core::mem::forget(a);
    if recorded {
        TestResult::Pass
    } else {
        TestResult::Fail("demand publication returned before rmap registration")
    }
}
kernel_test_in!("memory", smoke_memory_demand_publish_registers_rmap);

/// Releasing a region that never carried the COW provenance bit must still
/// respect a frame's COW refcount: a frame can be shared (refcount > 1) in a
/// non-COW region, and freeing it outright — the old `free_unique_phys_batch`
/// fast path — returned a frame a co-owner still mapped straight to the buddy,
/// a cross-owner double-free and use-after-free. `release_region_frames` must
/// DECREMENT and withhold the still-shared frame instead. (Linux `zap_pte_range`
/// always `folio_put`s; it never bypasses the refcount.)
fn smoke_memory_release_non_cow_region_withholds_shared_frame() -> TestResult {
    let frame = match crate::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Skip("no frame for shared-release smoke"),
    };
    let phys = frame.start_address();
    // Fresh frame: implicit sole owner, unregistered (count 0). Share it with a
    // second (synthetic) owner so it MUST survive this region's teardown.
    crate::frame::cow::inc_ref(phys); // implicit 1 -> 2 (this region + co-owner)
    if crate::frame::cow::count(phys) != 2 {
        crate::frame::free_frame(frame);
        return TestResult::Fail("inc_ref did not promote the frame to shared (count 2)");
    }
    // A private region WITHOUT the COW bit that nonetheless backs the shared
    // frame — the exact shape release_region_frames used to free outright.
    let region = Region {
        base: VirtAddr::new(0x0000_0080_00A0_0000),
        len: 0x1000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![phys].into(),
    };
    let a = AddressSpace::empty();
    a.release_region_frames(&region);
    // Correct: the shared frame was DECREMENTED (2 -> 1) and WITHHELD from the
    // buddy — the co-owner still holds it (count stays registered at 1). The old
    // fast path left the entry at 2 and returned the still-shared frame to the
    // allocator outright.
    let after = crate::frame::cow::count(phys);
    core::mem::forget(a);
    if after != 1 {
        // Buggy path leaves count == 2 (freed outright, refcount untouched). Do
        // NOT free again here — it is already (wrongly) on the free list.
        return TestResult::Fail("release of a non-COW region did not decrement a shared frame");
    }
    // Surviving owner drops its reference: this final decrement (1 -> 0) frees it.
    crate::frame::free_frame(frame);
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_release_non_cow_region_withholds_shared_frame
);

/// The inline table is a performance fast path, not a correctness capacity.
/// One claim beyond it must enter overflow, dedupe normally, and be cancelled
/// with the rest when its VMA is removed.
fn smoke_memory_demand_claim_inline_overflow_is_lossless() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0030_0000u64;
    let inline = a.regions.lock().demand_pages.inline.len();
    let pages = inline + 1;
    if a.map_region(Region {
        base: VirtAddr::new(base),
        len: pages as u64 * 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0); pages].into(),
    })
    .is_err()
    {
        return TestResult::Fail("failed to install demand-overflow test region");
    }
    for page in 0..pages {
        let vaddr = base + page as u64 * 4096;
        if !matches!(
            a.claim_demand_page(vaddr, |_, _| Ok(())),
            Ok(DemandPageClaim::Owner { .. })
        ) {
            return TestResult::Fail("demand claim capacity serialized a distinct page");
        }
    }
    {
        let regions = a.regions.lock();
        if regions.demand_pages.inline.len() != inline
            || regions.demand_pages.len != inline
            || regions.demand_pages.overflow.len() != 1
        {
            return TestResult::Fail("demand claim did not use bounded inline overflow");
        }
    }
    let overflow_va = base + inline as u64 * 4096;
    if !matches!(
        a.claim_demand_page(overflow_va, |_, _| Ok(())),
        Ok(DemandPageClaim::InProgress(_))
    ) {
        return TestResult::Fail("overflow claim did not dedupe the same page");
    }
    if a.unmap_region(VirtAddr::new(base)).is_err() {
        return TestResult::Fail("failed to remove demand-overflow VMA");
    }
    let regions = a.regions.lock();
    if regions.demand_pages.len == 0 && regions.demand_pages.overflow.is_empty() {
        TestResult::Pass
    } else {
        TestResult::Fail("VMA removal left inline or overflow demand claims")
    }
}
kernel_test_in!(
    "memory",
    smoke_memory_demand_claim_inline_overflow_is_lossless
);

/// Ticket wrap must fail closed instead of reusing an identifier that could
/// let an old owner publish into a replacement VMA.
fn smoke_memory_demand_ticket_exhaustion_fails_closed() -> TestResult {
    let a = AddressSpace::empty();
    let base = 0x0000_0080_0040_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(base),
        len: 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0)].into(),
    })
    .is_err()
    {
        return TestResult::Fail("failed to install ticket-exhaustion region");
    }
    a.regions.lock().demand_pages.next_ticket = u64::MAX;
    if a.claim_demand_page(base, |_, _| Ok(())) != Err(AddressSpaceError::OutOfRange) {
        return TestResult::Fail("demand ticket wrapped instead of failing closed");
    }
    if a.regions.lock().demand_pages.get(base).is_some() {
        TestResult::Fail("ticket exhaustion installed an ownerless claim")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("memory", smoke_memory_demand_ticket_exhaustion_fails_closed);

/// Reserve pressure is a retryable demand-fault condition, while an ordinary
/// placement/range exhaustion remains the existing non-retryable surface.
fn smoke_memory_demand_pressure_is_distinct_from_range_failure() -> TestResult {
    let ticket = crate::reclaim::ReclaimTicket {
        node: 0,
        sequence: 1,
        memcg: false,
        constraint: crate::reclaim::Constraint::None,
    };
    if anonymous_demand_alloc_error(crate::FrameAllocError::ReservePressure(ticket))
        != AddressSpaceError::ReclaimPressure(ticket)
    {
        return TestResult::Fail("reserve pressure was not classified for reclaim wait");
    }
    if anonymous_demand_alloc_error(crate::FrameAllocError::Exhausted)
        != AddressSpaceError::OutOfRange
        || anonymous_demand_alloc_error(crate::FrameAllocError::Uninitialised)
            != AddressSpaceError::OutOfRange
    {
        return TestResult::Fail("ordinary allocation failure became reclaim pressure");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_demand_pressure_is_distinct_from_range_failure
);

/// Eager mlock converts allocation-shaped demand errors into its distinct
/// population-failure surface after VMA coverage has already been validated.
fn smoke_memory_mlock_population_error_is_typed() -> TestResult {
    const NODE: usize = crate::frame::MAX_NUMA_NODES - 4;
    let _ = crate::reclaim::take_reclaim_request(NODE);
    let ticket = crate::reclaim::ReclaimTicket {
        node: NODE,
        sequence: 1,
        memcg: false,
        constraint: crate::reclaim::Constraint::None,
    };
    if mlock_population_error(AddressSpaceError::OutOfRange) != AddressSpaceError::LockFailed
        || mlock_population_error(AddressSpaceError::ReclaimPressure(ticket))
            != AddressSpaceError::LockFailed
    {
        return TestResult::Fail("mlock allocation failure retained range errno semantics");
    }
    if mlock_population_error(AddressSpaceError::Unmapped) != AddressSpaceError::Unmapped {
        return TestResult::Fail("mlock coverage failure lost ENOMEM semantics");
    }
    let request = crate::reclaim::take_reclaim_request(NODE);
    if request.target_pages == 0 || !request.oom_authorized || request.oom_requires_waiter {
        return TestResult::Fail("mlock reserve pressure lost non-fault OOM authorization");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_mlock_population_error_is_typed);

/// A `FILE_DEMAND` region's unbacked page is filled by the installed hook, not
/// by the frame allocator, and the frame it names is the one that lands in the
/// region and in the page tables.
///
/// The distinction is the whole point: an ordinary lazy region gets a *fresh
/// zeroed* frame here, which for a file-backed mapping would mean userspace
/// looking at a blank page instead of the file's data. The test therefore
/// primes the hook's frame with a marker and reads it back through the
/// mapping — an implementation that fell through to `alloc_frame_policied`
/// passes every structural check and fails on the marker.
fn smoke_memory_file_demand_page_comes_from_the_hook() -> TestResult {
    use core::sync::atomic::Ordering;
    const MARKER: u64 = 0x0FD0_0FD0_1234_5678;

    // SAFETY: the syscall/trap path runs with paging active; this allocates an
    // independent user address space without switching the active one.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let frame = match crate::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame failed"),
    };
    let phys = frame.start_address();
    // SAFETY: a freshly-allocated frame is exclusively ours and reachable
    // through the kernel RAM accessor.
    unsafe {
        phys.kernel_mut_ptr::<u64>().write_volatile(MARKER);
    }

    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x4000,
        perms: RegionPerms::READ
            | RegionPerms::WRITE
            | RegionPerms::SHARED
            | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        crate::frame::free_frame(frame);
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }

    let fault_page = vbase + 0x3000;
    TEST_FAULT_PAGE.store(fault_page, Ordering::Relaxed);
    TEST_FAULT_FRAME.store(phys.raw(), Ordering::Relaxed);
    TEST_FAULT_CALLS.store(0, Ordering::Relaxed);
    TEST_FAULT_ADDRESS_SPACE_ID.store(0, Ordering::Relaxed);
    arm_test_file_fault_hook();

    // SAFETY: `a` is a live user root from `new_for_user`; the identity map is
    // up and the frame allocator is initialised.
    let served = unsafe { a.demand_alloc_page(VirtAddr::new(fault_page + 0x40)) };
    let slot = a
        .lookup(VirtAddr::new(vbase))
        .and_then(|r| r.phys.get(3).copied());
    let mapped = translate_is_mapped(&a, VirtAddr::new(fault_page));
    let untouched = a
        .lookup(VirtAddr::new(vbase))
        .is_some_and(|r| r.phys.len() >= 3 && r.phys.iter().take(3).all(|phys| phys.raw() == 0));

    let mut verdict = if served.is_err() {
        TestResult::Fail("a FILE_DEMAND fault was not served by the hook")
    } else if TEST_FAULT_CALLS.load(Ordering::Relaxed) != 1 {
        TestResult::Fail("the fault did not reach the file-fault hook exactly once")
    } else if TEST_FAULT_ADDRESS_SPACE_ID.load(Ordering::Relaxed) != a.identity() {
        TestResult::Fail("the file-fault hook did not receive the faulting address-space identity")
    } else if slot != Some(phys) {
        TestResult::Fail("the region does not hold the frame the hook named")
    } else if !mapped {
        TestResult::Fail("the fault installed no leaf PTE")
    } else if !untouched {
        // A routing that populated the whole region would defeat demand paging.
        TestResult::Fail("the sparse prefix did not preserve untouched pages")
    } else if a.memory_stats().shared_resident_pages != 1 {
        TestResult::Fail("shared demand fill did not update statm RSS")
    } else {
        TestResult::Pass
    };
    // Reading the marker is what separates "the hook was consulted" from "a
    // fresh zeroed frame was installed anyway".
    if matches!(verdict, TestResult::Pass) {
        // SAFETY: `phys` is the frame this test allocated and still owns.
        let seen = unsafe { phys.kernel_ptr::<u64>().read_volatile() };
        if seen != MARKER {
            verdict = TestResult::Fail("the mapped page is not the hook's frame contents");
        }
    }

    // Disarm by address, not by uninstalling: the hook stays in front as a
    // pure delegate. See `arm_test_file_fault_hook`.
    TEST_FAULT_PAGE.store(0, Ordering::Relaxed);
    TEST_FAULT_ADDRESS_SPACE_ID.store(0, Ordering::Relaxed);
    // The region is SHARED, so teardown clears PTEs and frees nothing: this
    // frame is ours to return, exactly as a file's would be its own.
    drop(a);
    crate::frame::free_frame(frame);
    verdict
}
kernel_test_in!("memory", smoke_memory_file_demand_page_comes_from_the_hook);

/// A `FILE_DEMAND` fault the file refuses is a clean `Unmapped` — the caller's
/// SEGV path — and must not fall back to allocating an anonymous page.
///
/// A fallback would be the fail-open shape: userspace would get a blank
/// writable page where it asked for file data, and never learn the file said
/// no.
fn smoke_memory_file_demand_refusal_is_a_segv() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the test above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x1000,
        perms: RegionPerms::READ
            | RegionPerms::WRITE
            | RegionPerms::SHARED
            | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }

    // The hook answers for nothing, so this page is a refusal.
    TEST_FAULT_PAGE.store(0, Ordering::Relaxed);
    arm_test_file_fault_hook();

    // SAFETY: as the test above.
    let r = unsafe { a.demand_alloc_page(VirtAddr::new(vbase)) };
    let slot = a
        .lookup(VirtAddr::new(vbase))
        .and_then(|r| r.phys.first().copied());
    match r {
        Err(AddressSpaceError::Unmapped) if slot == Some(PhysAddr::new(0)) => TestResult::Pass,
        Err(AddressSpaceError::Unmapped) => {
            TestResult::Fail("a refused file fault backed the page anyway")
        }
        Ok(()) => TestResult::Fail("a refused file fault was served anyway"),
        Err(_) => TestResult::Fail("a refused file fault failed for the wrong reason"),
    }
}
kernel_test_in!("memory", smoke_memory_file_demand_refusal_is_a_segv);

/// A file fault's outcome must survive to the trap, as Linux's `vm_fault_t`
/// does. A file that refuses a MAPPED page (`VM_FAULT_SIGBUS` — past EOF, out
/// of space, I/O error) surfaces as `Bus`, which the trap delivers as SIGBUS;
/// it used to collapse into `Unmapped`, i.e. SIGSEGV, for a perfectly valid
/// address. A file that is merely out of memory (`VM_FAULT_OOM`) must wait for
/// reclaim and retry — `ReclaimPressure`, or `OutOfRange` when there is no
/// reclaim to wait for — never SIGBUS or SIGSEGV. Neither may back the page.
fn smoke_memory_file_demand_errors_keep_their_meaning() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the test above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x1000,
        perms: RegionPerms::READ
            | RegionPerms::WRITE
            | RegionPerms::SHARED
            | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }
    TEST_FAULT_PAGE.store(vbase, Ordering::Relaxed);
    arm_test_file_fault_hook();
    let unbacked = |a: &AddressSpace| {
        a.lookup(VirtAddr::new(vbase))
            .and_then(|r| r.phys.first().copied())
            .is_none_or(|phys| phys.raw() == 0)
    };

    TEST_FAULT_ERROR.store(1, Ordering::Relaxed);
    // SAFETY: as the test above.
    let bus = unsafe { a.demand_alloc_page(VirtAddr::new(vbase)) };
    let bus_unbacked = unbacked(&a);
    TEST_FAULT_ERROR.store(2, Ordering::Relaxed);
    // SAFETY: as the test above.
    let oom = unsafe { a.demand_alloc_page(VirtAddr::new(vbase)) };
    let oom_unbacked = unbacked(&a);
    TEST_FAULT_ERROR.store(3, Ordering::Relaxed);
    // SAFETY: as the test above.
    let known = unsafe { a.demand_alloc_page(VirtAddr::new(vbase)) };

    TEST_FAULT_ERROR.store(0, Ordering::Relaxed);
    TEST_FAULT_PAGE.store(0, Ordering::Relaxed);
    drop(a);

    if bus != Err(AddressSpaceError::Bus) {
        return TestResult::Fail("a file's SIGBUS refusal did not surface as Bus");
    }
    if !matches!(
        oom,
        Err(AddressSpaceError::ReclaimPressure(_)) | Err(AddressSpaceError::OutOfRange)
    ) {
        return TestResult::Fail("a file's out-of-memory fault did not ask for reclaim");
    }
    // The policy of a page of the cache is not the mapping's, so only the
    // refused allocation knows which node to wait for.
    if known != Err(AddressSpaceError::ReclaimPressure(TEST_FAULT_TICKET)) {
        return TestResult::Fail("a file fault waits for another node than the one that was full");
    }
    if !bus_unbacked || !oom_unbacked {
        return TestResult::Fail("a failed file fault backed the page anyway");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_file_demand_errors_keep_their_meaning);

/// The bulk fault API (#737) installs a whole claimed range through one
/// call: one claim operation, one batch-hook invocation for the single
/// contiguous run, and the region ends up holding exactly the frames
/// the hook named, each with a leaf — the state sixteen single faults
/// would have produced, reached without sixteen fault round-trips.
/// A second call over the now-backed range installs nothing and does
/// not consult the hook again, and a range that runs off the region's
/// end simply stops there.
fn smoke_memory_file_demand_batch_installs_a_range_in_one_call() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x4000,
        perms: RegionPerms::READ
            | RegionPerms::WRITE
            | RegionPerms::SHARED
            | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }

    let mut frames = Vec::new();
    for i in 0..4u64 {
        let frame = match crate::frame::alloc_frame() {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("alloc_frame failed"),
        };
        let phys = frame.start_address();
        // SAFETY: a freshly-allocated frame is exclusively ours and
        // reachable through the kernel RAM accessor.
        unsafe {
            phys.kernel_mut_ptr::<u64>().write_volatile(0x0B47_0000 + i);
        }
        frames.push(frame);
    }
    {
        let mut table = TEST_BATCH_FRAMES.lock();
        for (slot, frame) in table.iter_mut().zip(frames.iter()) {
            *slot = frame.start_address().raw();
        }
    }
    TEST_BATCH_BASE.store(vbase, Ordering::Relaxed);
    TEST_BATCH_FAIL_PAGE.store(0, Ordering::Relaxed);
    TEST_BATCH_CALLS.store(0, Ordering::Relaxed);
    arm_test_file_batch_fault_hook();

    // SAFETY: `a` is a live user root from `new_for_user`; the identity
    // map is up and the frame allocator is initialised.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4) };
    let calls = TEST_BATCH_CALLS.load(Ordering::Relaxed);
    let region = a.lookup(VirtAddr::new(vbase));
    let slots_ok = region.as_ref().is_some_and(|r| {
        frames
            .iter()
            .enumerate()
            .all(|(i, f)| r.phys.get(i).copied() == Some(f.start_address()))
    });
    let mapped_ok = (0..4u64).all(|i| translate_is_mapped(&a, VirtAddr::new(vbase + i * 4096)));
    let markers_ok = frames.iter().enumerate().all(|(i, f)| {
        // SAFETY: the frames are this test's allocations, served through
        // the hook but still owned here (SHARED region).
        let seen = unsafe { f.start_address().kernel_ptr::<u64>().read_volatile() };
        seen == 0x0B47_0000 + i as u64
    });
    // Everything backed now: a repeat installs nothing and the hook is
    // not consulted again. A range running off the region's end also
    // installs nothing.
    // SAFETY: as above.
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4) };
    // SAFETY: as above.
    let overrun = unsafe { a.demand_alloc_range(VirtAddr::new(vbase + 0x3000), 4) };
    let calls_after = TEST_BATCH_CALLS.load(Ordering::Relaxed);

    TEST_BATCH_BASE.store(0, Ordering::Relaxed);
    drop(a);
    // The region was SHARED, so teardown freed nothing: the frames are
    // ours to return, exactly as a file's would be its own.
    for frame in frames {
        crate::frame::free_frame(frame);
    }

    if installed != 4 {
        return TestResult::Fail("the batch did not install the whole claimed range");
    }
    if calls != 1 {
        return TestResult::Fail("the batch did not fill the run through one hook call");
    }
    if !slots_ok {
        return TestResult::Fail("the region does not hold the frames the hook named");
    }
    if !mapped_ok {
        return TestResult::Fail("the batch left a claimed page without a leaf");
    }
    if !markers_ok {
        return TestResult::Fail("an installed page is not the hook's frame contents");
    }
    if repeat != 0 || overrun != 0 || calls_after != 1 {
        return TestResult::Fail("a batch over backed / out-of-region pages was not a no-op");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_file_demand_batch_installs_a_range_in_one_call
);

/// The truncate zap versus a demand fault whose slow path straddles it
/// (#691 second review): the fault claims its page, the zap lands while
/// the fill is still "parked" (the test hook zaps between claim and
/// finish, inside the real `demand_alloc_page` composition), and the
/// finish must then refuse publication — a claimed page's slot is zero,
/// so the zap's retire pass alone cannot stop the pre-shrink frame the
/// fill fetched from being published past the new EOF. The zap cancels
/// the claim's ticket inside its lock hold; the finish's refusal runs
/// the fault path's balanced false path, releasing the fetched frame
/// exactly once, and resident accounting never moves because the
/// claimed slot was never counted.
fn smoke_memory_zap_cancels_straddling_demand_claim() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the file-demand tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x2000,
        perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }
    let frame = match crate::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame failed"),
    };
    let phys = frame.start_address();
    // Register the fetched frame with the COW refcount so the fault
    // path's exactly-once release is observable as a single decrement:
    // publication would leave the count untouched (the frame stays
    // resident), a double release would drop it twice.
    crate::frame::cow::inc_ref(phys);
    let count_before = crate::frame::cow::count(phys);
    let resident_before = a.regions.lock().acct.resident_pages;

    let fault_page = vbase + 0x1000;
    TEST_FAULT_PAGE.store(fault_page, Ordering::Relaxed);
    TEST_FAULT_FRAME.store(phys.raw(), Ordering::Relaxed);
    TEST_FAULT_CALLS.store(0, Ordering::Relaxed);
    TEST_FAULT_ERROR.store(0, Ordering::Relaxed);
    TEST_ZAP_BASE.store(fault_page, Ordering::Relaxed);
    TEST_ZAP_PAGES.store(1, Ordering::Relaxed);
    TEST_ZAP_OUTCOME.store(0, Ordering::Relaxed);
    TEST_ZAP_AS.store(&a as *const AddressSpace as u64, Ordering::Relaxed);
    arm_test_file_fault_hook();

    // SAFETY: `a` is a live user root from `new_for_user`; the identity
    // map is up and the frame allocator is initialised.
    let served = unsafe { a.demand_alloc_page(VirtAddr::new(fault_page + 0x40)) };

    // Disarm before any cleanup can fault or drop the address space.
    TEST_ZAP_AS.store(0, Ordering::Relaxed);
    TEST_FAULT_PAGE.store(0, Ordering::Relaxed);

    let zap_outcome = TEST_ZAP_OUTCOME.load(Ordering::Relaxed);
    let hook_calls = TEST_FAULT_CALLS.load(Ordering::Relaxed);
    let slot = a
        .lookup(VirtAddr::new(vbase))
        .and_then(|r| r.phys.get(1).copied());
    let mapped = translate_is_mapped(&a, VirtAddr::new(fault_page));
    let resident_after = a.regions.lock().acct.resident_pages;
    let ticket_gone = a.regions.lock().demand_pages.get(fault_page).is_none();
    let releases = count_before - crate::frame::cow::count(phys);
    // The claim machinery is unpoisoned by the cancellation: the same
    // page claims cleanly again (and is cancelled here, by hand).
    let reclaim = a.claim_demand_page(fault_page, |_, _| Ok(()));
    let reclaim_ticket = match reclaim {
        Ok(DemandPageClaim::Owner { ticket, .. }) => Some(ticket),
        _ => None,
    };
    if let Some(ticket) = reclaim_ticket {
        a.cancel_demand_page(fault_page, ticket);
    }

    drop(a);
    // The false path's one release dropped the count by one; this final
    // decrement is the test's own and frees the frame.
    crate::frame::free_frame(frame);

    if served.is_err() {
        return TestResult::Fail("a zap-straddled fault errored instead of refusing publication");
    }
    if zap_outcome != 1 {
        return TestResult::Fail("the mid-fill zap did not run and retain the region");
    }
    if hook_calls != 1 {
        return TestResult::Fail("the fault did not reach the file-fault hook exactly once");
    }
    if slot != Some(PhysAddr::new(0)) {
        return TestResult::Fail("the zap-straddled fault published its pre-shrink frame");
    }
    if mapped {
        return TestResult::Fail("the zap-straddled fault installed a leaf");
    }
    if resident_after != resident_before {
        return TestResult::Fail("a refused publication moved resident accounting");
    }
    if !ticket_gone {
        return TestResult::Fail("the cancelled claim's ticket survived its finish");
    }
    if releases != 1 {
        return TestResult::Fail("the fetched frame was not released exactly once");
    }
    if reclaim_ticket.is_none() {
        return TestResult::Fail("the cancelled page does not claim cleanly again");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_zap_cancels_straddling_demand_claim);

/// `MADV_GUARD_INSTALL` and faults that have their claims already: the marker
/// takes the claim of its page away, so the frame that this fault brings is
/// refused and nothing comes to lie under the marker. The page beside it is
/// filled, and after `MADV_GUARD_REMOVE` the marked one can be claimed again.
fn smoke_memory_guard_install_cancels_demand_claims() -> TestResult {
    const PAGES: [u64; 2] = [0x0000_0080_0000_0000, 0x0000_0080_0000_1000];
    // SAFETY: as the file-demand tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    if a.map_region(Region {
        base: VirtAddr::new(PAGES[0]),
        len: 0x2000,
        perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected an anonymous region");
    }
    let claim = |page: u64| match a.claim_demand_page(page, |_, _| Ok(())) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => Some(ticket),
        _ => None,
    };
    let (Some(beside), Some(marked)) = (claim(PAGES[0]), claim(PAGES[1])) else {
        return TestResult::Fail("an empty page did not claim");
    };
    let marker = VirtAddr::new(PAGES[1]);
    if a.madvise_guard_install(marker, 0x1000).is_err() {
        return TestResult::Fail("guard install failed");
    }
    // What the two faults do once they have their frames.
    let mut published = [None; 2];
    for ((page, ticket), outcome) in PAGES.into_iter().zip([beside, marked]).zip(&mut published) {
        let Ok(frame) = crate::frame::alloc_frame() else {
            return TestResult::Skip("frame allocator drained");
        };
        let phys = frame.start_address();
        if crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
            crate::frame::free_frame(frame);
            return TestResult::Skip("no memory for the reverse map");
        }
        *outcome = a.finish_demand_page(page, ticket, phys, |_, _| Ok(())).ok();
        if *outcome != Some(true) {
            crate::rmap::release_reserved_owner_slots(phys, 1);
            crate::frame::free_frame(frame);
        }
    }
    if published != [Some(true), Some(false)] {
        return TestResult::Fail("the claims of the marked page alone did not go");
    }
    if a.page_backing(marker)
        .is_some_and(|(_, phys)| phys.raw() != 0)
    {
        return TestResult::Fail("a page came to lie under a guard marker");
    }
    if a.madvise_guard_remove(marker, 0x1000).is_err() {
        return TestResult::Fail("guard remove failed");
    }
    let Some(again) = claim(PAGES[1]) else {
        return TestResult::Fail("the page does not claim cleanly again");
    };
    a.cancel_demand_page(PAGES[1], again);
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_guard_install_cancels_demand_claims);

/// The batch twin of the straddle above: `claim_demand_range` takes
/// both pages' tickets in one lock hold, the zap lands inside the batch
/// fill hook, and every finish in the run must refuse — the batch claim
/// path (fault-around / execve bulk page-in) inherits the zap's claim
/// discipline wholesale, not a per-page version of it. A page outside
/// the zapped window, claimed by a later batch, still installs.
fn smoke_memory_zap_cancels_straddling_batch_claims() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the file-demand tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x3000,
        perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }
    let mut frames = Vec::new();
    for _ in 0..3 {
        let frame = match crate::frame::alloc_frame() {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("alloc_frame failed"),
        };
        frames.push(frame);
    }
    // Release counting on the two straddled frames, as in the
    // single-fault test; the third is the un-zapped control.
    crate::frame::cow::inc_ref(frames[0].start_address());
    crate::frame::cow::inc_ref(frames[1].start_address());
    let counts_before = [
        crate::frame::cow::count(frames[0].start_address()),
        crate::frame::cow::count(frames[1].start_address()),
    ];
    let resident_before = a.regions.lock().acct.resident_pages;
    {
        let mut table = TEST_BATCH_FRAMES.lock();
        for (slot, frame) in table.iter_mut().zip(frames.iter()) {
            *slot = frame.start_address().raw();
        }
    }
    TEST_BATCH_BASE.store(vbase, Ordering::Relaxed);
    TEST_BATCH_FAIL_PAGE.store(0, Ordering::Relaxed);
    TEST_BATCH_CALLS.store(0, Ordering::Relaxed);
    TEST_ZAP_BASE.store(vbase, Ordering::Relaxed);
    TEST_ZAP_PAGES.store(2, Ordering::Relaxed);
    TEST_ZAP_OUTCOME.store(0, Ordering::Relaxed);
    TEST_ZAP_AS.store(&a as *const AddressSpace as u64, Ordering::Relaxed);
    arm_test_file_batch_fault_hook();

    // SAFETY: as the batch test above.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 2) };

    // Disarm the zap (not the batch hook): the control batch below must
    // fill and publish undisturbed.
    TEST_ZAP_AS.store(0, Ordering::Relaxed);

    let zap_outcome = TEST_ZAP_OUTCOME.load(Ordering::Relaxed);
    let batch_calls = TEST_BATCH_CALLS.load(Ordering::Relaxed);
    let region = a.lookup(VirtAddr::new(vbase));
    let slots = region
        .as_ref()
        .map(|r| (r.phys.get(0).copied(), r.phys.get(1).copied()));
    let leaves = (
        translate_is_mapped(&a, VirtAddr::new(vbase)),
        translate_is_mapped(&a, VirtAddr::new(vbase + 0x1000)),
    );
    let resident_after = a.regions.lock().acct.resident_pages;
    let tickets_gone = {
        let regions = a.regions.lock();
        regions.demand_pages.get(vbase).is_none()
            && regions.demand_pages.get(vbase + 0x1000).is_none()
    };
    let releases = [
        counts_before[0] - crate::frame::cow::count(frames[0].start_address()),
        counts_before[1] - crate::frame::cow::count(frames[1].start_address()),
    ];

    // Control: outside the zapped window the same batch machinery
    // installs normally — the cancellation was window-scoped.
    // SAFETY: as above.
    let control = unsafe { a.demand_alloc_range(VirtAddr::new(vbase + 0x2000), 1) };
    let control_slot = a
        .lookup(VirtAddr::new(vbase))
        .and_then(|r| r.phys.get(2).copied());
    let control_mapped = translate_is_mapped(&a, VirtAddr::new(vbase + 0x2000));
    let resident_final = a.regions.lock().acct.resident_pages;

    TEST_BATCH_BASE.store(0, Ordering::Relaxed);
    drop(a);
    // The straddled frames were each released once by the batch's false
    // path; these decrements are the test's own. The control frame was
    // resident in a private region, so address-space teardown already
    // returned it — `frames[2]` must NOT be freed again here (it is a
    // `Copy` handle; simply not passing it to `free_frame` is the whole
    // of the bookkeeping).
    crate::frame::free_frame(frames[0]);
    crate::frame::free_frame(frames[1]);

    if installed != 0 {
        return TestResult::Fail("the batch published a page across the zap");
    }
    if zap_outcome != 1 {
        return TestResult::Fail("the mid-fill zap did not run and retain the region");
    }
    if batch_calls != 1 {
        return TestResult::Fail("the batch did not fill through one hook call");
    }
    if slots != Some((Some(PhysAddr::new(0)), Some(PhysAddr::new(0)))) {
        return TestResult::Fail("a straddled batch page kept or gained a frame");
    }
    if leaves != (false, false) {
        return TestResult::Fail("a straddled batch page installed a leaf");
    }
    if resident_after != resident_before {
        return TestResult::Fail("refused batch publications moved resident accounting");
    }
    if !tickets_gone {
        return TestResult::Fail("a straddled batch claim's ticket survived");
    }
    if releases != [1, 1] {
        return TestResult::Fail("a straddled batch frame was not released exactly once");
    }
    if control != 1 || control_slot != Some(frames[2].start_address()) || !control_mapped {
        return TestResult::Fail("the batch stopped installing outside the zapped window");
    }
    if resident_final != resident_before + 1 {
        return TestResult::Fail("the control publication was not accounted exactly once");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_zap_cancels_straddling_batch_claims);

/// The batch's error contract (#737): a page the file refuses is a
/// *skip* inside a batch — the rest of the range still installs, and
/// the refused page's claim is released so a later batch can retry it —
/// while the same refusal on the single-page path stays fatal, with
/// exactly the outcome `vm_fault_t` prescribes. That split is what
/// lets fault-around be advisory without making real faults advisory.
fn smoke_memory_file_demand_batch_refusal_is_advisory_single_is_fatal() -> TestResult {
    use core::sync::atomic::Ordering;

    // SAFETY: as the tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x5000,
        perms: RegionPerms::READ
            | RegionPerms::WRITE
            | RegionPerms::SHARED
            | RegionPerms::FILE_DEMAND,
        phys: Vec::new().into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a FILE_DEMAND region");
    }
    let mut frames = Vec::new();
    for _ in 0..4 {
        let frame = match crate::frame::alloc_frame() {
            Ok(f) => f,
            Err(_) => return TestResult::Fail("alloc_frame failed"),
        };
        frames.push(frame);
    }
    {
        let mut table = TEST_BATCH_FRAMES.lock();
        for (slot, frame) in table.iter_mut().zip(frames.iter()) {
            *slot = frame.start_address().raw();
        }
    }
    TEST_BATCH_BASE.store(vbase, Ordering::Relaxed);
    // Page 2 is refused by the batch hook; page 4 (outside the batch's
    // first four) is refused by the single hook, as a SIGBUS.
    TEST_BATCH_FAIL_PAGE.store(vbase + 0x2000, Ordering::Relaxed);
    TEST_BATCH_CALLS.store(0, Ordering::Relaxed);
    arm_test_file_batch_fault_hook();
    TEST_FAULT_PAGE.store(vbase + 0x4000, Ordering::Relaxed);
    TEST_FAULT_ERROR.store(1, Ordering::Relaxed);
    arm_test_file_fault_hook();

    let slot = |a: &AddressSpace, index: usize| {
        a.lookup(VirtAddr::new(vbase))
            .and_then(|r| r.phys.get(index).copied())
    };
    // SAFETY: as the batch test above.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4) };
    let partial_ok = installed == 3
        && slot(&a, 0) == Some(frames[0].start_address())
        && slot(&a, 1) == Some(frames[1].start_address())
        && slot(&a, 2) == Some(PhysAddr::new(0))
        && slot(&a, 3) == Some(frames[3].start_address())
        && !translate_is_mapped(&a, VirtAddr::new(vbase + 0x2000));

    // The refused page's claim was released, not leaked: with the
    // refusal lifted, a retry installs exactly that page.
    TEST_BATCH_FAIL_PAGE.store(0, Ordering::Relaxed);
    // SAFETY: as above.
    let retried = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4) };
    let retried_ok = retried == 1 && slot(&a, 2) == Some(frames[2].start_address());

    // And the single-page path stays fatal for a refusal: page 4's
    // SIGBUS surfaces as Bus and backs nothing.
    // SAFETY: as above.
    let single = unsafe { a.demand_alloc_page(VirtAddr::new(vbase + 0x4000)) };
    let single_ok =
        single == Err(AddressSpaceError::Bus) && slot(&a, 4).is_none_or(|phys| phys.raw() == 0);

    TEST_BATCH_BASE.store(0, Ordering::Relaxed);
    TEST_FAULT_PAGE.store(0, Ordering::Relaxed);
    TEST_FAULT_ERROR.store(0, Ordering::Relaxed);
    drop(a);
    for frame in frames {
        crate::frame::free_frame(frame);
    }

    if !partial_ok {
        return TestResult::Fail("the batch did not skip exactly the refused page");
    }
    if !retried_ok {
        return TestResult::Fail("the refused page's claim was not released for a retry");
    }
    if !single_ok {
        return TestResult::Fail("a single fault's refusal did not stay fatal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_file_demand_batch_refusal_is_advisory_single_is_fatal
);

/// The demand-zero fill source rides the same batch operation (#737):
/// a plain lazy region's pages are allocated and zeroed by the batch
/// itself, with no file hook involved — the shape a bulk-evicted
/// private range's page-in takes.
fn smoke_memory_demand_range_installs_demand_zero_pages() -> TestResult {
    // SAFETY: as the tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: 0x3000,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        // A lazy anonymous region carries dense zero backing slots;
        // the empty sparse shape is FILE_DEMAND-only.
        phys: alloc::vec![PhysAddr::new(0); 3].into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a lazy region");
    }

    // SAFETY: as the batch test above.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 3) };
    let region = a.lookup(VirtAddr::new(vbase));
    let slots: Vec<PhysAddr> = region
        .as_ref()
        .map(|r| (0..3).filter_map(|i| r.phys.get(i).copied()).collect())
        .unwrap_or_default();
    let zeroed_ok = slots.len() == 3
        && slots.iter().all(|phys| {
            phys.raw() != 0
                // SAFETY: each frame was allocated by this batch and is
                // owned by this region; reading it through the kernel
                // RAM accessor is the zero-check.
                && unsafe { phys.kernel_ptr::<u64>().read_volatile() } == 0
                // SAFETY: as above (last word of the page).
                && unsafe { phys.kernel_ptr::<u64>().add(511).read_volatile() } == 0
        });
    let mapped_ok = (0..3u64).all(|i| translate_is_mapped(&a, VirtAddr::new(vbase + i * 4096)));
    // SAFETY: as above.
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 3) };
    drop(a);

    if installed != 3 {
        return TestResult::Fail("the batch did not install the demand-zero range");
    }
    if !zeroed_ok {
        return TestResult::Fail("a batch-installed anonymous page was not a zeroed frame");
    }
    if !mapped_ok {
        return TestResult::Fail("the batch left a demand-zero page without a leaf");
    }
    if repeat != 0 {
        return TestResult::Fail("a batch over backed anonymous pages was not a no-op");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_demand_range_installs_demand_zero_pages
);

/// The batched publish path (#3136): a populate range spanning more than
/// one page-table group installs every page through the scatter call —
/// one region-lock hold and one shared upper walk per 64-page chunk —
/// with every leaf present, every frame zeroed, and a repeat populate a
/// no-op. The 600-page range crosses the 512-page PT boundary at a
/// 2 MiB-aligned base, so both the chunking and the PT-group cache
/// turnover run in one batch.
fn smoke_memory_demand_range_batched_publish_spans_pt_groups() -> TestResult {
    // SAFETY: as the tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    const PAGES: u64 = 600;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: PAGES * 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0); PAGES as usize].into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a lazy region");
    }
    // SAFETY: as the batch test above.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES) };
    let region = a.lookup(VirtAddr::new(vbase));
    let slots_ok = region.as_ref().is_some_and(|r| {
        (0..PAGES as usize).all(|i| r.phys.get(i).is_some_and(|phys| phys.raw() != 0))
    });
    // Spot-check zeroing across the PT boundary (page 511 last of the
    // first group, page 512 first of the second) and at both ends.
    let zeroed_ok = [0u64, 511, 512, 599].iter().all(|&i| {
        region.as_ref().is_some_and(|r| {
            r.phys.get(i as usize).is_some_and(|phys| {
                phys.raw() != 0
                // SAFETY: each frame was allocated by this batch and is
                // owned by this region; reading it through the kernel
                // RAM accessor is the zero-check.
                && unsafe { phys.kernel_ptr::<u64>().read_volatile() } == 0
                // SAFETY: as above (last word of the page).
                && unsafe { phys.kernel_ptr::<u64>().add(511).read_volatile() } == 0
            })
        })
    });
    let mapped_ok = [0u64, 511, 512, 599]
        .iter()
        .all(|&i| translate_is_mapped(&a, VirtAddr::new(vbase + i * 4096)));
    // SAFETY: as above.
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES) };
    drop(a);

    if installed != PAGES as usize {
        return TestResult::Fail("the batch did not install the 600-page range");
    }
    if !slots_ok {
        return TestResult::Fail("a batch-installed page has no backing slot");
    }
    if !zeroed_ok {
        return TestResult::Fail("a batch-installed page was not a zeroed frame");
    }
    if !mapped_ok {
        return TestResult::Fail("a batch-installed page has no leaf across the PT boundary");
    }
    if repeat != 0 {
        return TestResult::Fail("a batch over backed anonymous pages was not a no-op");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_demand_range_batched_publish_spans_pt_groups
);

/// The batched publish path's mid-range failure (#3136): a leaf a peer
/// installed out of band in the middle of the range makes the scatter
/// call stop there. The pages before it publish through the batch, the
/// colliding page is refused exactly as the per-page path refuses it
/// (ticket retired, frame released, slot left lazy), and the pages after
/// it publish through the scalar retry — not abandoned with the failure.
/// The foreign leaf itself is left untouched.
fn smoke_memory_demand_range_batched_publish_peer_leaf_mid_range() -> TestResult {
    // SAFETY: as the tests above.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    let vbase = 0x0000_0080_0000_0000u64;
    const PAGES: u64 = 8;
    if a.map_region(Region {
        base: VirtAddr::new(vbase),
        len: PAGES * 4096,
        perms: RegionPerms::READ | RegionPerms::WRITE,
        phys: alloc::vec![PhysAddr::new(0); PAGES as usize].into(),
    })
    .is_err()
    {
        return TestResult::Fail("map_region rejected a lazy region");
    }
    // A foreign frame, installed out of band at page 3 — the peer leaf
    // the batch will collide with. It owns no region slot and no rmap
    // entry, so teardown will not free it; the test frees it below.
    let foreign = match crate::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame failed"),
    };
    let foreign_phys = foreign.start_address();
    let perms = RegionPerms::READ | RegionPerms::WRITE;
    if install_test_leaf(&a, VirtAddr::new(vbase + 3 * 4096), foreign_phys, perms).is_err() {
        crate::frame::free_frame(foreign);
        return TestResult::Fail("the test could not install the foreign leaf");
    }
    // SAFETY: as the batch test above.
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES) };
    let slot = |index: usize| {
        a.lookup(VirtAddr::new(vbase))
            .and_then(|r| r.phys.get(index).copied())
    };
    let others_ok = (0..PAGES as usize).all(|i| {
        if i == 3 {
            return slot(i) == Some(PhysAddr::new(0));
        }
        slot(i).is_some_and(|phys| phys.raw() != 0)
            && translate_is_mapped(&a, VirtAddr::new(vbase + (i as u64) * 4096))
    });
    // The foreign leaf still points at the foreign frame.
    let foreign_still_mapped =
        translate_leaf(&a, VirtAddr::new(vbase + 3 * 4096)) == Some(foreign_phys);
    drop(a);
    // The foreign frame was never owned by the region (slot 3 stayed
    // zero, no rmap entry), so teardown did not free it; free it here.
    crate::frame::free_frame(foreign);

    if installed != 7 {
        return TestResult::Fail("the batch did not install exactly the seven unblocked pages");
    }
    if !others_ok {
        return TestResult::Fail(
            "a page outside the collision did not install, or the colliding slot filled",
        );
    }
    if !foreign_still_mapped {
        return TestResult::Fail("the batch disturbed the foreign leaf");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory",
    smoke_memory_demand_range_batched_publish_peer_leaf_mid_range
);

/// The address-space drop hook must run with its registry lock RELEASED. It
/// drops every file owner of the dying mm (arbitrary destructors); calling it
/// under the global IrqSafeSpinLock meant a destructor that yielded parked
/// with the lock held and every other CPU tearing down an address space spun
/// on it with IRQs masked (a desktop wedge with five CPUs in
/// `AddressSpace::drop`).
fn smoke_memory_drop_hook_runs_without_its_lock() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    static CALLS: AtomicU32 = AtomicU32::new(0);
    static LOCK_FREE: AtomicU32 = AtomicU32::new(0);
    fn probe(_id: u64) {
        CALLS.fetch_add(1, Ordering::Relaxed);
        if ADDRESS_SPACE_DROP_HOOK.try_lock().is_some() {
            LOCK_FREE.fetch_add(1, Ordering::Relaxed);
        }
    }
    let previous = *ADDRESS_SPACE_DROP_HOOK.lock();
    CALLS.store(0, Ordering::Relaxed);
    LOCK_FREE.store(0, Ordering::Relaxed);
    *ADDRESS_SPACE_DROP_HOOK.lock() = Some(probe);
    // SAFETY: as the tests above.
    let a = unsafe { AddressSpace::new_for_user() };
    let created = a.is_ok();
    if let Ok(a) = a {
        // Give it an identity so the hook fires.
        let _ = a.identity();
        drop(a);
    }
    *ADDRESS_SPACE_DROP_HOOK.lock() = previous;
    if !created {
        return TestResult::Skip("new_for_user failed");
    }
    if CALLS.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("the drop hook did not run");
    }
    if LOCK_FREE.load(Ordering::Relaxed) != CALLS.load(Ordering::Relaxed) {
        return TestResult::Fail("the drop hook ran while holding ADDRESS_SPACE_DROP_HOOK");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_drop_hook_runs_without_its_lock);

#[cfg(target_arch = "x86_64")]
fn smoke_memory_tag0_remote_tlb_gate_matches_switch_contract() -> TestResult {
    // A single-threaded tag-0 space can still be live on another CPU while a
    // foreign mutator changes it; the owner-targeted remote half decides.
    if !ordinary_mutation_needs_remote_tlb(crate::asid_alloc::TAG_RESERVED, false) {
        return TestResult::Fail(
            "single-owner tag 0 skipped its owner-targeted remote invalidation",
        );
    }
    if !ordinary_mutation_needs_remote_tlb(crate::asid_alloc::TAG_RESERVED, true) {
        return TestResult::Fail("CLONE_VM tag 0 skipped its remote invalidation");
    }
    if !ordinary_mutation_needs_remote_tlb(17, false) {
        return TestResult::Fail("lifetime PCID skipped its residency-history invalidation");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "memory/tlb_shootdown",
    smoke_memory_tag0_remote_tlb_gate_matches_switch_contract
);
