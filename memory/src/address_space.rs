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
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cell::Cell;

use narf_lib::sync::IrqSafeSpinLock;

#[path = "demand_wait.rs"]
mod demand_wait;
#[path = "device_revoke.rs"]
mod device_revoke;
pub(crate) use demand_wait::notify_swap_read;
pub use demand_wait::{install_demand_page_wait_hook, DemandPageWait, DemandPageWaitHook};
#[path = "ksm_vm.rs"]
mod ksm_vm;
#[path = "page_monitor.rs"]
mod page_monitor;
#[path = "pfn_mkwrite_tests.rs"]
mod pfn_mkwrite_tests;
#[path = "private_file_tests.rs"]
mod private_file_tests;
#[path = "region_index.rs"]
mod region_index;
#[path = "remote_access.rs"]
mod remote_access;
#[path = "shared_duplicate_tests.rs"]
mod shared_duplicate_tests;
#[path = "shared_relocation.rs"]
mod shared_relocation;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[path = "swap_vm.rs"]
mod swap_vm;
#[path = "vma_flags.rs"]
mod vma_flags;
#[path = "vma_flags_tests.rs"]
mod vma_flags_tests;
#[path = "vma_merge_tests.rs"]
mod vma_merge_tests;
use crate::region_backing::{PageMarks, RegionBacking};
pub use device_revoke::{
    install_refault_wait, is_revoked as is_device_frame_revoked, revoke_device_frames,
    DeviceAliasCensus, DeviceFrameRefault, DeviceFrameRevocation, DeviceRefaultError,
    DeviceRefaultFuture, DeviceRefaultWait, MAX_DEVICE_REVOCATIONS,
};
pub(crate) use ksm_vm::{ksm_compatible, KsmCursor};
pub use page_monitor::{pagemap, ClearRefs, MemSizeStats, PageView};
use region_index::RegionIndex;
pub use remote_access::{RemoteAccess, RemoteBuf};
pub(crate) use shared_relocation::migrate_cow_frame;
#[cfg(feature = "kernel-test")]
pub(crate) use shared_relocation::{
    __shared_alias_census, __test_fail_shared_revocation_prepare_at,
};
pub use shared_relocation::{migrate_shared_frame, with_revoked_shared_frames};
pub use vma_flags::VmaFlagAdvice;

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
/// Parent identity, child identity, and the `[base, end)` of every VMA that
/// `VM_DONTCOPY` kept out of the child, in address order.
type AddressSpaceForkHook = fn(u64, u64, &[(u64, u64)]);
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
///   (not the owner's frame) leaves the fault to its usual outcome.
///
/// Both are called with this address space's region lock held: they must
/// not call back into the memory crate. Uninstalled, every such PTE stays
/// writable as before.
static SHARED_PAGE_WRITE_ENABLED: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static SHARED_PAGE_WRITE_NOTIFY: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static SHARED_PAGE_DIRTY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the dirty-tracking hooks for `SHARED | EXTERNAL_REFS` frames.
/// `dirty` is the owner's record of the page (`folio_test_dirty`), and false
/// for a frame that it does not know.
pub fn install_shared_page_write_hooks(
    write_enabled: fn(u64) -> bool,
    write_notify: fn(u64) -> bool,
    dirty: fn(u64) -> bool,
) {
    use core::sync::atomic::Ordering;
    SHARED_PAGE_WRITE_ENABLED.store(write_enabled as usize, Ordering::Release);
    SHARED_PAGE_WRITE_NOTIFY.store(write_notify as usize, Ordering::Release);
    SHARED_PAGE_DIRTY.store(dirty as usize, Ordering::Release);
}

/// Whether the owner of a shared page has it recorded as dirty.
fn shared_page_dirty(phys: PhysAddr) -> bool {
    let raw = SHARED_PAGE_DIRTY.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 || phys.raw() == 0 {
        return false;
    }
    // SAFETY: only `install_shared_page_write_hooks` stores here, a
    // `fn(u64) -> bool`.
    let hook: fn(u64) -> bool = unsafe { core::mem::transmute(raw) };
    hook(phys.raw())
}

/// Tell the owner of a shared page that a store to it is about to happen, if
/// it has to know. `false`: it must not.
fn shared_page_prepare_write(perms: RegionPerms, phys: PhysAddr) -> bool {
    !is_external_shared(perms) || shared_page_write_enabled(phys) || shared_page_write_notify(phys)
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

/// `vma_is_shmem`: a mapping of shmem (tmpfs, a memfd, shared anonymous
/// memory) or of SysV shared memory.
#[inline]
fn vma_is_shmem(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHMEM) || perms.contains(RegionPerms::SYSV_SHM)
}

#[inline]
fn is_external_shared(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED) && perms.contains(RegionPerms::EXTERNAL_REFS)
}

/// Install the callback which retires ownership metadata kept above the
/// memory crate when an address space reaches its last reference.
pub fn install_address_space_drop_hook(hook: AddressSpaceDropHook) {
    *ADDRESS_SPACE_DROP_HOOK.lock() = Some(hook);
}

/// Install the callback which clones upper-layer VMA ownership into a fork
/// child while the parent's VMA transaction still excludes mutation. It is
/// told which VMAs the child did not get (`VM_DONTCOPY`), whose owners it must
/// not clone either.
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

/// `slots` (backing for the pages from `base`) with every guard-marked page
/// zeroed. Leaf installers treat a zero slot as lazy and leave it unmapped,
/// so a guarded SHARED page — which keeps its borrowed frame until
/// MADV_GUARD_REMOVE — is never mapped again by materialize or mprotect.
/// In a SHARED region (`shared`) a frame of a live device revocation is
/// zeroed too: it is mapped again only by a fault after the revocation ends.
fn guard_masked<'a>(
    guards: &BTreeSet<u64>,
    base: u64,
    slots: &'a [PhysAddr],
    shared: bool,
) -> alloc::borrow::Cow<'a, [PhysAddr]> {
    let end = base.saturating_add((slots.len() as u64) << 12);
    let masked = if guards.range(base..end).next().is_none() {
        alloc::borrow::Cow::Borrowed(slots)
    } else {
        let mut masked = slots.to_vec();
        for &page in guards.range(base..end) {
            masked[((page - base) >> 12) as usize] = PhysAddr::new(0);
        }
        alloc::borrow::Cow::Owned(masked)
    };
    if shared {
        device_revoke::masked(masked)
    } else {
        masked
    }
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
    let _guards: [_; SHARED_MAPPING_TRANSACTION_SHARDS] =
        core::array::from_fn(|index| SHARED_MAPPING_TRANSACTIONS[index].lock.lock());
    f()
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
    /// reclaim and retries, as an anonymous fault under reserve pressure does.
    NoMemory,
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

/// Asks the driver of a [`RegionPerms::PFN_MKWRITE`] mapping whether a store
/// may reach the page at a (page-aligned) user VA of the address space with
/// the given identity: Linux `vm_ops->pfn_mkwrite`. `false` is
/// `VM_FAULT_SIGBUS`.
type PfnMkwriteHook = fn(u64, u64) -> bool;
static PFN_MKWRITE_HOOK: IrqSafeSpinLock<Option<PfnMkwriteHook>> = IrqSafeSpinLock::new(None);

/// Install the `pfn_mkwrite` callback for [`RegionPerms::PFN_MKWRITE`]
/// regions, returning whatever it displaced. As
/// [`install_file_fault_hook`]: only the syscall layer creates such a region,
/// and it installs this on the same path. Uninstalled, every store is let
/// through.
pub fn install_pfn_mkwrite_hook(hook: PfnMkwriteHook) -> Option<PfnMkwriteHook> {
    PFN_MKWRITE_HOOK.lock().replace(hook)
}

/// Whether the VMAs either side of `boundary` in the address space with the
/// given identity may merge as far as what the layers above keep for them:
/// Linux `is_mergeable_vma`'s `mpol_equal` of their range policies.
type VmaMergeHook = fn(u64, u64) -> bool;
static VMA_MERGE_HOOK: IrqSafeSpinLock<Option<VmaMergeHook>> = IrqSafeSpinLock::new(None);

/// Install the hook that may keep two VMAs from merging (see
/// [`VmaMergeHook`]). It is called with the region lock held, so it must take
/// leaf locks only. Uninstalled, VMAs merge as their own state allows.
pub fn install_vma_merge_hook(hook: VmaMergeHook) {
    *VMA_MERGE_HOOK.lock() = Some(hook);
}

fn vma_merge_allowed(address_space_id: u64, boundary: u64) -> bool {
    let hook = *VMA_MERGE_HOOK.lock();
    hook.is_none_or(|hook| hook(address_space_id, boundary))
}

/// Ask the driver whether a store may reach `vaddr`. Must be called with
/// **no** address-space lock held: the hook takes the mapping table's and the
/// driver's locks.
fn pfn_mkwrite_allowed(address_space_id: u64, vaddr: u64) -> bool {
    let hook = *PFN_MKWRITE_HOOK.lock();
    hook.is_none_or(|hook| hook(address_space_id, vaddr))
}

/// What a store that a present leaf did not allow comes to
/// ([`AddressSpace::write_fault`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WriteFault {
    /// Resolved: run the store again.
    Retry,
    /// The mapping does not allow it, or there is no memory for a copy:
    /// SIGSEGV, or EFAULT for the kernel's own access.
    Refused,
    /// The mapping's driver refused it (`vm_ops->pfn_mkwrite` gave
    /// `VM_FAULT_SIGBUS`): SIGBUS/BUS_ADRERR, or EFAULT for the kernel's own
    /// access (`kernelmode_fixup_or_oops`).
    Bus,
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
/// to wait for it stays unresolved, as an exhausted anonymous fault does.
fn file_fault_error(error: FileFaultError) -> AddressSpaceError {
    match error {
        FileFaultError::NoOwner => AddressSpaceError::Unmapped,
        FileFaultError::Bus => AddressSpaceError::Bus,
        FileFaultError::NoMemory => {
            let node = crate::frame::local_node();
            crate::reclaim::request_reclaim_ticket(
                node,
                1,
                crate::reclaim::user_pressure_arms_oom(),
            )
            .map_or(
                AddressSpaceError::OutOfRange,
                AddressSpaceError::ReclaimPressure,
            )
        }
    }
}

use crate::addr::{PhysAddr, VirtAddr};

/// Region permission flags. Mirrors ELF `PF_*` so the loader doesn't
/// need a translation step.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RegionPerms(pub u32);

impl RegionPerms {
    pub const EXEC: RegionPerms = RegionPerms(1 << 0);
    pub const WRITE: RegionPerms = RegionPerms(1 << 1);
    pub const READ: RegionPerms = RegionPerms(1 << 2);

    /// `VM_DONTCOPY`: a fork child does not get the mapping (`dup_mmap`).
    /// `madvise(MADV_DONTFORK)` sets it and `MADV_DOFORK` clears it; a driver's
    /// mapping comes with it when its `mmap` sets it (`FileOps::mmap_vm_flags`).
    /// Bits 3 to 5 lie outside the prot bits and are preserved by VMA splits,
    /// mprotect and mremap like the other internal flags.
    pub const DONTCOPY: RegionPerms = RegionPerms(1 << 3);

    /// `VM_WIPEONFORK`: a fork child gets the mapping without its pages, so
    /// that it reads zeroes (`dup_mmap` runs no `copy_page_range` for it).
    /// `madvise(MADV_WIPEONFORK)` sets it on private anonymous memory only.
    /// The child's mapping keeps it.
    pub const WIPEONFORK: RegionPerms = RegionPerms(1 << 4);

    /// `VM_DONTDUMP`: a core dump leaves the mapping's contents out
    /// (`vma_dump_size`). `madvise(MADV_DONTDUMP)` sets it, `MADV_DODUMP`
    /// clears it, and a driver's mapping comes with it when its `mmap` sets it.
    pub const DONTDUMP: RegionPerms = RegionPerms(1 << 5);

    /// The mapping's driver hears of the first store to each of its pages
    /// (`vm_ops->pfn_mkwrite`, which makes `vma_wants_writenotify` true): a
    /// page that has not been stored to is mapped read-only whatever the
    /// mapping allows, and the store that faults on it is put to the hook
    /// installed with [`install_pfn_mkwrite_hook`] first (`wp_pfn_shared`).
    /// A refusal is `VM_FAULT_SIGBUS`. The page counts as written from then
    /// on, as the dirty leaf `finish_mkwrite_fault` makes does.
    pub const PFN_MKWRITE: RegionPerms = RegionPerms(1 << 6);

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

    /// Internal flag: this region is a stack guard page. Carries
    /// no POSIX prot bits — `materialize` skips installing a PTE
    /// so a user-mode access faults with P=0 — but the trap path
    /// recognises the bit, expands stack metadata down to the fault,
    /// demand-backs that page, and installs a *new* one-page guard
    /// region directly below. Implements POSIX-style automatic stack
    /// extension on first access below the stack.
    /// Bit 9, separate from LOCKED (bit 8); the POSIX prot mask
    /// strips it the same way.
    pub const STACK_GUARD: RegionPerms = RegionPerms(1 << 9);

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

    /// Internal provenance marker for growable user-stack fragments. A guard
    /// may survive replacement of the VMA above it, so lock-mode inheritance
    /// is allowed only from a fragment carrying this marker.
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

    pub const PROT_MASK: RegionPerms = RegionPerms(0b111);

    #[inline]
    pub const fn contains(self, o: RegionPerms) -> bool {
        self.0 & o.0 == o.0
    }

    #[inline]
    pub const fn prot_only(self) -> RegionPerms {
        RegionPerms(self.0 & Self::PROT_MASK.0)
    }

    /// `vma_pkey`.
    #[inline]
    pub const fn pkey(self) -> u8 {
        (self.0 >> Self::PKEY_SHIFT) as u8
    }

    #[inline]
    pub const fn with_pkey(self, key: u8) -> RegionPerms {
        let others = self.0 & !(0xF << Self::PKEY_SHIFT);
        RegionPerms(others | (key as u32 & 0xF) << Self::PKEY_SHIFT)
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct StackGrowthPlan {
    v_page: u64,
    guard_base: u64,
    new_guard_base: u64,
    npages: u64,
    grown_perms: RegionPerms,
    total_stack_bytes: u64,
    total_mapped_bytes: u64,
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
/// while their particular backing frame has more than one COW owner.  A zero
/// backing slot is independently demand-allocated in each address space and
/// therefore needs no split.
#[inline]
fn user_page_writable(perms: RegionPerms, phys: PhysAddr) -> bool {
    // `can_change_pte_writable`: a leaf of the zero page or of a file's page
    // in a private mapping never lets a store through, whatever the mapping
    // allows; the store copies it.
    if copied_on_store(perms, phys) {
        return false;
    }
    let cow_count = if perms.contains(RegionPerms::COW) && phys.raw() != 0 {
        crate::frame::cow::count(phys)
    } else {
        0
    };
    user_page_writable_at_count(perms, phys, cow_count)
}

/// Batch-aware counterpart used when the caller already holds a stable COW
/// count snapshot for the region.
#[inline]
fn user_page_writable_at_count(perms: RegionPerms, phys: PhysAddr, cow_count: u32) -> bool {
    !copied_on_store(perms, phys)
        && perms.contains(RegionPerms::WRITE)
        && (!perms.contains(RegionPerms::COW) || phys.raw() == 0 || cow_count <= 1)
        // A shared file-cache page is writable only once its owner has
        // recorded it dirty (see `install_shared_page_write_hooks`).
        && (!is_external_shared(perms) || shared_page_write_enabled(phys))
}

/// Whether a private mapping with `perms` can map a file's pages: a private
/// mapping of a file (`FILE_DEMAND` without `SHARED`). Its pages are the
/// file's until a store copies them, and the copies are anonymous memory.
#[inline]
fn maps_file_pages_privately(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::FILE_DEMAND) && !perms.contains(RegionPerms::SHARED)
}

/// A file's page that a private mapping maps (`vm_normal_page` of a page that
/// is not anonymous, in a COW mapping): `do_read_fault` maps the file's own
/// page, read-only, and the first store copies it (`do_cow_fault`,
/// `wp_page_copy`). The mapping holds it twice, as Linux's mapcount and
/// reference do: its owner's mapping hold (the release hook of
/// [`install_shared_frame_hooks`], which keeps the owner from dropping a
/// mapped page) and one COW reference (which keeps the frame from being
/// freed whatever the owner does). Only a private file mapping has such
/// pages; the frame says which of its pages are ([`crate::page_flags`]).
#[inline]
fn private_file_page(perms: RegionPerms, phys: PhysAddr) -> bool {
    maps_file_pages_privately(perms) && crate::page_flags::is_file(phys)
}

/// A page that no store to a private mapping writes in place: the zero page,
/// or a file's page (`do_wp_page` reuses only an anonymous page; anything
/// else is copied by `wp_page_copy`). No leaf of it is writable.
#[inline]
fn copied_on_store(perms: RegionPerms, phys: PhysAddr) -> bool {
    crate::frame::is_zero_page(phys) || private_file_page(perms, phys)
}

/// The file's pages among `frames`, pages of a private mapping with `perms`.
#[inline]
fn private_file_pages<'a>(
    perms: RegionPerms,
    frames: impl IntoIterator<Item = &'a PhysAddr> + 'a,
) -> impl Iterator<Item = PhysAddr> + 'a {
    let file = maps_file_pages_privately(perms);
    frames
        .into_iter()
        .copied()
        .filter(move |&phys| file && crate::page_flags::is_file(phys))
}

/// Give back the owner's mapping hold on each of the file's pages among
/// `frames` that a private mapping with `perms` no longer maps
/// (`folio_remove_rmap_pte` of a file folio). The mapping's COW reference goes
/// with the frame, where its anonymous pages' do, and first: the hold keeps
/// the page until then. After the leaves are gone everywhere, like any
/// release.
fn release_private_file_pages<'a>(
    perms: RegionPerms,
    frames: impl IntoIterator<Item = &'a PhysAddr> + 'a,
) {
    for phys in private_file_pages(perms, frames) {
        release_shared_phys(phys);
    }
}

/// Take the owner's mapping hold on each of the file's pages among `frames`
/// for a private mapping that now maps them too: fork's copy of a private file
/// mapping (`folio_dup_file_rmap_ptes`). Its COW references are fork's.
fn retain_private_file_pages<'a>(
    perms: RegionPerms,
    frames: impl IntoIterator<Item = &'a PhysAddr> + 'a,
) {
    if !maps_file_pages_privately(perms) {
        return;
    }
    let hooks = *SHARED_FRAME_HOOKS.lock();
    if let Some((retain, _)) = hooks {
        for phys in private_file_pages(perms, frames) {
            retain(phys.raw());
        }
    }
}

/// A mapping that is not one of pages a file or anonymous memory has: Linux's
/// `VM_SPECIAL` (`VM_PFNMAP`, `VM_MIXEDMAP`, `VM_DONTEXPAND` and `VM_IO`). A
/// device's or a driver's memory and the vDSO are mapped whole when the
/// mapping is made, and a stack guard gap has no pages; a mapping of a file's
/// cache faults its pages in from the file (`FILE_DEMAND`), although memory
/// does not account for them either (`LOCK_EXEMPT`).
#[inline]
fn vma_is_special(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::LOCK_EXEMPT) && !perms.contains(RegionPerms::FILE_DEMAND)
}

/// A shared mapping whose page, once it is no longer recorded, is asked of its
/// file again at the next fault (`FILE_DEMAND`), rather than one whose pages
/// were all handed over when it was made.
#[inline]
fn refaults_from_file(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::SHARED) && perms.contains(RegionPerms::FILE_DEMAND)
}

/// A frame that is no page of memory but a device's: what Linux maps with
/// `VM_PFNMAP`.
#[inline]
fn is_device_page(perms: RegionPerms, phys: PhysAddr) -> bool {
    perms.contains(RegionPerms::LOCK_EXEMPT) && !crate::frame::is_system_ram(phys)
}

/// A mapping of something that is not memory, whose pages reclaim and the
/// discarding advices leave alone: Linux `VM_PFNMAP`. A file's or a shared
/// object's pages are RAM although their owner keeps them
/// ([`RegionPerms::PINNABLE_RAM`]), and a stack guard has no pages.
#[inline]
fn is_device_mapping(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::LOCK_EXEMPT)
        && !perms.contains(RegionPerms::PINNABLE_RAM)
        && !perms.contains(RegionPerms::STACK_GUARD)
}

/// `pte_needs_soft_dirty_wp`: soft-dirty tracking has to see the next store to
/// this page, so no leaf may let one through unseen. It leaves device pages
/// alone (`clear_refs_test_walk`).
#[inline]
fn needs_soft_dirty_wp(perms: RegionPerms, marks: PageMarks, phys: PhysAddr) -> bool {
    perms.contains(RegionPerms::SOFT_CLEAN)
        && !marks.contains(PageMarks::SOFT_DIRTY)
        && !is_device_page(perms, phys)
}

/// A page of a [`RegionPerms::PFN_MKWRITE`] mapping that no store has reached:
/// its driver has to hear of the first one, so no leaf of it lets one through
/// (`vma_wants_writenotify` with `vm_ops->pfn_mkwrite`).
#[inline]
fn awaits_pfn_mkwrite(perms: RegionPerms, marks: PageMarks) -> bool {
    perms.contains(RegionPerms::PFN_MKWRITE) && !marks.contains(PageMarks::DIRTY)
}

/// Whether a demand fill may map the zero page ([`crate::frame::zero_page`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ZeroPage {
    /// For a load from private anonymous memory, as `do_anonymous_page` does:
    /// what faults, populates and `get_user_pages` take.
    ForLoads,
    /// Never: the page is backed with memory of its own, as the kernel's own
    /// [`AddressSpace::demand_alloc_page`] promises.
    Never,
}

/// Why a page is mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageAccess {
    /// For a load.
    Read,
    /// For a store (Linux `FAULT_FLAG_WRITE`).
    Write,
    /// To have the mapping populated (`mlock`, `MAP_POPULATE`). Linux
    /// `populate_vma_page_range` stores to private writable mappings "to break
    /// COW in advance" and loads from others, so as not to dirty a shared file.
    Populate,
    /// Along with another page that a fault was for.
    Around,
}

impl PageAccess {
    /// `write` as the fault reports it.
    #[inline]
    pub const fn from_write(write: bool) -> Self {
        if write {
            Self::Write
        } else {
            Self::Read
        }
    }

    /// Whether this is a store in a mapping with `perms`.
    #[inline]
    const fn stores(self, perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::WRITE)
            && match self {
                Self::Write => true,
                Self::Populate => !perms.contains(RegionPerms::SHARED),
                Self::Read | Self::Around => false,
            }
    }

    /// Whether the running thread may make this access in a mapping with `perms`
    /// at all: not under `PROT_NONE`, and not if its protection keys forbid it
    /// (Linux `check_vma_flags`). Whoever populates a mapping has to ask, for no
    /// fault does it then.
    pub fn permitted(self, perms: RegionPerms) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::pku;
            if pku::enabled() {
                // SAFETY: CPL0, and CR4.PKE is set.
                let pkru = unsafe { pku::read() };
                if !pku::allows(pkru, perms.pkey(), self.stores(perms)) {
                    return false;
                }
            }
        }
        perms.prot_only().0 != 0
    }

    /// What the access leaves on its page: `mk_pte`, which is young, and for a
    /// store `pte_mkdirty`. A page that was only mapped along is old where the
    /// hardware says by itself that it was touched after all, so that reclaim
    /// can tell, and young where that would cost a fault (Linux
    /// `arch_wants_old_prefaulted_pte`).
    #[inline]
    fn marks(self, stored: bool) -> PageMarks {
        match self {
            _ if stored => PageMarks::WRITTEN,
            #[cfg(target_arch = "aarch64")]
            Self::Around if narf_arch::aarch64::hafdbs::access_flag() => PageMarks::NONE,
            _ => PageMarks::YOUNG,
        }
    }
}

/// The flags of the leaf for `access` to the page `phys` with `marks`, and the
/// marks the page has from then on.
///
/// A store that the leaf cannot let through has not happened: one to a page
/// shared by fork faults again and gets a copy, and only that one is written.
/// The first store to a file's shared page is reported to the file here, under
/// the region lock, as `do_shared_fault` does it, so it does not fault twice;
/// a shmem page is marked dirty.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn leaf_for_access(
    perms: RegionPerms,
    phys: PhysAddr,
    marks: PageMarks,
    access: PageAccess,
) -> (crate::paging::PtFlags, PageMarks) {
    let stores = access.stores(perms);
    // A page whose driver has not heard of a store yet is mapped read-only:
    // the store faults again, and `write_fault` asks the driver first.
    let writable = !awaits_pfn_mkwrite(perms, marks)
        && (user_page_writable(perms, phys)
            || stores && is_external_shared(perms) && shared_page_write_notify(phys));
    // `fault_dirty_shared_page`: a store faults a shmem page in, which has no
    // write notification to learn of it later.
    if stores && writable && vma_is_shmem(perms) {
        crate::page_flags::mark_dirty(phys);
    }
    let marks = marks.with(access.marks(stores && writable));
    (user_leaf_flags(perms, writable, phys, marks), marks)
}

/// The state a leaf has that its page must not lose with it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub(crate) fn leaf_marks(flags: crate::paging::PtFlags) -> PageMarks {
    PageMarks::from_leaf(flags.young(), flags.dirty())
}

/// Take the leaf of `page` away if it maps `frame`, and return what it was with
/// the last of what the hardware recorded in it: the start of a page's move to
/// another frame (`try_to_migrate_one`). This CPU's translation is retired, on
/// aarch64 every CPU's.
///
/// # Safety
/// `root` is the live root of an address space whose region lock is held.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) unsafe fn take_leaf(
    root: PhysAddr,
    page: VirtAddr,
    frame: PhysAddr,
) -> Option<crate::paging::PtFlags> {
    use crate::paging::{update_4kb_range_existing, LeafUpdate};
    let mut taken = None;
    // SAFETY: forwarded; removing a leaf takes rights away.
    let _ = unsafe {
        update_4kb_range_existing(
            root,
            page,
            1,
            true,
            |_, mapped, _| {
                if mapped == frame {
                    LeafUpdate::Remove
                } else {
                    LeafUpdate::Keep
                }
            },
            |_, _, old| taken = Some(old),
        )
    };
    taken
}

/// Map `page` to `frame` as [`take_leaf`] found it: with the rights it had, and
/// neither older nor cleaner (`remove_migration_pte`). `marks` are the page's.
///
/// # Safety
/// As [`take_leaf`], and the mapping owns `frame`, which has the contents of
/// the one taken. The old translation is gone from every CPU if it let a store
/// through.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe fn put_leaf(
    root: PhysAddr,
    page: VirtAddr,
    perms: RegionPerms,
    frame: PhysAddr,
    marks: PageMarks,
    taken: crate::paging::PtFlags,
) -> Result<(), AddressSpaceError> {
    let flags = user_leaf_flags(perms, taken.writable(), frame, marks).with_state_of(taken);
    // SAFETY: forwarded.
    unsafe { crate::paging::map_4kb(root, page, frame, flags) }
        .map_err(|_| AddressSpaceError::NotImplemented)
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

    /// The marks of page `index`.
    #[inline]
    pub fn marks_at(&self, index: usize) -> PageMarks {
        self.phys.marks(index)
    }

    /// Whether page `index` was referenced since this was last asked: its
    /// leaf, if it has one, or its marks say so (`folio_referenced`). No TLB
    /// flush: a CPU that still has the old translation may touch the page
    /// unseen, which reclaim can live with (`ptep_clear_flush_young` on x86).
    ///
    /// # Safety
    /// `root` is the live root of the address space this region is in, whose
    /// region lock the caller holds.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn test_and_clear_young(&self, root: PhysAddr, index: usize) -> bool {
        let marked = self.marks_at(index).contains(PageMarks::YOUNG);
        if marked {
            self.phys.remove_marks(index, PageMarks::YOUNG);
        }
        let at = VirtAddr::new(self.base.as_u64() + ((index as u64) << 12));
        // SAFETY: forwarded.
        let touched = unsafe { crate::paging::test_and_clear_accessed(root, at) };
        marked || touched == Some(true)
    }

    /// Publish another page into a slot reserved before entering the
    /// allocator/filesystem, with the marks it comes with. Never allocates.
    fn publish_backing(&mut self, index: usize, phys: PhysAddr, marks: PageMarks) {
        assert!(
            self.phys.publish(index, phys, marks),
            "backing publication without reservation"
        );
    }

    /// Move page `index` to another frame, or clear existing backing. The
    /// page's marks stay: it is the same page after a migration, and while it
    /// is in swap they are its swap entry's. Never allocates; a nonzero store
    /// into an absent block is a broken reservation invariant. Clearing a hole
    /// is a no-op.
    fn store_backing(&mut self, index: usize, phys: PhysAddr) {
        if let Some(slot) = self.phys.get_mut(index) {
            *slot = phys;
        } else {
            assert_eq!(
                phys.raw(),
                0,
                "nonzero backing publication without reservation"
            );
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
    loose_frames: Vec<crate::frame::PhysFrame>,
    pages: u64,
}

impl DeferredFlush {
    /// Drain threshold in 4 KiB pages: one tag-wide broadcast per this much
    /// quarantined memory. 512 pages (2 MiB) matches the ranged-flush
    /// ceiling — past it a single flush was already tag-wide, so batching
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
    let head_pages = ((split_lo - rb) >> 12) as usize;
    let middle_pages = ((split_hi - split_lo) >> 12) as usize;
    let tail_pages = ((re - split_hi) >> 12) as usize;
    let head = if head_pages == 0 {
        None
    } else {
        Some(Region {
            base: region.base,
            len: head_pages as u64 * 4096,
            perms: region.perms,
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
            perms: region.perms,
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
#[derive(Clone, Debug)]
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
    /// The page-aligned user VAs whose leaf is a swap entry, and whose
    /// `Region::phys` slot is 0. Kept under the same lock as `Region::phys` so
    /// the two authorities can never disagree at a visible transaction
    /// boundary.
    swap_pages: BTreeSet<u64>,
    /// Page-aligned user VAs carrying an `MADV_GUARD_INSTALL` marker — the
    /// analogue of Linux's guard PTE marker. A guarded page has no backing
    /// (private) or no leaf (shared) and every fault on it is `GuardPage`.
    /// Keyed by VA like `swap_pages`, but unlike swap it cannot make the
    /// structural paths refuse: fork copies markers, mremap moves them and
    /// munmap drops them, exactly as Linux treats the PTE markers. Splits,
    /// merges, mprotect and MADV_DONTNEED keep VAs, so they leave it alone.
    guard_pages: BTreeSet<u64>,
    /// Maintained Linux mm-counters (total_vm/locked_vm/data_vm/RSS). See
    /// [`RegionAcct`] for the maintenance contract. Replaces the former lazy
    /// `mapped_bytes_cache`: the cache was invalidated by every mutation, so
    /// a mutate-then-read pattern (the stress-ng --mlock loop, one mmap+mlock
    /// then one /proc status read per bogo op) recomputed an O(regions) walk
    /// per op — quadratic as the table grew.
    acct: RegionAcct,
    /// Cumulative bytes in the exact-adjacent stack chain at `base`.
    /// Automatic growth moves the chain base monotonically downward and can
    /// update this in O(1); any other VMA mutation invalidates it.
    stack_chain_cache: Cell<Option<(u64, u64)>>,
    /// Next virtual page examined by anonymous CLOCK reclaim.
    ///
    /// Reclaim must rotate through the address space instead of restarting at
    /// its first VMA on every wake.  Once an early prefix has been swapped,
    /// repeatedly walking those zero slots makes sustained pressure quadratic
    /// in RSS and can prevent a faulting process from reaching its timeout or
    /// the OOM path.  The cursor is protected by the region-table lock and is
    /// only an approximate policy hint: VMA mutations may leave it in a hole,
    /// which the ordered scan handles by seeking to the next region.
    anon_reclaim_cursor: Cell<u64>,
}

#[derive(Clone, Debug)]
struct RegionEntry {
    region: Region,
    mapping_id: u64,
}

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
    /// Bytes in synthetic STACK_GUARD entries — excluded from
    /// `accounted_mapped_bytes` (Linux's guard gap is not a VMA).
    guard_bytes: u64,
    /// Bytes in LOCKED regions, excluding LOCK_EXEMPT/STACK_GUARD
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
    /// Linux `mm->hiwater_rss`: the most `resident_pages` has been, noted
    /// before it goes down.
    peak_resident_pages: u64,
    /// Linux `mm->hiwater_vm`, the same for `mapped_bytes`.
    peak_mapped_bytes: u64,
}

/// Nonzero backing slots in a phys list — a region's resident-page count.
/// The zero page is in no RSS (`do_anonymous_page` counts no page for it).
#[inline]
fn resident_count(phys: &RegionBacking) -> u64 {
    phys.indexed()
        .filter(|(_, phys)| phys.raw() != 0 && !crate::frame::is_zero_page(**phys))
        .count() as u64
}

/// The file's pages in the backing of a private mapping with `perms`, which
/// its RSS counts as file pages (`MM_FILEPAGES`).
#[inline]
fn private_file_count(perms: RegionPerms, phys: &RegionBacking) -> u64 {
    if !maps_file_pages_privately(perms) {
        return 0;
    }
    private_file_pages(perms, phys.indexed().map(|(_, phys)| phys)).count() as u64
}

/// A fresh private copy of a pinned page for a fork child. The copy is a
/// snapshot: concurrent DMA into the pinned page after this point is the
/// parent's, exactly as Linux's copy_present_page.
fn copy_pinned_for_child(source: PhysAddr) -> Result<PhysAddr, AddressSpaceError> {
    let frame =
        crate::frame::alloc_user_frame_urgent().map_err(|_| AddressSpaceError::AllocationFailed)?;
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
                || perms.contains(RegionPerms::PINNABLE_RAM))
            && !perms.contains(RegionPerms::STACK_GUARD)
    }

    fn data_stack_accountable(perms: RegionPerms) -> bool {
        !perms.contains(RegionPerms::STACK_GUARD)
            && (perms.contains(RegionPerms::STACK_SEGMENT)
                || (perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::SHARED)))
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

    /// Of the resident pages of a private mapping, `pages` are the file's
    /// (`MM_FILEPAGES` rather than `MM_ANONPAGES`).
    #[inline]
    fn add_private_file(&mut self, pages: u64) {
        self.shared_resident_pages = self.shared_resident_pages.saturating_add(pages);
    }

    #[inline]
    fn sub_private_file(&mut self, pages: u64) {
        self.shared_resident_pages = self.shared_resident_pages.saturating_sub(pages);
    }

    /// One more resident page, `phys`, in a mapping with `perms`: in no RSS
    /// if it is the zero page, a file page if it is a file's.
    fn add_resident_page(&mut self, perms: RegionPerms, phys: PhysAddr) {
        if crate::frame::is_zero_page(phys) {
            return;
        }
        self.add_resident(perms, 1);
        if private_file_page(perms, phys) {
            self.add_private_file(1);
        }
    }

    /// [`Self::add_resident_page`] undone.
    fn sub_resident_page(&mut self, perms: RegionPerms, phys: PhysAddr) {
        if crate::frame::is_zero_page(phys) {
            return;
        }
        self.sub_resident(perms, 1);
        if private_file_page(perms, phys) {
            self.sub_private_file(1);
        }
    }

    /// The resident pages of `phys`, backing of a mapping with `perms`.
    fn add_resident_backing(&mut self, perms: RegionPerms, phys: &RegionBacking) {
        self.add_resident(perms, resident_count(phys));
        self.add_private_file(private_file_count(perms, phys));
    }

    fn sub_resident_backing(&mut self, perms: RegionPerms, phys: &RegionBacking) {
        self.sub_resident(perms, resident_count(phys));
        self.sub_private_file(private_file_count(perms, phys));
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
        vma_is_shmem(perms)
    }

    /// `is_stack_mapping`.
    #[inline]
    fn stack_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::STACK_SEGMENT) && !perms.contains(RegionPerms::STACK_GUARD)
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
            (&mut self.guard_bytes, add.guard_bytes, sub.guard_bytes),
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
        perms.contains(RegionPerms::LOCKED)
            && !perms.contains(RegionPerms::LOCK_EXEMPT)
            && !perms.contains(RegionPerms::STACK_GUARD)
    }

    #[inline]
    fn wnx_accountable(perms: RegionPerms) -> bool {
        perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::EXEC)
    }

    /// Add the len/perms-derived contribution (everything except resident).
    #[inline]
    fn add_flat(&mut self, perms: RegionPerms, len: u64) {
        self.mapped_bytes = self.mapped_bytes.saturating_add(len);
        if perms.contains(RegionPerms::STACK_GUARD) {
            self.guard_bytes = self.guard_bytes.saturating_add(len);
        }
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
    }

    #[inline]
    fn sub_flat(&mut self, perms: RegionPerms, len: u64) {
        // `update_hiwater_vm`.
        self.peak_mapped_bytes = self.peak_mapped_bytes.max(self.mapped_bytes);
        self.mapped_bytes = self.mapped_bytes.saturating_sub(len);
        if perms.contains(RegionPerms::STACK_GUARD) {
            self.guard_bytes = self.guard_bytes.saturating_sub(len);
        }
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
    }

    #[inline]
    fn add_region(&mut self, region: &Region) {
        self.add_flat(region.perms, region.len);
        self.add_resident_backing(region.perms, &region.phys);
    }

    #[inline]
    fn sub_region(&mut self, region: &Region) {
        self.sub_flat(region.perms, region.len);
        self.sub_resident_backing(region.perms, &region.phys);
    }
}

impl Default for RegionTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The pages of a range that are in swap, while the range moves.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct SwapMove {
    /// Where they are, ascending.
    from: Vec<VirtAddr>,
    /// Where those of them go that do not end with the move, which are the
    /// first ones.
    to: Vec<VirtAddr>,
    /// Their entries.
    entries: Vec<crate::swap::SwapPte>,
}

impl RegionTable {
    fn try_new() -> Result<Self, AddressSpaceError> {
        Ok(Self {
            by_base: RegionIndex::new(),
            next_mapping_id: 1,
            future_lock: FutureLockPolicy::None,
            demand_pages: DemandClaims::try_new()?,
            cow_pages: BTreeMap::new(),
            swap_pages: BTreeSet::new(),
            guard_pages: BTreeSet::new(),
            acct: RegionAcct::default(),
            stack_chain_cache: Cell::new(None),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            anon_reclaim_cursor: Cell::new(0),
        })
    }

    fn new() -> Self {
        Self::try_new().expect("allocate pre-sized address-space metadata")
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
            swap_pages: BTreeSet::new(),
            guard_pages: BTreeSet::new(),
            acct: RegionAcct::default(),
            stack_chain_cache: Cell::new(None),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            anon_reclaim_cursor: Cell::new(0),
        }
    }

    #[inline]
    fn invalidate_region_caches(&self) {
        self.stack_chain_cache.set(None);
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
            // `change_pte_range` for `MM_CP_PROT_NUMA` leaves the zero page and
            // KSM pages alone. A file's page in a private mapping is left alone
            // too: its owner moves it, for all of its mappings.
            let Some((index, _)) = region
                .phys
                .indexed_range(first_index, region.phys.len())
                .find(|(_, phys)| {
                    phys.raw() != 0
                        && !copied_on_store(region.perms, **phys)
                        && !crate::ksm::is_merged(**phys)
                })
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
                || region.perms.contains(RegionPerms::STACK_GUARD)
                || region.perms.contains(RegionPerms::LOCK_EXEMPT)
                || !PageAccess::Populate.permitted(region.perms)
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
            // So is the zero page or a file's page where population stores
            // (`populate_vma_page_range` breaks COW in advance).
            let stores = PageAccess::Populate.stores(region.perms);
            if let Some(i) = (first..first + count).find(|&i| {
                region
                    .phys
                    .get(i)
                    .is_none_or(|p| p.raw() == 0 || stores && copied_on_store(region.perms, *p))
                    && !self.guard_pages.contains(&(rb + (i as u64) * 4096))
            }) {
                return Some(page + ((i - first) as u64) * 4096);
            }
        }
        None
    }

    /// Remove and return the guard markers in `[lo, hi)`.
    fn take_guards(&mut self, lo: u64, hi: u64) -> BTreeSet<u64> {
        let mut from_lo = self.guard_pages.split_off(&lo);
        let mut from_hi = from_lo.split_off(&hi);
        self.guard_pages.append(&mut from_hi);
        from_lo
    }

    /// Drop the guard markers in `[lo, hi)` — the range stopped being
    /// mapped (munmap, MAP_FIXED replacement, an mremap source or a
    /// truncated tail), which takes Linux's PTE markers with it.
    fn drop_guards(&mut self, lo: u64, hi: u64) {
        if lo < hi && !self.guard_pages.is_empty() {
            drop(self.take_guards(lo, hi));
        }
    }

    /// Move the guard markers of `[lo, hi)` by `new_lo - lo` (mremap moves
    /// the PTE markers with the pages).
    fn move_guards(&mut self, lo: u64, hi: u64, new_lo: u64) {
        if lo >= hi || self.guard_pages.is_empty() {
            return;
        }
        for page in self.take_guards(lo, hi) {
            self.guard_pages.insert(page - lo + new_lo);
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
            .insert_reserved(
                base,
                RegionEntry {
                    region,
                    mapping_id: id,
                },
            )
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
        self.by_base.push_sorted_reserved(
            base,
            RegionEntry {
                region,
                mapping_id: id,
            },
        );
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

    /// Whether two VMAs, `left` ending where `right` starts, may become one
    /// as far as their flags go (`is_mergeable_vma`). Both have to be
    /// ordinary private anonymous memory (`ANON_MERGEABLE`, none of the
    /// `VM_SPECIAL`-like kinds), and their flags equal but for the sticky
    /// ones Linux ignores (`VMA_STICKY_FLAGS`): `COW`, and `SOFT_CLEAN`, the
    /// inverse of `VM_SOFTDIRTY`. Protection, lock state, pkey, memory type
    /// and every madvise flag are compared. A file mapping never merges here,
    /// so there is no file or offset to compare; NARF has no `anon_vma`,
    /// userfaultfd context or anonymous VMA name, and the range policy is the
    /// caller's to compare (`mergeable`, [`install_vma_merge_hook`]).
    #[inline]
    fn merge_compatible(left: RegionPerms, right: RegionPerms) -> bool {
        let special = RegionPerms::SHARED.0
            | RegionPerms::FILE_DEMAND.0
            | RegionPerms::BRK_HEAP.0
            | RegionPerms::LOCK_EXEMPT.0
            | RegionPerms::STACK_GUARD.0
            | RegionPerms::STACK_SEGMENT.0
            | RegionPerms::SYSV_SHM.0
            | RegionPerms::SHMEM.0
            | RegionPerms::EXTERNAL_REFS.0
            | RegionPerms::PFN_MKWRITE.0;
        let sticky = RegionPerms::COW.0 | RegionPerms::SOFT_CLEAN.0;
        left.contains(RegionPerms::ANON_MERGEABLE)
            && (left.0 | right.0) & special == 0
            && (left.0 ^ right.0) & !sticky == 0
    }

    /// `vma_merge_existing_range` at `boundary`: the VMA starting there joins
    /// the one ending there, if [`Self::merge_compatible`] and
    /// `mergeable(boundary)` allow it. The left VMA keeps its base, so its
    /// pages keep their offsets; the right one's backing, reserved slots and
    /// per-page marks move to the offsets after them. The merged VMA has the
    /// sticky flags of both (`COW` if either has it, `SOFT_CLEAN` only if
    /// both have it, as `VM_SOFTDIRTY` is OR-ed), and claims in flight on
    /// either retry ([`Self::invalidate_mapping`]). `false`, with nothing
    /// changed, when they may not merge or the backing cannot grow. Costs
    /// the right VMA's allocated backing slots.
    fn try_merge_at(&mut self, boundary: u64, mergeable: &dyn Fn(u64) -> bool) -> bool {
        let Some((left_base, left_pages, left_perms)) = self
            .by_base
            .predecessor(boundary)
            .and_then(|(base, entry)| {
                let left = &entry.region;
                (base.saturating_add(left.len) == boundary).then_some((
                    base,
                    (left.len >> 12) as usize,
                    left.perms,
                ))
            })
        else {
            return false;
        };
        if !self
            .get(boundary)
            .is_some_and(|right| Self::merge_compatible(left_perms, right.perms))
            || !mergeable(boundary)
        {
            return false;
        }
        // Grow the left backing before the table changes, so that a failed
        // allocation leaves both VMAs as they were.
        let right_phys = core::mem::take(
            &mut self
                .by_base
                .get_mut(boundary)
                .expect("merge source disappeared")
                .region
                .phys,
        );
        let grown = self
            .by_base
            .get_mut(left_base)
            .expect("merge destination disappeared")
            .region
            .phys
            .try_append_at(left_pages, &right_phys);
        if grown.is_err() {
            self.by_base
                .get_mut(boundary)
                .expect("merge source disappeared")
                .region
                .phys = right_phys;
            return false;
        }
        // Nothing a counter sees changes: the right VMA's length and resident
        // pages are the left one's now, under flags that count the same.
        // Its claims in flight are cancelled with the left one's below.
        self.invalidate_region_caches();
        let right = self
            .by_base
            .remove(boundary)
            .expect("merge source disappeared")
            .region;
        let left = self
            .get_mut(left_base)
            .expect("merge destination disappeared");
        left.len = left.len.saturating_add(right.len);
        left.perms.0 |= right.perms.0 & RegionPerms::COW.0;
        left.perms.0 &= right.perms.0 | !RegionPerms::SOFT_CLEAN.0;
        self.invalidate_mapping(left_base);
        true
    }

    /// [`Self::try_merge_at`] at every VMA boundary in `[lo, hi]`, both ends
    /// included: after a change of flags over `[lo, hi)`, the VMAs there merge
    /// with each other and with their outer neighbours wherever they may, as
    /// `vma_modify` merges each VMA it changes with `prev` and `next`. A VMA
    /// whose flags did not change has equal ones to the VMAs Linux would have
    /// merged it with, so merging at its boundaries too only finds what Linux
    /// keeps merged already.
    fn merge_range(&mut self, lo: u64, hi: u64, mergeable: &dyn Fn(u64) -> bool) {
        let mut at = lo;
        while let Some((base, end)) = self
            .by_base
            .successor_or_equal(at)
            .map(|(base, entry)| (base, base.saturating_add(entry.region.len)))
        {
            if base > hi || end <= base {
                break;
            }
            // Merged or not, the next boundary is where this VMA ends.
            self.try_merge_at(base, mergeable);
            at = end;
        }
    }

    /// Coalesce a freshly inserted private anonymous VMA with its neighbours
    /// (`vma_merge_new_range`). No mapping fails because the merge cannot
    /// allocate; the VMAs then stay apart, with the same meaning.
    /// `mergeable(boundary)` may refuse a merge at either boundary for what
    /// the layers above keep ([`install_vma_merge_hook`]).
    ///
    /// LINUX-GAP: at `mmap` only VMAs whose backing covers every page merge.
    /// Splitting a VMA copies its allocated backing slots (Linux splits in
    /// O(log n)), so merging sparse neighbours here would make every partial
    /// `munmap` of a run of adjacent lazy mappings cost the whole run's
    /// resident pages (971a908f1). Flag changes merge sparse VMAs
    /// ([`Self::merge_range`]).
    fn coalesce_anonymous_around(&mut self, base: u64, mergeable: &dyn Fn(u64) -> bool) {
        let dense = |region: &Region| region.phys.len() == (region.len >> 12) as usize;
        let Some(end) = self
            .get(base)
            .filter(|&current| dense(current))
            .map(|current| base.saturating_add(current.len))
        else {
            return;
        };
        if self
            .predecessor(base)
            .is_some_and(|left| left.base.as_u64().saturating_add(left.len) == base && dense(left))
        {
            self.try_merge_at(base, mergeable);
        }
        if self.get(end).is_some_and(dense) {
            self.try_merge_at(end, mergeable);
        }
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
                && !region.perms.contains(RegionPerms::STACK_GUARD)
            {
                let begin = lo.max(region.base.as_u64());
                let end = hi.min(region.base.as_u64().saturating_add(region.len));
                total = total.saturating_add(end.saturating_sub(begin));
            }
        });
        total
    }

    fn mapped_bytes(&self) -> u64 {
        self.acct.mapped_bytes
    }

    /// Bytes represented by Linux-style VMAs for resource-limit accounting.
    ///
    /// NARF keeps a synthetic inaccessible stack-guard entry in the region
    /// table. Linux's stack guard gap is not a VMA and therefore contributes
    /// neither to `mm->total_vm` (`RLIMIT_AS`) nor to the bytes charged by
    /// `mlockall(MCL_CURRENT)`. Keep the raw `mapped_bytes` statistic intact,
    /// but exclude that internal sentinel at admission boundaries.
    fn accounted_mapped_bytes(&self) -> u64 {
        self.acct.mapped_bytes.saturating_sub(self.acct.guard_bytes)
    }

    /// Linux `data_vm`: private writable mappings which are not stacks.
    fn data_mapped_bytes(&self) -> u64 {
        self.iter()
            .filter(|region| {
                region.perms.contains(RegionPerms::WRITE)
                    && !region.perms.contains(RegionPerms::SHARED)
                    && !region.perms.contains(RegionPerms::STACK_SEGMENT)
                    && !region.perms.contains(RegionPerms::STACK_GUARD)
            })
            .fold(0, |total, region| total.saturating_add(region.len))
    }

    /// Bytes in the exact-adjacent stack chain beginning at `base`.
    fn contiguous_stack_bytes_from(&self, base: u64) -> u64 {
        if let Some((cached_base, bytes)) = self.stack_chain_cache.get() {
            if cached_base == base {
                return bytes;
            }
        }
        let mut cursor = base;
        let mut total = 0u64;
        while let Some(region) = self.get(cursor) {
            if !region.perms.contains(RegionPerms::STACK_SEGMENT) {
                break;
            }
            total = total.saturating_add(region.len);
            cursor = cursor.saturating_add(region.len);
        }
        self.stack_chain_cache.set(Some((base, total)));
        total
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
    /// The page is in swap: it went there after the fault looked. The caller
    /// takes it from there (`do_swap_page`).
    Swapped,
    /// This caller owns the slow path and may leave the region lock.
    Owner {
        ticket: u64,
        file_backed: bool,
        externally_owned: bool,
        external_refs: bool,
        /// The mapping's, when the page was claimed.
        perms: RegionPerms,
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
    /// The mapping's, when the page was claimed.
    perms: RegionPerms,
}

static NEXT_COW_TICKET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// An owned hardware huge-page mapping, a hugetlb VMA. Each page present is
/// installed as one architecture block/huge leaf; it is never represented as
/// base-page PTEs.
#[derive(Debug, PartialEq, Eq)]
pub struct HugeRegion {
    pub base: VirtAddr,
    pub len: u64,
    pub perms: RegionPerms,
    pub size: crate::hugepage::HugeSize,
    /// The huge page at each index of the mapping: `None` until a fault brings
    /// it in (`hugetlb_no_page`), and again once `MADV_DONTNEED` has dropped a
    /// private one.
    pub frames: Vec<Option<crate::hugepage::HugeFrame>>,
    /// The indices whose page the reservation taken at `mmap` still owes
    /// (`hugetlb_reserve_pages`; for a private mapping, those its `resv_map`
    /// has no entry for). A fault there takes its page out of the reservation;
    /// closing the VMA gives back what is left (`hugetlb_vm_op_close`). The
    /// reservation moves with the pages (`mremap`) and is not inherited by a
    /// fork child.
    pub reserved: Vec<bool>,
}

impl HugeRegion {
    /// A mapping whose every page is present: `frames`, in order, from `base`.
    pub fn resident(
        base: VirtAddr,
        perms: RegionPerms,
        size: crate::hugepage::HugeSize,
        frames: Vec<crate::hugepage::HugeFrame>,
    ) -> Self {
        let pages = frames.len();
        Self {
            base,
            len: pages as u64 * size.bytes(),
            perms,
            size,
            frames: frames.into_iter().map(Some).collect(),
            reserved: alloc::vec![false; pages],
        }
    }

    /// A mapping of `len` bytes with no page yet. With `reserved`, each page is
    /// owed by a reservation the caller took for all of them
    /// ([`crate::hugetlb::reserve_pages`]), which the mapping now holds;
    /// without (`MAP_NORESERVE`), a fault takes what the pool has free.
    pub fn unpopulated(
        base: VirtAddr,
        len: u64,
        perms: RegionPerms,
        size: crate::hugepage::HugeSize,
        reserved: bool,
    ) -> Self {
        let pages = (len / size.bytes()) as usize;
        Self {
            base,
            len,
            perms,
            size,
            frames: alloc::vec![None; pages],
            reserved: alloc::vec![reserved; pages],
        }
    }

    /// Bytes in one page of the mapping.
    #[inline]
    pub fn page_size(&self) -> u64 {
        self.size.bytes()
    }

    /// The pages present, with their index.
    pub fn present(&self) -> impl Iterator<Item = (usize, crate::hugepage::HugeFrame)> + '_ {
        self.frames
            .iter()
            .enumerate()
            .filter_map(|(index, frame)| frame.map(|frame| (index, frame)))
    }

    /// Base pages the mapping has present.
    pub fn resident_base_pages(&self) -> u64 {
        (self.present().count() as u64).saturating_mul(self.size.base_frames())
    }

    /// The page that covers `va`, if `va` lies in the mapping and the page is
    /// present.
    pub fn frame_at(&self, va: u64) -> Option<crate::hugepage::HugeFrame> {
        let offset = va.checked_sub(self.base.as_u64())?;
        if offset >= self.len {
            return None;
        }
        self.frames
            .get((offset / self.page_size()) as usize)
            .copied()
            .flatten()
    }

    /// Cut the pages from index `at` on off into a mapping of their own, with
    /// their reservation (`__split_vma`). Changes no leaf.
    pub(crate) fn try_split_off(&mut self, at: usize) -> Result<HugeRegion, AddressSpaceError> {
        let at = at.min(self.frames.len());
        let rest = self.frames.len() - at;
        let mut frames = Vec::new();
        let mut reserved = Vec::new();
        frames
            .try_reserve_exact(rest)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        reserved
            .try_reserve_exact(rest)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        frames.extend(self.frames.drain(at..));
        reserved.extend(self.reserved.drain(at..));
        let head = at as u64 * self.page_size();
        let tail = HugeRegion {
            base: VirtAddr::new(self.base.as_u64() + head),
            len: self.len - head,
            perms: self.perms,
            size: self.size,
            frames,
            reserved,
        };
        self.len = head;
        Ok(tail)
    }

    /// Give back what the mapping holds once no leaf maps it any more: this
    /// mapping's reference to every page present, and the reservation it
    /// still owes (`hugetlb_vm_op_close`).
    pub fn release(self) {
        let owed = self.reserved.iter().filter(|&&owed| owed).count();
        for frame in self.frames.into_iter().flatten() {
            crate::hugepage::free_hugepage(frame);
        }
        crate::hugetlb::unreserve_pages(self.size, owed);
    }
}

/// Why [`AddressSpace::pin_user_page`] did not get its page.
enum PinRefusal {
    Unpinnable,
    /// Nothing backs it yet, or it is in swap.
    Absent,
    /// Its leaf does not let a store through, though the mapping does.
    WriteProtected,
    /// A pin to read a private page that others map too: the pin would not
    /// see this process's next store (`gup_must_unshare`).
    Shared,
}

/// Whether a private page is this mapping's alone (`PageAnonExclusive`): no
/// reference to it but the mapping's, its pins and the swap cache's.
fn anon_exclusive(phys: PhysAddr) -> bool {
    let count = crate::frame::cow::count(phys);
    let pins = crate::frame::cow::pin_count(phys);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let cached = crate::swap::cache_refs(phys).unwrap_or(0);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let cached = 0;
    count.saturating_sub(pins).saturating_sub(cached) <= 1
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
    Base,
    Huge(crate::hugepage::HugeFrame),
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
            UserPageOwner::Huge(frame) => crate::hugepage::free_hugepage(frame),
        }
    }
}

/// Pin markers of up to 64 consecutive backing slots (bit `i` for
/// `slots[i]`), gathered under the region lock before a page-table walk:
/// the walk's predicate runs under the root lock, where reading a spill pin
/// marker (behind its own lock) is not allowed.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn pinned_slots_mask(slots: &[PhysAddr]) -> u64 {
    slots_mask(slots, crate::frame::cow::is_pinned)
}

/// The slots that have a frame, as [`pinned_slots_mask`].
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn backed_slots_mask(slots: &[PhysAddr]) -> u64 {
    slots_mask(slots, |_| true)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn slots_mask(slots: &[PhysAddr], of: impl Fn(PhysAddr) -> bool) -> u64 {
    debug_assert!(slots.len() <= 64);
    slots
        .iter()
        .enumerate()
        .filter(|(_, phys)| phys.raw() != 0 && of(**phys))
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
/// `(va, phys, flags, marks)` for a claimed, filled, ticket-valid page; a chunk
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
/// The caller derives the leaf flags as the per-page install closure in
/// [`Self::demand_alloc_range`] does (`leaf_for_access`), so a batched install
/// and a per-page install of the same page produce the same leaf. The scatter helper's local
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn install_demand_range(
    root: PhysAddr,
    pages: &[(u64, PhysAddr, crate::paging::PtFlags, PageMarks)],
) -> Result<Vec<bool>, AddressSpaceError> {
    use crate::paging::{map_4kb_scatter_range, translate};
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
    let mut flags: Vec<crate::paging::PtFlags> = Vec::new();
    let mut installed: Vec<bool> = Vec::new();
    if backing.try_reserve_exact(span).is_err()
        || flags.try_reserve_exact(span).is_err()
        || installed.try_reserve_exact(pages.len()).is_err()
    {
        return Err(AddressSpaceError::AllocationFailed);
    }
    backing.resize(span, PhysAddr::new(0));
    // Holes carry the first page's flags; flags_for never runs for a
    // zero entry, so the value is never used.
    flags.resize(span, pages[0].2);
    installed.resize(pages.len(), false);
    for &(va, phys, leaf, _) in pages.iter() {
        let slot = ((va - base) >> 12) as usize;
        backing[slot] = phys;
        flags[slot] = leaf;
    }
    // SAFETY: root is live per the caller contract; every non-zero
    // backing entry is a frame this batch owns; base is page-aligned
    // (claim VAs are page-aligned) and the span lies in the user half
    // (claimed inside regions there).
    let scatter = unsafe {
        map_4kb_scatter_range(root, VirtAddr::new(base), &backing, |index, _| flags[index])
    };
    match scatter {
        Ok(()) => installed.fill(true),
        Err(_) => {
            // Partial progress: reconcile by probing. A leaf present
            // with our phys was installed by this call; anything else
            // was not reached, or a peer's leaf is in the way.
            for (i, &(va, phys, ..)) in pages.iter().enumerate() {
                // SAFETY: as above; translate is a lock-free read walk.
                installed[i] = unsafe { translate(root, VirtAddr::new(va)) } == Some(phys);
            }
        }
    }
    Ok(installed)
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
///
/// `marks` are the page's, with those of the access the leaf is for. They give
/// the leaf its accessed and dirty bits, and whether soft-dirty tracking wants
/// it read-only whatever `writable` says.
#[cfg(target_arch = "x86_64")]
fn user_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
    marks: PageMarks,
) -> crate::x86_64::paging::PtFlags {
    use crate::x86_64::paging::PtFlags;
    let mut flags = PtFlags::USER;
    // No leaf of the zero page, nor of a file's page in a private mapping,
    // lets a store through (on aarch64 not even by way of DBM): the store
    // copies the page.
    let writable = writable && !copied_on_store(perms, phys);
    if writable && !needs_soft_dirty_wp(perms, marks, phys) && !awaits_pfn_mkwrite(perms, marks) {
        flags |= PtFlags::WRITABLE;
    }
    if marks.contains(PageMarks::YOUNG) {
        flags |= PtFlags::ACCESSED;
    }
    if marks.contains(PageMarks::DIRTY) {
        flags |= PtFlags::DIRTY;
    }
    if !perms.contains(RegionPerms::EXEC) {
        flags |= PtFlags::NO_EXEC;
    }
    flags |= PtFlags::pk(perms.pkey());
    flags | crate::memtype::x86_leaf_bits_4k(crate::memtype::effective_memory_type(perms, phys))
}

/// [`user_leaf_flags`] for a 2 MiB / 1 GiB leaf: the PAT bit moves from 7 to
/// 12 (Linux `protval_4k_2_large`) so it cannot collide with `HUGE_PAGE`. A
/// hugetlb page is never reclaimed or written back: it is young and dirty from
/// the start, and soft-dirty tracking leaves it alone (`vma_wants_writenotify`).
#[cfg(target_arch = "x86_64")]
fn user_huge_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::x86_64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys, PageMarks::WRITTEN).protval_4k_2_large()
}

/// [`user_leaf_flags`] for aarch64's descriptor bits.
///
/// aarch64 spells the same three decisions differently — EL0 access is an AP
/// field rather than a USER bit, and "not executable" is UXN plus PXN rather
/// than one NX bit — which is why the two arches' sites never shared code and
/// each accumulated its own dozen-odd copies.
///
/// The memory type comes from `phys` exactly as on x86_64. Write-back is
/// `AttrIndx` 0, which the paging layer's `ATTR_NORMAL` default already is,
/// so it contributes no bits; the other types select their `AttrIndx` and
/// force UXN|PXN. User leaves never select `ATTR_TAGGED`.
///
/// `marks` give the leaf its access flag and its dirty state. A page that the
/// mapping may write but that is clean is read-only in hardware, with DBM to
/// say that a store only has to be recorded (`set_access_flags_4kb`).
#[cfg(target_arch = "aarch64")]
fn user_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
    marks: PageMarks,
) -> crate::aarch64::paging::PtFlags {
    use crate::aarch64::paging::PtFlags;
    let mut flags = PtFlags::AP_RO_EL0;
    // No leaf of the zero page, nor of a file's page in a private mapping,
    // lets a store through (on aarch64 not even by way of DBM): the store
    // copies the page.
    let writable = writable && !copied_on_store(perms, phys);
    if writable && !needs_soft_dirty_wp(perms, marks, phys) && !awaits_pfn_mkwrite(perms, marks) {
        flags = flags | PtFlags::DBM;
    }
    if marks.contains(PageMarks::DIRTY) {
        flags = flags.written();
    }
    if marks.contains(PageMarks::YOUNG) {
        flags = flags | PtFlags::AF;
    }
    if !perms.contains(RegionPerms::EXEC) {
        flags = flags | PtFlags::UXN | PtFlags::PXN;
    } else if perms.contains(RegionPerms::GUARDED) {
        // Guarded Page: an indirect branch into this page must land on a `BTI`
        // (or `PACIASP`/`PACIBSP`) instruction or the CPU takes a Branch Target
        // Exception. Only meaningful on an executable page, hence the `else`.
        flags = flags | PtFlags::GUARDED;
    }
    flags | crate::memtype::aarch64_leaf_bits(crate::memtype::effective_memory_type(perms, phys))
}

/// aarch64 block descriptors carry the same attribute fields as pages. Young
/// and dirty from the start, as on x86_64.
#[cfg(target_arch = "aarch64")]
fn user_huge_leaf_flags(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
) -> crate::aarch64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys, PageMarks::WRITTEN)
}

/// Kernel-test view of the leaf encoder: the 4 KiB flags `perms` produces for
/// `phys`, exactly as every installer computes them.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[doc(hidden)]
pub fn __user_leaf_flags_for_test(
    perms: RegionPerms,
    writable: bool,
    phys: PhysAddr,
    marks: PageMarks,
) -> crate::x86_64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys, marks)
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
    marks: PageMarks,
) -> crate::aarch64::paging::PtFlags {
    user_leaf_flags(perms, writable, phys, marks)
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

fn release_failed_huge_region(
    region: HugeRegion,
    error: AddressSpaceError,
) -> Result<(), AddressSpaceError> {
    region.release();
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
    /// caller's RLIMIT_AS or applicable RLIMIT_DATA.
    MappingLimit,
    /// Automatic stack growth would exceed RLIMIT_STACK or RLIMIT_AS.
    StackLimit,
    /// Anonymous demand backing hit the protected userspace-allocation
    /// reserve. The fault path may wake reclaim, park outside every
    /// address-space/allocator lock, and retry once; this is distinct from a
    /// missing VMA (`Unmapped`) or invalid placement (`OutOfRange`).
    ReclaimPressure(crate::reclaim::ReclaimTicket),
    /// The requested NUMA node is outside the allocator's node table.
    InvalidNode,
    /// The mapping borrows externally-owned backing and cannot be migrated.
    SharedMapping,
    /// Other address spaces share the private page since fork, and the caller
    /// may not move it for them (`folio_maybe_mapped_shared` without
    /// `MPOL_MF_MOVE_ALL`; move_pages reports it -EACCES).
    CowShared,
    /// An external physical-page pin, or a write of the page to swap,
    /// prevents migration of the backing (move_pages reports it -EBUSY).
    Pinned,
    /// No online, allowed node exists in a strictly slower memory tier.
    NoDemotionTarget,
    /// The page is the zero page, which no migration moves (`is_zero_folio`
    /// in `__add_folio_for_migration`; move_pages reports it -EFAULT).
    ZeroPage,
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
    /// Retention was impossible for this window (it intersects a huge
    /// leaf), so the call delegated to the full MAP_FIXED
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
/// Both modes preserve the source backing. `Duplicate` copies no
/// translation, so the new VMA faults the shared backing in (Linux moves no
/// page table for an old length of 0); `DontUnmap` moves them to the
/// destination so the retained source VMA faults its shared backing back in. The other distinction is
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

/// What a fault on a private file mapping maps, given `held`, the file's page
/// the file hook returned with its owner's mapping hold taken: for a load the
/// page itself, read-only, which the mapping also takes a COW reference on
/// (`do_read_fault`); for a store a copy of it, an anonymous page of the
/// mapping's own, and the hold goes back (`do_cow_fault`). `Err` if there is
/// no frame for the copy; the hold goes back then too.
fn private_file_fault_frame(held: PhysAddr, stores: bool) -> Result<PhysAddr, AddressSpaceError> {
    if !stores {
        crate::page_flags::set_file(held);
        crate::frame::cow::inc_ref(held);
        return Ok(held);
    }
    let copy = match crate::mempolicy::alloc_frame_policied(crate::frame::local_node()) {
        Ok(frame) => frame.start_address(),
        Err(error) => {
            release_shared_phys(held);
            return Err(anonymous_demand_alloc_error(error));
        }
    };
    // SAFETY: `held` is the file's page, kept by the hold; `copy` is a fresh
    // frame nothing else has. Both are RAM reached through the kernel map.
    unsafe {
        core::ptr::copy_nonoverlapping(
            held.kernel_ptr::<u8>(),
            copy.kernel_mut_ptr::<u8>(),
            crate::frame::PAGE_SIZE as usize,
        );
    }
    release_shared_phys(held);
    Ok(copy)
}

/// Give back `phys`, which a fault filled and did not publish: a shared
/// mapping's page goes back to its owner; a private mapping's own frame goes
/// back to the allocator, and a file's page that it was to map gives back its
/// COW reference and then, the page still held, the owner's hold.
fn release_unpublished_fault_frame(
    file_backed: bool,
    externally_owned: bool,
    external_refs: bool,
    phys: PhysAddr,
) {
    if file_backed && external_refs {
        release_shared_phys(phys);
    } else if !file_backed || !externally_owned {
        let file = file_backed && crate::page_flags::is_file(phys);
        crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
        if file {
            release_shared_phys(phys);
        }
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
            // A user #PF registers `ticket` in frame's fixed waiter table, so
            // its waiter-scoped OOM authority stays live until kswapd finishes
            // the matching cycle. Eager mlock is a synchronous population
            // syscall, not a trap retry: it returns EAGAIN and never registers
            // that waiter. Promote this genuine reserve refusal to the
            // explicitly scoped non-fault OOM path before returning, otherwise
            // the waiter requirement expires and repeated mlock failures can
            // leave every hog resident while kernel work drains the reserve.
            if crate::reclaim::user_pressure_arms_oom() {
                crate::reclaim::request_reclaim_with_oom(ticket.node, 1);
            }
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
    /// Stable, never-reused identity for metadata owned outside `memory` and
    /// for binding opaque mapping receipts to this exact address space.
    /// Const-created empty spaces allocate it lazily on first observation.
    address_space_id: core::sync::atomic::AtomicU64,
    /// Lifetime-scoped process PCID/ASID. Tag 0 is the safe fallback and
    /// selects the flushing context-switch path.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    context_tag: crate::asid_alloc::DomainTag,
    regions: IrqSafeSpinLock<RegionTable>,
    huge_regions: IrqSafeSpinLock<Vec<HugeRegion>>,
    /// Set, before its insertion, when the first hugetlb VMA is mapped, and
    /// never cleared: until then a fault need not look at `huge_regions`.
    hugetlb_mapped: core::sync::atomic::AtomicBool,
    /// Per-address-space VMA write transaction. Linux serializes mmap, mlock,
    /// stack growth, and mremap through the mm's mmap write lock. Keeping the
    /// equivalent lock per AS (rather than global) lets unrelated processes
    /// mutate their VMAs concurrently while making limit admission +
    /// MAP_FIXED replacement + publication indivisible to CLONE_VM peers.
    vma_transaction: IrqSafeSpinLock<()>,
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
}

/// A user reference to an address space (Linux `mmget`/`mmput`), from
/// [`AddressSpace::mmget_not_zero`]. Its memory and page tables stay in place
/// while it lives; dropping the last user runs `exit_mmap`.
#[derive(Debug)]
pub struct MmUser {
    space: alloc::sync::Arc<AddressSpace>,
}

impl MmUser {
    /// The address space, as an `Arc` (`mm_count`) a caller may keep.
    pub fn arc(&self) -> &alloc::sync::Arc<AddressSpace> {
        &self.space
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
        if self.space.scheduler_detach_user_task() {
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
// stack and code counters of `/proc/<pid>/status`.)
const _: () = assert!(core::mem::size_of::<AddressSpace>() <= 1248);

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
    /// TOP of the user half (`DEFAULT_USER_STACK_BASE` = 0x7FFF_FFFC_0000)
    /// and grows down, so the mmap arena must stop well below it: this
    /// leaves ~1 TiB of stack-growth headroom above the window while
    /// still giving mmap a ~63 TiB arena. `bump_mmap_cursor_past`
    /// ignores regions at/above this ceiling (the stack + its guard), so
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

    /// Ceiling of an IA-32 address space's no-hint mmap window. The 8 MiB
    /// RLIMIT_STACK reservation ends at [`Self::COMPAT32_TASK_SIZE`] and its
    /// guard page sits below that; this leaves the gap between the two
    /// (`stack_guard_gap`'s role) free of kernel-chosen mappings.
    pub const COMPAT32_MMAP_WINDOW_TOP: u64 = 0xFF00_0000;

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
    /// Policy is enforced at the syscall boundary (`sys_mmap` MAP_FIXED
    /// and `sys_mremap` MREMAP_FIXED), not in `map_region` —
    /// kernel-internal callers and unit tests still place structural
    /// regions at low VAs.
    pub const USER_FIXED_FLOOR: u64 = 0x1_0000;

    /// Fresh address space with no regions. Stage-4 arch backend
    /// must assign `root` to a freshly-allocated page-table frame.
    pub fn empty() -> Self {
        let floor = crate::kaslr::user_mmap_slot(Self::MMAP_CURSOR_BASE);
        Self {
            root: PhysAddr::new(0),
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            context_tag: crate::asid_alloc::DomainTag::RESERVED,
            regions: IrqSafeSpinLock::new(RegionTable::new()),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            hugetlb_mapped: core::sync::atomic::AtomicBool::new(false),
            vma_transaction: IrqSafeSpinLock::new(()),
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

    /// The page size of the hugetlb VMA that contains `va`, if one does
    /// (`is_vm_hugetlb_page`, `huge_page_size(hstate_vma(vma))`).
    pub fn hugetlb_page_size_at(&self, va: VirtAddr) -> Option<u64> {
        let at = va.as_u64();
        self.huge_regions
            .lock()
            .iter()
            .find(|r| r.base.as_u64() <= at && at - r.base.as_u64() < r.len)
            .map(|r| match r.size {
                crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
            })
    }

    /// The `[start, end)` of the hugetlb VMA containing `va`, if any.
    pub fn hugetlb_vma_at(&self, va: VirtAddr) -> Option<(u64, u64)> {
        let at = va.as_u64();
        self.huge_regions
            .lock()
            .iter()
            .find(|r| r.base.as_u64() <= at && at - r.base.as_u64() < r.len)
            .map(|r| (r.base.as_u64(), r.base.as_u64() + r.len))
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
        // `change_pte_range` for `MM_CP_PROT_NUMA`: not the zero page, and no
        // KSM page; nor a file's page, which its owner moves.
        if region.phys.get(index).is_none_or(|&phys| {
            phys.raw() == 0 || copied_on_store(region.perms, phys) || crate::ksm::is_merged(phys)
        }) {
            return Ok(false);
        }
        let mut hints = self.numa_hints.lock();
        if hints.pages[..hints.len].contains(&page.as_u64()) || hints.len == MAX_NUMA_HINTS {
            return Ok(false);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            // SAFETY: page belongs to the live private region resolved above.
            let Some(old) = (unsafe { take_leaf(self.root, page, region.backing_at(index)) })
            else {
                return Ok(false);
            };
            // The fault that the hint provokes maps the page as it was.
            region.phys.add_marks(index, leaf_marks(old));
        }
        let index = hints.len;
        hints.pages[index] = page.as_u64();
        hints.len += 1;
        drop(hints);
        drop(regions);
        self.flush_region_broadcast(page, 1);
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

    /// Lifetime PCID/ASID allocated to this address space, or zero on the
    /// flushing fallback. The tag remains owned until final `Drop` retires it.
    #[inline]
    pub fn translation_tag(&self) -> u16 {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            self.context_tag.tag
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            0
        }
    }

    /// Test-only: give up this address space's lifetime PCID/ASID and run it
    /// on the tag-0 flushing fallback, the context `allocate_process_context`
    /// hands out on tag exhaustion and to every address space on a machine
    /// without PCIDE+INVPCID. Lets SMP cases cover that path where process
    /// PCIDs are available.
    ///
    /// # Safety
    /// No CPU may have activated this address space yet.
    #[doc(hidden)]
    pub unsafe fn __test_use_flushing_context(&mut self) {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::asid_alloc::release_process_context(self.context_tag);
            self.context_tag = crate::asid_alloc::DomainTag::RESERVED;
        }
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
            if !covering.perms.contains(RegionPerms::ANON_MERGEABLE) {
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

    /// The bytes from `base` to the end of the base-page VMA containing it,
    /// without cloning proportional backing metadata.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] while using the
    /// answer to choose a subsequent structural operation.
    pub unsafe fn region_extent_from_locked(&self, base: VirtAddr) -> Option<u64> {
        let lo = base.as_u64();
        self.regions
            .lock()
            .containing(lo)
            .map(|region| region.base.as_u64().saturating_add(region.len) - lo)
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
    /// (the user stack + its guard, which sit at the very top of the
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
    ///
    /// A shrink unmaps `[PAGE_ALIGN(requested), PAGE_ALIGN(break))` with
    /// `unmap(base, len)`, called with the VMA transaction held, as Linux's
    /// `brk` does with `do_vmi_align_munmap`: it makes the unmap with
    /// [`Self::punch_fixed_locked_for_syscall`], inside whatever its caller
    /// keeps for the mappings there (their owner rows, as `munmap` does). Its
    /// failure leaves the break where it was.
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
        unmap: impl FnOnce(VirtAddr, u64) -> Result<(), AddressSpaceError>,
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
                    || unmap(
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

        // Linux compares total_vm + requested pages against RLIMIT_AS in
        // pages, effectively rounding a non-page-aligned byte limit down.
        if address_space_limit_bytes != u64::MAX {
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let huge_bytes = huge
                .iter()
                .fold(0u64, |total, region| total.saturating_add(region.len));
            let accounted_pages = regions.accounted_mapped_bytes().saturating_add(huge_bytes) >> 12;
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
        let mut tail_perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::BRK_HEAP;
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
                let ignored = RegionPerms::COW.0 | RegionPerms::SOFT_CLEAN.0;
                let perms_match = (p.perms.0 & !ignored) == (tail_perms.0 & !ignored);
                adjacent && perms_match
            }
            None => false,
        };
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
        crate::as_origin::record(phys.raw(), core::panic::Location::caller());
        Ok(Self {
            root: phys,
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            context_tag: crate::asid_alloc::allocate_process_context(),
            regions: IrqSafeSpinLock::new(regions),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            hugetlb_mapped: core::sync::atomic::AtomicBool::new(false),
            vma_transaction: IrqSafeSpinLock::new(()),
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
            address_space_id: core::sync::atomic::AtomicU64::new(0),
            context_tag: crate::asid_alloc::allocate_process_context(),
            regions: IrqSafeSpinLock::new(regions),
            huge_regions: IrqSafeSpinLock::new(Vec::new()),
            hugetlb_mapped: core::sync::atomic::AtomicBool::new(false),
            vma_transaction: IrqSafeSpinLock::new(()),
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
        let vma_guard = self.vma_transaction.lock();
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
            | RegionPerms::LOCK_EXEMPT.0
            | RegionPerms::STACK_GUARD.0
            | RegionPerms::STACK_SEGMENT.0;
        if region.perms.0 & forbidden != 0 {
            return Err(AddressSpaceError::NotImplemented);
        }
        region.perms = region.perms | RegionPerms::ANON_MERGEABLE;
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
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        let vma_guard = self.vma_transaction.lock();
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) =
            self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64(), &|boundary| {
                vma_merge_allowed(self.identity(), boundary)
            });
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
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<VirtAddr, AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        if align < 4096 || !align.is_power_of_two() || region.len == 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }

        let vma_guard = self.vma_transaction.lock();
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
        let (receipt, eager) =
            self.map_region_inner(region, requested, Some((limit_bytes, bypass_limit)))?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64(), &|boundary| {
                vma_merge_allowed(self.identity(), boundary)
            });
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
                    (
                        region.base.as_u64().max(candidate),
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
            .coalesce_anonymous_around(receipt.base.as_u64(), &|boundary| {
                vma_merge_allowed(self.identity(), boundary)
            });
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
    pub unsafe fn replace_private_anonymous_region_locked_limited(
        &self,
        mut region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        Self::mark_private_anonymous_mergeable(&mut region)?;
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        self.punch_fixed_locked_with_shared_reserving(region.base, region.len, false, 1)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        let (receipt, eager) = self.map_region_inner(region, requested, None)?;
        self.regions
            .lock()
            .coalesce_anonymous_around(receipt.base.as_u64(), &|boundary| {
                vma_merge_allowed(self.identity(), boundary)
            });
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
        self.punch_fixed_locked_with_shared_reserving(region.base, region.len, false, 1)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        // The authoritative pre-replacement check above remains valid while
        // `vma_guard` is held. Rechecking after the punch would use the wrong
        // (smaller) locked total and would not add safety.
        let (receipt, eager) = self.map_region_inner(region, requested, None)?;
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
    pub unsafe fn replace_region_locked_limited_receipt(
        &self,
        region: Region,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<MappingReceipt, AddressSpaceError> {
        let shared = region.perms.contains(RegionPerms::SHARED);
        self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)?;
        self.punch_fixed_locked_with_shared_reserving(region.base, region.len, shared, 1)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.map_region_inner(region, requested, None)
            .map(|(receipt, _)| receipt)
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
        // Frames that come with the mapping are a population of it.
        let populated = PageAccess::Populate;
        region.phys.assign_marks_range(
            0,
            region.phys.len(),
            PageMarks::ALL,
            populated.marks(populated.stores(region.perms)),
        );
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
        if !region.perms.contains(RegionPerms::STACK_GUARD)
            && !region.perms.contains(RegionPerms::LOCK_EXEMPT)
        {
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
            && !region.perms.contains(RegionPerms::STACK_GUARD)
            && !region.perms.contains(RegionPerms::LOCK_EXEMPT)
            && region.perms.prot_only().0 != 0;
        let (base, rb, rl) = (region.base, region.base.as_u64(), region.len);
        let shared = region.perms.contains(RegionPerms::SHARED);
        // A shared mapping acquires external frame ownership below. Prepare
        // its index slot first so an ENOMEM result cannot leak those retains.
        // MAP_FIXED callers preserve this slot across the target punch.
        regions.try_reserve_nodes(1)?;
        if region.perms.contains(RegionPerms::SHARED) {
            retain_shared_frames(&region);
        }
        assert!(regions.insert_reserved(region).is_none());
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
        self.punch_fixed_locked_with_shared_reserving(region.base, region.len, true, 1)?;
        let requested = explicit_lock.then_some(FutureLockPolicy::Eager);
        self.map_region_inner(region, requested, None)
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
            )
        }
    }

    /// Transaction-held counterpart of [`Self::map_huge_region_limited`].
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and uphold the live
    /// root/backing ownership contract of [`Self::map_huge_region`].
    pub unsafe fn map_huge_region_locked_limited(
        &self,
        mut region: HugeRegion,
        fixed: bool,
        explicit_lock: bool,
        limit_bytes: u64,
        bypass_limit: bool,
    ) -> Result<(), AddressSpaceError> {
        // Deferred-flush publisher gate (see `map_region_inner`).
        self.flush_deferred_if_overlapping(region.base.as_u64(), region.len.div_ceil(0x1000));
        if let Err(error) =
            self.check_locked_mapping_limit(region.len, explicit_lock, limit_bytes, bypass_limit)
        {
            return release_failed_huge_region(region, error);
        }
        if fixed {
            if let Err(error) = self.punch_fixed_locked(region.base, region.len) {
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
            || region.reserved.len() != region.frames.len()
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
                if region.frames[j].is_some() {
                    let rollback_va = VirtAddr::new(region.base.as_u64() + j as u64 * page_size);
                    let _ = self.unmap_huge_leaf(rollback_va, region.size);
                }
            }
            region.release();
            return Err(error);
        }
        let (base, len) = (region.base.as_u64(), region.len);
        self.hugetlb_mapped
            .store(true, core::sync::atomic::Ordering::Release);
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
        for (i, frame) in region.present() {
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
        let _pt_guard = crate::aarch64::paging::pt_lock_for(self.root).lock();
        for (i, frame) in region.present() {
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

    /// A fault in a hugetlb VMA (`hugetlb_fault`), or `None` if `v` lies in
    /// none. A page that is there gets its leaf back (`MADV_DONTNEED` of a
    /// shared mapping took only the leaf). One that is not is allocated
    /// (`hugetlb_no_page`): out of the reservation if the mapping still owes
    /// it, else from what the pool has free, under the policy the fault
    /// published ([`crate::mempolicy::active`]); charged to the faulting
    /// task's hugetlb cgroup; then zeroed and mapped. An empty pool or a
    /// refused charge is `VM_FAULT_SIGBUS` ([`AddressSpaceError::Bus`]). `force`
    /// (`FOLL_FORCE`) backs a page of a `PROT_NONE` mapping without a leaf, as
    /// [`Self::demand_page_in`] does. The allocation and the zeroing run with
    /// no lock held.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn hugetlb_fault(
        &self,
        v: u64,
        force: bool,
        fault_task: u64,
    ) -> Option<Result<(), AddressSpaceError>> {
        // Most address spaces never map a hugetlb VMA: their faults skip the
        // table.
        if !self
            .hugetlb_mapped
            .load(core::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        let contains = |region: &HugeRegion, va: u64| {
            region.base.as_u64() <= va && va - region.base.as_u64() < region.len
        };
        let (size, leaf_va, owed) = {
            let mut huge = self.huge_regions.lock();
            let region = huge.iter_mut().find(|region| contains(region, v))?;
            let accessible = region.perms.prot_only().0 != 0;
            if !accessible && !force {
                return Some(Err(AddressSpaceError::Unmapped));
            }
            let page = region.page_size();
            let index = ((v - region.base.as_u64()) / page) as usize;
            let leaf_va = VirtAddr::new(region.base.as_u64() + index as u64 * page);
            if let Some(frame) = region.frames[index] {
                if accessible
                    && self
                        .map_huge_leaf(leaf_va, frame.phys(), region.size, region.perms)
                        .is_err()
                {
                    // The leaf is there: a peer put it back, and this CPU
                    // still had the old translation.
                    self.flush_region_broadcast(leaf_va, region.size.base_frames());
                }
                Self::note_repair(fault_task);
                return Some(Ok(()));
            }
            // The page takes the reservation with it, if one is owed.
            let owed = core::mem::replace(&mut region.reserved[index], false);
            (region.size, leaf_va, owed)
        };
        let policy = crate::mempolicy::active();
        let local = crate::frame::local_node();
        let frame = if owed {
            crate::hugepage::alloc_reserved_hugepages_with(size, &[policy], local)
                .ok()
                .and_then(|mut frames| frames.pop())
        } else {
            crate::hugepage::alloc_hugepage_with(size, policy, local).ok()
        };
        // `alloc_hugetlb_folio`'s `hugetlb_cgroup_charge_cgroup`: a refusal
        // gives the page back, with the reservation it took, and the fault is
        // `VM_FAULT_SIGBUS` as on an empty pool.
        let frame = frame.filter(|&frame| {
            let charged = crate::hugepage::charge_hugetlb_cgroup(&[frame]);
            if !charged && owed {
                crate::hugepage::free_hugepage_restoring_reserve(frame);
            } else if !charged {
                crate::hugepage::free_hugepage(frame);
            }
            charged
        });
        if let Some(frame) = frame {
            // `folio_zero_user`, before any leaf shows the page, and with no
            // lock held: a gigantic page takes a while.
            // SAFETY: the page is this fault's alone, reached through the
            // direct map.
            unsafe {
                core::ptr::write_bytes(
                    PhysAddr::new(frame.phys()).kernel_mut_ptr::<u8>(),
                    0,
                    frame.size_bytes() as usize,
                );
            }
        }
        let mut huge = self.huge_regions.lock();
        let slot = huge
            .iter_mut()
            .find(|region| region.size == size && contains(region, leaf_va.as_u64()))
            .map(|region| {
                let index =
                    ((leaf_va.as_u64() - region.base.as_u64()) / region.page_size()) as usize;
                (region, index)
            })
            .filter(|(region, index)| region.frames[*index].is_none());
        let Some(frame) = frame else {
            // The reservation stays the mapping's while the page is still to
            // come; otherwise it goes back.
            let kept = owed
                && slot.is_some_and(|(region, index)| {
                    !core::mem::replace(&mut region.reserved[index], true)
                });
            drop(huge);
            if owed && !kept {
                crate::hugetlb::unreserve_pages(size, 1);
            }
            return Some(Err(AddressSpaceError::Bus));
        };
        let Some((region, index)) = slot else {
            // A peer faulted it in, or the mapping went, in between. The
            // reservation this fault took went with the page.
            drop(huge);
            crate::hugepage::free_hugepage(frame);
            return Some(Ok(()));
        };
        // A page present owes nothing: one a peer's mapping reserved for this
        // index in between goes back.
        let doubly_owed = core::mem::replace(&mut region.reserved[index], false);
        region.frames[index] = Some(frame);
        let mapped = if region.perms.prot_only().0 != 0 {
            self.map_huge_leaf(leaf_va, frame.phys(), size, region.perms)
        } else {
            Ok(())
        };
        drop(huge);
        if doubly_owed {
            crate::hugetlb::unreserve_pages(size, 1);
        }
        // A leaf that could not be made: the page stays the mapping's, and the
        // next fault maps it.
        if let Err(error) = mapped {
            return Some(Err(error));
        }
        Self::note_fault(fault_task, false);
        Some(Ok(()))
    }

    /// Fault in every page of the hugetlb VMAs in `[lo, hi)` that is not there
    /// yet: `populate_vma_page_range` on a hugetlb VMA, for `mlock` and for
    /// `MAP_POPULATE` or a locked `mmap`. Best effort: a page the pool cannot
    /// give stays out, and faults (SIGBUS) when touched.
    pub fn populate_hugetlb_range(&self, lo: u64, hi: u64) {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            if self.root.raw() == 0 {
                return;
            }
            let mut cursor = lo;
            while cursor < hi {
                let next = self
                    .huge_regions
                    .lock()
                    .iter()
                    .filter(|region| {
                        region.perms.prot_only().0 != 0
                            && region.base.as_u64() < hi
                            && cursor < region.base.as_u64() + region.len
                    })
                    .filter_map(|region| {
                        let page = region.page_size();
                        let base = region.base.as_u64();
                        let first = (cursor.max(base) - base) / page;
                        region
                            .frames
                            .iter()
                            .enumerate()
                            .skip(first as usize)
                            .find(|(_, frame)| frame.is_none())
                            .map(|(index, _)| (base + index as u64 * page, page))
                            .filter(|&(va, _)| va < hi)
                    })
                    .min();
                let Some((va, page)) = next else {
                    break;
                };
                let _ = self.hugetlb_fault(va, false, 0);
                cursor = va + page;
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = (lo, hi);
    }

    /// `move_vma` of `[old, old + len)`, all in one hugetlb VMA, to the
    /// unmapped `[new, new + len)` (`move_hugetlb_page_tables`): `mremap`
    /// unmapped the target before (`mremap_to`), and its `align_hugetlb` put
    /// both ranges on huge page boundaries (`AlignmentMismatch` otherwise).
    /// The VMA is split at the range's ends, and the pages, their leaves and
    /// the reservation they still owe go along (`fixup_hugetlb_reservations`).
    /// A leaf that cannot be made at `new` puts everything back where it was.
    /// `Unmapped`: the range is not all in one hugetlb VMA; `Overlap`:
    /// something is mapped at the target.
    ///
    /// # Safety
    /// The caller holds [`Self::with_vma_transaction`].
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn move_hugetlb_locked(
        &self,
        old: VirtAddr,
        len: u64,
        new: VirtAddr,
    ) -> Result<(), AddressSpaceError> {
        let (old, _, new, new_end) = Self::relocation_bounds(old, len, new, len)?;
        let end = old + len;
        let mut huge = self.huge_regions.lock();
        let page = huge
            .iter()
            .find(|r| r.base.as_u64() <= old && end <= r.base.as_u64() + r.len)
            .ok_or(AddressSpaceError::Unmapped)?
            .page_size();
        if [old, len, new].iter().any(|value| value % page != 0) {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        // Lock order: huge -> regions -> placements.
        let occupied = huge
            .iter()
            .any(|r| r.base.as_u64() < new_end && new < r.base.as_u64() + r.len)
            || self.regions.lock().overlapping_any(new, new_end, |_| true)
            || self
                .mmap_placements
                .lock()
                .iter()
                .any(|&(placed, placed_end)| placed < new_end && new < placed_end);
        if occupied {
            return Err(AddressSpaceError::Overlap);
        }
        for at in [old, end] {
            vma_flags::split_huge_region_at(&mut huge, at)?;
        }
        let region = huge
            .iter_mut()
            .find(|r| r.base.as_u64() == old && r.len == len)
            .ok_or(AddressSpaceError::Unmapped)?;
        // Pins of the pages learn of it before the leaves go.
        self.notify_invalidate(old, end, crate::mmu_notifier::MmuNotifierEvent::Clear);
        for (index, _) in region.present() {
            let _ = self.unmap_huge_leaf(VirtAddr::new(old + index as u64 * page), region.size);
        }
        let leaves = region.perms.prot_only().0 != 0;
        let mut moved = 0;
        let mut refused = None;
        for (index, frame) in region.present().filter(|_| leaves) {
            let va = VirtAddr::new(new + index as u64 * page);
            match self.map_huge_leaf(va, frame.phys(), region.size, region.perms) {
                Ok(()) => moved = index + 1,
                Err(error) => {
                    refused = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = refused {
            // The old leaves' tables are still there, so putting them back
            // needs no memory.
            for (index, frame) in region.present() {
                if index < moved {
                    let va = VirtAddr::new(new + index as u64 * page);
                    let _ = self.unmap_huge_leaf(va, region.size);
                }
                let va = VirtAddr::new(old + index as u64 * page);
                let _ = self.map_huge_leaf(va, frame.phys(), region.size, region.perms);
            }
            return Err(error);
        }
        region.base = VirtAddr::new(new);
        drop(huge);
        self.bump_mmap_cursor_past(new, len);
        Ok(())
    }

    /// Remove a huge region at exactly `base`, returning all backing to the
    /// boot-reserved hugepage pool. Returns the length it had.
    pub fn unmap_huge_region(&self, base: VirtAddr) -> Result<u64, AddressSpaceError> {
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
        for (i, _) in region.present() {
            let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
            let _ = self.unmap_huge_leaf(va, region.size);
        }
        let len = region.len;
        region.release();
        Ok(len)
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
        let mapped_pages = regions.accounted_mapped_bytes().saturating_add(huge_mapped) >> 12;
        if mapped_pages.saturating_add(charge_bytes >> 12) > (limits.address_space_bytes >> 12) {
            return Err(AddressSpaceError::MappingLimit);
        }
        let data_mapping = source_perms.contains(RegionPerms::WRITE)
            && !source_perms.contains(RegionPerms::SHARED)
            && !source_perms.contains(RegionPerms::STACK_SEGMENT)
            && !source_perms.contains(RegionPerms::STACK_GUARD);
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
        // contents before MAP_FIXED irreversibly retires that target.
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

    /// [`Self::relocation_bounds`] for a shared alias of `len` bytes. A
    /// duplicate (mremap with an old length of 0) takes nothing from the
    /// source range, so it overlaps only a destination that starts below
    /// `source` and reaches past it (`vrm_overlaps` with `old_len` 0); its
    /// source range is where the object is read from, not a range it moves.
    fn alias_bounds(
        source: VirtAddr,
        len: u64,
        destination: VirtAddr,
        mode: SharedMremapMode,
    ) -> Result<(u64, u64, u64, u64), AddressSpaceError> {
        if mode == SharedMremapMode::DontUnmap {
            return Self::relocation_bounds(source, len, destination, len);
        }
        let source_lo = source.as_u64();
        let destination_lo = destination.as_u64();
        if source_lo & 0xFFF != 0 || destination_lo & 0xFFF != 0 || len == 0 || len & 0xFFF != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let destination_hi = destination_lo
            .checked_add(len)
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        if source_lo >= Self::USER_HALF_END {
            return Err(AddressSpaceError::OutOfRange);
        }
        let source_hi = source_lo.saturating_add(len).min(Self::USER_HALF_END);
        if source_lo > destination_lo && destination_hi > source_lo {
            return Err(AddressSpaceError::Overlap);
        }
        Ok((source_lo, source_hi, destination_lo, destination_hi))
    }

    /// Whether a shared alias may read up to `source_hi` from `region`, the
    /// VMA at the alias's source. A `DontUnmap` alias moves that range, which
    /// must lie in the one VMA (`check_prep_vma`: `old_len > vma->vm_end -
    /// addr` is -EFAULT). A duplicate maps the VMA's object from `source_lo`
    /// on, as far as it asks (`copy_vma` of the new length): past the VMA the
    /// new mapping is lazy and its faults ask the object, which raises
    /// SIGBUS past its end. Only an object that serves faults has such a
    /// tail: a file's or shmem's (`FILE_DEMAND`); an eagerly mapped SysV
    /// segment does not (`LINUX-GAP`).
    fn check_shared_alias_extent(
        region: &Region,
        source_hi: u64,
        mode: SharedMremapMode,
    ) -> Result<(), AddressSpaceError> {
        let end = region.base.as_u64().saturating_add(region.len);
        if source_hi <= end
            || mode == SharedMremapMode::Duplicate
                && region.perms.contains(RegionPerms::FILE_DEMAND)
        {
            Ok(())
        } else {
            Err(AddressSpaceError::Unmapped)
        }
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
        let source = regions
            .containing(old_lo)
            .filter(|region| old_hi <= region.base.as_u64().saturating_add(region.len))
            .ok_or(AddressSpaceError::Unmapped)?;
        let source_region_base = source.base.as_u64();
        let source_region_end = source_region_base
            .checked_add(source.len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let source_perms = source.perms;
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
        // SAFETY: the live root, if any, and the source region under its lock.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        unsafe {
            self.observe_region_leaves(&source_view)
        };
        let sparse = source_view.allows_sparse_backing();
        let mut moved_phys = source_view
            .phys
            .try_window(0, kept_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        if !sparse {
            moved_phys.resize(new_pages, PhysAddr::new(0));
        }
        // `move_soft_dirty_pte`: whoever watches the new address has not seen
        // what is there now, in memory or in swap.
        moved_phys.add_marks_range(PageMarks::SOFT_DIRTY);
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
        // The swap entries of a truncated tail.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut dropped_swap = Vec::new();

        if self.root.as_u64() != 0 {
            // Preinstall the complete destination while the source remains
            // valid. Region removal and MAP_FIXED punching retire their leaves
            // before deleting metadata, so the validated-free destination is
            // also PTE-free; an unexpected stale leaf makes installation fail
            // loudly instead of paying an absent-range page-table walk on
            // every move. If page-table allocation fails, removing the partial
            // destination is a lossless rollback because source bookkeeping
            // and leaves have not changed yet.
            // SAFETY: the live root under the region lock; the destination is
            // free.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let swap = unsafe {
                self.begin_swap_move(
                    &regions,
                    (old_lo, old_hi),
                    (kept_pages as u64) << 12,
                    new_lo,
                )
            }?;
            // SAFETY: `moved` is the validated, disjoint destination region
            // and the address space owns the live page-table root.
            if let Err(error) = unsafe { self.install_region_leaves_local(&moved) } {
                // SAFETY: only leaves belonging to the validated destination
                // region can have been installed by the failed operation.
                unsafe { self.unmap_region_leaves_local(&moved) };
                // SAFETY: the same lock is still held.
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                unsafe {
                    self.cancel_swap_move(&swap)
                };
                return Err(error);
            }
            // A present source leaf must already have reverse-map authority.
            // Metadata-only internal construction may legitimately record a
            // resident frame without materializing its source leaf; that case
            // gains its first rmap entry at the installed destination below.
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
                    // The zero page has no reverse map entries.
                    assert!(
                        crate::frame::is_zero_page(phys)
                            || crate::rmap::contains_owner(phys, self.root, old_va),
                        "mapped relocation source missing from reverse map"
                    );
                }
            }
            // Destination is complete; retire the source leaves before
            // publishing the new region coordinates.
            // SAFETY: `source` remains owned by this address space under the
            // region locks, and its validated user range is still mapped.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            unsafe {
                self.detach_region_leaves_local(&source_view)
            };
            // An access since the marks were brought up to date.
            moved.phys.add_marks_of(&source_view.phys, kept_pages);
            // SAFETY: the same lock is still held.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            unsafe {
                dropped_swap = self.finish_swap_move(&mut regions, swap);
            }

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
                    if !crate::rmap::move_owner(phys, self.root, old_va, new_va) {
                        crate::rmap::add(phys, self.root, new_va);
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
        // `move_ptes` carries guard markers with the pages: what is kept
        // moves to the destination, a truncated tail's markers go with it.
        let kept = (old_hi - old_lo).min(new_hi - new_lo);
        regions.drop_guards(old_lo + kept, old_hi);
        regions.move_guards(old_lo, old_lo + kept, new_lo);
        drop(regions);
        drop(huge);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::swap::swap_put_entries(&mut dropped_swap);

        // Invalidate both sides after publishing. The source flush is
        // load-bearing before truncated backing is returned to the allocator;
        // the destination flush discards any stale logically-unmapped entry a
        // CLONE_VM peer might have cached before this move.
        self.flush_region_broadcast(old_base, old_len >> 12);
        self.flush_region_broadcast(new_base, new_len >> 12);
        if self.root.as_u64() != 0 {
            for (_, &phys) in source_view
                .phys
                .indexed_range(kept_pages, source_view.phys.len())
            {
                if phys.raw() != 0 {
                    let file = private_file_page(source_perms, phys);
                    crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
                    if file {
                        release_shared_phys(phys);
                    }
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
        if source_perms.contains(RegionPerms::STACK_SEGMENT)
            || source_perms.contains(RegionPerms::STACK_GUARD)
        {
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
        let source_view = Region {
            base: old_base,
            len: old_len,
            perms: source_perms,
            phys: source_phys,
        };
        // SAFETY: the live root, if any, and the source region under its lock.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        unsafe {
            self.observe_region_leaves(&source_view)
        };
        let source_phys = &source_view.phys;
        let mut destination_phys = source_phys
            .try_window(0, kept_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let destination_slots = if sparse_file {
            destination_phys.len()
        } else {
            new_pages
        };
        destination_phys.resize(destination_slots, PhysAddr::new(0));
        // `move_soft_dirty_pte`, as in a private move.
        destination_phys.add_marks_range(PageMarks::SOFT_DIRTY);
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
                        let marks = source_phys.marks(index).with(PageMarks::SOFT_DIRTY);
                        leaf_phys.publish(index, phys, marks);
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
                drop(regions);
                drop(huge);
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
                drop(regions);
                drop(huge);
                self.flush_region_broadcast(new_base, new_len >> 12);
                return Err(AddressSpaceError::AllocationFailed);
            }

            // SAFETY: names exactly the validated source interval; kept
            // translations are already installed at their new coordinates.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            unsafe {
                self.detach_region_leaves_local(&source_view)
            };
            // An access since the marks were brought up to date.
            regions
                .get(new_lo)
                .expect("shared relocation destination disappeared under region lock")
                .phys
                .add_marks_of(source_phys, kept_pages);
            if tracks_resident_leaves {
                for (index, &phys) in source_phys.indexed() {
                    if phys.raw() == 0 {
                        continue;
                    }
                    let old_va = VirtAddr::new(old_lo + index as u64 * 4096);
                    if index < kept_pages && destination_leaf_view.phys[index].raw() != 0 {
                        let new_va = VirtAddr::new(new_lo + index as u64 * 4096);
                        assert!(
                            crate::rmap::move_owner(phys, self.root, old_va, new_va),
                            "resident shared relocation source missing rmap owner"
                        );
                    } else {
                        crate::rmap::remove(phys, self.root, old_va);
                    }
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
            // backing leave this region here. (A shared mapping, so none of
            // its pages is a private mapping's file page.)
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
        drop(regions);
        drop(huge);

        self.flush_region_broadcast(old_base, old_len >> 12);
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
        if source.perms.contains(RegionPerms::STACK_SEGMENT)
            || source.perms.contains(RegionPerms::STACK_GUARD)
        {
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
        let source_perms = regions
            .get(old_lo)
            .filter(|region| region.len == len)
            .map(|region| region.perms)
            .ok_or(AddressSpaceError::Unmapped)?;
        if source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source_perms.contains(RegionPerms::LOCK_EXEMPT)
            || source_perms.contains(RegionPerms::STACK_SEGMENT)
        {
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
        let pages = usize::try_from(len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut lazy_source = RegionBacking::new();
        let sparse_source = source_perms.contains(RegionPerms::BRK_HEAP)
            || source_perms.contains(RegionPerms::ANON_MERGEABLE);
        if !sparse_source {
            lazy_source.resize(pages, PhysAddr::new(0));
        }

        // DONTUNMAP changes the source backing in place below. Prepare the
        // destination node first so index ENOMEM leaves both VMAs untouched.
        // A fixed wrapper preserves this slot across target retirement.
        regions.try_reserve_nodes(1)?;
        // SAFETY: the live root under the region lock; the destination is free.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let swap = unsafe { self.begin_swap_move(&regions, (old_lo, old_hi), len, new_lo) }?;

        let source = regions
            .get_mut(old_lo)
            .expect("DONTUNMAP source disappeared under region lock");
        // SAFETY: the live root, if any, and the source region under its lock.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        unsafe {
            self.observe_region_leaves(source)
        };
        let moved_phys = core::mem::replace(&mut source.phys, lazy_source);
        // The moved backing leaves the (in-table) source in place — an
        // in-place mutation the insert/remove accounting primitives can't
        // see. The destination's own insert re-adds it.
        let acct_moved_resident = resident_count(&moved_phys);
        let acct_moved_file = private_file_count(source_perms, &moved_phys);
        regions.acct.sub_resident(source_perms, acct_moved_resident);
        regions.acct.sub_private_file(acct_moved_file);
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
            if let Err(error) = unsafe { self.install_region_leaves_local(&moved) } {
                // SAFETY: remove only a partial destination installed above.
                unsafe { self.unmap_region_leaves_local(&moved) };
                // SAFETY: the same lock is still held.
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                unsafe {
                    self.cancel_swap_move(&swap)
                };
                regions
                    .get_mut(old_lo)
                    .expect("DONTUNMAP rollback source disappeared")
                    .phys = core::mem::take(&mut moved.phys);
                regions.acct.add_resident(source_perms, acct_moved_resident);
                regions.acct.add_private_file(acct_moved_file);
                drop(regions);
                drop(huge);
                // x86 leaf removal above is deliberately local so normal
                // teardown can batch shootdowns. Rollback is returning now,
                // so invalidate every temporary destination translation
                // before a CLONE_VM peer can retain a stale alias.
                self.flush_region_broadcast(new_base, len >> 12);
                return Err(error);
            }
            // SAFETY: the validated interval names exactly the source leaves;
            // backing stays owned by `moved` throughout the transition, and
            // its marks take what the leaves say.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            unsafe {
                moved.base = old_base;
                self.detach_region_leaves_local(&moved);
                moved.base = new_base;
            };
            for (index, &phys) in moved.phys.indexed() {
                if phys.raw() == 0 {
                    continue;
                }
                // A page without a leaf so far, such as one that a fork child
                // has not touched, gets its first owner here.
                let old_va = VirtAddr::new(old_lo + index as u64 * 4096);
                let new_va = VirtAddr::new(new_lo + index as u64 * 4096);
                if !crate::rmap::move_owner(phys, self.root, old_va, new_va) {
                    crate::rmap::add(phys, self.root, new_va);
                }
            }
        }
        // SAFETY: the same lock is still held. All pages move, so there is
        // nothing to give up.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        unsafe {
            self.finish_swap_move(&mut regions, swap)
        };
        // `move_soft_dirty_pte`, as in an ordinary move.
        moved.phys.add_marks_range(PageMarks::SOFT_DIRTY);
        // Committed: the source keeps its VMA but no longer translates to the
        // moved frames. Fire in the same region-lock hold.
        self.notify_invalidate(old_lo, old_hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
        let source = regions
            .get_mut(old_lo)
            .expect("DONTUNMAP source disappeared before publication");
        source.perms = RegionPerms(
            source.perms.0
                & !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0 | RegionPerms::COW.0),
        );
        regions.invalidate_mapping(old_lo);
        assert!(regions.insert_reserved(moved).is_none());
        // MREMAP_DONTUNMAP moves the page tables, guard markers included; the
        // source stays mapped but empty.
        regions.move_guards(old_lo, old_hi, new_lo);
        drop(regions);
        drop(huge);
        self.flush_region_broadcast(old_base, len >> 12);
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
        let source_perms = self
            .regions
            .lock()
            .get(old_base.as_u64())
            .filter(|region| region.len == len)
            .map(|region| region.perms)
            .ok_or(AddressSpaceError::Unmapped)?;
        if source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if source_perms.contains(RegionPerms::LOCK_EXEMPT)
            || source_perms.contains(RegionPerms::STACK_SEGMENT)
        {
            return Err(AddressSpaceError::NotImplemented);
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
    /// `Duplicate` installs no leaf: the new VMA's faults map the shared
    /// backing (Linux `copy_vma` with nothing to move). `DontUnmap` moves each
    /// resident leaf/rmap owner to the destination and leaves the source
    /// translation absent until its normal shared-backing refault.
    ///
    /// The interval may begin inside a Region. A `DontUnmap` interval must
    /// remain wholly within that one Region; a `Duplicate` of a `FILE_DEMAND`
    /// Region may reach past it, and the destination's pages past it start
    /// lazy (see [`Self::check_shared_alias_extent`]). File/SysV ownership
    /// above the memory crate must be cloned in the same outer transaction
    /// before faults may observe lazy `FILE_DEMAND` slots at the destination.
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
            Self::alias_bounds(source, len, destination, mode)?;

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
        let source_region = regions
            .containing(source_lo)
            .ok_or(AddressSpaceError::Unmapped)?;
        Self::check_shared_alias_extent(source_region, source_hi, mode)?;
        let source_region_base = source_region.base.as_u64();
        let source_perms = source_region.perms;
        // The part of the source VMA the alias maps; a duplicate's tail past
        // it starts lazy.
        let source_len =
            source_hi.min(source_region_base.saturating_add(source_region.len)) - source_lo;
        if regions
            .swap_pages
            .range(source_lo..source_lo + source_len)
            .next()
            .is_some()
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        if !source_perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if (mode == SharedMremapMode::DontUnmap
            && source_perms.contains(RegionPerms::LOCK_EXEMPT)
            && !source_perms.contains(RegionPerms::FILE_DEMAND))
            || source_perms.contains(RegionPerms::STACK_SEGMENT)
            || source_perms.contains(RegionPerms::STACK_GUARD)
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
        let pages =
            usize::try_from(source_len >> 12).map_err(|_| AddressSpaceError::AllocationFailed)?;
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
        let source_view = Region {
            base: source,
            len: source_len,
            perms: source_perms,
            phys: alias_phys,
        };
        // SAFETY: the live root, if any, and the source region under its lock.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        unsafe {
            self.observe_region_leaves(&source_view)
        };
        let alias = Region {
            base: destination,
            len,
            perms: source_perms,
            phys: source_view
                .phys
                .try_clone()
                .map_err(|_| AddressSpaceError::AllocationFailed)?,
        };
        match mode {
            // `move_soft_dirty_pte`, as in a private move.
            SharedMremapMode::DontUnmap => alias.phys.add_marks_range(PageMarks::SOFT_DIRTY),
            // No pte moves: Linux leaves the new mapping to its faults.
            SharedMremapMode::Duplicate => alias.phys.assign_marks_range(
                0,
                alias.phys.len(),
                PageMarks::ALL,
                PageAccess::Around.marks(false),
            ),
        }

        // A duplicate copies no page table (Linux `copy_vma` with an old
        // length of 0 moves nothing): its faults map the shared backing.
        let tracks_resident_leaves = mode == SharedMremapMode::DontUnmap
            && self.root.as_u64() != 0
            && source_perms.prot_only().0 != 0;
        let mut leaf_phys = RegionBacking::new();
        if tracks_resident_leaves {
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
                    leaf_phys.publish(index, phys, alias.phys.marks(index));
                }
            }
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
                drop(regions);
                drop(huge);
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
                drop(regions);
                drop(huge);
                self.flush_region_broadcast(destination, len >> 12);
                return Err(AddressSpaceError::AllocationFailed);
            }

            // Only a DONTUNMAP alias has leaves: the source's.
            if tracks_resident_leaves {
                // SAFETY: the validated interval names exactly the
                // source leaves. Their backing remains owned by the
                // source Region and the newly retained alias.
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                unsafe {
                    self.detach_region_leaves_local(&source_view)
                };
                regions
                    .get(destination_lo)
                    .expect("shared alias disappeared under region lock")
                    .phys
                    .add_marks_of(&source_view.phys, pages);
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

        // No fallible work follows this retain. It is therefore impossible to
        // expose an extra external hold without the corresponding VMA, or a VMA
        // without its hold. Region teardown performs the exact inverse once.
        retain_shared_frames(
            regions
                .get(destination_lo)
                .expect("committed shared alias lost its VMA"),
        );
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
        }
        drop(regions);
        drop(huge);

        if mode == SharedMremapMode::DontUnmap {
            self.flush_region_broadcast(source, len >> 12);
        }
        self.flush_region_broadcast(destination, len >> 12);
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
        Self::alias_bounds(source, len, destination, mode).map_err(early)?;
        if !shared_transaction_held {
            return Err(early(AddressSpaceError::SharedMapping));
        }
        // `check_prep_vma` judges the VMA at `source` before the target is
        // unmapped; `mremap_to` then unmaps the target and looks the VMA up
        // again, so a duplicate whose target takes the VMA (or the part of it
        // at `source`) fails with -EFAULT after the unmap, and one whose
        // target takes the rest of it duplicates what is left.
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
        let source_hi = if mode == SharedMremapMode::Duplicate {
            // Where a duplicate reads its object from, not a range of its own.
            source_lo.saturating_add(len).min(Self::USER_HALF_END)
        } else {
            source_lo
                .checked_add(len)
                .filter(|end| *end <= Self::USER_HALF_END)
                .ok_or(AddressSpaceError::OutOfRange)?
        };
        let regions = self.regions.lock();
        let source = regions
            .containing(source_lo)
            .ok_or(AddressSpaceError::Unmapped)?;
        Self::check_shared_alias_extent(source, source_hi, mode)?;
        let source_end = source_hi.min(source.base.as_u64().saturating_add(source.len));
        if regions
            .swap_pages
            .range(source_lo..source_end)
            .next()
            .is_some()
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        if !source.perms.contains(RegionPerms::SHARED) {
            return Err(AddressSpaceError::SharedMapping);
        }
        if (mode == SharedMremapMode::DontUnmap
            && source.perms.contains(RegionPerms::LOCK_EXEMPT)
            && !source.perms.contains(RegionPerms::FILE_DEMAND))
            || source.perms.contains(RegionPerms::STACK_SEGMENT)
            || source.perms.contains(RegionPerms::STACK_GUARD)
        {
            return Err(AddressSpaceError::NotImplemented);
        }
        Ok(source.perms)
    }

    /// The RLIMIT_MEMLOCK, RLIMIT_AS and RLIMIT_DATA admission of a shared
    /// alias of `len` bytes at `source` (Linux `check_prep_vma`'s
    /// `mlock_future_ok` and `may_expand_vm`), without making it. The caller
    /// holds [`Self::with_vma_transaction`] for the answer to stay true.
    pub fn check_shared_mremap_limits_locked(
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
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut swapped_entries = {
            let region = regions
                .get(base.as_u64())
                .ok_or(AddressSpaceError::Unmapped)?;
            let lo = region.base.as_u64();
            let hi = lo.saturating_add(region.len);
            let pages: Vec<VirtAddr> = regions
                .swap_pages
                .range(lo..hi)
                .map(|&va| VirtAddr::new(va))
                .collect();
            // SAFETY: these VAs hold swap entries under the region lock, of
            // this live address-space root.
            let entries = unsafe { crate::swap::take_swap_entries(self.root, &pages) }
                .map_err(|_| AddressSpaceError::NotImplemented)?;
            for va in pages {
                regions.swap_pages.remove(&va.as_u64());
            }
            entries
        };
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
            // invalidation only; the batched cross-CPU flush + the frame
            // frees run below, outside the lock). Deferring the whole walk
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
        drop(regions);
        // Detach emptied page tables now so the single broadcast below also
        // retires their cached walks (mmu_gather: detach → flush → free).
        let reclaimed = self.detach_empty_page_tables(region.base, region.pte_span_pages());
        // ONE cross-CPU invalidation BEFORE any frame is freed for reuse
        // (no-op unless the AS is CLONE_VM-shared — see vm_shared docs).
        // Detached page tables widen it to whole PT granules.
        match &reclaimed {
            Some((_, lo, span)) => self.flush_region_broadcast_tables(*lo, *span, true),
            None => self.flush_region_broadcast(region.base, region.pte_span_pages()),
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::swap::swap_put_entries(&mut swapped_entries);
        if self.root.as_u64() != 0 {
            self.free_region_frames(&region);
        }
        if let Some((frames, _, _)) = reclaimed {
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
    /// unmap could not take stay for `Drop`, together with the tables that map
    /// them. Returns the base pages removed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn exit_mmap(&self) -> usize {
        if self.root.as_u64() == 0 {
            return 0;
        }
        debug_assert!(self.user_tasks_quiesced());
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
                    |phys, va, _| {
                        crate::rmap::remove(phys, root, va);
                    },
                );
            }
        }
        pages
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub fn exit_mmap(&self) -> usize {
        0
    }

    /// Unmap every huge and ordinary region through the ordinary unmap
    /// paths (leaf invalidation, backing release, emptied PT/PD detach).
    /// Stops at a region whose unmap fails and leaves it and later regions for
    /// final `Drop`. Returns the base pages removed.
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
            let next = self
                .huge_regions
                .lock()
                .first()
                .map(|region| (region.base, region.resident_base_pages() as usize));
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

    /// Transaction-held MAP_FIXED punch used by syscall operations which must
    /// update external ownership before releasing the VMA transaction.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`].
    pub unsafe fn punch_fixed_locked_for_syscall(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError> {
        self.punch_fixed_locked(base, len)
    }

    /// Shared-aware syscall punch with both the VMA and shared-owner
    /// transactions already held in that order.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] and, when
    /// `shared_transaction_held` is true,
    /// [`with_address_space_shared_mapping_transaction`].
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

        // `__split_vma` at the range's ends: a hugetlb VMA splits only on a
        // huge page boundary (`hugetlb_vm_op_split`), so a cut elsewhere is
        // EINVAL and changes nothing. Its whole pieces go below.
        if huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let inside = |at: u64| rb < at && at < rb + region.len;
            [lo, hi]
                .into_iter()
                .any(|at| inside(at) && (at - rb) % region.page_size() != 0)
        }) {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        for at in [lo, hi] {
            vma_flags::split_huge_region_at(&mut huge, at)?;
        }

        // `munmap(addr, vma_len)` is overwhelmingly the common case (glibc
        // malloc arenas and short-lived file mappings both use it). Once the
        // exact node and an empty huge/swap intersection are known under the
        // same locks, no split can occur and therefore none of the fallible
        // scratch plan below is needed. This is the same semantic operation
        // as `unmap_region`, kept here so syscall-side file-owner retirement
        // remains in the enclosing VMA transaction.
        let exact_regular = !huge.iter().any(|region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            re > lo && rb < hi
        }) && regions.get(lo).is_some_and(|region| region.len == len)
            && regions.swap_pages.range(lo..hi).next().is_none();
        if exact_regular {
            // Interval notifiers learn of the removal in the same region-lock
            // hold as the table change, before any frame below is released.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Unmap);
            let region = regions
                .remove(lo)
                .expect("exact VMA disappeared under region lock");
            // The punched range stops being mapped: its guard markers go too.
            regions.drop_guards(lo, hi);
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
            drop(regions);
            drop(huge);
            let reclaimed = self.detach_empty_page_tables(region.base, region.len >> 12);
            if deferred {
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
            match &reclaimed {
                Some((_, lo, span)) => self.flush_region_broadcast_tables(*lo, *span, true),
                None => self.flush_region_broadcast(region.base, region.len >> 12),
            }
            if self.root.as_u64() != 0 {
                self.free_region_frames(&region);
            }
            if let Some((frames, _, _)) = reclaimed {
                // SAFETY: detached from this root + unregistered above; the
                // broadcast retired stale walks; tables are never COW-shared.
                unsafe { crate::frame::free_unique_frame_batch(&frames) };
            }
            return Ok(());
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
                // A private file mapping's file pages also give their
                // owner's hold back, after the synchronous flush.
                let file_pages = private_file_pages(
                    old.perms,
                    old.phys.indexed_range(p_first, p_last).map(|(_, p)| p),
                )
                .count();
                shared_release_count = shared_release_count
                    .checked_add(file_pages)
                    .ok_or(AddressSpaceError::AllocationFailed)?;
            }
        }
        let mut kept_regions = Vec::new();
        kept_regions
            .try_reserve_exact(replacement_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut to_free: Vec<crate::frame::PhysFrame> = Vec::new();
        to_free
            .try_reserve_exact(private_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut shared_to_release: Vec<PhysAddr> = Vec::new();
        shared_to_release
            .try_reserve_exact(shared_release_count)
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
            if rb < lo {
                let n = ((lo - rb) >> 12) as usize;
                // Kept head keeps its materialized prefix; the region stays
                // demand-paged (BRK_HEAP/STACK_SEGMENT permits a short phys
                // list).
                kept_regions.push(Region {
                    base: VirtAddr::new(rb),
                    len: (n as u64) * 4096,
                    perms: old.perms,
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
                    perms: old.perms,
                    phys: old
                        .phys
                        .try_window(start, usize::MAX)
                        .map_err(|_| AddressSpaceError::AllocationFailed)?,
                });
            }
        }
        // What is in swap of the range goes with it (`zap_nonpresent_ptes`).
        // SAFETY: the live root, if any, under the region lock.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let swap = unsafe { self.begin_swap_move(&regions, (lo, hi), 0, 0) }?;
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
                        .filter(|phys| phys.raw() != 0 && !crate::frame::is_zero_page(*phys))
                        .map(crate::frame::PhysFrame::new),
                );
                // A file page's hold goes back as a shared mapping's does,
                // which keeps this punch's release synchronous: the owner
                // must not see the page released before every translation
                // of it is gone. Its COW reference goes with `to_free`.
                shared_to_release.extend(private_file_pages(
                    old.perms,
                    old.phys.indexed_range(p_first, p_last).map(|(_, p)| p),
                ));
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
            for (i, _) in region.present() {
                let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
                let _ = self.unmap_huge_leaf(va, region.size);
            }
            region.release();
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
        // Preserved head/tail fragments keep theirs — they lie outside it.
        regions.drop_guards(lo, hi);
        // SAFETY: the same lock is still held.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut dropped_swap = unsafe { self.finish_swap_move(&mut regions, swap) };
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
        drop(regions);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::swap::swap_put_entries(&mut dropped_swap);
        // ONE cross-CPU invalidation covering the punched window, BEFORE any
        // frame is freed for reuse (same mmu_gather shape as the live
        // `unmap_region` path). This also replaces the previous PER-PAGE
        // broadcast+ack-wait (`unmap_4kb`) a CLONE_VM AS paid here — an IPI
        // round-trip per punched page under MAP_FIXED churn.
        let reclaimed = if punched_pages > 0 {
            self.detach_empty_page_tables(base, (hi - lo) >> 12)
        } else {
            None
        };
        // A punch that touched NO shared region (the common case — musl's
        // thread-stack teardown spans a PROT_NONE guard plus the stack, two
        // private regions) joins the deferred-flush batch: one quarantined
        // entry instead of a broadcast per call. Shared punches keep the
        // synchronous ordering their external owners rely on.
        if punched_pages > 0 && !shared && shared_to_release.is_empty() {
            let (pt_frames, span_lo, span_pages) = match reclaimed {
                Some((frames, rlo, rspan)) => (frames, rlo.as_u64(), rspan),
                None => (Vec::new(), base.as_u64(), (hi - lo) >> 12),
            };
            self.defer_punch_flush(span_lo, span_pages, (hi - lo) >> 12, to_free, pt_frames);
            return Ok(());
        }
        if punched_pages > 0 {
            match &reclaimed {
                Some((_, rlo, span)) => self.flush_region_broadcast_tables(*rlo, *span, true),
                None => self.flush_region_broadcast(base, (hi - lo) >> 12),
            }
        }
        if self.root.as_u64() != 0 {
            // `to_free` comes exclusively from `Region.phys`, whose backing
            // lists contain data frames only. The range flush above completed
            // before this batched owner drop.
            crate::frame::free_frame_batch(&to_free);
        }
        // Shared owners may return their last frame to an external cache, so
        // release them only after the same remote invalidation that protects
        // private backing reuse. The shared-owner transaction remains held.
        // A file's page a private mapping had is among them, its COW
        // reference already given back above while the hold kept it.
        for phys in shared_to_release {
            release_shared_phys(phys);
        }
        if let Some((frames, _, _)) = reclaimed {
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
    /// A page of a private mapping that is in swap, a copy the mapping made of
    /// a file page, goes as the copies do: its entry leaves the leaf and its
    /// slot is given up (`zap_pte_range` with `even_cows`, `free_swap_and_cache`).
    ///
    /// A window touching a huge leaf cannot be retained and delegates to the
    /// full punch ([`ZapOutcome::RangeRemoved`]): a retained 4 KiB region
    /// cannot describe a torn huge leaf, and file windows — the zap's reason
    /// to exist — are regular regions. Callers mirror the outcome in their
    /// own owner tables.
    ///
    /// LOCKED regions are NOT exempt. `madvise_dontneed` refuses them;
    /// truncate is destructive in the munmap family
    /// (whose punch also ignores LOCKED), and a locked file mapping must
    /// still stop serving past-EOF frames. The LOCKED bit survives on the
    /// retained region, so pages re-faulted after re-extension re-enter
    /// under the lock policy.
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
        if huge_overlap {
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
                // A private file mapping's file pages give their hold back
                // too (`even_cows` zaps the copies with them).
                shared_release_count = shared_release_count.saturating_add(
                    private_file_pages(
                        region.perms,
                        region.phys.indexed_range(p_first, p_last).map(|(_, p)| p),
                    )
                    .count(),
                );
            }
        });
        let mut to_free: Vec<crate::frame::PhysFrame> = Vec::new();
        to_free
            .try_reserve_exact(private_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let mut shared_to_release: Vec<PhysAddr> = Vec::new();
        shared_to_release
            .try_reserve_exact(shared_release_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        // The swapped-out copies of private mappings: only private memory is
        // ever in swap. Their entries leave the leaves now, or nothing does.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut discarded_swap = self.take_swapped_pages(&mut regions, lo, hi)?;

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
            let perms = region.perms;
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
                        *slot = PhysAddr::new(0);
                        // The zero page is nobody's to release, and in no RSS.
                        if crate::frame::is_zero_page(phys) {
                            continue;
                        }
                        crate::rmap::remove(phys, self.root, va);
                        let file = private_file_page(perms, phys);
                        if shared_region {
                            shared_to_release.push(phys);
                        } else {
                            if file {
                                shared_to_release.push(phys);
                            }
                            to_free.push(crate::frame::PhysFrame::new(phys));
                        }
                        retired += 1;
                        shared_retired += u64::from(shared_rss || file);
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
        drop(regions);
        drop(huge);

        if retired > 0 {
            // ONE cross-CPU invalidation covering the window, BEFORE any
            // frame is released for reuse — the punch's ordering. The zap
            // detaches no page tables (a retained region may re-fault
            // immediately), so the invalidation spans exactly the window.
            // Unlike the punch this release is never deferred: truncate is
            // not the munmap hot path, and shared file frames — the zap's
            // common case — require the synchronous ordering anyway.
            self.flush_region_broadcast(base, (hi - lo) >> 12);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::swap::swap_put_entries(&mut discarded_swap);
        if self.root.as_u64() != 0 && !to_free.is_empty() {
            // `to_free` comes exclusively from retained regions' phys lists
            // snapshotted under the lock above; the range flush completed
            // before this batched owner drop.
            crate::frame::free_frame_batch(&to_free);
        }
        // Shared owners may return their last frame to an external cache,
        // so release them only after the remote invalidation that protects
        // private backing reuse. The shared-owner transaction remains held.
        // A private mapping's file page gave its COW reference back above.
        for phys in shared_to_release {
            release_shared_phys(phys);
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
            }
            if detached.is_empty() {
                return None;
            }
            Some((detached, VirtAddr::new(lo), (end - lo) >> 12))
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
        frames: Vec<crate::frame::PhysFrame>,
        page_tables: Vec<crate::frame::PhysFrame>,
    ) {
        enum Outcome {
            Queued,
            Drain(DeferredFlush),
            Fallback(Vec<crate::frame::PhysFrame>, Vec<crate::frame::PhysFrame>),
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
                    crate::frame::free_frame_batch(&frames);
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
            crate::frame::free_frame_batch(&batch.loose_frames);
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
    /// reaches. Ranged
    /// invalidation covers small spans; a tag-wide invalidation is used past
    /// the ceiling (mirroring Linux's `tlb_single_page_flush_ceiling`). Callers
    /// MUST have already torn down / rewritten the covered leaves and must call
    /// this before frame reuse.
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
            const FULL_FLUSH_PAGE_CEILING: u64 = 512;
            if pages == 0 || !self.needs_remote_tlb_invalidation() {
                return;
            }
            let req = if pages > FULL_FLUSH_PAGE_CEILING {
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag())
            } else {
                crate::tlb_shootdown::ShootdownRequest::for_range(
                    self.translation_tag(),
                    base.as_u64(),
                    pages,
                )
            };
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
        const FULL_FLUSH_PAGE_CEILING: u64 = 512;
        if pages == 0 {
            return;
        }
        if pages > FULL_FLUSH_PAGE_CEILING {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag()),
            );
        } else {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_range(
                    self.translation_tag(),
                    base.as_u64(),
                    pages,
                ),
            );
        }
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
    /// SHARED (borrowed) regions and huge regions are left for the victim's
    /// own exit. The swap entries of the private ones are given up as their
    /// leaves are (`zap_nonpresent_ptes` → `swap_put_entries_direct`), so a
    /// slot that only the victim had is free at once. A frame that the swap
    /// cache has too is only dropped by this mapping; the cache frees it.
    /// LOCKED does not exempt a condemned
    /// process: like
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
        self.put_reaped_swap_entries(&mut regions);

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
                let perms = r.perms;
                r.phys.for_each_chunk_mut(0, n, |_, slots| {
                    // A file's page goes back to its owner, who keeps it:
                    // the COW reference first, then the hold.
                    let file_pages = private_file_pages(perms, slots.iter()).count();
                    crate::frame::free_phys_batch(slots);
                    release_private_file_pages(perms, slots.iter());
                    let mut here = 0usize;
                    for p in slots {
                        if p.raw() != 0 {
                            // The zero page is no page the reaper frees.
                            here += usize::from(!crate::frame::is_zero_page(*p));
                            *p = PhysAddr::new(0);
                        }
                    }
                    freed += here.saturating_sub(file_pages);
                });
            }
        });
        ReapOutcome::Reaped(freed)
    }

    /// Give up the swap entries of the victim's private mappings, as the OOM
    /// reaper's `zap_pte_range` does with each one it meets. A shared mapping
    /// has none: its pages are its object's. Allocates nothing, so the reaper
    /// makes progress when memory is gone.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn put_reaped_swap_entries(&self, regions: &mut RegionTable) {
        const BATCH: usize = 64;
        let mut pages = [VirtAddr::new(0); BATCH];
        let mut entries = [crate::swap::SwapPte::ZERO; BATCH];
        let mut from = 0u64;
        loop {
            let mut count = 0usize;
            for &va in regions.swap_pages.range(from..) {
                if count == BATCH {
                    break;
                }
                from = va + 4096;
                let private = regions
                    .containing(va)
                    .is_some_and(|r| !r.perms.contains(RegionPerms::SHARED));
                if private {
                    pages[count] = VirtAddr::new(va);
                    count += 1;
                }
            }
            if count == 0 {
                return;
            }
            // SAFETY: the region lock is held and no victim task runs; every
            // page in `swap_pages` has its entry in its leaf.
            let taken = unsafe {
                crate::swap::take_swap_entries_into(
                    self.root,
                    &pages[..count],
                    &mut entries[..count],
                )
            };
            if taken.is_err() {
                // The entries stay, for the victim's own exit to give up.
                return;
            }
            for page in &pages[..count] {
                regions.swap_pages.remove(&page.as_u64());
            }
            crate::swap::swap_put_entries(&mut entries[..count]);
        }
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
            unsafe { self.unmap_backing_leaves_local(base, slots, region.perms) };
        }
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn unmap_region_leaves_local(&self, region: &Region) {
        // SAFETY: see the x86_64 variant.
        for (first, slots) in region.phys.chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            // SAFETY: chunk inherits the caller's stable region/root contract.
            unsafe { self.unmap_backing_leaves_local(base, slots, region.perms) };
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
                let removed = if vma_is_shmem(region.perms) {
                    // SAFETY: as above; the caller retires the span.
                    unsafe { self.zap_shmem_run(run, pages, false) }
                } else {
                    // SAFETY: as above.
                    let removed = unsafe {
                        crate::x86_64::paging::unmap_4kb_range_unflushed(self.root, run, pages)
                    };
                    removed != Ok(0)
                };
                // An error is treated as "may have cleared leaves": the
                // span then errs towards invalidating too much.
                if removed {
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
            unsafe { self.unmap_backing_leaves_local(base, slots, region.perms) };
        }
    }

    /// Add what the leaves of a region-relative interval say about its pages to
    /// the pages' marks, and do `then` to the leaves.
    ///
    /// # Safety
    /// The caller pins the live root and region backing for the whole walk.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn harvest_leaves_local(
        &self,
        region: &Region,
        first: usize,
        end: usize,
        then: crate::paging::LeafUpdate,
    ) {
        for (index, slots, marks) in region.phys.marked_chunks(first, end) {
            if backed_slots_mask(slots) == 0 {
                continue;
            }
            let (mut young, mut dirty) = (0u64, 0u64);
            // SAFETY: the interval is the caller's, and no `then` gives a
            // right. An error means that a huge leaf is in the way: it is none
            // of this region's.
            let _ = unsafe {
                crate::paging::update_4kb_range_existing(
                    self.root,
                    VirtAddr::new(region.base.as_u64() + index as u64 * 4096),
                    slots.len() as u64,
                    true,
                    |page, _, leaf| {
                        young |= u64::from(leaf.young()) << page;
                        dirty |= u64::from(leaf.dirty()) << page;
                        then
                    },
                    |_, _, _| {},
                )
            };
            marks.add_to(young, PageMarks::YOUNG);
            marks.add_to(dirty, PageMarks::DIRTY);
        }
    }

    /// Take the leaves of a region-relative interval down although the pages
    /// stay, and keep in the pages' marks what the leaves said about them, as
    /// Linux carries a pte over (`ptep_get_and_clear` in `move_ptes`,
    /// `change_pte_range` and `try_to_migrate_one`). Invalidates as
    /// [`Self::unmap_region_leaves_local`] does.
    ///
    /// # Safety
    /// The caller pins the live root and region backing for the whole walk.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn detach_region_window_local(&self, region: &Region, first: usize, end: usize) {
        // SAFETY: forwarded; removing a leaf takes rights away.
        unsafe { self.harvest_leaves_local(region, first, end, crate::paging::LeafUpdate::Remove) }
    }

    /// [`Self::detach_region_window_local`] for a whole region.
    ///
    /// # Safety
    /// As there.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn detach_region_leaves_local(&self, region: &Region) {
        // SAFETY: forwarded.
        unsafe { self.detach_region_window_local(region, 0, region.phys.len()) }
    }

    /// Bring the marks of a region that is about to move up to date, so that
    /// the leaves at its new place start in the state of the old ones.
    ///
    /// # Safety
    /// As there.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn observe_region_leaves(&self, region: &Region) {
        if self.root.as_u64() == 0 {
            return;
        }
        // SAFETY: forwarded; nothing changes.
        unsafe {
            self.harvest_leaves_local(
                region,
                0,
                region.phys.len(),
                crate::paging::LeafUpdate::Keep,
            )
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
    unsafe fn unmap_backing_leaves_local(
        &self,
        base: VirtAddr,
        backing: &[PhysAddr],
        perms: RegionPerms,
    ) {
        let shmem = vma_is_shmem(perms);
        Self::for_each_resident_run(base, backing, |run, pages| {
            if shmem {
                // SAFETY: as below; the walk invalidates as the unmap does.
                unsafe { self.zap_shmem_run(run, pages, true) };
                return;
            }
            // SAFETY: the run is page-aligned, names authoritative live
            // backing, and inherits the caller's live-root contract.
            unsafe { self.unmap_virtual_range_local(run, pages) };
        });
    }

    /// Take the leaves of a run of a shmem mapping down, and mark dirty the
    /// page of each that was written: its dirty bit goes with the leaf, and
    /// the page is not anonymous, so `zap_present_folio_ptes` moves the bit to
    /// the page (`folio_mark_dirty`). `invalidate` retires this CPU's
    /// translations as [`crate::paging::update_4kb_range_existing`] does.
    /// Returns whether a leaf may have gone.
    ///
    /// # Safety
    /// As [`Self::unmap_backing_leaves_local`]; without `invalidate` the caller
    /// retires this CPU's translations of the run before it runs user code of
    /// this address space again.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn zap_shmem_run(&self, run: VirtAddr, pages: u64, invalidate: bool) -> bool {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        const STEP: u64 = 64;
        let mut cleared = false;
        let mut start = 0;
        while start < pages {
            let count = (pages - start).min(STEP);
            // The walk takes no lock: the pages are marked after it.
            let mut dirty = [PhysAddr::new(0); STEP as usize];
            // SAFETY: forwarded; removing a leaf takes rights away, and the
            // closures take no lock and do not allocate.
            let removed = unsafe {
                update_4kb_range_existing(
                    self.root,
                    VirtAddr::new(run.as_u64() + start * 4096),
                    count,
                    invalidate,
                    |_, _, _| LeafUpdate::Remove,
                    |page, frame, old| {
                        if old.dirty() {
                            dirty[page as usize] = frame;
                        }
                    },
                )
            };
            // An error is taken as "may have cleared leaves".
            cleared |= removed != Ok(0);
            for frame in dirty {
                crate::page_flags::mark_dirty(frame);
            }
            start += count;
        }
        cleared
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

    /// Tear down every leaf descriptor in an explicit virtual interval, for
    /// [`Self::unmap_backing_leaves_local`]. What the leaves say about their
    /// pages is lost: where the pages stay, it is
    /// [`Self::detach_region_window_local`] that takes the leaves away.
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
            MapError::NonCanonical => AddressSpaceError::OutOfRange,
            MapError::UnalignedVirt | MapError::UnalignedPhys => {
                AddressSpaceError::AlignmentMismatch
            }
            MapError::AlreadyMapped | MapError::EncounteredBlock => AddressSpaceError::Overlap,
            // See the x86_64 twin: unreachable from the install path.
            MapError::NotMapped => AddressSpaceError::Unmapped,
        }
    }

    /// Map every resident page of `region` at its place, with the rights the
    /// region has for it and the state its marks have.
    ///
    /// # Safety
    /// The root is live, and the region lock of the address space pins the
    /// backing; nothing is mapped in the range.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn install_region_leaves_local(&self, region: &Region) -> Result<(), AddressSpaceError> {
        use crate::paging::map_4kb_scatter_range;
        if region.perms.prot_only().0 == 0 {
            return Ok(());
        }
        for (first, slots, marks) in region.phys.marked_chunks(0, region.phys.len()) {
            let base = VirtAddr::new(region.base.as_u64() + first as u64 * 4096);
            let cow_counts = region
                .perms
                .contains(RegionPerms::COW)
                .then(|| crate::frame::cow::count_batch(slots));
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
                        marks.get(index),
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
    /// authoritative, the PTE can lag it: `cow_split_on_write` repoints
    /// `region.phys[i]` to the fresh private frame and removes the PTE, and
    /// only the SEPARATE `remap_page` installs the new one. Freeing a PTE's
    /// target instead was the root of the "marginal-buddy" corruption.
    /// Freeing `region.phys[i]` frees exactly the frame this region owns,
    /// whatever its PTE is.
    ///
    /// Drop every reverse-map owner described by authoritative region backing.
    /// Live-range teardown uses this complete walk because it may retire an
    /// arbitrary subrange independently of page-table-tree lifetime.
    fn remove_region_rmaps(&self, region: &Region) {
        // Same batched retirement as the tree-walk path in `Drop`:
        // one shard lock per flush instead of one per page.
        let mut batch: Vec<(PhysAddr, PhysAddr, VirtAddr)> = Vec::new();
        for (i, p) in region.phys.indexed() {
            if p.raw() != 0 {
                let va = VirtAddr::new(region.base.as_u64() + (i as u64) * 4096);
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
        //
        // A file's page in a private file mapping gives its COW reference back
        // with the rest, and then, still held, its owner's hold.
        for (_, phys) in region.phys.chunks(0, pages) {
            crate::frame::free_phys_batch(phys);
            release_private_file_pages(region.perms, phys.iter());
        }
    }

    /// Retire a live range's complete reverse-map ownership, then release its
    /// authoritative backing.
    fn free_region_frames(&self, region: &Region) {
        self.remove_region_rmaps(region);
        self.release_region_frames(region);
    }

    /// Number of mapped regions.
    #[inline]
    pub fn region_count(&self) -> usize {
        self.regions.lock().len() + self.huge_regions.lock().len()
    }

    /// Return whether `vaddr` belongs to a registered base-page or hardware
    /// huge-page region.
    /// Diagnostic: describe the VMA bookkeeping and per-page backing state at
    /// `vaddr` (region bounds/perms, the `phys` slot, and any swap entry) as
    /// one line. Read-only; intended for one-shot fault forensics.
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
        let _ = write!(out, " swap={}", table.swap_pages.contains(&v));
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
    /// its shared backing faults back in. Any unmapped page rejects the whole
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
                    false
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
            // `mincore_hugetlb`: a page is resident where its huge page is.
            for va in (begin..end).step_by(4096) {
                state[((va - lo) >> 12) as usize] = 0x80 | u8::from(region.frame_at(va).is_some());
            }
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

    /// Copy resident user bytes through the kernel direct map without taking a
    /// page fault. Stops at the first unmapped or lazily unbacked byte.
    ///
    /// This is suitable for hard-IRQ sampling: it consults authoritative
    /// region ownership under the address-space locks and never dereferences
    /// the userspace virtual address directly.
    pub fn copy_user_bytes_nofault(&self, vaddr: VirtAddr, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        while copied < dst.len() {
            let address = vaddr.as_u64().saturating_add(copied as u64);
            let base_regions = self.regions.lock();
            if let Some(region) = base_regions.containing(address) {
                // A guard page reads as a fault (a guarded SHARED page still
                // owns its frame, so the backing alone cannot say).
                if base_regions.guard_pages.contains(&(address & !0xFFF)) {
                    break;
                }
                let offset = address - region.base.as_u64();
                let page = (offset / 4096) as usize;
                let in_page = (offset % 4096) as usize;
                let Some(phys) = region
                    .phys
                    .get(page)
                    .copied()
                    .filter(|phys| phys.as_u64() != 0)
                else {
                    break;
                };
                // A revoked device frame is not accessible (its device may be
                // in D3); like an absent page, it ends the copy.
                if region.perms.contains(RegionPerms::SHARED) && device_revoke::is_revoked(phys) {
                    break;
                }
                let amount = (4096 - in_page).min(dst.len() - copied);
                // SAFETY: the region lock retains ownership of this resident
                // frame; PhysAddr::kernel_ptr addresses its direct mapping.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        PhysAddr::new(phys.as_u64().saturating_add(in_page as u64))
                            .kernel_ptr::<u8>(),
                        dst[copied..].as_mut_ptr(),
                        amount,
                    );
                }
                copied += amount;
                continue;
            }
            drop(base_regions);

            let huge_regions = self.huge_regions.lock();
            let Some(region) = huge_regions.iter().find(|region| {
                address >= region.base.as_u64()
                    && address < region.base.as_u64().saturating_add(region.len)
            }) else {
                break;
            };
            let offset = address - region.base.as_u64();
            let frame_size = region.page_size();
            let in_frame = offset % frame_size;
            let Some(backing) = region.frame_at(address) else {
                break;
            };
            let amount = ((frame_size - in_frame) as usize).min(dst.len() - copied);
            // SAFETY: the huge-region lock retains this owned backing frame.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    PhysAddr::new(backing.phys().saturating_add(in_frame)).kernel_ptr::<u8>(),
                    dst[copied..].as_mut_ptr(),
                    amount,
                );
            }
            copied += amount;
        }
        copied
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
                for (_, frame) in region.present() {
                    let node = frame.node();
                    node_pages[node] = node_pages[node].saturating_add(pages_per_leaf);
                }
                let resident_pages = region.resident_base_pages();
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
                        // `can_gather_numa_stats`: not the zero page.
                        if phys.raw() == 0 || crate::frame::is_zero_page(*phys) {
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
    /// frame but the leaf is absent or stale; it gets the page's marks and
    /// returns those it has then.  An unbacked page receives a
    /// unique ticket; allocation, zeroing, and filesystem callbacks then run
    /// without this address space's IRQ-disabling lock.  A peer faulting the
    /// same page observes `InProgress`, while a different page gets its own
    /// ticket and can progress concurrently.
    fn claim_demand_page(
        &self,
        v: u64,
        repair_backed: impl FnOnce(
            PhysAddr,
            RegionPerms,
            PageMarks,
        ) -> Result<PageMarks, AddressSpaceError>,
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
        repair_backed: impl FnOnce(
            PhysAddr,
            RegionPerms,
            PageMarks,
        ) -> Result<PageMarks, AddressSpaceError>,
    ) -> Result<DemandPageClaim, AddressSpaceError> {
        let mut regions = self.regions.lock();
        let (index, perms) = {
            let region = regions.containing(v).ok_or(AddressSpaceError::Unmapped)?;
            let rb = region.base.as_u64();
            // A stack guard is never backed, forced or not: the remote path
            // grows the stack instead (Linux `expand_stack`).
            if region.perms.prot_only().0 == 0
                && (!force || region.perms.contains(RegionPerms::STACK_GUARD))
            {
                return Err(AddressSpaceError::Unmapped);
            }
            // `handle_pte_marker` -> VM_FAULT_SIGSEGV. Checked before the
            // backed-page repair: a guarded SHARED page keeps its frame (the
            // data outlives the guard, as page-cache data does on Linux) but
            // must not be mapped again until MADV_GUARD_REMOVE.
            if regions.guard_pages.contains(&(v & !0xFFF)) {
                return Err(AddressSpaceError::GuardPage);
            }
            // The page went to swap after this fault looked for its entry
            // (`swap_fault`). Its slot is empty, but it is no page to fill: a
            // fill would map zeroes, or a private file mapping the file's
            // page, over the page's own contents.
            if regions.swap_pages.contains(&(v & !0xFFF)) {
                return Ok(DemandPageClaim::Swapped);
            }
            let index = ((v - rb) >> 12) as usize;
            // `containing(v)` proved the page lies in this region, so `index`
            // is valid. A sparse demand region treats a missing prefix entry
            // exactly like an explicit zero slot.
            let phys = region.phys.get(index).copied().unwrap_or(PhysAddr::new(0));
            if phys.raw() != 0 {
                // xe_bo_cpu_fault: a revoked device page is mapped again only
                // through its driver, which resumes the device first.
                if region.perms.contains(RegionPerms::SHARED) && device_revoke::is_revoked(phys) {
                    return Ok(DemandPageClaim::Revoked(phys));
                }
                let marks = repair_backed(phys, region.perms, region.marks_at(index))?;
                region.phys.add_marks(index, marks);
                return Ok(DemandPageClaim::Resolved);
            }
            (index, region.perms)
        };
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
            perms,
        })
    }

    /// The zero page, for a fault at `v` that does not store to private
    /// anonymous memory: `do_anonymous_page` maps it read-only unless the
    /// fault is a write (`FAULT_FLAG_WRITE`, also a forced one), and the
    /// first store copies it. Not for shared, file, SysV or special mappings,
    /// nor one that is not write-back memory.
    fn zero_page_for(&self, v: u64, access: PageAccess, zero: ZeroPage) -> Option<PhysAddr> {
        if zero == ZeroPage::Never || matches!(access, PageAccess::Write) {
            return None;
        }
        let perms = self.regions.lock().containing(v)?.perms;
        let anonymous = !perms.contains(RegionPerms::SHARED)
            && !perms.contains(RegionPerms::FILE_DEMAND)
            && !perms.contains(RegionPerms::SYSV_SHM)
            && !perms.contains(RegionPerms::LOCK_EXEMPT)
            && !perms.contains(RegionPerms::EXTERNAL_REFS)
            && perms.memory_type() == crate::memtype::MemoryType::WriteBack;
        if !anonymous || access.stores(perms) {
            return None;
        }
        crate::frame::zero_page()
    }

    /// Publish a claimed frame and install its leaf as one region-lock
    /// transaction.  `false` means a concurrent VMA removal cancelled the
    /// ticket; the caller still owns anonymous backing and must free it.
    ///
    /// The caller must have reserved one reverse-map owner slot for `phys`.
    /// Success consumes it without allocation; either `false` or `Err` leaves
    /// it for the caller to release with `release_reserved_owner_slots`.
    ///
    /// `install` gets the marks of a new page, none, and returns those the page
    /// is published with.
    fn finish_demand_page(
        &self,
        v: u64,
        ticket: u64,
        phys: PhysAddr,
        install: impl FnOnce(PhysAddr, RegionPerms, PageMarks) -> Result<PageMarks, AddressSpaceError>,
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
        if region
            .phys
            .get_mut(index)
            .is_none_or(|slot| slot.raw() != 0)
        {
            regions.demand_pages.remove(v);
            return Ok(false);
        }
        let perms = region.perms;
        match install(phys, perms, PageMarks::NONE) {
            Ok(marks) => region.publish_backing(index, phys, marks),
            Err(error) => {
                // The frame is still owned by the fault path. Keep metadata
                // lazy so a later fault can retry, and let the caller release
                // the unpublished frame after this lock is dropped.
                regions.demand_pages.remove(v);
                return Err(error);
            }
        }
        // Demand fill: one more resident page (the slot was verified zero
        // above; in-place backing writes bypass the insert/remove accounting).
        // The zero page is no page of this mapping's; a file's page is one
        // of its file pages.
        regions.acct.add_resident_page(perms, phys);
        // Publication, reverse-map ownership, and ticket retirement are one
        // region-lock transaction. An overlapping unmap cannot free `phys`
        // between the leaf install and rmap registration.
        crate::rmap::add_reserved(phys, self.root, VirtAddr::new(v));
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
    /// No closure runs under the lock and nothing allocates outside the
    /// region table's own fallible growth (a reservation failure skips
    /// that page), so taking the whole set atomically cannot deadlock
    /// against the per-page paths: a ticket means the same thing to
    /// every observer however many were issued beside it.
    fn claim_demand_range(&self, first: u64, pages: u64) -> Vec<DemandRangeClaim> {
        let mut claimed = Vec::new();
        if pages == 0 {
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
            if perms.prot_only().0 == 0 || regions.guard_pages.contains(&v) {
                continue;
            }
            if regions.swap_pages.contains(&v) || regions.demand_pages.get(v).is_some() {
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
                perms,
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
    /// `COW` / `LOCKED`) with non-zero prot — so the runs feed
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
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn collect_anon_reclaim_candidates(
        &self,
        out: &mut Vec<crate::reclaim::ReclaimRangeCandidate>,
        max_pages: usize,
    ) {
        use crate::reclaim::ReclaimRangeCandidate;
        if max_pages == 0 {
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
        {
            let table = self.regions.lock();
            let start = table.anon_reclaim_cursor.get() & !0xFFF;
            let mut next_cursor = start;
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
                    // Match swap_out_private_batch's eligibility exactly.
                    if !swap_vm::swappable(region.perms) {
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
                        i = next;
                        let va = rb + (i as u64) * 4096;
                        next_cursor = va.saturating_add(4096);
                        // Skip holes (unbacked) and the pages that the swap
                        // executor keeps resident: pinned ones
                        // (folio_maybe_dma_pinned), KSM pages, and those that a
                        // write fault is copying.
                        if region.phys[i].raw() == 0
                            || !Self::may_swap_frame(&table, va, region.phys[i])
                        {
                            i += 1;
                            continue;
                        }
                        // CLOCK reference step: clear+read the leaf accessed bit. A
                        // warm page (A was set) is given a second chance — its bit is
                        // cleared and it is skipped this pass; only a cold page
                        // (untouched since the previous pass) starts a reclaim run.
                        // SAFETY: `root` is this space's live identity-reachable root.
                        let cold = !unsafe { region.test_and_clear_young(root, i) };
                        if !cold {
                            i += 1;
                            continue;
                        }
                        // Extend a maximal cold run, ageing each page as we go.
                        let run_base = va;
                        let mut run_len = 1usize;
                        i += 1;
                        while i < last && collected + run_len < max_pages {
                            let cva = rb + (i as u64) * 4096;
                            if region.phys[i].raw() == 0
                                || !Self::may_swap_frame(&table, cva, region.phys[i])
                            {
                                break;
                            }
                            next_cursor = cva.saturating_add(4096);
                            // SAFETY: `root` is this space's live identity-reachable root.
                            let cold = !unsafe { region.test_and_clear_young(root, i) };
                            if !cold {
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

            let stopped = scan_interval(start, u64::MAX) || (start != 0 && scan_interval(0, start));
            if stopped {
                table
                    .anon_reclaim_cursor
                    .set(if next_cursor < Self::USER_HALF_END {
                        next_cursor
                    } else {
                        0
                    });
            }
        }
        out.extend(scratch.iter().take(n).filter_map(|c| *c));
    }

    /// Execute this address space's selected PSS reclaim ranges with live VMA
    /// ownership integration and explicit partial progress.
    ///
    /// Large ranges are split at the runtime swap batch ceiling. A plan that
    /// names another root, shared/COW/locked backing, or malformed metadata
    /// stops at the first such submission and reports the pages already
    /// completed; earlier batches remain valid swap entries.
    ///
    /// # Safety
    ///
    /// `self.root` must remain a live identity-reachable root for the pass.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn swap_out_reclaim_plan(
        &self,
        plan: &crate::reclaim::ReclaimBatchPlan,
    ) -> crate::swap::SwapBatchReport {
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
                match unsafe { self.swap_out_private_batch(base, pages) } {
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

    /// Back the page at `vaddr` whose `phys[i]` is the zero sentinel
    /// (lazy-allocated), as a load would but with a page of its own: a fresh
    /// zeroed frame, never the zero page, recorded in the region's `phys`
    /// slot, with the leaf PTE installed with the region's perms. A fault
    /// takes [`Self::demand_alloc_page_for_fault`], which maps the zero page
    /// for a load from private anonymous memory as Linux does.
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
        unsafe { self.demand_page_in(vaddr, PageAccess::Read, false, 0, ZeroPage::Never) }
    }

    /// The fault-serving twin of [`Self::demand_alloc_page`], which reads: it
    /// takes the access that faulted, and the faulting task's id, so that the
    /// resolution can be counted as a minor or major fault for that task (see
    /// `demand_page_in`'s `fault_task`). Used by the trap paths, via
    /// `frame::reclaim_wait::try_demand_page`; a caller that is not a fault
    /// passes task 0.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn demand_alloc_page_for_fault(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.demand_page_in(vaddr, access, false, fault_task, ZeroPage::ForLoads) }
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

    /// The body of [`Self::demand_alloc_page`]. A store maps a writable page
    /// dirty at once (`maybe_mkwrite(pte_mkdirty(entry))`), so that it faults
    /// no second time; after a load the page is young and clean. `force` is Linux's
    /// `FOLL_FORCE` for a remote access (`access_remote_vm`): it also backs a
    /// page of a `PROT_NONE` VMA. Such a page receives its frame but NO leaf
    /// — a present user leaf would make it accessible to the owner, which
    /// `PROT_NONE` forbids — exactly as `mprotect(PROT_NONE)` leaves resident
    /// pages backed but unmapped.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn demand_page_in(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        force: bool,
        fault_task: u64,
        zero: ZeroPage,
    ) -> Result<(), AddressSpaceError> {
        use crate::x86_64::paging::{map_4kb_demand, MapError};
        let v = vaddr.as_u64() & !0xFFFu64;
        // A hugetlb VMA has its own fault (`hugetlb_fault`).
        if let Some(result) = self.hugetlb_fault(v, force, fault_task) {
            return result;
        }
        // A fault on a swap entry is `do_swap_page`, before any demand
        // allocation.
        // SAFETY: forwarded.
        if let Some(result) = unsafe { self.swap_fault(v, access, force, fault_task) } {
            return result;
        }
        let claim = self.claim_demand_page_mode(v, force, |phys, perms, marks| {
            // A forced remote access to a backed PROT_NONE page needs the
            // frame, never a leaf (see `demand_page_in`).
            if perms.prot_only().0 == 0 {
                return Ok(marks);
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
            if let Some((allocated, (pf, pl), (af, al))) = crate::buddy::frame_audit_state(phys) {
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
            let (flags, marked) = leaf_for_access(perms, phys, marks, access);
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
                    }
                    Ok(marked)
                }
                Err(MapError::AlreadyMapped) => {
                    // SAFETY: INVLPG is always safe; `v` is the page-aligned
                    // faulting VA whose leaf PTE this AS owns.
                    unsafe {
                        crate::x86_64::paging::invlpg(va);
                    }
                    Ok(marks)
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
        if claim == DemandPageClaim::Swapped {
            // SAFETY: forwarded. `None`: another fault took it back meanwhile,
            // and the retried access finds it.
            return unsafe { self.swap_fault(v, access, force, fault_task) }.unwrap_or(Ok(()));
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
            perms,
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
                // A private mapping maps the file's page for a load and a
                // copy of it for a store.
                Ok(phys) if !externally_owned => {
                    match private_file_fault_frame(PhysAddr::new(phys), access.stores(perms)) {
                        Ok(phys) => phys,
                        Err(error) => {
                            self.cancel_demand_page(v, ticket);
                            return Err(error);
                        }
                    }
                }
                Ok(phys) => PhysAddr::new(phys),
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(file_fault_error(error));
                }
            }
        } else if let Some(zero) = self.zero_page_for(v, access, zero) {
            zero
        } else {
            let frame = match crate::mempolicy::alloc_frame_policied(crate::frame::local_node()) {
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
            release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
            return Err(AddressSpaceError::AllocationFailed);
        }

        let published = match self.finish_demand_page(v, ticket, phys, |phys, perms, marks| {
            if perms.prot_only().0 == 0 {
                // Forced PROT_NONE backing: frame only (see `demand_page_in`).
                return Ok(marks);
            }
            let (flags, marks) = leaf_for_access(perms, phys, marks, access);
            // SAFETY: finish_demand_page holds the authoritative region lock;
            // `phys` has just become this page's backing and the root is live.
            match unsafe { map_4kb_demand(self.root, VirtAddr::new(v), phys, flags) } {
                Ok(()) => Ok(marks),
                Err(error) => Err(demand_map_error(error)),
            }
        }) {
            Ok(published) => published,
            Err(error) => {
                crate::rmap::release_reserved_owner_slots(phys, 1);
                release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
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
            release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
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
    /// - The claim set is taken atomically ([`Self::claim_demand_range`]):
    ///   one region-lock acquisition reserves a ticket for every page a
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
    /// `access` says what the pages are for: [`PageAccess::Around`] for those
    /// next to a faulting one, the access of a population otherwise.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`]: the batch installs real leaves,
    /// so `self.root` must be the root live on this CPU (the normal
    /// fault path) or a ptrace-stopped tracee's.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn demand_alloc_range(
        &self,
        vaddr: VirtAddr,
        pages: u64,
        access: PageAccess,
    ) -> usize {
        use crate::x86_64::paging::map_4kb_demand;
        // SAFETY: forwarded caller contract.
        unsafe {
            self.demand_range_in(vaddr.as_u64() & !0xFFF, pages, access, |phys, perms, va| {
                if perms.prot_only().0 == 0 {
                    // Unreachable (the batch never claims a PROT_NONE
                    // page); kept so the installer is total, as in
                    // demand_page_in's finish closure.
                    return Ok(PageMarks::NONE);
                }
                let (flags, marks) = leaf_for_access(perms, phys, PageMarks::NONE, access);
                // SAFETY: identity map + AS live (the demand_alloc_range
                // contract); `phys` is the frame this claim owns. The
                // enclosing unsafe block covers this closure body, which
                // is defined inside it.
                match map_4kb_demand(self.root, VirtAddr::new(va), phys, flags) {
                    Ok(()) => Ok(marks),
                    Err(error) => Err(demand_map_error(error)),
                }
            })
        }
    }

    /// The shared body of [`Self::demand_alloc_range`]: everything but
    /// the per-arch leaf installer, which arrives as `install` and is
    /// invoked by `finish_demand_page` under the region lock exactly as
    /// in the single-fault twins.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_range`].
    unsafe fn demand_range_in(
        &self,
        first: u64,
        pages: u64,
        access: PageAccess,
        install: impl Fn(PhysAddr, RegionPerms, u64) -> Result<PageMarks, AddressSpaceError>,
    ) -> usize {
        let release = |claim: &DemandRangeClaim, phys: PhysAddr| {
            // The single fault's release rule: a shared file hook frame
            // balances through the shared release hook; every other
            // frame is the caller's to free, with the owner's hold on a
            // file's page that a private mapping was to map.
            release_unpublished_fault_frame(
                claim.file_backed,
                claim.externally_owned,
                claim.externally_owned,
                phys,
            );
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
                // Demand-zero fill source: the zero page where the access
                // does not store, else a fresh frame, zeroed while this
                // batch owns it exclusively — the anonymous half of
                // demand_page_in, per page.
                if let Some(zero) = self.zero_page_for(claimed[index].v, access, ZeroPage::ForLoads)
                {
                    frames[index] = Some(zero);
                } else if let Ok(frame) =
                    crate::mempolicy::alloc_frame_policied(crate::frame::local_node())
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
                        let claim = &claimed[run_start + slot];
                        let phys = PhysAddr::new(*phys);
                        frames[run_start + slot] = if claim.externally_owned {
                            Some(phys)
                        } else {
                            // A private mapping's: the file's page for a
                            // load, a copy for a populating store.
                            private_file_fault_frame(phys, access.stores(claim.perms)).ok()
                        };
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
            // scatter call did not reach. `to_release` records frames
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
                // and slot still present, slot still zero. Step 3 publishes
                // into the same slot in the same hold: every RegionTable
                // mutation requires this lock, and the scatter install does
                // not touch the region table.
                let mut pages: Vec<(u64, PhysAddr, crate::paging::PtFlags, PageMarks)> = Vec::new();
                let mut positions: Vec<usize> = Vec::new();
                if pages.try_reserve_exact(chunk.len()).is_err()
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
                                if region
                                    .phys
                                    .get_mut(index)
                                    .is_some_and(|slot| slot.raw() == 0)
                                {
                                    let (flags, marks) = leaf_for_access(
                                        region.perms,
                                        phys,
                                        PageMarks::NONE,
                                        access,
                                    );
                                    pages.push((claim.v, phys, flags, marks));
                                    positions.push(pos);
                                } else {
                                    pending.push((pos, phys, true));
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
                                let (va, phys, _, marks) = pages[i];
                                if outcomes[i] {
                                    let region = regions
                                        .containing_backing_mut(va)
                                        .expect("demand region disappeared under its lock");
                                    let index = ((va - region.base.as_u64()) >> 12) as usize;
                                    region.publish_backing(index, phys, marks);
                                    let perms = region.perms;
                                    regions.acct.add_resident_page(perms, phys);
                                    crate::rmap::add_reserved(phys, self.root, VirtAddr::new(va));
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
                match self.finish_demand_page(claim.v, claim.ticket, phys, |phys, perms, _| {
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
        unsafe { self.demand_page_in(vaddr, PageAccess::Read, false, 0, ZeroPage::Never) }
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
        access: PageAccess,
        fault_task: u64,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.demand_page_in(vaddr, access, false, fault_task, ZeroPage::ForLoads) }
    }

    /// aarch64 twin of the x86_64 `demand_page_in`; see its documentation.
    ///
    /// # Safety
    /// As [`Self::demand_alloc_page`].
    #[cfg(target_arch = "aarch64")]
    pub(crate) unsafe fn demand_page_in(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        force: bool,
        fault_task: u64,
        zero: ZeroPage,
    ) -> Result<(), AddressSpaceError> {
        use crate::aarch64::paging::{map_4kb, MapError};
        let v = vaddr.as_u64() & !0xFFFu64;
        // A hugetlb VMA has its own fault (`hugetlb_fault`).
        if let Some(result) = self.hugetlb_fault(v, force, fault_task) {
            return result;
        }
        // A fault on a swap entry is `do_swap_page`, before any demand
        // allocation.
        // SAFETY: forwarded.
        if let Some(result) = unsafe { self.swap_fault(v, access, force, fault_task) } {
            return result;
        }
        let claim = self.claim_demand_page_mode(v, force, |phys, perms, marks| {
            // Forced PROT_NONE backing: frame only (see the x86_64 twin).
            if perms.prot_only().0 == 0 {
                return Ok(marks);
            }
            // Already backed, yet this CPU faulted. Attempt the leaf install
            // directly so the common lazy-fork case takes one table walk.
            // AlreadyMapped means a peer installed it while this CPU's TLB /
            // walk caches retained the miss, so invalidate and retry. Ok means
            // a racing VMA operation had stripped the leaf, now repaired from
            // the region's authoritative backing. See the x86_64 twin for the
            // full rationale.
            let va = VirtAddr::new(v);
            let (flags, marked) = leaf_for_access(perms, phys, marks, access);
            // SAFETY: root valid + frame owned by this region (same
            // contract as the fresh-allocation path below).
            match unsafe { map_4kb(self.root, va, phys, flags) } {
                Ok(()) => {
                    // As the x86_64 twin: add a surviving owner only once.
                    if !crate::rmap::contains_owner(phys, self.root, va) {
                        crate::rmap::add(phys, self.root, va);
                    }
                    Ok(marked)
                }
                Err(MapError::AlreadyMapped) => {
                    // SAFETY: TLBI VAAE1IS at EL1 is always legal; `v` is the
                    // page-aligned faulting VA owned by this address space.
                    unsafe {
                        crate::aarch64::paging::tlb_invalidate_va_all_asids_inner_shareable(va);
                    }
                    Ok(marks)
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
        if claim == DemandPageClaim::Swapped {
            // SAFETY: forwarded. `None`: another fault took it back meanwhile,
            // and the retried access finds it.
            return unsafe { self.swap_fault(v, access, force, fault_task) }.unwrap_or(Ok(()));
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
            perms,
        } = claim
        else {
            Self::note_repair(fault_task);
            return Ok(());
        };

        let phys = if file_backed {
            match file_fault_frame(self.identity(), v) {
                // A private mapping maps the file's page for a load and a
                // copy of it for a store.
                Ok(phys) if !externally_owned => {
                    match private_file_fault_frame(PhysAddr::new(phys), access.stores(perms)) {
                        Ok(phys) => phys,
                        Err(error) => {
                            self.cancel_demand_page(v, ticket);
                            return Err(error);
                        }
                    }
                }
                Ok(phys) => PhysAddr::new(phys),
                Err(error) => {
                    self.cancel_demand_page(v, ticket);
                    return Err(file_fault_error(error));
                }
            }
        } else if let Some(zero) = self.zero_page_for(v, access, zero) {
            zero
        } else {
            let frame = match crate::mempolicy::alloc_frame_policied(crate::frame::local_node()) {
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
            release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
            return Err(AddressSpaceError::AllocationFailed);
        }

        let published = match self.finish_demand_page(v, ticket, phys, |phys, perms, marks| {
            if perms.prot_only().0 == 0 {
                return Ok(marks);
            }
            let (flags, marks) = leaf_for_access(perms, phys, marks, access);
            // SAFETY: as on x86_64, publication and leaf installation are one
            // region-lock transaction against this live TTBR0 root.
            match unsafe { map_4kb(self.root, VirtAddr::new(v), phys, flags) } {
                Ok(()) => Ok(marks),
                Err(error) => Err(demand_map_error(error)),
            }
        }) {
            Ok(published) => published,
            Err(error) => {
                crate::rmap::release_reserved_owner_slots(phys, 1);
                release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
                return Err(error);
            }
        };
        if !published {
            crate::rmap::release_reserved_owner_slots(phys, 1);
            release_unpublished_fault_frame(file_backed, externally_owned, external_refs, phys);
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
    pub unsafe fn demand_alloc_range(
        &self,
        vaddr: VirtAddr,
        pages: u64,
        access: PageAccess,
    ) -> usize {
        use crate::aarch64::paging::map_4kb;
        // SAFETY: forwarded caller contract.
        unsafe {
            self.demand_range_in(vaddr.as_u64() & !0xFFF, pages, access, |phys, perms, va| {
                if perms.prot_only().0 == 0 {
                    return Ok(PageMarks::NONE);
                }
                let (flags, marks) = leaf_for_access(perms, phys, PageMarks::NONE, access);
                // SAFETY: as on x86_64, publication and leaf installation
                // are one region-lock transaction against this live
                // TTBR0 root. The enclosing unsafe block covers this
                // closure body, which is defined inside it.
                match map_4kb(self.root, VirtAddr::new(va), phys, flags) {
                    Ok(()) => Ok(marks),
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
    pub unsafe fn demand_alloc_range(
        &self,
        _vaddr: VirtAddr,
        _pages: u64,
        _access: PageAccess,
    ) -> usize {
        0
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) unsafe fn demand_page_in(
        &self,
        _vaddr: VirtAddr,
        _access: PageAccess,
        _force: bool,
        _fault_task: u64,
        _zero: ZeroPage,
    ) -> Result<(), AddressSpaceError> {
        Err(AddressSpaceError::NotImplemented)
    }

    /// Plan stack auto-extension for the user-mode #PF / data-abort path.
    /// The fault may hit the explicit `STACK_GUARD` or skip downward by at
    /// most `MAX_GROW`; a successful caller publishes lazy stack metadata
    /// across that complete interval and moves the guard below the fault.
    /// POSIX.1-2017 §2.2.2 leaves this automatic growth implementation-
    /// defined, while the limit checks below mirror Linux `expand_downwards`.
    ///
    /// Rejects (`Overlap`) if the expansion or its replacement guard would
    /// collide with an existing region; the caller surfaces this as a SEGV.
    ///
    /// Returns `Unmapped` if `vaddr` is outside every region or
    /// the containing region is not flagged `STACK_GUARD` (real
    /// access violation — the caller takes the SEGV path).
    ///
    /// # Safety
    /// - The low-4-GiB identity map must be live (used to zero
    ///   the fresh frame).
    /// - `self.root` must be a valid page-table root for the AS
    ///   currently active on this CPU.
    /// - Frame allocator must be initialised.
    fn stack_guard_for_fault(regions: &RegionTable, v_page: u64) -> Option<u64> {
        const MAX_GROW: u64 = 256 * 1024;

        regions
            .containing(v_page)
            .or_else(|| regions.successor(v_page))
            .filter(|region| {
                region.perms.contains(RegionPerms::STACK_GUARD) && {
                    let base = region.base.as_u64();
                    base >= v_page && base - v_page <= MAX_GROW
                }
            })
            .map(|region| region.base.as_u64())
    }

    fn stack_growth_plan(
        regions: &RegionTable,
        huge_mapped_bytes: u64,
        v_page: u64,
        limits: StackGrowthLimits,
    ) -> Result<StackGrowthPlan, AddressSpaceError> {
        let guard_base =
            Self::stack_guard_for_fault(regions, v_page).ok_or(AddressSpaceError::Unmapped)?;
        let new_guard_base = v_page
            .checked_sub(0x1000)
            .ok_or(AddressSpaceError::OutOfRange)?;

        if guard_base >= Self::MMAP_WINDOW_TOP && new_guard_base < Self::MMAP_WINDOW_TOP {
            return Err(AddressSpaceError::OutOfRange);
        }
        if regions.has_overlap(new_guard_base, guard_base) {
            return Err(AddressSpaceError::Overlap);
        }

        let above_base = guard_base
            .checked_add(0x1000)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let mut grown_perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT;
        if let Some(above) = regions
            .containing(above_base)
            .filter(|above| above.base.as_u64() == above_base)
        {
            grown_perms.0 |= above.perms.0 & RegionPerms::EXEC.0;
            if above.perms.contains(RegionPerms::STACK_SEGMENT) {
                grown_perms.0 |=
                    above.perms.0 & (RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
            }
        }

        let npages = guard_base
            .checked_sub(v_page)
            .and_then(|bytes| bytes.checked_div(0x1000))
            .and_then(|pages| pages.checked_add(1))
            .ok_or(AddressSpaceError::OutOfRange)?;
        let growth_bytes = npages
            .checked_mul(0x1000)
            .ok_or(AddressSpaceError::OutOfRange)?;

        let existing_stack_bytes = regions.contiguous_stack_bytes_from(above_base);
        let total_stack_bytes = existing_stack_bytes.saturating_add(growth_bytes);
        if total_stack_bytes > limits.stack_bytes {
            return Err(AddressSpaceError::StackLimit);
        }
        let total_mapped_bytes = regions.mapped_bytes().saturating_add(growth_bytes);
        if total_mapped_bytes.saturating_add(huge_mapped_bytes) > limits.address_space_bytes {
            return Err(AddressSpaceError::StackLimit);
        }
        if grown_perms.contains(RegionPerms::LOCKED)
            && !limits.bypass_memlock
            && regions.locked_bytes().saturating_add(growth_bytes) > limits.memlock_bytes
        {
            return Err(AddressSpaceError::LockLimit);
        }

        Ok(StackGrowthPlan {
            v_page,
            guard_base,
            new_guard_base,
            npages,
            grown_perms,
            total_stack_bytes,
            total_mapped_bytes,
        })
    }

    /// Verify that lazy stack metadata would not annex an orphaned hardware
    /// leaf. Linux can rely on page-table reachability through its VMA tree;
    /// NARF keeps this stronger explicit PTE/Region ownership check.
    unsafe fn stack_growth_range_is_unmapped(&self, plan: StackGrowthPlan) -> bool {
        for index in 0..=plan.npages {
            let page = VirtAddr::new(plan.new_guard_base + index * 0x1000);
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: forwarded live-root contract; translation performs
                // a read-only walk of this address space's user page tables.
                if unsafe { crate::x86_64::paging::translate(self.root, page) }.is_some() {
                    return false;
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: same contract for the live TTBR0 root.
                if unsafe { crate::aarch64::paging::translate(self.root, page) }.is_some() {
                    return false;
                }
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = page;
                return false;
            }
        }
        true
    }

    /// Grow a stack without Linux task-specific resource limits.
    ///
    /// # Safety
    /// The low-memory kernel alias and `self.root` must be live, and the frame
    /// allocator must be initialized.
    pub unsafe fn try_grow_stack(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: caller's contract is forwarded with no effective limit for
        // kernel-internal/tests that do not have Linux task credentials.
        unsafe { self.try_grow_stack_limited(vaddr, StackGrowthLimits::UNLIMITED) }
    }

    /// Grow a stack after admitting the expansion against Linux task limits.
    ///
    /// Like Linux `expand_downwards`, this publishes lazy VMA coverage for the
    /// complete gap but backs only the faulting page. An eagerly locked stack
    /// is the exception: its complete newly-grown interval is populated on a
    /// best-effort basis before the faulting page receives its final attempt.
    ///
    /// # Safety
    /// Same live-root, kernel-alias, and allocator requirements as
    /// [`Self::try_grow_stack`].
    pub unsafe fn try_grow_stack_limited(
        &self,
        vaddr: VirtAddr,
        limits: StackGrowthLimits,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forward the caller's live-root/alias/allocator contract.
        unsafe { self.try_grow_stack_with_limits(vaddr, PageAccess::Write, || limits) }
    }

    /// Resolve task limits only for faults near a real stack guard.
    ///
    /// Invalid user addresses need no credential or resource-limit lookup.
    /// `limits` runs once, outside every VMA/page-table lock, after a read-only
    /// candidate lookup. Both subsequent transactions still validate the full
    /// topology and returned limits; the candidate is never admission authority.
    ///
    /// # Safety
    /// Same requirements as [`Self::try_grow_stack`]. The provider must return
    /// the limits applicable to the faulting task for this growth attempt.
    pub unsafe fn try_grow_stack_with_limits(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        limits: impl FnOnce() -> StackGrowthLimits,
    ) -> Result<(), AddressSpaceError> {
        let v_page = vaddr.as_u64() & !0xFFFu64;
        {
            let regions = self.regions.lock();
            Self::stack_guard_for_fault(&regions, v_page).ok_or(AddressSpaceError::Unmapped)?;
        }
        let limits = limits();
        // Preflight under the VMA transaction. The final transaction repeats
        // every limit/topology check because a CLONE_VM peer may mutate the
        // stack between these critical sections.
        let plan = {
            let _vma_guard = self.vma_transaction.lock();
            let huge = self.huge_regions.lock();
            let regions = self.regions.lock();
            let huge_bytes = huge
                .iter()
                .fold(0u64, |total, region| total.saturating_add(region.len));
            Self::stack_growth_plan(&regions, huge_bytes, v_page, limits)?
        };

        let _vma_guard = self.vma_transaction.lock();
        // Deferred-flush publisher gate (see `map_region_inner`): the grown
        // interval, new guard page included, is published below with no
        // invalidation of its own, and a mapping that used to sit under the
        // stack may have an unmap still parked there. The held VMA
        // transaction keeps a new unmap from parking in it before
        // publication. Linux `expand_downwards` relies on the earlier
        // munmap having finished its `tlb_finish_mmu`.
        self.flush_deferred_if_overlapping(plan.new_guard_base, plan.npages.saturating_add(1));
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let huge_bytes = huge
            .iter()
            .fold(0u64, |total, region| total.saturating_add(region.len));
        let current = Self::stack_growth_plan(&regions, huge_bytes, v_page, limits);
        if current != Ok(plan) {
            return Err(current.err().unwrap_or(AddressSpaceError::Unmapped));
        }

        // The VMA topology says this interval is empty. Reject an unexpected
        // present leaf without replacing or unmapping it.
        // SAFETY: caller supplies the live root; the region lock excludes
        // concurrent demand publication while the page tables are inspected.
        if !unsafe { self.stack_growth_range_is_unmapped(plan) } {
            return Err(AddressSpaceError::NotImplemented);
        }

        // Removal plus two insertions grows the VMA index by one. Reserve both
        // publications before mutation so neither can fail after the old guard
        // is removed, and reuse that guard's zero backing vector.
        regions.try_reserve_nodes(2)?;
        let mut guard = regions
            .remove(plan.guard_base)
            .expect("stack guard disappeared under region lock");
        debug_assert!(guard.phys.indexed().all(|(_, phys)| phys.raw() == 0));
        guard.base = VirtAddr::new(plan.new_guard_base);
        guard.len = 0x1000;
        guard.perms = RegionPerms::STACK_GUARD | RegionPerms::LOCK_EXEMPT;

        assert!(regions
            .insert_reserved(Region {
                base: VirtAddr::new(plan.v_page),
                len: plan.npages * 0x1000,
                perms: plan.grown_perms,
                // Metadata-only expansion: `finish_demand_page` grows this
                // materialized prefix when individual pages are touched.
                phys: Vec::new().into(),
            })
            .is_none());
        assert!(regions.insert_reserved(guard).is_none());
        // Both insertions invalidated the stack-chain cache. The new chain is
        // exactly the admitted old chain plus this interval; publish that
        // identity while the VMA transaction still excludes mutation. (The
        // mm-counters need no help — the guard remove/reinsert and the grown
        // region's insert maintained them.)
        regions
            .stack_chain_cache
            .set(Some((plan.new_guard_base + 0x1000, plan.total_stack_bytes)));
        drop(regions);
        drop(huge);
        drop(_vma_guard);

        if plan.grown_perms.contains(RegionPerms::LOCKED)
            && !plan.grown_perms.contains(RegionPerms::LOCK_ONFAULT)
        {
            self.populate_locked_range_best_effort(plan.v_page, plan.v_page + plan.npages * 0x1000);
        }
        // SAFETY: the lazy stack VMA now owns this address and the caller
        // supplied the live root/kernel alias/allocator contract.
        unsafe {
            self.demand_page_in(
                VirtAddr::new(plan.v_page),
                access,
                false,
                0,
                ZeroPage::ForLoads,
            )
        }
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
    /// unchanged even for SHARED and COW mappings. Then the VMAs of the range
    /// merge with each other and their neighbours where `mergeable` lets
    /// them ([`RegionTable::merge_range`]), as `vma_modify_flags` does for
    /// `mlock_fixup` and `madvise_update_vma`.
    fn set_region_flag_range(
        regions: &mut RegionTable,
        lo: u64,
        hi: u64,
        flag: RegionPerms,
        set: bool,
        mergeable: &dyn Fn(u64) -> bool,
    ) -> Result<(), AddressSpaceError> {
        // Only a VMA crossing `lo` or `hi` needs new backing metadata; every
        // fully-covered VMA can change this internal bit in place. Prepare the
        // at-most-two boundary replacements while the original table is still
        // authoritative. If any sparse-window allocation fails, no region,
        // accounting value, or publication generation has changed.
        let mut split_count = 0usize;
        let mut additional_nodes = 0usize;
        regions.for_each_overlapping(lo, hi, |region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let exempt = (region.perms.contains(RegionPerms::LOCK_EXEMPT)
                || region.perms.contains(RegionPerms::STACK_GUARD))
                && (flag == RegionPerms::LOCKED || flag == RegionPerms::LOCK_ONFAULT);
            if !exempt && region.perms.contains(flag) != set {
                let split_lo = lo.max(rb);
                let split_hi = hi.min(re);
                if rb < split_lo || split_hi < re {
                    split_count = split_count.saturating_add(1);
                    additional_nodes = additional_nodes
                        .saturating_add(usize::from(rb < split_lo) + usize::from(split_hi < re));
                }
            }
        });
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(split_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        for region in regions.overlapping(lo, hi) {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let exempt = (region.perms.contains(RegionPerms::LOCK_EXEMPT)
                || region.perms.contains(RegionPerms::STACK_GUARD))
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
            let exempt = (region.perms.contains(RegionPerms::LOCK_EXEMPT)
                || region.perms.contains(RegionPerms::STACK_GUARD))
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
        regions.merge_range(lo, hi, mergeable);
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
        let vma_guard = self.vma_transaction.lock();
        {
            let huge = self.huge_regions.lock();
            let mut regions = self.regions.lock();
            if current.is_some() && !bypass_limit {
                let huge_bytes = huge
                    .iter()
                    .fold(0u64, |total, region| total.saturating_add(region.len));
                if regions.accounted_mapped_bytes().saturating_add(huge_bytes) > limit_bytes {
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
                    if region.perms.contains(RegionPerms::STACK_GUARD)
                        || region.perms.contains(RegionPerms::LOCK_EXEMPT)
                    {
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
                // `apply_mlockall_flags` runs `mlock_fixup` on every VMA, which
                // merges the ones it leaves equal.
                regions.merge_range(0, u64::MAX, &|boundary| {
                    vma_merge_allowed(self.identity(), boundary)
                });
            }
            drop(regions);
            drop(huge);
        }
        drop(vma_guard);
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
        // `munlockall` is `apply_mlockall_flags(0)`: the VMAs it unlocks
        // merge where they now may.
        regions.merge_range(0, u64::MAX, &|boundary| {
            vma_merge_allowed(self.identity(), boundary)
        });
        Ok(())
    }

    /// Best-effort eager population for flags already published by mlockall
    /// or an inherited MCL_FUTURE policy. This helper never changes lock bits,
    /// so a racing munlockall cannot be undone after the region lock is
    /// dropped for allocation or a file-demand callback.
    fn populate_locked_range_best_effort(&self, lo: u64, hi: u64) {
        let _ = self.populate_locked_range_until(lo, hi, &mut || false);
    }

    /// `populate_vma_page_range` stores to a private writable mapping, "to break
    /// COW in advance": a page there that is still the zero page or a file's
    /// page gets a page of its own (`wp_page_copy`), as the store would give it.
    ///
    /// # Safety
    /// As [`Self::cow_split_on_write`] and [`Self::remap_page`].
    unsafe fn populate_break_zero_page(&self, va: u64) -> Result<(), AddressSpaceError> {
        let zero = {
            let regions = self.regions.lock();
            regions.containing(va).is_some_and(|region| {
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                PageAccess::Populate.stores(region.perms)
                    && region
                        .phys
                        .get(index)
                        .is_some_and(|&phys| copied_on_store(region.perms, phys))
            })
        };
        if !zero {
            return Ok(());
        }
        // SAFETY: forwarded.
        unsafe { self.cow_split_mode(VirtAddr::new(va), false) }?;
        // SAFETY: forwarded; the split repointed the page.
        let _ = unsafe { self.remap_page(VirtAddr::new(va), PageAccess::Populate) };
        Ok(())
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
        // `__mm_populate` faults a hugetlb VMA's pages in too, though `mlock`
        // leaves it unlocked.
        self.populate_hugetlb_range(lo, hi);
        let mut va = lo & !0xFFF;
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
            // SAFETY: this is the same live-root population operation as an
            // ordinary user page fault. Failure is deliberately ignored.
            let _ = unsafe {
                self.demand_page_in(
                    VirtAddr::new(page),
                    PageAccess::Populate,
                    false,
                    0,
                    ZeroPage::ForLoads,
                )
            };
            // SAFETY: as above.
            let _ = unsafe { self.populate_break_zero_page(page) };
            va = page.saturating_add(4096);
        }
        true
    }

    /// `mlock(base, len)` — force-back every lazy page in the rounded
    /// `[base, base + len)` range and set LOCKED on exactly that range.
    /// Returns Unmapped if any page in the request is unmapped, or is in a
    /// mapping that the caller may not access ([`PageAccess::permitted`]). As on
    /// Linux, LOCKED is published before eager population and is not rolled back
    /// if a later page cannot be populated.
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
        let populate_hi = {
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
            // Linux's do_mlock applies VM_LOCKED before __mm_populate and does
            // not roll it back when population later fails. Publishing the
            // flag in this coverage-validation transaction also avoids a
            // reclaim window between validation and the first allocation.
            Self::set_region_flag_range(
                &mut g,
                lo,
                covered_hi,
                RegionPerms::LOCKED,
                true,
                &|boundary| vma_merge_allowed(self.identity(), boundary),
            )?;
            Self::set_region_flag_range(
                &mut g,
                lo,
                covered_hi,
                RegionPerms::LOCK_ONFAULT,
                false,
                &|boundary| vma_merge_allowed(self.identity(), boundary),
            )?;
            if covered_hi < hi {
                return Err(AddressSpaceError::Unmapped);
            }
            // `__mm_populate` stops at the first mapping that it may not access,
            // also if every page of it is there. It skips device mappings.
            let refused = |perms: RegionPerms| {
                let device = perms.contains(RegionPerms::LOCK_EXEMPT)
                    && !perms.contains(RegionPerms::FILE_DEMAND);
                !device
                    && !perms.contains(RegionPerms::STACK_GUARD)
                    && !PageAccess::Populate.permitted(perms)
            };
            let first_huge = huge
                .iter()
                .filter(|r| r.base.as_u64() < hi && lo < r.base.as_u64().saturating_add(r.len))
                .filter(|r| refused(r.perms))
                .map(|r| r.base.as_u64().max(lo))
                .min();
            let first = g
                .overlapping(lo, hi)
                .find(|r| refused(r.perms))
                .map(|r| r.base.as_u64().max(lo));
            first.into_iter().chain(first_huge).fold(hi, u64::min)
        };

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
                regions.next_eager_unbacked(cursor, populate_hi)
            };
            let Some(va) = candidate else {
                break;
            };
            // SAFETY: mlock operates on this live address-space root and the
            // same allocator/MMU prerequisites as a user page fault.
            unsafe {
                self.demand_page_in(
                    VirtAddr::new(va),
                    PageAccess::Populate,
                    false,
                    0,
                    ZeroPage::ForLoads,
                )
            }
            .map_err(mlock_population_error)?;
            // SAFETY: as above.
            unsafe { self.populate_break_zero_page(va) }.map_err(mlock_population_error)?;
            // `demand_page_in` returns Ok when a peer owns this page's
            // ticket. mlock cannot claim eager population completed until
            // backing is visible. A page in swap whose swap entry changed under
            // the fault, or that another fault was reading, is faulted again,
            // as `__get_user_pages` does after `VM_FAULT_RETRY`.
            let (backed, in_swap) = {
                let regions = self.regions.lock();
                let Some(region) = regions.containing(va) else {
                    return Err(AddressSpaceError::LockFailed);
                };
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                (
                    region.phys.get(index).is_some_and(|phys| phys.raw() != 0),
                    regions.swap_pages.contains(&va),
                )
            };
            if in_swap {
                continue;
            }
            if !backed {
                return Err(AddressSpaceError::LockFailed);
            }
            cursor = va.saturating_add(4096);
        }
        if populate_hi < hi {
            return Err(AddressSpaceError::Unmapped);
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
            lo,
            covered_hi,
            RegionPerms::LOCKED,
            true,
            &|boundary| vma_merge_allowed(self.identity(), boundary),
        )?;
        Self::set_region_flag_range(
            &mut regions,
            lo,
            covered_hi,
            RegionPerms::LOCK_ONFAULT,
            true,
            &|boundary| vma_merge_allowed(self.identity(), boundary),
        )?;
        if covered_hi < hi {
            return Err(AddressSpaceError::Unmapped);
        }
        Ok(())
    }

    /// `munlock(base, len)` — clear LOCKED on exactly the rounded range.
    /// Frames stay backed (no swap exists yet to reclaim them). Returns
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
            lo,
            covered_hi,
            RegionPerms::LOCK_ONFAULT,
            false,
            &|boundary| vma_merge_allowed(self.identity(), boundary),
        )?;
        Self::set_region_flag_range(
            &mut g,
            lo,
            covered_hi,
            RegionPerms::LOCKED,
            false,
            &|boundary| vma_merge_allowed(self.identity(), boundary),
        )?;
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
        let mut hits = Vec::new();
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
            if maps_file_pages_privately(r.perms) != maps_file_pages_privately(new_perms) {
                acct_sub.add_private_file(private_file_count(r.perms, &r.phys));
                acct_delta.add_private_file(private_file_count(new_perms, &r.phys));
            }
            downgrade |= access_downgrade(r.perms, new_perms);
            r.perms = new_perms;
            acct_delta.add_flat(r.perms, r.len);
            hits.push(r.clone());
        });
        g.acct.exchange(&acct_delta, &acct_sub);
        if hits.is_empty() {
            return Err(AddressSpaceError::Unmapped);
        }
        if downgrade {
            // Linux change_protection's MMU_NOTIFY_PROTECTION_VMA, limited to
            // READ/WRITE removal: same region-lock hold as the new perms.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::ProtectionVma);
        }
        // SAFETY: same identity-mapping precondition as
        // `materialize`. Each touched region's pages were
        // previously installed with map_4kb; we re-install with
        // the new flag set, which on x86_64's map_4kb takes the
        // AlreadyMapped path on the second pass. We reach the
        // PTE-level update by tearing down + re-installing each
        // page (cheaper than adding a per-arch in-place mutate
        // helper, since map_4kb already handles the leaf rewrite).
        // SAFETY: Valid memory or trusted environment
        let total_pages = hits.iter().map(|region| (region.len + 0xFFF) >> 12).sum();
        // SAFETY: the regions lock pins every backing slot, and `self.root`
        // satisfies the same live identity-map contract as `materialize`.
        unsafe { self.rewrite_perms_pages(hits.iter(), total_pages, &g.guard_pages, false) };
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
    /// internal flags (LOCKED, STACK_GUARD) in `new_perms.0` are
    /// stripped before the assignment, so a stack-guard region
    /// stays a stack guard even if user code mprotects across it.
    /// The head and tail fragments preserve the original region's
    /// full perms field including those flags.
    ///
    /// Returns:
    /// - `Ok(())` on a successful change or zero-length no-op.
    /// - `Err(Unmapped)` if any page in a non-empty request is unmapped.
    /// - `Err(AlignmentMismatch)` if `base` is not page-aligned, or if
    ///   `new_perms` carries `WRITE | EXEC` (W^X). Length rounds upward.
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
        self.mprotect_range_wx_checked(base, len, new_perms)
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
        self.regions
            .lock()
            .overlapping(lo, hi)
            .map(|r| r.perms)
            .collect()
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
        let id = self.identity();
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
        // Keep both topology locks from preflight through publication.  The
        // older two-phase shape changed huge leaves first and only then tried
        // to reserve base-page VMA nodes (or noticed a newly-started swap-in),
        // so an allocation failure could return after half of a mixed
        // huge/base request had already changed permissions.  VMA operations
        // use huge -> regular order consistently, and `vma_transaction`
        // prevents another structural operation from consuming this reserved
        // capacity before the split is published.
        let mut huge = self.huge_regions.lock();
        let mut g = self.regions.lock();
        if Self::mappings_covered_prefix_end(&huge, &g, lo, hi) < hi {
            return Err(AddressSpaceError::Unmapped);
        }
        // `mprotect_fixup` leaves a VMA whose flags do not change alone: no
        // split, no leaf rewrite, no new publication generation.
        let unchanged = |region: &Region| new_perms.of(region.perms) == region.perms;
        let mut split_count = 0usize;
        let mut additional_nodes = 0usize;
        g.for_each_overlapping(lo, hi, |region| {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let split_lo = lo.max(rb);
            let split_hi = hi.min(re);
            if !unchanged(region) && (rb < split_lo || split_hi < re) {
                split_count = split_count.saturating_add(1);
                additional_nodes = additional_nodes
                    .saturating_add(usize::from(rb < split_lo) + usize::from(split_hi < re));
            }
        });
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(split_count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        for region in g.overlapping(lo, hi) {
            let rb = region.base.as_u64();
            let re = rb.saturating_add(region.len);
            let split_lo = lo.max(rb);
            let split_hi = hi.min(re);
            if unchanged(region) || (rb == split_lo && split_hi == re) {
                continue;
            }
            prepared.push(prepare_region_split(
                region,
                split_lo,
                split_hi,
                new_perms.of(region.perms),
            )?);
        }
        g.try_reserve_nodes(additional_nodes)?;

        // Linux change_protection's MMU_NOTIFY_PROTECTION_VMA, limited to
        // READ/WRITE removal. Both table locks are held from here through
        // the leaf rewrite. (A refused partial huge cut below makes this a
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

        let huge_touched = {
            if huge.iter().any(|region| {
                let rb = region.base.as_u64();
                let re = rb + region.len;
                if rb >= hi || re <= lo {
                    return false;
                }
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                let split_lo = lo.max(rb);
                let split_hi = hi.min(re);
                (split_lo - rb) & (page_size - 1) != 0 || (split_hi - rb) & (page_size - 1) != 0
            }) {
                return Err(AddressSpaceError::AlignmentMismatch);
            }
            let mut touched = false;
            let mut rebuilt = Vec::with_capacity(huge.len() + 2);
            for region in core::mem::take(&mut *huge) {
                let rb = region.base.as_u64();
                let re = rb + region.len;
                if rb >= hi || re <= lo {
                    rebuilt.push(region);
                    continue;
                }
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                let split_lo = lo.max(rb);
                let split_hi = hi.min(re);
                let head = ((split_lo - rb) / page_size) as usize;
                let middle = ((split_hi - split_lo) / page_size) as usize;
                let mut iter = region.frames.into_iter().zip(region.reserved);
                let (head_frames, head_reserved): (Vec<_>, Vec<_>) = (&mut iter).take(head).unzip();
                let (middle_frames, middle_reserved): (Vec<_>, Vec<_>) =
                    (&mut iter).take(middle).unzip();
                let (tail_frames, tail_reserved): (Vec<_>, Vec<_>) = iter.unzip();
                if !head_frames.is_empty() {
                    rebuilt.push(HugeRegion {
                        base: region.base,
                        len: head_frames.len() as u64 * page_size,
                        perms: region.perms,
                        size: region.size,
                        frames: head_frames,
                        reserved: head_reserved,
                    });
                }
                let perms = new_perms.of(region.perms);
                for (i, frame) in middle_frames.iter().enumerate() {
                    let Some(frame) = frame else {
                        continue;
                    };
                    let va = VirtAddr::new(split_lo + i as u64 * page_size);
                    let _ = self.unmap_huge_leaf(va, region.size);
                    self.map_huge_leaf(va, frame.phys(), region.size, perms)?;
                }
                rebuilt.push(HugeRegion {
                    base: VirtAddr::new(split_lo),
                    len: middle_frames.len() as u64 * page_size,
                    perms,
                    size: region.size,
                    frames: middle_frames,
                    reserved: middle_reserved,
                });
                if !tail_frames.is_empty() {
                    rebuilt.push(HugeRegion {
                        base: VirtAddr::new(split_hi),
                        len: tail_frames.len() as u64 * page_size,
                        perms: region.perms,
                        size: region.size,
                        frames: tail_frames,
                        reserved: tail_reserved,
                    });
                }
                touched = true;
            }
            *huge = rebuilt;
            touched
        };

        // Publish the preflighted ordinary boundary splits only after every
        // allocation has succeeded. Whole VMAs remain in their existing index
        // nodes and change permissions in place below.
        for split in prepared {
            assert!(g.remove(split.source_base).is_some());
            if let Some(head) = split.head {
                assert!(g.insert_reserved(head).is_none());
            }
            assert!(g.insert_reserved(split.middle).is_none());
            if let Some(tail) = split.tail {
                assert!(g.insert_reserved(tail).is_none());
            }
        }

        // Change each intersecting ordinary VMA without a proportional
        // snapshot allocation. Splits above ensure none now crosses either
        // range boundary. Refresh the mapping generation and cancel deferred
        // page claims exactly as the old drain/reinsert transaction did.
        let ordinary_touched = g.overlapping(lo, hi).next().is_some();
        // Every VMA changed below gets a publication generation from here on.
        let first_changed_id = g.next_mapping_id;
        let mut acct_add = RegionAcct::default();
        let mut acct_sub = RegionAcct::default();
        let mut cursor = lo;
        loop {
            let next = {
                let mut overlapping = g.overlapping(cursor, hi);
                overlapping.next().map(|region| {
                    (
                        region.base.as_u64(),
                        region.base.as_u64().saturating_add(region.len),
                    )
                })
            };
            let Some((region_base, region_end)) = next else {
                break;
            };
            cursor = region_end.max(cursor.saturating_add(4096));
            if g.get(region_base).is_some_and(unchanged) {
                continue;
            }
            {
                let region = g
                    .get_mut(region_base)
                    .expect("mprotect overlap disappeared under region lock");
                acct_sub.add_flat(region.perms, region.len);
                region.perms = new_perms.of(region.perms);
                acct_add.add_flat(region.perms, region.len);
            }
            g.invalidate_mapping(region_base);
        }
        g.acct.exchange(&acct_add, &acct_sub);

        if !ordinary_touched && !huge_touched {
            return Err(AddressSpaceError::Unmapped);
        }
        if ordinary_touched {
            // SAFETY: same identity-mapping precondition as
            // `change_perms_range`. The regions lock keeps every backing slot
            // stable while the iterator rewrites leaves in place, so no
            // proportional cloned snapshot (and no post-publication metadata
            // allocation) is needed.
            let changed = |region: &&Region| {
                g.mapping_id(region.base.as_u64())
                    .is_some_and(|id| id >= first_changed_id)
            };
            let total_pages = g
                .overlapping(lo, hi)
                .filter(changed)
                .map(|region| (region.len + 0xFFF) >> 12)
                .sum();
            // SAFETY: the regions lock pins every iterated backing slot, and
            // `self.root` is the live root accepted by this mprotect path.
            unsafe {
                self.rewrite_perms_pages(
                    g.overlapping(lo, hi).filter(changed),
                    total_pages,
                    &g.guard_pages,
                    false,
                )
            };
            // `vma_modify_flags`: the VMAs the change left merge with their
            // neighbours, after their leaves are rewritten so that a merged
            // neighbour's are not rewritten too.
            g.merge_range(lo, hi, &|boundary| vma_merge_allowed(id, boundary));
        }
        drop(g);
        drop(huge);
        Ok(())
    }

    /// `madvise(MADV_DONTNEED)` (`mm/madvise.c::madvise_dontneed_free`): the
    /// private pages of `[base, base + len)` are released at once, and the next
    /// access to one gets a fresh page (zeroes, or the file's data).
    ///
    /// 1. The leaves are torn down and `phys[i]` goes back to the zero
    ///    sentinel in one region-lock hold, so a racing fault sees an unbacked,
    ///    unmapped page.
    /// 2. Remote TLBs are shot down before the frames are released: unlike
    ///    after `munmap` the VMA stays usable, so a CPU with a stale writable
    ///    translation could store to a retired frame.
    /// 3. The frames go back through the COW-aware batched free, which keeps
    ///    one that another address space shares.
    ///
    /// The pages of a SHARED mapping belong to its object, which keeps them:
    /// only the mapping's leaves go (`zap_page_range_single`), with the dirty
    /// state of a shmem page moved to the page. A mapping that faults its pages
    /// in from its file gives up its references to them too, so they are no
    /// longer in its RSS, and the next access finds the same page in the file
    /// again. One whose pages were all handed over when it was made (a SysV
    /// attach, a driver's RAM) keeps them recorded, and its next access maps the
    /// same page again.
    ///
    /// The range is walked as [`Self::advice_walk`] says: a hole is ENOMEM
    /// (`Unmapped`) after the mapped parts were done, and a locked or device
    /// mapping ends the walk with EINVAL (`OutOfRange`). A hugetlb mapping in
    /// the walk is zapped as [`Self::zap_hugetlb`] says.
    /// [`Self::madvise_dontneed_locked`] takes locked mappings too. A misaligned
    /// `base` is `AlignmentMismatch`; `len` rounds up.
    pub fn madvise_dontneed(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.dontneed_walk(base, len, |perms| {
            perms.contains(RegionPerms::LOCKED) || is_device_mapping(perms)
        })
    }

    /// `madvise(MADV_DONTNEED_LOCKED)`: [`Self::madvise_dontneed`], also of
    /// locked mappings. A page that is faulted in again is locked again.
    pub fn madvise_dontneed_locked(
        &self,
        base: VirtAddr,
        len: u64,
    ) -> Result<(), AddressSpaceError> {
        self.dontneed_walk(base, len, is_device_mapping)
    }

    /// `madvise_walk_vmas` for `MADV_DONTNEED(_LOCKED)` over the base-page and
    /// hugetlb VMAs of the range in address order: the base-page spans go to
    /// [`Self::discard_range`], each hugetlb VMA to [`Self::zap_hugetlb`]. A
    /// hole is ENOMEM once the rest is done; EINVAL stops the walk.
    fn dontneed_walk(
        &self,
        base: VirtAddr,
        len: u64,
        refuses: impl Fn(RegionPerms) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        let mut cursor = lo;
        let mut hole = false;
        while cursor < hi {
            let huge_at = self.first_huge_in(cursor, hi);
            if cursor < huge_at {
                match self.discard_range(VirtAddr::new(cursor), huge_at - cursor, &refuses) {
                    Ok(()) => {}
                    Err(AddressSpaceError::Unmapped) => hole = true,
                    Err(error) => return Err(error),
                }
            }
            if huge_at >= hi {
                break;
            }
            cursor = self.zap_hugetlb(huge_at, hi)?;
        }
        if hole {
            Err(AddressSpaceError::Unmapped)
        } else {
            Ok(())
        }
    }

    /// `madvise_dontneed_free` on the hugetlb VMA at `start`, up to `hi`:
    /// `start` has to be on a huge page boundary (EINVAL,
    /// `madvise_dontneed_free_valid_vma`), and the end within the VMA rounds
    /// down to one, so that a caller unaware of the huge pages loses none it
    /// did not name in full. The pages in between lose their leaves
    /// (`__unmap_hugepage_range`). A private mapping's go back to the pool, and
    /// a fault brings in a zeroed one, owed by no reservation any more; a
    /// shared mapping's stay its own, as hugetlbfs keeps them in its page
    /// cache, and a fault maps them again. Returns where the VMA ends within
    /// the range, for the walk to go on from.
    fn zap_hugetlb(&self, start: u64, hi: u64) -> Result<u64, AddressSpaceError> {
        let mut released = Vec::new();
        let end = {
            let mut huge = self.huge_regions.lock();
            let Some(region) = huge
                .iter_mut()
                .find(|r| r.base.as_u64() <= start && start - r.base.as_u64() < r.len)
            else {
                // Unmapped in between: the walk looks again from here.
                return Ok(start);
            };
            let rb = region.base.as_u64();
            let page = region.page_size();
            if (start - rb) % page != 0 {
                return Err(AddressSpaceError::OutOfRange);
            }
            let end = rb.saturating_add(region.len).min(hi);
            let zap_end = rb + (end - rb) / page * page;
            if start < zap_end {
                let (first, last) = (
                    ((start - rb) / page) as usize,
                    ((zap_end - rb) / page) as usize,
                );
                released
                    .try_reserve_exact(last - first)
                    .map_err(|_| AddressSpaceError::AllocationFailed)?;
                // Pins of the pages learn of it before the leaves go.
                self.notify_invalidate(
                    start,
                    zap_end,
                    crate::mmu_notifier::MmuNotifierEvent::Clear,
                );
                let private = !region.perms.contains(RegionPerms::SHARED);
                for index in first..last {
                    if region.frames[index].is_none() {
                        continue;
                    }
                    let va = VirtAddr::new(rb + index as u64 * page);
                    let _ = self.unmap_huge_leaf(va, region.size);
                    if private {
                        released.extend(region.frames[index].take());
                    }
                }
            }
            end
        };
        // Every leaf of them is gone from every CPU (`unmap_huge_leaf`).
        for frame in released {
            crate::hugepage::free_hugepage(frame);
        }
        Ok(end)
    }

    fn discard_range(
        &self,
        base: VirtAddr,
        len: u64,
        refuses: impl Fn(RegionPerms) -> bool,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let huge_stop = self.first_huge_in(lo, hi);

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
        let mut to_release: Vec<crate::frame::PhysFrame> = Vec::new();
        // References to file pages that shared mappings give back.
        let mut shared_release: Vec<PhysAddr> = Vec::new();
        let mut zapped = false;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let mut discarded_swap;
        let walk;
        {
            let mut g = self.regions.lock();
            let spans;
            (spans, walk) = Self::advice_walk(&g, lo, hi, huge_stop, refuses);
            // Where the walk ended. The holes before it have no pages.
            let Some(&(_, hi)) = spans.last() else {
                return walk;
            };
            // Reserve before anything is taken down, so that nothing fails
            // half way: every resident page of a shared file mapping in the
            // range may give a reference back, and so does every file page a
            // private file mapping maps there.
            let shared_pages: usize = g
                .overlapping(lo, hi)
                .filter(|r| refaults_from_file(r.perms) || maps_file_pages_privately(r.perms))
                .map(|r| {
                    let rb = r.base.as_u64();
                    let first = ((lo.max(rb) - rb) >> 12) as usize;
                    let end = ((hi.min(rb.saturating_add(r.len)) - rb) >> 12) as usize;
                    let end = end.min(r.phys.len());
                    r.phys
                        .indexed_range(first.min(end), end)
                        .filter(|(_, phys)| {
                            phys.raw() != 0
                                && (refaults_from_file(r.perms)
                                    || private_file_page(r.perms, **phys))
                        })
                        .count()
                })
                .sum();
            shared_release
                .try_reserve_exact(shared_pages)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let mut shared_dropped: Vec<(RegionPerms, u64)> = Vec::new();
            shared_dropped
                .try_reserve_exact(g.overlapping(lo, hi).count())
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let mut file_dropped = 0u64;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                discarded_swap = self.take_swapped_pages(&mut g, lo, hi)?;
            }
            // Swap records are taken; nothing below fails. Fire in this
            // region-lock hold, before any leaf or frame of the range retires.
            self.notify_invalidate(lo, hi, crate::mmu_notifier::MmuNotifierEvent::Clear);
            g.for_each_overlapping_mut(lo, hi, |r| {
                let rb = r.base.as_u64();
                let re = rb.saturating_add(r.len);
                if rb >= hi || re <= lo {
                    return;
                }
                let start_v = lo.max(rb);
                let end_v = hi.min(re);
                let start_i = ((start_v - rb) >> 12) as usize;
                let end_i = ((end_v - rb) >> 12) as usize;
                let backed_end = end_i.min(r.phys.len());
                let backed_start = start_i.min(backed_end);
                // A SHARED region's frames belong to its object (a file's
                // cache, shmem, a SysV segment, the vDSO), never to this
                // address space: none of them is freed here. Only the leaves
                // go, as `zap_page_range_single` takes them.
                if r.perms.contains(RegionPerms::SHARED) {
                    if backed_start >= backed_end {
                        return;
                    }
                    if !refaults_from_file(r.perms) {
                        // Its pages stay recorded, and the next access maps the
                        // same page again. What the leaves said goes to the
                        // pages (`zap_present_folio_ptes`), but soft-dirty
                        // goes with the leaf.
                        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                        if self.root.as_u64() != 0 {
                            // SAFETY: the region lock pins backing until the
                            // broadcast below.
                            unsafe { self.detach_region_window_local(r, backed_start, backed_end) };
                            zapped = true;
                        }
                        if vma_is_shmem(r.perms) {
                            for (index, phys) in r.phys.indexed_range(backed_start, backed_end) {
                                if phys.raw() != 0 && r.phys.marks(index).contains(PageMarks::DIRTY)
                                {
                                    crate::page_flags::mark_dirty(*phys);
                                }
                            }
                        }
                        r.phys.assign_marks_range(
                            backed_start,
                            backed_end,
                            PageMarks::SOFT_DIRTY,
                            PageMarks::NONE,
                        );
                        return;
                    }
                    if self.root.as_u64() != 0 {
                        // SAFETY: the region lock pins backing until the
                        // broadcast below; a shmem leaf's dirty bit goes to
                        // its page.
                        unsafe { self.unmap_region_window_local(r, backed_start, backed_end) };
                        zapped = true;
                    }
                    let external = r.perms.contains(RegionPerms::EXTERNAL_REFS);
                    let mut dropped = 0u64;
                    r.phys
                        .for_each_chunk_mut(backed_start, backed_end, |first, slots| {
                            for (offset, slot) in slots.iter_mut().enumerate() {
                                let p = *slot;
                                if p.raw() == 0 {
                                    continue;
                                }
                                let va = VirtAddr::new(rb + ((first + offset) as u64) * 4096);
                                crate::rmap::remove(p, self.root, va);
                                if external {
                                    shared_release.push(p);
                                }
                                *slot = PhysAddr::new(0);
                                dropped += 1;
                            }
                        });
                    shared_dropped.push((r.perms, dropped));
                    return;
                }
                // Clear the whole page-aligned intersection under ONE root lock
                // and a single upper-level walk, rather than re-locking the root
                // and walking PML4→PT for every resident page. This is the
                // intersection with one live private, unlocked, non-shared VMA;
                // the region lock keeps its ownership stable while the helper
                // clears the run. Missing leaves (unfaulted holes) are benign.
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
                let perms = r.perms;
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
                            *slot = PhysAddr::new(0);
                            // The zero page leaves with its leaf; it is in no
                            // RSS and nobody's to release.
                            if crate::frame::is_zero_page(p) {
                                continue;
                            }
                            let va = VirtAddr::new(rb + (i as u64) * 4096);
                            crate::rmap::remove(p, self.root, va);
                            // A file's page also gives its owner's hold back.
                            if private_file_page(perms, p) {
                                shared_release.push(p);
                                file_dropped += 1;
                            }
                            to_release.push(crate::frame::PhysFrame::new(p));
                        }
                    });
            });
            // Every frame queued for release above left a backing slot in
            // this table (in-place writes, invisible to the insert/remove
            // accounting primitives).
            g.acct.note_peak();
            g.acct.resident_pages = g
                .acct
                .resident_pages
                .saturating_sub(to_release.len() as u64);
            g.acct.sub_private_file(file_dropped);
            for (perms, pages) in shared_dropped {
                g.acct.sub_resident(perms, pages);
            }
        }
        if !to_release.is_empty() || zapped {
            // Shoot down remote TLB entries after releasing `regions` (an
            // `IrqSafeSpinLock`) and before returning frames to the buddy or
            // returning to userspace while the VMA remains live.
            self.flush_region_broadcast(base, (hi - lo) >> 12);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        crate::swap::swap_put_entries(&mut discarded_swap);
        if !to_release.is_empty() && self.root.as_u64() != 0 {
            // `to_release` is authoritative data backing only. The batched
            // allocator path consults COW ownership once per touched shard;
            // frames shared with another AS remain live.
            crate::frame::free_frame_batch(&to_release);
        }
        // A private mapping's file page gave its COW reference back above,
        // while its owner's hold kept it.
        for phys in shared_release {
            release_shared_phys(phys);
        }
        walk
    }

    /// Page-align `[base, base + len)` for an advice, whose length rounds up.
    /// `AlignmentMismatch` / `OutOfRange` are EINVAL.
    fn advice_range(base: VirtAddr, len: u64) -> Result<(u64, u64), AddressSpaceError> {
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
            .filter(|end| *end <= Self::USER_HALF_END)
            .ok_or(AddressSpaceError::OutOfRange)?;
        Ok((lo, hi))
    }

    /// `mm/madvise.c::madvise_walk_vmas`: the mapped spans of `[lo, hi)` that
    /// the walk reaches, and its result. VMAs are visited in address order.
    /// One that `refuses` holds for, or a hugetlb one, ends the walk with
    /// EINVAL (`OutOfRange`) after the VMAs before it were processed. A hole
    /// only records ENOMEM (`Unmapped`), and the walk carries on, so the
    /// mapped parts behind it are still processed.
    ///
    /// `huge_stop` is [`Self::first_huge_in`], taken before the region lock
    /// (huge -> regular is the lock order).
    fn advice_walk(
        g: &RegionTable,
        lo: u64,
        hi: u64,
        huge_stop: u64,
        refuses: impl Fn(RegionPerms) -> bool,
    ) -> (Vec<(u64, u64)>, Result<(), AddressSpaceError>) {
        let mut spans: Vec<(u64, u64)> = Vec::new();
        let mut cursor = lo;
        let mut hole = false;
        let mut invalid = huge_stop < hi;
        for r in g.overlapping(lo, hi) {
            let rb = r.base.as_u64().max(lo);
            let re = r.base.as_u64().saturating_add(r.len).min(hi);
            if rb >= huge_stop {
                break;
            }
            if refuses(r.perms) {
                invalid = true;
                break;
            }
            if rb > cursor {
                hole = true;
            }
            match spans.last_mut() {
                Some(last) if last.1 == rb => last.1 = re,
                _ => spans.push((rb, re)),
            }
            cursor = re;
        }
        let result = if invalid {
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
    /// an otherwise valid [`Self::advice_walk`] stops with EINVAL, and where
    /// `MADV_DONTNEED` hands over to [`Self::zap_hugetlb`].
    fn first_huge_in(&self, lo: u64, hi: u64) -> u64 {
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
    /// shared object, whose data comes back once the guard is removed).
    ///
    /// Errors and partial progress follow [`Self::advice_walk`]; what it
    /// refuses is `is_valid_guard_vma`: `VM_SPECIAL` ([`vma_is_special`]),
    /// hugetlb, and `VM_LOCKED`. A mapping of a file's cache, shared or
    /// private, takes guards like anonymous memory. The markers are installed BEFORE the pages are
    /// released, so a racing fault already sees the guard and cannot repopulate
    /// a page in between.
    pub fn madvise_guard_install(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let huge_stop = self.first_huge_in(lo, hi);
        let (spans, walk) = {
            let mut g = self.regions.lock();
            let (spans, walk) = Self::advice_walk(&g, lo, hi, huge_stop, |perms| {
                vma_is_special(perms) || perms.contains(RegionPerms::LOCKED)
            });
            for &(start, end) in &spans {
                for page in (start..end).step_by(4096) {
                    g.guard_pages.insert(page);
                }
                // A marked page refuses pins from here on and loses its leaf
                // below (Linux MADV_GUARD_INSTALL zaps the range).
                self.notify_invalidate(start, end, crate::mmu_notifier::MmuNotifierEvent::Clear);
            }
            (spans, walk)
        };
        for &(start, end) in &spans {
            // `zap_page_range_single`, as MADV_DONTNEED does it: private pages
            // (swapped ones included) are released, shared ones lose their
            // leaves and stay with their object.
            match self.madvise_dontneed(VirtAddr::new(start), end - start) {
                // A concurrent munmap took the span (and its markers) with it.
                Ok(()) | Err(AddressSpaceError::Unmapped) => {}
                Err(error) => {
                    // Never leave a marker over a page that is still mapped.
                    let mut g = self.regions.lock();
                    for &(start, end) in &spans {
                        g.drop_guards(start, end);
                    }
                    return Err(error);
                }
            }
        }
        walk
    }

    /// `madvise(MADV_COLD)` (`madvise_cold`): the pages of the range that only
    /// this mapping maps are made old, in their leaves and their marks
    /// (`clear_young_dirty_ptes`, `folio_test_clear_young`), so that reclaim's
    /// next pass over them finds them cold and takes them first
    /// (`folio_deactivate`). Pages that another mapping has too are left alone.
    ///
    /// The range is walked as [`Self::advice_walk`] says; a locked, device
    /// (`VM_PFNMAP`) or hugetlb mapping ends it with EINVAL
    /// (`can_madv_lru_vma`).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn madvise_cold(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.cold_or_pageout(base, len, false)
    }

    /// `madvise(MADV_PAGEOUT)` (`madvise_pageout`): the anonymous pages of the
    /// range that only this mapping maps are reclaimed now, whatever their age
    /// (`reclaim_pages`, which ignores references): written to swap and freed,
    /// or, if `MADV_FREE` gave them up and they are still clean, freed. Pages
    /// that another mapping has too, pinned ones and KSM pages stay, as do
    /// file pages, which this process may not be allowed to write back
    /// (`can_do_file_pageout`). Without a swap device anonymous pages stay too.
    /// Walked as [`Self::madvise_cold`].
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn madvise_pageout(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        self.cold_or_pageout(base, len, true)
    }

    /// `madvise_cold_or_pageout_pte_range` over `[base, base + len)`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn cold_or_pageout(
        &self,
        base: VirtAddr,
        len: u64,
        pageout: bool,
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        if lo == hi || self.root.as_u64() == 0 {
            return Ok(());
        }
        let huge_stop = self.first_huge_in(lo, hi);
        // Runs of pages to reclaim: (first page, pages).
        let mut runs: Vec<(u64, usize)> = Vec::new();
        let mut aged = false;
        let walk;
        {
            let g = self.regions.lock();
            let spans;
            (spans, walk) = Self::advice_walk(&g, lo, hi, huge_stop, |perms| {
                perms.contains(RegionPerms::LOCKED) || is_device_mapping(perms)
            });
            for &(start, end) in &spans {
                for r in g.overlapping(start, end) {
                    let rb = r.base.as_u64();
                    let first = ((start.max(rb) - rb) >> 12) as usize;
                    let last = (((end.min(rb.saturating_add(r.len)) - rb) >> 12) as usize)
                        .min(r.phys.len());
                    let anonymous = swap_vm::swappable(r.perms);
                    for (index, phys) in r.phys.indexed_range(first.min(last), last) {
                        let phys = *phys;
                        // `folio_mapcount(folio) != folio_nr_pages(folio)`:
                        // other mappings of the page are not interfered with.
                        // A KSM page that only this mapping has left is no
                        // other's; the stable tree's reference is no mapping.
                        if phys.raw() == 0
                            || is_device_page(r.perms, phys)
                            || crate::rmap::owner_count(phys) > 1
                            || crate::frame::cow::count(phys)
                                > 1 + u32::from(crate::ksm::is_merged(phys))
                        {
                            continue;
                        }
                        let page = rb + (index as u64) * 4096;
                        if !pageout {
                            // SAFETY: the region lock pins the live root's
                            // leaf; clearing the accessed bit gives no right.
                            aged |= unsafe { r.test_and_clear_young(self.root, index) };
                            continue;
                        }
                        // A file's page that a private mapping maps is not
                        // anonymous (`pageout_anon_only_filter`).
                        if !anonymous || crate::page_flags::is_file(phys) {
                            continue;
                        }
                        match runs.last_mut() {
                            Some((run, pages)) if *run + (*pages as u64) * 4096 == page => {
                                *pages += 1
                            }
                            _ => {
                                if runs.try_reserve(1).is_err() {
                                    break;
                                }
                                runs.push((page, 1));
                            }
                        }
                    }
                }
            }
        }
        if aged {
            // `tlb_remove_tlb_entries`: a CPU that still has the young
            // translation would not set the bit again.
            self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) >> 12);
        }
        let batch = crate::swap::swap_batch_pages();
        for (run, pages) in runs {
            let mut done = 0;
            while done < pages {
                let count = (pages - done).min(batch);
                let at = VirtAddr::new(run + (done as u64) * 4096);
                // The lazily freed clean ones need no swap.
                let end = at.as_u64() + (count as u64) * 4096;
                let _ = self.discard_lazyfree_in(at.as_u64(), end, count, true);
                // SAFETY: this address space's live root; each page is checked
                // again under the region lock by the batch.
                match unsafe { self.swap_out_private_batch(at, count) } {
                    // Without swap, or with it full, the pages stay
                    // (`shrink_folio_list` keeps what it cannot write).
                    Ok(_) | Err(_) => {}
                }
                done += count;
            }
        }
        walk
    }

    /// `madvise(MADV_GUARD_REMOVE)` (`madvise_guard_remove`): drop the guard
    /// markers in the range and nothing else — an unguarded page faults in
    /// as it would have (zero-fill, or the file/shared data). Locked VMAs are
    /// allowed here, unlike install. Errors as for install.
    pub fn madvise_guard_remove(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let huge_stop = self.first_huge_in(lo, hi);
        let mut g = self.regions.lock();
        let (spans, walk) = Self::advice_walk(&g, lo, hi, huge_stop, vma_is_special);
        for (start, end) in spans {
            g.drop_guards(start, end);
        }
        walk
    }

    /// Whether the page at `va` carries a guard marker.
    pub fn is_guard_page(&self, va: VirtAddr) -> bool {
        self.regions
            .lock()
            .guard_pages
            .contains(&(va.as_u64() & !0xFFF))
    }

    /// Linux-shaped lazy `madvise(MADV_FREE)`: mark the range's resident
    /// pages discardable WITHOUT unmapping them (`madvise_free_pte_range`).
    /// Each page gets [`PageMarks::LAZY_FREE`] and becomes clean and old; its
    /// leaf stays present and as writable as it was, so a later store only has
    /// to make it dirty again — no refault, no zero-fill. Pages still clean when
    /// memory pressure looks are discarded without IO by
    /// [`Self::discard_lazyfree_pages`].
    ///
    /// The prior implementation collapsed MADV_FREE into MADV_DONTNEED
    /// (eager release), which made every freed-then-reused page pay the full
    /// demand-fault + zero path: 1.44 ms per freed-and-rewritten 4 MiB
    /// against Linux's 0.40 ms, the whole stress-ng --madvise gap.
    ///
    /// The range is walked as [`Self::advice_walk`] says: a hole is ENOMEM
    /// (`Unmapped`) after the mapped parts were done, and the first mapping
    /// that is locked or not anonymous ends the walk with EINVAL (`OutOfRange`)
    /// (`madvise_dontneed_free_valid_vma`, `madvise_free_single_vma`). Pages
    /// that are swapped out are given up at once, as `madvise_free_pte_range`
    /// does with their entries.
    pub fn madvise_free(&self, base: VirtAddr, len: u64) -> Result<(), AddressSpaceError> {
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        return self.madvise_dontneed(base, len);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            use crate::paging::{update_4kb_range_existing, LeafUpdate};
            let (lo, hi) = Self::advice_range(base, len)?;
            if lo == hi {
                return Ok(());
            }
            let huge_stop = self.first_huge_in(lo, hi);

            let mut cleaned = 0u64;
            let walk;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let mut discarded_swap;
            {
                let mut regions = self.regions.lock();
                let spans;
                (spans, walk) = Self::advice_walk(&regions, lo, hi, huge_stop, |perms| {
                    perms.contains(RegionPerms::LOCKED)
                        || perms.contains(RegionPerms::SHARED)
                        || perms.contains(RegionPerms::FILE_DEMAND)
                        || is_device_mapping(perms)
                });
                // Where the walk ended. The holes before it have no pages.
                let Some(&(_, hi)) = spans.last() else {
                    return walk;
                };
                regions.for_each_overlapping(lo, hi, |r| {
                    let rb = r.base.as_u64();
                    let re = rb.saturating_add(r.len);
                    if rb >= hi || re <= lo {
                        return;
                    }
                    if self.root.as_u64() == 0 {
                        return;
                    }
                    let start_v = lo.max(rb);
                    let end_v = hi.min(re);
                    let start_i = ((start_v - rb) >> 12) as usize;
                    let end_i = ((end_v - rb) >> 12) as usize;
                    for (first, slots, marks) in r.phys.marked_chunks(start_i, end_i) {
                        // A pinned page is not marked: a device may write it
                        // after this call without any leaf saying so. Pins are
                        // taken under the region lock held here.
                        // Nor is the zero page (`vm_normal_folio` in
                        // `madvise_free_pte_range`): it has nothing to free.
                        let free = backed_slots_mask(slots)
                            & !pinned_slots_mask(slots)
                            & !slots_mask(slots, crate::frame::is_zero_page);
                        if free == 0 {
                            continue;
                        }
                        marks.add_to(free, PageMarks::LAZY_FREE);
                        marks.remove_from(free, PageMarks::DIRTY.with(PageMarks::YOUNG));
                        // SAFETY: the live root, whose region lock keeps this
                        // run stable; the change takes no right and gives none.
                        cleaned += unsafe {
                            update_4kb_range_existing(
                                self.root,
                                VirtAddr::new(rb + first as u64 * 4096),
                                slots.len() as u64,
                                true,
                                |page, _, old| {
                                    if free & (1 << page) != 0 {
                                        LeafUpdate::Flags(old.old().clean())
                                    } else {
                                        LeafUpdate::Keep
                                    }
                                },
                                |_, _, _| {},
                            )
                        }
                        .unwrap_or(0);
                    }
                });
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                {
                    discarded_swap = self.take_swapped_pages(&mut regions, lo, hi)?;
                }
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            crate::swap::swap_put_entries(&mut discarded_swap);
            // Remote CPUs may cache these leaves with the dirty state already
            // set, letting a store go unrecorded. One broadcast retires those
            // entries before the mark means anything to the discard pass.
            if cleaned > 0 {
                self.flush_region_broadcast(base, (hi - lo) >> 12);
            }
            walk
        }
    }

    /// Forget the pages in `[lo, hi)` that are in swap. The caller gives their
    /// entries up (`swap_put_entries`) after it dropped the region lock.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn take_swapped_pages(
        &self,
        regions: &mut RegionTable,
        lo: u64,
        hi: u64,
    ) -> Result<Vec<crate::swap::SwapPte>, AddressSpaceError> {
        let mut swapped: Vec<VirtAddr> = Vec::new();
        swapped
            .try_reserve_exact(regions.swap_pages.range(lo..hi).count())
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        swapped.extend(
            regions
                .swap_pages
                .range(lo..hi)
                .map(|&va| VirtAddr::new(va)),
        );
        if swapped.is_empty() {
            return Ok(Vec::new());
        }
        // SAFETY: the region lock keeps these swap entries of the live root;
        // the caller discards the contents on purpose.
        let entries = unsafe { crate::swap::take_swap_entries(self.root, &swapped) }
            .map_err(|_| AddressSpaceError::NotImplemented)?;
        for va in swapped {
            regions.swap_pages.remove(&va.as_u64());
        }
        Ok(entries)
    }

    /// Discard still-clean `MADV_FREE` pages — the IO-free first tier of
    /// anonymous reclaim, run before swap-based eviction. Removes the leaf of
    /// every page that has [`PageMarks::LAZY_FREE`] and is dirty neither in the
    /// leaf nor in its marks, in one atomic step, so a store either keeps the
    /// page or faults and gets a new one. A page that was written again is an
    /// ordinary one from then on (`try_to_unmap_one`: `folio_set_swapbacked`),
    /// and a page pinned for device or kernel access stays, for a device may
    /// have written it without setting the dirty state. One that was read since
    /// the last pass stays until the next (`folio_check_references`). Returns
    /// the number of pages freed, stopping once `max_pages` have been collected.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn discard_lazyfree_pages(&self, max_pages: usize) -> usize {
        self.discard_lazyfree_in(0, Self::USER_HALF_END, max_pages, false)
    }

    /// [`Self::discard_lazyfree_pages`] in `[lo, hi)`. With `ignore_references`
    /// a page that was read since is discarded too, as `reclaim_pages` does
    /// for `MADV_PAGEOUT`.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn discard_lazyfree_in(
        &self,
        lo: u64,
        hi: u64,
        max_pages: usize,
        ignore_references: bool,
    ) -> usize {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        if self.root.as_u64() == 0 || max_pages == 0 || lo >= hi {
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
            g.for_each_overlapping_mut(lo, hi, |r| {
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
                let first_page = ((lo.max(rb) - rb) >> 12) as usize;
                let end_page = ((hi.min(rb.saturating_add(r.len)) - rb) >> 12) as usize;
                // Collect (phys, va) pairs under the same region lock that
                // keeps the phys slots stable, then retire bookkeeping for
                // exactly the taken pages.
                let mut taken: Vec<(PhysAddr, u64)> = Vec::new();
                for (first, slots, marks) in r.phys.marked_chunks(first_page, end_page) {
                    let lazy = marks.pages_with(PageMarks::LAZY_FREE)
                        & !marks.pages_with(PageMarks::DIRTY);
                    if lazy == 0 {
                        continue;
                    }
                    // Never discard a page pinned for device access (Linux
                    // try_to_unmap_one: an extra reference restores the PTE).
                    // Pins are taken under the region lock held here, so the
                    // mask is exact.
                    let lazy = lazy & backed_slots_mask(slots) & !pinned_slots_mask(slots);
                    if taken.try_reserve(slots.len()).is_err() {
                        break;
                    }
                    let base = rb + first as u64 * 4096;
                    let young = if ignore_references {
                        0
                    } else {
                        lazy & marks.pages_with(PageMarks::YOUNG)
                    };
                    let mut written = 0u64;
                    let removed = core::cell::Cell::new(0u64);
                    // SAFETY: the live root; this backing block stays stable
                    // under the region lock, and removing a leaf takes rights
                    // away, as making it old takes none. The closures take no
                    // lock and do not allocate.
                    let _ = unsafe {
                        update_4kb_range_existing(
                            root,
                            VirtAddr::new(base),
                            slots.len() as u64,
                            true,
                            |page, _, old| {
                                if lazy & (1 << page) == 0 {
                                    return LeafUpdate::Keep;
                                }
                                if old.dirty() {
                                    written |= 1 << page;
                                    return LeafUpdate::Keep;
                                }
                                if !ignore_references && (old.young() || young & (1 << page) != 0) {
                                    return LeafUpdate::Flags(old.old());
                                }
                                removed.set(removed.get() | 1 << page);
                                LeafUpdate::Remove
                            },
                            |page, phys, _| {
                                if removed.get() & (1 << page) != 0 {
                                    taken.push((phys, base + page * 4096));
                                }
                            },
                        )
                    };
                    marks.remove_from(young, PageMarks::YOUNG);
                    marks.remove_from(written, PageMarks::LAZY_FREE);
                    marks.add_to(written, PageMarks::DIRTY);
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
                // Every taken page must be retired — the walk covers whole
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
                    r.phys.remove_marks(index, PageMarks::ALL);
                    freed.push(crate::frame::PhysFrame::new(phys));
                }
                budget = budget.saturating_sub(taken.len());
            });
            // Every discarded lazyfree page zeroed a backing slot above
            // (in-place writes, invisible to the insert/remove accounting
            // primitives).
            g.acct.note_peak();
            g.acct.resident_pages = g.acct.resident_pages.saturating_sub(freed.len() as u64);
        }
        if freed.is_empty() {
            return 0;
        }
        self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) >> 12);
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
        guards: &BTreeSet<u64>,
        cow_readonly: bool,
    ) {
        use crate::x86_64::paging::rewrite_4kb_scatter_range;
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
        const FULL_FLUSH_PAGE_CEILING: u64 = 512;
        let broadcast = self.needs_remote_tlb_invalidation();
        let use_full_flush = broadcast && total_pages > FULL_FLUSH_PAGE_CEILING;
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
                unsafe { self.detach_region_leaves_local(r) };
            } else {
                // Fork rematerialize: clone_for_fork inc_ref'd every private
                // page, so ALL of them must become read-only — skip the O(pages)
                // per-page COW refcount lookup and force RO. mprotect and the
                // other callers keep the exact per-page writability decision.
                for (first, slots, marks) in r.phys.marked_chunks(0, r.phys.len()) {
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
                            .then(|| crate::frame::cow::count_batch(slots))
                    };
                    let mut dirty = 0u64;
                    // SAFETY: region ownership remains stable under the caller's
                    // region lock. The helper skips zero lazy sentinels, holds the
                    // page-table root lock once, and completes local invalidation.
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
                                user_leaf_flags(r.perms, writable, p, marks.get(i))
                            },
                            |i, old| dirty |= u64::from(old.dirty()) << i,
                        )
                    };
                    // Fork passes a region by that nobody can write, and
                    // copies its marks: they have to say it from now on.
                    if !r.perms.contains(RegionPerms::WRITE) {
                        marks.add_to(dirty, PageMarks::DIRTY);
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

    #[cfg(target_arch = "aarch64")]
    unsafe fn rewrite_perms_pages<'a>(
        &self,
        regions: impl Iterator<Item = &'a Region>,
        _total_pages: u64,
        guards: &BTreeSet<u64>,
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
                unsafe { self.detach_region_leaves_local(r) };
                continue;
            }
            // Fork rematerialize: every private page was inc_ref'd, so all become
            // read-only — skip the per-page COW refcount lookup and force RO.
            for (first, slots, marks) in r.phys.marked_chunks(0, r.phys.len()) {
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
                        .then(|| crate::frame::cow::count_batch(slots))
                };
                let mut dirty = 0u64;
                // SAFETY: region ownership stays stable under the caller's region
                // lock. The helper performs one complete break-before-make
                // transaction and leaves zero backing sentinels unmapped.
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
                            user_leaf_flags(r.perms, writable, p, marks.get(i))
                        },
                        |i, old| dirty |= u64::from(old.dirty()) << i,
                    )
                };
                // As on x86_64: for fork.
                if !r.perms.contains(RegionPerms::WRITE) {
                    marks.add_to(dirty, PageMarks::DIRTY);
                }
            }
        }
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn rewrite_perms_pages<'a>(
        &self,
        _regions: impl Iterator<Item = &'a Region>,
        _total_pages: u64,
        _guards: &BTreeSet<u64>,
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
    /// explicitly registry-owned frames instead of COW owners. Runs of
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
        let mut retain = crate::frame::cow::begin_fork_retain();
        let root_live = self.root.as_u64() != 0;

        #[cfg(target_arch = "x86_64")]
        const FULL_FLUSH_PAGE_CEILING: u64 = 512;
        #[cfg(target_arch = "x86_64")]
        let broadcast = self.needs_remote_tlb_invalidation();
        #[cfg(target_arch = "x86_64")]
        let mut changed_pages = 0u64;
        // Both variants return the pages of the run, counted from its start,
        // whose leaves were dirty. A run lies in one backing block.
        #[cfg(target_arch = "x86_64")]
        let mut protect_run = |base: VirtAddr, pages: u64| {
            #[cfg(feature = "kernel-test")]
            FORK_WRITE_PROTECTED_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            let mut dirty = 0u64;
            if !root_live {
                return Ok(dirty);
            }
            // SAFETY: the run is inside stable, ordinary Region backing and
            // `self.root` is live.
            let changed = unsafe {
                crate::x86_64::paging::write_protect_4kb_range_existing(
                    self.root,
                    base,
                    pages,
                    |page, old| dirty |= u64::from(old.dirty()) << page,
                )
            }
            .map_err(|_| AddressSpaceError::OutOfRange)?;
            changed_pages += changed;
            // Per-run remote invalidation up to the ceiling; past it, the
            // single full flush after the walk covers every restricted leaf.
            if broadcast && changed != 0 && changed_pages <= FULL_FLUSH_PAGE_CEILING {
                crate::tlb_shootdown::shootdown_owned(
                    self.root.as_u64(),
                    crate::tlb_shootdown::ShootdownRequest::for_range(
                        self.translation_tag(),
                        base.as_u64(),
                        pages,
                    ),
                );
            }
            Ok::<u64, AddressSpaceError>(dirty)
        };
        #[cfg(target_arch = "aarch64")]
        let protect_run = |base: VirtAddr, pages: u64| {
            #[cfg(feature = "kernel-test")]
            FORK_WRITE_PROTECTED_PAGES.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
            let mut dirty = 0u64;
            if !root_live {
                return Ok(dirty);
            }
            // SAFETY: same stable ordinary-region contract. The architecture
            // helper publishes the AP changes and performs inner-shareable
            // invalidation before returning.
            unsafe {
                crate::aarch64::paging::write_protect_4kb_range_existing(
                    self.root,
                    base,
                    pages,
                    |page, old| dirty |= u64::from(old.dirty()) << page,
                )
            }
            .map(|_| dirty)
            .map_err(|_| AddressSpaceError::OutOfRange)
        };

        for region in parent.iter() {
            // `dup_mmap`: a `VM_DONTCOPY` VMA is left out of the child.
            if region.perms.contains(RegionPerms::DONTCOPY) {
                continue;
            }
            // `VM_WIPEONFORK` gets a clean slate in the child: the VMA, and
            // none of its pages (no `copy_page_range`).
            if region.perms.contains(RegionPerms::WIPEONFORK) {
                if reserve_per_region && child_regions.try_reserve_nodes(1).is_err() {
                    return Err(AddressSpaceError::AllocationFailed);
                }
                let mut phys = RegionBacking::new();
                phys.resize(region.phys.len(), PhysAddr::new(0));
                let mut perms = region.perms;
                perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                let child_region = Region {
                    base: region.base,
                    len: region.len,
                    perms,
                    phys,
                };
                if reserve_per_region {
                    assert!(child_regions.insert_reserved(child_region).is_none());
                } else {
                    child_regions.push_sorted_reserved(child_region);
                }
                continue;
            }
            let mut phys = match region.phys.try_clone() {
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
            // pin. A file's page that a private file mapping maps is not
            // copied: it is the file's, shared with the child as with any
            // other mapping of it (`copy_present_ptes` copies only anonymous
            // pages). Special mappings cannot be pinned. Copies are not COW
            // retains: they are installed only after the region succeeds.
            let mut copies: Vec<(usize, PhysAddr)> = Vec::new();
            // (retained prefix, error) of a failed region.
            let mut failure = None;
            // What Linux `__copy_present_ptes` and `copy_nonpresent_pte` copy
            // is in the cloned marks: soft-dirty, also of pages in swap, and
            // that a page is dirty or lazily freed. The child's pages are old,
            // and those of a shared mapping clean: whoever dirtied them
            // answers for that. Where a leaf still has the dirty state to
            // itself, it goes to the marks of both, for the child has no leaf
            // yet and the next fork passes a page by that is shared already.
            let inherited = if shared {
                PageMarks::ALL.without(PageMarks::YOUNG.with(PageMarks::DIRTY))
            } else {
                PageMarks::ALL.without(PageMarks::YOUNG)
            };
            phys.assign_marks_range(
                0,
                phys.len(),
                PageMarks::ALL.without(inherited),
                PageMarks::NONE,
            );
            if !shared {
                let writable = perms.contains(RegionPerms::WRITE);
                'chunks: for (chunk_first, slots, marks) in phys.marked_chunks(0, phys.len()) {
                    let mut dirty = 0u64;
                    let mut run_start = None;
                    for (offset, page) in slots.iter().enumerate() {
                        let page_index = chunk_first + offset;
                        let selected = if page.raw() == 0 {
                            false
                        } else {
                            // Sample before retain: pin release publishes its
                            // owner decrement before clearing this marker, so
                            // no unprotected mapping is missed.
                            let pinned = !private_file_page(perms, *page)
                                && crate::frame::cow::is_pinned(*page);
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
                                retain.retain(*page) && writable
                            }
                        };
                        if selected {
                            run_start.get_or_insert(page_index);
                        } else if let Some(start) = run_start.take() {
                            let pages = (page_index - start) as u64;
                            let base = VirtAddr::new(region.base.as_u64() + start as u64 * 4096);
                            match protect_run(base, pages) {
                                Ok(run) => dirty |= run << (start - chunk_first),
                                Err(error) => {
                                    failure = Some((page_index + 1, error));
                                    break 'chunks;
                                }
                            }
                        }
                    }
                    if let Some(start) = run_start {
                        let pages = (chunk_first + slots.len() - start) as u64;
                        let base = VirtAddr::new(region.base.as_u64() + start as u64 * 4096);
                        match protect_run(base, pages) {
                            Ok(run) => dirty |= run << (start - chunk_first),
                            Err(error) => {
                                failure = Some((chunk_first + slots.len(), error));
                                break 'chunks;
                            }
                        }
                    }
                    if dirty != 0 {
                        marks.add_to(dirty, PageMarks::DIRTY);
                        region
                            .phys
                            .add_marks_to(chunk_first, dirty, PageMarks::DIRTY);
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
                // `copy_present_page`: the copy is the child's own, and written.
                assert!(phys.publish(index, copy, PageMarks::WRITTEN), "copied slot");
            }
            let child_region = Region {
                base: region.base,
                len: region.len,
                perms,
                phys,
            };
            if shared {
                retain_shared_frames(&child_region);
            } else {
                // The child's mapping of each file page holds it too
                // (`folio_dup_file_rmap_ptes`); the COW references are
                // taken above.
                retain_private_file_pages(
                    child_region.perms,
                    child_region.phys.indexed().map(|(_, phys)| phys),
                );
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

        #[cfg(target_arch = "x86_64")]
        if broadcast && changed_pages > FULL_FLUSH_PAGE_CEILING {
            crate::tlb_shootdown::shootdown_owned(
                self.root.as_u64(),
                crate::tlb_shootdown::ShootdownRequest::for_tag(self.translation_tag()),
            );
        }
        Ok(())
    }

    /// `copy_nonpresent_pte` for the parent's pages that are in swap: the child
    /// gets the same entries and is one more owner of their slots. Its regions
    /// have the pages' marks already. Costs a test where nothing is in swap.
    ///
    /// On failure the child has no entry, and its Drop gives up what it has.
    ///
    /// # Safety
    /// As [`Self::fork_share_regions_into`], which ran before; `child_root` is
    /// the live root of the child, which no CPU uses.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn fork_swap_into(
        &self,
        parent: &mut RegionTable,
        child_root: PhysAddr,
        child: &mut RegionTable,
    ) -> Result<(), AddressSpaceError> {
        if parent.swap_pages.is_empty() {
            return Ok(());
        }
        let mut pages = Vec::new();
        pages
            .try_reserve_exact(parent.swap_pages.len())
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        for &va in &parent.swap_pages {
            if child
                .containing(va)
                .is_some_and(|region| !region.perms.contains(RegionPerms::WIPEONFORK))
            {
                pages.push(VirtAddr::new(va));
            }
        }
        let entries = crate::swap::read_swap_entries(self.root, &pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        crate::swap::swap_duplicate(&entries).map_err(|_| AddressSpaceError::AllocationFailed)?;
        // SAFETY: forwarded; the entries have an owner for each new leaf.
        if unsafe { crate::swap::store_swap_entries(child_root, &pages, &entries) }.is_err() {
            let mut entries = entries;
            crate::swap::swap_put_entries(&mut entries);
            return Err(AddressSpaceError::AllocationFailed);
        }
        for page in pages {
            child.swap_pages.insert(page.as_u64());
        }
        Ok(())
    }

    /// The first half of moving what swap has of `[lo, hi)`, of which
    /// `[lo, lo + kept)` goes to `to`, and the half that can fail: the entries
    /// get to the new place and stay at the old one as well (`move_ptes`).
    ///
    /// # Safety
    /// `regions` is this address space's table, whose lock is held, over its
    /// live root. No CPU has a translation of the new place.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn begin_swap_move(
        &self,
        regions: &RegionTable,
        (lo, hi): (u64, u64),
        kept: u64,
        to: u64,
    ) -> Result<SwapMove, AddressSpaceError> {
        let mut swap = SwapMove {
            from: Vec::new(),
            to: Vec::new(),
            entries: Vec::new(),
        };
        for &va in regions.swap_pages.range(lo..hi) {
            if swap.from.try_reserve(1).is_err() || swap.to.try_reserve(1).is_err() {
                return Err(AddressSpaceError::AllocationFailed);
            }
            swap.from.push(VirtAddr::new(va));
            if va - lo < kept {
                swap.to.push(VirtAddr::new(to + (va - lo)));
            }
        }
        if swap.from.is_empty() {
            return Ok(swap);
        }
        swap.entries = crate::swap::read_swap_entries(self.root, &swap.from)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        // SAFETY: forwarded; the old leaves go in `finish_swap_move`, under the
        // same lock, and the new ones take their slots over.
        unsafe {
            crate::swap::store_swap_entries(self.root, &swap.to, &swap.entries[..swap.to.len()])
        }
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
        Ok(swap)
    }

    /// Take [`Self::begin_swap_move`] back.
    ///
    /// # Safety
    /// As there, in the same hold of the lock.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn cancel_swap_move(&self, swap: &SwapMove) {
        if !swap.to.is_empty() {
            // SAFETY: forwarded; the old leaves still own the slots.
            unsafe { crate::swap::clear_swap_entries(self.root, &swap.to) };
        }
    }

    /// The second half of [`Self::begin_swap_move`]: nothing of the range it
    /// moved is in swap any more. Returns the entries of the pages that did
    /// not move. They are the caller's to give up after it dropped the lock
    /// (`swap_put_entries`).
    ///
    /// # Safety
    /// As there, in the same hold of the lock.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn finish_swap_move(
        &self,
        regions: &mut RegionTable,
        mut swap: SwapMove,
    ) -> Vec<crate::swap::SwapPte> {
        if !swap.from.is_empty() {
            // SAFETY: forwarded; each slot has its new leaf, or the caller.
            unsafe { crate::swap::clear_swap_entries(self.root, &swap.from) };
            for page in &swap.from {
                regions.swap_pages.remove(&page.as_u64());
            }
            for page in &swap.to {
                regions.swap_pages.insert(page.as_u64());
            }
        }
        swap.entries.split_off(swap.to.len())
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
                let resident = region.resident_base_pages();
                stats.resident_pages = stats.resident_pages.saturating_add(resident);
                if RegionAcct::shared_resident_accountable(region.perms) {
                    stats.shared_resident_pages =
                        stats.shared_resident_pages.saturating_add(resident);
                }
                if RegionAcct::data_stack_accountable(region.perms) {
                    stats.data_stack_bytes = stats.data_stack_bytes.saturating_add(region.len);
                }
                if RegionAcct::exec_accountable(region.perms) {
                    stats.exec_bytes = stats.exec_bytes.saturating_add(region.len);
                }
                stats.hugetlb_bytes = stats.hugetlb_bytes.saturating_add(resident << 12);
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
            stats.swapped_pages = regions.swap_pages.len() as u64;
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
        unsafe { self.materialize_window(None) }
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
        unsafe { self.materialize_window(Some((lo, hi))) }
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

            for (first, slice, marks) in r.phys.marked_chunks(first, last) {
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
                    .then(|| crate::frame::cow::count_batch(slice));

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
                            marks.get(index),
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
                            marks.get(index),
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
            for (first, slice, marks) in r.phys.marked_chunks(first, last) {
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
                    .then(|| crate::frame::cow::count_batch(slice));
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
                            marks.get(index),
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
                            marks.get(index),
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
    /// the same `Region.phys` Vec and both regions retain their authoritative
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
        let parent_huge: Vec<HugeRegion> = self
            .huge_regions
            .lock()
            .iter()
            .map(|region| HugeRegion {
                base: region.base,
                len: region.len,
                perms: region.perms,
                size: region.size,
                frames: region.frames.clone(),
                reserved: region.reserved.clone(),
            })
            .collect();
        // Build the child's regions directly from the parent's, in one
        // fused retain/write-protect/publish pass — no intermediate
        // whole-address-space snapshot or side frame vector.
        let dont_copy;
        {
            let mut g = self.regions.lock();
            g.for_each_mut(|r| {
                // MAP_SHARED regions (POSIX shm AND borrowed device
                // frames — framebuffers, DRM dumb buffers) are genuinely
                // shared across fork: parent and child map the SAME
                // physical frames, both writable, each seeing the other's
                // writes (Linux MAP_SHARED). They must NOT be COW'd —
                // the frames are VMA-owned or registry-owned, not
                // COW-refcounted (the drop path likewise skips SHARED),
                // and stripping WRITE would silently fault the writer
                // into a private copy that never reaches the device.
                if r.perms.contains(RegionPerms::SHARED) {
                    return;
                }
                // `VM_DONTCOPY` and `VM_WIPEONFORK` regions share no page with
                // the child.
                if r.perms.contains(RegionPerms::DONTCOPY)
                    || r.perms.contains(RegionPerms::WIPEONFORK)
                {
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
            let mut child_regions = child.regions.lock();
            dont_copy = Self::dont_copy_spans(&g, &parent_huge)?;
            if !fork_child_reserve_failure_injected {
                child_regions.try_reserve_nodes(g.len())?;
            }
            // SAFETY: the VMA transaction, region lock, and shared-owner
            // transaction are held, and `self.root` is live by the function
            // contract.
            unsafe {
                self.fork_share_regions_into(
                    &g,
                    &mut child_regions,
                    fork_child_reserve_failure_injected,
                )
            }?;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            // SAFETY: as above; the child's root is nobody's yet.
            unsafe { self.fork_swap_into(&mut g, child.root, &mut child_regions) }?;
            // `copy_page_range` copies guard PTE markers into the child. Only
            // markers inside a region the child actually received carry over,
            // and none of a `VM_WIPEONFORK` one, which it does not copy.
            for &page in &g.guard_pages {
                if child_regions
                    .containing(page)
                    .is_some_and(|region| !region.perms.contains(RegionPerms::WIPEONFORK))
                {
                    child_regions.guard_pages.insert(page);
                }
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
            fork_hook(self.identity(), child.identity(), &dont_copy);
        }
        child.protection_keys.copy_from(&self.protection_keys);
        drop(vma_guard);

        // Private hugetlb mappings are copied eagerly. The hugepage pool has
        // no sub-page COW metadata, so sharing a writable hardware block leaf
        // would violate fork isolation. Preserve each frame's NUMA placement.
        //
        // SHARED ones are the opposite case and must NOT be copied: a
        // `MAP_SHARED | MAP_HUGETLB` region is one object mapped twice, and
        // copying it would silently give parent and child private snapshots
        // that diverge on the first write — the failure would surface as lost
        // updates in whatever data structure the region holds, arbitrarily far
        // from the fork. Alias the frames and take a reference to each, so the
        // first address space to exit releases rather than frees them.
        for region in &parent_huge {
            // `dup_mmap` leaves a `VM_DONTCOPY` VMA out.
            if region.perms.contains(RegionPerms::DONTCOPY) {
                continue;
            }
            // The child owns no reservation (`HPAGE_RESV_OWNER` is the
            // parent's): what it faults in later comes from the free pool.
            let unreserved = alloc::vec![false; region.frames.len()];
            if region.perms.contains(RegionPerms::SHARED) {
                for (_, frame) in region.present() {
                    crate::hugepage::retain_hugepage(frame);
                }
                // SAFETY: the child root is fresh and the region is aligned
                // and non-overlapping by construction; the frames are now
                // owned by both address spaces and the refcount says so.
                unsafe {
                    let mut child_perms = region.perms;
                    child_perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                    // A failed map gave back the references taken above.
                    child.map_huge_region(HugeRegion {
                        base: region.base,
                        len: region.len,
                        perms: child_perms,
                        size: region.size,
                        frames: region.frames.clone(),
                        reserved: unreserved,
                    })?;
                }
                continue;
            }
            let mut frames = Vec::with_capacity(region.frames.len());
            for source in &region.frames {
                // A page the parent has not faulted in is not there for the
                // child either.
                let Some(source) = source else {
                    frames.push(None);
                    continue;
                };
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
                        for frame in frames.into_iter().flatten() {
                            crate::hugepage::free_hugepage(frame);
                        }
                        return Err(AddressSpaceError::OutOfRange);
                    }
                };
                // SAFETY: both huge frames are exclusively owned and their
                // equal size bounds the copy. Addressed through
                // `kernel_ptr` / `kernel_mut_ptr`, NOT as raw physical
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
                frames.push(Some(replacement));
            }
            // SAFETY: the child root is fresh and the cloned region is
            // aligned and non-overlapping by construction.
            unsafe {
                let mut child_perms = region.perms;
                child_perms.0 &= !(RegionPerms::LOCKED.0 | RegionPerms::LOCK_ONFAULT.0);
                child.map_huge_region(HugeRegion {
                    base: region.base,
                    len: region.len,
                    perms: child_perms,
                    size: region.size,
                    frames,
                    reserved: unreserved,
                })?;
            }
        }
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
    /// `dec_ref` the old frame. The caller is responsible for re-materialising
    /// the affected page in the live page-table tree (a real
    /// page-fault handler would do that on the way back out of
    /// the trap).
    ///
    /// Returns `Unmapped` if no region contains `vaddr`, if WRITE is not an
    /// authoritative permission, or if the region was not fork-COW marked.
    /// Returns `Ok(())` if the split succeeded OR if the frame
    /// already had refcount 1 (sole owner — no split needed,
    /// just regain WRITE).
    ///
    /// The fault handlers of both architectures come here by way of
    /// [`Self::resolve_write_fault`], which then has [`Self::remap_page`]
    /// install the new leaf.
    ///
    /// # Safety
    /// - The low-4-GiB identity map must be live (used to memcpy
    ///   the old frame's bytes into the new one).
    /// - The frame allocator + COW refcount table are
    ///   initialised.
    pub unsafe fn cow_split_on_write(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.cow_split_mode(vaddr, false) }
    }

    /// [`Self::cow_split_on_write`] with Linux's `FOLL_FORCE | FOLL_WRITE`
    /// admission (`check_vma_flags`: a forced write to a `!VM_WRITE` VMA is
    /// allowed when `is_cow_mapping`, i.e. any private mapping). `force`
    /// therefore splits a shared frame in ANY non-`SHARED` region —
    /// read-only text after fork, a `PROT_NONE` page — which is how a
    /// debugger plants a breakpoint without writing through to the frame the
    /// tracee's parent (or the vDSO master) still maps.
    ///
    /// # Safety
    /// As [`Self::cow_split_on_write`].
    pub(crate) unsafe fn cow_split_mode(
        &self,
        vaddr: VirtAddr,
        force: bool,
    ) -> Result<(), AddressSpaceError> {
        // A page shared since fork is copied in a COW mapping. The zero page
        // and a file's page are copied in any private mapping that may be
        // written (`wp_page_copy` for `is_zero_pfn` and for a page that is not
        // anonymous): neither is this mapping's to reuse.
        let splittable = |perms: RegionPerms, phys: PhysAddr| {
            if force {
                !perms.contains(RegionPerms::SHARED)
            } else if copied_on_store(perms, phys) {
                perms.contains(RegionPerms::WRITE) && !perms.contains(RegionPerms::SHARED)
            } else {
                perms.contains(RegionPerms::WRITE) && perms.contains(RegionPerms::COW)
            }
        };
        // Tickets are page-scoped: faults at different byte offsets in one
        // page must serialize behind the same copy operation.
        let v = vaddr.as_u64() & !0xFFFu64;
        let (ticket, old_phys, file_page) = {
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
                return if shared_page_prepare_write(region.perms, PhysAddr::new(phys)) {
                    Ok(())
                } else {
                    Err(AddressSpaceError::Unmapped)
                };
            }
            // A store that the mapping allows and only the leaf does not: the
            // page is write-protected to see the next store
            // (`needs_soft_dirty_wp`), or this CPU still has such a
            // translation. Nothing is copied, and the trap path's `remap_page`
            // records the store and makes the leaf writable (`wp_page_reuse`).
            let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
            let old_phys = *region
                .phys
                .get(page_idx)
                .ok_or(AddressSpaceError::OutOfRange)?;
            let foreign = copied_on_store(region.perms, old_phys);
            let file_page = private_file_page(region.perms, old_phys);
            if !force
                && region.perms.contains(RegionPerms::WRITE)
                && !region.perms.contains(RegionPerms::COW)
                && !foreign
            {
                return Ok(());
            }
            // A present write fault is otherwise recoverable only when fork
            // made this logically-writable private mapping COW, or the page is
            // the zero page. In particular, mprotect(PROT_READ) must fall
            // through to SIGSEGV.
            if !splittable(region.perms, old_phys) {
                return Err(AddressSpaceError::Unmapped);
            }
            if !foreign && crate::frame::cow::count(old_phys) <= 1 {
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
            (ticket, old_phys, file_page)
        };

        // A CoW break must not be refused at the `min` watermark: the faulting
        // task already owns this shared page and is doing a legitimate write, so
        // failing here would deliver a spurious SIGSEGV on writable memory.
        // `alloc_user_frame_urgent` stays `Movable` (frees in bulk on teardown)
        // but may consume the reserve, matching Linux's CoW-break policy.
        let new_frame = match crate::frame::alloc_user_frame_urgent() {
            Ok(frame) => frame,
            Err(_) => {
                let mut regions = self.regions.lock();
                if regions.cow_pages.get(&v).copied() == Some(ticket) {
                    regions.cow_pages.remove(&v);
                }
                drop(regions);
                crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
                return Err(AddressSpaceError::OutOfRange);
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
                splittable(region.perms, old_phys)
                    && region.phys.get(page_idx).copied() == Some(old_phys)
            });
            if owns_ticket && current_matches {
                // Linux wp_page_copy's MMU_NOTIFY_CLEAR: the page is about to
                // translate to its private copy. Same region-lock hold as the
                // backing update, before the old frame's references drop.
                self.notify_invalidate(v, v + 4096, crate::mmu_notifier::MmuNotifierEvent::Clear);
                let region = regions
                    .containing_backing_mut(v)
                    .expect("COW region disappeared under its lock");
                let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
                // `wp_page_copy`: the copy is an ordinary page whatever the old
                // one was. A store is what it was made for, so it is written.
                // Who only unshares (or records its store itself) gets a clean
                // page that keeps what soft-dirty says.
                let marks = if force {
                    let soft = region.marks_at(page_idx).contains(PageMarks::SOFT_DIRTY);
                    if soft {
                        PageMarks::YOUNG.with(PageMarks::SOFT_DIRTY)
                    } else {
                        PageMarks::YOUNG
                    }
                } else {
                    PageMarks::WRITTEN
                };
                region.publish_backing(page_idx, new_phys, marks);
                // No CPU may read the old page any more when its reference is
                // dropped below: the last one of it gives the frame away.
                // `remap_page` then maps the copy.
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                self.remove_page_leaf(VirtAddr::new(v));
                // This owner's page now maps its private copy: move its rmap
                // entry (other COW sharers of `old_phys` keep theirs).
                crate::rmap::remove(old_phys, self.root, VirtAddr::new(v));
                crate::rmap::add(new_phys, self.root, VirtAddr::new(v));
                regions.cow_pages.remove(&v);
                // The zero page was in no RSS; its copy is a page of this
                // mapping's (`wp_page_copy`: `inc_mm_counter` for it). A
                // file's page was one of its file pages, and the copy is an
                // anonymous one (`dec_mm_counter` / `inc_mm_counter`).
                let perms = regions.containing(v).map(|region| region.perms);
                if let Some(perms) = perms {
                    regions.acct.sub_resident_page(perms, old_phys);
                    regions.acct.add_resident_page(perms, new_phys);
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
            // Release both the region's old ownership and the temporary pin.
            // Only the final decrement can actually return the source frame.
            crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
            crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
            // A file's page goes back to its owner: the leaf is gone, on
            // every CPU (`remove_page_leaf`), and the hold kept it until now.
            if file_page {
                release_shared_phys(old_phys);
            }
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
    /// A page that other address spaces share since fork moves for all of them,
    /// with `move_all` ([`crate::migrate::migrate_shared_anon_to_node`]), or
    /// for none ([`AddressSpaceError::CowShared`]).
    ///
    /// # Safety
    /// The address-space root and direct-map/identity-map prerequisites are
    /// the same as [`Self::remap_page`].
    pub unsafe fn migrate_page_to_node(
        &self,
        vaddr: VirtAddr,
        target_node: usize,
        move_all: bool,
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
        if crate::frame::is_zero_page(old_phys) {
            return Err(AddressSpaceError::ZeroPage);
        }
        // A file's page is its owner's to move, for every mapping at once, as
        // a shared mapping's is.
        if private_file_page(region.perms, old_phys) {
            return Err(AddressSpaceError::SharedMapping);
        }
        // SAFETY: narf-frame supplies the topology hook in kernel binaries.
        let old_node = unsafe { crate::frame::narf_phys_node(old_phys.raw()) };
        if old_node == target_node {
            return Ok(old_node);
        }

        if crate::frame::cow::is_pinned(old_phys) {
            return Err(AddressSpaceError::Pinned);
        }
        // A page that the swap cache writes now is busy, as a pinned one.
        let Some(cached) = crate::swap::cache_refs(old_phys) else {
            return Err(AddressSpaceError::Pinned);
        };
        if crate::frame::cow::count(old_phys) > 1 + cached {
            if !move_all {
                return Err(AddressSpaceError::CowShared);
            }
            // The others' region tables are locked in an order that this one
            // has its place in, so it cannot stay locked here.
            drop(regions);
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            return match crate::migrate::migrate_shared_anon_to_node(old_phys, target_node) {
                Ok(_) => Ok(old_node),
                Err(crate::migrate::MigrateError::Failed) => Err(AddressSpaceError::OutOfRange),
                // Somebody else was faster. `migrate_pages` reports a page it
                // could not get hold of as busy.
                Err(_) => Err(AddressSpaceError::Pinned),
            };
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            return Err(AddressSpaceError::NotImplemented);
        }

        let new_frame = crate::frame::alloc_user_frame_on_strict(target_node)
            .map_err(|_| AddressSpaceError::OutOfRange)?;
        let new_phys = new_frame.start_address();
        // The destination takes over the source's memory-cgroup charge
        // (Linux `mem_cgroup_migrate`); the source's final free then
        // uncharges nothing, and a failed move frees the destination with it.
        crate::frame::transfer_frame_memcg(old_phys, new_phys);
        // Invalidate-everywhere → copy → install, via the shared relocation
        // core (see `relocate_leaf` for why the order is load-bearing).
        // SAFETY: live root; `page_va` maps `old_phys` in this private region;
        // `new_phys` is a fresh, exclusively-owned frame.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let relocated = unsafe { self.relocate_leaf(region, page_idx, old_phys, new_phys) };
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let relocated: Result<(), ()> = Err(());
        if relocated.is_err() {
            crate::frame::free_frame(new_frame);
            return Err(AddressSpaceError::NotImplemented);
        }
        region.phys[page_idx] = new_phys;
        drop(regions);

        // The page now maps a fresh frame on the target node: move its rmap
        // entry so a later reverse-map walk finds the live frame. Every CPU's
        // translation of `page_va` was already invalidated before the copy.
        crate::rmap::remove(old_phys, self.root, page_va);
        crate::rmap::add(new_phys, self.root, page_va);
        crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        Ok(old_node)
    }

    /// Move the page at `page_va` from `old_phys` to `new_phys`: tear the
    /// leaf down and invalidate it on every CPU, THEN copy the contents, then
    /// install the new leaf — rolling the leaf back to `old_phys` if the
    /// replacement cannot be installed. Returns `Ok` when the page can be at
    /// `new_phys`, `Err(())` (mapping restored to `old_phys`) otherwise.
    ///
    /// The new leaf has the rights and the accessed and dirty state of the old
    /// one (`remove_migration_pte`). A page without a leaf — `PROT_NONE`, not
    /// touched since fork, taken away for a NUMA hint — gets none here either.
    ///
    /// The relocation core of [`Self::relocate_page`]. It does NOT touch
    /// `Region.phys`, the reverse map, or free either frame; it does complete
    /// the cross-CPU invalidation before copying.
    /// Shared by `relocate_page_inner` (compaction) and `migrate_page_to_node`
    /// (NUMA migration / hint faults).
    ///
    /// # Safety
    /// `self.root` must be a live root, whose region lock is held; page
    /// `page_idx` of the private `region` must be `old_phys`, and `new_phys`
    /// must be a fresh, exclusively-owned frame; the direct map must be live.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn relocate_leaf(
        &self,
        region: &Region,
        page_idx: usize,
        old_phys: PhysAddr,
        new_phys: PhysAddr,
    ) -> Result<(), ()> {
        let page_va = VirtAddr::new(region.base.as_u64() + page_idx as u64 * 4096);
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
        let leaf = unsafe { take_leaf(self.root, page_va, old_phys) };
        // Even without a leaf another CPU may still have a translation from
        // before whatever removed it. Invalidate this logical address space's
        // lifetime PCID on every resident CPU; on aarch64 `take_leaf`'s TLBI,
        // or that of the earlier removal, was a hardware broadcast.
        #[cfg(target_arch = "x86_64")]
        self.flush_range_all_cpus(page_va, 1);
        // SAFETY: both frames are live, distinct 4 KiB direct-map ranges, and
        // no CPU can reach `old_phys` through `page_va` any more.
        unsafe {
            core::ptr::copy_nonoverlapping(
                old_phys.kernel_ptr::<u8>(),
                new_phys.kernel_mut_ptr::<u8>(),
                crate::frame::PAGE_SIZE as usize,
            );
        }
        if let Some(leaf) = leaf {
            let marks = region.marks_at(page_idx);
            // SAFETY: as above; the leaf slot is empty, the root is live, and
            // both frames have the same contents.
            let mapped =
                unsafe { put_leaf(self.root, page_va, region.perms, new_phys, marks, leaf) };
            if mapped.is_err() {
                // Best-effort rollback: restore the original mapping so the
                // page stays valid at `old_phys` (which the caller then keeps +
                // frees the unused `new_phys`).
                // SAFETY: same root/page/backing invariants as above.
                let _ =
                    unsafe { put_leaf(self.root, page_va, region.perms, old_phys, marks, leaf) };
                return Err(());
            }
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
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn relocate_frame_at(
        &self,
        vaddr: VirtAddr,
        expected_src: PhysAddr,
    ) -> Result<PhysAddr, AddressSpaceError> {
        // SAFETY: forwarded to the caller's live-root / direct-map contract.
        unsafe { self.relocate_page_inner(vaddr, Some(expected_src), None) }
    }

    #[cfg(target_arch = "x86_64")]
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
        if crate::frame::is_zero_page(old_phys) {
            return Err(AddressSpaceError::ZeroPage);
        }
        // A file's page is its owner's to move, as a shared mapping's is.
        if private_file_page(region.perms, old_phys) {
            return Err(AddressSpaceError::SharedMapping);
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
        // A COW-shared frame has other owners; relocating it here would leave
        // their PTEs pointing at the freed source. Refuse — multi-owner
        // migration (rmap-walk every owner) is a follow-up.
        let Some(cached) = crate::swap::cache_refs(old_phys) else {
            return Err(AddressSpaceError::Pinned);
        };
        if crate::frame::cow::count(old_phys) > 1 + cached {
            return Err(AddressSpaceError::NotImplemented);
        }
        let region = regions
            .containing_backing_mut(v)
            .ok_or(AddressSpaceError::Unmapped)?;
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
        // The destination takes over the source's memory-cgroup charge
        // (Linux `mem_cgroup_migrate`); the source's final free then
        // uncharges nothing, and a failed move frees the destination with it.
        crate::frame::transfer_frame_memcg(old_phys, new_phys);
        // SAFETY: live root; page_va maps old_phys; new_phys is a live frame.
        if unsafe { self.relocate_leaf(region, page_idx, old_phys, new_phys) }.is_err() {
            // Free only a frame WE allocated; a caller-provided `dst` is left for
            // the caller to release.
            if let Some(frame) = new_frame {
                crate::frame::free_frame(frame);
            }
            return Err(AddressSpaceError::NotImplemented);
        }
        region.phys[page_idx] = new_phys;
        // The swap cache has the page too: the new frame takes its place there.
        crate::swap::replace_cached_page(old_phys, new_phys);
        drop(regions);

        // Move the reverse mapping to the live frame, then release the source:
        // `relocate_leaf` already invalidated every CPU's translation of
        // `page_va` before it copied, so nothing can reach `old_phys` now.
        crate::rmap::remove(old_phys, self.root, page_va);
        crate::rmap::add(new_phys, self.root, page_va);
        crate::frame::free_frame(crate::frame::PhysFrame::new(old_phys));
        Ok(new_phys)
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
                region.frame_at(v).map(|frame| frame.node())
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
        unsafe { self.migrate_page_to_node(vaddr, target, true) }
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
        // `move_pages` of a page not faulted in: nothing to move.
        let Some(old) = huge[region_idx].frames[frame_idx] else {
            return Some(Err(AddressSpaceError::Unmapped));
        };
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
        huge[region_idx].frames[frame_idx] = Some(new);
        drop(huge);

        crate::hugepage::free_hugepage(old);
        crate::frame::account_numa_allocation(target_node, target_node, bytes >> 12);
        Some(Ok(old_node))
    }

    /// Migrate all resident private pages whose current node is in
    /// `old_nodes` onto `new_nodes`, distributing pages round-robin across
    /// the destination mask. Returns the number of pages that could not be
    /// moved, matching `migrate_pages(2)`'s success return convention. Without
    /// `move_all` a page shared since fork stays where it is, which is not
    /// counted as a failure (`migrate_folio_add`).
    ///
    /// # Safety
    /// Same address-space and direct-map prerequisites as
    /// [`Self::migrate_page_to_node`].
    pub unsafe fn migrate_pages_between(
        &self,
        old_nodes: u64,
        new_nodes: u64,
        move_all: bool,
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
        let mut candidates: Vec<(VirtAddr, usize)> = {
            let regions = self.regions.lock();
            let mut out = Vec::new();
            for region in regions.iter() {
                if region.perms.contains(RegionPerms::SHARED) {
                    continue;
                }
                for (idx, phys) in region.phys.indexed() {
                    if phys.raw() == 0 || crate::frame::is_zero_page(*phys) {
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
                for (idx, frame) in region.present() {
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
            let moved = unsafe {
                self.migrate_page_to_node(va, destinations[idx % destinations.len()], move_all)
            };
            if !matches!(moved, Ok(_) | Err(AddressSpaceError::CowShared)) {
                failed += pages;
            }
        }
        Ok(failed)
    }

    /// Check or migrate resident pages in `[start, start + len)` so their
    /// backing lies in `target_nodes`.
    ///
    /// When `do_move` is false this is a placement audit and the return value
    /// is the number of resident pages outside the mask. When true, pages are
    /// migrated round-robin across the target nodes and the return value is
    /// the number that remain misplaced, not counting pages that others map
    /// too, which stay without `move_all` (`migrate_folio_add`). A hole in the
    /// requested virtual range returns [`AddressSpaceError::Unmapped`].
    ///
    /// Private pages move here. A page of a shared mapping belongs to its
    /// owner, whose record and every other mapping of it change with it, so
    /// `move_shared(va, node)` moves it (Linux migrates shmem folios through
    /// their mapping the same way). It is called with no lock of this address
    /// space held and answers [`AddressSpaceError::CowShared`] for a page it
    /// leaves because others map it.
    ///
    /// A device mapping (`VM_PFNMAP`) has no page to check or move: Linux
    /// skips it for a move (`vma_migratable`) and finds no folio in it for
    /// `MPOL_MF_STRICT` (`vm_normal_folio`), so it never counts, though it
    /// covers its part of the range.
    ///
    /// # Safety
    /// Same address-space and direct-map prerequisites as
    /// [`Self::migrate_page_to_node`].
    pub unsafe fn conform_range_to_nodes(
        &self,
        start: VirtAddr,
        len: u64,
        target_nodes: u64,
        do_move: bool,
        move_all: bool,
        move_shared: &mut dyn FnMut(VirtAddr, usize) -> Result<(), AddressSpaceError>,
    ) -> Result<usize, AddressSpaceError> {
        if len == 0 || target_nodes == 0 {
            return Err(AddressSpaceError::InvalidNode);
        }
        let begin = start.as_u64();
        let end = begin
            .checked_add(len)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let destinations: Vec<usize> = (0..crate::frame::MAX_NUMA_NODES)
            .filter(|node| (target_nodes >> node) & 1 != 0)
            .collect();
        if destinations.is_empty() {
            return Err(AddressSpaceError::InvalidNode);
        }

        let (mut candidates, shared_pages, mut coverage) = {
            let regions = self.regions.lock();
            let coverage: Vec<(u64, u64)> = regions
                .iter()
                .filter_map(|region| {
                    let lo = region.base.as_u64().max(begin);
                    let hi = region.base.as_u64().saturating_add(region.len).min(end);
                    (lo < hi).then_some((lo, hi))
                })
                .collect();
            let mut pages = Vec::new();
            let mut shared = Vec::new();
            for region in regions.iter() {
                let rbase = region.base.as_u64();
                let rlimit = rbase.saturating_add(region.len);
                let lo = begin.max(rbase);
                let hi = end.min(rlimit);
                if lo >= hi {
                    continue;
                }
                // `vma_migratable`, and `vm_normal_folio` NULL for `VM_PFNMAP`.
                if is_device_mapping(region.perms) {
                    continue;
                }
                let first = ((lo - rbase) >> 12) as usize;
                let last = ((hi - rbase + 4095) >> 12) as usize;
                for (idx, &phys) in region.phys.indexed_range(first, last) {
                    // `vm_normal_folio`: the zero page and a device's frame
                    // are passed over.
                    if phys.raw() == 0
                        || crate::frame::is_zero_page(phys)
                        || is_device_page(region.perms, phys)
                    {
                        continue;
                    }
                    // SAFETY: narf-frame supplies the topology hook.
                    let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
                    if (target_nodes >> node) & 1 != 0 {
                        continue;
                    }
                    let va = VirtAddr::new(rbase + (idx as u64) * 4096);
                    if region.perms.contains(RegionPerms::SHARED) {
                        shared.push(va);
                    } else {
                        pages.push((va, 1));
                    }
                }
            }
            (pages, shared, coverage)
        };
        let mut shared_misplaced = 0usize;
        let huge_coverage = {
            let huge = self.huge_regions.lock();
            let mut coverage = Vec::new();
            for region in huge.iter() {
                let rbase = region.base.as_u64();
                let rlimit = rbase.saturating_add(region.len);
                let lo = begin.max(rbase);
                let hi = end.min(rlimit);
                if lo >= hi {
                    continue;
                }
                coverage.push((lo, hi));
                let page_size = match region.size {
                    crate::hugepage::HugeSize::M2 => crate::hugepage::HUGEPAGE_2M_BYTES,
                    crate::hugepage::HugeSize::G1 => crate::hugepage::HUGEPAGE_1G_BYTES,
                };
                let first = ((lo - rbase) / page_size) as usize;
                let last = (hi - rbase).div_ceil(page_size) as usize;
                for idx in first..last.min(region.frames.len()) {
                    let Some(frame) = region.frames[idx] else {
                        continue;
                    };
                    if (target_nodes >> frame.node()) & 1 != 0 {
                        continue;
                    }
                    let covered_lo = lo.max(rbase + idx as u64 * page_size);
                    let covered_hi = hi.min(rbase + (idx as u64 + 1) * page_size);
                    let pages = ((covered_hi - covered_lo + 4095) >> 12) as usize;
                    if region.perms.contains(RegionPerms::SHARED) {
                        shared_misplaced += pages;
                    } else {
                        candidates.push((VirtAddr::new(rbase + idx as u64 * page_size), pages));
                    }
                }
            }
            coverage
        };

        coverage.extend(huge_coverage);
        coverage.sort_by_key(|&(lo, _)| lo);
        let mut cursor = begin;
        for &(lo, hi) in &coverage {
            if lo > cursor {
                return Err(AddressSpaceError::Unmapped);
            }
            cursor = cursor.max(hi);
        }
        if cursor < end {
            return Err(AddressSpaceError::Unmapped);
        }

        if !do_move {
            return Ok(candidates.iter().map(|(_, pages)| *pages).sum::<usize>()
                + shared_pages.len()
                + shared_misplaced);
        }
        let mut failed = shared_misplaced;
        let mut turn = 0usize;
        for (va, pages) in candidates {
            // SAFETY: each VA came from this AS's locked backing snapshot and
            // migrate_page_to_node revalidates it under the same region lock.
            let moved = unsafe {
                self.migrate_page_to_node(va, destinations[turn % destinations.len()], move_all)
            };
            turn += 1;
            if !matches!(moved, Ok(_) | Err(AddressSpaceError::CowShared)) {
                failed += pages;
            }
        }
        for va in shared_pages {
            let moved = move_shared(va, destinations[turn % destinations.len()]);
            turn += 1;
            if !matches!(moved, Ok(()) | Err(AddressSpaceError::CowShared)) {
                failed += 1;
            }
        }
        Ok(failed)
    }

    /// Make the leaf of the page at `vaddr` what its region says for it now,
    /// for `access` to it: the end of Linux `wp_page_reuse`, `wp_page_copy`
    /// and `do_numa_page`. [`Self::resolve_write_fault`] calls it after
    /// [`Self::cow_split_on_write`] found the store legitimate, when the leaf
    /// is still read-only or has made way for the copy.
    ///
    /// A leaf that maps the page already is changed in place and keeps its
    /// accessed and dirty state. If it only gains rights, no other CPU is
    /// interrupted: one that still has the old translation takes a fault of
    /// its own, which ends here too (`flush_tlb_fix_spurious_fault`). A leaf
    /// of another frame is removed, and gone from every CPU, before the new
    /// one is stored.
    ///
    /// # Safety
    /// - `self.root` must be a valid user root (per `new_for_user`).
    /// - The caller must serialise this against any concurrent
    ///   mutation of the same region.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn remap_page(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
    ) -> Result<(), AddressSpaceError> {
        use crate::paging::{map_4kb, update_4kb_range_existing, LeafUpdate, MapError};
        if self.root.as_u64() == 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let page_va = VirtAddr::new(vaddr.as_u64() & !0xFFF);
        let g = self.regions.lock();
        let v = page_va.as_u64();
        // Never reinstall a leaf over a guard marker.
        if g.guard_pages.contains(&v) {
            return Err(AddressSpaceError::GuardPage);
        }
        // Nor over a swap entry: map_4kb overwrites any non-present leaf, so
        // this would drop the page's slot. The swap fault path owns those
        // pages; a NUMA hint fault that lands here falls back to it.
        if g.swap_pages.contains(&v) {
            return Err(AddressSpaceError::NotImplemented);
        }
        let region = g.containing(v).ok_or(AddressSpaceError::Unmapped)?;
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        let phys = region.backing_at(page_idx);
        // Without a frame, without a right to it, or with its device gone the
        // page has no leaf, and gets one only by a fault that may give it.
        // phys 0 is the lazy/unbacked sentinel, never a frame to install: a
        // stale NUMA hint consumed after munmap+mmap of a lazy page at the
        // same VA reached here and mapped frame 0 user-accessible.
        if phys.raw() == 0
            || region.perms.prot_only().0 == 0
            || region.perms.contains(RegionPerms::SHARED) && device_revoke::is_revoked(phys)
        {
            return Err(AddressSpaceError::Unmapped);
        }

        let (flags, marks) = leaf_for_access(region.perms, phys, region.marks_at(page_idx), access);
        let mut found = None;
        // SAFETY: the live root, whose region lock is held, and a page of
        // `region`. Its leaf gets the rights that `region` has for `phys` now,
        // and one that maps another frame gets none.
        unsafe {
            update_4kb_range_existing(
                self.root,
                page_va,
                1,
                false,
                |_, mapped, old| {
                    found = Some((mapped, old));
                    if mapped == phys {
                        LeafUpdate::Flags(flags.with_state_of(old))
                    } else {
                        LeafUpdate::Remove
                    }
                },
                |_, _, _| {},
            )
        }
        .map_err(|_| AddressSpaceError::NotImplemented)?;
        region.phys.add_marks(page_idx, marks);
        match found {
            Some((mapped, old)) if mapped == phys => {
                if old.writable() && !flags.writable() {
                    self.retire_page_everywhere(page_va);
                } else {
                    Self::retire_page_here(page_va);
                }
                return Ok(());
            }
            Some(_) => self.retire_page_everywhere(page_va),
            None => Self::retire_page_here(page_va),
        }
        // SAFETY: as above; no leaf is there now, and `phys` is the frame this
        // address space owns for the page.
        match unsafe { map_4kb(self.root, page_va, phys, flags) } {
            Ok(()) | Err(MapError::AlreadyMapped) => Ok(()),
            Err(_) => Err(AddressSpaceError::NotImplemented),
        }
    }

    /// Resolve a store that a present leaf did not allow: Linux `do_wp_page`.
    /// `true`: run it again. `false`: the mapping or its driver does not allow
    /// it either, or there is no memory for a copy ([`Self::write_fault`]).
    ///
    /// # Safety
    /// As [`Self::cow_split_on_write`] and [`Self::remap_page`].
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn resolve_write_fault(&self, vaddr: VirtAddr) -> bool {
        // SAFETY: forwarded.
        unsafe { self.write_fault(vaddr) == WriteFault::Retry }
    }

    /// [`Self::resolve_write_fault`], saying why a store is not resolved: a
    /// [`RegionPerms::PFN_MKWRITE`] mapping's driver hears of the first store
    /// to a page before its leaf lets one through (`wp_pfn_shared`), and its
    /// refusal is [`WriteFault::Bus`]. Both trap handlers call this.
    ///
    /// # Safety
    /// As [`Self::cow_split_on_write`] and [`Self::remap_page`].
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn write_fault(&self, vaddr: VirtAddr) -> WriteFault {
        if !self.pfn_mkwrite(vaddr) {
            return WriteFault::Bus;
        }
        // SAFETY: forwarded.
        if unsafe { self.cow_split_on_write(vaddr) }.is_err() {
            return WriteFault::Refused;
        }
        // SAFETY: forwarded.
        if unsafe { self.remap_page(vaddr, PageAccess::Write) }.is_ok() {
            return WriteFault::Retry;
        }
        // The page went away after the fault, to swap or for good (Linux:
        // "!pte_same", return 0). The next one finds no leaf and brings it
        // back.
        let v = vaddr.as_u64() & !0xFFF;
        let regions = self.regions.lock();
        let gone = regions.containing(v).is_some_and(|region| {
            let index = ((v - region.base.as_u64()) >> 12) as usize;
            region.perms.contains(RegionPerms::WRITE)
                && (!region.has_backing(index) || regions.swap_pages.contains(&v))
        });
        if gone {
            WriteFault::Retry
        } else {
            WriteFault::Refused
        }
    }

    /// `wp_pfn_shared`: the first store to a page of a writable
    /// [`RegionPerms::PFN_MKWRITE`] mapping is put to its driver, with no lock
    /// of this address space held. `false`: the driver refused it. Once it
    /// agrees the page is dirty, if the region still maps the frame it asked
    /// about (`finish_mkwrite_fault`'s `pte_same`), so its leaf may let stores
    /// through; any other page is left to the rest of the fault.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn pfn_mkwrite(&self, vaddr: VirtAddr) -> bool {
        let v = vaddr.as_u64() & !0xFFF;
        let asked = {
            let regions = self.regions.lock();
            let Some(region) = regions.containing(v) else {
                return true;
            };
            let index = ((v - region.base.as_u64()) >> 12) as usize;
            if !region.perms.contains(RegionPerms::WRITE)
                || !awaits_pfn_mkwrite(region.perms, region.phys.marks(index))
            {
                return true;
            }
            region.backing_at(index)
        };
        if asked.raw() == 0 {
            return true;
        }
        if !pfn_mkwrite_allowed(self.identity(), v) {
            return false;
        }
        let regions = self.regions.lock();
        if let Some(region) = regions.containing(v) {
            let index = ((v - region.base.as_u64()) >> 12) as usize;
            if region.perms.contains(RegionPerms::PFN_MKWRITE) && region.backing_at(index) == asked
            {
                region.phys.add_marks(index, PageMarks::DIRTY);
            }
        }
        true
    }

    /// Resolve an access flag fault, or the write permission fault of the first
    /// store to a clean page: Linux `handle_pte_fault` for a present pte. Needs
    /// no region lock ([`set_access_flags_4kb`]).
    ///
    /// [`set_access_flags_4kb`]: crate::aarch64::paging::set_access_flags_4kb
    #[cfg(target_arch = "aarch64")]
    pub fn record_access(
        &self,
        vaddr: VirtAddr,
        write: bool,
    ) -> crate::aarch64::paging::AccessFault {
        if self.root.as_u64() == 0 {
            return crate::aarch64::paging::AccessFault::Unmapped;
        }
        // SAFETY: `self` keeps its root alive.
        unsafe { crate::aarch64::paging::set_access_flags_4kb(self.root, vaddr, write) }
    }

    /// Remove the leaf of one page and every CPU's translation of it, for a
    /// page that has another frame now (`ptep_clear_flush`). The caller holds
    /// the region lock.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn remove_page_leaf(&self, page: VirtAddr) {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        if self.root.raw() == 0 {
            return;
        }
        // SAFETY: the live root of this address space, under its region lock;
        // removing a leaf takes rights away.
        let removed = unsafe {
            update_4kb_range_existing(
                self.root,
                page,
                1,
                false,
                |_, _, _| LeafUpdate::Remove,
                |_, _, _| {},
            )
        };
        if removed != Ok(0) {
            self.retire_page_everywhere(page);
        }
    }

    /// Retire this CPU's translation of one page, whose leaf is changed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[inline]
    fn retire_page_here(page: VirtAddr) {
        // SAFETY: dropping a translation is always correct, and the leaf that
        // the next walk finds is stored.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            crate::x86_64::paging::invlpg(page)
        };
        // SAFETY: as above.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            crate::aarch64::paging::tlb_invalidate_va_all_asids_local(page)
        };
    }

    /// Retire every CPU's translation of one page, whose leaf is changed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn retire_page_everywhere(&self, page: VirtAddr) {
        #[cfg(target_arch = "x86_64")]
        {
            Self::retire_page_here(page);
            self.flush_region_broadcast(page, 1);
        }
        // SAFETY: dropping a translation is always correct, and the leaf that
        // the next walk finds is stored.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            crate::aarch64::paging::tlb_invalidate_va_all_asids_inner_shareable(page)
        };
    }

    /// Make the page at `vaddr` clean and read-only, if it still maps
    /// `expected` in a `SHARED | EXTERNAL_REFS` region and the owner of the
    /// frame does not say that it was written again: Linux
    /// `page_vma_mkclean_one`. Returns whether the region maps `expected`.
    ///
    /// The owner calls it for every mapper before it writes the page back,
    /// after it has changed its answer to `write_enabled` (see
    /// `install_shared_page_write_hooks`). Every CPU's old translation is gone
    /// when this returns, so a store after that faults and is recorded.
    ///
    /// # Safety
    /// As [`Self::remap_page`]; `self.root` is this address space's live
    /// root. The region lock taken here resolves the page, so a region
    /// unmapped or replaced concurrently is skipped.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn refresh_shared_page(
        &self,
        vaddr: VirtAddr,
        expected: PhysAddr,
    ) -> Result<bool, AddressSpaceError> {
        use crate::paging::{update_4kb_range_existing, LeafUpdate};
        let v = vaddr.as_u64() & !0xFFF;
        let regions = self.regions.lock();
        let Some(region) = regions.containing(v) else {
            return Ok(false);
        };
        let page_idx = ((v - region.base.as_u64()) >> 12) as usize;
        if !is_external_shared(region.perms)
            || expected.raw() == 0
            || region.backing_at(page_idx) != expected
        {
            return Ok(false);
        }
        // Written since: the owner knows, and the leaf may stay.
        if shared_page_write_enabled(expected) || self.root.raw() == 0 {
            return Ok(true);
        }
        region.phys.remove_marks(page_idx, PageMarks::DIRTY);
        let page = VirtAddr::new(v);
        // SAFETY: the live root, whose region lock is held, and a page of
        // `region`; the change only takes a right away.
        let changed = unsafe {
            update_4kb_range_existing(
                self.root,
                page,
                1,
                false,
                |_, mapped, old| {
                    if mapped == expected {
                        LeafUpdate::Flags(old.write_protected().clean())
                    } else {
                        LeafUpdate::Keep
                    }
                },
                |_, _, _| {},
            )
        }
        .map_err(|_| AddressSpaceError::NotImplemented)?;
        if changed != 0 {
            self.retire_page_everywhere(page);
        }
        Ok(true)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub unsafe fn remap_page(
        &self,
        _vaddr: VirtAddr,
        _access: PageAccess,
    ) -> Result<(), AddressSpaceError> {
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
    /// The page counts as written from here on, so the store it is for faults
    /// no more, not even to record that (Linux `fixup_user_fault` with
    /// `FAULT_FLAG_WRITE`).
    ///
    /// # Safety
    /// Same identity-map / active-frame contract as [`Self::cow_split_on_write`]
    /// and [`Self::remap_page`]: the low-4-GiB identity map must be live and the
    /// frame allocator + COW refcount table initialised.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub unsafe fn user_page_writable_or_resolve(&self, vaddr: VirtAddr) -> bool {
        let v = vaddr.as_u64() & !0xFFF;
        {
            let regions = self.regions.lock();
            let Some(region) = regions.containing(v) else {
                // Unmapped: nothing to write to.
                return false;
            };
            if !region.perms.contains(RegionPerms::WRITE) {
                // Genuinely read-only mapping — not writable, not recoverable.
                return false;
            }
            // Not resident, or on its way out: the store faults it in, as a
            // store of the user would.
            let index = ((v - region.base.as_u64()) >> 12) as usize;
            if region.backing_at(index).raw() == 0 || regions.swap_pages.contains(&v) {
                return true;
            }
            if self.root.raw() == 0 {
                return !region.perms.contains(RegionPerms::COW);
            }
            // SAFETY: the live root, whose region lock keeps its tables.
            let leaf = unsafe { crate::paging::leaf_flags_at(self.root, VirtAddr::new(v)) };
            if leaf.is_some_and(|(flags, _)| flags.writable() && flags.dirty()) {
                return true;
            }
        }
        // Read-only for now (a page shared by fork, a clean page of a shared
        // file, one that clear_refs wants to see written) or clean. Take the
        // way of a write fault.
        // SAFETY: forwarded.
        unsafe { self.resolve_write_fault(vaddr) }
    }

    /// Find the region covering `vaddr`, if any. Returns a copy
    /// since the region table lives behind an interior lock.
    pub fn lookup(&self, vaddr: VirtAddr) -> Option<Region> {
        let a = vaddr.as_u64();
        self.regions
            .lock()
            .iter()
            .find(|r| a >= r.base.as_u64() && a < r.base.as_u64() + r.len)
            .cloned()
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
    /// for a SHARED page is stable for as long as any VMA maps it.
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
        let size = region.page_size();
        let phys = region
            .frame_at(address)
            .map(|frame| PhysAddr::new(frame.phys() + ((offset % size) & !4095)));
        Some((region.perms, phys.unwrap_or(PhysAddr::new(0))))
    }

    /// Retain the RAM page covering `vaddr` (`pin_user_pages`) while its
    /// authoritative mapping lock still excludes unmap, replacement, COW and
    /// reclaim. A page that is not there is faulted in. Device/PFN and other
    /// special mappings cannot become pipe-owned RAM.
    ///
    /// `access` is what the holder may do through the pin. If it may write, the
    /// mapping has to allow that, and the page counts as written from now on,
    /// since no leaf will say so (Linux `follow_page_pte` with
    /// `FOLL_WRITE | FOLL_TOUCH`).
    ///
    /// The access is the running thread's, whose address space this is, so its
    /// protection keys have to permit it (`check_vma_flags`:
    /// `arch_vma_access_permitted`). See [`Self::pin_user_page_remote`].
    ///
    /// A pin to read a private page that a fork child maps too first gives this
    /// process its own copy (`gup_must_unshare`, `FAULT_FLAG_UNSHARE`), so that
    /// what the holder reads is what this process writes from then on.
    pub fn pin_user_page(&self, vaddr: VirtAddr, access: PageAccess) -> Option<UserPagePin> {
        self.pin_page(vaddr, access, false, true)
    }

    /// [`Self::pin_user_page`] as `get_user_pages` does it (`FOLL_GET`): a
    /// reference for a short while, as `iov_iter_get_pages2` takes for a pipe.
    /// A page shared with a fork child stays shared.
    pub fn get_user_page(&self, vaddr: VirtAddr, access: PageAccess) -> Option<UserPagePin> {
        self.pin_page(vaddr, access, false, false)
    }

    /// [`Self::pin_user_page`] with `FOLL_REMOTE`: for somebody else than a
    /// thread of this address space, or for a device that mirrors it
    /// (`hmm_range_fault` with `FAULT_FLAG_REMOTE`). Protection keys are a
    /// thread's rights to its own memory, and say nothing about this access.
    pub fn pin_user_page_remote(&self, vaddr: VirtAddr, access: PageAccess) -> Option<UserPagePin> {
        self.pin_page(vaddr, access, true, true)
    }

    /// `__get_user_pages` for one page; `pin` is `FOLL_PIN`.
    fn pin_page(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        remote: bool,
        pin: bool,
    ) -> Option<UserPagePin> {
        loop {
            // `faultin_page`, and look again: whatever took the page (reclaim)
            // or the write access to it away (fork, clear_refs, writeback) can
            // do so again until the page is pinned.
            match self.try_pin_user_page(vaddr, access, remote, pin) {
                Ok(pin) => return Some(pin),
                Err(PinRefusal::Unpinnable) => return None,
                Err(_) if self.root.raw() == 0 => return None,
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Err(PinRefusal::Absent) => {
                    let page = VirtAddr::new(vaddr.raw() & !0xFFF);
                    // SAFETY: `self` keeps its root alive, and whoever has user
                    // pages to pin has the frame allocator and its counts up.
                    unsafe { self.demand_page_in(page, access, false, 0, ZeroPage::ForLoads) }
                        .ok()?;
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Err(PinRefusal::WriteProtected) => {
                    // SAFETY: as above.
                    if !unsafe { self.user_page_writable_or_resolve(vaddr) } {
                        return None;
                    }
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Err(PinRefusal::Shared) => {
                    let page = VirtAddr::new(vaddr.raw() & !0xFFF);
                    // `FAULT_FLAG_UNSHARE`: a copy that keeps the leaf's rights
                    // and the page's state, as `wp_page_copy` makes it for an
                    // unshare. SAFETY: as above.
                    unsafe { self.cow_split_mode(page, true) }.ok()?;
                }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                Err(_) => return None,
            }
        }
    }

    /// Pin the page as it is now: not to write if its leaf does not let a store
    /// through (`can_follow_write_pte`). The page is shared with a child then,
    /// or someone waits for the next store to it.
    fn try_pin_user_page(
        &self,
        vaddr: VirtAddr,
        access: PageAccess,
        remote: bool,
        pin: bool,
    ) -> Result<UserPagePin, PinRefusal> {
        let permitted = |perms: RegionPerms| {
            perms.contains(RegionPerms::READ)
                && (access != PageAccess::Write || perms.contains(RegionPerms::WRITE))
                && (remote || access.permitted(perms))
        };
        // A shared-page migration locks all transaction shards. Exclude pin
        // acquisition until its complete cross-address-space move commits.
        let _shared = lock_address_space_shared_mapping_transaction(self.identity());
        let address = vaddr.raw();
        let regions = self.regions.lock();
        if let Some(region) = regions.containing(address) {
            if !permitted(region.perms)
                || (region.perms.contains(RegionPerms::LOCK_EXEMPT)
                    && !region.perms.contains(RegionPerms::PINNABLE_RAM))
            {
                return Err(PinRefusal::Unpinnable);
            }
            // GUP fails on a guard marker (no present PTE, and the fault it
            // would take is VM_FAULT_SIGSEGV).
            if regions.guard_pages.contains(&(address & !0xFFF)) {
                return Err(PinRefusal::Unpinnable);
            }
            let index = ((address - region.base.raw()) / 4096) as usize;
            let phys = region.backing_at(index);
            if phys.raw() == 0 {
                return Err(PinRefusal::Absent);
            }
            // `gup_must_unshare`: `FOLL_PIN` without `FOLL_WRITE` on an
            // anonymous page that is not exclusive. A file's page is no
            // anonymous one, and a pin that is not `FOLL_LONGTERM` leaves it.
            if pin
                && !access.stores(region.perms)
                && !region.perms.contains(RegionPerms::SHARED)
                && !private_file_page(region.perms, phys)
                && !anon_exclusive(phys)
            {
                return Err(PinRefusal::Shared);
            }
            // A page that swap is about to take has no leaf, and was nobody
            // else's (`swap_out_private_batch`).
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if access.stores(region.perms)
                && self.root.raw() != 0
                && !regions.swap_pages.contains(&(address & !0xFFF))
            {
                let page = VirtAddr::new(address & !0xFFF);
                // SAFETY: the live root, whose region lock keeps its tables.
                let leaf = unsafe { crate::paging::leaf_flags_at(self.root, page) };
                if !leaf.is_some_and(|(flags, _)| flags.writable()) {
                    return Err(PinRefusal::WriteProtected);
                }
            }
            // This also keeps a page that MADV_FREE gave up: discard skips a
            // pinned page, and later a written one.
            if access.stores(region.perms) {
                region.phys.add_marks(index, PageMarks::WRITTEN);
            }
            // Shared-memory/file owners also retire RAM via free_frame. Hold
            // the physical allocation itself, independent of their mapping
            // registries (which may disappear after close + munmap).
            crate::frame::cow::pin_ref(phys);
            return Ok(UserPagePin {
                phys,
                owner: UserPageOwner::Base,
            });
        }
        drop(regions);
        let huge = self.huge_regions.lock();
        let region = huge.iter().find(|region| {
            address >= region.base.raw() && address - region.base.raw() < region.len
        });
        let region = region.ok_or(PinRefusal::Unpinnable)?;
        if !permitted(region.perms) || region.perms.contains(RegionPerms::LOCK_EXEMPT) {
            return Err(PinRefusal::Unpinnable);
        }
        let offset = address - region.base.raw();
        // Not faulted in yet: the caller faults it in and asks again.
        let frame = region.frame_at(address).ok_or(PinRefusal::Absent)?;
        let size = frame.size_bytes();
        crate::hugepage::retain_hugepage(frame);
        Ok(UserPagePin {
            phys: PhysAddr::new(frame.phys() + ((offset % size) & !4095)),
            owner: UserPageOwner::Huge(frame),
        })
    }

    /// Make this address-space the active one. On x86_64, a nonzero lifetime
    /// PCID uses CR3.NOFLUSH; on aarch64 the lifetime ASID is encoded in TTBR0.
    /// Tag-0 exhaustion and unsupported-hardware fallbacks flush on root
    /// changes.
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
            // A lifetime-scoped nonzero ASID keeps this address space's cached
            // translations across switches. Pool exhaustion falls back to
            // ASID 0 and the local full-invalidation path.
            // SAFETY: `new_for_user` created `self.root` as a live L0 table;
            // TTBR1 carries the executing kernel across this low-half switch.
            // SAFETY: Valid memory or trusted environment
            unsafe {
                crate::aarch64::paging::write_ttbr0_el1_asid(self.root, self.context_tag.tag);
            }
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

impl AddressSpace {
    /// Teardown of the swap entries a dropped address space still owns.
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
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[cold]
    #[inline(never)]
    fn drop_swap_entries(&self, regions: &mut RegionTable) {
        const SWAP_TEARDOWN_BATCH: usize = 64;
        const _: () = assert!(SWAP_TEARDOWN_BATCH <= crate::swap::SWAP_BATCH_PAGES_MAX);
        let mut pages = [VirtAddr::new(0); SWAP_TEARDOWN_BATCH];
        let mut entries = [crate::swap::SwapPte::ZERO; SWAP_TEARDOWN_BATCH];
        while !regions.swap_pages.is_empty() {
            let mut count = 0usize;
            for &va in regions.swap_pages.iter().rev().take(SWAP_TEARDOWN_BATCH) {
                pages[count] = VirtAddr::new(va);
                count += 1;
            }
            // SAFETY: Drop has exclusive ownership of this live root; the
            // swap entries stay until they are taken here.
            unsafe {
                crate::swap::take_swap_entries_into(
                    self.root,
                    &pages[..count],
                    &mut entries[..count],
                )
            }
            .expect("a swapped page lost its swap entry before drop");
            for page in &pages[..count] {
                regions.swap_pages.remove(&page.as_u64());
            }
            crate::swap::swap_put_entries(&mut entries[..count]);
        }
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
    /// root. Reaching Drop therefore proves every CPU has switched away. A
    /// nonzero lifetime PCID/ASID is invalidated below before backing or the
    /// allocator slot can be reused; tag-0 switches flush on root changes.
    /// Kernel-half PML4 entries on x86_64 are never reclaimed.
    fn drop(&mut self) {
        // Retire interval notifiers before any frame is released (Linux
        // mmu_notifier_release). Idempotent after reclaim_unshared_on_exit.
        self.notify_release();
        // Release any deferred-flush quarantine first: its regions own data
        // frames (and detached page tables) that the region-table walk below
        // will never see — without this drain they would leak at every
        // process exit. The lifetime-tag retirement below already provides
        // the final invalidation ordering the quarantine's own drain also
        // performs.
        self.flush_deferred();
        // Nonzero process tags preserve translations across context switches.
        // Last-Arc ownership proves the root is inactive; retire the complete
        // lifetime tag BEFORE any data or table frame can be reused. Releasing
        // the allocator bit here also prevents a second call at the end.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            crate::asid_alloc::release_process_context(self.context_tag);
            self.context_tag = crate::asid_alloc::DomainTag::RESERVED;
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
                for (i, _) in region.present() {
                    let va = VirtAddr::new(region.base.as_u64() + i as u64 * page_size);
                    let _ = self.unmap_huge_leaf(va, region.size);
                }
                region.release();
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
            let regions = core::mem::replace(&mut *self.regions.lock(), placeholder);
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            let mut regions = regions;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if !regions.swap_pages.is_empty() {
                self.drop_swap_entries(&mut regions);
            }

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
                let mut retire_leaf = |mapped_phys: PhysAddr, va: VirtAddr, dirty: bool| {
                    let authoritative = regions.containing(va.as_u64()).and_then(|region| {
                        let index = ((va.as_u64() - region.base.as_u64()) >> 12) as usize;
                        // `zap_present_folio_ptes`: a written leaf of a page
                        // that is not anonymous leaves the page dirty.
                        if dirty && vma_is_shmem(region.perms) {
                            crate::page_flags::mark_dirty(mapped_phys);
                        }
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

            // Two stable states intentionally retain rmap ownership without a
            // present descriptor: mprotect(PROT_NONE), so mprotect-back can
            // reinstall the same backing, and NUMA hint sampling, so its next
            // access identifies the executing node. Retire those exact owners
            // after the present-leaf walk. All other absent fork leaves were
            // never entered into rmap and need no per-page miss lookup.
            for region in regions.iter() {
                if region.perms.prot_only().0 == 0 {
                    self.remove_region_rmaps(region);
                }
            }
            {
                let hints = self.numa_hints.lock();
                for &raw_va in &hints.pages[..hints.len] {
                    if let Some(region) = regions.containing(raw_va) {
                        if region.perms.prot_only().0 == 0 {
                            continue;
                        }
                        let index = ((raw_va - region.base.as_u64()) >> 12) as usize;
                        if let Some(phys) = region.phys.get(index).filter(|phys| phys.raw() != 0) {
                            crate::rmap::remove(*phys, self.root, VirtAddr::new(raw_va));
                        }
                    }
                }
            }
            for r in regions.iter() {
                // Present and intentionally non-present rmap owners have been
                // retired above. Release every authoritative backing owner;
                // lazy absent pages never paid an rmap insertion or removal.
                self.release_region_frames(r);
            }
        }
        // External VMA owners must outlive leaf invalidation and backing
        // release above, but belong to the address space rather than to any
        // particular PID (CLONE_VM may give several processes the same mm).
        // Call with no VMA/shared-owner lock held so dropping a filesystem
        // object cannot invert either transaction order.
        let address_space_id = self
            .address_space_id
            .load(core::sync::atomic::Ordering::Acquire);
        if address_space_id != 0 {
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
                hook(address_space_id);
            }
        }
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
        let pin = space.pin_user_page(base, PageAccess::Read);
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
            unsafe { space.migrate_page_to_node(base, target_node, false) },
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

fn test_file_fault_hook(address_space_id: u64, vaddr: u64) -> Result<u64, FileFaultError> {
    use core::sync::atomic::Ordering;
    let page = TEST_FAULT_PAGE.load(Ordering::Relaxed);
    if page != 0 && vaddr == page {
        TEST_FAULT_CALLS.fetch_add(1, Ordering::Relaxed);
        TEST_FAULT_ADDRESS_SPACE_ID.store(address_space_id, Ordering::Relaxed);
        match TEST_FAULT_ERROR.load(Ordering::Relaxed) {
            1 => return Err(FileFaultError::Bus),
            2 => return Err(FileFaultError::NoMemory),
            _ => {}
        }
        // A truncate landing mid-fill strikes here: after this fault's
        // claim, before its finish sees the frame.
        fire_armed_test_zap();
        let frame = TEST_FAULT_FRAME.load(Ordering::Relaxed);
        // The page goes out with a hold of its owner's, if the test file
        // owns it, as a real file's page does.
        let _ = test_file_adjust(frame, true);
        return Ok(frame);
    }
    if let Some(frame) = test_file_page_at(vaddr) {
        TEST_FAULT_CALLS.fetch_add(1, Ordering::Relaxed);
        return Ok(frame);
    }
    let chained = *FILE_FAULT_HOOK_UNDER_TEST.lock();
    chained.map_or(Err(FileFaultError::NoOwner), |h| h(address_space_id, vaddr))
}

/// The tests' file: the pages it maps at addresses of the test's choosing,
/// each `(address, frame, holds)`, where `holds` counts the mapping holds
/// that are out on the frame. The test file fault hooks hand a page out with
/// one, as `filemap_fault` hands out a folio reference; the shared frame
/// hooks the tests put in front take and give back the rest. Empty when no
/// test has its file armed.
static TEST_FILE: IrqSafeSpinLock<[(u64, u64, u64); 8]> = IrqSafeSpinLock::new([(0, 0, 0); 8]);
/// The shared frame hooks the tests' ones displaced, to which they pass every
/// frame that is not the test file's.
static TEST_DISPLACED_FRAME_HOOKS: IrqSafeSpinLock<Option<SharedFrameHooks>> =
    IrqSafeSpinLock::new(None);

/// A hold on `phys` taken (`up`) or given back, if the test file has it.
fn test_file_adjust(phys: u64, up: bool) -> bool {
    if phys == 0 {
        return false;
    }
    let mut file = TEST_FILE.lock();
    let Some(entry) = file.iter_mut().find(|entry| entry.1 == phys) else {
        return false;
    };
    entry.2 = if up {
        entry.2 + 1
    } else {
        entry
            .2
            .checked_sub(1)
            .expect("a test file page's hold was given back twice")
    };
    true
}

/// The test file's page at `vaddr`, handed out with a hold.
fn test_file_page_at(vaddr: u64) -> Option<u64> {
    let mut file = TEST_FILE.lock();
    let entry = file
        .iter_mut()
        .find(|entry| entry.1 != 0 && entry.0 == vaddr & !0xFFF)?;
    entry.2 += 1;
    Some(entry.1)
}

/// Whether the test file has a page at `vaddr`.
fn test_file_maps(vaddr: u64) -> bool {
    TEST_FILE
        .lock()
        .iter()
        .any(|entry| entry.1 != 0 && entry.0 == vaddr & !0xFFF)
}

fn test_retain_shared_frame(phys: u64) {
    if !test_file_adjust(phys, true) {
        let displaced = *TEST_DISPLACED_FRAME_HOOKS.lock();
        if let Some((retain, _)) = displaced {
            retain(phys);
        }
    }
}

fn test_release_shared_frame(phys: u64) {
    if !test_file_adjust(phys, false) {
        let displaced = *TEST_DISPLACED_FRAME_HOOKS.lock();
        if let Some((_, release)) = displaced {
            release(phys);
        }
    }
}

/// Arm the tests' file with `pages`, each `(address, frame)`, none of them
/// held yet. The test hooks go in front of the installed ones, which they
/// serve for everything else, and stay there, as [`arm_test_file_fault_hook`]
/// leaves its hook: once disarmed they only pass frames on.
fn arm_test_file(pages: &[(u64, PhysAddr)]) {
    assert!(pages.len() <= 8, "the test file has eight pages");
    {
        let mut file = TEST_FILE.lock();
        *file = [(0, 0, 0); 8];
        for (entry, &(vaddr, phys)) in file.iter_mut().zip(pages) {
            *entry = (vaddr, phys.raw(), 0);
        }
    }
    {
        let mut hooks = SHARED_FRAME_HOOKS.lock();
        let ours: SharedFrameHooks = (test_retain_shared_frame, test_release_shared_frame);
        let installed = hooks.is_some_and(|(retain, _)| core::ptr::fn_addr_eq(retain, ours.0));
        if !installed {
            *TEST_DISPLACED_FRAME_HOOKS.lock() = *hooks;
            *hooks = Some(ours);
        }
    }
    arm_test_file_fault_hook();
    arm_test_file_batch_fault_hook();
}

/// The holds out on the test file's page `phys`.
fn test_file_holds(phys: PhysAddr) -> u64 {
    TEST_FILE
        .lock()
        .iter()
        .find(|entry| entry.1 == phys.raw())
        .map_or(0, |entry| entry.2)
}

/// Empty the tests' file; returns whether every hold had come back.
fn disarm_test_file() -> bool {
    let mut file = TEST_FILE.lock();
    let balanced = file.iter().all(|entry| entry.2 == 0);
    *file = [(0, 0, 0); 8];
    balanced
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
                // With a hold, if the test file owns the page.
                let _ = test_file_adjust(*slot, true);
            }
        }
        return;
    }
    if test_file_maps(first_vaddr) {
        TEST_BATCH_CALLS.fetch_add(1, Ordering::Relaxed);
        for (index, slot) in out.iter_mut().enumerate() {
            if let Some(frame) = test_file_page_at(first_vaddr + (index as u64) * 4096) {
                *slot = frame;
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
            user_leaf_flags(
                perms,
                user_page_writable(perms, phys),
                phys,
                PageMarks::YOUNG,
            ),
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
            user_leaf_flags(
                perms,
                user_page_writable(perms, phys),
                phys,
                PageMarks::YOUNG,
            ),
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
    if table.mapped_bytes() != 0x1000 || table.contiguous_stack_bytes_from(base) != 0x1000 {
        return TestResult::Fail("initial VMA accounting is wrong");
    }
    if table.acct.resident_pages != 0 || !consistent(&table) {
        return TestResult::Fail("lazy insert accounted resident pages");
    }

    // Backing-slot publication (the demand-fault shape): the flat counters
    // and the stack chain are untouched; resident accounting is the fault
    // path's job (`finish_demand_page` — exercised at the AddressSpace layer).
    let region = table
        .containing_backing_mut(base)
        .expect("cache test backing region");
    region
        .reserve_backing_slot(0)
        .expect("cache test backing reservation");
    region.store_backing(0, PhysAddr::new(0x4000));
    table.acct.resident_pages += 1; // what finish_demand_page does
    if table.stack_chain_cache.get() != Some((base, 0x1000)) || !consistent(&table) {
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
    if table.mapped_bytes() != 0x2000
        || table.contiguous_stack_bytes_from(base) != 0x2000
        || table.acct.resident_pages != 1
        || !consistent(&table)
    {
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
    if table.mapped_bytes() != 0x3000 || table.contiguous_stack_bytes_from(base) != 0x3000 {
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
    if table.contiguous_stack_bytes_from(base) != 0x2000 {
        return TestResult::Fail("permission mutation retained a stale stack chain");
    }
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
    table.coalesce_anonymous_around(merge_base, &|_| true);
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

    let first = match a.claim_demand_page(base, |_, _, _| Err(AddressSpaceError::NotImplemented)) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("first page did not grant a demand ticket"),
    };
    if a.claim_demand_page(base, |_, _, marks| Ok(marks)) != Ok(DemandPageClaim::InProgress(first))
    {
        return TestResult::Fail("same page admitted two demand owners");
    }
    let second = match a.claim_demand_page(base + 0x1000, |_, _, marks| Ok(marks)) {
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
    let published = a.finish_demand_page(base, first, cancelled_phys, |_, _, marks| Ok(marks));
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
    let first = match a.claim_demand_page(base, |_, _, marks| Ok(marks)) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("failed to claim demand-error page"),
    };
    let rejected_phys = PhysAddr::new(0x31_000);
    if crate::rmap::try_prepare_owner_slots(rejected_phys, 1).is_err() {
        return TestResult::Fail("failed to prepare rejected demand-rmap owner slot");
    }
    if a.finish_demand_page(base, first, rejected_phys, |_, _, _| {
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
    let second = match a.claim_demand_page(base, |_, _, marks| Ok(marks)) {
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
    let ticket = match a.claim_demand_page(base, |_, _, marks| Ok(marks)) {
        Ok(DemandPageClaim::Owner { ticket, .. }) => ticket,
        _ => return TestResult::Fail("failed to claim demand-rmap page"),
    };
    if crate::rmap::try_prepare_owner_slots(phys, 1).is_err() {
        return TestResult::Fail("failed to prepare demand-rmap owner slot");
    }
    if a.finish_demand_page(base, ticket, phys, |_, _, marks| Ok(marks)) != Ok(true) {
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
            a.claim_demand_page(vaddr, |_, _, marks| Ok(marks)),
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
        a.claim_demand_page(overflow_va, |_, _, marks| Ok(marks)),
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
    if a.claim_demand_page(base, |_, _, marks| Ok(marks)) != Err(AddressSpaceError::OutOfRange) {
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4, PageAccess::Read) };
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
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4, PageAccess::Read) };
    // SAFETY: as above.
    let overrun =
        unsafe { a.demand_alloc_range(VirtAddr::new(vbase + 0x3000), 4, PageAccess::Read) };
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
    // The fetched frame is the test file's page: a private mapping takes it
    // with a hold and a COW reference, and the refused publication has to
    // give back both, once.
    let fault_page = vbase + 0x1000;
    arm_test_file(&[(fault_page, phys)]);
    let resident_before = a.regions.lock().acct.resident_pages;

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
    let holds = test_file_holds(phys);
    let references = crate::frame::cow::count(phys);
    // The claim machinery is unpoisoned by the cancellation: the same
    // page claims cleanly again (and is cancelled here, by hand).
    let reclaim = a.claim_demand_page(fault_page, |_, _, marks| Ok(marks));
    let reclaim_ticket = match reclaim {
        Ok(DemandPageClaim::Owner { ticket, .. }) => Some(ticket),
        _ => None,
    };
    if let Some(ticket) = reclaim_ticket {
        a.cancel_demand_page(fault_page, ticket);
    }

    drop(a);
    let balanced = disarm_test_file();
    // The file's page is the test's to free.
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
    if holds != 0 || !balanced {
        return TestResult::Fail("the fetched page's hold was not given back exactly once");
    }
    if references > 1 {
        return TestResult::Fail("the fetched page kept the refused mapping's COW reference");
    }
    if reclaim_ticket.is_none() {
        return TestResult::Fail("the cancelled page does not claim cleanly again");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_zap_cancels_straddling_demand_claim);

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
    // The frames are the test file's pages, as in the single-fault test;
    // the third is the un-zapped control.
    arm_test_file(&[
        (vbase, frames[0].start_address()),
        (vbase + 0x1000, frames[1].start_address()),
        (vbase + 0x2000, frames[2].start_address()),
    ]);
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 2, PageAccess::Read) };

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
    let holds = [
        test_file_holds(frames[0].start_address()),
        test_file_holds(frames[1].start_address()),
    ];
    let references = [
        crate::frame::cow::count(frames[0].start_address()),
        crate::frame::cow::count(frames[1].start_address()),
    ];

    // Control: outside the zapped window the same batch machinery
    // installs normally — the cancellation was window-scoped.
    // SAFETY: as above.
    let control =
        unsafe { a.demand_alloc_range(VirtAddr::new(vbase + 0x2000), 1, PageAccess::Read) };
    let control_slot = a
        .lookup(VirtAddr::new(vbase))
        .and_then(|r| r.phys.get(2).copied());
    let control_mapped = translate_is_mapped(&a, VirtAddr::new(vbase + 0x2000));
    let resident_final = a.regions.lock().acct.resident_pages;

    TEST_BATCH_BASE.store(0, Ordering::Relaxed);
    drop(a);
    // Teardown gave the control page's hold back too: the file keeps
    // all three, which are the test's to free.
    let balanced = disarm_test_file();
    for frame in &frames {
        crate::frame::free_frame(*frame);
    }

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
    if holds != [0, 0] || !balanced {
        return TestResult::Fail("a straddled batch page's hold was not given back exactly once");
    }
    if references.iter().any(|&count| count > 1) {
        return TestResult::Fail("a straddled batch page kept a refused COW reference");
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4, PageAccess::Read) };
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
    let retried = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 4, PageAccess::Read) };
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 3, PageAccess::Read) };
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
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), 3, PageAccess::Read) };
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES, PageAccess::Read) };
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
    let repeat = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES, PageAccess::Read) };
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
    let installed = unsafe { a.demand_alloc_range(VirtAddr::new(vbase), PAGES, PageAccess::Read) };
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
