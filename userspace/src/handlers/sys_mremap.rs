// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

fn round_len(requested: u64) -> Result<u64, i64> {
    requested
        .checked_add(0xFFF)
        .map(|value| value & !0xFFF)
        .ok_or(EINVAL)
}

/// No errno: the pages of the range that KSM merged have to be copied first, with no lock
/// held, and the call made again ([`unshare_to_move`]).
const HAS_MERGED_PAGES: i64 = i64::MAX;

/// `prep_move_vma`: "Advise KSM to break any KSM pages in the area to be moved". The caller
/// holds the VMA transaction, and is about to move private memory if `shared` is not set.
fn merged_refusal(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len: u64,
    shared: bool,
) -> Result<(), i64> {
    if !shared && narf_memory::ksm::has_merged_pages(as_ref, old_addr, old_len) {
        return Err(HAS_MERGED_PAGES);
    }
    Ok(())
}

/// After [`HAS_MERGED_PAGES`]: give the range pages of its own. This may wait for memory.
fn unshare_to_move(as_ref: &AddressSpace, old_addr: u64, old_len: u64) -> Result<(), i64> {
    narf_memory::ksm::unshare_range(as_ref, old_addr, old_len).map_err(|_| ENOMEM)
}

fn mremap_memory_errno(error: narf_memory::AddressSpaceError) -> i64 {
    match error {
        narf_memory::AddressSpaceError::LockLimit => EAGAIN,
        narf_memory::AddressSpaceError::AlignmentMismatch => EINVAL,
        narf_memory::AddressSpaceError::Unmapped
        | narf_memory::AddressSpaceError::SharedMapping => EFAULT,
        narf_memory::AddressSpaceError::NotImplemented => EINVAL,
        narf_memory::AddressSpaceError::MappingLimit
        | narf_memory::AddressSpaceError::AllocationFailed
        | narf_memory::AddressSpaceError::OutOfRange
        | narf_memory::AddressSpaceError::Overlap => ENOMEM,
        _ => ENOMEM,
    }
}

/// `check_mremap_params`, for a call that names its destination: "move_vma()
/// need us to stay 4 maps below the threshold, otherwise it will bail out at
/// the very beginning", with two more for the mapping that the destination may
/// be cut out of. The caller holds the VMA transaction.
fn remap_to_map_count(as_ref: &AddressSpace) -> Result<(), i64> {
    as_ref.admit_more_mappings(6).map_err(mremap_memory_errno)
}

/// `prep_move_vma`: "We'd prefer to avoid failure later on in do_munmap: which
/// may split one vma into three before unmapping." The caller holds the VMA
/// transaction.
fn move_map_count(as_ref: &AddressSpace) -> Result<(), i64> {
    as_ref.admit_more_mappings(4).map_err(mremap_memory_errno)
}

fn shm_mremap_prepare_error(error: ShmMremapPrepareError) -> narf_memory::AddressSpaceError {
    match error {
        ShmMremapPrepareError::InvalidRange => narf_memory::AddressSpaceError::AlignmentMismatch,
        ShmMremapPrepareError::PartialSysvSource
        | ShmMremapPrepareError::AmbiguousSysvSource
        | ShmMremapPrepareError::SegmentMissing => narf_memory::AddressSpaceError::Unmapped,
        ShmMremapPrepareError::PreparationConflict
        | ShmMremapPrepareError::AllocationFailed
        | ShmMremapPrepareError::TokenExhausted => narf_memory::AddressSpaceError::AllocationFailed,
    }
}

/// Publish one shared alias while the caller holds the address-space VMA,
/// shared-owner, and (under linux-compat) SysV mapping transactions.
///
/// The returned typed failure preserves Linux's destructive fixed-remap
/// boundary: once memory has punched the target, file and SysV owner metadata
/// must retire that target even if later alias admission fails.
#[allow(clippy::too_many_arguments)]
unsafe fn publish_shared_mremap_alias_locked(
    as_ref: &AddressSpace,
    old_addr: u64,
    len: u64,
    new_addr: u64,
    mode: narf_memory::SharedMremapMode,
    fixed: bool,
    limits: narf_memory::MremapLimits,
) -> Result<Option<(u64, u64)>, narf_memory::FixedRelocationError> {
    let early = |error| narf_memory::FixedRelocationError {
        error,
        target_punched: false,
        source_shrunk: false,
    };
    let source_end = old_addr
        .checked_add(len)
        .ok_or_else(|| early(narf_memory::AddressSpaceError::OutOfRange))?;
    let destination_end = new_addr
        .checked_add(len)
        .ok_or_else(|| early(narf_memory::AddressSpaceError::OutOfRange))?;
    if old_addr < destination_end && new_addr < source_end {
        return Err(early(narf_memory::AddressSpaceError::Overlap));
    }

    let mut shm_plan = {
        let task = current_task_id();
        let lpid = task_to_pid_raw(task).unwrap_or(task);
        let as_key = shm_as_key_ref(as_ref);
        // SAFETY: the caller holds shm_mapping_transaction(as_key) through
        // plan consumption and the VMA transaction keeps both ranges stable.
        unsafe { shm_prepare_mremap_shared_alias_locked(as_key, old_addr, len, new_addr, lpid) }
            .map_err(|error| early(shm_mremap_prepare_error(error)))?
    };
    // A mapping that is duplicated makes one, wherever it was cut.
    let source = match mode {
        narf_memory::SharedMremapMode::Duplicate => 0,
        narf_memory::SharedMremapMode::DontUnmap => len,
    };
    shm_plan
        .look_around(as_ref, old_addr, source)
        .map_err(|error| early(shm_mremap_prepare_error(error)))?;

    let result =
        crate::mapped_file::publish_current_owner_alias(old_addr, new_addr, len, fixed, || {
            if fixed {
                // SAFETY: caller holds the VMA and shared-owner transactions;
                // file/SysV metadata has been prepared for the same ranges.
                unsafe {
                    as_ref.alias_shared_region_fixed_locked_limited(
                        VirtAddr::new(old_addr),
                        len,
                        VirtAddr::new(new_addr),
                        mode,
                        limits,
                        true,
                    )
                }
            } else {
                // SAFETY: same transaction/live-root contract as the fixed
                // path; this variant cannot destructively punch a target.
                unsafe {
                    as_ref.alias_shared_region_locked_limited(
                        VirtAddr::new(old_addr),
                        len,
                        VirtAddr::new(new_addr),
                        mode,
                        limits,
                    )
                }
                .map_err(early)
            }
        });

    match &result {
        Ok(_) => shm_plan.commit(fixed),
        Err(failure) => shm_plan.abort(failure.target_punched),
    }
    result
}

/// Move ordinary shared backing and every external owner under the common
/// SysV -> VMA -> shared-page -> file-owner lock order. Memory's typed fixed
/// failure is the commit record for target-only and target-plus-shrink states.
#[allow(clippy::too_many_arguments)]
unsafe fn publish_shared_mremap_relocation_locked(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len: u64,
    new_addr: u64,
    new_len: u64,
    fixed: bool,
    limits: narf_memory::MremapLimits,
) -> Result<Option<(u64, u64)>, narf_memory::FixedRelocationError> {
    let early = |error| narf_memory::FixedRelocationError {
        error,
        target_punched: false,
        source_shrunk: false,
    };

    let mut shm_plan = {
        let task = current_task_id();
        let lpid = task_to_pid_raw(task).unwrap_or(task);
        let as_key = shm_as_key_ref(as_ref);
        // SAFETY: the caller holds the per-AS SysV mapping transaction until
        // this plan is consumed and the VMA transaction stabilizes both ranges.
        unsafe {
            shm_prepare_mremap_shared_relocation_locked(
                as_key, old_addr, old_len, new_addr, new_len, lpid,
            )
        }
        .map_err(|error| early(shm_mremap_prepare_error(error)))?
    };
    shm_plan
        .look_around(as_ref, old_addr, old_len)
        .map_err(|error| early(shm_mremap_prepare_error(error)))?;

    let result = crate::mapped_file::publish_current_owner_relocation(
        old_addr,
        old_len,
        new_addr,
        new_len,
        fixed,
        || {
            if fixed {
                // SAFETY: caller holds VMA/shared transactions and all upper
                // owner metadata was prepared before memory can punch target.
                unsafe {
                    as_ref.relocate_shared_region_fixed_locked_limited(
                        VirtAddr::new(old_addr),
                        old_len,
                        VirtAddr::new(new_addr),
                        new_len,
                        limits,
                        true,
                    )
                }
            } else {
                // SAFETY: same transaction/live-root contract; non-fixed move
                // cannot expose destructive state on failure.
                unsafe {
                    as_ref.relocate_shared_region_locked_limited(
                        VirtAddr::new(old_addr),
                        old_len,
                        VirtAddr::new(new_addr),
                        new_len,
                        limits,
                    )
                }
                .map_err(early)
            }
        },
    );

    match &result {
        Ok(_) => shm_plan.commit_relocation(old_addr, old_len, fixed),
        Err(failure) => shm_plan.abort_relocation(
            old_addr,
            old_len,
            new_len,
            failure.target_punched,
            failure.source_shrunk,
        ),
    }
    result
}

/// Core Linux-compatible `mremap` operation.
///
/// Private complete-VMA operations support no-op, real tail shrink, in-place
/// lazy grow, MAYMOVE/FIXED relocation, and DONTUNMAP's destination move plus
/// lazy old range. Base-page shared mappings additionally support DONTUNMAP
/// and the historical zero-old-length duplication form, with file and SysV
/// owner metadata published in the same transaction as the destination VMA.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn mremap_core(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len_requested: u64,
    new_len_requested: u64,
    flags: u64,
    new_addr: u64,
) -> Result<u64, i64> {
    mremap_core_limited(
        as_ref,
        old_addr,
        old_len_requested,
        new_len_requested,
        flags,
        new_addr,
        narf_memory::MremapLimits::UNLIMITED,
    )
}

fn check_mremap_params(
    old_addr: u64,
    old_len_requested: u64,
    new_len_requested: u64,
    flags: u64,
    new_addr: u64,
) -> Result<(u64, u64), i64> {
    // Match Linux check_mremap_params() ordering before looking up the VMA.
    // In particular, a request with both a bad target and an unmapped source
    // is EINVAL, not EFAULT. PAGE_ALIGN overflow wraps to zero in Linux and is
    // subsequently rejected as an invalid new length, so checked overflow is
    // also EINVAL here rather than ENOMEM.
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        return Err(EINVAL);
    }
    if old_addr & 0xFFF != 0 {
        return Err(EINVAL);
    }
    let old_len = round_len(old_len_requested)?;
    let new_len = round_len(new_len_requested)?;
    if new_len == 0 || new_len > AddressSpace::USER_HALF_END {
        return Err(EINVAL);
    }
    if flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        let new_end = new_addr.checked_add(new_len).ok_or(EINVAL)?;
        if new_addr & 0xFFF != 0
            || new_end > AddressSpace::USER_HALF_END
            || flags & MREMAP_MAYMOVE == 0
            || (flags & MREMAP_DONTUNMAP != 0 && old_len != new_len)
        {
            return Err(EINVAL);
        }
        let old_end = old_addr.checked_add(old_len).ok_or(EINVAL)?;
        if old_addr < new_end && new_addr < old_end {
            return Err(EINVAL);
        }
    }
    Ok((old_len, new_len))
}

/// `mm/mremap.c::check_prep_vma` for a read-only private PFN VMA
/// (`FileOps::mmap_private_pfn`), whose region is borrowed-frame `SHARED`
/// in NARF but is a private `VM_PFNMAP | VM_DONTEXPAND` VMA in Linux:
///
/// ```text
///     if (!old_len && !(vma->vm_flags & (VM_SHARED | VM_MAYSHARE)))
///             return -EINVAL;
///     if ((vrm->flags & MREMAP_DONTUNMAP) &&
///                     (vma->vm_flags & (VM_DONTEXPAND | VM_PFNMAP)))
///             return -EINVAL;
/// ```
///
/// The `MREMAP_DONTUNMAP` refusal holds as well for a driver's shared mapping
/// with `VM_DONTEXPAND` (`FileOps::mmap_vm_flags`; perf rings), and both
/// take the later
///
/// ```text
///     if (vma->vm_flags & (VM_DONTEXPAND | VM_PFNMAP))
///             return -EFAULT;
/// ```
///
/// for any growth, a zero-length duplication included. Shrink and same-size
/// moves proceed.
///
/// `EFAULT` too for what is more than one mapping of a System V segment ("We can't remap
/// across the end of VMAs"), but for a `MREMAP_FIXED` move that keeps the length
/// (`remap_move`). The caller holds the VMA transaction.
fn dont_expand_refusal(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u64,
) -> Result<(), i64> {
    if old_len == 0 && crate::mapped_file::private_pfn_at(as_ref.identity(), old_addr) {
        return Err(EINVAL);
    }
    if (flags & MREMAP_DONTUNMAP != 0 || new_len > old_len)
        && crate::mapped_file::dont_expand_at(as_ref.identity(), old_addr)
    {
        return Err(if flags & MREMAP_DONTUNMAP != 0 {
            EINVAL
        } else {
            EFAULT
        });
    }
    let maps_new = new_len > old_len || flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0;
    let only_moves = flags & MREMAP_FIXED != 0 && new_len == old_len;
    if maps_new && !only_moves && shm_is_cut(as_ref, old_addr, old_len.min(new_len)) {
        return Err(EFAULT);
    }
    Ok(())
}

/// The splits `mremap` makes, refused by a driver whose `vm_ops->may_split`
/// refuses every address (`perf_mmap_may_split`), in Linux's order:
/// `mremap_to`'s `do_munmap` of a `MREMAP_FIXED` target, `shrink_vma`'s
/// `do_vmi_munmap` of the tail a shrink gives up (which may run past the
/// source VMA), and `prep_move_vma`'s cut of the source at its new length
/// when it moves (`MREMAP_FIXED`, `MREMAP_DONTUNMAP`). Each is `EINVAL`
/// before anything changes. The caller holds the VMA transaction.
fn split_refusal(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u64,
    new_addr: u64,
) -> Result<(), i64> {
    let refused =
        |start: u64, end: u64| crate::mapped_file::split_refused(as_ref.identity(), start, end);
    if flags & MREMAP_FIXED != 0 && refused(new_addr, new_addr + new_len) {
        return Err(EINVAL);
    }
    if new_len < old_len && refused(old_addr + new_len, old_addr + old_len) {
        return Err(EINVAL);
    }
    let moves = flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0;
    if moves && old_len != 0 && refused(old_addr, old_addr + old_len.min(new_len)) {
        return Err(EINVAL);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
/// The VMA transaction an `mremap` of `[old_addr, old_addr + old_len)` to
/// `new_len` runs in. One that may move a mapping that refuses splits also
/// holds the lock `mprotect` checks for such mappings under
/// ([`crate::mapped_file::with_unsplittable_lock`]), so a ring cannot move
/// into the ends of a range `mprotect` has cleared. On success the range
/// policies follow the VMAs to `destination` of the result
/// ([`mremap_mbind_ranges`]) before the transaction ends.
fn mremap_transaction<T>(
    as_ref: &AddressSpace,
    (old_addr, old_len, new_len, flags): (u64, u64, u64, u64),
    body: impl FnOnce() -> Result<T, i64>,
    destination: impl FnOnce(&T) -> u64,
) -> Result<T, i64> {
    let id = as_ref.identity();
    let transaction = || {
        as_ref.with_vma_transaction(|| {
            let moved = body()?;
            let keep_source = flags & MREMAP_DONTUNMAP != 0;
            mremap_mbind_ranges(
                id,
                old_addr,
                old_len,
                new_len,
                keep_source,
                destination(&moved),
            );
            Ok(moved)
        })
    };
    if flags & (MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        crate::mapped_file::with_unsplittable_lock(id, transaction)
    } else {
        transaction()
    }
}

/// How often a fixed move took its locks.
#[cfg(feature = "kernel-test")]
static FIXED_TRANSACTIONS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Run `body` with all that a `MREMAP_FIXED` move needs held: no page goes to or comes
/// back from swap, and the SysV attachments, the mappings that refuse splits and all
/// mappings of the address space stay as they are but for what `body` does.
fn fixed_transaction<T>(as_ref: &AddressSpace, body: impl FnOnce() -> T) -> T {
    // SysV uses its own per-AS owner table. Only a fixed move can retire a
    // SysV target, so keep its global registry entirely off the common
    // no-op/shrink/grow path.
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key_ref(as_ref);
    shm_register_as_owner(as_key, lpid);
    let _quiesced = as_ref.quiesce_swap();
    let shm_transaction = shm_mapping_transaction(as_key);
    let _shm_guard = shm_transaction.lock();
    #[cfg(feature = "kernel-test")]
    FIXED_TRANSACTIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::mapped_file::with_unsplittable_lock(as_ref.identity(), || {
        as_ref.with_vma_transaction(body)
    })
}

/// `align_hugetlb`, for a mapping whose pages have `page` bytes: the lengths that count are
/// whole huge pages, and both addresses must be at the beginning of one, the new one even
/// where the call moves nothing. Such a mapping does not grow, as the pages that the pool
/// holds back for it do not. `hugetlbfs_file_mmap` marks it `VM_DONTEXPAND`, for which
/// `check_prep_vma` refuses `MREMAP_DONTUNMAP`.
fn align_hugetlb(
    page: u64,
    (old_addr, old_len, new_len, new_addr): (u64, u64, u64, u64),
    flags: u64,
) -> Result<(u64, u64), i64> {
    let whole_pages = |len: u64| {
        len.checked_add(page - 1)
            .map(|len| len & !(page - 1))
            .ok_or(EINVAL)
    };
    let (old_len, new_len) = (whole_pages(old_len)?, whole_pages(new_len)?);
    if (old_addr | new_addr) & (page - 1) != 0 || new_len > old_len || flags & MREMAP_DONTUNMAP != 0
    {
        return Err(EINVAL);
    }
    Ok((old_len, new_len))
}

/// `do_munmap` for a hugetlb `mremap`, inside [`fixed_transaction`]. The range may hold
/// mappings of any kind, or none.
fn unmap_for_hugetlb(as_ref: &AddressSpace, base: u64, len: u64) -> Result<(), i64> {
    let end = base
        .checked_add(len)
        .filter(|end| *end <= AddressSpace::USER_HALF_END)
        .ok_or(EINVAL)?;
    if handler_sys_mseal::range_is_sealed(as_ref.identity(), base, len) {
        return Err(EPERM);
    }
    super::handler_sys_munmap::munmap_current_locked(as_ref, VirtAddr::new(base), len)?;
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    shm_record_fixed_punch(shm_as_key_ref(as_ref), base, end, lpid);
    Ok(())
}

/// `mremap_at` for a hugetlb mapping: it stays where it is, whatever `MREMAP_MAYMOVE` would
/// allow, and gives up the pages past its new length. `None` if there is no such mapping at
/// `old_addr`.
fn hugetlb_in_place(
    as_ref: &AddressSpace,
    request: (u64, u64, u64, u64),
    flags: u64,
) -> Option<Result<u64, i64>> {
    let old = VirtAddr::new(request.0);
    // Other mappings go without the locks below.
    as_ref.huge_page_size_at(old)?;
    fixed_transaction(as_ref, || {
        let page = as_ref.huge_page_size_at(old)?;
        Some(
            align_hugetlb(page, request, flags).and_then(|(old_len, new_len)| {
                if new_len < old_len {
                    // The end may lie past that of the mapping, as for any shrink.
                    let tail = request.0.checked_add(new_len).ok_or(EINVAL)?;
                    unmap_for_hugetlb(as_ref, tail, old_len - new_len)?;
                }
                Ok(request.0)
            }),
        )
    })
}

/// `mremap_to` for a hugetlb mapping whose pages have `page` bytes, inside
/// [`fixed_transaction`]: what is mapped at the destination goes, then what the mapping
/// gives up, and the rest moves with its pages (`move_hugetlb_page_tables`).
fn move_hugetlb_locked(
    as_ref: &AddressSpace,
    page: u64,
    request: (u64, u64, u64, u64),
    flags: u64,
) -> Result<(), i64> {
    let (old_addr, _, _, new_addr) = request;
    let (old_len, new_len) = align_hugetlb(page, request, flags)?;
    // "We can't remap across the end of VMAs", but "we permit crossing of boundaries for
    // the range being unmapped due to a shrink".
    // SAFETY: the caller holds the VMA transaction, for as long as the answer counts.
    if !unsafe { as_ref.huge_mapping_covers_locked(VirtAddr::new(old_addr), new_len) } {
        return Err(EFAULT);
    }
    if new_addr < super::handler_sys_mmap::user_fixed_floor(as_ref) {
        return Err(EPERM);
    }
    unmap_for_hugetlb(as_ref, new_addr, new_len)?;
    if new_len < old_len {
        let tail = old_addr.checked_add(new_len).ok_or(EINVAL)?;
        unmap_for_hugetlb(as_ref, tail, old_len - new_len)?;
    }
    // SAFETY: the caller holds the VMA transaction, and the address space, which is the
    // caller's own, keeps its root for as long as it lives.
    unsafe {
        as_ref.move_huge_mapping_locked(VirtAddr::new(old_addr), new_len, VirtAddr::new(new_addr))
    }
    .map_err(mremap_memory_errno)?;
    // The range policies follow the pages.
    mremap_mbind_ranges(
        as_ref.identity(),
        old_addr,
        new_len,
        new_len,
        false,
        new_addr,
    );
    Ok(())
}

/// One `MREMAP_FIXED` move, inside [`fixed_transaction`]. Returns the range that is to be
/// populated once that is over.
fn mremap_fixed_locked(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u64,
    new_addr: u64,
    limits: narf_memory::MremapLimits,
) -> Result<Option<(u64, u64)>, i64> {
    if let Some(page) = as_ref.huge_page_size_at(VirtAddr::new(old_addr)) {
        remap_to_map_count(as_ref)?;
        let request = (old_addr, old_len, new_len, new_addr);
        return move_hugetlb_locked(as_ref, page, request, flags).map(|()| None);
    }
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key_ref(as_ref);
    let (eager, shm_told) = fixed_move_locked(
        as_ref,
        (old_addr, old_len, new_len, new_addr),
        flags,
        limits,
        (as_key, lpid),
    )?;
    if !shm_told {
        shm_record_fixed_punch(as_key, new_addr, new_addr + new_len, lpid);
    }
    let keep_source = flags & MREMAP_DONTUNMAP != 0;
    let id = as_ref.identity();
    // The range policies follow the VMAs.
    mremap_mbind_ranges(id, old_addr, old_len, new_len, keep_source, new_addr);
    Ok(eager)
}

/// [`mremap_fixed_locked`] in the address space and for its files. `true` with the range
/// to populate: the SysV attachments know already.
///
/// Both disjoint ranges were page/bounds validated. Locked growth admission, target
/// replacement, and relocation share one VMA transaction, so EAGAIN leaves the target
/// untouched.
fn fixed_move_locked(
    as_ref: &AddressSpace,
    (old_addr, old_len, new_len, new_addr): (u64, u64, u64, u64),
    flags: u64,
    limits: narf_memory::MremapLimits,
    (as_key, lpid): (u64, u64),
) -> Result<(Option<(u64, u64)>, bool), i64> {
    // Keep source lookup and every mutation under one Linux-style
    // mmap-write transaction. A CLONE_VM peer cannot replace the VMA
    // between validation and the fixed punch.
    let old_end = old_addr.checked_add(old_len).ok_or(EFAULT)?;
    remap_to_map_count(as_ref)?;
    dont_expand_refusal(as_ref, old_addr, old_len, new_len, flags)?;
    // SAFETY: the caller holds the VMA transaction. Shared
    // aliases and ordinary private relocation may cover a subrange. A
    // zero old length identifies the containing shared VMA for
    // Linux's legacy duplication mode; private DONTUNMAP still needs
    // an exact source until its retained-source split is implemented.
    let covering_perms =
        unsafe { as_ref.region_perms_covering_locked(VirtAddr::new(old_addr), old_len) }
            .ok_or(EFAULT)?;
    let source_perms = if old_len == 0
        || covering_perms.contains(RegionPerms::SHARED)
        || flags & MREMAP_DONTUNMAP == 0
    {
        covering_perms
    } else {
        // SAFETY: the caller holds the VMA transaction.
        // An interior range of a coalesced anonymous VMA is split
        // into its own exact VMA here, Linux's mremap shape.
        unsafe { as_ref.carve_exact_private_region_locked(VirtAddr::new(old_addr), old_len) }
            .map_err(mremap_memory_errno)?
    };
    if old_end > AddressSpace::USER_HALF_END {
        return Err(EFAULT);
    }
    let source_shared = source_perms.contains(RegionPerms::SHARED);
    if old_len == 0 && !source_shared {
        return Err(EINVAL);
    }
    if source_perms.contains(RegionPerms::LOCK_EXEMPT) && !source_shared {
        return Err(if flags & MREMAP_DONTUNMAP != 0 {
            EINVAL
        } else {
            EFAULT
        });
    }
    // "do_munmap will check if dst is sealed."
    if handler_sys_mseal::range_is_sealed(as_ref.identity(), new_addr, new_len) {
        return Err(EPERM);
    }
    split_refusal(as_ref, old_addr, old_len, new_len, flags, new_addr)?;
    if new_addr < super::handler_sys_mmap::user_fixed_floor(as_ref) {
        return Err(EPERM);
    }
    merged_refusal(as_ref, old_addr, old_len, source_shared)?;
    if source_shared {
        if old_len != 0 && flags & MREMAP_DONTUNMAP == 0 {
            let result = narf_memory::with_address_space_shared_mapping_transaction(
                as_ref.identity(),
                || {
                    // SAFETY: SysV -> VMA -> shared transactions are held;
                    // the helper prepares file/SysV owner transfer before
                    // invoking the destructive fixed memory operation.
                    unsafe {
                        publish_shared_mremap_relocation_locked(
                            as_ref, old_addr, old_len, new_addr, new_len, true, limits,
                        )
                    }
                },
            );
            return result
                .map(|eager| (eager, true))
                .map_err(|failure| mremap_memory_errno(failure.error));
        }
        let mode = if old_len == 0 {
            narf_memory::SharedMremapMode::Duplicate
        } else {
            narf_memory::SharedMremapMode::DontUnmap
        };
        let alias_len = if old_len == 0 { new_len } else { old_len };
        let result =
            narf_memory::with_address_space_shared_mapping_transaction(as_ref.identity(), || {
                // SAFETY: SysV -> VMA -> shared-owner lock order is held;
                // the helper adds file-owner preparation before memory.
                unsafe {
                    publish_shared_mremap_alias_locked(
                        as_ref, old_addr, alias_len, new_addr, mode, true, limits,
                    )
                }
            });
        return result
            .map(|eager| (eager, true))
            .map_err(|failure| mremap_memory_errno(failure.error));
    }
    // SAFETY: the VMA transaction keeps target classification stable
    // through the relocation.
    let shared = unsafe {
        as_ref.fixed_relocation_needs_shared_transaction_locked(VirtAddr::new(new_addr), new_len)
    }
    .map_err(|_| EINVAL)?;
    let relocate = || {
        crate::mapped_file::publish_current_fixed_remap(new_addr, new_len, || {
            // SAFETY: VMA -> shared-owner -> file-owner transactions
            // are held; the address space and its root remain live.
            if flags & MREMAP_DONTUNMAP != 0 {
                // SAFETY: the same VMA/shared-owner/root contract as
                // the ordinary fixed relocation is held.
                unsafe {
                    as_ref.dontunmap_region_fixed_locked_limited(
                        VirtAddr::new(old_addr),
                        old_len,
                        VirtAddr::new(new_addr),
                        limits,
                        shared,
                    )
                }
                .map(|()| None)
            } else {
                // SAFETY: VMA -> shared-owner -> file-owner
                // transactions are held; the root remains live.
                unsafe {
                    as_ref.relocate_region_fixed_locked_limited(
                        VirtAddr::new(old_addr),
                        old_len,
                        VirtAddr::new(new_addr),
                        new_len,
                        limits,
                        shared,
                    )
                }
            }
        })
    };
    let result = if shared {
        narf_memory::with_address_space_shared_mapping_transaction(as_ref.identity(), relocate)
    } else {
        relocate()
    };
    result.map(|eager| (eager, false)).map_err(|failure| {
        if failure.target_punched {
            shm_record_fixed_punch(as_key, new_addr, new_addr + new_len, lpid);
        }
        mremap_memory_errno(failure.error)
    })
}

fn mremap_core_limited(
    as_ref: &AddressSpace,
    old_addr: u64,
    raw_old_len: u64,
    raw_new_len: u64,
    flags: u64,
    new_addr: u64,
    limits: narf_memory::MremapLimits,
) -> Result<u64, i64> {
    loop {
        match mremap_once(
            as_ref,
            old_addr,
            raw_old_len,
            raw_new_len,
            flags,
            new_addr,
            limits,
        ) {
            Err(HAS_MERGED_PAGES) => unshare_to_move(as_ref, old_addr, round_len(raw_old_len)?)?,
            result => return result,
        }
    }
}

/// [`mremap_core_limited`], or [`HAS_MERGED_PAGES`].
fn mremap_once(
    as_ref: &AddressSpace,
    old_addr: u64,
    old_len_requested: u64,
    new_len_requested: u64,
    flags: u64,
    new_addr: u64,
    limits: narf_memory::MremapLimits,
) -> Result<u64, i64> {
    let (old_len, new_len) = check_mremap_params(
        old_addr,
        old_len_requested,
        new_len_requested,
        flags,
        new_addr,
    )?;
    // Mappings that a fixed move replaces, or a shrink cuts off, are closed
    // with no lock held.
    let _closing = crate::mapped_file::CloseRetired(as_ref.identity());
    if flags & MREMAP_FIXED != 0 {
        let eager = fixed_transaction(as_ref, || {
            mremap_fixed_locked(as_ref, old_addr, old_len, new_len, flags, new_addr, limits)
        })?;
        // The population may page in, and may sleep.
        as_ref.finish_relocation_population(eager);
        return Ok(new_addr);
    }
    let request = (old_addr, old_len, new_len, new_addr);
    if let Some(answer) = hugetlb_in_place(as_ref, request, flags) {
        return answer;
    }

    // Shared aliases must prepare SysV attachment accounting outside the VMA
    // transaction to preserve the global SysV -> VMA -> shared-owner order.
    // Taking this per-AS transaction for the private path is harmless and
    // avoids a classification race before the VMA lock is held.
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key_ref(as_ref);
    shm_register_as_owner(as_key, lpid);
    let quiesced = as_ref.quiesce_swap();
    let shm_transaction = shm_mapping_transaction(as_key);
    let shm_guard = shm_transaction.lock();

    let moved = mremap_transaction(
        as_ref,
        (old_addr, old_len, new_len, flags),
        || {
            // NARF's region table is the VMA authority. Keep source validation and
            // every accepted operation atomic with CLONE_VM peers.
            let old_end = old_addr.checked_add(old_len).ok_or(EFAULT)?;
            if flags & MREMAP_DONTUNMAP != 0 {
                remap_to_map_count(as_ref)?;
            }
            dont_expand_refusal(as_ref, old_addr, old_len, new_len, flags)?;
            // SAFETY: the enclosing closure holds the VMA transaction. Shared
            // aliases and ordinary private remaps may cover a subrange, while
            // old_len==0 identifies the VMA at old_addr.
            let covering_perms =
                unsafe { as_ref.region_perms_covering_locked(VirtAddr::new(old_addr), old_len) }
                    .ok_or(EFAULT)?;
            if old_end > AddressSpace::USER_HALF_END {
                return Err(EFAULT);
            }
            let source_shared = covering_perms.contains(RegionPerms::SHARED);
            if old_len == 0 && !source_shared {
                return Err(EINVAL);
            }
            let source_perms = if old_len == 0 || source_shared || flags & MREMAP_DONTUNMAP == 0 {
                covering_perms
            } else {
                // SAFETY: the enclosing closure holds the VMA transaction. An
                // interior range of a coalesced anonymous VMA is split into its
                // own exact VMA here, Linux's mremap shape.
                unsafe {
                    as_ref.carve_exact_private_region_locked(VirtAddr::new(old_addr), old_len)
                }
                .map_err(mremap_memory_errno)?
            };
            if source_perms.contains(RegionPerms::LOCK_EXEMPT) && !source_shared {
                return Err(if flags & MREMAP_DONTUNMAP != 0 {
                    EINVAL
                } else {
                    EFAULT
                });
            }
            split_refusal(as_ref, old_addr, old_len, new_len, flags, 0)?;
            if source_shared {
                if old_len != 0 && flags & MREMAP_DONTUNMAP == 0 {
                    if new_len == old_len {
                        return Ok((old_addr, None));
                    }
                    if new_len < old_len {
                        let tail = old_addr + new_len;
                        let shm_plan = {
                            // SAFETY: the per-AS SysV mapping transaction and VMA
                            // transaction are held through plan consumption.
                            unsafe {
                                shm_prepare_mremap_punch_locked(
                                    as_key,
                                    tail,
                                    old_len - new_len,
                                    lpid,
                                )
                            }
                            .map_err(|error| mremap_memory_errno(shm_mremap_prepare_error(error)))?
                        };
                        let result = narf_memory::with_address_space_shared_mapping_transaction(
                            as_ref.identity(),
                            || {
                                crate::mapped_file::publish_current_punch(
                                    as_ref.identity(),
                                    tail,
                                    old_len - new_len,
                                    || {
                                        // SAFETY: VMA and shared-owner transactions
                                        // are held, and file/SysV punches were prepared.
                                        unsafe {
                                            as_ref.punch_fixed_locked_for_syscall_with_shared(
                                                VirtAddr::new(tail),
                                                old_len - new_len,
                                                true,
                                            )
                                        }
                                    },
                                )
                            },
                        );
                        if result.is_ok() {
                            shm_plan.commit_punch();
                        }
                        result.map_err(mremap_memory_errno)?;
                        return Ok((old_addr, None));
                    }

                    if source_perms.contains(RegionPerms::LOCK_EXEMPT)
                        && !source_perms.contains(RegionPerms::FILE_DEMAND)
                    {
                        return Err(EFAULT);
                    }
                    let in_place = narf_memory::with_address_space_shared_mapping_transaction(
                        as_ref.identity(),
                        || {
                            crate::mapped_file::publish_current_owner_resize(
                                old_addr,
                                old_len,
                                new_len,
                                || {
                                    // SAFETY: source validation and VMA/shared/file
                                    // owner transactions remain held through growth.
                                    unsafe {
                                        as_ref.grow_region_locked_limited(
                                            VirtAddr::new(old_addr),
                                            old_len,
                                            new_len,
                                            limits,
                                        )
                                    }
                                },
                            )
                        },
                    );
                    match in_place {
                        Ok(eager) => {
                            shm_record_growth(as_key, old_addr, old_end, old_addr + new_len);
                            return Ok((old_addr, eager));
                        }
                        Err(narf_memory::AddressSpaceError::LockLimit) => return Err(EAGAIN),
                        Err(narf_memory::AddressSpaceError::MappingLimit)
                        | Err(narf_memory::AddressSpaceError::AllocationFailed) => {
                            return Err(ENOMEM);
                        }
                        Err(narf_memory::AddressSpaceError::Overlap)
                        | Err(narf_memory::AddressSpaceError::OutOfRange)
                        | Err(narf_memory::AddressSpaceError::Unmapped) => {}
                        Err(error) => return Err(mremap_memory_errno(error)),
                    }
                    if flags & MREMAP_MAYMOVE == 0 {
                        return Err(ENOMEM);
                    }
                    move_map_count(as_ref)?;
                    // SAFETY: the VMA transaction stabilizes this candidate until
                    // the shared relocation below either commits or rolls back.
                    let destination = unsafe { as_ref.mmap_cursor_candidate_locked(new_len) }
                        .map_err(mremap_memory_errno)?
                        .as_u64();
                    let result = narf_memory::with_address_space_shared_mapping_transaction(
                        as_ref.identity(),
                        || {
                            // SAFETY: SysV/VMA/shared transactions remain held and the
                            // helper prepares all external owners before memory.
                            unsafe {
                                publish_shared_mremap_relocation_locked(
                                    as_ref,
                                    old_addr,
                                    old_len,
                                    destination,
                                    new_len,
                                    false,
                                    limits,
                                )
                            }
                        },
                    );
                    return result
                        .map(|eager| (destination, eager))
                        .map_err(|failure| mremap_memory_errno(failure.error));
                }
                if old_len == 0 && flags & MREMAP_MAYMOVE == 0 {
                    return Err(ENOMEM);
                }
                move_map_count(as_ref)?;
                let mode = if old_len == 0 {
                    narf_memory::SharedMremapMode::Duplicate
                } else {
                    narf_memory::SharedMremapMode::DontUnmap
                };
                let alias_len = if old_len == 0 { new_len } else { old_len };
                let preferred = if mode == narf_memory::SharedMremapMode::DontUnmap
                    && new_addr >= super::handler_sys_mmap::user_fixed_floor(as_ref)
                {
                    Some(new_addr)
                } else {
                    None
                };
                let result = narf_memory::with_address_space_shared_mapping_transaction(
                    as_ref.identity(),
                    || {
                        if let Some(destination) = preferred {
                            // SAFETY: SysV/VMA/shared transactions and the live root
                            // are held continuously through prepared metadata commit.
                            let attempted = unsafe {
                                publish_shared_mremap_alias_locked(
                                    as_ref,
                                    old_addr,
                                    alias_len,
                                    destination,
                                    mode,
                                    false,
                                    limits,
                                )
                            };
                            match attempted {
                                Ok(eager) => return Ok((destination, eager)),
                                Err(failure)
                                    if !failure.target_punched
                                        && failure.error
                                            == narf_memory::AddressSpaceError::Overlap => {}
                                Err(failure) => return Err(failure),
                            }
                        }
                        // SAFETY: the VMA transaction makes this candidate stable and
                        // successful alias publication advances the cursor itself.
                        let destination = unsafe { as_ref.mmap_cursor_candidate_locked(alias_len) }
                            .map_err(|error| narf_memory::FixedRelocationError {
                                error,
                                target_punched: false,
                                source_shrunk: false,
                            })?
                            .as_u64();
                        // SAFETY: same transaction/live-root contract as above.
                        let eager = unsafe {
                            publish_shared_mremap_alias_locked(
                                as_ref,
                                old_addr,
                                alias_len,
                                destination,
                                mode,
                                false,
                                limits,
                            )
                        }?;
                        Ok((destination, eager))
                    },
                );
                return result.map_err(|failure| mremap_memory_errno(failure.error));
            }
            if flags & MREMAP_DONTUNMAP != 0 {
                merged_refusal(as_ref, old_addr, old_len, false)?;
                let hint = if new_addr < AddressSpace::USER_FIXED_FLOOR {
                    None
                } else {
                    Some(VirtAddr::new(new_addr))
                };
                // SAFETY: the VMA transaction and live address space remain held;
                // the memory operation validates source/destination topology and
                // advances the mmap cursor only after successful publication.
                let destination = unsafe {
                    as_ref.dontunmap_region_hint_locked_limited(
                        VirtAddr::new(old_addr),
                        old_len,
                        hint,
                        limits,
                    )
                }
                .map_err(|error| match error {
                    narf_memory::AddressSpaceError::MappingLimit
                    | narf_memory::AddressSpaceError::AllocationFailed
                    | narf_memory::AddressSpaceError::OutOfRange
                    | narf_memory::AddressSpaceError::Overlap => ENOMEM,
                    narf_memory::AddressSpaceError::Unmapped => EFAULT,
                    _ => EINVAL,
                })?
                .as_u64();
                return Ok((destination, None));
            }
            if new_len == old_len {
                return Ok((old_addr, None));
            }
            if new_len < old_len {
                let tail = old_addr + new_len;
                let cut = old_len - new_len;
                // The source is private, so its tail needs no shared-mapping
                // transaction.
                crate::mapped_file::publish_current_punch(as_ref.identity(), tail, cut, || {
                    // SAFETY: the enclosing closure holds the VMA transaction.
                    unsafe {
                        as_ref.punch_fixed_locked_for_syscall_with_shared(
                            VirtAddr::new(tail),
                            cut,
                            false,
                        )
                    }
                })
                .map_err(|error| match error {
                    // A subrange with more of its mapping past it: the shrink
                    // leaves a hole in the middle.
                    narf_memory::AddressSpaceError::MappingLimit => ENOMEM,
                    _ => EFAULT,
                })?;
                return Ok((old_addr, None));
            }
            // SAFETY: the VMA transaction is held and `old_len` was validated
            // against the exact source mapping above.
            match unsafe {
                as_ref.grow_region_locked_limited(VirtAddr::new(old_addr), old_len, new_len, limits)
            } {
                Ok(eager_range) => return Ok((old_addr, eager_range)),
                Err(narf_memory::AddressSpaceError::LockLimit) => return Err(EAGAIN),
                Err(narf_memory::AddressSpaceError::MappingLimit)
                | Err(narf_memory::AddressSpaceError::AllocationFailed) => return Err(ENOMEM),
                Err(narf_memory::AddressSpaceError::Overlap)
                | Err(narf_memory::AddressSpaceError::OutOfRange)
                | Err(narf_memory::AddressSpaceError::Unmapped) => {}
                Err(_) => return Err(ENOMEM),
            }
            if flags & MREMAP_MAYMOVE == 0 {
                return Err(ENOMEM);
            }
            move_map_count(as_ref)?;
            merged_refusal(as_ref, old_addr, old_len, false)?;

            // Linux routes a movable remap through the ordinary unmapped-area
            // search. The VMA transaction keeps the selected first-fit hole stable
            // until relocation publishes it, without consuming address space on a
            // later allocation or limit failure.
            // SAFETY: the enclosing closure holds the VMA transaction.
            let destination = unsafe { as_ref.mmap_unmapped_candidate_locked(new_len, 4096) }
                .map_err(|_| ENOMEM)?
                .as_u64();
            // SAFETY: the selected destination is a disjoint page-aligned user
            // range; source validation and relocation share the VMA transaction.
            let eager_range = unsafe {
                as_ref.relocate_region_locked_limited(
                    VirtAddr::new(old_addr),
                    old_len,
                    VirtAddr::new(destination),
                    new_len,
                    limits,
                )
            }
            .map_err(|error| match error {
                narf_memory::AddressSpaceError::LockLimit => EAGAIN,
                _ => ENOMEM,
            })?;
            Ok((destination, eager_range))
        },
        |&(destination, _)| destination,
    )?;
    // The population may page in, and may sleep.
    drop(shm_guard);
    drop(quiesced);
    as_ref.finish_relocation_population(moved.1);
    Ok(moved.0)
}

/// `mm/mremap.c::remap_move`: with `MREMAP_FIXED` and no change of length every
/// mapping in the range moves, one after the other in address order and with the
/// gaps between them kept. The range may end in a gap, but not begin with one
/// (`EFAULT`). The first error ends it, with the mappings before that one moved.
///
/// All of them move under one hold of the locks, so another thread sees the range before
/// the move or after it. Those locks keep interrupts out, so a range of more than
/// [`MOVES_PER_HOLD`] mappings lets go of them after each so many.
fn remap_move(
    as_ref: &AddressSpace,
    old_addr: u64,
    len: u64,
    flags: u64,
    new_addr: u64,
    limits: narf_memory::MremapLimits,
) -> Result<u64, i64> {
    let end = old_addr.checked_add(len).ok_or(EFAULT)?;
    // Mappings that the move replaces are closed with no lock held.
    let _closing = crate::mapped_file::CloseRetired(as_ref.identity());
    let mut at = old_addr;
    let mut moved_all = false;
    while !moved_all {
        let mut eager: Option<(u64, u64)> = None;
        let result = fixed_transaction(as_ref, || -> Result<(), i64> {
            for _ in 0..MOVES_PER_HOLD {
                let Some((from, len)) = next_to_move(as_ref, old_addr, at, end)? else {
                    moved_all = true;
                    break;
                };
                let to = new_addr + (from - old_addr);
                let range = mremap_fixed_locked(as_ref, from, len, len, flags, to, limits)?;
                eager = match (eager, range) {
                    (Some(one), Some(other)) => Some((one.0.min(other.0), one.1.max(other.1))),
                    (one, other) => one.or(other),
                };
                at = from + len;
            }
            Ok(())
        });
        // Also for what moved before an error. This may page in, and may sleep.
        as_ref.finish_relocation_population(eager);
        match result {
            Err(HAS_MERGED_PAGES) => unshare_to_move(as_ref, at, end - at)?,
            result => result?,
        }
    }
    Ok(new_addr)
}

/// How many mappings [`remap_move`] moves before it lets go of its locks.
const MOVES_PER_HOLD: usize = 64;

/// The next mapping, or part of one, that a move of `[start, end)` takes which has come to
/// `at`: its address and length. `None` at the end. The caller holds the VMA transaction.
fn next_to_move(
    as_ref: &AddressSpace,
    start: u64,
    at: u64,
    end: u64,
) -> Result<Option<(u64, u64)>, i64> {
    if at >= end {
        return Ok(None);
    }
    let sealed = handler_sys_mseal::first_sealed(as_ref.identity(), at, end);
    let stop = sealed.unwrap_or(end);
    // `vma_multi_allowed`: such a mapping moves alone or not at all.
    let alone = |from: u64, vma_end: u64| {
        let flags = crate::mapped_file::vm_flags_at(as_ref.identity(), from);
        if flags.own_address && (from != start || vma_end < end) {
            return Err(EFAULT);
        }
        Ok(())
    };
    if at < stop {
        let base = VirtAddr::new(at);
        if let Some(region) = as_ref.first_mapping_in(base, stop - at) {
            let base = region.base.as_u64();
            let from = base.max(at);
            // The range may not begin with a gap.
            if at == start && from != at {
                return Err(EFAULT);
            }
            let to = base.saturating_add(region.len).min(stop);
            alone(from, to)?;
            return Ok(Some((from, to - from)));
        }
        if at == start {
            return Err(EFAULT);
        }
    }
    // What is left before it is a gap.
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    // That it is sealed is asked after this.
    let region = as_ref.first_mapping_in(VirtAddr::new(sealed), end - sealed);
    let sealed_end = region.map_or(end, |region| {
        region.base.as_u64().saturating_add(region.len)
    });
    alone(sealed, sealed_end)?;
    Err(EPERM)
}

/// `mremap(old_addr, old_len, new_len, flags, new_addr)` — resize or move a
/// complete private mapping while preserving its resident backing.
pub(crate) fn sys_mremap(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `mm/mremap.c`: `check_mremap_params` runs before any VMA lookup or
    // lock. In particular, an unaligned source, invalid flags, or bad length
    // combination reports -EINVAL rather than reaching the sealed-range check
    // (-EPERM) or address space checks.
    let (old_len, new_len) =
        match check_mremap_params(args.arg0, args.arg1, args.arg2, args.arg3, args.arg4) {
            Ok(lens) => lens,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };
    // `copy_vma` and `move_page_tables`: a mapping at each end of the hole that a move
    // leaves, the new one, and the page tables for what moves. A mapping that only gets
    // shorter stays where it is and needs none of that.
    let may_move = new_len > old_len || args.arg3 & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0;
    let tables = (old_len.min(new_len) >> 21) + 3;
    if may_move && !narf_memory::kmem::charge_first(3 * narf_memory::VMA_BYTES + tables * 4096) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let limits = mapping_limits(current_task_id(), current_mlock_authority());
    // `vrm_move_only`
    if args.arg3 & MREMAP_FIXED != 0 && old_len == new_len {
        let moved = remap_move(&as_ref, args.arg0, old_len, args.arg3, args.arg4, limits);
        ctx.set_return(moved.map_or_else(errno_ret, SyscallReturn::ok));
        return;
    }
    // `mm/mremap.c`: `if (vma_is_sealed(vma)) return -EPERM;`. Moving,
    // shrinking or expanding a sealed range all leave an address whose
    // contents can be replaced, which is what sealing forbids.
    if handler_sys_mseal::range_is_sealed(as_ref.identity(), args.arg0, old_len) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    match mremap_core_limited(
        &as_ref, args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, limits,
    ) {
        Ok(address) => ctx.set_return(SyscallReturn::ok(address)),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

#[cfg(target_arch = "x86_64")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn lazy_region(base: u64, pages: u64) -> Region {
        Region {
            base: VirtAddr::new(base),
            len: pages * 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: (0..pages)
                // Metadata-only fixture: keep sentinels below the allocator's
                // reserved 1 MiB floor so AddressSpace ownership teardown
                // cannot donate them to the live buddy.
                .map(|index| PhysAddr::new(0x10_000 + index * 4096))
                .collect(),
        }
    }

    fn smoke_mremap_shrink_really_unmaps_tail() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        let aspace = AddressSpace::empty();
        if aspace.map_region(lazy_region(BASE, 4)).is_err() {
            return TestResult::Fail("initial region failed");
        }
        if mremap_core(&aspace, BASE, 4 * 4096, 2 * 4096, 0, 0) != Ok(BASE) {
            return TestResult::Fail("shrink failed");
        }
        let Some(region) = aspace.lookup(VirtAddr::new(BASE)) else {
            return TestResult::Fail("shrunk region disappeared");
        };
        if region.len != 2 * 4096
            || region.phys.len() != 2
            || aspace.lookup(VirtAddr::new(BASE + 2 * 4096)).is_some()
        {
            return TestResult::Fail("shrink reported success without removing its tail");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_shrink_really_unmaps_tail);

    /// Several mappings move under one hold of the locks, and very many under a few.
    #[cfg(feature = "kernel-test")]
    fn smoke_mremap_moves_several_mappings_at_once() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        const THERE: u64 = BASE + 0x40_0000;
        const PAGE: u64 = 4096;
        // Each second page is a mapping, so there is a gap behind each.
        const MANY: u64 = MOVES_PER_HOLD as u64 + 1;
        let aspace = AddressSpace::empty();
        for index in 0..MANY {
            if aspace
                .map_region(lazy_region(BASE + 2 * index * PAGE, 1))
                .is_err()
            {
                return TestResult::Fail("could not map the test range");
            }
        }
        let holds = |from: u64, to: u64, mappings: u64| {
            let before = FIXED_TRANSACTIONS.load(core::sync::atomic::Ordering::Relaxed);
            let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
            let limits = narf_memory::MremapLimits::UNLIMITED;
            let len = 2 * mappings * PAGE;
            let moved = remap_move(&aspace, from, len, flags, to, limits);
            let after = FIXED_TRANSACTIONS.load(core::sync::atomic::Ordering::Relaxed);
            (moved, after - before)
        };
        let mapped = |base: u64| {
            (0..2 * MANY)
                .filter(|page| aspace.lookup(VirtAddr::new(base + page * PAGE)).is_some())
                .count()
        };
        if holds(BASE, THERE, 3) != (Ok(THERE), 1) {
            return TestResult::Fail("three mappings did not move under one hold of the locks");
        }
        if mapped(THERE) != 3 || mapped(BASE) != MANY as usize - 3 {
            return TestResult::Fail("other mappings moved than the three");
        }
        if holds(THERE, BASE, 3) != (Ok(BASE), 1) || holds(BASE, THERE, MANY) != (Ok(THERE), 2) {
            return TestResult::Fail("very many mappings moved under one hold of the locks");
        }
        if mapped(THERE) != MANY as usize || mapped(BASE) != 0 {
            return TestResult::Fail("not all of very many mappings moved");
        }
        TestResult::Pass
    }
    #[cfg(feature = "kernel-test")]
    kernel_test_in!("userspace", smoke_mremap_moves_several_mappings_at_once);

    /// A hugetlb mapping shrinks in place and moves in whole pages, however the lengths
    /// were given. It does not grow, and does not stay behind.
    fn smoke_mremap_hugetlb_shrinks_and_moves() -> TestResult {
        use narf_memory::hugepage::{alloc_hugepage_2m, HugeSize, HUGEPAGE_2M_BYTES as PAGE};
        use narf_memory::hugetlb::{hstate_stats, memory_nodes, set_max_huge_pages};

        const PAGES: usize = 3;
        const HERE: u64 = 0x0000_5000_f000_0000;
        const THERE: u64 = HERE + 16 * PAGE;
        const MOVE: u64 = MREMAP_MAYMOVE | MREMAP_FIXED;

        fn checks() -> Result<(), &'static str> {
            // SAFETY: paging is live and this test alone uses the fresh root.
            let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no root")?;
            let mut frames = alloc::vec::Vec::new();
            for _ in 0..PAGES {
                frames.push(alloc_hugepage_2m().map_err(|_| "the grown pool had no page")?);
            }
            let pages: alloc::vec::Vec<u64> = frames.iter().map(|frame| frame.phys()).collect();
            // SAFETY: fresh root, aligned address and owned pages, which the call takes over
            // whether or not it succeeds.
            unsafe {
                space.map_huge_region(HugeRegion {
                    base: VirtAddr::new(HERE),
                    index: 0,
                    len: PAGES as u64 * PAGE,
                    perms: RegionPerms::READ | RegionPerms::WRITE,
                    size: HugeSize::M2,
                    frames,
                })
            }
            .map_err(|_| "mapping the huge pages failed")?;
            let shown = |base: u64| {
                space
                    .pin_user_page(VirtAddr::new(base))
                    .map(|pin| pin.phys().raw())
            };

            let all = PAGES as u64 * PAGE;
            for (what, old, old_len, new_len, flags, new) in [
                ("it grew", HERE, all, all + 4096, 0, 0),
                (
                    "it grew where it may move",
                    HERE,
                    all,
                    2 * all,
                    MREMAP_MAYMOVE,
                    0,
                ),
                ("it was copied", HERE, 0, PAGE, MREMAP_MAYMOVE, 0),
                ("a page was cut", HERE + 4096, PAGE, PAGE, 0, 0),
                (
                    "it moved to the middle of a page",
                    HERE,
                    all,
                    all,
                    MOVE,
                    THERE + 4096,
                ),
                (
                    "it stayed behind",
                    HERE,
                    all,
                    all,
                    MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
                    THERE,
                ),
            ] {
                if mremap_core(&space, old, old_len, new_len, flags, new) != Err(EINVAL) {
                    return Err(what);
                }
            }
            if mremap_core(&space, HERE + 2 * PAGE, 2 * PAGE, 2 * PAGE, MOVE, THERE) != Err(EFAULT)
            {
                return Err("it moved from past its end");
            }
            if (0..PAGES).any(|at| shown(HERE + at as u64 * PAGE) != Some(pages[at])) {
                return Err("a refused call left its mark");
            }

            // 4 KiB more than one page are two pages.
            if mremap_core(&space, HERE, all, PAGE + 4096, 0, 0) != Ok(HERE)
                || shown(HERE + PAGE) != Some(pages[1])
                || shown(HERE + 2 * PAGE).is_some()
                || hstate_stats(HugeSize::M2).free != 1
            {
                return Err("it did not give up exactly its last page");
            }
            // Both that are left, by a length that ends inside the second.
            let limits = narf_memory::MremapLimits::UNLIMITED;
            if remap_move(&space, HERE, PAGE + 4096, MOVE, THERE, limits) != Ok(THERE)
                || shown(THERE) != Some(pages[0])
                || shown(THERE + PAGE) != Some(pages[1])
                || shown(HERE).is_some()
                || shown(HERE + PAGE).is_some()
            {
                return Err("its pages did not move");
            }
            // Shorter, and over another page: the one there goes, and so does the rest.
            if mremap_core(&space, THERE + PAGE, PAGE, PAGE, MOVE, HERE) != Ok(HERE)
                || mremap_core(&space, THERE, PAGE, 4096, MOVE, HERE) != Ok(HERE)
                || shown(HERE) != Some(pages[0])
                || shown(THERE).is_some()
                || hstate_stats(HugeSize::M2).free != 2
            {
                return Err("it did not replace what was at its destination");
            }
            Ok(())
        }

        let before = hstate_stats(HugeSize::M2);
        if before.free != 0 || before.resv != 0 || before.surplus != 0 || before.overcommit != 0 {
            return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
        }
        let resize = |pages: usize| {
            let _ = set_max_huge_pages(HugeSize::M2, pages as u64, None, memory_nodes());
        };
        resize(before.nr + PAGES);
        let verdict = if hstate_stats(HugeSize::M2).free == PAGES {
            match checks() {
                Ok(()) => TestResult::Pass,
                Err(why) => TestResult::Fail(why),
            }
        } else {
            TestResult::Skip("no free 2 MiB buddy blocks to grow the pool")
        };
        resize(before.nr);
        verdict
    }
    kernel_test_in!("userspace", smoke_mremap_hugetlb_shrinks_and_moves);

    /// Linux permits an `mremap` source to select one interval inside a
    /// larger, coalesced VMA. This is the normal shape produced when libc's
    /// individually allocated anonymous mappings merge with compatible
    /// neighbours; rejecting it forces realloc to allocate and copy instead.
    fn smoke_mremap_private_interval_preserves_neighbours() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x10_0000;
        const DESTINATION: u64 = BASE + 0x40_0000;
        let aspace = AddressSpace::empty();
        let original = lazy_region(BASE, 6);
        let expected_head = original.phys.try_window(0, 2).unwrap();
        let expected_moved = original.phys.try_window(2, 2).unwrap();
        let expected_tail = original.phys.try_window(4, usize::MAX).unwrap();
        if aspace.map_region(original).is_err() {
            return TestResult::Fail("private interval setup failed");
        }
        if mremap_core(
            &aspace,
            BASE + 2 * 4096,
            2 * 4096,
            2 * 4096,
            MREMAP_MAYMOVE | MREMAP_FIXED,
            DESTINATION,
        ) != Ok(DESTINATION)
        {
            return TestResult::Fail("contained private interval did not move");
        }
        let head = aspace.lookup(VirtAddr::new(BASE));
        let hole = aspace.lookup(VirtAddr::new(BASE + 2 * 4096));
        let tail = aspace.lookup(VirtAddr::new(BASE + 4 * 4096));
        let moved = aspace.lookup(VirtAddr::new(DESTINATION));
        if !head.is_some_and(|region| region.len == 2 * 4096 && region.phys == expected_head)
            || hole.is_some()
            || !tail.is_some_and(|region| region.len == 2 * 4096 && region.phys == expected_tail)
            || !moved.is_some_and(|region| region.len == 2 * 4096 && region.phys == expected_moved)
        {
            return TestResult::Fail("contained move lost source neighbours or backing offsets");
        }

        const GROW: u64 = BASE + 0x80_0000;
        if aspace.map_region(lazy_region(GROW, 4)).is_err()
            || mremap_core(&aspace, GROW + 2 * 4096, 2 * 4096, 3 * 4096, 0, 0)
                != Ok(GROW + 2 * 4096)
            || aspace
                .lookup(VirtAddr::new(GROW))
                .is_none_or(|region| region.len != 5 * 4096)
        {
            return TestResult::Fail("contained suffix did not grow in place");
        }

        // A prefix cannot grow in place because the remainder of its
        // coalesced VMA occupies the requested tail. MAYMOVE must relocate
        // just that prefix rather than misclassifying the contained source as
        // unmapped; the original suffix remains a valid independent VMA.
        const PREFIX: u64 = BASE + 0xc0_0000;
        let original = lazy_region(PREFIX, 3);
        let first_phys = original.phys[0];
        let suffix_phys = original.phys.try_window(1, usize::MAX).unwrap();
        if aspace.map_region(original).is_err() {
            return TestResult::Fail("contained prefix setup failed");
        }
        let destination = match mremap_core(&aspace, PREFIX, 4096, 2 * 4096, MREMAP_MAYMOVE, 0) {
            Ok(destination) if destination != PREFIX => destination,
            _ => return TestResult::Fail("contained prefix MAYMOVE did not relocate"),
        };
        if aspace.lookup(VirtAddr::new(PREFIX)).is_some()
            || !aspace
                .lookup(VirtAddr::new(PREFIX + 4096))
                .is_some_and(|region| region.len == 2 * 4096 && region.phys == suffix_phys)
            || !aspace
                .lookup(VirtAddr::new(destination))
                .is_some_and(|region| {
                    region.len == 2 * 4096
                        && region.phys.first() == Some(&first_phys)
                        && region.phys.get(1) == Some(&PhysAddr::new(0))
                })
        {
            return TestResult::Fail("contained prefix relocation lost suffix or backing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_private_interval_preserves_neighbours
    );

    fn smoke_mremap_ordinary_shared_resize_and_move() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x20_0000;
        // Above every randomized mmap floor. MAYMOVE below lands at the floor,
        // and a source that overlaps the FIXED target is EINVAL.
        const FIXED: u64 =
            AddressSpace::MMAP_CURSOR_BASE + (2 << narf_memory::kaslr::USER_MMAP_RANDOM_BITS);
        let aspace = AddressSpace::empty();
        let shared = |base: u64, pages: u64| Region {
            base: VirtAddr::new(base),
            len: pages * 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::SHARED,
            phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
        };
        if aspace.map_region(shared(BASE, 3)).is_err() {
            return TestResult::Fail("ordinary shared setup failed");
        }
        if mremap_core(&aspace, BASE, 0x3000, 0x2000, 0, 0) != Ok(BASE)
            || aspace
                .lookup(VirtAddr::new(BASE))
                .is_none_or(|region| region.len != 0x2000)
        {
            return TestResult::Fail("ordinary shared shrink did not retire its tail");
        }
        if mremap_core(&aspace, BASE, 0x2000, 0x3000, 0, 0) != Ok(BASE)
            || aspace
                .lookup(VirtAddr::new(BASE))
                .is_none_or(|region| region.len != 0x3000)
        {
            return TestResult::Fail("ordinary shared in-place grow failed");
        }
        if aspace.map_region(lazy_region(BASE + 0x3000, 1)).is_err() {
            return TestResult::Fail("ordinary shared grow blocker setup failed");
        }
        let moved = match mremap_core(&aspace, BASE, 0x3000, 0x4000, MREMAP_MAYMOVE, 0) {
            Ok(address) if address != BASE => address,
            _ => return TestResult::Fail("ordinary shared MAYMOVE did not relocate"),
        };
        if aspace.map_region(lazy_region(FIXED, 1)).is_err()
            || mremap_core(
                &aspace,
                moved,
                0x4000,
                0x4000,
                MREMAP_MAYMOVE | MREMAP_FIXED,
                FIXED,
            ) != Ok(FIXED)
            || aspace.lookup(VirtAddr::new(moved)).is_some()
            || !aspace.lookup(VirtAddr::new(FIXED)).is_some_and(|region| {
                region.len == 0x4000 && region.perms.contains(RegionPerms::SHARED)
            })
        {
            return TestResult::Fail("equal-length shared FIXED did not move/replace");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_ordinary_shared_resize_and_move);

    fn smoke_mremap_maymove_preserves_backing_and_grows_lazily() -> TestResult {
        let aspace = AddressSpace::empty();
        // Build the layout at THIS address space's randomized mmap floor. The
        // relocation below is chosen by the gap scanner, which searches from
        // that floor, so a layout pinned to `MMAP_CURSOR_base` would sit below
        // where the scanner looks and the move would land elsewhere.
        let base = aspace.__test_mmap_floor();
        let source = lazy_region(base, 2);
        let expected = source.phys.clone();
        if aspace.map_region(source).is_err()
            || aspace.map_region(lazy_region(base + 2 * 4096, 2)).is_err()
        {
            return TestResult::Fail("could not create grow collision");
        }
        if mremap_core(&aspace, base, 2 * 4096, 4 * 4096, 0, 0) != Err(ENOMEM) {
            return TestResult::Fail("colliding grow without MAYMOVE did not fail");
        }
        let moved = match mremap_core(&aspace, base, 2 * 4096, 4 * 4096, MREMAP_MAYMOVE, 0) {
            Ok(address) if address == base + 4 * 4096 => address,
            _ => return TestResult::Fail("MAYMOVE did not relocate"),
        };
        let Some(region) = aspace.lookup(VirtAddr::new(moved)) else {
            return TestResult::Fail("moved region missing");
        };
        if aspace.lookup(VirtAddr::new(base)).is_some()
            || region.len != 4 * 4096
            || !region.phys.iter().take(2).eq(expected.iter())
            || region.phys.iter().skip(2).any(|phys| phys.raw() != 0)
        {
            return TestResult::Fail("MAYMOVE lost backing or did not create a lazy tail");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_maymove_preserves_backing_and_grows_lazily
    );

    fn smoke_mremap_maymove_moves_subrange_of_coalesced_vma() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        let aspace = AddressSpace::empty();
        // One 4-page VMA standing in for two adjacent anonymous mmaps that
        // coalescing merged. mremap of its lower half must carve that half
        // into an exact VMA; the VMA's own upper half then blocks in-place
        // growth, forcing the MAYMOVE relocation of only the carved half.
        let mut merged = lazy_region(BASE, 4);
        merged.perms = merged.perms | RegionPerms::ANON_MERGEABLE;
        let expected = merged.phys.clone();
        if aspace.map_region(merged).is_err() {
            return TestResult::Fail("coalesced fixture failed to map");
        }
        let moved = match mremap_core(&aspace, BASE, 2 * 4096, 4 * 4096, MREMAP_MAYMOVE, 0) {
            Ok(address) if address != BASE => address,
            _ => return TestResult::Fail("coalesced-subrange MAYMOVE did not relocate"),
        };
        let Some(region) = aspace.lookup(VirtAddr::new(moved)) else {
            return TestResult::Fail("moved subrange region missing");
        };
        if region.len != 4 * 4096
            || !region.phys.iter().take(2).eq(expected.iter().take(2))
            || region.phys.iter().skip(2).any(|phys| phys.raw() != 0)
        {
            return TestResult::Fail("moved subrange lost backing or its lazy tail");
        }
        let Some(rest) = aspace.lookup(VirtAddr::new(BASE + 2 * 4096)) else {
            return TestResult::Fail("unmoved remainder of the coalesced VMA disappeared");
        };
        if rest.base.as_u64() != BASE + 2 * 4096
            || rest.len != 2 * 4096
            || !rest.phys.iter().eq(expected.iter().skip(2))
            || aspace.lookup(VirtAddr::new(BASE)).is_some()
        {
            return TestResult::Fail("remainder changed shape or backing");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_maymove_moves_subrange_of_coalesced_vma
    );

    fn smoke_mremap_maymove_at_user_ceiling_relocates() -> TestResult {
        let source = AddressSpace::USER_HALF_END - 0x1000;
        let aspace = AddressSpace::empty();
        if aspace.map_region(lazy_region(source, 1)).is_err() {
            return TestResult::Fail("user-ceiling source setup failed");
        }
        let moved = match mremap_core(&aspace, source, 0x1000, 0x2000, MREMAP_MAYMOVE, 0) {
            Ok(address) if address != source => address,
            _ => return TestResult::Fail("MAYMOVE did not escape the user ceiling"),
        };
        if aspace.lookup(VirtAddr::new(source)).is_none()
            && aspace
                .lookup(VirtAddr::new(moved))
                .is_some_and(|region| region.len == 0x2000)
        {
            TestResult::Pass
        } else {
            TestResult::Fail("user-ceiling relocation published the wrong VMA state")
        }
    }
    kernel_test_in!("userspace", smoke_mremap_maymove_at_user_ceiling_relocates);

    /// A stack is moved as other anonymous memory, and a part of it has no room to
    /// grow in place. By that a C library finds out how large the stack is that the
    /// program was started with: it asks for each page of it, downwards, until there
    /// is none.
    fn smoke_mremap_of_a_stack() -> TestResult {
        const STACK: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x40_0000;
        const PAGE: u64 = 0x1000;
        let aspace = AddressSpace::empty();
        if aspace
            .map_region(Region {
                base: VirtAddr::new(STACK),
                len: 4 * PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT,
                phys: alloc::vec![PhysAddr::new(0); 4].into(),
            })
            .is_err()
        {
            return TestResult::Fail("stack mremap setup failed");
        }
        let grow = |at| mremap_core(&aspace, at, PAGE, 2 * PAGE, 0, 0);
        if (0..3).any(|page| grow(STACK + page * PAGE) != Err(ENOMEM))
            || grow(STACK - PAGE) != Err(EFAULT)
        {
            return TestResult::Fail("a program cannot find out the size of its stack");
        }
        let at = STACK + PAGE;
        let Ok(moved) = mremap_core(&aspace, at, PAGE, 2 * PAGE, MREMAP_MAYMOVE, 0) else {
            return TestResult::Fail("a part of a stack could not be moved");
        };
        let is_stack = |base, pages| {
            aspace.lookup(VirtAddr::new(base)).is_some_and(|region| {
                region.base.as_u64() == base
                    && region.len == pages * PAGE
                    && region.perms.contains(RegionPerms::STACK_SEGMENT)
            })
        };
        if aspace.lookup(VirtAddr::new(at)).is_some()
            || !is_stack(moved, 2)
            || !is_stack(STACK, 1)
            || !is_stack(at + PAGE, 2)
        {
            return TestResult::Fail("moving a part of a stack left the wrong mappings");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_of_a_stack);

    fn smoke_mremap_dontunmap_moves_backing_and_lazies_source() -> TestResult {
        const SOURCE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        const HINT: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x30_0000;
        let aspace = AddressSpace::empty();
        let mut source = lazy_region(SOURCE, 2);
        source.perms = source.perms | RegionPerms::LOCKED;
        let expected = source.phys.clone();
        if aspace.map_region(source).is_err() {
            return TestResult::Fail("DONTUNMAP source setup failed");
        }
        let result = mremap_core(
            &aspace,
            SOURCE,
            0x2000,
            0x2000,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            HINT,
        );
        let source_ok = aspace.lookup(VirtAddr::new(SOURCE)).is_some_and(|region| {
            region.len == 0x2000
                && !region.perms.contains(RegionPerms::LOCKED)
                && region.phys.iter().all(|phys| phys.raw() == 0)
        });
        let target_ok = aspace.lookup(VirtAddr::new(HINT)).is_some_and(|region| {
            region.len == 0x2000
                && region.perms.contains(RegionPerms::LOCKED)
                && region.phys == expected
        });
        if result == Ok(HINT) && source_ok && target_ok {
            TestResult::Pass
        } else {
            TestResult::Fail("DONTUNMAP aliased backing or lost source/destination state")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_dontunmap_moves_backing_and_lazies_source
    );

    fn smoke_mremap_shared_dontunmap_preserves_backing_alias() -> TestResult {
        const SOURCE: u64 = AddressSpace::USER_FIXED_FLOOR;
        const HINT: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x50_0000;
        let aspace = AddressSpace::empty();
        let mut source = lazy_region(SOURCE, 2);
        source.perms = source.perms | RegionPerms::SHARED | RegionPerms::LOCKED;
        let expected = source.phys.clone();
        if aspace.map_region(source).is_err() {
            return TestResult::Fail("shared DONTUNMAP source setup failed");
        }
        let result = mremap_core(
            &aspace,
            SOURCE,
            0x2000,
            0x2000,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            HINT,
        );
        let source_ok = aspace.lookup(VirtAddr::new(SOURCE)).is_some_and(|region| {
            region.phys == expected && !region.perms.contains(RegionPerms::LOCKED)
        });
        let target_ok = aspace.lookup(VirtAddr::new(HINT)).is_some_and(|region| {
            region.phys == expected
                && region.perms.contains(RegionPerms::SHARED)
                && region.perms.contains(RegionPerms::LOCKED)
        });
        if result == Ok(HINT) && source_ok && target_ok {
            TestResult::Pass
        } else {
            TestResult::Fail("shared DONTUNMAP lost backing or lock-state semantics")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_shared_dontunmap_preserves_backing_alias
    );

    fn smoke_mremap_zero_old_len_duplicates_shared_only() -> TestResult {
        const SOURCE: u64 = AddressSpace::USER_FIXED_FLOOR;
        let aspace = AddressSpace::empty();
        let mut source = lazy_region(SOURCE, 2);
        source.perms = source.perms | RegionPerms::SHARED;
        let expected = source.phys[1];
        if aspace.map_region(source).is_err() {
            return TestResult::Fail("zero-old-len source setup failed");
        }
        if mremap_core(&aspace, SOURCE + 0x1000, 0, 0x1000, 0, 0) != Err(ENOMEM) {
            return TestResult::Fail("zero-old-len duplication omitted MAYMOVE");
        }
        let destination = match mremap_core(&aspace, SOURCE + 0x1000, 0, 0x1000, MREMAP_MAYMOVE, 0)
        {
            Ok(destination) => destination,
            Err(_) => return TestResult::Fail("shared zero-old-len duplication failed"),
        };
        if aspace
            .lookup(VirtAddr::new(destination))
            .is_some_and(|region| {
                region.len == 0x1000
                    && region.perms.contains(RegionPerms::SHARED)
                    && region.phys == alloc::vec![expected].into()
            })
            && aspace
                .lookup(VirtAddr::new(SOURCE + 0x1000))
                .is_some_and(|region| region.phys[1] == expected)
        {
            TestResult::Pass
        } else {
            TestResult::Fail("zero-old-len duplication changed its shared source/backing")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_zero_old_len_duplicates_shared_only
    );

    fn smoke_mremap_dontunmap_failure_does_not_consume_mmap_cursor() -> TestResult {
        const SOURCE: u64 = AddressSpace::USER_FIXED_FLOOR;
        let aspace = AddressSpace::empty();
        if aspace.map_region(lazy_region(SOURCE, 1)).is_err() {
            return TestResult::Fail("DONTUNMAP cursor setup failed");
        }
        // Where this address space's mmap arena actually starts. A fresh AS
        // randomizes its cursor above `MMAP_CURSOR_BASE`, so the retry lands
        // at the live cursor rather than at the constant; comparing against
        // the constant only worked while `user_mmap_slot` had no caller.
        let arena_start = aspace.__test_mmap_cursor();
        let constrained = narf_memory::MremapLimits {
            memlock_bytes: u64::MAX,
            address_space_bytes: 0x1000,
            data_bytes: u64::MAX,
            data_max_bytes: u64::MAX,
            bypass_memlock: true,
        };
        if mremap_core_limited(
            &aspace,
            SOURCE,
            0x1000,
            0x1000,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            0,
            constrained,
        ) != Err(ENOMEM)
        {
            return TestResult::Fail("DONTUNMAP ignored its AS limit");
        }
        let retry = mremap_core(
            &aspace,
            SOURCE,
            0x1000,
            0x1000,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            0,
        );
        if retry == Ok(arena_start) {
            TestResult::Pass
        } else {
            TestResult::Fail("failed DONTUNMAP consumed mmap cursor space")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_dontunmap_failure_does_not_consume_mmap_cursor
    );

    fn smoke_mremap_dontunmap_special_mapping_is_einval() -> TestResult {
        const SOURCE: u64 = AddressSpace::USER_FIXED_FLOOR;
        let aspace = AddressSpace::empty();
        let mut source = lazy_region(SOURCE, 1);
        source.perms = source.perms | RegionPerms::LOCK_EXEMPT;
        if aspace.map_region(source).is_err() {
            return TestResult::Fail("special DONTUNMAP setup failed");
        }
        if mremap_core(
            &aspace,
            SOURCE,
            0x1000,
            0x1000,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            0,
        ) == Err(EINVAL)
        {
            TestResult::Pass
        } else {
            TestResult::Fail("special DONTUNMAP did not return EINVAL")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_dontunmap_special_mapping_is_einval
    );

    fn smoke_mremap_fixed_dontunmap_replaces_only_target() -> TestResult {
        const SOURCE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        const TARGET: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x34_0000;
        let aspace = AddressSpace::empty();
        let source = lazy_region(SOURCE, 1);
        let expected = source.phys.clone();
        if aspace.map_region(source).is_err() || aspace.map_region(lazy_region(TARGET, 2)).is_err()
        {
            return TestResult::Fail("fixed DONTUNMAP setup failed");
        }
        let result = mremap_core(
            &aspace,
            SOURCE,
            0x1000,
            0x1000,
            MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
            TARGET,
        );
        let source_ok = aspace
            .lookup(VirtAddr::new(SOURCE))
            .is_some_and(|region| region.len == 0x1000 && region.phys[0].raw() == 0);
        let target_ok = aspace
            .lookup(VirtAddr::new(TARGET))
            .is_some_and(|region| region.len == 0x1000 && region.phys == expected);
        if result == Ok(TARGET)
            && source_ok
            && target_ok
            && aspace
                .lookup(VirtAddr::new(TARGET + 0x1000))
                .is_some_and(|region| region.len == 0x1000)
        {
            TestResult::Pass
        } else {
            TestResult::Fail("fixed DONTUNMAP did not preserve source and replace target")
        }
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_fixed_dontunmap_replaces_only_target
    );

    /// Pages that KSM merged are copied when they move, whether the caller says where to or
    /// not, and stay merged where nothing moves.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn smoke_mremap_copies_merged_pages() -> TestResult {
        use narf_memory::ksm;

        const SOURCE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        const TARGET: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x38_0000;
        const FAR: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x40_0000;
        // SAFETY: paging and the frame allocator are up in kernel tests.
        let Ok(aspace) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user unavailable");
        };
        let aspace = Arc::new(aspace);
        let result = (|| {
            for base in [SOURCE, FAR] {
                let mut frames = alloc::vec::Vec::new();
                for _ in 0..2 {
                    let frame = narf_memory::frame::alloc_user_frame()
                        .map_err(|_| "frame allocator drained")?
                        .start_address();
                    // SAFETY: a fresh frame of this test, through the direct map.
                    unsafe { core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), 0x6d, 4096) };
                    frames.push(frame);
                }
                let region = Region {
                    base: VirtAddr::new(base),
                    len: 0x2000,
                    perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
                    phys: frames.into(),
                };
                aspace.map_region(region).map_err(|_| "map_region")?;
            }
            // SAFETY: the test owns this inactive address space.
            unsafe { aspace.materialize() }.map_err(|_| "materialize")?;
            for base in [SOURCE, FAR] {
                ksm::madvise(&aspace, base, 0x2000, true).map_err(|_| "MADV_MERGEABLE")?;
            }
            let merged = |base| ksm::has_merged_pages(&aspace, base, 0x2000);
            for _ in 0..16 {
                if merged(SOURCE) && merged(FAR) {
                    break;
                }
                ksm::ksmd_scan(&|| 0);
            }
            if !merged(SOURCE) || !merged(FAR) {
                return Err("equal pages were not merged");
            }
            let fixed = MREMAP_MAYMOVE | MREMAP_FIXED;
            if mremap_core(&aspace, SOURCE, 0x2000, 0x2000, fixed, TARGET) != Ok(TARGET) {
                return Err("the move failed");
            }
            if merged(TARGET) {
                return Err("a merged page moved with the mapping");
            }
            if !merged(FAR) {
                return Err("a mapping that did not move was unshared");
            }
            let moved = aspace.lookup(VirtAddr::new(TARGET)).ok_or("no mapping")?;
            for index in 0..2 {
                // SAFETY: a frame of the test's mapping, through the direct map.
                let byte = unsafe { *moved.phys[index].kernel_ptr::<u8>() };
                if byte != 0x6d {
                    return Err("the copy has other contents");
                }
            }
            Ok(())
        })();
        let _ = ksm::set_run(ksm::KSM_RUN_UNMERGE);
        let _ = ksm::set_run(ksm::KSM_RUN_STOP);
        drop(aspace);
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    kernel_test_in!("userspace", smoke_mremap_copies_merged_pages);

    fn smoke_mremap_fixed_replaces_target() -> TestResult {
        const SOURCE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        const TARGET: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x20_0000;
        let aspace = AddressSpace::empty();
        let source = lazy_region(SOURCE, 2);
        let expected = source.phys.clone();
        if aspace.map_region(source).is_err() || aspace.map_region(lazy_region(TARGET, 3)).is_err()
        {
            return TestResult::Fail("could not register source and target");
        }
        let result = mremap_core(
            &aspace,
            SOURCE,
            2 * 4096,
            3 * 4096,
            MREMAP_MAYMOVE | MREMAP_FIXED,
            TARGET,
        );
        let Some(region) = aspace.lookup(VirtAddr::new(TARGET)) else {
            return TestResult::Fail("fixed target missing");
        };
        if result != Ok(TARGET)
            || aspace.lookup(VirtAddr::new(SOURCE)).is_some()
            || region.len != 3 * 4096
            || !region.phys.iter().take(2).eq(expected.iter())
            || region.phys[2].raw() != 0
        {
            return TestResult::Fail("MREMAP_FIXED did not replace target correctly");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_fixed_replaces_target);

    fn smoke_mremap_rejects_unsafe_flag_shapes() -> TestResult {
        const BASE: u64 = AddressSpace::MMAP_CURSOR_BASE;
        let aspace = AddressSpace::empty();
        if aspace.map_region(lazy_region(BASE, 2)).is_err() {
            return TestResult::Fail("initial region failed");
        }
        if mremap_core(&aspace, BASE, 8192, 8192, MREMAP_FIXED, BASE + 0x20_0000) != Err(EINVAL)
            || mremap_core(&aspace, BASE, 0, 8192, MREMAP_MAYMOVE, 0) != Err(EINVAL)
            || mremap_core(&aspace, BASE, 8192, 8192, 1u64 << 32, 0) != Err(EINVAL)
            || mremap_core(
                &aspace,
                BASE,
                8192,
                8192,
                MREMAP_MAYMOVE | MREMAP_FIXED,
                BASE + 4096,
            ) != Err(EINVAL)
        {
            return TestResult::Fail("unsafe mremap flag/address shape was accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_rejects_unsafe_flag_shapes);
}
