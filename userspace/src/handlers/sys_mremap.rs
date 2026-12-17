// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

/// `mm/mremap.c`: `if (vma_is_sealed(vma)) return -EPERM;`. Moving,
/// shrinking or expanding a sealed range all leave an address whose contents
/// can be replaced, which is what sealing forbids. With an old length of 0 the
/// VMA is the one at `old_addr`, and a seal covers whole VMAs.
fn source_sealed(address_space_id: u64, old_addr: u64, old_len: u64) -> bool {
    handler_sys_mseal::range_is_sealed(address_space_id, old_addr, old_len.max(0x1000))
}

/// `check_prep_vma` for a duplicate (an old length of 0 grows nothing in
/// place): a `VM_DONTEXPAND | VM_PFNMAP` VMA cannot have a new one made of it
/// (-EFAULT). NARF's form of those is a shared LOCK_EXEMPT region that is not
/// file-demand.
fn duplicate_refusal(old_len: u64, source_perms: RegionPerms) -> Result<(), i64> {
    if old_len == 0
        && source_perms.contains(RegionPerms::LOCK_EXEMPT)
        && !source_perms.contains(RegionPerms::FILE_DEMAND)
    {
        return Err(EFAULT);
    }
    Ok(())
}

/// `check_prep_vma` → `align_hugetlb` for a hugetlb VMA: both lengths round
/// up to its page size, the old and the new address (as passed, whatever the
/// flags) must be aligned to it, and the VMA cannot grow, since its
/// reservation cannot be split. A duplicate (an old length of 0) therefore
/// always fails with EINVAL.
fn hugetlb_refusal(
    old_addr: u64,
    old_len: u64,
    new_len_requested: u64,
    new_addr: u64,
    page_size: u64,
) -> Result<(), i64> {
    let align = |len: u64| {
        len.checked_add(page_size - 1)
            .map(|len| len & !(page_size - 1))
    };
    let old_len = align(old_len).ok_or(EINVAL)?;
    let new_len = align(new_len_requested).ok_or(EINVAL)?;
    if old_addr & (page_size - 1) != 0 || new_addr & (page_size - 1) != 0 || new_len > old_len
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// `mremap` of a hugetlb VMA, past [`hugetlb_refusal`] (`check_prep_vma`,
/// `align_hugetlb`): both lengths round up to its page size, and it never
/// grows. `MREMAP_DONTUNMAP` is EINVAL, a hugetlb VMA being `VM_DONTEXPAND`.
/// Without `MREMAP_FIXED` the VMA stays where it is, and a shorter new length
/// unmaps the tail (`shrink_vma`). With it, `mremap_to` unmaps the target
/// first, then the tail, and moves what is left there (`move_vma` ->
/// `move_hugetlb_page_tables`); what is left has to lie in the VMA (EFAULT).
fn mremap_hugetlb(
    as_ref: &AddressSpace,
    (old_addr, old_len, new_len, flags, new_addr): (u64, u64, u64, u64, u64),
    page_size: u64,
) -> Result<u64, i64> {
    if flags & MREMAP_DONTUNMAP != 0 {
        return Err(EINVAL);
    }
    let align = |len: u64| {
        len.checked_add(page_size - 1)
            .map(|len| len & !(page_size - 1))
            .ok_or(EINVAL)
    };
    let (old_len, new_len) = (align(old_len)?, align(new_len)?);
    let fixed = flags & MREMAP_FIXED != 0;
    if fixed && new_addr < super::handler_sys_mmap::user_fixed_floor(as_ref) {
        return Err(EPERM);
    }
    let id = as_ref.identity();
    // Only a fixed move can retire a SysV target: its record follows under
    // the SysV transaction (SysV -> VMA order).
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key_ref(as_ref);
    let shm_transaction = fixed.then(|| {
        shm_register_as_owner(as_key, lpid);
        shm_mapping_transaction(as_key)
    });
    let _shm_guard = shm_transaction.as_ref().map(|transaction| transaction.lock());
    let destination = if fixed { new_addr } else { old_addr };
    mremap_transaction(
        as_ref,
        (old_addr, old_len, new_len, flags),
        || {
            let (_, vma_end) = as_ref
                .hugetlb_vma_at(VirtAddr::new(old_addr))
                .ok_or(EFAULT)?;
            if fixed {
                if new_len > vma_end - old_addr {
                    return Err(EFAULT);
                }
                // SAFETY: the VMA transaction keeps the target's
                // classification.
                let shared = unsafe {
                    as_ref.fixed_relocation_needs_shared_transaction_locked(
                        VirtAddr::new(new_addr),
                        new_len,
                    )
                }
                .map_err(|_| EINVAL)?;
                let punch = || {
                    crate::mapped_file::publish_current_fixed_remap(new_addr, new_len, || {
                        // SAFETY: the VMA transaction, and the shared one if
                        // `shared`, are held.
                        unsafe {
                            as_ref.punch_fixed_locked_for_syscall_with_shared(
                                VirtAddr::new(new_addr),
                                new_len,
                                shared,
                            )
                        }
                        .map_err(|error| narf_memory::FixedRelocationError {
                            error,
                            target_punched: false,
                            source_shrunk: false,
                        })
                    })
                };
                if shared {
                    narf_memory::with_address_space_shared_mapping_transaction(id, punch)
                } else {
                    punch()
                }
                .map_err(|failure| mremap_memory_errno(failure.error))?;
                shm_record_fixed_punch(as_key, new_addr, new_addr + new_len, lpid);
            }
            if new_len < old_len {
                let tail = old_addr + new_len;
                crate::mapped_file::publish_current_punch(id, tail, old_len - new_len, || {
                    // SAFETY: the VMA transaction is held.
                    unsafe {
                        as_ref.punch_fixed_locked_for_syscall(VirtAddr::new(tail), old_len - new_len)
                    }
                })
                .map_err(mremap_memory_errno)?;
            }
            if !fixed {
                return Ok(old_addr);
            }
            // SAFETY: the VMA transaction is held, and the target is unmapped.
            unsafe {
                as_ref.move_hugetlb_locked(
                    VirtAddr::new(old_addr),
                    new_len,
                    VirtAddr::new(new_addr),
                )
            }
            .map_err(mremap_memory_errno)?;
            Ok(new_addr)
        },
        |_| destination,
    )
}

fn round_len(requested: u64) -> Result<u64, i64> {
    requested
        .checked_add(0xFFF)
        .map(|value| value & !0xFFF)
        .ok_or(EINVAL)
}

fn mremap_memory_errno(error: narf_memory::AddressSpaceError) -> i64 {
    match error {
        narf_memory::AddressSpaceError::LockLimit => EAGAIN,
        narf_memory::AddressSpaceError::AlignmentMismatch => EINVAL,
        narf_memory::AddressSpaceError::Unmapped
        | narf_memory::AddressSpaceError::SharedMapping
        | narf_memory::AddressSpaceError::CowShared => EFAULT,
        narf_memory::AddressSpaceError::NotImplemented => EINVAL,
        narf_memory::AddressSpaceError::MappingLimit
        | narf_memory::AddressSpaceError::AllocationFailed
        | narf_memory::AddressSpaceError::OutOfRange
        | narf_memory::AddressSpaceError::Overlap => ENOMEM,
        _ => ENOMEM,
    }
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
    let duplicate = mode == narf_memory::SharedMremapMode::Duplicate;
    // A duplicate moves nothing out of `old_addr` (`vrm_overlaps` with an old
    // length of 0); its target may even take the source VMA, which a fixed
    // duplicate then finds gone (-EFAULT after the unmap, `mremap_to`).
    let source_end = if duplicate {
        old_addr
    } else {
        old_addr
            .checked_add(len)
            .ok_or_else(|| early(narf_memory::AddressSpaceError::OutOfRange))?
    };
    let destination_end = new_addr
        .checked_add(len)
        .ok_or_else(|| early(narf_memory::AddressSpaceError::OutOfRange))?;
    if old_addr < destination_end && new_addr < source_end {
        return Err(early(narf_memory::AddressSpaceError::Overlap));
    }
    // What of the source VMA the alias maps once a fixed target is gone: a
    // duplicate reads past it only from its file, never from a SysV segment
    // (memory refuses that), so the SysV plan covers no more than that.
    let source_len = if duplicate {
        let survives = if fixed && new_addr >= old_addr {
            new_addr - old_addr
        } else {
            len
        };
        // SAFETY: the caller holds the VMA transaction.
        unsafe { as_ref.region_extent_from_locked(VirtAddr::new(old_addr)) }
            .unwrap_or(0)
            .min(len)
            .min(survives)
    } else {
        len
    };

    let shm_plan = {
        let task = current_task_id();
        let lpid = task_to_pid_raw(task).unwrap_or(task);
        let as_key = shm_as_key_ref(as_ref);
        if source_len == 0 {
            // The fixed target takes the whole source VMA at `old_addr`:
            // there is no attachment to duplicate, only the target to retire
            // before memory reports the VMA gone.
            // SAFETY: the caller holds shm_mapping_transaction(as_key) through
            // plan consumption and the VMA transaction keeps both ranges stable.
            unsafe { shm_prepare_mremap_punch_locked(as_key, new_addr, len, lpid) }
        } else {
            // SAFETY: as above.
            unsafe {
                shm_prepare_mremap_shared_destination_locked(
                    as_key, old_addr, source_len, new_addr, len, lpid, false,
                )
            }
        }
        .map_err(|error| early(shm_mremap_prepare_error(error)))?
    };

    let result =
        crate::mapped_file::publish_current_owner_alias(old_addr, new_addr, len, fixed, duplicate, || {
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

    let shm_plan = {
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
/// moves proceed. The caller holds the VMA transaction.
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
    let refused = |start: u64, end: u64| {
        crate::mapped_file::split_refused(as_ref.identity(), start, end)
    };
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
            mremap_mbind_ranges(id, old_addr, old_len, new_len, keep_source, destination(&moved));
            Ok(moved)
        })
    };
    if flags & (MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        crate::mapped_file::with_unsplittable_lock(id, transaction)
    } else {
        transaction()
    }
}

fn mremap_core_limited(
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
    if flags & MREMAP_FIXED != 0 {
        // SysV uses its own per-AS owner table. Only a fixed move can retire a
        // SysV target, so keep its global registry entirely off the common
        // no-op/shrink/grow path.
        let task = current_task_id();
        let lpid = task_to_pid_raw(task).unwrap_or(task);
        let as_key = shm_as_key_ref(as_ref);
        shm_register_as_owner(as_key, lpid);
        let shm_transaction = shm_mapping_transaction(as_key);
        let _shm_guard = shm_transaction.lock();

        // SAFETY: mremap_core holds an Arc-owned live address space; both
        // disjoint ranges were page/bounds validated above. Locked growth
        // admission, target replacement, and relocation share one VMA
        // transaction, so EAGAIN leaves the target untouched.
        let mut shared_owner_managed = false;
        let moved = mremap_transaction(
            as_ref,
            (old_addr, old_len, new_len, flags),
            || {
            // Keep source lookup and every mutation under one Linux-style
            // mmap-write transaction. A CLONE_VM peer cannot replace the VMA
            // between validation and the fixed punch.
            let old_end = old_addr.checked_add(old_len).ok_or(EFAULT)?;
            dont_expand_refusal(as_ref, old_addr, old_len, new_len, flags)?;
            // SAFETY: the enclosing closure holds the VMA transaction. Shared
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
                // SAFETY: the enclosing closure holds the VMA transaction.
                // An interior range of a coalesced anonymous VMA is split
                // into its own exact VMA here, Linux's mremap shape.
                unsafe {
                    as_ref.carve_exact_private_region_locked(VirtAddr::new(old_addr), old_len)
                }
                .map_err(mremap_memory_errno)?
            };
            if old_end > AddressSpace::USER_HALF_END {
                return Err(EFAULT);
            }
            let source_shared = source_perms.contains(RegionPerms::SHARED);
            if old_len == 0 && !source_shared {
                return Err(EINVAL);
            }
            duplicate_refusal(old_len, source_perms)?;
            if source_perms.contains(RegionPerms::LOCK_EXEMPT) && !source_shared {
                return Err(if flags & MREMAP_DONTUNMAP != 0 {
                    EINVAL
                } else {
                    EFAULT
                });
            }
            if source_perms.contains(RegionPerms::STACK_SEGMENT) {
                return Err(EFAULT);
            }
            split_refusal(as_ref, old_addr, old_len, new_len, flags, new_addr)?;
            if new_addr < super::handler_sys_mmap::user_fixed_floor(as_ref) {
                return Err(EPERM);
            }
            if source_shared {
                shared_owner_managed = true;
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
                    return result.map_err(|failure| mremap_memory_errno(failure.error));
                }
                let mode = if old_len == 0 {
                    narf_memory::SharedMremapMode::Duplicate
                } else {
                    narf_memory::SharedMremapMode::DontUnmap
                };
                let alias_len = if old_len == 0 { new_len } else { old_len };
                let result = narf_memory::with_address_space_shared_mapping_transaction(
                    as_ref.identity(),
                    || {
                        // SAFETY: SysV -> VMA -> shared-owner lock order is held;
                        // the helper adds file-owner preparation before memory.
                        unsafe {
                            publish_shared_mremap_alias_locked(
                                as_ref, old_addr, alias_len, new_addr, mode, true, limits,
                            )
                        }
                    },
                );
                return result.map_err(|failure| mremap_memory_errno(failure.error));
            }
            // SAFETY: the VMA transaction keeps target classification stable
            // through the relocation.
            let shared = unsafe {
                as_ref.fixed_relocation_needs_shared_transaction_locked(
                    VirtAddr::new(new_addr),
                    new_len,
                )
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
                narf_memory::with_address_space_shared_mapping_transaction(
                    as_ref.identity(),
                    relocate,
                )
            } else {
                relocate()
            };
            result.map_err(|failure| {
                if failure.target_punched {
                    shm_record_fixed_punch(as_key, new_addr, new_addr + new_len, lpid);
                }
                mremap_memory_errno(failure.error)
            })
            },
            |_| new_addr,
        );
        match moved {
            Ok(eager_range) => {
                if !shared_owner_managed {
                    shm_record_fixed_punch(as_key, new_addr, new_addr + new_len, lpid);
                }
                as_ref.finish_relocation_population(eager_range);
            }
            Err(errno) => return Err(errno),
        }
        return Ok(new_addr);
    }

    // Shared aliases must prepare SysV attachment accounting outside the VMA
    // transaction to preserve the global SysV -> VMA -> shared-owner order.
    // Taking this per-AS transaction for the private path is harmless and
    // avoids a classification race before the VMA lock is held.
    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key_ref(as_ref);
    shm_register_as_owner(as_key, lpid);
    let shm_transaction = shm_mapping_transaction(as_key);
    let _shm_guard = shm_transaction.lock();

    let moved = mremap_transaction(
        as_ref,
        (old_addr, old_len, new_len, flags),
        || {
        // NARF's region table is the VMA authority. Keep source validation and
        // every accepted operation atomic with CLONE_VM peers.
        let old_end = old_addr.checked_add(old_len).ok_or(EFAULT)?;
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
        duplicate_refusal(old_len, covering_perms)?;
        let source_perms = if old_len == 0 || source_shared || flags & MREMAP_DONTUNMAP == 0 {
            covering_perms
        } else {
            // SAFETY: the enclosing closure holds the VMA transaction. An
            // interior range of a coalesced anonymous VMA is split into its
            // own exact VMA here, Linux's mremap shape.
            unsafe { as_ref.carve_exact_private_region_locked(VirtAddr::new(old_addr), old_len) }
                .map_err(mremap_memory_errno)?
        };
        if source_perms.contains(RegionPerms::LOCK_EXEMPT) && !source_shared {
            return Err(if flags & MREMAP_DONTUNMAP != 0 {
                EINVAL
            } else {
                EFAULT
            });
        }
        if source_perms.contains(RegionPerms::STACK_SEGMENT) {
            return Err(EFAULT);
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
                            shm_prepare_mremap_punch_locked(as_key, tail, old_len - new_len, lpid)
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
                    Ok(eager) => return Ok((old_addr, eager)),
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
                // check_prep_vma's RLIMIT_MEMLOCK check (-EAGAIN) comes before
                // expand_vma, which cannot grow a VMA by an old length of 0 in
                // place and so needs MREMAP_MAYMOVE (-ENOMEM).
                return Err(
                    match as_ref.check_shared_mremap_limits_locked(
                        VirtAddr::new(old_addr),
                        new_len,
                        narf_memory::SharedMremapMode::Duplicate,
                        limits,
                    ) {
                        Err(narf_memory::AddressSpaceError::LockLimit) => EAGAIN,
                        _ => ENOMEM,
                    },
                );
            }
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
                                    && failure.error == narf_memory::AddressSpaceError::Overlap => {
                            }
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
            crate::mapped_file::publish_current_punch(
                as_ref.identity(),
                tail,
                old_len - new_len,
                || {
                    // SAFETY: the enclosing closure holds the VMA transaction.
                    unsafe {
                        as_ref
                            .punch_fixed_locked_for_syscall(VirtAddr::new(tail), old_len - new_len)
                    }
                },
            )
            .map_err(|_| EFAULT)?;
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
    as_ref.finish_relocation_population(moved.1);
    Ok(moved.0)
}

/// `mremap(old_addr, old_len, new_len, flags, new_addr)` — resize or move a
/// complete private mapping while preserving its resident backing.
pub(crate) fn sys_mremap(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `mm/mremap.c`: `check_mremap_params` runs before any VMA lookup or
    // lock. In particular, an unaligned source, invalid flags, or bad length
    // combination reports -EINVAL rather than reaching the sealed-range check
    // (-EPERM) or address space checks.
    let (old_len, _) = match check_mremap_params(
        args.arg0, args.arg1, args.arg2, args.arg3, args.arg4,
    ) {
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
    if source_sealed(as_ref.identity(), args.arg0, old_len) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    if let Some(page_size) = as_ref.hugetlb_page_size_at(VirtAddr::new(args.arg0)) {
        if let Err(errno) =
            hugetlb_refusal(args.arg0, old_len, args.arg2, args.arg4, page_size)
        {
            ctx.set_return(errno_ret(errno));
            return;
        }
        let request = (args.arg0, old_len, args.arg2, args.arg3, args.arg4);
        ctx.set_return(match mremap_hugetlb(&as_ref, request, page_size) {
            Ok(address) => SyscallReturn::ok(address),
            Err(errno) => errno_ret(errno),
        });
        return;
    }
    let task = current_task_id();
    let authority = current_mlock_authority();
    let defaults = default_rlimits();
    let data_limit = read_rlimit(task, RLIMIT_DATA).unwrap_or(defaults[RLIMIT_DATA]);
    let limits = narf_memory::MremapLimits {
        memlock_bytes: authority.limit_bytes,
        address_space_bytes: read_rlimit(task, RLIMIT_AS)
            .unwrap_or(defaults[RLIMIT_AS])
            .cur,
        data_bytes: data_limit.cur,
        data_max_bytes: data_limit.max,
        bypass_memlock: authority.bypass_limit,
    };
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
            || !tail
                .is_some_and(|region| region.len == 2 * 4096 && region.phys == expected_tail)
            || !moved.is_some_and(|region| {
                region.len == 2 * 4096 && region.phys == expected_moved
            })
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
        const FIXED: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x80_0000;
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

    fn smoke_mremap_stack_rejection_preserves_guard() -> TestResult {
        const GUARD: u64 = AddressSpace::MMAP_CURSOR_BASE + 0x40_0000;
        const STACK: u64 = GUARD + 0x1000;
        let aspace = AddressSpace::empty();
        if aspace
            .map_region(Region {
                base: VirtAddr::new(GUARD),
                len: 0x1000,
                perms: RegionPerms::STACK_GUARD | RegionPerms::LOCK_EXEMPT,
                phys: alloc::vec![PhysAddr::new(0)].into(),
            })
            .is_err()
            || aspace
                .map_region(Region {
                    base: VirtAddr::new(STACK),
                    len: 0x1000,
                    perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT,
                    phys: alloc::vec![PhysAddr::new(0)].into(),
                })
                .is_err()
        {
            return TestResult::Fail("stack mremap setup failed");
        }
        if mremap_core(&aspace, STACK, 0x1000, 0x2000, MREMAP_MAYMOVE, 0) == Err(EFAULT)
            && aspace
                .lookup(VirtAddr::new(GUARD))
                .is_some_and(|region| region.perms.contains(RegionPerms::STACK_GUARD))
            && aspace.lookup(VirtAddr::new(STACK)).is_some_and(|region| {
                region.len == 0x1000 && region.perms.contains(RegionPerms::STACK_SEGMENT)
            })
        {
            TestResult::Pass
        } else {
            TestResult::Fail("unsupported stack remap changed the stack/guard pair")
        }
    }
    kernel_test_in!("userspace", smoke_mremap_stack_rejection_preserves_guard);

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

    /// `check_prep_vma` on a duplicate (an old length of 0): a sealed VMA is
    /// -EPERM though the range named is empty, a `VM_PFNMAP` VMA is -EFAULT,
    /// and RLIMIT_MEMLOCK (-EAGAIN) is checked before the missing
    /// MREMAP_MAYMOVE (-ENOMEM).
    fn smoke_mremap_zero_old_len_follows_check_prep_vma() -> TestResult {
        const SOURCE: u64 = AddressSpace::USER_FIXED_FLOOR;
        // An identity no live address space has.
        const SEALED_AS: u64 = u64::MAX - 0x6d72;
        handler_sys_mseal::add_sealed(SEALED_AS, SOURCE, SOURCE + 0x2000);
        let sealed = source_sealed(SEALED_AS, SOURCE + 0x1000, 0)
            && !source_sealed(SEALED_AS, SOURCE + 0x2000, 0);
        handler_sys_mseal::drop_address_space_seals(SEALED_AS);
        if !sealed {
            return TestResult::Fail("a sealed VMA was not found from an old length of 0");
        }

        let pfn = AddressSpace::empty();
        let mut device = lazy_region(SOURCE, 1);
        device.perms = device.perms | RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT;
        if pfn.map_region(device).is_err() {
            return TestResult::Fail("PFN source setup failed");
        }
        if mremap_core(&pfn, SOURCE, 0, 0x1000, MREMAP_MAYMOVE, 0) != Err(EFAULT) {
            return TestResult::Fail("a VM_PFNMAP VMA was duplicated");
        }

        let locked = AddressSpace::empty();
        let mut source = lazy_region(SOURCE, 1);
        source.perms = source.perms | RegionPerms::SHARED | RegionPerms::LOCKED;
        if locked.map_region(source).is_err() {
            return TestResult::Fail("locked source setup failed");
        }
        let limits = |memlock_bytes| narf_memory::MremapLimits {
            memlock_bytes,
            address_space_bytes: u64::MAX,
            data_bytes: u64::MAX,
            data_max_bytes: u64::MAX,
            bypass_memlock: false,
        };
        if mremap_core_limited(&locked, SOURCE, 0, 0x1000, 0, 0, limits(0x1000)) != Err(EAGAIN) {
            return TestResult::Fail("RLIMIT_MEMLOCK was not checked before MREMAP_MAYMOVE");
        }
        if mremap_core_limited(&locked, SOURCE, 0, 0x1000, 0, 0, limits(0x2000)) != Err(ENOMEM) {
            return TestResult::Fail("a duplicate without MREMAP_MAYMOVE was not -ENOMEM");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_mremap_zero_old_len_follows_check_prep_vma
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

    /// `align_hugetlb`: a hugetlb VMA is never duplicated or grown, and both
    /// addresses must be aligned to its page size, whatever the flags.
    fn smoke_mremap_hugetlb_refuses_duplicates_and_growth() -> TestResult {
        const HUGE: u64 = 2 << 20;
        const AT: u64 = 0x0000_7000_0000_0000;
        let cases = [
            ((AT, 0, HUGE, 0), Err(EINVAL), "a hugetlb duplicate was accepted"),
            ((AT, HUGE, 2 * HUGE, 0), Err(EINVAL), "a hugetlb VMA grew"),
            ((AT + 4096, HUGE, HUGE, 0), Err(EINVAL), "an unaligned address passed"),
            ((AT, HUGE, HUGE, AT + 4096), Err(EINVAL), "an unaligned new address passed"),
            ((AT, 2 * HUGE, HUGE, 0), Ok(()), "a hugetlb shrink was refused"),
            ((AT, 4096, 8192, 0), Ok(()), "lengths were not rounded to the huge page"),
        ];
        for ((old_addr, old_len, new_len, new_addr), want, why) in cases {
            if hugetlb_refusal(old_addr, old_len, new_len, new_addr, HUGE) != want {
                return TestResult::Fail(why);
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_mremap_hugetlb_refuses_duplicates_and_growth);
}
