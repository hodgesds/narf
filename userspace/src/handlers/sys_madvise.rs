// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `MADV_COLD`, or with `page_out` `MADV_PAGEOUT`, on `[base, base + len)` of `space`, which is
/// that of the caller.
pub(crate) fn madvise_cold(
    space: &narf_memory::AddressSpace,
    base: VirtAddr,
    len: u64,
    page_out: bool,
) -> Result<(), narf_memory::AddressSpaceError> {
    let may_go = |va: VirtAddr| can_do_file_pageout(space, va);
    space.madvise_cold(
        base,
        len,
        page_out.then_some(&may_go as &dyn Fn(VirtAddr) -> bool),
    )
}

/// `can_do_file_pageout` for the mapping at `va` of `space`: the caller owns its file, or could
/// open it for writing. Shared memory without a file is open to all who have it mapped. It may
/// have to ask the server of a filesystem, so no lock is held.
fn can_do_file_pageout(space: &narf_memory::AddressSpace, va: VirtAddr) -> bool {
    let Some(file) = crate::mapped_file::file_at(space.identity(), va.as_u64()) else {
        return true;
    };
    let task = current_task_id();
    let (uid, gid) = file.owners();
    let write = narf_filesystem::AccessRequest {
        read: false,
        write: true,
        exec: false,
    };
    inode_owner_or_capable(task, uid, gid) || open_file_permission(task, &*file, write).is_ok()
}

/// `madvise(addr, len, advice)` — Linux syscall 28. The kernel honours
/// MADV_DONTNEED (4) as "release backing frames; next access reads zero"
/// and MADV_FREE (8) as Linux's lazy variant: pages are marked discardable
/// but stay mapped until memory pressure harvests the ones never rewritten
/// (`AddressSpace::madvise_free`). MADV_COLD (20) makes the pages of the range
/// that nobody else maps inactive, and MADV_PAGEOUT (21) has them go to swap or
/// back to their file at once (`AddressSpace::madvise_cold`). MADV_WILLNEED
/// (3) populates the page cache behind file-backed ranges (#731);
/// MADV_POPULATE_READ (22) and MADV_POPULATE_WRITE (23) install the range
/// itself through the bulk fault API, all-or-nothing (#741); the
/// remaining performance-only hints are accepted as no-ops. Unknown values and
/// semantic controls NARF cannot honor return EINVAL instead of claiming a
/// state transition that did not happen.
///
/// `arg0` = base, `arg1` = len, `arg2` = advice.
///
/// `mm/madvise.c::madvise_should_skip` runs the range validation for **every**
/// advice value, before the per-behaviour work and before any VMA lookup:
///
/// ```text
///     is_valid_madvise():
///         if (!madvise_behavior_valid(behavior))  return false;  /* -EINVAL */
///         if (!PAGE_ALIGNED(start))               return false;  /* -EINVAL */
///         len = PAGE_ALIGN(len_in);
///         if (len_in && !len)                     return false;  /* -EINVAL */
///         if (start + len < start)                return false;  /* -EINVAL */
///     if (start + PAGE_ALIGN(len_in) == start) { *err = 0; return true; }
/// ```
///
/// The zero-length arm is the one that bites: `madvise(p, 0, MADV_DONTNEED)`
/// is a **success** on Linux, and jemalloc/tcmalloc emit it whenever a purge
/// run rounds down to nothing. Reporting ENOMEM there makes an allocator
/// conclude its arena was unmapped underneath it. Symmetrically, a misaligned
/// `addr` is EINVAL (the caller must fix its arguments) and never ENOMEM
/// ("this range is gone"), which would send it looking for a mapping that is
/// in fact still there.
///
/// `advice` is an `int`, so only the low 32 bits are the caller's request.
///
/// Returns `Ok(0)` on success or no-op-advice; `InvalidOp` if the task has no
/// address space (unreachable for a real user task).
pub(crate) fn sys_madvise(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let base = VirtAddr::new(args.arg0);
    let advice = args.arg2 as i32;

    // MADV_DONTNEED (4) and MADV_FREE (8) — Linux's two "release this
    // memory" hints. NARF collapses them to the same shape because we
    // don't have a swap / page-aging path to differentiate the
    // eager-release (DONTNEED) from lazy-reclaim (FREE) semantics; both
    // end up with "next access reads zero", which is what callers need.
    const MADV_DONTNEED: i32 = 4;
    const MADV_FREE: i32 = 8;
    const MADV_NORMAL: i32 = 0;
    const MADV_RANDOM: i32 = 1;
    const MADV_SEQUENTIAL: i32 = 2;
    const MADV_WILLNEED: i32 = 3;
    const MADV_MERGEABLE: i32 = 12;
    const MADV_UNMERGEABLE: i32 = 13;
    const MADV_HUGEPAGE: i32 = 14;
    const MADV_NOHUGEPAGE: i32 = 15;
    const MADV_DONTFORK: i32 = 10;
    const MADV_DOFORK: i32 = 11;
    const MADV_DONTDUMP: i32 = 16;
    const MADV_DODUMP: i32 = 17;
    const MADV_WIPEONFORK: i32 = 18;
    const MADV_KEEPONFORK: i32 = 19;
    const MADV_COLD: i32 = 20;
    const MADV_PAGEOUT: i32 = 21;
    const MADV_POPULATE_READ: i32 = 22;
    const MADV_POPULATE_WRITE: i32 = 23;
    const MADV_GUARD_INSTALL: i32 = 102;
    const MADV_GUARD_REMOVE: i32 = 103;

    let accepted = matches!(
        advice,
        MADV_DONTNEED
            | MADV_FREE
            | MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_MERGEABLE
            | MADV_UNMERGEABLE
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_DONTDUMP
            | MADV_DODUMP
            | MADV_WIPEONFORK
            | MADV_KEEPONFORK
            | MADV_DONTFORK
            | MADV_DOFORK
            | MADV_COLD
            | MADV_PAGEOUT
            | MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
            | MADV_GUARD_INSTALL
            | MADV_GUARD_REMOVE
    );
    // REMOVE and COLLAPSE, and unknown values, have observable
    // semantics beyond a hint. Fail explicitly until those state
    // machines exist. LINUX-GAP: Linux accepts the named ones; only
    // a genuinely unknown `advice` is EINVAL there.
    if !accepted {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `!PAGE_ALIGNED(start)`, `len_in && !PAGE_ALIGN(len_in)`, and the
    // `start + len < start` wrap — all EINVAL, all before the zero-length
    // success arm because Linux orders them that way.
    let len = args.arg1.wrapping_add(0xFFF) & !0xFFF;
    if args.arg0 & 0xFFF != 0
        || (args.arg1 != 0 && len == 0)
        || args.arg0.checked_add(len).is_none()
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `start + PAGE_ALIGN(len_in) == start` — nothing to do, and Linux says
    // so with 0 rather than consulting the address space at all.
    if len == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };

    // `mm/madvise.c::can_madvise_modify` — deliberately the NARROWEST of the
    // seal checks:
    //
    //     if (!vma_is_sealed(vma))        return true;   /* not sealed */
    //     if (!is_discard(behavior))      return true;   /* not destructive */
    //     if (!vma_is_anonymous(vma))     return true;   /* file-backed is fine */
    //     if (vma->vm_flags & VM_WRITE)   return true;   /* could write anyway */
    //     return false;
    //
    // Only a DISCARD of a sealed anonymous mapping the caller cannot write
    // is refused, because that is the one case where madvise is the only way
    // to alter the contents — a discard is effectively a memset(0). A
    // writable mapping can be overwritten directly, so refusing the discard
    // would protect nothing, and file-backed pages come back from the file.
    // `madvise_dontneed_free_valid_vma` and `can_madv_lru_vma` refuse a
    // `VM_PFNMAP` VMA (a perf ring): `madvise_walk_vmas` acts on the VMAs
    // before the first one and returns `EINVAL` there, whatever holes it met.
    let refused = matches!(advice, MADV_DONTNEED | MADV_FREE | MADV_COLD | MADV_PAGEOUT)
        .then(|| {
            let start = base.as_u64();
            crate::mapped_file::first_pfn_map(as_ref.identity(), start, start + len, |flags| {
                flags.pfn_map
            })
        })
        .flatten();
    let len = refused.map_or(len, |at| at - base.as_u64());
    // The advice that empties a mapping for a fork child is a discard as well.
    if matches!(
        advice,
        MADV_DONTNEED | MADV_FREE | MADV_DONTFORK | MADV_WIPEONFORK | MADV_GUARD_INSTALL
    ) && len != 0
        && handler_sys_mseal::range_is_sealed(as_ref.identity(), base.as_u64(), len)
    {
        let writable = as_ref
            .perms_covering(base, len)
            .is_some_and(|p| p.contains(narf_memory::RegionPerms::WRITE));
        let file_backed = as_ref
            .perms_covering(base, len)
            .is_some_and(|p| p.contains(narf_memory::RegionPerms::FILE_DEMAND));
        if !writable && !file_backed {
            ctx.set_return(errno_ret(EPERM));
            return;
        }
    }

    if refused.is_some() {
        if len != 0 {
            let _ = match advice {
                MADV_DONTNEED => as_ref.madvise_dontneed(base, len),
                MADV_FREE => as_ref.madvise_free(base, len),
                _ => madvise_cold(&as_ref, base, len, advice == MADV_PAGEOUT),
            };
        }
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    match advice {
        // MADV_FREE is LAZY: resident pages are marked discardable (clean +
        // LAZYFREE leaf) but stay mapped, so a freed-then-reused page becomes
        // dirty in hardware on x86_64, and by one short fault on aarch64, instead
        // of paying the demand-fault + zero path per page. A marked page is among the
        // inactive ones of files, and reclaim discards it there if it is still clean, as
        // on Linux. MADV_DONTNEED keeps the eager release semantics ("next read
        // observes zeroes") that its contract requires.
        MADV_FREE => match as_ref.madvise_free(base, len) {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            Err(narf_memory::AddressSpaceError::AlignmentMismatch)
            | Err(narf_memory::AddressSpaceError::OutOfRange) => ctx.set_return(errno_ret(EINVAL)),
            Err(_) => ctx.set_return(errno_ret(ENOMEM)),
        },
        MADV_DONTNEED => match as_ref.madvise_dontneed(base, len) {
            Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
            // The range was validated above, so what is left is a coverage
            // failure: Linux's madvise_walk_vmas returns ENOMEM when the
            // request spans an unmapped gap.
            Err(narf_memory::AddressSpaceError::AlignmentMismatch)
            | Err(narf_memory::AddressSpaceError::OutOfRange) => ctx.set_return(errno_ret(EINVAL)),
            Err(_) => ctx.set_return(errno_ret(ENOMEM)),
        },
        // Guard markers (`madvise_guard_install` / `madvise_guard_remove`).
        // The walk mirrors `madvise_walk_vmas`: an invalid VMA (VM_SPECIAL,
        // hugetlb, or VM_LOCKED for install) is EINVAL, a hole ENOMEM after
        // the mapped parts were processed.
        MADV_GUARD_INSTALL | MADV_GUARD_REMOVE => {
            let result = if advice == MADV_GUARD_INSTALL {
                as_ref.madvise_guard_install(base, len)
            } else {
                as_ref.madvise_guard_remove(base, len)
            };
            match result {
                Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
                Err(narf_memory::AddressSpaceError::AlignmentMismatch)
                | Err(narf_memory::AddressSpaceError::OutOfRange) => {
                    ctx.set_return(errno_ret(EINVAL))
                }
                Err(_) => ctx.set_return(errno_ret(ENOMEM)),
            }
        }
        // MADV_WILLNEED: populate the page cache behind the range so the
        // caller's upcoming scan does not fault page by page (#731).
        // Coverage keeps the hint contract below — an unmapped range is
        // ENOMEM, as `madvise_walk_vmas` reports for hints too — and the
        // population itself is advisory: ranges with no generic-fallback
        // file owner (private, direct-provider) have nothing
        // to populate and stay a successful no-op. Private pages that are
        // swapped out are read into the swap cache.
        MADV_WILLNEED => {
            if as_ref.range_fully_mapped(base, len) {
                as_ref.read_swapped_pages(base, len);
                crate::mapped_file::populate_mapped_range(as_ref.identity(), base.as_u64(), len);
                // Record the batch (#737 step 2): if these pages are
                // later evicted, the first fault inside the range
                // restores the whole recorded range in one bulk
                // operation instead of the fixed fault-around window.
                crate::mapped_file::record_advice_range(as_ref.identity(), base.as_u64(), len);
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(errno_ret(ENOMEM));
            }
        }
        // MADV_POPULATE_READ / MADV_POPULATE_WRITE (Linux 5.14): fault
        // the whole range in now, as if the caller touched every page
        // for reading (resp. writing — COW splits included), and
        // report 0 only if the *entire* range ended up populated.
        // Unlike WILLNEED this is not a hint: the first page that cannot
        // be populated fails the call (ENOMEM for a hole; EFAULT where a
        // touch is a signal, as past a file's EOF; EINVAL for a segment
        // the caller may not populate this way, such as a read-only
        // mapping under POPULATE_WRITE or a device mapping), and pages
        // installed before the failure stay installed — the man page's
        // contract, not a rollback. The walk itself lives with the mapping owners
        // (`mapped_file::populate_range`); it composes the #735 cache
        // population with the #737 batch installation and verifies
        // every page afterwards, because the batch alone is advisory.
        MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
            match crate::mapped_file::populate_range(
                &as_ref,
                base.as_u64(),
                len,
                advice == MADV_POPULATE_WRITE,
            ) {
                Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
                Err(crate::mapped_file::PopulateError::Invalid) => {
                    ctx.set_return(errno_ret(EINVAL))
                }
                Err(crate::mapped_file::PopulateError::NoMemory) => {
                    ctx.set_return(errno_ret(ENOMEM))
                }
                Err(crate::mapped_file::PopulateError::Fault) => ctx.set_return(errno_ret(EFAULT)),
                Err(crate::mapped_file::PopulateError::Killed) => ctx.set_return(errno_ret(EINTR)),
            }
        }
        // `madvise_cold` and `madvise_pageout`. A mapping that is locked in memory ends
        // them with -EINVAL (`can_madv_lru_vma`), the ones before it done; a hole is
        // -ENOMEM after the rest.
        MADV_COLD | MADV_PAGEOUT => {
            match madvise_cold(&as_ref, base, len, advice == MADV_PAGEOUT) {
                Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
                Err(narf_memory::AddressSpaceError::Unmapped) => {
                    ctx.set_return(errno_ret(ENOMEM));
                }
                Err(_) => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        // `ksm_madvise` on every mapped VMA of the range; a hole still
        // reports -ENOMEM after them, as for the hints below.
        MADV_MERGEABLE | MADV_UNMERGEABLE => {
            match narf_memory::ksm::madvise(&as_ref, base.as_u64(), len, advice == MADV_MERGEABLE) {
                Ok(()) if as_ref.range_fully_mapped(base, len) => {
                    ctx.set_return(SyscallReturn::ok(0))
                }
                Ok(()) => ctx.set_return(errno_ret(ENOMEM)),
                // `madvise_vma_behavior`: `if (error == -ENOMEM) error =
                // -EAGAIN;`.
                Err(narf_memory::ksm::KsmError::NoMemory) => ctx.set_return(errno_ret(EAGAIN)),
                Err(_) => ctx.set_return(errno_ret(EINVAL)),
            }
        }
        // `madvise_update_vma` behaviours: each sets or clears a flag of
        // every VMA in the range (`VM_SEQ_READ`, `VM_RAND_READ`,
        // `VM_HUGEPAGE`, `VM_NOHUGEPAGE`), splitting the first and last
        // where it changes them. A driver's `vm_ops->may_split` can refuse
        // (`perf_mmap_may_split` always does): `madvise_walk_vmas` returns
        // that EINVAL at once, ahead of any hole's ENOMEM. The first two go to
        // the other mappings too, where reclaim looks at them. NARF does not act
        // on the last two; it keeps them only for such mappings, to know when a
        // split would be refused.
        MADV_NORMAL | MADV_SEQUENTIAL | MADV_RANDOM | MADV_HUGEPAGE | MADV_NOHUGEPAGE => {
            use narf_memory::{AddressSpaceError, VmaAdvice};
            const VM_SEQ_READ: u8 = 1 << 0;
            const VM_RAND_READ: u8 = 1 << 1;
            const VM_HUGEPAGE: u8 = 1 << 2;
            const VM_NOHUGEPAGE: u8 = 1 << 3;
            let advise = |flags: u8| match advice {
                MADV_NORMAL => flags & !(VM_RAND_READ | VM_SEQ_READ),
                MADV_SEQUENTIAL => (flags & !VM_RAND_READ) | VM_SEQ_READ,
                MADV_RANDOM => (flags & !VM_SEQ_READ) | VM_RAND_READ,
                MADV_HUGEPAGE => (flags & !VM_NOHUGEPAGE) | VM_HUGEPAGE,
                _ => (flags & !VM_HUGEPAGE) | VM_NOHUGEPAGE,
            };
            let start = base.as_u64();
            if crate::mapped_file::madvise_unsplittable(
                as_ref.identity(),
                start,
                start + len,
                advise,
            )
            .is_err()
            {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            let kept = match advice {
                MADV_NORMAL => Some(VmaAdvice::Normal),
                MADV_SEQUENTIAL => Some(VmaAdvice::Sequential),
                MADV_RANDOM => Some(VmaAdvice::Random),
                _ => None,
            };
            let done = kept.map_or(Ok(()), |kept| {
                crate::mapped_file::madvise_vma_flag(&as_ref, start, start + len, kept)
            });
            ctx.set_return(match done {
                Ok(()) if as_ref.range_fully_mapped(base, len) => SyscallReturn::ok(0),
                Ok(()) => errno_ret(ENOMEM),
                Err(AddressSpaceError::AlignmentMismatch) => errno_ret(EINVAL),
                Err(_) => errno_ret(EAGAIN),
            });
        }
        // `madvise_vma_behavior`: set or clear `VM_DONTDUMP`, `VM_DONTCOPY` or
        // `VM_WIPEONFORK` on every mapping of the range, cutting the first and
        // last. The first mapping the advice is not for (`MADV_WIPEONFORK` on
        // a shared or file mapping, `MADV_DODUMP` and `MADV_DOFORK` on a
        // device's) ends it with EINVAL, the ones before it changed. "madvise()
        // returns EAGAIN if kernel resources, such as slab, are temporarily
        // unavailable", which a full `vm.max_map_count` counts as. A hole is
        // ENOMEM after the mapped parts.
        MADV_DONTDUMP | MADV_DODUMP | MADV_DONTFORK | MADV_DOFORK | MADV_WIPEONFORK
        | MADV_KEEPONFORK => {
            use narf_memory::VmaAdvice;
            let kept = match advice {
                MADV_DONTDUMP => VmaAdvice::DontDump,
                MADV_DODUMP => VmaAdvice::DoDump,
                MADV_DONTFORK => VmaAdvice::DontFork,
                MADV_DOFORK => VmaAdvice::DoFork,
                MADV_WIPEONFORK => VmaAdvice::WipeOnFork,
                _ => VmaAdvice::KeepOnFork,
            };
            let start = base.as_u64();
            match crate::mapped_file::madvise_vma_flag(&as_ref, start, start + len, kept) {
                Ok(()) if as_ref.range_fully_mapped(base, len) => {
                    ctx.set_return(SyscallReturn::ok(0))
                }
                Ok(()) => ctx.set_return(errno_ret(ENOMEM)),
                Err(narf_memory::AddressSpaceError::AlignmentMismatch) => {
                    ctx.set_return(errno_ret(EINVAL))
                }
                Err(_) => ctx.set_return(errno_ret(EAGAIN)),
            }
        }
        // The remaining values are performance hints only, and a successful
        // no-op preserves their contract.
        //
        // `madvise_walk_vmas` runs for hints too, and reports a hole as
        // -ENOMEM whether the range starts in one (`if (!vma) return
        // -ENOMEM;`) or merely crosses one (`unmapped_error = -ENOMEM`, after
        // which the walk carries on). The hint itself is a no-op here, so
        // coverage is the only thing left to decide.
        //
        // Reporting 0 for an unmapped range is not a harmless lie: a caller
        // that madvises a region it believes it owns uses ENOMEM to discover
        // that it does not, and a success tells it the opposite.
        _ => {
            if as_ref.range_fully_mapped(base, len) {
                ctx.set_return(SyscallReturn::ok(0));
            } else {
                ctx.set_return(errno_ret(ENOMEM));
            }
        }
    }
}
