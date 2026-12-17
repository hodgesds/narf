// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

const MADV_NORMAL: i32 = 0;
const MADV_RANDOM: i32 = 1;
const MADV_SEQUENTIAL: i32 = 2;
const MADV_WILLNEED: i32 = 3;
const MADV_DONTNEED: i32 = 4;
const MADV_FREE: i32 = 8;
const MADV_DONTFORK: i32 = 10;
const MADV_DOFORK: i32 = 11;
const MADV_MERGEABLE: i32 = 12;
const MADV_UNMERGEABLE: i32 = 13;
const MADV_HUGEPAGE: i32 = 14;
const MADV_NOHUGEPAGE: i32 = 15;
const MADV_DONTDUMP: i32 = 16;
const MADV_DODUMP: i32 = 17;
const MADV_WIPEONFORK: i32 = 18;
const MADV_KEEPONFORK: i32 = 19;
const MADV_COLD: i32 = 20;
const MADV_PAGEOUT: i32 = 21;
const MADV_POPULATE_READ: i32 = 22;
const MADV_POPULATE_WRITE: i32 = 23;
const MADV_DONTNEED_LOCKED: i32 = 24;
const MADV_GUARD_INSTALL: i32 = 102;
const MADV_GUARD_REMOVE: i32 = 103;

/// `madvise(addr, len, advice)` — Linux syscall 28. The kernel honours
/// MADV_DONTNEED (4) and MADV_DONTNEED_LOCKED (24) as "release backing frames;
/// next access reads zero" and MADV_FREE (8) as Linux's lazy variant: pages are
/// marked discardable but stay mapped until memory pressure harvests the ones
/// never rewritten (`AddressSpace::madvise_free` / `discard_lazyfree_pages`).
/// MADV_WILLNEED (3) populates the page cache behind file-backed ranges (#731);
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
    let ret = match madvise_should_skip(args.arg0, args.arg1, args.arg2 as i32) {
        Err(errno) => errno_ret(errno),
        Ok(None) => SyscallReturn::ok(0),
        Ok(Some(len)) => match current_address_space() {
            None => no_address_space(),
            Some(space) => match do_madvise(&space, args.arg0, len, args.arg2 as i32) {
                Ok(()) => SyscallReturn::ok(0),
                Err(errno) => errno_ret(errno),
            },
        },
    };
    ctx.set_return(ret);
}

/// `mm/madvise.c::madvise_should_skip`: whether the request is an error, or has
/// nothing to do (`None`), and the page-aligned length of one that has.
pub(crate) fn madvise_should_skip(
    start: u64,
    len_in: u64,
    advice: i32,
) -> Result<Option<u64>, i64> {
    let accepted = matches!(
        advice,
        MADV_DONTNEED
            | MADV_DONTNEED_LOCKED
            | MADV_FREE
            | MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_MERGEABLE
            | MADV_UNMERGEABLE
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_COLD
            | MADV_PAGEOUT
            | MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
            | MADV_GUARD_INSTALL
            | MADV_GUARD_REMOVE
            | MADV_DONTFORK
            | MADV_DOFORK
            | MADV_WIPEONFORK
            | MADV_KEEPONFORK
            | MADV_DONTDUMP
            | MADV_DODUMP
    );
    // REMOVE, COLLAPSE, and unknown values have observable semantics beyond
    // a hint. Fail explicitly until those state machines exist. LINUX-GAP:
    // Linux accepts the named ones; only a genuinely unknown `advice` is
    // EINVAL there.
    if !accepted {
        return Err(EINVAL);
    }
    // `!PAGE_ALIGNED(start)`, `len_in && !PAGE_ALIGN(len_in)`, and the
    // `start + len < start` wrap — all EINVAL, all before the zero-length
    // success arm because Linux orders them that way.
    let len = len_in.wrapping_add(0xFFF) & !0xFFF;
    if start & 0xFFF != 0 || (len_in != 0 && len == 0) || start.checked_add(len).is_none() {
        return Err(EINVAL);
    }
    // `start + PAGE_ALIGN(len_in) == start` — nothing to do, and Linux says
    // so with 0 rather than consulting the address space at all.
    Ok((len != 0).then_some(len))
}

/// The start of the first mapping in `[lo, hi)` that `can_madvise_modify`
/// refuses to discard, or `hi`:
///
/// ```text
///     if (!vma_is_sealed(vma))        return true;   /* not sealed */
///     if (!is_discard(behavior))      return true;   /* not destructive */
///     if (!vma_is_anonymous(vma))     return true;   /* file-backed is fine */
///     if ((vma->vm_flags & VM_WRITE) && arch_vma_access_permitted(write))
///                                     return true;   /* could write anyway */
///     return false;
/// ```
///
/// Only a discard of a sealed anonymous mapping the caller cannot write is
/// refused, because that is the one case where madvise is the only way to
/// alter the contents — a discard is effectively a memset(0). A writable
/// mapping can be overwritten directly, so refusing the discard would protect
/// nothing, and file-backed pages come back from the file.
fn sealed_stop(space: &narf_memory::AddressSpace, lo: u64, hi: u64) -> u64 {
    use narf_memory::{PageAccess, RegionPerms};
    let id = space.identity();
    if handler_sys_mseal::first_sealed_in(id, lo, hi).is_none() {
        return hi;
    }
    space
        .regions_metadata_snapshot()
        .iter()
        .filter(|region| {
            let anonymous = region.kernel_page_kb == 4
                && !region.perms.contains(RegionPerms::FILE_DEMAND)
                && !region.perms.contains(RegionPerms::SHARED);
            let writable = region.perms.contains(RegionPerms::WRITE)
                && PageAccess::Write.permitted(region.perms);
            anonymous && !writable
        })
        .filter_map(|region| {
            let base = region.base.as_u64();
            let end = base.saturating_add(region.len);
            handler_sys_mseal::first_sealed_in(id, base.max(lo), end.min(hi))
        })
        .min()
        .unwrap_or(hi)
}

/// `mm/madvise.c::madvise_do_behavior` on `[start, start + len)`, which
/// [`madvise_should_skip`] let through. An error is the errno.
///
/// Every advice but the populating ones goes through `madvise_walk_vmas`: the
/// mapped parts of the range are advised in address order, a hole does not stop
/// that and makes the result ENOMEM, and the first mapping that refuses the
/// advice ends it with its error.
pub(crate) fn do_madvise(
    as_ref: &Arc<AddressSpace>,
    start: u64,
    len: u64,
    advice: i32,
) -> Result<(), i64> {
    use narf_memory::AddressSpaceError;

    let base = VirtAddr::new(start);
    let end = start + len;
    let covered = || {
        if as_ref.range_fully_mapped(base, len) {
            Ok(())
        } else {
            Err(ENOMEM)
        }
    };
    let walk_errno = |error| match error {
        AddressSpaceError::AlignmentMismatch | AddressSpaceError::OutOfRange => EINVAL,
        _ => ENOMEM,
    };
    match advice {
        // MADV_FREE is LAZY: resident pages are marked discardable (clean leaf
        // and `PageMarks::LAZY_FREE`) but stay mapped and writable, so a freed-then-reused
        // page re-dirties purely in hardware instead of paying the demand-
        // fault + zero path per page. Reclaim discards still-clean marked
        // pages first (see `discard_lazyfree_pages`), swap second — Linux's
        // shape. MADV_DONTNEED keeps the eager release semantics ("next read
        // observes zeroes") that its contract requires.
        //
        // Guard markers: `madvise_guard_install` / `madvise_guard_remove`.
        MADV_FREE | MADV_DONTNEED | MADV_DONTNEED_LOCKED | MADV_GUARD_INSTALL => {
            let stop = sealed_stop(as_ref, start, end);
            let discarded = match (advice, stop - start) {
                (_, 0) => Ok(()),
                (MADV_FREE, len) => as_ref.madvise_free(base, len),
                (MADV_DONTNEED, len) => as_ref.madvise_dontneed(base, len),
                (MADV_DONTNEED_LOCKED, len) => as_ref.madvise_dontneed_locked(base, len),
                (_, len) => as_ref.madvise_guard_install(base, len),
            };
            match discarded.map_err(walk_errno) {
                // The walk got as far as the sealed mapping.
                Ok(()) | Err(ENOMEM) if stop < end => Err(EPERM),
                result => result,
            }
        }
        MADV_GUARD_REMOVE => as_ref.madvise_guard_remove(base, len).map_err(walk_errno),
        // `madvise_update_vma` behaviours that set or clear `VM_DONTCOPY`,
        // `VM_WIPEONFORK` or `VM_DONTDUMP` of every VMA in the range, split
        // where the flag changes; `madvise_vma_behavior` refuses some VMAs
        // (EINVAL). Fork and core dumps read the flags. `MADV_DONTFORK` and
        // `MADV_WIPEONFORK` are discards to `can_madvise_modify` (a child
        // would not get the contents), so a sealed read-only anonymous
        // mapping ends them with EPERM, as for `MADV_DONTNEED`. A split
        // without memory is EAGAIN.
        MADV_DONTFORK | MADV_DOFORK | MADV_WIPEONFORK | MADV_KEEPONFORK | MADV_DONTDUMP
        | MADV_DODUMP => {
            use narf_memory::VmaFlagAdvice;
            let flag_advice = match advice {
                MADV_DONTFORK => VmaFlagAdvice::DontFork,
                MADV_DOFORK => VmaFlagAdvice::DoFork,
                MADV_WIPEONFORK => VmaFlagAdvice::WipeOnFork,
                MADV_KEEPONFORK => VmaFlagAdvice::KeepOnFork,
                MADV_DONTDUMP => VmaFlagAdvice::DontDump,
                _ => VmaFlagAdvice::DoDump,
            };
            let stop = if matches!(advice, MADV_DONTFORK | MADV_WIPEONFORK) {
                sealed_stop(as_ref, start, end)
            } else {
                end
            };
            let id = as_ref.identity();
            // The mappings whose driver refuses a split, held in place from
            // the check to the change.
            let result = crate::mapped_file::with_unsplittable_lock(id, || {
                let unsplittable: alloc::vec::Vec<(u64, u64)> =
                    crate::mapped_file::unsplittable_cuts(id, start, stop)
                        .into_iter()
                        .flatten()
                        .map(|cut| (cut.base, cut.base.saturating_add(cut.len)))
                        .collect();
                as_ref.madvise_vma_flags(base, stop - start, flag_advice, &unsplittable)
            })
            .map_err(|error| match error {
                AddressSpaceError::AlignmentMismatch | AddressSpaceError::OutOfRange => EINVAL,
                AddressSpaceError::AllocationFailed => EAGAIN,
                _ => ENOMEM,
            });
            match result {
                Ok(()) | Err(ENOMEM) if stop < end => Err(EPERM),
                result => result,
            }
        }
        // `madvise_cold` / `madvise_pageout`: age, or reclaim now, the pages
        // that only this process maps. A locked, device (`VM_PFNMAP`, a perf
        // ring) or hugetlb mapping ends the walk with EINVAL (`can_madv_lru_vma`).
        MADV_COLD => as_ref.madvise_cold(base, len).map_err(walk_errno),
        MADV_PAGEOUT => as_ref.madvise_pageout(base, len).map_err(walk_errno),
        // MADV_WILLNEED: populate the page cache behind the range so the
        // caller's upcoming scan does not fault page by page (#731). The
        // population is advisory: ranges with no generic-fallback
        // file owner (anonymous, private, direct-provider) have nothing
        // to populate and stay a successful no-op.
        MADV_WILLNEED => {
            crate::mapped_file::populate_mapped_range(as_ref.identity(), start, len);
            // Record the batch (#737 step 2): if these pages are
            // later evicted, the first fault inside the range
            // restores the whole recorded range in one bulk
            // operation instead of the fixed fault-around window.
            crate::mapped_file::record_advice_range(as_ref.identity(), start, len);
            covered()
        }
        // MADV_POPULATE_READ / MADV_POPULATE_WRITE (Linux 5.14): fault
        // the whole range in now, as if the caller touched every page
        // for reading (resp. writing — COW splits included), and
        // report 0 only if the *entire* range ended up populated.
        // Unlike WILLNEED this is not a hint: a hole, an unpopulatable
        // page, or a range running past a file's EOF fails the call
        // (ENOMEM; EINVAL for a segment the caller may not populate
        // this way, such as a read-only mapping under POPULATE_WRITE
        // or a device mapping), and pages installed before the
        // failure stay installed — the man page's contract, not a
        // rollback. The walk itself lives with the mapping owners
        // (`mapped_file::populate_range`); it composes the #735 cache
        // population with the #737 batch installation and verifies
        // every page afterwards, because the batch alone is advisory.
        MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
            crate::mapped_file::populate_range(as_ref, start, len, advice == MADV_POPULATE_WRITE)
                .map_err(|error| match error {
                    crate::mapped_file::PopulateError::Invalid => EINVAL,
                    crate::mapped_file::PopulateError::NoMemory => ENOMEM,
                })
        }
        // `ksm_madvise` on every mapped VMA of the range.
        MADV_MERGEABLE | MADV_UNMERGEABLE => {
            match narf_memory::ksm::madvise(as_ref, start, len, advice == MADV_MERGEABLE) {
                Ok(()) => covered(),
                Err(narf_memory::ksm::KsmError::NoMemory) => Err(ENOMEM),
                Err(_) => Err(EINVAL),
            }
        }
        // `madvise_update_vma` behaviours: each sets or clears a flag of
        // every VMA in the range (`VM_SEQ_READ`, `VM_RAND_READ`,
        // `VM_HUGEPAGE`, `VM_NOHUGEPAGE`), splitting the first and last
        // where it changes them. A driver's `vm_ops->may_split` can refuse
        // (`perf_mmap_may_split` always does): `madvise_walk_vmas` returns
        // that EINVAL at once, ahead of any hole's ENOMEM. NARF acts on none
        // of these flags; it keeps them only for such mappings, to know when
        // a split would be refused.
        MADV_NORMAL | MADV_SEQUENTIAL | MADV_RANDOM | MADV_HUGEPAGE | MADV_NOHUGEPAGE => {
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
            match crate::mapped_file::madvise_unsplittable(as_ref.identity(), start, end, advise) {
                Ok(()) => covered(),
                Err(_) => Err(EINVAL),
            }
        }
        // The remaining values are performance hints only. NARF has no
        // THP promotion or readahead policy for them to tune, so a successful
        // no-op preserves their contract, and coverage is the only thing left
        // to decide.
        //
        // Reporting 0 for an unmapped range is not a harmless lie: a caller
        // that madvises a region it believes it owns uses ENOMEM to discover
        // that it does not, and a success tells it the opposite.
        _ => covered(),
    }
}
