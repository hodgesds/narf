// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `msync(addr, len, flags)` — validate VMA coverage and, for MS_SYNC,
/// commit fallback file-backed MAP_SHARED pages. MS_ASYNC does not start I/O.
///
/// `mm/msync.c::SYSCALL_DEFINE3(msync)` fixes both the codes and their order:
///
/// ```text
///     int error = -EINVAL;
///     if (flags & ~(MS_ASYNC | MS_INVALIDATE | MS_SYNC))  goto out;
///     if (offset_in_page(start))                          goto out;
///     if ((flags & MS_ASYNC) && (flags & MS_SYNC))        goto out;
///     error = -ENOMEM;
///     len = (len + ~PAGE_MASK) & PAGE_MASK;
///     end = start + len;
///     if (end < start)                                    goto out;
///     error = 0;
///     if (end == start)                                   goto out;
///     ... /* unmapped gap in [start,end) => -ENOMEM */
/// ```
///
/// The `end == start` arm is a **success**, taken before any VMA is looked
/// up: a caller that flushes a computed sub-range and rounds down to nothing
/// (a database committing a partial page, or a mmap'd log writer whose dirty
/// window is empty) gets 0, not ENOMEM. ENOMEM from msync means "part of that
/// range is not mapped any more", which such a caller answers by re-mmapping
/// the file — an expensive and wrong reaction to an empty flush.
///
/// `flags` is an `int`, so only the low 32 bits are the caller's request.
pub(crate) fn sys_msync(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let addr = a.arg0;
    const MS_ASYNC: u32 = 1;
    const MS_INVALIDATE: u32 = 2;
    const MS_SYNC: u32 = 4;
    let flags = a.arg2 as u32;
    if addr & 0xFFF != 0
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & MS_ASYNC != 0 && flags & MS_SYNC != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `len = (len + ~PAGE_MASK) & PAGE_MASK` wraps to zero for a length in
    // the last page of the address space, which Linux then folds into the
    // `end == start` success arm rather than reporting an error.
    let len = a.arg1.wrapping_add(0xFFF) & !0xFFF;
    let end = addr.wrapping_add(len);
    if end < addr {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    if end == addr {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // No AddressSpace can contain a VMA outside the canonical user half, so
    // find_vma would fail there. Return the required ENOMEM before cloning
    // the current AS for the high addresses mmapfixed probes on every pass.
    if end > AddressSpace::USER_HALF_END {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // `mm/msync.c`, inside the per-VMA walk:
    //
    //     if ((flags & MS_INVALIDATE) && (vma->vm_flags & VM_LOCKED)) {
    //             error = -EBUSY;
    //             goto out_unlock;
    //     }
    //
    // The `goto` is immediate, so EBUSY OUTRANKS the -ENOMEM the loop defers
    // for a partially-unmapped range (`unmapped_error`). Checking coverage
    // first would report ENOMEM for a range that is both locked and ragged,
    // and MS_INVALIDATE's whole contract is that it may discard clean pages —
    // a caller told ENOMEM would widen its range and try again, while EBUSY
    // says the discard can never be honoured here.
    let Some(as_ref) = current_address_space() else {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    };
    if flags & MS_INVALIDATE != 0 {
        let locked = as_ref
            .perms_intersecting(VirtAddr::new(addr), len)
            .iter()
            .any(|p| p.contains(narf_memory::RegionPerms::LOCKED));
        if locked {
            ctx.set_return(errno_ret(EBUSY));
            return;
        }
    }
    // msync validates VMAs, including lazy and PROT_NONE mappings. It does
    // not need mincore's per-page bitmap or a hardware page-table walk.
    if !as_ref.range_fully_mapped(VirtAddr::new(addr), len) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // Linux mm/msync.c starts writeback only for MS_SYNC. MS_ASYNC, flags=0,
    // and MS_INVALIDATE alone still validate coverage but do not initiate I/O.
    if flags & MS_SYNC == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    match crate::mapped_file::flush_current_range(addr, len) {
        // A flush a fatal signal cut short stops early and reports nothing
        // wrong; the pages it did not reach stay dirty for the flusher. The
        // caller is dying, but the answer must not claim the range is
        // durable.
        Ok(()) if crate::handlers::current_task_fatal_signal_pending() => {
            ctx.set_return(errno_ret(EINTR))
        }
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(error) => ctx.set_return(errno_ret(copy_fs_errno(error))),
    }
}
