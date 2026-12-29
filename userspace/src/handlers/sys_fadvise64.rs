// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `posix_fadvise` advice values (`include/uapi/linux/fadvise.h`). NORMAL,
/// RANDOM, SEQUENTIAL and WILLNEED are architecture-independent; DONTNEED and
/// NOREUSE are 4/5 on s390 and 6/7 everywhere else. NARF targets x86_64 and
/// aarch64, so the 4/5 pair applies.
const POSIX_FADV_NORMAL: u64 = 0;
const POSIX_FADV_RANDOM: u64 = 1;
const POSIX_FADV_SEQUENTIAL: u64 = 2;
const POSIX_FADV_WILLNEED: u64 = 3;
const POSIX_FADV_DONTNEED: u64 = 4;
const POSIX_FADV_NOREUSE: u64 = 5;

/// `fadvise64(fd, offset, len, advice)` — access-pattern hint.
///
/// `mm/fadvise.c::ksys_fadvise64_64` resolves the fd (-EBADF), then
/// `generic_fadvise` applies:
///
/// ```text
///   if (S_ISFIFO(inode->i_mode)) return -ESPIPE;
///   if (!mapping || len < 0)     return -EINVAL;
///   ...
///   default:                     return -EINVAL;   /* unknown advice */
/// ```
///
/// The read-ahead advice acts on the description's `file_ra_state`
/// ([`crate::fd::readahead`]): NORMAL restores the disk's `read_ahead_kb`
/// window and clears `FMODE_RANDOM`, RANDOM sets it (no read-ahead),
/// SEQUENTIAL doubles the window, and WILLNEED populates the page cache for
/// the range now, at most `max(io_pages, ra_pages)` pages
/// (`force_page_cache_readahead`). DONTNEED and NOREUSE stay no-ops: NARF
/// does not drop clean pages on demand nor track reuse. An out-of-range
/// advice constant (a portability bug, or the s390 DONTNEED value on
/// x86_64) is -EINVAL, which is exactly how a caller discovers the mistake.
pub(crate) fn sys_fadvise64(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let offset = args.arg1;
    let len = args.arg2;
    let advice = args.arg3;
    let task = current_task_id();

    // `fdget`: an O_PATH descriptor is -EBADF, like an unopened slot.
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if endpoint.ops.stat().mode.file_type == narf_filesystem::FileType::Fifo {
        ctx.set_return(errno_ret(ESPIPE));
        return;
    }
    // `if (!mapping || len < 0 || offset < 0) return -EINVAL;`
    if (len as i64) < 0 || (offset as i64) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if !matches!(
        advice,
        POSIX_FADV_NORMAL
            | POSIX_FADV_RANDOM
            | POSIX_FADV_SEQUENTIAL
            | POSIX_FADV_WILLNEED
            | POSIX_FADV_DONTNEED
            | POSIX_FADV_NOREUSE
    ) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let file_type = endpoint.ops.stat().mode.file_type;
    if matches!(
        file_type,
        narf_filesystem::FileType::File | narf_filesystem::FileType::Block
    ) {
        use crate::fd::readahead::Advice;
        super::handler_sys_read::init_file_readahead(&endpoint, file_type);
        match advice {
            POSIX_FADV_NORMAL => endpoint.description.advise_readahead(Advice::Normal),
            POSIX_FADV_RANDOM => endpoint.description.advise_readahead(Advice::Random),
            POSIX_FADV_SEQUENTIAL => endpoint.description.advise_readahead(Advice::Sequential),
            POSIX_FADV_WILLNEED => force_readahead(&endpoint, offset, len),
            _ => {}
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `POSIX_FADV_WILLNEED` → `force_page_cache_readahead`: populate the
/// pages covering `offset .. offset + len` (`len` 0: to the end of the
/// file), at most the description's force limit, through the pinned file
/// a mapping of it faults through.
pub(super) fn force_readahead(endpoint: &super::CopyFdEndpoint, offset: u64, len: u64) {
    let first = offset & !0xfff;
    // `endbyte` is inclusive; a zero or overflowing length means EOF.
    let end = match offset.checked_add(len) {
        Some(end) if len != 0 => end,
        _ => u64::MAX,
    };
    let span = end.saturating_sub(first);
    let count = span.min(endpoint.description.readahead_force_limit());
    if endpoint.ops.read_ahead_pages().is_some() {
        let ops = endpoint.ops.clone();
        let ahead = async move { ops.read_ahead(first, count, end).await };
        // Advice: neither an error nor a fatal signal changes the answer.
        let _ = crate::killable_wait::wait(alloc::boxed::Box::pin(ahead));
        return;
    }
    let pinned = endpoint
        .ops
        .mmap_pinned_file(narf_lib::tcb_arena::TcbArc::clone(&endpoint.ops));
    crate::mapped_file::populate_file_cache(&pinned, first, count);
}
