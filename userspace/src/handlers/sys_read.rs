// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(super) fn park_blocking_read(
    ctx: &mut dyn TrapContext,
    ops: &dyn narf_filesystem::FileOps,
) -> bool {
    // Before the look at the file, which is not to be waited on once it is hung
    // up: a hangup after that ends the park.
    let tty_id = ops.tty_id().unwrap_or(0);
    let hangups = narf_filesystem::console_tty::port_by_id(tty_id).map_or(0, |port| port.hangups());
    if ops.block_on_input() {
        if let (Some(uctx), Some(hook)) = (
            crate::user_task::current_user_task(),
            crate::user_task::yield_hook(),
        ) {
            #[cfg(target_arch = "x86_64")]
            const SYSCALL_INSN_LEN: u64 = 2;
            #[cfg(target_arch = "aarch64")]
            const SYSCALL_INSN_LEN: u64 = 4;
            ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
            // SAFETY: live per-task context, exclusively held in syscall.
            unsafe {
                let uc = &*uctx;
                uc.console_read_tty
                    .store(tty_id, core::sync::atomic::Ordering::Release);
                uc.console_read_hangups
                    .store(hangups, core::sync::atomic::Ordering::Release);
                uc.console_read_pending
                    .store(true, core::sync::atomic::Ordering::Release);
                // The rewound read is restart-pending, so a signal that
                // ends the park completes it as -EINTR unless SA_RESTART.
                uc.syscall_restart_kind.store(
                    crate::user_task::SYSCALL_RESTART_SYS,
                    core::sync::atomic::Ordering::Release,
                );
                uc.syscall_parked_restarting
                    .store(true, core::sync::atomic::Ordering::Release);
                ctx.save_user_state(uc.state.get() as *mut u8);
                *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
                if narf_scheduler::stackful::user_own_stack_enabled() {
                    own_stack_block(ctx);
                    return true;
                }
                hook(uctx);
            }
        }
        return false;
    }
    park_reexecute_on_fd(
        ctx,
        ops,
        narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
    )
}

/// End a read or a write that a signal or the freezer stopped before it did anything
/// ([`narf_filesystem::FsError::Restart`], Linux's `-ERESTARTSYS`): the
/// task freezes here if it has to (`try_to_freeze` in `get_signal`), and
/// the call runs again from its original arguments, unless a handler
/// without `SA_RESTART` makes it `-EINTR` on the way out
/// ([`restart_interrupted_syscall`]).
pub(super) fn restart_read(ctx: &mut dyn TrapContext) {
    if let Some(uctx) = crate::user_task::current_user_task() {
        crate::user_task::refrigerator(uctx);
    }
    restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS);
}

pub(super) enum TransactionalReadError {
    WouldBlock,
    User(u64),
    BadFd,
}

/// Read(2)-path readahead (#743): after a successful regular-file
/// read, let the open file description's on-demand read-ahead state
/// (Linux `file_ra_state`, [`crate::fd::readahead`]) decide what to
/// populate in the shared page cache ahead of the stream, through #735's
/// [`crate::mapped_file::populate_file_cache`]. The window is sized from
/// the backing disk's `read_ahead_kb`.
///
/// This is populate-ahead only: the bytes the caller just received
/// came through the ordinary authoritative `FileOps::read` path, and
/// nothing here changes what any read returns. The win is for what
/// comes next — a later read whose filesystem consults the cache, a
/// later mmap fault (which finds the page already present and does no
/// device I/O), and the clustered fills `populate_file_cache` itself
/// performs page by page through the fault path's machinery.
///
/// Exclusions mirror the cache's own retention rules: streams and
/// non-regular files have no page-cache stream to feed; an `O_DIRECT`
/// description bypasses the cache by contract and leaves its read-ahead
/// state alone (Linux's direct path never touches `f_ra`); files that
/// cannot retain idle cache pages — no cache generation, or a direct
/// `mmap_fault` provider whose pages never consult this cache — are
/// no-ops inside `populate_file_cache`, so the state is not even
/// tracked for them.
pub(super) fn note_read_for_readahead(endpoint: &super::CopyFdEndpoint, start: u64, read: usize) {
    if read == 0 || endpoint.ops.is_stream() {
        return;
    }
    if endpoint.status_flags & crate::fd::O_DIRECT != 0 {
        // Direct I/O bypasses the page cache and leaves `f_ra` alone.
        return;
    }
    if endpoint.ops.stat().mode.file_type != narf_filesystem::FileType::File {
        return;
    }
    // Populate through the pinned file — the same object a mapping of
    // this fd faults through — so the pages land under the identity
    // later faults look up (the `sys_readahead` discipline).
    let pinned = endpoint
        .ops
        .mmap_pinned_file(narf_lib::tcb_arena::TcbArc::clone(&endpoint.ops));
    if pinned.supports_mmap_fault() || pinned.mmap_cache_generation().is_none() {
        return;
    }
    init_file_readahead(endpoint, narf_filesystem::FileType::File);
    for (offset, len) in endpoint.description.note_readahead_read(start, read as u64) {
        crate::mapped_file::populate_file_cache(&pinned, offset, len);
    }
}

/// The same for a file whose filesystem fills the page cache itself
/// ([`narf_filesystem::FileOps::read_ahead`]), before a read of `count` bytes at
/// `start` (`filemap_get_pages`): what the read needs comes with what is read
/// ahead of it.
pub(super) fn read_ahead_of(endpoint: &super::CopyFdEndpoint, start: u64, count: usize) {
    let cached = endpoint.status_flags & crate::fd::O_DIRECT == 0;
    if !cached || endpoint.ops.read_ahead_pages().is_none() {
        return;
    }
    init_file_readahead(endpoint, narf_filesystem::FileType::File);
    let needed = start.saturating_add(count as u64);
    for (offset, len) in (endpoint.description).note_readahead_read(start, count as u64) {
        let end = offset.saturating_add(len);
        // A window right after the read began with it.
        let from = if offset <= needed.next_multiple_of(4096) {
            start.min(offset)
        } else {
            offset
        };
        let ops = endpoint.ops.clone();
        let ahead = async move { ops.read_ahead(from, end - from, needed).await };
        // What does not come is asked for again by whoever needs it.
        if crate::killable_wait::wait(alloc::boxed::Box::pin(ahead)).is_err() {
            return;
        }
    }
}

/// `file_ra_state_init` on first use: the read-ahead limits of the disk
/// the file lives on (its mount's device, `/sys/block/<disk>/queue/
/// read_ahead_kb`) — or, for a block device node, of that disk itself
/// (the bdev inode's mapping) — and `bdi_init`'s defaults for a file on no
/// disk. A filesystem that reads ahead itself has a limit of its own.
pub(super) fn init_file_readahead(
    endpoint: &super::CopyFdEndpoint,
    file_type: narf_filesystem::FileType,
) {
    use crate::fd::readahead::Bdi;
    let description = &endpoint.description;
    if !description.readahead_needs_device() {
        return;
    }
    if let Some(ra_pages) = endpoint.ops.read_ahead_pages() {
        description.init_readahead(Bdi {
            ra_pages,
            ..Bdi::DEFAULT
        });
        return;
    }
    let bdi = description
        .name()
        .and_then(|name| {
            if file_type == narf_filesystem::FileType::Block {
                Some(alloc::string::String::from(&*name.path))
            } else {
                current_mount_devname_at(&name.path)
            }
        })
        .and_then(|dev| {
            let disk = dev.strip_prefix("/dev/").unwrap_or(&dev);
            narf_block::knobs::ra_pages_of(disk)
        })
        .map_or(Bdi::DEFAULT, |(ra_pages, io_pages)| Bdi {
            ra_pages,
            io_pages,
        });
    description.init_readahead(bdi);
}

/// Pipe/FIFO reads must not dequeue bytes before the guarded user copy. A
/// prior range check cannot exclude a concurrent unmap; these concrete stream
/// surfaces hold the prefix stable and commit consumption only after copy.
pub(super) fn transactional_stream_read(
    ops: &dyn narf_filesystem::FileOps,
    max: usize,
    copy: impl FnMut(&[u8]) -> Result<(), u64>,
) -> Option<Result<usize, TransactionalReadError>> {
    if let Some(pipe) = ops
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::pipe::PipeRead>())
    {
        return Some(pipe.read_to_user(max, copy).map_err(|error| match error {
            crate::pipe::VmspliceDrainError::WouldBlock => TransactionalReadError::WouldBlock,
            crate::pipe::VmspliceDrainError::User(errno) => TransactionalReadError::User(errno),
        }));
    }
    if let Some(fifo) = ops
        .as_any()
        .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>())
    {
        return Some(
            poll_blocking(fifo.read_to_user(max, copy))
                .unwrap_or(Err(narf_filesystem::fifo::VmspliceDrainError::WouldBlock))
                .map_err(|error| match error {
                    narf_filesystem::fifo::VmspliceDrainError::WouldBlock => {
                        TransactionalReadError::WouldBlock
                    }
                    narf_filesystem::fifo::VmspliceDrainError::User(errno) => {
                        TransactionalReadError::User(errno)
                    }
                    narf_filesystem::fifo::VmspliceDrainError::BadFd => {
                        TransactionalReadError::BadFd
                    }
                }),
        );
    }
    None
}

/// `fanotify_read` of the file `endpoint`, into each of the buffers `parts` (address
/// and length) in turn. An event's descriptors are installed with it, once the
/// caller has its metadata, so it is read in one piece. False for another file.
pub(super) fn read_fanotify(
    ctx: &mut dyn TrapContext,
    endpoint: &super::CopyFdEndpoint,
    parts: &[(u64, usize)],
) -> bool {
    use crate::fsnotify::fanotify::read::FanotifyFile;
    let file = endpoint.ops.as_any();
    let Some(file) = file.and_then(|file| file.downcast_ref::<FanotifyFile>()) else {
        return false;
    };
    let mut total = 0;
    for &(ptr, len) in parts {
        let read = file.read_to(len, |at, bytes| {
            let to = ptr + at as u64;
            validate_fanotify_copy_range(to, bytes.len())?;
            // SAFETY: the range was validated; the guarded copy catches a change of
            // the protection meanwhile, before any descriptor is installed.
            unsafe { copy_to_user(to, bytes) }
        });
        match read {
            Ok(read) => {
                total += read;
                if read != len {
                    break;
                }
            }
            Err(_) if total != 0 => break,
            Err(EAGAIN) if !endpoint.nonblocking() => {
                if has_interrupting_signal(current_task_id()) {
                    ctx.set_return(errno_ret(EINTR));
                } else if !park_blocking_read(ctx, endpoint.ops.as_ref()) {
                    ctx.set_return(errno_ret(EAGAIN));
                }
                return true;
            }
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return true;
            }
        }
    }
    ctx.set_return(SyscallReturn::ok(total as u64));
    true
}

/// One message of a device that passes them whole ([`MessageOps`]), which `copy`
/// puts into the caller's buffer, each part at its offset. The result is its
/// length or a positive errno.
///
/// [`MessageOps`]: narf_filesystem::MessageOps
pub(super) fn read_message(
    device: &dyn narf_filesystem::MessageOps,
    count: usize,
    mut copy: impl FnMut(usize, &[u8]) -> Result<(), u64>,
) -> Result<usize, i64> {
    device
        .read_message(count, &mut |at, part| {
            copy(at, part).map_err(|_| narf_filesystem::FsError::BadAddress)
        })
        .map_err(copy_fs_errno)
}

/// [`read_message`] for `read(2)` and `readv(2)`: a blocking caller sleeps until
/// there is a message.
#[inline(never)]
pub(super) fn read_message_or_park(
    ctx: &mut dyn TrapContext,
    endpoint: &super::CopyFdEndpoint,
    device: &dyn narf_filesystem::MessageOps,
    count: usize,
    copy: impl FnMut(usize, &[u8]) -> Result<(), u64>,
) {
    match read_message(device, count, copy) {
        Ok(read) => {
            endpoint.accessed();
            ctx.set_return(SyscallReturn::ok(read as u64));
        }
        Err(errno) if waits_for_message(endpoint, errno) => wait_for_message(ctx, endpoint),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// Whether a read that ended with `errno` found no message and has to wait for
/// one: `fuse_dev_do_read` looks at `O_NONBLOCK` alone, whatever the call.
pub(super) fn waits_for_message(endpoint: &super::CopyFdEndpoint, errno: i64) -> bool {
    errno == EAGAIN && !endpoint.nonblocking() && endpoint.ops.message_ops().is_some()
}

/// Sleep until there is a message, then let the call be issued again.
#[inline(never)]
pub(super) fn wait_for_message(ctx: &mut dyn TrapContext, endpoint: &super::CopyFdEndpoint) {
    if has_interrupting_signal(current_task_id()) {
        ctx.set_return(errno_ret(EINTR));
    } else if !park_blocking_read(ctx, endpoint.ops.as_ref()) {
        ctx.set_return(SyscallReturn::ok(0));
    }
}

/// `read(fd, buf, count)` with Linux `vfs_read` ordering and partial progress.
pub(crate) fn sys_read(ctx: &mut dyn TrapContext) {
    let fd = ctx.args().arg0 as u32;
    vfs_read(ctx);
    socket_transferred(ctx, fd, crate::fsnotify::bits::ACCESS);
}

fn vfs_read(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd_num = args.arg0 as u32;
    let user_ptr = args.arg1;
    let requested = args.arg2 as usize;
    let task = current_task_id();

    let Some(endpoint) = copy_fd_endpoint(task, fd_num) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if !endpoint.readable() {
        ctx.set_return(errno_ret(EBADF));
        return;
    }
    if let Err(errno) = validate_rw_user_range(user_ptr, requested) {
        ctx.set_return(errno_ret(errno as i64));
        return;
    }
    // `vfs_read` has no zero-count shortcut: after access_ok and
    // rw_verify_area it calls `f_op->read`, which for a directory is
    // `generic_read_dir` -> -EISDIR even for `read(dirfd, NULL, 0)`.
    if endpoint.ops.as_dir().is_some() {
        ctx.set_return(errno_ret(EISDIR));
        return;
    }
    let count = core::cmp::min(requested, LINUX_MAX_RW_COUNT);
    // An object with a synchronous entry sees an empty request too, as
    // `f_op->read` does (`eventfd_read`: under eight bytes is -EINVAL), and so
    // does one that passes whole messages (`fuse_dev_do_read`).
    if count == 0 && !endpoint.ops.sync_io() && endpoint.ops.message_ops().is_none() {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    // Resolve the pipe once, before socket-family probes and Arc cloning.
    if let Some(pipe) = crate::pipe::Endpoint::from_file(endpoint.ops.as_ref()) {
        read_pipe_user(ctx, &endpoint, &pipe, count, |offset, src, len| {
            // SAFETY: the queue retains this raw source and the scalar
            // destination range was validated before pipe lookup.
            unsafe { copy_raw_to_user(user_ptr + offset as u64, src, len) }
        });
        return;
    }

    // An object with a synchronous entry — an eventfd counter — is read into
    // a buffer on this stack: no staging `Vec`, no boxed future. Linux
    // `eventfd_read` (fs/eventfd.c) is the same straight call. A read that
    // has to wait sleeps until the object is readable and is issued again.
    if endpoint.ops.sync_io() {
        if let Some(io) = endpoint.ops.user_io() {
            // `sg_check_file_access`.
            if !endpoint
                .description
                .opener()
                .is_some_and(|c| c.is_current(task))
            {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            let status_flags = endpoint.status_flags;
            let context = handler_sys_ioctl::DeviceIoctlContext::new(status_flags);
            match narf_filesystem::ioctl_domain::scope_user_io(
                endpoint.ops.ioctl_domain(),
                &context,
                |context| io.read_user(user_ptr, count, context),
            ) {
                Ok(read) => {
                    if read != 0 {
                        endpoint.accessed();
                    }
                    ctx.set_return(SyscallReturn::ok(read));
                }
                Err(EAGAIN) if !endpoint.nonblocking() => {
                    if has_interrupting_signal(task) {
                        ctx.set_return(errno_ret(EINTR));
                        return;
                    }
                    // What the caller waits for may not be what is there to
                    // read, and a device that is gone says so all the time;
                    // then the readiness is no reason to look again.
                    const READY: u32 = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
                    let parked = if endpoint.ops.poll_readiness() & READY != 0 {
                        let deadline = narf_time::wall::monotonic_ns().saturating_add(10_000_000);
                        park_reexecute_on_io_until(ctx, deadline, false)
                    } else {
                        park_blocking_read(ctx, endpoint.ops.as_ref())
                    };
                    if !parked {
                        ctx.set_return(errno_ret(EAGAIN));
                    }
                }
                Err(errno) => ctx.set_return(errno_ret(errno)),
            }
            return;
        }
        let mut small = [0u8; narf_filesystem::SYNC_IO_MAX];
        let want = core::cmp::min(count, small.len());
        match endpoint.ops.read_now(&mut small[..want]) {
            Ok(read) => {
                let read = read.min(want);
                // SAFETY: the user range was validated above.
                if let Err(errno) = unsafe { copy_to_user(user_ptr, &small[..read]) } {
                    ctx.set_return(errno_ret(errno as i64));
                } else {
                    ctx.set_return(SyscallReturn::ok(read as u64));
                }
            }
            Err(narf_filesystem::FsError::WouldBlock) => {
                if endpoint.read_options().nonblocking {
                    ctx.set_return(errno_ret(EAGAIN));
                } else if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                } else if !park_blocking_read(ctx, endpoint.ops.as_ref()) {
                    ctx.set_return(SyscallReturn::ok(0));
                }
            }
            Err(error) => ctx.set_return(errno_ret(copy_fs_errno(error))),
        }
        return;
    }

    if let Some(device) = endpoint.ops.message_ops() {
        read_message_or_park(ctx, &endpoint, device, count, |at, part| {
            // SAFETY: the complete destination range was validated above.
            unsafe { copy_to_user(user_ptr + at as u64, part) }
        });
        return;
    }

    // AF_PACKET's read path can return protocol-specific errnos such as a
    // pending ENETDOWN. FileOps::read has no errno-preserving error carrier,
    // so run packet_recvmsg directly, as sock_read_iter does in Linux.
    if let Some(packet) = crate::socket::packet::packet_socket_of(endpoint.ops.as_ref()) {
        match packet.packet_read(count) {
            Ok(frame) => {
                // SAFETY: the complete destination range was validated above.
                if unsafe { copy_to_user(user_ptr, &frame) }.is_err() {
                    ctx.set_return(errno_ret(EFAULT));
                } else {
                    ctx.set_return(SyscallReturn::ok(frame.len() as u64));
                }
            }
            Err(e) if e == EAGAIN => {
                if endpoint.nonblocking() {
                    ctx.set_return(errno_ret(EAGAIN));
                } else if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                } else if !park_blocking_read(ctx, endpoint.ops.as_ref()) {
                    ctx.set_return(SyscallReturn::ok(0));
                }
            }
            Err(e) => ctx.set_return(errno_ret(e)),
        }
        return;
    }

    // read(2) on a kernel-TCP socket is `sock_read_iter` -> `tcp_recvmsg`
    // with no flags: the TCP errno (ECONNRESET, ETIMEDOUT, ...) is reported
    // as is, and a blocking read honours SO_RCVTIMEO (`sock_rcvtimeo`). The
    // generic FileOps path could do neither.
    if let Some(sock) = socket_from_file_ops(endpoint.ops.clone()) {
        if let Some(tcb) = sock.tcp_fast_path_id() {
            let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
            let nonblock = endpoint.nonblocking() || sock.is_nonblock();
            let Ok(mut staging) = try_zeroed_staging(count.min(1 << 20)) else {
                ctx.set_return(errno_ret(ENOMEM));
                return;
            };
            match narf_net::tcp_stack::recv_errno(tcb, &mut staging) {
                Ok(n) => {
                    // SAFETY: the complete destination range was validated above.
                    if n > 0 && unsafe { copy_to_user(user_ptr, &staging[..n]) }.is_err() {
                        ctx.set_return(errno_ret(EFAULT));
                    } else {
                        ctx.set_return(SyscallReturn::ok(n as u64));
                    }
                }
                Err(e) if e == EAGAIN as i32 => {
                    handler_sys_socket_recv::socket_recv_would_block(
                        ctx,
                        nonblock,
                        sock.as_ref(),
                        resumed,
                    );
                }
                Err(e) => ctx.set_return(errno_ret(e as i64)),
            }
            return;
        }
        // `sock_read_iter` -> `tls_sw_recvmsg`, with its errno.
        let nonblock = endpoint.nonblocking() || sock.is_nonblock();
        if handler_sys_socket_recv::tls_receives_in_passes(ctx, &sock, 0, nonblock) {
            let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
            let result = handler_sys_socket_recv::tls_recv(
                ctx,
                &sock,
                count,
                0,
                nonblock,
                resumed,
                (0, 0),
                |at, bytes| {
                    // SAFETY: the complete destination range was validated above.
                    unsafe { copy_to_user(user_ptr + at as u64, bytes) }.is_ok()
                },
            );
            match result {
                None => {}
                Some(Ok(n)) => ctx.set_return(SyscallReturn::ok(n as u64)),
                Some(Err(e)) => ctx.set_return(errno_ret(e.errno() as i64)),
            }
            return;
        }
        // An AF_UNIX stream is read straight from its ring, blocking or
        // not: `SocketFile::read` would box a future around the same
        // receive, behind a staging buffer of the caller's full length.
        if sock.domain == crate::socket::AF_UNIX
            && sock.kind == crate::socket::SOCK_STREAM
            && sock.is_unix_connected()
        {
            let nonblocking = endpoint.nonblocking() || sock.is_nonblock();
            let resumed = if nonblocking {
                None
            } else {
                handler_sys_socket_recv::sock_timeo_take(ctx, &sock)
            };
            handler_sys_socket_recv::unix_blocking_recv(
                ctx,
                &sock,
                user_ptr,
                count,
                resumed,
                nonblocking,
            );
            return;
        }
    }

    if let Err(denied) = tty_job_control(task, endpoint.ops.as_ref()) {
        denied.finish(ctx);
        return;
    }

    if read_fanotify(ctx, &endpoint, &[(user_ptr, count)]) {
        return;
    }
    if endpoint
        .ops
        .tty_id()
        .is_some_and(narf_filesystem::is_console_tty_id)
    {
        note_console_reader(task);
    }

    // Linux `fdget_pos`: only FMODE_ATOMIC_POS files lock their position.
    let _position_guard = if !endpoint.description.locks_position(endpoint.ops.as_ref()) {
        None
    } else {
        match poll_blocking(endpoint.description.position_lock.lock()) {
            Some(guard) => Some(guard),
            None => {
                ctx.set_return(errno_ret(EIO));
                return;
            }
        }
    };

    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let mut offset = endpoint.description.offset();
    let read_start = offset;
    // rw_verify_area(READ, file, &f_pos, count): f_pos + count past
    // LLONG_MAX is -EINVAL (streams pass ppos == NULL and skip this).
    if !endpoint.ops.is_stream() {
        if let Err(errno) = rw_verify_area_file(endpoint.ops.as_ref(), offset, requested) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        if let Err(errno) = endpoint.may_read(Some(offset), requested) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    let segment = ImportedRwIovec {
        base: user_ptr,
        len: count,
    };
    if let Err(errno) = direct_io_check(&endpoint, offset, &[segment]) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        let transactional = if let Some(pipe) = endpoint
            .ops
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::pipe::PipeRead>())
        {
            Some(
                pipe.read_direct_to_user(user_ptr + total as u64, want)
                    .map_err(|error| match error {
                        crate::pipe::VmspliceDrainError::WouldBlock => {
                            TransactionalReadError::WouldBlock
                        }
                        crate::pipe::VmspliceDrainError::User(errno) => {
                            TransactionalReadError::User(errno)
                        }
                    }),
            )
        } else {
            let mut copied = 0usize;
            transactional_stream_read(endpoint.ops.as_ref(), want, |bytes| {
                // SAFETY: read(2) validated the original range; this guarded
                // copy catches protection changes racing that validation.
                let result =
                    unsafe { copy_to_user(user_ptr + total as u64 + copied as u64, bytes) };
                if result.is_ok() {
                    copied += bytes.len();
                }
                result
            })
        };
        if let Some(outcome) = transactional {
            match outcome {
                Ok(0) => break,
                Ok(read) if read <= want => {
                    total += read;
                    if read < want {
                        break;
                    }
                    continue;
                }
                Ok(_) => {
                    if total == 0 {
                        ctx.set_return(errno_ret(EINVAL));
                        return;
                    }
                    break;
                }
                Err(TransactionalReadError::User(errno)) if total == 0 => {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
                Err(TransactionalReadError::BadFd) if total == 0 => {
                    ctx.set_return(errno_ret(EBADF));
                    return;
                }
                Err(TransactionalReadError::WouldBlock) if total == 0 => {
                    if endpoint.nonblocking() {
                        ctx.set_return(errno_ret(EAGAIN));
                        return;
                    }
                    if has_interrupting_signal(task) {
                        ctx.set_return(errno_ret(EINTR));
                        return;
                    }
                    if park_blocking_read(ctx, endpoint.ops.as_ref()) {
                        return;
                    }
                    ctx.set_return(SyscallReturn::ok(0));
                    return;
                }
                Err(_) => break,
            }
        }
        let mut staging = match try_zeroed_staging(want) {
            Ok(staging) => staging,
            Err(errno) if total == 0 => {
                ctx.set_return(errno_ret(errno));
                return;
            }
            Err(_) => break,
        };
        read_ahead_of(&endpoint, offset, want);
        // Poll the read future ONCE (Pending → WouldBlock) instead of
        // spin-pumping it in `poll_blocking` when either
        //   - the description is O_NONBLOCK on a stream/char device: it must
        //     never park; or
        //   - the source is a `nonblock_read_eagain` one (pty, eventfd,
        //     timerfd, signalfd, evdev, mqueue), which answers a read at once
        //     — data or WouldBlock — so a pump only burns its iteration budget
        //     before reporting the same WouldBlock. Pumping an evdev read
        //     is what once hung kwin's input loop before its event loop
        //     could present a frame.
        // Regular files keep the pump: they never EAGAIN, and their read
        // future may need several non-parking polls to fill from the page
        // cache. The empty case below then returns EAGAIN only for an
        // O_NONBLOCK description and parks until readable otherwise — Linux
        // `n_tty_read`, `eventfd_read`, `timerfd_read`, `signalfd_read` and
        // `evdev_read` all test `file->f_flags & O_NONBLOCK`.
        let options = endpoint.read_options();
        let poll_once_only = endpoint.ops.nonblock_read_eagain()
            || (options.nonblocking && endpoint.ops.is_stream());
        let outcome = if poll_once_only {
            let read_fut = endpoint
                .ops
                .read_with_options(offset, &mut staging, options);
            poll_once(read_fut).unwrap_or(Err(narf_filesystem::FsError::WouldBlock))
        } else {
            // `filemap_read`: a fatal signal ends the wait for the file's
            // data; the read itself finishes without this task.
            match crate::killable_wait::read(&endpoint.ops, offset, &mut staging, want, options) {
                Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
                Err(crate::killable_wait::Killed) => {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
            }
        };
        match outcome {
            Ok(0) => break,
            Ok(read) if read <= staging.len() => {
                // SAFETY: full destination was validated before FileOps.
                let copied = unsafe { copy_to_user(user_ptr + total as u64, &staging[..read]) };
                if let Err(errno) = copied {
                    if total == 0 {
                        ctx.set_return(errno_ret(errno as i64));
                        return;
                    }
                    break;
                }
                total += read;
                offset = offset.saturating_add(read as u64);
                if read < staging.len() {
                    break;
                }
            }
            Ok(_) => {
                if total == 0 {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                break;
            }
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                if options.nonblocking {
                    ctx.set_return(errno_ret(EAGAIN));
                    return;
                }
                if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
                if park_blocking_read(ctx, endpoint.ops.as_ref()) {
                    return;
                }
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
            Err(narf_filesystem::FsError::WouldBlock) => break,
            Err(narf_filesystem::FsError::Restart) if total == 0 => {
                drop(_position_guard);
                restart_read(ctx);
                return;
            }
            Err(error) => {
                if total == 0 {
                    ctx.set_return(errno_ret(copy_fs_errno(error)));
                    return;
                }
                keep_reset(&endpoint.ops, error);
                break;
            }
        }
    }

    if !endpoint.ops.is_stream() {
        endpoint.description.set_offset(offset);
    }
    // Readahead population does device I/O of its own; it must not run
    // while this description's position lock is held, or a peer reader
    // sharing the description waits out the whole window fill.
    drop(_position_guard);
    // Mirror of the fifo wake in sys_write: draining a FIFO makes room, so a
    // writer parked on a full buffer must be re-enqueued now (see the helper).
    if total != 0 {
        endpoint.transferred(crate::fsnotify::bits::ACCESS);
        wake_fifo_io_waiters(endpoint.ops.as_ref());
    }
    note_read_for_readahead(&endpoint, read_start, total);
    endpoint.description.accessed(&*endpoint.ops);
    ctx.set_return(SyscallReturn::ok(total as u64));
}
