// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The FileName constructor retains mount-root metadata consistently with
//! Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad, include/linux/fs.h::file::f_path
//! and fs/stat.c::vfs_statx_fd; the queue implementation is otherwise unchanged.
//!
//! POSIX message queues (`mq_*`), and the names that open files get.
//!
//! A queue descriptor is an fd-backed object living in the per-task fd table
//! like every other event-style fd. Resolution from an fd back to the underlying
//! object goes through the `FileOps::mq_queue_id` hook (mirroring
//! `pidfd_target_pid`) rather than a downcast.
//!
//! Message queues are Linux-shaped mqueuefs inodes held by
//! `narf_filesystem::mqueuefs`; `mq_open` and mounted `mqueue` instances share
//! those namespace-keyed objects.

use alloc::string::String;
use core::sync::atomic::Ordering;

use narf_filesystem::{mqueuefs, FileOps, MqueueAttr, MqueueOpenOptions};

use crate::fd::{self, names};
use crate::handlers::{copy_user_cstr, current_task_id};
use crate::syscall::{SyscallReturn, TrapContext};

use crate::errno::{to_ret as err, *};
use narf_lib::tcb_arena::TcbArc;

// open-flag bits we honour (shared with the generic open path).
const O_NONBLOCK: u64 = 0o4000;

// ════════════════════════════════════════════════════════════════════
// POSIX message queues
// ════════════════════════════════════════════════════════════════════

/// The open file of a queue: `fd_file(f)` in `ipc/mqueue.c`.
struct OpenQueue {
    /// Its open-description id, from the FileOps hook.
    id: u64,
    /// `f_flags & O_NONBLOCK`. The open file has it, whether it came from
    /// mq_open(2) or from a mounted mqueue filesystem.
    nonblock: bool,
}

/// The queue behind `mqd`. `fdget` does not see an `O_PATH` descriptor.
fn queue_of(task: u64, mqd: u32) -> Option<OpenQueue> {
    queue_for(task, mqd, |flags| flags & fd::O_PATH == 0)
}

/// [`queue_of`] a descriptor whose status flags `allow` what the caller is
/// about to do: "if (unlikely(!(fd_file(f)->f_mode & FMODE_READ))) return
/// -EBADF;", or FMODE_WRITE. The permissions of the queue were asked for the
/// access that the file was opened for, whether by mq_open(2) or by its name in
/// a mounted mqueue filesystem.
fn queue_for(task: u64, mqd: u32, allow: fn(u32) -> bool) -> Option<OpenQueue> {
    let file = fd::lookup(task, mqd)?;
    let flags = file.description.status_flags();
    if !allow(flags) {
        return None;
    }
    Some(OpenQueue {
        id: file.ops.mq_queue_id()?,
        nonblock: flags & fd::O_NONBLOCK != 0,
    })
}

pub(crate) fn set_fd_nonblock(task: u64, mqd: u32, enabled: bool) {
    if let Some(queue) = queue_of(task, mqd) {
        let _ = mqueuefs::set_nonblock(queue.id, enabled);
    }
}

fn read_i64(buf: &[u8]) -> i64 {
    i64::from_le_bytes(buf[..8].try_into().unwrap())
}

/// `task_tgid(current)`, who owns a notification: the ProcessId.
fn process_of(task: u64) -> u64 {
    crate::handlers::task_to_pid_raw(task).unwrap_or(task)
}

fn namespace_id(task: u64) -> u64 {
    #[cfg(feature = "container")]
    {
        crate::namespaces::current_ipc_namespace(task).id()
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        0
    }
}

/// Build a mount of the IPC namespace that the context was made in.
pub fn mount_namespace(
    made_in: &narf_filesystem::MadeIn,
) -> TcbArc<dyn narf_filesystem::FsInstance> {
    let namespace = made_in.ipc_ns();
    let namespace = namespace.unwrap_or_else(|| namespace_id(current_task_id()));
    TcbArc::new(narf_filesystem::MqueueFs::new(namespace))
}

fn mq_errno(error: narf_filesystem::MqueueError) -> i64 {
    use narf_filesystem::MqueueError;
    match error {
        MqueueError::NotFound => ENOENT,
        MqueueError::Exists => EEXIST,
        MqueueError::Invalid => EINVAL,
        MqueueError::NameTooLong => ENAMETOOLONG,
        MqueueError::PermissionDenied => 13,
        MqueueError::OperationNotPermitted => EPERM,
        MqueueError::NoSpace => ENOSPC,
        MqueueError::BadDescriptor => EBADF,
        MqueueError::MessageTooLarge => EMSGSIZE,
        MqueueError::WouldBlock => EAGAIN,
        MqueueError::Busy => 16,
        MqueueError::NoMemory => ENOMEM,
    }
}

/// Convert the Linux syscall ABI's leaf name into the POSIX-shaped name used
/// by the typed mqueue backend.  libc validates the public leading slash and
/// removes it before issuing `mq_open(2)` / `mq_unlink(2)`; Linux therefore
/// receives `"queue"`, not `"/queue"`, at this boundary.
fn backend_mq_name(syscall_name: &str) -> String {
    let mut name = String::with_capacity(syscall_name.len() + 1);
    name.push('/');
    name.push_str(syscall_name);
    name
}

fn timeout_deadline(timeout_ptr: u64) -> Result<Option<u64>, i64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let mut bytes = [0u8; 16];
    // SAFETY: the syscall supplied a `const struct timespec *`; the uaccess
    // helper validates and SMAP-brackets the fixed-size read.
    unsafe { crate::handlers::copy_from_user(&mut bytes, timeout_ptr) }.map_err(|_| EFAULT)?;
    let seconds = i64::from_ne_bytes(bytes[0..8].try_into().unwrap());
    let nanoseconds = i64::from_ne_bytes(bytes[8..16].try_into().unwrap());
    if seconds < 0 || !(0..1_000_000_000).contains(&nanoseconds) {
        return Err(EINVAL);
    }
    let absolute = i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds);
    let wall_now = narf_scheduler::narf_time::now_wall().as_nanos();
    let monotonic_now = narf_scheduler::narf_time::monotonic_ns();
    if absolute <= wall_now {
        return Ok(Some(monotonic_now));
    }
    let remaining = u64::try_from(absolute - wall_now).unwrap_or(u64::MAX);
    Ok(Some(monotonic_now.saturating_add(remaining)))
}

/// Handle the full/empty slow path. Linux interprets the supplied timeout as
/// an absolute CLOCK_REALTIME deadline. NARF parks and re-executes the syscall;
/// queue state is rechecked after a readiness wake or a 1ms safety deadline.
fn park_would_block(ctx: &mut dyn TrapContext, nonblock: bool, timeout_ptr: u64) {
    if nonblock {
        ctx.set_return(err(EAGAIN));
        return;
    }
    let absolute_deadline = match timeout_deadline(timeout_ptr) {
        Ok(deadline) => deadline,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    if absolute_deadline.is_some_and(|deadline| deadline <= now) {
        ctx.set_return(err(ETIMEDOUT));
        return;
    }
    if let (Some(user_task), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        let deadline = absolute_deadline
            .unwrap_or(u64::MAX)
            .min(now.saturating_add(1_000_000));
        #[cfg(target_arch = "x86_64")]
        let resume_rip = ctx.rip().wrapping_sub(2);
        #[cfg(target_arch = "aarch64")]
        let resume_rip = ctx.rip().wrapping_sub(4);
        ctx.set_rip(resume_rip);
        // SAFETY: `user_task` is the live task context. State is published
        // before the scheduler handoff, and no filesystem lock is held here.
        unsafe {
            let user = &*user_task;
            user.sleep_deadline_ns.store(deadline, Ordering::Release);
            user.net_io_wait.store(true, Ordering::Release);
            // Not an epoll park: a stale `epoll_wait_fd` from an earlier
            // epoll_wait would route this park's recheck to that epoll.
            user.epoll_wait_fd.store(0, Ordering::Release);
            user.durable_io_wait.store(false, Ordering::Release);
            user.epoll_park_gen
                .store(narf_net::readiness::generation(), Ordering::Release);
            // Keep the signalfd park guard's snapshot fresh on this net_io_wait
            // park too (see UserTaskCtx::signal_park_gen); without it a signal
            // pending during an mq wait would trip the guard's stale-generation
            // compare and spin.
            user.signal_park_gen.store(
                crate::handlers::signal_raise_generation(crate::handlers::current_task_id()),
                Ordering::Release,
            );
            ctx.save_user_state(user.state.get() as *mut u8);
            *user.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                crate::handlers::own_stack_block(ctx);
                return;
            }
            hook(user_task);
        }
    }
    // The kernel-test harness has no runnable user task to park.
    ctx.set_return(err(EAGAIN));
}

/// `mq_open(name, oflag, mode, attr)`.
pub fn sys_mq_open(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let name = match copy_user_cstr(a.arg0, 256) {
        Some(n) if !n.is_empty() => n,
        Some(_) => {
            ctx.set_return(err(EINVAL));
            return;
        }
        None => {
            ctx.set_return(err(EFAULT));
            return;
        }
    };
    let oflag = a.arg1 as u32;
    let attr_ptr = a.arg3;

    let attr = if attr_ptr != 0 {
        let mut buf = [0u8; 64];
        // SAFETY: attr_ptr is non-zero; copy_from_user range-validates and
        // SMAP-brackets the mq_attr prefix consumed by the kernel.
        if unsafe { crate::handlers::copy_from_user(&mut buf, attr_ptr) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
        Some(MqueueAttr {
            flags: read_i64(&buf[0..8]),
            maxmsg: read_i64(&buf[8..16]),
            msgsize: read_i64(&buf[16..24]),
            curmsgs: read_i64(&buf[24..32]),
        })
    } else {
        None
    };
    let task = current_task_id();
    let mode = a.arg2 as u16;
    let name = backend_mq_name(&name);
    let ns = namespace_id(task);
    // `do_mq_open` looks the name up and then runs `inode_permission` against
    // the inode it found, so the accessor is the per-inode one: a task in a
    // non-initial user namespace holds no DAC authority over a queue whose
    // owners that namespace cannot see (`capable_wrt_inode_uidgid`). With no
    // existing queue there is no inode yet and the plain identity is right.
    let accessor = match mqueuefs::owners_of(ns, &name) {
        Some((owner, group)) => crate::handlers::accessor_for_inode(task, owner, group),
        None => crate::handlers::current_accessor(task),
    };
    // The queue is made with a lock held: the memory cgroup has room before that.
    if !fd::room_to_open(task, 1) {
        ctx.set_return(err(ENOMEM));
        return;
    }
    let file = match mqueuefs::open(
        ns,
        &name,
        MqueueOpenOptions {
            flags: oflag,
            mode,
            umask: crate::handlers::current_umask() as u16,
            accessor,
            attr,
            // The namespace's `/proc/sys/fs/mqueue/*` values and the one
            // capability that relaxes them (`capable(CAP_SYS_RESOURCE)`),
            // which the backend read as `uid == 0`.
            limits: crate::sysvipc::current_limits().mq,
            privileged: crate::handlers::capable(crate::handlers::CAP_SYS_RESOURCE),
        },
    ) {
        Ok(file) => file,
        Err(error) => {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
    };

    // Linux do_mq_open installs every mqd with O_CLOEXEC, independent of the
    // caller's flags (`FD_ADD(O_CLOEXEC, ...)`).
    let status_flags = oflag & (fd::O_ACCMODE | fd::O_NONBLOCK);
    match task_open_call(task_open(file, fd::FD_CLOEXEC, status_flags)).flatten() {
        Some(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        // `do_mq_open` allocates the descriptor with `get_unused_fd_flags`,
        // so an exhausted table is -EMFILE.
        None => ctx.set_return(err(EMFILE)),
    }
}

/// Helper bundling the closure for `fd::with_table` open — keeps the
/// borrow of `task` short and the call sites readable.
fn task_open(
    file: TcbArc<dyn FileOps>,
    flags: u32,
    status_flags: u32,
) -> impl FnOnce(&mut fd::FdTable) -> Option<u32> {
    move |t| {
        t.open(fd::FdEntry {
            ops: file,
            offset: 0,
            flags,
            status_flags,
        })
    }
}

// `fd::with_table` takes (task, closure); wrap so sys_mq_open reads cleanly.
fn task_open_call<R>(f: impl FnOnce(&mut fd::FdTable) -> R) -> Option<R> {
    fd::with_table(current_task_id(), f)
}

/// `mq_unlink(name)`.
pub fn sys_mq_unlink(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let name = match copy_user_cstr(a.arg0, 256) {
        Some(n) if !n.is_empty() => n,
        Some(_) => {
            ctx.set_return(err(EINVAL));
            return;
        }
        None => {
            ctx.set_return(err(EFAULT));
            return;
        }
    };
    let task = current_task_id();
    let (fsuid, _) = crate::handlers::current_fs_ids();
    let name = backend_mq_name(&name);
    let ns = namespace_id(task);
    // `__check_sticky`'s third arm. CAP_FOWNER is asked WITH RESPECT TO the
    // queue being removed, so a container task cannot use its in-namespace
    // capability to unlink a queue whose owner it has no mapping for.
    let fowner = mqueuefs::owners_of(ns, &name).is_some_and(|(owner, group)| {
        crate::handlers::capable_wrt_inode_fowner(task, owner, group)
    });
    // The mqueuefs root is owned by whoever created the IPC namespace; NARF
    // creates every one of them from the kernel's own context, so uid 0.
    match mqueuefs::unlink(ns, &name, fsuid, 0, fowner) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(error) => ctx.set_return(err(mq_errno(error))),
    }
}

/// `mq_timedsend(mqd, msg_ptr, msg_len, msg_prio, timeout)`.
pub fn sys_mq_timedsend(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let msg_ptr = a.arg1;
    let msg_len = a.arg2 as usize;
    let prio = a.arg3 as u32;
    if let Err(errno) = timeout_deadline(a.arg4) {
        ctx.set_return(err(errno));
        return;
    }
    // `do_mq_timedsend` rejects the priority and the length BEFORE
    // `load_msg` reads the buffer:
    //
    //     if (unlikely(msg_prio >= (unsigned long) MQ_PRIO_MAX))
    //             return -EINVAL;
    //     ...
    //     if (unlikely(msg_len > info->attr.mq_msgsize)) { ret = -EMSGSIZE; … }
    //     msg_ptr = load_msg(u_msg_ptr, msg_len);     /* -EFAULT */
    //
    // Both checks ran after the copy here, so an oversized send through a
    // bad pointer reported EFAULT where Linux reports EMSGSIZE — and a
    // caller that gets EFAULT goes looking for a pointer bug it does not
    // have.
    if prio >= narf_filesystem::mqueuefs::MQ_PRIO_MAX {
        ctx.set_return(err(EINVAL));
        return;
    }
    // The descriptor comes between them.
    let OpenQueue { id, nonblock } = match queue_for(task, a.arg0 as u32, fd::opened_for_writing) {
        Some(queue) => queue,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    match mqueuefs::msgsize_of(id) {
        Ok(msgsize) if msg_len > msgsize as usize => {
            ctx.set_return(err(EMSGSIZE));
            return;
        }
        Ok(_) => {}
        Err(error) => {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
    }
    // SAFETY: msg_ptr is the user message buffer; copy_from_user_vec
    // range-validates and SMAP-brackets the read of msg_len bytes.
    let bytes = match unsafe { crate::handlers::copy_from_user_vec(msg_ptr, msg_len) } {
        Ok(b) => b,
        Err(_) => {
            ctx.set_return(err(EFAULT));
            return;
        }
    };
    match mqueuefs::send(id, bytes, prio) {
        Ok(notification) => {
            if let Some(notification) = notification {
                if notification.method == 0 {
                    // Linux mqueue.c __do_notify delivers si_code = SI_MESGQ,
                    // si_value = the registered sigev_value, and si_pid =
                    // task_tgid_nr_ns(sender, receiver_ns) — the SENDER's pid in
                    // the RECEIVER's namespace, NOT 0. (#25)
                    const SI_MESGQ: i32 = -3;
                    let receiver = crate::handlers::pid_to_task_raw(notification.pid)
                        .unwrap_or(notification.pid);
                    let sender = current_task_id();
                    let sender_outer = crate::handlers::task_to_pid_raw(sender).unwrap_or(sender);
                    let si_pid = crate::handlers::report_pid_to(receiver, sender_outer) as u32;
                    // `do_send_sig_info(sigev_signo, &sig_i, task, PIDTYPE_TGID)`:
                    // the notification goes to the registering PROCESS.
                    let _ = crate::handlers::raise_group_signal(
                        receiver,
                        notification.signal as u32,
                        crate::handlers::GroupSigInfo::Queued(
                            crate::handlers::QueuedSiginfo::generic(
                                SI_MESGQ,
                                notification.value,
                                si_pid,
                            )
                            .with_user_of(sender, receiver),
                        ),
                    );
                }
            }
            narf_net::readiness::notify(0);
            ctx.set_return(SyscallReturn::ok(0));
        }
        Err(narf_filesystem::MqueueError::WouldBlock) => park_would_block(ctx, nonblock, a.arg4),
        Err(error) => ctx.set_return(err(mq_errno(error))),
    }
}

/// `mq_notify(mqd, sigevent*)` — one-shot SIGEV_SIGNAL/SIGEV_NONE.
///
/// LINUX-GAP: SIGEV_THREAD is -EINVAL. It is not a signal at all but a
/// netlink protocol between glibc and the kernel: glibc opens an
/// `AF_NETLINK` socket and passes its fd in `sigev_signo` (which
/// `do_mq_notify` feeds to `netlink_getsockbyfd`) together with a 32-byte
/// cookie in `sigev_value.sival_ptr`; the kernel retains that socket and
/// sends the cookie to it when a message arrives, which glibc's helper
/// thread is blocked reading. NARF's netlink layer has no path for a
/// kernel-originated datagram to a userspace-owned socket, so the
/// registration is refused rather than accepted and then silently never
/// delivered.
pub fn sys_mq_notify(ctx: &mut dyn TrapContext) {
    const SIGEV_SIGNAL: i32 = 0;
    const SIGEV_NONE: i32 = 1;
    let args = *ctx.args();
    let task = current_task_id();
    let notification = if args.arg1 == 0 {
        None
    } else {
        let mut bytes = [0u8; 64];
        // SAFETY: Linux copies the complete native `struct sigevent` before
        // validating its sigval/signo/notify preamble.
        if unsafe { crate::handlers::copy_from_user(&mut bytes, args.arg1) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
        // struct sigevent: sigev_value (sigval union, 8 bytes) then
        // sigev_signo (bytes[8..12]) then sigev_notify (bytes[12..16]).
        let value = u64::from_ne_bytes(bytes[0..8].try_into().unwrap());
        let signal = i32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        let method = i32::from_ne_bytes(bytes[12..16].try_into().unwrap());
        // `do_mq_notify`: `if (notification->sigev_signo >= _NSIG ||
        // notification->sigev_signo <= 0) return -EINVAL` — signal 0 is not
        // a signal, and this accepted it.
        if !matches!(method, SIGEV_SIGNAL | SIGEV_NONE)
            || (method == SIGEV_SIGNAL && !(1..=64).contains(&signal))
        {
            ctx.set_return(err(EINVAL));
            return;
        }
        Some(narf_filesystem::MqueueNotification {
            pid: process_of(task),
            method,
            signal: if method == SIGEV_SIGNAL { signal } else { 0 },
            value,
        })
    };
    // `do_mq_notify` looks at the notification first.
    let Some(queue) = queue_of(task, args.arg0 as u32) else {
        ctx.set_return(err(EBADF));
        return;
    };
    match mqueuefs::notify(queue.id, process_of(task), notification) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(error) => ctx.set_return(err(mq_errno(error))),
    }
}

/// `mq_timedreceive(mqd, msg_ptr, msg_len, prio_ptr, timeout)`.
pub fn sys_mq_timedreceive(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let msg_ptr = a.arg1;
    let msg_len = a.arg2 as usize;
    let prio_ptr = a.arg3;
    if let Err(errno) = timeout_deadline(a.arg4) {
        ctx.set_return(err(errno));
        return;
    }

    let OpenQueue { id, nonblock } = match queue_for(task, a.arg0 as u32, fd::opened_for_reading) {
        Some(queue) => queue,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    let (bytes, priority) = match mqueuefs::receive(id, msg_len) {
        Ok(message) => message,
        Err(narf_filesystem::MqueueError::WouldBlock) => {
            park_would_block(ctx, nonblock, a.arg4);
            return;
        }
        Err(error) => {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
    };

    // SAFETY: msg_ptr is the user receive buffer; copy_to_user range-validates
    // and SMAP-brackets the write of the message payload.
    if unsafe { crate::handlers::copy_to_user(msg_ptr, &bytes) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    if prio_ptr != 0 {
        // SAFETY: prio_ptr is a user u32 out-pointer; copy_to_user validates it.
        if unsafe { crate::handlers::copy_to_user(prio_ptr, &priority.to_le_bytes()) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
    }
    narf_net::readiness::notify(0);
    ctx.set_return(SyscallReturn::ok(bytes.len() as u64));
}

/// `mq_getsetattr(mqd, newattr_ptr, oldattr_ptr)`.
pub fn sys_mq_getsetattr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let new_ptr = a.arg1;
    let old_ptr = a.arg2;

    let new_flags = if new_ptr != 0 {
        let mut buf = [0u8; 64];
        // SAFETY: new_ptr non-zero; copy_from_user validates + SMAP-brackets the read.
        if unsafe { crate::handlers::copy_from_user(&mut buf, new_ptr) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
        let flags = read_i64(&buf[0..8]);
        if flags & !(O_NONBLOCK as i64) != 0 {
            ctx.set_return(err(EINVAL));
            return;
        }
        Some(flags)
    } else {
        None
    };

    // `do_mq_getsetattr` looks at the new flags first.
    let OpenQueue { id, nonblock } = match queue_of(task, a.arg0 as u32) {
        Some(queue) => queue,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    let attr = match mqueuefs::attributes(id) {
        Ok(attr) => attr,
        Err(error) => {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
    };

    if let Some(flags) = new_flags {
        if let Err(error) = mqueuefs::set_nonblock(id, flags & O_NONBLOCK as i64 != 0) {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
        let _ = fd::with_table(task, |table| {
            let descriptor = a.arg0 as u32;
            let old = table.status_flags(descriptor)?;
            table.set_status_flags(
                descriptor,
                (old & !fd::O_NONBLOCK)
                    | if flags & O_NONBLOCK as i64 != 0 {
                        fd::O_NONBLOCK
                    } else {
                        0
                    },
            )
        });
    }
    if old_ptr != 0 {
        let mut out = [0u8; 64];
        let flags = if nonblock { O_NONBLOCK } else { 0 };
        out[0..8].copy_from_slice(&flags.to_le_bytes());
        out[8..16].copy_from_slice(&attr.maxmsg.to_le_bytes());
        out[16..24].copy_from_slice(&attr.msgsize.to_le_bytes());
        out[24..32].copy_from_slice(&attr.curmsgs.to_le_bytes());
        // SAFETY: old_ptr is the user struct mq_attr out-pointer; validated by copy_to_user.
        if unsafe { crate::handlers::copy_to_user(old_ptr, &out) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `mqueue_flush_file`: a process that closes any descriptor of a queue, also
/// by its exit or by exec, gives up the notification it registered there.
pub(crate) fn flush_file(task: u64, handle_id: u64) {
    mqueuefs::close_notification(handle_id, process_of(task));
}

// ── What a descriptor names ─────────────────────────────────────────
// The name of an open file lives in its open file description
// (`crate::fd::names`, Linux `file->f_path`), so `dup`, `fork`, `SCM_RIGHTS`
// and the threads sharing a descriptor table all read one name, it follows a
// rename, and it goes when the last descriptor closes. These are the
// descriptor-number entry points: an open records the path it resolved, and
// a `*at` syscall, an inotify event or a `/proc/<pid>/fd` link asks what a
// descriptor refers to.

/// Record the absolute path `fd` was just opened on, and tell who watches it.
pub(crate) fn register_fd_path(task: u64, fd: u32, path: &str, mount_id: Option<u64>) {
    register_fd_path_owned(task, fd, String::from(path), mount_id);
    crate::fsnotify::hooks::opened(task, fd);
}

/// [`register_fd_path`] for a file whose open is not done yet, or is told of by
/// the caller.
pub(crate) fn register_fd_path_owned(task: u64, fd: u32, path: String, mount_id: Option<u64>) {
    let opened = crate::fd::with_table(task, |t| {
        t.get(fd).map(|e| e.ops.clone()).zip(t.description(fd))
    })
    .flatten();
    if let Some((ops, description)) = opened {
        // Sample the root bit with its mount id, then retain it on the open
        // description. Looking up the pathname again during statx would
        // describe a later overmount instead of this descriptor's f_path.
        // The same lookup takes the reference on the mount's superblock that
        // the file holds (`file->f_path.mnt`).
        let (mount_root, active) = match mount_reference(task, &path, mount_id) {
            Some((root, active)) => (root, Some(active)),
            None => (false, None),
        };
        let node = (active.as_deref()).and_then(|active| device_node(&*ops, &path, active));
        description.hold_mount(active);
        description.opened_by(task);
        let at = names::OpenedOn::of(task, mount_id);
        names::bind(&description, &ops, path, at, mount_root);
        if let Some(node) = node {
            names::set_object(&description, node);
        }
    }
}

/// The inode of a device node at the host path `path`, just opened as `ops`. On the
/// filesystems of devices that is what `ops` says. Anywhere else (`mknod`) the open
/// file is the device's own and has no word of the node that led to it.
fn device_node(
    ops: &dyn FileOps,
    path: &str,
    active: &narf_filesystem::SuperActive,
) -> Option<crate::fsnotify::object::Inode> {
    use narf_filesystem::FileType;
    if !matches!(
        ops.stat().mode.file_type,
        FileType::Special | FileType::Block
    ) {
        return None;
    }
    let kind = active.filesystem()?.fs_type();
    if matches!(kind, "devtmpfs" | "devpts") {
        return None;
    }
    crate::fsnotify::hooks::inode_at(path)
}

/// Whether `path` is the root of mount `mount_id` in `task`'s namespace,
/// with an active reference on that mount's superblock; `None` when the
/// mount covering `path` is no longer `mount_id`.
pub(crate) fn mount_reference(
    task: u64,
    path: &str,
    mount_id: Option<u64>,
) -> Option<(bool, TcbArc<narf_filesystem::SuperActive>)> {
    let (id, root, active) = crate::handlers::mount_reference_at(task, path)?;
    (Some(id) == mount_id).then_some((root, active))
}

/// `fd` was just opened with `O_TMPFILE` inside the directory `dir`:
/// `d_tmpfile` names the inode `#<ino>` there and never links it, so the
/// file reads `<dir>/#<ino> (deleted)`.
pub(crate) fn register_fd_tmpfile(
    task: u64,
    fd: u32,
    dir: &str,
    mount_id: Option<u64>,
    parent: &TcbArc<dyn narf_filesystem::DirOps>,
) {
    let opened = crate::fd::with_table(task, |t| {
        t.get(fd).map(|e| e.ops.clone()).zip(t.description(fd))
    })
    .flatten();
    if let Some((ops, description)) = opened {
        let path = alloc::format!("{}/#{}", dir.trim_end_matches('/'), ops.ino());
        description.hold_mount(mount_reference(task, dir, mount_id).map(|(_, active)| active));
        description.opened_by(task);
        let at = names::OpenedOn::of(task, mount_id);
        names::bind_unlinked(&description, &ops, path, at, parent);
    }
    crate::fsnotify::hooks::opened(task, fd);
}

/// `fd` was just opened through the `/proc/<pid>/{fd/N,exe}` link of `source`,
/// which no name leads to. `nd_jump_link` hands the open `source`'s own
/// `f_path`, so the new file has the same name, if any, on the same mount.
pub(crate) fn register_fd_reopened(task: u64, fd: u32, source: &crate::fd::OpenFileDescription) {
    let opened = crate::fd::with_table(task, |t| t.description(fd)).flatten();
    if let Some(description) = opened {
        description.opened_by(task);
        crate::fd::names::bind_again(&description, source);
    }
    crate::fsnotify::hooks::opened(task, fd);
}

/// What the file behind `fd` names, if it was opened by path.
pub(crate) fn fd_name(task: u64, fd: u32) -> Option<crate::fd::names::FileName> {
    crate::fd::with_table(task, |t| t.description(fd))
        .flatten()
        .and_then(|description| description.name())
}

/// The absolute path of the file behind `fd`: where it is now or, once its
/// name has been removed, where it last was. Used by the `*at` syscalls.
pub(crate) fn fd_path(task: u64, fd: u32) -> Option<String> {
    fd_name(task, fd).map(|name| String::from(&*name.path))
}

/// Mount that was visible when `fd` was opened.
pub(crate) fn fd_mount_id(task: u64, fd: u32) -> Option<u64> {
    fd_name(task, fd).and_then(|name| name.mount_id)
}
