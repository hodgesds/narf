// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The FileName constructor retains mount-root metadata consistently with
//! Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad, include/linux/fs.h::file::f_path
//! and fs/stat.c::vfs_statx_fd; the queue implementation is otherwise unchanged.
//!
//! Batch 8 — POSIX message queues (`mq_*`) and inotify watches.
//!
//! Both are fd-backed objects living in the per-task fd table like every
//! other event-style fd. Resolution from an fd back to the underlying
//! object goes through the `FileOps::mq_queue_id` / `inotify_instance`
//! hooks (mirroring `pidfd_target_pid`) rather than a downcast.
//!
//! Message queues are Linux-shaped mqueuefs inodes held by
//! `narf_filesystem::mqueuefs`; `mq_open` and mounted `mqueue` instances share
//! those namespace-keyed objects. inotify instances each own a
//! watch-descriptor table plus a queue of serialized `struct
//! inotify_event` records; the syscall handlers call the `notify_*`
//! entry points here after a successful filesystem mutation, which fan
//! the matching events out to every watching instance for read(2)/poll.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_filesystem::{
    mqueuefs, FileOps, FsError, FsFuture, Mode, MqueueAttr, MqueueOpenOptions, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

use crate::fd;
use crate::handlers::{copy_user_cstr, copy_user_cstr_checked, current_task_id};
use crate::syscall::{SyscallReturn, TrapContext};

use crate::errno::{to_ret as err, *};

// open-flag bits we honour (shared with the generic open path).
const O_NONBLOCK: u64 = 0o4000;

// ════════════════════════════════════════════════════════════════════
// POSIX message queues
// ════════════════════════════════════════════════════════════════════

/// Resolve an mqd to its open-description id via the FileOps hook.
fn queue_id_of(task: u64, mqd: u32) -> Option<u64> {
    fd::with_table(task, |t| t.get(mqd).and_then(|e| e.ops.mq_queue_id())).flatten()
}

pub(crate) fn set_fd_nonblock(task: u64, mqd: u32, enabled: bool) {
    if let Some(id) = queue_id_of(task, mqd) {
        let _ = mqueuefs::set_nonblock(id, enabled);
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

/// Build a mount of the IPC namespace visible to the calling task.
pub fn mount_current_namespace() -> Arc<dyn narf_filesystem::FsInstance> {
    Arc::new(narf_filesystem::MqueueFs::new(namespace_id(
        current_task_id(),
    )))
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
fn park_would_block(ctx: &mut dyn TrapContext, handle_id: u64, timeout_ptr: u64) {
    if mqueuefs::is_nonblock(handle_id).unwrap_or(true) {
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
    file: Arc<dyn FileOps>,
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
    let id = match queue_id_of(task, a.arg0 as u32) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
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
        Err(narf_filesystem::MqueueError::WouldBlock) => park_would_block(ctx, id, a.arg4),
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
    let id = match queue_id_of(task, args.arg0 as u32) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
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
    match mqueuefs::notify(id, process_of(task), notification) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(error) => ctx.set_return(err(mq_errno(error))),
    }
}

/// `mq_timedreceive(mqd, msg_ptr, msg_len, prio_ptr, timeout)`.
pub fn sys_mq_timedreceive(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let id = match queue_id_of(task, a.arg0 as u32) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    let msg_ptr = a.arg1;
    let msg_len = a.arg2 as usize;
    let prio_ptr = a.arg3;
    if let Err(errno) = timeout_deadline(a.arg4) {
        ctx.set_return(err(errno));
        return;
    }

    let (bytes, priority) = match mqueuefs::receive(id, msg_len) {
        Ok(message) => message,
        Err(narf_filesystem::MqueueError::WouldBlock) => {
            park_would_block(ctx, id, a.arg4);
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
    let id = match queue_id_of(task, a.arg0 as u32) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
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

    let attr = match mqueuefs::attributes(id) {
        Ok(attr) => attr,
        Err(error) => {
            ctx.set_return(err(mq_errno(error)));
            return;
        }
    };

    if old_ptr != 0 {
        let mut out = [0u8; 64];
        out[0..8].copy_from_slice(&attr.flags.to_le_bytes());
        out[8..16].copy_from_slice(&attr.maxmsg.to_le_bytes());
        out[16..24].copy_from_slice(&attr.msgsize.to_le_bytes());
        out[24..32].copy_from_slice(&attr.curmsgs.to_le_bytes());
        // SAFETY: old_ptr is the user struct mq_attr out-pointer; validated by copy_to_user.
        if unsafe { crate::handlers::copy_to_user(old_ptr, &out) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
    }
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
    ctx.set_return(SyscallReturn::ok(0));
}

// ════════════════════════════════════════════════════════════════════
// inotify
// ════════════════════════════════════════════════════════════════════

// inotify event mask bits (subset; see <sys/inotify.h>).
pub(crate) const IN_MODIFY: u32 = 0x0000_0002;
pub(crate) const IN_ATTRIB: u32 = 0x0000_0004;
pub(crate) const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub(crate) const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub(crate) const IN_OPEN: u32 = 0x0000_0020;
pub(crate) const IN_MOVED_FROM: u32 = 0x0000_0040;
pub(crate) const IN_MOVED_TO: u32 = 0x0000_0080;
pub(crate) const IN_CREATE: u32 = 0x0000_0100;
pub(crate) const IN_DELETE: u32 = 0x0000_0200;
const IN_ISDIR: u32 = 0x4000_0000;

/// One registered watch: the absolute path it covers and the mask of
/// events the caller asked to be told about.
struct Watch {
    path: String,
    mask: u32,
}

/// One instance's watches, by descriptor and by path.
///
/// An instance holds at most one watch per path (re-adding a path updates
/// its mask), so `by_path` names exactly one descriptor. An event reaches
/// at most two watches per instance, the object's and its parent's, and
/// the path index finds both without visiting the rest. The full scan it
/// replaced ran on every write and open the watched-path filter let
/// through, and one watched directory lets through every access under it:
/// with `/dev` watched and 1,024 watches in the system, each
/// `write(/dev/null)` spent ~3.5 µs comparing strings that could not match.
/// Linux reaches the same two mark lists from the inode and its parent
/// (`fsnotify()` in fs/notify/fsnotify.c).
#[derive(Default)]
struct WatchSet {
    by_wd: BTreeMap<i32, Watch>,
    by_path: BTreeMap<String, i32>,
}

impl WatchSet {
    fn len(&self) -> usize {
        self.by_wd.len()
    }

    fn contains_wd(&self, wd: i32) -> bool {
        self.by_wd.contains_key(&wd)
    }

    fn iter(&self) -> impl Iterator<Item = (&i32, &Watch)> {
        self.by_wd.iter()
    }

    fn values(&self) -> impl Iterator<Item = &Watch> {
        self.by_wd.values()
    }

    /// The watch on `path`, with its descriptor.
    fn by_path_mut(&mut self, path: &str) -> Option<(i32, &mut Watch)> {
        let wd = *self.by_path.get(path)?;
        self.by_wd.get_mut(&wd).map(|watch| (wd, watch))
    }

    /// Add a watch on a path this set does not hold.
    fn insert(&mut self, wd: i32, watch: Watch) {
        self.by_path.insert(watch.path.clone(), wd);
        self.by_wd.insert(wd, watch);
    }

    fn remove(&mut self, wd: i32) -> Option<Watch> {
        let watch = self.by_wd.remove(&wd)?;
        self.by_path.remove(&watch.path);
        Some(watch)
    }

    /// The watches an event on `path` reaches: the one on the object itself,
    /// reported without a name, and the one on its `parent` directory,
    /// reported with the leaf name, each only if its mask takes `mask`.
    /// Descriptor order, which is the order a scan of `by_wd` produced.
    fn matching(&self, path: &str, parent: &str, mask: u32) -> [Option<(i32, bool)>; 2] {
        let hit = |at: &str, named: bool| {
            let wd = *self.by_path.get(at)?;
            (self.by_wd.get(&wd)?.mask & mask != 0).then_some((wd, named))
        };
        let object = hit(path, false);
        // `/` is its own parent: one watch, reported without a name.
        let dir = if parent == path {
            None
        } else {
            hit(parent, true)
        };
        match (object, dir) {
            (Some(object), Some(dir)) if dir.0 < object.0 => [Some(dir), Some(object)],
            (object, dir) => [object, dir],
        }
    }
}

struct InotifyState {
    next_wd: i32,
    watches: WatchSet,
    /// Pre-serialized `struct inotify_event` records awaiting read(2).
    events: VecDeque<Vec<u8>>,
    /// Monotonic cookie source for pairing IN_MOVED_FROM/IN_MOVED_TO.
    next_cookie: u32,
    /// True while an `IN_Q_OVERFLOW` record sits in `events`. Linux tracks
    /// this by testing whether its single pre-allocated overflow event is
    /// still linked; the effect is the same — at most one overflow record is
    /// outstanding, however many events are dropped behind it.
    overflow_queued: bool,
    /// `fsnotify_group::notification_waitq`: pollers and epoll items register
    /// here and then compute readiness from `events` (`inotify_poll`). Every
    /// produce site (`inotify_dispatch`, `notify_moved`) wakes it after
    /// enqueueing, so an EPOLLET consumer sees each event. It lives behind the
    /// global `INOTIFY` lock: `InotifyFile` clones the `Arc` out under that lock
    /// and arms or wakes OFF it.
    ///
    /// It keeps no level. The cell it replaces was cleared by the draining read
    /// after sampling the queue outside the lock, so a reader's stale "empty"
    /// and a producer's delayed "readable" could land in either order: a cell
    /// left readable over an empty queue made every poll arm disagree with the
    /// poll scan (the fish-like shell in the readiness stress hit it).
    readiness: Arc<narf_lib::readiness::WaitQueue>,
}

/// `IN_Q_OVERFLOW` — the queue overflowed and events were lost.
const IN_Q_OVERFLOW: u32 = 0x0000_4000;

/// The watch descriptor Linux reports on an overflow record: it belongs to no
/// watch.
const OVERFLOW_WD: i32 = -1;

impl InotifyState {
    /// Allocate the next positive watch descriptor, starting from the cursor
    /// set by `INOTIFY_IOC_SETNEXTWD` when checkpoint/restore requested one.
    ///
    /// Linux's `idr_alloc_cyclic` advances from its cursor and skips an
    /// occupied descriptor.  The inotify per-instance queue is bounded, so at
    /// most `watches.len() + 1` probes are needed to find the next free slot;
    /// this also avoids walking the entire signed-32-bit descriptor space after
    /// a restore chooses a high cursor.
    fn allocate_watch_descriptor(&mut self) -> Option<i32> {
        let mut candidate = self.next_wd.clamp(1, i32::MAX);
        for _ in 0..=self.watches.len() {
            if !self.watches.contains_wd(candidate) {
                self.next_wd = if candidate == i32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Some(candidate);
            }
            candidate = if candidate == i32::MAX {
                1
            } else {
                candidate + 1
            };
        }
        None
    }

    /// Queue one event, honouring `fs.inotify.max_queued_events`.
    ///
    /// The queue used to be unbounded, so the knob capped nothing and a
    /// watched directory under churn could grow it without limit while the
    /// reader was away. Linux drops the event at the ceiling and queues a
    /// single `IN_Q_OVERFLOW` in its place, which is how a reader learns its
    /// stream has a hole in it.
    ///
    /// Linux ref: `fsnotify_add_event()` in fs/notify/notification.c.
    fn enqueue(&mut self, event: Vec<u8>) {
        let max = narf_filesystem::procfs::sys_fs::inotify_max_queued_events();
        if self.events.len() >= max {
            if !self.overflow_queued {
                self.events
                    .push_back(serialize_event(OVERFLOW_WD, IN_Q_OVERFLOW, 0, ""));
                self.overflow_queued = true;
            }
            return;
        }
        self.events.push_back(event);
    }

    /// True iff `record` is the overflow marker, by its watch descriptor.
    fn is_overflow(record: &[u8]) -> bool {
        record.len() >= 4
            && i32::from_ne_bytes([record[0], record[1], record[2], record[3]]) == OVERFLOW_WD
    }
}

/// Every inotify instance, and the watches on each path across them.
#[derive(Default)]
struct InotifyRegistry {
    instances: BTreeMap<u64, InotifyState>,
    /// The watches attached to each watched object ([`MarkConnectors`]): a
    /// dispatch visits the instances watching the object or its parent,
    /// never every instance.
    connectors: MarkConnectors,
}

static INOTIFY: IrqSafeSpinLock<Option<InotifyRegistry>> = IrqSafeSpinLock::new(None);
static INOTIFY_NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn with_inotify_registry<R>(f: impl FnOnce(&mut InotifyRegistry) -> R) -> R {
    let mut g = INOTIFY.lock();
    f(g.get_or_insert_with(InotifyRegistry::default))
}

fn with_inotify<R>(f: impl FnOnce(&mut BTreeMap<u64, InotifyState>) -> R) -> R {
    with_inotify_registry(|registry| f(&mut registry.instances))
}

/// Retire the watch `instance` held: off its object's connector and out of
/// the mark filter.
fn unwatch(connectors: &mut MarkConnectors, instance: u64, watch: &Watch) {
    connector_remove(connectors, &watch.path, instance);
    mark_filter_update(&watch.path, MarkReach::ObjectAndChildren, watch.mask, 0);
}

// ── What a descriptor names ─────────────────────────────────────────
// The name of an open file lives in its open file description
// (`crate::fd::names`, Linux `file->f_path`), so `dup`, `fork`, `SCM_RIGHTS`
// and the threads sharing a descriptor table all read one name, it follows a
// rename, and it goes when the last descriptor closes. These are the
// descriptor-number entry points: an open records the path it resolved, and
// a `*at` syscall, an inotify event or a `/proc/<pid>/fd` link asks what a
// descriptor refers to.

/// Record the absolute path `fd` was just opened on.
pub(crate) fn register_fd_path(task: u64, fd: u32, path: &str, mount_id: Option<u64>) {
    register_fd_path_owned(task, fd, String::from(path), mount_id);
}

/// Owned counterpart for open paths that no longer need their normalized
/// pathname after registration.
pub(crate) fn register_fd_path_owned(task: u64, fd: u32, path: String, mount_id: Option<u64>) {
    let opened = crate::fd::with_table(task, |t| {
        t.get(fd).map(|e| e.ops.clone()).zip(t.description(fd))
    })
    .flatten();
    if let Some((ops, description)) = opened {
        let is_dir = matches!(ops.stat().mode.file_type, narf_filesystem::FileType::Dir);
        // Sample the root bit with its mount id, then retain it on the open
        // description. Looking up the pathname again during statx would
        // describe a later overmount instead of this descriptor's f_path.
        // The same lookup takes the reference on the mount's superblock that
        // the file holds (`file->f_path.mnt`).
        let (mount_root, active) = match mount_reference(task, &path, mount_id) {
            Some((root, active)) => (root, Some(active)),
            None => (false, None),
        };
        description.hold_mount(active);
        crate::fd::names::bind(&description, path, mount_id, mount_root, is_dir);
    }
}

/// Whether `path` is the root of mount `mount_id` in `task`'s namespace,
/// with an active reference on that mount's superblock; `None` when the
/// mount covering `path` is no longer `mount_id`.
pub(crate) fn mount_reference(
    task: u64,
    path: &str,
    mount_id: Option<u64>,
) -> Option<(bool, Arc<narf_filesystem::SuperActive>)> {
    let (id, root, active) = crate::handlers::mount_namespace_of(task).map_or_else(
        || narf_filesystem::registry().mount_reference_at(path),
        |ns| ns.mount_reference_at(path),
    )?;
    (Some(id) == mount_id).then_some((root, active))
}

/// `fd` was just opened with `O_TMPFILE` inside the directory `dir`:
/// `d_tmpfile` names the inode `#<ino>` there and never links it, so the
/// file reads `<dir>/#<ino> (deleted)`.
pub(crate) fn register_fd_tmpfile(task: u64, fd: u32, dir: &str, mount_id: Option<u64>) {
    let opened = crate::fd::with_table(task, |t| {
        t.get(fd).map(|e| e.ops.clone()).zip(t.description(fd))
    })
    .flatten();
    if let Some((ops, description)) = opened {
        let path = alloc::format!("{}/#{}", dir.trim_end_matches('/'), ops.ino());
        description.hold_mount(mount_reference(task, dir, mount_id).map(|(_, active)| active));
        crate::fd::names::bind_unlinked(&description, path, mount_id);
    }
}

/// What the file behind `fd` names, if it was opened by path.
pub(crate) fn fd_name(task: u64, fd: u32) -> Option<crate::fd::names::FileName> {
    crate::fd::with_table(task, |t| t.description(fd))
        .flatten()
        .and_then(|description| description.name())
}

/// The absolute path of the file behind `fd`: where it is now or, once its
/// name has been removed, where it last was. Used by `landlock_add_rule` to
/// turn a `parent_fd` back into a path, and by the `*at` syscalls.
pub(crate) fn fd_path(task: u64, fd: u32) -> Option<String> {
    fd_name(task, fd).map(|name| String::from(&*name.path))
}

/// Is any open file, in any task, at or under `prefix`?
///
/// This is NARF's stand-in for Linux's `mnt_get_count()`: the per-mount
/// reference count a `struct file` on that mount holds, which is what makes
/// `umount(2)` answer -EBUSY — see `sys_umount2`.
///
/// `prefix` is a host-absolute path with no trailing slash (`/` itself is
/// passed as `/`, and then everything is under it).
pub(crate) fn any_fd_path_under(prefix: &str) -> bool {
    crate::fd::names::any_under(prefix)
}

/// Mount that was visible when `fd` was opened.
pub(crate) fn fd_mount_id(task: u64, fd: u32) -> Option<u64> {
    fd_name(task, fd).and_then(|name| name.mount_id)
}

fn parent_and_base(abs: &str) -> (&str, &str) {
    match abs.rfind('/') {
        Some(0) => ("/", &abs[1..]),
        Some(i) => (&abs[..i], &abs[i + 1..]),
        None => ("", abs),
    }
}

/// Serialize one `struct inotify_event` (16-byte header + padded name).
fn serialize_event(wd: i32, mask: u32, cookie: u32, name: &str) -> Vec<u8> {
    // Name field is NUL-terminated and padded so the record length is a
    // multiple of sizeof(struct inotify_event) = 16 (Linux's `len`).
    let name_len = if name.is_empty() {
        0
    } else {
        (name.len() + 1).div_ceil(16) * 16
    };
    let mut buf = Vec::with_capacity(16 + name_len);
    buf.extend_from_slice(&wd.to_ne_bytes());
    buf.extend_from_slice(&mask.to_ne_bytes());
    buf.extend_from_slice(&cookie.to_ne_bytes());
    buf.extend_from_slice(&(name_len as u32).to_ne_bytes());
    if name_len > 0 {
        buf.extend_from_slice(name.as_bytes());
        buf.resize(16 + name_len, 0);
    }
    buf
}

/// Central filesystem-change dispatch. Called from the syscall handlers
/// after a successful mutation; fans out to both the inotify and fanotify
/// notification groups. The mask bits for the events we deliver
/// (MODIFY/CLOSE_WRITE/OPEN/MOVED/CREATE/DELETE) are numerically identical
/// between the two ABIs, so one `mask` drives both.
fn fs_notify(abs_path: &str, mask: u32, is_dir: bool) {
    if !event_maybe_watched(abs_path, mask) {
        return;
    }
    // Each dispatch wakes ONLY the inotify/fanotify instances whose watch
    // actually matched this path, via that instance's durable `Readiness` cell
    // (see the `cell.wake` at the end of each). A poll/epoll waiter
    // on an inotify/fanotify fd arms that same cell, so the targeted wake covers
    // it. We must NOT also fire the global `readiness::notify(0)` here: that is a
    // system-wide wake-ALL of every parked io-waiter, and fs_notify runs on
    // EVERY open/close/modify of ANY file — including the vast majority that no
    // watch matches. During a desktop/systemd startup (thousands of library and
    // config opens) that turned ordinary file I/O into a thundering-herd wake
    // storm: every parked poll/epoll waiter (kwin, dbus, the whole session) woke
    // on each unrelated open, re-scanned, found nothing, and re-parked — a
    // system-wide busy-poll livelock that never let the greeter present.
    inotify_dispatch(abs_path, mask, is_dir);
    fanotify_dispatch(abs_path, mask as u64);
}

/// inotify half of [`fs_notify`]: in every instance watching the object or
/// its parent directory (the two connectors), every watch whose mask
/// includes `mask` and whose path is the object itself (no name) or its
/// parent directory (name = leaf) gets a serialized event queued. Linux
/// visits the same two mark lists (`fsnotify()` → `send_to_group()` per
/// mark on the inode and on its parent).
fn inotify_dispatch(abs_path: &str, mask: u32, is_dir: bool) {
    let full_mask = if is_dir { mask | IN_ISDIR } else { mask };
    let (parent, base) = parent_and_base(abs_path);
    let woken = with_inotify_registry(|registry| {
        let mut woken: Vec<Arc<narf_lib::readiness::WaitQueue>> = Vec::new();
        let on_object = connector_groups(&registry.connectors, abs_path);
        let on_parent = if parent == abs_path {
            &[][..]
        } else {
            connector_groups(&registry.connectors, parent)
        };
        for id in union_ascending(on_object, on_parent) {
            let Some(st) = registry.instances.get_mut(&id) else {
                continue;
            };
            let mut produced = false;
            for (wd, named) in st
                .watches
                .matching(abs_path, parent, mask)
                .into_iter()
                .flatten()
            {
                let name = if named { base } else { "" };
                st.enqueue(serialize_event(wd, full_mask, 0, name));
                produced = true;
            }
            if produced {
                woken.push(st.readiness.clone());
            }
        }
        woken
    });
    // Produce site: a dispatch only ADDS events, so every instance that queued
    // one crosses an empty→non-empty POLL_IN edge (or stays readable). Publish
    // it OFF the INOTIFY lock (the cell has its own lock) so a poll/epoll armed
    // on this inotify fd wakes via its durable cell — additive to the kept
    // notify(0) fired by fs_notify after this returns.
    for cell in woken {
        // Linux wait-queue: fire on every queued event so an EPOLLET consumer
        // re-fires even when the fd stays readable at the same level.
        cell.wake(narf_filesystem::POLL_IN);
    }
}

/// IN_CREATE on `abs_path` (a newly created file or, with `is_dir`, dir).
pub(crate) fn notify_create(abs_path: &str, is_dir: bool) {
    fs_notify(abs_path, IN_CREATE, is_dir);
}

/// IN_DELETE on `abs_path`.
pub(crate) fn notify_delete(abs_path: &str, is_dir: bool) {
    fs_notify(abs_path, IN_DELETE, is_dir);
}

/// IN_OPEN on `abs_path`.
pub(crate) fn notify_open(abs_path: &str) {
    fs_notify(abs_path, IN_OPEN, false);
}

/// IN_ATTRIB on `abs_path` — metadata changed (chmod/chown/utimes). Used
/// for a path we can name directly (not via an fd).
pub(crate) fn notify_attrib(abs_path: &str, is_dir: bool) {
    fs_notify(abs_path, IN_ATTRIB, is_dir);
}

/// IN_ATTRIB for the file behind `fd` (fchmod/fchown/futimens), looked up
/// via the name its open file carries.
pub(crate) fn notify_attrib_fd(task: u64, fd: u32) {
    if !event_marked(IN_ATTRIB) {
        return;
    }
    if let Some(name) = fd_name(task, fd).filter(|name| !name.deleted) {
        fs_notify(&name.path, IN_ATTRIB, false);
    }
}

/// IN_MODIFY on `abs_path` — content changed via a path-keyed call
/// (truncate(2)) with no fd to consult.
pub fn notify_modify_path(abs_path: &str) {
    fs_notify(abs_path, IN_MODIFY, false);
}

/// IN_MODIFY for the file behind `fd`, looked up via the name it carries.
pub(crate) fn notify_modify_fd(task: u64, fd: u32) {
    if !event_marked(IN_MODIFY) {
        return;
    }
    if let Some(name) = fd_name(task, fd).filter(|name| !name.deleted) {
        fs_notify(&name.path, IN_MODIFY, false);
    }
}

/// `fsnotify_modify(file)` for a write that already holds its open file:
/// the name is the description's own, so no second descriptor-table lookup
/// runs between the write and its event.
pub(crate) fn notify_modify_description(description: &crate::fd::OpenFileDescription) {
    if !event_marked(IN_MODIFY) {
        return;
    }
    if let Some(name) = description.name().filter(|name| !name.deleted) {
        fs_notify(&name.path, IN_MODIFY, false);
    }
}

/// `mqueue_flush_file`: a process that closes any descriptor of a queue, also
/// by its exit or by exec, gives up the notification it registered there.
pub(crate) fn flush_file(task: u64, handle_id: u64) {
    mqueuefs::close_notification(handle_id, process_of(task));
}

/// `fsnotify_close` for a description opened on `path`.
pub(crate) fn notify_close(path: &str, writable: bool, is_dir: bool) {
    let mask = if writable {
        IN_CLOSE_WRITE
    } else {
        IN_CLOSE_NOWRITE
    };
    fs_notify(path, mask, is_dir);
}

/// Paired IN_MOVED_FROM/IN_MOVED_TO sharing a cookie, for a rename.
pub(crate) fn notify_moved(from: &str, to: &str) {
    if !event_maybe_watched(from, IN_MOVED_FROM) && !event_maybe_watched(to, IN_MOVED_TO) {
        return;
    }
    // Allocate one cookie per rename and stamp both legs with it.
    let (fp, fb) = parent_and_base(from);
    let (tp, tb) = parent_and_base(to);
    let woken = with_inotify_registry(|registry| {
        let mut woken: Vec<Arc<narf_lib::readiness::WaitQueue>> = Vec::new();
        // The instances watching either object or either parent.
        let mut watching: Vec<u64> = Vec::new();
        for (object, parent) in [(from, fp), (to, tp)] {
            watching.extend_from_slice(connector_groups(&registry.connectors, object));
            if parent != object {
                watching.extend_from_slice(connector_groups(&registry.connectors, parent));
            }
        }
        watching.sort_unstable();
        watching.dedup();
        for id in watching {
            let Some(st) = registry.instances.get_mut(&id) else {
                continue;
            };
            let cookie = st.next_cookie.wrapping_add(1);
            st.next_cookie = cookie;
            let mut produced = false;
            for (wd, named) in st
                .watches
                .matching(from, fp, IN_MOVED_FROM)
                .into_iter()
                .flatten()
            {
                let name = if named { fb } else { "" };
                st.enqueue(serialize_event(wd, IN_MOVED_FROM, cookie, name));
                produced = true;
            }
            for (wd, named) in st
                .watches
                .matching(to, tp, IN_MOVED_TO)
                .into_iter()
                .flatten()
            {
                let name = if named { tb } else { "" };
                st.enqueue(serialize_event(wd, IN_MOVED_TO, cookie, name));
                produced = true;
            }
            if produced {
                woken.push(st.readiness.clone());
            }
        }
        woken
    });
    // Produce site: publish the rising POLL_IN edge for every instance that
    // queued a MOVED_* record, OFF the INOTIFY lock — additive to the kept
    // notify(0) fired below.
    for cell in woken {
        // Linux wait-queue: fire on every queued event so an EPOLLET consumer
        // re-fires even when the fd stays readable at the same level.
        cell.wake(narf_filesystem::POLL_IN);
    }
    // fanotify sees the same move as two events on the affected objects.
    fanotify_dispatch(from, IN_MOVED_FROM as u64);
    fanotify_dispatch(to, IN_MOVED_TO as u64);
    narf_net::readiness::notify(0);
}

struct InotifyFile {
    id: u64,
}

/// `inotify_release`: the last close of an inotify fd destroys the whole
/// instance — watches, queued events, readiness. Without this, every
/// instance ever created stayed in the global registry forever, and its
/// watches kept every event on their objects on the slow path for the rest
/// of the boot (stress-ng --close made this quadratic). The watches leave
/// their connectors and the mark filter under the registry lock, as
/// `fsnotify_destroy_group` detaches every mark of the group.
impl Drop for InotifyFile {
    fn drop(&mut self) {
        let id = self.id;
        let instance = with_inotify_registry(|registry| {
            let instance = registry.instances.remove(&id);
            if let Some(st) = &instance {
                for watch in st.watches.values() {
                    unwatch(&mut registry.connectors, id, watch);
                }
            }
            instance
        });
        // Queued records and watch strings are freed off the registry lock.
        drop(instance);
    }
}

impl FileOps for InotifyFile {
    /// Linux `inotify_init1` uses `anon_inode_getfd("inotify")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("inotify")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// Readable ONLY when events are queued (an inotify fd is never
    /// writable and has no EOF). Without this override the always-ready
    /// default (POLL_IN|POLL_OUT) makes an epoll-driven consumer busy-spin:
    /// epoll reports ready, read() returns 0 (no events), loop — which
    /// wedged dbus-daemon watching its config dirs and stalled the whole
    /// Plasma session bus.
    fn poll_readiness(&self) -> u32 {
        let has_events = with_inotify(|m| {
            m.get(&self.id)
                .map(|s| !s.events.is_empty())
                .unwrap_or(false)
        });
        if has_events {
            narf_filesystem::POLL_IN
        } else {
            0
        }
    }

    /// `inotify_fdinfo`: one line per watch. NARF's watches are keyed by
    /// path, not by inode, so `ino`/`sdev` (the watched inode's identity)
    /// print as 0; `wd` and `mask` are exact.
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        let watches: Vec<(i32, u32)> = with_inotify(|m| {
            m.get(&self.id)
                .map(|s| s.watches.iter().map(|(wd, w)| (*wd, w.mask)).collect())
                .unwrap_or_default()
        });
        for (wd, mask) in watches {
            let _ = writeln!(
                out,
                "inotify wd:{wd:x} ino:0 sdev:0 mask:{mask:x} ignored_mask:0 "
            );
        }
    }

    /// Inotify-specific ioctls. `FIONREAD` / `TIOCINQ` reports the exact
    /// unread byte count of the serialized event stream. Qt's inotify
    /// integration probes it after `ppoll` before choosing its read buffer;
    /// answering ENOTTY leaves its real queued event unconsumed, so the
    /// subsequent poll returns immediately forever. `SETNEXTWD` mirrors the
    /// optional Linux checkpoint/restore ioctl and accepts its value directly
    /// in `arg`, despite the `_IOW` encoding.
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        const FIONREAD: u32 = 0x541b;
        // _IOW('I', 0, __s32). Linux's CONFIG_CHECKPOINT_RESTORE implementation
        // treats the argument as the scalar desired cursor, not an `int *`.
        const INOTIFY_IOC_SETNEXTWD: u32 = 0x4004_4900;
        let id = self.id;
        Box::pin(async move {
            if cmd == INOTIFY_IOC_SETNEXTWD {
                if arg == 0 || arg > i32::MAX as u64 {
                    return Err(FsError::InvalidData);
                }
                return with_inotify(|m| {
                    let state = m.get_mut(&id).ok_or(FsError::BadFd)?;
                    state.next_wd = arg as i32;
                    Ok(0)
                });
            }
            if cmd != FIONREAD {
                return Err(FsError::Unsupported);
            }
            // Linux exposes an `int`. The queue is already bounded by
            // fs.inotify.max_queued_events; saturating still preserves a
            // sensible answer should an administrator choose an extreme
            // limit or a very long-name workload.
            let bytes = with_inotify(|m| {
                m.get(&id)
                    .map(|state| {
                        state
                            .events
                            .iter()
                            .fold(0usize, |total, event| total.saturating_add(event.len()))
                    })
                    .unwrap_or(0)
            })
            .min(i32::MAX as usize) as i32;
            context.write(arg, &bytes.to_ne_bytes())?;
            Ok(0)
        })
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let id = self.id;
        Box::pin(async move {
            // Drain whole events that fit; inotify never returns a partial
            // event. If the first queued event is larger than the buffer,
            // Linux returns EINVAL — mirror that.
            let result = with_inotify(|m| {
                let st = match m.get_mut(&id) {
                    Some(s) => s,
                    None => return Ok(0),
                };
                let mut written = 0usize;
                while let Some(front) = st.events.front() {
                    if written == 0 && front.len() > buf.len() {
                        return Err(FsError::InvalidData);
                    }
                    if written + front.len() > buf.len() {
                        break;
                    }
                    let ev = st.events.pop_front().unwrap();
                    if InotifyState::is_overflow(&ev) {
                        // The hole has been reported; a later drop may queue
                        // another marker.
                        st.overflow_queued = false;
                    }
                    buf[written..written + ev.len()].copy_from_slice(&ev);
                    written += ev.len();
                }
                if written == 0 {
                    // inotify has no end-of-file: an empty queue is
                    // would-block (Linux fs/notify/inotify/inotify_user.c
                    // returns -EAGAIN). A 0 here made an epoll loop spin —
                    // epoll says ready, read says "closed", repeat.
                    return Err(FsError::WouldBlock);
                }
                Ok(written)
            });
            // Consume site: nothing to publish. The wait queue keeps no level;
            // a later arm computes occupancy itself (see `InotifyState::readiness`).
            let _ = id;
            result
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    /// Durable per-fd wake. The instance's readiness cell lives behind the
    /// global `INOTIFY` lock, so a plain `readiness()` borrow can't cross it;
    /// like the lock-guarded ring cells in `socket.rs`, clone the `Arc` out
    /// UNDER the lock and `arm` OFF it. `None` if the fd's instance has been
    /// torn down, so the caller keeps the legacy edge-token + backstop path.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let cell = with_inotify(|m| m.get(&self.id).map(|st| st.readiness.clone()))?;
        Some(cell.arm(task_id, interest, waker, || self.poll_readiness()))
    }

    /// Persistent arm (epoll `eppoll_entry`): register a never-consumed waiter on
    /// the instance cell so an EPOLLET consumer re-fires on every queued event.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let cell = with_inotify(|m| m.get(&self.id).map(|st| st.readiness.clone()))?;
        Some(cell.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let cell = with_inotify(|m| m.get(&self.id).map(|st| st.readiness.clone()))?;
        Some(cell.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }

    /// Remove this task's waiter from the instance cell; `false` if the instance
    /// is gone (the caller then runs its legacy disarm path).
    fn disarm_readiness(&self, task_id: u64) -> bool {
        match with_inotify(|m| m.get(&self.id).map(|st| st.readiness.clone())) {
            Some(cell) => {
                cell.disarm(task_id);
                true
            }
            None => false,
        }
    }

    fn inotify_instance(&self) -> Option<u64> {
        Some(self.id)
    }
}

const IN_NONBLOCK: u64 = 0o4000;
const IN_CLOEXEC: u64 = 0o2000000;

/// `inotify_init1(flags)`.
///
/// `if (flags & ~(IN_CLOEXEC | IN_NONBLOCK)) return -EINVAL;` — checked
/// before anything is allocated. An unknown bit used to be silently ignored.
pub fn sys_inotify_init1(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg0 as u32 as u64;
    if flags & !(IN_CLOEXEC | IN_NONBLOCK) != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    inotify_init_common(ctx, flags)
}

/// Legacy `inotify_init(void)` — x86_64 253. The ABI has NO flags
/// argument, so arg0 is whatever the caller left in the register and
/// must not be read: a stale IN_NONBLOCK bit would make every read on
/// the new fd spuriously EAGAIN.
pub fn sys_inotify_init_no_flags(ctx: &mut dyn TrapContext) {
    inotify_init_common(ctx, 0)
}

fn inotify_init_common(ctx: &mut dyn TrapContext, flags: u64) {
    let id = INOTIFY_NEXT_ID.fetch_add(1, Ordering::Relaxed);
    // An instance without watches takes no events: the mark filter, not the
    // instance's existence, opens the dispatch path.
    with_inotify(|m| {
        m.insert(
            id,
            InotifyState {
                next_wd: 1,
                watches: WatchSet::default(),
                events: VecDeque::new(),
                overflow_queued: false,
                next_cookie: 0,
                // Fresh instance: no events queued, never writable → mask 0.
                readiness: Arc::new(narf_lib::readiness::WaitQueue::new()),
            },
        );
    });
    let file: Arc<dyn FileOps> = Arc::new(InotifyFile { id });
    let cloexec = if flags & IN_CLOEXEC != 0 {
        fd::FD_CLOEXEC
    } else {
        0
    };
    let status = if flags & IN_NONBLOCK != 0 {
        fd::O_NONBLOCK
    } else {
        0
    };
    match task_open_call(task_open(file, cloexec, status)).flatten() {
        Some(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        // `get_unused_fd_flags` failing is RLIMIT_NOFILE: -EMFILE.
        None => ctx.set_return(err(EMFILE)),
    }
}

// inotify_add_watch mask bits (`include/uapi/linux/inotify.h`).
const IN_ALL_EVENTS: u32 = 0x0000_0fff;
const IN_UNMOUNT: u32 = 0x0000_2000;
const IN_IGNORED: u32 = 0x0000_8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
/// `ALL_INOTIFY_BITS` (`include/linux/inotify.h`).
const ALL_INOTIFY_BITS: u32 = IN_ALL_EVENTS
    | IN_UNMOUNT
    | IN_Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;

/// `inotify_add_watch(fd, path, mask)`.
///
/// `fs/notify/inotify/inotify_user.c` validates in this order:
///
/// ```text
///   if (mask & ~ALL_INOTIFY_BITS)    return -EINVAL;
///   if (!(mask & ALL_INOTIFY_BITS))  return -EINVAL;
///   CLASS(fd, f)(fd); if (fd_empty(f)) return -EBADF;
///   if ((mask & IN_MASK_ADD) && (mask & IN_MASK_CREATE)) return -EINVAL;
///   if (fd_file(f)->f_op != &inotify_fops)               return -EINVAL;
///   inotify_find_inode():  user_path_at(..., LOOKUP_FOLLOW unless IN_DONT_FOLLOW,
///                          LOOKUP_DIRECTORY if IN_ONLYDIR)   /* -EFAULT/-ENOENT/-ENOTDIR/... */
///                          path_permission(&path, MAY_READ)  /* -EACCES */
///   inotify_update_watch(): IN_MASK_CREATE on a watched inode -> -EEXIST
/// ```
///
/// This used to accept any mask, report a non-inotify fd as -EBADF, an
/// unreadable path pointer as -EINVAL, and watch names that did not exist.
pub fn sys_inotify_add_watch(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let mask = a.arg2 as u32;
    if mask & !ALL_INOTIFY_BITS != 0 || mask & ALL_INOTIFY_BITS == 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let is_inotify = match fd::with_table(task, |t| {
        t.get(a.arg0 as u32).map(|e| e.ops.inotify_instance())
    })
    .flatten()
    {
        Some(instance) => instance,
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let Some(id) = is_inotify else {
        ctx.set_return(err(EINVAL));
        return;
    };
    let raw = match copy_user_cstr_checked(a.arg1, 4096) {
        Ok(p) => p,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    let follow = mask & IN_DONT_FOLLOW == 0;
    let found =
        match crate::handlers::user_path_lookup(task, -100, &raw, follow, mask & IN_ONLYDIR != 0) {
            Ok(found) => found,
            Err(errno) => {
                ctx.set_return(err(errno));
                return;
            }
        };
    if let Err(errno) = crate::handlers::looked_up_permission(
        task,
        &found,
        follow,
        narf_filesystem::AccessRequest {
            read: true,
            write: false,
            exec: false,
        },
    ) {
        ctx.set_return(err(errno));
        return;
    }
    // Mutation hooks dispatch host-view absolute paths after applying the
    // caller's chroot. Key the watch by that same resolved identity so a task
    // watching `/run` inside a chroot receives changes published as
    // `<root>/run/...`. Relative and absolute spellings still collapse to the
    // same key through `user_path_lookup`.
    let mut path = found.path;
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    let wd = with_inotify_registry(|registry| {
        let st = registry.instances.get_mut(&id)?;
        // Re-adding an already-watched path returns the existing wd and
        // replaces its mask (ORs into it under IN_MASK_ADD); IN_MASK_CREATE
        // refuses an existing watch.
        if let Some((wd, w)) = st.watches.by_path_mut(&path) {
            if mask & IN_MASK_CREATE != 0 {
                return Some(Err(EEXIST));
            }
            let old = w.mask;
            if mask & IN_MASK_ADD != 0 {
                w.mask |= mask;
            } else {
                w.mask = mask;
            }
            mark_filter_update(&path, MarkReach::ObjectAndChildren, old, w.mask);
            return Some(Ok(wd));
        }
        let Some(wd) = st.allocate_watch_descriptor() else {
            return Some(Err(ENOSPC));
        };
        // `fsnotify_add_mark`: attach to the object, then publish the mask.
        connector_add(&mut registry.connectors, &path, id);
        mark_filter_update(&path, MarkReach::ObjectAndChildren, 0, mask);
        st.watches.insert(wd, Watch { path, mask });
        Some(Ok(wd))
    });
    match wd {
        Some(Ok(wd)) => ctx.set_return(SyscallReturn::ok(wd as u64)),
        Some(Err(errno)) => ctx.set_return(err(errno)),
        None => ctx.set_return(err(EBADF)),
    }
}

/// `inotify_rm_watch(fd, wd)`.
pub fn sys_inotify_rm_watch(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    // `CLASS(fd, f)` -> -EBADF; an open fd that is not an inotify instance
    // is `if (fd_file(f)->f_op != &inotify_fops) return -EINVAL;`.
    let id = match fd::with_table(task, |t| {
        t.get(a.arg0 as u32).map(|e| e.ops.inotify_instance())
    })
    .flatten()
    {
        Some(Some(id)) => id,
        Some(None) => {
            ctx.set_return(err(EINVAL));
            return;
        }
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    let wd = a.arg1 as i32;
    let removed = with_inotify_registry(|registry| {
        let watch = registry.instances.get_mut(&id)?.watches.remove(wd);
        if let Some(watch) = &watch {
            unwatch(&mut registry.connectors, id, watch);
        }
        Some(watch.is_some())
    });
    match removed {
        Some(true) => ctx.set_return(SyscallReturn::ok(0)),
        Some(false) => ctx.set_return(err(EINVAL)),
        None => ctx.set_return(err(EBADF)),
    }
}

// ════════════════════════════════════════════════════════════════════
// fanotify
// ════════════════════════════════════════════════════════════════════
//
// A fanotify group is an fd-backed notification queue, like inotify, but
// its events are fixed 24-byte `struct fanotify_event_metadata` records
// that each carry an OPEN fd to the affected object (the default
// FAN_CLASS_NOTIF behaviour). Marks live on absolute paths; when fs_notify
// fires, every group with a matching inode mark queues an event. At read
// time we resolve the stored path, install a fresh fd in the reading
// task's table, and hand its number back in the metadata — the reader
// owns and must close it, exactly as on Linux.
//
// The event mask bits we deliver (FAN_MODIFY/FAN_CLOSE_WRITE/FAN_OPEN/
// FAN_MOVED_*/FAN_CREATE/FAN_DELETE) are numerically equal to the matching
// IN_* bits, so the shared fs_notify mask drives both subsystems.

// fanotify_init flags.
const FAN_CLOEXEC: u64 = 0x0000_0001;
const FAN_NONBLOCK: u64 = 0x0000_0002;
const FAN_CLASS_CONTENT: u64 = 0x0000_0004;
const FAN_CLASS_PRE_CONTENT: u64 = 0x0000_0008;
const FAN_CLASS_BITS: u64 = FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT;
const FAN_REPORT_PIDFD: u64 = 0x0000_0080;
const FAN_REPORT_TID: u64 = 0x0000_0100;
const FAN_REPORT_FID: u64 = 0x0000_0200;
const FAN_REPORT_DIR_FID: u64 = 0x0000_0400;
const FAN_REPORT_NAME: u64 = 0x0000_0800;
const FAN_REPORT_TARGET_FID: u64 = 0x0000_1000;
const FAN_REPORT_MNT: u64 = 0x0000_4000;
const FANOTIFY_FID_BITS: u64 =
    FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_TARGET_FID;
/// `FANOTIFY_INIT_FLAGS` (incl. FAN_ENABLE_AUDIT): every defined init bit.
/// Probed on Linux 6.18: bits 0..=14 are known, 15+ are -EINVAL.
const FANOTIFY_INIT_FLAGS: u64 = 0x0000_7fff;
/// `FANOTIFY_ADMIN_INIT_FLAGS`: the permission classes, unlimited
/// queue/marks, audit, pidfd/tid reporting and FAN_REPORT_FD_ERROR — the
/// bits an unprivileged group may not ask for (probed: -EPERM).
const FANOTIFY_ADMIN_INIT_FLAGS: u64 = 0x0000_21fc;
/// `FANOTIFY_INIT_ALL_EVENT_F_BITS`: O_ACCMODE | O_APPEND | O_NONBLOCK |
/// O_DSYNC | O_LARGEFILE | O_NOATIME | O_CLOEXEC | __O_SYNC.
const FANOTIFY_INIT_ALL_EVENT_F_BITS: u64 = 0x001c_dc03;
// fanotify_mark flags.
const FAN_MARK_ADD: u64 = 0x0000_0001;
const FAN_MARK_REMOVE: u64 = 0x0000_0002;
const FAN_MARK_DONT_FOLLOW: u64 = 0x0000_0004;
const FAN_MARK_ONLYDIR: u64 = 0x0000_0008;
const FAN_MARK_FLUSH: u64 = 0x0000_0080;
/// `FANOTIFY_MARK_TYPE_BITS`: FAN_MARK_MOUNT | FAN_MARK_FILESYSTEM (and
/// their union, FAN_MARK_MNTNS).
const FANOTIFY_MARK_TYPE_BITS: u64 = 0x0000_0110;
/// `FANOTIFY_MARK_FLAGS`: every defined mark flag (probed: 0x800+ is -EINVAL).
const FANOTIFY_MARK_FLAGS: u64 = 0x0000_07ff;
/// `struct fanotify_event_metadata` is a fixed 24 bytes.
pub(crate) const FAN_EVENT_METADATA_LEN: usize = 24;
const FANOTIFY_METADATA_VERSION: u8 = 3;

struct FanGroup {
    /// Absolute path → mark mask (inode marks only).
    marks: BTreeMap<String, u64>,
    /// Queued events: (affected path, event mask, causing pid).
    events: VecDeque<(String, u64, i32)>,
    /// The group's notification wait queue (`fanotify_poll`): waiters register
    /// and then compute readiness from `events`; `fanotify_dispatch` wakes it
    /// after queueing. No cached level (see `InotifyState::readiness`). Behind
    /// the global `FANOTIFY` lock: `FanotifyFile` clones the `Arc` out under
    /// it and arms or wakes OFF it.
    readiness: Arc<narf_lib::readiness::WaitQueue>,
}

/// Every fanotify group, and the inode marks on each path across them.
#[derive(Default)]
struct FanotifyRegistry {
    groups: BTreeMap<u64, FanGroup>,
    /// The inode marks attached to each marked object ([`MarkConnectors`]).
    connectors: MarkConnectors,
}

static FANOTIFY: IrqSafeSpinLock<Option<FanotifyRegistry>> = IrqSafeSpinLock::new(None);
static FANOTIFY_NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Set once any fanotify group exists; lets the fs_notify dispatch and
/// sys_read skip fanotify work entirely on the common path.
static FANOTIFY_ACTIVE: AtomicBool = AtomicBool::new(false);

// ── Mark connectors and the no-watcher fast path ────────────────────
//
// Linux hangs every mark off the object it watches (the inode's, mount's or
// superblock's `fsnotify_mark_connector`) and keeps the union of their event
// masks beside it (`i_fsnotify_mask`, `mnt_fsnotify_mask`,
// `s_fsnotify_mask`), with `DCACHE_FSNOTIFY_PARENT_WATCHED` set on the
// children of a directory whose marks want their events. `fsnotify()` tests
// the event against those masks before it takes any lock, and then walks
// only the marks on the object and its parent.
//
// Every NARF notify site names its object by host path, and watches and
// marks are keyed on that path, so the connector is keyed by it too:
//
// - `MarkConnectors`, one per subsystem registry: path to the instances or
//   groups holding a mark there. A dispatch visits those, not every
//   instance.
// - `MARKED_EVENTS`: the union of every mark's event mask. An event no mark
//   anywhere asks for returns on one load, before its path is even hashed.
// - `MARKED_SELF[slot]` / `MARKED_CHILDREN[slot]`: per path-hash slot, the
//   union of the event masks of the marks on paths hashing there, and of
//   those that also report their children's events (every inotify watch;
//   Linux sets `FS_EVENT_ON_CHILD` on each). An event passes only when its
//   object's slot or its parent's children slot carries one of its bits;
//   a slot collision only costs the connector lookup.
//
// The masks are rebuilt from exact per-bit counts under `MARK_FILTER`,
// taken inside the registry lock that changes the mark. Without this, once
// any inotify instance existed (every desktop session has dozens), each
// open(2), close(2) and write(2) serialised on the global registry lock and
// visited every instance.

/// The paths marks are attached at, each to the ids (ascending) of the
/// inotify instances or fanotify groups holding a mark there: the objects'
/// `fsnotify_mark_connector`s.
type MarkConnectors = BTreeMap<String, Vec<u64>>;

/// Attach group `group`'s mark to the object at `path`.
fn connector_add(connectors: &mut MarkConnectors, path: &str, group: u64) {
    let groups = connectors.entry(String::from(path)).or_default();
    if let Err(at) = groups.binary_search(&group) {
        groups.insert(at, group);
    }
}

/// Detach group `group`'s mark from the object at `path`; the connector
/// goes with its last mark.
fn connector_remove(connectors: &mut MarkConnectors, path: &str, group: u64) {
    if let Some(groups) = connectors.get_mut(path) {
        if let Ok(at) = groups.binary_search(&group) {
            groups.remove(at);
        }
        if groups.is_empty() {
            connectors.remove(path);
        }
    }
}

/// The groups with a mark on the object at `path`, ascending.
fn connector_groups<'a>(connectors: &'a MarkConnectors, path: &str) -> &'a [u64] {
    connectors.get(path).map_or(&[][..], Vec::as_slice)
}

/// The ids in either ascending list, ascending, each once.
fn union_ascending<'a>(a: &'a [u64], b: &'a [u64]) -> impl Iterator<Item = u64> + 'a {
    let (mut i, mut j) = (0, 0);
    core::iter::from_fn(move || {
        let next = match (a.get(i), b.get(j)) {
            (Some(&x), Some(&y)) if x == y => {
                i += 1;
                j += 1;
                x
            }
            (Some(&x), Some(&y)) if x < y => {
                i += 1;
                x
            }
            (_, Some(&y)) => {
                j += 1;
                y
            }
            (Some(&x), None) => {
                i += 1;
                x
            }
            (None, None) => return None,
        };
        Some(next)
    })
}

/// Which events reach a mark: those on the marked object only (a fanotify
/// inode mark), or those on the object's children too (an inotify watch).
#[derive(Clone, Copy, PartialEq, Eq)]
enum MarkReach {
    Object,
    ObjectAndChildren,
}

/// The event bits a mark can ask for (`IN_ALL_EVENTS`; the `FAN_*` event
/// bits NARF delivers share their values).
const MARK_EVENT_BITS: usize = 12;
const MARK_EVENT_MASK: u32 = (1 << MARK_EVENT_BITS) - 1;

const MARK_SLOTS: usize = 4096;
static MARKED_SELF: [AtomicU32; MARK_SLOTS] = [const { AtomicU32::new(0) }; MARK_SLOTS];
static MARKED_CHILDREN: [AtomicU32; MARK_SLOTS] = [const { AtomicU32::new(0) }; MARK_SLOTS];
static MARKED_EVENTS: AtomicU32 = AtomicU32::new(0);

/// Per event bit, how many marks ask for it: in the whole system, and per
/// slot on the object itself and on its children. The published masks are
/// these counts' nonzero bits.
struct MarkFilter {
    events: [u32; MARK_EVENT_BITS],
    slots: BTreeMap<usize, SlotMarks>,
}

#[derive(Default)]
struct SlotMarks {
    on_self: [u32; MARK_EVENT_BITS],
    on_children: [u32; MARK_EVENT_BITS],
}

static MARK_FILTER: IrqSafeSpinLock<MarkFilter> = IrqSafeSpinLock::new(MarkFilter {
    events: [0; MARK_EVENT_BITS],
    slots: BTreeMap::new(),
});

#[inline]
fn mark_slot(path: &str) -> usize {
    // FNV-1a: cheap, and every byte of the path participates.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in path.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash ^ (hash >> 32)) as usize & (MARK_SLOTS - 1)
}

/// The bits whose count is nonzero.
fn counted_mask(counts: &[u32; MARK_EVENT_BITS]) -> u32 {
    let mut mask = 0;
    for (bit, &count) in counts.iter().enumerate() {
        if count != 0 {
            mask |= 1 << bit;
        }
    }
    mask
}

/// Move each bit's count by that bit's change from `old` to `new`.
fn adjust_mark_counts(counts: &mut [u32; MARK_EVENT_BITS], old: u32, new: u32) {
    for (bit, count) in counts.iter_mut().enumerate() {
        let flag = 1 << bit;
        match (old & flag != 0, new & flag != 0) {
            (false, true) => *count += 1,
            (true, false) => {
                debug_assert!(*count != 0, "fsnotify mark filter underflow");
                *count = count.saturating_sub(1);
            }
            _ => {}
        }
    }
}

/// A mark on `path` that reaches `reach` changed its mask from `old` to
/// `new` (0 for a mark being added or removed): adjust the counts and
/// republish the masks the fast path reads (`fsnotify_recalc_mask`).
/// Called under the registry lock that changes the mark.
fn mark_filter_update(path: &str, reach: MarkReach, old: u32, new: u32) {
    let (old, new) = (old & MARK_EVENT_MASK, new & MARK_EVENT_MASK);
    if old == new {
        return;
    }
    let slot = mark_slot(path);
    let mut filter = MARK_FILTER.lock();
    let MarkFilter { events, slots } = &mut *filter;
    let marks = slots.entry(slot).or_default();
    adjust_mark_counts(events, old, new);
    adjust_mark_counts(&mut marks.on_self, old, new);
    if reach == MarkReach::ObjectAndChildren {
        adjust_mark_counts(&mut marks.on_children, old, new);
    }
    let on_self = counted_mask(&marks.on_self);
    let on_children = counted_mask(&marks.on_children);
    if on_self == 0 && on_children == 0 {
        slots.remove(&slot);
    }
    MARKED_SELF[slot].store(on_self, Ordering::Release);
    MARKED_CHILDREN[slot].store(on_children, Ordering::Release);
    MARKED_EVENTS.store(counted_mask(events), Ordering::Release);
}

/// Whether any mark in the system asks for an event in `mask`. False
/// proves no watch or mark can take it.
#[inline]
fn event_marked(mask: u32) -> bool {
    MARKED_EVENTS.load(Ordering::Acquire) & mask != 0
}

/// Could an event in `mask` on `abs_path` reach a mark: one on the object
/// itself, or (inotify) one on its parent directory? `fsnotify()`'s
/// `marks_mask & test_mask` early return, before any lock.
#[inline]
fn event_maybe_watched(abs_path: &str, mask: u32) -> bool {
    if !event_marked(mask) {
        return false;
    }
    if MARKED_SELF[mark_slot(abs_path)].load(Ordering::Acquire) & mask != 0 {
        return true;
    }
    // `/` is its own parent, and its watch is reported without a name.
    let (parent, _) = parent_and_base(abs_path);
    parent != abs_path && MARKED_CHILDREN[mark_slot(parent)].load(Ordering::Acquire) & mask != 0
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_event_maybe_watched(abs_path: &str, mask: u32) -> bool {
    event_maybe_watched(abs_path, mask)
}

fn with_fanotify_registry<R>(f: impl FnOnce(&mut FanotifyRegistry) -> R) -> R {
    let mut g = FANOTIFY.lock();
    f(g.get_or_insert_with(FanotifyRegistry::default))
}

fn with_fanotify<R>(f: impl FnOnce(&mut BTreeMap<u64, FanGroup>) -> R) -> R {
    with_fanotify_registry(|registry| f(&mut registry.groups))
}

/// Retire group `group`'s inode mark with mask `mask` on `path`.
fn unmark(connectors: &mut MarkConnectors, group: u64, path: &str, mask: u64) {
    connector_remove(connectors, path, group);
    mark_filter_update(path, MarkReach::Object, mask as u32, 0);
}

/// fanotify half of [`fs_notify`]: queue an event on every group holding
/// an inode mark for `abs_path` (its connector) whose mark mask intersects
/// the event.
fn fanotify_dispatch(abs_path: &str, mask: u64) {
    if !FANOTIFY_ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let pid = current_task_id() as i32;
    let woken = with_fanotify_registry(|registry| {
        let mut woken: Vec<Arc<narf_lib::readiness::WaitQueue>> = Vec::new();
        for id in connector_groups(&registry.connectors, abs_path) {
            let Some(group) = registry.groups.get_mut(id) else {
                continue;
            };
            if let Some(&mark_mask) = group.marks.get(abs_path) {
                let hit = mark_mask & mask;
                if hit != 0 {
                    group.events.push_back((String::from(abs_path), hit, pid));
                    woken.push(group.readiness.clone());
                }
            }
        }
        woken
    });
    // Produce site: a dispatch only ADDS an event, so each group that queued one
    // crosses a rising POLL_IN edge. Publish it OFF the FANOTIFY lock (the cell
    // has its own lock) to wake a poll/epoll armed on this group fd via its
    // durable cell — additive to the kept notify(0) fired by the fs_notify /
    // notify_moved caller after this returns.
    for cell in woken {
        // Linux wait-queue: fire on every queued event so an EPOLLET consumer
        // re-fires even when the fd stays readable at the same level.
        cell.wake(narf_filesystem::POLL_IN);
    }
}

struct FanotifyFile {
    id: u64,
}

/// `fanotify_release`: the last close destroys the group, detaching its
/// marks from their connectors and the mark filter (`fsnotify_destroy_group`).
/// `FANOTIFY_ACTIVE` is recomputed under the registry lock: a concurrent
/// `fanotify_init` publishes its group under the same lock, so the flag is
/// never cleared while a live group exists.
impl Drop for FanotifyFile {
    fn drop(&mut self) {
        let id = self.id;
        let group = with_fanotify_registry(|registry| {
            let group = registry.groups.remove(&id);
            if let Some(g) = &group {
                for (path, &mask) in &g.marks {
                    unmark(&mut registry.connectors, id, path, mask);
                }
            }
            FANOTIFY_ACTIVE.store(!registry.groups.is_empty(), Ordering::Release);
            group
        });
        drop(group);
    }
}

impl FileOps for FanotifyFile {
    /// Linux `fanotify_init` uses `anon_inode_getfile_fmode("[fanotify]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[fanotify]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn poll_readiness(&self) -> u32 {
        let has_events = with_fanotify(|m| {
            m.get(&self.id)
                .map(|group| !group.events.is_empty())
                .unwrap_or(false)
        });
        if has_events {
            narf_filesystem::POLL_IN
        } else {
            0
        }
    }

    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // fanotify delivery installs an fd per event, which needs the
        // fd-table lock — and the generic sys_read holds that lock across
        // this call. So reads on a fanotify fd are intercepted up front in
        // sys_read (see `fanotify_read_into`), never reaching here. This
        // path is only hit by other read entry points; surface 0 (no
        // events delivered) rather than risk the re-entrant lock.
        let _ = buf;
        // No events queued is would-block, not EOF. When events ARE queued
        // this still reports 0: delivery needs an fd installed per event and
        // that path lives in sys_read. Pre-existing limitation, narrowed here
        // to the case where it cannot mislead.
        let id = self.id;
        let empty = with_fanotify(|m| {
            m.get(&id)
                .map(|group| group.events.is_empty())
                .unwrap_or(false)
        });
        Box::pin(async move {
            if empty {
                Err(FsError::WouldBlock)
            } else {
                Ok(0)
            }
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // Writing to a fanotify fd issues access-permission responses,
        // which NARF's notify-class groups don't use.
        Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    /// Durable per-fd wake. The group's readiness cell lives behind the global
    /// `FANOTIFY` lock, so — like the lock-guarded ring cells in `socket.rs` —
    /// clone the `Arc` out UNDER the lock and `arm` OFF it. `None` if the group
    /// has been torn down, so the caller keeps the legacy backstop path.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let cell = with_fanotify(|m| m.get(&self.id).map(|g| g.readiness.clone()))?;
        Some(cell.arm(task_id, interest, waker, || self.poll_readiness()))
    }

    /// Persistent arm (epoll `eppoll_entry`): register a never-consumed waiter on
    /// the group cell so an EPOLLET consumer re-fires on every queued event.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let cell = with_fanotify(|m| m.get(&self.id).map(|g| g.readiness.clone()))?;
        Some(cell.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let cell = with_fanotify(|m| m.get(&self.id).map(|g| g.readiness.clone()))?;
        Some(cell.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }

    /// Remove this task's waiter from the group cell; `false` if the group is
    /// gone (the caller then runs its legacy disarm path).
    fn disarm_readiness(&self, task_id: u64) -> bool {
        match with_fanotify(|m| m.get(&self.id).map(|g| g.readiness.clone())) {
            Some(cell) => {
                cell.disarm(task_id);
                true
            }
            None => false,
        }
    }

    fn fanotify_instance(&self) -> Option<u64> {
        Some(self.id)
    }
}

/// Pop up to `max` queued events from a fanotify group as
/// `(path, mask, pid)` tuples, WITHOUT opening fds — the caller
/// (`sys_read`) installs the per-event fds once the fd-table lock is free.
pub(crate) fn fanotify_drain(group_id: u64, max: usize) -> Vec<(String, u64, i32)> {
    let mut out = Vec::new();
    with_fanotify(|m| {
        if let Some(g) = m.get_mut(&group_id) {
            for _ in 0..max {
                match g.events.pop_front() {
                    Some(e) => out.push(e),
                    None => break,
                }
            }
        }
    });
    // Consume site: nothing to publish; the group's wait queue keeps no level.
    let _ = group_id;
    out
}

/// True once any fanotify group has been created — a cheap guard so
/// sys_read skips the fd-table probe on the common (no-fanotify) path.
pub(crate) fn fanotify_active() -> bool {
    FANOTIFY_ACTIVE.load(Ordering::Relaxed)
}

/// Map an fd to its fanotify group id, if it is one.
pub(crate) fn fanotify_instance_of(task: u64, fd_no: u32) -> Option<u64> {
    fd::with_table(task, |t| {
        t.get(fd_no).and_then(|e| e.ops.fanotify_instance())
    })
    .flatten()
}

/// Serialize one `struct fanotify_event_metadata` (24 bytes).
pub(crate) fn build_fan_metadata(mask: u64, fd: i32, pid: i32) -> [u8; FAN_EVENT_METADATA_LEN] {
    let mut meta = [0u8; FAN_EVENT_METADATA_LEN];
    meta[0..4].copy_from_slice(&(FAN_EVENT_METADATA_LEN as u32).to_ne_bytes());
    meta[4] = FANOTIFY_METADATA_VERSION;
    meta[5] = 0; // reserved
    meta[6..8].copy_from_slice(&(FAN_EVENT_METADATA_LEN as u16).to_ne_bytes());
    meta[8..16].copy_from_slice(&mask.to_ne_bytes());
    meta[16..20].copy_from_slice(&fd.to_ne_bytes());
    meta[20..24].copy_from_slice(&pid.to_ne_bytes());
    meta
}

/// `fanotify_init(flags, event_f_flags)` → group fd.
///
/// `fs/notify/fanotify/fanotify_user.c` validates before creating the group:
///
/// ```text
///   if (!capable(CAP_SYS_ADMIN) &&
///       ((flags & FANOTIFY_ADMIN_INIT_FLAGS) ||
///        !(flags & (FANOTIFY_FID_BITS | FAN_REPORT_MNT))))  return -EPERM;
///   if (flags & ~FANOTIFY_INIT_FLAGS)                        return -EINVAL;
///   if ((flags & FAN_REPORT_PIDFD) && (flags & FAN_REPORT_TID)) return -EINVAL;
///   if (event_f_flags & ~FANOTIFY_INIT_ALL_EVENT_F_BITS)     return -EINVAL;
///   if ((event_f_flags & O_ACCMODE) == 3)                    return -EINVAL;
///   if (fid_mode && class != FAN_CLASS_NOTIF)                return -EINVAL;
///   if ((fid_mode & FAN_REPORT_NAME) && !(fid_mode & FAN_REPORT_DIR_FID)) -EINVAL;
///   if ((fid_mode & FAN_REPORT_TARGET_FID) && !(NAME && FID))             -EINVAL;
///   ... class CONTENT|PRE_CONTENT together                   -> -EINVAL
/// ```
///
/// Every flag combination used to be accepted, including from an
/// unprivileged caller. (The group itself still delivers fd-style events
/// whatever FAN_REPORT_* asked for — a LINUX-GAP outside errno parity.)
pub fn sys_fanotify_init(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg0 as u32 as u64;
    let event_f_flags = ctx.args().arg1 as u32 as u64;
    if !crate::handlers::capable(crate::handlers::CAP_SYS_ADMIN)
        && (flags & FANOTIFY_ADMIN_INIT_FLAGS != 0
            || flags & (FANOTIFY_FID_BITS | FAN_REPORT_MNT) == 0)
    {
        ctx.set_return(err(EPERM));
        return;
    }
    let fid_mode = flags & FANOTIFY_FID_BITS;
    let invalid = flags & !FANOTIFY_INIT_FLAGS != 0
        || (flags & FAN_REPORT_PIDFD != 0 && flags & FAN_REPORT_TID != 0)
        || event_f_flags & !FANOTIFY_INIT_ALL_EVENT_F_BITS != 0
        || event_f_flags & 0o3 == 0o3
        || (fid_mode != 0 && flags & FAN_CLASS_BITS != 0)
        || (fid_mode & FAN_REPORT_NAME != 0 && fid_mode & FAN_REPORT_DIR_FID == 0)
        || (fid_mode & FAN_REPORT_TARGET_FID != 0
            && (fid_mode & FAN_REPORT_NAME == 0 || fid_mode & FAN_REPORT_FID == 0))
        // Probed: FAN_REPORT_MNT cannot be combined with fid reporting.
        || (flags & FAN_REPORT_MNT != 0 && fid_mode != 0)
        || flags & FAN_CLASS_BITS == FAN_CLASS_BITS;
    if invalid {
        ctx.set_return(err(EINVAL));
        return;
    }
    let id = FANOTIFY_NEXT_ID.fetch_add(1, Ordering::Relaxed);
    // Insert + gate publish under one lock hold: a concurrent last close
    // recomputes the gate under this lock.
    with_fanotify(|m| {
        m.insert(
            id,
            FanGroup {
                marks: BTreeMap::new(),
                events: VecDeque::new(),
                // Fresh group: no events queued, never writable → mask 0.
                readiness: Arc::new(narf_lib::readiness::WaitQueue::new()),
            },
        );
        FANOTIFY_ACTIVE.store(true, Ordering::Relaxed);
    });
    let file: Arc<dyn FileOps> = Arc::new(FanotifyFile { id });
    let cloexec = if flags & FAN_CLOEXEC != 0 {
        fd::FD_CLOEXEC
    } else {
        0
    };
    let status = if flags & FAN_NONBLOCK != 0 {
        fd::O_NONBLOCK
    } else {
        0
    };
    match task_open_call(task_open(file, cloexec, status)).flatten() {
        Some(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        // `get_unused_fd_flags` failing is RLIMIT_NOFILE: -EMFILE.
        None => ctx.set_return(err(EMFILE)),
    }
}

/// `fanotify_mark(fanotify_fd, flags, mask, dirfd, pathname)`.
///
/// `do_fanotify_mark` validates the arguments BEFORE resolving the group fd:
///
/// ```text
///   if (upper_32_bits(mask))             return -EINVAL;
///   if (flags & ~FANOTIFY_MARK_FLAGS)    return -EINVAL;
///   switch (flags & (ADD | REMOVE | FLUSH)) {
///   case ADD: case REMOVE: if (!mask) return -EINVAL; break;
///   case FLUSH: if (flags & ~(FANOTIFY_MARK_TYPE_BITS | FLUSH)) return -EINVAL; break;
///   default: return -EINVAL;
///   }
///   CLASS(fd, f)(fanotify_fd);  if (fd_empty(f)) return -EBADF;
///   if (fd_file(f)->f_op != &fanotify_fops)     return -EINVAL;
///   fanotify_find_path(): pathname NULL -> dfd itself (-EBADF, ONLYDIR -ENOTDIR),
///                         else user_path_at(dfd, pathname, ...) + MAY_READ
///   fanotify_remove_mark(): no such mark -> -ENOENT
/// ```
///
/// This used to report a non-fanotify fd as -EBADF, validate nothing, mark
/// names that did not exist, and answer a missing mark with -EINVAL.
pub fn sys_fanotify_mark(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let flags = a.arg1 as u32 as u64;
    let mask = a.arg2;
    let dirfd = a.arg3 as i32 as i64;
    if mask >> 32 != 0 || flags & !FANOTIFY_MARK_FLAGS != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let cmd = flags & (FAN_MARK_ADD | FAN_MARK_REMOVE | FAN_MARK_FLUSH);
    let args_ok = match cmd {
        FAN_MARK_ADD | FAN_MARK_REMOVE => mask != 0,
        FAN_MARK_FLUSH => flags & !(FANOTIFY_MARK_TYPE_BITS | FAN_MARK_FLUSH) == 0,
        _ => false,
    };
    if !args_ok {
        ctx.set_return(err(EINVAL));
        return;
    }
    let id = match fd::with_table(task, |t| {
        t.get(a.arg0 as u32).map(|e| e.ops.fanotify_instance())
    })
    .flatten()
    {
        Some(Some(id)) => id,
        Some(None) => {
            ctx.set_return(err(EINVAL));
            return;
        }
        None => {
            ctx.set_return(err(EBADF));
            return;
        }
    };
    if cmd == FAN_MARK_FLUSH {
        // NARF keeps inode marks only; a mount/filesystem flush has none
        // of its kind to remove.
        if flags & FANOTIFY_MARK_TYPE_BITS == 0 {
            with_fanotify_registry(|registry| {
                if let Some(g) = registry.groups.get_mut(&id) {
                    for (path, &mask) in &g.marks {
                        unmark(&mut registry.connectors, id, path, mask);
                    }
                    g.marks.clear();
                }
            });
        }
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    let only_dir = flags & FAN_MARK_ONLYDIR != 0;
    let path = if a.arg4 == 0 {
        // A NULL pathname marks the object `dfd` itself refers to.
        let is_dir = if dirfd < 0 {
            None
        } else {
            fd::with_table(task, |t| {
                t.get(dirfd as u32).map(|e| e.ops.as_dir().is_some())
            })
            .flatten()
        };
        let Some(is_dir) = is_dir else {
            ctx.set_return(err(EBADF));
            return;
        };
        if only_dir && !is_dir {
            ctx.set_return(err(ENOTDIR));
            return;
        }
        fd_path(task, dirfd as u32)
    } else {
        let raw = match copy_user_cstr_checked(a.arg4, 4096) {
            Ok(p) => p,
            Err(errno) => {
                ctx.set_return(err(errno));
                return;
            }
        };
        let follow = flags & FAN_MARK_DONT_FOLLOW == 0;
        let found = match crate::handlers::user_path_lookup(task, dirfd, &raw, follow, only_dir) {
            Ok(found) => found,
            Err(errno) => {
                ctx.set_return(err(errno));
                return;
            }
        };
        if let Err(errno) = crate::handlers::looked_up_permission(
            task,
            &found,
            follow,
            narf_filesystem::AccessRequest {
                read: true,
                write: false,
                exec: false,
            },
        ) {
            ctx.set_return(err(errno));
            return;
        }
        Some(found.user_path)
    };
    // An anonymous object (no path to key an inode mark on) is accepted, as
    // Linux accepts it; NARF simply has no path event that could match it.
    let Some(path) = path else {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    };
    let r = with_fanotify_registry(|registry| {
        let g = registry.groups.get_mut(&id)?;
        if cmd == FAN_MARK_ADD {
            let old = g.marks.get(&path).copied();
            if old.is_none() {
                connector_add(&mut registry.connectors, &path, id);
            }
            let old = old.unwrap_or(0);
            mark_filter_update(&path, MarkReach::Object, old as u32, (old | mask) as u32);
            g.marks.insert(path, old | mask);
            Some(Ok(()))
        } else if let Some(cur) = g.marks.get_mut(&path) {
            let old = *cur;
            *cur &= !mask;
            let new = *cur;
            mark_filter_update(&path, MarkReach::Object, old as u32, new as u32);
            if new == 0 {
                g.marks.remove(&path);
                connector_remove(&mut registry.connectors, &path, id);
            }
            Some(Ok(()))
        } else {
            // `fanotify_remove_mark`: no mark on this object -> -ENOENT.
            Some(Err(ENOENT))
        }
    });
    match r {
        Some(Ok(())) => ctx.set_return(SyscallReturn::ok(0)),
        Some(Err(errno)) => ctx.set_return(err(errno)),
        None => ctx.set_return(err(EBADF)),
    }
}
