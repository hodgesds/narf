// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux-compatible POSIX message-queue filesystem.
//!
//! Linux uses one set of mqueue inode objects for both the `mq_*` syscalls and
//! every mount of `mqueue` in the same IPC namespace.  This module mirrors
//! that shape: named queues live in a namespace-keyed registry, open message
//! queue descriptions retain the queue after unlink, and [`MqueueFs`] exposes
//! the same live names and queue-status files through the VFS.

use crate::tcb_map::{list_locked, ArenaString, TcbMap};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_arena::TcbWeak;
use narf_memory::kmem::{KernelCharge, KernelItem};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    posix_access_ok, AccessRequest, Accessor, DirEntry, DirOps, FileOps, FileOwner, FileType,
    FsError, FsFuture, FsInstance, FsStat, Mode, Stat, POLL_IN, POLL_OUT,
};

/// Linux `MQ_PRIO_MAX` (`include/uapi/linux/mqueue.h`).
pub const MQ_PRIO_MAX: u32 = 32_768;
/// `DFLT_MSG` — `ipc_namespace.mq_msg_default`.
pub const MQ_DEFAULT_MAXMSG: i64 = 10;
/// `DFLT_MSGSIZE` — `mq_msgsize_default`.
pub const MQ_DEFAULT_MSGSIZE: i64 = 8_192;
/// `DFLT_MSGMAX` — `mq_msg_max`.
pub const MQ_MAXMSG: i64 = 10;
/// `DFLT_MSGSIZEMAX` — `mq_msgsize_max`.
pub const MQ_MSGSIZE_MAX: i64 = 8_192;
/// `DFLT_QUEUESMAX` — `mq_queues_max`.
pub const MQ_QUEUES_MAX: usize = 256;
/// `HARD_MSGMAX`: the ceiling even CAP_SYS_RESOURCE cannot pass.
pub const MQ_HARD_MAXMSG: i64 = 65_536;
/// `HARD_MSGSIZEMAX`.
pub const MQ_HARD_MSGSIZE: i64 = 16 * 1024 * 1024;

/// One IPC namespace's POSIX message-queue limits
/// (`ipc/mqueue.c`'s `mq_sysctls`, under `/proc/sys/fs/mqueue/`).
///
/// They are the caller's to supply because they live with the IPC
/// namespaces in `narf_userspace`, which this crate cannot reach — the same
/// reason `MqueueOpenOptions` carries the uid, gid and umask.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MqueueLimits {
    /// `mq_queues_max` — queues per namespace.
    pub queues_max: usize,
    /// `mq_msg_max` — the largest `mq_maxmsg` an unprivileged create may ask.
    pub msg_max: i64,
    /// `mq_msgsize_max` — likewise for `mq_msgsize`.
    pub msgsize_max: i64,
    /// `mq_msg_default` — `mq_maxmsg` when `mq_open` passes no attr.
    pub msg_default: i64,
    /// `mq_msgsize_default`.
    pub msgsize_default: i64,
}

impl Default for MqueueLimits {
    fn default() -> Self {
        Self {
            queues_max: MQ_QUEUES_MAX,
            msg_max: MQ_MAXMSG,
            msgsize_max: MQ_MSGSIZE_MAX,
            msg_default: MQ_DEFAULT_MAXMSG,
            msgsize_default: MQ_DEFAULT_MSGSIZE,
        }
    }
}

pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NONBLOCK: u32 = 0o4000;

/// Linux `struct mq_attr` fields used by the kernel ABI.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MqueueAttr {
    pub flags: i64,
    pub maxmsg: i64,
    pub msgsize: i64,
    pub curmsgs: i64,
}

impl Default for MqueueAttr {
    fn default() -> Self {
        Self {
            flags: 0,
            maxmsg: MQ_DEFAULT_MAXMSG,
            msgsize: MQ_DEFAULT_MSGSIZE,
            curmsgs: 0,
        }
    }
}

/// Errors surfaced by the typed mqueue API and translated to Linux errno by
/// the userspace syscall layer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MqueueError {
    NotFound,
    Exists,
    Invalid,
    NameTooLong,
    /// -EACCES: a permission check on the queue's mode bits failed.
    PermissionDenied,
    /// -EPERM: the mqueuefs root's sticky bit refused the removal.
    ///
    /// Distinct from `PermissionDenied` because Linux's errnos are:
    /// `may_delete` returns -EACCES when the directory check fails and
    /// -EPERM when `check_sticky` does, and `mq_unlink` can only ever
    /// produce the latter — the directory is 01777, so the permission
    /// check passes for everyone.
    OperationNotPermitted,
    NoSpace,
    BadDescriptor,
    MessageTooLarge,
    WouldBlock,
    Busy,
    /// No room below the `memory.max` of the caller's cgroup.
    NoMemory,
}

/// Creation and open-file-description inputs for [`open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqueueOpenOptions {
    pub flags: u32,
    pub mode: u16,
    pub umask: u16,
    /// The caller's filesystem identity: `fsuid`/`fsgid` (the ownership a
    /// created queue gets, as `mqueue_get_inode` sets `inode->i_uid =
    /// current_fsuid()`), its supplementary groups, and the two DAC override
    /// capabilities.
    ///
    /// This used to be a bare `uid`/`gid` pair that `open` fed to
    /// `Accessor::new`, whose convenience derivation reads `dac_override:
    /// uid == 0`. That made this the last production DAC decision in the
    /// tree taking its privilege from a uid rather than from a capability
    /// set — a uid-0 task that dropped CAP_DAC_OVERRIDE still opened every
    /// queue in the namespace, one granted the capability still could not,
    /// and because `Accessor::new` leaves `groups` empty, a caller in the
    /// queue's group was denied the group bits entirely.
    pub accessor: Accessor,
    pub attr: Option<MqueueAttr>,
    /// The creating namespace's `/proc/sys/fs/mqueue/*` values.
    pub limits: MqueueLimits,
    /// `capable(CAP_SYS_RESOURCE)`: raises the attr bounds to the HARD_*
    /// ceilings and lets the queue count pass `queues_max`. This used to be
    /// read as `uid == 0`, so a root task that dropped the capability kept
    /// the exemption and a task granted it without being root never got one.
    pub privileged: bool,
}

/// One-shot notification registration. `method` uses Linux SIGEV_* values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MqueueNotification {
    /// `notify_owner`: the process (tgid) that registered, whichever of its
    /// threads made the call.
    pub pid: u64,
    pub method: i32,
    pub signal: i32,
    /// `sigev_value` (the sigval union) registered at mq_notify time. Delivered
    /// as the notification signal's `si_value` (Linux mqueue.c __do_notify).
    pub value: u64,
}

#[derive(Debug)]
struct Message {
    priority: u32,
    bytes: TcbVec<u8>,
    /// `load_msg`: the memory cgroup of the task that sent it.
    _memory: KernelCharge,
}

#[derive(Debug)]
struct QueueState {
    /// By priority, the highest first, and then by the order they came in: the
    /// tree of `struct mqueue_inode_info`, so that neither a send nor a receive
    /// walks the queue, which holds up to `mq_maxmsg` messages.
    messages: TcbMap<(Reverse<u32>, u64), Message>,
    /// The number of the next message.
    sent: u64,
    queued_bytes: usize,
    notification: Option<MqueueNotification>,
}

#[derive(Debug)]
struct Queue {
    inode: u64,
    owner: u32,
    group: u32,
    mode: u16,
    maxmsg: i64,
    msgsize: i64,
    state: IrqSafeSpinLock<QueueState>,
    /// Durable per-fd readiness cell (see `narf_lib::readiness`) — the migration
    /// target that gives a poll/epoll parked on an mqd a TARGETED wake instead
    /// of the `notify(0)` herd + ~10 ms backstop. POLL_IN when the queue holds a
    /// message, POLL_OUT when it has room below `maxmsg` — exactly what
    /// `poll_readiness` reports. Lives on the shared `Arc<Queue>`, so
    /// `MqueueFile::with_readiness` reaches it directly and the default
    /// `arm_readiness`/`disarm_readiness` serve it — the SOLE readiness mechanism
    /// (there is no edge token). `send` publishes and `notify`s POLL_IN; `receive`
    /// publishes and `notify`s POLL_OUT. `notify` fires the wait-queue
    /// unconditionally so an EPOLLET consumer re-fires even at the same level.
    readiness: narf_lib::readiness::Readiness,
    /// `mqueue_inode_cachep`: the memory cgroup of the task that made it.
    _memory: KernelCharge,
}

impl Queue {
    fn new(inode: u64, owner: u32, group: u32, mode: u16, attr: MqueueAttr) -> Self {
        Self {
            inode,
            owner,
            group,
            mode,
            maxmsg: attr.maxmsg,
            msgsize: attr.msgsize,
            state: IrqSafeSpinLock::new(QueueState {
                messages: TcbMap::new(),
                sent: 0,
                queued_bytes: 0,
                notification: None,
            }),
            // A fresh queue is empty: has room (writable), no message (not
            // readable).
            readiness: narf_lib::readiness::Readiness::new(POLL_OUT),
            _memory: KernelCharge::current_anyway(size_of::<Self>() as u64),
        }
    }

    /// Recompute the durable readiness cell from the current message count:
    /// POLL_IN iff non-empty, POLL_OUT iff below `maxmsg`. Reads the state under
    /// its lock, then RELEASES it before `set` (the cell has its own lock; the
    /// two are never held together). Called after every `send`/`receive`;
    /// `event` is the just-changed direction (POLL_IN on send, POLL_OUT on recv).
    fn sync_readiness(&self, event: u32) {
        // Sample and publish under ONE state hold. Sampled under the lock and
        // published after it, a sender's "readable" and a receiver's "empty"
        // could land in the opposite order and leave the cell stale (a waiter
        // then armed against a level the queue no longer has). Waking under
        // the state lock is safe: a waker never takes a queue's state lock.
        let state = self.state.lock();
        let readable = !state.messages.is_empty();
        let writable = state.messages.len() < self.maxmsg as usize;
        let add = (if readable { POLL_IN } else { 0 }) | (if writable { POLL_OUT } else { 0 });
        let clear = (if readable { 0 } else { POLL_IN }) | (if writable { 0 } else { POLL_OUT });
        self.readiness.set(add, clear);
        // Fire the wait-queue for the just-changed direction, masked to ready.
        self.readiness.notify(event & add);
        drop(state);
    }
}

#[derive(Debug)]
struct MqueueFile {
    handle_id: u64,
    queue: Arc<Queue>,
    flags: AtomicU32,
}

impl MqueueFile {
    fn new(handle_id: u64, queue: Arc<Queue>, flags: u32) -> Self {
        Self {
            handle_id,
            queue,
            flags: AtomicU32::new(flags & (O_ACCMODE | O_NONBLOCK)),
        }
    }

    fn attr(&self) -> MqueueAttr {
        let state = self.queue.state.lock();
        MqueueAttr {
            flags: i64::from(self.flags.load(Ordering::Acquire) & O_NONBLOCK),
            maxmsg: self.queue.maxmsg,
            msgsize: self.queue.msgsize,
            curmsgs: state.messages.len() as i64,
        }
    }
}

impl FileOps for MqueueFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let state = self.queue.state.lock();
            let text = format!(
                "QSIZE:{:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}\n",
                state.queued_bytes,
                state.notification.map_or(0, |n| n.method),
                state.notification.map_or(0, |n| n.signal),
                // `pid_vnr(info->notify_owner)`.
                state
                    .notification
                    .map_or(0, |n| crate::procfs::pid_report(n.pid).unwrap_or(0))
            );
            let offset = usize::try_from(offset).map_err(|_| FsError::InvalidData)?;
            if offset >= text.len() {
                return Ok(0);
            }
            let bytes = &text.as_bytes()[offset..];
            let count = bytes.len().min(buf.len());
            buf[..count].copy_from_slice(&bytes[..count]);
            Ok(count)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            // Linux mqueue.c uses a fixed FILENT_SIZE of 80 bytes.
            size: 80,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: self.queue.mode,
            },
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        self.queue.inode
    }

    fn owners(&self) -> (u32, u32) {
        (self.queue.owner, self.queue.group)
    }

    fn poll_readiness(&self) -> u32 {
        let state = self.queue.state.lock();
        let mut ready = 0;
        if !state.messages.is_empty() {
            ready |= POLL_IN;
        }
        if state.messages.len() < self.queue.maxmsg as usize {
            ready |= POLL_OUT;
        }
        ready
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        // The cell reaches this FileOps type directly through the shared
        // `Arc<Queue>`, so the default `arm_readiness`/`disarm_readiness`
        // delegate here — a `send` (POLL_IN edge) or a `receive` (POLL_OUT edge)
        // fires exactly the waiter armed on this mqd.
        f(&self.queue.readiness);
        true
    }

    fn mq_queue_id(&self) -> Option<u64> {
        Some(self.handle_id)
    }
}

#[derive(Debug)]
struct Registry {
    names: TcbMap<(u64, ArenaString), Arc<Queue>>,
    handles: TcbMap<u64, TcbWeak<MqueueFile>>,
    next_id: u64,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            names: TcbMap::new(),
            handles: TcbMap::new(),
            // Inode 1 is the mounted root.
            next_id: 1,
        }
    }
}

impl Registry {
    fn alloc_id(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }

    fn register_handle(&mut self, queue: Arc<Queue>, flags: u32) -> TcbArc<MqueueFile> {
        // Bound stale weak entries without needing close hooks in the fd layer.
        self.handles.retain(|_, weak| weak.strong_count() != 0);
        let id = self.alloc_id();
        let file = TcbArc::new(MqueueFile::new(id, queue, flags));
        self.handles.insert(id, TcbArc::downgrade(&file));
        file
    }
}

static REGISTRY: IrqSafeSpinLock<Option<Registry>> = IrqSafeSpinLock::new(None);

fn with_registry<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    let mut guard = REGISTRY.lock();
    f(guard.get_or_insert_with(Registry::default))
}

fn normalize_name(name: &str) -> Result<&str, MqueueError> {
    let Some(name) = name.strip_prefix('/') else {
        return Err(MqueueError::Invalid);
    };
    if name.is_empty() || name.contains('/') {
        return Err(MqueueError::Invalid);
    }
    if name.len() > 255 {
        return Err(MqueueError::NameTooLong);
    }
    Ok(name)
}

/// `mqueue_get_inode`'s attr bounds:
///
/// ```text
/// if (!capable(CAP_SYS_RESOURCE) &&
///     (info->attr.mq_maxmsg > ipc_ns->mq_msg_max ||
///      info->attr.mq_msgsize > ipc_ns->mq_msgsize_max))
///         goto out_inode;                 /* -EINVAL */
/// if (info->attr.mq_maxmsg > HARD_MSGMAX ||
///     info->attr.mq_msgsize > HARD_MSGSIZEMAX)
///         goto out_inode;
/// ```
///
/// — the namespace limits for an ordinary caller, the HARD_* ceilings for
/// everyone.
fn validate_attr(
    attr: MqueueAttr,
    limits: MqueueLimits,
    privileged: bool,
) -> Result<MqueueAttr, MqueueError> {
    if attr.maxmsg <= 0 || attr.msgsize <= 0 {
        return Err(MqueueError::Invalid);
    }
    let maxmsg_limit = if privileged {
        MQ_HARD_MAXMSG
    } else {
        limits.msg_max.min(MQ_HARD_MAXMSG)
    };
    let msgsize_limit = if privileged {
        MQ_HARD_MSGSIZE
    } else {
        limits.msgsize_max.min(MQ_HARD_MSGSIZE)
    };
    if attr.maxmsg > maxmsg_limit || attr.msgsize > msgsize_limit {
        return Err(MqueueError::Invalid);
    }
    let _ = usize::try_from(attr.maxmsg)
        .ok()
        .and_then(|n| {
            usize::try_from(attr.msgsize)
                .ok()
                .and_then(|s| n.checked_mul(s))
        })
        .ok_or(MqueueError::Invalid)?;
    Ok(MqueueAttr {
        flags: 0,
        curmsgs: 0,
        ..attr
    })
}

fn requested_access(flags: u32) -> Result<AccessRequest, MqueueError> {
    match flags & O_ACCMODE {
        O_RDONLY => Ok(AccessRequest {
            read: true,
            ..AccessRequest::default()
        }),
        O_WRONLY => Ok(AccessRequest {
            write: true,
            ..AccessRequest::default()
        }),
        O_RDWR => Ok(AccessRequest {
            read: true,
            write: true,
            exec: false,
        }),
        _ => Err(MqueueError::Invalid),
    }
}

/// Open or create a queue in `namespace`. The returned `FileOps` is one open
/// file description: its `O_NONBLOCK` state is shared by dup/fork through the
/// descriptor's `Arc`, but independent of other `mq_open` calls.
pub fn open(
    namespace: u64,
    name: &str,
    options: MqueueOpenOptions,
) -> Result<TcbArc<dyn FileOps>, MqueueError> {
    let MqueueOpenOptions {
        flags,
        mode,
        umask,
        accessor,
        attr,
        limits,
        privileged,
    } = options;
    let name = normalize_name(name)?.to_string();
    let want = requested_access(flags)?;
    with_registry(|registry| {
        let key = (namespace, ArenaString::copy_from_str(&name));
        let queue = if let Some(queue) = registry.names.get(&key) {
            if flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL) {
                return Err(MqueueError::Exists);
            }
            if !posix_access_ok(
                FileOwner {
                    uid: queue.owner,
                    gid: queue.group,
                    perms: queue.mode,
                    // A message queue is a file, never a directory.
                    is_dir: false,
                },
                &accessor,
                want,
            ) {
                return Err(MqueueError::PermissionDenied);
            }
            queue.clone()
        } else {
            if flags & O_CREAT == 0 {
                return Err(MqueueError::NotFound);
            }
            let queue_count = registry
                .names
                .keys()
                .filter(|(ns, _)| *ns == namespace)
                .count();
            // `if (ipc_ns->mq_queues_count >= ipc_ns->mq_queues_max &&
            //      !capable(CAP_SYS_RESOURCE))` — the capability, where this
            // read `uid != 0`.
            if queue_count >= limits.queues_max && !privileged {
                return Err(MqueueError::NoSpace);
            }
            // `do_create`'s default when `mq_open` passes no attr:
            // `mq_msg_default` / `mq_msgsize_default`, each bounded by its
            // max, rather than the compiled-in pair.
            let attr = attr.unwrap_or(MqueueAttr {
                flags: 0,
                maxmsg: limits.msg_default.min(limits.msg_max),
                msgsize: limits.msgsize_default.min(limits.msgsize_max),
                curmsgs: 0,
            });
            let attr = validate_attr(attr, limits, privileged)?;
            let inode = registry.alloc_id();
            // `mqueue_get_inode`: `inode->i_uid = current_fsuid(); inode->i_gid
            // = current_fsgid();` — the accessor carries both.
            let queue = Arc::new(Queue::new(
                inode,
                accessor.uid,
                accessor.gid,
                mode & !umask & 0o777,
                attr,
            ));
            registry.names.insert(key, queue.clone());
            queue
        };
        Ok(registry.register_handle(queue, flags) as TcbArc<dyn FileOps>)
    })
}

/// The ids a queue was created with, for the caller's `CAP_FOWNER` test.
/// `None` if the name does not exist.
pub fn owners_of(namespace: u64, name: &str) -> Option<(u32, u32)> {
    let name = normalize_name(name).ok()?;
    with_registry(|registry| {
        registry
            .names
            .get(&(namespace, ArenaString::copy_from_str(name)))
            .map(|queue| (queue.owner, queue.group))
    })
}

/// Remove a queue name. Existing descriptors retain the queue object until
/// their final `Arc` is dropped, matching Linux inode lifetime.
///
/// `do_mq_unlink` is an ordinary `vfs_unlink` against the mqueuefs root,
/// which `mqueue_fill_super` creates as `S_IFDIR | S_ISVTX | S_IRWXUGO` —
/// 01777, the same mode as `/tmp`. Everyone therefore passes the write-and-
/// execute check on the directory, and `fs/namei.c::__check_sticky` is what
/// actually decides:
///
/// ```text
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), fsuid)) return 0;
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, dir), fsuid)) return 0;
/// return !capable_wrt_inode_uidgid(idmap, inode, CAP_FOWNER);
/// ```
///
/// Three ways through, and the old `uid != 0 && uid != queue.owner` was two
/// of them: the queue's owner, and — because the mqueuefs root is owned by
/// whoever created the IPC namespace, uid 0 for the initial one — the
/// directory's owner, spelled as a literal. `fowner` is the third, and it is
/// the one that was missing: a task holding CAP_FOWNER over the queue may
/// remove it, exactly as it may remove another user's file from `/tmp`.
///
/// `fsuid` is the filesystem uid, not the real one, which is what
/// `current_fsuid()` means and what a `setfsuid`-ing file server depends on.
pub fn unlink(
    namespace: u64,
    name: &str,
    fsuid: u32,
    dir_uid: u32,
    fowner: bool,
) -> Result<(), MqueueError> {
    let name = normalize_name(name)?;
    with_registry(|registry| {
        let key = (namespace, ArenaString::copy_from_str(name));
        let Some(queue) = registry.names.get(&key) else {
            return Err(MqueueError::NotFound);
        };
        if fsuid != queue.owner && fsuid != dir_uid && !fowner {
            return Err(MqueueError::OperationNotPermitted);
        }
        registry.names.remove(&key);
        Ok(())
    })
}

fn handle(handle_id: u64) -> Result<TcbArc<MqueueFile>, MqueueError> {
    with_registry(|registry| {
        registry
            .handles
            .get(&handle_id)
            .and_then(TcbWeak::upgrade)
            .ok_or(MqueueError::BadDescriptor)
    })
}

pub fn attributes(handle_id: u64) -> Result<MqueueAttr, MqueueError> {
    Ok(handle(handle_id)?.attr())
}

pub fn set_nonblock(handle_id: u64, enabled: bool) -> Result<(), MqueueError> {
    let file = handle(handle_id)?;
    if enabled {
        file.flags.fetch_or(O_NONBLOCK, Ordering::AcqRel);
    } else {
        file.flags.fetch_and(!O_NONBLOCK, Ordering::AcqRel);
    }
    Ok(())
}

pub fn is_nonblock(handle_id: u64) -> Result<bool, MqueueError> {
    Ok(handle(handle_id)?.flags.load(Ordering::Acquire) & O_NONBLOCK != 0)
}

pub fn send(
    handle_id: u64,
    bytes: Vec<u8>,
    priority: u32,
) -> Result<Option<MqueueNotification>, MqueueError> {
    let file = handle(handle_id)?;
    if file.flags.load(Ordering::Acquire) & O_ACCMODE == O_RDONLY {
        return Err(MqueueError::BadDescriptor);
    }
    if priority >= MQ_PRIO_MAX {
        return Err(MqueueError::Invalid);
    }
    if bytes.len() > file.queue.msgsize as usize {
        return Err(MqueueError::MessageTooLarge);
    }
    let size = (size_of::<Message>() + bytes.len()) as u64;
    let memory =
        KernelCharge::waiting(KernelItem::SlabUnreclaimable, size).ok_or(MqueueError::NoMemory)?;
    // Up to `mq_msgsize`: copied before the lock is taken.
    let bytes = TcbVec::from(bytes);
    let mut state = file.queue.state.lock();
    if state.messages.len() >= file.queue.maxmsg as usize {
        return Err(MqueueError::WouldBlock);
    }
    let was_empty = state.messages.is_empty();
    state.queued_bytes += bytes.len();
    let place = (Reverse(priority), state.sent);
    state.sent += 1;
    let message = Message {
        priority,
        bytes,
        _memory: memory,
    };
    state.messages.insert(place, message);
    let notification = if was_empty {
        state.notification.take()
    } else {
        None
    };
    drop(state);
    // Durable per-fd wake: a send makes the queue readable (and possibly fills
    // it); republish + fire the wait-queue so a reader parked on this mqd's cell
    // wakes directly, even on a same-level second message.
    file.queue.sync_readiness(POLL_IN);
    Ok(notification)
}

/// Install, replace-by-cancellation, or remove a Linux one-shot mq_notify
/// registration. A second owner gets EBUSY. Cancellation by a non-owner is a
/// successful no-op, matching `do_mq_notify`.
pub fn notify(
    handle_id: u64,
    pid: u64,
    notification: Option<MqueueNotification>,
) -> Result<(), MqueueError> {
    let file = handle(handle_id)?;
    let mut state = file.queue.state.lock();
    match notification {
        None => {
            if state.notification.is_some_and(|current| current.pid == pid) {
                state.notification = None;
            }
        }
        Some(notification) => {
            if state.notification.is_some() {
                return Err(MqueueError::Busy);
            }
            state.notification = Some(notification);
        }
    }
    Ok(())
}

/// Drop the notification that process `pid` registered, if it has one.
pub fn close_notification(handle_id: u64, pid: u64) {
    let _ = notify(handle_id, pid, None);
}

/// The queue's `mq_msgsize`, for the checks `do_mq_timedsend` makes BEFORE
/// it copies the message in.
pub fn msgsize_of(handle_id: u64) -> Result<i64, MqueueError> {
    Ok(handle(handle_id)?.queue.msgsize)
}

pub fn receive(handle_id: u64, buffer_len: usize) -> Result<(Vec<u8>, u32), MqueueError> {
    let file = handle(handle_id)?;
    if file.flags.load(Ordering::Acquire) & O_ACCMODE == O_WRONLY {
        return Err(MqueueError::BadDescriptor);
    }
    if buffer_len < file.queue.msgsize as usize {
        return Err(MqueueError::MessageTooLarge);
    }
    let mut state = file.queue.state.lock();
    let Some((_, message)) = state.messages.pop_first() else {
        return Err(MqueueError::WouldBlock);
    };
    state.queued_bytes -= message.bytes.len();
    drop(state);
    // Draining a message makes the queue writable (and possibly empties it);
    // republish + fire the wait-queue so a writer parked on this mqd's cell wakes
    // directly, even on a same-level free.
    file.queue.sync_readiness(POLL_OUT);
    Ok((message.bytes.as_slice().to_vec(), message.priority))
}

/// A mount of one IPC namespace's live mqueue registry.
#[derive(Debug)]
pub struct MqueueFs {
    namespace: u64,
}

impl MqueueFs {
    pub const fn new(namespace: u64) -> Self {
        Self { namespace }
    }
}

#[derive(Debug)]
struct MqueueDir {
    namespace: u64,
}

impl DirOps for MqueueDir {
    fn ino(&self) -> u64 {
        1
    }

    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        with_registry(|registry| {
            let queue = registry
                .names
                .get(&(self.namespace, ArenaString::copy_from_str(name)))?
                .clone();
            // The open file says which of the two it was opened for, and the
            // system calls ask it.
            Some(registry.register_handle(queue, O_RDWR) as TcbArc<dyn FileOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        list_locked(
            &REGISTRY,
            |registry| registry.as_ref().map_or(0, |r| r.names.len()),
            |registry, out| {
                let names = registry.iter().flat_map(|r| r.names.keys());
                out.extend(
                    names
                        .filter(|(namespace, _)| *namespace == self.namespace)
                        .skip(cursor)
                        .take(max)
                        .map(|(_, name)| (String::from(name.as_str()), FileType::File)),
                );
            },
        )
        .unwrap_or_default()
    }

    fn dir_mode(&self) -> u16 {
        0o1777
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            with_registry(|registry| {
                registry
                    .names
                    .remove(&(self.namespace, ArenaString::copy_from_str(name)))
                    .map(|_| ())
                    .ok_or(FsError::NotFound)
            })
        })
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create_with_attrs(name, 0o644, 0, 0)
    }

    /// `mqueue_create` -> `mqueue_create_attr`: a queue with the default limits,
    /// its creator's.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        perms: u16,
        uid: u32,
        gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move {
            open(
                self.namespace,
                &format!("/{name}"),
                MqueueOpenOptions {
                    flags: O_CREAT | O_EXCL | O_RDWR,
                    mode: perms,
                    umask: 0,
                    accessor: Accessor::new(uid, gid),
                    attr: None,
                    // A create through the mounted filesystem has no syscall
                    // context to read the namespace's limits or the caller's
                    // capability from: the compiled defaults, unprivileged.
                    limits: MqueueLimits::default(),
                    privileged: false,
                },
            )
            .map_err(|error| match error {
                MqueueError::Exists => FsError::Busy,
                MqueueError::NoSpace => FsError::NoSpace,
                MqueueError::PermissionDenied => FsError::PermissionDenied,
                MqueueError::OperationNotPermitted => FsError::OperationNotPermitted,
                _ => FsError::InvalidData,
            })
        })
    }
}

impl FsInstance for MqueueFs {
    fn root(&self) -> TcbArc<dyn DirOps> {
        TcbArc::new(MqueueDir {
            namespace: self.namespace,
        })
    }

    fn name(&self) -> &str {
        "mqueue"
    }

    fn inode_identity(&self) -> usize {
        crate::shared_inodes::MQUEUE
    }

    /// `mqueue_get_tree`: one for each IPC namespace.
    fn superblock_identity(&self) -> (usize, u64) {
        (self.inode_identity(), self.namespace)
    }

    fn statfs<'a>(&'a self) -> FsFuture<'a, FsStat> {
        Box::pin(async move {
            let files = with_registry(|registry| {
                registry
                    .names
                    .keys()
                    .filter(|(namespace, _)| *namespace == self.namespace)
                    .count() as u64
            });
            Ok(FsStat {
                files,
                files_free: MQ_QUEUES_MAX as u64 - files,
                block_size: 4096,
                name_len: 255,
                fragment_size: 4096,
                ..FsStat::default()
            })
        })
    }
}

#[doc(hidden)]
pub(crate) fn reset_for_test() {
    *REGISTRY.lock() = Some(Registry::default());
}
