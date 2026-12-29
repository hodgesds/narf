// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/inotify/{inotify_user,inotify_fsnotify}.c,
// fs/notify/fdinfo.c.

//! inotify(7) on top of the shared marks: an instance is a group, and a watch is
//! its mark on an inode.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FsError, FsFuture, IoctlContext, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::KernelCharge;

use super::group::{Group, Kind, Priority, Put, Queue, Queued};
use super::mark::{self, flags, Lifetime, Mark};
use super::object::Object;
use super::{bits, Event, Hit, Side};
use crate::errno::{to_ret as err, *};
use crate::fd;
use crate::handlers::{copy_user_cstr_checked, current_task_id, poll_blocking};
use crate::syscall::{SyscallReturn, TrapContext};
use crate::ucounts::{Held, Holding};

const IN_NONBLOCK: u32 = 0o4000;
const IN_CLOEXEC: u32 = 0o2000000;

// The mask bits of inotify_add_watch(2) (`include/uapi/linux/inotify.h`).
const IN_ALL_EVENTS: u32 = 0x0000_0fff;
const IN_IGNORED: u32 = bits::ERROR;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = bits::ISDIR;
const IN_ONESHOT: u32 = 0x8000_0000;
/// `ALL_INOTIFY_BITS` (`include/linux/inotify.h`).
const ALL_INOTIFY_BITS: u32 = IN_ALL_EVENTS
    | bits::UNMOUNT
    | bits::Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;
/// What `inotify_mask_to_arg` lets a reader see.
const REPORTED: u32 = IN_ALL_EVENTS | IN_ISDIR | bits::UNMOUNT | IN_IGNORED | bits::Q_OVERFLOW;

/// The watch descriptor of an overflow record: it belongs to no watch.
const OVERFLOW_WD: i32 = -1;
/// `sizeof(struct inotify_event)`, which the name is padded to a multiple of.
const HEADER: usize = 16;

/// `struct inotify_event_info`.
pub(crate) struct Record {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Option<Box<str>>,
    _memory: KernelCharge,
}

impl Record {
    /// `round_event_name_len`.
    fn name_len(&self) -> usize {
        let name = self.name.as_ref();
        name.map_or(0, |name| (name.len() + 1).next_multiple_of(HEADER))
    }

    fn len(&self) -> usize {
        HEADER + self.name_len()
    }

    /// Write it to `out`, which is [`Self::len`] bytes long.
    fn write(&self, out: &mut [u8]) {
        let (header, name) = out.split_at_mut(HEADER);
        header[0..4].copy_from_slice(&self.wd.to_ne_bytes());
        header[4..8].copy_from_slice(&(self.mask & REPORTED).to_ne_bytes());
        header[8..12].copy_from_slice(&self.cookie.to_ne_bytes());
        header[12..16].copy_from_slice(&(self.name_len() as u32).to_ne_bytes());
        name.fill(0);
        if let Some(own) = &self.name {
            name[..own.len()].copy_from_slice(own.as_bytes());
        }
    }
}

impl Queued for Record {
    fn overflow() -> Self {
        Self {
            wd: OVERFLOW_WD,
            mask: bits::Q_OVERFLOW,
            cookie: 0,
            name: None,
            _memory: KernelCharge::NONE,
        }
    }

    fn bytes(&self) -> usize {
        size_of::<Self>() + self.name.as_ref().map_or(0, |name| name.len())
    }

    fn hold(&mut self, memory: KernelCharge) {
        self._memory = memory;
    }

    fn is_overflow(&self) -> bool {
        self.wd == OVERFLOW_WD
    }

    /// `inotify_merge`: only the event that was queued last, and only if it says
    /// the same.
    fn merge_into(&self, queue: &mut VecDeque<Self>) -> bool {
        queue.back().is_some_and(|last| {
            last.mask & IN_IGNORED == 0
                && (last.mask, last.wd) == (self.mask, self.wd)
                && last.name == self.name
        })
    }
}

/// The watch descriptors of an instance (`inotify_data.idr`).
struct Descriptors {
    next: i32,
    marks: BTreeMap<i32, Weak<Mark>>,
}

/// `struct inotify_group_private_data`.
pub(crate) struct Instance {
    /// The user who made the instance (`inotify_data.ucounts`).
    held: Holding,
    descriptors: IrqSafeSpinLock<Descriptors>,
    pub(crate) queue: Queue<Record>,
}

impl Instance {
    /// `inotify_handle_inode_event`, for the watch on the directory of what the
    /// event is about first and then for the one on that itself.
    pub(super) fn handle(&self, group: &Group, event: &Event<'_>, hit: &Hit<'_>) {
        if let Some(mark) = hit.on(Side::Parent) {
            self.record(group, mark, event, event.name, 0);
        }
        if let Some(mark) = hit.on(Side::Inode) {
            // A name goes with the change of an entry alone.
            let name = event.name.filter(|_| event.mask & bits::DIRENT != 0);
            self.record(group, mark, event, name, event.cookie);
        }
    }

    fn record(
        &self,
        group: &Group,
        mark: &Arc<Mark>,
        event: &Event<'_>,
        name: Option<&str>,
        cookie: u32,
    ) {
        if mark.has(flags::EXCL_UNLINK) && event.file.is_some_and(|file| file.deleted) {
            return;
        }
        if event.mask & mark.mask() & bits::ALL == 0 {
            return;
        }
        let mut mask = event.mask & !bits::EVENT_ON_CHILD;
        if mask & (bits::MOVE_SELF | bits::DELETE_SELF) != 0 {
            // Not told to inotify's readers, who never were.
            mask &= !IN_ISDIR;
        }
        let record = Record {
            wd: mark.wd,
            mask,
            cookie,
            name: name.map(Box::from),
            _memory: KernelCharge::NONE,
        };
        if matches!(self.queue.put(record), Put::Queued | Put::Overflowed) {
            group.wake();
        }
        if mark.has(flags::ONESHOT) {
            mark::destroy(mark);
        }
    }

    /// `inotify_ignored_and_remove_idr`: the watch `mark` is no more, and its last
    /// event says so. Whether that was queued.
    pub(super) fn freeing(&self, mark: &Mark) -> bool {
        let record = Record {
            wd: mark.wd,
            mask: IN_IGNORED,
            cookie: 0,
            name: None,
            _memory: KernelCharge::NONE,
        };
        let put = self.queue.put(record);
        let forgotten = self.descriptors.lock().marks.remove(&mark.wd);
        drop(forgotten);
        matches!(put, Put::Queued | Put::Overflowed)
    }

    /// `inotify_add_to_idr`: the next free descriptor from the cursor on.
    fn take_descriptor(&self) -> Option<i32> {
        let mut descriptors = self.descriptors.lock();
        let mut wd = descriptors.next.max(1);
        for _ in 0..=descriptors.marks.len() {
            if !descriptors.marks.contains_key(&wd) {
                descriptors.next = wd.checked_add(1).unwrap_or(1);
                // Taken from now on; the watch follows.
                descriptors.marks.insert(wd, Weak::new());
                return Some(wd);
            }
            wd = wd.checked_add(1).unwrap_or(1);
        }
        None
    }

    fn mark_of(&self, wd: i32) -> Option<Arc<Mark>> {
        self.descriptors.lock().marks.get(&wd)?.upgrade()
    }
}

/// `inotify_arg_to_mask` and `inotify_arg_to_flags`.
fn asked(arg: u32, is_dir: bool) -> (u32, u32) {
    let on_child = if is_dir { bits::EVENT_ON_CHILD } else { 0 };
    // Every watch is told of the unmount.
    let mask = (arg & IN_ALL_EVENTS) | bits::UNMOUNT | on_child;
    let mut kept = 0;
    if arg & IN_EXCL_UNLINK != 0 {
        kept |= flags::EXCL_UNLINK;
    }
    if arg & IN_ONESHOT != 0 {
        kept |= flags::ONESHOT;
    }
    (mask, kept)
}

/// An open inotify instance.
pub(crate) struct InotifyFile {
    group: Arc<Group>,
}

/// `inotify_release`: the last close of an inotify descriptor ends the instance,
/// its watches and what nobody has read.
impl Drop for InotifyFile {
    fn drop(&mut self) {
        self.group.close();
    }
}

impl InotifyFile {
    fn instance(&self) -> &Instance {
        match &self.group.kind {
            Kind::Inotify(instance) => instance,
            Kind::Fanotify(_) => unreachable!("an inotify file has an inotify group"),
        }
    }
}

impl FileOps for InotifyFile {
    /// Linux `inotify_init1` uses `anon_inode_getfd("inotify")`: every such file
    /// shares the ONE `anon_inodefs` inode (`fs/anon_inodes.c::anon_inode_inode`),
    /// so all of them report the same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }

    fn anon_name(&self) -> Option<&'static str> {
        Some("inotify")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// Readable ONLY when events are queued (an inotify fd is never writable and
    /// has no EOF). Without this override the always-ready default
    /// (POLL_IN|POLL_OUT) makes an epoll-driven consumer busy-spin.
    fn poll_readiness(&self) -> u32 {
        if self.instance().queue.is_empty() {
            0
        } else {
            narf_filesystem::POLL_IN
        }
    }

    /// `inotify_show_fdinfo`: one line for each watch.
    fn show_fdinfo(&self, out: &mut String) {
        use core::fmt::Write as _;
        let mut marks = self.group.all_marks();
        marks.sort_by_key(|mark| mark.wd);
        for mark in marks {
            let Object::Inode(inode) = mark.object else {
                continue;
            };
            let mut mask = mark.mask() & IN_ALL_EVENTS;
            if mark.has(flags::EXCL_UNLINK) {
                mask |= IN_EXCL_UNLINK;
            }
            if mark.has(flags::ONESHOT) {
                mask |= IN_ONESHOT;
            }
            let _ = write!(
                out,
                "inotify wd:{:x} ino:{:x} sdev:{:x} mask:{mask:x} ignored_mask:0 ",
                mark.wd,
                mark.ino,
                crate::file_handle::kernel_dev(mark.dev),
            );
            crate::file_handle::show(out, &inode);
            out.push('\n');
        }
    }

    /// `inotify_ioctl`: `FIONREAD` tells how many bytes there are to read, and
    /// `INOTIFY_IOC_SETNEXTWD` takes the next watch descriptor itself in `arg`,
    /// despite the `_IOW` encoding.
    /// Explicit FRAME declaration: fsnotify state is shared FRAME core (VFS hooks in every domain). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        const FIONREAD: u32 = 0x541b;
        // _IOW('I', 0, __s32).
        const INOTIFY_IOC_SETNEXTWD: u32 = 0x4004_4900;
        Box::pin(async move {
            match cmd {
                FIONREAD => {
                    let bytes = self.instance().queue.total(Record::len);
                    // Linux exposes an `int`.
                    let bytes = i32::try_from(bytes).unwrap_or(i32::MAX);
                    context.write(arg, &bytes.to_ne_bytes())?;
                    Ok(0)
                }
                INOTIFY_IOC_SETNEXTWD => {
                    let next = i32::try_from(arg).map_err(|_| FsError::InvalidData)?;
                    if next < 1 {
                        return Err(FsError::InvalidData);
                    }
                    self.instance().descriptors.lock().next = next;
                    Ok(0)
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }

    /// `inotify_read`: the events that fit, and never a part of one. `EINVAL` if
    /// not even the first fits, and `EAGAIN` without any.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let mut written = 0;
            loop {
                let room = buf.len() - written;
                let fits = |record: &Record| (record.len() <= room).then_some(()).ok_or(());
                match self.instance().queue.take(fits) {
                    Ok(Some(record)) => {
                        let len = record.len();
                        record.write(&mut buf[written..written + len]);
                        written += len;
                    }
                    _ if written != 0 => return Ok(written),
                    Ok(None) => return Err(FsError::WouldBlock),
                    Err(()) => return Err(FsError::InvalidData),
                }
            }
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

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let wait = &self.group.wait;
        Some(wait.arm(task_id, interest, waker, || self.poll_readiness()))
    }

    /// Persistent arm (epoll `eppoll_entry`): a waiter that stays, so that an
    /// `EPOLLET` consumer is woken for every queued event.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let wait = &self.group.wait;
        Some(wait.arm_persistent(id, interest, waker, || self.poll_readiness()))
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.arm_readiness_persistent(id, interest, waker)
    }

    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.group.wait.disarm(task_id);
        true
    }

    fn inotify_instance(&self) -> Option<u64> {
        Some(self.group.id())
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// `inotify_init1(flags)`: a flag that there is not is `EINVAL`.
pub fn sys_inotify_init1(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg0 as u32;
    if flags & !(IN_CLOEXEC | IN_NONBLOCK) != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    init(ctx, flags);
}

/// Legacy `inotify_init(void)` — x86_64 253. The ABI has NO flags argument, so
/// arg0 is whatever the caller left in the register and must not be read: a stale
/// IN_NONBLOCK bit would make every read on the new fd spuriously EAGAIN.
pub fn sys_inotify_init_no_flags(ctx: &mut dyn TrapContext) {
    init(ctx, 0);
}

fn init(ctx: &mut dyn TrapContext, flags: u32) {
    // `inotify_new_group`: a user with too many instances gets -EMFILE too.
    let Some(held) = crate::cred::hold(current_task_id(), Held::InotifyInstances) else {
        ctx.set_return(err(EMFILE));
        return;
    };
    let Some(memory) = Group::memory() else {
        ctx.set_return(err(ENOMEM));
        return;
    };
    let instance = Instance {
        held,
        descriptors: IrqSafeSpinLock::new(Descriptors {
            next: 1,
            marks: BTreeMap::new(),
        }),
        queue: Queue::new(
            narf_filesystem::procfs::sys_fs::inotify_max_queued_events(),
            memory,
        ),
    };
    let group = Group::new(Priority::Normal, Kind::Inotify(instance));
    let file: TcbArc<dyn FileOps> = TcbArc::new(InotifyFile { group });
    ctx.set_return(install(file, fd::O_RDONLY, flags));
}

/// Give the calling task a descriptor of `file` with the access mode `access` and
/// those of `O_CLOEXEC` and `O_NONBLOCK` that are in `flags`; `EMFILE` without a
/// free one.
pub(super) fn install(file: TcbArc<dyn FileOps>, access: u32, flags: u32) -> SyscallReturn {
    let entry = fd::FdEntry {
        ops: file,
        offset: 0,
        flags: if flags & fd::O_CLOEXEC != 0 {
            fd::FD_CLOEXEC
        } else {
            0
        },
        status_flags: access | (flags & fd::O_NONBLOCK),
    };
    match fd::install(current_task_id(), entry) {
        Some(fd) => SyscallReturn::ok(u64::from(fd)),
        None => err(EMFILE),
    }
}

/// Run `f` with the group of the inotify descriptor `number`: `EBADF` for one that
/// is not open, `EINVAL` for one of another kind.
fn with_instance<R>(
    number: u32,
    check: impl FnOnce() -> Result<(), i64>,
    f: impl FnOnce(&Arc<Group>, &Instance) -> Result<R, i64>,
) -> Result<R, i64> {
    let file = fd::lookup(current_task_id(), number)
        .filter(|file| file.description.status_flags() & fd::O_PATH == 0)
        .ok_or(EBADF)?;
    check()?;
    let file = file.ops.as_any();
    let file = file.and_then(|file| file.downcast_ref::<InotifyFile>());
    let file = file.ok_or(EINVAL)?;
    f(&file.group, file.instance())
}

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
pub fn sys_inotify_add_watch(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    ctx.set_return(
        match add_watch(args.arg0 as u32, args.arg1, args.arg2 as u32) {
            Ok(wd) => SyscallReturn::ok(wd as u64),
            Err(errno) => err(errno),
        },
    );
}

fn add_watch(number: u32, path: u64, arg: u32) -> Result<i32, i64> {
    if arg & !ALL_INOTIFY_BITS != 0 || arg & ALL_INOTIFY_BITS == 0 {
        return Err(EINVAL);
    }
    let both_ways = arg & IN_MASK_ADD != 0 && arg & IN_MASK_CREATE != 0;
    let check = || if both_ways { Err(EINVAL) } else { Ok(()) };
    with_instance(number, check, |group, instance| {
        let task = current_task_id();
        let path = copy_user_cstr_checked(path, 4096)?;
        let follow = arg & IN_DONT_FOLLOW == 0;
        let target = super::hooks::find(task, -100, &path, follow, arg & IN_ONLYDIR != 0)?;
        // `group->mark_mutex`.
        let _changing = poll_blocking(group.changing.lock()).ok_or(EIO)?;
        let object = Object::Inode(target.inode);
        let (mask, kept) = asked(arg, target.is_dir);
        if let Some(mark) = group.mark_on(&object) {
            // `inotify_update_existing_watch`.
            if arg & IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            if arg & IN_MASK_ADD != 0 {
                mark.mask.fetch_or(mask, Ordering::AcqRel);
                mark.flags.fetch_or(kept, Ordering::AcqRel);
            } else {
                mark.mask.store(mask, Ordering::Release);
                mark.flags.store(kept, Ordering::Release);
            }
            mark::recalculate(&object);
            return Ok(mark.wd);
        }
        // `inotify_new_watch`: its memory first. The user may have no more, in any instance.
        if !narf_memory::kmem::charge_first(Mark::BYTES) {
            return Err(ENOMEM);
        }
        let held = instance.held.another(Held::InotifyWatches).ok_or(ENOSPC)?;
        let wd = instance.take_descriptor().ok_or(ENOSPC)?;
        let mark = Arc::new(Mark {
            group: Arc::clone(group),
            object,
            is_dir: target.is_dir,
            wd,
            mask: AtomicU32::new(mask),
            ignore: AtomicU32::new(0),
            flags: AtomicU32::new(kept),
            dev: target.dev,
            ino: target.ino,
            fsid: 0,
            lifetime: Lifetime::Told,
            hold: IrqSafeSpinLock::new(target.hold()),
            _held: Some(held),
            attached: AtomicBool::new(true),
            _memory: KernelCharge::current_anyway(Mark::BYTES),
        });
        let watch = Arc::downgrade(&mark);
        instance.descriptors.lock().marks.insert(wd, watch);
        mark::attach(&mark);
        super::hooks::just_marked(&target);
        Ok(wd)
    })
}

/// `inotify_rm_watch(fd, wd)`.
pub fn sys_inotify_rm_watch(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let removed = with_instance(
        args.arg0 as u32,
        || Ok(()),
        |_, instance| {
            let mark = instance.mark_of(args.arg1 as i32).ok_or(EINVAL)?;
            mark::destroy(&mark);
            Ok(())
        },
    );
    ctx.set_return(match removed {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => err(errno),
    });
}
