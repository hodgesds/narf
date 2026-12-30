// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fanotify/fanotify_user.c.

//! `fanotify_init(2)` and `fanotify_mark(2)`, whose checks come in the order of
//! Linux's: the first one that fails gives the error.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_filesystem::write_count::WriteCount;
use narf_filesystem::FileType;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use super::read::FanotifyFile;
use super::{init, Listener, EVENTS, EVENT_FLAGS, FD_EVENTS};
use crate::errno::{to_ret as err, *};
use crate::fd;
use crate::fsnotify::group::{Group, Kind, Priority, Queue};
use crate::fsnotify::hooks::{self, Target};
use crate::fsnotify::mark::{self, flags as kept, Lifetime, Mark};
use crate::fsnotify::object::Object;
use crate::fsnotify::{bits, inotify};
use crate::handlers::{self, copy_user_cstr_checked, current_task_id, poll_blocking};
use crate::syscall::{SyscallReturn, TrapContext};
use crate::ucounts::Held;

/// `FANOTIFY_INIT_ALL_EVENT_F_BITS`: O_ACCMODE | O_APPEND | O_NONBLOCK |
/// O_DSYNC | O_LARGEFILE | O_NOATIME | O_CLOEXEC | __O_SYNC.
const EVENT_F_FLAGS: u32 = 0x001c_dc03;

// The flags of fanotify_mark(2).
const ADD: u32 = 0x0000_0001;
const REMOVE: u32 = 0x0000_0002;
const DONT_FOLLOW: u32 = 0x0000_0004;
const ONLYDIR: u32 = 0x0000_0008;
const MOUNT: u32 = 0x0000_0010;
const IGNORED_MASK: u32 = 0x0000_0020;
const IGNORED_SURV_MODIFY: u32 = 0x0000_0040;
const FLUSH: u32 = 0x0000_0080;
const FILESYSTEM: u32 = 0x0000_0100;
const EVICTABLE: u32 = 0x0000_0200;
const IGNORE: u32 = 0x0000_0400;
const MNTNS: u32 = MOUNT | FILESYSTEM;
/// `FANOTIFY_MARK_TYPE_BITS`; without any it is a mark on an inode.
const TYPE_BITS: u32 = MOUNT | FILESYSTEM;
/// `FANOTIFY_MARK_FLAGS`.
const FLAGS: u32 = 0x0000_07ff;
/// `FANOTIFY_MARK_IGNORE_BITS`.
const IGNORE_BITS: u32 = IGNORED_MASK | IGNORE;

/// `fanotify_init(flags, event_f_flags)`.
pub fn sys_fanotify_init(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    ctx.set_return(match make_group(args.arg0 as u32, args.arg1 as u32) {
        Ok((file, status)) => {
            inotify::install(narf_lib::tcb_arena::TcbArc::new(file), fd::O_RDWR, status)
        }
        Err(errno) => err(errno),
    });
}

/// The group for `fanotify_init(flags, file_flags)`, and which of `O_CLOEXEC` and
/// `O_NONBLOCK` its descriptor gets. Errors are positive errnos.
fn make_group(flags: u32, file_flags: u32) -> Result<(FanotifyFile, u32), i64> {
    let unprivileged = !handlers::capable(handlers::CAP_SYS_ADMIN);
    let reports_objects = flags & (init::FID_BITS | init::REPORT_MNT) != 0;
    if unprivileged && (flags & init::ADMIN != 0 || !reports_objects) {
        // Without a path or a descriptor there is no way around the permissions of
        // the directories above a file.
        return Err(EPERM);
    }
    if flags & !init::FLAGS != 0 {
        return Err(EINVAL);
    }
    let has = |flag| flags & flag != 0;
    let class = flags & init::CLASS_BITS;
    let mounts = has(init::REPORT_MNT);
    let is_invalid = (has(init::REPORT_PIDFD) && has(init::REPORT_TID))
        || (mounts && (class != 0 || has(init::FID_BITS | init::REPORT_FD_ERROR)))
        || file_flags & !EVENT_F_FLAGS != 0
        || file_flags & fd::O_ACCMODE == fd::O_ACCMODE
        || (has(init::FID_BITS) && class != 0)
        // The name is reported with the directory it is in, and what it names with
        // all of them.
        || (has(init::REPORT_NAME) && !has(init::REPORT_DIR_FID))
        || (has(init::REPORT_TARGET_FID) && !(has(init::REPORT_NAME) && has(init::REPORT_FID)));
    if is_invalid {
        return Err(EINVAL);
    }
    // A user with too many groups gets -EMFILE too.
    let held = crate::cred::hold(current_task_id(), Held::FanotifyGroups).ok_or(EMFILE)?;
    let priority = match class {
        0 => Priority::Normal,
        init::CLASS_CONTENT => Priority::Content,
        init::CLASS_PRE_CONTENT => Priority::PreContent,
        _ => return Err(EINVAL),
    };
    let max = if has(init::UNLIMITED_QUEUE) {
        usize::MAX
    } else {
        narf_filesystem::procfs::sys_fs::fanotify_max_queued_events()
    };
    if has(init::ENABLE_AUDIT) && !handlers::capable(handlers::CAP_AUDIT_WRITE) {
        return Err(EPERM);
    }
    let memory = Group::memory().ok_or(ENOMEM)?;
    let listener = Listener {
        held,
        flags,
        file_flags,
        unprivileged,
        #[cfg(feature = "container")]
        user_ns: crate::namespaces::current_user_ns(current_task_id()),
        queue: Queue::new(max, memory),
        unanswered: IrqSafeSpinLock::new(TcbChunks::new()),
    };
    let group = Group::new(priority, Kind::Fanotify(listener));
    let mut status = 0;
    if has(init::CLOEXEC) {
        status |= fd::O_CLOEXEC;
    }
    if has(init::NONBLOCK) {
        status |= fd::O_NONBLOCK;
    }
    Ok((FanotifyFile { group }, status))
}

/// `fanotify_mark(fanotify_fd, flags, mask, dirfd, pathname)`.
pub fn sys_fanotify_mark(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let request = Request {
        flags: args.arg1 as u32,
        mask: args.arg2,
        dirfd: args.arg3 as i32,
        path: args.arg4,
    };
    ctx.set_return(match do_mark(args.arg0 as u32, request) {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => err(errno),
    });
}

/// The arguments of fanotify_mark(2) but the group.
struct Request {
    flags: u32,
    mask: u64,
    dirfd: i32,
    /// 0 for the file that `dirfd` is.
    path: u64,
}

/// `do_fanotify_mark`. Errors are positive errnos.
fn do_mark(number: u32, request: Request) -> Result<(), i64> {
    let Request { flags, .. } = request;
    // No event has a bit in the upper half.
    let mask = u32::try_from(request.mask).map_err(|_| EINVAL)?;
    if flags & !FLAGS != 0 {
        return Err(EINVAL);
    }
    let kind = flags & TYPE_BITS;
    let command = flags & (ADD | REMOVE | FLUSH);
    let is_whole = match command {
        ADD | REMOVE => mask != 0,
        FLUSH => flags & !(TYPE_BITS | FLUSH) == 0,
        _ => false,
    };
    if !is_whole || mask & !(EVENTS | bits::PERM | EVENT_FLAGS) != 0 {
        return Err(EINVAL);
    }
    let ignore = flags & IGNORE_BITS;
    if ignore == IGNORE_BITS {
        // One way or the other to say what the flags in the mask are about.
        return Err(EINVAL);
    }
    let (mask, unremovable) = if ignore == IGNORED_MASK {
        // Those always were ignored themselves.
        (mask & !EVENT_FLAGS, EVENT_FLAGS)
    } else {
        (mask, 0)
    };
    let file = fd::lookup(current_task_id(), number)
        .filter(|file| file.description.status_flags() & fd::O_PATH == 0)
        .ok_or(EBADF)?;
    let file = file.ops.as_any();
    let file = file.and_then(|file| file.downcast_ref::<FanotifyFile>());
    let file = file.ok_or(EINVAL)?;
    let (group, listener) = (&file.group, file.listener());
    listener.check_kind(kind, mask)?;
    listener.check_mask(group.priority, mask, kind, flags)?;
    if command == FLUSH {
        for mark in group.all_marks() {
            if kind_of(&mark.object) == kind {
                mark::destroy(&mark);
            }
        }
        return Ok(());
    }
    let target = find(&request)?;
    let adds = command == ADD;
    if adds {
        listener.check_support(&target, mask, flags)?;
    }
    let fsid = if listener.flags & init::FID_BITS != 0 {
        fsid_of(&target, kind)?
    } else {
        Fsid::default()
    };
    let on = object_of(&target, kind)?;
    let is_dir = kind == 0 && target.is_dir;
    if adds && ignore == IGNORE && flags & IGNORED_SURV_MODIFY == 0 {
        // Nobody could say what a change of more than one file clears.
        if kind != 0 {
            return Err(EINVAL);
        }
        if is_dir {
            return Err(EISDIR);
        }
    }
    let (mut mask, mut unremovable) = (mask, unremovable);
    if !is_dir {
        mask &= !bits::EVENT_ON_CHILD;
        unremovable = bits::EVENT_ON_CHILD;
        // For the directory of what an event is about, and its name.
        if listener.flags & init::REPORT_DIR_FID != 0 && adds && ignore == 0 {
            mask |= bits::EVENT_ON_CHILD;
        }
    }
    if !adds {
        return remove(group, &on.object, mask, flags, unremovable);
    }
    if kind == 0
        && ignore != 0
        && flags & IGNORED_SURV_MODIFY == 0
        && WriteCount::is_written(&*target.file, target.superblock.as_deref())
    {
        // The next write would clear it.
        return Ok(());
    }
    // `group->mark_mutex`.
    let _changing = poll_blocking(group.changing.lock()).ok_or(EIO)?;
    add(group, listener, &target, on, mask, flags, fsid)
}

/// The type of the mark on `object`, of [`TYPE_BITS`].
fn kind_of(object: &Object) -> u32 {
    match object {
        Object::Inode(_) => 0,
        Object::Mount(_) => MOUNT,
        Object::Superblock(_) => FILESYSTEM,
        Object::Namespace(_) => MNTNS,
    }
}

/// `fanotify_find_path`.
fn find(request: &Request) -> Result<Target, i64> {
    let task = current_task_id();
    let only_dir = request.flags & ONLYDIR != 0;
    if request.path != 0 {
        let path = copy_user_cstr_checked(request.path, 4096)?;
        let follow = request.flags & DONT_FOLLOW == 0;
        #[cfg(feature = "container")]
        if follow && request.flags & TYPE_BITS == MNTNS {
            let namespace = handlers::namespace_at(task, i64::from(request.dirfd), &path)?;
            if let Some(file) = namespace {
                if only_dir {
                    return Err(ENOTDIR);
                }
                return Ok(Target::new(file, None, None));
            }
        }
        return hooks::find(task, i64::from(request.dirfd), &path, follow, only_dir);
    }
    let file = u32::try_from(request.dirfd).ok();
    let file = file.and_then(|dirfd| fd::lookup(task, dirfd));
    let file = file.filter(|file| file.description.status_flags() & fd::O_PATH == 0);
    let file = file.ok_or(EBADF)?;
    if only_dir && file.ops.stat().mode.file_type != FileType::Dir {
        return Err(ENOTDIR);
    }
    handlers::open_file_permission(task, &*file.ops, hooks::MAY_READ)?;
    Ok(Target::of(&file))
}

/// What a mark is to be on.
struct On {
    object: Object,
    lifetime: Lifetime,
}

/// The object of the type `kind` that `target` stands for, if the caller
/// administers what it belongs to.
fn object_of(target: &Target, kind: u32) -> Result<On, i64> {
    let on = match kind {
        0 => {
            return Ok(On {
                object: Object::Inode(target.inode),
                lifetime: target.lifetime(),
            })
        }
        MNTNS => return namespace_of(target),
        MOUNT => {
            let (id, view) = target.mount.as_ref().ok_or(EINVAL)?;
            On {
                object: Object::Mount(*id),
                lifetime: Lifetime::Mount(view.downgrade()),
            }
        }
        _ => On {
            object: Object::Superblock(target.inode.superblock),
            lifetime: Lifetime::Told,
        },
    };
    let superblock = target.superblock.as_ref().ok_or(EINVAL)?;
    let filesystem = superblock.filesystem().ok_or(EINVAL)?;
    if !handlers::superblock_admin(&**filesystem) {
        return Err(EPERM);
    }
    Ok(on)
}

/// `mnt_ns_from_dentry`: the mount namespace that a file of `/proc/<pid>/ns/mnt` is.
#[cfg(feature = "container")]
fn namespace_of(target: &Target) -> Result<On, i64> {
    use crate::namespaces::{owner_user_ns_of, HeldNs, NsFd};
    use narf_filesystem::NsObject;
    let file = target.file.as_any();
    let held = file.and_then(|file| file.downcast_ref::<NsFd>());
    let held = held.map(NsFd::held).ok_or(EINVAL)?;
    let HeldNs::Mnt(ns) = held else {
        return Err(EINVAL);
    };
    let owner = owner_user_ns_of(held).ok_or(EPERM)?;
    if !handlers::ns_capable(&owner, handlers::CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    Ok(On {
        object: Object::Namespace(ns.ns_id()),
        lifetime: Lifetime::Namespace(Arc::downgrade(ns)),
    })
}

/// There is no file of a mount namespace.
#[cfg(not(feature = "container"))]
fn namespace_of(_target: &Target) -> Result<On, i64> {
    Err(EINVAL)
}

/// `struct fan_fsid`.
#[derive(Clone, Copy, Default)]
struct Fsid {
    id: u64,
    /// It does not tell the filesystem from others, or stands for a part of it.
    weak: bool,
}

/// `fanotify_test_fsid` and `fanotify_test_fid`, for a mark of the type `kind`.
fn fsid_of(target: &Target, kind: u32) -> Result<Fsid, i64> {
    let Some(filesystem) = target
        .superblock
        .as_ref()
        .and_then(|active| active.filesystem())
    else {
        // Pipes and sockets.
        return if kind == 0 {
            Ok(Fsid { id: 0, weak: true })
        } else {
            Err(ENODEV)
        };
    };
    let id = handlers::fsid_of(&**filesystem, target.dev);
    // `BTRFS_FS_TREE_OBJECTID`: every other tree is a subvolume.
    const BTRFS_TOP: u64 = 5;
    let is_part = filesystem.fs_type() == "btrfs" && target.inode.key.space != BTRFS_TOP;
    let problem = if id == 0 {
        Some(ENODEV)
    } else if is_part {
        Some(EXDEV)
    } else {
        None
    };
    // The marks of inodes tell the filesystems apart themselves.
    if let Some(errno) = problem.filter(|_| kind != 0) {
        return Err(errno);
    }
    if kind != 0 && !crate::file_handle::can_decode(&**filesystem) {
        // The reader could not find what an event is about.
        return Err(EOPNOTSUPP);
    }
    Ok(Fsid {
        id,
        weak: problem.is_some(),
    })
}

/// `FANOTIFY_DIRONLY_EVENT_BITS`: what only a directory can be asked for.
const DIR_ONLY: u32 = bits::DIRENT | EVENT_FLAGS;

impl Listener {
    /// Whether the group may have marks of the type `kind`, and those about mounts.
    fn check_kind(&self, kind: u32, mask: u32) -> Result<(), i64> {
        // A group that reports mounts has marks on mount namespaces, and no other.
        let mounts = self.flags & init::REPORT_MNT != 0;
        let others = if mounts { !bits::MNT } else { bits::MNT };
        if mask & others != 0 || mounts != (kind == MNTNS) {
            return Err(EINVAL);
        }
        // An unprivileged group has marks on inodes alone.
        if kind != 0 && !self.is_administered() {
            return Err(EPERM);
        }
        Ok(())
    }

    /// `ns_capable_noaudit(group->user_ns, CAP_SYS_ADMIN)`.
    fn is_administered(&self) -> bool {
        #[cfg(feature = "container")]
        {
            handlers::ns_capable(&self.user_ns, handlers::CAP_SYS_ADMIN)
        }
        #[cfg(not(feature = "container"))]
        {
            handlers::capable(handlers::CAP_SYS_ADMIN)
        }
    }

    /// Whether a group with this `priority` can be told of the events in `mask`.
    fn check_mask(&self, priority: Priority, mask: u32, kind: u32, flags: u32) -> Result<(), i64> {
        let has_ids = self.flags & init::FID_BITS != 0;
        // What somebody waits for is for a group that says so: `FAN_CLASS_CONTENT`
        // sees files as they are, and `FAN_CLASS_PRE_CONTENT` may fill them first.
        let may_ask = match priority {
            Priority::Normal => 0,
            Priority::Content => bits::CONTENT_PERM,
            Priority::PreContent => bits::PERM,
        };
        let is_invalid = mask & bits::PERM & !may_ask != 0
            || (mask & bits::ERROR != 0 && kind != FILESYSTEM)
            || (flags & EVICTABLE != 0 && kind != 0)
            // Events that have no file with a path, as the change of an entry or of
            // an inode: a group has to ask for ids, and a mount does not see them.
            || (mask & !(FD_EVENTS | bits::MNT | EVENT_FLAGS) != 0 && (!has_ids || kind == MOUNT))
            || (mask & bits::RENAME != 0 && self.flags & init::REPORT_NAME == 0)
            // Not made for directories.
            || (mask & bits::PRE_CONTENT != 0 && mask & bits::ISDIR != 0);
        if is_invalid {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// `fanotify_events_supported`: whether `target` has such events.
    fn check_support(&self, target: &Target, mask: u32, flags: u32) -> Result<(), i64> {
        let kind = flags & TYPE_BITS;
        let filesystem = target
            .superblock
            .as_ref()
            .and_then(|active| active.filesystem());
        let fs_type = filesystem.map_or("", |filesystem| filesystem.fs_type());
        if mask & bits::PRE_CONTENT != 0 {
            // `SB_I_ALLOW_HSM`.
            if !matches!(fs_type, "ext4" | "btrfs" | "xfs") {
                return Err(EOPNOTSUPP);
            }
            if !matches!(
                target.file.stat().mode.file_type,
                FileType::Dir | FileType::File
            ) {
                return Err(EINVAL);
            }
        }
        // `FS_DISALLOW_NOTIFY_PERM`: whoever answers may need to read it.
        if mask & bits::PERM != 0 && fs_type == "proc" {
            return Err(EINVAL);
        }
        // `SB_NOUSER`: every pipe of the system is on one mount.
        if !matches!(kind, 0 | MNTNS) && target.superblock.is_none() {
            return Err(EINVAL);
        }
        // Older kinds of groups were always let have marks that say nothing.
        let is_strict = self.flags & init::REPORT_TARGET_FID != 0
            || mask & bits::RENAME != 0
            || flags & IGNORE != 0;
        if is_strict && kind == 0 && !target.is_dir && mask & DIR_ONLY != 0 {
            return Err(ENOTDIR);
        }
        Ok(())
    }
}

/// `fanotify_remove_mark`.
fn remove(
    group: &Arc<Group>,
    object: &Object,
    mask: u32,
    flags: u32,
    unremovable: u32,
) -> Result<(), i64> {
    let _changing = poll_blocking(group.changing.lock()).ok_or(EIO)?;
    let mark = group.mark_on(object).ok_or(ENOENT)?;
    // `fanotify_mark_remove_from_mask`.
    if flags & IGNORE_BITS != 0 {
        mark.ignore.fetch_and(!mask, Ordering::AcqRel);
    } else {
        mark.mask.fetch_and(!mask, Ordering::AcqRel);
    }
    let left = mark.mask() | mark.ignore.load(Ordering::Acquire);
    if left & !unremovable == 0 {
        mark::destroy(&mark);
    } else {
        mark::recalculate(object);
    }
    Ok(())
}

/// `fanotify_add_mark`, under [`Group::changing`].
fn add(
    group: &Arc<Group>,
    listener: &Listener,
    target: &Target,
    on: On,
    mask: u32,
    flags: u32,
    fsid: Fsid,
) -> Result<(), i64> {
    let ignores = flags & IGNORE_BITS != 0;
    let evictable = flags & EVICTABLE != 0;
    let survives = flags & IGNORED_SURV_MODIFY != 0;
    // A mark that did not keep its inode may be left from another one.
    let mut mark = group.mark_on(&on.object);
    if let Some(left) = mark.take_if(|mark| mark.has_outlived_its_object()) {
        mark::destroy(&left);
    }
    if let Some(mark) = mark {
        // `fanotify_may_update_existing_mark`: nothing that the mark promised
        // already is taken back.
        let both = mask | mark.mask();
        let is_less = (evictable && !mark.has(kept::NO_IREF))
            || (flags & IGNORED_MASK != 0 && mark.has(kept::HAS_IGNORE_FLAGS))
            || (flags & IGNORE != 0 && !survives && mark.has(kept::IGNORED_SURV_MODIFY))
            || (both & bits::PRE_CONTENT != 0 && both & bits::ISDIR != 0);
        if is_less {
            return Err(EEXIST);
        }
        if mask & bits::EVENT_ON_CHILD != 0 {
            crate::fd::names::learn_parents();
        }
        if !evictable && mark.has(kept::NO_IREF) {
            let previous = core::mem::replace(&mut *mark.hold.lock(), target.hold());
            drop(previous);
            mark.flags.fetch_and(!kept::NO_IREF, Ordering::AcqRel);
        }
        mark.flags.fetch_or(ignore_flags(flags), Ordering::AcqRel);
        let which = if ignores { &mark.ignore } else { &mark.mask };
        which.fetch_or(mask, Ordering::AcqRel);
        mark::recalculate(&on.object);
        return Ok(());
    }
    // Marks on what is gone count for the user until somebody looks.
    mark::reap();
    // `fanotify_add_new_mark`: the user may have no more, in any group.
    let held = if listener.flags & init::UNLIMITED_MARKS != 0 {
        None
    } else {
        Some(listener.held.another(Held::FanotifyMarks).ok_or(ENOSPC)?)
    };
    if !narf_memory::kmem::charge_first(Mark::BYTES) {
        return Err(ENOMEM);
    }
    if listener.flags & init::FID_BITS != 0 {
        check_fsid(group, fsid)?;
    }
    let mut of_mark = ignore_flags(flags);
    if evictable {
        of_mark |= kept::NO_IREF;
    }
    if fsid.weak {
        of_mark |= kept::WEAK_FSID;
    }
    let holds = matches!(on.object, Object::Inode(_)) && !evictable;
    let lifetime = if evictable {
        target.evictable_lifetime()
    } else {
        on.lifetime
    };
    let (asked, ignored) = if ignores { (0, mask) } else { (mask, 0) };
    let mark = Arc::new(Mark {
        group: Arc::clone(group),
        object: on.object,
        is_dir: target.is_dir,
        wd: 0,
        mask: AtomicU32::new(asked),
        ignore: AtomicU32::new(ignored),
        flags: AtomicU32::new(of_mark),
        dev: target.dev,
        ino: target.ino,
        fsid: fsid.id,
        lifetime,
        hold: IrqSafeSpinLock::new(if holds { target.hold() } else { None }),
        _held: held,
        attached: AtomicBool::new(true),
        _memory: narf_memory::KernelCharge::current_anyway(Mark::BYTES),
    });
    mark::attach(&mark);
    if matches!(on.object, Object::Inode(_)) {
        hooks::just_marked(target);
    }
    Ok(())
}

/// `fanotify_mark_update_flags`, for the mark's own flags.
fn ignore_flags(flags: u32) -> u32 {
    let mut of_mark = 0;
    if flags & IGNORE != 0 {
        of_mark |= kept::HAS_IGNORE_FLAGS;
    }
    if flags & IGNORE_BITS != 0 && flags & IGNORED_SURV_MODIFY != 0 {
        of_mark |= kept::IGNORED_SURV_MODIFY;
    }
    of_mark
}

/// `fanotify_set_mark_fsid`: a reader could not tell what is on which filesystem if
/// one of several had an fsid that does not tell it from others.
fn check_fsid(group: &Group, fsid: Fsid) -> Result<(), i64> {
    let sample = group.marks.lock().values().next().cloned();
    let Some(sample) = sample else {
        return Ok(());
    };
    let differs = sample.has(kept::WEAK_FSID) != fsid.weak || (fsid.weak && sample.fsid != fsid.id);
    if differs {
        return Err(EXDEV);
    }
    Ok(())
}
