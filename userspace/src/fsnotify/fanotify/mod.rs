// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fanotify/{fanotify.c,fanotify.h},
// include/linux/fanotify.h, include/uapi/linux/fanotify.h.

//! fanotify(7) on top of the shared marks: which events a group gets, what each
//! remembers, and the answers that permission events wait for. [`read`] hands
//! events to the program, and [`syscalls`] makes groups and marks.

pub(crate) mod read;
pub(crate) mod syscalls;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::future::poll_fn;
use core::sync::atomic::Ordering;
use core::task::{Poll, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, HeldInode};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;
use narf_memory::KernelCharge;

use super::group::{Group, Put, Queue, Queued};
use super::object::Inode;
use super::{bits, Event, Hit, Side};
use crate::errno::*;
use crate::fd::names::{self, FileName};
use crate::fd::Description;
use crate::file_handle::FileHandle;
use crate::handlers::{self, current_task_id, poll_blocking};
use crate::pidfd::PidFdState;
use crate::ucounts::Holding;

/// The flags of fanotify_init(2).
pub(crate) mod init {
    pub(crate) const CLOEXEC: u32 = 0x0000_0001;
    pub(crate) const NONBLOCK: u32 = 0x0000_0002;
    pub(crate) const CLASS_CONTENT: u32 = 0x0000_0004;
    pub(crate) const CLASS_PRE_CONTENT: u32 = 0x0000_0008;
    pub(crate) const CLASS_BITS: u32 = CLASS_CONTENT | CLASS_PRE_CONTENT;
    pub(crate) const UNLIMITED_QUEUE: u32 = 0x0000_0010;
    pub(crate) const UNLIMITED_MARKS: u32 = 0x0000_0020;
    pub(crate) const ENABLE_AUDIT: u32 = 0x0000_0040;
    pub(crate) const REPORT_PIDFD: u32 = 0x0000_0080;
    pub(crate) const REPORT_TID: u32 = 0x0000_0100;
    pub(crate) const REPORT_FID: u32 = 0x0000_0200;
    pub(crate) const REPORT_DIR_FID: u32 = 0x0000_0400;
    pub(crate) const REPORT_NAME: u32 = 0x0000_0800;
    pub(crate) const REPORT_TARGET_FID: u32 = 0x0000_1000;
    pub(crate) const REPORT_FD_ERROR: u32 = 0x0000_2000;
    pub(crate) const REPORT_MNT: u32 = 0x0000_4000;
    /// `FANOTIFY_FID_BITS`.
    pub(crate) const FID_BITS: u32 = REPORT_FID | REPORT_DIR_FID | REPORT_NAME | REPORT_TARGET_FID;
    /// `FANOTIFY_INIT_FLAGS` with `FAN_ENABLE_AUDIT`. Probed on Linux 6.18: bits
    /// 0..=14 are known, 15+ are -EINVAL.
    pub(crate) const FLAGS: u32 = 0x0000_7fff;
    /// `FANOTIFY_ADMIN_INIT_FLAGS`: what an unprivileged group may not ask for
    /// (probed: -EPERM).
    pub(crate) const ADMIN: u32 = CLASS_BITS
        | UNLIMITED_QUEUE
        | UNLIMITED_MARKS
        | ENABLE_AUDIT
        | REPORT_TID
        | REPORT_PIDFD
        | REPORT_FD_ERROR;
}

/// `FANOTIFY_EVENT_FLAGS`.
pub(crate) const EVENT_FLAGS: u32 = bits::EVENT_ON_CHILD | bits::ISDIR;
/// `FANOTIFY_FD_EVENTS`: those with a path, that a group without file ids gets.
pub(crate) const FD_EVENTS: u32 =
    bits::ACCESS | bits::MODIFY | bits::CLOSE | bits::OPEN | bits::OPEN_EXEC | bits::PERM;
/// `FANOTIFY_EVENTS`.
pub(crate) const EVENTS: u32 = (FD_EVENTS & !bits::PERM)
    | bits::DIRENT
    | bits::ATTRIB
    | bits::MOVE_SELF
    | bits::DELETE_SELF
    | bits::ERROR
    | bits::MNT;
/// `FANOTIFY_OUTGOING_EVENTS`: what a reader may see in the mask of an event.
const OUTGOING: u32 = EVENTS | bits::PERM | bits::Q_OVERFLOW | bits::ISDIR;

/// The file that an event is about (`struct path`): what its descriptor is opened
/// on.
struct Opened {
    /// It is where the file is, also after a rename, and keeps the file and the
    /// superblock, as `path_get` does.
    place: Description,
    ops: TcbArc<dyn FileOps>,
    object: Inode,
    mount_id: Option<u64>,
    /// The path that the event happened at.
    path: Arc<str>,
}

impl Opened {
    /// `None` for what is no file and no directory.
    fn new(name: &FileName) -> Option<Self> {
        let ops = match name.held.as_ref()? {
            HeldInode::File(file) => TcbArc::clone(file),
            HeldInode::Dir(dir) => handlers::directory_file(TcbArc::clone(dir)),
        };
        let place = crate::fd::open_without_descriptor(&ops, None, crate::fd::O_PATH);
        names::bind_name(&place, name.clone(), name.superblock());
        Some(Self {
            place,
            ops,
            object: name.object,
            mount_id: name.mount_id,
            path: Arc::clone(&name.path),
        })
    }
}

/// The handles and names of an event (`struct fanotify_info`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ids {
    directory: Option<FileHandle>,
    name: Option<Box<str>>,
    /// Where something was renamed to.
    new_directory: Option<FileHandle>,
    new_name: Option<Box<str>>,
    object: Option<FileHandle>,
}

/// What an event is about.
enum About {
    Overflow,
    File(Opened),
    Ids {
        fsid: u64,
        ids: Ids,
    },
    Error {
        fsid: u64,
        object: FileHandle,
        errno: i32,
        count: u32,
    },
    Mount(u64),
}

impl About {
    /// Whether an event about `self` and one about `other` are one.
    fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::File(one), Self::File(two)) => {
                (one.object, one.mount_id) == (two.object, two.mount_id) && one.path == two.path
            }
            (
                Self::Ids { fsid, ids },
                Self::Ids {
                    fsid: other,
                    ids: others,
                },
            ) => fsid == other && ids == others,
            // Errors on one filesystem: the first is reported, and how many.
            (Self::Error { fsid, .. }, Self::Error { fsid: other, .. }) => fsid == other,
            _ => false,
        }
    }
}

/// `struct fanotify_event`.
pub(crate) struct Record {
    mask: u32,
    /// The process that caused it, or the thread in a group with `FAN_REPORT_TID`;
    /// 0 for nobody.
    pid: u64,
    /// That process, in a group with `FAN_REPORT_PIDFD`. It stays known here when
    /// it is gone.
    process: Option<Arc<PidFdState>>,
    about: About,
    /// For a permission event: who waits, and the range of a pre-content one.
    permission: Option<Arc<Permission>>,
    range: Option<(u64, u64)>,
    _memory: KernelCharge,
}

impl Queued for Record {
    fn overflow() -> Self {
        Self {
            mask: bits::Q_OVERFLOW,
            pid: 0,
            process: None,
            about: About::Overflow,
            permission: None,
            range: None,
            _memory: KernelCharge::NONE,
        }
    }

    fn bytes(&self) -> usize {
        let named = match &self.about {
            About::File(file) => file.path.len(),
            About::Ids { ids, .. } => {
                let names = [&ids.name, &ids.new_name];
                names.into_iter().flatten().map(|name| name.len()).sum()
            }
            _ => 0,
        };
        size_of::<Self>() + named
    }

    fn hold(&mut self, memory: KernelCharge) {
        self._memory = memory;
    }

    fn is_overflow(&self) -> bool {
        matches!(self.about, About::Overflow)
    }

    /// `fanotify_merge`: an event that waits and is about the same, by the same
    /// process, says this one's bits as well. Not for what somebody waits for, and
    /// what happened to a directory is not mixed with what happened in it.
    fn merge_into(&self, queue: &mut VecDeque<Self>) -> bool {
        /// `FANOTIFY_MAX_MERGE_EVENTS`.
        const LOOK_AT: usize = 128;
        const APART: u32 = bits::ISDIR | bits::RENAME;
        if self.permission.is_some() {
            return false;
        }
        let same = queue.iter_mut().rev().take(LOOK_AT).find(|other| {
            other.permission.is_none()
                && other.pid == self.pid
                && (other.mask ^ self.mask) & APART == 0
                && other.about.is_same(&self.about)
        });
        let Some(same) = same else {
            return false;
        };
        same.mask |= self.mask;
        if let About::Error { count, .. } = &mut same.about {
            *count = count.saturating_add(1);
        }
        true
    }
}

/// Where a permission event is (`enum fanotify_event_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    /// Nobody has read it.
    Queued,
    /// A reader has it, by this descriptor.
    Read(i32),
    Answered(u32),
}

/// What somebody waits for (`struct fanotify_perm_event`).
pub(crate) struct Permission(IrqSafeSpinLock<(Asked, Option<Waker>)>);

impl Permission {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new((Asked::Queued, None))))
    }

    /// `finish_permission_event`.
    fn answer(&self, response: u32) {
        let waker = {
            let mut asked = self.0.lock();
            asked.0 = Asked::Answered(response);
            asked.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The wait of `fanotify_get_response`, which a fatal signal ends: `None` then.
    fn wait(&self) -> Option<u32> {
        let task = current_task_id();
        let answered = poll_fn(|cx| {
            // `TASK_FREEZABLE`: the listener may be frozen before it answers.
            if let Some(uctx) = crate::user_task::current_user_task() {
                crate::user_task::refrigerator(uctx);
            }
            {
                let mut asked = self.0.lock();
                if let Asked::Answered(response) = asked.0 {
                    return Poll::Ready(Some(response));
                }
                let previous = asked.1.replace(cx.waker().clone());
                drop(asked);
                drop(previous);
            }
            handlers::register_signal_waker(task, cx.waker().clone());
            if handlers::task_fatal_signal_pending(task) {
                return Poll::Ready(None);
            }
            // `TASK_KILLABLE`: a listener that takes its time is no hung kernel.
            let _ = crate::task::with_task_ref(task, |task| {
                let sleeps = &task.uctx.sleeps_interruptible;
                sleeps.store(true, Ordering::Relaxed);
            });
            Poll::Pending
        });
        let answer = poll_blocking(answered).flatten();
        handlers::drop_signal_waker(task);
        answer
    }
}

/// What a fanotify group keeps (`struct fanotify_group_private_data`).
pub(crate) struct Listener {
    /// The user who made the group (`fanotify_data.ucounts`).
    held: Holding,
    /// Of fanotify_init(2).
    pub(super) flags: u32,
    /// `event_f_flags`: how the descriptors of events are opened.
    pub(super) file_flags: u32,
    /// `FANOTIFY_UNPRIV`: made without CAP_SYS_ADMIN.
    unprivileged: bool,
    /// `group->user_ns`.
    #[cfg(feature = "container")]
    user_ns: Arc<crate::namespaces::UserNamespace>,
    pub(crate) queue: Queue<Record>,
    /// `access_list`: the permission events that were read and not answered.
    unanswered: IrqSafeSpinLock<TcbChunks<Arc<Permission>>>,
}

const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;
/// `FAN_ERRNO_SHIFT`.
const ERRNO_SHIFT: u32 = 24;

impl Listener {
    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// `fanotify_release`: nobody reads any more. Whoever waits may go on.
    pub(crate) fn close(&self) {
        let unread = self.queue.close();
        let unread = unread
            .iter()
            .filter_map(|record| record.permission.as_ref());
        let unanswered = core::mem::take(&mut *self.unanswered.lock());
        for permission in unread.chain(&unanswered) {
            permission.answer(FAN_ALLOW);
        }
    }

    /// `fanotify_group_event_mask`: what of `event` the group is told, and the marks
    /// that ask for it.
    fn event_mask(&self, event: &Event<'_>, hit: &Hit<'_>) -> (u32, [bool; 6]) {
        let is_dir = event.mask & bits::ISDIR != 0;
        let fid_mode = self.flags & init::FID_BITS;
        let mut asking = [false; 6];
        if self.has(init::REPORT_MNT) {
            if event.mount.is_none() {
                return (0, asking);
            }
        } else if fid_mode == 0 {
            // A descriptor is made for files and directories alone.
            let has_file = event.file.is_some_and(|file| file.held.is_some());
            if !has_file {
                return (0, asking);
            }
        } else if fid_mode & init::REPORT_FID == 0 && event.directory.is_none() && !is_dir {
            // No directory to report.
            return (0, asking);
        }
        let (mut asked, mut ignored) = (0, 0);
        for (side, mark) in hit.iter() {
            let of_child = side == Side::Parent;
            ignored |= mark.effective_ignore(is_dir, of_child);
            let mask = mark.mask();
            if super::mark::applies(mask, is_dir, of_child) {
                asked |= mask;
                asking[side as usize] = true;
            }
        }
        let mut told = event.mask & asked & !ignored & (OUTGOING | EVENT_FLAGS);
        if fid_mode == 0 {
            told &= !EVENT_FLAGS;
        } else if told & !EVENT_FLAGS == 0 {
            // The flags alone are no event.
            told = 0;
        }
        (told, asking)
    }

    /// `fanotify_handle_event`. An error, a positive errno, is the answer to a
    /// permission event.
    pub(super) fn handle(
        &self,
        group: &Group,
        event: &Event<'_>,
        hit: &Hit<'_>,
    ) -> Result<(), i64> {
        let (mask, asking) = self.event_mask(event, hit);
        if mask == 0 {
            return Ok(());
        }
        let Some(about) = self.about(event, mask, hit, asking) else {
            return Ok(());
        };
        let task = current_task_id();
        let process = handlers::task_to_pid_raw(task).unwrap_or(task);
        let pid = if self.has(init::REPORT_TID) {
            handlers::task_to_linux_tid_raw(task).unwrap_or(process)
        } else {
            process
        };
        let permission = (mask & bits::PERM != 0).then(Permission::new);
        let record = Record {
            mask,
            pid,
            process: self
                .has(init::REPORT_PIDFD)
                .then(|| crate::pidfd::mint_for(process, handlers::process_state_key(task), true)),
            about,
            permission: permission.clone(),
            range: event.range,
            _memory: KernelCharge::NONE,
        };
        let put = self.queue.put(record);
        if matches!(put, Put::Queued | Put::Overflowed) {
            group.wake();
        }
        match permission {
            // One that found no room is not asked about.
            Some(permission) if put == Put::Queued => self.wait_for_answer(&permission),
            _ => Ok(()),
        }
    }

    /// `fanotify_get_response`.
    fn wait_for_answer(&self, permission: &Arc<Permission>) -> Result<(), i64> {
        let Some(response) = permission.wait() else {
            // Killed: an event that nobody has read goes with its asker.
            let is_it = |record: &Record| {
                (record.permission.as_ref()).is_some_and(|other| Arc::ptr_eq(other, permission))
            };
            drop(self.queue.take_one(is_it));
            return Err(EINTR);
        };
        if response & (FAN_ALLOW | FAN_DENY) == FAN_ALLOW {
            return Ok(());
        }
        match response >> ERRNO_SHIFT {
            0 => Err(EPERM),
            errno => Err(i64::from(errno)),
        }
    }

    /// `fanotify_alloc_event`: what the event remembers for its reader.
    fn about(
        &self,
        event: &Event<'_>,
        mask: u32,
        hit: &Hit<'_>,
        asking: [bool; 6],
    ) -> Option<About> {
        if let Some((_, mount)) = event.mount {
            return Some(About::Mount(mount));
        }
        let fid_mode = self.flags & init::FID_BITS;
        // `fanotify_get_fsid`: the marks have it.
        let fsid = hit.iter().next().map_or(0, |(_, mark)| mark.fsid);
        let handle = |inode: Option<Inode>| inode.as_ref().map(FileHandle::of);
        if mask & bits::ERROR != 0 {
            return Some(About::Error {
                fsid,
                object: handle(event.inode).unwrap_or(FileHandle::INVALID),
                errno: event.error,
                count: 1,
            });
        }
        if fid_mode == 0 {
            return Some(About::File(Opened::new(event.file?)?));
        }
        let is_dir = mask & bits::ISDIR != 0;
        let is_entry = mask & bits::DIRENT != 0;
        // `fanotify_fid_inode` and `fanotify_dfid_inode`.
        let object = if is_entry && fid_mode & init::REPORT_TARGET_FID == 0 {
            event.directory
        } else {
            event.inode
        };
        let directory = if !is_entry && event.mask & bits::ISDIR != 0 {
            event.inode
        } else {
            event.directory
        };
        let directory = directory.filter(|_| fid_mode & init::REPORT_DIR_FID != 0);
        let Some(directory) = directory else {
            let object = handle(object);
            let ids = Ids {
                object,
                ..Ids::default()
            };
            return Some(About::Ids { fsid, ids });
        };
        // `fanotify_report_child_fid`.
        let wants_child = if is_entry {
            fid_mode & init::REPORT_TARGET_FID != 0
        } else {
            fid_mode & init::REPORT_FID != 0 && !is_dir
        };
        let child = object.filter(|object| wants_child && *object != directory);
        let wants_name = fid_mode & init::REPORT_NAME != 0 && (is_entry || !is_dir);
        let mut ids = Ids {
            directory: handle(Some(directory)),
            name: event.name.filter(|_| wants_name).map(Box::from),
            object: handle(child),
            ..Ids::default()
        };
        if let Some((to, new_name)) = event.renamed {
            // The old place for a mark on the filesystem or on the old directory, and
            // the new one for a mark on the filesystem or on the new directory.
            let everywhere = asking[Side::Superblock as usize];
            if !everywhere && !asking[Side::Inode as usize] {
                (ids.directory, ids.name) = (None, None);
            }
            if everywhere || asking[Side::NewDirectory as usize] {
                ids.new_directory = handle(Some(to));
                ids.new_name = Some(Box::from(new_name));
            }
        } else if ids.name.is_none() && ids.object.is_none() {
            // The directory is the one thing to tell: it is the object.
            ids.object = ids.directory.take();
        }
        Some(About::Ids { fsid, ids })
    }
}
