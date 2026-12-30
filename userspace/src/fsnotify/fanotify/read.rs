// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/fanotify/fanotify_user.c,
// include/uapi/linux/fanotify.h, fs/notify/fdinfo.c.

//! The descriptor of a fanotify group: the events that a read takes, with their
//! descriptors and information records, and the answers that a write gives.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FsError, FsFuture, HeldInode, Mode, Stat};

use super::{
    init, About, Asked, Ids, Listener, Opened, Permission, Record, ERRNO_SHIFT, FAN_ALLOW,
    FAN_DENY, OUTGOING,
};
use crate::errno::*;
use crate::fd::{self, FdReservation};
use crate::file_handle::{self, FileHandle};
use crate::fsnotify::bits;
use crate::fsnotify::group::{Group, Kind, Priority};
use crate::fsnotify::mark::flags;
use crate::fsnotify::object::Object;
use crate::handlers::{self, current_task_id};
use crate::pidfd::{PidFdFile, PidFdState};

/// `struct fanotify_event_metadata`, which every event starts with.
const METADATA_LEN: usize = 24;
const METADATA_VERSION: u8 = 3;
/// `FANOTIFY_FID_INFO_HDR_LEN`: `struct fanotify_event_info_fid` and the header of
/// its `struct file_handle`.
const FID_HEADER_LEN: usize = 20;
const PIDFD_LEN: usize = 8;
const ERROR_LEN: usize = 12;
const RANGE_LEN: usize = 24;
const MOUNT_LEN: usize = 16;

/// `FAN_EVENT_INFO_TYPE_*`.
const INFO_FID: u8 = 1;
const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;
const INFO_PIDFD: u8 = 4;
const INFO_ERROR: u8 = 5;
const INFO_RANGE: u8 = 6;
const INFO_MNT: u8 = 7;
const INFO_OLD_DFID_NAME: u8 = 10;
const INFO_NEW_DFID_NAME: u8 = 12;

const FAN_NOFD: i32 = -1;
/// Without `FAN_REPORT_FD_ERROR`: the process is gone, or another error.
const FAN_NOPIDFD: i32 = FAN_NOFD;
const FAN_EPIDFD: i32 = -2;

/// `fanotify_fid_info_len`.
fn fid_len(handle: &FileHandle, name: Option<&str>) -> usize {
    let name = name.map_or(0, |name| name.len() + 1);
    (FID_HEADER_LEN + handle.bytes().len() + name).next_multiple_of(4)
}

/// The type of an information record, its handle and its name.
type FidRecord<'a> = (u8, &'a FileHandle, Option<&'a str>);

impl Ids {
    /// The records of the event, in their order: `copy_info_records_to_user`.
    fn records(&self, mask: u32, fid_mode: u32) -> [Option<FidRecord<'_>>; 3] {
        let is_rename = mask & bits::RENAME != 0;
        let is_dir = mask & bits::ISDIR != 0;
        let old = self.directory.as_ref().map(|directory| {
            let name = self.name.as_deref();
            let kind = match name {
                _ if is_rename => INFO_OLD_DFID_NAME,
                Some(_) => INFO_DFID_NAME,
                None => INFO_DFID,
            };
            (kind, directory, name)
        });
        let new = self.new_directory.as_ref();
        let new = new.map(|directory| (INFO_NEW_DFID_NAME, directory, self.new_name.as_deref()));
        let is_second = old.is_some() || new.is_some();
        let object = self.object.as_ref();
        let object = object.filter(|object| !object.bytes().is_empty());
        let object = object.map(|object| {
            if fid_mode == init::REPORT_FID || is_second {
                (INFO_FID, object, None)
            } else if fid_mode & init::REPORT_NAME != 0 && is_dir {
                // The event on a directory itself has the name ".".
                (INFO_DFID_NAME, object, Some("."))
            } else if mask & bits::DIRENT != 0 || is_dir {
                (INFO_DFID, object, None)
            } else {
                (INFO_FID, object, None)
            }
        });
        [old, new, object]
    }
}

impl Record {
    /// `fanotify_event_len`.
    fn len(&self, flags: u32) -> usize {
        let about = match &self.about {
            About::Overflow | About::File(_) => 0,
            About::Ids { ids, .. } => {
                let records = ids.records(self.mask, flags & init::FID_BITS);
                let records = records.iter().flatten();
                records
                    .map(|(_, handle, name)| fid_len(handle, *name))
                    .sum()
            }
            About::Error { object, .. } => fid_len(object, None) + ERROR_LEN,
            About::Mount(_) => MOUNT_LEN,
        };
        let pidfd = if flags & init::REPORT_PIDFD != 0 {
            PIDFD_LEN
        } else {
            0
        };
        let range = if self.range.is_some() { RANGE_LEN } else { 0 };
        METADATA_LEN + about + pidfd + range
    }
}

/// One event as the reader gets it.
struct Bytes(Vec<u8>);

impl Bytes {
    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// `struct fanotify_event_info_header`.
    fn header(&mut self, kind: u8, len: usize) {
        self.put(&[kind, 0]);
        self.put(&(len as u16).to_ne_bytes());
    }

    /// `copy_fid_info_to_user`.
    fn fid(&mut self, kind: u8, fsid: u64, handle: &FileHandle, name: Option<&str>) {
        let start = self.0.len();
        let len = fid_len(handle, name);
        self.header(kind, len);
        self.put(&fsid.to_ne_bytes());
        self.put(&(handle.bytes().len() as u32).to_ne_bytes());
        self.put(&i32::from(handle.kind).to_ne_bytes());
        self.put(handle.bytes());
        if let Some(name) = name {
            self.put(name.as_bytes());
        }
        self.0.resize(start + len, 0);
    }
}

/// A descriptor that the reader is about to get.
struct NewFile {
    reservation: FdReservation,
    entry: fd::FdEntry,
    opened: Opened,
}

/// An open fanotify group.
pub(crate) struct FanotifyFile {
    pub(super) group: Arc<Group>,
}

impl Drop for FanotifyFile {
    fn drop(&mut self) {
        self.group.close();
    }
}

impl FanotifyFile {
    pub(super) fn listener(&self) -> &Listener {
        match &self.group.kind {
            Kind::Fanotify(listener) => listener,
            Kind::Inotify(_) => unreachable!("a fanotify file has a fanotify group"),
        }
    }

    /// `fanotify_read`: as many events as there is `room` for. `copy` puts bytes at
    /// an offset of the reader's buffer. `EAGAIN` if none waits. Errors are positive
    /// errnos.
    pub(crate) fn read_to(
        &self,
        room: usize,
        mut copy: impl FnMut(usize, &[u8]) -> Result<(), u64>,
    ) -> Result<usize, i64> {
        let listener = self.listener();
        let mut done = 0;
        let refused = loop {
            let fits = |record: &Record| {
                let fits = record.len(listener.flags) <= room - done;
                fits.then_some(()).ok_or(EINVAL)
            };
            match listener.queue.take(fits) {
                Ok(Some(record)) => match listener.deliver(record, |bytes| copy(done, bytes)) {
                    Ok(len) => done += len,
                    Err(errno) => break errno,
                },
                Ok(None) => break EAGAIN,
                Err(errno) => break errno,
            }
        };
        if done != 0 && refused != EFAULT {
            return Ok(done);
        }
        Err(refused)
    }
}

impl Listener {
    /// Hand out `record`; how long it was. Whoever waits for an event that did not
    /// get to the reader, or not with a descriptor to answer by, is refused.
    fn deliver(
        &self,
        record: Record,
        copy: impl FnOnce(&[u8]) -> Result<(), u64>,
    ) -> Result<usize, i64> {
        let permission = record.permission.clone();
        let given = self.copy_event(record, copy);
        if let Some(permission) = permission {
            match given {
                Ok((_, fd @ 0..)) => {
                    // An answer may be given from now on.
                    let is_waiting = {
                        let mut asked = permission.0.lock();
                        let is_waiting = asked.0 == Asked::Queued;
                        if is_waiting {
                            asked.0 = Asked::Read(fd);
                        }
                        is_waiting
                    };
                    if is_waiting {
                        self.unanswered.lock().push(permission);
                    }
                }
                _ => permission.answer(FAN_DENY),
            }
        }
        given.map(|(len, _)| len)
    }

    /// `copy_event_to_user`: the length of the event and its descriptor, or -1.
    fn copy_event(
        &self,
        record: Record,
        copy: impl FnOnce(&[u8]) -> Result<(), u64>,
    ) -> Result<(usize, i32), i64> {
        let task = current_task_id();
        let len = record.len(self.flags);
        // `pid_vnr(event->pid)`. An unprivileged group learns of its reader alone,
        // "without disclosing the pids of other processes".
        let own = handlers::task_to_pid_raw(task).unwrap_or(task);
        let pid = if record.pid == 0 || (self.unprivileged && record.pid != own) {
            0
        } else {
            handlers::report_pid_to(task, record.pid)
        };
        let reports_errors = self.has(init::REPORT_FD_ERROR);
        let Record {
            mask,
            process,
            about,
            range,
            ..
        } = record;
        let (about, file) = match about {
            About::File(opened) if !self.unprivileged => {
                (None, self.open_event(task, opened).map(Some))
            }
            about => (Some(about), Ok(None)),
        };
        let (fd, file) = match file {
            Ok(Some(file)) => (file.reservation.fd() as i32, Some(file)),
            // The event has no file to open.
            Ok(None) if reports_errors => (-(EBADF as i32), None),
            Ok(None) => (FAN_NOFD, None),
            Err(errno) if reports_errors => (-(errno as i32), None),
            Err(errno) => return Err(errno),
        };
        let mut bytes = Bytes(Vec::with_capacity(len));
        bytes.put(&(len as u32).to_ne_bytes());
        bytes.put(&[METADATA_VERSION, 0]);
        bytes.put(&(METADATA_LEN as u16).to_ne_bytes());
        bytes.put(&u64::from(mask & OUTGOING).to_ne_bytes());
        bytes.put(&fd.to_ne_bytes());
        bytes.put(&(pid as i32).to_ne_bytes());
        if let Some(About::Ids { fsid, ids }) = &about {
            let records = ids.records(mask, self.flags & init::FID_BITS);
            for (kind, handle, name) in records.into_iter().flatten() {
                bytes.fid(kind, *fsid, handle, name);
            }
        }
        if let Some(About::Error { fsid, object, .. }) = &about {
            bytes.fid(INFO_FID, *fsid, object, None);
        }
        let mut pidfd = None;
        if self.has(init::REPORT_PIDFD) {
            // `pid_has_task`: it is there until somebody waits for it.
            let is_there = |process: &Arc<PidFdState>| {
                let leader = process.tid.load(Ordering::Acquire);
                pid != 0 && handlers::pid_to_task_raw(process.pid) == Some(leader)
            };
            let process = process.filter(is_there).ok_or(ESRCH);
            let reserved = process.and_then(|process| {
                let reservation = fd::reserve(task).ok_or(EMFILE)?;
                Ok((reservation, process))
            });
            let number = match &reserved {
                Ok((reservation, _)) => reservation.fd() as i32,
                Err(errno) if reports_errors => -(*errno as i32),
                Err(errno) if *errno == ESRCH => FAN_NOPIDFD,
                Err(_) => FAN_EPIDFD,
            };
            pidfd = reserved.ok();
            bytes.header(INFO_PIDFD, PIDFD_LEN);
            bytes.put(&number.to_ne_bytes());
        }
        if let Some(About::Error { errno, count, .. }) = &about {
            bytes.header(INFO_ERROR, ERROR_LEN);
            bytes.put(&errno.to_ne_bytes());
            bytes.put(&count.to_ne_bytes());
        }
        if let Some((offset, count)) = range {
            bytes.header(INFO_RANGE, RANGE_LEN);
            bytes.put(&[0; 4]);
            bytes.put(&offset.to_ne_bytes());
            bytes.put(&count.to_ne_bytes());
        }
        if let Some(About::Mount(id)) = &about {
            bytes.header(INFO_MNT, MOUNT_LEN);
            bytes.put(&[0; 4]);
            bytes.put(&id.to_ne_bytes());
        }
        debug_assert_eq!(bytes.0.len(), len, "an event of another length than told");
        copy(&bytes.0).map_err(|errno| errno as i64)?;
        // `fd_install`: only what the reader knows of.
        if let Some(file) = file {
            file.install(task);
        }
        if let Some((reservation, process)) = pidfd {
            // `pidfd_prepare` opens it O_RDWR | O_CLOEXEC.
            let _ = reservation.install(fd::FdEntry {
                ops: TcbArc::new(PidFdFile::new(process)),
                offset: 0,
                flags: fd::FD_CLOEXEC,
                status_flags: fd::O_RDWR,
            });
        }
        Ok((len, if fd < 0 { FAN_NOFD } else { fd }))
    }

    /// `create_fd`: open what the event is about as the group asked for, by the
    /// reader and with its credentials. The file tells nobody of what is done by it.
    fn open_event(&self, task: u64, opened: Opened) -> Result<NewFile, i64> {
        let mut reservation = fd::reserve(task).ok_or(EMFILE)?;
        let ops = TcbArc::clone(&opened.ops);
        let name = opened.place.name().ok_or(ENXIO)?;
        let access = self.file_flags & fd::O_ACCMODE;
        let writes = access != fd::O_RDONLY;
        if writes {
            if name.is_dir {
                return Err(EISDIR);
            }
            if name.mount_flags() & narf_filesystem::mnt_flags::READONLY != 0 {
                return Err(EROFS);
            }
            reservation.get_write_access(&ops, opened.place.mount_reference())?;
        }
        // `security_file_open`.
        let open = crate::landlock::OpenFor {
            read: access != fd::O_WRONLY,
            write: writes,
            exec: false,
        };
        let denied = if name.leads_there() {
            let found = match &name.held {
                Some(HeldInode::Dir(dir)) => crate::landlock::Found::Dir(&**dir),
                _ => crate::landlock::Found::File(&*ops),
            };
            crate::landlock::file_open(task, &name.path, found, open)?
        } else {
            crate::landlock::reopen(task, &opened.place, &*ops, open)?
        };
        reservation.deny_landlock(denied);
        reservation.set_unnotified();
        let ops = handlers::open_served(ops, u64::from(self.file_flags))?;
        let entry = fd::FdEntry {
            ops,
            offset: 0,
            flags: if self.file_flags & fd::O_CLOEXEC != 0 {
                fd::FD_CLOEXEC
            } else {
                0
            },
            status_flags: self.file_flags & !fd::O_CLOEXEC,
        };
        Ok(NewFile {
            reservation,
            entry,
            opened,
        })
    }

    /// `process_access_response`: `answer` is what was written. How much of it was
    /// used.
    pub(super) fn answer(&self, priority: Priority, answer: &[u8]) -> Result<usize, FsError> {
        const FAN_AUDIT: u32 = 0x10;
        const FAN_INFO: u32 = 0x20;
        const ACCESS: u32 = FAN_ALLOW | FAN_DENY;
        const ERRNO: u32 = 0xff << ERRNO_SHIFT;
        /// `struct fanotify_response`.
        const RESPONSE_LEN: usize = 8;
        /// `struct fanotify_response_info_audit_rule`.
        const RULE_LEN: usize = 16;
        const RULE: u8 = 1;
        let word = |at: usize| Some(u32::from_ne_bytes(answer.get(at..at + 4)?.try_into().ok()?));
        let (Some(fd), Some(response)) = (word(0), word(4)) else {
            return Err(FsError::InvalidData);
        };
        let fd = fd as i32;
        if response & !(ACCESS | FAN_AUDIT | FAN_INFO | ERRNO) != 0 {
            return Err(FsError::InvalidData);
        }
        let errno = i64::from(response >> ERRNO_SHIFT);
        let is_valid = match response & ACCESS {
            FAN_ALLOW => errno == 0,
            // What open(2), read(2) and write(2) of a file may say, for a group
            // that is asked before there is any content.
            FAN_DENY => {
                errno == 0
                    || (priority == Priority::PreContent
                        && [EIO, EPERM, EBUSY, ETXTBSY, EAGAIN, ENOSPC, EDQUOT].contains(&errno))
            }
            _ => false,
        };
        if !is_valid || (response & FAN_AUDIT != 0 && !self.has(init::ENABLE_AUDIT)) {
            return Err(FsError::InvalidData);
        }
        let mut used = RESPONSE_LEN;
        if response & FAN_INFO != 0 {
            let rule = &answer[RESPONSE_LEN..];
            let len = (RULE_LEN as u16).to_ne_bytes();
            if rule.len() != RULE_LEN || rule[..4] != [RULE, 0, len[0], len[1]] {
                return Err(FsError::InvalidData);
            }
            used += RULE_LEN;
            if fd == FAN_NOFD {
                // Asks whether the kernel knows the record.
                return Ok(used);
            }
        }
        if fd < 0 {
            return Err(FsError::InvalidData);
        }
        let asked = {
            let mut unanswered = self.unanswered.lock();
            let is_it = |asked: &Arc<Permission>| asked.0.lock().0 == Asked::Read(fd);
            let at = unanswered.iter().position(is_it);
            at.map(|at| unanswered.remove(at))
        };
        let asked = asked.ok_or(FsError::NotFound)?;
        asked.answer(response);
        Ok(used)
    }
}

impl NewFile {
    fn install(self, task: u64) {
        let Self {
            reservation,
            entry,
            opened,
        } = self;
        let Some(number) = reservation.install(entry) else {
            return;
        };
        if let Some(file) = fd::lookup(task, number) {
            let (description, place) = (file.description, opened.place);
            description.opened_by(task);
            if let Some(name) = place.name() {
                fd::names::bind_name(&description, name, place.mount_reference());
            }
        }
    }
}

impl FileOps for FanotifyFile {
    /// Linux `fanotify_init` uses `anon_inode_getfile_fmode("[fanotify]")`: every
    /// such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the same
    /// `(st_dev, st_ino)`.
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
        if self.listener().queue.is_empty() {
            0
        } else {
            narf_filesystem::POLL_IN
        }
    }

    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    /// `fanotify_show_fdinfo`: the group's flags, then a line for each mark.
    fn show_fdinfo(&self, out: &mut String) {
        use core::fmt::Write as _;
        let listener = self.listener();
        let _ = writeln!(
            out,
            "fanotify flags:{:x} event-flags:{:x}",
            listener.flags, listener.file_flags
        );
        for mark in self.group.all_marks() {
            // `fanotify_mark_user_flags`.
            let mut kept = 0;
            for (flag, shown) in [
                (flags::IGNORED_SURV_MODIFY, 0x40),
                (flags::NO_IREF, 0x200),
                (flags::HAS_IGNORE_FLAGS, 0x400),
            ] {
                if mark.has(flag) {
                    kept |= shown;
                }
            }
            let dev = file_handle::kernel_dev(mark.dev);
            let _ = match mark.object {
                Object::Inode(_) => {
                    write!(out, "fanotify ino:{:x} sdev:{dev:x} ", mark.ino)
                }
                Object::Mount(id) => write!(out, "fanotify mnt_id:{id:x} "),
                Object::Superblock(_) => write!(out, "fanotify sdev:{dev:x} "),
                Object::Namespace(id) => write!(out, "fanotify mnt_ns:{id} "),
            };
            let ignored = mark.ignore.load(Ordering::Acquire);
            let _ = write!(
                out,
                "mflags:{kept:x} mask:{:x} ignored_mask:{ignored:x}",
                mark.mask()
            );
            if let Object::Inode(inode) = &mark.object {
                out.push(' ');
                file_handle::show(out, inode);
            }
            out.push('\n');
        }
    }

    /// `FIONREAD`: the metadata of each event, whatever else it has
    /// (`fanotify_ioctl`).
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
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        const FIONREAD: u32 = 0x541b;
        Box::pin(async move {
            if cmd != FIONREAD {
                return Err(FsError::Unsupported);
            }
            let bytes = self.listener().queue.total(|_| METADATA_LEN);
            let bytes = i32::try_from(bytes).unwrap_or(i32::MAX);
            context.write(arg, &bytes.to_ne_bytes())?;
            Ok(0)
        })
    }

    /// For the ways to read a file that do not go through read(2) and readv(2),
    /// which hand descriptors out themselves ([`FanotifyFile::read_to`]).
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let room = buf.len();
            let read = self.read_to(room, |at, bytes| {
                buf[at..at + bytes.len()].copy_from_slice(bytes);
                Ok(())
            });
            read.map_err(|errno| match errno {
                EAGAIN => FsError::WouldBlock,
                _ => FsError::InvalidData,
            })
        })
    }

    /// `fanotify_write`: the answer to a permission event.
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.listener().answer(self.group.priority, buf) })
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

    fn fanotify_instance(&self) -> Option<u64> {
        Some(self.group.id())
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}
