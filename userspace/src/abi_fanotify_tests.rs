// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — fanotify(7): which flags and marks there are,
//! what each kind of mark covers, what an event says, and the events that wait for
//! an answer.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use crate::abi_fsnotify_ns_tests::{at, create, mount, touch};
use crate::abi_test_support::*;

const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_DIRECTORY: u64 = 0o200_000;
const MS_BIND: u64 = 1 << 12;

// fanotify_init(2).
const NONBLOCK: u64 = 0x2;
const CLASS_CONTENT: u64 = 0x4;
const CLASS_PRE_CONTENT: u64 = 0x8;
const UNLIMITED_MARKS: u64 = 0x20;
const REPORT_PIDFD: u64 = 0x80;
const REPORT_TID: u64 = 0x100;
const REPORT_FID: u64 = 0x200;
const REPORT_DIR_FID: u64 = 0x400;
const REPORT_NAME: u64 = 0x800;
const REPORT_TARGET_FID: u64 = 0x1000;
const REPORT_FD_ERROR: u64 = 0x2000;
const REPORT_MNT: u64 = 0x4000;
const REPORT_ALL_FIDS: u64 = REPORT_FID | REPORT_DIR_FID | REPORT_NAME | REPORT_TARGET_FID;

// fanotify_mark(2).
const ADD: u64 = 0x1;
const REMOVE: u64 = 0x2;
const DONT_FOLLOW: u64 = 0x4;
const ONLYDIR: u64 = 0x8;
const ON_MOUNT: u64 = 0x10;
const IGNORED_MASK: u64 = 0x20;
const IGNORED_SURV_MODIFY: u64 = 0x40;
const FLUSH: u64 = 0x80;
const ON_FILESYSTEM: u64 = 0x100;
const EVICTABLE: u64 = 0x200;
const IGNORE: u64 = 0x400;
const ON_MNTNS: u64 = ON_MOUNT | ON_FILESYSTEM;

const FAN_ACCESS: u64 = 0x1;
const FAN_MODIFY: u64 = 0x2;
const FAN_CLOSE_WRITE: u64 = 0x8;
const FAN_OPEN: u64 = 0x20;
const FAN_CREATE: u64 = 0x100;
const FAN_DELETE_SELF: u64 = 0x400;
const FAN_FS_ERROR: u64 = 0x8000;
const FAN_OPEN_PERM: u64 = 0x1_0000;
const FAN_ACCESS_PERM: u64 = 0x2_0000;
const FAN_PRE_ACCESS: u64 = 0x10_0000;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
const FAN_RENAME: u64 = 0x1000_0000;
const FAN_ONDIR: u64 = 0x4000_0000;

// `FAN_EVENT_INFO_TYPE_*`.
const FID: u8 = 1;
const DFID_NAME: u8 = 2;
const PIDFD: u8 = 4;
const ERROR: u8 = 5;
const OLD_DFID_NAME: u8 = 10;
const NEW_DFID_NAME: u8 = 12;

const FAN_NOFD: i32 = -1;

const MOUNT: &str = "/abi-fanotify";
const DIR: &CStr = c"/abi-fanotify";
const FILE: &CStr = c"/abi-fanotify/f";
const NEW: &CStr = c"/abi-fanotify/n";

type Outcome = Result<(), &'static str>;

/// Run `body` with a tmpfs that has the empty file `f`.
fn with_file(body: impl FnOnce() -> Outcome) -> TestResult {
    with_tmpfs(MOUNT, "size=1M", || {
        create(FILE)?;
        body()
    })
}

fn init(flags: u64, file_flags: u64) -> Option<i64> {
    call(Syscall::FanotifyInit.raw(), a1(flags, file_flags))
}

/// A group whose reads do not wait.
fn group(flags: u64, file_flags: u64) -> Result<u64, &'static str> {
    match init(flags | NONBLOCK, file_flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("fanotify_init failed"),
    }
}

fn mark(group: u64, flags: u64, mask: u64, path: &CStr) -> Option<i64> {
    let args = a4(group, flags, mask, AT_FDCWD, at(path));
    call(Syscall::FanotifyMark.raw(), args)
}

fn done(result: Option<i64>, what: &'static str) -> Outcome {
    match result {
        Some(0..) => Ok(()),
        _ => Err(what),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// Open `path`, write a byte and close it.
fn write_byte(path: &CStr) -> Outcome {
    let file = call_open(at(path), O_WRONLY).filter(|&fd| fd >= 0);
    let file = file.ok_or("open failed")? as u64;
    let args = a2(file, b"x".as_ptr() as u64, 1);
    let written = call(Syscall::Write.raw(), args);
    close(file);
    done(written, "write failed")
}

/// An event: its mask, its descriptor, the process, and the type and the content of
/// each information record.
#[derive(Debug)]
struct Event {
    mask: u64,
    fd: i32,
    pid: i32,
    infos: Vec<(u8, Vec<u8>)>,
}

fn word(bytes: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([0, 1, 2, 3].map(|byte| bytes[at + byte]))
}

fn parse(bytes: &[u8]) -> Vec<Event> {
    let mut events = Vec::new();
    let mut rest = bytes;
    while rest.len() >= 24 {
        let (event, next) = rest.split_at(word(rest, 0) as usize);
        rest = next;
        let mut infos = Vec::new();
        let mut info = &event[24..];
        while info.len() >= 4 {
            let len = usize::from(u16::from_ne_bytes([info[2], info[3]]));
            infos.push((info[0], info[4..len].to_vec()));
            info = &info[len..];
        }
        let mut mask = [0u8; 8];
        mask.copy_from_slice(&event[8..16]);
        events.push(Event {
            mask: u64::from_ne_bytes(mask),
            fd: word(event, 16),
            pid: word(event, 20),
            infos,
        });
    }
    events
}

fn read(group: u64, buf: &mut [u8]) -> Option<i64> {
    let args = a2(group, buf.as_mut_ptr() as u64, buf.len() as u64);
    call(Syscall::Read.raw(), args)
}

/// Everything that `group` has to tell. The descriptors are left open.
fn events(group: u64) -> Vec<Event> {
    let mut buf = [0u8; 2048];
    match read(group, &mut buf) {
        Some(len @ 1..) => parse(&buf[..len as usize]),
        _ => Vec::new(),
    }
}

/// The masks of [`events`], whose descriptors are closed.
fn masks(group: u64) -> Vec<u64> {
    let told = events(group);
    for event in &told {
        if event.fd >= 0 {
            close(event.fd as u64);
        }
    }
    told.iter().map(|event| event.mask).collect()
}

/// The `struct file_handle` that name_to_handle_at(2) gives for `path`.
fn handle_of(path: &CStr) -> Result<Vec<u8>, &'static str> {
    let mut handle = [0u8; 8 + 128];
    handle[..4].copy_from_slice(&128u32.to_ne_bytes());
    let mut mount_id = 0i32;
    let (to, mount_to) = (handle.as_mut_ptr() as u64, &mut mount_id as *mut i32 as u64);
    let args = a4(AT_FDCWD, at(path), to, mount_to, 0);
    done(
        call(Syscall::NameToHandleAt.raw(), args),
        "name_to_handle_at failed",
    )?;
    let len = word(&handle, 0) as usize;
    Ok(handle[..8 + len].to_vec())
}

/// The handle and the name in the record `info` with an fsid.
fn fid(info: &[u8]) -> (&[u8], String) {
    let handle = &info[8..];
    let (handle, name) = handle.split_at(8 + word(handle, 0) as usize);
    let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
    (handle, String::from_utf8_lossy(name).into_owned())
}

/// Whether the records of `event` are of these types, inodes and names.
fn has_ids(event: &Event, want: &[(u8, &[u8], &str)]) -> bool {
    let ids = event.infos.iter().map(|(kind, info)| {
        let (handle, name) = fid(info);
        (*kind, handle, name)
    });
    event.fd == FAN_NOFD
        && event.infos.len() == want.len()
        && ids
            .zip(want)
            .all(|((kind, handle, name), want)| (kind, handle, name.as_str()) == *want)
}

/// The checks of fanotify_init(2): flags that there are not, or not together, and
/// those that need a capability.
fn smoke_abi_fanotify_init_flags() -> TestResult {
    let result = with_setup(|| {
        let invalid = [
            (0x8000_0000, 0),
            (0x8000, 0),
            (REPORT_PIDFD | REPORT_TID, 0),
            // A name goes with its directory, and what it names with both.
            (REPORT_NAME, 0),
            (REPORT_TARGET_FID | REPORT_FID | REPORT_DIR_FID, 0),
            (REPORT_TARGET_FID | REPORT_DIR_FID | REPORT_NAME, 0),
            // Who answers gets a descriptor.
            (REPORT_FID | CLASS_CONTENT, 0),
            (CLASS_CONTENT | CLASS_PRE_CONTENT, 0),
            (REPORT_MNT | REPORT_FID, 0),
            (REPORT_MNT | CLASS_CONTENT, 0),
            (REPORT_MNT | REPORT_FD_ERROR, 0),
            // O_ACCMODE and O_CREAT.
            (0, 0o3),
            (0, 0o100),
        ];
        for (flags, file_flags) in invalid {
            if init(flags, file_flags) != Some(EINVAL) {
                return Err("fanotify_init took flags that do not go together");
            }
        }
        let valid = [
            (REPORT_ALL_FIDS, 0),
            (REPORT_ALL_FIDS | REPORT_PIDFD | REPORT_FD_ERROR, 0),
            (REPORT_TID | CLASS_CONTENT, O_RDWR),
            (REPORT_DIR_FID, 0),
            (REPORT_MNT, 0),
            // FAN_ENABLE_AUDIT, with CAP_AUDIT_WRITE.
            (0x40, 0),
        ];
        for (flags, file_flags) in valid {
            close(group(flags, file_flags)?);
        }
        crate::handlers::__test_set_fsids(FAKE_TASK, 971, 971);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        for flags in [0, CLASS_CONTENT, REPORT_FID | UNLIMITED_MARKS] {
            if init(flags, 0) != Some(EPERM) {
                return Err("fanotify_init without CAP_SYS_ADMIN: want -EPERM");
            }
        }
        if init(REPORT_FID | 0x8000, 0) != Some(EINVAL) {
            return Err("an unknown flag is no matter of capabilities");
        }
        close(group(REPORT_FID, 0)?);
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_init_flags);

/// The checks of fanotify_mark(2), each of which comes before those after it.
fn smoke_abi_fanotify_mark_flags() -> TestResult {
    let result = with_file(|| {
        let refused = |group, cases: &[(u64, u64, &CStr, i64)]| {
            cases
                .iter()
                .all(|&(flags, mask, path, errno)| mark(group, flags, mask, path) == Some(errno))
        };
        const NOWHERE: &CStr = c"/abi-fanotify/nowhere";
        let of_arguments = [
            (ADD, FAN_OPEN | (1 << 32), NOWHERE, EINVAL),
            (ADD | 0x800, FAN_OPEN, NOWHERE, EINVAL),
            (ADD | REMOVE, FAN_OPEN, NOWHERE, EINVAL),
            (REMOVE, 0, NOWHERE, EINVAL),
            (FLUSH | DONT_FOLLOW, 0, NOWHERE, EINVAL),
            // FS_UNMOUNT is an event of inotify alone.
            (ADD, 0x2000, NOWHERE, EINVAL),
            (ADD | IGNORE | IGNORED_MASK, FAN_OPEN, NOWHERE, EINVAL),
        ];
        if !refused(999, &of_arguments) || mark(999, ADD, FAN_OPEN, NOWHERE) != Some(EBADF) {
            return Err("the arguments are looked at before the descriptor");
        }
        let plain = group(0, 0)?;
        let of_group = [
            (ADD, FAN_OPEN_PERM, NOWHERE, EINVAL),
            (ADD, FAN_FS_ERROR, NOWHERE, EINVAL),
            (ADD | ON_MOUNT | EVICTABLE, FAN_OPEN, NOWHERE, EINVAL),
            // An event without a file that a descriptor could be of.
            (ADD, FAN_CREATE, NOWHERE, EINVAL),
            (ADD | ON_MNTNS, FAN_OPEN, NOWHERE, EINVAL),
        ];
        if !refused(plain, &of_group) || mark(plain, ADD, FAN_OPEN, NOWHERE) != Some(ENOENT) {
            return Err("the kind of the group is looked at before the path");
        }
        let of_object = [
            (ADD | ONLYDIR, FAN_OPEN, FILE, ENOTDIR),
            (REMOVE, FAN_OPEN, FILE, ENOENT),
            // What a change of a directory or a mount would clear is not to be said.
            (ADD | IGNORE, FAN_OPEN, DIR, EISDIR),
            (ADD | IGNORE | ON_MOUNT, FAN_OPEN, DIR, EINVAL),
        ];
        if !refused(plain, &of_object) || mark(plain, FLUSH, 0, NOWHERE) != Some(0) {
            return Err("a mark on an object that does not suit it was not refused");
        }
        done(mark(plain, ADD, FAN_OPEN, FILE), "fanotify_mark failed")?;
        if mark(plain, ADD | EVICTABLE, FAN_MODIFY, FILE) != Some(EEXIST) {
            return Err("a mark that keeps its inode became an evictable one");
        }
        let ids = group(REPORT_FID | REPORT_DIR_FID, 0)?;
        let strict = group(REPORT_ALL_FIDS, 0)?;
        if mark(ids, ADD, FAN_RENAME, DIR) != Some(EINVAL)
            || mark(ids, ADD | ON_MOUNT, FAN_CREATE, DIR) != Some(EINVAL)
            || mark(ids, ADD, FAN_CREATE, FILE) != Some(0)
            || mark(strict, ADD, FAN_CREATE, FILE) != Some(ENOTDIR)
        {
            return Err("marks for events that the object does not have");
        }
        let content = group(CLASS_CONTENT, 0)?;
        let before = group(CLASS_PRE_CONTENT, 0)?;
        if mark(content, ADD, FAN_PRE_ACCESS, FILE) != Some(EINVAL)
            || mark(before, ADD, FAN_PRE_ACCESS, FILE) != Some(EOPNOTSUPP)
        {
            return Err("FAN_PRE_ACCESS is for FAN_CLASS_PRE_CONTENT and for few filesystems");
        }
        crate::handlers::__test_set_fsids(FAKE_TASK, 972, 972);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let user = group(REPORT_FID, 0)?;
        for kind in [ON_MOUNT, ON_FILESYSTEM] {
            if mark(user, ADD | kind, FAN_OPEN, DIR) != Some(EPERM) {
                return Err("a mark on more than an inode without CAP_SYS_ADMIN: want -EPERM");
            }
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_mark_flags);

/// What a group that reports ids is told: the directory with the name, the inode,
/// or both. Events about the same by the same process are one.
fn smoke_abi_fanotify_event_ids() -> TestResult {
    with_file(|| {
        let asked = FAN_CREATE | FAN_OPEN | FAN_CLOSE_WRITE | FAN_ONDIR | FAN_EVENT_ON_CHILD;
        let named = group(REPORT_FID | REPORT_DIR_FID | REPORT_NAME, 0)?;
        let all = group(REPORT_ALL_FIDS, 0)?;
        let inodes = group(REPORT_FID, 0)?;
        for group in [named, all, inodes] {
            done(mark(group, ADD, asked, DIR), "fanotify_mark failed")?;
        }
        create(NEW)?;
        let (dir, new) = (handle_of(DIR)?, handle_of(NEW)?);
        let (dir, new) = (&dir[..], &new[..]);
        let used = FAN_OPEN | FAN_CLOSE_WRITE;
        let own_pid = FAKE_TASK as i32;

        let told = events(named);
        let [made, opened] = &told[..] else {
            return Err("a file that is made and one that is used are two events");
        };
        if made.mask != FAN_CREATE || !has_ids(made, &[(DFID_NAME, dir, "n")]) {
            return Err("FAN_CREATE does not have the directory and the name");
        }
        let both = [(DFID_NAME, dir, "n"), (FID, new, "")];
        if opened.mask != used || !has_ids(opened, &both) || opened.pid != own_pid {
            return Err("FAN_OPEN does not have the directory, the name and the inode");
        }

        let told = events(all);
        let [event] = &told[..] else {
            return Err("with FAN_REPORT_TARGET_FID all of it is about the same");
        };
        if event.mask != FAN_CREATE | used || !has_ids(event, &both) {
            return Err("FAN_REPORT_TARGET_FID does not report what was made");
        }

        let told = events(inodes);
        let [made, opened] = &told[..] else {
            return Err("without names, too, they are two events");
        };
        if !has_ids(made, &[(FID, dir, "")]) || !has_ids(opened, &[(FID, new, "")]) {
            return Err("FAN_REPORT_FID does not report the inodes alone");
        }

        // A directory itself has the name ".".
        touch(DIR, O_DIRECTORY)?;
        let told = events(named);
        let [event] = &told[..] else {
            return Err("the open of the marked directory is one event");
        };
        if event.mask != FAN_OPEN | FAN_ONDIR || !has_ids(event, &[(DFID_NAME, dir, ".")]) {
            return Err("the event of a directory does not report it as one");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_event_ids);

/// `FAN_RENAME` is one event with both places, of which a mark on one of the
/// directories reports its own.
fn smoke_abi_fanotify_rename() -> TestResult {
    const FROM: &CStr = c"/abi-fanotify/from";
    const TO: &CStr = c"/abi-fanotify/to";
    const OLD: &CStr = c"/abi-fanotify/from/x";
    const MOVED: &CStr = c"/abi-fanotify/to/y";
    with_file(|| {
        for dir in [FROM, TO] {
            done(call_mkdir(at(dir), 0o755), "mkdir failed")?;
        }
        create(OLD)?;
        let make = |marks: &[(u64, &CStr)]| -> Result<u64, &'static str> {
            let group = group(REPORT_ALL_FIDS, 0)?;
            for &(kind, path) in marks {
                done(
                    mark(group, ADD | kind, FAN_RENAME, path),
                    "fanotify_mark failed",
                )?;
            }
            Ok(group)
        };
        let (source, target) = (make(&[(0, FROM)])?, make(&[(0, TO)])?);
        let both = [make(&[(0, FROM), (0, TO)])?, make(&[(ON_FILESYSTEM, DIR)])?];
        let (from, to, moved) = (handle_of(FROM)?, handle_of(TO)?, handle_of(OLD)?);
        done(call_rename(at(OLD), at(MOVED)), "rename failed")?;
        let old = (OLD_DFID_NAME, &from[..], "x");
        let new = (NEW_DFID_NAME, &to[..], "y");
        let what = (FID, &moved[..], "");
        let is_told = |group: u64, ids: &[(u8, &[u8], &str)]| {
            let told = events(group);
            matches!(&told[..], [event] if event.mask == FAN_RENAME && has_ids(event, ids))
        };
        if !both.iter().all(|&group| is_told(group, &[old, new, what])) {
            return Err("FAN_RENAME does not have both places");
        }
        if !is_told(source, &[old, what]) || !is_told(target, &[new, what]) {
            return Err("a directory was told of the other place of a rename");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_rename);

/// A mark on a mount is told of what is done through it, and one on a filesystem of
/// what is done through any mount. What is done by an event's own descriptor is
/// told to nobody (`FMODE_NONOTIFY`).
fn smoke_abi_fanotify_mounts_and_filesystems() -> TestResult {
    const OTHER: &CStr = c"/abi-fanotify/o";
    const BY_OTHER: &CStr = c"/abi-fanotify/o/f";
    with_file(|| {
        done(call_mkdir(at(OTHER), 0o755), "mkdir failed")?;
        mount(DIR, OTHER, c"none", MS_BIND)?;
        write_byte(FILE)?;
        let asked = FAN_OPEN | FAN_ACCESS;
        let (of_mount, of_filesystem) = (group(0, 0)?, group(0, 0)?);
        done(
            mark(of_mount, ADD | ON_MOUNT, asked, FILE),
            "marking a mount failed",
        )?;
        done(
            mark(of_filesystem, ADD | ON_FILESYSTEM, asked, FILE),
            "marking a filesystem failed",
        )?;
        touch(FILE, 0)?;
        if masks(of_mount) != [FAN_OPEN] || masks(of_filesystem) != [FAN_OPEN] {
            return Err("a mount and its filesystem were not told of an open");
        }
        touch(BY_OTHER, 0)?;
        if !masks(of_mount).is_empty() || masks(of_filesystem) != [FAN_OPEN] {
            return Err("an open by another mount is the filesystem's alone");
        }
        touch(FILE, 0)?;
        let told = events(of_mount);
        let [event] = &told[..] else {
            return Err("an open is one event");
        };
        let mut buf = [0u8; 8];
        if read(event.fd as u64, &mut buf) != Some(1) {
            return Err("an event's descriptor does not read its file");
        }
        close(event.fd as u64);
        if !masks(of_mount).is_empty() {
            return Err("what a group does by its events was told to it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fanotify",
    smoke_abi_fanotify_mounts_and_filesystems
);

/// What a mark ignores, until the file is changed or for good.
fn smoke_abi_fanotify_ignored_events() -> TestResult {
    with_file(|| {
        let group = group(0, 0)?;
        let asked = FAN_OPEN | FAN_MODIFY;
        done(mark(group, ADD, asked, FILE), "fanotify_mark failed")?;
        let ignored = mark(group, ADD | IGNORED_MASK, FAN_OPEN, FILE);
        done(ignored, "ignoring an event failed")?;
        touch(FILE, 0)?;
        if !masks(group).is_empty() {
            return Err("an ignored event was told of");
        }
        write_byte(FILE)?;
        touch(FILE, 0)?;
        if masks(group) != [FAN_MODIFY | FAN_OPEN] {
            return Err("a change does not end what is ignored");
        }
        let survives = ADD | IGNORED_MASK | IGNORED_SURV_MODIFY;
        done(
            mark(group, survives, FAN_OPEN, FILE),
            "ignoring an event failed",
        )?;
        write_byte(FILE)?;
        touch(FILE, 0)?;
        if masks(group) != [FAN_MODIFY] {
            return Err("FAN_MARK_IGNORED_SURV_MODIFY did not survive a change");
        }
        let removed = mark(group, REMOVE | IGNORED_MASK, FAN_OPEN, FILE);
        done(removed, "removing what is ignored failed")?;
        touch(FILE, 0)?;
        if masks(group) != [FAN_OPEN] {
            return Err("an event is still ignored");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_ignored_events);

/// `FAN_REPORT_PIDFD`, and what becomes of an event whose file cannot be opened:
/// the errno in the place of its descriptor, or of the read.
fn smoke_abi_fanotify_pidfd_and_errors() -> TestResult {
    with_file(|| {
        let group_of = |flags, file_flags, path| -> Result<u64, &'static str> {
            let group = group(flags, file_flags)?;
            let marked = mark(group, ADD, FAN_OPEN | FAN_ONDIR, path);
            done(marked, "fanotify_mark failed")?;
            Ok(group)
        };
        let with_pidfd = group_of(REPORT_PIDFD, 0, FILE)?;
        touch(FILE, 0)?;
        let told = events(with_pidfd);
        let [event] = &told[..] else {
            return Err("an open is one event");
        };
        let [(PIDFD, pidfd)] = &event.infos[..] else {
            return Err("FAN_REPORT_PIDFD adds one record");
        };
        let pidfd = word(pidfd, 0);
        let file = u32::try_from(pidfd).ok();
        let file = file.and_then(|pidfd| fd::lookup(FAKE_TASK, pidfd));
        let state = file.and_then(|file| crate::pidfd::state_of(&*file.ops));
        if state.is_none_or(|state| state.pid != FAKE_TASK) {
            return Err("the record does not have a pidfd of the process");
        }
        close(pidfd as u64);
        close(event.fd as u64);

        // Nobody opens a directory for writing.
        let plain = group_of(0, O_RDWR, DIR)?;
        let telling = group_of(REPORT_FD_ERROR, O_RDWR, DIR)?;
        touch(DIR, O_DIRECTORY)?;
        let mut buf = [0u8; 64];
        if read(plain, &mut buf) != Some(EISDIR) || read(plain, &mut buf) != Some(EAGAIN) {
            return Err("an event that cannot be opened fails the read, and is gone");
        }
        let told = events(telling);
        if !matches!(&told[..], [event] if i64::from(event.fd) == EISDIR) {
            return Err("FAN_REPORT_FD_ERROR does not report the error");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_pidfd_and_errors);

/// `FAN_FS_ERROR`: the first error of a filesystem until it is read, and how many
/// there were. One that is in no inode has a handle without one.
fn smoke_abi_fanotify_filesystem_errors() -> TestResult {
    use narf_filesystem::watch::{tell_error, FilesystemError};
    const CORRUPTED: i32 = 117;
    with_file(|| {
        let group = group(REPORT_FID, 0)?;
        done(
            mark(group, ADD | ON_FILESYSTEM, FAN_FS_ERROR, FILE),
            "fanotify_mark failed",
        )?;
        let mounts = registry().mount_views(MOUNT, None);
        let superblock = mounts.first().and_then(|mount| mount.superblock());
        let inodes = superblock.ok_or("no superblock")?.inode_identity();
        for (inodes, errno) in [(inodes, CORRUPTED), (inodes, 5), (inodes + 1, 5)] {
            tell_error(&FilesystemError {
                inodes,
                inode: None,
                errno,
            });
        }
        let told = events(group);
        let [event] = &told[..] else {
            return Err("the errors of one filesystem are one event");
        };
        let [(FID, id), (ERROR, error)] = &event.infos[..] else {
            return Err("FAN_FS_ERROR has an id and an error");
        };
        // `FILEID_INVALID`, without an inode.
        let no_inode = [0, 0xff].map(i32::to_ne_bytes).concat();
        if event.mask != FAN_FS_ERROR || event.fd != FAN_NOFD || fid(id).0 != no_inode {
            return Err("the event of an error names a file");
        }
        if (word(error, 0), word(error, 4)) != (CORRUPTED, 2) {
            return Err("want the first error and how many there were");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_filesystem_errors);

/// `FAN_REPORT_MNT`: the mounts that come to a mount namespace and leave it.
#[cfg(feature = "container")]
fn smoke_abi_fanotify_mounts_of_a_namespace() -> TestResult {
    const FAN_MNT_ATTACH: u64 = 0x0100_0000;
    const FAN_MNT_DETACH: u64 = 0x0200_0000;
    const MNT: u8 = 7;
    const NAMESPACE: &CStr = c"/proc/self/ns/mnt";
    const INNER: &CStr = c"/abi-fanotify/m";
    with_file(|| {
        done(call_mkdir(at(INNER), 0o755), "mkdir failed")?;
        crate::abi_fsnotify_ns_tests::enter_new_namespace()?;
        let group = group(REPORT_MNT, 0)?;
        let asked = FAN_MNT_ATTACH | FAN_MNT_DETACH;
        if mark(group, ADD | ON_MNTNS, asked, FILE) != Some(EINVAL)
            || mark(group, ADD, asked, NAMESPACE) != Some(EINVAL)
        {
            return Err("a mark on a mount namespace is on a file of one");
        }
        done(
            mark(group, ADD | ON_MNTNS, asked, NAMESPACE),
            "marking a mount namespace failed",
        )?;
        let is_told = |mask: u64, id: Option<u64>| {
            let told = events(group);
            let [event] = &told[..] else {
                return false;
            };
            let [(MNT, info)] = &event.infos[..] else {
                return false;
            };
            // After a padding of four bytes.
            let told_id = id.map(u64::to_ne_bytes);
            event.mask == mask && told_id.is_some_and(|id| info[4..] == id)
        };
        mount(c"none", INNER, c"tmpfs", 0)?;
        let id = crate::handlers::current_mount_id_at("/abi-fanotify/m");
        if !is_told(FAN_MNT_ATTACH, id) {
            return Err("a namespace was not told of a new mount");
        }
        done(
            call(Syscall::Umount2.raw(), a1(at(INNER), 0)),
            "umount failed",
        )?;
        if !is_told(FAN_MNT_DETACH, id) {
            return Err("a namespace was not told of an unmount");
        }
        crate::handlers::clear_current_mount_namespace_for_test();
        mount(c"none", INNER, c"tmpfs", 0)?;
        let told = events(group);
        let _ = call(Syscall::Umount2.raw(), a1(at(INNER), 0));
        if !told.is_empty() {
            return Err("a namespace was told of a mount in another one");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/fanotify",
    smoke_abi_fanotify_mounts_of_a_namespace
);

/// `fanotify_show_fdinfo`.
fn smoke_abi_fanotify_fdinfo() -> TestResult {
    with_file(|| {
        let group = group(REPORT_FID, O_RDWR)?;
        let survives = IGNORED_MASK | IGNORED_SURV_MODIFY;
        for (flags, mask) in [(0, FAN_DELETE_SELF), (survives, FAN_OPEN)] {
            done(
                mark(group, ADD | EVICTABLE | flags, mask, FILE),
                "fanotify_mark failed",
            )?;
        }
        done(
            mark(group, ADD | ON_FILESYSTEM, FAN_CREATE, DIR),
            "fanotify_mark failed",
        )?;
        let mut info = String::new();
        let file = fd::lookup(FAKE_TASK, group as u32).ok_or("no group")?;
        file.ops.show_fdinfo(&mut info);
        let lines: Vec<&str> = info.lines().collect();
        let [of_group, inode, filesystem] = lines[..] else {
            return Err("want a line for the group and one for each mark");
        };
        if of_group != "fanotify flags:202 event-flags:2" {
            return Err("the first line is not about the group");
        }
        let marked = " mflags:240 mask:400 ignored_mask:20 fhandle-bytes:";
        if !inode.starts_with("fanotify ino:") || !inode.contains(marked) {
            return Err("a line does not describe the mark on an inode");
        }
        if !filesystem.starts_with("fanotify sdev:")
            || !filesystem.ends_with(" mflags:0 mask:100 ignored_mask:0")
        {
            return Err("a line does not describe the mark on a filesystem");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_fdinfo);

/// What [`answer_permissions`] does with an event that somebody waits for.
#[derive(Clone, Copy)]
enum Reply {
    Say(u32),
    /// Close the group.
    Close,
}

struct Listener {
    group: u32,
    reply: Reply,
    /// The masks of the events.
    asked: Vec<u64>,
}

static LISTENER: narf_lib::sync::IrqSafeSpinLock<Option<Listener>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

const FAN_ALLOW: u32 = 1;
const FAN_DENY: u32 = 2;

/// Be the program that has the group of [`LISTENER`], while a call waits for it.
fn answer_permissions() {
    use crate::handlers::poll_blocking;
    if crate::handlers::current_task_id() != FAKE_TASK {
        return;
    }
    let listener = LISTENER.lock().take();
    let Some(mut listener) = listener else {
        return;
    };
    let mut buf = [0u8; 64];
    let read = fd::lookup(FAKE_TASK, listener.group).and_then(|group| {
        let read = poll_blocking(group.ops.read(0, &mut buf))?;
        Some((group, read.ok()?))
    });
    if let Some((group, len)) = read {
        for event in parse(&buf[..len]) {
            listener.asked.push(event.mask);
            let opened = fd::with_table(FAKE_TASK, |table| table.take(event.fd as u32));
            drop(opened);
            if let Reply::Say(answer) = listener.reply {
                let answer = [event.fd as u32, answer].map(u32::to_ne_bytes).concat();
                let _ = poll_blocking(group.ops.write(0, &answer));
            }
        }
        if matches!(listener.reply, Reply::Close) {
            drop(group);
            let closed = fd::with_table(FAKE_TASK, |table| table.take(listener.group));
            drop(closed);
        }
    }
    *LISTENER.lock() = Some(listener);
}

/// The result of `cause`, whose events `group` answers with `reply`, and the masks
/// of those.
fn answered(group: u64, reply: Reply, cause: impl FnOnce() -> Option<i64>) -> (i64, Vec<u64>) {
    *LISTENER.lock() = Some(Listener {
        group: group as u32,
        reply,
        asked: Vec::new(),
    });
    let result = cause().unwrap_or(0);
    let listener = LISTENER.lock().take();
    (
        result,
        listener.map_or(Vec::new(), |listener| listener.asked),
    )
}

/// `FAN_OPEN_PERM` and `FAN_ACCESS_PERM`: the call waits for the answer and fails
/// with it. The end of the group is a yes to everybody, and a kill ends the wait.
fn smoke_abi_fanotify_permission_events() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    const SIGKILL: u32 = 9;
    const EBUSY: i64 = 16;
    static ANSWERS: AtomicBool = AtomicBool::new(false);
    if !ANSWERS.swap(true, Ordering::AcqRel) {
        narf_scheduler::sleep_pumps::register(answer_permissions);
    }
    let result = with_file(|| {
        let asked = FAN_OPEN_PERM | FAN_ACCESS_PERM;
        let open = || call_open(at(FILE), 0);
        let early = open().filter(|&fd| fd >= 0).ok_or("open failed")? as u64;
        let content = group(CLASS_CONTENT, 0)?;
        done(mark(content, ADD, asked, FILE), "fanotify_mark failed")?;
        // `FMODE_NONOTIFY_PERM`: that is settled when a file is opened.
        let (result, events) =
            answered(content, Reply::Say(FAN_DENY), || read(early, &mut [0u8; 8]));
        if result != 0 || !events.is_empty() {
            return Err("a file that was open before the mark was asked about");
        }

        let (file, events) = answered(content, Reply::Say(FAN_ALLOW), open);
        if file < 0 || events != [FAN_OPEN_PERM] {
            return Err("an open that was allowed failed, or nobody was asked");
        }
        let (refused, events) = answered(content, Reply::Say(FAN_DENY), open);
        if refused != EPERM || events != [FAN_OPEN_PERM] {
            return Err("an open that was denied: want -EPERM");
        }
        let mut buf = [0u8; 8];
        let mut read_file = || read(file as u64, &mut buf);
        let (allowed, events) = answered(content, Reply::Say(FAN_ALLOW), &mut read_file);
        if allowed != 0 || events != [FAN_ACCESS_PERM] {
            return Err("a read that was allowed failed, or nobody was asked");
        }
        let (refused, _) = answered(content, Reply::Say(FAN_DENY), &mut read_file);
        if refused != EPERM {
            return Err("a read that was denied: want -EPERM");
        }

        // The wait of who is killed is over, and the event with it.
        let _ = crate::handlers::__test_queue_signal(FAKE_TASK, SIGKILL, 0, 0, 0);
        let killed = open();
        crate::handlers::__test_signal_reset();
        if killed != Some(EINTR) || read(content, &mut [0u8; 64]) != Some(EAGAIN) {
            return Err("a kill does not end the wait for an answer");
        }

        let (file, events) = answered(content, Reply::Close, open);
        if file < 0 || events != [FAN_OPEN_PERM] {
            return Err("the end of a group does not let go on who waited");
        }

        let before = group(CLASS_PRE_CONTENT, 0)?;
        done(mark(before, ADD, asked, FILE), "fanotify_mark failed")?;
        let busy = Reply::Say(FAN_DENY | ((EBUSY as u32) << 24));
        if answered(before, busy, open).0 != -EBUSY {
            return Err("FAN_DENY_ERRNO does not say the errno");
        }
        Ok(())
    });
    *LISTENER.lock() = None;
    result
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_permission_events);

/// `process_access_response`: which answers there are.
fn smoke_abi_fanotify_answers() -> TestResult {
    with_file(|| {
        const FAN_AUDIT: u32 = 0x10;
        const FAN_INFO: u32 = 0x20;
        let content = group(CLASS_CONTENT, 0)?;
        let answer = |fd: i32, response: u32, more: &[u8]| {
            let mut answer = [fd as u32, response].map(u32::to_ne_bytes).concat();
            answer.extend_from_slice(more);
            let args = a2(content, answer.as_ptr() as u64, answer.len() as u64);
            call(Syscall::Write.raw(), args)
        };
        let short = [0u8; 7];
        let args = a2(content, short.as_ptr() as u64, 7);
        if call(Syscall::Write.raw(), args) != Some(EINVAL) {
            return Err("a part of an answer: want -EINVAL");
        }
        let invalid = [
            (3, 0),
            (3, FAN_ALLOW | FAN_DENY),
            (3, FAN_ALLOW | FAN_AUDIT),
            // An errno is for groups that are asked before there is any content.
            (3, FAN_DENY | (16 << 24)),
            (-1, FAN_ALLOW),
        ];
        for (fd, response) in invalid {
            if answer(fd, response, &[]) != Some(EINVAL) {
                return Err("an answer that there is not: want -EINVAL");
            }
        }
        if answer(3, FAN_ALLOW, &[]) != Some(ENOENT) {
            return Err("an answer that nobody waits for: want -ENOENT");
        }
        // `struct fanotify_response_info_audit_rule`, without a descriptor: whether
        // there is such a record.
        let mut rule = [0u8; 16];
        rule[0] = 1;
        rule[2..4].copy_from_slice(&16u16.to_ne_bytes());
        if answer(FAN_NOFD, FAN_ALLOW | FAN_INFO, &rule) != Some(24) {
            return Err("the kernel does not know the record of an audit rule");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fanotify", smoke_abi_fanotify_answers);
