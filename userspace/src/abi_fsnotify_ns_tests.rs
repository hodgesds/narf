// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — an inotify watch and a fanotify mark tell of
//! what is done at their path to the object that they were made on
//! (`inode->i_fsnotify_marks`), by any mount and in any mount namespace, and of
//! nothing on another filesystem, or on another mount that shows another file at
//! that path. What a rename tells of, and which processes and threads a fanotify
//! event names.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use crate::abi_test_support::*;

const O_WRONLY: u64 = 0o1;
const O_CREAT: u64 = 0o100;
const CLONE_NEWNS: u64 = 0x0002_0000;
const MS_BIND: u64 = 1 << 12;
const IN_NONBLOCK: u64 = 0o4000;
const IN_MODIFY: u32 = 0x2;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_OPEN: u32 = 0x20;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_MOVE_SELF: u32 = 0x800;
const IN_ISDIR: u32 = 0x4000_0000;
/// What [`create`] does to the directory.
const CREATED: u32 = IN_CREATE | IN_CLOSE_WRITE;
const FAN_NONBLOCK: u64 = 0x2;
const FAN_REPORT_TID: u64 = 0x100;
const FAN_REPORT_FID: u64 = 0x200;
const FAN_MARK_ADD: u64 = 0x1;
const FAN_OPEN: u64 = 0x20;

const MOUNT: &str = "/abi-fsnotify";
const DIR: &CStr = c"/abi-fsnotify";
const FILE: &CStr = c"/abi-fsnotify/f";
const SEEDS: &[(&str, &[u8])] = &[("f", b"x")];

pub(crate) fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}

/// Open and close `path`.
pub(crate) fn touch(path: &CStr, flags: u64) -> Result<(), &'static str> {
    match call_open(at(path), flags) {
        Some(fd) if fd >= 0 => {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            Ok(())
        }
        _ => Err("open failed"),
    }
}

pub(crate) fn create(path: &CStr) -> Result<(), &'static str> {
    touch(path, O_CREAT | O_WRONLY)
}

pub(crate) fn mount(
    source: &CStr,
    target: &CStr,
    fs_type: &CStr,
    flags: u64,
) -> Result<(), &'static str> {
    let args = a4(at(source), at(target), at(fs_type), flags, 0);
    if call(Syscall::Mount.raw(), args) != Some(0) {
        return Err("mount failed");
    }
    Ok(())
}

/// Give the task a copy of its mount namespace.
pub(crate) fn enter_new_namespace() -> Result<(), &'static str> {
    if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
        return Err("unshare(CLONE_NEWNS) failed");
    }
    Ok(())
}

/// An inotify instance of its own that watches the directory `path`.
fn watch(path: &CStr) -> Result<u64, &'static str> {
    watch_for(path, CREATED)
}

/// An inotify instance of its own that watches `path` for the events in `mask`.
pub(crate) fn watch_for(path: &CStr, mask: u32) -> Result<u64, &'static str> {
    let instance = match call(Syscall::InotifyInit1.raw(), a0(IN_NONBLOCK)) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("inotify_init1 failed"),
    };
    let args = a2(instance, at(path), u64::from(mask));
    match call(Syscall::InotifyAddWatch.raw(), args) {
        Some(wd) if wd >= 0 => Ok(instance),
        _ => Err("inotify_add_watch failed"),
    }
}

/// Take everything `instance` has to tell: the events and the name of each.
pub(crate) fn told(instance: u64) -> Vec<(u32, String)> {
    let mut events = Vec::new();
    let mut buf = [0u8; 512];
    let args = a2(instance, buf.as_mut_ptr() as u64, buf.len() as u64);
    while let Some(read @ 1..) = call(Syscall::Read.raw(), args) {
        let mut rest = &buf[..read as usize];
        while let Some((head, tail)) = rest.split_at_checked(16) {
            let word = |at: usize| {
                u32::from_ne_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
            };
            let Some((name, next)) = tail.split_at_checked(word(12) as usize) else {
                break;
            };
            let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
            events.push((word(4), String::from_utf8_lossy(name).into_owned()));
            rest = next;
        }
    }
    events
}

/// Whether `instance` was told of the creation of `name` and of nothing else.
fn told_of(instance: u64, name: &str) -> bool {
    let events = told(instance);
    events.iter().all(|(_, of)| of == name)
        && events.iter().fold(0u32, |seen, (mask, _)| seen | mask) == CREATED
}

/// A watch follows its directory into the copies of the mount namespace, and
/// not to what is mounted over it in one of them.
fn smoke_abi_fsnotify_watch_across_mount_namespaces() -> TestResult {
    with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        let outside = watch(DIR)?;
        create(c"/abi-fsnotify/first")?;
        if !told_of(outside, "first") {
            return Err("a watch was not told of a file created in its own namespace");
        }
        enter_new_namespace()?;
        create(c"/abi-fsnotify/second")?;
        if !told_of(outside, "second") {
            return Err("a watch was not told of a file created in a copied namespace");
        }
        mount(c"none", DIR, c"tmpfs", 0)?;
        let inside = watch(DIR)?;
        create(c"/abi-fsnotify/third")?;
        if !told_of(inside, "third") {
            return Err("a watch was not told of a file created on its own mount");
        }
        if !told(outside).is_empty() {
            return Err("a watch was told of a file on another filesystem at its path");
        }
        crate::handlers::clear_current_mount_namespace_for_test();
        create(c"/abi-fsnotify/fourth")?;
        if !told_of(outside, "fourth") {
            return Err("a watch no longer reports its directory");
        }
        if told(inside).iter().any(|(_, of)| of == "fourth") {
            return Err("a watch was told of a file in another namespace at its path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_watch_across_mount_namespaces
);

/// Two mounts of one filesystem at one path: the watch is told by which
/// directory the second one shows.
fn smoke_abi_fsnotify_watch_across_binds() -> TestResult {
    const WATCHED: &CStr = c"/abi-fsnotify/a";
    const OTHER: &CStr = c"/abi-fsnotify/b";
    with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        if call_mkdir(at(WATCHED), 0o755) != Some(0) || call_mkdir(at(OTHER), 0o755) != Some(0) {
            return Err("mkdir failed");
        }
        let instance = watch(WATCHED)?;
        // The binds go with the namespace.
        enter_new_namespace()?;
        mount(WATCHED, WATCHED, c"none", MS_BIND)?;
        create(c"/abi-fsnotify/a/same")?;
        if !told_of(instance, "same") {
            return Err("a watch was not told of its directory by a bind mount of it");
        }
        mount(OTHER, WATCHED, c"none", MS_BIND)?;
        create(c"/abi-fsnotify/a/other")?;
        if !told(instance).is_empty() {
            return Err("a watch was told of another directory bound to its path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_watch_across_binds
);

/// A fanotify group with a mark for opens of `path`, which hands out no
/// descriptors, so that anyone may have it.
fn mark(path: &CStr) -> Result<u64, &'static str> {
    mark_in_group(path, 0)
}

/// [`mark`] in a group made with `flags` too.
fn mark_in_group(path: &CStr, flags: u64) -> Result<u64, &'static str> {
    let flags = flags | FAN_REPORT_FID | FAN_NONBLOCK;
    let group = match call(Syscall::FanotifyInit.raw(), a1(flags, 0)) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("fanotify_init failed"),
    };
    let args = a4(group, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, at(path));
    if call(Syscall::FanotifyMark.raw(), args) != Some(0) {
        return Err("fanotify_mark failed");
    }
    Ok(group)
}

/// The process, or the thread, of the next open that `group` was told of.
fn opener(group: u64) -> Option<i32> {
    let mut event = [0u8; 64];
    let args = a2(group, event.as_mut_ptr() as u64, event.len() as u64);
    if call(Syscall::Read.raw(), args).is_none_or(|read| read < 24) {
        return None;
    }
    // `struct fanotify_event_metadata`: the mask at 8, the pid at 20.
    let mask = u64::from_ne_bytes(event[8..16].try_into().unwrap());
    let pid = i32::from_ne_bytes(event[20..24].try_into().unwrap());
    (mask == FAN_OPEN).then_some(pid)
}

/// A mark follows its file as a watch does, whichever root the caller named it
/// from.
fn smoke_abi_fsnotify_mark_is_on_the_file() -> TestResult {
    with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        let outside = mark(FILE)?;
        crate::handlers::install_root_dir(FAKE_TASK, MOUNT);
        let chrooted = mark(c"/f");
        let opened = touch(c"/f", 0);
        crate::handlers::__test_root_dir_reset();
        let chrooted = chrooted?;
        opened?;
        if opener(outside).is_none() || opener(chrooted).is_none() {
            return Err("a mark was not told of an open in a changed root");
        }
        enter_new_namespace()?;
        touch(FILE, 0)?;
        if opener(outside).is_none() || opener(chrooted).is_none() {
            return Err("a mark was not told of an open in a copied namespace");
        }
        mount(c"none", DIR, c"tmpfs", 0)?;
        create(FILE)?;
        touch(FILE, 0)?;
        if opener(outside).is_some() || opener(chrooted).is_some() {
            return Err("a mark was told of another file at its path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_mark_is_on_the_file
);

/// A mount of a file shows the inode that was mounted, whatever is below it.
fn smoke_abi_fsnotify_file_binds() -> TestResult {
    const OTHER: &CStr = c"/abi-fsnotify/g";
    with_memfs(MOUNT, "abi-fsnotify", &[("f", b"x"), ("g", b"y")], || {
        let instance = watch_for(FILE, IN_CLOSE_WRITE)?;
        let group = mark(FILE)?;
        let parent = watch_for(DIR, IN_CLOSE_WRITE)?;
        let closed = |instance| told(instance) == [(IN_CLOSE_WRITE, String::new())];
        // The binds go with the namespace.
        enter_new_namespace()?;
        mount(FILE, FILE, c"none", MS_BIND)?;
        touch(FILE, O_WRONLY)?;
        if !closed(instance) || opener(group).is_none() {
            return Err("a file was used by a bind mount of it, and its watch was not told");
        }
        if told(parent) != [(IN_CLOSE_WRITE, String::from("f"))] {
            return Err("a watch on the directory of a file bound to itself was not told");
        }
        let (inside, marked_inside) = (watch_for(FILE, IN_CLOSE_WRITE)?, mark(FILE)?);
        mount(OTHER, FILE, c"none", MS_BIND)?;
        touch(FILE, O_WRONLY)?;
        if !told(instance).is_empty()
            || !told(inside).is_empty()
            || opener(group).is_some()
            || opener(marked_inside).is_some()
        {
            return Err("a watch was told of another file that is mounted on its path");
        }
        if told(parent).iter().any(|(_, of)| of == "f") {
            return Err("a watch took what is mounted on a file of its directory for that file");
        }
        crate::handlers::clear_current_mount_namespace_for_test();
        touch(FILE, O_WRONLY)?;
        if !closed(inside) || opener(marked_inside).is_none() {
            return Err("a watch made by a bind mount of a file was not told of the file");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/fsnotify", smoke_abi_fsnotify_file_binds);

/// The mask and the cookie of the next event of `instance`.
fn next_of(instance: u64) -> Option<(u32, u32)> {
    let mut event = [0u8; 32];
    let args = a2(instance, event.as_mut_ptr() as u64, event.len() as u64);
    if call(Syscall::Read.raw(), args).is_none_or(|read| read < 16) {
        return None;
    }
    let word = |at: usize| u32::from_ne_bytes(event[at..at + 4].try_into().unwrap());
    Some((word(4), word(8)))
}

/// `fsnotify_move`: a rename from one directory to another tells both, with one
/// cookie, and what was moved.
fn smoke_abi_fsnotify_rename_between_directories() -> TestResult {
    const FROM: &CStr = c"/abi-fsnotify/from";
    const TO: &CStr = c"/abi-fsnotify/to";
    const OLD: &CStr = c"/abi-fsnotify/from/x";
    const NEW: &CStr = c"/abi-fsnotify/to/y";
    with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        for dir in [FROM, TO, OLD] {
            if call_mkdir(at(dir), 0o755) != Some(0) {
                return Err("mkdir failed");
            }
        }
        let moves = IN_MOVED_FROM | IN_MOVED_TO;
        let (from, to) = (watch_for(FROM, moves)?, watch_for(TO, moves)?);
        let moved = watch_for(OLD, moves | IN_MOVE_SELF | IN_OPEN)?;
        touch(OLD, 0)?;
        if told(moved) != [(IN_OPEN | IN_ISDIR, String::new())] {
            return Err("the open of a directory is not told of as one");
        }
        if call_rename(at(OLD), at(NEW)) != Some(0) {
            return Err("rename failed");
        }
        let (left, entered) = (next_of(from), next_of(to));
        let (left, entered) = left.zip(entered).ok_or("a directory was not told")?;
        if left.0 != IN_MOVED_FROM | IN_ISDIR || entered.0 != IN_MOVED_TO | IN_ISDIR {
            return Err("a directory was told of another event than the move");
        }
        if left.1 == 0 || left.1 != entered.1 {
            return Err("the two halves of a move do not share a cookie");
        }
        if told(moved) != [(IN_MOVE_SELF, String::new())] {
            return Err("what was moved is not told of its move alone");
        }
        if !told(from).is_empty() || !told(to).is_empty() {
            return Err("a directory was told of a move twice");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_rename_between_directories
);

/// A change that the kernel makes (`kernfs_notify`) is told of by the inode it
/// makes it to, on the filesystem it makes it on.
fn smoke_abi_fsnotify_kernel_change_is_of_one_filesystem() -> TestResult {
    fn ino_of(path: &CStr) -> Option<u64> {
        let mut stat = [0u8; STAT_SIZE];
        let found = call_stat(at(path), stat.as_mut_ptr() as u64) == Some(0);
        found.then(|| u64::from_ne_bytes(stat[8..16].try_into().unwrap()))
    }
    with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        let instance = watch_for(FILE, IN_MODIFY)?;
        let mounts = registry().mount_views(MOUNT, None);
        let superblock = mounts.first().and_then(|mount| mount.superblock());
        let superblock = superblock.ok_or("the mount has no superblock")?;
        let inodes = superblock.inode_identity();
        let (dir, ino) = (ino_of(DIR), ino_of(FILE));
        let (dir, ino) = dir.zip(ino).ok_or("stat failed")?;
        let changed = |inodes, ino| {
            crate::notify_modify_inode(&narf_filesystem::ModifiedFile {
                inodes,
                dir,
                ino,
                name: "f",
            });
            told(instance)
        };
        if !changed(inodes + 1, ino).is_empty() || !changed(inodes, ino + 1).is_empty() {
            return Err("a watch was told of a change to another file");
        }
        if changed(inodes, ino) != [(IN_MODIFY, String::new())] {
            return Err("a watch was not told of a change that the kernel made");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_kernel_change_is_of_one_filesystem
);

/// Each way of changing what is in a file is told of as a write(2) is.
fn smoke_abi_fsnotify_every_change_is_a_modify() -> TestResult {
    const SOURCE: &CStr = c"/abi-fsnotify/src";
    with_memfs(MOUNT, "abi-fsnotify", &[("f", b"x"), ("src", b"y")], || {
        let instance = watch_for(FILE, IN_MODIFY)?;
        let open = |path, flags| match call_open(at(path), flags) {
            Some(fd) if fd >= 0 => Ok(fd as u64),
            _ => Err("open failed"),
        };
        let (from, to) = (open(SOURCE, 0)?, open(FILE, O_WRONLY)?);
        let changes = [
            (Syscall::Sendfile, [to, from, 0, 1, 0]),
            (Syscall::CopyFileRange, [from, 0, to, 0, 1]),
            (Syscall::Fallocate, [to, 0, 0, 64, 0]),
        ];
        for (change, [first, second, third, fourth, fifth]) in changes {
            // What the one before read is read again.
            let _ = call(Syscall::Lseek.raw(), a2(from, 0, 0));
            let args = a4(first, second, third, fourth, fifth);
            if call(change.raw(), args).is_none_or(|result| result < 0) {
                return Err("a change to the file failed");
            }
            if told(instance) != [(IN_MODIFY, String::new())] {
                return Err("a change to the file was not told of");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_every_change_is_a_modify
);

/// An event names the process that caused it, or with `FAN_REPORT_TID` the
/// thread. A group that was made without CAP_SYS_ADMIN learns that of its reader
/// alone.
fn smoke_abi_fsnotify_event_names_the_process() -> TestResult {
    const OTHER_TASK: u64 = 0x7300_0010;
    const OTHER_PROCESS: u64 = 0x7300_1010;
    const SIBLING: u64 = 0x7300_0011;
    const SIBLING_TID: u64 = 0x7300_1011;
    let result = with_memfs(MOUNT, "abi-fsnotify", SEEDS, || {
        let admin = mark(FILE)?;
        let threads = mark_in_group(FILE, FAN_REPORT_TID)?;
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let user = mark(FILE)?;
        touch(FILE, 0)?;
        let reader = Some(FAKE_TASK as i32);
        if [admin, user, threads].map(opener) != [reader; 3] {
            return Err("an event does not name the reader's own process");
        }

        crate::handlers::__test_register_thread(SIBLING_TID, SIBLING, FAKE_TASK);
        set_task(SIBLING);
        let opened = touch(FILE, 0);
        set_task(FAKE_TASK);
        crate::fd::detach(SIBLING);
        crate::handlers::__test_forget_thread(SIBLING);
        opened?;
        if [admin, user].map(opener) != [reader; 2] {
            return Err("an event of a second thread does not name the process");
        }
        if opener(threads) != Some(SIBLING_TID as i32) {
            return Err("an event does not name the thread to who asked for it");
        }

        crate::task::release_task(OTHER_TASK);
        let _ = crate::task::Task::new_registered(OTHER_TASK, OTHER_PROCESS);
        crate::handlers::register_task_to_pid(OTHER_TASK, OTHER_PROCESS);
        crate::handlers::register_pid_task_mapping(OTHER_PROCESS, OTHER_TASK);
        set_task(OTHER_TASK);
        let opened = touch(FILE, 0);
        set_task(FAKE_TASK);
        crate::task::release_task(OTHER_TASK);
        crate::handlers::__test_forget_task_pid(OTHER_TASK);
        opened?;
        if opener(admin) != Some(OTHER_PROCESS as i32) {
            return Err("an event does not name another process to an administrator");
        }
        if opener(user) != Some(0) {
            return Err("an event names another process to an unprivileged group");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!(
    "syscall_abi/fsnotify",
    smoke_abi_fsnotify_event_names_the_process
);
