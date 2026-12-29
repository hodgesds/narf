// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What one user may have, whichever user namespace it is in: hard resource
//! limits, user namespaces, inotify instances and watches, fanotify groups and
//! marks, and events nobody reads.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::abi_test_support::*;

const FAN_MARK_ADD: u64 = 0x1;
const FAN_OPEN: u64 = 0x20;
const FAN_Q_OVERFLOW: u64 = 0x4000;
const FAN_UNLIMITED_MARKS: u64 = 0x20;
const FAN_REPORT_FID: u64 = 0x200;

/// Run `body` with a sysctl at `value`.
fn with_limit(
    limit: &AtomicU64,
    value: u64,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let restore = limit.swap(value, Ordering::Relaxed);
    let result = body();
    limit.store(restore, Ordering::Relaxed);
    result
}

/// Become a user who has nothing yet, without capabilities.
fn become_user(uid: u32) {
    crate::handlers::__test_set_fsids(FAKE_TASK, uid, uid);
    crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

// ── hard resource limits ────────────────────────────────────────────

#[cfg(feature = "container")]
const CLONE_NEWUSER: u64 = 0x1000_0000;

/// `do_prlimit` asks `capable(CAP_SYS_RESOURCE)` to raise a hard limit, which
/// the root of a user namespace does not have. It may lower one, and the host's
/// root may raise it.
#[cfg(feature = "container")]
fn smoke_abi_limits_user_ns_root_may_not_raise_a_hard_limit() -> TestResult {
    with_setup(|| {
        const RLIMIT_CORE: u64 = 4;
        let set = |max: u64| {
            let pair = [max, max];
            call(
                Syscall::Setrlimit.raw(),
                a1(RLIMIT_CORE, pair.as_ptr() as u64),
            )
        };
        let prlimit = |pid: u64, max: u64| {
            let pair = [max, max];
            call(
                Syscall::Prlimit64.raw(),
                a3(pid, RLIMIT_CORE, pair.as_ptr() as u64, 0),
            )
        };
        if set(100) != Some(0) || set(200) != Some(0) || prlimit(0, 300) != Some(0) {
            return Err("the host's root could not raise a hard limit");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        if set(400) != Some(EPERM) {
            return Err("setrlimit raised a hard limit in a user namespace");
        }
        if prlimit(0, 400) != Some(EPERM) || prlimit(FAKE_TASK, 400) != Some(EPERM) {
            return Err("prlimit64 raised a hard limit in a user namespace");
        }
        if set(250) != Some(0) || prlimit(0, 200) != Some(0) {
            return Err("lowering a hard limit needs no capability");
        }
        let mut now = [0u64; 2];
        let read = call(
            Syscall::Prlimit64.raw(),
            a3(0, RLIMIT_CORE, 0, now.as_mut_ptr() as u64),
        );
        if read != Some(0) || now != [200, 200] {
            return Err("the limit is not the one that was set last");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/limits",
    smoke_abi_limits_user_ns_root_may_not_raise_a_hard_limit
);

// ── user namespaces ─────────────────────────────────────────────────

/// `unshare(CLONE_NEWUSER)`, and the caller's ids mapped to themselves.
#[cfg(feature = "container")]
fn nest_user_ns(uid: u32) -> Result<(), &'static str> {
    if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
        return Err("unshare(CLONE_NEWUSER) failed");
    }
    let ns = crate::namespaces::current_user_ns(FAKE_TASK);
    let own = || {
        alloc::vec![crate::namespaces::IdMapEntry {
            inner_start: uid,
            outer_start: uid,
            count: 1,
        }]
    };
    ns.write_uid_map(own())
        .and_then(|()| ns.write_gid_map(own()))
        .map_err(|()| "mapping the caller's ids failed")
}

/// `create_user_ns`: a namespace of level 32 may have a child, which may have
/// none (-ENOSPC). They all count for the user who made them, until they go.
#[cfg(feature = "container")]
fn smoke_abi_limits_user_ns_depth() -> TestResult {
    use crate::ucounts::{Held, Ucounts};
    const UID: u32 = 61_100;
    let result = with_setup(|| {
        let user = Ucounts::of(0, UID, None);
        let count = || user.held(Held::UserNamespaces);
        become_user(UID);
        for _ in 0..33 {
            nest_user_ns(UID)?;
        }
        let level = || crate::namespaces::current_user_ns(FAKE_TASK).level();
        if level() != 33 || count() != 33 {
            return Err("33 namespaces, one in another, are not 33");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(ENOSPC) {
            return Err("a user namespace of level 33 got a child");
        }
        if level() != 33 || count() != 33 {
            return Err("a refused unshare(CLONE_NEWUSER) left something behind");
        }
        crate::namespaces::__test_reset_all();
        if count() != 0 {
            return Err("user namespaces that are gone still count");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_user_ns_depth);

/// `user.max_user_namespaces` is what a user may have at a time, here and in
/// all the namespaces it made, and `unshare` needs the caller's ids mapped.
#[cfg(feature = "container")]
fn smoke_abi_limits_max_user_namespaces() -> TestResult {
    use narf_filesystem::procfs::stubs::__test_swap_max_user_namespaces;
    const UID: u32 = 61_101;
    let result = with_setup(|| {
        become_user(UID);
        let restore = __test_swap_max_user_namespaces(2);
        let result = (|| {
            nest_user_ns(UID)?;
            nest_user_ns(UID)?;
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(ENOSPC) {
                return Err("a user made more namespaces than max_user_namespaces");
            }
            crate::namespaces::__test_reset_all();
            nest_user_ns(UID)
        })();
        __test_swap_max_user_namespaces(restore);
        result?;
        crate::namespaces::__test_reset_all();
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(EPERM) {
            return Err("a creator without a mapping in its own namespace: want -EPERM");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_max_user_namespaces);

// ── inotify ─────────────────────────────────────────────────────────

/// `fs.inotify.max_user_instances` (-EMFILE) and `max_user_watches` (-ENOSPC,
/// over all instances of the user). What is closed or removed is free again.
fn smoke_abi_limits_inotify_per_user() -> TestResult {
    use narf_filesystem::procfs::sys_fs::{INOTIFY_MAX_USER_INSTANCES, INOTIFY_MAX_USER_WATCHES};
    const IN_MODIFY: u64 = 0x2;
    const IN_OPEN: u64 = 0x20;
    let files: [(&str, &[u8]); 3] = [("a", b"a"), ("b", b"b"), ("c", b"c")];
    let result = with_memfs("/abi-inolim", "abi-inolim", &files, || {
        let init = || call(Syscall::InotifyInit1.raw(), a0(0));
        let watch = |fd: i64, path: &core::ffi::CStr, mask: u64| {
            call(
                Syscall::InotifyAddWatch.raw(),
                a2(fd as u64, path.as_ptr() as u64, mask),
            )
        };
        let (a, b, c) = (c"/abi-inolim/a", c"/abi-inolim/b", c"/abi-inolim/c");
        become_user(61_102);
        let mut fds = [-1; 2];
        with_limit(&INOTIFY_MAX_USER_INSTANCES, 2, || {
            for fd in &mut fds {
                *fd = init().filter(|&fd| fd >= 0).ok_or("inotify_init1 failed")?;
            }
            if init() != Some(EMFILE) {
                return Err("a third inotify instance of two: want -EMFILE");
            }
            close(fds[1]);
            fds[1] = init()
                .filter(|&fd| fd >= 0)
                .ok_or("a closed inotify instance still counted")?;
            Ok(())
        })?;
        with_limit(&INOTIFY_MAX_USER_WATCHES, 2, || {
            let first = watch(fds[0], a, IN_MODIFY);
            if first.is_none_or(|wd| wd < 1) || watch(fds[1], b, IN_MODIFY).is_none_or(|wd| wd < 1)
            {
                return Err("inotify_add_watch failed");
            }
            if watch(fds[0], c, IN_MODIFY) != Some(ENOSPC) {
                return Err("a third watch of two: want -ENOSPC");
            }
            if watch(fds[0], a, IN_OPEN) != first {
                return Err("changing a watch needs no room for another");
            }
            let removed = call(
                Syscall::InotifyRmWatch.raw(),
                a1(fds[0] as u64, first.unwrap_or(0) as u64),
            );
            if removed != Some(0) || watch(fds[0], c, IN_MODIFY).is_none_or(|wd| wd < 1) {
                return Err("a removed watch still counted");
            }
            close(fds[1]);
            if watch(fds[0], b, IN_MODIFY).is_none_or(|wd| wd < 1) {
                return Err("the watches of a closed instance still counted");
            }
            Ok(())
        })
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_inotify_per_user);

// ── epoll ───────────────────────────────────────────────────────────

/// `fs.epoll.max_user_watches`: -ENOSPC over all epolls of the user who made
/// them. What is removed or closed is free again.
fn smoke_abi_limits_epoll_watches_per_user() -> TestResult {
    use crate::ucounts::{Held, Ucounts};
    use narf_filesystem::procfs::sys_fs::EPOLL_MAX_USER_WATCHES;
    const UID: u32 = 61_104;
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    let result = with_setup(|| {
        become_user(UID);
        let open = |fd: Option<i64>| fd.filter(|&fd| fd >= 0).ok_or("no descriptor");
        let epoll = || open(call(Syscall::EpollCreate.raw(), a0(0)));
        let event = || open(call(Syscall::Eventfd.raw(), a1(0, 0)));
        // EPOLLIN and no data, whatever the layout of the architecture.
        let wanted = [1u32, 0, 0, 0];
        let ctl = |epoll: i64, op: u64, fd: i64| {
            call(
                Syscall::EpollCtl.raw(),
                a3(epoll as u64, op, fd as u64, wanted.as_ptr() as u64),
            )
        };
        let epolls = [epoll()?, epoll()?];
        let files = [event()?, event()?, event()?];
        with_limit(&EPOLL_MAX_USER_WATCHES, 2, || {
            if ctl(epolls[0], EPOLL_CTL_ADD, files[0]) != Some(0)
                || ctl(epolls[1], EPOLL_CTL_ADD, files[1]) != Some(0)
            {
                return Err("epoll_ctl(ADD) failed");
            }
            if ctl(epolls[0], EPOLL_CTL_ADD, files[2]) != Some(ENOSPC) {
                return Err("a third watch of two: want -ENOSPC");
            }
            if ctl(epolls[0], EPOLL_CTL_ADD, files[0]) != Some(EEXIST) {
                return Err("a file that is watched already: want -EEXIST");
            }
            if ctl(epolls[0], EPOLL_CTL_DEL, files[0]) != Some(0)
                || ctl(epolls[0], EPOLL_CTL_ADD, files[2]) != Some(0)
            {
                return Err("a removed watch still counted");
            }
            close(epolls[1]);
            if ctl(epolls[0], EPOLL_CTL_ADD, files[0]) != Some(0) {
                return Err("the watches of a closed epoll still counted");
            }
            close(files[2]);
            if ctl(epolls[0], EPOLL_CTL_ADD, files[1]) != Some(0) {
                return Err("the watch of a closed file still counted");
            }
            Ok(())
        })?;
        for fd in [epolls[0], files[0], files[1]] {
            close(fd);
        }
        if Ucounts::of(0, UID, None).held(Held::EpollWatches) != 0 {
            return Err("a watch counts after everything is closed");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi/limits",
    smoke_abi_limits_epoll_watches_per_user
);

/// The events that wait at the inotify instance `fd`, none of which has a name:
/// their watch descriptors and masks.
fn nameless_events(fd: i64) -> alloc::vec::Vec<(i64, u64)> {
    let mut events = [0u8; 16 * 8];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, events.as_mut_ptr() as u64, events.len() as u64),
    );
    let word = |event: &[u8], at: usize| {
        let mut word = [0u8; 4];
        word.copy_from_slice(&event[at..at + 4]);
        word
    };
    events[..read.unwrap_or(0).max(0) as usize]
        .chunks_exact(16)
        .map(|event| {
            let wd = i32::from_ne_bytes(word(event, 0));
            (i64::from(wd), u64::from(u32::from_ne_bytes(word(event, 4))))
        })
        .collect()
}

/// `fsnotify_inoderemove`: a watch goes with the last name of what it is on, not
/// with one name of several nor with a file at the same path of another mount.
/// `IN_ONESHOT` ends with its first event. The last event is `IN_IGNORED`.
fn smoke_abi_limits_inotify_watches_end() -> TestResult {
    use crate::ucounts::{Held, Ucounts};
    const UID: u32 = 61_104;
    const O_NONBLOCK: u64 = 0o4000;
    const IN_OPEN: u64 = 0x20;
    const IN_DELETE_SELF: u64 = 0x400;
    const IN_IGNORED: u64 = 0x8000;
    const IN_ONESHOT: u64 = 0x8000_0000;
    let files: [(&str, &[u8]); 2] = [("a", b"a"), ("b", b"b")];
    let result = with_memfs("/abi-inoend", "abi-inoend", &files, || {
        let (a, b) = (c"/abi-inoend/a", c"/abi-inoend/b");
        let (other, dir) = (c"/abi-inoend/other", c"/abi-inoend/dir");
        crate::handlers::__test_set_fsids(FAKE_TASK, UID, UID);
        let user = Ucounts::of(0, UID, None);
        let watches = || user.held(Held::InotifyWatches);
        let fd = call(Syscall::InotifyInit1.raw(), a0(O_NONBLOCK))
            .filter(|&fd| fd >= 0)
            .ok_or("inotify_init1 failed")?;
        let watch = |path: &core::ffi::CStr, mask: u64| {
            call(
                Syscall::InotifyAddWatch.raw(),
                a2(fd as u64, path.as_ptr() as u64, mask),
            )
            .filter(|&wd| wd >= 1)
            .ok_or("inotify_add_watch failed")
        };
        let unlink = |path: &core::ffi::CStr| call_unlink(path.as_ptr() as u64) == Some(0);

        let wd = watch(a, IN_DELETE_SELF)?;
        let auth = bootstrap_mount_authority();
        let above = MemFs::with_seeds("abi-inoend-above", &[("a", b"another")]);
        let mount = registry()
            .mount(&auth, "/abi-inoend", above)
            .map_err(|_| "mounting over the fixture failed")?;
        let unlinked = unlink(a);
        let _ = registry().unmount(&mount, "/abi-inoend");
        if !unlinked || watches() != 1 || !nameless_events(fd).is_empty() {
            return Err("a watch ended with a file of another mount");
        }
        if !unlink(a) || watches() != 0 {
            return Err("a watch of a file that is gone still counted");
        }
        if nameless_events(fd) != [(wd, IN_DELETE_SELF), (wd, IN_IGNORED)] {
            return Err("want IN_DELETE_SELF and IN_IGNORED for a file that is gone");
        }

        if call_link(b.as_ptr() as u64, other.as_ptr() as u64) != Some(0) {
            return Err("link failed");
        }
        let wd = watch(b, IN_DELETE_SELF)?;
        if !unlink(b) || watches() != 1 || !nameless_events(fd).is_empty() {
            return Err("a watch ended while its file has another name");
        }
        let removed = call(Syscall::InotifyRmWatch.raw(), a1(fd as u64, wd as u64));
        if removed != Some(0) || watches() != 0 {
            return Err("inotify_rm_watch failed");
        }
        if nameless_events(fd) != [(wd, IN_IGNORED)] {
            return Err("want IN_IGNORED for a watch that was removed");
        }

        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir failed");
        }
        let wd = watch(dir, IN_OPEN)?;
        if call_rmdir(dir.as_ptr() as u64) != Some(0)
            || watches() != 0
            || nameless_events(fd) != [(wd, IN_IGNORED)]
        {
            return Err("a watch of a directory that is gone did not end");
        }

        let wd = watch(other, IN_OPEN | IN_ONESHOT)?;
        for _ in 0..2 {
            let opened = call_open(other.as_ptr() as u64, 0).filter(|&fd| fd >= 0);
            close(opened.ok_or("open failed")?);
        }
        if watches() != 0 || nameless_events(fd) != [(wd, IN_OPEN), (wd, IN_IGNORED)] {
            return Err("IN_ONESHOT is one event and IN_IGNORED");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_inotify_watches_end);

// ── fanotify ────────────────────────────────────────────────────────

fn fan_init(flags: u64) -> Option<i64> {
    call(Syscall::FanotifyInit.raw(), a1(flags, 0))
}

fn fan_mark(group: i64, path: &core::ffi::CStr) -> Option<i64> {
    call(
        Syscall::FanotifyMark.raw(),
        a4(
            group as u64,
            FAN_MARK_ADD,
            FAN_OPEN,
            AT_FDCWD,
            path.as_ptr() as u64,
        ),
    )
}

/// `fs.fanotify.max_user_groups` (-EMFILE) and `max_user_marks` (-ENOSPC, over
/// all groups of the user), the latter not for `FAN_UNLIMITED_MARKS`.
fn smoke_abi_limits_fanotify_per_user() -> TestResult {
    use narf_filesystem::procfs::sys_fs::{FANOTIFY_MAX_USER_GROUPS, FANOTIFY_MAX_USER_MARKS};
    let files: [(&str, &[u8]); 2] = [("a", b"a"), ("b", b"b")];
    let result = with_memfs("/abi-fanlim", "abi-fanlim", &files, || {
        let (a, b) = (c"/abi-fanlim/a", c"/abi-fanlim/b");
        with_limit(&FANOTIFY_MAX_USER_MARKS, 0, || {
            let counted = fan_init(0).filter(|&fd| fd >= 0);
            let unlimited = fan_init(FAN_UNLIMITED_MARKS).filter(|&fd| fd >= 0);
            let (Some(counted), Some(unlimited)) = (counted, unlimited) else {
                return Err("fanotify_init failed");
            };
            if fan_mark(counted, a) != Some(ENOSPC) {
                return Err("a mark of none: want -ENOSPC");
            }
            if fan_mark(unlimited, a) != Some(0) || fan_mark(unlimited, b) != Some(0) {
                return Err("FAN_UNLIMITED_MARKS had a limit");
            }
            Ok(())
        })?;
        become_user(61_103);
        let mut group = -1;
        with_limit(&FANOTIFY_MAX_USER_GROUPS, 1, || {
            group = fan_init(FAN_REPORT_FID)
                .filter(|&fd| fd >= 0)
                .ok_or("fanotify_init failed")?;
            if fan_init(FAN_REPORT_FID) != Some(EMFILE) {
                return Err("a second fanotify group of one: want -EMFILE");
            }
            close(group);
            group = fan_init(FAN_REPORT_FID)
                .filter(|&fd| fd >= 0)
                .ok_or("a closed fanotify group still counted")?;
            Ok(())
        })?;
        with_limit(&FANOTIFY_MAX_USER_MARKS, 1, || {
            if fan_mark(group, a) != Some(0) || fan_mark(group, a) != Some(0) {
                return Err("fanotify_mark failed");
            }
            if fan_mark(group, b) != Some(ENOSPC) {
                return Err("a second mark of one: want -ENOSPC");
            }
            close(group);
            let group = fan_init(FAN_REPORT_FID)
                .filter(|&fd| fd >= 0)
                .ok_or("fanotify_init failed")?;
            if fan_mark(group, b) != Some(0) {
                return Err("the marks of a closed group still counted");
            }
            Ok(())
        })
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_fanotify_per_user);

/// `event_len` of the `struct fanotify_event_metadata` that `event` starts with.
fn event_len(event: &[u8]) -> u32 {
    let mut len = [0u8; 4];
    len.copy_from_slice(&event[..4]);
    u32::from_ne_bytes(len)
}

/// A mark goes with the file, which a group is told of if it asked.
fn smoke_abi_limits_fanotify_marks_end() -> TestResult {
    use crate::ucounts::{Held, Ucounts};
    const UID: u32 = 61_105;
    const FAN_DELETE_SELF: u64 = 0x400;
    let result = with_memfs("/abi-fanend", "abi-fanend", &[("f", b"x")], || {
        let path = c"/abi-fanend/f";
        crate::handlers::__test_set_fsids(FAKE_TASK, UID, UID);
        let user = Ucounts::of(0, UID, None);
        let marks = || user.held(Held::FanotifyMarks);
        let group = fan_init(FAN_REPORT_FID)
            .filter(|&fd| fd >= 0)
            .ok_or("fanotify_init failed")?;
        let marked = call(
            Syscall::FanotifyMark.raw(),
            a4(
                group as u64,
                FAN_MARK_ADD,
                FAN_DELETE_SELF,
                AT_FDCWD,
                path.as_ptr() as u64,
            ),
        );
        if marked != Some(0) || marks() != 1 {
            return Err("fanotify_mark failed");
        }
        if call_unlink(path.as_ptr() as u64) != Some(0) || marks() != 0 {
            return Err("a mark of a file that is gone still counted");
        }
        let mut event = [0u8; 128];
        let read = call(
            Syscall::Read.raw(),
            a2(group as u64, event.as_mut_ptr() as u64, event.len() as u64),
        );
        let len = i64::from(event_len(&event));
        if len < 24 || read != Some(len) || event[8..16] != FAN_DELETE_SELF.to_ne_bytes() {
            return Err("want one FAN_DELETE_SELF for a file that is gone");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_fanotify_marks_end);

/// A fanotify queue holds `fs.fanotify.max_queued_events`, and one event more
/// that says that others were lost (`FAN_Q_OVERFLOW`, of nobody and without a
/// descriptor). It goes on once that has been read.
fn smoke_abi_limits_fanotify_queue() -> TestResult {
    use narf_filesystem::procfs::sys_fs::FANOTIFY_MAX_QUEUED_EVENTS;
    let files: [(&str, &[u8]); 2] = [("f", b"x"), ("g", b"x")];
    with_memfs("/abi-fanq", "abi-fanq", &files, || {
        with_limit(&FANOTIFY_MAX_QUEUED_EVENTS, 2, || {
            let paths = [c"/abi-fanq/f", c"/abi-fanq/g"];
            let group = fan_init(FAN_REPORT_FID)
                .filter(|&fd| fd >= 0)
                .ok_or("fanotify_init failed")?;
            if paths.map(|path| fan_mark(group, path)) != [Some(0); 2] {
                return Err("fanotify_mark failed");
            }
            let open = |path: &core::ffi::CStr| {
                let fd = call_open(path.as_ptr() as u64, 0).filter(|&fd| fd >= 0);
                fd.map(close).ok_or("open failed")
            };
            // The opens of one file are a single event until the queue is full.
            for path in paths.into_iter().cycle().take(5) {
                open(path)?;
            }
            let mut events = [0u8; 256];
            let read = |events: &mut [u8]| {
                call(
                    Syscall::Read.raw(),
                    a2(
                        group as u64,
                        events.as_mut_ptr() as u64,
                        events.len() as u64,
                    ),
                )
            };
            let read_all = read(&mut events).unwrap_or(0);
            let first = event_len(&events) as usize;
            let second = event_len(&events[first..]) as usize;
            if first < 24 || second < 24 || read_all != (first + second + 24) as i64 {
                return Err("a full queue is two events and the one that says so");
            }
            let starts = [0, first, first + second];
            let field = |event: usize, at: usize| {
                let mut word = [0u8; 8];
                word.copy_from_slice(&events[starts[event] + at..][..8]);
                u64::from_ne_bytes(word)
            };
            if [0, 1, 2].map(|event| field(event, 8)) != [FAN_OPEN, FAN_OPEN, FAN_Q_OVERFLOW] {
                return Err("the last event of a full queue is not FAN_Q_OVERFLOW");
            }
            // `fd` is FAN_NOFD, `pid` 0.
            let mut nobody = [0u8; 8];
            nobody[..4].copy_from_slice(&(-1i32).to_ne_bytes());
            if field(2, 16) != u64::from_ne_bytes(nobody) {
                return Err("the overflow event names a file or a process");
            }
            open(paths[0])?;
            let mut event = [0u8; 64];
            if read(&mut event).is_none_or(|read| read < 24)
                || event[8..16] != FAN_OPEN.to_ne_bytes()
            {
                return Err("a queue that was read takes no more events");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi/limits", smoke_abi_limits_fanotify_queue);
