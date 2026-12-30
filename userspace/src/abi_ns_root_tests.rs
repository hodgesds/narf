// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the root of a mount namespace: where
//! `pivot_root` and `mount --move` put it, that no `..` leads out of it, that
//! `setns` leads to it, and that only who has it as root makes user namespaces.

use core::ffi::CStr;

use crate::abi_test_support::*;

const CLONE_NEWNS: u64 = 0x0002_0000;
#[cfg(feature = "container")]
const CLONE_NEWUSER: u64 = 0x1000_0000;
const MS_MOVE: u64 = 1 << 13;
const MS_REC: u64 = 1 << 14;
const MS_PRIVATE: u64 = 1 << 18;
const MNT_DETACH: u64 = 2;
const NEW: &CStr = c"/abi-ns-root";

fn check(ok: bool, failure: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(failure)
    }
}

fn path_call(nr: Syscall, path: &CStr) -> Option<i64> {
    call(nr.raw(), a0(path.as_ptr() as u64))
}

fn mkdir(path: &CStr) -> bool {
    call_mkdir(path.as_ptr() as u64, 0o755) == Some(0)
}

fn mount(source: &CStr, target: &CStr, fs_type: &CStr, flags: u64) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            source.as_ptr() as u64,
            target.as_ptr() as u64,
            fs_type.as_ptr() as u64,
            flags,
            0,
        ),
    )
}

fn stat(path: &CStr) -> Option<i64> {
    let mut sb = [0u8; STAT_SIZE];
    call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64)
}

/// `openat(dirfd, path, O_RDONLY)`.
fn openat(dirfd: u64, path: &CStr) -> Option<i64> {
    call(Syscall::Openat.raw(), a3(dirfd, path.as_ptr() as u64, 0, 0))
}

fn open_dir(dirfd: u64, path: &CStr) -> Result<u64, &'static str> {
    (openat(dirfd, path).filter(|fd| *fd >= 0))
        .map(|fd| fd as u64)
        .ok_or("could not open a directory")
}

/// In a mount namespace of its own, a tmpfs with the directories `old`, `sub`
/// and `mark`, for a new root.
fn new_root() -> Result<(), &'static str> {
    root_mount_points(&["/abi-ns-root"]);
    crate::handlers::__test_cwd_reset();
    check(
        call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) == Some(0)
            && mount(c"none", c"/", c"", MS_PRIVATE | MS_REC) == Some(0)
            && mount(c"none", NEW, c"tmpfs", 0) == Some(0)
            && mkdir(c"/abi-ns-root/old")
            && mkdir(c"/abi-ns-root/sub")
            && mkdir(c"/abi-ns-root/mark"),
        "could not make a new root",
    )
}

/// [`new_root`] that `pivot_root` made the root, with the old one unmounted.
fn pivot() -> Result<(), &'static str> {
    new_root()?;
    check(
        call(
            Syscall::PivotRoot.raw(),
            a1(NEW.as_ptr() as u64, c"/abi-ns-root/old".as_ptr() as u64),
        ) == Some(0)
            && path_call(Syscall::Chdir, c"/") == Some(0)
            && call(
                Syscall::Umount2.raw(),
                a1(c"/old".as_ptr() as u64, MNT_DETACH),
            ) == Some(0),
        "could not pivot into the new root",
    )
}

/// A task whose root is `/sub` of the root of its mount namespace, with a working
/// directory and a descriptor from before: neither leads further up than to the
/// root of the namespace, whichever way the walk goes.
fn the_namespace_ends_at_its_root() -> Result<(), &'static str> {
    let fd = open_dir(AT_FDCWD, c"/")?;
    check(
        path_call(Syscall::Chroot, c"/sub") == Some(0),
        "chroot failed",
    )?;
    let at_root = || stat(c"mark") == Some(0) && stat(c"abi-ns-root") == Some(ENOENT);
    check(
        at_root(),
        "the working directory did not stay with a chroot",
    )?;
    check(
        stat(c"../mark") == Some(0)
            && stat(c"../../../mark") == Some(0)
            && stat(c"../../abi-ns-root") == Some(ENOENT),
        "a .. from the working directory led out of the mount namespace",
    )?;
    // Linux v7.3 fs/namei.c::follow_dotdot checks the task's root
    // at each step. Entering sub reaches that root even though the
    // walk began at a working directory outside it.
    check(
        stat(c"sub/../../../mark") == Some(ENOENT),
        "a .. climbed past the task root after entering it from cwd",
    )?;
    for up in [c"..", c"../..", c"../../../.."] {
        check(
            path_call(Syscall::Chdir, up) == Some(0) && at_root(),
            "a chdir to .. led out of the mount namespace",
        )?;
        let above = open_dir(fd, up)?;
        check(
            open_dir(above, c"mark").is_ok() && openat(above, c"abi-ns-root") == Some(ENOENT),
            "a .. from a descriptor led out of the mount namespace",
        )?;
    }
    check(
        path_call(Syscall::Chdir, c"/") == Some(0)
            && call(Syscall::Fchdir.raw(), a0(fd)) == Some(0)
            && at_root(),
        "fchdir did not lead to a directory outside the root of the task",
    )?;
    // The root of the task is one bound more, for a walk that starts below.
    check(
        path_call(Syscall::Chdir, c"/") == Some(0)
            && stat(c"../mark") == Some(ENOENT)
            && stat(c"/../mark") == Some(ENOENT),
        "a .. led out of the root of the task",
    )
}

fn smoke_abi_ns_root_dotdot_after_pivot_root() -> TestResult {
    with_setup(|| {
        pivot()?;
        the_namespace_ends_at_its_root()
    })
}
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_dotdot_after_pivot_root
);

/// The way without `pivot_root`: a mount moved over `/`, and a chroot into it.
fn smoke_abi_ns_root_dotdot_after_a_move_to_the_root() -> TestResult {
    with_setup(|| {
        new_root()?;
        check(
            path_call(Syscall::Chdir, NEW) == Some(0)
                && mount(c".", c"/", c"", MS_MOVE) == Some(0)
                && path_call(Syscall::Chroot, c".") == Some(0)
                && path_call(Syscall::Chdir, c"/") == Some(0),
            "could not move the new root over the old one",
        )?;
        the_namespace_ends_at_its_root()
    })
}
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_dotdot_after_a_move_to_the_root
);

/// Who still stands in a root that a second pivot left gets no further up than to
/// that one, also when the mount of its own root is gone.
fn smoke_abi_ns_root_dotdot_in_a_root_that_was_left() -> TestResult {
    with_setup(|| {
        pivot()?;
        let fd = open_dir(AT_FDCWD, c"/mark")?;
        let detach = |path: &CStr| {
            call(Syscall::Umount2.raw(), a1(path.as_ptr() as u64, MNT_DETACH)) == Some(0)
        };
        check(
            path_call(Syscall::Chdir, c"/mark") == Some(0)
                && mount(c"none", c"/sub", c"tmpfs", 0) == Some(0)
                && mkdir(c"/sub/old")
                && mkdir(c"/sub/own")
                && call(
                    Syscall::PivotRoot.raw(),
                    a1(c"/sub".as_ptr() as u64, c"/sub/old".as_ptr() as u64),
                ) == Some(0)
                && detach(c"/old"),
            "could not pivot a second time",
        )?;
        check(
            stat(c"../mark") == Some(0)
                && stat(c"../../mark") == Some(0)
                && stat(c"../../abi-ns-root") == Some(ENOENT),
            "a .. from the working directory led out of a root that was left",
        )?;
        let fd_stays = || {
            let above = open_dir(fd, c"../..")?;
            check(
                open_dir(above, c"mark").is_ok() && openat(above, c"abi-ns-root") == Some(ENOENT),
                "a .. from a descriptor led out of a root that was left",
            )
        };
        fd_stays()?;
        check(
            mount(c"none", c"/own", c"tmpfs", 0) == Some(0)
                && path_call(Syscall::Chroot, c"/own") == Some(0)
                && detach(c"/"),
            "could not unmount the root of the task",
        )?;
        fd_stays()
    })
}
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_dotdot_in_a_root_that_was_left
);

/// `user_path_at(.., LOOKUP_FOLLOW | LOOKUP_DIRECTORY)`: both names may lead
/// through links, and what they lead to is the new root and the place for the
/// old one.
fn smoke_abi_ns_root_pivot_root_follows_links() -> TestResult {
    with_setup(|| {
        new_root()?;
        let link = c"/abi-ns-root/link";
        check(
            call_symlink(NEW.as_ptr() as u64, link.as_ptr() as u64) == Some(0),
            "could not make a link to the new root",
        )?;
        check(
            call(
                Syscall::PivotRoot.raw(),
                a1(
                    link.as_ptr() as u64,
                    c"/abi-ns-root/link/old".as_ptr() as u64,
                ),
            ) == Some(0),
            "pivot_root did not follow a link to the new root",
        )?;
        check(
            stat(c"/mark") == Some(0) && stat(c"/old/abi-ns-root") == Some(0),
            "pivot_root by a link did not lead to the new root",
        )
    })
}
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_pivot_root_follows_links
);

/// `mntns_install`: whoever joins a mount namespace has its root as root and as
/// working directory, in the namespace that a pivot was made in and in the
/// initial one.
#[cfg(feature = "container")]
fn smoke_abi_ns_root_setns_goes_to_the_root() -> TestResult {
    use crate::namespaces::{HeldNs, NsFd};
    with_setup(|| {
        let setns = |ns| {
            let entry = crate::fd::FdEntry {
                ops: NsFd::new(HeldNs::Mnt(ns)),
                offset: 0,
                flags: 0,
                status_flags: 0,
            };
            let fd = crate::fd::install(FAKE_TASK, entry)?;
            call(Syscall::Setns.raw(), a1(u64::from(fd), CLONE_NEWNS))
        };
        pivot()?;
        let pivoted = crate::handlers::current_mount_namespace().ok_or("no mount namespace")?;
        // From a root and a working directory that only this namespace has.
        check(
            path_call(Syscall::Chdir, c"/mark") == Some(0)
                && path_call(Syscall::Chroot, c"/sub") == Some(0)
                && setns(narf_filesystem::initial_mount_ns()) == Some(0),
            "could not join the initial mount namespace",
        )?;
        check(
            stat(c"/abi-ns-root") == Some(0)
                && stat(c"abi-ns-root") == Some(0)
                && stat(c"/mark") == Some(ENOENT)
                && stat(c"/abi-ns-root/mark") == Some(ENOENT),
            "joining the initial mount namespace did not lead to its root",
        )?;
        check(
            path_call(Syscall::Chdir, NEW) == Some(0) && setns(pivoted) == Some(0),
            "could not join the mount namespace of the pivot",
        )?;
        check(
            stat(c"/mark") == Some(0)
                && stat(c"mark") == Some(0)
                && stat(c"/abi-ns-root") == Some(ENOENT)
                && crate::handlers::cwd_of(FAKE_TASK) == "/",
            "joining the mount namespace of the pivot did not lead to its root",
        )?;
        the_namespace_ends_at_its_root()
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_setns_goes_to_the_root
);

/// `create_user_ns`: -EPERM for a task whose root is not the root of its mount
/// namespace (`current_chrooted`), wherever that is.
#[cfg(feature = "container")]
fn smoke_abi_ns_root_new_user_ns_wants_the_root() -> TestResult {
    fn unshare_user() -> Option<i64> {
        call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER))
    }
    let chrooted = with_setup(|| {
        root_mount_points(&["/abi-ns-root"]);
        check(
            path_call(Syscall::Chroot, NEW) == Some(0) && unshare_user() == Some(EPERM),
            "a task with a root below the one of the namespace made a user namespace",
        )
    });
    let in_place = with_setup(|| {
        check(
            path_call(Syscall::Chroot, c"/") == Some(0) && unshare_user() == Some(0),
            "a chroot to the same root kept a task from making a user namespace",
        )
    });
    let pivoted = with_setup(|| {
        pivot()?;
        check(
            unshare_user() == Some(0),
            "a task that pivoted could not make a user namespace",
        )
    });
    let below = with_setup(|| {
        pivot()?;
        check(
            path_call(Syscall::Chroot, c"/sub") == Some(0) && unshare_user() == Some(EPERM),
            "a task with a root below a pivoted one made a user namespace",
        )
    });
    // Covered by a mount, the old root is not the root of the namespace either.
    let covered = with_setup(|| {
        new_root()?;
        check(
            path_call(Syscall::Chroot, c"/") == Some(0)
                && path_call(Syscall::Chdir, NEW) == Some(0)
                && mount(c".", c"/", c"", MS_MOVE) == Some(0)
                && unshare_user() == Some(EPERM)
                && path_call(Syscall::Chroot, c".") == Some(0)
                && unshare_user() == Some(0),
            "a mount moved over the root did not become the one that counts",
        )
    });
    let unmounted = with_setup(|| {
        pivot()?;
        check(
            call(Syscall::Umount2.raw(), a1(c"/".as_ptr() as u64, MNT_DETACH)) == Some(0)
                && unshare_user() == Some(EPERM),
            "a task whose root is mounted nowhere made a user namespace",
        )
    });
    for result in [chrooted, in_place, pivoted, below, covered, unmounted] {
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/ns-root",
    smoke_abi_ns_root_new_user_ns_wants_the_root
);

/// Exercise Linux v7.3 syscall 472 through the actual number table.
fn fchroot(fd: u64, flags: u64) -> Option<i64> {
    call(472, a1(fd, flags))
}

fn smoke_abi_fchroot_errors() -> TestResult {
    with_setup(|| {
        const FD_FAILFS_ROOT: u64 = -10004i64 as u64;
        new_root()?;
        let fd = open_dir(AT_FDCWD, NEW)?;
        let file = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, c"/abi-ns-root/file".as_ptr() as u64, 0o102, 0o600),
        )
        .filter(|n| *n >= 0)
        .ok_or("could not create a regular file")? as u64;
        check(
            Syscall::Fchroot.raw() == 472 && Syscall::from_raw(472) == Some(Syscall::Fchroot),
            "wrong Linux fchroot number",
        )?;
        check(
            fchroot(u64::MAX, 1) == Some(EINVAL)
                && fchroot(FD_FAILFS_ROOT, 1) == Some(EINVAL)
                && fchroot(FD_FAILFS_ROOT, 0) == Some(ENOSYS),
            "flags must be checked first and failfs is unsupported",
        )?;
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        check(
            fchroot(u64::MAX, 0) == Some(EBADF)
                && fchroot(file, 0) == Some(ENOTDIR)
                && fchroot(fd, 0) == Some(EPERM),
            "descriptor and type checks must precede CAP_SYS_CHROOT",
        )?;
        check(
            call(Syscall::Close.raw(), a0(fd)) == Some(0) && fchroot(fd, 0) == Some(EBADF),
            "fchroot accepted a closed descriptor",
        )?;
        check(stat(NEW) == Some(0), "failed fchroot changed the root")
    })
}
kernel_test_in!("syscall_abi/fchroot", smoke_abi_fchroot_errors);

fn smoke_abi_fchroot_live_permissions() -> TestResult {
    with_setup(|| {
        new_root()?;
        let sub = c"/abi-ns-root/sub";
        let fd = open_dir(AT_FDCWD, sub)?;
        check(
            call_chmod(sub.as_ptr() as u64, 0) == Some(0),
            "chmod failed",
        )?;
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        check(
            fchroot(fd, 0) == Some(EACCES),
            "live directory search permission must precede CAP_SYS_CHROOT",
        )
    })
}
kernel_test_in!("syscall_abi/fchroot", smoke_abi_fchroot_live_permissions);

fn smoke_abi_fchroot_open_directory() -> TestResult {
    with_setup(|| {
        new_root()?;
        let fd = open_dir(AT_FDCWD, NEW)?;
        check(
            fchroot(fd, 0) == Some(0) && call(Syscall::Close.raw(), a0(fd)) == Some(0),
            "could not set the root from a directory fd",
        )?;
        check(
            stat(c"/mark") == Some(0)
                && stat(c"/../mark") == Some(0)
                && stat(NEW) == Some(ENOENT)
                && stat(c"abi-ns-root/mark") == Some(0),
            "fchroot must change the root, retain it across close and leave cwd alone",
        )
    })
}
kernel_test_in!("syscall_abi/fchroot", smoke_abi_fchroot_open_directory);

fn smoke_abi_fchroot_renamed_path_fd() -> TestResult {
    with_setup(|| {
        const O_PATH_DIRECTORY: u64 = 0o10000000 | 0o200000;
        new_root()?;
        let sub = c"/abi-ns-root/sub";
        let fd = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, sub.as_ptr() as u64, O_PATH_DIRECTORY, 0),
        )
        .filter(|n| *n >= 0)
        .ok_or("could not open an O_PATH directory")? as u64;
        check(
            mkdir(c"/abi-ns-root/sub/inside")
                && call_rename(sub.as_ptr() as u64, c"/abi-ns-root/moved".as_ptr() as u64)
                    == Some(0)
                && mkdir(sub),
            "could not rename and replace the open directory",
        )?;
        check(
            fchroot(fd | (1 << 32), 1 << 32) == Some(0) && stat(c"/inside") == Some(0),
            "fchroot must take 32-bit arguments and follow the fd through rename",
        )
    })
}
kernel_test_in!("syscall_abi/fchroot", smoke_abi_fchroot_renamed_path_fd);

fn smoke_abi_fchroot_unlinked_directory() -> TestResult {
    with_setup(|| {
        new_root()?;
        let sub = c"/abi-ns-root/sub";
        let fd = open_dir(AT_FDCWD, sub)?;
        check(
            call_rmdir(sub.as_ptr() as u64) == Some(0) && mkdir(sub),
            "could not remove and replace a directory",
        )?;
        // LINUX-GAP: an unlinked root needs a pathless root pin.
        check(
            fchroot(fd, 0) == Some(ENOENT) && stat(NEW) == Some(0),
            "fchroot must never install the replacement directory",
        )
    })
}
kernel_test_in!("syscall_abi/fchroot", smoke_abi_fchroot_unlinked_directory);

/// `setns` with a pidfd: `check_setns_flags`, then `validate_nsset`. The caller
/// joins every namespace of the process that it names, or none of them.
#[cfg(feature = "container")]
fn smoke_abi_ns_root_setns_by_pidfd() -> TestResult {
    use crate::namespaces::{current_uts_ns, setns_uts, CLONE_NEWUTS};
    use core::sync::atomic::Ordering;
    const OTHER: u64 = 0xC3B1;
    const CLONE_FS: u64 = 0x200;
    with_setup(|| {
        // Another process, in the mount namespace of a pivot and a UTS namespace
        // of its own.
        crate::task::release_task(OTHER);
        let other = crate::task::Task::new_registered(OTHER, OTHER);
        crate::handlers::register_task_to_pid(OTHER, OTHER);
        crate::handlers::register_pid_task_mapping(OTHER, OTHER);
        let result = (|| {
            pivot()?;
            check(
                call(Syscall::Unshare.raw(), a0(CLONE_NEWUTS)) == Some(0),
                "could not unshare the UTS namespace",
            )?;
            let mnt = crate::handlers::current_mount_namespace().ok_or("no mount namespace")?;
            crate::handlers::install_mount_namespace(OTHER, mnt);
            let uts = current_uts_ns(FAKE_TASK);
            setns_uts(OTHER, uts.clone());
            // The caller goes back to the initial ones.
            crate::handlers::__test_root_dir_reset();
            crate::handlers::__test_cwd_reset();
            crate::handlers::install_initial_mount_namespace(FAKE_TASK);
            setns_uts(FAKE_TASK, crate::namespaces::current_uts_ns(0));
            let outside =
                || current_uts_ns(FAKE_TASK).id() != uts.id() && stat(c"/mark") == Some(ENOENT);
            check(outside(), "the caller did not leave the namespaces")?;

            let state = crate::pidfd::mint_for(OTHER, OTHER, true);
            let entry = crate::fd::FdEntry {
                ops: narf_lib::tcb_arena::TcbArc::new(crate::pidfd::PidFdFile::new(state)),
                offset: 0,
                flags: 0,
                status_flags: 0,
            };
            let fd = crate::fd::install(FAKE_TASK, entry).ok_or("could not install a pidfd")?;
            let setns = |flags| call(Syscall::Setns.raw(), a1(u64::from(fd), flags));
            check(
                setns(0) == Some(EINVAL) && setns(CLONE_NEWUTS | CLONE_FS) == Some(EINVAL),
                "setns took flags that name no namespace",
            )?;
            // Both are in the same user namespace.
            check(
                setns(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS) == Some(EINVAL) && outside(),
                "a setns that failed joined one of the namespaces",
            )?;
            crate::handlers::__test_set_all_ids(OTHER, 1000, 1000);
            // What the namespaces ask for, but not CAP_SYS_PTRACE.
            let caps = 1u64 << crate::handlers::CAP_SYS_ADMIN;
            crate::handlers::__test_set_caps(FAKE_TASK, caps, caps);
            let powerless = setns(CLONE_NEWUTS);
            crate::handlers::__test_caps_reset();
            check(
                powerless == Some(EPERM) && outside(),
                "setns joined a process that the caller may not look into",
            )?;
            check(
                setns(CLONE_NEWNS | CLONE_NEWUTS) == Some(0)
                    && current_uts_ns(FAKE_TASK).id() == uts.id()
                    && stat(c"/mark") == Some(0)
                    && stat(c"mark") == Some(0),
                "setns did not lead to the namespaces of the process",
            )?;
            other
                .state
                .store(crate::task::TASK_ZOMBIE, Ordering::Release);
            check(
                setns(CLONE_NEWUTS) == Some(ESRCH),
                "setns found namespaces of a process that has exited",
            )
        })();
        crate::pidfd::forget_pid(OTHER);
        crate::handlers::install_initial_mount_namespace(OTHER);
        crate::handlers::__test_forget_task_pid(OTHER);
        crate::task::release_task(OTHER);
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi/ns-root", smoke_abi_ns_root_setns_by_pidfd);
