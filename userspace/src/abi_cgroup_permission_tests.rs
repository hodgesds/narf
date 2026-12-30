// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — who may put a process into a cgroup, by a
//! write to `cgroup.procs` (`cgroup_procs_write_permission`) or by
//! `clone3(CLONE_INTO_CGROUP)` (`cgroup_css_set_fork`).

use alloc::string::ToString;
use core::ffi::CStr;

use narf_filesystem::cgroupfs::{
    attach_by_path, cgroup_by_path, task_cgroup, task_exited, task_released,
};

use crate::abi_test_support::*;
use crate::fd::{O_PATH, O_WRONLY};
use crate::handlers::place_clone_into_cgroup_for_test as clone_into;

/// Root's.
const BASE: &CStr = c"/sys/fs/cgroup/t_cgperm";
const OTHER: &CStr = c"/sys/fs/cgroup/t_cgperm/other";
/// Delegated to [`UID`], who made what is below it.
const USER: &CStr = c"/sys/fs/cgroup/t_cgperm/user";
const USER_A: &CStr = c"/sys/fs/cgroup/t_cgperm/user/a";
const USER_B: &CStr = c"/sys/fs/cgroup/t_cgperm/user/b";
const USER_PROCS: &CStr = c"/sys/fs/cgroup/t_cgperm/user/cgroup.procs";
const USER_B_PROCS: &CStr = c"/sys/fs/cgroup/t_cgperm/user/b/cgroup.procs";

const UID: u64 = 1000;
/// Process ids that no task has.
const MOVED: u64 = 3_300_000_701;
const CHILD: u64 = 3_300_000_702;

fn mkdir(path: &CStr) -> Result<(), &'static str> {
    if call_mkdir(path.as_ptr() as u64, 0o755) != Some(0) {
        return Err("mkdir of a test cgroup failed");
    }
    Ok(())
}

fn open(path: &CStr, flags: u32) -> Result<u64, &'static str> {
    call_open(path.as_ptr() as u64, u64::from(flags))
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("open of a test cgroup or its file failed")
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// Write the id of [`MOVED`] to `fd`.
fn move_by(fd: u64) -> Option<i64> {
    let text = MOVED.to_string();
    call(
        Syscall::Write.raw(),
        a2(fd, text.as_ptr() as u64, text.len() as u64),
    )
}

fn moved(result: Option<i64>) -> bool {
    result.is_some_and(|written| written > 0)
}

fn is_in(pid: u64, path: &str) -> bool {
    let at = task_cgroup(pid).map(|cgroup| cgroup.cgroup_id());
    at.is_some() && at == cgroup_by_path(path).map(|cgroup| cgroup.cgroup_id())
}

fn remove_tree() {
    restore_ipc_privilege(FAKE_TASK);
    for pid in [CHILD, MOVED, FAKE_TASK] {
        task_exited(pid);
        task_released(pid);
    }
    for path in [USER_A, USER_B, USER, OTHER, BASE] {
        let _ = call_rmdir(path.as_ptr() as u64);
    }
}

/// Run `body` as [`UID`], with the cgroups above.
fn as_delegatee(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        remove_tree();
        let result = (|| {
            for path in [BASE, OTHER, USER] {
                mkdir(path)?;
            }
            // As systemd's `cg_set_access` delegates one.
            for path in [USER, USER_PROCS] {
                if call_chown(path.as_ptr() as u64, UID, UID) != Some(0) {
                    return Err("chown of a test cgroup failed");
                }
            }
            drop_to_unprivileged_uid()?;
            mkdir(USER_A)?;
            mkdir(USER_B)?;
            body()
        })();
        remove_tree();
        result
    })
}

/// The owner of a delegated cgroup writes the limits of what they make in it,
/// and not those of the cgroup itself, which are its maker's.
fn smoke_abi_cgroup_limits_stay_with_their_maker() -> TestResult {
    as_delegatee(|| {
        let depth_of = |path: &CStr| call_open(path.as_ptr() as u64, u64::from(O_WRONLY));
        if depth_of(c"/sys/fs/cgroup/t_cgperm/user/cgroup.max.depth") != Some(EACCES) {
            return Err("who a cgroup is delegated to may write its limit");
        }
        let own = depth_of(c"/sys/fs/cgroup/t_cgperm/user/a/cgroup.max.depth")
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("the maker of a cgroup may not write its limit")?;
        close(own);
        close(open(USER_PROCS, O_WRONLY)?);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_limits_stay_with_their_maker
);

fn smoke_abi_cgroup_move_needs_the_common_ancestor() -> TestResult {
    as_delegatee(|| {
        attach_by_path("/t_cgperm/other", MOVED).map_err(|_| "placing the process failed")?;
        let fd = open(USER_PROCS, O_WRONLY)?;
        let taken = move_by(fd);
        close(fd);
        if taken != Some(EACCES) || !is_in(MOVED, "/t_cgperm/other") {
            return Err("a process came out of a cgroup that the mover may not write");
        }
        // Below what is delegated, the owner moves processes as they like.
        attach_by_path("/t_cgperm/user/a", MOVED).map_err(|_| "placing the process failed")?;
        let fd = open(USER_B_PROCS, O_WRONLY)?;
        let own = move_by(fd);
        close(fd);
        if !moved(own) || !is_in(MOVED, "/t_cgperm/user/b") {
            return Err("the owner of a delegated cgroup could not move a process in it");
        }
        // Root, as the system manager, from anywhere to anywhere.
        restore_ipc_privilege(FAKE_TASK);
        attach_by_path("/t_cgperm/other", MOVED).map_err(|_| "placing the process failed")?;
        let fd = open(USER_PROCS, O_WRONLY)?;
        let by_root = move_by(fd);
        close(fd);
        if !moved(by_root) || !is_in(MOVED, "/t_cgperm/user") {
            return Err("root could not move a process into a delegated cgroup");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_move_needs_the_common_ancestor
);

/// "Check permissions using the credentials from file open."
fn smoke_abi_cgroup_move_is_judged_by_the_opener() -> TestResult {
    as_delegatee(|| {
        attach_by_path("/t_cgperm/other", MOVED).map_err(|_| "placing the process failed")?;
        let users = open(USER_PROCS, O_WRONLY)?;
        restore_ipc_privilege(FAKE_TASK);
        let roots = open(USER_PROCS, O_WRONLY)?;
        let through_users = move_by(users);
        close(users);
        if through_users != Some(EACCES) || !is_in(MOVED, "/t_cgperm/other") {
            return Err("a write by root had more than the opener's permissions");
        }
        drop_to_unprivileged_uid()?;
        let through_roots = move_by(roots);
        close(roots);
        if !moved(through_roots) || !is_in(MOVED, "/t_cgperm/user") {
            return Err("a file that root opened did not keep root's permissions");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_move_is_judged_by_the_opener
);

fn smoke_abi_cgroup_clone_into_needs_write_permission() -> TestResult {
    as_delegatee(|| {
        let place = |path: &CStr| -> Result<Result<(), u64>, &'static str> {
            let fd = open(path, O_PATH)?;
            let result = clone_into(FAKE_TASK, fd as u32, CHILD);
            close(fd);
            Ok(result)
        };
        const NOT_PERMITTED: Result<(), u64> = Err(13);
        // The caller is in the root cgroup: nothing is its to leave.
        if place(OTHER)? != NOT_PERMITTED || place(USER)? != NOT_PERMITTED {
            return Err("a child left its parent's cgroup without write permission");
        }
        if place(c"/")? != Err(9) {
            return Err("a directory of another filesystem was not EBADF");
        }
        if task_cgroup(CHILD).is_some() {
            return Err("a refused child was placed");
        }
        // As a user manager starts a service in its own subtree.
        attach_by_path("/t_cgperm/user/a", FAKE_TASK).map_err(|_| "placing the caller failed")?;
        if place(USER_B)?.is_err() || !is_in(CHILD, "/t_cgperm/user/b") {
            return Err("the owner of a delegated cgroup could not start a child in it");
        }
        task_exited(CHILD);
        task_released(CHILD);
        if place(OTHER)? != NOT_PERMITTED {
            return Err("a child left the delegated cgroup");
        }
        // A cgroup that went away since the open.
        let gone = open(USER_B, O_PATH)?;
        let removed = call_rmdir(USER_B.as_ptr() as u64);
        let into_gone = clone_into(FAKE_TASK, gone as u32, CHILD);
        close(gone);
        if removed != Some(0) || into_gone != Err(19) {
            return Err("a removed cgroup was not ENODEV");
        }
        // As the system manager starts one anywhere.
        restore_ipc_privilege(FAKE_TASK);
        if place(OTHER)?.is_err() || !is_in(CHILD, "/t_cgperm/other") {
            return Err("root could not start a child in another cgroup");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_clone_into_needs_write_permission
);

/// `cgroup_do_get_tree`: a mount made in a cgroup namespace starts at the
/// namespace's root, and a descriptor from it names the same cgroups.
#[cfg(feature = "container")]
fn smoke_abi_cgroup_mount_starts_at_the_namespace_root() -> TestResult {
    const CLONE_NEWNS_NEWCGROUP: u64 = 0x0002_0000 | 0x0200_0000;
    const TARGET: &CStr = c"/abi-cgperm";
    as_delegatee(|| {
        restore_ipc_privilege(FAKE_TASK);
        root_mount_points(&["/abi-cgperm"]);
        attach_by_path("/t_cgperm/user", FAKE_TASK).map_err(|_| "placing the caller failed")?;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS_NEWCGROUP)) != Some(0) {
            return Err("unshare of the mount and cgroup namespaces failed");
        }
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                c"none".as_ptr() as u64,
                TARGET.as_ptr() as u64,
                c"cgroup2".as_ptr() as u64,
                0,
                c"".as_ptr() as u64,
            ),
        );
        if mounted != Some(0) {
            return Err("mount of cgroup2 in a cgroup namespace failed");
        }
        let names = |path: &CStr, cgroup: &str| -> Result<bool, &'static str> {
            let fd = open(path, O_PATH)?;
            let found = crate::handlers::cgroup_of_fd(FAKE_TASK, fd as u32);
            close(fd);
            let found = found.map(|cgroup| cgroup.cgroup_id());
            Ok(found.is_some() && found == cgroup_by_path(cgroup).map(|cg| cg.cgroup_id()))
        };
        if !names(TARGET, "/t_cgperm/user")? {
            return Err("the mount does not start at the namespace's root");
        }
        if !names(c"/abi-cgperm/a", "/t_cgperm/user/a")? {
            return Err("a cgroup below the namespace's root is not the one it should be");
        }
        let outside = call_open(c"/abi-cgperm/t_cgperm".as_ptr() as u64, u64::from(O_PATH));
        if outside != Some(ENOENT) {
            return Err("the mount shows a cgroup outside the namespace");
        }
        // The host's own mount goes on showing everything.
        if !names(USER, "/t_cgperm/user")? {
            return Err("the hierarchy's own mount changed");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/cgroup",
    smoke_abi_cgroup_mount_starts_at_the_namespace_root
);
