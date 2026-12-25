// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Exec pathname failures in the installed-root view used by distro boots.
#![cfg(feature = "kernel-test")]

use core::ffi::CStr;

use crate::abi_test_support::*;

fn rooted(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_programs("/abi-exec-root", "exec-paths", &[("file", b"")], || {
        if !crate::handlers::install_root_dir(FAKE_TASK, "/abi-exec-root/") {
            return Err("installed-root fixture failed");
        }
        body()
    })
}

fn execve_empty_path_in_installed_root_is_enoent() -> TestResult {
    rooted(|| {
        let empty = b"\0";
        if call(Syscall::Execve.raw(), a2(empty.as_ptr() as u64, 0, 0)) != Some(ENOENT) {
            return Err("empty execve pathname became the installed root instead of ENOENT");
        }
        // AT_EMPTY_PATH belongs to execveat; its directory-anchor behavior
        // must remain distinct from execve's empty filename.
        for (flags, expected) in [(0, ENOENT), (0x1000, EACCES)] {
            if call(
                Syscall::Execveat.raw(),
                a4((-100i64) as u64, empty.as_ptr() as u64, 0, 0, flags),
            ) != Some(expected)
            {
                return Err("execveat empty-path semantics changed");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/exec_path",
    execve_empty_path_in_installed_root_is_enoent
);

fn execve_directory_in_installed_root_is_eacces() -> TestResult {
    rooted(|| {
        let dir = b"/dir\0";
        if call(Syscall::Mkdir.raw(), a1(dir.as_ptr() as u64, 0o755)) != Some(0) {
            return Err("directory fixture failed");
        }
        for path in [
            &b"/\0"[..],
            &b".\0"[..],
            &b"./\0"[..],
            &b"/dir\0"[..],
            &b"/dir/\0"[..],
            &b"/dir/.\0"[..],
            &b"/dir/..\0"[..],
        ] {
            let result = call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0));
            if result != Some(EACCES) {
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "exec directory {path:?}: {result:?}");
                return Err("executing a directory reported an I/O or executable-format error");
            }
        }
        if call(
            Syscall::Execveat.raw(),
            a4((-100i64) as u64, dir.as_ptr() as u64, 0, 0, 0),
        ) != Some(EACCES)
        {
            return Err("execveat did not share directory rejection");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/exec_path",
    execve_directory_in_installed_root_is_eacces
);

fn execve_path_errors_remain_distinct() -> TestResult {
    rooted(|| {
        let loop_name = b"/loop\0";
        if call(
            Syscall::Symlinkat.raw(),
            a2(
                loop_name.as_ptr() as u64,
                (-100i64) as u64,
                loop_name.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("symlink-loop fixture failed");
        }
        for (path, expected) in [
            (&b"/file\0"[..], ENOEXEC),
            (&b"/missing\0"[..], ENOENT),
            (&b"/file/\0"[..], ENOTDIR),
            (&b"/file/missing\0"[..], ENOTDIR),
            (&loop_name[..], ELOOP),
        ] {
            if call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0)) != Some(expected) {
                return Err("exec lookup lost its specific Linux errno");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/exec_path", execve_path_errors_remain_distinct);

/// What an execve of `path` says.
fn exec(path: &CStr) -> Option<i64> {
    call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0))
}

/// `fexecve(3)`.
fn exec_fd(fd: u64) -> Option<i64> {
    const AT_EMPTY_PATH: u64 = 0x1000;
    call(
        Syscall::Execveat.raw(),
        a4(fd, c"".as_ptr() as u64, 0, 0, AT_EMPTY_PATH),
    )
}

/// Make `path` a file of `uid` and `gid` with `mode`.
fn set_owner(path: &CStr, uid: u64, gid: u64, mode: u64) -> Result<(), &'static str> {
    let path = path.as_ptr() as u64;
    if call_chown(path, uid, gid) == Some(0) && call_chmod(path, mode) == Some(0) {
        Ok(())
    } else {
        Err("fixture: could not set the owner and the mode")
    }
}

/// Run `body` as a user without capabilities.
fn as_user<T>(uid: u32, gid: u32, body: impl FnOnce() -> T) -> T {
    crate::handlers::__test_set_fsids(FAKE_TASK, uid, gid);
    crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
    let result = body();
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}

/// Long enough for an image, and none: whoever may execute it gets ENOEXEC.
const NO_IMAGE: [u8; 128] = [b'x'; 128];

/// `do_open_execat` opens with MAY_EXEC: the owner's, the group's or the
/// others' x bit decides, whichever class the caller is in, and a capability
/// does for a file with at least one of them.
fn execve_goes_by_the_execute_permission() -> TestResult {
    const OWNER: u32 = 957;
    const GROUP: u32 = 958;
    const OTHER: u32 = 959;
    with_memfs("/xp", "exec-perm", &[("prog", &NO_IMAGE)], || {
        let path = c"/xp/prog";
        // (mode, as root, as the owner, as one of the group, as another)
        for (mode, wanted) in [
            (0o666, [EACCES; 4]),
            (0o100, [ENOEXEC, ENOEXEC, EACCES, EACCES]),
            (0o750, [ENOEXEC, ENOEXEC, ENOEXEC, EACCES]),
            (0o001, [ENOEXEC, EACCES, EACCES, ENOEXEC]),
            (0o755, [ENOEXEC; 4]),
        ] {
            set_owner(path, OWNER.into(), GROUP.into(), mode)?;
            let got = [
                exec(path),
                as_user(OWNER, OWNER, || exec(path)),
                as_user(OTHER, GROUP, || exec(path)),
                as_user(OTHER, OTHER, || exec(path)),
            ];
            if got != wanted.map(Some) {
                return Err("an execve did not go by the mode of the file");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/exec_path",
    execve_goes_by_the_execute_permission
);

/// `open_exec` of what a `#!` line names asks the same, about that file.
fn execve_of_a_script_needs_an_executable_interpreter() -> TestResult {
    with_memfs(
        "/xp",
        "exec-perm",
        &[("script", b"#!/xp/interp\n"), ("interp", &NO_IMAGE)],
        || {
            set_owner(c"/xp/script", 0, 0, 0o755)?;
            if exec(c"/xp/script") != Some(EACCES) {
                return Err("a script ran with an interpreter without an x bit");
            }
            set_owner(c"/xp/interp", 0, 0, 0o755)?;
            if exec(c"/xp/script") != Some(ENOEXEC) {
                return Err("an executable interpreter was refused");
            }
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi/exec_path",
    execve_of_a_script_needs_an_executable_interpreter
);

/// `AT_EXECVE_CHECK` says whether the caller may execute a file, by name or by
/// descriptor, and executes nothing: what is in the file does not matter.
fn execveat_check_executes_nothing() -> TestResult {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_EXECVE_CHECK: u64 = 0x10000;
    const AT_FDCWD: u64 = -100i64 as u64;
    let files: [(&str, &[u8]); 3] = [
        ("prog", &NO_IMAGE),
        ("script", b"#!/xp/missing\n"),
        ("empty", b""),
    ];
    with_memfs("/xp", "exec-check", &files, || {
        for path in [c"/xp/prog", c"/xp/script", c"/xp/empty"] {
            for (mode, wanted) in [(0o644, EACCES), (0o755, 0)] {
                set_owner(path, 0, 0, mode)?;
                let named = a4(AT_FDCWD, path.as_ptr() as u64, 0, 0, AT_EXECVE_CHECK);
                if call(Syscall::Execveat.raw(), named) != Some(wanted) {
                    return Err("a check by name did not go by the mode of the file");
                }
                let Some(fd) = call_open(path.as_ptr() as u64, 0).filter(|fd| *fd >= 0) else {
                    return Err("fixture: no descriptor");
                };
                let flags = AT_EMPTY_PATH | AT_EXECVE_CHECK;
                let opened = a4(fd as u64, c"".as_ptr() as u64, 0, 0, flags);
                let got = call(Syscall::Execveat.raw(), opened);
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                if got != Some(wanted) {
                    return Err("a check by descriptor did not go by the mode of the file");
                }
            }
        }
        let missing = a4(
            AT_FDCWD,
            c"/xp/missing".as_ptr() as u64,
            0,
            0,
            AT_EXECVE_CHECK,
        );
        if call(Syscall::Execveat.raw(), missing) != Some(ENOENT) {
            return Err("a check of a missing file was not ENOENT");
        }
        // Neither does it in a file that no path leads to.
        let name = c"image".as_ptr() as u64;
        let Some(fd) = call(Syscall::MemfdCreate.raw(), a1(name, 0)).filter(|fd| *fd >= 0) else {
            return Err("fixture: no memfd");
        };
        let exec = |flags: u64| {
            let opened = a4(fd as u64, c"".as_ptr() as u64, 0, 0, AT_EMPTY_PATH | flags);
            call(Syscall::Execveat.raw(), opened)
        };
        let script = b"#!/bin/sh\n";
        let mut got = alloc::vec![exec(AT_EXECVE_CHECK), exec(0)];
        let written = a2(fd as u64, script.as_ptr() as u64, script.len() as u64);
        if call(Syscall::Write.raw(), written) != Some(script.len() as i64) {
            return Err("fixture: write to the memfd failed");
        }
        got.push(exec(AT_EXECVE_CHECK));
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if got != [Some(0), Some(ENOEXEC), Some(0)] {
            return Err("a check of a memfd looked at what it holds");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/exec_path", execveat_check_executes_nothing);

/// `AT_SYMLINK_NOFOLLOW`: a path that names a symlink is ELOOP (`may_open`), and
/// so is a descriptor of the symlink itself.
fn execveat_nofollow_refuses_a_symlink() -> TestResult {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_EXECVE_CHECK: u64 = 0x10000;
    const AT_FDCWD: u64 = -100i64 as u64;
    const O_PATH_NOFOLLOW: u64 = 0o10_400_000;
    with_memfs("/xp", "exec-nofollow", &[("prog", &NO_IMAGE)], || {
        set_owner(c"/xp/prog", 0, 0, 0o755)?;
        let target = c"/xp/prog".as_ptr() as u64;
        let args = a2(target, AT_FDCWD, c"/xp/link".as_ptr() as u64);
        if call(Syscall::Symlinkat.raw(), args) != Some(0) {
            return Err("fixture: symlink failed");
        }
        let exec_at = |dirfd: u64, path: &CStr, flags: u64| {
            let args = a4(dirfd, path.as_ptr() as u64, 0, 0, flags);
            call(Syscall::Execveat.raw(), args)
        };
        let nofollow = AT_SYMLINK_NOFOLLOW;
        for (path, flags, wanted) in [
            (c"/xp/link", 0, ENOEXEC),
            (c"/xp/link", nofollow, ELOOP),
            (c"/xp/link", AT_EXECVE_CHECK, 0),
            (c"/xp/link", nofollow | AT_EXECVE_CHECK, ELOOP),
            (c"/xp/prog", nofollow, ENOEXEC),
            (c"/xp/prog", nofollow | AT_EXECVE_CHECK, 0),
            (c"/xp/missing", nofollow, ENOENT),
        ] {
            if exec_at(AT_FDCWD, path, flags) != Some(wanted) {
                return Err("execveat did not go by AT_SYMLINK_NOFOLLOW");
            }
        }
        let link = call_open(c"/xp/link".as_ptr() as u64, O_PATH_NOFOLLOW);
        let Some(fd) = link.filter(|fd| *fd >= 0) else {
            return Err("fixture: no descriptor of the symlink");
        };
        let got = exec_at(fd as u64, c"", AT_EMPTY_PATH);
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if got != Some(ELOOP) {
            return Err("a descriptor of a symlink was followed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/exec_path", execveat_nofollow_refuses_a_symlink);

/// `execveat(fd, "", AT_EMPTY_PATH)` executes an open file by its mode, whether
/// it still has a name or not. The mount that it was opened on still counts.
fn execveat_of_a_descriptor_needs_execute_permission() -> TestResult {
    const NOEXEC_SEAL: u64 = crate::linux_compat::MFD_NOEXEC_SEAL as u64;
    with_memfs("/xp", "exec-perm", &[("prog", &NO_IMAGE)], || {
        let path = c"/xp/prog";
        let open = |what: Option<i64>| match what {
            Some(fd) if fd >= 0 => Ok(fd as u64),
            _ => Err("fixture: no descriptor"),
        };
        let fd = open(call_open(path.as_ptr() as u64, 0))?;
        for removed in [false, true] {
            if removed && call_unlink(path.as_ptr() as u64) != Some(0) {
                return Err("fixture: unlink failed");
            }
            for (mode, wanted) in [(0o644, EACCES), (0o755, ENOEXEC)] {
                if call(Syscall::Fchmod.raw(), a1(fd, mode)) != Some(0) {
                    return Err("fixture: fchmod failed");
                }
                if exec_fd(fd) != Some(wanted) {
                    return Err("a descriptor was not executed by the mode of its file");
                }
            }
        }
        let flags = narf_filesystem::mnt_flags::NOEXEC;
        if !narf_filesystem::registry().set_flags_at("/xp", flags) {
            return Err("fixture: could not set the mount flags");
        }
        let unnamed = exec_fd(fd);
        let _ = narf_filesystem::registry().set_flags_at("/xp", 0);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if unnamed != Some(EACCES) {
            return Err("a file without a name was executed from a noexec mount");
        }

        for (flags, wanted) in [(0, ENOEXEC), (NOEXEC_SEAL, EACCES)] {
            let name = c"image".as_ptr() as u64;
            let fd = open(call(Syscall::MemfdCreate.raw(), a1(name, flags)))?;
            let image = NO_IMAGE.as_ptr() as u64;
            let written = call(Syscall::Write.raw(), a2(fd, image, NO_IMAGE.len() as u64));
            // Not only root's to execute.
            let got = [exec_fd(fd), as_user(957, 957, || exec_fd(fd))];
            let _ = call(Syscall::Close.raw(), a0(fd));
            if written != Some(NO_IMAGE.len() as i64) {
                return Err("fixture: write to the memfd failed");
            }
            if got != [Some(wanted); 2] {
                return Err("a memfd was not executed as it was made");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/exec_path",
    execveat_of_a_descriptor_needs_execute_permission
);
