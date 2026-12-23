// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: what an open asks of a directory, and of the
//! mount that a new name would go on.
//!
//! `fs/namei.c`: `may_open` checks a directory's mode for reading as it does a
//! file's, and `open_last_lookups` takes write access to the mount before a
//! missing name is created. `net/unix/af_unix.c`: `unix_bind_bsd` makes its
//! node through `filename_create` and `vfs_mknod`, with both checks.

use crate::abi_test_support::*;

const O_RDONLY: u64 = 0;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_DIRECTORY: u64 = 0o200_000;
const O_PATH: u64 = 0o10_000_000;
const UNPRIVILEGED: u32 = 957;

fn open(path: &core::ffi::CStr, flags: u64) -> Option<i64> {
    let got = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o644),
    );
    match got {
        Some(fd) if fd >= 0 => {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            Some(0)
        }
        other => other,
    }
}

fn mkdir(path: &core::ffi::CStr, mode: u64) -> bool {
    call_mkdir(path.as_ptr() as u64, mode) == Some(0)
}

/// `bind(socket(AF_UNIX, SOCK_STREAM), path)`.
fn bind(path: &core::ffi::CStr) -> Option<i64> {
    const AF_UNIX: u16 = 1;
    let mut address = [0u8; 110];
    let name = path.to_bytes_with_nul();
    address[..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
    address[2..2 + name.len()].copy_from_slice(name);
    let socket = call(Syscall::SocketOpen.raw(), a2(u64::from(AF_UNIX), 1, 0))?;
    if socket < 0 {
        return None;
    }
    let length = 2 + name.len() as u64;
    let bound = call(
        Syscall::SocketBind.raw(),
        a2(socket as u64, address.as_ptr() as u64, length),
    );
    let _ = call(Syscall::Close.raw(), a0(socket as u64));
    bound
}

/// Run `body` as a user with no capabilities.
fn as_other_user<T>(body: impl FnOnce() -> T) -> T {
    crate::handlers::__test_set_fsids(FAKE_TASK, UNPRIVILEGED, UNPRIVILEGED);
    crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
    let result = body();
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}

/// A directory that may be searched but not read opens only with `O_PATH`, and
/// a file in it opens by name.
fn smoke_abi_open_checks_directory_needs_read() -> TestResult {
    with_tmpfs("/oc", "size=1M", || {
        if !mkdir(c"/oc/d", 0o711) || !mkdir(c"/oc/own", 0o755) {
            return Err("fixture: mkdir failed");
        }
        if open(c"/oc/d/f", O_CREAT | O_RDWR) != Some(0) {
            return Err("fixture: could not make the file");
        }
        let as_owner = open(c"/oc/d", O_RDONLY | O_DIRECTORY);
        let (plain, directory, path_only, below, readable) = as_other_user(|| {
            (
                open(c"/oc/d", O_RDONLY),
                open(c"/oc/d", O_RDONLY | O_DIRECTORY),
                open(c"/oc/d", O_PATH | O_DIRECTORY),
                open(c"/oc/d/f", O_RDONLY),
                open(c"/oc/own", O_RDONLY | O_DIRECTORY),
            )
        });
        if as_owner != Some(0) || readable != Some(0) {
            return Err("a readable directory could not be opened");
        }
        if plain != Some(EACCES) || directory != Some(EACCES) {
            return Err("opening a directory without read permission must be -EACCES");
        }
        if path_only != Some(0) {
            return Err("O_PATH of a directory needs no permission on it");
        }
        if below != Some(0) {
            return Err("a file in a directory that can be searched must open");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_open_checks_directory_needs_read);

/// On a read-only mount, `O_CREAT` of a missing name is `-EROFS` and makes
/// nothing, an existing file still opens for reading, and `bind(2)` of a unix
/// socket is `-EROFS`.
fn smoke_abi_open_checks_no_create_on_read_only_mount() -> TestResult {
    const MS_RDONLY: u64 = 1 << 0;
    const MS_REMOUNT: u64 = 1 << 5;
    with_tmpfs("/oc", "size=1M", || {
        if open(c"/oc/f", O_CREAT | O_RDWR) != Some(0) || !mkdir(c"/oc/d", 0o755) {
            return Err("fixture: could not fill the tmpfs");
        }
        let remount = |flags: u64| {
            call(
                Syscall::Mount.raw(),
                a4(0, c"/oc".as_ptr() as u64, 0, MS_REMOUNT | flags, 0),
            )
        };
        if remount(MS_RDONLY) != Some(0) {
            return Err("fixture: remount,ro failed");
        }
        let created = [
            open(c"/oc/new", O_CREAT | O_RDONLY),
            open(c"/oc/new", O_CREAT | O_RDWR),
            open(c"/oc/d/new", O_CREAT | O_EXCL | O_RDONLY),
        ];
        let existing = open(c"/oc/f", O_CREAT | O_RDONLY);
        let bound = bind(c"/oc/s");
        if remount(0) != Some(0) {
            return Err("fixture: remount,rw failed");
        }
        let left = [
            open(c"/oc/new", O_PATH),
            open(c"/oc/d/new", O_PATH),
            open(c"/oc/s", O_PATH),
        ];
        if created != [Some(EROFS); 3] {
            return Err("O_CREAT of a missing name on a read-only mount must be -EROFS");
        }
        if existing != Some(0) {
            return Err("O_CREAT|O_RDONLY of an existing file must open on a read-only mount");
        }
        if bound != Some(EROFS) {
            return Err("bind(2) to a path on a read-only mount must be -EROFS");
        }
        if left != [Some(ENOENT); 3] {
            return Err("a refused create left its name behind");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_open_checks_no_create_on_read_only_mount
);

/// `may_create`: binding a unix socket makes a name in the directory, so it
/// needs write permission there.
fn smoke_abi_open_checks_bind_needs_write_on_directory() -> TestResult {
    with_tmpfs("/oc", "size=1M", || {
        if !mkdir(c"/oc/d", 0o755) {
            return Err("fixture: mkdir failed");
        }
        let refused = as_other_user(|| bind(c"/oc/d/s"));
        let absent = open(c"/oc/d/s", O_PATH);
        let allowed = bind(c"/oc/d/s");
        if refused != Some(EACCES) || absent != Some(ENOENT) {
            return Err("bind(2) in a directory the caller cannot write must be -EACCES");
        }
        if allowed != Some(0) {
            return Err("the directory's owner could not bind a socket in it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_open_checks_bind_needs_write_on_directory
);
