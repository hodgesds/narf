// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — an overlay mounted by the owner of a user
//! namespace writes only where its mounter may (`ovl_override_creds`). The
//! checks one by one are tested in `narf-filesystem` (`overlay_access_tests`).

use core::ffi::CStr;

use crate::abi_test_support::*;
use crate::namespaces::IdMapEntry;

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const MS_RDONLY: u64 = 1;
const O_WRONLY: u64 = 0o1;
const O_CREAT: u64 = 0o100;
const USER: u32 = 1000;

type Step<T = ()> = Result<T, &'static str>;

fn mount(fs_type: &CStr, target: &CStr, flags: u64, data: &CStr) -> Option<i64> {
    call(
        Syscall::Mount.raw(),
        a4(
            c"none".as_ptr() as u64,
            target.as_ptr() as u64,
            fs_type.as_ptr() as u64,
            flags,
            data.as_ptr() as u64,
        ),
    )
}

fn umount(target: &CStr) -> Option<i64> {
    call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0))
}

/// Open `path` for writing and write to it: what the first to fail returns.
fn write_to(path: &CStr, flags: u64) -> Option<i64> {
    let fd = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, O_WRONLY | flags, 0o644),
    )?;
    if fd < 0 {
        return Some(fd);
    }
    let written = call(
        Syscall::Write.raw(),
        a2(fd as u64, c"data".as_ptr() as u64, 4),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    written
}

fn exists(path: &CStr) -> bool {
    let mut stat = [0u8; STAT_SIZE];
    call_stat(path.as_ptr() as u64, stat.as_mut_ptr() as u64) == Some(0)
}

/// Become uid 1000, root of a user namespace that maps it alone, with a
/// private mount namespace.
fn enter_namespace() -> Step {
    let id = u64::from(USER);
    if call(Syscall::Setresgid.raw(), a2(id, id, id)) != Some(0) {
        return Err("setresgid failed");
    }
    drop_to_unprivileged_uid()?;
    if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNS)) != Some(0) {
        return Err("unshare(CLONE_NEWUSER|CLONE_NEWNS) failed");
    }
    let ns = crate::namespaces::current_user_ns(FAKE_TASK);
    let map = || {
        alloc::vec![IdMapEntry {
            inner_start: 0,
            outer_start: USER,
            count: 1,
        }]
    };
    if ns.write_uid_map(map()).is_err() || ns.write_gid_map(map()).is_err() {
        return Err("writing the ID maps failed");
    }
    Ok(())
}

fn smoke_abi_overlay_writes_as_its_mounter() -> TestResult {
    with_setup(|| {
        root_mount_points(&[
            "/abi-ovl",
            "/abi-ovl-host",
            "/abi-ovl-host/upper",
            "/abi-ovl-host/work",
            "/abi-ovl-ro",
            "/abi-ovl-own",
            "/abi-ovl-closed",
            "/abi-ovl-closed/in",
        ]);
        if call_chmod(c"/abi-ovl-closed".as_ptr() as u64, 0o700) != Some(0) {
            return Err("chmod failed");
        }
        let user = u64::from(USER);
        if call_chown(c"/abi-ovl-host/work".as_ptr() as u64, user, user) != Some(0) {
            return Err("chown failed");
        }
        enter_namespace()?;
        if mount(c"tmpfs", c"/abi-ovl-own", 0, c"") != Some(0)
            || mount(c"tmpfs", c"/abi-ovl-ro", MS_RDONLY, c"") != Some(0)
        {
            return Err("a namespace's owner could not mount a tmpfs");
        }
        for dir in [
            c"/abi-ovl-own/lower",
            c"/abi-ovl-own/upper",
            c"/abi-ovl-own/work",
        ] {
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir in the namespace's own tmpfs failed");
            }
        }
        if write_to(c"/abi-ovl-own/lower/f", O_CREAT) != Some(4) {
            return Err("writing the lower file failed");
        }

        // The host's directory, which the mounter may only read.
        if mount(
            c"overlay",
            c"/abi-ovl",
            0,
            c"lowerdir=/abi-ovl-own/lower,upperdir=/abi-ovl-host/upper,workdir=/abi-ovl-host/work",
        ) != Some(0)
        {
            return Err("an overlay over a directory of the host's was not mounted");
        }
        if !write_to(c"/abi-ovl/f", 0).is_some_and(|written| written < 0) {
            return Err("a write through the overlay did not fail");
        }
        if exists(c"/abi-ovl-host/upper/f") {
            return Err("the overlay wrote to a directory of the host's");
        }
        if umount(c"/abi-ovl") != Some(0) {
            return Err("unmounting the overlay failed");
        }

        // The same with a directory of its own.
        if mount(
            c"overlay",
            c"/abi-ovl",
            0,
            c"lowerdir=/abi-ovl-own/lower,upperdir=/abi-ovl-own/upper,workdir=/abi-ovl-own/work",
        ) != Some(0)
        {
            return Err("an overlay over the mounter's own directory was not mounted");
        }
        if write_to(c"/abi-ovl/f", 0) != Some(4)
            || !exists(c"/abi-ovl-own/upper/f")
            || write_to(c"/abi-ovl/new", O_CREAT) != Some(4)
            || !exists(c"/abi-ovl-own/upper/new")
            || call_mkdir(c"/abi-ovl/dir".as_ptr() as u64, 0o755) != Some(0)
            || !exists(c"/abi-ovl-own/upper/dir")
        {
            return Err("an overlay over the mounter's own directory did not take changes");
        }

        if mount(
            c"overlay",
            c"/abi-ovl",
            0,
            c"lowerdir=/abi-ovl-own/lower,upperdir=/abi-ovl-ro,workdir=/abi-ovl-own/work",
        ) != Some(EINVAL)
        {
            return Err("a read-only mount as upperdir is not EINVAL");
        }
        if mount(
            c"overlay",
            c"/abi-ovl",
            0,
            c"lowerdir=/abi-ovl-closed/in:/abi-ovl-own/lower",
        ) != Some(EACCES)
        {
            return Err("a lowerdir below a directory that may not be searched was taken");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_overlay_writes_as_its_mounter);
