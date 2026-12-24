// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — an overlay mounted by the owner of a user
//! namespace writes only where its mounter may (`ovl_override_creds`). The
//! checks one by one are tested in `narf-filesystem` (`overlay_access_tests`).
//! And a shared mapping of a file that is open for writing never stores to the
//! lower layer.

use core::ffi::CStr;

use narf_memory::VirtAddr;

use crate::abi_test_support::*;
use crate::namespaces::IdMapEntry;

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const MS_RDONLY: u64 = 1;
const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_CREAT: u64 = 0o100;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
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
        if write_to(c"/abi-ovl/f", 0) != Some(EACCES) {
            return Err("a write through the overlay is not EACCES");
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

fn open(path: &CStr, flags: u64) -> Step<u64> {
    let args = a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o644);
    match call(Syscall::Openat.raw(), args) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("openat failed"),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// The first four bytes of the file at `path`.
fn head(path: &CStr) -> Step<[u8; 4]> {
    let fd = open(path, 0)?;
    let mut bytes = [0u8; 4];
    let read = call(
        Syscall::Read.raw(),
        a2(fd, bytes.as_mut_ptr() as u64, bytes.len() as u64),
    );
    close(fd);
    if read != Some(4) {
        return Err("reading a file failed");
    }
    Ok(bytes)
}

/// Map a page of `fd` shared and store "MMAP" at its start, as a program with
/// the mapping would.
fn store_through_mapping(fd: u64) -> Step {
    let args = SyscallArgs {
        arg0: 0,
        arg1: 4096,
        arg2: 3, // PROT_READ | PROT_WRITE
        arg3: 1, // MAP_SHARED
        arg4: fd,
        arg5: 0,
    };
    let base = match call(Syscall::Mmap.raw(), args) {
        Some(base) if base > 0 => VirtAddr::new(base as u64),
        _ => return Err("a shared writable mmap failed"),
    };
    let space = crate::handlers::current_address_space().ok_or("the task has no address space")?;
    // SAFETY: the test's own live address space, with paging on.
    unsafe { space.demand_alloc_page(base) }.map_err(|_| "the page was not faulted in")?;
    let frame = space
        .lookup(base)
        .and_then(|region| region.phys.first().copied())
        .filter(|frame| frame.raw() != 0)
        .ok_or("the mapping has no page")?;
    // SAFETY: the mapping, which stays until the test's end, holds the frame.
    unsafe {
        frame
            .kernel_mut_ptr::<u8>()
            .copy_from_nonoverlapping(b"MMAP".as_ptr(), 4)
    };
    Ok(())
}

/// Linux copies a file up when it is opened to write (`ovl_open`), so a shared
/// mapping of the descriptor is of the copy.
fn smoke_abi_overlay_shared_mapping_leaves_lower() -> TestResult {
    with_setup(|| {
        root_mount_points(&["/abi-ovw", "/abi-ovw-own"]);
        enter_namespace()?;
        install_test_address_space()?;
        if mount(c"tmpfs", c"/abi-ovw-own", 0, c"") != Some(0) {
            return Err("a namespace's owner could not mount a tmpfs");
        }
        for dir in [
            c"/abi-ovw-own/lower",
            c"/abi-ovw-own/upper",
            c"/abi-ovw-own/work",
        ] {
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir in the namespace's own tmpfs failed");
            }
        }
        for file in [c"/abi-ovw-own/lower/file", c"/abi-ovw-own/lower/gone"] {
            if write_to(file, O_CREAT) != Some(4) {
                return Err("writing a lower file failed");
            }
        }
        if mount(
            c"overlay",
            c"/abi-ovw",
            0,
            c"lowerdir=/abi-ovw-own/lower,upperdir=/abi-ovw-own/upper,workdir=/abi-ovw-own/work",
        ) != Some(0)
        {
            return Err("the overlay was not mounted");
        }

        if &head(c"/abi-ovw/file")? != b"data" || exists(c"/abi-ovw-own/upper/file") {
            return Err("reading a lower file copied it up, or read something else");
        }
        let fd = open(c"/abi-ovw/file", O_RDWR)?;
        let locks = crate::fd::locks::snapshot().len();
        if call(Syscall::Flock.raw(), a1(fd, LOCK_EX)) != Some(0) {
            return Err("flock failed");
        }
        store_through_mapping(fd)?;
        // Who opens the copy finds the lock that was taken before there was one.
        let other = open(c"/abi-ovw/file", O_RDWR)?;
        let taken = call(Syscall::Flock.raw(), a1(other, LOCK_EX | LOCK_NB));
        close(other);
        if taken != Some(EAGAIN) {
            return Err("a file was locked twice as it was copied up between");
        }
        if call(Syscall::Flock.raw(), a1(fd, LOCK_UN)) != Some(0)
            || crate::fd::locks::snapshot().len() != locks
        {
            return Err("a lock outlived its unlock when the file was copied up between");
        }
        if &head(c"/abi-ovw-own/lower/file")? != b"data" {
            return Err("a store to a shared mapping changed the lower file");
        }
        if &head(c"/abi-ovw/file")? != b"MMAP" || &head(c"/abi-ovw-own/upper/file")? != b"MMAP" {
            return Err("a store to a shared mapping is not in the file");
        }
        close(fd);

        // A file whose name is gone, opened again through its descriptor.
        let held = open(c"/abi-ovw/gone", 0)?;
        if call_unlink(c"/abi-ovw/gone".as_ptr() as u64) != Some(0) {
            return Err("unlink failed");
        }
        let link = alloc::format!("/proc/self/fd/{held}\0");
        let link = CStr::from_bytes_with_nul(link.as_bytes()).map_err(|_| "a bad link")?;
        let again = open(link, O_RDWR)?;
        store_through_mapping(again)?;
        if &head(c"/abi-ovw-own/lower/gone")? != b"data" {
            return Err("a store to a mapping of a deleted file changed the lower one");
        }
        let mut bytes = [0u8; 4];
        let args = a3(held, bytes.as_mut_ptr() as u64, bytes.len() as u64, 0);
        if call(Syscall::Pread64.raw(), args) != Some(4) || &bytes != b"MMAP" {
            return Err("the deleted file does not hold what was stored to it");
        }
        close(again);
        close(held);
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_overlay_shared_mapping_leaves_lower);
