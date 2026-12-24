// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what a change to a file's contents or owner
//! takes from the file (`file_remove_privs`, `do_truncate`, `chown_common`),
//! where a write to a file opened with O_APPEND goes, and what the append-only
//! and immutable flags keep as it is (`IS_APPEND`, `IS_IMMUTABLE`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat};

use crate::abi_test_support::*;

const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_IMMUTABLE_FL: u32 = 0x10;
const FS_APPEND_FL: u32 = 0x20;
/// An id that chown(2) leaves alone.
const NO_CHANGE: u64 = 0xffff_ffff;

const MOUNT: &str = "/abi-file-privs";
const FILE: &CStr = c"/abi-file-privs/f";
const SOURCE: &CStr = c"/abi-file-privs/src";
const SEEDS: &[(&str, &[u8])] = &[("f", b"0123456789"), ("src", b"source")];

const CAPS: &CStr = c"security.capability";
const NOTE: &CStr = c"user.note";
/// `struct vfs_ns_cap_data` of revision 2: cap_net_raw+ep.
const CAPS_VALUE: [u8; 20] = [
    1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}

fn open(path: &CStr, flags: u64) -> Result<u64, &'static str> {
    match call_open(at(path), flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open failed"),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn set_xattr(name: &CStr, value: &[u8]) -> Result<(), &'static str> {
    let args = a4(
        at(FILE),
        at(name),
        value.as_ptr() as u64,
        value.len() as u64,
        0,
    );
    if call(Syscall::Setxattr.raw(), args) != Some(0) {
        return Err("setxattr failed");
    }
    Ok(())
}

/// The length of the attribute, or the errno.
fn xattr_len(name: &CStr) -> Option<i64> {
    call(Syscall::Getxattr.raw(), a3(at(FILE), at(name), 0, 0))
}

fn mode_of(path: &CStr) -> Option<u32> {
    let mut stat = [0u8; STAT_SIZE];
    (call_stat(at(path), stat.as_mut_ptr() as u64) == Some(0)).then(|| stat_mode(&stat) & 0o7777)
}

/// Whether the file now holds `want` and nothing after it.
fn holds(fd: u64, want: &[u8]) -> bool {
    let mut buf = [0u8; 32];
    let args = a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    call(Syscall::Pread64.raw(), args) == Some(want.len() as i64) && buf.starts_with(want)
}

fn set_flags(fd: u64, flags: u32) -> Result<(), &'static str> {
    let args = a2(fd, FS_IOC_SETFLAGS, &raw const flags as u64);
    if call(Syscall::Ioctl.raw(), args) != Some(0) {
        return Err("FS_IOC_SETFLAGS failed");
    }
    Ok(())
}

// Each changes the file, which `fd` has open for reading and writing. `src` has
// another file open.

type Change = fn(fd: u64, src: u64) -> Option<i64>;

const BYTES: &CStr = c"ab";

fn write(fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Write.raw(), a2(fd, at(BYTES), 2))
}

fn writev(fd: u64, _src: u64) -> Option<i64> {
    let iov = [at(BYTES), 2];
    call(Syscall::Writev.raw(), a2(fd, iov.as_ptr() as u64, 1))
}

fn pwrite(fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Pwrite64.raw(), a3(fd, at(BYTES), 2, 0))
}

fn pwritev(fd: u64, _src: u64) -> Option<i64> {
    let iov = [at(BYTES), 2];
    call(Syscall::Pwritev.raw(), a3(fd, iov.as_ptr() as u64, 1, 0))
}

fn sendfile(fd: u64, src: u64) -> Option<i64> {
    let mut from = 0u64;
    call(
        Syscall::Sendfile.raw(),
        a3(fd, src, &raw mut from as u64, 2),
    )
}

fn splice(fd: u64, _src: u64) -> Option<i64> {
    let mut pipe = [0i32; 2];
    if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0) {
        return None;
    }
    let [reader, writer] = pipe.map(|end| end as u64);
    let _ = write(writer, 0);
    let mut to = 0u64;
    let args = a5(reader, 0, fd, &raw mut to as u64, 2, 0);
    let spliced = call(Syscall::Splice.raw(), args);
    close(reader);
    close(writer);
    spliced
}

fn copy_file_range(fd: u64, src: u64) -> Option<i64> {
    let (mut from, mut to) = (0u64, 0u64);
    let args = a5(src, &raw mut from as u64, fd, &raw mut to as u64, 2, 0);
    call(Syscall::CopyFileRange.raw(), args)
}

fn fallocate(fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Fallocate.raw(), a3(fd, 0, 0, 64))
}

fn ftruncate(fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Ftruncate.raw(), a1(fd, 1))
}

fn truncate(_fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Truncate.raw(), a1(at(FILE), 1))
}

fn open_truncated(_fd: u64, _src: u64) -> Option<i64> {
    let fd = call_open(at(FILE), O_WRONLY | O_TRUNC)?;
    if fd >= 0 {
        close(fd as u64);
    }
    Some(fd)
}

fn chown(_fd: u64, _src: u64) -> Option<i64> {
    call_chown(at(FILE), 0, 0)
}

fn fchown(fd: u64, _src: u64) -> Option<i64> {
    call(Syscall::Fchown.raw(), a2(fd, 0, 0))
}

/// Everything that writes at a place in the file, with what it means when the
/// file kept what it should have lost.
const WRITES: [(&str, Change); 7] = [
    ("the file kept it over write(2)", write),
    ("the file kept it over writev(2)", writev),
    ("the file kept it over pwrite64(2)", pwrite),
    ("the file kept it over pwritev(2)", pwritev),
    ("the file kept it over sendfile(2)", sendfile),
    ("the file kept it over splice(2)", splice),
    ("the file kept it over copy_file_range(2)", copy_file_range),
];

/// What else changes the file.
const OTHER_CHANGES: [(&str, Change); 7] = [
    ("the file kept it over fallocate(2)", fallocate),
    ("the file kept it over ftruncate(2)", ftruncate),
    ("the file kept it over truncate(2)", truncate),
    ("the file kept it over an open with O_TRUNC", open_truncated),
    // Now it is empty.
    (
        "the empty file kept it over an open with O_TRUNC",
        open_truncated,
    ),
    ("the file kept it over chown(2)", chown),
    ("the file kept it over fchown(2)", fchown),
];

/// Capabilities are given to what is in the file, so a change takes them, also
/// when root makes it, and through a descriptor that has written before.
/// Whatever else is with the file stays.
fn smoke_abi_file_privs_change_drops_file_caps() -> TestResult {
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let (fd, src) = (open(FILE, O_RDWR)?, open(SOURCE, 0)?);
        set_xattr(NOTE, b"kept")?;
        for (kept, change) in WRITES.into_iter().chain(OTHER_CHANGES) {
            set_xattr(CAPS, &CAPS_VALUE)?;
            if xattr_len(CAPS) != Some(CAPS_VALUE.len() as i64) {
                return Err("the capabilities just given are not there");
            }
            if change(fd, src).is_none_or(|result| result < 0) {
                return Err("a change that root may make failed");
            }
            if xattr_len(CAPS) != Some(ENODATA) {
                return Err(kept);
            }
        }
        if xattr_len(NOTE) != Some(4) {
            return Err("a change took an attribute that is not a privilege");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_change_drops_file_caps
);

/// A file that is given capabilities again whenever some of it is written.
#[derive(Default)]
struct GivenCaps {
    has: AtomicBool,
    /// Something was written while it had them.
    kept: AtomicBool,
}

impl FileOps for GivenCaps {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            if self.has.swap(true, Ordering::AcqRel) {
                self.kept.store(true, Ordering::Release);
            }
            crate::fd::note_file_caps_given(Some(self.ino()));
            Ok(buf.len())
        })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        core::ptr::from_ref(self) as u64
    }

    fn get_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if self.has.load(Ordering::Acquire) {
                Ok(CAPS_VALUE.to_vec())
            } else {
                Err(FsError::NoData)
            }
        })
    }

    fn remove_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.has.store(false, Ordering::Release);
            Ok(())
        })
    }
}

/// A write that takes more than one step has none of them go into a file with
/// capabilities, also when it is given some on the way.
fn smoke_abi_file_privs_every_step_drops_file_caps() -> TestResult {
    const LEN: usize = 3 * 64 * 1024;
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let bytes = alloc::vec![0u8; LEN];
        let (buf, len) = (bytes.as_ptr() as u64, LEN as u64);
        let iov = [buf, len];
        let iov = iov.as_ptr() as u64;
        let writes = [
            (Syscall::Write, [buf, len, 0]),
            (Syscall::Writev, [iov, 1, 0]),
            (Syscall::Pwrite64, [buf, len, 0]),
            (Syscall::Pwritev, [iov, 1, 0]),
        ];
        for (syscall, [from, count, pos]) in writes {
            let file = Arc::new(GivenCaps::default());
            let entry = crate::fd::FdEntry {
                ops: file.clone(),
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR,
            };
            let fd = crate::fd::install(FAKE_TASK, entry).ok_or("the file was not installed")?;
            if call(syscall.raw(), a3(u64::from(fd), from, count, pos)) != Some(LEN as i64) {
                return Err("a long write was not complete");
            }
            if file.kept.load(Ordering::Acquire) {
                return Err("a later part of a write left the file its capabilities");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_every_step_drops_file_caps
);

/// `fallocate` refuses a mode that the filesystem does not have before it
/// changes anything, so the file keeps its privileges.
fn smoke_abi_file_privs_refused_fallocate_drops_nothing() -> TestResult {
    const FALLOC_FL_COLLAPSE_RANGE: u64 = 0x08;
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let fd = open(FILE, O_RDWR)?;
        set_xattr(CAPS, &CAPS_VALUE)?;
        let args = a3(fd, FALLOC_FL_COLLAPSE_RANGE, 0, 4096);
        if call(Syscall::Fallocate.raw(), args) != Some(EOPNOTSUPP) {
            return Err("tmpfs does not refuse FALLOC_FL_COLLAPSE_RANGE");
        }
        if xattr_len(CAPS) != Some(CAPS_VALUE.len() as i64) {
            return Err("a refused fallocate took the file's capabilities");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_refused_fallocate_drops_nothing
);

/// Without CAP_FSETID every change takes the set-user-ID and set-group-ID bits
/// of a program. With it, a write leaves them.
fn smoke_abi_file_privs_change_drops_mode_bits() -> TestResult {
    let result = with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let (fd, src) = (open(FILE, O_RDWR)?, open(SOURCE, 0)?);
        for (_, change) in WRITES {
            if call_chmod(at(FILE), 0o6755) != Some(0) {
                return Err("chmod failed");
            }
            if change(fd, src).is_none_or(|result| result < 0) {
                return Err("a write that root may make failed");
            }
            if mode_of(FILE) != Some(0o6755) {
                return Err("a write with CAP_FSETID took the mode bits");
            }
        }
        // The owner of the file, with no capabilities.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        for (kept, change) in WRITES.into_iter().chain(OTHER_CHANGES) {
            if call_chmod(at(FILE), 0o6755) != Some(0) || mode_of(FILE) != Some(0o6755) {
                return Err("the owner could not set the mode bits");
            }
            if change(fd, src).is_none_or(|result| result < 0) {
                return Err("a change that the owner may make failed");
            }
            if mode_of(FILE) != Some(0o755) {
                return Err(kept);
            }
        }
        Ok(())
    });
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_change_drops_mode_bits
);

/// A chown that asks for no change is anyone's to make, but the set-user-ID bit
/// that goes with it is the owner's.
fn smoke_abi_file_privs_chown_by_another() -> TestResult {
    let result = with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        set_xattr(CAPS, &CAPS_VALUE)?;
        if call_chmod(at(FILE), 0o4755) != Some(0) {
            return Err("chmod failed");
        }
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if call_chown(at(FILE), NO_CHANGE, NO_CHANGE) != Some(EPERM)
            || call_chown(at(SOURCE), NO_CHANGE, NO_CHANGE) != Some(0)
            || call_chown(at(SOURCE), 1000, NO_CHANGE) != Some(EPERM)
        {
            return Err("a chown by another user did not answer as on Linux");
        }
        if mode_of(FILE) != Some(0o4755) || xattr_len(CAPS) != Some(CAPS_VALUE.len() as i64) {
            return Err("another user's chown took a privilege from the file");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_chown_by_another
);

/// A file opened with O_APPEND takes a pwrite at its end, whatever the position
/// says; another descriptor's goes where it says, also once the file is
/// append-only, but there is no new one then.
fn smoke_abi_file_privs_pwrite_appends() -> TestResult {
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let (appending, plain) = (open(FILE, O_RDWR | O_APPEND)?, open(FILE, O_RDWR)?);
        if pwrite(appending, 0) != Some(2) || !holds(plain, b"0123456789ab") {
            return Err("pwrite64 through O_APPEND did not append");
        }
        if pwritev(appending, 0) != Some(2) || !holds(plain, b"0123456789abab") {
            return Err("pwritev through O_APPEND did not append");
        }
        if pwrite(plain, 0) != Some(2) || !holds(plain, b"ab23456789abab") {
            return Err("pwrite64 without O_APPEND did not go to its position");
        }
        set_flags(plain, FS_APPEND_FL)?;
        let results = [
            pwrite(appending, 0),
            pwritev(appending, 0),
            write(appending, 0),
        ];
        let kept = holds(plain, b"ab23456789ababababab");
        // The flag is asked for at open.
        let late = call_open(at(FILE), O_RDWR);
        let early = [
            pwrite(plain, 0),
            pwritev(plain, 0),
            write(plain, 0),
            writev(plain, 0),
        ];
        let truncated = ftruncate(plain, 0);
        set_flags(plain, 0)?;
        if results != [Some(2); 3] || !kept {
            return Err("an append-only file did not grow by what was written");
        }
        if late != Some(EPERM) || truncated != Some(EPERM) {
            return Err("an append-only file was opened for writing anywhere, or truncated");
        }
        if early != [Some(2); 4] {
            return Err("a descriptor from before the flag no longer writes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_pwrite_appends
);

/// An immutable file stays as it is through a descriptor that was opened for
/// writing before it became immutable, and can be written again afterwards.
fn smoke_abi_file_privs_immutable_refuses_every_write() -> TestResult {
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        let (fd, src) = (open(FILE, O_RDWR)?, open(SOURCE, 0)?);
        set_flags(fd, FS_IMMUTABLE_FL)?;
        let refused = WRITES
            .iter()
            .all(|(_, change)| change(fd, src) == Some(EPERM));
        let kept = holds(fd, b"0123456789");
        set_flags(fd, 0)?;
        if !refused {
            return Err("a write to an immutable file is not EPERM");
        }
        if !kept {
            return Err("an immutable file changed");
        }
        if pwrite(fd, 0) != Some(2) || !holds(fd, b"ab23456789") {
            return Err("a file that is no longer immutable was not written");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_immutable_refuses_every_write
);

/// `do_mmap`: no shared mapping of an append-only file through a descriptor
/// that is open for writing, whatever protection it starts with.
fn smoke_abi_file_privs_append_only_shared_mapping() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_SHARED: u64 = 1;
    const MAP_PRIVATE: u64 = 2;
    fn map(fd: u64, kind: u64) -> i64 {
        call(Syscall::Mmap.raw(), a5(0, 4096, PROT_READ, kind, fd, 0)).unwrap_or(-1)
    }
    with_memfs(MOUNT, "abi-file-privs", SEEDS, || {
        install_test_address_space()?;
        let (appending, reading) = (open(FILE, O_RDWR | O_APPEND)?, open(FILE, 0)?);
        set_flags(reading, FS_APPEND_FL)?;
        let shared = map(appending, MAP_SHARED);
        let others = [map(appending, MAP_PRIVATE), map(reading, MAP_SHARED)];
        set_flags(reading, 0)?;
        if shared != EACCES {
            return Err("a writable descriptor of an append-only file was mapped shared");
        }
        if others.iter().any(|&address| address < 0) || map(appending, MAP_SHARED) < 0 {
            return Err("a mapping that cannot change an append-only file was refused");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/file-privs",
    smoke_abi_file_privs_append_only_shared_mapping
);
