// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Raw POSIX fd C-ABI: `open` / `close` / `read` / `write` /
//! `lseek` / `unlink`.
//!
//! These are the C-linkable shapes a real C consumer expects to find
//! by these exact names. The narf-libc crate already exposes
//! Rust-shaped helpers in `fd.rs` and `stdio.rs`; this module is the
//! `extern "C"` mirror so a C source file can `#include <unistd.h>`-
//! shaped declarations and link straight against narf-libc.
//!
//! Each entry delegates into `narf_user_runtime`. None of them honour
//! `flags` / `mode` yet — open(2) ignores both and routes to the
//! absolute-path opener, matching what the kernel currently models.
//!
//! Pointer-shaped path arguments are walked as NUL-terminated C
//! strings via `cstr_len` — narf-libc cannot rely on Rust's `&str`
//! shape across a C boundary.

#![allow(non_camel_case_types)]

use crate::errno::set_errno;

pub type c_char = i8;
pub type c_int = i32;
pub type c_void = core::ffi::c_void;
pub type ssize_t = isize;
pub type off_t = i64;
pub type mode_t = u32;

// SEEK_* whence constants. Mirrors `<unistd.h>`.
pub const SEEK_SET: c_int = 0;
pub const SEEK_CUR: c_int = 1;
pub const SEEK_END: c_int = 2;

// Open flags. Numeric values match Linux so a libc consumer's
// `<fcntl.h>` lines up. Today the kernel only honours `O_CREAT`;
// the rest are accepted and ignored.
pub const O_RDONLY: c_int = 0o0;
pub const O_WRONLY: c_int = 0o1;
pub const O_RDWR: c_int = 0o2;
pub const O_CREAT: c_int = 0o100;
pub const O_TRUNC: c_int = 0o1000;
pub const O_APPEND: c_int = 0o2000;

/// Walk `p` until the NUL terminator and return the byte length.
/// Caller is responsible for ensuring `p` is a valid C string.
#[inline]
unsafe fn cstr_len(p: *const c_char) -> usize {
    let mut n = 0usize;
    // SAFETY: caller contract — `p` is a NUL-terminated C string,
    // so the walk terminates within the string's allocation.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
    }
    n
}

/// Build a `&str` view over a C string. Returns an empty slice if
/// the bytes aren't valid UTF-8 — that surfaces as a kernel
/// rejection on path-shaped syscalls, which matches the relibc
/// "garbage in, EINVAL out" behaviour.
///
/// # Safety
/// `p` must be a valid NUL-terminated C string for the duration of
/// the returned borrow.
#[inline]
pub(crate) unsafe fn cstr_to_str<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    // SAFETY: caller contract — see fn doc.
    let len = unsafe { cstr_len(p) };
    // SAFETY: same — `p` points at `len` valid bytes.
    let bytes = unsafe { core::slice::from_raw_parts(p as *const u8, len) };
    core::str::from_utf8(bytes).unwrap_or("")
}

/// `open(path, flags, mode)` — issue Linux `openat(AT_FDCWD, ...)`.
/// The kernel's Linux-compat syscall table owns the architecture's `open`
/// number, so using the legacy NARF `(ptr, len, mount, mount_len, flags)`
/// shape here would misread `len` as the access mode. Return `-1` and preserve
/// the kernel's exact errno through the libc TLS slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn open(path: *const c_char, flags: c_int, mode: mode_t) -> c_int {
    if path.is_null() {
        set_errno(14); // EFAULT
        return -1;
    }
    // SAFETY: caller contract keeps the NUL-terminated pathname live for the
    // syscall. `openat` uses the Linux ABI on both supported architectures.
    let raw = unsafe {
        narf_user_runtime::syscall4_raw(
            narf_user_runtime::SYS_OPENAT,
            (-100i64) as u64, // AT_FDCWD
            path as u64,
            flags as i64 as u64,
            mode as u64,
        )
    };
    let signed = raw as i64;
    if signed < 0 {
        set_errno((-signed) as i32);
        -1
    } else {
        signed as c_int
    }
}

/// `close(fd)` — POSIX-shaped. Returns 0 on success, -1 on failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    match narf_user_runtime::close(fd as u32) {
        Ok(()) => 0,
        Err(()) => -1,
    }
}

/// `read(fd, buf, count)` — POSIX-shaped. Returns the number of
/// bytes read, or -1 on bad fd. The kernel surface returns a usize
/// today; we cast to ssize_t so `-1` is representable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: usize) -> ssize_t {
    if fd < 0 || buf.is_null() {
        return -1;
    }
    // SAFETY: caller-supplied buffer of `count` bytes.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, count) };
    narf_user_runtime::read(fd as u32, slice) as ssize_t
}

/// `write(fd, buf, count)` — POSIX-shaped. Returns the number of
/// bytes written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: usize) -> ssize_t {
    if fd < 0 || buf.is_null() {
        return -1;
    }
    // SAFETY: caller-supplied buffer of `count` bytes.
    let slice = unsafe { core::slice::from_raw_parts(buf as *const u8, count) };
    narf_user_runtime::write(fd as u32, slice) as ssize_t
}

/// `lseek(fd, offset, whence)` — POSIX-shaped. Returns the new
/// offset on success or -1 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t {
    if fd < 0 {
        return -1;
    }
    narf_user_runtime::lseek(fd as u32, offset, whence as u32)
}

/// `unlink(path)` — POSIX-shaped. Returns 0 on success, -1 on
/// failure. Routes through the kernel to `DirOps::unlink` on the
/// parent directory; FSes that don't implement removal surface -1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unlink(path: *const c_char) -> c_int {
    // SAFETY: caller contract — `path` is a NUL-terminated C string.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::unlink(s)
}

/// `mkdir(path, mode)` — POSIX-shaped. Returns 0 / -1. `mode` is
/// accepted and ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkdir(path: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: caller contract — `path` is a NUL-terminated C string.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::mkdir(s, mode)
}

/// `rmdir(path)` — POSIX-shaped. Returns 0 / -1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rmdir(path: *const c_char) -> c_int {
    // SAFETY: caller contract.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::rmdir(s)
}

/// `access(path, mode)` — test whether `path` is reachable. The
/// `mode` bitmask (`F_OK = 0`, `R_OK = 4`, `W_OK = 2`, `X_OK = 1`)
/// is accepted but only `F_OK` is honoured today: NARF has no
/// per-file permission bits in the kernel surface, so `R_OK` /
/// `W_OK` / `X_OK` are treated as `F_OK` (existence implies all
/// access). Returns 0 if reachable, -1 otherwise.
///
/// # Safety
/// `path` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn access(path: *const c_char, mode: c_int) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminated string.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::access(s, mode)
}

/// `getpagesize()` — POSIX-deprecated but still common. NARF uses
/// 4 KiB pages on every target.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getpagesize() -> c_int {
    4096
}

/// `ftruncate(fd, len)` — resize the file backing `fd` to `len`
/// bytes. Returns 0 on success, -1 on bad fd or read-only FS.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftruncate(fd: c_int, len: off_t) -> c_int {
    if fd < 0 || len < 0 {
        return -1;
    }
    narf_user_runtime::ftruncate(fd as u32, len as u64)
}

pub const FALLOC_FL_KEEP_SIZE: c_int = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: c_int = 0x02;
pub const FALLOC_FL_ZERO_RANGE: c_int = 0x10;
pub const FALLOC_FL_COLLAPSE_RANGE: c_int = 0x08;

/// `fallocate(fd, mode, offset, len)` — Linux preallocation /
/// hole-management. NARF honours mode 0 (extend + zero-fill) and
/// FALLOC_FL_ZERO_RANGE; other modes return -1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fallocate(fd: c_int, mode: c_int, offset: off_t, len: off_t) -> c_int {
    if fd < 0 || offset < 0 || len < 0 {
        return -1;
    }
    narf_user_runtime::fallocate(fd as u32, mode as u32, offset as u64, len as u64)
}

/// `posix_fallocate(fd, offset, len)` — POSIX-shaped flavour
/// (mode = 0). Returns 0 on success or a positive errno value
/// on error (POSIX inverts the convention).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_fallocate(fd: c_int, offset: off_t, len: off_t) -> c_int {
    if fd < 0 || offset < 0 || len < 0 {
        return 22;
    } // EINVAL
    let r = narf_user_runtime::fallocate(fd as u32, 0, offset as u64, len as u64);
    if r == -1 {
        5
    } else {
        0
    } // EIO on failure
}

/// `readlink(path, buf, bufsiz)` — read a symlink target. Now
/// backed by SYS_READLINK / SYS_SYMLINK; NARF supports symlinks via
/// MemFs. Returns the byte count copied (≤ `bufsiz`) on success,
/// -1 if `path` doesn't resolve to a symlink entry.
///
/// # Safety
/// `path` must be NUL-terminated; `buf` must be writable for
/// `bufsiz` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn readlink(path: *const c_char, buf: *mut c_char, bufsiz: usize) -> ssize_t {
    if path.is_null() || buf.is_null() || bufsiz == 0 {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    // SAFETY: caller-asserted writable region.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, bufsiz) };
    narf_user_runtime::readlink(s, slice) as ssize_t
}

/// `symlink(target, linkpath)` — create a symlink. Now backed by
/// SYS_READLINK / SYS_SYMLINK; NARF supports symlinks via MemFs.
/// Returns 0 on success, -1 on duplicate or unmounted parent.
///
/// # Safety
/// Both pointers must be NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symlink(target: *const c_char, linkpath: *const c_char) -> c_int {
    if target.is_null() || linkpath.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminators.
    let t = unsafe { cstr_to_str(target) };
    // SAFETY: Valid memory or trusted environment
    let l = unsafe { cstr_to_str(linkpath) };
    narf_user_runtime::symlink(t, l)
}

/// `link(old, new)` — hard link. NARF has no hard-link surface;
/// stub returning -1 so consumers fall back to copy.
///
/// # Safety
/// Both pointers must be NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn link(_old: *const c_char, _new: *const c_char) -> c_int {
    -1
}

/// `fchmod(fd, mode)` — accept the new mode. NARF has no per-file
/// permission enforcement; round-trip is structural.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fchmod(fd: c_int, mode: u32) -> c_int {
    if fd < 0 {
        return -1;
    }
    narf_user_runtime::fchmod(fd as u32, mode)
}

/// `fchown(fd, uid, gid)` — accept the new owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fchown(fd: c_int, uid: u32, gid: u32) -> c_int {
    if fd < 0 {
        return -1;
    }
    narf_user_runtime::fchown(fd as u32, uid, gid)
}

/// `chown(path, uid, gid)` — path-keyed owner setter via
/// open + fchown + close. Same structural-only semantics.
///
/// # Safety
/// `path` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chown(path: *const c_char, uid: u32, gid: u32) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::chown(s, uid, gid)
}

/// `lchown(path, uid, gid)` — like chown but doesn't follow
/// symlinks. NARF has no symlink support; alias of chown.
///
/// # Safety
/// See [`chown`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lchown(path: *const c_char, uid: u32, gid: u32) -> c_int {
    // SAFETY: forwarded.
    unsafe { chown(path, uid, gid) }
}

pub const AT_FDCWD: c_int = -100;

pub const AT_REMOVEDIR: c_int = 0x200;

/// `unlinkat(dirfd, path, flags)` — Linux `*at(2)` variant.
/// Honours AT_REMOVEDIR (route to rmdir).
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unlinkat(dirfd: c_int, path: *const c_char, flags: c_int) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::unlinkat(dirfd, s, flags)
}

/// `mkdirat(dirfd, path, mode)` — Linux `*at(2)` variant.
///
/// # Safety
/// See [`unlinkat`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkdirat(dirfd: c_int, path: *const c_char, mode: mode_t) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::mkdirat(dirfd, s, mode)
}

/// `renameat(old_dirfd, old, new_dirfd, new)` — Linux `*at(2)`.
///
/// # Safety
/// Both pointers must be NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn renameat(
    old_dirfd: c_int,
    old: *const c_char,
    new_dirfd: c_int,
    new: *const c_char,
) -> c_int {
    if old.is_null() || new.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminators.
    let o = unsafe { cstr_to_str(old) };
    // SAFETY: Valid memory or trusted environment
    let n = unsafe { cstr_to_str(new) };
    narf_user_runtime::renameat(old_dirfd, o, new_dirfd, n)
}

/// `symlinkat(target, dirfd, linkpath)` — Linux `*at(2)` variant
/// of symlink. dirfd is ignored; linkpath must be absolute. Returns
/// 0 on success, -1 on failure.
///
/// # Safety
/// Both pointers must be NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn symlinkat(
    target: *const c_char,
    dirfd: c_int,
    linkpath: *const c_char,
) -> c_int {
    if target.is_null() || linkpath.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminators.
    let t = unsafe { cstr_to_str(target) };
    // SAFETY: Valid memory or trusted environment
    let l = unsafe { cstr_to_str(linkpath) };
    narf_user_runtime::symlinkat(t, dirfd, l)
}

/// `readlinkat(dirfd, path, buf, bufsiz)` — Linux `*at(2)` variant
/// of readlink. dirfd is ignored; path must be absolute. Returns
/// the byte count copied on success, -1 on lookup failure.
///
/// # Safety
/// `path` must be NUL-terminated; `buf` must be writable for
/// `bufsiz` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn readlinkat(
    dirfd: c_int,
    path: *const c_char,
    buf: *mut c_char,
    bufsiz: usize,
) -> ssize_t {
    if path.is_null() || buf.is_null() || bufsiz == 0 {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    // SAFETY: caller-asserted writable region.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, bufsiz) };
    narf_user_runtime::readlinkat(dirfd, s, slice) as ssize_t
}

/// `openat(dirfd, path, flags, mode)` — Linux `*at(2)` variant
/// of open. dirfd is ignored; path must be absolute. Returns the
/// new fd, or -1 on failure.
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openat(
    dirfd: c_int,
    path: *const c_char,
    flags: c_int,
    mode: mode_t,
) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    match narf_user_runtime::openat(dirfd, s, flags as u64, mode) {
        Some(fd) => fd as c_int,
        None => -1,
    }
}

/// `faccessat(dirfd, path, mode, flags)` — Linux `*at(2)` variant
/// of access. dirfd is ignored; path must be absolute.
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn faccessat(
    dirfd: c_int,
    path: *const c_char,
    mode: c_int,
    flags: c_int,
) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::faccessat(dirfd, s, mode as u32, flags)
}

/// `fchmodat(dirfd, path, mode, flags)` — Linux `*at(2)` variant.
/// `dirfd` is ignored (NARF has no directory-fd type); path must
/// be absolute.
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fchmodat(
    dirfd: c_int,
    path: *const c_char,
    mode: u32,
    flags: c_int,
) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::fchmodat(dirfd, s, mode, flags)
}

/// `fchownat(dirfd, path, uid, gid, flags)` — Linux `*at(2)`.
///
/// # Safety
/// See [`fchmodat`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fchownat(
    dirfd: c_int,
    path: *const c_char,
    uid: u32,
    gid: u32,
    flags: c_int,
) -> c_int {
    if path.is_null() {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::fchownat(dirfd, s, uid, gid, flags)
}

/// `fsync(fd)` — request a flush of buffered writes. NARF FSes
/// are in-memory so the call is structural.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fsync(fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    narf_user_runtime::fsync(fd as u32)
}

/// `fdatasync(fd)` — POSIX shape; identical to [`fsync`] under
/// our model.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fdatasync(fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    narf_user_runtime::fdatasync(fd as u32)
}

/// `sync()` — commit every filesystem's dirty data (`sync(2)`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sync() {
    narf_user_runtime::sync();
}

/// `pread(fd, buf, count, offset)` — read at the explicit offset
/// without changing the fd's per-position cursor.
///
/// # Safety
/// `buf` must be writable for `count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pread(
    fd: c_int,
    buf: *mut c_void,
    count: usize,
    offset: off_t,
) -> ssize_t {
    if fd < 0 || buf.is_null() || offset < 0 {
        return -1;
    }
    // SAFETY: caller-supplied writable region.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, count) };
    narf_user_runtime::pread(fd as u32, slice, offset as u64) as ssize_t
}

/// `pwrite(fd, buf, count, offset)` — write at the explicit offset.
///
/// # Safety
/// `buf` must be readable for `count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pwrite(
    fd: c_int,
    buf: *const c_void,
    count: usize,
    offset: off_t,
) -> ssize_t {
    if fd < 0 || buf.is_null() || offset < 0 {
        return -1;
    }
    // SAFETY: caller-supplied readable region.
    let slice = unsafe { core::slice::from_raw_parts(buf as *const u8, count) };
    narf_user_runtime::pwrite(fd as u32, slice, offset as u64) as ssize_t
}

/// `truncate(path, len)` — POSIX path-based resize.
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn truncate(path: *const c_char, len: off_t) -> c_int {
    if path.is_null() || len < 0 {
        return -1;
    }
    // SAFETY: caller-asserted NUL-terminator.
    let s = unsafe { cstr_to_str(path) };
    narf_user_runtime::truncate(s, len as u64)
}

/// `gethostname(buf, len)` — copy the kernel hostname, NUL-
/// terminated, into `buf`. Returns 0 on success, -1 if `len` is
/// too small for the name + NUL.
///
/// # Safety
/// `buf` must be writable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gethostname(buf: *mut c_char, len: usize) -> c_int {
    if buf.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: caller-supplied writable buffer.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf as *mut u8, len) };
    if narf_user_runtime::gethostname(slice) < 0 {
        -1
    } else {
        0
    }
}

/// `sethostname(buf, len)` — replace the kernel hostname.
///
/// # Safety
/// `buf` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sethostname(buf: *const c_char, len: usize) -> c_int {
    if buf.is_null() || len == 0 {
        return -1;
    }
    // SAFETY: caller-supplied readable buffer.
    let bytes = unsafe { core::slice::from_raw_parts(buf as *const u8, len) };
    let s = match core::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return -1,
    };
    narf_user_runtime::sethostname(s)
}

// ── sysconf ──────────────────────────────────────────────────────
//
// Glibc enumerates dozens of `_SC_*` codes; we honour the load-
// bearing handful and return -1 for everything else (POSIX-correct
// for "value indeterminate").

pub const _SC_PAGESIZE: c_int = 30;
pub const _SC_PAGE_SIZE: c_int = 30; // glibc alias
pub const _SC_OPEN_MAX: c_int = 4;
pub const _SC_CLK_TCK: c_int = 2;
pub const _SC_NPROCESSORS_ONLN: c_int = 84;
pub const _SC_NPROCESSORS_CONF: c_int = 83;
pub const _SC_PHYS_PAGES: c_int = 85;

/// `sysconf(name)` — runtime configurable-system-value query.
/// Returns -1 for unsupported codes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sysconf(name: c_int) -> i64 {
    match name {
        _SC_PAGESIZE => 4096,
        _SC_OPEN_MAX => 256,
        _SC_CLK_TCK => 100,
        _SC_NPROCESSORS_ONLN | _SC_NPROCESSORS_CONF => 1,
        _SC_PHYS_PAGES => -1,
        _ => -1,
    }
}

/// `rename(old, new)` — POSIX-shaped. Returns 0 / -1. Cross-
/// directory rename is unsupported (kernel rejects with -1 unless
/// both paths share the same parent directory).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int {
    // SAFETY: caller contract.
    let o = unsafe { cstr_to_str(oldpath) };
    // SAFETY: Valid memory or trusted environment
    let n = unsafe { cstr_to_str(newpath) };
    narf_user_runtime::rename(o, n)
}

/// `creat(path, mode)` — POSIX legacy helper. Equivalent to
/// `open(path, O_WRONLY | O_CREAT | O_TRUNC, mode)`. Returns the
/// new fd or -1 on failure.
///
/// Reference: musl `src/fcntl/creat.c`.
///
/// # Safety
/// `path` must be a NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn creat(path: *const c_char, mode: mode_t) -> c_int {
    // SAFETY: forwarded to `open` which validates `path`.
    unsafe { open(path, O_WRONLY | O_CREAT | O_TRUNC, mode) }
}

/// `dup3(oldfd, newfd, flags)` — Linux dup3(2). Same as `dup2`
/// but atomically applies `O_CLOEXEC` when bit 0x80000 is set in
/// `flags`. EINVAL on `oldfd == newfd`.
///
/// Reference: musl `src/unistd/dup3.c`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int {
    if oldfd < 0 || newfd < 0 || oldfd == newfd {
        crate::errno::set_errno(crate::errno::EINVAL);
        return -1;
    }
    match narf_user_runtime::dup3(oldfd as u32, newfd as u32, flags as u32) {
        Some(n) => n as c_int,
        None => {
            crate::errno::set_errno(9); // EBADF
            -1
        }
    }
}

/// `getdents64(fd, dirp, count)` — Linux readdir-on-fd primitive.
/// Today NARF doesn't keep a per-fd directory cursor; we emulate
/// by snapshotting the fd's bound path (via fstat-style probing)
/// once and walking via SYS_LISTDIR. For Stage-4 callers that
/// just need a non-zero "I read some entries" answer we return
/// 0 (end-of-directory) — a real implementation lands when the
/// kernel grows a directory fd type.
///
/// # Safety
/// `dirp` must be writable for `count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getdents64(fd: c_int, dirp: *mut c_void, count: usize) -> ssize_t {
    if fd < 0 || dirp.is_null() || count == 0 {
        return -1;
    }
    // NARF has no per-fd directory cursor surface today; report EOD.
    0
}

/// Linux `statx` flag bits (subset honoured today).
pub const AT_EMPTY_PATH: c_int = 0x1000;
pub const AT_NO_AUTOMOUNT: c_int = 0x800;
pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
pub const STATX_BASIC_STATS: u32 = 0x07FF;

/// `struct statx_timestamp` — match Linux uapi.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct statx_timestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

/// `struct statx` — Linux statx(2) result. We fill a subset and
/// zero the rest; consumers that probe `stx_mask` see which fields
/// are valid.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: statx_timestamp,
    pub stx_btime: statx_timestamp,
    pub stx_ctime: statx_timestamp,
    pub stx_mtime: statx_timestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub __spare3: [u64; 12],
}

/// `statx(dirfd, path, flags, mask, statxbuf)` — Linux extended
/// stat. Forwards to the legacy stat surface and translates the
/// result. Honours AT_EMPTY_PATH (path == "" => use `dirfd`).
///
/// Reference: musl `src/stat/statx.c`.
///
/// # Safety
/// `path` must be NUL-terminated; `statxbuf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn statx(
    dirfd: c_int,
    path: *const c_char,
    flags: c_int,
    mask: u32,
    statxbuf: *mut statx,
) -> c_int {
    if statxbuf.is_null() {
        return -1;
    }
    let mut sb = narf_user_runtime::StatBuf::default();
    // SAFETY: Valid memory or trusted environment
    let r = if (flags & AT_EMPTY_PATH) != 0 && (path.is_null() || unsafe { *path } == 0) {
        narf_user_runtime::fstat(dirfd as u32, &mut sb)
    } else if path.is_null() {
        return -1;
    } else {
        // SAFETY: Valid memory or trusted environment
        let s = unsafe { cstr_to_str(path) };
        narf_user_runtime::fstatat(dirfd, s, &mut sb, flags)
    };
    if r != 0 {
        return -1;
    }
    // SAFETY: caller-asserted writable region.
    unsafe {
        let out = &mut *statxbuf;
        *out = statx::default();
        out.stx_mask = mask & STATX_BASIC_STATS;
        out.stx_blksize = 4096;
        out.stx_nlink = 1;
        out.stx_uid = 0;
        out.stx_gid = 0;
        out.stx_mode = sb.mode as u16;
        out.stx_ino = 0;
        out.stx_size = sb.size;
        out.stx_blocks = sb.blocks;
        out.stx_mtime = statx_timestamp {
            tv_sec: (sb.mtime_cycles / 1_000_000_000) as i64,
            tv_nsec: (sb.mtime_cycles % 1_000_000_000) as u32,
            __reserved: 0,
        };
    }
    0
}

/// `fchdir(fd)` — change cwd to the directory referenced by `fd`.
/// NARF doesn't bind paths to fds today; we surface EBADF for any
/// fd that isn't currently open. Callers should prefer `chdir`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fchdir(fd: c_int) -> c_int {
    if fd < 0 {
        crate::errno::set_errno(9); // EBADF
        return -1;
    }
    // No per-fd path table; conservative ENOSYS-style failure.
    crate::errno::set_errno(38);
    -1
}
