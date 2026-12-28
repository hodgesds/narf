// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — I/O **errno** group.
//!
//! The other `abi_*_tests` groups mostly assert what a syscall *does*. This
//! one asserts the number it fails with, because that number is a functional
//! contract: userspace branches on it. Every case here pins one arm of one
//! I/O syscall against the corresponding `if` in the kernel it mirrors, cited
//! per test. They exist because a family of NARF handlers used to answer every
//! failure with the `-1` sentinel, which reaches userspace as EPERM —
//! "Operation not permitted" for a closed fd, a faulting buffer, an
//! already-registered epoll fd, or a contended flock.
use crate::abi_test_support::*;

/// Canonical-but-unmapped user address: in the user half, so `access_ok`
/// accepts it, but no page backs it, so the guarded copy faults.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

/// Open `path` (NUL-terminated) with `flags`; return the fd.
fn open_fd_flags(path: &[u8], flags: u64) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, flags) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open failed"),
    }
}

fn open_rw(path: &[u8]) -> Result<u32, &'static str> {
    open_fd_flags(path, crate::fd::O_RDWR as u64)
}

/// One `struct iovec { void *base; size_t len; }`, LP64 layout.
fn iovec(base: u64, len: u64) -> [u8; 16] {
    let mut iov = [0u8; 16];
    iov[..8].copy_from_slice(&base.to_ne_bytes());
    iov[8..].copy_from_slice(&len.to_ne_bytes());
    iov
}

/// `pipe(2)` → `(read_fd, write_fd)`.
fn make_pipe() -> Result<(u32, u32), &'static str> {
    let mut buf = [0u8; 8];
    let r = call_raw(Syscall::Pipe.raw(), a0(buf.as_mut_ptr() as u64));
    if r.status != SyscallReturn::OK || r.value as i64 != 0 {
        return Err("pipe failed");
    }
    Ok((
        i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as u32,
        i32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]) as u32,
    ))
}

/// Assert `got == want`, naming the syscall so a regression says which.
fn expect(got: Option<i64>, want: i64, what: &'static str) -> Result<(), &'static str> {
    match got {
        Some(v) if v == want => Ok(()),
        _ => Err(what),
    }
}

// ── pread64 / pwrite64 ─────────────────────────────────────────────
//
// `fs/read_write.c::ksys_pread64`:
//     if (pos < 0) return -EINVAL;
//     CLASS(fd, f)(fd); if (fd_empty(f)) return -EBADF;
//     if (f->f_mode & FMODE_PREAD) return vfs_read(...);
//     return -ESPIPE;
// and `vfs_read` checks FMODE_READ (-EBADF) before access_ok (-EFAULT).

fn smoke_abi_ioerrno_pread64_negative_offset() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut buf = [0u8; 4];
        expect(
            call(
                Syscall::Pread64.raw(),
                a3(fd as u64, buf.as_mut_ptr() as u64, 4, u64::MAX),
            ),
            EINVAL,
            "pread64 with a negative offset must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pread64_negative_offset);

fn smoke_abi_ioerrno_pread64_zero_len_bad_fd() -> TestResult {
    with_setup(|| {
        // The fd is resolved before vfs_read, so a zero-length pread on a
        // closed descriptor is still -EBADF, not a 0-byte success.
        expect(
            call(Syscall::Pread64.raw(), a3(4242, 0, 0, 0)),
            EBADF,
            "zero-length pread64 on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pread64_zero_len_bad_fd);

fn smoke_abi_ioerrno_pread64_wronly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_WRONLY as u64)?;
        let mut buf = [0u8; 4];
        // vfs_read: `if (!(file->f_mode & FMODE_READ)) return -EBADF;`
        expect(
            call(
                Syscall::Pread64.raw(),
                a3(fd as u64, buf.as_mut_ptr() as u64, 4, 0),
            ),
            EBADF,
            "pread64 on a write-only fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pread64_wronly_fd);

fn smoke_abi_ioerrno_pread64_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        let mut buf = [0u8; 4];
        // A pipe never carries FMODE_PREAD, so ksys_pread64 falls through to
        // its -ESPIPE tail rather than consuming bytes "at an offset".
        expect(
            call(
                Syscall::Pread64.raw(),
                a3(rd as u64, buf.as_mut_ptr() as u64, 4, 0),
            ),
            ESPIPE,
            "pread64 on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pread64_pipe_espipe);

fn smoke_abi_ioerrno_pread64_pos_plus_count_overflow() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut buf = [0u8; 16];
        // rw_verify_area: `(loff_t)(pos + count) < 0` -> -EINVAL, rather than
        // a 0-byte "EOF" read at an absurd offset.
        expect(
            call(
                Syscall::Pread64.raw(),
                a3(
                    fd as u64,
                    buf.as_mut_ptr() as u64,
                    10,
                    (i64::MAX - 5) as u64,
                ),
            ),
            EINVAL,
            "pread64 with offset + count past LLONG_MAX must be -EINVAL",
        )?;
        expect(
            call(
                Syscall::Pwrite64.raw(),
                a3(fd as u64, buf.as_ptr() as u64, 1, i64::MAX as u64),
            ),
            EINVAL,
            "pwrite64 with offset + count past LLONG_MAX must be -EINVAL",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pread64_pos_plus_count_overflow
);

fn smoke_abi_ioerrno_read_directory_eisdir() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        const O_DIRECTORY: u64 = 0o200000;
        let dir = open_fd_flags(b"/abi\0", O_DIRECTORY)?;
        let mut buf = [0u8; 16];
        // vfs_read has no count==0 shortcut: `generic_read_dir` answers
        // -EISDIR even for a zero-length read.
        expect(
            call(
                Syscall::Read.raw(),
                a2(dir as u64, buf.as_mut_ptr() as u64, 0),
            ),
            EISDIR,
            "zero-length read on a directory fd must be -EISDIR",
        )?;
        expect(
            call(
                Syscall::Pread64.raw(),
                a3(dir as u64, buf.as_mut_ptr() as u64, 16, 0),
            ),
            EISDIR,
            "pread64 on a directory fd must be -EISDIR",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_read_directory_eisdir);

fn smoke_abi_ioerrno_opath_fd_is_ebadf() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        const O_PATH: u64 = 0o10000000;
        let fd = open_fd_flags(b"/abi/f\0", O_PATH)?;
        // fdget()/fdget_pos() never return an O_PATH file, so these are
        // -EBADF at lookup — not ftruncate's -EINVAL for a read-only fd.
        expect(
            call(Syscall::Lseek.raw(), a2(fd as u64, 0, 0)),
            EBADF,
            "lseek on an O_PATH fd must be -EBADF",
        )?;
        expect(
            call(Syscall::Ftruncate.raw(), a1(fd as u64, 0)),
            EBADF,
            "ftruncate on an O_PATH fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_opath_fd_is_ebadf);

fn smoke_abi_ioerrno_pread64_efault() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Pread64.raw(), a3(fd as u64, BAD_PTR, 4, 0)),
            EFAULT,
            "pread64 into an unmapped buffer must be -EFAULT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pread64_efault);

fn smoke_abi_ioerrno_pwrite64_negative_offset() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"......")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let data = *b"z";
        expect(
            call(
                Syscall::Pwrite64.raw(),
                a3(fd as u64, data.as_ptr() as u64, 1, u64::MAX),
            ),
            EINVAL,
            "pwrite64 with a negative offset must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pwrite64_negative_offset);

fn smoke_abi_ioerrno_pwrite64_rdonly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"......")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_RDONLY as u64)?;
        let data = *b"z";
        // vfs_write: `if (!(file->f_mode & FMODE_WRITE)) return -EBADF;`
        expect(
            call(
                Syscall::Pwrite64.raw(),
                a3(fd as u64, data.as_ptr() as u64, 1, 0),
            ),
            EBADF,
            "pwrite64 on a read-only fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pwrite64_rdonly_fd);

fn smoke_abi_ioerrno_pwrite64_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe()?;
        let data = *b"z";
        expect(
            call(
                Syscall::Pwrite64.raw(),
                a3(wr as u64, data.as_ptr() as u64, 1, 0),
            ),
            ESPIPE,
            "pwrite64 on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pwrite64_pipe_espipe);

// ── preadv / pwritev / preadv2 / pwritev2 ──────────────────────────
//
// `fs/read_write.c::do_preadv` has the same shape as ksys_pread64, and
// `SYSCALL_DEFINE6(preadv2)` routes `pos == -1` to plain `do_readv`.

fn smoke_abi_ioerrno_preadv_bad_fd() -> TestResult {
    with_setup(|| {
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        expect(
            call(Syscall::Preadv.raw(), a3(4242, iov.as_ptr() as u64, 1, 0)),
            EBADF,
            "preadv on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_bad_fd);

fn smoke_abi_ioerrno_preadv_negative_offset() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        // preadv has no `pos == -1` escape hatch — only preadv2 does — so a
        // negative offset is -EINVAL here even though it is legal there.
        expect(
            call(
                Syscall::Preadv.raw(),
                a3(fd as u64, iov.as_ptr() as u64, 1, u64::MAX),
            ),
            EINVAL,
            "preadv with a negative offset must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_negative_offset);

fn smoke_abi_ioerrno_preadv_iov_max() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // import_iovec() caps at UIO_MAXIOV (1024) with -EINVAL. The fd must
        // be valid for this to be the failure under test: on a closed fd,
        // do_preadv reports -EBADF first.
        expect(
            call(Syscall::Preadv.raw(), a3(fd as u64, BAD_PTR, 2000, 0)),
            EINVAL,
            "preadv above IOV_MAX must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_iov_max);

fn smoke_abi_ioerrno_preadv_efault() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let iov = iovec(BAD_PTR, 4);
        expect(
            call(
                Syscall::Preadv.raw(),
                a3(fd as u64, iov.as_ptr() as u64, 1, 0),
            ),
            EFAULT,
            "preadv into an unmapped iovec must be -EFAULT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_efault);

fn smoke_abi_ioerrno_preadv_wronly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_WRONLY as u64)?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        expect(
            call(
                Syscall::Preadv.raw(),
                a3(fd as u64, iov.as_ptr() as u64, 1, 0),
            ),
            EBADF,
            "preadv on a write-only fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_wronly_fd);

fn smoke_abi_ioerrno_pwritev_rdonly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"......")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_RDONLY as u64)?;
        let payload = *b"XY";
        let iov = iovec(payload.as_ptr() as u64, 2);
        expect(
            call(
                Syscall::Pwritev.raw(),
                a3(fd as u64, iov.as_ptr() as u64, 1, 0),
            ),
            EBADF,
            "pwritev on a read-only fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pwritev_rdonly_fd);

fn smoke_abi_ioerrno_preadv_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        expect(
            call(
                Syscall::Preadv.raw(),
                a3(rd as u64, iov.as_ptr() as u64, 1, 0),
            ),
            ESPIPE,
            "preadv on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv_pipe_espipe);

fn smoke_abi_ioerrno_preadv2_current_position() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // Advance the shared file position by two bytes.
        let mut head = [0u8; 2];
        if call(
            Syscall::Read.raw(),
            a2(fd as u64, head.as_mut_ptr() as u64, 2),
        ) != Some(2)
        {
            return Err("seed read did not consume two bytes");
        }
        let mut dst = [0u8; 8];
        let iov = iovec(dst.as_mut_ptr() as u64, 8);
        // `pos == -1` makes preadv2 behave exactly like readv: read from the
        // current position, not from literal offset (loff_t)-1 — which the
        // old code did, reporting a spurious 0-byte EOF.
        let got = call_raw(
            Syscall::Preadv2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: u64::MAX,
                arg4: u64::MAX,
                arg5: 0,
            },
        );
        if got.status != SyscallReturn::OK || got.value as i64 != 4 || &dst[..4] != b"cdef" {
            return Err("preadv2 at pos == -1 must read from the current position");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv2_current_position);

// ── ftruncate / truncate ───────────────────────────────────────────
//
// `fs/open.c::do_sys_ftruncate`: length < 0 -> -EINVAL, closed fd -> -EBADF,
// then `do_ftruncate`: !S_ISREG || !FMODE_WRITE -> -EINVAL.
// `do_sys_truncate` + `vfs_truncate`: length < 0 -> -EINVAL, lookup failure
// -> -ENOENT, S_ISDIR -> -EISDIR, !S_ISREG -> -EINVAL.

fn smoke_abi_ioerrno_ftruncate_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Ftruncate.raw(), a1(4242, 0)),
            EBADF,
            "ftruncate on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_ftruncate_bad_fd);

fn smoke_abi_ioerrno_ftruncate_negative_length() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Ftruncate.raw(), a1(fd as u64, u64::MAX)),
            EINVAL,
            "ftruncate with a negative length must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_ftruncate_negative_length);

fn smoke_abi_ioerrno_ftruncate_rdonly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_RDONLY as u64)?;
        // Note this is -EINVAL, NOT -EBADF: do_sys_ftruncate has already
        // accepted the descriptor by the time do_ftruncate tests FMODE_WRITE.
        expect(
            call(Syscall::Ftruncate.raw(), a1(fd as u64, 2)),
            EINVAL,
            "ftruncate on a read-only fd must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_ftruncate_rdonly_fd);

fn smoke_abi_ioerrno_ftruncate_pipe() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe()?;
        expect(
            call(Syscall::Ftruncate.raw(), a1(wr as u64, 0)),
            EINVAL,
            "ftruncate on a pipe must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_ftruncate_pipe);

fn smoke_abi_ioerrno_truncate_missing_path() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        // ENOENT is what makes the create-if-missing fallback work; the old
        // `-1` sentinel reported this as EPERM instead.
        expect(
            call(Syscall::Truncate.raw(), a1(c"/abi/nope".as_ptr() as u64, 0)),
            ENOENT,
            "truncate on a missing path must be -ENOENT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_truncate_missing_path);

fn smoke_abi_ioerrno_truncate_negative_length() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        expect(
            call(
                Syscall::Truncate.raw(),
                a1(c"/abi/f".as_ptr() as u64, u64::MAX),
            ),
            EINVAL,
            "truncate with a negative length must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_truncate_negative_length);

// ── fallocate ──────────────────────────────────────────────────────
//
// `SYSCALL_DEFINE4(fallocate)` resolves the fd (-EBADF) before
// `fs/open.c::vfs_fallocate`, which then applies
//   offset < 0 || len <= 0            -> -EINVAL
//   unsupported mode bits             -> -EOPNOTSUPP
//   !FMODE_WRITE                      -> -EBADF
//   S_ISFIFO / S_ISDIR / other        -> -ESPIPE / -EISDIR / -ENODEV

fn smoke_abi_ioerrno_fallocate_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Fallocate.raw(), a3(4242, 0, 0, 4096)),
            EBADF,
            "fallocate on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_bad_fd);

fn smoke_abi_ioerrno_fallocate_zero_len() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // len <= 0 is -EINVAL, not -EOPNOTSUPP: posix_fallocate treats
        // EOPNOTSUPP as "emulate by writing zeroes", so the wrong errno sends
        // it down a slow path for what is a caller bug.
        expect(
            call(Syscall::Fallocate.raw(), a3(fd as u64, 0, 0, 0)),
            EINVAL,
            "fallocate with len == 0 must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_zero_len);

fn smoke_abi_ioerrno_fallocate_negative_offset() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Fallocate.raw(), a3(fd as u64, 0, u64::MAX, 4096)),
            EINVAL,
            "fallocate with a negative offset must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_negative_offset);

fn smoke_abi_ioerrno_fallocate_bad_mode() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Fallocate.raw(), a3(fd as u64, 0x4000, 0, 4096)),
            EOPNOTSUPP,
            "fallocate with an unknown mode bit must be -EOPNOTSUPP",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_bad_mode);

fn smoke_abi_ioerrno_fallocate_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe()?;
        expect(
            call(Syscall::Fallocate.raw(), a3(wr as u64, 0, 0, 4096)),
            ESPIPE,
            "fallocate on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_pipe_espipe);

fn smoke_abi_ioerrno_fallocate_overflow_efbig() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(
                Syscall::Fallocate.raw(),
                a3(fd as u64, 0, (i64::MAX - 100) as u64, 200),
            ),
            EFBIG,
            "fallocate with overflowing offset+len must be -EFBIG",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_overflow_efbig);

fn smoke_abi_ioerrno_fallocate_immutable_eperm() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
        const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
        let mut flags: u32 = FS_IMMUTABLE_FL;
        if call(
            Syscall::Ioctl.raw(),
            a2(fd as u64, FS_IOC_SETFLAGS, &mut flags as *mut u32 as u64),
        ) != Some(0)
        {
            return Err("FS_IOC_SETFLAGS failed");
        }
        expect(
            call(Syscall::Fallocate.raw(), a3(fd as u64, 0, 0, 4096)),
            EPERM,
            "fallocate on an immutable file must be -EPERM",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fallocate_immutable_eperm);

// ── flock ──────────────────────────────────────────────────────────
//
// `fs/locks.c::SYSCALL_DEFINE2(flock)`: LOCK_MAND -> 0,
// flock_translate_cmd(cmd & ~LOCK_NB) < 0 -> -EINVAL (BEFORE the fd lookup),
// closed fd -> -EBADF, and a LOCK_NB conflict -> -EWOULDBLOCK (== EAGAIN).

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;

fn smoke_abi_ioerrno_flock_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Flock.raw(), a1(4242, LOCK_EX)),
            EBADF,
            "flock on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_flock_bad_fd);

fn smoke_abi_ioerrno_flock_bad_operation() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // LOCK_SH | LOCK_EX is not one of the three translatable commands.
        expect(
            call(Syscall::Flock.raw(), a1(fd as u64, LOCK_SH | LOCK_EX)),
            EINVAL,
            "flock with a malformed operation must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_flock_bad_operation);

fn smoke_abi_ioerrno_flock_bad_operation_outranks_bad_fd() -> TestResult {
    with_setup(|| {
        // flock_translate_cmd runs before fdget, so EINVAL wins over EBADF.
        expect(
            call(Syscall::Flock.raw(), a1(4242, 0)),
            EINVAL,
            "flock's operation check must precede its fd lookup",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_flock_bad_operation_outranks_bad_fd
);

fn smoke_abi_ioerrno_flock_conflict_is_eagain() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        const OTHER_TASK: u64 = 4242;
        let fd = open_rw(b"/abi/f\0")?;
        if call(Syscall::Flock.raw(), a1(fd as u64, LOCK_EX)) != Some(0) {
            return Err("the first LOCK_EX did not succeed");
        }
        // flock conflicts are per open-file, across tasks. Hand a second task
        // its own descriptor onto the SAME file object, the way a fork or an
        // independent open would.
        let ops = crate::fd::with_table(FAKE_TASK, |t| t.get(fd).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("could not clone the locked file's ops")?;
        set_task(OTHER_TASK);
        let other_fd = crate::fd::install(
            OTHER_TASK,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: 0,
                status_flags: crate::fd::O_RDWR,
            },
        )
        .ok_or("could not install the second task's descriptor")?;
        // This is the single-instance idiom: `flock(lockfd, LOCK_EX|LOCK_NB)`
        // and treat EWOULDBLOCK as "another copy already holds it". The old
        // `-1` sentinel reported EPERM, which callers escalate as fatal.
        let outcome = call(Syscall::Flock.raw(), a1(other_fd as u64, LOCK_EX | LOCK_NB));
        set_task(FAKE_TASK);
        let _ = call(Syscall::Flock.raw(), a1(fd as u64, LOCK_UN));
        expect(
            outcome,
            EAGAIN,
            "a contended flock(LOCK_NB) must be -EWOULDBLOCK",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_flock_conflict_is_eagain);

// ── tee ────────────────────────────────────────────────────────────
//
// `SYSCALL_DEFINE4(tee)`: bad flags -> -EINVAL, len == 0 -> 0, either fd
// closed -> -EBADF. `do_tee`: !FMODE_READ/!FMODE_WRITE -> -EBADF, then a
// non-pipe or self-pipe -> -EINVAL. `ipipe_prep` returns 0 only once the
// source pipe has no writers left; otherwise it waits or -EAGAINs.

fn smoke_abi_ioerrno_tee_bad_fd() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        expect(
            call(Syscall::Tee.raw(), a3(rd as u64, 4242, 16, 0)),
            EBADF,
            "tee onto a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_tee_bad_fd);

fn smoke_abi_ioerrno_tee_non_pipe() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let (rd, _wr) = make_pipe()?;
        let file = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Tee.raw(), a3(rd as u64, file as u64, 16, 0)),
            EINVAL,
            "tee onto a regular file must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_tee_non_pipe);

fn smoke_abi_ioerrno_tee_bad_flags() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        expect(
            call(Syscall::Tee.raw(), a3(rd as u64, 4242, 16, 0x1000)),
            EINVAL,
            "tee with an unknown flag must be -EINVAL (before the fd lookup)",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_tee_bad_flags);

fn smoke_abi_ioerrno_tee_empty_pipe_is_not_eof() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        let (_rd2, wr2) = make_pipe()?;
        // The source is empty but its write end is still open, so this is NOT
        // end-of-stream. Returning 0 here told every caller the stream was
        // finished; Linux waits, or reports -EAGAIN under SPLICE_F_NONBLOCK.
        expect(
            call(Syscall::Tee.raw(), a3(rd as u64, wr2 as u64, 16, 0x2)),
            EAGAIN,
            "tee on a live-but-empty pipe must be -EAGAIN, never 0",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_tee_empty_pipe_is_not_eof);

// ── epoll_ctl ──────────────────────────────────────────────────────
//
// `fs/eventpoll.c`: SYSCALL_DEFINE4 imports the event first (-EFAULT), then
// do_epoll_ctl checks epfd (-EBADF), the target fd (-EBADF), self/not-epoll
// (-EINVAL), a nesting cycle (-ELOOP), and finally the per-op arms:
// ADD on a registered fd -> -EEXIST, MOD/DEL on an unknown fd -> -ENOENT,
// any other op -> -EINVAL.

const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;

/// `struct epoll_event { u32 events; u64 data; }` — packed, 12 bytes on x86_64.
fn epoll_event(events: u32, data: u64) -> [u8; 12] {
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&events.to_le_bytes());
    ev[4..].copy_from_slice(&data.to_le_bytes());
    ev
}

fn make_epoll() -> Result<u32, &'static str> {
    match call(Syscall::EpollCreate.raw(), a0(0)) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("epoll_create failed"),
    }
}

fn smoke_abi_ioerrno_epoll_ctl_bad_epfd() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        let ev = epoll_event(1, 0);
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(4242, EPOLL_CTL_ADD, rd as u64, ev.as_ptr() as u64),
            ),
            EBADF,
            "epoll_ctl on a closed epfd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_bad_epfd);

fn smoke_abi_ioerrno_epoll_ctl_bad_target_fd() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let ev = epoll_event(1, 0);
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, 4242, ev.as_ptr() as u64),
            ),
            EBADF,
            "epoll_ctl on a closed target fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_bad_target_fd);

fn smoke_abi_ioerrno_epoll_ctl_epfd_not_epoll() -> TestResult {
    with_setup(|| {
        let (rd, wr) = make_pipe()?;
        let ev = epoll_event(1, 0);
        // Both descriptors resolve, so this is -EINVAL, not -EBADF.
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(rd as u64, EPOLL_CTL_ADD, wr as u64, ev.as_ptr() as u64),
            ),
            EINVAL,
            "epoll_ctl with a non-epoll epfd must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_epfd_not_epoll);

fn smoke_abi_ioerrno_epoll_ctl_self() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let ev = epoll_event(1, 0);
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, ep as u64, ev.as_ptr() as u64),
            ),
            EINVAL,
            "epoll_ctl adding an epoll to itself must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_self);

fn smoke_abi_ioerrno_epoll_ctl_duplicate_add() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let (rd, _wr) = make_pipe()?;
        let ev = epoll_event(1, 0);
        if call(
            Syscall::EpollCtl.raw(),
            a3(ep as u64, EPOLL_CTL_ADD, rd as u64, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("the first EPOLL_CTL_ADD did not succeed");
        }
        // Event loops (libevent, libuv) keep a shadow interest set and treat
        // EEXIST as "already registered, nothing to do".
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, rd as u64, ev.as_ptr() as u64),
            ),
            EEXIST,
            "a duplicate EPOLL_CTL_ADD must be -EEXIST",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_duplicate_add);

fn smoke_abi_ioerrno_epoll_ctl_del_unregistered() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let (rd, _wr) = make_pipe()?;
        // The old handler returned 0 here, so a double-remove looked like it
        // had removed something both times.
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_DEL, rd as u64, 0),
            ),
            ENOENT,
            "EPOLL_CTL_DEL of an unregistered fd must be -ENOENT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_del_unregistered);

fn smoke_abi_ioerrno_epoll_ctl_mod_unregistered() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let (rd, _wr) = make_pipe()?;
        let ev = epoll_event(1, 0);
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_MOD, rd as u64, ev.as_ptr() as u64),
            ),
            ENOENT,
            "EPOLL_CTL_MOD of an unregistered fd must be -ENOENT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_mod_unregistered);

fn smoke_abi_ioerrno_epoll_ctl_unknown_op() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let (rd, _wr) = make_pipe()?;
        expect(
            call(Syscall::EpollCtl.raw(), a3(ep as u64, 99, rd as u64, 0)),
            EINVAL,
            "epoll_ctl with an unknown op must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_unknown_op);

fn smoke_abi_ioerrno_epoll_ctl_efault() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let (rd, _wr) = make_pipe()?;
        // The event import happens in the syscall wrapper, before either fd
        // is resolved, so EFAULT outranks even a closed epfd.
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, rd as u64, BAD_PTR),
            ),
            EFAULT,
            "epoll_ctl with a faulting event pointer must be -EFAULT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_ctl_efault);

fn smoke_abi_ioerrno_epoll_ctl_nested_cycle_is_eloop() -> TestResult {
    with_setup(|| {
        let outer = make_epoll()?;
        let inner = make_epoll()?;
        let ev = epoll_event(1, 0);
        if call(
            Syscall::EpollCtl.raw(),
            a3(
                outer as u64,
                EPOLL_CTL_ADD,
                inner as u64,
                ev.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("nesting inner inside outer did not succeed");
        }
        // Closing the loop is -ELOOP (ep_loop_check), not the blanket EPERM
        // the sentinel produced.
        expect(
            call(
                Syscall::EpollCtl.raw(),
                a3(
                    inner as u64,
                    EPOLL_CTL_ADD,
                    outer as u64,
                    ev.as_ptr() as u64,
                ),
            ),
            ELOOP,
            "an epoll nesting cycle must be -ELOOP",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_ctl_nested_cycle_is_eloop
);

// ── poll / ppoll ───────────────────────────────────────────────────
//
// `fs/select.c::do_sys_poll`: nfds above RLIMIT_NOFILE -> -EINVAL, a
// faulting pollfd array -> -EFAULT. `poll_select_set_timeout` rejects a
// non-normalized timespec with -EINVAL.

fn smoke_abi_ioerrno_poll_nfds_too_large() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Poll.raw(), a2(BAD_PTR, 4_000_000, 0)),
            EINVAL,
            "poll with an over-large nfds must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_poll_nfds_too_large);

fn smoke_abi_ioerrno_poll_efault() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Poll.raw(), a2(BAD_PTR, 1, 0)),
            EFAULT,
            "poll over an unmapped pollfd array must be -EFAULT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_poll_efault);

fn smoke_abi_ioerrno_ppoll_bad_timespec() -> TestResult {
    with_setup(|| {
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&0u64.to_ne_bytes());
        ts[8..].copy_from_slice(&1_000_000_000u64.to_ne_bytes()); // tv_nsec == 1e9
        expect(
            call(Syscall::Ppoll.raw(), a3(BAD_PTR, 1, ts.as_ptr() as u64, 0)),
            EINVAL,
            "ppoll with a non-normalized timespec must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_ppoll_bad_timespec);

// ── fsync / lseek ──────────────────────────────────────────────────

fn smoke_abi_ioerrno_fsync_pipe_einval() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe()?;
        // `fs/sync.c::vfs_fsync_range` opens with
        // `if (!file->f_op->fsync) return -EINVAL;`. A pipe has no fsync
        // operation, so this is a caller error, not the -EIO that tells a
        // log writer its data was lost.
        expect(
            call(Syscall::Fsync.raw(), a0(wr as u64)),
            EINVAL,
            "fsync on a pipe must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fsync_pipe_einval);

fn smoke_abi_ioerrno_fsync_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Fsync.raw(), a0(4242)),
            EBADF,
            "fsync on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fsync_bad_fd);

const SEEK_DATA: u64 = 3;
const SEEK_HOLE: u64 = 4;

fn smoke_abi_ioerrno_lseek_seek_data_past_eof() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `must_set_pos`: SEEK_DATA at or past EOF is -ENXIO. -EINVAL is how
        // a caller detects "no SEEK_DATA support here" and falls back to a
        // whole-file copy, so it must not be reused for a real end-of-data.
        expect(
            call(Syscall::Lseek.raw(), a2(fd as u64, 6, SEEK_DATA)),
            ENXIO,
            "lseek SEEK_DATA at EOF must be -ENXIO",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_lseek_seek_data_past_eof);

fn smoke_abi_ioerrno_lseek_seek_hole_returns_eof() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // The generic model has one virtual hole, at EOF.
        expect(
            call(Syscall::Lseek.raw(), a2(fd as u64, 0, SEEK_HOLE)),
            6,
            "lseek SEEK_HOLE inside a file must report EOF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_lseek_seek_hole_returns_eof);

fn smoke_abi_ioerrno_lseek_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        expect(
            call(Syscall::Lseek.raw(), a2(rd as u64, 0, 1)),
            ESPIPE,
            "lseek on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_lseek_pipe_espipe);

fn smoke_abi_ioerrno_lseek_bad_whence() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Lseek.raw(), a2(fd as u64, 0, 99)),
            EINVAL,
            "lseek with an unknown whence must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_lseek_bad_whence);

// ── eventfd / eventfd2 ─────────────────────────────────────────────
//
// `fs/eventfd.c::do_eventfd`: `if (flags & ~EFD_FLAGS_SET) return -EINVAL;`
// where the set is EFD_SEMAPHORE | EFD_CLOEXEC | EFD_NONBLOCK. The one-arg
// `SYSCALL_DEFINE1(eventfd)` calls `do_eventfd(count, 0)` — it has no flag
// word at all.

const EFD_SEMAPHORE: u64 = 1;

fn smoke_abi_ioerrno_eventfd2_bad_flags() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Eventfd.raw(), a1(0, 0x4000_0000)),
            EINVAL,
            "eventfd2 with an unknown flag must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_eventfd2_bad_flags);

fn smoke_abi_ioerrno_eventfd2_known_flags_accepted() -> TestResult {
    with_setup(|| {
        let flags = EFD_SEMAPHORE | crate::fd::O_CLOEXEC as u64 | crate::fd::O_NONBLOCK as u64;
        match call(Syscall::Eventfd.raw(), a1(0, flags)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("eventfd2 rejected the full EFD_* set"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_eventfd2_known_flags_accepted
);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_ioerrno_eventfd_legacy_ignores_arg1() -> TestResult {
    with_setup(|| {
        // x86_64 284 takes ONE argument. arg1 is whatever the caller left in
        // rsi, so a handler that reads it as flags would fail here with
        // EINVAL — or worse, silently hand back a CLOEXEC descriptor built
        // from register garbage.
        match call(Syscall::EventfdLegacy.raw(), a1(0, 0xdead_beef)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("legacy eventfd must ignore arg1, not read it as flags"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_eventfd_legacy_ignores_arg1);

// ── epoll_create / epoll_create1 ───────────────────────────────────

fn smoke_abi_ioerrno_epoll_create1_bad_flags() -> TestResult {
    with_setup(|| {
        // `do_epoll_create`: `if (flags & ~EPOLL_CLOEXEC) return -EINVAL;`
        expect(
            call(Syscall::EpollCreate.raw(), a0(0x4000_0000)),
            EINVAL,
            "epoll_create1 with an unknown flag must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_create1_bad_flags);

fn smoke_abi_ioerrno_epoll_create1_cloexec_is_set() -> TestResult {
    with_setup(|| {
        let fd = match call(Syscall::EpollCreate.raw(), a0(crate::fd::O_CLOEXEC as u64)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("epoll_create1(EPOLL_CLOEXEC) failed"),
        };
        // F_GETFD == 1. Without FD_CLOEXEC the epoll fd leaks through every
        // exec in the process tree.
        match call(Syscall::Fcntl.raw(), a2(fd as u64, 1, 0)) {
            Some(flags) if flags & crate::fd::FD_CLOEXEC as i64 != 0 => Ok(()),
            _ => Err("epoll_create1(EPOLL_CLOEXEC) did not set FD_CLOEXEC"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_create1_cloexec_is_set
);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_ioerrno_epoll_create_zero_size() -> TestResult {
    with_setup(|| {
        // x86_64 213 reads arg0 as a SIZE, and
        // `SYSCALL_DEFINE1(epoll_create)` still rejects `size <= 0`.
        expect(
            call(Syscall::EpollCreateLegacy.raw(), a0(0)),
            EINVAL,
            "epoll_create(0) must be -EINVAL",
        )
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_create_zero_size);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_ioerrno_epoll_create_positive_size() -> TestResult {
    with_setup(|| match call(Syscall::EpollCreateLegacy.raw(), a0(1)) {
        Some(fd) if fd >= 0 => Ok(()),
        _ => Err("epoll_create(1) should succeed"),
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_create_positive_size);

// ── preadv2 / pwritev2 RWF_* flags ─────────────────────────────────
//
// `include/linux/fs.h::kiocb_set_rw_flags`.

fn preadv2_with_flags(fd: u32, iov: &[u8; 16], flags: u64) -> Option<i64> {
    let r = call_raw(
        Syscall::Preadv2.raw(),
        SyscallArgs {
            arg0: fd as u64,
            arg1: iov.as_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: flags,
        },
    );
    (r.status == SyscallReturn::OK).then_some(r.value as i64)
}

fn smoke_abi_ioerrno_preadv2_unknown_flag() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        // `if (flags & ~RWF_SUPPORTED) return -EOPNOTSUPP;`
        expect(
            preadv2_with_flags(fd, &iov, 0x1000),
            EOPNOTSUPP,
            "preadv2 with an unknown RWF_ bit must be -EOPNOTSUPP",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv2_unknown_flag);

fn smoke_abi_ioerrno_preadv2_nowait_unsupported() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        // RWF_NOWAIT without FMODE_NOWAIT is -EOPNOTSUPP. Silently ignoring
        // it blocks an event loop that asked specifically not to be blocked.
        expect(
            preadv2_with_flags(fd, &iov, 0x8),
            EOPNOTSUPP,
            "preadv2 RWF_NOWAIT must be -EOPNOTSUPP, not silently ignored",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv2_nowait_unsupported);

fn smoke_abi_ioerrno_pwritev2_append_and_noappend() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let payload = *b"XY";
        let iov = iovec(payload.as_ptr() as u64, 2);
        // `if ((flags & RWF_APPEND) && (flags & RWF_NOAPPEND)) return -EINVAL;`
        let r = call_raw(
            Syscall::Pwritev2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: 0,
                arg5: 0x10 | 0x20,
            },
        );
        expect(
            (r.status == SyscallReturn::OK).then_some(r.value as i64),
            EINVAL,
            "pwritev2 with RWF_APPEND|RWF_NOAPPEND must be -EINVAL",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pwritev2_append_and_noappend
);

fn smoke_abi_ioerrno_preadv2_sync_flags_accepted() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        // RWF_HIPRI | RWF_DSYNC | RWF_SYNC are honourable on a coherent
        // in-memory filesystem and must not be rejected.
        match preadv2_with_flags(fd, &iov, 0x1 | 0x2 | 0x4) {
            Some(4) if &dst[..4] == b"abcd" => Ok(()),
            _ => Err("preadv2 rejected RWF_HIPRI|RWF_DSYNC|RWF_SYNC"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_preadv2_sync_flags_accepted);

/// `pwritev2(2)` of "ZZ" at `pos`, -1 for the file's own position.
fn pwritev2_zz(fd: u32, pos: u64, flags: u64) -> Option<i64> {
    let iov = iovec(c"ZZ".as_ptr() as u64, 2);
    let args = SyscallArgs {
        arg0: fd as u64,
        arg1: iov.as_ptr() as u64,
        arg2: 1,
        arg3: pos,
        arg4: 0,
        arg5: flags,
    };
    call(Syscall::Pwritev2.raw(), args)
}

/// Whether the file now holds `want` and nothing after it, and the position of
/// `fd` is `pos`.
fn holds_at(fd: u32, want: &[u8], pos: i64) -> bool {
    const SEEK_CUR: u64 = 1;
    let mut buf = [0u8; 16];
    let args = a3(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    call(Syscall::Pread64.raw(), args) == Some(want.len() as i64)
        && buf.starts_with(want)
        && call(Syscall::Lseek.raw(), a2(fd as u64, 0, SEEK_CUR)) == Some(pos)
}

const RWF_APPEND: u64 = 0x10;
const RWF_NOAPPEND: u64 = 0x20;

/// `generic_write_checks_count`: "if (iocb->ki_flags & IOCB_APPEND)
/// iocb->ki_pos = i_size_read(inode);", so RWF_APPEND overrides the position,
/// the call's own and the file's.
fn smoke_abi_ioerrno_pwritev2_append_goes_to_the_end() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        if pwritev2_zz(fd, 0, RWF_APPEND) != Some(2) || !holds_at(fd, b"abcdefZZ", 0) {
            return Err("pwritev2 with RWF_APPEND did not append");
        }
        if pwritev2_zz(fd, u64::MAX, RWF_APPEND) != Some(2) || !holds_at(fd, b"abcdefZZZZ", 10) {
            return Err("pwritev2 with RWF_APPEND at the file's position did not append");
        }
        // It was for those writes alone.
        if pwritev2_zz(fd, 0, 0) != Some(2) || !holds_at(fd, b"ZZcdefZZZZ", 10) {
            return Err("pwritev2 without RWF_APPEND did not go to its position");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pwritev2_append_goes_to_the_end
);

fn smoke_abi_ioerrno_pwritev2_nosignal_is_rejected() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let payload = *b"Z";
        let iov = iovec(payload.as_ptr() as u64, 1);
        // RWF_NOSIGNAL sets IOCB_NOSIGNAL, which is what suppresses the
        // `send_sig(SIGPIPE, current, 0)` in pipe_write. Ignoring it delivers
        // a signal whose default action kills the caller.
        let r = call_raw(
            Syscall::Pwritev2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: 0,
                arg5: 0x100, // RWF_NOSIGNAL
            },
        );
        expect(
            (r.status == SyscallReturn::OK).then_some(r.value as i64),
            EOPNOTSUPP,
            "pwritev2 RWF_NOSIGNAL must be -EOPNOTSUPP, never silently ignored",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pwritev2_nosignal_is_rejected
);

/// RWF_NOAPPEND takes O_APPEND from one write, but not on an append-only file
/// (`kiocb_set_rw_flags`: EPERM).
fn smoke_abi_ioerrno_pwritev2_noappend_goes_to_its_position() -> TestResult {
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const FS_APPEND_FL: u32 = 0x20;
    fn set_flags(fd: u32, flags: u32) -> Option<i64> {
        let args = a2(fd as u64, FS_IOC_SETFLAGS, &raw const flags as u64);
        call(Syscall::Ioctl.raw(), args)
    }
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let flags = crate::fd::O_RDWR | crate::fd::O_APPEND;
        let fd = open_fd_flags(b"/abi/f\0", flags as u64)?;
        if pwritev2_zz(fd, 2, RWF_NOAPPEND) != Some(2) || !holds_at(fd, b"abZZef", 0) {
            return Err("pwritev2 with RWF_NOAPPEND did not go to its position");
        }
        if pwritev2_zz(fd, u64::MAX, RWF_NOAPPEND) != Some(2) || !holds_at(fd, b"ZZZZef", 2) {
            return Err("pwritev2 with RWF_NOAPPEND did not go to the file's position");
        }
        if set_flags(fd, FS_APPEND_FL) != Some(0) {
            return Err("FS_IOC_SETFLAGS failed");
        }
        let refused = pwritev2_zz(fd, 0, RWF_NOAPPEND);
        let appended = pwritev2_zz(fd, 0, 0);
        if set_flags(fd, 0) != Some(0) {
            return Err("FS_IOC_SETFLAGS failed");
        }
        expect(
            refused,
            EPERM,
            "pwritev2 with RWF_NOAPPEND to an append-only file must be -EPERM",
        )?;
        if appended != Some(2) || !holds_at(fd, b"ZZZZefZZ", 2) {
            return Err("an append-only file did not grow by what was written");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pwritev2_noappend_goes_to_its_position
);

// ── fadvise64 / readahead / sync_file_range ────────────────────────

fn smoke_abi_ioerrno_fadvise_bad_advice() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `generic_fadvise`'s switch ends in `default: return -EINVAL;`.
        // 6 is the s390 DONTNEED value — a real portability bug on x86_64.
        expect(
            call(Syscall::Fadvise64.raw(), a3(fd as u64, 0, 0, 6)),
            EINVAL,
            "fadvise64 with an out-of-range advice must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fadvise_bad_advice);

fn smoke_abi_ioerrno_fadvise_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        expect(
            call(Syscall::Fadvise64.raw(), a3(rd as u64, 0, 0, 0)),
            ESPIPE,
            "fadvise64 on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fadvise_pipe_espipe);

fn smoke_abi_ioerrno_fadvise_valid_advice_ok() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // POSIX_FADV_WILLNEED — a hint NARF ignores, but must accept.
        expect(
            call(Syscall::Fadvise64.raw(), a3(fd as u64, 0, 0, 3)),
            0,
            "fadvise64 with a valid advice must succeed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fadvise_valid_advice_ok);

fn smoke_abi_ioerrno_readahead_pipe_einval() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        // `ksys_readahead`: only S_ISREG and S_ISBLK are eligible.
        expect(
            call(Syscall::Readahead.raw(), a2(rd as u64, 0, 4096)),
            EINVAL,
            "readahead on a pipe must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_readahead_pipe_einval);

fn smoke_abi_ioerrno_readahead_wronly_fd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd_flags(b"/abi/f\0", crate::fd::O_WRONLY as u64)?;
        // `if (!(file->f_mode & FMODE_READ)) return -EBADF;`
        expect(
            call(Syscall::Readahead.raw(), a2(fd as u64, 0, 4096)),
            EBADF,
            "readahead on a write-only fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_readahead_wronly_fd);

fn smoke_abi_ioerrno_sync_file_range_bad_flags() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `if (flags & ~VALID_FLAGS) goto out;` with ret = -EINVAL.
        expect(
            call(Syscall::SyncFileRange.raw(), a3(fd as u64, 0, 0, 8)),
            EINVAL,
            "sync_file_range with an unknown flag must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_sync_file_range_bad_flags);

fn smoke_abi_ioerrno_sync_file_range_negative_offset() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::SyncFileRange.raw(), a3(fd as u64, u64::MAX, 0, 0)),
            EINVAL,
            "sync_file_range with a negative offset must be -EINVAL",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_sync_file_range_negative_offset
);

fn smoke_abi_ioerrno_sync_file_range_pipe_espipe() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe()?;
        expect(
            call(Syscall::SyncFileRange.raw(), a3(wr as u64, 0, 0, 0)),
            ESPIPE,
            "sync_file_range on a pipe must be -ESPIPE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_sync_file_range_pipe_espipe);

// ── fcntl: F_DUPFD floor and memfd seals ───────────────────────────

fn smoke_abi_ioerrno_fcntl_dupfd_floor_too_high() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `f_dupfd`: `if (from >= nofile) return -EINVAL;`. The harness's
        // RLIMIT_NOFILE soft limit is 1024.
        expect(
            call(Syscall::Fcntl.raw(), a2(fd as u64, 0 /* F_DUPFD */, 4096)),
            EINVAL,
            "F_DUPFD above RLIMIT_NOFILE must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_dupfd_floor_too_high);

fn smoke_abi_ioerrno_fcntl_get_seals_non_memfd() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `memfd_get_seals` returns -EINVAL when the file has no seal word.
        // EPERM (the old answer) sends the caller hunting for a privilege.
        expect(
            call(
                Syscall::Fcntl.raw(),
                a2(fd as u64, 1034 /* F_GET_SEALS */, 0),
            ),
            EINVAL,
            "F_GET_SEALS on a non-memfd must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_get_seals_non_memfd);

fn smoke_abi_ioerrno_fcntl_seals_bad_fd() -> TestResult {
    with_setup(|| {
        // The fdget in the fcntl entry precedes memfd_fcntl entirely.
        expect(
            call(Syscall::Fcntl.raw(), a2(4242, 1034 /* F_GET_SEALS */, 0)),
            EBADF,
            "F_GET_SEALS on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_seals_bad_fd);

// ── the positive paths these validations must not break ────────────
//
// Every check added above rejects something. These pin the other side: the
// arguments that must keep working, so a later tightening cannot quietly
// turn a supported call into an error.

fn smoke_abi_ioerrno_fadvise_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Fadvise64.raw(), a3(4242, 0, 0, 0)),
            EBADF,
            "fadvise64 on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fadvise_bad_fd);

fn smoke_abi_ioerrno_fadvise_negative_len() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `generic_fadvise`: `if (!mapping || len < 0) return -EINVAL;`
        expect(
            call(Syscall::Fadvise64.raw(), a3(fd as u64, 0, u64::MAX, 0)),
            EINVAL,
            "fadvise64 with a negative len must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fadvise_negative_len);

fn smoke_abi_ioerrno_readahead_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::Readahead.raw(), a2(4242, 0, 4096)),
            EBADF,
            "readahead on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_readahead_bad_fd);

fn smoke_abi_ioerrno_readahead_regular_file_ok() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(Syscall::Readahead.raw(), a2(fd as u64, 0, 4096)),
            0,
            "readahead on a readable regular file must succeed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_readahead_regular_file_ok);

fn smoke_abi_ioerrno_sync_file_range_bad_fd() -> TestResult {
    with_setup(|| {
        expect(
            call(Syscall::SyncFileRange.raw(), a3(4242, 0, 0, 0)),
            EBADF,
            "sync_file_range on a closed fd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_sync_file_range_bad_fd);

fn smoke_abi_ioerrno_sync_file_range_valid_ok() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // SYNC_FILE_RANGE_WRITE_AND_WAIT — the whole VALID_FLAGS set.
        expect(
            call(Syscall::SyncFileRange.raw(), a3(fd as u64, 0, 6, 7)),
            0,
            "sync_file_range over a valid range must succeed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_sync_file_range_valid_ok);

fn smoke_abi_ioerrno_fcntl_dupfd_valid_floor() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // A floor inside RLIMIT_NOFILE still duplicates, at the lowest free
        // slot at or above it — the new EINVAL check must not swallow this.
        match call(Syscall::Fcntl.raw(), a2(fd as u64, 0 /* F_DUPFD */, 100)) {
            Some(new_fd) if new_fd >= 100 => Ok(()),
            _ => Err("F_DUPFD with an in-range floor must return a new fd >= it"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_dupfd_valid_floor);

// ── memfd seals: the three outcomes fcntl must tell apart ──────────
//
// `mm/memfd.c::memfd_add_seals`:
//   !(file->f_mode & FMODE_WRITE)     -> -EPERM
//   seals & ~F_ALL_SEALS              -> -EINVAL
//   *file_seals & F_SEAL_SEAL         -> -EPERM
// A caller that retries with a corrected seal set needs EINVAL and EPERM
// distinguished; both were the same `-1` sentinel before.

const F_ADD_SEALS: u64 = 1033;
const F_GET_SEALS: u64 = 1034;
const MFD_ALLOW_SEALING: u64 = 0x0002;
const F_SEAL_SEAL: i64 = 0x0001;
const F_SEAL_WRITE: u64 = 0x0008;

fn make_memfd(flags: u64) -> Result<u32, &'static str> {
    let name = b"seal-test\0";
    match call(Syscall::MemfdCreate.raw(), a1(name.as_ptr() as u64, flags)) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("memfd_create failed"),
    }
}

fn smoke_abi_ioerrno_memfd_add_seal_succeeds() -> TestResult {
    with_setup(|| {
        let fd = make_memfd(MFD_ALLOW_SEALING)?;
        if call(
            Syscall::Fcntl.raw(),
            a2(fd as u64, F_ADD_SEALS, F_SEAL_WRITE),
        ) != Some(0)
        {
            return Err("F_ADD_SEALS(F_SEAL_WRITE) on a sealable memfd should succeed");
        }
        match call(Syscall::Fcntl.raw(), a2(fd as u64, F_GET_SEALS, 0)) {
            Some(seals) if seals as u64 & F_SEAL_WRITE != 0 => Ok(()),
            _ => Err("F_GET_SEALS did not report the seal just added"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_memfd_add_seal_succeeds);

fn smoke_abi_ioerrno_memfd_add_seal_unknown_bit() -> TestResult {
    with_setup(|| {
        let fd = make_memfd(MFD_ALLOW_SEALING)?;
        // `if (seals & ~(unsigned int)F_ALL_SEALS) return -EINVAL;` — a bad
        // seal set is a caller error, not a refusal, and the caller can fix
        // it and retry. EPERM (the old answer) told it to give up instead.
        expect(
            call(
                Syscall::Fcntl.raw(),
                a2(fd as u64, F_ADD_SEALS, 0x4000_0000),
            ),
            EINVAL,
            "F_ADD_SEALS with an undefined seal bit must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_memfd_add_seal_unknown_bit);

fn smoke_abi_ioerrno_memfd_add_seal_already_sealed() -> TestResult {
    with_setup(|| {
        let fd = make_memfd(MFD_ALLOW_SEALING)?;
        if call(
            Syscall::Fcntl.raw(),
            a2(fd as u64, F_ADD_SEALS, F_SEAL_SEAL as u64),
        ) != Some(0)
        {
            return Err("F_ADD_SEALS(F_SEAL_SEAL) should succeed once");
        }
        // `if (*file_seals & F_SEAL_SEAL) { error = -EPERM; }` — a genuine
        // refusal, and the one case that stays EPERM.
        expect(
            call(
                Syscall::Fcntl.raw(),
                a2(fd as u64, F_ADD_SEALS, F_SEAL_WRITE),
            ),
            EPERM,
            "F_ADD_SEALS on an F_SEAL_SEAL'd memfd must be -EPERM",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_memfd_add_seal_already_sealed
);

// `F_SEAL_FUTURE_WRITE` (Linux 5.1) and `F_SEAL_EXEC` (6.3) are members of
// `F_ALL_SEALS`. Firefox seals its IPC shared memory with
// SEAL|SHRINK|GROW|FUTURE_WRITE; rejecting that set as EINVAL left the
// launch hung.
const F_SEAL_SHRINK: u64 = 0x0002;
const F_SEAL_GROW: u64 = 0x0004;
const F_SEAL_FUTURE_WRITE: u64 = 0x0010;
const F_SEAL_EXEC: u64 = 0x0020;

fn smoke_abi_ioerrno_memfd_add_seal_future_write_and_exec() -> TestResult {
    with_setup(|| {
        let fd = make_memfd(MFD_ALLOW_SEALING)?;
        let firefox = F_SEAL_SEAL as u64 | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE;
        if call(
            Syscall::Fcntl.raw(),
            a2(fd as u64, F_ADD_SEALS, firefox | F_SEAL_EXEC),
        ) != Some(0)
        {
            return Err("F_ADD_SEALS with FUTURE_WRITE|EXEC (members of F_ALL_SEALS) must succeed");
        }
        // "SEAL_EXEC implies SEAL_WRITE, making W^X from the start.": the
        // memfd was made with its execute bits.
        match call(Syscall::Fcntl.raw(), a2(fd as u64, F_GET_SEALS, 0)) {
            Some(seals) if seals as u64 == firefox | F_SEAL_EXEC | F_SEAL_WRITE => Ok(()),
            _ => Err("F_GET_SEALS did not report the seals just added and the implied one"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_memfd_add_seal_future_write_and_exec
);

/// `memfd_alloc_file`: `MFD_NOEXEC_SEAL` sets `F_SEAL_EXEC` and allows further
/// seals by itself.
fn smoke_abi_ioerrno_memfd_noexec_seal_is_the_first_seal() -> TestResult {
    const MFD_NOEXEC_SEAL: u64 = 0x0008;
    with_setup(|| {
        let fd = make_memfd(MFD_NOEXEC_SEAL)? as u64;
        let seals = || call(Syscall::Fcntl.raw(), a2(fd, F_GET_SEALS, 0));
        if seals() != Some(F_SEAL_EXEC as i64) {
            return Err("MFD_NOEXEC_SEAL did not set F_SEAL_EXEC alone");
        }
        if call(Syscall::Fcntl.raw(), a2(fd, F_ADD_SEALS, F_SEAL_GROW)) != Some(0)
            || seals() != Some((F_SEAL_EXEC | F_SEAL_GROW) as i64)
        {
            return Err("a memfd made with MFD_NOEXEC_SEAL took no further seal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_memfd_noexec_seal_is_the_first_seal
);

fn smoke_abi_ioerrno_memfd_future_write_seal_refuses_new_writes() -> TestResult {
    with_setup(|| {
        let fd = make_memfd(MFD_ALLOW_SEALING)? as u64;
        let data = b"pre-seal";
        if call(
            Syscall::Write.raw(),
            a2(fd, data.as_ptr() as u64, data.len() as u64),
        ) != Some(data.len() as i64)
        {
            return Err("write before the seal should succeed");
        }
        if call(
            Syscall::Fcntl.raw(),
            a2(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE),
        ) != Some(0)
        {
            return Err("F_ADD_SEALS(F_SEAL_FUTURE_WRITE) should succeed");
        }
        // `mm/shmem.c::shmem_write_begin`: a write seal of either kind is
        // -EPERM for write(2).
        expect(
            call(
                Syscall::Write.raw(),
                a2(fd, data.as_ptr() as u64, data.len() as u64),
            ),
            EPERM,
            "write after F_SEAL_FUTURE_WRITE must be -EPERM",
        )?;
        // mmap's seal check runs after the address-space lookup.
        install_test_address_space()?;
        const PROT_READ: u64 = 0x1;
        const PROT_WRITE: u64 = 0x2;
        const MAP_SHARED: u64 = 0x1;
        const MAP_PRIVATE: u64 = 0x2;
        let map = |prot: u64, flags: u64| {
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 4096,
                    arg2: prot,
                    arg3: flags,
                    arg4: fd,
                    arg5: 0,
                },
            )
        };
        // `mm/memfd.c::check_write_seal`: a new MAP_SHARED|PROT_WRITE
        // mapping under a write seal is -EPERM.
        expect(
            map(PROT_READ | PROT_WRITE, MAP_SHARED),
            EPERM,
            "shared writable mmap after F_SEAL_FUTURE_WRITE must be -EPERM",
        )?;
        // The seal leaves read-only shared and copy-on-write private mappings
        // alone — that is how Firefox hands the sealed region to children.
        if !matches!(map(PROT_READ, MAP_SHARED), Some(addr) if addr > 0) {
            return Err("read-only shared mmap of a write-sealed memfd must succeed");
        }
        if !matches!(map(PROT_READ | PROT_WRITE, MAP_PRIVATE), Some(addr) if addr > 0) {
            return Err("private writable mmap of a write-sealed memfd must succeed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_memfd_future_write_seal_refuses_new_writes
);

fn smoke_abi_ioerrno_memfd_without_allow_sealing() -> TestResult {
    with_setup(|| {
        // Without MFD_ALLOW_SEALING the file starts F_SEAL_SEAL'd, so it is
        // still a memfd — F_GET_SEALS reports, F_ADD_SEALS refuses.
        let fd = make_memfd(0)?;
        match call(Syscall::Fcntl.raw(), a2(fd as u64, F_GET_SEALS, 0)) {
            Some(seals) if seals == F_SEAL_SEAL => {}
            _ => return Err("a non-sealable memfd must report F_SEAL_SEAL"),
        }
        expect(
            call(
                Syscall::Fcntl.raw(),
                a2(fd as u64, F_ADD_SEALS, F_SEAL_WRITE),
            ),
            EPERM,
            "F_ADD_SEALS without MFD_ALLOW_SEALING must be -EPERM",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_memfd_without_allow_sealing);

// ── precedence and argument width ──────────────────────────────────
//
// Getting an errno right is only half of it: the kernel also fixes WHERE in
// the sequence each check runs, and how wide each argument is. These pin the
// cases where a validation added above could otherwise pre-empt an earlier
// check, or reject a value the kernel would have truncated into range.

fn smoke_abi_ioerrno_preadv2_bad_fd_outranks_bad_flag() -> TestResult {
    with_setup(|| {
        let mut dst = [0u8; 4];
        let iov = iovec(dst.as_mut_ptr() as u64, 4);
        // `do_preadv` resolves the descriptor, and `vfs_readv` checks FMODE,
        // imports the iovec and short-circuits an empty vector — all before
        // the flag word reaches `kiocb_set_rw_flags`. So a closed fd is
        // -EBADF even when the flags are also garbage.
        expect(
            preadv2_with_flags(4242, &iov, 0x1000),
            EBADF,
            "preadv2 must report -EBADF before it looks at the flag word",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_preadv2_bad_fd_outranks_bad_flag
);

fn smoke_abi_ioerrno_preadv2_empty_vector_ignores_flags() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `if (!tot_len) goto out;` returns 0 without ever validating flags.
        let r = call_raw(
            Syscall::Preadv2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: 0,
                arg2: 0, // iovcnt == 0 → nothing to transfer
                arg3: 0,
                arg4: 0,
                arg5: 0x1000, // an unsupported RWF_ bit, never reached
            },
        );
        expect(
            (r.status == SyscallReturn::OK).then_some(r.value as i64),
            0,
            "preadv2 over an empty vector must return 0 without checking flags",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_preadv2_empty_vector_ignores_flags
);

fn smoke_abi_ioerrno_eventfd2_count_is_32_bit() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE2(eventfd2, unsigned int, count, ...)` — the initial
        // counter is 32 bits. Seeding from the full register would start this
        // eventfd at (1 << 32) + 5 instead of 5, so the first read returns a
        // value that never existed.
        let fd = match call(Syscall::Eventfd.raw(), a1((1u64 << 32) | 5, 0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("eventfd2 failed"),
        };
        let mut buf = [0u8; 8];
        if call(
            Syscall::Read.raw(),
            a2(fd as u64, buf.as_mut_ptr() as u64, 8),
        ) != Some(8)
        {
            return Err("eventfd read did not return 8 bytes");
        }
        match u64::from_ne_bytes(buf) {
            5 => Ok(()),
            _ => Err("eventfd2 must truncate its initial count to 32 bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_eventfd2_count_is_32_bit);

fn smoke_abi_ioerrno_fcntl_dupfd_bad_fd_outranks_floor() -> TestResult {
    with_setup(|| {
        // `do_fcntl` is handed an already-resolved file, so the entry's
        // fdget_raw reports -EBADF before F_DUPFD ever inspects its floor.
        expect(
            call(Syscall::Fcntl.raw(), a2(4242, 0 /* F_DUPFD */, 4096)),
            EBADF,
            "F_DUPFD on a closed fd must be -EBADF, not -EINVAL for the floor",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_fcntl_dupfd_bad_fd_outranks_floor
);

fn smoke_abi_ioerrno_fcntl_flag_commands_validate_fd_first() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE3(fcntl)` resolves `fdget_raw(fd)` before command
        // dispatch. Every flag operation—and even an unknown command—must
        // therefore report EBADF for a closed descriptor, never EINVAL or a
        // fabricated successful flag word.
        for cmd in [1, 2, 3, 4, 9999] {
            if call(Syscall::Fcntl.raw(), a2(4242, cmd, u64::MAX)) != Some(EBADF) {
                return Err("fcntl flag command did not validate the fd first");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_fcntl_flag_commands_validate_fd_first
);

fn smoke_abi_ioerrno_fcntl_dupfd_floor_is_32_bit() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // `int argi = (int)arg` — the floor is the low 32 bits, so this is a
        // floor of 0 and duplicates normally. Comparing the untruncated
        // register against RLIMIT_NOFILE rejected it with -EINVAL instead.
        match call(
            Syscall::Fcntl.raw(),
            a2(fd as u64, 0 /* F_DUPFD */, 1u64 << 32),
        ) {
            Some(new_fd) if new_fd >= 0 => Ok(()),
            _ => Err("F_DUPFD must truncate its floor to 32 bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_dupfd_floor_is_32_bit);

fn smoke_abi_ioerrno_memfd_bad_seal_bit_outranks_sealed() -> TestResult {
    with_setup(|| {
        // Created without MFD_ALLOW_SEALING, so it already carries
        // F_SEAL_SEAL. `memfd_add_seals` still validates the REQUESTED set
        // first, so an undefined bit is -EINVAL here, not the -EPERM the
        // already-sealed state would otherwise produce.
        let fd = make_memfd(0)?;
        expect(
            call(
                Syscall::Fcntl.raw(),
                a2(fd as u64, F_ADD_SEALS, 0x4000_0000),
            ),
            EINVAL,
            "an undefined seal bit must be -EINVAL even on a sealed memfd",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_memfd_bad_seal_bit_outranks_sealed
);

// ── large transfers must be staged, not attempted in one copy ──────
//
// `validate_rw_user_range` deliberately skips NARF's generic 16-MiB
// single-copy cap so a large request is not rejected outright. That only
// works if the handler then honours the cap by chunking, the way sys_read and
// sys_write do. A single allocation the size of the request both asks the
// kernel heap for far too much and fails the copy on the 16-MiB limit — where
// Linux caps at MAX_RW_COUNT and transfers.

/// 16 MiB + 1: one byte past NARF's single-copy limit, so any handler that
/// does the whole transfer in one buffer fails here.
const OVER_COPY_LIMIT: usize = 16 * 1024 * 1024 + 1;

fn smoke_abi_ioerrno_pread64_over_copy_limit_is_chunked() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        let mut dst = alloc::vec![0u8; 64];
        // A count past the copy limit against a 6-byte file: the transfer is
        // short, but the handler must get there by staging rather than by
        // allocating `count` bytes up front.
        match call(
            Syscall::Pread64.raw(),
            a3(
                fd as u64,
                dst.as_mut_ptr() as u64,
                OVER_COPY_LIMIT as u64,
                0,
            ),
        ) {
            Some(6) if &dst[..6] == b"abcdef" => Ok(()),
            _ => Err("a pread past the 16-MiB copy limit must still transfer"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pread64_over_copy_limit_is_chunked
);

fn smoke_abi_ioerrno_pwrite64_over_copy_limit_is_chunked() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // The source really is one big buffer; the handler must copy it in
        // bounded pieces. 17 MiB crosses the limit with room to spare.
        let src = alloc::vec![b'q'; OVER_COPY_LIMIT];
        match call(
            Syscall::Pwrite64.raw(),
            a3(fd as u64, src.as_ptr() as u64, src.len() as u64, 0),
        ) {
            Some(n) if n == OVER_COPY_LIMIT as i64 => {}
            _ => return Err("a pwrite past the 16-MiB copy limit must still transfer"),
        }
        // Spot-check the far end so a short write that reported the full
        // count cannot pass.
        let mut tail = [0u8; 4];
        match call(
            Syscall::Pread64.raw(),
            a3(
                fd as u64,
                tail.as_mut_ptr() as u64,
                4,
                (OVER_COPY_LIMIT - 4) as u64,
            ),
        ) {
            Some(4) if &tail == b"qqqq" => Ok(()),
            _ => Err("the tail of a chunked pwrite was not written"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pwrite64_over_copy_limit_is_chunked
);

fn smoke_abi_ioerrno_preadv_single_iovec_over_copy_limit() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_rw(b"/abi/f\0")?;
        // ONE iovec larger than the copy limit. import_rw_iovecs caps the
        // whole vector at MAX_RW_COUNT, which is far above 16 MiB, so the
        // per-iovec staging is what has to be bounded.
        let mut dst = alloc::vec![0u8; OVER_COPY_LIMIT];
        let iov = iovec(dst.as_mut_ptr() as u64, OVER_COPY_LIMIT as u64);
        match call(
            Syscall::Preadv.raw(),
            a3(fd as u64, iov.as_ptr() as u64, 1, 0),
        ) {
            Some(6) if &dst[..6] == b"abcdef" => Ok(()),
            _ => Err("a preadv iovec past the copy limit must still transfer"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_preadv_single_iovec_over_copy_limit
);

fn smoke_abi_ioerrno_epoll_fd_is_rdwr() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        // `do_epoll_create` opens the anon inode `O_RDWR | (flags & O_CLOEXEC)`.
        // F_GETFL == 3.
        match call(Syscall::Fcntl.raw(), a2(ep as u64, 3, 0)) {
            Some(flags) if flags as u32 & crate::fd::O_ACCMODE == crate::fd::O_RDWR => Ok(()),
            _ => Err("an epoll fd must report O_RDWR from F_GETFL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_fd_is_rdwr);

// ── RLIMIT_NOFILE / EMFILE ─────────────────────────────────────────
//
// `fs/file.c::alloc_fd` bounds the descriptor NUMBER, not the count of open
// descriptors:
//
//   fd = find_next_fd(fdt, fd);
//   error = -EMFILE;
//   if (unlikely(fd >= end)) goto out;
//
// with `end` = `rlimit(RLIMIT_NOFILE)` for every ordinary fd-creating call.
// NARF's table used to search upward without a bound, so -EMFILE was
// unreachable from every one of them and a descriptor leak grew silently
// instead of failing where the program could still notice.

const RLIMIT_NOFILE: u64 = 7;

/// Lower this task's RLIMIT_NOFILE soft limit to `cur`.
fn set_nofile(cur: u64) -> Result<(), &'static str> {
    // struct rlimit { rlim_t rlim_cur; rlim_t rlim_max; }
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&cur.to_ne_bytes());
    buf[8..].copy_from_slice(&4096u64.to_ne_bytes());
    match call(
        Syscall::Setrlimit.raw(),
        a1(RLIMIT_NOFILE, buf.as_ptr() as u64),
    ) {
        Some(0) => Ok(()),
        _ => Err("setrlimit(RLIMIT_NOFILE) failed"),
    }
}

fn smoke_abi_ioerrno_open_reports_emfile_at_the_limit() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        // stdio occupies 0..=2, so a limit of 4 leaves exactly one slot.
        set_nofile(4)?;
        let first = open_rw(b"/abi/f\0")?;
        if first != 3 {
            return Err("the first open should land at fd 3");
        }
        // The next lowest free number is 4, which is the limit itself.
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(v) if v == EMFILE => Ok(()),
            _ => Err("open past RLIMIT_NOFILE must be -EMFILE"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_open_reports_emfile_at_the_limit
);

fn smoke_abi_ioerrno_emfile_create_has_no_side_effect() -> TestResult {
    with_memfs("/abi", "abi", &[], || {
        // Linux `FD_ADD(flags, do_file_open(...))` reserves the fd before it
        // evaluates the create expression. With stdio filling this limit,
        // O_CREAT must fail before the directory is mutated.
        set_nofile(3)?;
        const O_CREAT_RDWR: u64 = 0o100 | 0o2;
        match call_open(c"/abi/not-created".as_ptr() as u64, O_CREAT_RDWR) {
            Some(v) if v == EMFILE => {}
            _ => return Err("O_CREAT at RLIMIT_NOFILE must be -EMFILE"),
        }

        // Raise the limit so descriptor exhaustion cannot mask lookup. If the
        // failed create leaked an inode, this read-only open would succeed.
        set_nofile(16)?;
        match call_open(
            c"/abi/not-created".as_ptr() as u64,
            crate::fd::O_RDONLY as u64,
        ) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("O_CREAT returning EMFILE left a visible inode behind"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_emfile_create_has_no_side_effect
);

fn smoke_abi_ioerrno_dup_reports_emfile() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(4)?;
        let fd = open_rw(b"/abi/f\0")?;
        // dup(2) asks for any free slot, so exhaustion is -EMFILE — the
        // signal a server sheds load on. -EBADF would say its own descriptor
        // bookkeeping was broken, which is a different kind of bug entirely.
        expect(
            call(Syscall::Dup.raw(), a0(fd as u64)),
            EMFILE,
            "dup past RLIMIT_NOFILE must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_dup_reports_emfile);

fn smoke_abi_ioerrno_dup_bad_fd_still_ebadf_at_the_limit() -> TestResult {
    with_setup(|| {
        set_nofile(3)?; // stdio fills the table exactly
                        // `fget_raw(fildes)` fails before `get_unused_fd_flags` is reached,
                        // so a closed source is -EBADF even with no slot to put it in.
        expect(
            call(Syscall::Dup.raw(), a0(4242)),
            EBADF,
            "dup of a closed fd must be -EBADF, not -EMFILE",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_dup_bad_fd_still_ebadf_at_the_limit
);

fn smoke_abi_ioerrno_dup2_out_of_range_is_ebadf() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(8)?;
        let fd = open_rw(b"/abi/f\0")?;
        // `ksys_dup3`: `if (newfd >= rlimit(RLIMIT_NOFILE)) return -EBADF;`.
        // dup2 names an exact descriptor, so out-of-range is a bad argument
        // rather than exhaustion — the one place the two errnos diverge.
        expect(
            call(Syscall::Dup2.raw(), a1(fd as u64, 8)),
            EBADF,
            "dup2 to a descriptor at RLIMIT_NOFILE must be -EBADF, not -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_dup2_out_of_range_is_ebadf);

fn smoke_abi_ioerrno_dup3_out_of_range_is_ebadf() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(8)?;
        let fd = open_rw(b"/abi/f\0")?;
        expect(
            call(
                Syscall::Dup3.raw(),
                a2(fd as u64, 9, crate::fd::O_CLOEXEC as u64),
            ),
            EBADF,
            "dup3 to a descriptor past RLIMIT_NOFILE must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_dup3_out_of_range_is_ebadf);

fn smoke_abi_ioerrno_fcntl_dupfd_reports_emfile() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(5)?;
        let fd = open_rw(b"/abi/f\0")?; // fd 3
                                        // A floor of 4 is legal (below the limit), but the only slot at or
                                        // above it is 4 — and once that is taken the allocation itself
                                        // fails. `f_dupfd` reports the floor error as -EINVAL and this one
                                        // as -EMFILE; they are separate answers to separate questions.
        if call(Syscall::Fcntl.raw(), a2(fd as u64, 0 /* F_DUPFD */, 4)) != Some(4) {
            return Err("the first F_DUPFD at floor 4 should land at fd 4");
        }
        expect(
            call(Syscall::Fcntl.raw(), a2(fd as u64, 0 /* F_DUPFD */, 4)),
            EMFILE,
            "F_DUPFD with no free slot below the limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fcntl_dupfd_reports_emfile);

fn smoke_abi_ioerrno_pipe_is_all_or_nothing_at_the_limit() -> TestResult {
    with_setup(|| {
        // stdio holds 0..=2; a limit of 4 leaves exactly ONE free slot, so
        // the read end fits and the write end does not.
        set_nofile(4)?;
        let mut buf = [0u8; 8];
        let r = call_raw(Syscall::Pipe.raw(), a0(buf.as_mut_ptr() as u64));
        if r.status != SyscallReturn::OK || r.value as i64 != EMFILE {
            return Err("pipe with one free slot must be -EMFILE");
        }
        // `__do_pipe_flags` does `put_unused_fd(fdr)` on the second failure.
        // If the read end were left installed, this open would find no slot
        // and the caller could never recover by freeing one descriptor.
        match call_open(c"/dev/null".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(3) => Ok(()),
            _ => Err("a failed pipe must not consume a descriptor"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_pipe_is_all_or_nothing_at_the_limit
);

fn smoke_abi_ioerrno_emfile_is_positional_not_a_count() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(6)?;
        // Open three (fds 3, 4, 5) then close the middle one. Two are open,
        // well under a limit of 6 — but the lowest free NUMBER is 4, so the
        // next open must succeed there. A count-based check would have let
        // this through too; the distinction shows up in the reverse case,
        // which the `open_reports_emfile_at_the_limit` case above pins.
        let a = open_rw(b"/abi/f\0")?;
        let b = open_rw(b"/abi/f\0")?;
        let c = open_rw(b"/abi/f\0")?;
        if (a, b, c) != (3, 4, 5) {
            return Err("opens did not land at the lowest free descriptors");
        }
        if call(Syscall::Close.raw(), a0(b as u64)) != Some(0) {
            return Err("close failed");
        }
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(4) => {}
            _ => return Err("open did not reuse the freed descriptor"),
        }
        // Now every number below the limit is taken.
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(v) if v == EMFILE => Ok(()),
            _ => Err("open must be -EMFILE once every number below the limit is used"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_emfile_is_positional_not_a_count
);

fn smoke_abi_ioerrno_raising_the_limit_takes_effect() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        set_nofile(4)?;
        let _fd = open_rw(b"/abi/f\0")?;
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(v) if v == EMFILE => {}
            _ => return Err("expected -EMFILE at the lowered limit"),
        }
        // The bound is read from the task's rlimits on every fd-creating
        // call, so a raise applies to the very next one — no table state to
        // invalidate, which is what makes `setrlimit` usable as a recovery.
        set_nofile(16)?;
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("raising RLIMIT_NOFILE must let the next open succeed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_raising_the_limit_takes_effect
);

// ── every fd-creating syscall reports the SAME exhaustion errno ─────
//
// Enforcing RLIMIT_NOFILE made ~49 allocation-failure arms reachable for the
// first time. Each one had inherited whatever sentinel its handler happened
// to use, so the same condition — no free descriptor — surfaced as EPERM
// from one syscall, EBADF from another and EMFILE from a third. Linux reaches
// `get_unused_fd_flags` from all of them and answers -EMFILE.

/// Fill the descriptor table so no free number remains below `limit`.
///
/// Pipes take two slots at a time, so an odd number of free slots would leave
/// exactly one behind — and one free slot is enough for every single-fd
/// syscall under test to succeed, which is how the first version of this
/// helper quietly tested nothing. Fill the remainder with `dup`, which takes
/// exactly one, then assert saturation rather than assuming it.
fn saturate_descriptors(limit: u64) -> Result<(), &'static str> {
    set_nofile(limit)?;
    let mut next = 3u64; // stdio occupies 0..=2
    while limit - next >= 2 {
        make_pipe()?;
        next += 2;
    }
    while next < limit {
        match call(Syscall::Dup.raw(), a0(0)) {
            Some(fd) if fd >= 0 => next += 1,
            _ => return Err("could not fill the final descriptor slot"),
        }
    }
    // The whole point of the helper: prove there is nothing left to allocate.
    match call(Syscall::Dup.raw(), a0(0)) {
        Some(v) if v == EMFILE => Ok(()),
        _ => Err("the descriptor table was not actually saturated"),
    }
}

fn assert_emfile(num: u32, args: SyscallArgs, what: &'static str) -> Result<(), &'static str> {
    let r = call_raw(num, args);
    match (r.status == SyscallReturn::OK).then_some(r.value as i64) {
        Some(v) if v == EMFILE => Ok(()),
        _ => Err(what),
    }
}

fn smoke_abi_ioerrno_timerfd_create_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        // `fs/timerfd.c` publishes via anon_inode_getfd -> get_unused_fd_flags.
        assert_emfile(
            Syscall::TimerfdCreate.raw(),
            a1(1 /* CLOCK_MONOTONIC */, 0),
            "timerfd_create at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_timerfd_create_reports_emfile
);

fn smoke_abi_ioerrno_signalfd_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        let mask = [0u8; 8];
        assert_emfile(
            Syscall::Signalfd.raw(),
            a3(u64::MAX /* new fd */, mask.as_ptr() as u64, 8, 0),
            "signalfd at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_signalfd_reports_emfile);

fn smoke_abi_ioerrno_memfd_create_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        let name = b"m\0";
        assert_emfile(
            Syscall::MemfdCreate.raw(),
            a1(name.as_ptr() as u64, 0),
            "memfd_create at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_memfd_create_reports_emfile);

fn smoke_abi_ioerrno_pidfd_open_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        assert_emfile(
            Syscall::PidfdOpen.raw(),
            a1(FAKE_TASK, 0),
            "pidfd_open at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_pidfd_open_reports_emfile);

fn smoke_abi_ioerrno_socket_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        // AF_UNIX / SOCK_STREAM — `sock_map_fd` -> get_unused_fd_flags.
        assert_emfile(
            Syscall::SocketOpen.raw(),
            a2(1, 1, 0),
            "socket at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_socket_reports_emfile);

fn smoke_abi_ioerrno_epoll_create_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        assert_emfile(
            Syscall::EpollCreate.raw(),
            a0(0),
            "epoll_create1 at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_create_reports_emfile);

fn smoke_abi_ioerrno_eventfd_reports_emfile() -> TestResult {
    with_setup(|| {
        saturate_descriptors(8)?;
        assert_emfile(
            Syscall::Eventfd.raw(),
            a1(0, 0),
            "eventfd2 at the descriptor limit must be -EMFILE",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_eventfd_reports_emfile);

fn smoke_abi_ioerrno_open_and_dup_agree_on_emfile() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        // The point of the sweep: one condition, one errno, whichever door
        // the caller came through.
        saturate_descriptors(8)?;
        match call_open(c"/abi/f".as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(v) if v == EMFILE => {}
            _ => return Err("open at the limit must be -EMFILE"),
        }
        expect(
            call(Syscall::Dup.raw(), a0(0)),
            EMFILE,
            "dup at the limit must report the same -EMFILE as open",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_open_and_dup_agree_on_emfile
);

// ── epoll_wait / epoll_pwait / epoll_pwait2 ────────────────────────
//
// `fs/eventpoll.c::do_epoll_wait` fixes the order these are answered in:
//
//     CLASS(fd, f)(epfd); if (fd_empty(f)) return -EBADF;
//     ep_check_params():
//         maxevents <= 0 || maxevents > EP_MAX_EVENTS -> -EINVAL
//         !access_ok(evs, maxevents * sizeof(ev))     -> -EFAULT
//         !is_file_epoll(file)                        -> -EINVAL
//
// and `SYSCALL_DEFINE6(epoll_pwait)` runs `set_user_sigmask` ahead of all of
// it. The handler used to collapse every one of these into the `-1` sentinel
// and test the buffer BEFORE the descriptor.

fn smoke_abi_ioerrno_epoll_wait_bad_epfd() -> TestResult {
    with_setup(|| {
        let mut evs = [0u8; 64];
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(4242, evs.as_mut_ptr() as u64, 4, 0),
            ),
            EBADF,
            "epoll_wait on a closed epfd must be -EBADF",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_wait_bad_epfd);

fn smoke_abi_ioerrno_epoll_wait_bad_epfd_outranks_bad_maxevents() -> TestResult {
    with_setup(|| {
        let mut evs = [0u8; 64];
        // `do_epoll_wait` resolves the descriptor before `ep_check_params`,
        // so a closed epfd wins even though maxevents is also invalid.
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(4242, evs.as_mut_ptr() as u64, 0, 0),
            ),
            EBADF,
            "epoll_wait must report -EBADF before it validates maxevents",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_wait_bad_epfd_outranks_bad_maxevents
);

fn smoke_abi_ioerrno_epoll_wait_maxevents() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let mut evs = [0u8; 64];
        let buf = evs.as_mut_ptr() as u64;
        // `maxevents <= 0` — zero and negative are the same answer.
        expect(
            call(Syscall::EpollWait.raw(), a3(ep as u64, buf, 0, 0)),
            EINVAL,
            "epoll_wait with maxevents == 0 must be -EINVAL",
        )?;
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(ep as u64, buf, u32::MAX as u64, 0),
            ),
            EINVAL,
            "epoll_wait with a negative maxevents must be -EINVAL",
        )?;
        // `maxevents > EP_MAX_EVENTS` (INT_MAX / sizeof(struct epoll_event)).
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(ep as u64, buf, i32::MAX as u64, 0),
            ),
            EINVAL,
            "epoll_wait above EP_MAX_EVENTS must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_wait_maxevents);

fn smoke_abi_ioerrno_epoll_wait_maxevents_outranks_efault() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        // `ep_check_params` tests the count before `access_ok`, so a bad
        // maxevents wins over an unmapped output array.
        expect(
            call(Syscall::EpollWait.raw(), a3(ep as u64, BAD_PTR, 0, 0)),
            EINVAL,
            "epoll_wait must validate maxevents before the output buffer",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_wait_maxevents_outranks_efault
);

fn smoke_abi_ioerrno_epoll_wait_efault() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        expect(
            call(Syscall::EpollWait.raw(), a3(ep as u64, BAD_PTR, 4, 0)),
            EFAULT,
            "epoll_wait into an unmapped array must be -EFAULT",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_wait_efault);

fn smoke_abi_ioerrno_epoll_wait_not_an_epoll() -> TestResult {
    with_setup(|| {
        let (rd, _wr) = make_pipe()?;
        let mut evs = [0u8; 64];
        // The descriptor resolves and the params are fine, so this reaches
        // `!is_file_epoll(file)` — -EINVAL, not -EBADF.
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(rd as u64, evs.as_mut_ptr() as u64, 4, 0),
            ),
            EINVAL,
            "epoll_wait on a non-epoll fd must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_wait_not_an_epoll);

fn smoke_abi_ioerrno_epoll_wait_empty_set_times_out() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let mut evs = [0u8; 64];
        // The positive path the checks above must not break: a valid wait on
        // an empty interest list with a zero timeout reports no events.
        expect(
            call(
                Syscall::EpollWait.raw(),
                a3(ep as u64, evs.as_mut_ptr() as u64, 4, 0),
            ),
            0,
            "epoll_wait with a zero timeout must return 0, not an error",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_wait_empty_set_times_out
);

fn smoke_abi_ioerrno_epoll_pwait_bad_sigsetsize() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let mut evs = [0u8; 64];
        let mask = [0u8; 8];
        // `set_user_sigmask`: `if (sigsetsize != sizeof(sigset_t)) return
        // -EINVAL;`, and it runs BEFORE do_epoll_wait — so this beats even a
        // closed epfd. Silently ignoring the wrong size (the old behaviour)
        // left the caller's mask unapplied while the wait still succeeded,
        // so the signal it was blocking could be delivered inside the wait.
        let r = call_raw(
            Syscall::EpollPwait.raw(),
            SyscallArgs {
                arg0: ep as u64,
                arg1: evs.as_mut_ptr() as u64,
                arg2: 4,
                arg3: 0,
                arg4: mask.as_ptr() as u64,
                arg5: 4, // not sizeof(sigset_t)
            },
        );
        expect(
            (r.status == SyscallReturn::OK).then_some(r.value as i64),
            EINVAL,
            "epoll_pwait with a wrong sigsetsize must be -EINVAL",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_epoll_pwait_bad_sigsetsize);

fn smoke_abi_ioerrno_epoll_pwait2_faulting_timespec() -> TestResult {
    with_setup(|| {
        let ep = make_epoll()?;
        let mut evs = [0u8; 64];
        // `if (get_timespec64(&ts, timeout)) return -EFAULT;`
        let r = call_raw(
            Syscall::EpollPwait2.raw(),
            SyscallArgs {
                arg0: ep as u64,
                arg1: evs.as_mut_ptr() as u64,
                arg2: 4,
                arg3: BAD_PTR,
                arg4: 0,
                arg5: 0,
            },
        );
        expect(
            (r.status == SyscallReturn::OK).then_some(r.value as i64),
            EFAULT,
            "epoll_pwait2 with an unmapped timespec must be -EFAULT",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_pwait2_faulting_timespec
);

/// `ioctl(BTRFS_IOC_QGROUP_LIMIT)` and its six siblings are EPERM without
/// CAP_SYS_ADMIN.
///
/// Every quota and qgroup ioctl in `fs/btrfs/ioctl.c` opens with
///
/// ```text
/// if (!capable(CAP_SYS_ADMIN))
///         return -EPERM;
/// ```
///
/// NARF had none of them, so any process could reconfigure a filesystem's
/// quotas. The check lives at the syscall boundary rather than in the driver
/// because `FsOps::ioctl_async` carries no credential — the filesystem layer
/// never inspects the calling process — so this is where the caller's
/// capabilities are still in scope, and this is where it has to be tested.
///
/// The target is a regular file in a memfs: the gate sits inside the ioctl
/// dispatch, after a FIFO has already been answered with ENOTTY, so the fd
/// has to be one that reaches it. The privileged arm proving a NON-EPERM
/// answer is what shows this is a privilege gate rather than a blanket
/// refusal.
fn smoke_abi_ioerrno_btrfs_qgroup_ioctls_need_cap_sys_admin() -> TestResult {
    const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
    // The seven commands Linux gates, by number.
    const QUOTA_IOCTLS: [u64; 7] = [
        0xc010_9428, // QUOTA_CTL
        0x4018_9429, // QGROUP_ASSIGN
        0x4010_942a, // QGROUP_CREATE
        0x8030_942b, // QGROUP_LIMIT
        0x4040_942c, // QUOTA_RESCAN
        0x8040_942d, // QUOTA_RESCAN_STATUS
        0x0000_942e, // QUOTA_RESCAN_WAIT
    ];

    with_memfs("/abi-btrfs-qgroup", "qgroup", &[("data", b"x")], || {
        // A regular file, not a pipe. `sys_ioctl` short-circuits a FIFO whose
        // command the backend does not implement straight to ENOTTY -- which
        // is what Linux's `pipe_ioctl` does via `-ENOIOCTLCMD` -- and that
        // return happens BEFORE the quota gate, so a pipe never reaches it.
        // This test used a pipe on the reasoning that the gate keys off the
        // command number alone, which stopped being true when the FIFO arm
        // landed. What the fd refers to does matter: it has to be an fd whose
        // ioctl dispatch reaches the gate at all.
        let path = b"/abi-btrfs-qgroup/data\0";
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the regular file"),
        };
        let mut buf = [0u8; 64];

        // Unprivileged: every one of them is refused, and refused with EPERM
        // specifically — not the EINVAL or ENOTTY an unrecognised ioctl gets,
        // which is what userspace would see if the gate were missing.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        for cmd in QUOTA_IOCTLS {
            if call(Syscall::Ioctl.raw(), a2(fd, cmd, buf.as_mut_ptr() as u64)) != Some(EPERM) {
                crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);
                let _ = call(Syscall::Close.raw(), a0(fd));
                return Err("an unprivileged btrfs quota ioctl was not refused with EPERM");
            }
        }

        // Privileged: the gate opens. memfs implements none of these, so the
        // answer is whatever an unrecognised ioctl gets — the point is only
        // that it is no longer EPERM.
        crate::handlers::__test_set_caps(FAKE_TASK, CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        let privileged = call(
            Syscall::Ioctl.raw(),
            a2(fd, QUOTA_IOCTLS[3], buf.as_mut_ptr() as u64),
        );
        crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);
        let _ = call(Syscall::Close.raw(), a0(fd));
        if privileged == Some(EPERM) {
            return Err("CAP_SYS_ADMIN did not open the gate");
        }
        Ok(())
    })
}

kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_btrfs_qgroup_ioctls_need_cap_sys_admin
);

/// A path pointer the kernel cannot read is EFAULT, not EPERM.
///
/// `getname_flags` (`fs/namei.c`) is the first thing every path syscall does,
/// and it fails in exactly two ways: `strncpy_from_user` failing is -EFAULT,
/// and a path that reaches PATH_MAX without a terminator is -ENAMETOOLONG.
///
/// `readlink`, `readlinkat` and `mkdirat` answered -1 instead, which reaches
/// libc as EPERM — "operation not permitted" about a caller whose only
/// mistake was a bad pointer. Every other path syscall in NARF already
/// reported EFAULT here, so these three disagreed with their own siblings as
/// well as with Linux.
fn smoke_abi_ioerrno_path_syscalls_fault_not_eperm() -> TestResult {
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    with_setup(|| {
        let mut buf = [0u8; 64];
        expect(
            call(
                Syscall::Readlink.raw(),
                a2(BAD_PTR, buf.as_mut_ptr() as u64, buf.len() as u64),
            ),
            EFAULT,
            "readlink with an unreadable path was not EFAULT",
        )?;
        expect(
            call(
                Syscall::Readlinkat.raw(),
                SyscallArgs {
                    arg0: AT_FDCWD,
                    arg1: BAD_PTR,
                    arg2: buf.as_mut_ptr() as u64,
                    arg3: buf.len() as u64,
                    ..Default::default()
                },
            ),
            EFAULT,
            "readlinkat with an unreadable path was not EFAULT",
        )?;
        expect(
            call(Syscall::Mkdirat.raw(), a2(AT_FDCWD, BAD_PTR, 0o755)),
            EFAULT,
            "mkdirat with an unreadable path was not EFAULT",
        )?;

        // The handlers migrated off the unchecked path copy in the same pass.
        // Each answered EFAULT or the bare -1 sentinel before; all of them go
        // through `getname_flags`' two failures now.
        expect(
            call(Syscall::Statfs.raw(), a2(BAD_PTR, 0, 0)),
            EFAULT,
            "statfs with an unreadable path was not EFAULT",
        )?;
        // `creat` is one of the legacy calls arm64 does not wire (only
        // architectures defining `__ARCH_WANT_SYSCALL_DEPRECATED` have it).
        // Rather than drop the assertion there, issue what `creat` IS:
        //
        //     SYSCALL_DEFINE2(creat, pathname, mode)
        //     { flags = O_CREAT | O_WRONLY | O_TRUNC;
        //       return do_sys_open(AT_FDCWD, pathname, flags, mode); }
        //
        // Same `getname` on the same unreadable pointer, so the -EFAULT this
        // is testing is reached by the same path on both architectures.
        const O_CREAT_WRONLY_TRUNC: u64 = 0o100 | 0o1 | 0o1000;
        let creat_r = if wired(Syscall::Creat) {
            call(Syscall::Creat.raw(), a2(BAD_PTR, 0o644, 0))
        } else {
            call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, BAD_PTR, O_CREAT_WRONLY_TRUNC, 0o644),
            )
        };
        expect(
            creat_r,
            EFAULT,
            "creat with an unreadable path was not EFAULT",
        )?;
        expect(
            call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, BAD_PTR, 0)),
            EFAULT,
            "unlinkat with an unreadable path was not EFAULT",
        )?;
        expect(
            call(Syscall::Symlinkat.raw(), a3(BAD_PTR, AT_FDCWD, BAD_PTR, 0)),
            EFAULT,
            "symlinkat with an unreadable target was not EFAULT",
        )?;
        expect(
            call(Syscall::Truncate.raw(), a2(BAD_PTR, 0, 0)),
            EFAULT,
            "truncate with an unreadable path was not EFAULT",
        )?;

        // The other half of `getname_flags`: a readable pointer whose path
        // never terminates is ENAMETOOLONG, and reporting EFAULT for it would
        // send a caller looking at the wrong argument entirely.
        let long = [b'a'; 5000];
        expect(
            call(
                Syscall::Readlink.raw(),
                a2(
                    long.as_ptr() as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                ),
            ),
            ENAMETOOLONG,
            "readlink with an unterminated path was not ENAMETOOLONG",
        )?;
        expect(
            call(Syscall::Statfs.raw(), a2(long.as_ptr() as u64, 0, 0)),
            ENAMETOOLONG,
            "statfs with an unterminated path was not ENAMETOOLONG",
        )?;
        Ok(())
    })
}

kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_path_syscalls_fault_not_eperm
);

/// A hard link cannot span filesystems: EXDEV, and it must not be made.
///
/// `fs/namei.c::vfs_link` opens with `if (dir->i_sb != inode->i_sb) return
/// -EXDEV;`. NARF's `linkat`-by-fd forms — `AT_EMPTY_PATH` on an O_TMPFILE
/// fd, and `/proc/self/fd/N` — hand the destination directory a bare
/// `TcbArc<dyn FileOps>`, and MemFs stored it verbatim. So the link SUCCEEDED,
/// leaving a name in one filesystem backed by an inode another one owns:
/// its quota, its link count and its lifetime all accounted somewhere else.
/// The errno was the smaller half of that bug.
///
/// Both directions are checked. The refusal alone would also be satisfied by
/// a `linkat` that had simply stopped working, so the same-filesystem link
/// has to keep succeeding for the refusal to mean anything.
fn smoke_abi_ioerrno_linkat_across_filesystems_is_exdev() -> TestResult {
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    const AT_EMPTY_PATH: u64 = 0x1000;
    // The full O_TMPFILE value: `__O_TMPFILE | O_DIRECTORY`. `build_open_flags`
    // refuses the bare `__O_TMPFILE` bit with -EINVAL.
    const O_TMPFILE_BIT: u64 = 0o20_000_000 | 0o200_000;
    const O_RDWR: u64 = 2;

    // Filesystem A is the harness's mount; B is a SECOND, independent MemFs
    // mounted inside it. Two instances, so their superblocks differ — which is
    // the thing being tested. A same-type check alone would let them cross.
    with_memfs("/abi-xdev-a", "xdev-a", &[], || {
        let auth = narf_filesystem::bootstrap_mount_authority();
        let fs_b = narf_filesystem::MemFs::with_seeds("xdev-b", &[]);
        let mnt_b = match narf_filesystem::registry().mount(&auth, "/abi-xdev-b", fs_b) {
            Ok(h) => h,
            Err(_) => return Err("mount of the second filesystem failed"),
        };
        let result = (|| -> Result<(), &'static str> {
            // An O_TMPFILE inode in A — the form linkat-by-fd exists for.
            let dir_a = b"/abi-xdev-a\0";
            let fd = match call(
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    dir_a.as_ptr() as u64,
                    O_TMPFILE_BIT | O_RDWR,
                    0o600,
                ),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("openat(O_TMPFILE) on filesystem A failed"),
            };

            // Into B: refused, and with EXDEV specifically — not the
            // EOPNOTSUPP a backend that simply cannot link would report.
            let empty = b"\0";
            let cross = b"/abi-xdev-b/linked\0";
            let rc = call(
                Syscall::Linkat.raw(),
                a4(
                    fd,
                    empty.as_ptr() as u64,
                    AT_FDCWD,
                    cross.as_ptr() as u64,
                    AT_EMPTY_PATH,
                ),
            );
            if rc != Some(EXDEV) {
                let _ = call(Syscall::Close.raw(), a0(fd));
                return Err("a cross-filesystem linkat was not refused with EXDEV");
            }
            // And the refusal left nothing behind. Before the check existed
            // the link was MADE, so this is the half that matters: a name in
            // B backed by an inode A owns.
            if call_open(cross.as_ptr() as u64, 0).is_some_and(|r| r >= 0) {
                let _ = call(Syscall::Close.raw(), a0(fd));
                return Err("the refused cross-filesystem link was created anyway");
            }

            // Into A: still works. Without this the test would also pass if
            // linkat-by-fd had simply stopped working altogether.
            let same = b"/abi-xdev-a/linked\0";
            let rc = call(
                Syscall::Linkat.raw(),
                a4(
                    fd,
                    empty.as_ptr() as u64,
                    AT_FDCWD,
                    same.as_ptr() as u64,
                    AT_EMPTY_PATH,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            if rc != Some(0) {
                return Err("a same-filesystem linkat stopped working");
            }
            match call_open(same.as_ptr() as u64, 0) {
                Some(f) if f >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(f as u64));
                    Ok(())
                }
                _ => Err("the same-filesystem link is not readable"),
            }
        })();
        let _ = narf_filesystem::registry().unmount(&mnt_b, "/abi-xdev-b");
        result
    })
}

kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_linkat_across_filesystems_is_exdev
);

/// `linkat(fd, "", AT_FDCWD, new, AT_EMPTY_PATH)`.
fn link_fd(fd: u64, new: &[u8]) -> Option<i64> {
    const AT_EMPTY_PATH: u64 = 0x1000;
    let empty = b"\0";
    call(
        Syscall::Linkat.raw(),
        a4(
            fd,
            empty.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            AT_EMPTY_PATH,
        ),
    )
}

/// `linkat(AT_FDCWD, "/proc/self/fd/<fd>", AT_FDCWD, new, AT_SYMLINK_FOLLOW)`.
fn link_magic(fd: u64, new: &[u8]) -> Option<i64> {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    let magic = alloc::format!("/proc/self/fd/{fd}\0");
    call(
        Syscall::Linkat.raw(),
        a4(
            AT_FDCWD,
            magic.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            AT_SYMLINK_FOLLOW,
        ),
    )
}

/// Both forms of `linkat` that name the source by descriptor, which must
/// agree. A link either of them makes is removed again.
fn link_fd_both_ways(fd: u64, new: &[u8]) -> Result<Option<i64>, &'static str> {
    let mut answers = [None; 2];
    for (answer, link) in answers
        .iter_mut()
        .zip([link_fd as fn(u64, &[u8]) -> Option<i64>, link_magic])
    {
        *answer = link(fd, new);
        if *answer == Some(0) && call_unlink(new.as_ptr() as u64) != Some(0) {
            return Err("could not remove the name linkat by descriptor made");
        }
    }
    if answers[0] != answers[1] {
        return Err("linkat by AT_EMPTY_PATH and by /proc/self/fd/N disagree");
    }
    Ok(answers[0])
}

/// A link made from a descriptor needs what any other new name needs: write
/// and search permission on the directory that gains it.
///
/// `fs/namei.c::vfs_link` asks `may_create_dentry(idmap, dir, new_dentry)`
/// whichever way `filename_linkat` found the source, and `vfs_tmpfile` asks
/// `inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC)` before it creates an
/// inode there. The task owns `/abi-lfd/own` and not `/abi-lfd/root`, so the
/// same descriptor has to be refused in one and accepted in the other.
fn smoke_abi_ioerrno_linkat_by_fd_needs_a_writable_directory() -> TestResult {
    const O_TMPFILE: u64 = 0o20_000_000 | 0o200_000;
    const UID: u32 = 957;
    let result = with_memfs("/abi-lfd", "lfd", &[("f", b"data")], || {
        let root_dir = b"/abi-lfd/root\0";
        let own_dir = b"/abi-lfd/own\0";
        for dir in [&root_dir[..], &own_dir[..]] {
            expect(
                call_mkdir(dir.as_ptr() as u64, 0o755),
                0,
                "mkdir setup failed",
            )?;
        }
        expect(
            call(
                Syscall::Fchownat.raw(),
                a4(
                    AT_FDCWD,
                    own_dir.as_ptr() as u64,
                    u64::from(UID),
                    u64::from(UID),
                    0,
                ),
            ),
            0,
            "chown setup failed",
        )?;
        let taken = open_fd_flags(
            b"/abi-lfd/root/taken\0",
            u64::from(crate::fd::O_RDWR) | 0o100,
        )?;
        let _ = call(Syscall::Close.raw(), a0(u64::from(taken)));
        let handed_over = u64::from(open_fd_flags(b"/abi-lfd/f\0", 0)?);

        let task = crate::handlers::current_task_id();
        crate::handlers::__test_set_fsids(task, UID, UID);
        crate::handlers::__test_set_caps(task, 0, 0);
        let named = u64::from(open_fd_flags(b"/abi-lfd/f\0", 0)?);

        // `path_init` under LOOKUP_LINKAT_EMPTY: a file somebody else opened
        // is no source for AT_EMPTY_PATH, whatever the directory allows. The
        // magic link has no such rule.
        expect(
            link_fd(handed_over, b"/abi-lfd/own/new\0"),
            ENOENT,
            "linkat(AT_EMPTY_PATH) took a file another credential opened",
        )?;
        expect(
            link_magic(handed_over, b"/abi-lfd/own/kept\0"),
            0,
            "linkat through /proc/self/fd refused a file another credential opened",
        )?;

        expect(
            link_fd_both_ways(named, b"/abi-lfd/root/new\0")?,
            EACCES,
            "linkat by descriptor into another user's directory was not EACCES",
        )?;
        if call_open(c"/abi-lfd/root/new".as_ptr() as u64, 0) != Some(ENOENT) {
            return Err("the refused link was made anyway");
        }
        // The name is looked up before the directory's permission is asked.
        expect(
            link_fd_both_ways(named, b"/abi-lfd/root/taken\0")?,
            EEXIST,
            "linkat by descriptor onto an existing name was not EEXIST",
        )?;
        expect(
            link_fd_both_ways(named, b"/abi-lfd/own/new\0")?,
            0,
            "linkat by descriptor into the caller's own directory failed",
        )?;
        expect(
            link_fd_both_ways(named, b"/abi-lfd/own/slash/\0")?,
            ENOENT,
            "linkat by descriptor to a new name with a trailing slash was not ENOENT",
        )?;

        let tmpfile = |dir: &[u8]| {
            call(
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    dir.as_ptr() as u64,
                    O_TMPFILE | u64::from(crate::fd::O_RDWR),
                    0o600,
                ),
            )
        };
        expect(
            tmpfile(root_dir),
            EACCES,
            "O_TMPFILE in another user's directory was not EACCES",
        )?;
        // A fresh file for each form: once an unnamed file has been linked it
        // is an ordinary one.
        for (link, name) in [
            (
                link_fd as fn(u64, &[u8]) -> Option<i64>,
                &b"/abi-lfd/own/tmp1\0"[..],
            ),
            (link_magic, &b"/abi-lfd/own/tmp2\0"[..]),
        ] {
            let unnamed = match tmpfile(own_dir) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("O_TMPFILE in the caller's own directory failed"),
            };
            expect(
                link(unnamed, b"/abi-lfd/root/tmp\0"),
                EACCES,
                "an O_TMPFILE file was not refused by another user's directory",
            )?;
            expect(
                link(unnamed, name),
                0,
                "an O_TMPFILE file could not be named in the caller's own directory",
            )?;
        }
        // CAP_DAC_READ_SEARCH lifts the rule about the opener.
        const DAC_READ_SEARCH: u64 = 1 << 2;
        crate::handlers::__test_set_caps(task, DAC_READ_SEARCH, DAC_READ_SEARCH);
        expect(
            link_fd(handed_over, b"/abi-lfd/own/new\0"),
            0,
            "CAP_DAC_READ_SEARCH did not let linkat take a file handed over",
        )
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_linkat_by_fd_needs_a_writable_directory
);

/// `vfs_link` refuses an immutable or append-only file and a directory with
/// EPERM, for root too and whichever way the source is named.
fn smoke_abi_ioerrno_linkat_by_fd_refuses_immutable_and_directory() -> TestResult {
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    with_memfs(
        "/abi-lim",
        "lim",
        &[("fixed", b"data"), ("log", b"data")],
        || {
            for (path, mut flag) in [
                (&b"/abi-lim/fixed\0"[..], narf_filesystem::FS_IMMUTABLE_FL),
                (&b"/abi-lim/log\0"[..], narf_filesystem::FS_APPEND_FL),
            ] {
                let fd = u64::from(open_fd_flags(path, 0)?);
                expect(
                    link_fd_both_ways(fd, b"/abi-lim/new\0")?,
                    0,
                    "linkat by descriptor failed before the inode flag was set",
                )?;
                expect(
                    call(
                        Syscall::Ioctl.raw(),
                        a2(fd, FS_IOC_SETFLAGS, &mut flag as *mut u32 as u64),
                    ),
                    0,
                    "FS_IOC_SETFLAGS failed",
                )?;
                expect(
                    link_fd_both_ways(fd, b"/abi-lim/new\0")?,
                    EPERM,
                    "linkat by descriptor of an immutable or append-only file was not EPERM",
                )?;
            }
            let dir = u64::from(open_fd_flags(b"/abi-lim\0", 0)?);
            expect(
                link_fd_both_ways(dir, b"/abi-lim/new\0")?,
                EPERM,
                "linkat by descriptor of a directory was not EPERM",
            )
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_linkat_by_fd_refuses_immutable_and_directory
);

/// The mount decides before the directory does: `filename_create` takes
/// `mnt_want_write` (EROFS), and `filename_linkat` compares the two mounts
/// (EXDEV) even when both show the same filesystem.
fn smoke_abi_ioerrno_linkat_by_fd_respects_the_mount() -> TestResult {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 1 << 5;
    const MS_BIND: u64 = 1 << 12;
    with_setup(|| {
        let fs = b"tmpfs\0";
        let base = b"/abi-lmnt\0";
        let sub = b"/abi-lmnt/sub\0";
        let bound = b"/abi-lmnt-bind\0";
        let mount = |source: &[u8], target: &[u8], flags: u64| {
            call(
                Syscall::Mount.raw(),
                SyscallArgs {
                    arg0: source.as_ptr() as u64,
                    arg1: target.as_ptr() as u64,
                    arg2: fs.as_ptr() as u64,
                    arg3: flags,
                    ..Default::default()
                },
            )
        };
        expect(mount(fs, base, 0), 0, "tmpfs setup mount failed")?;
        let opened = core::cell::Cell::new(None);
        let outcome = (|| {
            expect(
                call_mkdir(sub.as_ptr() as u64, 0o755),
                0,
                "mkdir setup failed",
            )?;
            let created =
                open_fd_flags(b"/abi-lmnt/sub/f\0", u64::from(crate::fd::O_RDWR) | 0o100)?;
            let _ = call(Syscall::Close.raw(), a0(u64::from(created)));
            let fd = u64::from(open_fd_flags(b"/abi-lmnt/sub/f\0", 0)?);
            opened.set(Some(fd));
            expect(mount(sub, bound, MS_BIND), 0, "bind mount setup failed")?;
            let across = link_fd_both_ways(fd, b"/abi-lmnt-bind/new\0");
            let _ = call(Syscall::Umount2.raw(), a1(bound.as_ptr() as u64, 0));
            expect(
                across?,
                EXDEV,
                "linkat by descriptor through another mount of the filesystem was not EXDEV",
            )?;
            expect(
                link_fd_both_ways(fd, b"/abi-lmnt/sub/new\0")?,
                0,
                "linkat by descriptor within the mount failed",
            )?;
            expect(
                mount(fs, base, MS_REMOUNT | MS_RDONLY),
                0,
                "remount,ro failed",
            )?;
            expect(
                link_fd_both_ways(fd, b"/abi-lmnt/sub/new\0")?,
                EROFS,
                "linkat by descriptor on a read-only mount was not EROFS",
            )?;
            expect(
                call(
                    Syscall::Openat.raw(),
                    a3(
                        AT_FDCWD,
                        sub.as_ptr() as u64,
                        0o20_000_000 | 0o200_000 | u64::from(crate::fd::O_RDWR),
                        0o600,
                    ),
                ),
                EROFS,
                "O_TMPFILE on a read-only mount was not EROFS",
            )
        })();
        // An open file keeps the mount busy.
        if let Some(fd) = opened.get() {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        let _ = call(Syscall::Umount2.raw(), a1(base.as_ptr() as u64, 0));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_linkat_by_fd_respects_the_mount
);

/// `vfs_link`: "Make sure we don't allow creating hardlink to an unlinked
/// file". Only an `O_TMPFILE` inode that never had a name may be given one,
/// and `O_EXCL` says not even that.
fn smoke_abi_ioerrno_linkat_by_fd_does_not_revive_a_file() -> TestResult {
    const O_TMPFILE: u64 = 0o20_000_000 | 0o200_000;
    const O_EXCL: u64 = 0o200;
    with_memfs(
        "/abi-lnul",
        "lnul",
        &[("one", b"data"), ("two", b"data")],
        || {
            let open_dir = |flags: u64| match call_open(
                c"/abi-lnul".as_ptr() as u64,
                O_TMPFILE | flags | u64::from(crate::fd::O_RDWR),
            ) {
                Some(fd) if fd >= 0 => Ok(fd as u64),
                _ => Err("open(O_TMPFILE) failed"),
            };
            let gone = u64::from(open_fd_flags(b"/abi-lnul/one\0", 0)?);
            let kept = u64::from(open_fd_flags(b"/abi-lnul/two\0", 0)?);
            expect(
                link_fd(kept, b"/abi-lnul/three\0"),
                0,
                "a second link by descriptor failed",
            )?;
            for path in [&b"/abi-lnul/one\0"[..], &b"/abi-lnul/two\0"[..]] {
                expect(call_unlink(path.as_ptr() as u64), 0, "unlink setup failed")?;
            }
            expect(
                link_fd_both_ways(gone, b"/abi-lnul/new\0")?,
                ENOENT,
                "linkat by descriptor gave an unlinked file a new name",
            )?;
            expect(
                link_fd_both_ways(kept, b"/abi-lnul/new\0")?,
                0,
                "a file with another name left could not be linked by descriptor",
            )?;

            let exclusive = open_dir(O_EXCL)?;
            expect(
                link_fd_both_ways(exclusive, b"/abi-lnul/new\0")?,
                ENOENT,
                "an O_TMPFILE|O_EXCL file could be linked",
            )?;

            let unnamed = open_dir(0)?;
            expect(
                link_fd(unnamed, b"/abi-lnul/new\0"),
                0,
                "an O_TMPFILE file could not be linked",
            )?;
            expect(
                call_unlink(c"/abi-lnul/new".as_ptr() as u64),
                0,
                "unlink of the O_TMPFILE file's name failed",
            )?;
            expect(
                link_fd_both_ways(unnamed, b"/abi-lnul/new\0")?,
                ENOENT,
                "an O_TMPFILE file could be linked again after losing its name",
            )?;

            // Reopened through its magic link it is the same file on the same
            // mount.
            let unnamed = open_dir(0)?;
            let link = alloc::format!("/proc/self/fd/{unnamed}\0");
            let again = u64::from(open_fd_flags(
                link.as_bytes(),
                u64::from(crate::fd::O_RDWR),
            )?);
            expect(
                link_fd(again, b"/abi-lnul/new\0"),
                0,
                "a reopened O_TMPFILE file could not be linked",
            )
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_linkat_by_fd_does_not_revive_a_file
);

/// `link` by path makes the link in the caller's mount namespace, where its
/// checks looked, and never in the initial one.
fn smoke_abi_ioerrno_link_stays_in_the_mount_namespace() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    with_memfs("/abi-lns", "lns", &[], || {
        let dir = b"/abi-lns/d\0";
        let sub = b"/abi-lns/d/sub\0";
        let source = b"/abi-lns/d/source\0";
        let make = || {
            expect(
                call_mkdir(sub.as_ptr() as u64, 0o755),
                0,
                "mkdir setup failed",
            )?;
            let fd = open_fd_flags(source, u64::from(crate::fd::O_RDWR) | 0o100)?;
            let _ = call(Syscall::Close.raw(), a0(u64::from(fd)));
            Ok::<(), &'static str>(())
        };
        let link = |new: &[u8]| {
            call(
                Syscall::Linkat.raw(),
                a4(
                    AT_FDCWD,
                    source.as_ptr() as u64,
                    AT_FDCWD,
                    new.as_ptr() as u64,
                    0,
                ),
            )
        };
        expect(
            call_mkdir(dir.as_ptr() as u64, 0o755),
            0,
            "mkdir setup failed",
        )?;
        // The same names exist below the mount the namespace puts on top.
        make()?;
        expect(
            call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)),
            0,
            "unshare(CLONE_NEWNS) failed",
        )?;
        let result = (|| {
            let ns = crate::handlers::current_mount_namespace()
                .ok_or("unshare did not install a mount namespace")?;
            let auth = narf_filesystem::bootstrap_mount_authority();
            let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(MemFs::with_seeds("lns-private", &[]));
            if ns.mount_arc(&auth, "/abi-lns/d", fs).is_err() {
                return Err("the private mount failed");
            }
            make()?;
            for new in [&b"/abi-lns/d/same\0"[..], &b"/abi-lns/d/sub/other\0"[..]] {
                expect(link(new), 0, "link in a private mount namespace failed")?;
                if call_open(new.as_ptr() as u64, 0).is_none_or(|fd| fd < 0) {
                    return Err("the link is not in the caller's mount namespace");
                }
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result?;
        for new in [&b"/abi-lns/d/same\0"[..], &b"/abi-lns/d/sub/other\0"[..]] {
            expect(
                call_open(new.as_ptr() as u64, 0),
                ENOENT,
                "link in a private mount namespace made the link in the initial one",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_link_stays_in_the_mount_namespace
);

/// `open_by_handle_at` opens a file without the walk that would have checked
/// search permission on the way to it, so `may_decode_fh` wants
/// CAP_DAC_READ_SEARCH in the initial user namespace, before it decodes the
/// handle and after `handle_to_path` has checked the header.
fn smoke_abi_ioerrno_open_by_handle_at_needs_dac_read_search() -> TestResult {
    const DAC_OVERRIDE: u64 = 1 << 1;
    const DAC_READ_SEARCH: u64 = 1 << 2;
    with_memfs("/abi-fhcap", "fhcap", &[("f", b"hi")], || {
        let path = b"/abi-fhcap/f\0";
        let mut handle = [0u8; 64];
        handle[..4].copy_from_slice(&56u32.to_ne_bytes());
        let mut mount_id = 0i32;
        expect(
            call(
                Syscall::NameToHandleAt.raw(),
                a4(
                    AT_FDCWD,
                    path.as_ptr() as u64,
                    handle.as_mut_ptr() as u64,
                    &mut mount_id as *mut i32 as u64,
                    0,
                ),
            ),
            0,
            "name_to_handle_at setup failed",
        )?;
        // The handle is looked up on the mount of this.
        let mount = call_open(c"/abi-fhcap".as_ptr() as u64, 0)
            .filter(|fd| *fd >= 0)
            .ok_or("opening the mount failed")? as u64;
        let open = |handle: &[u8]| {
            call(
                Syscall::OpenByHandleAt.raw(),
                a2(mount, handle.as_ptr() as u64, 0),
            )
        };
        let task = crate::handlers::current_task_id();
        // CAP_DAC_OVERRIDE is a different capability and does not stand in.
        for caps in [0, DAC_OVERRIDE] {
            crate::handlers::__test_set_caps(task, caps, caps);
            expect(
                open(&handle),
                EPERM,
                "open_by_handle_at without CAP_DAC_READ_SEARCH was not EPERM",
            )?;
        }
        // A handle of an unknown type is not decoded to find that out, and a
        // malformed header is still the first thing refused.
        let mut other = handle;
        other[4..8].copy_from_slice(&0x1234i32.to_ne_bytes());
        expect(
            open(&other),
            EPERM,
            "an unprivileged caller learned whether a handle decodes",
        )?;
        other[..4].copy_from_slice(&0u32.to_ne_bytes());
        expect(
            open(&other),
            EINVAL,
            "a zero-length handle was not EINVAL before the capability check",
        )?;
        crate::handlers::__test_set_caps(task, DAC_READ_SEARCH, DAC_READ_SEARCH);
        match open(&handle) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("open_by_handle_at with CAP_DAC_READ_SEARCH failed"),
        }
        // The capability `unshare(CLONE_NEWUSER)` hands out is held over the
        // new namespace only.
        #[cfg(feature = "container")]
        {
            const CLONE_NEWUSER: u64 = 0x1000_0000;
            expect(
                call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)),
                0,
                "unshare(CLONE_NEWUSER) failed",
            )?;
            expect(
                open(&handle),
                EPERM,
                "a user namespace's own capability opened a handle",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_open_by_handle_at_needs_dac_read_search
);

/// `build_open_flags`: `if (flags & O_TRUNC) acc_mode |= MAY_WRITE;`.
/// Truncating is writing, whatever the access mode, so a file that the task
/// may only read keeps its contents.
fn smoke_abi_ioerrno_open_trunc_needs_write_permission() -> TestResult {
    const O_TRUNC: u64 = 0o1000;
    const O_WRONLY: u64 = 1;
    const UID: u32 = 957;
    let result = with_memfs("/abi-otr", "otr", &[("f", b"data")], || {
        let path = b"/abi-otr/f\0";
        expect(
            call(
                Syscall::Fchmodat.raw(),
                a2(AT_FDCWD, path.as_ptr() as u64, 0o644),
            ),
            0,
            "chmod setup failed",
        )?;
        let task = crate::handlers::current_task_id();
        crate::handlers::__test_set_fsids(task, UID, UID);
        crate::handlers::__test_set_caps(task, 0, 0);
        for access in [0, O_WRONLY] {
            expect(
                call_open(path.as_ptr() as u64, access | O_TRUNC),
                EACCES,
                "open(O_TRUNC) of a file the task may not write was not EACCES",
            )?;
        }
        let fd = u64::from(open_fd_flags(path, 0)?);
        let mut buf = [0u8; 8];
        expect(
            call(
                Syscall::Read.raw(),
                a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
            ),
            4,
            "a refused open(O_TRUNC) emptied the file",
        )
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_open_trunc_needs_write_permission
);

/// `ACC_MODE(3)` is MAY_READ | MAY_WRITE and `OPEN_FMODE(3)` is neither
/// FMODE_READ nor FMODE_WRITE: opening for ioctls alone needs permission for
/// both and lets the descriptor do neither.
fn smoke_abi_ioerrno_open_access_mode_three() -> TestResult {
    const NO_ACCESS: u64 = 3;
    const UID: u32 = 957;
    let result = with_memfs("/abi-om3", "om3", &[("f", b"data")], || {
        let path = b"/abi-om3/f\0";
        let ptr = path.as_ptr() as u64;
        expect(
            call(Syscall::Fchmodat.raw(), a2(AT_FDCWD, ptr, 0o644)),
            0,
            "chmod setup failed",
        )?;
        let fd = u64::from(open_fd_flags(path, NO_ACCESS)?);
        let mut buf = [0u8; 4];
        let at = buf.as_mut_ptr() as u64;
        expect(
            call(Syscall::Read.raw(), a2(fd, at, 4)),
            EBADF,
            "read through a descriptor of access mode 3 was not EBADF",
        )?;
        for write in [Syscall::Write, Syscall::Pwrite64] {
            expect(
                call(write.raw(), a3(fd, at, 4, 0)),
                EBADF,
                "write through a descriptor of access mode 3 was not EBADF",
            )?;
        }
        let task = crate::handlers::current_task_id();
        crate::handlers::__test_set_fsids(task, UID, UID);
        crate::handlers::__test_set_caps(task, 0, 0);
        expect(
            call_open(ptr, NO_ACCESS),
            EACCES,
            "access mode 3 opened a file the task may not write",
        )
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_open_access_mode_three);

/// `link_path_walk`: `may_lookup` wants MAY_EXEC on the directory before every
/// component, so a file behind a directory the task may not search is out of
/// reach whatever its own mode says, and so is the answer whether it exists.
/// A walk that starts at a descriptor or at the working directory checks from
/// there on: what lies above was never walked.
fn smoke_abi_ioerrno_open_needs_search_permission_on_the_way() -> TestResult {
    const O_CREAT: u64 = 0o100;
    const O_DIRECTORY: u64 = 0o200_000;
    const DAC_READ_SEARCH: u64 = 1 << 2;
    const UID: u32 = 957;
    let result = with_memfs("/abi-way", "way", &[], || {
        for (dir, mode) in [
            (&b"/abi-way/priv\0"[..], 0o700),
            (&b"/abi-way/priv/shared\0"[..], 0o777),
            (&b"/abi-way/own\0"[..], 0o755),
        ] {
            expect(
                call_mkdir(dir.as_ptr() as u64, mode),
                0,
                "mkdir setup failed",
            )?;
        }
        // Past the umask, so that only the way there refuses.
        expect(
            call_chmod(c"/abi-way/priv/shared".as_ptr() as u64, 0o777),
            0,
            "chmod setup failed",
        )?;
        for file in [
            &b"/abi-way/priv/f\0"[..],
            &b"/abi-way/priv/shared/g\0"[..],
            &b"/abi-way/own/h\0"[..],
        ] {
            let fd = open_fd_flags(file, O_CREAT | u64::from(crate::fd::O_RDWR))?;
            let _ = call(Syscall::Close.raw(), a0(u64::from(fd)));
            expect(
                call(
                    Syscall::Fchmodat.raw(),
                    a2(AT_FDCWD, file.as_ptr() as u64, 0o666),
                ),
                0,
                "chmod setup failed",
            )?;
        }
        for (target, link) in [
            (&b"/abi-way/priv/f\0"[..], &b"/abi-way/final\0"[..]),
            (&b"priv/shared\0"[..], &b"/abi-way/middle\0"[..]),
            (&b"/abi-way/own/h\0"[..], &b"/abi-way/priv/out\0"[..]),
        ] {
            expect(
                call_symlink(target.as_ptr() as u64, link.as_ptr() as u64),
                0,
                "symlink setup failed",
            )?;
        }
        let shared = u64::from(open_fd_flags(b"/abi-way/priv/shared\0", O_DIRECTORY)?);
        // A descriptor whose name leads somewhere else by now.
        let swapped = c"/abi-way/swapped".as_ptr() as u64;
        expect(call_mkdir(swapped, 0o755), 0, "mkdir setup failed")?;
        let stale = u64::from(open_fd_flags(b"/abi-way/swapped\0", O_DIRECTORY)?);
        expect(call_rmdir(swapped), 0, "rmdir setup failed")?;
        expect(
            call_symlink(c"/abi-way/priv/shared".as_ptr() as u64, swapped),
            0,
            "symlink setup failed",
        )?;
        let openat = |dirfd: u64, path: &[u8]| {
            let got = call(Syscall::Openat.raw(), a3(dirfd, path.as_ptr() as u64, 0, 0));
            if let Some(fd) = got.filter(|&fd| fd >= 0) {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                return Some(0);
            }
            got
        };

        let task = crate::handlers::current_task_id();
        crate::handlers::__test_set_fsids(task, UID, UID);
        crate::handlers::__test_set_caps(task, 0, 0);
        expect(
            openat(AT_FDCWD, b"/abi-way/own/h\0"),
            0,
            "a file behind directories everyone may search could not be opened",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/priv/f\0"),
            EACCES,
            "a file in another user's 0700 directory was opened",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/priv/missing\0"),
            EACCES,
            "a 0700 directory told another user what it does not hold",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/priv/shared/g\0"),
            EACCES,
            "a 0700 directory further up the way was not checked",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/final\0"),
            EACCES,
            "a final symlink led into another user's 0700 directory",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/middle/g\0"),
            EACCES,
            "a symlink on the way led through another user's 0700 directory",
        )?;
        expect(
            openat(AT_FDCWD, b"/abi-way/priv/out\0"),
            EACCES,
            "a symlink in another user's 0700 directory was followed",
        )?;
        expect(
            call_open(
                c"/abi-way/priv/shared/new".as_ptr() as u64,
                O_CREAT | u64::from(crate::fd::O_RDWR),
            ),
            EACCES,
            "a file was created behind another user's 0700 directory",
        )?;
        let link = |old: &[u8], new: &[u8]| {
            call(
                Syscall::Linkat.raw(),
                a4(
                    AT_FDCWD,
                    old.as_ptr() as u64,
                    AT_FDCWD,
                    new.as_ptr() as u64,
                    0,
                ),
            )
        };
        expect(
            link(b"/abi-way/priv/f\0", b"/abi-way/priv/shared/l\0"),
            EACCES,
            "link took a file from another user's 0700 directory",
        )?;
        expect(
            link(b"/abi-way/own/h\0", b"/abi-way/priv/shared/l\0"),
            EACCES,
            "link made a name behind another user's 0700 directory",
        )?;

        // From a descriptor, and from the working directory.
        expect(
            openat(shared, b"g\0"),
            0,
            "openat below a descriptor checked the directories above it",
        )?;
        expect(
            openat(shared, b"missing\0"),
            ENOENT,
            "a missing name below a descriptor was not ENOENT",
        )?;
        expect(
            openat(shared, b"../f\0"),
            EACCES,
            "openat climbed from a descriptor into a 0700 directory",
        )?;
        if openat(stale, b"g\0") == Some(0) {
            return Err("the name of a removed directory led behind a 0700 directory");
        }
        let private = c"/abi-way/priv/shared".as_ptr() as u64;
        expect(
            call(Syscall::Chdir.raw(), a0(private)),
            EACCES,
            "chdir went through another user's 0700 directory",
        )?;
        expect(
            call(Syscall::Fchdir.raw(), a0(shared)),
            0,
            "fchdir setup failed",
        )?;
        let relative = openat(AT_FDCWD, b"g\0");
        let absolute = openat(AT_FDCWD, b"/abi-way/priv/shared/g\0");
        let root = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
        expect(
            relative,
            0,
            "open below the working directory checked the directories above it",
        )?;
        expect(
            absolute,
            EACCES,
            "an absolute name was not checked because the working directory is there",
        )?;

        crate::handlers::__test_set_caps(task, DAC_READ_SEARCH, DAC_READ_SEARCH);
        expect(
            openat(AT_FDCWD, b"/abi-way/priv/f\0"),
            0,
            "CAP_DAC_READ_SEARCH does not search a directory",
        )
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_open_needs_search_permission_on_the_way
);

/// O_TMPFILE must mint the anonymous inode with the CREATING task's ownership
/// (Linux `vfs_tmpfile` → `inode_init_owner`), not a hardcoded root:0600.
///
/// Qt's `QSaveFile`/`QTemporaryFile` — KConfig's atomic config writer — writes
/// via `openat(O_TMPFILE, mode)` then `linkat(AT_EMPTY_PATH)` into place. When
/// the temp inode was born root:0600 regardless of the creator, the plasmalogin
/// greeter (uid 957) produced its own `~/.config/kdedefaults/*` files but then
/// could not read them back — KConfig reported "inaccessible config location"
/// and the greeter never rendered (black screen). Create as a non-root user and
/// prove the creator can reopen its own linked file.
fn smoke_abi_o_tmpfile_owned_by_creator_is_reopenable() -> TestResult {
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    const AT_EMPTY_PATH: u64 = 0x1000;
    // The full O_TMPFILE value: `__O_TMPFILE | O_DIRECTORY`. `build_open_flags`
    // refuses the bare `__O_TMPFILE` bit with -EINVAL.
    const O_TMPFILE_BIT: u64 = 0o20_000_000 | 0o200_000;
    const O_RDWR: u64 = 2;
    const O_RDONLY: u64 = 0;
    const EACCES: i64 = -13;

    let task = crate::handlers::current_task_id();
    // Create as a non-root user so ownership is observable — root would own the
    // node either way and hide the bug.
    crate::handlers::__test_set_fsids(task, 957, 957);

    let result = with_memfs("/abi-tmpf", "tmpf", &[], || {
        let dir = b"/abi-tmpf\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, O_TMPFILE_BIT | O_RDWR, 0o600),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(O_TMPFILE) on the memfs mount failed"),
        };
        // Materialise the anonymous inode into a name, exactly as QSaveFile does.
        let empty = b"\0";
        let named = b"/abi-tmpf/cfg\0";
        let rc = call(
            Syscall::Linkat.raw(),
            a4(
                fd,
                empty.as_ptr() as u64,
                AT_FDCWD,
                named.as_ptr() as u64,
                AT_EMPTY_PATH,
            ),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        if rc != Some(0) {
            return Err("linkat(AT_EMPTY_PATH) of the O_TMPFILE node failed");
        }
        // The CREATOR (still uid 957) must read its own file back. Pre-fix the
        // node was born root:0600, so this reopen EACCES'd — the greeter wedge.
        match call_open(named.as_ptr() as u64, O_RDONLY) {
            Some(r) if r >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(r as u64));
                Ok(())
            }
            Some(rc) if rc == EACCES => Err(
                "O_TMPFILE node born NOT owned by its creator (root:0600) — creator cannot reopen it",
            ),
            _ => Err("reopen of the linked O_TMPFILE file failed unexpectedly"),
        }
    });

    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_o_tmpfile_owned_by_creator_is_reopenable
);

/// `epoll_ctl` refuses a target that cannot be polled, with EPERM.
///
/// ```text
/// if (!file_can_poll(fd_file(tf)))
///         return -EPERM;
/// ```
///
/// `file_can_poll` is `f->f_op->poll != NULL`, which regular files and
/// directories do not have — a poll on file data is always "ready", so
/// registering one is a caller error rather than a no-op, and Linux says so.
///
/// The ordering is pinned too. This check sits after BOTH descriptors resolve
/// and BEFORE the -EINVAL arms for "epfd names itself" and "epfd is not an
/// epoll", so a call that is wrong in both ways reports EPERM. Getting that
/// backwards would report EINVAL and send a caller to inspect the wrong
/// argument.
fn smoke_abi_ioerrno_epoll_ctl_unpollable_target_is_eperm() -> TestResult {
    const EPOLL_CTL_ADD: u64 = 1;
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;

    with_memfs("/abi-epollp", "epollp", &[("data", b"x")], || {
        let path = b"/abi-epollp/data\0";
        let file = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the regular file"),
        };
        let ep = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut ev = [0u8; 12];
        ev[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN

        // A regular file has no poll: EPERM.
        let rc = call(
            Syscall::EpollCtl.raw(),
            a3(ep, EPOLL_CTL_ADD, file, ev.as_mut_ptr() as u64),
        );
        if rc != Some(EPERM) {
            let _ = call(Syscall::Close.raw(), a0(ep));
            let _ = call(Syscall::Close.raw(), a0(file));
            return Err("epoll_ctl on a regular file was not EPERM");
        }

        // Wrong in two ways at once — the epfd is a regular file too, so it is
        // both "not an epoll" (EINVAL) and the target is unpollable (EPERM).
        // Linux checks the target's pollability first.
        let rc = call(
            Syscall::EpollCtl.raw(),
            a3(file, EPOLL_CTL_ADD, file, ev.as_mut_ptr() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(ep));
        let _ = call(Syscall::Close.raw(), a0(file));
        if rc != Some(EPERM) {
            return Err("an unpollable target must outrank a non-epoll epfd");
        }

        // A pollable target still works, so this is a poll check and not a
        // blanket refusal. A pipe read end has a poll operation.
        let (r, w) = make_pipe()?;
        let ep2 = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("second epoll_create1 failed"),
        };
        let rc = call(
            Syscall::EpollCtl.raw(),
            a3(ep2, EPOLL_CTL_ADD, r as u64, ev.as_mut_ptr() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(ep2));
        let _ = call(Syscall::Close.raw(), a0(r as u64));
        let _ = call(Syscall::Close.raw(), a0(w as u64));
        let _ = AT_FDCWD;
        if rc != Some(0) {
            return Err("epoll_ctl on a pipe should still succeed");
        }
        Ok(())
    })
}

kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_ctl_unpollable_target_is_eperm
);

/// A tmpfs regular file is unpollable; a FIFO beside it is not.
///
/// Linux decides `file_can_poll` by which `file_operations` the open
/// installed. `shmem_file_operations` sets no `.poll`, so stored file data is
/// unpollable — but a FIFO is opened through `pipefifo_fops`, which has one.
///
/// Scope, so this is not read as more than it is: MemFs uses a distinct type
/// per kind, so the FIFO half here exercises `MemFifo` keeping the pollable
/// DEFAULT — not the per-inode `fs_inode_can_poll` rule, which only runs in
/// the on-disk backends this suite never mounts. That rule is pinned
/// directly by `smoke_filesystem_fs_inode_can_poll` instead. Verified by
/// making `fs_inode_can_poll` return a blanket false: this test still
/// passed, which is what showed it was not covering it.
fn smoke_abi_ioerrno_epoll_ctl_pollability_follows_the_inode() -> TestResult {
    const EPOLL_CTL_ADD: u64 = 1;
    const S_IFIFO: u64 = 0o010000;
    const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
    const O_RDWR: u64 = 2;
    const O_NONBLOCK: u64 = 0o4000;

    with_memfs("/abi-pollkind", "pollkind", &[("data", b"x")], || {
        let ep = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create failed"),
        };
        let mut ev = [0u8; 12];
        ev[..4].copy_from_slice(&1u32.to_ne_bytes()); // EPOLLIN

        // Regular file in this filesystem: no poll, EPERM.
        let reg = b"/abi-pollkind/data\0";
        let rfd = match call_open(reg.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the regular file"),
        };
        let rc = call(
            Syscall::EpollCtl.raw(),
            a3(ep, EPOLL_CTL_ADD, rfd, ev.as_mut_ptr() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(rfd));
        if rc != Some(EPERM) {
            let _ = call(Syscall::Close.raw(), a0(ep));
            return Err("a regular file should not be pollable");
        }

        // A FIFO in the SAME filesystem: opened through the pipe path, so it
        // keeps its poll and stays addable.
        let fifo = b"/abi-pollkind/pipe\0";
        // arm64 wires only `mknodat` (generic table nr 33); it takes a
        // directory fd ahead of the same pathname/mode/dev triple.
        let mknod_r = if wired(Syscall::Mknod) {
            call(
                Syscall::Mknod.raw(),
                a3(fifo.as_ptr() as u64, S_IFIFO | 0o644, 0, 0),
            )
        } else {
            call(
                Syscall::Mknodat.raw(),
                a3(AT_FDCWD, fifo.as_ptr() as u64, S_IFIFO | 0o644, 0),
            )
        };
        if mknod_r != Some(0) {
            // Not tolerated: without a FIFO this test proves only the
            // regular-file half, which is the half a blanket "this backend is
            // unpollable" would also satisfy.
            let _ = call(Syscall::Close.raw(), a0(ep));
            return Err("mknod(FIFO) failed, so the inode-type half never ran");
        }
        let ffd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, fifo.as_ptr() as u64, O_RDWR | O_NONBLOCK, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => {
                let _ = call(Syscall::Close.raw(), a0(ep));
                return Err("could not open the FIFO");
            }
        };
        let rc = call(
            Syscall::EpollCtl.raw(),
            a3(ep, EPOLL_CTL_ADD, ffd, ev.as_mut_ptr() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(ffd));
        let _ = call(Syscall::Close.raw(), a0(ep));
        if rc != Some(0) {
            return Err("a FIFO must stay pollable even in a filesystem whose files are not");
        }
        Ok(())
    })
}

kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_ctl_pollability_follows_the_inode
);

// ── creat(2) ────────────────────────────────────────────────────────
//
// Linux `fs/open.c::creat`:
//   do_sys_open(AT_FDCWD, pathname, O_CREAT | O_WRONLY | O_TRUNC, mode);
fn smoke_abi_ioerrno_creat_pos() -> TestResult {
    with_memfs("/abi-creat", "abi-creat", &[], || {
        if !wired(Syscall::Creat) {
            return Ok(());
        }
        let path = c"/abi-creat/new_file";
        let fd = match call(Syscall::Creat.raw(), a1(path.as_ptr() as u64, 0o644)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("creat on valid path should return a non-negative fd"),
        };
        // creat opens O_WRONLY: writes succeed
        let data = b"hello";
        let wr = call(
            Syscall::Write.raw(),
            a2(fd, data.as_ptr() as u64, data.len() as u64),
        );
        if wr != Some(5) {
            let _ = call(Syscall::Close.raw(), a0(fd));
            return Err("write to creat-opened descriptor should succeed");
        }
        // creat is O_WRONLY: read must fail with -EBADF
        let mut rdbuf = [0u8; 16];
        let rd = call(
            Syscall::Read.raw(),
            a2(fd, rdbuf.as_mut_ptr() as u64, rdbuf.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        if rd != Some(EBADF) {
            return Err("read from creat(O_WRONLY) descriptor must return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_creat_pos);

fn smoke_abi_ioerrno_creat_truncates_existing() -> TestResult {
    with_memfs(
        "/abi-creat-trunc",
        "abi-creat-trunc",
        &[("existing", b"0123456789")],
        || {
            if !wired(Syscall::Creat) {
                return Ok(());
            }
            let path = c"/abi-creat-trunc/existing";
            let fd = match call(Syscall::Creat.raw(), a1(path.as_ptr() as u64, 0o644)) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("creat on existing file should succeed"),
            };
            let _ = call(Syscall::Close.raw(), a0(fd));
            // Verify truncation to 0 bytes (O_TRUNC)
            let mut sb = [0u8; 144];
            if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
                return Err("stat on truncated file failed");
            }
            let size = i64::from_ne_bytes(sb[48..56].try_into().unwrap());
            if size != 0 {
                return Err("creat must truncate existing file to 0 bytes");
            }
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_creat_truncates_existing);

fn smoke_abi_ioerrno_creat_negative_errnos() -> TestResult {
    with_setup(|| {
        if !wired(Syscall::Creat) {
            return Ok(());
        }
        // Faulting pointer -> -EFAULT
        if call(Syscall::Creat.raw(), a1(BAD_PTR, 0o644)) != Some(EFAULT) {
            return Err("creat with faulting path pointer must return -EFAULT");
        }
        // Empty path -> -ENOENT
        if call(Syscall::Creat.raw(), a1(c"".as_ptr() as u64, 0o644)) != Some(ENOENT) {
            return Err("creat with empty path must return -ENOENT");
        }
        // Nonexistent directory path -> -ENOENT
        let bad_path = c"/abi-nonexistent-dir-creat/f";
        if call(Syscall::Creat.raw(), a1(bad_path.as_ptr() as u64, 0o644)) != Some(ENOENT) {
            return Err("creat with nonexistent parent directory must return -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_creat_negative_errnos);

// ── fsync / fdatasync pipe/fifo EINVAL ──────────────────────────────
//
// Linux `fs/sync.c::vfs_fsync_range`:
//   `if (!file->f_op->fsync) return -EINVAL;`
// Pipes and FIFOs do not define `fsync`, so fsync and fdatasync return -EINVAL.
fn smoke_abi_ioerrno_fdatasync_pipe_einval() -> TestResult {
    with_setup(|| {
        let (rfd, wfd) = make_pipe()?;
        let r_fsync = call(Syscall::Fsync.raw(), a0(rfd as u64));
        let w_fsync = call(Syscall::Fsync.raw(), a0(wfd as u64));
        let r_fdatasync = call(Syscall::Fdatasync.raw(), a0(rfd as u64));
        let w_fdatasync = call(Syscall::Fdatasync.raw(), a0(wfd as u64));
        let _ = call(Syscall::Close.raw(), a0(rfd as u64));
        let _ = call(Syscall::Close.raw(), a0(wfd as u64));

        if r_fsync != Some(EINVAL) || w_fsync != Some(EINVAL) {
            return Err("fsync on pipe descriptor must return -EINVAL");
        }
        if r_fdatasync != Some(EINVAL) || w_fdatasync != Some(EINVAL) {
            return Err("fdatasync on pipe descriptor must return -EINVAL");
        }
        // Closed / bad fds must be -EBADF
        if call(Syscall::Fsync.raw(), a0(9999)) != Some(EBADF) {
            return Err("fsync on bad fd must return -EBADF");
        }
        if call(Syscall::Fdatasync.raw(), a0(9999)) != Some(EBADF) {
            return Err("fdatasync on bad fd must return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_fdatasync_pipe_einval);

// ── syncfs(2) descriptor error validation ───────────────────────────
fn smoke_abi_ioerrno_syncfs_errno_and_valid() -> TestResult {
    with_memfs("/abi-syncfs", "abi-syncfs", &[("f", b"data")], || {
        let fd = open_fd_flags(b"/abi-syncfs/f\0", crate::fd::O_RDONLY as u64)?;
        if call(Syscall::Syncfs.raw(), a0(fd as u64)) != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            return Err("syncfs on valid open fd must return 0");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        // Closed / out-of-range fds must return -EBADF
        if call(Syscall::Syncfs.raw(), a0(9999)) != Some(EBADF) {
            return Err("syncfs on closed fd 9999 must return -EBADF");
        }
        if call(Syscall::Syncfs.raw(), a0((-1i64) as u64)) != Some(EBADF) {
            return Err("syncfs on fd -1 must return -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_syncfs_errno_and_valid);

// ── splice advanced precedence ───────────────────────────────────────
fn smoke_abi_ioerrno_splice_advanced_precedence() -> TestResult {
    with_memfs(
        "/abi-splice",
        "abi-splice",
        &[("src", b"test_source"), ("dst", b"test_dest")],
        || {
            let mk = |in_fd, off_in, out_fd, off_out, len, flags| SyscallArgs {
                arg0: in_fd,
                arg1: off_in,
                arg2: out_fd,
                arg3: off_out,
                arg4: len,
                arg5: flags,
            };

            // 1. requested == 0 fast path returns 0 before checking flags or fds
            if call(
                Syscall::Splice.raw(),
                mk(9999, BAD_PTR, 9998, BAD_PTR, 0, 0x80),
            ) != Some(0)
            {
                return Err("splice with len == 0 must return 0 before flags/fds");
            }

            // 2. flags & !SPLICE_F_ALL returns -EINVAL before fd lookup
            if call(Syscall::Splice.raw(), mk(9999, 0, 9998, 0, 10, 0x80)) != Some(EINVAL) {
                return Err("splice with invalid flags must return -EINVAL before fd lookup");
            }

            let (rd, wr) = make_pipe()?;
            let file_src = open_fd_flags(b"/abi-splice/src\0", crate::fd::O_RDONLY as u64)?;
            let file_dst = open_fd_flags(b"/abi-splice/dst\0", crate::fd::O_WRONLY as u64)?;

            // 3. Offset pointer on a pipe side returns -ESPIPE without dereferencing pointer
            if call(
                Syscall::Splice.raw(),
                mk(rd as u64, BAD_PTR, file_dst as u64, 0, 10, 0),
            ) != Some(ESPIPE)
            {
                return Err("splice with offset on pipe input must be -ESPIPE");
            }
            if call(
                Syscall::Splice.raw(),
                mk(file_src as u64, 0, wr as u64, BAD_PTR, 10, 0),
            ) != Some(ESPIPE)
            {
                return Err("splice with offset on pipe output must be -ESPIPE");
            }

            // 4. Neither descriptor is a pipe returns -EINVAL
            if call(
                Syscall::Splice.raw(),
                mk(file_src as u64, 0, file_dst as u64, 0, 10, 0),
            ) != Some(EINVAL)
            {
                return Err("splice without pipe descriptor must return -EINVAL");
            }

            // 5. Pipe read end passed as output (not writable) returns -EBADF
            if call(
                Syscall::Splice.raw(),
                mk(file_src as u64, 0, rd as u64, 0, 10, 0),
            ) != Some(EBADF)
            {
                return Err("splice with read-only pipe as output must return -EBADF");
            }

            let _ = call(Syscall::Close.raw(), a0(rd as u64));
            let _ = call(Syscall::Close.raw(), a0(wr as u64));
            let _ = call(Syscall::Close.raw(), a0(file_src as u64));
            let _ = call(Syscall::Close.raw(), a0(file_dst as u64));
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_splice_advanced_precedence);

// ── tee advanced precedence ──────────────────────────────────────────
fn smoke_abi_ioerrno_tee_advanced_precedence() -> TestResult {
    with_memfs(
        "/abi-tee",
        "abi-tee",
        &[("dst", b"destination_file")],
        || {
            // 1. Invalid flags returns -EINVAL before fds
            if call(Syscall::Tee.raw(), a3(9999, 9998, 10, 0x80)) != Some(EINVAL) {
                return Err("tee with invalid flags must return -EINVAL before fds");
            }

            // 2. len == 0 returns 0 before fds
            if call(Syscall::Tee.raw(), a3(9999, 9998, 0, 0)) != Some(0) {
                return Err("tee with len == 0 must return 0 before fds");
            }

            let (rd1, wr1) = make_pipe()?;
            let (rd2, wr2) = make_pipe()?;
            let file_dst = open_fd_flags(b"/abi-tee/dst\0", crate::fd::O_WRONLY as u64)?;

            // 3. Non-pipe destination returns -EINVAL
            if call(Syscall::Tee.raw(), a3(rd1 as u64, file_dst as u64, 10, 0)) != Some(EINVAL) {
                return Err("tee to non-pipe must return -EINVAL");
            }

            // 4. Same pipe input and output returns -EINVAL
            if call(Syscall::Tee.raw(), a3(rd1 as u64, wr1 as u64, 10, 0)) != Some(EINVAL) {
                return Err("tee to same pipe must return -EINVAL");
            }

            let _ = call(Syscall::Close.raw(), a0(rd1 as u64));
            let _ = call(Syscall::Close.raw(), a0(wr1 as u64));
            let _ = call(Syscall::Close.raw(), a0(rd2 as u64));
            let _ = call(Syscall::Close.raw(), a0(wr2 as u64));
            let _ = call(Syscall::Close.raw(), a0(file_dst as u64));
            Ok(())
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_ioerrno_tee_advanced_precedence);

// ── vmsplice advanced precedence ─────────────────────────────────────
fn smoke_abi_ioerrno_vmsplice_advanced_precedence() -> TestResult {
    with_memfs(
        "/abi-vmsplice",
        "abi-vmsplice",
        &[("f", b"test_target")],
        || {
            // 1. Invalid flags returns -EINVAL before fds
            if call(Syscall::Vmsplice.raw(), a3(9999, 0, 0, 0x80)) != Some(EINVAL) {
                return Err("vmsplice with invalid flags must return -EINVAL before fds");
            }

            let file_fd = open_fd_flags(b"/abi-vmsplice/f\0", crate::fd::O_WRONLY as u64)?;
            let (_rd, wr) = make_pipe()?;
            let mut buf = [0u8; 16];
            let iov = iovec(buf.as_mut_ptr() as u64, 16);

            // 2. total_len == 0 returns 0 even on a non-pipe fd
            if call(Syscall::Vmsplice.raw(), a3(file_fd as u64, 0, 0, 0)) != Some(0) {
                return Err("vmsplice with total_len == 0 on non-pipe must return 0");
            }

            // 3. total_len > 0 on a non-pipe returns -EBADF
            if call(
                Syscall::Vmsplice.raw(),
                a3(file_fd as u64, iov.as_ptr() as u64, 1, 0),
            ) != Some(EBADF)
            {
                return Err("vmsplice with total_len > 0 on non-pipe must return -EBADF");
            }

            // 4. nr_segs > 1024 returns -EINVAL
            if call(
                Syscall::Vmsplice.raw(),
                a3(wr as u64, iov.as_ptr() as u64, 1025, 0),
            ) != Some(EINVAL)
            {
                return Err("vmsplice with nr_segs > 1024 must return -EINVAL");
            }

            let _ = call(Syscall::Close.raw(), a0(file_fd as u64));
            let _ = call(Syscall::Close.raw(), a0(_rd as u64));
            let _ = call(Syscall::Close.raw(), a0(wr as u64));
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_vmsplice_advanced_precedence
);

// ── epoll_ctl precedence and DEL with NULL event ─────────────────────
fn smoke_abi_ioerrno_epoll_ctl_precedence_and_del() -> TestResult {
    with_memfs(
        "/abi-epoll",
        "abi-epoll",
        &[("target", b"regular_content")],
        || {
            let ep = make_epoll()?;
            let (rd, wr) = make_pipe()?;
            let file_fd = open_fd_flags(b"/abi-epoll/target\0", crate::fd::O_RDONLY as u64)?;
            let ev = epoll_event(1, 42);

            // 1. Faulting event pointer on ADD/MOD returns -EFAULT, outranking closed epfd 9999
            if call(
                Syscall::EpollCtl.raw(),
                a3(9999, EPOLL_CTL_ADD, rd as u64, BAD_PTR),
            ) != Some(EFAULT)
            {
                return Err(
                    "epoll_ctl(ADD) with faulting event must return -EFAULT outranking closed epfd",
                );
            }
            if call(
                Syscall::EpollCtl.raw(),
                a3(9999, EPOLL_CTL_MOD, rd as u64, BAD_PTR),
            ) != Some(EFAULT)
            {
                return Err(
                    "epoll_ctl(MOD) with faulting event must return -EFAULT outranking closed epfd",
                );
            }

            // 2. EPOLL_CTL_ADD of a valid target succeeds
            if call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, rd as u64, ev.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("epoll_ctl(ADD) should succeed");
            }

            // 3. EPOLL_CTL_DEL allows NULL event pointer and succeeds
            if call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_DEL, rd as u64, 0),
            ) != Some(0)
            {
                return Err("epoll_ctl(DEL) with NULL event pointer should return 0");
            }

            // 4. Target that cannot be polled (regular file) on non-epoll controller (pipe rd)
            // returns -EPERM (unpollable target check precedes epfd is-epoll check -EINVAL)
            if call(
                Syscall::EpollCtl.raw(),
                a3(rd as u64, EPOLL_CTL_ADD, file_fd as u64, ev.as_ptr() as u64),
            ) != Some(EPERM)
            {
                return Err("epoll_ctl on unpollable target with non-epoll controller must return -EPERM ahead of -EINVAL");
            }

            // 5. Adding epfd to itself returns -EINVAL
            if call(
                Syscall::EpollCtl.raw(),
                a3(ep as u64, EPOLL_CTL_ADD, ep as u64, ev.as_ptr() as u64),
            ) != Some(EINVAL)
            {
                return Err("epoll_ctl adding epfd to itself must return -EINVAL");
            }

            let _ = call(Syscall::Close.raw(), a0(ep as u64));
            let _ = call(Syscall::Close.raw(), a0(rd as u64));
            let _ = call(Syscall::Close.raw(), a0(wr as u64));
            let _ = call(Syscall::Close.raw(), a0(file_fd as u64));
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ioerrno_epoll_ctl_precedence_and_del
);
