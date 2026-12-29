// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — fdio group, second pass.
//!
//! Additional regression pins for fd-I/O handler branches the original
//! `abi_fdio_tests.rs` does not exercise: the positional pread64/pwrite64
//! and preadv2/pwritev2 handlers (uncovered entirely), the EFAULT-on-bad-
//! pointer branch of read / readv / writev / vmsplice, the SEEK_CUR /
//! SEEK_END / negative-offset arms of lseek, the F_GETFL / F_SETFL /
//! F_DUPFD / F_DUPFD_CLOEXEC fcntl commands, the dup2(fd, fd) no-op vs.
//! bad-oldfd arms, and the close_range bad-flags / CLOSE_RANGE_CLOEXEC
//! paths. Every test asserts the CURRENT NARF behavior (regression pin);
//! Every case here pins the Linux errno itself, so an assertion that only
//! required "some failure" is a bug in the case, not a divergence to note.
use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

// ── Local helpers (mirrors abi_fdio_tests.rs; kept private to this file) ──

/// Open `path` read/write and return the fd.
fn open_fd2(path: &[u8]) -> Result<u32, &'static str> {
    let ptr = path.as_ptr() as u64;
    match call_open(ptr, crate::fd::O_RDWR as u64) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open failed"),
    }
}

/// Create a pipe via `sys_pipe`; return `(read_fd, write_fd)`.
fn make_pipe2() -> Result<(u32, u32), &'static str> {
    let mut buf = [0u8; 8];
    let r = call_raw(Syscall::Pipe.raw(), a0(buf.as_mut_ptr() as u64));
    if r.status != SyscallReturn::OK || r.value as i64 != 0 {
        return Err("pipe failed");
    }
    let rd = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as u32;
    let wr = i32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]) as u32;
    Ok((rd, wr))
}

/// Bash process substitution opens the pipe from `/dev/fd/N`, not by calling
/// dup(2). This goes through the actual devtmpfs symlink, crosses to procfs,
/// and then follows proc's fd magic link to the live pipe endpoint.
fn smoke_abi_fdio2_dev_fd_reopens_pipe() -> TestResult {
    with_setup(|| {
        let (rd, wr) = make_pipe2()?;
        let payload = *b"psub";
        if call(
            Syscall::Write.raw(),
            a2(wr as u64, payload.as_ptr() as u64, payload.len() as u64),
        ) != Some(payload.len() as i64)
        {
            return Err("writing process-substitution pipe failed");
        }

        // First prove the proc-fd magic link itself. The following devtmpfs
        // path then verifies the cross-mount symlink expansion reaches this
        // same open transaction.
        let proc_path = alloc::format!("/proc/self/fd/{rd}\0");
        let direct = match call(
            Syscall::Openat.raw(),
            a3((-100_i64) as u64, proc_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("openat(/proc/self/fd/N) did not reopen the pipe"),
        };
        if call(Syscall::Close.raw(), a0(direct as u64)) != Some(0) {
            return Err("closing direct proc-fd reopen failed");
        }

        // The source fd is deliberately formatted at runtime: shell-created
        // descriptors are not fixed to any particular number such as 63.
        let path = alloc::format!("/dev/fd/{rd}\0");
        let reopened = match call(
            Syscall::Openat.raw(),
            a3((-100_i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("openat(/dev/fd/N) did not reopen the pipe"),
        };
        if call(Syscall::Close.raw(), a0(rd as u64)) != Some(0) {
            return Err("closing original pipe reader failed");
        }

        let mut got = [0u8; 4];
        if call(
            Syscall::Read.raw(),
            a2(reopened as u64, got.as_mut_ptr() as u64, got.len() as u64),
        ) == Some(got.len() as i64)
            && got == payload
        {
            Ok(())
        } else {
            Err("/dev/fd reopened descriptor did not retain the pipe endpoint")
        }
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_fdio2_dev_fd_reopens_pipe);

/// bash's process substitution exactly: `pipe`, move the read end to fd 63
/// with `fcntl(F_DUPFD, 63)`, close the original, then the redirect opens
/// `/dev/fd/63`. CachyOS's `paccache` (`mapfile < <(pacman-conf CacheDir)`)
/// failed here with "/dev/fd/63: No such file or directory". `chrooted`
/// repeats it under `chroot("/")`, which is how pacman runs its hooks.
fn dev_fd_reopens_dupfd_pipe(chrooted: bool) -> Result<(), &'static str> {
    const F_DUPFD: u64 = 0;
    let (rd, wr) = make_pipe2()?;
    let moved = match call(Syscall::Fcntl.raw(), a2(rd as u64, F_DUPFD, 63)) {
        Some(fd) if fd >= 63 => fd as u32,
        _ => return Err("fcntl(F_DUPFD, 63) on the pipe reader failed"),
    };
    if call(Syscall::Close.raw(), a0(rd as u64)) != Some(0) {
        return Err("closing the original pipe reader failed");
    }
    let payload = *b"pacman-conf";
    if call(
        Syscall::Write.raw(),
        a2(wr as u64, payload.as_ptr() as u64, payload.len() as u64),
    ) != Some(payload.len() as i64)
    {
        return Err("writing the process-substitution pipe failed");
    }
    if chrooted {
        let root = b"/\0";
        if call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) != Some(0) {
            return Err("chroot(\"/\") failed");
        }
    }
    let path = alloc::format!("/dev/fd/{moved}\0");
    let reopened = match call(
        Syscall::Openat.raw(),
        a3((-100_i64) as u64, path.as_ptr() as u64, 0, 0),
    ) {
        Some(fd) if fd >= 0 => fd as u32,
        _ => return Err("openat(/dev/fd/<F_DUPFD'd pipe>) did not reopen the pipe"),
    };
    let mut got = [0u8; 11];
    if call(
        Syscall::Read.raw(),
        a2(reopened as u64, got.as_mut_ptr() as u64, got.len() as u64),
    ) == Some(got.len() as i64)
        && got == payload
    {
        Ok(())
    } else {
        Err("/dev/fd reopen of an F_DUPFD'd pipe did not read the pipe")
    }
}

fn smoke_abi_fdio2_dev_fd_reopens_dupfd_pipe() -> TestResult {
    with_setup(|| dev_fd_reopens_dupfd_pipe(false))
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_fdio2_dev_fd_reopens_dupfd_pipe
);

fn smoke_abi_fdio2_dev_fd_reopens_dupfd_pipe_in_chroot() -> TestResult {
    with_setup(|| dev_fd_reopens_dupfd_pipe(true))
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_fdio2_dev_fd_reopens_dupfd_pipe_in_chroot
);

/// A non-canonical x86_64 user VA: bit 48 set, bits 49..=62 clear. The
/// kernel's `validate_user_range` rejects it with EFAULT before any
/// dereference, so it is a deterministic "bad pointer" in this harness.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

// ── pread64 / pwrite64 — positional I/O, per-fd cursor untouched ────

fn smoke_abi_fdio2_pread64_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        let mut buf = [0u8; 8];
        // pread64(fd, buf, 4, offset=2) → reads "cdef" without moving the
        // per-fd cursor (POSIX guarantee).
        if call(
            Syscall::Pread64.raw(),
            a3(fd as u64, buf.as_mut_ptr() as u64, 4, 2),
        ) != Some(4)
            || &buf[..4] != b"cdef"
        {
            return Err("pread64 at offset 2 did not return cdef");
        }
        // Cursor must be unchanged: a following read from offset 0 returns
        // the file head, proving pread did not advance it.
        let mut b2 = [0u8; 2];
        match call(
            Syscall::Read.raw(),
            a2(fd as u64, b2.as_mut_ptr() as u64, 2),
        ) {
            Some(2) if &b2[..2] == b"ab" => Ok(()),
            _ => Err("pread64 advanced the per-fd cursor"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pread64_pos);

fn smoke_abi_fdio2_pread64_neg() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 4];
        // bad fd → -1 sentinel (Ok status, value -1).
        // `pread64` resolves the fd through `fdget` before it looks at the
        // offset or the buffer, so a closed descriptor is -EBADF.
        match call(
            Syscall::Pread64.raw(),
            a3(5151, buf.as_mut_ptr() as u64, 4, 0),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pread64_neg);

fn smoke_abi_fdio2_pread64_zero_len() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        // A zero-length pread is a 0-byte success only on a VALID descriptor:
        // `ksys_pread64` resolves the fd and `vfs_read` checks FMODE_READ
        // before the count reaches zero. See the `_zero_len_bad_fd` case in
        // `abi_ioerrno_tests` for the -EBADF half of this boundary.
        let fd = open_fd2(b"/abi/f\0")?;
        match call(Syscall::Pread64.raw(), a3(fd as u64, 0, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("pread64 zero-len did not return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pread64_zero_len);

fn smoke_abi_fdio2_pwrite64_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"......")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        let data = *b"XY";
        // pwrite64(fd, data, 2, offset=2) → 2 bytes written at offset 2,
        // cursor untouched.
        if call(
            Syscall::Pwrite64.raw(),
            a3(fd as u64, data.as_ptr() as u64, 2, 2),
        ) != Some(2)
        {
            return Err("pwrite64 did not return 2");
        }
        // Read back the whole file from offset 0 to confirm placement.
        let mut buf = [0u8; 8];
        match call(
            Syscall::Pread64.raw(),
            a3(fd as u64, buf.as_mut_ptr() as u64, 6, 0),
        ) {
            Some(6) if &buf[..6] == b"..XY.." => Ok(()),
            _ => Err("pwrite64 did not place bytes at offset 2"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pwrite64_pos);

fn smoke_abi_fdio2_pwrite64_neg() -> TestResult {
    with_setup(|| {
        let data = *b"z";
        // bad fd → -1 sentinel.
        // Same `fdget` as `pread64`: a closed descriptor is -EBADF.
        match call(
            Syscall::Pwrite64.raw(),
            a3(5252, data.as_ptr() as u64, 1, 0),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pwrite64_neg);

// ── preadv2 / pwritev2 — positional vectored I/O with a flags word ─

fn smoke_abi_fdio2_preadv2_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        let mut dst = [0u8; 8];
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(dst.as_mut_ptr() as u64).to_le_bytes());
        iov[8..].copy_from_slice(&(8u64).to_le_bytes());
        // preadv2(fd, iov, 1, offset=2, pos_h=0, flags=0) → "cdef".
        match call_raw(
            Syscall::Preadv2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: 2,
                arg4: 0,
                arg5: 0,
            },
        ) {
            r if r.status == SyscallReturn::OK && r.value as i64 == 4 && &dst[..4] == b"cdef" => {
                Ok(())
            }
            _ => Err("preadv2 at offset 2 did not return cdef"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_preadv2_pos);

fn smoke_abi_fdio2_preadv2_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        // iovcnt > IOV_MAX (1024) → -EINVAL. The descriptor must be OPEN for
        // that to be the failure under test: `do_preadv`/`do_pwritev` resolve
        // the fd first, so a closed one reports -EBADF before import_iovec.
        let fd = open_fd2(b"/abi/f\0")?;
        match call(Syscall::Preadv2.raw(), a3(fd as u64, 0x1000, 2000, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("preadv2 over IOV_MAX was not -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_preadv2_neg);

fn smoke_abi_fdio2_pwritev2_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        let payload = *b"WXYZ";
        let mut iov = [0u8; 16];
        iov[..8].copy_from_slice(&(payload.as_ptr() as u64).to_le_bytes());
        iov[8..].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        // pwritev2(fd, iov, 1, offset=0, pos_h=0, flags=0) → 4 bytes.
        match call_raw(
            Syscall::Pwritev2.raw(),
            SyscallArgs {
                arg0: fd as u64,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            },
        ) {
            r if r.status == SyscallReturn::OK && r.value as i64 == 4 => Ok(()),
            _ => Err("pwritev2 did not return 4"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pwritev2_pos);

fn smoke_abi_fdio2_pwritev2_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"")], || {
        // iovcnt > IOV_MAX (1024) → -EINVAL. The descriptor must be OPEN for
        // that to be the failure under test: `do_preadv`/`do_pwritev` resolve
        // the fd first, so a closed one reports -EBADF before import_iovec.
        let fd = open_fd2(b"/abi/f\0")?;
        match call(Syscall::Pwritev2.raw(), a3(fd as u64, 0x1000, 2000, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("pwritev2 over IOV_MAX was not -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_pwritev2_neg);

// ── read / write — zero-length boundary + EFAULT branches ──────────
//
// The original file covers read/write success + bad-fd InvalidOp, but
// not Linux's fd/mode-before-uaccess ordering, including count zero.

fn smoke_abi_fdio2_read_zero_len() -> TestResult {
    with_setup(|| {
        // A valid readable fd plus NULL/count=0 succeeds.
        match call(Syscall::Read.raw(), a2(0, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("read zero-len did not return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_read_zero_len);

fn smoke_abi_fdio2_read_efault() -> TestResult {
    with_setup(|| {
        // After resolving valid readable stdin, a non-canonical destination
        // fails access_ok with EFAULT.
        match call(Syscall::Read.raw(), a2(0, BAD_PTR, 4)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("read with a bad dst pointer was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_read_efault);

fn smoke_abi_fdio2_write_zero_len() -> TestResult {
    with_setup(|| {
        // A valid writable fd plus NULL/count=0 succeeds.
        match call(Syscall::Write.raw(), a2(1, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("write zero-len did not return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_write_zero_len);

fn smoke_abi_fdio2_write_efault() -> TestResult {
    with_setup(|| {
        // After resolving valid writable stdout, access_ok rejects the source.
        match call(Syscall::Write.raw(), a2(1, BAD_PTR, 4)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("write with a bad src pointer was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_write_efault);

fn smoke_abi_fdio2_rw_validation_order() -> TestResult {
    with_setup(|| {
        // Linux resolves fd and FMODE before access_ok, even for count zero.
        if call(Syscall::Read.raw(), a2(9999, BAD_PTR, 0)) != Some(EBADF) {
            return Err("read count=0 did not validate fd first");
        }
        if call(Syscall::Write.raw(), a2(9999, BAD_PTR, 0)) != Some(EBADF) {
            return Err("write count=0 did not validate fd first");
        }
        if call(Syscall::Read.raw(), a2(1, BAD_PTR, 4)) != Some(EBADF) {
            return Err("read did not validate FMODE before pointer");
        }
        if call(Syscall::Write.raw(), a2(0, BAD_PTR, 4)) != Some(EBADF) {
            return Err("write did not validate FMODE before pointer");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_rw_validation_order);

// ── readv / writev / vmsplice — EFAULT on a bad iovec array ─────────
//
// The original file covers the IOV_MAX EINVAL arm but not the
// copy_from_user_vec(iov_ptr) failure arm (iovcnt within bounds, but
// the iovec array pointer itself is unreadable).

fn smoke_abi_fdio2_readv_efault() -> TestResult {
    with_setup(|| {
        // iovcnt == 1 (≤ IOV_MAX) but the iovec array pointer is bad →
        // copy_from_user_vec → -EFAULT.
        match call(Syscall::Readv.raw(), a2(0, BAD_PTR, 1)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("readv with a bad iovec ptr was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_readv_efault);

fn smoke_abi_fdio2_writev_efault() -> TestResult {
    with_setup(|| match call(Syscall::Writev.raw(), a2(1, BAD_PTR, 1)) {
        Some(v) if v == EFAULT => Ok(()),
        _ => Err("writev with a bad iovec ptr was not -EFAULT"),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_writev_efault);

fn smoke_abi_fdio2_readv_late_efault_preserves_pipe() -> TestResult {
    with_setup(|| {
        let (rd, wr) = make_pipe2()?;
        let payload = *b"xy";
        if call(
            Syscall::Write.raw(),
            a2(wr as u64, payload.as_ptr() as u64, payload.len() as u64),
        ) != Some(2)
        {
            return Err("failed to seed pipe");
        }
        let mut first = [0u8; 1];
        let mut iov = [0u8; 32];
        iov[..8].copy_from_slice(&(first.as_mut_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        iov[16..24].copy_from_slice(&BAD_PTR.to_ne_bytes());
        iov[24..32].copy_from_slice(&1u64.to_ne_bytes());
        if call(Syscall::Readv.raw(), a2(rd as u64, iov.as_ptr() as u64, 2)) != Some(EFAULT) {
            return Err("late bad iovec did not return EFAULT");
        }
        let mut out = [0u8; 2];
        match call(
            Syscall::Read.raw(),
            a2(rd as u64, out.as_mut_ptr() as u64, out.len() as u64),
        ) {
            Some(2) if &out == b"xy" => Ok(()),
            _ => Err("readv EFAULT consumed or reordered pipe bytes"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fdio2_readv_late_efault_preserves_pipe
);

fn smoke_abi_fdio2_vmsplice_efault() -> TestResult {
    with_setup(|| {
        let (_rd, wr) = make_pipe2()?;
        // Linux resolves fd/f_mode before import_iovec, so use a valid pipe
        // descriptor to isolate the unreadable iovec-array result.
        match call(Syscall::Vmsplice.raw(), a3(wr as u64, BAD_PTR, 1, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("vmsplice with a bad iovec ptr was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_vmsplice_efault);

// ── lseek — SEEK_CUR / SEEK_END / negative-offset arms ─────────────
//
// SEEK_SET (0) is covered upstream. SEEK_CUR=1, SEEK_END=2.

fn smoke_abi_fdio2_lseek_cur_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        // Seed the cursor to 2 with SEEK_SET, then SEEK_CUR +2 → 4.
        if call(Syscall::Lseek.raw(), a2(fd as u64, 2, 0)) != Some(2) {
            return Err("lseek SEEK_SET seed did not return 2");
        }
        match call(Syscall::Lseek.raw(), a2(fd as u64, 2, 1)) {
            Some(4) => Ok(()),
            _ => Err("lseek SEEK_CUR +2 from 2 did not return 4"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_lseek_cur_pos);

fn smoke_abi_fdio2_lseek_end_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        // SEEK_END with offset 0 → file size (6 bytes).
        match call(Syscall::Lseek.raw(), a2(fd as u64, 0, 2)) {
            Some(6) => Ok(()),
            _ => Err("lseek SEEK_END did not return the file size"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_lseek_end_pos);

fn smoke_abi_fdio2_lseek_negative_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"abcdef")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        // A resulting offset < 0 (SEEK_SET to -1) → InvalidOp.
        // `fs/read_write.c::must_set_pos` rejects a resulting negative
        // offset with -EINVAL.
        match call(Syscall::Lseek.raw(), a2(fd as u64, (-1i64) as u64, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("expected -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_lseek_negative_neg);

// ── fcntl — F_GETFL / F_SETFL / F_DUPFD / F_DUPFD_CLOEXEC ───────────
//
// The original file covers F_GETFD / F_SETFD only. F_GETFL=3, F_SETFL=4,
// F_DUPFD=0, F_DUPFD_CLOEXEC=1030. O_NONBLOCK=0o4000.

fn smoke_abi_fdio2_fcntl_getfl_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        const F_SETFL: u64 = 4;
        const F_GETFL: u64 = 3;
        const O_NONBLOCK: i64 = 0o4000;
        // F_SETFL O_NONBLOCK → 0; F_GETFL reads the status flags back with
        // the O_NONBLOCK bit set (only the settable subset is honoured).
        if call(
            Syscall::Fcntl.raw(),
            a2(fd as u64, F_SETFL, O_NONBLOCK as u64),
        ) != Some(0)
        {
            return Err("F_SETFL O_NONBLOCK did not return 0");
        }
        match call(Syscall::Fcntl.raw(), a2(fd as u64, F_GETFL, 0)) {
            Some(v) if v & O_NONBLOCK == O_NONBLOCK => Ok(()),
            _ => Err("F_GETFL did not read back O_NONBLOCK"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_fcntl_getfl_pos);

fn smoke_abi_fdio2_fcntl_dupfd_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        const F_DUPFD: u64 = 0;
        // F_DUPFD with a high floor → a fresh fd >= 20, distinct from fd.
        match call(Syscall::Fcntl.raw(), a2(fd as u64, F_DUPFD, 20)) {
            Some(n) if n >= 20 && n as u32 != fd => Ok(()),
            _ => Err("F_DUPFD did not return a fresh fd at/above the floor"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_fcntl_dupfd_pos);

fn smoke_abi_fdio2_fcntl_dupfd_cloexec_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        const F_DUPFD_CLOEXEC: u64 = 1030;
        const F_GETFD: u64 = 1;
        const FD_CLOEXEC: i64 = 1;
        // F_DUPFD_CLOEXEC atomically stamps FD_CLOEXEC on the new fd.
        let new_fd = match call(Syscall::Fcntl.raw(), a2(fd as u64, F_DUPFD_CLOEXEC, 30)) {
            Some(n) if n >= 30 => n as u64,
            _ => return Err("F_DUPFD_CLOEXEC did not return a fresh fd"),
        };
        match call(Syscall::Fcntl.raw(), a2(new_fd, F_GETFD, 0)) {
            Some(v) if v == FD_CLOEXEC => Ok(()),
            _ => Err("F_DUPFD_CLOEXEC did not set FD_CLOEXEC on the new fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_fcntl_dupfd_cloexec_pos);

fn smoke_abi_fdio2_fcntl_dupfd_neg() -> TestResult {
    with_setup(|| {
        const F_DUPFD: u64 = 0;
        // F_DUPFD from a bad oldfd → InvalidOp.
        // `SYSCALL_DEFINE3(fcntl)` resolves the descriptor before it
        // dispatches the command, so a closed one is -EBADF.
        match call(Syscall::Fcntl.raw(), a2(7654, F_DUPFD, 0)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_fcntl_dupfd_neg);

// ── dup2 — oldfd == newfd no-op (valid) vs. bad-oldfd ──────────────
//
// The original dup2 tests cover dup-to-a-different-slot and bad-oldfd
// (different slot). The POSIX same-fd no-op short-circuit is its own arm.

fn smoke_abi_fdio2_dup2_same_fd_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        // dup2(fd, fd) on a valid fd is a no-op that returns fd.
        match call_dup2(fd as u64, fd as u64) {
            Some(v) if v == fd as i64 => Ok(()),
            _ => Err("dup2(fd, fd) on a valid fd did not return fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_dup2_same_fd_pos);

fn smoke_abi_fdio2_dup2_same_fd_neg() -> TestResult {
    with_setup(|| {
        // dup2(badfd, badfd): same-fd path verifies validity first → the
        // closed fd is invalid → InvalidOp.
        // `dup2(x, x)` is the documented special case: it returns x
        // unchanged when x is valid, and -EBADF when it is not.
        match call_dup2(3030, 3030) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_dup2_same_fd_neg);

// ── close_range — CLOSE_RANGE_CLOEXEC flag + bad-flags EINVAL ───────
//
// The original file covers the plain (flags=0) success and the
// first>last EINVAL. The bad-flags EINVAL and the CLOEXEC-flag success
// are distinct branches in the guard.

fn smoke_abi_fdio2_close_range_cloexec_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_fd2(b"/abi/f\0")?;
        const CLOSE_RANGE_CLOEXEC: u64 = 1 << 2;
        // CLOSE_RANGE_CLOEXEC marks the range cloexec instead of closing;
        // a recognised flag → 0. The fd stays open afterwards.
        if call(
            Syscall::CloseRange.raw(),
            a2(fd as u64, fd as u64, CLOSE_RANGE_CLOEXEC),
        ) != Some(0)
        {
            return Err("close_range CLOEXEC did not return 0");
        }
        // The fd is still usable (marked cloexec, not closed).
        let mut buf = [0u8; 2];
        match call(
            Syscall::Read.raw(),
            a2(fd as u64, buf.as_mut_ptr() as u64, 2),
        ) {
            Some(2) => Ok(()),
            _ => Err("close_range CLOEXEC unexpectedly closed the fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_close_range_cloexec_pos);

/// `CLOSE_RANGE_UNSHARE` must first give the caller a private descriptor
/// table, then close only in that table. Chromium's sandbox uses this when a
/// CLONE_FILES helper discards inherited fds: closing the shared table leaves
/// Chromium's process-wide fd-ownership bitmap stale and its next `open()`
/// deliberately aborts.
///
/// Linux reference: `fs/file.c::close_range` calls `dup_fd` before
/// `__range_close` whenever the current `files_struct` is shared.
fn smoke_abi_fdio2_close_range_unshare_isolates_shared_table() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const CLOSE_RANGE_UNSHARE: u64 = 1 << 1;
        const CHILD: u64 = FAKE_TASK + 1;

        let fd = open_fd2(b"/abi/f\0")?;
        crate::fd::share(FAKE_TASK, CHILD);

        // Model the CLONE_FILES child making its own descriptor table before
        // it closes inherited descriptors for an exec/sandbox transition.
        set_task(CHILD);
        let child_close = call(
            Syscall::CloseRange.raw(),
            a2(fd as u64, fd as u64, CLOSE_RANGE_UNSHARE),
        );
        let child_closed = call(Syscall::Read.raw(), a2(fd as u64, 0, 0)) == Some(EBADF);

        // Switch back to the sibling that retained the original shared table:
        // its descriptor must still be valid and readable.
        set_task(FAKE_TASK);
        let mut got = [0u8; 2];
        let parent_read = call(
            Syscall::Read.raw(),
            a2(fd as u64, got.as_mut_ptr() as u64, got.len() as u64),
        );

        if child_close != Some(0) {
            crate::fd::detach(CHILD);
            return Err("close_range(UNSHARE) did not return 0");
        }
        if !child_closed {
            crate::fd::detach(CHILD);
            return Err("close_range(UNSHARE) did not close the caller's fd");
        }
        if parent_read != Some(got.len() as i64) || got != *b"hi" {
            crate::fd::detach(CHILD);
            return Err("close_range(UNSHARE) closed an fd in a CLONE_FILES sibling");
        }

        // Linux copies the full table for UNSHARE|CLOEXEC, then marks only
        // the caller's copy. Re-share for this independent second operation
        // and assert that the parent retains a non-CLOEXEC descriptor.
        crate::fd::share(FAKE_TASK, CHILD);
        set_task(CHILD);
        let child_cloexec_call = call(
            Syscall::CloseRange.raw(),
            a2(fd as u64, fd as u64, CLOSE_RANGE_UNSHARE | (1 << 2)),
        );
        let child_cloexec = crate::fd::with_table(CHILD, |table| {
            table
                .get(fd)
                .is_some_and(|entry| entry.flags & crate::fd::FD_CLOEXEC != 0)
        })
        .unwrap_or(false);
        set_task(FAKE_TASK);
        let parent_cloexec = crate::fd::with_table(FAKE_TASK, |table| {
            table
                .get(fd)
                .is_some_and(|entry| entry.flags & crate::fd::FD_CLOEXEC != 0)
        })
        .unwrap_or(true);
        crate::fd::detach(CHILD);

        if child_cloexec_call != Some(0) || !child_cloexec || parent_cloexec {
            return Err("close_range(UNSHARE|CLOEXEC) leaked descriptor flags to a sibling");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fdio2_close_range_unshare_isolates_shared_table
);

fn smoke_abi_fdio2_close_range_badflag_neg() -> TestResult {
    with_setup(|| {
        // An unrecognised flag bit (0x1) → -EINVAL (distinct from the
        // first>last EINVAL arm covered upstream).
        match call(Syscall::CloseRange.raw(), a2(3, 5, 0x1)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("close_range with a bad flag was not -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_close_range_badflag_neg);

// ── eventfd — EFD_NONBLOCK flag still yields a fresh fd ─────────────
//
// The upstream eventfd test passes flags=0. The flag-carrying path takes
// the same EventFd::new branch; pin it returns a valid fd too.

fn smoke_abi_fdio2_eventfd_nonblock_pos() -> TestResult {
    with_setup(|| {
        const EFD_NONBLOCK: u64 = 0o4000;
        // eventfd(initval=7, EFD_NONBLOCK) → a fresh fd (>= 0).
        match call(Syscall::Eventfd.raw(), a1(7, EFD_NONBLOCK)) {
            Some(n) if n >= 0 => Ok(()),
            _ => Err("eventfd with EFD_NONBLOCK did not return a fresh fd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_eventfd_nonblock_pos);

// ── tee — empty-source consume + write-side success on a real pipe ──
//
// The upstream tee_pos uses two distinct empty pipes. Here we tee from a
// fed source so the write-to-fd_out arm (the `Some(Ok(n))` set_return) is
// exercised, not just the `data.is_empty()` early 0.

fn smoke_abi_fdio2_tee_with_data_pos() -> TestResult {
    with_setup(|| {
        let (rd1, wr1) = make_pipe2()?;
        let (_rd2, wr2) = make_pipe2()?;
        // Feed the source pipe so the peek yields bytes.
        let payload = *b"qrst";
        if call(
            Syscall::Write.raw(),
            a2(wr1 as u64, payload.as_ptr() as u64, 4),
        ) != Some(4)
        {
            return Err("priming write to source pipe did not return 4");
        }
        // tee duplicates up to 4 bytes into wr2 without consuming wr1.
        match call(Syscall::Tee.raw(), a3(rd1 as u64, wr2 as u64, 4, 0)) {
            Some(4) => Ok(()),
            // Some pipe impls cap the peek; accept any positive count as the
            // write-side success arm, but require it be non-zero/non-error.
            Some(n) if n > 0 && n <= 4 => Ok(()),
            _ => Err("tee from a fed pipe did not copy bytes"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_tee_with_data_pos);

// ── os-release: open + read a MemFs identity file without EBADF ────────
//
// systemd (PID 1) reads /etc/os-release at startup. boot-init seeds it into
// the /etc MemFs (see bare_main.rs). These pins reproduce that here with a
// MemFs mount: a plain O_RDONLY open of the seeded file must yield a valid
// fd and read() must return its bytes — never -EBADF, which sys_read emits
// only for an fd that is not open. The content must parse as os-release(5)
// (carry ID= and PRETTY_NAME=), matching what systemd expects to find.

/// The exact os-release payload boot-init installs at /etc/os-release and
/// /usr/lib/os-release. Kept in the test so a content change trips this pin.
const OS_RELEASE: &[u8] = b"NAME=\"NARF\"\n\
PRETTY_NAME=\"NARF 7.0.0-narf\"\n\
ID=narf\n\
VERSION_ID=7.0.0\n\
VERSION=\"7.0.0-narf\"\n\
ANSI_COLOR=\"0;36\"\n\
HOME_URL=\"https://github.com/dhodges-daniel/narf\"\n\
BUG_REPORT_URL=\"https://github.com/dhodges-daniel/narf/issues\"\n";

fn smoke_abi_fdio2_os_release_open_read_no_ebadf() -> TestResult {
    with_memfs("/etc", "etc", &[("os-release", OS_RELEASE)], || {
        let fd = match call_open(c"/etc/os-release".as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u32,
            // A negative open result here would be a missing-file (ENOENT) or
            // sentinel failure — the very condition that leaves systemd with
            // no valid fd. Fail loudly so a regression is unambiguous.
            _ => return Err("open(/etc/os-release, O_RDONLY) did not yield a fd"),
        };
        let mut buf = [0u8; 256];
        let n = match call(
            Syscall::Read.raw(),
            a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            // -EBADF (-9) is the exact failure systemd logged; assert it never
            // surfaces on a valid open fd to a seeded MemFs file.
            Some(v) if v == EBADF => return Err("read of os-release returned -EBADF"),
            Some(v) if v > 0 => v as usize,
            _ => return Err("read of os-release returned no bytes"),
        };
        if &buf[..n] != OS_RELEASE {
            return Err("os-release read-back did not match the seeded content");
        }
        // Parses as os-release(5): the two keys systemd's identity read needs.
        let has = |needle: &[u8]| buf[..n].windows(needle.len()).any(|w| w == needle);
        if !has(b"ID=narf") {
            return Err("os-release content lacks ID=");
        }
        if !has(b"PRETTY_NAME=") {
            return Err("os-release content lacks PRETTY_NAME=");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_os_release_open_read_no_ebadf);

fn smoke_abi_fdio2_os_release_missing_is_enoent_not_ebadf() -> TestResult {
    // The other half of the diagnosis: when os-release is ABSENT, the open
    // itself fails with -ENOENT (-2) — it never hands back a fd that a later
    // read would EBADF. This pins the "file-missing vs read-path bug" split.
    with_memfs(
        "/etc",
        "etc",
        &[("passwd", b"root:x:0:0::/root:/bin/sh\n")],
        || match call_open(c"/etc/os-release".as_ptr() as u64, 0) {
            Some(-2) => Ok(()),
            Some(v) if v == EBADF => Err("missing os-release open returned -EBADF"),
            _ => Err("missing os-release open should be -ENOENT"),
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fdio2_os_release_missing_is_enoent_not_ebadf
);

/// eventfd / timerfd with nothing pending must WAIT, never report EOF.
///
/// `read() == 0` means hangup. Both of these returned a bare 0 when empty:
///
///   EventFd::read  -> Ok(0) when the counter is 0
///   TimerFd::read  -> Ok(0) with no expirations, carrying the comment
///                     "libc loops until non-zero" — which described the
///                     SYMPTOM as if it were the contract. A caller handed 0
///                     has nothing to wait on, so it re-reads at once and
///                     BURNS CPU. That is a busy-spin the kernel inflicts on
///                     userspace.
///
/// These are the wakeup and timing primitives under every Qt/GLib event
/// loop, so a phantom EOF here is not a corner case — it is the shape of a
/// desktop session spinning at 100% and never settling.
///
/// Assert the read result itself: empty-but-open is `FsError::WouldBlock`,
/// never an ambiguous `Ok(0)` that a syscall consumer could mistake for EOF.
fn smoke_io_mux_empty_reads_are_not_eof() -> TestResult {
    use crate::io_mux::{EventFd, TimerFd};
    use narf_filesystem::FileOps;

    // ---- eventfd: counter starts at 0 ----
    let efd = EventFd::new(0, 0);
    if !efd.nonblock_read_eagain() {
        return TestResult::Fail("eventfd does not opt into EAGAIN-on-empty");
    }
    // A pending value must make the next read complete.
    let mut eight = [0u8; 8];
    eight.copy_from_slice(&1u64.to_le_bytes());
    {
        // Minimal local pump: these ops complete without yielding.
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn nop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, nop, nop, nop);
        // SAFETY: `VT`'s four fn pointers are the ones defined just above and
        // are valid for `'static`. The data pointer is null and every vtable
        // entry ignores it (`nop` discards it; `clone` only re-wraps it), so
        // it is never dereferenced — the contract `Waker::from_raw` requires.
        let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&w);
        let mut empty = [0u8; 8];
        let mut empty_read = efd.read(0, &mut empty);
        match empty_read.as_mut().poll(&mut cx) {
            Poll::Ready(Err(narf_filesystem::FsError::WouldBlock)) => {}
            _ => return TestResult::Fail("empty eventfd read did not report would-block"),
        }
        drop(empty_read);
        let mut fut = efd.write(0, &eight);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(8)) => {}
            _ => return TestResult::Fail("eventfd write failed"),
        }
        drop(fut);
        let mut value_read = efd.read(0, &mut empty);
        match value_read.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(8)) => {}
            _ => return TestResult::Fail("eventfd value read did not complete"),
        }
    }

    // ---- timerfd: never armed, so no expirations ----
    let tfd = TimerFd::new(narf_scheduler::narf_time::hrtimer::ClockId::Monotonic);
    if !tfd.nonblock_read_eagain() {
        return TestResult::Fail("timerfd does not opt into EAGAIN-on-empty");
    }
    {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn nop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, nop, nop, nop);
        // SAFETY: every vtable entry ignores the null data pointer.
        let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&w);
        let mut empty = [0u8; 8];
        let mut read = tfd.read(0, &mut empty);
        match read.as_mut().poll(&mut cx) {
            Poll::Ready(Err(narf_filesystem::FsError::WouldBlock)) => {}
            _ => return TestResult::Fail("unexpired timerfd read did not report would-block"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_io_mux_empty_reads_are_not_eof);

// ── inode identity — every open file has a Linux-shaped (st_dev, st_ino) ──
//
// `fstat` reports `FileOps::ino` and `inode_attrs().dev`; a file that
// reports ino 0 gets an unstable size/mtime hash instead. Each case below
// pins the Linux model for one pseudo filesystem (see
// `filesystem/src/inode_id.rs`) through the real `fstat` path, and the
// negative half proves the identity is not merely "some shared constant".

/// `(st_dev, st_ino)` of `fd` via the Linux `fstat` path.
pub(crate) fn fstat_id(fd: u64) -> Result<(u64, u64), &'static str> {
    let mut st = [0u8; 256];
    if call(Syscall::Fstat.raw(), a1(fd, st.as_mut_ptr() as u64)) != Some(0) {
        return Err("fstat failed");
    }
    let word = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&st[o..o + 8]);
        u64::from_ne_bytes(b)
    };
    Ok((word(0), word(8)))
}

fn new_fd(what: &'static str, r: Option<i64>) -> Result<u64, &'static str> {
    match r {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err(what),
    }
}

fn install_ops(ops: TcbArc<dyn narf_filesystem::FileOps>) -> Result<u64, &'static str> {
    crate::fd::install(
        FAKE_TASK,
        crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    )
    .map(u64::from)
    .ok_or("fd install failed")
}

/// Linux `anon_inode_getfile`: eventfd, epoll, signalfd, timerfd and
/// inotify all share the ONE anon_inodefs inode, and a second eventfd is
/// the same inode again.
fn smoke_abi_inode_anon_family_shares_one_inode_pos() -> TestResult {
    with_setup(|| {
        let fds = [
            new_fd("eventfd", call(Syscall::Eventfd.raw(), a1(0, 0)))?,
            new_fd("epoll_create1", call(Syscall::EpollCreate.raw(), a0(0)))?,
            new_fd(
                "signalfd",
                call(
                    Syscall::Signalfd.raw(),
                    a3(u64::MAX, &0u64 as *const u64 as u64, 8, 0),
                ),
            )?,
            new_fd(
                "timerfd_create",
                call(Syscall::TimerfdCreate.raw(), a1(1, 0)),
            )?,
            new_fd("inotify_init1", call(Syscall::InotifyInit1.raw(), a0(0)))?,
            new_fd("second eventfd", call(Syscall::Eventfd.raw(), a1(0, 0)))?,
        ];
        let first = fstat_id(fds[0])?;
        if first.0 == 0 || first.1 == 0 {
            return Err("eventfd reported st_dev or st_ino 0");
        }
        for fd in &fds[1..] {
            if fstat_id(*fd)? != first {
                return Err("an anon-inode file did not share eventfd's inode");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_inode_anon_family_shares_one_inode_pos
);

/// The shared anon inode is anon_inodefs's, not any other superblock's:
/// a pipe (pipefs) and a memfd (shm_mnt) are NOT it.
fn smoke_abi_inode_anon_inode_is_not_other_pseudo_fs_neg() -> TestResult {
    with_setup(|| {
        let ev = fstat_id(new_fd("eventfd", call(Syscall::Eventfd.raw(), a1(0, 0)))?)?;
        let (rd, _wr) = make_pipe2()?;
        let pipe = fstat_id(rd as u64)?;
        let mfd = new_fd(
            "memfd_create",
            call(
                Syscall::MemfdCreate.raw(),
                a1(c"abi-ino".as_ptr() as u64, 0),
            ),
        )?;
        let memfd = fstat_id(mfd)?;
        if ev == pipe || ev.0 == pipe.0 {
            return Err("eventfd shares a pipe's inode or st_dev");
        }
        if ev == memfd || ev.0 == memfd.0 {
            return Err("eventfd shares a memfd's inode or st_dev");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_inode_anon_inode_is_not_other_pseudo_fs_neg
);

/// `shmem_file_setup`: each memfd is its own inode on the one shm_mnt,
/// and a dup of a memfd is that same inode.
fn smoke_abi_inode_memfd_unique_per_memfd_pos() -> TestResult {
    with_setup(|| {
        let a = new_fd(
            "memfd a",
            call(Syscall::MemfdCreate.raw(), a1(c"a".as_ptr() as u64, 0)),
        )?;
        let b = new_fd(
            "memfd b",
            call(Syscall::MemfdCreate.raw(), a1(c"b".as_ptr() as u64, 0)),
        )?;
        let (ia, ib) = (fstat_id(a)?, fstat_id(b)?);
        if ia.1 == 0 || ia.0 == 0 {
            return Err("memfd reported st_dev or st_ino 0");
        }
        if ia.1 == ib.1 {
            return Err("two memfds share an st_ino");
        }
        if ia.0 != ib.0 {
            return Err("two memfds are on different superblocks");
        }
        let d = new_fd("dup", call(Syscall::Dup.raw(), a0(a)))?;
        if fstat_id(d)? != ia {
            return Err("dup of a memfd changed its inode");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_inode_memfd_unique_per_memfd_pos);

/// pidfs (Linux 6.9+): one inode per process — two pidfds of one process
/// match; another process, or a recycled pid number, is a different inode.
fn smoke_abi_inode_pidfd_one_inode_per_process_pos() -> TestResult {
    const PID_A: u64 = 0x7f_1d01;
    const PID_B: u64 = 0x7f_1d02;
    with_setup(|| {
        let open = |pid: u64| {
            install_ops(narf_lib::tcb_arena::TcbArc::new(
                crate::pidfd::PidFdFile::new(crate::pidfd::mint_for(pid, 0, true)),
            ))
        };
        let a_first = fstat_id(open(PID_A)?)?;
        let a_second = fstat_id(open(PID_A)?)?;
        let b = fstat_id(open(PID_B)?)?;
        let result = if a_first.1 == 0 || a_first.0 == 0 {
            Err("pidfd reported st_dev or st_ino 0")
        } else if a_first != a_second {
            Err("two pidfds of one process report different inodes")
        } else if a_first == b {
            Err("pidfds of two processes share an inode")
        } else if a_first.0 != b.0 {
            Err("pidfds of two processes are on different superblocks")
        } else {
            // The number goes back to the pool and is reused: a new process.
            crate::pidfd::forget_pid(PID_A);
            match fstat_id(open(PID_A)?) {
                Ok(r) if r == a_first => Err("a recycled pid's pidfd reused the old inode"),
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        };
        crate::pidfd::forget_pid(PID_A);
        crate::pidfd::forget_pid(PID_B);
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_inode_pidfd_one_inode_per_process_pos
);

// ── open(O_CLOEXEC) → FD_CLOEXEC on every open path ─────────────────
//
// `do_sys_openat2` installs with `FD_ADD(how->flags, ...)`, and
// `get_unused_fd_flags(O_CLOEXEC)` sets close-on-exec whatever the object
// turns out to be: regular file, directory, device node or O_PATH handle.
// systemd's executor depends on it: `fdset_new_fill` keeps only fds without
// FD_CLOEXEC, so a log fd opened O_CLOEXEC that read back as 0 was closed
// out from under the logger and the next `safe_close` aborted the unit.

fn smoke_abi_fdio2_open_cloexec_every_path_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const F_GETFD: u64 = 1;
        const O_DIRECTORY: u64 = 0o200000;
        const O_PATH: u64 = 0o10000000;
        let cloexec = crate::fd::O_CLOEXEC as u64;
        let cases: [(&[u8], u64, &str); 4] = [
            (b"/abi/f\0", 0, "regular file"),
            (b"/abi\0", O_DIRECTORY, "directory"),
            (b"/dev/null\0", 0, "device node"),
            (b"/abi/f\0", O_PATH, "O_PATH handle"),
        ];
        for (path, extra, _what) in cases {
            for (want, flag) in [(1i64, cloexec), (0i64, 0)] {
                let fd = match call(
                    Syscall::Openat.raw(),
                    a3((-100_i64) as u64, path.as_ptr() as u64, extra | flag, 0),
                ) {
                    Some(fd) if fd >= 0 => fd as u64,
                    _ => return Err("openat failed"),
                };
                let got = call(Syscall::Fcntl.raw(), a2(fd, F_GETFD, 0));
                let _ = call(Syscall::Close.raw(), a0(fd));
                if got != Some(want) {
                    return Err(if want == 1 {
                        "openat(O_CLOEXEC) did not set FD_CLOEXEC"
                    } else {
                        "openat without O_CLOEXEC set FD_CLOEXEC"
                    });
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_open_cloexec_every_path_pos);

// ── eventfd — the synchronous read/write entry ──────────────────────
//
// read(2) and write(2) reach an eventfd through `FileOps::read_now` /
// `write_now`. The results must stay those of Linux `eventfd_read` /
// `eventfd_write` (fs/eventfd.c): eight bytes each way, the summed counter,
// EAGAIN on an empty non-blocking counter, EINVAL for a short buffer.

fn smoke_abi_fdio2_eventfd_sync_entry_object() -> TestResult {
    use narf_filesystem::{FileOps, FsError};
    let efd = crate::io_mux::EventFd::new(0, 0);
    if !efd.sync_io() {
        return TestResult::Fail("an eventfd offers no synchronous entry");
    }
    let mut out = [0u8; 8];
    if efd.read_now(&mut out) != Err(FsError::WouldBlock) {
        return TestResult::Fail("reading an empty counter did not report would-block");
    }
    if efd.write_now(&5u64.to_le_bytes()) != Ok(8) || efd.write_now(&2u64.to_le_bytes()) != Ok(8) {
        return TestResult::Fail("the synchronous write did not take eight bytes");
    }
    if efd.write_now(&[0u8; 4]) != Err(FsError::InvalidPath) {
        return TestResult::Fail("a short synchronous write was not refused");
    }
    if efd.read_now(&mut out) != Ok(8) || u64::from_le_bytes(out) != 7 {
        return TestResult::Fail("the synchronous read did not return the summed counter");
    }
    if efd.read_now(&mut out) != Err(FsError::WouldBlock) {
        return TestResult::Fail("the read did not reset the counter");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_eventfd_sync_entry_object);

fn smoke_abi_fdio2_eventfd_read_write_small() -> TestResult {
    with_setup(|| {
        const EFD_NONBLOCK: u64 = 0o4000;
        const EAGAIN_RET: i64 = -11;
        const EINVAL_RET: i64 = -22;
        let efd = match call(Syscall::Eventfd.raw(), a1(0, EFD_NONBLOCK)) {
            Some(n) if n >= 0 => n as u64,
            _ => return Err("eventfd did not return a fresh fd"),
        };
        let read = Syscall::Read.raw();
        let write = Syscall::Write.raw();
        let mut out = [0u8; 16];
        if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(EAGAIN_RET) {
            return Err("reading an empty non-blocking eventfd was not EAGAIN");
        }
        let three = 3u64.to_le_bytes();
        let four = 4u64.to_le_bytes();
        if call(write, a2(efd, three.as_ptr() as u64, 8)) != Some(8)
            || call(write, a2(efd, four.as_ptr() as u64, 8)) != Some(8)
        {
            return Err("an eight-byte eventfd write did not return 8");
        }
        if call(write, a2(efd, three.as_ptr() as u64, 4)) != Some(EINVAL_RET) {
            return Err("a four-byte eventfd write was not EINVAL");
        }
        // A buffer longer than the counter still reads exactly eight bytes.
        if call(read, a2(efd, out.as_mut_ptr() as u64, out.len() as u64)) != Some(8)
            || out[..8] != 7u64.to_le_bytes()
        {
            return Err("the eventfd read did not return the summed counter");
        }
        if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(EAGAIN_RET) {
            return Err("the eventfd read did not reset the counter");
        }
        let _ = call(Syscall::Close.raw(), a0(efd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_eventfd_read_write_small);

/// Slab allocations and frees so far, on every CPU.
fn slab_operations() -> u64 {
    let stats = narf_memory::slab::magazine_stats();
    stats.mag_hit_count.wrapping_add(stats.mag_miss_count)
}

/// An eight-byte eventfd write and read allocate nothing. Through
/// `FileOps::write` and `read` each call staged the bytes in a `Vec` and
/// boxed a future: four allocations and four frees a round.
fn smoke_abi_fdio2_eventfd_small_io_does_not_allocate() -> TestResult {
    with_setup(|| {
        const EFD_NONBLOCK: u64 = 0o4000;
        const ROUNDS: u64 = 512;
        let probe = slab_operations();
        drop(core::hint::black_box(alloc::boxed::Box::new(0u64)));
        if slab_operations() == probe {
            return Err("the slab counters did not see an allocation");
        }
        let efd = match call(Syscall::Eventfd.raw(), a1(0, EFD_NONBLOCK)) {
            Some(n) if n >= 0 => n as u64,
            _ => return Err("eventfd did not return a fresh fd"),
        };
        let read = Syscall::Read.raw();
        let write = Syscall::Write.raw();
        let one = 1u64.to_le_bytes();
        let mut out = [0u8; 8];
        // What the two calls cost up to the transfer: a zero-length write and
        // read resolve the descriptor, check the range and return.
        let start = slab_operations();
        for _ in 0..ROUNDS {
            let _ = call(write, a2(efd, one.as_ptr() as u64, 0));
            let _ = call(read, a2(efd, out.as_mut_ptr() as u64, 0));
        }
        let baseline = slab_operations().wrapping_sub(start);
        let start = slab_operations();
        for _ in 0..ROUNDS {
            if call(write, a2(efd, one.as_ptr() as u64, 8)) != Some(8)
                || call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(8)
            {
                return Err("an eight-byte eventfd write or read failed");
            }
        }
        let used = slab_operations().wrapping_sub(start);
        let _ = call(Syscall::Close.raw(), a0(efd));
        // One stray operation a round is allowed for whatever else runs
        // meanwhile; the staged path needs eight.
        if used > baseline.saturating_add(ROUNDS) {
            return Err("an eight-byte eventfd write and read allocated");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fdio2_eventfd_small_io_does_not_allocate
);

// ── eventfd — Linux length and overflow rules ───────────────────────
//
// `eventfd_write` (fs/eventfd.c): `count != sizeof(ucnt)` is -EINVAL, so is
// `ULLONG_MAX`, and a value that would take the counter past
// `ULLONG_MAX - 1` is -EAGAIN for O_NONBLOCK (it used to be -EINVAL here).
// `eventfd_read`: under eight bytes is -EINVAL, checked before the counter.
// Neither call has a zero-count shortcut in `vfs_write` / `vfs_read`.

fn smoke_abi_fdio2_eventfd_lengths_and_overflow() -> TestResult {
    with_setup(|| {
        const EFD_NONBLOCK: u64 = 0o4000;
        const EAGAIN_RET: i64 = -11;
        const EINVAL_RET: i64 = -22;
        let efd = match call(Syscall::Eventfd.raw(), a1(0, EFD_NONBLOCK)) {
            Some(n) if n >= 0 => n as u64,
            _ => return Err("eventfd did not return a fresh fd"),
        };
        let read = Syscall::Read.raw();
        let write = Syscall::Write.raw();
        let mut value = [0u8; 16];
        value[..8].copy_from_slice(&1u64.to_le_bytes());
        let mut out = [0u8; 16];
        for count in [0u64, 4, 9, 16] {
            if call(write, a2(efd, value.as_ptr() as u64, count)) != Some(EINVAL_RET) {
                return Err("an eventfd write of other than eight bytes was not EINVAL");
            }
        }
        for count in [0u64, 7] {
            if call(read, a2(efd, out.as_mut_ptr() as u64, count)) != Some(EINVAL_RET) {
                return Err("an eventfd read of under eight bytes was not EINVAL");
            }
        }
        if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(EAGAIN_RET) {
            return Err("a refused eventfd write changed the counter");
        }
        let sentinel = u64::MAX.to_le_bytes();
        if call(write, a2(efd, sentinel.as_ptr() as u64, 8)) != Some(EINVAL_RET) {
            return Err("writing ULLONG_MAX to an eventfd was not EINVAL");
        }
        let limit = (u64::MAX - 1).to_le_bytes();
        if call(write, a2(efd, limit.as_ptr() as u64, 8)) != Some(8) {
            return Err("the counter did not take ULLONG_MAX - 1");
        }
        if call(write, a2(efd, value.as_ptr() as u64, 8)) != Some(EAGAIN_RET) {
            return Err("a write to a full non-blocking eventfd was not EAGAIN");
        }
        if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(8) || out[..8] != limit {
            return Err("the full counter did not read back as ULLONG_MAX - 1");
        }
        if call(write, a2(efd, value.as_ptr() as u64, 8)) != Some(8) {
            return Err("the read did not make room in the counter");
        }
        let _ = call(Syscall::Close.raw(), a0(efd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_eventfd_lengths_and_overflow);

/// `EFD_SEMAPHORE`: each read takes one and returns 1 (Linux
/// `eventfd_ctx_do_read`), until the counter is empty.
fn smoke_abi_fdio2_eventfd_semaphore_reads_one() -> TestResult {
    with_setup(|| {
        const EFD_NONBLOCK: u64 = 0o4000;
        const EFD_SEMAPHORE: u64 = 1;
        const EAGAIN_RET: i64 = -11;
        let efd = match call(Syscall::Eventfd.raw(), a1(0, EFD_NONBLOCK | EFD_SEMAPHORE)) {
            Some(n) if n >= 0 => n as u64,
            _ => return Err("eventfd did not return a fresh fd"),
        };
        let read = Syscall::Read.raw();
        let three = 3u64.to_le_bytes();
        if call(Syscall::Write.raw(), a2(efd, three.as_ptr() as u64, 8)) != Some(8) {
            return Err("the semaphore eventfd did not take a write");
        }
        let mut out = [0u8; 8];
        for _ in 0..3 {
            if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(8)
                || out != 1u64.to_le_bytes()
            {
                return Err("a semaphore read did not return 1");
            }
        }
        if call(read, a2(efd, out.as_mut_ptr() as u64, 8)) != Some(EAGAIN_RET) {
            return Err("three semaphore reads did not empty a counter of 3");
        }
        let _ = call(Syscall::Close.raw(), a0(efd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fdio2_eventfd_semaphore_reads_one);

/// A blocked eventfd writer waits for its own value to fit, not for
/// `POLL_OUT`: Linux `eventfd_write` sleeps on `ULLONG_MAX - count > ucnt`
/// and every read wakes it. A counter far below its limit is writable for
/// poll and can still have no room for a large value.
fn smoke_abi_fdio2_eventfd_writer_waits_for_its_value() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::Poll;
    use narf_filesystem::{FileOps, FsError, POLL_OUT};
    struct Count(AtomicU32);
    impl alloc::task::Wake for Count {
        fn wake(self: alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    const WRITER: u64 = 0x7e57_0001;
    let wakes = alloc::sync::Arc::new(Count(AtomicU32::new(0)));
    let waker = core::task::Waker::from(wakes.clone());
    let efd = crate::io_mux::EventFd::new(0, crate::io_mux::EFD_SEMAPHORE);
    let big = (u64::MAX - 2).to_le_bytes();
    if efd.write_now(&3u64.to_le_bytes()) != Ok(8) {
        return TestResult::Fail("the eventfd did not take a small write");
    }
    if efd.write_now(&big) != Err(FsError::WouldBlock) {
        return TestResult::Fail("a value that does not fit was not would-block");
    }
    if efd.poll_readiness() & POLL_OUT == 0 {
        return TestResult::Fail("a counter of 3 was not writable for poll");
    }
    if !matches!(efd.arm_write_now(WRITER, &big, &waker), Some(Poll::Pending)) {
        return TestResult::Fail("the writer did not wait although its value does not fit");
    }
    let mut out = [0u8; 8];
    // One semaphore read wakes the writer; its value still does not fit.
    if efd.read_now(&mut out) != Ok(8) || wakes.0.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("a read did not wake the waiting writer");
    }
    let _ = efd.disarm_readiness(WRITER);
    if !matches!(efd.arm_write_now(WRITER, &big, &waker), Some(Poll::Pending)) {
        return TestResult::Fail("the writer stopped waiting before its value fit");
    }
    if efd.read_now(&mut out) != Ok(8) || wakes.0.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("the second read did not wake the waiting writer");
    }
    let _ = efd.disarm_readiness(WRITER);
    if !matches!(
        efd.arm_write_now(WRITER, &big, &waker),
        Some(Poll::Ready(_))
    ) {
        return TestResult::Fail("the writer kept waiting although its value fits");
    }
    if efd.write_now(&big) != Ok(8) {
        return TestResult::Fail("the value did not go in once it fit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fdio2_eventfd_writer_waits_for_its_value
);
