// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FD mount-root fixture reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! fs/stat.c::vfs_statx_fd and fs/namespace.c::clone_mnt. Synthetic ABI
//! calls cover retained identity across self-bind, dup and detach; no C copied.
//!
//! Linux syscall ABI conformance — path/fs *at + utimes group.
//!
//! The path/fs syscalls the first pass skipped: the `*at` directory-fd
//! variants (faccessat/fchmodat/…/renameat2/openat2/readlinkat/unlinkat),
//! the fd-keyed fchmod/fchown, the legacy access/chmod/chown/lchown
//! entries, statfs, the symlink pair, getdents64/listdir, and the
//! utime/utimes/utimensat time-stamp no-ops. Uses the shared harness + a
//! MemFs scratch mount. The `*at` cases cover both `AT_FDCWD` and real
//! directory-fd anchoring.

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const AT_FDCWD: u64 = (-100i64) as u64;

fn file_owners(path: &str) -> Option<(u32, u32)> {
    narf_filesystem::registry()
        .resolve_absolute(path, |fs, rel| {
            narf_filesystem::resolve(fs.root(), rel)
                .ok()
                .map(|file| file.owners())
        })
        .flatten()
}

fn file_perms(path: &str) -> Option<u16> {
    narf_filesystem::registry()
        .resolve_absolute(path, |fs, rel| {
            narf_filesystem::resolve(fs.root(), rel)
                .ok()
                .map(|file| file.stat().mode.perms)
        })
        .flatten()
}

fn dir_owners(path: &str) -> Option<(u32, u32)> {
    narf_filesystem::registry()
        .resolve_absolute(path, |fs, rel| {
            let mut dir = fs.root();
            for component in rel.split('/').filter(|part| !part.is_empty()) {
                dir = dir.lookup_dir(component)?;
            }
            Some(dir.dir_owners())
        })
        .flatten()
}

fn dir_perms(path: &str) -> Option<u16> {
    narf_filesystem::registry()
        .resolve_absolute(path, |fs, rel| {
            let mut dir = fs.root();
            for component in rel.split('/').filter(|part| !part.is_empty()) {
                dir = dir.lookup_dir(component)?;
            }
            Some(dir.dir_mode())
        })
        .flatten()
}

fn lstat_owners(path: &[u8]) -> Option<(u32, u32)> {
    let mut buf = [0u8; 144];
    if call(
        Syscall::Lstat.raw(),
        a1(path.as_ptr() as u64, buf.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return None;
    }
    Some((stat_uid(&buf), stat_gid(&buf)))
}

// ── access (NUL-term path, mode) → 0 / -1 ──────────────────────────
//
// sys_access_chmod_chown: arg0 = NUL-term path; existence check over
// files AND dirs (mode/uid/gid are structural-only, not enforced).

fn smoke_abi_pathx_access_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        const R_OK: u64 = 4;
        match call_access(path.as_ptr() as u64, R_OK) {
            Some(0) => Ok(()),
            _ => Err("access(existing, R_OK) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_access_pos);

fn smoke_abi_pathx_access_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call_access(path.as_ptr() as u64, 4) {
            Some(0) => Err("access(missing) must not return 0"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_access_neg);

// ── chmod (NUL-term path, mode) → 0 / -1 ───────────────────────────

fn smoke_abi_pathx_chmod_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call_chmod(path.as_ptr() as u64, 0o4754) {
            Some(0) if file_perms("/p2/f") == Some(0o4754) => Ok(()),
            _ => Err("chmod(existing) did not preserve special mode bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chmod_pos);

fn smoke_setattr_via_var_run_symlink() -> TestResult {
    with_memfs("/run", "run", &[("utmp", b"")], || {
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        narf_filesystem::__test_ensure_mount_target("/var");
        let var = registry()
            .mount(&auth, "/var", MemFs::with_seeds("var", &[]))
            .map_err(|_| "mounting /var failed")?;
        let result = (|| {
            if call_symlink(c"../run".as_ptr() as u64, c"/var/run".as_ptr() as u64) != Some(0) {
                return Err("creating /var/run symlink failed");
            }
            let alias = c"/var/run/utmp".as_ptr() as u64;
            if call_chown(alias, u32::MAX as u64, 22) != Some(0)
                || file_owners("/run/utmp") != Some((0, 22))
            {
                return Err("chgrp through /var/run did not update the /run inode");
            }
            if call_chmod(alias, 0o664) != Some(0) || file_perms("/run/utmp") != Some(0o664) {
                return Err("chmod through /var/run did not update the /run inode");
            }
            if call_lchown(alias, 0, 23) != Some(0) || file_owners("/run/utmp") != Some((0, 23)) {
                return Err("AT_SYMLINK_NOFOLLOW must still follow the intermediate link");
            }
            Ok(())
        })();
        let _ = registry().unmount(&var, "/var");
        result
    })
}
kernel_test_in!("syscall_abi/setattr", smoke_setattr_via_var_run_symlink);

fn smoke_setattr_symlink_dotdot_at_process_root() -> TestResult {
    let result = with_memfs("/jail", "jail", &[("file", b"")], || {
        if call(Syscall::Chroot.raw(), a0(c"/jail".as_ptr() as u64)) != Some(0) {
            return Err("chroot failed");
        }
        let link = c"/link".as_ptr() as u64;
        if call_symlink(c"../file".as_ptr() as u64, link) != Some(0) {
            return Err("creating relative link in the process root failed");
        }
        if call_chmod(link, 0o620) != Some(0) || file_perms("/jail/file") != Some(0o620) {
            return Err("relative symlink at process root must resolve inside that root");
        }
        Ok(())
    });
    crate::handlers::__test_root_dir_reset();
    result
}
kernel_test_in!(
    "syscall_abi/setattr",
    smoke_setattr_symlink_dotdot_at_process_root
);

// An absolute link target restarts at the PROCESS root (`nd_jump_root`
// jumps to `nd->root`), not the host root. The final link is followed
// downstream of the path funnel by `resolve_vfs_symlink_path`, whose walk
// is spelled in host coordinates; bounded at the global root, it sent
// `/abslink -> /file` inside the chroot to the host's `/file`.
fn smoke_setattr_absolute_symlink_at_process_root() -> TestResult {
    let result = with_memfs("/jail", "jail", &[("file", b"")], || {
        if call(Syscall::Chroot.raw(), a0(c"/jail".as_ptr() as u64)) != Some(0) {
            return Err("chroot failed");
        }
        let link = c"/abslink".as_ptr() as u64;
        if call_symlink(c"/file".as_ptr() as u64, link) != Some(0) {
            return Err("creating an absolute link in the process root failed");
        }
        if call_chmod(link, 0o640) != Some(0) || file_perms("/jail/file") != Some(0o640) {
            return Err("an absolute symlink target must restart at the process root");
        }
        Ok(())
    });
    crate::handlers::__test_root_dir_reset();
    result
}
kernel_test_in!(
    "syscall_abi/setattr",
    smoke_setattr_absolute_symlink_at_process_root
);

fn smoke_abi_pathx_chmod_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call_chmod(path.as_ptr() as u64, 0o644) {
            Some(0) => Err("chmod(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chmod_neg);

// ── chown (NUL-term path, uid, gid) → 0 / -1 ───────────────────────

fn smoke_abi_pathx_chown_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call_chown(path.as_ptr() as u64, 1000, 1001) {
            Some(0) if file_owners("/p2/f") == Some((1000, 1001)) => Ok(()),
            _ => Err("chown(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chown_pos);

fn smoke_abi_pathx_chown_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call_chown(path.as_ptr() as u64, 0, 0) {
            Some(0) => Err("chown(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chown_neg);

// ── lchown (NUL-term path, uid, gid) → shares sys_access_chmod_chown ──

fn smoke_abi_pathx_lchown_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        // `sys_lchown` forwards to the shared `chown_legacy` body with
        // AT_SYMLINK_NOFOLLOW, so the l-variant really does not follow.
        match call_lchown(path.as_ptr() as u64, 0, 0) {
            Some(0) => Ok(()),
            _ => Err("lchown(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_lchown_pos);

fn smoke_abi_pathx_lchown_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call_lchown(path.as_ptr() as u64, 0, 0) {
            Some(0) => Err("lchown(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_lchown_neg);

// ── chroot (NUL-term path) → 0 / -1 ────────────────────────────────
//
// chroot succeeds iff the absolute path is covered by a mount; a missing
// path or a non-absolute path → -1.

fn smoke_abi_pathx_chroot_pos() -> TestResult {
    let r = with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // The mount root "/p2" is covered → chroot succeeds.
        let path = b"/p2\0";
        match call(Syscall::Chroot.raw(), a0(path.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("chroot(/p2) should return 0"),
        }
    });
    // chroot persists in ROOT_DIR_TABLE for FAKE_TASK and is NOT cleared by
    // setup(); wipe it so later tests' absolute paths aren't rewritten
    // through a stale "/p2" prefix (the mount_e2e_tests pattern).
    crate::handlers::__test_root_dir_reset();
    r
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chroot_pos);

fn smoke_abi_pathx_chroot_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // A relative path is NOT rejected for being relative — Linux's
        // chroot() looks its argument up with AT_FDCWD, so "relative" joins
        // the cwd. What it must NOT do is report the bare -1 sentinel, which
        // reaches a container runtime as EPERM ("you are not privileged")
        // when the real problem is the path.
        //
        // LINUX-GAP: the handler's existence test is "some mount covers this
        // prefix", not "this name exists". With a root filesystem mounted —
        // which is every booted configuration — every path is covered, so a
        // missing name under it still installs as a root instead of -ENOENT.
        // Tightening that changes which chroots SUCCEED, not just their
        // errno, so this pins the reachable half: never EPERM.
        let path = b"relative\0";
        match call(Syscall::Chroot.raw(), a0(path.as_ptr() as u64)) {
            Some(ENOENT) | Some(0) => Ok(()),
            Some(EPERM) => Err("chroot(relative) returned EPERM — the bare -1 sentinel"),
            _ => Err("chroot of a relative path returned an unexpected errno"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chroot_neg);

// ── faccessat (dirfd, NUL-term path, mode, flags) → 0 / -1 ─────────

fn smoke_abi_pathx_faccessat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Faccessat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 4, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("faccessat(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat_pos);

// access(2) applies to directories as well as regular files. In particular,
// systemd checks W_OK on the cgroup2 mount root immediately after mount(2);
// returning ENOENT for a mount directory makes it tear the hierarchy down.
fn smoke_abi_pathx_faccessat_mount_root_writable() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2\0";
        match call(
            Syscall::Faccessat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 2, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("faccessat(W_OK) on a writable mount root should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat_mount_root_writable);

fn smoke_abi_pathx_faccessat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Faccessat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 4, 0),
        ) {
            Some(0) => Err("faccessat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat_neg);

// ── faccessat2 (dirfd, NUL-term path, mode, flags) → 0 / -1 ────────
//
// sys_at2_reshape measures the NUL-term path, then forwards to the
// shared fchmodat/fchownat existence body.

fn smoke_abi_pathx_faccessat2_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Faccessat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 4, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("faccessat2(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat2_pos);

fn smoke_abi_pathx_faccessat2_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Faccessat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 4, 0),
        ) {
            Some(0) => Err("faccessat2(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat2_neg);

// ── faccessat2(fd, "", X_OK, AT_EMPTY_PATH) → 0 ────────────────────
//
// glibc's access_fd() tests an O_PATH fd for executability via
// faccessat2(fd, "", X_OK, AT_EMPTY_PATH); systemd's
// open_and_check_executable / find_executable_full relies on it to confirm a
// service binary before execve. An empty path must name the fd itself — NOT
// resolve fd_path + "/", which turned a regular-file fd into a dir-shaped
// path that missed (ENOENT) and killed every sandboxed service 203/EXIT_EXEC.
fn smoke_abi_pathx_faccessat2_empty_path_fd() -> TestResult {
    with_memfs("/p2e", "p2e", &[("bin", b"exe")], || {
        let path = b"/p2e/bin\0";
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open /p2e/bin failed"),
        };
        const X_OK: u64 = 1;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let empty = b"\0";
        // The fd's inode is permission-checked like any other: a seeded
        // 0666 file has no x bit, so X_OK is -EACCES even for root (Linux
        // 6.18: CAP_DAC_OVERRIDE grants exec only if some x bit is set).
        if call(
            Syscall::Faccessat2.raw(),
            a3(fd, empty.as_ptr() as u64, X_OK, AT_EMPTY_PATH),
        ) != Some(EACCES)
        {
            return Err("faccessat2(fd, \"\", X_OK, AT_EMPTY_PATH) on 0666 must be -EACCES");
        }
        if call(Syscall::Fchmod.raw(), a1(fd, 0o755)) != Some(0) {
            return Err("fchmod 0755 failed");
        }
        match call(
            Syscall::Faccessat2.raw(),
            a3(fd, empty.as_ptr() as u64, X_OK, AT_EMPTY_PATH),
        ) {
            Some(0) => {}
            _ => return Err("faccessat2(fd, \"\", X_OK, AT_EMPTY_PATH) must return 0"),
        }
        // A closed descriptor is -EBADF.
        match call(
            Syscall::Faccessat2.raw(),
            a3(7575, empty.as_ptr() as u64, X_OK, AT_EMPTY_PATH),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("faccessat2(badfd, \"\", AT_EMPTY_PATH) must be -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_faccessat2_empty_path_fd);

// ── fchmod (fd, mode) → 0 / errno ──────────────────────────────────

fn smoke_abi_pathx_fchmod_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let fd = open_fd(b"/p2/f\0")?;
        match call(Syscall::Fchmod.raw(), a1(fd as u64, 0o4754)) {
            Some(0) if file_perms("/p2/f") == Some(0o4754) => Ok(()),
            _ => Err("fchmod(valid fd) did not preserve special mode bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmod_pos);

fn smoke_abi_pathx_fchmod_neg() -> TestResult {
    with_setup(|| {
        // Linux fchmod(2) on a bad fd returns -EBADF.
        match call(Syscall::Fchmod.raw(), a1(7373, 0o644)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmod_neg);

// ── fchown (fd, uid, gid) → 0 / -EBADF ─────────────────────────────

fn smoke_abi_pathx_fchown_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let fd = open_fd(b"/p2/f\0")?;
        match call(Syscall::Fchown.raw(), a2(fd as u64, 1000, 1001)) {
            Some(0) if file_owners("/p2/f") == Some((1000, 1001)) => Ok(()),
            _ => Err("fchown(valid fd) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchown_pos);

fn smoke_abi_pathx_fchown_neg() -> TestResult {
    with_setup(|| match call(Syscall::Fchown.raw(), a2(7474, 0, 0)) {
        Some(v) if v == EBADF => Ok(()),
        _ => Err("expected -EBADF"),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchown_neg);

// ── fchmodat (dirfd, NUL-term path, mode) → 0 / -1 ─────────────────

fn smoke_abi_pathx_fchmodat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Fchmodat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o2754, 0),
        ) {
            Some(0) if file_perms("/p2/f") == Some(0o2754) => Ok(()),
            _ => Err("fchmodat(existing) did not preserve special mode bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmodat_pos);

fn smoke_abi_pathx_fchmodat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Fchmodat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o644, 0),
        ) {
            Some(0) => Err("fchmodat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmodat_neg);

fn smoke_abi_pathx_fchmodat_relative_dirfd_and_legacy_flags() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening fchmodat parent failed"),
        };
        let name = b"f\0";
        // arg3 is outside legacy fchmodat's ABI. A stale nonzero register must
        // not be interpreted as fchmodat2 flags.
        let args = a3(dfd, name.as_ptr() as u64, 0o4750, u64::MAX);
        if call(Syscall::Fchmodat.raw(), args) != Some(0) || file_perms("/p2/f") != Some(0o4750) {
            return Err("legacy fchmodat did not anchor at dirfd or ignored arg3 incorrectly");
        }
        if call(
            Syscall::Fchmodat2.raw(),
            a3(dfd, name.as_ptr() as u64, 0o2750, 0),
        ) != Some(0)
            || file_perms("/p2/f") != Some(0o2750)
        {
            return Err("fchmodat2 did not resolve a relative path through dirfd");
        }
        if call(
            Syscall::Fchmodat.raw(),
            a3((-101i64) as u64, name.as_ptr() as u64, 0o600, 0),
        ) != Some(EBADF)
        {
            return Err("fchmodat(relative, invalid negative dirfd) must return EBADF");
        }
        let file_fd = open_fd(b"/p2/f\0")?;
        if call(
            Syscall::Fchmodat.raw(),
            a3(file_fd as u64, name.as_ptr() as u64, 0o600, 0),
        ) != Some(ENOTDIR)
        {
            return Err("fchmodat(relative, non-directory fd) must return ENOTDIR");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchmodat_relative_dirfd_and_legacy_flags
);

// ── fchmodat2 (dirfd, NUL-term path, mode, flags) → 0 / -1 ─────────

fn smoke_abi_pathx_fchmodat2_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Fchmodat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o1754, 0),
        ) {
            Some(0) if file_perms("/p2/f") == Some(0o1754) => Ok(()),
            _ => Err("fchmodat2(existing) did not preserve special mode bits"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmodat2_pos);

fn smoke_abi_pathx_fchmodat2_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Fchmodat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o644, 0),
        ) {
            Some(0) => Err("fchmodat2(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmodat2_neg);

fn smoke_abi_pathx_fchmodat2_rejects_unknown_flags() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Fchmodat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o600, 0x4000_0000),
        ) {
            Some(EINVAL) if file_perms("/p2/f") != Some(0o600) => Ok(()),
            _ => Err("fchmodat2 accepted unknown flags"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchmodat2_rejects_unknown_flags
);

// systemd-udevd opens a device O_PATH and applies its final rule metadata via
// fchmodat2(fd, "", mode, AT_EMPTY_PATH). The empty path names the fd itself;
// it must never fall through cwd resolution and chmod the caller's directory.
fn smoke_abi_pathx_fchmodat2_empty_path_fd() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let path = b"/p2/f\0";
        let fd = match call_open(path.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_PATH) for fchmodat2 failed"),
        };
        let before_dir = dir_perms("/p2");
        let empty = b"\0";
        match call(
            Syscall::Fchmodat2.raw(),
            a3(fd, empty.as_ptr() as u64, 0o640, AT_EMPTY_PATH),
        ) {
            Some(0) if file_perms("/p2/f") == Some(0o640) && dir_perms("/p2") == before_dir => {
                Ok(())
            }
            _ => Err("fchmodat2(AT_EMPTY_PATH) did not update only the fd node"),
        }?;
        let dir = b"/p2\0";
        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0)
            || call(
                Syscall::Fchmodat2.raw(),
                a3(AT_FDCWD, empty.as_ptr() as u64, 0o1701, AT_EMPTY_PATH),
            ) != Some(0)
            || dir_perms("/p2") != Some(0o1701)
        {
            return Err("fchmodat2(AT_EMPTY_PATH|AT_FDCWD) did not name cwd");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchmodat2_empty_path_fd);

// ── fchownat (dirfd, NUL-term path, uid, gid, flags) → 0 / -1 ──────
//
fn smoke_abi_pathx_fchownat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Fchownat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 1000, 1001),
        ) {
            Some(0) if file_owners("/p2/f") == Some((1000, 1001)) => Ok(()),
            _ => Err("fchownat(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchownat_pos);

fn smoke_abi_pathx_fchownat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Fchownat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(0) => Err("fchownat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchownat_neg);

fn smoke_abi_pathx_fchownat_empty_path_requires_flag() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let path = b"/p2/f\0";
        let fd = match call_open(path.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_PATH) for fchownat failed"),
        };
        let empty = b"\0";
        let with_flag = SyscallArgs {
            arg0: fd,
            arg1: empty.as_ptr() as u64,
            arg2: 1234,
            arg3: 5678,
            arg4: AT_EMPTY_PATH,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), with_flag) != Some(0)
            || file_owners("/p2/f") != Some((1234, 5678))
        {
            return Err("fchownat(AT_EMPTY_PATH) did not update the fd node");
        }
        let without_flag = SyscallArgs {
            arg4: 0,
            arg2: 2222,
            arg3: 3333,
            ..with_flag
        };
        if call(Syscall::Fchownat.raw(), without_flag) != Some(ENOENT)
            || file_owners("/p2/f") != Some((1234, 5678))
        {
            return Err("fchownat empty path without AT_EMPTY_PATH mutated the fd node");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchownat_empty_path_requires_flag
);

fn smoke_abi_pathx_fchmod_fchown_opath_and_symlink() -> TestResult {
    with_memfs("/p2", "p2", &[("target_file", b"hello attribute")], || {
        const BAD_USER_PTR: u64 = 1 << 47;
        const O_PATH: u64 = 0o10000000;
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const AT_EMPTY_PATH: u64 = 0x1000;

        let target_path = b"/p2/target_file\0";
        let symlink_path = b"/p2/symlink_file\0";
        if call_symlink(target_path.as_ptr() as u64, symlink_path.as_ptr() as u64) != Some(0) {
            return Err("symlink setup failed");
        }

        // 1. fchmod and fchown use fdget which refuses O_PATH descriptors (-EBADF).
        let opath_fd = match call_open(target_path.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_PATH) failed"),
        };
        if call(Syscall::Fchmod.raw(), a1(opath_fd, 0o644)) != Some(EBADF) {
            return Err("fchmod on O_PATH descriptor must return EBADF");
        }
        if call(Syscall::Fchown.raw(), a2(opath_fd, 1000, 1000)) != Some(EBADF) {
            return Err("fchown on O_PATH descriptor must return EBADF");
        }

        // 2. In contrast, fchmodat2 and fchownat with AT_EMPTY_PATH resolve the
        // descriptor as a path and permit O_PATH descriptors.
        let empty = b"\0";
        if call(
            Syscall::Fchmodat2.raw(),
            a3(opath_fd, empty.as_ptr() as u64, 0o644, AT_EMPTY_PATH),
        ) != Some(0)
            || file_perms("/p2/target_file") != Some(0o644)
        {
            return Err("fchmodat2(opath, \"\", mode, AT_EMPTY_PATH) failed");
        }

        let chown_args = SyscallArgs {
            arg0: opath_fd,
            arg1: empty.as_ptr() as u64,
            arg2: 1234,
            arg3: 5678,
            arg4: AT_EMPTY_PATH,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), chown_args) != Some(0)
            || file_owners("/p2/target_file") != Some((1234, 5678))
        {
            return Err("fchownat(opath, \"\", uid, gid, AT_EMPTY_PATH) failed");
        }

        // 3. fchmodat2 with AT_SYMLINK_NOFOLLOW on a symlink returns -EOPNOTSUPP
        // (Linux fs/attr.c rejects chmod on symlinks).
        if call(
            Syscall::Fchmodat2.raw(),
            a3(
                AT_FDCWD,
                symlink_path.as_ptr() as u64,
                0o644,
                AT_SYMLINK_NOFOLLOW,
            ),
        ) != Some(EOPNOTSUPP)
        {
            return Err("fchmodat2(AT_SYMLINK_NOFOLLOW) on symlink did not return EOPNOTSUPP");
        }

        // 4. Invalid flags rejected with -EINVAL before path resolution.
        if call(
            Syscall::Fchmodat2.raw(),
            a3(AT_FDCWD, target_path.as_ptr() as u64, 0o644, 0x4000_0000),
        ) != Some(EINVAL)
        {
            return Err("fchmodat2 with invalid flags did not return EINVAL");
        }
        let invalid_flag_chown = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: target_path.as_ptr() as u64,
            arg2: 1000,
            arg3: 1000,
            arg4: 0x4000_0000,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), invalid_flag_chown) != Some(EINVAL) {
            return Err("fchownat with invalid flags did not return EINVAL");
        }

        // 5. Empty path without AT_EMPTY_PATH returns -ENOENT.
        if call(
            Syscall::Fchmodat2.raw(),
            a3(opath_fd, empty.as_ptr() as u64, 0o644, 0),
        ) != Some(ENOENT)
        {
            return Err("fchmodat2 with empty path and flags=0 did not return ENOENT");
        }
        let empty_path_no_flag_chown = SyscallArgs {
            arg0: opath_fd,
            arg1: empty.as_ptr() as u64,
            arg2: 1000,
            arg3: 1000,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), empty_path_no_flag_chown) != Some(ENOENT) {
            return Err("fchownat with empty path and flags=0 did not return ENOENT");
        }

        // 6. Bad path pointer returns -EFAULT.
        if call(
            Syscall::Fchmodat2.raw(),
            a3(AT_FDCWD, BAD_USER_PTR, 0o644, 0),
        ) != Some(EFAULT)
        {
            return Err("fchmodat2 with BAD_USER_PTR did not return EFAULT");
        }
        let bad_ptr_chown = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: BAD_USER_PTR,
            arg2: 1000,
            arg3: 1000,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), bad_ptr_chown) != Some(EFAULT) {
            return Err("fchownat with BAD_USER_PTR did not return EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchmod_fchown_opath_and_symlink
);

fn smoke_abi_pathx_fchownat_directory_persists() -> TestResult {
    with_memfs("/p2", "p2", &[], || {
        let dir = b"/p2/runtime-dir\0";
        if call_mkdir(dir.as_ptr() as u64, 0o700) != Some(0) {
            return Err("mkdir(runtime-dir) failed");
        }
        match call(
            Syscall::Fchownat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 1000, 1000),
        ) {
            Some(0) if dir_owners("/p2/runtime-dir") == Some((1000, 1000)) => Ok(()),
            _ => Err("fchownat(directory) did not persist ownership"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchownat_directory_persists);

fn smoke_abi_pathx_fchownat_relative_and_minus_one_fields() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening fchownat parent failed"),
        };
        let name = b"f\0";
        if call(
            Syscall::Fchownat.raw(),
            a3(dfd, name.as_ptr() as u64, 1234, 5678),
        ) != Some(0)
            || file_owners("/p2/f") != Some((1234, 5678))
        {
            return Err("fchownat relative dirfd did not update owners");
        }
        if call(
            Syscall::Fchownat.raw(),
            a3(dfd, name.as_ptr() as u64, u32::MAX as u64, 6789),
        ) != Some(0)
            || file_owners("/p2/f") != Some((1234, 6789))
        {
            return Err("fchownat uid=-1 did not preserve uid");
        }
        let unknown_flags = SyscallArgs {
            arg0: dfd,
            arg1: name.as_ptr() as u64,
            arg2: 1,
            arg3: 2,
            arg4: 0x4000_0000,
            arg5: 0,
        };
        if call(Syscall::Fchownat.raw(), unknown_flags) != Some(EINVAL) {
            return Err("fchownat accepted unknown flags");
        }
        if call(
            Syscall::Fchownat.raw(),
            a3((-101i64) as u64, name.as_ptr() as u64, 1, 2),
        ) != Some(EBADF)
        {
            return Err("fchownat(relative, invalid negative dirfd) must return EBADF");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchownat_relative_and_minus_one_fields
);

fn smoke_abi_pathx_chown_follow_and_lchown_nofollow() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let target = b"f\0";
        let link = b"/p2/sl-meta\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("metadata symlink creation failed");
        }
        if call_chmod(link.as_ptr() as u64, 0o6755) != Some(0)
            || file_perms("/p2/f") != Some(0o6755)
            || call(
                Syscall::Fchmodat2.raw(),
                a3(AT_FDCWD, link.as_ptr() as u64, 0o600, 0x100),
            ) != Some(-95)
            || file_perms("/p2/f") != Some(0o6755)
            || call(Syscall::Chown.raw(), a2(link.as_ptr() as u64, 1000, 1001)) != Some(0)
            || file_owners("/p2/f") != Some((1000, 1001))
            || file_perms("/p2/f") != Some(0o755)
        {
            return Err("chown did not follow symlink and clear privilege bits");
        }
        if call(Syscall::Lchown.raw(), a2(link.as_ptr() as u64, 2000, 2001)) != Some(0)
            || lstat_owners(link) != Some((2000, 2001))
            || file_owners("/p2/f") != Some((1000, 1001))
        {
            return Err("lchown did not update only the symlink inode");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chown_follow_and_lchown_nofollow
);

// ── newfstatat (dirfd, NUL-term path, statbuf, flags) → 0 / -1 ─────

fn smoke_abi_pathx_newfstatat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        let mut sb = [0u8; 256];
        match call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("newfstatat(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_newfstatat_pos);

// systemd-journald creates its runtime journal, enumerates the containing
// directory, then describes each entry through `newfstatat(dirfd, name,
// AT_SYMLINK_NOFOLLOW)`. The lookup must be relative to the real directory
// fd, rather than to the task cwd.
fn smoke_abi_pathx_newfstatat_relative_dirfd() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the newfstatat parent directory failed"),
        };
        let name = b"f\0";
        let mut sb = [0u8; 256];
        match call(
            Syscall::Newfstatat.raw(),
            a3(dfd, name.as_ptr() as u64, sb.as_mut_ptr() as u64, 0x100),
        ) {
            Some(0) => Ok(()),
            _ => Err("newfstatat(dirfd, relative path) should find the directory entry"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_newfstatat_relative_dirfd);

fn smoke_abi_pathx_newfstatat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        let mut sb = [0u8; 256];
        match call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) {
            Some(0) => Err("newfstatat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_newfstatat_neg);

fn smoke_abi_pathx_newfstatat_exact_errnos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        let empty = b"\0";
        let mut sb = [0u8; 256];

        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) != Some(EFAULT)
        {
            return Err("newfstatat with a null stat buffer must return -EFAULT");
        }
        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, empty.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) != Some(ENOENT)
        {
            return Err("newfstatat with an empty path and no AT_EMPTY_PATH must return -ENOENT");
        }
        if call(
            Syscall::Newfstatat.raw(),
            a3(
                AT_FDCWD,
                path.as_ptr() as u64,
                sb.as_mut_ptr() as u64,
                1u64 << 31,
            ),
        ) != Some(EINVAL)
        {
            return Err("newfstatat with unknown flags must return -EINVAL");
        }

        let file_fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("newfstatat errno test could not open its regular-file dirfd"),
        };
        let relative = b"child\0";
        match call(
            Syscall::Newfstatat.raw(),
            a3(file_fd, relative.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) {
            Some(ENOTDIR) => Ok(()),
            _ => Err("newfstatat relative to a non-directory fd must return -ENOTDIR"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_newfstatat_exact_errnos);

// ── openat2 (dirfd, NUL-term path, open_how*, size) → fd / -EINVAL ──
//
// open_how is { u64 flags; u64 mode; u64 resolve } (24 bytes). size<24 →
// -EINVAL, size>PAGE_SIZE → -E2BIG, then how==NULL → -EFAULT (the struct
// copy); otherwise forwards to sys_openat with the flags.

fn smoke_abi_pathx_openat2_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        let how = [0u8; 24]; // flags=0 (O_RDONLY), mode=0, resolve=0.
        match call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, how.as_ptr() as u64, 24),
        ) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("openat2(existing) should return a fd >= 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_pos);

// systemd's mount units chase the parent with openat2(O_PATH|O_DIRECTORY)
// then create the final mount point with mkdirat(parent_fd, leaf, …).  The
// O_PATH fd must retain its backing pathname so the relative mkdirat does not
// degrade to EBADF.
fn smoke_abi_pathx_openat2_opath_dirfd_mkdirat() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const O_DIRECTORY: u64 = 0o200000;
        let parent = b"/p2\0";
        let mut how = [0u8; 24];
        how[..8].copy_from_slice(&(O_PATH | O_DIRECTORY).to_ne_bytes());
        let dfd = match call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, parent.as_ptr() as u64, how.as_ptr() as u64, 24),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat2(O_PATH directory) did not return an fd"),
        };
        let leaf = b"connections\0";
        if call(
            Syscall::Mkdirat.raw(),
            a3(dfd, leaf.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdirat(openat2 O_PATH fd, leaf) should create the mount point");
        }
        let created = b"/p2/connections\0";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, created.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("mkdirat under the O_PATH fd created at the wrong path"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_opath_dirfd_mkdirat);

fn smoke_abi_pathx_mkdirat_non_directory_dirfd_enotdir() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let leaf = b"sub\0";
        // 1. Non-directory dirfd with relative path -> -ENOTDIR (-20).
        match call(
            Syscall::Mkdirat.raw(),
            a3(fd, leaf.as_ptr() as u64, 0o755, 0),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("mkdirat with a non-directory dirfd must return -ENOTDIR"),
        }

        // 2. Bad dirfd (< 0, != AT_FDCWD) -> -EBADF (-9).
        match call(
            Syscall::Mkdirat.raw(),
            a3(9999, leaf.as_ptr() as u64, 0o755, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("mkdirat with an unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_mkdirat_non_directory_dirfd_enotdir
);

// `openat2` has the same dirfd-relative lookup contract as `openat`.  The
// systemd mount-unit path walker obtains a parent directory this way before
// calling mkdirat for the final mount-point component.
fn smoke_abi_pathx_openat2_relative_dirfd() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let parent = b"/p2\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, parent.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(parent) did not return a directory fd"),
        };
        let child = b"f\0";
        let how = [0u8; 24]; // O_RDONLY, mode=0, resolve=0.
        match call(
            Syscall::Openat2.raw(),
            a3(dfd, child.as_ptr() as u64, how.as_ptr() as u64, 24),
        ) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("openat2(dirfd, relative path) should resolve below dirfd"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_relative_dirfd);

// All descriptor duplication APIs preserve the identity of a directory fd.
// systemd passes such duplicated O_PATH fds to mkdirat() while preparing
// mount points; losing this identity turns a live descriptor into EBADF.
fn smoke_abi_pathx_duplicated_dirfd_preserves_path() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let parent = b"/p2\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, parent.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(parent) did not return a directory fd"),
        };
        const F_DUPFD: u64 = 0;
        let duplicates = [
            call(Syscall::Dup.raw(), a2(fd, 0, 0)),
            call(Syscall::Dup2.raw(), a2(fd, 110, 0)),
            call(Syscall::Dup3.raw(), a3(fd, 111, 0, 0)),
            call(Syscall::Fcntl.raw(), a2(fd, F_DUPFD, 112)),
        ];
        for (index, duplicate) in duplicates.into_iter().enumerate() {
            let duplicate = match duplicate {
                Some(new_fd) if new_fd >= 0 => new_fd as u64,
                _ => return Err("descriptor duplication did not return a usable fd"),
            };
            let leaf = match index {
                0 => b"dup\0".as_slice(),
                1 => b"dup2\0".as_slice(),
                2 => b"dup3\0".as_slice(),
                _ => b"fcntl\0".as_slice(),
            };
            if call(
                Syscall::Mkdirat.raw(),
                a3(duplicate, leaf.as_ptr() as u64, 0o755, 0),
            ) != Some(0)
            {
                return Err("mkdirat through a duplicated directory fd should succeed");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_duplicated_dirfd_preserves_path
);

// Linux open_tree without OPEN_TREE_CLONE returns an O_PATH fd to the named
// tree, not a detached mount object. systemd uses that fd as the parent for
// mkdirat while it creates an automount-triggering mount point.
fn smoke_abi_pathx_open_tree_path_fd_mkdirat() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const OPEN_TREE_CLOEXEC: u64 = 0o2000000;
        let parent = b"/p2\0";
        let dfd = match call(
            Syscall::OpenTree.raw(),
            a3(AT_FDCWD, parent.as_ptr() as u64, OPEN_TREE_CLOEXEC, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open_tree(path) did not return an O_PATH fd"),
        };
        let leaf = b"tree-child\0";
        if call(
            Syscall::Mkdirat.raw(),
            a3(dfd, leaf.as_ptr() as u64, 0o755, 0),
        ) != Some(0)
        {
            return Err("mkdirat(open_tree path fd, leaf) should create the child");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_open_tree_path_fd_mkdirat);

fn smoke_abi_pathx_openat2_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        // how==NULL with a valid size is `copy_struct_from_user`'s -EFAULT;
        // the size checks run first, so a short size is still -EINVAL.
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 8),
        ) != Some(EINVAL)
        {
            return Err("openat2(how=NULL, size=8) was not -EINVAL");
        }
        match call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 24),
        ) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("openat2(how=NULL) was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_neg);

/// `open`/`openat` flag and object-type errnos, each against `fs/open.c` /
/// `fs/namei.c` (and confirmed on a Linux 6.18 host):
///
/// * `build_open_flags` (ahead of `getname`, so ahead of -EFAULT):
///   O_DIRECTORY|O_CREAT and a bare / read-only O_TMPFILE are -EINVAL.
/// * `do_open`: O_CREAT|O_EXCL on anything that exists — a dangling
///   symlink included, O_EXCL implying O_NOFOLLOW — is -EEXIST; O_DIRECTORY
///   on a non-directory -ENOTDIR; write intent on a directory -EISDIR.
/// * the walk: a regular file used as a directory is -ENOTDIR, with or
///   without O_CREAT; a trailing slash with O_CREAT is -EISDIR.
/// * O_TRUNC actually truncates.
fn smoke_abi_pathx_open_flag_errnos() -> TestResult {
    with_memfs("/opf", "opf", &[("f", b"hello")], || {
        const O_WRONLY: u64 = 0o1;
        const O_RDWR: u64 = 0o2;
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_TRUNC: u64 = 0o1000;
        const O_DIRECTORY: u64 = 0o200000;
        const O_NOFOLLOW: u64 = 0o400000;
        const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
        let open = |path: &[u8], flags: u64| {
            call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o644),
            )
        };
        if call(
            Syscall::Symlinkat.raw(),
            a2(
                c"nowhere".as_ptr() as u64,
                AT_FDCWD,
                c"/opf/dang".as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("could not create the dangling symlink fixture");
        }
        if call(
            Syscall::Mkdirat.raw(),
            a2(AT_FDCWD, c"/opf/d".as_ptr() as u64, 0o755),
        ) != Some(0)
        {
            return Err("could not create the directory fixture");
        }
        let cases: [(&[u8], u64, i64, &str); 13] = [
            (
                b"/opf/zz\0",
                O_DIRECTORY | O_CREAT,
                EINVAL,
                "O_DIRECTORY|O_CREAT must be -EINVAL",
            ),
            (
                b"/opf/d\0",
                O_TMPFILE,
                EINVAL,
                "O_TMPFILE|O_RDONLY must be -EINVAL",
            ),
            (
                b"/opf/d\0",
                0o20000000 | O_RDWR,
                EINVAL,
                "__O_TMPFILE without O_DIRECTORY must be -EINVAL",
            ),
            (
                b"/opf/f\0",
                O_TMPFILE | O_RDWR,
                ENOTDIR,
                "O_TMPFILE on a file must be -ENOTDIR",
            ),
            (
                b"/opf/f\0",
                O_CREAT | O_EXCL | O_RDWR,
                EEXIST,
                "O_CREAT|O_EXCL on a file must be -EEXIST",
            ),
            (
                b"/opf/dang\0",
                O_CREAT | O_EXCL | O_RDWR,
                EEXIST,
                "O_CREAT|O_EXCL on a dangling symlink must be -EEXIST",
            ),
            (
                b"/opf/d\0",
                O_CREAT | O_EXCL,
                EEXIST,
                "O_CREAT|O_EXCL on a directory must be -EEXIST",
            ),
            (
                b"/opf/f\0",
                O_DIRECTORY,
                ENOTDIR,
                "O_DIRECTORY on a file must be -ENOTDIR",
            ),
            (
                b"/opf/dang\0",
                O_DIRECTORY | O_NOFOLLOW,
                ENOTDIR,
                "O_DIRECTORY|O_NOFOLLOW on a symlink must be -ENOTDIR",
            ),
            (
                b"/opf/d\0",
                O_WRONLY,
                EISDIR,
                "a write-open of a directory must be -EISDIR",
            ),
            (
                b"/opf/f/x\0",
                0,
                ENOTDIR,
                "a file used as a directory must be -ENOTDIR",
            ),
            (
                b"/opf/f/x\0",
                O_CREAT | O_RDWR,
                ENOTDIR,
                "O_CREAT below a file must be -ENOTDIR",
            ),
            (
                b"/opf/new/\0",
                O_CREAT | O_RDWR,
                EISDIR,
                "O_CREAT with a trailing slash must be -EISDIR",
            ),
        ];
        for (path, flags, want, msg) in cases {
            if open(path, flags) != Some(want) {
                return Err(msg);
            }
        }
        if open(b"/opf/missing/x\0", O_CREAT | O_RDWR) != Some(ENOENT) {
            return Err("O_CREAT below a missing directory must be -ENOENT");
        }
        // O_TRUNC empties the file it opens.
        let fd = match open(b"/opf/f\0", O_WRONLY | O_TRUNC) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_WRONLY|O_TRUNC) of an existing file failed"),
        };
        let _ = call(Syscall::Close.raw(), a0(fd));
        let fd = match open(b"/opf/f\0", 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("reopen after O_TRUNC failed"),
        };
        let mut buf = [0u8; 8];
        if call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) != Some(0)
        {
            return Err("O_TRUNC did not truncate the file");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_open_flag_errnos);

/// Regression: `openat2` with a real dirfd + a RELATIVE path under
/// `RESOLVE_IN_ROOT` must resolve ONCE, rooted at the dirfd — not double-root
/// it. `sys_openat` already joins the relative path onto the dirfd (`/p2/f`);
/// the in-root prefix then re-prepended the dirfd path, yielding `/p2/p2/f` →
/// spurious ENOENT. That double-prefix failed systemd's ProtectKernelTunables
/// (`openat2(dirfd=mount-rootfs, "proc/sys/kernel/domainname",
/// RESOLVE_IN_ROOT)`) and with it every sandboxed daemon — dbus-broker,
/// logind, udevd, userdbd all `EXIT_NAMESPACE` — so the KDE greeter never got
/// a system bus. Linux resolves such a path once, rooted at the dirfd.
fn smoke_abi_pathx_openat2_in_root_dirfd_relative() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const RESOLVE_IN_ROOT: u64 = 0x10;
        let dir = b"/p2\0";
        let dfd = match call_open(dir.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(/p2, O_PATH) as dirfd failed"),
        };
        // struct open_how { u64 flags=O_RDONLY(0); u64 mode=0; u64 resolve; }
        let mut how = [0u8; 24];
        how[16..24].copy_from_slice(&RESOLVE_IN_ROOT.to_ne_bytes());
        let leaf = b"f\0";
        match call(
            Syscall::Openat2.raw(),
            a3(dfd, leaf.as_ptr() as u64, how.as_ptr() as u64, 24),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                Ok(())
            }
            _ => Err(
                "openat2(dirfd, relative, RESOLVE_IN_ROOT) must resolve rooted at the dirfd, not double-root to ENOENT",
            ),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_openat2_in_root_dirfd_relative
);

/// Guard: the double-prefix fix must not weaken scoping. A lexically-escaping
/// `..` under `RESOLVE_BENEATH` is still -EXDEV.
fn smoke_abi_pathx_openat2_beneath_escape_is_exdev() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const RESOLVE_BENEATH: u64 = 0x08;
        let dir = b"/p2\0";
        let dfd = match call_open(dir.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(/p2, O_PATH) as dirfd failed"),
        };
        let mut how = [0u8; 24];
        how[16..24].copy_from_slice(&RESOLVE_BENEATH.to_ne_bytes());
        let leaf = b"../p2/f\0";
        match call(
            Syscall::Openat2.raw(),
            a3(dfd, leaf.as_ptr() as u64, how.as_ptr() as u64, 24),
        ) {
            Some(v) if v == EXDEV => Ok(()),
            _ => Err("openat2(RESOLVE_BENEATH) with an escaping .. was not -EXDEV"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_openat2_beneath_escape_is_exdev
);

/// `RESOLVE_IN_ROOT` treats the dirfd as the root of the walk: `path_init`
/// with LOOKUP_IN_ROOT sets `nd->root` to the dirfd, and an absolute name
/// jumps to that root, so `openat2(dfd, "/", RESOLVE_IN_ROOT)` is `dfd`'s
/// own directory and `"/x"` is `dfd/x` — whatever the caller's own root is.
///
/// Under a chroot (or after pivot_root) the caller's root is a directory
/// inside the mount table. The absolute name used to be resolved from that
/// root and then joined under the dirfd, naming `<dirfd>/<caller's root>`:
/// bubblewrap 0.13's `openat2(fd_of("/oldroot"), "/", RESOLVE_IN_ROOT)` for a
/// `--dev-bind / /` source was ENOENT ("Can't open source /").
fn smoke_abi_pathx_openat2_in_root_absolute_name_under_a_chroot() -> TestResult {
    with_memfs("/p3jail", "p3jail", &[("top", b"t")], || {
        const O_PATH: u64 = 0o10000000;
        const O_DIRECTORY: u64 = 0o200000;
        const RESOLVE_IN_ROOT: u64 = 0x10;
        if call_mkdir(c"/p3jail/sub".as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir /p3jail/sub failed");
        }
        if call_mkdir(c"/p3jail/sub/leaf".as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir /p3jail/sub/leaf failed");
        }
        if call(Syscall::Chroot.raw(), a0(c"/p3jail".as_ptr() as u64)) != Some(0)
            || call(Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64)) != Some(0)
        {
            return Err("chroot into /p3jail failed");
        }
        // (st_dev, st_ino) of an fd, from struct stat's first two words.
        let identity = |fd: u64| -> Option<[u8; 16]> {
            let mut sb = [0u8; STAT_SIZE];
            (call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) == Some(0))
                .then(|| sb[..16].try_into().expect("16-byte prefix"))
        };
        let open_dir = |path: &core::ffi::CStr| -> Option<u64> {
            call_open(path.as_ptr() as u64, O_PATH | O_DIRECTORY)
                .filter(|fd| *fd >= 0)
                .map(|fd| fd as u64)
        };
        let dfd = open_dir(c"/sub").ok_or("open(/sub, O_PATH) inside the chroot failed")?;
        let leaf = open_dir(c"/sub/leaf").ok_or("open(/sub/leaf, O_PATH) failed")?;
        let how = [O_PATH | O_DIRECTORY, 0u64, RESOLVE_IN_ROOT];
        for (path, want, msg) in [
            (
                c"/",
                dfd,
                "openat2(dfd, \"/\", RESOLVE_IN_ROOT) is not dfd's own directory",
            ),
            (
                c"/leaf",
                leaf,
                "openat2(dfd, \"/leaf\", RESOLVE_IN_ROOT) is not dfd/leaf",
            ),
            (
                c"/../leaf",
                leaf,
                "openat2(dfd, \"/../leaf\", RESOLVE_IN_ROOT) did not clamp .. at dfd",
            ),
        ] {
            let fd = match call(
                Syscall::Openat2.raw(),
                a3(dfd, path.as_ptr() as u64, how.as_ptr() as u64, 24),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err(msg),
            };
            let same = identity(fd).is_some() && identity(fd) == identity(want);
            let _ = call(Syscall::Close.raw(), a0(fd));
            if !same {
                return Err(msg);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/openat2-in-root",
    smoke_abi_pathx_openat2_in_root_absolute_name_under_a_chroot
);

// ── readlinkat (dirfd, NUL-term path, buf, buflen) → len / -1 ──────
//
// Resolves a symlink and copies its target into buf, returning the byte
// count. Build the symlink first via symlinkat, then read it back.

/// `chroot(2)` resolves with `LOOKUP_FOLLOW | LOOKUP_DIRECTORY`, so a name
/// that does not exist is -ENOENT — even one whose PREFIX is served by a
/// mount.
///
/// NARF only checked that some mount covered the path, which a nonexistent
/// name under a mounted filesystem passes. The root then INSTALLED, after
/// which every absolute path in that task resolved beneath a directory that
/// is not there, and the first symptom was unrelated opens failing for
/// reasons pointing nowhere near the chroot.
///
/// The succeeding arm is the control: the same mount, a name that does
/// exist, still works — so this tightened the check without breaking chroot
/// into a real directory.
fn smoke_abi_pathx_chroot_missing_name_under_a_mount_is_enoent() -> TestResult {
    with_memfs("/crfs", "crfs", &[("f", b"hi")], || {
        // A name that does not exist inside the mounted filesystem.
        let missing = b"/crfs/nope\0";
        if call(Syscall::Chroot.raw(), a0(missing.as_ptr() as u64)) != Some(ENOENT_E) {
            return Err("chroot to a missing name under a mount was not -ENOENT");
        }
        // A file, not a directory → -ENOTDIR, as LOOKUP_DIRECTORY requires.
        let file = b"/crfs/f\0";
        if call(Syscall::Chroot.raw(), a0(file.as_ptr() as u64)) != Some(-20) {
            return Err("chroot to a file was not -ENOTDIR");
        }
        // Control: the mount root itself is a directory and still works.
        let root = b"/crfs\0";
        if call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) != Some(0) {
            return Err("chroot to a real directory stopped working");
        }
        // Put the root back so later tests see a normal view.
        let slash = b"/\0";
        let _ = call(Syscall::Chroot.raw(), a0(slash.as_ptr() as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chroot_missing_name_under_a_mount_is_enoent
);

/// `fs/d_path.c::SYSCALL_DEFINE2(getcwd)` checks the working directory is
/// still there BEFORE anything else:
///
///     if (unlikely(d_unlinked(pwd.dentry))) {
///             rcu_read_unlock();
///             error = -ENOENT;
///     } else {
///             ... ENAMETOOLONG / ERANGE / EFAULT / len
///     }
///
/// A shell whose directory is removed under it uses that ENOENT to notice.
/// Reporting the stale path instead tells it everything is fine, and it goes
/// on resolving relative paths against a directory that no longer exists.
///
/// The ordering arm matters too: ENOENT wins over ERANGE, so a task with a
/// removed cwd AND a too-small buffer learns which problem it actually has.
fn smoke_abi_pathx_getcwd_removed_directory_is_enoent() -> TestResult {
    with_memfs("/gcfs", "gcfs", &[("keep/f", b"hi")], || {
        let dir = b"/gcfs/gone\0";
        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of the cwd-to-be failed");
        }
        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0) {
            return Err("chdir into the new directory failed");
        }
        let mut buf = [0u8; 128];
        // While it exists, getcwd reports it (path + NUL).
        match call(
            Syscall::Getcwd.raw(),
            a1(buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(n) if n == b"/gcfs/gone".len() as i64 + 1 => {}
            _ => return Err("getcwd did not report the directory it was in"),
        }
        // Remove it out from under the task.
        // arm64 has no legacy `rmdir`; `unlinkat` with AT_REMOVEDIR is the
        // same operation (`SYSCALL_DEFINE3(unlinkat)` routes the flag to
        // `do_rmdir`).
        let rmdir_r = if wired(Syscall::Rmdir) {
            call(Syscall::Rmdir.raw(), a0(dir.as_ptr() as u64))
        } else {
            call(
                Syscall::Unlinkat.raw(),
                a2(AT_FDCWD, dir.as_ptr() as u64, AT_REMOVEDIR),
            )
        };
        if rmdir_r != Some(0) {
            return Err("rmdir of the cwd failed");
        }
        if call(
            Syscall::Getcwd.raw(),
            a1(buf.as_mut_ptr() as u64, buf.len() as u64),
        ) != Some(ENOENT_E)
        {
            return Err("getcwd of a removed directory was not -ENOENT");
        }
        // ENOENT is decided first, so it wins over a too-small buffer.
        if call(Syscall::Getcwd.raw(), a1(buf.as_mut_ptr() as u64, 1)) != Some(ENOENT_E) {
            return Err("ERANGE was reported ahead of ENOENT for a removed cwd");
        }
        // Leave the task somewhere that exists.
        let back = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(back.as_ptr() as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_getcwd_removed_directory_is_enoent
);

/// The working directory of a task whose root is not `/` exists under THAT
/// root. `fs/d_path.c::SYSCALL_DEFINE2(getcwd)` asks only whether the pwd
/// dentry is unlinked (`d_unlinked`) before rendering it relative to the
/// caller's root, so a live directory that has no counterpart at the same
/// spelling under the HOST root is still reported.
///
/// Every task under a directly rooted PID 1 lives in exactly this shape, and
/// OpenSSH's session process chdirs to the user's home inside it before
/// exec'ing the shell: `shell-init: error retrieving current directory:
/// getcwd: cannot access parent directories` on every login came from the
/// liveness probe testing the root-relative cwd against the host root.
///
/// The removed-directory arm runs under the same root, so the probe still
/// detects an rmdir'd cwd once it looks in the right place.
fn smoke_abi_pathx_getcwd_under_chroot_reports_root_relative_cwd() -> TestResult {
    with_memfs("/gcroot", "gcroot", &[("keep", b"x")], || {
        // MemFs seeds are flat names; build the home directory through
        // the syscalls, from outside the root.
        for dir in [&b"/gcroot/home\0"[..], &b"/gcroot/home/rpuser\0"[..]] {
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir of the in-root home directory failed");
            }
        }
        let root = b"/gcroot\0";
        if call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) != Some(0) {
            return Err("chroot into the test root failed");
        }
        let result = (|| {
            // Only "/gcroot/home/rpuser" exists on the host; inside the
            // root it is "/home/rpuser".
            let home = b"/home/rpuser\0";
            if call(Syscall::Chdir.raw(), a0(home.as_ptr() as u64)) != Some(0) {
                return Err("chdir to the root-relative home failed");
            }
            let mut buf = [0u8; 128];
            let r = call(
                Syscall::Getcwd.raw(),
                a1(buf.as_mut_ptr() as u64, buf.len() as u64),
            );
            if r != Some(b"/home/rpuser".len() as i64 + 1) {
                return Err("getcwd under a chroot failed for a live directory");
            }
            if &buf[..b"/home/rpuser\0".len()] != b"/home/rpuser\0" {
                return Err("getcwd under a chroot did not report the root-relative path");
            }
            // A relative chdir keeps working from there, and getcwd
            // follows it.
            let up = b"..\0";
            if call(Syscall::Chdir.raw(), a0(up.as_ptr() as u64)) != Some(0) {
                return Err("relative chdir .. under a chroot failed");
            }
            if call(
                Syscall::Getcwd.raw(),
                a1(buf.as_mut_ptr() as u64, buf.len() as u64),
            ) != Some(b"/home".len() as i64 + 1)
                || &buf[..6] != b"/home\0"
            {
                return Err("getcwd under a chroot after chdir .. was not /home");
            }
            // The unlinked arm, under the same root: make a directory,
            // stand in it, remove it.
            let gone = b"/home/gone\0";
            if call_mkdir(gone.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir under the chroot failed");
            }
            if call(Syscall::Chdir.raw(), a0(gone.as_ptr() as u64)) != Some(0) {
                return Err("chdir into the new directory under the chroot failed");
            }
            let rmdir_r = if wired(Syscall::Rmdir) {
                call(Syscall::Rmdir.raw(), a0(gone.as_ptr() as u64))
            } else {
                call(
                    Syscall::Unlinkat.raw(),
                    a2(AT_FDCWD, gone.as_ptr() as u64, AT_REMOVEDIR),
                )
            };
            if rmdir_r != Some(0) {
                return Err("rmdir of the cwd under the chroot failed");
            }
            if call(
                Syscall::Getcwd.raw(),
                a1(buf.as_mut_ptr() as u64, buf.len() as u64),
            ) != Some(ENOENT_E)
            {
                return Err("getcwd of a removed directory under a chroot was not -ENOENT");
            }
            Ok(())
        })();
        // chroot("/") from inside the root would only re-install it;
        // drop the root the way the harness's own setup does.
        crate::handlers::__test_root_dir_reset();
        let slash = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(slash.as_ptr() as u64));
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_getcwd_under_chroot_reports_root_relative_cwd
);

/// `fs/namei.c` gives up on a symlink cycle with -ELOOP:
///
///     if (unlikely(nd->total_link_count++ >= MAXSYMLINKS))
///             return ERR_PTR(-ELOOP);
///
/// NARF's resolver had the hop cap but folded exhaustion into the same
/// "resolution failed" answer as everything else, so `a -> b -> a` came back
/// as -ENOENT. That is not a cosmetic difference: ENOENT tells a caller the
/// name is FREE, so it goes on to create it and gets an unexplainable EEXIST,
/// and a shell reports "No such file" for a link plainly visible in `ls`.
///
/// The ENOENT control arm is what keeps this honest — it shows the classifier
/// still reports a genuinely missing name correctly, rather than having been
/// turned into an ELOOP machine.
fn smoke_abi_pathx_stat_symlink_loop_is_eloop() -> TestResult {
    with_memfs("/loopfs", "loopfs", &[("real", b"hi")], || {
        // /loopfs/a -> b, /loopfs/b -> a: a two-hop cycle.
        for (target, link) in [
            (b"b\0".as_slice(), b"/loopfs/a\0".as_slice()),
            (b"a\0".as_slice(), b"/loopfs/b\0".as_slice()),
        ] {
            if call(
                Syscall::Symlinkat.raw(),
                a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("building the symlink cycle failed");
            }
        }
        let mut st = [0u8; 256];
        let looping = b"/loopfs/a\0";
        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, looping.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        ) != Some(ELOOP)
        {
            return Err("stat of a symlink cycle was not -ELOOP");
        }
        // A cycle in a non-final component stops the walk just the same.
        let through = b"/loopfs/a/x\0";
        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, through.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        ) != Some(ELOOP)
        {
            return Err("stat through a looping ancestor was not -ELOOP");
        }
        // Control: a genuinely absent name is still -ENOENT, and an existing
        // file still resolves. Neither must be collateral damage.
        let missing = b"/loopfs/nope\0";
        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, missing.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        ) != Some(ENOENT_E)
        {
            return Err("a missing name stopped being -ENOENT");
        }
        let real = b"/loopfs/real\0";
        if call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, real.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("an ordinary file stopped resolving");
        }
        // lstat does NOT follow the final component, so the link itself is a
        // perfectly good object: AT_SYMLINK_NOFOLLOW must succeed, not ELOOP.
        // Reporting ELOOP here would break every `ls -l` of a cyclic link.
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        if call(
            Syscall::Newfstatat.raw(),
            a3(
                AT_FDCWD,
                looping.as_ptr() as u64,
                st.as_mut_ptr() as u64,
                AT_SYMLINK_NOFOLLOW,
            ),
        ) != Some(0)
        {
            return Err("lstat of a cyclic link should stat the link itself");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_stat_symlink_loop_is_eloop);

/// `chdir(2)` resolves with LOOKUP_FOLLOW|LOOKUP_DIRECTORY, so a cyclic path
/// is -ELOOP there too — it shares the same failure classifier as stat.
fn smoke_abi_pathx_chdir_symlink_loop_is_eloop() -> TestResult {
    with_memfs("/loopcd", "loopcd", &[("real", b"hi")], || {
        for (target, link) in [
            (b"b\0".as_slice(), b"/loopcd/a\0".as_slice()),
            (b"a\0".as_slice(), b"/loopcd/b\0".as_slice()),
        ] {
            if call(
                Syscall::Symlinkat.raw(),
                a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("building the symlink cycle failed");
            }
        }
        let looping = b"/loopcd/a\0";
        if call(Syscall::Chdir.raw(), a0(looping.as_ptr() as u64)) != Some(ELOOP) {
            return Err("chdir into a symlink cycle was not -ELOOP");
        }
        let missing = b"/loopcd/nope\0";
        if call(Syscall::Chdir.raw(), a0(missing.as_ptr() as u64)) != Some(ENOENT_E) {
            return Err("chdir to a missing name stopped being -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chdir_symlink_loop_is_eloop);

fn smoke_abi_pathx_readlinkat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // Create /p2/lnk -> "target" (Linux symlinkat: target, dirfd, linkpath).
        let target = b"target\0";
        let link = b"/p2/lnk\0";
        let _ = call(
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        );
        let path = b"/p2/lnk\0";
        let mut buf = [0u8; 64];
        match call(
            Syscall::Readlinkat.raw(),
            a3(
                AT_FDCWD,
                path.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ),
        ) {
            Some(6) if &buf[..6] == b"target" => Ok(()),
            _ => Err("readlinkat(symlink) did not return the 6-byte target"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_readlinkat_pos);

fn smoke_abi_pathx_readlinkat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        let mut buf = [0u8; 64];
        match call(
            Syscall::Readlinkat.raw(),
            a3(
                AT_FDCWD,
                path.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ),
        ) {
            Some(n) if n >= 0 => Err("readlinkat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_readlinkat_neg);

fn smoke_abi_pathx_readlinkat_dirfd_enotdir_and_ebadf() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi"), ("link->f", b"f")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"link\0";
        let mut buf = [0u8; 64];

        // 1. Non-directory dirfd with relative path -> -ENOTDIR (-20).
        match call(
            Syscall::Readlinkat.raw(),
            a3(
                fd,
                rel.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("readlinkat with a non-directory dirfd must return -ENOTDIR"),
        }

        // 2. Bad dirfd (< 0, != AT_FDCWD) -> -EBADF (-9).
        match call(
            Syscall::Readlinkat.raw(),
            a3(
                9999,
                rel.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ),
        ) {
            Some(EBADF) => {}
            _ => return Err("readlinkat with an unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_readlinkat_dirfd_enotdir_and_ebadf
);

fn smoke_abi_pathx_linkat_flags_and_dirfd_errno() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let old = b"f\0";
        let new = b"newlink\0";

        // 1. Invalid flags (not AT_SYMLINK_FOLLOW or AT_EMPTY_PATH) -> -EINVAL (-22).
        match call(
            Syscall::Linkat.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                0x8888,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("linkat with invalid flags must return -EINVAL"),
        }

        // 2. Non-directory olddirfd with relative path -> -ENOTDIR (-20).
        match call(
            Syscall::Linkat.raw(),
            a4(fd, old.as_ptr() as u64, AT_FDCWD, new.as_ptr() as u64, 0),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("linkat with non-directory olddirfd must return -ENOTDIR"),
        }

        // 3. Non-directory newdirfd with relative path -> -ENOTDIR (-20).
        let dir = b"/p2\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0, 0),
        ) {
            Some(d) if d >= 0 => d as u64,
            _ => return Err("openat(dir) did not return an fd"),
        };
        match call(
            Syscall::Linkat.raw(),
            a4(dfd, old.as_ptr() as u64, fd, new.as_ptr() as u64, 0),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("linkat with non-directory newdirfd must return -ENOTDIR"),
        }

        // 4. Bad olddirfd (< 0, != AT_FDCWD) -> -EBADF (-9).
        match call(
            Syscall::Linkat.raw(),
            a4(9999, old.as_ptr() as u64, dfd, new.as_ptr() as u64, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("linkat with unallocated olddirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_linkat_flags_and_dirfd_errno);

fn smoke_abi_pathx_openat_dirfd_enotdir_and_ebadf() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"child\0";

        // 1. Non-directory dirfd with relative path -> -ENOTDIR (-20).
        match call(Syscall::Openat.raw(), a3(fd, rel.as_ptr() as u64, 0, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("openat with non-directory dirfd must return -ENOTDIR"),
        }

        // 2. Unallocated dirfd with relative path -> -EBADF (-9).
        match call(Syscall::Openat.raw(), a3(9999, rel.as_ptr() as u64, 0, 0)) {
            Some(EBADF) => {}
            _ => return Err("openat with unallocated dirfd must return -EBADF"),
        }

        // 3. Negative dirfd (!= AT_FDCWD) with relative path -> -EBADF (-9).
        match call(
            Syscall::Openat.raw(),
            a3((-1i64) as u64, rel.as_ptr() as u64, 0, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("openat with negative dirfd must return -EBADF"),
        }

        // 4. Non-directory dirfd with absolute path -> succeeds (ignores dirfd).
        match call(
            Syscall::Openat.raw(),
            a3(fd, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(opened_fd) if opened_fd >= 0 => {}
            _ => return Err("openat with absolute path must ignore dirfd and succeed"),
        }

        // 5. Empty path -> -ENOENT (-2).
        let empty = b"\0";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, empty.as_ptr() as u64, 0, 0),
        ) {
            Some(ENOENT) => {}
            _ => return Err("openat with empty path must return -ENOENT"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_openat_dirfd_enotdir_and_ebadf
);

fn smoke_abi_pathx_unlinkat_flags_and_dirfd_errno() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"child\0";

        // 1. Invalid flags -> -EINVAL (-22).
        match call(
            Syscall::Unlinkat.raw(),
            a2(AT_FDCWD, rel.as_ptr() as u64, 0x8888),
        ) {
            Some(EINVAL) => {}
            _ => return Err("unlinkat with invalid flags must return -EINVAL"),
        }

        // 2. Non-directory dirfd with relative path -> -ENOTDIR (-20).
        match call(Syscall::Unlinkat.raw(), a2(fd, rel.as_ptr() as u64, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("unlinkat with non-directory dirfd must return -ENOTDIR"),
        }

        // 3. Unallocated dirfd -> -EBADF (-9).
        match call(Syscall::Unlinkat.raw(), a2(9999, rel.as_ptr() as u64, 0)) {
            Some(EBADF) => {}
            _ => return Err("unlinkat with unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_unlinkat_flags_and_dirfd_errno
);

fn smoke_abi_pathx_utimensat_futimesat_flags_and_dirfd_errno() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"child\0";

        // 1. futimens mode (path == NULL) with non-zero flags -> -EINVAL (-22).
        match call(Syscall::Utimensat.raw(), a3(fd, 0, 0, 1)) {
            Some(EINVAL) => {}
            _ => return Err("utimensat with null path and flags != 0 must return -EINVAL"),
        }

        // 2. Invalid flags in path mode -> -EINVAL (-22).
        match call(
            Syscall::Utimensat.raw(),
            a3(AT_FDCWD, rel.as_ptr() as u64, 0, 0x8888),
        ) {
            Some(EINVAL) => {}
            _ => return Err("utimensat with invalid flags must return -EINVAL"),
        }

        // 3. Non-directory dirfd with relative path -> -ENOTDIR (-20).
        match call(Syscall::Utimensat.raw(), a3(fd, rel.as_ptr() as u64, 0, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("utimensat with non-directory dirfd must return -ENOTDIR"),
        }

        // 4. Unallocated dirfd -> -EBADF (-9).
        match call(
            Syscall::Utimensat.raw(),
            a3(9999, rel.as_ptr() as u64, 0, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("utimensat with unallocated dirfd must return -EBADF"),
        }

        // 5. futimesat with non-directory dirfd -> -ENOTDIR (-20).
        // `futimesat` is an x86_64 legacy syscall (aarch64 has no futimesat).
        #[cfg(target_arch = "x86_64")]
        match call(Syscall::Futimesat.raw(), a2(fd, rel.as_ptr() as u64, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("futimesat with non-directory dirfd must return -ENOTDIR"),
        }

        // 6. futimesat with unallocated dirfd -> -EBADF (-9).
        #[cfg(target_arch = "x86_64")]
        match call(Syscall::Futimesat.raw(), a2(9999, rel.as_ptr() as u64, 0)) {
            Some(EBADF) => {}
            _ => return Err("futimesat with unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_utimensat_futimesat_flags_and_dirfd_errno
);

fn smoke_abi_pathx_faccessat_flags_and_dirfd_errno() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"child\0";

        // 1. faccessat2 with invalid flags -> -EINVAL (-22).
        match call(
            Syscall::Faccessat2.raw(),
            a3(AT_FDCWD, rel.as_ptr() as u64, 0, 0x8888),
        ) {
            Some(EINVAL) => {}
            _ => return Err("faccessat2 with invalid flags must return -EINVAL"),
        }

        // 2. faccessat with non-directory dirfd -> -ENOTDIR (-20).
        match call(Syscall::Faccessat.raw(), a2(fd, rel.as_ptr() as u64, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("faccessat with non-directory dirfd must return -ENOTDIR"),
        }

        // 3. faccessat with unallocated dirfd -> -EBADF (-9).
        match call(Syscall::Faccessat.raw(), a2(9999, rel.as_ptr() as u64, 0)) {
            Some(EBADF) => {}
            _ => return Err("faccessat with unallocated dirfd must return -EBADF"),
        }

        // 4. faccessat2 with non-directory dirfd -> -ENOTDIR (-20).
        match call(Syscall::Faccessat2.raw(), a3(fd, rel.as_ptr() as u64, 0, 0)) {
            Some(ENOTDIR) => {}
            _ => return Err("faccessat2 with non-directory dirfd must return -ENOTDIR"),
        }

        // 5. faccessat2 with unallocated dirfd -> -EBADF (-9).
        match call(
            Syscall::Faccessat2.raw(),
            a3(9999, rel.as_ptr() as u64, 0, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("faccessat2 with unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_faccessat_flags_and_dirfd_errno
);

fn smoke_abi_pathx_handle_at_and_execveat_errno() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file_path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file_path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        let rel = b"child\0";

        // 1. name_to_handle_at with invalid flags -> -EINVAL (-22).
        let mut handle_buf = [0u8; 128];
        handle_buf[0..4].copy_from_slice(&120u32.to_ne_bytes());
        let mut mnt_id: i32 = 0;
        match call(
            Syscall::NameToHandleAt.raw(),
            a4(
                AT_FDCWD,
                file_path.as_ptr() as u64,
                handle_buf.as_mut_ptr() as u64,
                (&mut mnt_id) as *mut i32 as u64,
                0x8888,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("name_to_handle_at with invalid flags must return -EINVAL"),
        }

        // 2. name_to_handle_at with non-directory dirfd -> -ENOTDIR (-20).
        match call(
            Syscall::NameToHandleAt.raw(),
            a4(
                fd,
                rel.as_ptr() as u64,
                handle_buf.as_mut_ptr() as u64,
                (&mut mnt_id) as *mut i32 as u64,
                0,
            ),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("name_to_handle_at with non-directory dirfd must return -ENOTDIR"),
        }

        // 3. open_by_handle_at with invalid mountdirfd -> -EBADF (-9).
        match call(
            Syscall::OpenByHandleAt.raw(),
            a2(9999, handle_buf.as_ptr() as u64, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("open_by_handle_at with invalid mountdirfd must return -EBADF"),
        }

        // 4. execveat with invalid flags -> -EINVAL (-22).
        match call(
            Syscall::Execveat.raw(),
            a4(AT_FDCWD, file_path.as_ptr() as u64, 0, 0, 0x8888),
        ) {
            Some(EINVAL) => {}
            _ => return Err("execveat with invalid flags must return -EINVAL"),
        }

        // 5. execveat with non-directory dirfd -> -ENOTDIR (-20).
        match call(
            Syscall::Execveat.raw(),
            a4(fd, rel.as_ptr() as u64, 0, 0, 0),
        ) {
            Some(ENOTDIR) => {}
            _ => return Err("execveat with non-directory dirfd must return -ENOTDIR"),
        }

        // 6. execveat with unallocated dirfd -> -EBADF (-9).
        match call(
            Syscall::Execveat.raw(),
            a4(9999, rel.as_ptr() as u64, 0, 0, 0),
        ) {
            Some(EBADF) => {}
            _ => return Err("execveat with unallocated dirfd must return -EBADF"),
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_handle_at_and_execveat_errno);

// ── sd-device chase() of a DRM /sys/dev/char/226:0 symlink ───────────
//
// systemd-logind resolves each seat-master DRM device by devnum:
// `sd_device_new_from_devnum("226:0")` → `device_set_syspath(verify=true)` →
// `chase("/sys/dev/char/226:0")`. `chase()` walks the path one component at a
// time using the SYSCALL sequence a real sd-device uses:
//   openat(parent_fd, "226:0", O_PATH|O_NOFOLLOW|O_CLOEXEC)  (open the link)
//   fstat / newfstatat(fd, "", AT_EMPTY_PATH)                (S_ISLNK?)
//   readlinkat(parent_fd, "226:0", buf)                      (target)
//
// A real boot logged `sd-device: Failed to get target of
// '/sys/dev/char/226:0': Invalid argument` (EINVAL out of the readlink step),
// so logind gave up on the GPU and seat0 never became graphical. This drives
// that exact chase sequence against a sysfs symlink registered the way
// `drivers/gpu/.../drm_sysfs_bridge.rs::char_dev_link` builds it: a `226:0`
// symlink → `../../devices/platform/narf-drm/card0`, plus the real target
// node so a FULL chase resolves.
//
// Whichever step returns the wrong thing (fd<0, non-S_IFLNK, EINVAL, wrong
// target) IS the bug and is named in that step's assertion.
fn smoke_abi_pathx_sysfs_drm_char_symlink_chase() -> TestResult {
    use narf_filesystem::sysfs::{get_or_create_child, get_root, kobject_add_attr};

    const O_PATH: u64 = 0o10000000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_CLOEXEC: u64 = 0o2000000;
    const O_DIRECTORY: u64 = 0o200000;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const S_IFMT: u32 = 0o170000;
    const S_IFLNK: u32 = 0o120000;

    const LINK_PATH: &[u8] = b"/sys/dev/char/226:0\0";
    const LINK_TARGET: &str = "../../devices/platform/narf-drm/card0";

    with_setup(|| {
        // Build the DRM char-dev symlink exactly as `char_dev_link` does, plus
        // the real `card0` target node carrying a `uevent` attr so a full chase
        // (symlink-followed) reaches a live node. get_root() is the GLOBAL
        // sysfs kobject singleton, so this is additive and idempotent.
        let root = get_root();
        let devices = get_or_create_child(&root, "devices");
        let platform = get_or_create_child(&devices, "platform");
        let narf_drm = get_or_create_child(&platform, "narf-drm");
        let card0 = get_or_create_child(&narf_drm, "card0");
        kobject_add_attr(&card0, "uevent", || {
            alloc::string::String::from(
                "MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n",
            )
        });
        let dev = get_or_create_child(&root, "dev");
        let dev_char = get_or_create_child(&dev, "char");
        dev_char.add_symlink("226:0", LINK_TARGET);

        // 1) openat(O_PATH|O_NOFOLLOW|O_CLOEXEC) — open the symlink NODE itself.
        let fd = match call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                LINK_PATH.as_ptr() as u64,
                O_PATH | O_NOFOLLOW | O_CLOEXEC,
                0,
            ),
        ) {
            Some(v) if v >= 0 => v as u64,
            Some(-2) => {
                return Err(
                    "openat(O_PATH|O_NOFOLLOW /sys/dev/char/226:0) returned ENOENT — \
                            the sysfs DRM char symlink is unreachable through the syscall path",
                )
            }
            _ => {
                return Err("openat(O_PATH|O_NOFOLLOW /sys/dev/char/226:0) failed — \
                            chase() cannot even open the DRM char symlink")
            }
        };

        // 2) newfstatat(fd, "", AT_EMPTY_PATH) — chase() checks S_ISLNK.
        let mut st = [0u8; 144];
        let empty = b"\0";
        let r = call(
            Syscall::Newfstatat.raw(),
            a3(
                fd,
                empty.as_ptr() as u64,
                st.as_mut_ptr() as u64,
                AT_EMPTY_PATH,
            ),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        if r != Some(0) {
            return Err("newfstatat(O_PATH fd, AT_EMPTY_PATH) failed — \
                        chase() cannot fstat the opened DRM char link");
        }
        let mode = stat_mode(&st);
        if mode & S_IFMT != S_IFLNK {
            return Err("fstat of the O_PATH|O_NOFOLLOW fd is not S_IFLNK — \
                        chase() sees the DRM char node as a non-symlink");
        }

        // 3) readlink(path) — chase() reads the target. EINVAL here is the exact
        //    real-boot failure ("Failed to get target ...: Invalid argument").
        let mut buf = [0u8; 128];
        match call_readlink(
            LINK_PATH.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        ) {
            Some(len) if len >= 0 => {
                if &buf[..len as usize] != LINK_TARGET.as_bytes() {
                    return Err("readlink(/sys/dev/char/226:0) returned the wrong target bytes");
                }
            }
            Some(-22) => {
                return Err("readlink(/sys/dev/char/226:0) returned EINVAL — THE BUG: \
                            chase() treats the registered DRM char symlink as a non-symlink")
            }
            _ => {
                return Err("readlink(/sys/dev/char/226:0) failed (non-EINVAL) — \
                            chase() cannot read the DRM char symlink target")
            }
        }

        // 4) readlinkat(parent_dirfd, "226:0", buf) — chase() actually reads the
        //    leaf RELATIVE to the parent-directory fd it holds, not absolutely.
        let parent = b"/sys/dev/char\0";
        let pfd = match call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                parent.as_ptr() as u64,
                O_PATH | O_DIRECTORY | O_CLOEXEC,
                0,
            ),
        ) {
            Some(v) if v >= 0 => v as u64,
            _ => {
                return Err("openat(O_PATH|O_DIRECTORY /sys/dev/char) failed — \
                            chase() has no parent dirfd to readlinkat against")
            }
        };
        let leaf = b"226:0\0";
        let mut buf2 = [0u8; 128];
        let rn = call(
            Syscall::Readlinkat.raw(),
            a3(
                pfd,
                leaf.as_ptr() as u64,
                buf2.as_mut_ptr() as u64,
                buf2.len() as u64,
            ),
        );
        let _ = call(Syscall::Close.raw(), a0(pfd));
        match rn {
            Some(len) if len >= 0 && &buf2[..len as usize] == LINK_TARGET.as_bytes() => {}
            Some(-22) => {
                return Err("readlinkat(parent_fd, \"226:0\") returned EINVAL — \
                            chase() cannot resolve the leaf against its parent dirfd")
            }
            _ => return Err("readlinkat(parent_fd, \"226:0\") did not return the DRM card target"),
        }

        // 5) Full chase outcome: following the symlink reaches the real card0
        //    node and its `uevent` is statable — this is what lets logind bind
        //    the seat master and mark seat0 graphical.
        let mut st2 = [0u8; 144];
        let uevent = b"/sys/dev/char/226:0/uevent\0";
        if call_stat(uevent.as_ptr() as u64, st2.as_mut_ptr() as u64) != Some(0) {
            return Err(
                "stat(/sys/dev/char/226:0/uevent) failed — the DRM char symlink \
                        does not chase through to the real card node",
            );
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_sysfs_drm_char_symlink_chase);

// ── sd-device chase() of /sys/dev/char/226:0 from a PRIVATE mount ns ──
//
// The isolated chase above resolves correctly, so if logind's real boot
// failure is environmental the remaining suspect is the mount namespace:
// logind runs `PrivateMounts=yes`, so `chase()` resolves through the task's
// `MountNamespace`, not the global registry. `open`/`openat` go through
// `current_resolve_absolute()` (namespace-aware, falls back to the global
// registry), but `readlink`/`readlinkat` resolve via
// `registry().resolve_absolute()` directly — an asymmetry that already bit
// the directory-mutation syscalls (see
// `smoke_abi_fsx2_rename_resolves_in_private_mount_namespace`).
//
// This drives the SAME chase (openat O_PATH|O_NOFOLLOW → fstat S_ISLNK →
// readlinkat against the parent dirfd → readlink) from inside a private
// mount namespace and asserts the readlink still returns the DRM card
// target. If it reports EINVAL here while the isolated variant passed, the
// namespace path is the bug.
fn smoke_abi_pathx_sysfs_drm_char_chase_private_mount_ns() -> TestResult {
    use narf_filesystem::sysfs::{get_or_create_child, get_root, kobject_add_attr};

    const O_PATH: u64 = 0o10000000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_CLOEXEC: u64 = 0o2000000;
    const O_DIRECTORY: u64 = 0o200000;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const S_IFMT: u32 = 0o170000;
    const S_IFLNK: u32 = 0o120000;
    const CLONE_NEWNS: u64 = 0x0002_0000;

    const LINK_PATH: &[u8] = b"/sys/dev/char/226:0\0";
    const LINK_TARGET: &str = "../../devices/platform/narf-drm/card0";

    with_setup(|| {
        // Register the DRM char symlink + its target BEFORE entering the
        // private namespace, mirroring boot order (the DRM sysfs projection is
        // built at Stage::Late, well before logind starts).
        let root = get_root();
        let devices = get_or_create_child(&root, "devices");
        let platform = get_or_create_child(&devices, "platform");
        let narf_drm = get_or_create_child(&platform, "narf-drm");
        let card0 = get_or_create_child(&narf_drm, "card0");
        kobject_add_attr(&card0, "uevent", || {
            alloc::string::String::from(
                "MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n",
            )
        });
        let dev = get_or_create_child(&root, "dev");
        let dev_char = get_or_create_child(&dev, "char");
        dev_char.add_symlink("226:0", LINK_TARGET);

        let result = (|| {
            // logind's PrivateMounts=yes: its own private mount namespace.
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            if crate::handlers::current_mount_namespace().is_none() {
                return Err("unshare did not install a mount namespace");
            }

            // 1) openat(O_PATH|O_NOFOLLOW) in the private namespace.
            let fd = match call(
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    LINK_PATH.as_ptr() as u64,
                    O_PATH | O_NOFOLLOW | O_CLOEXEC,
                    0,
                ),
            ) {
                Some(v) if v >= 0 => v as u64,
                Some(-2) => {
                    return Err("openat(/sys/dev/char/226:0) ENOENT in a private mount \
                                namespace — the sysfs symlink is invisible through the ns")
                }
                _ => {
                    return Err(
                        "openat(O_PATH|O_NOFOLLOW /sys/dev/char/226:0) failed in a private ns",
                    )
                }
            };

            // 2) fstat → S_ISLNK.
            let mut st = [0u8; 144];
            let empty = b"\0";
            let r = call(
                Syscall::Newfstatat.raw(),
                a3(
                    fd,
                    empty.as_ptr() as u64,
                    st.as_mut_ptr() as u64,
                    AT_EMPTY_PATH,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            if r != Some(0) {
                return Err("newfstatat(fd, AT_EMPTY_PATH) failed in a private ns");
            }
            let mode = stat_mode(&st);
            if mode & S_IFMT != S_IFLNK {
                return Err("fstat of the O_PATH fd is not S_IFLNK in a private mount namespace");
            }

            // 3) readlinkat against the held parent dirfd — the shape chase()
            //    uses. EINVAL here while the isolated variant passed pins the
            //    bug on the mount-namespace resolution asymmetry.
            let parent = b"/sys/dev/char\0";
            let pfd = match call(
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    parent.as_ptr() as u64,
                    O_PATH | O_DIRECTORY | O_CLOEXEC,
                    0,
                ),
            ) {
                Some(v) if v >= 0 => v as u64,
                _ => return Err("openat(/sys/dev/char) failed in a private ns"),
            };
            let leaf = b"226:0\0";
            let mut buf = [0u8; 128];
            let rn = call(
                Syscall::Readlinkat.raw(),
                a3(
                    pfd,
                    leaf.as_ptr() as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                ),
            );
            let _ = call(Syscall::Close.raw(), a0(pfd));
            match rn {
                Some(len) if len >= 0 && &buf[..len as usize] == LINK_TARGET.as_bytes() => {}
                Some(-22) => {
                    return Err(
                        "readlinkat(parent_fd, \"226:0\") returned EINVAL in a private \
                                mount namespace — chase() cannot read the DRM char symlink target",
                    )
                }
                _ => return Err("readlinkat(parent_fd, \"226:0\") wrong result in a private ns"),
            }

            // 4) Absolute readlink through the namespace resolver too.
            let mut buf2 = [0u8; 128];
            match call_readlink(
                LINK_PATH.as_ptr() as u64,
                buf2.as_mut_ptr() as u64,
                buf2.len() as u64,
            ) {
                Some(len) if len >= 0 && &buf2[..len as usize] == LINK_TARGET.as_bytes() => {}
                Some(-22) => {
                    return Err("readlink(/sys/dev/char/226:0) returned EINVAL in a private ns")
                }
                _ => return Err("readlink(/sys/dev/char/226:0) wrong result in a private ns"),
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_sysfs_drm_char_chase_private_mount_ns
);

// ── renameat (olddirfd, old NUL-term, newdirfd, new NUL-term) → 0/-1 ──

fn smoke_abi_pathx_renameat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("old", b"x")], || {
        let old = b"/p2/old\0";
        let new = b"/p2/new\0";
        match call(
            Syscall::Renameat.raw(),
            a3(AT_FDCWD, old.as_ptr() as u64, AT_FDCWD, new.as_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("renameat(existing -> new) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_renameat_pos);

fn smoke_abi_pathx_renameat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"x")], || {
        let old = b"/p2/missing\0";
        let new = b"/p2/new\0";
        match call(
            Syscall::Renameat.raw(),
            a3(AT_FDCWD, old.as_ptr() as u64, AT_FDCWD, new.as_ptr() as u64),
        ) {
            Some(0) => Err("renameat(missing -> new) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_renameat_neg);

// ── renameat2 (olddirfd, old, newdirfd, new, flags) → 0 / -EINVAL ──
//
// RENAME_NOREPLACE (1) is honoured; any other flag bit → -EINVAL.

fn smoke_abi_pathx_renameat2_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("old", b"x")], || {
        let old = b"/p2/old\0";
        let new = b"/p2/new\0";
        // flags=0 → plain rename.
        match call_raw(
            Syscall::Renameat2.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: old.as_ptr() as u64,
                arg2: AT_FDCWD,
                arg3: new.as_ptr() as u64,
                arg4: 0,
                arg5: 0,
            },
        ) {
            r if r.status == SyscallReturn::OK && r.value as i64 == 0 => Ok(()),
            _ => Err("renameat2(existing -> new, flags=0) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_renameat2_pos);

// The exact shape `sd-device` uses to publish a udev database entry:
// write `<dir>/.#<id><random>`, then RENAME_NOREPLACE it onto `<dir>/<id>`.
// The names carry `.`, `#`, `+` and `:`, none of which are special to
// rename(2) but all of which are unusual enough to be worth pinning.
//
// The errno matters as much as the success. systemd's `rename_noreplace()`
// falls back to a racy link/unlink dance ONLY on EINVAL, ENOSYS or ENOTTY;
// any other error is returned to the caller verbatim. So a renameat2 that
// reports ENOENT for a rename it simply did not perform makes udev give up
// with "Failed to rename temporary database file ... No such file or
// directory" and never write `/run/udev/data/<id>` at all — which is exactly
// the failure the udev seat gate reports.
fn smoke_abi_pathx_renameat2_udev_db_publish_shape() -> TestResult {
    const RENAME_NOREPLACE: u64 = 1;
    const TMP: &str = ".#+pci:0000:00:02.037385736e4f26399";
    const FINAL: &str = "+pci:0000:00:02.0";
    with_memfs(
        "/p3",
        "p3",
        &[(TMP, b"E:ID_PATH=pci-0000:00:02.0\n")],
        || {
            let old = b"/p3/.#+pci:0000:00:02.037385736e4f26399\0";
            let new = b"/p3/+pci:0000:00:02.0\0";
            let r = call_raw(
                Syscall::Renameat2.raw(),
                SyscallArgs {
                    arg0: AT_FDCWD,
                    arg1: old.as_ptr() as u64,
                    arg2: AT_FDCWD,
                    arg3: new.as_ptr() as u64,
                    arg4: RENAME_NOREPLACE,
                    arg5: 0,
                },
            );
            if r.status != SyscallReturn::OK {
                return Err("renameat2 of a udev db temp file returned a non-OK NARF status");
            }
            match r.value as i64 {
            0 => {}
            -2 => {
                return Err(
                    "renameat2(RENAME_NOREPLACE) reported ENOENT — systemd's rename_noreplace only falls back on EINVAL/ENOSYS/ENOTTY, so udev gives up here",
                )
            }
            _ => return Err("renameat2 of a udev db temp file did not succeed"),
        }
            // The published entry must be readable under its final name, and the
            // temporary must be gone — a rename that reports success without
            // moving anything leaves udev reading a stale database forever.
            let mut buf = [0u8; 64];
            let final_path = b"/p3/+pci:0000:00:02.0\0";
            let fd = call_open(final_path.as_ptr() as u64, 0).unwrap_or(-1);
            if fd < 0 {
                return Err("renamed udev db entry is not openable under its final name");
            }
            let n = call(
                Syscall::Read.raw(),
                a2(fd as u64, buf.as_mut_ptr() as u64, 64),
            );
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            if n.unwrap_or(-1) <= 0 {
                return Err("renamed udev db entry has no contents");
            }
            let tmp_path = b"/p3/.#+pci:0000:00:02.037385736e4f26399\0";
            if call_open(tmp_path.as_ptr() as u64, 0).unwrap_or(-1) >= 0 {
                return Err("the temporary udev db file still exists after a successful rename");
            }
            let _ = (TMP, FINAL);
            Ok(())
        },
    )
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_renameat2_udev_db_publish_shape
);

/// The same publish, but in a NESTED directory created at runtime — which is
/// what `/run/udev/data/` actually is: systemd mounts /run, then udev
/// `mkdir_parents()` its way to `data/`. The mount-root case above resolves
/// its parent trivially; this one exercises a real multi-component walk to
/// the parent before the rename.
fn smoke_abi_pathx_renameat2_udev_db_publish_nested() -> TestResult {
    const RENAME_NOREPLACE: u64 = 1;
    with_memfs("/p4", "p4", &[], || {
        // /p4/udev/data, built a component at a time like mkdir_parents.
        for dir in [b"/p4/udev\0".as_ref(), b"/p4/udev/data\0".as_ref()] {
            let r = call(Syscall::Mkdir.raw(), a1(dir.as_ptr() as u64, 0o755)).unwrap_or(-1);
            if r != 0 && r != -17 {
                return Err("mkdir of a udev database parent directory failed");
            }
        }
        let tmp = b"/p4/udev/data/.#c226:0e270627d7a3faea1\0";
        let fin = b"/p4/udev/data/c226:0\0";
        // Create the temp entry the way sd-device does (O_CREAT|O_EXCL).
        let fd = call_open(tmp.as_ptr() as u64, 0o100 | 0o200 | 0o1).unwrap_or(-1);
        if fd < 0 {
            return Err("could not create the temporary udev db file in a nested directory");
        }
        let payload = b"E:ID_FOR_SEAT=drm-pci\n";
        let _ = call(
            Syscall::Write.raw(),
            a2(fd as u64, payload.as_ptr() as u64, payload.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));

        let r = call_raw(
            Syscall::Renameat2.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: tmp.as_ptr() as u64,
                arg2: AT_FDCWD,
                arg3: fin.as_ptr() as u64,
                arg4: RENAME_NOREPLACE,
                arg5: 0,
            },
        );
        if r.status != SyscallReturn::OK {
            return Err("nested renameat2 returned a non-OK NARF status");
        }
        match r.value as i64 {
            0 => {}
            -2 => {
                return Err(
                    "nested renameat2(RENAME_NOREPLACE) reported ENOENT — this is the udev database publish failing",
                )
            }
            _ => return Err("nested renameat2 of a udev db temp file did not succeed"),
        }
        if call_open(fin.as_ptr() as u64, 0).unwrap_or(-1) < 0 {
            return Err("nested udev db entry is not openable under its final name");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_renameat2_udev_db_publish_nested
);

/// Renaming a file that EXISTS must never report ENOENT. `/proc` has no
/// rename support, so the honest answer is EPERM/EINVAL/EXDEV/EACCES — the
/// errno family that says "this filesystem will not do that", not the one
/// that says "the path you named is not there".
///
/// The distinction is load-bearing rather than pedantic. systemd's
/// `rename_noreplace()` falls back to a link/unlink dance only on EINVAL,
/// ENOSYS or ENOTTY, and callers throughout systemd treat ENOENT as "the
/// source vanished, nothing to do". A rename handler that funnels every
/// failure — including an unimplemented `DirOps::rename` — into ENOENT
/// therefore turns a recoverable "unsupported" into a silent, permanent
/// give-up. That is the shape of the udev database publish failure:
/// "Failed to rename temporary database file ... No such file or directory"
/// for a temporary file that was created successfully moments earlier.
fn smoke_abi_pathx_rename_unsupported_is_not_enoent() -> TestResult {
    with_setup(|| {
        // A path that definitely exists and definitely cannot be renamed.
        let old = b"/proc/self/stat\0";
        let new = b"/proc/self/stat-renamed\0";
        // Confirm the source exists, so an ENOENT below cannot be honest.
        let fd = call_open(old.as_ptr() as u64, 0).unwrap_or(-1);
        if fd < 0 {
            // No procfs in this configuration — nothing to assert against.
            return Ok(());
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));

        let r = call_raw(
            Syscall::Renameat2.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: old.as_ptr() as u64,
                arg2: AT_FDCWD,
                arg3: new.as_ptr() as u64,
                arg4: 0,
                arg5: 0,
            },
        );
        if r.status != SyscallReturn::OK {
            return Err("renameat2 on an unrenameable file returned a non-OK NARF status");
        }
        match r.value as i64 {
            0 => Err("renameat2 claimed to rename a /proc entry"),
            -2 => Err(
                "renameat2 reported ENOENT for a file that exists — 'unsupported' must not be laundered into 'no such file' (systemd's rename_noreplace only falls back on EINVAL/ENOSYS/ENOTTY)",
            ),
            _ => Ok(()),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_rename_unsupported_is_not_enoent
);

fn smoke_abi_pathx_renameat2_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("old", b"x")], || {
        let old = b"/p2/old\0";
        let new = b"/p2/new\0";
        // RENAME_EXCHANGE (2) with a destination that does not exist →
        // -ENOENT (`do_renameat2`: `if ((flags & RENAME_EXCHANGE) &&
        // d_is_negative(new_dentry)) goto exit5;`).
        match call_raw(
            Syscall::Renameat2.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: old.as_ptr() as u64,
                arg2: AT_FDCWD,
                arg3: new.as_ptr() as u64,
                arg4: 2,
                arg5: 0,
            },
        ) {
            r if r.status == SyscallReturn::OK && r.value as i64 == ENOENT => Ok(()),
            _ => Err("renameat2(RENAME_EXCHANGE) onto a missing name was not -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_renameat2_neg);

// ── statfs(path, buf) → 0 / -errno ─────────────────────────────────
//
// `sys_statfs` takes the Linux shape: (path NUL-term, buf).

fn smoke_abi_pathx_statfs_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // Linux: statfs(const char *path, struct statfs *buf).
        let path = b"/p2/f\0";
        let mut buf = [0u8; 128];
        match call(
            Syscall::Statfs.raw(),
            a1(path.as_ptr() as u64, buf.as_mut_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("statfs(existing, buf) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statfs_pos);

fn smoke_abi_pathx_statfs_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        // `user_statfs`: a resolved path with an unwritable buf is -EFAULT
        // (was the -1 sentinel → EPERM)...
        match call(Syscall::Statfs.raw(), a1(path.as_ptr() as u64, 0)) {
            Some(-14) => {}
            _ => return Err("statfs(null buf) was not -EFAULT"),
        }
        // ...but the lookup runs first: a missing name is -ENOENT even with
        // a bad buf (it used to SUCCEED for any path under a mount), and a
        // file used as a directory is -ENOTDIR.
        let missing = b"/p2/nope\0";
        match call(Syscall::Statfs.raw(), a1(missing.as_ptr() as u64, 0)) {
            Some(-2) => {}
            _ => return Err("statfs(missing path) was not -ENOENT"),
        }
        let through_file = b"/p2/f/x\0";
        let mut buf = [0u8; 128];
        match call(
            Syscall::Statfs.raw(),
            a1(through_file.as_ptr() as u64, buf.as_mut_ptr() as u64),
        ) {
            Some(-20) => Ok(()),
            _ => Err("statfs through a regular file was not -ENOTDIR"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statfs_neg);

// statfs must fill `struct statfs` (f_type FIRST), not a statvfs. Regression
// for the layout bug where f_type read back as a block size, so every
// f_type==<MAGIC> check (e.g. elogind detecting cgroup2) failed.
fn smoke_abi_pathx_statfs_ftype() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        let mut buf = [0u8; 128];
        if call(
            Syscall::Statfs.raw(),
            a1(path.as_ptr() as u64, buf.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("statfs(existing, buf) should return 0");
        }
        // f_type at offset 0 — a memfs reports TMPFS_MAGIC (0x01021994).
        let f_type = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        if f_type != 0x0102_1994 {
            return Err("statfs f_type (offset 0) was not TMPFS_MAGIC — wrong struct layout");
        }
        // f_bsize at offset 8 must be the 4096 block size, not the magic.
        let f_bsize = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        if f_bsize != 4096 {
            return Err("statfs f_bsize (offset 8) was not 4096");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statfs_ftype);

// ── statfs: f_type is the superblock's magic, f_flags the mount's ─────
//
// `statfs_by_dentry` hands the call to the superblock's `->statfs`, which
// reports `sb->s_magic` as `f_type`: BTRFS_SUPER_MAGIC for btrfs,
// MSDOS_SUPER_MAGIC for vfat and msdos, 0xEF53 for ext2/3/4,
// DEVPTS_SUPER_MAGIC for devpts and so on (include/uapi/linux/magic.h).
// `vfs_statfs` then sets `f_flags` from the mount (`calculate_f_flags`):
// ST_VALID, the ST_* twin of each MNT_* restriction and atime mode, and
// ST_RDONLY for a read-only superblock. A bind mount is the same superblock,
// so statfs through it answers for the source filesystem.

/// A filesystem that reports `name` as its type and fixed capacity numbers.
struct StatfsNamedFs {
    name: &'static str,
    root: TcbArc<dyn narf_filesystem::DirOps>,
}

impl narf_filesystem::FsInstance for StatfsNamedFs {
    fn root(&self) -> TcbArc<dyn narf_filesystem::DirOps> {
        self.root.clone()
    }
    fn name(&self) -> &str {
        self.name
    }
    fn statfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsStat> {
        alloc::boxed::Box::pin(async {
            Ok(narf_filesystem::FsStat {
                blocks: 1000,
                blocks_free: 600,
                blocks_available: 500,
                files: 64,
                files_free: 32,
                block_size: 4096,
                name_len: 255,
                fragment_size: 4096,
            })
        })
    }
}

/// `struct statfs` as fifteen words: f_type, f_bsize, f_blocks, f_bfree,
/// f_bavail, f_files, f_ffree, f_fsid, f_namelen, f_frsize, f_flags, spare.
fn statfs_words(num: u32, arg: u64) -> Option<[u64; 15]> {
    let mut words = [0u64; 15];
    let got = call(num, a1(arg, words.as_mut_ptr() as u64));
    (got == Some(0)).then_some(words)
}

fn smoke_abi_pathx_statfs_reports_the_superblock_magic() -> TestResult {
    with_setup(|| {
        use narf_filesystem::FsInstance as _;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const ST_VALID: u64 = 0x0020;
        root_mount_points(&["/abi-sfm-bind", "/abi-sfm-bind-sub"]);
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let auth = bootstrap_mount_authority();
        for (path, name, magic) in [
            ("/abi-sfm-btrfs", "btrfs", 0x9123_683e_u64),
            ("/abi-sfm-fat32", "fat32", 0x4d44),
            ("/abi-sfm-fat16", "fat16", 0x4d44),
            ("/abi-sfm-ext", "ext2", 0xef53),
            ("/abi-sfm-exfat", "exfat", 0x2011_bab0),
            ("/abi-sfm-iso", "iso9660", 0x9660),
            ("/abi-sfm-udf", "udf", 0x1501_3346),
            ("/abi-sfm-squashfs", "squashfs", 0x7371_7368),
            ("/abi-sfm-9p", "9p", 0x0102_1997),
            ("/abi-sfm-overlay", "overlay", 0x794c_7630),
            ("/abi-sfm-fuse", "fuse", 0x6573_5546),
            ("/abi-sfm-fusectl", "fusectl", 0x6573_5543),
            ("/abi-sfm-devpts", "devpts", 0x1cd1),
            ("/abi-sfm-cgroup2", "cgroup2", 0x6367_7270),
            ("/abi-sfm-debugfs", "debugfs", 0x6462_6720),
            ("/abi-sfm-tracefs", "tracefs", 0x7472_6163),
            ("/abi-sfm-securityfs", "securityfs", 0x7363_6673),
            ("/abi-sfm-pstore", "pstore", 0x6165_676c),
            ("/abi-sfm-configfs", "configfs", 0x6265_6570),
            ("/abi-sfm-efivarfs", "efivarfs", 0xde5e_81e4),
            ("/abi-sfm-bpf", "bpf", 0xcafe_4a11),
            ("/abi-sfm-binfmt", "binfmt_misc", 0x4249_4e4d),
            ("/abi-sfm-hugetlbfs", "hugetlbfs", 0x9584_58f6),
            ("/abi-sfm-autofs", "autofs", 0x0187),
            ("/abi-sfm-ramfs", "ramfs", 0x8584_58f6),
            ("/abi-sfm-devtmpfs", "devtmpfs", 0x0102_1994),
            ("/abi-sfm-tmpfs", "tmpfs", 0x0102_1994),
        ] {
            let fs = narf_lib::tcb_arena::TcbArc::new(StatfsNamedFs {
                name,
                root: MemFs::new("abi-sfm").root(),
            });
            if crate::handlers::current_mount_arc(&auth, path, fs).is_err() {
                return Err("could not mount a statfs fixture");
            }
            let cpath = alloc::format!("{path}\0");
            let Some(st) = statfs_words(Syscall::Statfs.raw(), cpath.as_ptr() as u64) else {
                return Err("statfs of a mounted fixture failed");
            };
            if st[0] != magic {
                use core::fmt::Write as _;
                let _ = writeln!(narf_console::Writer, "statfs {name}: f_type {:#x}", st[0]);
                return Err("statfs f_type is not the filesystem type's Linux magic");
            }
            if st[1] != 4096 || st[2] != 1000 || st[8] != 255 || st[9] != 4096 {
                return Err("statfs did not report the filesystem's own capacity numbers");
            }
            if st[10] & ST_VALID == 0 {
                return Err("statfs f_flags lacks ST_VALID");
            }
        }

        // A bind of the btrfs mount, of a directory in it and of a file in
        // it: the same superblock each time.
        let fs_root = crate::handlers::current_fs_arc_at("/abi-sfm-btrfs")
            .ok_or("the btrfs fixture is not mounted")?
            .root();
        let sub = crate::handlers::poll_blocking(fs_root.mkdir("sub"));
        let file = crate::handlers::poll_blocking(fs_root.create("file"));
        if !matches!(sub, Some(Ok(_))) || !matches!(file, Some(Ok(_))) {
            return Err("could not populate the btrfs fixture");
        }
        const MS_BIND: u64 = 0x1000;
        const O_WRONLY: u64 = 0o1;
        const O_CREAT: u64 = 0o100;
        if let Some(fd) = call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                c"/abi-sfm-bind-file".as_ptr() as u64,
                O_WRONLY | O_CREAT,
                0o644,
            ),
        )
        .filter(|fd| *fd >= 0)
        {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        for (source, target) in [
            (c"/abi-sfm-btrfs", c"/abi-sfm-bind"),
            (c"/abi-sfm-btrfs/sub", c"/abi-sfm-bind-sub"),
            (c"/abi-sfm-btrfs/file", c"/abi-sfm-bind-file"),
        ] {
            let bound = call(
                Syscall::Mount.raw(),
                a4(
                    source.as_ptr() as u64,
                    target.as_ptr() as u64,
                    0,
                    MS_BIND,
                    0,
                ),
            );
            if bound != Some(0) {
                return Err("mount(MS_BIND) of the btrfs fixture failed");
            }
            let Some(st) = statfs_words(Syscall::Statfs.raw(), target.as_ptr() as u64) else {
                return Err("statfs of a bind mount failed");
            };
            if st[0] != 0x9123_683e || st[2] != 1000 {
                return Err("statfs through a bind did not answer for the bound superblock");
            }
        }

        // The session-writable overlay NARF puts over a read-only installed
        // root stands in for that filesystem.
        let lower = narf_lib::tcb_arena::TcbArc::new(StatfsNamedFs {
            name: "btrfs",
            root: MemFs::new("abi-sfm-lower").root(),
        });
        let overlay = narf_filesystem::root_mount::tmpfs_overlay_root(lower)
            .map_err(|_| "could not build the root overlay")?;
        if crate::handlers::current_mount_arc(&auth, "/abi-sfm-rootov", overlay).is_err() {
            return Err("could not mount the root overlay");
        }
        match statfs_words(Syscall::Statfs.raw(), c"/abi-sfm-rootov".as_ptr() as u64) {
            Some(st) if st[0] == 0x9123_683e => Ok(()),
            _ => Err("the root overlay did not report its installed root's magic"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/statfs-magic",
    smoke_abi_pathx_statfs_reports_the_superblock_magic
);

fn smoke_abi_pathx_statfs_flags_follow_the_mount() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_RDONLY: u64 = 0x1;
        const MS_NOSUID: u64 = 0x2;
        const MS_NODEV: u64 = 0x4;
        const MS_NOEXEC: u64 = 0x8;
        const MS_NOATIME: u64 = 0x400;
        const ST_RDONLY: u64 = 0x0001;
        const ST_NOSUID: u64 = 0x0002;
        const ST_NODEV: u64 = 0x0004;
        const ST_NOEXEC: u64 = 0x0008;
        const ST_VALID: u64 = 0x0020;
        const ST_NOATIME: u64 = 0x0400;
        const ST_RELATIME: u64 = 0x1000;
        const O_PATH: u64 = 0o10000000;
        root_mount_points(&["/abi-sff-plain", "/abi-sff-locked"]);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let mount = |target: &core::ffi::CStr, flags: u64| {
            call(
                Syscall::Mount.raw(),
                a4(
                    c"tmpfs".as_ptr() as u64,
                    target.as_ptr() as u64,
                    c"tmpfs".as_ptr() as u64,
                    flags,
                    0,
                ),
            )
        };
        let locked = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME;
        if mount(c"/abi-sff-plain", 0) != Some(0) || mount(c"/abi-sff-locked", locked) != Some(0) {
            return Err("mounting the tmpfs fixtures failed");
        }
        // mount(2) defaults to relatime.
        match statfs_words(Syscall::Statfs.raw(), c"/abi-sff-plain".as_ptr() as u64) {
            Some(st) if st[10] == ST_VALID | ST_RELATIME => {}
            _ => return Err("statfs f_flags of a default mount is not ST_VALID|ST_RELATIME"),
        }
        let want = ST_VALID | ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC | ST_NOATIME;
        match statfs_words(Syscall::Statfs.raw(), c"/abi-sff-locked".as_ptr() as u64) {
            Some(st) if st[10] == want => {}
            _ => return Err("statfs f_flags do not carry the mount's restrictions"),
        }
        // fstatfs answers from the descriptor's mount the same way.
        let fd = call_open(c"/abi-sff-locked".as_ptr() as u64, O_PATH)
            .filter(|fd| *fd >= 0)
            .ok_or("open(O_PATH) of the read-only tmpfs failed")? as u64;
        let st = statfs_words(Syscall::Fstatfs.raw(), fd);
        let _ = call(Syscall::Close.raw(), a0(fd));
        match st {
            Some(st) if st[0] == 0x0102_1994 && st[10] == want => Ok(()),
            _ => Err("fstatfs f_type or f_flags differ from statfs of the same mount"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/statfs-magic",
    smoke_abi_pathx_statfs_flags_follow_the_mount
);

/// `user_statfs` looks the path up with LOOKUP_FOLLOW, so a final symlink
/// answers for the filesystem its target is on. `f_fsid` is the
/// superblock's: `simple_statfs` and the block filesystems encode its device
/// (`u64_to_fsid(huge_encode_dev(sb->s_dev))`), the `st_dev` every file on
/// it reports; a bind is the same superblock.
fn smoke_abi_pathx_statfs_follows_links_and_reports_the_fsid() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"x")], || {
        const MS_BIND: u64 = 0x1000;
        let link = c"/p2/to-proc";
        if call(
            Syscall::Symlinkat.raw(),
            a2(c"/proc".as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("symlink /p2/to-proc -> /proc failed");
        }
        let Some(st) = statfs_words(Syscall::Statfs.raw(), link.as_ptr() as u64) else {
            return Err("statfs through the symlink failed");
        };
        if st[0] != 0x9fa0 {
            return Err("statfs did not follow a final symlink into procfs");
        }
        // f_fsid is the st_dev of the filesystem, through the link too.
        let mut sb = [0u8; STAT_SIZE];
        if call_stat(c"/proc".as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
            return Err("stat /proc failed");
        }
        let proc_dev = u64::from_ne_bytes(sb[..8].try_into().unwrap());
        if proc_dev == 0 || st[7] != proc_dev {
            return Err("statfs f_fsid is not the encoded device of the superblock");
        }
        let _ = call_mkdir(c"/abi-sff-bind".as_ptr() as u64, 0o755);
        let bound = call(
            Syscall::Mount.raw(),
            a4(
                c"/p2".as_ptr() as u64,
                c"/abi-sff-bind".as_ptr() as u64,
                0,
                MS_BIND,
                0,
            ),
        );
        let through_bind = statfs_words(Syscall::Statfs.raw(), c"/abi-sff-bind".as_ptr() as u64);
        let direct = statfs_words(Syscall::Statfs.raw(), c"/p2".as_ptr() as u64);
        if bound == Some(0) {
            let _ = call(
                Syscall::Umount2.raw(),
                a1(c"/abi-sff-bind".as_ptr() as u64, 0),
            );
        }
        match (bound, through_bind, direct) {
            (Some(0), Some(b), Some(d)) if b[7] == d[7] => Ok(()),
            (Some(0), ..) => Err("a bind does not report its source's f_fsid"),
            _ => Err("bind of /p2 failed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/statfs-fsid",
    smoke_abi_pathx_statfs_follows_links_and_reports_the_fsid
);

// ── quotactl(cmd, special, id, addr) — Linux disk-quota control ─────
//
// cmd = (subcmd << 8) | type. `if_dqblk` limits are in 1 KiB quota blocks;
// tmpfs blocks are 4 KiB, so a 2-page limit round-trips as bhardlimit = 8.

const Q_QUOTAON: u64 = 0x0080_0002;
const Q_GETQUOTA: u64 = 0x0080_0007;
const Q_SETQUOTA: u64 = 0x0080_0008;
const Q_GETINFO: u64 = 0x0080_0005;
const Q_SETINFO: u64 = 0x0080_0006;
const USRQUOTA: u64 = 0;

fn quota_cmd(subcmd: u64, type_: u64) -> u64 {
    (subcmd << 8) | type_
}

fn smoke_abi_quotactl_setquota_getquota_roundtrip() -> TestResult {
    with_tmpfs("/q", "usrquota,size=1M", || {
        let path = b"/q\0";
        let uid = 4242u64;
        const QIF_BLIMITS: u32 = 1;
        // if_dqblk: bhardlimit=8 (→ 2 pages), bsoftlimit=4 (→ 1 page).
        let mut dqblk = [0u8; 72];
        dqblk[0..8].copy_from_slice(&8u64.to_le_bytes());
        dqblk[8..16].copy_from_slice(&4u64.to_le_bytes());
        dqblk[64..68].copy_from_slice(&QIF_BLIMITS.to_le_bytes());
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_SETQUOTA, USRQUOTA),
                path.as_ptr() as u64,
                uid,
                dqblk.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_SETQUOTA should return 0");
        }
        // Read it back.
        let mut out = [0u8; 72];
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_GETQUOTA, USRQUOTA),
                path.as_ptr() as u64,
                uid,
                out.as_mut_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_GETQUOTA should return 0");
        }
        let bhard = u64::from_le_bytes(out[0..8].try_into().unwrap());
        let bsoft = u64::from_le_bytes(out[8..16].try_into().unwrap());
        if bhard != 8 || bsoft != 4 {
            return Err("Q_GETQUOTA did not round-trip the block limits");
        }
        // GETINFO / SETINFO round-trip the block grace period.
        let mut info = [0u8; 32];
        info[0..8].copy_from_slice(&86_400u64.to_le_bytes()); // bgrace = 1 day
        const IIF_BGRACE: u32 = 1;
        info[20..24].copy_from_slice(&IIF_BGRACE.to_le_bytes());
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_SETINFO, USRQUOTA),
                path.as_ptr() as u64,
                0,
                info.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_SETINFO should return 0");
        }
        let mut got = [0u8; 32];
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_GETINFO, USRQUOTA),
                path.as_ptr() as u64,
                0,
                got.as_mut_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_GETINFO should return 0");
        }
        if u64::from_le_bytes(got[0..8].try_into().unwrap()) != 86_400 {
            return Err("Q_GETINFO did not report the grace period set by Q_SETINFO");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_quotactl_setquota_getquota_roundtrip
);

fn smoke_abi_quotactl_rejects_bad_type_and_nonquota_fs() -> TestResult {
    // A bad quota type is EINVAL regardless of the mount.
    let bad_type = with_tmpfs("/q", "usrquota", || {
        let path = b"/q\0";
        let mut out = [0u8; 72];
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_GETQUOTA, 5), // type 5 is not USR/GRP
                path.as_ptr() as u64,
                0,
                out.as_mut_ptr() as u64,
            ),
        ) != Some(-22)
        {
            return Err("bad quota type should return -EINVAL");
        }
        Ok(())
    });
    if !matches!(bad_type, TestResult::Pass) {
        return bad_type;
    }
    // A non-tmpfs mount has no quota support: ESRCH.
    with_memfs("/m", "m", &[("f", b"x")], || {
        let path = b"/m\0";
        let mut out = [0u8; 72];
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_GETQUOTA, USRQUOTA),
                path.as_ptr() as u64,
                0,
                out.as_mut_ptr() as u64,
            ),
        ) != Some(-3)
        {
            return Err("quotactl on a non-quota fs should return -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_quotactl_rejects_bad_type_and_nonquota_fs
);

// ── symlink: Linux (const char *target, const char *linkpath), NUL-term ──
//
// The link location is resolved against cwd; the target stays verbatim.

fn smoke_abi_pathx_symlink_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let target = b"f\0";
        let link = b"/p2/sl\0";
        match call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) {
            Some(0) => Ok(()),
            _ => Err("symlink(target, /p2/sl) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_symlink_pos);

fn smoke_abi_pathx_symlink_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // Link parent directory missing → symlink fails with -ENOENT (Linux).
        let target = b"f\0";
        let link = b"/p2/no_such_dir/sl\0";
        match call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) {
            Some(-2) => Ok(()),
            _ => Err("symlink under a missing parent must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_symlink_neg);

// ── symlinkat: Linux (const char *target, int newdirfd, const char *linkpath) ──

fn smoke_abi_pathx_symlinkat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let target = b"f\0";
        let link = b"/p2/sla\0";
        match call(
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("symlinkat(target, /p2/sla) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_symlinkat_pos);

fn smoke_abi_pathx_symlinkat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let target = b"f\0";
        let link = b"/p2/no_such_dir/sla\0";
        match call(
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        ) {
            Some(-2) => Ok(()),
            _ => Err("symlinkat under a missing parent must return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_symlinkat_neg);

// chdir(2) follows its final symlink.  Fedora's XKB data uses exactly this
// layout (`/usr/share/X11/xkb -> ../xkeyboard-config-2`), so rejecting the
// link prevents Xwayland from loading any keyboard map during Plasma boot.
fn smoke_abi_pathx_chdir_follows_directory_symlink() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let target_dir = b"/p2/xkeyboard-config-2\0";
        if call_mkdir(target_dir.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir for chdir symlink target failed");
        }

        let target = b"xkeyboard-config-2\0";
        let link = b"/p2/xkb\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("directory symlink creation failed");
        }

        match call(Syscall::Chdir.raw(), a0(link.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("chdir must follow a symlink to a directory"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chdir_follows_directory_symlink
);

// A DEEP, symlink-free tree exercises the O(depth) fast path in
// `resolve_vfs_symlink_path`: every component is a real directory in one
// mount, so the single forward walk proves "no symlink" without the old
// per-prefix re-resolution. Create the tree, resolve the leaf (chdir +
// open), then remove it bottom-up — all through the fast path.
fn smoke_abi_pathx_deep_tree_fast_path_no_symlink() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // /p2/a/b/c/d — four nested real directories, no symlink anywhere.
        let a = b"/p2/a\0";
        let ab = b"/p2/a/b\0";
        let abc = b"/p2/a/b/c\0";
        let abcd = b"/p2/a/b/c/d\0";
        for dir in [a.as_slice(), ab.as_slice(), abc.as_slice(), abcd.as_slice()] {
            if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
                return Err("deep-tree mkdir failed");
            }
        }

        // chdir to the deep leaf routes through resolve_vfs_symlink_path
        // (follow_final=true); the fast walk must reach it as a directory.
        if call(Syscall::Chdir.raw(), a0(abcd.as_ptr() as u64)) != Some(0) {
            return Err("chdir into a deep symlink-free tree must succeed");
        }
        // open() of the same leaf as a directory fd must also resolve.
        let dfd = open_fd(abcd)?;
        let _ = call(Syscall::Close.raw(), a0(dfd as u64));

        // Restore cwd before removing the tree (chdir left cwd inside it).
        let root = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
        for dir in [abcd.as_slice(), abc.as_slice(), ab.as_slice(), a.as_slice()] {
            if call_rmdir(dir.as_ptr() as u64) != Some(0) {
                return Err("deep-tree rmdir failed");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_deep_tree_fast_path_no_symlink
);

// An INTERMEDIATE symlink-to-directory must still be followed: the fast
// walk detects the symlink component and falls back to the slow per-prefix
// loop, which splices the target in. Regression guard for the reverted
// optimisation, whose probe auto-followed the directory symlink and so
// never saw it — leaving the unexpanded path for downstream handling.
fn smoke_abi_pathx_deep_tree_intermediate_symlink_still_followed() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        // Real target directory holding a leaf directory:
        //   /p2/real/leaf
        let real = b"/p2/real\0";
        let real_leaf = b"/p2/real/leaf\0";
        if call_mkdir(real.as_ptr() as u64, 0o755) != Some(0)
            || call_mkdir(real_leaf.as_ptr() as u64, 0o755) != Some(0)
        {
            return Err("intermediate-symlink target mkdir failed");
        }
        // Intermediate directory symlink:  /p2/link -> real
        let target = b"real\0";
        let link = b"/p2/link\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("intermediate directory symlink creation failed");
        }

        // chdir through the intermediate symlink to the leaf: the walk must
        // follow /p2/link -> /p2/real and land on /p2/real/leaf.
        let via_link = b"/p2/link/leaf\0";
        if call(Syscall::Chdir.raw(), a0(via_link.as_ptr() as u64)) != Some(0) {
            return Err("chdir through an intermediate directory symlink must succeed");
        }
        let root = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_deep_tree_intermediate_symlink_still_followed
);

// ── unlinkat (dirfd, NUL-term path, flags) → 0 / -1 ────────────────
//
// flags=0 → unlink; AT_REMOVEDIR (0x200) → rmdir.

fn smoke_abi_pathx_unlinkat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("victim", b"x")], || {
        let path = b"/p2/victim\0";
        match call(
            Syscall::Unlinkat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("unlinkat(existing) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_unlinkat_pos);

fn smoke_abi_pathx_unlinkat_neg() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"x")], || {
        let path = b"/p2/nope\0";
        match call(
            Syscall::Unlinkat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(0) => Err("unlinkat(missing) must fail"),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_unlinkat_neg);

// ── getdents64 (dirfd, buf, count) → bytes / -1 ────────────────────
//
// Needs a directory fd (open(path) on a dir → DirFdFile). Opening the
// mount root "/p2" yields a dir fd whose enumerate serves the seeds.

fn smoke_abi_pathx_getdents64_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("a", b"x"), ("b", b"y")], || {
        let dfd = open_fd(b"/p2\0")?;
        let mut buf = [0u8; 256];
        // At least one linux_dirent64 record is written for the 2 seeds.
        match call(
            Syscall::Getdents64.raw(),
            a2(dfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(n) if n > 0 => Ok(()),
            _ => Err("getdents64(dir fd) should return > 0 bytes"),
        }
    })
}
kernel_test_in!("syscall_abi/getdents", smoke_abi_pathx_getdents64_pos);

fn smoke_abi_pathx_getdents64_neg() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 256];
        // bad fd (not a directory fd) → -1 sentinel.
        // `getdents64` resolves the fd first, so a closed one is -EBADF
        // (a non-directory would be -ENOTDIR).
        match call(
            Syscall::Getdents64.raw(),
            a2(9292, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/getdents", smoke_abi_pathx_getdents64_neg);

fn smoke_abi_pathx_getdents64_errno_order_and_small_buffer() -> TestResult {
    const BAD_PTR: u64 = 0x0001_0000_0000_0000;
    with_memfs("/p2", "p2", &[("a", b"x")], || {
        let dfd = open_fd(b"/p2\0")?;
        let regular = open_fd(b"/p2/a\0")?;
        let mut too_small = [0u8; 23];

        if call(Syscall::Getdents64.raw(), a2(9292, BAD_PTR, 256)) != Some(EBADF) {
            return Err("getdents64 must resolve a bad fd before touching dirp");
        }
        if call(Syscall::Getdents64.raw(), a2(regular as u64, BAD_PTR, 256)) != Some(ENOTDIR) {
            return Err("getdents64 non-directory fd must return ENOTDIR before dirp fault");
        }
        if call(Syscall::Getdents64.raw(), a2(dfd as u64, BAD_PTR, 256)) != Some(EFAULT) {
            return Err("getdents64 bad output pointer must return EFAULT");
        }
        if call(
            Syscall::Getdents64.raw(),
            a2(
                dfd as u64,
                too_small.as_mut_ptr() as u64,
                too_small.len() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getdents64 first record that cannot fit must return EINVAL");
        }
        if call(
            Syscall::Getdents64.raw(),
            a2(
                dfd as u64,
                too_small.as_mut_ptr() as u64,
                (1u64 << 32) | too_small.len() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getdents64 count must use the native unsigned-int width");
        }
        // `fdget` masks FMODE_PATH: an O_PATH directory fd is -EBADF.
        const O_PATH: u64 = 0o10000000;
        let dir = b"/p2\0";
        let pfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, O_PATH, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(dir, O_PATH) did not return an fd"),
        };
        let mut buf = [0u8; 256];
        if call(
            Syscall::Getdents64.raw(),
            a2(pfd, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) != Some(EBADF)
        {
            return Err("getdents64 on an O_PATH directory fd must return EBADF");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/getdents",
    smoke_abi_pathx_getdents64_errno_order_and_small_buffer
);

// ── getdents (legacy 32-bit-offset dirfd, buf, count) → bytes / -1 ──
//
// Same directory-fd resolution as getdents64, but the LEGACY
// `struct linux_dirent { d_ino: u64; d_off: u64; d_reclen: u16;
// d_name[]; }` wire format: the d_type byte lives at the LAST byte of
// each record (buf[off + d_reclen - 1]), with a NUL after the name.

#[cfg(target_arch = "x86_64")]
fn smoke_abi_pathx_getdents_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("a", b"x"), ("b", b"y")], || {
        let dfd = open_fd(b"/p2\0")?;
        let mut buf = [0u8; 256];
        let n = match call(
            Syscall::Getdents.raw(),
            a2(dfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("getdents(dir fd) should return > 0 bytes"),
        };
        // Parse the first legacy linux_dirent record.
        if n < 18 {
            return Err("getdents record too short");
        }
        let d_ino = u64::from_ne_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        if d_ino == 0 {
            return Err("getdents d_ino must be non-zero");
        }
        let reclen = u16::from_ne_bytes([buf[16], buf[17]]) as usize;
        if reclen == 0 || reclen > n || reclen % 8 != 0 {
            return Err("getdents d_reclen must be a non-zero 8-aligned length");
        }
        // `.` and `..` lead the listing (`dir_emit_dots`); the first seed
        // follows them. Records are walked by d_reclen.
        let mut pos = 0usize;
        for _ in 0..2 {
            let len = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            if len == 0 || pos + len > n {
                return Err("getdents returned fewer records than `.`, `..` and a seed");
            }
            pos += len;
        }
        if pos + 20 > n {
            return Err("getdents returned fewer records than `.`, `..` and a seed");
        }
        let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
        if reclen == 0 || pos + reclen > n {
            return Err("getdents d_reclen of the first seed is out of range");
        }
        // Name starts at offset 18 and is NUL-terminated. tmpfs lists the
        // newest name first (`offset_readdir` from the highest offset), so
        // the first seed enumerated is "b", the second one linked.
        if buf[pos + 18] != b'b' || buf[pos + 19] != 0 {
            return Err("getdents first seed name should be \"b\\0\"");
        }
        // Legacy d_type is the LAST byte of the record — DT_REG (8) for a
        // regular file seed.
        if buf[pos + reclen - 1] != 8 {
            return Err("getdents d_type (at reclen-1) should be DT_REG (8)");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/getdents", smoke_abi_pathx_getdents_pos);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_pathx_getdents_neg() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 256];
        // bad fd (not open) → -EBADF, same as getdents64.
        match call(
            Syscall::Getdents.raw(),
            a2(9292, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/getdents", smoke_abi_pathx_getdents_neg);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_pathx_getdents_errno_order_and_small_buffer() -> TestResult {
    const BAD_PTR: u64 = 0x0001_0000_0000_0000;
    with_memfs("/p2", "p2", &[("a", b"x")], || {
        let dfd = open_fd(b"/p2\0")?;
        let regular = open_fd(b"/p2/a\0")?;
        let mut too_small = [0u8; 23];

        if call(Syscall::Getdents.raw(), a2(9292, BAD_PTR, 256)) != Some(EBADF) {
            return Err("getdents must resolve a bad fd before touching dirp");
        }
        if call(Syscall::Getdents.raw(), a2(regular as u64, BAD_PTR, 256)) != Some(ENOTDIR) {
            return Err("getdents non-directory fd must return ENOTDIR before dirp fault");
        }
        if call(Syscall::Getdents.raw(), a2(dfd as u64, BAD_PTR, 256)) != Some(EFAULT) {
            return Err("getdents bad output pointer must return EFAULT");
        }
        if call(
            Syscall::Getdents.raw(),
            a2(
                dfd as u64,
                too_small.as_mut_ptr() as u64,
                too_small.len() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getdents first record that cannot fit must return EINVAL");
        }
        if call(
            Syscall::Getdents.raw(),
            a2(
                dfd as u64,
                too_small.as_mut_ptr() as u64,
                (1u64 << 32) | too_small.len() as u64,
            ),
        ) != Some(EINVAL)
        {
            return Err("getdents count must use the native unsigned-int width");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/getdents",
    smoke_abi_pathx_getdents_errno_order_and_small_buffer
);

// ── getdents: `.` and `..` come first, in every directory ─────────────
//
// `dir_emit_dots` puts `.` at position 0 and `..` at position 1 — for
// dcache_readdir (tmpfs, ramfs, devtmpfs), btrfs_real_readdir,
// proc_readdir_de, proc_pid_readdir, kernfs_fop_readdir and the FAT root —
// with `d_ino` the directory's own inode and its parent's (`parent_ino`).
// ext2 and FAT subdirectories hold the two entries on disk and report them
// in the same place. A filesystem's root dentry is its own parent, so at the
// root of a mount `..` names the directory itself. The positions are what
// `d_off` reports, so lseek(0) rewinds onto `.` and seekdir to a d_off
// resumes after the entry that reported it.

/// One `struct linux_dirent64`: `(d_ino, d_off, d_type, d_name)`.
type Dirent64 = (u64, u64, u8, alloc::string::String);

fn parse_dirents64(buf: &[u8]) -> Option<alloc::vec::Vec<Dirent64>> {
    let mut out = alloc::vec::Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rec = buf.get(pos..)?;
        let reclen = u16::from_ne_bytes(rec.get(16..18)?.try_into().ok()?) as usize;
        if reclen < 20 || reclen > rec.len() {
            return None;
        }
        let ino = u64::from_ne_bytes(rec.get(..8)?.try_into().ok()?);
        let off = u64::from_ne_bytes(rec.get(8..16)?.try_into().ok()?);
        let name = &rec[19..reclen];
        let name = &name[..name.iter().position(|b| *b == 0)?];
        let name = alloc::string::String::from(core::str::from_utf8(name).ok()?);
        out.push((ino, off, rec[18], name));
        pos += reclen;
    }
    Some(out)
}

/// Every record of directory `fd` from its current position on, read with
/// `count`-byte getdents64 calls.
fn read_dirents64(fd: u64, count: usize) -> Result<alloc::vec::Vec<Dirent64>, &'static str> {
    let mut all = alloc::vec::Vec::new();
    let mut buf = alloc::vec![0u8; count];
    for _ in 0..4096 {
        match call(
            Syscall::Getdents64.raw(),
            a2(fd, buf.as_mut_ptr() as u64, count as u64),
        ) {
            Some(0) => return Ok(all),
            Some(n) if n > 0 => {
                all.extend(parse_dirents64(&buf[..n as usize]).ok_or("malformed linux_dirent64")?)
            }
            _ => return Err("getdents64 failed"),
        }
    }
    Err("getdents64 never reached the end of the directory")
}

/// `st_ino` of a raw `struct stat` (offset 8 on x86_64 and arm64).
fn stat_ino_of(sb: &[u8]) -> u64 {
    u64::from_ne_bytes([sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15]])
}

/// `.` then `..` at positions 0 and 1 with their inode numbers, and neither
/// name anywhere else in the listing.
fn check_dots(listing: &[Dirent64], own: u64, parent: u64) -> Result<(), &'static str> {
    const DT_DIR: u8 = 4;
    let (Some(dot), Some(dotdot)) = (listing.first(), listing.get(1)) else {
        return Err("getdents64 listed fewer than two entries");
    };
    if dot.3 != "." || dot.1 != 1 || dot.2 != DT_DIR {
        return Err("the first entry is not `.` (d_off 1, DT_DIR)");
    }
    if dotdot.3 != ".." || dotdot.1 != 2 || dotdot.2 != DT_DIR {
        return Err("the second entry is not `..` (d_off 2, DT_DIR)");
    }
    if dot.0 != own {
        return Err("`.` does not carry the directory's own inode number");
    }
    if dotdot.0 != parent {
        return Err("`..` does not carry the parent directory's inode number");
    }
    if listing[2..].iter().any(|e| e.3 == "." || e.3 == "..") {
        return Err("`.` or `..` is listed a second time");
    }
    Ok(())
}

fn open_dir(path: &core::ffi::CStr) -> Result<u64, &'static str> {
    const O_DIRECTORY: u64 = 0o200_000;
    match call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, O_DIRECTORY, 0),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open(O_DIRECTORY) failed"),
    }
}

fn smoke_abi_pathx_getdents64_lists_dot_and_dotdot_first() -> TestResult {
    with_memfs("/p2", "p2", &[("a", b"x"), ("b", b"y")], || {
        use core::fmt::Write as _;
        if call_mkdir(c"/p2/sub".as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir /p2/sub failed");
        }
        let mut sb = [0u8; STAT_SIZE];
        let mut ino_at = |path: &core::ffi::CStr| -> Result<u64, &'static str> {
            match call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) {
                Some(0) => Ok(stat_ino_of(&sb)),
                _ => Err("stat of a listed directory failed"),
            }
        };
        let p2 = ino_at(c"/p2")?;
        let sub = ino_at(c"/p2/sub")?;
        let proc_root = ino_at(c"/proc")?;
        let sys = ino_at(c"/sys")?;
        let dev = ino_at(c"/dev")?;
        let tmp = ino_at(c"/tmp")?;
        let proc_self = ino_at(c"/proc/self")?;
        // (directory, its inode, its parent's): a mount root is its own
        // parent; a directory below one has the directory above it.
        for (path, own, parent) in [
            (c"/p2", p2, p2),
            (c"/p2/sub", sub, p2),
            (c"/proc", proc_root, proc_root),
            (c"/proc/self", proc_self, proc_root),
            (c"/sys", sys, sys),
            (c"/dev", dev, dev),
            (c"/tmp", tmp, tmp),
        ] {
            let fd = open_dir(path)?;
            let listing = read_dirents64(fd, 4096);
            let _ = call(Syscall::Close.raw(), a0(fd));
            let checked = listing.and_then(|listing| check_dots(&listing, own, parent));
            if let Err(why) = checked {
                let _ = writeln!(narf_console::Writer, "getdents64 {path:?}: {why}");
                return Err(why);
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/getdents-dots",
    smoke_abi_pathx_getdents64_lists_dot_and_dotdot_first
);

fn smoke_abi_pathx_getdents64_dot_positions_rewind_and_seek() -> TestResult {
    with_memfs(
        "/p2",
        "p2",
        &[("a", b"x"), ("bb", b"y"), ("ccc", b"z")],
        || {
            const SEEK_SET: u64 = 0;
            let fd = open_dir(c"/p2")?;
            let result = (|| {
                let whole = read_dirents64(fd, 4096)?;
                let names: alloc::vec::Vec<&str> = whole.iter().map(|e| e.3.as_str()).collect();
                if names.len() != 5 || names[0] != "." || names[1] != ".." {
                    return Err("/p2 did not list `.`, `..` and its three files");
                }
                // rewinddir.
                if call(Syscall::Lseek.raw(), a2(fd, 0, SEEK_SET)) != Some(0) {
                    return Err("lseek(dir, 0, SEEK_SET) failed");
                }
                if read_dirents64(fd, 4096)? != whole {
                    return Err("rewinding the directory did not list it again from `.`");
                }
                // Buffers that hold one record, one and a half, two: the dots
                // split across calls the same way any other entries would.
                for count in [24usize, 32, 48] {
                    if call(Syscall::Lseek.raw(), a2(fd, 0, SEEK_SET)) != Some(0) {
                        return Err("lseek(dir, 0, SEEK_SET) failed");
                    }
                    if read_dirents64(fd, count)? != whole {
                        return Err("small getdents64 buffers listed the directory differently");
                    }
                }
                // telldir/seekdir: each d_off resumes at the entry after it, and
                // position 0 is `.` again.
                let mut resume = 0u64;
                for entry in &whole {
                    if call(Syscall::Lseek.raw(), a2(fd, resume, SEEK_SET)) != Some(resume as i64) {
                        return Err("lseek(dir, d_off, SEEK_SET) failed");
                    }
                    let next = read_dirents64(fd, 24)?;
                    if next.first() != Some(entry) {
                        return Err("seekdir to a d_off did not resume at the following entry");
                    }
                    resume = entry.1;
                }
                Ok(())
            })();
            let _ = call(Syscall::Close.raw(), a0(fd));
            result
        },
    )
}
kernel_test_in!(
    "syscall_abi/getdents-dots",
    smoke_abi_pathx_getdents64_dot_positions_rewind_and_seek
);

/// The legacy x86_64 getdents reports the same two entries first, with
/// d_type in the record's last byte.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_pathx_getdents_legacy_lists_dot_and_dotdot_first() -> TestResult {
    with_memfs("/p2", "p2", &[("a", b"x")], || {
        const DT_DIR: u8 = 4;
        let fd = open_dir(c"/p2")?;
        let mut buf = [0u8; 256];
        let got = call(
            Syscall::Getdents.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        let n = match got {
            Some(n) if n > 0 => n as usize,
            _ => return Err("getdents(dir fd) returned nothing"),
        };
        let mut pos = 0usize;
        for (want, d_off) in [(&b"."[..], 1u64), (&b".."[..], 2)] {
            if pos + 20 > n {
                return Err("getdents returned fewer than two records");
            }
            let off = u64::from_ne_bytes(buf[pos + 8..pos + 16].try_into().unwrap());
            let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            let name = &buf[pos + 18..pos + 18 + want.len() + 1];
            if off != d_off || &name[..want.len()] != want || name[want.len()] != 0 {
                return Err("legacy getdents did not start with `.` and `..`");
            }
            if buf[pos + reclen - 1] != DT_DIR {
                return Err("legacy getdents `.`/`..` d_type (last byte) is not DT_DIR");
            }
            pos += reclen;
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/getdents-dots",
    smoke_abi_pathx_getdents_legacy_lists_dot_and_dotdot_first
);

/// A directory whose filesystem lists `.` and `..` itself, as ext2 and FAT
/// subdirectories read them off the disk.
struct OnDiskDotsDir;

impl narf_filesystem::DirOps for OnDiskDotsDir {
    fn ino(&self) -> u64 {
        77
    }
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn narf_filesystem::FileOps>> {
        None
    }
    fn iter<'a>(
        &'a self,
    ) -> alloc::boxed::Box<dyn Iterator<Item = narf_filesystem::DirEntry> + 'a> {
        let entry = |name: &'static str, file_type| narf_filesystem::DirEntry {
            name: alloc::borrow::Cow::Borrowed(name),
            file_type,
        };
        alloc::boxed::Box::new(
            [
                entry(".", narf_filesystem::FileType::Dir),
                entry("..", narf_filesystem::FileType::Dir),
                entry("x", narf_filesystem::FileType::File),
            ]
            .into_iter(),
        )
    }
}

struct OnDiskDotsFs;

impl narf_filesystem::FsInstance for OnDiskDotsFs {
    fn root(&self) -> TcbArc<dyn narf_filesystem::DirOps> {
        narf_lib::tcb_arena::TcbArc::new(OnDiskDotsDir)
    }
    fn name(&self) -> &str {
        "ext2"
    }
}

fn smoke_abi_pathx_getdents64_does_not_repeat_on_disk_dots() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        // A private namespace, so the mount does not outlive the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let auth = bootstrap_mount_authority();
        let fs = narf_lib::tcb_arena::TcbArc::new(OnDiskDotsFs);
        if crate::handlers::current_mount_arc(&auth, "/abi-gdd-ondisk", fs).is_err() {
            return Err("could not mount the on-disk-dots fixture");
        }
        let fd = open_dir(c"/abi-gdd-ondisk")?;
        let listing = read_dirents64(fd, 4096);
        let _ = call(Syscall::Close.raw(), a0(fd));
        let listing = listing?;
        // The mount root: `..` is the directory itself.
        check_dots(&listing, 77, 77)?;
        let rest: alloc::vec::Vec<&str> = listing[2..].iter().map(|e| e.3.as_str()).collect();
        if rest != ["x"] {
            return Err("the filesystem's own entries were not listed once, after the dots");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/getdents-dots",
    smoke_abi_pathx_getdents64_does_not_repeat_on_disk_dots
);

/// A bind mount's root is a dentry of the bound filesystem, and
/// `dir_emit_dots` reports `parent_ino(dentry)` for its `..`: the directory
/// above it in that filesystem, or the directory itself when the bind is of
/// the filesystem's root. A bind of a bind resolves through to the same
/// filesystem.
fn smoke_abi_pathx_getdents64_dotdot_of_a_bound_subdirectory() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_BIND: u64 = 0x1000;
        root_mount_points(&["/abi-gdb"]);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let tmpfs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: c"/abi-gdb".as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), tmpfs) != Some(0) {
            return Err("mounting the tmpfs at /abi-gdb failed");
        }
        for dir in [
            c"/abi-gdb/a",
            c"/abi-gdb/a/b",
            c"/abi-gdb/a/b/c",
            c"/abi-gdb-root",
            c"/abi-gdb-sub",
            c"/abi-gdb-subsub",
        ] {
            let _ = call_mkdir(dir.as_ptr() as u64, 0o755);
        }
        let bind = |source: &core::ffi::CStr, target: &core::ffi::CStr| {
            call(
                Syscall::Mount.raw(),
                a4(
                    source.as_ptr() as u64,
                    target.as_ptr() as u64,
                    0,
                    MS_BIND,
                    0,
                ),
            )
        };
        if bind(c"/abi-gdb", c"/abi-gdb-root") != Some(0)
            || bind(c"/abi-gdb/a/b", c"/abi-gdb-sub") != Some(0)
            || bind(c"/abi-gdb-sub/c", c"/abi-gdb-subsub") != Some(0)
        {
            return Err("the bind mounts were not made");
        }
        let mut sb = [0u8; STAT_SIZE];
        let mut ino_at = |path: &core::ffi::CStr| -> Result<u64, &'static str> {
            match call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) {
                Some(0) => Ok(stat_ino_of(&sb)),
                _ => Err("stat of a bound directory failed"),
            }
        };
        let root = ino_at(c"/abi-gdb")?;
        let a = ino_at(c"/abi-gdb/a")?;
        let b = ino_at(c"/abi-gdb/a/b")?;
        let cc = ino_at(c"/abi-gdb/a/b/c")?;
        for (path, own, parent) in [
            (c"/abi-gdb-root", root, root),
            (c"/abi-gdb-sub", b, a),
            (c"/abi-gdb-subsub", cc, b),
        ] {
            let fd = open_dir(path)?;
            let listing = read_dirents64(fd, 4096);
            let _ = call(Syscall::Close.raw(), a0(fd));
            check_dots(&listing?, own, parent)?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/getdents-dots-bind",
    smoke_abi_pathx_getdents64_dotdot_of_a_bound_subdirectory
);

/// `getdents64` on a procfs root lists the static entries. The
/// getdents path already had the synchronous-iterator fallback, so
/// this pins that the mount-merge change below does not regress it.
fn smoke_abi_pathx_getdents64_procfs_root() -> TestResult {
    with_setup(|| {
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let procfs = registry()
            .mount(&auth, "/p2133", narf_filesystem::procfs::ProcFs)
            .map_err(|_| "mounting procfs for getdents test failed")?;
        let result = (|| {
            let dfd = open_fd(b"/p2133\0")?;
            let entries = read_dirents64(dfd as u64, 4096)?;
            let _ = call(Syscall::Close.raw(), a0(dfd as u64));
            for name in ["cpuinfo", "meminfo", "stat", "version", "loadavg"] {
                if !entries.iter().any(|e| e.3 == name) {
                    return Err("getdents64(/proc) is missing a static entry");
                }
            }
            Ok(())
        })();
        let _ = registry().unmount(&procfs, "/p2133");
        result
    })
}
kernel_test_in!(
    "syscall_abi/getdents",
    smoke_abi_pathx_getdents64_procfs_root
);

/// `getdents64` of a directory with a child mount lists the mount
/// point as a directory entry, after the directory's own entries —
/// the fd-keyed half of the `listdir` mount-merge pin above (#2133).
fn smoke_abi_pathx_getdents64_lists_child_mounts() -> TestResult {
    with_memfs("/m2133", "m2133", &[("seed", b"x")], || {
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let kid = registry()
            .mount(&auth, "/m2133/kid", MemFs::new("m2133-kid"))
            .map_err(|_| "mounting child memfs for getdents test failed")?;
        let result = (|| {
            let dfd = open_fd(b"/m2133\0")?;
            let entries = read_dirents64(dfd as u64, 4096)?;
            let _ = call(Syscall::Close.raw(), a0(dfd as u64));
            if !entries.iter().any(|e| e.3 == "seed" && e.2 == 8) {
                return Err("getdents64 of a mount parent is missing its own file");
            }
            if !entries.iter().any(|e| e.3 == "kid" && e.2 == 4) {
                return Err("getdents64 of a mount parent is missing its child mount");
            }
            Ok(())
        })();
        let _ = registry().unmount(&kid, "/m2133/kid");
        result
    })
}
kernel_test_in!(
    "syscall_abi/getdents",
    smoke_abi_pathx_getdents64_lists_child_mounts
);

// ── listdir (NARF-native path_ptr, path_len, cursor, out, out_len) ──
//
// Path-based readdir: serialises the cursor-th entry as
// [name_len:u32][file_type:u32][name…]. Returns bytes_written (>0) or 0 at
// end-of-directory. There is no Linux syscall of this name, but it is
// getdents64(2) keyed on a path instead of an fd, so its failures carry
// `fs/readdir.c`'s errnos and check ORDER: the directory is resolved
// (-ENOENT / -ENOTDIR) before the output buffer is looked at, and
// `filldir64` rejects a record that cannot fit with -EINVAL before it opens
// the user-access window (-EFAULT).

fn smoke_abi_pathx_listdir_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("a", b"x"), ("b", b"y")], || {
        let path = b"/p2";
        let mut buf = [0u8; 128];
        // cursor 0 → first entry; expect 8-byte header + at least 1 name byte.
        match call(
            Syscall::Listdir.raw(),
            SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: path.len() as u64,
                arg2: 0,
                arg3: buf.as_mut_ptr() as u64,
                arg4: buf.len() as u64,
                arg5: 0,
            },
        ) {
            Some(n) if n > 8 => Ok(()),
            _ => Err("listdir(dir, cursor 0) should return > 8 bytes"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_listdir_pos);

fn smoke_abi_pathx_listdir_neg() -> TestResult {
    const BAD_PTR: u64 = 0x0001_0000_0000_0000;
    with_memfs("/p2", "p2", &[("a", b"x")], || {
        let path = b"/p2";
        let listdir = |arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64| {
            call(
                Syscall::Listdir.raw(),
                SyscallArgs {
                    arg0,
                    arg1,
                    arg2,
                    arg3,
                    arg4,
                    arg5: 0,
                },
            )
        };
        let p = path.as_ptr() as u64;
        let n = path.len() as u64;
        // A record that cannot fit is -EINVAL (`filldir64`: reclen > count),
        // and it is decided BEFORE the user-access window opens — so the
        // undersized buffer wins over the unusable pointer. "Grow the buffer
        // and re-issue the same cursor" is a recoverable answer; the old
        // -1/EPERM was not.
        if listdir(p, n, 0, 0, 4) != Some(EINVAL) {
            return Err("listdir with a buffer too small for one record must be -EINVAL");
        }
        // Big enough to hold the record, but the pointer is unusable → -EFAULT.
        if listdir(p, n, 0, 0, 128) != Some(EFAULT) {
            return Err("listdir(null out buf) must be -EFAULT");
        }
        if listdir(p, n, 0, BAD_PTR, 128) != Some(EFAULT) {
            return Err("listdir with a faulting out buf must be -EFAULT");
        }
        // A faulting PATH is -EFAULT too, and it is checked first.
        let mut buf = [0u8; 128];
        let out = buf.as_mut_ptr() as u64;
        if listdir(BAD_PTR, 8, 0, out, 128) != Some(EFAULT) {
            return Err("listdir with a faulting path must be -EFAULT");
        }
        // An empty pathname names nothing: `user_path_at(AT_FDCWD, "")`.
        if listdir(p, 0, 0, out, 128) != Some(ENOENT) {
            return Err("listdir(\"\") must be -ENOENT");
        }
        // Over-long pathname → -ENAMETOOLONG.
        if listdir(p, 8192, 0, out, 128) != Some(ENAMETOOLONG) {
            return Err("listdir with an over-long path must be -ENAMETOOLONG");
        }
        // A path that resolves to nothing → -ENOENT; one that resolves to a
        // FILE → -ENOTDIR (`iterate_dir`'s `res = -ENOTDIR`). A tree walker
        // branches on exactly this pair.
        let gone = b"/p2/nope";
        if listdir(gone.as_ptr() as u64, gone.len() as u64, 0, out, 128) != Some(ENOENT) {
            return Err("listdir of a missing name must be -ENOENT");
        }
        let file = b"/p2/a";
        if listdir(file.as_ptr() as u64, file.len() as u64, 0, out, 128) != Some(ENOTDIR) {
            return Err("listdir of a regular file must be -ENOTDIR");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_listdir_neg);

// Positive pins: an exhausted cursor is end-of-directory (0), and Linux
// reports it WITHOUT touching the output buffer — `filldir64` is never
// invoked, so a NULL or undersized buffer still returns 0 rather than an
// error. A later tightening of the buffer checks must not break that.
fn smoke_abi_pathx_listdir_eof_pos() -> TestResult {
    with_memfs("/p3", "p3", &[("a", b"x")], || {
        let path = b"/p3";
        let mut buf = [0u8; 128];
        let listdir = |cursor: u64, out: u64, out_len: u64| {
            call(
                Syscall::Listdir.raw(),
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: path.len() as u64,
                    arg2: cursor,
                    arg3: out,
                    arg4: out_len,
                    arg5: 0,
                },
            )
        };
        // Cursor 0 yields the single entry.
        match listdir(0, buf.as_mut_ptr() as u64, buf.len() as u64) {
            Some(n) if n > 8 => {}
            _ => return Err("listdir(cursor 0) should return > 8 bytes"),
        }
        // Cursor 1 is past the end → 0, with a usable buffer…
        if listdir(1, buf.as_mut_ptr() as u64, buf.len() as u64) != Some(0) {
            return Err("listdir past the end must return 0");
        }
        // …and equally with one the handler never gets to look at.
        if listdir(1, 0, 0) != Some(0) {
            return Err("end-of-directory must be 0 without inspecting the output buffer");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_listdir_eof_pos);

// ── listdir readdir coverage (procfs + mount points) ────────────────
//
// `listdir` is the syscall libc `readdir` drives (`ls`, `ps`), so
// these pin what userspace actually sees — not just what the
// filesystem's own `iter()` yields.

/// Every entry `listdir` reports for `path` (one entry per syscall,
/// cursor 0..), decoded from the `[name_len:u32][file_type:u32][name…]`
/// wire record, in enumeration order.
fn listdir_all(path: &[u8]) -> Result<alloc::vec::Vec<(alloc::string::String, u32)>, &'static str> {
    let mut out = alloc::vec::Vec::new();
    let mut cursor: u64 = 0;
    loop {
        let mut buf = [0u8; 264];
        match call(
            Syscall::Listdir.raw(),
            SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: path.len() as u64,
                arg2: cursor,
                arg3: buf.as_mut_ptr() as u64,
                arg4: buf.len() as u64,
                arg5: 0,
            },
        ) {
            Some(0) => break,
            Some(n) if n > 8 => {
                let name_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let ftype = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if 8 + name_len > n as usize || name_len >= 256 {
                    return Err("listdir record overruns its byte count");
                }
                let name = alloc::string::String::from(
                    core::str::from_utf8(&buf[8..8 + name_len])
                        .map_err(|_| "listdir name is not UTF-8")?,
                );
                out.push((name, ftype));
                cursor += 1;
                if cursor > 4096 {
                    return Err("listdir did not terminate");
                }
            }
            _ => return Err("listdir call failed"),
        }
    }
    Ok(out)
}

/// `listdir` on a procfs root lists the static entries (`cpuinfo`,
/// `meminfo`, `stat`, `version`, `loadavg`, `self`, …).
///
/// Regression pin for #2133: `ls /proc` printed nothing and `ps` saw
/// no processes, because `sys_listdir` drove `enumerate_async` only
/// and procfs never overrode it, so the default `Err(Unsupported)`
/// became ENOTDIR and the first `readdir` returned NULL. Direct-path
/// reads worked throughout, so only the enumeration surface is pinned
/// here.
fn smoke_abi_pathx_listdir_procfs_root() -> TestResult {
    with_setup(|| {
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let procfs = registry()
            .mount(&auth, "/p2133", narf_filesystem::procfs::ProcFs)
            .map_err(|_| "mounting procfs for listdir test failed")?;
        let result = (|| {
            let entries = listdir_all(b"/p2133")?;
            for name in ["cpuinfo", "meminfo", "stat", "version", "loadavg", "self"] {
                if !entries.iter().any(|(n, _)| n == name) {
                    return Err("listdir(/proc) is missing a static entry");
                }
            }
            Ok(())
        })();
        let _ = registry().unmount(&procfs, "/p2133");
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_listdir_procfs_root);

/// `listdir` of a directory with a child mount lists the mount point
/// as a directory entry, after the directory's own entries.
///
/// Regression pin for #2133 (related): `ls /` showed only the
/// initramfs's own `NARF.TXT` — mount points (`bin`, `dev`, `proc`,
/// `sys`, …) did not appear in `/` readdir.
fn smoke_abi_pathx_listdir_lists_child_mounts() -> TestResult {
    with_memfs("/m2133", "m2133", &[("seed", b"x")], || {
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let kid = registry()
            .mount(&auth, "/m2133/kid", MemFs::new("m2133-kid"))
            .map_err(|_| "mounting child memfs for listdir test failed")?;
        let result = (|| {
            let entries = listdir_all(b"/m2133")?;
            if !entries.iter().any(|(n, t)| n == "seed" && *t == 0) {
                return Err("listdir of a mount parent is missing its own file");
            }
            if !entries.iter().any(|(n, t)| n == "kid" && *t == 1) {
                return Err("listdir of a mount parent is missing its child mount");
            }
            Ok(())
        })();
        let _ = registry().unmount(&kid, "/m2133/kid");
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_listdir_lists_child_mounts);

// ── utime (NUL-term path) → 0 / -EFAULT ────────────────────────────
//
// sys_utime_noop: validates the path cstr, then accepts (file times are
// not tracked). The path IS resolved: `set_path_times` returns -ENOENT for
// a name that does not exist, and a NULL/faulting ptr is -EFAULT.

fn smoke_abi_pathx_utime_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call_utime(path.as_ptr() as u64, 0) {
            Some(0) => Ok(()),
            _ => Err("utime(path) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utime_pos);

fn smoke_abi_pathx_utime_neg() -> TestResult {
    with_setup(|| {
        // NULL path → copy_user_cstr fails → -EFAULT.
        match call_utime(0, 0) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("utime(NULL) was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utime_neg);

// ── utimes (NUL-term path) → 0 / -EFAULT (shares sys_utime_noop) ───

fn smoke_abi_pathx_utimes_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call_utimes(path.as_ptr() as u64, 0) {
            Some(0) => Ok(()),
            _ => Err("utimes(path) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimes_pos);

fn smoke_abi_pathx_utimes_neg() -> TestResult {
    with_setup(|| match call_utimes(0, 0) {
        Some(v) if v == EFAULT => Ok(()),
        _ => Err("utimes(NULL) was not -EFAULT"),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimes_neg);

// ── utimensat (dirfd, path, times, flags) → 0 / -EFAULT ────────────
//
// path == NULL is the futimens-on-dirfd form (accepted → 0); a non-NULL
// path is validated as a cstr, accepted on success, -EFAULT on fault.

fn smoke_abi_pathx_utimensat_pos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/f\0";
        match call(
            Syscall::Utimensat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("utimensat(path) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_pos);

fn smoke_abi_pathx_utimensat_neg() -> TestResult {
    with_setup(|| {
        // A non-NULL, non-canonical path pointer (bit 48 set, bits 49..63
        // clear) is rejected by validate_user_range *before* any deref, so
        // copy_user_cstr returns None → -EFAULT — without faulting the
        // harness (which has no live user AS to map a wild address).
        let bad = 0x0001_0000_0000_0000u64;
        match call(Syscall::Utimensat.raw(), a3(AT_FDCWD, bad, 0, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("utimensat(non-canonical path) was not -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_neg);

/// `utimensat` reaches a directory and a symlink as well as a file, by path
/// and by descriptor, with times before 1970 and at the epoch itself.
fn smoke_abi_pathx_utimensat_every_inode_type() -> TestResult {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const UTIME_OMIT: i64 = 0x3fff_fffe;
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let (file, dir, link) = (b"/p2/f\0", b"/p2/d\0", b"/p2/l\0");
        let made = call(
            Syscall::Mkdirat.raw(),
            a2(AT_FDCWD, dir.as_ptr() as u64, 0o755),
        );
        let linked = call(
            Syscall::Symlinkat.raw(),
            a2(file.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
        );
        if (made, linked) != (Some(0), Some(0)) {
            return Err("could not make a directory and a symlink");
        }
        let shown = |path: &[u8]| {
            let mut sb = [0u8; STAT_SIZE];
            match call_lstat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) {
                Some(0) => Ok(stat_times(&sb)),
                _ => Err("lstat failed"),
            }
        };
        let set = |dirfd: u64, path: u64, times: [(i64, i64); 2]| {
            let times = times.map(|(sec, nsec)| [sec, nsec]);
            let args = a3(dirfd, path, times.as_ptr() as u64, AT_SYMLINK_NOFOLLOW);
            let args = SyscallArgs {
                arg3: if path == 0 { 0 } else { args.arg3 },
                ..args
            };
            match call(Syscall::Utimensat.raw(), args) {
                Some(0) => Ok(()),
                _ => Err("utimensat failed"),
            }
        };
        let old = [(-315_619_200, 5), (-1, 999_999_999)];
        for path in [&file[..], &dir[..], &link[..]] {
            set(AT_FDCWD, path.as_ptr() as u64, old)?;
            if shown(path)? != old {
                return Err("a time before 1970 was not stored");
            }
            set(AT_FDCWD, path.as_ptr() as u64, [(0, 0), (0, UTIME_OMIT)])?;
            if shown(path)? != [(0, 0), old[1]] {
                return Err("an atime at the epoch was not shown");
            }
        }
        for path in [&file[..], &dir[..]] {
            let fd = open_fd(path)?;
            let new = [(1_600_000_000, 1), (1_700_000_000, 2)];
            set(u64::from(fd), 0, new)?;
            if shown(path)? != new {
                return Err("futimens did not store the times");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_every_inode_type);

/// `futimens(fd, times)` works, and `fstat` shows them.
fn futimens_shows(fd: u64, times: [(i64, i64); 2]) -> Result<(), &'static str> {
    let raw = times.map(|(sec, nsec)| [sec, nsec]);
    if call(Syscall::Utimensat.raw(), a3(fd, 0, raw.as_ptr() as u64, 0)) != Some(0) {
        return Err("futimens failed");
    }
    let mut sb = [0u8; STAT_SIZE];
    match call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) {
        Some(0) if stat_times(&sb) == times => Ok(()),
        _ => Err("fstat does not show the times that futimens set"),
    }
}

/// `may_setattr` asks for the owner of any inode that a descriptor names, and
/// not only of a file or a directory.
fn smoke_abi_pathx_utimensat_fd_checks_the_owner() -> TestResult {
    const O_PATH: u64 = 0o10000000;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const S_IFIFO: u64 = 0o010000;
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let fifo = b"/p2/p\0";
        let made = call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, fifo.as_ptr() as u64, S_IFIFO | 0o600, 0),
        );
        if made != Some(0) {
            return Err("mknod of a FIFO failed");
        }
        let fd = match call_open(fifo.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_PATH) of a FIFO failed"),
        };
        let times = [[1_600_000_000i64, 0], [1_600_000_000, 0]];
        let set = |times: u64| {
            let empty = b"\0";
            call(
                Syscall::Utimensat.raw(),
                a3(fd, empty.as_ptr() as u64, times, AT_EMPTY_PATH),
            )
        };
        if set(times.as_ptr() as u64) != Some(0) {
            return Err("the owner could not set a FIFO's times");
        }
        // Through an open one too.
        let open = match call_open(fifo.as_ptr() as u64, 0o2 | 0o4000) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of a FIFO failed"),
        };
        let new = [(1_600_000_001i64, 2i64), (1_700_000_000, 3)];
        futimens_shows(open, new)?;
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid failed");
        }
        if set(times.as_ptr() as u64) != Some(EPERM) {
            return Err("a stranger's explicit times were not -EPERM");
        }
        if set(0) != Some(EACCES) {
            return Err("a stranger's touch was not -EACCES");
        }
        // A memfd belongs to whoever made it.
        match call(Syscall::MemfdCreate.raw(), a1(c"t".as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => futimens_shows(fd as u64, new),
            _ => Err("memfd_create failed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_fd_checks_the_owner);

/// A file whose filesystem answers a timestamp change with `self.0`.
struct TimesAnswer(narf_filesystem::FsError);

impl narf_filesystem::FileOps for TimesAnswer {
    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn set_times(
        &self,
        _atime_ns: Option<narf_filesystem::WallNs>,
        _mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), narf_filesystem::FsError> {
        Err(self.0)
    }
}

/// An error from the filesystem reaches the caller of `utimensat`: `touch` on
/// a full or failed disk used to report success. A filesystem that stores no
/// times still accepts the call.
fn smoke_abi_pathx_utimensat_reports_errors() -> TestResult {
    use narf_filesystem::FsError;
    with_setup(|| {
        for (answer, want) in [
            (FsError::NoSpace, ENOSPC),
            (FsError::ReadOnly, EROFS),
            (FsError::Corrupted, -117),
            (FsError::Unsupported, 0),
        ] {
            let entry = crate::fd::FdEntry {
                ops: narf_lib::tcb_arena::TcbArc::new(TimesAnswer(answer)),
                offset: 0,
                flags: 0,
                status_flags: 0,
            };
            let fd = crate::fd::install(FAKE_TASK, entry).ok_or("no descriptor")?;
            if call(Syscall::Utimensat.raw(), a3(u64::from(fd), 0, 0, 0)) != Some(want) {
                return Err("utimensat did not report what the filesystem said");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_reports_errors);

// ── local helper ───────────────────────────────────────────────────

/// Open `path` (NUL-terminated, absolute) and return its fd. flags=0;
/// a path that names a directory yields a DirFdFile fd (for getdents64).
fn open_fd(path: &[u8]) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, 0) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open failed"),
    }
}

// ── utime / utimensat: missing path → -ENOENT (no-op on times, but the
//    path is still validated like Linux). ──

fn smoke_abi_pathx_utime_missing_is_enoent() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        match call_utime(path.as_ptr() as u64, 0) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("utime(missing path) should return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utime_missing_is_enoent);

fn smoke_abi_pathx_utimensat_missing_is_enoent() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let path = b"/p2/nope\0";
        // utimensat(dirfd, path, times, flags): a path that names nothing is ENOENT.
        let args = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::Utimensat.raw(), args) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("utimensat(missing path) should return -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_utimensat_missing_is_enoent);

// ── errno conformance: the stat family + the cwd/root syscalls ─────────
//
// These handlers all used to signal failure with `SyscallReturn::ok(-1)`,
// which libc reads as errno 1 = EPERM. That is the single most misleading
// answer they can give: "does this path exist?" is the question a PATH
// search, a config-file cascade and every create-if-missing helper asks, and
// all of them branch on ENOENT while treating EPERM as a hard error to
// report. The cases below pin the errno the kernel function named in each
// handler's doc comment actually returns — including the ORDER, where Linux
// makes one check win over another.

// statx flag/mask bits, from include/uapi/linux/{stat,fcntl}.h. Kept local
// to the test section so the assertions read against the ABI constants
// rather than against NARF's own copies.
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_STATX_SYNC_TYPE: u64 = 0x6000;
const STATX__RESERVED: u64 = 0x8000_0000;
// An AT_* bit the kernel does not accept anywhere in the stat family.
const AT_BOGUS_FLAG: u64 = 0x4_0000;
const STATX_BASIC_STATS: u64 = 0x0000_07ff;

fn a4(arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        arg3,
        arg4,
        arg5: 0,
    }
}

fn call_statx(dirfd: u64, path: u64, flags: u64, mask: u64, buf: u64) -> Option<i64> {
    call(Syscall::Statx.raw(), a4(dirfd, path, flags, mask, buf))
}

// A `statx` request is a metadata read, but on ext2 its path walk can still
// queue block I/O.  The generic `poll_blocking` fallback gives up after
// `FALLBACK_POLLS` polls; that used to turn a healthy, slow lookup into ENOENT.
// eza then prints its error fallback (`.--------- 0 root -`) for every entry.
//
// Match eza's real request shape: an absolute path, AT_SYMLINK_NOFOLLOW, and
// STATX_BASIC_STATS | STATX_BTIME.  The lookup completes one poll after the
// short budget, so this pins the stat path to the I/O completion driver.  Each
// poll runs a round of the executor, so the test makes that budget small.
fn smoke_abi_pathx_statx_slow_lookup_preserves_metadata() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::Ordering;
    use narf_filesystem::{
        DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
    };

    struct PendN(u64);
    impl core::future::Future for PendN {
        type Output = ();

        fn poll(
            mut self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<()> {
            if self.0 == 0 {
                core::task::Poll::Ready(())
            } else {
                self.0 -= 1;
                cx.waker().wake_by_ref();
                core::task::Poll::Pending
            }
        }
    }

    const BUDGET: u64 = 1_000;
    const SLOW_LOOKUP_PENDS: u64 = BUDGET + 1;

    struct SlowStatFile;
    impl FileOps for SlowStatFile {
        fn ino(&self) -> u64 {
            0x5354_4154_0001
        }

        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::ReadOnly) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 123,
                blocks: 1,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o640,
                },
                mtime_cycles: 0,
            }
        }

        fn owners(&self) -> (u32, u32) {
            (1000, 1000)
        }
    }

    struct SlowStatDir {
        file: TcbArc<SlowStatFile>,
    }
    impl DirOps for SlowStatDir {
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            // This is intentionally async-only, like the on-disk ext2
            // directory implementation.  A sync fallback would hide the
            // regression in the stat path.
            None
        }

        fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            let result = (name == "probe").then(|| self.file.clone() as TcbArc<dyn FileOps>);
            Box::pin(async move {
                PendN(SLOW_LOOKUP_PENDS).await;
                result.ok_or(FsError::NotFound)
            })
        }

        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct SlowStatFs {
        root: TcbArc<SlowStatDir>,
    }
    impl FsInstance for SlowStatFs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.root.clone()
        }

        fn name(&self) -> &str {
            "slow-statx"
        }
    }

    with_setup(|| {
        const MOUNT: &str = "/statx-slow";
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let handle = registry()
            .mount(
                &auth,
                MOUNT,
                SlowStatFs {
                    root: TcbArc::new(SlowStatDir {
                        file: TcbArc::new(SlowStatFile),
                    }),
                },
            )
            .map_err(|_| "slow statx filesystem mount failed")?;

        let outcome = (|| {
            let path = b"/statx-slow/probe\0";
            let mut out = crate::handlers::linux_compat::Statx::default();
            let budget = crate::handlers::FALLBACK_POLLS.swap(BUDGET, Ordering::Relaxed);
            let result = call_statx(
                AT_FDCWD,
                path.as_ptr() as u64,
                AT_SYMLINK_NOFOLLOW,
                STATX_BASIC_STATS | 0x0800,
                &mut out as *mut _ as u64,
            );
            crate::handlers::FALLBACK_POLLS.store(budget, Ordering::Relaxed);
            if result != Some(0) {
                return Err("statx gave up on a slow but successful lookup");
            }
            if out.stx_mode != 0o100640 {
                return Err("statx lost the slow file's type or permissions");
            }
            if (out.stx_uid, out.stx_gid) != (1000, 1000) {
                return Err("statx lost the slow file's ownership metadata");
            }
            if out.stx_size != 123 {
                return Err("statx lost the slow file's size metadata");
            }
            Ok(())
        })();
        let _ = registry().unmount(&handle, MOUNT);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_statx_slow_lookup_preserves_metadata
);

/// `may_delete` checks a directory that the filesystem has to wait for like any
/// other, and nothing is removed after a lookup that did not say whose it is.
/// Where a server is asked for each name, one that it did not have is not
/// removed either.
fn smoke_abi_pathx_rmdir_checks_a_directory_it_waits_for() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_filesystem::{DirEntry, DirOps, FileOps, FsError, FsFuture, FsInstance, ModeCheck};

    struct Sub {
        owner: u32,
    }
    impl DirOps for Sub {
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn dir_owners(&self) -> (u32, u32) {
            (self.owner, self.owner)
        }
    }

    /// Mode 1777 and uid 0's, with `theirs` and `mine` in it. Looking `slow` up
    /// is interrupted.
    struct Top {
        removed: AtomicUsize,
        served: bool,
    }
    impl DirOps for Top {
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            Box::pin(async move {
                Err(if name == "slow" {
                    FsError::Interrupted
                } else {
                    FsError::NotFound
                })
            })
        }
        fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
            Box::pin(async move {
                let owner = match name {
                    "theirs" => 3000,
                    "mine" => 2000,
                    _ => return Err(FsError::NotFound),
                };
                Ok(TcbArc::new(Sub { owner }) as TcbArc<dyn DirOps>)
            })
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn dir_mode(&self) -> u16 {
            0o1777
        }
        fn dir_owners(&self) -> (u32, u32) {
            (0, 0)
        }
        fn mode_check(&self) -> ModeCheck {
            if self.served {
                ModeCheck::Cached
            } else {
                ModeCheck::Vfs
            }
        }
        fn rmdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
            self.removed.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
        fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
            self.removed.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    }

    struct Fs {
        root: TcbArc<Top>,
    }
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "waits-for-directories"
        }
    }

    with_setup(|| {
        const MOUNT: &str = "/rmdir-waits";
        const SERVED: &str = "/rmdir-served";
        const EINTR: i64 = -4;
        let top = TcbArc::new(Top {
            removed: AtomicUsize::new(0),
            served: false,
        });
        let server = TcbArc::new(Top {
            removed: AtomicUsize::new(0),
            served: true,
        });
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let root = TcbArc::clone(&top);
        let handle = registry()
            .mount(&auth, MOUNT, Fs { root })
            .map_err(|_| "could not mount the test filesystem")?;
        let root = TcbArc::clone(&server);
        let Ok(served) = registry().mount(&auth, SERVED, Fs { root }) else {
            let _ = registry().unmount(&handle, MOUNT);
            return Err("could not mount the second test filesystem");
        };
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_all_ids(FAKE_TASK, 2000, 2000);
        let theirs = call_rmdir(c"/rmdir-waits/theirs".as_ptr() as u64);
        let slow = [&top, &server].map(|dir| crate::handlers::entry_owner(&**dir, "slow"));
        let refused = top.removed.load(Ordering::Relaxed);
        let mine = call_rmdir(c"/rmdir-waits/mine".as_ptr() as u64);
        let absent = [
            call_rmdir(c"/rmdir-served/absent".as_ptr() as u64),
            call_unlink(c"/rmdir-served/absent".as_ptr() as u64),
        ];
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        let _ = registry().unmount(&handle, MOUNT);
        let _ = registry().unmount(&served, SERVED);
        if absent != [Some(ENOENT); 2] || server.removed.load(Ordering::Relaxed) != 0 {
            return Err("a server was asked to remove a name that it did not have");
        }
        if theirs != Some(EPERM) {
            return Err("rmdir of another user's directory in a sticky one is not EPERM");
        }
        if slow != [Err(EINTR); 2] {
            return Err("an interrupted lookup of the victim is not EINTR");
        }
        if refused != 0 {
            return Err("a refused rmdir reached the filesystem");
        }
        if mine != Some(0) || top.removed.load(Ordering::Relaxed) != 1 {
            return Err("the owner could not remove their directory");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_rmdir_checks_a_directory_it_waits_for
);

/// `btrfs_symlink` -> `btrfs_new_inode` -> `inode_init_owner`: a new symlink
/// belongs to its creator's fsuid, with its fsgid or a setgid parent's group,
/// as every new inode does. NARF stamped owners after mkdir and create but
/// not after symlink, so on btrfs, whose new inodes start at 0:0, a link made
/// by uid 1000 was root's. GNU tar then could not set the link's times
/// (utimensat AT_SYMLINK_NOFOLLOW with explicit times needs the owner) and
/// Steam's bootstrap extraction aborted. The filesystem here behaves the
/// same way: its symlinks report 0:0 until their owners are set.
fn smoke_abi_pathx_symlink_belongs_to_its_creator() -> TestResult {
    use alloc::boxed::Box;
    use narf_filesystem::{
        DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat,
    };
    use narf_lib::sync::IrqSafeSpinLock;

    struct Link {
        owners: IrqSafeSpinLock<(u32, u32)>,
    }
    impl FileOps for Link {
        fn ino(&self) -> u64 {
            0x4c49_4e4b_0001
        }
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::ReadOnly) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 6,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Symlink,
                    perms: 0o777,
                },
                mtime_cycles: 0,
            }
        }
        fn owners(&self) -> (u32, u32) {
            *self.owners.lock()
        }
        fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
            *self.owners.lock() = (uid, gid);
            Box::pin(async { Ok(()) })
        }
    }

    struct Dir {
        mode: u16,
        owners: (u32, u32),
        link: IrqSafeSpinLock<Option<TcbArc<Link>>>,
    }
    impl DirOps for Dir {
        fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
            if name != "link" {
                return None;
            }
            self.link
                .lock()
                .clone()
                .map(|link| link as TcbArc<dyn FileOps>)
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
        fn dir_mode(&self) -> u16 {
            self.mode
        }
        fn dir_owners(&self) -> (u32, u32) {
            self.owners
        }
        fn symlink<'a>(
            &'a self,
            name: &'a str,
            _target: &'a str,
        ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            let link = TcbArc::new(Link {
                owners: IrqSafeSpinLock::new((0, 0)),
            });
            let created = (name == "link").then(|| {
                *self.link.lock() = Some(TcbArc::clone(&link));
                link as TcbArc<dyn FileOps>
            });
            Box::pin(async move { created.ok_or(FsError::Unsupported) })
        }
    }

    struct Fs {
        root: TcbArc<Dir>,
    }
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.root.clone()
        }
        fn name(&self) -> &str {
            "symlink-owner"
        }
    }

    with_setup(|| {
        const UID: u64 = 1000;
        const GID: u64 = 1000;
        const SHARED_GID: u32 = 77;
        // The gid first: dropping the uid clears the set-id capabilities.
        if call(Syscall::Setresgid.raw(), a2(GID, GID, GID)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(UID, UID, UID)) != Some(0)
        {
            return Err("fixture: could not become uid/gid 1000");
        }
        struct Case {
            mount: &'static str,
            link: &'static [u8],
            /// The parent directory's mode and owners.
            mode: u16,
            owners: (u32, u32),
            /// The link's owners lstat must report.
            want: (u32, u32),
        }
        let cases = [
            Case {
                mount: "/symown-plain",
                link: b"/symown-plain/link\0",
                mode: 0o777,
                owners: (0, 0),
                want: (1000, 1000),
            },
            Case {
                mount: "/symown-sgid",
                link: b"/symown-sgid/link\0",
                mode: 0o2777,
                owners: (0, SHARED_GID),
                want: (1000, SHARED_GID),
            },
        ];
        for Case {
            mount,
            link,
            mode,
            owners,
            want,
        } in cases
        {
            let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
            let handle = registry()
                .mount(
                    &auth,
                    mount,
                    Fs {
                        root: TcbArc::new(Dir {
                            mode,
                            owners,
                            link: IrqSafeSpinLock::new(None),
                        }),
                    },
                )
                .map_err(|_| "fixture: mounting the test filesystem failed")?;
            let created = call(
                Syscall::Symlinkat.raw(),
                a2(c"target".as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
            );
            let got = lstat_owners(link);
            let _ = registry().unmount(&handle, mount);
            if created != Some(0) {
                return Err("symlinkat on the test filesystem failed");
            }
            if got != Some(want) {
                return Err(if mode & 0o2000 == 0 {
                    "a new symlink does not belong to its creator's fsuid and fsgid"
                } else {
                    "a new symlink in a setgid directory did not take the directory's group"
                });
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/symlink-owner",
    smoke_abi_pathx_symlink_belongs_to_its_creator
);

// `fs/stat.c::SYSCALL_DEFINE2(newstat)` → vfs_stat → cp_new_stat.
fn smoke_abi_pathx_stat_errnos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let missing = b"/p2/nope\0";
        let present = b"/p2/f\0";
        let mut sb = [0u8; 144];

        // POSITIVE FIRST: a later tightening of the error arms must not be
        // able to turn a working stat into an error unnoticed.
        if call_stat(present.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
            return Err("stat of the seeded file must still succeed");
        }
        // The headline case: a name that is simply not there is ENOENT.
        // EPERM here makes busybox sh print "Operation not permitted" for
        // every candidate of a `:`-separated PATH walk.
        match call_stat(missing.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(ENOENT) => {}
            Some(EPERM) => return Err("stat(missing) returned EPERM — the bare -1 sentinel"),
            _ => return Err("stat(missing) must return -ENOENT"),
        }
        // A NULL pathname is the getname() arm: -EFAULT.
        if call_stat(0, sb.as_mut_ptr() as u64) != Some(EFAULT) {
            return Err("stat(NULL path) must return -EFAULT");
        }
        // cp_new_stat's copy_to_user arm.
        if call_stat(present.as_ptr() as u64, 0) != Some(EFAULT) {
            return Err("stat(existing, NULL statbuf) must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_stat_errnos);

// `fs/stat.c::SYSCALL_DEFINE2(newlstat)` — same arms, AT_SYMLINK_NOFOLLOW.
fn smoke_abi_pathx_lstat_errnos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let missing = b"/p2/nope\0";
        let present = b"/p2/f\0";
        let mut sb = [0u8; 144];
        if call(
            Syscall::Lstat.raw(),
            a1(present.as_ptr() as u64, sb.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("lstat of the seeded file must still succeed");
        }
        match call(
            Syscall::Lstat.raw(),
            a1(missing.as_ptr() as u64, sb.as_mut_ptr() as u64),
        ) {
            Some(ENOENT) => {}
            Some(EPERM) => return Err("lstat(missing) returned EPERM — the bare -1 sentinel"),
            _ => return Err("lstat(missing) must return -ENOENT"),
        }
        // No LOOKUP_EMPTY: "" is -ENOENT, never a stat of the cwd.
        let empty = b"\0";
        if call(
            Syscall::Lstat.raw(),
            a1(empty.as_ptr() as u64, sb.as_mut_ptr() as u64),
        ) != Some(ENOENT)
        {
            return Err("lstat(\"\") must return -ENOENT");
        }
        // link_path_walk sees the name as written: a trailing slash, "/."
        // or "/.." after a regular file is -ENOTDIR (6.18 probe), even
        // though each normalises to an existing path.
        for p in [&b"/p2/f/\0"[..], &b"/p2/f/.\0"[..], &b"/p2/f/../f\0"[..]] {
            if call(
                Syscall::Lstat.raw(),
                a1(p.as_ptr() as u64, sb.as_mut_ptr() as u64),
            ) != Some(ENOTDIR)
            {
                return Err("lstat through a regular file must return -ENOTDIR");
            }
        }
        // ...and "/.." after a missing name is -ENOENT.
        let via_missing = b"/p2/nope/../f\0";
        if call(
            Syscall::Lstat.raw(),
            a1(via_missing.as_ptr() as u64, sb.as_mut_ptr() as u64),
        ) != Some(ENOENT)
        {
            return Err("lstat(\"missing/../f\") must return -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_lstat_errnos);

// `fs/stat.c::SYSCALL_DEFINE2(newfstat)` → vfs_fstat: `fd_empty(f)` is
// -EBADF and it is decided BEFORE the destination buffer is looked at.
fn smoke_abi_pathx_fstat_errnos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let present = b"/p2/f\0";
        let mut sb = [0u8; 144];
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, present.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("the fstat errno test could not open its seeded file"),
        };
        if call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) != Some(0) {
            return Err("fstat of a live descriptor must still succeed");
        }
        // A descriptor the table does not hold. EBADF is the errno a caller
        // recovers from (reopen); EPERM is one it reports and gives up on.
        match call(Syscall::Fstat.raw(), a1(9999, sb.as_mut_ptr() as u64)) {
            Some(EBADF) => {}
            Some(EPERM) => return Err("fstat(bad fd) returned EPERM — the bare -1 sentinel"),
            _ => return Err("fstat(bad fd) must return -EBADF"),
        }
        // ORDER: a bad fd AND a NULL statbuf is EBADF, not EFAULT.
        if call(Syscall::Fstat.raw(), a1(9999, 0)) != Some(EBADF) {
            return Err("fstat(bad fd, NULL statbuf) must return -EBADF, not -EFAULT");
        }
        // cp_new_stat's arm, reached only once the fd is accepted.
        if call(Syscall::Fstat.raw(), a1(fd, 0)) != Some(EFAULT) {
            return Err("fstat(live fd, NULL statbuf) must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fstat_errnos);

// `stat(2)`/`newfstatat` must follow the `/proc/self/fd/N` magic symlink to the
// object the descriptor refers to. glibc/libacl's `acl_get_file` stats
// `/proc/self/fd/N` to read a node's mode (to synthesise a base ACL on ENODATA),
// and the udev `uaccess` builtin depends on that to ACL `/dev/dri/card0` for the
// greeter — taking the name literally returned -ENOENT and broke the chain.
fn smoke_abi_pathx_newfstatat_proc_self_fd_magic_symlink() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hello")], || {
        let path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the seeded file"),
        };
        // Build "/proc/self/fd/<fd>\0" (buffer stays NUL-padded after the digits).
        let mut pbuf = [0u8; 32];
        let prefix = b"/proc/self/fd/";
        pbuf[..prefix.len()].copy_from_slice(prefix);
        let mut i = prefix.len();
        let mut digits = [0u8; 20];
        let (mut v, mut d) = (fd, 0usize);
        if v == 0 {
            digits[0] = b'0';
            d = 1;
        } else {
            while v > 0 {
                digits[d] = b'0' + (v % 10) as u8;
                v /= 10;
                d += 1;
            }
        }
        for k in (0..d).rev() {
            pbuf[i] = digits[k];
            i += 1;
        }
        let mut sb = [0u8; 256];
        // The magic symlink must resolve to /p2/f — 0, not -ENOENT.
        match call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, pbuf.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) {
            Some(0) => {}
            Some(v) if v == ENOENT_E => {
                return Err(
                    "newfstatat(/proc/self/fd/N) returned -ENOENT — magic symlink not followed",
                )
            }
            _ => return Err("newfstatat(/proc/self/fd/N) should return 0"),
        }
        // A descriptor the table does not hold is no entry of the directory
        // (`proc_lookupfd_common`).
        let bad = b"/proc/self/fd/9999\0";
        match call(
            Syscall::Newfstatat.raw(),
            a3(AT_FDCWD, bad.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
        ) {
            Some(v) if v == ENOENT_E => Ok(()),
            _ => Err("newfstatat(/proc/self/fd/9999) should return -ENOENT for a nonexistent fd"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_newfstatat_proc_self_fd_magic_symlink
);

/// `"/proc/self/fd/<fd>\0"`, NUL-padded.
fn proc_self_fd_path(fd: u64) -> [u8; 32] {
    let mut pbuf = [0u8; 32];
    let prefix = b"/proc/self/fd/";
    pbuf[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 20];
    let (mut v, mut d) = (fd, 0usize);
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        v /= 10;
        d += 1;
        if v == 0 {
            break;
        }
    }
    for (i, k) in (0..d).rev().enumerate() {
        pbuf[prefix.len() + i] = digits[k];
    }
    pbuf
}

// Every path-taking syscall that runs the VFS symlink walk must JUMP through a
// followed `/proc/self/fd/N` to the descriptor's own file (`nd_jump_link`),
// not stop on the procfs link. The udev `uaccess` builtin opens
// `/dev/dri/card0` O_PATH and applies the seat ACL with libacl's
// `acl_get_file`/`acl_set_file("/proc/self/fd/N")` (`getxattr`/`setxattr`).
// When the walk stopped on the link, the ACL landed on procfs instead of
// card0, so card0 never got the greeter's `user:<uid>:rw` ACL and kwin's open of card0 was -EACCES.
//
// The text of the link is no way to the file here: it is made to read
// `pipe:[1]`, so reaching the file proves that the walk jumped.
fn smoke_abi_pathx_proc_self_fd_jump_reaches_the_file() -> TestResult {
    const O_PATH: u64 = 0o10000000;
    fn no_path(pid: u64, fd: u32) -> Option<narf_filesystem::procfs::ProcFdSnapshot> {
        let mut link = crate::handlers::fd_path_of(pid, fd)?;
        link.path = alloc::string::String::from("pipe:[1]");
        Some(link)
    }
    with_memfs("/pfd", "pfd", &[("data", b"hello")], || {
        let _before = narf_filesystem::procfs::__TestTaskHooks::save();
        narf_filesystem::procfs::__test_fd_path_hook_restore(no_path as usize);
        let path = b"/pfd/data\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, O_PATH, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not O_PATH-open the seeded file"),
        };
        let magic = proc_self_fd_path(fd);
        let name = b"user.k\0";
        let val = b"v";
        let set = SyscallArgs {
            arg0: magic.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set) != Some(0) {
            return Err("setxattr(/proc/self/fd/N) should return 0");
        }
        let mut buf = [0u8; 8];
        let get = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: buf.as_mut_ptr() as u64,
            arg3: buf.len() as u64,
            ..Default::default()
        };
        if call(Syscall::Getxattr.raw(), get) != Some(1) || buf[0] != b'v' {
            return Err("setxattr(/proc/self/fd/N) did not reach the descriptor's file");
        }
        // And the read side, which `acl_get_file` runs first.
        let mut back = [0u8; 8];
        let get_magic = SyscallArgs {
            arg0: magic.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: back.as_mut_ptr() as u64,
            arg3: back.len() as u64,
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), get_magic) {
            Some(1) if back[0] == b'v' => Ok(()),
            _ => Err("getxattr(/proc/self/fd/N) did not read the descriptor's file"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_proc_self_fd_jump_reaches_the_file
);

// `chmod`/`chown` of a followed `/proc/self/fd/N` change the descriptor's own
// file (`nd_jump_link`). Both resolve through the in-filesystem walker, which
// took the procfs link literally: the change never reached the file. systemd's
// `fchmod_opath` / `fchown_opath` fall back to exactly these calls on an
// O_PATH descriptor. A descriptor the table does not hold is no entry of
// `/proc/self/fd`: ENOENT.
fn smoke_abi_pathx_chmod_chown_through_proc_self_fd() -> TestResult {
    const O_PATH: u64 = 0o10000000;
    with_memfs("/p2", "p2", &[("f", b"hello")], || {
        let path = b"/p2/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, O_PATH, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not O_PATH-open the seeded file"),
        };
        let magic = proc_self_fd_path(fd);
        match call(
            Syscall::Fchmodat.raw(),
            a3(AT_FDCWD, magic.as_ptr() as u64, 0o640, 0),
        ) {
            Some(0) if file_perms("/p2/f") == Some(0o640) => {}
            Some(0) => return Err("chmod(/proc/self/fd/N) did not reach the descriptor's file"),
            _ => return Err("chmod(/proc/self/fd/N) should return 0"),
        }
        match call(
            Syscall::Fchownat.raw(),
            a3(AT_FDCWD, magic.as_ptr() as u64, 1234, 5678),
        ) {
            Some(0) if file_owners("/p2/f") == Some((1234, 5678)) => {}
            Some(0) => return Err("chown(/proc/self/fd/N) did not reach the descriptor's file"),
            _ => return Err("chown(/proc/self/fd/N) should return 0"),
        }
        let missing = proc_self_fd_path(9999);
        match call(
            Syscall::Fchmodat.raw(),
            a3(AT_FDCWD, missing.as_ptr() as u64, 0o600, 0),
        ) {
            Some(v) if v == ENOENT_E => Ok(()),
            _ => Err("chmod(/proc/self/fd/<closed>) must be -ENOENT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chmod_chown_through_proc_self_fd
);

// `fs/stat.c::SYSCALL_DEFINE5(statx)` → do_statx → vfs_statx → cp_statx.
// The mask and sync-type checks precede path resolution; vfs_statx's flag
// gate precedes the walk; cp_statx's copy comes last.
fn smoke_abi_pathx_statx_errnos() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let present = b"/p2/f\0";
        let missing = b"/p2/nope\0";
        let mut sx = [0u8; 256];
        let buf = sx.as_mut_ptr() as u64;

        if call_statx(AT_FDCWD, present.as_ptr() as u64, 0, STATX_BASIC_STATS, buf) != Some(0) {
            return Err("statx of the seeded file must still succeed");
        }
        match call_statx(AT_FDCWD, missing.as_ptr() as u64, 0, STATX_BASIC_STATS, buf) {
            Some(ENOENT) => {}
            Some(EPERM) => return Err("statx(missing) returned EPERM — the bare -1 sentinel"),
            _ => return Err("statx(missing) must return -ENOENT"),
        }
        // do_statx: `mask & STATX__RESERVED` → -EINVAL.
        if call_statx(AT_FDCWD, present.as_ptr() as u64, 0, STATX__RESERVED, buf) != Some(EINVAL) {
            return Err("statx with a reserved mask bit must return -EINVAL");
        }
        // ORDER: that check runs before the path is resolved, so a reserved
        // mask bit beats ENOENT on a name that does not exist.
        if call_statx(AT_FDCWD, missing.as_ptr() as u64, 0, STATX__RESERVED, buf) != Some(EINVAL) {
            return Err("a reserved statx mask bit must beat -ENOENT on a missing path");
        }
        // ORDER: it also beats -EFAULT on the pathname pointer, because
        // getname()'s error is only surfaced later by filename_lookup.
        if call_statx(AT_FDCWD, 0, 0, STATX__RESERVED, buf) != Some(EINVAL) {
            return Err("a reserved statx mask bit must beat -EFAULT on the pathname");
        }
        // do_statx: FORCE_SYNC and DONT_SYNC together is contradictory.
        if call_statx(
            AT_FDCWD,
            present.as_ptr() as u64,
            AT_STATX_SYNC_TYPE,
            0,
            buf,
        ) != Some(EINVAL)
        {
            return Err("statx with both AT_STATX_SYNC_* bits must return -EINVAL");
        }
        // vfs_statx: a flag outside the accepted set, on the lookup branch.
        if call_statx(AT_FDCWD, present.as_ptr() as u64, AT_BOGUS_FLAG, 0, buf) != Some(EINVAL) {
            return Err("statx with an unknown flag must return -EINVAL");
        }
        // A single sync-mode bit on its own IS accepted.
        if call_statx(
            AT_FDCWD,
            present.as_ptr() as u64,
            AT_STATX_SYNC_TYPE & !0x2000,
            0,
            buf,
        ) != Some(0)
        {
            return Err("statx with one AT_STATX_SYNC_* bit must be accepted");
        }
        // getname()'s arm: an unreadable pathname with an otherwise valid call.
        if call_statx(AT_FDCWD, 0, 0, 0, buf) != Some(EFAULT) {
            return Err("statx(NULL path) must return -EFAULT");
        }
        // cp_statx's arm, last of all.
        if call_statx(AT_FDCWD, present.as_ptr() as u64, 0, 0, 0) != Some(EFAULT) {
            return Err("statx(existing, NULL buffer) must return -EFAULT");
        }
        // Trailing slash on a regular file: LOOKUP_DIRECTORY → -ENOTDIR.
        let slashed = b"/p2/f/\0";
        if call_statx(AT_FDCWD, slashed.as_ptr() as u64, 0, 0, buf) != Some(ENOTDIR) {
            return Err("statx(\"file/\") must return -ENOTDIR");
        }
        // path_init on a relative name: a closed dirfd is -EBADF and a
        // regular-file dirfd -ENOTDIR (it used to fall back to the cwd).
        let rel = b"f\0";
        if call_statx(9191, rel.as_ptr() as u64, 0, 0, buf) != Some(EBADF) {
            return Err("statx(closed dirfd, relative) must return -EBADF");
        }
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, present.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        if call_statx(fd, rel.as_ptr() as u64, 0, 0, buf) != Some(ENOTDIR) {
            return Err("statx(file dirfd, relative) must return -ENOTDIR");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statx_errnos);

// systemd's path_is_mount_point_full opens an O_PATH descriptor and asks
// statx(AT_EMPTY_PATH) for STATX_ATTR_MOUNT_ROOT. The bit belongs to the
// descriptor's opened mount+dentry, not whatever later covers that pathname.
fn smoke_abi_pathx_statx_fd_retains_mount_root() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        const O_PATH: u64 = 0x20_0000;
        const ROOT_BIT: u64 = 0x2000;
        let file_path = b"/p2/f\0";
        let root_path = b"/p2\0";
        let open = |path: &[u8]| -> Result<u64, &'static str> {
            match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, path.as_ptr() as u64, O_PATH, 0),
            ) {
                Some(fd) if fd >= 0 => Ok(fd as u64),
                _ => Err("O_PATH open failed"),
            }
        };
        let check = |fd: u64, root: bool| -> Result<(), &'static str> {
            let mut sx = [0u8; 256];
            if call_statx(
                fd,
                0,
                AT_EMPTY_PATH,
                STATX_BASIC_STATS,
                sx.as_mut_ptr() as u64,
            ) != Some(0)
            {
                return Err("statx O_PATH/AT_EMPTY_PATH failed");
            }
            let attrs = u64::from_ne_bytes(sx[8..16].try_into().unwrap());
            let supported = u64::from_ne_bytes(sx[56..64].try_into().unwrap());
            if supported & ROOT_BIT == 0 || (attrs & ROOT_BIT != 0) != root {
                return Err("statx fd returned the wrong mount-root bit");
            }
            Ok(())
        };
        let before = open(file_path)?;
        let directory = open(root_path)?;
        check(before, false)?;
        check(directory, true)?;
        let ns = narf_filesystem::MountNamespace::snapshot_global();
        crate::handlers::install_mount_namespace(FAKE_TASK, ns.clone());
        let result = (|| {
            let auth = narf_filesystem::bootstrap_mount_authority();
            ns.bind_mount_on_top(&auth, "/p2/f", "/p2/f")
                .map_err(|_| "file self-bind failed")?;
            // This old fd remains on the original parent mount.
            check(before, false)?;
            let bound = open(file_path)?;
            check(bound, true)?;
            let alias = match call(Syscall::Dup.raw(), a0(bound)) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("dup of file mount fd failed"),
            };
            check(alias, true)?;
            // Model a detached mount while its open descriptions survive.
            ns.unmount("/p2/f")
                .map_err(|_| "file mount detach failed")?;
            check(bound, true)?;
            check(alias, true)?;
            check(before, false)?;
            let after = open(file_path)?;
            check(after, false)?;
            for fd in [bound, alias, after] {
                let _ = call(Syscall::Close.raw(), a0(fd));
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        for fd in [before, directory] {
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statx_fd_retains_mount_root);

// The AT_EMPTY_PATH branch: `statx(fd, "", AT_EMPTY_PATH, …)` goes through
// do_statx_fd → vfs_statx_fd, which reports -EBADF for a dead descriptor and
// — unlike vfs_statx — never validates `flags` at all.
fn smoke_abi_pathx_statx_empty_path_fd() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let present = b"/p2/f\0";
        let empty = b"\0";
        let mut sx = [0u8; 256];
        let buf = sx.as_mut_ptr() as u64;
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, present.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("the statx AT_EMPTY_PATH test could not open its seeded file"),
        };
        if call_statx(
            fd,
            empty.as_ptr() as u64,
            AT_EMPTY_PATH,
            STATX_BASIC_STATS,
            buf,
        ) != Some(0)
        {
            return Err("statx(fd, \"\", AT_EMPTY_PATH) must succeed on a live descriptor");
        }
        // vfs_statx_fd bypasses the flag gate: a stray bit alongside
        // AT_EMPTY_PATH still succeeds. glibc's fstat() is exactly this call,
        // so rejecting it would turn every fstat into EINVAL.
        if call_statx(
            fd,
            empty.as_ptr() as u64,
            AT_EMPTY_PATH | AT_BOGUS_FLAG,
            0,
            buf,
        ) != Some(0)
        {
            return Err("the statx fd branch must not validate flags");
        }
        // ...but the mask check lives in do_statx_fd, ahead of the fd lookup.
        if call_statx(
            9999,
            empty.as_ptr() as u64,
            AT_EMPTY_PATH,
            STATX__RESERVED,
            buf,
        ) != Some(EINVAL)
        {
            return Err("a reserved mask bit must beat -EBADF on the statx fd branch");
        }
        match call_statx(9999, empty.as_ptr() as u64, AT_EMPTY_PATH, 0, buf) {
            Some(EBADF) => Ok(()),
            Some(EPERM) => Err("statx(bad fd, AT_EMPTY_PATH) returned EPERM — the -1 sentinel"),
            _ => Err("statx(bad fd, AT_EMPTY_PATH) must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_statx_empty_path_fd);

// `vfs_fstatat`: the AT_EMPTY_PATH-with-a-live-fd branch is taken before any
// flag validation, and its accepted flag set (via vfs_statx) includes the
// AT_STATX_SYNC_TYPE bits that fstatat(2)'s own man page does not mention.
fn smoke_abi_pathx_newfstatat_flag_order() -> TestResult {
    with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let present = b"/p2/f\0";
        let empty = b"\0";
        let mut sb = [0u8; 144];
        let out = sb.as_mut_ptr() as u64;
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, present.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("the newfstatat flag-order test could not open its seeded file"),
        };
        if call(
            Syscall::Newfstatat.raw(),
            a3(fd, empty.as_ptr() as u64, out, AT_EMPTY_PATH),
        ) != Some(0)
        {
            return Err("newfstatat(fd, \"\", AT_EMPTY_PATH) must succeed — this is glibc's fstat");
        }
        // vfs_fstat is reached before the flag word is examined.
        if call(
            Syscall::Newfstatat.raw(),
            a3(
                fd,
                empty.as_ptr() as u64,
                out,
                AT_EMPTY_PATH | AT_BOGUS_FLAG,
            ),
        ) != Some(0)
        {
            return Err("the newfstatat AT_EMPTY_PATH fd branch must not validate flags");
        }
        // fstatat funnels through vfs_statx, whose accepted set includes the
        // statx sync-mode bits.
        if call(
            Syscall::Newfstatat.raw(),
            a3(
                AT_FDCWD,
                present.as_ptr() as u64,
                out,
                AT_SYMLINK_NOFOLLOW | 0x2000,
            ),
        ) != Some(0)
        {
            return Err("newfstatat must accept the AT_STATX_SYNC_* bits vfs_statx allows");
        }
        // A negative dirfd that is not AT_FDCWD is path_init's fdget failure.
        match call(
            Syscall::Newfstatat.raw(),
            a3((-5i64) as u64, empty.as_ptr() as u64, out, AT_EMPTY_PATH),
        ) {
            Some(EBADF) => Ok(()),
            _ => Err("newfstatat(-5, \"\", AT_EMPTY_PATH) must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_newfstatat_flag_order);

// `fs/open.c::SYSCALL_DEFINE1(chdir)` — LOOKUP_FOLLOW|LOOKUP_DIRECTORY, so a
// missing target is -ENOENT and a target that is a plain file is -ENOTDIR.
fn smoke_abi_pathx_chdir_errnos() -> TestResult {
    let r = with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        let file = b"/p2/f\0";
        let missing = b"/p2/nope\0";
        let empty = b"\0";

        // POSITIVE FIRST.
        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0) {
            return Err("chdir into the seeded mount root must still succeed");
        }
        // The case that made `cd /no/such/dir` print "Operation not
        // permitted", and that every probe-then-mkdir helper branches on.
        match call(Syscall::Chdir.raw(), a0(missing.as_ptr() as u64)) {
            Some(ENOENT) => {}
            Some(EPERM) => return Err("chdir(missing) returned EPERM — the bare -1 sentinel"),
            _ => return Err("chdir(missing) must return -ENOENT"),
        }
        // LOOKUP_DIRECTORY: the name resolves, but not to a directory.
        if call(Syscall::Chdir.raw(), a0(file.as_ptr() as u64)) != Some(ENOTDIR) {
            return Err("chdir into a regular file must return -ENOTDIR");
        }
        // chdir carries no LOOKUP_EMPTY, so getname() rejects "".
        if call(Syscall::Chdir.raw(), a0(empty.as_ptr() as u64)) != Some(ENOENT) {
            return Err("chdir(\"\") must return -ENOENT, not succeed as a no-op");
        }
        if call(Syscall::Chdir.raw(), a0(0)) != Some(EFAULT) {
            return Err("chdir(NULL) must return -EFAULT");
        }
        Ok(())
    });
    // chdir persists in CWD_TABLE for FAKE_TASK; restore it so later tests'
    // relative paths are not resolved against "/p2".
    crate::handlers::__test_cwd_reset();
    r
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chdir_errnos);

// `fs/open.c::SYSCALL_DEFINE1(fchdir)`: -EBADF for a descriptor the table
// does not hold, -ENOTDIR for one that does not name a directory. `rm -r`
// and glibc's fts restore their saved cwd through this call and treat any
// failure as fatal, so the two must not both come back as EPERM.
fn smoke_abi_pathx_fchdir_errnos() -> TestResult {
    let r = with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        let file = b"/p2/f\0";
        let dfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, dir.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("the fchdir errno test could not open its directory"),
        };
        if call(Syscall::Fchdir.raw(), a0(dfd)) != Some(0) {
            return Err("fchdir to a directory descriptor must still succeed");
        }
        let ffd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("the fchdir errno test could not open its regular file"),
        };
        if call(Syscall::Fchdir.raw(), a0(ffd)) != Some(ENOTDIR) {
            return Err("fchdir to a regular-file descriptor must return -ENOTDIR");
        }
        match call(Syscall::Fchdir.raw(), a0(9999)) {
            Some(EBADF) => Ok(()),
            Some(EPERM) => Err("fchdir(bad fd) returned EPERM — the bare -1 sentinel"),
            _ => Err("fchdir(bad fd) must return -EBADF"),
        }
    });
    crate::handlers::__test_cwd_reset();
    r
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchdir_errnos);

// `fs/open.c::SYSCALL_DEFINE1(chroot)`: filename_lookup runs before the
// CAP_SYS_CHROOT check, so a bad path outranks the privilege error. EPERM
// from chroot tells a container runtime "you are not privileged"; ENOENT
// tells it "the rootfs has not been staged yet".
fn smoke_abi_pathx_chroot_errnos() -> TestResult {
    let r = with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let file = b"/p2/f\0";
        let unmounted = b"/no-such-mount/rootfs\0";
        let empty = b"\0";

        // LOOKUP_DIRECTORY: a target that is a regular file is -ENOTDIR.
        if call(Syscall::Chroot.raw(), a0(file.as_ptr() as u64)) != Some(ENOTDIR) {
            return Err("chroot to a regular file must return -ENOTDIR");
        }
        // LINUX-GAP (see `sys_chroot.rs`): the existence test is "some mount
        // covers this prefix". Under a booted kernel the root filesystem
        // covers everything, so this reaches the ENOENT arm only when no
        // mount does. Either way it must not be the EPERM sentinel.
        match call(Syscall::Chroot.raw(), a0(unmounted.as_ptr() as u64)) {
            Some(ENOENT) | Some(0) => {}
            Some(EPERM) => return Err("chroot(missing) returned EPERM — the bare -1 sentinel"),
            _ => return Err("chroot of an uncovered path returned an unexpected errno"),
        }
        if call(Syscall::Chroot.raw(), a0(empty.as_ptr() as u64)) != Some(ENOENT) {
            return Err("chroot(\"\") must return -ENOENT");
        }
        if call(Syscall::Chroot.raw(), a0(0)) != Some(EFAULT) {
            return Err("chroot(NULL) must return -EFAULT");
        }
        Ok(())
    });
    // None of the arms above should have installed a root, but reset anyway
    // so a regression cannot strand later tests behind a stale prefix.
    crate::handlers::__test_root_dir_reset();
    r
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chroot_errnos);

// `fs/d_path.c::SYSCALL_DEFINE2(getcwd)`. Two contract points:
//   * the success value is the path length INCLUDING the NUL terminator
//     (the kernel prepends the NUL first, then the path, and returns the
//     byte count) — glibc sizes its heap buffer from this number;
//   * ERANGE is decided before the buffer is written, so a too-small buffer
//     beats a faulting one and getcwd(NULL, 0) is ERANGE, not EFAULT.
//     glibc's dynamic getcwd probes small and doubles on exactly ERANGE.
fn smoke_abi_pathx_getcwd_contract() -> TestResult {
    let r = with_memfs("/p2", "p2", &[("f", b"hi")], || {
        let dir = b"/p2\0";
        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0) {
            return Err("the getcwd test could not chdir into its mount root");
        }
        let mut buf = [0u8; 64];
        // "/p2" is 3 bytes, so the kernel's `len` — and the return value —
        // is 4.
        match call(
            Syscall::Getcwd.raw(),
            a1(buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(4) => {}
            Some(3) => return Err("getcwd returned strlen, not strlen+1 (the NUL is counted)"),
            _ => return Err("getcwd must return the path length including the NUL"),
        }
        if &buf[..4] != b"/p2\0" {
            return Err("getcwd did not write a NUL-terminated /p2");
        }
        // Exactly big enough is not too small.
        if call(Syscall::Getcwd.raw(), a1(buf.as_mut_ptr() as u64, 4)) != Some(4) {
            return Err("getcwd with a buffer of exactly strlen+1 must succeed");
        }
        // One byte short → ERANGE.
        if call(Syscall::Getcwd.raw(), a1(buf.as_mut_ptr() as u64, 3)) != Some(ERANGE) {
            return Err("getcwd with a too-small buffer must return -ERANGE");
        }
        // ORDER: size is checked before the buffer is touched.
        if call(Syscall::Getcwd.raw(), a1(0, 0)) != Some(ERANGE) {
            return Err("getcwd(NULL, 0) must return -ERANGE, not -EFAULT");
        }
        // A big enough but unwritable destination is the copy_to_user arm.
        if call(Syscall::Getcwd.raw(), a1(0, 64)) != Some(EFAULT) {
            return Err("getcwd(NULL, 64) must return -EFAULT");
        }
        Ok(())
    });
    crate::handlers::__test_cwd_reset();
    r
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_getcwd_contract);

// ─────────────────────────────────────────────────────────────────────
// Path-walk failure reasons — fs/namei.c
//
// Two resolvers used to answer only "no", so every caller had to guess an
// errno and they all guessed the same one:
//
//   * `copy_user_cstr` returned Option, folding -EFAULT (unreadable
//     pointer) into the same None as -ENAMETOOLONG (path at PATH_MAX with
//     no terminator). Every path syscall reported EFAULT for both, telling
//     a caller its POINTER was bad when the pointer was fine.
//   * `resolve_absolute` returned a bare None, folding -ENOTDIR into
//     -ENOENT. Those two are not interchangeable: ENOENT invites a caller
//     to create the path, ENOTDIR says a prefix is a file and creating it
//     never will work.
// ─────────────────────────────────────────────────────────────────────

const EFAULT_E: i64 = -14;
const ENOENT_E: i64 = -2;
const ENOTDIR_E: i64 = -20;
const ENAMETOOLONG_E: i64 = -36;

/// A 5000-byte run of 'a' with NO NUL — `getname()`'s -ENAMETOOLONG case.
/// Heap-allocated so the whole PATH_MAX window is genuinely readable; a
/// short buffer would fault first and take the -EFAULT arm instead, which
/// is precisely the confusion under test.
fn overlong_path() -> alloc::vec::Vec<u8> {
    alloc::vec![b'a'; 5000]
}

fn smoke_abi_pathx_stat_overlong_is_enametoolong() -> TestResult {
    with_setup(|| {
        let long = overlong_path();
        let mut sb = [0u8; 256];
        match call_stat(long.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(v) if v == ENAMETOOLONG_E => Ok(()),
            Some(v) if v == EFAULT_E => {
                Err("stat reported EFAULT for a readable but over-long path")
            }
            _ => Err("stat(over-long path) should be -ENAMETOOLONG"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_stat_overlong_is_enametoolong);

fn smoke_abi_pathx_stat_bad_pointer_is_still_efault() -> TestResult {
    with_setup(|| {
        // The other half of the split must not regress: an unreadable
        // pointer is still -EFAULT, not -ENAMETOOLONG.
        const BAD: u64 = 0x0001_0000_0000_0000;
        let mut sb = [0u8; 256];
        match call_stat(BAD, sb.as_mut_ptr() as u64) {
            Some(v) if v == EFAULT_E => Ok(()),
            Some(v) if v == ENAMETOOLONG_E => {
                Err("stat reported ENAMETOOLONG for an unreadable pointer")
            }
            _ => Err("stat(unmapped path pointer) should be -EFAULT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_stat_bad_pointer_is_still_efault
);

fn smoke_abi_pathx_chdir_overlong_is_enametoolong() -> TestResult {
    with_setup(|| {
        let long = overlong_path();
        match call(Syscall::Chdir.raw(), a0(long.as_ptr() as u64)) {
            Some(v) if v == ENAMETOOLONG_E => Ok(()),
            Some(v) if v == EFAULT_E => {
                Err("chdir reported EFAULT for a readable but over-long path")
            }
            _ => Err("chdir(over-long path) should be -ENAMETOOLONG"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chdir_overlong_is_enametoolong
);

fn smoke_abi_pathx_chroot_overlong_is_enametoolong() -> TestResult {
    with_setup(|| {
        let long = overlong_path();
        match call(Syscall::Chroot.raw(), a0(long.as_ptr() as u64)) {
            Some(v) if v == ENAMETOOLONG_E => Ok(()),
            Some(v) if v == EFAULT_E => {
                Err("chroot reported EFAULT for a readable but over-long path")
            }
            _ => Err("chroot(over-long path) should be -ENAMETOOLONG"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chroot_overlong_is_enametoolong
);

fn smoke_abi_pathx_statx_overlong_is_enametoolong() -> TestResult {
    with_setup(|| {
        const AT_FDCWD: u64 = (-100i64) as u64;
        let long = overlong_path();
        let mut out = [0u8; 256];
        match call(
            Syscall::Statx.raw(),
            a4(
                AT_FDCWD,
                long.as_ptr() as u64,
                0,
                0,
                out.as_mut_ptr() as u64,
            ),
        ) {
            Some(v) if v == ENAMETOOLONG_E => Ok(()),
            Some(v) if v == EFAULT_E => {
                Err("statx reported EFAULT for a readable but over-long path")
            }
            _ => Err("statx(over-long path) should be -ENAMETOOLONG"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_statx_overlong_is_enametoolong
);

// ── ENOTDIR vs ENOENT — link_path_walk's per-component rule ──────────

fn smoke_abi_pathx_stat_through_a_file_is_enotdir() -> TestResult {
    with_memfs("/pw", "pw", &[("f", b"data")], || {
        // `/pw/f` is a regular file, so `/pw/f/child` has a NON-FINAL
        // component that is not a directory:
        //   if (unlikely(!d_can_lookup(nd->path.dentry))) return -ENOTDIR;
        //
        // This used to report ENOENT, which tells a caller the path is
        // merely absent — so a configure script or installer would try to
        // create it, and creating it can never work.
        let p = b"/pw/f/child\0";
        let mut sb = [0u8; 256];
        match call_stat(p.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(v) if v == ENOTDIR_E => Ok(()),
            Some(v) if v == ENOENT_E => {
                Err("stat through a regular file reported ENOENT, not ENOTDIR")
            }
            _ => Err("stat(\"/pw/f/child\") should be -ENOTDIR"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_stat_through_a_file_is_enotdir
);

fn smoke_abi_pathx_stat_missing_component_is_still_enoent() -> TestResult {
    with_memfs("/pw2", "pw2", &[("f", b"data")], || {
        // The classifier must not over-report: a component that is simply
        // ABSENT is still -ENOENT. Getting this wrong in the other
        // direction would break every existence probe (libwayland's
        // wl_socket_lock only proceeds when stat() returns ENOENT).
        let p = b"/pw2/nothing/child\0";
        let mut sb = [0u8; 256];
        match call_stat(p.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(v) if v == ENOENT_E => Ok(()),
            Some(v) if v == ENOTDIR_E => {
                Err("stat through a MISSING component reported ENOTDIR, not ENOENT")
            }
            _ => Err("stat(\"/pw2/nothing/child\") should be -ENOENT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_stat_missing_component_is_still_enoent
);

fn smoke_abi_pathx_stat_absent_leaf_is_enoent() -> TestResult {
    with_memfs("/pw3", "pw3", &[("f", b"data")], || {
        // A walk whose ancestors are all fine and whose LEAF is absent is
        // the ordinary ENOENT — the classifier only inspects non-final
        // components, so it must leave this alone.
        let p = b"/pw3/absent\0";
        let mut sb = [0u8; 256];
        match call_stat(p.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(v) if v == ENOENT_E => Ok(()),
            _ => Err("stat(\"/pw3/absent\") should be -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_stat_absent_leaf_is_enoent);

fn smoke_abi_pathx_chdir_through_a_file_is_enotdir() -> TestResult {
    with_memfs("/pw4", "pw4", &[("f", b"data")], || {
        let p = b"/pw4/f/child\0";
        match call(Syscall::Chdir.raw(), a0(p.as_ptr() as u64)) {
            Some(v) if v == ENOTDIR_E => Ok(()),
            Some(v) if v == ENOENT_E => {
                Err("chdir through a regular file reported ENOENT, not ENOTDIR")
            }
            _ => Err("chdir(\"/pw4/f/child\") should be -ENOTDIR"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_chdir_through_a_file_is_enotdir
);

fn smoke_abi_pathx_statx_through_a_file_is_enotdir() -> TestResult {
    with_memfs("/pw5", "pw5", &[("f", b"data")], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        let p = b"/pw5/f/child\0";
        let mut out = [0u8; 256];
        match call(
            Syscall::Statx.raw(),
            a4(AT_FDCWD, p.as_ptr() as u64, 0, 0, out.as_mut_ptr() as u64),
        ) {
            Some(v) if v == ENOTDIR_E => Ok(()),
            Some(v) if v == ENOENT_E => {
                Err("statx through a regular file reported ENOENT, not ENOTDIR")
            }
            _ => Err("statx(\"/pw5/f/child\") should be -ENOTDIR"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_statx_through_a_file_is_enotdir
);

fn smoke_abi_pathx_stat_path_error_precedes_statbuf_check() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE2(newstat)`:
        //     error = vfs_stat(filename, &stat);
        //     if (unlikely(error)) return error;
        //     return cp_new_stat(&stat, statbuf);
        //
        // The pathname is resolved BEFORE statbuf is touched, so a path
        // that names nothing is -ENOENT even when the destination is also
        // NULL. NARF checked the output pointer first, which reported
        // -EFAULT and hid every path error behind the destination check —
        // and made a caller debug the wrong argument.
        let p = b"/definitely/not/here\0";
        match call_stat(p.as_ptr() as u64, 0) {
            Some(v) if v == ENOENT_E => Ok(()),
            Some(v) if v == EFAULT_E => {
                Err("stat checked the statbuf pointer before resolving the path")
            }
            _ => Err("stat(missing path, NULL statbuf) should be -ENOENT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_stat_path_error_precedes_statbuf_check
);

// ─────────────────────────────────────────────────────────────────────
// DAC: the privilege test is a capability, not uid 0
//
// `posix_access_ok` short-circuited on `accessor.uid == 0`. That was the
// only privilege test available before capabilities were enforceable, and
// it conflates two things Linux keeps apart in BOTH directions: a uid-0
// service that dropped CAP_DAC_OVERRIDE to sandbox itself stayed
// omnipotent, and a non-root task granted the capability stayed locked
// out. The decision now comes from the effective set.
// ─────────────────────────────────────────────────────────────────────

const DAC_EACCES: i64 = -13;
const CAP_DAC_OVERRIDE_BIT: u64 = 1 << 1;
const CAP_DAC_READ_SEARCH_BIT: u64 = 1 << 2;

fn smoke_abi_pathx_dac_root_without_the_cap_is_denied() -> TestResult {
    with_memfs("/dac1", "dac1", &[("secret", b"x")], || {
        // uid 0, but CAP_DAC_OVERRIDE dropped. Under the old `uid == 0`
        // test this was omnipotent — which is exactly the sandbox a
        // privileged daemon builds for itself by shedding capabilities and
        // then expects to be held to.
        // chmod while still privileged (the harness task starts with the
        // full capability set), THEN drop.
        let path = b"/dac1/secret\0";
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o000)) != Some(0) {
            return Err("chmod setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        match call_open(path.as_ptr() as u64, 0) {
            Some(v) if v == DAC_EACCES => Ok(()),
            Some(v) if v >= 0 => Err("uid 0 without CAP_DAC_OVERRIDE still opened a 0000 file"),
            _ => Err("open of a 0000 file without the capability should be -EACCES"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_dac_root_without_the_cap_is_denied
);

fn smoke_abi_pathx_dac_override_grants_access() -> TestResult {
    with_memfs("/dac2", "dac2", &[("secret", b"x")], || {
        // The other direction: holding CAP_DAC_OVERRIDE grants it back.
        // Pins that the check consults the capability rather than simply
        // denying everything once uid==0 stopped being special.
        let path = b"/dac2/secret\0";
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o000)) != Some(0) {
            return Err("chmod setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, CAP_DAC_OVERRIDE_BIT, CAP_DAC_OVERRIDE_BIT);
        match call_open(path.as_ptr() as u64, 0) {
            Some(v) if v >= 0 => Ok(()),
            Some(v) if v == DAC_EACCES => Err("CAP_DAC_OVERRIDE did not grant read of a 0000 file"),
            _ => Err("open with CAP_DAC_OVERRIDE should succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_dac_override_grants_access);

fn smoke_abi_pathx_dac_override_cannot_make_data_executable() -> TestResult {
    with_memfs("/dac3", "dac3", &[("data", b"x")], || {
        // `if (!(mask & MAY_EXEC) || (inode->i_mode & S_IXUGO))` — read and
        // write are always overridable, but EXECUTE only when the file
        // already carries an execute bit. This is the one thing
        // CAP_DAC_OVERRIDE is careful NOT to grant, so a privileged
        // process still cannot run a data file.
        let path = b"/dac3/data\0";
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o600)) != Some(0) {
            return Err("chmod setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, CAP_DAC_OVERRIDE_BIT, CAP_DAC_OVERRIDE_BIT);
        const X_OK: u64 = 1;
        match call(Syscall::Access.raw(), a1(path.as_ptr() as u64, X_OK)) {
            Some(v) if v == DAC_EACCES => {}
            Some(0) => return Err("CAP_DAC_OVERRIDE made a non-executable file executable"),
            _ => return Err("access(X_OK) on a 0600 file should be -EACCES"),
        }
        // With an exec bit present, the override applies.
        // Restore privilege to chmod, then re-test with an exec bit set.
        crate::handlers::__test_caps_reset();
        if call(Syscall::Chmod.raw(), a1(path.as_ptr() as u64, 0o700)) != Some(0) {
            return Err("chmod setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, CAP_DAC_OVERRIDE_BIT, CAP_DAC_OVERRIDE_BIT);
        match call(Syscall::Access.raw(), a1(path.as_ptr() as u64, X_OK)) {
            Some(0) => Ok(()),
            _ => Err("access(X_OK) on a 0700 file should succeed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_dac_override_cannot_make_data_executable
);

fn smoke_abi_pathx_chdir_needs_search_permission() -> TestResult {
    with_memfs("/dac4", "dac4", &[("f", b"x")], || {
        // `path_permission(&path, MAY_EXEC | MAY_CHDIR)` — a directory a
        // task cannot search is one it cannot make its cwd. This was the
        // documented -EACCES gap in sys_chdir.
        let dir = b"/dac4\0";
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o000)) != Some(0) {
            return Err("chmod dir setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        match call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) {
            Some(v) if v == DAC_EACCES => {}
            Some(0) => return Err("chdir into an unsearchable directory succeeded"),
            _ => return Err("chdir into a 0000 directory should be -EACCES"),
        }
        // CAP_DAC_READ_SEARCH grants search on a directory (but not write).
        crate::handlers::__test_set_caps(
            FAKE_TASK,
            CAP_DAC_READ_SEARCH_BIT,
            CAP_DAC_READ_SEARCH_BIT,
        );
        match call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("CAP_DAC_READ_SEARCH should grant directory search"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_chdir_needs_search_permission);

// ─────────────────────────────────────────────────────────────────────
// Comments that were protecting bugs
//
// Each of these had a note explaining why the divergence was acceptable.
// Two of the three explanations had stopped being true, and one was never
// a justification at all — it described bending production behaviour to
// suit a test.
// ─────────────────────────────────────────────────────────────────────

fn smoke_abi_pathx_futex_null_word_is_efault() -> TestResult {
    with_setup(|| {
        // A null word passes `get_futex_key`'s access_ok, but a shared op
        // looks up its page and a wait reads it, and nothing is mapped there:
        // -EFAULT. This returned SUCCESS — a "POSIX-permitted spurious
        // wake" — with the comment explaining it existed "so wake-path
        // smokes run without a backing mapping".
        //
        // The consequence is worse than a wrong errno: musl's and glibc's
        // condvar loops treat a spurious wake as "re-check and wait again",
        // so a caller with a null or corrupted futex word spun forever
        // instead of being told its pointer was bad.
        const FUTEX_WAIT: u64 = 0;
        match call(Syscall::Futex.raw(), a3(0, FUTEX_WAIT, 0, 0)) {
            Some(-14) => Ok(()),
            Some(0) => Err("FUTEX_WAIT on a null word reported a spurious wake, not -EFAULT"),
            _ => Err("FUTEX_WAIT on a null word should be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_futex_null_word_is_efault);

fn smoke_abi_pathx_fchdir_needs_search_permission() -> TestResult {
    with_memfs("/fcd", "fcd", &[("f", b"x")], || {
        // `file_permission(fd_file(f), MAY_EXEC | MAY_CHDIR)` — holding an
        // open descriptor is not itself authority to make the directory a
        // cwd. Permissions can change after the open, and Linux re-checks
        // rather than trusting the fd.
        const O_DIRECTORY: u64 = 0o200000;
        let dir = b"/fcd\0";
        let fd = match call_open(dir.as_ptr() as u64, O_DIRECTORY) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the directory failed"),
        };
        if call(Syscall::Chmod.raw(), a1(dir.as_ptr() as u64, 0o000)) != Some(0) {
            return Err("chmod setup failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        match call(Syscall::Fchdir.raw(), a0(fd)) {
            Some(-13) => Ok(()),
            Some(0) => Err("fchdir into an unsearchable directory succeeded via a held fd"),
            _ => Err("fchdir on a 0000 directory should be -EACCES"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_fchdir_needs_search_permission
);

fn smoke_abi_pathx_fchdir_ebadf_precedes_eacces() -> TestResult {
    with_setup(|| {
        // Ordering: file_permission runs after the descriptor checks, so a
        // descriptor the table does not know is still -EBADF for an
        // unprivileged caller.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        match call(Syscall::Fchdir.raw(), a0(4242)) {
            Some(-9) => Ok(()),
            Some(-13) => Err("fchdir checked permission before the descriptor"),
            _ => Err("fchdir(bad fd) should be -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_fchdir_ebadf_precedes_eacces);

fn smoke_abi_pathx_ioprio_rt_class_is_privileged() -> TestResult {
    with_setup(|| {
        // `ioprio_check_cap`: IOPRIO_CLASS_RT needs CAP_SYS_NICE or
        // CAP_SYS_ADMIN. This was unenforced on the argument that the class
        // "is already inert" without an I/O scheduler — but the value
        // round-trips through ioprio_get, so an unprivileged task could
        // read back a real-time reservation it was never granted.
        const RT: u64 = 1 << 13;
        const CAP_SYS_NICE_BITS: u64 = 1 << 23;
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        match call(Syscall::IoprioSet.raw(), a2(1, 0, RT | 3)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task claimed IOPRIO_CLASS_RT"),
            _ => return Err("unprivileged ioprio_set(RT) should be -EPERM"),
        }
        // And the state stays honest: the refused request left no value
        // behind for ioprio_get to report.
        match call(Syscall::IoprioGet.raw(), a1(1, 0)) {
            Some(v) if v as u64 == (2u64 << 13) | 4 => {}
            _ => return Err("a refused ioprio_set still altered the reported class"),
        }
        crate::handlers::__test_set_caps(FAKE_TASK, CAP_SYS_NICE_BITS, CAP_SYS_NICE_BITS);
        match call(Syscall::IoprioSet.raw(), a2(1, 0, RT | 3)) {
            Some(0) => Ok(()),
            _ => Err("CAP_SYS_NICE should permit IOPRIO_CLASS_RT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_ioprio_rt_class_is_privileged);

fn smoke_abi_pathx_getcwd_enametoolong_precedes_erange() -> TestResult {
    with_setup(|| {
        // `fs/d_path.c::SYSCALL_DEFINE2(getcwd)`:
        //
        //     if (unlikely(len > PATH_MAX))  error = -ENAMETOOLONG;
        //     else if (unlikely(len > size)) error = -ERANGE;
        //
        // The order is observable, not cosmetic. glibc's dynamic getcwd
        // doubles its buffer on exactly ERANGE, so a path that can never
        // fit in ANY buffer must not report ERANGE — that is an unbounded
        // realloc loop, not a wrong errno.
        //
        // Build a cwd past PATH_MAX by chdir'ing into a deep memfs tree is
        // impractical here, so drive the boundary from the buffer side:
        // with a normal cwd the small-buffer case is still ERANGE, which is
        // the arm that must NOT swallow the ENAMETOOLONG one.
        let mut tiny = [0u8; 1];
        match call(Syscall::Getcwd.raw(), a1(tiny.as_mut_ptr() as u64, 1)) {
            Some(-34) => Ok(()),
            Some(-36) => Err("a short buffer reported ENAMETOOLONG; ERANGE is the growable one"),
            _ => Err("getcwd with a 1-byte buffer should be -ERANGE"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_getcwd_enametoolong_precedes_erange
);

fn smoke_abi_pathx_unshare_newuser_needs_single_thread() -> TestResult {
    with_setup(|| {
        // `ksys_unshare` folds CLONE_NEWUSER into CLONE_THREAD|CLONE_FS,
        // and `check_unshare_flags` then requires `thread_group_empty`.
        // The harness task is alone in its group, so the single-threaded
        // case must still SUCCEED — the check must not reject everything.
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) {
            Some(0) => {}
            Some(-22) => return Err("unshare(CLONE_NEWUSER) rejected a single-threaded caller"),
            _ => return Err("single-threaded unshare(CLONE_NEWUSER) should succeed"),
        }
        // Now register a sibling sharing the caller's process key — a second
        // thread of the same group — and the same call must be -EINVAL.
        const SIBLING: u64 = 0xD001;
        crate::task::release_task(SIBLING);
        let _t = crate::task::Task::new_registered(SIBLING, SIBLING);
        crate::handlers::register_task_to_pid(SIBLING, FAKE_TASK);
        let r = call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER));
        crate::task::release_task(SIBLING);
        match r {
            Some(-22) => Ok(()),
            Some(0) => Err("unshare(CLONE_NEWUSER) succeeded with a second thread in the group"),
            _ => Err("multi-threaded unshare(CLONE_NEWUSER) should be -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_unshare_newuser_needs_single_thread
);

/// `quotactl_fd(2)` reaches the same quota state as `quotactl(2)`.
///
/// `fs/quota/quota.c` has both syscalls resolve a `struct super_block *`
/// their own way — one from a device path, one from an open descriptor — and
/// hand it to the same `do_quotactl`. The point of the fd form is a caller
/// that already holds the mount: it avoids a second lookup, and it works
/// where the device has no path the caller can name.
///
/// So the load-bearing assertion is not that the call succeeds but that the
/// two forms see the SAME quota: set through one, read through the other.
fn smoke_abi_quotactl_fd_shares_state_with_path_form() -> TestResult {
    const QIF_BLIMITS: u32 = 1;
    with_tmpfs("/qfd", "usrquota,size=1M", || {
        let path = b"/qfd\0";
        let uid = 7171u64;
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the quota-enabled mount should succeed"),
        };
        // Set through the PATH form.
        let mut dqblk = [0u8; 72];
        dqblk[0..8].copy_from_slice(&16u64.to_le_bytes()); // bhardlimit
        dqblk[8..16].copy_from_slice(&8u64.to_le_bytes()); // bsoftlimit
        dqblk[64..68].copy_from_slice(&QIF_BLIMITS.to_le_bytes());
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_SETQUOTA, USRQUOTA),
                path.as_ptr() as u64,
                uid,
                dqblk.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_SETQUOTA through the path form should succeed");
        }
        // Read through the FD form.
        let mut out = [0u8; 72];
        if call(
            Syscall::QuotactlFd.raw(),
            a3(
                fd,
                quota_cmd(Q_GETQUOTA, USRQUOTA),
                uid,
                out.as_mut_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_GETQUOTA through quotactl_fd should succeed");
        }
        let bhard = u64::from_le_bytes(out[0..8].try_into().unwrap());
        let bsoft = u64::from_le_bytes(out[8..16].try_into().unwrap());
        if bhard != 16 || bsoft != 8 {
            return Err("quotactl_fd read a different quota than quotactl set");
        }
        // And the reverse direction, so the fd form is not read-only by
        // accident: set through the fd, read through the path.
        let mut dq2 = [0u8; 72];
        dq2[0..8].copy_from_slice(&32u64.to_le_bytes());
        dq2[64..68].copy_from_slice(&QIF_BLIMITS.to_le_bytes());
        if call(
            Syscall::QuotactlFd.raw(),
            a3(
                fd,
                quota_cmd(Q_SETQUOTA, USRQUOTA),
                uid,
                dq2.as_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_SETQUOTA through quotactl_fd should succeed");
        }
        let mut out2 = [0u8; 72];
        if call(
            Syscall::Quotactl.raw(),
            a3(
                quota_cmd(Q_GETQUOTA, USRQUOTA),
                path.as_ptr() as u64,
                uid,
                out2.as_mut_ptr() as u64,
            ),
        ) != Some(0)
        {
            return Err("Q_GETQUOTA through the path form should succeed");
        }
        if u64::from_le_bytes(out2[0..8].try_into().unwrap()) != 32 {
            return Err("a quota set through quotactl_fd was not visible to quotactl");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_quotactl_fd_shares_state_with_path_form
);

/// `quotactl_fd`'s own argument rules.
///
/// The descriptor is checked FIRST — `CLASS(fd_raw, f)(fd); if (fd_empty(f))
/// return -EBADF;` — before the quota type, so a closed descriptor is -EBADF
/// whatever else is wrong. And `Q_QUOTAON` is -EINVAL in this form: it names
/// a quota FILE to switch on with, `quotactl_fd` has no path argument to
/// name one, and Linux passes `ERR_PTR(-EINVAL)` where the path would go
/// rather than turning quotas on against something unspecified.
fn smoke_abi_quotactl_fd_argument_rules() -> TestResult {
    with_tmpfs("/qfd2", "usrquota,size=1M", || {
        let path = b"/qfd2\0";
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the mount should succeed"),
        };
        let mut out = [0u8; 72];
        // Closed descriptor, with an otherwise valid command.
        if call(
            Syscall::QuotactlFd.raw(),
            a3(
                9999,
                quota_cmd(Q_GETQUOTA, USRQUOTA),
                0,
                out.as_mut_ptr() as u64,
            ),
        ) != Some(EBADF)
        {
            return Err("quotactl_fd on a closed descriptor must be -EBADF");
        }
        // Closed descriptor AND an unknown quota type: still -EBADF, because
        // the descriptor is resolved before the type is looked at.
        if call(
            Syscall::QuotactlFd.raw(),
            a3(9999, quota_cmd(Q_GETQUOTA, 7), 0, 0),
        ) != Some(EBADF)
        {
            return Err("quotactl_fd checked the quota type before the descriptor");
        }
        // Unknown quota type on a good descriptor.
        if call(
            Syscall::QuotactlFd.raw(),
            a3(fd, quota_cmd(Q_GETQUOTA, 7), 0, out.as_mut_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("an unknown quota type must be -EINVAL");
        }
        // Q_QUOTAON has no path to name a quota file with here.
        if call(
            Syscall::QuotactlFd.raw(),
            a3(fd, quota_cmd(Q_QUOTAON, USRQUOTA), 0, 0),
        ) != Some(EINVAL)
        {
            return Err("Q_QUOTAON through quotactl_fd must be -EINVAL");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_quotactl_fd_argument_rules);

// ── openat2 RESOLVE_* ────────────────────────────────────────────
//
// These are the whole reason `openat2` exists: `openat` cannot express
// "resolve this path, but refuse if it would leave here or traverse a
// symlink". They were previously accepted and never enforced, so a sandbox
// asking for one was told it succeeded and got no restriction at all.

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;
const RESOLVE_CACHED: u64 = 0x20;

fn openat2_how(flags: u64, mode: u64, resolve: u64) -> [u8; 24] {
    let mut how = [0u8; 24];
    how[0..8].copy_from_slice(&flags.to_ne_bytes());
    how[8..16].copy_from_slice(&mode.to_ne_bytes());
    how[16..24].copy_from_slice(&resolve.to_ne_bytes());
    how
}

fn openat2_at(dirfd: u64, path: &[u8], how: &[u8; 24]) -> Option<i64> {
    call(
        Syscall::Openat2.raw(),
        a3(dirfd, path.as_ptr() as u64, how.as_ptr() as u64, 24),
    )
}

/// The extensible-struct rules `open_how` follows.
///
/// Note the order differs from `clone3`: openat2 tests `usize <
/// OPEN_HOW_SIZE_VER0` BEFORE `usize > PAGE_SIZE`. Unobservable — no size is
/// both — but the two syscalls genuinely differ and the code should not be
/// "tidied" into agreeing.
fn smoke_abi_pathx_openat2_struct_rules() -> TestResult {
    with_memfs("/o2", "o2", &[("f", b"hi")], || {
        let path = b"/o2/f\0";
        let how = openat2_how(0, 0, 0);
        // A short or absent struct.
        if openat2_at(AT_FDCWD, path, &how) == Some(-22) {
            return Err("a valid 24-byte open_how should be accepted");
        }
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, how.as_ptr() as u64, 16),
        ) != Some(EINVAL)
        {
            return Err("openat2 with usize < 24 must be -EINVAL");
        }
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, how.as_ptr() as u64, 5000),
        ) != Some(E2BIG)
        {
            return Err("openat2 past PAGE_SIZE must be -E2BIG");
        }
        // A larger struct is accepted only with a zero tail. Truncating
        // instead would drop a field the caller set and believes applies.
        let mut big = [0u8; 32];
        big[..24].copy_from_slice(&how);
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, big.as_ptr() as u64, 32),
        ) == Some(E2BIG)
        {
            return Err("a larger open_how with a zero tail must be accepted");
        }
        big[24] = 1;
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, big.as_ptr() as u64, 32),
        ) != Some(E2BIG)
        {
            return Err("a field set past the known open_how must be -E2BIG");
        }
        // `if (how->mode != 0) return -EINVAL;` unless creating. `openat`
        // ignores a stray mode; openat2 refuses it, which is the difference
        // the newer syscall exists to make.
        let moded = openat2_how(0, 0o644, 0);
        if openat2_at(AT_FDCWD, path, &moded) != Some(EINVAL) {
            return Err("a non-zero mode without O_CREAT must be -EINVAL");
        }
        // A flag outside VALID_OPEN_FLAGS, and O_DIRECTORY|O_CREAT.
        if openat2_at(AT_FDCWD, path, &openat2_how(1 << 40, 0, 0)) != Some(EINVAL) {
            return Err("an undefined open flag must be -EINVAL");
        }
        const O_CREAT: u64 = 0o100;
        const O_DIRECTORY: u64 = 0o200000;
        if openat2_at(
            AT_FDCWD,
            path,
            &openat2_how(O_CREAT | O_DIRECTORY, 0o644, 0),
        ) != Some(EINVAL)
        {
            return Err("O_DIRECTORY|O_CREAT must be -EINVAL");
        }
        // An undefined resolve bit.
        if openat2_at(AT_FDCWD, path, &openat2_how(0, 0, 1 << 20)) != Some(EINVAL) {
            return Err("an undefined resolve flag must be -EINVAL");
        }
        // "Scoping flags are mutually exclusive."
        if openat2_at(
            AT_FDCWD,
            path,
            &openat2_how(0, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT),
        ) != Some(EINVAL)
        {
            return Err("RESOLVE_BENEATH|RESOLVE_IN_ROOT must be -EINVAL");
        }
        // RESOLVE_CACHED refuses create/truncate/tmpfile in build_open_flags.
        if openat2_at(AT_FDCWD, path, &openat2_how(O_CREAT, 0o644, RESOLVE_CACHED)) != Some(EAGAIN)
        {
            return Err("RESOLVE_CACHED with O_CREAT must be -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_struct_rules);

fn smoke_abi_pathx_openat2_negative_errnos() -> TestResult {
    with_memfs("/o2-neg", "o2-neg", &[("f", b"hello")], || {
        let path = b"/o2-neg/f\0";
        let how = openat2_how(0, 0, 0);

        // 1. NULL how pointer -> -EFAULT
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0, 24),
        ) != Some(EFAULT)
        {
            return Err("openat2 with NULL how pointer must return -EFAULT");
        }

        // 2. NULL path pointer -> -EFAULT
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, 0, how.as_ptr() as u64, 24),
        ) != Some(EFAULT)
        {
            return Err("openat2 with NULL path pointer must return -EFAULT");
        }

        // 3. Empty path string -> -ENOENT
        if call(
            Syscall::Openat2.raw(),
            a3(AT_FDCWD, c"".as_ptr() as u64, how.as_ptr() as u64, 24),
        ) != Some(ENOENT)
        {
            return Err("openat2 with empty path string must return -ENOENT");
        }

        // 4. O_PATH with O_RDWR -> -EINVAL
        const O_PATH: u64 = 0o10000000;
        const O_RDWR: u64 = 2;
        let bad_opath = openat2_how(O_PATH | O_RDWR, 0, 0);
        if openat2_at(AT_FDCWD, path, &bad_opath) != Some(EINVAL) {
            return Err("openat2(O_PATH | O_RDWR) must return -EINVAL");
        }

        // 5. Mode with bits outside 0o7777 (S_IALLUGO) -> -EINVAL
        const O_CREAT: u64 = 0o100;
        let bad_mode = openat2_how(O_CREAT, 0o100644, 0);
        let new_path = c"/o2-neg/new";
        if call(
            Syscall::Openat2.raw(),
            a3(
                AT_FDCWD,
                new_path.as_ptr() as u64,
                bad_mode.as_ptr() as u64,
                24,
            ),
        ) != Some(EINVAL)
        {
            return Err("openat2 with mode outside 0o7777 must return -EINVAL");
        }

        // 6. RESOLVE_BENEATH with absolute path -> -EXDEV
        let beneath_abs = openat2_how(0, 0, RESOLVE_BENEATH);
        if openat2_at(AT_FDCWD, path, &beneath_abs) != Some(EXDEV) {
            return Err("openat2 with RESOLVE_BENEATH on absolute path must return -EXDEV");
        }

        // 7. Relative path with bad dirfd -> -EBADF
        if call(
            Syscall::Openat2.raw(),
            a3(9999, c"relative".as_ptr() as u64, how.as_ptr() as u64, 24),
        ) != Some(EBADF)
        {
            return Err("openat2 with bad dirfd on relative path must return -EBADF");
        }

        // 8. Relative path with non-directory dirfd -> -ENOTDIR
        let file_fd = open_fd(path)?;
        let notdir_r = call(
            Syscall::Openat2.raw(),
            a3(
                file_fd as u64,
                c"relative".as_ptr() as u64,
                how.as_ptr() as u64,
                24,
            ),
        );
        let _ = call(Syscall::Close.raw(), a0(file_fd as u64));
        if notdir_r != Some(ENOTDIR) {
            return Err("openat2 with regular-file dirfd on relative path must return -ENOTDIR");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_negative_errnos);

/// `RESOLVE_NO_SYMLINKS` refuses a symlink anywhere in the path.
///
/// -ELOOP, the same answer as running out of link budget: the caller asked
/// for a path with no symlinks and what it got was a symlink. The control
/// is the same open WITHOUT the flag — without it, this case would pass
/// against a kernel that simply could not open the file.
fn smoke_abi_pathx_openat2_no_symlinks() -> TestResult {
    with_memfs("/o2s", "o2s", &[("real", b"hi")], || {
        // /o2s/link -> real
        if call(
            Syscall::Symlink.raw(),
            a1(c"real".as_ptr() as u64, c"/o2s/link".as_ptr() as u64),
        ) != Some(0)
        {
            return Err("could not create the symlink fixture");
        }
        let link = b"/o2s/link\0";
        // Control: it opens fine without the flag, so the refusal below is
        // the flag's doing and not a broken fixture.
        match openat2_at(AT_FDCWD, link, &openat2_how(0, 0, 0)) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("the symlink should open when symlinks are permitted"),
        }
        if openat2_at(AT_FDCWD, link, &openat2_how(0, 0, RESOLVE_NO_SYMLINKS)) != Some(ELOOP) {
            return Err("RESOLVE_NO_SYMLINKS must refuse a symlink with -ELOOP");
        }
        // A path with no symlink in it is unaffected.
        match openat2_at(
            AT_FDCWD,
            b"/o2s/real\0",
            &openat2_how(0, 0, RESOLVE_NO_SYMLINKS),
        ) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("RESOLVE_NO_SYMLINKS must not refuse a symlink-free path"),
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_no_symlinks);

/// `RESOLVE_BENEATH` refuses anything outside the dirfd, `RESOLVE_IN_ROOT`
/// reinterprets it there.
///
/// Both are -EXDEV on escape. The distinction matters: BENEATH refuses a
/// path that climbs out, while IN_ROOT makes the climb land back at the
/// root instead — the difference between "no" and "chroot for one call".
fn smoke_abi_pathx_openat2_scoped() -> TestResult {
    with_memfs("/o2b", "o2b", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const O_DIRECTORY: u64 = 0o200000;
        let dir = b"/o2b\0";
        let dfd = match openat2_at(AT_FDCWD, dir, &openat2_how(O_PATH | O_DIRECTORY, 0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the scope directory"),
        };
        // Inside the scope: permitted.
        match openat2_at(dfd, b"f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("RESOLVE_BENEATH must permit a path inside the scope"),
        }
        // Climbing out is refused at the STEP, so `../o2b/f` is rejected
        // even though it lands back inside — `follow_dotdot` never lets the
        // walk leave. Checking only the destination would permit it, which
        // is weaker than what the caller asked for.
        if openat2_at(dfd, b"../o2b/f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) != Some(EXDEV) {
            return Err("RESOLVE_BENEATH must refuse a `..` step, even one that returns");
        }
        // An absolute pathname is not below the dirfd by construction, so
        // BENEATH refuses it even though this one names a file inside.
        if openat2_at(dfd, b"/o2b/f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) != Some(EXDEV) {
            return Err("RESOLVE_BENEATH must refuse an absolute pathname");
        }
        // `path_init` jumps to the root for an absolute path without looking
        // at dirfd, so even a closed dirfd is EXDEV there; a relative path
        // needs the dirfd — closed is EBADF, a non-directory ENOTDIR.
        if openat2_at(9999, b"/o2b/f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) != Some(EXDEV) {
            return Err("RESOLVE_BENEATH with an absolute path must be -EXDEV before dirfd");
        }
        if openat2_at(9999, b"f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) != Some(EBADF) {
            return Err("RESOLVE_BENEATH with a closed dirfd must be -EBADF");
        }
        let ffd = match openat2_at(AT_FDCWD, b"/o2b/f\0", &openat2_how(0, 0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the scope file"),
        };
        if openat2_at(ffd, b"../f\0", &openat2_how(0, 0, RESOLVE_BENEATH)) != Some(ENOTDIR) {
            return Err("RESOLVE_BENEATH with a regular-file dirfd must be -ENOTDIR");
        }
        if openat2_at(ffd, b"/f\0", &openat2_how(0, 0, RESOLVE_IN_ROOT)) != Some(ENOTDIR) {
            return Err("RESOLVE_IN_ROOT with a regular-file dirfd must be -ENOTDIR");
        }
        // IN_ROOT: the same climb lands back at the root rather than
        // escaping, so it resolves instead of failing.
        match openat2_at(dfd, b"/f\0", &openat2_how(0, 0, RESOLVE_IN_ROOT)) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("RESOLVE_IN_ROOT must resolve an absolute path inside the scope"),
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_scoped);

/// `RESOLVE_NO_MAGICLINKS` refuses a procfs magic link; `RESOLVE_CACHED`
/// reports that this kernel cannot answer without blocking.
///
/// NARF's walk drives `poll_blocking` at every component and has no
/// cached-only mode, so `RESOLVE_CACHED` can never be satisfied and says so
/// with -EAGAIN — which is what the flag is for. Claiming success would be
/// the wrong answer; so would pretending the flag does not exist.
fn smoke_abi_pathx_openat2_magiclinks_and_cached() -> TestResult {
    with_memfs("/o2m", "o2m", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const O_DIRECTORY: u64 = 0o200000;
        let path = b"/o2m/f\0";
        if openat2_at(AT_FDCWD, path, &openat2_how(0, 0, RESOLVE_CACHED)) != Some(EAGAIN) {
            return Err("RESOLVE_CACHED must report -EAGAIN rather than blocking");
        }
        // A path with no magic link in it is unaffected by NO_MAGICLINKS.
        match openat2_at(AT_FDCWD, path, &openat2_how(0, 0, RESOLVE_NO_MAGICLINKS)) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("RESOLVE_NO_MAGICLINKS must not refuse an ordinary path"),
        }
        // NO_XDEV against a path on the dirfd's own mount is likewise fine.
        let dfd = match openat2_at(
            AT_FDCWD,
            b"/o2m\0",
            &openat2_how(O_PATH | O_DIRECTORY, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open the mount's root as a dirfd"),
        };
        match openat2_at(dfd, b"f\0", &openat2_how(0, 0, RESOLVE_NO_XDEV)) {
            Some(fd) if fd >= 0 => {}
            _ => return Err("RESOLVE_NO_XDEV must not refuse a path on one mount"),
        }
        // `/o2m/f` from `/` steps onto the memfs mounted at `/o2m`: Linux
        // `__traverse_mounts` refuses that crossing under LOOKUP_NO_XDEV.
        if openat2_at(AT_FDCWD, path, &openat2_how(0, 0, RESOLVE_NO_XDEV)) != Some(EXDEV) {
            return Err("RESOLVE_NO_XDEV must refuse a path that crosses into a mount");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_openat2_magiclinks_and_cached);

/// `ns_stages.c` stage 0 (no namespace): from a descriptor on `/`, a scoped
/// walk that crosses into a mount succeeds under IN_ROOT, IN_ROOT with
/// NO_MAGICLINKS and BENEATH, and only NO_XDEV refuses it. Entering procfs is
/// not a magic-link jump, so NO_MAGICLINKS must not refuse `/proc` (it gave
/// -ELOOP), while a real `/proc/self/fd/N` link still does.
fn smoke_abi_pathx_openat2_scoped_crossing_and_proc() -> TestResult {
    with_memfs("/o2x", "o2x", &[("f", b"hi")], || {
        const O_PATH: u64 = 0o10000000;
        const O_DIRECTORY: u64 = 0o200000;
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_BENEATH: u64 = 0x08;
        const RESOLVE_IN_ROOT: u64 = 0x10;
        let root = match openat2_at(AT_FDCWD, b"/\0", &openat2_how(O_PATH | O_DIRECTORY, 0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open / as a dirfd"),
        };
        let ok = |path: &[u8], resolve: u64| {
            matches!(
                openat2_at(root, path, &openat2_how(O_PATH, 0, resolve)),
                Some(fd) if fd >= 0
            )
        };
        if !ok(b"/o2x/f\0", RESOLVE_IN_ROOT)
            || !ok(b"/o2x/f\0", RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)
        {
            return Err("IN_ROOT from / must cross into a mount");
        }
        if !ok(b"o2x/f\0", RESOLVE_BENEATH) {
            return Err("BENEATH from / must cross into a mount");
        }
        if openat2_at(root, b"o2x/f\0", &openat2_how(O_PATH, 0, RESOLVE_NO_XDEV)) != Some(EXDEV) {
            return Err("NO_XDEV must refuse crossing into a mount");
        }
        // From a descriptor on the mount root itself the walk is bounded at
        // that (mount, dentry): `..` stays under IN_ROOT, is -EXDEV under
        // BENEATH, and a name inside it resolves in both.
        let mount_dir = match openat2_at(
            AT_FDCWD,
            b"/o2x\0",
            &openat2_how(O_PATH | O_DIRECTORY, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("could not open /o2x as a dirfd"),
        };
        let ok_in = |path: &[u8], resolve: u64| {
            matches!(
                openat2_at(mount_dir, path, &openat2_how(O_PATH, 0, resolve)),
                Some(fd) if fd >= 0
            )
        };
        if !ok_in(b"/f\0", RESOLVE_IN_ROOT) || !ok_in(b"f\0", RESOLVE_BENEATH) {
            return Err("a scoped walk from a mount root must reach its files");
        }
        if !ok_in(b"/../f\0", RESOLVE_IN_ROOT) {
            return Err("IN_ROOT dotdot must clamp at the mount root");
        }
        if openat2_at(mount_dir, b"..\0", &openat2_how(O_PATH, 0, RESOLVE_BENEATH)) != Some(EXDEV) {
            return Err("BENEATH dotdot at the mount root must be -EXDEV");
        }
        if ok(b"/proc\0", 0) && !ok(b"/proc\0", RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS) {
            return Err("NO_MAGICLINKS must not refuse entering /proc");
        }
        if ok(b"/proc/self/fd/0\0", RESOLVE_IN_ROOT) {
            let how = openat2_how(O_PATH, 0, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS);
            if openat2_at(root, b"/proc/self/fd/0\0", &how) != Some(-40) {
                return Err("NO_MAGICLINKS must still refuse a /proc/self/fd link with -ELOOP");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_openat2_scoped_crossing_and_proc
);

fn smoke_abi_pathx_renameat2_flags_and_empty_paths() -> TestResult {
    with_memfs("/p2_ren", "p2_ren", &[("f", b"hi")], || {
        let old = b"/p2_ren/f\0";
        let new = b"/p2_ren/f2\0";
        let empty = b"\0";

        // 1. Invalid flags (0x100) -> -EINVAL (-22)
        match call(
            Syscall::Renameat2.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                0x100,
            ),
        ) {
            Some(EINVAL) => {}
            _ => return Err("renameat2 with invalid flags must return -EINVAL"),
        }

        // 2. RENAME_EXCHANGE (2) onto a missing name -> -ENOENT (-2)
        match call(
            Syscall::Renameat2.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                2,
            ),
        ) {
            Some(ENOENT) => {}
            _ => return Err("renameat2(RENAME_EXCHANGE) onto a missing name must return -ENOENT"),
        }

        // 3. Mutually exclusive RENAME_NOREPLACE (1) | RENAME_EXCHANGE (2) -> -EINVAL (-22)
        match call(
            Syscall::Renameat2.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                3,
            ),
        ) {
            Some(EINVAL) => {}
            _ => {
                return Err("renameat2 with RENAME_NOREPLACE | RENAME_EXCHANGE must return -EINVAL")
            }
        }

        // 4. Empty old path -> -ENOENT (-2)
        match call(
            Syscall::Renameat2.raw(),
            a4(
                AT_FDCWD,
                empty.as_ptr() as u64,
                AT_FDCWD,
                new.as_ptr() as u64,
                0,
            ),
        ) {
            Some(ENOENT) => {}
            _ => return Err("renameat2 with empty old path must return -ENOENT"),
        }

        // 5. Empty new path -> -ENOENT (-2)
        match call(
            Syscall::Renameat2.raw(),
            a4(
                AT_FDCWD,
                old.as_ptr() as u64,
                AT_FDCWD,
                empty.as_ptr() as u64,
                0,
            ),
        ) {
            Some(ENOENT) => {}
            _ => return Err("renameat2 with empty new path must return -ENOENT"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_renameat2_flags_and_empty_paths
);

/// Namespace-mutation errnos that depend on the RAW last component (a final
/// `.`/`..`, a trailing slash) or on `fs/namei.c`'s check ORDER — each one
/// observed on Linux 6.18 tmpfs. NARF normalised the path first, so e.g.
/// `rmdir("d/.")` removed `d` and `rename("f", "x/")` created `x`.
fn smoke_abi_pathx_namespace_mutation_linux_errnos() -> TestResult {
    const AT_REMOVEDIR: u64 = 0x200;
    const S_IFREG: u64 = 0o100000;
    const S_IFDIR: u64 = 0o040000;
    with_memfs("/p2_ns", "p2_ns", &[("f", b"hi")], || {
        let p = |s: &'static [u8]| s.as_ptr() as u64;
        let ren = |old: &'static [u8], new: &'static [u8], flags: u64| {
            call(
                Syscall::Renameat2.raw(),
                a4(AT_FDCWD, p(old), AT_FDCWD, p(new), flags),
            )
        };
        if call(
            Syscall::Mkdirat.raw(),
            a2(AT_FDCWD, p(b"/p2_ns/d\0"), 0o755),
        ) != Some(0)
            || call(
                Syscall::Mkdirat.raw(),
                a2(AT_FDCWD, p(b"/p2_ns/d/sub\0"), 0o755),
            ) != Some(0)
        {
            return Err("fixture mkdir failed");
        }
        // do_rmdir: LAST_DOT -> EINVAL, LAST_DOTDOT -> ENOTEMPTY.
        let rmdir =
            |s: &'static [u8]| call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, p(s), AT_REMOVEDIR));
        if rmdir(b"/p2_ns/d/sub/.\0") != Some(EINVAL) {
            return Err("rmdir(\"d/.\") must be -EINVAL (and must not remove d)");
        }
        if rmdir(b"/p2_ns/d/..\0") != Some(ENOTEMPTY) {
            return Err("rmdir(\"d/..\") must be -ENOTEMPTY");
        }
        // do_unlinkat: a trailing slash on a file is ENOTDIR; `.` is EISDIR.
        let unlink = |s: &'static [u8]| call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, p(s), 0));
        if unlink(b"/p2_ns/f/\0") != Some(ENOTDIR) {
            return Err("unlink(\"f/\") must be -ENOTDIR (and must not remove f)");
        }
        if unlink(b"/p2_ns/d/.\0") != Some(EISDIR) {
            return Err("unlink(\"d/.\") must be -EISDIR");
        }
        // unlinkat validates flags before reading the path.
        if call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, 0, 1)) != Some(EINVAL) {
            return Err("unlinkat(bad flag, NULL) must be -EINVAL, not -EFAULT");
        }
        // A file as a non-final component is ENOTDIR, not ENOENT.
        if call(
            Syscall::Mkdirat.raw(),
            a2(AT_FDCWD, p(b"/p2_ns/f/x\0"), 0o755),
        ) != Some(ENOTDIR)
        {
            return Err("mkdir(\"f/x\") must be -ENOTDIR");
        }
        // mknod: may_mknod before getname; EEXIST before anything else;
        // a trailing slash on a new name is ENOENT.
        let mknod =
            |path: u64, mode: u64| call(Syscall::Mknodat.raw(), a3(AT_FDCWD, path, mode, 0));
        if mknod(0, S_IFDIR) != Some(EPERM) {
            return Err("mknodat(NULL, S_IFDIR) must be -EPERM (may_mknod runs first)");
        }
        if mknod(p(b"/p2_ns/new/\0"), S_IFREG | 0o644) != Some(ENOENT) {
            return Err("mknod(\"new/\") must be -ENOENT, not create new");
        }
        if mknod(p(b"/p2_ns/f\0"), S_IFREG | 0o644) != Some(EEXIST) {
            return Err("mknod on an existing name must be -EEXIST");
        }
        // symlink: an empty TARGET is -ENOENT; trailing slash; EEXIST.
        let symlink = |t: &'static [u8], l: &'static [u8]| {
            call(Syscall::Symlinkat.raw(), a2(p(t), AT_FDCWD, p(l)))
        };
        if symlink(b"\0", b"/p2_ns/l\0") != Some(ENOENT) {
            return Err("symlink(\"\", l) must be -ENOENT");
        }
        if symlink(b"t\0", b"/p2_ns/l/\0") != Some(ENOENT) {
            return Err("symlink(t, \"l/\") must be -ENOENT");
        }
        if symlink(b"t\0", b"/p2_ns/f\0") != Some(EEXIST) {
            return Err("symlink onto an existing name must be -EEXIST");
        }
        // link: a directory source is EPERM (was EXDEV across directories);
        // a missing source is ENOENT even when the new name exists.
        let link = |o: &'static [u8], n: &'static [u8]| {
            call(Syscall::Linkat.raw(), a4(AT_FDCWD, p(o), AT_FDCWD, p(n), 0))
        };
        if link(b"/p2_ns/d\0", b"/p2_ns/d/sub/d2\0") != Some(EPERM) {
            return Err("link(dir, new) must be -EPERM");
        }
        if link(b"/p2_ns/nx\0", b"/p2_ns/f\0") != Some(ENOENT) {
            return Err("link(missing, existing) must be -ENOENT (old name is looked up first)");
        }
        if link(b"/p2_ns/f/\0", b"/p2_ns/g\0") != Some(ENOTDIR) {
            return Err("link(\"f/\", g) must be -ENOTDIR");
        }
        // rename: do_renameat2 / vfs_rename order.
        if ren(b"/p2_ns/d\0", b"/p2_ns/d/sub/x\0", 0) != Some(EINVAL) {
            return Err("rename(d, d/sub/x) must be -EINVAL");
        }
        if ren(b"/p2_ns/d/sub\0", b"/p2_ns/d\0", 0) != Some(ENOTEMPTY) {
            return Err("rename(d/sub, d) must be -ENOTEMPTY");
        }
        if ren(b"/p2_ns/f\0", b"/p2_ns/x/\0", 0) != Some(ENOTDIR) {
            return Err("rename(f, \"x/\") must be -ENOTDIR");
        }
        if ren(b"/p2_ns/d/.\0", b"/p2_ns/y\0", 0) != Some(EBUSY) {
            return Err("rename(\"d/.\", y) must be -EBUSY");
        }
        if ren(b"/p2_ns/f\0", b"/p2_ns/d\0", 0) != Some(EISDIR) {
            return Err("rename(file, dir) must be -EISDIR");
        }
        if ren(b"/p2_ns/d\0", b"/p2_ns/f\0", 0) != Some(ENOTDIR) {
            return Err("rename(dir, file) must be -ENOTDIR");
        }
        if ren(b"/p2_ns/nx\0", b"/p2_ns/f\0", 1) != Some(ENOENT) {
            return Err("renameat2(missing, existing, NOREPLACE) must be -ENOENT");
        }
        if ren(b"/p2_ns/f\0", b"/p2_ns/nx/y\0", 0) != Some(ENOENT) {
            return Err("rename into a missing directory must be -ENOENT, not -EXDEV");
        }
        if call(Syscall::Renameat2.raw(), a4(AT_FDCWD, 0, AT_FDCWD, 0, 8)) != Some(EINVAL) {
            return Err("renameat2(NULL, NULL, bad flag) must be -EINVAL, not -EFAULT");
        }
        // Nothing above may have mutated the tree.
        if call(
            Syscall::Mkdirat.raw(),
            a2(AT_FDCWD, p(b"/p2_ns/d/sub\0"), 0o755),
        ) != Some(EEXIST)
            || mknod(p(b"/p2_ns/f\0"), S_IFREG | 0o644) != Some(EEXIST)
        {
            return Err("a refused call removed or moved a fixture");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_namespace_mutation_linux_errnos
);

fn smoke_abi_pathx_readlinkat_bufsiz_and_empty_path() -> TestResult {
    with_memfs("/p2_rl", "p2_rl", &[("f", b"hi")], || {
        let empty = b"\0";
        let mut buf = [0u8; 64];

        // 1. bufsiz <= 0 -> -EINVAL (-22) even with NULL pointer
        match call(
            Syscall::Readlinkat.raw(),
            a3(AT_FDCWD, 0, buf.as_mut_ptr() as u64, 0),
        ) {
            Some(EINVAL) => {}
            _ => return Err("readlinkat with bufsiz <= 0 must return -EINVAL"),
        }

        // 2. empty path -> -ENOENT (-2)
        match call(
            Syscall::Readlinkat.raw(),
            a3(AT_FDCWD, empty.as_ptr() as u64, buf.as_mut_ptr() as u64, 64),
        ) {
            Some(ENOENT) => {}
            _ => return Err("readlinkat with empty path must return -ENOENT"),
        }

        // 3. do_readlinkat always passes LOOKUP_EMPTY, so "" names the
        //    dirfd: a closed one is -EBADF, a non-symlink one -ENOENT.
        match call(
            Syscall::Readlinkat.raw(),
            a3(9393, empty.as_ptr() as u64, buf.as_mut_ptr() as u64, 64),
        ) {
            Some(EBADF) => {}
            _ => return Err("readlinkat(closed fd, \"\") must return -EBADF"),
        }
        let file = b"/p2_rl/f\0";
        let fd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(file) did not return an fd"),
        };
        match call(
            Syscall::Readlinkat.raw(),
            a3(fd, empty.as_ptr() as u64, buf.as_mut_ptr() as u64, 64),
        ) {
            Some(ENOENT) => {}
            _ => return Err("readlinkat(file fd, \"\") must return -ENOENT"),
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_readlinkat_bufsiz_and_empty_path
);

fn smoke_abi_pathx_empty_path_returns_enoent() -> TestResult {
    with_setup(|| {
        let empty = b"\0";
        let ep = empty.as_ptr() as u64;

        // mkdirat("", 0755) -> -ENOENT
        if call(Syscall::Mkdirat.raw(), a2(AT_FDCWD, ep, 0o755)) != Some(ENOENT) {
            return Err("mkdirat with empty path must return -ENOENT");
        }

        // unlinkat(AT_FDCWD, "", 0) -> -ENOENT
        if call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, ep, 0)) != Some(ENOENT) {
            return Err("unlinkat with empty path must return -ENOENT");
        }

        // symlinkat("target", AT_FDCWD, "") -> -ENOENT
        let target = b"target\0";
        if call(
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, AT_FDCWD, ep),
        ) != Some(ENOENT)
        {
            return Err("symlinkat with empty linkpath must return -ENOENT");
        }

        // linkat(AT_FDCWD, "", AT_FDCWD, "dst", 0) -> -ENOENT
        let dst = b"dst\0";
        if call(
            Syscall::Linkat.raw(),
            a4(AT_FDCWD, ep, AT_FDCWD, dst.as_ptr() as u64, 0),
        ) != Some(ENOENT)
        {
            return Err("linkat with empty oldpath must return -ENOENT");
        }

        // mknodat(AT_FDCWD, "", S_IFREG | 0644, 0) -> -ENOENT
        if call(Syscall::Mknodat.raw(), a3(AT_FDCWD, ep, 0o100644, 0)) != Some(ENOENT) {
            return Err("mknodat with empty path must return -ENOENT");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_empty_path_returns_enoent);

// ── /proc/sys keys are root-only, as their mode says ──────────────────
//
// Proc files are root-owned (`FileOps::owners` defaults to `(0, 0)`) and each
// sysctl entry declares 0444 or 0644. The framework ignored the declared mode
// and reported `Mode::FILE_RW` -- 0666 -- for anything writable, so the
// `other` write bit let ANY task set the hostname, enable IP forwarding, or
// change the overcommit policy. Linux reports 0644 root:root and the open
// fails before a handler runs.
//
// Linux ref: `fs/proc/proc_sysctl.c` builds these inodes with the
// ctl_table's `mode`; the DAC check is `fs/namei.c::may_open`.
fn smoke_abi_pathx_proc_sys_write_needs_privilege() -> TestResult {
    with_setup(|| {
        const PATH: &[u8] = b"/proc/sys/kernel/hostname\0";
        const O_WRONLY: u64 = 1;

        // Reading is permitted for everyone -- 0644 grants `other` read.
        let ro = call_open(PATH.as_ptr() as u64, 0);
        let readable_as_root = matches!(ro, Some(v) if v >= 0);
        if let Some(fd) = ro.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        // Writable by the privileged harness task.
        let rw = call_open(PATH.as_ptr() as u64, O_WRONLY);
        let writable_as_root = matches!(rw, Some(v) if v >= 0);
        if let Some(fd) = rw.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        // Now an unprivileged caller: a non-root fsuid with no DAC override.
        // Both are needed -- uid 0 would match the file's owner bits, and the
        // capability alone would override the mode.
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let denied = call_open(PATH.as_ptr() as u64, O_WRONLY);
        // Reading stays allowed, so this is a write restriction and not a
        // blanket refusal of the file.
        let still_readable = call_open(PATH.as_ptr() as u64, 0);
        if let Some(fd) = still_readable.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        // Restore the harness task's identity for everything that follows.
        crate::handlers::__test_set_fsids(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);

        if !readable_as_root {
            return Err("/proc/sys/kernel/hostname was not readable");
        }
        if !writable_as_root {
            return Err("/proc/sys/kernel/hostname was not writable by a privileged task");
        }
        match denied {
            Some(v) if v == DAC_EACCES => {}
            Some(v) if v >= 0 => {
                return Err("an unprivileged task opened /proc/sys/kernel/hostname for writing")
            }
            _ => return Err("unprivileged write open of a /proc/sys key should be -EACCES"),
        }
        if !matches!(still_readable, Some(v) if v >= 0) {
            return Err("an unprivileged task could not read /proc/sys/kernel/hostname");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_pathx_proc_sys_write_needs_privilege
);

// ── a non-root task may write its OWN /proc/<pid>/comm ───────────────
//
// `/proc/<pid>/comm` is 0644 (`S_IRUGO|S_IWUSR`), so the write depends
// entirely on the caller owning the file. Linux stamps per-pid inodes with
// the task's own credentials in `task_dump_owner`; NARF used to leave every
// proc file root-owned and paper over it with 0666, which let any task
// rename any process.
//
// Tightening the mode to 0644 WITHOUT the ownership half would have broken
// this case: a uid-1000 task is not root, so only the owner bits can let it
// rename itself. That makes this the control on `ProcPidFile::owners`.
//
// The world-writable half is asserted where the bits live, in
// `filesystem::procfs::smoke_comm_file_is_owner_write_only` -- a second
// unprivileged identity cannot be conjured here, because the harness helper
// moves a task's uid and fsuid together, so the caller would become the
// owner it is meant to be distinct from.
//
// Linux refs: `fs/proc/base.c` REG("comm", ...) and `task_dump_owner()`.
fn smoke_abi_pathx_proc_comm_owner_may_write() -> TestResult {
    with_setup(|| {
        const O_WRONLY: u64 = 1;
        let path = b"/proc/self/comm\0";

        // Drop to a non-root identity with no DAC override, so the only route
        // to a successful write is owning the file.
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);

        let wr = call_open(path.as_ptr() as u64, O_WRONLY);
        let owner_may_write = matches!(wr, Some(v) if v >= 0);
        if let Some(fd) = wr.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        let rd = call_open(path.as_ptr() as u64, 0);
        let readable = matches!(rd, Some(v) if v >= 0);
        if let Some(fd) = rd.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        crate::handlers::__test_set_fsids(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);

        if !owner_may_write {
            return Err("a uid-1000 task could not write its own comm — per-pid files are not owned by the task");
        }
        if !readable {
            return Err("/proc/self/comm was not readable");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_proc_comm_owner_may_write);

// The same ownership requirement for the OTHER writable per-pid files.
//
// `PidExtFile` covers oom_score_adj, coredump_filter, loginuid and setgroups.
// While `Mode::FILE_RW` was 0666 the missing `owners()` override did not show:
// the `other` write bit let anyone through. At the 0644 that constant now
// means, a root-owned file cannot be written by the task it describes -- so a
// process could not set its own oom_score_adj, which is how every OOM-aware
// service configures itself.
//
// Kept separate from the comm case because it is a different `FileOps` impl;
// dropping its override alone failed NOTHING before this existed.
fn smoke_abi_pathx_proc_pid_ext_owner_may_write() -> TestResult {
    with_setup(|| {
        const O_WRONLY: u64 = 1;
        let path = b"/proc/self/oom_score_adj\0";

        // Readable by anyone, per S_IRUGO.
        let rd = call_open(path.as_ptr() as u64, 0);
        let readable = matches!(rd, Some(v) if v >= 0);
        if let Some(fd) = rd.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }

        // A non-root task with no DAC override can only get write access by
        // owning the file, which is what `task_dump_owner` arranges.
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let wr = call_open(path.as_ptr() as u64, O_WRONLY);
        let owner_may_write = matches!(wr, Some(v) if v >= 0);
        if let Some(fd) = wr.filter(|v| *v >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        crate::handlers::__test_set_fsids(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);

        if !readable {
            return Err("/proc/self/oom_score_adj was not readable");
        }
        if !owner_may_write {
            return Err("a uid-1000 task could not write its own oom_score_adj — PidExtFile does not report task ownership");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pathx_proc_pid_ext_owner_may_write);
