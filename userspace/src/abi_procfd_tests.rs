// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what `/proc/<pid>/fd/<n>` names.
//!
//! On Linux the link is `d_path(&file->f_path)`: the open file itself knows
//! what it names, so every descriptor that refers to it — a `dup`, a thread
//! of the process, a forked child, another process holding it — reads the
//! same string, the string follows a rename, and an unlinked file reads
//! `<path> (deleted)`. A file with no name in any mounted filesystem reads
//! its class instead (`pipe:[ino]`, `socket:[ino]`, `anon_inode:[eventfd]`,
//! `/memfd:<name> (deleted)`), never a placeholder.
//!
//! Programs resolve real paths this way. Bun's `fs.realpath` opens the file
//! `O_PATH` on a worker thread and reads the link; with a placeholder for an
//! answer it created its lock directory `anon_inode:[FileOps].lock` in the
//! current directory instead of next to its config file. glibc `ttyname`,
//! `fexecve`, `fchmodat(AT_SYMLINK_NOFOLLOW)` and systemd's `fd_get_path` /
//! `fd_reopen` read or reopen the same link.

use crate::abi_test_support::*;
use alloc::string::String;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200_000;
const O_NOFOLLOW: u64 = 0o400_000;
const O_CLOEXEC: u64 = 0o2_000_000;
const O_PATH: u64 = 0o10_000_000;
const O_TMPFILE: u64 = 0o20_000_000 | O_DIRECTORY;
const F_DUPFD: u64 = 0;
const F_DUPFD_CLOEXEC: u64 = 1030;

/// A second task of the fixture process (a `CLONE_FILES` thread) and a
/// second process.
const THREAD: u64 = FAKE_TASK + 21;
const OTHER: u64 = FAKE_TASK + 22;

fn open(path: &str, flags: u64, what: &'static str) -> Result<u64, &'static str> {
    let path = alloc::format!("{path}\0");
    match call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o644),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err(what),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn new_fd(r: Option<i64>, what: &'static str) -> Result<u64, &'static str> {
    match r {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err(what),
    }
}

/// `readlink("/proc/<who>/fd/<fd>")`.
fn link_at(who: &str, fd: u64) -> Result<String, &'static str> {
    let link = alloc::format!("/proc/{who}/fd/{fd}\0");
    let mut buf = [0u8; 256];
    match call_readlink(link.as_ptr() as u64, buf.as_mut_ptr() as u64, 255) {
        Some(n) if n > 0 => core::str::from_utf8(&buf[..n as usize])
            .map(String::from)
            .map_err(|_| "the fd link is not UTF-8"),
        _ => Err("readlink(/proc/<pid>/fd/N) failed"),
    }
}

fn link_of(fd: u64) -> Result<String, &'static str> {
    link_at("self", fd)
}

fn expect(fd: u64, want: &str, msg: &'static str) -> Result<(), &'static str> {
    if link_of(fd)? == want {
        Ok(())
    } else {
        Err(msg)
    }
}

fn st_ino(fd: u64) -> Result<u64, &'static str> {
    let mut sb = [0u8; 256];
    if call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) != Some(0) {
        return Err("fstat failed");
    }
    Ok(u64::from_ne_bytes(sb[8..16].try_into().unwrap()))
}

fn mkdir(path: &str) -> bool {
    let path = alloc::format!("{path}\0");
    call_mkdir(path.as_ptr() as u64, 0o755) == Some(0)
}

fn rename(old: &str, new: &str) -> bool {
    let (old, new) = (alloc::format!("{old}\0"), alloc::format!("{new}\0"));
    call_rename(old.as_ptr() as u64, new.as_ptr() as u64) == Some(0)
}

fn unlink(path: &str) -> bool {
    let path = alloc::format!("{path}\0");
    call_unlink(path.as_ptr() as u64) == Some(0)
}

fn symlink(target: &str, link: &str) -> bool {
    let (target, link) = (alloc::format!("{target}\0"), alloc::format!("{link}\0"));
    call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) == Some(0)
}

fn create(path: &str) -> bool {
    match open(path, O_CREAT | O_WRONLY, "create") {
        Ok(fd) => {
            close(fd);
            true
        }
        Err(_) => false,
    }
}

/// A tmpfs at `/pf` holding `f`, `d/f`, the symlinks `l -> /pf/d/f` and
/// `dl -> d`, with the procfs fd-link hook installed for the body.
fn with_fs(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_tmpfs("/pf", "size=1M", || {
        let prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let seeded = create("/pf/f")
            && mkdir("/pf/d")
            && create("/pf/d/f")
            && symlink("/pf/d/f", "/pf/l")
            && symlink("d", "/pf/dl");
        let outcome = if seeded {
            body()
        } else {
            Err("fixture: could not seed the tmpfs")
        };
        narf_filesystem::procfs::__test_fd_path_hook_restore(prev);
        outcome
    })
}

/// [`with_setup`] with the procfs fd-link hook installed, for the cases that
/// need no filesystem of their own.
fn with_links(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        let prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let outcome = body();
        narf_filesystem::procfs::__test_fd_path_hook_restore(prev);
        outcome
    })
}

/// Make `pid` a live process of its own (as `fork` would) whose descriptor
/// table is a copy of the fixture task's.
fn fork_process(pid: u64) {
    crate::fd::fork(FAKE_TASK, pid);
    crate::handlers::register_task_to_pid(pid, pid);
    crate::handlers::register_pid_task_mapping(pid, pid);
    if crate::task::task_get(pid).is_none() {
        let _ = crate::task::Task::new_registered(pid, pid);
    }
    crate::handlers::set_proc_comm(pid, "procfd-child");
    crate::handlers::set_proc_argv(pid, &["procfd-child"]);
    crate::handlers::__test_inject_parent_of(pid, FAKE_TASK);
}

fn reap_process(pid: u64) {
    set_task(FAKE_TASK);
    crate::fd::detach(pid);
    crate::handlers::release_reaped_task(pid);
    crate::handlers::__test_forget_task_pid(pid);
}

// ───────────────────────── opened by path ─────────────────────────

/// Bun `fs.realpath`: `open(path, O_PATH|O_CLOEXEC)` then
/// `readlink("/proc/self/fd/N")`.
fn smoke_abi_procfd_o_path_names_the_file() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_PATH | O_CLOEXEC, "open(O_PATH) failed")?;
        let r = expect(
            fd,
            "/pf/d/f",
            "an O_PATH descriptor is not named by its path",
        );
        close(fd);
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_o_path_names_the_file);

/// `open(path, O_RDONLY)` and `open(dir, O_DIRECTORY)`.
fn smoke_abi_procfd_rdonly_names_file_and_directory() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open(O_RDONLY) failed")?;
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(O_DIRECTORY) failed")?;
        let r = expect(
            fd,
            "/pf/f",
            "a read-only descriptor is not named by its path",
        )
        .and_then(|()| {
            expect(
                dir,
                "/pf/d",
                "a directory descriptor is not named by its path",
            )
        });
        close(dir);
        close(fd);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_rdonly_names_file_and_directory
);

/// `openat(dirfd, "name")` and `openat(dirfd, "../name")`: the name is the
/// file's own path, whatever it was opened relative to.
fn smoke_abi_procfd_openat_relative_to_dirfd() -> TestResult {
    with_fs(|| {
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(O_DIRECTORY) failed")?;
        let at = |name: &[u8], what| {
            new_fd(
                call(
                    Syscall::Openat.raw(),
                    a3(dir, name.as_ptr() as u64, O_RDONLY, 0),
                ),
                what,
            )
        };
        let inner = at(b"f\0", "openat(dirfd, \"f\") failed");
        let outer = at(b"../f\0", "openat(dirfd, \"../f\") failed");
        let r = inner
            .and_then(|fd| expect(fd, "/pf/d/f", "openat(dirfd, name) is not named dir/name"))
            .and(outer)
            .and_then(|fd| expect(fd, "/pf/f", "openat(dirfd, ../name) is not normalised"));
        for fd in [inner, outer].into_iter().flatten() {
            close(fd);
        }
        close(dir);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_openat_relative_to_dirfd
);

/// `O_CREAT` and `creat(2)` name the file they made.
fn smoke_abi_procfd_created_file_is_named() -> TestResult {
    with_fs(|| {
        let made = open("/pf/new", O_CREAT | O_RDWR, "open(O_CREAT) failed")?;
        let mut r = expect(
            made,
            "/pf/new",
            "an O_CREAT descriptor is not named by its path",
        );
        // creat(2) exists only where the arch wires it: arm64's generic
        // table has none (libc builds it from openat), as on Linux.
        let creat = if wired(Syscall::Creat) {
            let path = b"/pf/new2\0";
            let creat = new_fd(
                call(Syscall::Creat.raw(), a1(path.as_ptr() as u64, 0o644)),
                "creat failed",
            );
            r = r.and(creat).and_then(|fd| {
                expect(
                    fd,
                    "/pf/new2",
                    "a creat() descriptor is not named by its path",
                )
            });
            creat
        } else {
            Err("creat is not wired on this arch")
        };
        if let Ok(fd) = creat {
            close(fd);
        }
        close(made);
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_created_file_is_named);

/// The name is the resolved path: a final symlink is followed (and kept with
/// `O_PATH|O_NOFOLLOW`), a symlinked directory and `..` are resolved away.
fn smoke_abi_procfd_symlinks_and_dotdot_resolve() -> TestResult {
    with_fs(|| {
        let cases: [(&str, u64, &str, &'static str); 4] = [
            (
                "/pf/l",
                O_RDONLY,
                "/pf/d/f",
                "a final symlink was not resolved in the name",
            ),
            (
                "/pf/dl/f",
                O_RDONLY,
                "/pf/d/f",
                "a symlinked directory was not resolved",
            ),
            (
                "/pf/d/../f",
                O_RDONLY,
                "/pf/f",
                "`..` was not resolved in the name",
            ),
            (
                "/pf/l",
                O_PATH | O_NOFOLLOW,
                "/pf/l",
                "O_PATH|O_NOFOLLOW does not name the symlink itself",
            ),
        ];
        for (path, flags, want, msg) in cases {
            let fd = open(path, flags, "open through a symlink failed")?;
            let r = expect(fd, want, msg);
            close(fd);
            r?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_symlinks_and_dotdot_resolve
);

/// Reopening through the magic link (`fd_reopen`, `fexecve`) names the real
/// file, not the procfs path.
fn smoke_abi_procfd_reopen_through_magic_links() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_PATH | O_CLOEXEC, "open(O_PATH) failed")?;
        let re = open(
            &alloc::format!("/proc/self/fd/{fd}"),
            O_RDONLY,
            "reopen through /proc/self/fd/N failed",
        );
        let r = re.and_then(|fd| {
            expect(
                fd,
                "/pf/d/f",
                "a reopened descriptor is not named by the file",
            )
        });
        if let Ok(re) = re {
            close(re);
        }
        close(fd);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_reopen_through_magic_links
);

/// `O_TMPFILE`: `d_tmpfile` names the unlinked inode `#<ino>` in the
/// directory it was made in, so the link reads `<dir>/#<ino> (deleted)`.
fn smoke_abi_procfd_tmpfile_is_hash_ino_deleted() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d", O_TMPFILE | O_RDWR, "open(O_TMPFILE) failed")?;
        let want = st_ino(fd).map(|ino| alloc::format!("/pf/d/#{ino} (deleted)"));
        let got = link_of(fd);
        close(fd);
        if got? != want? {
            return Err("an O_TMPFILE descriptor is not named <dir>/#<ino> (deleted)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_tmpfile_is_hash_ino_deleted
);

// ─────────────────── every descriptor of the open file ───────────────────

/// `dup`, `dup2`, `dup3`, `F_DUPFD` and `F_DUPFD_CLOEXEC` are the same open
/// file and read the same name, also after the first descriptor is closed.
/// A descriptor number that is reused takes the name of its new file.
fn smoke_abi_procfd_dup_family_shares_the_name() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_RDONLY, "open failed")?;
        let dups = [
            new_fd(call(Syscall::Dup.raw(), a0(fd)), "dup failed"),
            new_fd(call_dup2(fd, 40), "dup2 failed"),
            new_fd(
                call(Syscall::Dup3.raw(), a2(fd, 41, O_CLOEXEC)),
                "dup3 failed",
            ),
            new_fd(
                call(Syscall::Fcntl.raw(), a2(fd, F_DUPFD, 50)),
                "F_DUPFD failed",
            ),
            new_fd(
                call(Syscall::Fcntl.raw(), a2(fd, F_DUPFD_CLOEXEC, 60)),
                "F_DUPFD_CLOEXEC failed",
            ),
        ];
        close(fd);
        let mut r = Ok(());
        for dup in dups {
            r = r.and(dup).and_then(|dup| {
                expect(dup, "/pf/d/f", "a duplicate does not read the file's name")
            });
        }
        // dup2 of an unnamed file over a named descriptor: the number now
        // names the unnamed file.
        let event = new_fd(call(Syscall::Eventfd.raw(), a1(0, 0)), "eventfd failed");
        let r = r.and(event).and_then(|event| {
            new_fd(call_dup2(event, 40), "dup2 over a named descriptor failed")?;
            expect(
                40,
                "anon_inode:[eventfd]",
                "a reused descriptor kept its old file's name",
            )
        });
        if let Ok(event) = event {
            close(event);
        }
        for dup in dups.into_iter().flatten() {
            close(dup);
        }
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_dup_family_shares_the_name
);

/// The failure that made Bun create `anon_inode:[FileOps].lock`: a thread
/// other than the leader opens the file and reads `/proc/self/fd/N`. The
/// descriptor table is the process's, so the link names the file whichever
/// thread opened it and whichever thread asks — and a directory descriptor
/// opened by one thread anchors another thread's `openat`.
fn smoke_abi_procfd_thread_open_is_named_for_the_process() -> TestResult {
    with_fs(|| {
        let dir = open("/pf/d", O_PATH | O_DIRECTORY, "open(dir) failed")?;
        crate::fd::share(FAKE_TASK, THREAD);
        crate::handlers::register_task_to_pid(THREAD, FAKE_TASK);
        set_task(THREAD);
        let opened = open("/pf/f", O_PATH | O_CLOEXEC, "open in a thread failed");
        let in_thread = opened.and_then(link_of);
        let at = new_fd(
            call(
                Syscall::Openat.raw(),
                a3(dir, c"f".as_ptr() as u64, O_RDONLY, 0),
            ),
            "openat on the leader's directory descriptor failed in a thread",
        );
        let at_link = at.and_then(link_of);
        set_task(FAKE_TASK);
        let in_leader = opened.and_then(link_of);
        crate::fd::detach(THREAD);
        crate::handlers::__test_forget_task_pid(THREAD);
        for fd in [opened, at].into_iter().flatten() {
            close(fd);
        }
        close(dir);
        if in_thread? != "/pf/f" {
            return Err("/proc/self/fd/N is not the path for a file a thread opened");
        }
        if in_leader? != "/pf/f" {
            return Err("the leader does not read the path of a file a thread opened");
        }
        if at_link? != "/pf/d/f" {
            return Err("openat on another thread's directory descriptor lost the path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_thread_open_is_named_for_the_process
);

/// A link to a directory leads on into it, in whichever procfs it is found and
/// under whichever of the caller's names, and never by the text it reads: a file
/// that was unlinked is still behind its link.
fn smoke_abi_procfd_link_is_followed_to_the_open_file() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry};
    with_fs(|| {
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let file = open("/pf/f", O_RDONLY, "open failed")?;
        let inode = st_ino(file)?;
        let link = alloc::format!("/proc/self/fd/{file}");
        let ready = symlink(&link, "/pf/ln") && unlink("/pf/f") && create("/pf/f (deleted)");
        let auth = bootstrap_mount_authority();
        let Ok(proc) = registry().mount(&auth, "/pf-proc", narf_filesystem::procfs::ProcFs) else {
            close(file);
            close(dir);
            return Err("fixture: could not mount a second procfs");
        };
        let mut below = [Ok(0); 3];
        for (below, who) in
            (below.iter_mut()).zip(["/proc/self", "/proc/thread-self", "/pf-proc/self"])
        {
            *below = open(
                &alloc::format!("{who}/fd/{dir}/f"),
                O_RDONLY,
                "a file below an open directory could not be reached through its link",
            );
        }
        let gone = open(
            "/pf/ln",
            O_RDONLY,
            "an unlinked file could not be opened through a symlink to its link",
        );
        // A procfs is one wherever it is mounted.
        let elsewhere = alloc::format!("/pf-proc/self/fd/{file}\0");
        let mut described = [0u8; 256];
        let (at, stat) = (elsewhere.as_ptr() as u64, described.as_mut_ptr() as u64);
        let described_ok = call(Syscall::Newfstatat.raw(), a3(AT_FDCWD, at, stat, 0)) == Some(0);
        let described = u64::from_ne_bytes(described[8..16].try_into().unwrap());
        let there = open(
            elsewhere.trim_end_matches('\0'),
            O_RDONLY,
            "an unlinked file could not be opened through the link in another procfs",
        );
        let slashed = call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                alloc::format!("{link}/\0").as_ptr() as u64,
                O_RDONLY,
                0,
            ),
        );
        let listed = call(
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                alloc::format!("/proc/self/fd/{dir}\0").as_ptr() as u64,
                O_RDONLY | O_CREAT,
                0o644,
            ),
        );
        let link = alloc::format!("{link}\0");
        let changed = call(
            Syscall::Fchmodat.raw(),
            a2(AT_FDCWD, link.as_ptr() as u64, 0o600),
        );
        // The file behind the link gets the attribute, and not the one that has
        // the name which the link reads.
        let (name, value) = (c"user.k".as_ptr() as u64, c"v".as_ptr() as u64);
        let stored = call(
            Syscall::Setxattr.raw(),
            a4(link.as_ptr() as u64, name, value, 1, 0),
        );
        let mut got = [0u8; 4];
        let got = got.as_mut_ptr() as u64;
        let decoy = c"/pf/f (deleted)".as_ptr() as u64;
        let held = [
            call(Syscall::Fgetxattr.raw(), a3(file, name, got, 4)),
            call(Syscall::Getxattr.raw(), a3(decoy, name, got, 4)),
        ];
        let names = below.map(|fd| fd.and_then(link_of));
        let reopened = gone.and_then(st_ino);
        let there_ino = there.and_then(st_ino);
        for fd in (below.into_iter())
            .chain([Ok(file), Ok(dir), gone, there])
            .flatten()
        {
            close(fd);
        }
        let _ = registry().unmount(&proc, "/pf-proc");
        if !ready {
            return Err("fixture: could not unlink the file");
        }
        for name in names {
            if name? != "/pf/d/f" {
                return Err("the link of a directory did not lead into it");
            }
        }
        if reopened? != inode {
            return Err("a symlink to a descriptor's link led to the name of the file");
        }
        if there_ino? != inode || !described_ok || described != inode {
            return Err("the link in another procfs did not lead to the unlinked file");
        }
        if slashed != Some(ENOTDIR) {
            return Err("the link of a file was one of a directory with a slash after it");
        }
        if listed != Some(EISDIR) {
            return Err("O_CREAT opened a directory through its link");
        }
        if changed != Some(0) {
            return Err("chmod did not reach an unlinked file through its link");
        }
        if stored != Some(0) || held != [Some(1), Some(ENODATA)] {
            return Err("setxattr did not reach an unlinked file through its link");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_is_followed_to_the_open_file
);

/// `MAXSYMLINKS` holds for a link that leads back to itself by way of a
/// descriptor, and a directory that was removed is no root.
fn smoke_abi_procfd_link_loops_and_removed_directories() -> TestResult {
    with_fs(|| {
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let ready =
            symlink(&alloc::format!("/proc/self/fd/{dir}/loop"), "/pf/d/loop") && mkdir("/pf/gone");
        let looped = call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, c"/pf/d/loop".as_ptr() as u64, O_RDONLY, 0),
        );
        let gone = open("/pf/gone", O_RDONLY | O_DIRECTORY, "open(dir) failed");
        let removed = call_rmdir(c"/pf/gone".as_ptr() as u64) == Some(0);
        let root = gone.map(|gone| {
            let link = alloc::format!("/proc/self/fd/{gone}\0");
            call(Syscall::Chroot.raw(), a0(link.as_ptr() as u64))
        });
        // A descriptor that is open on its own link: following that lands on a
        // symlink, which no open but an O_PATH one takes.
        let file = open("/pf/f", O_RDONLY, "open failed");
        let itself = file.and_then(|file| {
            let link = alloc::format!("/proc/self/fd/{file}");
            let on_link = open(&link, O_PATH | O_NOFOLLOW, "O_PATH open of a link failed")?;
            let moved = call(Syscall::Dup3.raw(), a2(on_link, file, 0));
            close(on_link);
            if moved != Some(file as i64) {
                return Err("fixture: dup3 failed");
            }
            let path = alloc::format!("{link}\0");
            let opened = call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, path.as_ptr() as u64, O_RDONLY, 0),
            );
            let held = open(&link, O_PATH, "O_PATH did not open the link it landed on")?;
            close(held);
            Ok(opened)
        });
        // So does one that is open on another symlink.
        let onward = open("/pf/l", O_PATH | O_NOFOLLOW, "O_PATH open of a link failed");
        let followed = onward.map(|fd| {
            let link = alloc::format!("/proc/self/fd/{fd}\0");
            call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, link.as_ptr() as u64, O_RDONLY, 0),
            )
        });
        for fd in [Ok(dir), gone, file, onward].into_iter().flatten() {
            close(fd);
        }
        if !ready || !removed {
            return Err("fixture: could not make the link and the directory");
        }
        if itself? != Some(ELOOP) {
            return Err("a descriptor's link that leads to itself was not -ELOOP");
        }
        if followed? != Some(ELOOP) {
            return Err("a descriptor's link was followed on from the symlink it led to");
        }
        if looped != Some(ELOOP) {
            return Err("a loop through a descriptor's link was not -ELOOP");
        }
        if root? != Some(ENOENT) {
            return Err("chroot took the link of a removed directory for a root");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_loops_and_removed_directories
);

/// `nd_jump_link`: a `/proc/<pid>` link that is followed on the way ends an
/// `openat2` walk that was to stay somewhere or to follow none, `cwd` like
/// `fd/N`. What lies in procfs itself is within bounds.
fn smoke_abi_procfd_links_end_a_scoped_walk() -> TestResult {
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    with_fs(|| {
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let proc = open("/proc", O_RDONLY | O_DIRECTORY, "open(/proc) failed")?;
        let openat2 = |path: &str, resolve: u64| {
            let path = alloc::format!("{path}\0");
            let how = [O_RDONLY, 0, resolve];
            let opened = call(
                Syscall::Openat2.raw(),
                a3(proc, path.as_ptr() as u64, how.as_ptr() as u64, 24),
            );
            if let Some(fd @ 0..) = opened {
                close(fd as u64);
            }
            opened
        };
        let mut wrong = None;
        for (resolve, refusal) in [
            (RESOLVE_NO_XDEV, EXDEV),
            (RESOLVE_NO_MAGICLINKS, ELOOP),
            (RESOLVE_BENEATH, EXDEV),
            (RESOLVE_IN_ROOT, EXDEV),
        ] {
            for link in [
                alloc::format!("self/fd/{dir}/f"),
                alloc::format!("thread-self/fd/{dir}"),
                String::from("self/cwd/pf/d/f"),
                String::from("self/root/pf/d/f"),
            ] {
                if openat2(&link, resolve) != Some(refusal) {
                    wrong = Some("a scoped openat2 followed a /proc link");
                }
            }
            // A `..` does not undo it. RESOLVE_IN_ROOT folds one by its spelling.
            if resolve != RESOLVE_IN_ROOT
                && openat2("self/cwd/../version", resolve) != Some(refusal)
            {
                wrong = Some("a scoped openat2 went over a /proc link and back");
            }
            if openat2("version", resolve).is_none_or(|fd| fd < 0)
                || openat2("self/fd", resolve).is_none_or(|fd| fd < 0)
            {
                wrong = Some("a scoped openat2 did not open what procfs has");
            }
        }
        close(proc);
        close(dir);
        wrong.map_or(Ok(()), Err)
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_links_end_a_scoped_walk
);

/// An open that comes back to a `/proc/<pid>` link by way of what has the name
/// of the program by now, or of the file of a descriptor, ends.
fn smoke_abi_procfd_open_through_reused_names_ends() -> TestResult {
    use narf_filesystem::procfs;
    with_fs(|| {
        let _before = procfs::__TestTaskHooks::save();
        procfs::install_proc_path_hooks(
            crate::handlers::proc_exe_path,
            crate::handlers::proc_cwd_path,
            crate::handlers::proc_root_path,
        );
        crate::handlers::set_proc_exe(FAKE_TASK, "/pf/x");
        let link = open(
            "/proc/self/exe",
            O_PATH | O_NOFOLLOW,
            "O_PATH open of the exe link failed",
        );
        let opened = link.and_then(|link| {
            if !symlink(&alloc::format!("/proc/self/fd/{link}"), "/pf/x") {
                return Err("fixture: could not make a symlink");
            }
            let open = |path: &core::ffi::CStr| {
                call(
                    Syscall::Openat.raw(),
                    a3(AT_FDCWD, path.as_ptr() as u64, O_RDONLY, 0),
                )
            };
            Ok([open(c"/proc/self/exe"), open(c"/pf/x")])
        });
        crate::handlers::set_proc_exe(FAKE_TASK, "/");
        if let Ok(link) = link {
            close(link);
        }
        if opened? != [Some(ELOOP); 2] {
            return Err("an open went on from the link that a descriptor is open on");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_open_through_reused_names_ends
);

/// `RESOLVE_*` holds for a walk that creates a file as well.
fn smoke_abi_procfd_scoped_create_stays_in_bounds() -> TestResult {
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    with_fs(|| {
        if !symlink("/pf", "/pf/d/out") {
            return Err("fixture: could not make a symlink");
        }
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let create = |path: &str, resolve: u64| {
            let path = alloc::format!("{path}\0");
            let how = [O_CREAT | O_WRONLY, 0o644, resolve];
            let opened = call(
                Syscall::Openat2.raw(),
                a3(dir, path.as_ptr() as u64, how.as_ptr() as u64, 24),
            );
            if let Some(fd @ 0..) = opened {
                close(fd as u64);
            }
            opened
        };
        let results = [
            (create("out/new", RESOLVE_BENEATH), EXDEV),
            (create("out/f", RESOLVE_BENEATH), EXDEV),
            (create("out/new", RESOLVE_NO_SYMLINKS), ELOOP),
        ];
        let within = create("new", RESOLVE_BENEATH);
        let again = create("new", RESOLVE_BENEATH);
        close(dir);
        if results.iter().any(|&(got, want)| got != Some(want)) {
            return Err("a scoped openat2 with O_CREAT followed a symlink out");
        }
        if let Ok(fd) = open("/pf/new", O_RDONLY, "none") {
            close(fd);
            return Err("a scoped openat2 created a file out of bounds");
        }
        if [within, again].iter().any(|fd| fd.is_none_or(|fd| fd < 0)) || !unlink("/pf/d/new") {
            return Err("a scoped openat2 did not create a file within bounds");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_scoped_create_stays_in_bounds
);

/// `tid_base_stuff` has `fd` too: `/proc/thread-self/fd/N` is the link
/// `/proc/self/fd/N` is, to read and to reopen through.
fn smoke_abi_procfd_thread_self_fd_is_the_same_link() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_PATH | O_CLOEXEC, "open(O_PATH) failed")?;
        let link = link_at("thread-self", fd);
        let re = open(
            &alloc::format!("/proc/thread-self/fd/{fd}"),
            O_RDONLY,
            "reopen through /proc/thread-self/fd/N failed",
        );
        let reopened = re.and_then(link_of);
        if let Ok(re) = re {
            close(re);
        }
        close(fd);
        if link? != "/pf/d/f" {
            return Err("/proc/thread-self/fd/N does not name the file");
        }
        if reopened? != "/pf/d/f" {
            return Err("a reopen through /proc/thread-self/fd/N is not named by the file");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_thread_self_fd_is_the_same_link
);

/// A forked child holds the same open files: it reads their names through
/// `/proc/self/fd`, and its parent reads them through `/proc/<child>/fd`.
fn smoke_abi_procfd_fork_child_and_other_readers() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_RDONLY, "open failed")?;
        fork_process(OTHER);
        let from_parent = link_at(&alloc::format!("{OTHER}"), fd);
        set_task(OTHER);
        let in_child = link_of(fd);
        reap_process(OTHER);
        close(fd);
        if in_child? != "/pf/d/f" {
            return Err("a forked child does not read the name of an inherited file");
        }
        if from_parent? != "/pf/d/f" {
            return Err("/proc/<child>/fd/N does not name the child's file");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_fork_child_and_other_readers
);

/// `pidfd_getfd` is `fget_task` + `receive_fd`: the caller holds the target's
/// open file, so it reads the same name and shares the file position.
fn smoke_abi_procfd_pidfd_getfd_is_the_same_open_file() -> TestResult {
    with_fs(|| {
        const SEEK_SET: u64 = 0;
        const SEEK_CUR: u64 = 1;
        let fd = open("/pf/d/f", O_RDWR, "open failed")?;
        let pidfd = new_fd(
            call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0)),
            "pidfd_open failed",
        );
        let got = pidfd.and_then(|pidfd| {
            new_fd(
                call(Syscall::PidfdGetfd.raw(), a3(pidfd, fd, 0, 0)),
                "pidfd_getfd failed",
            )
        });
        let link = got.and_then(link_of);
        let moved = call(Syscall::Lseek.raw(), a2(fd, 3, SEEK_SET));
        let seen = got.map(|got| call(Syscall::Lseek.raw(), a2(got, 0, SEEK_CUR)));
        for fd in [pidfd, got].into_iter().flatten() {
            close(fd);
        }
        close(fd);
        if link? != "/pf/d/f" {
            return Err("a pidfd_getfd descriptor does not read the file's name");
        }
        if moved != Some(3) || seen? != Some(3) {
            return Err("a pidfd_getfd descriptor does not share the file position");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_pidfd_getfd_is_the_same_open_file
);

/// `linkat(AT_SYMLINK_FOLLOW)` of `/proc/<pid>/fd/N` links that process's
/// file, not the caller's descriptor N, and following the link needs
/// `ptrace_may_access` as opening through it does. Without the flag the
/// source is the link itself, which no other filesystem can take.
fn smoke_abi_procfd_linkat_takes_the_other_process_file() -> TestResult {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const ENOENT_OR_EXDEV: [Option<i64>; 2] = [Some(EXDEV), Some(ENOENT)];
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let inner = open("/pf/d/f", O_RDONLY, "open(d/f) failed")?;
        let wanted = st_ino(inner);
        fork_process(OTHER);
        set_task(OTHER);
        let replaced = call(Syscall::Dup3.raw(), a2(inner, fd, 0));
        set_task(FAKE_TASK);
        let link = |pid: &str, new: &[u8], flags: u64| {
            let old = alloc::format!("/proc/{pid}/fd/{fd}\0");
            call(
                Syscall::Linkat.raw(),
                a4(
                    AT_FDCWD,
                    old.as_ptr() as u64,
                    AT_FDCWD,
                    new.as_ptr() as u64,
                    flags,
                ),
            )
        };
        let other = alloc::format!("{OTHER}");
        let linked = link(&other, b"/pf/new\0", AT_SYMLINK_FOLLOW);
        let unfollowed = link("self", b"/pf/unfollowed\0", 0);
        crate::handlers::__test_set_fsids(FAKE_TASK, 957, 957);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let refused = link(&other, b"/pf/refused\0", AT_SYMLINK_FOLLOW);
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        reap_process(OTHER);
        let new = open("/pf/new", O_RDONLY, "the link was not made");
        let got = new.and_then(st_ino);
        for fd in [Ok(fd), Ok(inner), new].into_iter().flatten() {
            close(fd);
        }
        if replaced != Some(fd as i64) {
            return Err("fixture: dup3 in the child failed");
        }
        if linked != Some(0) || got? != wanted? {
            return Err("linkat of /proc/<pid>/fd/N did not link that process's file");
        }
        if !ENOENT_OR_EXDEV.contains(&unfollowed) {
            return Err("linkat of /proc/self/fd/N without AT_SYMLINK_FOLLOW linked the file");
        }
        if refused != Some(EACCES) {
            return Err("linkat followed another user's /proc/<pid>/fd link");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_linkat_takes_the_other_process_file
);

/// Opening `/proc/self/fd/N` of an unlinked file is an open of that inode, so
/// `may_open` checks its mode: a descriptor for reading does not turn into one
/// for writing.
fn smoke_abi_procfd_reopen_of_unlinked_file_checks_its_mode() -> TestResult {
    with_fs(|| {
        let mode = b"/pf/f\0";
        if call(
            Syscall::Fchmodat.raw(),
            a2(AT_FDCWD, mode.as_ptr() as u64, 0o644),
        ) != Some(0)
        {
            return Err("fixture: chmod failed");
        }
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        if !unlink("/pf/f") {
            return Err("fixture: unlink failed");
        }
        let link = alloc::format!("/proc/self/fd/{fd}\0");
        let reopen = |flags: u64| {
            let got = call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, link.as_ptr() as u64, flags, 0),
            );
            if let Some(new) = got.filter(|&new| new >= 0) {
                close(new as u64);
                return Some(0);
            }
            got
        };
        let as_owner = reopen(O_RDWR);
        crate::handlers::__test_set_fsids(FAKE_TASK, 957, 957);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let read = reopen(O_RDONLY);
        let path_only = reopen(O_PATH);
        let write = [reopen(O_WRONLY), reopen(O_RDWR), reopen(O_RDONLY | O_TRUNC)];
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        close(fd);
        if as_owner != Some(0) {
            return Err("the owner could not reopen an unlinked file for writing");
        }
        if read != Some(0) || path_only != Some(0) {
            return Err("an unlinked file with mode 0644 could not be reopened for reading");
        }
        if write != [Some(EACCES); 3] {
            return Err("an unlinked file was reopened for writing against its mode");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_reopen_of_unlinked_file_checks_its_mode
);

/// `nd_jump_link`: following `/proc/self/fd/N` lands on the open file, so the
/// directories above it are not searched, and `proc_fd_permission` lets a
/// process search its own `fd` directory whoever that belongs to.
fn smoke_abi_procfd_link_does_not_walk_to_the_file() -> TestResult {
    with_fs(|| {
        let private = b"/pf/p\0";
        if call_mkdir(private.as_ptr() as u64, 0o700) != Some(0)
            || !mkdir("/pf/p/d")
            || !create("/pf/p/d/f")
        {
            return Err("fixture: could not make the private directory");
        }
        let file = open("/pf/p/d/f", O_RDONLY, "open failed")?;
        let dir = open("/pf/p/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        crate::handlers::__test_set_fsids(FAKE_TASK, 957, 957);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::proc_task::set_dumpable_of_image(FAKE_TASK, false);
        let by_name = open("/pf/p/d/f", O_RDONLY, "refused");
        let reopened = open(
            &alloc::format!("/proc/self/fd/{file}"),
            O_RDONLY,
            "a file behind a private directory could not be reopened",
        );
        let below = open(
            &alloc::format!("/proc/self/fd/{dir}/f"),
            O_RDONLY,
            "a file below an open directory could not be reached through its link",
        );
        crate::proc_task::set_dumpable_of_image(FAKE_TASK, true);
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        for fd in [Ok(file), Ok(dir), by_name, reopened, below]
            .into_iter()
            .flatten()
        {
            close(fd);
        }
        if by_name.is_ok() {
            return Err("a file in another user's 0700 directory was opened by name");
        }
        reopened.and(below).map(|_| ())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_does_not_walk_to_the_file
);

/// `proc_pid_get_link` asks `ptrace_may_access` wherever a walk meets the
/// link, so another process's descriptor is not reached through a symlink to
/// it either.
fn smoke_abi_procfd_symlink_to_a_link_needs_ptrace_access() -> TestResult {
    const DAC_READ_SEARCH: u64 = 1 << 2;
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        fork_process(OTHER);
        let linked = symlink(&alloc::format!("/proc/{OTHER}/fd/{fd}"), "/pf/ln");
        let allowed = open("/pf/ln", O_RDONLY, "root could not open through the link");
        crate::handlers::__test_set_fsids(FAKE_TASK, 957, 957);
        crate::handlers::__test_set_caps(FAKE_TASK, DAC_READ_SEARCH, DAC_READ_SEARCH);
        let refused = open("/pf/ln", O_RDONLY, "refused");
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        for fd in [Ok(fd), allowed, refused].into_iter().flatten() {
            close(fd);
        }
        reap_process(OTHER);
        if !linked {
            return Err("fixture: symlink failed");
        }
        allowed?;
        if refused.is_ok() {
            return Err("a symlink reached another process's descriptor without ptrace access");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_symlink_to_a_link_needs_ptrace_access
);

/// `execve(2)` follows a `/proc/<pid>/exe` link like every other call: with
/// ptrace access to that process only.
fn smoke_abi_procfd_exec_of_an_exe_link_needs_ptrace_access() -> TestResult {
    with_fs(|| {
        // An empty program, so that an exec which finds it says ENOEXEC.
        let path = c"/pf/f".as_ptr() as u64;
        let ready = call(Syscall::Fchmodat.raw(), a2(AT_FDCWD, path, 0o755)) == Some(0);
        fork_process(OTHER);
        crate::handlers::set_proc_exe(OTHER, "/pf/f");
        crate::handlers::set_proc_exe(FAKE_TASK, "/pf/f");
        let link = alloc::format!("/proc/{OTHER}/exe\0");
        let exec = |path: u64| call(Syscall::Execve.raw(), a2(path, 0, 0));
        let allowed = exec(link.as_ptr() as u64);
        let _ = call(Syscall::Setfsgid.raw(), a0(957));
        let _ = call(Syscall::Setfsuid.raw(), a0(957));
        crate::handlers::__test_set_caps(FAKE_TASK, 0, crate::handlers::CAP_FULL_SET);
        let refused = exec(link.as_ptr() as u64);
        let own = exec(c"/proc/self/exe".as_ptr() as u64);
        let by_name = exec(path);
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        crate::handlers::set_proc_exe(FAKE_TASK, "/");
        reap_process(OTHER);
        if !ready || [allowed, own, by_name] != [Some(ENOEXEC); 3] {
            return Err("the program was not found by its name and the links to it");
        }
        if refused != Some(EACCES) {
            return Err("execve followed another user's /proc/<pid>/exe link");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exec_of_an_exe_link_needs_ptrace_access
);

/// [`with_fs`] in which `/pf/f` may be executed, and the fixture task and
/// `OTHER` run it. It is empty, so that an exec which finds it says ENOEXEC.
fn with_running_program(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    use narf_filesystem::procfs;
    with_fs(|| {
        let _before = procfs::__TestTaskHooks::save();
        procfs::install_proc_path_hooks(
            crate::handlers::proc_exe_path,
            crate::handlers::proc_cwd_path,
            crate::handlers::proc_root_path,
        );
        if call_chmod(c"/pf/f".as_ptr() as u64, 0o755) != Some(0) {
            return Err("fixture: chmod failed");
        }
        let program = crate::handlers::resolve_file_absolute_ext("/pf/f", false)
            .ok_or("fixture: no program")?;
        fork_process(OTHER);
        for task in [FAKE_TASK, OTHER] {
            crate::handlers::set_proc_exe_with_file(task, "/pf/f", Some(program.clone()));
        }
        let outcome = body();
        crate::handlers::set_proc_exe(FAKE_TASK, "/");
        crate::handlers::__test_forget_program(OTHER);
        reap_process(OTHER);
        outcome
    })
}

/// What an `openat` of `path` says, with the file closed again: 0 or an errno.
fn opens(path: &str, flags: u64) -> Option<i64> {
    let path = alloc::format!("{path}\0");
    let opened = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0),
    )?;
    if let Ok(fd) = u64::try_from(opened) {
        close(fd);
        return Some(0);
    }
    Some(opened)
}

/// `execveat(fd, "", AT_EMPTY_PATH)`.
fn exec_fd(fd: u64) -> Option<i64> {
    let empty = c"".as_ptr() as u64;
    call(Syscall::Execveat.raw(), a4(fd, empty, 0, 0, 0x1000))
}

fn exec(path: &str) -> Option<i64> {
    let path = alloc::format!("{path}\0");
    call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0))
}

/// What the link `/proc/<who>/exe` reads.
fn program_of(who: &str) -> Option<String> {
    let link = alloc::format!("/proc/{who}/exe\0");
    let mut buf = [0u8; 256];
    let n = call_readlink(link.as_ptr() as u64, buf.as_mut_ptr() as u64, 255)?;
    core::str::from_utf8(buf.get(..usize::try_from(n).ok()?)?)
        .map(String::from)
        .ok()
}

/// `mm->exe_file` is an open file: the `/proc/<pid>/exe` link goes on leading to
/// the program, and reads where it is, once that is renamed, another file has
/// its old name, and it is unlinked. It does so in any procfs.
fn smoke_abi_procfd_exe_link_leads_to_the_running_file() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry};
    with_running_program(|| {
        let auth = bootstrap_mount_authority();
        let proc = registry()
            .mount(&auth, "/pf-proc", narf_filesystem::procfs::ProcFs)
            .map_err(|_| "fixture: could not mount a second procfs")?;
        let mut links = alloc::vec![
            String::from("/proc/self/exe"),
            String::from("/pf-proc/self/exe"),
            String::from("/pf/exe"),
        ];
        links.push(alloc::format!("/proc/{OTHER}/exe"));
        links.push(alloc::format!("/pf-proc/{OTHER}/exe"));
        let outcome = (|| {
            let before = open("/pf/f", O_RDONLY, "fixture: open failed")?;
            let inode = st_ino(before);
            close(before);
            let inode = inode?;
            // Whoever goes by the old name finds a file that nobody may execute.
            let moved =
                symlink("/proc/self/exe", "/pf/exe") && rename("/pf/f", "/pf/g") && create("/pf/f");
            if !moved || exec("/pf/f") != Some(EACCES) {
                return Err("fixture: could not replace the program");
            }
            for (name, removed) in [("/pf/g", false), ("/pf/g (deleted)", true)] {
                if removed && !(unlink("/pf/g") && create("/pf/g") && create("/pf/g (deleted)")) {
                    return Err("fixture: unlink failed");
                }
                for who in [String::from("self"), alloc::format!("{OTHER}")] {
                    if program_of(&who).as_deref() != Some(name) {
                        return Err("the link does not read where the program is now");
                    }
                }
                for link in &links {
                    if exec(link) != Some(ENOEXEC) {
                        return Err("execve did not run the program that the link leads to");
                    }
                    let fd = open(link, O_RDONLY, "the program could not be opened")?;
                    let (found, shown) = (st_ino(fd), link_of(fd));
                    close(fd);
                    if found? != inode {
                        return Err("an open of the link found another file");
                    }
                    if shown? != name {
                        return Err("the file opened through the link has another name");
                    }
                }
            }
            Ok(())
        })();
        let _ = registry().unmount(&proc, "/pf-proc");
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exe_link_leads_to_the_running_file
);

/// The link leads out of the root of the caller, and to the program under a file
/// that is mounted over its name. So does that of a descriptor opened from it.
fn smoke_abi_procfd_exe_link_does_not_go_by_the_name() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry};
    with_running_program(|| {
        let auth = bootstrap_mount_authority();
        let link = alloc::format!("/proc/{OTHER}/exe");
        let hidden = registry()
            .bind_mount(&auth, "/pf/d/f", "/pf/f")
            .map_err(|_| "fixture: could not mount a file")?;
        let covered = [exec("/pf/f"), exec(&link), exec("/proc/self/exe")];
        let opened = open(&link, O_RDONLY, "the program below a mount was not opened");
        let shown = opened.and_then(link_of);
        let inode = opened.and_then(st_ino);
        let again = opened.and_then(|fd| {
            let path = alloc::format!("/proc/self/fd/{fd}");
            let again = open(&path, O_RDONLY, "the descriptor was not opened again")?;
            let inode = st_ino(again);
            close(again);
            let flags = narf_filesystem::mnt_flags::READONLY;
            let set = registry().set_flags_at("/pf", flags);
            let written = opens(&path, O_RDONLY | O_TRUNC);
            let _ = registry().set_flags_at("/pf", 0);
            Ok((inode?, exec(&path), exec_fd(fd), set, written))
        });
        if let Ok(fd) = opened {
            close(fd);
        }
        let _ = registry().unmount(&hidden, "/pf/f");
        let ready = mkdir("/pf/d/proc");
        let proc = registry()
            .mount(&auth, "/pf/d/proc", narf_filesystem::procfs::ProcFs)
            .map_err(|_| "fixture: could not mount a second procfs")?;
        let chrooted = call(Syscall::Chroot.raw(), a0(c"/pf/d".as_ptr() as u64)) == Some(0);
        let outside = [exec("/f"), exec(&link), exec("/proc/self/exe")];
        crate::handlers::__test_root_dir_reset();
        let _ = registry().unmount(&proc, "/pf/d/proc");
        if covered != [Some(EACCES), Some(ENOEXEC), Some(ENOEXEC)] {
            return Err("the link led to what is mounted over the program");
        }
        if shown? != "/pf/f" {
            return Err("a file opened below a mount has lost its name");
        }
        let (again, by_link, by_fd, set, written) = again?;
        if again != inode? || [by_link, by_fd] != [Some(ENOEXEC); 2] {
            return Err("a descriptor of the program led to what is mounted over it");
        }
        if !set || written != Some(EROFS) {
            return Err("a file on a read-only mount was opened for writing");
        }
        if !ready || !chrooted {
            return Err("fixture: chroot failed");
        }
        if outside != [Some(EACCES), Some(ENOEXEC), Some(ENOEXEC)] {
            return Err("the link did not lead out of the caller's root");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exe_link_does_not_go_by_the_name
);

/// The mode of the program and the flags of its mount count for the link as well,
/// with or without a name, and so does the access to its process.
fn smoke_abi_procfd_exe_link_asks_what_a_name_asks() -> TestResult {
    with_running_program(|| {
        let flags = narf_filesystem::mnt_flags::NOEXEC;
        let link = alloc::format!("/proc/{OTHER}/exe");
        for removed in [false, true] {
            if removed && !unlink("/pf/f") {
                return Err("fixture: unlink failed");
            }
            if [exec(&link), opens(&link, O_RDONLY)] != [Some(ENOEXEC), Some(0)] {
                return Err("the program was not found");
            }
            // `deny_write_access`.
            if [O_RDWR, O_WRONLY].map(|flags| opens(&link, flags)) != [Some(ETXTBSY); 2] {
                return Err("a program that runs was opened for writing");
            }
            if !narf_filesystem::registry().set_flags_at("/pf", flags) {
                return Err("fixture: could not set the mount flags");
            }
            let noexec = exec(&link);
            let _ = narf_filesystem::registry().set_flags_at("/pf", 0);
            let _ = call(Syscall::Setfsgid.raw(), a0(957));
            let _ = call(Syscall::Setfsuid.raw(), a0(957));
            crate::handlers::__test_set_caps(FAKE_TASK, 0, crate::handlers::CAP_FULL_SET);
            let refused = [exec(&link), opens(&link, O_RDONLY)];
            let own = exec("/proc/self/exe");
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_caps_reset();
            if noexec != Some(EACCES) {
                return Err("a program on a noexec mount was run through its link");
            }
            if refused != [Some(EACCES); 2] || own != Some(ENOEXEC) {
                return Err("the link of another user's process was followed, or not one's own");
            }
        }
        // A process that runs no program has a link to nothing.
        crate::handlers::__test_forget_program(OTHER);
        let path = alloc::format!("{link}\0");
        let path = path.as_ptr() as u64;
        let mut buf = [0u8; 256];
        let nothing = [
            exec(&link),
            opens(&link, O_RDONLY),
            call(Syscall::Faccessat.raw(), a2(AT_FDCWD, path, 0)),
            call_stat(path, buf.as_mut_ptr() as u64),
            call_readlink(path, buf.as_mut_ptr() as u64, 255),
            call(
                Syscall::Linkat.raw(),
                a4(AT_FDCWD, path, AT_FDCWD, c"/pf/n".as_ptr() as u64, 0x400),
            ),
        ];
        if nothing != [Some(ENOENT); 6] {
            return Err("the link of a process without a program led somewhere");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exe_link_asks_what_a_name_asks
);

/// A link is one in a procfs alone, whatever the path of something else is.
fn smoke_abi_procfd_links_are_in_a_procfs_only() -> TestResult {
    with_running_program(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let links = [
            String::from("/proc/self/exe"),
            alloc::format!("/proc/{OTHER}/exe"),
            alloc::format!("/proc/self/fd/{fd}"),
        ];
        let chrooted = call(Syscall::Chroot.raw(), a0(c"/pf/d".as_ptr() as u64)) == Some(0);
        let missing = (links.each_ref()).map(|link| [exec(link), opens(link, O_RDONLY)]);
        let seeded = mkdir("/proc")
            && mkdir("/proc/self")
            && mkdir("/proc/self/fd")
            && create("/proc/self/exe")
            && create(&links[2]);
        // They are plain files, which nobody may execute.
        let plain = [&links[0], &links[2]].map(|link| {
            let fd = open(link, O_RDONLY, "a plain file was not opened")?;
            let inode = st_ino(fd);
            close(fd);
            Ok((inode?, exec(link)))
        });
        crate::handlers::__test_root_dir_reset();
        let running = st_ino(fd);
        close(fd);
        if !chrooted || !seeded {
            return Err("fixture: could not make the files");
        }
        if missing != [[Some(ENOENT); 2]; 3] {
            return Err("a link was found without a procfs");
        }
        let running = running?;
        for found in plain {
            let found: Result<_, &'static str> = found;
            let (inode, ran) = found?;
            if inode == running || ran != Some(EACCES) {
                return Err("a plain file was taken for a link");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_links_are_in_a_procfs_only
);

/// What the calls that change or describe a file by its name say of `path`:
/// truncate, chmod, chown, utimensat, setxattr, access, newfstatat, statx,
/// statfs and inotify_add_watch.
fn by_name(path: &str) -> [Option<i64>; 10] {
    let path = alloc::format!("{path}\0");
    let path = path.as_ptr() as u64;
    let mut buf = [0u8; 256];
    let buf = buf.as_mut_ptr() as u64;
    // 1000 s and 2000 s.
    let times = [1000u64, 0, 2000, 0];
    let watcher = call(Syscall::InotifyInit1.raw(), a0(0)).unwrap_or(-1) as u64;
    let results = [
        call(Syscall::Truncate.raw(), a1(path, 7)),
        call(Syscall::Fchmodat.raw(), a2(AT_FDCWD, path, 0o604)),
        call(Syscall::Fchownat.raw(), a4(AT_FDCWD, path, 957, 958, 0)),
        call(
            Syscall::Utimensat.raw(),
            a3(AT_FDCWD, path, times.as_ptr() as u64, 0),
        ),
        call(
            Syscall::Setxattr.raw(),
            a4(path, c"user.k".as_ptr() as u64, c"v".as_ptr() as u64, 1, 0),
        ),
        call(Syscall::Faccessat.raw(), a2(AT_FDCWD, path, 0)),
        call(Syscall::Newfstatat.raw(), a3(AT_FDCWD, path, buf, 0)),
        call(Syscall::Statx.raw(), a4(AT_FDCWD, path, 0, 0x7ff, buf)),
        call(Syscall::Statfs.raw(), a1(path, buf)),
        call(Syscall::InotifyAddWatch.raw(), a2(watcher, path, 2)).map(|wd| wd.min(0)),
    ];
    close(watcher);
    results
}

/// Mode, inode, size and mtime of the open file `fd`.
fn attributes(fd: u64) -> Result<[u64; 4], &'static str> {
    let mut sb = [0u8; 256];
    if call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) != Some(0) {
        return Err("fstat failed");
    }
    let at = |offset: usize| u64::from_ne_bytes(sb[offset..offset + 8].try_into().unwrap());
    Ok([u64::from(stat_mode(&sb) & 0o7777), at(8), at(48), at(88)])
}

/// `st_ino` of what `path` leads to.
fn ino_at(path: &str) -> Result<u64, &'static str> {
    let path = alloc::format!("{path}\0");
    let mut sb = [0u8; 256];
    let args = a3(AT_FDCWD, path.as_ptr() as u64, sb.as_mut_ptr() as u64, 0);
    if call(Syscall::Newfstatat.raw(), args) != Some(0) {
        return Err("stat failed");
    }
    Ok(u64::from_ne_bytes(sb[8..16].try_into().unwrap()))
}

/// The file `fd` was changed by [`by_name`]. Takes the attribute away again.
fn is_changed(fd: u64, ino: u64) -> Result<bool, &'static str> {
    let [mode, is, _, mtime] = attributes(fd)?;
    let name = c"user.k".as_ptr() as u64;
    let mut value = [0u8; 4];
    let got = call(
        Syscall::Fgetxattr.raw(),
        a3(fd, name, value.as_mut_ptr() as u64, 4),
    );
    let removed = call(Syscall::Fremovexattr.raw(), a1(fd, name));
    let has_value = got == Some(1) && value[0] == b'v' && removed == Some(0);
    Ok([mode, is, mtime] == [0o604, ino, 2000] && has_value)
}

/// A link to an open file leads the calls that take a name to that file, also
/// once its name is gone and another file has it, and for a descriptor of
/// another process alike.
fn smoke_abi_procfd_calls_by_name_reach_a_removed_file() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/f", O_RDWR, "open failed")?;
        fork_process(OTHER);
        let result = (|| {
            if !unlink("/pf/f") || !create("/pf/f") {
                return Err("fixture: could not replace the file");
            }
            let new = open("/pf/f", O_RDONLY, "the new file was not opened")?;
            let untouched = attributes(new)?;
            let ino = st_ino(fd)?;
            for who in [String::from("self"), alloc::format!("{OTHER}")] {
                let reset = call(Syscall::Fchmod.raw(), a1(fd, 0o755)) == Some(0)
                    && call(Syscall::Ftruncate.raw(), a1(fd, 0)) == Some(0);
                if !reset {
                    return Err("fixture: could not reset the file");
                }
                if by_name(&alloc::format!("/proc/{who}/fd/{fd}")) != [Some(0); 10] {
                    return Err("a call by the link of a removed file failed");
                }
                if !is_changed(fd, ino)? || attributes(fd)?[2] != 7 {
                    return Err("a call by a link did not reach the removed file");
                }
            }
            let same = attributes(new)? == untouched;
            close(new);
            if !same {
                return Err("a call by a link reached the file that has the name now");
            }
            Ok(())
        })();
        reap_process(OTHER);
        close(fd);
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_calls_by_name_reach_a_removed_file
);

/// So does the link to a program that runs, once that is removed.
fn smoke_abi_procfd_calls_by_name_reach_a_removed_program() -> TestResult {
    with_running_program(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let ino = st_ino(fd)?;
        let removed = unlink("/pf/f");
        let done = by_name(&alloc::format!("/proc/{OTHER}/exe"));
        let changed = is_changed(fd, ino);
        close(fd);
        if !removed {
            return Err("fixture: could not remove the program");
        }
        // `vfs_truncate`: nobody writes to a program that runs.
        if done[0] != Some(ETXTBSY) || done[1..] != [Some(0); 9] || !changed? {
            return Err("a call by the exe link did not reach the removed program");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_calls_by_name_reach_a_removed_program
);

/// A mode change by the link of a file on a read-only mount is refused, whether
/// or not the file has a name left. A pipe is a file as well.
fn smoke_abi_procfd_calls_by_name_ask_the_mount_of_the_file() -> TestResult {
    use narf_filesystem::{mnt_flags, registry};
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let link = alloc::format!("/proc/self/fd/{fd}");
        let removed = unlink("/pf/f");
        let set = registry().set_flags_at("/pf", mnt_flags::READONLY);
        let refused = by_name(&link);
        let _ = registry().set_flags_at("/pf", 0);
        close(fd);
        let mut ends = [0u32; 2];
        let piped = call(Syscall::Pipe2.raw(), a1(ends.as_mut_ptr() as u64, 0));
        let [read, write] = ends.map(u64::from);
        let link = alloc::format!("/proc/self/fd/{read}\0");
        let args = a2(AT_FDCWD, link.as_ptr() as u64, 0);
        let pipe = call(Syscall::Faccessat.raw(), args);
        close(read);
        close(write);
        if !removed || !set || piped != Some(0) {
            return Err("fixture: could not make the files");
        }
        if refused[..5] != [Some(EROFS); 5] || refused[5..] != [Some(0); 5] {
            return Err("a removed file on a read-only mount was changed by its link");
        }
        if pipe != Some(0) {
            return Err("access(2) of the link to a pipe failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_calls_by_name_ask_the_mount_of_the_file
);

/// Whether a watch by `link`, of the open file `fd`, reports a write to that.
fn is_write_reported(fd: u64, link: &str) -> Result<bool, &'static str> {
    const IN_MODIFY: u64 = 2;
    const O_NONBLOCK: u64 = 0o4000;
    let link = alloc::format!("{link}\0");
    let watcher = new_fd(
        call(Syscall::InotifyInit1.raw(), a0(O_NONBLOCK)),
        "inotify_init1 failed",
    )?;
    let args = a2(watcher, link.as_ptr() as u64, IN_MODIFY);
    let added = call(Syscall::InotifyAddWatch.raw(), args);
    let args = a2(fd, c"text".as_ptr() as u64, 4);
    let written = call(Syscall::Write.raw(), args);
    let mut event = [0u8; 64];
    let args = a2(watcher, event.as_mut_ptr() as u64, 64);
    let read = call(Syscall::Read.raw(), args);
    close(watcher);
    Ok(matches!(added, Some(wd) if wd > 0) && written == Some(4) && read == Some(16))
}

/// The flags of the mount that a file was opened on count for its link and its
/// descriptor also when that mount went with its namespace, and something covers the
/// file.
fn smoke_abi_procfd_link_keeps_the_flags_of_a_mount_that_is_gone() -> TestResult {
    use narf_filesystem::mnt_flags::READONLY;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    // Whether the caller is in a new namespace, which has `/pf` with `flags`.
    let unshare = |flags: u64| {
        call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) == Some(0)
            && crate::handlers::current_mount_namespace()
                .is_some_and(|ns| ns.store().set_flags_at("/pf", flags))
    };
    let case = |flags: u64, errno: i64| -> Result<(), &'static str> {
        let first = unshare(flags);
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let ino = st_ino(fd);
        let covered = unshare(0) && mount_at("/pf/d/f", "/pf/f", MS_BIND) == Some(0);
        let link = alloc::format!("/proc/self/fd/{fd}");
        let done = by_name(&link);
        let writes = opens(&link, O_RDWR);
        let name = c"user.fd".as_ptr() as u64;
        let by_fd = call(Syscall::Fsetxattr.raw(), a4(fd, name, name, 1, 0));
        let found = ino_at(&link);
        close(fd);
        if !first || !covered {
            return Err("fixture: could not cover the file");
        }
        if found? != ino? {
            return Err("the link led to what is mounted over the file");
        }
        if done[..5] != [Some(errno); 5] || done[5..] != [Some(0); 5] || by_fd != Some(errno) {
            return Err("a change did not go by the mount that is gone");
        }
        if writes != Some(errno) {
            return Err("an open for writing did not go by the mount that is gone");
        }
        Ok(())
    };
    with_fs(|| {
        let read_only = case(READONLY, EROFS);
        crate::handlers::clear_current_mount_namespace_for_test();
        let writable = case(0, 0);
        crate::handlers::clear_current_mount_namespace_for_test();
        read_only.and(writable)
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_keeps_the_flags_of_a_mount_that_is_gone
);

const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;

fn mount_at(source: &str, target: &str, flags: u64) -> Option<i64> {
    let source = alloc::format!("{source}\0");
    let target = alloc::format!("{target}\0");
    let args = a4(source.as_ptr() as u64, target.as_ptr() as u64, 0, flags, 0);
    call(Syscall::Mount.raw(), args)
}

/// What is mounted over a file that is open is not what the link leads to. Another
/// mount by the link goes on top of that.
fn smoke_abi_procfd_link_leads_below_a_later_mount() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry};
    with_fs(|| {
        let auth = bootstrap_mount_authority();
        let fd = open("/pf/f", O_RDWR, "open failed")?;
        let link = alloc::format!("/proc/self/fd/{fd}");
        let mount = registry()
            .bind_mount(&auth, "/pf/d/f", "/pf/f")
            .map_err(|_| "fixture: could not mount a file")?;
        let found = (|| {
            let again = open(&link, O_RDWR, "the covered file was not opened by its link")?;
            let inode = st_ino(again);
            close(again);
            Ok([st_ino(fd)?, inode?, ino_at(&link)?])
        })();
        let changed = by_name(&link);
        let watched = is_write_reported(fd, &link);
        let reset = call(Syscall::Ftruncate.raw(), a1(fd, 7)) == Some(0);
        let above = open("/pf/f", O_RDONLY, "the mounted file was not opened")?;
        let above_is = attributes(above);
        let name = c"user.k".as_ptr() as u64;
        let [own, others] = [fd, above].map(|fd| {
            let args = a3(fd, name, core::ptr::null::<u8>() as u64, 0);
            call(Syscall::Fgetxattr.raw(), args)
        });
        let taken = call(Syscall::Fremovexattr.raw(), a1(fd, name));
        close(above);
        let remounted = mount_at("", &link, MS_REMOUNT | MS_BIND);
        let on_top = mount_at("/pf/l", &link, MS_BIND);
        let args = a1(c"/pf/f".as_ptr() as u64, 0);
        let off_again = call(Syscall::Umount2.raw(), args);
        let _ = registry().unmount(&mount, "/pf/f");
        let below = attributes(fd);
        let shown = link_of(fd);
        close(fd);
        let [ino, opened, described] = found?;
        if opened != ino || described != ino {
            return Err("the link led to what is mounted over the file");
        }
        let [mode, is, size, _] = below?;
        if changed != [Some(0); 10] || !reset || [mode, is, size] != [0o604, ino, 7] {
            return Err("a call by the link did not reach the covered file");
        }
        if [own, taken] != [Some(1), Some(0)] || others != Some(ENODATA) {
            return Err("an xattr call by descriptor did not reach the covered file");
        }
        if remounted != Some(EINVAL) {
            return Err("a remount by the link of a covered file changed another mount");
        }
        if [on_top, off_again] != [Some(0); 2] {
            return Err("nothing could be mounted by the link of a covered file");
        }
        if !watched? {
            return Err("a watch by the link of a covered file missed a write");
        }
        if above_is?[0] != 0o644 {
            return Err("a call by the link changed what is mounted over the file");
        }
        if shown? != "/pf/f" {
            return Err("a covered file has lost its name");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_leads_below_a_later_mount
);

/// A watch by the link of a removed file reports what is done to that file, and
/// opening it by the link with `O_TRUNC` empties it.
fn smoke_abi_procfd_removed_file_is_watched_and_truncated() -> TestResult {
    const IN_MODIFY: u32 = 2;
    const O_NONBLOCK: u64 = 0o4000;
    with_fs(|| {
        let fd = open("/pf/f", O_RDWR, "open failed")?;
        let link = alloc::format!("/proc/self/fd/{fd}");
        let watched = alloc::format!("{link}\0");
        let removed = unlink("/pf/f");
        let watcher = new_fd(
            call(Syscall::InotifyInit1.raw(), a0(O_NONBLOCK)),
            "inotify_init1 failed",
        )?;
        let add = || {
            let args = a2(watcher, watched.as_ptr() as u64, u64::from(IN_MODIFY));
            call(Syscall::InotifyAddWatch.raw(), args)
        };
        let wd = [add(), add()];
        let event = || {
            let mut event = [0u8; 64];
            let args = a2(watcher, event.as_mut_ptr() as u64, 64);
            let read = call(Syscall::Read.raw(), args);
            let word = |at: usize| u32::from_ne_bytes(event[at..at + 4].try_into().unwrap());
            (read, word(0), word(4))
        };
        let written = call(Syscall::Write.raw(), a2(fd, c"text".as_ptr() as u64, 4));
        let of_write = event();
        let quiet = event().0;
        let again = open(&link, O_RDWR | O_TRUNC, "the removed file was not opened");
        let of_open = event();
        let size = attributes(fd).map(|[_, _, size, _]| size);
        for fd in [fd, watcher] {
            close(fd);
        }
        close(again?);
        if !removed || written != Some(4) || !matches!(wd[0], Some(wd) if wd > 0) {
            return Err("a removed file could not be watched by its link");
        }
        if wd[0] != wd[1] {
            return Err("one file has two watches in one instance");
        }
        let modified = (Some(16), wd[0].unwrap_or(0) as u32, IN_MODIFY);
        if of_write != modified || quiet == Some(16) {
            return Err("a write to a removed file was not reported once");
        }
        if size? != 0 {
            return Err("O_TRUNC by the link did not empty the removed file");
        }
        if of_open != modified {
            return Err("O_TRUNC of a removed file was not reported");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_removed_file_is_watched_and_truncated
);

/// A file whose path looks like that of a link, in a root without a procfs, is
/// what every call that takes a name finds.
fn smoke_abi_procfd_calls_by_name_know_a_link_by_its_directory() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/f", O_RDWR, "open failed")?;
        let dir = open("/pf", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let untouched = attributes(fd)?;
        let link = alloc::format!("/proc/self/fd/{fd}");
        let through = alloc::format!("/proc/self/fd/{dir}");
        let inside = alloc::format!("{through}/f");
        let chrooted = call(Syscall::Chroot.raw(), a0(c"/pf/d".as_ptr() as u64)) == Some(0);
        let missing = [by_name(&link), by_name(&inside)];
        let seeded = mkdir("/proc")
            && mkdir("/proc/self")
            && mkdir("/proc/self/fd")
            && create(&link)
            && mkdir(&through)
            && create(&inside);
        let found = [&link, &inside].map(|path| {
            let done = by_name(path);
            let fd = open(path, O_RDONLY, "a plain file was not opened")?;
            let is = attributes(fd);
            let by_path = ino_at(path);
            close(fd);
            Ok::<_, &'static str>((done, is?, by_path?))
        });
        crate::handlers::__test_root_dir_reset();
        let same = attributes(fd);
        close(dir);
        close(fd);
        if !chrooted || !seeded {
            return Err("fixture: could not make the files");
        }
        if missing != [[Some(ENOENT); 10]; 2] {
            return Err("a call by name found a link without a procfs");
        }
        for found in found {
            let (done, [mode, ino, size, mtime], by_path) = found?;
            if done != [Some(0); 10] || [mode, size, mtime] != [0o604, 7, 2000] || by_path != ino {
                return Err("a call by name did not reach a plain file");
            }
        }
        if same? != untouched {
            return Err("a call by the name of a plain file reached a descriptor's");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_calls_by_name_know_a_link_by_its_directory
);

/// A program that the kernel starts is a file as well, found by a symlink here.
fn smoke_abi_procfd_exe_link_of_a_program_the_kernel_starts() -> TestResult {
    with_running_program(|| {
        let fd = open("/pf/d/f", O_WRONLY, "open failed")?;
        let written = call(Syscall::Write.raw(), a2(fd, c"x".as_ptr() as u64, 1));
        let inode = st_ino(fd);
        close(fd);
        crate::handlers::set_proc_exe_at(FAKE_TASK, "/pf/l");
        if written != Some(1) || program_of("self").as_deref() != Some("/pf/d/f") {
            return Err("the link does not read what the program is");
        }
        let program = open("/proc/self/exe", O_RDONLY, "the program was not opened")?;
        let found = st_ino(program);
        close(program);
        if found? != inode? {
            return Err("the link led to another file than the program");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exe_link_of_a_program_the_kernel_starts
);

/// `linkat(AT_SYMLINK_FOLLOW)` of the link gives the program another name.
fn smoke_abi_procfd_exe_link_can_be_linked() -> TestResult {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    with_running_program(|| {
        let link = |new: &core::ffi::CStr| {
            let (old, new) = (c"/proc/self/exe".as_ptr() as u64, new.as_ptr() as u64);
            call(
                Syscall::Linkat.raw(),
                a4(AT_FDCWD, old, AT_FDCWD, new, AT_SYMLINK_FOLLOW),
            )
        };
        if !rename("/pf/f", "/pf/g") || !create("/pf/f") {
            return Err("fixture: rename failed");
        }
        if link(c"/pf/h") != Some(0) {
            return Err("the program could not be linked");
        }
        // The other file of its old name may not be executed.
        if [exec("/pf/h"), exec("/pf/f")] != [Some(ENOEXEC), Some(EACCES)] {
            return Err("another file than the program was linked");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_exe_link_can_be_linked
);

/// `proc_pid_get_link` asks for ptrace access whatever the system call that
/// follows the link does with the file, so a caller without it can neither
/// change nor look at another process's file through its descriptors.
fn smoke_abi_procfd_changes_through_a_link_need_ptrace_access() -> TestResult {
    const R_OK: u64 = 4;
    const AT_EACCESS: u64 = 0x200;
    with_fs(|| {
        // The caller owns the file, so nothing but the link is in the way.
        let path = c"/pf/f".as_ptr() as u64;
        let owned = call(Syscall::Fchownat.raw(), a4(AT_FDCWD, path, 957, 957, 0)) == Some(0);
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        fork_process(OTHER);
        let link = alloc::format!("/proc/{OTHER}/fd/{fd}");
        let linked = symlink(&link, "/pf/ln");
        let link = alloc::format!("{link}\0");
        let link = link.as_ptr() as u64;
        let mut sb = [0u8; 256];
        let sb = sb.as_mut_ptr() as u64;
        let all = |link: u64| {
            [
                call(Syscall::Fchmodat.raw(), a2(AT_FDCWD, link, 0o600)),
                call(Syscall::Fchownat.raw(), a4(AT_FDCWD, link, 957, 957, 0)),
                call(Syscall::Newfstatat.raw(), a3(AT_FDCWD, link, sb, 0)),
                call(
                    Syscall::Faccessat2.raw(),
                    a3(AT_FDCWD, link, R_OK, AT_EACCESS),
                ),
                call(Syscall::Statx.raw(), a4(AT_FDCWD, link, 0, 0x7ff, sb)),
            ]
        };
        let through = c"/pf/ln".as_ptr() as u64;
        // The fs ids alone change, and with them the effective capabilities.
        let _ = call(Syscall::Setfsgid.raw(), a0(957));
        let _ = call(Syscall::Setfsuid.raw(), a0(957));
        crate::handlers::__test_set_caps(FAKE_TASK, 0, crate::handlers::CAP_FULL_SET);
        let by_name = call(Syscall::Fchmodat.raw(), a2(AT_FDCWD, path, 0o640));
        let refused = [all(link), all(through)];
        // `do_mount` looks its target up before it asks who may mount.
        let mount = call(
            Syscall::Mount.raw(),
            a4(
                c"tmpfs".as_ptr() as u64,
                link,
                c"tmpfs".as_ptr() as u64,
                0,
                0,
            ),
        );
        // The real ids are root's still, and `access(2)` goes by them and by
        // the permitted capabilities, at the end of a symlink as well.
        let access = |link: u64| call(Syscall::Faccessat.raw(), a2(AT_FDCWD, link, R_OK));
        let real = [access(link), access(through)];
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        let allowed = all(link);
        // The other way round: another user's program that root owns.
        let _ = call(Syscall::Setreuid.raw(), a1(957, u64::from(u32::MAX)));
        let unreal = [access(link), access(through)];
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        reap_process(OTHER);
        close(fd);
        if !owned || !linked || by_name != Some(0) {
            return Err("fixture: the caller does not own the file");
        }
        if refused != [[Some(EACCES); 5]; 2] || mount != Some(EACCES) {
            return Err("another user's /proc/<pid>/fd link was followed without ptrace access");
        }
        if allowed != [Some(0); 5] {
            return Err("root could not follow another process's /proc/<pid>/fd link");
        }
        if real != [Some(0); 2] || unreal != [Some(EACCES); 2] {
            return Err("access(2) did not follow the link by the caller's real ids");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_changes_through_a_link_need_ptrace_access
);

// ─────────────────────── the name follows the file ───────────────────────

/// `d_move`: after `rename(2)` of the file, of its directory, or into another
/// directory, the link reads the new path.
fn smoke_abi_procfd_rename_is_followed() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let inner = open("/pf/d/f", O_RDONLY, "open(d/f) failed")?;
        let r = (|| {
            if !rename("/pf/f", "/pf/g") {
                return Err("fixture: rename failed");
            }
            expect(fd, "/pf/g", "the link does not follow a rename of the file")?;
            if !rename("/pf/g", "/pf/d/h") {
                return Err("fixture: rename into another directory failed");
            }
            expect(
                fd,
                "/pf/d/h",
                "the link does not follow a rename across directories",
            )?;
            if !rename("/pf/d", "/pf/e") {
                return Err("fixture: rename of the directory failed");
            }
            expect(
                dir,
                "/pf/e",
                "a directory's link does not follow its rename",
            )?;
            expect(
                inner,
                "/pf/e/f",
                "the link does not follow a rename of the parent",
            )?;
            expect(
                fd,
                "/pf/e/h",
                "a moved file does not follow a rename of its new parent",
            )
        })();
        close(inner);
        close(dir);
        close(fd);
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_rename_is_followed);

/// `d_unlinked`: an unlinked file, a file replaced by a rename and a removed
/// directory read `<path> (deleted)`; a new file made at the same path does
/// not.
fn smoke_abi_procfd_unlink_reads_deleted() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/f", O_RDONLY, "open failed")?;
        let target = open("/pf/d/f", O_RDONLY, "open(d/f) failed")?;
        let r = (|| {
            if !unlink("/pf/f") {
                return Err("fixture: unlink failed");
            }
            expect(
                fd,
                "/pf/f (deleted)",
                "an unlinked file does not read (deleted)",
            )?;
            let again = open("/pf/f", O_CREAT | O_RDWR, "recreate failed")?;
            let fresh = expect(
                again,
                "/pf/f",
                "a file made at an unlinked path reads (deleted)",
            );
            let old = expect(
                fd,
                "/pf/f (deleted)",
                "recreating the path revived the old link",
            );
            if !rename("/pf/f", "/pf/d/f") {
                close(again);
                return Err("fixture: rename over an open file failed");
            }
            let replaced = expect(
                target,
                "/pf/d/f (deleted)",
                "a file replaced by rename does not read (deleted)",
            );
            let moved = expect(
                again,
                "/pf/d/f",
                "the replacing file does not read the new path",
            );
            close(again);
            fresh.and(old).and(replaced).and(moved)?;
            if !mkdir("/pf/gone") {
                return Err("fixture: mkdir failed");
            }
            let gone = open("/pf/gone", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
            let path = b"/pf/gone\0";
            let removed = call_rmdir(path.as_ptr() as u64) == Some(0);
            let r = expect(
                gone,
                "/pf/gone (deleted)",
                "a removed directory does not read (deleted)",
            );
            close(gone);
            if !removed {
                return Err("fixture: rmdir failed");
            }
            r
        })();
        close(target);
        close(fd);
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_unlink_reads_deleted);

/// One path is two places once a mount namespace has a mount of its own there:
/// what is renamed or removed on it says nothing about a file that was opened
/// on the other mount. A mount that both namespaces have is one place.
fn smoke_abi_procfd_name_is_of_the_mount_it_was_opened_on() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    with_fs(|| {
        let file = open("/pf/f", O_RDONLY, "open failed")?;
        let inner = open("/pf/d/f", O_RDONLY, "open(d/f) failed")?;
        let dir = open("/pf/d", O_RDONLY | O_DIRECTORY, "open(dir) failed")?;
        let r = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("fixture: unshare(CLONE_NEWNS) failed");
            }
            if !rename("/pf/f", "/pf/g") {
                return Err("fixture: rename on the shared mount failed");
            }
            expect(
                file,
                "/pf/g",
                "a rename in a copied namespace is not followed by the file",
            )?;
            let mounted = call(
                Syscall::Mount.raw(),
                a4(
                    c"tmpfs".as_ptr() as u64,
                    c"/pf".as_ptr() as u64,
                    c"tmpfs".as_ptr() as u64,
                    0,
                    0,
                ),
            );
            if mounted != Some(0) {
                return Err("fixture: could not mount over /pf");
            }
            if !create("/pf/g") || !mkdir("/pf/d") || !create("/pf/d/f") {
                return Err("fixture: could not fill the second tmpfs");
            }
            let own = open("/pf/g", O_RDONLY, "open on the second tmpfs failed")?;
            let done = rename("/pf/d", "/pf/e") && unlink("/pf/e/f") && unlink("/pf/g");
            let gone = expect(
                own,
                "/pf/g (deleted)",
                "a file removed on its own mount does not read (deleted)",
            );
            close(own);
            if !done {
                return Err("fixture: changes on the second tmpfs failed");
            }
            gone?;
            expect(
                file,
                "/pf/g",
                "unlink on another mount renamed a file opened on this one",
            )?;
            expect(
                dir,
                "/pf/d",
                "rename on another mount renamed a directory opened on this one",
            )?;
            expect(
                inner,
                "/pf/d/f",
                "rename on another mount renamed a file below that directory",
            )
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        for fd in [file, inner, dir] {
            close(fd);
        }
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_name_is_of_the_mount_it_was_opened_on
);

/// A directory bound over itself, as service sandboxes do for the paths they
/// may write, is the same directory: a name changed on either mount changes
/// for a file opened on the other.
fn smoke_abi_procfd_name_is_followed_across_a_self_bind() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const MS_BIND: u64 = 1 << 12;
    with_fs(|| {
        let before = open("/pf/d/f", O_RDONLY, "open(d/f) failed")?;
        let r = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("fixture: unshare(CLONE_NEWNS) failed");
            }
            let path = c"/pf/d".as_ptr() as u64;
            if call(Syscall::Mount.raw(), a4(path, path, 0, MS_BIND, 0)) != Some(0) {
                return Err("fixture: could not bind the directory over itself");
            }
            if !rename("/pf/d/f", "/pf/d/g") {
                return Err("fixture: rename on the bind mount failed");
            }
            expect(
                before,
                "/pf/d/g",
                "a rename on the bind mount is not followed by a file below it",
            )?;
            let on_bind = open("/pf/d/g", O_RDONLY, "open on the bind mount failed")?;
            crate::handlers::clear_current_mount_namespace_for_test();
            let done = unlink("/pf/d/g");
            let gone = expect(
                on_bind,
                "/pf/d/g (deleted)",
                "an unlink below the bind mount is not seen by a file on it",
            );
            close(on_bind);
            if !done {
                return Err("fixture: unlink failed");
            }
            gone
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        close(before);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_name_is_followed_across_a_self_bind
);

// ─────────────────────── files with no path ───────────────────────

/// `pipefs_dname` / `sockfs_dname`: `pipe:[ino]` and `socket:[ino]`, with the
/// inode `fstat` reports.
fn smoke_abi_procfd_pipe_and_socket_read_class_and_inode() -> TestResult {
    with_links(|| {
        let mut fds = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(fds.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        let sock = new_fd(
            call(Syscall::SocketOpen.raw(), a2(1, 1, 0)),
            "socket failed",
        );
        let mut pair = [0i32; 2];
        let paired = call(
            Syscall::SocketPair.raw(),
            a3(1, 1, 0, pair.as_mut_ptr() as u64),
        ) == Some(0);
        let mut r = Ok(());
        for (fd, class) in [
            (Ok(fds[0] as u64), "pipe"),
            (Ok(fds[1] as u64), "pipe"),
            (sock, "socket"),
            (Ok(pair[0] as u64), "socket"),
        ] {
            r = r.and(fd).and_then(|fd| {
                let want = alloc::format!("{class}:[{}]", st_ino(fd)?);
                expect(
                    fd,
                    &want,
                    "a pipe or socket does not read <class>:[<st_ino>]",
                )
            });
        }
        for fd in [fds[0], fds[1], pair[0], pair[1]] {
            close(fd as u64);
        }
        if let Ok(sock) = sock {
            close(sock);
        }
        if !paired {
            return Err("socketpair failed");
        }
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_pipe_and_socket_read_class_and_inode
);

/// `anon_inode_getfile(name, …)`: each anonymous-inode file reads the class
/// name its creator gives it on Linux.
fn smoke_abi_procfd_anon_inode_classes() -> TestResult {
    with_links(|| {
        let mask = [0u8; 8];
        let cases: [(Option<i64>, &str, &'static str); 7] = [
            (
                call(Syscall::Eventfd.raw(), a1(0, 0)),
                "anon_inode:[eventfd]",
                "eventfd is not anon_inode:[eventfd]",
            ),
            (
                call(Syscall::EpollCreate.raw(), a0(0)),
                "anon_inode:[eventpoll]",
                "epoll is not anon_inode:[eventpoll]",
            ),
            (
                call(Syscall::TimerfdCreate.raw(), a1(1, 0)),
                "anon_inode:[timerfd]",
                "timerfd is not anon_inode:[timerfd]",
            ),
            (
                call(
                    Syscall::Signalfd.raw(),
                    a3(u64::MAX, mask.as_ptr() as u64, 8, 0),
                ),
                "anon_inode:[signalfd]",
                "signalfd is not anon_inode:[signalfd]",
            ),
            (
                call(Syscall::InotifyInit1.raw(), a0(0)),
                "anon_inode:inotify",
                "inotify is not anon_inode:inotify",
            ),
            (
                call(Syscall::FanotifyInit.raw(), a1(0, 0)),
                "anon_inode:[fanotify]",
                "fanotify is not anon_inode:[fanotify]",
            ),
            (
                call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0)),
                "anon_inode:[pidfd]",
                "pidfd is not anon_inode:[pidfd]",
            ),
        ];
        let mut r = Ok(());
        for (made, want, msg) in cases {
            let fd = new_fd(made, "fixture: could not create an anonymous-inode file");
            r = r.and(fd).and_then(|fd| expect(fd, want, msg));
            if let Ok(fd) = fd {
                close(fd);
            }
        }
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_anon_inode_classes);

/// Files on kernel-internal mounts: `memfd_create` is shmem's
/// `/memfd:<name> (deleted)`, `memfd_secret` is `/secretmem (deleted)`.
fn smoke_abi_procfd_memfd_and_secretmem() -> TestResult {
    with_links(|| {
        let name = b"cfg\0";
        let memfd = new_fd(
            call(Syscall::MemfdCreate.raw(), a1(name.as_ptr() as u64, 0)),
            "memfd_create failed",
        );
        let secret = new_fd(
            call(Syscall::MemfdSecret.raw(), a0(0)),
            "memfd_secret failed",
        );
        let r = memfd
            .and_then(|fd| {
                expect(
                    fd,
                    "/memfd:cfg (deleted)",
                    "a memfd is not /memfd:<name> (deleted)",
                )
            })
            .and(secret)
            .and_then(|fd| {
                expect(
                    fd,
                    "/secretmem (deleted)",
                    "memfd_secret is not /secretmem (deleted)",
                )
            });
        for fd in [memfd, secret].into_iter().flatten() {
            close(fd);
        }
        r
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_memfd_and_secretmem);

/// Device nodes are ordinary paths: `/dev/null`, and the pty master reads
/// the ptmx node it was opened through.
fn smoke_abi_procfd_device_nodes_read_their_path() -> TestResult {
    with_links(|| {
        let null = open("/dev/null", O_RDWR, "open(/dev/null) failed")?;
        let ptmx = open("/dev/ptmx", O_RDWR, "open(/dev/ptmx) failed");
        let r = expect(null, "/dev/null", "/dev/null is not named by its path")
            .and(ptmx)
            .and_then(|fd| expect(fd, "/dev/ptmx", "a pty master is not named /dev/ptmx"));
        if let Ok(fd) = ptmx {
            close(fd);
        }
        close(null);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_device_nodes_read_their_path
);

/// `stat` through the link is the file (`proc_fd_link` is a jump, not a
/// path), `lstat` is the link, and `fdinfo` exists for every descriptor.
fn smoke_abi_procfd_stat_lstat_and_fdinfo() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_PATH | O_CLOEXEC, "open(O_PATH) failed")?;
        let link = alloc::format!("/proc/self/fd/{fd}\0");
        let info = alloc::format!("/proc/self/fdinfo/{fd}");
        let mut via = [0u8; 256];
        let mut own = [0u8; 256];
        let stat = call_stat(link.as_ptr() as u64, via.as_mut_ptr() as u64);
        let lstat = call_lstat(link.as_ptr() as u64, own.as_mut_ptr() as u64);
        let ino = st_ino(fd);
        let fdinfo = open(&info, O_RDONLY, "open(/proc/self/fdinfo/N) failed");
        if let Ok(fdinfo) = fdinfo {
            close(fdinfo);
        }
        close(fd);
        if stat != Some(0) || u64::from_ne_bytes(via[8..16].try_into().unwrap()) != ino? {
            return Err("stat through /proc/self/fd/N is not the file");
        }
        if lstat != Some(0) || stat_mode(&own) & 0o170_000 != 0o120_000 {
            return Err("lstat of /proc/self/fd/N is not a symlink");
        }
        fdinfo.map(|_| ())
    })
}
kernel_test_in!("syscall_abi/procfd", smoke_abi_procfd_stat_lstat_and_fdinfo);

/// `d_path` renders relative to the reader's root: after `chroot("/pf")` the
/// file `/pf/d/f` reads `/d/f`.
fn smoke_abi_procfd_link_is_relative_to_the_readers_root() -> TestResult {
    with_fs(|| {
        let fd = open("/pf/d/f", O_RDONLY, "open failed")?;
        let root = b"/pf\0";
        let chrooted = call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) == Some(0);
        // `/proc` is not mounted below the new root, so ask the procfs hook
        // the link is rendered by directly.
        let seen = crate::handlers::fd_path_of(FAKE_TASK, fd as u32).map(|snapshot| snapshot.path);
        crate::handlers::__test_root_dir_reset();
        close(fd);
        if !chrooted {
            return Err("fixture: chroot failed");
        }
        if seen.as_deref() != Some("/d/f") {
            return Err("the link is not rendered relative to the reader's root");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_link_is_relative_to_the_readers_root
);

/// Opening `/proc/<pid>/fd/N` reopens the PID's descriptor N, not the
/// caller's (`proc_fd_link` walks the target task's files table). NARF
/// resolved N in the caller's own table: with the number free there the
/// reopen of another process's eventfd failed ENOENT, and with it in use the
/// caller silently got its own file (a diagnostic that reopened another
/// process's pty that way read FIONREAD from its own stdin: ENOTTY).
fn smoke_abi_procfd_reopen_names_the_owners_descriptor() -> TestResult {
    with_fs(|| {
        let event = new_fd(call(Syscall::Eventfd.raw(), a1(0, 0)), "eventfd failed")?;
        fork_process(OTHER);
        // The child keeps its inherited eventfd at `event`; the caller (the
        // parent) closes its own copy, so that number is free in its table.
        close(event);
        let reopened = open(
            &alloc::format!("/proc/{OTHER}/fd/{event}"),
            O_RDWR,
            "reopen of another process's anonymous descriptor failed",
        );
        let r = reopened.and_then(|fd| {
            expect(
                fd,
                "anon_inode:[eventfd]",
                "/proc/<pid>/fd/N reopened something other than the pid's descriptor",
            )
        });
        if let Ok(fd) = reopened {
            close(fd);
        }
        reap_process(OTHER);
        r
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_procfd_reopen_names_the_owners_descriptor
);
