// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: search permission on every path walk.
//!
//! `fs/namei.c`: `link_path_walk` asks `may_lookup` for MAY_EXEC on the
//! directory before every component, whatever system call the path is for, so a
//! directory that a task may not search hides all that is below it, and whether
//! there is anything. A walk that starts at a descriptor or at the working
//! directory starts there. `net/unix/af_unix.c`: `unix_find_bsd` wants
//! MAY_WRITE on the socket as well.
//!
//! The walk also decides which directory the call works on: one that is put in
//! its place afterwards is not it.

use core::ffi::CStr;
use narf_lib::tcb_arena::TcbArc;

use crate::abi_test_support::*;
use crate::handlers::{current_resolve_parent_absolute, walk_path, WalkStart};

const F_OK: u64 = 0;
const O_RDONLY: u64 = 0;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_DIRECTORY: u64 = 0o200_000;
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const UNPRIVILEGED: u32 = 957;

type Outcome = Result<(), &'static str>;

fn ptr(path: &CStr) -> u64 {
    path.as_ptr() as u64
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

/// The result of a call that returns a descriptor: 0, or its errno.
fn closed(result: Option<i64>) -> Option<i64> {
    match result {
        Some(fd) if fd >= 0 => {
            close(fd);
            Some(0)
        }
        other => other,
    }
}

fn open(path: &CStr, flags: u64) -> Option<i64> {
    call(Syscall::Openat.raw(), a3(AT_FDCWD, ptr(path), flags, 0o666))
}

fn mkdir(path: &CStr, mode: u64) -> bool {
    // Past the umask.
    call_mkdir(ptr(path), 0o700) == Some(0) && call_chmod(ptr(path), mode) == Some(0)
}

fn create(path: &CStr) -> bool {
    closed(open(path, O_CREAT | O_RDWR)) == Some(0) && call_chmod(ptr(path), 0o666) == Some(0)
}

fn stat(path: &CStr) -> Option<i64> {
    let mut sb = [0u8; STAT_SIZE];
    call_stat(ptr(path), sb.as_mut_ptr() as u64)
}

fn statat(dirfd: u64, path: &CStr) -> Option<i64> {
    let mut sb = [0u8; STAT_SIZE];
    call(
        Syscall::Newfstatat.raw(),
        a3(dirfd, ptr(path), sb.as_mut_ptr() as u64, 0),
    )
}

/// `struct sockaddr_un`, with its length.
fn unix_addr(path: &CStr) -> ([u8; 110], u64) {
    let mut addr = [0u8; 110];
    let name = path.to_bytes_with_nul();
    addr[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    addr[2..2 + name.len()].copy_from_slice(name);
    (addr, 2 + name.len() as u64)
}

fn unix_socket(kind: u64) -> Option<u64> {
    let fd = call(Syscall::SocketOpen.raw(), a2(AF_UNIX, kind, 0))?;
    u64::try_from(fd).ok()
}

fn bind(fd: u64, path: &CStr) -> Option<i64> {
    let (addr, len) = unix_addr(path);
    call(Syscall::SocketBind.raw(), a2(fd, addr.as_ptr() as u64, len))
}

/// A new socket that listens at `path`. Its `accept` does not wait.
fn listen_at(path: &CStr) -> Option<u64> {
    let fd = unix_socket(SOCK_STREAM | SOCK_NONBLOCK)?;
    let listening =
        bind(fd, path) == Some(0) && call(Syscall::SocketListen.raw(), a1(fd, 8)) == Some(0);
    if !listening {
        close(fd as i64);
        return None;
    }
    Some(fd)
}

/// Take a connection and close it.
fn accept(fd: u64) -> Option<i64> {
    closed(call(Syscall::SocketAccept.raw(), a2(fd, 0, 0)))
}

/// `bind` of a new socket, which is closed again.
fn bind_new(path: &CStr) -> Option<i64> {
    let fd = unix_socket(SOCK_STREAM)?;
    let bound = bind(fd, path);
    close(fd as i64);
    bound
}

fn connect_new(kind: u64, path: &CStr) -> Option<i64> {
    let fd = unix_socket(kind)?;
    let (addr, len) = unix_addr(path);
    let connected = call(
        Syscall::SocketConnect.raw(),
        a2(fd, addr.as_ptr() as u64, len),
    );
    close(fd as i64);
    connected
}

fn connect(path: &CStr) -> Option<i64> {
    connect_new(SOCK_STREAM, path)
}

/// `sendto` of one byte from a new datagram socket.
fn sendto(path: &CStr) -> Option<i64> {
    let fd = unix_socket(SOCK_DGRAM)?;
    let (addr, len) = unix_addr(path);
    let sent = call(
        Syscall::SocketSend.raw(),
        SyscallArgs {
            arg0: fd,
            arg1: b"x".as_ptr() as u64,
            arg2: 1,
            arg4: addr.as_ptr() as u64,
            arg5: len,
            ..SyscallArgs::default()
        },
    );
    close(fd as i64);
    sent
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

/// `/ps/priv`, which only root may search, with a file, a symlink and a
/// directory everyone may use; `/ps/open`, which everyone may use; and symlinks
/// into the former.
fn fixture() -> Outcome {
    let made = mkdir(c"/ps/priv", 0o700)
        && mkdir(c"/ps/priv/shared", 0o777)
        && mkdir(c"/ps/open", 0o777)
        && create(c"/ps/priv/f")
        && create(c"/ps/priv/shared/g")
        && create(c"/ps/open/o")
        && call_symlink(ptr(c"/ps/priv/f"), ptr(c"/ps/final")) == Some(0)
        && call_symlink(ptr(c"priv/shared"), ptr(c"/ps/middle")) == Some(0);
    if made {
        Ok(())
    } else {
        Err("fixture: could not make the files")
    }
}

/// A system call on a path, and what to say when it did not check the way.
type OnPath = (&'static str, fn(&CStr) -> Option<i64>);

/// Calls that need something to be at the path, and leave no trace of having
/// failed.
const LOOKUPS: &[OnPath] = &[
    ("open(2)", |path| closed(open(path, O_RDONLY))),
    ("stat(2)", stat),
    ("lstat(2)", |path| {
        let mut sb = [0u8; STAT_SIZE];
        call_lstat(ptr(path), sb.as_mut_ptr() as u64)
    }),
    ("statx(2)", |path| {
        let mut out = [0u8; 256];
        call(
            Syscall::Statx.raw(),
            a4(AT_FDCWD, ptr(path), 0, 0x7ff, out.as_mut_ptr() as u64),
        )
    }),
    ("access(2)", |path| call_access(ptr(path), F_OK)),
    ("readlink(2)", |path| {
        let mut buf = [0u8; 64];
        call_readlink(ptr(path), buf.as_mut_ptr() as u64, 64)
    }),
    ("chmod(2)", |path| call_chmod(ptr(path), 0o600)),
    ("chown(2)", |path| {
        call_chown(ptr(path), u64::from(u32::MAX), u64::from(u32::MAX))
    }),
    ("lchown(2)", |path| {
        call_lchown(ptr(path), u64::from(u32::MAX), u64::from(u32::MAX))
    }),
    ("utimes(2)", |path| call_utimes(ptr(path), 0)),
    ("truncate(2)", |path| {
        call(Syscall::Truncate.raw(), a1(ptr(path), 0))
    }),
    ("statfs(2)", |path| {
        let mut out = [0u8; 256];
        call(
            Syscall::Statfs.raw(),
            a1(ptr(path), out.as_mut_ptr() as u64),
        )
    }),
    ("listxattr(2)", |path| {
        call(Syscall::Listxattr.raw(), a2(ptr(path), 0, 0))
    }),
    ("getxattr(2)", |path| {
        let name = c"user.narf".as_ptr() as u64;
        call(Syscall::Getxattr.raw(), a3(ptr(path), name, 0, 0))
    }),
    ("file_getattr(2)", |path| {
        let mut out = [0u8; 24];
        let out = out.as_mut_ptr() as u64;
        call(
            Syscall::FileGetattr.raw(),
            a4(AT_FDCWD, ptr(path), out, 24, 0),
        )
    }),
    ("name_to_handle_at(2)", |path| {
        let mut handle = [0u8; 136];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount = [0u8; 4];
        let (handle, mount) = (handle.as_mut_ptr() as u64, mount.as_mut_ptr() as u64);
        call(
            Syscall::NameToHandleAt.raw(),
            a4(AT_FDCWD, ptr(path), handle, mount, 0),
        )
    }),
    ("inotify_add_watch(2)", |path| {
        const IN_MODIFY: u64 = 2;
        let fd = call(Syscall::InotifyInit1.raw(), a0(0)).filter(|&fd| fd >= 0)?;
        let watch = call(
            Syscall::InotifyAddWatch.raw(),
            a2(fd as u64, ptr(path), IN_MODIFY),
        );
        close(fd);
        watch
    }),
    ("listdir", |path| {
        let mut out = [0u8; 264];
        let len = path.to_bytes().len() as u64;
        call(
            Syscall::Listdir.raw(),
            a4(ptr(path), len, 0, out.as_mut_ptr() as u64, 264),
        )
    }),
    ("chdir(2)", |path| call(Syscall::Chdir.raw(), a0(ptr(path)))),
    ("umount2(2)", |path| {
        call(Syscall::Umount2.raw(), a1(ptr(path), 0))
    }),
    ("execve(2)", |path| {
        let argv = [ptr(path), 0];
        let envp = [0u64];
        call(
            Syscall::Execve.raw(),
            a2(ptr(path), argv.as_ptr() as u64, envp.as_ptr() as u64),
        )
    }),
    ("connect(2)", connect),
    ("sendto(2)", sendto),
    ("rmdir(2)", |path| call_rmdir(ptr(path))),
    ("unlink(2)", |path| call_unlink(ptr(path))),
    ("rename(2) of the old name", |path| {
        call_rename(ptr(path), ptr(c"/ps/open/renamed"))
    }),
    ("link(2) of the old name", |path| {
        call_link(ptr(path), ptr(c"/ps/open/linked"))
    }),
];

/// Calls that make something at the path.
const CREATIONS: &[OnPath] = &[
    ("creat(2)", |path| closed(call_creat(ptr(path), 0o666))),
    ("mkdir(2)", |path| call_mkdir(ptr(path), 0o777)),
    ("mknodat(2)", |path| {
        const S_IFREG: u64 = 0o100_000;
        call(
            Syscall::Mknodat.raw(),
            a3(AT_FDCWD, ptr(path), S_IFREG | 0o666, 0),
        )
    }),
    ("symlink(2)", |path| call_symlink(ptr(c"any"), ptr(path))),
    ("bind(2)", bind_new),
    ("link(2) of the new name", |path| {
        call_link(ptr(c"/ps/open/o"), ptr(path))
    }),
    ("rename(2) of the new name", |path| {
        if !create(c"/ps/open/moving") {
            return None;
        }
        let renamed = call_rename(ptr(c"/ps/open/moving"), ptr(path));
        let _ = call_unlink(ptr(c"/ps/open/moving"));
        renamed
    }),
];

/// The first of `calls` that does not give `expected` for one of `paths`.
fn first_other(calls: &[OnPath], paths: &[&CStr], expected: i64) -> Option<&'static str> {
    calls
        .iter()
        .find(|(_, on)| paths.iter().any(|path| on(path) != Some(expected)))
        .map(|&(name, _)| name)
}

/// `verdict`, with the name of the call that it is about on the console: a
/// test's message is a constant.
fn report(name: Option<&'static str>, verdict: &'static str) -> Outcome {
    match name {
        None => Ok(()),
        Some(name) => {
            narf_console::klog!("abi_path_search: {name}: {verdict}");
            Err(verdict)
        }
    }
}

/// Another user's 0700 directory refuses each call alike, whether what it asks
/// for is there or not, and also when the directory is further up the way or a
/// symlink leads through it.
fn smoke_abi_path_search_hides_what_is_below() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let below = [
            c"/ps/priv/f",
            c"/ps/priv/missing",
            c"/ps/priv/shared/g",
            c"/ps/priv/shared/missing",
            c"/ps/priv/missing/any",
            c"/ps/middle/g",
        ];
        let (lookup, creation) = as_other_user(|| {
            (
                first_other(LOOKUPS, &below, EACCES),
                first_other(CREATIONS, &below, EACCES),
            )
        });
        report(
            lookup,
            "a call looked a path up below another user's 0700 directory",
        )?;
        report(
            creation,
            "a call made a file below another user's 0700 directory",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_hides_what_is_below);

/// A final symlink into the directory can be looked at, but not followed.
fn smoke_abi_path_search_checks_a_followed_link() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let link = c"/ps/final";
        let (followed, itself, read) = as_other_user(|| {
            let mut sb = [0u8; STAT_SIZE];
            let mut buf = [0u8; 64];
            let followed = [
                stat(link),
                call_access(ptr(link), F_OK),
                call_chmod(ptr(link), 0o600),
                call(Syscall::Truncate.raw(), a1(ptr(link), 0)),
                call(Syscall::Listxattr.raw(), a2(ptr(link), 0, 0)),
                call_utimes(ptr(link), 0),
                connect(link),
            ];
            (
                followed,
                call_lstat(ptr(link), sb.as_mut_ptr() as u64),
                call_readlink(ptr(link), buf.as_mut_ptr() as u64, 64),
            )
        });
        if followed != [Some(EACCES); 7] {
            return Err("a symlink led into another user's 0700 directory");
        }
        if itself != Some(0) || read != Some(c"/ps/priv/f".to_bytes().len() as i64) {
            return Err("a symlink that everyone can reach could not be looked at");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_checks_a_followed_link);

/// A name with a slash after it is followed whatever the call, and has to be a
/// directory. What a symlink leads to is told only to those who may go there.
fn smoke_abi_path_search_checks_a_link_with_a_slash() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        if call_symlink(ptr(c"priv/missing"), ptr(c"/ps/gone")) != Some(0) {
            return Err("fixture: symlink failed");
        }
        let calls: &[OnPath] = &[
            ("stat(2)", stat),
            ("lstat(2)", |path| {
                let mut sb = [0u8; STAT_SIZE];
                call_lstat(ptr(path), sb.as_mut_ptr() as u64)
            }),
            ("access(2)", |path| call_access(ptr(path), F_OK)),
            ("readlink(2)", |path| {
                let mut buf = [0u8; 64];
                call_readlink(ptr(path), buf.as_mut_ptr() as u64, 64)
            }),
        ];
        let links = [
            c"/ps/final/",
            c"/ps/final/.",
            c"/ps/gone/",
            c"/ps/gone/..",
            c"/ps/middle/",
        ];
        let other = as_other_user(|| first_other(calls, &links, EACCES));
        report(
            other,
            "a call told what is behind a symlink into another user's 0700 directory",
        )?;
        let root = [
            stat(c"/ps/final/"),
            stat(c"/ps/gone/"),
            stat(c"/ps/middle/"),
        ];
        if root != [Some(ENOTDIR), Some(ENOENT), Some(0)] {
            return Err("a name with a slash after it must lead to a directory");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_checks_a_link_with_a_slash
);

/// Root's capabilities and the owner's search bit let the calls through, and
/// the search bit does without the read bit.
fn smoke_abi_path_search_lets_through() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        report(
            first_other(LOOKUPS, &[c"/ps/priv/missing"], ENOENT),
            "root was not told that a file is not there",
        )?;
        for &(name, make) in CREATIONS {
            let made = make(c"/ps/priv/new");
            let gone = call_unlink(ptr(c"/ps/priv/new")) == Some(0)
                || call_rmdir(ptr(c"/ps/priv/new")) == Some(0);
            if made != Some(0) || !gone {
                return report(Some(name), "root could not make a file");
            }
        }
        if call_chmod(ptr(c"/ps/priv"), 0o711) != Some(0) {
            return Err("fixture: chmod failed");
        }
        let searched = as_other_user(|| {
            [
                stat(c"/ps/priv/f"),
                closed(open(c"/ps/priv/f", O_RDWR)),
                stat(c"/ps/middle/g"),
                call_unlink(ptr(c"/ps/priv/shared/g")),
                stat(c"/ps/priv/missing"),
                closed(open(c"/ps/priv", O_RDONLY | O_DIRECTORY)),
            ]
        });
        let expected = [0, 0, 0, 0, ENOENT, EACCES].map(Some);
        if searched != expected {
            return Err("a directory with the search bit alone was not searched");
        }
        let owner = u64::from(UNPRIVILEGED);
        if call_chmod(ptr(c"/ps/priv"), 0o700) != Some(0)
            || call_chown(ptr(c"/ps/priv"), owner, owner) != Some(0)
        {
            return Err("fixture: chown failed");
        }
        let owned = as_other_user(|| {
            [
                stat(c"/ps/final"),
                call_mkdir(ptr(c"/ps/priv/own"), 0o755),
                call_rmdir(ptr(c"/ps/priv/own")),
            ]
        });
        if owned != [Some(0); 3] {
            return Err("the owner could not search a 0700 directory");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_lets_through);

/// A walk from a descriptor or from the working directory does not go through
/// what is above, unless `..` takes it there.
fn smoke_abi_path_search_starts_below() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let shared = open(c"/ps/priv/shared", O_RDONLY | O_DIRECTORY);
        let Some(shared) = shared.and_then(|fd| u64::try_from(fd).ok()) else {
            return Err("fixture: open failed");
        };
        let (at, up, entered, relative) = as_other_user(|| {
            let mut buf = [0u8; 64];
            let buf = buf.as_mut_ptr() as u64;
            let at = [
                statat(shared, c"g"),
                call(Syscall::Faccessat.raw(), a2(shared, ptr(c"g"), F_OK)),
                call(Syscall::Mkdirat.raw(), a2(shared, ptr(c"d"), 0o777)),
                call(Syscall::Mknodat.raw(), a3(shared, ptr(c"n"), 0o100_666, 0)),
                call(Syscall::Symlinkat.raw(), a2(ptr(c"g"), shared, ptr(c"l"))),
                call(Syscall::Readlinkat.raw(), a3(shared, ptr(c"l"), buf, 64)).map(|len| len - 1),
                call(
                    Syscall::Linkat.raw(),
                    a4(shared, ptr(c"n"), shared, ptr(c"h"), 0),
                ),
                call(Syscall::Fchmodat.raw(), a2(shared, ptr(c"n"), 0o600)),
                call(
                    Syscall::Renameat2.raw(),
                    a4(shared, ptr(c"h"), shared, ptr(c"r"), 0),
                ),
                call(Syscall::Unlinkat.raw(), a2(shared, ptr(c"r"), 0)),
            ];
            let up = [
                statat(shared, c"../f"),
                call(Syscall::Unlinkat.raw(), a2(shared, ptr(c"../f"), 0)),
                call(Syscall::Mkdirat.raw(), a2(shared, ptr(c"../d"), 0o777)),
            ];
            let entered = call(Syscall::Fchdir.raw(), a0(shared));
            let relative = [
                stat(c"g"),
                call_access(ptr(c"g"), F_OK),
                closed(open(c"g", O_RDWR)),
                call_rename(ptr(c"l"), ptr(c"m")),
                call_unlink(ptr(c"m")),
                bind_new(c"s"),
                call_unlink(ptr(c"s")),
                call_rmdir(ptr(c"d")),
            ];
            (at, up, entered, relative)
        });
        let _ = call(Syscall::Chdir.raw(), a0(ptr(c"/")));
        close(shared as i64);
        if at != [Some(0); 10] {
            return Err("a walk from a descriptor checked what is above it");
        }
        if up != [Some(EACCES); 3] {
            return Err("`..` led into another user's 0700 directory");
        }
        if entered != Some(0) || relative != [Some(0); 8] {
            return Err("a walk from the working directory checked what is above it");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_starts_below);

/// The dcache does not evict a directory that is in use (`d_prune_aliases`
/// takes dentries without references alone, fs/dcache.c). A change of its name
/// drops the dentry of the working directory all the same. That is where walks
/// start even so, and what is above it is not searched.
fn smoke_abi_path_search_starts_at_a_dropped_directory() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let shared = c"/ps/priv/shared";
        if call_symlink(ptr(c"loop"), ptr(c"/ps/priv/shared/loop")) != Some(0)
            || call(Syscall::Chdir.raw(), a0(ptr(shared))) != Some(0)
        {
            return Err("fixture: could not enter the directory");
        }
        let pwd = crate::handlers::pwd_pin(FAKE_TASK).map(|pwd| pwd.dentry);
        let Some((pwd, dir)) = pwd.and_then(|pwd| pwd.directory().map(|dir| (pwd, dir))) else {
            return Err("fixture: no dentry of the working directory");
        };
        let above = pwd.parent().flatten().and_then(|above| above.directory());
        let Some(above) = above else {
            return Err("fixture: no directory above the working directory");
        };
        let targets = [narf_lib::tcb_arena::TcbArc::as_ptr(&dir) as *const () as usize];
        {
            // The first poll evicts what it may. Nobody waits for the memory.
            let mut evicted = core::pin::pin!(narf_filesystem::evict_inode_dentries(&targets));
            let mut context = core::task::Context::from_waker(core::task::Waker::noop());
            let _ = core::future::Future::poll(evicted.as_mut(), &mut context);
        }
        let evicted = pwd.is_dropped();
        // What a rename to another directory does before it moves the name.
        drop(narf_filesystem::begin_path_mutation(
            above.as_ref(),
            &["shared"],
        ));
        let dropped = pwd.is_dropped();
        let (below, looped, up, stays) = as_other_user(|| {
            let below = [
                stat(c"g"),
                call_access(ptr(c"g"), F_OK),
                closed(open(c"g", O_RDWR)),
                call_mkdir(ptr(c"d"), 0o777),
                call_rmdir(ptr(c"d")),
            ];
            let looped = stat(c"loop/any");
            let up = [stat(c"../f"), stat(c"../missing")];
            // This one finds the directory a new dentry.
            let stays = call(Syscall::Chdir.raw(), a0(ptr(c".")));
            (below, looped, up, stays)
        });
        let _ = call(Syscall::Chdir.raw(), a0(ptr(c"/")));
        if evicted {
            return Err("the dcache evicted the working directory");
        }
        if !dropped {
            return Err("fixture: the working directory is still cached");
        }
        if below != [Some(0); 5] || stays != Some(0) {
            return Err("a walk from a dropped directory checked what is above it");
        }
        if looped != Some(ELOOP) {
            return Err("a walk from a dropped directory lost its error");
        }
        if up != [Some(EACCES); 2] {
            return Err("`..` led out of a dropped directory unchecked");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_starts_at_a_dropped_directory
);

/// `access_override_creds`: access(2) walks by the real ids too, and without
/// capabilities if they are not root's.
fn smoke_abi_path_search_access_uses_real_ids() -> TestResult {
    const AT_EACCESS: u64 = 0x200;
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let file = ptr(c"/ps/priv/f");
        let unchanged = u64::from(u32::MAX);
        let real = call(
            Syscall::Setreuid.raw(),
            a1(u64::from(UNPRIVILEGED), unchanged),
        );
        let results = (
            call_access(file, F_OK),
            call(
                Syscall::Faccessat2.raw(),
                a3(AT_FDCWD, file, F_OK, AT_EACCESS),
            ),
            stat(c"/ps/priv/f"),
        );
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        if real != Some(0) {
            return Err("fixture: setreuid failed");
        }
        if results != (Some(EACCES), Some(0), Some(0)) {
            return Err("access(2) must search by the real ids, and only access(2)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_access_uses_real_ids);

/// `unix_find_bsd`: `path_permission(&path, MAY_WRITE)` on the socket.
fn smoke_abi_path_search_connect_needs_write() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        let (stream, dgram) = (c"/ps/stream", c"/ps/dgram");
        let listener = unix_socket(SOCK_STREAM).ok_or("fixture: socket failed")?;
        let receiver = unix_socket(SOCK_DGRAM).ok_or("fixture: socket failed")?;
        let ready = bind(listener, stream) == Some(0)
            && call(Syscall::SocketListen.raw(), a1(listener, 8)) == Some(0)
            && bind(receiver, dgram) == Some(0);
        let reach = || {
            [
                connect_new(SOCK_STREAM, stream),
                connect_new(SOCK_DGRAM, dgram),
                sendto(dgram).map(|sent| sent.min(0)),
            ]
        };
        let chmod = |mode| {
            call_chmod(ptr(stream), mode) == Some(0) && call_chmod(ptr(dgram), mode) == Some(0)
        };
        let ready = ready && chmod(0o755);
        let refused = as_other_user(reach);
        let root = reach();
        let ready = ready && chmod(0o722);
        let allowed = as_other_user(reach);
        close(listener as i64);
        close(receiver as i64);
        if !ready {
            return Err("fixture: bind failed");
        }
        if refused != [Some(EACCES); 3] {
            return Err("a socket that the caller may not write to was reached");
        }
        if root != [Some(0); 3] || allowed != [Some(0); 3] {
            return Err("a socket that the caller may write to was not reached");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_connect_needs_write);

/// `unix_bind_bsd` -> `filename_create`: the walk to the directory fails the
/// bind with its own errno.
fn smoke_abi_path_search_bind_needs_the_directory() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        if bind_new(c"/ps/none/s") != Some(ENOENT) {
            return Err("bind(2) in a directory that is not there must be -ENOENT");
        }
        if bind_new(c"/ps/priv/f/s") != Some(ENOTDIR) {
            return Err("bind(2) below a file must be -ENOTDIR");
        }
        if call_symlink(ptr(c"none"), ptr(c"/ps/dangling")) != Some(0) {
            return Err("fixture: symlink failed");
        }
        if bind_new(c"/ps/priv/f") != Some(EADDRINUSE)
            || bind_new(c"/ps/dangling") != Some(EADDRINUSE)
        {
            return Err("bind(2) to a name that is taken must be -EADDRINUSE");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_bind_needs_the_directory
);

/// `unix_bind_bsd`: a filesystem that does not make the node fails the bind,
/// and nothing is reached by the name.
fn smoke_abi_path_search_bind_needs_the_node() -> TestResult {
    use alloc::boxed::Box;
    use narf_filesystem::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FsError, FsFuture,
        FsInstance,
    };

    struct Root(FsError);
    impl DirOps for Root {
        fn ino(&self) -> u64 {
            1
        }
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn create_socket<'a>(
            &'a self,
            _name: &'a str,
            _perms: u16,
        ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            Box::pin(async move { Err(self.0) })
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Fs(TcbArc<Root>);
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.0.clone()
        }
        fn name(&self) -> &str {
            "no-sockets"
        }
    }

    const MOUNT: &str = "/pn";
    with_setup(|| {
        for (error, expected) in [
            (FsError::Unsupported, EPERM),
            (FsError::NoSpace, ENOSPC),
            (FsError::AlreadyExists, EADDRINUSE),
        ] {
            let auth = bootstrap_mount_authority();
            let made = narf_filesystem::__test_ensure_mount_target_tracked(MOUNT);
            let mounted = registry().mount(&auth, MOUNT, Fs(TcbArc::new(Root(error))));
            let results = mounted.ok().map(|handle| {
                let results = (bind_new(c"/pn/s"), connect(c"/pn/s"));
                let _ = registry().unmount(&handle, MOUNT);
                results
            });
            narf_filesystem::__test_remove_mount_target(&made);
            let Some((bound, connected)) = results else {
                return Err("fixture: mount failed");
            };
            if bound != Some(expected) {
                return Err("bind(2) must fail as the filesystem does");
            }
            if connected != Some(ENOENT) {
                return Err("a bind(2) that failed left its name behind");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_bind_needs_the_node);

/// A listener belongs to its inode: one with the same `sun_path` in another
/// directory leaves its name and its queue alone.
fn smoke_abi_path_search_listeners_with_one_name() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        if !mkdir(c"/ps/a", 0o777) || !mkdir(c"/ps/b", 0o777) {
            return Err("fixture: mkdir failed");
        }
        let listen_in = |directory: &CStr| {
            if call(Syscall::Chdir.raw(), a0(ptr(directory))) != Some(0) {
                return None;
            }
            listen_at(c"s")
        };
        let first = listen_in(c"/ps/a");
        let queued = connect(c"/ps/a/s");
        let second = listen_in(c"/ps/b");
        let later = connect(c"/ps/a/s");
        let _ = call(Syscall::Chdir.raw(), a0(ptr(c"/")));
        let (Some(first), Some(second)) = (first, second) else {
            return Err("fixture: could not listen by a relative name");
        };
        if queued != Some(0) {
            return Err("fixture: connect failed");
        }
        let by_second = accept(second);
        let by_first = [accept(first), accept(first), accept(first)];
        close(first as i64);
        close(second as i64);
        if later != Some(0) {
            return Err("a second listener took the name of the first");
        }
        if by_second != Some(EAGAIN) || by_first != [Some(0), Some(0), Some(EAGAIN)] {
            return Err("a connection must wait for the listener that it was made to");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_listeners_with_one_name);

/// The name is the socket's from bind(2) on, and connections are taken from
/// listen(2) on.
fn smoke_abi_path_search_bound_before_listening() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        let fd = unix_socket(SOCK_STREAM).ok_or("fixture: socket failed")?;
        if bind(fd, c"/ps/s") != Some(0) {
            return Err("fixture: bind failed");
        }
        let bound = (connect(c"/ps/s"), sendto(c"/ps/s"));
        let listening = call(Syscall::SocketListen.raw(), a1(fd, 8));
        let connected = connect(c"/ps/s");
        close(fd as i64);
        let gone = (connect(c"/ps/s"), sendto(c"/ps/s"));
        if bound != (Some(ECONNREFUSED), Some(EPROTOTYPE)) {
            return Err("a bound socket that does not listen was not found as one");
        }
        if listening != Some(0) || connected != Some(0) {
            return Err("a socket that listens at its pathname was not reached");
        }
        if gone != (Some(ECONNREFUSED), Some(ECONNREFUSED)) {
            return Err("the name of a closed socket still led to it");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_bound_before_listening);

/// A socket belongs to its inode, which its number alone does not name: two
/// subvolumes of btrfs number theirs alike.
fn smoke_abi_path_search_sockets_with_one_inode_number() -> TestResult {
    use alloc::boxed::Box;
    use narf_filesystem::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FileType, FsError,
        FsFuture, FsInstance, InodeKey, Mode, Stat,
    };
    use narf_lib::sync::IrqSafeSpinLock;

    struct Node {
        space: u64,
    }
    impl FileOps for Node {
        fn ino(&self) -> u64 {
            257
        }
        fn inode_key(&self) -> InodeKey {
            InodeKey {
                dev: 0,
                space: self.space,
                ino: self.ino(),
            }
        }
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Socket,
                    perms: 0o755,
                },
                mtime_cycles: 0,
            }
        }
        fn set_owners<'a>(&'a self, _uid: u32, _gid: u32) -> FsFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    /// A subvolume with room for the name `s`.
    struct Subvolume {
        space: u64,
        socket: IrqSafeSpinLock<Option<TcbArc<Node>>>,
    }
    impl Subvolume {
        fn new(space: u64) -> TcbArc<Self> {
            TcbArc::new(Self {
                space,
                socket: IrqSafeSpinLock::new(None),
            })
        }
    }
    impl DirOps for Subvolume {
        fn ino(&self) -> u64 {
            256
        }
        fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
            let socket = self.socket.lock().clone().filter(|_| name == "s")?;
            Some(socket)
        }
        fn create_socket<'a>(
            &'a self,
            _name: &'a str,
            _perms: u16,
        ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            let node = TcbArc::new(Node { space: self.space });
            *self.socket.lock() = Some(TcbArc::clone(&node));
            Box::pin(async move { Ok(node as TcbArc<dyn FileOps>) })
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Root {
        a: TcbArc<Subvolume>,
        b: TcbArc<Subvolume>,
    }
    impl DirOps for Root {
        fn ino(&self) -> u64 {
            1
        }
        fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
            None
        }
        fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
            match name {
                "a" => Some(self.a.clone()),
                "b" => Some(self.b.clone()),
                _ => None,
            }
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Fs(TcbArc<Root>);
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.0.clone()
        }
        fn name(&self) -> &str {
            "two-subvolumes"
        }
    }

    const MOUNT: &str = "/pn";
    with_setup(|| {
        let auth = bootstrap_mount_authority();
        let made = narf_filesystem::__test_ensure_mount_target_tracked(MOUNT);
        let fs = Fs(TcbArc::new(Root {
            a: Subvolume::new(5),
            b: Subvolume::new(256),
        }));
        let outcome = match registry().mount(&auth, MOUNT, fs) {
            Err(_) => Err("fixture: mount failed"),
            Ok(handle) => {
                let first = listen_at(c"/pn/a/s");
                let second = listen_at(c"/pn/b/s");
                let connected = connect(c"/pn/a/s");
                let by_first = [first, first].map(|fd| fd.and_then(accept));
                let by_second = second.and_then(accept);
                let connected_other = connect(c"/pn/b/s");
                let by_second_then = second.and_then(accept);
                // A bound socket does not keep the filesystem mounted.
                let unmounted = registry().unmount(&handle, MOUNT).is_ok();
                for fd in [first, second].into_iter().flatten() {
                    close(fd as i64);
                }
                if first.is_none() || second.is_none() {
                    Err("two nodes with one inode number could not both be bound to")
                } else if connected != Some(0) || by_first != [Some(0), Some(EAGAIN)] {
                    Err("a connection did not reach the socket at its pathname")
                } else if by_second != Some(EAGAIN) {
                    Err("a connection reached another inode with the same number")
                } else if connected_other != Some(0) || by_second_then != Some(0) {
                    Err("the second of two nodes with one inode number was not reached")
                } else if !unmounted {
                    Err("a bound socket kept its filesystem from being unmounted")
                } else {
                    Ok(())
                }
            }
        };
        narf_filesystem::__test_remove_mount_target(&made);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_sockets_with_one_inode_number
);

/// The server of a FUSE filesystem with room for the name `s`. Once the kernel
/// has forgotten the node of that name, it gets another number, as libfuse gives
/// it one.
struct FuseServer {
    conn: narf_lib::tcb_arena::TcbArc<narf_filesystem::fuse_conn::FuseConnection>,
    /// The type and permissions of `s`, 0 until it is made.
    mode: u32,
    nodeid: u64,
    /// The references that the kernel has to the node.
    lookups: u64,
}

static FUSE_SERVER: narf_lib::sync::IrqSafeSpinLock<Option<FuseServer>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

impl FuseServer {
    fn attr(&self, nodeid: u64) -> narf_filesystem::fuse::FuseAttr {
        use narf_filesystem::fuse::{FuseAttr, FUSE_ROOT_ID, S_IFDIR};
        FuseAttr {
            ino: nodeid,
            mode: if nodeid == FUSE_ROOT_ID {
                S_IFDIR | 0o755
            } else {
                self.mode
            },
            nlink: 1,
            ..Default::default()
        }
    }

    /// Another reference to `s`.
    fn entry(&mut self) -> alloc::vec::Vec<u8> {
        use narf_filesystem::fuse::{pod_as_bytes, FuseEntryOut};
        if self.lookups == 0 {
            self.nodeid += 1;
        }
        self.lookups += 1;
        pod_as_bytes(&FuseEntryOut {
            nodeid: self.nodeid,
            attr: self.attr(self.nodeid),
            ..Default::default()
        })
    }

    fn answer(&mut self, request: &[u8]) {
        use core::mem::size_of;
        use narf_filesystem::fuse::{
            pod_as_bytes, pod_from_bytes, FuseAttrOut, FuseBatchForgetIn, FuseForgetOne,
            FuseInHeader, FuseMknodIn, FuseOpcode, FuseOutHeader,
        };
        const NO_ENTRY: i32 = -2;
        const NOT_IMPLEMENTED: i32 = -38;

        let Some(header) = pod_from_bytes::<FuseInHeader>(request) else {
            return;
        };
        let body = &request[size_of::<FuseInHeader>()..];
        let is = |opcode: FuseOpcode| header.opcode == opcode as u32;
        // The kernel puts what it forgets into batches, which have no answer.
        if is(FuseOpcode::BatchForget) {
            let entries = body.get(size_of::<FuseBatchForgetIn>()..).unwrap_or(&[]);
            for entry in entries.chunks_exact(size_of::<FuseForgetOne>()) {
                if let Some(entry) = pod_from_bytes::<FuseForgetOne>(entry) {
                    if entry.nodeid == self.nodeid {
                        self.lookups = self.lookups.saturating_sub(entry.nlookup);
                    }
                }
            }
            return;
        }
        let result = if is(FuseOpcode::Mknod) {
            self.mode = pod_from_bytes::<FuseMknodIn>(body).map_or(0, |input| input.mode);
            Ok(self.entry())
        } else if is(FuseOpcode::Lookup) {
            if self.mode != 0 && body == b"s\0" {
                Ok(self.entry())
            } else {
                Err(NO_ENTRY)
            }
        } else if is(FuseOpcode::Getattr) {
            Ok(pod_as_bytes(&FuseAttrOut {
                attr: self.attr(header.nodeid),
                ..Default::default()
            }))
        } else {
            Err(NOT_IMPLEMENTED)
        };
        let (error, body) = match result {
            Ok(body) => (0, body),
            Err(error) => (error, alloc::vec::Vec::new()),
        };
        let mut reply = pod_as_bytes(&FuseOutHeader {
            len: (size_of::<FuseOutHeader>() + body.len()) as u32,
            error,
            unique: header.unique,
        });
        reply.extend_from_slice(&body);
        // One to a request that is not waited for is refused.
        let _ = self.conn.complete_reply(&reply);
    }
}

/// Answer what [`FUSE_SERVER`] was asked, while a system call waits for it.
fn serve_fuse() {
    let mut server = FUSE_SERVER.lock();
    let Some(server) = server.as_mut() else {
        return;
    };
    while let Some(request) = server.conn.dequeue_request() {
        server.answer(&request);
    }
}

/// A socket has its node for as long as it is bound (`u->path`), also where the
/// filesystem numbers a node anew once nobody has it.
fn smoke_abi_path_search_socket_keeps_its_fuse_node() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_filesystem::fuse::FUSE_ROOT_ID;
    use narf_filesystem::fuse_conn::{FuseConnection, FuseFs};
    use narf_filesystem::{bootstrap_mount_authority, registry};

    static SERVES: AtomicBool = AtomicBool::new(false);
    const MOUNT: &str = "/pn";
    with_setup(|| {
        let conn = narf_lib::tcb_arena::TcbArc::new(FuseConnection::new());
        *FUSE_SERVER.lock() = Some(FuseServer {
            conn: narf_lib::tcb_arena::TcbArc::clone(&conn),
            mode: 0,
            nodeid: FUSE_ROOT_ID,
            lookups: 0,
        });
        if !SERVES.swap(true, Ordering::AcqRel) {
            narf_scheduler::sleep_pumps::register(serve_fuse);
        }
        let auth = bootstrap_mount_authority();
        let made = narf_filesystem::__test_ensure_mount_target_tracked(MOUNT);
        let outcome = match registry().mount(&auth, MOUNT, FuseFs::new("fuse", conn)) {
            Err(_) => Err("fixture: mount failed"),
            Ok(handle) => {
                let listener = listen_at(c"/pn/s");
                let connected = [connect(c"/pn/s"), connect(c"/pn/s")];
                let accepted = [listener, listener].map(|fd| fd.and_then(accept));
                let taken = bind_new(c"/pn/s");
                if let Some(fd) = listener {
                    close(fd as i64);
                }
                let gone = connect(c"/pn/s");
                let _ = registry().unmount(&handle, MOUNT);
                if listener.is_none() {
                    Err("a socket could not be bound on a FUSE filesystem")
                } else if connected != [Some(0); 2] || accepted != [Some(0); 2] {
                    Err("a socket on a FUSE filesystem was not reached by its pathname")
                } else if taken != Some(EADDRINUSE) || gone != Some(ECONNREFUSED) {
                    Err("the node of a socket on a FUSE filesystem is not there")
                } else {
                    Ok(())
                }
            }
        };
        narf_filesystem::__test_remove_mount_target(&made);
        let server = FUSE_SERVER.lock().take();
        drop(server);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_socket_keeps_its_fuse_node
);

/// When something is mounted on the name of a socket.
#[derive(Clone, Copy, PartialEq)]
enum Moment {
    /// While bind(2) checks the directory.
    Check,
    /// While bind(2) makes the node.
    Creation,
    /// While connect(2) or sendto(2) checks the node.
    Reach,
}

/// A socket is the inode that its name leads to in the directory that the call
/// found, and not one that is mounted on the name in the meantime.
fn smoke_abi_path_search_socket_with_a_mount_on_its_name() -> TestResult {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_filesystem::{
        bootstrap_mount_authority, registry, DirEntry, DirOps, FileOps, FileType, FsError,
        FsFuture, FsInstance, InodeKey, Mode, Stat,
    };

    const MOUNT: &str = "/pn";
    const SOCKET: &str = "/pn/s";
    const OTHER: &str = "/ps/other";

    struct Shared {
        /// The inode of `s`.
        inode: InodeKey,
        moment: Moment,
        exists: AtomicBool,
        reached: AtomicBool,
        mounted: AtomicBool,
    }
    impl Shared {
        /// Mount the other socket on the name, the first time it is `moment`.
        fn at(&self, moment: Moment) {
            if self.moment != moment || self.reached.swap(true, Ordering::AcqRel) {
                return;
            }
            let mounted = registry().bind_mount(&bootstrap_mount_authority(), OTHER, SOCKET);
            self.mounted.store(mounted.is_ok(), Ordering::Release);
        }
    }

    struct Node(Arc<Shared>);
    impl FileOps for Node {
        fn ino(&self) -> u64 {
            self.0.inode.ino
        }
        fn inode_key(&self) -> InodeKey {
            self.0.inode
        }
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::Socket,
                    perms: 0o755,
                },
                mtime_cycles: 0,
            }
        }
        fn set_owners<'a>(&'a self, _uid: u32, _gid: u32) -> FsFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        // The check of the permissions asks for the ACL.
        fn get_xattr<'a>(&'a self, _name: &'a str) -> FsFuture<'a, Vec<u8>> {
            self.0.at(Moment::Reach);
            Box::pin(async { Err(FsError::Unsupported) })
        }
    }

    struct Root(Arc<Shared>);
    impl DirOps for Root {
        fn ino(&self) -> u64 {
            1
        }
        fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
            if name != "s" || !self.0.exists.load(Ordering::Acquire) {
                return None;
            }
            Some(TcbArc::new(Node(Arc::clone(&self.0))))
        }
        // `may_create` asks.
        fn can_own(&self, _uid: u32, _gid: u32) -> bool {
            self.0.at(Moment::Check);
            true
        }
        fn create_socket<'a>(
            &'a self,
            _name: &'a str,
            _perms: u16,
        ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
            self.0.exists.store(true, Ordering::Release);
            self.0.at(Moment::Creation);
            let node = TcbArc::new(Node(Arc::clone(&self.0)));
            Box::pin(async move { Ok(node as TcbArc<dyn FileOps>) })
        }
        fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
            Box::new(core::iter::empty())
        }
    }

    struct Fs(TcbArc<Root>);
    impl FsInstance for Fs {
        fn root(&self) -> TcbArc<dyn DirOps> {
            self.0.clone()
        }
        fn name(&self) -> &str {
            "mounted-on"
        }
    }

    /// Run `body` with `/pn/s` on such a filesystem.
    fn with_name(shared: &Arc<Shared>, body: impl FnOnce() -> Outcome) -> Outcome {
        let auth = bootstrap_mount_authority();
        let made = narf_filesystem::__test_ensure_mount_target_tracked(MOUNT);
        let fs = Fs(TcbArc::new(Root(Arc::clone(shared))));
        let outcome = match registry().mount(&auth, MOUNT, fs) {
            Err(_) => Err("fixture: mount failed"),
            Ok(handle) => {
                let outcome = body();
                let mounted = shared.mounted.load(Ordering::Acquire);
                if mounted {
                    let _ = registry().unmount(&handle, SOCKET);
                }
                let _ = registry().unmount(&handle, MOUNT);
                if mounted {
                    outcome
                } else {
                    Err("fixture: nothing was mounted on the name")
                }
            }
        };
        narf_filesystem::__test_remove_mount_target(&made);
        outcome
    }

    with_tmpfs("/ps", "size=1M", || {
        let receiver = unix_socket(SOCK_DGRAM).ok_or("fixture: socket failed")?;
        let bound = bind(receiver, c"/ps/other");
        let other = crate::handlers::current_resolve_absolute(OTHER, |_, root, rel| {
            narf_filesystem::resolve_dentry(root, rel)
                .ok()
                .map(|file| file.inode_key())
        })
        .flatten()
        .filter(|_| bound == Some(0));
        let shared = |inode: InodeKey, moment: Moment| {
            Arc::new(Shared {
                inode,
                moment,
                exists: AtomicBool::new(moment == Moment::Reach),
                reached: AtomicBool::new(false),
                mounted: AtomicBool::new(false),
            })
        };
        let reached = other.ok_or("fixture: bind failed").and_then(|other| {
            with_name(&shared(other, Moment::Reach), || {
                if sendto(c"/pn/s") != Some(ECONNREFUSED) {
                    return Err("a datagram went to another socket than was checked");
                }
                if sendto(c"/pn/s") != Some(1) {
                    return Err("a socket was not reached by a name that it is mounted on");
                }
                Ok(())
            })
        });
        // Its node stays, for others to be bound to by mistake.
        close(receiver as i64);
        reached?;
        let other = other.ok_or("fixture: bind failed")?;
        let unnumbered = InodeKey {
            dev: 0,
            space: 0,
            ino: 0,
        };
        for (inode, moment, expected) in [
            (other, Moment::Check, 0),
            (unnumbered, Moment::Creation, EADDRINUSE),
        ] {
            with_name(&shared(inode, moment), || {
                let fd = unix_socket(SOCK_DGRAM).ok_or("fixture: socket failed")?;
                let bound = bind(fd, c"/pn/s");
                let sent = sendto(c"/ps/other");
                close(fd as i64);
                if sent != Some(ECONNREFUSED) {
                    return Err("a socket was bound to an inode that it did not make");
                }
                if bound != Some(expected) {
                    return Err("bind(2) under a new mount gave the wrong result");
                }
                Ok(())
            })?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_socket_with_a_mount_on_its_name
);

/// `unix_find_bsd`: what is not a socket refuses, once the caller was allowed to
/// write to it.
fn smoke_abi_path_search_connect_to_a_file() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        if !create(c"/ps/f") || call_chmod(ptr(c"/ps/f"), 0o644) != Some(0) {
            return Err("fixture: could not make the file");
        }
        let reach = || (connect(c"/ps/f"), sendto(c"/ps/f"));
        if reach() != (Some(ECONNREFUSED), Some(ECONNREFUSED)) {
            return Err("a file that is no socket must be -ECONNREFUSED");
        }
        if as_other_user(reach) != (Some(EACCES), Some(EACCES)) {
            return Err("a file that the caller may not write to must be -EACCES");
        }
        if !mkdir(c"/ps/d", 0o755) {
            return Err("fixture: mkdir failed");
        }
        let reach = || (connect(c"/ps/d"), sendto(c"/ps/d"));
        if reach() != (Some(ECONNREFUSED), Some(ECONNREFUSED)) {
            return Err("a directory must be -ECONNREFUSED");
        }
        if as_other_user(reach) != (Some(EACCES), Some(EACCES)) {
            return Err("a directory that the caller may not write to must be -EACCES");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_connect_to_a_file);

/// `do_mount` looks its target up before it asks who may mount.
fn smoke_abi_path_search_mount_target() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let mount = |target: &CStr| {
            let tmpfs = ptr(c"tmpfs");
            call(Syscall::Mount.raw(), a4(tmpfs, ptr(target), tmpfs, 0, 0))
        };
        let (hidden, open) = as_other_user(|| (mount(c"/ps/priv/shared"), mount(c"/ps/open")));
        if hidden != Some(EACCES) || open != Some(EPERM) {
            return Err("mount(2) must search the way to its target first");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_mount_target);

/// `listdir` names its directory as every call does: below the caller's root.
fn smoke_abi_path_search_listdir_in_a_chroot() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        let mut out = [0u8; 264];
        let mut list = |path: &CStr| {
            let len = path.to_bytes().len() as u64;
            let out = out.as_mut_ptr() as u64;
            call(Syscall::Listdir.raw(), a4(ptr(path), len, 0, out, 264))
        };
        let entered = call(Syscall::Chroot.raw(), a0(ptr(c"/ps/open")));
        let outside = list(c"/ps/open");
        let root = list(c"/");
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        if entered != Some(0) {
            return Err("fixture: chroot failed");
        }
        if outside != Some(ENOENT) {
            return Err("listdir found a directory outside the caller's root");
        }
        if root != Some(9) || &out[8..9] != b"o" {
            return Err("listdir did not list the caller's root");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_listdir_in_a_chroot);

/// `copy_mnt_ns` moves the root and the working directory of the task onto the
/// copies of their mounts, so its walks start and check there as before.
fn smoke_abi_path_search_in_a_copied_namespace() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    with_tmpfs("/ps", "size=1M", || {
        fixture()?;
        if call_symlink(ptr(c"priv/f"), ptr(c"/ps/last")) != Some(0) {
            return Err("fixture: symlink failed");
        }
        let entered = call(Syscall::Chroot.raw(), a0(ptr(c"/ps"))) == Some(0)
            && call(Syscall::Chdir.raw(), a0(ptr(c"/open"))) == Some(0)
            && call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) == Some(0);
        let paths = [
            c"/last",
            c"/middle/g",
            c"/priv/f",
            c"../last",
            c"/open/o",
            c"o",
        ];
        let found = as_other_user(|| paths.map(stat));
        crate::handlers::clear_current_mount_namespace_for_test();
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        if !entered {
            return Err("fixture: chroot, chdir or unshare failed");
        }
        if found[..4] != [Some(EACCES); 4] {
            return Err("a copied mount namespace lost the search checks");
        }
        if found[4..] != [Some(0); 2] {
            return Err("a copied mount namespace lost the caller's root or directory");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_in_a_copied_namespace);

/// The inode of the directory that the last component of `path` is looked up
/// in.
fn parent_ino(path: &str) -> Option<u64> {
    current_resolve_parent_absolute(path, |_, dir, _| dir.ino())
}

/// The directory that a walk was allowed in stays the one that the call works
/// on, when another one has its name by then.
fn smoke_abi_path_search_keeps_the_checked_directory() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        if !mkdir(c"/ps/a", 0o755) || !mkdir(c"/ps/b", 0o755) {
            return Err("fixture: mkdir failed");
        }
        let path = "/ps/a/f";
        let walk = |path: &str| {
            walk_path(FAKE_TASK, path, WalkStart::default()).map_err(|_| "a walk was refused")
        };
        let checked = walk(path)?;
        if !crate::handlers::is_walked(path) {
            return Err("no walk of dentries (no `/` mount?)");
        }
        let missing = walk("/ps/none/f")?;
        let before = parent_ino(path);
        let swapped = call_rename(ptr(c"/ps/a"), ptr(c"/ps/old")) == Some(0)
            && call_rename(ptr(c"/ps/b"), ptr(c"/ps/a")) == Some(0)
            && mkdir(c"/ps/none", 0o755);
        if !swapped {
            return Err("fixture: rename failed");
        }
        let during = parent_ino(path);
        let appeared = parent_ino("/ps/none/f");
        drop(checked);
        drop(missing);
        let after = parent_ino(path);
        if before.is_none() || during != before {
            return Err("a lookup left the directory that was checked");
        }
        if appeared.is_some() {
            return Err("a directory that was not there when it was checked was used");
        }
        if after.is_none() || after == before || crate::handlers::is_walked(path) {
            return Err("a walk was remembered beyond its call");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_search_keeps_the_checked_directory
);

/// The same for a path that leads to a directory, and for a symlink that takes
/// the place of a file.
fn smoke_abi_path_search_refuses_a_replacement() -> TestResult {
    with_tmpfs("/ps", "size=1M", || {
        if !mkdir(c"/ps/a", 0o755) || !mkdir(c"/ps/b", 0o711) || !create(c"/ps/f") {
            return Err("fixture: could not make the files");
        }
        let walk = |path: &str| {
            walk_path(FAKE_TASK, path, WalkStart::default()).map_err(|_| "a walk was refused")
        };
        // The two directories differ in their modes.
        let perms = || crate::handlers::stat_path_dir_aware("/ps/a").map(|stat| stat.mode.perms);
        let dir = walk("/ps/a")?;
        let file = walk("/ps/f")?;
        let swapped = call_rename(ptr(c"/ps/a"), ptr(c"/ps/old")) == Some(0)
            && call_rename(ptr(c"/ps/b"), ptr(c"/ps/a")) == Some(0)
            && call_unlink(ptr(c"/ps/f")) == Some(0)
            && call_symlink(ptr(c"/ps/a"), ptr(c"/ps/f")) == Some(0);
        if !swapped {
            return Err("fixture: rename failed");
        }
        let during = perms();
        let link = crate::handlers::resolve_file_absolute_ext("/ps/f", true)
            .map(|file| file.stat().mode.file_type);
        drop(dir);
        drop(file);
        if during != Some(0o755) || perms() != Some(0o711) {
            return Err("a directory was used in place of the one that was checked");
        }
        if link.is_some_and(|kind| kind != narf_filesystem::FileType::Symlink) {
            return Err("a symlink that was not there at the check was followed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_path_search_refuses_a_replacement);
