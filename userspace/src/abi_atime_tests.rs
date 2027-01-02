// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: which calls move the access time that
//! `stat(2)` shows (`file_accessed`, `touch_atime`), and what keeps it:
//! `noatime`, `nodiratime`, `relatime`, a read-only mount and `O_NOATIME`.

use crate::abi_test_support::*;

const MS_RDONLY: u64 = 1 << 0;
const MS_REMOUNT: u64 = 1 << 5;
const MS_NOATIME: u64 = 1 << 10;
const MS_NODIRATIME: u64 = 1 << 11;
const MS_BIND: u64 = 1 << 12;
const MS_STRICTATIME: u64 = 1 << 24;
const O_WRONLY_CREAT: u64 = 0o101;
const O_NOATIME: u64 = 0o1000000;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const OLD: (i64, i64) = (1_600_000_000, 5);

const DIR: &core::ffi::CStr = c"/abi-atime";
const FILE: &core::ffi::CStr = c"/abi-atime/f";
const LINK: &core::ffi::CStr = c"/abi-atime/l";
const SUB: &core::ffi::CStr = c"/abi-atime/d";

type Outcome = Result<(), &'static str>;
/// What is wrong if it fails, and a call that reads an open file.
type Way<'a> = (&'static str, &'a dyn Fn(u64) -> Option<i64>);

fn at(path: &core::ffi::CStr) -> u64 {
    path.as_ptr() as u64
}

fn mount(flags: u64) -> Outcome {
    let fstype = at(c"tmpfs");
    let args = SyscallArgs {
        arg3: flags,
        ..a2(fstype, at(DIR), fstype)
    };
    match call(Syscall::Mount.raw(), args) {
        Some(0) => Ok(()),
        _ => Err("mount(2) failed"),
    }
}

fn atime(path: &core::ffi::CStr) -> Result<(i64, i64), &'static str> {
    let mut sb = [0u8; STAT_SIZE];
    match call_lstat(at(path), sb.as_mut_ptr() as u64) {
        Some(0) => Ok(stat_times(&sb)[0]),
        _ => Err("lstat failed"),
    }
}

/// Both times of `path` are long ago, so that `relatime` moves the first.
fn backdate(path: &core::ffi::CStr) -> Outcome {
    let times = [[OLD.0, OLD.1]; 2];
    let args = SyscallArgs {
        arg3: AT_SYMLINK_NOFOLLOW,
        ..a2(AT_FDCWD, at(path), times.as_ptr() as u64)
    };
    match call(Syscall::Utimensat.raw(), args) {
        Some(0) => Ok(()),
        _ => Err("utimensat failed"),
    }
}

/// Whether `access` moves the access time of `path`.
fn moves(
    path: &core::ffi::CStr,
    access: impl FnOnce() -> Option<i64>,
) -> Result<bool, &'static str> {
    backdate(path)?;
    if access().is_none_or(|done| done < 0) {
        return Err("an access failed");
    }
    Ok(atime(path)? != OLD)
}

/// `body` with `path` open.
fn with_open(
    path: &core::ffi::CStr,
    flags: u64,
    body: impl FnOnce(u64) -> Option<i64>,
) -> Option<i64> {
    let fd = call_open(at(path), flags).filter(|&fd| fd >= 0)?;
    let done = body(fd as u64);
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    done
}

fn read(fd: u64) -> Option<i64> {
    let mut buf = [0u8; 8];
    call(
        Syscall::Read.raw(),
        a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
    )
}

fn getdents(fd: u64) -> Option<i64> {
    let mut buf = [0u8; 512];
    call(
        Syscall::Getdents64.raw(),
        a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
    )
}

fn readlink() -> Option<i64> {
    let mut buf = [0u8; 64];
    call_readlink(at(LINK), buf.as_mut_ptr() as u64, buf.len() as u64)
}

/// A tmpfs on [`DIR`] with the file, the symlink to it and the directory.
fn with_files(body: impl FnOnce() -> Outcome) -> TestResult {
    with_setup(|| {
        let _ = call_mkdir(at(DIR), 0o755);
        mount(0)?;
        let filled = with_open(FILE, O_WRONLY_CREAT, |fd| {
            call(Syscall::Write.raw(), a2(fd, at(c"some data"), 9))
        });
        let outcome = if filled != Some(9)
            || call_chmod(at(FILE), 0o755) != Some(0)
            || call_symlink(at(FILE), at(LINK)) != Some(0)
            || call_mkdir(at(SUB), 0o755) != Some(0)
        {
            Err("could not make the files")
        } else {
            body()
        };
        let _ = call(Syscall::Umount2.raw(), a1(at(DIR), 0));
        outcome
    })
}

fn smoke_abi_atime_every_way_of_reading() -> TestResult {
    with_files(|| {
        let mut buf = [0u8; 16];
        let data = buf.as_mut_ptr() as u64;
        let iov = [data, 4, data + 4, 4];
        let ways: [Way<'_>; 7] = [
            ("read did not follow O_NOATIME", &read),
            ("pread64 did not follow O_NOATIME", &|fd| {
                call(Syscall::Pread64.raw(), a3(fd, data, 4, 2))
            }),
            ("a pread64 past the end did not follow O_NOATIME", &|fd| {
                call(Syscall::Pread64.raw(), a3(fd, data, 4, 100))
            }),
            ("readv did not follow O_NOATIME", &|fd| {
                call(Syscall::Readv.raw(), a2(fd, iov.as_ptr() as u64, 2))
            }),
            ("preadv did not follow O_NOATIME", &|fd| {
                call(Syscall::Preadv.raw(), a3(fd, iov.as_ptr() as u64, 2, 1))
            }),
            ("sendfile did not follow O_NOATIME", &|fd| {
                with_open(c"/abi-atime/out", O_WRONLY_CREAT, |out| {
                    call(Syscall::Sendfile.raw(), a3(out, fd, 0, 9))
                })
            }),
            ("copy_file_range did not follow O_NOATIME", &|fd| {
                with_open(c"/abi-atime/out", O_WRONLY_CREAT, |out| {
                    let args = SyscallArgs {
                        arg4: 9,
                        ..a3(fd, 0, out, 0)
                    };
                    call(Syscall::CopyFileRange.raw(), args)
                })
            }),
        ];
        for (way, read) in ways {
            if !moves(FILE, || with_open(FILE, 0, read))?
                || moves(FILE, || with_open(FILE, O_NOATIME, read))?
            {
                return Err(way);
            }
        }
        // Nothing is read by these.
        if moves(FILE, || with_open(FILE, 0, |_| Some(0)))?
            || moves(FILE, || {
                with_open(FILE, 0, |fd| call(Syscall::Read.raw(), a2(fd, data, 0)))
            })?
        {
            return Err("an open, or a read of nothing, moved the access time");
        }
        // EINVAL for a file, and for a directory.
        for path in [FILE, SUB] {
            let refused = || (call_readlink(at(path), data, 16) == Some(EINVAL)).then_some(0);
            if moves(path, refused)? {
                return Err("a readlink of what is no link moved its access time");
            }
        }
        // Links, read and followed, and directories.
        if !moves(LINK, readlink)? || !moves(LINK, || with_open(LINK, 0, |_| Some(0)))? {
            return Err("a link that was read or followed kept its access time");
        }
        if !moves(SUB, || with_open(SUB, 0, getdents))?
            || moves(SUB, || with_open(SUB, O_NOATIME, getdents))?
        {
            return Err("getdents did not follow O_NOATIME");
        }
        // `prepare_binprm` has read the start of it by the time it is ENOEXEC.
        backdate(FILE)?;
        if call(Syscall::Execve.raw(), a2(at(FILE), 0, 0)).is_none_or(|e| e >= 0) {
            return Err("a file that is no program was run");
        }
        if atime(FILE)? == OLD {
            return Err("an execve did not move the access time");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_atime_every_way_of_reading);

/// `unix_find_bsd`: a connect moves the time of the socket that it finds, and a
/// type that is not the socket's does not.
fn smoke_abi_atime_of_a_socket_moves_with_a_connect() -> TestResult {
    const AF_UNIX: u16 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCKET: &core::ffi::CStr = c"/abi-atime/s";
    with_files(|| {
        let name = SOCKET.to_bytes_with_nul();
        let mut address = [0u8; 64];
        address[..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
        address[2..2 + name.len()].copy_from_slice(name);
        let to = |fd: u64| a2(fd, address.as_ptr() as u64, 2 + name.len() as u64);
        let with_socket = |kind: u64, body: &dyn Fn(u64) -> Option<i64>| {
            let args = a2(AF_UNIX.into(), kind, 0);
            let fd = call(Syscall::SocketOpen.raw(), args).filter(|&fd| fd >= 0)?;
            let done = body(fd as u64);
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            done
        };
        let connect = |fd: u64| call(Syscall::SocketConnect.raw(), to(fd));
        let mut outcome = Err("could not bind a socket");
        let args = a2(AF_UNIX.into(), SOCK_DGRAM, 0);
        let bound = call(Syscall::SocketOpen.raw(), args).ok_or("socket failed")? as u64;
        if call(Syscall::SocketBind.raw(), to(bound)) == Some(0) {
            outcome = (|| {
                let refused = || (with_socket(SOCK_STREAM, &connect)? < 0).then_some(0);
                if moves(SOCKET, refused)? {
                    return Err("a connect of the wrong type moved the access time");
                }
                if with_socket(SOCK_STREAM, &connect) != Some(EPROTOTYPE) {
                    return Err("a connect of the wrong type is not EPROTOTYPE");
                }
                if !moves(SOCKET, || with_socket(SOCK_DGRAM, &connect))? {
                    return Err("a connect did not move the access time");
                }
                Ok(())
            })();
        }
        let _ = call(Syscall::Close.raw(), a0(bound));
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_atime_of_a_socket_moves_with_a_connect
);

fn smoke_abi_atime_follows_the_mount() -> TestResult {
    with_files(|| {
        let file = || with_open(FILE, 0, read);
        let dir = || with_open(SUB, 0, getdents);
        // relatime: a second read keeps the time, until the file changes.
        // `backdate` leaves ctime at now (utimensat sets it), and
        // relatime updates while atime <= ctime, so the first read
        // must land in a later tick than the backdate for the
        // second read to be the relatime-kept case at all.
        backdate(FILE)?;
        narf_time::busy_wait_cycles(narf_time::ns_to_cycles(3 * narf_time::TICK_NSEC));
        if file() != Some(8) || atime(FILE)? == OLD {
            return Err("relatime kept an old access time");
        }
        let first = atime(FILE)?;
        narf_time::busy_wait_cycles(narf_time::ns_to_cycles(3 * narf_time::TICK_NSEC));
        if file() != Some(8) || atime(FILE)? != first {
            return Err("relatime moved a new access time");
        }
        mount(MS_REMOUNT | MS_STRICTATIME)?;
        if file() != Some(8) || atime(FILE)? == first {
            return Err("strictatime did not move the access time");
        }
        mount(MS_REMOUNT | MS_NODIRATIME)?;
        if !moves(FILE, file)? || moves(SUB, dir)? {
            return Err("nodiratime is for directories alone");
        }
        mount(MS_REMOUNT | MS_NOATIME)?;
        if moves(FILE, file)?
            || moves(SUB, dir)?
            || moves(LINK, readlink)?
            || moves(LINK, || with_open(LINK, 0, |_| Some(0)))?
        {
            return Err("noatime moved an access time");
        }
        // A read-only mount, then a read-only filesystem.
        mount(MS_REMOUNT | MS_STRICTATIME)?;
        for flags in [MS_REMOUNT | MS_BIND | MS_RDONLY, MS_REMOUNT | MS_RDONLY] {
            backdate(FILE)?;
            mount(flags)?;
            let read = file();
            let shown = atime(FILE);
            mount(MS_REMOUNT | MS_STRICTATIME)?;
            if read != Some(8) || shown? != OLD {
                return Err("a read moved the access time on a read-only mount");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_atime_follows_the_mount);

/// "O_NOATIME can only be set by the owner or superuser", and it stays on the
/// description, where `fcntl` shows and changes it.
fn smoke_abi_atime_o_noatime_is_the_owners() -> TestResult {
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    with_files(|| {
        let flags = with_open(FILE, O_NOATIME, |fd| {
            let shown = call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0))?;
            let cleared = call(Syscall::Fcntl.raw(), a2(fd, F_SETFL, 0))?;
            let after = call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0))?;
            let on = |flags: i64| flags as u64 & O_NOATIME != 0;
            Some(i64::from(on(shown) && cleared == 0 && !on(after)))
        });
        if flags != Some(1) {
            return Err("fcntl does not show and change O_NOATIME");
        }
        if call_chown(at(SUB), 1000, 1000) != Some(0) || call_chmod(at(DIR), 0o755) != Some(0) {
            return Err("setup for uid 1000 failed");
        }
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0) {
            return Err("setresuid failed");
        }
        let file = call_open(at(FILE), O_NOATIME);
        let dir = call_open(at(DIR), O_NOATIME);
        let own = call_open(at(SUB), O_NOATIME);
        let later = with_open(FILE, 0, |fd| {
            call(Syscall::Fcntl.raw(), a2(fd, F_SETFL, O_NOATIME))
        });
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        if (file, dir, later) != (Some(EPERM), Some(EPERM), Some(EPERM)) {
            return Err("O_NOATIME was allowed on somebody else's file");
        }
        if own.is_none_or(|fd| fd < 0) {
            return Err("O_NOATIME was refused to the owner");
        }
        let _ = call(Syscall::Close.raw(), a0(own.unwrap_or(0) as u64));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_atime_o_noatime_is_the_owners);
