// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Who owns a POSIX record lock, when it ends, and which bytes it covers
//! (`crate::fd::locks`; fs/locks.c, fs/open.c `filp_flush`).

use crate::abi_test_support::*;
use crate::fd::{self, locks};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_filesystem::{FileOps, FsFuture, InodeAttrs, Stat};

/// Another thread of FAKE_TASK's process, and another process.
const SIBLING: u64 = 0xE301;
const SIBLING_TID: u64 = 0xE381;
const CHILD: u64 = 0xE310;

const F_SETLK: u64 = 6;
const F_GETLK: u64 = 5;
const READ: i16 = locks::F_RDLCK;
const WRITE: i16 = locks::F_WRLCK;
const UNLOCK: i16 = locks::F_UNLCK;

fn with_files(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_memfs("/rl", "rl", &[("f", b"0123456789"), ("g", b"x")], || {
        locks::__test_reset();
        crate::handlers::__test_register_thread(SIBLING_TID, SIBLING, FAKE_TASK);
        crate::handlers::register_pid_task_mapping(CHILD, CHILD);
        let result = body();
        set_task(FAKE_TASK);
        for task in [SIBLING, CHILD] {
            fd::detach(task);
            crate::handlers::__test_forget_thread(task);
        }
        locks::__test_reset();
        result
    })
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn open(path: &[u8], flags: u32) -> Result<u64, &'static str> {
    const AT_FDCWD: u64 = (-100i64) as u64;
    match call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, u64::from(flags), 0),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open failed"),
    }
}

/// `struct flock`: l_type@0(i16) l_whence@2(i16) l_start@8(i64) l_len@16(i64)
/// l_pid@24(i32).
fn flock(ty: i16, start: i64, len: i64) -> [u8; 32] {
    let mut fl = [0u8; 32];
    fl[0..2].copy_from_slice(&ty.to_le_bytes());
    fl[8..16].copy_from_slice(&start.to_le_bytes());
    fl[16..24].copy_from_slice(&len.to_le_bytes());
    fl
}

fn setlk(fd: u64, ty: i16, start: i64, len: i64) -> Option<i64> {
    let fl = flock(ty, start, len);
    call(Syscall::Fcntl.raw(), a2(fd, F_SETLK, fl.as_ptr() as u64))
}

/// Whether `task` could write-lock all of `fd`, asked with F_GETLK.
fn is_free(task: u64, fd: u64) -> Result<bool, &'static str> {
    set_task(task);
    let mut fl = flock(WRITE, 0, 0);
    let ret = call(
        Syscall::Fcntl.raw(),
        a2(fd, F_GETLK, fl.as_mut_ptr() as u64),
    );
    set_task(FAKE_TASK);
    check(ret == Some(0), "F_GETLK failed")?;
    Ok(i16::from_le_bytes([fl[0], fl[1]]) == UNLOCK)
}

/// The threads of a process own its locks together, and nobody else does.
fn smoke_abi_record_locks_belong_to_the_process() -> TestResult {
    with_files(|| {
        let file = open(b"/rl/f\0", fd::O_RDWR)?;
        fd::share(FAKE_TASK, SIBLING);
        fd::fork(FAKE_TASK, CHILD);
        check(setlk(file, WRITE, 4, 6) == Some(0), "F_SETLK failed")?;

        set_task(CHILD);
        check(
            setlk(file, WRITE, 0, 5) == Some(EAGAIN),
            "a child process owns its parent's lock",
        )?;
        // The owner's pid, and the range as an absolute one.
        let mut fl = flock(WRITE, -10, 0);
        fl[2..4].copy_from_slice(&2i16.to_le_bytes()); // SEEK_END
        check(
            call(
                Syscall::Fcntl.raw(),
                a2(file, F_GETLK, fl.as_mut_ptr() as u64),
            ) == Some(0),
            "F_GETLK failed",
        )?;
        let mut want = flock(WRITE, 4, 6);
        want[24..28].copy_from_slice(&(FAKE_TASK as i32).to_le_bytes());
        check(fl[0..28] == want[0..28], "F_GETLK described the wrong lock")?;

        set_task(SIBLING);
        check(
            setlk(file, WRITE, 0, 5) == Some(0),
            "a thread conflicts with its own process",
        )?;
        check(
            setlk(file, UNLOCK, 4, 6) == Some(0) && setlk(file, WRITE, 20, 1) == Some(0),
            "a thread could not change the locks of its process",
        )?;
        // A thread's exit is not the process's.
        set_task(FAKE_TASK);
        fd::detach(SIBLING);
        set_task(CHILD);
        check(
            setlk(file, WRITE, 5, 5) == Some(0),
            "a thread did not unlock for its process",
        )?;
        check(
            setlk(file, WRITE, 20, 1) == Some(EAGAIN),
            "a lock went with the thread that took it",
        )?;

        // The process's is, if it never closes the file itself.
        set_task(FAKE_TASK);
        check(
            setlk(file, WRITE, 5, 1) == Some(EAGAIN),
            "the child's lock is not held",
        )?;
        fd::detach(CHILD);
        check(
            setlk(file, WRITE, 5, 1) == Some(0),
            "a lock outlived its process",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_record_locks_belong_to_the_process);

/// `locks_remove_posix`: closing ANY descriptor of the file ends the process's
/// locks on it, however the descriptor goes.
fn smoke_abi_record_locks_end_with_any_close() -> TestResult {
    fn close(fd: u64) -> bool {
        call(Syscall::Close.raw(), a0(fd)) == Some(0)
    }
    with_files(|| {
        let file = open(b"/rl/f\0", fd::O_RDWR)?;
        let other = open(b"/rl/g\0", fd::O_RDWR)?;
        fd::fork(FAKE_TASK, CHILD);
        type Close = fn(u64, u64) -> bool;
        let ways: [(Close, &'static str); 5] = [
            (|fd, _| close(fd), "close left the process's lock"),
            (
                |fd, other| {
                    call(Syscall::Dup2.raw(), a1(other, fd)) == Some(fd as i64) && close(fd)
                },
                "dup2 over a descriptor left the process's lock",
            ),
            (
                |fd, other| {
                    call(Syscall::Dup3.raw(), a2(other, fd, 0)) == Some(fd as i64) && close(fd)
                },
                "dup3 over a descriptor left the process's lock",
            ),
            (
                |fd, _| call(Syscall::CloseRange.raw(), a2(fd, fd, 0)) == Some(0),
                "close_range left the process's lock",
            ),
            (
                |fd, _| {
                    const F_SETFD: u64 = 2;
                    call(Syscall::Fcntl.raw(), a2(fd, F_SETFD, 1)) == Some(0)
                        && fd::close_cloexec(FAKE_TASK) == 1
                },
                "an exec's close-on-exec left the process's lock",
            ),
        ];
        for (way, left) in ways {
            // Opened again, so it shares nothing with the one that locks.
            let again = open(b"/rl/f\0", fd::O_RDONLY)?;
            check(setlk(file, WRITE, 0, 0) == Some(0), "F_SETLK failed")?;
            check(!is_free(CHILD, file)?, "the lock is not held")?;
            check(way(again, other), "could not close the descriptor")?;
            check(is_free(CHILD, file)?, left)?;
        }

        // An O_PATH descriptor does not count, nor does another file.
        let path_only = open(b"/rl/f\0", fd::O_PATH)?;
        check(setlk(file, WRITE, 0, 0) == Some(0), "F_SETLK failed")?;
        check(close(path_only) && close(other), "close failed")?;
        check(
            !is_free(CHILD, file)?,
            "closing something else dropped the lock",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_record_locks_end_with_any_close);

/// `posix_lock_inode`: a lock decides the type of its own bytes only. Older
/// locks of the process are cut to what is left of them, and equal neighbours
/// are joined.
fn smoke_abi_record_locks_split_and_join() -> TestResult {
    fn held() -> Vec<(i16, i64, i64)> {
        locks::snapshot()
            .iter()
            .map(|(_, lock)| (lock.ty, lock.start, lock.end))
            .collect()
    }
    const END: i64 = locks::OFFSET_MAX;
    with_files(|| {
        let fd = open(b"/rl/f\0", fd::O_RDWR)?;
        type Step = (i16, i64, i64, &'static [(i16, i64, i64)], &'static str);
        let steps: [Step; 9] = [
            (WRITE, 0, 100, &[(WRITE, 0, 99)], "a first lock"),
            (
                UNLOCK,
                40,
                10,
                &[(WRITE, 0, 39), (WRITE, 50, 99)],
                "unlocking the middle",
            ),
            (
                READ,
                30,
                30,
                &[(WRITE, 0, 29), (READ, 30, 59), (WRITE, 60, 99)],
                "another type across a gap",
            ),
            (
                READ,
                60,
                5,
                &[(WRITE, 0, 29), (READ, 30, 64), (WRITE, 65, 99)],
                "joining the neighbour before",
            ),
            (
                WRITE,
                30,
                35,
                &[(WRITE, 0, 99)],
                "joining the neighbours on both sides",
            ),
            // The bytes before l_start.
            (UNLOCK, 100, -10, &[(WRITE, 0, 89)], "a negative length"),
            (WRITE, 80, 0, &[(WRITE, 0, END)], "up to the end"),
            (UNLOCK, 10, 0, &[(WRITE, 0, 9)], "unlocking up to the end"),
            (UNLOCK, 0, 0, &[], "unlocking everything"),
        ];
        for (ty, start, len, want, what) in steps {
            check(setlk(fd, ty, start, len) == Some(0), "F_SETLK failed")?;
            check(held() == want, what)?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_record_locks_split_and_join);

/// A file that closes its descriptor the first time somebody asks for its
/// attributes: another thread's close between F_SETLK's lookup and its lock.
struct CloseOnAttrs {
    inner: Arc<dyn FileOps>,
    fd: AtomicU32,
}

impl FileOps for CloseOnAttrs {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.inner.read(offset, buf)
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        self.inner.write(offset, buf)
    }
    fn stat(&self) -> Stat {
        self.inner.stat()
    }
    fn ino(&self) -> u64 {
        self.inner.ino()
    }
    fn inode_attrs(&self) -> InodeAttrs {
        let fd = self.fd.swap(u32::MAX, Ordering::Relaxed);
        if fd != u32::MAX {
            let closed = fd::with_table(FAKE_TASK, |t| t.take(fd)).flatten();
            fd::close_files(FAKE_TASK, closed);
        }
        self.inner.inode_attrs()
    }
}

/// `fcntl_setlk`: "detect close/fcntl races and recover by zapping all POSIX
/// locks associated with this file".
fn smoke_abi_record_lock_race_with_close() -> TestResult {
    with_files(|| {
        let file = open(b"/rl/f\0", fd::O_RDWR)?;
        fd::fork(FAKE_TASK, CHILD);
        let inner = fd::with_table(FAKE_TASK, |t| t.get(file as u32).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("no file")?;
        let racer = 40u32;
        let wrapper = Arc::new(CloseOnAttrs {
            inner,
            fd: AtomicU32::new(u32::MAX),
        });
        fd::with_table(FAKE_TASK, |t| {
            t.set(
                racer,
                fd::FdEntry {
                    ops: wrapper.clone(),
                    offset: 0,
                    flags: 0,
                    status_flags: fd::O_RDWR,
                },
            );
        });
        wrapper.fd.store(racer, Ordering::Relaxed);
        check(
            setlk(u64::from(racer), WRITE, 0, 0) == Some(EBADF),
            "F_SETLK succeeded on a descriptor that was closed meanwhile",
        )?;
        check(
            is_free(CHILD, file)?,
            "a lock was left behind that no close can drop",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_record_lock_race_with_close);

/// Turning a write lock into a read lock lets readers in, so it wakes waiters
/// as an unlock does. Taking more than before does not.
fn smoke_abi_record_lock_downgrade_wakes_waiters() -> TestResult {
    with_files(|| {
        let fd = open(b"/rl/f\0", fd::O_RDWR)?;
        check(setlk(fd, WRITE, 0, 10) == Some(0), "F_SETLK failed")?;
        let queue = fd::with_table(FAKE_TASK, |t| {
            t.get(fd as u32)
                .map(|e| locks::FileKey::of(&e.ops).wait_queue())
        })
        .flatten()
        .ok_or("no file")?;
        let waiting = || {
            let waiters = locks::drain_waiters(queue);
            let waiting = waiters.len();
            for (task, waker) in waiters {
                locks::register_waiter(queue, task, waker);
            }
            waiting
        };
        locks::register_waiter(queue, CHILD, core::task::Waker::noop().clone());
        check(
            setlk(fd, WRITE, 10, 10) == Some(0) && waiting() == 1,
            "a lock that gave nothing up woke a waiter",
        )?;
        check(
            setlk(fd, READ, 5, 5) == Some(0) && waiting() == 0,
            "a read lock over a write lock did not wake the waiter",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_record_lock_downgrade_wakes_waiters);
