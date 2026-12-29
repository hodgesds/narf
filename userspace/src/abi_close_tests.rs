// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Every way a descriptor is closed tells the filesystem, once per descriptor,
//! before the file is released (`filp_close`, `filp_flush` in fs/open.c;
//! `close_files`, `do_close_on_exec` in fs/file.c).

use crate::abi_test_support::*;
use crate::fd;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_filesystem::{FileOps, FsError, FsFuture, Stat};
use narf_lib::sync::IrqSafeSpinLock;

/// Another thread of FAKE_TASK's process, and another process.
const SIBLING: u64 = 0xE401;
const SIBLING_TID: u64 = 0xE481;
const CHILD: u64 = 0xE410;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// `->flush` with the owner of the table the descriptor was in.
    Flush(u64),
    /// `->release`.
    Release,
}

/// A file that writes down what it is told.
struct Told {
    log: Arc<IrqSafeSpinLock<Vec<Event>>>,
    answer: Result<(), FsError>,
}

impl FileOps for Told {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn flush<'a>(&'a self, owner: u64) -> FsFuture<'a, ()> {
        alloc::boxed::Box::pin(async move {
            self.log.lock().push(Event::Flush(owner));
            self.answer
        })
    }
    fn has_flush(&self) -> bool {
        true
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        self.log.lock().push(Event::Release);
    }
}

/// The files of one test, and what they were told.
struct Files {
    log: Arc<IrqSafeSpinLock<Vec<Event>>>,
}

impl Files {
    fn open(
        &self,
        flags: u32,
        status_flags: u32,
        answer: Result<(), FsError>,
    ) -> Result<u64, &'static str> {
        let ops = narf_lib::tcb_arena::TcbArc::new(Told {
            log: self.log.clone(),
            answer,
        });
        let entry = fd::FdEntry {
            ops,
            offset: 0,
            flags,
            status_flags,
        };
        let fd = fd::install(FAKE_TASK, entry).ok_or("no descriptor")?;
        Ok(u64::from(fd))
    }

    /// Everything since the last call is `want`, in that order.
    fn told(&self, want: &[Event], msg: &'static str) -> Result<(), &'static str> {
        let log = core::mem::take(&mut *self.log.lock());
        check(log == want, msg)
    }
}

fn check(ok: bool, msg: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(msg)
}

fn owner(task: u64) -> u64 {
    fd::with_table(task, |table| table.record_lock_owner(false)).unwrap_or(0)
}

fn with_files(body: impl FnOnce(&Files) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        crate::handlers::__test_register_thread(SIBLING_TID, SIBLING, FAKE_TASK);
        crate::handlers::register_pid_task_mapping(CHILD, CHILD);
        let result = body(&Files {
            log: Arc::new(IrqSafeSpinLock::new(Vec::new())),
        });
        for task in [SIBLING, CHILD] {
            fd::detach(task);
            crate::handlers::__test_forget_thread(task);
        }
        result
    })
}

/// close(2) returns what the flush did, and the descriptor is gone either way.
/// dup2 and close_range close too, but keep the error to themselves.
fn smoke_abi_close_reports_flush() -> TestResult {
    with_files(|files| {
        let mine = owner(FAKE_TASK);
        let flush = Event::Flush(mine);
        let file = files.open(0, fd::O_RDWR, Err(FsError::NoSpace))?;
        let alias = call(Syscall::Dup.raw(), a0(file)).ok_or("dup")? as u64;
        check(
            call(Syscall::Close.raw(), a0(alias)) == Some(-28),
            "close did not return the flush's error",
        )?;
        files.told(&[flush], "closing a duplicate is not one flush")?;
        check(
            call(Syscall::Close.raw(), a0(alias)) == Some(EBADF),
            "a close whose flush failed left the descriptor open",
        )?;
        let good = files.open(0, fd::O_RDWR, Ok(()))?;
        check(
            call(Syscall::Dup3.raw(), a2(good, file, 0)) == Some(file as i64),
            "dup3 reported the flush of the file it replaced",
        )?;
        files.told(
            &[flush, Event::Release],
            "dup3 did not flush and then release what it replaced",
        )?;
        let (low, high) = (good.min(file), good.max(file));
        check(
            call(Syscall::CloseRange.raw(), a2(low, high, 0)) == Some(0),
            "close_range failed",
        )?;
        files.told(
            &[flush, flush, Event::Release],
            "close_range did not flush once per descriptor",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_close_reports_flush);

/// "if (likely(!(filp->f_mode & FMODE_PATH)))": an O_PATH descriptor has no
/// flush.
fn smoke_abi_close_o_path_does_not_flush() -> TestResult {
    with_files(|files| {
        let file = files.open(0, fd::O_PATH, Err(FsError::NoSpace))?;
        check(
            call(Syscall::Close.raw(), a0(file)) == Some(0),
            "closing an O_PATH descriptor failed",
        )?;
        files.told(&[Event::Release], "an O_PATH descriptor was flushed")
    })
}
kernel_test_in!("syscall_abi", smoke_abi_close_o_path_does_not_flush);

/// Exec closes the close-on-exec descriptors, and each of them is a close.
fn smoke_abi_exec_flushes_close_on_exec() -> TestResult {
    with_files(|files| {
        let flush = Event::Flush(owner(FAKE_TASK));
        let kept = files.open(0, fd::O_RDWR, Ok(()))?;
        files.open(fd::FD_CLOEXEC, fd::O_RDWR, Err(FsError::NoSpace))?;
        check(fd::close_cloexec(FAKE_TASK) == 1, "nothing was swept")?;
        files.told(
            &[flush, Event::Release],
            "a descriptor closed by exec was not flushed",
        )?;
        check(
            call(Syscall::Close.raw(), a0(kept)) == Some(0),
            "exec closed a descriptor without FD_CLOEXEC",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_exec_flushes_close_on_exec);

/// `put_files_struct`: the last task that uses a table closes its files. A
/// thread that ends before the others closes nothing, and a fork child has a
/// table, and so an owner, of its own.
fn smoke_abi_exit_flushes_with_the_last_user() -> TestResult {
    with_files(|files| {
        let file = files.open(0, fd::O_RDWR, Ok(()))?;
        let mine = owner(FAKE_TASK);
        fd::share(FAKE_TASK, SIBLING);
        fd::fork(FAKE_TASK, CHILD);
        let child = owner(CHILD);
        check(child != mine, "a fork child shares the lock owner")?;
        fd::detach(SIBLING);
        files.told(&[], "a thread's exit closed the process's files")?;
        fd::detach(CHILD);
        files.told(
            &[Event::Flush(child)],
            "a process's exit did not flush under its own owner",
        )?;
        // The process's last thread need not be its first.
        fd::share(FAKE_TASK, SIBLING);
        fd::detach(FAKE_TASK);
        files.told(&[], "the first thread's exit closed the process's files")?;
        // A read in progress keeps the file, not the descriptor.
        let held = fd::with_table(SIBLING, |table| {
            table.get(file as u32).map(|e| e.ops.clone())
        })
        .flatten()
        .ok_or("the last thread lost the file")?;
        fd::detach(SIBLING);
        files.told(
            &[Event::Flush(mine)],
            "the last thread's exit did not close the files",
        )?;
        drop(held);
        files.told(&[Event::Release], "the file was not released")
    })
}
kernel_test_in!("syscall_abi", smoke_abi_exit_flushes_with_the_last_user);

/// A task that the executor drops has no stack to wait for a filesystem on, so
/// a kernel task does that part of its exit.
fn smoke_abi_dropped_task_flushes_later() -> TestResult {
    with_files(|files| {
        files.open(0, fd::O_RDWR, Ok(()))?;
        let flush = Event::Flush(owner(FAKE_TASK));
        narf_scheduler::__reset_queues_for_test();
        fd::detach_dropped(FAKE_TASK);
        files.told(&[], "a dropped task's files were flushed in the reaper")?;
        narf_scheduler::run_until_empty();
        files.told(
            &[flush, Event::Release],
            "a dropped task's files were never flushed",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_dropped_task_flushes_later);

/// That kernel task may run on any CPU, like the worker that has `delayed_fput`:
/// with this one, the boot CPU, stuck in one long poll, the files are closed
/// all the same.
fn smoke_abi_dropped_task_flushes_without_the_boot_cpu() -> TestResult {
    with_files(|files| {
        files.open(0, fd::O_RDWR, Ok(()))?;
        let flush = Event::Flush(owner(FAKE_TASK));
        narf_scheduler::__reset_queues_for_test();
        let closed = narf_scheduler::__wait_off_this_cpu_for_test(
            || fd::detach_dropped(FAKE_TASK),
            || files.log.lock().len() == 2,
            5_000_000_000,
        );
        check(closed, "a dropped task's files waited for the boot CPU")?;
        files.told(
            &[flush, Event::Release],
            "a dropped task's files were not flushed and then released",
        )
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_dropped_task_flushes_without_the_boot_cpu
);

/// `mqueue_flush_file`: "if (task_tgid(current) == info->notify_owner)
/// remove_notification(info)". The notification belongs to the process, and any
/// of its threads ends it with any close of the queue, or by the exit of the
/// last one. Another process's close does not.
fn smoke_abi_mq_notification_ends_with_a_close() -> TestResult {
    const O_CREAT: u64 = 0o100;
    const EBUSY: i64 = -16;
    with_files(|_| {
        let name = b"abi_mq_flush\0";
        let queue = call(
            Syscall::MqOpen.raw(),
            a1(name.as_ptr() as u64, O_CREAT | u64::from(fd::O_RDWR)),
        )
        .filter(|&fd| fd >= 0)
        .ok_or("mq_open failed")? as u64;
        let mut event = [0u8; 64];
        event[8..12].copy_from_slice(&10i32.to_ne_bytes()); // SIGUSR1
        let register = |task: u64| {
            set_task(task);
            let ret = call(Syscall::MqNotify.raw(), a1(queue, event.as_ptr() as u64));
            set_task(FAKE_TASK);
            ret
        };
        fd::share(FAKE_TASK, SIBLING);
        fd::fork(FAKE_TASK, CHILD);
        check(register(SIBLING) == Some(0), "mq_notify failed")?;
        check(
            register(CHILD) == Some(EBUSY),
            "a queue took a second notification",
        )?;
        fd::detach(SIBLING);
        check(
            register(CHILD) == Some(EBUSY),
            "a thread's exit ended the process's notification",
        )?;
        let alias = call(Syscall::Dup.raw(), a0(queue)).ok_or("dup")? as u64;
        check(
            call(Syscall::Close.raw(), a0(alias)) == Some(0) && register(CHILD) == Some(0),
            "a close by another thread than the one that registered did not end it",
        )?;
        check(
            register(FAKE_TASK) == Some(EBUSY),
            "the other process's notification is gone",
        )?;
        fd::detach(CHILD);
        check(
            register(FAKE_TASK) == Some(0),
            "the notification outlived its process",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mq_notification_ends_with_a_close);
