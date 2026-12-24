// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Time namespaces through the system calls and `/proc`
//! (`kernel/time/namespace.c`).

use alloc::format;
use alloc::string::String;

use crate::abi_test_support::*;
use crate::handlers::__test_set_caps;
use crate::namespaces::{init_ns_id, NsFlavour, CLONE_NEWUSER};
use crate::time_ns::{self, CLONE_NEWTIME};

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_BOOTTIME_ALARM: u64 = 9;

const SECOND: i64 = 1_000_000_000;
/// Far more than a test takes, and far less than the offsets it sets.
const SLACK: i64 = 100 * SECOND;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;

/// `/proc`, mounted for a test.
struct Proc(String);

impl Proc {
    fn open(&self, file: &str, flags: u64) -> Result<u64, i64> {
        let path = format!("{}/{file}\0", self.0);
        match call_open(path.as_ptr() as u64, flags) {
            Some(fd) if fd >= 0 => Ok(fd as u64),
            other => Err(other.unwrap_or(i64::MIN)),
        }
    }

    fn read(&self, file: &str) -> Result<String, &'static str> {
        let fd = self.open(file, O_RDONLY).map_err(|_| "open failed")?;
        let mut buf = [0u8; 4096];
        let got = call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        close(fd);
        let got = got.filter(|n| *n >= 0).ok_or("read failed")?;
        Ok(String::from_utf8_lossy(&buf[..got as usize]).into_owned())
    }

    /// The test's own `timens_offsets`.
    fn offsets(&self) -> Result<String, &'static str> {
        self.read(&offsets_of(FAKE_TASK))
    }

    /// Write `text` to it: what write(2) returns.
    fn set_offsets(&self, text: &str) -> Result<i64, &'static str> {
        let fd = self
            .open(&offsets_of(FAKE_TASK), O_WRONLY)
            .map_err(|_| "timens_offsets cannot be opened for writing")?;
        let wrote = write(fd, text);
        close(fd);
        Ok(wrote)
    }
}

fn offsets_of(pid: u64) -> String {
    format!("{pid}/timens_offsets")
}

fn write(fd: u64, text: &str) -> i64 {
    call(
        Syscall::Write.raw(),
        a2(fd, text.as_ptr() as u64, text.len() as u64),
    )
    .unwrap_or(i64::MIN)
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn check(ok: bool, otherwise: &'static str) -> Result<(), &'static str> {
    match ok {
        true => Ok(()),
        false => Err(otherwise),
    }
}

/// Run `body` with [`Proc`] mounted and wired as at boot.
fn with_proc(body: impl FnOnce(&Proc) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_filesystem::procfs::install_time_ns_hooks(
            time_ns::proc_offsets_open,
            time_ns::proc_boottime_offset,
        );
        let base = format!("/proc_timens_{FAKE_TASK}");
        let auth = bootstrap_mount_authority();
        let mount = registry()
            .mount(&auth, &base, narf_filesystem::procfs::ProcFs)
            .map_err(|_| "procfs mount failed")?;
        let proc = Proc(base);
        let verdict = body(&proc);
        let _ = registry().unmount(&mount, &proc.0);
        verdict
    })
}

/// `clock_gettime`, in ns.
fn clock(id: u64) -> Result<i64, &'static str> {
    let mut time = [0i64; 2];
    match call(
        Syscall::ClockGetTime.raw(),
        a1(id, time.as_mut_ptr() as u64),
    ) {
        Some(0) => Ok(time[0] * SECOND + time[1]),
        _ => Err("clock_gettime failed"),
    }
}

/// `ns` as a `struct timespec`.
fn timespec(ns: i64) -> [i64; 2] {
    [ns.div_euclid(SECOND), ns.rem_euclid(SECOND)]
}

fn near(got: i64, want: i64) -> bool {
    (got - want).abs() < SLACK
}

/// `open("/proc/self/ns/<name>")`.
fn ns_fd(name: &str) -> Result<u64, &'static str> {
    let path = format!("/proc/self/ns/{name}\0");
    match call_open(path.as_ptr() as u64, O_RDONLY) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("a time namespace link cannot be opened"),
    }
}

fn setns(fd: u64) -> Option<i64> {
    call(Syscall::Setns.raw(), a1(fd, CLONE_NEWTIME))
}

fn unshare(flags: u64) -> Option<i64> {
    call(Syscall::Unshare.raw(), a0(flags))
}

/// The ids of the namespace that `task` is in and of the one that its children
/// get.
fn ids(task: u64) -> (u64, u64) {
    (
        time_ns::ns_of(task).id(),
        time_ns::ns_for_children_of(task).id(),
    )
}

/// A namespace from start to end: `unshare` makes one for children and leaves
/// the caller's clocks alone, its offsets can be set until a task is in it, and
/// a task that joins it has all clocks moved but the wall clock.
fn smoke_abi_timens_unshare_set_and_join() -> TestResult {
    let body = |proc: &Proc| {
        const INITIAL: &str = "monotonic           0         0\nboottime            0         0\n";
        check(
            proc.offsets()? == INITIAL,
            "the initial namespace has offsets",
        )?;
        let home = ns_fd("time")?;
        check(
            unshare(CLONE_NEWTIME) == Some(0),
            "unshare(CLONE_NEWTIME) failed",
        )?;
        let (own, for_children) = ids(FAKE_TASK);
        check(
            own == init_ns_id::TIME && for_children != own,
            "unshare(CLONE_NEWTIME) must make a namespace for children only",
        )?;
        check(
            proc.offsets()? == INITIAL,
            "a new namespace does not start with its parent's offsets",
        )?;
        let text = "monotonic 1000 5\nboottime 1999 999999999\n";
        check(
            proc.set_offsets(text)? == text.len() as i64,
            "the offsets of a namespace with no task in it cannot be set",
        )?;
        check(
            proc.offsets()? == "monotonic        1000         5\nboottime         1999 999999999\n",
            "timens_offsets does not show what was written",
        )?;

        const MOVED: [(u64, i64); 6] = [
            (CLOCK_REALTIME, 0),
            (CLOCK_MONOTONIC, 1000 * SECOND),
            (CLOCK_MONOTONIC_RAW, 1000 * SECOND),
            (CLOCK_MONOTONIC_COARSE, 1000 * SECOND),
            (CLOCK_BOOTTIME, 2000 * SECOND),
            (CLOCK_BOOTTIME_ALARM, 2000 * SECOND),
        ];
        let mut before = [0; 6];
        for (at, (id, _)) in before.iter_mut().zip(MOVED) {
            *at = clock(id)?;
        }
        check(
            near(before[1], narf_scheduler::narf_time::monotonic_ns() as i64),
            "the caller of unshare has its own clock moved",
        )?;
        check(
            setns(ns_fd("time_for_children")?) == Some(0),
            "setns to the namespace for children failed",
        )?;
        check(
            ids(FAKE_TASK) == (for_children, for_children),
            "setns must change both namespaces",
        )?;
        for (before, (id, by)) in before.into_iter().zip(MOVED) {
            check(
                near(clock(id)?, before + by),
                "a clock is not where the namespace puts it",
            )?;
        }
        check(
            proc.set_offsets("monotonic 1 0\n")? == EACCES,
            "the offsets of a namespace with a task in it must be -EACCES",
        )?;

        check(
            setns(home) == Some(0),
            "setns to the initial namespace failed",
        )?;
        check(
            ids(FAKE_TASK) == (init_ns_id::TIME, init_ns_id::TIME),
            "the way back does not end in the initial namespace",
        )?;
        check(
            near(clock(CLOCK_MONOTONIC)?, before[1]),
            "the clock did not go back",
        )
    };
    // CLOCK_BOOTTIME_ALARM needs a clock that can wake the machine.
    crate::abi_alarm_clock_tests::with_rtc(true, || with_proc(body))
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_unshare_set_and_join);

/// `timens_offsets_write` and `proc_timens_set_offset`: what they refuse, and
/// that they then change nothing.
fn smoke_abi_timens_offsets_write_errors() -> TestResult {
    with_proc(|proc| {
        check(
            proc.set_offsets("monotonic 1 0\n")? == EACCES,
            "the initial namespace's offsets must be -EACCES",
        )?;
        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        for (text, want) in [
            // By number, any order, no newline.
            ("7 5 1\n1 6 2", 11),
            // Two lines at most. The rest is for the next write.
            ("monotonic 1 0\nboottime 2 0\nmonotonic 3 0\n", 27),
            ("monotonic 1 2 more\n", 19),
            ("\n", EINVAL),
            ("realtime 1 0\n", EINVAL),
            ("monotonicx 1 0\n", EINVAL),
            ("monotonic 1\n", EINVAL),
            ("monotonic 1 -1\n", EINVAL),
            ("monotonic 1 1000000000\n", EINVAL),
            ("monotonic 5 0\n\nboottime 5 0\n", EINVAL),
            // KTIME_SEC_MAX is 9223372036, and half of it the most that a clock
            // may show.
            ("monotonic 9223372037 0\n", ERANGE),
            ("monotonic 4611686019 0\n", ERANGE),
            ("boottime -1000000000 0\n", ERANGE),
            ("monotonic 8 0\nboottime -1000000000 0\n", ERANGE),
        ] {
            check(
                proc.set_offsets(text)? == want,
                "a write to timens_offsets returned something else",
            )?;
        }
        check(
            proc.offsets()? == "monotonic           1         2\nboottime            2         0\n",
            "a refused write changed an offset",
        )
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_offsets_write_errors);

/// `file_ns_capable(file, time_ns->user_ns, CAP_SYS_TIME)`: it is whoever opened
/// the file that needs the capability, over the namespace's owner.
fn smoke_abi_timens_offsets_need_cap_sys_time() -> TestResult {
    with_proc(|proc| {
        const LINE: &str = "monotonic 1 0\n";
        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        let path = offsets_of(FAKE_TASK);
        let opened = proc.open(&path, O_WRONLY).map_err(|_| "open failed")?;
        __test_set_caps(FAKE_TASK, 0, 0);
        check(
            proc.set_offsets(LINE)? == EPERM,
            "a writer without CAP_SYS_TIME must get -EPERM",
        )?;
        // Twice, as a shell with several `echo`s does: a write leaves the file
        // position alone.
        for _ in 0..2 {
            check(
                write(opened, LINE) == LINE.len() as i64,
                "it is the opener that needs CAP_SYS_TIME",
            )?;
            check(
                call(Syscall::Lseek.raw(), a2(opened, 0, 1)) == Some(0),
                "a write to timens_offsets moved the file position",
            )?;
        }
        close(opened);

        // In a user namespace of its own, anyone may have one.
        check(
            unshare(CLONE_NEWUSER | CLONE_NEWTIME) == Some(0),
            "unshare(CLONE_NEWUSER | CLONE_NEWTIME) must need no privilege",
        )?;
        let owner = time_ns::ns_for_children_of(FAKE_TASK).owner_user_ns();
        check(
            owner.id() == crate::namespaces::current_user_ns(FAKE_TASK).id(),
            "the new user namespace must own the time namespace made with it",
        )?;
        check(
            proc.offsets()?.starts_with("monotonic           1 "),
            "a new namespace does not start with its parent's offsets",
        )?;
        check(
            proc.set_offsets("monotonic 2 0\n")? == LINE.len() as i64,
            "the owner of a time namespace cannot set its offsets",
        )
    })
}
kernel_test_in!(
    "syscall_abi/timens",
    smoke_abi_timens_offsets_need_cap_sys_time
);

/// `address_space_of_task`, for a test in which [`FAKE_TASK`]'s memory is
/// another task's too.
fn sharer_as_lookup(task: u64) -> Option<alloc::sync::Arc<narf_memory::AddressSpace>> {
    match task {
        SHARER => crate::handlers::current_address_space(),
        _ => None,
    }
}
const SHARER: u64 = FAKE_TASK + 2;

/// `timens_install`: -EUSERS while someone else runs in the caller's memory,
/// before -EPERM without CAP_SYS_ADMIN.
fn smoke_abi_timens_setns_errors() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        let fd = ns_fd("time_for_children")?;
        check(
            call(Syscall::Setns.raw(), a1(fd, CLONE_NEWUSER)) == Some(EINVAL),
            "setns with the type of another namespace must be -EINVAL",
        )?;
        __test_set_caps(FAKE_TASK, 0, 0);
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        space.scheduler_attach_user_task();
        let looked_at = setns(fd);
        let _ = crate::task::Task::new_registered(SHARER, SHARER);
        let lookup = crate::handlers::__test_swap_as_for_task_lookup(Some(sharer_as_lookup));
        let shared = setns(fd);
        crate::handlers::__test_swap_as_for_task_lookup(lookup);
        let _ = crate::task::release_task(SHARER);
        let _ = space.scheduler_detach_user_task();
        check(
            shared == Some(EUSERS),
            "setns with the memory shared must be -EUSERS",
        )?;
        check(
            looked_at == Some(EPERM),
            "someone who looks at the caller's memory does not share it",
        )?;
        check(
            setns(fd) == Some(EPERM),
            "setns without CAP_SYS_ADMIN must be -EPERM",
        )?;
        check(
            unshare(CLONE_NEWTIME) == Some(EPERM),
            "unshare(CLONE_NEWTIME) without CAP_SYS_ADMIN must be -EPERM",
        )?;
        check(
            ids(FAKE_TASK).0 == init_ns_id::TIME,
            "a refused setns changed the namespace",
        )
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_setns_errors);

/// `/proc/uptime`, `btime` in `/proc/stat` and sysinfo(2) are in the reader's
/// CLOCK_BOOTTIME.
fn smoke_abi_timens_proc_shows_the_moved_boot() -> TestResult {
    with_proc(|proc| {
        let uptime = || -> Result<i64, &'static str> {
            let text = proc.read("uptime")?;
            let seconds = text.split('.').next().and_then(|s| s.parse().ok());
            seconds.ok_or("/proc/uptime has no number")
        };
        let btime = || -> Result<i64, &'static str> {
            let text = proc.read("stat")?;
            let line = text.lines().find_map(|line| line.strip_prefix("btime "));
            let seconds = line.and_then(|s| s.parse().ok());
            seconds.ok_or("/proc/stat has no btime")
        };
        let sysinfo = || -> Result<i64, &'static str> {
            let mut buf = [0u64; 32];
            match call(Syscall::Sysinfo.raw(), a0(buf.as_mut_ptr() as u64)) {
                Some(0) => Ok(buf[0] as i64),
                _ => Err("sysinfo failed"),
            }
        };
        let before = (uptime()?, btime()?, sysinfo()?);
        time_ns::__test_enter(FAKE_TASK, 0, 5000 * SECOND).map_err(|_| "no namespace")?;
        let after = (uptime()?, btime()?, sysinfo()?);
        let moved = |by: i64| (4900..5100).contains(&by);
        check(moved(after.0 - before.0), "/proc/uptime did not move")?;
        // A boot from before 1970 is shown as 0: no wall clock in this machine.
        check(
            moved(before.1 - after.1) || after.1 == 0,
            "btime did not move",
        )?;
        check(moved(after.2 - before.2), "sysinfo's uptime did not move")
    })
}
kernel_test_in!(
    "syscall_abi/timens",
    smoke_abi_timens_proc_shows_the_moved_boot
);

/// `timens_ktime_to_host`: an absolute time that a program gives to a timer or
/// a sleep is in its own namespace. A relative one is left alone.
fn smoke_abi_timens_absolute_times() -> TestResult {
    with_setup(|| {
        const TFD_TIMER_ABSTIME: u64 = 1;
        const TIMER_ABSTIME: u64 = 1;
        const IN: i64 = 500 * SECOND;
        time_ns::__test_enter(FAKE_TASK, 1000 * SECOND, 2000 * SECOND)
            .map_err(|_| "no namespace")?;
        let is_in = |left: [i64; 4]| near(left[2] * SECOND + left[3], IN);
        for id in [CLOCK_MONOTONIC, CLOCK_BOOTTIME] {
            for flags in [0, TFD_TIMER_ABSTIME] {
                let value = timespec(match flags {
                    0 => IN,
                    _ => clock(id)? + IN,
                });
                let new = [0, 0, value[0], value[1]];
                let mut left = [0i64; 4];

                let fd = match call(Syscall::TimerfdCreate.raw(), a1(id, 0)) {
                    Some(fd) if fd >= 0 => fd as u64,
                    _ => return Err("timerfd_create failed"),
                };
                let set = call(
                    Syscall::TimerfdSettime.raw(),
                    a3(fd, flags, new.as_ptr() as u64, 0),
                );
                let got = call(
                    Syscall::TimerfdGettime.raw(),
                    a1(fd, left.as_mut_ptr() as u64),
                );
                close(fd);
                check(
                    (set, got) == (Some(0), Some(0)) && is_in(left),
                    "a timerfd is not set to the time in the namespace",
                )?;

                let mut timer = 0i32;
                let made = call(
                    Syscall::TimerCreate.raw(),
                    a2(id, 0, core::ptr::addr_of_mut!(timer) as u64),
                );
                let set = call(
                    Syscall::TimerSettime.raw(),
                    a3(timer as u64, flags, new.as_ptr() as u64, 0),
                );
                let got = call(
                    Syscall::TimerGettime.raw(),
                    a1(timer as u64, left.as_mut_ptr() as u64),
                );
                let _ = call(Syscall::TimerDelete.raw(), a0(timer as u64));
                check(
                    (made, set, got) == (Some(0), Some(0), Some(0)) && is_in(left),
                    "a timer is not set to the time in the namespace",
                )?;
            }
        }

        // Before the namespace's own zero, which is a time that has passed and
        // not a timer that is off.
        let fd = match call(Syscall::TimerfdCreate.raw(), a1(CLOCK_MONOTONIC, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("timerfd_create failed"),
        };
        let new = [0i64, 0, 1, 0];
        let set = call(
            Syscall::TimerfdSettime.raw(),
            a3(fd, TFD_TIMER_ABSTIME, new.as_ptr() as u64, 0),
        );
        let mut count = 0u64;
        let read = call(
            Syscall::Read.raw(),
            a2(fd, core::ptr::addr_of_mut!(count) as u64, 8),
        );
        close(fd);
        check(
            (set, read, count) == (Some(0), Some(8), 1),
            "a timerfd set to before the namespace's zero must expire at once",
        )?;

        // A clock behind the host's: a sleep that did not take that into
        // account would end at once.
        let host = narf_scheduler::narf_time::monotonic_ns() as i64;
        time_ns::__test_enter(FAKE_TASK, -(host / 2), 0).map_err(|_| "no namespace")?;
        const SLEEP: i64 = 5_000_000;
        let until = clock(CLOCK_MONOTONIC)? + SLEEP;
        check(
            until < host / 4 * 3,
            "a negative offset did not move the clock back",
        )?;
        let time = timespec(until);
        let slept = call(
            Syscall::ClockNanosleep.raw(),
            a3(CLOCK_MONOTONIC, TIMER_ABSTIME, time.as_ptr() as u64, 0),
        );
        check(
            slept == Some(0) && clock(CLOCK_MONOTONIC)? >= until,
            "clock_nanosleep did not sleep until the time in the namespace",
        )
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_absolute_times);

/// `exec_task_namespaces`: a new program is in the namespace that the old one
/// had for its children.
fn smoke_abi_timens_exec_enters() -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        let (_, for_children) = ids(FAKE_TASK);
        for _ in 0..2 {
            time_ns::exec(FAKE_TASK, &space).map_err(|_| "exec failed")?;
            check(
                ids(FAKE_TASK) == (for_children, for_children),
                "execve must enter the namespace for children",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_exec_enters);

/// `max_time_namespaces` bounds them, and one that is gone counts no more.
fn smoke_abi_timens_are_counted() -> TestResult {
    with_proc(|proc| {
        const LIMIT: &str = "sys/user/max_time_namespaces";
        let set_limit = |limit: &str| -> Result<(), &'static str> {
            let fd = proc
                .open(LIMIT, O_WRONLY)
                .map_err(|_| "max_time_namespaces cannot be opened")?;
            let wrote = write(fd, limit);
            close(fd);
            check(
                wrote == limit.len() as i64,
                "max_time_namespaces cannot be set",
            )
        };
        let old = proc.read(LIMIT)?;
        set_limit("1\n")?;
        let verdict = (|| {
            for _ in 0..2 {
                check(
                    unshare(CLONE_NEWTIME) == Some(0),
                    "a time namespace that is gone still counts",
                )?;
                check(
                    unshare(CLONE_NEWTIME) == Some(ENOSPC),
                    "a time namespace beyond the limit must be -ENOSPC",
                )?;
                crate::namespaces::release_task(FAKE_TASK);
            }
            __test_set_caps(FAKE_TASK, 0, 0);
            for _ in 0..2 {
                check(
                    unshare(CLONE_NEWTIME) == Some(EPERM),
                    "a time namespace that was not made counts",
                )?;
            }
            Ok(())
        })();
        __test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        let restored = set_limit(&old);
        verdict.and(restored)
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_are_counted);

/// `/proc/<pid>/ns/time` and `time_for_children`, their links, and the pidfd
/// ioctls for the same two.
fn smoke_abi_timens_fds() -> TestResult {
    with_setup(|| {
        const PIDFD_GET_TIME_NAMESPACE: u64 = 0xff07;
        const PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE: u64 = 0xff08;
        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        let (own, for_children) = ids(FAKE_TASK);
        let pidfd = match call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("pidfd_open failed"),
        };
        let held_id = |fd: u64| {
            fd::with_table(FAKE_TASK, |table| {
                let entry = table.get(fd as u32)?;
                let ns_fd = entry.ops.as_any()?;
                let ns_fd = ns_fd.downcast_ref::<crate::namespaces::NsFd>()?;
                Some(ns_fd.held().id())
            })
            .flatten()
        };
        for (name, flavour, ioctl, want) in [
            ("time", NsFlavour::Time, PIDFD_GET_TIME_NAMESPACE, own),
            (
                "time_for_children",
                NsFlavour::TimeForChildren,
                PIDFD_GET_TIME_FOR_CHILDREN_NAMESPACE,
                for_children,
            ),
        ] {
            let link = crate::handlers::namespace_fd_for_task(FAKE_TASK, flavour)
                .ok_or("a time namespace has no fd")?
                .link_text();
            check(
                link == format!("time:[{}]", crate::namespaces::ns_inum(want)),
                "a time namespace's link is not time:[inode]",
            )?;
            check(
                held_id(ns_fd(name)?) == Some(want),
                "an ns link opens another namespace",
            )?;
            match call(Syscall::Ioctl.raw(), a2(pidfd, ioctl, 0)) {
                Some(fd) if fd >= 0 && held_id(fd as u64) == Some(want) => {}
                _ => return Err("the pidfd ioctl does not give the time namespace"),
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_fds);

/// `copy_namespaces` and `timens_on_fork`: a child is in the namespace that its
/// parent has for children, or in the one that clone3's CLONE_NEWTIME makes. In
/// its parent's memory it stays where the parent is.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_timens_children_enter() -> TestResult {
    with_setup(|| {
        const SIGCHLD: u64 = 17;
        const CLONE_VM: u64 = 0x100;
        const INITIAL: u64 = init_ns_id::TIME;
        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        let clone3 = |flags: u64| {
            let mut args = [0u64; 11];
            args[0] = flags;
            args[4] = SIGCHLD;
            let size = core::mem::size_of_val(&args) as u64;
            call(Syscall::Clone3.raw(), a1(args.as_ptr() as u64, size))
        };
        // The namespaces of the child that `pid` names, which goes again.
        let ids_of_child = |pid: Option<i64>| -> Result<(u64, u64), &'static str> {
            let pid = pid.filter(|pid| *pid > 0).ok_or("no child")? as u64;
            let child = crate::handlers::pid_to_task_raw(pid).unwrap_or(pid);
            let ids = ids(child);
            crate::namespaces::release_task(child);
            let _ = crate::task::release_task(child);
            narf_scheduler::__reset_queues_for_test();
            Ok(ids)
        };

        let (own, for_children) = ids_of_child(clone3(CLONE_NEWTIME))?;
        check(
            own != INITIAL && own == for_children,
            "clone3(CLONE_NEWTIME) must make a namespace that the child is in",
        )?;
        check(
            ids(FAKE_TASK) == (INITIAL, INITIAL),
            "clone3(CLONE_NEWTIME) changed the parent's namespace",
        )?;
        __test_set_caps(FAKE_TASK, 0, 0);
        check(
            clone3(CLONE_NEWTIME) == Some(EPERM),
            "clone3(CLONE_NEWTIME) without CAP_SYS_ADMIN must be -EPERM",
        )?;
        let (own, for_children) = ids_of_child(clone3(CLONE_NEWUSER | CLONE_NEWTIME))?;
        check(
            own != INITIAL && own == for_children,
            "clone3(CLONE_NEWUSER | CLONE_NEWTIME) must need no privilege",
        )?;
        __test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        check(
            ids_of_child(clone3(0))? == (INITIAL, INITIAL),
            "a child of the initial namespace is elsewhere",
        )?;

        check(unshare(CLONE_NEWTIME) == Some(0), "unshare failed")?;
        let (_, for_children) = ids(FAKE_TASK);
        for child in [clone3(0), call(Syscall::Fork.raw(), a0(0))] {
            check(
                ids_of_child(child)? == (for_children, for_children),
                "a child must be in its parent's namespace for children",
            )?;
        }
        check(
            ids(FAKE_TASK) == (INITIAL, for_children),
            "a fork changed the parent's namespace",
        )?;

        const CHILD: u64 = FAKE_TASK + 1;
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        let slots = time_ns::prepare_child(FAKE_TASK, CLONE_VM, None, 0, &space)
            .map_err(|_| "prepare_child failed")?
            .ok_or("a child with a namespace of its own needs an entry")?;
        time_ns::install(CHILD, slots);
        check(
            ids(CHILD) == (INITIAL, for_children),
            "a child in its parent's memory must stay in its parent's namespace",
        )
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi/timens", smoke_abi_timens_children_enter);
