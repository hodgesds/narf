// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a cgroup says about its tasks as they sleep, exit and are reaped:
//! `frozen` of `cgroup.events`, `frozen_usec`, `pids.current` and `pids.events`
//! (`kernel/cgroup/freezer.c`, `kernel/cgroup/pids.c`), and many tasks at once.

use alloc::string::ToString;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

#[cfg(feature = "cgroup-pids")]
use super::stat_count;
use super::{
    attach_pid, poll_once, read_attr, root_dir, task_exited, wait_for_notify_interval, write_attr,
};
use crate::cgroupfs::{
    __test_swap_freeze_hook, enter_frozen, fork_thread_inherit, leader_exited, leave_frozen,
    thread_exited,
};
use crate::{DirOps, POLL_PRI};

/// These ids are of no task that could be told.
fn tell_nobody(_tid: u64, _freeze: bool) {}

fn done(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn mkdir(dir: &TcbArc<dyn DirOps>, name: &str) -> Result<TcbArc<dyn DirOps>, &'static str> {
    match poll_once(dir.mkdir(name)) {
        Some(Ok(child)) => Ok(child),
        _ => Err("mkdir failed"),
    }
}

/// `body` with the new cgroup `name`, where nobody hears of a freeze. The cgroup is
/// thawed and removed afterwards, with `child` in it.
fn with_cgroup(
    name: &str,
    body: impl FnOnce(&TcbArc<dyn DirOps>) -> Result<(), &'static str>,
    clean: impl FnOnce(),
) -> TestResult {
    let hook = __test_swap_freeze_hook(Some(tell_nobody));
    let root = root_dir();
    let result = mkdir(&root, name).and_then(|cg| {
        let result = body(&cg);
        clean();
        let _ = write_attr(&cg, "cgroup.freeze", b"0");
        let _ = poll_once(cg.rmdir("child"));
        result
    });
    let _ = poll_once(root.rmdir(name));
    let _ = __test_swap_freeze_hook(hook);
    done(result)
}

fn says(dir: &TcbArc<dyn DirOps>, file: &str, line: &str) -> bool {
    read_attr(dir, file)
        .unwrap_or_default()
        .lines()
        .any(|l| l == line)
}

/// A cgroup is frozen once the last of its threads sleeps, and whoever watches
/// `cgroup.events` hears of it then. One that is killed leaves the freezer; the cgroup
/// is frozen again when it is gone.
fn smoke_cgroup_is_frozen_once_all_tasks_sleep() -> TestResult {
    const PID: u64 = 4_100_000_101;
    const THREAD: u64 = 4_100_000_102;
    with_cgroup(
        "t_frozen_all",
        |cg| {
            let frozen = |want: bool| {
                let line = if want { "frozen 1" } else { "frozen 0" };
                says(cg, "cgroup.events", line)
            };
            attach_pid(cg, PID).map_err(|()| "attaching the pid failed")?;
            fork_thread_inherit(PID, PID, THREAD);
            let events = cg.lookup("cgroup.events").ok_or("no cgroup.events")?;
            let mut buf = [0; 64];
            // Reading takes note of what there is. The next change is told at once.
            let mut changed = || {
                let changed = events.poll_readiness() & POLL_PRI != 0;
                let _ = poll_once(events.read(0, &mut buf));
                wait_for_notify_interval();
                changed
            };
            let _ = changed();
            write_attr(cg, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
            if !frozen(false) || changed() {
                return Err("a cgroup is frozen before its threads sleep");
            }
            enter_frozen(PID);
            if !frozen(false) || changed() {
                return Err("a cgroup is frozen while one of its threads runs");
            }
            enter_frozen(THREAD);
            if !frozen(true) || !changed() {
                return Err("the last thread that fell asleep did not freeze the cgroup");
            }
            // A signal that it does not take in the freezer sends it back to sleep.
            if leave_frozen(PID, false) || !frozen(true) || changed() {
                return Err("a cgroup looked thawed for a moment");
            }
            if !leave_frozen(THREAD, true) || !frozen(false) || !changed() {
                return Err("a cgroup is frozen while a killed thread of it runs");
            }
            thread_exited(THREAD);
            if !frozen(true) || !changed() {
                return Err("a cgroup did not freeze without the thread that exited");
            }
            write_attr(cg, "cgroup.freeze", b"0").map_err(|()| "the thaw failed")?;
            if !frozen(false) || !changed() {
                return Err("a cgroup that is thawed is frozen still");
            }
            if !leave_frozen(PID, false) {
                return Err("a thread did not leave the freezer of a thawed cgroup");
            }
            // One that is stopped or traced sleeps already.
            enter_frozen(PID);
            write_attr(cg, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
            if !frozen(true) || !changed() {
                return Err("a cgroup with nothing but stopped threads did not freeze at once");
            }
            Ok(())
        },
        || {
            thread_exited(THREAD);
            task_exited(PID);
        },
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_is_frozen_once_all_tasks_sleep
);

/// A cgroup is not frozen before the ones below it are, wherever the freeze was asked
/// for, and one that is made below or removed changes nothing.
fn smoke_cgroup_is_frozen_after_the_ones_below() -> TestResult {
    const PID: u64 = 4_100_000_111;
    with_cgroup(
        "t_frozen_below",
        |cg| {
            let child = mkdir(cg, "child")?;
            let frozen = |want: [&str; 2]| {
                says(cg, "cgroup.events", want[0]) && says(&child, "cgroup.events", want[1])
            };
            attach_pid(&child, PID).map_err(|()| "attaching the pid failed")?;
            write_attr(cg, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
            if !frozen(["frozen 0"; 2]) {
                return Err("a cgroup is frozen while a task below it runs");
            }
            enter_frozen(PID);
            if !frozen(["frozen 1"; 2]) {
                return Err("the cgroups are not frozen with the last task");
            }
            let late = mkdir(cg, "late")?;
            let late_is = says(&late, "cgroup.events", "frozen 1");
            let above_is = frozen(["frozen 1"; 2]);
            let _ = poll_once(cg.rmdir("late"));
            if !late_is || !above_is || !frozen(["frozen 1"; 2]) {
                return Err("an empty cgroup below a frozen one is not frozen");
            }
            // The one below stays frozen by its own word, the one above does not.
            write_attr(&child, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
            write_attr(cg, "cgroup.freeze", b"0").map_err(|()| "the thaw failed")?;
            if !frozen(["frozen 0", "frozen 1"]) {
                return Err("a thaw above went past a cgroup.freeze of 1");
            }
            write_attr(&child, "cgroup.freeze", b"0").map_err(|()| "the thaw failed")?;
            if !frozen(["frozen 0"; 2]) {
                return Err("a thawed cgroup is frozen still");
            }
            if says(cg, "cgroup.stat.local", "frozen_usec 0") {
                return Err("the time that the cgroup was to be frozen is not counted");
            }
            Ok(())
        },
        || task_exited(PID),
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_is_frozen_after_the_ones_below
);

/// A frozen thread takes its place among the frozen ones along when it is moved, and a
/// process whose main thread has exited freezes with the others.
fn smoke_cgroup_counts_frozen_threads_where_they_are() -> TestResult {
    const PID: u64 = 4_100_000_121;
    const THREAD: u64 = 4_100_000_122;
    with_cgroup(
        "t_frozen_move",
        |cg| {
            let child = mkdir(cg, "child")?;
            attach_pid(cg, PID).map_err(|()| "attaching the pid failed")?;
            fork_thread_inherit(PID, PID, THREAD);
            enter_frozen(PID);
            enter_frozen(THREAD);
            write_attr(&child, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
            attach_pid(&child, PID).map_err(|()| "moving the pid failed")?;
            if !says(&child, "cgroup.events", "frozen 1") {
                return Err("sleeping threads that were moved in are not counted as frozen");
            }
            let _ = leave_frozen(PID, true);
            if !says(&child, "cgroup.events", "frozen 0") {
                return Err("a thread that runs is counted as frozen");
            }
            leader_exited(PID);
            if !says(&child, "cgroup.events", "frozen 1") {
                return Err("a cgroup waits for a main thread that has exited");
            }
            Ok(())
        },
        || {
            thread_exited(THREAD);
            task_exited(PID);
        },
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_counts_frozen_threads_where_they_are
);

/// `cgroup.freeze` and `cgroup.subtree_control` reach every task of a cgroup that has more
/// than are gone through in one go.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_goes_through_many_tasks() -> TestResult {
    const FIRST: u64 = 4_100_000_200;
    const COUNT: u64 = 100;
    static TOLD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    fn count(tid: u64, _freeze: bool) {
        if (FIRST..FIRST + COUNT).contains(&tid) {
            TOLD.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    let pids = || FIRST..FIRST + COUNT;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    with_cgroup(
        "t_many_tasks",
        |cg| {
            for pid in pids() {
                attach_pid(cg, pid).map_err(|()| "attaching a pid failed")?;
            }
            let root = root_dir();
            write_attr(&root, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids failed")?;
            let counted = says(cg, "pids.current", "100");
            let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
            if !counted {
                return Err("a controller did not take over all of the tasks");
            }
            TOLD.store(0, core::sync::atomic::Ordering::Relaxed);
            let hook = __test_swap_freeze_hook(Some(count));
            let written = write_attr(cg, "cgroup.freeze", b"1");
            let _ = __test_swap_freeze_hook(hook);
            if written.is_err() || TOLD.load(core::sync::atomic::Ordering::Relaxed) != COUNT {
                return Err("a freeze did not reach each task once");
            }
            pids().for_each(enter_frozen);
            if !says(cg, "cgroup.events", "frozen 1") {
                return Err("the cgroup did not freeze with its last task");
            }
            Ok(())
        },
        || pids().for_each(task_exited),
    )
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_goes_through_many_tasks);

/// `pids_release`: a process that has exited has its pid until it is reaped, so
/// `pids.current` counts it until then, though it is in no cgroup any more. The level that
/// counted it takes it back, also if the controller was turned off for it since.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids_counts_until_the_process_is_reaped() -> TestResult {
    use crate::cgroupfs::task_released;

    const PID: u64 = 4_100_000_131;
    const LATER: u64 = 4_100_000_132;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    super::with_root_controller("pids", "t_pids_zombie", |cg| {
        let result = (|| {
            let child = mkdir(cg, "child")?;
            write_attr(cg, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids failed")?;
            let counts = |dir: &TcbArc<dyn DirOps>, want: &str| says(dir, "pids.current", want);
            for pid in [PID, LATER] {
                attach_pid(&child, pid).map_err(|()| "attaching a pid failed")?;
            }
            crate::cgroupfs::task_exited(PID);
            if !counts(&child, "2") || !counts(cg, "2") {
                return Err("a process that is not reaped does not count any more");
            }
            if says(&child, "cgroup.procs", "4100000131") {
                return Err("a process that has exited is in its cgroup");
            }
            // The new state of the level below counts those that are in it.
            write_attr(cg, "cgroup.subtree_control", b"-pids").map_err(|()| "-pids failed")?;
            write_attr(cg, "cgroup.subtree_control", b"+pids").map_err(|()| "+pids failed")?;
            if !counts(&child, "1") || !counts(cg, "2") {
                return Err("a controller counts a process that had exited before");
            }
            task_released(PID);
            if !counts(&child, "1") || !counts(cg, "1") {
                return Err("a process that was reaped is counted, or was counted out twice");
            }
            task_released(PID);
            task_exited(LATER);
            task_released(LATER);
            if !counts(&child, "0") || !counts(cg, "0") || !says(cg, "pids.peak", "2") {
                return Err("the counts did not come back to 0, or the peak is wrong");
            }
            Ok(())
        })();
        for pid in [PID, LATER] {
            task_exited(pid);
            task_released(pid);
        }
        let _ = write_attr(cg, "cgroup.subtree_control", b"-pids");
        let _ = poll_once(cg.rmdir("child"));
        done(result)
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_pids_counts_until_the_process_is_reaped
);

/// `pids_max_write` takes what `kstrtoll` does, up to the most pids there can be, and
/// `pids_event` tells the watchers of the event files.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids_limit_and_its_events() -> TestResult {
    use crate::cgroupfs::task_released;
    use alloc::string::String;
    use alloc::vec::Vec;

    const PID: u64 = 4_100_000_141;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    super::with_root_controller("pids", "t_pids_events", |cg| {
        let result = (|| {
            let write = |value: &str| {
                let file = cg.lookup("pids.max")?;
                poll_once(file.write(0, value.as_bytes()))
            };
            let refused = |value: &str| match write(value) {
                Some(Err(error)) => Some(error),
                _ => None,
            };
            let invalid = Some(crate::FsError::InvalidData);
            if ["-1", "4194305", "x"].map(refused) != [invalid; 3]
                || refused("9223372036854775808") != Some(crate::FsError::OutOfRange)
            {
                return Err("pids.max took a limit that there cannot be");
            }
            if !matches!(write("4194304"), Some(Ok(_)))
                || !matches!(write("0x1\n"), Some(Ok(_)))
                || !says(cg, "pids.max", "1")
            {
                return Err("pids.max refused a number that Linux takes");
            }
            attach_pid(cg, PID).map_err(|()| "attaching the pid failed")?;
            let files: Vec<_> = ["pids.events", "pids.events.local"]
                .into_iter()
                .filter_map(|file| cg.lookup(file))
                .collect();
            let told = |want: usize| {
                let changed =
                    |file: &&TcbArc<dyn crate::FileOps>| file.poll_readiness() & POLL_PRI != 0;
                files.iter().filter(changed).count() == want
            };
            if files.len() != 2 || !told(0) {
                return Err("the event files changed before there was an event");
            }
            if crate::cgroupfs::can_fork(PID, PID).is_some() {
                return Err("a fork went past pids.max");
            }
            if !told(2) {
                return Err("a refused fork did not tell the watchers of the event files");
            }
            let mut text = String::new();
            for file in &files {
                let mut buf = [0; 32];
                let Some(Ok(count)) = poll_once(file.read(0, &mut buf)) else {
                    return Err("reading the events failed");
                };
                text.push_str(core::str::from_utf8(&buf[..count]).unwrap_or("?"));
            }
            if text != "max 1\nmax 1\n" || !told(0) {
                return Err("the event files say something else, or go on telling");
            }
            Ok(())
        })();
        task_exited(PID);
        task_released(PID);
        done(result)
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_pids_limit_and_its_events
);

/// `cgroup_stat_show`: `cgroup.stat` tells in how many cgroups a controller is on, from the
/// one that is read down.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_stat_counts_controllers() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    super::with_root_controller("pids", "t_stat_subsys", |cg| {
        let result = (|| {
            let child = mkdir(cg, "child")?;
            let on = |dir: &TcbArc<dyn DirOps>, count: &str| {
                let line = alloc::format!("nr_subsys_pids {count}");
                says(dir, "cgroup.stat", &line)
            };
            if !on(cg, "1") || !on(&child, "0") {
                return Err("a controller counts where it is off");
            }
            write_attr(cg, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids failed")?;
            if !on(cg, "2") || !on(&child, "1") {
                return Err("a controller does not count where it is on");
            }
            if !says(cg, "cgroup.stat", "nr_subsys_perf_event 2")
                || !says(cg, "cgroup.stat", "nr_dying_subsys_pids 0")
            {
                return Err("cgroup.stat has not all lines of Linux");
            }
            Ok(())
        })();
        let _ = write_attr(cg, "cgroup.subtree_control", b"-pids");
        let _ = poll_once(cg.rmdir("child"));
        done(result)
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_stat_counts_controllers);

/// `css_task_iter_advance`: a process whose main thread has exited is in `cgroup.procs` as
/// long as other threads of it go on, and that thread is not in `cgroup.threads`.
fn smoke_cgroup_lists_a_process_without_its_main_thread() -> TestResult {
    const PID: u64 = 4_100_000_151;
    const THREAD: u64 = 4_100_000_152;
    with_cgroup(
        "t_no_leader",
        |cg| {
            attach_pid(cg, PID).map_err(|()| "attaching the pid failed")?;
            fork_thread_inherit(PID, PID, THREAD);
            let threads = || [PID, THREAD].map(|id| says(cg, "cgroup.threads", &id.to_string()));
            let is_member = || says(cg, "cgroup.procs", &PID.to_string());
            if threads() != [true; 2] || !is_member() {
                return Err("a process is not in its cgroup with its threads");
            }
            leader_exited(PID);
            if threads() != [false, true] {
                return Err("cgroup.threads shows a main thread that has exited");
            }
            if !is_member() {
                return Err("cgroup.procs left out a process that goes on");
            }
            Ok(())
        },
        || {
            thread_exited(THREAD);
            task_exited(PID);
        },
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_lists_a_process_without_its_main_thread
);

/// `proc_cgroup_show`: a process that has exited keeps the path of its cgroup until it is
/// reaped, also when the cgroup is removed before that.
fn smoke_cgroup_of_a_process_that_is_not_reaped() -> TestResult {
    use crate::cgroupfs::{proc_pid_cgroup, task_released};

    const PID: u64 = 4_100_000_161;
    let shown = |want: &str| proc_pid_cgroup(PID, 0) == want.as_bytes();
    with_cgroup(
        "t_not_reaped",
        |cg| {
            let child = mkdir(cg, "child")?;
            attach_pid(&child, PID).map_err(|()| "attaching the pid failed")?;
            crate::cgroupfs::task_exited(PID);
            if !shown("0::/t_not_reaped/child\n") {
                return Err("a process lost the path of its cgroup when it exited");
            }
            if !matches!(poll_once(cg.rmdir("child")), Some(Ok(()))) {
                return Err("a process that has exited kept its cgroup from being removed");
            }
            if !shown("0::/t_not_reaped/child (deleted)\n") {
                return Err("the path does not say that the cgroup was removed");
            }
            task_released(PID);
            if !shown("0::/\n") {
                return Err("a process that was reaped has a cgroup");
            }
            Ok(())
        },
        || task_exited(PID),
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_of_a_process_that_is_not_reaped
);

/// `nr_dying_descendants` and `nr_dying_subsys_*`: a process that is not reaped keeps its
/// cgroup from being gone, and what a controller had for it, at every level above. An open
/// directory does not.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_stat_counts_what_is_dying() -> TestResult {
    use crate::cgroupfs::task_released;

    const PID: u64 = 4_100_000_171;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    super::with_root_controller("pids", "t_dying", |cg| {
        let result = (|| {
            write_attr(cg, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids failed")?;
            let child = mkdir(cg, "child")?;
            let dying = |dir: &TcbArc<dyn DirOps>| {
                [
                    "nr_dying_descendants",
                    "nr_dying_subsys_pids",
                    "nr_dying_subsys_perf_event",
                ]
                .map(|key| stat_count(dir, key))
            };
            attach_pid(&child, PID).map_err(|()| "attaching the pid failed")?;
            crate::cgroupfs::task_exited(PID);
            if dying(cg) != [0; 3] || dying(&child) != [0; 3] {
                return Err("something is dying that nobody removed");
            }
            // Turned off and on again: the process has the old one still.
            write_attr(cg, "cgroup.subtree_control", b"-pids").map_err(|()| "-pids failed")?;
            write_attr(cg, "cgroup.subtree_control", b"+pids").map_err(|()| "+pids failed")?;
            if dying(cg) != [0, 1, 0] || dying(&child) != [0, 1, 0] {
                return Err("a controller that was turned off is gone before its last process");
            }
            if !matches!(poll_once(cg.rmdir("child")), Some(Ok(()))) {
                return Err("rmdir failed");
            }
            if dying(cg) != [1, 1, 1] || stat_count(cg, "nr_descendants") != 0 {
                return Err("a removed cgroup is gone before its last process is reaped");
            }
            if !matches!(
                poll_once(
                    child
                        .lookup("cgroup.stat")
                        .ok_or("no file")?
                        .read(0, &mut [0; 8])
                ),
                Some(Err(crate::FsError::NoDevice))
            ) {
                return Err("a file of a removed cgroup can be read");
            }
            task_released(PID);
            if dying(cg) != [0; 3] {
                return Err("a removed cgroup that only an open directory shows is dying");
            }
            Ok(())
        })();
        task_exited(PID);
        let _ = write_attr(cg, "cgroup.subtree_control", b"-pids");
        let _ = poll_once(cg.rmdir("child"));
        done(result)
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_stat_counts_what_is_dying
);

/// `cgroup_file_notify`: whoever watches a file is told of a change at once, and of those
/// within the next 10 ms together when these are over.
fn smoke_cgroup_file_notifications_are_merged() -> TestResult {
    use crate::cgroupfs::__test_tell_the_late;

    const PID: u64 = 4_100_000_181;
    with_cgroup(
        "t_merged",
        |cg| {
            let events = cg.lookup("cgroup.events").ok_or("no cgroup.events")?;
            let mut buf = [0; 64];
            let mut changed = || {
                let changed = events.poll_readiness() & POLL_PRI != 0;
                let _ = poll_once(events.read(0, &mut buf));
                changed
            };
            let begin = narf_time::monotonic_ns();
            attach_pid(cg, PID).map_err(|()| "attaching the pid failed")?;
            if !changed() {
                return Err("the first change was not told at once");
            }
            task_exited(PID);
            attach_pid(cg, PID).map_err(|()| "attaching the pid again failed")?;
            task_exited(PID);
            let early = changed();
            if early && narf_time::monotonic_ns() < begin + 10_000_000 {
                return Err("a change was told less than 10 ms after the one before");
            }
            wait_for_notify_interval();
            __test_tell_the_late();
            if !early && !changed() {
                return Err("the last changes were never told");
            }
            if !says(cg, "cgroup.events", "populated 0") {
                return Err("the file does not say how it is now");
            }
            wait_for_notify_interval();
            __test_tell_the_late();
            if !early && changed() {
                return Err("changes that came together were told twice");
            }
            Ok(())
        },
        || task_exited(PID),
    )
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_file_notifications_are_merged
);
