// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a cgroup says about its tasks as they exit and are reaped: `pids.current` and
//! `pids.events` (`kernel/cgroup/pids.c`).

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{attach_pid, poll_once, read_attr, root_dir, write_attr};
use crate::cgroupfs::task_exited;
use crate::{DirOps, POLL_PRI};

fn done(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn mkdir(dir: &Arc<dyn DirOps>, name: &str) -> Result<Arc<dyn DirOps>, &'static str> {
    match poll_once(dir.mkdir(name)) {
        Some(Ok(child)) => Ok(child),
        _ => Err("mkdir failed"),
    }
}

fn says(dir: &Arc<dyn DirOps>, file: &str, line: &str) -> bool {
    read_attr(dir, file)
        .unwrap_or_default()
        .lines()
        .any(|l| l == line)
}

/// `pids_release`: a process that has exited has its pid until it is reaped, so
/// `pids.current` counts it until then, though it is in no cgroup any more. The level that
/// counted it takes it back, also if the controller was turned off for it since.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids_counts_until_the_process_is_reaped() -> TestResult {
    use crate::cgroupfs::task_released;

    const PID: u64 = 4_100_000_131;
    const LATER: u64 = 4_100_000_132;
    crate::cgroupfs::register_controller(Arc::new(crate::cgroupfs::pids::PidsController));
    super::with_root_controller("pids", "t_pids_zombie", |cg| {
        let result = (|| {
            let child = mkdir(cg, "child")?;
            write_attr(cg, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids failed")?;
            let counts = |dir: &Arc<dyn DirOps>, want: &str| says(dir, "pids.current", want);
            for pid in [PID, LATER] {
                attach_pid(&child, pid).map_err(|()| "attaching a pid failed")?;
            }
            task_exited(PID);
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
    crate::cgroupfs::register_controller(Arc::new(crate::cgroupfs::pids::PidsController));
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
                    |file: &&Arc<dyn crate::FileOps>| file.poll_readiness() & POLL_PRI != 0;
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
