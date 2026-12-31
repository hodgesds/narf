// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![cfg(feature = "cgroup")]
//! Smoke tests for `cgroupfs` (cgroup-v2 unified hierarchy).
//!
//! Driven through the public VFS surface (`DirOps` / `FileOps`) plus
//! the membership lifecycle hooks, against the global cgroup tree.
//! Each test uses a uniquely-named child cgroup and distinct fake pids
//! so they don't perturb each other or the boot-time root membership.
//!
//! Covers:
//!   1. mkdir creates a child; lookup_dir + enumerate reflect it; dup → Busy
//!   2. Control-file set: root omits type/events/freeze; children have them
//!   3. cgroup.procs write→read roundtrip; task_exited clears membership
//!   4. cgroup.events `populated` tracks membership (0 → 1 → 0)
//!   5. rmdir refuses populated / non-empty cgroups, succeeds when empty
//!   6. fork_inherit places a child process in its parent's cgroup
//!   7. subtree_control rejects enabling an unavailable controller
//!   8. /proc/[pid]/cgroup renders the v2 `0::<path>` single line
//!   9. base cpu.stat exists on every cgroup (root included) without
//!      the cpu controller; mkdir can't shadow an interface file
//!  10. cgroup.pressure round-trips 1 → 0 → 1
//!  11. freezing a parent reports `frozen 1` in a child's events
//!      (effective state) while the child's own cgroup.freeze stays 0
//!  12. the systemd manager startup shape: enable controllers on the
//!      root, mkdir a slice, no-internal-process rules, leaf placement

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::cgroupfs::{fork_inherit, CgroupFs};
use crate::{DirOps, FileType, FsError, FsInstance};

#[cfg(feature = "cgroup-hugetlb")]
#[path = "cgroupfs_hugetlb_tests.rs"]
mod hugetlb;

#[cfg(feature = "cgroup-io")]
#[path = "cgroupfs_io_tests.rs"]
mod io_throttle;

#[path = "cgroupfs_task_tests.rs"]
mod tasks;

/// Wait until the watchers of a file are told of a change at once again
/// (`cgroup_file_notify`).
fn wait_for_notify_interval() {
    let end = narf_time::monotonic_ns() + 11_000_000;
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
}

/// The number that `cgroup.stat` of `dir` has for `key`.
fn stat_count(dir: &TcbArc<dyn DirOps>, key: &str) -> u64 {
    let text = read_attr(dir, "cgroup.stat").unwrap_or_default();
    let number = text.lines().find_map(|line| {
        let (name, number) = line.split_once(' ')?;
        (name == key).then(|| number.parse().ok())?
    });
    number.unwrap_or(u64::MAX / 2)
}

/// The process `pid` exits and is reaped.
fn task_exited(pid: u64) {
    crate::cgroupfs::task_exited(pid);
    crate::cgroupfs::task_released(pid);
}

// Single-poll future driver — every cgroupfs future is Ready on first
// poll (no external await points).
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    unsafe fn no_op(_: *const ()) {}
    unsafe fn no_clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
    // SAFETY: the vtable's clone/wake/drop are all no-ops over a null
    // data pointer, so the Waker is inert — sound to construct and
    // never observed after this single-threaded poll.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTAB)) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this frame and never moved
    // again before the pinned poll below completes.
    let pinned = unsafe { core::pin::Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn root_dir() -> TcbArc<dyn DirOps> {
    CgroupFs::new().root()
}

/// Read an attribute file's full contents as a String.
fn read_attr(dir: &TcbArc<dyn DirOps>, name: &str) -> Option<String> {
    let f = dir.lookup(name)?;
    let mut out = String::new();
    let mut off = 0u64;
    let mut buf = [0u8; 256];
    loop {
        let n = poll_once(f.read(off, &mut buf))?.ok()?;
        if n == 0 {
            break;
        }
        out.push_str(core::str::from_utf8(&buf[..n]).ok()?);
        off += n as u64;
    }
    Some(out)
}

/// Write bytes to an attribute file. Returns Ok(()) on success.
fn write_attr(dir: &TcbArc<dyn DirOps>, name: &str, data: &[u8]) -> Result<(), ()> {
    let f = dir.lookup(name).ok_or(())?;
    match poll_once(f.write(0, data)) {
        Some(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

/// Move a pid into `dir`'s cgroup via a cgroup.procs write. No task has the pids of
/// these tests, so a new one is first put where every process starts.
fn attach_pid(dir: &TcbArc<dyn DirOps>, pid: u64) -> Result<(), ()> {
    if !crate::cgroupfs::names_a_process(pid) {
        crate::cgroupfs::attach_to_root(pid);
    }
    write_attr(dir, "cgroup.procs", pid.to_string().as_bytes())
}

/// Run `body` where a pid is a process's only if a cgroup knows it. Without the
/// process table, every number would be one.
fn without_other_processes<R>(body: impl FnOnce() -> R) -> R {
    fn nobody(_pid: u64) -> Option<u64> {
        None
    }
    narf_scheduler::cgroup::with_process_task_resolver_for_test(nobody, body)
}

/// Run `body` with the credential of an ordinary user, [`USER_ID`], who may write
/// what is their own.
fn as_user<R>(body: impl FnOnce() -> R) -> R {
    use crate::cgroupfs::{Credential, __test_swap_current_cred_hook};

    struct User;
    impl Credential for User {
        fn may_write(&self, uid: u32, _gid: u32, perms: u16) -> bool {
            uid == USER_ID && perms & 0o200 != 0
        }

        fn fsids(&self) -> (u32, u32) {
            (USER_ID, USER_ID)
        }
    }
    fn user() -> TcbArc<dyn Credential> {
        TcbArc::new(User)
    }

    let saved = __test_swap_current_cred_hook(Some(user));
    let result = body();
    __test_swap_current_cred_hook(saved);
    result
}
const USER_ID: u32 = 1000;

fn enumerate_has(dir: &TcbArc<dyn DirOps>, name: &str, ft: FileType) -> bool {
    dir.enumerate(0, 256)
        .into_iter()
        .any(|(n, t)| n == name && t == ft)
}

// ── 1. mkdir / lookup_dir / enumerate / dup ─────────────────────────

fn smoke_cgroup_mkdir_creates_child() -> TestResult {
    let root = root_dir();
    let name = "t_mkdir";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if root.lookup_dir(name).is_none() {
        return TestResult::Fail("lookup_dir missing after mkdir");
    }
    if !enumerate_has(&root, name, FileType::Dir) {
        return TestResult::Fail("enumerate missing child dir");
    }
    // Duplicate mkdir → Busy.
    if poll_once(root.mkdir(name)).map(|r| r.is_err()) != Some(true) {
        return TestResult::Fail("duplicate mkdir did not fail");
    }
    let _ = child;
    // Cleanup.
    let _ = poll_once(root.rmdir(name));
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_mkdir_creates_child);

/// Each cgroup carries a unique, stable, nonzero inode (surfaced as its
/// `DirOps::ino()` and the cgroup id an init reads via `name_to_handle_at`).
/// Distinct cgroups must never share an id.
fn smoke_cgroup_inodes_distinct() -> TestResult {
    let root = root_dir();
    let a = match poll_once(root.mkdir("t_ino_a")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir a failed"),
    };
    let b = match poll_once(root.mkdir("t_ino_b")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir b failed"),
    };
    // A nested child too, to exercise deeper allocation.
    let a2 = match poll_once(a.mkdir("t_ino_a2")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir a/a2 failed"),
    };
    let (ir, ia, ib, ia2) = (root.ino(), a.ino(), b.ino(), a2.ino());
    let _ = (poll_once(a.rmdir("t_ino_a2")),);
    let _ = poll_once(root.rmdir("t_ino_a"));
    let _ = poll_once(root.rmdir("t_ino_b"));
    if ir == 0 || ia == 0 || ib == 0 || ia2 == 0 {
        return TestResult::Fail("a cgroup reported inode 0");
    }
    if ia == ib || ia == ir || ia == ia2 || ib == ia2 || ib == ir {
        return TestResult::Fail("cgroup inodes collided");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_inodes_distinct);

// ── 2. Control-file set differs root vs child ───────────────────────

fn smoke_cgroup_control_files() -> TestResult {
    let root = root_dir();
    // Root has controllers/subtree_control/procs but NOT type/events/freeze.
    if root.lookup("cgroup.controllers").is_none() {
        return TestResult::Fail("root missing cgroup.controllers");
    }
    if root.lookup("cgroup.procs").is_none() {
        return TestResult::Fail("root missing cgroup.procs");
    }
    if root.lookup("cgroup.type").is_some() {
        return TestResult::Fail("root unexpectedly has cgroup.type");
    }
    if root.lookup("cgroup.events").is_some() {
        return TestResult::Fail("root unexpectedly has cgroup.events");
    }
    // Child has the non-root files.
    let name = "t_files";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let ok = child.lookup("cgroup.type").is_some()
        && child.lookup("cgroup.events").is_some()
        && child.lookup("cgroup.freeze").is_some()
        && child.lookup("cgroup.procs").is_some();
    let _ = poll_once(root.rmdir(name));
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("child missing a non-root control file")
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_control_files);

// ── 3. cgroup.procs write → read roundtrip ──────────────────────────

fn smoke_cgroup_procs_roundtrip() -> TestResult {
    let root = root_dir();
    let name = "t_procs";
    let pid: u64 = 3_300_000_001;
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    if attach_pid(&child, pid).is_err() {
        return TestResult::Fail("write cgroup.procs failed");
    }
    let body = read_attr(&child, "cgroup.procs").unwrap_or_default();
    if !body.contains(&pid.to_string()) {
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("member pid not listed after write");
    }
    // Exit clears membership.
    task_exited(pid);
    let after = read_attr(&child, "cgroup.procs").unwrap_or_default();
    let _ = poll_once(root.rmdir(name));
    if after.contains(&pid.to_string()) {
        return TestResult::Fail("member still listed after task_exited");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_procs_roundtrip);

/// `cgroup_procs_write_start`: a kernel task bound to a CPU does not move
/// (-EINVAL), by either file.
fn smoke_cgroup_refuses_a_bound_kernel_task() -> TestResult {
    // A kernel-test boot has no resolver, and every number then counts as that
    // of a process.
    without_other_processes(refuses_a_bound_kernel_task)
}

fn refuses_a_bound_kernel_task() -> TestResult {
    let root = root_dir();
    let name = "t_bound";
    let Some(Ok(child)) = poll_once(root.mkdir(name)) else {
        return TestResult::Fail("mkdir failed");
    };
    // A process that an earlier test left behind can have the number of the
    // new task, and the write is then about that process.
    let task = (0..64)
        .map(|_| {
            narf_scheduler::spawn_with_spec(
                core::future::pending::<()>(),
                narf_scheduler::TaskSpec::boot_cpu(),
            )
        })
        .find(|task| !crate::cgroupfs::names_a_process(task.raw()));
    let Some(task) = task else {
        narf_scheduler::__reset_queues_for_test();
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("64 new kernel tasks all had the number of a process");
    };
    let id = task.raw().to_string();
    let refused = ["cgroup.procs", "cgroup.threads"].map(|file| {
        child.lookup(file).is_some_and(|f| {
            matches!(
                poll_once(f.write(0, id.as_bytes())),
                Some(Err(FsError::InvalidData))
            )
        })
    });
    narf_scheduler::__reset_queues_for_test();
    let _ = poll_once(root.rmdir(name));
    if refused != [true, true] {
        return TestResult::Fail("a bound kernel task was let into a cgroup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_refuses_a_bound_kernel_task
);

/// `cgroup_procs_write_start`: a number that no process has is `ESRCH`, also in the
/// first pid namespace, and leaves nobody in the cgroup; what no pid can be is
/// `EINVAL`. The files that take 0 or 1 are `ERANGE` for another number.
fn smoke_cgroup_write_of_a_pid_that_nobody_has() -> TestResult {
    without_other_processes(write_of_a_pid_that_nobody_has)
}

fn write_of_a_pid_that_nobody_has() -> TestResult {
    let root = root_dir();
    let name = "t_nobody";
    let Some(Ok(child)) = poll_once(root.mkdir(name)) else {
        return TestResult::Fail("mkdir failed");
    };
    let write = |file: &str, text: &str| {
        let file = child.lookup(file)?;
        poll_once(file.write(0, text.as_bytes()))?.err()
    };
    let nobody = (2_000_000_000u64..2_000_001_000)
        .find(|&pid| !crate::cgroupfs::names_a_process(pid))
        .map(|pid| pid.to_string());
    let result = (|| {
        let nobody = nobody.ok_or("a thousand pids are all taken")?;
        for file in ["cgroup.procs", "cgroup.threads"] {
            if write(file, &nobody) != Some(FsError::NoSuchProcess) {
                return Err("a pid that nobody has was not ESRCH");
            }
            for text in ["-1", " ", "one", "2147483648", "0x"] {
                if write(file, text) != Some(FsError::InvalidData) {
                    return Err("what is no pid was not EINVAL");
                }
            }
        }
        if read_attr(&child, "cgroup.events").is_none_or(|text| !text.contains("populated 0")) {
            return Err("a pid that nobody has is in the cgroup");
        }
        for file in ["cgroup.freeze", "cgroup.kill", "cgroup.max.depth"] {
            if write(file, "-1") != Some(FsError::OutOfRange)
                || write(file, "x") != Some(FsError::InvalidData)
            {
                return Err("a number out of range was not ERANGE");
            }
        }
        Ok(())
    })();
    let _ = poll_once(root.rmdir(name));
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_write_of_a_pid_that_nobody_has
);

// ── 4. cgroup.events populated tracking ─────────────────────────────

fn smoke_cgroup_events_populated() -> TestResult {
    let root = root_dir();
    let name = "t_events";
    let pid: u64 = 3_300_000_002;
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let empty = read_attr(&child, "cgroup.events").unwrap_or_default();
    if !empty.contains("populated 0") {
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("fresh cgroup not populated 0");
    }
    let _ = attach_pid(&child, pid);
    let full = read_attr(&child, "cgroup.events").unwrap_or_default();
    if !full.contains("populated 1") {
        task_exited(pid);
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("populated did not flip to 1");
    }
    task_exited(pid);
    let cleared = read_attr(&child, "cgroup.events").unwrap_or_default();
    let _ = poll_once(root.rmdir(name));
    if !cleared.contains("populated 0") {
        return TestResult::Fail("populated did not fall back to 0");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_events_populated);

// ── 4b. cgroup.events POLLPRI edge notification ─────────────────────

fn smoke_cgroup_events_pollpri_edge() -> TestResult {
    use crate::{FileOps, POLL_IN, POLL_PRI};

    let root = root_dir();
    let name = "t_events_pri";
    let pid: u64 = 3_300_000_009;
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };

    // A single, persistent open of cgroup.events — the fd whose edge
    // state we track across transitions (re-looking-up would mint a
    // fresh fd already level with the live generation).
    let ev: TcbArc<dyn FileOps> = match child.lookup("cgroup.events") {
        Some(f) => f,
        None => {
            let _ = poll_once(root.rmdir(name));
            return TestResult::Fail("cgroup.events absent on child");
        }
    };

    let fail = |msg: &'static str, pid: u64, name: &str| -> TestResult {
        task_exited(pid);
        let _ = poll_once(root_dir().rmdir(name));
        TestResult::Fail(msg)
    };

    // Freshly opened, level with live state: readable, no pending edge.
    if ev.poll_readiness() & POLL_PRI != 0 {
        return fail("spurious POLLPRI on fresh events fd", pid, name);
    }
    if ev.poll_readiness() & POLL_IN == 0 {
        return fail("events fd not reported readable", pid, name);
    }

    // populated 0 → 1 is an edge: POLLPRI must latch on the held fd.
    let _ = attach_pid(&child, pid);
    if ev.poll_readiness() & POLL_PRI == 0 {
        return fail("POLLPRI not set after populated transition", pid, name);
    }

    // Reading consumes the edge: POLLPRI clears, POLLIN stays.
    let mut buf = [0u8; 64];
    let _ = poll_once(ev.read(0, &mut buf));
    if ev.poll_readiness() & POLL_PRI != 0 {
        return fail("POLLPRI not cleared after read", pid, name);
    }

    // populated 1 → 0 is a fresh edge on the same fd.
    wait_for_notify_interval();
    task_exited(pid);
    if ev.poll_readiness() & POLL_PRI == 0 {
        return fail("POLLPRI not re-armed after empty transition", pid, name);
    }

    let _ = poll_once(root.rmdir(name));
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_events_pollpri_edge);

// ── 5. rmdir rules ──────────────────────────────────────────────────

fn smoke_cgroup_rmdir_rules() -> TestResult {
    let root = root_dir();
    let name = "t_rmdir";
    let pid: u64 = 3_300_000_003;
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // Populated → Busy.
    let _ = attach_pid(&child, pid);
    if poll_once(root.rmdir(name)).map(|r| r.is_err()) != Some(true) {
        task_exited(pid);
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("rmdir of populated cgroup did not fail");
    }
    // Non-empty (has subchild) → Busy.
    task_exited(pid);
    let _ = poll_once(child.mkdir("inner"));
    if poll_once(root.rmdir(name)).map(|r| r.is_err()) != Some(true) {
        return TestResult::Fail("rmdir of non-empty cgroup did not fail");
    }
    let _ = poll_once(child.rmdir("inner"));
    // Now empty → ok.
    if poll_once(root.rmdir(name)).map(|r| r.is_ok()) != Some(true) {
        return TestResult::Fail("rmdir of empty cgroup failed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_rmdir_rules);

// ── 6. fork_inherit ─────────────────────────────────────────────────

fn smoke_cgroup_fork_inherit() -> TestResult {
    let root = root_dir();
    let name = "t_fork";
    let parent: u64 = 3_300_000_010;
    let child_pid: u64 = 3_300_000_011;
    let cg = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // Put the parent into the child cgroup, then fork.
    let _ = attach_pid(&cg, parent);
    fork_inherit(parent, child_pid);
    let body = read_attr(&cg, "cgroup.procs").unwrap_or_default();
    let ok = body.contains(&parent.to_string()) && body.contains(&child_pid.to_string());
    task_exited(parent);
    task_exited(child_pid);
    let _ = poll_once(root.rmdir(name));
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("forked child did not inherit parent cgroup")
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_fork_inherit);

// ── 7. subtree_control rejects unavailable controllers ──────────────

fn smoke_cgroup_subtree_control() -> TestResult {
    let root = root_dir();
    let name = "t_subtree";
    let cg = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    // No controllers available → "+memory" must be rejected.
    let plus = write_attr(&cg, "cgroup.subtree_control", b"+memory");
    // Disable writes are accepted no-ops.
    let minus = write_attr(&cg, "cgroup.subtree_control", b"-memory");
    let _ = poll_once(root.rmdir(name));
    match (plus, minus) {
        (Err(()), Ok(())) => TestResult::Pass,
        (Ok(()), _) => TestResult::Fail("enabling unavailable controller was accepted"),
        _ => TestResult::Fail("disabling controller was rejected"),
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_subtree_control);

// ── 8. /proc/[pid]/cgroup v2 format ─────────────────────────────────

fn smoke_cgroup_proc_pid_format() -> TestResult {
    use crate::cgroupfs::proc_pid_cgroup;

    // An unplaced pid is implicitly in the root cgroup: "0::/\n".
    let unplaced: u64 = 3_300_000_020;
    if proc_pid_cgroup(unplaced, unplaced) != b"0::/\n" {
        return TestResult::Fail("unplaced pid not rendered as 0::/");
    }
    // A placed pid renders its absolute cgroup path after "0::".
    let root = root_dir();
    let name = "t_pfmt";
    let pid: u64 = 3_300_000_021;
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let _ = attach_pid(&child, pid);
    let line = proc_pid_cgroup(pid, pid);
    task_exited(pid);
    let _ = poll_once(root.rmdir(name));
    if line == b"0::/t_pfmt\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("placed pid not rendered as 0::/t_pfmt")
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_proc_pid_format);

// clone3(CLONE_INTO_CGROUP) attaches a child to a NESTED cgroup path (systemd
// spawns every service into /<slice>/<unit>) via attach_by_path;
// /proc/<pid>/cgroup then reports that exact path — which is how PID 1 matches a
// service's sd_notify(READY=1) datagram back to its unit. A path naming a
// non-existent cgroup must be rejected so the caller falls back to inheritance.
fn smoke_cgroup_attach_by_path_nested_roundtrip() -> TestResult {
    use crate::cgroupfs::{attach_by_path, proc_pid_cgroup};
    let root = root_dir();
    let slice = match poll_once(root.mkdir("t_cia_slice")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_cia_slice failed"),
    };
    let _svc = match poll_once(slice.mkdir("t_cia_svc")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_cia_svc failed"),
    };

    let pid: u64 = 3_300_000_050;
    let placed = attach_by_path("/t_cia_slice/t_cia_svc", pid).is_ok();
    let line = proc_pid_cgroup(pid, pid);
    // A path naming a cgroup that does not exist must NOT place the pid.
    let bogus_rejected = attach_by_path("/t_cia_slice/nope", 3_300_000_051).is_err();

    task_exited(pid);
    let _ = poll_once(slice.rmdir("t_cia_svc"));
    let _ = poll_once(root.rmdir("t_cia_slice"));

    if placed && line == b"0::/t_cia_slice/t_cia_svc\n" && bogus_rejected {
        TestResult::Pass
    } else {
        TestResult::Fail("nested attach_by_path + /proc/<pid>/cgroup roundtrip mismatch")
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_attach_by_path_nested_roundtrip
);

// /proc/<pid>/cgroup renders relative to the READER's cgroup namespace, not the
// target's (Linux). A process in a cgroup namespace (systemd services with
// ProtectControlGroups= unshare CLONE_NEWCGROUP) reads its OWN cgroup as "/",
// but a reader OUTSIDE that namespace (PID 1) must see the ABSOLUTE path — that
// is what lets PID 1 attribute a service's sd_notify(READY=1) to its unit
// (manager_get_unit_by_pidref_cgroup reads /proc/<service>/cgroup). Keying the
// relativization on the TARGET's namespace made a namespaced service read back
// as 0::/ to PID 1, so every ProtectControlGroups= Type=notify service timed out.
fn smoke_cgroup_proc_pid_relative_to_reader_ns() -> TestResult {
    use crate::cgroupfs::{attach_by_path, proc_pid_cgroup, unshare_cgroup_ns};
    let root = root_dir();
    let slice = match poll_once(root.mkdir("t_rns_slice")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_rns_slice failed"),
    };
    let _svc = match poll_once(slice.mkdir("t_rns_svc")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_rns_svc failed"),
    };

    let target: u64 = 3_300_000_060;
    let reader_outside: u64 = 3_300_000_061; // in NO cgroup namespace (e.g. PID 1)
    if attach_by_path("/t_rns_slice/t_rns_svc", target).is_err() {
        return TestResult::Fail("attach target failed");
    }
    // Target enters a cgroup namespace rooted at its current cgroup.
    unshare_cgroup_ns(target);

    // A reader OUTSIDE any cgroup ns must see the ABSOLUTE path.
    let outside = proc_pid_cgroup(target, reader_outside);
    // The target reading its OWN cgroup sees the ns-relative root "/".
    let selfview = proc_pid_cgroup(target, target);

    task_exited(target);
    let _ = poll_once(slice.rmdir("t_rns_svc"));
    let _ = poll_once(root.rmdir("t_rns_slice"));

    if outside == b"0::/t_rns_slice/t_rns_svc\n" && selfview == b"0::/\n" {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "proc_pid_cgroup must render relative to the READER's cgroup ns (absolute for an outside reader)",
        )
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_proc_pid_relative_to_reader_ns
);

// ── 9. Base cpu.stat is a core file ─────────────────────────────────

fn smoke_cgroup_base_cpu_stat() -> TestResult {
    let root = root_dir();
    // Root: no cpu controller state ever, yet cpu.stat must read.
    let body = read_attr(&root, "cpu.stat").unwrap_or_default();
    if !body.contains("usage_usec") || !body.contains("system_usec") {
        return TestResult::Fail("root cpu.stat missing/malformed");
    }
    // A fresh child without the cpu controller also has it.
    let name = "t_cpustat";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let cbody = read_attr(&child, "cpu.stat").unwrap_or_default();
    // A directory may not shadow an interface file.
    let shadow = poll_once(child.mkdir("cpu.stat"));
    let _ = poll_once(root.rmdir(name));
    if !cbody.contains("usage_usec") {
        return TestResult::Fail("child cpu.stat missing without cpu controller");
    }
    if shadow.map(|r| r.is_err()) != Some(true) {
        return TestResult::Fail("mkdir cpu.stat was allowed to shadow the file");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_base_cpu_stat);

// ── 10. cgroup.pressure round-trip ──────────────────────────────────

#[cfg(feature = "cgroup-psi")]
fn smoke_cgroup_pressure_toggle() -> TestResult {
    if !narf_scheduler::psi::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    let root = root_dir();
    let name = "t_press";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let initial = read_attr(&child, "cgroup.pressure").unwrap_or_default();
    let off = write_attr(&child, "cgroup.pressure", b"0");
    let after_off = read_attr(&child, "cgroup.pressure").unwrap_or_default();
    let on = write_attr(&child, "cgroup.pressure", b"1");
    let after_on = read_attr(&child, "cgroup.pressure").unwrap_or_default();
    let bogus = write_attr(&child, "cgroup.pressure", b"2");
    let _ = poll_once(root.rmdir(name));
    if initial.trim() != "1" {
        return TestResult::Fail("cgroup.pressure default is not 1");
    }
    if off.is_err() || after_off.trim() != "0" || on.is_err() || after_on.trim() != "1" {
        return TestResult::Fail("cgroup.pressure toggle did not round-trip");
    }
    if bogus.is_ok() {
        return TestResult::Fail("cgroup.pressure accepted a non-0/1 write");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-psi")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_pressure_toggle);

#[cfg(not(feature = "cgroup-psi"))]
fn smoke_cgroup_pressure_absent_without_psi() -> TestResult {
    let root = root_dir();
    let name = "t_no_psi";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let absent = child.lookup("cgroup.pressure").is_none()
        && child.lookup("cpu.pressure").is_none()
        && child.lookup("memory.pressure").is_none()
        && child.lookup("io.pressure").is_none();
    let _ = poll_once(root.rmdir(name));
    if absent {
        TestResult::Pass
    } else {
        TestResult::Fail("pressure ABI leaked without cgroup-psi")
    }
}
#[cfg(not(feature = "cgroup-psi"))]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_pressure_absent_without_psi
);

// ── 11. Effective frozen state in cgroup.events ─────────────────────

fn smoke_cgroup_freeze_effective() -> TestResult {
    let root = root_dir();
    let name = "t_frz";
    let outer = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let inner = match poll_once(outer.mkdir("inner")) {
        Some(Ok(c)) => c,
        _ => {
            let _ = poll_once(root.rmdir(name));
            return TestResult::Fail("inner mkdir failed");
        }
    };
    let cleanup = |outer: &TcbArc<dyn DirOps>| {
        let _ = write_attr(outer, "cgroup.freeze", b"0");
        let _ = poll_once(outer.rmdir("inner"));
        let _ = poll_once(root_dir().rmdir(name));
    };
    // Freeze the parent: the child's events must report frozen 1
    // (effective state), while its own cgroup.freeze stays 0.
    if write_attr(&outer, "cgroup.freeze", b"1").is_err() {
        cleanup(&outer);
        return TestResult::Fail("freeze write failed");
    }
    let inner_ev = read_attr(&inner, "cgroup.events").unwrap_or_default();
    let inner_freeze = read_attr(&inner, "cgroup.freeze").unwrap_or_default();
    if !inner_ev.contains("frozen 1") || inner_freeze.trim() != "0" {
        cleanup(&outer);
        return TestResult::Fail("child did not inherit effective frozen state");
    }
    // Thaw: effective state falls back to 0.
    let _ = write_attr(&outer, "cgroup.freeze", b"0");
    let thawed = read_attr(&inner, "cgroup.events").unwrap_or_default();
    cleanup(&outer);
    if thawed.contains("frozen 1") {
        return TestResult::Fail("child stayed frozen after parent thaw");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_freeze_effective);

// ── 12. systemd manager startup shape ───────────────────────────────
//
// The exact sequence systemd's manager performs against a cgroup2
// mount: enable controllers on the root's subtree_control (multi-token
// write), mkdir a slice, verify the slice inherited the controllers
// and their interface files, then exercise both halves of the
// no-internal-process constraint before placing a process in a leaf.
#[cfg(all(feature = "cgroup-memory", feature = "cgroup-pids"))]
fn smoke_cgroup_systemd_sequence() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));

    let root = root_dir();
    let pid: u64 = 3_300_000_030;
    let slice = "t_sysd.slice";
    let leaf = "t_leaf.scope";

    let cleanup = || {
        task_exited(pid);
        let root = root_dir();
        if let Some(s) = root.lookup_dir(slice) {
            let _ = poll_once(s.rmdir(leaf));
        }
        let _ = poll_once(root.rmdir(slice));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-memory -pids");
    };

    // Multi-token enable on the root, systemd-style.
    if write_attr(&root, "cgroup.subtree_control", b"+memory +pids").is_err() {
        return TestResult::Fail("root +memory +pids rejected");
    }
    let sc = read_attr(&root, "cgroup.subtree_control").unwrap_or_default();
    if !sc.contains("memory") || !sc.contains("pids") {
        cleanup();
        return TestResult::Fail("root subtree_control readback missing controllers");
    }
    let cg = match poll_once(root.mkdir(slice)) {
        Some(Ok(c)) => c,
        _ => {
            cleanup();
            return TestResult::Fail("mkdir slice failed");
        }
    };
    // The slice's available controllers = the root's enabled set, and
    // the controller interface files must be materialized.
    let ctrls = read_attr(&cg, "cgroup.controllers").unwrap_or_default();
    if !ctrls.contains("memory") || !ctrls.contains("pids") {
        cleanup();
        return TestResult::Fail("slice cgroup.controllers missing inherited controllers");
    }
    if cg.lookup("memory.current").is_none()
        || cg.lookup("memory.max").is_none()
        || cg.lookup("pids.current").is_none()
        || cg.lookup("pids.max").is_none()
    {
        cleanup();
        return TestResult::Fail("slice missing controller interface files");
    }
    // Internal process present → enabling distribution must fail...
    if attach_pid(&cg, pid).is_err() {
        cleanup();
        return TestResult::Fail("attach to fresh slice failed");
    }
    if write_attr(&cg, "cgroup.subtree_control", b"+memory").is_ok() {
        cleanup();
        return TestResult::Fail("subtree_control accepted with internal process");
    }
    // ...until the process moves away (back to the root, root-exempt).
    if attach_pid(&root, pid).is_err() {
        cleanup();
        return TestResult::Fail("move back to root failed");
    }
    if write_attr(&cg, "cgroup.subtree_control", b"+memory").is_err() {
        cleanup();
        return TestResult::Fail("subtree_control rejected on empty slice");
    }
    // Now the slice distributes: direct placement is refused, a leaf
    // child works and inherits the memory files.
    let leaf_dir = match poll_once(cg.mkdir(leaf)) {
        Some(Ok(c)) => c,
        _ => {
            cleanup();
            return TestResult::Fail("mkdir leaf failed");
        }
    };
    if attach_pid(&cg, pid).is_ok() {
        cleanup();
        return TestResult::Fail("attach into distributing slice was allowed");
    }
    if leaf_dir.lookup("memory.current").is_none() {
        cleanup();
        return TestResult::Fail("leaf missing inherited memory files");
    }
    if attach_pid(&leaf_dir, pid).is_err() {
        cleanup();
        return TestResult::Fail("attach into leaf failed");
    }
    let ev = read_attr(&cg, "cgroup.events").unwrap_or_default();
    cleanup();
    if !ev.contains("populated 1") {
        return TestResult::Fail("slice events not populated with leaf member");
    }
    TestResult::Pass
}
#[cfg(all(feature = "cgroup-memory", feature = "cgroup-pids"))]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_systemd_sequence);

// ── Controller smokes ───────────────────────────────────────────────
//
// A controller's interface files appear on a cgroup only when its name
// is in the *parent's* subtree_control. To exercise a controller we
// enable it on the root, operate on a root child (which then carries
// the files), and always disable it again so the shared root is left
// pristine for other tests.
#[cfg(any(
    feature = "cgroup-pids",
    feature = "cgroup-misc",
    feature = "cgroup-memory",
    feature = "cgroup-io",
    feature = "cgroup-cpu",
    feature = "cgroup-cpuset"
))]
fn with_root_controller(
    ctrl: &str,
    child: &str,
    f: impl FnOnce(&TcbArc<dyn DirOps>) -> TestResult,
) -> TestResult {
    let root = root_dir();
    let mut plus = String::from("+");
    plus.push_str(ctrl);
    if write_attr(&root, "cgroup.subtree_control", plus.as_bytes()).is_err() {
        return TestResult::Fail("could not enable controller on root");
    }
    let disable = |root: &TcbArc<dyn DirOps>| {
        let mut minus = String::from("-");
        minus.push_str(ctrl);
        let _ = write_attr(root, "cgroup.subtree_control", minus.as_bytes());
    };
    let cg = match poll_once(root.mkdir(child)) {
        Some(Ok(c)) => c,
        _ => {
            disable(&root);
            return TestResult::Fail("mkdir failed");
        }
    };
    let result = f(&cg);
    let _ = poll_once(root.rmdir(child));
    disable(&root);
    result
}

#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    with_root_controller("pids", "t_pids", |cg| {
        if cg.lookup("pids.max").is_none() {
            return TestResult::Fail("pids.max absent after enabling pids");
        }
        if write_attr(cg, "pids.max", b"1").is_err() {
            return TestResult::Fail("set pids.max failed");
        }
        let a: u64 = 4_100_000_001;
        let b: u64 = 4_100_000_002;
        // "Organisational operations are not blocked by cgroup policies": both
        // moves succeed. A fork is refused from the limit on.
        let within = attach_pid(cg, a);
        let full = crate::cgroupfs::can_fork(a, a).is_none();
        let beyond = attach_pid(cg, b);
        let cur = read_attr(cg, "pids.current").unwrap_or_default();
        task_exited(a);
        task_exited(b);
        if within.is_err() || beyond.is_err() || cur.trim() != "2" {
            return TestResult::Fail("pids.max refused a move");
        }
        if !full {
            return TestResult::Fail("pids.max not enforced for a fork");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_pids);

/// A fork is counted at every level when it asks, so that those that ask next
/// see it; it joins without being counted again, and one that comes to nothing
/// gives its place back. A refusal takes nothing and is an event of the level
/// that refused and of those above.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids_fork_is_counted_before_it_joins() -> TestResult {
    use crate::cgroupfs::can_fork;

    const PID: u64 = 4_100_000_011;
    const CHILD: u64 = 4_100_000_012;
    const THREAD: u64 = 4_100_000_013;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    with_root_controller("pids", "t_pids_fork_count", |cg| {
        let result = (|| {
            write_attr(cg, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "enabling pids in the parent failed")?;
            let (a, b) = match (poll_once(cg.mkdir("a")), poll_once(cg.mkdir("b"))) {
                (Some(Ok(a)), Some(Ok(b))) => (a, b),
                _ => return Err("mkdir of the children failed"),
            };
            attach_pid(&a, PID).map_err(|()| "attaching the pid failed")?;
            write_attr(&a, "pids.max", b"3").map_err(|()| "setting pids.max failed")?;
            let shows = |dir: &TcbArc<dyn DirOps>, file: &str, want: &str| {
                read_attr(dir, file).unwrap_or_default().trim() == want
            };
            let count =
                |want: &str| shows(cg, "pids.current", want) && shows(&a, "pids.current", want);
            let (first, second) = (can_fork(PID, PID), can_fork(PID, PID));
            let (Some(mut first), Some(second)) = (first, second) else {
                return Err("a fork within pids.max was refused");
            };
            if can_fork(PID, PID).is_some() || !count("3") {
                return Err("forks under way are not counted");
            }
            if !shows(&a, "pids.events.local", "max 1")
                || !shows(&a, "pids.events", "max 1")
                || !shows(cg, "pids.events", "max 1")
                || !shows(cg, "pids.events.local", "max 0")
            {
                return Err("a refused fork is not the event of the right levels");
            }
            drop(second);
            if !count("2") {
                return Err("a fork that failed kept its place");
            }
            first.join_process(PID, PID, CHILD);
            drop(first);
            if !count("2") {
                return Err("a child was not counted once");
            }
            let mut third = can_fork(PID, PID).ok_or("the last place was refused")?;
            // Whoever forks is moved meanwhile: the child starts there.
            attach_pid(&b, PID).map_err(|()| "moving the pid failed")?;
            third.join_thread(PID, PID, THREAD);
            drop(third);
            if !shows(&a, "pids.current", "1") || !shows(&b, "pids.current", "2") {
                return Err("a child is not counted where it started");
            }
            crate::cgroupfs::thread_exited(THREAD);
            task_exited(CHILD);
            task_exited(PID);
            if !count("0") || !shows(&b, "pids.current", "0") {
                return Err("the exits did not take the counts back");
            }
            Ok(())
        })();
        crate::cgroupfs::thread_exited(THREAD);
        task_exited(CHILD);
        task_exited(PID);
        let _ = poll_once(cg.rmdir("a"));
        let _ = poll_once(cg.rmdir("b"));
        match result {
            Ok(()) => TestResult::Pass,
            Err(msg) => TestResult::Fail(msg),
        }
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_pids_fork_is_counted_before_it_joins
);

/// A controller that is turned on for cgroups with tasks takes the tasks over
/// (`cgroup_update_dfl_csses`), and one that is turned off leaves them to the
/// levels above, with the limits there.
#[cfg(all(feature = "cgroup-pids", feature = "cgroup-cpu"))]
fn smoke_cgroup_controllers_take_over_the_tasks() -> TestResult {
    use crate::cgroupfs::{fork_thread_inherit, thread_becomes_leader, thread_exited};

    const PID: u64 = 4_100_000_031;
    const THREAD: u64 = 4_100_000_032;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    let weight = |id: u64| narf_scheduler::cgroup_cpu_config_for_key(id).map(|cfg| cfg.weight);
    let limited =
        |id: u64| narf_scheduler::cgroup_cpu_config_for_key(id).is_some_and(|cfg| cfg.quota != 0);
    with_root_controller("pids", "t_take_over", |top| {
        let root = root_dir();
        let result = (|| {
            let err = |what: &'static str| move |()| what;
            write_attr(&root, "cgroup.subtree_control", b"+cpu")
                .map_err(err("enabling cpu in the root failed"))?;
            write_attr(top, "cpu.weight", b"200").map_err(err("setting cpu.weight failed"))?;
            write_attr(top, "cpu.max", b"50000 100000").map_err(err("setting cpu.max failed"))?;
            let Some(Ok(child)) = poll_once(top.mkdir("c")) else {
                return Err("mkdir of the child failed");
            };
            let Some(Ok(leaf)) = poll_once(child.mkdir("leaf")) else {
                return Err("mkdir of the leaf failed");
            };
            attach_pid(&leaf, PID).map_err(err("attaching the pid failed"))?;
            fork_thread_inherit(PID, PID, THREAD);
            for _ in 0..2 {
                write_attr(top, "cgroup.subtree_control", b"+pids +cpu")
                    .map_err(err("enabling the controllers failed"))?;
                let count = |dir: &TcbArc<dyn DirOps>| read_attr(dir, "pids.current");
                if count(&child).unwrap_or_default().trim() != "2"
                    || count(top).unwrap_or_default().trim() != "2"
                {
                    return Err("pids.current misses tasks that were there before");
                }
                write_attr(&child, "cpu.weight", b"50")
                    .map_err(err("setting the weight failed"))?;
                if [PID, THREAD].map(weight) != [Some(100); 2] {
                    return Err("a new cpu.weight does not reach tasks that were there before");
                }
                write_attr(top, "cgroup.subtree_control", b"-pids -cpu")
                    .map_err(err("disabling the controllers failed"))?;
                if [PID, THREAD].map(weight) != [Some(200); 2]
                    || ![PID, THREAD].into_iter().all(limited)
                {
                    return Err("the levels above lost tasks with the controller");
                }
                if count(top).unwrap_or_default().trim() != "2" {
                    return Err("pids.current of the level above changed");
                }
            }
            thread_becomes_leader(THREAD, PID);
            if weight(PID) != Some(200) || weight(THREAD).is_some() {
                return Err("an exec by a thread left its settings with the old id");
            }
            thread_exited(THREAD);
            task_exited(PID);
            if weight(PID).is_some() || weight(THREAD).is_some() {
                return Err("an exited task left its limits behind");
            }
            if read_attr(top, "pids.current").unwrap_or_default().trim() != "0" {
                return Err("the exits did not take the counts back");
            }
            Ok(())
        })();
        thread_exited(THREAD);
        task_exited(PID);
        if let Some(child) = top.lookup_dir("c") {
            let _ = poll_once(child.rmdir("leaf"));
        }
        let _ = poll_once(top.rmdir("c"));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-cpu");
        match result {
            Ok(()) => TestResult::Pass,
            Err(msg) => TestResult::Fail(msg),
        }
    })
}
#[cfg(all(feature = "cgroup-pids", feature = "cgroup-cpu"))]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_controllers_take_over_the_tasks
);

/// A task that was being forked while `cpu` was turned off for its cgroup has the
/// limits of the levels above, whichever of the two ends first.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_fork_meets_a_controller_that_goes() -> TestResult {
    use crate::cgroupfs::controller::{Controller, ControllerState};

    const PID: u64 = 4_100_371_103;
    let controller = crate::cgroupfs::cpu::CpuController;
    let limited =
        || narf_scheduler::cgroup_cpu_config_for_key(PID).is_some_and(|config| config.quota != 0);
    for level_goes_first in [true, false] {
        let top: TcbArc<dyn ControllerState> = controller.new_state(None);
        let level = controller.new_state(Some(top.clone()));
        let written = top.write("cpu.max", b"50000 100000").is_ok();
        // The fork saw both levels, and the one that goes does not know of it.
        level.on_attach(PID);
        top.on_attach(PID);
        if level_goes_first {
            drop(level);
            top.post_fork(PID);
        } else {
            top.post_fork(PID);
            drop(level);
        }
        let held = limited();
        top.on_detach(PID);
        if !written || !held {
            return TestResult::Fail("a forked task lost the limits of the levels above");
        }
        if limited() {
            return TestResult::Fail("a task that went left its limit behind");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_cpu_fork_meets_a_controller_that_goes
);

/// A task that is moved has the limits of the cgroup that it leaves until it has
/// those of the next one, and one that exits has none.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_move_keeps_a_limit() -> TestResult {
    use crate::cgroupfs::with_chain_states;

    const PID: u64 = 4_100_371_105;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    let limited =
        || narf_scheduler::cgroup_cpu_config_for_key(PID).is_some_and(|config| config.quota != 0);
    with_root_controller("cpu", "t_cpu_move", |cg| {
        let ready = write_attr(cg, "cpu.max", b"50000 100000").is_ok()
            && attach_pid(cg, PID).is_ok()
            && limited();
        // The first half of a move, and the way back.
        with_chain_states(PID, "cpu", |state| state.on_detach(PID));
        let held = limited();
        with_chain_states(PID, "cpu", |state| state.on_attach(PID));
        task_exited(PID);
        if !ready {
            return TestResult::Fail("the cgroup with a limit could not be set up");
        }
        if !held {
            return TestResult::Fail("a task that is being moved has no limit");
        }
        if limited() {
            return TestResult::Fail("an exited task left its limit behind");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu_move_keeps_a_limit);

/// A task that is moved while its fork ends has the settings of the cgroup that
/// it is in, whichever of the two looks last, and none of the one it left.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_fork_meets_a_move() -> TestResult {
    use crate::cgroupfs::controller::{Controller, ControllerState};

    const PID: u64 = 4_100_371_104;
    let controller = crate::cgroupfs::cpu::CpuController;
    let weight = || narf_scheduler::cgroup_cpu_config_for_key(PID).map(|config| config.weight);
    for fork_looks_first in [true, false] {
        let top: TcbArc<dyn ControllerState> = controller.new_state(None);
        let from = controller.new_state(Some(top.clone()));
        let to = controller.new_state(Some(top.clone()));
        let set =
            from.write("cpu.weight", b"200").is_ok() && to.write("cpu.weight", b"300").is_ok();
        if fork_looks_first {
            from.post_fork(PID);
            to.on_attach(PID);
        } else {
            to.on_attach(PID);
            from.post_fork(PID);
            from.on_detach(PID);
        }
        to.post_fork(PID);
        let arrived = weight();
        let written = from.write("cpu.weight", b"400").is_ok();
        let kept = weight();
        to.on_detach(PID);
        if !set || !written || arrived != Some(300) {
            return TestResult::Fail("a moved task does not have the weight of its cgroup");
        }
        if kept != Some(300) {
            return TestResult::Fail("the cgroup that a task left still reaches it");
        }
        if weight().is_some() {
            return TestResult::Fail("a task that went left its weight behind");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu_fork_meets_a_move);

/// `cgroup.kill` reaches a child that is not in the cgroup yet: the fork sees
/// the write, at this level or above, until it has ended.
fn smoke_cgroup_kill_is_seen_by_a_fork() -> TestResult {
    const PID: u64 = 4_100_000_021;
    const CHILD: u64 = 4_100_000_022;
    let root = root_dir();
    let (Some(Ok(top)), Some(Ok(other))) = (
        poll_once(root.mkdir("t_kill_fork")),
        poll_once(root.mkdir("t_kill_other")),
    ) else {
        return TestResult::Fail("mkdir failed");
    };
    let result = (|| {
        let Some(Ok(leaf)) = poll_once(top.mkdir("leaf")) else {
            return Err("mkdir of the leaf failed");
        };
        attach_pid(&leaf, PID).map_err(|()| "attaching the pid failed")?;
        let begin = || crate::cgroupfs::can_fork(PID, PID).ok_or("a fork was refused");
        let kill = |dir: &TcbArc<dyn DirOps>| {
            write_attr(dir, "cgroup.kill", b"1").map_err(|()| "writing cgroup.kill failed")
        };
        kill(&top)?;
        let mut fork = begin()?;
        fork.join_process(PID, PID, CHILD);
        if fork.is_killed() {
            return Err("a kill from before a fork killed the child");
        }
        kill(&other)?;
        if fork.is_killed() {
            return Err("the kill of another cgroup killed the child");
        }
        kill(&top)?;
        if !fork.is_killed() {
            return Err("a child survived the kill of a cgroup above");
        }
        task_exited(CHILD);
        // Killed first, then moved away and forked on.
        let mut fork = begin()?;
        kill(&leaf)?;
        attach_pid(&other, PID).map_err(|()| "moving the pid failed")?;
        fork.join_process(PID, PID, CHILD);
        if !fork.is_killed() {
            return Err("a move made a fork forget the kill");
        }
        Ok(())
    })();
    task_exited(CHILD);
    task_exited(PID);
    let _ = poll_once(top.rmdir("leaf"));
    let _ = poll_once(root.rmdir("t_kill_fork"));
    let _ = poll_once(root.rmdir("t_kill_other"));
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_kill_is_seen_by_a_fork);

#[cfg(feature = "cgroup-misc")]
fn smoke_cgroup_misc() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::misc::MiscController));
    crate::cgroupfs::misc::register_misc_resource("testres", 100);
    with_root_controller("misc", "t_misc", |cg| {
        if cg.lookup("misc.max").is_none() {
            return TestResult::Fail("misc.max absent after enabling misc");
        }
        let w1 = write_attr(cg, "misc.max", b"testres 50"); // known key
        let body = read_attr(cg, "misc.max").unwrap_or_default();
        let w2 = write_attr(cg, "misc.max", b"bogus 10"); // unknown key → EINVAL
        match (w1, w2) {
            (Ok(()), Err(())) if body.contains("testres 50") => TestResult::Pass,
            (Ok(()), Ok(())) => TestResult::Fail("misc.max accepted unknown key"),
            _ => TestResult::Fail("unexpected misc.max behavior"),
        }
    })
}
#[cfg(feature = "cgroup-misc")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_misc);

#[cfg(feature = "cgroup-psi")]
fn smoke_cgroup_psi() -> TestResult {
    if !narf_scheduler::psi::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    let root = root_dir();
    let cg = match poll_once(root.mkdir("t_psi")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let has = cg.lookup("cpu.pressure").is_some()
        && cg.lookup("memory.pressure").is_some()
        && cg.lookup("io.pressure").is_some();
    let body = read_attr(&cg, "cpu.pressure").unwrap_or_default();
    // PSI pressure files exist at the root too (Linux mirrors
    // /proc/pressure there).
    let root_has = root.lookup("cpu.pressure").is_some()
        && root.lookup("memory.pressure").is_some()
        && root.lookup("io.pressure").is_some();
    let _ = poll_once(root.rmdir("t_psi"));
    if has && body.contains("some avg10=") && root_has {
        TestResult::Pass
    } else {
        TestResult::Fail("psi pressure files missing or malformed")
    }
}
#[cfg(feature = "cgroup-psi")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_psi);

#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_mem", |cg| {
        if cg.lookup("memory.max").is_none() || cg.lookup("memory.current").is_none() {
            return TestResult::Fail("memory.* files absent after enabling memory");
        }
        if write_attr(cg, "memory.max", b"4096").is_err() {
            return TestResult::Fail("set memory.max failed");
        }
        let max = read_attr(cg, "memory.max").unwrap_or_default();
        let cur = read_attr(cg, "memory.current").unwrap_or_default();
        // "max" round-trips; current is 0 with no charging in the test.
        if max.trim() != "4096" || cur.trim() != "0" {
            return TestResult::Fail("memory.max/current unexpected");
        }
        // memory.oom.group round-trips (systemd's OOMPolicy path).
        if write_attr(cg, "memory.oom.group", b"1").is_err()
            || read_attr(cg, "memory.oom.group").unwrap_or_default().trim() != "1"
        {
            return TestResult::Fail("memory.oom.group did not round-trip");
        }
        // memory.reclaim fails when it cannot free as much, and rejects junk.
        if write_attr(cg, "memory.reclaim", b"0").is_err() {
            return TestResult::Fail("memory.reclaim rejected a valid write");
        }
        for text in [&b"1M"[..], b"lots", b"0 swappiness=201", b"0 now"] {
            if write_attr(cg, "memory.reclaim", text).is_ok() {
                return TestResult::Fail("memory.reclaim accepted what it must refuse");
            }
        }
        // `WouldBlock` would have a blocking write wait and try for ever.
        let error = cg
            .lookup("memory.reclaim")
            .and_then(|file| poll_once(file.write(0, b"1M")));
        if error != Some(Err(FsError::TryAgain)) {
            return TestResult::Fail("memory.reclaim must fail with EAGAIN");
        }
        for name in ["memory.min", "memory.low"] {
            if write_attr(cg, name, b"2K").is_err()
                || read_attr(cg, name).as_deref() != Some("2048\n")
                || write_attr(cg, name, b"max").is_err()
                || read_attr(cg, name).as_deref() != Some("max\n")
            {
                return TestResult::Fail("memory.min and memory.low take a size or max");
            }
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_memory);

/// `effective_protection`: siblings that use more protection than the cgroup above them has
/// get a part of it each. What they leave goes to nobody, or to all with
/// `memory_recursiveprot`. In a pass for the one above, only their own settings count.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_protection_is_shared_by_siblings() -> TestResult {
    use crate::cgroupfs::{memory, root_flags, with_chain_states};
    const PAGE: u64 = 4096;
    const PIDS: [u64; 2] = [4_200_000_031, 4_200_000_032];
    const NAMES: [&str; 2] = ["one", "other"];
    const PAGES: [u64; 2] = [16, 48];
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_protection", |above| {
        if write_attr(above, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on the cgroup above failed");
        }
        let flags = root_flags::__set_flags_for_test(0);
        let mut ids = [0; 2];
        let mut groups = alloc::vec::Vec::new();
        let outcome = (|| {
            for (at, name) in NAMES.iter().enumerate() {
                let Some(Ok(group)) = poll_once(above.mkdir(name)) else {
                    return Err("mkdir failed");
                };
                attach_pid(&group, PIDS[at]).map_err(|_| "attach failed")?;
                groups.push(group);
                ids[at] = memory::charge_page_for_test(PIDS[at], PAGES[at] * PAGE)
                    .map_err(|_| "a charge without a limit was refused")?;
            }
            let mut chain = alloc::vec::Vec::new();
            with_chain_states(PIDS[0], "memory", |state| chain.push(state.clone()));
            let top = chain
                .get(1)
                .and_then(|state| state.as_any().downcast_ref::<memory::MemoryState>())
                .map_or(0, memory::MemoryState::memcg_id);
            if ids.contains(&0) || top == 0 {
                return Err("a cgroup has no id");
            }
            let set = |group: &TcbArc<dyn DirOps>, name: &str, pages: u64| {
                write_attr(group, name, alloc::format!("{}", pages * PAGE).as_bytes())
                    .map_err(|_| "a protection was refused")
            };
            let has = |root| ids.map(|id| memory::protection_for_test(root, id));
            set(above, "memory.low", 16)?;
            set(&groups[0], "memory.low", 16)?;
            set(&groups[1], "memory.low", 16)?;
            if has(0) != [Some([0, 8]), Some([0, 8])] {
                return Err("two that claim too much do not get half each");
            }
            if has(top) != [Some([0, 16]), Some([0, 16])] {
                return Err("reclaim for the cgroup above shares its own protection out");
            }
            set(&groups[1], "memory.low", 0)?;
            set(&groups[0], "memory.min", 16)?;
            if has(0) != [Some([0, 16]), Some([0, 0])] {
                return Err("one has not what the other left, or what nobody gave it");
            }
            set(&groups[0], "memory.low", 4)?;
            if has(0) != [Some([0, 4]), Some([0, 0])] {
                return Err("a cgroup has more than it claims");
            }
            root_flags::__set_flags_for_test(root_flags::MEMORY_RECURSIVE_PROT);
            // 12 of 16 pages are left, for 12 and 48 that nobody claims.
            if has(0) != [Some([0, 4 + 2]), Some([0, 9])] {
                return Err("memory_recursiveprot does not hand out what is left");
            }
            Ok(())
        })();
        root_flags::__set_flags_for_test(flags);
        for (at, name) in NAMES.iter().enumerate() {
            memory::uncharge_page_for_test(ids[at], PAGES[at] * PAGE);
            task_exited(PIDS[at]);
            let _ = poll_once(above.rmdir(name));
        }
        let _ = write_attr(above, "cgroup.subtree_control", b"-memory");
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_protection_is_shared_by_siblings
);

// Regression: every `memory.*` limit file systemd 257 reads back during
// `cgroup_context_dump` must return its string content with NO read error.
// `read_attr` returns `None` if any `FileOps::read` yields an `Err` — the
// exact path `sys_read` drives — so a non-`None`, correctly-valued result
// proves the cgroupfs read surface is clean. (The "Owner died"/EOWNERDEAD
// lines seen from real systemd come from systemd's own internal
// `-EOWNERDEAD` sentinel when a unit has no cgroup_path under `--test`; NO
// NARF syscall on these files is involved. This test pins the NARF side so
// a genuine leak here would be caught.) `memory.zswap.max`/`.current` are
// included so systemd reads them back rather than hitting ENOENT.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_limit_files_read_clean() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_mem_read", |cg| {
        // Unset limits read back as "max\n"; the two "current" counters as
        // "0\n"; min/low as "0\n". None of these reads may error.
        let cases: &[(&str, &str)] = &[
            ("memory.max", "max"),
            ("memory.high", "max"),
            ("memory.swap.max", "max"),
            ("memory.zswap.max", "max"),
            ("memory.zswap.current", "0"),
            ("memory.min", "0"),
            ("memory.low", "0"),
        ];
        for (file, want) in cases {
            match read_attr(cg, file) {
                Some(body) if body.trim() == *want => {}
                Some(body) => {
                    let _ = body;
                    return TestResult::Fail("memory limit file read wrong content");
                }
                None => return TestResult::Fail("memory limit file read errored"),
            }
        }
        // The writable limit knobs round-trip a real value (systemd both
        // reads and, when applying, writes these).
        if write_attr(cg, "memory.zswap.max", b"8192").is_err() {
            return TestResult::Fail("set memory.zswap.max failed");
        }
        match read_attr(cg, "memory.zswap.max") {
            Some(body) if body.trim() == "8192" => TestResult::Pass,
            Some(_) => TestResult::Fail("memory.zswap.max round-trip wrong"),
            None => TestResult::Fail("memory.zswap.max re-read errored"),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_limit_files_read_clean
);

/// The `MAJ:MIN` of a registered block device, for `io.max` /
/// `io.latency` writes: blkcg refuses a device that does not exist
/// (`ENODEV`), so the round-trips must name a real disk. `None` when
/// no disk registered (the caller then only checks the refusal).
#[cfg(feature = "cgroup-io")]
fn registered_dev() -> Option<String> {
    narf_block::registry::block_devices()
        .iter()
        .find_map(|entry| crate::cgroupfs::io::unit_dev(entry.name))
        .map(|dev| alloc::format!("{}:{}", dev >> 20, dev & 0xf_ffff))
}

#[cfg(feature = "cgroup-io")]
fn smoke_cgroup_io() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::io::IoController));
    with_root_controller("io", "t_io", |cg| {
        if cg.lookup("io.weight").is_none() || cg.lookup("io.max").is_none() {
            return TestResult::Fail("io.* files absent after enabling io");
        }
        if write_attr(cg, "io.weight", b"default 200").is_err() {
            return TestResult::Fail("set io.weight failed");
        }
        let w = read_attr(cg, "io.weight").unwrap_or_default();
        if !w.contains("200") {
            return TestResult::Fail("io.weight round-trip failed");
        }
        // A device that does not exist is refused (ENODEV), and no
        // inert row is kept for it.
        if write_attr(cg, "io.max", b"8:0 wbps=1048576").is_ok()
            || write_attr(cg, "io.latency", b"8:0 target=75000").is_ok()
            || !read_attr(cg, "io.max").unwrap_or_default().is_empty()
        {
            return TestResult::Fail("io.max/io.latency accepted a nonexistent device");
        }
        let Some(dev) = registered_dev() else {
            return TestResult::Pass;
        };
        let row = alloc::format!("{dev} wbps=1048576");
        if write_attr(cg, "io.max", row.as_bytes()).is_err() {
            return TestResult::Fail("set io.max failed");
        }
        let m = read_attr(cg, "io.max").unwrap_or_default();
        if !m.contains(&dev) || !m.contains("wbps=1048576") {
            return TestResult::Fail("io.max round-trip failed");
        }
        // io.latency (systemd IODeviceLatencyTargetSec=) round-trips;
        // target=0 clears the entry.
        let row = alloc::format!("{dev} target=75000");
        if write_attr(cg, "io.latency", row.as_bytes()).is_err() {
            return TestResult::Fail("set io.latency failed");
        }
        let lat = read_attr(cg, "io.latency").unwrap_or_default();
        if !lat.contains(&alloc::format!("{dev} target=75000")) {
            return TestResult::Fail("io.latency round-trip failed");
        }
        let row = alloc::format!("{dev} target=0");
        if write_attr(cg, "io.latency", row.as_bytes()).is_err()
            || !read_attr(cg, "io.latency").unwrap_or_default().is_empty()
        {
            return TestResult::Fail("io.latency clear failed");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-io")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_io);

#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    with_root_controller("cpu", "t_cpu", |cg| {
        if cg.lookup("cpu.weight").is_none() || cg.lookup("cpu.max").is_none() {
            return TestResult::Fail("cpu.* files absent after enabling cpu");
        }
        if write_attr(cg, "cpu.weight", b"200").is_err() {
            return TestResult::Fail("set cpu.weight failed");
        }
        let w = read_attr(cg, "cpu.weight").unwrap_or_default();
        if write_attr(cg, "cpu.max", b"50000 100000").is_err() {
            return TestResult::Fail("set cpu.max failed");
        }
        let m = read_attr(cg, "cpu.max").unwrap_or_default();
        let stat = read_attr(cg, "cpu.stat").unwrap_or_default();
        if w.trim() == "200" && m.trim() == "50000 100000" && stat.contains("usage_usec") {
            TestResult::Pass
        } else {
            TestResult::Fail("cpu.weight/cpu.max/cpu.stat unexpected")
        }
    })
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu);

#[cfg(feature = "cgroup-cpuset")]
fn smoke_cgroup_cpuset() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpuset::CpuSetController));
    with_root_controller("cpuset", "t_cpuset", |cg| {
        if cg.lookup("cpuset.cpus").is_none() || cg.lookup("cpuset.cpus.effective").is_none() {
            return TestResult::Fail("cpuset.* files absent after enabling cpuset");
        }
        if cg.lookup("cpuset.memory_migrate").is_some() {
            return TestResult::Fail("legacy cpuset.memory_migrate present on cgroup2");
        }
        // CPU 0 is always online, so requesting it yields a non-empty
        // effective set regardless of the machine's CPU count.
        if write_attr(cg, "cpuset.cpus", b"0").is_err() {
            return TestResult::Fail("set cpuset.cpus failed");
        }
        let c = read_attr(cg, "cpuset.cpus").unwrap_or_default();
        let eff = read_attr(cg, "cpuset.cpus.effective").unwrap_or_default();
        if c.trim() == "0" && eff.contains('0') {
            TestResult::Pass
        } else {
            TestResult::Fail("cpuset.cpus / effective unexpected")
        }
    })
}
#[cfg(feature = "cgroup-cpuset")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpuset);

// ── Memory charge hook / chain walk (deterministic, no allocation) ──
//
// These drive the `memory` controller's charge path directly through
// test-only seams rather than a live frame allocation, so the accounting
// is fully deterministic. Each enables `memory` on the root, operates on
// a root child (which then carries `MemoryState`), places a distinct
// fake pid in it via cgroup.procs, and always tears the pid + cgroup +
// root subtree_control back down so the shared root is left pristine.

// Read `memory.current` for a cgroup as a u64 (0 on any parse trouble).
#[cfg(feature = "cgroup-memory")]
fn read_current(cg: &TcbArc<dyn DirOps>) -> u64 {
    read_attr(cg, "memory.current")
        .unwrap_or_default()
        .trim()
        .parse()
        .unwrap_or(u64::MAX)
}

/// Test-only heap backend installed for the exact negative-uncharge call. It
/// delegates to the production slab while counting GlobalAlloc entries, so the
/// regression detects any present or future `Vec`/Box/String construction in
/// the direct-reclaim accounting path without adding a production hot-path
/// diagnostic branch.
#[cfg(feature = "cgroup-memory")]
#[derive(Debug)]
struct UnchargeCountingHeap {
    allocs: core::sync::atomic::AtomicU64,
}

#[cfg(feature = "cgroup-memory")]
impl UnchargeCountingHeap {
    const fn new() -> Self {
        Self {
            allocs: core::sync::atomic::AtomicU64::new(0),
        }
    }

    fn alloc_count(&self) -> u64 {
        self.allocs.load(core::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(feature = "cgroup-memory")]
impl narf_memory::HeapBackend for UnchargeCountingHeap {
    fn name(&self) -> &'static str {
        "cgroup-uncharge-counting-test"
    }

    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        self.allocs
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        match narf_memory::slab::alloc(layout) {
            Ok(ptr) => ptr.as_ptr(),
            Err(_) => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        if let Some(ptr) = core::ptr::NonNull::new(ptr) {
            // SAFETY: the global allocator supplies the same pointer/layout
            // pair returned by `alloc`, which delegates to this slab.
            unsafe { narf_memory::slab::dealloc(ptr, layout) };
        }
    }
}

#[cfg(feature = "cgroup-memory")]
static UNCHARGE_COUNTING_HEAP: UnchargeCountingHeap = UnchargeCountingHeap::new();

// ── charge_hook re-entrancy guard ───────────────────────────────────
//
// A nested `charge_hook` entry (the guard already raised, as happens
// when the charge path itself allocates) must short-circuit to `true`
// WITHOUT touching accounting — otherwise a charge would recurse and
// double-count. We synthesise the nested state deterministically with
// the guard seam, then confirm the happy (non-reentrant) path both
// leaves the guard clear and actually charges.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_charge_reentrancy_guard() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_reentry", |cg| {
        let pid: u64 = 4_200_000_001;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        // Guard must start clear on this path.
        if memory::in_charge_for_test() {
            task_exited(pid);
            return TestResult::Fail("IN_CHARGE was set before any charge");
        }
        let before = read_current(cg);

        // Simulate "a charge is already in progress" and re-enter: the
        // guard must make the nested call a no-op returning true.
        let prev = memory::set_in_charge_for_test(true);
        let nested = memory::charge_hook_for_test(pid, 4096);
        // Restore the guard to whatever it was (clear).
        memory::set_in_charge_for_test(prev);
        let after_nested = read_current(cg);
        if !nested {
            task_exited(pid);
            return TestResult::Fail("re-entrant charge did not return true");
        }
        if after_nested != before {
            task_exited(pid);
            return TestResult::Fail("re-entrant charge mutated accounting");
        }

        // Happy path: a normal (non-reentrant) charge commits and leaves
        // the guard clear again (Drop of the internal guard).
        if !memory::charge_hook_for_test(pid, 4096) {
            task_exited(pid);
            return TestResult::Fail("non-reentrant charge was denied");
        }
        if memory::in_charge_for_test() {
            task_exited(pid);
            return TestResult::Fail("IN_CHARGE left set after charge returned");
        }
        let after = read_current(cg);
        // Free it back so the shared root chain is accounting-neutral.
        let _ = memory::charge_hook_for_test(pid, -4096);
        task_exited(pid);
        if after != before + 4096 {
            return TestResult::Fail("non-reentrant charge did not update usage");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_charge_reentrancy_guard);

// Returning a slab frame invokes the negative charge hook. That call must
// perform accounting without entering the global allocator, or teardown can
// recursively start another allocation cycle. Install a counting delegating
// backend for exactly the uncharge window and assert zero allocator entries.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_uncharge_is_allocation_free() -> TestResult {
    use crate::cgroupfs::memory;
    use narf_capabilities::{Cap, Grant};
    use narf_memory::{install_heap_backend, HeapAuthority, SLAB_BACKEND};

    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_uncharge_noalloc", |cg| {
        let pid: u64 = 4_200_000_005;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if !memory::charge_hook_for_test(pid, 4096) {
            task_exited(pid);
            return TestResult::Fail("setup charge was denied");
        }
        let charged = read_current(cg);
        let cap: Cap<HeapAuthority, Grant> =
            Cap::<HeapAuthority, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
        if install_heap_backend(&cap, &UNCHARGE_COUNTING_HEAP).is_err() {
            let _ = memory::charge_hook_for_test(pid, -4096);
            task_exited(pid);
            return TestResult::Fail("could not install counting heap");
        }
        let allocs_before = UNCHARGE_COUNTING_HEAP.alloc_count();
        let allowed = memory::charge_hook_for_test(pid, -4096);
        let allocs_after = UNCHARGE_COUNTING_HEAP.alloc_count();

        // Restore the production backend before any formatted read or cleanup,
        // including failure reporting, can allocate.
        let restored = install_heap_backend(&cap, &SLAB_BACKEND).is_ok();
        let after = read_current(cg);
        task_exited(pid);
        if !restored {
            return TestResult::Fail("could not restore production slab backend");
        }
        if !allowed {
            return TestResult::Fail("negative charge hook rejected an uncharge");
        }
        if allocs_after != allocs_before {
            return TestResult::Fail("negative uncharge entered GlobalAlloc");
        }
        if after != charged.saturating_sub(4096) {
            return TestResult::Fail("allocation-free uncharge changed the wrong byte count");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_uncharge_is_allocation_free
);

// A membership BTreeMap insertion/removal may allocate while TASK_CGROUP is
// locked. The allocator's charge hook must bypass cgroup bookkeeping memory;
// otherwise it calls cgroup_of(), recursively takes TASK_CGROUP with IRQs
// disabled, and wedges every CPU. Drive the hook through the exact mutation
// helper and verify both that it returns and that it does not alter accounting.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_membership_charge_reentry() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_membership_reentry", |cg| {
        let pid: u64 = 4_200_000_101;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let before = read_current(cg);
        let allowed = crate::cgroupfs::membership_charge_reentry_for_test(pid, 4096);
        let after = read_current(cg);
        task_exited(pid);
        if !allowed {
            return TestResult::Fail("membership metadata charge was denied");
        }
        if after != before {
            return TestResult::Fail("membership metadata was charged to task");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_membership_charge_reentry
);

// Controller callbacks and map growth have the same allocator recursion
// shape as TASK_CGROUP: charging walks ctrl_state, so the map's own metadata
// must be uncharged while the lock is held.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_ctrl_state_charge_reentry() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_ctrl_state_reentry", |cg| {
        let pid: u64 = 4_200_000_102;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let before = read_current(cg);
        let allowed = crate::cgroupfs::ctrl_state_charge_reentry_for_test(pid, 4096);
        let after = read_current(cg);
        task_exited(pid);
        if !allowed {
            return TestResult::Fail("controller metadata charge was denied");
        }
        if after != before {
            return TestResult::Fail("controller metadata was charged to task");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_ctrl_state_charge_reentry
);

// Rendering controller attributes may allocate (for example every memory.*
// read formats a fresh String). Controller callbacks must run after the
// ctrl_state metadata lock is released, otherwise an allocator refill charges
// memory by recursively taking that same IRQ-safe lock.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_ctrl_read_charge_reentry() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_ctrl_read_reentry", |cg| {
        let pid: u64 = 4_200_000_103;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let before = read_current(cg);
        let allowed = crate::cgroupfs::ctrl_read_charge_reentry_for_test(pid, 4096);
        let after = read_current(cg);
        let _ = memory::charge_hook_for_test(pid, -4096);
        task_exited(pid);
        if !allowed {
            return TestResult::Fail("controller read callback charge was denied");
        }
        if after != before + 4096 {
            return TestResult::Fail("controller read callback did not charge exactly once");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_ctrl_read_charge_reentry);

// memory.high and memory.max are themselves consulted by the charge path.
// Their values must be copied out of their locks before formatting allocates.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_limit_read_charge_reentry() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_limit_read_reentry", |cg| {
        let pid: u64 = 4_200_000_104;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let before = read_current(cg);
        let mut charged = 0i64;
        for file in ["memory.high", "memory.max"] {
            if !crate::cgroupfs::memory_limit_read_charge_reentry_for_test(pid, file, 4096) {
                let _ = memory::charge_hook_for_test(pid, -charged);
                task_exited(pid);
                return TestResult::Fail("memory limit read callback charge was denied");
            }
            charged += 4096;
        }
        let after = read_current(cg);
        let _ = memory::charge_hook_for_test(pid, -charged);
        task_exited(pid);
        if after != before + 8192 {
            return TestResult::Fail("memory limit reads did not charge exactly twice");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_limit_read_charge_reentry
);

// ── memory.max hierarchical reservation + rollback ─────────────────
//
// A positive charge that would push a level over `memory.max` is denied
// (returns false), and reservations already made at lower levels are rolled
// back so `memory.current` remains unchanged. A charge within the limit
// commits; a free (negative delta) always succeeds and reduces usage.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_max_two_phase() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_mem_max", |cg| {
        let pid: u64 = 4_200_000_002;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if write_attr(cg, "memory.max", b"8192").is_err() {
            task_exited(pid);
            return TestResult::Fail("set memory.max failed");
        }
        let fail = |msg: &'static str, pid: u64| -> TestResult {
            let _ = pid;
            task_exited(pid);
            TestResult::Fail(msg)
        };

        // Within the limit: commits and updates usage.
        if !memory::charge_hook_for_test(pid, 4096) {
            return fail("charge within memory.max was denied", pid);
        }
        if read_current(cg) != 4096 {
            return fail("in-limit charge did not update current", pid);
        }

        // Over the limit (4096 + 8192 > 8192): denied, accounting frozen.
        if memory::charge_hook_for_test(pid, 8192) {
            return fail("over-limit charge was allowed", pid);
        }
        if read_current(cg) != 4096 {
            return fail("denied charge mutated current (not two-phase)", pid);
        }
        // The breach records max; OOM was not considered in this context.
        let events = read_attr(cg, "memory.events").unwrap_or_default();
        if !events.contains("max 1") || !events.contains("oom 0") {
            return fail("memory.events max/oom semantics mismatch", pid);
        }

        // A charge that exactly reaches the limit is allowed.
        if !memory::charge_hook_for_test(pid, 4096) {
            return fail("charge up to exactly memory.max was denied", pid);
        }
        if read_current(cg) != 8192 {
            return fail("boundary charge did not update current", pid);
        }

        // A free (negative delta) always returns true and reduces usage.
        if !memory::charge_hook_for_test(pid, -8192) {
            return fail("free (negative delta) returned false", pid);
        }
        if read_current(cg) != 0 {
            return fail("free did not reduce current to 0", pid);
        }
        task_exited(pid);
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_memory_max_two_phase);

// A leaf reservation must roll back when an ancestor rejects the charge. The
// deterministic interleaving seam also places another current update between
// load and CAS, guarding against the former stale-check + fetch_add race.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_max_hierarchy_rollback_and_cas() -> TestResult {
    use crate::cgroupfs::{memory, with_chain_states};
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    with_root_controller("memory", "t_mem_rollback", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on rollback parent failed");
        }
        let leaf = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(leaf)) => leaf,
            _ => {
                let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
                return TestResult::Fail("mkdir rollback leaf failed");
            }
        };
        let pid: u64 = 4_200_000_015;
        let cleanup = || {
            task_exited(pid);
            let _ = poll_once(parent.rmdir("leaf"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        };
        let fail = |message: &'static str| {
            cleanup();
            TestResult::Fail(message)
        };
        if attach_pid(&leaf, pid).is_err() {
            return fail("attach rollback pid failed");
        }

        let mut leaf_state = None;
        with_chain_states(pid, "memory", |state| {
            if leaf_state.is_none() {
                leaf_state = Some(state.clone());
            }
        });
        let Some(leaf_state) = leaf_state else {
            return fail("rollback leaf memory state missing");
        };
        let Some(leaf_memory) = leaf_state.as_any().downcast_ref::<memory::MemoryState>() else {
            return fail("rollback leaf state has wrong type");
        };

        if write_attr(&leaf, "memory.max", b"4096").is_err()
            || !leaf_memory.reservation_interleaving_for_test(4096)
        {
            return fail("stale concurrent max decision was not rejected");
        }
        if write_attr(&leaf, "memory.max", b"max").is_err()
            || write_attr(parent, "memory.max", b"4096").is_err()
        {
            return fail("configure hierarchy rollback limits failed");
        }

        let node = narf_memory::frame::local_node();
        let _ = narf_memory::reclaim::take_reclaim_request(node);
        if memory::charge_hook_for_test(pid, 8192) {
            return fail("ancestor max admitted an over-limit charge");
        }
        let _ = narf_memory::reclaim::take_reclaim_request(node);
        if read_current(&leaf) != 0 || read_current(parent) != 0 {
            return fail("ancestor rejection did not roll back descendant charge");
        }
        let leaf_events = read_attr(&leaf, "memory.events").unwrap_or_default();
        let parent_events = read_attr(parent, "memory.events").unwrap_or_default();
        if !leaf_events.contains("max 0") || !parent_events.contains("max 1") {
            return fail("max event was not attributed to the rejecting ancestor");
        }

        cleanup();
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_max_hierarchy_rollback_and_cas
);

// ── memory.high queues reclaim without running shrinkers inline ────
//
// A positive charge that pushes a level over `memory.high` publishes bounded
// kswapd work, commits the charge, and bumps the `high` event counter. A mock
// shrinker proves that the arbitrary allocation context never invokes reclaim
// callbacks inline.
#[cfg(feature = "cgroup-memory")]
static HIGH_RECLAIM_SCANS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "cgroup-memory")]
fn high_reclaim_count(_ctx: &narf_memory::reclaim::ReclaimCtx) -> usize {
    // Report 1 so proportional-pressure `shrink_all` always scans us.
    1
}

#[cfg(feature = "cgroup-memory")]
fn high_reclaim_scan(_ctx: &narf_memory::reclaim::ReclaimCtx, _nr: usize) -> usize {
    HIGH_RECLAIM_SCANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    0 // frees nothing; the point is that reclaim was attempted
}

#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_high_queues_reclaim() -> TestResult {
    use core::sync::atomic::Ordering;

    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    // Arm a mock shrinker only to prove that the charge hook does not call it.
    if !narf_memory::reclaim::__register_shrinker_first_for_test(narf_memory::reclaim::Shrinker {
        name: "cgroup-high-test",
        holds: narf_memory::reclaim::Holds::Other,
        count: high_reclaim_count,
        scan: high_reclaim_scan,
    }) {
        return TestResult::Fail("shrinker registry full");
    }
    HIGH_RECLAIM_SCANS.store(0, Ordering::Relaxed);
    let node = narf_memory::frame::local_node();
    let _ = narf_memory::reclaim::take_reclaim_request(node);

    let out = with_root_controller("memory", "t_mem_high", |cg| {
        let pid: u64 = 4_200_000_010;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let fail = |msg: &'static str, pid: u64| -> TestResult {
            task_exited(pid);
            TestResult::Fail(msg)
        };
        // high=4096, max unset. A charge that crosses high must queue reclaim.
        if write_attr(cg, "memory.high", b"4096").is_err() {
            return fail("set memory.high failed", pid);
        }
        // Charge far past high so the publication exercises its 4096-page cap.
        // `high` is a throttle, so the over-high charge still commits.
        const OVER_HIGH: i64 = 256 * 1024 * 1024;
        if !memory::charge_hook_for_test(pid, OVER_HIGH) {
            return fail("over-high charge was denied (high must not be a wall)", pid);
        }
        if HIGH_RECLAIM_SCANS.load(Ordering::Relaxed) != 0 {
            return fail("memory.high ran a shrinker in the charge hook", pid);
        }
        let request = narf_memory::reclaim::take_reclaim_request(node);
        if request.target_pages != 4096 || request.oom_authorized {
            return fail("memory.high did not queue bounded non-OOM reclaim", pid);
        }
        if read_current(cg) != OVER_HIGH as u64 {
            return fail("over-high charge did not commit usage", pid);
        }
        let events = read_attr(cg, "memory.events").unwrap_or_default();
        if !events.contains("high 1") {
            return fail("memory.events high counter not bumped", pid);
        }
        // Undo the chain-wide charge so the shared root MemoryState is left as
        // we found it — `high` committed on this cgroup AND its root ancestor,
        // and rmdir of the child does not uncharge the root. Leaking it here
        // pollutes later tests that read the root's memory.current.
        let _ = memory::charge_hook_for_test(pid, -OVER_HIGH);
        task_exited(pid);
        TestResult::Pass
    });

    // Never leak the mock shrinker into the live kernel or other tests.
    narf_memory::reclaim::__reset_shrinkers_for_test();
    out
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_high_queues_reclaim
);

// ── memory.max queues reclaim, skips OOM, and denies ───────────────
//
// A charge over `memory.max` must queue bounded non-OOM work and deny the
// charge (ENOMEM) without invoking either callback in the allocator context.
#[cfg(feature = "cgroup-memory")]
static MAX_RECLAIM_SCANS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "cgroup-memory")]
static MAX_OOM_CONSULTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "cgroup-memory")]
fn max_reclaim_count(_ctx: &narf_memory::reclaim::ReclaimCtx) -> usize {
    1
}
#[cfg(feature = "cgroup-memory")]
fn max_reclaim_scan(_ctx: &narf_memory::reclaim::ReclaimCtx, _nr: usize) -> usize {
    MAX_RECLAIM_SCANS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    0
}

#[cfg(feature = "cgroup-memory")]
struct NoVictimOomKiller;
#[cfg(feature = "cgroup-memory")]
impl narf_memory::oom::OomKiller for NoVictimOomKiller {
    fn select_victim(&self) -> Option<narf_memory::oom::OomVictim> {
        MAX_OOM_CONSULTED.store(true, core::sync::atomic::Ordering::Relaxed);
        None
    }
}
#[cfg(feature = "cgroup-memory")]
static NO_VICTIM_OOM_KILLER: NoVictimOomKiller = NoVictimOomKiller;

#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_max_queues_without_inline_oom() -> TestResult {
    use core::sync::atomic::Ordering;

    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    if !narf_memory::reclaim::__register_shrinker_first_for_test(narf_memory::reclaim::Shrinker {
        name: "cgroup-max-test",
        holds: narf_memory::reclaim::Holds::Other,
        count: max_reclaim_count,
        scan: max_reclaim_scan,
    }) {
        return TestResult::Fail("shrinker registry full");
    }
    narf_memory::oom::register_oom_killer(&NO_VICTIM_OOM_KILLER);
    MAX_RECLAIM_SCANS.store(0, Ordering::Relaxed);
    MAX_OOM_CONSULTED.store(false, Ordering::Relaxed);
    let node = narf_memory::frame::local_node();
    let _ = narf_memory::reclaim::take_reclaim_request(node);

    let out = with_root_controller("memory", "t_mem_max_oom", |cg| {
        let pid: u64 = 4_200_000_011;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let fail = |msg: &'static str, pid: u64| -> TestResult {
            task_exited(pid);
            TestResult::Fail(msg)
        };
        // A denied charge is also hypothetically farther over high than max.
        // Only the one-page max deficit may be published; high applies only
        // after a successful commit.
        if write_attr(cg, "memory.high", b"4096").is_err()
            || write_attr(cg, "memory.max", b"8192").is_err()
        {
            return fail("set memory.max failed", pid);
        }
        const OVER_MAX: i64 = 12 * 1024;
        if memory::charge_hook_for_test(pid, OVER_MAX) {
            return fail("over-max charge was allowed", pid);
        }
        if MAX_RECLAIM_SCANS.load(Ordering::Relaxed) != 0 {
            return fail("memory.max ran a shrinker in the charge hook", pid);
        }
        if MAX_OOM_CONSULTED.load(Ordering::Relaxed) {
            return fail("memory.max selected OOM policy in the charge hook", pid);
        }
        let request = narf_memory::reclaim::take_reclaim_request(node);
        if request.target_pages != 1 || request.oom_authorized {
            return fail("memory.max did not queue bounded non-OOM reclaim", pid);
        }
        if read_current(cg) != 0 {
            return fail("denied charge mutated current (not two-phase)", pid);
        }
        let events = read_attr(cg, "memory.events").unwrap_or_default();
        if !events.contains("max 1") || !events.contains("oom 0") {
            return fail("memory.events did not preserve max/oom semantics", pid);
        }
        // No task was actually killed (select_victim -> None), so no oom_kill.
        if !events.contains("oom_kill 0") {
            return fail("oom_kill bumped without an actual kill", pid);
        }
        task_exited(pid);
        TestResult::Pass
    });

    narf_memory::reclaim::__reset_shrinkers_for_test();
    narf_memory::oom::__reset_oom_killer_for_test();
    out
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_max_queues_without_inline_oom
);

// ── memory.max / memory.high write→read roundtrip drives live limits ─
//
// Writing a limit must both round-trip through the file (read-back) AND
// change live enforcement: raising `memory.max` lets a previously-denied
// charge succeed, while `memory.high` retains its configured threshold.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_limit_write_drives_enforcement() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    with_root_controller("memory", "t_mem_livelimit", |cg| {
        let pid: u64 = 4_200_000_013;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let fail = |msg: &'static str, pid: u64| -> TestResult {
            task_exited(pid);
            TestResult::Fail(msg)
        };

        // max=4096: a 8192 charge is denied.
        if write_attr(cg, "memory.max", b"4096").is_err() {
            return fail("set memory.max=4096 failed", pid);
        }
        if read_attr(cg, "memory.max").unwrap_or_default().trim() != "4096" {
            return fail("memory.max read-back != 4096", pid);
        }
        if memory::charge_hook_for_test(pid, 8192) {
            return fail("charge over the live memory.max was allowed", pid);
        }

        // Raise the live limit to max: the same charge now commits.
        if write_attr(cg, "memory.max", b"max").is_err() {
            return fail("set memory.max=max failed", pid);
        }
        if read_attr(cg, "memory.max").unwrap_or_default().trim() != "max" {
            return fail("memory.max read-back != max", pid);
        }
        if !memory::charge_hook_for_test(pid, 8192) {
            return fail("charge denied after raising memory.max to unlimited", pid);
        }
        if read_current(cg) != 8192 {
            return fail("charge after raising max did not commit", pid);
        }

        // high write round-trips and reads back the stored limit.
        if write_attr(cg, "memory.high", b"16384").is_err() {
            return fail("set memory.high failed", pid);
        }
        if read_attr(cg, "memory.high").unwrap_or_default().trim() != "16384" {
            return fail("memory.high read-back != 16384", pid);
        }

        // Cleanup: drop the committed usage.
        let _ = memory::charge_hook_for_test(pid, -8192);
        task_exited(pid);
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_limit_write_drives_enforcement
);

// ── memory.max never selects OOM from the allocation context ────────
//
// A recording OOM policy catches either global or scoped selection. The charge
// must be denied without invoking it; future scoped OOM belongs in a memcg
// worker after targeted reclaim makes no progress.
#[cfg(feature = "cgroup-memory")]
static SCOPED_OOM_PIDS: narf_lib::sync::IrqSafeSpinLock<Option<alloc::vec::Vec<u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

#[cfg(feature = "cgroup-memory")]
struct ScopeRecordingOomKiller;
#[cfg(feature = "cgroup-memory")]
impl narf_memory::oom::OomKiller for ScopeRecordingOomKiller {
    fn select_victim(&self) -> Option<narf_memory::oom::OomVictim> {
        // Any call is a failure: global OOM is forbidden for a memcg breach.
        *SCOPED_OOM_PIDS.lock() = Some(alloc::vec::Vec::new());
        None
    }
    fn select_victim_in(&self, pids: &[u64]) -> Option<narf_memory::oom::OomVictim> {
        *SCOPED_OOM_PIDS.lock() = Some(pids.to_vec());
        None
    }
}
#[cfg(feature = "cgroup-memory")]
static SCOPE_RECORDING_OOM_KILLER: ScopeRecordingOomKiller = ScopeRecordingOomKiller;

#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_memory_max_skips_oom_in_charge_hook() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    narf_memory::oom::register_oom_killer(&SCOPE_RECORDING_OOM_KILLER);
    *SCOPED_OOM_PIDS.lock() = None;

    let out = with_root_controller("memory", "t_mem_scope", |cg| {
        let pid: u64 = 4_200_000_014;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if write_attr(cg, "memory.max", b"4096").is_err() {
            task_exited(pid);
            return TestResult::Fail("set memory.max failed");
        }
        // Charge far past max. It must be denied without OOM selection.
        const OVER_MAX: i64 = 256 * 1024 * 1024;
        let allowed = memory::charge_hook_for_test(pid, OVER_MAX);
        let saw = SCOPED_OOM_PIDS.lock().clone();
        task_exited(pid);
        if allowed {
            return TestResult::Fail("over-max charge was allowed");
        }
        match saw {
            None => TestResult::Pass,
            Some(_) => TestResult::Fail("memory.max invoked OOM in the charge hook"),
        }
    });

    narf_memory::oom::__reset_oom_killer_for_test();
    *SCOPED_OOM_PIDS.lock() = None;
    out
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_memory_max_skips_oom_in_charge_hook
);

// ── with_chain_states walks the cgroup + every ancestor ─────────────
//
// Enable memory on the root AND on a mid-level cgroup, so a leaf pid's
// chain has memory state at three levels (leaf + mid + root). The root css
// exists independently of delegation, as it does on Linux. `with_chain_states`
// must visit each level that carries the named state, bottom-up to the
// root, exactly once. We verify coverage and per-level accounting by
// charging the leaf and confirming all three levels' `memory.current` moved.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_with_chain_states_walk() -> TestResult {
    use crate::cgroupfs::{memory, with_chain_states, ControllerState};
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    let root = root_dir();
    // Enable memory on the root so `mid` (a root child) carries state.
    if write_attr(&root, "cgroup.subtree_control", b"+memory").is_err() {
        return TestResult::Fail("enable memory on root failed");
    }
    let cleanup_root = || {
        let root = root_dir();
        let _ = write_attr(&root, "cgroup.subtree_control", b"-memory");
    };
    let mid = match poll_once(root.mkdir("t_chain_mid")) {
        Some(Ok(c)) => c,
        _ => {
            cleanup_root();
            return TestResult::Fail("mkdir mid failed");
        }
    };
    // Enable memory on `mid` too so its `leaf` child also carries state.
    if write_attr(&mid, "cgroup.subtree_control", b"+memory").is_err() {
        let _ = poll_once(root.rmdir("t_chain_mid"));
        cleanup_root();
        return TestResult::Fail("enable memory on mid failed");
    }
    let leaf = match poll_once(mid.mkdir("t_chain_leaf")) {
        Some(Ok(c)) => c,
        _ => {
            let _ = poll_once(root.rmdir("t_chain_mid"));
            cleanup_root();
            return TestResult::Fail("mkdir leaf failed");
        }
    };

    let pid: u64 = 4_200_000_003;
    let teardown = |pid: u64| {
        task_exited(pid);
        let root = root_dir();
        if let Some(mid) = root.lookup_dir("t_chain_mid") {
            let _ = poll_once(mid.rmdir("t_chain_leaf"));
        }
        let _ = poll_once(root.rmdir("t_chain_mid"));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-memory");
    };

    if attach_pid(&leaf, pid).is_err() {
        teardown(pid);
        return TestResult::Fail("attach pid to leaf failed");
    }

    // The chain carries state at leaf, mid, and root. Root limit files remain
    // hidden by their Linux CFTYPE_NOT_ON_ROOT placement, but the root state is
    // still the hierarchy-wide accounting endpoint. Order is bottom-up.
    // Snapshot each level's baseline. The root MemoryState is shared across the
    // whole suite and may already carry charge from other tests, so this asserts
    // the per-level DELTA of a chain-wide charge, not an absolute value — that is
    // exactly what hierarchical propagation means and it is robust to any
    // residual root usage the ordering happens to leave.
    let parse_current = |s: alloc::string::String| s.trim().parse::<u64>().unwrap_or(u64::MAX);
    let mut visited = 0usize;
    let mut before = alloc::vec::Vec::new();
    with_chain_states(pid, "memory", |s: &TcbArc<dyn ControllerState>| {
        visited += 1;
        before.push(parse_current(s.read("memory.current")));
    });
    if visited != 3 {
        teardown(pid);
        return TestResult::Fail("with_chain_states did not visit leaf+mid+root exactly");
    }

    // Charge the leaf's chain: all three levels must move by 4096 (chain-wide).
    if !memory::charge_hook_for_test(pid, 4096) {
        teardown(pid);
        return TestResult::Fail("chain charge denied");
    }
    let mut after = alloc::vec::Vec::new();
    with_chain_states(pid, "memory", |s: &TcbArc<dyn ControllerState>| {
        after.push(parse_current(s.read("memory.current")));
    });
    let _ = memory::charge_hook_for_test(pid, -4096);
    teardown(pid);
    if before.len() != 3
        || after.len() != 3
        || after
            .iter()
            .zip(before.iter())
            .any(|(a, b)| a.wrapping_sub(*b) != 4096)
    {
        return TestResult::Fail("chain walk did not charge leaf, mid, and root by 4096");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_with_chain_states_walk);

// ── Nested hierarchy: cgroup.procs membership + placement ───────────
//
// Create nested cgroups, place a pid in a leaf, and verify membership is
// reflected in cgroup.procs at the leaf (and NOT at the parent), then
// move the pid up a level and confirm the membership followed it.
fn smoke_cgroup_nested_procs_membership() -> TestResult {
    let root = root_dir();
    let outer = match poll_once(root.mkdir("t_nest")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir outer failed"),
    };
    let inner = match poll_once(outer.mkdir("inner")) {
        Some(Ok(c)) => c,
        _ => {
            let _ = poll_once(root.rmdir("t_nest"));
            return TestResult::Fail("mkdir inner failed");
        }
    };
    let pid: u64 = 4_200_000_004;
    let teardown = |pid: u64| {
        task_exited(pid);
        let root = root_dir();
        if let Some(outer) = root.lookup_dir("t_nest") {
            let _ = poll_once(outer.rmdir("inner"));
        }
        let _ = poll_once(root.rmdir("t_nest"));
    };

    // Place in the inner leaf: listed there, absent from the outer.
    if attach_pid(&inner, pid).is_err() {
        teardown(pid);
        return TestResult::Fail("attach to inner failed");
    }
    let inner_body = read_attr(&inner, "cgroup.procs").unwrap_or_default();
    let outer_body = read_attr(&outer, "cgroup.procs").unwrap_or_default();
    if !inner_body.contains(&pid.to_string()) {
        teardown(pid);
        return TestResult::Fail("pid not listed in inner after attach");
    }
    if outer_body.contains(&pid.to_string()) {
        teardown(pid);
        return TestResult::Fail("pid leaked into outer's own membership");
    }

    // Move the pid up to the outer cgroup: now listed there, gone from
    // inner (v2: a process is in exactly one cgroup).
    if attach_pid(&outer, pid).is_err() {
        teardown(pid);
        return TestResult::Fail("move to outer failed");
    }
    let inner_after = read_attr(&inner, "cgroup.procs").unwrap_or_default();
    let outer_after = read_attr(&outer, "cgroup.procs").unwrap_or_default();
    // The pid moved out of inner, so inner is now rmdir-able while it
    // holds no members — proving membership really left it.
    let inner_empty_ok = poll_once(outer.rmdir("inner")).map(|r| r.is_ok()) == Some(true);
    teardown(pid);
    if inner_after.contains(&pid.to_string()) {
        return TestResult::Fail("pid still in inner after moving to outer");
    }
    if !outer_after.contains(&pid.to_string()) {
        return TestResult::Fail("pid not in outer after move");
    }
    if !inner_empty_ok {
        return TestResult::Fail("emptied inner cgroup was not removable");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_nested_procs_membership);

// ── pids: events counter + free decrements current ──────────────────
//
// Sets pids.max=2, then: two attaches succeed and drive pids.current to
// 2; a fork is denied and increments the pids.events `max` counter;
// freeing a member (task_exited) decrements pids.current so the slot can
// be reused by a subsequent fork.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_pids_events_and_free() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    with_root_controller("pids", "t_pids_ev", |cg| {
        if write_attr(cg, "pids.max", b"2").is_err() {
            return TestResult::Fail("set pids.max=2 failed");
        }
        let a: u64 = 4_300_000_001;
        let b: u64 = 4_300_000_002;
        let c: u64 = 4_300_000_003;
        // Two attaches within the limit.
        if attach_pid(cg, a).is_err() || attach_pid(cg, b).is_err() {
            task_exited(a);
            task_exited(b);
            return TestResult::Fail("attach within pids.max was denied");
        }
        if read_attr(cg, "pids.current").unwrap_or_default().trim() != "2" {
            task_exited(a);
            task_exited(b);
            return TestResult::Fail("pids.current did not reach 2");
        }
        // pids.events shows no denials yet.
        if !read_attr(cg, "pids.events")
            .unwrap_or_default()
            .contains("max 0")
        {
            task_exited(a);
            task_exited(b);
            return TestResult::Fail("pids.events not initially 'max 0'");
        }
        // A fork is denied and bumps the events `max` counter.
        if crate::cgroupfs::can_fork(a, a).is_some() {
            task_exited(a);
            task_exited(b);
            return TestResult::Fail("over-limit fork was allowed");
        }
        if !read_attr(cg, "pids.events")
            .unwrap_or_default()
            .contains("max 1")
        {
            task_exited(a);
            task_exited(b);
            return TestResult::Fail("pids.events max counter not incremented on denial");
        }
        // Free one member: pids.current falls to 1, freeing a slot.
        task_exited(b);
        if read_attr(cg, "pids.current").unwrap_or_default().trim() != "1" {
            task_exited(a);
            return TestResult::Fail("free did not decrement pids.current");
        }
        // The freed slot is reusable: a fork now succeeds again.
        let Some(mut fork) = crate::cgroupfs::can_fork(a, a) else {
            task_exited(a);
            return TestResult::Fail("fork after free was denied");
        };
        fork.join_process(a, a, c);
        drop(fork);
        let cur = read_attr(cg, "pids.current").unwrap_or_default();
        task_exited(a);
        task_exited(c);
        if cur.trim() == "2" {
            TestResult::Pass
        } else {
            TestResult::Fail("pids.current wrong after slot reuse")
        }
    })
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_pids_events_and_free);

// ── cpu: weight.nice round-trip + full cpu.stat field set ───────────
//
// cpu.weight.nice writes convert to a weight and read back the same
// nice (nice 0 ↔ weight 100 anchor); a bare cpu.max quota with no period
// keeps the default period; cpu.stat exposes every v2 field name with
// the bandwidth counters at zero (no quota spent).
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_nice_and_stat_fields() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    with_root_controller("cpu", "t_cpu_nice", |cg| {
        // nice 0 is the anchor: weight must read back as the default 100.
        if write_attr(cg, "cpu.weight.nice", b"0").is_err() {
            return TestResult::Fail("set cpu.weight.nice=0 failed");
        }
        if read_attr(cg, "cpu.weight").unwrap_or_default().trim() != "100" {
            return TestResult::Fail("nice 0 did not map to weight 100");
        }
        if read_attr(cg, "cpu.weight.nice").unwrap_or_default().trim() != "0" {
            return TestResult::Fail("cpu.weight.nice=0 did not round-trip");
        }
        // Out-of-range nice is rejected, leaving state untouched.
        if write_attr(cg, "cpu.weight.nice", b"20").is_ok() {
            return TestResult::Fail("cpu.weight.nice accepted out-of-range value");
        }
        // "max" quota round-trips, keeping the default 100000 period.
        if write_attr(cg, "cpu.max", b"max").is_err() {
            return TestResult::Fail("set cpu.max=max failed");
        }
        if read_attr(cg, "cpu.max").unwrap_or_default().trim() != "max 100000" {
            return TestResult::Fail("cpu.max=max did not render 'max 100000'");
        }
        // Linux validates the complete quota/period line atomically.
        if write_attr(cg, "cpu.max", b"2000 999").is_ok()
            || write_attr(cg, "cpu.max", b"2000 100000 trailing").is_ok()
            || read_attr(cg, "cpu.max").unwrap_or_default().trim() != "max 100000"
        {
            return TestResult::Fail("invalid cpu.max write was accepted or mutated state");
        }
        if write_attr(cg, "cpu.idle", b"2").is_ok() {
            return TestResult::Fail("cpu.idle accepted a non-boolean value");
        }
        // cpu.stat exposes the full v2 field set; the bandwidth counters
        // are zero because no quota was spent.
        let stat = read_attr(cg, "cpu.stat").unwrap_or_default();
        for field in [
            "usage_usec",
            "user_usec",
            "system_usec",
            "nr_periods",
            "nr_throttled",
            "throttled_usec",
            "nr_bursts",
            "burst_usec",
        ] {
            if !stat.contains(field) {
                return TestResult::Fail("cpu.stat missing a required field");
            }
        }
        if !stat.contains("nr_throttled 0") || !stat.contains("throttled_usec 0") {
            return TestResult::Fail("cpu.stat throttle counters not zero");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu_nice_and_stat_fields);

// ── cpu hierarchy: effective weight/idle/max, detach restore ────────
//
// root(100) -> a(200) -> b(200): a member of b carries effective
// weight 400 (the root's default must not overwrite the leaf, the old
// attach-order bug). Rewriting the ancestor a=50 republishes the
// subtree at 100 (no last-write-wins). cpu.idle and cpu.max at both
// levels land in the published config; moving the pid back to the
// root clears it (detach restore).
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_hierarchy_effective_config() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    let root = root_dir();
    let pid: u64 = 4_100_371_101;
    let run = |root: &TcbArc<dyn DirOps>| -> Option<&'static str> {
        if write_attr(root, "cgroup.subtree_control", b"+cpu").is_err() {
            return Some("enable cpu on root failed");
        }
        let a = poll_once(root.mkdir("t_cpu_hier_a")).and_then(|r| r.ok())?;
        if write_attr(&a, "cgroup.subtree_control", b"+cpu").is_err() {
            return Some("enable cpu on a failed");
        }
        let b = poll_once(a.mkdir("t_cpu_hier_b")).and_then(|r| r.ok())?;
        if write_attr(&a, "cpu.weight", b"200").is_err()
            || write_attr(&b, "cpu.weight", b"200").is_err()
        {
            return Some("set cpu.weight failed");
        }
        if attach_pid(&b, pid).is_err() {
            return Some("attach pid to leaf failed");
        }
        // Without a config of its own a task has the default one.
        let config = || narf_scheduler::cgroup_cpu_config_for_key(pid).unwrap_or_default();
        let cfg = config();
        if cfg.weight != 400 {
            return Some("hierarchical effective weight != 400 (root overwrote leaf?)");
        }
        // Ancestor write republishes the subtree: 50 * 200 / 100 = 100.
        if write_attr(&a, "cpu.weight", b"50").is_err() {
            return Some("rewrite ancestor weight failed");
        }
        // Weight 100 with no idle/quota is the default config, which
        // publishes as a cleared key.
        if narf_scheduler::cgroup_cpu_config_for_key(pid).is_some() {
            return Some("ancestor rewrite did not republish subtree at effective 100");
        }
        if write_attr(&b, "cpu.idle", b"1").is_err()
            || write_attr(&b, "cpu.max", b"50000 100000").is_err()
            || write_attr(&a, "cpu.max", b"25000 100000").is_err()
        {
            return Some("set cpu.idle/cpu.max failed");
        }
        let cfg = config();
        if !cfg.idle {
            return Some("cpu.idle not in effective config");
        }
        let levels = narf_scheduler::cgroup::__quota_levels_for_test;
        if levels(cfg.quota) != 2 {
            return Some("ancestor+leaf cpu.max quota groups not both published");
        }
        // The one between a task and an outer limit goes, and that one stays.
        if write_attr(&b, "cpu.max", b"max").is_err() || levels(config().quota) != 1 {
            return Some("the ancestor's cpu.max did not outlive the leaf's");
        }
        if write_attr(&b, "cpu.max", b"17592186044416 100000").is_ok()
            || write_attr(&b, "cpu.max.burst", b"18446744073709552").is_ok()
            || write_attr(&b, "cpu.max.burst", b"1000").is_err()
            || write_attr(&b, "cpu.max", b"17592186044000 100000").is_ok()
            || write_attr(&b, "cpu.max.burst", b"0").is_err()
        {
            return Some("cpu.max does not end at what tg_set_cfs_bandwidth allows");
        }
        // Detach restore: moving to the root clears the config.
        if attach_pid(root, pid).is_err() {
            return Some("move pid to root failed");
        }
        if narf_scheduler::cgroup_cpu_config_for_key(pid).is_some() {
            return Some("detach to root did not restore default config");
        }
        None
    };
    let fail = run(&root);
    task_exited(pid);
    if let Some(a) = root.lookup_dir("t_cpu_hier_a") {
        let _ = poll_once(a.rmdir("t_cpu_hier_b"));
    }
    let _ = poll_once(root.rmdir("t_cpu_hier_a"));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-cpu");
    match fail {
        None => TestResult::Pass,
        Some(msg) => TestResult::Fail(msg),
    }
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_cpu_hierarchy_effective_config
);

/// `cpu.uclamp.min` and `cpu.uclamp.max`: what `cpu_uclamp_write` takes and
/// `cpu_uclamp_print` shows, and what `cpu_util_update_eff` leaves of it for the
/// tasks below.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_uclamp() -> TestResult {
    use narf_scheduler::uclamp::Limits;

    const PID: u64 = 4_100_371_104;
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpu::CpuController));
    let root = root_dir();
    let write = |dir: &TcbArc<dyn DirOps>, file: &str, text: &str| {
        dir.lookup(file)
            .and_then(|file| poll_once(file.write(0, text.as_bytes())))
            .unwrap_or(Err(FsError::NotFound))
    };
    let shows = |dir: &TcbArc<dyn DirOps>, file: &str, text: &str| {
        read_attr(dir, file).is_some_and(|got| got.trim_end() == text)
    };
    let limits = || {
        let config = narf_scheduler::cgroup_cpu_config_for_key(PID);
        config.unwrap_or_default().clamps
    };
    let result = (|| {
        write_attr(&root, "cgroup.subtree_control", b"+cpu").map_err(|()| "no cpu in the root")?;
        if root.lookup("cpu.uclamp.min").is_some() || root.lookup("cpu.uclamp.max").is_some() {
            return Err("the root cgroup has cpu.uclamp files");
        }
        let Some(Ok(outer)) = poll_once(root.mkdir("t_uclamp")) else {
            return Err("mkdir failed");
        };
        write_attr(&outer, "cgroup.subtree_control", b"+cpu").map_err(|()| "no cpu below")?;
        let Some(Ok(inner)) = poll_once(outer.mkdir("inner")) else {
            return Err("mkdir of the inner cgroup failed");
        };
        if !shows(&inner, "cpu.uclamp.min", "0.00") || !shows(&inner, "cpu.uclamp.max", "max") {
            return Err("a new cgroup asks for a clamp");
        }
        for (written, shown) in [
            ("12.34", "12.34"),
            (" 50\n", "50.00"),
            ("7.5", "7.50"),
            // Rounded to two decimals.
            ("33.335", "33.34"),
            ("33.3349", "33.33"),
            // The number that is used is rounded too, here to all of a CPU.
            ("99.99", "max"),
            ("100", "max"),
            ("0", "0.00"),
            ("max", "max"),
        ] {
            if write(&inner, "cpu.uclamp.min", written).is_err()
                || !shows(&inner, "cpu.uclamp.min", shown)
            {
                return Err("cpu.uclamp.min does not show a percentage as Linux does");
            }
        }
        for (written, error) in [
            ("100.01", FsError::OutOfRange),
            ("-1", FsError::OutOfRange),
            ("half", FsError::InvalidData),
            (".5", FsError::InvalidData),
        ] {
            if write(&inner, "cpu.uclamp.max", written) != Err(error)
                || !shows(&inner, "cpu.uclamp.max", "max")
            {
                return Err("cpu.uclamp.max took what is no percentage");
            }
        }

        attach_pid(&inner, PID).map_err(|()| "attaching the pid failed")?;
        // The inner cgroup asks for everything, and there is nothing to have.
        if limits() != Limits::NONE {
            return Err("a cgroup got a minimum that the one above it does not have");
        }
        let _ = write(&outer, "cpu.uclamp.max", "80");
        let _ = write(&outer, "cpu.uclamp.min", "50");
        if limits() != (Limits { min: 512, max: 819 }) {
            return Err("the clamps of the cgroup above do not hold its members");
        }
        // The minimum is below the maximum in the end, whatever was asked for.
        let _ = write(&outer, "cpu.uclamp.max", "25");
        if limits() != (Limits { min: 256, max: 256 }) {
            return Err("a minimum stayed above the maximum");
        }
        let _ = write(&inner, "cpu.uclamp.max", "10");
        let _ = write(&inner, "cpu.uclamp.min", "5");
        if limits() != (Limits { min: 51, max: 102 }) {
            return Err("a cgroup does not get the clamps that it may have");
        }
        write_attr(&outer, "cgroup.subtree_control", b"-cpu").map_err(|()| "-cpu failed")?;
        if limits() != (Limits { min: 256, max: 256 }) {
            return Err("a task kept the clamps of a level that is gone");
        }
        attach_pid(&root, PID).map_err(|()| "moving the pid to the root failed")?;
        if limits() != Limits::NONE || !narf_scheduler::uclamp::used() {
            return Err("a task in the root cgroup has clamps of a group");
        }
        Ok(())
    })();
    task_exited(PID);
    if let Some(outer) = root.lookup_dir("t_uclamp") {
        let _ = poll_once(outer.rmdir("inner"));
    }
    let _ = poll_once(root.rmdir("t_uclamp"));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-cpu");
    narf_scheduler::uclamp::__test_reset();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu_uclamp);

/// A task answers to the `cpu.max` of every level above it, whatever their
/// number, order in time and ratios.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_cpu_max_of_every_level() -> TestResult {
    use crate::cgroupfs::controller::{Controller, ControllerState};

    const DEPTH: usize = 8;
    const PID: u64 = 4_100_371_102;
    let controller = crate::cgroupfs::cpu::CpuController;
    let mut levels: alloc::vec::Vec<TcbArc<dyn ControllerState>> = alloc::vec::Vec::new();
    for _ in 0..DEPTH {
        levels.push(controller.new_state(levels.last().cloned()));
    }
    let limited = || {
        narf_scheduler::cgroup_cpu_config_for_key(PID).map_or(0, |config| {
            narf_scheduler::cgroup::__quota_levels_for_test(config.quota)
        })
    };
    for level in levels.iter().rev() {
        level.on_attach(PID);
    }
    let outcome = (|| {
        // The outermost last, and the least strict.
        for (count, level) in levels.iter().rev().enumerate() {
            let quota = alloc::format!("{} 100000", 50_000 + count * 1_000);
            if level.write("cpu.max", quota.as_bytes()).is_err() || limited() != count + 1 {
                return Err("a task does not answer to every cpu.max above it");
            }
        }
        let middle = levels.get(DEPTH / 2).ok_or("no level in the middle")?;
        if middle.write("cpu.max", b"max").is_err() || limited() != DEPTH - 1 {
            return Err("taking one limit away left the wrong ones");
        }
        // A limit that is set again is another group, or a task could keep the old one.
        let group = || narf_scheduler::cgroup_cpu_config_for_key(PID).map_or(0, |cfg| cfg.quota);
        let inner = levels.last().ok_or("no innermost level")?;
        let before = group();
        let again = inner.write("cpu.max", b"max").is_ok()
            && inner.write("cpu.max", b"50000 100000").is_ok();
        if !again || before == 0 || group() == 0 || group() == before {
            return Err("a limit that was set again is the group that went");
        }
        if limited() != DEPTH - 1 {
            return Err("a limit that was set again left out those above it");
        }
        Ok(())
    })();
    for level in levels.iter().rev() {
        level.on_detach(PID);
    }
    match outcome {
        Err(message) => TestResult::Fail(message),
        Ok(()) if limited() != 0 => TestResult::Fail("a detached task still has a quota group"),
        Ok(()) => TestResult::Pass,
    }
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpu_max_of_every_level);

// ── cpuset: mems round-trip + effective reflects parent when unset ──
//
// A fresh cpuset cgroup with no requested cpus/mems inherits the
// parent's effective sets, so cpuset.cpus/mems read empty while
// cpuset.cpus.effective/mems.effective are non-empty (mirror the
// parent). Writing cpuset.mems=0 (node 0 is always populated) sets both
// the requested list and a non-empty effective mems set.
#[cfg(feature = "cgroup-cpuset")]
fn smoke_cgroup_cpuset_mems_and_inherit() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::cpuset::CpuSetController));
    with_root_controller("cpuset", "t_cpuset_mems", |cg| {
        // Unset: requested lists are empty, but effective inherits the
        // parent (root = all online cpus / all memory nodes).
        let cpus = read_attr(cg, "cpuset.cpus").unwrap_or_default();
        let mems = read_attr(cg, "cpuset.mems").unwrap_or_default();
        if !cpus.trim().is_empty() || !mems.trim().is_empty() {
            return TestResult::Fail("fresh cpuset requested lists not empty");
        }
        let eff_cpus = read_attr(cg, "cpuset.cpus.effective").unwrap_or_default();
        let eff_mems = read_attr(cg, "cpuset.mems.effective").unwrap_or_default();
        if eff_cpus.trim().is_empty() || eff_mems.trim().is_empty() {
            return TestResult::Fail("effective set empty despite parent inheritance");
        }
        // Requesting one memory node — the first one the parent offers, which
        // need not be node 0 — round-trips and yields exactly that node.
        let node = eff_mems
            .trim()
            .split([',', '-'])
            .next()
            .unwrap_or("")
            .to_string();
        if node.is_empty() || write_attr(cg, "cpuset.mems", node.as_bytes()).is_err() {
            return TestResult::Fail("set cpuset.mems to a memory node failed");
        }
        if read_attr(cg, "cpuset.mems").unwrap_or_default().trim() != node {
            return TestResult::Fail("cpuset.mems did not round-trip");
        }
        let eff_after = read_attr(cg, "cpuset.mems.effective").unwrap_or_default();
        if eff_after.trim() != node {
            return TestResult::Fail("cpuset.mems.effective is not the requested node");
        }
        // Malformed cpulists are rejected, leaving requested state intact.
        if write_attr(cg, "cpuset.cpus", b"0-").is_ok() {
            return TestResult::Fail("cpuset.cpus accepted malformed list");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-cpuset")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_cpuset_mems_and_inherit);

// ── io: io.stat shape + io.max multi-field per-device parse ─────────
//
// A fresh io cgroup with no charged traffic has an empty io.stat.
// io.max parses several MAJ:MIN fields in one write and merges a later
// partial write into the same device row (v2 merge semantics); "max"
// clears a single field.
#[cfg(feature = "cgroup-io")]
fn smoke_cgroup_io_stat_and_max_merge() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::io::IoController));
    with_root_controller("io", "t_io_merge", |cg| {
        // No traffic charged in the test → io.stat is empty (well-formed).
        if !read_attr(cg, "io.stat").unwrap_or_default().is_empty() {
            return TestResult::Fail("fresh io.stat not empty");
        }
        let Some(dev) = registered_dev() else {
            // No disk to name: only the ENODEV refusal is checkable.
            return if write_attr(cg, "io.max", b"8:16 rbps=1000").is_err() {
                TestResult::Pass
            } else {
                TestResult::Fail("io.max accepted a nonexistent device")
            };
        };
        // Multi-field per-device write.
        let row = alloc::format!("{dev} rbps=1000 wbps=2000 riops=30");
        if write_attr(cg, "io.max", row.as_bytes()).is_err() {
            return TestResult::Fail("multi-field io.max write failed");
        }
        let m1 = read_attr(cg, "io.max").unwrap_or_default();
        if !m1.contains(&dev)
            || !m1.contains("rbps=1000")
            || !m1.contains("wbps=2000")
            || !m1.contains("riops=30")
        {
            return TestResult::Fail("io.max multi-field row not rendered");
        }
        // Partial write merges into the existing row: only wbps changes,
        // the others persist.
        let row = alloc::format!("{dev} wbps=9999");
        if write_attr(cg, "io.max", row.as_bytes()).is_err() {
            return TestResult::Fail("io.max merge write failed");
        }
        let m2 = read_attr(cg, "io.max").unwrap_or_default();
        if !m2.contains("wbps=9999") || !m2.contains("rbps=1000") || !m2.contains("riops=30") {
            return TestResult::Fail("io.max merge did not preserve prior fields");
        }
        // "max" clears a single field (it renders back as key=max).
        let row = alloc::format!("{dev} rbps=max");
        if write_attr(cg, "io.max", row.as_bytes()).is_err() {
            return TestResult::Fail("io.max rbps=max write failed");
        }
        let m3 = read_attr(cg, "io.max").unwrap_or_default();
        if !m3.contains("rbps=max") || !m3.contains("wbps=9999") {
            return TestResult::Fail("io.max did not clear a single field to 'max'");
        }
        // A bad field key is rejected.
        let row = alloc::format!("{dev} bogus=1");
        if write_attr(cg, "io.max", row.as_bytes()).is_ok() {
            return TestResult::Fail("io.max accepted an unknown field key");
        }
        if write_attr(cg, "io.max", dev.as_bytes()).is_ok() {
            return TestResult::Fail("io.max accepted a device with no limits");
        }
        if write_attr(cg, "io.weight", b"bogus 100").is_ok() {
            return TestResult::Fail("io.weight accepted an arbitrary prefix");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-io")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_io_stat_and_max_merge);

// ── misc: misc.max round-trip + "max" unset; misc.current shape ─────
//
// With a registered resource, misc.max round-trips a numeric limit and
// unsets it back to capacity via a "max" write (dropping the row).
// misc.current is well-formed (empty with no accounting).
#[cfg(feature = "cgroup-misc")]
fn smoke_cgroup_misc_max_unset_and_current() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::misc::MiscController));
    crate::cgroupfs::misc::register_misc_resource("t_res_b", 4096);
    with_root_controller("misc", "t_misc_unset", |cg| {
        // Linux lists every registered resource even at zero usage.
        if !read_attr(cg, "misc.current")
            .unwrap_or_default()
            .contains("t_res_b 0")
        {
            return TestResult::Fail("fresh misc.current missing zero-valued resource");
        }
        // Set a numeric limit; it round-trips as "<key> <n>".
        if write_attr(cg, "misc.max", b"t_res_b 512").is_err() {
            return TestResult::Fail("set misc.max failed");
        }
        if !read_attr(cg, "misc.max")
            .unwrap_or_default()
            .contains("t_res_b 512")
        {
            return TestResult::Fail("misc.max did not round-trip");
        }
        // Writing "max" unsets the limit and renders the Linux `key max`
        // row rather than hiding the registered resource.
        if write_attr(cg, "misc.max", b"t_res_b max").is_err() {
            return TestResult::Fail("misc.max 'max' unset failed");
        }
        if !read_attr(cg, "misc.max")
            .unwrap_or_default()
            .contains("t_res_b max")
        {
            return TestResult::Fail("misc.max did not render 'max' after unset");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-misc")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_misc_max_unset_and_current
);

// ── psi: every axis is PSI-shaped (some + full lines) ───────────────
//
// Each pressure file (cpu/memory/io) begins with a `some avg10=` line;
// all three also carry a `full` line in NARF's renderer, matching the
// v2 wire format userspace parsers expect.
#[cfg(feature = "cgroup-psi")]
fn smoke_cgroup_psi_shape_all_axes() -> TestResult {
    if !narf_scheduler::psi::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    let root = root_dir();
    let cg = match poll_once(root.mkdir("t_psi_shape")) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let axes = ["cpu.pressure", "memory.pressure", "io.pressure"];
    let mut ok = true;
    for axis in axes {
        let body = read_attr(&cg, axis).unwrap_or_default();
        // PSI-shaped: leading `some avg10=`, and a `full` line present.
        if !body.starts_with("some avg10=") || !body.contains("full avg10=") {
            ok = false;
            break;
        }
        // The trigger-write path is not yet supported (read-only).
        if write_attr(&cg, axis, b"some 150000 1000000").is_ok() {
            ok = false;
            break;
        }
    }
    let _ = poll_once(root.rmdir("t_psi_shape"));
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("a pressure axis was not PSI-shaped / was writable")
    }
}
#[cfg(feature = "cgroup-psi")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_psi_shape_all_axes);

// ── psi: a member's stall shows in its cgroup and every ancestor ─────

/// The `total=` of the `tag` line of a pressure file.
#[cfg(feature = "cgroup-psi")]
fn psi_total(body: &str, tag: &str) -> Option<u64> {
    body.lines()
        .find(|l| l.starts_with(tag))?
        .split_whitespace()
        .find_map(|t| t.strip_prefix("total="))?
        .parse()
        .ok()
}

/// A process placed in a nested cgroup has its memory stall counted in
/// that cgroup's and its parent's `memory.pressure`, and not in a sibling's.
#[cfg(feature = "cgroup-psi")]
fn smoke_cgroup_psi_member_stall_counts() -> TestResult {
    if !narf_scheduler::psi::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    use crate::cgroupfs::attach_by_path;
    use narf_scheduler::psi::{set_process_groups, PsiTask};
    let root = root_dir();
    let Some(Ok(parent)) = poll_once(root.mkdir("t_psi_p")) else {
        return TestResult::Fail("mkdir t_psi_p failed");
    };
    let (Some(Ok(child)), Some(Ok(sibling))) = (
        poll_once(parent.mkdir("t_psi_c")),
        poll_once(parent.mkdir("t_psi_s")),
    ) else {
        let _ = poll_once(root.rmdir("t_psi_p"));
        return TestResult::Fail("mkdir under t_psi_p failed");
    };
    let pid: u64 = 3_300_000_090;
    let placed = attach_by_path("/t_psi_p/t_psi_c", pid).is_ok();

    // 20 ms reclaiming on the CPU, as `park_until_reclaim` would count it.
    let task = PsiTask::new();
    task.__test_bind(pid);
    task.__test_arrive(0);
    task.__test_memstall(true);
    let end = narf_time::monotonic_ns() + 20_000_000;
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
    task.__test_memstall(false);

    let mem = |d: &TcbArc<dyn DirOps>| read_attr(d, "memory.pressure").unwrap_or_default();
    let (c, p, s) = (mem(&child), mem(&parent), mem(&sibling));
    task.__test_exit();
    task_exited(pid);
    set_process_groups(pid, None);
    let _ = poll_once(parent.rmdir("t_psi_c"));
    let _ = poll_once(parent.rmdir("t_psi_s"));
    let _ = poll_once(root.rmdir("t_psi_p"));

    let counted = |b: &str| {
        let some = psi_total(b, "some").unwrap_or(0);
        let full = psi_total(b, "full").unwrap_or(0);
        (15_000..=200_000).contains(&some) && (15_000..=200_000).contains(&full)
    };
    if !placed {
        TestResult::Fail("attach to t_psi_p/t_psi_c failed")
    } else if !counted(&c) {
        TestResult::Fail("a member's 20 ms memstall is not in its cgroup's memory.pressure")
    } else if !counted(&p) {
        TestResult::Fail("a member's 20 ms memstall is not in the parent's memory.pressure")
    } else if psi_total(&s, "some") != Some(0) {
        TestResult::Fail("a sibling cgroup counted another cgroup's stall")
    } else {
        TestResult::Pass
    }
}
#[cfg(feature = "cgroup-psi")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_psi_member_stall_counts);

/// `cgroup.pressure` 0 hides a cgroup's pressure files and stops counting
/// its members' stalls there, while its parent still counts them; 1 brings
/// the files back.
#[cfg(feature = "cgroup-psi")]
fn smoke_cgroup_pressure_off_stops_accounting() -> TestResult {
    if !narf_scheduler::psi::enabled() {
        return TestResult::Skip("PSI accounting is switched off (psi=0)");
    }
    use crate::cgroupfs::attach_by_path;
    use narf_scheduler::psi::{set_process_groups, PsiTask};
    let root = root_dir();
    let Some(Ok(parent)) = poll_once(root.mkdir("t_psi_off_p")) else {
        return TestResult::Fail("mkdir t_psi_off_p failed");
    };
    let Some(Ok(child)) = poll_once(parent.mkdir("t_psi_off_c")) else {
        let _ = poll_once(root.rmdir("t_psi_off_p"));
        return TestResult::Fail("mkdir t_psi_off_c failed");
    };
    let pid: u64 = 3_300_000_091;
    let placed = attach_by_path("/t_psi_off_p/t_psi_off_c", pid).is_ok();
    let off = write_attr(&child, "cgroup.pressure", b"0").is_ok();
    let hidden = child.lookup("memory.pressure").is_none()
        && !enumerate_has(&child, "memory.pressure", FileType::File);

    let task = PsiTask::new();
    task.__test_bind(pid);
    task.__test_arrive(0);
    task.__test_memstall(true);
    let end = narf_time::monotonic_ns() + 20_000_000;
    while narf_time::monotonic_ns() < end {
        core::hint::spin_loop();
    }
    task.__test_memstall(false);

    let on = write_attr(&child, "cgroup.pressure", b"1").is_ok();
    let mem = |d: &TcbArc<dyn DirOps>| read_attr(d, "memory.pressure").unwrap_or_default();
    let (c, p) = (mem(&child), mem(&parent));
    task.__test_exit();
    task_exited(pid);
    set_process_groups(pid, None);
    let _ = poll_once(parent.rmdir("t_psi_off_c"));
    let _ = poll_once(root.rmdir("t_psi_off_p"));

    let parent_total = psi_total(&p, "some").unwrap_or(0);
    if !placed || !off || !on {
        TestResult::Fail("setting up the cgroup.pressure toggle failed")
    } else if !hidden {
        TestResult::Fail("cgroup.pressure 0 left memory.pressure visible")
    } else if psi_total(&c, "some") != Some(0) {
        TestResult::Fail("a stall counted in a cgroup with cgroup.pressure 0")
    } else if !(15_000..=200_000).contains(&parent_total) {
        TestResult::Fail("the parent stopped counting under a child's cgroup.pressure 0")
    } else {
        TestResult::Pass
    }
}
#[cfg(feature = "cgroup-psi")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_pressure_off_stops_accounting
);

// ── core: cgroup.type default + domain→threaded transition ──────────
//
// A fresh non-root cgroup reads cgroup.type as "domain". Writing
// "threaded" transitions it (the only accepted write); any other value
// is rejected.
fn smoke_cgroup_type_threaded() -> TestResult {
    let root = root_dir();
    let name = "t_type";
    let pid = 3_300_000_070;
    let cg = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let fail = |msg: &'static str| -> TestResult {
        let _ = poll_once(root_dir().rmdir(name));
        TestResult::Fail(msg)
    };
    if read_attr(&cg, "cgroup.type").unwrap_or_default().trim() != "domain" {
        return fail("fresh cgroup.type not 'domain'");
    }
    // A junk write is rejected, leaving the type unchanged.
    if write_attr(&cg, "cgroup.type", b"bogus").is_ok() {
        return fail("cgroup.type accepted a junk value");
    }
    if read_attr(&cg, "cgroup.type").unwrap_or_default().trim() != "domain" {
        return fail("rejected cgroup.type write mutated the type");
    }
    // Linux refuses the transition while this cgroup or its descendants are
    // populated. The failed write must leave the type unchanged.
    if attach_pid(&cg, pid).is_err() {
        return fail("could not populate cgroup for threaded rejection test");
    }
    if write_attr(&cg, "cgroup.type", b"threaded").is_ok() {
        task_exited(pid);
        return fail("populated cgroup became threaded");
    }
    task_exited(pid);
    if read_attr(&cg, "cgroup.type").unwrap_or_default().trim() != "domain" {
        return fail("failed populated transition mutated cgroup.type");
    }
    // The domain→threaded transition is accepted and reads back.
    if write_attr(&cg, "cgroup.type", b"threaded").is_err() {
        return fail("cgroup.type 'threaded' transition rejected");
    }
    if read_attr(&cg, "cgroup.type").unwrap_or_default().trim() != "threaded" {
        return fail("cgroup.type did not become 'threaded'");
    }
    if write_attr(&cg, "cgroup.kill", b"1").is_ok() {
        return fail("cgroup.kill accepted a threaded cgroup");
    }
    let _ = poll_once(root.rmdir(name));
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_type_threaded);

// ── core: cgroup.freeze toggles this cgroup's own events `frozen` ────
//
// A cgroup's own cgroup.freeze write flips the `frozen` field of its own
// cgroup.events (self-frozen ⇒ effective-frozen), and thawing clears it.
// Complements smoke_cgroup_freeze_effective (which tests the ANCESTOR
// propagation path) by exercising the self-freeze path in isolation.
fn smoke_cgroup_freeze_self_events() -> TestResult {
    let root = root_dir();
    let name = "t_frz_self";
    let cg = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let cleanup = || {
        let root = root_dir();
        if let Some(cg) = root.lookup_dir(name) {
            let _ = write_attr(&cg, "cgroup.freeze", b"0");
        }
        let _ = poll_once(root.rmdir(name));
    };
    // Fresh: not frozen.
    let ev0 = read_attr(&cg, "cgroup.events").unwrap_or_default();
    if !ev0.contains("frozen 0") {
        cleanup();
        return TestResult::Fail("fresh cgroup.events not 'frozen 0'");
    }
    // Freeze self: own freeze reads 1 and events reports frozen 1.
    if write_attr(&cg, "cgroup.freeze", b"1").is_err() {
        cleanup();
        return TestResult::Fail("self cgroup.freeze=1 failed");
    }
    if read_attr(&cg, "cgroup.freeze").unwrap_or_default().trim() != "1"
        || !read_attr(&cg, "cgroup.events")
            .unwrap_or_default()
            .contains("frozen 1")
    {
        cleanup();
        return TestResult::Fail("self-freeze not reflected in freeze/events");
    }
    // A non-0/1 freeze write is rejected.
    if write_attr(&cg, "cgroup.freeze", b"2").is_ok() {
        cleanup();
        return TestResult::Fail("cgroup.freeze accepted a non-0/1 value");
    }
    // Thaw: events falls back to frozen 0.
    if write_attr(&cg, "cgroup.freeze", b"0").is_err() {
        cleanup();
        return TestResult::Fail("self cgroup.freeze=0 failed");
    }
    let ev1 = read_attr(&cg, "cgroup.events").unwrap_or_default();
    let _ = poll_once(root.rmdir(name));
    if ev1.contains("frozen 1") {
        return TestResult::Fail("cgroup stayed frozen after self-thaw");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_freeze_self_events);

// ── core: subtree_control delegates controllers to children ─────────
//
// Enabling a controller on a parent's cgroup.subtree_control makes it
// appear in a child's cgroup.controllers (delegation), materializes the
// controller's interface files on the child, and materializes them ONLY
// while enabled (disabling removes them from a freshly-created child).
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_subtree_control_delegates() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    let root = root_dir();
    let name = "t_deleg";
    // Before enabling on the root, a fresh child has no pids files.
    let cleanup = || {
        let root = root_dir();
        if let Some(p) = root.lookup_dir(name) {
            let _ = poll_once(p.rmdir("child"));
        }
        let _ = poll_once(root.rmdir(name));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
    };
    // Top-down constraint (cgroup v2): a controller must be in this
    // cgroup's own `cgroup.controllers` before it can be enabled in its
    // subtree_control. For a direct child of root, that means the
    // controller must first be enabled in the root's subtree_control.
    if write_attr(&root, "cgroup.subtree_control", b"+pids").is_err() {
        return TestResult::Fail("+pids on root rejected");
    }
    let parent = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => {
            let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
            return TestResult::Fail("mkdir parent failed");
        }
    };
    // Enable pids on the parent's subtree_control; readback lists it.
    if write_attr(&parent, "cgroup.subtree_control", b"+pids").is_err() {
        cleanup();
        return TestResult::Fail("+pids on parent rejected");
    }
    if !read_attr(&parent, "cgroup.subtree_control")
        .unwrap_or_default()
        .contains("pids")
    {
        cleanup();
        return TestResult::Fail("subtree_control readback missing pids");
    }
    // A child created now sees pids in cgroup.controllers and carries the
    // controller's interface files.
    let child = match poll_once(parent.mkdir("child")) {
        Some(Ok(c)) => c,
        _ => {
            cleanup();
            return TestResult::Fail("mkdir child failed");
        }
    };
    if !read_attr(&child, "cgroup.controllers")
        .unwrap_or_default()
        .contains("pids")
    {
        cleanup();
        return TestResult::Fail("child cgroup.controllers missing delegated pids");
    }
    if child.lookup("pids.max").is_none() || child.lookup("pids.current").is_none() {
        cleanup();
        return TestResult::Fail("child missing delegated pids interface files");
    }
    cleanup();
    TestResult::Pass
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_subtree_control_delegates
);

// ── Linux kernfs metadata + async enumeration parity ────────────────

fn smoke_cgroup_kernfs_metadata_and_async_readdir() -> TestResult {
    let root = root_dir();
    let first = match root.lookup("cgroup.procs") {
        Some(file) => file,
        None => return TestResult::Fail("root missing cgroup.procs"),
    };
    let second = match root.lookup("cgroup.procs") {
        Some(file) => file,
        None => return TestResult::Fail("second cgroup.procs lookup failed"),
    };
    let stat = first.stat();
    if first.ino() == 0 || first.ino() != second.ino() {
        return TestResult::Fail("cgroup attribute inode is zero or unstable");
    }
    if stat.size != 0 || stat.mode.perms != 0o644 {
        return TestResult::Fail("cgroup.procs metadata does not match kernfs");
    }

    let name = "t_kernfs_meta";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(child)) => child,
        _ => return TestResult::Fail("metadata test mkdir failed"),
    };
    let kill = match child.lookup("cgroup.kill") {
        Some(file) => file,
        None => {
            let _ = poll_once(root.rmdir(name));
            return TestResult::Fail("child missing cgroup.kill");
        }
    };
    if kill.stat().size != 0 || kill.stat().mode.perms != 0o200 {
        let _ = poll_once(root.rmdir(name));
        return TestResult::Fail("cgroup.kill is not a write-only kernfs file");
    }

    let entries = match poll_once(child.enumerate_async(0, 256)) {
        Some(Ok(entries)) => entries,
        _ => {
            let _ = poll_once(root.rmdir(name));
            return TestResult::Fail("cgroup async enumeration failed");
        }
    };
    let has_local = entries
        .iter()
        .any(|(entry, ty)| entry == "cgroup.stat.local" && *ty == FileType::File)
        && entries
            .iter()
            .any(|(entry, ty)| entry == "cpu.stat.local" && *ty == FileType::File);
    let _ = poll_once(root.rmdir(name));
    if !has_local {
        return TestResult::Fail("async enumeration omitted Linux local-stat files");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_kernfs_metadata_and_async_readdir
);

// ── subtree_control ordering + top-down disable constraint ─────────

#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_subtree_control_order_and_dependency() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    let root = root_dir();
    let parent_name = "t_sc_order";
    let cleanup = || {
        let root = root_dir();
        if let Some(parent) = root.lookup_dir(parent_name) {
            if let Some(child) = parent.lookup_dir("child") {
                let _ = write_attr(&child, "cgroup.subtree_control", b"-pids");
            }
            let _ = poll_once(parent.rmdir("child"));
            let _ = write_attr(&parent, "cgroup.subtree_control", b"-pids");
        }
        let _ = poll_once(root.rmdir(parent_name));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
    };

    // Last token wins, matching Linux's ordered enable/disable masks.
    if write_attr(&root, "cgroup.subtree_control", b"-pids +pids").is_err()
        || !read_attr(&root, "cgroup.subtree_control")
            .unwrap_or_default()
            .contains("pids")
    {
        cleanup();
        return TestResult::Fail("ordered -pids +pids did not enable pids");
    }
    let parent = match poll_once(root.mkdir(parent_name)) {
        Some(Ok(parent)) => parent,
        _ => {
            cleanup();
            return TestResult::Fail("subtree ordering mkdir failed");
        }
    };
    if write_attr(&parent, "cgroup.subtree_control", b"+pids").is_err() {
        cleanup();
        return TestResult::Fail("parent +pids failed");
    }
    let child = match poll_once(parent.mkdir("child")) {
        Some(Ok(child)) => child,
        _ => {
            cleanup();
            return TestResult::Fail("subtree ordering child mkdir failed");
        }
    };
    if write_attr(&child, "cgroup.subtree_control", b"+pids").is_err() {
        cleanup();
        return TestResult::Fail("child +pids failed");
    }
    if write_attr(&parent, "cgroup.subtree_control", b"-pids").is_ok() {
        cleanup();
        return TestResult::Fail("disabled controller still delegated by child");
    }

    // Once the child stops delegating, the parent's disable succeeds. A
    // repeated + then - write must finish disabled.
    if write_attr(&child, "cgroup.subtree_control", b"-pids").is_err()
        || write_attr(&parent, "cgroup.subtree_control", b"+pids -pids").is_err()
        || read_attr(&parent, "cgroup.subtree_control")
            .unwrap_or_default()
            .contains("pids")
    {
        cleanup();
        return TestResult::Fail("ordered +pids -pids did not disable pids");
    }
    cleanup();
    TestResult::Pass
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_subtree_control_order_and_dependency
);

// ── root-only/non-root-only controller-file placement ───────────────

#[cfg(all(feature = "cgroup-misc", feature = "cgroup-pids"))]
fn smoke_cgroup_root_controller_file_placement() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::misc::MiscController));
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    crate::cgroupfs::misc::register_misc_resource("t_root_capacity", 77);
    let root = root_dir();

    if root.lookup("pids.max").is_some() || root.lookup("misc.max").is_some() {
        return TestResult::Fail("non-root controller file leaked onto root");
    }
    if !read_attr(&root, "misc.capacity")
        .unwrap_or_default()
        .contains("t_root_capacity 77")
    {
        return TestResult::Fail("root missing misc.capacity");
    }
    if !read_attr(&root, "misc.current")
        .unwrap_or_default()
        .contains("t_root_capacity 0")
    {
        return TestResult::Fail("root missing zero-valued misc.current resource");
    }
    TestResult::Pass
}
#[cfg(all(feature = "cgroup-misc", feature = "cgroup-pids"))]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_root_controller_file_placement
);

// ── sibling cgroup-namespace path projection ────────────────────────

fn smoke_cgroup_namespace_sibling_relative_path() -> TestResult {
    use crate::cgroupfs::{proc_pid_cgroup, unshare_cgroup_ns};

    let root = root_dir();
    let reader_group = match poll_once(root.mkdir("t_ns_reader")) {
        Some(Ok(group)) => group,
        _ => return TestResult::Fail("reader cgroup mkdir failed"),
    };
    let target_group = match poll_once(root.mkdir("t_ns_target")) {
        Some(Ok(group)) => group,
        _ => {
            let _ = poll_once(root.rmdir("t_ns_reader"));
            return TestResult::Fail("target cgroup mkdir failed");
        }
    };
    let nested = match poll_once(target_group.mkdir("nested")) {
        Some(Ok(group)) => group,
        _ => {
            let _ = poll_once(root.rmdir("t_ns_target"));
            let _ = poll_once(root.rmdir("t_ns_reader"));
            return TestResult::Fail("target nested cgroup mkdir failed");
        }
    };
    let reader = 3_300_000_080;
    let target = 3_300_000_081;
    if attach_pid(&reader_group, reader).is_err() || attach_pid(&nested, target).is_err() {
        task_exited(reader);
        task_exited(target);
        let _ = poll_once(target_group.rmdir("nested"));
        let _ = poll_once(root.rmdir("t_ns_target"));
        let _ = poll_once(root.rmdir("t_ns_reader"));
        return TestResult::Fail("namespace test membership setup failed");
    }
    unshare_cgroup_ns(reader);
    let rendered = proc_pid_cgroup(target, reader);

    task_exited(reader);
    task_exited(target);
    let _ = poll_once(target_group.rmdir("nested"));
    let _ = poll_once(root.rmdir("t_ns_target"));
    let _ = poll_once(root.rmdir("t_ns_reader"));
    if rendered == b"0::/../t_ns_target/nested\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("sibling cgroup namespace path was not relative")
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_namespace_sibling_relative_path
);

/// cgroup DELEGATION: a cgroup directory and its individual attribute files
/// must accept and persist a chown.
///
/// This is what systemd's `cg_set_access()` does when starting
/// `user@UID.service`: it chowns the user's subtree — the directory first,
/// then `cgroup.procs` / `cgroup.subtree_control` / `cgroup.threads`
/// INDIVIDUALLY — so the unprivileged `systemd --user` can manage its own
/// cgroups. Linux tracks ownership per kernfs node (`cgroup_mkdir` stamps
/// the creator, `cgroup_kn_set_ugid` applies later chowns).
///
/// Both halves failed differently before, and both were fatal to delegation:
///   * the `DirOps::set_dir_owners` default is an EMPTY BODY returning Ok,
///     so a directory chown was silently discarded — it "succeeded" and the
///     directory still read back root-owned;
///   * the `FileOps::set_owners` default returns `Unsupported`, so chowning
///     an attribute file was rejected outright.
///
/// Live symptom: `user@1000.service` exited 219/EXIT_CGROUP, so no user
/// manager existed, `org.freedesktop.systemd1` was "not provided by any
/// .service files", and every Plasma systemd user unit fell back to D-Bus
/// activation and timed out.
fn smoke_cgroup_delegation_chown_persists() -> TestResult {
    let root = root_dir();
    let group = match poll_once(root.mkdir("t_delegate")) {
        Some(Ok(group)) => group,
        _ => return TestResult::Fail("delegation cgroup mkdir failed"),
    };

    // A freshly created cgroup is root-owned (kernfs default).
    if group.dir_owners() != (0, 0) {
        let _ = poll_once(root.rmdir("t_delegate"));
        return TestResult::Fail("a new cgroup directory was not root-owned");
    }

    // Directory chown must PERSIST, not be silently swallowed.
    group.set_dir_owners(1000, 1000);
    if group.dir_owners() != (1000, 1000) {
        let _ = poll_once(root.rmdir("t_delegate"));
        return TestResult::Fail("cgroup directory chown did not persist");
    }

    // Each attribute file is chowned separately by cg_set_access().
    // memory.pressure is served by a DIFFERENT FileOps impl (PsiFile) than
    // the other attribute files (CgroupAttrFile). Covering only the latter
    // left every *.pressure file rejecting chown, which still aborted
    // delegation — so the pressure file is in this loop deliberately.
    for name in ["cgroup.procs", "cgroup.subtree_control", "memory.pressure"] {
        let file = match group.lookup(name) {
            Some(f) => f,
            None => {
                let _ = poll_once(root.rmdir("t_delegate"));
                return TestResult::Fail("cgroup attribute file missing");
            }
        };
        // A file belongs to who made the cgroup
        // (smoke_cgroup_new_child_files_inherit_creator), and a chown of the
        // directory leaves it there.
        if file.owners() != (0, 0) {
            let _ = poll_once(root.rmdir("t_delegate"));
            return TestResult::Fail("a chown of the directory changed a file's owner");
        }
        match poll_once(file.set_owners(1000, 1000)) {
            Some(Ok(())) => {}
            _ => {
                let _ = poll_once(root.rmdir("t_delegate"));
                return TestResult::Fail("cgroup attribute file rejected chown");
            }
        }
        if file.owners() != (1000, 1000) {
            let _ = poll_once(root.rmdir("t_delegate"));
            return TestResult::Fail("cgroup attribute file chown did not persist");
        }
    }

    // Per-file, not per-cgroup: chowning one attribute file must not move a
    // sibling that cg_set_access() leaves alone. Use a uid DISTINCT from both
    // the directory owner and the loop above, so this detects real leakage
    // rather than the legitimate inherit-from-creator default (comparing
    // against (0,0) here would just re-test inheritance and fail).
    const LEAK_UID: u32 = 4242;
    if let Some(f) = group.lookup("cgroup.procs") {
        let _ = poll_once(f.set_owners(LEAK_UID, LEAK_UID));
    }
    if let Some(sib) = group.lookup("cgroup.events") {
        if sib.owners() == (LEAK_UID, LEAK_UID) {
            let _ = poll_once(root.rmdir("t_delegate"));
            return TestResult::Fail("chown leaked across cgroup attribute files");
        }
    }

    let _ = poll_once(root.rmdir("t_delegate"));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_delegation_chown_persists
);

/// Delegation adjusts a subtree with systemd's `fchmod_and_chown()`, which
/// CHMODS FIRST and then chowns. With `FileOps::set_perms` left at its
/// `Unsupported` default every cgroup chmod returned ENOTSUP, the chown was
/// never reached, and systemd reported it as "Failed to adjust ownership of
/// '<path>': Operation not supported" — naming ownership for what was really
/// a mode failure, which is why fixing `set_owners` alone did not clear it.
///
/// Covers all THREE object kinds, because they are three separate impls and
/// fixing a subset is exactly how the ownership work stayed incomplete twice:
/// the directory (`CgroupDir`), an ordinary attribute file
/// (`CgroupAttrFile`), and a pressure file (`PsiFile`).
///
/// Linux ref: cgroupfs is kernfs-backed and `kernfs_iop_setattr` accepts
/// mode changes.
fn smoke_cgroup_delegation_chmod_persists() -> TestResult {
    let root = root_dir();
    let group = match poll_once(root.mkdir("t_chmod")) {
        Some(Ok(group)) => group,
        _ => return TestResult::Fail("chmod cgroup mkdir failed"),
    };

    // Directory: kernfs default is 0755, and a chmod must persist.
    if group.dir_mode() != 0o755 {
        let _ = poll_once(root.rmdir("t_chmod"));
        return TestResult::Fail("a new cgroup directory was not 0755");
    }
    match poll_once(group.set_dir_mode_async(0o700)) {
        Some(Ok(())) => {}
        _ => {
            let _ = poll_once(root.rmdir("t_chmod"));
            return TestResult::Fail("cgroup directory rejected chmod");
        }
    }
    if group.dir_mode() != 0o700 {
        let _ = poll_once(root.rmdir("t_chmod"));
        return TestResult::Fail("cgroup directory chmod did not persist");
    }

    for name in ["cgroup.procs", "cgroup.subtree_control", "memory.pressure"] {
        let file = match group.lookup(name) {
            Some(f) => f,
            None => {
                let _ = poll_once(root.rmdir("t_chmod"));
                return TestResult::Fail("cgroup attribute file missing");
            }
        };
        // The chmod itself must be ACCEPTED — returning Unsupported here is
        // the exact defect, and it is what systemd trips over.
        match poll_once(file.set_perms(0o600)) {
            Some(Ok(())) => {}
            _ => {
                let _ = poll_once(root.rmdir("t_chmod"));
                return TestResult::Fail("cgroup attribute file rejected chmod");
            }
        }
        // ...and it must round-trip through stat(), not be swallowed.
        if file.stat().mode.perms != 0o600 {
            let _ = poll_once(root.rmdir("t_chmod"));
            return TestResult::Fail("cgroup attribute file chmod did not persist");
        }
    }

    // Per-file, not per-cgroup: chmod of one file must not move a sibling.
    if let Some(sib) = group.lookup("cgroup.events") {
        if sib.stat().mode.perms == 0o600 {
            let _ = poll_once(root.rmdir("t_chmod"));
            return TestResult::Fail("chmod leaked across cgroup attribute files");
        }
    }

    let _ = poll_once(root.rmdir("t_chmod"));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_delegation_chmod_persists
);

/// A new cgroup's interface files belong to whoever CREATED the cgroup, not
/// to root. Linux stamps them in `cgroup_mkdir` via `cgroup_kn_set_ugid`.
///
/// This is load-bearing one level below `user@UID.service`: the unprivileged
/// `systemd --user` makes a cgroup per unit and then writes its own pid into
/// that cgroup's `cgroup.procs`. With the files reporting root/0644 the
/// manager landed in the "other" triplet (read-only), `open(O_WRONLY)` was
/// refused, and every user unit — including `dbus-broker.service`, hence the
/// whole session bus — died 219/EXIT_CGROUP.
fn smoke_cgroup_new_child_files_inherit_creator() -> TestResult {
    let root = root_dir();
    // Everything below must follow from the mkdir alone — no explicit per-file
    // chown.
    let group = match as_user(|| poll_once(root.mkdir("t_creator"))) {
        Some(Ok(group)) => group,
        _ => return TestResult::Fail("creator cgroup mkdir failed"),
    };
    if group.dir_owners() != (USER_ID, USER_ID) {
        let _ = poll_once(root.rmdir("t_creator"));
        return TestResult::Fail("a new cgroup does not belong to its creator");
    }

    for name in ["cgroup.procs", "cgroup.subtree_control", "memory.pressure"] {
        let file = match group.lookup(name) {
            Some(f) => f,
            None => {
                let _ = poll_once(root.rmdir("t_creator"));
                return TestResult::Fail("cgroup attribute file missing");
            }
        };
        if file.owners() != (1000, 1000) {
            let _ = poll_once(root.rmdir("t_creator"));
            return TestResult::Fail("new cgroup file did not inherit the creator");
        }
    }

    // An explicit chown must still WIN over the inherited default, or
    // cg_set_access() could not hand a single file to a different uid.
    if let Some(f) = group.lookup("cgroup.procs") {
        match poll_once(f.set_owners(0, 0)) {
            Some(Ok(())) => {}
            _ => {
                let _ = poll_once(root.rmdir("t_creator"));
                return TestResult::Fail("explicit chown rejected");
            }
        }
        if f.owners() != (0, 0) {
            let _ = poll_once(root.rmdir("t_creator"));
            return TestResult::Fail("explicit chown did not override inheritance");
        }
    }

    // The ROOT cgroup stays root-owned — inheritance must not hand the whole
    // hierarchy to the last uid that created something.
    if let Some(f) = root.lookup("cgroup.procs") {
        if f.owners() != (0, 0) {
            let _ = poll_once(root.rmdir("t_creator"));
            return TestResult::Fail("root cgroup files stopped being root-owned");
        }
    }

    let _ = poll_once(root.rmdir("t_creator"));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_new_child_files_inherit_creator
);

/// A `populated` transition must emit inotify `IN_MODIFY` on
/// `cgroup.events` — for the cgroup AND every ancestor.
///
/// systemd learns that a service's cgroup has settled ONLY through
/// `inotify_add_watch(fd, "<cgroup>/cgroup.events", IN_MODIFY)`
/// (systemd `src/core/cgroup.c`), re-reading `populated` from
/// `unit_check_cgroup_events()`. It never poll()s the file.
///
/// NARF signalled the transition with a `POLLPRI` generation bump only.
/// Every other IN_MODIFY here originates on a userspace write path
/// (sys_write/sys_truncate → notify_modify_*), but this transition is
/// kernel-side — a task entering or leaving the cgroup — so nothing on
/// that path ever ran and systemd was never told.
///
/// Measured consequence: a `Type=forking` unit's start job never
/// completes. `plasma-kcminit.service` sat in `start running` with no
/// process alive, holding 20 other Plasma jobs in `waiting`; kwin
/// composited an empty scene and KDE showed a black screen. This is not
/// KDE-specific — it blocks any Type=forking unit without PIDFile=.
///
/// Ancestors are asserted because systemd watches every cgroup directory
/// it manages, not just the leaf, and `notify_events()` already walks up:
/// a fix that fired only for the emptied cgroup would still hang the
/// parent slice's job.
fn smoke_cgroup_events_emits_inotify_modify() -> TestResult {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    static HITS: AtomicUsize = AtomicUsize::new(0);
    static SAW_CHILD: AtomicUsize = AtomicUsize::new(0);
    static SAW_ROOT: AtomicUsize = AtomicUsize::new(0);
    // The directories, by inode number.
    static CHILD: AtomicU64 = AtomicU64::new(0);
    static ROOT: AtomicU64 = AtomicU64::new(0);

    fn record(file: &crate::ModifiedFile<'_>) {
        HITS.fetch_add(1, Ordering::AcqRel);
        if file.name != "cgroup.events" || file.inodes != crate::shared_inodes::CGROUP2 {
            return;
        }
        if file.dir == CHILD.load(Ordering::Acquire) {
            SAW_CHILD.fetch_add(1, Ordering::AcqRel);
        }
        // The ancestor watched is an intermediate cgroup this test CREATES,
        // not the global root. `populated` means "this cgroup or any
        // descendant has a live process", so the root's value legitimately
        // does not transition when some OTHER test has left a pid attached
        // anywhere in the tree — and not emitting IN_MODIFY is then correct
        // Linux behaviour, not a bug. Watching the root made this test pass
        // alone and fail in the full suite purely on test ordering.
        if file.dir == ROOT.load(Ordering::Acquire) {
            SAW_ROOT.fetch_add(1, Ordering::AcqRel);
        }
    }

    HITS.store(0, Ordering::Release);
    SAW_CHILD.store(0, Ordering::Release);
    SAW_ROOT.store(0, Ordering::Release);
    crate::set_modify_notifier(record);

    let root = root_dir();
    let _ = poll_once(root.rmdir("t_evt_p/t_evt"));
    let _ = poll_once(root.rmdir("t_evt_p"));
    let parent = match poll_once(root.mkdir("t_evt_p")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_evt_p failed"),
    };
    let child = match poll_once(parent.mkdir("t_evt")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir t_evt_p/t_evt failed"),
    };

    CHILD.store(child.ino(), Ordering::Release);
    ROOT.store(parent.ino(), Ordering::Release);

    // Empty → populated.
    const PID: u64 = 909_101;
    if attach_pid(&child, PID).is_err() {
        let _ = poll_once(parent.rmdir("t_evt"));
        let _ = poll_once(root.rmdir("t_evt_p"));
        return TestResult::Fail("attaching pid to t_evt failed");
    }
    let after_attach = SAW_CHILD.load(Ordering::Acquire);
    let root_after_attach = SAW_ROOT.load(Ordering::Acquire);

    // Populated → empty. This is the edge systemd waits on for a
    // Type=forking service, so it is the one that must not be lost.
    wait_for_notify_interval();
    task_exited(PID);
    let after_exit = SAW_CHILD.load(Ordering::Acquire);
    let root_after_exit = SAW_ROOT.load(Ordering::Acquire);

    let _ = poll_once(parent.rmdir("t_evt"));
    let _ = poll_once(root.rmdir("t_evt_p"));

    if after_attach == 0 {
        return TestResult::Fail(
            "no IN_MODIFY on t_evt/cgroup.events when the cgroup became populated",
        );
    }
    if after_exit <= after_attach {
        return TestResult::Fail(
            "no IN_MODIFY on t_evt/cgroup.events when the cgroup emptied — \
             this is the edge a Type=forking start job waits on",
        );
    }
    if root_after_attach == 0 || root_after_exit <= root_after_attach {
        return TestResult::Fail(
            "ancestor cgroup.events did not get IN_MODIFY; systemd watches every \
             cgroup it manages, not just the leaf",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_events_emits_inotify_modify
);

/// A mount made in a cgroup namespace starts at the namespace's root, and a
/// change of a `cgroup.events` below it is told once, by the file's inode, which
/// every mount shows. A mount outlives its root's `rmdir`, but nothing is made in
/// that cgroup any more.
fn smoke_cgroup_namespace_mount_root_and_events() -> TestResult {
    use crate::cgroupfs::{cgroup_namespace_of, unshare_cgroup_ns};
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    static SEEN: AtomicUsize = AtomicUsize::new(0);
    static INNER: AtomicU64 = AtomicU64::new(0);
    const READER: u64 = 3_300_000_721;
    const PID: u64 = 3_300_000_722;
    const POINT: &str = "/t-cgroup-pivot/sys/fs/cgroup";

    fn record(file: &crate::ModifiedFile<'_>) {
        if file.name == "cgroup.events" && file.dir == INNER.load(Ordering::Acquire) {
            SEEN.fetch_add(1, Ordering::AcqRel);
        }
    }

    SEEN.store(0, Ordering::Release);
    crate::set_modify_notifier(record);
    let root = root_dir();
    let result = (|| {
        let top = match poll_once(root.mkdir("t_evt_ns")) {
            Some(Ok(dir)) => dir,
            _ => return Err("mkdir t_evt_ns failed"),
        };
        let inner = match poll_once(top.mkdir("t_evt_inner")) {
            Some(Ok(dir)) => dir,
            _ => return Err("mkdir t_evt_ns/t_evt_inner failed"),
        };
        INNER.store(inner.ino(), Ordering::Release);
        attach_pid(&top, READER).map_err(|()| "attaching the namespace's process failed")?;
        unshare_cgroup_ns(READER);
        let mount_ns = crate::MountNamespace::snapshot_global();
        let fs = TcbArc::new(CgroupFs::in_namespace(&cgroup_namespace_of(READER)));
        mount_ns
            .mount_arc(&crate::bootstrap_mount_authority(), POINT, fs.clone())
            .map_err(|_| "mounting cgroup2 in the mount namespace failed")?;
        let shown = fs.root();
        if shown.ino() != top.ino() || shown.lookup_dir("t_evt_ns").is_some() {
            return Err("the mount does not start at the namespace's root");
        }
        if shown.lookup_dir("t_evt_inner").map(|dir| dir.ino()) != Some(inner.ino()) {
            return Err("a cgroup below the namespace's root is missing from the mount");
        }
        attach_pid(&inner, PID).map_err(|()| "attaching a pid to t_evt_inner failed")?;
        let populated = SEEN.load(Ordering::Acquire);
        wait_for_notify_interval();
        task_exited(PID);
        let emptied = SEEN.load(Ordering::Acquire);
        if (populated, emptied) != (1, 2) {
            return Err("a populated change was not told of once");
        }
        mount_ns
            .unmount(POINT)
            .map_err(|_| "unmounting cgroup2 failed")?;
        if poll_once(root.rmdir("t_evt_ns")) != Some(Err(FsError::Busy)) {
            return Err("a cgroup with a child or a process was removed");
        }
        task_exited(READER);
        if poll_once(shown.rmdir("t_evt_inner")) != Some(Ok(()))
            || poll_once(root.rmdir("t_evt_ns")) != Some(Ok(()))
        {
            return Err("the emptied cgroups could not be removed");
        }
        if !matches!(
            poll_once(shown.mkdir("t_evt_late")),
            Some(Err(FsError::NoDevice))
        ) {
            return Err("a cgroup was made in one that is gone");
        }
        // The file is still there to be opened, as through a descriptor.
        let procs = shown
            .lookup("cgroup.procs")
            .ok_or("cgroup.procs is missing")?;
        let pid = PID.to_string();
        if poll_once(procs.write(0, pid.as_bytes())) != Some(Err(FsError::NoDevice))
            || crate::cgroupfs::task_cgroup(PID).is_some()
        {
            return Err("a process was put into a cgroup that is gone");
        }
        Ok(())
    })();
    task_exited(PID);
    task_exited(READER);
    if let Some(top) = root.lookup_dir("t_evt_ns") {
        let _ = poll_once(top.rmdir("t_evt_inner"));
    }
    let _ = poll_once(root.rmdir("t_evt_ns"));
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_namespace_mount_root_and_events
);

/// A `cgroup.threads` write needs write permission on the `cgroup.procs` of
/// the common ancestor, and it is the opener's that counts.
fn smoke_cgroup_threads_write_needs_the_common_ancestor() -> TestResult {
    use crate::cgroupfs::{fork_thread_inherit, thread_exited};
    const PID: u64 = 3_300_000_731;
    const TID: u64 = 3_300_000_732;

    let root = root_dir();
    let result = (|| {
        let dom = match poll_once(root.mkdir("t_thr_perm")) {
            Some(Ok(dir)) => dir,
            _ => return Err("mkdir of the thread root failed"),
        };
        let (from, to) = match (poll_once(dom.mkdir("from")), poll_once(dom.mkdir("to"))) {
            (Some(Ok(from)), Some(Ok(to))) => (from, to),
            _ => return Err("mkdir of the threaded cgroups failed"),
        };
        for dir in [&from, &to] {
            write_attr(dir, "cgroup.type", b"threaded")
                .map_err(|()| "a cgroup could not become threaded")?;
        }
        attach_pid(&dom, PID).map_err(|()| "attaching the process failed")?;
        fork_thread_inherit(PID, PID, TID);
        let tid = TID.to_string();
        write_attr(&from, "cgroup.threads", tid.as_bytes())
            .map_err(|()| "the kernel could not move a thread")?;

        let file = to
            .lookup("cgroup.threads")
            .ok_or("cgroup.threads is missing")?;
        if !matches!(file.open_instance_checked(false), Ok(None)) {
            return Err("an open for reading made a file of its own");
        }
        let Ok(Some(opened)) = as_user(|| file.open_instance_checked(true)) else {
            return Err("an open for writing did not keep who opened it");
        };
        if poll_once(opened.write(0, tid.as_bytes())) != Some(Err(FsError::PermissionDenied)) {
            return Err("a thread moved without write permission on the common ancestor");
        }
        let procs = dom
            .lookup("cgroup.procs")
            .ok_or("cgroup.procs of the common ancestor is missing")?;
        if poll_once(procs.set_owners(USER_ID, USER_ID)) != Some(Ok(())) {
            return Err("chown of cgroup.procs failed");
        }
        if !matches!(poll_once(opened.write(0, tid.as_bytes())), Some(Ok(_))) {
            return Err("the owner of the common ancestor could not move a thread");
        }
        Ok(())
    })();
    thread_exited(TID);
    task_exited(PID);
    if let Some(dom) = root.lookup_dir("t_thr_perm") {
        let _ = poll_once(dom.rmdir("from"));
        let _ = poll_once(dom.rmdir("to"));
    }
    let _ = poll_once(root.rmdir("t_thr_perm"));
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_threads_write_needs_the_common_ancestor
);

/// `cgroup_add_file`: the files of a controller belong to who enables it, not to
/// who made the cgroup.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_controller_files_belong_to_who_enables_it() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));
    let root = root_dir();
    let result = (|| {
        write_attr(&root, "cgroup.subtree_control", b"+pids").map_err(|()| "+pids at the root")?;
        let Some(Ok(outer)) = poll_once(root.mkdir("t_enabler")) else {
            return Err("mkdir of the outer cgroup failed");
        };
        let Some(Ok(inner)) = as_user(|| poll_once(outer.mkdir("inner"))) else {
            return Err("mkdir of the inner cgroup failed");
        };
        for write in [&b"+pids"[..], b"-pids", b"+pids"] {
            write_attr(&outer, "cgroup.subtree_control", write)
                .map_err(|()| "a write of cgroup.subtree_control failed")?;
            let Some(max) = inner.lookup("pids.max") else {
                continue;
            };
            if max.owners() != (0, 0) {
                return Err("pids.max does not belong to who enabled the controller");
            }
            if poll_once(max.set_owners(USER_ID, USER_ID)) != Some(Ok(())) {
                return Err("chown of pids.max failed");
            }
        }
        match inner.lookup("cgroup.procs") {
            Some(procs) if procs.owners() == (USER_ID, USER_ID) => Ok(()),
            _ => Err("cgroup.procs does not belong to the maker of the cgroup"),
        }
    })();
    if let Some(outer) = root.lookup_dir("t_enabler") {
        let _ = poll_once(outer.rmdir("inner"));
    }
    let _ = poll_once(root.rmdir("t_enabler"));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
    result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_controller_files_belong_to_who_enables_it
);

/// A task that exits while its move is being decided is not placed again: the
/// write is `ESRCH`, for a thread and for a process.
fn smoke_cgroup_move_of_a_task_that_exits() -> TestResult {
    use crate::cgroupfs::{
        __test_swap_current_cred_hook, attach_to_root, fork_thread_inherit, task_cgroup,
        thread_exited, Credential, CurrentCredHook,
    };
    const PID: u64 = 3_300_000_741;
    const TID: u64 = 3_300_000_742;

    /// Has every permission, and is asked for it just when a task exits.
    struct AskedAtExit(fn());
    impl Credential for AskedAtExit {
        fn may_write(&self, _uid: u32, _gid: u32, _perms: u16) -> bool {
            (self.0)();
            true
        }

        fn fsids(&self) -> (u32, u32) {
            (0, 0)
        }
    }
    fn thread_exits() -> TcbArc<dyn Credential> {
        TcbArc::new(AskedAtExit(|| thread_exited(TID)))
    }
    fn process_exits() -> TcbArc<dyn Credential> {
        TcbArc::new(AskedAtExit(|| task_exited(PID)))
    }
    fn write_as(
        dir: &TcbArc<dyn DirOps>,
        name: &str,
        id: u64,
        hook: CurrentCredHook,
    ) -> Option<Result<usize, FsError>> {
        let file = dir.lookup(name)?;
        let saved = __test_swap_current_cred_hook(Some(hook));
        let opened = file.open_instance_checked(true);
        __test_swap_current_cred_hook(saved);
        let opened = opened.ok()??;
        poll_once(opened.write(0, id.to_string().as_bytes()))
    }

    let root = root_dir();
    let result = (|| {
        let dom = match poll_once(root.mkdir("t_exit_move")) {
            Some(Ok(dir)) => dir,
            _ => return Err("mkdir of the thread root failed"),
        };
        let (from, to) = match (poll_once(dom.mkdir("from")), poll_once(dom.mkdir("to"))) {
            (Some(Ok(from)), Some(Ok(to))) => (from, to),
            _ => return Err("mkdir of the threaded cgroups failed"),
        };
        for dir in [&from, &to] {
            write_attr(dir, "cgroup.type", b"threaded")
                .map_err(|()| "a cgroup could not become threaded")?;
        }
        attach_pid(&dom, PID).map_err(|()| "attaching the process failed")?;
        fork_thread_inherit(PID, PID, TID);
        write_attr(&from, "cgroup.threads", TID.to_string().as_bytes())
            .map_err(|()| "moving the thread failed")?;

        if write_as(&to, "cgroup.threads", TID, thread_exits) != Some(Err(FsError::NoSuchProcess)) {
            return Err("moving a thread that exited was not ESRCH");
        }
        if write_as(&to, "cgroup.procs", PID, process_exits) != Some(Err(FsError::NoSuchProcess)) {
            return Err("moving a process that exited was not ESRCH");
        }
        if task_cgroup(PID).is_some() || read_attr(&to, "cgroup.threads").as_deref() != Some("") {
            return Err("a task that exited was placed again");
        }
        // Nor does it matter that it was in the root, where all start.
        attach_to_root(PID);
        if write_as(&dom, "cgroup.procs", PID, process_exits) != Some(Err(FsError::NoSuchProcess)) {
            return Err("moving a process that exited in the root was not ESRCH");
        }
        if task_cgroup(PID).is_some() {
            return Err("a process that exited in the root was placed again");
        }
        Ok(())
    })();
    thread_exited(TID);
    task_exited(PID);
    if let Some(dom) = root.lookup_dir("t_exit_move") {
        let _ = poll_once(dom.rmdir("from"));
        let _ = poll_once(dom.rmdir("to"));
    }
    let _ = poll_once(root.rmdir("t_exit_move"));
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_move_of_a_task_that_exits
);

/// What each controller counts and where a process is stay right when its
/// controllers are turned on and off around it, and when a thread in another
/// cgroup of its threaded subtree runs a new program as the process.
#[cfg(feature = "cgroup-pids")]
fn smoke_cgroup_counts_follow_the_tasks() -> TestResult {
    use crate::cgroupfs::{
        cgroup_path_of, fork_thread_inherit, thread_becomes_leader, thread_exited,
    };
    const PID: u64 = 3_300_000_751;
    const TID: u64 = 3_300_000_752;
    const OTHER: u64 = 3_300_000_753;

    let count = |dir: &TcbArc<dyn DirOps>| {
        read_attr(dir, "pids.current").and_then(|text| text.trim().parse::<u64>().ok())
    };
    let root = root_dir();
    let delegated = read_attr(&root, "cgroup.subtree_control")
        .is_some_and(|names| names.split_whitespace().any(|name| name == "pids"));
    let result = (|| {
        if write_attr(&root, "cgroup.subtree_control", b"+pids").is_err() {
            return Err("+pids on the root was refused");
        }
        let Some(Ok(dom)) = poll_once(root.mkdir("t_counts")) else {
            return Err("mkdir of the thread root failed");
        };
        let (Some(Ok(a)), Some(Ok(b))) = (poll_once(dom.mkdir("a")), poll_once(dom.mkdir("b")))
        else {
            return Err("mkdir of the threaded cgroups failed");
        };
        for dir in [&a, &b] {
            write_attr(dir, "cgroup.type", b"threaded")
                .map_err(|()| "a cgroup could not become threaded")?;
        }
        attach_pid(&dom, PID).map_err(|()| "attaching the process failed")?;
        fork_thread_inherit(PID, PID, TID);
        fork_thread_inherit(PID, PID, OTHER);
        for (dir, id) in [(&a, PID), (&b, TID), (&b, OTHER)] {
            write_attr(dir, "cgroup.threads", id.to_string().as_bytes())
                .map_err(|()| "moving a thread failed")?;
        }
        if count(&dom) != Some(3) || count(&a).is_some() {
            return Err("the thread root did not count its three threads");
        }

        // Twice, since what one round leaves behind shows in the next.
        for _ in 0..2 {
            write_attr(&dom, "cgroup.subtree_control", b"+pids")
                .map_err(|()| "+pids on the thread root was refused")?;
            if [count(&a), count(&b), count(&dom)] != [Some(1), Some(2), Some(3)] {
                return Err("a controller that was turned on did not count who was there");
            }
            write_attr(&dom, "cgroup.subtree_control", b"-pids")
                .map_err(|()| "-pids on the thread root was refused")?;
            if count(&dom) != Some(3) {
                return Err("turning a controller off below changed the count above");
            }
        }
        write_attr(&dom, "cgroup.subtree_control", b"+pids")
            .map_err(|()| "+pids on the thread root was refused")?;

        // The other threads are gone by the time one becomes the leader.
        thread_exited(OTHER);
        if [count(&b), count(&dom)] != [Some(1), Some(2)] {
            return Err("a thread that exited is still counted");
        }
        thread_becomes_leader(TID, PID);
        if cgroup_path_of(PID) != "/sys/fs/cgroup/t_counts/b" {
            return Err("the process did not go on where the thread was");
        }
        if [count(&a), count(&b), count(&dom)] != [Some(0), Some(1), Some(1)] {
            return Err("an exec by a thread left a count behind");
        }
        // Its own exit comes later and finds nothing.
        thread_exited(TID);
        if [count(&b), count(&dom)] != [Some(1), Some(1)] {
            return Err("a thread was counted out twice");
        }
        task_exited(PID);
        if [count(&a), count(&b), count(&dom)] != [Some(0), Some(0), Some(0)] {
            return Err("a process that exited is still counted");
        }
        Ok(())
    })();
    thread_exited(OTHER);
    thread_exited(TID);
    task_exited(PID);
    if let Some(dom) = root.lookup_dir("t_counts") {
        let _ = write_attr(&dom, "cgroup.subtree_control", b"-pids");
        let _ = poll_once(dom.rmdir("a"));
        let _ = poll_once(dom.rmdir("b"));
    }
    let _ = poll_once(root.rmdir("t_counts"));
    if !delegated {
        let _ = write_attr(&root, "cgroup.subtree_control", b"-pids");
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
#[cfg(feature = "cgroup-pids")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_counts_follow_the_tasks);

/// `post_fork` freezes a new thread whose cgroup is frozen: when it was placed,
/// nothing could reach it.
fn smoke_cgroup_post_fork_freezes() -> TestResult {
    use crate::cgroupfs::{__test_swap_freeze_hook, post_fork};
    const PID: u64 = 3_300_000_471;

    let root = root_dir();
    let previous = __test_swap_freeze_hook(Some(record_freeze));
    let _ = take_freeze_calls();
    let result = (|| {
        let Some(Ok(dir)) = poll_once(root.mkdir("t_post_fork")) else {
            return Err("mkdir failed");
        };
        attach_pid(&dir, PID).map_err(|()| "attaching the process failed")?;
        post_fork(PID);
        if !take_freeze_calls().is_empty() {
            return Err("a task whose cgroup is not frozen was told to freeze");
        }
        write_attr(&dir, "cgroup.freeze", b"1").map_err(|()| "cgroup.freeze failed")?;
        let _ = take_freeze_calls();
        post_fork(PID);
        if take_freeze_calls() != [(PID, true)] {
            return Err("a new task did not freeze with its cgroup");
        }
        Ok(())
    })();
    task_exited(PID);
    let _ = poll_once(root.rmdir("t_post_fork"));
    let _ = __test_swap_freeze_hook(previous);
    let _ = take_freeze_calls();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_post_fork_freezes);

fn smoke_clone_thread_cgroup_domain_rules() -> TestResult {
    let root = root_dir();
    let threaded_name = "t_clone_threaded";
    let domain_name = "t_clone_domain";
    let _ = poll_once(root.rmdir(threaded_name));
    let _ = poll_once(root.rmdir(domain_name));
    let threaded = match poll_once(root.mkdir(threaded_name)) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir threaded clone target failed"),
    };
    let domain = match poll_once(root.mkdir(domain_name)) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir cross-domain clone target failed"),
    };
    if write_attr(&threaded, "cgroup.type", b"threaded").is_err() {
        return TestResult::Fail("could not create threaded clone target");
    }

    const TGID: u64 = 920_000;
    const FIRST_TID: u64 = 920_001;
    const SECOND_TID: u64 = 920_002;
    let same_domain =
        crate::cgroupfs::attach_thread_by_path("/t_clone_threaded", TGID, TGID, FIRST_TID);
    if same_domain.is_err() {
        return TestResult::Fail("CLONE_THREAD placement within one threaded domain failed");
    }
    crate::cgroupfs::fork_thread_inherit(FIRST_TID, TGID, SECOND_TID);
    let threads = read_attr(&threaded, "cgroup.threads").unwrap_or_default();
    if !threads.lines().any(|line| line == FIRST_TID.to_string())
        || !threads.lines().any(|line| line == SECOND_TID.to_string())
    {
        return TestResult::Fail("thread cgroup did not retain clone TIDs");
    }

    if !matches!(
        crate::cgroupfs::attach_thread_by_path("/t_clone_domain", TGID, TGID, 920_003,),
        Err(crate::FsError::Unsupported)
    ) {
        return TestResult::Fail("cross-domain CLONE_THREAD placement was not EOPNOTSUPP");
    }

    crate::cgroupfs::thread_exited(FIRST_TID);
    crate::cgroupfs::thread_exited(SECOND_TID);
    if !read_attr(&threaded, "cgroup.threads")
        .unwrap_or_default()
        .is_empty()
    {
        return TestResult::Fail("thread exit leaked cgroup.threads membership");
    }
    let _ = domain;
    let _ = poll_once(root.rmdir(threaded_name));
    let _ = poll_once(root.rmdir(domain_name));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_clone_thread_cgroup_domain_rules
);

/// Moving a multi-threaded process across Domain cgroups via `place` must
/// migrate its non-`Threaded` threads out of the old domain's `cgroup.threads`,
/// and `task_exited(tgid)` must sweep any remaining sibling TIDs belonging to
/// that process so `cgroup.events` flips back to `populated 0`.
fn smoke_cgroup_task_exited_and_place_handle_domain_threads() -> TestResult {
    const TGID: u64 = 925_001;
    const SIB_TID: u64 = 925_002;
    let src_name = "t_dom_thread_src";
    let dst_name = "t_dom_thread_dst";

    let root = root_dir();
    let src = match poll_once(root.mkdir(src_name)) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir src failed"),
    };
    let dst = match poll_once(root.mkdir(dst_name)) {
        Some(Ok(d)) => d,
        _ => {
            let _ = poll_once(root.rmdir(src_name));
            return TestResult::Fail("mkdir dst failed");
        }
    };

    if crate::cgroupfs::attach_by_path("/t_dom_thread_src", TGID).is_err() {
        task_exited(TGID);
        let _ = poll_once(root.rmdir(dst_name));
        let _ = poll_once(root.rmdir(src_name));
        return TestResult::Fail("attach_by_path src failed");
    }
    crate::cgroupfs::fork_thread_inherit(TGID, TGID, SIB_TID);

    let cleanup = |msg: &'static str| -> TestResult {
        task_exited(TGID);
        crate::cgroupfs::thread_exited(SIB_TID);
        let _ = poll_once(root.rmdir(dst_name));
        let _ = poll_once(root.rmdir(src_name));
        TestResult::Fail(msg)
    };

    if crate::cgroupfs::attach_by_path("/t_dom_thread_dst", TGID).is_err() {
        return cleanup("attach_by_path dst failed");
    }
    if !read_attr(&src, "cgroup.threads")
        .unwrap_or_default()
        .is_empty()
    {
        return cleanup("place() left inherited domain thread in source cgroup.threads");
    }
    if !read_attr(&src, "cgroup.events")
        .unwrap_or_default()
        .contains("populated 0")
    {
        return cleanup("source cgroup stayed populated after migrating process and threads");
    }
    if !matches!(poll_once(root.rmdir(src_name)), Some(Ok(()))) {
        return cleanup("rmdir of vacated source cgroup failed");
    }
    if !read_attr(&dst, "cgroup.threads")
        .unwrap_or_default()
        .contains("925002")
    {
        return cleanup("destination cgroup.threads missing migrated domain thread");
    }

    // Whole-process exit without a prior `thread_exited(SIB_TID)` must sweep
    // the sibling entry and flip `populated 0`.
    task_exited(TGID);
    if !read_attr(&dst, "cgroup.threads")
        .unwrap_or_default()
        .is_empty()
    {
        return cleanup("task_exited() left sibling TID in cgroup.threads");
    }
    if !read_attr(&dst, "cgroup.events")
        .unwrap_or_default()
        .contains("populated 0")
    {
        return cleanup("destination cgroup stayed populated after task_exited");
    }
    crate::cgroupfs::thread_exited(SIB_TID);
    if !matches!(poll_once(root.rmdir(dst_name)), Some(Ok(()))) {
        return TestResult::Fail("rmdir of exited destination cgroup failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_task_exited_and_place_handle_domain_threads
);

// ── Per-page memory-cgroup charging (memcg ids) ──────────────────────
//
// The frame allocator charges user pages to the allocating task's memory
// cgroup, records the cgroup on the frame, and uncharges that recorded cgroup
// when the page is finally freed. A kernel allocation charges nothing by
// itself; the owner of an object may (`narf_memory::KernelCharge`). These tests
// drive real allocations with a test pid provider that names the "current"
// task, so the charge and the free can come from different tasks.

#[cfg(feature = "cgroup-memory")]
static MEMCG_TEST_PID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Where the test runs: its kernel task, and outside of one its CPU.
#[cfg(feature = "cgroup-memory")]
static MEMCG_TEST_PLACE: [core::sync::atomic::AtomicU64; 2] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 2];

#[cfg(feature = "cgroup-memory")]
fn memcg_test_place() -> [u64; 2] {
    let task = narf_scheduler::current_task_id();
    let cpu = if task == narf_scheduler::TaskId::NONE {
        narf_lib::percpu::current_cpu() as u64
    } else {
        0
    };
    [task.raw(), cpu]
}

/// `MEMCG_TEST_PID` for what the test does itself. What other CPUs do meanwhile, and the
/// tasks that run while it waits, are not its process.
#[cfg(feature = "cgroup-memory")]
fn memcg_test_pid() -> Option<u64> {
    use core::sync::atomic::Ordering;

    let pid = MEMCG_TEST_PID.load(Ordering::Acquire);
    let here = || {
        let place = [0, 1].map(|part: usize| MEMCG_TEST_PLACE[part].load(Ordering::Relaxed));
        place == memcg_test_place()
    };
    (pid != 0 && here()).then_some(pid)
}

/// Run `f` with the allocator attributing its allocations to `MEMCG_TEST_PID`,
/// then restore the scheduler's provider.
#[cfg(feature = "cgroup-memory")]
fn with_test_pid_provider<R>(f: impl FnOnce() -> R) -> R {
    for (part, value) in MEMCG_TEST_PLACE.iter().zip(memcg_test_place()) {
        part.store(value, core::sync::atomic::Ordering::Relaxed);
    }
    narf_memory::install_cgroup_pid_provider(memcg_test_pid);
    let result = f();
    MEMCG_TEST_PID.store(0, core::sync::atomic::Ordering::Release);
    narf_scheduler::install_memory_pid_provider();
    result
}

#[cfg(feature = "cgroup-memory")]
fn set_test_pid(pid: u64) {
    MEMCG_TEST_PID.store(pid, core::sync::atomic::Ordering::Release);
}

/// Kernel memory is not charged: with the current task's cgroup at its
/// `memory.max`, heap allocations (small, page-sized and multi-page), kernel
/// frames and kernel blocks all succeed, while a user page is refused with
/// `ReservePressure` (a fault waits and retries) and a memcg OOM is queued.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_kernel_allocations_are_not_charged() -> TestResult {
    use alloc::vec::Vec;

    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_kmem", |cg| {
        let pid: u64 = 4_200_000_101;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        if write_attr(cg, "memory.max", b"0").is_err() {
            task_exited(pid);
            return TestResult::Fail("set memory.max failed");
        }
        let oom_before = narf_memory::memcg_oom_requests();
        let outcome = with_test_pid_provider(|| {
            set_test_pid(pid);
            let mut small: Vec<u8> = Vec::new();
            let mut large: Vec<u8> = Vec::new();
            let heap =
                small.try_reserve_exact(256).is_ok() && large.try_reserve_exact(1 << 20).is_ok();
            drop(small);
            drop(large);
            let frame = narf_memory::frame::alloc_frame();
            let block = narf_memory::frame::alloc_pages_on(narf_memory::frame::local_node(), 3);
            let user = narf_memory::frame::alloc_user_frame();
            if let Ok(frame) = frame {
                narf_memory::frame::free_frame(frame);
            }
            if let Ok(block) = block {
                narf_memory::frame::free_pages(block, 3);
            }
            let user_kind = match user {
                Ok(frame) => {
                    narf_memory::frame::free_frame(frame);
                    0
                }
                Err(narf_memory::FrameAllocError::ReservePressure(_)) => 1,
                Err(_) => 2,
            };
            (heap, frame.is_ok(), block.is_ok(), user_kind)
        });
        let current = read_current(cg);
        let _ = narf_memory::cgroup_charge::__run_memcg_oom_for_test();
        let queued = narf_memory::memcg_oom_requests() > oom_before;
        let events = read_attr(cg, "memory.events").unwrap_or_default();
        task_exited(pid);
        let (heap, frame, block, user_kind) = outcome;
        if !heap {
            return TestResult::Fail("a heap allocation was refused by the cgroup limit");
        }
        if !frame || !block {
            return TestResult::Fail("a kernel frame/block was refused by the cgroup limit");
        }
        if user_kind == 0 {
            return TestResult::Fail("a user page was admitted past memory.max");
        }
        if user_kind != 1 {
            return TestResult::Fail("a refused user charge was not ReservePressure");
        }
        if current != 0 {
            return TestResult::Fail("kernel allocations were charged to the cgroup");
        }
        if !queued || !events.contains("oom 1") {
            return TestResult::Fail("a refused user charge did not run a memcg OOM");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_kernel_allocations_are_not_charged
);

/// A page charged by task A (cgroup A) and freed while task B (cgroup B) is
/// running uncharges A — the cgroup recorded on the frame — and leaves B
/// alone. Repeated across both directions, neither count drifts.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_uncharge_follows_the_page() -> TestResult {
    use alloc::vec::Vec;

    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    let root = root_dir();
    if write_attr(&root, "cgroup.subtree_control", b"+memory").is_err() {
        return TestResult::Fail("enable memory on root failed");
    }
    let (a, b) = match (
        poll_once(root.mkdir("t_memcg_a")),
        poll_once(root.mkdir("t_memcg_b")),
    ) {
        (Some(Ok(a)), Some(Ok(b))) => (a, b),
        _ => {
            let _ = poll_once(root.rmdir("t_memcg_a"));
            let _ = poll_once(root.rmdir("t_memcg_b"));
            let _ = write_attr(&root, "cgroup.subtree_control", b"-memory");
            return TestResult::Fail("mkdir test cgroups failed");
        }
    };
    let (pid_a, pid_b): (u64, u64) = (4_200_000_102, 4_200_000_103);
    let cleanup = || {
        task_exited(pid_a);
        task_exited(pid_b);
        let _ = poll_once(root.rmdir("t_memcg_a"));
        let _ = poll_once(root.rmdir("t_memcg_b"));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-memory");
    };
    if attach_pid(&a, pid_a).is_err() || attach_pid(&b, pid_b).is_err() {
        cleanup();
        return TestResult::Fail("attach test pids failed");
    }
    let (base_a, base_b) = (read_current(&a), read_current(&b));
    const ROUNDS: usize = 32;
    const PAGES: usize = 16;
    let result = with_test_pid_provider(|| {
        for round in 0..ROUNDS {
            let (owner, other, owner_cg) = if round % 2 == 0 {
                (pid_a, pid_b, &a)
            } else {
                (pid_b, pid_a, &b)
            };
            set_test_pid(owner);
            let mut frames = Vec::new();
            for _ in 0..PAGES {
                match narf_memory::frame::alloc_user_frame() {
                    Ok(frame) => frames.push(frame),
                    Err(_) => return Err("user page allocation failed"),
                }
            }
            // Each cgroup holds exactly the user pages its task allocated:
            // the charge path's own heap use (and any other kernel memory)
            // is in neither.
            let (owner_base, other_cg, other_base) = if owner == pid_a {
                (base_a, &b, base_b)
            } else {
                (base_b, &a, base_a)
            };
            let held = owner_base + (PAGES as u64) * 4096;
            if read_current(owner_cg) != held || read_current(other_cg) != other_base {
                return Err("memory.current is not the user pages the cgroup holds");
            }
            let stat = read_attr(owner_cg, "memory.stat").unwrap_or_default();
            if !stat.contains(&alloc::format!("anon {held}\n")) {
                return Err("memory.stat disagrees with memory.current");
            }
            // Free them as the other task, half one at a time, half batched.
            set_test_pid(other);
            let half = frames.len() / 2;
            for frame in &frames[..half] {
                narf_memory::frame::free_frame(*frame);
            }
            narf_memory::frame::free_frame_batch(&frames[half..]);
            set_test_pid(0);
            if read_current(&a) != base_a || read_current(&b) != base_b {
                return Err("an uncharge went to the freeing task's cgroup");
            }
        }
        Ok(())
    });
    cleanup();
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_uncharge_follows_the_page
);

/// Value of `key` in a `memory.stat`-shaped block; `None` if absent.
#[cfg(feature = "cgroup-memory")]
fn stat_value(block: &str, key: &str) -> Option<u64> {
    block.lines().find_map(|line| {
        let (k, v) = line.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok()).flatten()
    })
}

/// Sum of the ` N<nid>=` values of `key` in `memory.numa_stat`, and how many
/// nodes the line lists.
#[cfg(feature = "cgroup-memory")]
fn numa_stat_value(block: &str, key: &str) -> Option<(u64, usize)> {
    let line = block
        .lines()
        .find(|line| line.split(' ').next() == Some(key))?;
    let mut total = 0u64;
    let mut nodes = 0usize;
    for field in line.split(' ').skip(1) {
        let (nid, value) = field.split_once('=')?;
        nid.strip_prefix('N')?.parse::<usize>().ok()?;
        total += value.parse::<u64>().ok()?;
        nodes += 1;
    }
    Some((total, nodes))
}

/// `memory.stat` and `memory.numa_stat` split charged user pages the way
/// Linux does: anonymous pages under `anon`, page-cache pages under `file`,
/// tmpfs/shared-anonymous pages under both `file` and `shmem`. Each count is
/// hierarchical, `numa_stat` sums to `stat` over the memory nodes, and every
/// count returns to where it started once the pages are freed.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_stat_splits_page_kinds() -> TestResult {
    use alloc::vec::Vec;

    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_stat", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on stat parent failed");
        }
        let child = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(child)) => child,
            _ => {
                let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
                return TestResult::Fail("mkdir stat leaf failed");
            }
        };
        let pid: u64 = 4_200_000_121;
        let cleanup = || {
            task_exited(pid);
            let _ = poll_once(parent.rmdir("leaf"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        };
        if attach_pid(&child, pid).is_err() {
            cleanup();
            return TestResult::Fail("attach stat pid failed");
        }
        let snapshot = |cg: &TcbArc<dyn DirOps>| -> Option<[u64; 4]> {
            let stat = read_attr(cg, "memory.stat")?;
            Some([
                stat_value(&stat, "anon")?,
                stat_value(&stat, "file")?,
                stat_value(&stat, "shmem")?,
                stat_value(&stat, "inactive_file")?,
            ])
        };
        const LISTS: [&str; 4] = [
            "inactive_anon",
            "active_anon",
            "inactive_file",
            "active_file",
        ];
        let lists = |cg: &TcbArc<dyn DirOps>| {
            let stat = read_attr(cg, "memory.stat").unwrap_or_default();
            LISTS.map(|key| stat_value(&stat, key).unwrap_or(u64::MAX / 2))
        };
        let lists_base = [lists(&child), lists(parent)];
        const EVENTS: [&str; 2] = ["pgactivate", "workingset_refault_file"];
        let events = |cg: &TcbArc<dyn DirOps>| {
            let stat = read_attr(cg, "memory.stat").unwrap_or_default();
            EVENTS.map(|key| stat_value(&stat, key).unwrap_or(u64::MAX / 2))
        };
        narf_memory::workingset::init();
        let events_base = [events(&child), events(parent)];
        let (Some(child_base), Some(parent_base)) = (snapshot(&child), snapshot(parent)) else {
            cleanup();
            return TestResult::Fail("memory.stat lacks anon/file/shmem/inactive_file");
        };
        const ANON: usize = 4;
        const FILE: usize = 3;
        const SHMEM: usize = 2;
        let result = with_test_pid_provider(|| {
            set_test_pid(pid);
            let mut anon = Vec::new();
            let mut cache = Vec::new();
            for _ in 0..ANON {
                anon.push(narf_memory::frame::alloc_user_frame().map_err(|_| "user page refused")?);
            }
            for index in 0..FILE + SHMEM {
                let frame =
                    narf_memory::frame::alloc_frame().map_err(|_| "kernel frame refused")?;
                let charged = if index < FILE {
                    narf_memory::frame::charge_frame_to_current(frame, 0)
                } else {
                    narf_memory::frame::charge_shmem_frame_to_current(frame, 0)
                };
                if charged.is_err() {
                    narf_memory::frame::free_frame(frame);
                    return Err("page-cache charge refused");
                }
                cache.push(frame);
            }
            set_test_pid(0);
            let page = 4096u64;
            let grew = |base: [u64; 4]| {
                [
                    base[0] + ANON as u64 * page,
                    base[1] + (FILE + SHMEM) as u64 * page,
                    base[2] + SHMEM as u64 * page,
                    base[3] + FILE as u64 * page,
                ]
            };
            // New pages wait on their CPU and are on no list at first.
            narf_memory::lru::drain_all();
            let held = (snapshot(&child), snapshot(parent));
            // A page that is used again is active, for each cgroup above as well.
            for frame in [anon[0], cache[0]] {
                for _ in 0..2 {
                    narf_memory::active::mark_accessed(frame.start_address(), 1);
                }
            }
            narf_memory::lru::drain_all();
            let used = [lists(&child), lists(parent)];
            // So does what happens to a page: one of a file is read again after reclaim took
            // it.
            let file = narf_memory::workingset::File::new(u64::from(u32::MAX), 3, 4);
            file.evicted(0, cache[1].start_address(), 1);
            file.refault(0, cache[1].start_address(), 1);
            let happened = [events(&child), events(parent)];
            let numa = read_attr(&child, "memory.numa_stat").unwrap_or_default();
            let stat = read_attr(&child, "memory.stat").unwrap_or_default();
            for frame in anon.iter().chain(cache.iter()) {
                narf_memory::frame::free_frame(*frame);
            }
            if held.0 != Some(grew(child_base)) {
                return Err("child memory.stat did not split anon, file and shmem");
            }
            if held.1 != Some(grew(parent_base)) {
                return Err("parent memory.stat did not include the child's pages");
            }
            let more = [ANON as u64 - 1, 1, FILE as u64 - 1, 1].map(|pages| pages * page);
            for (base, used) in lists_base.iter().zip(&used) {
                if (0..LISTS.len()).any(|list| used[list] != base[list] + more[list]) {
                    return Err("memory.stat does not tell active pages from inactive ones");
                }
            }
            for (base, now) in events_base.iter().zip(&happened) {
                let more: [u64; 2] = core::array::from_fn(|event| now[event] - base[event]);
                if more != [2, 1] {
                    return Err("memory.stat does not count what happened to the pages");
                }
            }
            let nodes = narf_memory::hugetlb::memory_nodes().count_ones() as usize;
            let kinds = ["anon", "file", "shmem"].into_iter().chain(LISTS);
            for key in kinds.chain(["workingset_refault_file"]) {
                match (numa_stat_value(&numa, key), stat_value(&stat, key)) {
                    (Some((total, listed)), Some(value)) if total == value && listed == nodes => {}
                    _ => return Err("memory.numa_stat does not sum to memory.stat per node"),
                }
            }
            // `memory_numa_stat_show` has the rows of `memory_stats`, none of
            // `memcg_vm_event_stat`.
            if numa_stat_value(&numa, "pgactivate").is_some() {
                return Err("memory.numa_stat has an event that is not counted by node");
            }
            if !stat.starts_with("anon ")
                || stat_value(&stat, "slab").is_none()
                || stat_value(&stat, "pgfault").is_none()
            {
                return Err("memory.stat is not in Linux key order");
            }
            Ok(())
        });
        let after = (snapshot(&child), snapshot(parent));
        let lists_after = [lists(&child), lists(parent)];
        cleanup();
        if let Err(message) = result {
            return TestResult::Fail(message);
        }
        if after != (Some(child_base), Some(parent_base)) || lists_after != lists_base {
            return TestResult::Fail("freeing the pages did not return memory.stat to its base");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_stat_splits_page_kinds
);

/// `memory.events` is hierarchical and `memory.events.local` is not: a
/// `max` breach in a child counts in the child's local and hierarchical
/// files and in the parent's hierarchical file only (Linux
/// `memcg_memory_event`).
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_events_are_hierarchical() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_events", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on events parent failed");
        }
        let child = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(child)) => child,
            _ => {
                let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
                return TestResult::Fail("mkdir events leaf failed");
            }
        };
        let pid: u64 = 4_200_000_122;
        let cleanup = || {
            task_exited(pid);
            let _ = poll_once(parent.rmdir("leaf"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        };
        if attach_pid(&child, pid).is_err() || write_attr(&child, "memory.max", b"4096").is_err() {
            cleanup();
            return TestResult::Fail("configure events leaf failed");
        }
        let watched = [
            (&child, "memory.events"),
            (&child, "memory.events.local"),
            (parent, "memory.events"),
            (parent, "memory.events.local"),
            (&child, "memory.swap.events"),
        ]
        .map(|(cg, file)| cg.lookup(file));
        let told = || {
            watched.each_ref().map(|file| {
                let file = file.as_ref();
                file.is_some_and(|file| file.poll_readiness() & crate::POLL_PRI != 0)
            })
        };
        let told_before = told();
        let node = narf_memory::frame::local_node();
        let _ = narf_memory::reclaim::take_reclaim_request(node);
        let admitted = memory::charge_hook_for_test(pid, 8192);
        let _ = narf_memory::reclaim::take_reclaim_request(node);
        crate::cgroupfs::__test_tell_of_memory_events();
        let told_after = told();
        let max_of = |cg: &TcbArc<dyn DirOps>, file: &str| {
            read_attr(cg, file).and_then(|block| stat_value(&block, "max"))
        };
        let counts = (
            max_of(&child, "memory.events"),
            max_of(&child, "memory.events.local"),
            max_of(parent, "memory.events"),
            max_of(parent, "memory.events.local"),
        );
        let swap_events = read_attr(&child, "memory.swap.events").unwrap_or_default();
        cleanup();
        if admitted {
            return TestResult::Fail("over-limit charge was admitted");
        }
        if counts != (Some(1), Some(1), Some(1), Some(0)) {
            return TestResult::Fail("memory.events is not hierarchical or .local is not local");
        }
        if told_before != [false; 5] || told_after != [true, true, true, false, false] {
            return TestResult::Fail(
                "other watchers than those of the files that changed are told",
            );
        }
        if swap_events != "high 0\nmax 0\nfail 0\n" {
            return TestResult::Fail("memory.swap.events has the wrong shape");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_events_are_hierarchical
);

/// The swap files Linux publishes on every non-root memory cgroup:
/// `memory.swap.high` round-trips like `memory.swap.max`, `memory.swap.peak`
/// reads a byte count, and none of them appears on the root.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_swap_files() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    let root = root_dir();
    let result = with_root_controller("memory", "t_memcg_swap", |cg| {
        if read_attr(cg, "memory.swap.high").as_deref() != Some("max\n") {
            return TestResult::Fail("memory.swap.high does not start at max");
        }
        if write_attr(cg, "memory.swap.high", b"1048576").is_err()
            || read_attr(cg, "memory.swap.high").as_deref() != Some("1048576\n")
        {
            return TestResult::Fail("memory.swap.high did not round-trip");
        }
        if write_attr(cg, "memory.swap.high", b"lots").is_ok() {
            return TestResult::Fail("memory.swap.high accepted junk");
        }
        if read_attr(cg, "memory.swap.peak").as_deref() != Some("0\n") {
            return TestResult::Fail("memory.swap.peak is not a byte count");
        }
        if read_attr(cg, "memory.numa_stat").is_none() {
            return TestResult::Fail("memory.numa_stat is missing");
        }
        TestResult::Pass
    });
    if !matches!(result, TestResult::Pass) {
        return result;
    }
    for file in ["memory.swap.high", "memory.swap.peak", "memory.swap.events"] {
        if root.lookup(file).is_some() {
            return TestResult::Fail("a swap file is shown on the root cgroup");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_swap_files);

/// Swap is charged at every level up to the first `memory.swap.max` it meets,
/// what does not fit is counted, and a removed cgroup keeps its id until its
/// last swapped page is gone.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_swap_charge_hierarchy() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_swapcharge", |parent| {
        let pid: u64 = 4_200_000_121;
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("could not enable memory in the parent");
        }
        let Some(Ok(child)) = poll_once(parent.mkdir("inner")) else {
            return TestResult::Fail("mkdir failed");
        };
        let fail = |message: &'static str| {
            task_exited(pid);
            let _ = poll_once(parent.rmdir("inner"));
            TestResult::Fail(message)
        };
        if attach_pid(&child, pid).is_err()
            || write_attr(parent, "memory.swap.max", b"12K").is_err()
            || write_attr(&child, "memory.swap.high", b"4096").is_err()
        {
            return fail("could not set the cgroups up");
        }
        let Ok(id) = memory::charge_page_for_test(pid, 4096) else {
            return fail("a page was refused");
        };
        memory::uncharge_page_for_test(id, 4096);

        if memory::swap_room_for_test(id) != 3 || memory::charge_swap_for_test(id, 5) != 3 {
            return fail("the parent's memory.swap.max was not enforced");
        }
        if memory::swap_room_for_test(id) != 0 || memory::charge_swap_for_test(id, 1) != 0 {
            return fail("a full cgroup took more swap");
        }
        for cg in [parent, &child] {
            if read_attr(cg, "memory.swap.current").as_deref() != Some("12288\n")
                || read_attr(cg, "memory.swap.peak").as_deref() != Some("12288\n")
                || read_attr(cg, "memory.swap.events").as_deref() != Some("high 1\nmax 3\nfail 3\n")
            {
                return fail("a level does not show the swap of the cgroup below");
            }
        }
        memory::uncharge_swap_for_test(id, 1);
        task_exited(pid);
        if !matches!(poll_once(parent.rmdir("inner")), Some(Ok(()))) {
            return TestResult::Fail("rmdir of a cgroup with swapped pages failed");
        }
        if read_attr(parent, "memory.swap.current").as_deref() != Some("8192\n") {
            return TestResult::Fail("the parent lost the swap of the removed cgroup");
        }
        memory::uncharge_swap_for_test(id, 2);
        if read_attr(parent, "memory.swap.current").as_deref() != Some("0\n") {
            return TestResult::Fail("swap of a removed cgroup stays charged");
        }
        // The id is free now: nothing answers to it.
        if memory::swap_room_for_test(id) != u64::MAX {
            return TestResult::Fail("the id of a drained cgroup was not released");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_swap_charge_hierarchy
);

/// Pages move between `memory.current` and `memory.swap.current` of the cgroup
/// they belong to, whoever swaps them out or in, and `memory.swap.max` keeps
/// the rest in memory.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_swap_out_and_in() -> TestResult {
    use alloc::vec::Vec;
    use narf_memory::swap::SwapError;
    use narf_memory::{AddressSpace, Region, RegionPerms, SwapAreaSpec, SwapTier, VirtAddr};

    const BASE: u64 = 0x0000_0080_3600_0000;
    const PAGES: usize = 4;

    fn run(cg: &TcbArc<dyn DirOps>, pid: u64, swap_type: u8) -> Result<(), &'static str> {
        let shows = |memory: u64, swap: u64| {
            read_current(cg) == memory * 4096
                && read_attr(cg, "memory.swap.current") == Some((swap * 4096).to_string() + "\n")
        };
        // Its page tables are no part of this.
        set_test_pid(0);
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        set_test_pid(pid);
        let mut frames = Vec::new();
        for page in 0..PAGES {
            let phys = narf_memory::frame::alloc_user_frame()
                .map_err(|_| "no frame")?
                .start_address();
            // SAFETY: a fresh frame nothing else refers to.
            unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), page as u8 + 1, 4096) };
            frames.push(phys);
        }
        // The object of the mapping is no part of this either, and page-out is by no task in
        // particular, as kswapd does it.
        set_test_pid(0);
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: (PAGES * 4096) as u64,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: frames.into(),
            })
            .map_err(|_| "fixture mapping")?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        if !shows(4, 0) {
            return Err("the resident pages are not charged");
        }

        // SAFETY: the fixture's live root and private resident run.
        let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), PAGES) };
        if out != Ok(2) || !shows(2, 2) {
            return Err("memory.swap.max did not stop page-out after two pages");
        }
        if read_attr(cg, "memory.swap.events").as_deref() != Some("high 0\nmax 2\nfail 2\n") {
            return Err("the refused pages were not counted");
        }
        let mut cursor = 0;
        while space
            .unuse_swap_area(swap_type, &mut cursor)
            .map_err(|_| "reading back failed")?
        {}
        if !shows(4, 0) {
            return Err("the pages did not return to their cgroup");
        }
        let region = space.lookup(VirtAddr::new(BASE)).ok_or("no region")?;
        for (page, phys) in region.phys.iter().enumerate() {
            // SAFETY: a resident frame of the fixture, by its kernel alias.
            if phys.raw() == 0 || unsafe { phys.kernel_ptr::<u8>().read() } != page as u8 + 1 {
                return Err("a page came back with other contents");
            }
        }

        // With room for one page, the page after it is not read ahead, and with
        // no room at all the fault waits for reclaim.
        // SAFETY: as above.
        let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
        write_attr(cg, "memory.max", b"12K").map_err(|()| "set memory.max failed")?;
        set_test_pid(pid);
        cursor = 0;
        if out != Ok(2) || space.unuse_swap_area(swap_type, &mut cursor).is_err() || !shows(3, 1) {
            return Err("a batch with room for one page did not bring one page");
        }
        cursor = 0;
        let refused = space.unuse_swap_area(swap_type, &mut cursor);
        if !matches!(refused, Err(SwapError::ReclaimPressure(ticket)) if ticket.memcg)
            || !shows(3, 1)
        {
            return Err("a page was read back over memory.max");
        }
        write_attr(cg, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        set_test_pid(0);
        cursor = 0;
        while space
            .unuse_swap_area(swap_type, &mut cursor)
            .map_err(|_| "reading back failed")?
        {}
        if !shows(4, 0) {
            return Err("a page was lost at the limit");
        }

        // What is swapped when the memory goes is uncharged too.
        // SAFETY: as above.
        let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
        if out != Ok(2) || !shows(2, 2) {
            return Err("the pages were not swapped out again");
        }
        drop(space);
        if !shows(0, 0) {
            return Err("an address space left a charge behind");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    let area = narf_memory::activate_swap_area(SwapAreaSpec {
        backend: Arc::new(narf_memory::ZramBackend::new()),
        priority: i32::MAX,
        tier: SwapTier::CompressedRam,
        capacity_pages: 64,
        bad_slots: &[],
        discard_clusters: false,
    });
    let Ok(swap_type) = area else {
        return TestResult::Fail("no swap area");
    };
    let result = with_root_controller("memory", "t_memcg_swapout", |cg| {
        let pid: u64 = 4_200_000_122;
        if attach_pid(cg, pid).is_err() || write_attr(cg, "memory.swap.max", b"8K").is_err() {
            return TestResult::Fail("could not set the cgroup up");
        }
        let outcome = with_test_pid_provider(|| run(cg, pid, swap_type));
        task_exited(pid);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    });
    if narf_memory::remove_swap_area(swap_type).is_err() {
        return TestResult::Fail("the swap area is still in use");
    }
    result
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_swap_out_and_in);

/// A page that comes back into the swap cache is charged to the cgroup that swapped it out,
/// whoever has it read, and is `swapcached` there. It is `anon` once it is mapped.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_counts_swap_cache() -> TestResult {
    use narf_memory::swap::{SwapBackend, SwapError, SwapSlot};
    use narf_memory::{
        AddressSpace, PhysAddr, Region, RegionPerms, SwapAreaSpec, SwapTier, VirtAddr, ZramBackend,
    };

    const BASE: u64 = 0x0000_0080_3608_0000;
    const PID: u64 = 4_200_000_123;

    /// An area that is not of memory, as far as the kernel can tell.
    struct Slow(ZramBackend);
    impl SwapBackend for Slow {
        fn name(&self) -> &'static str {
            "test-slow"
        }
        fn write_batch(&self, slots: &[SwapSlot], pages: &[PhysAddr]) -> Result<(), SwapError> {
            self.0.write_batch(slots, pages)
        }
        fn read(&self, slot: SwapSlot, out: &mut [u8; 4096]) -> Result<(), SwapError> {
            self.0.read(slot, out)
        }
        fn discard(&self, slot: SwapSlot) {
            self.0.discard(slot);
        }
    }

    fn run(cg: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let shows = |keys: [&str; 2]| {
            let stat = read_attr(cg, "memory.stat").unwrap_or_default();
            keys.map(|key| stat_value(&stat, key).map(|bytes| bytes / 4096))
        };
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        // Only the pages are the program's: what the kernel has for it is no part of this.
        set_test_pid(PID);
        let mut frames = alloc::vec::Vec::new();
        for _ in 0..2 {
            let frame = narf_memory::frame::alloc_user_frame().map_err(|_| "no frame")?;
            frames.push(frame.start_address());
        }
        // By no task in particular from here on.
        set_test_pid(0);
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: 2 * 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: frames.into(),
            })
            .map_err(|_| "fixture mapping")?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        // SAFETY: the fixture's live root and private resident run.
        let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
        if out != Ok(2) || shows(["anon", "swapcached"]) != [Some(0), Some(0)] {
            return Err("the pages were not swapped out");
        }
        space.read_swapped_pages(VirtAddr::new(BASE), 2 * 4096);
        if read_current(cg) != 2 * 4096 {
            return Err("a page of the cache is not charged to its cgroup");
        }
        if shows(["anon", "swapcached"]) != [Some(0), Some(2)] {
            return Err("pages of the cache that nobody has mapped are miscounted");
        }
        // SAFETY: the fixture's live root; the ordinary fault path.
        if unsafe { space.demand_alloc_page(VirtAddr::new(BASE)) }.is_err()
            || shows(["anon", "swapcached"]) != [Some(1), Some(2)]
        {
            return Err("a page of the cache that is mapped is miscounted");
        }
        if shows(["pswpin", "pswpout"]).contains(&None) || read_current(cg) != 2 * 4096 {
            return Err("mapping a page of the cache charged it again");
        }
        drop(space);
        if read_current(cg) != 0 || shows(["anon", "swapcached"]) != [Some(0), Some(0)] {
            return Err("the cache kept pages that nobody can ask for");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    let area = narf_memory::activate_swap_area(SwapAreaSpec {
        backend: Arc::new(Slow(ZramBackend::new())),
        priority: i32::MAX,
        tier: SwapTier::CompressedRam,
        capacity_pages: 64,
        bad_slots: &[],
        discard_clusters: false,
    });
    let Ok(swap_type) = area else {
        return TestResult::Fail("no swap area");
    };
    let result = with_root_controller("memory", "t_memcg_swapcache", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("could not set the cgroup up");
        }
        let outcome = with_test_pid_provider(|| run(cg));
        task_exited(PID);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    });
    if narf_memory::remove_swap_area(swap_type).is_err() {
        return TestResult::Fail("the swap area is still in use");
    }
    result
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_counts_swap_cache);

/// `memory.stat` counts the page faults of a process in its cgroup and in those above, and
/// what a program gives up with `MADV_FREE` in that which is charged for the page, once
/// when it does and once when reclaim takes it.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_counts_faults_and_lazyfree() -> TestResult {
    const PID: u64 = 4_200_000_194;
    const KEYS: [&str; 4] = ["pgfault", "pgmajfault", "pglazyfree", "pglazyfreed"];

    let counts = |cg: &TcbArc<dyn DirOps>| {
        let stat = read_attr(cg, "memory.stat").unwrap_or_default();
        KEYS.map(|key| stat_value(&stat, key).unwrap_or(u64::MAX / 2))
    };
    let give_up = || -> Result<[u64; 2], &'static str> {
        use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};
        const BASE: u64 = 0x0000_0080_3700_0000;

        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let mut frames = alloc::vec::Vec::new();
        for _ in 0..3 {
            let frame = narf_memory::frame::alloc_user_frame().map_err(|_| "no frame")?;
            frames.push(frame.start_address());
        }
        let region = Region {
            base: VirtAddr::new(BASE),
            len: 3 * 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        };
        space.map_region(region).map_err(|_| "fixture mapping")?;
        // SAFETY: the inactive root is live and owns the region just mapped.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        // Reclaim is no task's.
        set_test_pid(0);
        // The second time the first two have been given up already.
        for pages in [2, 3] {
            let given_up = space.madvise_free(VirtAddr::new(BASE), pages * 4096);
            given_up.map_err(|_| "MADV_FREE failed")?;
        }
        let taken = space.discard_lazyfree_pages(16) as u64;
        Ok([3, taken])
    };

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_faults", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enabling memory below the test cgroup failed");
        }
        let Some(Ok(child)) = poll_once(parent.mkdir("c")) else {
            return TestResult::Fail("mkdir failed");
        };
        let cleanup = || {
            task_exited(PID);
            let _ = poll_once(parent.rmdir("c"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        };
        if attach_pid(&child, PID).is_err() {
            cleanup();
            return TestResult::Fail("attach pid failed");
        }
        let before = [counts(&child), counts(parent)];
        let given_up = with_test_pid_provider(|| {
            set_test_pid(PID);
            narf_memory::memcg::count_faults(false, 3);
            narf_memory::memcg::count_faults(true, 2);
            give_up()
        });
        let after = [counts(&child), counts(parent)];
        cleanup();
        let [given_up, taken] = match given_up {
            Ok(pages) => pages,
            Err(message) => return TestResult::Fail(message),
        };
        if given_up != taken {
            return TestResult::Fail("reclaim left pages that were given up");
        }
        for (before, after) in before.iter().zip(&after) {
            let more: [u64; 4] = core::array::from_fn(|key| after[key].wrapping_sub(before[key]));
            if more[..2] != [5, 2] {
                return TestResult::Fail("memory.stat does not count the faults of a process");
            }
            if more[2..] != [given_up, taken] {
                return TestResult::Fail("memory.stat does not count pages that were given up");
            }
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_counts_faults_and_lazyfree
);

/// `memory.stat` and `memory.numa_stat` count the pages of files that a program has mapped,
/// that are dirty and that are being written, in the cgroup that is charged for them and
/// in those above, until they are not any more.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_counts_the_use_of_file_pages() -> TestResult {
    use narf_memory::vmstat::{count_file_page_use, FilePageUse};

    use crate::page_cache::{release_mapped_folio, CacheFolio, FileMapping, PageCache, PageKey};
    use crate::writeback::BackingDevInfo;

    const PID: u64 = 4_200_000_195;
    const KEYS: [&str; 3] = ["file_mapped", "file_dirty", "file_writeback"];

    let counts = |cg: &TcbArc<dyn DirOps>| {
        let [stat, numa] =
            ["memory.stat", "memory.numa_stat"].map(|file| read_attr(cg, file).unwrap_or_default());
        KEYS.map(
            |key| match (stat_value(&stat, key), numa_stat_value(&numa, key)) {
                (Some(all), Some((by_node, _))) if all == by_node => all / 4096,
                _ => u64::MAX,
            },
        )
    };
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_files", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enabling memory below the test cgroup failed");
        }
        let Some(Ok(child)) = poll_once(parent.mkdir("c")) else {
            return TestResult::Fail("mkdir failed");
        };
        let bdi = BackingDevInfo::register("memcg-file-use");
        let cache = TcbArc::new(PageCache::new());
        cache.attach_bdi(&bdi);
        let told = |expected: [u64; 3], otherwise: &'static str| {
            let same = counts(&child) == expected && counts(parent) == expected;
            same.then_some(()).ok_or(otherwise)
        };
        let run = || -> Result<(), &'static str> {
            set_test_pid(PID);
            let folio = CacheFolio::alloc_zeroed().ok_or("no page for the cache")?;
            let frame = narf_memory::frame::alloc_user_frame();
            set_test_pid(0);
            let frame = frame.map_err(|_| "no page for a mapping")?;
            // One that a filesystem's own cache has.
            let key = PageKey {
                fs_id: 3,
                inode: 9,
                page_off: 0,
            };
            cache.__insert_folio_for_test(key, folio);
            let mapping = FileMapping::new(cache.clone(), key.fs_id, key.inode);
            let folio = mapping.lookup(0).ok_or("the page is not in its cache")?;
            let mapped = folio.mmap_frame();
            cache.mark_dirty(key);
            let cached = told([1, 1, 0], "memory.stat does not count a page of a cache");
            // One that only mappings brought in.
            let phys = frame.start_address();
            let none = FilePageUse::default();
            let stored_to = FilePageUse {
                mapped: true,
                dirty: true,
                writeback: false,
            };
            let written = FilePageUse {
                writeback: true,
                ..none
            };
            count_file_page_use(phys, none, stored_to);
            let both = told([2, 2, 0], "memory.stat does not count a page of a mapping");
            count_file_page_use(phys, stored_to, written);
            let writing = told([1, 1, 1], "memory.stat does not count a page being written");
            count_file_page_use(phys, written, none);
            drop(cache.take_dirty(key.fs_id, key.inode, 0, 1));
            release_mapped_folio(mapped);
            let after = told(
                [0; 3],
                "memory.stat counts pages that are clean and unmapped",
            );
            narf_memory::frame::free_frame(frame);
            cached.and(both).and(writing).and(after)
        };
        let result = match attach_pid(&child, PID) {
            Ok(_) => with_test_pid_provider(run),
            Err(_) => Err("attach pid failed"),
        };
        bdi.unregister();
        task_exited(PID);
        let _ = poll_once(parent.rmdir("c"));
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_counts_the_use_of_file_pages
);

/// The pages that a program has locked are the unevictable ones of the cgroup that they
/// are charged to, and of those above it, each once. They are on neither other list.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_tells_locked_pages() -> TestResult {
    use narf_memory::{frame, AddressSpace, Region, RegionPerms, VirtAddr, PAGE_SIZE};

    const PID: u64 = 4_200_000_196;
    const BASE: u64 = 0x0000_0080_01b0_0000;

    let lists = |cg: &TcbArc<dyn DirOps>| {
        narf_memory::lru::drain_all();
        let stat = read_attr(cg, "memory.stat").unwrap_or_default();
        ["inactive_anon", "active_anon", "unevictable"]
            .map(|key| stat_value(&stat, key).unwrap_or(u64::MAX / 2))
    };
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_locked", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let run = || -> Result<(), &'static str> {
            // SAFETY: paging and the frame allocator are live in the kernel suite.
            let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user")?;
            set_test_pid(PID);
            let pages = [frame::alloc_user_frame(), frame::alloc_user_frame()];
            set_test_pid(0);
            let [Ok(first), Ok(second)] = pages else {
                pages.into_iter().flatten().for_each(frame::free_frame);
                return Err("no memory");
            };
            let region = Region {
                base: VirtAddr::new(BASE),
                len: 2 * PAGE_SIZE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![first.start_address(), second.start_address()].into(),
            };
            // They go with the address space.
            space.map_region(region).map_err(|_| "map")?;
            // Only pages that are mapped become locked ones (`mlock_folio`).
            // SAFETY: the inactive root is live and owns the region just mapped.
            unsafe { space.materialize() }.map_err(|_| "materialize")?;
            if lists(cg) != [2 * PAGE_SIZE, 0, 0] {
                return Err("pages count as locked that are not");
            }
            space
                .mlock_range_onfault(VirtAddr::new(BASE), PAGE_SIZE)
                .map_err(|_| "mlock")?;
            if lists(cg) != [PAGE_SIZE, 0, PAGE_SIZE] {
                return Err("a locked page is not just on the list of its cgroup for these");
            }
            space
                .munlock_range(VirtAddr::new(BASE), PAGE_SIZE)
                .map_err(|_| "munlock")?;
            if lists(cg) != [2 * PAGE_SIZE, 0, 0] {
                return Err("a page that is not locked any more is not back on its list");
            }
            drop(space);
            if lists(cg) != [0; 3] {
                return Err("freed pages are on the lists of the cgroup");
            }
            Ok(())
        };
        let result = with_test_pid_provider(run);
        task_exited(PID);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_tells_locked_pages);

/// Anonymous memory for the reclaim tests: pages of an address space that the program
/// gave up with `MADV_FREE`, so that reclaim takes them without swap, but not where the
/// charge is made, since it has to unmap them.
#[cfg(feature = "cgroup-memory")]
struct GivenUp {
    space: Arc<narf_memory::AddressSpace>,
    pages: core::cell::Cell<u64>,
}

#[cfg(feature = "cgroup-memory")]
impl GivenUp {
    fn new() -> Result<Self, &'static str> {
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { narf_memory::AddressSpace::new_for_user() };
        let space = Arc::new(space.map_err(|_| "no address space")?);
        narf_memory::migrate::__resolve_for_test(&space);
        // Reclaim passes over an address space that no task has any more (`mmget_not_zero`).
        space.scheduler_attach_user_task();
        Ok(Self {
            space,
            pages: core::cell::Cell::new(0),
        })
    }

    /// `count` pages more, charged for `pid`, which stays the task that runs.
    fn fill(&self, pid: u64, count: usize) -> Result<(), &'static str> {
        use narf_memory::{frame, Region, RegionPerms, VirtAddr};
        const BASE: u64 = 0x0000_0080_3900_0000;

        let mut frames = alloc::vec::Vec::new();
        for _ in 0..count {
            let Ok(page) = frame::alloc_user_frame() else {
                for phys in frames {
                    frame::free_frame(narf_memory::PhysFrame::new(phys));
                }
                return Err("a page was refused");
            };
            frames.push(page.start_address());
        }
        // The page tables are not the cgroup's.
        set_test_pid(0);
        let base = VirtAddr::new(BASE + self.pages.get() * 4096);
        let len = count as u64 * 4096;
        self.pages.set(self.pages.get() + count as u64);
        let region = Region {
            base,
            len,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        };
        let install = |page: u64| {
            let at = VirtAddr::new(base.as_u64() + page * 4096);
            // SAFETY: the inactive root is live and owns the region just mapped.
            unsafe { self.space.demand_alloc_page(at) }.is_ok()
        };
        let mapped = self.space.map_region(region).is_ok()
            && (0..count as u64).all(install)
            && self.space.madvise_free(base, len).is_ok();
        narf_memory::lru::drain_all();
        set_test_pid(pid);
        mapped.then_some(()).ok_or("fixture mapping")
    }
}

#[cfg(feature = "cgroup-memory")]
impl Drop for GivenUp {
    fn drop(&mut self) {
        self.space.scheduler_detach_user_task();
    }
}

/// A charge refused at `memory.max` has the cgroup reclaimed, and the retry
/// succeeds without an OOM kill; with nothing to reclaim the OOM killer is
/// asked. `memory.high`, `memory.max` and `memory.reclaim` reclaim as they are
/// written.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_reclaim_at_the_limit() -> TestResult {
    fn run(cg: &TcbArc<dyn DirOps>, pid: u64) -> Result<(), &'static str> {
        let memory = GivenUp::new()?;
        let fill = |pages| memory.fill(pid, pages);
        set_test_pid(pid);
        write_attr(cg, "memory.max", b"64K").map_err(|()| "set memory.max failed")?;
        fill(16)?;
        let ooms = narf_memory::memcg_oom_requests();
        if narf_memory::frame::alloc_user_frame().is_ok() {
            return Err("a page over memory.max was admitted");
        }
        narf_memory::memcg::__run_requests_for_test();
        if narf_memory::memcg_oom_requests() != ooms {
            return Err("an OOM was queued although there was memory to reclaim");
        }
        fill(1)?;

        write_attr(cg, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        fill(100)?;
        let before = read_current(cg);
        write_attr(cg, "memory.reclaim", b"40K").map_err(|()| "memory.reclaim failed")?;
        if read_current(cg) + 10 * 4096 > before {
            return Err("memory.reclaim did not reclaim what was asked for");
        }
        write_attr(cg, "memory.high", b"200K").map_err(|()| "set memory.high failed")?;
        if read_current(cg) > 200 * 1024 {
            return Err("memory.high did not reclaim");
        }
        write_attr(cg, "memory.max", b"40K").map_err(|()| "set memory.max failed")?;
        if read_current(cg) > 40 * 1024 {
            return Err("memory.max did not reclaim");
        }

        // A charge over `memory.high` succeeds and tells the task to wait.
        write_attr(cg, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        write_attr(cg, "memory.high", b"40K").map_err(|()| "set memory.high failed")?;
        while narf_memory::memcg::take_high_wait().is_some() {}
        fill(11)?;
        if narf_memory::memcg::take_high_wait().is_none()
            || narf_memory::memcg::take_high_wait().is_some()
        {
            return Err("a task over memory.high does not wait once");
        }
        narf_memory::memcg::__run_requests_for_test();
        if read_current(cg) > 40 * 1024 {
            return Err("the charge over memory.high had nothing reclaimed");
        }

        // All goes that can, and then there is nothing left.
        let _ = write_attr(cg, "memory.reclaim", b"1G");
        if write_attr(cg, "memory.reclaim", b"1G").is_ok() || read_current(cg) != 0 {
            return Err("memory.reclaim must fail once nothing is left");
        }
        write_attr(cg, "memory.max", b"0").map_err(|()| "set memory.max failed")?;
        if narf_memory::frame::alloc_user_frame().is_ok() {
            return Err("a page over memory.max was admitted");
        }
        narf_memory::memcg::__run_requests_for_test();
        if narf_memory::memcg_oom_requests() == ooms {
            return Err("no OOM was queued with nothing to reclaim");
        }
        let _ = narf_memory::cgroup_charge::__run_memcg_oom_for_test();
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    narf_memory::memcg::__run_requests_for_test();
    with_root_controller("memory", "t_memcg_reclaim", |cg| {
        let pid: u64 = 4_200_000_123;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| run(cg, pid));
        task_exited(pid);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_reclaim_at_the_limit
);

/// A task whose page the limit of its cgroup refused takes some back there itself. The
/// `memory.stat` of the cgroup and of the one above it says who took how many: the task,
/// kswapd for a request that is left to it, or `memory.reclaim`.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_counts_who_reclaims() -> TestResult {
    use narf_memory::direct_reclaim::{direct_reclaim, Caller};
    use narf_memory::FrameAllocError;

    const LIMIT_PAGES: usize = 16;

    /// What kswapd, tasks and `memory.reclaim` took, and all together.
    fn stolen(cg: &TcbArc<dyn DirOps>) -> Option<[u64; 4]> {
        let stat = read_attr(cg, "memory.stat")?;
        let taken = [
            stat_value(&stat, "pgsteal_kswapd")?,
            stat_value(&stat, "pgsteal_direct")?,
            stat_value(&stat, "pgsteal_proactive")?,
            stat_value(&stat, "pgsteal")?,
        ];
        // Each was looked at.
        let looked_at = [
            stat_value(&stat, "pgscan_kswapd")?,
            stat_value(&stat, "pgscan_direct")?,
            stat_value(&stat, "pgscan_proactive")?,
            stat_value(&stat, "pgscan")?,
        ];
        let looked = taken
            .iter()
            .zip(&looked_at)
            .all(|(taken, seen)| taken <= seen);
        looked.then_some(taken)
    }

    fn run(
        parent: &TcbArc<dyn DirOps>,
        child: &TcbArc<dyn DirOps>,
        pid: u64,
    ) -> Result<(), &'static str> {
        const PAGES: u64 = LIMIT_PAGES as u64;
        let memory = GivenUp::new()?;
        let fill = |pages| memory.fill(pid, pages);
        set_test_pid(pid);
        write_attr(child, "memory.max", b"64K").map_err(|()| "set memory.max failed")?;
        fill(LIMIT_PAGES)?;
        let Err(FrameAllocError::ReservePressure(ticket)) = narf_memory::frame::alloc_user_frame()
        else {
            return Err("a page over memory.max was not refused with a ticket");
        };
        let task = Caller {
            may_swap: true,
            kernel_thread: false,
        };
        // It asks for more than there is, so that all goes.
        if !ticket.memcg || direct_reclaim(ticket, task) != LIMIT_PAGES || read_current(child) != 0
        {
            return Err("a task did not take pages back in its cgroup itself");
        }
        fill(1)?;
        if stolen(child) != Some([0, PAGES, 0, PAGES]) {
            return Err("memory.stat does not show what a task took back itself");
        }
        if direct_reclaim(ticket, task) != 0 {
            return Err("a task reclaimed in a cgroup that has room");
        }
        // The request of the refused page is done with.
        narf_memory::memcg::__run_requests_for_test();
        fill(LIMIT_PAGES - 1)?;
        if narf_memory::frame::alloc_user_frame().is_ok() {
            return Err("a page over memory.max was admitted");
        }
        narf_memory::memcg::__run_requests_for_test();
        let [by_kswapd, direct, _, _] = stolen(child).ok_or("memory.stat lacks a counter")?;
        if by_kswapd == 0 || direct != PAGES {
            return Err("memory.stat does not show what kswapd took back");
        }
        let left = read_current(child) / 4096;
        write_attr(child, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        fill(4)?;
        write_attr(child, "memory.reclaim", b"16K").map_err(|()| "memory.reclaim failed")?;
        let asked = (left + 4).saturating_sub(read_current(child) / 4096);
        if asked < 4 {
            return Err("memory.reclaim did not take four pages");
        }
        let all = Some([by_kswapd, PAGES, asked, by_kswapd + PAGES + asked]);
        if stolen(child) != all || stolen(parent) != all {
            return Err("memory.stat does not show what memory.reclaim took back");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    narf_memory::memcg::__run_requests_for_test();
    with_root_controller("memory", "t_memcg_who", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on the parent failed");
        }
        let pid: u64 = 4_200_000_139;
        let outcome = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(child)) if attach_pid(&child, pid).is_ok() => {
                with_test_pid_provider(|| run(parent, &child, pid))
            }
            _ => Err("could not set the cgroup up"),
        };
        task_exited(pid);
        narf_memory::memcg::__run_requests_for_test();
        let _ = poll_once(parent.rmdir("leaf"));
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_counts_who_reclaims);

/// How many processes [`PickingOomKiller`] took.
#[cfg(feature = "cgroup-memory")]
static OOM_PICKS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Takes the first process it is offered.
#[cfg(feature = "cgroup-memory")]
struct PickingOomKiller;

#[cfg(feature = "cgroup-memory")]
impl narf_memory::oom::OomKiller for PickingOomKiller {
    fn select_victim(&self) -> Option<narf_memory::oom::OomVictim> {
        None
    }
    fn select_victim_in(&self, pids: &[u64]) -> Option<narf_memory::oom::OomVictim> {
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { narf_memory::AddressSpace::new_for_user() }.ok()?;
        let pid = *pids.first()?;
        OOM_PICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Some(narf_memory::oom::OomVictim {
            pid,
            tid: pid,
            rss_pages: 1,
            address_space: Arc::new(space),
            retries_left: 0,
        })
    }
}

/// A write to `memory.max` or `memory.high` asks for all that is over the limit at once, however
/// much that is, and with `O_NONBLOCK` only sets the limit.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_limit_writes_reclaim_all_at_once() -> TestResult {
    use crate::cgroupfs::{memory, with_chain_states};
    const PAGES: usize = 1200;

    fn run(cg: &TcbArc<dyn DirOps>, pid: u64) -> Result<(), &'static str> {
        let given_up = GivenUp::new()?;
        set_test_pid(pid);
        given_up.fill(pid, PAGES)?;
        let set_only = |file: &str| {
            let options = crate::WriteOptions {
                nonblocking: true,
                ..Default::default()
            };
            let file = cg.lookup(file).ok_or("no file for the limit")?;
            match poll_once(file.write_with_options(0, b"64K", options)) {
                Some(Ok(3)) => Ok(()),
                _ => Err("a limit was not set with O_NONBLOCK"),
            }
        };
        for file in ["memory.high", "memory.max"] {
            set_only(file)?;
            if read_attr(cg, file).as_deref().map(str::trim) != Some("65536") {
                return Err("O_NONBLOCK set another limit");
            }
            if read_current(cg) < PAGES as u64 * 4096 {
                return Err("a write with O_NONBLOCK reclaimed");
            }
        }
        let mut id = 0;
        with_chain_states(pid, "memory", |state| {
            let state = state.as_any().downcast_ref::<memory::MemoryState>();
            if id == 0 {
                id = state.map_or(0, memory::MemoryState::memcg_id);
            }
        });
        let over = PAGES - 16;
        let freed = narf_memory::memcg::reclaim_over_limit(id, over);
        if freed.is_none_or(|freed| freed < over) || read_current(cg) > 64 * 1024 {
            return Err("one pass does not reclaim all that is over the limit");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    narf_memory::memcg::__run_requests_for_test();
    with_root_controller("memory", "t_memcg_limits", |cg| {
        let pid: u64 = 4_200_000_134;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| run(cg, pid));
        task_exited(pid);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_limit_writes_reclaim_all_at_once
);

/// While the process that the OOM killer took is still exiting, no other one is
/// killed for the same shortage.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_oom_waits_for_its_victim() -> TestResult {
    use core::sync::atomic::Ordering;
    static KILLER: PickingOomKiller = PickingOomKiller;

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    narf_memory::memcg::__run_requests_for_test();
    narf_memory::oom::register_oom_killer(&KILLER);
    OOM_PICKS.store(0, Ordering::Relaxed);
    let result = with_root_controller("memory", "t_memcg_victim", |cg| {
        let pids = [4_200_000_125u64, 4_200_000_126];
        if pids.iter().any(|pid| attach_pid(cg, *pid).is_err())
            || write_attr(cg, "memory.max", b"0").is_err()
        {
            return TestResult::Fail("could not set the cgroup up");
        }
        let short_of_memory = |pid: u64| {
            set_test_pid(pid);
            let refused = narf_memory::frame::alloc_user_frame().is_err();
            let _ = narf_memory::cgroup_charge::__run_memcg_oom_for_test();
            refused
        };
        let picks = with_test_pid_provider(|| {
            let first = short_of_memory(pids[0]) && OOM_PICKS.load(Ordering::Relaxed) == 1;
            let waited = short_of_memory(pids[1]) && OOM_PICKS.load(Ordering::Relaxed) == 1;
            // Whichever of the two it was.
            for pid in pids {
                task_exited(pid);
            }
            let other = 4_200_000_127;
            let again = attach_pid(cg, other).is_ok()
                && short_of_memory(other)
                && OOM_PICKS.load(Ordering::Relaxed) == 2;
            task_exited(other);
            (first, waited, again)
        });
        match picks {
            (true, true, true) => TestResult::Pass,
            (false, ..) => TestResult::Fail("no process was killed at the limit"),
            (_, false, _) => TestResult::Fail("a second process was killed too early"),
            _ => TestResult::Fail("no process was killed after the first had exited"),
        }
    });
    let _ = narf_memory::oom::reap_all();
    narf_memory::oom::__reset_oom_killer_for_test();
    result
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_oom_waits_for_its_victim
);

/// A task that reads files at its cgroup's limit reuses its own page cache, and
/// leaves that of others alone.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_page_cache_at_the_limit() -> TestResult {
    use crate::page_cache::{register_for_reclaim, CacheFolio, PageCache, PageKey};

    fn insert(cache: &PageCache, inode: u64, pages: u64) -> bool {
        (0..pages).all(|page_off| {
            let key = PageKey {
                fs_id: u32::MAX,
                inode,
                page_off,
            };
            CacheFolio::alloc_zeroed()
                .is_some_and(|folio| cache.__insert_folio_for_test(key, folio))
        })
    }

    fn run(cg: &TcbArc<dyn DirOps>, pid: u64, cache: &PageCache) -> Result<(), &'static str> {
        // Not charged to the cgroup.
        set_test_pid(0);
        if !insert(cache, 1, 32) {
            return Err("no page for the cache");
        }
        set_test_pid(pid);
        if !insert(cache, 2, 400) {
            return Err("reading on at the limit failed");
        }
        let events = read_attr(cg, "memory.events").unwrap_or_default();
        if read_current(cg) > 512 * 1024 || !events.contains("oom 0\n") {
            return Err("the limit was not kept by reclaim");
        }
        // Without the 64 pages that a CPU takes ahead for memory of the kernel once there is
        // room for them, which is after this.
        let in_use = || {
            narf_memory::kmem::__drain_for_test();
            read_current(cg)
        };
        let before = in_use();
        write_attr(cg, "memory.reclaim", b"64K swappiness=0")
            .map_err(|()| "memory.reclaim found no page cache")?;
        let after = in_use();
        if after + 64 * 1024 > before {
            let rows = ["file", "kernel"].map(|key| memory_stat(cg, key).unwrap_or(u64::MAX));
            return Err(alloc::format!(
                "memory.reclaim did not take 16 pages: {before} bytes before, {after} after, \
                 {} of files, {} of the kernel",
                rows[0],
                rows[1]
            )
            .leak());
        }
        let _ = write_attr(cg, "memory.reclaim", b"1G");
        if in_use() != 0 || cache.len() != 32 {
            return Err("reclaim did not take exactly the pages of the cgroup");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    let cache = TcbArc::new(PageCache::new());
    register_for_reclaim(&cache);
    with_root_controller("memory", "t_memcg_pagecache", |cg| {
        let pid: u64 = 4_200_000_124;
        if attach_pid(cg, pid).is_err() || write_attr(cg, "memory.max", b"512K").is_err() {
            return TestResult::Fail("could not set the cgroup up");
        }
        let outcome = with_test_pid_provider(|| run(cg, pid, &cache));
        cache.clear();
        task_exited(pid);
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(message) => TestResult::Fail(message),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_page_cache_at_the_limit
);

/// A cgroup removed while pages are still charged to it stays accountable:
/// freeing those pages later returns the parent to its baseline, and the
/// removed cgroup's id is released once nothing is charged to it.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_removed_cgroup_keeps_its_charges() -> TestResult {
    use alloc::vec::Vec;

    use crate::cgroupfs::{memory, with_chain_states};
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_parent", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on parent failed");
        }
        let leaf = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(leaf)) => leaf,
            _ => {
                let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
                return TestResult::Fail("mkdir leaf failed");
            }
        };
        let pid: u64 = 4_200_000_104;
        if attach_pid(&leaf, pid).is_err() {
            let _ = poll_once(parent.rmdir("leaf"));
            let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
            return TestResult::Fail("attach pid failed");
        }
        let mut leaf_state = None;
        with_chain_states(pid, "memory", |state| {
            if leaf_state.is_none() {
                leaf_state = Some(state.clone());
            }
        });
        let base = read_current(parent);
        let frames: Vec<_> = with_test_pid_provider(|| {
            set_test_pid(pid);
            (0..8)
                .filter_map(|_| narf_memory::frame::alloc_user_frame().ok())
                .collect()
        });
        let charged = read_current(parent);
        // The task leaves and the cgroup is removed with its pages charged.
        task_exited(pid);
        let removed = poll_once(parent.rmdir("leaf"));
        let id_while_charged = leaf_state
            .as_ref()
            .and_then(|s| s.as_any().downcast_ref::<memory::MemoryState>())
            .map_or(0, memory::MemoryState::memcg_id);
        for frame in &frames {
            narf_memory::frame::free_frame(*frame);
        }
        let after = read_current(parent);
        let id_after = leaf_state
            .as_ref()
            .and_then(|s| s.as_any().downcast_ref::<memory::MemoryState>())
            .map_or(0, memory::MemoryState::memcg_id);
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        if frames.len() != 8 || charged != base + 8 * 4096 {
            return TestResult::Fail("leaf pages were not charged through the parent");
        }
        if !matches!(removed, Some(Ok(()))) {
            return TestResult::Fail("rmdir of the emptied leaf failed");
        }
        if id_while_charged == 0 {
            return TestResult::Fail("a removed cgroup with charged pages lost its id");
        }
        if after != base {
            return TestResult::Fail("pages freed after rmdir did not uncharge the parent");
        }
        if id_after != 0 {
            return TestResult::Fail("a drained removed cgroup kept its id");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_removed_cgroup_keeps_its_charges
);

/// The number after `key` in `memory.stat` of `cg`.
#[cfg(feature = "cgroup-memory")]
fn memory_stat(cg: &TcbArc<dyn DirOps>, key: &str) -> Option<u64> {
    stat_value(&read_attr(cg, "memory.stat")?, key)
}

/// The page tables of a program are charged to the cgroup of the task that causes them,
/// past its `memory.max` as well, and go back to it whoever frees them.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_page_tables() -> TestResult {
    use narf_memory::kmem::make_up_for_tables;
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr, PAGE_SIZE};

    const PID: u64 = 4_200_000_140;
    const BASE: u64 = 0x0000_0080_3800_0000;

    fn run(cg: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let tables = || memory_stat(cg, "pagetables").ok_or("memory.stat has no pagetables");
        set_test_pid(PID);
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let first = tables()?;
        // The object of the address space is charged as well (`mm_cachep`).
        let object = memory_stat(cg, "slab_unreclaimable").unwrap_or(0);
        let kernel = first + object.next_multiple_of(PAGE_SIZE);
        if first == 0 || memory_stat(cg, "kernel") != Some(kernel) {
            return Err("the first page table of a program is not charged");
        }
        // The write takes back what the CPU keeps.
        write_attr(cg, "memory.max", kernel.to_string().as_bytes())
            .map_err(|()| "set memory.max failed")?;
        if read_current(cg) != kernel {
            return Err("more than the page tables and the address space is charged");
        }

        // The page itself is no part of this, nor is the object of its mapping.
        set_test_pid(0);
        let frame = narf_memory::frame::alloc_user_frame().map_err(|_| "no frame")?;
        let region = Region {
            base: VirtAddr::new(BASE),
            len: PAGE_SIZE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame.start_address()].into(),
        };
        space.map_region(region).map_err(|_| "fixture mapping")?;
        set_test_pid(PID);
        // SAFETY: the inactive root is live and owns the region just mapped.
        let mapped = unsafe { space.materialize() };
        // Nothing can be reclaimed, and a test cannot wait.
        let room = make_up_for_tables();
        let held = tables()?;
        write_attr(cg, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        if mapped.is_err() || held <= first || read_current(cg) != held + (kernel - first) {
            return Err("a page table is not charged past memory.max");
        }
        if room {
            return Err("the task does not make up for page tables past memory.max");
        }
        if !make_up_for_tables() {
            return Err("the task has to make up for its page tables twice");
        }
        let numa = read_attr(cg, "memory.numa_stat").unwrap_or_default();
        if numa_stat_value(&numa, "pagetables").map(|(total, _)| total) != Some(held) {
            return Err("memory.numa_stat does not have the page tables");
        }

        set_test_pid(0);
        drop(space);
        if tables()? != 0 || read_current(cg) != 0 {
            return Err("page tables that are gone are still charged");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_tables", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| run(cg));
        task_exited(PID);
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_page_tables);

/// The kernel stack of a new task and other pages of the kernel are charged to the cgroup
/// of the task that has them made. At its `memory.max` they are refused, but not to who may
/// not wait. They go back to it when it is gone, too.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_kernel_pages() -> TestResult {
    use narf_memory::kmem::{charge_frame, KernelItem, BATCH};
    use narf_memory::{KernelCharge, PAGE_SIZE};
    use narf_scheduler::stackful::UserStack;

    const PID: u64 = 4_200_000_141;

    fn run(parent: &TcbArc<dyn DirOps>, leaf: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let shows = |key: &str, bytes: u64| memory_stat(leaf, key) == Some(bytes);
        set_test_pid(PID);
        let stack = UserStack::new().ok_or("no stack")?;
        let size = memory_stat(leaf, "kernel_stack").unwrap_or(0);
        // The object of the task goes with it.
        let task = memory_stat(leaf, "slab_unreclaimable").unwrap_or(0);
        let held = size + task.next_multiple_of(PAGE_SIZE);
        if size == 0
            || task == 0
            || !shows("kernel", held)
            || memory_stat(parent, "kernel_stack") != Some(size)
        {
            return Err("a kernel stack is not charged to who has it made");
        }
        // The CPU keeps the rest of what it charged.
        if read_current(leaf) != held.max(u64::from(BATCH) * PAGE_SIZE) {
            return Err("a CPU does not charge for more than one time");
        }
        write_attr(leaf, "memory.max", held.to_string().as_bytes())
            .map_err(|()| "set memory.max failed")?;
        if read_current(leaf) != held {
            return Err("what a CPU keeps is not taken back at the limit");
        }

        let refused = UserStack::new().is_none();
        let lock = narf_lib::sync::IrqSafeSpinLock::new(());
        let guard = lock.lock();
        let forced = KernelCharge::waiting(KernelItem::Vmalloc, PAGE_SIZE);
        drop(guard);
        let over = read_current(leaf);
        let vmalloc = shows("vmalloc", PAGE_SIZE);
        write_attr(leaf, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        if !refused {
            return Err("a kernel stack past memory.max was not refused");
        }
        if forced.is_none() || over != held + PAGE_SIZE || !vmalloc {
            return Err("a charge that cannot wait was refused at memory.max");
        }
        drop(forced);
        set_test_pid(0);
        drop(stack);
        if !shows("kernel_stack", 0) || !shows("vmalloc", 0) || read_current(leaf) != 0 {
            return Err("a kernel stack that is gone is still charged");
        }

        // A page that has no row of its own, and is freed after the cgroup is gone.
        set_test_pid(PID);
        let frame = narf_memory::frame::alloc_frame().map_err(|_| "no frame")?;
        let charged = charge_frame(frame, KernelItem::Other);
        set_test_pid(0);
        let held = shows("kernel", PAGE_SIZE) && shows("slab", 0);
        task_exited(PID);
        let removed = poll_once(parent.rmdir("leaf"));
        let left = read_current(parent);
        narf_memory::frame::free_frame(frame);
        if !charged || !held {
            return Err("a page of the kernel is not charged");
        }
        if removed != Some(Ok(())) || left != PAGE_SIZE || read_current(parent) != 0 {
            return Err("a page of a removed cgroup did not go back to those above");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_pages", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enabling memory below the test cgroup failed");
        }
        let outcome = match poll_once(parent.mkdir("leaf")) {
            Some(Ok(leaf)) if attach_pid(&leaf, PID).is_ok() => {
                with_test_pid_provider(|| run(parent, &leaf))
            }
            _ => Err("could not set the cgroup up"),
        };
        task_exited(PID);
        let _ = poll_once(parent.rmdir("leaf"));
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_kernel_pages);

/// The pages that a vCPU runs with are charged to the cgroup of the task that makes it, the
/// page tables of its guest in the row `sec_pagetables`, although they are allocated with
/// locks held.
#[cfg(all(target_arch = "x86_64", not(test), feature = "cgroup-memory"))]
fn smoke_memcg_guest_page_tables() -> TestResult {
    use narf_memory::kmem::{__drain_for_test, charge_first};
    use narf_memory::PAGE_SIZE;
    use narf_virt::backend::{BridgePageSource, BRIDGE_SLAT_PAGES};

    const PID: u64 = 4_200_000_148;
    const TABLES: u64 = BRIDGE_SLAT_PAGES as u64 * PAGE_SIZE;

    fn run(leaf: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let shows = |key: &str, bytes: u64| memory_stat(leaf, key) == Some(bytes);
        let mut source = crate::devfs_kvm::KernelPageSource;
        // A new cgroup and process, with nothing in the stock of this CPU.
        __drain_for_test();
        set_test_pid(PID);
        write_attr(leaf, "memory.max", TABLES.to_string().as_bytes())
            .map_err(|()| "set memory.max failed")?;
        let refused = !charge_first(TABLES + PAGE_SIZE);
        let room = charge_first(TABLES);
        write_attr(leaf, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        if !refused || !room {
            return Err("room for a vCPU is not a matter of memory.max");
        }

        let lock = narf_lib::sync::IrqSafeSpinLock::new(());
        let guard = lock.lock();
        let tables = source.alloc_pages(BRIDGE_SLAT_PAGES);
        let block = source.alloc_pages(1);
        drop(guard);
        set_test_pid(0);
        let charged = shows("sec_pagetables", TABLES) && shows("kernel", TABLES + PAGE_SIZE);
        let both = tables.is_some() && block.is_some();
        for pages in tables.into_iter().chain(block) {
            source.free_pages(pages);
        }
        __drain_for_test();
        if !both || !charged {
            return Err("the pages of a vCPU are not charged to who has it made");
        }
        if !shows("sec_pagetables", 0) || !shows("kernel", 0) || read_current(leaf) != 0 {
            return Err("the pages of a vCPU that is gone are still charged");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_guest", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("could not attach the test process");
        }
        let outcome = with_test_pid_provider(|| run(cg));
        task_exited(PID);
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(all(target_arch = "x86_64", not(test), feature = "cgroup-memory"))]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_guest_page_tables);

/// `memory.stat` tells what an owner charges for by what it is.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_kernel_charge_has_a_row() -> TestResult {
    use narf_memory::kmem::KernelItem;
    use narf_memory::KernelCharge;

    const PID: u64 = 4_200_000_142;

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_rows", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let rows = || {
            ["percpu", "vmalloc", "slab_unreclaimable", "slab", "kernel"]
                .map(|key| memory_stat(cg, key).unwrap_or(u64::MAX))
        };
        let charges = with_test_pid_provider(|| {
            set_test_pid(PID);
            [
                KernelCharge::of(KernelItem::Percpu, 100),
                KernelCharge::of(KernelItem::Vmalloc, 8192),
                KernelCharge::current(24),
            ]
        });
        let held = rows();
        // By no task of the cgroup.
        drop(charges);
        let after = rows();
        task_exited(PID);
        // `kernel` has whole pages.
        if held != [100, 8192, 24, 24, 3 * 4096] {
            return TestResult::Fail("memory.stat does not tell the memory of the kernel apart");
        }
        if after != [0; 5] {
            return TestResult::Fail("memory given back is still in memory.stat");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_kernel_charge_has_a_row
);

/// Objects of the kernel are charged by bytes, from what a CPU has charged for its cgroup by
/// pages: `memory.stat` has every byte, `memory.current` whole pages. A CPU that serves more
/// cgroups than it has room for gives back what it kept for the first, and one that finds
/// its task in another cgroup charges that one.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_objects_are_charged_by_bytes() -> TestResult {
    use alloc::vec::Vec;

    use narf_memory::kmem::{charge_first, KernelItem, BATCH};
    use narf_memory::{KernelCharge, PAGE_SIZE};

    const PID: u64 = 4_200_000_143;
    // A CPU keeps something for four.
    const NAMES: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

    fn object(item: KernelItem, bytes: u64) -> Result<KernelCharge, &'static str> {
        KernelCharge::waiting(item, bytes).ok_or("an object below memory.max was refused")
    }

    fn run(cgs: &[TcbArc<dyn DirOps>]) -> Result<(), &'static str> {
        const BATCH_BYTES: u64 = BATCH as u64 * PAGE_SIZE;
        let first = &cgs[0];
        let rows = |cg: &TcbArc<dyn DirOps>| {
            ["slab_reclaimable", "slab_unreclaimable", "slab", "kernel"]
                .map(|key| memory_stat(cg, key).unwrap_or(u64::MAX))
        };
        set_test_pid(PID);
        let inode = object(KernelItem::SlabReclaimable, 600)?;
        let files: Vec<KernelCharge> = (0..10)
            .map(|_| object(KernelItem::SlabUnreclaimable, 200))
            .collect::<Result<_, _>>()?;
        if read_current(first) != BATCH_BYTES {
            return Err("a CPU charges for an object by itself");
        }
        if rows(first) != [600, 2000, 2600, PAGE_SIZE] {
            return Err("memory.stat does not have the bytes of the objects");
        }
        let numa = read_attr(first, "memory.numa_stat").unwrap_or_default();
        if numa_stat_value(&numa, "slab_unreclaimable").map(|(total, _)| total) != Some(2000) {
            return Err("memory.numa_stat does not have the bytes of the objects");
        }
        drop(files);
        if read_current(first) != BATCH_BYTES || rows(first) != [600, 0, 600, PAGE_SIZE] {
            return Err("objects that are gone are still in memory.stat");
        }

        // One object in each of the others. The task takes its charges along to none.
        let mut held = Vec::new();
        for cg in &cgs[1..] {
            attach_pid(cg, PID).map_err(|()| "moving the task failed")?;
            held.push(object(KernelItem::SlabUnreclaimable, 100)?);
            if rows(cg)[2] != 100 || rows(first)[2] != 600 {
                return Err("an object is charged to the cgroup its task was in before");
            }
        }
        if read_current(first) != PAGE_SIZE {
            return Err("a CPU keeps something for any number of cgroups");
        }

        // The rest of the page is there for other objects of the cgroup, below its limit.
        attach_pid(first, PID).map_err(|()| "moving the task back failed")?;
        write_attr(first, "memory.max", b"8192").map_err(|()| "set memory.max failed")?;
        let second = object(KernelItem::SlabUnreclaimable, PAGE_SIZE)?;
        let refused = KernelCharge::current(PAGE_SIZE).is_none();
        let first_too = !charge_first(2 * PAGE_SIZE);
        let forced = KernelCharge::current_anyway(PAGE_SIZE);
        let over = read_current(first);
        write_attr(first, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        if !refused || !first_too {
            return Err("an object past memory.max was not refused");
        }
        if over != 3 * PAGE_SIZE {
            return Err("an object that has to be was not charged past memory.max");
        }
        if !charge_first(2 * PAGE_SIZE) || rows(first)[2] != 600 + 2 * PAGE_SIZE {
            return Err("bytes are not made ready for an object");
        }

        // By no task of the cgroup.
        set_test_pid(0);
        drop((inode, second, forced, held));
        narf_memory::kmem::__drain_for_test();
        if cgs
            .iter()
            .any(|cg| rows(cg) != [0; 4] || read_current(cg) != 0)
        {
            return Err("objects that are gone are still charged");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_objects", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enabling memory below the test cgroup failed");
        }
        let cgs: Vec<TcbArc<dyn DirOps>> = NAMES
            .iter()
            .filter_map(|name| poll_once(parent.mkdir(name))?.ok())
            .collect();
        let outcome = if cgs.len() == NAMES.len() && attach_pid(&cgs[0], PID).is_ok() {
            with_test_pid_provider(|| run(&cgs))
        } else {
            Err("could not set the cgroups up")
        };
        task_exited(PID);
        for name in NAMES {
            let _ = poll_once(parent.rmdir(name));
        }
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_objects_are_charged_by_bytes
);

/// A page fault that needs a page table past `memory.max` is refused, keeps nothing, and
/// waits for room as for the page itself. It gets both once there is room.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_refuses_a_fault_its_page_table() -> TestResult {
    use narf_memory::{AddressSpace, AddressSpaceError, Region, RegionPerms, VirtAddr, PAGE_SIZE};

    const PID: u64 = 4_200_000_144;
    const BASE: u64 = 0x0000_0080_3900_0000;

    fn run(cg: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let tables = || memory_stat(cg, "pagetables").ok_or("memory.stat has no pagetables");
        // SAFETY: kernel tests run with paging and the frame allocator live.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
        let region = Region {
            base: VirtAddr::new(BASE),
            len: PAGE_SIZE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![narf_memory::PhysAddr::new(0)].into(),
        };
        space.map_region(region).map_err(|_| "fixture mapping")?;
        // SAFETY: as above, and no CPU loads this address space.
        let fault = || unsafe { space.demand_alloc_page(VirtAddr::new(BASE)) };
        let room_for = |pages: u64| {
            write_attr(cg, "memory.max", (pages * PAGE_SIZE).to_string().as_bytes())
                .map_err(|()| "set memory.max failed")
        };

        set_test_pid(PID);
        // For the page, and for none of its tables.
        room_for(1)?;
        let refused = fault();
        let left = (tables()?, read_current(cg));
        write_attr(cg, "memory.max", b"max").map_err(|()| "lift memory.max failed")?;
        narf_memory::memcg::__run_requests_for_test();
        if !matches!(refused, Err(AddressSpaceError::ReclaimPressure(ticket)) if ticket.memcg) {
            return Err("a page fault past memory.max got its page table");
        }
        if left != (0, 0) {
            return Err("a refused page fault keeps what it was charged for");
        }
        if fault().is_err() {
            return Err("a page fault is not resolved once there is room");
        }
        if tables()? == 0 || memory_stat(cg, "anon") != Some(PAGE_SIZE) {
            return Err("a page fault is not charged for what it got");
        }
        set_test_pid(0);
        drop(space);
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_fault", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| run(cg));
        task_exited(PID);
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_refuses_a_fault_its_page_table
);

/// The inode of a new file and the name in the cache are charged to the cgroup of the task
/// that has them made. Reclaim in that cgroup takes the names that nobody uses.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_names_and_inodes_are_charged() -> TestResult {
    use alloc::vec::Vec;

    use crate::pathwalk::{cache_file, lookup_token, Dentry};

    const PID: u64 = 4_200_000_145;
    const NAMES: [&str; 4] = ["one", "two", "three", "four"];

    fn run(cg: &TcbArc<dyn DirOps>) -> Result<(), &'static str> {
        let rows = || {
            ["slab_reclaimable", "slab_unreclaimable"]
                .map(|key| memory_stat(cg, key).unwrap_or(u64::MAX))
        };
        let fs = crate::MemFs::new("memcg-names");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(dir.clone());
        if rows() != [0, 0] {
            return Err("what no task of the cgroup made is charged");
        }
        set_test_pid(PID);
        let files: Vec<TcbArc<dyn crate::FileOps>> = NAMES
            .iter()
            .filter_map(|name| poll_once(dir.create(name))?.ok())
            .collect();
        let inodes = rows();
        let names: Vec<TcbArc<Dentry>> = NAMES
            .iter()
            .zip(&files)
            .filter_map(|(name, file)| {
                let token = lookup_token(&root, name)?;
                cache_file(&root, name, token, file.clone(), crate::FileType::File)
            })
            .collect();
        let cached = rows();
        set_test_pid(0);
        if files.len() != NAMES.len() || names.len() != NAMES.len() {
            return Err("could not make the files");
        }
        if inodes[0] != 0 || inodes[1] == 0 {
            return Err("the inode of a new file is not charged");
        }
        let each = core::mem::size_of::<Dentry>() as u64;
        // The inodes are not paid for twice.
        if cached != [4 * each, inodes[1]] {
            return Err("a name in the cache is not charged once");
        }

        let mut names = names.into_iter();
        let used = names.next().ok_or("no name")?;
        let unused: Vec<_> = names.map(|name| TcbArc::downgrade(&name)).collect();
        // What a cache lets go of is not counted as pages (`flush_reclaim_state`), and the
        // cgroup has nothing else: so there is less to be had than was asked for.
        if write_attr(cg, "memory.reclaim", b"4K").is_ok() {
            return Err("names that went count as pages that reclaim took back");
        }
        // One that is gone may wait for lookups that can still see it.
        let mut left = unused.iter().filter_map(TcbWeak::upgrade);
        if left.any(|name| !name.is_dropped()) {
            return Err("reclaim in the cgroup leaves a name that nobody uses");
        }
        if used.is_dropped() {
            return Err("reclaim in the cgroup took a name in use");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_names", |cg| {
        if attach_pid(cg, PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| run(cg));
        task_exited(PID);
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_names_and_inodes_are_charged
);

/// Reclaim in a cgroup asks for the names that are charged there and to those below it, not for
/// those of the cgroup beside it. The names of one that is removed are its parent's
/// (`memcg_reparent_list_lrus`).
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_names_go_by_their_cgroup() -> TestResult {
    use alloc::vec::Vec;

    use crate::pathwalk::{cache_file, lookup_token, Dentry};

    const PIDS: [u64; 2] = [4_200_000_146, 4_200_000_147];

    fn run(parent: &TcbArc<dyn DirOps>, own: &[TcbArc<dyn DirOps>; 2]) -> Result<(), &'static str> {
        let fs = crate::MemFs::new("memcg-name-lists");
        let dir = crate::FsInstance::root(&fs);
        let root = Dentry::root(dir.clone());
        let cached = |pid: u64, names: [&str; 2]| -> Result<Vec<TcbWeak<Dentry>>, &'static str> {
            names
                .into_iter()
                .map(|name| {
                    set_test_pid(pid);
                    let file = poll_once(dir.create(name)).and_then(Result::ok);
                    let dentry = file.and_then(|file| {
                        let token = lookup_token(&root, name)?;
                        cache_file(&root, name, token, file, crate::FileType::File)
                    });
                    set_test_pid(0);
                    let dentry = dentry.ok_or("could not cache a name")?;
                    Ok(TcbArc::downgrade(&dentry))
                })
                .collect()
        };
        let left = |names: &[TcbWeak<Dentry>]| {
            let there = names.iter().filter_map(TcbWeak::upgrade);
            there.filter(|name| !name.is_dropped()).count()
        };
        let one = cached(PIDS[0], ["one", "two"])?;
        let other = cached(PIDS[1], ["three", "four"])?;
        if [&own[0], &own[1]]
            .iter()
            .any(|cg| memory_stat(cg, "slab_reclaimable") == Some(0))
        {
            return Err("a name is not charged to the cgroup of its task");
        }
        // They do not count as pages.
        let _ = write_attr(&own[0], "memory.reclaim", b"4K");
        if left(&one) != 0 {
            return Err("reclaim in the cgroup leaves names that nobody uses");
        }
        if left(&other) != 2 {
            return Err("reclaim in a cgroup took the names of another one");
        }
        task_exited(PIDS[1]);
        if !matches!(poll_once(parent.rmdir("other")), Some(Ok(()))) {
            return Err("could not remove the cgroup");
        }
        if left(&other) != 2 {
            return Err("the names went with the cgroup that was charged");
        }
        let _ = write_attr(parent, "memory.reclaim", b"4K");
        if left(&other) != 0 {
            return Err("the cgroup above does not have the names of a removed one");
        }
        Ok(())
    }

    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    with_root_controller("memory", "t_memcg_name_lists", |parent| {
        if write_attr(parent, "cgroup.subtree_control", b"+memory").is_err() {
            return TestResult::Fail("enable memory on the parent failed");
        }
        let children = ["one", "other"].map(|name| poll_once(parent.mkdir(name)));
        let outcome = match children {
            [Some(Ok(one)), Some(Ok(other))] => {
                let own = [one, other];
                let attached = own
                    .iter()
                    .zip(PIDS)
                    .all(|(cg, pid)| attach_pid(cg, pid).is_ok());
                if attached {
                    with_test_pid_provider(|| run(parent, &own))
                } else {
                    Err("attach pid failed")
                }
            }
            _ => Err("could not set the cgroups up"),
        };
        PIDS.into_iter().for_each(task_exited);
        for name in ["one", "other"] {
            let _ = poll_once(parent.rmdir(name));
        }
        let _ = write_attr(parent, "cgroup.subtree_control", b"-memory");
        outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_names_go_by_their_cgroup
);

/// Page-cache and shmem pages are user memory: charged to the task that
/// brings them in, uncharged by their final free whoever frees them.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_page_cache_is_charged() -> TestResult {
    use crate::cgroupfs::memory;
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    with_root_controller("memory", "t_memcg_cache", |cg| {
        let pid: u64 = 4_200_000_105;
        if attach_pid(cg, pid).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let base = read_current(cg);
        let (folio_charged, after_drop) = with_test_pid_provider(|| {
            set_test_pid(pid);
            let folio = crate::page_cache::CacheFolio::alloc_zeroed();
            let charged = read_current(cg);
            set_test_pid(0);
            drop(folio);
            (charged, read_current(cg))
        });
        task_exited(pid);
        if folio_charged != base + 4096 {
            return TestResult::Fail("a page-cache folio was not charged to its task");
        }
        if after_drop != base {
            return TestResult::Fail("dropping a page-cache folio did not uncharge it");
        }
        TestResult::Pass
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!(
    "filesystem/cgroupfs/memcg",
    smoke_memcg_page_cache_is_charged
);

// ── cgroup.procs / cgroup.threads never list pid 0 ──────────────────
//
// A shell that reads `cgroup.procs` and `kill -9`s each entry kills its own
// process group on a `0`. Linux lists only tasks the reader can name. Drive
// the membership paths with a 0 (fork of a pid-less child, a thread with no
// tid) next to real members, exit
// some, and require every listed line to be a nonzero member still alive.
fn smoke_cgroup_procs_never_lists_pid_zero() -> TestResult {
    use crate::cgroupfs::{fork_inherit, fork_thread_inherit, thread_exited};

    let root = root_dir();
    let name = "t_procs_zero";
    let child = match poll_once(root.mkdir(name)) {
        Some(Ok(c)) => c,
        _ => return TestResult::Fail("mkdir failed"),
    };
    let parent: u64 = 3_300_000_201;
    let kids: [u64; 3] = [3_300_000_202, 3_300_000_203, 3_300_000_204];
    let thread: u64 = 3_300_000_205;
    let cleanup = || {
        for pid in [parent, kids[0], kids[1], kids[2], thread] {
            thread_exited(pid);
            task_exited(pid);
        }
        let _ = poll_once(root.rmdir(name));
    };
    if attach_pid(&child, parent).is_err() {
        cleanup();
        return TestResult::Fail("attach parent failed");
    }
    for kid in kids {
        fork_inherit(parent, kid);
    }
    fork_inherit(parent, 0);
    fork_thread_inherit(parent, parent, thread);
    fork_thread_inherit(parent, parent, 0);
    // Exits: a forked child and the thread go away.
    task_exited(kids[1]);
    thread_exited(thread);

    let lists = [
        read_attr(&child, "cgroup.procs").unwrap_or_default(),
        read_attr(&child, "cgroup.threads").unwrap_or_default(),
    ];
    let live = [parent, kids[0], kids[2]];
    for list in &lists {
        for line in list.lines() {
            match line.trim().parse::<u64>() {
                Ok(0) => {
                    cleanup();
                    return TestResult::Fail("a cgroup listing contained pid 0");
                }
                Ok(pid) if live.contains(&pid) => {}
                _ => {
                    cleanup();
                    return TestResult::Fail("a cgroup listing named an exited or foreign task");
                }
            }
        }
    }
    let procs = &lists[0];
    if live
        .iter()
        .any(|pid| !procs.lines().any(|l| l.trim() == pid.to_string()))
    {
        cleanup();
        return TestResult::Fail("a live member is missing from cgroup.procs");
    }
    cleanup();
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_procs_never_lists_pid_zero
);

// ── kernfs readdir positions ────────────────────────────────────────

/// `kernfs_fop_readdir`: a cgroup directory's positions are name hashes, so
/// removing each child a read returned (a cgroup tree teardown) before the
/// next read hides none of the others, and every position a read reported
/// is at or above the hash of the entry it resumes at.
fn smoke_cgroup_readdir_survives_rmdir_of_listed_children() -> TestResult {
    const CHILDREN: usize = 48;
    let root = root_dir();
    let parent_name = "t_rd_parent";
    let parent = match poll_once(root.mkdir(parent_name)) {
        Some(Ok(dir)) => dir,
        _ => return TestResult::Fail("mkdir of the parent cgroup failed"),
    };
    let mut created: alloc::vec::Vec<String> =
        (0..CHILDREN).map(|i| alloc::format!("c{i:03}")).collect();
    for name in &created {
        if !matches!(poll_once(parent.mkdir(name)), Some(Ok(_))) {
            return TestResult::Fail("mkdir of a child cgroup failed");
        }
    }
    let mut removed = alloc::vec::Vec::new();
    let mut pos = crate::DIR_POS_FIRST;
    let mut reads = 0usize;
    let result = 'reads: loop {
        let batch = match poll_once(parent.readdir_async(pos, 7)) {
            Some(Ok(batch)) => batch,
            _ => break Err("readdir_async failed"),
        };
        reads += 1;
        if reads > CHILDREN * 4 {
            break Err("readdir_async kept returning entries");
        }
        let Some(last) = batch.last() else {
            break Ok(());
        };
        pos = last.next;
        for entry in batch {
            if entry.next <= crate::kernfs_name_hash(&entry.name)
                || entry.next > crate::KERNFS_DIR_POS_END
            {
                break 'reads Err("an entry's next is not past its own name hash");
            }
            if entry.file_type == FileType::Dir {
                if !matches!(poll_once(parent.rmdir(&entry.name)), Some(Ok(()))) {
                    break 'reads Err("rmdir of a listed child cgroup failed");
                }
                removed.push(entry.name);
            }
        }
    };
    for name in &created {
        let _ = poll_once(parent.rmdir(name));
    }
    let _ = poll_once(root.rmdir(parent_name));
    if let Err(why) = result {
        return TestResult::Fail(why);
    }
    created.sort_unstable();
    removed.sort_unstable();
    if removed != created {
        return TestResult::Fail(
            "a read skipped or repeated a child cgroup while they were removed",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs/readdir",
    smoke_cgroup_readdir_survives_rmdir_of_listed_children
);

// ── Threaded cgroups (cgroup v2 thread mode) ─────────────────────────
//
// `cgroup.type` is derived the way Linux's `cgroup_type_show` derives it:
// only "threaded" is stored, "domain threaded" and "domain invalid" follow
// from the tree and revert when the threaded children go away.
fn smoke_cgroup_threaded_type_is_derived() -> TestResult {
    let root = root_dir();
    let dom_name = "t_thr_type_dom";
    let pid: u64 = 3_300_000_301;
    let _ = poll_once(root.rmdir(dom_name));
    let dom = match poll_once(root.mkdir(dom_name)) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("mkdir thread root failed"),
    };
    let cleanup = |msg: &'static str| -> TestResult {
        task_exited(pid);
        let root = root_dir();
        if let Some(d) = root.lookup_dir(dom_name) {
            if let Some(t) = d.lookup_dir("thr") {
                let _ = poll_once(t.rmdir("sub"));
            }
            let _ = poll_once(d.rmdir("thr"));
            let _ = poll_once(d.rmdir("dom"));
        }
        let _ = poll_once(root.rmdir(dom_name));
        TestResult::Fail(msg)
    };
    let (thr, sibling) = match (poll_once(dom.mkdir("thr")), poll_once(dom.mkdir("dom"))) {
        (Some(Ok(t)), Some(Ok(s))) => (t, s),
        _ => return cleanup("mkdir children failed"),
    };
    let ty = |d: &TcbArc<dyn DirOps>| read_attr(d, "cgroup.type").unwrap_or_default();
    if write_attr(&thr, "cgroup.type", b"threaded").is_err() {
        return cleanup("domain child could not become threaded");
    }
    if ty(&thr).trim() != "threaded" || ty(&dom).trim() != "domain threaded" {
        return cleanup("threaded child did not make its parent 'domain threaded'");
    }
    if ty(&sibling).trim() != "domain invalid" {
        return cleanup("domain sibling under a thread root was not 'domain invalid'");
    }
    // A domain cgroup created below a threaded one is "domain invalid" and
    // can host nothing.
    let sub = match poll_once(thr.mkdir("sub")) {
        Some(Ok(s)) => s,
        _ => return cleanup("mkdir below threaded cgroup failed"),
    };
    if ty(&sub).trim() != "domain invalid" {
        return cleanup("child of a threaded cgroup was not 'domain invalid'");
    }
    if attach_pid(&sub, pid).is_ok() || attach_pid(&sibling, pid).is_ok() {
        return cleanup("a 'domain invalid' cgroup accepted a process");
    }
    // Only "threaded" is writable, and only when the threaded domain is a
    // valid one: the sub-cgroup joins `dom`'s threaded subtree.
    if write_attr(&sub, "cgroup.type", b"domain").is_ok() {
        return cleanup("cgroup.type accepted 'domain'");
    }
    if write_attr(&sub, "cgroup.type", b"threaded").is_err() || ty(&sub).trim() != "threaded" {
        return cleanup("domain invalid child could not join the threaded subtree");
    }
    if attach_pid(&sub, pid).is_err() {
        return cleanup("threaded grandchild refused a process");
    }
    // The thread root lists the process; the threaded cgroup refuses a
    // cgroup.procs read but lists the thread.
    if !read_attr(&dom, "cgroup.procs")
        .unwrap_or_default()
        .lines()
        .any(|l| l == pid.to_string())
    {
        return cleanup("thread root cgroup.procs missed a threaded-subtree process");
    }
    if sub.lookup("cgroup.procs").is_none() || read_attr(&sub, "cgroup.procs").is_some() {
        return cleanup("threaded cgroup.procs read was not refused");
    }
    if !read_attr(&sub, "cgroup.threads")
        .unwrap_or_default()
        .lines()
        .any(|l| l == pid.to_string())
    {
        return cleanup("threaded cgroup.threads missed its leader");
    }
    task_exited(pid);
    // Removing the threaded children reverts the derived types.
    if !matches!(poll_once(thr.rmdir("sub")), Some(Ok(())))
        || !matches!(poll_once(dom.rmdir("thr")), Some(Ok(())))
    {
        return cleanup("rmdir of threaded children failed");
    }
    if ty(&dom).trim() != "domain" || ty(&sibling).trim() != "domain" {
        return cleanup("types did not revert after the threaded subtree went away");
    }
    let _ = poll_once(dom.rmdir("dom"));
    let _ = poll_once(root.rmdir(dom_name));
    TestResult::Pass
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_threaded_type_is_derived);

// `cgroup.threads` writes move one thread, only within its threaded domain;
// `cgroup.procs` writes move every thread; a fork from a threaded thread
// starts the child in that thread's cgroup.
fn smoke_cgroup_threads_write_moves_one_thread() -> TestResult {
    use crate::cgroupfs::{can_fork, fork_thread_inherit, thread_exited};

    let root = root_dir();
    let dom_name = "t_thr_move_dom";
    let other_name = "t_thr_move_other";
    let pid: u64 = 3_300_000_311;
    let tid1: u64 = 3_300_000_312;
    let tid2: u64 = 3_300_000_313;
    let child: u64 = 3_300_000_314;
    let _ = poll_once(root.rmdir(other_name));
    let cleanup = |msg: &'static str| -> TestResult {
        thread_exited(tid1);
        thread_exited(tid2);
        task_exited(child);
        task_exited(pid);
        let root = root_dir();
        if let Some(d) = root.lookup_dir(dom_name) {
            let _ = poll_once(d.rmdir("thr"));
        }
        let _ = poll_once(root.rmdir(dom_name));
        let _ = poll_once(root.rmdir(other_name));
        TestResult::Fail(msg)
    };
    let (dom, other) = match (
        poll_once(root.mkdir(dom_name)),
        poll_once(root.mkdir(other_name)),
    ) {
        (Some(Ok(d)), Some(Ok(o))) => (d, o),
        _ => return cleanup("mkdir failed"),
    };
    let thr = match poll_once(dom.mkdir("thr")) {
        Some(Ok(t)) => t,
        _ => return cleanup("mkdir threaded child failed"),
    };
    if write_attr(&thr, "cgroup.type", b"threaded").is_err() {
        return cleanup("could not make threaded child");
    }
    if attach_pid(&dom, pid).is_err() {
        return cleanup("attach process to thread root failed");
    }
    fork_thread_inherit(pid, pid, tid1);
    fork_thread_inherit(pid, pid, tid2);
    let ids = |d: &TcbArc<dyn DirOps>, f: &str| -> alloc::vec::Vec<u64> {
        read_attr(d, f)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    };
    if ids(&dom, "cgroup.threads") != [pid, tid1, tid2] {
        return cleanup("cgroup.threads did not list the leader and both threads");
    }
    // One thread moves into the threaded child; the others stay.
    if write_attr(&thr, "cgroup.threads", tid1.to_string().as_bytes()).is_err() {
        return cleanup("cgroup.threads write within the threaded domain failed");
    }
    if ids(&thr, "cgroup.threads") != [tid1] || ids(&dom, "cgroup.threads") != [pid, tid2] {
        return cleanup("cgroup.threads write moved more than one thread");
    }
    // The leader moves alone; the thread root still lists its process.
    if write_attr(&thr, "cgroup.threads", pid.to_string().as_bytes()).is_err() {
        return cleanup("leader cgroup.threads write failed");
    }
    if ids(&thr, "cgroup.threads") != [pid, tid1] || ids(&dom, "cgroup.threads") != [tid2] {
        return cleanup("leader move took other threads along");
    }
    if ids(&dom, "cgroup.procs") != [pid] {
        return cleanup("thread root cgroup.procs lost the process");
    }
    // A fork from a thread in the threaded child starts there.
    let Some(mut fork) = can_fork(pid, tid1) else {
        return cleanup("a fork was refused");
    };
    fork.join_process(tid1, pid, child);
    drop(fork);
    if !ids(&thr, "cgroup.threads").contains(&child) || !ids(&dom, "cgroup.procs").contains(&child)
    {
        return cleanup("fork did not inherit the forking thread's cgroup");
    }
    task_exited(child);
    // A thread cannot cross into another threaded domain.
    if write_attr(&other, "cgroup.threads", tid2.to_string().as_bytes()).is_ok() {
        return cleanup("cgroup.threads write crossed threaded domains");
    }
    // A cgroup.procs write moves every thread, whatever tid it names.
    if write_attr(&other, "cgroup.procs", tid2.to_string().as_bytes()).is_err() {
        return cleanup("cgroup.procs write of a thread id failed");
    }
    if ids(&other, "cgroup.threads") != [pid, tid1, tid2]
        || !ids(&thr, "cgroup.threads").is_empty()
        || !ids(&dom, "cgroup.threads").is_empty()
    {
        return cleanup("cgroup.procs write did not move the whole process");
    }
    if read_attr(&dom, "cgroup.type").unwrap_or_default().trim() != "domain threaded" {
        return cleanup("thread root lost its type while its threaded child remains");
    }
    thread_exited(tid1);
    thread_exited(tid2);
    task_exited(pid);
    let _ = poll_once(dom.rmdir("thr"));
    let _ = poll_once(root.rmdir(dom_name));
    let _ = poll_once(root.rmdir(other_name));
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_threads_write_moves_one_thread
);

// Per-thread freeze (Linux `cgroup_freeze_task`, `cgroup_freezer_migrate_task`
// and `cgroup_post_fork`): `cgroup.freeze` reaches each THREAD in the
// subtree, not whole processes, so freezing a threaded cgroup leaves the
// process's other threads running. Moves into and out of a frozen cgroup
// freeze and thaw the moved thread, and a nested `cgroup.freeze` keeps its
// subtree frozen when an ancestor thaws.
static FREEZE_CALLS: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u64, bool)>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn record_freeze(tid: u64, freeze: bool) {
    // Only this smoke's ids: a real process frozen meanwhile is not ours.
    if (3_300_000_400..3_300_000_500).contains(&tid) {
        FREEZE_CALLS.lock().push((tid, freeze));
    }
}

fn take_freeze_calls() -> alloc::vec::Vec<(u64, bool)> {
    let mut calls = core::mem::take(&mut *FREEZE_CALLS.lock());
    calls.sort_unstable();
    calls
}

fn smoke_cgroup_freeze_per_thread() -> TestResult {
    use crate::cgroupfs::{
        __test_swap_freeze_hook, fork_thread_inherit, thread_exited, thread_frozen,
    };

    let root = root_dir();
    let dom_name = "t_thr_freeze_dom";
    let pid: u64 = 3_300_000_401;
    let tid1: u64 = 3_300_000_402;
    let tid2: u64 = 3_300_000_403;
    let late: u64 = 3_300_000_404;
    let previous_hook = __test_swap_freeze_hook(Some(record_freeze));
    let _ = take_freeze_calls();
    let finish = |result: TestResult| -> TestResult {
        thread_exited(tid1);
        thread_exited(tid2);
        thread_exited(late);
        task_exited(pid);
        let root = root_dir();
        if let Some(d) = root.lookup_dir(dom_name) {
            if let Some(t) = d.lookup_dir("thr") {
                let _ = write_attr(&t, "cgroup.freeze", b"0");
                let _ = poll_once(t.rmdir("deep"));
            }
            let _ = write_attr(&d, "cgroup.freeze", b"0");
            let _ = poll_once(d.rmdir("thr"));
        }
        let _ = poll_once(root.rmdir(dom_name));
        let _ = __test_swap_freeze_hook(previous_hook);
        let _ = take_freeze_calls();
        result
    };
    let dom = match poll_once(root.mkdir(dom_name)) {
        Some(Ok(d)) => d,
        _ => return finish(TestResult::Fail("mkdir failed")),
    };
    let thr = match poll_once(dom.mkdir("thr")) {
        Some(Ok(t)) => t,
        _ => return finish(TestResult::Fail("mkdir threaded child failed")),
    };
    if write_attr(&thr, "cgroup.type", b"threaded").is_err() {
        return finish(TestResult::Fail("could not make threaded child"));
    }
    if attach_pid(&dom, pid).is_err() {
        return finish(TestResult::Fail("attach process to thread root failed"));
    }
    fork_thread_inherit(pid, pid, tid1);
    fork_thread_inherit(pid, pid, tid2);
    if write_attr(&thr, "cgroup.threads", tid1.to_string().as_bytes()).is_err() {
        return finish(TestResult::Fail("cgroup.threads write failed"));
    }
    let _ = take_freeze_calls();

    // Freezing the threaded child freezes tid1 alone: not the leader, not tid2.
    if write_attr(&thr, "cgroup.freeze", b"1").is_err() {
        return finish(TestResult::Fail("cgroup.freeze=1 on threaded child failed"));
    }
    if take_freeze_calls() != [(tid1, true)] {
        return finish(TestResult::Fail(
            "threaded freeze did not reach exactly its one thread",
        ));
    }
    if !thread_frozen(tid1, pid) || thread_frozen(tid2, pid) || thread_frozen(pid, pid) {
        return finish(TestResult::Fail(
            "thread_frozen disagrees with the placement",
        ));
    }
    // A thread moved in is frozen; moved back out, it is thawed.
    if write_attr(&thr, "cgroup.threads", tid2.to_string().as_bytes()).is_err()
        || take_freeze_calls() != [(tid2, true)]
    {
        return finish(TestResult::Fail(
            "a thread moved into a frozen cgroup was not frozen",
        ));
    }
    if write_attr(&dom, "cgroup.threads", tid2.to_string().as_bytes()).is_err()
        || take_freeze_calls() != [(tid2, false)]
    {
        return finish(TestResult::Fail(
            "a thread moved out of a frozen cgroup was not thawed",
        ));
    }
    // A thread born to a thread in the frozen cgroup starts frozen.
    fork_thread_inherit(tid1, pid, late);
    if !thread_frozen(late, pid) {
        return finish(TestResult::Fail(
            "a thread cloned in a frozen cgroup is not frozen",
        ));
    }
    thread_exited(late);
    let _ = take_freeze_calls();

    // Freezing the thread root reaches the threads that were not frozen
    // yet (the leader and tid2), not tid1 again.
    if write_attr(&dom, "cgroup.freeze", b"1").is_err() {
        return finish(TestResult::Fail("cgroup.freeze=1 on thread root failed"));
    }
    if take_freeze_calls() != [(pid, true), (tid2, true)] {
        return finish(TestResult::Fail(
            "root freeze did not reach exactly the unfrozen threads",
        ));
    }
    // Thawing the root leaves the child, which has its own freeze, frozen.
    if write_attr(&dom, "cgroup.freeze", b"0").is_err() {
        return finish(TestResult::Fail("cgroup.freeze=0 on thread root failed"));
    }
    if take_freeze_calls() != [(pid, false), (tid2, false)] {
        return finish(TestResult::Fail(
            "root thaw thawed a still-frozen descendant",
        ));
    }
    // A freeze under a frozen ancestor moves nobody.
    let deep = match poll_once(thr.mkdir("deep")) {
        Some(Ok(d)) => d,
        _ => return finish(TestResult::Fail("mkdir under threaded child failed")),
    };
    if write_attr(&deep, "cgroup.freeze", b"1").is_err() || !take_freeze_calls().is_empty() {
        return finish(TestResult::Fail(
            "freeze under a frozen ancestor called the hook",
        ));
    }
    let _ = write_attr(&deep, "cgroup.freeze", b"0");
    let _ = poll_once(thr.rmdir("deep"));
    if write_attr(&thr, "cgroup.freeze", b"0").is_err() || take_freeze_calls() != [(tid1, false)] {
        return finish(TestResult::Fail(
            "thaw of the threaded child did not reach its thread",
        ));
    }
    finish(TestResult::Pass)
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_freeze_per_thread);

// Threaded-controller rules: a threaded cgroup sees only threaded
// controllers, a thread root refuses domain controllers, and threaded
// controllers may be enabled next to a thread root's own processes.
#[cfg(all(feature = "cgroup-memory", feature = "cgroup-pids"))]
fn smoke_cgroup_threaded_controller_rules() -> TestResult {
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::memory::MemoryController));
    crate::cgroupfs::register_controller(TcbArc::new(crate::cgroupfs::pids::PidsController));

    let root = root_dir();
    let thr_name = "t_thr_ctl_thr";
    let dom_name = "t_thr_ctl_dom";
    let pid: u64 = 3_300_000_321;
    let cleanup = |msg: &'static str| -> TestResult {
        task_exited(pid);
        let root = root_dir();
        if let Some(d) = root.lookup_dir(dom_name) {
            let _ = poll_once(d.rmdir("thr"));
            let _ = write_attr(&d, "cgroup.subtree_control", b"-pids");
        }
        let _ = poll_once(root.rmdir(dom_name));
        let _ = poll_once(root.rmdir(thr_name));
        let _ = write_attr(&root, "cgroup.subtree_control", b"-memory -pids");
        TestResult::Fail(msg)
    };
    if write_attr(&root, "cgroup.subtree_control", b"+memory +pids").is_err() {
        return cleanup("root +memory +pids rejected");
    }
    // A threaded child of the root keeps pids and drops memory.
    let thr = match poll_once(root.mkdir(thr_name)) {
        Some(Ok(t)) => t,
        _ => return cleanup("mkdir threaded child of root failed"),
    };
    if write_attr(&thr, "cgroup.type", b"threaded").is_err() {
        return cleanup("root child could not become threaded");
    }
    let ctrls = read_attr(&thr, "cgroup.controllers").unwrap_or_default();
    if ctrls.contains("memory") || !ctrls.contains("pids") {
        return cleanup("threaded cgroup.controllers did not keep only threaded controllers");
    }
    if thr.lookup("memory.current").is_some() || thr.lookup("pids.max").is_none() {
        return cleanup("threaded cgroup kept domain controller files");
    }
    if write_attr(&thr, "cgroup.subtree_control", b"+memory").is_ok() {
        return cleanup("threaded cgroup enabled a domain controller");
    }
    if write_attr(&thr, "cgroup.subtree_control", b"+pids").is_err() {
        return cleanup("threaded cgroup refused a threaded controller");
    }
    let _ = write_attr(&thr, "cgroup.subtree_control", b"-pids");

    // A domain with its own process may distribute pids (a threaded
    // controller), which makes it a thread root; memory is then refused.
    let dom = match poll_once(root.mkdir(dom_name)) {
        Some(Ok(d)) => d,
        _ => return cleanup("mkdir domain failed"),
    };
    if attach_pid(&dom, pid).is_err() {
        return cleanup("attach to fresh domain failed");
    }
    if write_attr(&dom, "cgroup.subtree_control", b"+pids").is_err() {
        return cleanup("threaded controller refused next to the domain's process");
    }
    if read_attr(&dom, "cgroup.type").unwrap_or_default().trim() != "domain threaded" {
        return cleanup("domain with tasks and pids enabled was not a thread root");
    }
    if write_attr(&dom, "cgroup.subtree_control", b"+memory").is_ok() {
        return cleanup("thread root enabled a domain controller");
    }
    // Its domain children are invalid; a threaded child is fine.
    let child = match poll_once(dom.mkdir("thr")) {
        Some(Ok(c)) => c,
        _ => return cleanup("mkdir below thread root failed"),
    };
    if read_attr(&child, "cgroup.type").unwrap_or_default().trim() != "domain invalid" {
        return cleanup("domain child of a thread root was not 'domain invalid'");
    }
    if write_attr(&child, "cgroup.type", b"threaded").is_err() {
        return cleanup("child of a thread root could not become threaded");
    }
    if write_attr(&child, "cgroup.threads", pid.to_string().as_bytes()).is_err() {
        return cleanup("leader could not move into the thread root's threaded child");
    }
    task_exited(pid);
    let _ = poll_once(dom.rmdir("thr"));
    let _ = write_attr(&dom, "cgroup.subtree_control", b"-pids");
    let _ = poll_once(root.rmdir(dom_name));
    let _ = poll_once(root.rmdir(thr_name));
    let _ = write_attr(&root, "cgroup.subtree_control", b"-memory -pids");
    TestResult::Pass
}
#[cfg(all(feature = "cgroup-memory", feature = "cgroup-pids"))]
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_threaded_controller_rules
);

/// A cgroup's directory and files keep their extended attributes, `user.*` ones
/// up to the limit of kernfs. They go with the cgroup: a later one of the same
/// name has none.
fn smoke_cgroup_xattrs_go_with_the_cgroup() -> TestResult {
    use crate::simple_xattr::MAX_USER_XATTRS;
    const NAME: &str = "t_xattrs";
    let root = root_dir();
    let result = (|| {
        let made = poll_once(root.mkdir(NAME)).and_then(Result::ok);
        let dir = made.ok_or("mkdir failed")?;
        let set = |name: &str| poll_once(dir.set_xattr(name, b"v", 0));
        for index in 0..MAX_USER_XATTRS {
            if set(&alloc::format!("user.{index}")) != Some(Ok(())) {
                return Err("a cgroup did not take an attribute");
            }
        }
        if set("user.more") != Some(Err(FsError::NoSpace)) || set("trusted.t") != Some(Ok(())) {
            return Err("a cgroup takes 128 user attributes, and trusted ones beside them");
        }
        let file = dir.lookup("cgroup.procs").ok_or("no cgroup.procs")?;
        if poll_once(file.get_xattr("trusted.t")) != Some(Err(FsError::NotFound))
            || poll_once(file.set_xattr("user.f", b"file", 0)) != Some(Ok(()))
        {
            return Err("a file of a cgroup has no attributes of its own");
        }
        // Another handle to the same.
        let again = root.lookup_dir(NAME).ok_or("no such cgroup")?;
        let file = again.lookup("cgroup.procs").ok_or("no cgroup.procs")?;
        if poll_once(again.get_xattr("user.0")) != Some(Ok(b"v".to_vec()))
            || poll_once(file.list_xattr()) != Some(Ok(b"user.f\0".to_vec()))
        {
            return Err("the attributes are not the cgroup's");
        }
        if poll_once(again.remove_xattr("user.0")) != Some(Ok(()))
            || poll_once(again.remove_xattr("user.0")) != Some(Err(FsError::NotFound))
        {
            return Err("an attribute can be removed once");
        }
        if poll_once(root.rmdir(NAME)) != Some(Ok(())) {
            return Err("rmdir failed");
        }
        let made = poll_once(root.mkdir(NAME)).and_then(Result::ok);
        let names = poll_once(made.ok_or("mkdir failed")?.list_xattr());
        if names != Some(Ok(alloc::vec::Vec::new())) {
            return Err("a new cgroup has the attributes of an old one");
        }
        Ok(())
    })();
    let _ = poll_once(root.rmdir(NAME));
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "filesystem/cgroupfs",
    smoke_cgroup_xattrs_go_with_the_cgroup
);

/// The buffers of a socket are charged to the cgroup its maker was in: up to
/// `memory.max`, past it only by force, shown as `sock` in `memory.stat`, and
/// given back also after the cgroup was removed. What a CPU keeps ready for
/// sockets is there for any other charge.
#[cfg(feature = "cgroup-memory")]
fn smoke_memcg_socket_memory() -> TestResult {
    use crate::cgroupfs::memory;
    use narf_memory::{KernelCharge, SockMemcg, PAGE_SIZE};
    const NAME: &str = "t_memcg_sock";
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));
    let sock_stat = |cg: &TcbArc<dyn DirOps>| {
        read_attr(cg, "memory.stat")
            .unwrap_or_default()
            .lines()
            .find_map(|line| line.strip_prefix("sock ")?.parse::<u64>().ok())
    };
    let run = |cg: &TcbArc<dyn DirOps>| -> Result<(), &'static str> {
        let memcg = SockMemcg::current();
        if !memcg.is_some() {
            return Err("a socket made in a cgroup is not charged to it");
        }
        if !memcg.charge(1, false) || sock_stat(cg) != Some(PAGE_SIZE) {
            return Err("memory.stat does not show the memory of a socket");
        }
        // The write takes back what the CPU keeps.
        if write_attr(cg, "memory.max", b"8192").is_err() || read_current(cg) != PAGE_SIZE {
            return Err("a lower memory.max left unused pages with the CPUs");
        }
        if !memcg.charge(1, false) || memcg.charge(1, false) || read_current(cg) != 2 * PAGE_SIZE {
            return Err("socket memory does not end at memory.max");
        }
        // Not the batches that did not fit before.
        let events = read_attr(cg, "memory.events.local").unwrap_or_default();
        if !events.lines().any(|line| line == "max 1") {
            return Err("memory.events does not count the one refusal");
        }
        if !memcg.charge(1, true) || sock_stat(cg) != Some(3 * PAGE_SIZE) {
            return Err("a charge that must not fail was refused");
        }
        memcg.uncharge(3);
        if sock_stat(cg) != Some(0) {
            return Err("memory given back is still shown as a socket's");
        }
        let Some(other) = KernelCharge::current(2 * PAGE_SIZE) else {
            return Err("pages no socket has kept another charge out");
        };
        if read_current(cg) != 2 * PAGE_SIZE {
            return Err("pages no socket has are still charged");
        }
        drop(other);
        // The cgroup goes before its socket.
        if !memcg.charge(1, false) {
            return Err("a charge below memory.max was refused");
        }
        let before = stat_count(&root_dir(), "nr_dying_subsys_memory");
        task_exited(MEMCG_SOCK_PID);
        if poll_once(root_dir().rmdir(NAME)) != Some(Ok(())) {
            return Err("a cgroup with a socket cannot be removed");
        }
        if stat_count(&root_dir(), "nr_dying_subsys_memory") != before + 1 {
            return Err("a removed cgroup with a socket is not dying");
        }
        let clone = memcg.clone();
        drop(memcg);
        if !clone.charge(1, false) || clone.charge(2, false) {
            return Err("a removed cgroup does not keep its limit");
        }
        clone.uncharge(2);
        drop(clone);
        if stat_count(&root_dir(), "nr_dying_subsys_memory") != before {
            return Err("a removed cgroup is dying without a socket");
        }
        Ok(())
    };
    with_root_controller("memory", NAME, |cg| {
        if attach_pid(cg, MEMCG_SOCK_PID).is_err() {
            return TestResult::Fail("attach pid failed");
        }
        let outcome = with_test_pid_provider(|| {
            set_test_pid(MEMCG_SOCK_PID);
            run(cg)
        });
        task_exited(MEMCG_SOCK_PID);
        narf_memory::memcg::__run_requests_for_test();
        match outcome {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    })
}
#[cfg(feature = "cgroup-memory")]
const MEMCG_SOCK_PID: u64 = 4_200_000_190;
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs/memcg", smoke_memcg_socket_memory);

// ── Trees as deep as userspace makes them ───────────────────────────

/// Levels of the trees below: far more than the kernel stack has room for if
/// each one took a call.
const DEEP: usize = 1500;

/// Run `f` with the last of [`DEEP`] cgroups, each inside the one before it and
/// the first inside `top`. `control` is written to `cgroup.subtree_control` of
/// every one that gets a child. They are removed again afterwards.
fn with_deep_tree(
    top: &TcbArc<dyn DirOps>,
    control: Option<&[u8]>,
    f: impl FnOnce(&TcbArc<dyn DirOps>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut dirs = alloc::vec![top.clone()];
    let mut result = Ok(());
    while dirs.len() <= DEEP {
        let last = dirs[dirs.len() - 1].clone();
        if control.is_some_and(|c| write_attr(&last, "cgroup.subtree_control", c).is_err()) {
            result = Err("a level refused cgroup.subtree_control");
            break;
        }
        let Some(Ok(next)) = poll_once(last.mkdir("d")) else {
            result = Err("a level refused a child");
            break;
        };
        dirs.push(next);
    }
    if result.is_ok() {
        result = f(&dirs[dirs.len() - 1]);
    }
    while dirs.len() > 1 {
        dirs.pop();
        if poll_once(dirs[dirs.len() - 1].rmdir("d")) != Some(Ok(())) {
            result = result.and(Err("an empty level could not be removed"));
        }
    }
    result
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// The files of a cgroup that tell or change something about all below it work
/// at any depth, and so does letting go of a removed tree.
fn smoke_cgroup_deep_tree() -> TestResult {
    let root = root_dir();
    let pid: u64 = 4_100_371_301;
    let Some(Ok(top)) = poll_once(root.mkdir("t_deep")) else {
        return TestResult::Fail("mkdir failed");
    };
    let says = |dir: &TcbArc<dyn DirOps>, file: &str, line: &str| {
        read_attr(dir, file).is_some_and(|text| text.lines().any(|l| l == line))
    };
    let mut kept = None;
    let result = with_deep_tree(&top, None, |leaf| {
        kept = Some(leaf.clone());
        if !says(
            &top,
            "cgroup.stat",
            &alloc::format!("nr_descendants {DEEP}"),
        ) {
            return Err("cgroup.stat does not count every level");
        }
        if !says(&top, "cgroup.events", "populated 0") {
            return Err("an empty tree is populated");
        }
        if attach_pid(leaf, pid).is_err() {
            return Err("the last level refused a process");
        }
        if !says(&top, "cgroup.events", "populated 1") {
            return Err("a process in the last level does not populate the first");
        }
        if read_attr(&top, "cpu.stat").is_none() {
            return Err("cpu.stat cannot be read");
        }
        if write_attr(&top, "cgroup.freeze", b"1").is_err()
            || !says(&top, "cgroup.events", "frozen 0")
        {
            return Err("a tree is frozen before the process in its last level");
        }
        crate::cgroupfs::enter_frozen(pid);
        if !says(leaf, "cgroup.events", "frozen 1") || !says(&top, "cgroup.events", "frozen 1") {
            return Err("freezing the first level does not freeze the last");
        }
        if write_attr(&top, "cgroup.freeze", b"0").is_err()
            || !says(leaf, "cgroup.events", "frozen 0")
        {
            return Err("thawing the first level does not thaw the last");
        }
        task_exited(pid);
        if !says(&top, "cgroup.events", "populated 0") {
            return Err("the tree is populated after its last process left");
        }
        Ok(())
    });
    task_exited(pid);
    let counted_out = says(&top, "cgroup.stat", "nr_descendants 0");
    // The last level alone still holds every one above it.
    drop(kept);
    let _ = poll_once(root.rmdir("t_deep"));
    if result.is_ok() && !counted_out {
        return TestResult::Fail("cgroup.stat counts removed levels");
    }
    verdict(result)
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_deep_tree);

/// `cgroup_check_hierarchy_limits`: `mkdir` over `cgroup.max.descendants` or
/// `cgroup.max.depth` of a cgroup above is `EAGAIN`, and a removed cgroup makes
/// room again.
fn smoke_cgroup_mkdir_keeps_the_limits() -> TestResult {
    let root = root_dir();
    let Some(Ok(top)) = poll_once(root.mkdir("t_treemax")) else {
        return TestResult::Fail("mkdir failed");
    };
    let refused = |dir: &TcbArc<dyn DirOps>| {
        matches!(poll_once(dir.mkdir("over")), Some(Err(FsError::TryAgain)))
    };
    let result = (|| {
        write_attr(&top, "cgroup.max.descendants", b"2")
            .map_err(|()| "cgroup.max.descendants refused a number")?;
        let Some(Ok(a)) = poll_once(top.mkdir("a")) else {
            return Err("mkdir under the limit failed");
        };
        let Some(Ok(b)) = poll_once(a.mkdir("b")) else {
            return Err("mkdir under the limit failed");
        };
        if !refused(&top) || !refused(&b) {
            return Err("more descendants were made than cgroup.max.descendants");
        }
        if poll_once(a.rmdir("b")) != Some(Ok(()))
            || poll_once(a.mkdir("b")).is_none_or(|r| r.is_err())
        {
            return Err("a removed cgroup still counts");
        }
        write_attr(&top, "cgroup.max.descendants", b"max")
            .and_then(|()| write_attr(&top, "cgroup.max.depth", b"2"))
            .map_err(|()| "cgroup.max.depth refused a number")?;
        let Some(b) = a.lookup_dir("b") else {
            return Err("a cgroup is missing");
        };
        if !refused(&b) {
            return Err("a cgroup was made deeper than cgroup.max.depth");
        }
        Ok(())
    })();
    if let Some(a) = top.lookup_dir("a") {
        if let Some(b) = a.lookup_dir("b") {
            let _ = poll_once(b.rmdir("over"));
        }
        let _ = poll_once(a.rmdir("b"));
    }
    for name in ["a", "over"] {
        let _ = poll_once(top.rmdir(name));
    }
    let _ = poll_once(root.rmdir("t_treemax"));
    verdict(result)
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_mkdir_keeps_the_limits);

/// `populated` follows each of a cgroup's processes and children, not only the
/// first that comes or the last that goes.
fn smoke_cgroup_populated_counts() -> TestResult {
    let root = root_dir();
    let (a, b, c): (u64, u64, u64) = (4_100_371_311, 4_100_371_312, 4_100_371_313);
    let Some(Ok(top)) = poll_once(root.mkdir("t_popcount")) else {
        return TestResult::Fail("mkdir failed");
    };
    let populated = || read_attr(&top, "cgroup.events").is_some_and(|t| t.contains("populated 1"));
    let result = (|| {
        let Some(Ok(one)) = poll_once(top.mkdir("one")) else {
            return Err("mkdir failed");
        };
        let Some(Ok(two)) = poll_once(top.mkdir("two")) else {
            return Err("mkdir failed");
        };
        for (dir, pid) in [(&one, a), (&one, b), (&two, c)] {
            if attach_pid(dir, pid).is_err() || !populated() {
                return Err("a process in a child does not populate the parent");
            }
        }
        task_exited(a);
        if !populated() {
            return Err("one of two processes left and the parent is empty");
        }
        // From one child to the other: `one` is empty after it, `two` is not.
        if attach_pid(&two, b).is_err() || !populated() {
            return Err("a move between two children empties the parent");
        }
        task_exited(c);
        if !populated() {
            return Err("a process is left and the parent is empty");
        }
        task_exited(b);
        if populated() {
            return Err("every process left and the parent is populated");
        }
        Ok(())
    })();
    for pid in [a, b, c] {
        task_exited(pid);
    }
    for name in ["one", "two"] {
        let _ = poll_once(top.rmdir(name));
    }
    let _ = poll_once(root.rmdir("t_popcount"));
    verdict(result)
}
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_populated_counts);

/// The first and the last of [`DEEP`] states of `ctrl`, each the parent of the
/// next. Only the last one keeps those between them.
#[cfg(any(feature = "cgroup-cpu", feature = "cgroup-cpuset"))]
fn deep_states(
    ctrl: &dyn crate::cgroupfs::Controller,
) -> [TcbArc<dyn crate::cgroupfs::ControllerState>; 2] {
    let first = ctrl.new_state(None);
    let mut last = first.clone();
    for _ in 1..DEEP {
        last = ctrl.new_state(Some(last));
    }
    [first, last]
}

/// `cpu.weight` of the first level counts in the last one's effective weight.
#[cfg(feature = "cgroup-cpu")]
fn smoke_cgroup_deep_cpu_states() -> TestResult {
    let pid: u64 = 4_100_371_321;
    let [first, last] = deep_states(&crate::cgroupfs::cpu::CpuController);
    last.on_attach(pid);
    let written = first.write("cpu.weight", b"200").is_ok();
    let config = narf_scheduler::cgroup_cpu_config_for_key(pid);
    last.on_detach(pid);
    drop(last);
    if !written || config.is_none_or(|config| config.weight != 200) {
        return TestResult::Fail("the weight of the first level did not reach the last");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-cpu")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_deep_cpu_states);

/// `cpuset.cpus` of the first level bounds the last one's effective set.
#[cfg(feature = "cgroup-cpuset")]
fn smoke_cgroup_deep_cpuset_states() -> TestResult {
    const EFFECTIVE: &str = "cpuset.cpus.effective";
    let pid: u64 = 4_100_371_331;
    let [first, last] = deep_states(&crate::cgroupfs::cpuset::CpuSetController);
    let inherited = last.read(EFFECTIVE) == first.read(EFFECTIVE);
    last.on_attach(pid);
    let narrowed = first.write("cpuset.cpus", b"0").is_ok() && last.read(EFFECTIVE) == "0\n";
    let isolated = first.read("cpuset.cpus.isolated");
    last.on_detach(pid);
    drop(last);
    if !inherited {
        return TestResult::Fail("the last level does not inherit the first one's CPUs");
    }
    if !narrowed {
        return TestResult::Fail("narrowing the first level did not reach the last");
    }
    if isolated != "\n" {
        return TestResult::Fail("CPUs are isolated without an isolated partition");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup-cpuset")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_deep_cpuset_states);

/// An event of the last level counts in the first, and the states go when the
/// last one does.
#[cfg(feature = "cgroup-memory")]
fn smoke_cgroup_deep_memory_states() -> TestResult {
    use crate::cgroupfs::{memory, with_chain_states};
    crate::cgroupfs::register_controller(TcbArc::new(memory::MemoryController));

    let pid: u64 = 4_200_000_341;
    with_root_controller("memory", "t_deep_memory", |top| {
        let mut kept = None;
        let result = with_deep_tree(top, Some(b"+memory"), |leaf| {
            if attach_pid(leaf, pid).is_err() || write_attr(leaf, "memory.high", b"4096").is_err() {
                task_exited(pid);
                return Err("the last level could not be set up");
            }
            with_chain_states(pid, "memory", |state| {
                if kept.is_none() {
                    kept = Some(state.clone());
                }
            });
            let charged = memory::charge_hook_for_test(pid, 8192);
            let events = read_attr(top, "memory.events").unwrap_or_default();
            if charged {
                let _ = memory::charge_hook_for_test(pid, -8192);
            }
            let node = narf_memory::frame::local_node();
            let _ = narf_memory::reclaim::take_reclaim_request(node);
            // A level with a process in it cannot be removed.
            task_exited(pid);
            if !charged || !events.contains("high 1") {
                return Err("an event of the last level is not counted in the first");
            }
            Ok(())
        });
        task_exited(pid);
        drop(kept);
        verdict(result)
    })
}
#[cfg(feature = "cgroup-memory")]
kernel_test_in!("filesystem/cgroupfs", smoke_cgroup_deep_memory_states);
