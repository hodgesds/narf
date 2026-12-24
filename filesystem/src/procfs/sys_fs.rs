// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/fs/*` — filesystem sysctl knobs.
//!
//! # Fidelity notes
//!
//! Most keys are **accept-and-store**: writes parse and store the value so a
//! subsequent read returns the same number, and no kernel path consults it.
//!
//! The code that would obey these lives in `narf-userspace`, which DOES
//! depend on this crate — so unlike the `net.*` keys there is no
//! cross-crate obstacle, only a missing caller. A `pub` accessor here is
//! enough; several existed for a long time with no caller at all.
//!
//! Enforced, with the code that obeys it:
//!   - `nr_open`        — caps RLIMIT_NOFILE's hard limit in the rlimit
//!     transaction behind setrlimit/prlimit64.
//!   - `pipe-max-size`  — the ceiling `F_SETPIPE_SZ` may raise a pipe to
//!     (`userspace::pipe::set_capacity`).
//!   - `aio-max-nr`     — bounds the sum of every live AIO context's
//!     `nr_events` (`io_setup`).
//!   - `mount-max`      — the mounts one mount namespace may hold
//!     (`propagation::VfsRegistry::survey`).
//!   - `inotify/max_queued_events` — bounds each inotify instance's event
//!     queue, queueing one `IN_Q_OVERFLOW` record when it is reached.
//!
//! Accept-and-store, and why — the subsystem exists in every case below
//! except leases, so these are missing counters rather than missing
//! features:
//!   - `file-max` — needs a global count of open file descriptions.
//!   - `dentry-state` — read-only computed and stubbed at 0: there is no
//!     dcache to count.
//!   - `inotify/max_user_watches`, `inotify/max_user_instances`,
//!     `epoll/max_user_watches` — need per-user counters, and the hard part
//!     is decrementing on every teardown path (`aio-max-nr` needed three).
//!   - `pipe-user-pages-hard` — needs per-user pipe page accounting. Linux's
//!     default of 0 means unlimited, so the visible gap is small.
//!   - `lease-break-time` — `F_SETLEASE` is a stub returning EINVAL; there
//!     are no leases to break.
//!
//! Everything else stores the written integer in an `AtomicU64`.
//!
//! # Format notes
//!   - `file-nr`    emits "<open> <free> <max>" on one line (Linux 2.6+
//!     shape; earlier kernels used two integers — we use three).
//!   - `dentry-state` emits six space-separated integers; NARF stubs
//!     all six as 0 since there is no dcache yet.
//!
//! Linux refs:
//!   `fs/file.c`            (`file-max`, `file-nr`, `nr_open`)
//!   `fs/namespace.c`       (`mount-max`)
//!   `fs/inotify_user.c`    (inotify/* keys)
//!   `fs/pipe.c`            (`pipe-max-size`, `pipe-user-pages-hard`)
//!   `fs/aio.c`             (`aio-max-nr`)
//!   `fs/eventpoll.c`       (`epoll/max_user_watches`)
//!   `fs/locks.c`           (`lease-break-time`)
//!   `fs/dcache.c`          (`dentry-state`)
//!   `kernel/sysctl.c`      fs_table[]

extern crate alloc;

use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use super::sys::register_sysctl;
use super::sys::SysctlEntry;
use crate::FsError;

// ── Per-key storage cells ────────────────────────────────────────

// file-max: global open-file ceiling. Linux derives a memory-scaled
// default; systemd (and other bring-up code) then bumps it toward the
// i64 max via `/proc/sys/fs/file-max`. NARF doesn't enforce the ceiling
// yet, so seed it at the effective-unlimited value systemd expects to
// read back so its "bump fs.file-max" step is a no-op success.
static FILE_MAX: AtomicU64 = AtomicU64::new(9_223_372_036_854_775_807);
// nr_open: per-process fd-table ceiling. Linux default is 1024*1024.
/// `fs.nr_open` — the ceiling on RLIMIT_NOFILE's hard limit, enforced in
/// `narf-userspace`'s rlimit transaction.
pub static NR_OPEN: AtomicU64 = AtomicU64::new(1_048_576);
/// `fs.pipe-max-size`. Read by `pipe_set_size` in `narf-userspace`, which
/// depends on this crate, so it needs no shared-crate home the way the
/// `net.*` knobs do — only a public accessor.
pub static PIPE_MAX_SIZE: AtomicU64 = AtomicU64::new(1_048_576);
static PIPE_USER_PAGES_HARD: AtomicU64 = AtomicU64::new(0);
static INOTIFY_MAX_USER_WATCHES: AtomicU64 = AtomicU64::new(8192);
static INOTIFY_MAX_USER_INSTANCES: AtomicU64 = AtomicU64::new(128);
/// `fs.inotify.max_queued_events`. Read by the inotify implementation in
/// `narf-userspace`, which depends on this crate.
pub static INOTIFY_MAX_QUEUED_EVENTS: AtomicU64 = AtomicU64::new(16384);
/// `fs.mount-max` (`sysctl_mount_max`). Read when a mount tree is attached.
static MOUNT_MAX: AtomicU64 = AtomicU64::new(100_000);
/// `fs.aio-max-nr`. Read by `io_setup` in `narf-userspace`.
pub static AIO_MAX_NR: AtomicU64 = AtomicU64::new(65536);
static EPOLL_MAX_USER_WATCHES: AtomicU64 = AtomicU64::new(1 << 20); // 1 M, Linux default
static LEASE_BREAK_TIME: AtomicU64 = AtomicU64::new(45);

// ── Parse helpers ────────────────────────────────────────────────

fn parse_u64(s: &str) -> Result<u64, FsError> {
    s.parse::<u64>().map_err(|_| FsError::InvalidData)
}

fn parse_u64_range(s: &str, min: u64, max: u64) -> Result<u64, FsError> {
    let v = parse_u64(s)?;
    if v < min || v > max {
        Err(FsError::InvalidData)
    } else {
        Ok(v)
    }
}

// ── Read helpers ─────────────────────────────────────────────────

fn read_u64(cell: &AtomicU64) -> String {
    alloc::format!("{}\n", cell.load(Ordering::Relaxed))
}

// ── file-nr renderer ─────────────────────────────────────────────
//
// Linux format (fs/file.c `proc_nr_files`):
//   "<allocated> <unused-but-reserved> <max>\n"
// NARF doesn't track per-process fd allocation yet; report:
//   0  0  <file-max>
fn gen_file_nr() -> String {
    let max = FILE_MAX.load(Ordering::Relaxed);
    alloc::format!("0\t0\t{}\n", max)
}

// ── dentry-state renderer ────────────────────────────────────────
//
// Linux format (fs/dcache.c `proc_nr_dentry`):
//   "<nr_dentry> <nr_unused> <age_limit> <want_pages> 0 0\n"
// NARF has no dcache; stub all six as 0.
fn gen_dentry_state() -> String {
    String::from("0 0 0 0 0 0\n")
}

/// The per-instance inotify event-queue ceiling.
///
/// Linux drops an event that would exceed it and queues a single
/// `IN_Q_OVERFLOW` record in its place (`fsnotify_add_event`), so a reader
/// learns it missed something rather than silently losing it.
pub fn inotify_max_queued_events() -> usize {
    INOTIFY_MAX_QUEUED_EVENTS.load(Ordering::Relaxed) as usize
}

/// System-wide ceiling on the sum of every AIO context's `nr_events`.
///
/// Linux keeps a global `aio_nr` against it and answers EAGAIN from
/// `io_setup` when a new context would push the total over.
pub fn aio_max_nr() -> u64 {
    AIO_MAX_NR.load(Ordering::Relaxed)
}

// ── Registration ─────────────────────────────────────────────────

/// Register every `/proc/sys/fs/*` sysctl. Called once at boot.
/// Idempotent — repeated calls replace the existing entries.
// One read/write pair per `fs/mqueue/` key: a `ctl_table` entry carries
// plain fn pointers, and the values live with the IPC namespaces in
// `narf_userspace` (see `sys_kernel::install_ipc_sysctl_hooks`).
macro_rules! mq_limit_file {
    ($read:ident, $write:ident, $index:expr) => {
        fn $read() -> String {
            super::sys_kernel::read_ipc_limit_for($index)
        }
        fn $write(value: &str) -> Result<(), FsError> {
            super::sys_kernel::write_ipc_limit_for($index, value)
        }
    };
}

mq_limit_file!(read_mq_queues_max, write_mq_queues_max, 8);
mq_limit_file!(read_mq_msg_max, write_mq_msg_max, 9);
mq_limit_file!(read_mq_msgsize_max, write_mq_msgsize_max, 10);
mq_limit_file!(read_mq_msg_default, write_mq_msg_default, 11);
mq_limit_file!(read_mq_msgsize_default, write_mq_msgsize_default, 12);

pub fn register_all() {
    // file-max: global open-file ceiling; seeded at the i64-max
    // effective-unlimited value systemd expects to read back.
    register_sysctl(SysctlEntry {
        path: "fs/file-max",
        read: || read_u64(&FILE_MAX),
        write: Some(|s| {
            let v = parse_u64(s)?;
            FILE_MAX.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // file-nr: read-only three-integer snapshot.
    // Linux ref: `fs/file.c` proc_nr_files().
    // `ipc/mqueue.c`'s `mq_sysctls`, registered under `fs/mqueue/`: the
    // per-IPC-namespace POSIX message-queue limits, which `mq_open` enforces.
    // None of the five existed, so a `/etc/sysctl.d` drop-in naming one got
    // ENOENT and the limits were compile-time constants.
    for (path, key) in [
        ("fs/mqueue/queues_max", 8u8),
        ("fs/mqueue/msg_max", 9),
        ("fs/mqueue/msgsize_max", 10),
        ("fs/mqueue/msg_default", 11),
        ("fs/mqueue/msgsize_default", 12),
    ] {
        register_sysctl(SysctlEntry {
            path,
            read: match key {
                8 => read_mq_queues_max,
                9 => read_mq_msg_max,
                10 => read_mq_msgsize_max,
                11 => read_mq_msg_default,
                _ => read_mq_msgsize_default,
            },
            write: Some(match key {
                8 => write_mq_queues_max,
                9 => write_mq_msg_max,
                10 => write_mq_msgsize_max,
                11 => write_mq_msg_default,
                _ => write_mq_msgsize_default,
            }),
            perms: 0o644,
        });
    }
    register_sysctl(SysctlEntry {
        path: "fs/file-nr",
        read: gen_file_nr,
        write: None,
        perms: 0o444,
    });

    // nr_open: per-process fd table ceiling; Linux default 1024*1024.
    register_sysctl(SysctlEntry {
        path: "fs/nr_open",
        read: || read_u64(&NR_OPEN),
        write: Some(|s| {
            // Linux floor is BITS_PER_LONG (64 on x86_64); we mirror that.
            let v = parse_u64_range(s, 64, u64::MAX)?;
            NR_OPEN.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // mount-max: mounts in one mount namespace; Linux keeps it at least 1.
    register_sysctl(SysctlEntry {
        path: "fs/mount-max",
        read: || read_u64(&MOUNT_MAX),
        write: Some(|s| {
            let v = parse_u64_range(s, 1, 0x7fff_ffff)?;
            MOUNT_MAX.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // pipe-max-size: single-pipe buffer ceiling; default 1 MiB.
    // Linux ref: `fs/pipe.c` do_fcntl_setpipe_sz.
    register_sysctl(SysctlEntry {
        path: "fs/pipe-max-size",
        read: || read_u64(&PIPE_MAX_SIZE),
        write: Some(|s| {
            let v = parse_u64(s)?;
            // Must be a power-of-two and >= PAGE_SIZE (4096).
            if v < 4096 || !v.is_power_of_two() {
                return Err(FsError::InvalidData);
            }
            PIPE_MAX_SIZE.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // pipe-user-pages-hard: per-uid pipe-page hard limit; 0=disabled.
    register_sysctl(SysctlEntry {
        path: "fs/pipe-user-pages-hard",
        read: || read_u64(&PIPE_USER_PAGES_HARD),
        write: Some(|s| {
            let v = parse_u64(s)?;
            PIPE_USER_PAGES_HARD.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // inotify/max_user_watches: per-uid inotify watch ceiling; default 8192. Stub.
    register_sysctl(SysctlEntry {
        path: "fs/inotify/max_user_watches",
        read: || read_u64(&INOTIFY_MAX_USER_WATCHES),
        write: Some(|s| {
            let v = parse_u64(s)?;
            INOTIFY_MAX_USER_WATCHES.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // inotify/max_user_instances: per-uid inotify-fd ceiling; default 128. Stub.
    register_sysctl(SysctlEntry {
        path: "fs/inotify/max_user_instances",
        read: || read_u64(&INOTIFY_MAX_USER_INSTANCES),
        write: Some(|s| {
            let v = parse_u64(s)?;
            INOTIFY_MAX_USER_INSTANCES.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // inotify/max_queued_events: per-inotify-fd event queue depth; default 16384. Stub.
    register_sysctl(SysctlEntry {
        path: "fs/inotify/max_queued_events",
        read: || read_u64(&INOTIFY_MAX_QUEUED_EVENTS),
        write: Some(|s| {
            let v = parse_u64(s)?;
            INOTIFY_MAX_QUEUED_EVENTS.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // aio-max-nr: global AIO request ceiling; default 65536. Stub.
    register_sysctl(SysctlEntry {
        path: "fs/aio-max-nr",
        read: || read_u64(&AIO_MAX_NR),
        write: Some(|s| {
            let v = parse_u64(s)?;
            AIO_MAX_NR.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // epoll/max_user_watches: per-uid epoll watch ceiling. Stub.
    register_sysctl(SysctlEntry {
        path: "fs/epoll/max_user_watches",
        read: || read_u64(&EPOLL_MAX_USER_WATCHES),
        write: Some(|s| {
            let v = parse_u64(s)?;
            EPOLL_MAX_USER_WATCHES.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });

    // dentry-state: six-integer read-only snapshot. Stub: all zeros.
    register_sysctl(SysctlEntry {
        path: "fs/dentry-state",
        read: gen_dentry_state,
        write: None,
        perms: 0o444,
    });

    // lease-break-time: seconds to wait before breaking a lease; default 45.
    register_sysctl(SysctlEntry {
        path: "fs/lease-break-time",
        read: || read_u64(&LEASE_BREAK_TIME),
        write: Some(|s| {
            let v = parse_u64(s)?;
            LEASE_BREAK_TIME.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
}

// ── Public accessors for wired keys ─────────────────────────────

/// Current global file-max ceiling.
#[inline]
pub fn file_max() -> u64 {
    FILE_MAX.load(Ordering::Relaxed)
}

/// Current per-process nr_open limit.
#[inline]
pub fn nr_open() -> u64 {
    NR_OPEN.load(Ordering::Relaxed)
}

/// Mounts one mount namespace may hold.
#[inline]
pub(crate) fn mount_max() -> u64 {
    MOUNT_MAX.load(Ordering::Relaxed)
}

/// Current pipe-max-size ceiling in bytes.
#[inline]
pub fn pipe_max_size() -> u64 {
    PIPE_MAX_SIZE.load(Ordering::Relaxed)
}

// ── Tests ────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{lookup_registry, ProcNodeSnapshot};

fn sysctl_read(path: &[&str]) -> Option<String> {
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => String::from_utf8(f.read()).ok(),
        _ => None,
    }
}

fn sysctl_write(path: &[&str], val: &[u8]) -> Option<Result<usize, crate::FsError>> {
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => Some(f.write(val)),
        _ => None,
    }
}

fn ensure_registered() {
    register_all();
}

/// `count_mounts`: a namespace holds `fs.mount-max` mounts, and an attach that
/// would put one more in it, or in one it propagates to, is ENOSPC.
fn smoke_fs_mount_max_bounds_a_namespace() -> TestResult {
    ensure_registered();
    let auth = crate::bootstrap_mount_authority();
    let mount = |ns: &crate::MountNamespace, path: &str| {
        let fs: alloc::sync::Arc<dyn crate::FsInstance> =
            alloc::sync::Arc::new(crate::MemFs::new("mount-max"));
        ns.mount_arc_on_top(&auth, path, fs, 0, None).map(|_| ())
    };
    let small = crate::MountNamespace::from_mounts(&[], None, None);
    if mount(&small, "/").is_err()
        || mount(&small, "/s").is_err()
        || !small.change_propagation_at("/s", crate::MntPropagation::Shared, false)
    {
        return TestResult::Fail("setting up a shared mount failed");
    }
    let big = small.snapshot();
    if mount(&big, "/own").is_err() {
        return TestResult::Fail("mounting in the second namespace failed");
    }
    let limit = |max: &[u8]| matches!(sysctl_write(&["sys", "fs", "mount-max"], max), Some(Ok(_)));
    let set = limit(b"3\n");
    let private = mount(&small, "/p");
    let full = mount(&small, "/q");
    let _ = small.unmount("/p");
    let propagated = mount(&small, "/s/x");
    let restored = limit(b"100000\n");
    if !set || !restored {
        return TestResult::Fail("fs.mount-max could not be written");
    }
    if private.is_err() || !matches!(full, Err(FsError::NoSpace)) {
        return TestResult::Fail("a namespace must hold fs.mount-max mounts and no more");
    }
    if !matches!(propagated, Err(FsError::NoSpace)) || small.list().len() != 2 {
        return TestResult::Fail("a copy that does not fit must fail the whole attach");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_mount_max_bounds_a_namespace
);

fn smoke_fs_file_max_read() -> TestResult {
    ensure_registered();
    FILE_MAX.store(9_223_372_036_854_775_807, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "file-max"]) {
        Some(s) if s == "9223372036854775807\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/file-max default read did not return the i64-max ceiling"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_file_max_read);

fn smoke_fs_file_max_write_roundtrip() -> TestResult {
    ensure_registered();
    let w = sysctl_write(&["sys", "fs", "file-max"], b"8192\n");
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("fs/file-max write failed");
    }
    match sysctl_read(&["sys", "fs", "file-max"]) {
        Some(s) if s == "8192\n" => {
            FILE_MAX.store(9_223_372_036_854_775_807, Ordering::Relaxed); // restore
            TestResult::Pass
        }
        _ => TestResult::Fail("fs/file-max read after write did not round-trip"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_file_max_write_roundtrip
);

fn smoke_fs_file_nr_three_values() -> TestResult {
    ensure_registered();
    match sysctl_read(&["sys", "fs", "file-nr"]) {
        Some(s) => {
            // Must have exactly two tab-separated separators (three fields).
            let parts: alloc::vec::Vec<&str> = s.trim().split('\t').collect();
            if parts.len() == 3 {
                TestResult::Pass
            } else {
                TestResult::Fail("fs/file-nr did not return three tab-separated values")
            }
        }
        None => TestResult::Fail("fs/file-nr lookup failed"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_file_nr_three_values);

fn smoke_fs_pipe_max_size_default() -> TestResult {
    ensure_registered();
    PIPE_MAX_SIZE.store(1_048_576, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "pipe-max-size"]) {
        Some(s) if s == "1048576\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/pipe-max-size default should be '1048576\\n'"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_pipe_max_size_default);

fn smoke_fs_inotify_max_user_watches_default() -> TestResult {
    ensure_registered();
    INOTIFY_MAX_USER_WATCHES.store(8192, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "inotify", "max_user_watches"]) {
        Some(s) if s == "8192\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/inotify/max_user_watches default should be '8192\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_inotify_max_user_watches_default
);

fn smoke_fs_dentry_state_six_ints() -> TestResult {
    ensure_registered();
    match sysctl_read(&["sys", "fs", "dentry-state"]) {
        Some(s) => {
            let parts: alloc::vec::Vec<&str> = s.trim().split(' ').collect();
            if parts.len() == 6 && parts.iter().all(|p| p.parse::<u64>().is_ok()) {
                TestResult::Pass
            } else {
                TestResult::Fail("fs/dentry-state did not return six integer values")
            }
        }
        None => TestResult::Fail("fs/dentry-state lookup failed"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_dentry_state_six_ints);

fn smoke_fs_pipe_max_size_rejects_non_power_of_two() -> TestResult {
    ensure_registered();
    match sysctl_write(&["sys", "fs", "pipe-max-size"], b"65537\n") {
        Some(Err(crate::FsError::InvalidData)) => TestResult::Pass,
        _ => TestResult::Fail("fs/pipe-max-size should reject non-power-of-two values"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_pipe_max_size_rejects_non_power_of_two
);

fn smoke_fs_lease_break_time_default() -> TestResult {
    ensure_registered();
    LEASE_BREAK_TIME.store(45, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "lease-break-time"]) {
        Some(s) if s == "45\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/lease-break-time default should be '45\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_lease_break_time_default
);

fn smoke_fs_nr_open_default() -> TestResult {
    ensure_registered();
    NR_OPEN.store(1_048_576, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "nr_open"]) {
        Some(s) if s == "1048576\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/nr_open default should be '1048576\\n'"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_nr_open_default);

// systemd's early init bumps `/proc/sys/fs/nr_open` toward its ceiling.
// Verify the write parses and round-trips (a write failure surfaces as
// "Failed to bump fs.nr_open" in the boot log).
fn smoke_fs_nr_open_write_roundtrip() -> TestResult {
    ensure_registered();
    let w = sysctl_write(&["sys", "fs", "nr_open"], b"1073741816\n");
    if !matches!(w, Some(Ok(_))) {
        return TestResult::Fail("fs/nr_open write failed");
    }
    match sysctl_read(&["sys", "fs", "nr_open"]) {
        Some(s) if s == "1073741816\n" => {
            NR_OPEN.store(1_048_576, Ordering::Relaxed); // restore
            TestResult::Pass
        }
        _ => TestResult::Fail("fs/nr_open read after write did not round-trip"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_nr_open_write_roundtrip);

fn smoke_fs_pipe_user_pages_hard_default() -> TestResult {
    ensure_registered();
    PIPE_USER_PAGES_HARD.store(0, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "pipe-user-pages-hard"]) {
        Some(s) if s == "0\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/pipe-user-pages-hard default should be '0\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_pipe_user_pages_hard_default
);

fn smoke_fs_inotify_max_user_instances_default() -> TestResult {
    ensure_registered();
    INOTIFY_MAX_USER_INSTANCES.store(128, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "inotify", "max_user_instances"]) {
        Some(s) if s == "128\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/inotify/max_user_instances default should be '128\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_inotify_max_user_instances_default
);

fn smoke_fs_inotify_max_queued_events_default() -> TestResult {
    ensure_registered();
    INOTIFY_MAX_QUEUED_EVENTS.store(16384, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "inotify", "max_queued_events"]) {
        Some(s) if s == "16384\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/inotify/max_queued_events default should be '16384\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_inotify_max_queued_events_default
);

fn smoke_fs_aio_max_nr_default() -> TestResult {
    ensure_registered();
    AIO_MAX_NR.store(65536, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "aio-max-nr"]) {
        Some(s) if s == "65536\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/aio-max-nr default should be '65536\\n'"),
    }
}
kernel_test_in!("filesystem/procfs/sys_fs", smoke_fs_aio_max_nr_default);

fn smoke_fs_epoll_max_user_watches_default() -> TestResult {
    ensure_registered();
    EPOLL_MAX_USER_WATCHES.store(1048576, Ordering::Relaxed);
    match sysctl_read(&["sys", "fs", "epoll", "max_user_watches"]) {
        Some(s) if s == "1048576\n" => TestResult::Pass,
        _ => TestResult::Fail("fs/epoll/max_user_watches default should be '1048576\\n'"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_epoll_max_user_watches_default
);
