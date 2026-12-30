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
//!   - `protected_hardlinks` — whose files `link` may give another name
//!     (`may_linkat`).
//!   - `protected_symlinks`, `protected_fifos`, `protected_regular` — which
//!     links in a sticky directory a path walk follows (`may_follow_link`), and
//!     which files there `open` with `O_CREAT` takes (`may_create_in_sticky`).
//!   - `inotify/max_queued_events` — bounds each inotify instance's event
//!     queue, queueing one `IN_Q_OVERFLOW` record when it is reached.
//!   - `inotify/max_user_instances`, `inotify/max_user_watches` — what one
//!     user may have of them (`userspace::ucounts::Held`).
//!   - `fanotify/max_queued_events`, `fanotify/max_user_groups`,
//!     `fanotify/max_user_marks` — the same for fanotify, but for a group
//!     that a privileged caller made with `FAN_UNLIMITED_QUEUE` or
//!     `FAN_UNLIMITED_MARKS`.
//!   - `epoll/max_user_watches` — how many files the epolls of one user may
//!     watch in all.
//!
//! Accept-and-store, and why — the subsystem exists in every case below
//! except leases, so these are missing counters rather than missing
//! features:
//!   - `file-max` — needs a global count of open file descriptions.
//!   - `dentry-state` — read-only computed and stubbed at 0: there is no
//!     dcache to count.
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
//!   `fs/notify/inotify/inotify_user.c` (inotify/* keys)
//!   `fs/notify/fanotify/fanotify_user.c` (fanotify/* keys)
//!   `fs/pipe.c`            (`pipe-max-size`, `pipe-user-pages-hard`)
//!   `fs/aio.c`             (`aio-max-nr`)
//!   `fs/eventpoll.c`       (`epoll/max_user_watches`)
//!   `fs/locks.c`           (`lease-break-time`)
//!   `fs/dcache.c`          (`dentry-state`)
//!   `kernel/sysctl.c`      fs_table[]

extern crate alloc;

use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::OnceLock;

use super::sys::register_sysctl;
use super::sys::SysctlEntry;
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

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
/// `fs.inotify.max_user_watches`, [`FROM_RAM`] until it is written.
pub static INOTIFY_MAX_USER_WATCHES: AtomicU64 = AtomicU64::new(FROM_RAM);
/// `fs.inotify.max_user_instances`.
pub static INOTIFY_MAX_USER_INSTANCES: AtomicU64 = AtomicU64::new(128);
/// `fs.inotify.max_queued_events`. Read by the inotify implementation in
/// `narf-userspace`, which depends on this crate.
pub static INOTIFY_MAX_QUEUED_EVENTS: AtomicU64 = AtomicU64::new(16384);
/// `fs.fanotify.max_queued_events` (`FANOTIFY_DEFAULT_MAX_EVENTS`).
pub static FANOTIFY_MAX_QUEUED_EVENTS: AtomicU64 = AtomicU64::new(16384);
/// `fs.fanotify.max_user_groups` (`FANOTIFY_DEFAULT_MAX_GROUPS`).
pub static FANOTIFY_MAX_USER_GROUPS: AtomicU64 = AtomicU64::new(128);
/// `fs.fanotify.max_user_marks`, [`FROM_RAM`] until it is written.
pub static FANOTIFY_MAX_USER_MARKS: AtomicU64 = AtomicU64::new(FROM_RAM);
/// A limit that is still what [`marks_for_ram`] or [`epoll_watches_for_ram`]
/// makes of the memory.
const FROM_RAM: u64 = u64::MAX;
/// `fs.mount-max` (`sysctl_mount_max`). Read when a mount tree is attached.
static MOUNT_MAX: AtomicU64 = AtomicU64::new(100_000);
/// `fs.aio-max-nr`. Read by `io_setup` in `narf-userspace`.
pub static AIO_MAX_NR: AtomicU64 = AtomicU64::new(65536);
/// `fs.epoll.max_user_watches`, [`FROM_RAM`] until it is written.
pub static EPOLL_MAX_USER_WATCHES: AtomicU64 = AtomicU64::new(FROM_RAM);
static LEASE_BREAK_TIME: AtomicU64 = AtomicU64::new(45);
/// `fs.protected_hardlinks` (`sysctl_protected_hardlinks`). Off until a boot
/// script turns it on, as systemd's `50-default.conf` does.
static PROTECTED_HARDLINKS: AtomicU64 = AtomicU64::new(0);
/// `fs.protected_symlinks`, off at boot like the other three.
static PROTECTED_SYMLINKS: AtomicU64 = AtomicU64::new(0);
/// `fs.protected_fifos`: 1 is for directories that everybody may write to, 2
/// also for those that their group may.
static PROTECTED_FIFOS: AtomicU64 = AtomicU64::new(0);
/// `fs.protected_regular`, with the values of [`PROTECTED_FIFOS`].
static PROTECTED_REGULAR: AtomicU64 = AtomicU64::new(0);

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

/// `inotify_user_setup` and `fanotify_user_setup`: one user's watches or marks
/// may take a hundredth of the memory, but there are at least 8192 of them and
/// at most 1048576. Each is taken to cost what it does in Linux, a mark and the
/// two inodes that it keeps in memory.
fn marks_for_ram(ram_pages: u64) -> u64 {
    // `sizeof(struct inotify_inode_mark) + 2 * sizeof(struct inode)`.
    const MARK_COST: u64 = 1280;
    (ram_pages / 100 * narf_memory::PAGE_SIZE / MARK_COST).clamp(8192, 1_048_576)
}

/// `eventpoll_init`: one user's epoll watches may take 4% of the memory, each of
/// them what it does in Linux.
fn epoll_watches_for_ram(ram_pages: u64) -> u64 {
    // `EP_ITEM_COST`: `sizeof(struct epitem) + sizeof(struct eppoll_entry)`.
    const ITEM_COST: u64 = 120 + 64;
    ram_pages / 25 * narf_memory::PAGE_SIZE / ITEM_COST
}

/// The pages of memory that the frame allocator has or gave out.
fn ram_pages() -> u64 {
    let ram = narf_memory::frame::stats();
    ram.total.saturating_sub(ram.reserved) as u64
}

fn marks_limit(cell: &AtomicU64) -> u64 {
    match cell.load(Ordering::Relaxed) {
        FROM_RAM => {
            // Worked out once, as at boot there.
            static MARKS: OnceLock<u64> = OnceLock::new();
            *MARKS.get_or_init(|| marks_for_ram(ram_pages()))
        }
        written => written,
    }
}

/// How many files the epolls of one user may watch in all; one more is ENOSPC.
pub fn epoll_max_user_watches() -> u64 {
    match EPOLL_MAX_USER_WATCHES.load(Ordering::Relaxed) {
        FROM_RAM => {
            static WATCHES: OnceLock<u64> = OnceLock::new();
            *WATCHES.get_or_init(|| epoll_watches_for_ram(ram_pages()))
        }
        written => written,
    }
}

/// How many inotify instances one user may have; one more is EMFILE.
pub fn inotify_max_user_instances() -> u64 {
    INOTIFY_MAX_USER_INSTANCES.load(Ordering::Relaxed)
}

/// How many inotify watches one user may have in all; one more is ENOSPC.
pub fn inotify_max_user_watches() -> u64 {
    marks_limit(&INOTIFY_MAX_USER_WATCHES)
}

/// The event-queue ceiling of a fanotify group. As for inotify, one overflow
/// event stands for all that come after.
pub fn fanotify_max_queued_events() -> usize {
    FANOTIFY_MAX_QUEUED_EVENTS.load(Ordering::Relaxed) as usize
}

/// How many fanotify groups one user may have; one more is EMFILE.
pub fn fanotify_max_user_groups() -> u64 {
    FANOTIFY_MAX_USER_GROUPS.load(Ordering::Relaxed)
}

/// How many fanotify marks one user may have in all; one more is ENOSPC.
pub fn fanotify_max_user_marks() -> u64 {
    marks_limit(&FANOTIFY_MAX_USER_MARKS)
}

/// Write one of the limits above, which are ints in Linux
/// (`proc_doulongvec_minmax` over `[0, INT_MAX]`).
fn write_int(cell: &AtomicU64, value: &str) -> Result<(), FsError> {
    let value = parse_u64_range(value, 0, i32::MAX as u64)?;
    cell.store(value, Ordering::Relaxed);
    Ok(())
}

/// Whether a hard link to another user's file is restricted (`may_linkat`).
pub fn protected_hardlinks() -> bool {
    PROTECTED_HARDLINKS.load(Ordering::Relaxed) != 0
}

/// Whether following a symlink in a sticky directory that everybody may write
/// to is restricted (`may_follow_link`).
pub fn protected_symlinks() -> bool {
    PROTECTED_SYMLINKS.load(Ordering::Relaxed) != 0
}

/// How far opening a FIFO in a sticky directory with `O_CREAT` is restricted
/// (`may_create_in_sticky`): 0 to 2.
pub fn protected_fifos() -> u64 {
    PROTECTED_FIFOS.load(Ordering::Relaxed)
}

/// [`protected_fifos`] for a regular file.
pub fn protected_regular() -> u64 {
    PROTECTED_REGULAR.load(Ordering::Relaxed)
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

    // `namei_sysctls`.
    register_sysctl(SysctlEntry {
        path: "fs/protected_hardlinks",
        read: || read_u64(&PROTECTED_HARDLINKS),
        write: Some(|s| {
            let v = parse_u64_range(s, 0, 1)?;
            PROTECTED_HARDLINKS.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "fs/protected_symlinks",
        read: || read_u64(&PROTECTED_SYMLINKS),
        write: Some(|s| {
            let v = parse_u64_range(s, 0, 1)?;
            PROTECTED_SYMLINKS.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "fs/protected_fifos",
        read: || read_u64(&PROTECTED_FIFOS),
        write: Some(|s| {
            let v = parse_u64_range(s, 0, 2)?;
            PROTECTED_FIFOS.store(v, Ordering::Relaxed);
            Ok(())
        }),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "fs/protected_regular",
        read: || read_u64(&PROTECTED_REGULAR),
        write: Some(|s| {
            let v = parse_u64_range(s, 0, 2)?;
            PROTECTED_REGULAR.store(v, Ordering::Relaxed);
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

    // inotify/max_user_watches: per-uid inotify watch ceiling; default from RAM.
    register_sysctl(SysctlEntry {
        path: "fs/inotify/max_user_watches",
        read: || alloc::format!("{}\n", inotify_max_user_watches()),
        write: Some(|s| write_int(&INOTIFY_MAX_USER_WATCHES, s)),
        perms: 0o644,
    });

    // inotify/max_user_instances: per-uid inotify-fd ceiling; default 128.
    register_sysctl(SysctlEntry {
        path: "fs/inotify/max_user_instances",
        read: || read_u64(&INOTIFY_MAX_USER_INSTANCES),
        write: Some(|s| write_int(&INOTIFY_MAX_USER_INSTANCES, s)),
        perms: 0o644,
    });

    // `fanotify_table`: per-group event queue depth, per-uid group and mark
    // ceilings.
    register_sysctl(SysctlEntry {
        path: "fs/fanotify/max_queued_events",
        read: || read_u64(&FANOTIFY_MAX_QUEUED_EVENTS),
        write: Some(|s| write_int(&FANOTIFY_MAX_QUEUED_EVENTS, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "fs/fanotify/max_user_groups",
        read: || read_u64(&FANOTIFY_MAX_USER_GROUPS),
        write: Some(|s| write_int(&FANOTIFY_MAX_USER_GROUPS, s)),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "fs/fanotify/max_user_marks",
        read: || alloc::format!("{}\n", fanotify_max_user_marks()),
        write: Some(|s| write_int(&FANOTIFY_MAX_USER_MARKS, s)),
        perms: 0o644,
    });

    // inotify/max_queued_events: per-inotify-fd event queue depth; default 16384.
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

    // epoll/max_user_watches: per-uid epoll watch ceiling; default from RAM.
    register_sysctl(SysctlEntry {
        path: "fs/epoll/max_user_watches",
        read: || alloc::format!("{}\n", epoll_max_user_watches()),
        write: Some(|s| {
            // A `long` that is not negative.
            let v = parse_u64_range(s, 0, i64::MAX as u64)?;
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
        let fs: narf_lib::tcb_arena::TcbArc<dyn crate::FsInstance> =
            TcbArc::new(crate::MemFs::new("mount-max"));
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
    let watches = ["sys", "fs", "inotify", "max_user_watches"];
    let marks = ["sys", "fs", "fanotify", "max_user_marks"];
    // 1% of the memory, within `[8192, 1048576]`.
    let pages = |bytes: u64| bytes / narf_memory::PAGE_SIZE;
    if marks_for_ram(pages(64 << 20)) != 8192
        || marks_for_ram(pages(4 << 30)) != 33_552
        || marks_for_ram(pages(1 << 40)) != 1_048_576
    {
        return TestResult::Fail("the limit does not follow the memory as in Linux");
    }
    INOTIFY_MAX_USER_WATCHES.store(FROM_RAM, Ordering::Relaxed);
    let limit = sysctl_read(&watches).and_then(|s| s.trim().parse::<u64>().ok());
    if !limit.is_some_and(|limit| (8192..=1_048_576).contains(&limit)) {
        return TestResult::Fail("fs/inotify/max_user_watches has no default from the memory");
    }
    if sysctl_read(&marks) != sysctl_read(&watches) {
        return TestResult::Fail("fs/fanotify/max_user_marks has another default");
    }
    let written = sysctl_write(&watches, b"9000");
    let refused = sysctl_write(&watches, b"2147483648");
    let now = inotify_max_user_watches();
    INOTIFY_MAX_USER_WATCHES.store(FROM_RAM, Ordering::Relaxed);
    if !matches!(written, Some(Ok(_))) || !matches!(refused, Some(Err(_))) || now != 9000 {
        return TestResult::Fail("fs/inotify/max_user_watches does not take an int");
    }
    TestResult::Pass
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

fn smoke_fs_protected_hardlinks_is_a_switch() -> TestResult {
    ensure_registered();
    const PATH: &[&str] = &["sys", "fs", "protected_hardlinks"];
    let found = PROTECTED_HARDLINKS.load(Ordering::Relaxed);
    let on = sysctl_write(PATH, b"1\n");
    let read = sysctl_read(PATH);
    let past = sysctl_write(PATH, b"2\n");
    let kept = protected_hardlinks();
    PROTECTED_HARDLINKS.store(found, Ordering::Relaxed);
    if !matches!(on, Some(Ok(_))) || read.as_deref() != Some("1\n") {
        return TestResult::Fail("fs/protected_hardlinks did not take a 1");
    }
    if matches!(past, Some(Ok(_))) || !kept {
        return TestResult::Fail("fs/protected_hardlinks took a 2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_protected_hardlinks_is_a_switch
);

fn smoke_fs_protected_names_take_their_range() -> TestResult {
    ensure_registered();
    let switches: [(&str, &AtomicU64, &str, &str); 3] = [
        ("protected_symlinks", &PROTECTED_SYMLINKS, "1\n", "2\n"),
        ("protected_fifos", &PROTECTED_FIFOS, "2\n", "3\n"),
        ("protected_regular", &PROTECTED_REGULAR, "2\n", "3\n"),
    ];
    for (name, cell, most, past) in switches {
        let path = ["sys", "fs", name];
        let found = cell.load(Ordering::Relaxed);
        let set = sysctl_write(&path, most.as_bytes());
        let read = sysctl_read(&path);
        let over = sysctl_write(&path, past.as_bytes());
        let kept = sysctl_read(&path);
        cell.store(found, Ordering::Relaxed);
        if !matches!(set, Some(Ok(_))) || read.as_deref() != Some(most) {
            return TestResult::Fail("a protected_* sysctl did not take its highest value");
        }
        if matches!(over, Some(Ok(_))) || kept.as_deref() != Some(most) {
            return TestResult::Fail("a protected_* sysctl took a value past its range");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_protected_names_take_their_range
);

fn smoke_fs_epoll_max_user_watches_default() -> TestResult {
    ensure_registered();
    let watches = ["sys", "fs", "epoll", "max_user_watches"];
    // 4% of the memory, without bounds.
    let pages = |bytes: u64| bytes / narf_memory::PAGE_SIZE;
    if epoll_watches_for_ram(pages(16 << 30)) != 3_734_750 {
        return TestResult::Fail("the limit does not follow the memory as in Linux");
    }
    EPOLL_MAX_USER_WATCHES.store(FROM_RAM, Ordering::Relaxed);
    let limit = sysctl_read(&watches).and_then(|s| s.trim().parse::<u64>().ok());
    if limit != Some(epoll_watches_for_ram(ram_pages())) || limit == Some(0) {
        return TestResult::Fail("fs/epoll/max_user_watches has no default from the memory");
    }
    let written = sysctl_write(&watches, b"9000");
    let refused = sysctl_write(&watches, b"9223372036854775808");
    let now = epoll_max_user_watches();
    EPOLL_MAX_USER_WATCHES.store(FROM_RAM, Ordering::Relaxed);
    if !matches!(written, Some(Ok(_))) || !matches!(refused, Some(Err(_))) || now != 9000 {
        return TestResult::Fail("fs/epoll/max_user_watches does not take a long");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_fs",
    smoke_fs_epoll_max_user_watches_default
);
