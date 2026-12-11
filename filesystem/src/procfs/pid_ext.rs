// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extended per-pid `/proc/<pid>/*` files.
//!
//! Each file is a zero-allocation generator that pulls a snapshot
//! from the kernel via fn-pointer hooks wired in at boot.  If a
//! particular counter or datum has no NARF source at all, the file renders
//! the correct Linux shape with that field zeroed and carries a
//! `LINUX-GAP:` note naming what Linux reads and why NARF cannot —
//! tooling parses structure, not non-zero values. A zero that merely has
//! not been wired up yet is a bug, not a gap: `sched`, `schedstat`,
//! `wchan` and `syscall` all reported constants until the per-task
//! accounting and park state behind them were plumbed in.
//!
//! Linux refs:
//!   `fs/proc/base.c`    — per-pid file dispatch table
//!   `fs/proc/array.c`   — stat/status/sched renderers
//!   `fs/proc/fd.c`      — fd + fdinfo directories
//!   `fs/proc/task_mmu.c`— maps/smaps helpers

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

use super::{
    hook_auxv, hook_coredump_get, hook_coredump_set, hook_cwd_path, hook_environ, hook_exe_path,
    hook_fd_file, hook_fd_info, hook_fd_list, hook_fd_path, hook_fd_pidfd_pid, hook_nice,
    hook_ns_mountinfo_generation, hook_oom_adj_get, hook_oom_adj_set, hook_oom_score, hook_rlimits,
    hook_root_path, pid_entry_ino, proc_pid_ino, slice_read, task_info, ProcDirMarker,
};

// ── Extended flat-file enum ─────────────────────────────────────────

/// Extended per-pid file variants (beyond the core five).
#[derive(Copy, Clone, Debug)]
pub enum PidExtField {
    Io,
    ThreadIo(u64),
    Sched,
    Schedstat,
    Stack,
    Wchan,
    Syscall,
    Environ,
    Auxv,
    Limits,
    OomScore,
    OomScoreAdj,
    /// `/proc/<pid>/timerslack_ns` — the task's `timer_slack_ns`, mode
    /// 0666; reading or writing another task's needs `CAP_SYS_NICE` over
    /// it. Linux ref: `fs/proc/base.c:timerslack_ns_{show,write}`.
    TimerslackNs,
    CoredumpFilter,
    Mountinfo,
    Mountstats,
    /// `/proc/<pid>/mounts` — the per-pid mount table (same shape as
    /// /proc/mounts). systemd + util-linux read it to enumerate mounts.
    Mounts,
    Personality,
    Cgroup,
    /// `/proc/<pid>/loginuid` — the audit login uid. Writable:
    /// systemd-logind stamps it on session setup.
    /// Linux ref: `kernel/audit.c:audit_set_loginuid` via `fs/proc/base.c`.
    Loginuid,
    /// `/proc/<pid>/sessionid` — the audit session id (read-only).
    Sessionid,
    /// `/proc/<pid>/setgroups` — user-ns "allow"/"deny" for setgroups(2)
    /// inside the namespace. Writable one-shot; defaults to "allow".
    Setgroups,
    /// `/proc/<pid>/statm` — 7-field page-count memory summary.
    /// Linux ref: `fs/proc/array.c:proc_pid_statm`.
    Statm,
    /// `/proc/<pid>/ksm_merging_pages` and `/proc/<pid>/ksm_stat` (0400).
    /// Linux ref: `fs/proc/base.c:proc_pid_ksm_merging_pages`,
    /// `proc_pid_ksm_stat`.
    KsmMergingPages,
    KsmStat,
    /// `/proc/<pid>/exe` — magic symlink to the task's executable image.
    /// Linux ref: `fs/proc/base.c:proc_exe_link`.
    Exe,
    /// `/proc/<pid>/cwd` — magic symlink to the task's current working dir.
    /// Linux ref: `fs/proc/base.c:proc_cwd_link`.
    Cwd,
    /// `/proc/<pid>/root` — magic symlink to the task's root (chroot/ns root).
    /// Linux ref: `fs/proc/base.c:proc_root_link`.
    Root,
}

/// A single extended per-pid file with bound `pid`.
#[derive(Debug)]
pub struct PidExtFile {
    pub pid: u64,
    pub field: PidExtField,
    /// `/proc/<pid>/<name>`'s inode, set by `lookup_pid_ext` (0 for a node
    /// built directly, which only tests do).
    ino: u64,
    mountinfo_generation: AtomicU64,
    io_source: Option<Arc<dyn super::IoSource>>,
}

impl PidExtFile {
    pub(super) fn thread_io(pid: u64, outer_tid: u64, ino: u64) -> Self {
        let mut file = Self::new(pid, PidExtField::ThreadIo(outer_tid));
        file.ino = ino;
        file
    }

    pub fn new(pid: u64, field: PidExtField) -> Self {
        Self {
            pid,
            field,
            ino: 0,
            io_source: match field {
                PidExtField::Io => super::IO_ACCOUNTING_HOOK
                    .get()
                    .and_then(|bind| bind(pid, None)),
                PidExtField::ThreadIo(tid) => super::IO_ACCOUNTING_HOOK
                    .get()
                    .and_then(|bind| bind(pid, Some(tid))),
                _ => None,
            },
            mountinfo_generation: AtomicU64::new(hook_ns_mountinfo_generation(pid)),
        }
    }
}

impl FileOps for PidExtFile {
    // Linux semantic reference (local reference HEAD
    // b90c984d615e8ce2af96f5b1411a962d83fed2ad): fs/proc/base.c
    // proc_exe_link/proc_pid_get_link. The syscall layer validates the actual
    // proc inode before jumping to the retained executable, never its spelling.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn poll_readiness(&self) -> u32 {
        if !matches!(self.field, PidExtField::Mountinfo) {
            return crate::POLL_IN | crate::POLL_OUT;
        }
        let current = hook_ns_mountinfo_generation(self.pid);
        let observed = self.mountinfo_generation.load(Ordering::Acquire);
        // mountinfo remains an ordinary readable proc file. Linux's
        // mounts_poll() reports EPOLLIN|EPOLLRDNORM, but not EPOLLOUT: a
        // procfs sequence file has no writable side. Advertising POLLOUT
        // makes poll()/ppoll() users which include it return immediately and
        // can spin their monitor loop. Linux adds the mount-namespace change
        // edge to the normal readable readiness rather than replacing it.
        let mut ready = crate::POLL_IN;
        if current != observed {
            // Linux's proc_mounts_poll() returns both EPOLLPRI and EPOLLERR
            // for a mount-namespace event (fs/proc_namespace.c). libmount
            // treats that pair as its rescan trigger before systemd reaps a
            // successful mount helper.
            ready |= crate::POLL_PRI | crate::POLL_ERR;
        }
        ready
    }

    /// `mounts_poll`: `poll_wait(file, &ns->poll, wait)` then the generation
    /// compare. Every other field's readiness is constant, so it is answered
    /// without queueing anything.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        if matches!(self.field, PidExtField::Mountinfo) {
            return Some(crate::MOUNTINFO_WAIT.arm(id, interest, waker, || self.poll_readiness()));
        }
        Some(match self.poll_readiness() & interest {
            0 => core::task::Poll::Pending,
            ready => core::task::Poll::Ready(ready),
        })
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        if matches!(self.field, PidExtField::Mountinfo) {
            return Some(
                crate::MOUNTINFO_WAIT.arm_persistent(id, interest, waker, || self.poll_readiness()),
            );
        }
        Some(self.poll_readiness() & interest)
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        if matches!(self.field, PidExtField::Mountinfo) {
            crate::MOUNTINFO_WAIT.disarm(id);
        }
        true
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        if matches!(self.field, PidExtField::Mountinfo)
            && readiness & (crate::POLL_PRI | crate::POLL_ERR) != 0
        {
            // `proc_mounts_poll()`'s namespace sequence is per open file.
            // The poll or epoll instance that returns this event advances its
            // cursor; a parent epoll merely querying a nested monitor must
            // leave the edge available for the monitor to drain.
            self.mountinfo_generation
                .store(hook_ns_mountinfo_generation(self.pid), Ordering::Release);
            return crate::POLL_PRI | crate::POLL_ERR;
        }
        0
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let field = self.field;
        Box::pin(async move {
            if matches!(field, PidExtField::Io | PidExtField::ThreadIo(_)) {
                let io = self
                    .io_source
                    .as_ref()
                    .ok_or(FsError::NoSuchProcess)?
                    .snapshot()?;
                return slice_read(format_io(io).as_bytes(), offset, buf);
            }
            if let PidExtField::TimerslackNs = field {
                // `timerslack_ns_show` fails the read itself (EPERM), not
                // with an empty body.
                let ns = super::hook_timerslack_get(pid)?;
                return slice_read(format!("{}\n", ns).as_bytes(), offset, buf);
            }
            let bytes = render_ext(pid, field);
            slice_read(&bytes, offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let field = self.field;
        Box::pin(async move {
            match field {
                PidExtField::OomScoreAdj => {
                    let s = core::str::from_utf8(buf.trim_ascii_end())
                        .map_err(|_| FsError::InvalidData)?;
                    let val: i32 = s.parse().map_err(|_| FsError::InvalidData)?;
                    // Linux: range -1000..=1000; reject out-of-range.
                    if !(-1000..=1000).contains(&val) {
                        return Err(FsError::InvalidData);
                    }
                    hook_oom_adj_set(pid, val as i16).map_err(|_| FsError::InvalidData)?;
                    Ok(buf.len())
                }
                PidExtField::TimerslackNs => {
                    // `kstrtoull_from_user(buf, count, 10, &slack_ns)`.
                    let s = core::str::from_utf8(buf.trim_ascii_end())
                        .map_err(|_| FsError::InvalidData)?;
                    let ns: u64 = s.parse().map_err(|_| FsError::InvalidData)?;
                    super::hook_timerslack_set(pid, ns)?;
                    Ok(buf.len())
                }
                PidExtField::CoredumpFilter => {
                    let s = core::str::from_utf8(buf.trim_ascii_end())
                        .map_err(|_| FsError::InvalidData)?;
                    let stripped = s
                        .strip_prefix("0x")
                        .or_else(|| s.strip_prefix("0X"))
                        .unwrap_or(s);
                    let bits =
                        u32::from_str_radix(stripped, 16).map_err(|_| FsError::InvalidData)?;
                    hook_coredump_set(pid, bits).map_err(|_| FsError::InvalidData)?;
                    Ok(buf.len())
                }
                PidExtField::Loginuid => {
                    // systemd-logind writes the session's login uid. Accept and
                    // record it; u32::MAX clears it back to "unset".
                    let s = core::str::from_utf8(buf.trim_ascii_end())
                        .map_err(|_| FsError::InvalidData)?;
                    let uid: u32 = s.parse().map_err(|_| FsError::InvalidData)?;
                    loginuid_set(pid, uid);
                    Ok(buf.len())
                }
                PidExtField::Setgroups => {
                    // user-ns "allow"/"deny". NARF has no per-ns setgroups gate
                    // yet, so accept a well-formed value as a no-op rather than
                    // failing the write (systemd/newuidmap expect success).
                    let s = core::str::from_utf8(buf.trim_ascii_end())
                        .map_err(|_| FsError::InvalidData)?;
                    if s == "allow" || s == "deny" {
                        Ok(buf.len())
                    } else {
                        Err(FsError::InvalidData)
                    }
                }
                _ => Err(FsError::ReadOnly),
            }
        })
    }
    fn truncate<'a>(&'a self, _len: u64) -> FsFuture<'a, ()> {
        // These procfs pseudo-files hold a single small value, not sized
        // content. Linux ignores an `ftruncate(2)` on them (the write path
        // that matters is the value write). systemd/pam's audit loginuid
        // setter opens `/proc/self/loginuid` O_RDWR then `ftruncate(fd, 0)`
        // before writing the new uid; the default `FileOps::truncate`
        // returns `Unsupported` (→ EPERM), which aborted that write and made
        // `pam_loginuid` (session required) fail → the whole systemd-user PAM
        // session failed with EXIT_PAM. Accept truncate as a no-op success to
        // match Linux and let the loginuid write proceed. Only writable fields
        // are ever opened O_RDWR, so a no-op here cannot lose read-only data.
        Box::pin(async move { Ok(()) })
    }
    fn stat(&self) -> Stat {
        // Magic symlinks [[proc-magic-links]] must report S_IFLNK so that
        // sys_readlink and the VFS walker treat them correctly. Linux reports
        // st_size == 0 for procfs magic links; readlink uses the caller's
        // buffer length and does not depend on this hint.
        match self.field {
            PidExtField::Exe => {
                return Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode {
                        file_type: FileType::Symlink,
                        perms: 0o777,
                    },
                    mtime_cycles: 0,
                };
            }
            PidExtField::Cwd => {
                return Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode {
                        file_type: FileType::Symlink,
                        perms: 0o777,
                    },
                    mtime_cycles: 0,
                };
            }
            PidExtField::Root => {
                return Stat {
                    size: 0,
                    blocks: 0,
                    mode: Mode {
                        file_type: FileType::Symlink,
                        perms: 0o777,
                    },
                    mtime_cycles: 0,
                };
            }
            _ => {}
        }
        if let PidExtField::TimerslackNs = self.field {
            // `REG("timerslack_ns", S_IRUGO|S_IWUGO, ...)`: open to all; the
            // read and write check `CAP_SYS_NICE` for another task.
            return Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o666,
                },
                mtime_cycles: 0,
            };
        }
        if matches!(
            self.field,
            PidExtField::Io
                | PidExtField::ThreadIo(_)
                | PidExtField::KsmMergingPages
                | PidExtField::KsmStat
        ) {
            return Stat {
                size: 0,
                blocks: 0,
                mode: Mode {
                    file_type: FileType::File,
                    perms: 0o400,
                },
                mtime_cycles: 0,
            };
        }
        let writable = matches!(
            self.field,
            PidExtField::OomScoreAdj
                | PidExtField::CoredumpFilter
                | PidExtField::Loginuid
                | PidExtField::Setgroups
        );
        Stat {
            size: 0,
            blocks: 0,
            mode: if writable {
                Mode::FILE_RW
            } else {
                Mode::FILE_RO
            },
            mtime_cycles: 0,
        }
    }

    /// Per-pid files belong to the task, as Linux's `task_dump_owner` stamps
    /// them from its effective credentials. Without this the 0644 that
    /// `Mode::FILE_RW` now means would leave these root-owned, so a task
    /// could not write its own `oom_score_adj` or `loginuid`.
    fn owners(&self) -> (u32, u32) {
        if matches!(self.field, PidExtField::Io | PidExtField::ThreadIo(_)) {
            return self.io_source.as_ref().map_or((0, 0), |io| io.owners());
        }
        super::task_file_owners(self.pid)
    }
}

/// Look up an extended per-pid file by `name` for `pid`.  Returns
/// `None` when the name is unknown — the caller falls through or
/// returns an error.
pub fn lookup_pid_ext(pid: u64, name: &str) -> Option<PidExtFile> {
    let field = match name {
        "io" => PidExtField::Io,
        "sched" => PidExtField::Sched,
        "schedstat" => PidExtField::Schedstat,
        "stack" => PidExtField::Stack,
        "wchan" => PidExtField::Wchan,
        "syscall" => PidExtField::Syscall,
        "environ" => PidExtField::Environ,
        "auxv" => PidExtField::Auxv,
        "limits" => PidExtField::Limits,
        "oom_score" => PidExtField::OomScore,
        "oom_score_adj" => PidExtField::OomScoreAdj,
        "timerslack_ns" => PidExtField::TimerslackNs,
        "coredump_filter" => PidExtField::CoredumpFilter,
        "mountinfo" => PidExtField::Mountinfo,
        "mountstats" => PidExtField::Mountstats,
        "mounts" => PidExtField::Mounts,
        "personality" => PidExtField::Personality,
        "cgroup" => PidExtField::Cgroup,
        "statm" => PidExtField::Statm,
        "ksm_merging_pages" => PidExtField::KsmMergingPages,
        "ksm_stat" => PidExtField::KsmStat,
        "loginuid" => PidExtField::Loginuid,
        "sessionid" => PidExtField::Sessionid,
        "setgroups" => PidExtField::Setgroups,
        // Magic symlinks [[proc-magic-links]].
        "exe" => PidExtField::Exe,
        "cwd" => PidExtField::Cwd,
        "root" => PidExtField::Root,
        _ => return None,
    };
    let mut file = PidExtFile::new(pid, field);
    file.ino = pid_entry_ino(pid, name);
    Some(file)
}

// ── Renderers ───────────────────────────────────────────────────────

fn render_ext(pid: u64, field: PidExtField) -> Vec<u8> {
    match field {
        PidExtField::Io | PidExtField::ThreadIo(_) => unreachable!("I/O uses a fallible read"),
        PidExtField::Sched => render_sched(pid).into_bytes(),
        PidExtField::Schedstat => render_schedstat(pid).into_bytes(),
        PidExtField::Stack => render_stack(pid).into_bytes(),
        PidExtField::Wchan => render_wchan(pid).into_bytes(),
        PidExtField::Syscall => render_syscall(pid).into_bytes(),
        PidExtField::Environ => hook_environ(pid),
        PidExtField::Auxv => hook_auxv(pid),
        PidExtField::Limits => render_limits(pid).into_bytes(),
        PidExtField::OomScore => {
            let score = hook_oom_score(pid);
            format!("{}\n", score).into_bytes()
        }
        PidExtField::OomScoreAdj => {
            let adj = hook_oom_adj_get(pid);
            format!("{}\n", adj).into_bytes()
        }
        PidExtField::TimerslackNs => match super::hook_timerslack_get(pid) {
            Ok(ns) => format!("{}\n", ns).into_bytes(),
            Err(_) => Vec::new(),
        },
        PidExtField::CoredumpFilter => {
            let bits = hook_coredump_get(pid);
            format!("{:x}\n", bits).into_bytes()
        }
        PidExtField::Mountinfo => render_mountinfo(pid).into_bytes(),
        PidExtField::Mountstats => render_mountstats(pid).into_bytes(),
        PidExtField::Mounts => render_mounts(pid).into_bytes(),
        // `fs/proc/base.c::proc_pid_personality` — `seq_printf("%08x\n",
        // task->personality)`. The constant zero here reported PER_LINUX with
        // no flags for every task, including one that had just set
        // ADDR_NO_RANDOMIZE, so `setarch -R` and anything reading this file
        // back (debuggers, reproducer harnesses) could not see the request.
        PidExtField::Personality => format!("{:08x}\n", super::hook_personality(pid)).into_bytes(),
        PidExtField::Loginuid => {
            // Linux emits the raw uid, or the u32 sentinel (4294967295) when
            // unset. NARF stores per-pid; default = unset.
            let v = loginuid_get(pid);
            match v {
                Some(uid) => format!("{}\n", uid).into_bytes(),
                None => b"4294967295\n".to_vec(),
            }
        }
        PidExtField::Sessionid => {
            // Audit session id: the u32 sentinel means "no session", which is
            // the correct answer until systemd-logind assigns one.
            b"4294967295\n".to_vec()
        }
        PidExtField::Setgroups => {
            // user-ns setgroups policy. Default "allow" (matches a fresh ns
            // before anyone writes "deny").
            b"allow\n".to_vec()
        }
        PidExtField::Statm => render_statm(pid).into_bytes(),
        PidExtField::KsmMergingPages | PidExtField::KsmStat => render_ksm(pid, field).into_bytes(),
        // Magic symlinks — read() returns the target path verbatim so
        // that sys_readlink (which calls file.read()) gets the string.
        // [[proc-magic-links]] stat() reports S_IFLNK (see PidExtFile::stat).
        PidExtField::Exe => hook_exe_path(pid).unwrap_or_default().into_bytes(),
        PidExtField::Cwd => hook_cwd_path(pid).unwrap_or_default().into_bytes(),
        PidExtField::Root => hook_root_path(pid)
            .unwrap_or_else(|| "/".to_string())
            .into_bytes(),
        PidExtField::Cgroup => {
            // Linux v2 shape: "0::<path>\n". With the cgroup feature
            // this reports the process's real cgroup; otherwise the
            // single default hierarchy (no cgroups present).
            #[cfg(feature = "cgroup")]
            {
                // Render relative to the READER's cgroup namespace (Linux
                // semantics), not the target's — see proc_pid_cgroup.
                crate::cgroupfs::proc_pid_cgroup(pid, crate::procfs::current_outer_pid())
            }
            #[cfg(not(feature = "cgroup"))]
            {
                b"0::/\n".to_vec()
            }
        }
    }
}

/// `/proc/<pid>/io` — per-process I/O accounting.
///
/// Linux ref: `fs/proc/base.c:proc_tid_io_accounting`, reading
/// `task_struct.ioac`.
///
/// `rchar`/`wchar`/`syscr`/`syscw` are the `CONFIG_TASK_XACCT` half and are
/// real: the syscall layer accounts every read/write-family call, the way
/// `vfs_read`/`vfs_write` do.
///
/// Storage bytes count observed transfers on behalf of the issuing process.
fn format_io(io: super::ProcessIo) -> String {
    // `proc_pid_io_accounting`: seq_printf of plain decimals.
    let mut s = String::with_capacity(160);
    for (label, value) in [
        ("rchar: ", io.rchar),
        ("wchar: ", io.wchar),
        ("syscr: ", io.syscr),
        ("syscw: ", io.syscw),
        ("read_bytes: ", io.read_bytes),
        ("write_bytes: ", io.write_bytes),
        ("cancelled_write_bytes: ", io.cancelled_write_bytes),
    ] {
        s.push_str(label);
        super::put_decimal(&mut s, value);
        s.push('\n');
    }
    s
}

/// `/proc/<pid>/sched` — scheduler statistics for a task.
///
/// Linux ref: `fs/proc/array.c:sched_show_task` → `kernel/sched/debug.c:
/// proc_sched_show_task`. The numbers NARF keeps per task are real:
/// `se.sum_exec_runtime` is its on-CPU time and the two switch counters are
/// the slices it completed, split by whether the slice ended in a park.
///
/// LINUX-GAP: the PLL of the fair scheduler's own bookkeeping —
/// `se.statistics.wait_*` / `sleep_*` / `block_*`, `se.avg.*` (PELT),
/// `se.nr_migrations`, `clock-delta` — has no NARF equivalent to read.
/// NARF's executor does not timestamp a task's time on the ready queue and
/// keeps no per-entity load average, so those lines report zero rather than
/// a number no code computed. They are reported at all because the file's
/// shape is what `sched_show_task` consumers parse.
fn render_sched(pid: u64) -> String {
    let comm = task_info(pid, super::TaskInfoQuery::Basic)
        .map(|i| i.comm)
        .unwrap_or_else(|| format!("task-{}", pid));
    let sched = super::hook_sched_snapshot(pid);
    let nice = hook_nice(pid);
    let run_ms = sched.run_ns as f64 / 1_000_000.0;
    let mut s = String::new();
    let _ = writeln!(s, "{} ({}, #threads: 1)", comm, pid);
    let _ = writeln!(
        s,
        "-------------------------------------------------------------------"
    );
    let _ = writeln!(s, "se.exec_start                      : {:18.6}", run_ms);
    let _ = writeln!(s, "se.sum_exec_runtime                : {:18.6}", run_ms);
    for field in [
        "se.statistics.wait_start",
        "se.statistics.sleep_start",
        "se.statistics.block_start",
        "se.statistics.sleep_max",
        "se.statistics.block_max",
        "se.statistics.exec_max",
        "se.statistics.slice_max",
        "se.statistics.wait_max",
        "se.statistics.wait_sum",
    ] {
        let _ = writeln!(s, "{:35}:          0.000000", field);
    }
    let _ = writeln!(s, "se.statistics.wait_count           : {:17}", 0);
    let _ = writeln!(s, "se.statistics.iowait_sum           :          0.000000");
    let _ = writeln!(s, "se.statistics.iowait_count         : {:17}", 0);
    let _ = writeln!(s, "se.nr_migrations                   : {:17}", 0);
    let _ = writeln!(
        s,
        "nr_voluntary_switches              : {:17}",
        sched.voluntary_switches
    );
    let _ = writeln!(
        s,
        "nr_involuntary_switches            : {:17}",
        sched.involuntary_switches
    );
    // `se.load.weight` for nice 0 is 1024; Linux scales it by the nice level
    // through `sched_prio_to_weight[]`, which this approximates with the
    // standard 1.25-per-level ratio the table is built from.
    let _ = writeln!(
        s,
        "se.load.weight                     : {:17}",
        nice_to_weight(nice)
    );
    let _ = writeln!(s, "se.avg.load_sum                    : {:17}", 0);
    let _ = writeln!(s, "se.avg.util_sum                    : {:17}", 0);
    let _ = writeln!(s, "se.avg.load_avg                    : {:17}", 0);
    let _ = writeln!(s, "se.avg.util_avg                    : {:17}", 0);
    let _ = writeln!(s, "se.avg.last_update_time            : {:17}", 0);
    let _ = writeln!(
        s,
        "policy                             : {:17}",
        sched.policy
    );
    let _ = writeln!(s, "prio                               : {:17}", 20 + nice);
    let _ = writeln!(s, "clock-delta                        : {:17}", 0);
    s
}

/// `kernel/sched/core.c::sched_prio_to_weight[]` — nice 0 is 1024 and each
/// level is ~1.25x the next, which is how that table is generated.
fn nice_to_weight(nice: i32) -> u64 {
    let mut weight = 1024f64;
    let steps = nice.clamp(-20, 19);
    for _ in 0..steps.abs() {
        if steps > 0 {
            weight /= 1.25;
        } else {
            weight *= 1.25;
        }
    }
    weight as u64
}

/// `/proc/<pid>/schedstat` — three integers on one line.
///
/// Linux shape: `run_time_ns wait_time_ns timeslices\n`
/// Linux ref: `kernel/sched/stats.c:proc_schedstat_show`.
///
/// All three fields are real: the wait field is the scheduler's run-delay
/// accounting (`cputime.note_run_delay` at dispatch), and the third field
/// is the slice-start dispatch count (`stamp_slice_start`). The third field
/// used to be folded only by the legacy longjmp poll tail, which the
/// own-stack model never reaches — so it read 0 for every live thread and
/// schbench divided runqueue_ns by it (#2400).
fn render_schedstat(pid: u64) -> String {
    let sched = super::hook_sched_snapshot(pid);
    format!("{} {} {}\n", sched.run_ns, sched.wait_ns, sched.timeslices)
}

/// `/proc/<pid>/stack` — kernel-stack backtrace (privileged).
///
/// Linux ref: `fs/proc/base.c:proc_pid_stack`.
///
/// LINUX-GAP: NARF has no kernel-stack unwinder, so there is no frame chain
/// to walk. The single null frame keeps the `[<%px>] %pS` shape a parser
/// expects rather than inventing symbol names (`/proc/<pid>/wchan` names the
/// blocking syscall instead, which NARF can answer truthfully).
/// `/proc/<pid>/stack`. NARF has no kernel unwinder to print the frames
/// Linux does; it prints what it knows of a parked task — the lock it is
/// queued on (its `lock()` call site) and the syscall it is parked in — in
/// Linux's line format, or the old placeholder when it knows neither.
///
/// A parked task: the lock it is queued on, or else the kernel site that
/// parked it, then the syscall. A task inside a syscall that is not parked
/// (on a CPU, or runnable and waiting for one): the scheduling point it
/// yielded at, if any, then `<syscall> (running)`. Linux prints the frames
/// of a running task's stack too; this is the part NARF can name.
fn render_stack(pid: u64) -> String {
    format_stack(super::hook_sched_snapshot(pid))
}

fn format_stack(snapshot: super::ProcSchedSnapshot) -> String {
    let mut out = String::new();
    if let Some(wchan) = snapshot.wchan {
        if let Some(site) = snapshot.wait_site {
            out.push_str(&format!("[<0>] lock at {site}\n"));
        } else if let Some(site) = snapshot.park_site {
            out.push_str(&format!("[<0>] wait at {site}\n"));
        }
        out.push_str(&format!("[<0>] {wchan}\n"));
    } else if let Some(name) = snapshot.running_in {
        if let Some(site) = snapshot.yield_site {
            out.push_str(&format!("[<0>] yield at {site}\n"));
        }
        out.push_str(&format!("[<0>] {name} (running)\n"));
    }
    if out.is_empty() {
        out.push_str("[<0000000000000000>] 0x0\n");
    }
    out
}

/// `/proc/<pid>/wchan` — where the task is sleeping.
///
/// Linux ref: `fs/proc/base.c:proc_pid_wchan`, which prints the symbol
/// `get_wchan()` resolved, or `0` when it cannot name one (including every
/// running task, and any kernel without KALLSYMS).
///
/// NARF answers it from the task's park state: a task parked inside a
/// syscall is waiting in that syscall's handler, and those handlers really
/// are named `sys_*`, so the name is the truth about where it is. Anything
/// else prints `0`.
///
/// This used to print `sys_sleep` for EVERY task in state `S` — a symbol
/// that exists in neither kernel, reported for tasks blocked in `poll`,
/// `read` or `futex`. `ps -o wchan` and anything else keyed on this file was
/// being told the same wrong thing about every sleeper.
///
/// No trailing newline: `proc_pid_wchan` emits the bare symbol (or `0`).
/// procps prints the file verbatim into the WCHAN column, so a newline split
/// every `ps -o wchan` row in two.
fn render_wchan(pid: u64) -> String {
    format_wchan(super::hook_sched_snapshot(pid).wchan)
}

fn format_wchan(name: Option<String>) -> String {
    name.unwrap_or_else(|| "0".to_string())
}

/// `/proc/<pid>/syscall` — the syscall the task is blocked in.
///
/// Linux ref: `fs/proc/base.c:proc_pid_syscall` → `task_current_syscall()`.
/// Format: `nr arg0 arg1 arg2 arg3 arg4 arg5 sp pc\n`, or `"running\n"` for
/// a task that is not blocked (which is what `task_current_syscall` reports
/// for anything still on a CPU), or `"-1 sp pc\n"` for a task blocked
/// outside a syscall (`"-1 0x0 … 0x0\n"` when not even its frame is known).
///
/// The frame comes from the parked task's saved register state — the same
/// place Linux reads it (`pt_regs`), and the same snapshot `PTRACE_GETREGS`
/// serves. This used to print the `-1` no-syscall line for every task in a
/// non-running state, so a debugger could never see what a hung process was
/// waiting on.
fn render_syscall(pid: u64) -> String {
    format_syscall(super::hook_sched_snapshot(pid).syscall, || {
        task_info(pid, super::TaskInfoQuery::Basic)
            .map(|i| i.state)
            .unwrap_or('R')
    })
}

/// `proc_pid_syscall`'s three shapes; `state` is consulted only for a task
/// with no parked frame.
fn format_syscall(frame: Option<[u64; 9]>, state: impl FnOnce() -> char) -> String {
    match frame {
        // `proc_pid_syscall`: a task blocked outside any syscall (in a page
        // fault, say) prints its -1 with only SP and PC.
        Some(frame) if frame[0] as i64 == -1 => {
            format!("-1 {:#x} {:#x}\n", frame[7], frame[8])
        }
        Some(frame) => format!(
            "{} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x}\n",
            frame[0] as i64,
            frame[1],
            frame[2],
            frame[3],
            frame[4],
            frame[5],
            frame[6],
            frame[7],
            frame[8]
        ),
        None => {
            if state() == 'R' {
                "running\n".to_string()
            } else {
                "-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n".to_string()
            }
        }
    }
}

/// `/proc/<pid>/limits` — resource limit table.
///
/// Linux shape: one line per RLIMIT_* resource:
///   `Limit  Soft Limit  Hard Limit  Units`
/// Linux ref: `fs/proc/base.c:proc_pid_limits`.
fn render_limits(pid: u64) -> String {
    const NAMES: [&str; 16] = [
        "Max cpu time",
        "Max file size",
        "Max data size",
        "Max stack size",
        "Max core file size",
        "Max resident set",
        "Max processes",
        "Max open files",
        "Max locked memory",
        "Max address space",
        "Max file locks",
        "Max pending signals",
        "Max msgqueue size",
        "Max nice priority",
        "Max realtime priority",
        "Max realtime timeout",
    ];
    const UNITS: [&str; 16] = [
        "seconds",
        "bytes",
        "bytes",
        "bytes",
        "bytes",
        "bytes",
        "processes",
        "files",
        "bytes",
        "bytes",
        "locks",
        "signals",
        "bytes",
        "",
        "",
        "us",
    ];
    let pairs = hook_rlimits(pid);
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{:<25} {:<20} {:<20} Units",
        "Limit", "Soft Limit", "Hard Limit"
    );
    for i in 0..16 {
        let (cur, max) = pairs[i];
        const RLIM_INFINITY: u64 = !0u64;
        let soft = if cur == RLIM_INFINITY {
            "unlimited".to_string()
        } else {
            cur.to_string()
        };
        let hard = if max == RLIM_INFINITY {
            "unlimited".to_string()
        } else {
            max.to_string()
        };
        let _ = writeln!(s, "{:<25} {:<20} {:<20} {}", NAMES[i], soft, hard, UNITS[i]);
    }
    s
}

/// `/proc/<pid>/mountinfo` — per-task mount namespace view.
///
/// Linux ref: `fs/proc_namespace.c:show_mountinfo`.
/// If the task has unshared its mount namespace, render that NS's
/// view (via the `NS_MOUNTINFO_HOOK`); otherwise fall back to the
/// global VfsRegistry.  Format per line:
///   `mount_id parent_id major:minor root mount_point opts - fstype source opts`
fn render_mountinfo(pid: u64) -> String {
    // Per-ns view first. The hook returns the task's private mount-ns
    // mount list (one "id\tparent\tpath\tfsname" line per mount) when it has
    // unshared CLONE_NEWNS; None ⇒ fall back to the global registry.
    if let Some(rows) = super::hook_ns_mountinfo(pid) {
        let mut s = String::new();
        for line in rows.lines() {
            let mut it = line.splitn(9, '\t');
            let id = it.next().unwrap_or("1");
            let parent = it.next().unwrap_or("0");
            let path = it.next().unwrap_or("/");
            let fs_name = it.next().unwrap_or("rootfs");
            // The two option fields go in DIFFERENT columns: this
            // attachment's MNT_* flags before the `-` separator, and the
            // superblock's `rw`/`ro` + `show_sb_opts` + the filesystem's
            // show_options text after it (`show_mountinfo`).
            let mnt_opts = it.next().unwrap_or("rw");
            let sb_opts = it.next().unwrap_or("");
            let super_flags = it.next().unwrap_or("rw");
            // A row with no source is a mount made without one, which
            // reports its filesystem's name; with no root, the filesystem's
            // own root.
            let source = it.next().unwrap_or(fs_name);
            let root = it.next().unwrap_or("/");
            push_mountinfo_row(
                &mut s,
                MountinfoRow {
                    id,
                    parent,
                    root,
                    path,
                    mnt_opts,
                    fs_name,
                    source,
                    super_flags,
                    sb_opts,
                },
            );
        }
        if s.is_empty() {
            let _ = writeln!(s, "1 0 0:1 / / rw - rootfs rootfs rw");
        }
        return s;
    }
    let mut s = String::new();
    for (id, parent, path, fs_name, mnt_opts, sb_opts, super_flags, source, root) in
        crate::registry().list_mountinfo_from("/")
    {
        push_mountinfo_row(
            &mut s,
            MountinfoRow {
                id: &id.to_string(),
                parent: &parent.to_string(),
                root: &root,
                path: &path,
                mnt_opts: &mnt_opts,
                fs_name: &fs_name,
                source: &source,
                super_flags: &super_flags,
                sb_opts: &sb_opts,
            },
        );
    }
    if s.is_empty() {
        // Guarantee at least one line so parsers don't fail.
        let _ = writeln!(s, "1 0 0:1 / / rw - rootfs rootfs rw");
    }
    s
}

/// The fields of one `show_mountinfo` row.
struct MountinfoRow<'a> {
    id: &'a str,
    parent: &'a str,
    /// The mount root's path inside its filesystem (`show_path`).
    root: &'a str,
    path: &'a str,
    mnt_opts: &'a str,
    fs_name: &'a str,
    /// `show_devname`, else `mnt_devname`.
    source: &'a str,
    super_flags: &'a str,
    sb_opts: &'a str,
}

/// One `show_mountinfo` row. The root and the mount point are escaped with
/// `seq_dentry`'s / `seq_path_root`'s set and the fstype / source with
/// `mangle()`'s (`fs/proc_namespace.c`). The source is the mount record's
/// ([`crate::Mount::source`]), which is already `none` for a mount made with
/// no source string.
fn push_mountinfo_row(s: &mut String, row: MountinfoRow<'_>) {
    use super::{mangle_into, MANGLE_NAME, MANGLE_PATH};
    let _ = write!(s, "{} {} 0:1 ", row.id, row.parent);
    mangle_into(s, row.root, MANGLE_PATH);
    s.push(' ');
    mangle_into(s, row.path, MANGLE_PATH);
    let _ = write!(s, " {} - ", row.mnt_opts);
    mangle_into(s, row.fs_name, MANGLE_NAME);
    s.push(' ');
    mangle_into(s, row.source, MANGLE_NAME);
    let _ = writeln!(s, " {}{}", row.super_flags, row.sb_opts);
}

/// `/proc/<pid>/mountstats` — per-task mount stats.
///
/// Linux ref: `fs/proc_namespace.c:show_mountstats`.
/// NARF doesn't track per-mount I/O stats yet; render the mounts
/// with zero counters so `mount -v` parsers see valid structure.
fn render_mountstats(_pid: u64) -> String {
    let mut s = String::new();
    // `show_vfsstat`: the same device field `show_vfsmnt` prints.
    for (_, _, path, fs_name, _, _, _, source, _) in crate::registry().list_mountinfo_from("/") {
        let _ = writeln!(
            s,
            "device {} mounted on {} with fstype {}",
            source, path, fs_name
        );
    }
    if s.is_empty() {
        let _ = writeln!(s, "device rootfs mounted on / with fstype rootfs");
    }
    s
}

/// `/proc/<pid>/mounts` — the task's mount table (fstab-style rows).
///
/// Linux ref: `fs/proc_namespace.c:show_vfsmnt`. Same rows as
/// /proc/mounts, for this task's namespace; each row is
///   `device mountpoint fstype options 0 0`.
fn render_mounts(pid: u64) -> String {
    // `mounts_open` binds the file to the TASK's mount namespace; the rows
    // are `show_vfsmnt`'s, shared with `/proc/mounts`.
    let mut s = super::render_proc_mounts(pid);
    if s.is_empty() {
        let _ = writeln!(s, "rootfs / rootfs rw,relatime 0 0");
    }
    s
}

/// Per-pid audit login uid store. `None` (absent) ⇒ the unset sentinel.
/// systemd-logind writes this on session setup; NARF records it so a
/// subsequent read round-trips.
static LOGINUID_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, u32>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

fn loginuid_get(pid: u64) -> Option<u32> {
    let g = LOGINUID_TABLE.lock();
    g.as_ref().and_then(|m| m.get(&pid).copied())
}

fn loginuid_set(pid: u64, uid: u32) {
    let mut g = LOGINUID_TABLE.lock();
    let m = g.get_or_insert_with(alloc::collections::BTreeMap::new);
    // The u32 sentinel clears the stored value (Linux treats it as "unset").
    if uid == u32::MAX {
        m.remove(&pid);
    } else {
        m.insert(pid, uid);
    }
}

/// `/proc/<pid>/statm` — seven space-separated page-count fields.
///
/// Linux format (fs/proc/array.c:proc_pid_statm):
///   `size resident shared text lib data dt\n`
///
/// Field meanings (all in pages, page = 4 KiB):
///   size     — total virtual memory pages (VmSize / PAGE_SIZE)
///   resident — resident set pages (VmRSS / PAGE_SIZE)
///   shared   — shared pages (file-backed resident pages)
///   text     — text (code) pages
///   lib      — library pages (always 0 in Linux ≥2.6)
///   data     — data + stack pages
///   dt       — dirty pages (always 0 in Linux ≥2.6)
///
/// Linux `task_statm` uses maintained mm counters and the exec-time code
/// extent. No per-VMA detail vector or backing-page walk is needed.
/// `proc_pid_ksm_merging_pages` / `proc_pid_ksm_stat`: nothing for a task
/// without an mm.
fn render_ksm(pid: u64, field: PidExtField) -> String {
    let info = task_info(pid, super::TaskInfoQuery::Statm).unwrap_or_default();
    if info.mm_identity == 0 {
        return String::new();
    }
    let st = narf_memory::ksm::mm_stat(info.mm_identity);
    if matches!(field, PidExtField::KsmMergingPages) {
        return format!("{}\n", st.merging_pages);
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    format!(
        "ksm_rmap_items {}\nksm_zero_pages {}\nksm_merging_pages {}\nksm_process_profit {}\n\
         ksm_merge_any: {}\nksm_mergeable: {}\n",
        st.rmap_items,
        st.zero_pages,
        st.merging_pages,
        st.process_profit,
        yes_no(st.merge_any),
        yes_no(st.mergeable),
    )
}

fn render_statm(pid: u64) -> String {
    let info = task_info(pid, super::TaskInfoQuery::Statm).unwrap_or_default();
    render_statm_info(&info)
}

fn render_statm_info(info: &super::ProcTaskInfo) -> String {
    // `proc_pid_statm`'s seq_put_decimal_ull sequence.
    let mut s = String::with_capacity(64);
    super::put_decimal(&mut s, info.vm_size_bytes / 4096);
    for value in [
        info.resident_pages,
        info.shared_resident_pages,
        info.text_pages,
    ] {
        s.push(' ');
        super::put_decimal(&mut s, value);
    }
    s.push_str(" 0 ");
    super::put_decimal(&mut s, info.data_stack_bytes / 4096);
    s.push_str(" 0\n");
    s
}

// ── /proc/<pid>/fd/<n> directory ────────────────────────────────────

/// Directory presenting the per-pid `fd/` subtree.  Each numeric
/// child returns the fd's backing name via the `FD_PATH_HOOK`.
///
/// Linux ref: `fs/proc/fd.c:proc_fd_instantiate`.
#[derive(Debug)]
pub struct ProcFdDir {
    pub pid: u64,
}

/// Single fd pseudo-symlink file — returns the fd backing path as
/// its read content.  Linux: these are actual symlinks; NARF models
/// them as readable files for now.
///
/// `pub(crate)` so the pinned walk can identify a magic link by
/// downcast and stop at it (Refs #3177, L3): the walk jumps to the fd's
/// own file instead of spelling its readlink text, which for a pathless
/// descriptor names nothing.
#[derive(Debug)]
pub(crate) struct ProcFdFile {
    pid: u64,
    fd: u32,
}

impl ProcFdDir {
    fn dir_ino(pid: u64) -> u64 {
        pid_entry_ino(pid, "fd")
    }
}

impl FileOps for ProcFdFile {
    fn ino(&self) -> u64 {
        // `proc_fd_instantiate` → `proc_pid_make_inode`: one inode per
        // `/proc/<pid>/fd/<n>` link (the target's identity is what `stat`
        // reports once it follows the link).
        proc_pid_ino(ProcFdDir::dir_ino(self.pid), &self.fd.to_string())
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let fd = self.fd;
        Box::pin(async move {
            let path = hook_fd_path(pid, fd).unwrap_or_else(|| "anon_inode:[unknown]".to_string());
            let bytes = path.into_bytes();
            slice_read(&bytes, offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        // Linux models /proc/<pid>/fd/<n> as a symlink to the backing path;
        // readlink() (used by musl realpath, lsof, …) requires the node to
        // report S_IFLNK or it returns EINVAL/EPERM. read() yields the target.
        Stat {
            // Linux procfs fd magic links report st_size == 0.
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Symlink,
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }
}

/// `proc_readfd_common` (`/proc/<pid>/fd`, `/proc/<pid>/fdinfo`): fd `n`
/// is at directory position `n + 2` and a read at a position starts with
/// the lowest open fd at or above it (`fget_task_next`), so fds closed
/// between two reads never hide one still open.
fn readdir_fds(pid: u64, file_type: FileType, pos: u64, max: usize) -> Vec<crate::ReaddirEntry> {
    let mut fds = hook_fd_list(pid).unwrap_or_default();
    fds.sort_unstable();
    fds.into_iter()
        .filter(|&fd| u64::from(fd) + 2 >= pos)
        .take(max)
        .map(|fd| crate::ReaddirEntry {
            name: fd.to_string(),
            file_type,
            next: u64::from(fd) + 3,
        })
        .collect()
}

impl DirOps for ProcFdDir {
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        Self::dir_ino(self.pid)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let fd: u32 = name.parse().ok()?;
        // Validate the fd exists before returning a file node.
        hook_fd_path(self.pid, fd)?;
        Some(Arc::new(ProcFdFile { pid: self.pid, fd }))
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // Enumerate the exact open fd set from the fd-table snapshot hook, so
        // the listing covers every open fd regardless of count and skips
        // closed slots. The hook returns fd numbers ascending; each becomes a
        // symlink entry whose target is resolved on lookup via the fd-path
        // hook.
        let fds = hook_fd_list(self.pid).unwrap_or_default();
        let mut entries: Vec<DirEntry> = Vec::with_capacity(fds.len());
        for n in fds {
            entries.push(DirEntry {
                name: n.to_string().into(),
                file_type: FileType::Symlink,
            });
        }
        Box::new(entries.into_iter())
    }
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = readdir_fds(self.pid, FileType::Symlink, pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

// ── /proc/<pid>/fdinfo/<n> directory ────────────────────────────────

/// Directory presenting the per-pid `fdinfo/` subtree.
///
/// Linux ref: `fs/proc/fd.c:proc_fdinfo_instantiate`.
#[derive(Debug)]
pub struct ProcFdInfoDir {
    pub pid: u64,
}

/// Single fdinfo file. Renders Linux's baseline `pos`, `flags`, `mnt_id`,
/// and `ino` fields.
///
/// Linux ref: `fs/proc/fd.c:seq_show_fdinfo`.
#[derive(Debug)]
struct ProcFdInfoFile {
    pid: u64,
    fd: u32,
}

impl FileOps for ProcFdInfoFile {
    fn ino(&self) -> u64 {
        proc_pid_ino(pid_entry_ino(self.pid, "fdinfo"), &self.fd.to_string())
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let fd = self.fd;
        Box::pin(async move {
            let mut s = String::new();
            let info = hook_fd_info(pid, fd).unwrap_or_default();
            let _ = writeln!(s, "pos:\t{}", info.pos);
            // Linux renders the open-file status flags in octal.
            let _ = writeln!(s, "flags:\t0{:o}", info.flags);
            let _ = writeln!(s, "mnt_id:\t{}", info.mnt_id);
            let _ = writeln!(s, "ino:\t{}", info.ino);
            // pidfd fds carry `Pid:`/`NSpid:` lines (Linux
            // `fs/pidfs.c::pidfd_show_fdinfo`). Pre-pidfs userspace resolves
            // a pidfd to its process by parsing exactly these — systemd 258's
            // `pidfd_get_pid()` falls back here after `pidfd_spawn` (glibc
            // posix_spawn → clone3 CLONE_PIDFD) when the PIDFD_GET_INFO
            // ioctl/pidfs probe is unsupported, and returns ENOTTY ("Failed
            // to spawn executor: Inappropriate ioctl for device", killing
            // every early service) if the `Pid:` line is missing.
            if let Some(target) = hook_fd_pidfd_pid(pid, fd) {
                let _ = writeln!(s, "Pid:\t{}", target);
                let _ = writeln!(s, "NSpid:\t{}", target);
            }
            // file_operations::show_fdinfo (seq_show_fdinfo calls it last).
            if let Some(file) = hook_fd_file(pid, fd) {
                file.show_fdinfo(&mut s);
            }
            if let Some(path) = hook_fd_path(pid, fd) {
                let _ = writeln!(s, "# backing: {}", path);
            }
            slice_read(s.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }
}

impl DirOps for ProcFdInfoDir {
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        pid_entry_ino(self.pid, "fdinfo")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let fd: u32 = name.parse().ok()?;
        hook_fd_path(self.pid, fd)?; // validate fd exists
        Some(Arc::new(ProcFdInfoFile { pid: self.pid, fd }))
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // Exact open fd set from the snapshot hook (mirrors ProcFdDir::iter).
        let fds = hook_fd_list(self.pid).unwrap_or_default();
        let mut entries: Vec<DirEntry> = Vec::with_capacity(fds.len());
        for n in fds {
            entries.push(DirEntry {
                name: n.to_string().into(),
                file_type: FileType::File,
            });
        }
        Box::new(entries.into_iter())
    }
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = readdir_fds(self.pid, FileType::File, pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

// ── /proc/<pid>/task/<tid> directory ────────────────────────────────

/// `/proc/<pid>/task/` directory.  NARF has no separate thread IDs
/// yet — each task is its own thread group.  One entry: tid == pid.
///
/// Linux ref: `fs/proc/base.c:proc_task_readdir`.
#[derive(Debug)]
pub struct ProcTaskDir {
    pub pid: u64,
}

/// `/proc/<pid>/task/<tid>/` — exposes `comm` for the thread.
#[derive(Debug)]
struct ProcTaskTidDir {
    pid: u64,
    /// The thread this directory names, as the READER names it. Carried
    /// separately from `pid` because a thread's name, not the group's, is what
    /// belongs under it.
    tid: u64,
    /// The directory's inode: `/proc/<pid>/task/<tid>` (see `ProcTaskDir`).
    ino: u64,
}

/// `/proc/<pid>/task/<tid>/comm` — the THREAD's name, readable by anyone and
/// writable by its owner.
///
/// Linux: `NOD("comm", S_IFREG|S_IRUGO|S_IWUSR, …)` in `tid_base_stuff`
/// (fs/proc/base.c). The write side is not optional decoration: glibc's
/// `pthread_setname_np` opens this file O_RDWR and writes the name, so a
/// read-only node makes every `pthread_setname_np` fail — which is what
/// PipeWire reports as "pthread_setname error" for each of its loops.
#[derive(Debug)]
struct ProcTaskTidComm {
    pid: u64,
    tid: u64,
    ino: u64,
}

impl FileOps for ProcTaskTidComm {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    /// Threads share the group's credentials, so the thread-group owner is the
    /// owner of a thread's files too — and it has to be, or `S_IWUSR` would
    /// never grant the owning task the write it needs.
    fn owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let tid = self.tid;
        Box::pin(async move {
            // The THREAD's name, falling back to the group's only when no
            // per-thread hook is installed (the thread-group leader's name is
            // the group's name either way).
            let comm = super::hook_thread_comm(tid)
                .or_else(|| task_info(pid, super::TaskInfoQuery::Basic).map(|i| i.comm))
                .unwrap_or_else(|| format!("task-{}", tid));
            let s = format!("{}\n", comm);
            slice_read(s.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let tid = self.tid;
        Box::pin(async move {
            // `comm_write` clamps to TASK_COMM_LEN-1 and ignores a trailing
            // newline or NUL; walk back to a UTF-8 boundary so the truncation
            // cannot split a codepoint.
            let trimmed = buf.trim_ascii_end();
            let mut end = trimmed.len().min(15);
            while end > 0 && (trimmed[end - 1] & 0xC0) == 0x80 {
                end -= 1;
            }
            let name = core::str::from_utf8(&trimmed[..end]).map_err(|_| FsError::InvalidData)?;
            // Linux returns the full count written even when it truncated, and
            // an uninstalled hook must not turn a successful write into an
            // error — same contract as `/proc/<pid>/comm`.
            let _ = super::hook_set_thread_comm(tid, name);
            Ok(buf.len())
        })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                // S_IRUGO|S_IWUSR — only the owning task may rename a thread.
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }
}

/// `/proc/<pid>/task/<tid>/stat` — the thread's own row.
///
/// Same 52-field layout as the process file; `do_task_stat` with `whole = 0`
/// substitutes the thread's id, name and CPU times and leaves the rest
/// describing the group (fs/proc/array.c). Everything that reads per-thread
/// CPU — `ps -L`, `top -H`, any profiler — reads exactly this.
#[derive(Debug)]
struct ProcTaskTidStat {
    pid: u64,
    tid: u64,
    ino: u64,
}

impl FileOps for ProcTaskTidStat {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let tid = self.tid;
        Box::pin(async move {
            let Some(mut info) = task_info(pid, super::TaskInfoQuery::Stat) else {
                // Thread gone: Linux answers ESRCH, and every other per-pid
                // file here surfaces that as a zero-length read.
                return Ok(0);
            };
            if let Some(thread) = super::hook_thread_stat(tid) {
                info.comm = thread.comm;
                info.utime_ticks = thread.utime_ticks;
                info.stime_ticks = thread.stime_ticks;
                info.state = thread.state;
                info.processor = thread.processor;
            }
            // Field 1 is the THREAD's id, which is what makes a reader able to
            // tell two rows of the same process apart.
            info.pid = tid;
            slice_read(super::render_stat(&info).as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }
}

/// `/proc/<pid>/task/<tid>/{syscall,wchan}` — what THIS thread is blocked
/// in (`tid_base_stuff` lists both). A multithreaded process parks each
/// thread in its own syscall; the process-level files only describe the
/// leader, so a debugger looking for the stuck thread needs these.
#[derive(Debug)]
struct ProcTaskTidSyscall {
    pid: u64,
    tid: u64,
    ino: u64,
    wchan: bool,
}

impl FileOps for ProcTaskTidSyscall {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let Some(thread) = super::hook_thread_stat(self.tid) else {
                // Thread gone: same zero-length read as task/<tid>/stat.
                return Ok(0);
            };
            let text = if self.wchan {
                format_wchan(thread.wchan)
            } else {
                format_syscall(thread.syscall, || thread.state)
            };
            slice_read(text.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }
}

/// `tid_base_stuff`'s `ONE("stack", S_IRUSR, proc_pid_stack)`. Share the
/// process renderer, but fetch the named thread rather than its leader. This
/// reads existing accounting only; it never interrupts or unwinds the task.
#[derive(Debug)]
struct ProcTaskTidStack {
    pid: u64,
    tid: u64,
    ino: u64,
}

impl FileOps for ProcTaskTidStack {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // The directory checked membership at lookup. Check it again for
            // a task that exited after open or a visible TID that was reused.
            let Some(thread) = super::hook_thread_stat(self.tid) else {
                return Ok(0);
            };
            if thread.tgid != Some(self.pid) {
                return Ok(0);
            }
            let Some(snapshot) = super::hook_thread_sched_snapshot(self.tid) else {
                return Ok(0);
            };
            slice_read(format_stack(snapshot).as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: 0o400,
            },
            mtime_cycles: 0,
        }
    }
}

impl DirOps for ProcTaskTidDir {
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        match name {
            "io" => Some(Arc::new(PidExtFile::thread_io(
                self.pid,
                super::pid_resolve(self.tid)?,
                proc_pid_ino(self.ino, name),
            ))),
            "comm" => Some(Arc::new(ProcTaskTidComm {
                pid: self.pid,
                tid: self.tid,
                ino: proc_pid_ino(self.ino, name),
            })),
            "stat" => Some(Arc::new(ProcTaskTidStat {
                pid: self.pid,
                tid: self.tid,
                ino: proc_pid_ino(self.ino, name),
            })),
            // `tid_base_stuff`: `REG("mem", S_IRUSR|S_IWUSR,
            // proc_mem_operations)`. Every thread shares the group's mm, so
            // the open binds the same address space `/proc/<pid>/mem` does.
            "mem" => Some(Arc::new(super::mem::ProcMemNode {
                pid: self.pid,
                ino: proc_pid_ino(self.ino, name),
            })),
            "stack" => Some(Arc::new(ProcTaskTidStack {
                pid: self.pid,
                tid: self.tid,
                ino: proc_pid_ino(self.ino, name),
            })),
            "syscall" | "wchan" => Some(Arc::new(ProcTaskTidSyscall {
                pid: self.pid,
                tid: self.tid,
                ino: proc_pid_ino(self.ino, name),
                wchan: name == "wchan",
            })),
            // Magic symlinks (`tid_base_stuff`): every thread shares the
            // group's mm, so a thread's exe/cwd/root are the group's — the
            // same retained objects `/proc/<pid>/exe` names. Without these
            // the walk fails NotFound and `/proc/thread-self/exe` cannot be
            // stat'd after chroot/unlink.
            "exe" | "cwd" | "root" => {
                let mut file = lookup_pid_ext(self.pid, name)?;
                file.ino = proc_pid_ino(self.ino, name);
                Some(Arc::new(file))
            }
            "fd" | "fdinfo" | "ns" | "net" => Some(Arc::new(ProcDirMarker::for_task(
                proc_pid_ino(self.ino, name),
                self.pid,
            ))),
            "environ" | "auxv" | "statm" | "limits" | "oom_score" | "oom_score_adj" => {
                let mut file = lookup_pid_ext(self.pid, name)?;
                file.ino = proc_pid_ino(self.ino, name);
                Some(Arc::new(file))
            }
            _ => {
                let ino = proc_pid_ino(self.ino, name);
                let file = super::ProcPidFile::for_thread(self.pid, self.tid, name, ino)?;
                Some(Arc::new(file))
            }
        }
    }
    /// `tid_base_stuff`: `DIR("fd", …)` and `DIR("fdinfo", …)`. A thread's
    /// descriptor table is its process's (`CLONE_FILES`), so these are the
    /// directories `/proc/<pid>/fd` and `/proc/<pid>/fdinfo` are — which is
    /// what makes `/proc/thread-self/fd/<n>` the link `/proc/self/fd/<n>` is.
    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        match name {
            "fd" => Some(Arc::new(ProcFdDir { pid: self.pid })),
            "fdinfo" => Some(Arc::new(ProcFdInfoDir { pid: self.pid })),
            "net" => Some(Arc::new(super::ProcPidNetDir {
                outer_id: super::pid_resolve(self.tid)?,
            })),
            // Namespace membership is per thread. Resolve the reader-visible
            // tid to its outer number; never substitute the group leader.
            "ns" => Some(Arc::new(super::ProcNsDir {
                pid: super::pid_resolve(self.tid)?,
            })),
            _ => None,
        }
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        let files = [
            "auxv",
            "cmdline",
            "comm",
            "environ",
            "io",
            "limits",
            "maps",
            "mem",
            "numa_maps",
            "oom_score",
            "oom_score_adj",
            "smaps",
            "smaps_rollup",
            "stack",
            "stat",
            "statm",
            "status",
            "syscall",
            "wchan",
        ]
        .into_iter()
        .map(|name| (name, FileType::File));
        let dirs = ["fd", "fdinfo", "ns", "net"]
            .into_iter()
            .map(|name| (name, FileType::Dir));
        Box::new(files.chain(dirs).map(|(name, file_type)| DirEntry {
            name: name.into(),
            file_type,
        }))
    }
}

impl ProcTaskDir {
    /// The LEADER's tid as seen by the reader. `self.pid` is the outer
    /// ProcessId, which is also the leader's tid; a namespaced reader must
    /// see its inner number, not the host one (Linux renders task/<tid> via
    /// the reader's ns). Identity in the root namespace / when no pid-ns hook
    /// is installed. (#16)
    fn visible_tid(&self) -> u64 {
        crate::procfs::pid_report(self.pid).unwrap_or(self.pid)
    }
}

impl ProcTaskDir {
    /// Every thread in this group, leader first.
    ///
    /// The directory used to contain exactly one entry — `tid == pid` —
    /// under a note reading "NARF has no separate thread IDs yet". It does:
    /// `CLONE_THREAD` gives a task its own tid while it shares the group's
    /// pid, which is the whole distinction `gettid` reports. Every thread
    /// but the leader was therefore invisible to `ps -L`, `top -H`, and
    /// anything counting a process's threads.
    ///
    /// Falls back to the leader alone when no provider is installed, which
    /// is the previous behaviour and is correct for a single-threaded
    /// process either way.
    fn tids(&self) -> Vec<u64> {
        let leader = self.visible_tid();
        match crate::procfs::hook_thread_list(self.pid) {
            Some(mut tids) if !tids.is_empty() => {
                // Leader first, then ascending — `proc_task_readdir` walks
                // the group list in order and callers read the first entry
                // as the main thread.
                tids.sort_unstable();
                if let Some(i) = tids.iter().position(|&t| t == leader) {
                    tids.remove(i);
                }
                let mut out = alloc::vec![leader];
                out.extend(tids);
                out
            }
            _ => alloc::vec![leader],
        }
    }
}

impl ProcTaskDir {
    /// Inode of `/proc/<pid>/task/<tid>`, keyed on the tid as the reader
    /// names it (the directory's entry name).
    fn tid_dir_ino(&self, tid: u64) -> u64 {
        proc_pid_ino(pid_entry_ino(self.pid, "task"), &tid.to_string())
    }
}

impl DirOps for ProcTaskDir {
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        pid_entry_ino(self.pid, "task")
    }
    /// `fs/proc/base.c`: the directory inode starts at two links
    /// (`proc_pident_instantiate`: "set_nlink(inode, 2)") and
    /// `proc_task_getattr` adds `get_nr_threads(p)`. Chromium's sandbox
    /// counts threads this way (`IsSingleThreaded`: `CHECK_LE(3, st_nlink)`,
    /// single-threaded iff `st_nlink == 3`) and aborts when the count is
    /// missing.
    fn inode_attrs(&self) -> crate::InodeAttrs {
        let threads = u32::try_from(self.tids().len()).unwrap_or(u32::MAX);
        crate::InodeAttrs {
            nlink: threads.saturating_add(2),
            tracked: true,
            ..super::proc_attrs()
        }
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let tid: u64 = name.parse().ok()?;
        if self.tids().contains(&tid) {
            Some(Arc::new(ProcDirMarker::for_task(
                self.tid_dir_ino(tid),
                self.pid,
            )))
        } else {
            None
        }
    }
    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        let tid: u64 = name.parse().ok()?;
        if self.tids().contains(&tid) {
            Some(Arc::new(ProcTaskTidDir {
                pid: self.pid,
                tid,
                ino: self.tid_dir_ino(tid),
            }))
        } else {
            None
        }
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        let entries: Vec<DirEntry> = self
            .tids()
            .into_iter()
            .map(|tid| DirEntry {
                // Interned, not leaked: this directory is read once per
                // thread by anything sampling them, so a leak here scales
                // with thread count AND poll rate.
                name: tid.to_string().into(),
                file_type: FileType::Dir,
            })
            .collect();
        Box::new(entries.into_iter())
    }
    /// `proc_task_readdir` lists the group leader first, then the other
    /// threads; a read that stopped resumes at the thread it could not
    /// return (the tid it keeps in `file->private_data`). Here the leader is
    /// at `DIR_POS_FIRST` and every other thread at its tid + 3, so a
    /// position resumes at the lowest tid not yet listed whatever exited
    /// in between.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let mut tids = self.tids().into_iter();
        let leader = tids.next();
        let leader = leader
            .filter(|_| pos <= crate::DIR_POS_FIRST)
            .map(|tid| (tid, crate::DIR_POS_FIRST + 1));
        let others = tids
            .map(|tid| (tid, tid.saturating_add(4).min(crate::DIR_POS_MAX)))
            .filter(|&(_, next)| next > pos);
        let entries = leader
            .into_iter()
            .chain(others)
            .take(max)
            .map(|(tid, next)| crate::ReaddirEntry {
                name: tid.to_string(),
                file_type: FileType::Dir,
                next,
            })
            .collect();
        Box::pin(async move { Ok(entries) })
    }
}

// ── Smoke tests ─────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Smoke: `render_io` produces an "rchar:" line and a
/// "cancelled_write_bytes:" line — the full seven-field Linux shape.
fn smoke_io_has_rchar_line() -> TestResult {
    let out = format_io(super::ProcessIo::default());
    if out.contains("rchar:") && out.contains("cancelled_write_bytes:") {
        TestResult::Pass
    } else {
        TestResult::Fail("render_io missing 'rchar:' or 'cancelled_write_bytes:' line")
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_io_has_rchar_line);

/// Smoke: `render_sched` contains "exec_runtime" substring.
fn smoke_sched_contains_exec_runtime() -> TestResult {
    let out = render_sched(1);
    if out.contains("exec_runtime") {
        TestResult::Pass
    } else {
        TestResult::Fail("render_sched missing exec_runtime field")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_sched_contains_exec_runtime
);

/// Smoke: with no hook installed, `render_schedstat` is exactly "0 0 0\n" —
/// the shape `proc_schedstat_show` prints, with nothing to report.
fn smoke_schedstat_shape() -> TestResult {
    let out = render_schedstat(1);
    if out == "0 0 0\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("render_schedstat wrong shape")
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_schedstat_shape);

/// A task's real accounting reaches all four files: `schedstat`'s run time
/// and timeslices, `sched`'s two switch counters, `wchan`'s blocking site,
/// and `syscall`'s frame. Every one of these was a hard-coded constant.
fn test_sched_snapshot(_pid: u64) -> super::ProcSchedSnapshot {
    super::ProcSchedSnapshot {
        run_ns: 1_234_567_890,
        wait_ns: 5_000,
        timeslices: 42,
        voluntary_switches: 7,
        involuntary_switches: 3,
        policy: 0,
        nice: 0,
        // `read(fd=4, buf=0x1000, count=0x200)` parked at sp/pc.
        wait_site: None,
        syscall: Some([0, 4, 0x1000, 0x200, 0, 0, 0, 0x7fff_f000, 0x0040_1000]),
        wchan: Some(alloc::string::String::from("read")),
        ..Default::default()
    }
}

fn smoke_sched_files_report_the_tasks_accounting() -> TestResult {
    let prev = super::__test_sched_snapshot_hook_swap(Some(test_sched_snapshot));
    let schedstat = render_schedstat(1);
    let sched = render_sched(1);
    let wchan = render_wchan(1);
    let syscall = render_syscall(1);
    super::__test_sched_snapshot_hook_restore(prev);

    if schedstat != "1234567890 5000 42\n" {
        return TestResult::Fail(
            "schedstat should report run_time_ns, run_delay_ns and timeslices",
        );
    }
    if !sched.contains("nr_voluntary_switches              :                 7")
        || !sched.contains("nr_involuntary_switches            :                 3")
    {
        return TestResult::Fail("sched should report the real switch counters");
    }
    if !sched.contains("se.sum_exec_runtime                :        1234.567890") {
        return TestResult::Fail("sched should report sum_exec_runtime in ms");
    }
    if wchan != "read" {
        return TestResult::Fail("wchan should name the syscall the task is parked in");
    }
    if syscall != "0 0x4 0x1000 0x200 0x0 0x0 0x0 0x7ffff000 0x401000\n" {
        return TestResult::Fail("syscall should report the parked task's frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_sched_files_report_the_tasks_accounting
);

/// A task that is NOT parked in a syscall reports "running" — Linux's answer
/// whenever `task_current_syscall` cannot read a stable frame — and `wchan`
/// reports `0` rather than a symbol name. `wchan` used to answer `sys_sleep`
/// for every sleeping task: a symbol in neither kernel.
fn test_sched_snapshot_running(_pid: u64) -> super::ProcSchedSnapshot {
    super::ProcSchedSnapshot {
        run_ns: 5,
        timeslices: 1,
        ..Default::default()
    }
}

fn smoke_syscall_and_wchan_for_a_running_task() -> TestResult {
    let prev = super::__test_sched_snapshot_hook_swap(Some(test_sched_snapshot_running));
    let wchan = render_wchan(1);
    let syscall = render_syscall(1);
    super::__test_sched_snapshot_hook_restore(prev);

    if wchan != "0" {
        return TestResult::Fail("wchan for an unparked task should be '0'");
    }
    if syscall != "running\n" {
        return TestResult::Fail("syscall for an unparked running task should be 'running'");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_syscall_and_wchan_for_a_running_task
);

fn test_sched_snapshot_waiting_on_a_lock(_pid: u64) -> super::ProcSchedSnapshot {
    super::ProcSchedSnapshot {
        wchan: Some(alloc::string::String::from("msync")),
        wait_site: Some(alloc::string::String::from(
            "drivers/fs/btrfs/src/write.rs:42",
        )),
        ..Default::default()
    }
}

/// A task parked waiting for a lock says which: `/proc/<pid>/stack` names
/// the lock's acquisition site above the syscall it is parked in, so a
/// hung-task report can tell one stalled lock from another.
fn smoke_stack_names_the_lock_a_task_waits_on() -> TestResult {
    let prev = super::__test_sched_snapshot_hook_swap(Some(test_sched_snapshot_waiting_on_a_lock));
    let stack = render_stack(1);
    super::__test_sched_snapshot_hook_restore(prev);
    if stack != "[<0>] lock at drivers/fs/btrfs/src/write.rs:42\n[<0>] msync\n" {
        return TestResult::Fail("/proc/<pid>/stack did not name the lock and the syscall");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_stack_names_the_lock_a_task_waits_on
);

fn test_sched_snapshot_parked_off_lock(_pid: u64) -> super::ProcSchedSnapshot {
    super::ProcSchedSnapshot {
        wchan: Some(alloc::string::String::from("fsync")),
        park_site: Some(alloc::string::String::from(
            "userspace/src/killable_wait.rs:7",
        )),
        ..Default::default()
    }
}

fn test_sched_snapshot_running_in_syscall(_pid: u64) -> super::ProcSchedSnapshot {
    super::ProcSchedSnapshot {
        running_in: Some(alloc::string::String::from("msync")),
        yield_site: Some(alloc::string::String::from(
            "userspace/src/mapped_file/writeback.rs:9",
        )),
        ..Default::default()
    }
}

/// Every task inside a syscall gets a stack that says where it is: a task
/// parked on something other than a lock names the site that parked it, and
/// one that is not parked at all — busy, or runnable after a scheduling
/// point — names its syscall and that scheduling point. Both used to read
/// `0x0`, which said nothing about a task that might be the one holding up
/// everything else.
fn smoke_stack_names_every_park_and_a_running_syscall() -> TestResult {
    let prev = super::__test_sched_snapshot_hook_swap(Some(test_sched_snapshot_parked_off_lock));
    let parked = render_stack(1);
    super::__test_sched_snapshot_hook_swap(Some(test_sched_snapshot_running_in_syscall));
    let running = render_stack(1);
    super::__test_sched_snapshot_hook_restore(prev);
    if parked != "[<0>] wait at userspace/src/killable_wait.rs:7\n[<0>] fsync\n" {
        return TestResult::Fail("/proc/<pid>/stack did not name the site that parked the task");
    }
    if running != "[<0>] yield at userspace/src/mapped_file/writeback.rs:9\n[<0>] msync (running)\n"
    {
        return TestResult::Fail("/proc/<pid>/stack did not name a running task's syscall");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_stack_names_every_park_and_a_running_syscall
);

/// Thread 7 is parked in `futex(0x1000, 128, 0)`; thread 8 sleeps outside a
/// syscall; thread 10 is parked in a page fault (its frame is known, its
/// syscall number is -1). Each `task/<tid>/{syscall,wchan}` must describe ITS
/// thread.
fn test_thread_stat(tid: u64) -> Option<super::ThreadStat> {
    let parked = tid == 7;
    let syscall = match tid {
        7 => Some([202, 0x1000, 128, 0, 0, 0, 0, 0x7fff_e000, 0x0040_2000]),
        10 => Some([u64::MAX, 0, 0, 0, 0, 0, 0, 0x7fff_d000, 0x0040_3000]),
        _ => None,
    };
    matches!(tid, 7 | 8 | 10).then(|| super::ThreadStat {
        comm: alloc::string::String::from("worker"),
        utime_ticks: 0,
        stime_ticks: 0,
        state: 'S',
        tgid: Some(1),
        syscall,
        wchan: parked.then(|| alloc::string::String::from("futex")),
        processor: 0,
    })
}

/// `tid_base_stuff` lists `syscall` and `wchan` per thread: a multithreaded
/// process parks each thread in its own syscall, and the process-level files
/// only describe the leader. These used to be ENOENT under `task/<tid>/`.
fn smoke_task_tid_syscall_and_wchan_describe_the_thread() -> TestResult {
    use super::poll_once;
    let prev = super::__test_thread_stat_hook_swap(Some(test_thread_stat));
    let read = |tid: u64, name: &str| -> Option<alloc::string::String> {
        let dir = ProcTaskTidDir {
            pid: 1,
            tid,
            ino: 99,
        };
        let f = dir.lookup(name)?;
        let mut buf = [0u8; 160];
        match poll_once(f.read(0, &mut buf)) {
            Some(Ok(n)) => Some(alloc::string::String::from_utf8_lossy(&buf[..n]).into_owned()),
            _ => None,
        }
    };
    let listed = ProcTaskTidDir {
        pid: 1,
        tid: 7,
        ino: 99,
    }
    .iter()
    .filter(|e| e.name == "syscall" || e.name == "wchan")
    .count();
    let parked_syscall = read(7, "syscall");
    let parked_wchan = read(7, "wchan");
    let idle_syscall = read(8, "syscall");
    let idle_wchan = read(8, "wchan");
    let fault_syscall = read(10, "syscall");
    let fault_wchan = read(10, "wchan");
    let gone = read(9, "syscall");
    super::__test_thread_stat_hook_restore(prev);

    if listed != 2 {
        return TestResult::Fail("task/<tid>/ must list syscall and wchan");
    }
    if parked_syscall.as_deref() != Some("202 0x1000 0x80 0x0 0x0 0x0 0x0 0x7fffe000 0x402000\n") {
        return TestResult::Fail("task/<tid>/syscall must report the thread's own frame");
    }
    if parked_wchan.as_deref() != Some("futex") {
        return TestResult::Fail("task/<tid>/wchan must name the thread's syscall");
    }
    if idle_syscall.as_deref() != Some("-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n")
        || idle_wchan.as_deref() != Some("0")
    {
        return TestResult::Fail("a thread blocked outside a syscall reads -1 / 0");
    }
    // `proc_pid_syscall`: "%d 0x%llx 0x%llx\n" for nr < 0.
    if fault_syscall.as_deref() != Some("-1 0x7fffd000 0x403000\n")
        || fault_wchan.as_deref() != Some("0")
    {
        return TestResult::Fail("a thread parked in a page fault reads -1 sp pc / 0");
    }
    if gone.as_deref() != Some("") {
        return TestResult::Fail("a vanished thread's syscall file reads empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_task_tid_syscall_and_wchan_describe_the_thread
);

/// Whatever `task/<tid>/` lists can be opened, `status` among it, and what only
/// a process has (`tgid_base_stuff`) is not there.
fn smoke_task_tid_lists_what_it_has() -> TestResult {
    let dir = ProcTaskTidDir {
        pid: 1,
        tid: 8,
        ino: 99,
    };
    let names: Vec<_> = dir.iter().map(|entry| entry.name.to_string()).collect();
    for name in &names {
        let Some(file) = dir.lookup(name) else {
            return TestResult::Fail("task/<tid>/ lists a name that it does not have");
        };
        if file.ino() != proc_pid_ino(99, name) {
            return TestResult::Fail("a file in task/<tid>/ has the inode of another one");
        }
    }
    if !names.iter().any(|name| name == "status") {
        return TestResult::Fail("task/<tid>/ has no status");
    }
    for name in ["task", "timerslack_ns", "coredump_filter", "mountstats"] {
        if dir.lookup(name).is_some() {
            return TestResult::Fail("task/<tid>/ has a file that only a process has");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_task_tid_lists_what_it_has
);

fn test_thread_sched_snapshot(tid: u64) -> Option<super::ProcSchedSnapshot> {
    match tid {
        7 => Some(test_sched_snapshot_parked_off_lock(tid)),
        8 => Some(test_sched_snapshot_running_in_syscall(tid)),
        10 => Some(super::ProcSchedSnapshot::default()),
        _ => None,
    }
}

/// Exercise the real thread directory/node rather than only the shared
/// formatter. The hook recognizes only the non-leader TIDs: substituting
/// pid1 would produce an empty read. Also check owner-only permissions,
/// exit/membership races and an ordinary read at an interior offset.
fn smoke_task_tid_stack_describes_its_own_running_or_parked_syscall() -> TestResult {
    use super::poll_once;
    let prev_stat = super::__test_thread_stat_hook_swap(Some(test_thread_stat));
    let prev_sched =
        super::__test_thread_sched_snapshot_hook_swap(Some(test_thread_sched_snapshot));
    let read = |pid: u64, tid: u64, offset: u64| -> Option<String> {
        let node = ProcTaskTidDir { pid, tid, ino: 99 }.lookup("stack")?;
        let mut buf = [0u8; 256];
        match poll_once(node.read(offset, &mut buf)) {
            Some(Ok(n)) => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
            _ => None,
        }
    };
    let dir = ProcTaskTidDir {
        pid: 1,
        tid: 7,
        ino: 99,
    };
    let node = dir.lookup("stack");
    let listed = dir.iter().any(|entry| entry.name == "stack");
    let mode = node.as_ref().map(|node| node.stat().mode.perms);
    let parked = read(1, 7, 0);
    let running = read(1, 8, 0);
    let suffix = read(1, 8, 7);
    let outside = read(1, 10, 0);
    let gone = read(1, 9, 0);
    let wrong_group = read(2, 7, 0);
    super::__test_thread_sched_snapshot_hook_restore(prev_sched);
    super::__test_thread_stat_hook_restore(prev_stat);
    if !listed || mode != Some(0o400) {
        return TestResult::Fail("thread stack must be listed and owner-readable only");
    }
    if parked.as_deref() != Some("[<0>] wait at userspace/src/killable_wait.rs:7\n[<0>] fsync\n") {
        return TestResult::Fail("thread stack lost its own parked syscall/site");
    }
    let expected =
        "[<0>] yield at userspace/src/mapped_file/writeback.rs:9\n[<0>] msync (running)\n";
    if running.as_deref() != Some(expected) || suffix.as_deref() != Some(&expected[7..]) {
        return TestResult::Fail("thread stack lost its running syscall or read offset");
    }
    if outside.as_deref() != Some("[<0000000000000000>] 0x0\n") {
        return TestResult::Fail("outside-syscall thread stack must retain the unnamed shape");
    }
    if gone.as_deref() != Some("") || wrong_group.as_deref() != Some("") {
        return TestResult::Fail("vanished or unrelated thread stack must read empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_task_tid_stack_describes_its_own_running_or_parked_syscall
);

/// Smoke: `render_limits` has exactly 17 lines (header + 16 resources).
fn smoke_limits_has_16_resource_lines() -> TestResult {
    let out = render_limits(1);
    let count = out.lines().count();
    if count == 17 {
        TestResult::Pass
    } else {
        TestResult::Fail("render_limits should have 17 lines (1 header + 16 resources)")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_limits_has_16_resource_lines
);

/// Smoke: `render_mountinfo` produces at least 1 line.
fn smoke_mountinfo_at_least_one_line() -> TestResult {
    let out = render_mountinfo(1);
    if out.lines().count() >= 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("render_mountinfo produced no lines")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_mountinfo_at_least_one_line
);

/// A mountinfo renderer installed independently of the optional container
/// namespace bundle must be consumed by the actual procfs file renderer.
/// This is the production path systemd uses after `CLONE_NEWNS` and a stacked
/// file bind, before its bind-remount pass.
fn mountinfo_hook_for_stacked_file_test(pid: u64) -> Option<String> {
    (pid == 0x4d49).then(|| String::from("41\t40\t/proc/sys/kernel/domainname\tproc"))
}

fn smoke_mountinfo_uses_installed_namespace_hook() -> TestResult {
    let _hook = super::MountinfoHookGuard::install(mountinfo_hook_for_stacked_file_test);
    let out = render_mountinfo(0x4d49);
    if out.lines().any(|line| {
        line.split_whitespace().nth(4) == Some("/proc/sys/kernel/domainname")
            && line.contains(" - proc proc rw")
    }) {
        TestResult::Pass
    } else {
        TestResult::Fail("render_mountinfo did not use its installed namespace hook")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_mountinfo_uses_installed_namespace_hook
);

/// `/proc/<pid>/mountinfo` mangles the mount point (`seq_path_root(..,
/// " \t\n\\")`) and the fstype / source (`mangle()`, which also escapes `#`),
/// exactly as `fs/proc_namespace.c::show_mountinfo` does.
fn mountinfo_hook_needs_mangling(pid: u64) -> Option<String> {
    (pid == 0x4d51).then(|| String::from("9\t1\t/mnt/a b\\c#d\tfuse.my fs#1\trw\t\trw"))
}

fn smoke_mountinfo_mangles_like_show_mountinfo() -> TestResult {
    let _hook = super::MountinfoHookGuard::install(mountinfo_hook_needs_mangling);
    let out = render_mountinfo(0x4d51);
    let want = "9 1 0:1 / /mnt/a\\040b\\134c#d rw - fuse.my\\040fs\\0431 fuse.my\\040fs\\0431 rw\n";
    if out != want {
        return TestResult::Fail("/proc/<pid>/mountinfo fields are not octal-escaped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_mountinfo_mangles_like_show_mountinfo
);

/// `/proc/<pid>/mounts` is `mounts_open` on THAT task's mount namespace
/// (`fs/proc_namespace.c`), the same view `/proc/<pid>/mountinfo` renders —
/// not the global table regardless of pid.
fn mounts_hook_private_namespace(pid: u64) -> Option<String> {
    (pid == 0x4d52).then(|| String::from("5\t1\t/private-ns-only\ttmpfs\trw\t\trw"))
}

fn smoke_pid_mounts_renders_the_tasks_namespace() -> TestResult {
    let _hook = super::MountinfoHookGuard::install(mounts_hook_private_namespace);
    if render_mounts(0x4d52) != "tmpfs /private-ns-only tmpfs rw 0 0\n" {
        return TestResult::Fail("/proc/<pid>/mounts ignored the task's mount namespace");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_pid_mounts_renders_the_tasks_namespace
);

/// Smoke: `render_wchan` for an unknown pid (no task-info hook)
/// returns "0" (no newline, as Linux) because the fallback state is 'R'.
fn smoke_wchan_unknown_pid_returns_zero() -> TestResult {
    let out = render_wchan(u64::MAX);
    if out == "0" {
        TestResult::Pass
    } else {
        TestResult::Fail("render_wchan for unknown pid should be '0' with no newline")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_wchan_unknown_pid_returns_zero
);

/// Smoke: AT_NULL (16 zero bytes) is always at the tail of the
/// auxv returned by `hook_auxv` when no AUXV hook is installed.
fn smoke_auxv_has_at_null_terminator() -> TestResult {
    let bytes = hook_auxv(1);
    if bytes.len() < 16 {
        return TestResult::Fail("auxv too short (< 16 bytes)");
    }
    let tail = &bytes[bytes.len() - 16..];
    if tail.iter().all(|&b| b == 0) {
        TestResult::Pass
    } else {
        TestResult::Fail("auxv missing AT_NULL (0,0) terminator at tail")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_auxv_has_at_null_terminator
);

/// Smoke: `hook_environ` with no hook installed returns empty bytes.
fn smoke_environ_empty_without_hook() -> TestResult {
    let empty = hook_environ(u64::MAX);
    if empty.is_empty() {
        TestResult::Pass
    } else {
        TestResult::Fail("environ without hook should be empty")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_environ_empty_without_hook
);

/// Smoke: `ProcFdDir::lookup` with no FD_PATH hook returns None.
fn smoke_fd_lookup_no_hook_returns_none() -> TestResult {
    let dir = ProcFdDir { pid: 1 };
    match dir.lookup("0") {
        None => TestResult::Pass,
        Some(_) => TestResult::Fail("fd lookup without hook should return None"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_fd_lookup_no_hook_returns_none
);

/// Smoke: `ProcTaskDir::lookup` returns Some for own tid, None otherwise.
fn smoke_task_dir_own_tid_only() -> TestResult {
    let dir = ProcTaskDir { pid: 42 };
    let own = dir.lookup("42");
    let other = dir.lookup("99");
    if own.is_some() && other.is_none() {
        TestResult::Pass
    } else {
        TestResult::Fail("task dir should expose only own tid")
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_task_dir_own_tid_only);

/// #16: `/proc/<pid>/task/<tid>` renders the tid in the READER's namespace.
/// With a pid-ns hook mapping outer pid 0x5150 → inner tid 7, a namespaced
/// reader must see `task/7` and resolve it — never the host number 0x5150.
fn smoke_task_dir_renders_reader_ns_tid() -> TestResult {
    fn stub_current_outer() -> u64 {
        0x5150
    }
    fn stub_resolve(inner: u64) -> Option<u64> {
        // reader-inner → outer
        if inner == 7 {
            Some(0x5150)
        } else {
            Some(inner)
        }
    }
    fn stub_report(outer: u64) -> Option<u64> {
        // outer → reader-inner
        if outer == 0x5150 {
            Some(7)
        } else {
            Some(outer)
        }
    }

    let snap = crate::procfs::__test_pidns_hooks_snapshot();
    fn stub_current_tid() -> u64 {
        7
    }
    crate::procfs::install_proc_pidns_hooks(
        stub_current_outer,
        stub_resolve,
        stub_report,
        stub_current_tid,
    );

    let dir = ProcTaskDir { pid: 0x5150 };
    let names: alloc::vec::Vec<alloc::string::String> =
        dir.iter().map(|e| e.name.to_string()).collect();
    let iter_ok = names.len() == 1 && names[0] == "7";
    let lookup_inner_ok = dir.lookup("7").is_some() && dir.lookup_dir("7").is_some();
    // The host outer number (0x5150 == 20816) must NOT resolve for the reader.
    let outer_hidden = dir.lookup("20816").is_none() && dir.lookup_dir("20816").is_none();

    crate::procfs::__test_pidns_hooks_restore(snap);

    if iter_ok && lookup_inner_ok && outer_hidden {
        TestResult::Pass
    } else {
        TestResult::Fail("task dir must render/resolve the reader-ns inner tid, not the outer pid")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_task_dir_renders_reader_ns_tid
);

/// Smoke: `oom_score_adj` + `coredump_filter` are writable; `oom_score` is read-only.
fn smoke_writable_files_have_rw_mode() -> TestResult {
    let adj = PidExtFile::new(1, PidExtField::OomScoreAdj);
    let cd = PidExtFile::new(1, PidExtField::CoredumpFilter);
    let score = PidExtFile::new(1, PidExtField::OomScore);
    if adj.stat().mode == Mode::FILE_RW
        && cd.stat().mode == Mode::FILE_RW
        && score.stat().mode == Mode::FILE_RO
    {
        TestResult::Pass
    } else {
        TestResult::Fail("oom_score_adj/coredump_filter should be RW; oom_score RO")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_writable_files_have_rw_mode
);

/// Smoke: oom_score reads back "0\n" (no hook installed → 0).
fn smoke_oom_score_reads_back_zero() -> TestResult {
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::OomScore);
    let mut buf = [0u8; 64];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            // Value must be a decimal integer in 0..=1000 + "\n".
            let trimmed = s.trim();
            match trimmed.parse::<i32>() {
                Ok(v) if (0..=1000).contains(&v) => TestResult::Pass,
                _ => TestResult::Fail("oom_score not in 0..=1000 range"),
            }
        }
        _ => TestResult::Fail("oom_score read failed"),
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_oom_score_reads_back_zero);

/// Smoke: coredump_filter default returns "33\n" (no hook → 0x33).
fn smoke_coredump_filter_default() -> TestResult {
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::CoredumpFilter);
    let mut buf = [0u8; 64];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s.trim() == "33" {
                TestResult::Pass
            } else {
                TestResult::Fail("coredump_filter default should be '33'")
            }
        }
        _ => TestResult::Fail("coredump_filter read failed"),
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_coredump_filter_default);

/// Stub hooks used by the procfs write-validation smokes so the
/// validation path runs without depending on `install_all_hooks`
/// from the frame crate (which isn't called in `cargo narf test test`).
fn _stub_set_comm(_pid: u64, _name: &str) -> Result<(), FsError> {
    Ok(())
}
fn _stub_oom_adj_get(_pid: u64) -> i16 {
    0
}
fn _stub_oom_adj_set(_pid: u64, _val: i16) -> Result<(), FsError> {
    Ok(())
}
fn _stub_coredump_get(_pid: u64) -> u32 {
    0x33
}
fn _stub_coredump_set(_pid: u64, _val: u32) -> Result<(), FsError> {
    Ok(())
}
fn _stub_oom_score(_pid: u64) -> i32 {
    0
}

fn _install_stub_proc_write_hooks() {
    super::install_proc_write_hooks(
        _stub_set_comm,
        _stub_oom_adj_get,
        _stub_oom_adj_set,
        _stub_coredump_get,
        _stub_coredump_set,
        _stub_oom_score,
    );
}

/// Smoke: oom_score_adj write "100" is accepted; "1500" is rejected.
fn smoke_oom_score_adj_write_validation() -> TestResult {
    use super::poll_once;
    _install_stub_proc_write_hooks();
    // Valid write: "100\n".
    let f = PidExtFile::new(1, PidExtField::OomScoreAdj);
    let ok = poll_once(f.write(0, b"100\n"));
    let reject = poll_once(f.write(0, b"1500\n"));
    let reject_neg = poll_once(f.write(0, b"-1001\n"));
    match (ok, reject, reject_neg) {
        (Some(Ok(_)), Some(Err(FsError::InvalidData)), Some(Err(FsError::InvalidData))) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("oom_score_adj write validation wrong"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_oom_score_adj_write_validation
);

/// Smoke: coredump_filter write "ff" roundtrips; invalid hex rejected.
fn smoke_coredump_filter_write_validation() -> TestResult {
    use super::poll_once;
    _install_stub_proc_write_hooks();
    let f = PidExtFile::new(1, PidExtField::CoredumpFilter);
    let ok = poll_once(f.write(0, b"ff\n"));
    let bad = poll_once(f.write(0, b"zz\n"));
    match (ok, bad) {
        (Some(Ok(_)), Some(Err(FsError::InvalidData))) => TestResult::Pass,
        _ => TestResult::Fail("coredump_filter write validation wrong"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_coredump_filter_write_validation
);

/// Smoke: fdinfo contains Linux's four baseline fields.
fn smoke_fdinfo_has_pos_and_flags() -> TestResult {
    use super::poll_once;
    let f = ProcFdInfoFile { pid: 1, fd: 0 };
    let mut buf = [0u8; 256];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s.contains("pos:")
                && s.contains("flags:")
                && s.contains("mnt_id:")
                && s.contains("ino:")
            {
                TestResult::Pass
            } else {
                TestResult::Fail("fdinfo missing a baseline Linux field")
            }
        }
        _ => TestResult::Fail("fdinfo read failed"),
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_fdinfo_has_pos_and_flags);

/// Smoke: a pidfd fd renders `Pid:`/`NSpid:` lines in fdinfo (Linux
/// `pidfd_show_fdinfo` parity — systemd's `pidfd_get_pid()` fallback
/// parses `Pid:` and returns ENOTTY without it, failing every
/// `pidfd_spawn`-based service start); a non-pidfd fd must NOT carry
/// a `Pid:` line.
fn smoke_fdinfo_pidfd_renders_pid_line() -> TestResult {
    use super::poll_once;
    fn stub(_pid: u64, fd: u32) -> Option<u64> {
        (fd == 7).then_some(42)
    }
    super::set_fd_pidfd_pid_hook(stub);
    let read_fdinfo = |fd: u32| -> Option<alloc::string::String> {
        let f = ProcFdInfoFile { pid: 1, fd };
        let mut buf = [0u8; 256];
        match poll_once(f.read(0, &mut buf)) {
            Some(Ok(n)) if n > 0 => Some(core::str::from_utf8(&buf[..n]).unwrap_or("").to_string()),
            _ => None,
        }
    };
    let pidfd = match read_fdinfo(7) {
        Some(s) => s,
        None => return TestResult::Fail("pidfd fdinfo read failed"),
    };
    if !pidfd.contains("Pid:\t42\n") || !pidfd.contains("NSpid:\t42\n") {
        return TestResult::Fail("pidfd fdinfo missing 'Pid:'/'NSpid:' lines");
    }
    let plain = match read_fdinfo(0) {
        Some(s) => s,
        None => return TestResult::Fail("plain fdinfo read failed"),
    };
    if plain.contains("Pid:") {
        return TestResult::Fail("non-pidfd fdinfo must not carry a 'Pid:' line");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_fdinfo_pidfd_renders_pid_line
);

// ── statm + magic symlink smokes ────────────────────────────────────────

fn smoke_statm_uses_counters_without_vmas() -> TestResult {
    let info = super::ProcTaskInfo {
        vm_size_bytes: 100 * 4096,
        resident_pages: 17,
        shared_resident_pages: 3,
        text_pages: 5,
        data_stack_bytes: 42 * 4096,
        ..Default::default()
    };
    if render_statm_info(&info) == "100 17 3 5 0 42 0\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("statm ignored aggregate counters when VMA details were absent")
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_statm_uses_counters_without_vmas
);

/// Smoke: `render_statm` produces exactly 7 space-separated fields + newline.
fn smoke_statm_has_seven_fields() -> TestResult {
    let out = render_statm(u64::MAX); // no task-info hook → all zeros
    let trimmed = out.trim_end_matches('\n');
    let fields: alloc::vec::Vec<&str> = trimmed.split(' ').collect();
    if fields.len() == 7 {
        TestResult::Pass
    } else {
        TestResult::Fail("render_statm must produce exactly 7 space-separated fields")
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_statm_has_seven_fields);

/// Smoke: all statm fields are valid decimal integers ≥ 0.
fn smoke_statm_fields_are_decimal() -> TestResult {
    let out = render_statm(u64::MAX);
    let trimmed = out.trim_end_matches('\n');
    for field in trimmed.split(' ') {
        if field.parse::<u64>().is_err() {
            return TestResult::Fail("render_statm field is not a non-negative integer");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_statm_fields_are_decimal);

/// Smoke: pid dir listing contains exe, cwd, root, statm entries.
fn smoke_pid_ext_lookup_magic_entries() -> TestResult {
    // lookup_pid_ext must recognise all four new names.
    for name in &["exe", "cwd", "root", "statm"] {
        if lookup_pid_ext(1, name).is_none() {
            return TestResult::Fail("lookup_pid_ext missing magic entry");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_pid_ext_lookup_magic_entries
);

/// Smoke: exe/cwd/root stat() reports FileType::Symlink.
fn smoke_magic_links_stat_as_symlink() -> TestResult {
    for field in &[PidExtField::Exe, PidExtField::Cwd, PidExtField::Root] {
        let f = PidExtFile::new(1, *field);
        if f.stat().mode.file_type != FileType::Symlink {
            return TestResult::Fail("magic link must stat as S_IFLNK");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_magic_links_stat_as_symlink
);

/// Smoke: exe/cwd read() return empty bytes when no hook is installed
/// (hook_exe_path / hook_cwd_path return None → unwrap_or_default → "").
fn smoke_magic_links_empty_without_hook() -> TestResult {
    use super::poll_once;
    for field in &[PidExtField::Exe, PidExtField::Cwd] {
        let f = PidExtFile::new(1, *field);
        let mut buf = [0u8; 64];
        match poll_once(f.read(0, &mut buf)) {
            Some(Ok(0)) => {} // expected: empty target
            Some(Ok(_)) => return TestResult::Fail("magic link without hook should return empty"),
            _ => return TestResult::Fail("magic link read failed"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_magic_links_empty_without_hook
);

/// Smoke: root read() returns "/" when no hook installed (default fallback).
fn smoke_root_link_defaults_to_slash() -> TestResult {
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::Root);
    let mut buf = [0u8; 8];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s == "/" {
                TestResult::Pass
            } else {
                TestResult::Fail("root link without hook should default to '/'")
            }
        }
        _ => TestResult::Fail("root link read failed"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_root_link_defaults_to_slash
);

/// Smoke: /proc/<pid>/loginuid round-trips a written uid (systemd-logind
/// stamps it) and reports the unset sentinel before any write.
fn smoke_loginuid_write_round_trips() -> TestResult {
    use super::poll_once;
    // A stable per-test pid to avoid colliding with any live task.
    const PID: u64 = 0x000f_109a_1d01;
    let f = PidExtFile::new(PID, PidExtField::Loginuid);
    // The node must be writable per its stat().
    if f.stat().mode != Mode::FILE_RW {
        return TestResult::Fail("loginuid must be RW");
    }
    // Fresh pid → unset sentinel 4294967295.
    let mut buf = [0u8; 16];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s.trim() != "4294967295" {
                return TestResult::Fail("unset loginuid must read the u32 sentinel");
            }
        }
        _ => return TestResult::Fail("loginuid read failed"),
    }
    // Write a uid; a write must succeed (not EPERM).
    match poll_once(f.write(0, b"1000\n")) {
        Some(Ok(n)) if n > 0 => {}
        _ => return TestResult::Fail("loginuid write must succeed"),
    }
    // Read back the stored value.
    let mut buf2 = [0u8; 16];
    match poll_once(f.read(0, &mut buf2)) {
        Some(Ok(n)) => {
            let s = core::str::from_utf8(&buf2[..n]).unwrap_or("");
            if s.trim() == "1000" {
                TestResult::Pass
            } else {
                TestResult::Fail("loginuid did not round-trip the written uid")
            }
        }
        _ => TestResult::Fail("loginuid read-back failed"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_loginuid_write_round_trips
);

/// Smoke: /proc/<pid>/loginuid accepts `ftruncate(fd, 0)` as a no-op success,
/// then still round-trips a subsequent write. systemd/pam's audit loginuid
/// setter opens the file O_RDWR and `ftruncate(fd, 0)` BEFORE writing the new
/// uid; the default `FileOps::truncate` returns `Unsupported` (→ EPERM), which
/// aborted that write and failed `pam_loginuid` (session required) — the whole
/// systemd-user PAM session then died with EXIT_PAM. Linux ignores the
/// truncate on this single-value procfs file. Regression guard for that gate.
fn smoke_loginuid_ftruncate_is_noop_then_writes() -> TestResult {
    use super::poll_once;
    const PID: u64 = 0x000f_109a_1d02;
    let f = PidExtFile::new(PID, PidExtField::Loginuid);
    // ftruncate(0) must succeed (no-op), NOT return Unsupported/EPERM.
    match poll_once(f.truncate(0)) {
        Some(Ok(())) => {}
        _ => return TestResult::Fail("loginuid ftruncate must succeed as a no-op"),
    }
    // The value write after the truncate must still land and round-trip —
    // exactly the O_RDWR + ftruncate + write sequence pam_loginuid performs.
    match poll_once(f.write(0, b"957\n")) {
        Some(Ok(n)) if n > 0 => {}
        _ => return TestResult::Fail("loginuid write after ftruncate must succeed"),
    }
    let mut buf = [0u8; 16];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if core::str::from_utf8(&buf[..n]).unwrap_or("").trim() == "957" => {
            TestResult::Pass
        }
        _ => TestResult::Fail("loginuid did not round-trip the post-truncate write"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_loginuid_ftruncate_is_noop_then_writes
);

/// Smoke: /proc/<pid>/setgroups accepts "deny" (systemd/newuidmap write
/// it) and rejects garbage.
fn smoke_setgroups_accepts_allow_deny() -> TestResult {
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::Setgroups);
    if f.stat().mode != Mode::FILE_RW {
        return TestResult::Fail("setgroups must be RW");
    }
    match poll_once(f.write(0, b"deny\n")) {
        Some(Ok(n)) if n > 0 => {}
        _ => return TestResult::Fail("setgroups 'deny' must succeed"),
    }
    match poll_once(f.write(0, b"garbage")) {
        Some(Err(_)) => TestResult::Pass,
        _ => TestResult::Fail("setgroups must reject a non allow/deny value"),
    }
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_setgroups_accepts_allow_deny
);

/// Smoke: /proc/<pid>/mounts renders at least one fstab-style row with
/// the trailing "0 0" dump/pass columns.
fn smoke_mounts_has_fstab_row() -> TestResult {
    let out = render_mounts(1);
    let ok = out.lines().next().map(|l| {
        let toks: Vec<&str> = l.split_whitespace().collect();
        toks.len() == 6 && toks[4] == "0" && toks[5] == "0"
    });
    if ok == Some(true) {
        TestResult::Pass
    } else {
        TestResult::Fail("mounts row must be 6 space-separated fields ending '0 0'")
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_mounts_has_fstab_row);

/// Smoke: /proc/<pid>/cgroup renders the v2 "0::<path>" unified line
/// (systemd reads this to place a process in its slice).
fn smoke_cgroup_v2_unified_line() -> TestResult {
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::Cgroup);
    let mut buf = [0u8; 64];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s.starts_with("0::") {
                TestResult::Pass
            } else {
                TestResult::Fail("cgroup must start with the v2 '0::' prefix")
            }
        }
        _ => TestResult::Fail("cgroup read failed"),
    }
}
kernel_test_in!("filesystem/procfs/pid_ext", smoke_cgroup_v2_unified_line);

/// A computed directory name is OWNED by its entry, so a readdir no longer
/// leaks.
///
/// `DirEntry::name` was `&'static str`, which left a directory with
/// computed entries no way to produce one but `Box::leak` — once per
/// entry, once per readdir, never freed. Every individual allocation was
/// correct; the bug was the rate.
///
/// What is asserted here is the property rather than the mechanism: the
/// name a readdir hands back is `Cow::Owned`, and therefore has a
/// destructor. A `Cow::Borrowed` here would mean the name came from
/// somewhere with a `'static` lifetime — which, for a tid that did not
/// exist at compile time, can only have been a leak.
fn smoke_procfs_computed_dir_names_are_owned() -> TestResult {
    use alloc::borrow::Cow;

    let dir = ProcTaskDir { pid: 1 };
    let entries: Vec<DirEntry> = dir.iter().collect();
    if entries.is_empty() {
        return TestResult::Fail("task dir listed nothing");
    }
    for e in &entries {
        if !matches!(e.name, Cow::Owned(_)) {
            return TestResult::Fail("a computed dir entry name is not owned — it was leaked");
        }
    }

    // Repeat readdirs are stable in content and each allocation is
    // reclaimed with its entry, so nothing accumulates.
    let first: Vec<alloc::string::String> = entries
        .iter()
        .map(|e| e.name.clone().into_owned())
        .collect();
    for _ in 0..16 {
        let again: Vec<alloc::string::String> =
            dir.iter().map(|e| e.name.clone().into_owned()).collect();
        if again != first {
            return TestResult::Fail("repeat readdir produced different names");
        }
    }

    // A literal-named entry stays BORROWED, which is the reason for `Cow`
    // rather than `String`: the ~100 sites that name an entry with a
    // literal must not start allocating to pay for the computed ones.
    let e = DirEntry {
        name: "comm".into(),
        file_type: FileType::File,
    };
    if !matches!(e.name, Cow::Borrowed(_)) {
        return TestResult::Fail("a literal entry name allocated");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_procfs_computed_dir_names_are_owned
);

/// `/proc/<pid>/task/` lists the whole thread group, not just the leader.
///
/// With no provider installed the directory falls back to the leader
/// alone — the behaviour it had unconditionally — so this pins the
/// fallback, and the syscall-level smoke pins the populated case.
fn smoke_procfs_task_dir_lists_leader_without_hook() -> TestResult {
    let dir = ProcTaskDir { pid: 1 };
    let names: Vec<_> = dir.iter().map(|e| e.name).collect();
    if names.len() != 1 {
        return TestResult::Fail("with no thread-list provider the leader alone should be listed");
    }
    // The leader must be reachable by lookup, not merely listed.
    if dir.lookup_dir(&names[0]).is_none() {
        return TestResult::Fail("the listed tid is not looked up");
    }
    // A tid that is not in the group is ENOENT, so lookup is not a
    // rubber stamp that accepts any number.
    if dir.lookup_dir("999999").is_some() {
        return TestResult::Fail("a tid outside the group was looked up");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_procfs_task_dir_lists_leader_without_hook
);

static SLACK_STUB: AtomicU64 = AtomicU64::new(50_000);
fn slack_stub_get(pid: u64) -> Result<u64, FsError> {
    match pid {
        1 => Ok(SLACK_STUB.load(Ordering::Relaxed)),
        2 => Err(FsError::OperationNotPermitted),
        _ => Err(FsError::NotFound),
    }
}
fn slack_stub_set(pid: u64, ns: u64) -> Result<(), FsError> {
    match pid {
        1 => {
            SLACK_STUB.store(ns, Ordering::Relaxed);
            Ok(())
        }
        2 => Err(FsError::OperationNotPermitted),
        _ => Err(FsError::NotFound),
    }
}

/// `/proc/<pid>/timerslack_ns` (fs/proc/base.c): listed and looked up, mode
/// 0666, reads `"<ns>\n"`, writes a decimal value, refuses garbage, and
/// passes the task side's EPERM (no `CAP_SYS_NICE` over another task)
/// through both the read and the write.
fn smoke_timerslack_ns_reads_writes_and_refuses() -> TestResult {
    use super::poll_once;
    let saved = (
        super::TIMERSLACK_GET_HOOK.load(Ordering::Acquire),
        super::TIMERSLACK_SET_HOOK.load(Ordering::Acquire),
    );
    super::set_timerslack_hooks(slack_stub_get, slack_stub_set);
    let result = (|| {
        let Some(f) = lookup_pid_ext(1, "timerslack_ns") else {
            return TestResult::Fail("timerslack_ns is not looked up");
        };
        if f.stat().mode.perms != 0o666 {
            return TestResult::Fail("timerslack_ns is not mode 0666");
        }
        let mut buf = [0u8; 32];
        match poll_once(f.read(0, &mut buf)) {
            Some(Ok(n)) if &buf[..n] == b"50000\n" => {}
            _ => return TestResult::Fail("timerslack_ns read is not the slack"),
        }
        if !matches!(poll_once(f.write(0, b"123456\n")), Some(Ok(7)))
            || SLACK_STUB.load(Ordering::Relaxed) != 123_456
        {
            return TestResult::Fail("timerslack_ns write did not set the slack");
        }
        if !matches!(
            poll_once(f.write(0, b"12x\n")),
            Some(Err(FsError::InvalidData))
        ) {
            return TestResult::Fail("timerslack_ns accepted a non-number");
        }
        let other = PidExtFile::new(2, PidExtField::TimerslackNs);
        if !matches!(
            poll_once(other.read(0, &mut buf)),
            Some(Err(FsError::OperationNotPermitted))
        ) || !matches!(
            poll_once(other.write(0, b"1\n")),
            Some(Err(FsError::OperationNotPermitted))
        ) {
            return TestResult::Fail("timerslack_ns did not refuse another task");
        }
        TestResult::Pass
    })();
    super::TIMERSLACK_GET_HOOK.store(saved.0, Ordering::Release);
    super::TIMERSLACK_SET_HOOK.store(saved.1, Ordering::Release);
    SLACK_STUB.store(50_000, Ordering::Relaxed);
    result
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_timerslack_ns_reads_writes_and_refuses
);
