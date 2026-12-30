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
//! not been wired up yet is a bug, not a gap.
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
use narf_lib::tcb_arena::TcbArc;

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};

use super::task_ops::{may_access, may_trace, ops, BoundMm};
use super::{
    hook_auxv, hook_coredump_get, hook_coredump_set, hook_cwd_path, hook_environ, hook_exe_path,
    hook_fd_file, hook_fd_info, hook_fd_list, hook_fd_path, hook_fd_pidfd_pid,
    hook_ns_mountinfo_generation, hook_oom_adj_get, hook_oom_adj_set, hook_oom_score, hook_rlimits,
    hook_root_path, pid_entry_ino, proc_pid_ino, slice_read, task_info, ProcDirMarker,
};

// ── Extended flat-file enum ─────────────────────────────────────────

/// Extended per-pid file variants (beyond the core ones in `ProcPidFile`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
    /// The scale that `oom_score_adj` replaced, -17 to 15.
    OomAdj,
    /// `/proc/<pid>/timerslack_ns` — the task's `timer_slack_ns`; reading or
    /// writing another task's needs `CAP_SYS_NICE` over it.
    /// Linux ref: `fs/proc/base.c:timerslack_ns_{show,write}`.
    TimerslackNs,
    CoredumpFilter,
    Mountinfo,
    Mountstats,
    /// `/proc/<pid>/mounts` — the per-pid mount table (same shape as
    /// /proc/mounts). systemd + util-linux read it to enumerate mounts.
    Mounts,
    Personality,
    Cgroup,
    /// `/proc/<pid>/loginuid` — the audit login uid, which systemd-logind
    /// stamps on session setup. Linux ref: `fs/proc/base.c:proc_loginuid_write`.
    Loginuid,
    /// `/proc/<pid>/sessionid` — the audit session id.
    Sessionid,
    /// `/proc/<pid>/statm` — 7-field page-count memory summary.
    /// Linux ref: `fs/proc/array.c:proc_pid_statm`.
    Statm,
    /// Linux ref: `fs/proc/base.c:proc_pid_ksm_merging_pages`,
    /// `proc_pid_ksm_stat`.
    KsmMergingPages,
    KsmStat,
    /// `task/<tid>/children`. Linux ref: `fs/proc/array.c:children_seq_show`.
    Children,
    /// Write-only. Linux ref: `fs/proc/task_mmu.c:clear_refs_write`.
    ClearRefs,
    /// Linux ref: `arch/x86/kernel/fpu/xstate.c:proc_pid_arch_status`.
    ArchStatus,
    /// Linux ref: `fs/resctrl/rdtgroup.c:proc_resctrl_show`.
    CpuResctrlGroups,
    /// Magic symlink to the task's executable image.
    /// Linux ref: `fs/proc/base.c:proc_exe_link`.
    Exe,
    /// Magic symlink to the task's current working dir.
    /// Linux ref: `fs/proc/base.c:proc_cwd_link`.
    Cwd,
    /// Magic symlink to the task's root (chroot/ns root).
    /// Linux ref: `fs/proc/base.c:proc_root_link`.
    Root,
}

impl PidExtField {
    const fn mode(self) -> Mode {
        let perms = match self {
            Self::Exe | Self::Cwd | Self::Root => {
                return Mode {
                    file_type: FileType::Symlink,
                    perms: 0o777,
                }
            }
            Self::Io
            | Self::ThreadIo(_)
            | Self::Environ
            | Self::Auxv
            | Self::Personality
            | Self::Syscall
            | Self::Stack
            | Self::Mountstats
            | Self::KsmMergingPages
            | Self::KsmStat => 0o400,
            Self::ClearRefs => 0o200,
            Self::Sched
            | Self::OomAdj
            | Self::OomScoreAdj
            | Self::CoredumpFilter
            | Self::Loginuid => 0o644,
            // Open to all: the read and the write check `CAP_SYS_NICE`.
            Self::TimerslackNs => 0o666,
            _ => 0o444,
        };
        Mode {
            file_type: FileType::File,
            perms,
        }
    }

    /// `proc_mounts_operations` and its two siblings: `.poll = mounts_poll`.
    const fn polls_mounts(self) -> bool {
        matches!(self, Self::Mountinfo | Self::Mounts | Self::Mountstats)
    }
}

/// Where a file is: in `/proc/<pid>/`, in `/proc/<pid>/task/<tid>/`, or both.
const PROCESS: u8 = 1;
const THREAD: u8 = 2;
const BOTH: u8 = PROCESS | THREAD;

/// `tgid_base_stuff` and `tid_base_stuff` (`fs/proc/base.c`) as far as they are
/// [`PidExtFile`]s.
const EXT_FILES: &[(&str, PidExtField, u8)] = &[
    ("environ", PidExtField::Environ, BOTH),
    ("auxv", PidExtField::Auxv, BOTH),
    ("personality", PidExtField::Personality, BOTH),
    ("limits", PidExtField::Limits, BOTH),
    ("sched", PidExtField::Sched, BOTH),
    ("syscall", PidExtField::Syscall, BOTH),
    ("statm", PidExtField::Statm, BOTH),
    ("children", PidExtField::Children, THREAD),
    ("cwd", PidExtField::Cwd, BOTH),
    ("root", PidExtField::Root, BOTH),
    ("exe", PidExtField::Exe, BOTH),
    ("mounts", PidExtField::Mounts, BOTH),
    ("mountinfo", PidExtField::Mountinfo, BOTH),
    ("mountstats", PidExtField::Mountstats, PROCESS),
    ("clear_refs", PidExtField::ClearRefs, BOTH),
    ("wchan", PidExtField::Wchan, BOTH),
    ("stack", PidExtField::Stack, BOTH),
    ("schedstat", PidExtField::Schedstat, BOTH),
    ("cgroup", PidExtField::Cgroup, BOTH),
    ("cpu_resctrl_groups", PidExtField::CpuResctrlGroups, BOTH),
    ("oom_score", PidExtField::OomScore, BOTH),
    ("oom_adj", PidExtField::OomAdj, BOTH),
    ("oom_score_adj", PidExtField::OomScoreAdj, BOTH),
    ("loginuid", PidExtField::Loginuid, BOTH),
    ("sessionid", PidExtField::Sessionid, BOTH),
    ("coredump_filter", PidExtField::CoredumpFilter, PROCESS),
    ("io", PidExtField::Io, BOTH),
    ("timerslack_ns", PidExtField::TimerslackNs, PROCESS),
    ("arch_status", PidExtField::ArchStatus, BOTH),
    ("ksm_merging_pages", PidExtField::KsmMergingPages, BOTH),
    ("ksm_stat", PidExtField::KsmStat, BOTH),
];

/// Names of the files in both directories that other nodes serve.
const OTHER_FILES: &[&str] = &[
    "status",
    "comm",
    "cmdline",
    "stat",
    "maps",
    "numa_maps",
    "mem",
    "smaps",
    "smaps_rollup",
    "pagemap",
    "uid_map",
    "gid_map",
    "projid_map",
    "setgroups",
];

/// Subdirectories of both.
pub(super) const DIRS: &[&str] = &["fd", "fdinfo", "ns", "net", "attr"];

/// The mode of the subdirectory `name` of a process or a thread.
pub(super) fn dir_perms(name: &str) -> u16 {
    match name {
        "fd" => 0o500,
        "ns" => 0o511,
        _ => 0o555,
    }
}

/// What the directory of a process, or of a thread, lists.
pub(super) fn list_dir(thread: bool) -> impl Iterator<Item = DirEntry> {
    let place = if thread { THREAD } else { PROCESS };
    let ext = EXT_FILES
        .iter()
        .filter(move |(_, _, places)| places & place != 0)
        .map(|&(name, field, _)| (name, field.mode().file_type));
    let others = OTHER_FILES.iter().map(|&name| (name, FileType::File));
    let dirs = DIRS.iter().map(|&name| (name, FileType::Dir));
    let task = (!thread).then_some(("task", FileType::Dir));
    let time_ns = (!thread && super::TIME_NS_HOOKS.get().is_some())
        .then_some(("timens_offsets", FileType::File));
    others
        .chain(ext)
        .chain(dirs)
        .chain(task)
        .chain(time_ns)
        .map(|(name, file_type)| DirEntry {
            name: name.into(),
            file_type,
        })
}

/// A single extended per-pid file.
#[derive(Debug)]
pub struct PidExtFile {
    /// The process, by its outer pid: what its threads share.
    pub pid: u64,
    /// The thread that the directory names, by its outer tid. The pid for the
    /// main thread.
    task: u64,
    pub field: PidExtField,
    /// The inode, set by [`Self::lookup`] (0 for a node built directly, which
    /// only tests do).
    ino: u64,
    mountinfo_generation: AtomicU64,
    io_source: Option<Arc<dyn super::IoSource>>,
    mm: BoundMm,
    /// `file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN)`. `None` before
    /// open(2), when it is the caller that counts.
    opened_by_admin: Option<bool>,
}

/// The thread, by its outer tid, whose `/proc/<pid>/exe` link the entry `name`
/// of `dir` is, if it is one.
pub fn exe_link_thread(dir: &dyn DirOps, name: &str) -> Option<u64> {
    if name != "exe" {
        return None;
    }
    let node = dir.lookup(name)?;
    let link = node.as_any()?.downcast_ref::<PidExtFile>()?;
    link.is_exe().then_some(link.task)
}

impl PidExtFile {
    /// Whether this is the link to the program that runs.
    pub fn is_exe(&self) -> bool {
        matches!(self.field, PidExtField::Exe)
    }

    /// The thread that the directory names, by its outer tid.
    pub fn thread(&self) -> u64 {
        self.task
    }

    pub fn new(pid: u64, field: PidExtField) -> Self {
        Self::of_task(pid, pid, field, 0)
    }

    fn of_task(pid: u64, task: u64, field: PidExtField, ino: u64) -> Self {
        let bind_io = |thread| {
            super::IO_ACCOUNTING_HOOK
                .get()
                .and_then(|bind| bind(pid, thread))
        };
        Self {
            pid,
            task,
            field,
            ino,
            io_source: match field {
                PidExtField::Io => bind_io(None),
                PidExtField::ThreadIo(tid) => bind_io(Some(tid)),
                _ => None,
            },
            mountinfo_generation: AtomicU64::new(if field.polls_mounts() {
                hook_ns_mountinfo_generation(task).unwrap_or(0)
            } else {
                0
            }),
            mm: BoundMm::new(),
            opened_by_admin: None,
        }
    }

    /// The file `name` of thread `task` of process `pid` with inode `ino`.
    /// `thread`: in `task/<tid>/`, not in `/proc/<pid>/`.
    pub(super) fn lookup(pid: u64, task: u64, name: &str, ino: u64, thread: bool) -> Option<Self> {
        let place = if thread { THREAD } else { PROCESS };
        let &(_, mut field, _) = EXT_FILES
            .iter()
            .find(|(known, _, places)| *known == name && places & place != 0)?;
        if field == PidExtField::Io && (thread || task != pid) {
            field = PidExtField::ThreadIo(task);
        }
        Some(Self::of_task(pid, task, field, ino))
    }

    /// The bytes of a read. The file positions of all these are into the text.
    fn render(&self) -> Result<Vec<u8>, FsError> {
        let (pid, task) = (self.pid, self.task);
        // `proc_single_show`: "task = get_pid_task(pid, PIDTYPE_PID); if
        // (!task) return -ESRCH", and the same at the start of the others.
        if !ops()?.exists(task) {
            return Err(FsError::NoSuchProcess);
        }
        let text = match self.field {
            PidExtField::Io | PidExtField::ThreadIo(_) => format_io(
                self.io_source
                    .as_ref()
                    .ok_or(FsError::NoSuchProcess)?
                    .snapshot()?,
            ),
            PidExtField::Sched => render_sched(pid, task),
            PidExtField::Schedstat => render_schedstat(task),
            PidExtField::Stack => {
                let admin = match self.opened_by_admin {
                    Some(admin) => admin,
                    None => ops()?.sys_admin(),
                };
                if !admin {
                    return Err(FsError::PermissionDenied);
                }
                // Before and after: an exec may come between the two.
                may_trace(task)?;
                let text = render_stack(task);
                may_trace(task)?;
                text
            }
            PidExtField::Wchan => {
                if !ops()?.may_access(task) {
                    return Ok(b"0".to_vec());
                }
                render_wchan(task)
            }
            PidExtField::Syscall => {
                may_trace(task)?;
                let text = render_syscall(task);
                may_trace(task)?;
                text
            }
            PidExtField::Environ => return Ok(hook_environ(pid)),
            PidExtField::Auxv => return Ok(hook_auxv(pid)),
            PidExtField::Limits => render_limits(pid),
            PidExtField::OomScore => format!("{}\n", hook_oom_score(task)),
            PidExtField::OomScoreAdj => format!("{}\n", hook_oom_adj_get(task)),
            PidExtField::OomAdj => format!("{}\n", oom_adj_of(hook_oom_adj_get(task))),
            // `timerslack_ns_show` fails the read itself (EPERM), not with an
            // empty body.
            PidExtField::TimerslackNs => format!("{}\n", super::hook_timerslack_get(pid)?),
            PidExtField::CoredumpFilter => format!("{:08x}\n", hook_coredump_get(task)),
            PidExtField::Mountinfo => render_mountinfo(task)?,
            PidExtField::Mountstats => render_mountstats(task)?,
            PidExtField::Mounts => render_mounts(task)?,
            PidExtField::Personality => {
                may_trace(task)?;
                let personality = super::hook_personality(task);
                may_trace(task)?;
                format!("{personality:08x}\n")
            }
            PidExtField::Cgroup => return Ok(render_cgroup(pid)),
            // `proc_loginuid_read` and `proc_sessionid_read`: "%u", no newline.
            PidExtField::Loginuid => ops()?.audit(task)?.0.to_string(),
            PidExtField::Sessionid => ops()?.audit(task)?.1.to_string(),
            PidExtField::Statm => render_statm(pid),
            PidExtField::KsmMergingPages | PidExtField::KsmStat => render_ksm(pid, self.field),
            PidExtField::Children => {
                // `children_seq_show`: "%d ", and no newline.
                let mut text = String::new();
                for child in ops()?.children(task) {
                    super::put_decimal(&mut text, child);
                    text.push(' ');
                }
                text
            }
            // `proc_clear_refs_operations` has no read.
            PidExtField::ClearRefs => return Err(FsError::InvalidData),
            PidExtField::ArchStatus => ops()?.arch_status(task),
            PidExtField::CpuResctrlGroups => ops()?.resctrl_groups(task)?,
            // read() returns the target, which is what sys_readlink asks for.
            // `proc_pid_readlink` and `proc_pid_get_link`:
            // `proc_fd_access_allowed(inode)` first, else -EACCES.
            PidExtField::Exe | PidExtField::Cwd | PidExtField::Root => {
                may_access(task)?;
                match self.field {
                    // `proc_exe_link`: a kernel thread runs no program.
                    PidExtField::Exe => hook_exe_path(task).ok_or(FsError::NotFound)?,
                    PidExtField::Cwd => hook_cwd_path(task)?.unwrap_or_default(),
                    _ => hook_root_path(task)?.unwrap_or_else(|| "/".to_string()),
                }
            }
        };
        Ok(text.into_bytes())
    }

    fn store(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        match self.field {
            PidExtField::OomScoreAdj => {
                let (value, taken) = parse_numbuf(buf, 0)?;
                if !(-1000..=1000).contains(&value) {
                    return Err(FsError::InvalidData);
                }
                hook_oom_adj_set(self.task, value as i16)?;
                Ok(taken)
            }
            PidExtField::OomAdj => {
                let (value, taken) = parse_numbuf(buf, 0)?;
                if !(-17..=15).contains(&value) {
                    return Err(FsError::InvalidData);
                }
                // "Scale /proc/pid/oom_score_adj appropriately ensuring that a
                // maximum value is always attainable."
                let score = if value == 15 { 1000 } else { value * 1000 / 17 };
                ops()?.set_oom_adj_legacy(self.task, score as i16)?;
                Ok(taken)
            }
            PidExtField::TimerslackNs => {
                super::hook_timerslack_set(self.pid, parse_unsigned(buf, 10)?)?;
                Ok(buf.len())
            }
            PidExtField::CoredumpFilter => {
                let bits =
                    u32::try_from(parse_unsigned(buf, 0)?).map_err(|_| FsError::InvalidData)?;
                hook_coredump_set(self.task, bits)?;
                Ok(buf.len())
            }
            PidExtField::Loginuid => {
                // Whose the file is comes before what is written to it.
                ops()?.may_set_loginuid(self.task)?;
                if offset != 0 {
                    return Err(FsError::InvalidData);
                }
                let uid =
                    u32::try_from(parse_unsigned(buf, 10)?).map_err(|_| FsError::InvalidData)?;
                ops()?.set_loginuid(self.task, uid)?;
                Ok(buf.len())
            }
            PidExtField::ClearRefs => super::task_mmu::write_clear_refs(self.task, buf),
            // `sched_write`: "proc_sched_set_task(p)", which clears the
            // schedstat counters. NARF keeps none of them.
            PidExtField::Sched if ops()?.exists(self.task) => Ok(buf.len()),
            PidExtField::Sched => Err(FsError::NoSuchProcess),
            // `vfs_write` of a file without a write.
            _ => Err(FsError::InvalidData),
        }
    }
}

/// `oom_adj_read`'s conversion.
fn oom_adj_of(score: i16) -> i32 {
    if score == 1000 {
        return 15;
    }
    (i32::from(score) * 17 / 1000).min(15)
}

/// `simple_strtoull` and its signed callers: the digits of `text` in `base`,
/// or in the base that their prefix names for 0.
fn parse_digits(text: &str, base: u32) -> Result<u64, FsError> {
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let (digits, base) = match (base, hex) {
        (0 | 16, Some(hex)) => (hex, 16),
        (0, None) if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        (0, None) => (text, 10),
        (base, _) => (text, base),
    };
    if digits.starts_with(['+', '-']) {
        return Err(FsError::InvalidData);
    }
    u64::from_str_radix(digits, base).map_err(|_| FsError::InvalidData)
}

/// `kstrtoull_from_user(buf, count, base)`: one newline may end it.
fn parse_unsigned(buf: &[u8], base: u32) -> Result<u64, FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    parse_digits(text.strip_prefix('+').unwrap_or(text), base)
}

/// `kstrtoint(strstrip(buffer), base)` after a copy of at most `PROC_NUMBUF - 1`
/// bytes, and how many bytes that were: what the write returns.
pub(super) fn parse_numbuf(buf: &[u8], base: u32) -> Result<(i32, usize), FsError> {
    let taken = &buf[..buf.len().min(12)];
    let text = taken.split(|&byte| byte == 0).next().unwrap_or(&[]);
    let text = core::str::from_utf8(text.trim_ascii()).map_err(|_| FsError::InvalidData)?;
    let value = match text.strip_prefix('-') {
        Some(digits) => parse_digits(digits, base).map(|value| -i128::from(value)),
        None => parse_digits(text.strip_prefix('+').unwrap_or(text), base).map(i128::from),
    }?;
    let value = i32::try_from(value).map_err(|_| FsError::InvalidData)?;
    Ok((value, taken.len()))
}

impl FileOps for PidExtFile {
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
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

    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let mut file = Self::of_task(self.pid, self.task, self.field, self.ino);
        match self.field {
            // `environ_open` and `auxv_open`: `__mem_open(.., PTRACE_MODE_READ)`.
            PidExtField::Environ | PidExtField::Auxv => file.mm.open(self.task)?,
            PidExtField::Stack => file.opened_by_admin = Some(ops()?.sys_admin()),
            // `mounts_open_common`: -EINVAL without a mount namespace. The
            // cursor of the poll is the open file's.
            field if field.polls_mounts() => {
                hook_ns_mountinfo_generation(self.task).ok_or(FsError::InvalidData)?;
            }
            _ => return Ok(None),
        }
        Ok(Some(TcbArc::new(file)))
    }

    fn poll_readiness(&self) -> u32 {
        if !self.field.polls_mounts() {
            return crate::POLL_IN | crate::POLL_OUT;
        }
        let current = hook_ns_mountinfo_generation(self.task);
        let observed = self.mountinfo_generation.load(Ordering::Acquire);
        // mountinfo remains an ordinary readable proc file. Linux's
        // mounts_poll() reports EPOLLIN|EPOLLRDNORM, but not EPOLLOUT: a
        // procfs sequence file has no writable side. Advertising POLLOUT
        // makes poll()/ppoll() users which include it return immediately and
        // can spin their monitor loop. Linux adds the mount-namespace change
        // edge to the normal readable readiness rather than replacing it.
        let mut ready = crate::POLL_IN;
        // A task that has exited changes no mounts any more.
        if current.is_some_and(|current| current != observed) {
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
        if self.field.polls_mounts() {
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
        if self.field.polls_mounts() {
            return Some(
                crate::MOUNTINFO_WAIT.arm_persistent(id, interest, waker, || self.poll_readiness()),
            );
        }
        Some(self.poll_readiness() & interest)
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        if self.field.polls_mounts() {
            crate::MOUNTINFO_WAIT.disarm(id);
        }
        true
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        if self.field.polls_mounts() && readiness & (crate::POLL_PRI | crate::POLL_ERR) != 0 {
            // `proc_mounts_poll()`'s namespace sequence is per open file.
            // The poll or epoll instance that returns this event advances its
            // cursor; a parent epoll merely querying a nested monitor must
            // leave the edge available for the monitor to drain.
            if let Some(current) = hook_ns_mountinfo_generation(self.task) {
                self.mountinfo_generation.store(current, Ordering::Release);
            }
            return crate::POLL_PRI | crate::POLL_ERR;
        }
        0
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let bytes = self.render()?;
            // Rendered first: what another mm showed is not passed on.
            if !self.mm.still(self.task) {
                return Ok(0);
            }
            slice_read(&bytes, offset, buf)
        })
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.store(offset, buf) })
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
        // Linux reports st_size == 0 for procfs magic links too; readlink uses
        // the caller's buffer length and does not depend on this hint.
        Stat {
            size: 0,
            blocks: 0,
            mode: self.field.mode(),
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

/// `/proc/<pid>/<name>` of a process.
pub fn lookup_pid_ext(pid: u64, name: &str) -> Option<PidExtFile> {
    PidExtFile::lookup(pid, pid, name, pid_entry_ino(pid, name), false)
}

// ── Renderers ───────────────────────────────────────────────────────

/// Linux v2 shape: "0::<path>\n". With the cgroup feature this reports the
/// process's real cgroup, relative to the READER's cgroup namespace; otherwise
/// the single default hierarchy (no cgroups present).
fn render_cgroup(pid: u64) -> Vec<u8> {
    #[cfg(feature = "cgroup")]
    {
        crate::cgroupfs::proc_pid_cgroup(pid, crate::procfs::current_outer_pid())
    }
    #[cfg(not(feature = "cgroup"))]
    {
        let _ = pid;
        b"0::/\n".to_vec()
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

const SCHED_BATCH: u32 = 3;
const SCHED_IDLE: u32 = 5;
const SCHED_DEADLINE: u32 = 6;

/// `set_load_weight`: `scale_load` of the table's entry, or of
/// `WEIGHT_IDLEPRIO`.
fn load_weight(priority: &super::ProcPriority) -> u64 {
    use narf_scheduler::pelt::{nice_weight, IDLE_POLICY_WEIGHT};
    let weight = match priority.policy {
        SCHED_IDLE => IDLE_POLICY_WEIGHT,
        _ => nice_weight(priority.nice.clamp(-20, 19) as i8),
    };
    u64::from(weight) << 10
}

/// `/proc/<pid>/sched`: `kernel/sched/debug.c::proc_sched_show_task`.
///
/// The block that `kernel.sched_schedstats` adds is absent, as it is on a Linux
/// kernel where that is off, and so is the line of `CONFIG_SCHED_CLASS_EXT`,
/// which NARF is without (`sched_setattr` refuses that policy too).
///
/// `se.avg` is up to date for a running task, where Linux shows what its last
/// tick left.
fn render_sched(pid: u64, task: u64) -> String {
    let sched = super::hook_sched_snapshot(task);
    let threads = task_info(pid, super::TaskInfoQuery::Stat).map_or(1, |info| info.num_threads);
    let visible = super::pid_report(task).unwrap_or(0);
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{} ({visible}, #threads: {})\n{:-<67}",
        sched.comm,
        threads.max(1),
        ""
    );
    let time = |s: &mut String, name: &str, ns: u64| {
        let _ = writeln!(s, "{name:<45}:{:>14}.{:06}", ns / 1_000_000, ns % 1_000_000);
    };
    let count = |s: &mut String, name: &str, value: i64| {
        let _ = writeln!(s, "{name:<45}:{value:>21}");
    };
    let priority = &sched.priority;
    time(&mut s, "se.exec_start", sched.exec_start_ns);
    time(&mut s, "se.vruntime", sched.vruntime_ns);
    time(&mut s, "se.sum_exec_runtime", sched.run_ns);
    let switches = sched.voluntary_switches + sched.involuntary_switches;
    let load = &sched.load;
    let weight = load_weight(priority);
    let average = |sum: u64| sum / u64::from(load.divider.max(1));
    for (name, value) in [
        ("se.nr_migrations", sched.migrations),
        ("nr_switches", switches),
        ("nr_voluntary_switches", sched.voluntary_switches),
        ("nr_involuntary_switches", sched.involuntary_switches),
        ("se.load.weight", weight),
        ("se.avg.load_sum", u64::from(load.load_sum)),
        ("se.avg.runnable_sum", u64::from(load.runnable_sum)),
        ("se.avg.util_sum", u64::from(load.util_sum)),
        // `se_weight`: without `scale_load`.
        (
            "se.avg.load_avg",
            average((weight >> 10) * u64::from(load.load_sum)),
        ),
        ("se.avg.runnable_avg", average(u64::from(load.runnable_sum))),
        ("se.avg.util_avg", average(u64::from(load.util_sum))),
        ("se.avg.last_update_time", load.last_update_ns),
        ("se.avg.util_est", u64::from(load.util_est)),
        ("uclamp.min", u64::from(sched.clamps.min)),
        ("uclamp.max", u64::from(sched.clamps.max)),
        (
            "effective uclamp.min",
            u64::from(sched.clamps.effective_min),
        ),
        (
            "effective uclamp.max",
            u64::from(sched.clamps.effective_max),
        ),
    ] {
        count(&mut s, name, value as i64);
    }
    count(&mut s, "policy", i64::from(priority.policy));
    count(&mut s, "prio", i64::from(priority.prio));
    if priority.policy == SCHED_DEADLINE {
        count(&mut s, "dl.runtime", sched.dl_runtime_ns as i64);
        count(&mut s, "dl.deadline", sched.dl_deadline_ns as i64);
    } else if matches!(priority.policy, 0 | SCHED_BATCH) {
        count(&mut s, "se.slice", sched.slice_ns as i64);
    }
    let start = narf_time::monotonic_ns();
    let delta = narf_time::monotonic_ns().saturating_sub(start);
    count(&mut s, "clock-delta", delta as i64);
    // `sched_show_numa`.
    let numa = &sched.numa;
    if let Some(seq) = numa.scan_seq {
        count(&mut s, "mm->numa_scan_seq", seq as i64);
    }
    count(&mut s, "numa_pages_migrated", numa.pages_migrated as i64);
    let preferred = numa.preferred_node.map_or(-1, |node| node as i64);
    count(&mut s, "numa_preferred_nid", preferred);
    count(&mut s, "total_numa_faults", numa.total_faults as i64);
    let _ = writeln!(
        s,
        "current_node={}, numa_group_id={}",
        sched.node, numa.group
    );
    for node in 0..sched.nodes {
        let on_node = |faults: &[[u64; 2]]| faults.get(node).copied().unwrap_or_default();
        let [shared, private] = on_node(&numa.faults);
        let [group_shared, group_private] = on_node(&numa.group_faults);
        let _ = writeln!(
            s,
            "numa_faults node={node} task_private={private} task_shared={shared} \
             group_private={group_private} group_shared={group_shared}"
        );
    }
    s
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
fn render_mountinfo(pid: u64) -> Result<String, FsError> {
    // The hook returns what the task sees of its mount namespace (one
    // "id\tparent\tpath\tfsname" line per mount), and its rows are the whole
    // answer: a root that reaches no mount shows none. With no hook installed,
    // the global registry.
    if let Some(rows) = super::hook_ns_mountinfo(pid)? {
        let mut s = String::new();
        for line in rows.lines() {
            let mut it = line.splitn(10, '\t');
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
            let propagation = it.next().unwrap_or("");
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
                    propagation,
                },
            );
        }
        return Ok(s);
    }
    let mut s = String::new();
    for (id, parent, path, fs_name, mnt_opts, sb_opts, super_flags, source, root, propagation) in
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
                propagation: &propagation.to_string(),
            },
        );
    }
    if s.is_empty() {
        // Guarantee at least one line so parsers don't fail.
        let _ = writeln!(s, "1 0 0:1 / / rw - rootfs rootfs rw");
    }
    Ok(s)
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
    /// The optional fields before the `-`
    /// ([`crate::propagation::PropagationInfo`]).
    propagation: &'a str,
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
    let _ = write!(s, " {} ", row.mnt_opts);
    if !row.propagation.is_empty() {
        let _ = write!(s, "{} ", row.propagation);
    }
    s.push_str("- ");
    mangle_into(s, row.fs_name, MANGLE_NAME);
    s.push(' ');
    mangle_into(s, row.source, MANGLE_NAME);
    let _ = writeln!(s, " {}{}", row.super_flags, row.sb_opts);
}

/// `/proc/<pid>/mountstats`: `fs/proc_namespace.c::show_vfsstat`, without the
/// statistics that only a filesystem with `show_stats` (NFS) adds.
fn render_mountstats(task: u64) -> Result<String, FsError> {
    use super::{mangle_into, MANGLE_NAME, MANGLE_PATH};
    let mut s = String::new();
    for (path, fs_name, _, source) in super::ns_vfsmnt_rows(task)? {
        s.push_str("device ");
        mangle_into(&mut s, &source, MANGLE_NAME);
        s.push_str(" mounted on ");
        mangle_into(&mut s, &path, MANGLE_PATH);
        s.push_str(" with fstype ");
        mangle_into(&mut s, &fs_name, MANGLE_NAME);
        s.push('\n');
    }
    Ok(s)
}

/// `/proc/<pid>/mounts` — the task's mount table (fstab-style rows).
///
/// Linux ref: `fs/proc_namespace.c:show_vfsmnt`. Same rows as
/// /proc/mounts, for this task's namespace; each row is
///   `device mountpoint fstype options 0 0`.
fn render_mounts(pid: u64) -> Result<String, FsError> {
    // `mounts_open` binds the file to the TASK's mount namespace; the rows
    // are `show_vfsmnt`'s, shared with `/proc/mounts`.
    super::render_proc_mounts(pid)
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
    /// The process, whose credentials own the directory.
    pub(super) pid: u64,
    /// The thread, whose descriptors these are.
    pub(super) task: u64,
    pub(super) ino: u64,
}

impl ProcFdDir {
    /// The thread whose descriptors these are, by its outer tid.
    pub fn thread(&self) -> u64 {
        self.task
    }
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
    task: u64,
    fd: u32,
    /// `proc_fd_instantiate` → `proc_pid_make_inode`: one inode per
    /// `/proc/<pid>/fd/<n>` link (the target's identity is what `stat`
    /// reports once it follows the link).
    ino: u64,
}

impl FileOps for ProcFdFile {
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // `proc_pid_readlink` and `proc_pid_get_link`.
            may_access(self.task)?;
            let path = hook_fd_path(self.task, self.fd)
                .unwrap_or_else(|| "anon_inode:[unknown]".to_string());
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn dir_mode(&self) -> u16 {
        dir_perms("fd")
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let fd: u32 = name.parse().ok()?;
        // Validate the fd exists before returning a file node.
        hook_fd_path(self.task, fd)?;
        Some(TcbArc::new(ProcFdFile {
            task: self.task,
            fd,
            ino: proc_pid_ino(self.ino, name),
        }))
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // Enumerate the exact open fd set from the fd-table snapshot hook, so
        // the listing covers every open fd regardless of count and skips
        // closed slots. The hook returns fd numbers ascending; each becomes a
        // symlink entry whose target is resolved on lookup via the fd-path
        // hook.
        let fds = hook_fd_list(self.task).unwrap_or_default();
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
        let entries = readdir_fds(self.task, FileType::Symlink, pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

// ── /proc/<pid>/fdinfo/<n> directory ────────────────────────────────

/// Directory presenting the per-pid `fdinfo/` subtree.
///
/// Linux ref: `fs/proc/fd.c:proc_fdinfo_instantiate`.
#[derive(Debug)]
pub struct ProcFdInfoDir {
    pub(super) pid: u64,
    pub(super) task: u64,
    pub(super) ino: u64,
}

/// Single fdinfo file. Renders Linux's baseline `pos`, `flags`, `mnt_id`,
/// and `ino` fields.
///
/// Linux ref: `fs/proc/fd.c:seq_show_fdinfo`.
#[derive(Debug)]
struct ProcFdInfoFile {
    task: u64,
    fd: u32,
    ino: u64,
}

impl FileOps for ProcFdInfoFile {
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.task;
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn dir_mode(&self) -> u16 {
        dir_perms("fdinfo")
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let fd: u32 = name.parse().ok()?;
        hook_fd_path(self.task, fd)?; // validate fd exists
        Some(TcbArc::new(ProcFdInfoFile {
            task: self.task,
            fd,
            ino: proc_pid_ino(self.ino, name),
        }))
    }
    /// `proc_fdinfo_permission`: nothing here without read access to the task,
    /// whatever the mode says.
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        may_access(self.task)?;
        self.lookup(name).ok_or(FsError::NotFound)
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // Exact open fd set from the snapshot hook (mirrors ProcFdDir::iter).
        let fds = hook_fd_list(self.task).unwrap_or_default();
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
        let entries =
            may_access(self.task).map(|()| readdir_fds(self.task, FileType::File, pos, max));
        Box::pin(async move { entries })
    }
}

// ── /proc/<pid>/task/<tid> directory ────────────────────────────────

/// `/proc/<pid>/task/` directory.
///
/// Linux ref: `fs/proc/base.c:proc_task_readdir`.
#[derive(Debug)]
pub struct ProcTaskDir {
    pub pid: u64,
}

/// `/proc/<pid>/task/<tid>/` (`tid_base_stuff`).
#[derive(Debug)]
struct ProcTaskTidDir {
    pid: u64,
    /// The thread this directory names, as the READER names it. Carried
    /// separately from `pid` because a thread's name, not the group's, is what
    /// belongs under it.
    tid: u64,
    /// The same thread by its outer number.
    task: u64,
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.pid, self.ino)
    }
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
            super::comm_written(super::hook_set_thread_comm(tid, name), buf.len())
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.pid, self.ino)
    }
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
                info.faults = thread.faults;
                info.state = thread.state;
                info.processor = thread.processor;
                info.priority = thread.priority;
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
    task: u64,
    ino: u64,
    wchan: bool,
}

impl FileOps for ProcTaskTidSyscall {
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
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
                let shown = ops()?.may_access(self.task);
                format_wchan(thread.wchan.filter(|_| shown))
            } else {
                may_trace(self.task)?;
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
            mode: if self.wchan {
                PidExtField::Wchan.mode()
            } else {
                PidExtField::Syscall.mode()
            },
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
    task: u64,
    ino: u64,
    /// See [`PidExtFile::opened_by_admin`].
    opened_by_admin: Option<bool>,
}

impl FileOps for ProcTaskTidStack {
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(Some(TcbArc::new(Self {
            opened_by_admin: Some(ops()?.sys_admin()),
            ..*self
        })))
    }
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
            if !self
                .opened_by_admin
                .map_or_else(|| ops().map(|ops| ops.sys_admin()), Ok)?
            {
                return Err(FsError::PermissionDenied);
            }
            may_trace(self.task)?;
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
            may_trace(self.task)?;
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.task, self.ino)
    }
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn dir_mode(&self) -> u16 {
        0o555
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        super::proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }
    fn try_lookup(&self, name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        let Self { pid, tid, task, .. } = *self;
        let ino = proc_pid_ino(self.ino, name);
        Ok(match name {
            "comm" => TcbArc::new(ProcTaskTidComm { pid, tid, ino }),
            "stat" => TcbArc::new(ProcTaskTidStat { pid, tid, ino }),
            "stack" => TcbArc::new(ProcTaskTidStack {
                pid,
                tid,
                task,
                ino,
                opened_by_admin: None,
            }),
            "syscall" | "wchan" => TcbArc::new(ProcTaskTidSyscall {
                pid,
                tid,
                task,
                ino,
                wchan: name == "wchan",
            }),
            _ if DIRS.contains(&name) => {
                TcbArc::new(ProcDirMarker::for_task(ino, pid).mode(dir_perms(name)))
            }
            _ => match PidExtFile::lookup(pid, task, name, ino, true) {
                Some(file) => TcbArc::new(file),
                None => return super::shared_file(pid, task, Some(tid), name, ino),
            },
        })
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        self.try_lookup_dir(name).ok()
    }
    fn try_lookup_dir(&self, name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        super::shared_dir(self.pid, self.task, name, proc_pid_ino(self.ino, name))
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(list_dir(true))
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
    fn shows_processes(&self) -> bool {
        true
    }
    fn inode_key(&self) -> crate::InodeKey {
        super::process_inode_key(self.pid, self.ino())
    }
    fn dir_owners(&self) -> (u32, u32) {
        super::task_file_owners(self.pid)
    }
    fn dir_mode(&self) -> u16 {
        dir_perms("task")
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
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        let tid: u64 = name.parse().ok()?;
        if self.tids().contains(&tid) {
            Some(TcbArc::new(ProcDirMarker::for_task(
                self.tid_dir_ino(tid),
                self.pid,
            )))
        } else {
            None
        }
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let tid: u64 = name.parse().ok()?;
        if self.tids().contains(&tid) {
            Some(TcbArc::new(ProcTaskTidDir {
                pid: self.pid,
                tid,
                task: super::pid_resolve(tid)?,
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
    let out = render_sched(1, 1);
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
        migrations: 5,
        slice_ns: 2_800_000,
        priority: super::ProcPriority {
            prio: 110,
            nice: -10,
            ..Default::default()
        },
        nodes: 2,
        load: super::ProcLoad {
            load_sum: 30016,
            runnable_sum: 29_611_016,
            util_sum: 21_441_156,
            divider: 47406,
            last_update_ns: 8_000_000,
            util_est: 959,
        },
        clamps: super::ProcClamps {
            min: 300,
            max: 900,
            effective_min: 200,
            effective_max: 800,
        },
        numa: super::ProcNuma {
            scan_seq: Some(6),
            pages_migrated: 4,
            preferred_node: Some(1),
            total_faults: 12,
            group: 77,
            faults: alloc::vec![[1, 2], [4, 5]],
            group_faults: alloc::vec![[6, 7], [8, 9]],
        },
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
    let sched = render_sched(1, 1);
    let wchan = render_wchan(1);
    let syscall = render_syscall(1);
    super::__test_sched_snapshot_hook_restore(prev);

    if schedstat != "1234567890 5000 42\n" {
        return TestResult::Fail(
            "schedstat should report run_time_ns, run_delay_ns and timeslices",
        );
    }
    // `__PS` and `PN`: a name in 45 columns, a number in 21.
    for (name, value) in [
        ("nr_switches", "10"),
        ("nr_voluntary_switches", "7"),
        ("nr_involuntary_switches", "3"),
        ("se.nr_migrations", "5"),
        ("se.sum_exec_runtime", "1234.567890"),
        ("se.load.weight", "9777152"),
        ("policy", "0"),
        ("prio", "110"),
        ("se.slice", "2800000"),
        ("se.avg.load_sum", "30016"),
        ("se.avg.runnable_sum", "29611016"),
        ("se.avg.util_sum", "21441156"),
        ("se.avg.load_avg", "6045"),
        ("se.avg.runnable_avg", "624"),
        ("se.avg.util_avg", "452"),
        ("se.avg.last_update_time", "8000000"),
        ("se.avg.util_est", "959"),
        ("uclamp.min", "300"),
        ("uclamp.max", "900"),
        ("effective uclamp.min", "200"),
        ("effective uclamp.max", "800"),
        ("mm->numa_scan_seq", "6"),
        ("numa_pages_migrated", "4"),
        ("numa_preferred_nid", "1"),
        ("total_numa_faults", "12"),
    ] {
        let line = alloc::format!("{name:<45}:{value:>21}");
        if !sched.lines().any(|have| have == line) {
            return TestResult::Fail("sched lacks one of the task's counters");
        }
    }
    if !sched.ends_with(
        "\ncurrent_node=0, numa_group_id=77\n\
         numa_faults node=0 task_private=2 task_shared=1 group_private=7 group_shared=6\n\
         numa_faults node=1 task_private=5 task_shared=4 group_private=9 group_shared=8\n",
    ) {
        return TestResult::Fail("sched should end with the NUMA state");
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
        faults: super::ProcFaults::default(),
        state: 'S',
        tgid: Some(1),
        syscall,
        wchan: parked.then(|| alloc::string::String::from("futex")),
        processor: 0,
        priority: super::ProcPriority::default(),
    })
}

/// `tid_base_stuff` lists `syscall` and `wchan` per thread: a multithreaded
/// process parks each thread in its own syscall, and the process-level files
/// only describe the leader. These used to be ENOENT under `task/<tid>/`.
fn smoke_task_tid_syscall_and_wchan_describe_the_thread() -> TestResult {
    use super::poll_once;
    let _allow = super::task_ops::AllowAll::install();
    let prev = super::__test_thread_stat_hook_swap(Some(test_thread_stat));
    let read = |tid: u64, name: &str| -> Option<alloc::string::String> {
        let dir = ProcTaskTidDir {
            pid: 1,
            tid,
            task: tid,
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
        task: 7,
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
    let _allow = super::task_ops::AllowAll::install();
    let dir = ProcTaskTidDir {
        pid: 1,
        tid: 8,
        task: 8,
        ino: 99,
    };
    let names: Vec<_> = dir.iter().map(|entry| entry.name.to_string()).collect();
    for name in names.iter().filter(|name| !DIRS.contains(&name.as_str())) {
        let Some(file) = dir.lookup(name) else {
            return TestResult::Fail("task/<tid>/ lists a name that it does not have");
        };
        if file.ino() != proc_pid_ino(99, name) {
            return TestResult::Fail("a file in task/<tid>/ has the inode of another one");
        }
    }
    for name in [
        "status",
        "mountinfo",
        "mounts",
        "cgroup",
        "sched",
        "children",
        "pagemap",
        "smaps_rollup",
        "fd",
        "net",
        "ns",
        "attr",
    ] {
        if !names.iter().any(|have| have == name) {
            return TestResult::Fail("task/<tid>/ lacks one of Linux's tid_base_stuff");
        }
        if DIRS.contains(&name) && dir.lookup_dir(name).is_none() {
            return TestResult::Fail("task/<tid>/ lists a directory that it does not have");
        }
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
    let _allow = super::task_ops::AllowAll::install();
    let prev_stat = super::__test_thread_stat_hook_swap(Some(test_thread_stat));
    let prev_sched =
        super::__test_thread_sched_snapshot_hook_swap(Some(test_thread_sched_snapshot));
    let read = |pid: u64, tid: u64, offset: u64| -> Option<String> {
        let dir = ProcTaskTidDir {
            pid,
            tid,
            task: tid,
            ino: 99,
        };
        let node = dir.lookup("stack")?;
        let mut buf = [0u8; 256];
        match poll_once(node.read(offset, &mut buf)) {
            Some(Ok(n)) => Some(String::from_utf8_lossy(&buf[..n]).into_owned()),
            _ => None,
        }
    };
    let dir = ProcTaskTidDir {
        pid: 1,
        tid: 7,
        task: 7,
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
    let _hook = super::MountinfoHookGuard::none();
    let out = render_mountinfo(1).unwrap_or_default();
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
    let out = render_mountinfo(0x4d49).unwrap_or_default();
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
    let out = render_mountinfo(0x4d51).unwrap_or_default();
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
    if render_mounts(0x4d52).unwrap_or_default() != "tmpfs /private-ns-only tmpfs rw 0 0\n" {
        return TestResult::Fail("/proc/<pid>/mounts ignored the task's mount namespace");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_pid_mounts_renders_the_tasks_namespace
);

/// A task without a mount namespace has no `mountinfo`, `mounts` and
/// `mountstats` (`mounts_open_common`: -EINVAL), and one whose root reaches no
/// mount has empty ones. The global table's rows are neither's.
fn mounts_hook_no_rows(pid: u64) -> Option<String> {
    (pid == 0x4d53).then(String::new)
}

fn smoke_pid_mounts_never_falls_back_to_the_global_table() -> TestResult {
    let _hook = super::MountinfoHookGuard::install(mounts_hook_no_rows);
    for render in [render_mountinfo, render_mounts, render_mountstats] {
        if render(0x4d53) != Ok(String::new()) {
            return TestResult::Fail("a task that sees no mount was shown some");
        }
        if render(0x4d54) != Err(FsError::InvalidData) {
            return TestResult::Fail("a task without a mount namespace was shown mounts");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_pid_mounts_never_falls_back_to_the_global_table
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
    let _allow = super::task_ops::AllowAll::install();
    let dir = ProcFdDir {
        pid: 1,
        task: 1,
        ino: 0,
    };
    // The tests of the syscalls install one.
    let prev = super::__test_fd_path_hook_snapshot();
    super::__test_fd_path_hook_restore(0);
    let found = dir.lookup("0");
    super::__test_fd_path_hook_restore(prev);
    match found {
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
    let _allow = super::task_ops::AllowAll::install();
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
    let _allow = super::task_ops::AllowAll::install();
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
    let _allow = super::task_ops::AllowAll::install();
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
    let _allow = super::task_ops::AllowAll::install();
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
    let _allow = super::task_ops::AllowAll::install();
    use super::poll_once;
    let f = PidExtFile::new(1, PidExtField::CoredumpFilter);
    let mut buf = [0u8; 64];
    match poll_once(f.read(0, &mut buf)) {
        Some(Ok(n)) if n > 0 => {
            let s = core::str::from_utf8(&buf[..n]).unwrap_or("");
            if s == "00000033\n" {
                TestResult::Pass
            } else {
                TestResult::Fail("coredump_filter default should be '00000033'")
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
    let _allow = super::task_ops::AllowAll::install();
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

/// Smoke: coredump_filter takes a number in the base its prefix names
/// (`kstrtouint_from_user(.., 0, ..)`), so bare hex digits are refused.
fn smoke_coredump_filter_write_validation() -> TestResult {
    let _allow = super::task_ops::AllowAll::install();
    use super::poll_once;
    _install_stub_proc_write_hooks();
    let f = PidExtFile::new(1, PidExtField::CoredumpFilter);
    let ok = poll_once(f.write(0, b"0xff\n"));
    let bad = poll_once(f.write(0, b"ff\n"));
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
    let _allow = super::task_ops::AllowAll::install();
    use super::poll_once;
    let f = ProcFdInfoFile {
        task: 1,
        fd: 0,
        ino: 0,
    };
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
    let _allow = super::task_ops::AllowAll::install();
    use super::poll_once;
    fn stub(_pid: u64, fd: u32) -> Option<u64> {
        (fd == 7).then_some(42)
    }
    super::set_fd_pidfd_pid_hook(stub);
    let read_fdinfo = |fd: u32| -> Option<alloc::string::String> {
        let f = ProcFdInfoFile {
            task: 1,
            fd,
            ino: 0,
        };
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
    let _allow = super::task_ops::AllowAll::install();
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

/// Smoke: with no hook installed cwd reads empty (hook_cwd_path returns None →
/// unwrap_or_default → ""), and exe leads nowhere, like that of a kernel thread.
fn smoke_magic_links_empty_without_hook() -> TestResult {
    let _allow = super::task_ops::AllowAll::install();
    use super::poll_once;
    let _hooks = super::__TestTaskHooks::save();
    super::EXE_PATH_HOOK.store(0, Ordering::Release);
    super::CWD_PATH_HOOK.store(0, Ordering::Release);
    let mut buf = [0u8; 64];
    let cwd = poll_once(PidExtFile::new(1, PidExtField::Cwd).read(0, &mut buf));
    if cwd != Some(Ok(0)) {
        return TestResult::Fail("cwd without a hook should read empty");
    }
    let exe = poll_once(PidExtFile::new(1, PidExtField::Exe).read(0, &mut buf));
    if exe != Some(Err(FsError::NotFound)) {
        return TestResult::Fail("exe without a program should be ENOENT");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_magic_links_empty_without_hook
);

/// Smoke: root read() returns "/" when no hook installed (default fallback).
fn smoke_root_link_defaults_to_slash() -> TestResult {
    let _allow = super::task_ops::AllowAll::install();
    let _hooks = super::__TestTaskHooks::save();
    super::ROOT_PATH_HOOK.store(0, Ordering::Release);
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

/// `proc_loginuid_write`: a decimal number at offset 0, also after the
/// `ftruncate(fd, 0)` that systemd's and PAM's audit setters do first. What the
/// number does is the process layer's test.
fn smoke_loginuid_takes_a_number_at_the_start() -> TestResult {
    use super::poll_once;
    let _allow = super::task_ops::AllowAll::install();
    let f = PidExtFile::new(1, PidExtField::Loginuid);
    if f.stat().mode != Mode::FILE_RW {
        return TestResult::Fail("loginuid must be RW");
    }
    let mut buf = [0u8; 16];
    // `proc_loginuid_read`: "%u" without a newline.
    if poll_once(f.read(0, &mut buf)) != Some(Ok(10)) || &buf[..10] != b"4294967295" {
        return TestResult::Fail("a loginuid that was never set is not the u32 sentinel");
    }
    if poll_once(f.truncate(0)) != Some(Ok(())) {
        return TestResult::Fail("loginuid ftruncate must succeed as a no-op");
    }
    if poll_once(f.write(0, b"1000\n")) != Some(Ok(5)) {
        return TestResult::Fail("loginuid write must succeed");
    }
    if poll_once(f.write(1, b"1000")) != Some(Err(FsError::InvalidData))
        || poll_once(f.write(0, b"root")) != Some(Err(FsError::InvalidData))
    {
        return TestResult::Fail("loginuid took a partial write or a name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/pid_ext",
    smoke_loginuid_takes_a_number_at_the_start
);

/// Smoke: /proc/<pid>/mounts renders at least one fstab-style row with
/// the trailing "0 0" dump/pass columns.
fn smoke_mounts_has_fstab_row() -> TestResult {
    let _hook = super::MountinfoHookGuard::install(mounts_hook_private_namespace);
    let out = render_mounts(0x4d52).unwrap_or_default();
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
    let _allow = super::task_ops::AllowAll::install();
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
    let _allow = super::task_ops::AllowAll::install();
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
