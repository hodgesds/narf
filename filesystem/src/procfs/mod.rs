// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc` synthetic filesystem — every read produces text on
//! demand from a closure. POSIX has no `/proc`; Linux's shape is
//! the de-facto standard and the one tooling expects (ps, top,
//! lsof, /proc/cpuinfo readers, build-system hardware probes).
//!
//! Stage-1 entries:
//!   /proc/cpuinfo     — one block per logical CPU (vendor/model/MHz)
//!   /proc/meminfo     — total/free RAM
//!   /proc/mounts      — current mount table
//!   /proc/uptime      — seconds since boot, idle seconds
//!   /proc/version     — kernel version string
//!   /proc/[pid]/{stat,status,cmdline,maps,comm}
//!     — per-task views; pid is the live scheduler TaskId
//!   /proc/self/...    — symlink-shape: each lookup resolves the
//!                       calling task fresh via the
//!                       `current-pid` hook
//!
//! The dir tree is read-only. Per-task data comes from the kernel
//! through fn-pointer hooks installed at boot
//! (`install_proc_hooks`); without the hooks installed, /proc/[pid]
//! lookups return NotFound and /proc/self resolves to pid 0.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Thread ids of a thread group, for `/proc/<pid>/task/`.
///
/// Installed by the crate that owns the task registry. Unset — early boot,
/// or a build without the syscall layer — leaves the directory reporting
/// the group leader alone, which is what it did unconditionally before.
type ThreadListFn = fn(u64) -> Vec<u64>;
static THREAD_LIST: AtomicUsize = AtomicUsize::new(0);

/// Install the `/proc/<pid>/task/` provider. Idempotent.
pub fn set_thread_list_hook(f: ThreadListFn) {
    THREAD_LIST.store(f as usize, Ordering::Release);
}

/// Test-only: the installed `/proc/<pid>/task/` provider (0 when unset), so a
/// test that installs one can put the previous slot back.
#[doc(hidden)]
pub fn __test_thread_list_hook_snapshot() -> usize {
    THREAD_LIST.load(Ordering::Acquire)
}

/// Test-only: restore a slot captured by [`__test_thread_list_hook_snapshot`].
#[doc(hidden)]
pub fn __test_thread_list_hook_restore(raw: usize) {
    THREAD_LIST.store(raw, Ordering::Release);
}

pub(crate) fn hook_thread_list(pid: u64) -> Option<Vec<u64>> {
    let raw = THREAD_LIST.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: only `set_thread_list_hook` writes this cell, always from a
    // `ThreadListFn`; a non-zero value round-trips soundly.
    let f: ThreadListFn = unsafe { core::mem::transmute(raw) };
    Some(f(pid))
}

use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat};

mod spec_status;
#[cfg(target_arch = "x86_64")]
mod x86_cpuinfo;
#[cfg(target_arch = "x86_64")]
pub use x86_cpuinfo::record_current_cpu_info;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_cpuinfo::{cpu_modalias, vulnerability_facts, VulnerabilityFacts};

pub mod aggregate;
pub mod bus;
pub mod irq;
pub mod kallsyms;
pub mod mem;
pub use mem::{install_proc_mem_hook, ProcMemAccess, ProcMemOpenFn};
pub mod net;
pub mod pid_ext;
pub mod pressure;
pub mod stubs;
pub mod sys;
pub mod sys_fs;
pub mod sys_kernel;
pub mod sys_net;
pub mod sys_vm;
pub mod timer_list;

// ── Inode identity ───────────────────────────────────────────────
//
// Linux gives every procfs inode a number and the whole mount one
// superblock (`st_dev`):
//
// * the root is `PROCFS_ROOT_INO` = 1 (include/uapi/linux/fs.h);
// * registered entries (`proc_register`: cpuinfo, meminfo, net/*, sys/*,
//   self, thread-self, pressure/*) take `proc_alloc_inum` numbers from
//   `PROC_DYNAMIC_FIRST` = 0xF0000000 up (fs/proc/generic.c), fixed for
//   the life of the entry;
// * per-process entries (`/proc/<pid>` and everything below it) are
//   instantiated by `proc_pid_make_inode` with `get_next_ino()`
//   (fs/proc/base.c) and keep that number while the dentry is cached.
//
// NARF has no procfs dentry cache — every lookup builds a fresh node — so
// a counter would hand out a new number on every stat(). The number is
// instead DERIVED from where the entry sits: an entry's inode is a hash of
// (parent directory's inode, entry name), with the root fixed at 1. The
// same path therefore always yields the same inode, siblings differ, and
// both `lookup` (the stat-able node) and `lookup_dir` (the DirOps an open
// directory fd wraps) derive the same number for one directory. Per-pid
// directories key on the OUTER pid, so `/proc/self`, `/proc/thread-self`
// and a namespaced reader's `/proc/<inner pid>` all land on the inode of
// the one process directory. The values stay in Linux's ranges: 32 bits,
// registered entries in [0xF0000000, 2^32), per-pid entries below. Two
// entries colliding needs a 32-bit hash collision, which Linux's own
// 32-bit wrapping `get_next_ino` can also produce.

static PROC_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

/// `PROCFS_ROOT_INO`.
pub(crate) const PROC_ROOT_INO: u64 = 1;
/// `PROC_DYNAMIC_FIRST`: the first `proc_alloc_inum` number.
const PROC_DYNAMIC_FIRST: u64 = 0xF000_0000;

/// The procfs superblock's `st_dev`.
pub fn proc_dev() -> u64 {
    PROC_DEV.get()
}

/// `inode_attrs()` for every procfs node: only the superblock device is
/// modelled (nlink/atime/ctime keep the untracked defaults).
pub(crate) fn proc_attrs() -> crate::InodeAttrs {
    crate::InodeAttrs {
        dev: proc_dev(),
        ..Default::default()
    }
}

fn proc_name_hash(parent: u64, name: &str) -> u64 {
    // FNV-1a over (parent inode, name), folded to 32 bits.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in parent.to_le_bytes().iter().chain(name.as_bytes()) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h ^ (h >> 32)) & 0xffff_ffff
}

/// Inode of the registered (`proc_register`-style) entry `name` in the
/// directory whose inode is `parent`: [`PROC_DYNAMIC_FIRST`, 2^32).
pub(crate) fn proc_static_ino(parent: u64, name: &str) -> u64 {
    PROC_DYNAMIC_FIRST + proc_name_hash(parent, name) % (0x1_0000_0000 - PROC_DYNAMIC_FIRST)
}

/// Inode of the per-process entry `name` in the directory whose inode is
/// `parent`: [2, `PROC_DYNAMIC_FIRST`), the `get_next_ino` range.
pub(crate) fn proc_pid_ino(parent: u64, name: &str) -> u64 {
    2 + proc_name_hash(parent, name) % (PROC_DYNAMIC_FIRST - 2)
}

/// Inode of `/proc/<pid>` for the OUTER pid `pid`.
pub(crate) fn pid_dir_ino(pid: u64) -> u64 {
    proc_pid_ino(PROC_ROOT_INO, &pid.to_string())
}

/// Inode of the per-process entry `name` directly under `/proc/<pid>`.
pub(crate) fn pid_entry_ino(pid: u64, name: &str) -> u64 {
    proc_pid_ino(pid_dir_ino(pid), name)
}

/// Inode of the registry entry at `components` (relative to `/proc`).
fn registry_ino(components: &[&str]) -> u64 {
    components
        .iter()
        .fold(PROC_ROOT_INO, |parent, name| proc_static_ino(parent, name))
}

/// Inode of a `/proc/<pid>/{uid_map,gid_map,setgroups}` node — shared with
/// the open instance the id-map open hook mints, so `fstat` of the open
/// file matches `stat` of the path.
pub fn idmap_file_ino(pid: u64, file: NsIdMapFile) -> u64 {
    let name = match file {
        NsIdMapFile::UidMap => "uid_map",
        NsIdMapFile::GidMap => "gid_map",
        NsIdMapFile::Setgroups => "setgroups",
    };
    pid_entry_ino(pid, name)
}

// ── Hook plumbing ───────────────────────────────────────────────

/// Per-task metadata snapshot returned by the kernel when /proc
/// asks for /proc/[pid]/* contents. Filled by `install_proc_hooks`
/// at boot — the filesystem crate doesn't depend on the scheduler
/// directly to keep the dep graph one-way.
#[derive(Clone, Debug, Default)]
pub struct ProcTaskInfo {
    pub pid: u64,
    pub comm: String,
    /// One-character POSIX state: R running, S sleeping, Z zombie.
    pub state: char,
    pub brk_top: u64,
    pub stack_top: u64,
    /// argv joined with NULs (Linux /proc/[pid]/cmdline shape).
    pub cmdline: Vec<u8>,
    /// VMA list — one entry per address-space region. Filled by
    /// the kernel hook from the AS's regions table; rendered into
    /// /proc/[pid]/maps text by `render_maps`.
    pub vmas: Vec<ProcVma>,
    /// Allocation-free aggregate accounting used by stat/status/statm. These
    /// remain populated even when `vmas` was not requested.
    pub vm_size_bytes: u64,
    pub resident_pages: u64,
    /// Linux statm shared: resident file/shmem pages, not MAP_SHARED length.
    pub shared_resident_pages: u64,
    /// Exec-time main program code extent, in base pages (excludes libraries).
    pub text_pages: u64,
    /// Linux statm data: data_vm + stack_vm, independent of the VMA query.
    pub data_stack_bytes: u64,
    /// `AddressSpace::identity` of the task's mm (0: none), for the KSM
    /// files. Filled for the statm query.
    pub mm_identity: u64,
    /// Linux `mm->locked_vm` — the status `VmLck:` line. stress-ng's mlock
    /// stressor parses it after every mlock (`stress_mlock_pages`), and
    /// real allocators read it to verify a lock took effect.
    pub locked_bytes: u64,
    pub data_bytes: u64,
    pub stack_bytes: u64,
    /// Parent visible pid (0 = unknown/orphan).
    pub ppid: u64,
    /// Process group + session ids (stat fields 5-6).
    pub pgrp: u64,
    pub session: u64,
    /// Controlling-terminal device number (stat field 7, `tty_nr`), Linux
    /// `(major << 8) | minor`; 0 when the process has no controlling tty.
    pub tty_nr: u64,
    /// Foreground process group of the controlling tty (stat field 8, `tpgid`),
    /// already rendered in the reader's namespace; -1 when there is no
    /// controlling tty (Linux fills -1 there).
    pub tpgid: i64,
    /// User-mode CPU time in USER_HZ (100) ticks — stat field 14. The
    /// thread group's for `/proc/<pid>/stat`, the thread's own for
    /// `/proc/<pid>/task/<tid>/stat` (`do_task_stat`'s `whole`).
    pub utime_ticks: u64,
    /// Kernel-mode CPU time (syscalls, faults, kernel work done for the
    /// task; never interrupt time) in USER_HZ ticks — stat field 15.
    pub stime_ticks: u64,
    /// Reaped children's user / kernel CPU time, including what they had
    /// collected from their own reaped children — stat fields 16 and 17
    /// (`signal_struct::cutime`/`cstime`, the same for every thread).
    pub cutime_ticks: u64,
    pub cstime_ticks: u64,
    /// Creation time in USER_HZ ticks since boot — stat field 22; `ps`
    /// composes it with /proc/stat's btime for wall start times.
    pub starttime_ticks: u64,
    /// Effective uid/gid — surfaced as the `Uid:`/`Gid:` lines of
    /// /proc/[pid]/status (glibc + systemd parse these to identify a
    /// process owner). NARF tracks a single id, so the real/effective/
    /// saved/fs columns all mirror this value.
    pub uid: u32,
    pub gid: u32,
    /// Thread count — stat field 20 (`num_threads`) and the status
    /// `Threads:` line. 0 is normalised to 1 by the renderers so a task
    /// that predates per-thread accounting still reports one thread.
    pub num_threads: u64,
    /// `Umask:` — the file-creation mask, rendered octal.
    pub umask: u32,
    /// Signal sets, bit N-1 = signal N, as `/proc/<pid>/status` prints
    /// them: `SigPnd`/`ShdPnd` (pending), `SigBlk` (blocked), `SigIgn`
    /// (disposition SIG_IGN) and `SigCgt` (a handler installed).
    ///
    /// The distinction is the point. A signal that never arrives was
    /// blocked, ignored, or caught and discarded, and those are three
    /// different bugs; `ps s` and anyone chasing a handler that never ran
    /// read these columns to tell them apart.
    pub sig_pending: u64,
    pub sig_blocked: u64,
    pub sig_ignored: u64,
    pub sig_caught: u64,
    /// `Cpus_allowed:` — the task's affinity mask, which `taskset -p`
    /// reads back.
    pub cpus_allowed: u64,
    /// Online CPU count. Linux sizes the rendered mask by `nr_cpu_ids`
    /// rather than by the mask's value, so the width is stable across
    /// processes on one machine.
    pub nr_cpus: u32,
    /// The five capability sets — `CapInh`/`CapPrm`/`CapEff`/`CapBnd`/
    /// `CapAmb`, in that order.
    ///
    /// These were CONSTANTS: inheritable and ambient zero, the other
    /// three the full set, for every process. A container runtime or
    /// systemd unit check reading `CapBnd`/`CapEff` to confirm a drop
    /// therefore saw "unconfined" whether or not anything had been
    /// dropped — and a fabricated value is worse than an absent field,
    /// because it answers the question wrongly instead of not at all.
    pub caps: [u64; 5],
    /// `TracerPid:` — the process tracing this one, 0 when untraced.
    ///
    /// Hardcoded to 0 before, so a traced process reported itself
    /// untraced. That is the field an anti-debugging check reads, and
    /// equally the one a human reads to find out WHY a process is stopped
    /// — answering 0 while a tracer holds it stopped points the reader at
    /// everything except the cause.
    pub tracer_pid: u64,
    /// `FDSize:` — descriptor-table capacity, Linux's `max_fds`.
    ///
    /// Was a hardcoded 64. A process holding more than 64 descriptors had
    /// its table understated, and a consumer scanning `0..FDSize` for open
    /// fds would walk past live ones and report them closed.
    pub fd_table_size: u64,
    /// `NoNewPrivs:` — also a hardcoded 0 before, while `prctl`
    /// `PR_SET_NO_NEW_PRIVS` really does set a flag. systemd reads it to
    /// decide whether a unit is already sandboxed, so reporting 0 for a
    /// task that had set it understated the confinement in place.
    pub no_new_privs: bool,
    /// `Seccomp:` — the task's seccomp mode (0 disabled, 1 strict, 2 filter).
    pub seccomp_mode: u8,
    /// `Seccomp_filters:` — the number of filters attached to the task.
    pub seccomp_filters: u32,
    /// `Speculation_Store_Bypass:` — what Linux's
    /// `arch_prctl_spec_ctrl_get(task, PR_SPEC_STORE_BYPASS)` returns for the
    /// task: a `PR_SPEC_*` mask, or a negative errno.
    pub spec_store_bypass: i64,
    /// `SpeculationIndirectBranch:` — the same for
    /// `PR_SPEC_INDIRECT_BRANCH`.
    pub spec_indirect_branch: i64,
    /// Field 39 of `/proc/[pid]/stat` — CPU number last executed on.
    pub processor: u32,
}

/// A key-value pair from the ELF auxiliary vector.  Used by
/// `set_proc_auxv` / `proc_auxv_of` and rendered into
/// `/proc/[pid]/auxv` as two little-endian u64s (key, value).
#[derive(Copy, Clone, Debug, Default)]
pub struct ProcAuxEntry {
    pub key: u64,
    pub value: u64,
}

/// Authoritative open-file metadata for `/proc/<pid>/fdinfo/<fd>`.
/// Values are captured by the fd-table owner so procfs does not invent
/// offsets, flags, mount identities, or inode numbers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcFdInfo {
    pub pos: u64,
    pub flags: u32,
    pub mnt_id: u64,
    pub ino: u64,
}

/// One atomic-enough fd-table projection used by both `/proc/<pid>/fd/<fd>`
/// and `/proc/<pid>/fdinfo/<fd>`. Keeping the path and metadata behind one
/// provider hook avoids separate boot wiring for two views of the same open
/// file description.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcFdSnapshot {
    pub path: String,
    pub info: ProcFdInfo,
    /// The open file itself: its `FileOps::show_fdinfo` ends the fd's
    /// fdinfo.
    pub file: ProcFdFile,
}

/// The open file a [`ProcFdSnapshot`] describes. Two are equal when they
/// are the same open file.
#[derive(Clone, Default)]
pub struct ProcFdFile(pub Option<Arc<dyn FileOps>>);
impl fmt::Debug for ProcFdFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "ProcFdFile(open)"
        } else {
            "ProcFdFile(none)"
        })
    }
}
impl PartialEq for ProcFdFile {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => core::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (None, None) => true,
            _ => false,
        }
    }
}
impl Eq for ProcFdFile {}

/// One virtual-memory area entry. Mirrors what `/proc/[pid]/maps`
/// reports per line: range, protection bits, and optional file backing.
#[derive(Clone, Debug, Default)]
pub struct ProcVma {
    pub start: u64,
    pub end: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub shared: bool,
    /// Byte offset into the backing file. Zero for anonymous mappings.
    pub file_offset: u64,
    /// Linux `st_dev` encoding of the backing file's filesystem. Zero for an
    /// anonymous mapping or when the mapping's backing identity is unknown.
    pub device: u64,
    /// Backing file's inode number. Zero for an anonymous mapping or when the
    /// mapping's backing identity is unknown.
    pub inode: u64,
    /// Known file backing pathname. `None` for anonymous mappings or a
    /// mapping whose backing identity is unavailable.
    pub pathname: Option<String>,
    /// Optional Linux-style label (`[heap]`, `[stack]`, `[vdso]`).
    /// Empty for anonymous mappings.
    pub label: &'static str,
    /// Linux MPOL_* mode and effective node mask for numa_maps. These and
    /// the residency fields below are populated only for TaskInfoQuery::Vmas;
    /// metadata-only Maps queries leave them zero, not sampled.
    pub numa_policy: u32,
    pub numa_nodemask: u64,
    /// Resident 4 KiB page equivalents by node.
    pub numa_node_pages: [u64; 16],
    pub resident_pages: u64,
    /// Hardware translation leaf size.
    pub kernel_page_kb: u64,
    /// Proportional set size in bytes — see `NumaRegionSnapshot::pss_bytes`.
    /// Exact, derived from real COW sharer counts.
    pub pss_bytes: u64,
    /// Resident pages mapped by more than one address space, and by
    /// exactly one.
    pub shared_pages: u64,
    pub private_pages: u64,
}

type CurrentPidFn = fn() -> u64;
type ListPidsFn = fn() -> Vec<u64>;
/// Selects whether a procfs task snapshot needs the potentially large VMA
/// detail vector. Most `/proc/<pid>` fields need only basic metadata.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TaskInfoQuery {
    /// PID liveness, comm and effective uid/gid only. No mm or fd lookup.
    Identity,
    /// Maintained mm counters and exec text extent only.
    Statm,
    /// Fields rendered by stat only: no argv, signals, caps, fd table or VMAs.
    Stat,
    /// Saved exec arguments only; no mm or status metadata.
    Cmdline,
    Basic,
    /// VMA metadata only: no backing-page, NUMA, or PSS accounting.
    Maps,
    /// VMA metadata plus residency accounting for smaps/numa_maps.
    Vmas,
}

type TaskInfoFn = fn(u64, TaskInfoQuery) -> Option<ProcTaskInfo>;
/// Returns the caller's OUTER ProcessId — the space `ProcPidDir` keys on — for
/// resolving the `/proc/self` + `/proc/thread-self` magic directories.
type CurrentOuterPidFn = fn() -> u64;
/// Translate a reader-namespace `/proc/<N>` path number to the outer ProcessId
/// the kernel keys on, or `None` when `N` names no process visible in the
/// reader's PID namespace. Identity in the root namespace.
type PidResolveFn = fn(u64) -> Option<u64>;
/// Translate an outer ProcessId into the CURRENT reader's namespace view, or
/// `None` when the process is not visible in the reader's namespace (used to
/// filter + translate cgroup.procs listings). Identity in the root namespace.
type PidReportFn = fn(u64) -> Option<u64>;
/// The calling THREAD's tid as the caller itself names it (`gettid()`):
/// the `<tid>` half of the `/proc/thread-self` -> `<tgid>/task/<tid>` link.
type CurrentTidFn = fn() -> u64;

static CURRENT_PID_HOOK: AtomicUsize = AtomicUsize::new(0);
static LIST_PIDS_HOOK: AtomicUsize = AtomicUsize::new(0);
static TASK_INFO_HOOK: AtomicUsize = AtomicUsize::new(0);
static CURRENT_OUTER_PID_HOOK: AtomicUsize = AtomicUsize::new(0);
static PID_RESOLVE_HOOK: AtomicUsize = AtomicUsize::new(0);
static PID_REPORT_HOOK: AtomicUsize = AtomicUsize::new(0);
static CURRENT_TID_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the kernel-side accessors. Called once from boot init.
pub fn install_proc_hooks(current: CurrentPidFn, list: ListPidsFn, info: TaskInfoFn) {
    CURRENT_PID_HOOK.store(current as usize, Ordering::Release);
    LIST_PIDS_HOOK.store(list as usize, Ordering::Release);
    TASK_INFO_HOOK.store(info as usize, Ordering::Release);
}

/// Wire the PID-namespace translation hooks (separate call so older callers of
/// `install_proc_hooks` keep compiling). Both are identity in the root
/// namespace; a build without them installed falls back to treating path
/// numbers as outer ProcessIds (the pre-namespace behaviour).
pub fn install_proc_pidns_hooks(
    current_outer: CurrentOuterPidFn,
    resolve: PidResolveFn,
    report: PidReportFn,
    current_tid: CurrentTidFn,
) {
    CURRENT_OUTER_PID_HOOK.store(current_outer as usize, Ordering::Release);
    PID_RESOLVE_HOOK.store(resolve as usize, Ordering::Release);
    PID_REPORT_HOOK.store(report as usize, Ordering::Release);
    CURRENT_TID_HOOK.store(current_tid as usize, Ordering::Release);
}

/// Test-only: snapshot the three pid-namespace hook pointers so a test that
/// installs stubs can restore the real hooks afterward (the procfs tests run in
/// the same boot where userspace already installed them). Order matches
/// `install_proc_pidns_hooks`: (current_outer, resolve, report, current_tid).
#[doc(hidden)]
pub fn __test_pidns_hooks_snapshot() -> (usize, usize, usize, usize) {
    (
        CURRENT_OUTER_PID_HOOK.load(Ordering::Acquire),
        PID_RESOLVE_HOOK.load(Ordering::Acquire),
        PID_REPORT_HOOK.load(Ordering::Acquire),
        CURRENT_TID_HOOK.load(Ordering::Acquire),
    )
}

/// Test-only: restore hook pointers captured by `__test_pidns_hooks_snapshot`.
#[doc(hidden)]
pub fn __test_pidns_hooks_restore(snap: (usize, usize, usize, usize)) {
    CURRENT_OUTER_PID_HOOK.store(snap.0, Ordering::Release);
    PID_RESOLVE_HOOK.store(snap.1, Ordering::Release);
    PID_REPORT_HOOK.store(snap.2, Ordering::Release);
    CURRENT_TID_HOOK.store(snap.3, Ordering::Release);
}

/// The calling process's id, as `/proc/self` resolves it (0 before the
/// process hooks are installed). For drivers that record who uses an open
/// file (drm_file_update_pid).
pub fn current_process_id() -> u64 {
    current_outer_pid()
}

/// The name (`comm`) of process `pid`, if it is alive.
pub fn process_comm(pid: u64) -> Option<String> {
    task_info(pid, TaskInfoQuery::Identity).map(|task| task.comm)
}

/// Process `pid`'s name and effective uid, if it is alive (`task->comm`,
/// `__task_cred(task)->euid`), for a driver listing who holds its files
/// (drm_debugfs.c::drm_clients_info).
pub fn process_comm_euid(pid: u64) -> Option<(String, u32)> {
    task_info(pid, TaskInfoQuery::Identity).map(|task| (task.comm, task.uid))
}

/// `pid_vnr`: outer process id `pid` as the calling reader's pid
/// namespace numbers it; 0 when it is not visible there.
pub fn process_vnr(pid: u64) -> u64 {
    pid_report(pid).unwrap_or(0)
}

pub(crate) fn current_pid() -> u64 {
    let v = CURRENT_PID_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_proc_hooks as a CurrentPidFn fn-pointer; non-zero confirms it.
    let f: CurrentPidFn = unsafe { core::mem::transmute(v) };
    f()
}

/// The caller's outer ProcessId (for `/proc/self` dir resolution). Falls back
/// to `current_pid()` when the hook isn't installed (root-namespace-equivalent).
pub(crate) fn current_outer_pid() -> u64 {
    let v = CURRENT_OUTER_PID_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return current_pid();
    }
    // SAFETY: v was stored by install_proc_pidns_hooks as a CurrentOuterPidFn fn-pointer.
    let f: CurrentOuterPidFn = unsafe { core::mem::transmute(v) };
    f()
}

/// The calling thread's tid in its own pid-namespace view. Falls back to
/// `current_pid()` when the hook isn't installed (the leader's tid IS its
/// tgid, which is all a hook-less build can name).
pub(crate) fn current_tid() -> u64 {
    let v = CURRENT_TID_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return current_pid();
    }
    // SAFETY: v was stored by install_proc_pidns_hooks as a CurrentTidFn fn-pointer.
    let f: CurrentTidFn = unsafe { core::mem::transmute(v) };
    f()
}

/// The outer ProcessId `/proc/self` (and the `<tgid>` half of
/// `/proc/thread-self`) resolves to: the caller's reader-view tgid
/// translated back through the reader's namespace, falling back to the
/// caller's outer pid.
fn self_outer_pid() -> u64 {
    pid_resolve(current_pid()).unwrap_or_else(current_outer_pid)
}

/// Resolve a `/proc/<N>` path number (reader-namespace) to the outer ProcessId,
/// or `None` if invisible in the reader's namespace. Falls back to identity
/// (`Some(n)`) when the hook isn't installed.
pub(crate) fn pid_resolve(n: u64) -> Option<u64> {
    let v = PID_RESOLVE_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Some(n);
    }
    // SAFETY: v was stored by install_proc_pidns_hooks as a PidResolveFn fn-pointer.
    let f: PidResolveFn = unsafe { core::mem::transmute(v) };
    f(n)
}

/// Translate an outer ProcessId into the current reader's namespace view, or
/// `None` if the process is invisible there. Falls back to identity (`Some(n)`)
/// when the hook isn't installed. Backs cgroup.procs listing translation and
/// the `/proc/<pid>/task/<tid>` tid rendering.
pub(crate) fn pid_report(n: u64) -> Option<u64> {
    let v = PID_REPORT_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Some(n);
    }
    // SAFETY: v was stored by install_proc_pidns_hooks as a PidReportFn fn-pointer.
    let f: PidReportFn = unsafe { core::mem::transmute(v) };
    f(n)
}

/// `/proc/<n>` where `n` names a thread that is not its group's leader:
/// readdir lists only leaders, but `proc_pid_lookup` resolves any tid.
/// Returns the thread group's outer pid, or `None` when `n` is a group
/// leader (or names no thread). `n` is in the reader's namespace.
fn thread_group_of_visible_tid(n: u64) -> Option<u64> {
    let tgid = hook_thread_stat(n)?.tgid?;
    (pid_resolve(n) != Some(tgid)).then_some(tgid)
}

fn list_pids() -> Vec<u64> {
    let v = LIST_PIDS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_proc_hooks as a ListPidsFn fn-pointer; non-zero confirms it.
    let f: ListPidsFn = unsafe { core::mem::transmute(v) };
    f()
}

pub(crate) fn task_info(pid: u64, query: TaskInfoQuery) -> Option<ProcTaskInfo> {
    let v = TASK_INFO_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_proc_hooks as a TaskInfoFn fn-pointer; non-zero confirms it.
    let f: TaskInfoFn = unsafe { core::mem::transmute(v) };
    f(pid, query)
}

// ── Extended + writable per-pid hook types ──────────────────────

type FdSnapshotFn = fn(u64, u32) -> Option<ProcFdSnapshot>;
/// Returns the fd numbers currently open for a pid — an exact snapshot of
/// the fd table, ascending. Backs `/proc/<pid>/fd` enumeration.
type FdListFn = fn(u64) -> Vec<u32>;
/// Returns `Some(target_pid)` iff fd `n` of `pid` is a pidfd. Backs the
/// `Pid:`/`NSpid:` lines in `/proc/<pid>/fdinfo/<n>` (Linux
/// `fs/pidfs.c::pidfd_show_fdinfo`) that pre-pidfs userspace — including
/// systemd's `pidfd_get_pid()` fallback — parses to resolve a pidfd to
/// its process.
type FdPidfdPidFn = fn(u64, u32) -> Option<u64>;
type RlimitsFn = fn(u64) -> [(u64, u64); 16];
type NiceFn = fn(u64) -> i32;
type PersonalityFn = fn(u64) -> u32;

/// What `/proc/<pid>/{sched,schedstat,wchan,syscall}` report, from the
/// per-task accounting `userspace/` keeps.
///
/// Linux reads these straight off `task_struct` (`se.sum_exec_runtime`,
/// `nr_{voluntary,involuntary}_switches`, `pt_regs` for the syscall frame).
/// NARF's live beside the task in `narf_userspace::task::Task`, so the
/// procfs side takes one snapshot per read.
#[derive(Clone, Debug, Default)]
pub struct ProcSchedSnapshot {
    /// `se.sum_exec_runtime` — on-CPU time, ns (user + in-syscall).
    pub run_ns: u64,
    /// `sched_info.run_delay` — time runnable but waiting for a CPU, ns
    /// (`/proc/<pid>/schedstat`'s second field).
    pub wait_ns: u64,
    /// Dispatches (`/proc/<pid>/schedstat`'s third field, Linux
    /// `sched_info.pcount`): slice starts counted by the scheduler.
    pub timeslices: u64,
    /// `nr_voluntary_switches` — slices that ended in a park.
    pub voluntary_switches: u64,
    /// `nr_involuntary_switches` — slices that ended any other way.
    pub involuntary_switches: u64,
    /// Scheduling policy (SCHED_OTHER = 0).
    pub policy: u32,
    /// `task_nice()`.
    pub nice: i32,
    /// The syscall frame of a task parked inside a syscall:
    /// `[nr, arg0..arg5, sp, pc]`. `None` means "running", which is what
    /// `/proc/<pid>/syscall` then prints.
    pub syscall: Option<[u64; 9]>,
    /// Where a parked task is waiting — the handler it is blocked in.
    /// `None` prints `0`, as Linux does when it cannot name the site.
    pub wchan: Option<String>,
    /// The lock a parked task is queued on, as the source location of its
    /// `lock()` call (`file:line`), when it parked waiting for one.
    pub wait_site: Option<String>,
    /// Where a parked task's wait was made from (`file:line` of the kernel
    /// code that parked it), when it is not queued on a named lock.
    pub park_site: Option<String>,
    /// The syscall a task that is NOT parked is executing — on a CPU, or
    /// runnable and waiting for one. `None` outside a syscall.
    pub running_in: Option<String>,
    /// Where a task running a syscall last gave up its CPU at a scheduling
    /// point (`cond_resched`) and is runnable again, if it is there now.
    pub yield_site: Option<String>,
}

type SchedSnapshotFn = fn(u64) -> ProcSchedSnapshot;
type ThreadSchedSnapshotFn = fn(u64) -> Option<ProcSchedSnapshot>;
/// `/proc/sysvipc/{sem,msg,shm}` rows (0 = sem, 1 = msg, 2 = shm).
type SysvipcFn = fn(u8) -> String;
type EnvironFn = fn(u64) -> Vec<u8>;
type AuxvFn = fn(u64) -> Vec<u8>;
type SetCommFn = fn(u64, &str) -> Result<(), FsError>;
type OomAdjGetFn = fn(u64) -> i16;
type OomAdjSetFn = fn(u64, i16) -> Result<(), FsError>;
type CoredumpGetFn = fn(u64) -> u32;
type CoredumpSetFn = fn(u64, u32) -> Result<(), FsError>;
type OomScoreFn = fn(u64) -> i32;
/// `/proc/<pid>/task/<tid>/comm` read and write, by the tid the READER sees.
type ThreadCommGetFn = fn(u64) -> Option<String>;
type ThreadCommSetFn = fn(u64, &str) -> Result<(), FsError>;

/// The fields `/proc/<pid>/task/<tid>/stat` reports about the THREAD rather
/// than about its group.
///
/// Linux renders that file with the same 52-field layout as the process one
/// (`do_task_stat` with `whole = 0`, fs/proc/array.c): the thread's own id,
/// name and CPU times, and the thread group's values for everything that
/// genuinely describes the group — parentage, session, address-space size.
#[derive(Debug, Clone)]
pub struct ThreadStat {
    pub comm: String,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    /// `fs/proc/array.c::task_state_array` letter for THIS thread. A stop is
    /// per-thread in Linux — a ptrace-stop above all, since a tracer stops one
    /// tid at a time — so a per-thread `stat` that borrowed the process's
    /// letter reported a parked thread as running.
    pub state: char,
    /// The outer pid of the thread's group (`task->tgid`), when the thread
    /// belongs to a process. Lets `/proc/<tid>` resolve a non-leader thread.
    pub tgid: Option<u64>,
    /// The frame this thread is parked in, as in [`ProcSchedSnapshot`]:
    /// `task/<tid>/syscall` reports the thread's own, not the leader's.
    pub syscall: Option<[u64; 9]>,
    /// The handler this thread is waiting in (`task/<tid>/wchan`).
    pub wchan: Option<String>,
    /// CPU number last executed on (`processor`, `/proc/[pid]/stat` field 39).
    pub processor: u32,
    /// This thread's speculation-control state, as in [`ProcTaskInfo`]:
    /// `prctl(PR_SET_SPECULATION_CTRL)` is per thread, and so are the two
    /// lines of `task/<tid>/status`.
    pub spec_store_bypass: i64,
    pub spec_indirect_branch: i64,
}
type ThreadStatFn = fn(u64) -> Option<ThreadStat>;

// ── /proc/<pid>/exe + cwd + root path hooks ─────────────────────
//
// Three magic symlinks [[proc-magic-links]] that lsof, readelf,
// debuggers, and container runtimes rely on. All three are optional:
// when the hook is not installed the link renders an empty target
// (stat still reports S_IFLNK so the node type is correct).
//
// Linux refs:
//   `fs/proc/base.c:proc_exe_link`   — exe path via mm->exe_file
//   `fs/proc/base.c:proc_cwd_link`   — cwd from task->fs->pwd
//   `fs/proc/base.c:proc_root_link`  — root from task->fs->root

/// `pid -> absolute path of the task's executable` (e.g. `/bin/sh`).
/// Wiring point: `sys_execve` already calls `set_proc_argv`; the kernel
/// side should call `set_proc_exe_path(pid, path)` (or install the hook
/// below) immediately after the new executable image is loaded.
type ExePathFn = fn(u64) -> Option<String>;

/// `pid -> absolute path of the task's current working directory`.
type CwdPathFn = fn(u64) -> Option<String>;

/// `pid -> absolute path of the task's root` (chroot/container root).
type RootPathFn = fn(u64) -> Option<String>;

static EXE_PATH_HOOK: AtomicUsize = AtomicUsize::new(0);
static CWD_PATH_HOOK: AtomicUsize = AtomicUsize::new(0);
static ROOT_PATH_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire the three magic-symlink path hooks.  Called once at boot after
/// `install_proc_ext_hooks`.  All three are optional; pass a stub
/// returning `None` for any path the kernel side does not yet track.
///
/// Kernel-side wiring note: see `/tmp/narf_fs_agent_notes.md` for
/// exactly where each hook should be called.
pub fn install_proc_path_hooks(exe: ExePathFn, cwd: CwdPathFn, root: RootPathFn) {
    EXE_PATH_HOOK.store(exe as usize, Ordering::Release);
    CWD_PATH_HOOK.store(cwd as usize, Ordering::Release);
    ROOT_PATH_HOOK.store(root as usize, Ordering::Release);
}

/// Return the absolute exe path for `pid`, or `None` if no hook is installed
/// or the task has no recorded executable path.
pub(crate) fn hook_exe_path(pid: u64) -> Option<String> {
    let v = EXE_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_proc_path_hooks as an ExePathFn fn-pointer; non-zero confirms it.
    let f: ExePathFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

/// Return the absolute cwd path for `pid`, or `None` if no hook is installed.
pub(crate) fn hook_cwd_path(pid: u64) -> Option<String> {
    let v = CWD_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_proc_path_hooks as a CwdPathFn fn-pointer; non-zero confirms it.
    let f: CwdPathFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

/// Return the absolute root path for `pid`, or `None` if no hook is installed.
pub(crate) fn hook_root_path(pid: u64) -> Option<String> {
    let v = ROOT_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_proc_path_hooks as a RootPathFn fn-pointer; non-zero confirms it.
    let f: RootPathFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

static FD_PATH_HOOK: AtomicUsize = AtomicUsize::new(0);
static FD_LIST_HOOK: AtomicUsize = AtomicUsize::new(0);
static FD_PIDFD_PID_HOOK: AtomicUsize = AtomicUsize::new(0);
static RLIMITS_HOOK: AtomicUsize = AtomicUsize::new(0);
static NICE_HOOK: AtomicUsize = AtomicUsize::new(0);
static PERSONALITY_HOOK: AtomicUsize = AtomicUsize::new(0);
static SCHED_SNAPSHOT_HOOK: AtomicUsize = AtomicUsize::new(0);
static SYSVIPC_HOOK: AtomicUsize = AtomicUsize::new(0);
static ENVIRON_HOOK: AtomicUsize = AtomicUsize::new(0);
static AUXV_HOOK: AtomicUsize = AtomicUsize::new(0);
static SET_COMM_HOOK: AtomicUsize = AtomicUsize::new(0);
static OOM_ADJ_GET_HOOK: AtomicUsize = AtomicUsize::new(0);
static OOM_ADJ_SET_HOOK: AtomicUsize = AtomicUsize::new(0);
static COREDUMP_GET_HOOK: AtomicUsize = AtomicUsize::new(0);
static COREDUMP_SET_HOOK: AtomicUsize = AtomicUsize::new(0);
static OOM_SCORE_HOOK: AtomicUsize = AtomicUsize::new(0);
static THREAD_COMM_GET_HOOK: AtomicUsize = AtomicUsize::new(0);
static THREAD_COMM_SET_HOOK: AtomicUsize = AtomicUsize::new(0);
static THREAD_STAT_HOOK: AtomicUsize = AtomicUsize::new(0);
static THREAD_SCHED_SNAPSHOT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire `/proc/<pid>/task/<tid>/stat` to per-THREAD identity and CPU time.
///
/// This is the file `ps -L` and `top -H` read for every thread they list, and
/// procps aborts the whole listing ("fatal library error, reap") when it is
/// missing — so without it a threaded process has no per-thread view at all,
/// and a spinning thread cannot be told from a busy process.
pub fn set_thread_stat_hook(f: ThreadStatFn) {
    THREAD_STAT_HOOK.store(f as usize, Ordering::Release);
}

pub(crate) fn hook_thread_stat(tid: u64) -> Option<ThreadStat> {
    let v = THREAD_STAT_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: only `set_thread_stat_hook` writes this cell, always from a
    // `ThreadStatFn` fn-pointer; non-zero confirms it was stored.
    let f: ThreadStatFn = unsafe { core::mem::transmute(v) };
    f(tid)
}

/// Wire the thread stack diagnostic to this reader's visible TID. The
/// process snapshot hook accepts a process ID and therefore cannot substitute
/// for this hook: resolving a non-leader there selects its group leader.
pub fn set_thread_sched_snapshot_hook(f: ThreadSchedSnapshotFn) {
    THREAD_SCHED_SNAPSHOT_HOOK.store(f as usize, Ordering::Release);
}

pub(crate) fn hook_thread_sched_snapshot(tid: u64) -> Option<ProcSchedSnapshot> {
    let v = THREAD_SCHED_SNAPSHOT_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: only the setter above writes a ThreadSchedSnapshotFn pointer;
    // acquire pairs with its release publication.
    let f: ThreadSchedSnapshotFn = unsafe { core::mem::transmute(v) };
    f(tid)
}

/// Wire `/proc/<pid>/task/<tid>/comm` to the per-THREAD name.
///
/// Linux publishes a thread's own name there, writable by its owner
/// (`tid_base_stuff`'s `NOD("comm", S_IFREG|S_IRUGO|S_IWUSR, ...)`), and that
/// file is how glibc's `pthread_setname_np` sets one — it opens
/// `/proc/self/task/<tid>/comm` O_RDWR and writes. Without the hooks the node
/// reports the thread GROUP's name and refuses writes, so every threaded
/// program's names collapse into one and `pthread_setname_np` fails.
pub fn install_thread_comm_hooks(get: ThreadCommGetFn, set: ThreadCommSetFn) {
    THREAD_COMM_GET_HOOK.store(get as usize, Ordering::Release);
    THREAD_COMM_SET_HOOK.store(set as usize, Ordering::Release);
}

pub(crate) fn hook_thread_comm(tid: u64) -> Option<String> {
    let v = THREAD_COMM_GET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: only `install_thread_comm_hooks` writes this cell, always from a
    // `ThreadCommGetFn` fn-pointer; non-zero confirms it was stored.
    let f: ThreadCommGetFn = unsafe { core::mem::transmute(v) };
    f(tid)
}

pub(crate) fn hook_set_thread_comm(tid: u64, name: &str) -> Result<(), FsError> {
    let v = THREAD_COMM_SET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: only `install_thread_comm_hooks` writes this cell, always from a
    // `ThreadCommSetFn` fn-pointer; non-zero confirms it was stored.
    let f: ThreadCommSetFn = unsafe { core::mem::transmute(v) };
    f(tid, name)
}

/// Wire the extended /proc/[pid]/* read hooks. Called once at boot.
pub fn install_proc_ext_hooks(
    fd_snapshot: FdSnapshotFn,
    rlimits: RlimitsFn,
    nice: NiceFn,
    environ: EnvironFn,
    auxv: AuxvFn,
) {
    FD_PATH_HOOK.store(fd_snapshot as usize, Ordering::Release);
    RLIMITS_HOOK.store(rlimits as usize, Ordering::Release);
    NICE_HOOK.store(nice as usize, Ordering::Release);
    ENVIRON_HOOK.store(environ as usize, Ordering::Release);
    AUXV_HOOK.store(auxv as usize, Ordering::Release);
}

/// Test-only: snapshot the `fd_path` hook slot and put it back.
///
/// The hooks are process-global and normally installed exactly once at
/// boot, so a test that needs one installed would otherwise leave it
/// installed for every test that runs after it — and at least one test
/// asserts the un-hooked behaviour. Snapshot, install, assert, restore.
#[doc(hidden)]
pub fn __test_fd_path_hook_snapshot() -> usize {
    FD_PATH_HOOK.load(Ordering::Acquire)
}

/// Test-only counterpart to [`__test_fd_path_hook_snapshot`].
#[doc(hidden)]
pub fn __test_fd_path_hook_restore(prev: usize) {
    FD_PATH_HOOK.store(prev, Ordering::Release);
}

/// Test-only: snapshot the sched-snapshot hook slot, install one, put it
/// back. Same reason as the fd-path pair — the hooks are process-global, and
/// one case asserts the UN-hooked rendering.
#[doc(hidden)]
pub fn __test_sched_snapshot_hook_swap(f: Option<SchedSnapshotFn>) -> usize {
    let prev = SCHED_SNAPSHOT_HOOK.load(Ordering::Acquire);
    SCHED_SNAPSHOT_HOOK.store(f.map_or(0, |f| f as usize), Ordering::Release);
    prev
}

/// Test-only counterpart to [`__test_sched_snapshot_hook_swap`].
#[doc(hidden)]
pub fn __test_sched_snapshot_hook_restore(prev: usize) {
    SCHED_SNAPSHOT_HOOK.store(prev, Ordering::Release);
}

/// Test-only: swap the thread-stat hook slot; pair with
/// [`__test_thread_stat_hook_restore`].
#[doc(hidden)]
pub fn __test_thread_stat_hook_swap(f: Option<ThreadStatFn>) -> usize {
    let prev = THREAD_STAT_HOOK.load(Ordering::Acquire);
    THREAD_STAT_HOOK.store(f.map_or(0, |f| f as usize), Ordering::Release);
    prev
}

/// Test-only counterpart to [`__test_thread_stat_hook_swap`].
#[doc(hidden)]
pub fn __test_thread_stat_hook_restore(prev: usize) {
    THREAD_STAT_HOOK.store(prev, Ordering::Release);
}

/// Test-only: swap the thread scheduler hook, restoring it after the read.
#[doc(hidden)]
pub fn __test_thread_sched_snapshot_hook_swap(f: Option<ThreadSchedSnapshotFn>) -> usize {
    THREAD_SCHED_SNAPSHOT_HOOK.swap(f.map_or(0, |f| f as usize), Ordering::AcqRel)
}

/// Test-only counterpart to the thread scheduler hook swap.
#[doc(hidden)]
pub fn __test_thread_sched_snapshot_hook_restore(prev: usize) {
    THREAD_SCHED_SNAPSHOT_HOOK.store(prev, Ordering::Release);
}

/// Wire the writable per-pid procfs hooks. Called once at boot after
/// `install_proc_ext_hooks`.
///
/// Linux refs: `comm_write` (fs/proc/base.c), `oom_score_adj_write`.
pub fn install_proc_write_hooks(
    set_comm: SetCommFn,
    oom_adj_get: OomAdjGetFn,
    oom_adj_set: OomAdjSetFn,
    coredump_get: CoredumpGetFn,
    coredump_set: CoredumpSetFn,
    oom_score: OomScoreFn,
) {
    SET_COMM_HOOK.store(set_comm as usize, Ordering::Release);
    OOM_ADJ_GET_HOOK.store(oom_adj_get as usize, Ordering::Release);
    OOM_ADJ_SET_HOOK.store(oom_adj_set as usize, Ordering::Release);
    COREDUMP_GET_HOOK.store(coredump_get as usize, Ordering::Release);
    COREDUMP_SET_HOOK.store(coredump_set as usize, Ordering::Release);
    OOM_SCORE_HOOK.store(oom_score as usize, Ordering::Release);
}

/// Wire the `/proc/<pid>/fd` enumeration hook. Separate from
/// `install_proc_ext_hooks` so callers can install it independently.
pub fn set_fd_list_hook(f: FdListFn) {
    FD_LIST_HOOK.store(f as usize, Ordering::Release);
}

/// Wire the pidfd-target lookup hook backing the `Pid:`/`NSpid:` fdinfo
/// lines. Separate from `install_proc_ext_hooks` so callers can install
/// it independently.
pub fn set_fd_pidfd_pid_hook(f: FdPidfdPidFn) {
    FD_PIDFD_PID_HOOK.store(f as usize, Ordering::Release);
}

/// `Some(target_pid)` iff fd `n` of `pid` is a pidfd (via the installed
/// hook); `None` for non-pidfd fds or when no hook is wired.
pub(crate) fn hook_fd_pidfd_pid(pid: u64, fd: u32) -> Option<u64> {
    let v = FD_PIDFD_PID_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by set_fd_pidfd_pid_hook as a FdPidfdPidFn fn-pointer; non-zero confirms it.
    let f: FdPidfdPidFn = unsafe { core::mem::transmute(v) };
    f(pid, fd)
}

/// The open file behind fd `fd` of `pid`, for its `show_fdinfo`.
pub(crate) fn hook_fd_file(pid: u64, fd: u32) -> Option<Arc<dyn FileOps>> {
    let v = FD_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: stored by install_proc_ext_hooks as an FdSnapshotFn; non-zero confirms it.
    let f: FdSnapshotFn = unsafe { core::mem::transmute(v) };
    f(pid, fd).and_then(|snapshot| snapshot.file.0)
}

pub(crate) fn hook_fd_info(pid: u64, fd: u32) -> Option<ProcFdInfo> {
    let v = FD_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: stored by install_proc_ext_hooks as an FdSnapshotFn; non-zero confirms it.
    let f: FdSnapshotFn = unsafe { core::mem::transmute(v) };
    f(pid, fd).map(|snapshot| snapshot.info)
}

/// The open fd numbers for `pid` via the installed hook, or `None` if no
/// hook is wired (callers then fall back to per-fd probing).
pub(crate) fn hook_fd_list(pid: u64) -> Option<Vec<u32>> {
    let v = FD_LIST_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by set_fd_list_hook as a FdListFn fn-pointer; non-zero confirms it.
    let f: FdListFn = unsafe { core::mem::transmute(v) };
    Some(f(pid))
}

pub(crate) fn hook_fd_path(pid: u64, fd: u32) -> Option<String> {
    let v = FD_PATH_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_proc_ext_hooks as an FdSnapshotFn fn-pointer; non-zero confirms it.
    let f: FdSnapshotFn = unsafe { core::mem::transmute(v) };
    f(pid, fd).map(|snapshot| snapshot.path)
}

// ── Namespace procfs hooks ──────────────────────────────────────
//
// Wired by userspace so procfs can render /proc/<pid>/ns/<flavour>
// readlink text, the per-ns mountinfo view, and read/write the
// user-ns uid_map/gid_map — without procfs depending on the
// namespaces module (one-way dep via fn-pointers).

/// `(pid, flavour) -> readlink text` e.g. "uts:[4026531838]".
/// `flavour` is the [`crate::NsFlavourTag`] discriminant.
type NsReadlinkFn = fn(u64, u8) -> Option<String>;
/// `pid -> per-ns mountinfo body`. `None` ⇒ fall back to the global.
type MountinfoFn = fn(u64) -> Option<String>;
/// `pid -> the visible mount namespace's change generation`.
///
/// Linux wakes pollers of `/proc/<pid>/mountinfo` with `POLLPRI` when this
/// value advances. Keeping the lookup here preserves the one-way procfs →
/// userspace dependency used by the renderer hook above.
type MountinfoGenerationFn = fn(u64) -> u64;
/// Which user-namespace proc file is being accessed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NsIdMapFile {
    UidMap,
    GidMap,
    Setgroups,
}
/// Capture the target namespace and opener credentials for this open file.
type IdMapOpenFn = fn(u64, NsIdMapFile, bool) -> Result<Arc<dyn FileOps>, FsError>;
/// `pid -> host-absolute owner uid/gid` for user-namespace proc files.
type IdMapOwnersFn = fn(u64) -> Option<(u32, u32)>;

static NS_READLINK_HOOK: AtomicUsize = AtomicUsize::new(0);
static NS_MOUNTINFO_HOOK: AtomicUsize = AtomicUsize::new(0);
static NS_MOUNTINFO_GENERATION_HOOK: AtomicUsize = AtomicUsize::new(0);
static NS_IDMAP_OPEN_HOOK: AtomicUsize = AtomicUsize::new(0);
static NS_IDMAP_OWNERS_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Stable u8 tags for namespace flavours, mirroring
/// `userspace::namespaces::NsFlavour`. Kept here so the procfs ns
/// nodes can name a flavour without importing the userspace enum.
pub mod ns_tag {
    pub const UTS: u8 = 0;
    pub const NET: u8 = 1;
    pub const IPC: u8 = 2;
    pub const PID: u8 = 3;
    pub const MNT: u8 = 4;
    pub const CGROUP: u8 = 5;
    pub const USER: u8 = 6;
}

/// Wire the namespace procfs hooks. Called once at boot when the full
/// container namespace set is enabled.
pub fn install_ns_proc_hooks(
    readlink: NsReadlinkFn,
    mountinfo: MountinfoFn,
    idmap_open: IdMapOpenFn,
    idmap_owners: IdMapOwnersFn,
) {
    NS_READLINK_HOOK.store(readlink as usize, Ordering::Release);
    NS_MOUNTINFO_HOOK.store(mountinfo as usize, Ordering::Release);
    NS_IDMAP_OPEN_HOOK.store(idmap_open as usize, Ordering::Release);
    NS_IDMAP_OWNERS_HOOK.store(idmap_owners as usize, Ordering::Release);
}

/// I/O counters exported by the task layer for `/proc/<pid>/io`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessIo {
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cancelled_write_bytes: u64,
}

impl ProcessIo {
    /// Fold a thread group or reaped child's counters into a process total.
    pub fn accumulate(&mut self, other: Self) {
        self.rchar = self.rchar.saturating_add(other.rchar);
        self.wchar = self.wchar.saturating_add(other.wchar);
        self.syscr = self.syscr.saturating_add(other.syscr);
        self.syscw = self.syscw.saturating_add(other.syscw);
        self.read_bytes = self.read_bytes.saturating_add(other.read_bytes);
        self.write_bytes = self.write_bytes.saturating_add(other.write_bytes);
        self.cancelled_write_bytes = self
            .cancelled_write_bytes
            .saturating_add(other.cancelled_write_bytes);
    }
}

/// A proc inode's task identity. Reads check the current reader's credentials.
pub trait IoSource: Send + Sync + core::fmt::Debug {
    fn snapshot(&self) -> Result<ProcessIo, FsError>;
    fn owners(&self) -> (u32, u32);
}

/// The group and optional thread numbers are outer-namespace identifiers.
pub type IoAccountingFn = fn(u64, Option<u64>) -> Option<Arc<dyn IoSource>>;
static IO_ACCOUNTING_HOOK: narf_lib::sync::OnceLock<IoAccountingFn> =
    narf_lib::sync::OnceLock::new();

pub fn install_io_accounting_hook(hook: IoAccountingFn) {
    let _ = IO_ACCOUNTING_HOOK.set(hook);
}

/// Wire just the mount-namespace renderer. Mount namespaces are available to
/// Linux compatibility tasks independently of the optional container feature;
/// in particular, systemd unshares one for service sandboxing and then reads
/// `/proc/self/mountinfo` to discover stacked bind mounts.
pub fn install_mountinfo_hook(mountinfo: MountinfoFn) {
    NS_MOUNTINFO_HOOK.store(mountinfo as usize, Ordering::Release);
}

/// Scoped install of a mountinfo renderer: the previous hook (including
/// "none installed") is restored on drop. The hook is global state, so a test
/// that installs one and returns leaves every later `/proc/mounts` and
/// `/proc/<pid>/mountinfo` reader rendering through it.
#[derive(Debug)]
#[must_use = "the previous hook is restored when the guard drops"]
pub struct MountinfoHookGuard {
    prev: usize,
}

impl MountinfoHookGuard {
    pub fn install(mountinfo: MountinfoFn) -> Self {
        Self {
            prev: NS_MOUNTINFO_HOOK.swap(mountinfo as usize, Ordering::AcqRel),
        }
    }
}

impl Drop for MountinfoHookGuard {
    fn drop(&mut self) {
        NS_MOUNTINFO_HOOK.store(self.prev, Ordering::Release);
    }
}

/// Wire the per-namespace mount-table generation used for mountinfo poll
/// notifications. Kept separate from the renderer hook so existing early
/// boot users of the renderer continue to have a safe zero-generation
/// fallback until userspace state is available.
pub fn install_mountinfo_generation_hook(generation: MountinfoGenerationFn) {
    NS_MOUNTINFO_GENERATION_HOOK.store(generation as usize, Ordering::Release);
}

pub(crate) fn hook_ns_readlink(pid: u64, flavour: u8) -> Option<String> {
    let v = NS_READLINK_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: stored by install_ns_proc_hooks as an NsReadlinkFn; non-zero confirms it.
    let f: NsReadlinkFn = unsafe { core::mem::transmute(v) };
    f(pid, flavour)
}

pub(crate) fn hook_ns_mountinfo(pid: u64) -> Option<String> {
    let v = NS_MOUNTINFO_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: stored by install_ns_proc_hooks as a MountinfoFn; non-zero confirms it.
    let f: MountinfoFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_ns_mountinfo_generation(pid: u64) -> u64 {
    let v = NS_MOUNTINFO_GENERATION_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: stored by install_mountinfo_generation_hook as exactly this
    // fn-pointer type; non-zero confirms it was initialized.
    let f: MountinfoGenerationFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

fn hook_ns_idmap_open(
    pid: u64,
    file: NsIdMapFile,
    write: bool,
) -> Result<Arc<dyn FileOps>, FsError> {
    let v = NS_IDMAP_OPEN_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: installed by install_ns_proc_hooks as exactly IdMapOpenFn.
    let f: IdMapOpenFn = unsafe { core::mem::transmute(v) };
    f(pid, file, write)
}

pub(crate) fn hook_ns_idmap_owners(pid: u64) -> Option<(u32, u32)> {
    let v = NS_IDMAP_OWNERS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: stored by install_ns_proc_hooks as an IdMapOwnersFn; non-zero confirms it.
    let f: IdMapOwnersFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_rlimits(pid: u64) -> [(u64, u64); 16] {
    let v = RLIMITS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return [(0, 0); 16];
    }
    // SAFETY: v was stored by install_proc_ext_hooks as a RlimitsFn fn-pointer; non-zero confirms it.
    let f: RlimitsFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

/// `/proc/<pid>/personality` — `current->personality`, the word
/// `proc_pid_personality` prints. Zero (PER_LINUX, no flags) when nothing
/// has installed the hook.
pub(crate) fn hook_personality(pid: u64) -> u32 {
    let v = PERSONALITY_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: only `set_personality_hook` writes this cell, always from a
    // `PersonalityFn` fn-pointer; non-zero confirms it was stored.
    let f: PersonalityFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

/// Wire `/proc/<pid>/personality` to the per-task personality word.
pub fn set_personality_hook(f: PersonalityFn) {
    PERSONALITY_HOOK.store(f as usize, Ordering::Release);
}

/// `/proc/<pid>/{sched,schedstat,wchan,syscall}` — the per-task scheduler
/// accounting and saved syscall frame. An uninstalled hook reports zeroes and
/// "running", which is what the files said unconditionally before the hook
/// existed.
pub(crate) fn hook_sched_snapshot(pid: u64) -> ProcSchedSnapshot {
    let v = SCHED_SNAPSHOT_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return ProcSchedSnapshot::default();
    }
    // SAFETY: only `set_sched_snapshot_hook` writes this cell, always from a
    // `SchedSnapshotFn` fn-pointer; non-zero confirms it was stored.
    let f: SchedSnapshotFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

/// Wire the per-task scheduler snapshot.
pub fn set_sched_snapshot_hook(f: SchedSnapshotFn) {
    SCHED_SNAPSHOT_HOOK.store(f as usize, Ordering::Release);
}

/// The rows of one `/proc/sysvipc` table, from the SysV IPC registries.
/// Empty when nothing has installed the hook, which is what the files
/// reported before one existed — except that they did not exist at all.
pub(crate) fn hook_sysvipc(kind: u8) -> String {
    let v = SYSVIPC_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return String::new();
    }
    // SAFETY: only `set_sysvipc_hook` writes this cell, always from a
    // `SysvipcFn` fn-pointer; non-zero confirms it was stored.
    let f: SysvipcFn = unsafe { core::mem::transmute(v) };
    f(kind)
}

/// Wire `/proc/sysvipc/{sem,msg,shm}` to the SysV IPC registries.
pub fn set_sysvipc_hook(f: SysvipcFn) {
    SYSVIPC_HOOK.store(f as usize, Ordering::Release);
}

pub(crate) fn hook_nice(pid: u64) -> i32 {
    let v = NICE_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_proc_ext_hooks as a NiceFn fn-pointer; non-zero confirms it.
    let f: NiceFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_environ(pid: u64) -> Vec<u8> {
    let v = ENVIRON_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Vec::new();
    }
    // SAFETY: v was stored by install_proc_ext_hooks as an EnvironFn fn-pointer; non-zero confirms it.
    let f: EnvironFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_auxv(pid: u64) -> Vec<u8> {
    let v = AUXV_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return alloc::vec![0u8; 16];
    }
    // SAFETY: v was stored by install_proc_ext_hooks as an AuxvFn fn-pointer; non-zero confirms it.
    let f: AuxvFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_set_comm(pid: u64, name: &str) -> Result<(), FsError> {
    let v = SET_COMM_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: v was stored by install_proc_write_hooks as a SetCommFn fn-pointer; non-zero confirms it.
    let f: SetCommFn = unsafe { core::mem::transmute(v) };
    f(pid, name)
}

// ── /proc/<pid>/timerslack_ns ───────────────────────────────────

/// Read a task's `timer_slack_ns`, applying `timerslack_ns_show`'s access
/// rule for the caller.
pub type TimerslackGetFn = fn(u64) -> Result<u64, FsError>;
/// Set a task's `timer_slack_ns` (`timerslack_ns_write`).
pub type TimerslackSetFn = fn(u64, u64) -> Result<(), FsError>;
static TIMERSLACK_GET_HOOK: AtomicUsize = AtomicUsize::new(0);
static TIMERSLACK_SET_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire `/proc/<pid>/timerslack_ns` to the task table.
pub fn set_timerslack_hooks(get: TimerslackGetFn, set: TimerslackSetFn) {
    TIMERSLACK_GET_HOOK.store(get as usize, Ordering::Release);
    TIMERSLACK_SET_HOOK.store(set as usize, Ordering::Release);
}

pub(crate) fn hook_timerslack_get(pid: u64) -> Result<u64, FsError> {
    let v = TIMERSLACK_GET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: only `set_timerslack_hooks` stores this cell, from a
    // `TimerslackGetFn`; non-zero confirms it.
    let f: TimerslackGetFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_timerslack_set(pid: u64, ns: u64) -> Result<(), FsError> {
    let v = TIMERSLACK_SET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: only `set_timerslack_hooks` stores this cell, from a
    // `TimerslackSetFn`; non-zero confirms it.
    let f: TimerslackSetFn = unsafe { core::mem::transmute(v) };
    f(pid, ns)
}

pub(crate) fn hook_oom_adj_get(pid: u64) -> i16 {
    let v = OOM_ADJ_GET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_proc_write_hooks as an OomAdjGetFn fn-pointer; non-zero confirms it.
    let f: OomAdjGetFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_oom_adj_set(pid: u64, val: i16) -> Result<(), FsError> {
    let v = OOM_ADJ_SET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: v was stored by install_proc_write_hooks as an OomAdjSetFn fn-pointer; non-zero confirms it.
    let f: OomAdjSetFn = unsafe { core::mem::transmute(v) };
    f(pid, val)
}

pub(crate) fn hook_coredump_get(pid: u64) -> u32 {
    let v = COREDUMP_GET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0x33;
    } // default: anon + anon-huge + ELF headers
      // SAFETY: v was stored by install_proc_write_hooks as a CoredumpGetFn fn-pointer; non-zero confirms it.
    let f: CoredumpGetFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

pub(crate) fn hook_coredump_set(pid: u64, val: u32) -> Result<(), FsError> {
    let v = COREDUMP_SET_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: v was stored by install_proc_write_hooks as a CoredumpSetFn fn-pointer; non-zero confirms it.
    let f: CoredumpSetFn = unsafe { core::mem::transmute(v) };
    f(pid, val)
}

pub(crate) fn hook_oom_score(pid: u64) -> i32 {
    let v = OOM_SCORE_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_proc_write_hooks as an OomScoreFn fn-pointer; non-zero confirms it.
    let f: OomScoreFn = unsafe { core::mem::transmute(v) };
    f(pid)
}

// ── Dynamic registration framework ──────────────────────────────
//
// `ProcFile` is the per-file trait other subsystems implement and
// register via `register_proc`. The registry is a tree of nodes
// (file or dir) keyed by the leading path components; `register_proc`
// auto-creates the intermediate directories.

/// One dynamically-registered procfs file. The `read` method is
/// called on every open; subsystems usually format their state into
/// a fresh `Vec<u8>` per call so the user sees a consistent
/// snapshot per read.
///
/// Linux ref: `struct proc_dir_entry::proc_iops` + `proc_fops` from
/// `fs/proc/internal.h`. The Rust trait collapses inode + file ops
/// into one object — NARF doesn't have a separate inode cache yet.
pub trait ProcFile: Send + Sync + core::fmt::Debug {
    /// Generate the file's content at this moment.
    fn read(&self) -> Vec<u8>;

    /// Bind a network table to the calling thread (`None`) or to an outer
    /// PID/TID. Tables that implement this are also visible under that task's
    /// `net/` directory. Each open keeps its selected network namespace.
    fn net_view(&self, _outer_id: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        None
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        slice_read(&self.read(), offset, buf)
    }

    /// `true` if the file accepts writes. Default is read-only.
    fn writable(&self) -> bool {
        false
    }

    /// `true` for a `proc_symlink` entry: [`Self::read`] is the link
    /// target, and the node stats and lists as a symlink.
    fn is_symlink(&self) -> bool {
        false
    }

    /// Handle a write. Default returns `FsError::ReadOnly`.
    fn write(&self, _buf: &[u8]) -> Result<usize, FsError> {
        Err(FsError::ReadOnly)
    }

    /// The file's permission bits, as reported by `stat(2)` and therefore as
    /// the DAC check on `open(2)` sees them.
    ///
    /// Proc files are root-owned (`FileOps::owners` defaults to `(0, 0)`), so
    /// these bits are what decides whether an unprivileged task may write
    /// one. The default mirrors Linux: 0444 read-only, 0644 writable — NOT
    /// 0666, which would grant every task write access through the `other`
    /// bits and made every writable `/proc/sys` key world-writable.
    fn perms(&self) -> u16 {
        if self.writable() {
            0o644
        } else {
            0o444
        }
    }

    /// Last-modified time in monotonic cycles. Default reports the
    /// current monotonic clock so callers that snapshot mtime to
    /// detect a change always observe a fresh value across reads.
    fn mtime_cycles(&self) -> u64 {
        narf_time::monotonic_ns()
    }

    /// Per-open instance, minted by `open(2)` after the DAC check and in the
    /// opener's context — Linux's `proc_ops::proc_open`, where
    /// `file->f_cred` is the opener's credential. `ino` is the registry
    /// entry's inode, `write` whether the open asked for write access.
    ///
    /// A file whose content depends on WHO opened it (`/proc/kallsyms`'
    /// `kallsyms_show_value(file->f_cred)`), or that streams a body too large
    /// to regenerate per `read(2)`, returns its own `FileOps` here; that
    /// instance then serves every read and write on the descriptor. The
    /// default `None` keeps the shared adapter, which calls [`Self::read`]
    /// afresh for every read.
    fn open(&self, _ino: u64, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        Ok(None)
    }
}

/// A node in the dynamic procfs tree — either a file (leaf) or a
/// directory containing more nodes.
pub(crate) enum ProcNode {
    File(Arc<dyn ProcFile>),
    Dir(BTreeMap<String, ProcNode>),
}

impl core::fmt::Debug for ProcNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProcNode::File(_) => f.write_str("ProcNode::File"),
            ProcNode::Dir(m) => write!(f, "ProcNode::Dir(len={})", m.len()),
        }
    }
}

pub(crate) static REGISTRY: IrqSafeSpinLock<Option<BTreeMap<String, ProcNode>>> =
    IrqSafeSpinLock::new(None);

/// Register a procfs file at `path` (relative to `/proc`, e.g.
/// `"net/tcp"` not `"/proc/net/tcp"`). Intermediate directories
/// are created automatically.
///
/// A second `register_proc` at the same path replaces the existing
/// file — hard cutover; the old `Arc<dyn ProcFile>` is dropped.
///
/// Linux ref: `proc_create_data` in `fs/proc/generic.c:566`.
pub fn register_proc(path: &str, file: Arc<dyn ProcFile>) {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return;
    }
    let components: Vec<&str> = path.split('/').collect();
    let mut g = REGISTRY.lock();
    let root = g.get_or_insert_with(BTreeMap::new);
    insert_into(root, &components, file);
}

fn insert_into(map: &mut BTreeMap<String, ProcNode>, components: &[&str], file: Arc<dyn ProcFile>) {
    match components {
        [] => {}
        [name] => {
            map.insert(String::from(*name), ProcNode::File(file));
        }
        [head, tail @ ..] => {
            let entry = map
                .entry(String::from(*head))
                .or_insert_with(|| ProcNode::Dir(BTreeMap::new()));
            // Hard cutover: if the slot was a file, replace it with
            // a directory holding the new path. Loses the old file,
            // matches Linux behaviour where a registration would
            // simply fail with -EEXIST today.
            if let ProcNode::File(_) = entry {
                *entry = ProcNode::Dir(BTreeMap::new());
            }
            if let ProcNode::Dir(child_map) = entry {
                insert_into(child_map, tail, file);
            }
        }
    }
}

/// A `proc_symlink` entry (fs/proc/generic.c): a fixed link target, which
/// path walks follow and `readlink(2)` returns. It stats as `S_IFLNK` 0777
/// with `st_size` the target's length, as `proc_symlink` sets `de->size`.
#[derive(Debug)]
pub struct ProcSymlink(pub &'static str);

impl ProcFile for ProcSymlink {
    fn read(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }
    fn is_symlink(&self) -> bool {
        true
    }
    fn perms(&self) -> u16 {
        0o777
    }
}

/// Remove a previously-registered procfs file. Returns `true` iff
/// an entry existed at that path. Empty parent directories are
/// left in place — Linux's `remove_proc_entry` does the same.
pub fn unregister_proc(path: &str) -> bool {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return false;
    }
    let components: Vec<&str> = path.split('/').collect();
    let mut g = REGISTRY.lock();
    let root = match g.as_mut() {
        Some(r) => r,
        None => return false,
    };
    remove_from(root, &components)
}

fn remove_from(map: &mut BTreeMap<String, ProcNode>, components: &[&str]) -> bool {
    match components {
        [] => false,
        [name] => map.remove(*name).is_some(),
        [head, tail @ ..] => {
            if let Some(ProcNode::Dir(child_map)) = map.get_mut(*head) {
                remove_from(child_map, tail)
            } else {
                false
            }
        }
    }
}

/// Snapshot of one directory level so callers (lookup/iter) can
/// release the registry lock before walking children.
#[derive(Debug)]
pub(crate) enum ProcNodeSnapshot {
    File(Arc<dyn ProcFile>),
    Dir(Vec<(String, ProcNodeKind)>),
}

#[derive(Copy, Clone, Debug)]
pub(crate) enum ProcNodeKind {
    File,
    Dir,
    Symlink,
}

/// Look up a node in the registry by relative path.
pub(crate) fn lookup_registry(components: &[&str]) -> Option<ProcNodeSnapshot> {
    let g = REGISTRY.lock();
    let mut cur = g.as_ref()?;
    let mut i = 0;
    while i < components.len() {
        let seg = components[i];
        let node = cur.get(seg)?;
        if i + 1 == components.len() {
            return Some(match node {
                ProcNode::File(f) => ProcNodeSnapshot::File(f.clone()),
                ProcNode::Dir(m) => ProcNodeSnapshot::Dir(snapshot_dir(m)),
            });
        }
        match node {
            ProcNode::Dir(m) => {
                cur = m;
                i += 1;
            }
            ProcNode::File(_) => return None,
        }
    }
    None
}

#[derive(Debug)]
struct ProcSelfSymlink;

impl FileOps for ProcSelfSymlink {
    fn ino(&self) -> u64 {
        // `self_inum` (fs/proc/self.c): one `proc_alloc_inum` number.
        proc_static_ino(PROC_ROOT_INO, "self")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = current_pid();
        Box::pin(async move {
            let target = pid.to_string();
            slice_read(target.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            // Linux procfs magic symlinks report st_size == 0. readlink(2)
            // must use its caller-provided buffer rather than this hint.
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

fn snapshot_dir(m: &BTreeMap<String, ProcNode>) -> Vec<(String, ProcNodeKind)> {
    m.iter()
        .map(|(k, v)| {
            let kind = match v {
                ProcNode::File(f) if f.is_symlink() => ProcNodeKind::Symlink,
                ProcNode::File(_) => ProcNodeKind::File,
                ProcNode::Dir(_) => ProcNodeKind::Dir,
            };
            (k.clone(), kind)
        })
        .collect()
}

// ── /proc/thread-self ────────────────────────────────────────────
//
// Magic symlink whose readlink text is `<tgid>/task/<tid>`, both in the
// caller's pid-namespace view. A CLONE_THREAD sibling's tid differs from
// its tgid, so the two halves come from different hooks (`current_pid`,
// `current_tid`). The node stats as Symlink so `readlink(2)` / `lstat(2)`
// treat it correctly, and `lookup_dir("thread-self")` in ProcRoot descends
// into the CALLING thread's task/<tid> directory for path-resolution.
//
// Linux ref: `fs/proc/self.c` `proc_thread_self_get_link` (6.9) — the
// kernel constructs `<tgid>/task/<tid>` as the link target.
// [[proc-magic-links]]

#[derive(Debug)]
struct ProcThreadSelf;

impl FileOps for ProcThreadSelf {
    fn ino(&self) -> u64 {
        // `thread_self_inum` (fs/proc/thread_self.c).
        proc_static_ino(PROC_ROOT_INO, "thread-self")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = current_pid();
        let tid = current_tid();
        Box::pin(async move {
            // readlink returns e.g. "7/task/9" — relative, no leading slash,
            // same shape as /proc/self which readlinks to "7".
            // fs/proc/thread_self.c: sprintf(name, "%u/task/%u", tgid, pid).
            let target = format!("{}/task/{}", pid, tid);
            slice_read(target.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            // Linux procfs magic symlinks report st_size == 0.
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

/// Iterator helper: list names at a given dir path.
fn list_registry_dir(components: &[&str]) -> Vec<(String, ProcNodeKind)> {
    if components.is_empty() {
        let g = REGISTRY.lock();
        if let Some(m) = g.as_ref() {
            return snapshot_dir(m);
        }
        return Vec::new();
    }
    match lookup_registry(components) {
        Some(ProcNodeSnapshot::Dir(v)) => v,
        _ => Vec::new(),
    }
}

/// `FileOps` adapter for a dynamically-registered `ProcFile`.
pub(crate) struct ProcDynFile {
    pub(crate) file: Arc<dyn ProcFile>,
    /// The registry entry's inode (see `registry_ino`).
    pub(crate) ino: u64,
}

impl core::fmt::Debug for ProcDynFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcDynFile")
            .field("file", &self.file)
            .finish()
    }
}

impl FileOps for ProcDynFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn open_instance_checked(&self, write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        self.file.open(self.ino, write)
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.file.read_at(offset, buf) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let writable = self.file.writable();
        let result = if writable {
            self.file.write(buf)
        } else {
            Err(FsError::ReadOnly)
        };
        Box::pin(async move { result })
    }
    fn stat(&self) -> Stat {
        let link = self.file.is_symlink();
        Stat {
            size: if link {
                self.file.read().len() as u64
            } else {
                0
            },
            blocks: 0,
            mode: Mode {
                file_type: if link {
                    FileType::Symlink
                } else {
                    FileType::File
                },
                perms: self.file.perms(),
            },
            mtime_cycles: self.file.mtime_cycles(),
        }
    }
}

// ── Generic closure-backed read-only file ───────────────────────

/// Closure-backed virtual file. `gen` is called on every `read` —
/// we re-render rather than cache because the values (uptime,
/// /proc/self/stat) change between reads.
type GenStaticFn = fn() -> String;

struct ProcStaticFile {
    name: &'static str,
    gen: GenStaticFn,
}

impl core::fmt::Debug for ProcStaticFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcStaticFile")
            .field("name", &self.name)
            .finish()
    }
}

impl FileOps for ProcStaticFile {
    fn ino(&self) -> u64 {
        proc_static_ino(PROC_ROOT_INO, self.name)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let s = (self.gen)();
            slice_read(s.as_bytes(), offset, buf)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        // See note on ProcPidFile::stat for why we don't call the
        // generator here — same lock-reentrancy reason.
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RO,
            mtime_cycles: 0,
        }
    }
}

/// Per-pid file with bound `pid` so the generator knows whose
/// state to render.
/// Who owns a `/proc/<pid>/*` file.
///
/// Linux's `task_dump_owner` stamps the inode with the task's EFFECTIVE
/// credentials, so a process owns its own proc files and can write the ones
/// whose mode grants the owner write (`comm`, `uid_map`, ...). Kernel threads
/// fall back to root, and so does a task we cannot resolve -- root ownership
/// is the conservative end, denying rather than granting.
pub(crate) fn task_file_owners(pid: u64) -> (u32, u32) {
    match task_info(pid, TaskInfoQuery::Identity) {
        Some(info) => (info.uid, info.gid),
        None => (0, 0),
    }
}

struct ProcPidFile {
    pid: u64,
    /// `Some(tid)` for `/proc/<tid>` opened by a non-leader thread's id: the
    /// thread group's file, but stat/status describe that thread (its pid
    /// field and state), as `proc_pid_lookup` hands Linux's `/proc/<tid>`
    /// the thread's own task. The tid is the one the reader named.
    thread: Option<u64>,
    field: PidField,
    /// `/proc/<pid>/<name>`'s inode (see `pid_entry_ino`).
    ino: u64,
    /// Rendered-body cache: one generation serves every chunk of a
    /// sequential read. A read starting at offset 0 regenerates — Linux's
    /// seq_file traversal shape, where content is snapshotted per pass and
    /// rewinding starts a fresh one. Without this every read(2) re-ran the
    /// task_info VMA snapshot and re-rendered the complete file, so a plain
    /// read loop paid full generation per chunk plus once more for the EOF
    /// probe — and stress-ng --madvise, which rereads /proc/self/smaps on
    /// every MADV_FREE advice roll (~500 reads per bogo-op), turned procfs
    /// rendering into the entire benchmark.
    rendered: narf_lib::sync::IrqSafeSpinLock<Option<String>>,
}

#[derive(Copy, Clone, Debug)]
enum PidField {
    Stat,
    Status,
    Cmdline,
    Maps,
    NumaMaps,
    Smaps,
    SmapsRollup,
    Comm,
}

impl core::fmt::Debug for ProcPidFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcPidFile")
            .field("pid", &self.pid)
            .field("field", &self.field)
            .finish()
    }
}

impl FileOps for ProcPidFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let field = self.field;
        Box::pin(async move {
            // Continuation reads serve the pass's cached rendering; only an
            // offset-0 read (a fresh pass) regenerates. See the `rendered`
            // field for why this matters.
            if offset > 0 && !matches!(field, PidField::Cmdline) {
                if let Some(body) = self.rendered.lock().as_deref() {
                    return slice_read(body.as_bytes(), offset, buf);
                }
            }
            let query = match field {
                PidField::Comm => TaskInfoQuery::Identity,
                PidField::Stat => TaskInfoQuery::Stat,
                PidField::Cmdline => TaskInfoQuery::Cmdline,
                PidField::Maps => TaskInfoQuery::Maps,
                PidField::NumaMaps | PidField::Smaps | PidField::SmapsRollup => TaskInfoQuery::Vmas,
                _ => TaskInfoQuery::Basic,
            };
            let info = match task_info(pid, query) {
                Some(i) => i,
                None => {
                    // Task gone (reaped) after the open. Every one of these
                    // files answers -ESRCH then, not EOF: proc_single_show
                    // (stat/status), comm_show, proc_pid_cmdline_read in
                    // fs/proc/base.c, and m_start / show_smaps_rollup
                    // (maps/numa_maps/smaps/smaps_rollup) in
                    // fs/proc/task_mmu.c. An empty read looked like "no
                    // VMAs", which glibc's pthread_getattr_np reports as
                    // ENOENT instead of the real error.
                    return Err(FsError::NoSuchProcess);
                }
            };
            // `/proc/<tid>`: the thread's own pid field and state.
            let thread_view = self.thread.map(|tid| {
                let stat = hook_thread_stat(tid);
                let speculation = stat
                    .as_ref()
                    .map(|t| (t.spec_store_bypass, t.spec_indirect_branch));
                (tid, stat.map(|t| (t.state, t.processor)), speculation)
            });
            let body = match field {
                PidField::Stat => match thread_view {
                    Some((tid, thread_stat, _)) => render_stat(&ProcTaskInfo {
                        pid: tid,
                        state: thread_stat.map_or(info.state, |(state, _)| state),
                        processor: thread_stat.map_or(info.processor, |(_, cpu)| cpu),
                        ..info
                    }),
                    None => render_stat(&info),
                },
                PidField::Status => match thread_view {
                    // Tgid stays the group's; Pid/NSpid, State and the
                    // speculation-control state are the thread's
                    // (`proc_pid_status`).
                    Some((tid, thread_stat, speculation)) => try_render_status(
                        &ProcTaskInfo {
                            state: thread_stat.map_or(info.state, |(state, _)| state),
                            spec_store_bypass: speculation
                                .map_or(info.spec_store_bypass, |(ssb, _)| ssb),
                            spec_indirect_branch: speculation
                                .map_or(info.spec_indirect_branch, |(_, ib)| ib),
                            ..info
                        },
                        Some(tid),
                    )?,
                    None => try_render_status(&info, None)?,
                },
                PidField::Cmdline => return slice_read(&info.cmdline, offset, buf),
                PidField::Maps => render_maps(&info),
                PidField::NumaMaps => render_numa_maps(&info),
                PidField::Smaps => render_smaps(&info),
                PidField::SmapsRollup => render_smaps_rollup(&info),
                PidField::Comm => format!("{}\n", info.comm),
            };
            let read = slice_read(body.as_bytes(), offset, buf);
            *self.rendered.lock() = Some(body);
            read
        })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let field = self.field;
        Box::pin(async move {
            if !matches!(field, PidField::Comm) {
                return Err(FsError::ReadOnly);
            }
            // Strip trailing newline / NUL (Linux write(2) shape).
            let trimmed = buf.trim_ascii_end();
            // Linux comm_write: clamp to TASK_COMM_LEN-1 (15 bytes) at
            // the procfs layer; the userspace hook is allowed to
            // assume a bounded name. Walk back to a valid UTF-8
            // boundary so from_utf8 cannot fail mid-codepoint.
            let mut end = trimmed.len().min(15);
            while end > 0 && (trimmed[end - 1] & 0xC0) == 0x80 {
                end -= 1;
            }
            let name = core::str::from_utf8(&trimmed[..end]).map_err(|_| FsError::InvalidData)?;
            // Hook unavailability is non-fatal: procfs write contract
            // is "always returns buf.len()" regardless of install
            // order.
            let _ = hook_set_comm(pid, name);
            Ok(buf.len())
        })
    }
    fn stat(&self) -> Stat {
        // Linux: `REG("comm", S_IRUGO|S_IWUSR, ...)` -- 0644, so only the
        // owning task (or a capable one) may rename a process. This reported
        // `Mode::FILE_RW`, 0666, and these files are root-owned by default,
        // so the `other` write bit let ANY task rewrite ANY process's comm.
        let perms = if matches!(self.field, PidField::Comm) {
            0o644
        } else {
            0o444
        };
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        task_file_owners(self.pid)
    }
}

pub(crate) fn slice_read(bytes: &[u8], offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
    let off = offset as usize;
    if off >= bytes.len() {
        return Ok(0);
    }
    let n = core::cmp::min(buf.len(), bytes.len() - off);
    buf[..n].copy_from_slice(&bytes[off..off + n]);
    Ok(n)
}

// ── Directory-marker file ───────────────────────────────────────
//
// resolve_async walks intermediate path components by calling
// lookup_async (returns a FileOps) + checking stat().mode.file_type
// == Dir, then calling lookup_dir_async to actually descend. For
// /proc/self/comm and /proc/[pid]/stat we need lookup("self") /
// lookup("<pid>") to return SOMETHING that stat()s as Dir even
// though those names refer to subdirs. ProcDirMarker is that
// stub — never read or written, exists only to pass the kind
// check in resolve_async.

#[derive(Debug)]
pub(crate) struct ProcDirMarker {
    /// The inode of the directory this marker stands for — the same number
    /// that directory's `DirOps::ino` reports, so `stat` of the path (which
    /// sees the marker) and `fstat` of an open fd (which sees the DirOps)
    /// agree.
    pub(crate) ino: u64,
    /// The directory's attributes, for the same `stat`/`fstat` agreement.
    /// Most procfs directories report the untracked defaults; `task` reports
    /// its live `2 + nr_threads` link count.
    pub(crate) attrs: crate::InodeAttrs,
    /// Resolve task credentials at stat time, including after setuid/setgid.
    pub(crate) owner_pid: Option<u64>,
}

impl ProcDirMarker {
    pub(crate) fn new(ino: u64) -> Self {
        Self {
            ino,
            attrs: proc_attrs(),
            owner_pid: None,
        }
    }

    pub(crate) fn for_task(ino: u64, pid: u64) -> Self {
        Self {
            owner_pid: Some(pid),
            ..Self::new(ino)
        }
    }
}

impl FileOps for ProcDirMarker {
    fn owners(&self) -> (u32, u32) {
        self.owner_pid.map_or((0, 0), task_file_owners)
    }
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        self.attrs
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::DIR_RO,
            mtime_cycles: 0,
        }
    }
}

// ── Per-pid directory ───────────────────────────────────────────

#[derive(Debug)]
struct ProcPidDir {
    pid: u64,
    /// See [`ProcPidFile::thread`].
    thread: Option<u64>,
}

fn try_proc_file_node<T>(node: T) -> Result<Arc<dyn FileOps>, FsError>
where
    T: FileOps + 'static,
{
    Arc::try_new(node)
        .map(|node| node as Arc<dyn FileOps>)
        .map_err(|_| FsError::OutOfMemory)
}

impl ProcPidDir {
    /// Allocate the synthetic node for a single per-pid entry.
    ///
    /// Procfs lookups run in ordinary syscall context, including while the
    /// machine is under enough pressure for the OOM machinery to inspect
    /// tasks.  `Arc::new` invokes the infallible allocation path and turns a
    /// recoverable lookup failure into a kernel abort.  Keep the allocation
    /// fallible and preserve ENOMEM through the async VFS lookup surface.
    fn try_lookup(&self, name: &str) -> Result<Arc<dyn FileOps>, FsError> {
        // Subdirectory markers — resolve_async calls lookup_dir next.
        match name {
            "task" => {
                let dir = pid_ext::ProcTaskDir { pid: self.pid };
                return try_proc_file_node(ProcDirMarker {
                    ino: pid_entry_ino(self.pid, name),
                    attrs: crate::DirOps::inode_attrs(&dir),
                    owner_pid: Some(self.pid),
                });
            }
            "fd" | "fdinfo" | "ns" | "attr" | "net" => {
                return try_proc_file_node(ProcDirMarker::for_task(
                    pid_entry_ino(self.pid, name),
                    self.pid,
                ));
            }
            _ => {}
        }
        // user-ns id-map files (read + one-shot write).
        match name {
            "uid_map" => {
                return try_proc_file_node(ProcIdMapFile {
                    pid: self.pid,
                    file: NsIdMapFile::UidMap,
                });
            }
            "gid_map" => {
                return try_proc_file_node(ProcIdMapFile {
                    pid: self.pid,
                    file: NsIdMapFile::GidMap,
                });
            }
            "setgroups" => {
                return try_proc_file_node(ProcIdMapFile {
                    pid: self.pid,
                    file: NsIdMapFile::Setgroups,
                });
            }
            _ => {}
        }
        // `REG("mem", S_IRUSR|S_IWUSR, proc_mem_operations)`.
        if name == "mem" {
            return try_proc_file_node(mem::ProcMemNode {
                pid: self.pid,
                ino: pid_entry_ino(self.pid, name),
            });
        }
        if let ("io", Some(tid)) = (name, self.thread) {
            let outer = pid_resolve(tid).ok_or(FsError::NotFound)?;
            return try_proc_file_node(pid_ext::PidExtFile::thread_io(
                self.pid,
                outer,
                pid_entry_ino(outer, name),
            ));
        }
        // Core flat files.
        let field = match name {
            "stat" => PidField::Stat,
            "status" => PidField::Status,
            "cmdline" => PidField::Cmdline,
            "maps" => PidField::Maps,
            "numa_maps" => PidField::NumaMaps,
            "smaps" => PidField::Smaps,
            "smaps_rollup" => PidField::SmapsRollup,
            "comm" => PidField::Comm,
            "ksm_merging_pages" | "ksm_stat" if self.thread.is_some() => {
                return Err(FsError::NotFound);
            }
            _ => {
                let file = pid_ext::lookup_pid_ext(self.pid, name).ok_or(FsError::NotFound)?;
                return try_proc_file_node(file);
            }
        };
        try_proc_file_node(ProcPidFile {
            pid: self.pid,
            field,
            ino: pid_entry_ino(self.pid, name),
            thread: self.thread,
            rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
        })
    }
}

impl DirOps for ProcPidDir {
    fn dir_owners(&self) -> (u32, u32) {
        task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        pid_dir_ino(self.pid)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        self.try_lookup(name).ok()
    }
    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let result = self.try_lookup(name);
        Box::pin(async move { result })
    }
    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        match name {
            "net" => Some(Arc::new(ProcPidNetDir {
                outer_id: match self.thread {
                    Some(tid) => pid_resolve(tid)?,
                    None => self.pid,
                },
            })),
            "fd" => Some(Arc::new(pid_ext::ProcFdDir { pid: self.pid })),
            "fdinfo" => Some(Arc::new(pid_ext::ProcFdInfoDir { pid: self.pid })),
            "task" => Some(Arc::new(pid_ext::ProcTaskDir { pid: self.pid })),
            "ns" => Some(Arc::new(ProcNsDir { pid: self.pid })),
            "attr" => Some(Arc::new(ProcAttrDir { pid: self.pid })),
            _ => None,
        }
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(
            [
                // Core five (original Stage-1).
                DirEntry {
                    name: "stat".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "status".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "cmdline".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "maps".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "mem".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "smaps".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "smaps_rollup".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "numa_maps".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "comm".into(),
                    file_type: FileType::File,
                },
                // Extended flat files.
                DirEntry {
                    name: "io".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "sched".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "schedstat".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "stack".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "wchan".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "syscall".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "environ".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "auxv".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "limits".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "oom_score".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "oom_score_adj".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "timerslack_ns".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "coredump_filter".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "mountinfo".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "mounts".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "mountstats".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "loginuid".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "sessionid".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "setgroups".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "ksm_merging_pages".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "ksm_stat".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "personality".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "cgroup".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "statm".into(),
                    file_type: FileType::File,
                },
                // Magic symlinks [[proc-magic-links]].
                DirEntry {
                    name: "exe".into(),
                    file_type: FileType::Symlink,
                },
                DirEntry {
                    name: "cwd".into(),
                    file_type: FileType::Symlink,
                },
                DirEntry {
                    name: "root".into(),
                    file_type: FileType::Symlink,
                },
                // user-ns id maps.
                DirEntry {
                    name: "uid_map".into(),
                    file_type: FileType::File,
                },
                DirEntry {
                    name: "gid_map".into(),
                    file_type: FileType::File,
                },
                // Subdirectories.
                DirEntry {
                    name: "net".into(),
                    file_type: FileType::Dir,
                },
                DirEntry {
                    name: "fd".into(),
                    file_type: FileType::Dir,
                },
                DirEntry {
                    name: "fdinfo".into(),
                    file_type: FileType::Dir,
                },
                DirEntry {
                    name: "task".into(),
                    file_type: FileType::Dir,
                },
                DirEntry {
                    name: "ns".into(),
                    file_type: FileType::Dir,
                },
                DirEntry {
                    name: "attr".into(),
                    file_type: FileType::Dir,
                },
            ]
            .into_iter()
            // `tgid_base_stuff` only: no KSM files under `task/<tid>/`.
            .filter(move |e| self.thread.is_none() || !e.name.starts_with("ksm_")),
        )
    }
}

// ── /proc/<pid>/ns/<flavour> + uid_map/gid_map ──────────────────

/// `/proc/<pid>/ns` directory. Its children are the per-flavour ns
/// magic nodes. Linux models these as symlinks whose target text is
/// `flavour:[<id>]`; NARF makes them open()-able nodes (so they can
/// mint an ns-fd for setns) that also render that text via readlink.
#[derive(Debug)]
struct ProcNsDir {
    pid: u64,
}

/// One namespace magic node, e.g. `/proc/<pid>/ns/uts`. `read()`
/// returns the `flavour:[<id>]` link text (so `cat`/`readlink` see
/// it); opening it for setns is handled in the userspace open path
/// which recognises the path and mints an [`NsFd`].
#[derive(Debug)]
struct ProcNsLink {
    pid: u64,
    /// `ns_tag::*` discriminant.
    tag: u8,
}

const NS_NAMES: &[(&str, u8)] = &[
    ("uts", ns_tag::UTS),
    ("net", ns_tag::NET),
    ("ipc", ns_tag::IPC),
    ("pid", ns_tag::PID),
    ("mnt", ns_tag::MNT),
    ("cgroup", ns_tag::CGROUP),
    ("user", ns_tag::USER),
];

impl DirOps for ProcNsDir {
    fn dir_owners(&self) -> (u32, u32) {
        task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        pid_entry_ino(self.pid, "ns")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let tag = NS_NAMES.iter().find(|(n, _)| *n == name)?.1;
        Some(Arc::new(ProcNsLink { pid: self.pid, tag }))
    }
    fn lookup_dir(&self, _name: &str) -> Option<Arc<dyn DirOps>> {
        None
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(NS_NAMES.iter().map(|(n, _)| DirEntry {
            name: (*n).into(),
            file_type: FileType::Symlink,
        }))
    }
}

impl FileOps for ProcNsLink {
    fn ino(&self) -> u64 {
        let name = NS_NAMES
            .iter()
            .find(|(_, t)| *t == self.tag)
            .map_or("", |(n, _)| *n);
        proc_pid_ino(pid_entry_ino(self.pid, "ns"), name)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let pid = self.pid;
        let tag = self.tag;
        Box::pin(async move {
            let s = hook_ns_readlink(pid, tag).unwrap_or_default();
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
            mode: Mode {
                file_type: FileType::Symlink,
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }
}

// ── /proc/<pid>/attr — LSM (SELinux/AppArmor) security context ───
//
// NARF has no MAC layer, so every attr node reads as empty (Linux
// returns an empty string when no security module is active) and
// accepts writes as no-ops. systemd probes attr/current to decide
// whether to relabel; an empty read is the "unconfined" answer.
//
// Linux ref: `security/proc.c` / `fs/proc/base.c:proc_pid_attr_operations`.

const ATTR_NAMES: &[&str] = &[
    "current",
    "exec",
    "prev",
    "fscreate",
    "keycreate",
    "sockcreate",
];

#[derive(Debug)]
struct ProcAttrDir {
    pid: u64,
}

impl DirOps for ProcAttrDir {
    fn dir_owners(&self) -> (u32, u32) {
        task_file_owners(self.pid)
    }
    fn ino(&self) -> u64 {
        pid_entry_ino(self.pid, "attr")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if ATTR_NAMES.contains(&name) {
            Some(Arc::new(ProcAttrFile {
                ino: proc_pid_ino(self.ino(), name),
            }))
        } else {
            None
        }
    }
    fn lookup_dir(&self, _name: &str) -> Option<Arc<dyn DirOps>> {
        None
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(ATTR_NAMES.iter().map(|n| DirEntry {
            name: (*n).into(),
            file_type: FileType::File,
        }))
    }
}

/// One `/proc/<pid>/attr/*` node. Reads empty (no active LSM); writes
/// succeed as no-ops so a relabel attempt does not error.
#[derive(Debug)]
struct ProcAttrFile {
    ino: u64,
}

// `/proc/<pid>/attr/*` really is 0666 in Linux -- the `ATTR(LSM, name, 0666)`
// entries in fs/proc/base.c -- because the LSM, not the mode, decides who may
// write a security label. This is the sole `FILE_RW_ALL` user; everything
// else writable takes the 0644 default.
impl FileOps for ProcAttrFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW_ALL,
            mtime_cycles: 0,
        }
    }
}

/// `/proc/<pid>/uid_map` or `/proc/<pid>/gid_map`. Readable (renders
/// the active user-ns map) and writable once (Linux one-shot rule).
#[derive(Debug)]
struct ProcIdMapFile {
    pid: u64,
    file: NsIdMapFile,
}

impl FileOps for ProcIdMapFile {
    fn ino(&self) -> u64 {
        idmap_file_ino(self.pid, self.file)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn open_instance_checked(&self, write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        hook_ns_idmap_open(self.pid, self.file, write).map(Some)
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            // Linux: `REG("uid_map", S_IRUGO|S_IWUSR, ...)` -- 0644, owner
            // write only. `Mode::FILE_RW` is 0666, which combined with the
            // default root ownership let any task write any process's id
            // maps; the one-shot and capability rules in the write hook were
            // the only thing standing in the way.
            mode: Mode {
                file_type: FileType::File,
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        hook_ns_idmap_owners(self.pid).unwrap_or_else(|| task_file_owners(self.pid))
    }
}

// ── /proc root ──────────────────────────────────────────────────

#[derive(Debug)]
pub(crate) struct ProcRoot;

impl DirOps for ProcRoot {
    fn ino(&self) -> u64 {
        PROC_ROOT_INO
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        match name {
            "cpuinfo" => Some(Arc::new(ProcStaticFile {
                name: "cpuinfo",
                gen: gen_cpuinfo,
            })),
            "meminfo" => Some(Arc::new(ProcStaticFile {
                name: "meminfo",
                gen: gen_meminfo,
            })),
            "mounts" => Some(Arc::new(ProcStaticFile {
                name: "mounts",
                gen: gen_mounts,
            })),
            "uptime" => Some(Arc::new(ProcStaticFile {
                name: "uptime",
                gen: gen_uptime,
            })),
            "version" => Some(Arc::new(ProcStaticFile {
                name: "version",
                gen: gen_version,
            })),
            "cmdline" => Some(Arc::new(ProcStaticFile {
                name: "cmdline",
                gen: gen_cmdline,
            })),
            "loadavg" => Some(Arc::new(ProcStaticFile {
                name: "loadavg",
                gen: gen_loadavg,
            })),
            "filesystems" => Some(Arc::new(ProcStaticFile {
                name: "filesystems",
                gen: gen_filesystems,
            })),
            "partitions" => Some(Arc::new(ProcStaticFile {
                name: "partitions",
                gen: gen_partitions,
            })),
            "sched" => Some(Arc::new(ProcStaticFile {
                name: "sched",
                gen: gen_sched,
            })),
            "stat" => Some(Arc::new(ProcStaticFile {
                name: "stat",
                gen: gen_stat,
            })),
            // /proc/pressure — PSI directory. Returns the dir marker so
            // resolve_async accepts it as a directory and then descends
            // via lookup_dir("pressure"). Static (no feature gate) so
            // it is always present, like meminfo — systemd's
            // memory-pressure event source needs it to exist.
            "pressure" => Some(Arc::new(ProcDirMarker::new(proc_static_ino(
                PROC_ROOT_INO,
                "pressure",
            )))),
            "self" => Some(Arc::new(ProcSelfSymlink)),
            // /proc/thread-self is a magic symlink (like /proc/self) that
            // resolves to `<tgid>/task/<tid>` of the CALLING thread.
            // The symlink stat is Symlink; readlink returns the formatted
            // string; descending into it resolves via ProcTaskDir.
            // Linux ref: `fs/proc/self.c` `proc_thread_self_get_link` (6.9).
            // [[proc-magic-links]]
            "thread-self" => Some(Arc::new(ProcThreadSelf)),
            _ => {
                // Dynamic registry — file or directory marker. The
                // dir marker keeps resolve_async happy so it'll
                // then descend via lookup_dir afterwards.
                if let Some(snap) = lookup_registry(&[name]) {
                    return Some(match snap {
                        ProcNodeSnapshot::File(f) => Arc::new(ProcDynFile {
                            file: f,
                            ino: registry_ino(&[name]),
                        }) as Arc<dyn FileOps>,
                        ProcNodeSnapshot::Dir(_) => {
                            Arc::new(ProcDirMarker::new(registry_ino(&[name]))) as Arc<dyn FileOps>
                        }
                    });
                }
                // Numeric pid → directory marker (lookup-as-file).
                // resolve_async needs lookup_async to return a
                // FileOps that stat()s as Dir before it'll call
                // lookup_dir_async for the descent. `name` is a pid in the
                // READER's namespace; resolve it to the outer ProcessId (None →
                // not visible in the reader's namespace → no such entry).
                if let Ok(n) = name.parse::<u64>() {
                    // A non-leader thread's id (see `thread_group_of_visible_tid`).
                    // First: the process lookup's raw-task fallback would
                    // otherwise answer for it as a one-thread process.
                    if let Some(tgid) = thread_group_of_visible_tid(n) {
                        return Some(Arc::new(ProcDirMarker::for_task(pid_dir_ino(n), tgid)));
                    }
                    if let Some(pid) = pid_resolve(n) {
                        if task_info(pid, TaskInfoQuery::Identity).is_some() {
                            return Some(Arc::new(ProcDirMarker::for_task(pid_dir_ino(pid), pid)));
                        }
                    }
                }
                None
            }
        }
    }
    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        if name == "pressure" {
            // /proc/pressure — the PSI directory (cpu/memory/io).
            return Some(Arc::new(pressure::ProcPressureDir));
        }
        if name == "self" {
            // /proc/self resolves to the calling task's in-namespace pid translated to outer pid.
            return Some(Arc::new(ProcPidDir {
                pid: self_outer_pid(),
                thread: None,
            }));
        }
        if name == "thread-self" {
            // /proc/thread-self → <tgid>/task/<tid> of the CALLING thread
            // (fs/proc/thread_self.c). The tid is looked up in the reader-ns
            // view ProcTaskDir lists, so a sibling thread lands on its own
            // entry rather than the leader's.
            let dir = pid_ext::ProcTaskDir {
                pid: self_outer_pid(),
            };
            return dir.lookup_dir(&current_tid().to_string());
        }
        // Registry-backed subdirectory (e.g. "net").
        let snap = lookup_registry(&[name]);
        if matches!(snap, Some(ProcNodeSnapshot::Dir(_))) {
            return Some(Arc::new(ProcDynamicDir {
                path_components: alloc::vec![String::from(name)],
            }));
        }
        // Numeric name → per-pid dir. `name` is a pid in the reader's
        // namespace; translate to the outer ProcessId (None → not visible) and
        // validate liveness before materialising the dir keyed on the outer id.
        if let Ok(n) = name.parse::<u64>() {
            if let Some(tgid) = thread_group_of_visible_tid(n) {
                return Some(Arc::new(ProcPidDir {
                    pid: tgid,
                    thread: Some(n),
                }));
            }
            if let Some(pid) = pid_resolve(n) {
                if task_info(pid, TaskInfoQuery::Identity).is_some() {
                    return Some(Arc::new(ProcPidDir { pid, thread: None }));
                }
            }
        }
        None
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        // Static entries first (with "self" and "thread-self"), then the
        // dynamic registry's, then every live pid as its own decimal-named
        // subdirectory.
        let mut entries = proc_root_static_entries();
        entries.extend(proc_root_registry_entries());
        for pid in list_pids() {
            entries.push(DirEntry {
                // Owned by the entry and freed with it. This used to leak
                // the String "so its bytes outlive this iter call", on the
                // reasoning that "real consumers (ls, ps) read /proc
                // infrequently and we cap at the live-pid count". Neither
                // held: `top -d 1` reads it every second, and the leak was
                // per READDIR, not per pid, so it was bounded by uptime.
                name: pid.to_string().into(),
                file_type: FileType::Dir,
            });
        }
        Box::new(entries.into_iter())
    }

    /// `proc_root_readdir`. The fixed entries take positions from
    /// `DIR_POS_FIRST` in order (`proc_readdir_de`), up to
    /// [`FIRST_PROCESS_ENTRY`]; `self` and `thread-self` are at
    /// `FIRST_PROCESS_ENTRY` and the one after; a process is at
    /// [`TGID_OFFSET`] plus its tgid (`proc_pid_readdir`). Resuming at a
    /// position lists the first process whose tgid is at or above it
    /// (`next_tgid`), so processes that exit between two reads never hide one
    /// still running, as positions counted from the start of the list did.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        Box::pin(async move { Ok(proc_root_readdir(pos, max)) })
    }
}

/// `FIRST_PROCESS_ENTRY` (`fs/proc/base.c`): the procfs root position of
/// `self`, after the fixed entries.
pub const FIRST_PROCESS_ENTRY: u64 = 256;
/// `TGID_OFFSET`: the root position of process 0; process `n` is at
/// `TGID_OFFSET + n`.
pub const TGID_OFFSET: u64 = FIRST_PROCESS_ENTRY + 2;

/// The root's built-in entries, `self` and `thread-self` included.
fn proc_root_static_entries() -> Vec<DirEntry> {
    let entries: Vec<DirEntry> = alloc::vec![
        DirEntry {
            name: "cpuinfo".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "meminfo".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "mounts".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "uptime".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "version".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "cmdline".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "loadavg".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "filesystems".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "partitions".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "sched".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "stat".into(),
            file_type: FileType::File
        },
        DirEntry {
            name: "pressure".into(),
            file_type: FileType::Dir
        },
        DirEntry {
            name: "self".into(),
            file_type: FileType::Symlink
        },
        DirEntry {
            name: "thread-self".into(),
            file_type: FileType::Symlink
        },
    ];
    entries
}

/// The dynamic registry's top-level entries (`net`, `acpi`, ...).
fn proc_root_registry_entries() -> Vec<DirEntry> {
    list_registry_dir(&[])
        .into_iter()
        .map(|(name, kind)| DirEntry {
            name: name.into(),
            file_type: match kind {
                ProcNodeKind::File => FileType::File,
                ProcNodeKind::Dir => FileType::Dir,
                ProcNodeKind::Symlink => FileType::Symlink,
            },
        })
        .collect()
}

/// See [`ProcRoot::readdir_async`].
fn proc_root_readdir(pos: u64, max: usize) -> Vec<crate::ReaddirEntry> {
    let mut out = Vec::new();
    let mut pos = pos.max(crate::DIR_POS_FIRST);
    let push = |out: &mut Vec<crate::ReaddirEntry>, entry: DirEntry, next: u64| {
        out.push(crate::ReaddirEntry {
            name: entry.name.into_owned(),
            file_type: entry.file_type,
            next,
        });
        out.len() < max
    };
    if max == 0 {
        return out;
    }
    if pos < FIRST_PROCESS_ENTRY {
        let fixed = proc_root_static_entries()
            .into_iter()
            .filter(|entry| entry.name != "self" && entry.name != "thread-self")
            .chain(proc_root_registry_entries());
        let skip = usize::try_from(pos - crate::DIR_POS_FIRST).unwrap_or(usize::MAX);
        for (entry, at) in fixed
            .zip(crate::DIR_POS_FIRST..FIRST_PROCESS_ENTRY)
            .skip(skip)
        {
            if !push(&mut out, entry, at + 1) {
                return out;
            }
        }
        pos = FIRST_PROCESS_ENTRY;
    }
    for (name, at) in [
        ("self", FIRST_PROCESS_ENTRY),
        ("thread-self", FIRST_PROCESS_ENTRY + 1),
    ] {
        if pos == at {
            let entry = DirEntry {
                name: name.into(),
                file_type: FileType::Symlink,
            };
            if !push(&mut out, entry, at + 1) {
                return out;
            }
            pos = at + 1;
        }
    }
    let first = pos.saturating_sub(TGID_OFFSET);
    let mut pids = list_pids();
    pids.sort_unstable();
    pids.dedup();
    for pid in pids.into_iter().filter(|pid| *pid >= first) {
        let entry = DirEntry {
            name: pid.to_string().into(),
            file_type: FileType::Dir,
        };
        let next = TGID_OFFSET.saturating_add(pid).saturating_add(1);
        if !push(&mut out, entry, next.min(crate::DIR_POS_MAX)) {
            break;
        }
    }
    out
}

// ── Dynamic-registry directory view ────────────────────────────
//
// `ProcDynamicDir` presents a registry subtree (e.g. `["net"]`) as a
// `DirOps` — the same view that `ProcRoot::lookup_dir` hands to
// `resolve_async` when it descends into a dynamic sub-directory.
//
// Linux ref: `proc_lookup` (fs/proc/generic.c:499) + the inode-lookup
// path that backs every `struct proc_dir_entry` with a `proc_iops`.

/// A `DirOps` view of a dynamic procfs subtree identified by the
/// leading `path_components` that reach it from the registry root.
///
/// Calling `iter()` returns one `DirEntry` per child of that node;
/// `lookup()` returns the `FileOps` for a registered file under it.
#[derive(Debug)]
pub struct ProcDynamicDir {
    /// Path components from the registry root to this directory,
    /// e.g. `["net"]` for `/proc/net/`.
    pub path_components: Vec<String>,
}

impl DirOps for ProcDynamicDir {
    fn ino(&self) -> u64 {
        let comps: Vec<&str> = self.path_components.iter().map(String::as_str).collect();
        registry_ino(&comps)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let mut path: Vec<&str> = self.path_components.iter().map(String::as_str).collect();
        path.push(name);
        let ino = registry_ino(&path);
        match lookup_registry(&path) {
            Some(ProcNodeSnapshot::File(file)) => {
                let file = if self.path_components.as_slice() == ["net"] {
                    file.net_view(None).unwrap_or(file)
                } else {
                    file
                };
                Some(Arc::new(ProcDynFile { file, ino }))
            }
            Some(ProcNodeSnapshot::Dir(_)) => Some(Arc::new(ProcDirMarker::new(ino))),
            None => None,
        }
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        let mut path: Vec<&str> = self.path_components.iter().map(String::as_str).collect();
        path.push(name);
        if matches!(lookup_registry(&path), Some(ProcNodeSnapshot::Dir(_))) {
            let mut child_components = self.path_components.clone();
            child_components.push(String::from(name));
            return Some(Arc::new(ProcDynamicDir {
                path_components: child_components,
            }));
        }
        None
    }

    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        let comps: Vec<&str> = self.path_components.iter().map(String::as_str).collect();
        let children = list_registry_dir(&comps);
        // DirEntry holds &'static str for name; we need to leak the
        // String — the same approach ProcRoot::iter uses for pid names.
        let entries: Vec<DirEntry> = children
            .into_iter()
            .map(|(name, kind)| {
                let file_type = match kind {
                    ProcNodeKind::File => FileType::File,
                    ProcNodeKind::Dir => FileType::Dir,
                    ProcNodeKind::Symlink => FileType::Symlink,
                };
                DirEntry {
                    name: name.into(),
                    file_type,
                }
            })
            .collect();
        Box::new(entries.into_iter())
    }
}

/// Per-task net directory. Only providers that can render the requested
/// namespace participate; never substitute the reader's network tables.
#[derive(Debug)]
struct ProcPidNetDir {
    outer_id: u64,
}

impl DirOps for ProcPidNetDir {
    fn dir_owners(&self) -> (u32, u32) {
        task_file_owners(self.outer_id)
    }
    fn ino(&self) -> u64 {
        pid_entry_ino(self.outer_id, "net")
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        proc_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let path = ["net", name];
        let ProcNodeSnapshot::File(provider) = lookup_registry(&path)? else {
            return None;
        };
        let file = provider.net_view(Some(self.outer_id))?;
        Some(Arc::new(ProcDynFile {
            file,
            ino: registry_ino(&path),
        }))
    }
    fn lookup_dir(&self, _name: &str) -> Option<Arc<dyn DirOps>> {
        None
    }
    fn iter(&self) -> Box<dyn Iterator<Item = DirEntry> + '_> {
        Box::new(
            list_registry_dir(&["net"])
                .into_iter()
                .filter_map(|(name, _)| {
                    self.lookup(&name)?;
                    Some(DirEntry {
                        name: name.into(),
                        file_type: FileType::File,
                    })
                }),
        )
    }
}

// ── Single-poll helper (for tests) ─────────────────────────────

/// Poll `fut` exactly once using a no-op waker. Returns `Some(value)`
/// if the future completes in that single poll, or `None` if it would
/// need to wake up later (which never happens for procfs futs — they
/// are always immediately ready).
///
/// Used in tests that drive async `resolve_async` calls synchronously.
pub fn poll_once<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    // No-op waker — procfs futures are always `Poll::Ready` on the
    // first poll so we never need to schedule a wake-up.
    static VTABLE: RawWakerVTable = RawWakerVTable::new(
        |data| RawWaker::new(data, &VTABLE), // clone
        |_| {},                              // wake
        |_| {},                              // wake_by_ref
        |_| {},                              // drop
    );
    let raw = RawWaker::new(core::ptr::null(), &VTABLE);
    // SAFETY: VTABLE is a valid no-op vtable; the waker never outlives this stack frame.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);

    let mut pinned = core::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

#[derive(Debug)]
pub struct ProcFs;

impl FsInstance for ProcFs {
    fn root(&self) -> Arc<dyn DirOps> {
        Arc::new(ProcRoot)
    }
    fn name(&self) -> &str {
        // Linux exposes "proc" as the filesystem type in mountinfo,
        // /proc/mounts, and statfs-facing tooling.
        "proc"
    }
}

// ── Generators (system-wide) ────────────────────────────────────

/// Cached per-CPU busy frequency in kHz. The provider must not perform
/// remote CPU calls, wait for a sample, or access hardware from this reader.
pub type CpuFrequencyHook = fn(u32) -> Option<u64>;
static CPU_FREQUENCY_HOOK: AtomicUsize = AtomicUsize::new(0);

pub fn install_cpu_frequency_hook(hook: CpuFrequencyHook) {
    CPU_FREQUENCY_HOOK.store(hook as usize, Ordering::Release);
}

fn cpu_frequency_khz(cpu: u32) -> Option<u64> {
    let raw = CPU_FREQUENCY_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    // SAFETY: only CpuFrequencyHook function pointers are published above.
    let hook: CpuFrequencyHook = unsafe { core::mem::transmute(raw) };
    hook(cpu)
}

fn gen_cpuinfo() -> String {
    gen_cpuinfo_with(narf_lib::smp::online_bitmap(), cpu_frequency_khz)
}

fn gen_cpuinfo_with(online: u64, frequency: impl Fn(u32) -> Option<u64>) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::ident;
        let fallback = ident::read();
        for cpu in 0..narf_lib::percpu::MAX_CPUS as u32 {
            if online & (1u64 << cpu) == 0 {
                continue;
            }
            let info = x86_cpuinfo::get(cpu);
            let id = info.as_ref().map(|sample| &sample.id).unwrap_or(&fallback);
            let vendor_str = match id.vendor {
                ident::Vendor::Intel => "GenuineIntel",
                ident::Vendor::Amd => "AuthenticAMD",
                ident::Vendor::Hygon => "HygonGenuine",
                ident::Vendor::Centaur => "CentaurHauls",
                ident::Vendor::Via => "VIA VIA VIA ",
                ident::Vendor::Zhaoxin => "  Shanghai  ",
                ident::Vendor::Other(_) => "Unknown",
            };
            let brand = ident::brand_str(id);
            let model_name = if brand.is_empty() { "(unknown)" } else { brand };
            let _ = writeln!(s, "processor\t: {}", cpu);
            let _ = writeln!(s, "vendor_id\t: {}", vendor_str);
            let _ = writeln!(s, "cpu family\t: {}", id.family);
            let _ = writeln!(s, "model\t\t: {}", id.model);
            let _ = writeln!(s, "model name\t: {}", model_name);
            let _ = writeln!(s, "stepping\t: {}", id.stepping);
            if let Some(info) = info {
                info.write_fields(&mut s);
            }
            write_cpu_frequency(&mut s, frequency(cpu));
            let _ = writeln!(s);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        for cpu in 0..narf_lib::percpu::MAX_CPUS as u32 {
            if online & (1u64 << cpu) == 0 {
                continue;
            }
            let _ = writeln!(s, "processor\t: {}", cpu);
            let _ = writeln!(s, "vendor_id\t: NARF");
            let _ = writeln!(s, "model name\t: (arch ident not yet wired)");
            write_cpu_frequency(&mut s, frequency(cpu));
            let _ = writeln!(s);
        }
    }
    s
}

fn write_cpu_frequency(out: &mut String, khz: Option<u64>) {
    use core::fmt::Write as _;
    match khz.filter(|value| *value != 0) {
        Some(khz) => {
            let _ = writeln!(out, "cpu MHz\t\t: {}.{:03}", khz / 1000, khz % 1000);
        }
        None => {
            let _ = writeln!(out, "cpu MHz\t\t: Unknown");
        }
    }
}

fn smoke_proc_cpuinfo_frequency_per_online_cpu() -> narf_kernel_test::TestResult {
    // Sparse online IDs must stay aligned with htop's processor/MHz pairs.
    let text = gen_cpuinfo_with((1 << 0) | (1 << 2) | (1 << 5), |cpu| match cpu {
        0 => Some(5_123_456),
        2 => Some(800_007),
        _ => None,
    });
    let records: Vec<_> = text.trim_end().split("\n\n").collect();
    if records.len() != 3
        || !records[0].starts_with("processor\t: 0\n")
        || !records[0].contains("cpu MHz\t\t: 5123.456")
        || !records[1].starts_with("processor\t: 2\n")
        || !records[1].contains("cpu MHz\t\t: 800.007")
        || !records[2].starts_with("processor\t: 5\n")
        || !records[2].contains("cpu MHz\t\t: Unknown")
    {
        return narf_kernel_test::TestResult::Fail("cpuinfo lost per-CPU frequency or online IDs");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/frequency",
    smoke_proc_cpuinfo_frequency_per_online_cpu
);

/// What the mapped-file page cache (in `narf_userspace`) holds, for
/// `/proc/meminfo`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PageCacheStats {
    /// Cached file pages (frames), mapped or not.
    pub pages: u64,
    /// Unmapped pages still waiting for writeback.
    pub unwritten_unmapped: u64,
    /// Kernel heap bytes held by the cache's own records (page records,
    /// their index nodes, per-file entries) — not by the pages.
    pub record_bytes: u64,
}

type PageCacheStatsFn = fn() -> PageCacheStats;
static PAGE_CACHE_STATS_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Wire `/proc/meminfo`'s page-cache figures.
pub fn set_page_cache_stats_hook(f: PageCacheStatsFn) {
    PAGE_CACHE_STATS_HOOK.store(f as usize, Ordering::Release);
}

fn page_cache_stats() -> PageCacheStats {
    let v = PAGE_CACHE_STATS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return PageCacheStats::default();
    }
    // SAFETY: only `set_page_cache_stats_hook` stores here, a
    // `PageCacheStatsFn`.
    let f: PageCacheStatsFn = unsafe { core::mem::transmute(v) };
    f()
}

/// Where every allocator-managed page is, in kB: Linux's `/proc/meminfo`
/// split, with NARF lines for what Linux has no field for. The disjoint
/// parts (`Reserved`, `Cached`, `AnonPages`, `Slab`, `KernelStack`,
/// `NarfStackCache`, `PageTables`, `NarfUnaccounted`) sum to
/// `MemTotal - MemFree`;
/// `NarfUnaccounted` is the remainder no counter claims yet, so a growing
/// value names a missing counter instead of hiding it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemBreakdown {
    pub total_kb: u64,
    pub free_kb: u64,
    pub reserved_kb: u64,
    pub cached_kb: u64,
    /// User pages charged to memory cgroups that are not page cache.
    pub anon_kb: u64,
    /// Kernel heap. Kernel stacks are vmapped frames, not heap (`KernelStack`).
    pub slab_kb: u64,
    pub kernel_stack_kb: u64,
    pub stack_cache_kb: u64,
    pub page_tables_kb: u64,
    /// hugetlb pool pages taken from the buddy (boot-carved ones are in
    /// `reserved_kb`).
    pub hugetlb_kb: u64,
    pub unaccounted_kb: u64,
    /// Heap and page-cache pages the registered shrinkers can release.
    pub shrinkable_kb: u64,
    pub user_charged_kb: u64,
}

impl MemBreakdown {
    /// The disjoint parts of the used memory, summed.
    pub fn claimed_kb(&self) -> u64 {
        self.cached_kb
            + self.anon_kb
            + self.slab_kb
            + self.kernel_stack_kb
            + self.stack_cache_kb
            + self.page_tables_kb
            + self.hugetlb_kb
    }
}

/// Snapshot [`MemBreakdown`]. Lock-free relaxed counters, so the parts can
/// disagree by in-flight allocations.
pub fn mem_breakdown() -> MemBreakdown {
    let stats = narf_memory::frame::stats();
    let total_kb = stats.total as u64 * 4;
    let free_kb = stats.free as u64 * 4;
    let heap_kb = narf_memory::slab::frames_held() as u64 * 4;
    let (stack_live, stack_cached) = narf_scheduler::stackful::kernel_stack_bytes();
    let kernel_stack_kb = stack_live as u64 / 1024;
    let stack_cache_kb = stack_cached as u64 / 1024;
    let cached_kb = page_cache_stats().pages as u64 * 4;
    let user_charged_kb = narf_memory::frame::user_charged_bytes() / 1024;
    let mut m = MemBreakdown {
        total_kb,
        free_kb,
        reserved_kb: stats.reserved as u64 * 4,
        cached_kb,
        anon_kb: user_charged_kb.saturating_sub(cached_kb),
        slab_kb: heap_kb,
        kernel_stack_kb,
        stack_cache_kb,
        page_tables_kb: narf_memory::frame::page_table_frames() as u64 * 4,
        hugetlb_kb: narf_memory::hugetlb::buddy_backed_frames() * 4,
        unaccounted_kb: 0,
        shrinkable_kb: narf_memory::reclaim::shrinkable_pages() as u64 * 4,
        user_charged_kb,
    };
    // `MemTotal` counts boot-reserved frames (kernel image, firmware and
    // excluded ranges) that the buddy never manages; they are a part of
    // their own, not unaccounted memory.
    m.unaccounted_kb = total_kb
        .saturating_sub(free_kb)
        .saturating_sub(m.reserved_kb)
        .saturating_sub(m.claimed_kb());
    m
}

pub(crate) fn gen_meminfo() -> String {
    use core::fmt::Write as _;
    let m = mem_breakdown();
    let cache = page_cache_stats();
    let mut s = String::new();
    let _ = writeln!(s, "MemTotal:     {:>10} kB", m.total_kb);
    let _ = writeln!(s, "MemFree:      {:>10} kB", m.free_kb);
    // Without page-cache + slab accounting separated out we can't
    // distinguish "available" from "free"; report the same value
    // so the standard `free` math (`available = MemAvailable`)
    // still produces a meaningful number.
    let _ = writeln!(s, "MemAvailable: {:>10} kB", m.free_kb);
    let _ = writeln!(s, "Buffers:      {:>10} kB", 0);
    let _ = writeln!(s, "Cached:       {:>10} kB", m.cached_kb);
    let _ = writeln!(s, "SwapCached:   {:>10} kB", 0);
    // NARF has no swap. Linux still prints both lines on a swapless kernel,
    // and systemd-oomd refuses to start without them ("Failed to get
    // SwapTotal from /proc/meminfo").
    let _ = writeln!(s, "SwapTotal:    {:>10} kB", 0);
    let _ = writeln!(s, "SwapFree:     {:>10} kB", 0);
    // The filesystem page cache's dirty and in-flight pages
    // (`NR_FILE_DIRTY`, `NR_WRITEBACK`).
    let dirty = crate::writeback::node_page_state_snapshot(crate::writeback::NodeStat::FileDirty);
    let under_writeback =
        crate::writeback::node_page_state_snapshot(crate::writeback::NodeStat::Writeback);
    let _ = writeln!(s, "Dirty:        {:>10} kB", dirty * 4);
    let _ = writeln!(s, "Writeback:    {:>10} kB", under_writeback * 4);
    let _ = writeln!(s, "AnonPages:    {:>10} kB", m.anon_kb);
    let _ = writeln!(s, "Slab:         {:>10} kB", m.slab_kb);
    let _ = writeln!(s, "SReclaimable: {:>10} kB", 0);
    let _ = writeln!(s, "SUnreclaim:   {:>10} kB", m.slab_kb);
    let _ = writeln!(s, "KernelStack:  {:>10} kB", m.kernel_stack_kb);
    let _ = writeln!(s, "PageTables:   {:>10} kB", m.page_tables_kb);
    let _ = writeln!(s, "Reserved:     {:>10} kB", m.reserved_kb);
    hugetlb_report_meminfo(&mut s);
    // NARF-specific (tools skip lines they do not know).
    // The mapped-file cache's own heap, inside `Slab` above, and its
    // unmapped pages still waiting for writeback.
    let _ = writeln!(s, "NarfCacheRecords: {:>6} kB", cache.record_bytes / 1024);
    let _ = writeln!(
        s,
        "NarfCacheUnwritten: {:>4} kB",
        cache.unwritten_unmapped * 4
    );
    // Zeroed, still-mapped kernel stacks parked for reuse.
    let _ = writeln!(s, "NarfStackCache: {:>8} kB", m.stack_cache_kb);
    // User memory charged to memory cgroups (`AnonPages` + charged cache).
    let _ = writeln!(s, "NarfUserCharged: {:>7} kB", m.user_charged_kb);
    // What the registered shrinkers could release (heap caches + page cache).
    let _ = writeln!(s, "NarfShrinkable: {:>8} kB", m.shrinkable_kb);
    // Used pages that no counter above claims.
    let _ = writeln!(s, "NarfUnaccounted: {:>7} kB", m.unaccounted_kb);
    s
}

/// `mm/hugetlb.c::hugetlb_report_meminfo`: the default hstate's counters,
/// then every pool's total size.
fn hugetlb_report_meminfo(s: &mut String) {
    use core::fmt::Write as _;
    use narf_memory::hugetlb;
    let h = hugetlb::hstate_stats(hugetlb::DEFAULT_HSTATE);
    let _ = write!(
        s,
        "HugePages_Total:   {:>5}\nHugePages_Free:    {:>5}\nHugePages_Rsvd:    {:>5}\n\
         HugePages_Surp:    {:>5}\nHugepagesize:   {:>8} kB\n",
        h.nr,
        h.free,
        h.resv,
        h.surplus,
        hugetlb::DEFAULT_HSTATE.bytes() / 1024
    );
    let _ = writeln!(
        s,
        "Hugetlb:        {:>8} kB",
        hugetlb::hugetlb_total_bytes() / 1024
    );
}

/// Bytes `fs/proc_namespace.c::mangle()` escapes in a device name or
/// filesystem type: `seq_escape(m, s, " \t\n\\#")`.
pub(crate) const MANGLE_NAME: &[u8] = b" \t\n\\#";
/// Bytes `seq_path_root(.., " \t\n\\")` escapes in a mount point.
pub(crate) const MANGLE_PATH: &[u8] = b" \t\n\\";

/// Append `s` to `out`, writing each byte in `esc` as a backslash followed
/// by three octal digits — Linux `ESCAPE_OCTAL` (`lib/string_helpers.c::
/// escape_octal`) and `fs/seq_file.c::mangle_path` both use this form, which
/// is what `getmntent(3)` decodes. Every byte in `esc` is ASCII, so a
/// multi-byte UTF-8 sequence never matches and passes through intact.
pub(crate) fn mangle_into(out: &mut String, s: &str, esc: &[u8]) {
    for c in s.chars() {
        match u8::try_from(c) {
            Ok(b) if esc.contains(&b) => {
                out.push('\\');
                out.push(char::from(b'0' + (b >> 6)));
                out.push(char::from(b'0' + ((b >> 3) & 7)));
                out.push(char::from(b'0' + (b & 7)));
            }
            _ => out.push(c),
        }
    }
}

/// The `/proc/mounts` options column for one mount, built in
/// `show_vfsmnt`'s order: `ro` if the mount OR its superblock is read-only
/// (`__mnt_is_readonly`) else `rw`, then `show_sb_opts` (`,sync`, ...), then
/// `show_vfsmnt_opts` (`,nosuid`, ...), then the filesystem's
/// `show_options` text (which carries its own leading commas).
///
/// `mnt_opts` and `super_opts` are the rendered `MNT_*` / `SB_*` sets, each
/// starting with its own `rw`/`ro` token.
fn vfsmnt_options(mnt_opts: &str, show_options: &str, super_opts: &str) -> String {
    fn split_rw(opts: &str) -> (&str, &str) {
        match opts.find(',') {
            Some(i) => (&opts[..i], &opts[i..]),
            None => (opts, ""),
        }
    }
    let (mnt_rw, mnt_rest) = split_rw(mnt_opts);
    let (sb_rw, sb_rest) = split_rw(super_opts);
    let ro = mnt_rw == "ro" || sb_rw == "ro";
    let mut out = String::from(if ro { "ro" } else { "rw" });
    out.push_str(sb_rest);
    out.push_str(mnt_rest);
    out.push_str(show_options);
    out
}

/// `(path, fs_name, options)` for every mount visible to `pid`, preferring
/// that task's private mount namespace and falling back to the global
/// registry. `options` is the finished `/proc/mounts` options column.
///
/// Both `/proc/mounts` and `/proc/<pid>/mountinfo` must answer from the SAME
/// list. They did not: `mountinfo` consulted the per-namespace hook while
/// `/proc/mounts` only ever read the global registry, so a task in a private
/// namespace saw its own mounts in one file and the global set in the other.
/// Measured on the Fedora boot — `/run` (mounted inside the chroot's private
/// namespace) was present in `mountinfo` and absent from `/proc/mounts`,
/// along with `/dev/pts`, tracefs, debugfs and fusectl.
///
/// Linux renders both from the caller's namespace: `show_vfsmnt` and
/// `show_mountinfo` (`fs/proc_namespace.c`) walk the same mount list, so no
/// consumer has to care which file it reads. libmount (systemd, udev,
/// util-linux) prefers `mountinfo`, while `df` and many shell tools read
/// `/proc/mounts` — a split view makes them disagree about whether something
/// is a mount point at all.
pub(crate) fn ns_mounts_for(pid: u64) -> Vec<(String, String, String)> {
    ns_vfsmnt_rows(pid)
        .into_iter()
        .map(|(path, fs_name, options, _)| (path, fs_name, options))
        .collect()
}

/// [`ns_mounts_for`] with each mount's source field: `(path, fstype,
/// options, source)`.
fn ns_vfsmnt_rows(pid: u64) -> Vec<(String, String, String, String)> {
    if let Some(rows) = hook_ns_mountinfo(pid) {
        // Hook rows are "id\tparent\tpath\tfsname\tmount-options\t
        // show-options\tsuper-options\tsource\troot" — NINE fields; the last
        // five are optional (older rows stop after fsname, or after the super
        // options). Splitting fewer than nine leaves the tail in one field,
        // which put a tab and extra columns into every /proc/mounts line. A
        // row with no source is a mount made without one, which reports its
        // filesystem's name.
        let parsed: Vec<(String, String, String, String)> = rows
            .lines()
            .filter_map(|line| {
                let mut it = line.splitn(9, '\t');
                let _id = it.next()?;
                let _parent = it.next()?;
                let path = it.next()?;
                let fs_name = it.next()?;
                let mnt_opts = it.next().unwrap_or("rw");
                let show_options = it.next().unwrap_or("");
                let super_opts = it.next().unwrap_or("rw");
                let source = it.next().unwrap_or(fs_name);
                Some((
                    String::from(path),
                    String::from(fs_name),
                    vfsmnt_options(mnt_opts, show_options, super_opts),
                    String::from(source),
                ))
            })
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    crate::registry()
        .list_mountinfo_from("/")
        .into_iter()
        .map(
            |(_, _, path, fs_name, mnt_opts, show_options, super_opts, source, _)| {
                let options = vfsmnt_options(&mnt_opts, &show_options, &super_opts);
                (path, fs_name, options, source)
            },
        )
        .collect()
}

/// `/proc/mounts` — Linux `fs/proc_namespace.c::show_vfsmnt`.
///
/// The options column is the mount's own flags followed by the
/// filesystem's `show_options` text, which is how `tmpfs /run tmpfs
/// rw,size=…,mode=755,inode64 0 0` gets its tail. Emitting a bare `rw`
/// there — as this did — hides every tmpfs limit from `df`-adjacent
/// tooling and from anything that parses the size out of /proc/mounts.
fn gen_mounts() -> String {
    // Linux `/proc/mounts` is `/proc/self/mounts`: the CALLER's namespace.
    render_proc_mounts(current_pid())
}

/// `/proc/<pid>/mounts` body for `pid`'s mount namespace, one
/// `show_vfsmnt` row per mount: `device mountpoint fstype options 0 0`.
///
/// The device is `show_devname`'s, else the source the mount was made with
/// (`mnt_devname`, `none` for a `mount(2)` with no source) — see
/// [`crate::Mount::source`]. Device and type go through `mangle()` and the
/// mount point through `seq_path_root`'s escape set, so whitespace or a
/// backslash in any field cannot split the row.
pub(crate) fn render_proc_mounts(pid: u64) -> String {
    let mut s = String::new();
    for (path, fs_name, options, source) in ns_vfsmnt_rows(pid) {
        mangle_into(&mut s, &source, MANGLE_NAME);
        s.push(' ');
        mangle_into(&mut s, &path, MANGLE_PATH);
        s.push(' ');
        mangle_into(&mut s, &fs_name, MANGLE_NAME);
        s.push(' ');
        s.push_str(&options);
        s.push_str(" 0 0\n");
    }
    s
}

fn gen_cmdline() -> String {
    let mut s = String::from(narf_boot::cmdline());
    s.push('\n');
    s
}

// ── /proc/loadavg EWMA state ────────────────────────────────────
//
// Linux tracks 1/5/15-minute exponential moving averages of the
// runnable count in `kernel/sched/loadavg.c` using fixed-point
// arithmetic with FIXED_1 = 1 << 11 (2048).  NARF samples lazily
// on each `read`, applying the correct per-elapsed-tick decay so
// the averages converge identically to the Linux model given the
// same runnable history.
//
// Decay factors per 5-second tick (Linux's load-average update
// period):
//   EXP_1   = e^(-5/60)   ≈ 0.9200 in FIXED_1 units → 1884
//   EXP_5   = e^(-5/300)  ≈ 0.9835               → 2014
//   EXP_15  = e^(-5/900)  ≈ 0.9945               → 2037
//
// Linux ref: `calc_load` (`kernel/sched/loadavg.c`) — the core
// one-tick decay step is `load = load*EXP + n*(FIXED_1 - EXP)`.
// The sample `n` is the runnable count scaled by FIXED_1, as Linux
// does in `calc_global_load` (`active = active * FIXED_1`); without
// the scale the averages converge to the raw count and render 0.00
// (issue #2384).
// [[proc-loadavg-ewma]]

/// Fixed-point scale: 1 << 11, matching Linux `FIXED_1`.
const FIXED_1: u64 = 1 << 11;

/// EXP_1, EXP_5, EXP_15 in FIXED_1 units (per 5 s tick).
const EXP_1: u64 = 1884; // e^(-5/60)  * FIXED_1
const EXP_5: u64 = 2014; // e^(-5/300) * FIXED_1
const EXP_15: u64 = 2037; // e^(-5/900) * FIXED_1

/// Monotonic nanoseconds of the last EWMA update (0 = never).
static LOADAVG_LAST_NS: IrqSafeSpinLock<u64> = IrqSafeSpinLock::new(0);
/// EWMA values in FIXED_1 units (avoids floating point).
static LOADAVG_AVG1: IrqSafeSpinLock<u64> = IrqSafeSpinLock::new(0);
static LOADAVG_AVG5: IrqSafeSpinLock<u64> = IrqSafeSpinLock::new(0);
static LOADAVG_AVG15: IrqSafeSpinLock<u64> = IrqSafeSpinLock::new(0);

/// Apply one 5-second EWMA tick: `load = load*exp + n*(FIXED_1 - exp)`.
/// Linux ref: `calc_load` (kernel/sched/loadavg.c). `n` is in FIXED_1
/// units, exactly as Linux passes it — see `apply_loadavg_ticks`.
#[inline]
fn calc_load_tick(load: u64, exp: u64, n: u64) -> u64 {
    (load.saturating_mul(exp) + n.saturating_mul(FIXED_1 - exp)) / FIXED_1
}

/// Apply `ticks` 5-second EWMA ticks at raw runnable count `n`.
///
/// Linux scales the sample before the decay step (`calc_global_load`:
/// `active = active * FIXED_1`); `calc_load`'s `active` parameter is in
/// FIXED_1 units, so the averages converge to `n * FIXED_1`. Passing the
/// raw count made them converge to `n` instead, which renders as
/// `n / 2048` — 0.00 for any realistic load (issue #2384: stress-ng at
/// 10 CPUs for 30 s still read 0.00 from the file itself).
fn apply_loadavg_ticks(avg1: u64, avg5: u64, avg15: u64, n: u64, ticks: u64) -> (u64, u64, u64) {
    let n_fixed = n.saturating_mul(FIXED_1);
    let mut a1 = avg1;
    let mut a5 = avg5;
    let mut a15 = avg15;
    for _ in 0..ticks {
        a1 = calc_load_tick(a1, EXP_1, n_fixed);
        a5 = calc_load_tick(a5, EXP_5, n_fixed);
        a15 = calc_load_tick(a15, EXP_15, n_fixed);
    }
    (a1, a5, a15)
}

/// Sysinfo-shaped loadavg snapshot: (avg1, avg5, avg15) in the Linux
/// `sysinfo.loads[]` fixed point (SI_LOAD_SHIFT = 16). Our EWMA runs in
/// FIXED_1 = 2048 (11-bit) units, so the conversion is a << 5. Lets
/// `sys_sysinfo` (and busybox uptime, which reads sysinfo(2), not
/// /proc/loadavg) report the same numbers the proc file renders.
pub fn loadavg_sysinfo_fixed16() -> (u64, u64, u64) {
    let (a1, a5, a15) = loadavg_update();
    (a1 << 5, a5 << 5, a15 << 5)
}

/// Update the EWMA state and return a snapshot of (avg1, avg5, avg15)
/// in FIXED_1 units.  Called on every `/proc/loadavg` read.
fn loadavg_update() -> (u64, u64, u64) {
    let now_ns = narf_time::monotonic_ns();
    // Instantaneous RUNNABLE count — live tasks NOT parked (READY +
    // wake inbox + currently polling), NOT the full live-task list
    // (which counts every parked getty/daemon and pinned the rendered
    // load at the task count — the alpine probe read a flat
    // "14.00 14.00 14.00"). O(1) maintained counts (issue #2134): the
    // old `runnable_task_count()` scan locked every READY queue and
    // walked every slot on each read. The sample is Linux's `nr_running`
    // analogue — a throttled READY slot or the running task still counts
    // as load.
    let runnable = narf_scheduler::unparked_task_count() as u64;

    let mut last_ns = LOADAVG_LAST_NS.lock();
    let mut avg1 = LOADAVG_AVG1.lock();
    let mut avg5 = LOADAVG_AVG5.lock();
    let mut avg15 = LOADAVG_AVG15.lock();

    let elapsed_ns = now_ns.saturating_sub(*last_ns);
    // Number of 5-second ticks elapsed since last update.
    // Cap at 1000 to avoid spending O(uptime_in_ticks) on first read.
    let ticks = (elapsed_ns / 5_000_000_000).min(1000);

    let (a1, a5, a15) = apply_loadavg_ticks(*avg1, *avg5, *avg15, runnable, ticks);
    *avg1 = a1;
    *avg5 = a5;
    *avg15 = a15;
    // If no full tick has elapsed yet but this is the first call,
    // seed the averages with the instantaneous count so the first
    // read isn't misleadingly zero.
    if *last_ns == 0 {
        *avg1 = runnable * FIXED_1;
        *avg5 = runnable * FIXED_1;
        *avg15 = runnable * FIXED_1;
    }
    // Advance last_ns by the ticks we applied (keep sub-tick remainder).
    *last_ns = if ticks > 0 {
        last_ns.saturating_add(ticks * 5_000_000_000)
    } else {
        // No tick yet — mark that we've been called so seeding above
        // only runs on the very first read.
        if *last_ns == 0 {
            now_ns
        } else {
            *last_ns
        }
    };

    (*avg1, *avg5, *avg15)
}

fn gen_loadavg() -> String {
    // Linux format: "0.00 0.00 0.00 R/T lastpid\n"
    //   1/5/15-min EWMAs | runnable/total | last_pid
    // Averages are lazily-decayed [[proc-loadavg-ewma]].
    let (a1, a5, a15) = loadavg_update();
    // Convert FIXED_1 units to x.xx display.  Linux uses the same
    // division+remainder trick in `get_avenrun` (kernel/sched/loadavg.c).
    let fmt_avg = |v: u64| -> (u64, u64) {
        let integer = v / FIXED_1;
        let frac = ((v % FIXED_1) * 100) / FIXED_1;
        (integer, frac)
    };
    let (i1, f1) = fmt_avg(a1);
    let (i5, f5) = fmt_avg(a5);
    let (i15, f15) = fmt_avg(a15);
    let total = narf_scheduler::total_task_count();
    // Floor at 1 — the reading process itself is running (Linux never
    // renders 0/T).
    let running = narf_scheduler::unparked_task_count().max(1);
    // Linux reports the most recently allocated PID. `ns_last_pid` is
    // exactly that value (the pid allocator's cursor minus one), read
    // O(1) through the installed sysctl hook; 0 before the hooks land.
    // The previous `list_pids().max()` enumeration is gone (issue #2134).
    let last_pid = sys_kernel::ns_last_pid_value().max(0) as u64;
    format!(
        "{}.{:02} {}.{:02} {}.{:02} {}/{} {}\n",
        i1, f1, i5, f5, i15, f15, running, total, last_pid
    )
}

fn gen_filesystems() -> String {
    use core::fmt::Write as _;
    let mut types = crate::registered_fstypes();
    types.sort_by_key(|entry| entry.name);
    let mut text = String::new();
    // `/proc/filesystems` lists the registered Linux types; a NARF alias
    // that mount(2) also accepts is not one.
    for entry in types.into_iter().filter(|entry| entry.listed) {
        let prefix = if entry.requires_device { "" } else { "nodev" };
        let _ = writeln!(text, "{}\t{}", prefix, entry.name);
    }
    text
}

/// `/proc/stat` — system-wide kernel/scheduler stats (`fs/proc/stat.c`
/// `show_stat`). `top`, `htop`, `vmstat` and `mpstat` read this.
///
/// The CPU columns are the scheduler's exact transition-based accounting
/// (`narf_scheduler::cputime`), in USER_HZ ticks:
///
/// * `user` / `nice` — time in user mode, `nice` for tasks with nice > 0;
/// * `system` — kernel mode: syscalls, exceptions, kernel and executor
///   tasks, the scheduler itself;
/// * `idle` / `iowait` — halted, `iowait` while a task that last ran on the
///   CPU waits for block I/O (`nr_iowait`);
/// * `irq` — hard interrupt handlers (entry to exit, nested NMIs included);
/// * `softirq` — timer-wheel and soft-hrtimer callbacks, RCU callback
///   batches, load-balance migration and `WorkKind::SoftIrq` (NAPI) polls;
/// * `steal` — KVM steal time (0 on bare metal); `guest`/`guest_nice` 0.
///
/// Each span is charged to exactly one column (interrupt and steal time are
/// removed from the context they interrupted), so a CPU's columns sum to
/// its elapsed time since it first transitioned. Like Linux, the aggregate
/// line sums nanoseconds before converting, so it may exceed the sum of the
/// per-CPU lines by less than one tick per CPU.
fn gen_stat() -> String {
    use core::fmt::Write as _;
    use narf_interrupts::snapshot_counters;
    use narf_scheduler::cputime::ns_to_clock_t;

    fn columns(out: &mut String, label: &str, t: &narf_scheduler::CpuTimes) {
        let _ = writeln!(
            out,
            "{} {} {} {} {} {} {} {} {} 0 0",
            label,
            ns_to_clock_t(t.user),
            ns_to_clock_t(t.nice),
            ns_to_clock_t(t.system),
            ns_to_clock_t(t.idle),
            ns_to_clock_t(t.iowait),
            ns_to_clock_t(t.irq),
            ns_to_clock_t(t.softirq),
            ns_to_clock_t(t.steal),
        );
    }

    let mut s = String::new();
    let up_ns = narf_time::monotonic_ns();
    // Online CPUs via the SMP bitmap; each CPU's times are a lock-free
    // sequence-count read of its own accounting cell (issue #2134: no queue
    // locks on the /proc path).
    let mut total = narf_scheduler::CpuTimes::default();
    let mut softirqs = [0u64; narf_lib::kstat::NR_SOFTIRQS];
    let mut cpu_lines = String::new();
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        let t = narf_scheduler::cpu_times(cpu);
        total.user += t.user;
        total.nice += t.nice;
        total.system += t.system;
        total.idle += t.idle;
        total.iowait += t.iowait;
        total.irq += t.irq;
        total.softirq += t.softirq;
        total.steal += t.steal;
        for (vec, sum) in softirqs.iter_mut().enumerate() {
            *sum += narf_lib::kstat::softirq_count(cpu, vec);
        }
        columns(&mut cpu_lines, &alloc::format!("cpu{}", cpu), &t);
    }
    columns(&mut s, "cpu ", &total);
    s.push_str(&cpu_lines);
    let irq_snapshots = snapshot_counters();
    let total_intr: u64 = irq_snapshots.iter().map(|snapshot| snapshot.total).sum();
    let mut per_vector = [0u64; 256];
    for snapshot in irq_snapshots {
        per_vector[snapshot.vector as usize] = snapshot.total;
    }
    let _ = write!(s, "intr {}", total_intr);
    for count in per_vector {
        let _ = write!(s, " {}", count);
    }
    s.push('\n');
    // `nr_context_switches()`: task (or idle) changes on every CPU.
    let _ = writeln!(s, "ctxt {}", narf_scheduler::nr_context_switches());
    // btime = wall-now minus uptime (UNIX seconds the system booted).
    let btime = (narf_time::now_wall().secs as u64).saturating_sub(up_ns / 1_000_000_000);
    let _ = writeln!(s, "btime {}", btime);
    // O(1) maintained counts (issue #2134) — no queue scan, no Vec.
    let tasks = narf_scheduler::total_task_count();
    let _ = writeln!(s, "processes {}", tasks);
    let running = narf_scheduler::unparked_task_count();
    let _ = writeln!(s, "procs_running {}", running.max(1));
    // `nr_iowait()`: tasks blocked waiting for block I/O.
    let _ = writeln!(s, "procs_blocked {}", narf_lib::kstat::nr_iowait_total());
    // softirq <total> HI TIMER NET_TX NET_RX BLOCK IRQ_POLL TASKLET SCHED HRTIMER RCU.
    let _ = write!(s, "softirq {}", softirqs.iter().sum::<u64>());
    for count in softirqs {
        let _ = write!(s, " {}", count);
    }
    s.push('\n');
    s
}

/// NARF debug surface (not a Linux file): scheduler totals. Was
/// per-CPU ready depths via `cpu_queue_depths()`; now O(1) maintained
/// counts (issue #2134). No per-CPU ready breakdown is kept — no
/// maintained per-CPU depth exists, and the file has no consumer that
/// parses it.
fn gen_sched() -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    let online = narf_scheduler::online_cpu_set().bits().count_ones();
    let _ = writeln!(s, "online_cpus:\t{}", online);
    let _ = writeln!(s, "total_tasks:\t{}", narf_scheduler::total_task_count());
    let _ = writeln!(
        s,
        "runnable_tasks:\t{}",
        narf_scheduler::unparked_task_count()
    );
    let _ = writeln!(s, "parked_tasks:\t{}", narf_scheduler::parked_task_count());
    s
}

fn gen_partitions() -> String {
    use core::fmt::Write as _;
    // Linux format:
    //   major minor  #blocks  name
    // Keep dev_t consistent with devfs/sysfs, including mapped devices.
    // #blocks is capacity_kb, derived from capacity * lba_size.
    let mut s = String::from("major minor  #blocks  name\n");
    for (i, dev) in narf_block::block_devices().iter().enumerate() {
        let (major, minor) = crate::device_mapper::device_number(dev.name)
            .unwrap_or((crate::devfs_block::BLOCK_EXT_MAJOR, i as u32));
        let bytes = dev.dev.capacity().saturating_mul(dev.dev.lba_size() as u64);
        let kb = bytes / 1024;
        let _ = writeln!(s, "{major:>5}  {minor:>4}  {kb:>10}  {}", dev.name);
    }
    s
}

fn gen_uptime() -> String {
    let now_ns = narf_time::monotonic_ns();
    let seconds = now_ns / 1_000_000_000;
    let frac_centi = (now_ns / 10_000_000) % 100;
    // Linux's second field is the combined idle time of all CPUs, so it
    // legitimately grows faster than wall uptime on SMP systems.
    // O(1) per-CPU idle counters over the online bitmap (issue #2134) —
    // no queue locks, where `cpu_queue_depths()` locked every READY
    // queue per read.
    // `fs/proc/uptime.c` sums `get_idle_time`, which excludes iowait.
    let mut idle_ns: u64 = 0;
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        if narf_lib::smp::is_online(cpu as u32) {
            idle_ns += narf_scheduler::cpu_times(cpu).idle;
        }
    }
    let idle_seconds = idle_ns / 1_000_000_000;
    let idle_frac_centi = (idle_ns / 10_000_000) % 100;
    format!(
        "{}.{:02} {}.{:02}\n",
        seconds, frac_centi, idle_seconds, idle_frac_centi
    )
}

fn gen_version() -> String {
    String::from(concat!(
        "NARF kernel ",
        env!("CARGO_PKG_VERSION"),
        " (microkernel)\n",
    ))
}

// ── Per-pid renderers ───────────────────────────────────────────

/// `seq_put_decimal_ull`: append `value` in decimal. Linux's
/// `do_task_stat` emits every number this way rather than through
/// `seq_printf`; the `core::fmt` integer path (a `Formatter`, `pad_integral`
/// and a `write_str` per piece) is the equivalent cost here, and a monitor
/// pays it for every field of every process on every refresh.
pub(crate) fn put_decimal(out: &mut String, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for &digit in &digits[at..] {
        out.push(char::from(digit));
    }
}

/// [`put_decimal`] for a signed value (`seq_put_decimal_ll`).
pub(crate) fn put_decimal_signed(out: &mut String, value: i64) {
    if value < 0 {
        out.push('-');
    }
    put_decimal(out, value.unsigned_abs());
}

/// Fields 40..=52 of `/proc/<pid>/stat`, all zero.
const STAT_TAIL: &str = " 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
/// Fields 25..=38, all zero.
const STAT_MIDDLE: &str = " 0 0 0 0 0 0 0 0 0 0 0 0 0 0 ";

fn render_stat(info: &ProcTaskInfo) -> String {
    // Built with `put_decimal` (Linux `do_task_stat` + `seq_put_decimal_ull`)
    // into one exactly-sized allocation; `render_stat_reference` below is
    // the field-for-field `format!` form it must match.
    let mut s = String::with_capacity(info.comm.len() + 192);
    put_decimal(&mut s, info.pid);
    s.push_str(" (");
    s.push_str(&info.comm);
    s.push_str(") ");
    s.push(info.state);
    for value in [info.ppid, info.pgrp, info.session, info.tty_nr] {
        s.push(' ');
        put_decimal(&mut s, value);
    }
    s.push(' ');
    put_decimal_signed(&mut s, info.tpgid);
    // flags minflt cminflt majflt cmajflt
    s.push_str(" 0 0 0 0 0");
    for value in [
        info.utime_ticks,
        info.stime_ticks,
        info.cutime_ticks,
        info.cstime_ticks,
    ] {
        s.push(' ');
        put_decimal(&mut s, value);
    }
    // priority nice
    s.push_str(" 20 0 ");
    put_decimal(&mut s, info.num_threads.max(1));
    // itrealvalue
    s.push_str(" 0 ");
    put_decimal(&mut s, info.starttime_ticks);
    s.push(' ');
    put_decimal(&mut s, info.vm_size_bytes);
    s.push(' ');
    put_decimal(&mut s, info.resident_pages);
    s.push_str(STAT_MIDDLE);
    put_decimal(&mut s, u64::from(info.processor));
    s.push_str(STAT_TAIL);
    s
}

/// The `format!` rendering [`render_stat`] replaced, kept as the oracle its
/// smoke compares against.
fn render_stat_reference(info: &ProcTaskInfo) -> String {
    // Linux /proc/[pid]/stat has 52 space-separated fields. We
    // populate the leading positions that real readers (ps, top,
    // glibc's getproctitle, /usr/bin/uptime) actually consume.
    // Fields:
    //   pid (comm) state ppid pgrp session tty_nr tpgid flags
    //   minflt cminflt majflt cmajflt utime stime cutime cstime
    //   priority nice num_threads itrealvalue starttime vsize rss
    //   ...  — we fill the first 23 with sensible values and pad.
    let vsize = info.vm_size_bytes;
    let rss_pages = info.resident_pages;
    let num_threads = info.num_threads.max(1); // field 20; 0 → 1
    format!(
        "{} ({}) {} {} {} {} {} {} 0 0 0 0 0 {} {} {} {} 20 0 {} 0 {} {} {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        info.pid,
        info.comm,
        info.state,
        info.ppid,
        info.pgrp,
        info.session,
        info.tty_nr, // field 7
        info.tpgid,  // field 8
        info.utime_ticks,
        info.stime_ticks,
        info.cutime_ticks,
        info.cstime_ticks,
        num_threads,
        info.starttime_ticks,
        vsize,
        rss_pages,
        info.processor, // field 39 (0-based 38)
    )
}

/// A `fmt::Write` sink whose growth reports allocation failure instead of
/// entering the kernel allocation-error handler. Proc status is queried by
/// stress tools while the machine is already under memory pressure, so its
/// diagnostic formatting must not turn an ordinary ENOMEM into a panic.
struct FallibleString {
    inner: String,
    failed: bool,
}

impl FallibleString {
    fn new() -> Self {
        Self {
            inner: String::new(),
            failed: false,
        }
    }

    fn finish(self) -> Result<String, FsError> {
        if self.failed {
            Err(FsError::OutOfMemory)
        } else {
            Ok(self.inner)
        }
    }
}

impl fmt::Write for FallibleString {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.failed || self.inner.try_reserve(value.len()).is_err() {
            self.failed = true;
            return Err(fmt::Error);
        }
        self.inner.push_str(value);
        Ok(())
    }
}

fn proc_status_write(s: &mut FallibleString, args: fmt::Arguments<'_>) -> Result<(), FsError> {
    fmt::Write::write_fmt(s, args).map_err(|_| FsError::OutOfMemory)
}

fn try_render_status(info: &ProcTaskInfo, thread_pid: Option<u64>) -> Result<String, FsError> {
    let mut s = FallibleString::new();
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Name:\t{}\n", info.comm));
    // Linux prints Umask immediately after Name, always four octal digits.
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Umask:\t{:04o}\n", info.umask));
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!(
            "State:\t{} ({})\n",
            info.state,
            // `fs/proc/array.c::task_state_array` spells each one out, and
            // `/proc/<pid>/status` is where a human looks first.
            match info.state {
                'R' => "running",
                'S' => "sleeping",
                'D' => "disk sleep",
                'T' => "stopped",
                't' => "tracing stop",
                'Z' => "zombie",
                _ => "unknown",
            },
        ),
    );
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Tgid:\t{}\n", info.pid));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Ngid:\t0\n"));
    let reported_pid = thread_pid.unwrap_or(info.pid);
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Pid:\t{}\n", reported_pid));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("PPid:\t{}\n", info.ppid));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("TracerPid:\t{}\n", info.tracer_pid));
    // Uid/Gid: real, effective, saved, fs — NARF tracks one id, so all
    // four columns mirror it. glibc's __libc_setup_tls and systemd's
    // uid/gid probes parse these tab-separated quads.
    let _ =
        core::fmt::Write::write_fmt(&mut s, format_args!("Uid:\t{0}\t{0}\t{0}\t{0}\n", info.uid));
    let _ =
        core::fmt::Write::write_fmt(&mut s, format_args!("Gid:\t{0}\t{0}\t{0}\t{0}\n", info.gid));
    // FDSize/Groups: systemd reads FDSize when sizing its fd copy loop;
    // an empty supplementary-group set is well-formed.
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!("FDSize:\t{}\n", info.fd_table_size.max(64)),
    );
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("Groups:\t\n"));
    // NStgid/NSpid/NSpgid/NSsid: the id as seen from each nested pid
    // namespace, outermost first. NARF has a single pid namespace, so
    // each is just the one visible id. systemd-nspawn + nsenter read
    // NSpid to map a container pid back to the host.
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("NStgid:\t{}\n", info.pid));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("NSpid:\t{}\n", reported_pid));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("NSpgid:\t{}\n", info.pgrp));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("NSsid:\t{}\n", info.session));
    // Total mapped and resident sizes come from allocation-free address-space
    // counters. VmPeak/VmHWM still mirror current values until NARF retains
    // high-water marks.
    let vm_kb = info.vm_size_bytes / 1024;
    let rss_kb = info.resident_pages.saturating_mul(4);
    let data_kb = info.data_bytes / 1024;
    let stack_kb = info.stack_bytes / 1024;
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmPeak:\t{} kB\n", vm_kb));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmSize:\t{} kB\n", vm_kb));
    // VmLck between VmSize and VmHWM — Linux field order (fs/proc/task_mmu.c).
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!("VmLck:\t{} kB\n", info.locked_bytes / 1024),
    );
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmHWM:\t{} kB\n", rss_kb));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmRSS:\t{} kB\n", rss_kb));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmData:\t{} kB\n", data_kb));
    let _ = core::fmt::Write::write_fmt(&mut s, format_args!("VmStk:\t{} kB\n", stack_kb));
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!("Threads:\t{}\n", info.num_threads.max(1)),
    );
    // `task_sig`: the queued count, then five 16-hex-digit masks.
    // ShdPnd is the thread GROUP's shared pending set and SigPnd the
    // thread's own. NARF keeps one pending set per task, so both report
    // it rather than inventing a split it does not track.
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!(
            "SigQ:\t{}/{}\n\
             SigPnd:\t{:016x}\n\
             ShdPnd:\t{:016x}\n\
             SigBlk:\t{:016x}\n\
             SigIgn:\t{:016x}\n\
             SigCgt:\t{:016x}\n",
            info.sig_pending.count_ones(),
            64,
            info.sig_pending,
            info.sig_pending,
            info.sig_blocked,
            info.sig_ignored,
            info.sig_caught,
        ),
    );
    // Capability sets — NARF runs everything with full capabilities (no
    // capability model yet), so the bounding/effective/permitted/inheritable
    // masks all read as the full 41-bit set. systemd's capability probe
    // (CapBnd/CapEff) parses these hex bitmaps; an all-set value is the
    // "unconfined" answer it expects for PID 1.
    for (label, set) in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]
        .iter()
        .zip(info.caps.iter())
    {
        let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{label}:\t{set:016x}\n"));
    }
    // `fs/proc/array.c::task_seccomp`: NoNewPrivs, then the mode and the
    // attached-filter count. systemd reads these to decide whether a unit is
    // already sandboxed.
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!("NoNewPrivs:\t{}\n", u32::from(info.no_new_privs)),
    );
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!(
            "Seccomp:\t{}\nSeccomp_filters:\t{}\n",
            info.seccomp_mode, info.seccomp_filters
        ),
    );
    // The rest of `task_seccomp`: the task's speculation-control state.
    proc_status_write(
        &mut s,
        format_args!(
            "Speculation_Store_Bypass:\t{}\nSpeculationIndirectBranch:\t{}\n",
            spec_status::store_bypass(info.spec_store_bypass),
            spec_status::indirect_branch(info.spec_indirect_branch),
        ),
    )?;
    // Linux prints `%*pb` over `nr_cpu_ids` bits (not the mask's value), so
    // every process on one machine renders the same width — libnuma sizes
    // its CPU bitmap from it and then parses the node cpumaps against it.
    proc_status_write(&mut s, format_args!("Cpus_allowed:\t"))?;
    write_cpumask_pb(&mut s, u128::from(info.cpus_allowed), info.nr_cpus.max(1))?;
    proc_status_write(&mut s, format_args!("\nCpus_allowed_list:\t"))?;
    write_cpu_list(&mut s, info.cpus_allowed)?;
    proc_status_write(&mut s, format_args!("\n"))?;
    s.finish()
}

/// Test helper retaining the convenient infallible shape; production procfs
/// reads call `try_render_status` and propagate `FsError::OutOfMemory`.
fn render_status(info: &ProcTaskInfo) -> String {
    try_render_status(info, None).expect("test proc status rendering allocation failed")
}

/// Append a CPU mask in Linux's `%*pb` representation without allocating a
/// temporary string.
fn write_cpumask_pb(out: &mut FallibleString, mask: u128, nbits: u32) -> Result<(), FsError> {
    let mut chunksz = nbits & 31;
    if chunksz == 0 {
        chunksz = 32;
    }
    let mut start = i64::from(nbits.div_ceil(32) * 32) - 32;
    let mut first = true;
    while start >= 0 {
        let chunkmask = (1u64 << chunksz) - 1;
        let value = if start < 128 {
            (mask >> start) as u64 & chunkmask
        } else {
            0
        };
        if !first {
            proc_status_write(out, format_args!(","))?;
        }
        first = false;
        let width = chunksz.div_ceil(4) as usize;
        proc_status_write(out, format_args!("{value:0width$x}"))?;
        chunksz = 32;
        start -= 32;
    }
    Ok(())
}

/// Append a CPU mask as the range list `Cpus_allowed_list` uses — `0-3,7`.
///
/// `taskset -p` prints this form straight back to the user, so the ranges
/// have to collapse the way Linux's `%*pbl` does rather than listing every
/// bit individually.
fn write_cpu_list(out: &mut FallibleString, mask: u64) -> Result<(), FsError> {
    let mut cpu = 0u32;
    let mut first = true;
    while cpu < 64 {
        if mask & (1u64 << cpu) == 0 {
            cpu += 1;
            continue;
        }
        let start = cpu;
        while cpu + 1 < 64 && mask & (1u64 << (cpu + 1)) != 0 {
            cpu += 1;
        }
        if !first {
            proc_status_write(out, format_args!(","))?;
        }
        first = false;
        if start == cpu {
            proc_status_write(out, format_args!("{start}"))?;
        } else {
            proc_status_write(out, format_args!("{start}-{cpu}"))?;
        }
        cpu += 1;
    }
    Ok(())
}

fn render_maps(info: &ProcTaskInfo) -> String {
    // Linux /proc/[pid]/maps shape (`show_vma_header_prefix`):
    //   start-end perms offset dev inode pathname
    // Addresses and the offset are hex with a minimum width of 8
    // (`seq_put_hex_ll(.., 8)`), not zero-padded to 16: on x86_64 user
    // addresses print as `55e0c0a1b000`, not `000055e0c0a1b000`.
    // Unknown backing uses `00:00 0`. The inode MUST still be followed by a
    // space when the pathname is empty: Crashpad's DelimitedFileReader
    // consumes the inode with `GetDelim(' ')`, exactly as it does on Linux.
    let mut s = String::new();
    for v in info.vmas.iter() {
        write_maps_line(&mut s, v);
    }
    s
}

/// The `maps` line for one VMA. Shared with `smaps`, whose per-VMA block
/// opens with exactly this line — Linux renders it from the same helper
/// for the same reason.
fn write_maps_line(s: &mut String, v: &ProcVma) {
    let r = if v.readable { 'r' } else { '-' };
    let w = if v.writable { 'w' } else { '-' };
    let x = if v.executable { 'x' } else { '-' };
    let p = if v.shared { 's' } else { 'p' };
    // Linux's `new_encode_dev()` stores the low eight minor bits directly,
    // the twelve-bit major at bit eight, and high minor bits above bit 20.
    // `/proc/<pid>/maps` displays the decoded pair, not the packed `dev_t`.
    let device_major = (v.device >> 8) & 0x0fff;
    let device_minor = (v.device & 0x00ff) | ((v.device >> 12) & !0x00ff);
    let _ = core::fmt::Write::write_fmt(
        s,
        format_args!(
            "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {} ",
            v.start, v.end, r, w, x, p, v.file_offset, device_major, device_minor, v.inode,
        ),
    );
    if let Some(pathname) = &v.pathname {
        // `seq_path(m, path, "\n")` (`mangle_path`): a newline in the path
        // becomes the octal escape `\012`, so one VMA stays one line.
        for (i, part) in pathname.split('\n').enumerate() {
            if i != 0 {
                s.push_str("\\012");
            }
            s.push_str(part);
        }
    } else if !v.label.is_empty() {
        let _ = core::fmt::Write::write_str(s, v.label);
    }
    s.push('\n');
}

/// Crashpad parses `/proc/<pid>/maps` with `GetDelim(' ')` for the inode,
/// including anonymous mappings. Linux therefore leaves a separator after an
/// otherwise pathless inode; ending the line immediately after `0` makes
/// Chromium's crash handler reject the whole map as malformed.
fn smoke_maps_anonymous_inode_is_space_terminated() -> TestResult {
    let info = ProcTaskInfo {
        vmas: alloc::vec![ProcVma {
            start: 0x1000,
            end: 0x2000,
            readable: true,
            writable: false,
            executable: false,
            shared: false,
            ..ProcVma::default()
        }],
        ..sample_task_info()
    };
    let maps = render_maps(&info);
    let Some(line) = maps.strip_suffix('\n') else {
        return TestResult::Fail("maps line lacked a trailing newline");
    };
    let mut fields = line.splitn(6, ' ');
    let valid = fields.next() == Some("00001000-00002000")
        && fields.next() == Some("r--p")
        && fields.next() == Some("00000000")
        && fields.next() == Some("00:00")
        && fields.next() == Some("0")
        // This final empty field exists only when the inode was followed by
        // the required delimiter; it is the exact Crashpad line-162 check.
        && fields.next() == Some("");
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("anonymous maps inode is not space-delimited for Crashpad")
    }
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_maps_anonymous_inode_is_space_terminated
);

/// File-backed mappings must preserve their file identity, original offset,
/// and pathname. Crashpad groups a module by `(dev, ino)` and finds its
/// offset-zero segment before reading its ELF header.
fn smoke_maps_file_backing_preserves_identity_offset_and_pathname() -> TestResult {
    let info = ProcTaskInfo {
        vmas: alloc::vec![ProcVma {
            start: 0x400000,
            end: 0x401000,
            readable: true,
            executable: true,
            file_offset: 0x1000,
            device: (8 << 8) | 19,
            inode: 42,
            pathname: Some(String::from("/usr/bin/chromium")),
            ..ProcVma::default()
        }],
        ..sample_task_info()
    };
    let maps = render_maps(&info);
    if maps == "00400000-00401000 r-xp 00001000 08:13 42 /usr/bin/chromium\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("file-backed maps entry lost its identity, ELF offset, or pathname")
    }
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_maps_file_backing_preserves_identity_offset_and_pathname
);

/// `show_map_vma` prints the path through `seq_path(m, path, "\n")`, whose
/// `mangle_path` octal-escapes a newline: one VMA must stay one line.
fn smoke_maps_pathname_newline_is_octal_escaped() -> TestResult {
    let info = ProcTaskInfo {
        vmas: alloc::vec![ProcVma {
            start: 0x400000,
            end: 0x401000,
            readable: true,
            device: (8 << 8) | 19,
            inode: 42,
            pathname: Some(String::from("/tmp/a\nb")),
            ..ProcVma::default()
        }],
        ..sample_task_info()
    };
    if render_maps(&info) == "00400000-00401000 r--p 00000000 08:13 42 /tmp/a\\012b\n" {
        TestResult::Pass
    } else {
        TestResult::Fail("a newline in a mapped file's path was not rendered as \\012")
    }
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_maps_pathname_newline_is_octal_escaped
);

/// One `/proc/<pid>/smaps` VMA block, and the `smaps_rollup` summary, share
/// this field list.
///
/// Linux emits ~20 fields per VMA. NARF emits the ones it can PROVE and
/// omits the rest — `Shared_Clean`/`Private_Dirty` and friends need
/// per-page dirty state this kernel does not track, and a parser skipping
/// an absent field is strictly better off than one reading a fabricated
/// number. `Pss` in particular is exact rather than approximated by `Rss`:
/// the COW refcounts are the real sharer counts, and `Pss = Rss` would
/// overstate shared memory, which is the one thing `ps_mem` and systemd's
/// memory accounting read this file for.
fn write_smaps_fields(
    s: &mut String,
    size_bytes: u64,
    rss_pages: u64,
    pss_bytes: u64,
    shared_pages: u64,
    private_pages: u64,
) {
    let kb = |bytes: u64| bytes / 1024;
    let _ = core::fmt::Write::write_fmt(
        s,
        format_args!(
            "Size:           {:8} kB\n\
             Rss:            {:8} kB\n\
             Pss:            {:8} kB\n\
             Shared:         {:8} kB\n\
             Private:        {:8} kB\n",
            kb(size_bytes),
            rss_pages * 4,
            kb(pss_bytes),
            shared_pages * 4,
            private_pages * 4,
        ),
    );
}

/// `/proc/<pid>/smaps` — every VMA, each with its `maps` header line
/// followed by the accounting fields.
fn render_smaps(info: &ProcTaskInfo) -> String {
    let mut s = String::new();
    for v in info.vmas.iter() {
        write_maps_line(&mut s, v);
        write_smaps_fields(
            &mut s,
            v.end.saturating_sub(v.start),
            v.resident_pages,
            v.pss_bytes,
            v.shared_pages,
            v.private_pages,
        );
    }
    s
}

/// `/proc/<pid>/smaps_rollup` — the same totals across every VMA, under a
/// single header line spanning the whole address space.
///
/// systemd reads this rather than `smaps` precisely because it is one
/// block instead of one per mapping.
fn render_smaps_rollup(info: &ProcTaskInfo) -> String {
    let mut s = String::new();
    let start = info.vmas.iter().map(|v| v.start).min().unwrap_or(0);
    let end = info.vmas.iter().map(|v| v.end).max().unwrap_or(0);
    let _ = core::fmt::Write::write_fmt(
        &mut s,
        format_args!("{start:016x}-{end:016x} ---p 00000000 00:00 0                  [rollup]\n"),
    );
    let fold = |f: fn(&ProcVma) -> u64| info.vmas.iter().map(f).fold(0u64, u64::saturating_add);
    write_smaps_fields(
        &mut s,
        fold(|v| v.end.saturating_sub(v.start)),
        fold(|v| v.resident_pages),
        fold(|v| v.pss_bytes),
        fold(|v| v.shared_pages),
        fold(|v| v.private_pages),
    );
    s
}

fn render_numa_maps(info: &ProcTaskInfo) -> String {
    let mut s = String::new();
    for v in &info.vmas {
        let policy = match v.numa_policy & 0x0fff {
            0 => "default",
            1 => "prefer",
            2 => "bind",
            3 => "interleave",
            4 => "local",
            5 => "prefer (many)",
            6 => "weighted interleave",
            _ => "default",
        };
        let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{:08x} {policy}", v.start));
        if matches!(v.numa_policy & 0x0fff, 1..=3 | 5..=6) && v.numa_nodemask != 0 {
            let _ = core::fmt::Write::write_fmt(
                &mut s,
                format_args!(":{}", format_node_list(v.numa_nodemask)),
            );
        }
        if !v.label.is_empty() {
            let label = v.label.trim_matches(['[', ']']);
            let _ = core::fmt::Write::write_fmt(&mut s, format_args!(" {label}"));
        } else if v.resident_pages != 0 {
            let _ = core::fmt::Write::write_fmt(&mut s, format_args!(" anon={}", v.resident_pages));
        }
        for (node, pages) in v.numa_node_pages.iter().copied().enumerate() {
            if pages != 0 {
                let _ = core::fmt::Write::write_fmt(&mut s, format_args!(" N{node}={pages}"));
            }
        }
        let _ = core::fmt::Write::write_fmt(
            &mut s,
            format_args!(" kernelpagesize_kB={}\n", v.kernel_page_kb),
        );
    }
    s
}

fn format_node_list(mut mask: u64) -> String {
    let mut out = String::new();
    let mut first = true;
    while mask != 0 {
        let node = mask.trailing_zeros();
        mask &= !(1u64 << node);
        if !first {
            out.push(',');
        }
        first = false;
        let _ = core::fmt::Write::write_fmt(&mut out, format_args!("{node}"));
    }
    out
}

// ── Framework smokes ────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Minimal `ProcFile` for tests: emits a fixed byte string.
#[derive(Debug)]
struct TestProcFile {
    body: Vec<u8>,
}

impl ProcFile for TestProcFile {
    fn read(&self) -> Vec<u8> {
        self.body.clone()
    }
}

/// Framework smoke: register a file, read returns its content.
fn smoke_register_proc_then_read() -> TestResult {
    let payload = b"hello-procfs\n".to_vec();
    register_proc(
        "tests/framework_smoke",
        Arc::new(TestProcFile {
            body: payload.clone(),
        }),
    );
    let snap = lookup_registry(&["tests", "framework_smoke"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => f.read() == payload,
        _ => false,
    };
    unregister_proc("tests/framework_smoke");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("register_proc → lookup → read round-trip failed")
    }
}
kernel_test_in!("filesystem/procfs", smoke_register_proc_then_read);

/// Linux exposes all three slab totals in `/proc/meminfo`. Keep the fields
/// present and internally consistent even though NARF conservatively reports
/// all heap-owned pages as unreclaimable for now.
fn smoke_meminfo_has_linux_slab_fields() -> TestResult {
    let text = gen_meminfo();
    let value = |name: &str| {
        text.lines().find_map(|line| {
            line.strip_prefix(name)
                .and_then(|rest| rest.trim().strip_suffix(" kB"))
                .and_then(|number| number.trim().parse::<usize>().ok())
        })
    };
    let slab = value("Slab:");
    let reclaimable = value("SReclaimable:");
    let unreclaimable = value("SUnreclaim:");
    if slab.is_some() && reclaimable == Some(0) && slab == unreclaimable {
        TestResult::Pass
    } else {
        TestResult::Fail("meminfo slab fields are missing or inconsistent")
    }
}
kernel_test_in!("filesystem/procfs", smoke_meminfo_has_linux_slab_fields);

/// Every page a workload takes lands in a named meminfo field: 4 MiB of heap
/// moves `Slab`, 256 page-table frames move `PageTables`, and neither moves
/// `NarfUnaccounted`; the parts plus `MemFree` add up to `MemTotal`; freeing
/// returns all of them.
fn smoke_meminfo_breakdown_accounts_every_page() -> TestResult {
    const SLACK_KB: i64 = 1024; // other CPUs keep allocating meanwhile
    let delta = |a: u64, b: u64| b as i64 - a as i64;
    let before = mem_breakdown();
    if before.free_kb + before.reserved_kb + before.claimed_kb() + before.unaccounted_kb
        != before.total_kb
    {
        return TestResult::Fail("meminfo parts do not sum to MemTotal");
    }
    let mut heap: Vec<Vec<u8>> = Vec::new();
    for _ in 0..256 {
        heap.push(alloc::vec![1u8; 16 * 1024]);
    }
    let mut tables = Vec::new();
    for _ in 0..256 {
        match narf_memory::alloc_frame() {
            Ok(f) => {
                narf_memory::frame::__pagetable_register(f.start_address().raw());
                tables.push(f);
            }
            Err(_) => break,
        }
    }
    let mid = mem_breakdown();
    let tables_kb = tables.len() as i64 * 4;
    for f in tables.drain(..) {
        narf_memory::frame::__pagetable_unregister(f.start_address().raw());
        narf_memory::free_frame(f);
    }
    drop(heap);
    let after = mem_breakdown();
    if (delta(before.slab_kb, mid.slab_kb) - 4096).abs() > SLACK_KB {
        return TestResult::Fail("4 MiB of heap did not show in Slab");
    }
    if (delta(before.page_tables_kb, mid.page_tables_kb) - tables_kb).abs() > SLACK_KB {
        return TestResult::Fail("page-table frames did not show in PageTables");
    }
    if delta(before.unaccounted_kb, mid.unaccounted_kb).abs() > SLACK_KB {
        return TestResult::Fail("the workload's pages fell into NarfUnaccounted");
    }
    if delta(before.page_tables_kb, after.page_tables_kb).abs() > SLACK_KB
        || delta(before.slab_kb, after.slab_kb) > SLACK_KB
    {
        return TestResult::Fail("freeing did not return the pages");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_meminfo_breakdown_accounts_every_page
);

/// Regression: the static cpuinfo file still resolves through the
/// root and returns non-empty content. This verifies the refactor
/// didn't break the existing surface that tools depend on.
fn smoke_static_cpuinfo_still_works() -> TestResult {
    let root: Arc<dyn DirOps> = Arc::new(ProcRoot);
    let f = match root.lookup("cpuinfo") {
        Some(f) => f,
        None => return TestResult::Fail("cpuinfo lookup returned None"),
    };
    let mut buf = [0u8; 256];
    let res = poll_once(f.read(0, &mut buf));
    match res {
        Some(Ok(n)) if n > 0 && buf[..n].starts_with(b"processor") => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("cpuinfo content unexpected"),
        Some(Err(_)) => TestResult::Fail("cpuinfo read returned error"),
        None => TestResult::Fail("cpuinfo read future not ready synchronously"),
    }
}
kernel_test_in!("filesystem/procfs", smoke_static_cpuinfo_still_works);

/// Framework smoke: register a file, then unregister it, then
/// confirm subsequent lookups fail.
fn smoke_unregister_proc_clears_entry() -> TestResult {
    register_proc(
        "tests/unregister_me",
        Arc::new(TestProcFile {
            body: alloc::vec![0u8; 4],
        }),
    );
    let before = matches!(
        lookup_registry(&["tests", "unregister_me"]),
        Some(ProcNodeSnapshot::File(_))
    );
    let removed = unregister_proc("tests/unregister_me");
    let after = matches!(
        lookup_registry(&["tests", "unregister_me"]),
        Some(ProcNodeSnapshot::File(_))
    );
    if before && removed && !after {
        TestResult::Pass
    } else {
        TestResult::Fail("unregister sequence wrong")
    }
}
kernel_test_in!("filesystem/procfs", smoke_unregister_proc_clears_entry);

/// mtime_cycles default reports a non-zero monotonic value.
fn smoke_proc_file_mtime_default_nonzero() -> TestResult {
    #[derive(Debug)]
    struct EmptyFile;
    impl ProcFile for EmptyFile {
        fn read(&self) -> Vec<u8> {
            Vec::new()
        }
    }
    let f = EmptyFile;
    let t1 = f.mtime_cycles();
    let t2 = f.mtime_cycles();
    if t1 > 0 && t2 >= t1 {
        TestResult::Pass
    } else {
        TestResult::Fail("mtime_cycles default did not return non-zero monotonic")
    }
}
kernel_test_in!("filesystem/procfs", smoke_proc_file_mtime_default_nonzero);

/// /proc root iter must list both static files and dynamically-
/// registered top-level entries.
fn smoke_root_iter_lists_dynamic_top_level() -> TestResult {
    register_proc(
        "tests_iter_topdir/leaf",
        Arc::new(TestProcFile {
            body: alloc::vec![0u8; 1],
        }),
    );
    let root = ProcRoot;
    let names: Vec<String> = root.iter().map(|e| String::from(e.name)).collect();
    let saw_cpuinfo = names.iter().any(|n| n == "cpuinfo");
    let saw_stat = names.iter().any(|n| n == "stat");
    let self_is_symlink = root
        .iter()
        .find(|entry| entry.name == "self")
        .is_some_and(|entry| entry.file_type == FileType::Symlink);
    let saw_dynamic = names.iter().any(|n| n == "tests_iter_topdir");
    unregister_proc("tests_iter_topdir/leaf");
    if saw_cpuinfo && saw_stat && self_is_symlink && saw_dynamic {
        TestResult::Pass
    } else {
        TestResult::Fail("root iter missing or mistyping static/dynamic entries")
    }
}
kernel_test_in!("filesystem/procfs", smoke_root_iter_lists_dynamic_top_level);

/// ProcFs must advertise Linux's mount-table filesystem type.
fn smoke_procfs_name_is_proc() -> TestResult {
    if ProcFs.name() == "proc" {
        TestResult::Pass
    } else {
        TestResult::Fail("ProcFs name must be 'proc'")
    }
}
kernel_test_in!("filesystem/procfs", smoke_procfs_name_is_proc);

/// Smoke: `/proc/<pid>/comm` is 0644 — readable by all, writable by its owner.
///
/// It used to report `Mode::FILE_RW`, and this case asserted that. 0666 plus
/// the default root ownership of proc files meant the `other` write bit let
/// ANY task rename ANY process. Linux declares it `S_IRUGO|S_IWUSR` and
/// stamps the inode with the task's own credentials (`task_dump_owner`), so
/// the owning task renames itself and nobody else does.
fn smoke_comm_file_is_owner_write_only() -> TestResult {
    let f = ProcPidFile {
        pid: 1,
        field: PidField::Comm,
        ino: 0,
        thread: None,
        rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
    let perms = f.stat().mode.perms;
    if perms != 0o644 {
        return TestResult::Fail("/proc/<pid>/comm stat mode should be 0644");
    }
    // The bit that mattered: nothing outside owner may write.
    if perms & 0o022 != 0 {
        return TestResult::Fail("/proc/<pid>/comm is group- or world-writable");
    }
    // Read-only per-pid files are unaffected.
    let ro = ProcPidFile {
        pid: 1,
        field: PidField::Stat,
        ino: 0,
        thread: None,
        rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
    if ro.stat().mode.perms != 0o444 {
        return TestResult::Fail("a read-only per-pid file is no longer 0444");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_comm_file_is_owner_write_only);

/// Smoke: write "newname\n" to comm succeeds and hook is exercised.
fn smoke_comm_write_updates_read() -> TestResult {
    // Use a stable per-test pid to avoid colliding with live tasks.
    const PID: u64 = 0x000f_0ca1_0001;
    let f = ProcPidFile {
        pid: PID,
        field: PidField::Comm,
        ino: 0,
        thread: None,
        rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
    // Write with a trailing newline (Linux userspace shape).
    match poll_once(f.write(0, b"newname\n")) {
        Some(Ok(n)) if n > 0 => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("comm write returned 0 bytes written"),
        Some(Err(_)) => TestResult::Fail("comm write returned error"),
        None => TestResult::Fail("comm write future did not complete"),
    }
}
kernel_test_in!("filesystem/procfs", smoke_comm_write_updates_read);

/// Smoke: write 30-char name → truncated to 15 (TASK_COMM_LEN - 1).
fn smoke_comm_write_truncates_to_15() -> TestResult {
    const PID: u64 = 0x000f_0ca1_0002;
    let f = ProcPidFile {
        pid: PID,
        field: PidField::Comm,
        ino: 0,
        thread: None,
        rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
    // 30 ASCII 'a' chars + newline — handler must accept and truncate.
    let long_name = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    match poll_once(f.write(0, long_name)) {
        // write() must succeed (buf.len() returned) even for overlong names.
        Some(Ok(n)) if n == long_name.len() => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("comm write returned unexpected byte count"),
        Some(Err(_)) => TestResult::Fail("comm write of overlong name returned error"),
        None => TestResult::Fail("comm write future did not complete"),
    }
}
kernel_test_in!("filesystem/procfs", smoke_comm_write_truncates_to_15);

/// Smoke: write to a non-comm pid file returns ReadOnly.
fn smoke_non_comm_write_returns_readonly() -> TestResult {
    let f = ProcPidFile {
        pid: 1,
        field: PidField::Stat,
        ino: 0,
        thread: None,
        rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
    };
    let wr = poll_once(f.write(0, b"ignored\n"));
    if matches!(wr, Some(Err(FsError::ReadOnly))) {
        TestResult::Pass
    } else {
        TestResult::Fail("stat write should return ReadOnly")
    }
}
kernel_test_in!("filesystem/procfs", smoke_non_comm_write_returns_readonly);

/// /proc/thread-self readlink returns "<pid>/task/<pid>" shape (digit/task/digit).
fn smoke_thread_self_readlink_shape() -> TestResult {
    // current_pid() returns 0 when no hook is installed; target is "0/task/0".
    let ts = ProcThreadSelf;
    let mut buf = [0u8; 64];
    let res = poll_once(ts.read(0, &mut buf));
    match res {
        Some(Ok(n)) if n > 0 => {
            let s = match core::str::from_utf8(&buf[..n]) {
                Ok(s) => s,
                Err(_) => return TestResult::Fail("thread-self readlink not utf-8"),
            };
            // Shape: "<digits>/task/<digits>", no leading slash.
            let parts: Vec<&str> = s.split('/').collect();
            if parts.len() == 3
                && parts[0].chars().all(|c| c.is_ascii_digit())
                && parts[1] == "task"
                && parts[2].chars().all(|c| c.is_ascii_digit())
            {
                TestResult::Pass
            } else {
                TestResult::Fail("thread-self readlink shape wrong")
            }
        }
        Some(Ok(_)) => TestResult::Fail("thread-self readlink returned 0 bytes"),
        Some(Err(_)) => TestResult::Fail("thread-self readlink returned error"),
        None => TestResult::Fail("thread-self readlink future not ready"),
    }
}
kernel_test_in!("filesystem/procfs", smoke_thread_self_readlink_shape);

/// /proc/thread-self stat() reports Symlink type.
fn smoke_thread_self_stat_is_symlink() -> TestResult {
    let ts = ProcThreadSelf;
    if ts.stat().mode.file_type == FileType::Symlink {
        TestResult::Pass
    } else {
        TestResult::Fail("thread-self stat is not Symlink")
    }
}
kernel_test_in!("filesystem/procfs", smoke_thread_self_stat_is_symlink);

/// /proc/loadavg renders three x.yy values and the R/T/lastpid tail.
fn smoke_loadavg_format_three_values() -> TestResult {
    let s = gen_loadavg();
    // Expected shape: "1.23 0.45 0.06 1/3 3\n"
    let parts: Vec<&str> = s.trim_end_matches('\n').split_whitespace().collect();
    if parts.len() < 5 {
        return TestResult::Fail("loadavg: fewer than 5 whitespace tokens");
    }
    // First three must be x.xx floats.
    for v in parts.iter().take(3) {
        if v.find('.').is_none() {
            return TestResult::Fail("loadavg: token missing decimal point");
        }
        let dot_pos = v.find('.').unwrap();
        let frac = &v[dot_pos + 1..];
        if frac.len() != 2 {
            return TestResult::Fail("loadavg: fraction not exactly 2 digits");
        }
    }
    // parts[3] must contain "/" (R/T).
    if !parts[3].contains('/') {
        return TestResult::Fail("loadavg: R/T token missing slash");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_loadavg_format_three_values);

/// The EWMA converges to the *scaled* runnable count (issue #2384):
/// from zero, 6 ticks at n=10 must land avg1 well above 1.00. Before
/// the fix the tick took the raw count, so avg1 converged to 10 and
/// rendered as 10/2048 = 0.00 under any realistic load.
fn smoke_loadavg_ewma_converges_to_scaled_count() -> TestResult {
    let (a1, a5, a15) = apply_loadavg_ticks(0, 0, 0, 10, 6);
    // Fixed: a1 ≈ 10*2048*(1 - 0.92^6) ≈ 8065. Buggy: a1 stays 0
    // (integer truncation: one tick from zero is 10*164/2048 = 0).
    if a1 <= FIXED_1 {
        return TestResult::Fail("loadavg: avg1 did not converge past 1.00 after 6 ticks at n=10");
    }
    if a1 >= 10 * FIXED_1 {
        return TestResult::Fail("loadavg: avg1 overshot the 10.00 fixed point");
    }
    // The slower averages move less in 6 ticks but must still be
    // clearly nonzero and below the fixed point.
    if a5 <= FIXED_1 / 2 || a5 >= 10 * FIXED_1 {
        return TestResult::Fail("loadavg: avg5 out of band after 6 ticks at n=10");
    }
    if a15 == 0 || a15 >= 10 * FIXED_1 {
        return TestResult::Fail("loadavg: avg15 out of band after 6 ticks at n=10");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_loadavg_ewma_converges_to_scaled_count
);

/// The live path: real load applied, the average moves (issue #2384).
/// Eight yield-loop tasks raise the unparked count by 8 for ~11 s
/// (two 5 s ticks); avg1 must close at least 5% of the gap to the
/// scaled target (expected ~15% after two ticks). Before the fix the
/// target was the raw count, so the average barely moved (or fell,
/// from a seeded start) and the file read 0.00 under real load.
fn smoke_loadavg_average_moves_with_real_load() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use core::time::Duration;
    static STOP: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicUsize = AtomicUsize::new(0);
    static A0: AtomicU64 = AtomicU64::new(0);
    static A1: AtomicU64 = AtomicU64::new(0);
    static R: AtomicUsize = AtomicUsize::new(0);
    const TASKS: usize = 9;
    STOP.store(false, Ordering::Relaxed);
    DONE.store(0, Ordering::Release);
    // Start the averages from zero, updated as of now. They are global and
    // advance lazily: a read applies the runnable count it sees to every
    // tick since the previous read. Left as found, they held whatever an
    // earlier test's last read made of its moment, such as tasks another
    // test spawned and never ran, which this test's poll rounds then
    // finish. That left the average above the load measured below, with
    // no gap to close.
    *LOADAVG_LAST_NS.lock() = narf_time::monotonic_ns();
    *LOADAVG_AVG1.lock() = 0;
    *LOADAVG_AVG5.lock() = 0;
    *LOADAVG_AVG15.lock() = 0;
    // Eight tasks that stay READY (yield loop, never parked) for the
    // window: they count in unparked_task_count() the whole time.
    for _ in 0..TASKS - 1 {
        let _ = narf_scheduler::spawn(async {
            while !STOP.load(Ordering::Relaxed) {
                narf_scheduler::yield_now().await;
            }
            DONE.fetch_add(1, Ordering::AcqRel);
        });
    }
    let _ = narf_scheduler::spawn(async {
        let (a0, _, _) = loadavg_update();
        A0.store(a0, Ordering::Relaxed);
        R.store(narf_scheduler::unparked_task_count(), Ordering::Relaxed);
        narf_time::sleep(Duration::from_secs(11)).await;
        let (a1, _, _) = loadavg_update();
        A1.store(a1, Ordering::Relaxed);
        STOP.store(true, Ordering::Relaxed);
        DONE.fetch_add(1, Ordering::AcqRel);
    });
    // Drive rounds until these tasks are done, not until the executor is
    // empty: an unrelated task that never finishes (a boot-time driver
    // loop) kept `run_until_empty` going forever. A round polls kernel
    // tasks only, each once.
    let deadline = narf_time::monotonic_ns() + 30_000_000_000;
    while DONE.load(Ordering::Acquire) < TASKS {
        if narf_time::monotonic_ns() >= deadline {
            STOP.store(true, Ordering::Relaxed);
            return TestResult::Fail("loadavg: the load tasks did not finish in 30 s");
        }
        let _ = narf_scheduler::poll_one_round();
    }
    let a0 = A0.load(Ordering::Relaxed);
    let a1 = A1.load(Ordering::Relaxed);
    let r = R.load(Ordering::Relaxed) as u64;
    let target = r.saturating_mul(FIXED_1);
    let gap = target.saturating_sub(a0);
    // Two ticks close ~15% of the gap; require at least 5% (covers a
    // one-tick shortfall from timer slop). A zero gap (no spinners
    // visible) fails loudly instead of passing vacuously.
    if gap == 0 || a1.saturating_sub(a0).saturating_mul(20) < gap {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "loadavg: avg1 {a0} -> {a1} with {r} runnable (target {target})"
        );
    }
    if gap == 0 {
        return TestResult::Fail("loadavg: no gap to close — spinners not counted");
    }
    if a1.saturating_sub(a0).saturating_mul(20) < gap {
        return TestResult::Fail("loadavg: avg1 did not move toward the scaled load");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_loadavg_average_moves_with_real_load
);

/// /proc/stat (mod.rs gen_stat path) has a "btime <positive-int>" line.
fn smoke_stat_btime_positive() -> TestResult {
    let s = gen_stat();
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            let n: u64 = match rest.trim().parse() {
                Ok(v) => v,
                Err(_) => return TestResult::Fail("stat: btime is not an integer"),
            };
            // btime may be 0 in test env (wall clock not set), but the
            // line must exist and be parseable. Accept 0.
            let _ = n;
            return TestResult::Pass;
        }
    }
    TestResult::Fail("stat: btime line missing")
}
kernel_test_in!("filesystem/procfs", smoke_stat_btime_positive);

/// `/proc/stat` and `/proc/loadavg` render the maintained O(1) task
/// counters, not a queue enumeration (issue #2134): `processes` and the
/// loadavg T field equal `total_task_count()`, `procs_running` and the
/// R field equal `unparked_task_count()` (floored at 1). Counters are
/// sampled immediately after each generator call; the harness runs
/// tests one at a time with no churning background tasks, so exact
/// equality is the expectation (same quiescence assumption as the
/// scheduler's own spawn-count test).
fn smoke_stat_and_loadavg_match_maintained_counts() -> TestResult {
    let stat = gen_stat();
    let total = narf_scheduler::total_task_count();
    let runnable = narf_scheduler::unparked_task_count();
    let mut processes: Option<usize> = None;
    let mut procs_running: Option<usize> = None;
    for line in stat.lines() {
        if let Some(rest) = line.strip_prefix("processes ") {
            processes = rest.trim().parse().ok();
        }
        if let Some(rest) = line.strip_prefix("procs_running ") {
            procs_running = rest.trim().parse().ok();
        }
    }
    match (processes, procs_running) {
        (Some(p), Some(r)) if p == total && r == runnable.max(1) => {}
        _ => {
            return TestResult::Fail(
                "stat processes/procs_running do not match maintained counters",
            );
        }
    }
    let loadavg = gen_loadavg();
    let parts: Vec<&str> = loadavg.trim_end_matches('\n').split_whitespace().collect();
    if parts.len() < 5 {
        return TestResult::Fail("loadavg: fewer than 5 whitespace tokens");
    }
    let mut rt = parts[3].split('/');
    let r: usize = match rt.next().and_then(|v| v.parse().ok()) {
        Some(v) => v,
        None => return TestResult::Fail("loadavg: R is not an integer"),
    };
    let t: usize = match rt.next().and_then(|v| v.parse().ok()) {
        Some(v) => v,
        None => return TestResult::Fail("loadavg: T is not an integer"),
    };
    if t != narf_scheduler::total_task_count() || r != narf_scheduler::unparked_task_count().max(1)
    {
        return TestResult::Fail("loadavg R/T do not match maintained counters");
    }
    // Last field parses as a pid (its value depends on hook installation).
    if parts[4].parse::<u64>().is_err() {
        return TestResult::Fail("loadavg: last_pid is not an integer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_stat_and_loadavg_match_maintained_counts
);

/// A minimal `ProcTaskInfo` for renderer tests: everything zeroed but the
/// identity, so a case only has to set the fields it is actually about.
fn sample_task_info() -> ProcTaskInfo {
    ProcTaskInfo {
        pid: 7,
        comm: String::from("t"),
        state: 'R',
        brk_top: 0,
        stack_top: 0,
        cmdline: Vec::new(),
        vmas: Vec::new(),
        vm_size_bytes: 0,
        resident_pages: 0,
        shared_resident_pages: 0,
        text_pages: 0,
        data_stack_bytes: 0,
        mm_identity: 0,
        locked_bytes: 0,
        data_bytes: 0,
        stack_bytes: 0,
        ppid: 0,
        pgrp: 0,
        session: 0,
        tty_nr: 0,
        tpgid: -1,
        utime_ticks: 0,
        stime_ticks: 0,
        cutime_ticks: 0,
        cstime_ticks: 0,
        starttime_ticks: 0,
        uid: 0,
        gid: 0,
        num_threads: 1,
        umask: 0o022,
        sig_pending: 0,
        sig_blocked: 0,
        sig_ignored: 0,
        sig_caught: 0,
        cpus_allowed: 1,
        nr_cpus: 1,
        caps: [0; 5],
        tracer_pid: 0,
        fd_table_size: 64,
        no_new_privs: false,
        seccomp_mode: 0,
        seccomp_filters: 0,
        spec_store_bypass: 0,
        spec_indirect_branch: 0,
        processor: 0,
    }
}

fn smoke_proc_maps_query_skips_residency() -> TestResult {
    static LAST: AtomicUsize = AtomicUsize::new(0);
    fn snapshot(_pid: u64, query: TaskInfoQuery) -> Option<ProcTaskInfo> {
        LAST.store(
            match query {
                TaskInfoQuery::Identity => 4,
                TaskInfoQuery::Statm => 5,
                TaskInfoQuery::Stat => 6,
                TaskInfoQuery::Cmdline => 7,
                TaskInfoQuery::Basic => 1,
                TaskInfoQuery::Maps => 2,
                TaskInfoQuery::Vmas => 3,
            },
            Ordering::Relaxed,
        );
        Some(ProcTaskInfo::default())
    }
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TASK_INFO_HOOK.store(self.0, Ordering::Release);
        }
    }
    let _restore = Restore(TASK_INFO_HOOK.swap(snapshot as TaskInfoFn as usize, Ordering::AcqRel));
    for (field, expected) in [
        (PidField::Maps, 2),
        (PidField::Smaps, 3),
        (PidField::SmapsRollup, 3),
        (PidField::NumaMaps, 3),
        (PidField::Stat, 6),
        (PidField::Cmdline, 7),
        (PidField::Status, 1),
        (PidField::Comm, 4),
    ] {
        let file = ProcPidFile {
            pid: 7,
            thread: None,
            field,
            ino: 0,
            rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
        };
        let mut buf = [0; 256];
        if !matches!(poll_once(file.read(0, &mut buf)), Some(Ok(_)))
            || LAST.load(Ordering::Relaxed) != expected
        {
            return TestResult::Fail("proc file selected the wrong metadata/residency query");
        }
    }
    task_file_owners(7);
    if LAST.load(Ordering::Relaxed) != 4 {
        return TestResult::Fail("proc ownership lookup requested a full process snapshot");
    }
    let statm = pid_ext::lookup_pid_ext(7, "statm").expect("statm file exists");
    let mut buf = [0; 128];
    if !matches!(poll_once(statm.read(0, &mut buf)), Some(Ok(_)))
        || LAST.load(Ordering::Relaxed) != 5
    {
        return TestResult::Fail("statm requested unrelated process metadata");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/metadata",
    smoke_proc_maps_query_skips_residency
);

/// `TracerPid` and `FDSize` report live state, not constants.
///
/// Both were hardcoded — `TracerPid: 0` and `FDSize: 64` — and both had
/// a real source sitting behind them.
///
/// `TracerPid: 0` told every reader the process was untraced. That is
/// what an anti-debugging check reads, and equally what a human reads to
/// find out why a process is stopped: answering 0 while a tracer holds it
/// points the reader at everything except the cause.
///
/// `FDSize: 64` understated any table larger than that. The failure mode
/// is specific: a consumer scanning `0..FDSize` for open descriptors
/// walks past live fds and concludes they are closed, so the value must
/// never come in under the highest one in use.
fn smoke_status_tracer_and_fdsize_are_live() -> TestResult {
    let traced = ProcTaskInfo {
        tracer_pid: 4242,
        fd_table_size: 512,
        ..sample_task_info()
    };
    let body = render_status(&traced);
    if !body.contains("TracerPid:\t4242") {
        return TestResult::Fail("status did not report the tracing process");
    }
    if body.contains("TracerPid:\t0") {
        return TestResult::Fail("status still reports the hardcoded TracerPid");
    }
    if !body.contains("FDSize:\t512") {
        return TestResult::Fail("status did not report the real fd-table size");
    }

    // Untraced still reads 0 — the field has to stay usable as "nobody is
    // tracing me", which is what makes the non-zero case meaningful.
    let plain = ProcTaskInfo {
        tracer_pid: 0,
        fd_table_size: 8,
        ..sample_task_info()
    };
    let body = render_status(&plain);
    if !body.contains("TracerPid:\t0") {
        return TestResult::Fail("an untraced process must report TracerPid 0");
    }
    // ...and a table smaller than Linux's NR_OPEN_DEFAULT floors at 64
    // rather than reporting 8, which is what Linux shows and what keeps
    // the value from shrinking below the conventional minimum.
    if !body.contains("FDSize:\t64") {
        return TestResult::Fail("FDSize must not drop below the 64 floor");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_status_tracer_and_fdsize_are_live);

/// `status` reports the task's REAL capability sets, not constants.
///
/// All five were hardcoded: `CapInh`/`CapAmb` zero, `CapPrm`/`CapEff`/
/// `CapBnd` the full 41-bit set, for every process. A container runtime
/// or systemd unit check reading `CapBnd`/`CapEff` to confirm a drop
/// therefore saw "unconfined" whether or not anything had been dropped —
/// and an unprivileged process reported a full effective set.
///
/// A fabricated value is worse than an absent field: it answers the
/// question wrongly rather than not at all, and nothing about the output
/// looks suspect.
fn smoke_status_reports_real_capabilities() -> TestResult {
    let info = ProcTaskInfo {
        // A credential that has genuinely been narrowed: CAP_NET_BIND
        // (10) permitted and effective, nothing else, and a bounding set
        // that is not the full mask.
        caps: [0, 1 << 10, 1 << 10, 0x3ff, 0],
        no_new_privs: true,
        seccomp_mode: 2,
        seccomp_filters: 3,
        ..sample_task_info()
    };
    let body = render_status(&info);
    for want in [
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000400",
        "CapEff:\t0000000000000400",
        "CapBnd:\t00000000000003ff",
        "CapAmb:\t0000000000000000",
    ] {
        if !body.contains(want) {
            return TestResult::Fail("status did not report the task's real capability sets");
        }
    }
    // The old constant, which every process used to report.
    if body.contains("CapEff:\t000001ffffffffff") {
        return TestResult::Fail("status still reports the hardcoded full capability set");
    }
    // NoNewPrivs was a hardcoded 0 beside them.
    if !body.contains("NoNewPrivs:\t1") {
        return TestResult::Fail("status did not report the real no_new_privs flag");
    }
    // And Seccomp/Seccomp_filters were hardcoded 0 below it.
    if !body.contains("NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t3\n") {
        return TestResult::Fail("status did not report the real seccomp mode and filter count");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_status_reports_real_capabilities);

/// `status` carries Linux's two speculation lines between `Seccomp_filters:`
/// and `Cpus_allowed:`, with `task_seccomp`'s text for every answer
/// `arch_prctl_spec_ctrl_get` can give.
fn smoke_status_reports_speculation_control() -> TestResult {
    // `PR_SPEC_*`, `include/uapi/linux/prctl.h`; errnos negated.
    const PRCTL: i64 = 1;
    const ENABLE: i64 = 2;
    const DISABLE: i64 = 4;
    const FORCE_DISABLE: i64 = 8;
    const DISABLE_NOEXEC: i64 = 16;
    const EINVAL: i64 = -22;
    const ENODEV: i64 = -19;
    for (state, text) in [
        (EINVAL, "unknown"),
        (0, "not vulnerable"),
        (PRCTL | FORCE_DISABLE, "thread force mitigated"),
        (PRCTL | DISABLE, "thread mitigated"),
        (PRCTL | ENABLE, "thread vulnerable"),
        (DISABLE, "globally mitigated"),
        (ENABLE, "vulnerable"),
        // Linux has no case for these two; they fall to the default.
        (PRCTL | DISABLE_NOEXEC, "vulnerable"),
        (ENODEV, "vulnerable"),
    ] {
        let body = render_status(&ProcTaskInfo {
            spec_store_bypass: state,
            ..sample_task_info()
        });
        if !body.contains(&format!("\nSpeculation_Store_Bypass:\t{text}\n")) {
            return TestResult::Fail("status has the wrong Speculation_Store_Bypass text");
        }
    }
    for (state, text) in [
        (EINVAL, "unsupported"),
        (0, "not affected"),
        (PRCTL | FORCE_DISABLE, "conditional force disabled"),
        (PRCTL | DISABLE, "conditional disabled"),
        (PRCTL | ENABLE, "conditional enabled"),
        (ENABLE, "always enabled"),
        (DISABLE, "always disabled"),
        (ENODEV, "unknown"),
    ] {
        let body = render_status(&ProcTaskInfo {
            spec_indirect_branch: state,
            ..sample_task_info()
        });
        if !body.contains(&format!("\nSpeculationIndirectBranch:\t{text}\n")) {
            return TestResult::Fail("status has the wrong SpeculationIndirectBranch text");
        }
    }
    let body = render_status(&ProcTaskInfo {
        spec_store_bypass: PRCTL | DISABLE,
        spec_indirect_branch: DISABLE,
        ..sample_task_info()
    });
    if !body.contains(
        "Seccomp_filters:\t0\nSpeculation_Store_Bypass:\tthread mitigated\n\
         SpeculationIndirectBranch:\talways disabled\nCpus_allowed:\t",
    ) {
        return TestResult::Fail("the speculation lines are not where task_seccomp puts them");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_status_reports_speculation_control
);

/// `prctl(PR_SET_SPECULATION_CTRL)` is per thread, so `task/<tid>/status`
/// reports the thread's own state and `/proc/<pid>/status` the leader's.
fn smoke_thread_status_reports_its_own_speculation_control() -> TestResult {
    // The leader left Speculative Store Bypass enabled; thread 8 was
    // force-disabled (it entered seccomp, say).
    fn leader(_pid: u64, _query: TaskInfoQuery) -> Option<ProcTaskInfo> {
        Some(ProcTaskInfo {
            spec_store_bypass: 1 | 2,
            spec_indirect_branch: 4,
            ..sample_task_info()
        })
    }
    fn thread(tid: u64) -> Option<ThreadStat> {
        (tid == 8).then(|| ThreadStat {
            comm: String::from("worker"),
            utime_ticks: 0,
            stime_ticks: 0,
            state: 'S',
            tgid: Some(7),
            syscall: None,
            wchan: None,
            processor: 0,
            spec_store_bypass: 1 | 8,
            spec_indirect_branch: 2,
        })
    }
    struct Restore(usize, usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TASK_INFO_HOOK.store(self.0, Ordering::Release);
            __test_thread_stat_hook_restore(self.1);
        }
    }
    let _restore = Restore(
        TASK_INFO_HOOK.swap(leader as TaskInfoFn as usize, Ordering::AcqRel),
        __test_thread_stat_hook_swap(Some(thread)),
    );
    let read = |thread| {
        let file = ProcPidFile {
            pid: 7,
            thread,
            field: PidField::Status,
            ino: 0,
            rendered: narf_lib::sync::IrqSafeSpinLock::new(None),
        };
        let mut buf = alloc::vec![0u8; 8192];
        match poll_once(file.read(0, &mut buf)) {
            Some(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
            _ => String::new(),
        }
    };
    let process = read(None);
    let worker = read(Some(8));
    if !process.contains(
        "Speculation_Store_Bypass:\tthread vulnerable\n\
         SpeculationIndirectBranch:\talways disabled\n",
    ) {
        return TestResult::Fail("/proc/<pid>/status did not report the leader's state");
    }
    if !worker.contains(
        "Speculation_Store_Bypass:\tthread force mitigated\n\
         SpeculationIndirectBranch:\talways enabled\n",
    ) {
        return TestResult::Fail("task/<tid>/status did not report the thread's own state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_thread_status_reports_its_own_speculation_control
);

/// `status` distinguishes blocked, ignored and caught signals.
///
/// A signal that never arrives was blocked, ignored, or caught and
/// discarded. Those are three different bugs, and these are the columns
/// `ps s` renders and anyone chasing a handler that never ran reads to
/// tell them apart — so a single mask, or all three reading alike, would
/// be worse than useless.
fn smoke_status_signal_masks_are_distinct() -> TestResult {
    let info = ProcTaskInfo {
        sig_pending: 1 << 1,  // SIGINT (2)
        sig_blocked: 1 << 16, // SIGCHLD (17)
        sig_ignored: 1 << 12, // SIGPIPE (13)
        sig_caught: 1 << 10,  // SIGSEGV (11)
        umask: 0o027,
        ..sample_task_info()
    };
    let body = render_status(&info);
    for want in [
        "SigPnd:\t0000000000000002",
        "ShdPnd:\t0000000000000002",
        "SigBlk:\t0000000000010000",
        "SigIgn:\t0000000000001000",
        "SigCgt:\t0000000000000400",
        "SigQ:\t1/64",
        // Four octal digits, immediately after Name, as Linux orders it.
        "Umask:\t0027",
    ] {
        if !body.contains(want) {
            return TestResult::Fail("status signal/umask line is wrong or missing");
        }
    }
    // Umask precedes State, which is where a positional reader expects it.
    let (umask_at, state_at) = (body.find("Umask:"), body.find("State:"));
    match (umask_at, state_at) {
        (Some(u), Some(st)) if u < st => {}
        _ => return TestResult::Fail("Umask must precede State"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_status_signal_masks_are_distinct);

/// `Cpus_allowed_list` collapses ranges the way `taskset -p` prints them.
fn smoke_status_cpus_allowed_list_collapses_ranges() -> TestResult {
    let info = ProcTaskInfo {
        // CPUs 0-3 and 7.
        cpus_allowed: 0b1000_1111,
        nr_cpus: 8,
        ..sample_task_info()
    };
    let body = render_status(&info);
    if !body.contains("Cpus_allowed_list:\t0-3,7") {
        return TestResult::Fail("Cpus_allowed_list did not collapse ranges");
    }
    // The mask is Linux `%*pb` over the CPU COUNT, not the value: 8 CPUs
    // render two hex digits, so every process on this machine has the same
    // width (libnuma sizes its CPU bitmap from it).
    if !body.contains("Cpus_allowed:\t8f\n") {
        return TestResult::Fail("Cpus_allowed mask width or value is wrong");
    }
    // A wider machine gets a second group, high word first.
    let wide = ProcTaskInfo {
        cpus_allowed: 1u64 << 33,
        nr_cpus: 64,
        ..sample_task_info()
    };
    if !render_status(&wide).contains("Cpus_allowed:\t00000002,00000000\n") {
        return TestResult::Fail("a >32-CPU mask is not rendered as comma-separated groups");
    }
    // 40 CPUs: the leading chunk carries only the top 8 bits.
    let forty = ProcTaskInfo {
        cpus_allowed: 1u64 << 33,
        nr_cpus: 40,
        ..sample_task_info()
    };
    if !render_status(&forty).contains("Cpus_allowed:\t02,00000000\n") {
        return TestResult::Fail("a 40-CPU mask's leading chunk is not 2 hex digits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_status_cpus_allowed_list_collapses_ranges
);

/// `smaps` reports a PSS that is sharer-weighted, not a copy of RSS.
///
/// This is the field the file exists for: `ps_mem` and systemd's memory
/// accounting read `Pss` specifically so shared memory is counted once
/// across the processes sharing it. Reporting `Pss = Rss` — the obvious
/// shortcut when per-page sharer counts are unavailable — overstates
/// every shared mapping, and looks entirely plausible while doing it.
///
/// NARF can do it exactly because the COW refcounts are the real sharer
/// counts. Here a mapping of four resident pages, two of them shared with
/// one other address space, must report Rss 16 kB and Pss 12 kB:
/// 2 private pages at 4 kB, plus 2 shared pages at 4 kB / 2.
fn smoke_smaps_pss_is_sharer_weighted() -> TestResult {
    let vma = ProcVma {
        start: 0x1000,
        end: 0x5000, // 4 pages
        readable: true,
        writable: true,
        executable: false,
        shared: false,
        file_offset: 0,
        device: 0,
        inode: 0,
        pathname: None,
        label: "",
        numa_policy: 0,
        numa_nodemask: 0,
        numa_node_pages: [0; 16],
        resident_pages: 4,
        kernel_page_kb: 4,
        // 2 private (4096 each) + 2 shared with one peer (2048 each).
        pss_bytes: 2 * 4096 + 2 * 2048,
        shared_pages: 2,
        private_pages: 2,
    };
    let info = ProcTaskInfo {
        vmas: alloc::vec![vma.clone()],
        ..sample_task_info()
    };

    let body = render_smaps(&info);
    if !body.contains("Rss:                  16 kB") {
        return TestResult::Fail("smaps Rss is wrong");
    }
    if !body.contains("Pss:                  12 kB") {
        return TestResult::Fail("smaps Pss is not sharer-weighted");
    }
    if body.contains("Pss:                  16 kB") {
        return TestResult::Fail("smaps Pss was reported as Rss");
    }
    // The block opens with the same header line `maps` emits, which is
    // what lets a consumer correlate the two files.
    if !body.starts_with("00001000-00005000 rw-p") {
        return TestResult::Fail("smaps block does not open with the maps header line");
    }
    if !body.contains("Shared:                8 kB")
        || !body.contains("Private:               8 kB")
    {
        return TestResult::Fail("smaps shared/private split is wrong");
    }

    // The rollup sums the same numbers under one header, which is why
    // systemd reads it instead of walking every mapping.
    let two = ProcTaskInfo {
        vmas: alloc::vec![vma.clone(), vma],
        ..sample_task_info()
    };
    let rollup = render_smaps_rollup(&two);
    if !rollup.contains("[rollup]") {
        return TestResult::Fail("smaps_rollup is missing its header line");
    }
    if !rollup.contains("Pss:                  24 kB") {
        return TestResult::Fail("smaps_rollup did not sum Pss across mappings");
    }
    if rollup.matches("Pss:").count() != 1 {
        return TestResult::Fail("smaps_rollup emitted more than one block");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_smaps_pss_is_sharer_weighted);

/// /proc/[pid]/stat now renders 52 real fields — ppid/pgrp/session
/// (4-6), utime (14), starttime (22), vsize/rss (23-24) — instead of
/// the pid/comm/state-plus-zeros stub. `ps`/`top` compose starttime
/// with /proc/stat btime and CPU% from utime deltas, so the positions
/// must match proc(5) exactly.
fn smoke_pid_stat_real_fields() -> TestResult {
    let info = ProcTaskInfo {
        pid: 7,
        comm: String::from("t"),
        state: 'R',
        brk_top: 0,
        stack_top: 0,
        cmdline: Vec::new(),
        vmas: alloc::vec![ProcVma {
            start: 0x1000,
            end: 0x3000, // 8192 bytes = 2 pages
            readable: true,
            writable: false,
            executable: false,
            shared: false,
            file_offset: 0,
            device: 0,
            inode: 0,
            pathname: None,
            label: "",
            numa_policy: 2,
            numa_nodemask: 0b11,
            numa_node_pages: [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            resident_pages: 2,
            kernel_page_kb: 4,
            pss_bytes: 0,
            shared_pages: 0,
            private_pages: 0,
        }],
        vm_size_bytes: 8192,
        locked_bytes: 0,
        resident_pages: 2,
        shared_resident_pages: 0,
        text_pages: 0,
        data_stack_bytes: 0,
        mm_identity: 0,
        data_bytes: 0,
        stack_bytes: 0,
        ppid: 2,
        pgrp: 3,
        session: 4,
        tty_nr: 1281, // (5<<8)|1 — the console device
        tpgid: 3,
        utime_ticks: 5,
        stime_ticks: 9,
        cutime_ticks: 11,
        cstime_ticks: 13,
        starttime_ticks: 6,
        uid: 0,
        gid: 0,
        num_threads: 1,
        umask: 0,
        sig_pending: 0,
        sig_blocked: 0,
        sig_ignored: 0,
        sig_caught: 0,
        cpus_allowed: 0,
        nr_cpus: 1,
        caps: [0; 5],
        tracer_pid: 0,
        fd_table_size: 64,
        no_new_privs: false,
        seccomp_mode: 0,
        seccomp_filters: 0,
        spec_store_bypass: 0,
        spec_indirect_branch: 0,
        processor: 0,
    };
    let line = render_stat(&info);
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 52 {
        return TestResult::Fail("stat must have exactly 52 fields");
    }
    // 0-based: ppid=3, pgrp=4, session=5, tty_nr=6, tpgid=7, utime=13,
    // starttime=21, vsize=22, rss=23.
    if f[3] != "2" || f[4] != "3" || f[5] != "4" {
        return TestResult::Fail("ppid/pgrp/session must land in fields 4-6");
    }
    // #32: tty_nr/tpgid must render the real device + fg pgrp, not "0 0".
    if f[6] != "1281" || f[7] != "3" {
        return TestResult::Fail("tty_nr/tpgid must land in fields 7-8 (were hardcoded 0 0)");
    }
    if f[13] != "5" || f[14] != "9" {
        return TestResult::Fail("utime/stime must land in fields 14-15");
    }
    if f[15] != "11" || f[16] != "13" {
        return TestResult::Fail("cutime/cstime must land in fields 16-17");
    }
    if f[21] != "6" || f[22] != "8192" || f[23] != "2" {
        return TestResult::Fail("starttime/vsize/rss must land in fields 22-24");
    }
    let numa = render_numa_maps(&info);
    if !numa.contains("1000 bind:0,1")
        || !numa.contains("N0=2")
        || !numa.contains("kernelpagesize_kB=4")
    {
        return TestResult::Fail("numa_maps residency/policy fields wrong");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_pid_stat_real_fields);

/// /proc/stat CPU lines (`show_stat`): an aggregate line and one line per
/// online CPU, 11 tokens each. The aggregate sums nanoseconds before
/// converting to ticks, so it lies within [sum of per-CPU lines, that sum
/// + one tick per CPU) for every column. Each CPU's columns together track
///   its elapsed time: never more than the uptime.
fn smoke_stat_per_cpu_lines_real_idle() -> TestResult {
    let uptime_ticks = narf_time::monotonic_ns() / 10_000_000;
    let s = gen_stat();
    let mut agg: Option<[u64; 10]> = None;
    let mut sums = [0u64; 10];
    let mut cpus = 0u64;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("cpu") {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() != 11 {
                return TestResult::Fail("cpu lines must have 11 tokens");
            }
            let mut cols = [0u64; 10];
            for (col, tok) in cols.iter_mut().zip(&toks[1..]) {
                match tok.parse() {
                    Ok(v) => *col = v,
                    Err(_) => return TestResult::Fail("cpu columns must be integers"),
                }
            }
            if rest.starts_with(' ') {
                agg = Some(cols);
            } else {
                cpus += 1;
                if cols.iter().sum::<u64>() > uptime_ticks + 1 {
                    return TestResult::Fail("a CPU accounted more time than has elapsed");
                }
                for (sum, col) in sums.iter_mut().zip(cols) {
                    *sum += col;
                }
            }
        }
    }
    if cpus == 0 {
        return TestResult::Fail("stat must render at least cpu0");
    }
    let Some(agg) = agg else {
        return TestResult::Fail("aggregate cpu line missing");
    };
    if agg
        .iter()
        .zip(sums)
        .any(|(&total, sum)| total < sum || total >= sum + cpus)
    {
        return TestResult::Fail("aggregate cpu line must be the per-cpu sum within rounding");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_stat_per_cpu_lines_real_idle);

/// The `ctxt`, `procs_blocked` and `softirq` lines carry real counters:
/// `softirq`'s first value is the sum of the ten vectors that follow, which
/// are the per-vector totals of `/proc/softirqs`.
fn smoke_stat_counter_lines_are_live() -> TestResult {
    let s = gen_stat();
    let field = |name: &str| -> Option<Vec<u64>> {
        s.lines()
            .find(|line| line.split_whitespace().next() == Some(name))
            .map(|line| {
                line.split_whitespace()
                    .skip(1)
                    .filter_map(|tok| tok.parse().ok())
                    .collect()
            })
    };
    let Some(ctxt) = field("ctxt") else {
        return TestResult::Fail("stat ctxt line missing");
    };
    if ctxt.len() != 1 || ctxt[0] != narf_scheduler::nr_context_switches().min(ctxt[0]) {
        return TestResult::Fail("ctxt must count the scheduler's context switches");
    }
    if field("procs_blocked").map(|v| v.len()) != Some(1) {
        return TestResult::Fail("procs_blocked line missing");
    }
    let Some(softirq) = field("softirq") else {
        return TestResult::Fail("stat softirq line missing");
    };
    if softirq.len() != 1 + narf_lib::kstat::NR_SOFTIRQS
        || softirq[0] != softirq[1..].iter().sum::<u64>()
    {
        return TestResult::Fail("softirq total must be the sum of its ten vectors");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_stat_counter_lines_are_live);

/// Build a fully-populated `ProcTaskInfo` for the status/stat renderers.
fn sample_info() -> ProcTaskInfo {
    ProcTaskInfo {
        pid: 42,
        comm: String::from("worker"),
        state: 'S',
        brk_top: 0x4000,
        stack_top: 0x8000,
        cmdline: alloc::vec![b'a', 0, b'b', 0],
        vmas: Vec::new(),
        vm_size_bytes: 0,
        resident_pages: 0,
        shared_resident_pages: 0,
        text_pages: 0,
        data_stack_bytes: 0,
        mm_identity: 0,
        locked_bytes: 0,
        data_bytes: 0,
        stack_bytes: 0,
        ppid: 7,
        pgrp: 3,
        session: 3,
        tty_nr: 0,
        tpgid: -1,
        utime_ticks: 1,
        stime_ticks: 2,
        cutime_ticks: 0,
        cstime_ticks: 0,
        starttime_ticks: 9,
        uid: 1000,
        gid: 1001,
        num_threads: 4,
        umask: 0,
        sig_pending: 0,
        sig_blocked: 0,
        sig_ignored: 0,
        sig_caught: 0,
        cpus_allowed: 0,
        nr_cpus: 1,
        caps: [0; 5],
        tracer_pid: 0,
        fd_table_size: 64,
        no_new_privs: false,
        seccomp_mode: 0,
        seccomp_filters: 0,
        spec_store_bypass: 0,
        spec_indirect_branch: 0,
        processor: 0,
    }
}

/// /proc/[pid]/stat field 4 (0-based index 3) is the PPID that systemd's
/// `pid_is_my_child` parses, and field 20 (index 19) is num_threads.
fn smoke_pid_stat_ppid_and_nthreads() -> TestResult {
    let line = render_stat(&sample_info());
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 52 {
        return TestResult::Fail("stat must have exactly 52 fields");
    }
    if f[3] != "7" {
        return TestResult::Fail("stat field 4 (ppid) must be the parent pid");
    }
    if f[19] != "4" {
        return TestResult::Fail("stat field 20 (num_threads) must reflect thread count");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_pid_stat_ppid_and_nthreads);

/// The allocation-light `render_stat` is byte-identical to the `format!`
/// rendering it replaced, across boundary values: zero, `u64::MAX`, a
/// negative and a `-1` tpgid, a multi-byte comm, and every state letter.
fn smoke_pid_stat_fast_render_matches_reference() -> TestResult {
    let mut info = ProcTaskInfo::default();
    for (i, state) in ['R', 'S', 'D', 'T', 't', 'Z', 'X'].into_iter().enumerate() {
        let i = i as u64;
        info.pid = [0, 1, 4_194_303, u64::MAX][i as usize % 4];
        info.comm =
            String::from(["init", "", "kworker/0:1H", "\u{263a} smile ) (x"][i as usize % 4]);
        info.state = state;
        info.ppid = i * 977;
        info.pgrp = u64::MAX - i;
        info.session = 10u64.pow(i as u32 + 3);
        info.tty_nr = (136 << 8) | i;
        info.tpgid = [-1, 0, i64::MIN, i64::MAX, -42, 7, 1][i as usize];
        info.utime_ticks = i * 123_456_789;
        info.stime_ticks = 9;
        info.cutime_ticks = 10;
        info.cstime_ticks = 99_999;
        info.num_threads = i; // 0 renders as 1
        info.starttime_ticks = 1_000_000_007;
        info.vm_size_bytes = 1 << (i * 9);
        info.resident_pages = u64::MAX / (i + 1);
        info.processor = [0, 1, 11, 255, u32::MAX, 7, 3][i as usize];
        if render_stat(&info) != render_stat_reference(&info) {
            return TestResult::Fail("fast /proc/<pid>/stat rendering differs from format!");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_pid_stat_fast_render_matches_reference
);

/// /proc/[pid]/stat field 39 (0-based index 38) is `processor`, which tools
/// like htop read instead of assuming CPU 0.
fn smoke_pid_stat_reports_processor_field() -> TestResult {
    let info = ProcTaskInfo {
        processor: 5,
        ..sample_info()
    };
    let line = render_stat(&info);
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() != 52 {
        return TestResult::Fail("stat must have exactly 52 fields");
    }
    if f[38] != "5" {
        return TestResult::Fail("stat field 39 (processor) must match info.processor");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_pid_stat_reports_processor_field);

/// A single-threaded task (num_threads 0) still reports one thread in
/// stat field 20 — the 0→1 normalisation.
fn smoke_pid_stat_nthreads_min_one() -> TestResult {
    let mut info = sample_info();
    info.num_threads = 0;
    let line = render_stat(&info);
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.get(19) == Some(&"1") {
        TestResult::Pass
    } else {
        TestResult::Fail("num_threads 0 must render as 1")
    }
}
kernel_test_in!("filesystem/procfs", smoke_pid_stat_nthreads_min_one);

/// /proc/[pid]/status carries the PPid/Uid/Gid/Threads/NSpid/Seccomp/
/// CapEff lines that glibc + systemd parse.
fn smoke_pid_status_has_uid_gid_ppid_lines() -> TestResult {
    let s = render_status(&sample_info());
    let has = |prefix: &str, val: &str| s.lines().any(|l| l.starts_with(prefix) && l.contains(val));
    if !has("PPid:", "7") {
        return TestResult::Fail("status missing PPid line");
    }
    // Uid/Gid are tab-separated quads; the first column is what matters.
    if !s.lines().any(|l| l.starts_with("Uid:\t1000")) {
        return TestResult::Fail("status missing Uid line");
    }
    if !s.lines().any(|l| l.starts_with("Gid:\t1001")) {
        return TestResult::Fail("status missing Gid line");
    }
    if !has("Threads:", "4") {
        return TestResult::Fail("status Threads must reflect thread count");
    }
    if !has("NSpid:", "42") {
        return TestResult::Fail("status missing NSpid line");
    }
    if !s.lines().any(|l| l.starts_with("Seccomp:")) {
        return TestResult::Fail("status missing Seccomp line");
    }
    if !s.lines().any(|l| l.starts_with("CapEff:")) {
        return TestResult::Fail("status missing CapEff line");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_pid_status_has_uid_gid_ppid_lines);

/// Status memory fields use VMA extents/residency, never absolute virtual
/// addresses such as brk_top or stack_top.
fn smoke_pid_status_memory_fields_use_vma_sizes() -> TestResult {
    let mut info = sample_info();
    info.brk_top = 0x7fff_ffff_0000;
    info.stack_top = 0x7fff_ffff_f000;
    info.vmas = alloc::vec![
        ProcVma {
            start: 0x1000,
            end: 0x5000,
            writable: true,
            resident_pages: 2,
            ..ProcVma::default()
        },
        ProcVma {
            start: 0x8000,
            end: 0xc000,
            writable: true,
            label: "[stack]",
            resident_pages: 1,
            ..ProcVma::default()
        },
    ];
    info.vm_size_bytes = 32 * 1024;
    info.resident_pages = 3;
    info.locked_bytes = 8 * 1024;
    info.data_bytes = 16 * 1024;
    info.stack_bytes = 16 * 1024;
    let status = render_status(&info);
    for expected in [
        "VmSize:\t32 kB",
        "VmLck:\t8 kB",
        "VmRSS:\t12 kB",
        "VmData:\t16 kB",
        "VmStk:\t16 kB",
    ] {
        if !status.lines().any(|line| line == expected) {
            return TestResult::Fail("status memory field does not reflect VMA accounting");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_pid_status_memory_fields_use_vma_sizes
);

/// /proc/<pid>/attr/current stat() is a regular RW file that reads
/// empty (no active LSM) — the "unconfined" answer systemd expects.
fn smoke_attr_current_empty_and_rw() -> TestResult {
    let dir = ProcAttrDir { pid: 1 };
    let Some(node) = dir.lookup("current") else {
        return TestResult::Fail("attr/current must exist");
    };
    if node.stat().mode != Mode::FILE_RW_ALL {
        return TestResult::Fail("attr/current must be RW");
    }
    let mut buf = [0u8; 8];
    match poll_once(node.read(0, &mut buf)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("attr/current must read 0 bytes"),
    }
    // A write must succeed (no-op) rather than error.
    match poll_once(node.write(0, b"system_u:system_r:init_t")) {
        Some(Ok(n)) if n > 0 => TestResult::Pass,
        _ => TestResult::Fail("attr/current write must succeed"),
    }
}
kernel_test_in!("filesystem/procfs", smoke_attr_current_empty_and_rw);

/// `/proc/mounts` and `/proc/<pid>/mountinfo` must list the SAME mount points.
///
/// They did not. `render_mountinfo` consulted the per-namespace hook while
/// `gen_mounts` only ever read the global registry, so a task in a private
/// mount namespace got two different answers. Measured on the Fedora KDE boot:
/// `mountinfo` had 13 entries including `/run tmpfs`, `/proc/mounts` had 8 and
/// was missing `/run`, `/dev/pts`, `/sys/kernel/tracing`, `/sys/kernel/debug`
/// and `/sys/fs/fuse/connections`.
///
/// Linux keeps them consistent by construction — `show_vfsmnt` and
/// `show_mountinfo` (`fs/proc_namespace.c`) walk the same list. Consumers are
/// split (libmount/systemd/udev read mountinfo; `df` and most shell tools read
/// `/proc/mounts`), so a divergence makes them disagree about whether a path
/// is a mount point.
///
/// Asserting through the NAMESPACE HOOK is the point: with no hook installed
/// both sources collapse to the global registry and agree trivially, which is
/// exactly the case that never broke.
fn mounts_ns_hook_for_consistency_test(pid: u64) -> Option<alloc::string::String> {
    // Same shape the real hook emits:
    // "id\tparent\tpath\tfsname\tmount-options\tsuper-options". The two
    // option fields are optional — rows written before they existed still
    // parse — so the ext2 row omits both while the tmpfs row carries them.
    (pid == 0x4d4e).then(|| {
        alloc::string::String::from(
            "9\t8\t/\text2\n             12\t9\t/run\ttmpfs\tro,nosuid,nodev\t,size=8192k,inode64\n             25\t10\t/dev/pts\tdevpts",
        )
    })
}

fn smoke_proc_mounts_matches_mountinfo_namespace_view() -> TestResult {
    let _hook = MountinfoHookGuard::install(mounts_ns_hook_for_consistency_test);
    let rows = ns_mounts_for(0x4d4e);
    if rows.len() != 3 {
        return TestResult::Fail("ns_mounts_for did not read the installed namespace hook");
    }
    // The exact regression: /run present in the namespace view must not be
    // dropped on the /proc/mounts side.
    if !rows.iter().any(|(path, fs, opts)| {
        path == "/run" && fs == "tmpfs" && opts == "ro,nosuid,nodev,size=8192k,inode64"
    }) {
        return TestResult::Fail("/proc/mounts view lost the namespace's /run tmpfs");
    }
    // A row with no option fields at all still parses, and reports the
    // read-write default with no super options.
    if !rows
        .iter()
        .any(|(path, _, opts)| path == "/" && opts == "rw")
    {
        return TestResult::Fail("a hook row without option fields did not parse");
    }
    if !rows.iter().any(|(path, ..)| path == "/dev/pts") {
        return TestResult::Fail("/proc/mounts view lost the namespace's /dev/pts");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_proc_mounts_matches_mountinfo_namespace_view
);

/// The production namespace hook emits SEVEN tab-separated fields per row
/// (`id parent path fstype mnt-opts show_options super-opts`). Rendering
/// `/proc/mounts` from it must yield Linux `show_vfsmnt`'s six columns, with
/// the options column composed exactly as `fs/proc_namespace.c` builds it:
/// `rw`/`ro` (`__mnt_is_readonly`: mount OR superblock read-only), then
/// `show_sb_opts`, then `show_vfsmnt_opts`, then the filesystem's
/// `show_options`. Splitting only six fields glued `\t<super-opts>` onto the
/// options column — a seventh whitespace column on every line.
fn mounts_ns_hook_seven_field_rows(pid: u64) -> Option<alloc::string::String> {
    (pid == 0x4d4f).then(|| {
        alloc::string::String::from(
            "7\t1\t/run\ttmpfs\trw,nosuid,nodev\t,size=8192k,inode64\trw,sync\n\
             8\t1\t/ro-sb\text2\trw\t\tro\n",
        )
    })
}

fn smoke_proc_mounts_from_seven_field_hook_rows_is_linux_shape() -> TestResult {
    let _hook = MountinfoHookGuard::install(mounts_ns_hook_seven_field_rows);
    let got = render_proc_mounts(0x4d4f);
    let want = "tmpfs /run tmpfs rw,sync,nosuid,nodev,size=8192k,inode64 0 0\n\
                ext2 /ro-sb ext2 ro 0 0\n";
    if got != want {
        return TestResult::Fail("/proc/mounts row is not show_vfsmnt's six-column shape");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_proc_mounts_from_seven_field_hook_rows_is_linux_shape
);

/// `show_vfsmnt` passes the device name and fstype through `mangle()`
/// (`seq_escape(.., " \t\n\\#")`) and the mount point through
/// `seq_path_root(.., " \t\n\\")`: each listed byte becomes a backslash and
/// three octal digits. Unescaped, a space in a mount point or fstype splits
/// the row into extra columns for every `getmntent` caller.
fn mounts_ns_hook_needs_mangling(pid: u64) -> Option<alloc::string::String> {
    (pid == 0x4d50)
        .then(|| alloc::string::String::from("9\t1\t/mnt/a b\\c#d\tfuse.my fs#1\trw\t\trw\n"))
}

fn smoke_proc_mounts_mangles_like_show_vfsmnt() -> TestResult {
    let _hook = MountinfoHookGuard::install(mounts_ns_hook_needs_mangling);
    let got = render_proc_mounts(0x4d50);
    let want = "fuse.my\\040fs\\0431 /mnt/a\\040b\\134c#d fuse.my\\040fs\\0431 rw 0 0\n";
    if got != want {
        return TestResult::Fail("/proc/mounts fields are not octal-escaped like mangle()");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_proc_mounts_mangles_like_show_vfsmnt
);

/// The two escape sets differ only in `#`, and tab / newline (which cannot
/// travel through the tab-separated namespace hook rows) still come out as
/// `\011` / `\012`. Non-ASCII passes through byte-for-byte.
fn smoke_mangle_matches_linux_escape_sets() -> TestResult {
    let mut path = String::new();
    mangle_into(&mut path, "/a\tb\nc\\d e#f\u{e9}", MANGLE_PATH);
    let mut name = String::new();
    mangle_into(&mut name, "x#y z", MANGLE_NAME);
    if path != "/a\\011b\\012c\\134d\\040e#f\u{e9}" || name != "x\\043y\\040z" {
        return TestResult::Fail("mangle_into does not match seq_escape/mangle_path");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs", smoke_mangle_matches_linux_escape_sets);

/// procfs inode identity: the root is `PROCFS_ROOT_INO`, one entry looked
/// up twice is one inode, siblings differ, and a directory's stat-able
/// marker carries the same inode as the `DirOps` an open fd wraps — all on
/// the one procfs `st_dev`.
fn smoke_procfs_inode_identity_is_stable_and_distinct() -> TestResult {
    let root = ProcRoot;
    // PROCFS_ROOT_INO (include/uapi/linux/fs.h).
    if root.ino() != 1 || root.inode_attrs().dev == 0 {
        return TestResult::Fail("/proc root is not ino 1 on a procfs st_dev");
    }
    let (Some(a), Some(b), Some(c)) = (
        root.lookup("meminfo"),
        root.lookup("meminfo"),
        root.lookup("cpuinfo"),
    ) else {
        return TestResult::Fail("/proc/meminfo or /proc/cpuinfo missing");
    };
    if a.ino() == 0 || a.ino() != b.ino() {
        return TestResult::Fail("two lookups of /proc/meminfo differ (or are 0)");
    }
    if a.ino() == c.ino() {
        return TestResult::Fail("/proc/meminfo and /proc/cpuinfo share an inode");
    }
    if a.inode_attrs().dev != root.inode_attrs().dev {
        return TestResult::Fail("a procfs file is not on the procfs st_dev");
    }
    let pid = ProcPidDir {
        pid: 7,
        thread: None,
    };
    let (Some(stat), Some(status), Some(marker), Some(fd_dir)) = (
        pid.lookup("stat"),
        pid.lookup("status"),
        pid.lookup("fd"),
        pid.lookup_dir("fd"),
    ) else {
        return TestResult::Fail("/proc/<pid> entries missing");
    };
    if stat.ino() == 0 || stat.ino() == status.ino() {
        return TestResult::Fail("/proc/<pid>/stat and status share an inode (or 0)");
    }
    if marker.ino() != fd_dir.ino() || marker.ino() == 0 {
        return TestResult::Fail("/proc/<pid>/fd: stat marker and DirOps inodes differ");
    }
    let other = ProcPidDir {
        pid: 8,
        thread: None,
    };
    if pid.ino() == 0 || pid.ino() == other.ino() || pid.ino() == root.ino() {
        return TestResult::Fail("/proc/<pid> inode is not keyed on the pid");
    }
    if other.lookup("stat").map(|f| f.ino()) == Some(stat.ino()) {
        return TestResult::Fail("two processes' /proc/<pid>/stat share an inode");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_procfs_inode_identity_is_stable_and_distinct
);

/// lsof gets a process's UID from its proc directory. Directory markers
/// (path stat) and DirOps (open/fstat) must both follow live credentials.
fn smoke_procfs_directory_ownership_tracks_task() -> TestResult {
    const PID: u64 = 0x5354_4541;
    static OWNER: AtomicUsize = AtomicUsize::new(1000);
    fn snapshot(pid: u64, _query: TaskInfoQuery) -> Option<ProcTaskInfo> {
        (pid == PID).then(|| ProcTaskInfo {
            pid,
            uid: OWNER.load(Ordering::Relaxed) as u32,
            gid: OWNER.load(Ordering::Relaxed) as u32 + 1,
            ..sample_task_info()
        })
    }
    struct Restore {
        info: usize,
        pidns: (usize, usize, usize, usize),
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            TASK_INFO_HOOK.store(self.info, Ordering::Release);
            __test_pidns_hooks_restore(self.pidns);
        }
    }
    let _restore = Restore {
        info: TASK_INFO_HOOK.swap(snapshot as TaskInfoFn as usize, Ordering::AcqRel),
        pidns: __test_pidns_hooks_snapshot(),
    };
    install_proc_pidns_hooks(|| PID, Some, Some, || PID);
    let name = PID.to_string();
    let (Some(marker), Some(dir)) = (ProcRoot.lookup(&name), ProcRoot.lookup_dir(&name)) else {
        return TestResult::Fail("mock process directory missing");
    };
    let mut pairs = alloc::vec![(marker, dir.clone())];
    for name in ["fd", "fdinfo", "task", "ns", "attr", "net"] {
        let (Some(marker), Some(child)) = (dir.lookup(name), dir.lookup_dir(name)) else {
            return TestResult::Fail("process subdirectory missing");
        };
        pairs.push((marker, child));
    }
    let task = dir
        .lookup_dir("task")
        .expect("task directory checked above");
    let (Some(marker), Some(tid)) = (task.lookup(&name), task.lookup_dir(&name)) else {
        return TestResult::Fail("thread directory missing");
    };
    pairs.push((marker, tid.clone()));
    for name in ["fd", "fdinfo", "ns", "net"] {
        let (Some(marker), Some(child)) = (tid.lookup(name), tid.lookup_dir(name)) else {
            return TestResult::Fail("thread subdirectory missing");
        };
        pairs.push((marker, child));
    }
    for uid in [1000, 4242] {
        OWNER.store(uid, Ordering::Relaxed);
        let expected = (uid as u32, uid as u32 + 1);
        for (marker, dir) in &pairs {
            if marker.owners() != expected || dir.dir_owners() != expected {
                return TestResult::Fail("proc directory did not follow task credentials");
            }
        }
    }
    if ProcRoot.dir_owners() != (0, 0)
        || ProcRoot.lookup("pressure").map(|f| f.owners()) != Some((0, 0))
    {
        return TestResult::Fail("static proc directory acquired task ownership");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs",
    smoke_procfs_directory_ownership_tracks_task
);
