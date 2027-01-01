// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): fs/proc/base.c
// (`__set_oom_adj`, `proc_oom_score`, `proc_coredump_filter_write`,
// `proc_loginuid_write`), fs/proc/array.c (`get_children_pid`),
// kernel/fork.c (`mm_access`), kernel/audit.c (`audit_set_loginuid`),
// mm/oom_kill.c (`oom_badness`), arch/x86/kernel/fpu/xstate.c
// (`proc_pid_arch_status`).

//! What `/proc/<pid>/` and `/proc/<pid>/task/<tid>/` ask about one task
//! ([`narf_filesystem::procfs::ProcTaskOps`]), and the settings of a process
//! that only these files change.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI16, AtomicU32, Ordering};

use narf_filesystem::procfs::{ProcPriority, ProcTaskOps};
use narf_filesystem::FsError;
#[cfg(feature = "container")]
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::MmUser;

use crate::handlers::{
    capable, current_address_space, current_task_id, proc_pid_to_tid, ptrace_may_access_mode,
    PtraceCreds, CAP_SYS_ADMIN,
};
#[cfg(feature = "container")]
use crate::namespaces::UserNamespace;

const CAP_SYS_RESOURCE: u32 = 24;
const CAP_AUDIT_CONTROL: u32 = 30;
const CAP_PERFMON: u32 = 38;

const SCHED_DEADLINE: u32 = 6;

/// `MMF_DUMP_FILTER_DEFAULT`: private and shared anonymous memory, ELF headers
/// and private huge pages.
const COREDUMP_FILTER_DEFAULT: u32 = 0x33;
/// `MMF_DUMP_FILTER_BITS`.
const COREDUMP_FILTER_BITS: u32 = 9;

/// What a process is given through `/proc` and hands on to its children:
/// `signal->oom_score_adj`, and from its `mm->flags` the dump filter and whether
/// it may be dumped. Part of [`crate::group_exec::GroupExec`], which the threads
/// share.
#[derive(Debug)]
pub(crate) struct ProcessSettings {
    oom_score_adj: AtomicI16,
    /// How low `oom_score_adj` may go without CAP_SYS_RESOURCE: the last value
    /// that somebody with it wrote.
    oom_score_adj_min: AtomicI16,
    coredump_filter: AtomicU32,
    /// `get_dumpable(mm) == SUID_DUMP_USER`. There is no `fs.suid_dumpable`, so
    /// the only other value is SUID_DUMP_DISABLE.
    dumpable: AtomicBool,
    /// `mm->user_ns`: the one the program was started in, or an outer one if
    /// its file belongs there (`would_dump`). It takes CAP_SYS_PTRACE there to
    /// look into a program that is not dumpable. `None` for the initial one.
    #[cfg(feature = "container")]
    mm_user_ns: IrqSafeSpinLock<Option<Arc<UserNamespace>>>,
}

impl Default for ProcessSettings {
    fn default() -> Self {
        Self {
            oom_score_adj: AtomicI16::new(0),
            oom_score_adj_min: AtomicI16::new(0),
            coredump_filter: AtomicU32::new(COREDUMP_FILTER_DEFAULT),
            dumpable: AtomicBool::new(true),
            #[cfg(feature = "container")]
            mm_user_ns: IrqSafeSpinLock::new(None),
        }
    }
}

impl ProcessSettings {
    fn copy_from(&self, other: &Self) {
        for (to, from) in [
            (&self.oom_score_adj, &other.oom_score_adj),
            (&self.oom_score_adj_min, &other.oom_score_adj_min),
        ] {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.coredump_filter.store(
            other.coredump_filter.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.dumpable
            .store(other.dumpable.load(Ordering::Relaxed), Ordering::Relaxed);
        #[cfg(feature = "container")]
        {
            let user_ns = other.mm_user_ns.lock().clone();
            self.set_mm_user_ns(user_ns);
        }
    }

    #[cfg(feature = "container")]
    fn set_mm_user_ns(&self, user_ns: Option<Arc<UserNamespace>>) {
        let old = core::mem::replace(&mut *self.mm_user_ns.lock(), user_ns);
        // Outside the lock: it may be the last reference.
        drop(old);
    }

    fn set_oom_score_adj(&self, value: i16, minimum: bool) {
        self.oom_score_adj.store(value, Ordering::Relaxed);
        if minimum {
            self.oom_score_adj_min.store(value, Ordering::Relaxed);
        }
    }
}

fn settings<R>(task: u64, read: impl FnOnce(&ProcessSettings) -> R) -> Option<R> {
    crate::task::with_task_ref(task, |t| read(&t.group_exec.settings))
}

/// `copy_signal` and `mmf_init_flags`: a new process starts with its parent's
/// settings. A new thread shares them already.
pub(crate) fn fork(parent: u64, child: u64) {
    let Some(from) = crate::group_exec::of(parent) else {
        return;
    };
    crate::task::with_task_ref(child, |t| {
        if !Arc::ptr_eq(&t.group_exec, &from) {
            t.group_exec.settings.copy_from(&from.settings);
        }
    });
}

/// The task that an outer number names, if there is one, alive or a zombie.
fn task_of(number: u64) -> Result<u64, FsError> {
    let task = proc_pid_to_tid(number);
    let known = task == current_task_id() || crate::task::with_task_ref(task, |_| ()).is_some();
    if known {
        Ok(task)
    } else {
        Err(FsError::NoSuchProcess)
    }
}

/// Whether `task` has not exited and runs in `mm`.
fn runs_in(task: u64, mm: &Arc<narf_memory::AddressSpace>) -> bool {
    narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task))
        .is_some_and(|space| Arc::ptr_eq(&space, mm))
}

/// `process_shares_mm` over `for_each_process`, without the process of `task`:
/// the leaders of the other processes that run in its mm. vfork and
/// clone(CLONE_VM) make them.
fn processes_sharing_mm(task: u64) -> Vec<u64> {
    let Some(mm) = crate::handlers::task_mm(task) else {
        return Vec::new();
    };
    let own = crate::handlers::task_to_pid_raw(task);
    let mut sharing = Vec::new();
    crate::task::for_each_identity(|other, pid| {
        let leader = crate::handlers::pid_to_task_raw(pid) == Some(other);
        // "do not touch kernel threads or the global init"
        if leader && pid > 1 && own != Some(pid) && runs_in(other, mm.arc()) {
            sharing.push(other);
        }
        true
    });
    sharing
}

/// `task->vfork_done`: its parent waits for it to leave the shared mm.
pub(crate) fn vfork_pending(task: u64) -> bool {
    crate::handlers::task_to_pid_raw(task).is_some_and(crate::handlers::vfork_is_pending)
}

/// `signal->oom_score_adj`. Never allocates.
pub(crate) fn oom_score_adj(task: u64) -> i16 {
    settings(task, |s| s.oom_score_adj.load(Ordering::Relaxed)).unwrap_or(0)
}

/// `/proc/<pid>/oom_score_adj`.
pub fn proc_oom_adj_of(pid: u64) -> i16 {
    oom_score_adj(proc_pid_to_tid(pid))
}

/// `__set_oom_adj`. The caller has tested the range.
fn set_oom_adj(number: u64, value: i16, legacy: bool) -> Result<(), FsError> {
    // `oom_adj_mutex`: a test of the old value and the store of the new one.
    static UPDATE: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());
    let task = task_of(number)?;
    let privileged = capable(CAP_SYS_RESOURCE);
    // "Make sure we will check other processes sharing the mm if this is not
    // vfork which wants its own oom_score_adj."
    let sharing = if vfork_pending(task) {
        Vec::new()
    } else {
        processes_sharing_mm(task)
    };
    let _update = UPDATE.lock();
    let floor = settings(task, |s| {
        if legacy {
            s.oom_score_adj.load(Ordering::Relaxed)
        } else {
            s.oom_score_adj_min.load(Ordering::Relaxed)
        }
    })
    .ok_or(FsError::NoSuchProcess)?;
    if value < floor && !privileged {
        return Err(FsError::PermissionDenied);
    }
    let minimum = !legacy && privileged;
    settings(task, |s| s.set_oom_score_adj(value, minimum));
    for other in sharing {
        if !vfork_pending(other) {
            settings(other, |s| s.set_oom_score_adj(value, minimum));
        }
    }
    Ok(())
}

/// A write to `/proc/<pid>/oom_score_adj`.
pub fn proc_set_oom_adj(pid: u64, value: i16) -> Result<(), FsError> {
    set_oom_adj(pid, value, false)
}

/// `/proc/<pid>/oom_score`: `oom_badness` in the range of 0 to 2000 that
/// `proc_oom_score` makes of it, "which we have been exporting for a long time
/// so userspace might depend on it".
pub fn proc_oom_score_of(pid: u64) -> i32 {
    let task = proc_pid_to_tid(pid);
    let total = narf_memory::frame::stats().total.max(1) as i64;
    // `oom_unkillable_task`: the global init.
    let badness = (pid > 1)
        .then(|| narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task)))
        .flatten()
        .and_then(|space| crate::oom::oom_badness(task, &space, total));
    badness.map_or(0, |badness| {
        ((1000 + badness * 1000 / total) * 2 / 3) as i32
    })
}

/// `/proc/<pid>/coredump_filter`.
pub fn proc_coredump_filter_of(pid: u64) -> u32 {
    settings(proc_pid_to_tid(pid), |s| {
        s.coredump_filter.load(Ordering::Relaxed)
    })
    .unwrap_or(COREDUMP_FILTER_DEFAULT)
}

/// `proc_coredump_filter_write`. The filter is the mm's, so everyone in it gets
/// it.
pub fn proc_set_coredump_filter(pid: u64, bits: u32) -> Result<(), FsError> {
    let task = task_of(pid)?;
    let bits = bits & ((1 << COREDUMP_FILTER_BITS) - 1);
    let mut mm = processes_sharing_mm(task);
    mm.push(task);
    for task in mm {
        settings(task, |s| s.coredump_filter.store(bits, Ordering::Relaxed));
    }
    Ok(())
}

/// `get_dumpable(mm)`: may others of the same user look into the process?
pub(crate) fn dumpable(task: u64) -> bool {
    settings(task, |s| s.dumpable.load(Ordering::Acquire)).unwrap_or(true)
}

/// `set_dumpable` on the mm of `task`, so for every process that runs in it.
/// One that leaves it in an exec keeps what the exec decides for its new mm.
pub(crate) fn set_dumpable(task: u64, dumpable: bool) {
    if self::dumpable(task) == dumpable {
        return;
    }
    set_dumpable_of_image(task, dumpable);
    for other in processes_sharing_mm(task) {
        if !dumpable {
            set_dumpable_of_image(other, false);
            continue;
        }
        // Killed: this process will not use it.
        let Ok(_no_exec) = crate::exec_lock::UpdateGuard::share(other) else {
            return;
        };
        if crate::handlers::task_mm(task).is_some_and(|mm| runs_in(other, mm.arc())) {
            set_dumpable_of_image(other, true);
        }
    }
}

/// [`set_dumpable`] in an exec. The new mm is this process's alone.
pub(crate) fn set_dumpable_of_image(task: u64, dumpable: bool) {
    settings(task, |s| s.dumpable.store(dumpable, Ordering::Release));
}

/// `mm->user_ns` of the program that `task` runs.
#[cfg(feature = "container")]
pub(crate) fn mm_user_ns(task: u64) -> Arc<UserNamespace> {
    settings(task, |s| s.mm_user_ns.lock().clone())
        .flatten()
        .unwrap_or_else(crate::namespaces::global_user)
}

/// The new mm of an exec of `task` belongs to `user_ns`.
#[cfg(feature = "container")]
pub(crate) fn set_mm_user_ns(task: u64, user_ns: Arc<UserNamespace>) {
    let Some(process) = crate::group_exec::of(task) else {
        return;
    };
    process
        .settings
        .set_mm_user_ns((!user_ns.is_initial()).then_some(user_ns));
}

/// `effective_prio`, with what a PI futex lends: `p->prio` and its parts.
pub(crate) fn priority_of(task: u64) -> ProcPriority {
    /// `MAX_RT_PRIO` and `DEFAULT_PRIO`.
    const MAX_RT_PRIO: i32 = 100;
    const DEFAULT_PRIO: i32 = 120;
    let (policy, rt_priority) = crate::handlers::sched_policy_of(task);
    let nice = crate::handlers::nice_of_task(task);
    let effective = i32::from(crate::handlers::rt_priority_of(task));
    let prio = if policy == SCHED_DEADLINE {
        -1
    } else if effective != 0 {
        MAX_RT_PRIO - 1 - effective
    } else {
        DEFAULT_PRIO + nice
    };
    ProcPriority {
        prio,
        nice,
        rt_priority,
        policy,
    }
}

/// The `session_id` of kernel/audit.c.
static AUDIT_SESSION: AtomicU32 = AtomicU32::new(0);

struct TaskOps;

/// To install with [`narf_filesystem::procfs::install_proc_task_ops`].
pub static PROC_TASK_OPS: &dyn ProcTaskOps = &TaskOps;

impl ProcTaskOps for TaskOps {
    fn exists(&self, task: u64) -> bool {
        task_of(task).is_ok()
    }

    fn nonleader_tgid(&self, tid: u64) -> Option<u64> {
        // Reverse NARF's proc_thread_list mapping (https://github.com/hodgesds/narf,
        // userspace/src/handlers/compat.inc.rs at 9896421a87). Never fall
        // back to a numerically matching scheduler task. Check both bindings
        // and the registered Task in case a reap or exec overlaps lookup.
        let task = crate::handlers::linux_tid_to_task_raw(tid)?;
        let group = crate::handlers::task_to_pid_raw(task)?;
        if group == tid || crate::handlers::task_to_linux_tid_raw(task) != Some(tid) {
            return None;
        }
        crate::task::with_task_ref(task, |t| t.pid.load(Ordering::Relaxed))
            .filter(|&pid| pid == group)
    }

    /// The scheduler never uses the number of a task again.
    fn instance(&self, task: u64) -> u64 {
        task_of(task).unwrap_or(0)
    }

    fn may_access(&self, task: u64) -> bool {
        task_of(task)
            .is_ok_and(|task| ptrace_may_access_mode(current_task_id(), task, PtraceCreds::Fs))
    }

    fn sys_admin(&self) -> bool {
        capable(CAP_SYS_ADMIN)
    }

    fn mm(&self, task: u64, check: bool) -> Result<MmUser, FsError> {
        let task = task_of(task)?;
        // `mm_access` holds `exec_update_lock`: the mm is that of the program
        // that the check is about.
        let _update = check
            .then(|| crate::exec_lock::UpdateGuard::share(task))
            .transpose()
            .map_err(|_| FsError::Interrupted)?;
        let mm = crate::handlers::task_mm(task).ok_or(FsError::NoSuchProcess)?;
        // `may_access_mm`.
        let allowed = !check
            || current_address_space().is_some_and(|own| Arc::ptr_eq(&own, mm.arc()))
            || ptrace_may_access_mode(current_task_id(), task, PtraceCreds::Fs)
            || capable(CAP_PERFMON)
            || capable(CAP_SYS_ADMIN);
        if allowed {
            Ok(mm)
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    fn children(&self, task: u64) -> Vec<u64> {
        let Ok(task) = task_of(task) else {
            return Vec::new();
        };
        crate::handlers::children_of(task)
            .into_iter()
            .filter_map(crate::handlers::proc_pid_report)
            .filter(|&child| child != 0)
            .collect()
    }

    fn audit(&self, task: u64) -> Result<(u32, u32), FsError> {
        let (loginuid, session) = crate::proc_identity::read(task_of(task)?, |state| state.audit)
            .flatten()
            .unzip();
        // `from_kuid`: an id that the reader's namespace does not map is -1 as
        // well.
        let loginuid = loginuid
            .and_then(|uid| crate::handlers::uid_from_host(current_task_id(), uid))
            .unwrap_or(u32::MAX);
        Ok((loginuid, session.unwrap_or(u32::MAX)))
    }

    fn may_set_loginuid(&self, task: u64) -> Result<(), FsError> {
        if task_of(task) == Ok(current_task_id()) {
            Ok(())
        } else {
            Err(FsError::OperationNotPermitted)
        }
    }

    fn set_loginuid(&self, _task: u64, uid: u32) -> Result<(), FsError> {
        let current = current_task_id();
        // "is userspace trying to explicitly UNSET the loginuid?"
        let loginuid = if uid == u32::MAX {
            None
        } else {
            let host = crate::handlers::uid_from_user(current, uid);
            Some(host.ok_or(FsError::InvalidData)?)
        };
        // `audit_set_loginuid_perm`: "if we are unset, we don't need privs".
        let set = crate::proc_identity::read(current, |state| state.audit.is_some());
        if set == Some(true) && !capable(CAP_AUDIT_CONTROL) {
            return Err(FsError::OperationNotPermitted);
        }
        let audit = loginuid.map(|uid| (uid, next_audit_session()));
        crate::proc_identity::update(current, |state| state.audit = audit);
        Ok(())
    }

    fn set_oom_adj_legacy(&self, task: u64, value: i16) -> Result<(), FsError> {
        set_oom_adj(task, value, true)
    }

    fn resctrl_groups(&self, task: u64) -> Result<String, FsError> {
        let task = task_of(task)?;
        #[cfg(target_arch = "x86_64")]
        {
            crate::resctrl::groups_of(task)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = task;
            Ok(String::from("res:\nmon:\n"))
        }
    }

    fn arch_status(&self, task: u64) -> String {
        #[cfg(target_arch = "x86_64")]
        if let (true, Ok(task)) = (narf_arch::x86_64::xsave::avx512_enabled(), task_of(task)) {
            let elapsed = crate::task::with_task_ref(task, |t| t.cputime.avx512_elapsed_ns())
                .flatten()
                .map_or(-1, |ns| (ns / 1_000_000) as i64);
            return alloc::format!("AVX512_elapsed_ms:\t{elapsed}\n");
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = task;
        String::new()
    }
}

/// `atomic_inc_return(&session_id)`, without `AUDIT_SID_UNSET`.
fn next_audit_session() -> u32 {
    loop {
        let session = AUDIT_SESSION
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if session != u32::MAX {
            return session;
        }
    }
}
