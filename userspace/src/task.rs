// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Refcounted task lifetime — NARF's `task_struct`.
//!
//! Linux mapping: `Arc<Task>` ≙ `task_struct` + its refcount
//! (`get_task_struct`/`put_task_struct` ≙ `Arc::clone`/drop);
//! [`TASKS`] ≙ the pid table (holds one ref while the task is
//! findable); [`release_task`] ≙ `release_task()`.
//!
//! Lifetime rules:
//!
//! 1. `TASKS` holds exactly one `Arc` from spawn registration until
//!    the task is reaped ([`release_task`]). Any holder that needs the
//!    task beyond a lock section clones the `Arc` — dereferencing NEVER
//!    requires holding the registry lock. This replaces the old
//!    `USER_TASK_CTXS` raw-`*mut UserTaskCtx` registry whose safety
//!    hung on a deref-under-lock convention.
//! 2. The task's `UserTaskFuture` holds an `Arc<Task>` for its whole
//!    life, so the executor dropping the slot is a ref-put, not a free
//!    — and the `UserTaskCtx` address stays stable (and valid) for
//!    every raw self-pointer the in-flight trap/syscall paths hold.
//! 3. Exit marks the task [`TASK_ZOMBIE`] (it stays findable, carrying
//!    its exit code, until the parent reaps). Reaping removes the
//!    registry ref; the memory is freed when the LAST `Arc` drops.
//! 4. IRQ contexts must never drop an `Arc<Task>` (NARF forbids
//!    allocator frees in IRQ context — the `deferred_wake` rule). IRQ
//!    paths keep operating on tids + `Arc<WakeCell>` wakers only.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use crate::user_task::UserTaskCtx;

/// Task is live (running or parked).
pub const TASK_RUNNING: u32 = 0;
/// Task has executed its exit path; only the reap-visible husk
/// (exit code, identity) is meaningful. Still present in [`TASKS`].
pub const TASK_ZOMBIE: u32 = 2;

/// The kernel-side task object. One per user task, shared by `Arc`.
pub struct Task {
    /// Scheduler `TaskId.raw()` — monotonic, NEVER reused. This
    /// monotonicity is the ABA-safety anchor for every tid-keyed
    /// table; do not introduce tid recycling.
    pub tid: u64,
    /// The same task-owned authority installed in its scheduler slot.
    #[cfg(feature = "native-ring")]
    pub(crate) authority: narf_lib::tcb_arena::TcbArc<narf_scheduler::CallerAuthority>,
    #[cfg(feature = "native-ring")]
    pub(crate) authority_control: narf_scheduler::AuthorityControl,
    /// Only this task's serialized Bootstrap/exec continuation replaces it.
    /// Observers/dispatchers retain separate session owners.
    #[cfg(feature = "native-ring")]
    pub(crate) native_session: crate::handlers::NativeSessionSlot,

    /// POSIX pid (thread-group id). PIDs ARE reused after the cyclic
    /// allocator wraps, so pid-keyed state must be cleaned at reap.
    pub pid: AtomicU64,
    /// This task's reference to its credential (`task_struct::real_cred`).
    /// Only `crate::cred` touches it.
    pub(crate) cred: crate::cred::CredSlot,
    /// The effective uid/gid of `cred`, packed as `uid | gid << 32`, for the
    /// current-task fast path: it needs no lock, and one atomic store updates
    /// the pair, so readers never observe a torn uid/gid combination.
    effective_ids: AtomicU64,
    /// Cached process-group id in internal TaskId space.
    ///
    /// Linux reaches this state as `current->signal->pids[PIDTYPE_PGID]`.
    /// NARF keeps the authoritative membership index in `PGID_TABLE`, but
    /// mirrors the current value here so self lookups do not contend on that
    /// global table. A thread clone inherits the leader's value before it is
    /// made runnable; the rare setpgid/setsid writers update every Task with
    /// the same `pid` while holding the PGID table lock.
    process_group_id: AtomicU64,
    /// Outer ProcessId naming [`Self::process_group_id`].
    ///
    /// Linux's `signal->pids[PIDTYPE_PGID]` retains both the process-group
    /// object and its namespace-visible numbers. Keeping the outer number
    /// beside NARF's internal TaskId gives the current-task getpgid/getpgrp
    /// path the same lock-free shape: PID-namespace builds translate this
    /// stable outer id at the boundary, while the common non-container build
    /// returns it directly without contending on `TASK_TO_PID`.
    process_group_pid: AtomicU64,
    /// Outer ProcessId naming this task's parent (Linux
    /// `task_struct::real_parent` in `signal->pids[PIDTYPE_PID]` terms:
    /// the parent's namespace-visible number, not its TaskId).
    ///
    /// Mirrors the authoritative `PARENT_OF` row the way
    /// `process_group_pid` mirrors `PGID_TABLE`: the common
    /// self-`getppid` path reads this one atomic instead of taking the
    /// global `PARENT_OF` spinlock and then the sharded `TASK_TO_PID`
    /// lock to translate the parent TaskId back to a visible pid.
    /// `PARENT_PID_UNMIRRORED` means "no mirror yet — consult
    /// `PARENT_OF`" (new tasks, and test stubs that install rows
    /// directly). Writers of the parent link (`parent_of_set`,
    /// `parent_of_remove`, the reparent half of exit) keep the mirror
    /// in step with the row; `sys_getppid` fills it on its slow path
    /// with a compare-exchange from `PARENT_PID_UNMIRRORED` so a
    /// concurrent reparent can never lose to a stale fill.
    parent_pid: AtomicU64,
    /// The id of the cgroup this thread is in, 0 until it has a place in the
    /// hierarchy: `cgroup_id(task_css_check(task, perf_event_cgrp_id)->cgroup)`.
    ///
    /// Linux reads it through `task->cgroups`. The membership tables here have
    /// locks, and perf's overflow handler, which may be an NMI, takes none, so
    /// every move leaves a copy in the task ([`refresh_cgroup_id`]).
    #[cfg(feature = "cgroup")]
    cgroup_id: AtomicU64,
    /// [`TASK_RUNNING`] | [`TASK_ZOMBIE`].
    pub state: AtomicU32,
    /// The PI futexes it owns and the one it waits for.
    pub(crate) futex_pi: crate::futex_pi::TaskPi,
    /// Explicit launch grant; inherited by fork/clone, never minted by a
    /// Linux uid/capability bit. Released with this task's final reference.
    pub(crate) network_admin: IrqSafeSpinLock<Option<narf_net::AdminHandle>>,
    /// Retained identity binding; current-task procfs access and clone snapshot
    /// inheritance do not consult the bootstrap directory or copy image bytes.
    pub(crate) proc_identity: Arc<crate::proc_identity::Identity>,
    /// `task_struct::jobctl` and the flags of `task_struct::ptrace` that belong
    /// to it. Only `crate::jobctl` writes it.
    pub(crate) jobctl: AtomicU32,
    /// `task_struct::exit_code`: what this thread passed to exit(2). The status
    /// that a wait reports is the process's (`PENDING_TERMINATION`). While the
    /// thread traps to its tracer: what for, until a wait has reported it, and
    /// then the signal that the tracer resumes it with.
    pub exit_code: AtomicI32,
    /// This thread's utime/stime (`task_struct::{utime, stime}`), maintained
    /// by the scheduler's exact CPU-time accounting; lock-free to read.
    pub(crate) cputime: narf_lib::tcb_arena::TcbArc<narf_scheduler::TaskCputime>,
    /// Last committed resctrl assignment, inherited by new children.
    #[cfg(target_arch = "x86_64")]
    pub(crate) resctrl_inherit: AtomicU64,
    /// The thread group's CPU time (`signal_struct`): live members, released
    /// threads and reaped children. Shared by every `CLONE_THREAD` sibling.
    pub(crate) process_cputime: Arc<crate::proc_cpu_time::ProcessCputime>,
    /// POSIX timers on this thread's CPU clocks
    /// (`task_struct::posix_cputimers`).
    pub(crate) cpu_timers: Arc<crate::cpu_timer::CpuTimers>,
    pub(crate) storage_io: Arc<narf_block::stats::ProcessStorageIo>,
    pub(crate) io_group: Arc<crate::io_accounting::ProcessIoGroup>,
    pub(crate) numa: crate::numa_faults::TaskNuma,
    /// This task's read/write bytes and syscall attempts. Current-task
    /// updates borrow the published owner; remote procfs reads use atomics.
    pub(crate) io_accounting: Arc<crate::io_accounting::TaskIoCounters>,
    /// Hung-task detector bookkeeping (Linux `last_switch_count` /
    /// `last_switch_time`): the uninterruptible-park count the detector
    /// last saw, and when it first saw it. Written only by
    /// [`check_hung_tasks`].
    hung_last_switch_count: AtomicU64,
    hung_last_switch_ns: AtomicU64,
    /// Number of process children created by this task. Fork placement uses
    /// the per-parent sequence so a child's own helper forks cannot consume
    /// another parent's CPU rotation.
    fork_sequence: AtomicU64,
    /// CPU anchoring this task's process-child rotation. Established by its
    /// first process fork and retained if the parent later migrates.
    fork_base_cpu: AtomicU32,
    /// The initial process owner is immutable and pinned by this Task's own
    /// lifetime. Ordinary reads need no RCU pin or refcount operation.
    rlimits: Arc<crate::rlimit::ProcessLimits>,
    /// Rare rebinding publishes a replacement before release-setting the
    /// monotone flag. Its IRQ-safe guard pins borrowed reads without an Arc
    /// drop or an RCU operation in a timer handler.
    rlimit_override: IrqSafeSpinLock<Option<Arc<crate::rlimit::ProcessLimits>>>,
    rlimits_rebound: AtomicBool,
    /// Linux `SYSCALL_WORK_SECCOMP` for this task: whether its syscall
    /// entry must consult seccomp at all (`crate::seccomp::secure_computing`).
    /// `SECCOMP_WORK_UNKNOWN` until the entry path or a mode change resolves
    /// it; only `SECCOMP_WORK_NONE` lets the entry skip seccomp.
    pub(crate) seccomp_work: AtomicU8,
    /// Speculation-control flags (Linux `PFA_SPEC_SSB_*` in
    /// `task_struct::atomic_flags`): what `prctl(PR_SET_SPECULATION_CTRL)`
    /// or seccomp asked for. See `crate::speculation`.
    pub(crate) spec_flags: AtomicU8,
    /// Set by `exit_group(2)` (Linux `signal->group_exit`): the whole
    /// thread group is terminating. Consulted so a sibling that races
    /// the group exit reports the group's status.
    pub group_exiting: core::sync::atomic::AtomicBool,
    /// `task->perf_event_ctxp` is `TASK_TOMBSTONE`: the task is past
    /// `perf_event_exit_task` and no perf event can be opened on it.
    pub(crate) perf_exited: AtomicBool,
    /// `task_struct::unwind_info`: the user's frames that samples of the task
    /// in the kernel leave for its return to user mode.
    pub(crate) unwind: crate::perf_event::Unwind,
    /// The page fault that the task resolves now, for perf.
    pub(crate) served_fault: crate::perf_event::ServedFault,

    /// An exec or exit of the whole group, shared by its threads.
    pub(crate) group_exec: Arc<crate::group_exec::GroupExec>,
    /// Per-task user context: saved `UserState`, park/wait flags,
    /// futex/epoll generations. Owned HERE (not by the future) so its
    /// address is valid for as long as ANY `Arc<Task>` lives.
    pub uctx: UserTaskCtx,
    /// The file references an in-flight blocking `poll`/`ppoll` resolved at
    /// syscall ENTRY, one slot per `pollfd` (`None` = the fd was already
    /// closed then). Empty when no blocking poll is in flight.
    ///
    /// Linux's `do_sys_poll` resolves every fd to a `struct file` once, on
    /// entry, and holds those references for the whole call — so a `close()`
    /// from a SIBLING THREAD is invisible to a poll already in progress.
    /// NARF's park re-executes the syscall on each wake, which re-read the fd
    /// table every time; a sibling close then turned an in-flight poll into
    /// an instant `POLLNVAL` return, and event loops that treat that as a
    /// spurious wake re-poll immediately and spin.
    ///
    /// Holding the `Arc`s here reproduces Linux's lifetime rule: the file
    /// stays alive for the duration of the poll, exactly as a referenced
    /// `struct file` does. Per-TASK, deliberately — a global side table would
    /// put a shared lock on every blocking poll.
    ///
    /// The stored offset is only a FALLBACK for an fd that has since been
    /// closed. While the fd is still open the current offset is re-read from
    /// the fd table, because in Linux the offset (`f_pos`) lives in the same
    /// `struct file` being polled and stays live — that is what keeps an
    /// offset-gated reader like `/dev/kmsg` re-evaluating correctly.
    pub poll_files: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<PollFileSlot>>,
    /// Entry-time select/pselect arguments retained across RIP-rewind park
    /// re-executions. Linux copies fd sets, timeout, and pselect's mask once;
    /// retaining the staged kernel form prevents a sibling from changing the
    /// in-flight wait by mutating those user buffers while this task sleeps.
    pub(crate) select_park:
        narf_lib::sync::IrqSafeSpinLock<Option<crate::select::SelectParkSnapshot>>,
    /// `task_struct` and `signal_struct`: the memory cgroup of the task that made it. The
    /// call that did had room made ([`narf_scheduler::stackful::UserStack::new`]).
    _memory: narf_memory::KernelCharge,
}

#[cfg(feature = "native-ring")]
impl Drop for Task {
    fn drop(&mut self) {
        narf_scheduler::release_caller_authority(&self.authority_control);
    }
}

/// Roll back registration for a child that never became runnable. Avoid the
/// reap path's higher-level identity lock: clone preparation may hold it.
pub(crate) fn abort_prepared_registration(owner: &Arc<Task>) {
    #[cfg(feature = "native-ring")]
    narf_scheduler::release_caller_authority(&owner.authority_control);
    let removed = {
        let mut tasks = task_registry_shard(owner.tid).tasks.lock();
        if tasks
            .get(&owner.tid)
            .is_some_and(|task| Arc::ptr_eq(task, owner))
        {
            tasks.remove(&owner.tid)
        } else {
            None
        }
    };
    drop(removed);
}

/// One entry of [`Task::poll_files`]. Each pollfd keeps its own wait key
/// through re-execution and teardown, even when several share one file.
#[derive(Clone)]
pub struct PollFile {
    pub ops: TcbArc<dyn narf_filesystem::FileOps>,
    pub offset: u64,
    /// The park recheck needs the requested events without reading userspace.
    pub events: u16,
    pub waiter: u64,
}

impl core::fmt::Debug for PollFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PollFile")
            .field("offset", &self.offset)
            .field("events", &self.events)
            .field("waiter", &self.waiter)
            .finish_non_exhaustive()
    }
}

/// An ignored or invalid descriptor has no file to hold.
pub type PollFileSlot = Option<PollFile>;

impl Task {
    /// Create and register a task under `tid`. The caller must have
    /// reserved `tid` via `narf_scheduler::alloc_task_id()` and must
    /// register BEFORE the task is enqueued, so the task can resolve
    /// itself from its very first syscall.
    pub fn new_registered(tid: u64, pid: u64) -> Arc<Task> {
        let limits = crate::handlers::rlimit_for_new_task(tid, pid);
        // The scheduler created this identity's CPU-time accumulator with its
        // scheduling control (`alloc_user_task_id`); a synthetic identity
        // without one still gets its own. A CLONE_THREAD child joins the
        // group of the task its pid already names; anything else (fork, the
        // first image) starts a group.
        let cputime = narf_scheduler::user_task_cputime(narf_scheduler::TaskId(tid))
            .unwrap_or_else(
                || narf_lib::tcb_arena::TcbArc::new(narf_scheduler::TaskCputime::new()),
            );
        let (process_cputime, io_group, group_exec) = crate::handlers::pid_to_task_raw(pid)
            .filter(|&leader| leader != tid)
            .and_then(task_get)
            .map(|leader| {
                (
                    leader.process_cputime.clone(),
                    leader.io_group.clone(),
                    leader.group_exec.clone(),
                )
            })
            .unwrap_or_default();
        if pid == crate::handlers::INIT_PID {
            group_exec.unkillable.store(true, Ordering::Release);
        }
        process_cputime.join(&cputime);
        let (cred, effective_ids) = crate::cred::CredSlot::new(tid);
        #[cfg(feature = "native-ring")]
        let (authority, authority_control) =
            narf_scheduler::create_user_authority(narf_scheduler::TaskId(tid))
                .expect("new TaskId must have unique authority");
        let t = Arc::new(Task {
            tid,
            #[cfg(feature = "native-ring")]
            authority,
            #[cfg(feature = "native-ring")]
            authority_control,
            #[cfg(feature = "native-ring")]
            native_session: crate::handlers::NativeSessionSlot::new(),
            pid: AtomicU64::new(pid),
            cred,
            effective_ids: AtomicU64::new(pack_effective_ids(effective_ids)),
            process_group_id: AtomicU64::new(tid),
            process_group_pid: AtomicU64::new(pid),
            parent_pid: AtomicU64::new(PARENT_PID_UNMIRRORED),
            #[cfg(feature = "cgroup")]
            cgroup_id: AtomicU64::new(0),
            state: AtomicU32::new(TASK_RUNNING),
            futex_pi: crate::futex_pi::TaskPi::new(),
            network_admin: IrqSafeSpinLock::new(None),
            proc_identity: crate::proc_identity::owner(tid),
            jobctl: AtomicU32::new(0),
            exit_code: AtomicI32::new(0),
            cputime,
            #[cfg(target_arch = "x86_64")]
            resctrl_inherit: AtomicU64::new(0),
            process_cputime,
            cpu_timers: Arc::default(),
            storage_io: Arc::new(narf_block::stats::ProcessStorageIo::for_thread(
                io_group.storage.clone(),
            )),
            io_accounting: io_group.join(),
            io_group,
            numa: Default::default(),
            hung_last_switch_count: AtomicU64::new(0),
            hung_last_switch_ns: AtomicU64::new(0),
            fork_sequence: AtomicU64::new(0),
            fork_base_cpu: AtomicU32::new(u32::MAX),
            rlimits: limits,
            rlimit_override: IrqSafeSpinLock::new(None),
            rlimits_rebound: AtomicBool::new(false),
            group_exiting: core::sync::atomic::AtomicBool::new(false),
            perf_exited: AtomicBool::new(false),
            unwind: crate::perf_event::Unwind::new(),
            served_fault: crate::perf_event::ServedFault::new(),
            group_exec,
            seccomp_work: AtomicU8::new(crate::seccomp::SECCOMP_WORK_UNKNOWN),
            spec_flags: AtomicU8::new(0),
            uctx: UserTaskCtx::new(),
            poll_files: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
            select_park: narf_lib::sync::IrqSafeSpinLock::new(None),
            _memory: narf_memory::KernelCharge::current_anyway(size_of::<Task>() as u64),
        });
        // The kernel is the creator of a helper, and not the task that caused it.
        let creator = Some(crate::handlers::current_task_id())
            .filter(|&creator| !crate::umh::walks_as_kernel(creator));
        #[cfg(target_arch = "x86_64")]
        if narf_scheduler::cache_allocation::active() {
            if let Some(parent) = creator.and_then(task_get) {
                let inherited = parent.resctrl_inherit.load(Ordering::Acquire);
                t.cputime
                    .cache_allocation
                    .store(inherited, Ordering::Release);
                t.resctrl_inherit.store(inherited, Ordering::Release);
            }
        }
        // copy_process: the child inherits the creator's timer slack, and its
        // default (`PR_SET_TIMERSLACK(0)`) becomes the creator's current one.
        if let Some(parent) = creator.and_then(|_| crate::user_task::current_user_task()) {
            // SAFETY: `current_user_task` names the running task's live,
            // poller-pinned ctx; only atomics are read.
            let slack = unsafe { (*parent).timer_slack() };
            t.uctx.timer_slack_ns.store(slack, Ordering::Relaxed);
            t.uctx
                .default_timer_slack_ns
                .store(slack, Ordering::Relaxed);
        }
        // copy_process: the child inherits the creator's speculation-control
        // state, so a task that disabled Speculative Store Bypass cannot shed
        // that by forking. Set before the task is registered or runnable.
        let spec_flags =
            |creator| with_task_ref(creator, |parent| parent.spec_flags.load(Ordering::Acquire));
        if let Some(flags) = creator.and_then(spec_flags) {
            crate::speculation::inherit(&t, flags);
        }
        task_registry_shard(tid).tasks.lock().insert(tid, t.clone());
        // /proc/[pid]/stat starttime source — every task (spawn, fork,
        // clone, the abi-test harness) registers exactly once, so this
        // is THE creation timestamp. Swept with the other per-task
        // tables at exit.
        crate::handlers::record_task_start_ns(tid);
        t
    }

    /// Individual-word enforcement, including timer IRQs. The initial owner
    /// is pinned by Task; a rebound owner is borrowed under its IRQ-safe gate.
    /// No callback or Arc drop can escape into this read's critical section.
    #[inline]
    pub(crate) fn read_rlimit_once(&self, resource: usize) -> Option<crate::rlimit::Limit> {
        if !self.rlimits_rebound.load(Ordering::Acquire) {
            return self.rlimits.read_once(resource);
        }
        self.rlimit_override
            .lock()
            .as_ref()
            .expect("task always owns limits")
            .read_once(resource)
    }

    #[doc(hidden)]
    pub(crate) fn __test_rlimits_use_initial(&self) -> bool {
        !self.rlimits_rebound.load(Ordering::Acquire)
    }

    /// Owned snapshots are used outside IRQ context (fork and /proc).
    pub(crate) fn rlimit_owner(&self) -> Arc<crate::rlimit::ProcessLimits> {
        if !self.rlimits_rebound.load(Ordering::Acquire) {
            return self.rlimits.clone();
        }
        self.rlimit_override
            .lock()
            .as_ref()
            .expect("task always owns limits")
            .clone()
    }

    /// Lock order is binding -> process for updates and rebinding. Reap needs
    /// only the binding gate to exclude this task's retained-target updates.
    /// Borrowing the owner through both locks avoids an Arc's final drop in an
    /// IRQ if another CPU rebinds the task during RLIMIT_CPU enforcement.
    pub(crate) fn rlimit_transaction<R>(
        &self,
        f: impl FnOnce(&crate::rlimit::LockedLimits<'_>) -> R,
    ) -> R {
        let binding = self.rlimit_override.lock();
        binding.as_ref().unwrap_or(&self.rlimits).transaction(f)
    }

    /// Caller holds PID_TASK_MUTATION and is outside IRQ context. Drop the
    /// displaced Arc after the binding/process guards; ordinary enforcement
    /// borrows it without a refcount update while the binding gate is held.
    pub(crate) fn rebind_rlimits(&self, limits: Arc<crate::rlimit::ProcessLimits>) {
        let mut binding = self.rlimit_override.lock();
        let old = binding.as_ref().unwrap_or(&self.rlimits).clone();
        if Arc::ptr_eq(&old, &limits) {
            return;
        }
        let retired = old.transaction(|_| {
            let retired = binding.replace(limits);
            self.rlimits_rebound.store(true, Ordering::Release);
            retired
        });
        drop(binding);
        drop(retired);
    }
}

impl core::fmt::Debug for Task {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Task")
            .field("tid", &self.tid)
            .field("pid", &self.pid.load(Ordering::Relaxed))
            .field("state", &self.state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// The task registry — NARF's pid table. Holds ONE `Arc` per task
/// from spawn to reap. Point lookups, registration, and removal use one
/// TGID-independent shard so parallel thread groups do not serialize on a
/// single tree lock. Whole-registry readers visit shards in ascending order.
const TASK_SHARD_COUNT: usize = 64;

#[repr(align(64))]
struct TaskShard {
    tasks: IrqSafeSpinLock<BTreeMap<u64, Arc<Task>>>,
}

impl TaskShard {
    const fn new() -> Self {
        Self {
            tasks: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

static TASKS: [TaskShard; TASK_SHARD_COUNT] = [const { TaskShard::new() }; TASK_SHARD_COUNT];

#[inline]
fn task_registry_shard(tid: u64) -> &'static TaskShard {
    &TASKS[(tid as usize) & (TASK_SHARD_COUNT - 1)]
}

fn task_registry_snapshot() -> Vec<Arc<Task>> {
    let mut tasks = Vec::new();
    for shard in &TASKS {
        // Room is made with the shard's lock free: a program makes as many
        // tasks as `pid_max` lets it.
        let held = narf_lib::sync::lock_with_room(|| shard.tasks.lock(), &mut tasks, |t| t.len());
        tasks.extend(held.values().cloned());
    }
    tasks
}

/// `get_task_struct`: resolve a tid to a live (or zombie) task,
/// taking a reference. Safe to dereference after the registry lock is
/// released — that is the whole point.
/// Snapshot of every live task id.
///
/// `for_each_process_thread` / `do_each_pid_thread` in Linux walk the task
/// list under a lock; NARF's registry is a `BTreeMap` behind a spinlock, so
/// callers take a SNAPSHOT rather than holding it across the per-task work.
/// That is deliberate: the per-task work (reading creds, writing nice)
/// takes other locks, and holding the registry lock across them is how a
/// lock-order inversion gets introduced. A task that exits during the walk
/// is simply skipped by the caller's own lookup, which matches the racy
/// nature of the Linux syscall anyway.
pub fn task_ids() -> alloc::vec::Vec<u64> {
    let mut ids = Vec::new();
    for shard in &TASKS {
        let held = narf_lib::sync::lock_with_room(|| shard.tasks.lock(), &mut ids, |t| t.len());
        ids.extend(held.keys().copied());
    }
    ids.sort_unstable();
    ids
}

/// [`task_ids`] into the room that `ids` has, for a caller that holds a lock
/// and must not allocate, in no order. `false` if there are more tasks than
/// that.
pub(crate) fn task_ids_into(ids: &mut Vec<u64>) -> bool {
    ids.clear();
    TASKS.iter().all(|shard| {
        let tasks = shard.tasks.lock();
        let fits = tasks.len() <= ids.capacity() - ids.len();
        if fits {
            ids.extend(tasks.keys().copied());
        }
        fits
    })
}

pub fn task_get(tid: u64) -> Option<Arc<Task>> {
    task_registry_shard(tid).tasks.lock().get(&tid).cloned()
}

/// Apply `f` to a registered task without waiting for the registry and
/// without taking a reference. `None` if the task is gone or its shard is
/// locked.
///
/// For diagnostics that run on a path that must not wait for the registry
/// (the registry may be held by the very task being described) and must not
/// hold the last reference to a task. `f` runs under the shard lock, so it
/// must be short and must not take another task-registry lock.
pub fn try_with_task<R>(tid: u64, f: impl FnOnce(&Task) -> R) -> Option<R> {
    let tasks = task_registry_shard(tid).tasks.try_lock()?;
    tasks.get(&tid).map(|task| f(task))
}

/// Apply `f` to registered task `tid` WITHOUT taking a reference: the
/// current task is reached through the scheduler-published owner, any other
/// under its registry shard lock. No `Arc` is cloned or dropped, so this is
/// usable from IRQ context (rule 4 above). `f` runs under the shard lock for
/// a cross-task call, so it must be a few atomic operations and must not take
/// another registry lock.
pub(crate) fn with_task_ref<R>(tid: u64, f: impl FnOnce(&Task) -> R) -> Option<R> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if !ptr.is_null() {
        // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
        // in-flight `UserTaskFuture` retains that Arc for this complete access.
        let task = unsafe { &*ptr };
        if task.tid == tid {
            return Some(f(task));
        }
    }
    let tasks = task_registry_shard(tid).tasks.lock();
    tasks.get(&tid).map(|task| f(task))
}

/// Resolve `tid`, using the stackful task's cached owner when it names the
/// caller. Cross-task lookups retain the authoritative registry path.
pub fn task_get_local(tid: u64) -> Option<Arc<Task>> {
    if tid == crate::handlers::current_task_id() {
        if let Some(task) = crate::user_task::current_task_owner() {
            return Some(task);
        }
    }
    task_get(tid)
}

/// Apply `f` to the current task without cloning its owning `Arc`, falling
/// back to the refcounted registry for a cross-task lookup.
///
/// This is the read-side shape of Linux's `current`: the scheduler-published
/// raw pointer is valid while the in-flight future retains its `Arc<Task>`.
/// Keeping the fallback inside the helper also prevents callers from holding a
/// borrowed registry entry after its owning `Arc` has been dropped.
#[inline]
pub(crate) fn with_task_local<R>(tid: u64, f: impl FnOnce(&Task) -> R) -> Option<R> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if !ptr.is_null() {
        // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
        // in-flight `UserTaskFuture` retains that Arc for this complete access.
        let task = unsafe { &*ptr };
        if task.tid == tid {
            return Some(f(task));
        }
    }
    task_get(tid).map(|task| f(&task))
}

/// `current->min_flt` and `current->maj_flt`.
pub(crate) fn count_current_faults(major: bool, count: u64) {
    with_task_local(crate::handlers::current_task_id(), |task| {
        task.cputime.count_faults(major, count);
    });
    narf_memory::memcg::count_faults(major, count);
}

/// Read the current stackful task's process-group cache without cloning its
/// Arc or consulting either global identity map. This is NARF's equivalent of
/// Linux's `current` -> `task_pgrp(current)` path.
#[inline]
pub(crate) fn current_process_group_id() -> Option<u64> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc while this hook can run.
    Some(unsafe { (*ptr).process_group_id.load(Ordering::Acquire) })
}

/// Read the current task's process group in outer ProcessId space.
///
/// Retaining the numeric identity mirrors the read-side property of Linux's
/// `struct pid`: group members still report the original pgid after the
/// leader's TaskId-to-ProcessId registry row has been reaped, rather than
/// accidentally exposing NARF's unrelated internal TaskId.
#[inline]
pub(crate) fn current_process_group_pid() -> Option<u64> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc while this hook can run.
    Some(unsafe { (*ptr).process_group_pid.load(Ordering::Acquire) })
}

/// `Task::parent_pid` before any writer has mirrored a parent link into
/// it: "not mirrored — consult `PARENT_OF`". Zero is a real value (no
/// parent: orphan, init), so it cannot serve as the sentinel.
pub(crate) const PARENT_PID_UNMIRRORED: u64 = u64::MAX;

/// This task's parent as an outer ProcessId, from the `Task`-local mirror
/// of the `PARENT_OF` row. `None` when there is no scheduler-published
/// Task (kernel-test fixtures) or the mirror is unfilled — the caller
/// falls back to the `PARENT_OF` lookup.
#[inline]
pub(crate) fn current_parent_pid() -> Option<u64> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc while this hook can run.
    let pid = unsafe { (*ptr).parent_pid.load(Ordering::Acquire) };
    if pid == PARENT_PID_UNMIRRORED {
        return None;
    }
    Some(pid)
}

/// Mirror a parent link into `tid`'s `Task`, for writers of the
/// authoritative `PARENT_OF` row (`parent_of_set` /
/// `parent_of_remove`). Unconditional store: the row writer is the
/// authority, so last-writer-wins is correct. No-op when `tid` has no
/// registered `Task` (a child not yet spawned, a test stub).
pub(crate) fn cache_parent_pid(tid: u64, parent_outer_pid: u64) {
    if let Some(task) = task_get(tid) {
        task.parent_pid.store(parent_outer_pid, Ordering::Release);
    }
}

/// Fill `tid`'s parent mirror from a `PARENT_OF` read (the `sys_getppid`
/// slow path). Compare-exchange from `PARENT_PID_UNMIRRORED` only: a
/// concurrent reparent that already mirrored a newer parent must never
/// lose to this stale fill. Returns `false` when the mirror was already
/// filled (or the task is gone) and the value was not stored.
pub(crate) fn fill_cached_parent_pid(tid: u64, parent_outer_pid: u64) -> bool {
    let Some(task) = task_get(tid) else {
        return false;
    };
    task.parent_pid
        .compare_exchange(
            PARENT_PID_UNMIRRORED,
            parent_outer_pid,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
}

/// Inspect the mirror without requiring a live scheduler stack context.
/// Mirrors `__test_cached_identity` for the parent link. `None` when the
/// task is gone; otherwise the raw mirror value, which is
/// `PARENT_PID_UNMIRRORED` until a writer fills it.
#[doc(hidden)]
pub(crate) fn __test_parent_pid(tid: u64) -> Option<u64> {
    task_get(tid).map(|task| task.parent_pid.load(Ordering::Acquire))
}

/// Current task identity from the scheduler-published `Task`, without cloning
/// its Arc or consulting the task/credential registries. The packed effective
/// ids are updated with the credential itself.
#[inline]
pub(crate) fn current_cached_identity(expected_tid: u64) -> Option<(u64, u32, u32)> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc for this complete syscall.
    let task = unsafe { &*ptr };
    if expected_tid != 0 && task.tid != expected_tid {
        return None;
    }
    Some(cached_identity(task))
}

#[inline]
fn cached_identity(task: &Task) -> (u64, u32, u32) {
    let ids = task.effective_ids.load(Ordering::Acquire);
    (
        task.pid.load(Ordering::Acquire),
        ids as u32,
        (ids >> 32) as u32,
    )
}

/// Copy the id of the cgroup that the thread `tid` is in to its [`Task`]. Every
/// change of a thread's place calls this after it: a move, and the
/// registration of a new thread, whichever of its place and its ids comes last.
/// Returns whether the thread had another place before.
///
/// Two moves may race here. Each reads the tables again after its store, so the
/// last store is of what the tables say.
#[cfg(feature = "cgroup")]
pub(crate) fn refresh_cgroup_id(tid: u64) -> bool {
    let Some(task) = task_get(tid) else {
        return false;
    };
    let pid = task.pid.load(Ordering::Acquire);
    let linux_tid = crate::handlers::task_to_linux_tid_raw(tid).unwrap_or(pid);
    let find = || narf_filesystem::cgroupfs::placed_cgroup_id(pid, linux_tid).unwrap_or(0);
    let mut id = find();
    let before = task.cgroup_id.swap(id, Ordering::AcqRel);
    loop {
        let now = find();
        if now == id {
            return before != 0 && before != id;
        }
        id = now;
        task.cgroup_id.store(id, Ordering::Release);
    }
}

/// Pass `f` the task that this CPU executes. `None` for a kernel task, and
/// between two tasks. Takes no lock and may run in an NMI.
pub(crate) fn with_running_task<R>(f: impl FnOnce(&Task) -> R) -> Option<R> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)`, and the
    // future of the task that this CPU executes retains that Arc. The caller
    // runs on the task's stack or has interrupted it, so it stays that long.
    let task = unsafe { &*ptr };
    (task.tid == narf_scheduler::current_task_id().raw()).then(|| f(task))
}

/// The cgroup id of `tid` ([`Task::cgroup_id`]) while it is what this CPU
/// executes. `None` for a kernel task, and between two tasks. Takes no lock and
/// may run in an NMI.
#[cfg(feature = "cgroup")]
pub(crate) fn running_cgroup_id(tid: u64) -> Option<u64> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)`, and the
    // future of the task that this CPU executes retains that Arc.
    let task = unsafe { &*ptr };
    (task.tid == tid).then(|| task.cgroup_id.load(Ordering::Acquire))
}

/// [`Task::cgroup_id`] of a task that need not run.
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
pub(crate) fn cgroup_id_for_test(tid: u64) -> Option<u64> {
    task_get(tid).map(|task| task.cgroup_id.load(Ordering::Acquire))
}

/// Inspect the mirror without requiring a live scheduler stack context.  The
/// scheduler independently tests that its opaque user-context slot follows
/// the current task across context switches.
#[doc(hidden)]
pub(crate) fn __test_cached_identity(tid: u64) -> Option<(u64, u32, u32)> {
    task_get(tid).map(|task| cached_identity(&task))
}

fn pack_effective_ids((uid, gid): (u32, u32)) -> u64 {
    u64::from(uid) | (u64::from(gid) << 32)
}

impl Task {
    /// Mirror the effective ids of the credential this task just got. The
    /// caller holds the lock on the task's credential.
    pub(crate) fn cache_effective_ids(&self, ids: (u32, u32)) {
        self.effective_ids
            .store(pack_effective_ids(ids), Ordering::Release);
    }
}

/// Seed a just-created child before it can run. Fork and thread-clone both
/// inherit the parent's current process group; later group-wide mutations are
/// handled by [`set_process_group_id`].
pub(crate) fn inherit_process_group_id(parent: u64, child: u64, fallback: u64) {
    let inherited = task_get(parent)
        .map(|task| {
            (
                task.process_group_id.load(Ordering::Acquire),
                task.process_group_pid.load(Ordering::Acquire),
            )
        })
        .unwrap_or_else(|| {
            let fallback_pid = task_get(fallback)
                .map(|task| task.pid.load(Ordering::Acquire))
                .unwrap_or(fallback);
            (fallback, fallback_pid)
        });
    if let Some(task) = task_get(child) {
        task.process_group_id.store(inherited.0, Ordering::Release);
        task.process_group_pid.store(inherited.1, Ordering::Release);
    }
}

/// Mirror a process-wide PGID mutation into every registered thread. The
/// caller serializes this with `PGID_TABLE`; observing either the old or new
/// atomic value during a concurrent syscall is a valid before/after result.
pub(crate) fn set_process_group_id(leader: u64, pgid: u64) {
    // Process-group membership changes are rare; lock every shard in one
    // global order here to preserve the old all-tasks update boundary while
    // allowing ordinary lookup/clone/reap to touch only one shard.
    let tasks = narf_lib::sync::lock_all(TASKS.each_ref().map(|shard| &shard.tasks));
    let Some(process_pid) = tasks[(leader as usize) & (TASK_SHARD_COUNT - 1)]
        .get(&leader)
        .map(|task| task.pid.load(Ordering::Acquire))
    else {
        return;
    };
    let process_group_pid = tasks[(pgid as usize) & (TASK_SHARD_COUNT - 1)]
        .get(&pgid)
        .map(|task| task.pid.load(Ordering::Acquire))
        .unwrap_or(pgid);
    for task in tasks.iter().flat_map(|shard| shard.values()) {
        if task.pid.load(Ordering::Acquire) == process_pid {
            task.process_group_id.store(pgid, Ordering::Release);
            task.process_group_pid
                .store(process_group_pid, Ordering::Release);
        }
    }
}

/// Reset mirrored PGIDs alongside the test-only authoritative table reset.
#[doc(hidden)]
pub(crate) fn __test_reset_process_group_ids() {
    for task in task_registry_snapshot() {
        task.process_group_id.store(task.tid, Ordering::Release);
        task.process_group_pid
            .store(task.pid.load(Ordering::Acquire), Ordering::Release);
    }
}

/// Inspect both process-group identity views without a live scheduler context.
#[doc(hidden)]
pub(crate) fn __test_cached_process_group(tid: u64) -> Option<(u64, u64)> {
    task_get(tid).map(|task| {
        (
            task.process_group_id.load(Ordering::Acquire),
            task.process_group_pid.load(Ordering::Acquire),
        )
    })
}

/// `(dispatches, voluntary_switches, involuntary_switches)` for `tid`:
/// the task's slice-start count (Linux `sched_info.pcount`) and its two
/// switch counters.
#[inline]
pub(crate) fn switch_counts(tid: u64) -> (u64, u64, u64) {
    task_get(tid).map_or((0, 0, 0), |task| {
        let (voluntary, involuntary) = task.cputime.switches();
        (task.cputime.dispatches(), voluntary, involuntary)
    })
}

/// Is `tid` parked inside a syscall? `/proc/<pid>/syscall` and
/// `/proc/<pid>/wchan` both need exactly this question answered: Linux's
/// `task_current_syscall` only reports a frame for a task that is not on a
/// CPU, and prints "running" otherwise.
#[inline]
pub(crate) fn parked_in_syscall(tid: u64) -> bool {
    // A zombie is parked in nothing, whatever its exit work last left in the
    // flag (see `mark_zombie`).
    task_get(tid).is_some_and(|task| {
        task.state.load(Ordering::Acquire) != TASK_ZOMBIE
            && task.uctx.parked_in_syscall.load(Ordering::Relaxed)
    })
}

/// Whether any reader of the in-syscall number has ever run. The
/// `in_syscall` stores on the syscall entry/exit path exist only for
/// `/proc/<pid>/syscall` (via `running_syscall`), `/proc/<pid>/stack`
/// (same hook) and the hung-task report: all rare, on-demand readers.
/// Until the first such read the stores are pure overhead on every
/// syscall — a Relaxed store pair plus the `current_user_task()`
/// resolution in the versioned/compat entry paths — so writers skip
/// them while this latch is clear. Sticky once set: a reader that has
/// run once may run again at any time, and the number must be current
/// from then on. A reader that runs while a syscall is already in
/// flight (before the latch was set) observes `0` and reports
/// "running", which is exactly what Linux's `task_current_syscall`
/// prints for an on-CPU task.
static IN_SYSCALL_TRACKING: AtomicBool = AtomicBool::new(false);

/// Fast-path check for the `in_syscall` writers: one read-mostly load
/// plus a not-taken branch when no reader has ever armed the latch (the
/// same shape as `narf_lib::perf::syscall`'s `ENABLED` gate).
#[inline]
pub(crate) fn in_syscall_tracking_enabled() -> bool {
    IN_SYSCALL_TRACKING.load(Ordering::Relaxed)
}

/// Arm the `in_syscall` writers. Called by every reader of the
/// in-syscall number before it reads, so syscalls that begin after the
/// first read are recorded.
#[inline]
pub(crate) fn note_in_syscall_reader() {
    IN_SYSCALL_TRACKING.store(true, Ordering::Relaxed);
}

/// The raw number of the syscall `tid` is executing, if it is inside one
/// (parked or not). A zombie is inside none.
pub(crate) fn running_syscall(tid: u64) -> Option<u32> {
    // Arm the writers first: a syscall that begins after this read must
    // be recorded for the next one.
    note_in_syscall_reader();
    let task = task_get(tid)?;
    if task.state.load(Ordering::Acquire) == TASK_ZOMBIE {
        return None;
    }
    task.uctx.in_syscall.load(Ordering::Relaxed).checked_sub(1)
}

/// `utime`/`stime` of thread `tid`, its open span included. A tid with no
/// registered task (a kernel thread, an already-released one) reads as zero.
#[inline]
pub(crate) fn cpu_times(tid: u64) -> narf_scheduler::TaskTimes {
    task_get(tid).map_or_else(Default::default, |task| task.cputime.sample())
}

/// Time thread `tid` has spent runnable, waiting for a CPU, in ns (Linux
/// `sched_info.run_delay`). Zero for an unknown thread.
pub(crate) fn run_delay_ns(tid: u64) -> u64 {
    task_get(tid).map_or(0, |task| task.cputime.run_delay_ns())
}

/// The thread group (`signal_struct`) CPU-time state of thread `tid`.
pub(crate) fn process_cputime_of(tid: u64) -> Option<Arc<crate::proc_cpu_time::ProcessCputime>> {
    task_get(tid).map(|task| task.process_cputime.clone())
}

/// Test hook: charge CPU time to a registered thread directly, as the
/// scheduler's accounting would have folded it. Only for a thread that is
/// not running (every ABI fixture identity).
#[doc(hidden)]
pub fn __test_add_cpu_ns(tid: u64, user_ns: u64, kernel_ns: u64) -> bool {
    task_get(tid).is_some_and(|task| {
        task.cputime.__test_charge(user_ns, kernel_ns);
        true
    })
}

/// Test hook: zero a registry entry's CPU accounting.
///
/// The harness task is created once for the whole run and its CPU time is
/// cumulative, so a smoke that burns a minute of CPU leaves every later one
/// starting from a minute. A test asserting "below the limit, nothing
/// fires" has to begin from a known zero or it silently depends on
/// registration order.
#[doc(hidden)]
pub fn __test_reset_cpu_ns(tid: u64) {
    if let Some(task) = task_get(tid) {
        task.cputime.__test_reset();
    }
}

/// Test hook: count one dispatch on a registered thread directly, as
/// `stamp_slice_start` would have. Only for a thread that is not running
/// (every ABI fixture identity).
#[doc(hidden)]
pub fn __test_note_dispatch(tid: u64) -> bool {
    task_get(tid).is_some_and(|task| {
        task.cputime.__test_note_dispatch();
        true
    })
}

/// Every live thread id in thread group `pid`.
///
/// `CLONE_THREAD` gives each thread its own tid under the group's shared
/// pid, so this is the set `/proc/<pid>/task/` must list and `gettid`
/// reports from. Zombies are included for the same reason they are in the
/// CPU-time sum: the task still exists until it is reaped, and Linux keeps
/// it in the group list until `release_task`.
pub fn thread_group_tids(pid: u64) -> alloc::vec::Vec<u64> {
    let mut tids = Vec::new();
    for shard in &TASKS {
        // Procfs needs only matching IDs. The registry guard pins each Task
        // during this atomic pid read; copying every Task Arc first made
        // every per-process thread walk retain and drop the whole registry.
        // No per-task work or nested lock runs while the shard is held.
        let is_of = |task: &&Arc<Task>| task.pid.load(Ordering::Relaxed) == pid;
        let held = narf_lib::sync::lock_with_room(
            || shard.tasks.lock(),
            &mut tids,
            |tasks| tasks.values().filter(is_of).count(),
        );
        tids.extend(held.values().filter(is_of).map(|task| task.tid));
    }
    tids.sort_unstable();
    tids
}

/// Total CPU time (user + system) of the thread group thread `tid` belongs
/// to, in nanoseconds — Linux's `CPUCLOCK_PROF` sample for a process.
///
/// `RLIMIT_CPU` is a PROCESS limit, not a per-thread one: a four-thread
/// process that could each burn the limit separately would get four times
/// the CPU it asked to be held to. Summing is what makes the limit mean
/// what it says.
///
/// `try_lock`, because the only caller is the timer-tick hook and that runs
/// in IRQ context, where the code it interrupted may hold the lock. `None` is
/// lock contention, and the caller simply rechecks on the next tick; a limit
/// measured in whole seconds does not care about a missed sample.
pub(crate) fn thread_group_cpu_ns_try(tid: u64) -> Option<u64> {
    let tasks = task_registry_shard(tid).tasks.try_lock()?;
    let Some(task) = tasks.get(&tid) else {
        return Some(0);
    };
    task.process_cputime
        .group_try()
        .map(narf_scheduler::TaskTimes::total_ns)
}

/// Non-blocking form for an interrupt or NMI (perf's clocks, and the
/// unix-latency-trace diagnostics). `None` means registry lock contention; an
/// absent task is a successful zero snapshot.
pub(crate) fn cpu_times_try(tid: u64) -> Option<narf_scheduler::TaskTimes> {
    let tasks = task_registry_shard(tid).tasks.try_lock()?;
    Some(
        tasks
            .get(&tid)
            .map_or_else(Default::default, |task| task.cputime.sample()),
    )
}

// ── `unix-latency-trace`: user-mode sampling profiler ────────────────
//
// "This process burns 41 s of user CPU before it starts serving" is where
// the park census runs out. It says the task is computing, not stalled,
// and nothing about WHAT. The timer trap already captures the interrupted
// RIP on every tick, so a histogram of that RIP — sampled only while the
// target task is in CPL 3 — is a profiler for free.
//
// Open-addressed, fixed-size, alloc-free: this runs in IRQ context on
// every tick, where NARF forbids allocator calls. A full table drops
// samples and says so rather than growing.

/// Number of distinct RIPs the profile can hold. Power of two — the
/// index is a mask, not a modulo.
#[cfg(feature = "unix-latency-trace")]
const PROF_SLOTS: usize = 512;
#[cfg(feature = "unix-latency-trace")]
static PROF_RIP: [AtomicU64; PROF_SLOTS] = [const { AtomicU64::new(0) }; PROF_SLOTS];
#[cfg(feature = "unix-latency-trace")]
static PROF_CNT: [AtomicU64; PROF_SLOTS] = [const { AtomicU64::new(0) }; PROF_SLOTS];
/// tid being profiled; 0 = profiling off. Set by [`dbg_proc_roster`].
#[cfg(feature = "unix-latency-trace")]
static PROF_TID: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "unix-latency-trace")]
static PROF_SAMPLES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "unix-latency-trace")]
static PROF_DROPPED: AtomicU64 = AtomicU64::new(0);

/// comm of the task to profile. Exact match, so `kwin_wayland` does not
/// also catch `kwin_wayland_wr`.
#[cfg(feature = "unix-latency-trace")]
const PROF_COMM: &str = "kwin_wayland";

/// Record one user-mode RIP sample. Called from the timer trap on every
/// tick that interrupted CPL 3; returns immediately (one relaxed load)
/// unless `tid` is the profile target, so the non-target cost is a
/// predictable branch.
#[cfg(feature = "unix-latency-trace")]
#[inline]
pub fn dbg_profile_sample(tid: u64, rip: u64) {
    if tid == 0 || PROF_TID.load(Ordering::Relaxed) != tid {
        return;
    }
    PROF_SAMPLES.fetch_add(1, Ordering::Relaxed);
    // Bucket to 16 bytes: consecutive instructions in one hot basic block
    // should land in one row rather than filling the table with
    // near-duplicates.
    let key = rip & !0xF;
    let mut idx = ((key >> 4) as usize) & (PROF_SLOTS - 1);
    for _ in 0..16 {
        let cur = PROF_RIP[idx].load(Ordering::Relaxed);
        if cur == key {
            PROF_CNT[idx].fetch_add(1, Ordering::Relaxed);
            return;
        }
        if cur == 0
            && PROF_RIP[idx]
                .compare_exchange(0, key, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            PROF_CNT[idx].fetch_add(1, Ordering::Relaxed);
            return;
        }
        idx = (idx + 1) & (PROF_SLOTS - 1);
    }
    PROF_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Print the hottest sampled RIPs for the profiled task.
///
/// Addresses are raw and unsymbolized; resolve them offline against the
/// task's mappings (the KDE work uses `INTERP_BIAS 0x4000_0000_0000`).
/// Even unresolved the shape is informative: samples clustered in one
/// narrow range are a hot loop, samples spread wide are broad work.
#[cfg(feature = "unix-latency-trace")]
fn dbg_profile_report() {
    use core::fmt::Write as _;
    let total = PROF_SAMPLES.load(Ordering::Relaxed);
    if total == 0 {
        return;
    }
    let tid = PROF_TID.load(Ordering::Relaxed);
    let dropped = PROF_DROPPED.load(Ordering::Relaxed);
    // System-wide perf deltas since the last report. Two things this
    // gives that nothing else here does:
    //
    //  * `utick`/`ktick` — a CPL-sampled user/kernel split that does NOT
    //    depend on `TASK_KERN_NS`, which the own-stack executor leaves at
    //    zero (the fold in `dispatch` is skipped whenever the syscall
    //    parked, i.e. almost always). Sampling cannot be defeated that way.
    //  * `fault` — whether a task burning user time is actually executing
    //    or thrashing on demand-paged mappings. `do_lookup_x` walking a
    //    symbol table it has to fault in page by page looks exactly like
    //    `do_lookup_x` doing arithmetic, until you count faults.
    //
    // System-wide, not per-task: fine while the profiled task dominates
    // the machine, misleading otherwise. Read it as a rate, not a total.
    static LAST: IrqSafeSpinLock<Option<narf_lib::perf::Snapshot>> = IrqSafeSpinLock::new(None);
    let now = narf_lib::perf::snapshot();
    let d = {
        let mut g = LAST.lock();
        let prev = g.replace(now);
        prev.map(|p| {
            (
                now.syscalls.saturating_sub(p.syscalls),
                now.page_faults.saturating_sub(p.page_faults),
                now.ctx.saturating_sub(p.ctx),
                now.user_ticks.saturating_sub(p.user_ticks),
                now.kernel_ticks.saturating_sub(p.kernel_ticks),
            )
        })
    };
    let (sc, pf, cx, ut, kt) = d.unwrap_or((0, 0, 0, 0, 0));
    let _ = writeln!(
        narf_console::TrapWriter,
        "PROFREP tid={tid} comm={PROF_COMM} samples={total} dropped={dropped} d_sysc={sc} d_fault={pf} d_ctx={cx} d_utick={ut} d_ktick={kt}"
    );
    // Top 8 by count. A linear rescan per pick keeps this alloc-free;
    // 8 * 512 relaxed loads every 10 s is not worth a sort buffer.
    let mut ceiling = u64::MAX;
    for _ in 0..8 {
        let mut best = (0usize, 0u64);
        for (i, cnt) in PROF_CNT.iter().enumerate() {
            let c = cnt.load(Ordering::Relaxed);
            if c > best.1 && c < ceiling {
                best = (i, c);
            }
        }
        if best.1 == 0 {
            break;
        }
        let _ = writeln!(
            narf_console::TrapWriter,
            "PROFTOP rip={:#x} n={} pct={}",
            PROF_RIP[best.0].load(Ordering::Relaxed),
            best.1,
            best.1 * 100 / total
        );
        ceiling = best.1;
    }
}

/// `unix-latency-trace`: compact roster of EVERY registered task —
/// `tid comm pid pptid state`.
///
/// `pptid`, not `ppid`, and the name is doing real work: `PARENT_OF` is
/// keyed by the child's visible PID but stores the parent's **TID**
/// (`parent_of_set(child_visible_pid, current_task_id())`). Reading it as
/// a pid silently produces a plausible-looking wrong tree.
///
/// [`dbg_park_census`] only reports PARKED tasks, so a child that is
/// running (or spinning) is invisible to it. That is exactly the gap when
/// the question is "which child is this parent blocked in `wait4` for":
/// the parent shows `wantpid=N`, and without a roster there is nothing to
/// resolve N against. Pair the two.
///
/// Same timer-trap hazards as [`dbg_park_census`]; see its note.
#[cfg(feature = "unix-latency-trace")]
pub fn dbg_proc_roster() {
    use core::fmt::Write as _;
    let tasks = task_registry_snapshot();
    for t in tasks {
        let pid = t.pid.load(Ordering::Relaxed);
        let cpu = crate::handlers::cpu_split_ns_try(t.tid);
        // Arm the profiler on the first task that matches. Done here
        // because this is where comms are already being resolved; the
        // trap-side sampler only does a relaxed compare against the tid.
        if PROF_TID.load(Ordering::Relaxed) == 0
            && crate::handlers::proc_comm_of_task_try(t.tid).as_deref() == Some(PROF_COMM)
        {
            PROF_TID.store(t.tid, Ordering::Relaxed);
        }
        let _ = writeln!(
            narf_console::TrapWriter,
            "PROCREP tid={} comm={} pid={} pptid={} st={} parked={} ums={} kms={}",
            t.tid,
            crate::handlers::proc_comm_of_task_try(t.tid).unwrap_or_default(),
            pid,
            crate::handlers::parent_of_get_try(pid).map_or(-1i64, |p| p as i64),
            t.state.load(Ordering::Relaxed),
            t.uctx.parked_in_syscall.load(Ordering::Relaxed) as u8,
            // User vs in-syscall ms. A process that burns tens of seconds
            // before it starts serving is either computing (user — nothing
            // the kernel can fix) or paying for syscalls/faults (kernel —
            // ours). The single summed figure /proc/<pid>/stat feeds the
            // probe cannot tell those apart.
            cpu.map_or(u64::MAX, |(u, _)| u / 1_000_000),
            cpu.map_or(u64::MAX, |(_, k)| k / 1_000_000),
        );
        // argv, on its own line. `comm` alone cannot distinguish
        // `plasma-keyboard` run as a long-lived input method from the same
        // binary run as a one-shot query — and that distinction is the whole
        // question when a parent is blocked in `wait4` for it. PROC_ARGV is
        // written at execve time against the exec'ing task, so cloned
        // threads have no entry and drop out here on their own.
        let Some(argv) = crate::handlers::proc_argv_of_task_try(t.tid) else {
            continue;
        };
        if argv.is_empty() {
            continue;
        }
        let _ = write!(narf_console::TrapWriter, "PROCARGV tid={} argv=", t.tid);
        // NUL-separated pack -> one space-free token per argument, so a
        // line mangled by cross-CPU interleaving is still parseable.
        for (i, arg) in argv.split(|&b| b == 0).take(12).enumerate() {
            if arg.is_empty() {
                continue;
            }
            let _ = write!(
                narf_console::TrapWriter,
                "{}",
                if i == 0 { "" } else { "|" }
            );
            for &b in arg.iter().take(64) {
                let _ = write!(
                    narf_console::TrapWriter,
                    "{}",
                    if b.is_ascii_graphic() { b as char } else { '.' }
                );
            }
        }
        let _ = writeln!(narf_console::TrapWriter);
    }
    dbg_profile_report();
}

/// `unix-latency-trace`: print a one-line park report for every task
/// currently parked in a syscall.
///
/// The stall watchdog's own reports list only tasks that are NOT in a
/// healthy interruptible park, and only when a detector fires; this census
/// lists every parked task and repeats, which is what attributing a
/// process that freezes MINUTES into the session (with nothing stalled)
/// requires.
///
/// `scans` (`dbg_poll_scans`) is the progress signal that matters: a
/// healthy parked poller re-executes its syscall on a 1 ms deadline, so
/// `scans`/`checks` climb. Both frozen across successive reports, with
/// `parked=1`, is a park that never re-fires.
///
/// Called from the timer trap, so it inherits that context's hazards: it
/// allocates (the snapshot Vec) and holds `Arc<Task>` clones. Both are
/// things NARF's task-lifetime rules tell IRQ paths not to do. It is safe
/// only because `TASKS` holds a ref for every task listed, so no drop here
/// is ever the last one — and it is compiled out entirely without the
/// feature. Do not promote this to a non-debug path.
#[cfg(feature = "unix-latency-trace")]
pub fn dbg_park_census(tag: &str) {
    use core::fmt::Write as _;
    let tasks = task_registry_snapshot();
    for t in tasks {
        let uc = &t.uctx;
        if !uc.parked_in_syscall.load(Ordering::Relaxed) {
            continue;
        }
        let _ = writeln!(
            narf_console::TrapWriter,
            "PARKREP{tag} tid={} comm={} pid={} pptid={} st={} scans={} checks={} pnfds={} epfd_enc={} netio={} waitchild={} wantpid={} waitid={} waitopts={:#x} futex={:#x} flock={:#x} deadline={:#x}",
            t.tid,
            crate::handlers::proc_comm_of_task_try(t.tid).unwrap_or_default(),
            t.pid.load(Ordering::Relaxed),
            crate::handlers::parent_of_get_try(t.pid.load(Ordering::Relaxed))
                .map_or(-1i64, |p| p as i64),
            t.state.load(Ordering::Relaxed),
            uc.dbg_poll_scans.load(Ordering::Relaxed),
            uc.dbg_park_checks.load(Ordering::Relaxed),
            uc.poll_wait_nfds.load(Ordering::Relaxed),
            uc.epoll_wait_fd.load(Ordering::Relaxed),
            uc.net_io_wait.load(Ordering::Relaxed) as u8,
            uc.wait_child_pending.load(Ordering::Relaxed) as u8,
            // `wait4`'s target: >0 a specific pid, -1 any child, 0 own
            // process group. Meaningless unless `waitchild=1`, but printed
            // unconditionally so a stale value is visible rather than
            // silently masked.
            uc.wait_child_want_pid.load(Ordering::Relaxed),
            // WHICH wait syscall, and with what options — a glibc
            // `waitpid(pid, ., 0)` and a Qt/glib `waitid(P_PID, ., WEXITED)`
            // look identical once parked, and they implicate completely
            // different userspace machinery.
            uc.wait_child_is_waitid.load(Ordering::Relaxed) as u8,
            uc.wait_child_options.load(Ordering::Relaxed),
            uc.futex_uaddr.load(Ordering::Relaxed),
            uc.flock_key.load(Ordering::Relaxed),
            uc.sleep_deadline_ns.load(Ordering::Relaxed),
        );
        // The fd set itself, not just its size. "Parked in poll, scanning
        // hard, and STILL not accepting" has two completely different
        // causes, and only the set tells them apart: if the starved
        // listener's fd is absent, the acceptor never asked about it (its
        // own event loop); if present, the scan is being asked and
        // answering wrong (ours). Truncated at POLL_WAIT_RECORD_MAX — the
        // `+` marks a set too wide to see all of.
        let n = uc.poll_wait_nfds.load(Ordering::Relaxed) as usize;
        if n > 0 {
            let shown = n.min(crate::user_task::POLL_WAIT_RECORD_MAX);
            let _ = write!(narf_console::TrapWriter, "PARKFDS{tag} tid={} fds=", t.tid);
            for i in 0..shown {
                // Slot encoding (see poll::record_poll_wait):
                // `events << 32 | (fd + 1)`; 0 = unused slot.
                let slot = uc.poll_wait_fds[i].load(Ordering::Relaxed);
                let fd = (slot as u32).wrapping_sub(1) as i32;
                // The concrete FileOps type behind the fd, same source
                // /proc/<pid>/fd uses for its `anon_inode:[Type]` link. An fd
                // NUMBER says nothing; "this poller has been sitting on
                // fd 50 for two minutes" only becomes a lead once fd 50 is
                // named a socket, a timerfd, or an inotify.
                // NOT `type_name_of_val(&*e.ops)`: `ops` is a `dyn FileOps`,
                // and that returns the TRAIT object's name — every fd comes
                // back "FileOps". `stat().file_type`
                // is the real discriminator: Socket vs Fifo vs Special is
                // exactly the distinction a starved poller turns on.
                // `rdy` = the level the fd's wait queue publishes (POLL_* bits,
                // 0 for a file that publishes none). This
                // is the smoking-gun discriminator for a parked poller: a task
                // parked in ppoll on an fd whose `rdy` shows the bit it asked
                // for (e.g. an eventfd `rdy=0x1` while events wants POLLIN) is
                // a KERNEL wake bug (it should have returned); a task parked on
                // an fd with `rdy=0x0` is correctly asleep and waiting for a
                // producer that never came (e.g. a Qt dispatcher eventfd whose
                // wakeUp write was elided in userspace).
                let (kind, rdy) = if fd >= 0 {
                    crate::fd::try_with_table(t.tid, |tab| {
                        tab.get(fd as u32).map(|e| {
                            let k = match e.ops.stat().mode.file_type {
                                narf_filesystem::FileType::Socket => "sock",
                                narf_filesystem::FileType::Fifo => "fifo",
                                narf_filesystem::FileType::Special => "chr",
                                narf_filesystem::FileType::Block => "blk",
                                narf_filesystem::FileType::File => "reg",
                                narf_filesystem::FileType::Dir => "dir",
                                narf_filesystem::FileType::Symlink => "lnk",
                            };
                            // The published level only: a provider's poll
                            // may consume what it reports, or sleep.
                            let ready = e.ops.readiness_mask().unwrap_or(0);
                            (k, ready)
                        })
                    })
                    .flatten()
                    .unwrap_or(("?", 0))
                } else {
                    ("-", 0)
                };
                let _ = write!(
                    narf_console::TrapWriter,
                    "{}{}/{:#x}/{}:rdy={:#x}",
                    if i == 0 { "" } else { "," },
                    fd,
                    (slot >> 32) as u32,
                    kind,
                    rdy
                );
            }
            let _ = writeln!(
                narf_console::TrapWriter,
                "{}",
                if n > shown { "+" } else { "" }
            );
        }
    }
}

/// One task's park state, for the stall watchdog's dump
/// ([`dbg_park_snapshot`]).
#[derive(Clone, Copy, Debug)]
pub struct ParkSnapshot {
    pub tid: u64,
    pub pid: u64,
    pub state: u32,
    pub deadline: u64,
    pub futex: u64,
    pub futex_ns: u64,
    pub futex_gen: u64,
    pub futex_val: u32,
    pub netio: bool,
    pub waitchild: bool,
    pub flock: usize,
    pub parked: bool,
    // Park-path discriminators — which interruptible wait the task is in, so a
    // parked task that is in NONE of the wakeable waits (all zero/false) but
    // still has `parked=true` + a pending signal is the waker-less strand.
    /// `sigtimedwait`/`sigwaitinfo` set (0 = not in one).
    pub sigwait: u64,
    /// Blocking fd-0 read park.
    pub console_read: bool,
    /// `epoll_wait` fd, biased +1 (0 = not in `epoll_wait`).
    pub epoll_fd: u64,
    /// Whether `wake_signal` can rouse it.
    pub has_sigwaker: bool,
    /// Parked in an uninterruptible wait (see [`check_hung_tasks`]).
    pub uninterruptible: bool,
}

/// Diagnostic snapshot for the stall watchdog: one entry per registered
/// task. Clones the Arcs out under the registry lock, reads the atomics
/// lock-free after.
pub fn dbg_park_snapshot() -> alloc::vec::Vec<ParkSnapshot> {
    let tasks = task_registry_snapshot();
    tasks
        .iter()
        .map(|t| ParkSnapshot {
            tid: t.tid,
            pid: t.pid.load(Ordering::Relaxed),
            state: t.state.load(Ordering::Relaxed),
            deadline: t.uctx.sleep_deadline_ns.load(Ordering::Relaxed),
            futex: t.uctx.futex_uaddr.load(Ordering::Relaxed),
            futex_ns: t.uctx.futex_namespace.load(Ordering::Relaxed),
            futex_gen: t.uctx.futex_park_gen.load(Ordering::Relaxed),
            futex_val: t.uctx.futex_val.load(Ordering::Relaxed),
            netio: t.uctx.net_io_wait.load(Ordering::Relaxed),
            waitchild: t.uctx.wait_child_pending.load(Ordering::Relaxed),
            flock: t.uctx.flock_key.load(Ordering::Relaxed),
            parked: t.uctx.parked_in_syscall.load(Ordering::Relaxed),
            sigwait: t.uctx.sigwait_set.load(Ordering::Relaxed),
            console_read: t.uctx.console_read_pending.load(Ordering::Relaxed),
            epoll_fd: t.uctx.epoll_wait_fd.load(Ordering::Relaxed),
            has_sigwaker: crate::handlers::dbg_has_signal_waker(t.tid),
            uninterruptible: in_uninterruptible_park(t),
        })
        .collect()
}

// ── hung-task detector (Linux `kernel/hung_task.c`) ─────────────────

/// `CONFIG_DEFAULT_HUNG_TASK_TIMEOUT`, seconds.
pub const HUNG_TASK_TIMEOUT_SECS: u64 = 120;

/// `sysctl_hung_task_warnings` default: reports per boot.
pub const HUNG_TASK_WARNINGS: u64 = 10;

/// Whether `t` is parked in an uninterruptible wait — NARF's
/// TASK_UNINTERRUPTIBLE.
///
/// NARF has no per-task sleep state; the park entry point decides it:
///
/// | Park                                        | Linux state           |
/// |---------------------------------------------|-----------------------|
/// | `park_pending_future` — a synchronous kernel wait: filesystem I/O, a kernel `Mutex`, a btrfs gate | `D` (uninterruptible) |
/// | `own_stack_park_until` — nanosleep/pause, futex, poll/ppoll/select, epoll_wait, socket/pipe/tty I/O (`net_io_wait`, `console_read_pending`), sigtimedwait, flock/F_SETLKW, SysV sem/msg, fifo open | `S` (interruptible)   |
/// | `own_stack_wait_child` — wait4/waitid       | `S` (interruptible)   |
/// | job-control stop / ptrace stop               | `T` / `t`             |
///
/// The interruptible parks all register the task's signal waker and end on
/// a deliverable signal; a synchronous kernel wait ends only when its
/// future completes. Some of those futures also give up on SIGKILL
/// (`narf_filesystem::killable`), which Linux would call TASK_KILLABLE and
/// skip. NARF counts them as uninterruptible anyway: the kill arm is inside
/// the awaited future, not a task state, and it wraps waits Linux performs
/// uninterruptibly — btrfs bio completion among them — so skipping them
/// would hide the I/O stalls this detector exists to report.
fn in_uninterruptible_park(t: &Task) -> bool {
    t.state.load(Ordering::Acquire) != TASK_ZOMBIE
        && t.uctx.parked_in_syscall.load(Ordering::Acquire)
        && t.uctx.park_site.load(Ordering::Relaxed) & crate::handlers::PARK_SITE_UNINTERRUPTIBLE
            != 0
}

/// Linux `task_is_hung`: `Some(blocked_ns)` when `t` is in an
/// uninterruptible wait it entered at least `timeout_ns` ago, judged by its
/// uninterruptible-park count not having moved since this detector first
/// saw it (a task woken and parked again counts as a new wait).
fn task_is_hung(t: &Task, now_ns: u64, timeout_ns: u64) -> Option<u64> {
    if !in_uninterruptible_park(t) {
        return None;
    }
    let switches = t.uctx.uninterruptible_parks.load(Ordering::Relaxed);
    if switches == 0 {
        return None;
    }
    if switches != t.hung_last_switch_count.load(Ordering::Relaxed) {
        t.hung_last_switch_count.store(switches, Ordering::Relaxed);
        t.hung_last_switch_ns.store(now_ns, Ordering::Relaxed);
        return None;
    }
    let blocked = now_ns.saturating_sub(t.hung_last_switch_ns.load(Ordering::Relaxed));
    (blocked >= timeout_ns).then_some(blocked)
}

/// Linux `check_hung_uninterruptible_tasks`: report every user task that
/// has sat in one uninterruptible wait for `timeout_ns` (0 disables), while
/// `warnings` lasts (`sysctl_hung_task_warnings`; `u64::MAX` is unlimited).
/// Returns how many tasks were hung this round, reported or not.
///
/// The report names what Linux's does — the task, how long, and where it
/// waits (the park site `/proc/<pid>/stack` shows; for a lock, the lock's
/// `lock()` call site and the waiter it holds) — in place of a stack trace.
///
/// Runs from the stall watchdog's timer tick: the registry snapshot and the
/// site strings allocate, as the watchdog's other task scans do, and the
/// task name is read without waiting for its lock.
pub fn check_hung_tasks(now_ns: u64, timeout_ns: u64, warnings: &AtomicU64) -> usize {
    use core::fmt::Write as _;
    if timeout_ns == 0 {
        return 0;
    }
    let mut hung = 0;
    for t in task_registry_snapshot() {
        let Some(blocked_ns) = task_is_hung(&t, now_ns, timeout_ns) else {
            continue;
        };
        hung += 1;
        let left = warnings.load(Ordering::Relaxed);
        if left == 0 {
            continue;
        }
        if left != u64::MAX {
            warnings.store(left - 1, Ordering::Relaxed);
        }
        let mut comm = [0u8; 16];
        let n = crate::handlers::proc_comm_of_task_into(t.tid, &mut comm);
        let comm = core::str::from_utf8(&comm[..n]).unwrap_or("?");
        let pid = t.pid.load(Ordering::Relaxed);
        let _ = writeln!(
            narf_console::TrapWriter,
            "INFO: task {comm}:{pid} blocked for more than {} seconds.",
            blocked_ns / 1_000_000_000
        );
        // A hung task's syscall number comes from `in_syscall`, which is
        // only recorded once a reader has armed the latch (see
        // `IN_SYSCALL_TRACKING`): arm it here so later reports name the
        // syscall. This report itself may still read 0 ("running") for a
        // syscall that began before the first arming.
        note_in_syscall_reader();
        let syscall = t.uctx.in_syscall.load(Ordering::Relaxed);
        let (kind, site) = match crate::handlers::parked_wait_site(t.tid) {
            Some(lock) => ("lock", Some(lock)),
            None => ("site", crate::handlers::parked_park_site(t.tid)),
        };
        let _ = writeln!(
            narf_console::TrapWriter,
            "      tid={} state=D syscall={} {kind}={}",
            t.tid,
            syscall.wrapping_sub(1) as i32,
            site.as_deref().unwrap_or("?")
        );
        let _ = writeln!(
            narf_console::TrapWriter,
            "\"sysctl.kernel.hung_task_timeout_secs=0\" on the kernel command line disables this message."
        );
        if left == 1 {
            let _ = writeln!(
                narf_console::TrapWriter,
                "Future hung task reports are suppressed, see sysctl kernel.hung_task_warnings"
            );
        }
    }
    hung
}

/// The kernel half of Linux `check_hung_uninterruptible_tasks`: report
/// every uninterruptible kernel wait ([`narf_lib::hung_task`] — an async
/// mutex waiter, a btrfs transaction join or close) that has lasted
/// `timeout_ns` (0 disables), sharing `warnings` with [`check_hung_tasks`].
/// Returns how many were hung this round, reported or not.
///
/// A user task parked in an uninterruptible syscall wait is
/// [`check_hung_tasks`]'s to report (with its pid and park site) and is
/// skipped here. Each report names the task (a kernel task by its future's
/// function, as Linux names a kthread), how long, the kind of wait, the
/// call that waits, the lock or gate, and the kind's detail — the waiter
/// id, the closing task, the operations still joined.
///
/// Runs from the stall watchdog's timer tick: the registry scan is
/// lock-free and nothing here allocates or waits for a lock.
pub fn check_hung_kernel_tasks(now_ns: u64, timeout_ns: u64, warnings: &AtomicU64) -> usize {
    use core::fmt::Write as _;
    if timeout_ns == 0 {
        return 0;
    }
    let mut hung = 0;
    narf_lib::hung_task::for_each_blocked(|w| {
        let blocked_ns = now_ns.saturating_sub(w.since_ns);
        if blocked_ns < timeout_ns {
            return;
        }
        let anonymous = narf_lib::hung_task::owner_is_anonymous(w.owner);
        let user = if anonymous {
            None
        } else {
            try_with_task(w.owner, |t| {
                (in_uninterruptible_park(t), t.pid.load(Ordering::Relaxed))
            })
        };
        if user.is_some_and(|(parked, _)| parked) {
            return;
        }
        hung += 1;
        let left = warnings.load(Ordering::Relaxed);
        if left == 0 {
            return;
        }
        if left != u64::MAX {
            warnings.store(left - 1, Ordering::Relaxed);
        }
        let origin = if anonymous || user.is_some() {
            None
        } else {
            narf_scheduler::dbg_task_origin(w.owner)
        };
        let secs = blocked_ns / 1_000_000_000;
        let mut out = narf_console::TrapWriter;
        let _ = match (anonymous, user, origin) {
            (true, _, _) => writeln!(
                out,
                "INFO: task block_on/{}:0 blocked for more than {secs} seconds.",
                w.owner & !(1 << 63)
            ),
            (false, Some((_, pid)), _) => {
                let mut comm = [0u8; 16];
                let n = crate::handlers::proc_comm_of_task_into(w.owner, &mut comm);
                let comm = core::str::from_utf8(&comm[..n]).unwrap_or("?");
                writeln!(
                    out,
                    "INFO: task {comm}:{pid} blocked for more than {secs} seconds."
                )
            }
            (false, None, origin) => writeln!(
                out,
                "INFO: task {}:{} blocked for more than {secs} seconds.",
                origin.map_or("kworker", |(o, _)| narf_scheduler::origin_comm(o)),
                w.owner
            ),
        };
        let (site_file, site_line) = w.site.map_or(("?", 0), |s| (s.file(), s.line()));
        let _ = writeln!(
            out,
            "      task={} state=D wait=\"{}\" at {site_file}:{site_line} object={:#x} {}={}",
            w.owner, w.kind.name, w.object, w.kind.detail, w.detail
        );
        if let Some((origin, spawned)) = origin {
            let _ = writeln!(
                out,
                "      kernel task {origin} spawned at {}:{}",
                spawned.file(),
                spawned.line()
            );
        }
        let _ = writeln!(
            out,
            "\"sysctl.kernel.hung_task_timeout_secs=0\" on the kernel command line disables this message."
        );
        if left == 1 {
            let _ = writeln!(
                out,
                "Future hung task reports are suppressed, see sysctl kernel.hung_task_warnings"
            );
        }
    });
    hung
}

/// Return `(tid, pid, epfd)` after four consecutive sightings of a listed
/// event in a single park. The list can contain stale entries, so this is
/// evidence to investigate, not proof that an event could be delivered.
///
/// Like the poll probe below (NARF github.com/hodgesds/narf at 6d7d1c5d63,
/// userspace/src/task.rs), track progress separately for each task. A busy
/// thread can finish many waits on the same fd between watchdog samples.
pub fn dbg_stranded_wakes() -> alloc::vec::Vec<(u64, u64, u32)> {
    let tasks = task_registry_snapshot();
    let mut out = alloc::vec::Vec::new();
    for t in tasks {
        let uc = &t.uctx;
        let encoded = uc.epoll_wait_fd.load(Ordering::Acquire);
        if encoded == 0 {
            continue;
        }
        let epfd = (encoded - 1) as u32;
        let samples = &uc.dbg_epoll_ready_samples;
        let seen = samples.load(Ordering::Relaxed);
        if !uc.parked_in_syscall.load(Ordering::Relaxed)
            || !crate::epoll::epoll_fd_has_listed(t.tid, epfd)
        {
            samples.store(0, Ordering::Relaxed);
            continue;
        }
        // The task can publish another park during the fd lookup. Never
        // overwrite its reset with a count carried over from a prior park.
        let recorded = samples.compare_exchange(
            seen,
            seen.saturating_add(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        if recorded.is_ok() && seen >= 3 && uc.epoll_wait_fd.load(Ordering::Acquire) == encoded {
            out.push((t.tid, t.pid.load(Ordering::Relaxed), epfd));
        }
    }
    out
}

/// One reported stranded `poll`/`ppoll` waiter:
/// `(tid, pid, fd, revents, park_checks, deadline_ns, net_io_wait,
/// wait_child_pending, stopped, scans)`.
pub type StrandedPollWaiter = (u64, u64, i32, u32, u64, u64, bool, bool, bool, u64);

/// Parked tasks whose recorded `poll`/`ppoll` fd set already contains a
/// ready descriptor, and which have not re-scanned since the previous
/// sighting (see the latch discussion below).
///
/// The epoll-only [`dbg_stranded_wakes`] could not see the case that
/// actually matters: a glib main loop (KWin, and every Qt application
/// using the GLib event dispatcher) parks in `ppoll`, not `epoll_wait`,
/// so its `epoll_wait_fd` is never set and it never appears there.
///
/// A ready fd on a "parked" task is NOT by itself evidence of a strand,
/// and `park_checks` does not make it one. `parked_in_syscall` is set
/// before the park but cleared only at syscall EXIT, so a task cycling
/// park → wake → re-execute → scan → park reads as parked for the whole
/// duration of a healthy blocking poll — with `park_checks` climbing
/// ~100/s off the backstop the entire time. Sampling a ready fd anywhere
/// in that window reports a WORKING compositor as stranded, which is
/// exactly what this probe did before the latch below existed.
///
/// `scans` is the discriminator, applied as a two-sample latch (see
/// [`crate::user_task::UserTaskCtx::dbg_poll_strand_latch`]): a task is
/// reported only if it is seen twice with a ready fd and has NOT re-run
/// its own `poll_common` readiness scan in between. A healthy poller
/// re-scans within one ~10 ms backstop, so a full watchdog interval
/// without one means the syscall genuinely never re-executes.
///
/// `park_checks` is still printed, but as a SECONDARY split of a
/// confirmed strand: climbing means the park loop reconsiders the task
/// and the stay-parked decision is wrong; frozen means the task is never
/// reconsidered at all — a lost wake. Those need opposite fixes.
///
/// The trailing fields discriminate WHICH park a frozen task is actually
/// in — `dbg_park_checks` only counts `park_should_block` /
/// `UserTaskFuture::poll` passes, and two park sites bypass both the
/// counter and the ~10 ms wheel backstop entirely:
///   * `wait_child_pending` — the task parked through
///     `own_stack_wait_child` (wait-child + signal waker only; no wheel
///     slot, no io waiter, no counter bump). A ppoll that reaches
///     `own_stack_block` with this flag stale-true is misrouted there.
///   * `stopped` — the task parked through `park_should_block`'s
///     job-stop arm (signal waker only; no wheel slot by design).
///   * `deadline_ns`/`net_io_wait` — a healthy deadline-arm park shows
///     `deadline != 0` + `net_io_wait == true` (io waiter + wheel
///     backstop armed). `deadline == 0` while parked means a
///     `wake_one` consumed the park state but the executor never
///     re-polled the slot — an executor/queue-side lost wake.
///   * `scans` — how many readiness passes this task's OWN poll park has
///     run (`UserTaskCtx::dbg_poll_scans`). Sample it twice: advancing
///     while an fd stays ready means `poll_scan` and this scan disagree
///     about the same fd; frozen means the syscall never re-executes.
///     `park_checks` cannot answer this — it climbs in both cases.
pub fn dbg_stranded_poll_waiters() -> alloc::vec::Vec<StrandedPollWaiter> {
    let tasks = task_registry_snapshot();
    let mut out = alloc::vec::Vec::new();
    for t in tasks {
        if !t.uctx.parked_in_syscall.load(Ordering::Relaxed) {
            continue;
        }
        let n = t.uctx.poll_wait_nfds.load(Ordering::Acquire) as usize;
        if n == 0 {
            continue;
        }
        let recorded = n.min(crate::user_task::POLL_WAIT_RECORD_MAX);
        let scans = t.uctx.dbg_poll_scans.load(Ordering::Relaxed);
        let mut candidate = false;
        let mut ready_fds: alloc::vec::Vec<(i32, u32)> = alloc::vec::Vec::new();
        for slot in t.uctx.poll_wait_fds.iter().take(recorded) {
            let packed = slot.load(Ordering::Relaxed);
            if packed == 0 {
                continue;
            }
            // Stored as `(events << 32) | (fd + 1)` so a zeroed slot is
            // unambiguously "empty" rather than "fd 0".
            let fd = ((packed & 0xFFFF_FFFF) as u32).wrapping_sub(1) as i32;
            let want = (packed >> 32) as u32;
            // This runs from the timer interrupt, so it reads the level that
            // the file's own wait queue publishes and asks the file nothing:
            // a provider's `poll` may consume what it reports or sleep on a
            // mutex. A file with no published level is not judged. The mask
            // is `poll_scan`'s: `events | ERR|HUP|NVAL`, and a descriptor
            // closed since is POLLNVAL, which `poll_scan` returns at once.
            // No file reference is taken, so none is dropped here.
            let always = crate::poll::POLL_ERR | crate::poll::POLL_HUP | crate::poll::POLL_NVAL;
            let ready = crate::fd::try_with_table(t.tid, |tbl| match tbl.get(fd as u32) {
                Some(entry) => entry.ops.readiness_mask().unwrap_or(0),
                None => crate::poll::POLL_NVAL,
            })
            .unwrap_or(0);
            if ready & (want | always) != 0 {
                candidate = true;
                ready_fds.push((fd, ready & (want | always)));
            }
        }
        // Two-sample latch (see `dbg_poll_strand_latch`), applied ONCE per
        // task after the whole fd set has been scanned — never per fd. A
        // per-fd decision arms the latch on the first ready fd and then
        // reports the SECOND one in the same pass off that fresh arm,
        // which defeats the two-sample rule for any multi-fd poll set (and
        // a wedged compositor's set is always multi-fd).
        //
        // Report only a task seen with a ready fd AND an unchanged scan
        // count since the previous sighting; otherwise arm/re-arm and stay
        // quiet. Without this the report cannot tell a wedged poller from a
        // working one, because `parked_in_syscall` stays true across a
        // healthy poll's whole park → wake → re-execute → scan cycle.
        if candidate {
            let latch = t.uctx.dbg_poll_strand_latch.load(Ordering::Relaxed);
            if latch != scans.wrapping_add(1) {
                t.uctx
                    .dbg_poll_strand_latch
                    .store(scans.wrapping_add(1), Ordering::Relaxed);
                continue;
            }
            for (fd, revents) in ready_fds {
                out.push((
                    t.tid,
                    t.pid.load(Ordering::Relaxed),
                    fd,
                    // The revents `poll_scan` would have returned — the
                    // unrequested-but-always-reported bits included, so a
                    // HUP/NVAL strand prints its actual cause.
                    revents,
                    t.uctx.dbg_park_checks.load(Ordering::Relaxed),
                    t.uctx.sleep_deadline_ns.load(Ordering::Relaxed),
                    t.uctx.net_io_wait.load(Ordering::Relaxed),
                    t.uctx.wait_child_pending.load(Ordering::Relaxed),
                    crate::handlers::is_task_stopped(t.tid),
                    scans,
                ));
            }
        } else {
            // Nothing ready this pass — disarm, so a task that becomes a
            // candidate later gets a fresh two-sample window instead of
            // being reported on its first sighting off a stale latch.
            t.uctx.dbg_poll_strand_latch.store(0, Ordering::Relaxed);
        }
    }
    out
}

/// The task currently executing on this CPU, if the scheduler has one
/// published. `None` in kernel-test harness contexts.
pub fn current_task() -> Option<Arc<Task>> {
    let tid = crate::handlers::current_task_id();
    if tid == 0 {
        return None;
    }
    task_get_local(tid)
}

/// Advance the current task's process-child placement sequence.
///
/// This is deliberately task-local rather than global: independent children
/// may fork helpers without perturbing their parent's placement rotation.
pub(crate) fn current_next_fork_sequence(current_cpu: u32) -> Option<(u32, u64)> {
    let ptr = narf_scheduler::stackful::current_user_context().cast::<Task>();
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `publish_current_task` installs `Arc::as_ptr(task)` and the
    // in-flight `UserTaskFuture` retains that Arc for this complete syscall.
    let task = unsafe { &*ptr };
    let base = task
        .fork_base_cpu
        .compare_exchange(u32::MAX, current_cpu, Ordering::Relaxed, Ordering::Relaxed)
        .map_or_else(|base| base, |_| current_cpu);
    Some((base, task.fork_sequence.fetch_add(1, Ordering::Relaxed)))
}

/// Flip a task to ZOMBIE at the top of its exit path. Idempotent;
/// returns `false` if the task was unknown (kernel-test contexts).
pub fn mark_zombie(tid: u64) -> bool {
    mark_zombie_inner(tid, false)
}

/// [`mark_zombie`] for a thread-group leader whose group lives on. An exec by
/// another thread may bring its task back (`crate::group_exec`), so its
/// native authority is only invalidated, as by an exec, and not retired for
/// good. The scheduler retires it when the task's slot goes.
pub(crate) fn mark_leader_zombie(tid: u64) -> bool {
    mark_zombie_inner(tid, true)
}

fn mark_zombie_inner(tid: u64, may_return: bool) -> bool {
    match task_get_local(tid) {
        Some(t) => {
            #[cfg(feature = "native-ring")]
            if may_return {
                t.authority_control.replace_image();
            } else {
                t.authority_control.retire();
            }
            #[cfg(not(feature = "native-ring"))]
            let _ = may_return;
            // A task that parked in the syscall it exits from (a killable
            // wait SIGKILL ended, a fault taken by `exit_group`'s robust-list
            // walk) never returns through the dispatcher that clears this. A
            // zombie is parked in nothing: left set, `/proc/<pid>/wchan`,
            // `syscall` and `stack` kept naming that syscall, decoded from a
            // kernel stack the task no longer owns, for as long as the zombie
            // waited to be reaped — dead tasks read as stuck ones.
            t.uctx.parked_in_syscall.store(false, Ordering::Release);
            t.uctx.park_site.store(0, Ordering::Relaxed);
            t.uctx.yield_site.store(0, Ordering::Relaxed);
            t.uctx.in_syscall.store(0, Ordering::Relaxed);
            t.state.store(TASK_ZOMBIE, Ordering::Release);
            true
        }
        None => false,
    }
}

/// True if `tid`'s task has EXITED — it is a zombie (exited, not yet reaped)
/// or already gone from the registry (reaped). A live/running task returns
/// false. Because the registry holds exactly one entry per task from spawn to
/// reap, "absent" is unambiguously "reaped".
///
/// This is the authoritative, pid-reuse-SAFE signal a pidfd needs: TaskIds are
/// globally unique and never recycled, unlike the ProcessId that keys the
/// pidfd `exited` cache. See `pidfd::PidFdFile::poll_readiness` — that cache
/// can be missed if the pid is released back to the pool before the exiting
/// task's observer fires, which would otherwise strand the pidfd
/// un-signalable forever.
pub fn task_has_exited(tid: u64) -> bool {
    match task_get(tid) {
        None => true,
        Some(t) => t.state.load(Ordering::Acquire) == TASK_ZOMBIE,
    }
}

/// `release_task()`: drop the registry's reference at reap time. The
/// memory is freed when the last outstanding `Arc` drops (typically
/// the executor slot's future, if it hasn't been dropped already).
/// Returns the removed task so callers can log/inspect.
pub fn release_task(tid: u64) -> Option<Arc<Task>> {
    // Identity writers take this before replacing a limits binding. Pair it
    // with unregistration so a rebind that already resolved this Task cannot
    // publish an owner/index entry after its release has completed.
    let _identity = crate::handlers::PID_TASK_MUTATION.lock();
    let owner = task_get(tid)?;
    let _binding = owner.rlimit_override.lock();
    let removed = task_registry_shard(tid).tasks.lock().remove(&tid);
    // `__exit_signal`: the released thread's times stay in its group's total.
    if removed.is_some() {
        owner.process_cputime.leave(&owner.cputime);
        owner.cpu_timers.close();
        owner.io_group.leave(&owner.io_accounting);
        owner.cred.release();
        crate::task_events::freed(&owner.cputime);
    }
    // Every retained-target transaction takes this task's binding gate before
    // revalidating TASKS. Unregistration therefore needs no shared process
    // lock; siblings retain their own owners and may keep using their limits.
    // Never hold TASKS while taking the lifecycle index lock or dropping it.
    crate::handlers::rlimit_retire_key(tid);
    crate::proc_identity::retire(tid, &owner.proc_identity);
    removed
}

/// Snapshot every registered task's `(tid, pid)`. The OOM killer scans this
/// to score candidates without holding the registry lock across address-space
/// resolution (which locks the scheduler ready queues) — that nesting is the
/// kind of lock-order inversion the rest of the tree is careful to avoid.
pub fn snapshot_identities() -> alloc::vec::Vec<(u64, u64)> {
    let mut identities: Vec<(u64, u64)> = task_registry_snapshot()
        .into_iter()
        .map(|t| (t.tid, t.pid.load(Ordering::Relaxed)))
        .collect();
    identities.sort_unstable_by_key(|(tid, _)| *tid);
    identities
}

/// Visit every registered task's `(tid, pid)` in ascending TaskId order.
///
/// The fixed-size batch keeps the walk allocation-free, and the callback runs
/// without the task-registry lock held so it may resolve scheduler state or
/// take signal locks without introducing a lock-order cycle. TaskIds are
/// monotonic and never reused, so a concurrent removal can only make an entry
/// stale and a concurrent insertion appears later in this walk.
pub(crate) fn for_each_identity(mut visit: impl FnMut(u64, u64) -> bool) {
    const BATCH: usize = 32;
    let mut after = None;
    loop {
        let mut batch = [(0u64, 0u64); BATCH];
        let mut len = 0;
        let lower = after.map_or(core::ops::Bound::Unbounded, core::ops::Bound::Excluded);
        for shard in &TASKS {
            let tasks = shard.tasks.lock();
            for (&tid, task) in tasks
                .range((lower, core::ops::Bound::Unbounded))
                .take(BATCH)
            {
                let item = (tid, task.pid.load(Ordering::Relaxed));
                let insert_at = batch[..len].partition_point(|existing| existing.0 < tid);
                if insert_at == BATCH {
                    continue;
                }
                if len < BATCH {
                    len += 1;
                }
                if insert_at + 1 < len {
                    batch.copy_within(insert_at..len - 1, insert_at + 1);
                }
                batch[insert_at] = item;
            }
        }
        for &(tid, pid) in &batch[..len] {
            if !visit(tid, pid) {
                return;
            }
        }
        if len < BATCH {
            return;
        }
        after = Some(batch[len - 1].0);
    }
}

/// Scheduler slot-reap hook (installed at boot via
/// `narf_scheduler::set_slot_reap_hook`). Fires when the executor
/// drops a task slot through an ABNORMAL path — budget-cap revocation
/// or `ChargeOutcome::Kill` — where the task never got to run its own
/// exit sequence. Without this the task would stay RUNNING in the
/// registry forever and its exit observers (fd teardown, SIGCHLD,
/// parent wake) would never fire: the pre-refcount version of this
/// bug left a dangling `*mut UserTaskCtx` behind for `wake_signal`/
/// `wake_one` to dereference.
///
/// Runs in executor (non-IRQ) context, so taking locks and dropping
/// Arcs here is sound.
pub fn slot_reap_handler(id: narf_scheduler::TaskId) {
    let tid = id.raw();
    let Some(t) = task_get(tid) else {
        // Kernel-only task (never registered) — nothing to tear down.
        return;
    };
    if t.state.swap(TASK_ZOMBIE, Ordering::AcqRel) == TASK_ZOMBIE {
        // Already ran its own exit path; the slot drop is the normal
        // post-exit cleanup.
        return;
    }
    let pid = t.pid.load(Ordering::Acquire);
    // The task died without a wstatus: report it as SIGKILL'd, then
    // fan out the same exit-observer sequence `terminate_current_task`
    // would have run (fd teardown, pending-exit staging, parent wake).
    crate::handlers::stage_killed_termination(pid);
    crate::user_task::notify_task_exited(pid, tid);
}

/// Test-only: clear the registry between kernel-test cases.
#[doc(hidden)]
pub fn __test_reset_tasks() {
    for task in task_ids() {
        release_task(task);
    }
}

// ── Parent-pid mirror + in_syscall latch tests ────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_parent_pid_mirror_default_fill_and_cas() -> TestResult {
    let tid = narf_scheduler::alloc_task_id().raw();
    let task = Task::new_registered(tid, tid);
    if __test_parent_pid(tid) != Some(PARENT_PID_UNMIRRORED) {
        return TestResult::Fail("new task's parent mirror is not UNMIRRORED");
    }
    // Slow-path fill lands from UNMIRRORED.
    if !fill_cached_parent_pid(tid, 42) {
        return TestResult::Fail("first fill_cached_parent_pid did not land");
    }
    if __test_parent_pid(tid) != Some(42) {
        return TestResult::Fail("filled parent mirror does not read back 42");
    }
    // A second fill must NOT overwrite: the reparent writer owns the
    // mirror once it is filled.
    if fill_cached_parent_pid(tid, 43) {
        return TestResult::Fail("second fill overwrote an already-filled mirror");
    }
    if __test_parent_pid(tid) != Some(42) {
        return TestResult::Fail("second fill changed the mirror value");
    }
    // The row writer's unconditional store replaces the mirror.
    cache_parent_pid(tid, 44);
    if __test_parent_pid(tid) != Some(44) {
        return TestResult::Fail("cache_parent_pid did not replace the mirror");
    }
    // Clearing the mirror (orphan / reap) reads back as "no parent".
    cache_parent_pid(tid, 0);
    if __test_parent_pid(tid) != Some(0) {
        return TestResult::Fail("cleared parent mirror does not read back 0");
    }
    // A fill after a clear must not land either: the mirror is filled,
    // just with "no parent".
    if fill_cached_parent_pid(tid, 45) {
        return TestResult::Fail("fill landed over a cleared (0) mirror");
    }
    release_task(tid);
    drop(task);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/process",
    smoke_parent_pid_mirror_default_fill_and_cas
);

fn smoke_running_syscall_arms_in_syscall_tracking() -> TestResult {
    // `running_syscall` is the `/proc/<pid>/syscall` reader: it must arm
    // the latch so later syscalls are recorded. The latch is sticky by
    // design, so this test only asserts the arming direction (a latch
    // armed by an earlier test stays armed).
    let tid = narf_scheduler::alloc_task_id().raw();
    let task = Task::new_registered(tid, tid);
    let _ = running_syscall(tid);
    if !in_syscall_tracking_enabled() {
        return TestResult::Fail("running_syscall did not arm in_syscall tracking");
    }
    release_task(tid);
    drop(task);
    TestResult::Pass
}
kernel_test_in!(
    "userspace/process",
    smoke_running_syscall_arms_in_syscall_tracking
);
