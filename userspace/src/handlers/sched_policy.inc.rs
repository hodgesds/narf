// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// ── Scheduling policy state (kernel/sched/syscalls.c) ──────────────────
//
// The policy half of Linux's `task_struct` — `policy`, `rt_priority`,
// `sched_reset_on_fork`, the `dl` reservation and the fair-class
// `se.slice` — as a sparse per-TaskId side table.
//
// Each accepted policy update is published to the scheduler's user-thread
// control before this ABI record is committed. Credential checks stay here;
// execution, queue position and the deadline server belong to the scheduler.
//
// Nice is deliberately NOT here. It stays in NICE_TABLE (per task, like
// Linux's `static_prio`), which getpriority/setpriority own; `sched_setattr`
// writes through to it the way `__setscheduler_params` writes `static_prio`.
//
// Configuration this models, where Linux's answer is config-dependent:
//   * CONFIG_UCLAMP_TASK    — the clamps are in the scheduler
//                              (`narf_scheduler::uclamp`), not in this table.
//   * !CONFIG_SCHED_CLASS_EXT — SCHED_EXT is not a valid policy to SET
//                              (the priority-range query still knows it).
//   * !CONFIG_RT_GROUP_SCHED — no per-cgroup RT runtime refusal.
//   * CONFIG_HZ = 100        — matches NARF's USER_HZ; only the fair-class
//                              `sched_rr_get_interval` rounding sees it.
//   * One root domain spanning every online CPU; DL admission
//     bandwidth follows the live `sched_rt_runtime_us` /
//     `sched_rt_period_us` sysctls (both 1000000 by default, `-1`
//     for no limit), and the deadline servers of the CPUs have their
//     part of it. The sum is the scheduler's (`narf_scheduler::deadline`),
//     which knows when a task that leaves has used up its last period.
//     `check_dl_overrun` sends the SIGXCPU of `SCHED_FLAG_DL_OVERRUN`.

static SCHED_UPDATES: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());
static USER_SCHEDULING_AUTHORITY: narf_lib::sync::IrqSafeSpinLock<
    Option<narf_lib::tcb_arena::TcbArc<narf_scheduler::UserSchedulingAuthority>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Trusted boot delegates existing CPU grants explicitly to the compatibility
/// service. The setter never creates a capability or replaces these grants.
pub fn install_user_scheduling_authority(
    authority: narf_lib::tcb_arena::TcbArc<narf_scheduler::UserSchedulingAuthority>,
) {
    let mut installed = USER_SCHEDULING_AUTHORITY.lock();
    assert!(
        installed.is_none(),
        "user scheduling authority installed twice"
    );
    *installed = Some(authority);
}

fn apply_user_scheduling(task: u64, state: &SchedState, nice: i32) -> Result<(), i64> {
    let boost = crate::futex_pi::boost_of(task);
    apply_user_scheduling_from(task, state, nice, boost, None)
}

/// `boost` is what the waiters for the task's PI futexes lend it. A child has
/// none ("Make sure we do not leak PI boosting priority to the child").
fn apply_user_scheduling_from(
    task: u64,
    state: &SchedState,
    nice: i32,
    boost: Option<crate::futex_pi::Boost>,
    parent: Option<u64>,
) -> Result<(), i64> {
    use narf_scheduler::{TaskId, UserPolicy, UserScheduling, UserSchedulingError};
    let id = TaskId(task);
    let policy = match state.policy {
        SCHED_OTHER => UserPolicy::Normal,
        SCHED_BATCH => UserPolicy::Batch,
        SCHED_IDLE => UserPolicy::Idle,
        SCHED_FIFO => UserPolicy::Fifo,
        SCHED_RR => UserPolicy::RoundRobin,
        SCHED_DEADLINE => UserPolicy::Deadline,
        _ => return Err(EOPNOTSUPP),
    };
    let slice = if state.policy == SCHED_RR {
        SCHED_RR_TIMESLICE_NS
    } else if state.policy == SCHED_DEADLINE {
        0
    } else {
        state.custom_slice
    };
    // `rt_effective_prio`: a waiter for one of its PI futexes may be more
    // important. The policy stays, and with it that only SCHED_RR has a quantum.
    // A deadline task already outranks every RT waiter, so a PI boost
    // never demotes it to FIFO. A deadline task that waits makes the task one,
    // or lends a deadline task with a later deadline its parameters.
    let loan = boost.and_then(|boost| boost.loan);
    let lent = boost.map_or(0, |boost| boost.priority());
    let (run_as, rt_priority) = match policy {
        UserPolicy::Deadline => (policy, 0),
        _ if loan.is_some() => (UserPolicy::Deadline, 0),
        _ if u32::from(lent) <= state.rt_priority => (policy, state.rt_priority as u8),
        UserPolicy::RoundRobin => (policy, lent),
        _ => (UserPolicy::Fifo, lent),
    };
    let deadline = if policy == UserPolicy::Deadline {
        narf_scheduler::DeadlineParams {
            runtime_cycles: narf_time::ns_to_cycles(state.dl_runtime),
            deadline_cycles: narf_time::ns_to_cycles(state.dl_deadline),
            period_cycles: narf_time::ns_to_cycles(state.dl_period),
            overrun: state.dl_flags & SCHED_FLAG_DL_OVERRUN != 0,
            reclaim: state.dl_flags & SCHED_FLAG_RECLAIM != 0,
        }
    } else {
        narf_scheduler::DeadlineParams::default()
    };
    let config = UserScheduling {
        policy: run_as,
        nice: if policy == UserPolicy::Deadline {
            0
        } else {
            nice.clamp(-20, 19) as i8
        },
        rt_priority,
        slice_cycles: narf_time::ns_to_cycles(slice),
        deadline,
    };
    // Fork inheritance (`Some(parent)`) takes the fused path in
    // `inherit_user_scheduling`: one CONTROLS acquisition fetches the
    // parent's and the child's controls together, including the
    // child-existence check the old `user_scheduling(id)` pre-check did
    // here. That pre-check survives only for the direct-set path, where
    // `publish` has no parent to inherit from — and the authority lock
    // with it, since only that path consumes it.
    let result = if let Some(parent) = parent {
        narf_scheduler::inherit_user_scheduling(TaskId(parent), id, config)
    } else {
        if narf_scheduler::user_scheduling(id).is_none() {
            // ABI fixtures use synthetic identities without executable slots. Live
            // execution tests register real scheduler controls and take the full path.
            #[cfg(feature = "kernel-test")]
            return Ok(());
            #[cfg(not(feature = "kernel-test"))]
            return Err(ESRCH);
        }
        let authority = USER_SCHEDULING_AUTHORITY.lock().clone();
        narf_scheduler::set_user_scheduling_lent(id, config, authority, loan)
    };
    if result.is_ok() {
        // `__setscheduler_params`: a real-time task has no timer slack.
        crate::timer_slack::apply_policy(
            task,
            matches!(
                policy,
                UserPolicy::Fifo | UserPolicy::RoundRobin | UserPolicy::Deadline
            ),
        );
    }
    result.map_err(|error| match error {
        UserSchedulingError::TaskNotFound => ESRCH,
        UserSchedulingError::InvalidParameters | UserSchedulingError::NoOnlineCpu => EINVAL,
        UserSchedulingError::AuthorityRequired | UserSchedulingError::AuthorityRevoked => EPERM,
    })
}

const SCHED_OTHER: i32 = 0;
const SCHED_FIFO: i32 = 1;
const SCHED_RR: i32 = 2;
const SCHED_BATCH: i32 = 3;
const SCHED_IDLE: i32 = 5;
/// `include/uapi/linux/sched.h`. SCHED_DEADLINE is only reachable through
/// `sched_setattr` (a `sched_param` cannot carry its runtime/deadline/period,
/// so `sched_setscheduler` fails `__checkparam_dl`); SCHED_EXT needs
/// CONFIG_SCHED_CLASS_EXT. Both are still *recognised* by the
/// priority-range query below.
const SCHED_DEADLINE: i32 = 6;
const SCHED_EXT: i32 = 7;
/// `kernel/sched/sched.h` — "keep the current policy" sentinel that
/// `sched_setparam` and `SCHED_FLAG_KEEP_POLICY` pass down.
const SETPARAM_POLICY: i32 = -1;
/// `include/uapi/linux/sched.h` — the legacy flag ORed into a
/// `sched_setscheduler` policy and back into `sched_getscheduler`'s answer.
const SCHED_RESET_ON_FORK: i32 = 0x4000_0000;
/// `include/linux/sched/prio.h`.
const MAX_RT_PRIO: u32 = 100;

/// `include/uapi/linux/sched.h` `SCHED_FLAG_*`.
const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
const SCHED_FLAG_RECLAIM: u64 = 0x02;
const SCHED_FLAG_DL_OVERRUN: u64 = 0x04;
const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
const SCHED_FLAG_UTIL_CLAMP: u64 = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX;
/// `SCHED_FLAG_ALL` — every flag the ABI defines. A flag outside this is a
/// caller expecting something no kernel does.
const SCHED_FLAG_ALL: u64 = SCHED_FLAG_RESET_ON_FORK
    | SCHED_FLAG_RECLAIM
    | SCHED_FLAG_DL_OVERRUN
    | SCHED_FLAG_KEEP_POLICY
    | SCHED_FLAG_KEEP_PARAMS
    | SCHED_FLAG_UTIL_CLAMP;
/// Not one of `sched_attr`, but of the last argument of `sched_getattr`: what a
/// SCHED_DEADLINE task has left, and by when.
const SCHED_GETATTR_FLAG_DL_DYNAMIC: u32 = 0x01;
/// `kernel/sched/sched.h` — kernel-internal (schedutil worker threads).
/// `__sched_setscheduler` lets it past the flag mask and then refuses it
/// from userspace AFTER the permission check, which fixes the errno order.
const SCHED_FLAG_SUGOV: u64 = 0x1000_0000;
/// `kernel/sched/sched.h` — the flags a deadline entity keeps.
const SCHED_DL_FLAGS: u64 = SCHED_FLAG_RECLAIM | SCHED_FLAG_DL_OVERRUN | SCHED_FLAG_SUGOV;

/// `SCHED_ATTR_SIZE_VER0` (`include/uapi/linux/sched/types.h:7`) — the first
/// published `struct sched_attr`, which every caller has at least.
const SCHED_ATTR_SIZE_VER0: usize = 48;
/// `SCHED_ATTR_SIZE_VER1`: with `sched_util_min` and `sched_util_max`.
const SCHED_ATTR_SIZE_VER1: usize = 56;
/// `sizeof(struct sched_attr)`: the largest this kernel understands.
const SCHED_ATTR_SIZE: usize = SCHED_ATTR_SIZE_VER1;

/// `include/uapi/asm-generic/resource.h`.
const RLIMIT_RTPRIO: usize = 14;

/// CONFIG_HZ this model rounds `sched_rr_get_interval` to (see the header).
const SCHED_HZ: u64 = 100;
/// `include/linux/sched/rt.h::RR_TIMESLICE` — `100 * HZ / 1000` jiffies,
/// i.e. 100 ms at any HZ that divides it.
const SCHED_RR_TIMESLICE_NS: u64 = 100_000_000;

/// `kernel/sched/deadline.c` defaults: `sysctl_sched_dl_period_max` is
/// `1 << 22` µs, `sysctl_sched_dl_period_min` is 100 µs.
const DL_PERIOD_MAX_NS: u64 = (1u64 << 22) * 1000;
const DL_PERIOD_MIN_NS: u64 = 100 * 1000;
/// `kernel/sched/sched.h::DL_SCALE`.
const DL_SCALE: u32 = 10;

/// The scheduling half of one task's `task_struct`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct SchedState {
    policy: i32,
    rt_priority: u32,
    reset_on_fork: bool,
    dl_runtime: u64,
    dl_deadline: u64,
    dl_period: u64,
    dl_flags: u64,
    /// `se.custom_slice ? se.slice : 0` — a fair-class slice the task asked
    /// for through `sched_setattr`. Zero means the system base slice.
    custom_slice: u64,
}

impl SchedState {
    /// A fresh task: SCHED_NORMAL, no RT priority, no reservation.
    const DEFAULT: Self = Self {
        policy: SCHED_OTHER,
        rt_priority: 0,
        reset_on_fork: false,
        dl_runtime: 0,
        dl_deadline: 0,
        dl_period: 0,
        dl_flags: 0,
        custom_slice: 0,
    };

    /// `p->dl.dl_bw`, 0 for a task that is no deadline task.
    fn dl_bandwidth(&self) -> u64 {
        if !dl_policy(self.policy) {
            return 0;
        }
        narf_scheduler::deadline::to_ratio(self.dl_period, self.dl_runtime)
    }
}

/// Sparse: an absent row is [`SchedState::DEFAULT`].
static SCHED_STATE_TABLE: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, SchedState>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Exact count of rows, so the all-default case (every fork of a task that
/// never touched its policy) skips the IRQ-disabling lock entirely — the
/// same shape as NICE_CUSTOM_ROWS.
static SCHED_STATE_ROWS: AtomicUsize = AtomicUsize::new(0);

pub fn sched_param_init() {
    let rows = SCHED_STATE_TABLE.lock().replace(BTreeMap::new());
    SCHED_STATE_ROWS.store(0, Ordering::Release);
    for (task, state) in rows.unwrap_or_default() {
        crate::futex_pi::set_normal_priority(task, 0);
        narf_scheduler::deadline::give_back(state.dl_bandwidth());
    }
}

#[doc(hidden)]
pub fn __test_sched_param_reset() {
    sched_param_init();
}

fn read_sched_state(task: u64) -> SchedState {
    if SCHED_STATE_ROWS.load(Ordering::Acquire) == 0 {
        return SchedState::DEFAULT;
    }
    SCHED_STATE_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or(SchedState::DEFAULT)
}

fn write_sched_state(task: u64, state: SchedState) {
    let mut g = SCHED_STATE_TABLE.lock();
    let m = g.get_or_insert_with(BTreeMap::new);
    if state == SchedState::DEFAULT {
        if m.remove(&task).is_some() {
            SCHED_STATE_ROWS.fetch_sub(1, Ordering::Release);
        }
    } else if m.insert(task, state).is_none() {
        // Publish the row before lock-free readers may consult the map.
        SCHED_STATE_ROWS.fetch_add(1, Ordering::Release);
    }
    drop(g);
    let priority = match dl_policy(state.policy) {
        true => crate::futex_pi::NORMAL_DEADLINE,
        false => state.rt_priority as u8,
    };
    crate::futex_pi::set_normal_priority(task, priority);
}

/// The real-time priority that `task` runs at if it is no deadline task, its own
/// or the one it inherited from a waiter for a PI futex. 0 for none.
pub(crate) fn rt_priority_of(task: u64) -> u8 {
    let lent = crate::futex_pi::boost_of(task).map_or(0, |boost| boost.priority());
    (read_sched_state(task).rt_priority as u8).max(lent)
}

/// `task_to_waiter_node`: what `task` runs at, with what the waiters for its PI
/// futexes lend it (`p->prio` and `p->dl.deadline`).
pub(crate) fn rank_of(task: u64) -> crate::futex_pi::Rank {
    use crate::futex_pi::{boost_of, Rank};
    let lent = || boost_of(task).is_some_and(|boost| boost.loan.is_some());
    if dl_policy(read_sched_state(task).policy) || lent() {
        let deadline = narf_scheduler::deadline::last_deadline(narf_scheduler::TaskId(task));
        return Rank::Deadline(core::cmp::Reverse(deadline));
    }
    Rank::realtime(rt_priority_of(task))
}

/// `task->policy` and `task->rt_priority`: what it asked for, not what a PI
/// futex lends it.
pub(crate) fn sched_policy_of(task: u64) -> (u32, u32) {
    let state = read_sched_state(task);
    (state.policy as u32, state.rt_priority)
}

/// `rt_mutex_setprio`: let `task` run at the priority of the most important waiter
/// for its PI futexes, if that is higher than its own, or with its deadline
/// parameters. True if anything that it is lent has changed.
pub(crate) fn rt_mutex_setprio(task: u64) -> bool {
    use crate::futex_pi::{boost_of, set_boost, top_waiter, Boost};
    // Whoever is last here has seen the latest waiters.
    let _update = SCHED_UPDATES.lock();
    let state = read_sched_state(task);
    let had = boost_of(task);
    let boost = Boost::new(task, dl_policy(state.policy), had, top_waiter(task));
    if boost == had {
        return false;
    }
    set_boost(task, boost);
    // It fails if the task is gone.
    let _ = apply_user_scheduling(task, &state, read_nice(task));
    true
}

/// Exit-time teardown, called from `release_task_tables`. `parks` says the
/// task is a leader that sleeps on until its group is dead: it is still
/// scheduled, so its scheduler record stays and goes with its slot.
fn sched_state_release(task: u64, parks: bool) {
    let _update = SCHED_UPDATES.lock();
    let bandwidth = read_sched_state(task).dl_bandwidth();
    if bandwidth != 0 {
        narf_scheduler::deadline::leave(narf_scheduler::TaskId(task), bandwidth);
    }
    if !parks {
        narf_scheduler::release_user_scheduling(narf_scheduler::TaskId(task));
    }
    if SCHED_STATE_ROWS.load(Ordering::Acquire) != 0 {
        write_sched_state(task, SchedState::DEFAULT);
    }
}

#[doc(hidden)]
/// Test-only: make `task` SCHED_FIFO at `val` (or SCHED_OTHER for 0).
///
/// Lets a test give a task a DISTINGUISHABLE `sched_priority` without
/// running it through `sched_setscheduler`'s privilege checks, so tests
/// about pid-namespace translation stay about the translation.
pub fn __test_set_sched_param(task: u64, val: i32) {
    let mut st = read_sched_state(task);
    if val == 0 {
        st.policy = SCHED_OTHER;
        st.rt_priority = 0;
    } else {
        st.policy = SCHED_FIFO;
        st.rt_priority = val as u32;
    }
    write_sched_state(task, st);
}

#[doc(hidden)]
/// Test-only: the policy word `sched_getscheduler` would report for `task`.
pub fn __test_sched_policy_of(task: u64) -> i32 {
    let st = read_sched_state(task);
    st.policy
        | if st.reset_on_fork {
            SCHED_RESET_ON_FORK
        } else {
            0
        }
}

#[doc(hidden)]
/// Test-only: drive the fork-time inheritance directly between two ids.
pub fn __test_sched_fork(parent: u64, child: u64) {
    sched_fork(parent, child);
}

#[doc(hidden)]
/// Test-only: would `fork()` from `parent` be refused by `sched_fork`?
pub fn __test_sched_fork_denied(parent: u64) -> bool {
    sched_fork_denied(parent)
}

// `kernel/sched/sched.h` policy predicates.
fn idle_policy(policy: i32) -> bool {
    policy == SCHED_IDLE
}
/// `normal_policy() || SCHED_BATCH` — without CONFIG_SCHED_CLASS_EXT.
/// Note SCHED_IDLE is NOT a fair policy here, even though it runs in the
/// fair class: `__setscheduler_params` only writes `static_prio` for these.
fn fair_policy(policy: i32) -> bool {
    policy == SCHED_OTHER || policy == SCHED_BATCH
}
fn rt_policy(policy: i32) -> bool {
    policy == SCHED_FIFO || policy == SCHED_RR
}
fn dl_policy(policy: i32) -> bool {
    policy == SCHED_DEADLINE
}
fn valid_policy(policy: i32) -> bool {
    idle_policy(policy) || fair_policy(policy) || rt_policy(policy) || dl_policy(policy)
}

/// `kernel/sched/syscalls.c::SYSCALL_DEFINE1(sched_get_priority_max)`.
///
/// ```text
/// int ret = -EINVAL;
/// switch (policy) {
/// case SCHED_FIFO: case SCHED_RR:  ret = MAX_RT_PRIO-1; break;   /* 99 */
/// case SCHED_DEADLINE: case SCHED_NORMAL: case SCHED_BATCH:
/// case SCHED_IDLE: case SCHED_EXT: ret = 0; break;
/// }
/// return ret;
/// ```
///
/// Linux's version is a bare switch with NO capability or admission check,
/// so SCHED_DEADLINE/SCHED_EXT report a range here even though
/// `sched_setscheduler` refuses them. Reporting EINVAL for those two made
/// a libc probing the range before choosing a policy conclude the kernel
/// was too old to know the constant at all.
fn priority_max_for_policy(policy: i32) -> Option<i64> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE | SCHED_EXT => Some(0),
        SCHED_FIFO | SCHED_RR => Some(i64::from(MAX_RT_PRIO) - 1),
        _ => None,
    }
}

/// `kernel/sched/syscalls.c::SYSCALL_DEFINE1(sched_get_priority_min)` — the
/// same switch, returning 1 for the two real-time policies.
fn priority_min_for_policy(policy: i32) -> Option<i64> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE | SCHED_EXT => Some(0),
        SCHED_FIFO | SCHED_RR => Some(1),
        _ => None,
    }
}

/// `find_process_by_pid(pid)` — `pid ? find_task_by_vpid(pid) : current`.
///
/// The id is resolved in the CALLER's pid namespace and may name any task:
/// a thread's tid or a process leader's pid (`find_task_by_vpid`). The
/// registry lookup is what makes an id that names nothing come back `None`
/// (→ -ESRCH) instead of silently addressing a phantom row. The caller
/// itself always resolves, even in syscall-unit fixtures that never
/// populate the task registry.
///
/// Callers reject `pid < 0` with -EINVAL themselves where Linux does; the
/// affinity pair, which does not, gets `None` here.
fn find_process_by_pid(pid: i32) -> Option<u64> {
    let caller = current_task_id();
    if pid == 0 {
        return Some(caller);
    }
    // `find_task_by_vpid` resolves ANY task id in the caller's namespace — a
    // sibling thread's tid as well as a process leader's pid. Mapping through
    // the process registry missed every non-leader thread, so glibc's
    // pthread_create, which applies explicit scheduling attributes with
    // sched_setscheduler(new_tid), failed with ESRCH (Qt's QThread::start).
    find_task_by_vpid(caller, pid)
}

/// `sysctl_sched_base_slice`: the slice the executor actually gives a fair
/// task without a custom slice (`/sys/kernel/debug/sched/base_slice_ns`).
fn sched_base_slice_ns() -> u64 {
    narf_filesystem::debugfs::sched_base_slice_ns()
}

/// `p->se.slice`.
fn task_slice_ns(state: &SchedState) -> u64 {
    if state.custom_slice != 0 {
        state.custom_slice
    } else {
        sched_base_slice_ns()
    }
}

/// The kernel-side `struct sched_attr`, VER1 layout:
///
/// ```text
/// u32 size; u32 sched_policy; u64 sched_flags; s32 sched_nice;
/// u32 sched_priority; u64 sched_runtime, sched_deadline, sched_period;
/// u32 sched_util_min, sched_util_max;
/// ```
#[derive(Clone, Copy, Default)]
struct SchedAttr {
    size: u32,
    /// `__u32` on the wire; signed here because `(int)sched_policy < 0` and
    /// `SETPARAM_POLICY` are both meaningful.
    policy: i32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
    /// `__u32` on the wire, where -1 asks for the default.
    util_min: u32,
    util_max: u32,
}

impl SchedAttr {
    fn from_bytes(b: &[u8; SCHED_ATTR_SIZE]) -> Self {
        let u32_at = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_ne_bytes(b[o..o + 8].try_into().unwrap());
        Self {
            size: u32_at(0),
            policy: u32_at(4) as i32,
            flags: u64_at(8),
            nice: u32_at(16) as i32,
            priority: u32_at(20),
            runtime: u64_at(24),
            deadline: u64_at(32),
            period: u64_at(40),
            util_min: u32_at(48),
            util_max: u32_at(52),
        }
    }

    /// What the flags say about the utilisation clamps.
    fn clamps(&self) -> narf_scheduler::uclamp::ClampRequest {
        let given = |flag: u64, value: u32| (self.flags & flag != 0).then_some(value as i32);
        narf_scheduler::uclamp::ClampRequest {
            min: given(SCHED_FLAG_UTIL_CLAMP_MIN, self.util_min),
            max: given(SCHED_FLAG_UTIL_CLAMP_MAX, self.util_max),
        }
    }

    fn to_bytes(self) -> [u8; SCHED_ATTR_SIZE] {
        let mut b = [0u8; SCHED_ATTR_SIZE];
        b[0..4].copy_from_slice(&self.size.to_ne_bytes());
        b[4..8].copy_from_slice(&self.policy.to_ne_bytes());
        b[8..16].copy_from_slice(&self.flags.to_ne_bytes());
        b[16..20].copy_from_slice(&self.nice.to_ne_bytes());
        b[20..24].copy_from_slice(&self.priority.to_ne_bytes());
        b[24..32].copy_from_slice(&self.runtime.to_ne_bytes());
        b[32..40].copy_from_slice(&self.deadline.to_ne_bytes());
        b[40..48].copy_from_slice(&self.period.to_ne_bytes());
        b[48..52].copy_from_slice(&self.util_min.to_ne_bytes());
        b[52..56].copy_from_slice(&self.util_max.to_ne_bytes());
        b
    }
}

/// `kernel/sched/syscalls.c::get_params(p, attr, 0)` — the task's current
/// parameters, as `sched_getattr` and `SCHED_FLAG_KEEP_PARAMS` see them.
fn sched_get_params(task: u64, state: &SchedState, attr: &mut SchedAttr) {
    if dl_policy(state.policy) {
        // `__getparam_dl`.
        attr.priority = state.rt_priority;
        attr.runtime = state.dl_runtime;
        attr.deadline = state.dl_deadline;
        attr.period = state.dl_period;
        attr.flags &= !SCHED_DL_FLAGS;
        attr.flags |= state.dl_flags;
    } else if rt_policy(state.policy) {
        attr.priority = state.rt_priority;
    } else {
        attr.nice = read_nice(task);
        attr.runtime = task_slice_ns(state);
    }
}

/// `kernel/sched/deadline.c::__checkparam_dl`.
fn sched_checkparam_dl(attr: &SchedAttr) -> bool {
    // Special dl tasks don't actually use any parameter.
    if attr.flags & SCHED_FLAG_SUGOV != 0 {
        return true;
    }
    if attr.deadline == 0 {
        return false;
    }
    // "Since we truncate DL_SCALE bits, make sure we're at least that big."
    if attr.runtime < (1u64 << DL_SCALE) {
        return false;
    }
    // The MSB is reserved for wrap-around arithmetic.
    if attr.deadline & (1u64 << 63) != 0 || attr.period & (1u64 << 63) != 0 {
        return false;
    }
    let period = if attr.period == 0 {
        attr.deadline
    } else {
        attr.period
    };
    // runtime <= deadline <= period (if period != 0)
    if period < attr.deadline || attr.deadline < attr.runtime {
        return false;
    }
    (DL_PERIOD_MIN_NS..=DL_PERIOD_MAX_NS).contains(&period)
}

/// `kernel/sched/deadline.c::dl_param_changed`.
fn sched_dl_param_changed(state: &SchedState, attr: &SchedAttr) -> bool {
    state.dl_runtime != attr.runtime
        || state.dl_deadline != attr.deadline
        || state.dl_period != attr.period
        || state.dl_flags != (attr.flags & SCHED_DL_FLAGS)
}

/// `kernel/sched/deadline.c::sched_dl_overflow` — `true` means the
/// admission test FAILED (-EBUSY). Otherwise the scheduler holds the new
/// bandwidth for `task` in place of the old one. One root domain spans every
/// online CPU.
fn sched_dl_overflow(task: u64, state: &SchedState, new: &SchedState) -> bool {
    let (old_bw, new_bw) = (state.dl_bandwidth(), new.dl_bandwidth());
    // "!deadline task may carry old deadline bandwidth"
    let same = new_bw == old_bw && dl_policy(state.policy);
    // Leaving SCHED_DEADLINE always succeeds, and gives the bandwidth up later.
    if same || !dl_policy(new.policy) {
        return false;
    }
    !narf_scheduler::deadline::admit(narf_scheduler::TaskId(task), old_bw, new_bw)
}

/// `kernel/sched/syscalls.c::is_nice_reduction` — may `task` hold `nice`
/// under its own RLIMIT_NICE?
fn is_nice_reduction(task: u64, nice: i32) -> bool {
    // `nice_to_rlimit(nice) = 20 - nice`, i.e. [19, -20] → [1, 40].
    let nice_rlim = (20 - i64::from(nice)) as u64;
    let ceiling = read_rlimit(task, RLIMIT_NICE).map(|l| l.cur).unwrap_or(0);
    nice_rlim <= ceiling
}

/// `kernel/sched/syscalls.c::check_same_owner` — the caller's EFFECTIVE uid
/// against the target's real or effective uid.
fn sched_check_same_owner(task: u64) -> bool {
    let me = read_uidgid(current_task_id()).euid;
    let them = read_uidgid(task);
    me == them.euid || me == them.uid
}

/// `kernel/sched/syscalls.c::user_check_sched_setscheduler`.
///
/// Every refusal funnels through `req_priv`, which is `capable()` — the
/// INITIAL user namespace — not `ns_capable` over the target: unlike
/// setpriority, a container root cannot raise scheduling class.
fn sched_user_check(
    task: u64,
    state: &SchedState,
    attr: &SchedAttr,
    policy: i32,
    reset_on_fork: bool,
) -> Result<(), i64> {
    let req_priv = || {
        if capable(CAP_SYS_NICE) {
            Ok(())
        } else {
            Err(EPERM)
        }
    };
    let nice_now = read_nice(task);

    if fair_policy(policy) && attr.nice < nice_now && !is_nice_reduction(task, attr.nice) {
        return req_priv();
    }
    if rt_policy(policy) {
        let rlim_rtprio = read_rlimit(task, RLIMIT_RTPRIO).map(|l| l.cur).unwrap_or(0);
        // Can't set/change the rt policy:
        if policy != state.policy && rlim_rtprio == 0 {
            return req_priv();
        }
        // Can't increase priority:
        if attr.priority > state.rt_priority && u64::from(attr.priority) > rlim_rtprio {
            return req_priv();
        }
    }
    // "Can't set/change SCHED_DEADLINE policy at all for now".
    if dl_policy(policy) {
        return req_priv();
    }
    // Treat SCHED_IDLE as nice 20: leaving it needs RLIMIT_NICE headroom
    // for the nice the task would resume at.
    if idle_policy(state.policy) && !idle_policy(policy) && !is_nice_reduction(task, nice_now) {
        return req_priv();
    }
    // Can't change other user's priorities:
    if !sched_check_same_owner(task) {
        return req_priv();
    }
    // Normal users shall not reset the sched_reset_on_fork flag:
    if state.reset_on_fork && !reset_on_fork {
        return req_priv();
    }
    Ok(())
}

/// `kernel/sched/syscalls.c::__sched_setscheduler(p, attr, user = true, ..)`
/// — the one validator every setter funnels into, in Linux's order.
///
/// `attr.policy == SETPARAM_POLICY` keeps the task's current policy (and
/// its `reset_on_fork`), which is how `sched_setparam` and
/// `SCHED_FLAG_KEEP_POLICY` arrive here.
fn sched_setscheduler_checked(task: u64, attr: &SchedAttr) -> Result<(), i64> {
    let update = SCHED_UPDATES.lock();
    sched_setscheduler_locked(task, attr)?;
    drop(update);
    // `rt_mutex_adjust_pi`
    crate::futex_pi::priority_changed(task);
    Ok(())
}

fn sched_setscheduler_locked(task: u64, attr: &SchedAttr) -> Result<(), i64> {
    let state = read_sched_state(task);
    let (policy, reset_on_fork) = if attr.policy < 0 {
        (state.policy, state.reset_on_fork)
    } else {
        if !valid_policy(attr.policy) {
            return Err(EINVAL);
        }
        (attr.policy, attr.flags & SCHED_FLAG_RESET_ON_FORK != 0)
    };
    if attr.flags & !(SCHED_FLAG_ALL | SCHED_FLAG_SUGOV) != 0 {
        return Err(EINVAL);
    }
    // "Valid priorities for SCHED_FIFO and SCHED_RR are 1..MAX_RT_PRIO-1,
    // valid priority for SCHED_NORMAL, SCHED_BATCH and SCHED_IDLE is 0."
    // `sched_priority` is unsigned here, so a negative `sched_param` value
    // lands above the bound and is refused by the same test.
    if attr.priority > MAX_RT_PRIO - 1 {
        return Err(EINVAL);
    }
    if (dl_policy(policy) && !sched_checkparam_dl(attr))
        || (rt_policy(policy) != (attr.priority != 0))
    {
        return Err(EINVAL);
    }
    sched_user_check(task, &state, attr, policy, reset_on_fork)?;
    if attr.flags & SCHED_FLAG_SUGOV != 0 {
        return Err(EINVAL);
    }
    // "Update task specific 'requested' clamps".
    let clamps = attr.clamps();
    if !clamps.is_empty() {
        narf_scheduler::uclamp::validate(narf_scheduler::TaskId(task), &clamps)
            .map_err(|_| EINVAL)?;
    }

    // "If not changing anything there's no need to proceed further, but
    // store a possible modification of reset_on_fork."
    if policy == state.policy {
        let changed = if fair_policy(policy) {
            attr.nice != read_nice(task) || attr.runtime != task_slice_ns(&state)
        } else if rt_policy(policy) {
            attr.priority != state.rt_priority
        } else if dl_policy(policy) {
            sched_dl_param_changed(&state, attr)
        } else {
            false
        };
        if !changed && clamps.is_empty() {
            apply_user_scheduling(task, &state, read_nice(task))?;
            write_sched_state(
                task,
                SchedState {
                    reset_on_fork,
                    ..state
                },
            );
            return Ok(());
        }
    }

    // `change:` — the admission checks only a real change pays for.
    if dl_policy(policy) {
        // "Don't allow tasks with an affinity mask smaller than the entire
        // root_domain to become SCHED_DEADLINE."
        let span = narf_scheduler::online_cpu_set().mask();
        if !span.is_subset_of(&task_cpus_allowed(task)) {
            return Err(EPERM);
        }
    }

    let id = narf_scheduler::TaskId(task);
    // "Keep" is meant of all that `__setscheduler_params` sets: the policy that
    // came with the call has been checked, and is left alone as well.
    if attr.flags & SCHED_FLAG_KEEP_PARAMS != 0 {
        write_sched_state(
            task,
            SchedState {
                reset_on_fork,
                ..state
            },
        );
        narf_scheduler::uclamp::set_scheduler(id, &clamps);
        return Ok(());
    }

    // `__setscheduler_params`. SCHED_DEADLINE is admitted here and
    // published to the scheduler's EDF/CBS class by
    // `apply_user_scheduling` below; a missing CPU grant surfaces as
    // -EPERM there, before this ABI record is committed.
    let mut next = SchedState {
        policy,
        reset_on_fork,
        rt_priority: attr.priority,
        ..state
    };
    if dl_policy(policy) {
        next.dl_runtime = attr.runtime;
        next.dl_deadline = attr.deadline;
        next.dl_period = if attr.period != 0 {
            attr.period
        } else {
            attr.deadline
        };
        next.dl_flags = attr.flags & SCHED_DL_FLAGS;
    } else {
        next.dl_runtime = 0;
        next.dl_deadline = 0;
        next.dl_period = 0;
        next.dl_flags = 0;
        if fair_policy(policy) {
            next.custom_slice = if attr.runtime != 0 {
                // NSEC_PER_MSEC/10 ..= NSEC_PER_MSEC*100.
                attr.runtime.clamp(100_000, 100_000_000)
            } else {
                0
            };
        }
    }
    if sched_dl_overflow(task, &state, &next) {
        return Err(EBUSY);
    }
    let nice = if fair_policy(policy) {
        attr.nice
    } else {
        read_nice(task)
    };
    let boost = crate::futex_pi::boost_of(task).map(|boost| boost.with_policy(dl_policy(policy)));
    if let Err(error) = apply_user_scheduling_from(task, &next, nice, boost, None) {
        if dl_policy(policy) {
            // It keeps what it had.
            narf_scheduler::deadline::exchange(next.dl_bandwidth(), state.dl_bandwidth());
        }
        return Err(error);
    }
    crate::futex_pi::set_boost(task, boost);
    if fair_policy(policy) {
        let _ = write_nice_raw(task, nice);
    }
    write_sched_state(task, next);
    narf_scheduler::uclamp::set_scheduler(id, &clamps);
    if dl_policy(state.policy) && !dl_policy(policy) {
        // `switched_from_dl`, which comes later if a waiter for a PI futex keeps
        // the task in the class.
        narf_scheduler::deadline::leave(narf_scheduler::TaskId(task), state.dl_bandwidth());
    }
    Ok(())
}

/// The `sched_attr` a `sched_param`-shaped setter builds —
/// `_sched_setscheduler`:
///
/// ```text
/// struct sched_attr attr = {
///         .sched_policy   = policy,
///         .sched_priority = param->sched_priority,
///         .sched_nice     = PRIO_TO_NICE(p->static_prio),
/// };
/// if (p->se.custom_slice) attr.sched_runtime = p->se.slice;
/// if ((policy != SETPARAM_POLICY) && (policy & SCHED_RESET_ON_FORK)) {
///         attr.sched_flags |= SCHED_FLAG_RESET_ON_FORK;
///         policy &= ~SCHED_RESET_ON_FORK;
///         attr.sched_policy = policy;
/// }
/// ```
fn sched_param_attr(task: u64, policy: i32, priority: i32) -> SchedAttr {
    let state = read_sched_state(task);
    let mut attr = SchedAttr {
        policy,
        priority: priority as u32,
        nice: read_nice(task),
        runtime: state.custom_slice,
        ..SchedAttr::default()
    };
    if policy != SETPARAM_POLICY && policy & SCHED_RESET_ON_FORK != 0 {
        attr.flags |= SCHED_FLAG_RESET_ON_FORK;
        attr.policy = policy & !SCHED_RESET_ON_FORK;
    }
    attr
}

/// `do_sched_setscheduler(pid, policy, param)` — the shared body of
/// `sched_setscheduler` and `sched_setparam`:
///
/// ```text
/// if (unlikely(!param || pid < 0))                     return -EINVAL;
/// if (copy_from_user(&lparam, param, sizeof(...)))     return -EFAULT;
/// CLASS(find_get_task, p)(pid); if (!p)                return -ESRCH;
/// return sched_setscheduler(p, policy, &lparam);
/// ```
fn do_sched_setscheduler(pid: i32, policy: i32, param: u64) -> Result<(), i64> {
    if param == 0 || pid < 0 {
        return Err(EINVAL);
    }
    let mut buf = [0u8; 4];
    // SAFETY: copy_from_user range-validates and SMAP-brackets the 4-byte
    // `struct sched_param` read.
    if unsafe { copy_from_user(&mut buf, param) }.is_err() {
        return Err(EFAULT);
    }
    let task = find_process_by_pid(pid).ok_or(ESRCH)?;
    let update = SCHED_UPDATES.lock();
    let attr = sched_param_attr(task, policy, i32::from_ne_bytes(buf));
    sched_setscheduler_locked(task, &attr)?;
    drop(update);
    // `rt_mutex_adjust_pi`
    crate::futex_pi::priority_changed(task);
    Ok(())
}

/// `sched_fork`'s refusal: a SCHED_DEADLINE task may not fork unless it
/// asked for `reset_on_fork` — `if (dl_prio(p->prio)) return -EAGAIN;`
/// runs after the reset, so only a reservation that would be DUPLICATED is
/// refused.
fn sched_fork_denied(parent: u64) -> bool {
    let st = read_sched_state(parent);
    dl_policy(st.policy) && !st.reset_on_fork
}

/// `kernel/sched/core.c::sched_fork` inheritance: the child copies the
/// FORKING THREAD's policy, priority and nice (`p->static_prio =
/// current->static_prio`) — unless `reset_on_fork` is set, in which case an
/// RT/DL parent's child restarts as SCHED_NORMAL at nice 0, a fair parent's
/// child loses only a negative nice and any custom slice, and the flag itself
/// is consumed. The utilisation clamps of the parent come along, or none with
/// `reset_on_fork` (`uclamp_fork`).
///
/// Nice is per-thread (NICE_TABLE is keyed by task), so this applies to
/// CLONE_THREAD children exactly as to new processes.
fn sched_fork(parent: u64, child: u64) {
    let _update = SCHED_UPDATES.lock();
    let mut nice = read_nice(parent);
    let mut st = read_sched_state(parent);
    let reset = st.reset_on_fork;
    if reset {
        if dl_policy(st.policy) || rt_policy(st.policy) {
            st = SchedState::DEFAULT;
            nice = 0;
        } else if nice < 0 {
            nice = 0;
        }
        st.custom_slice = 0;
        st.reset_on_fork = false;
    }
    // Parent permission was already established; the child spends the same
    // explicitly delegated per-CPU grants and inherits before it can run.
    apply_user_scheduling_from(child, &st, nice, None, Some(parent))
        .expect("registered fork child must inherit its parent's scheduling grant");
    narf_scheduler::uclamp::fork(
        narf_scheduler::TaskId(parent),
        narf_scheduler::TaskId(child),
        reset,
    );
    if st != SchedState::DEFAULT {
        write_sched_state(child, st);
    }
    if nice != 0 {
        let _ = write_nice_raw(child, nice);
    }
}

/// An exec by the thread `from` goes on as the task `to`: same policy, priority,
/// nice and clamps. Nothing is forked, so `reset_on_fork` neither acts nor is spent.
fn sched_exec_adopt(from: u64, to: u64) {
    let _update = SCHED_UPDATES.lock();
    let (st, nice) = (read_sched_state(from), read_nice(from));
    let had = read_sched_state(to).dl_bandwidth();
    if apply_user_scheduling_from(to, &st, nice, None, Some(from)).is_ok() {
        if had != 0 {
            narf_scheduler::deadline::leave(narf_scheduler::TaskId(to), had);
        }
        write_sched_state(to, st);
        let _ = write_nice_raw(to, nice);
        narf_scheduler::uclamp::fork(
            narf_scheduler::TaskId(from),
            narf_scheduler::TaskId(to),
            false,
        );
        if dl_policy(st.policy) {
            // The reservation goes on in `to`, and `from` has none to give up.
            write_sched_state(from, SchedState { dl_runtime: 0, ..st });
        }
    }
}
