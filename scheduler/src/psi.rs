// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pressure Stall Information: how much of the time tasks were held up
//! waiting for a CPU, for memory or for I/O (Linux `kernel/sched/psi.c`,
//! `Documentation/accounting/psi.rst`).
//!
//! # Tasks
//!
//! Every task carries a [`PsiTask`] in its [`crate::cputime::TaskCputime`]
//! with Linux's task state bits:
//!
//! - *running*: woken and not yet asleep again (`TSK_RUNNING`), set by the
//!   wake that makes it runnable and by every arrival on a CPU, cleared when
//!   it leaves a CPU to sleep;
//! - *on CPU* (`TSK_ONCPU`), from arrival to departure;
//! - *iowait* (`TSK_IOWAIT`): asleep after an [`narf_lib::kstat::IoWait`]
//!   marked its wait as I/O, until the wake;
//! - *memstall* (`TSK_MEMSTALL`): between [`memstall_enter`] and the guard's
//!   drop, asleep or not (reclaim throttling of page faults).
//!
//! The arrival, departure and wake hooks are the scheduler's own run-delay
//! seams (`TaskCputime::note_arrive` from the context-word switch,
//! `WakeCell::stamp_depart`, the wake stamp), so every dispatch path is
//! covered, direct handoffs included.
//!
//! # Groups
//!
//! A [`PsiGroup`] keeps, per CPU, how many of its tasks are in each state
//! there, and how long each pressure state has held (`psi_group_cpu`). The
//! system group counts every task; a cgroup's group counts the tasks of its
//! subtree. cgroupfs tells the scheduler which groups a process counts in
//! with [`set_process_groups`]; a task picks the change up at its next
//! executor pick and moves its counts, as `cgroup_move_task` does.
//!
//! States per CPU, as `test_state` defines them:
//!
//! - `some` I/O: a task in iowait; `full`: and no task running.
//! - `some` memory: a task in memstall; `full`: every running task in
//!   memstall, or the task on the CPU reclaiming.
//! - `some` CPU: more running tasks than the one on the CPU; `full`:
//!   running tasks and none of them on the CPU (cgroups only).
//!
//! Stall times are combined across CPUs weighted by each CPU's non-idle
//! time (`collect_percpu_times`) and averaged over 10 s, 60 s and 300 s
//! windows every two seconds (`update_averages`), by delayed work while
//! groups exist and on every read.
//!
//! # Not modelled
//!
//! Kernel waits that hold the CPU (`block_on`) do not sleep and so never
//! count as iowait; page-cache fills, swap-in and memory.high are not
//! memstalls yet; IRQ pressure is not reported. Triggers are not
//! implemented.

use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec, TcbWeak};
use narf_lib::tcb_map::TcbChunks;

use crate::tcb::ArenaMap;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::sync::{OnceLock, SharedRegistryLock};

use crate::loadavg::{calc_load, calc_load_n, FIXED_1, FSHIFT};

/// Whether PSI accounting is built in (`CONFIG_PSI`). Without it every
/// group reads zero, as an idle Linux system does.
pub const ENABLED: bool = cfg!(feature = "psi");

/// Whether accounting is switched on at run time (`psi_enable`): on unless
/// the build sets `psi-default-disabled` (`CONFIG_PSI_DEFAULT_DISABLED`),
/// and settable from the `psi=` boot parameter through [`set_enabled`].
static RUNTIME: AtomicBool = AtomicBool::new(!cfg!(feature = "psi-default-disabled"));

/// Whether stalls are being accounted: built in and not switched off.
#[inline]
pub fn enabled() -> bool {
    ENABLED && RUNTIME.load(Ordering::Relaxed)
}

/// Switch accounting on or off (`psi=` on the kernel command line). Boot
/// only, like Linux's `psi_enable`: it takes effect before [`start`] and is
/// ignored after, since turning accounting off and on again over running
/// tasks would leave their counts behind. While off every group reads zero
/// and the cgroup pressure files are hidden, as with Linux's `psi=0`.
pub fn set_enabled(on: bool) {
    if ENABLED && !WORK_READY.load(Ordering::Acquire) {
        RUNTIME.store(on, Ordering::Release);
    }
}

/// A pressure file's resource.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Resource {
    Cpu,
    Memory,
    Io,
}

// Task state bits (`TSK_*`). `IOWAIT_PENDING` is not counted: an I/O wait
// marked while the task still runs, which becomes `IOWAIT` if it sleeps.
const TSK_IOWAIT: u8 = 1 << 0;
const TSK_MEMSTALL: u8 = 1 << 1;
const TSK_RUNNING: u8 = 1 << 2;
const TSK_ONCPU: u8 = 1 << 3;
const TSK_IOWAIT_PENDING: u8 = 1 << 4;

// Counters per group and CPU (`NR_*` task counts plus the on-CPU ones).
const NR_IOWAIT: usize = 0;
const NR_MEMSTALL: usize = 1;
const NR_RUNNING: usize = 2;
const NR_MEMSTALL_RUNNING: usize = 3;
const NR_ONCPU: usize = 4;
const NR_ONCPU_MEMSTALL: usize = 5;
const NR_COUNTS: usize = 6;

// Pressure states (`enum psi_states`).
const IO_SOME: usize = 0;
const IO_FULL: usize = 1;
const MEM_SOME: usize = 2;
const MEM_FULL: usize = 3;
const CPU_SOME: usize = 4;
const CPU_FULL: usize = 5;
const NONIDLE: usize = 6;
const NR_STATES: usize = 7;
/// States with a stall total and averages: all but `NONIDLE`.
const NR_STALL: usize = NONIDLE;

/// `PSI_FREQ`: the averaging period.
pub const PSI_FREQ_NS: u64 = 2_000_000_000;
/// `EXP_10s`, `EXP_60s`, `EXP_300s`: `1/exp(2s/window)` in fixed point.
const EXP: [u64; 3] = [1677, 1981, 2034];

/// The counters a task in `flags` adds to its CPU, as a mask over `NR_*`.
fn counted(flags: u8) -> u8 {
    let iowait = flags & TSK_IOWAIT != 0;
    let memstall = flags & TSK_MEMSTALL != 0;
    let running = flags & TSK_RUNNING != 0;
    let oncpu = flags & TSK_ONCPU != 0;
    let mut mask = 0u8;
    for (bit, on) in [
        (NR_IOWAIT, iowait),
        (NR_MEMSTALL, memstall),
        (NR_RUNNING, running),
        (NR_MEMSTALL_RUNNING, memstall && running),
        (NR_ONCPU, oncpu),
        (NR_ONCPU_MEMSTALL, oncpu && memstall),
    ] {
        if on {
            mask |= 1 << bit;
        }
    }
    mask
}

/// One group's state on one CPU (`psi_group_cpu`). Times are TSC cycles.
#[derive(Debug, Clone, Default)]
struct GroupCpu {
    tasks: [u32; NR_COUNTS],
    state_mask: u8,
    state_start: u64,
    times: [u64; NR_STATES],
    times_prev: [u64; NR_STATES],
}

impl GroupCpu {
    /// `test_state` for every state, from the task counts.
    fn states(&self, system: bool) -> u8 {
        let t = &self.tasks;
        let oncpu = t[NR_ONCPU] != 0;
        let mut mask = 0u8;
        let mut set = |s: usize, on: bool| {
            if on {
                mask |= 1 << s;
            }
        };
        set(IO_SOME, t[NR_IOWAIT] != 0);
        set(IO_FULL, t[NR_IOWAIT] != 0 && t[NR_RUNNING] == 0);
        set(MEM_SOME, t[NR_MEMSTALL] != 0);
        // A memstall is full when no task does productive work: every
        // running task stalls, or the one on the CPU is reclaiming.
        set(
            MEM_FULL,
            t[NR_MEMSTALL] != 0
                && (t[NR_RUNNING] == t[NR_MEMSTALL_RUNNING] || t[NR_ONCPU_MEMSTALL] != 0),
        );
        set(CPU_SOME, t[NR_RUNNING] > t[NR_ONCPU].min(1));
        // The system as a whole is never CPU-full (`psi_show` zeroes it).
        set(CPU_FULL, !system && t[NR_RUNNING] != 0 && !oncpu);
        set(
            NONIDLE,
            t[NR_IOWAIT] != 0 || t[NR_MEMSTALL] != 0 || t[NR_RUNNING] != 0,
        );
        mask
    }

    /// `record_times`: charge the time since the last change to the states
    /// that held over it.
    fn record(&mut self, now: u64) {
        let delta = now.saturating_sub(self.state_start);
        self.state_start = now;
        if delta == 0 {
            return;
        }
        for (s, time) in self.times.iter_mut().enumerate() {
            if self.state_mask & (1 << s) != 0 {
                *time = time.saturating_add(delta);
            }
        }
    }

    /// `psi_group_change`: tasks leave the `clear` counters and join `set`.
    fn change(&mut self, clear: u8, set: u8, now: u64, system: bool) {
        self.record(now);
        for bit in 0..NR_COUNTS {
            if clear & (1 << bit) != 0 {
                self.tasks[bit] = self.tasks[bit].saturating_sub(1);
            }
            if set & (1 << bit) != 0 {
                self.tasks[bit] = self.tasks[bit].saturating_add(1);
            }
        }
        self.state_mask = self.states(system);
    }

    /// The state times since the last collection, in cycles.
    fn take_recent(&mut self, now: u64) -> [u64; NR_STATES] {
        self.record(now);
        let mut delta = [0u64; NR_STATES];
        for ((d, &time), prev) in delta.iter_mut().zip(&self.times).zip(&mut self.times_prev) {
            *d = time.saturating_sub(*prev);
            *prev = time;
        }
        delta
    }
}

/// A group's totals and running averages (`group->total`, `avg_*`).
#[derive(Debug, Default)]
struct Averages {
    /// Stall time per state, ns.
    total: [u64; NR_STALL],
    /// The part of `total` already folded into the averages.
    avg_total: [u64; NR_STALL],
    /// `avg10`, `avg60`, `avg300` per state, `FIXED_1` percent.
    avg: [[u64; 3]; NR_STALL],
    last_update: u64,
    next_update: u64,
}

/// A set of tasks whose pressure is reported together: the system, or one
/// cgroup's subtree (`struct psi_group`).
#[derive(Debug)]
pub struct PsiGroup {
    system: bool,
    cpus: TcbVec<SharedRegistryLock<GroupCpu>>,
    avgs: SharedRegistryLock<Averages>,
}

impl PsiGroup {
    fn with_cpus(system: bool, n: usize) -> TcbArc<Self> {
        let now_ns = narf_time::monotonic_ns();
        let now = narf_time::now_cycles();
        let cpus = (0..n.max(1))
            .map(|_| {
                SharedRegistryLock::new(GroupCpu {
                    state_start: now,
                    ..GroupCpu::default()
                })
            })
            .collect();
        let group = TcbArc::new(Self {
            system,
            cpus,
            avgs: SharedRegistryLock::new(Averages {
                last_update: now_ns,
                next_update: now_ns.saturating_add(PSI_FREQ_NS),
                ..Averages::default()
            }),
        });
        GROUPS.lock().push(TcbArc::downgrade(&group));
        if enabled() {
            arm_averaging();
        }
        group
    }

    /// A new, empty group for a cgroup.
    pub fn new() -> TcbArc<Self> {
        Self::with_cpus(false, narf_lib::smp::cpu_count() as usize)
    }

    fn change(&self, cpu: usize, clear: u8, set: u8, now: u64) {
        if clear == 0 && set == 0 {
            return;
        }
        if let Some(c) = self.cpus.get(cpu) {
            c.lock().change(clear, set, now, self.system);
        }
    }

    /// `collect_percpu_times`: fold every CPU's recent state time into the
    /// totals, each CPU weighted by how long it was non-idle.
    fn collect(&self, avgs: &mut Averages) {
        let now = narf_time::now_cycles();
        let mut weighted = [0u128; NR_STALL];
        let mut nonidle_total: u128 = 0;
        let online = (narf_lib::smp::cpu_count() as usize).clamp(1, self.cpus.len());
        for c in &self.cpus[..online] {
            let recent = c.lock().take_recent(now);
            let nonidle = u128::from(narf_time::cycles_to_ns(recent[NONIDLE]));
            if nonidle == 0 {
                continue;
            }
            nonidle_total += nonidle;
            for (w, &cycles) in weighted.iter_mut().zip(&recent) {
                *w += u128::from(narf_time::cycles_to_ns(cycles)) * nonidle;
            }
        }
        let nonidle_total = nonidle_total.max(1);
        for (total, w) in avgs.total.iter_mut().zip(weighted) {
            let add = u64::try_from(w / nonidle_total).unwrap_or(u64::MAX);
            *total = total.saturating_add(add);
        }
    }

    /// Collect, and fold the periods that ended into the averages.
    fn refresh(&self) {
        let mut avgs = self.avgs.lock();
        self.collect(&mut avgs);
        let now = narf_time::monotonic_ns();
        if now >= avgs.next_update {
            update_averages(&mut avgs, now);
        }
    }

    /// The text of this group's `resource` pressure file (`psi_show`).
    pub fn render(&self, resource: Resource) -> String {
        let on = enabled();
        if on {
            self.refresh();
        }
        let avgs = self.avgs.lock();
        let (some, full) = match resource {
            Resource::Cpu => (CPU_SOME, CPU_FULL),
            Resource::Memory => (MEM_SOME, MEM_FULL),
            Resource::Io => (IO_SOME, IO_FULL),
        };
        let mut out = String::new();
        for (name, s) in [("some", some), ("full", full)] {
            let zero = !on || (self.system && s == CPU_FULL);
            let a = if zero { [0; 3] } else { avgs.avg[s] };
            let total_us = if zero { 0 } else { avgs.total[s] / 1_000 };
            let _ = writeln!(
                out,
                "{name} avg10={} avg60={} avg300={} total={total_us}",
                Pct(a[0]),
                Pct(a[1]),
                Pct(a[2]),
            );
        }
        out
    }

    /// The stall total of `resource` (`full` or `some`), in µs.
    pub fn total_us(&self, resource: Resource, full: bool) -> u64 {
        if !enabled() {
            return 0;
        }
        self.refresh();
        let s = match (resource, full) {
            (Resource::Cpu, false) => CPU_SOME,
            (Resource::Cpu, true) => CPU_FULL,
            (Resource::Memory, false) => MEM_SOME,
            (Resource::Memory, true) => MEM_FULL,
            (Resource::Io, false) => IO_SOME,
            (Resource::Io, true) => IO_FULL,
        };
        if self.system && s == CPU_FULL {
            return 0;
        }
        self.avgs.lock().total[s] / 1_000
    }
}

/// A `FIXED_1` percentage printed as `LOAD_INT.LOAD_FRAC`.
struct Pct(u64);

impl core::fmt::Display for Pct {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let int = self.0 >> FSHIFT;
        let frac = ((self.0 & (FIXED_1 - 1)) * 100) >> FSHIFT;
        write!(f, "{int}.{frac:02}")
    }
}

/// `calc_avgs`: decay idle periods to zero, then take the last period's
/// stall share.
fn calc_avgs(avg: &mut [u64; 3], missed: u64, time: u64, period: u64) {
    let pct = u64::try_from(u128::from(time) * 100 / u128::from(period.max(1)))
        .unwrap_or(100)
        .saturating_mul(FIXED_1);
    for (a, exp) in avg.iter_mut().zip(EXP) {
        if missed != 0 {
            *a = calc_load_n(*a, exp, 0, missed);
        }
        *a = calc_load(*a, exp, pct);
    }
}

/// `update_averages`: one averaging step at `now` (ns).
fn update_averages(avgs: &mut Averages, now: u64) {
    let expires = avgs.next_update;
    let missed = if now.saturating_sub(expires) >= PSI_FREQ_NS {
        now.saturating_sub(expires) / PSI_FREQ_NS
    } else {
        0
    };
    avgs.next_update = expires.saturating_add((1 + missed).saturating_mul(PSI_FREQ_NS));
    let period = now.saturating_sub(
        avgs.last_update
            .saturating_add(missed.saturating_mul(PSI_FREQ_NS)),
    );
    avgs.last_update = now;
    for s in 0..NR_STALL {
        let sample = avgs.total[s].saturating_sub(avgs.avg_total[s]).min(period);
        avgs.avg_total[s] = avgs.avg_total[s].saturating_add(sample);
        calc_avgs(&mut avgs.avg[s], missed, sample, period);
    }
}

// ── Groups ──────────────────────────────────────────────────────────

/// Every group, for the periodic averaging.
static GROUPS: SharedRegistryLock<TcbChunks<TcbWeak<PsiGroup>>> =
    SharedRegistryLock::new(TcbChunks::new());

static SYSTEM: OnceLock<TcbArc<PsiGroup>> = OnceLock::new();

/// The system-wide group (`psi_system`), behind `/proc/pressure` and the
/// root cgroup's pressure files. Sized for every possible CPU.
pub fn system_group() -> &'static TcbArc<PsiGroup> {
    SYSTEM.get_or_init(|| PsiGroup::with_cpus(true, narf_lib::percpu::MAX_CPUS))
}

/// The groups of each process's cgroup chain below the root, by pid.
static CHAINS: SharedRegistryLock<ArenaMap<u64, Chain>> = SharedRegistryLock::new(ArenaMap::new());
/// Bumped by every [`set_process_groups`]: tasks compare it to re-resolve.
static CHAIN_GEN: AtomicU64 = AtomicU64::new(1);

type Chain = TcbArc<TcbVec<TcbArc<PsiGroup>>>;

/// Count process `pid`'s tasks in `groups` (its cgroup and every ancestor
/// below the root) from their next pick on, or in the system group alone
/// for `None` (exit, or a move to the root).
pub fn set_process_groups(pid: u64, groups: Option<Vec<TcbArc<PsiGroup>>>) {
    let changed = {
        let mut chains = CHAINS.lock();
        match groups {
            Some(g) if !g.is_empty() => {
                chains.insert(pid, TcbArc::new(g.into_iter().collect()));
                true
            }
            // A process that never left the root changes nothing.
            _ => chains.remove(&pid).is_some(),
        }
    };
    if changed {
        CHAIN_GEN.fetch_add(1, Ordering::AcqRel);
    }
}

// ── Averaging work ──────────────────────────────────────────────────

static AVG_WORK: crate::workqueue::DelayedWork =
    crate::workqueue::DelayedWork::new(crate::workqueue::WorkFn::Sync(avg_work_fn), false);
static AVG_ARMED: AtomicBool = AtomicBool::new(false);
static WORK_READY: AtomicBool = AtomicBool::new(false);

/// Allow the averaging work to run: from boot once workqueues are up.
/// Idempotent.
pub fn start() {
    WORK_READY.store(true, Ordering::Release);
    if !enabled() {
        return;
    }
    let _ = system_group();
    arm_averaging();
}

fn arm_averaging() {
    if !WORK_READY.load(Ordering::Acquire) || AVG_ARMED.swap(true, Ordering::AcqRel) {
        return;
    }
    queue_avg_work();
}

fn queue_avg_work() {
    let delay = narf_time::timer::ns_to_jiffies(PSI_FREQ_NS);
    // SAFETY: the delayed work is a static.
    unsafe {
        crate::workqueue::queue_delayed_work(
            crate::workqueue::system_power_efficient_wq(),
            &AVG_WORK,
            delay,
        )
    };
}

/// `psi_avgs_work`: bring every group's averages up to date and re-queue.
fn avg_work_fn(_: crate::workqueue::WorkRef) {
    let live: TcbChunks<TcbArc<PsiGroup>> = {
        let mut groups = GROUPS.lock();
        groups.retain(|g| g.strong_count() != 0);
        groups.iter().filter_map(TcbWeak::upgrade).collect()
    };
    for group in &live {
        group.refresh();
    }
    drop(live);
    queue_avg_work();
}

// ── Tasks ───────────────────────────────────────────────────────────

#[derive(Debug)]
struct TaskInner {
    flags: u8,
    /// The CPU the task's counters sit on.
    cpu: u32,
    /// Its process, once known (0: not yet, or a kernel task).
    pid: u64,
    resolved: bool,
    /// The [`CHAIN_GEN`] its `chain` was resolved at.
    generation: u64,
    chain: Option<Chain>,
}

/// One task's pressure state (`task_struct::psi_flags` and its cgroup's
/// groups). Lives in the task's `TaskCputime`.
#[derive(Debug)]
pub struct PsiTask {
    inner: SharedRegistryLock<TaskInner>,
    /// `flags | cpu << 8`, for the lock-free "already on this CPU" check.
    fast: AtomicU32,
}

const ON_CPU: u8 = TSK_RUNNING | TSK_ONCPU;

impl Default for PsiTask {
    fn default() -> Self {
        Self::new()
    }
}

impl PsiTask {
    pub const fn new() -> Self {
        Self {
            inner: SharedRegistryLock::new(TaskInner {
                flags: 0,
                cpu: 0,
                pid: 0,
                resolved: false,
                generation: 0,
                chain: None,
            }),
            fast: AtomicU32::new(0),
        }
    }

    /// Move the task to `flags` on `cpu` at `now`, in the system group and
    /// every group of its chain.
    fn apply(&self, inner: &mut TaskInner, cpu: usize, flags: u8, now: u64) {
        let old = counted(inner.flags);
        let new = counted(flags);
        let chain = inner.chain.clone();
        let groups = SYSTEM
            .get()
            .into_iter()
            .chain(chain.iter().flat_map(|c| c.iter()));
        if inner.cpu as usize != cpu && old != 0 {
            for g in groups {
                g.change(inner.cpu as usize, old, 0, now);
                g.change(cpu, 0, new, now);
            }
        } else if old != new {
            for g in groups {
                g.change(cpu, old & !new, new & !old, now);
            }
        }
        inner.flags = flags;
        inner.cpu = cpu as u32;
        self.fast
            .store(u32::from(flags) | ((cpu as u32) << 8), Ordering::Release);
    }

    fn update(&self, cpu: Option<usize>, clear: u8, set: u8) {
        if !enabled() {
            return;
        }
        let now = narf_time::now_cycles();
        let mut inner = self.inner.lock();
        let cpu = cpu.unwrap_or(inner.cpu as usize);
        let flags = (inner.flags & !clear) | set;
        if flags != inner.flags || cpu != inner.cpu as usize {
            self.apply(&mut inner, cpu, flags, now);
        }
    }

    /// The task came to `cpu` (`psi_task_switch`, next side).
    pub(crate) fn arrive(&self, cpu: usize) {
        if !enabled() {
            return;
        }
        let want = u32::from(ON_CPU) | ((cpu as u32) << 8);
        if self.fast.load(Ordering::Acquire) == want {
            return;
        }
        self.update(Some(cpu), TSK_IOWAIT, ON_CPU);
    }

    /// The task left `cpu`; `runnable` says whether it would go on
    /// (`psi_task_switch`, prev side, and `psi_dequeue`).
    pub(crate) fn depart(&self, cpu: usize, runnable: bool) {
        if !enabled() {
            return;
        }
        let mut inner = self.inner.lock();
        let mut flags = inner.flags & !(TSK_ONCPU | TSK_IOWAIT_PENDING);
        if !runnable {
            flags &= !TSK_RUNNING;
            if inner.flags & TSK_IOWAIT_PENDING != 0 {
                flags |= TSK_IOWAIT;
            }
        }
        if flags != inner.flags || cpu != inner.cpu as usize {
            self.apply(&mut inner, cpu, flags, narf_time::now_cycles());
        }
    }

    /// A wake made the task runnable, to run on `cpu` (`psi_enqueue`).
    pub(crate) fn wake(&self, cpu: usize) {
        if !enabled() {
            return;
        }
        let mut inner = self.inner.lock();
        // A task woken while it runs stays counted where it runs.
        let cpu = if inner.flags & TSK_ONCPU != 0 {
            inner.cpu as usize
        } else {
            cpu
        };
        let flags = (inner.flags & !(TSK_IOWAIT | TSK_IOWAIT_PENDING)) | TSK_RUNNING;
        if flags != inner.flags || cpu != inner.cpu as usize {
            self.apply(&mut inner, cpu, flags, narf_time::now_cycles());
        }
    }

    /// The task is going away: take it out of every count.
    pub(crate) fn exit(&self) {
        self.update(None, u8::MAX, 0);
    }

    /// Mark, or unmark, the running task's coming wait as I/O.
    pub(crate) fn mark_iowait(&self, on: bool) {
        let mut inner = self.inner.lock();
        if on {
            inner.flags |= TSK_IOWAIT_PENDING;
        } else {
            inner.flags &= !TSK_IOWAIT_PENDING;
        }
        let fast = u32::from(inner.flags) | (inner.cpu << 8);
        self.fast.store(fast, Ordering::Release);
    }

    fn memstall(&self, on: bool) {
        if on {
            self.update(None, 0, TSK_MEMSTALL);
        } else {
            self.update(None, TSK_MEMSTALL, 0);
        }
    }

    /// At an executor pick: learn the task's process, and follow a cgroup
    /// move published since the last pick.
    pub(crate) fn refresh_groups(&self, task: u64) {
        if !enabled() {
            return;
        }
        let generation = CHAIN_GEN.load(Ordering::Acquire);
        let mut inner = self.inner.lock();
        if inner.generation == generation {
            return;
        }
        inner.generation = generation;
        if !inner.resolved {
            #[cfg(feature = "cgroup")]
            {
                inner.pid = crate::cgroup::resolve_task_pid(task).unwrap_or(0);
            }
            #[cfg(not(feature = "cgroup"))]
            let _ = task;
            inner.resolved = inner.pid != 0;
        }
        let chain = match inner.pid {
            0 => None,
            pid => CHAINS.lock().get(&pid).cloned(),
        };
        let same = match (&chain, &inner.chain) {
            (None, None) => true,
            (Some(a), Some(b)) => TcbArc::ptr_eq(a, b),
            _ => false,
        };
        if same {
            return;
        }
        let counts = counted(inner.flags);
        let cpu = inner.cpu as usize;
        let now = narf_time::now_cycles();
        if counts != 0 {
            for g in inner.chain.iter().flat_map(|c| c.iter()) {
                g.change(cpu, counts, 0, now);
            }
            for g in chain.iter().flat_map(|c| c.iter()) {
                g.change(cpu, 0, counts, now);
            }
        }
        inner.chain = chain;
    }

    /// Test hook: take this task as process `pid`'s, whatever the resolver
    /// says, and follow its groups now.
    pub fn __test_bind(&self, pid: u64) {
        {
            let mut inner = self.inner.lock();
            inner.pid = pid;
            inner.resolved = true;
            inner.generation = 0;
        }
        self.refresh_groups(0);
    }

    /// Test hooks: drive this task's state as the scheduler would.
    pub fn __test_arrive(&self, cpu: usize) {
        self.arrive(cpu);
    }
    pub fn __test_depart(&self, cpu: usize, runnable: bool) {
        self.depart(cpu, runnable);
    }
    pub fn __test_wake(&self, cpu: usize) {
        self.wake(cpu);
    }
    pub fn __test_mark_iowait(&self) {
        self.mark_iowait(true);
    }
    pub fn __test_memstall(&self, on: bool) {
        self.memstall(on);
    }
    pub fn __test_exit(&self) {
        self.exit();
    }
}

/// The running task's state, with `f` run masked so the task cannot move
/// between finding it and using it.
fn with_current(f: impl FnOnce(&PsiTask)) {
    if !enabled() {
        return;
    }
    crate::cputime::with_current_task(|task| f(&task.psi));
}

/// [`narf_lib::kstat::IoWait`]'s hook: the running task's wait is, or is
/// no longer, an I/O wait.
fn iowait_hook(on: bool) {
    crate::task_trace::note_iowait(on);
    with_current(|t| t.mark_iowait(on));
    if !on {
        crate::note_io_wait_end();
    }
}

/// Create the system group and install the I/O-wait hook, which the scheduler's
/// events need too: from boot, once
/// the heap is up and before tasks need counting. Idempotent. Until this
/// runs, tasks are counted in their cgroups' groups only.
pub fn init() {
    if ENABLED {
        let _ = system_group();
    }
    narf_lib::kstat::install_psi_iowait_hook(iowait_hook);
}

/// A memory stall in progress (`psi_memstall_enter` .. `psi_memstall_leave`)
/// for the task that entered it: waiting for reclaim to free memory
/// counts as memory pressure until this is dropped, asleep or not.
#[derive(Debug)]
#[must_use]
pub struct MemStall {
    entered: bool,
}

/// Begin a memory stall of the running task.
pub fn memstall_enter() -> MemStall {
    let mut entered = false;
    with_current(|t| {
        t.memstall(true);
        entered = true;
    });
    MemStall { entered }
}

impl Drop for MemStall {
    fn drop(&mut self) {
        if self.entered {
            with_current(|t| t.memstall(false));
        }
    }
}

#[cfg(all(feature = "kernel-test", feature = "psi"))]
#[path = "psi_tests.rs"]
mod tests;
