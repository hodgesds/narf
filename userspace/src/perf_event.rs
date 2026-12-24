// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use crate::errno::to_ret as errno_ret;
use crate::errno::*;
use crate::fd::{self, FdEntry};
use crate::handlers::{copy_from_user, copy_to_user, current_task_id};
use crate::syscall::{SyscallReturn, TrapContext};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use narf_filesystem::procfs::sys_kernel::{
    perf_event_max_stack, PerfCallchainUser, PERF_EVENT_MAX_CONTEXTS_DEFAULT,
};
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::perf_limits::LIMITS;
use narf_lib::sync::IrqSafeSpinLock;
#[cfg(feature = "cgroup")]
use narf_memory::KernelCharge;
#[path = "perf_callchain.rs"]
mod callchain;
#[path = "perf_inherit.rs"]
mod inherit;
#[path = "perf_mmap.rs"]
mod perf_mmap;
#[path = "perf_sample_rate.rs"]
mod rate;
#[cfg(target_arch = "x86_64")]
#[path = "perf_rdpmc.rs"]
mod rdpmc;
#[path = "perf_event_sched.rs"]
pub(crate) mod sched;
#[path = "perf_software_clock.rs"]
mod software_clock;
use callchain::{Needs, PendingContext, SampledContext};
#[cfg(target_arch = "x86_64")]
use narf_linux_perf_uapi::PERF_TYPE_HW_CACHE;
use narf_linux_perf_uapi::{
    PerfEventAttr, PERF_ATTR_FLAG_AUX_OUTPUT, PERF_ATTR_FLAG_BPF_EVENT, PERF_ATTR_FLAG_BUILD_ID,
    PERF_ATTR_FLAG_COMM, PERF_ATTR_FLAG_COMM_EXEC, PERF_ATTR_FLAG_DEFER_CALLCHAIN,
    PERF_ATTR_FLAG_DEFER_OUTPUT, PERF_ATTR_FLAG_DISABLED, PERF_ATTR_FLAG_ENABLE_ON_EXEC,
    PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL, PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER,
    PERF_ATTR_FLAG_EXCLUDE_GUEST, PERF_ATTR_FLAG_EXCLUDE_HV, PERF_ATTR_FLAG_EXCLUDE_IDLE,
    PERF_ATTR_FLAG_EXCLUDE_KERNEL, PERF_ATTR_FLAG_EXCLUDE_USER, PERF_ATTR_FLAG_EXCLUSIVE,
    PERF_ATTR_FLAG_FREQ, PERF_ATTR_FLAG_INHERIT, PERF_ATTR_FLAG_KSYMBOL, PERF_ATTR_FLAG_MMAP,
    PERF_ATTR_FLAG_MMAP2, PERF_ATTR_FLAG_MMAP_DATA, PERF_ATTR_FLAG_PINNED,
    PERF_ATTR_FLAG_REMOVE_ON_EXEC, PERF_ATTR_FLAG_SAMPLE_ID_ALL, PERF_ATTR_FLAG_SIGTRAP,
    PERF_ATTR_FLAG_TASK, PERF_ATTR_FLAG_USE_CLOCKID, PERF_ATTR_FLAG_WATERMARK,
    PERF_ATTR_FLAG_WRITE_BACKWARD, PERF_ATTR_SIZE_VER0, PERF_AUX_ACTION_PAUSE,
    PERF_AUX_ACTION_RESUME, PERF_AUX_ACTION_START_PAUSED, PERF_COUNT_SW_ALIGNMENT_FAULTS,
    PERF_COUNT_SW_BPF_OUTPUT, PERF_COUNT_SW_CGROUP_SWITCHES, PERF_COUNT_SW_CONTEXT_SWITCHES,
    PERF_COUNT_SW_CPU_CLOCK, PERF_COUNT_SW_CPU_MIGRATIONS, PERF_COUNT_SW_DUMMY,
    PERF_COUNT_SW_EMULATION_FAULTS, PERF_COUNT_SW_PAGE_FAULTS, PERF_COUNT_SW_PAGE_FAULTS_MAJ,
    PERF_COUNT_SW_PAGE_FAULTS_MIN, PERF_COUNT_SW_TASK_CLOCK, PERF_FLAG_FD_CLOEXEC,
    PERF_FLAG_FD_NO_GROUP, PERF_FLAG_FD_OUTPUT, PERF_FLAG_PID_CGROUP, PERF_FORMAT_GROUP,
    PERF_FORMAT_ID, PERF_FORMAT_LOST, PERF_FORMAT_TOTAL_TIME_ENABLED,
    PERF_FORMAT_TOTAL_TIME_RUNNING, PERF_RECORD_COMM, PERF_RECORD_EXIT, PERF_RECORD_FORK,
    PERF_RECORD_LOST, PERF_RECORD_MISC_COMM_EXEC, PERF_RECORD_MISC_KERNEL,
    PERF_RECORD_MISC_MMAP_DATA, PERF_RECORD_MISC_USER, PERF_RECORD_MMAP, PERF_RECORD_MMAP2,
    PERF_RECORD_SAMPLE, PERF_SAMPLE_ADDR, PERF_SAMPLE_CALLCHAIN, PERF_SAMPLE_CODE_PAGE_SIZE,
    PERF_SAMPLE_CPU, PERF_SAMPLE_DATA_PAGE_SIZE, PERF_SAMPLE_DATA_SRC, PERF_SAMPLE_ID,
    PERF_SAMPLE_IDENTIFIER, PERF_SAMPLE_IP, PERF_SAMPLE_PERIOD, PERF_SAMPLE_PHYS_ADDR,
    PERF_SAMPLE_RAW, PERF_SAMPLE_READ, PERF_SAMPLE_REGS_ABI_64, PERF_SAMPLE_REGS_ABI_NONE,
    PERF_SAMPLE_REGS_INTR, PERF_SAMPLE_REGS_USER, PERF_SAMPLE_STACK_USER, PERF_SAMPLE_STREAM_ID,
    PERF_SAMPLE_TID, PERF_SAMPLE_TIME, PERF_SAMPLE_TRANSACTION, PERF_SAMPLE_WEIGHT,
    PERF_SAMPLE_WEIGHT_STRUCT, PERF_TYPE_BREAKPOINT, PERF_TYPE_HARDWARE, PERF_TYPE_RAW,
    PERF_TYPE_SOFTWARE, PERF_TYPE_TRACEPOINT,
};
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_CGROUP, PERF_ATTR_FLAG_INHERIT_STAT, PERF_ATTR_FLAG_INHERIT_THREAD,
    PERF_ATTR_FLAG_PRECISE_IP_MASK, PERF_SAMPLE_AUX, PERF_SAMPLE_BRANCH_STACK, PERF_SAMPLE_CGROUP,
    PERF_SAMPLE_MAX,
};
#[cfg(target_arch = "aarch64")]
use narf_linux_perf_uapi::{
    PERF_COUNT_HW_BRANCH_INSTRUCTIONS, PERF_COUNT_HW_BRANCH_MISSES, PERF_COUNT_HW_BUS_CYCLES,
    PERF_COUNT_HW_CACHE_MISSES, PERF_COUNT_HW_CACHE_REFERENCES, PERF_COUNT_HW_CPU_CYCLES,
    PERF_COUNT_HW_INSTRUCTIONS, PERF_COUNT_HW_STALLED_CYCLES_BACKEND,
    PERF_COUNT_HW_STALLED_CYCLES_FRONTEND, PERF_TYPE_HW_CACHE,
};
use sched::{FlexibleSchedIn, SchedState, Slot, NO_TASK};

static ACTIVE_PERF_EVENTS: AtomicUsize = AtomicUsize::new(0);
static SAMPLE_DRAIN_TASK_STARTED: AtomicBool = AtomicBool::new(false);
static SAMPLE_DRAIN_READY: narf_lib::readiness::Readiness = narf_lib::readiness::Readiness::new(0);
// A producer publishes its slot before setting its CPU bit. Swapping the mask
// before draining preserves publications that race the consumer for another
// pass, without walking every CPU's empty queues on every syscall.
static SAMPLE_DRAIN_CPUS: AtomicCpuMask = AtomicCpuMask::new();
/// The drains that run now, for [`flush_irq_samples`].
static SAMPLE_DRAINERS: AtomicUsize = AtomicUsize::new(0);

/// `sysctl_perf_event_sample_rate`.
fn max_sample_rate() -> u64 {
    u64::try_from(LIMITS.max_sample_rate()).unwrap_or(0)
}

/// `perf_event_task_tick`, from the timer's interrupt with interrupts masked,
/// before the interrupted task can be switched out.
pub fn on_timer_tick() {
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) != 0 {
        rate::tick(narf_lib::percpu::current_cpu(), narf_time::local_clock());
    }
}

fn ensure_sample_drain_task() {
    if !SAMPLE_DRAIN_TASK_STARTED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(async {
            loop {
                core::future::poll_fn(|cx| SAMPLE_DRAIN_READY.arm(0, 1, cx.waker())).await;
                // Clear before draining. An IRQ racing the drain leaves a new
                // durable edge for the next iteration, including before arm.
                SAMPLE_DRAIN_READY.set(0, 1);
                drain_irq_samples();
                narf_scheduler::yield_now().await;
            }
        });
    }
}

fn queue_sample_drain(cpu: usize) {
    SAMPLE_DRAIN_CPUS.set(cpu, Ordering::Release);
    // One IRQ-safe scheduler waker, retained in this cell. Unlike the legacy
    // global I/O wake hook this neither allocates nor scans/drops I/O wakers.
    SAMPLE_DRAIN_READY.set_event(1, 0, 1);
}

/// Lock-free count of live perf events (the refcount that gates
/// `narf_lib::perf::enabled()`). Read by the stall-watchdog to tell whether a
/// perf test leaked an event, leaving the perf hooks enabled. Never takes
/// the registry lock — the watchdog may run
/// while a wedged CPU holds it.
pub fn dbg_active_perf_events() -> usize {
    ACTIVE_PERF_EVENTS.load(core::sync::atomic::Ordering::Relaxed)
}
static NEXT_PERF_EVENT_ID: AtomicU64 = AtomicU64::new(1);
static PERF_EVENT_REGISTRY: IrqSafeSpinLock<EventRegistry> =
    IrqSafeSpinLock::new(EventRegistry::new());
/// An event went away while the registry was locked, so its entries are still
/// there. They name no event any more; the next open takes them out.
static PERF_REGISTRY_STALE: AtomicBool = AtomicBool::new(false);

/// Nothing is charged without memory cgroups.
#[cfg(not(feature = "cgroup"))]
#[derive(Debug, Default)]
struct KernelCharge(());

#[cfg(not(feature = "cgroup"))]
impl KernelCharge {
    fn current(_bytes: u64) -> Option<Self> {
        Some(Self(()))
    }
}

/// One of the lists the registry keeps. An event is in the list of the CPU or
/// cgroup context it lives in, or in those of its target process, of its target
/// task and of every live task that inherited it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EventList {
    /// `cpuctx->ctx` of this CPU: the events opened with `pid == -1`.
    Cpu(usize),
    /// The cgroup events of this CPU, which its tasks' contexts borrow.
    Cgroup(usize),
    /// The events opened on a thread of this process.
    Process(u64),
    /// `task->perf_event_ctxp`: the events that track this task. Sorted
    /// last, after every list that together hold each event once.
    Task(u64),
}

/// The published events, by context. A hook about a task and a CPU reaches the
/// events of that task and of that CPU and no others, as Linux does from
/// `task->perf_event_ctxp` and the CPU's `cpuctx`. A hook walks no event of
/// another task; it can still wait for the lock of the lists, which it does not
/// take when no event can concern its task ([`perf_hook_idle`]). Walks allocate
/// nothing and follow creation order.
struct EventRegistry {
    lists: BTreeMap<(EventList, u64), Weak<PerfEventFile>>,
}

impl EventRegistry {
    const fn new() -> Self {
        Self {
            lists: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    fn list(&self, list: EventList) -> impl Iterator<Item = &Weak<PerfEventFile>> + '_ {
        self.lists
            .range((list, 0)..=(list, u64::MAX))
            .map(|(_, event)| event)
    }

    /// The context a scheduling pass covers on `cpu`: the CPU's own (`None`),
    /// or that of a task with the cgroup events it may have borrowed there.
    fn context(
        &self,
        cpu: usize,
        task: Option<u64>,
    ) -> impl Iterator<Item = &Weak<PerfEventFile>> + '_ {
        let (own, borrowed) = match task {
            None => (EventList::Cpu(cpu), None),
            Some(task) => (EventList::Task(task), Some(EventList::Cgroup(cpu))),
        };
        self.list(own)
            .chain(borrowed.into_iter().flat_map(move |list| self.list(list)))
    }

    /// Every event that something `task` does on `cpu` can concern.
    fn visible_to(&self, task: u64, cpu: usize) -> impl Iterator<Item = &Weak<PerfEventFile>> + '_ {
        self.context(cpu, None).chain(self.context(cpu, Some(task)))
    }

    /// The cgroup events of every CPU.
    fn cgroup_events(&self) -> impl Iterator<Item = &Weak<PerfEventFile>> + '_ {
        self.lists
            .range((EventList::Cgroup(0), 0)..(EventList::Process(0), 0))
            .map(|(_, event)| event)
    }

    /// Every event, once.
    fn all(&self) -> impl Iterator<Item = &Weak<PerfEventFile>> + '_ {
        self.lists
            .range(..(EventList::Task(0), 0))
            .map(|(_, event)| event)
    }

    /// The event `id`, in whatever context it is.
    fn find(&self, id: u64) -> Option<Arc<PerfEventFile>> {
        self.lists
            .range(..(EventList::Task(0), 0))
            .find(|((_, event), _)| *event == id)
            .and_then(|(_, event)| event.upgrade())
    }

    fn insert(&mut self, file: &Arc<PerfEventFile>) {
        let event = Arc::downgrade(file);
        let context = if file.is_cgroup_event() {
            EventList::Cgroup(file.target_cpu as usize)
        } else if file.target_task() == u64::MAX {
            EventList::Cpu(file.target_cpu as usize)
        } else {
            self.lists.insert(
                (EventList::Process(file.target_pid), file.id),
                event.clone(),
            );
            EventList::Task(file.target_task())
        };
        self.lists.insert((context, file.id), event);
    }

    /// `task` tracks the event `file` from now on.
    fn track(&mut self, task: u64, file: &Arc<PerfEventFile>) {
        self.lists
            .insert((EventList::Task(task), file.id), Arc::downgrade(file));
    }

    /// `task` does not track the event `id` any more.
    fn untrack(&mut self, task: u64, id: u64) {
        self.lists.remove(&(EventList::Task(task), id));
    }

    /// Take `file` out of every list.
    fn remove(&mut self, file: &PerfEventFile) {
        if file.is_cgroup_event() || file.target_task() == u64::MAX {
            let cpu = file.target_cpu as usize;
            self.lists.remove(&(EventList::Cgroup(cpu), file.id));
            self.lists.remove(&(EventList::Cpu(cpu), file.id));
            return;
        }
        self.lists
            .remove(&(EventList::Process(file.target_pid), file.id));
        self.untrack(file.target_task(), file.id);
        for &task in &file.inherited_tasks.lock().live {
            self.untrack(task, file.id);
        }
    }
}

/// Take an event that is going away out of the registry. It may go while this
/// CPU walks the registry, so it does not wait for the lock.
fn forget_perf_event(file: &PerfEventFile) {
    match PERF_EVENT_REGISTRY.try_lock() {
        Some(mut registry) => registry.remove(file),
        None => PERF_REGISTRY_STALE.store(true, Ordering::Release),
    }
}
/// Serializes the ACTIVE_PERF_EVENTS 0↔1 transition with the low-level fast
/// gate. Registry users take the registry lock first; Drop takes only this
/// lock and never waits for the registry's ([`forget_perf_event`]), because a
/// temporary Arc of a registry walk may be the last.
static PERF_EVENT_GATE_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
static PERF_LAST_SELECTED_TASK: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(u64::MAX) }; narf_lib::percpu::MAX_CPUS];
static PERF_LAST_MULTIPLEX_NS: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];
/// Linux `PERF_CPU_HRTIMER` (`1000 / HZ` ms, `perf_event_mux_interval_ms`):
/// the rotation interval of an oversubscribed context. NARF's HZ is 1000.
const PERF_MULTIPLEX_QUANTUM_NS: u64 = {
    let ms = 1_000 / narf_time::timer::HZ;
    (if ms < 1 { 1 } else { ms }) * 1_000_000
};
/// Retry delay of a mux timer expiry that found the registry contended.
const PERF_MUX_RETRY_NS: u64 = 50_000;

/// The architecture's counter handle as the scheduling state stores it.
#[cfg(target_arch = "x86_64")]
type ArchCounter = narf_arch::x86_64::pmu::PmuCounter;
#[cfg(target_arch = "aarch64")]
type ArchCounter = AarchCounter;

/// The tracked task whose perf context is switched in on each CPU
/// (`cpuctx->task_ctx`), read by the mux timer to rotate that context.
static CPU_CTX_TASK: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(NO_TASK) }; narf_lib::percpu::MAX_CPUS];

/// Linux `perf_cpu_pmu_context::hrtimer`: one pinned hard-IRQ timer per CPU
/// (`__perf_mux_hrtimer_init`, `HRTIMER_MODE_ABS_PINNED_HARD`) that rotates
/// that CPU's oversubscribed contexts and runs scheduling passes another CPU
/// requested (an enable or a release that must happen on this CPU).
static PERF_MUX_TIMERS: [narf_time::hrtimer::HrTimer; narf_lib::percpu::MAX_CPUS] = [const {
    narf_time::hrtimer::HrTimer::new(
        perf_mux_hrtimer_handler,
        narf_time::hrtimer::ClockId::Monotonic,
        narf_time::hrtimer::HrtimerMode::ABS_PINNED.union(narf_time::hrtimer::HrtimerMode::HARD),
    )
};
    narf_lib::percpu::MAX_CPUS];
/// `cpc->hrtimer_lock`: who starts a CPU's mux timer, and its callback when it
/// pushes the expiry forward, exclude each other, so the expiry of a timer that
/// is queued does not change.
static PERF_MUX_LOCK: [IrqSafeSpinLock<()>; narf_lib::percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new(()) }; narf_lib::percpu::MAX_CPUS];
/// `cpc->hrtimer_active`. Only a hint: a start racing a callback that
/// returns NoRestart still leaves the timer queued.
static PERF_MUX_ACTIVE: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];
/// `perf_event_pmu_context::rotate_necessary` of the CPU and task contexts
/// on each CPU: a flexible group could not be scheduled there.
static PERF_MUX_ROTATE: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];
/// Set for a CPU whose running task may have entered or left a cgroup with
/// events there, or on which a cgroup event was enabled from another CPU. The
/// mux timer then runs [`perf_cgroup_switch`].
static PERF_CGROUP_RESCHED: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];
/// CPUs whose hrtimer base exists (`hrtimers_prepare_cpu` allocates, so it
/// runs at open, never from a switch or an IRQ).
static PERF_MUX_PREPARED: AtomicCpuMask = AtomicCpuMask::new();
/// Counters whose event went away while they were live on another CPU.
/// A counter can only be released on its own CPU; that CPU's mux timer
/// releases these. At most one entry per hardware counter of the CPU.
const ORPHAN_SLOTS: usize = 16;
static ORPHANED_COUNTERS: [IrqSafeSpinLock<[Option<ArchCounter>; ORPHAN_SLOTS]>;
    narf_lib::percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new([None; ORPHAN_SLOTS]) }; narf_lib::percpu::MAX_CPUS];
/// Events whose last reference the mux timer would otherwise drop in hard
/// IRQ context; dropped from the next context switch on that CPU instead.
const DEFERRED_DROP_SLOTS: usize = 8;
type DeferredDrops = [Option<Arc<dyn FileOps>>; DEFERRED_DROP_SLOTS];
static DEFERRED_EVENT_DROPS: [IrqSafeSpinLock<DeferredDrops>; narf_lib::percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new([const { None }; DEFERRED_DROP_SLOTS]) };
        narf_lib::percpu::MAX_CPUS];

/// Prepare every possible CPU's hrtimer base for the mux timers. Runs at
/// open, where allocation is permitted.
fn prepare_mux_timers() {
    let cpus = (narf_lib::smp::cpu_count().max(1) as usize).min(narf_lib::percpu::MAX_CPUS);
    let mask = CpuMask::first_n(cpus);
    if PERF_MUX_PREPARED.contains_all(&mask, Ordering::Acquire) {
        return;
    }
    for cpu in 0..cpus {
        narf_time::hrtimer::hrtimers_prepare_cpu(cpu);
    }
    PERF_MUX_PREPARED.fetch_or(&mask, Ordering::AcqRel);
}

/// Start the mux timer of `cpu`, whose base exists, to fire in `delay` ns.
fn perf_mux_start(cpu: usize, delay: u64) {
    let _starting = PERF_MUX_LOCK[cpu].lock();
    // SAFETY: the timer is a static, never freed or moved.
    unsafe {
        narf_time::hrtimer::hrtimer_start_on(
            &PERF_MUX_TIMERS[cpu],
            cpu,
            delay,
            0,
            narf_time::hrtimer::HrtimerMode::REL_PINNED
                .union(narf_time::hrtimer::HrtimerMode::HARD),
        );
    }
}

/// `hrtimer_forward_now` of the mux timer of `cpu` in its callback. A start
/// that came during the callback stands.
fn perf_mux_forward(timer: &narf_time::hrtimer::HrTimer, cpu: usize, interval: u64) {
    let _starting = PERF_MUX_LOCK[cpu].lock();
    if !timer.is_queued() {
        // hrtimer expiry is in the monotonic domain; `local_clock` drifts
        // against it and must never be compared with it (time::wall).
        timer.forward(narf_time::monotonic_ns(), interval);
    }
}

/// Linux `perf_mux_hrtimer_restart`: arm `cpu`'s rotation timer one
/// interval out unless it is already running. Called on the CPU itself
/// after a scheduling pass left a flexible group waiting.
fn perf_mux_hrtimer_restart(cpu: usize) {
    PERF_MUX_ROTATE[cpu].store(true, Ordering::Release);
    if !PERF_MUX_PREPARED.contains(cpu, Ordering::Acquire)
        || PERF_MUX_ACTIVE[cpu].swap(true, Ordering::AcqRel)
    {
        return;
    }
    perf_mux_start(cpu, PERF_MULTIPLEX_QUANTUM_NS);
}

/// Run a scheduling pass on `cpu` as soon as possible: the hard-IRQ
/// analogue of Linux's `event_function_call` IPI for work that must execute
/// on that CPU (scheduling an enabled event in, releasing a counter).
/// Asynchronous, so it is safe under any lock.
fn perf_mux_kick(cpu: usize) {
    if cpu >= narf_lib::percpu::MAX_CPUS || !PERF_MUX_PREPARED.contains(cpu, Ordering::Acquire) {
        return;
    }
    PERF_MUX_ACTIVE[cpu].store(true, Ordering::Release);
    perf_mux_start(cpu, 0);
}

/// Have `cpu` run [`perf_cgroup_switch`] for its running task as soon as
/// possible (the `task_function_call` of `perf_cgroup_attach`).
fn perf_cgroup_kick(cpu: usize) {
    if let Some(resched) = PERF_CGROUP_RESCHED.get(cpu) {
        resched.store(true, Ordering::Release);
        perf_mux_kick(cpu);
    }
}

/// `perf_cgroup_switch` for the task that runs on this CPU, `cpu`: the cgroup
/// events that task's context holds but that are not of its cgroup any more go
/// out, and those of its cgroup come in. The scheduling pass that follows gives
/// them their counters. Runs in the mux timer's interrupt with the registry
/// locked, which keeps the task-switch hook out.
///
/// Between two tasks it does nothing: the switch hook has taken the events out,
/// or is going to look at them. The switch in is over, and `CPU_CTX_TASK` names
/// the task, shortly before the CPU executes it.
#[cfg(feature = "cgroup")]
fn perf_cgroup_switch(cpu: usize, registry: &EventRegistry, now: u64) {
    let task = current_task_id();
    if CPU_CTX_TASK[cpu].load(Ordering::Acquire) != task
        && crate::task::running_cgroup_id(task).is_none()
    {
        return;
    }
    for weak in registry.list(EventList::Cgroup(cpu)) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        let held_by = event.sched.lock().ctx_task[cpu];
        let member = event.tracks_task(task);
        if held_by != NO_TASK && !(member && held_by == task) {
            if let Some(clock) = &event.software_clock {
                clock.stop(cpu);
            }
            #[cfg(target_arch = "x86_64")]
            event.topdown_fold(cpu, false);
            event.task_ctx_out(cpu, held_by, now);
        }
        if member {
            // Nothing to do for a clock that runs.
            if event.enabled.load(Ordering::Acquire) {
                if let Some(clock) = &event.software_clock {
                    clock.start(cpu, event.clock_key(task));
                }
            }
            if held_by != task {
                CPU_CTX_TASK[cpu].store(task, Ordering::Release);
                event.task_ctx_in(cpu, task, now);
            }
        }
        irq_put(cpu, event);
    }
}

/// No cgroup event can be opened without cgroups.
#[cfg(not(feature = "cgroup"))]
fn perf_cgroup_switch(_cpu: usize, _registry: &EventRegistry, _now: u64) {}

/// Drop an event reference taken in hard IRQ context. The last reference is
/// parked for the next context switch on this CPU instead of running the
/// event's destructor (which frees memory and cancels timers) in the IRQ.
fn irq_put(cpu: usize, event: Arc<dyn FileOps>) {
    if Arc::strong_count(&event) > 1 {
        drop(event);
        return;
    }
    let mut parked = DEFERRED_EVENT_DROPS[cpu].lock();
    if let Some(slot) = parked.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(event);
        return;
    }
    drop(parked);
    drop(event);
}

/// Drop the references [`irq_put`] parked on `cpu`. Executor context.
fn drain_deferred_drops(cpu: usize) {
    let parked: DeferredDrops = {
        let mut parked = DEFERRED_EVENT_DROPS[cpu].lock();
        if parked.iter().all(Option::is_none) {
            return;
        }
        core::mem::replace(&mut *parked, [const { None }; DEFERRED_DROP_SLOTS])
    };
    drop(parked);
}

/// Release a counter owned by an event slot of `cpu`: directly when that is
/// this CPU, otherwise by handing it to that CPU's mux timer.
fn release_slot_counter(cpu: usize, counter: ArchCounter) {
    if cpu == narf_lib::percpu::current_cpu() {
        release_local_counter(counter);
        return;
    }
    {
        let mut orphans = ORPHANED_COUNTERS[cpu].lock();
        match orphans.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(counter),
            None => debug_assert!(false, "perf orphan counter queue overflow"),
        }
    }
    perf_mux_kick(cpu);
}

fn release_local_counter(counter: ArchCounter) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: callers pass a live counter of the current CPU, released once.
    unsafe {
        narf_arch::x86_64::pmu::release(counter)
    };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: callers pass a live counter of the current CPU, released once.
    let _ = unsafe { counter.release() };
}

/// Linux `perf_mux_hrtimer_handler`: release orphaned counters, run the
/// scheduling pass of this CPU's CPU context and of the task context
/// switched in here, rotating them when a flexible group was waiting
/// (`perf_rotate_context`), and keep ticking while rotation is necessary.
fn perf_mux_hrtimer_handler(
    timer: &narf_time::hrtimer::HrTimer,
) -> narf_time::hrtimer::HrtimerRestart {
    use narf_time::hrtimer::HrtimerRestart;
    let cpu = narf_lib::percpu::current_cpu();
    let now = narf_time::local_clock();
    let orphans = core::mem::replace(&mut *ORPHANED_COUNTERS[cpu].lock(), [None; ORPHAN_SLOTS]);
    for counter in orphans.into_iter().flatten() {
        release_local_counter(counter);
    }
    // Before the look at the live events: a kick is for one that is live, and
    // one that comes after this swap starts the timer again.
    let cgroup_resched = PERF_CGROUP_RESCHED[cpu].swap(false, Ordering::AcqRel);
    if ACTIVE_PERF_EVENTS.load(Ordering::Acquire) == 0 {
        PERF_MUX_ACTIVE[cpu].store(false, Ordering::Release);
        PERF_MUX_ROTATE[cpu].store(false, Ordering::Release);
        return HrtimerRestart::NoRestart;
    }
    // Another CPU may hold the registry while it waits for this CPU to take
    // a remote-PMU IPI; spinning here with interrupts masked would deadlock.
    let Some(registry) = PERF_EVENT_REGISTRY.try_lock() else {
        if cgroup_resched {
            PERF_CGROUP_RESCHED[cpu].store(true, Ordering::Release);
        }
        perf_mux_forward(timer, cpu, PERF_MUX_RETRY_NS);
        return HrtimerRestart::Restart;
    };
    if cgroup_resched {
        perf_cgroup_switch(cpu, &registry, now);
    }
    // perf_rotate_context rotates only a context marked rotate_necessary, at
    // most once per interval (an early kick schedules but does not rotate).
    let last = PERF_LAST_MULTIPLEX_NS[cpu].load(Ordering::Relaxed);
    let rotate =
        PERF_MUX_ROTATE[cpu].swap(false, Ordering::AcqRel) && multiplex_quantum_due(last, now);
    if rotate {
        PERF_LAST_MULTIPLEX_NS[cpu].store(now, Ordering::Relaxed);
    }
    let rotations = perf_mux_pass(cpu, &registry, rotate, true);
    drop(registry);
    // Clear ACTIVE before re-checking ROTATE: a restart that landed
    // during the pass set ROTATE and, seeing ACTIVE still true, did not
    // arm the timer itself, so this exit must not strand it with no
    // timer queued (see `sched::mux_handler_rearms`).
    PERF_MUX_ACTIVE[cpu].store(false, Ordering::Release);
    let rotate_pending = PERF_MUX_ROTATE[cpu].swap(false, Ordering::AcqRel);
    if sched::mux_handler_rearms(rotations, rotate_pending) {
        PERF_MUX_ROTATE[cpu].store(true, Ordering::Release);
        PERF_MUX_ACTIVE[cpu].store(true, Ordering::Release);
        perf_mux_forward(timer, cpu, PERF_MULTIPLEX_QUANTUM_NS);
        HrtimerRestart::Restart
    } else {
        HrtimerRestart::NoRestart
    }
}

/// One scheduling pass on the current CPU `cpu`: schedule out events
/// disabled from another CPU, then the CPU context (Linux schedules it
/// first: cpu pinned, cpu flexible), then the task context switched in here.
/// Returns whether a context still has a waiting flexible group.
fn perf_mux_pass(cpu: usize, registry: &EventRegistry, rotate: bool, in_irq: bool) -> bool {
    let put = |event: Arc<PerfEventFile>| {
        if in_irq {
            irq_put(cpu, event);
        }
    };
    let task = CPU_CTX_TASK[cpu].load(Ordering::Acquire);
    for weak in registry.visible_to(task, cpu) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if event.is_slot_event() && !event.enabled.load(Ordering::Acquire) {
            event.sched_out_on(cpu);
        }
        put(event);
    }
    let mut rotations = ctx_sched_pass(cpu, None, registry, rotate, in_irq);
    if task != NO_TASK {
        rotations |= ctx_sched_pass(cpu, Some(task), registry, rotate, in_irq);
    }
    rotations
}
#[cfg(target_arch = "x86_64")]
static PMI_VECTOR: IrqSafeSpinLock<Option<u8>> = IrqSafeSpinLock::new(None);
/// [`PMI_VECTOR`] for NMI context, which cannot take its lock; 0 until set.
#[cfg(target_arch = "x86_64")]
static PMI_VECTOR_NMI: AtomicU8 = AtomicU8::new(0);
/// Set once [`pmi_nmi_handler`] is on the NMI chain: LVT-PC then delivers the
/// PMI as an NMI (Linux's `APIC_DM_NMI`) and [`PMI_VECTOR`] only receives the
/// self-IPI that hands each sample to the drain. A full NMI chain leaves this
/// clear and the PMI on the fixed vector.
#[cfg(target_arch = "x86_64")]
static PMI_NMI: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static PMI_ROUTED_CPUS: AtomicCpuMask = AtomicCpuMask::new();
#[cfg(target_arch = "x86_64")]
static REMOTE_PMU_VECTOR: IrqSafeSpinLock<Option<u8>> = IrqSafeSpinLock::new(None);
#[cfg(target_arch = "x86_64")]
static REMOTE_PMU_MAILBOXES: [RemotePmuMailbox; narf_lib::percpu::MAX_CPUS] =
    [const { RemotePmuMailbox::new() }; narf_lib::percpu::MAX_CPUS];
const SAMPLE_CPU_SLOTS: usize = narf_lib::percpu::MAX_CPUS;
/// Sampling slots per CPU: x86 GP counters then fixed counters
/// (`PmuCounter::sample_slot`); aarch64 the cycle counter then PMEVCNTRn.
#[cfg(target_arch = "x86_64")]
const SAMPLE_COUNTER_SLOTS: usize = narf_arch::x86_64::pmu::SAMPLE_SLOTS;
#[cfg(target_arch = "aarch64")]
const SAMPLE_COUNTER_SLOTS: usize = 8;
const PENDING_SAMPLE_DEPTH: usize = 64;
/// The events, or tracepoints, that can lose records on one CPU between two
/// drains and have each loss counted.
const PENDING_LOSS_BUCKETS: usize = 256;
const PENDING_TRACE_DEPTH: usize = 64;

#[cfg(target_arch = "x86_64")]
type ArchPmuError = narf_arch::x86_64::pmu::PmuError;
#[cfg(target_arch = "aarch64")]
type ArchPmuError = narf_arch::aarch64::pmu::PmuError;

pub(crate) fn pmu_open_errno(error: ArchPmuError) -> i64 {
    match error {
        // Upstream evsel__fallback retries legacy cycles as cpu/task-clock
        // only for an absent device, not for unsupported sampling features.
        ArchPmuError::NoPmu => ENODEV,
        ArchPmuError::NoFreeCounter => EBUSY,
        #[cfg(target_arch = "x86_64")]
        ArchPmuError::UnsupportedEvent => EOPNOTSUPP,
        #[cfg(target_arch = "aarch64")]
        _ => EOPNOTSUPP,
    }
}

fn publish_perf_event(registry: &mut EventRegistry, file: &Arc<PerfEventFile>) {
    if PERF_REGISTRY_STALE.swap(false, Ordering::AcqRel) {
        registry.lists.retain(|_, event| event.strong_count() != 0);
    }
    let _gate = PERF_EVENT_GATE_LOCK.lock();
    file.registered.store(true, Ordering::Release);
    registry.insert(file);
    if file.is_exclusive() {
        EXCLUSIVE_PERF_EVENTS.fetch_add(1, Ordering::Release);
    }
    // Under the registry lock, like the snapshot that records it: a cached
    // drain snapshot either holds this event or sees a newer generation.
    PERF_REGISTRY_GENERATION.fetch_add(1, Ordering::Release);
    if file.is_cgroup_event() {
        CGROUP_PERF_EVENTS.fetch_add(1, Ordering::Release);
    }
    if file.attr.sample_type & PERF_SAMPLE_CGROUP != 0 {
        SAMPLE_CGROUP_EVENTS.fetch_add(1, Ordering::Release);
    }
    if file.attr.flags & PERF_ATTR_FLAG_CGROUP != 0 {
        CGROUP_RECORD_EVENTS.fetch_add(1, Ordering::Release);
    }
    if file.target_task() != u64::MAX {
        // The task enters the filter before the event can be scheduled for it.
        perf_task_filter_add(file.target_task());
        TASK_BOUND_PERF_EVENTS.fetch_add(1, Ordering::Release);
        if file.attr.type_ == PERF_TYPE_SOFTWARE {
            if let Some(slot) = sw_event_live_slot(file.attr.config) {
                slot.fetch_add(1, Ordering::Release);
            }
        }
    } else {
        CPU_CTX_EVENTS.fetch_add(1, Ordering::Release);
        if file.attr.type_ == PERF_TYPE_SOFTWARE && file.attr.config == PERF_COUNT_SW_CPU_MIGRATIONS
        {
            CPU_MIGRATION_EVENTS.fetch_add(1, Ordering::Release);
        }
        if file.attr.type_ == PERF_TYPE_SOFTWARE
            && file.attr.config == PERF_COUNT_SW_CGROUP_SWITCHES
        {
            CPU_CGROUP_SWITCH_EVENTS.fetch_add(1, Ordering::Release);
        }
    }
    if file.reads_cpu_user_time() && CPU_USER_CLOCK_EVENTS.fetch_add(1, Ordering::AcqRel) == 0 {
        // A new accounting epoch: per-CPU depths recorded while the hook was
        // gated off are stale and must not leak into this event's deltas.
        CPU_USER_EPOCH.fetch_add(1, Ordering::AcqRel);
    }
    if ACTIVE_PERF_EVENTS.fetch_add(1, Ordering::Release) == 0 {
        narf_lib::perf::set_enabled(true);
    }
}

/// Whether CR4.PCE may be set for some address space, which keeps the task
/// switch hook running after the last event is closed: a mapping keeps its
/// ring and its `perf_rdpmc_allowed` count after its event's fd is closed,
/// and a switch away from the address space must still clear PCE.
static RDPMC_SWITCH_HOLD: AtomicBool = AtomicBool::new(false);

/// Hold or release the task switch hook for [`RDPMC_SWITCH_HOLD`], after
/// the number of address spaces with a count left or reached zero. Reading
/// that number under the gate lock leaves the last of two racing callers to
/// store what is true now.
#[cfg(target_arch = "x86_64")]
fn refresh_switch_hold() {
    let _gate = PERF_EVENT_GATE_LOCK.lock();
    let on = rdpmc::any_allowed();
    RDPMC_SWITCH_HOLD.store(on, Ordering::Release);
    narf_lib::perf::set_enabled(on || ACTIVE_PERF_EVENTS.load(Ordering::Acquire) != 0);
}

/// End `file`'s membership in the counts and gates. Whether it had one: the
/// caller then takes it out of the registry.
fn unpublish_perf_event(file: &PerfEventFile) -> bool {
    let _gate = PERF_EVENT_GATE_LOCK.lock();
    // The fork/exit hooks add and remove filter entries for `live` under this
    // same lock, gated on `registered`; flipping it here makes the removal
    // below pair with exactly the additions they made.
    let inherited = file.inherited_tasks.lock();
    if !file.registered.swap(false, Ordering::AcqRel) {
        return false;
    }
    if file.is_exclusive() {
        EXCLUSIVE_PERF_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
    if file.is_cgroup_event() {
        CGROUP_PERF_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
    if file.attr.sample_type & PERF_SAMPLE_CGROUP != 0 {
        SAMPLE_CGROUP_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
    if file.attr.flags & PERF_ATTR_FLAG_CGROUP != 0 {
        CGROUP_RECORD_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
    if file.target_task() != u64::MAX {
        for &task in &inherited.live {
            perf_task_filter_remove(task);
        }
        perf_task_filter_remove(file.target_task());
        TASK_BOUND_PERF_EVENTS.fetch_sub(1, Ordering::AcqRel);
        if file.attr.type_ == PERF_TYPE_SOFTWARE {
            if let Some(slot) = sw_event_live_slot(file.attr.config) {
                slot.fetch_sub(1, Ordering::AcqRel);
            }
        }
    } else {
        CPU_CTX_EVENTS.fetch_sub(1, Ordering::AcqRel);
        if file.attr.type_ == PERF_TYPE_SOFTWARE && file.attr.config == PERF_COUNT_SW_CPU_MIGRATIONS
        {
            CPU_MIGRATION_EVENTS.fetch_sub(1, Ordering::AcqRel);
        }
        if file.attr.type_ == PERF_TYPE_SOFTWARE
            && file.attr.config == PERF_COUNT_SW_CGROUP_SWITCHES
        {
            CPU_CGROUP_SWITCH_EVENTS.fetch_sub(1, Ordering::AcqRel);
        }
    }
    drop(inherited);
    if file.reads_cpu_user_time() {
        CPU_USER_CLOCK_EVENTS.fetch_sub(1, Ordering::AcqRel);
    }
    if ACTIVE_PERF_EVENTS.fetch_sub(1, Ordering::AcqRel) == 1
        && !RDPMC_SWITCH_HOLD.load(Ordering::Acquire)
    {
        narf_lib::perf::set_enabled(false);
    }
    true
}

/// Published group leaders that requested exclusive use of the PMU. The
/// registry lock serializes publication with placement. An event that is
/// closing can keep the count positive until Drop, which only costs a scan.
static EXCLUSIVE_PERF_EVENTS: AtomicUsize = AtomicUsize::new(0);

/// Registered `PERF_FLAG_PID_CGROUP` events.
#[cfg(all(feature = "kernel-test", feature = "cgroup"))]
pub(crate) fn cgroup_event_count_for_test() -> usize {
    CGROUP_PERF_EVENTS.load(Ordering::Acquire)
}

#[cfg(feature = "kernel-test")]
pub(crate) fn exclusive_event_count_for_test() -> usize {
    EXCLUSIVE_PERF_EVENTS.load(Ordering::Acquire)
}

/// Registered events bound to a task (`pid != -1`). Linux's
/// `perf_sched_events` static key: only these need context-switch work. A
/// system-wide `perf top`/`perf record -a` opens per-CPU events only, and its
/// cost on a context switch must be nothing.
static TASK_BOUND_PERF_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// The `target_task` of a `PERF_FLAG_PID_CGROUP` event. Linux puts such an
/// event in the CPU context and switches it with the cgroup
/// (`perf_cgroup_switch`); here it joins the task context of whichever task
/// of the cgroup runs on its CPU, which counts the same thing. No task has
/// this id.
///
/// An event of the root cgroup is a CPU event instead: the root holds every
/// task and the idle task, so such an event is always on in Linux too.
const CGROUP_TARGET: u64 = u64::MAX - 1;
/// Registered `PERF_FLAG_PID_CGROUP` events (Linux `perf_cgroup_events`).
/// While any exists, a context switch of a task no task event tracks still
/// does the exact registry walk, because the task may be in a counted cgroup.
static CGROUP_PERF_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Registered events of a CPU (`pid == -1`, `target_task` `u64::MAX`). While
/// any exists, what any task does may be for its records.
static CPU_CTX_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Registered events asking for `PERF_SAMPLE_CGROUP`. While none exists
/// the capture path does not look at the cgroup at all.
static SAMPLE_CGROUP_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Registered events with `attr.cgroup` (Linux `nr_cgroup_events`).
static CGROUP_RECORD_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Registered system-wide `cpu-clock` events that exclude user or kernel time
/// and therefore read [`cpu_user_time_ns`], the only consumer of the
/// per-switch user-slice accounting.
static CPU_USER_CLOCK_EVENTS: AtomicUsize = AtomicUsize::new(0);
/// Bumped when [`CPU_USER_CLOCK_EVENTS`] leaves zero. A CPU whose slice state
/// was written in an older epoch restarts it, because the switch that would
/// have closed it ran while the hook was gated off.
static CPU_USER_EPOCH: AtomicU64 = AtomicU64::new(1);
static CPU_USER_SEEN_EPOCH: [AtomicU64; SAMPLE_CPU_SLOTS] =
    [const { AtomicU64::new(0) }; SAMPLE_CPU_SLOTS];
/// Bumped on every publish and whenever a task comes to track an event; lets
/// the sample drain reuse a registry snapshot for samples of the same task.
static PERF_REGISTRY_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Counting filter over the tasks that task-bound events track (their target
/// plus inherited children): Linux reaches `task->perf_event_ctxp` from the
/// task itself, and a context switch of a task without a context does no perf
/// work. Each slot counts the tracked tasks hashing to it, so a zero slot
/// proves the task is untracked; a collision only costs the exact slow path.
const PERF_TASK_FILTER_SLOTS: usize = 1024;
static PERF_TASK_FILTER: [AtomicU32; PERF_TASK_FILTER_SLOTS] =
    [const { AtomicU32::new(0) }; PERF_TASK_FILTER_SLOTS];

#[inline]
fn perf_task_filter_slot(task: u64) -> usize {
    // Fibonacci hashing: task ids are dense and monotonic, so the multiply
    // spreads siblings created back to back across distinct slots.
    (task.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - PERF_TASK_FILTER_SLOTS.trailing_zeros()))
        as usize
}

fn perf_task_filter_add(task: u64) {
    PERF_TASK_FILTER[perf_task_filter_slot(task)].fetch_add(1, Ordering::Release);
}

fn perf_task_filter_remove(task: u64) {
    let previous = PERF_TASK_FILTER[perf_task_filter_slot(task)].fetch_sub(1, Ordering::AcqRel);
    debug_assert!(previous != 0, "perf task filter underflow");
}

/// False only when no task-bound event tracks `task`.
#[inline]
fn perf_task_maybe_tracked(task: u64) -> bool {
    PERF_TASK_FILTER[perf_task_filter_slot(task)].load(Ordering::Acquire) != 0
}

/// Whether no event can concern what `task` does: none tracks it, and there is
/// none of a CPU or a cgroup. The hook then has nothing to look up.
#[inline]
fn perf_hook_idle(task: u64) -> bool {
    ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0
        || (!perf_task_maybe_tracked(task)
            && CPU_CTX_EVENTS.load(Ordering::Relaxed) == 0
            && CGROUP_PERF_EVENTS.load(Ordering::Relaxed) == 0)
}

/// Live task-bound events per software-counter config (indexed by the
/// `PERF_COUNT_SW_*` config value; only the seven real counters use slots).
/// Lets a phenomenon's hook skip the registry walk entirely when no
/// task-bound event of its config exists — the same fast-gate shape as
/// `TASK_BOUND_PERF_EVENTS` / `CPU_USER_CLOCK_EVENTS`.
static TASK_SW_EVENT_LIVE: [AtomicUsize; 12] = [const { AtomicUsize::new(0) }; 12];

/// The live-count slot for a software-counter config, or `None` when the
/// config has no task-bound attribution (dummy/clocks, or the two still
/// unsupported events).
fn sw_event_live_slot(config: u64) -> Option<&'static AtomicUsize> {
    match config {
        PERF_COUNT_SW_PAGE_FAULTS
        | PERF_COUNT_SW_CONTEXT_SWITCHES
        | PERF_COUNT_SW_CPU_MIGRATIONS
        | PERF_COUNT_SW_PAGE_FAULTS_MIN
        | PERF_COUNT_SW_PAGE_FAULTS_MAJ
        | PERF_COUNT_SW_ALIGNMENT_FAULTS
        | PERF_COUNT_SW_CGROUP_SWITCHES => TASK_SW_EVENT_LIVE.get(config as usize),
        _ => None,
    }
}

/// Attribute one occurrence of software event `config` for `task` (which
/// just produced the phenomenon on `cpu`) to every enabled task-bound event
/// tracking `task` with that config. Called through the `narf_lib::perf`
/// hook cell (`note_sw_event`), which already moved the per-CPU counter —
/// this is the task-bound half. A CPU-pinned task event counts only
/// occurrences on its CPU; a CPU-wide event never reaches this walk.
///
/// Runs at the phenomenon's site (trap handler, switch hook, cgroup move),
/// so it must stay cheap when nothing is listening: the per-config live
/// count gates the registry lock. The walk itself is best-effort
/// (`try_lock`): a trap firing while the registry lock is held on this CPU
/// (an `open`/`close` in progress) skips the attribution rather than
/// spinning on a lock its own CPU holds — the per-CPU total already moved,
/// so only a task-bound attribution can be dropped, never the count.
pub(crate) fn note_task_sw_event(task: u64, cpu: usize, config: u64) {
    let Some(slot) = sw_event_live_slot(config) else {
        return;
    };
    if slot.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some(registry) = PERF_EVENT_REGISTRY.try_lock() else {
        return;
    };
    for weak in registry.context(cpu, Some(task)) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if event.attr.type_ != PERF_TYPE_SOFTWARE || event.attr.config != config {
            continue;
        }
        if !event.enabled.load(Ordering::Acquire) || !event.is_on_task(task) {
            continue;
        }
        if event.target_cpu >= 0 && event.target_cpu as usize != cpu {
            continue;
        }
        // "if (event->hw.state & PERF_HES_STOPPED) return 1;"
        if rate::group_throttled(cpu, event_group_id(&event)) {
            continue;
        }
        event.count_accumulated.fetch_add(1, Ordering::AcqRel);
        event.credit(task, 1);
    }
}

/// Last CPU each task switched out on, for `PERF_COUNT_SW_CPU_MIGRATIONS`:
/// a switch-in on a different CPU than the recorded switch-out is one
/// migration. Exact-match slots (`task` stored beside `cpu`): a hash
/// collision loses a migration (the displaced task finds no slot for
/// itself), it never invents one. Slots are cleared on thread exit, so a
/// recycled task id cannot inherit a stale CPU.
const MIGRATION_SLOTS: usize = 256;
static MIGRATION_LAST_CPU: [(AtomicU64, AtomicU32); MIGRATION_SLOTS] =
    [const { (AtomicU64::new(u64::MAX), AtomicU32::new(0)) }; MIGRATION_SLOTS];

fn migration_slot(task: u64) -> usize {
    (task.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - MIGRATION_SLOTS.trailing_zeros())) as usize
}

/// Live CPU-wide `PERF_COUNT_SW_CPU_MIGRATIONS` events. The switch-out
/// recording must run for CPU-wide events too (their reads come from the
/// per-CPU counter alone), so the migration gate is the OR of this and the
/// task-bound live count — never a registry scan per switch.
static CPU_MIGRATION_EVENTS: AtomicUsize = AtomicUsize::new(0);

fn migration_event_live() -> bool {
    TASK_SW_EVENT_LIVE[PERF_COUNT_SW_CPU_MIGRATIONS as usize].load(Ordering::Acquire) != 0
        || CPU_MIGRATION_EVENTS.load(Ordering::Acquire) != 0
}

/// Record a switch-out for migration detection. No-op unless a migration
/// event is live.
pub(crate) fn note_migration_switch_out(task: u64, cpu: usize) {
    if !migration_event_live() {
        return;
    }
    let (slot_task, slot_cpu) = &MIGRATION_LAST_CPU[migration_slot(task)];
    slot_cpu.store(cpu as u32, Ordering::Relaxed);
    slot_task.store(task, Ordering::Release);
}

/// Check a switch-in for a migration: the task's last switch-out was on a
/// different CPU. No-op unless a migration event is live.
pub(crate) fn note_migration_switch_in(task: u64, cpu: usize) {
    if !migration_event_live() {
        return;
    }
    let (slot_task, slot_cpu) = &MIGRATION_LAST_CPU[migration_slot(task)];
    if slot_task.load(Ordering::Acquire) == task && slot_cpu.load(Ordering::Acquire) as usize != cpu
    {
        narf_lib::perf::note_sw_event(task, PERF_COUNT_SW_CPU_MIGRATIONS);
    }
}

/// Live CPU-wide `PERF_COUNT_SW_CGROUP_SWITCHES` events, which read the CPU's
/// counter alone, as [`CPU_MIGRATION_EVENTS`].
static CPU_CGROUP_SWITCH_EVENTS: AtomicUsize = AtomicUsize::new(0);

/// The last task that left each CPU, for `PERF_COUNT_SW_CGROUP_SWITCHES`. Only
/// the CPU itself writes its entry.
struct LastCgroup {
    task: AtomicU64,
    /// Its cgroup when it left. 0: no task left since the event was opened.
    cgroup: AtomicU64,
    /// How long the CPU had been idle in all then.
    idle_ns: AtomicU64,
}

static LAST_CGROUP: [LastCgroup; narf_lib::percpu::MAX_CPUS] = [const {
    LastCgroup {
        task: AtomicU64::new(0),
        cgroup: AtomicU64::new(0),
        idle_ns: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// How many switches to another cgroup lie between a task of the cgroup `prev`
/// that left a CPU and the next one, of `next`, there: those that happen to
/// the first task, and those that happen to the idle task. `idled` tells
/// whether the CPU went idle in between, and the idle task is in the root.
///
/// `perf_event_task_sched_out` counts one at each switch between tasks of
/// different cgroups.
const fn cgroup_switches(prev: u64, next: u64, root: u64, idled: bool) -> (bool, bool) {
    if idled {
        (prev != root, next != root)
    } else {
        (prev != next, false)
    }
}

/// Count the cgroup switches that the switch of `task` in or out on `cpu`
/// completes. No-op unless an event counts them.
fn note_cgroup_switch(task: u64, running: bool, cpu: usize) {
    if TASK_SW_EVENT_LIVE[PERF_COUNT_SW_CGROUP_SWITCHES as usize].load(Ordering::Acquire) == 0
        && CPU_CGROUP_SWITCH_EVENTS.load(Ordering::Acquire) == 0
    {
        return;
    }
    let last = &LAST_CGROUP[cpu];
    let cgroup = task_cgroup_id(task);
    let idle_ns = narf_scheduler::cpu_idle_ns(cpu);
    if !running {
        last.task.store(task, Ordering::Relaxed);
        last.cgroup.store(cgroup, Ordering::Relaxed);
        last.idle_ns.store(idle_ns, Ordering::Relaxed);
        return;
    }
    let prev = last.cgroup.swap(0, Ordering::Relaxed);
    if prev == 0 {
        return;
    }
    let idled = last.idle_ns.load(Ordering::Relaxed) != idle_ns;
    let (first, idle) = cgroup_switches(prev, cgroup, root_cgroup_id(), idled);
    if first {
        let prev_task = last.task.load(Ordering::Relaxed);
        narf_lib::perf::note_sw_event(prev_task, PERF_COUNT_SW_CGROUP_SWITCHES);
    }
    if idle {
        narf_lib::perf::note_sw_event(0, PERF_COUNT_SW_CGROUP_SWITCHES);
    }
}

/// Clear a dead task's migration slot so a recycled task id cannot inherit
/// its CPU and count a spurious migration on its first switch-in.
pub(crate) fn clear_migration_slot(task: u64) {
    let (slot_task, _) = &MIGRATION_LAST_CPU[migration_slot(task)];
    if slot_task.load(Ordering::Acquire) == task {
        slot_task.store(u64::MAX, Ordering::Release);
    }
}

/// `(task-bound events, user-time cpu-clock events, filter count of task's
/// slot, task's slot)` for the switch-gate smokes.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_perf_switch_gates(task: u64) -> (usize, usize, u32, usize) {
    let slot = perf_task_filter_slot(task);
    (
        TASK_BOUND_PERF_EVENTS.load(Ordering::Acquire),
        CPU_USER_CLOCK_EVENTS.load(Ordering::Acquire),
        PERF_TASK_FILTER[slot].load(Ordering::Acquire),
        slot,
    )
}
const PENDING_TRACE_BYTES: usize = 256;
/// One CPU's staging rings: PMU and clock samples, and tracepoint records,
/// filled from IRQ/NMI context and emptied by the sample-drain task.
struct CpuSampleRings {
    samples: [PendingSample; PENDING_SAMPLE_DEPTH],
    traces: [PendingTrace; PENDING_TRACE_DEPTH],
    /// The samples that found no free slot, by event id.
    sample_losses: LossTable,
    /// The tracepoint records that found none, by tracepoint id.
    trace_losses: LossTable,
}

/// Each CPU's [`CpuSampleRings`], allocated zeroed on the heap when the first
/// sampling or tracepoint event opens, and never freed. They are about
/// 225 KiB per CPU, so they are not a `MAX_CPUS`-sized static: at 1024 CPUs
/// that would put over 200 MiB in `.bss` for a facility most boots never use.
static SAMPLE_RINGS: [AtomicPtr<CpuSampleRings>; SAMPLE_CPU_SLOTS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; SAMPLE_CPU_SLOTS];

/// `cpu`'s staging rings, once [`ensure_sample_rings`] has allocated them.
fn sample_rings(cpu: usize) -> Option<&'static CpuSampleRings> {
    let rings = SAMPLE_RINGS.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: a non-null entry is an initialised allocation published by
    // `ensure_sample_rings` with Release and never freed or moved.
    unsafe { rings.as_ref() }
}

/// Allocate the staging rings of every CPU id that can run
/// (`narf_lib::smp::cpu_id_bound`, which covers every CPU the firmware
/// reported). Called from `perf_event_open`, where allocation is allowed;
/// the producers, which run in IRQ/NMI context, only load the published
/// pointer; there is one before any event can take a sample. Returns `false`
/// when memory ran out.
fn ensure_sample_rings() -> bool {
    let layout = core::alloc::Layout::new::<CpuSampleRings>();
    for slot in SAMPLE_RINGS.iter().take(narf_lib::smp::cpu_id_bound()) {
        if !slot.load(Ordering::Acquire).is_null() {
            continue;
        }
        // SAFETY: `layout` has a non-zero size. All-zero bytes are exactly
        // the `new()` state of every field (atomics zero/false, the byte
        // buffers zero), so the zeroed allocation is initialised; it is
        // never built on the stack.
        let rings = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<CpuSampleRings>();
        if rings.is_null() {
            return false;
        }
        if slot
            .compare_exchange(
                core::ptr::null_mut(),
                rings,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // SAFETY: allocated above with `layout`, never published.
            unsafe { alloc::alloc::dealloc(rings.cast(), layout) };
        }
    }
    true
}
static PENDING_SAMPLE_CURSOR: [AtomicUsize; SAMPLE_CPU_SLOTS] =
    [const { AtomicUsize::new(0) }; SAMPLE_CPU_SLOTS];
static PENDING_TRACE_CURSOR: [AtomicUsize; SAMPLE_CPU_SLOTS] =
    [const { AtomicUsize::new(0) }; SAMPLE_CPU_SLOTS];
static TRACE_OBSERVERS_INSTALLED: AtomicBool = AtomicBool::new(false);
static ACTIVE_SAMPLE_IDS: [[AtomicU64; SAMPLE_COUNTER_SLOTS]; SAMPLE_CPU_SLOTS] =
    [const { [const { AtomicU64::new(0) }; SAMPLE_COUNTER_SLOTS] }; SAMPLE_CPU_SLOTS];
/// What the samples of each counter slot's event hold ([`Needs::pack`]).
static ACTIVE_SAMPLE_NEEDS: [[AtomicU64; SAMPLE_COUNTER_SLOTS]; SAMPLE_CPU_SLOTS] =
    [const { [const { AtomicU64::new(0) }; SAMPLE_COUNTER_SLOTS] }; SAMPLE_CPU_SLOTS];
/// The counter slots of each CPU whose sampling event uses CLOCK_MONOTONIC:
/// a PMI on them reads that clock as well.
static ACTIVE_SAMPLE_MONOTONIC: [AtomicU32; SAMPLE_CPU_SLOTS] =
    [const { AtomicU32::new(0) }; SAMPLE_CPU_SLOTS];
/// Open tracepoint events that use CLOCK_MONOTONIC.
static MONOTONIC_TRACE_EVENTS: AtomicUsize = AtomicUsize::new(0);
static CPU_USER_NS: [AtomicU64; SAMPLE_CPU_SLOTS] = [const { AtomicU64::new(0) }; SAMPLE_CPU_SLOTS];
static CPU_USER_SLICE_START_NS: [AtomicU64; SAMPLE_CPU_SLOTS] =
    [const { AtomicU64::new(0) }; SAMPLE_CPU_SLOTS];
static CPU_USER_DEPTH: [AtomicU32; SAMPLE_CPU_SLOTS] =
    [const { AtomicU32::new(0) }; SAMPLE_CPU_SLOTS];

#[inline]
fn rotation_index(start: usize, offset: usize, len: usize) -> usize {
    debug_assert!(len != 0);
    start.wrapping_add(offset) % len
}

pub(crate) fn rotation_index_for_test(start: usize, offset: usize, len: usize) -> usize {
    rotation_index(start, offset, len)
}

#[inline]
fn advance_rotation_cursor(previous_task: u64, task: u64, cursor: usize) -> usize {
    if previous_task != u64::MAX && previous_task != task {
        cursor.wrapping_add(1)
    } else {
        cursor
    }
}

pub(crate) fn advance_rotation_cursor_for_test(
    previous_task: u64,
    task: u64,
    cursor: usize,
) -> usize {
    advance_rotation_cursor(previous_task, task, cursor)
}

#[inline]
fn multiplex_quantum_due(last_ns: u64, now_ns: u64) -> bool {
    last_ns == 0 || now_ns.saturating_sub(last_ns) >= PERF_MULTIPLEX_QUANTUM_NS
}

/// Translate the IRQ snapshot into Linux's perf register numbering at the
/// wire boundary. x86 trap capture packs R8..R15 immediately after SS; Linux
/// leaves four holes for DS/ES/FS/GS before those registers (indices 16..23).
fn sampled_register(state: &narf_interrupts::InterruptedUserState, index: usize) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    let index = match index {
        0..=11 => index,
        16..=23 => index - 4,
        _ => return None,
    };
    state.regs.get(index).copied()
}

pub(crate) fn multiplex_quantum_due_for_test(last_ns: u64, now_ns: u64) -> bool {
    multiplex_quantum_due(last_ns, now_ns)
}

/// `event` samples on the counter `slot` of `cpu` from now on: what the overflow
/// interrupt has to know, before the counter starts.
fn publish_active_sample(cpu: usize, slot: usize, event: &PerfEventFile) {
    if slot >= SAMPLE_COUNTER_SLOTS {
        return;
    }
    ACTIVE_SAMPLE_NEEDS[cpu][slot].store(Needs::of(&event.attr).pack(), Ordering::Relaxed);
    if event.clock == PerfClock::Monotonic {
        ACTIVE_SAMPLE_MONOTONIC[cpu].fetch_or(1 << slot, Ordering::Relaxed);
    } else {
        ACTIVE_SAMPLE_MONOTONIC[cpu].fetch_and(!(1 << slot), Ordering::Relaxed);
    }
    ACTIVE_SAMPLE_IDS[cpu][slot].store(event.id, Ordering::Release);
    rate::attach(cpu, slot, event);
}

/// Undo [`publish_active_sample`], once the counter stands still.
fn clear_active_sample(cpu: usize, slot: usize, event: &PerfEventFile) {
    if slot >= SAMPLE_COUNTER_SLOTS {
        return;
    }
    rate::detach(cpu, slot, event);
    ACTIVE_SAMPLE_IDS[cpu][slot].store(0, Ordering::Release);
    ACTIVE_SAMPLE_NEEDS[cpu][slot].store(0, Ordering::Relaxed);
    ACTIVE_SAMPLE_MONOTONIC[cpu].fetch_and(!(1 << slot), Ordering::Relaxed);
}

/// The per-CPU sampling slot of an x86 counter (GP N = N, fixed N =
/// `FIXED_SAMPLE_SLOT_BASE + N`); a metric counter, which cannot sample,
/// maps past the table and is ignored.
#[cfg(target_arch = "x86_64")]
fn x86_sample_slot(counter: &narf_arch::x86_64::pmu::PmuCounter) -> usize {
    counter.sample_slot().unwrap_or(SAMPLE_COUNTER_SLOTS)
}

/// The per-CPU sampling slot of a counter of this architecture.
#[cfg(target_arch = "x86_64")]
fn sample_slot_of(counter: &ArchCounter) -> usize {
    x86_sample_slot(counter)
}

/// The per-CPU sampling slot of a counter of this architecture.
#[cfg(target_arch = "aarch64")]
fn sample_slot_of(counter: &ArchCounter) -> usize {
    counter.sample_slot()
}

/// A core-PMU event as perf_event_open resolved it: its PMU and the CPUs
/// that PMU counts on, where it may be counted, and how to program it
/// (`event->pmu`, `hw.config`, `hw.extra_reg`, the event constraint).
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug)]
struct CoreEvent {
    pmu: narf_arch::x86_64::pmu_hybrid::CorePmu,
    /// `hybrid_pmu->supported_cpus`, captured at open.
    cpus: CpuMask,
    class: narf_arch::x86_64::pmu_hybrid::CounterClass,
    hw: narf_arch::x86_64::pmu_hybrid::HwEvent,
}

/// `x86_pmu.cntval_bits`: the width `RDPMC` returns a counter in, 0 without
/// a core PMU.
#[cfg(target_arch = "x86_64")]
fn pmc_width() -> u8 {
    static WIDTH: AtomicU32 = AtomicU32::new(u32::MAX);
    if let Ok(width) = u8::try_from(WIDTH.load(Ordering::Relaxed)) {
        return width;
    }
    let width = narf_arch::x86_64::pmu::detect().map_or(0, |backend| backend.counter_width);
    WIDTH.store(u32::from(width), Ordering::Relaxed);
    width
}

/// Program a counter for `event` on the current CPU (`x86_pmu_add` ->
/// `x86_schedule_events` for one event).
///
/// # Safety
/// CPL0, on the CPU that will own the counter.
#[cfg(target_arch = "x86_64")]
unsafe fn alloc_core_counter(
    event: &CoreEvent,
    os: bool,
    usr: bool,
    user_rdpmc: bool,
) -> Result<narf_arch::x86_64::pmu::PmuCounter, narf_arch::x86_64::pmu::PmuError> {
    // SAFETY: forwarded caller contract.
    unsafe { narf_arch::x86_64::pmu::alloc_event(&event.hw, os, usr, user_rdpmc) }
}

/// `intel_pmu_update_rdpmc_user_disable`, decided as the counter is
/// enabled: user `RDPMC` of the counter stays enabled when the `rdpmc`
/// attribute is 2, or it is 1 and the event is in a task context (whose
/// counts are cleared at context switch, so nothing leaks); otherwise the
/// counter gets `ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE` where the PMU has
/// it.
#[cfg(target_arch = "x86_64")]
fn counter_user_rdpmc(task_context: bool) -> bool {
    match rdpmc::mode() {
        rdpmc::RDPMC_ALWAYS => true,
        rdpmc::RDPMC_CONDITIONAL => task_context,
        _ => false,
    }
}

/// Work a remote CPU runs on one of an event's counters there (Linux
/// `event_function_call` IPIs: `__perf_event_read`, `__perf_event_disable`).
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
enum EventOp {
    /// Fold the counter's delta into the event count.
    Fold,
    /// Fold and release the counter (the event was disabled).
    SchedOut,
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
enum RemotePmuCommand {
    AllocateCore(CoreEvent, bool, bool),
    /// `&PerfEventFile` as an address: the caller blocks until the command
    /// completes and keeps the event alive across it.
    Event(usize, EventOp),
    Read(narf_arch::x86_64::pmu::PmuCounter),
    Arm(
        narf_arch::x86_64::pmu::PmuCounter,
        narf_arch::x86_64::pmu::SamplePeriod,
    ),
    Pause(narf_arch::x86_64::pmu::PmuCounter),
    Count(narf_arch::x86_64::pmu::PmuCounter),
    RoutePmi(u8),
    Release(narf_arch::x86_64::pmu::PmuCounter),
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
enum RemotePmuReply {
    Counter(Result<narf_arch::x86_64::pmu::PmuCounter, narf_arch::x86_64::pmu::PmuError>),
    Value(u64),
    Result(Result<(), narf_arch::x86_64::pmu::PmuError>),
    Paused(Result<narf_arch::x86_64::pmu::SamplePeriod, narf_arch::x86_64::pmu::PmuError>),
    Count(Result<u64, narf_arch::x86_64::pmu::PmuError>),
    Released,
}

#[cfg(target_arch = "x86_64")]
struct RemotePmuMailbox {
    state: AtomicU8,
    command: IrqSafeSpinLock<Option<RemotePmuCommand>>,
    reply: IrqSafeSpinLock<Option<RemotePmuReply>>,
}

#[cfg(target_arch = "x86_64")]
impl RemotePmuMailbox {
    const IDLE: u8 = 0;
    const RESERVED: u8 = 1;
    const READY: u8 = 2;
    const DONE: u8 = 3;

    const fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::IDLE),
            command: IrqSafeSpinLock::new(None),
            reply: IrqSafeSpinLock::new(None),
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn execute_pmu_command(command: RemotePmuCommand) -> RemotePmuReply {
    match command {
        RemotePmuCommand::AllocateCore(event, kernel, user) => {
            // Only CPU-wide events (no task context) allocate this way.
            let user_rdpmc = counter_user_rdpmc(false);
            // SAFETY: executes at CPL0 on the CPU whose PMU is allocated.
            RemotePmuReply::Counter(unsafe { alloc_core_counter(&event, kernel, user, user_rdpmc) })
        }
        RemotePmuCommand::Event(event, op) => {
            // SAFETY: `remote_pmu_call` is synchronous and its caller holds
            // the event alive until the reply (see `PerfEventFile::on_cpus`).
            let event = unsafe { &*(event as *const PerfEventFile) };
            let cpu = narf_lib::percpu::current_cpu();
            match op {
                EventOp::Fold => event.fold_on(cpu),
                EventOp::SchedOut => event.sched_out_on(cpu),
            }
            RemotePmuReply::Released
        }
        RemotePmuCommand::Read(counter) => {
            // SAFETY: the synchronous mailbox preserves the live allocation
            // and executes this command on `counter.cpu`.
            RemotePmuReply::Value(unsafe { narf_arch::x86_64::pmu::read(&counter) })
        }
        RemotePmuCommand::Arm(counter, period) => {
            // SAFETY: command executes on the allocation's owning CPU.
            RemotePmuReply::Result(unsafe {
                narf_arch::x86_64::pmu::arm_sampling_with_reload(&counter, period)
            })
        }
        RemotePmuCommand::Pause(counter) => {
            // SAFETY: command executes on the allocation's owning CPU.
            RemotePmuReply::Paused(unsafe {
                narf_arch::x86_64::pmu::pause_sampling(&counter)
                    .and_then(|()| narf_arch::x86_64::pmu::sampling_state(&counter))
            })
        }
        RemotePmuCommand::Count(counter) => {
            // SAFETY: command executes on the allocation's owning CPU.
            RemotePmuReply::Count(unsafe { narf_arch::x86_64::pmu::sampling_count(&counter) })
        }
        RemotePmuCommand::RoutePmi(vector) => {
            let routed = if PMI_NMI.load(Ordering::Acquire) {
                // SAFETY: APIC bring-up is complete and this writes only this
                // CPU's LVT-PC entry.
                unsafe { narf_interrupts::x86_64::apic::program_current_lvt_pc_nmi(false) }
            } else {
                // SAFETY: as above.
                unsafe { narf_interrupts::x86_64::apic::program_current_lvt_pc(vector, false) }
            };
            RemotePmuReply::Result(if routed {
                Ok(())
            } else {
                Err(ArchPmuError::NoPmu)
            })
        }
        RemotePmuCommand::Release(counter) => {
            // SAFETY: the synchronous mailbox executes on `counter.cpu` and
            // consumes the still-live allocation exactly once.
            unsafe { narf_arch::x86_64::pmu::release(counter) };
            RemotePmuReply::Released
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn remote_pmu_handler(_cookie: u64) -> narf_interrupts::IrqStatus {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(mailbox) = REMOTE_PMU_MAILBOXES.get(cpu) else {
        return narf_interrupts::IrqStatus::None;
    };
    if mailbox
        .state
        .compare_exchange(
            RemotePmuMailbox::READY,
            RemotePmuMailbox::RESERVED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return narf_interrupts::IrqStatus::None;
    }
    let command = mailbox
        .command
        .lock()
        .take()
        .expect("remote PMU mailbox READY without a command");
    *mailbox.reply.lock() = Some(execute_pmu_command(command));
    mailbox
        .state
        .store(RemotePmuMailbox::DONE, Ordering::Release);
    narf_interrupts::IrqStatus::Handled
}

#[cfg(target_arch = "x86_64")]
fn ensure_remote_pmu_vector() -> Result<u8, narf_arch::x86_64::pmu::PmuError> {
    // Fixed IPIs support both APIC modes. A native xAPIC host must not lose
    // system-wide PMU events merely because the destination is another CPU.
    if !narf_interrupts::x86_64::apic::x2apic_active()
        && !narf_interrupts::x86_64::apic::mmio_remapped()
    {
        return Err(narf_arch::x86_64::pmu::PmuError::NoPmu);
    }
    let mut slot = REMOTE_PMU_VECTOR.lock();
    if let Some(vector) = *slot {
        return Ok(vector);
    }
    let vector = narf_interrupts::vector::alloc()
        .map_err(|_| narf_arch::x86_64::pmu::PmuError::NoFreeCounter)?;
    narf_interrupts::install_handler_named(vector, "perf-remote-pmu", 0, remote_pmu_handler);
    *slot = Some(vector);
    Ok(vector)
}

#[cfg(target_arch = "x86_64")]
/// Bound on one synchronous remote-PMU rendezvous, in TSC ticks
/// (~10 ms at a 5 GHz TSC). The waits in [`remote_pmu_call`] spin with
/// interrupts masked, and a target CPU in a PMI storm may never take the
/// remote-PMU IPI — the PMI vector can outrank it, so a re-pending PMI
/// wins at every IRET and the caller wedges forever. Detach issues these
/// calls to every CPU with a live counter (ioctl DISABLE), so an
/// unbounded wait there is a detach deadlock (#3131). On expiry the
/// caller reports the target unreachable, and the callers fall back the
/// way they already do for an offline CPU (mux kick). Measured in raw
/// TSC ticks so the bound holds even with an uncalibrated TSC.
const REMOTE_PMU_CALL_TIMEOUT_TICKS: u64 = 50_000_000;

/// Reclaim a mailbox a timed-out [`remote_pmu_call`] left behind: the
/// target may still answer a command whose caller gave up, so a stale
/// READY (never answered) or DONE (answered late) must not wedge the
/// next caller. The reply of a late answer is discarded — its caller is
/// gone — and the command it executed already took effect. The reply is
/// taken under its lock across the state transition so a concurrent
/// caller cannot observe DONE with the reply already gone.
#[cfg(target_arch = "x86_64")]
fn reclaim_remote_mailbox(mailbox: &RemotePmuMailbox) {
    {
        let mut reply = mailbox.reply.lock();
        if mailbox
            .state
            .compare_exchange(
                RemotePmuMailbox::READY,
                RemotePmuMailbox::IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            *reply = None;
            return;
        }
        if mailbox
            .state
            .compare_exchange(
                RemotePmuMailbox::DONE,
                RemotePmuMailbox::IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            *reply = None;
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn remote_pmu_call(
    cpu: usize,
    command: RemotePmuCommand,
) -> Result<RemotePmuReply, narf_arch::x86_64::pmu::PmuError> {
    // With interrupts masked, as it runs on another CPU: the tick changes the
    // same counters, and this must not move to another CPU halfway.
    let here = narf_lib::sync::without_interrupts(|| {
        (cpu == narf_lib::percpu::current_cpu()).then(|| execute_pmu_command(command))
    });
    if let Some(reply) = here {
        return Ok(reply);
    }
    if cpu >= narf_lib::percpu::MAX_CPUS || !narf_lib::smp::is_online(cpu as u32) {
        return Err(narf_arch::x86_64::pmu::PmuError::NoPmu);
    }
    let vector = ensure_remote_pmu_vector()?;
    let mailbox = &REMOTE_PMU_MAILBOXES[cpu];
    // Both waits below spin with interrupts masked (callers hold the
    // lifecycle lock, an IrqSafeSpinLock, across the remote call), so the
    // target CPU's PMU IPI cannot be taken while this CPU waits — and the
    // target may itself be spinning in a TLB-shootdown ack-wait for this
    // CPU. Drain the rendezvous work a masked spinner would otherwise
    // strand (pending shootdowns, membarrier) while waiting: answering the
    // peer's shootdown lets it re-enable interrupts, take the PMU IPI and
    // reply, which is what breaks the mutual spin. This is the same
    // `service_masked_spin` every masked spin-wait in the tree must call.
    // Both waits are bounded (REMOTE_PMU_CALL_TIMEOUT_TICKS): a target in
    // a PMI storm may never answer, and an unbounded wait there wedges
    // detach forever (#3131).
    let start = narf_arch::x86_64::tsc::rdtsc();
    while mailbox
        .state
        .compare_exchange_weak(
            RemotePmuMailbox::IDLE,
            RemotePmuMailbox::RESERVED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        // A stale DONE is a late answer to a previous call that timed out
        // and reclaimed the mailbox; consume it so the next caller can
        // reserve. The reply is taken under its lock across the state
        // transition, so a concurrent caller cannot observe DONE with the
        // reply already gone.
        {
            let mut reply = mailbox.reply.lock();
            if mailbox
                .state
                .compare_exchange(
                    RemotePmuMailbox::DONE,
                    RemotePmuMailbox::IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                *reply = None;
                continue;
            }
        }
        if narf_arch::x86_64::tsc::rdtsc().wrapping_sub(start) >= REMOTE_PMU_CALL_TIMEOUT_TICKS {
            return Err(narf_arch::x86_64::pmu::PmuError::NoPmu);
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    *mailbox.command.lock() = Some(command);
    *mailbox.reply.lock() = None;
    mailbox
        .state
        .store(RemotePmuMailbox::READY, Ordering::Release);
    narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(cpu, vector);
    let start = narf_arch::x86_64::tsc::rdtsc();
    while mailbox.state.load(Ordering::Acquire) != RemotePmuMailbox::DONE {
        if narf_arch::x86_64::tsc::rdtsc().wrapping_sub(start) >= REMOTE_PMU_CALL_TIMEOUT_TICKS {
            reclaim_remote_mailbox(mailbox);
            return Err(narf_arch::x86_64::pmu::PmuError::NoPmu);
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    let reply = {
        let mut reply = mailbox.reply.lock();
        reply.take()
    };
    let Some(reply) = reply else {
        // A timed-out peer's reclaim may have consumed a late reply
        // (#3131); the command already executed, so report the target
        // unreachable and let the caller fall back.
        reclaim_remote_mailbox(mailbox);
        return Err(narf_arch::x86_64::pmu::PmuError::NoPmu);
    };
    mailbox
        .state
        .store(RemotePmuMailbox::IDLE, Ordering::Release);
    Ok(reply)
}

/// A CPU of `cpus` on which to validate an event at open: this CPU when its
/// PMU covers it, otherwise the first online CPU that it does.
#[cfg(target_arch = "x86_64")]
fn validation_cpu(cpus: &CpuMask) -> Option<usize> {
    let here = narf_lib::percpu::current_cpu();
    if cpus.contains(here) {
        return Some(here);
    }
    cpus.iter()
        .find(|&cpu| narf_lib::smp::is_online(cpu as u32))
}

#[cfg(target_arch = "x86_64")]
fn allocate_core_on(
    cpu: usize,
    event: CoreEvent,
    kernel: bool,
    user: bool,
) -> Result<narf_arch::x86_64::pmu::PmuCounter, narf_arch::x86_64::pmu::PmuError> {
    match remote_pmu_call(cpu, RemotePmuCommand::AllocateCore(event, kernel, user))? {
        RemotePmuReply::Counter(result) => result,
        _ => unreachable!("allocate PMU command returned the wrong reply"),
    }
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn smoke_perf_remote_pmu_transport() -> narf_kernel_test::TestResult {
    use narf_arch::x86_64::pmu::PmuError;
    use narf_kernel_test::TestResult;
    let current = narf_lib::percpu::current_cpu();
    let Some(cpu) = (0..narf_lib::percpu::MAX_CPUS)
        .find(|&cpu| cpu != current && narf_lib::smp::is_online(cpu as u32))
    else {
        return TestResult::Skip("requires a second online CPU");
    };
    // Even an emulator without a PMU must deliver the IPI and return the
    // destination's NoPmu reply, rather than rejecting xAPIC in the caller.
    let topo = narf_arch::x86_64::pmu_hybrid::topology();
    let pmu = topo
        .pmu_of_cpu(cpu)
        .unwrap_or(narf_arch::x86_64::pmu_hybrid::CorePmu::Cpu);
    let Ok(hw) = narf_arch::x86_64::pmu_events::resolve_hardware(pmu, 0) else {
        return TestResult::Fail("cycles did not resolve on the destination's PMU");
    };
    let cycles = CoreEvent {
        pmu,
        cpus: topo.cpus_of(pmu),
        class: hw.class,
        hw,
    };
    match remote_pmu_call(cpu, RemotePmuCommand::AllocateCore(cycles, true, true)) {
        Ok(RemotePmuReply::Counter(Ok(counter))) => {
            let correct_cpu = counter.cpu as usize == cpu;
            release_pmu_on(counter);
            if !correct_cpu {
                return TestResult::Fail("remote counter allocated on the calling CPU");
            }
        }
        Ok(RemotePmuReply::Counter(Err(PmuError::NoPmu))) => {}
        _ => return TestResult::Fail("remote PMU command did not reach its destination"),
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_remote_pmu_transport);

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn smoke_perf_remote_pmu_call_times_out() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let current = narf_lib::percpu::current_cpu();
    let Some(cpu) = (0..narf_lib::percpu::MAX_CPUS)
        .find(|&cpu| cpu != current && narf_lib::smp::is_online(cpu as u32))
    else {
        return TestResult::Skip("requires a second online CPU");
    };
    let mailbox = &REMOTE_PMU_MAILBOXES[cpu];
    // Hold the target's mailbox in RESERVED, as a peer that never answers
    // would: a remote call to it must time out instead of spinning
    // forever (detach wedges on exactly this wait, #3131). The command is
    // never sent — the call times out reserving — so its value is inert.
    if mailbox
        .state
        .compare_exchange(
            RemotePmuMailbox::IDLE,
            RemotePmuMailbox::RESERVED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return TestResult::Skip("target mailbox busy");
    }
    let start = narf_time::local_clock();
    let result = remote_pmu_call(cpu, RemotePmuCommand::RoutePmi(0));
    let elapsed = narf_time::local_clock().saturating_sub(start);
    // Restore the mailbox whatever the call did; the call must not have
    // sent anything (it times out reserving), so IDLE is the exact state.
    mailbox
        .state
        .store(RemotePmuMailbox::IDLE, Ordering::Release);
    if result.is_ok() {
        return TestResult::Fail("remote call to a held mailbox returned Ok");
    }
    if elapsed > 1_000_000_000 {
        return TestResult::Fail("remote call timeout took over a second");
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_remote_pmu_call_times_out);

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn smoke_perf_raw_count_falls_back_on_remote_timeout() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let current = narf_lib::percpu::current_cpu();
    let Some(cpu) = (0..narf_lib::percpu::MAX_CPUS)
        .find(|&cpu| cpu != current && narf_lib::smp::is_online(cpu as u32))
    else {
        return TestResult::Skip("requires a second online CPU");
    };
    // A real sampled counter on the remote CPU, as `perf record -a` owns
    // one per CPU: allocate first, while the mailbox is free.
    let topo = narf_arch::x86_64::pmu_hybrid::topology();
    let pmu = topo
        .pmu_of_cpu(cpu)
        .unwrap_or(narf_arch::x86_64::pmu_hybrid::CorePmu::Cpu);
    let Ok(hw) = narf_arch::x86_64::pmu_events::resolve_hardware(pmu, 0) else {
        return TestResult::Skip("cycles did not resolve on the destination's PMU");
    };
    let cycles = CoreEvent {
        pmu,
        cpus: topo.cpus_of(pmu),
        class: hw.class,
        hw,
    };
    let counter = match remote_pmu_call(cpu, RemotePmuCommand::AllocateCore(cycles, true, true)) {
        Ok(RemotePmuReply::Counter(Ok(counter))) => counter,
        Ok(RemotePmuReply::Counter(Err(_))) => {
            return TestResult::Skip("destination CPU has no PMU");
        }
        _ => return TestResult::Fail("remote counter allocation did not reach its destination"),
    };
    // What a sampling counter has counted is in memory, and the fallback must
    // return exactly that: neither the base of the last enable, which would
    // take back what was counted since, nor a made-up value.
    const BASE: u64 = 0x5A5A_5A5A_5A5A_5A5A;
    const PERIOD: u64 = 100_000;
    let counted = narf_arch::x86_64::pmu::slot_count(cpu, x86_sample_slot(&counter));
    let mut event = PerfEventFile {
        attr: PerfEventAttr::default(),
        _charge: KernelCharge::default(),
        callchain_user: None,
        id: 0,
        target_task: AtomicU64::new(u64::MAX),
        target_pid: 0,
        target_cpu: cpu as i32,
        cgroup_id: 0,
        cpu_time: false,
        inherited_tasks: IrqSafeSpinLock::new(InheritedTaskState {
            live: Vec::new(),
            retired_software_ns: 0,
            target_software_retired: false,
        }),
        lifecycle: IrqSafeSpinLock::new(()),
        enabled: AtomicBool::new(false),
        scheduling_error: AtomicBool::new(false),
        count_base: AtomicU64::new(BASE),
        count_accumulated: AtomicU64::new(0),
        sched: IrqSafeSpinLock::new(SchedState::new(narf_lib::smp::cpu_id_bound())),
        multiplex_cursor: AtomicUsize::new(0),
        registered: AtomicBool::new(false),
        lost_samples: AtomicU64::new(0),
        clock: PerfClock::Local,
        pending_kill: AtomicU8::new(0),
        exited: AtomicBool::new(false),
        pending_wakeup: AtomicBool::new(false),
        refresh_limit: AtomicU32::new(0),
        fasync_waiters: IrqSafeSpinLock::new(Vec::new()),
        readiness: Arc::new(narf_lib::readiness::Readiness::new(
            narf_filesystem::POLL_HUP,
        )),
        sample_period: AtomicU64::new(PERIOD),
        sample_period_left: AtomicU64::new(PERIOD),
        period_reset: AtomicBool::new(false),
        running_period: AtomicU64::new(PERIOD),
        last_sample_period: AtomicU64::new(PERIOD),
        sample_frequency: AtomicU64::new(0),
        rate: rate::EventRate::new(),
        trace_meter: IrqSafeSpinLock::new(rate::TraceMeter::new(0, 0)),
        enabled_at: AtomicU64::new(0),
        disabled_at: AtomicU64::new(0),
        software_clock: None,
        core_event: None,
        user_read: false,
        topdown_group: AtomicBool::new(false),
        topdown_saved: IrqSafeSpinLock::new((0, 0)),
        mmap_seq: AtomicU32::new(0),
        mmap: perf_mmap::new_slot(),
        output_target: IrqSafeSpinLock::new(None),
        bpf_prog: IrqSafeSpinLock::new(None),
        group_members: IrqSafeSpinLock::new(Vec::new()),
        _group_leader: None,
        group_detached: AtomicBool::new(false),
        enable_on_exec: AtomicBool::new(false),
        pmu_counter: Some(counter),
    };
    let mailbox = &REMOTE_PMU_MAILBOXES[cpu];
    // Hold the target's mailbox in RESERVED, as a peer that never answers
    // would: the read of the count inside `raw_count` must time out instead of
    // spinning forever — and must not panic (#3132 turned the detach
    // wedge into a panic via `expect`/`unreachable!`).
    if mailbox
        .state
        .compare_exchange(
            RemotePmuMailbox::IDLE,
            RemotePmuMailbox::RESERVED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        // Take the counter out first: Drop would park it for the mux
        // timer, and the explicit release below must be the only one.
        let Some(counter) = event.pmu_counter.take() else {
            return TestResult::Fail("test event lost its counter");
        };
        release_pmu_on(counter);
        return TestResult::Skip("target mailbox busy");
    }
    let value = event.raw_count();
    // Restore the mailbox whatever the call did; the call must not have
    // sent anything (it times out reserving), so IDLE is the exact state.
    mailbox
        .state
        .store(RemotePmuMailbox::IDLE, Ordering::Release);
    // Take the counter out before Drop: Drop would park it for the mux
    // timer, and the explicit release below must be the only one.
    let Some(counter) = event.pmu_counter.take() else {
        return TestResult::Fail("test event lost its counter");
    };
    release_pmu_on(counter);
    if value != counted {
        return TestResult::Fail(
            "raw_count on a timed-out remote call did not return the count in memory",
        );
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_raw_count_falls_back_on_remote_timeout
);

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
fn smoke_perf_release_pmu_on_ignores_remote_timeout() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let current = narf_lib::percpu::current_cpu();
    let Some(cpu) = (0..narf_lib::percpu::MAX_CPUS)
        .find(|&cpu| cpu != current && narf_lib::smp::is_online(cpu as u32))
    else {
        return TestResult::Skip("requires a second online CPU");
    };
    // A real sampled counter on the remote CPU, as `perf record -a` owns
    // one per CPU: allocate first, while the mailbox is free.
    let topo = narf_arch::x86_64::pmu_hybrid::topology();
    let pmu = topo
        .pmu_of_cpu(cpu)
        .unwrap_or(narf_arch::x86_64::pmu_hybrid::CorePmu::Cpu);
    let Ok(hw) = narf_arch::x86_64::pmu_events::resolve_hardware(pmu, 0) else {
        return TestResult::Skip("cycles did not resolve on the destination's PMU");
    };
    let cycles = CoreEvent {
        pmu,
        cpus: topo.cpus_of(pmu),
        class: hw.class,
        hw,
    };
    let counter = match remote_pmu_call(cpu, RemotePmuCommand::AllocateCore(cycles, true, true)) {
        Ok(RemotePmuReply::Counter(Ok(counter))) => counter,
        Ok(RemotePmuReply::Counter(Err(_))) => {
            return TestResult::Skip("destination CPU has no PMU");
        }
        _ => return TestResult::Fail("remote counter allocation did not reach its destination"),
    };
    let mailbox = &REMOTE_PMU_MAILBOXES[cpu];
    // Hold the target's mailbox in RESERVED, as a peer that never answers
    // would: the release inside `release_pmu_on` must time out instead of
    // spinning forever — and must not panic (#3132 turned the detach
    // wedge into a panic via `expect`/`unreachable!`).
    if mailbox
        .state
        .compare_exchange(
            RemotePmuMailbox::IDLE,
            RemotePmuMailbox::RESERVED,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        release_pmu_on(counter);
        return TestResult::Skip("target mailbox busy");
    }
    // The call under test: it must return, not panic, on the timed-out
    // remote call. `PmuCounter` is `Copy`, and the timed-out call never
    // sent its command (it times out reserving), so the counter is still
    // live afterwards and the second release below genuinely frees it.
    release_pmu_on(counter);
    // Restore the mailbox whatever the call did; the call must not have
    // sent anything (it times out reserving), so IDLE is the exact state.
    mailbox
        .state
        .store(RemotePmuMailbox::IDLE, Ordering::Release);
    release_pmu_on(counter);
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_release_pmu_on_ignores_remote_timeout
);

#[cfg(target_arch = "x86_64")]
fn read_pmu_on(
    counter: narf_arch::x86_64::pmu::PmuCounter,
) -> Result<u64, narf_arch::x86_64::pmu::PmuError> {
    match remote_pmu_call(counter.cpu as usize, RemotePmuCommand::Read(counter)) {
        Ok(RemotePmuReply::Value(value)) => Ok(value),
        Ok(_) => unreachable!("read PMU command returned the wrong reply"),
        Err(err) => Err(err),
    }
}

#[cfg(target_arch = "x86_64")]
fn arm_pmu_on(
    counter: narf_arch::x86_64::pmu::PmuCounter,
    period: narf_arch::x86_64::pmu::SamplePeriod,
) -> Result<(), narf_arch::x86_64::pmu::PmuError> {
    match remote_pmu_call(counter.cpu as usize, RemotePmuCommand::Arm(counter, period))? {
        RemotePmuReply::Result(result) => result,
        _ => unreachable!("arm PMU command returned the wrong reply"),
    }
}

/// Stop a sampling counter; returns where it is in its period.
#[cfg(target_arch = "x86_64")]
fn pause_pmu_on(
    counter: narf_arch::x86_64::pmu::PmuCounter,
) -> Result<narf_arch::x86_64::pmu::SamplePeriod, narf_arch::x86_64::pmu::PmuError> {
    match remote_pmu_call(counter.cpu as usize, RemotePmuCommand::Pause(counter))? {
        RemotePmuReply::Paused(result) => result,
        _ => unreachable!("pause PMU command returned the wrong reply"),
    }
}

/// What a sampling counter has counted since it was allocated.
#[cfg(target_arch = "x86_64")]
fn sampling_count_on(
    counter: narf_arch::x86_64::pmu::PmuCounter,
) -> Result<u64, narf_arch::x86_64::pmu::PmuError> {
    match remote_pmu_call(counter.cpu as usize, RemotePmuCommand::Count(counter))? {
        RemotePmuReply::Count(result) => result,
        _ => unreachable!("count PMU command returned the wrong reply"),
    }
}

#[cfg(target_arch = "x86_64")]
fn release_pmu_on(counter: narf_arch::x86_64::pmu::PmuCounter) {
    match remote_pmu_call(counter.cpu as usize, RemotePmuCommand::Release(counter)) {
        Ok(RemotePmuReply::Released) => {}
        Ok(_) => unreachable!("release PMU command returned the wrong reply"),
        // A live counter on a CPU in a PMI storm may not answer in time
        // (#3131): the remote call returns Err instead of wedging, and a
        // failed release must not panic the caller — every caller is a
        // discard/error path (open validation, failed fd install), and
        // none depends on the release having
        // completed synchronously. There is nothing to fall back to: the
        // counter is being discarded. Do NOT retry or park it for the mux
        // timer — the target may still have executed the release late
        // (see `reclaim_remote_mailbox`), and `release` consumes the
        // allocation exactly once, so a second release would free a slot
        // that may already belong to another event. At worst one counter
        // slot stays allocated on the storming CPU.
        Err(_) => {}
    }
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
enum AarchPmuEvent {
    Cycle,
    Programmable(u16),
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
enum AarchCounter {
    Cycle(narf_arch::aarch64::pmu::CycleCounter),
    Programmable(narf_arch::aarch64::pmu::ProgrammableCounter),
}

#[cfg(target_arch = "aarch64")]
impl AarchPmuEvent {
    unsafe fn allocate(
        self,
        kernel: bool,
        user: bool,
    ) -> Result<AarchCounter, narf_arch::aarch64::pmu::PmuError> {
        match self {
            Self::Cycle => {
                // SAFETY: caller guarantees EL1 execution pinned to this CPU.
                unsafe { narf_arch::aarch64::pmu::alloc_cycle_counter_filtered(kernel, user) }
                    .map(AarchCounter::Cycle)
            }
            Self::Programmable(event) => {
                // SAFETY: caller guarantees EL1 execution pinned to this CPU.
                unsafe { narf_arch::aarch64::pmu::alloc_programmable_filtered(event, kernel, user) }
                    .map(AarchCounter::Programmable)
            }
        }
    }
}

/// Counts between two reads of a PMUv3 counter that started at zero. A
/// 32-bit programmable counter that wrapped since `prev` reads below it;
/// count from zero then rather than across 2^64.
#[cfg(target_arch = "aarch64")]
fn aarch_counter_delta(prev: u64, now: u64) -> u64 {
    if now >= prev {
        now - prev
    } else {
        now
    }
}

#[cfg(target_arch = "aarch64")]
impl AarchCounter {
    fn sample_slot(self) -> usize {
        match self {
            Self::Cycle(_) => 0,
            Self::Programmable(counter) => counter.idx as usize + 1,
        }
    }

    unsafe fn read(self) -> Result<u64, narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Cycle(counter) => unsafe { narf_arch::aarch64::pmu::read(&counter) },
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::read_programmable(&counter)
            },
        }
    }

    unsafe fn arm(self, period: u64) -> Result<(), narf_arch::aarch64::pmu::PmuError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.arm_with_reload(period, period) }
    }

    unsafe fn arm_with_reload(
        self,
        initial_period: u64,
        reload_period: u64,
    ) -> Result<(), narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees ownership and a routed current-CPU PMU PPI.
            Self::Cycle(counter) => unsafe {
                narf_arch::aarch64::pmu::arm_sampling_with_reload(
                    &counter,
                    initial_period,
                    reload_period,
                )
            },
            // SAFETY: caller guarantees ownership and a routed current-CPU PMU PPI.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::arm_programmable_with_reload(
                    &counter,
                    initial_period,
                    reload_period,
                )
            },
        }
    }

    unsafe fn period_left(self) -> Result<u64, narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees live current-CPU ownership.
            Self::Cycle(counter) => unsafe {
                narf_arch::aarch64::pmu::sampling_period_left(&counter)
            },
            // SAFETY: caller guarantees live current-CPU ownership.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::programmable_period_left(&counter)
            },
        }
    }

    unsafe fn start(self) -> Result<(), narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Cycle(counter) => unsafe { narf_arch::aarch64::pmu::start(&counter) },
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::start_programmable(&counter)
            },
        }
    }

    unsafe fn pause(self) -> Result<(), narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Cycle(counter) => unsafe { narf_arch::aarch64::pmu::pause_sampling(&counter) },
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::pause_programmable(&counter)
            },
        }
    }

    unsafe fn release(self) -> Result<(), narf_arch::aarch64::pmu::PmuError> {
        match self {
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Cycle(counter) => unsafe { narf_arch::aarch64::pmu::release(counter) },
            // SAFETY: caller guarantees this counter remains live and current-CPU-owned.
            Self::Programmable(counter) => unsafe {
                narf_arch::aarch64::pmu::release_programmable(counter)
            },
        }
    }
}

/// One staged sample. All-zero bytes are the empty slot (`state` 0):
/// [`ensure_sample_rings`] allocates the rings zeroed, never by value.
struct PendingSample {
    state: AtomicU8,
    task: AtomicU64,
    /// `PERF_SAMPLE_CGROUP` captured with the sample: the sampled task
    /// may move cgroups or exit before the drain renders the record. 0 when
    /// the capture could not tell ([`drained_cgroup_id`]).
    cgroup_id: AtomicU64,
    ip: AtomicU64,
    time: AtomicU64,
    /// The sample's time on the clock of an event that does not use the
    /// counter's ([`PerfClock::is_counter_clock`]): the software clock's own,
    /// or CLOCK_MONOTONIC for a counter slot whose event asked for it.
    clock_time: AtomicU64,
    /// 0 for a sample; for a throttle record its type
    /// ([`stage_throttle_record`]), with the event in `event_ids[0]`.
    record_type: AtomicU32,
    counters: AtomicU32,
    /// Those of `counters` whose overflow used the last of their event's
    /// `PERF_EVENT_IOC_REFRESH` budget.
    spent: AtomicU32,
    /// The registers, the call chain and the user stack.
    context: PendingContext,
    event_ids: [AtomicU64; SAMPLE_COUNTER_SLOTS],
    periods: [AtomicU64; SAMPLE_COUNTER_SLOTS],
}

/// The lost records of one id. `state` is 0 for a free bucket, 2 for one in
/// use, and 1 while one side has it for itself.
struct PendingLoss {
    state: AtomicU8,
    id: AtomicU64,
    count: AtomicU64,
}

/// What the staging of one CPU had no room for, by id. All-zero bytes are the
/// empty table.
struct LossTable {
    /// Something was recorded since the last [`Self::take`].
    any: AtomicBool,
    buckets: [PendingLoss; PENDING_LOSS_BUCKETS],
}

impl LossTable {
    /// Count one lost record of `id`. For any context: an NMI passes over the
    /// bucket that the code it interrupted has.
    fn record(&self, id: u64) {
        for bucket in &self.buckets {
            let state = bucket.state.load(Ordering::Acquire);
            if state == 1 || (state == 2 && bucket.id.load(Ordering::Relaxed) != id) {
                continue;
            }
            if bucket
                .state
                .compare_exchange(state, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            // A bucket in use may have changed hands before it was claimed.
            let claimed = if state == 0 {
                bucket.id.store(id, Ordering::Relaxed);
                bucket.count.store(1, Ordering::Relaxed);
                true
            } else if bucket.id.load(Ordering::Relaxed) == id {
                bucket.count.fetch_add(1, Ordering::Relaxed);
                true
            } else {
                false
            };
            bucket.state.store(2, Ordering::Release);
            if claimed {
                self.any.store(true, Ordering::Release);
                return;
            }
        }
    }

    /// Hand each id with its lost records to `lost`, and forget them.
    fn take(&self, mut lost: impl FnMut(u64, u64)) {
        if !self.any.swap(false, Ordering::AcqRel) {
            return;
        }
        for bucket in &self.buckets {
            if bucket
                .state
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let id = bucket.id.load(Ordering::Relaxed);
            let count = bucket.count.load(Ordering::Relaxed);
            bucket.state.store(0, Ordering::Release);
            lost(id, count);
        }
    }
}

/// Many more events than a CPU has counters lose records before a drain looks:
/// each gets back what it lost, once.
#[cfg(feature = "kernel-test")]
fn smoke_perf_losses_are_counted_for_every_event() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let layout = core::alloc::Layout::new::<LossTable>();
    // SAFETY: `layout` has a non-zero size.
    let table = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<LossTable>();
    if table.is_null() {
        return TestResult::Skip("no memory for a loss table");
    }
    // SAFETY: allocated above by the global allocator with the type's layout,
    // and all-zero bytes are the empty table.
    let table = unsafe { Box::from_raw(table) };
    const EVENTS: u64 = 200;
    for round in 0..3 {
        for id in 1..=EVENTS {
            if round < id % 3 + 1 {
                table.record(id);
            }
        }
    }
    let (mut events, mut wrong) = (0, 0);
    table.take(|id, count| {
        events += 1;
        wrong += u64::from(count != id % 3 + 1);
    });
    if events != EVENTS || wrong != 0 {
        return TestResult::Fail("a lost record was not counted for its event");
    }
    let mut left = 0;
    table.take(|_, count| left += count);
    table.record(7);
    table.take(|id, count| left += id * 10 + count);
    if left != 71 {
        return TestResult::Fail("a lost record was counted twice or not at all");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_losses_are_counted_for_every_event
);

/// One staged tracepoint record; all-zero bytes are the empty slot, as
/// for [`PendingSample`].
struct PendingTrace {
    state: AtomicU8,
    type_id: AtomicU64,
    task: AtomicU64,
    /// As [`PendingSample::cgroup_id`].
    cgroup_id: AtomicU64,
    ip: AtomicU64,
    time: AtomicU64,
    /// CLOCK_MONOTONIC, while a tracepoint event uses it.
    clock_time: AtomicU64,
    len: AtomicU32,
    bytes: PendingTraceBytes,
}

struct PendingTraceBytes([UnsafeCell<u8>; PENDING_TRACE_BYTES]);

// SAFETY: PendingTrace::state serializes its sole producer and consumer.
unsafe impl Sync for PendingTraceBytes {}

const PERF_FORMAT_SUPPORTED: u64 = (1 << 5) - 1;

const PERF_ATTR_IMPLEMENTED: u64 = PERF_ATTR_FLAG_DISABLED
    | PERF_ATTR_FLAG_PINNED
    | PERF_ATTR_FLAG_EXCLUSIVE
    | PERF_ATTR_FLAG_ENABLE_ON_EXEC
    | PERF_ATTR_FLAG_COMM
    | PERF_ATTR_FLAG_TASK
    | PERF_ATTR_FLAG_SAMPLE_ID_ALL
    | PERF_ATTR_FLAG_COMM_EXEC
    | PERF_ATTR_FLAG_MMAP
    | PERF_ATTR_FLAG_MMAP_DATA
    | PERF_ATTR_FLAG_MMAP2
    | PERF_ATTR_FLAG_FREQ
    | PERF_ATTR_FLAG_WATERMARK
    | PERF_ATTR_FLAG_INHERIT
    | PERF_ATTR_FLAG_INHERIT_STAT
    | PERF_ATTR_FLAG_INHERIT_THREAD
    | PERF_ATTR_FLAG_WRITE_BACKWARD
    | PERF_ATTR_FLAG_EXCLUDE_USER
    | PERF_ATTR_FLAG_EXCLUDE_KERNEL
    // exclude_idle: software/tracepoint events only (see the open
    // validation); a hardware counter would keep counting the idle
    // halt, so those PMUs refuse it rather than ignore it.
    | PERF_ATTR_FLAG_EXCLUDE_IDLE
    | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL
    | PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_USER
    | PERF_ATTR_FLAG_REMOVE_ON_EXEC
    | PERF_ATTR_FLAG_SIGTRAP
    // As in Linux without CONFIG_UNWIND_USER (all of arm64): the sample itself
    // holds the user's frames and no PERF_RECORD_CALLCHAIN_DEFERRED follows.
    | PERF_ATTR_FLAG_DEFER_CALLCHAIN
    | PERF_ATTR_FLAG_DEFER_OUTPUT
    // NARF does not execute nested guests and currently has no BPF VM or
    // runtime kernel-symbol loader. These selectors therefore describe empty
    // event domains, rather than requests whose records are being suppressed.
    | PERF_ATTR_FLAG_EXCLUDE_GUEST
    | PERF_ATTR_FLAG_EXCLUDE_HV
    | PERF_ATTR_FLAG_KSYMBOL
    | PERF_ATTR_FLAG_BPF_EVENT
    // A record for each new cgroup ([`perf_event_cgroup`]).
    | PERF_ATTR_FLAG_CGROUP
    // Linux permits an MMAP2_BUILD_ID request to fall back to the inode
    // layout when no build ID is available for a mapping.
    | PERF_ATTR_FLAG_BUILD_ID
    // `perf_event_set_clock` ([`PerfClock`]).
    | PERF_ATTR_FLAG_USE_CLOCKID
    // Accepted here and refused where `perf_event_alloc` refuses it: no NARF
    // PMU has `PERF_PMU_CAP_AUX_OUTPUT`.
    | PERF_ATTR_FLAG_AUX_OUTPUT
    // precise_ip levels 1-2 (level 3 refused at open, above).
    | (2 << 15);

const PERF_EVENT_IOC_ENABLE: u32 = 0x2400;
const PERF_EVENT_IOC_DISABLE: u32 = 0x2401;
const PERF_EVENT_IOC_REFRESH: u32 = 0x2402;
const PERF_EVENT_IOC_RESET: u32 = 0x2403;
const PERF_EVENT_IOC_PERIOD: u32 = 0x4008_2404;
const PERF_EVENT_IOC_SET_OUTPUT: u32 = 0x2405;
const PERF_EVENT_IOC_ID: u32 = 0x8008_2407;
/// `_IOW('$', 8, __u32)` — attach a BPF program to this event.
///
/// `observability/PERF_LINUX_COMPAT_AUDIT.md` recorded this as returning
/// ENOTTY, with the note that BPF should land only once its capability and
/// safety story existed. It does now (`bpf/specification/spec.md` §4).
const PERF_EVENT_IOC_SET_BPF: u32 = 0x4004_2408;
/// The `enum bpf_prog_type` values that [`PERF_EVENT_IOC_SET_BPF`] takes.
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const PERF_EVENT_IOC_PAUSE_OUTPUT: u32 = 0x4004_2409;
const PERF_IOC_FLAG_GROUP: usize = 1;
const PERF_MMAP_PAGE_BYTES: usize = 4096;
const PERF_MMAP_LOCK_OFFSET: usize = 8;
const PERF_MMAP_OFFSET_OFFSET: usize = 16;
const PERF_MMAP_TIME_ENABLED_OFFSET: usize = 24;
const PERF_MMAP_TIME_RUNNING_OFFSET: usize = 32;
/// `perf_event_mmap_page::capabilities`: `cap_bit0_is_deprecated` (bit 1),
/// `cap_user_rdpmc` (bit 2), ...
const PERF_MMAP_CAPABILITIES_OFFSET: usize = 40;
/// `pmc_width` (u16), then `time_shift` (u16).
const PERF_MMAP_PMC_WIDTH_OFFSET: usize = 48;
const PERF_MMAP_TIME_MULT_OFFSET: usize = 52;
const PERF_MMAP_TIME_OFFSET_OFFSET: usize = 56;
const PERF_MMAP_TIME_ZERO_OFFSET: usize = 64;
#[cfg(target_arch = "aarch64")]
const PERF_MMAP_TIME_CYCLES_OFFSET: usize = 80;
#[cfg(target_arch = "aarch64")]
const PERF_MMAP_TIME_MASK_OFFSET: usize = 88;
const PERF_CAP_USER_TIME: u64 = 1 << 3;
const PERF_CAP_USER_TIME_ZERO: u64 = 1 << 4;
#[cfg(target_arch = "aarch64")]
const PERF_CAP_USER_TIME_SHORT: u64 = 1 << 5;
const PERF_MMAP_INDEX_OFFSET: usize = 12;
const PERF_MMAP_SIZE_OFFSET: usize = 72;
const PERF_CAP_BIT0_IS_DEPRECATED: u64 = 1 << 1;
const PERF_CAP_USER_RDPMC: u64 = 1 << 2;
/// What `arch_perf_update_userpage` publishes of the clock perf keeps its
/// times in (`local_clock`): for a counter value `cyc` user space reads,
/// `time_zero + mul_u64_u32_shr(cyc, time_mult, time_shift)` is that clock.
struct UserpageClock {
    mult: u32,
    shift: u16,
    zero: u64,
    /// The counter's value where the clock is 0 (arm64 `time_cycles`).
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    epoch: u64,
}

impl UserpageClock {
    /// None while the counter is not calibrated.
    fn now() -> Option<Self> {
        let (mut mult, shift) = narf_time::cyc_to_ns_mult_shift();
        if mult == 1 && shift == 0 {
            return None;
        }
        // "time_shift is not expected to be greater than 31 due to the
        // original published conversion algorithm shifting a 32-bit value"
        // (set_cyc2ns_scale; arch_perf_update_userpage on arm64).
        let mut shift = shift;
        while shift > 31 {
            shift -= 1;
            mult >>= 1;
        }
        let epoch = narf_time::user_counter_epoch();
        // arm64: "Subtract the cycle base, such that software that doesn't
        // know about cap_user_time_short still 'works' assuming no wraps."
        let zero = 0u64.wrapping_sub(((u128::from(epoch) * u128::from(mult)) >> shift) as u64);
        Some(Self {
            mult,
            shift: shift as u16,
            zero,
            epoch,
        })
    }
}

/// `offsetof(struct perf_event_mmap_page, __reserved)`.
const PERF_MMAP_PAGE_SIZE_FIELD: u32 = 96;
const PERF_MMAP_DATA_HEAD_OFFSET: usize = 1024;
const PERF_MMAP_DATA_TAIL_OFFSET: usize = 1032;
const PERF_MMAP_DATA_OFFSET_OFFSET: usize = 1040;
const PERF_MMAP_DATA_SIZE_OFFSET: usize = 1048;
const PERF_MMAP_AUX_OFFSET_OFFSET: usize = 1072;
const PERF_MMAP_AUX_SIZE_OFFSET: usize = 1080;
const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
/// `si_code` values of the SIGIO `pending_kill` asks for.
const SIGIO_POLL_IN: u8 = 1;
const SIGIO_POLL_ERR: u8 = 4;
const SIGIO_POLL_HUP: u8 = 6;
const PERF_SAMPLE_SUPPORTED: u64 = PERF_SAMPLE_IP
    | PERF_SAMPLE_TID
    | PERF_SAMPLE_TIME
    | PERF_SAMPLE_ADDR
    | PERF_SAMPLE_READ
    | PERF_SAMPLE_CALLCHAIN
    | PERF_SAMPLE_RAW
    | PERF_SAMPLE_REGS_USER
    | PERF_SAMPLE_STACK_USER
    | PERF_SAMPLE_ID
    | PERF_SAMPLE_CPU
    | PERF_SAMPLE_PERIOD
    | PERF_SAMPLE_STREAM_ID
    | PERF_SAMPLE_IDENTIFIER
    | PERF_SAMPLE_WEIGHT
    | PERF_SAMPLE_DATA_SRC
    | PERF_SAMPLE_TRANSACTION
    | PERF_SAMPLE_PHYS_ADDR
    | PERF_SAMPLE_DATA_PAGE_SIZE
    | PERF_SAMPLE_CODE_PAGE_SIZE
    | PERF_SAMPLE_CGROUP
    | PERF_SAMPLE_REGS_INTR
    | PERF_SAMPLE_BRANCH_STACK
    | PERF_SAMPLE_AUX
    | PERF_SAMPLE_WEIGHT_STRUCT;

/// [`PerfEventFile::target_task`] of an event whose task context is gone while a
/// task has its id: the main thread of a process that another thread's exec
/// replaced, or one that went on to a program that is not dumpable
/// ([`end_task_ctx`]). No task has this id.
const DEAD_TASK: u64 = u64::MAX - 1;

struct InheritedTaskState {
    live: Vec<u64>,
    /// Software-clock time captured before an inherited task's per-task
    /// ledgers are swept at exit. Keeping it here makes the event's raw count
    /// monotonic after the task disappears. After [`exec_transfer`] it makes
    /// up for another task's ledger and may stand for a negative number, so
    /// sums with it wrap.
    retired_software_ns: u64,
    /// The target task is retired through the same thread-exit path before
    /// its kernel-time row is removed. Once set, its final contribution lives
    /// in `retired_software_ns` and must not be read from the task tables.
    target_software_retired: bool,
}

struct PerfEventFile {
    attr: PerfEventAttr,
    /// The event and its per-CPU state, in the opener's memory cgroup.
    _charge: KernelCharge,
    /// `PERF_ATTACH_CALLCHAIN`, for an event that samples call chains.
    callchain_user: Option<PerfCallchainUser>,
    id: u64,
    /// The TaskId of the thread that a task event was opened for, `u64::MAX`
    /// for a CPU event. [`exec_transfer`] changes it, with the registry and
    /// `inherited_tasks` locked.
    target_task: AtomicU64,
    target_pid: u64,
    target_cpu: i32,
    /// `event->cgrp`: the id of the cgroup a `PERF_FLAG_PID_CGROUP` event
    /// counts, 0 for every other event. Such an event's `target_task` is
    /// [`CGROUP_TARGET`]: it lives in the task contexts of the cgroup's
    /// tasks on `target_cpu`.
    cgroup_id: u64,
    /// An event of the CPU in the group of a cgroup event. It is on with its
    /// leader, but it is enabled for as long as the CPU's context has it: its
    /// time is the context's and not the cgroup's (`perf_event_time`).
    cpu_time: bool,
    inherited_tasks: IrqSafeSpinLock<InheritedTaskState>,
    lifecycle: IrqSafeSpinLock<()>,
    enabled: AtomicBool,
    scheduling_error: AtomicBool,
    /// Software and held-counter events: the raw count at enable.
    count_base: AtomicU64,
    /// Linux `event->count`: everything folded so far.
    count_accumulated: AtomicU64,
    /// Linux `ctx->lock` for this event: its per-CPU counters, the CPUs
    /// its task context is switched in on, and its enabled/running times.
    sched: IrqSafeSpinLock<SchedState<ArchCounter>>,
    multiplex_cursor: AtomicUsize,
    registered: AtomicBool,
    /// Linux `event->lost_samples`: every record this event could not put in
    /// its ring, for `PERF_FORMAT_LOST`. The ring's own count of those not yet
    /// reported by a `PERF_RECORD_LOST` is [`PerfRing::lost`].
    lost_samples: AtomicU64,
    /// `event->clock`.
    clock: PerfClock,
    /// `event->pending_kill`: the `si_code` of the SIGIO an overflow or a
    /// wakeup owes this event's `O_ASYNC` owners (`POLL_IN`, `POLL_HUP` when
    /// a refresh budget ran out, `POLL_ERR` for a pinned event that could not
    /// go on), 0 when none. Taken by the SIGIO delivery
    /// ([`take_pending_kill`]).
    pending_kill: AtomicU8,
    /// `PERF_EVENT_STATE_EXIT`: the task this event was opened on has exited
    /// (`perf_event_exit_event`). With no inheriting task left the event
    /// polls `EPOLLHUP` (`is_event_hup`).
    exited: AtomicBool,
    /// `event->pending_wakeup`: a wakeup is owed ([`Self::pending_irq`]).
    pending_wakeup: AtomicBool,
    /// `event->event_limit` while the event has neither a counter nor a running
    /// clock; those have it with them ([`rate`]).
    refresh_limit: AtomicU32,
    /// `event->fasync`: the `O_ASYNC` subscriptions (SIGIO waiter ids, see
    /// `fd::is_fasync_waiter_id`) on this event's readiness cell.
    fasync_waiters: IrqSafeSpinLock<Vec<u64>>,
    /// `event->waitq` and the level `perf_poll` would report now, without
    /// taking `rb->poll`: `EPOLLHUP` with no ring or once the event's task
    /// is gone, else the ring's pending `EPOLLIN`, or `EPOLLERR` for a pinned
    /// event in error. Shared with the rings the event is attached to
    /// (`rb->event_list`), which wake it ([`perf_mmap`]). A perf fd is never
    /// writable, so the cell never carries `POLL_OUT`.
    readiness: Arc<narf_lib::readiness::Readiness>,
    /// `hwc->sample_period`, 0 for an event that only counts. While an event
    /// with a frequency has a counter, the counter's own is the current one.
    sample_period: AtomicU64,
    /// `hwc->period_left`: an `i64` on x86_64.
    sample_period_left: AtomicU64,
    /// `PERF_EVENT_IOC_PERIOD` is under way: a counter that the event leaves
    /// meanwhile, maybe before it had the new period, keeps nothing of the
    /// running one.
    period_reset: AtomicBool,
    /// `hwc->last_period`: the period that ran when the event last left its
    /// counter.
    #[cfg(target_arch = "x86_64")]
    running_period: AtomicU64,
    /// What `PERF_SAMPLE_PERIOD` of the record at hand reports.
    last_sample_period: AtomicU64,
    /// `attr.sample_freq`, 0 for an event with a fixed period.
    sample_frequency: AtomicU64,
    /// What the frequency control and the throttle keep of the event between
    /// two counters.
    rate: rate::EventRate,
    /// The periods of a tracepoint event.
    trace_meter: IrqSafeSpinLock<rate::TraceMeter>,
    /// When the event was last enabled and disabled: a tracepoint record is for
    /// it if it was enabled when the record was staged.
    enabled_at: AtomicU64,
    disabled_at: AtomicU64,
    software_clock: Option<software_clock::SoftwareClock>,
    /// The resolved core-PMU event (`event->pmu` + `hw.config`).
    #[cfg(target_arch = "x86_64")]
    core_event: Option<CoreEvent>,
    /// `hw.flags & PERF_EVENT_FLAG_USER_READ_CNT`, fixed at creation.
    user_read: bool,
    /// A slots leader with metric siblings (`PERF_X86_EVENT_TOPDOWN`): its
    /// value and theirs come from `read_topdown`.
    #[cfg(target_arch = "x86_64")]
    topdown_group: AtomicBool,
    /// The (TOPDOWN.SLOTS, PERF_METRICS) pair saved when the group last left
    /// a CPU (`hwc->saved_slots` / `saved_metric`); (0, 0) after a reset.
    #[cfg(target_arch = "x86_64")]
    topdown_saved: IrqSafeSpinLock<(u64, u64)>,
    mmap_seq: AtomicU32,
    /// The attached ring (`event->rb`), shared with its mappings
    /// ([`perf_mmap::Mapped`]) so the last of them can take it off.
    mmap: perf_mmap::MmapSlot,
    output_target: IrqSafeSpinLock<Option<OutputTarget>>,
    /// A BPF program attached with `PERF_EVENT_IOC_SET_BPF`.
    ///
    /// Consulted in the tracepoint *drain*, not in the sample producer. The
    /// producers (`capture_sample`, `capture_trace`) run in PMI and IRQ
    /// context and only stage into lock-free per-CPU rings; `drain_irq_samples`
    /// runs in the dedicated consumer, where a BPF program can execute
    /// without inheriting NMI-safety constraints (spec §6.1).
    bpf_prog: IrqSafeSpinLock<Option<Arc<narf_bpf::prog::BpfProg>>>,
    group_members: IrqSafeSpinLock<Vec<Weak<dyn FileOps>>>,
    // A member keeps its leader's open-file description alive. The leader
    // holds only weak member links, so this cannot form a reference cycle.
    _group_leader: Option<Arc<dyn FileOps>>,
    /// `perf_group_detach`: this sibling has left its leader and is a group of
    /// its own.
    group_detached: AtomicBool,
    /// `attr.enable_on_exec`, which the first exec takes
    /// (`event_enable_on_exec`).
    enable_on_exec: AtomicBool,
    #[cfg(target_arch = "x86_64")]
    pmu_counter: Option<narf_arch::x86_64::pmu::PmuCounter>,
    #[cfg(target_arch = "aarch64")]
    pmu_counter: Option<AarchCounter>,
    #[cfg(target_arch = "aarch64")]
    pmu_event: Option<AarchPmuEvent>,
}

/// A ring buffer: Linux `struct perf_buffer`, the metadata page and then the
/// data area. Its frames go when the last reference does: the event's, while
/// it is attached, or a mapping's.
struct PerfRing {
    frames: Vec<narf_memory::PhysFrame>,
    len: usize,
    /// `rb->head`: where the next record goes. The kernel's own copy, which
    /// it publishes as `data_head`; what userspace writes to the metadata page
    /// does not move it. It falls with each record of a `write_backward`
    /// event.
    head: AtomicU64,
    /// `rb->overwrite`: the first `mmap` was not `PROT_WRITE`, so the ring is
    /// not `RING_BUFFER_WRITABLE`. Records then overwrite the oldest ones and
    /// `data_tail` is not consulted (`__perf_output_begin`).
    overwrite: bool,
    /// `rb->paused`: `PERF_EVENT_IOC_PAUSE_OUTPUT`, and from the start for a
    /// ring with no data pages (`ring_buffer_init`). A paused ring takes no
    /// records; with data pages it counts them lost.
    paused: AtomicBool,
    /// `rb->lost`: records that found no room, or a paused ring, since the
    /// last `PERF_RECORD_LOST` written here. The next record to go in carries
    /// one ahead of it.
    lost: AtomicU64,
    /// `rb->watermark`: wake readers each time this many more bytes are in
    /// the ring (`ring_buffer_init`).
    watermark: u64,
    /// `rb->wakeup`: moved on by the watermark and by `wakeup_events`; a
    /// record that moves it wakes the ring's readers (`perf_output_put_handle`).
    wakeup: AtomicU64,
    /// `rb->events`: samples toward the next `wakeup_events` wakeup.
    events: AtomicU32,
    /// `rb->poll`: what the next `poll` of an event on this ring reports, and
    /// takes (`perf_output_wakeup` sets it to `EPOLLIN | EPOLLRDNORM`).
    poll: AtomicU32,
    /// `rb->event_list`, for `ring_buffer_wakeup`: the readiness cells of the
    /// events attached to this ring, the event that mapped it and those whose
    /// records `PERF_EVENT_IOC_SET_OUTPUT` sent here.
    waiters: IrqSafeSpinLock<Vec<Weak<narf_lib::readiness::Readiness>>>,
}

/// Where `PERF_EVENT_IOC_SET_OUTPUT` sends an event's records: the event that
/// was given, and the ring it had then. Linux attaches that ring to this
/// event (`ring_buffer_attach`), and `perf_mmap_close` detaches every event
/// sent to a ring when its last mapping goes; so records go nowhere once the
/// target's ring is not that one. A mapping of the ring holds that event, so
/// this need not.
struct OutputTarget {
    file: Weak<dyn FileOps>,
    ring: Weak<PerfRing>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordPush {
    Committed,
    Suppressed,
    Full,
    Unmapped,
}

/// The task and time a record is about: what its `sample_id_all` trailer
/// names, and a `PERF_RECORD_LOST` written ahead of it too.
#[derive(Clone, Copy)]
struct RecordIdentity {
    pid: u32,
    tid: u32,
    now: u64,
}

/// A `sample_id_all` trailer (`perf_event__output_id_sample`): at most the
/// TID, TIME, ID, STREAM_ID, CPU and IDENTIFIER words.
struct SampleIdTrailer {
    buf: [u8; SampleIdTrailer::MAX],
    len: usize,
}

impl SampleIdTrailer {
    const MAX: usize = 6 * 8;

    fn push(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl PerfRing {
    /// Linux `rb_alloc`: zeroed frames for the metadata page and a data area
    /// of `len` bytes less a page, whose shape `PerfEventFile::mmap_rb` has
    /// checked; `writable` is `RING_BUFFER_WRITABLE`. `ENOMEM` past Linux's
    /// largest ring ([`perf_mmap::PERF_MMAP_MAX_DATA_PAGES`]) or when the
    /// memory is not there.
    fn allocate(len: usize, writable: bool, watermark: u64) -> Result<Self, FsError> {
        let pages = len / PERF_MMAP_PAGE_BYTES;
        if pages == 0 || pages - 1 > perf_mmap::PERF_MMAP_MAX_DATA_PAGES {
            return Err(FsError::OutOfMemory);
        }
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(pages)
            .map_err(|_| FsError::OutOfMemory)?;
        while frames.len() < pages {
            let frame = match narf_memory::alloc_frame() {
                Ok(frame) => frame,
                Err(_) => {
                    for frame in frames.drain(..) {
                        narf_memory::free_frame(frame);
                    }
                    return Err(FsError::OutOfMemory);
                }
            };
            // SAFETY: `frame` is freshly allocated, owned here, and identity
            // mapped for the full 4 KiB page.
            unsafe {
                core::ptr::write_bytes(
                    frame.start_address().kernel_mut_ptr::<u8>(),
                    0,
                    PERF_MMAP_PAGE_BYTES,
                );
            }
            frames.push(frame);
        }
        // ring_buffer_init
        let mapping = Self {
            frames,
            len,
            head: AtomicU64::new(0),
            overwrite: !writable,
            paused: AtomicBool::new(pages == 1),
            lost: AtomicU64::new(0),
            // "if (watermark) rb->watermark = min(max_size, watermark);
            //  if (!rb->watermark) rb->watermark = max_size / 2;"
            watermark: match watermark.min((len - PERF_MMAP_PAGE_BYTES) as u64) {
                0 => (len - PERF_MMAP_PAGE_BYTES) as u64 / 2,
                watermark => watermark,
            },
            wakeup: AtomicU64::new(0),
            events: AtomicU32::new(0),
            poll: AtomicU32::new(0),
            waiters: IrqSafeSpinLock::new(Vec::new()),
        };
        // perf_event_init_userpage: "Allow new userspace to detect that bit 0
        // is deprecated"; `size = offsetof(..., __reserved)`.
        mapping.write_u64(PERF_MMAP_CAPABILITIES_OFFSET, PERF_CAP_BIT0_IS_DEPRECATED);
        mapping.write_u32(PERF_MMAP_SIZE_OFFSET, PERF_MMAP_PAGE_SIZE_FIELD);
        mapping.write_u64(PERF_MMAP_DATA_OFFSET_OFFSET, PERF_MMAP_PAGE_BYTES as u64);
        mapping.write_u64(
            PERF_MMAP_DATA_SIZE_OFFSET,
            (len - PERF_MMAP_PAGE_BYTES) as u64,
        );
        Ok(mapping)
    }

    fn write_u32(&self, offset: usize, value: u32) {
        // SAFETY: the metadata frame is a live identity-mapped 4 KiB frame and
        // every call site uses a naturally aligned in-page u32 field.
        unsafe {
            core::ptr::write_volatile(
                narf_memory::PhysAddr::new(self.frames[0].start_address().raw() + offset as u64)
                    .kernel_mut_ptr::<u32>(),
                value,
            );
        }
    }

    fn write_u64(&self, offset: usize, value: u64) {
        // SAFETY: same as write_u32, for naturally aligned u64 fields.
        unsafe {
            core::ptr::write_volatile(
                narf_memory::PhysAddr::new(self.frames[0].start_address().raw() + offset as u64)
                    .kernel_mut_ptr::<u64>(),
                value,
            );
        }
    }

    fn read_u64_acquire(&self, offset: usize) -> u64 {
        // SAFETY: Linux perf metadata indices are naturally aligned u64
        // locations shared atomically between kernel and userspace.
        let atomic = unsafe {
            &*(narf_memory::PhysAddr::new(self.frames[0].start_address().raw() + offset as u64)
                .kernel_ptr::<AtomicU64>())
        };
        atomic.load(Ordering::Acquire)
    }

    fn write_u64_release(&self, offset: usize, value: u64) {
        // SAFETY: same shared-index contract as read_u64_acquire.
        let atomic = unsafe {
            &*(narf_memory::PhysAddr::new(self.frames[0].start_address().raw() + offset as u64)
                .kernel_ptr::<AtomicU64>())
        };
        atomic.store(value, Ordering::Release);
    }

    /// `perf_data_size(rb)`: the bytes of the data area.
    fn data_size(&self) -> u64 {
        (self.len - PERF_MMAP_PAGE_BYTES) as u64
    }

    fn write_ring(&self, head: u64, bytes: &[u8]) {
        let data_len = self.len - PERF_MMAP_PAGE_BYTES;
        // A ring may have no data area at all (Linux maps the metadata page
        // alone for counting); it is paused, and nothing is written to it.
        if data_len == 0 {
            return;
        }
        // Chunked per frame: a callchain record is ~1 KiB and the drain
        // task writes one per sample per CPU; per-byte volatile writes
        // saturated that single consumer (#3578). The head index release
        // store in the caller publishes these bytes, so plain copies are
        // ordered for the reader exactly as Linux's memcpy ring writes are.
        let mut done = 0usize;
        while done < bytes.len() {
            let ring_offset = (head as usize + done) & (data_len - 1);
            let page = 1 + ring_offset / PERF_MMAP_PAGE_BYTES;
            let in_page = ring_offset % PERF_MMAP_PAGE_BYTES;
            let chunk = (bytes.len() - done)
                .min(PERF_MMAP_PAGE_BYTES - in_page)
                .min(data_len - ring_offset);
            // SAFETY: page/in_page/chunk are bounded by the allocated data
            // frames; the mapping lock gives this writer exclusive access,
            // and the source record does not alias the ring frames.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(done),
                    narf_memory::PhysAddr::new(
                        self.frames[page].start_address().raw() + in_page as u64,
                    )
                    .kernel_mut_ptr::<u8>(),
                    chunk,
                );
            }
            done += chunk;
        }
    }
}

impl Drop for PerfRing {
    fn drop(&mut self) {
        perf_mmap::free_ring_frames(core::mem::take(&mut self.frames));
    }
}

impl core::fmt::Debug for PerfEventFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PerfEventFile")
            .field("id", &self.id)
            .field("target_task", &self.target_task())
            .field("target_pid", &self.target_pid)
            .field("target_cpu", &self.target_cpu)
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl PerfEventFile {
    fn is_group_leader(&self) -> bool {
        self._group_leader.is_none() || self.group_detached.load(Ordering::Acquire)
    }

    fn is_pinned(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_PINNED != 0
    }

    fn is_exclusive(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_EXCLUSIVE != 0
    }

    fn counts_kernel(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL == 0
    }

    fn counts_user(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_EXCLUDE_USER == 0
    }

    /// A system-wide `cpu-clock` that splits user from kernel time: the one
    /// reader of [`cpu_user_time_ns`] (see `raw_count`).
    fn reads_cpu_user_time(&self) -> bool {
        self.attr.type_ == PERF_TYPE_SOFTWARE
            && self.attr.config == PERF_COUNT_SW_CPU_CLOCK
            && self.target_task() == u64::MAX
            && (!self.counts_kernel() || !self.counts_user())
    }

    /// A hardware event whose counters live in `sched.slots` and come and go
    /// with scheduling: every task hardware event and, on x86, every counting
    /// core-PMU event of a CPU context. A sampling CPU event (and any aarch64
    /// CPU event) owns `pmu_counter` from open to close instead.
    fn is_slot_event(&self) -> bool {
        !matches!(self.attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT)
            && (self.target_task() != u64::MAX || self.pmu_counter.is_none())
    }

    /// The CPUs this event's PMU counts on (`hybrid_pmu->supported_cpus`).
    fn pmu_cpus(&self) -> CpuMask {
        #[cfg(target_arch = "x86_64")]
        if let Some(core) = self.core_event {
            return core.cpus;
        }
        CpuMask::FULL
    }

    fn leader_event(&self) -> Option<&PerfEventFile> {
        if self.group_detached.load(Ordering::Acquire) {
            return None;
        }
        self._group_leader.as_ref().and_then(as_perf_event)
    }

    /// The task context of `task` is switched in on `cpu`
    /// (`perf_event_context_sched_in`). An event without a counter to win is
    /// ACTIVE at once wherever its `cpu` filter accepts this CPU.
    fn task_ctx_in(&self, cpu: usize, task: u64, now: u64) {
        let mut state = self.sched.lock();
        let enabled = self.enabled.load(Ordering::Acquire);
        state.task_ctx_in(cpu, task, now, enabled);
        if enabled
            && !self.is_slot_event()
            && sched::event_filter_match(self.target_cpu, &CpuMask::FULL, cpu)
        {
            state.times.start_running(cpu, now);
        }
        drop(state);
        // "every userpage must be updated when context time starts".
        self.userpage_at_time_start();
    }

    /// The task context of `task` leaves `cpu`
    /// (`perf_event_context_sched_out`): its times stop and its counter is
    /// folded and released. Runs on `cpu`.
    fn task_ctx_out(&self, cpu: usize, task: u64, now: u64) {
        let mut state = self.sched.lock();
        let slot = state.task_ctx_out(cpu, task, now);
        if self.cpu_time && self.enabled.load(Ordering::Acquire) {
            state.times.start_enabled(cpu, now);
        }
        if let Some(slot) = slot {
            let counted = self.retire_slot(cpu, slot);
            state.tasks.credit(task, counted);
            self.userpage_after_switch(&state, now);
        }
    }

    /// Linux `event_sched_out` on the current CPU `cpu`: fold and release the
    /// counter, back to INACTIVE.
    fn event_sched_out(&self, cpu: usize) {
        let now = narf_time::local_clock();
        let mut state = self.sched.lock();
        if cpu != narf_lib::percpu::current_cpu() {
            return;
        }
        if let Some(slot) = state.uninstall(cpu, now) {
            let counted = self.retire_slot(cpu, slot);
            let task = state.ctx_task[cpu];
            state.tasks.credit(task, counted);
            self.userpage_after_switch(&state, now);
        }
    }

    /// Schedule the event out of the current CPU `cpu` after folding a
    /// topdown group's metrics while its slots counter is still live.
    fn sched_out_on(&self, cpu: usize) {
        #[cfg(target_arch = "x86_64")]
        if let Some(leader) = self.topdown_leader() {
            leader.topdown_fold(cpu, false);
        }
        self.event_sched_out(cpu);
    }

    /// Schedule the event in on the current CPU right away, the way
    /// `__perf_event_enable` reschedules the context the enabling task runs
    /// in. A member that cannot join its scheduled leader takes the whole
    /// group out and leaves it to the mux timer (`group_error`).
    fn sched_in_now(&self, cpu: usize, now: u64) {
        let leader_slot = self
            .leader_event()
            .and_then(|leader| leader.sched.lock().slots[cpu]);
        // A sibling goes on the PMU only with its group (group_sched_in);
        // until the leader is ACTIVE here it waits, INACTIVE.
        if !self.is_group_leader() && leader_slot.is_none() {
            return;
        }
        if self.event_sched_in(cpu, leader_slot, now) {
            // A leader going ACTIVE takes its already-enabled members with
            // it (`group_sched_in`); scheduling the leader alone leaves a
            // member enabled before it waiting for a pass that only visits
            // inactive leaders.
            if self.is_group_leader() {
                let slot = self.sched.lock().slots[cpu];
                let members = self.group_members.lock();
                let mut failed = false;
                for weak in members.iter() {
                    let Some(file) = weak.upgrade() else {
                        continue;
                    };
                    if let Some(event) = as_perf_event(&file) {
                        failed = !event.event_sched_in(cpu, slot, now);
                    }
                    if failed {
                        break;
                    }
                }
                drop(members);
                if !failed {
                    return;
                }
                group_sched_out(self, cpu, false);
                perf_mux_hrtimer_restart(cpu);
                return;
            }
            return;
        }
        if let Some(leader) = self.leader_event() {
            group_sched_out(leader, cpu, false);
        }
        perf_mux_hrtimer_restart(cpu);
    }

    /// Linux `__perf_event_enable`: OFF -> INACTIVE in every context the
    /// event lives in (`ctx_resched` there). A CPU context, or a task context
    /// switched in on another CPU, is rescheduled by that CPU's mux timer,
    /// which opens the enabled and running intervals together.
    fn enable_contexts(&self, now: u64) {
        let cpu = narf_lib::percpu::current_cpu();
        if self.target_task() == u64::MAX {
            let target = self.target_cpu as usize;
            if !self.is_slot_event() {
                self.sched.lock().times.start_running(target, now);
                return;
            }
            if target == cpu {
                self.sched.lock().times.start_enabled(cpu, now);
                self.sched_in_now(cpu, now);
            }
            // The CPU context's own pass (ctx_resched there) also places
            // what could not go on right now, and covers an enabling task
            // that migrated off `target` meanwhile.
            perf_mux_kick(target);
            return;
        }
        let task = current_task_id();
        // The enabling task runs here, so its context is switched in now
        // even when the event appeared after it last switched in.
        let here = self.in_task_ctx(task, cpu, true);
        let mut remote = CpuMask::EMPTY;
        {
            let mut state = self.sched.lock();
            if self.cpu_time {
                state.times.start_enabled(self.target_cpu as usize, now);
            }
            if here && !state.ctx_in(cpu) {
                state.set_ctx_task(cpu, task);
                CPU_CTX_TASK[cpu].store(task, Ordering::Release);
            }
            let cpus = state.ctx_cpus();
            for ctx_cpu in cpus.iter() {
                if !self.is_slot_event() {
                    state.times.start_enabled(ctx_cpu, now);
                    if sched::event_filter_match(self.target_cpu, &CpuMask::FULL, ctx_cpu) {
                        state.times.start_running(ctx_cpu, now);
                    }
                } else if ctx_cpu == cpu {
                    state.times.start_enabled(cpu, now);
                } else {
                    remote.set(ctx_cpu);
                }
            }
        }
        for remote_cpu in remote.iter() {
            perf_mux_kick(remote_cpu);
        }
        if self.is_slot_event() && self.sched.lock().ctx_in(cpu) {
            self.sched_in_now(cpu, now);
        }
        // perf_cgroup_event_enable: "cpuctx->cgrp =
        // perf_cgroup_from_task(current, ctx)", on the event's CPU.
        if self.is_cgroup_event() && self.target_cpu as usize != cpu {
            perf_cgroup_kick(self.target_cpu as usize);
        }
    }

    /// Linux `perf_event_read`: bring the count of every counter the event
    /// owns up to date on the CPU that owns it
    /// (`smp_call_function_single(event->oncpu, __perf_event_read)`). Takes
    /// no lock across the cross-CPU call; call with none held.
    fn sync_counts(&self) {
        #[cfg(target_arch = "x86_64")]
        self.on_counter_cpus(EventOp::Fold);
    }

    /// `__perf_event_disable` on every CPU still owning one of the event's
    /// counters after `disable`. Call with no lock held.
    fn sched_out_everywhere(&self) {
        #[cfg(target_arch = "x86_64")]
        self.on_counter_cpus(EventOp::SchedOut);
    }

    #[cfg(target_arch = "x86_64")]
    fn on_counter_cpus(&self, op: EventOp) {
        if !self.is_slot_event() {
            return;
        }
        let cpus = self.sched.lock().active_cpus();
        for cpu in cpus.iter() {
            let command = RemotePmuCommand::Event(self as *const Self as usize, op);
            if remote_pmu_call(cpu, command).is_err() {
                // No cross-CPU call on this APIC: the owner's mux timer
                // schedules a disabled event out; a read sees the last fold.
                perf_mux_kick(cpu);
            }
        }
    }

    fn target_task(&self) -> u64 {
        self.target_task.load(Ordering::Acquire)
    }

    fn tracks_task(&self, task: u64) -> bool {
        if self.is_cgroup_event() {
            return cgroup_has_task(self.cgroup_id, task);
        }
        self.target_task() == task || self.inherited_tasks.lock().live.contains(&task)
    }

    /// Whether `task`'s context holds this event: the event of the task it was
    /// opened for, until that is in `PERF_EVENT_STATE_EXIT`, or one that `task`
    /// inherited. [`Self::tracks_task`] also names the exited task, for the
    /// samples it took before.
    fn is_on_task(&self, task: u64) -> bool {
        if self.is_cgroup_event() || !self.exited.load(Ordering::Acquire) {
            return self.tracks_task(task);
        }
        self.inherited_tasks.lock().live.contains(&task)
    }

    /// A `PERF_FLAG_PID_CGROUP` event of a cgroup below the root (see
    /// [`CGROUP_TARGET`]).
    fn is_cgroup_event(&self) -> bool {
        self.cgroup_id != 0 && self.target_task() == CGROUP_TARGET
    }

    /// Whether the context of `task` holds this event on `cpu`. A task event
    /// is in the context of every task it tracks. A cgroup event is in the
    /// context of a task of its cgroup only on its own CPU, and only while
    /// that context is switched in there: a task that leaves the cgroup
    /// while it runs still switches the event out
    /// (`perf_cgroup_attach` -> `perf_cgroup_switch`).
    fn in_task_ctx(&self, task: u64, cpu: usize, running: bool) -> bool {
        if !self.is_cgroup_event() {
            return self.target_task() != u64::MAX && self.is_on_task(task);
        }
        if self.target_cpu < 0 || self.target_cpu as usize != cpu {
            return false;
        }
        if running {
            self.tracks_task(task)
        } else {
            self.sched.lock().ctx_task[cpu] == task
        }
    }

    /// Whether a task event follows `task` through fork, exec and exit (a
    /// task context of its own). A cgroup event never does: it belongs to
    /// a CPU, and its tasks only borrow it.
    fn owns_task_ctx(&self, task: u64) -> bool {
        !self.is_cgroup_event() && self.is_on_task(task)
    }

    /// The software clock's interval key for `task`: a cgroup event keeps
    /// one interval, like a CPU event.
    fn clock_key(&self, task: u64) -> u64 {
        if self.is_cgroup_event() {
            u64::MAX
        } else {
            task
        }
    }

    /// Whether a side-band record about the current task `task`, made on
    /// `cpu`, goes to this event (`perf_iterate_sb`): the CPU-wide events of
    /// `cpu` (`pmu_sb_events`) and the events of `task`'s context, each only
    /// if its state is at least INACTIVE and its CPU is -1 or `cpu`
    /// (`perf_iterate_ctx`: "if (event->state < PERF_EVENT_STATE_INACTIVE)
    /// continue; if (!event_filter_match(event)) continue;").
    fn takes_sideband(&self, task: u64, cpu: usize) -> bool {
        self.state_at_least_inactive()
            && (self.target_cpu < 0 || self.target_cpu as usize == cpu)
            && (self.target_task() == u64::MAX || self.is_on_task(task))
    }

    /// `event->state >= PERF_EVENT_STATE_INACTIVE`: enabled (not OFF), and
    /// not a pinned group that could not go on (ERROR). An event whose task
    /// exited (EXIT) makes no more records of that task; one its children
    /// inherited stands for their INACTIVE or ACTIVE copies.
    fn state_at_least_inactive(&self) -> bool {
        self.enabled.load(Ordering::Acquire) && !self.scheduling_error.load(Ordering::Acquire)
    }

    /// `perf_event_task_match`: which events a `PERF_RECORD_FORK` or
    /// `PERF_RECORD_EXIT` goes to.
    fn takes_task_records(&self) -> bool {
        self.attr.flags
            & (PERF_ATTR_FLAG_COMM
                | PERF_ATTR_FLAG_MMAP
                | PERF_ATTR_FLAG_MMAP2
                | PERF_ATTR_FLAG_MMAP_DATA
                | PERF_ATTR_FLAG_TASK)
            != 0
    }

    fn accepts_sample_from(&self, source_cpu: usize, task: u64) -> bool {
        // exclude_idle: a sample captured with no current task is the
        // idle executor (Linux's swapper context); it is not counted
        // or recorded. Task-bound events never see task 0 here (they
        // match by task), so this only bites CPU-wide events.
        if task == 0 && self.attr.flags & PERF_ATTR_FLAG_EXCLUDE_IDLE != 0 {
            return false;
        }
        if self.is_cgroup_event() {
            return self.target_cpu >= 0
                && self.target_cpu as usize == source_cpu
                && self.tracks_task(task);
        }
        if self.target_task() == u64::MAX {
            return self.target_cpu >= 0 && self.target_cpu as usize == source_cpu;
        }
        self.tracks_task(task)
    }

    /// Whether this is an event of `source_cpu` and of the cgroup
    /// `cgroup_id`, in which a sample was taken there.
    fn is_of_cgroup(&self, source_cpu: usize, cgroup_id: u64) -> bool {
        self.is_cgroup_event()
            && self.cgroup_id == cgroup_id
            && self.target_cpu >= 0
            && self.target_cpu as usize == source_cpu
    }

    /// A cgroup event's cpu-clock or task-clock: the time its cgroup's tasks
    /// ran on its CPU while it was enabled (`perf_swevent` cpu-clock and
    /// task-clock under `perf_cgroup_match`). Its raw count is the running
    /// time its task contexts gave it.
    fn is_cgroup_clock(&self) -> bool {
        self.is_cgroup_event()
            && self.attr.type_ == PERF_TYPE_SOFTWARE
            && matches!(
                self.attr.config,
                PERF_COUNT_SW_CPU_CLOCK | PERF_COUNT_SW_TASK_CLOCK
            )
    }

    /// What the event counted from `count_base` to the raw count `raw`.
    ///
    /// The running time of a cgroup clock can end below the base a reset took:
    /// a switch-out reads the clock before it gets the event's scheduling
    /// lock, and a reset in between reads it later. Nothing was counted since
    /// the reset then, and the difference must not wrap.
    fn since_base(&self, raw: u64) -> u64 {
        let base = self.count_base.load(Ordering::Acquire);
        if self.is_cgroup_clock() {
            raw.saturating_sub(base)
        } else {
            raw.wrapping_sub(base)
        }
    }

    fn raw_count(&self) -> u64 {
        if self.attr.type_ == PERF_TYPE_SOFTWARE {
            if self.is_cgroup_clock() {
                return self.sched.lock().times.read(narf_time::local_clock()).1;
            }
            return match self.attr.config {
                PERF_COUNT_SW_CPU_CLOCK => {
                    if self.target_task() != u64::MAX {
                        self.task_software_count()
                    } else {
                        let cpu = self.target_cpu as usize;
                        let user = cpu_user_time_ns(cpu);
                        let total = narf_time::local_clock()
                            .saturating_sub(narf_scheduler::cpu_idle_ns(cpu));
                        if !self.counts_kernel() {
                            user
                        } else if !self.counts_user() {
                            total.saturating_sub(user)
                        } else {
                            total
                        }
                    }
                }
                PERF_COUNT_SW_TASK_CLOCK => self.task_software_count(),
                // Real per-CPU counters (`narf_lib::perf`). A CPU-wide event
                // reads its CPU's counter through the same base/accumulated
                // machinery as the clocks; a task-bound event reads 0 here
                // because its occurrences are counted straight into
                // `count_accumulated` by the phenomenon's hook (see
                // `note_task_sw_event`).
                PERF_COUNT_SW_PAGE_FAULTS
                | PERF_COUNT_SW_CONTEXT_SWITCHES
                | PERF_COUNT_SW_CPU_MIGRATIONS
                | PERF_COUNT_SW_PAGE_FAULTS_MIN
                | PERF_COUNT_SW_PAGE_FAULTS_MAJ
                | PERF_COUNT_SW_ALIGNMENT_FAULTS
                | PERF_COUNT_SW_CGROUP_SWITCHES => {
                    if self.target_task() != u64::MAX {
                        0
                    } else {
                        narf_lib::perf::snapshot_cpu_config(
                            self.target_cpu as usize,
                            self.attr.config,
                        )
                    }
                }
                _ => 0,
            };
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(counter) = self.pmu_counter {
            let period = self.sample_period.load(Ordering::Acquire);
            // A live counter on a CPU in a PMI storm may not answer in
            // time (#3131): the remote call returns Err instead of
            // wedging, and a failed read must not panic the caller
            // (`disable`/`enable`/`reset`/`read` all flow through here).
            // Report the last value there is, and kick the owner's mux timer
            // so the work is retried when the storm passes. A sampling
            // counter keeps its count in memory, up to date as of its last
            // overflow or stop; for any other it is `count_base`, so every
            // caller's `raw - base` delta is exactly zero.
            let live = if period != 0 {
                sampling_count_on(counter).ok()
            } else {
                // Counting CPU events never own `pmu_counter` (open
                // allocates it only for sampled CPU events), so this
                // arm is latent today; keep it with the same fallback
                // for the day one does.
                read_pmu_on(counter).ok()
            };
            return match live {
                Some(value) => value,
                None => {
                    let cpu = counter.cpu as usize;
                    perf_mux_kick(cpu);
                    if period != 0 {
                        narf_arch::x86_64::pmu::slot_count(cpu, x86_sample_slot(&counter))
                    } else {
                        self.count_base.load(Ordering::Acquire)
                    }
                }
            };
        }
        #[cfg(target_arch = "aarch64")]
        if let Some(counter) = self.pmu_counter {
            // SAFETY: this file owns the live current-CPU counter until Drop.
            return unsafe { counter.read() }.unwrap_or(0);
        }

        // A slot event's count is `count_accumulated` plus the unfolded
        // delta of its live counters (`live_local_delta`), never a raw
        // value. PERF_COUNT_SW_DUMMY is the only software event whose
        // specified count is exactly zero.
        0
    }

    /// The not yet folded part of the count of the counter this event owns on
    /// the current CPU (Linux `x86_perf_event_update` without the store); with
    /// `task`, only of a counter that counts that task.
    fn live_local_delta(&self, task: Option<u64>) -> u64 {
        if !self.is_slot_event() {
            return 0;
        }
        let state = self.sched.lock();
        let counts_it = |cpu: usize| task.is_none_or(|task| state.ctx_task[cpu] == task);
        #[cfg(target_arch = "x86_64")]
        if self.sample_period.load(Ordering::Acquire) != 0 {
            // A sampling counter keeps its count in memory: on another CPU as
            // of its last overflow there.
            return state
                .slots
                .iter()
                .enumerate()
                .filter_map(|(cpu, slot)| slot.as_ref().map(|slot| (cpu, slot)))
                .filter(|&(cpu, _)| counts_it(cpu))
                .map(|(cpu, slot)| {
                    narf_arch::x86_64::pmu::slot_count(cpu, x86_sample_slot(&slot.counter))
                        .wrapping_sub(slot.prev)
                })
                .fold(0, u64::wrapping_add);
        }
        let cpu = narf_lib::percpu::current_cpu();
        let Some(slot) = state.slots[cpu].filter(|_| counts_it(cpu)) else {
            return 0;
        };
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(leader) = self.topdown_leader() {
                let (last_slots, last_metrics) = *leader.topdown_saved.lock();
                // SAFETY: as above, a live slots or metric counter of this CPU.
                let Ok((slots, metrics)) =
                    (unsafe { narf_arch::x86_64::pmu::read_topdown(&slot.counter) })
                else {
                    return 0;
                };
                return narf_arch::x86_64::pmu::topdown_delta(
                    &slot.counter,
                    slots,
                    metrics,
                    last_slots,
                    last_metrics,
                );
            }
            // SAFETY: as above.
            let now = unsafe { narf_arch::x86_64::pmu::read(&slot.counter) };
            narf_arch::x86_64::pmu::counter_delta(&slot.counter, slot.prev, now)
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: switch-in allocated this counter on this CPU and the
            // lock keeps it installed with interrupts masked.
            aarch_counter_delta(slot.prev, unsafe { slot.counter.read() }.unwrap_or(0))
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn is_metric_event(&self) -> bool {
        matches!(
            self.core_event.map(|core| core.class),
            Some(narf_arch::x86_64::pmu_hybrid::CounterClass::Metric(_))
        )
    }

    /// The slots leader whose TOPDOWN.SLOTS / PERF_METRICS pair this event's
    /// value comes from (`PERF_X86_EVENT_TOPDOWN`): itself for a slots
    /// leader with metric siblings, its leader for a metric event.
    #[cfg(target_arch = "x86_64")]
    fn topdown_leader(&self) -> Option<&PerfEventFile> {
        if self.topdown_group.load(Ordering::Acquire) {
            return Some(self);
        }
        if self.is_metric_event() {
            return self.leader_event();
        }
        None
    }

    /// Linux `event_sched_in` on the current CPU `cpu`: give the event a
    /// counter (`x86_pmu_add`). Returns false only when no counter is free;
    /// a disabled event, a CPU context of another CPU, or a CPU outside the
    /// event's PMU (`event_filter_match`, hybrid `intel_pmu_filter`) leaves
    /// it INACTIVE and is not a failure. A metric event (a PERF_METRICS
    /// field) goes on only with its slots leader (`leader_slot`).
    #[cfg(target_arch = "x86_64")]
    fn event_sched_in(&self, cpu: usize, leader_slot: Option<Slot<ArchCounter>>, now: u64) -> bool {
        use narf_arch::x86_64::pmu_hybrid::CounterClass;
        let Some(core) = self.core_event else {
            return true;
        };
        if !self.is_slot_event()
            || !self.enabled.load(Ordering::Acquire)
            || !sched::event_filter_match(self.target_cpu, &core.cpus, cpu)
        {
            return true;
        }
        let mut state = self.sched.lock();
        if state.slots[cpu].is_some()
            || !state.covers(cpu)
            || cpu != narf_lib::percpu::current_cpu()
        {
            return true;
        }
        let metric = match core.class {
            CounterClass::Metric(field) => {
                if leader_slot.is_none() {
                    return false;
                }
                Some(field)
            }
            _ => None,
        };
        let user_rdpmc = counter_user_rdpmc(self.target_task() != u64::MAX);
        // SAFETY: the scheduler and the mux timer run this on the current
        // CPU at CPL0; the returned counter belongs to this CPU.
        let Ok(counter) = (unsafe {
            alloc_core_counter(&core, self.counts_kernel(), self.counts_user(), user_rdpmc)
        }) else {
            return false;
        };
        let sample_slot = x86_sample_slot(&counter);
        let sample_period = self.sample_period.load(Ordering::Acquire);
        if sample_period != 0 {
            if ensure_pmi_route().is_err() {
                // SAFETY: same current-CPU allocation.
                unsafe { narf_arch::x86_64::pmu::release(counter) };
                return false;
            }
            publish_active_sample(cpu, sample_slot, self);
            // SAFETY: freshly allocated counter of the current CPU, whose
            // LVT-PC is routed.
            if unsafe {
                narf_arch::x86_64::pmu::arm_sampling_with_reload(&counter, self.period_state())
            }
            .is_err()
            {
                clear_active_sample(cpu, sample_slot, self);
                // SAFETY: same current-CPU allocation.
                unsafe { narf_arch::x86_64::pmu::release(counter) };
                return false;
            }
        } else {
            rate::attach(cpu, sample_slot, self);
        }
        let prev =
            if sample_period != 0 || metric.is_some() || self.topdown_group.load(Ordering::Acquire)
            {
                0
            } else {
                // SAFETY: freshly allocated current-CPU counter.
                unsafe { narf_arch::x86_64::pmu::read(&counter) }
            };
        let slot = Slot {
            counter,
            prev,
            metric,
        };
        state.install(cpu, slot, now);
        self.userpage_after_switch(&state, now);
        true
    }

    /// Fold the final value of a counter that just left `cpu` (the current
    /// CPU) and release it (`x86_pmu_del` -> `x86_pmu_stop` ->
    /// `x86_perf_event_update`). A topdown event's value was folded with its
    /// group by `topdown_fold` before the group left. Returns what was folded.
    #[cfg(target_arch = "x86_64")]
    fn retire_slot(&self, cpu: usize, slot: Slot<ArchCounter>) -> u64 {
        let counter = slot.counter;
        let sample_slot = x86_sample_slot(&counter);
        let value = if self.sample_period.load(Ordering::Acquire) != 0 {
            // SAFETY: current-CPU live sampled allocation.
            let state = unsafe {
                narf_arch::x86_64::pmu::pause_sampling(&counter)
                    .and_then(|()| narf_arch::x86_64::pmu::sampling_state(&counter))
            };
            if let Ok(state) = state {
                self.keep_period(state);
            }
            clear_active_sample(cpu, sample_slot, self);
            // SAFETY: as above.
            unsafe { narf_arch::x86_64::pmu::sampling_count(&counter) }
                .map_or(0, |count| count.wrapping_sub(slot.prev))
        } else if slot.metric.is_some() || self.topdown_group.load(Ordering::Acquire) {
            0
        } else {
            // SAFETY: current-CPU live allocation.
            let now = unsafe { narf_arch::x86_64::pmu::read(&counter) };
            narf_arch::x86_64::pmu::counter_delta(&counter, slot.prev, now)
        };
        rate::detach(cpu, sample_slot, self);
        self.count_accumulated.fetch_add(value, Ordering::AcqRel);
        // SAFETY: current-CPU live allocation, released exactly once.
        unsafe { narf_arch::x86_64::pmu::release(counter) };
        value
    }

    /// `__perf_event_read` on the current CPU `cpu`: fold the live delta of
    /// the counter the event owns here into its count.
    #[cfg(target_arch = "x86_64")]
    fn fold_on(&self, cpu: usize) {
        if let Some(leader) = self.topdown_leader() {
            // intel_update_topdown_event on a read: fold, then reset.
            leader.topdown_fold(cpu, true);
            return;
        }
        let mut state = self.sched.lock();
        if cpu != narf_lib::percpu::current_cpu() {
            return;
        }
        let Some(slot) = state.slot_mut(cpu) else {
            return;
        };
        let (now, delta) = if self.sample_period.load(Ordering::Acquire) != 0 {
            let now = narf_arch::x86_64::pmu::slot_count(cpu, x86_sample_slot(&slot.counter));
            (now, now.wrapping_sub(slot.prev))
        } else {
            // SAFETY: the slot is a live counter of this CPU, kept installed by
            // the lock (interrupts masked).
            let now = unsafe { narf_arch::x86_64::pmu::read(&slot.counter) };
            let delta = narf_arch::x86_64::pmu::counter_delta(&slot.counter, slot.prev, now);
            (now, delta)
        };
        slot.prev = now;
        self.count_accumulated.fetch_add(delta, Ordering::AcqRel);
        let task = state.ctx_task[cpu];
        state.tasks.credit(task, delta);
    }

    /// Linux `icl_update_topdown_event` for a slots leader with metric
    /// siblings, on the current CPU `cpu`: read TOPDOWN.SLOTS and
    /// PERF_METRICS once and add to the leader and to each metric sibling
    /// its value relative to the saved pair (`__icl_update_topdown_event`).
    /// A read (`reset`) then zeroes both registers and the saved pair; a
    /// schedule-out saves the pair instead (`update_saved_topdown_regs`),
    /// which [`Self::topdown_restore`] reloads at the next schedule-in.
    #[cfg(target_arch = "x86_64")]
    fn topdown_fold(&self, cpu: usize, reset: bool) {
        use narf_arch::x86_64::pmu::topdown_delta;
        if !self.topdown_group.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.sched.lock();
        if cpu != narf_lib::percpu::current_cpu() {
            return;
        }
        let Some(slot) = state.slots[cpu] else {
            return;
        };
        let task = state.ctx_task[cpu];
        // SAFETY: the leader's live slots counter of this CPU.
        let Ok((slots, metrics)) = (unsafe { narf_arch::x86_64::pmu::read_topdown(&slot.counter) })
        else {
            return;
        };
        // A leaf lock: never held while another event's lock is taken, since
        // a metric sibling's live read takes it under its own `sched`.
        let (last_slots, last_metrics) = *self.topdown_saved.lock();
        let delta = topdown_delta(&slot.counter, slots, metrics, last_slots, last_metrics);
        self.count_accumulated.fetch_add(delta, Ordering::AcqRel);
        state.tasks.credit(task, delta);
        let members = self.group_members.lock();
        for weak in members.iter() {
            let Some(file) = weak.upgrade() else {
                continue;
            };
            if let Some(member) = as_perf_event(&file) {
                let mut member_state = member.sched.lock();
                if let Some(member_slot) = member_state.slots[cpu] {
                    if member_slot.metric.is_some() {
                        let delta = topdown_delta(
                            &member_slot.counter,
                            slots,
                            metrics,
                            last_slots,
                            last_metrics,
                        );
                        member.count_accumulated.fetch_add(delta, Ordering::AcqRel);
                        member_state.tasks.credit(task, delta);
                    }
                }
            }
            irq_put(cpu, file);
        }
        drop(members);
        if reset {
            // SAFETY: the leader's live slots counter of this CPU.
            let _ = unsafe { narf_arch::x86_64::pmu::reset_topdown(&slot.counter) };
            *self.topdown_saved.lock() = (0, 0);
        } else {
            *self.topdown_saved.lock() = (slots, metrics);
        }
    }

    /// `icl_set_topdown_event_period` at schedule-in: reload the pair a
    /// schedule-out saved, once the whole group is on the PMU again.
    #[cfg(target_arch = "x86_64")]
    fn topdown_restore(&self, cpu: usize) {
        if !self.topdown_group.load(Ordering::Acquire) {
            return;
        }
        let state = self.sched.lock();
        if cpu != narf_lib::percpu::current_cpu() {
            return;
        }
        let Some(slot) = state.slots[cpu] else {
            return;
        };
        let (slots, metrics) = *self.topdown_saved.lock();
        if (slots, metrics) != (0, 0) {
            // SAFETY: the leader's live slots counter of this CPU.
            let _ =
                unsafe { narf_arch::x86_64::pmu::restore_topdown(&slot.counter, slots, metrics) };
        }
    }

    /// The TOPDOWN reset a group enable or PERF_EVENT_IOC_RESET applies
    /// (`icl_set_topdown_event_period` clears SLOTS and PERF_METRICS when the
    /// event starts): the registers and the saved pair restart from zero.
    #[cfg(target_arch = "x86_64")]
    fn topdown_reset(&self, cpu: usize) {
        if !self.topdown_group.load(Ordering::Acquire) {
            return;
        }
        let state = self.sched.lock();
        if cpu == narf_lib::percpu::current_cpu() {
            if let Some(slot) = state.slots[cpu] {
                // SAFETY: the leader's live slots counter of this CPU.
                let _ = unsafe { narf_arch::x86_64::pmu::reset_topdown(&slot.counter) };
            }
        }
        *self.topdown_saved.lock() = (0, 0);
    }

    /// Linux `event_sched_in` on the current CPU `cpu` (see the x86 form).
    #[cfg(target_arch = "aarch64")]
    fn event_sched_in(
        &self,
        cpu: usize,
        _leader_slot: Option<Slot<ArchCounter>>,
        now: u64,
    ) -> bool {
        let Some(event) = self.pmu_event else {
            return true;
        };
        if !self.is_slot_event()
            || !self.enabled.load(Ordering::Acquire)
            || !sched::event_filter_match(self.target_cpu, &CpuMask::FULL, cpu)
        {
            return true;
        }
        let mut state = self.sched.lock();
        if state.slots[cpu].is_some()
            || !state.covers(cpu)
            || cpu != narf_lib::percpu::current_cpu()
        {
            return true;
        }
        // SAFETY: the scheduler and the mux timer run this on the current CPU
        // at EL1.
        let Ok(counter) = (unsafe { event.allocate(self.counts_kernel(), self.counts_user()) })
        else {
            return false;
        };
        let period = self.sample_period.load(Ordering::Acquire);
        if period != 0 {
            let route_failed = ensure_pmi_route().is_err();
            // Nothing is left after a change of the period, which starts a
            // whole one.
            let period_left = match self.sample_period_left.load(Ordering::Acquire) {
                0 => period,
                left => left.min(period),
            };
            publish_active_sample(cpu, counter.sample_slot(), self);
            // SAFETY: freshly allocated current-CPU counter and routed PPI.
            let arm_failed = unsafe { counter.arm_with_reload(period_left, period) }.is_err();
            if route_failed || arm_failed {
                clear_active_sample(cpu, counter.sample_slot(), self);
                // SAFETY: the fresh allocation is still owned on this CPU.
                let _ = unsafe { counter.release() };
                return false;
            }
        } else {
            rate::attach(cpu, counter.sample_slot(), self);
            // SAFETY: freshly allocated current-CPU counter.
            if unsafe { counter.start() }.is_err() {
                rate::detach(cpu, counter.sample_slot(), self);
                // SAFETY: the fresh allocation is still owned on this CPU.
                let _ = unsafe { counter.release() };
                return false;
            }
        }
        let slot = Slot {
            counter,
            prev: 0,
            metric: None,
        };
        state.install(cpu, slot, now);
        true
    }

    /// Fold the final value of a counter that just left `cpu` (the current
    /// CPU) and release it. Returns what was folded.
    #[cfg(target_arch = "aarch64")]
    fn retire_slot(&self, cpu: usize, slot: Slot<ArchCounter>) -> u64 {
        let counter = slot.counter;
        if self.sample_period.load(Ordering::Acquire) != 0 {
            // SAFETY: switch-out runs on the CPU owning this live counter.
            if let Ok(left) = unsafe { counter.period_left() } {
                self.keep_period_left(left);
            }
            self.keep_frequency_period(cpu, counter.sample_slot());
        }
        // SAFETY: switch-out runs on the CPU owning this active counter.
        let _ = unsafe { counter.pause() };
        // SAFETY: the paused counter remains owned on this CPU.
        let value = aarch_counter_delta(slot.prev, unsafe { counter.read() }.unwrap_or(0));
        clear_active_sample(cpu, counter.sample_slot(), self);
        self.count_accumulated.fetch_add(value, Ordering::AcqRel);
        // SAFETY: the paused counter remains owned on this CPU.
        let _ = unsafe { counter.release() };
        value
    }

    fn enable(&self) {
        let _lifecycle = self.lifecycle.lock();
        // __perf_event_enable: "if (event->state >= PERF_EVENT_STATE_INACTIVE ||
        // event->state <= PERF_EVENT_STATE_ERROR) return;" once the event's task
        // is gone. What children inherited is still switched on and off.
        if self.is_event_hup() {
            return;
        }
        self.scheduling_error.store(false, Ordering::Release);
        if !self.enabled.swap(true, Ordering::AcqRel) {
            self.enabled_at
                .store(narf_time::local_clock(), Ordering::Release);
            let raw = self.raw_count();
            let now = narf_time::local_clock();
            self.count_base.store(raw, Ordering::Release);
            if let Some(clock) = &self.software_clock {
                clock.enable();
                if self.target_task() == u64::MAX {
                    clock.start(self.target_cpu as usize, u64::MAX);
                } else {
                    let cpu = narf_lib::percpu::current_cpu();
                    if self.is_on_task(current_task_id())
                        && (self.target_cpu < 0 || self.target_cpu as usize == cpu)
                    {
                        clock.start(cpu, self.clock_key(current_task_id()));
                    }
                }
            }
            // Arm/start failure must not leave the event
            // claiming ENABLED with a counter that never
            // started (#3578): roll back below and report
            // the Linux ERROR state (scheduling_error, read
            // as EOF) instead of a fabricated zero count.
            let mut arm_ok = true;
            #[cfg(target_arch = "x86_64")]
            {
                if self.sample_period.load(Ordering::Acquire) != 0 {
                    if let Some(counter) = self.pmu_counter {
                        let cpu = counter.cpu as usize;
                        publish_active_sample(cpu, x86_sample_slot(&counter), self);
                        if arm_pmu_on(counter, self.period_state()).is_err() {
                            clear_active_sample(cpu, x86_sample_slot(&counter), self);
                            arm_ok = false;
                        }
                    }
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                let period = self.sample_period.load(Ordering::Acquire);
                if let Some(counter) = self.pmu_counter.as_ref() {
                    if period != 0 {
                        publish_active_sample(
                            self.target_cpu as usize,
                            counter.sample_slot(),
                            self,
                        );
                        // SAFETY: this per-CPU file owns the current-CPU counter.
                        if unsafe { (*counter).arm(period) }.is_err() {
                            clear_active_sample(
                                self.target_cpu as usize,
                                counter.sample_slot(),
                                self,
                            );
                            arm_ok = false;
                        }
                    } else {
                        // SAFETY: this per-CPU file owns the current-CPU counter.
                        arm_ok = unsafe { (*counter).start() }.is_ok();
                    }
                }
            }
            if !arm_ok {
                if let Some(clock) = &self.software_clock {
                    clock.disable();
                }
                self.enabled.store(false, Ordering::Release);
                self.scheduling_error.store(true, Ordering::Release);
                self.publish_mmap_state();
                return;
            }
            self.enable_contexts(now);
            // A topdown group starts from zero (icl_set_topdown_event_period).
            #[cfg(target_arch = "x86_64")]
            self.topdown_reset(narf_lib::percpu::current_cpu());
        }
        self.publish_mmap_state();
    }

    /// Linux `__perf_event_disable`: OFF everywhere. The counter on this
    /// CPU is folded and released now; one on another CPU by
    /// [`Self::sched_out_everywhere`] (ioctl) or that CPU's mux timer.
    fn disable(&self) {
        let _lifecycle = self.lifecycle.lock();
        if self.enabled.swap(false, Ordering::AcqRel) {
            self.disabled_at
                .store(narf_time::local_clock(), Ordering::Release);
            if let Some(clock) = &self.software_clock {
                clock.disable();
            }
            // A failed pause leaves the counter possibly
            // still running while the event claims OFF
            // (#3578): surface the ERROR state rather than
            // a clean stop with a fabricated final count.
            #[cfg(target_arch = "x86_64")]
            if self.sample_period.load(Ordering::Acquire) != 0 {
                if let Some(counter) = self.pmu_counter {
                    match pause_pmu_on(counter) {
                        Ok(state) => self.keep_period(state),
                        // The overflow interrupt stops a counter that no event
                        // has.
                        Err(_) => self.scheduling_error.store(true, Ordering::Release),
                    }
                    clear_active_sample(counter.cpu as usize, x86_sample_slot(&counter), self);
                }
            }
            #[cfg(target_arch = "aarch64")]
            if let Some(counter) = self.pmu_counter.as_ref() {
                // SAFETY: this per-CPU file owns the current-CPU counter.
                if unsafe { (*counter).pause() }.is_err() {
                    self.scheduling_error.store(true, Ordering::Release);
                }
                if self.sample_period.load(Ordering::Acquire) != 0 {
                    let cpu = self.target_cpu as usize;
                    self.keep_frequency_period(cpu, counter.sample_slot());
                    clear_active_sample(cpu, counter.sample_slot(), self);
                }
            }
            let raw = self.raw_count();
            self.count_accumulated
                .fetch_add(self.since_base(raw), Ordering::AcqRel);
            let now = narf_time::local_clock();
            let cpu = narf_lib::percpu::current_cpu();
            let remote = {
                let mut state = self.sched.lock();
                state.stop_all(now);
                state.active_cpus().without(cpu)
            };
            if self.is_slot_event() {
                self.sched_out_on(cpu);
                for remote_cpu in remote.iter() {
                    perf_mux_kick(remote_cpu);
                }
            }
        }
        self.publish_mmap_state();
    }

    /// Where a sampling event is in its period, for its counter to go on from.
    #[cfg(target_arch = "x86_64")]
    fn period_state(&self) -> narf_arch::x86_64::pmu::SamplePeriod {
        narf_arch::x86_64::pmu::SamplePeriod {
            period: self.sample_period.load(Ordering::Acquire),
            left: self.sample_period_left.load(Ordering::Acquire) as i64,
            last: self.running_period.load(Ordering::Acquire),
        }
    }

    /// Keep where the event was in its period when it left its counter. Only
    /// the frequency control changes the period there; one that
    /// `PERF_EVENT_IOC_PERIOD` set meanwhile stays.
    #[cfg(target_arch = "x86_64")]
    fn keep_period(&self, state: narf_arch::x86_64::pmu::SamplePeriod) {
        if self.sample_frequency.load(Ordering::Acquire) != 0 {
            self.sample_period
                .store(state.period.max(1), Ordering::Release);
        }
        self.keep_period_left(state.left as u64);
        self.running_period.store(state.last, Ordering::Release);
    }

    /// Keep what is left of the period of a counter that the event leaves:
    /// nothing while [`Self::set_sample_period`] starts a new one.
    fn keep_period_left(&self, left: u64) {
        let left = if self.period_reset.load(Ordering::Acquire) {
            0
        } else {
            left
        };
        self.sample_period_left.store(left, Ordering::Release);
    }

    /// Keep the period that the frequency control left the counter `slot` of
    /// `cpu` with.
    #[cfg(target_arch = "aarch64")]
    fn keep_frequency_period(&self, cpu: usize, slot: usize) {
        if self.sample_frequency.load(Ordering::Acquire) != 0 {
            let period = narf_arch::aarch64::pmu::sampling::slot_period(cpu, slot);
            self.sample_period.store(period.max(1), Ordering::Release);
        }
    }

    /// The CPU of a counter the event has, and its sampling slot there. The
    /// first one if children that inherited the event run too.
    fn counter_in_use(&self, state: &SchedState<ArchCounter>) -> Option<(usize, usize)> {
        if let Some(counter) = &self.pmu_counter {
            return Some((self.target_cpu as usize, sample_slot_of(counter)));
        }
        state.slots.iter().enumerate().find_map(|(cpu, slot)| {
            slot.as_ref()
                .map(|slot| (cpu, sample_slot_of(&slot.counter)))
        })
    }

    /// `event->event_limit`, wherever it is now.
    fn with_budget<T>(&self, f: impl FnOnce(&AtomicU32) -> T) -> T {
        if let Some(clock) = &self.software_clock {
            return clock.with_limit(f);
        }
        let state = self.sched.lock();
        let on_counter = self
            .counter_in_use(&state)
            .and_then(|(cpu, slot)| rate::budget(cpu, slot, self.id));
        f(on_counter.unwrap_or(&self.refresh_limit))
    }

    /// `event->pmu->check_period`: whether the PMU can sample with this period.
    /// The arm64 PMU takes any.
    fn check_period(&self, period: u64) -> bool {
        #[cfg(target_arch = "x86_64")]
        if let Some(core) = &self.core_event {
            return narf_arch::x86_64::pmu::check_sample_period(&core.hw, period).is_ok();
        }
        let _ = period;
        true
    }

    /// `_perf_event_period`: `PERF_EVENT_IOC_PERIOD` gives an event with a
    /// frequency another one, and any other sampling event another period,
    /// disabled or running on whatever CPU. A running one starts a whole period
    /// at once.
    fn set_sample_period(&self, value: u64) -> Result<(), FsError> {
        let _lifecycle = self.lifecycle.lock();
        if self.software_clock.is_some() {
            return self.set_clock_period(value);
        }
        if self.sample_period.load(Ordering::Acquire) == 0 || value == 0 {
            return Err(FsError::InvalidData);
        }
        let has_frequency = self.sample_frequency.load(Ordering::Acquire) != 0;
        if has_frequency {
            if value > max_sample_rate() {
                return Err(FsError::InvalidData);
            }
        } else if !self.check_period(value) || value & (1 << 63) != 0 {
            return Err(FsError::InvalidData);
        }
        // An event counter of the arm64 PMU holds 32 bits.
        #[cfg(target_arch = "aarch64")]
        let value = match self.pmu_event {
            Some(AarchPmuEvent::Programmable(_)) => value.min(u64::from(u32::MAX)),
            _ => value,
        };
        self.trace_meter.lock().set(value);
        let cpus = {
            let state = self.sched.lock();
            if has_frequency {
                self.sample_frequency.store(value, Ordering::Release);
            } else {
                self.sample_period.store(value, Ordering::Release);
            }
            // From here on a switch-out, which holds this lock too, keeps
            // nothing of the old period, so a switch-in starts a new one.
            self.period_reset.store(true, Ordering::Release);
            self.sample_period_left.store(0, Ordering::Release);
            if self.pmu_counter.is_some() {
                CpuMask::single(self.target_cpu as usize)
            } else {
                state.active_cpus()
            }
        };
        let frequency = if has_frequency { value } else { 0 };
        for cpu in cpus.iter() {
            rate::change_period(cpu, self.id, frequency, value);
        }
        // Every counter the event has by now runs the new period.
        let _state = self.sched.lock();
        self.period_reset.store(false, Ordering::Release);
        Ok(())
    }

    /// `_perf_event_period` of a clock event. Its period is in ns even when it
    /// was opened with a frequency: `perf_swevent_init_hrtimer` left a fixed
    /// period in its place ("event->attr.freq = 0"). The period its samples
    /// report (`hwc->last_period`) stays the one it was opened with.
    fn set_clock_period(&self, value: u64) -> Result<(), FsError> {
        if value == 0 || value & (1 << 63) != 0 {
            return Err(FsError::InvalidData);
        }
        if let Some(clock) = &self.software_clock {
            clock.set_period(value);
        }
        self.sample_period.store(value, Ordering::Release);
        Ok(())
    }

    /// Linux `_perf_event_reset`: read the event up to date, then zero its
    /// count. The enabled/running times are not reset. The ioctl folds the
    /// counters on other CPUs first ([`Self::sync_counts`]).
    fn reset(&self) {
        let _lifecycle = self.lifecycle.lock();
        let cpu = narf_lib::percpu::current_cpu();
        #[cfg(target_arch = "x86_64")]
        {
            self.fold_on(cpu);
            self.topdown_reset(cpu);
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut state = self.sched.lock();
            if cpu == narf_lib::percpu::current_cpu() {
                if let Some(slot) = state.slot_mut(cpu) {
                    // SAFETY: the lock keeps this current-CPU counter live.
                    slot.prev = unsafe { slot.counter.read() }.unwrap_or(slot.prev);
                }
            }
        }
        if self.is_cgroup_clock() {
            // Both halves of the count change under the lock `snapshot` reads
            // them with.
            let state = self.sched.lock();
            self.count_accumulated.store(0, Ordering::Release);
            if self.enabled.load(Ordering::Acquire) {
                let (_, running) = state.times.read(narf_time::local_clock());
                self.count_base.store(running, Ordering::Release);
            }
        } else {
            // `child_count`, what exited children counted, stays.
            let kept = self.sched.lock().reset_tasks(narf_time::local_clock());
            self.count_accumulated.store(kept, Ordering::Release);
            if self.enabled.load(Ordering::Acquire) {
                self.count_base.store(self.raw_count(), Ordering::Release);
            }
        }
        self.publish_mmap_state();
    }

    /// The event's (count, time_enabled, time_running) as of now, from what
    /// is folded plus the unfolded delta of a counter on this CPU
    /// (`perf_event_read_value` without the cross-CPU read; see
    /// [`Self::sync_counts`]). Takes only IRQ-safe locks and never calls
    /// another CPU, so it is safe under the registry lock.
    fn snapshot(&self) -> (u64, u64, u64) {
        if self.is_cgroup_clock() {
            // The count is the running time since `count_base`: take it and
            // the times from one reading of the clock, and the base under the
            // same lock, so that no reset comes in between.
            let state = self.sched.lock();
            let (time_enabled, time_running) = state.times.read(narf_time::local_clock());
            let mut value = self.count_accumulated.load(Ordering::Acquire);
            if self.enabled.load(Ordering::Acquire) {
                value = value.wrapping_add(self.since_base(time_running));
            }
            return (value, time_enabled, time_running);
        }
        let mut value = self.count_accumulated.load(Ordering::Acquire);
        let now = narf_time::local_clock();
        if self.is_slot_event() {
            value = value.wrapping_add(self.live_local_delta(None));
        } else if self.enabled.load(Ordering::Acquire) {
            value = value.wrapping_add(self.since_base(self.raw_count()));
        }
        let (time_enabled, time_running) = self.sched.lock().times.read(now);
        (value, time_enabled, time_running)
    }

    fn publish_mmap_state(&self) {
        if self.mmap.lock().is_none() {
            return;
        }
        let (value, _, _) = self.snapshot();
        let now = narf_time::local_clock();
        let state = self.sched.lock();
        self.update_userpage(&state, value, now);
    }

    /// `perf_event_update_userpage` with the event's scheduling lock held,
    /// so that no switch in or out of its counter comes between the page
    /// and what it says. `value` is the count a page without an `index`
    /// shows.
    fn update_userpage(&self, state: &SchedState<ArchCounter>, value: u64, now: u64) {
        let mapping = self.mmap.lock();
        let Some(mapping) = mapping.as_ref() else {
            return;
        };
        let (time_enabled, time_running) = state.times.read(now);
        // perf_event_index: the counter `RDPMC` reads while the event is
        // ACTIVE, and `offset` is `event->count - hw.prev_count` with it.
        #[cfg(target_arch = "x86_64")]
        let (index, offset) = match self.rdpmc_slot(state) {
            Some((index, prev)) => (
                index,
                self.count_accumulated
                    .load(Ordering::Acquire)
                    .wrapping_sub(prev),
            ),
            None => (0, value),
        };
        #[cfg(not(target_arch = "x86_64"))]
        let (index, offset) = (0u32, value);
        let sequence = self.mmap_seq.fetch_add(2, Ordering::Relaxed);
        mapping.write_u32(PERF_MMAP_LOCK_OFFSET, sequence.wrapping_add(1));
        core::sync::atomic::compiler_fence(Ordering::Release);
        mapping.write_u32(PERF_MMAP_INDEX_OFFSET, index);
        mapping.write_u64(PERF_MMAP_OFFSET_OFFSET, offset);
        mapping.write_u64(PERF_MMAP_TIME_ENABLED_OFFSET, time_enabled);
        mapping.write_u64(PERF_MMAP_TIME_RUNNING_OFFSET, time_running);
        // arch_perf_update_userpage (x86): `cap_user_rdpmc` from
        // PERF_EVENT_FLAG_USER_READ_CNT and `pmc_width = cntval_bits`. On
        // arm64 both stay 0 without `perf_user_access`, which NARF lacks.
        let mut capabilities = PERF_CAP_BIT0_IS_DEPRECATED;
        if self.user_read_cnt() {
            capabilities |= PERF_CAP_USER_RDPMC;
        }
        #[cfg(target_arch = "x86_64")]
        let pmc_width = u16::from(pmc_width());
        #[cfg(not(target_arch = "x86_64"))]
        let pmc_width = 0u16;
        // The clock the event's times are kept in, for user space to carry
        // `time_enabled` / `time_running` forward from `now` by the counter
        // it reads. With no calibrated clock the time capabilities stay 0
        // and the fields keep what they held, as Linux leaves them when its
        // sched_clock is not usable.
        let mut time_shift = 0;
        if let Some(clock) = UserpageClock::now() {
            time_shift = clock.shift;
            capabilities |= PERF_CAP_USER_TIME;
            mapping.write_u32(PERF_MMAP_TIME_MULT_OFFSET, clock.mult);
            mapping.write_u64(PERF_MMAP_TIME_OFFSET_OFFSET, clock.zero.wrapping_sub(now));
            // "cap_user_time_zero doesn't make sense when we're using a
            // different time base for the records."
            if self.attr.flags & PERF_ATTR_FLAG_USE_CLOCKID == 0 {
                capabilities |= PERF_CAP_USER_TIME_ZERO;
                mapping.write_u64(PERF_MMAP_TIME_ZERO_OFFSET, clock.zero);
            }
            // arm64 also publishes the counter's epoch and mask
            // (`cap_user_time_short`), and sets `cap_user_time_zero`
            // whatever the event's clock.
            #[cfg(target_arch = "aarch64")]
            {
                capabilities |= PERF_CAP_USER_TIME_ZERO | PERF_CAP_USER_TIME_SHORT;
                mapping.write_u64(PERF_MMAP_TIME_ZERO_OFFSET, clock.zero);
                mapping.write_u64(PERF_MMAP_TIME_CYCLES_OFFSET, clock.epoch);
                mapping.write_u64(PERF_MMAP_TIME_MASK_OFFSET, u64::MAX);
            }
        }
        mapping.write_u64(PERF_MMAP_CAPABILITIES_OFFSET, capabilities);
        mapping.write_u32(
            PERF_MMAP_PMC_WIDTH_OFFSET,
            u32::from(pmc_width) | (u32::from(time_shift) << 16),
        );
        core::sync::atomic::compiler_fence(Ordering::Release);
        mapping.write_u32(PERF_MMAP_LOCK_OFFSET, sequence.wrapping_add(2));
    }

    /// Linux `event_update_userpage` when context time starts: an event
    /// whose page is mapped gets its times carried to `now`, whether or not
    /// its counter goes on (`group_update_userpage` of a group that could
    /// not, the PMU's `add` of one that did, `perf_swevent_add` and the
    /// clock events' `add` for software events).
    fn userpage_at_time_start(&self) {
        if self.enabled.load(Ordering::Acquire) {
            self.publish_mmap_state();
        }
    }

    /// Linux `PERF_EVENT_FLAG_USER_READ_CNT`, which `x86_pmu_event_init`
    /// sets on a core-PMU event while `x86_pmu.attr_rdpmc` is not 0 unless
    /// it uses large PEBS (NARF has no PEBS). Decided when the event is
    /// made, so a later change of the `rdpmc` attribute leaves it as it is.
    fn user_read_cnt(&self) -> bool {
        self.user_read
    }

    /// `x86_pmu_event_idx` and `hw.prev_count` of the counter the event is
    /// ACTIVE on, for a counting event. A sampling event's page shows no
    /// counter: NARF reloads it in the PMI, where `x86_perf_event_set_period`
    /// would refresh the page.
    ///
    /// A PERF_METRICS field reads as `INTEL_PMC_FIXED_RDPMC_METRICS + 1`
    /// and a topdown slots event as fixed counter 3; Linux sets no
    /// `prev_count` for either (`icl_set_topdown_event_period` loads no
    /// period). NARF's slots counter starts from the pair it saved, so the
    /// slots event's `offset` is its count less that saved slots value.
    #[cfg(target_arch = "x86_64")]
    fn rdpmc_slot(&self, state: &SchedState<ArchCounter>) -> Option<(u32, u64)> {
        if !self.user_read_cnt() || self.sample_period.load(Ordering::Acquire) != 0 {
            return None;
        }
        let slot = state.slots.iter().flatten().next()?;
        let prev = if slot.metric.is_some() {
            0
        } else if self.topdown_group.load(Ordering::Acquire) {
            // A leaf lock, taken after this event's `sched` as the live
            // read does.
            self.topdown_saved.lock().0
        } else {
            slot.prev
        };
        Some((narf_arch::x86_64::pmu::rdpmc_index(&slot.counter) + 1, prev))
    }

    /// `x86_pmu_start` / `x86_pmu_del`: the page after the event's counter
    /// came on or went off a CPU.
    fn userpage_after_switch(&self, state: &SchedState<ArchCounter>, now: u64) {
        self.update_userpage(state, self.count_accumulated.load(Ordering::Acquire), now);
    }

    /// `perf_output_begin` for this event's `record`: into the ring it was
    /// sent to with `PERF_EVENT_IOC_SET_OUTPUT`, or its own. `identity` is the
    /// task and time the record is about, for the `sample_id_all` trailer of
    /// a `PERF_RECORD_LOST` that has to go in first.
    ///
    /// A record that wakes the ring's readers leaves the wakeup pending
    /// (`perf_output_wakeup`); for anything but a sample it runs once the
    /// record is in ([`Self::pending_irq`]), while the overflow that made a
    /// sample runs it after its own SIGIO bookkeeping ([`Self::overflow`]).
    fn push_record(&self, record: &[u8], identity: RecordIdentity) -> bool {
        let target = (self.output_target.lock().as_ref())
            .map(|target| (target.file.upgrade(), target.ring.clone()));
        let result = if let Some((target, ring)) = target {
            match target.as_ref().and_then(as_perf_event) {
                Some(event) => event.push_record_here(self, record, Some(&ring), identity),
                None => RecordPush::Unmapped,
            }
        } else {
            self.push_record_here(self, record, None, identity)
        };
        if record.get(..4) != Some(&PERF_RECORD_SAMPLE.to_ne_bytes()[..]) {
            self.pending_irq();
        }
        result == RecordPush::Committed
    }

    /// The registers in `mask` out of `state`, by Linux's numbers
    /// (`perf_output_sample_regs`). `false` for one that is not in it.
    fn append_registers(
        record: &mut Vec<u8>,
        mask: u64,
        state: &narf_interrupts::InterruptedUserState,
    ) -> bool {
        for index in 0..64 {
            if mask & (1 << index) != 0 {
                let Some(value) = sampled_register(state, index) else {
                    return false;
                };
                record.extend_from_slice(&value.to_ne_bytes());
            }
        }
        true
    }

    /// `perf_prepare_sample` and `perf_output_sample` for a sample of `task`
    /// taken in `context` on `source_cpu` at `now`.
    fn sample_record(
        &self,
        context: &SampledContext<'_>,
        task: u64,
        now: u64,
        source_cpu: usize,
        raw: &[u8],
        cgroup_id: u64,
    ) -> bool {
        let (pid, tid) = perf_task_identity(task);
        let sample_type = self.attr.sample_type;
        let regs_intr = context.regs_intr(&self.attr);
        let callchain = if sample_type & PERF_SAMPLE_CALLCHAIN != 0 {
            let max_contexts = (self.callchain_user.as_ref()).map_or(
                PERF_EVENT_MAX_CONTEXTS_DEFAULT,
                PerfCallchainUser::max_contexts,
            );
            context.callchain(&self.attr, usize::try_from(max_contexts).unwrap_or(0))
        } else {
            [None, None]
        };
        let callchain_len: usize = (callchain.iter().flatten())
            .map(|(_, addresses)| 1 + addresses.len())
            .sum();
        // One allocation for header + payload, sized for the callchain /
        // stack fields up front: the drain task encodes every sample on
        // every CPU, and the previous payload Vec (grown from 80 bytes)
        // plus a second record Vec copying it saturated that consumer
        // under perf top -ag (#3578).
        let callchain_bytes = 8 + 8 * callchain_len;
        let stack_bytes = if sample_type & PERF_SAMPLE_STACK_USER != 0 {
            16 + self.attr.sample_stack_user as usize
        } else {
            0
        };
        let mut record = Vec::with_capacity(88 + callchain_bytes + stack_bytes);
        // Header placeholder, filled once the size is known.
        record.extend_from_slice(&[0u8; 8]);
        let push_u32 = |record: &mut Vec<u8>, value: u32| {
            record.extend_from_slice(&value.to_ne_bytes());
        };
        let push_u64 = |record: &mut Vec<u8>, value: u64| {
            record.extend_from_slice(&value.to_ne_bytes());
        };
        if sample_type & PERF_SAMPLE_IDENTIFIER != 0 {
            push_u64(&mut record, self.id);
        }
        if sample_type & PERF_SAMPLE_IP != 0 {
            push_u64(&mut record, context.reported_ip(&self.attr));
        }
        if sample_type & PERF_SAMPLE_TID != 0 {
            push_u32(&mut record, pid);
            push_u32(&mut record, tid);
        }
        if sample_type & PERF_SAMPLE_TIME != 0 {
            push_u64(&mut record, now);
        }
        if sample_type & PERF_SAMPLE_ADDR != 0 {
            // Counting PMUs do not report a sampled data address.
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_ID != 0 {
            push_u64(&mut record, self.id);
        }
        if sample_type & PERF_SAMPLE_STREAM_ID != 0 {
            push_u64(&mut record, self.id);
        }
        if sample_type & PERF_SAMPLE_CPU != 0 {
            push_u32(&mut record, source_cpu as u32);
            push_u32(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_PERIOD != 0 {
            push_u64(&mut record, self.last_sample_period.load(Ordering::Acquire));
        }
        // Linux's record order is not sample-bit order: ID/STREAM_ID/CPU/
        // PERIOD precede READ and CALLCHAIN. Otherwise perf interprets a
        // sample period as the callchain length and rejects the record.
        if sample_type & PERF_SAMPLE_READ != 0 {
            self.append_sample_read(&mut record, task);
        }
        if sample_type & PERF_SAMPLE_CALLCHAIN != 0 {
            push_u64(&mut record, callchain_len as u64);
            for (mark, addresses) in callchain.into_iter().flatten() {
                push_u64(&mut record, mark);
                for &address in addresses {
                    push_u64(&mut record, address);
                }
            }
        }
        if sample_type & PERF_SAMPLE_RAW != 0 {
            push_u32(&mut record, raw.len() as u32);
            record.extend_from_slice(raw);
            while record.len() & 7 != 0 {
                record.push(0);
            }
        }
        if sample_type & PERF_SAMPLE_REGS_USER != 0 {
            if let Some((abi, state)) = context.regs_user() {
                push_u64(&mut record, abi);
                if !Self::append_registers(&mut record, self.attr.sample_regs_user, state) {
                    return false;
                }
            } else {
                // A task without a user mode: Linux's NONE tag, no registers.
                push_u64(&mut record, PERF_SAMPLE_REGS_ABI_NONE);
            }
        }
        if sample_type & PERF_SAMPLE_STACK_USER != 0 {
            // What follows the dump: words, and the interrupted registers.
            let words = (sample_type
                & (PERF_SAMPLE_BRANCH_STACK
                    | PERF_SAMPLE_WEIGHT
                    | PERF_SAMPLE_DATA_SRC
                    | PERF_SAMPLE_TRANSACTION
                    | PERF_SAMPLE_REGS_INTR
                    | PERF_SAMPLE_PHYS_ADDR
                    | PERF_SAMPLE_CGROUP
                    | PERF_SAMPLE_DATA_PAGE_SIZE
                    | PERF_SAMPLE_CODE_PAGE_SIZE
                    | PERF_SAMPLE_WEIGHT_STRUCT
                    | PERF_SAMPLE_AUX))
                .count_ones()
                + if sample_type & PERF_SAMPLE_REGS_INTR != 0 && regs_intr.is_some() {
                    self.attr.sample_regs_intr.count_ones()
                } else {
                    0
                };
            let (size, stack) =
                context.user_stack_dump(&self.attr, record.len() + 8 * words as usize);
            // perf_output_sample_ustack: the static size, that many bytes,
            // and how many of them are the program's. Without a dump the
            // record has the static size alone (perf_prepare_sample).
            push_u64(&mut record, size as u64);
            if size != 0 {
                let end = record.len() + size;
                record.extend_from_slice(stack);
                record.resize(end, 0);
                push_u64(&mut record, stack.len() as u64);
            }
        }
        if sample_type & PERF_SAMPLE_BRANCH_STACK != 0 {
            // Branch stack: nr entries. Without LBR/BRBE capture
            // the stack is empty (nr=0) rather than fabricated;
            // caps/branches stays 0 in sysfs to match.
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_WEIGHT != 0 {
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_DATA_SRC != 0 {
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_TRANSACTION != 0 {
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_REGS_INTR != 0 {
            if let Some((abi, state)) = regs_intr {
                push_u64(&mut record, abi);
                if !Self::append_registers(&mut record, self.attr.sample_regs_intr, state) {
                    return false;
                }
            } else {
                push_u64(&mut record, PERF_SAMPLE_REGS_ABI_NONE);
            }
        }
        if sample_type & PERF_SAMPLE_PHYS_ADDR != 0 {
            push_u64(&mut record, 0);
        }
        // Linux record order: CGROUP after PHYS_ADDR, before the page
        // sizes (`perf_output_sample`).
        if sample_type & PERF_SAMPLE_CGROUP != 0 {
            push_u64(&mut record, cgroup_id);
        }
        if sample_type & PERF_SAMPLE_DATA_PAGE_SIZE != 0 {
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_CODE_PAGE_SIZE != 0 {
            let page_size = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task))
                .or_else(|| {
                    (task == current_task_id()).then(narf_scheduler::current_address_space)?
                })
                .and_then(|space| {
                    let ip = context.reported_ip(&self.attr);
                    space.mapped_page_size(narf_memory::VirtAddr::new(ip))
                })
                .unwrap_or(0);
            push_u64(&mut record, page_size);
        }
        if sample_type & PERF_SAMPLE_WEIGHT_STRUCT != 0 {
            push_u64(&mut record, 0);
        }
        if sample_type & PERF_SAMPLE_AUX != 0 {
            // AUX fragment size; no AUX trace substrate, so the
            // fragment is empty (size 0) in every sample.
            push_u64(&mut record, 0);
        }
        let Ok(size) = u16::try_from(record.len()) else {
            return false;
        };
        let misc = context.misc();
        record[0..4].copy_from_slice(&PERF_RECORD_SAMPLE.to_ne_bytes());
        record[4..6].copy_from_slice(&misc.to_ne_bytes());
        record[6..8].copy_from_slice(&size.to_ne_bytes());
        self.push_record(&record, RecordIdentity { pid, tid, now })
    }

    fn selected_task_time(&self, task: u64) -> u64 {
        // Linux software CPU/task clocks count scheduled task time regardless
        // of exclude_user/exclude_kernel (perf's :u/:k modifiers produce the
        // same value for these software events): the task's utime + stime,
        // its running span included.
        crate::handlers::thread_cpu_times(task).total_ns()
    }

    fn is_task_software_clock(&self) -> bool {
        self.attr.type_ == PERF_TYPE_SOFTWARE
            && self.target_task() != u64::MAX
            && !self.is_cgroup_event()
            && matches!(
                self.attr.config,
                PERF_COUNT_SW_CPU_CLOCK | PERF_COUNT_SW_TASK_CLOCK
            )
    }

    fn task_software_count(&self) -> u64 {
        // Serialize the live-task snapshot with exit retirement. Otherwise a
        // concurrent exit could be counted once from its live ledger and once
        // from the retired total, or disappear between those two reads.
        let state = self.inherited_tasks.lock();
        let mut total = state.retired_software_ns;
        if !state.target_software_retired {
            total = total.wrapping_add(self.selected_task_time(self.target_task()));
        }
        for task in &state.live {
            total = total.wrapping_add(self.selected_task_time(*task));
        }
        total
    }

    /// `__perf_event_overflow` around the sample of a software overflow, which
    /// has gone to the ring: take the overflow off the event's
    /// `PERF_EVENT_IOC_REFRESH` budget, then [`Self::finish_overflow`]. Returns
    /// whether the budget ended.
    fn overflow(&self) -> bool {
        let spent = self.with_budget(rate::take_from_budget);
        self.finish_overflow(spent);
        spent
    }

    /// The SIGIO half of `__perf_event_overflow`, after the overflow's sample
    /// went to the ring: `pending_kill = POLL_IN`, or `POLL_HUP` with the
    /// event disabled when this overflow used up (`spent`) the last of a
    /// `PERF_EVENT_IOC_REFRESH` budget (`event_limit`); then, with `O_ASYNC`
    /// owners, the wakeup that sends them SIGIO, and any wakeup the sample
    /// left pending (`perf_pending_irq`).
    fn finish_overflow(&self, spent: bool) {
        if spent {
            self.disable();
        }
        self.pending_kill.store(
            if spent { SIGIO_POLL_HUP } else { SIGIO_POLL_IN },
            Ordering::Release,
        );
        if self.has_fasync() {
            self.pending_wakeup.store(true, Ordering::Release);
        }
        self.pending_irq();
    }

    /// `perf_pending_irq`: run the wakeup a record or an overflow left
    /// pending. Linux defers it to irq_work because records may be written
    /// in NMI; NARF writes records outside the PMI, so it runs here, once the
    /// ring's lock is dropped.
    fn pending_irq(&self) {
        if self.pending_wakeup.swap(false, Ordering::AcqRel) {
            self.wakeup();
        }
    }

    /// `perf_event_wakeup`: `ring_buffer_wakeup` wakes every event attached
    /// to this event's ring; the event's own cell is woken as well, for the
    /// SIGIO its `O_ASYNC` owners are owed (`kill_fasync` of `pending_kill`).
    fn wakeup(&self) {
        if let Some(ring) = self.event_rb() {
            ring.wake_waiters();
        }
        self.sync_poll(true);
    }

    /// `event->fasync` is not empty.
    fn has_fasync(&self) -> bool {
        !self.fasync_waiters.lock().is_empty()
    }

    /// `is_event_hup`: the event is in `PERF_EVENT_STATE_EXIT` and has no
    /// child events, that is no task inherits it any more.
    fn is_event_hup(&self) -> bool {
        self.exited.load(Ordering::Acquire) && self.inherited_tasks.lock().live.is_empty()
    }

    /// What `perf_poll` answers before it looks at the ring: `EPOLLHUP` for
    /// an event whose task has gone with nothing inheriting it, `EPOLLERR`
    /// for a pinned event that could not go on.
    fn poll_state(&self) -> Option<u32> {
        if self.is_event_hup() {
            return Some(narf_filesystem::POLL_HUP);
        }
        // "if (unlikely(READ_ONCE(event->state) == PERF_EVENT_STATE_ERROR &&
        //      event->attr.pinned)) return EPOLLERR;"
        if self.is_pinned() && self.scheduling_error.load(Ordering::Acquire) {
            return Some(narf_filesystem::POLL_ERR);
        }
        None
    }

    /// What `perf_poll` would report now, without taking `rb->poll` or
    /// `event->mmap_mutex`: the level the readiness cell keeps, set from
    /// wakeups that may not sleep. A ring whose last mapping is gone counts
    /// as taken off, as it is once its `perf_mmap_close` has the mutex.
    fn poll_mask(&self) -> u32 {
        if let Some(state) = self.poll_state() {
            return state;
        }
        match self.poll_rb() {
            Some(ring) => ring.poll.load(Ordering::Acquire),
            None => narf_filesystem::POLL_HUP,
        }
    }

    /// Publish what `perf_poll` would report now to the readiness cell and,
    /// with `wake`, wake its waiters whether or not that changed
    /// (`wake_up_all(&event->waitq)`). Returns the level.
    fn sync_poll(&self, wake: bool) -> u32 {
        const MASK: u32 = narf_filesystem::POLL_IN
            | narf_filesystem::POLL_RDNORM
            | narf_filesystem::POLL_HUP
            | narf_filesystem::POLL_ERR;
        let level = loop {
            let level = self.poll_mask();
            self.readiness.set(level, MASK & !level);
            // A wakeup, or an exit of the event's task, since the look may have
            // been published before this older level: an epoll that is given
            // the event now goes by the cell alone.
            if self.poll_mask() == level {
                break level;
            }
        };
        if wake {
            self.readiness.notify(MASK);
        }
        level
    }

    /// Whether the event was enabled at `time`, on `local_clock`.
    fn was_enabled_at(&self, time: u64) -> bool {
        time >= self.enabled_at.load(Ordering::Acquire)
            && (self.enabled.load(Ordering::Acquire)
                || time < self.disabled_at.load(Ordering::Acquire))
    }

    fn append_sample_id(&self, record: &mut Vec<u8>, pid: u32, tid: u32, now: u64) {
        record.extend_from_slice(self.sample_id_trailer(pid, tid, now).bytes());
    }

    fn sample_id_trailer(&self, pid: u32, tid: u32, now: u64) -> SampleIdTrailer {
        self.sample_id_trailer_of(pid, tid, now, narf_lib::percpu::current_cpu())
    }

    /// The trailer of a record made on `cpu`.
    fn sample_id_trailer_of(&self, pid: u32, tid: u32, now: u64, cpu: usize) -> SampleIdTrailer {
        let mut trailer = SampleIdTrailer {
            buf: [0; SampleIdTrailer::MAX],
            len: 0,
        };
        if self.attr.flags & PERF_ATTR_FLAG_SAMPLE_ID_ALL == 0 {
            return trailer;
        }
        if self.attr.sample_type & PERF_SAMPLE_TID != 0 {
            trailer.push(&pid.to_ne_bytes());
            trailer.push(&tid.to_ne_bytes());
        }
        if self.attr.sample_type & PERF_SAMPLE_TIME != 0 {
            trailer.push(&now.to_ne_bytes());
        }
        if self.attr.sample_type & PERF_SAMPLE_ID != 0 {
            trailer.push(&self.id.to_ne_bytes());
        }
        if self.attr.sample_type & PERF_SAMPLE_STREAM_ID != 0 {
            trailer.push(&self.id.to_ne_bytes());
        }
        if self.attr.sample_type & PERF_SAMPLE_CPU != 0 {
            trailer.push(&(cpu as u32).to_ne_bytes());
            trailer.push(&0u32.to_ne_bytes());
        }
        if self.attr.sample_type & PERF_SAMPLE_IDENTIFIER != 0 {
            trailer.push(&self.id.to_ne_bytes());
        }
        trailer
    }

    fn finish_record(record: &mut [u8], misc: u16) -> bool {
        let Ok(size) = u16::try_from(record.len()) else {
            return false;
        };
        record[4..6].copy_from_slice(&misc.to_ne_bytes());
        record[6..8].copy_from_slice(&size.to_ne_bytes());
        true
    }

    fn comm_record(&self, pid: u32, tid: u32, comm: &str, exec: bool) -> bool {
        let mut record = Vec::with_capacity(64);
        record.extend_from_slice(&PERF_RECORD_COMM.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&pid.to_ne_bytes());
        record.extend_from_slice(&tid.to_ne_bytes());
        record.extend_from_slice(comm.as_bytes());
        record.push(0);
        while record.len() & 7 != 0 {
            record.push(0);
        }
        let now = self.clock.now();
        self.append_sample_id(&mut record, pid, tid, now);
        let misc = if exec && self.attr.flags & PERF_ATTR_FLAG_COMM_EXEC != 0 {
            PERF_RECORD_MISC_COMM_EXEC
        } else {
            0
        };
        Self::finish_record(&mut record, misc)
            && self.push_record(&record, RecordIdentity { pid, tid, now })
    }

    /// `perf_log_throttle`: a `PERF_RECORD_THROTTLE` or `PERF_RECORD_UNTHROTTLE`
    /// about this event, made at `now` on `cpu` while `task` ran there.
    fn throttle_record(&self, record_type: u32, task: u64, now: u64, cpu: usize) -> bool {
        let (pid, tid) = perf_task_identity(task);
        let mut record = Vec::with_capacity(32 + SampleIdTrailer::MAX);
        record.extend_from_slice(&record_type.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&now.to_ne_bytes());
        record.extend_from_slice(&self.id.to_ne_bytes());
        record.extend_from_slice(&self.id.to_ne_bytes());
        record.extend_from_slice(self.sample_id_trailer_of(pid, tid, now, cpu).bytes());
        Self::finish_record(&mut record, 0)
            && self.push_record(&record, RecordIdentity { pid, tid, now })
    }

    /// `perf_event_cgroup_output`: the cgroup's id and its path, NUL-terminated
    /// and padded with zeros to 8 bytes.
    #[cfg(feature = "cgroup")]
    fn cgroup_record(&self, pid: u32, tid: u32, id: u64, path: &[u8]) -> bool {
        let now = self.clock.now();
        let mut record = Vec::with_capacity(96 + path.len());
        record.extend_from_slice(&narf_linux_perf_uapi::PERF_RECORD_CGROUP.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&id.to_ne_bytes());
        record.extend_from_slice(path);
        record.push(0);
        while record.len() & 7 != 0 {
            record.push(0);
        }
        self.append_sample_id(&mut record, pid, tid, now);
        Self::finish_record(&mut record, 0)
            && self.push_record(&record, RecordIdentity { pid, tid, now })
    }

    fn task_record(&self, record_type: u32, pid: u32, ppid: u32, tid: u32, ptid: u32) -> bool {
        let now = self.clock.now();
        let mut record = Vec::with_capacity(64);
        record.extend_from_slice(&record_type.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&pid.to_ne_bytes());
        record.extend_from_slice(&ppid.to_ne_bytes());
        record.extend_from_slice(&tid.to_ne_bytes());
        record.extend_from_slice(&ptid.to_ne_bytes());
        record.extend_from_slice(&now.to_ne_bytes());
        self.append_sample_id(&mut record, pid, tid, now);
        Self::finish_record(&mut record, 0)
            && self.push_record(&record, RecordIdentity { pid, tid, now })
    }

    fn mmap_record(&self, mapping: &PerfMapping<'_>) -> bool {
        let executable = mapping.prot & 4 != 0;
        if (executable && self.attr.flags & (PERF_ATTR_FLAG_MMAP | PERF_ATTR_FLAG_MMAP2) == 0)
            || (!executable && self.attr.flags & PERF_ATTR_FLAG_MMAP_DATA == 0)
        {
            return false;
        }

        let mmap2 = self.attr.flags & PERF_ATTR_FLAG_MMAP2 != 0;
        let record_type = if mmap2 {
            PERF_RECORD_MMAP2
        } else {
            PERF_RECORD_MMAP
        };
        let now = self.clock.now();
        let mut record = Vec::with_capacity(96);
        record.extend_from_slice(&record_type.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&mapping.pid.to_ne_bytes());
        record.extend_from_slice(&mapping.tid.to_ne_bytes());
        record.extend_from_slice(&mapping.addr.to_ne_bytes());
        record.extend_from_slice(&mapping.len.to_ne_bytes());
        record.extend_from_slice(&mapping.pgoff.to_ne_bytes());
        if mmap2 {
            // NARF currently has one VFS device namespace (dev 0:0) and no
            // inode-generation counter. `ino` is the backing FileOps' stable
            // filesystem identity, or zero for an anonymous/synthetic map.
            record.extend_from_slice(&0u32.to_ne_bytes());
            record.extend_from_slice(&0u32.to_ne_bytes());
            record.extend_from_slice(&mapping.ino.to_ne_bytes());
            record.extend_from_slice(&0u64.to_ne_bytes());
            record.extend_from_slice(&mapping.prot.to_ne_bytes());
            record.extend_from_slice(&mapping.flags.to_ne_bytes());
        }
        record.extend_from_slice(mapping.filename.as_bytes());
        record.push(0);
        while record.len() & 7 != 0 {
            record.push(0);
        }
        self.append_sample_id(&mut record, mapping.pid, mapping.tid, now);
        let misc = if executable {
            0
        } else {
            PERF_RECORD_MISC_MMAP_DATA
        };
        let identity = RecordIdentity {
            pid: mapping.pid,
            tid: mapping.tid,
            now,
        };
        Self::finish_record(&mut record, misc) && self.push_record(&record, identity)
    }

    fn member_files(&self) -> Vec<Arc<dyn FileOps>> {
        self.group_members
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    fn add_group_member(&self, member: &Arc<dyn FileOps>) {
        let mut members = self.group_members.lock();
        members.retain(|member| member.strong_count() != 0);
        members.push(Arc::downgrade(member));
    }

    /// `perf_event_validate_size`: whether a read of any event of this
    /// leader's group stays within 16 KiB ("inhibits adding more siblings")
    /// with one more sibling, whose `read_format` is given.
    fn group_read_fits(&self, read_format: u64) -> bool {
        let members = self.member_files();
        let siblings = members.len() + 1;
        let fits = |format: u64| perf_event_read_size(format, siblings) <= 16 * 1024;
        fits(read_format)
            && fits(self.attr.read_format)
            && members
                .iter()
                .filter_map(as_perf_event)
                .all(|member| fits(member.attr.read_format))
    }

    fn for_group(&self, flags: usize, mut op: impl FnMut(&PerfEventFile)) -> Result<(), FsError> {
        if flags & !PERF_IOC_FLAG_GROUP != 0 {
            return Err(FsError::InvalidData);
        }
        op(self);
        if flags & PERF_IOC_FLAG_GROUP != 0 {
            for file in self.member_files() {
                if let Some(event) = file
                    .as_any()
                    .and_then(|any| any.downcast_ref::<PerfEventFile>())
                {
                    op(event);
                }
            }
        }
        Ok(())
    }

    fn push_word(buf: &mut [u8], cursor: &mut usize, value: u64) -> Result<(), FsError> {
        let end = cursor.saturating_add(8);
        let dst = buf.get_mut(*cursor..end).ok_or(FsError::InvalidData)?;
        dst.copy_from_slice(&value.to_ne_bytes());
        *cursor = end;
        Ok(())
    }
}

struct PerfMapping<'a> {
    pid: u32,
    tid: u32,
    addr: u64,
    len: u64,
    pgoff: u64,
    ino: u64,
    prot: u32,
    flags: u32,
    filename: &'a str,
}

/// `enum { … } fd_type` for `BPF_TASK_FD_QUERY`. NARF's
/// `PERF_EVENT_IOC_SET_BPF` attaches to tracepoint-shaped events, so a queried
/// fd that has a program is a tracepoint.
const BPF_FD_TYPE_TRACEPOINT: u32 = 1;

/// For `BPF_TASK_FD_QUERY`: if `fd` in the current task is a perf event with a
/// BPF program attached, report `(prog_id, fd_type)`.
///
/// The name buffer the query also carries comes back empty — NARF names its
/// probes by id, not by string (see `sys_bpf_attach.rs`), so there is no
/// tracepoint name to report. // LINUX-GAP: no tracepoint-name string.
pub(crate) fn bpf_task_fd_query(fd: u32) -> Option<(u32, u32)> {
    let ops = fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone()))??;
    let event = ops.as_any()?.downcast_ref::<PerfEventFile>()?;
    let prog = event.bpf_prog.lock().clone()?;
    Some((prog.id, BPF_FD_TYPE_TRACEPOINT))
}

/// The cpu PMU's `rdpmc` sysfs attribute (Linux `get_attr_rdpmc`,
/// `set_attr_rdpmc`), served to the filesystem crate.
#[cfg(target_arch = "x86_64")]
pub fn install_rdpmc_attr_hooks() {
    narf_filesystem::install_perf_rdpmc_hooks(narf_filesystem::PerfRdpmcHooks {
        show: || u64::from(rdpmc::mode()),
        store: |value| {
            // "if (val > 2) return -EINVAL;"
            let mode = u8::try_from(value)
                .ok()
                .filter(|mode| *mode <= rdpmc::RDPMC_ALWAYS)
                .ok_or(narf_filesystem::FsError::InvalidData)?;
            rdpmc::set_mode(mode);
            Ok(())
        },
    });
}

/// `mm->context.perf_rdpmc_allowed` of the address space `mm`, for tests.
#[cfg(target_arch = "x86_64")]
pub(crate) fn rdpmc_allowed_for_test(mm: u64) -> u64 {
    rdpmc::allowed_count(mm)
}

/// `exec_mmap` -> `switch_mm_irqs_off`: this CPU now runs the new image's
/// address space `mm`, where no ring is mapped yet (`cr4_update_pce_mm`).
pub(crate) fn exec_mm_switched(mm: u64) {
    #[cfg(target_arch = "x86_64")]
    rdpmc::exec(mm);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = mm;
}

/// The address space `mm` is gone: forget its `perf_rdpmc_allowed`.
pub(crate) fn address_space_dropped(mm: u64) {
    #[cfg(target_arch = "x86_64")]
    rdpmc::mm_dropped(mm);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = mm;
}

/// The inode number of the file behind each of `mappings`, for [`on_exec`]. It
/// looks the files up, which may wait for a disk or a server, so an exec does
/// it before it takes `exec_update_lock`.
pub(crate) fn exec_image_inodes(
    task: u64,
    mappings: &[crate::process::LoadedMapping],
    program_path: &str,
) -> Vec<u64> {
    // No event can request sideband records. Avoid resolving every image
    // mapping through VFS on the ordinary exec path.
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return Vec::new();
    }
    mappings
        .iter()
        .map(|mapping| {
            let filename = mapping.filename.as_deref().unwrap_or(program_path);
            if filename.starts_with('[') {
                return 0;
            }
            let path = crate::handlers::resolve_from_pin(task, filename);
            narf_filesystem::registry()
                .resolve_absolute(&path, |fs, rel| {
                    crate::handlers::poll_blocking(narf_filesystem::resolve_async(fs.root(), rel))
                })
                .and_then(|result| result)
                .and_then(Result::ok)
                .map_or(0, |ops| ops.ino())
        })
        .collect()
}

/// Apply Linux `enable_on_exec` at the point a task commits a new image.
/// `inodes` is what [`exec_image_inodes`] found; a mapping that it does not
/// cover, because the first event is newer, is reported with inode 0.
///
/// Events are owned by the monitoring process but keyed by the target task,
/// matching the way the upstream perf CLI opens events for its stopped child.
///
/// The credential of the new program is in place, and whether it is dumpable.
/// No event follows the task into one that is not.
pub(crate) fn on_exec(
    task: u64,
    mappings: &[crate::process::LoadedMapping],
    inodes: &[u64],
    program_path: &str,
) {
    // No event can request enable-on-exec or sideband records.
    if perf_hook_idle(task) {
        return;
    }
    // What the task's events sampled so far is theirs, also of those that end
    // here.
    drain_irq_samples();
    let (pid, tid) = perf_task_identity(task);
    let comm = crate::handlers::proc_comm_of(task);
    let dumpable = crate::proc_task::dumpable(task);
    let parent = crate::handlers::parent_of_get(u64::from(pid));
    let parent_pid = parent.map_or(0, |parent| perf_task_identity(parent).0);
    let mut registry = PERF_EVENT_REGISTRY.lock();
    let cpu = narf_lib::percpu::current_cpu();
    // perf_event_exec: perf_event_enable_on_exec and then
    // perf_event_remove_on_exec, for the whole context, before the COMM record
    // of the exec is made.
    let own: Vec<_> = registry
        .list(EventList::Task(task))
        .filter_map(Weak::upgrade)
        .collect();
    for event in &own {
        event.enable_for_exec();
    }
    let removed =
        |event: &&Arc<PerfEventFile>| event.attr.flags & PERF_ATTR_FLAG_REMOVE_ON_EXEC != 0;
    if own.iter().any(|event| removed(&event)) {
        switch_task_events(&registry, task, false, cpu);
        for event in own.iter().filter(removed) {
            // DETACH_GROUP: its siblings that stay are events of their own.
            if event.target_task() == task {
                event.detach_group();
            }
            event.leave_task(&mut registry, task);
            // With no child left that inherited it, nothing concerns the event
            // any more.
            if event.is_event_hup() && unpublish_perf_event(event) {
                registry.remove(event);
            }
        }
        switch_task_events(&registry, task, true, cpu);
    }
    // perf_event_comm, from `__set_task_comm`.
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if event.takes_sideband(task, cpu) && event.attr.flags & PERF_ATTR_FLAG_COMM != 0 {
            if let Some(comm) = comm.as_deref() {
                let _ = event.comm_record(pid, tid, comm, true);
            }
        }
    }
    // `begin_new_exec`: "Disable monitoring for regular users when executing
    // setuid binaries. Must wait until new credentials are committed".
    if !dumpable {
        end_task_ctx(&mut registry, task, parent_pid);
    }
    // The new image is mapped after `begin_new_exec`.
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if !event.takes_sideband(task, cpu) {
            continue;
        }
        for (index, loaded) in mappings.iter().enumerate() {
            let mapping = PerfMapping {
                pid,
                tid,
                addr: loaded.addr,
                len: loaded.len,
                pgoff: loaded.pgoff,
                ino: inodes.get(index).copied().unwrap_or(0),
                prot: loaded.prot,
                flags: 2, // loader VMAs are MAP_PRIVATE
                filename: loaded.filename.as_deref().unwrap_or(program_path),
            };
            let _ = event.mmap_record(&mapping);
        }
    }
    // An event that has been closed meanwhile goes with the last of these.
    drop(registry);
    drop(own);
}

/// `perf_event_exit_task` for the current task `task`, which goes on without
/// its perf context: every event on it is in PERF_EVENT_STATE_EXIT from now on,
/// with the count it has, and no copy that the task inherited is left. The
/// events of others that inherited one go on.
fn end_task_ctx(registry: &mut EventRegistry, task: u64, parent_pid: u32) {
    let cpu = narf_lib::percpu::current_cpu();
    let (pid, tid) = perf_task_identity(task);
    switch_task_events(registry, task, false, cpu);
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if event.takes_sideband(task, cpu) && event.takes_task_records() {
            let _ = event.task_record(PERF_RECORD_EXIT, pid, parent_pid, tid, parent_pid);
        }
    }
    let own: Vec<_> = registry
        .list(EventList::Task(task))
        .filter_map(Weak::upgrade)
        .collect();
    for event in &own {
        event.leave_task(registry, task);
    }
    drop(own);
    // A cgroup event is not the task's and counts on.
    if CGROUP_PERF_EVENTS.load(Ordering::Acquire) != 0 {
        switch_task_events(registry, task, true, cpu);
    }
}

/// `perf_cgroup_connect`: the id of the cgroup whose directory `fd` is open
/// on, or the errno.
#[cfg(feature = "cgroup")]
fn perf_cgroup_connect(fd: i32) -> Result<u64, i64> {
    let fd = u32::try_from(fd).map_err(|_| EBADF)?;
    crate::handlers::cgroup_from_fd(fd)
        .map(|cgroup| cgroup.cgroup_id())
        .map_err(|errno| errno.saturating_neg())
}

#[cfg(not(feature = "cgroup"))]
fn perf_cgroup_connect(_fd: i32) -> Result<u64, i64> {
    Err(EINVAL)
}

/// Whether the task `task` runs in the cgroup `cgroup_id` or below it
/// (`perf_cgroup_match`). Allocation-free: the task-switch hook calls it.
#[cfg(feature = "cgroup")]
fn cgroup_has_task(cgroup_id: u64, task: u64) -> bool {
    let (pid, tid) = cgroup_member_ids(task);
    narf_filesystem::cgroupfs::task_in_cgroup_subtree(pid, tid, cgroup_id)
}

/// The process and the thread id by which the hierarchy knows `task`. The idle
/// task, 0, has no process; to [`crate::handlers::task_to_pid_raw`] a 0 is the
/// caller.
#[cfg(feature = "cgroup")]
fn cgroup_member_ids(task: u64) -> (Option<u64>, u64) {
    if task == 0 {
        return (None, 0);
    }
    let pid = crate::handlers::task_to_pid_raw(task);
    let tid = crate::handlers::task_to_linux_tid_raw(task)
        .or(pid)
        .unwrap_or(task);
    (pid, tid)
}

/// No cgroup event can be opened without cgroups.
#[cfg(not(feature = "cgroup"))]
fn cgroup_has_task(_cgroup_id: u64, _task: u64) -> bool {
    false
}

/// The id of the cgroup `task` is in: Linux
/// `cgroup_id(task_css_check(task, perf_event_cgrp_id, 1)->cgroup)`. Takes the
/// locks of the task and membership tables. A kernel task is in the root.
#[cfg(feature = "cgroup")]
fn task_cgroup_id(task: u64) -> u64 {
    let (pid, tid) = cgroup_member_ids(task);
    narf_filesystem::cgroupfs::task_cgroup_id(pid, tid)
}

#[cfg(not(feature = "cgroup"))]
fn task_cgroup_id(_task: u64) -> u64 {
    0
}

/// The id of the root cgroup, 0 before it exists.
#[cfg(feature = "cgroup")]
fn root_cgroup_id() -> u64 {
    narf_filesystem::cgroupfs::root_cgroup_id().unwrap_or(0)
}

#[cfg(not(feature = "cgroup"))]
fn root_cgroup_id() -> u64 {
    0
}

/// Whether a sample needs the cgroup it was taken in: for its
/// `PERF_SAMPLE_CGROUP` field, or to find the cgroup events it is for.
fn samples_need_cgroup() -> bool {
    SAMPLE_CGROUP_EVENTS.load(Ordering::Relaxed) != 0
        || CGROUP_PERF_EVENTS.load(Ordering::Relaxed) != 0
}

/// What `perf_prepare_sample` takes as `data->cgroup`, for the running task
/// `task`. Runs in the overflow handler, an NMI on x86_64, and takes no lock:
/// the id comes from the task itself, where every move leaves it. 0 when no
/// event needs it, or when `task` is a kernel task or not what the CPU executes
/// at this moment.
#[cfg(feature = "cgroup")]
fn captured_cgroup_id(task: u64) -> u64 {
    if !samples_need_cgroup() {
        return 0;
    }
    crate::task::running_cgroup_id(task).unwrap_or(0)
}

#[cfg(not(feature = "cgroup"))]
fn captured_cgroup_id(_task: u64) -> u64 {
    0
}

/// The cgroup id of a sample of `task` that [`captured_cgroup_id`] gave
/// `captured`. The drain runs in task context, so it can look up what the
/// capture could not.
fn drained_cgroup_id(captured: u64, task: u64) -> u64 {
    if captured != 0 || !samples_need_cgroup() {
        return captured;
    }
    task_cgroup_id(task)
}

/// Have the cgroup hierarchy tell perf what `perf_event_cgrp_subsys` hears.
#[cfg(feature = "cgroup")]
pub(crate) fn install_cgroup_hooks() {
    narf_filesystem::cgroupfs::install_perf_hooks(narf_filesystem::cgroupfs::PerfHooks {
        css_online: perf_event_cgroup,
        attach: perf_cgroup_attach,
    });
}

/// `perf_cgroup_attach`: the thread `tid` is in another cgroup now. Its copy of
/// the cgroup's id follows, and the CPU it may be running on switches its
/// cgroup events.
#[cfg(feature = "cgroup")]
fn perf_cgroup_attach(tid: u64) {
    let Some(task) = crate::handlers::linux_tid_to_task_raw(tid)
        .or_else(|| crate::handlers::pid_to_task_raw(tid))
    else {
        // Registering the task copies the id.
        return;
    };
    let moved = crate::task::refresh_cgroup_id(task);
    if !moved || CGROUP_PERF_EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut cpus = CpuMask::EMPTY;
    for event in PERF_EVENT_REGISTRY
        .lock()
        .cgroup_events()
        .filter_map(Weak::upgrade)
    {
        cpus.set(event.target_cpu as usize);
    }
    for cpu in cpus.iter() {
        perf_cgroup_kick(cpu);
    }
}

/// The longest path of a `PERF_RECORD_CGROUP`: `cgroup_path(cgrp, pathname,
/// PATH_MAX - sizeof(u64))`, less its NUL.
#[cfg(feature = "cgroup")]
const CGROUP_RECORD_PATH_MAX: usize = 4096 - 8 - 1;

/// `perf_event_cgroup`: a `PERF_RECORD_CGROUP` about the new `cgroup` for every
/// side-band event of this CPU and of the current task that asks for one.
#[cfg(feature = "cgroup")]
fn perf_event_cgroup(cgroup: &Arc<narf_filesystem::cgroupfs::Cgroup>) {
    if CGROUP_RECORD_EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let path = narf_filesystem::cgroupfs::cgroup_path(cgroup);
    let path = &path.as_bytes()[..path.len().min(CGROUP_RECORD_PATH_MAX)];
    let task = current_task_id();
    let (pid, tid) = perf_task_identity(task);
    let cpu = narf_lib::percpu::current_cpu();
    let registry = PERF_EVENT_REGISTRY.lock();
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if event.attr.flags & PERF_ATTR_FLAG_CGROUP != 0 && event.takes_sideband(task, cpu) {
            let _ = event.cgroup_record(pid, tid, cgroup.cgroup_id(), path);
        }
    }
}

/// Perf records use Linux process/thread IDs. Keep scheduler TaskIds only for
/// internal event membership and address-space lookup: the allocators differ.
/// The idle task has 0 for both; to the lookups a 0 is the caller.
fn perf_task_identity(task: u64) -> (u32, u32) {
    if task == 0 {
        return (0, 0);
    }
    let pid = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
    let tid = crate::handlers::task_to_linux_tid_raw(task).unwrap_or(pid);
    (pid as u32, tid as u32)
}

pub(crate) fn on_comm(task: u64, comm: &str) {
    if perf_hook_idle(task) {
        return;
    }
    let (pid, tid) = perf_task_identity(task);
    let cpu = narf_lib::percpu::current_cpu();
    let registry = PERF_EVENT_REGISTRY.lock();
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if event.takes_sideband(task, cpu) && event.attr.flags & PERF_ATTR_FLAG_COMM != 0 {
            let _ = event.comm_record(pid, tid, comm, false);
        }
    }
}

/// Publish a mapping only after its PTE materialization has committed.
pub(crate) fn on_mmap(task: u64, fd: i32, addr: u64, len: u64, pgoff: u64, prot: u32, flags: u32) {
    // This hook is called after every successful mmap. With no perf event that
    // it can concern, skip before allocating the anonymous filename, consulting
    // the fd table, or taking the global registry lock.
    if perf_hook_idle(task) {
        return;
    }
    const MAP_SHARED: u32 = 0x01;
    const MAP_PRIVATE: u32 = 0x02;
    let (pid, tid) = perf_task_identity(task);
    let file = if fd >= 0 {
        fd::with_table(task, |table| {
            let path = table
                .description(fd as u32)
                .and_then(|description| description.name())
                .map(|name| alloc::string::String::from(&*name.path));
            table.get(fd as u32).map(|entry| (entry.ops.ino(), path))
        })
        .flatten()
    } else {
        None
    };
    let (ino, filename) = match file {
        Some((ino, Some(path))) => (ino, path),
        Some((ino, None)) => (ino, alloc::string::String::from("//unknown")),
        None => (0, alloc::string::String::from("//anon")),
    };
    let mapping = PerfMapping {
        pid,
        tid,
        addr,
        len,
        pgoff,
        ino,
        prot,
        // Linux records VMA semantics, not transient mmap request controls
        // such as MAP_FIXED or MAP_ANONYMOUS.
        flags: if flags & MAP_SHARED != 0 {
            MAP_SHARED
        } else {
            MAP_PRIVATE
        },
        filename: &filename,
    };
    let cpu = narf_lib::percpu::current_cpu();
    let registry = PERF_EVENT_REGISTRY.lock();
    for event in registry.visible_to(task, cpu).filter_map(Weak::upgrade) {
        if event.takes_sideband(task, cpu) {
            let _ = event.mmap_record(&mapping);
        }
    }
}

pub(crate) fn on_fork(parent_pid: u64, child_pid: u64, parent_tid: u64, child_tid: u64) {
    on_clone(parent_pid, child_pid, parent_tid, child_tid, 0);
}

/// `perf_event_init_task` and `perf_event_fork` for a child made with
/// `clone_flags`.
pub(crate) fn on_clone(
    parent_pid: u64,
    child_pid: u64,
    parent_tid: u64,
    child_tid: u64,
    clone_flags: u64,
) {
    if perf_hook_idle(parent_tid) {
        return;
    }
    let mut registry = PERF_EVENT_REGISTRY.lock();
    let cpu = narf_lib::percpu::current_cpu();
    let inheriting: Vec<_> = registry
        .list(EventList::Task(parent_tid))
        .filter_map(Weak::upgrade)
        .filter(|event| event.owns_task_ctx(parent_tid) && event.is_inherited_by(clone_flags))
        .collect();
    for event in &inheriting {
        event.sched.lock().tasks.follow(child_tid);
        let mut inherited = event.inherited_tasks.lock();
        if !inherited.live.contains(&child_tid) {
            inherited.live.push(child_tid);
            // Under the inherited lock, so unpublish's removal of `live`
            // pairs with exactly these additions.
            if event.registered.load(Ordering::Acquire) {
                perf_task_filter_add(child_tid);
            }
            if let Some(clock) = &event.software_clock {
                clock.inherit(child_tid);
            }
        }
        drop(inherited);
        registry.track(child_tid, event);
    }
    if !inheriting.is_empty() {
        PERF_REGISTRY_GENERATION.fetch_add(1, Ordering::Release);
    }
    for event in registry
        .visible_to(parent_tid, cpu)
        .filter_map(Weak::upgrade)
    {
        // perf_event_fork: made in the parent, after the child has inherited.
        if event.takes_sideband(parent_tid, cpu) && event.takes_task_records() {
            let _ = event.task_record(
                PERF_RECORD_FORK,
                child_pid as u32,
                parent_pid as u32,
                perf_task_identity(child_tid).1,
                perf_task_identity(parent_tid).1,
            );
        }
    }
    drop(registry);
    drop(inheriting);
}

/// The `si_code` of the SIGIO that the `O_ASYNC` owners of `ops`, a perf
/// event, are owed, taken (`perf_event_wakeup`: `kill_fasync(...,
/// event->pending_kill)`, then 0): `Some(None)` when there is none, and
/// `None` when `ops` is not a perf event.
pub(crate) fn take_pending_kill(ops: &dyn FileOps) -> Option<Option<u8>> {
    let event = ops.as_any()?.downcast_ref::<PerfEventFile>()?;
    let kill = event.pending_kill.swap(0, Ordering::AcqRel);
    Some((kill != 0).then_some(kill))
}

/// The current task `task` execs and goes on as the task `leader`, the main
/// thread of its process, which has exited (`crate::group_exec`). In Linux the
/// thread takes over the main thread's ids only and keeps its perf context, so
/// the events on `task` follow it. Those on the old main thread ended with it
/// and must not count the new one.
pub(crate) fn exec_transfer(task: u64, leader: u64) {
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        renew_task_ctx(leader);
        return;
    }
    let mut registry = PERF_EVENT_REGISTRY.lock();
    // `task` runs here, and what is left of its run is not counted: the
    // counters are folded now, and start again when `leader` is switched in.
    switch_task_events(&registry, task, false, narf_lib::percpu::current_cpu());
    // One that both threads track is here once.
    let tracked: BTreeMap<u64, Arc<PerfEventFile>> = [task, leader]
        .into_iter()
        .flat_map(|tid| registry.list(EventList::Task(tid)))
        .filter_map(Weak::upgrade)
        .map(|event| (event.id, event))
        .collect();
    for event in tracked.values() {
        let target = event.target_task();
        {
            let mut state = event.sched.lock();
            if target == leader {
                state.tasks.rename(leader, DEAD_TASK);
            }
            state.tasks.rename(task, leader);
        }
        // A reader of the software clocks sees all of this or nothing.
        let mut inherited = event.inherited_tasks.lock();
        let registered = event.registered.load(Ordering::Acquire);
        let rename = |from: u64, to: u64| {
            if registered {
                perf_task_filter_add(to);
                perf_task_filter_remove(from);
            }
            to
        };
        let mut follows = false;
        if target == leader {
            if event.is_task_software_clock() && !inherited.target_software_retired {
                inherited.retired_software_ns = inherited
                    .retired_software_ns
                    .wrapping_add(event.selected_task_time(leader));
                inherited.target_software_retired = true;
            }
            event
                .target_task
                .store(rename(leader, DEAD_TASK), Ordering::Release);
        } else if target == task {
            event
                .target_task
                .store(rename(task, leader), Ordering::Release);
            follows = true;
        }
        if let Some(entry) = inherited.live.iter_mut().find(|entry| **entry == task) {
            *entry = rename(task, leader);
            follows = true;
        }
        if !follows {
            continue;
        }
        if event.is_task_software_clock() {
            // The count goes on from here, with `leader`'s ledger.
            inherited.retired_software_ns = inherited
                .retired_software_ns
                .wrapping_add(event.selected_task_time(task))
                .wrapping_sub(event.selected_task_time(leader));
        }
        if let Some(clock) = &event.software_clock {
            clock.transfer(task, leader);
        }
    }
    for event in tracked.values() {
        registry.untrack(task, event.id);
        if event.tracks_task(leader) {
            registry.track(leader, event);
        } else {
            registry.untrack(leader, event.id);
        }
    }
    PERF_REGISTRY_GENERATION.fetch_add(1, Ordering::Release);
    // An event that is opened on `leader` from here on is the new program's, and
    // not one of those above.
    renew_task_ctx(leader);
    drop(registry);
    drop(tracked);
}

/// The perf context of `task` was the old main thread's and ended with it. Its
/// new thread has one that events can be opened in.
fn renew_task_ctx(task: u64) {
    let _ = crate::task::with_task_ref(task, |task| {
        task.perf_exited.store(false, Ordering::SeqCst);
    });
}

/// `perf_event_exit_task`: `do_exit` runs it before `exit_mm`, `exit_files` and
/// `exit_notify`. So the events of a task are done with, and say so, before its
/// files close and before its parent can see it exit. A task that never got to
/// its own exit has this done by the observer of the end of a thread.
///
/// From here on the task takes no event (`TASK_TOMBSTONE`): one that is being
/// opened for it either is seen below or sees that the task has exited.
pub(crate) fn exit_task(pid: u64, tid: u64) {
    // The task may have been switched out since it exited.
    clear_migration_slot(tid);
    let again =
        crate::task::with_task_ref(tid, |task| task.perf_exited.swap(true, Ordering::SeqCst));
    if again == Some(true) {
        return;
    }
    // Pairs with the fence in `sys_perf_event_open`.
    core::sync::atomic::fence(Ordering::SeqCst);
    on_thread_exit(pid, tid);
    // A cgroup event is not the task's: it counts the rest of the exit, until
    // the task is switched out for good.
    if CGROUP_PERF_EVENTS.load(Ordering::Acquire) != 0 && current_task_id() == tid {
        let registry = PERF_EVENT_REGISTRY.lock();
        let cpu = narf_lib::percpu::current_cpu();
        // The task may have been switched out and in meanwhile.
        switch_task_events(&registry, tid, false, cpu);
        switch_task_events(&registry, tid, true, cpu);
    }
}

pub(crate) fn on_thread_exit(pid: u64, tid: u64) {
    // A dead task's migration slot must not survive it: a recycled task id
    // would otherwise inherit its CPU and count a spurious migration on its
    // first switch-in. Cleared even with no live events, for the same reason.
    clear_migration_slot(tid);
    if perf_hook_idle(tid) {
        return;
    }
    // perf_event_exit_task: every thread's exit is a PERF_RECORD_EXIT, to its
    // own context's events and to the CPU-wide events of the CPU it exits
    // on; `ppid` and `ptid` are both the real parent's pid. The samples the
    // thread took come before that record, and before its events poll HUP.
    // "Report the task dead after unscheduling the events so that we won't get
    // any samples after PERF_RECORD_EXIT."
    let parent_pid = crate::handlers::parent_of_get(pid).unwrap_or(0);
    let exit_tid = perf_task_identity(tid).1;
    // An exec has given the program to the main thread's task: in Linux the
    // thread goes on, with the main thread's ids, and does not exit.
    let goes_on = crate::group_exec::handed_over(tid);
    let mut tries = 0;
    let (mut registry, cpu) = loop {
        {
            let registry = PERF_EVENT_REGISTRY.lock();
            let cpu = narf_lib::percpu::current_cpu();
            if CPU_CTX_TASK[cpu].load(Ordering::Acquire) == tid {
                switch_task_events(&registry, tid, false, cpu);
            }
        }
        if perf_task_maybe_tracked(tid) {
            // A drain elsewhere may have some of its samples in hand.
            flush_irq_samples();
        } else {
            drain_irq_samples();
        }
        let registry = PERF_EVENT_REGISTRY.lock();
        let cpu = narf_lib::percpu::current_cpu();
        // Switched out and in meanwhile, the thread has its events back.
        tries += 1;
        if tries == 4 || CPU_CTX_TASK[cpu].load(Ordering::Acquire) != tid {
            break (registry, cpu);
        }
    };
    for event in registry.visible_to(tid, cpu).filter_map(Weak::upgrade) {
        if !goes_on && event.takes_sideband(tid, cpu) && event.takes_task_records() {
            let _ = event.task_record(
                PERF_RECORD_EXIT,
                pid as u32,
                parent_pid as u32,
                exit_tid,
                parent_pid as u32,
            );
        }
    }
    let mut left = false;
    let mut inherited_ids = Vec::new();
    for event in registry
        .list(EventList::Task(tid))
        .chain(registry.cgroup_events())
        .filter_map(Weak::upgrade)
    {
        if let Some(clock) = &event.software_clock {
            clock.retire(tid);
        }
        // perf_event_exit_task: an exiting task's context leaves its CPU even
        // if no switch-out hook follows the exit. A cgroup event is left by
        // whichever task of its cgroup holds it there, which may already be
        // out of the cgroup's membership.
        if event.is_cgroup_event() || (event.target_task() != u64::MAX && event.tracks_task(tid)) {
            let now = narf_time::local_clock();
            let mut state = event.sched.lock();
            let cpus = state.ctx_cpus();
            for cpu in cpus.iter() {
                if state.ctx_task[cpu] != tid {
                    continue;
                }
                if event.is_cgroup_event() {
                    if let Some(clock) = &event.software_clock {
                        clock.stop(cpu);
                    }
                }
                let slot = state.task_ctx_out(cpu, tid, now);
                // As in `PerfEventFile::task_ctx_out`.
                if event.cpu_time && event.enabled.load(Ordering::Acquire) {
                    state.times.start_enabled(cpu, now);
                }
                if let Some(slot) = slot {
                    if cpu == narf_lib::percpu::current_cpu() {
                        let counted = event.retire_slot(cpu, slot);
                        state.tasks.credit(tid, counted);
                    } else {
                        // What a sampling counter counted up to its last
                        // overflow is in memory.
                        #[cfg(target_arch = "x86_64")]
                        if event.sample_period.load(Ordering::Acquire) != 0 {
                            let count = narf_arch::x86_64::pmu::slot_count(
                                cpu,
                                x86_sample_slot(&slot.counter),
                            );
                            let counted = count.wrapping_sub(slot.prev);
                            event.count_accumulated.fetch_add(counted, Ordering::AcqRel);
                            state.tasks.credit(tid, counted);
                        }
                        clear_active_sample(cpu, sample_slot_of(&slot.counter), &event);
                        release_slot_counter(cpu, slot.counter);
                    }
                    event.userpage_after_switch(&state, now);
                }
            }
            drop(state);
            left = true;
        }
        // sync_child_event, for one that this thread inherited: its
        // PERF_RECORD_READ comes after the PERF_RECORD_EXIT.
        let child = event.inherited_tasks.lock().live.contains(&tid);
        if child {
            event.sync_child(tid, pid as u32, exit_tid);
        }
        // perf_event_exit_event: the event opened on this thread is in
        // PERF_EVENT_STATE_EXIT from now on.
        let mut exited = event.target_task() == tid;
        if exited {
            event.exited.store(true, Ordering::Release);
        }
        let mut inherited = event.inherited_tasks.lock();
        if event.is_task_software_clock()
            && event.target_task() == tid
            && !inherited.target_software_retired
        {
            inherited.retired_software_ns = inherited
                .retired_software_ns
                .wrapping_add(event.selected_task_time(tid));
            inherited.target_software_retired = true;
        }
        if let Some(index) = inherited.live.iter().position(|task| *task == tid) {
            if event.is_task_software_clock() {
                inherited.retired_software_ns = inherited
                    .retired_software_ns
                    .wrapping_add(event.selected_task_time(tid));
            }
            inherited.live.swap_remove(index);
            if event.target_task() != u64::MAX && event.registered.load(Ordering::Acquire) {
                perf_task_filter_remove(tid);
            }
            // "Kick perf_poll() for is_event_hup()".
            exited = true;
        }
        drop(inherited);
        // An event opened on the thread stays in its list until it is closed:
        // samples the thread took before it exited are still to be recorded.
        if !event.tracks_task(tid) {
            inherited_ids.push(event.id);
        }
        if exited {
            event.wakeup();
        }
    }
    for id in inherited_ids {
        registry.untrack(tid, id);
    }
    if left {
        for task in CPU_CTX_TASK.iter() {
            let _ = task.compare_exchange(tid, NO_TASK, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

fn record_pending_loss(cpu: usize, counters: u32) {
    for (counter, active_id) in ACTIVE_SAMPLE_IDS[cpu].iter().enumerate() {
        if counters & (1 << counter) == 0 {
            continue;
        }
        let event_id = active_id.load(Ordering::Acquire);
        if event_id == 0 {
            continue;
        }
        record_event_loss(cpu, event_id);
    }
}

fn record_event_loss(cpu: usize, event_id: u64) {
    if let Some(rings) = sample_rings(cpu) {
        rings.sample_losses.record(event_id);
    }
}

fn capture_trace(type_id: u64, bytes: &[u8]) {
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1);
    if bytes.len() > PENDING_TRACE_BYTES {
        record_trace_loss(cpu, type_id);
        queue_sample_drain(cpu);
        return;
    }
    let start = PENDING_TRACE_CURSOR[cpu].fetch_add(1, Ordering::Relaxed);
    let ring = sample_rings(cpu).map_or(&[][..], |rings| &rings.traces[..]);
    for offset in 0..ring.len() {
        let pending = &ring[rotation_index(start, offset, PENDING_TRACE_DEPTH)];
        if pending
            .state
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            continue;
        }
        // SAFETY: state 1 grants this producer exclusive byte access.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                pending.bytes.0.as_ptr().cast_mut().cast::<u8>(),
                bytes.len(),
            );
        }
        pending.type_id.store(type_id, Ordering::Relaxed);
        let task = crate::handlers::current_task_id();
        pending.task.store(task, Ordering::Relaxed);
        pending
            .cgroup_id
            .store(captured_cgroup_id(task), Ordering::Relaxed);
        pending
            .ip
            .store(narf_interrupts::interrupted_ip(), Ordering::Relaxed);
        pending
            .time
            .store(narf_time::local_clock(), Ordering::Relaxed);
        pending.clock_time.store(
            if MONOTONIC_TRACE_EVENTS.load(Ordering::Relaxed) != 0 {
                narf_time::monotonic_ns()
            } else {
                0
            },
            Ordering::Relaxed,
        );
        pending.len.store(bytes.len() as u32, Ordering::Relaxed);
        pending.state.store(2, Ordering::Release);
        queue_sample_drain(cpu);
        return;
    }
    record_trace_loss(cpu, type_id);
    queue_sample_drain(cpu);
}

fn record_trace_loss(cpu: usize, type_id: u64) {
    if let Some(rings) = sample_rings(cpu) {
        rings.trace_losses.record(type_id);
    }
}

fn capture_dynamic_probe(probe_id: u32, args: narf_tracing::ProbeArgs) {
    let mut bytes = [0; 32];
    for (chunk, value) in bytes.chunks_exact_mut(8).zip(args.words()) {
        chunk.copy_from_slice(&value.to_ne_bytes());
    }
    capture_trace(u64::from(probe_id), &bytes);
}

fn ensure_trace_observers() {
    if TRACE_OBSERVERS_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        narf_tracing::install_event_observer(capture_trace);
        narf_tracing::install_probe_observer(capture_dynamic_probe);
    }
}

fn deliver_sigtrap(event: &PerfEventFile, task: u64) {
    if event.attr.flags & PERF_ATTR_FLAG_SIGTRAP == 0 {
        return;
    }
    const SIGTRAP: u32 = 5;
    const TRAP_PERF: i32 = 6;
    let info = crate::handlers::QueuedSiginfo::generic(TRAP_PERF, event.attr.sig_data, 0);
    let info = crate::handlers::GroupSigInfo::Queued(info);
    let _ = crate::handlers::raise_thread_signal(task, SIGTRAP, info);
}

/// The overflows that one sample is about.
#[derive(Clone, Copy)]
struct Overflows {
    counters: u32,
    /// As [`PendingSample::spent`].
    spent: u32,
    /// The period of each that ended.
    periods: [u64; SAMPLE_COUNTER_SLOTS],
}

impl Overflows {
    const fn new() -> Self {
        Self {
            counters: 0,
            spent: 0,
            periods: [0; SAMPLE_COUNTER_SLOTS],
        }
    }

    /// `perf_event_overflow` of the counter `slot` of this CPU, `cpu`, whose
    /// period `last_period` ended.
    fn add(&mut self, cpu: usize, slot: usize, last_period: u64) {
        let Some(spent) = rate::overflow(cpu, slot, narf_time::local_clock()) else {
            return;
        };
        self.counters |= 1 << slot;
        self.spent |= u32::from(spent) << slot;
        if let Some(period) = self.periods.get_mut(slot) {
            *period = last_period;
        }
    }

    /// Stage a sample of what was added.
    fn capture(&self, cpu: usize) {
        if self.counters != 0 && !capture_sample(cpu, self, None) && self.spent != 0 {
            rate::defer_budget_end(cpu, self.spent);
        }
    }
}

fn capture_clock_sample(
    cpu: usize,
    id: u64,
    period: u64,
    spent: bool,
    needs: Needs,
    perf_clock: PerfClock,
) -> bool {
    let mut overflow = Overflows::new();
    overflow.counters = 1;
    overflow.spent = u32::from(spent);
    overflow.periods[0] = period;
    capture_sample(cpu, &overflow, Some((id, needs, perf_clock)))
}

/// Claim a free slot of the staging ring of `cpu`, for this producer alone
/// until it stores the state 2.
fn claim_pending_sample(cpu: usize) -> Option<&'static PendingSample> {
    let start = PENDING_SAMPLE_CURSOR
        .get(cpu)?
        .fetch_add(1, Ordering::Relaxed);
    let ring = &sample_rings(cpu)?.samples;
    (0..ring.len())
        .map(|offset| &ring[rotation_index(start, offset, PENDING_SAMPLE_DEPTH)])
        .find(|pending| {
            pending
                .state
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
}

/// Stage a `PERF_RECORD_THROTTLE` or `PERF_RECORD_UNTHROTTLE` (`record_type`)
/// for the event `event_id` in the order of the samples of `cpu`, the current
/// CPU or one on which the event does not run. NMI-safe; the caller has the
/// drain woken.
fn stage_throttle_record(cpu: usize, event_id: u64, record_type: u32) {
    let Some(pending) = claim_pending_sample(cpu) else {
        record_event_loss(cpu, event_id);
        return;
    };
    pending
        .task
        .store(crate::handlers::current_task_id(), Ordering::Relaxed);
    pending
        .time
        .store(narf_time::local_clock(), Ordering::Relaxed);
    pending
        .clock_time
        .store(narf_time::monotonic_ns(), Ordering::Relaxed);
    pending.counters.store(0, Ordering::Relaxed);
    pending.event_ids[0].store(event_id, Ordering::Relaxed);
    pending.record_type.store(record_type, Ordering::Relaxed);
    pending.state.store(2, Ordering::Release);
    SAMPLE_DRAIN_CPUS.set(cpu, Ordering::Release);
}

fn capture_sample(
    cpu: usize,
    overflows: &Overflows,
    clock: Option<(u64, Needs, PerfClock)>,
) -> bool {
    let counters = overflows.counters;
    let needs = match clock {
        Some((_, needs, _)) => needs,
        // One overflow interrupt can be for several counters.
        None => (ACTIVE_SAMPLE_NEEDS[cpu].iter().enumerate())
            .filter(|&(idx, _)| counters & (1 << idx) != 0)
            .map(|(_, needs)| Needs::unpack(needs.load(Ordering::Relaxed)))
            .fold(Needs::default(), Needs::and),
    };
    let claimed = claim_pending_sample(cpu).filter(|pending| {
        // SAFETY: this producer owns the slot, which it took to state 1.
        let captured = unsafe { pending.context.capture(cpu, needs) };
        if !captured {
            pending.state.store(0, Ordering::Release);
        }
        captured
    });
    let Some(pending) = claimed else {
        if let Some((id, _, _)) = clock {
            record_event_loss(cpu, id);
        } else {
            record_pending_loss(cpu, counters);
        }
        return false;
    };

    let task = crate::handlers::current_task_id();
    pending.task.store(task, Ordering::Relaxed);
    pending
        .cgroup_id
        .store(captured_cgroup_id(task), Ordering::Relaxed);
    pending
        .ip
        .store(narf_interrupts::interrupted_ip(), Ordering::Relaxed);
    pending
        .time
        .store(narf_time::local_clock(), Ordering::Relaxed);
    // perf_prepare_sample: "data->time = perf_event_clock(event)".
    let clock_time = match clock {
        Some((_, _, perf_clock)) if !perf_clock.is_counter_clock() => perf_clock.now(),
        None if ACTIVE_SAMPLE_MONOTONIC[cpu].load(Ordering::Relaxed) & counters != 0 => {
            narf_time::monotonic_ns()
        }
        _ => 0,
    };
    pending.clock_time.store(clock_time, Ordering::Relaxed);
    pending.record_type.store(0, Ordering::Relaxed);
    pending.counters.store(counters, Ordering::Relaxed);
    pending.spent.store(overflows.spent, Ordering::Relaxed);
    for (idx, active_id) in ACTIVE_SAMPLE_IDS[cpu].iter().enumerate() {
        if counters & (1 << idx) == 0 {
            continue;
        }
        let id = clock.map_or_else(|| active_id.load(Ordering::Acquire), |(id, _, _)| id);
        pending.event_ids[idx].store(id, Ordering::Relaxed);
        pending.periods[idx].store(overflows.periods[idx], Ordering::Relaxed);
    }
    pending.state.store(2, Ordering::Release);
    true
}

#[cfg(target_arch = "x86_64")]
fn pmi_handler(_cookie: u64) -> narf_interrupts::IrqStatus {
    if PMI_NMI.load(Ordering::Acquire) {
        // The self-IPI from `pmi_nmi_handler`, which already published the
        // sample and its CPU bit: wake the drain, which an NMI cannot.
        queue_sample_drain(narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1));
        return narf_interrupts::IrqStatus::Handled;
    }
    // Record encoding runs in the dedicated consumer, not the interrupted
    // task or an unrelated process's next syscall.
    let served = serve_pmi(false);
    if served.staged {
        queue_sample_drain(narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1));
    }
    if served.ours {
        narf_interrupts::IrqStatus::Handled
    } else {
        narf_interrupts::IrqStatus::None
    }
}

/// `perf_nmi_tstamp`: until when each CPU takes an NMI without a cause for one
/// of its PMU ([`rate::nmi_is_ours`]).
#[cfg(target_arch = "x86_64")]
static PMI_WINDOW_END: [AtomicU64; SAMPLE_CPU_SLOTS] =
    [const { AtomicU64::new(0) }; SAMPLE_CPU_SLOTS];

/// What [`serve_pmi`] found.
#[cfg(target_arch = "x86_64")]
struct ServedPmi {
    /// The interrupt was the PMU's.
    ours: bool,
    /// The sample drain has something to do.
    staged: bool,
}

/// The perf core's part of an overflow interrupt.
#[cfg(target_arch = "x86_64")]
struct PmiOverflows {
    cpu: usize,
    nmi: bool,
    overflows: Overflows,
    staged: bool,
}

#[cfg(target_arch = "x86_64")]
impl narf_arch::x86_64::pmu::PmiClient for PmiOverflows {
    /// The APIC masks LVT-PC on delivery, so a PMI that is never unmasked is
    /// also the last this CPU ever takes.
    fn unmask(&mut self) {
        if self.nmi {
            // SAFETY: this CPU's LVT-PC, routed for NMI delivery.
            let _ = unsafe { narf_interrupts::x86_64::apic::program_current_lvt_pc_nmi(false) };
        } else {
            unmask_pmi();
        }
    }

    fn overflow(&mut self, slot: usize, last_period: u64) {
        self.overflows.add(self.cpu, slot, last_period);
    }

    fn deliver(&mut self) {
        self.staged |= self.overflows.counters != 0;
        self.overflows.capture(self.cpu);
        self.overflows = Overflows::new();
    }
}

/// `perf_event_nmi_handler`: serve this CPU's overflow interrupt, and see that
/// such interrupts do not take more than their share of the CPU's time.
#[cfg(target_arch = "x86_64")]
fn serve_pmi(nmi: bool) -> ServedPmi {
    let start = narf_time::local_clock();
    let cpu = narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1);
    let mut client = PmiOverflows {
        cpu,
        nmi,
        overflows: Overflows::new(),
        staged: false,
    };
    // SAFETY: the handlers for LVT-PC call this at CPL0 on the CPU that took
    // the interrupt.
    let outcome = unsafe { narf_arch::x86_64::pmu::handle_overflow_interrupt(&mut client) };
    let end = narf_time::local_clock();
    let report = narf_lib::perf_limits::sample_event_took(cpu, end.saturating_sub(start));
    ServedPmi {
        ours: if outcome.late_nmis {
            rate::nmi_is_ours(outcome.handled, end, &PMI_WINDOW_END[cpu])
        } else {
            outcome.handled != 0
        },
        staged: client.staged || report,
    }
}

/// The PMI as an NMI (`perf_event_nmi_handler`): it lands wherever the CPU
/// is, interrupts masked or not, so samples cover code a fixed vector could
/// only report once it unmasked them (syscall entry and exit, IRQ-safe lock
/// holders, `block_on_spin`). Everything here is lock-free: capture fills a
/// claimed ring slot with atomics, and the user stack is copied only under
/// locks it can take at once. The drain wake, which an NMI cannot run, is
/// handed to [`pmi_handler`] by self-IPI.
#[cfg(target_arch = "x86_64")]
fn pmi_nmi_handler(_cookie: u64) -> narf_interrupts::IrqStatus {
    let cpu = narf_lib::percpu::current_cpu();
    if cpu >= SAMPLE_CPU_SLOTS || !PMI_ROUTED_CPUS.contains(cpu, Ordering::Acquire) {
        return narf_interrupts::IrqStatus::None;
    }
    let served = serve_pmi(true);
    if served.staged {
        SAMPLE_DRAIN_CPUS.set(cpu, Ordering::Release);
        let vector = PMI_VECTOR_NMI.load(Ordering::Acquire);
        if vector != 0 {
            // SAFETY: the LAPIC is up (this CPU's LVT-PC is routed).
            unsafe { narf_interrupts::x86_64::apic::self_ipi_from_nmi(vector) };
        }
    }
    if served.ours {
        narf_interrupts::IrqStatus::Handled
    } else {
        narf_interrupts::IrqStatus::None
    }
}

/// Clear the mask bit the APIC set on this CPU's LVT-PC when the PMI was
/// delivered, so the next overflow can interrupt again.
#[cfg(target_arch = "x86_64")]
fn unmask_pmi() {
    let Some(vector) = *PMI_VECTOR.lock() else {
        return;
    };
    // SAFETY: this handler is installed only on LVT-PC and runs at CPL0 on
    // the CPU whose entry is programmed; the vector is this CPU's PMI vector.
    let _ = unsafe { narf_interrupts::x86_64::apic::program_current_lvt_pc(vector, false) };
}

#[cfg(target_arch = "aarch64")]
fn pmi_handler(_cookie: u64) -> narf_interrupts::IrqStatus {
    use narf_arch::aarch64::pmu::sampling;
    let start = narf_time::local_clock();
    let cpu = narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1);
    // "Stop the PMU while processing the counter overflows to prevent skews in
    // group events."
    let control = sampling::disable_all();
    // SAFETY: this handler is invoked by the firmware-routed current-CPU PMU PPI.
    let cycle = unsafe { narf_arch::aarch64::pmu::handle_sampling_overflow() };
    // SAFETY: same current-CPU PMU interrupt context.
    let programmable = unsafe { narf_arch::aarch64::pmu::handle_programmable_overflows() };
    let mut overflows = Overflows::new();
    let fired = u32::from(cycle) | (programmable & 0x7f) << 1;
    for slot in 0..SAMPLE_COUNTER_SLOTS {
        if fired & (1 << slot) == 0 {
            continue;
        }
        let last_period = match slot.checked_sub(1) {
            None => narf_arch::aarch64::pmu::last_overflow_period(cpu),
            Some(idx) => narf_arch::aarch64::pmu::programmable_period(cpu, idx),
        };
        sampling::note_overflow(cpu, slot, last_period);
        overflows.add(cpu, slot, last_period);
    }
    overflows.capture(cpu);
    sampling::enable_all(control);
    let took = narf_time::local_clock().saturating_sub(start);
    let report = narf_lib::perf_limits::sample_event_took(cpu, took);
    if overflows.counters != 0 || report {
        queue_sample_drain(cpu);
    }
    if fired == 0 {
        narf_interrupts::IrqStatus::None
    } else {
        narf_interrupts::IrqStatus::Handled
    }
}

#[cfg(target_arch = "x86_64")]
fn ensure_pmi_route() -> Result<(), ()> {
    ensure_pmi_route_on(narf_lib::percpu::current_cpu())
}

#[cfg(target_arch = "x86_64")]
fn ensure_pmi_route_on(cpu: usize) -> Result<(), ()> {
    let mut slot = PMI_VECTOR.lock();
    let vector = if let Some(vector) = *slot {
        vector
    } else {
        let vector = narf_interrupts::vector::alloc().map_err(|_| ())?;
        narf_interrupts::install_handler_named(vector, "perf-pmi", 0, pmi_handler);
        PMI_VECTOR_NMI.store(vector, Ordering::Release);
        // Before any CPU is routed: every LVT-PC is then programmed the same.
        if narf_interrupts::add_nmi_handler(pmi_nmi_handler, 0).is_some() {
            PMI_NMI.store(true, Ordering::Release);
        }
        *slot = Some(vector);
        vector
    };
    drop(slot);
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return Err(());
    }
    if PMI_ROUTED_CPUS.contains(cpu, Ordering::Acquire) {
        return Ok(());
    }
    match remote_pmu_call(cpu, RemotePmuCommand::RoutePmi(vector)).map_err(|_| ())? {
        RemotePmuReply::Result(result) => {
            result.map_err(|_| ())?;
            // A missing MMIO mapping must remain retryable. Concurrent first
            // callers program the same vector before publishing success.
            PMI_ROUTED_CPUS.set(cpu, Ordering::Release);
            Ok(())
        }
        _ => unreachable!("route-PMI command returned the wrong reply"),
    }
}

#[cfg(target_arch = "aarch64")]
fn ensure_pmi_route() -> Result<(), ()> {
    let intid = narf_interrupts::aarch64::gic::pmu_ppi().ok_or(())?;
    let vector = (intid & 0xff) as u8;
    narf_interrupts::install_handler_named(vector, "perf-pmuv3", 0, pmi_handler);
    Ok(())
}

/// Drain published snapshots from the dedicated task (or explicit test driver).
/// Event references outlive the registry guard: sample encoding, poll wakeups,
/// refresh expiry and final-reference cleanup must not run under that lock.
/// The events that the sample at hand can concern, kept for the next one. Linux
/// writes each sample straight into its event's ring; taking a fresh snapshot
/// per staged sample made a busy `perf record` pay an allocation, the registry
/// lock and an Arc round-trip per event for every sample, and samples of one
/// CPU mostly come in runs of one task. Refreshed for another task or CPU and
/// whenever an event was published after it was taken, so a sample from a new
/// event still finds its owner.
struct DrainSnapshot {
    events: Vec<Arc<PerfEventFile>>,
    /// The registry generation and the CPU and task of the samples, `None`
    /// for all events.
    taken: Option<(u64, Option<(usize, u64)>)>,
}

impl DrainSnapshot {
    const fn new() -> Self {
        Self {
            events: Vec::new(),
            taken: None,
        }
    }

    /// The events a sample taken on a CPU while a task ran there can concern.
    fn events_of(&mut self, cpu: usize, task: u64) -> &[Arc<PerfEventFile>] {
        self.refresh(Some((cpu, task)))
    }

    /// Every event.
    fn all(&mut self) -> &[Arc<PerfEventFile>] {
        self.refresh(None)
    }

    /// The event `id`, a sample of which was taken on `cpu` while `task` ran
    /// there. The task may have exited since, and so be out of the event's
    /// context.
    fn find(&mut self, cpu: usize, task: u64, id: u64) -> Option<Arc<PerfEventFile>> {
        if id == 0 {
            return None;
        }
        let visible = self
            .events_of(cpu, task)
            .iter()
            .find(|event| event.id == id);
        if let Some(event) = visible {
            return Some(Arc::clone(event));
        }
        PERF_EVENT_REGISTRY.lock().find(id)
    }

    fn refresh(&mut self, source: Option<(usize, u64)>) -> &[Arc<PerfEventFile>] {
        let current = PERF_REGISTRY_GENERATION.load(Ordering::Acquire);
        if self.taken != Some((current, source)) {
            let registry = PERF_EVENT_REGISTRY.lock();
            // Read under the lock that publish bumps it under.
            let generation = PERF_REGISTRY_GENERATION.load(Ordering::Acquire);
            let events: Vec<_> = match source {
                Some((cpu, task)) => registry
                    .visible_to(task, cpu)
                    .filter_map(Weak::upgrade)
                    .collect(),
                None => registry.all().filter_map(Weak::upgrade).collect(),
            };
            drop(registry);
            // The previous snapshot's references drop outside the lock.
            self.events = events;
            self.taken = Some((generation, source));
        }
        &self.events
    }
}

#[cfg(feature = "kernel-test")]
pub(crate) fn sample_registry_unlocked_for_test() -> bool {
    PERF_EVENT_REGISTRY.try_lock().is_some()
}

#[cfg(feature = "kernel-test")]
pub(crate) fn sample_drain_pending_for_test() -> bool {
    !SAMPLE_DRAIN_CPUS.is_empty(Ordering::Acquire)
}

/// Print what an overflow interrupt left to say.
fn print_overflow_reports() {
    if let Some(report) = LIMITS.take_report() {
        narf_console::klog!(
            "perf: interrupt took too long ({} > {}), lowering kernel.perf_event_max_sample_rate to {}",
            report.average_ns,
            report.allowed_ns,
            report.sample_rate
        );
    }
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::pmu::take_loop_stuck() {
        narf_console::klog!("perfevents: irq loop stuck!");
    }
}

/// Have every sample staged so far in its ring, where Linux's overflow handler
/// has put it by the time an event is disabled. Waits a moment for a drain that
/// runs elsewhere; what it still has then comes a little later.
fn flush_irq_samples() {
    const WAIT_NS: u64 = 1_000_000;
    drain_irq_samples();
    let start = narf_time::local_clock();
    while SAMPLE_DRAINERS.load(Ordering::Acquire) != 0
        && narf_time::local_clock().saturating_sub(start) < WAIT_NS
    {
        // The caller may have interrupts masked.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
}

/// `ops`, taken from a descriptor, is about to be dropped. The samples that an
/// event took go to its ring first, as Linux's overflow handler has put them
/// there: the ring can outlast the event, in a mapping or as another event's.
/// Not with a lock held.
pub(crate) fn note_close(ops: &Arc<dyn FileOps>) {
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) != 0 && as_perf_event(ops).is_some() {
        drain_irq_samples();
    }
}

pub(crate) fn drain_irq_samples() {
    print_overflow_reports();
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    if SAMPLE_DRAIN_CPUS.is_empty(Ordering::Acquire) {
        return;
    }
    SAMPLE_DRAINERS.fetch_add(1, Ordering::AcqRel);
    let cpus = SAMPLE_DRAIN_CPUS.take(Ordering::AcqRel);
    if !cpus.is_empty() {
        drain_irq_samples_active(&cpus);
    }
    SAMPLE_DRAINERS.fetch_sub(1, Ordering::AcqRel);
}

#[inline(never)]
fn drain_irq_samples_active(cpus: &CpuMask) {
    let mut notify = false;
    let mut snapshot = DrainSnapshot::new();
    for rings in cpus.iter().filter_map(sample_rings) {
        rings.sample_losses.take(|event_id, lost| {
            let events = snapshot.all();
            if let Some(event) = events.iter().find(|event| event.id == event_id) {
                event.count_lost(lost);
            }
        });
    }
    for source_cpu in cpus.iter() {
        let Some(rings) = sample_rings(source_cpu) else {
            continue;
        };
        // The slot that the next sample would take holds the oldest.
        let oldest = PENDING_SAMPLE_CURSOR[source_cpu].load(Ordering::Relaxed);
        for offset in 0..PENDING_SAMPLE_DEPTH {
            let pending = &rings.samples[rotation_index(oldest, offset, PENDING_SAMPLE_DEPTH)];
            if pending
                .state
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let task = pending.task.load(Ordering::Relaxed);
            let ip = pending.ip.load(Ordering::Relaxed);
            let counter_time = pending.time.load(Ordering::Relaxed);
            let clock_time = pending.clock_time.load(Ordering::Relaxed);
            let record_type = pending.record_type.load(Ordering::Relaxed);
            if record_type != 0 {
                let id = pending.event_ids[0].load(Ordering::Relaxed);
                if let Some(event) = snapshot.find(source_cpu, task, id) {
                    let now = match event.clock {
                        PerfClock::Monotonic => clock_time,
                        clock if clock.is_counter_clock() => counter_time,
                        // As far back on the event's clock as on the monotonic
                        // one.
                        clock => clock
                            .now()
                            .saturating_sub(narf_time::monotonic_ns().saturating_sub(clock_time)),
                    };
                    notify |= event.throttle_record(record_type, task, now, source_cpu);
                }
                pending.state.store(0, Ordering::Release);
                continue;
            }
            let cgroup_id = drained_cgroup_id(pending.cgroup_id.load(Ordering::Relaxed), task);
            let counters = pending.counters.load(Ordering::Relaxed);
            let spent = pending.spent.load(Ordering::Relaxed);
            // SAFETY: this consumer owns the acquired state-1 slot.
            let context = unsafe { pending.context.view(source_cpu, ip) };
            // An event that was disabled since, or whose task has exited, still
            // gets the samples it took before.
            for slot in 0..SAMPLE_COUNTER_SLOTS {
                if counters & (1 << slot) == 0 {
                    continue;
                }
                let id = pending.event_ids[slot].load(Ordering::Relaxed);
                let Some(event) = snapshot.find(source_cpu, task, id) else {
                    continue;
                };
                let period = pending.periods[slot].load(Ordering::Relaxed);
                event.last_sample_period.store(period, Ordering::Release);
                let now = if event.clock.is_counter_clock() {
                    counter_time
                } else {
                    clock_time
                };
                // The x86_64 counters keep the event's count themselves.
                #[cfg(target_arch = "aarch64")]
                if event.software_clock.is_none() {
                    event.count_accumulated.fetch_add(period, Ordering::AcqRel);
                    event.credit(task, period);
                }
                notify |= event.sample_record(&context, task, now, source_cpu, &[], cgroup_id);
                deliver_sigtrap(&event, task);
                let budget_ended = spent & (1 << slot) != 0;
                event.finish_overflow(budget_ended);
                notify |= budget_ended;
            }
            // SAFETY: this consumer owns the slot, and `context` is done with.
            unsafe { pending.context.release(source_cpu) };
            pending.state.store(0, Ordering::Release);
        }
    }
    for rings in cpus.iter().filter_map(sample_rings) {
        rings.trace_losses.take(|type_id, lost| {
            for event in snapshot.all() {
                if event.attr.type_ == PERF_TYPE_TRACEPOINT && event.attr.config == type_id {
                    event.count_lost(lost);
                }
            }
        });
    }
    for source_cpu in cpus.iter() {
        let Some(rings) = sample_rings(source_cpu) else {
            continue;
        };
        let oldest = PENDING_TRACE_CURSOR[source_cpu].load(Ordering::Relaxed);
        for offset in 0..PENDING_TRACE_DEPTH {
            let pending = &rings.traces[rotation_index(oldest, offset, PENDING_TRACE_DEPTH)];
            if pending
                .state
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let type_id = pending.type_id.load(Ordering::Relaxed);
            let task = pending.task.load(Ordering::Relaxed);
            let cgroup_id = drained_cgroup_id(pending.cgroup_id.load(Ordering::Relaxed), task);
            let ip = pending.ip.load(Ordering::Relaxed);
            let counter_time = pending.time.load(Ordering::Relaxed);
            let clock_time = pending.clock_time.load(Ordering::Relaxed);
            let len = pending.len.load(Ordering::Relaxed) as usize;
            // SAFETY: this consumer owns the acquired state-1 slot.
            let raw =
                unsafe { core::slice::from_raw_parts(pending.bytes.0.as_ptr().cast::<u8>(), len) };
            let events = snapshot.events_of(source_cpu, task);
            for event in events {
                if event.attr.type_ != PERF_TYPE_TRACEPOINT
                    || event.attr.config != type_id
                    || !event.was_enabled_at(counter_time)
                    || !(event.is_of_cgroup(source_cpu, cgroup_id)
                        || event.accepts_sample_from(source_cpu, task))
                {
                    continue;
                }
                event.count_accumulated.fetch_add(1, Ordering::AcqRel);
                event.credit(task, 1);
                // An attached BPF program filters the sample. A non-zero return
                // means "keep it", matching Linux, where a zero return from a
                // perf-attached program drops the record.
                //
                // Here rather than in the producer: `capture_trace` runs in IRQ
                // context and only stages into a lock-free per-CPU ring, while
                // this drain runs in the dedicated consumer task. Running the
                // program here is what keeps NMI-safety out of the picture
                // entirely (spec §6.1) — and the `raw` slice is already exactly
                // the tracepoint argument blob a program expects as its context.
                if let Some(prog) = event.bpf_prog.lock().as_ref() {
                    let mut ctx = [0u64; narf_bpf::interp::MAX_CTX_WORDS];
                    let words = raw.len() / 8;
                    for (i, w) in ctx
                        .iter_mut()
                        .enumerate()
                        .take(words.min(narf_bpf::interp::MAX_CTX_WORDS))
                    {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&raw[i * 8..i * 8 + 8]);
                        *w = u64::from_le_bytes(b);
                    }
                    // Only a program that *returned* filters. `Outcome::value()`
                    // is 0 for a trap, so testing it discarded the sample on
                    // every trap — the opposite of the policy stated below, and
                    // silently. An unbounded loop verifies (fuel bounds it at
                    // run time), so a program that exhausted fuel would have
                    // dropped every sample it was attached to.
                    let keep =
                        match prog.run_atomic(ctx, words.min(narf_bpf::interp::MAX_CTX_WORDS)) {
                            Some(narf_bpf::interp::Outcome::Returned(v)) => v != 0,
                            // Declined or trapped: keep the sample. Dropping data
                            // because a filter could not run would silently lose
                            // records, which is worse than an unfiltered one.
                            Some(narf_bpf::interp::Outcome::Trapped(_)) | None => true,
                        };
                    if !keep {
                        continue;
                    }
                }
                let now = if event.clock.is_counter_clock() {
                    counter_time
                } else {
                    clock_time
                };
                let context = SampledContext::kernel_at(&ip);
                // perf_swevent_event: "if ((event->attr.sample_type &
                // PERF_SAMPLE_PERIOD) && !event->attr.freq)".
                let every = event.attr.sample_type & PERF_SAMPLE_PERIOD != 0;
                let (samples, period) = event.trace_meter.lock().hit(counter_time, every);
                for _ in 0..samples {
                    event.last_sample_period.store(period, Ordering::Release);
                    notify |= event.sample_record(&context, task, now, source_cpu, raw, cgroup_id);
                    if event.overflow() {
                        // The hits staged since are after its end.
                        event.disabled_at.store(counter_time, Ordering::Release);
                        notify = true;
                        break;
                    }
                }
            }
            pending.state.store(0, Ordering::Release);
        }
    }
    if notify {
        // Targeted wake already ran per event (`pending_irq` ->
        // `ring.wake_waiters` + `sync_poll`) for every record that crossed
        // its watermark. The legacy global notify(0) here woke every
        // poll/epoll waiter system-wide on every drain pass with a
        // committed sample, regardless of watermark (#3578) — at perf top
        // rates that is a wakeup storm for unrelated waiters. Only advance
        // the generation so a poller in the check->register race re-polls.
        narf_net::readiness::bump_generation();
    }
}

pub(crate) fn sample_from_irq_for_test(task: u64, ip: u64) {
    let registry = PERF_EVENT_REGISTRY.lock();
    for weak in registry.all() {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if event.enabled.load(Ordering::Acquire) && event.tracks_task(task) {
            let _ = event.sample_record(
                &SampledContext::kernel_at(&ip),
                task,
                event.clock.now(),
                narf_lib::percpu::current_cpu(),
                &[],
                task_cgroup_id(task),
            );
            deliver_sigtrap(&event, task);
            if event.overflow() {
                narf_net::readiness::bump_generation();
            }
        }
    }
}

pub(crate) fn sample_fd_for_test(fd_num: u32, task: u64, ip: u64) -> bool {
    let owner = crate::handlers::current_task_id();
    fd::with_table(owner, |table| {
        if let Some(event) = table
            .get(fd_num)
            .and_then(|entry| entry.ops.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
        {
            if !event.enabled.load(Ordering::Acquire) || !event.tracks_task(task) {
                return false;
            }
            let _ = event.sample_record(
                &SampledContext::kernel_at(&ip),
                task,
                event.clock.now(),
                narf_lib::percpu::current_cpu(),
                &[],
                task_cgroup_id(task),
            );
            deliver_sigtrap(event, task);
            if event.overflow() {
                narf_net::readiness::bump_generation();
            }
            return true;
        }
        false
    })
    .unwrap_or(false)
}

/// How many events a hook about `task` on `cpu` looks at: those of the task's
/// own context, and with them those of the CPU's contexts. An entry whose event
/// went while the registry was locked names none and is not counted
/// ([`PERF_REGISTRY_STALE`]).
#[cfg(feature = "kernel-test")]
pub(crate) fn events_walked_for_test(task: u64, cpu: usize) -> (usize, usize) {
    let registry = PERF_EVENT_REGISTRY.lock();
    let live = |event: &&Weak<PerfEventFile>| event.strong_count() != 0;
    (
        registry.list(EventList::Task(task)).filter(live).count(),
        registry.visible_to(task, cpu).filter(live).count(),
    )
}

/// How many siblings the group leader `fd_num` keeps an entry for.
#[cfg(feature = "kernel-test")]
pub(crate) fn group_entries_for_test(fd_num: u32) -> Option<usize> {
    let owner = crate::handlers::current_task_id();
    let file = fd::with_table(owner, |table| {
        table.get(fd_num).map(|entry| Arc::clone(&entry.ops))
    })??;
    let entries = as_perf_event(&file)?.group_members.lock().len();
    Some(entries)
}

/// Whether what `task` does concerns no event, so that its hooks take no lock.
#[cfg(feature = "kernel-test")]
pub(crate) fn hook_idle_for_test(task: u64) -> bool {
    perf_hook_idle(task)
}

pub(crate) fn event_tracks_task_for_test(fd_num: u32, task: u64) -> bool {
    let owner = crate::handlers::current_task_id();
    fd::with_table(owner, |table| {
        table
            .get(fd_num)
            .and_then(|entry| entry.ops.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
            .is_some_and(|event| event.tracks_task(task))
    })
    .unwrap_or(false)
}

pub(crate) use perf_mmap::{
    own_ring_attached_for_test, user_page_for_test, user_page_word_for_test,
    with_bare_mmap_mutex_for_test, with_mmap_mutex_for_test,
};

/// `perf_event_set_clock` for `attr`, as `perf_event_open` applies it.
pub(crate) fn clock_for_test(attr: &PerfEventAttr) -> Result<(), i64> {
    PerfClock::for_event(attr).map(|_| ())
}

pub(crate) fn event_refresh_state_for_test(fd_num: u32) -> Option<(bool, u32, bool)> {
    let owner = crate::handlers::current_task_id();
    fd::with_table(owner, |table| {
        table
            .get(fd_num)
            .and_then(|entry| entry.ops.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
            .map(|event| {
                (
                    event.enabled.load(Ordering::Acquire),
                    event.with_budget(|limit| limit.load(Ordering::Acquire)),
                    event.pending_kill.load(Ordering::Acquire) == SIGIO_POLL_HUP,
                )
            })
    })
    .flatten()
}

/// What is left of the interval of the clock event `fd_num` on this CPU, in ns.
/// `None` while the clock does not run here.
#[cfg(feature = "kernel-test")]
pub(crate) fn software_clock_left_for_test(fd_num: u32) -> Option<u64> {
    let file = fd::with_table(current_task_id(), |table| {
        table.get(fd_num).map(|entry| Arc::clone(&entry.ops))
    })??;
    let clock = as_perf_event(&file)?.software_clock.as_ref()?;
    clock.left_for_test(narf_lib::percpu::current_cpu())
}

/// What the event keeps of a period of which 77 events were left when it left
/// its counter, while `PERF_EVENT_IOC_PERIOD` was under way or not.
#[cfg(feature = "kernel-test")]
pub(crate) fn period_left_kept_for_test(
    file: &Arc<dyn FileOps>,
    period_reset: bool,
) -> Option<u64> {
    let event = as_perf_event(file)?;
    event.period_reset.store(period_reset, Ordering::Release);
    event.keep_period_left(77);
    event.period_reset.store(false, Ordering::Release);
    Some(event.sample_period_left.load(Ordering::Acquire))
}

/// [`on_timer_tick`] now, whenever the last one was.
#[cfg(feature = "kernel-test")]
pub(crate) fn end_tick_for_test() {
    narf_lib::sync::without_interrupts(|| {
        rate::tick_for_test(narf_lib::percpu::current_cpu(), narf_time::local_clock());
    });
}

#[cfg(feature = "kernel-test")]
pub(crate) fn expire_software_clock_for_test(fd_num: u32) -> bool {
    fd::with_table(current_task_id(), |table| {
        let Some(event) = table
            .get(fd_num)
            .and_then(|entry| entry.ops.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
        else {
            return false;
        };
        let Some(clock) = &event.software_clock else {
            return false;
        };
        clock.expire_for_test(narf_lib::percpu::current_cpu());
        true
    })
    .unwrap_or(false)
}

/// The task context that holds the cgroup event at `fd_num` leaves the event's
/// CPU, in a switch that read the clock at `now`.
#[cfg(all(feature = "kernel-test", feature = "cgroup"))]
pub(crate) fn cgroup_ctx_out_at_for_test(fd_num: u32, now: u64) -> bool {
    fd::with_table(current_task_id(), |table| {
        let Some(event) = table
            .get(fd_num)
            .and_then(|entry| entry.ops.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
            .filter(|event| event.is_cgroup_event())
        else {
            return false;
        };
        let cpu = event.target_cpu as usize;
        let task = event.sched.lock().ctx_task[cpu];
        if task == NO_TASK {
            return false;
        }
        event.task_ctx_out(cpu, task, now);
        true
    })
    .unwrap_or(false)
}

/// `__perf_event_read_size`: the bytes a read of an event with `read_format`
/// returns when its leader has `siblings` siblings.
fn perf_event_read_size(read_format: u64, siblings: usize) -> usize {
    let word = |flag: u64| {
        if read_format & flag != 0 {
            core::mem::size_of::<u64>()
        } else {
            0
        }
    };
    let entry = core::mem::size_of::<u64>() + word(PERF_FORMAT_ID) + word(PERF_FORMAT_LOST);
    let entries = if read_format & PERF_FORMAT_GROUP != 0 {
        1 + siblings
    } else {
        1
    };
    word(PERF_FORMAT_TOTAL_TIME_ENABLED)
        + word(PERF_FORMAT_TOTAL_TIME_RUNNING)
        + word(PERF_FORMAT_GROUP)
        + entries * entry
}

fn event_group_id(event: &PerfEventFile) -> u64 {
    event.leader_event().map_or(event.id, |leader| leader.id)
}

fn as_perf_event(file: &Arc<dyn FileOps>) -> Option<&PerfEventFile> {
    file.as_any()
        .and_then(|any| any.downcast_ref::<PerfEventFile>())
}

fn event_active_on_cpu(event: &PerfEventFile, cpu: usize) -> bool {
    if event.pmu_counter.is_some() {
        return event.enabled.load(Ordering::Acquire);
    }
    event.sched.lock().slots[cpu].is_some()
}

/// Whether `leader`'s group still needs scheduling in on `cpu`: the leader
/// is not ACTIVE there, or an enabled slot member is not (see
/// [`sched::group_needs_sched_in`]).
fn group_needs_sched_in(leader: &PerfEventFile, cpu: usize, in_irq: bool) -> bool {
    if !event_active_on_cpu(leader, cpu) {
        return true;
    }
    let members = leader.group_members.lock();
    let mut needs = false;
    for weak in members.iter() {
        let Some(file) = weak.upgrade() else {
            continue;
        };
        if let Some(event) = as_perf_event(&file) {
            needs |= sched::group_needs_sched_in(
                true,
                [(
                    event.enabled.load(Ordering::Acquire)
                        && event.is_slot_event()
                        && sched::event_filter_match(event.target_cpu, &event.pmu_cpus(), cpu),
                    event_active_on_cpu(event, cpu),
                )],
            );
        }
        if in_irq {
            irq_put(cpu, file);
        }
        if needs {
            break;
        }
    }
    needs
}

/// Linux `group_sched_in`: the leader and its enabled siblings go on the PMU
/// together or not at all (`group_error` schedules out what went on). An
/// exclusive group needs a PMU no other group uses (`group_can_go_on`).
fn group_sched_in(
    leader: &PerfEventFile,
    cpu: usize,
    registry: &EventRegistry,
    in_irq: bool,
) -> bool {
    debug_assert!(leader.is_group_leader());
    if EXCLUSIVE_PERF_EVENTS.load(Ordering::Acquire) != 0 {
        let exclusive = leader.is_exclusive();
        // The contexts switched in on `cpu` hold every event with a counter
        // there.
        let task = CPU_CTX_TASK[cpu].load(Ordering::Acquire);
        for weak in registry.visible_to(task, cpu) {
            let Some(event) = weak.upgrade() else {
                continue;
            };
            let conflict = (exclusive || event.is_exclusive())
                && event_group_id(&event) != leader.id
                && event_active_on_cpu(&event, cpu);
            if in_irq {
                irq_put(cpu, event);
            }
            if conflict {
                return false;
            }
        }
    }

    let leader_was_active = event_active_on_cpu(leader, cpu);
    let now = narf_time::local_clock();
    if !leader.event_sched_in(cpu, None, now) {
        return false;
    }
    let leader_slot = leader.sched.lock().slots[cpu];
    let members = leader.group_members.lock();
    let mut failed = false;
    for weak in members.iter() {
        let Some(file) = weak.upgrade() else {
            continue;
        };
        if let Some(event) = as_perf_event(&file) {
            failed = !event.event_sched_in(cpu, leader_slot, now);
        }
        if in_irq {
            irq_put(cpu, file);
        }
        if failed {
            break;
        }
    }
    drop(members);
    if failed {
        // A member that could not get a counter must not kick an
        // already-ACTIVE leader off the PMU (Linux group_error only
        // schedules out what this attempt put on): with the counters
        // full of leaders, every scheduling pass would otherwise flap
        // the leader out and back in while the member waits.
        if leader_was_active {
            group_sched_out_members(leader, cpu, in_irq);
        } else {
            group_sched_out(leader, cpu, in_irq);
        }
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    leader.topdown_restore(cpu);
    true
}

/// Linux `group_sched_out`: fold and release the group's counters on this
/// CPU, back to INACTIVE. A topdown group folds PERF_METRICS into its metric
/// events before the slots counter goes away.
fn group_sched_out(leader: &PerfEventFile, cpu: usize, in_irq: bool) {
    #[cfg(target_arch = "x86_64")]
    leader.topdown_fold(cpu, false);
    group_sched_out_members(leader, cpu, in_irq);
    leader.event_sched_out(cpu);
}

/// Schedule out only `leader`'s members on `cpu`, leaving the leader on
/// its counter.
fn group_sched_out_members(leader: &PerfEventFile, cpu: usize, in_irq: bool) {
    let members = leader.group_members.lock();
    for weak in members.iter() {
        let Some(file) = weak.upgrade() else {
            continue;
        };
        if let Some(event) = as_perf_event(&file) {
            event.event_sched_out(cpu);
        }
        if in_irq {
            irq_put(cpu, file);
        }
    }
    drop(members);
}

/// Which context a scheduling pass covers.
#[derive(Clone, Copy)]
enum PassCtx {
    /// The CPU context of `cpu`: counting core-PMU events opened with
    /// `pid == -1` for that CPU.
    Cpu,
    /// The task context of the tracked task switched in on `cpu`.
    Task(u64),
}

impl PassCtx {
    fn of(task: Option<u64>) -> Self {
        task.map_or(Self::Cpu, Self::Task)
    }

    fn contains(self, event: &PerfEventFile, cpu: usize) -> bool {
        match self {
            Self::Cpu => {
                event.target_task() == u64::MAX
                    && event.target_cpu >= 0
                    && event.target_cpu as usize == cpu
            }
            // Only a context switched in holds a cgroup event; the switch
            // hook decided membership when it switched the context in.
            Self::Task(task) => event.in_task_ctx(task, cpu, false),
        }
    }
}

/// Linux `ctx_sched_in` (pinned, then flexible through `merge_sched_in`)
/// and, when `rotate` is set, `perf_rotate_context` (schedule the flexible
/// groups out, move the first to the tail with `rotate_ctx`, schedule in
/// again) for one context on the current CPU. Groups failing
/// `event_filter_match` (another CPU, a hybrid PMU not covering this CPU)
/// stay INACTIVE without blocking the rest. Allocation-free; IRQ-safe locks
/// only. Returns `rotate_necessary`.
fn ctx_sched_pass(
    cpu: usize,
    task: Option<u64>,
    registry: &EventRegistry,
    rotate: bool,
    in_irq: bool,
) -> bool {
    let ctx = PassCtx::of(task);
    let now = narf_time::local_clock();
    let put = |event: Arc<PerfEventFile>| {
        if in_irq {
            irq_put(cpu, event);
        }
    };
    let eligible = |event: &PerfEventFile| {
        event.enabled.load(Ordering::Acquire)
            && event.is_slot_event()
            && event.is_group_leader()
            && ctx.contains(event, cpu)
            && sched::event_filter_match(event.target_cpu, &event.pmu_cpus(), cpu)
    };

    // A CPU context is always switched in on its CPU: its enabled events are
    // INACTIVE (time_enabled advancing) whether or not they get a counter.
    if matches!(ctx, PassCtx::Cpu) {
        for weak in registry.context(cpu, task) {
            let Some(event) = weak.upgrade() else {
                continue;
            };
            if event.enabled.load(Ordering::Acquire)
                && event.is_slot_event()
                && ctx.contains(&event, cpu)
            {
                event.sched.lock().times.start_enabled(cpu, now);
            }
            put(event);
        }
    }

    // Pinned groups first; one that cannot go on is in ERROR, which read
    // reports as EOF (merge_sched_in -> PERF_EVENT_STATE_ERROR).
    for weak in registry.context(cpu, task) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if eligible(&event)
            && event.is_pinned()
            && group_needs_sched_in(&event, cpu, in_irq)
            && !group_sched_in(&event, cpu, registry, in_irq)
            && !event.scheduling_error.swap(true, Ordering::AcqRel)
        {
            // merge_sched_in: PERF_EVENT_STATE_ERROR, "if
            // (*perf_event_fasync(event)) event->pending_kill = POLL_ERR;",
            // and the wakeup after which it polls EPOLLERR.
            if event.has_fasync() {
                event.pending_kill.store(SIGIO_POLL_ERR, Ordering::Release);
            }
            event.sync_poll(true);
        }
        put(event);
    }

    let mut flexible = 0usize;
    let mut waiting = false;
    let mut anchor = None;
    for weak in registry.context(cpu, task) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        if eligible(&event) && !event.is_pinned() {
            flexible += 1;
            waiting |= group_needs_sched_in(&event, cpu, in_irq);
            if anchor.is_none() {
                anchor = Some(event);
                continue;
            }
        }
        put(event);
    }
    let Some(anchor) = anchor else {
        return false;
    };
    if !waiting {
        put(anchor);
        return false;
    }
    if rotate {
        for weak in registry.context(cpu, task) {
            let Some(event) = weak.upgrade() else {
                continue;
            };
            if eligible(&event) && !event.is_pinned() && event_active_on_cpu(&event, cpu) {
                group_sched_out(&event, cpu, in_irq);
            }
            put(event);
        }
        let cursor = anchor.multiplex_cursor.load(Ordering::Relaxed);
        anchor
            .multiplex_cursor
            .store(sched::rotate_cursor(cursor), Ordering::Relaxed);
    }
    // The cursor lives with the context's first flexible group, so rotation
    // progress follows a task across CPUs; every CPU sees the same anchor
    // because the context's list keeps creation order.
    let start = anchor.multiplex_cursor.load(Ordering::Relaxed) % flexible;
    put(anchor);

    let mut merge = FlexibleSchedIn::new();
    for pass in 0..2 {
        let mut ordinal = 0;
        for weak in registry.context(cpu, task) {
            if pass == 1 && ordinal == start {
                break;
            }
            let Some(event) = weak.upgrade() else {
                continue;
            };
            if eligible(&event) && !event.is_pinned() {
                let selected = sched::rotated_pass_selects(pass, ordinal, start);
                ordinal += 1;
                if selected && group_needs_sched_in(&event, cpu, in_irq) {
                    // A waiting leader clears can_add_hw for later
                    // leaders, but a group whose leader is already
                    // ACTIVE still gets its member addition tried: the
                    // member needs one counter, not a rotation slot.
                    let leader_active = event_active_on_cpu(&event, cpu);
                    merge.visit_member_addition(leader_active, || {
                        group_sched_in(&event, cpu, registry, in_irq)
                    });
                }
            }
            put(event);
        }
    }
    merge.rotate_necessary
}

/// Scheduler PMU context hook. Runs outside scheduler queue locks and brackets
/// the matching task continuation on the current logical CPU.
pub(crate) fn on_task_switch(task: u64, running: bool) {
    // switch_mm_irqs_off -> cr4_update_pce_mm, before anything that may
    // return early: the address space switched to decides CR4.PCE.
    #[cfg(target_arch = "x86_64")]
    if running {
        rdpmc::switch_in();
    }
    // Gate on the live-event REFCOUNT, not the `enabled()` bool alone: the bool
    // can desync from the count (a stall-watchdog probe caught active_events=0
    // with enabled=true), and a stale-true bool ran this scan on EVERY syscall
    // dispatch / task switch for the rest of the run — monopolizing the CPU (a
    // scheduler stall once the preemption backstop is gone; task #32). The
    // refcount is the source of truth: 0 live events means nothing to do.
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    if CPU_USER_CLOCK_EVENTS.load(Ordering::Relaxed) != 0 {
        account_cpu_user_switch(running);
    }
    // Software counting events run before the task-bound early return:
    // CPU-wide events count untracked switches too. A switch-out is one
    // context switch for the outgoing task / this CPU; a switch-in on a
    // different CPU than the task's last switch-out is one migration.
    let cpu = narf_lib::percpu::current_cpu();
    if !running {
        narf_lib::perf::note_sw_event(task, PERF_COUNT_SW_CONTEXT_SWITCHES);
        note_migration_switch_out(task, cpu);
    } else {
        note_migration_switch_in(task, cpu);
    }
    note_cgroup_switch(task, running, cpu);
    drain_deferred_drops(cpu);
    // `perf_sched_events`: per-CPU events (perf top / perf record -a) need no
    // context-switch work at all.
    if TASK_BOUND_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        return;
    }
    // `perf_event_task_sched_in/out` touch only a task with a perf context,
    // and `perf_cgroup_switch` only matters while a cgroup event exists.
    if !perf_task_maybe_tracked(task) && CGROUP_PERF_EVENTS.load(Ordering::Relaxed) == 0 {
        if running {
            PERF_LAST_SELECTED_TASK[cpu].store(task, Ordering::Relaxed);
        }
        return;
    }
    on_task_switch_tracked(task, running, cpu);
}

/// The switch hook for a task some task-bound event may track: the exact walk
/// of its context. Kept out of line so the common untracked switch inlines to a
/// few loads.
#[inline(never)]
fn on_task_switch_tracked(task: u64, running: bool, cpu: usize) {
    let registry = PERF_EVENT_REGISTRY.lock();
    if !registry.is_empty() {
        switch_task_events(&registry, task, running, cpu);
    }
}

/// Switch the context of `task` in or out on the current CPU `cpu`.
fn switch_task_events(registry: &EventRegistry, task: u64, running: bool, cpu: usize) {
    let now = narf_time::local_clock();

    for weak in registry.context(cpu, Some(task)) {
        let Some(event) = weak.upgrade() else {
            continue;
        };
        let Some(clock) = &event.software_clock else {
            continue;
        };
        // Stopping a cgroup event's clock on every switch-out of its CPU is
        // idempotent, and holds even if membership changed in between.
        let applies = if event.is_cgroup_event() && !running {
            event.target_cpu >= 0 && event.target_cpu as usize == cpu
        } else {
            event.in_task_ctx(task, cpu, running)
        };
        if applies {
            if running
                && event.enabled.load(Ordering::Acquire)
                && (event.target_cpu < 0 || event.target_cpu as usize == cpu)
            {
                clock.start(cpu, event.clock_key(task));
            } else {
                clock.stop(cpu);
            }
        }
    }

    if !running {
        // perf_event_context_sched_out: a topdown group folds PERF_METRICS
        // into its metric events while the slots counter is still live.
        #[cfg(target_arch = "x86_64")]
        for weak in registry.context(cpu, Some(task)) {
            if let Some(event) = weak.upgrade() {
                if event.in_task_ctx(task, cpu, false) {
                    event.topdown_fold(cpu, false);
                }
            }
        }
        for weak in registry.context(cpu, Some(task)) {
            if let Some(event) = weak.upgrade() {
                if event.in_task_ctx(task, cpu, false) {
                    event.task_ctx_out(cpu, task, now);
                }
            }
        }
        let _ =
            CPU_CTX_TASK[cpu].compare_exchange(task, NO_TASK, Ordering::AcqRel, Ordering::Relaxed);
        return;
    }

    PERF_LAST_SELECTED_TASK[cpu].store(task, Ordering::Relaxed);
    CPU_CTX_TASK[cpu].store(task, Ordering::Release);
    for weak in registry.context(cpu, Some(task)) {
        if let Some(event) = weak.upgrade() {
            if event.in_task_ctx(task, cpu, true) {
                event.task_ctx_in(cpu, task, now);
            }
        }
    }
    // perf_event_context_sched_in -> ctx_sched_in in the context's current
    // (rotated) order. Only the mux timer rotates (perf_rotate_context);
    // a context switch does not.
    if ctx_sched_pass(cpu, Some(task), registry, false, false) {
        perf_mux_hrtimer_restart(cpu);
    }
}

fn account_cpu_user_switch(running: bool) {
    let cpu = narf_lib::percpu::current_cpu();
    let Some(depth) = CPU_USER_DEPTH.get(cpu) else {
        return;
    };
    // Only this CPU writes its slice state. A slice opened in an earlier epoch
    // lost its closing switch while the hook was gated off: drop it.
    let epoch = CPU_USER_EPOCH.load(Ordering::Acquire);
    if CPU_USER_SEEN_EPOCH[cpu].load(Ordering::Relaxed) != epoch {
        depth.store(0, Ordering::Relaxed);
        CPU_USER_SLICE_START_NS[cpu].store(0, Ordering::Relaxed);
        CPU_USER_SEEN_EPOCH[cpu].store(epoch, Ordering::Release);
        if !running {
            return;
        }
    }
    if running {
        if depth.fetch_add(1, Ordering::AcqRel) == 0 {
            CPU_USER_SLICE_START_NS[cpu].store(narf_time::local_clock(), Ordering::Release);
        }
        return;
    }
    let mut current = depth.load(Ordering::Acquire);
    while current != 0 {
        match depth.compare_exchange_weak(current, current - 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) if current == 1 => {
                let start = CPU_USER_SLICE_START_NS[cpu].swap(0, Ordering::AcqRel);
                if start != 0 {
                    CPU_USER_NS[cpu].fetch_add(
                        narf_time::local_clock().saturating_sub(start),
                        Ordering::AcqRel,
                    );
                }
                return;
            }
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

fn cpu_user_time_ns(cpu: usize) -> u64 {
    let Some(total) = CPU_USER_NS.get(cpu) else {
        return 0;
    };
    let mut value = total.load(Ordering::Acquire);
    // A CPU that has not switched since the epoch began has no slice open in
    // it; whatever its depth says belongs to an abandoned epoch.
    let current_epoch =
        CPU_USER_SEEN_EPOCH[cpu].load(Ordering::Acquire) == CPU_USER_EPOCH.load(Ordering::Acquire);
    if current_epoch && CPU_USER_DEPTH[cpu].load(Ordering::Acquire) != 0 {
        let start = CPU_USER_SLICE_START_NS[cpu].load(Ordering::Acquire);
        if start != 0 {
            value = value.saturating_add(narf_time::local_clock().saturating_sub(start));
        }
    }
    value
}

impl Drop for PerfEventFile {
    fn drop(&mut self) {
        if self.attr.type_ == PERF_TYPE_BREAKPOINT {
            breakpoint_slot_release(self.target_task.load(Ordering::Acquire));
        }
        if self.attr.type_ == PERF_TYPE_TRACEPOINT && self.clock == PerfClock::Monotonic {
            MONOTONIC_TRACE_EVENTS.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(clock) = self.software_clock.take() {
            drop(clock);
        }
        // Linux `perf_remove_from_context` schedules the event out on every
        // CPU it is active on. A counter here is released now; one on another
        // CPU goes to that CPU's mux timer, because Drop may run under the
        // registry lock, where a synchronous cross-CPU call could deadlock.
        // The file's own counter follows the same rule below.
        let slots = self.sched.lock().slots.take_all();
        for (cpu, slot) in slots.iter().enumerate() {
            if let Some(slot) = *slot {
                narf_lib::sync::without_interrupts(|| {
                    clear_active_sample(cpu, sample_slot_of(&slot.counter), self);
                    release_slot_counter(cpu, slot.counter);
                });
            }
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(counter) = self.pmu_counter {
            // Same deferred path as the sched slots above, not the
            // synchronous `release_pmu_on`: a counter owned by another CPU
            // is parked for that CPU's mux timer, which releases it there.
            // `release_slot_counter` still releases directly when the
            // counter is on this CPU.
            let cpu = counter.cpu as usize;
            narf_lib::sync::without_interrupts(|| {
                clear_active_sample(cpu, x86_sample_slot(&counter), self);
                release_slot_counter(cpu, counter);
            });
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(counter) = self.pmu_counter {
                clear_active_sample(self.target_cpu as usize, sample_slot_of(&counter), self);
                // SAFETY: releasing the cycle counter allocated by this file.
                let _ = unsafe { counter.release() };
            }
        }
        if unpublish_perf_event(self) {
            forget_perf_event(self);
        }
        // The leader's entry for a sibling keeps the sibling's memory, which
        // is charged only as long as the event exists. A group walk that holds
        // the list may be what drops the last sibling, so this does not wait;
        // the next sibling to join takes out what is left.
        if let Some(leader) = self.leader_event() {
            if let Some(mut members) = leader.group_members.try_lock() {
                members.retain(|member| member.strong_count() != 0);
            }
        }
    }
}

impl FileOps for PerfEventFile {
    /// Linux `perf_event_open` uses `anon_inode_getfile("[perf_event]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[perf_event]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // Linux exposes a pinned group which could not be scheduled as
            // EOF, rather than returning a fabricated zero count.
            if self.scheduling_error.load(Ordering::Acquire) {
                return Ok(0);
            }
            let format = self.attr.read_format;
            // perf_read_group: the whole group, from any of its events.
            let grouped = format & PERF_FORMAT_GROUP != 0;
            let event = match self.leader_event() {
                Some(leader) if grouped => leader,
                _ => self,
            };
            let members = grouped.then(|| event.member_files());
            // perf_read_group / perf_read_one -> perf_event_read: counters on
            // other CPUs are read there before the values are taken. Group
            // reads report the leader's times.
            event.sync_counts();
            for file in members.iter().flatten() {
                if let Some(member) = as_perf_event(file) {
                    member.sync_counts();
                }
            }
            let (value, time_enabled, time_running) = event.snapshot();
            let mut cursor = 0;

            // Linux caches this as event->read_size and rejects a short
            // userspace buffer with ENOSPC before copying any words
            // (kernel/events/core.c::__perf_read). Work out the complete
            // record size up front so group reads are transactional too.
            let timed_words = usize::from(format & PERF_FORMAT_TOTAL_TIME_ENABLED != 0)
                + usize::from(format & PERF_FORMAT_TOTAL_TIME_RUNNING != 0);
            let per_event_words = 1
                + usize::from(format & PERF_FORMAT_ID != 0)
                + usize::from(format & PERF_FORMAT_LOST != 0);
            let required_words = match &members {
                Some(group_members) => {
                    1 + timed_words + (1 + group_members.len()) * per_event_words
                }
                None => timed_words + per_event_words,
            };
            if buf.len() < required_words.saturating_mul(core::mem::size_of::<u64>()) {
                return Err(FsError::NoSpace);
            }

            if let Some(members) = members {
                Self::push_word(buf, &mut cursor, 1 + members.len() as u64)?;
                if format & PERF_FORMAT_TOTAL_TIME_ENABLED != 0 {
                    Self::push_word(buf, &mut cursor, time_enabled)?;
                }
                if format & PERF_FORMAT_TOTAL_TIME_RUNNING != 0 {
                    Self::push_word(buf, &mut cursor, time_running)?;
                }
                Self::push_word(buf, &mut cursor, value)?;
                if format & PERF_FORMAT_ID != 0 {
                    Self::push_word(buf, &mut cursor, event.id)?;
                }
                if format & PERF_FORMAT_LOST != 0 {
                    Self::push_word(buf, &mut cursor, event.lost_samples.load(Ordering::Acquire))?;
                }
                for file in members {
                    let member = file
                        .as_any()
                        .and_then(|any| any.downcast_ref::<PerfEventFile>())
                        .ok_or(FsError::InvalidData)?;
                    let (member_value, _, _) = member.snapshot();
                    Self::push_word(buf, &mut cursor, member_value)?;
                    if format & PERF_FORMAT_ID != 0 {
                        Self::push_word(buf, &mut cursor, member.id)?;
                    }
                    if format & PERF_FORMAT_LOST != 0 {
                        Self::push_word(
                            buf,
                            &mut cursor,
                            member.lost_samples.load(Ordering::Acquire),
                        )?;
                    }
                }
            } else {
                Self::push_word(buf, &mut cursor, value)?;
                if format & PERF_FORMAT_TOTAL_TIME_ENABLED != 0 {
                    Self::push_word(buf, &mut cursor, time_enabled)?;
                }
                if format & PERF_FORMAT_TOTAL_TIME_RUNNING != 0 {
                    Self::push_word(buf, &mut cursor, time_running)?;
                }
                if format & PERF_FORMAT_ID != 0 {
                    Self::push_word(buf, &mut cursor, event.id)?;
                }
                if format & PERF_FORMAT_LOST != 0 {
                    Self::push_word(buf, &mut cursor, event.lost_samples.load(Ordering::Acquire))?;
                }
            }
            Ok(cursor)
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
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        match cmd {
            PERF_EVENT_IOC_ENABLE => {
                self.for_group(arg, |event| {
                    // An overflow that ended a `PERF_EVENT_IOC_REFRESH` budget
                    // has disabled its event by now, not only stopped it.
                    if event.enabled.load(Ordering::Acquire)
                        && event.sample_period.load(Ordering::Acquire) != 0
                    {
                        flush_irq_samples();
                    }
                    event.enable();
                })?;
                Ok(0)
            }
            PERF_EVENT_IOC_DISABLE => {
                // __perf_event_disable runs on the CPU owning each counter:
                // read there, disable, then schedule out there. No lock is
                // held across the cross-CPU calls.
                self.for_group(arg, PerfEventFile::sync_counts)?;
                self.for_group(arg, PerfEventFile::disable)?;
                self.for_group(arg, PerfEventFile::sched_out_everywhere)?;
                flush_irq_samples();
                Ok(0)
            }
            PERF_EVENT_IOC_REFRESH => {
                if self.attr.flags & PERF_ATTR_FLAG_INHERIT != 0
                    || self.sample_period.load(Ordering::Acquire) == 0
                {
                    return Err(FsError::InvalidData);
                }
                // "atomic_add(refresh, &event->event_limit)", after an overflow
                // that ended the last budget has disabled the event.
                flush_irq_samples();
                {
                    let _lifecycle = self.lifecycle.lock();
                    self.with_budget(|limit| limit.fetch_add(arg as u32, Ordering::AcqRel));
                }
                self.enable();
                Ok(0)
            }
            PERF_EVENT_IOC_RESET => {
                self.for_group(arg, PerfEventFile::sync_counts)?;
                self.for_group(arg, PerfEventFile::reset)?;
                Ok(0)
            }
            PERF_EVENT_IOC_PERIOD => {
                let mut bytes = [0u8; 8];
                // SAFETY: copy_from_user validates and SMAP-brackets the
                // caller-provided pointer to Linux's u64 period argument.
                unsafe { copy_from_user(&mut bytes, arg as u64) }
                    .map_err(|_| FsError::BadAddress)?;
                self.set_sample_period(u64::from_ne_bytes(bytes))?;
                Ok(0)
            }
            PERF_EVENT_IOC_SET_OUTPUT => {
                // `CLASS(fd, output)(arg)`: -1 alone is "no output"; anything
                // else must be a perf event's fd (`is_perf_file`), or EBADF.
                if arg == usize::MAX {
                    return self.set_output(None);
                }
                // The descriptor is `arg` cut to an int, as `fdget` takes it.
                let output = fd::with_table(current_task_id(), |table| {
                    table.get(arg as u32).map(|entry| Arc::clone(&entry.ops))
                })
                .flatten()
                .filter(|file| as_perf_event(file).is_some())
                .ok_or(FsError::BadFd)?;
                self.set_output(Some(output))
            }
            PERF_EVENT_IOC_ID => {
                // SAFETY: ioctl's user pointer is validated and SMAP-bracketed by
                // copy_to_user; a bad pointer is reported as InvalidData/EINVAL.
                unsafe { copy_to_user(arg as u64, &self.id.to_ne_bytes()) }
                    .map_err(|_| FsError::InvalidData)?;
                Ok(0)
            }
            PERF_EVENT_IOC_PAUSE_OUTPUT => {
                // `if (!rb || !rb->nr_pages) return -EINVAL;`: a ring with
                // no data area has nothing to pause. The ring is `event->rb`,
                // which after PERF_EVENT_IOC_SET_OUTPUT is the target's, and
                // pausing it pauses every event writing there
                // (`rb_toggle_paused`).
                let ring = (self.event_rb())
                    .filter(|ring| ring.data_size() != 0)
                    .ok_or(FsError::InvalidData)?;
                ring.paused.store(arg != 0, Ordering::Release);
                Ok(0)
            }
            PERF_EVENT_IOC_SET_BPF => {
                // Privilege gate, before anything else — spec §4.10's "one
                // privilege regime" covers *running* a program, not just
                // loading one, and this is the other way to make one run.
                //
                // Without it a prog fd that leaves its root loader — inherited
                // across `fork` (FD_CLOEXEC is only consumed on the exec path)
                // or passed deliberately over SCM_RIGHTS — let any task attach
                // it to a tracepoint it opened (`perf_event_open` takes no
                // credential) and then fire it at will: each drain runs up to
                // `DEFAULT_FUEL` instructions with IRQs masked and two locks
                // held. The clear arm below is gated too, or an unprivileged
                // holder of the *event* fd could silently remove a filter a
                // privileged task installed.
                if !crate::handlers::task_may_use_bpf() {
                    return Err(FsError::PermissionDenied);
                }
                // `arg` is a BPF program fd. Same shape as SET_OUTPUT above:
                // resolve it in the caller's table and downcast.
                if arg == usize::MAX || arg == u32::MAX as usize {
                    *self.bpf_prog.lock() = None;
                    return Ok(0);
                }
                // Linux permits SET_BPF only on tracepoint, kprobe and uprobe
                // events. NARF has only the tracepoint type wired to its trace
                // events, so anything else would attach a program that could
                // never run — reported rather than accepted silently.
                if self.attr.type_ != PERF_TYPE_TRACEPOINT {
                    return Err(FsError::InvalidData);
                }
                let ops = fd::with_table(current_task_id(), |table| {
                    table.get(arg as u32).map(|entry| Arc::clone(&entry.ops))
                })
                .flatten()
                .ok_or(FsError::InvalidData)?;
                let prog = ops
                    .as_any()
                    .and_then(narf_bpf::prog_from_file_ops)
                    .ok_or(FsError::InvalidData)?;
                // An atomic-context program only: the drain holds
                // PERF_EVENT_REGISTRY, so a sleepable program would be
                // awaiting with a lock held (spec §4.4).
                if prog.context() != narf_bpf_verifier::kfunc::Context::Atomic {
                    return Err(FsError::InvalidData);
                }
                // `perf_event_set_bpf_prog` takes only the program types made
                // for a tracepoint, which are the ones whose load asked for
                // CAP_PERFMON.
                if !matches!(
                    prog.linux_prog_type(),
                    None | Some(BPF_PROG_TYPE_RAW_TRACEPOINT | BPF_PROG_TYPE_TRACING)
                ) {
                    return Err(FsError::InvalidData);
                }
                *self.bpf_prog.lock() = Some(prog);
                Ok(0)
            }
            _ => Err(FsError::Unsupported),
        }
    }

    /// The first checks of `perf_mmap`: no `mmap` of a per-task event that
    /// children inherit ("all children writing to the same rb"), and only a
    /// shared one, `if (!(vma->vm_flags & VM_SHARED)) return -EINVAL;`.
    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        const MAP_SHARED: u32 = 0x01;
        if self.inherits_per_task() || flags & MAP_SHARED == 0 {
            return Err(FsError::InvalidData);
        }
        Ok(prot)
    }

    /// [`Self::mmap_shared_backing`] of a writable mapping.
    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        self.mmap_rb(offset, len, PROT_READ | PROT_WRITE)
    }

    /// The ring and its mappings' owner, charged to the caller
    /// ([`perf_mmap`]). Without `PROT_WRITE` a new ring overwrites.
    fn mmap_shared_backing(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        self.mmap_rb(offset, len, prot)
    }

    /// `perf_mmap`: `vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND |
    /// VM_DONTDUMP)` ("Since pinned accounting is per vm we cannot allow
    /// fork() to copy our vma"), `map_range`'s `remap_pfn_range`, which sets
    /// `VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP` ("We map this as a
    /// VM_PFNMAP VMA"), and `perf_mmap_may_split` refusing every split
    /// ("Forbid splitting perf mappings to prevent refcount leaks due to the
    /// resulting non-matching offsets and sizes").
    fn mmap_vm_flags(&self, _offset: u64) -> narf_filesystem::MmapVmFlags {
        narf_filesystem::MmapVmFlags {
            dont_copy: true,
            dont_dump: true,
            dont_expand: true,
            no_split: true,
            io: true,
            pfn_map: true,
        }
    }

    /// What `perf_poll` answers: `EPOLLHUP` once the event's task has gone and
    /// nothing inherits it, or while no ring is attached; `EPOLLERR` for a
    /// pinned event that could not go on; otherwise what `rb->poll` holds.
    ///
    /// This takes nothing and does not sleep. A `poll` that waits on several
    /// files looks at each of them more than once before it returns, and only
    /// what it returns may be taken ([`Self::acknowledge_poll_readiness`]).
    /// The cell follows: another event on the ring may have taken
    /// `rb->poll` since the cell was woken.
    fn poll_readiness(&self) -> u32 {
        self.sync_poll(false)
    }

    /// The `atomic_xchg(&rb->poll, 0)` of `perf_poll`, once a caller gets the
    /// `EPOLLIN`: one for each wakeup of the ring, and not a level. The
    /// records of a wakeup that comes in between are in the ring before the
    /// caller reads it. `EPOLLHUP` and `EPOLLERR` stay.
    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        const TAKEN: u32 = narf_filesystem::POLL_IN | narf_filesystem::POLL_RDNORM;
        if readiness & TAKEN == 0 || self.poll_state().is_some() {
            return 0;
        }
        let Some(ring) = self.poll_rb() else {
            return 0;
        };
        let taken = ring.poll.swap(0, Ordering::AcqRel);
        // The cell keeps what the next poll would see.
        self.sync_poll(false);
        taken
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn readiness(&self) -> Option<&narf_lib::readiness::Readiness> {
        // `event->waitq`: the rings this event is attached to wake it
        // (`ring_buffer_wakeup`), as do its own wakeups (`perf_event_wakeup`).
        Some(&self.readiness)
    }

    /// `perf_fasync`: an `O_ASYNC` subscription joins `event->fasync`.
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        if fd::is_fasync_waiter_id(id) {
            let mut fasync = self.fasync_waiters.lock();
            if !fasync.contains(&id) {
                fasync.push(id);
            }
        }
        Some(self.readiness.arm_persistent(id, interest, waker))
    }

    fn disarm_readiness(&self, task_id: u64) -> bool {
        if fd::is_fasync_waiter_id(task_id) {
            self.fasync_waiters.lock().retain(|&id| id != task_id);
        }
        self.readiness.disarm(task_id);
        true
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// `CAP_PERFMON` (`include/uapi/linux/capability.h`), split out of
/// `CAP_SYS_ADMIN` in Linux 5.8 so perf tooling need not hold total
/// authority; `perfmon_capable()` accepts either.
const CAP_PERFMON: u32 = 38;
const CAP_SYS_ADMIN: u32 = 21;

/// The paranoid half of Linux's `perf_check_permission`
/// (`kernel/events/core.c`), as a pure predicate so the level table is
/// testable without credentials:
///
/// * `perf_allow_kernel`: paranoid > 1 refuses a kernel-inclusive event;
/// * `perf_allow_cpu`: paranoid > 0 refuses a CPU-wide event (no task:
///   `pid == -1`, or a cgroup event, which lives in its CPU's context);
/// * `perf_allow_tracepoint`: paranoid > -1 refuses `PERF_SAMPLE_RAW`.
///
/// `perfmon_capable()` bypasses all three. The ptrace-access half for a
/// named task is checked at the call site, where the target is known.
fn perf_paranoid_denied(
    paranoid: i32,
    perfmon_capable: bool,
    cpu_wide: bool,
    exclude_kernel: bool,
    sample_raw: bool,
) -> bool {
    if perfmon_capable {
        return false;
    }
    (!exclude_kernel && paranoid > 1) || (cpu_wide && paranoid > 0) || (sample_raw && paranoid > -1)
}

/// Whether the samples of an event tell kernel addresses even if it excludes
/// the kernel, so that `perf_event_open` asks for `perf_allow_kernel`: the
/// kernel's part of a call chain, and physical addresses.
fn samples_kernel_addresses(attr: &PerfEventAttr) -> bool {
    (attr.sample_type & PERF_SAMPLE_CALLCHAIN != 0
        && attr.flags & PERF_ATTR_FLAG_EXCLUDE_CALLCHAIN_KERNEL == 0)
        || attr.sample_type & PERF_SAMPLE_PHYS_ADDR != 0
}

pub fn sys_perf_event_open(ctx: &mut dyn TrapContext) {
    let attr_ptr = ctx.args().arg0;
    let pid = ctx.args().arg1 as i32;
    let cpu = ctx.args().arg2 as i32;
    let group_fd = ctx.args().arg3 as i32;
    let flags = ctx.args().arg4;

    // "for future expandability...": PERF_FLAG_ALL.
    if flags
        & !(PERF_FLAG_FD_NO_GROUP
            | PERF_FLAG_FD_OUTPUT
            | PERF_FLAG_PID_CGROUP
            | PERF_FLAG_FD_CLOEXEC)
        != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let cgroup = flags & PERF_FLAG_PID_CGROUP != 0;

    if attr_ptr == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }

    let mut attr = PerfEventAttr::default();

    // We need to read the size first (u32 at offset 4).
    let mut size: u32 = 0;
    // SAFETY: getting mutable slice of local size variable
    let size_slice =
        unsafe { core::slice::from_raw_parts_mut(&mut size as *mut u32 as *mut u8, 4) };

    // SAFETY: `size_slice` is a 4-byte view of the local `size` u32 (live for this
    // call); `attr_ptr` is the user-supplied pointer and was checked non-null above.
    // `copy_from_user` validates the user range and SMAP-brackets the read, so a bad
    // user address yields Err rather than faulting the kernel.
    if unsafe { copy_from_user(size_slice, attr_ptr + 4) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }

    if size == 0 {
        size = PERF_ATTR_SIZE_VER0;
    }

    if !(PERF_ATTR_SIZE_VER0..=4096).contains(&size) {
        ctx.set_return(errno_ret(E2BIG));
        return;
    }

    // Read the attr structure
    let to_read = core::cmp::min(size as usize, core::mem::size_of::<PerfEventAttr>());

    // Since PerfEventAttr has padding/not perfectly transparent, we read bytes
    // SAFETY: `attr` is a live local `PerfEventAttr`; we form a byte view spanning
    // exactly its `size_of` so the slice stays within the object. It is only used as
    // the destination of `copy_from_user` below, which writes at most `to_read` bytes.
    let attr_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            &mut attr as *mut _ as *mut u8,
            core::mem::size_of::<PerfEventAttr>(),
        )
    };

    // SAFETY: `attr_bytes[..to_read]` is a sub-slice of the live `attr` byte view
    // (`to_read <= size_of::<PerfEventAttr>()`); `attr_ptr` is the non-null user
    // pointer. `copy_from_user` validates the user range and SMAP-brackets the read.
    if unsafe { copy_from_user(&mut attr_bytes[..to_read], attr_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }

    // If user passed a larger struct, the extra bytes must be zero
    if size as usize > core::mem::size_of::<PerfEventAttr>() {
        let mut extra_byte: u8 = 0;
        for i in core::mem::size_of::<PerfEventAttr>()..(size as usize) {
            let extra_slice = core::slice::from_mut(&mut extra_byte);
            // SAFETY: `extra_slice` is a 1-byte view of the live local `extra_byte`;
            // `attr_ptr + i` stays within the user-declared `size` window (i < size).
            // `copy_from_user` validates the user range and SMAP-brackets the read.
            if unsafe { copy_from_user(extra_slice, attr_ptr + i as u64) }.is_err() {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
            if extra_byte != 0 {
                ctx.set_return(errno_ret(E2BIG));
                return;
            }
        }
    }

    // `__reserved_3` is the word Linux calls `aux_action`: its low three bits
    // are `aux_start_paused`, `aux_pause` and `aux_resume`, and only the rest
    // is reserved (perf_copy_attr).
    let aux_action = attr.__reserved_3;
    if attr.__reserved_2 != 0
        || aux_action
            & !(PERF_AUX_ACTION_START_PAUSED | PERF_AUX_ACTION_PAUSE | PERF_AUX_ACTION_RESUME)
            != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // "if (attr->sample_type & ~(PERF_SAMPLE_MAX-1)) return -EINVAL;"
    if attr.sample_type & !(PERF_SAMPLE_MAX - 1) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // PERF_FORMAT_MAX.
    if attr.read_format & !PERF_FORMAT_SUPPORTED != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    #[cfg(target_arch = "x86_64")]
    let supported_user_regs = 0x00ff_0fffu64;
    #[cfg(target_arch = "aarch64")]
    let supported_user_regs = (1u64 << 34) - 1;
    if attr.sample_type & PERF_SAMPLE_REGS_USER != 0
        && attr.sample_regs_user & !supported_user_regs != 0
    {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if attr.sample_type & PERF_SAMPLE_REGS_INTR != 0
        && attr.sample_regs_intr & !supported_user_regs != 0
    {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    // "We have __u32 type for the size, but so far we can only use __u16 as
    // maximum due to the header::size type."
    if attr.sample_type & PERF_SAMPLE_STACK_USER != 0
        && (attr.sample_stack_user >= u32::from(u16::MAX) || attr.sample_stack_user & 7 != 0)
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.sample_max_stack == 0 {
        // The field has 16 bits; so has Linux's, which takes the limit as
        // this does.
        attr.sample_max_stack = perf_event_max_stack() as u16;
    }
    // PERF_SAMPLE_CGROUP renders the sampled task's cgroup id captured
    // at sample time; without cgroups it is refused as Linux without
    // CONFIG_CGROUP_PERF refuses it.
    #[cfg(not(feature = "cgroup"))]
    if attr.sample_type & PERF_SAMPLE_CGROUP != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Linux overlays these two fields in a union; requesting both is
    // ambiguous and rejected by the kernel rather than serialized twice.
    if attr.sample_type & PERF_SAMPLE_WEIGHT != 0
        && attr.sample_type & PERF_SAMPLE_WEIGHT_STRUCT != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_INHERIT == 0 && attr.flags & PERF_ATTR_FLAG_INHERIT_THREAD != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_REMOVE_ON_EXEC != 0
        && attr.flags & PERF_ATTR_FLAG_ENABLE_ON_EXEC != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_SIGTRAP != 0 && attr.flags & PERF_ATTR_FLAG_REMOVE_ON_EXEC == 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // perf_event_open, after perf_copy_attr: the sample rate, and a period
    // with its top bit set.
    if attr.flags & PERF_ATTR_FLAG_FREQ != 0 {
        if attr.sample_period_or_freq > max_sample_rate() {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    } else if attr.sample_period_or_freq & (1 << 63) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // "if ((flags & PERF_FLAG_PID_CGROUP) && (pid == -1 || cpu == -1))".
    if cgroup && (pid == -1 || cpu == -1) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    let task = current_task_id();
    // get_unused_fd_flags: the descriptor is reserved once the attr alone has
    // passed, before any lookup, so a caller out of descriptors gets EMFILE
    // ahead of every error below; every return below gives it back
    // (put_unused_fd), and the open installs at this number (fd_install).
    let Some(reservation) = fd::reserve(task) else {
        ctx.set_return(errno_ret(EMFILE));
        return;
    };
    let count_kernel = attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL == 0;
    let count_user = attr.flags & PERF_ATTR_FLAG_EXCLUDE_USER == 0;

    // `pid != -1` names a task (kernel/events/core.c:13910): 0 is current,
    // anything else `find_task_by_vpid(pid)` in the CALLER's pid namespace
    // (`find_lively_task_by_vpid`, :5082) — any thread, a non-leader's tid
    // included, never a raw scheduler TaskId; a miss, including any negative
    // pid other than -1, is -ESRCH. Linux validates `group_fd` (-EBADF, :13893)
    // before this lookup, so a bad group fd outranks a missing task.
    // `target_pid` is the target's OUTER thread-group id, kept for the
    // sample-record rendering below.
    //
    // The event `group_fd` names is the group leader, unless
    // PERF_FLAG_FD_NO_GROUP; with PERF_FLAG_FD_OUTPUT this event's records go
    // to its ring as if by PERF_EVENT_IOC_SET_OUTPUT.
    let group_file = if group_fd != -1 {
        let file =
            fd::with_table(task, |t| t.get(group_fd as u32).map(|e| Arc::clone(&e.ops))).flatten();
        match file {
            Some(file) if as_perf_event(&file).is_some() => Some(file),
            _ => {
                ctx.set_return(errno_ret(EBADF));
                return;
            }
        }
    } else {
        None
    };
    // "if (group_leader->state <= PERF_EVENT_STATE_EXIT) { err = -ENODEV; ...":
    // whatever the flags use the event for.
    if (group_file.as_ref().and_then(as_perf_event))
        .is_some_and(|leader| leader.exited.load(Ordering::Acquire))
    {
        ctx.set_return(errno_ret(ENODEV));
        return;
    }
    // With PERF_FLAG_PID_CGROUP, `pid` is the cgroup's fd and the event has
    // no task.
    let has_task = pid != -1 && !cgroup;
    let (target_task, target_pid) = if cgroup {
        // A cgroup event: a CPU event its cgroup's tasks switch in and out.
        (CGROUP_TARGET, u64::MAX)
    } else if !has_task {
        // A per-CPU event with no task target.
        (u64::MAX, u64::MAX)
    } else {
        let found = if pid == 0 {
            Some(task)
        } else {
            crate::handlers::find_task_by_vpid(task, pid)
        };
        let Some(target) = found else {
            ctx.set_return(errno_ret(ESRCH));
            return;
        };
        (
            target,
            crate::handlers::task_to_pid_raw(target).unwrap_or(target),
        )
    };
    // `find_lively_task_by_vpid` takes a reference on the task.
    let target = if has_task {
        crate::task::task_get_local(target_task)
    } else {
        None
    };
    let output_event = group_file
        .as_ref()
        .filter(|_| flags & PERF_FLAG_FD_OUTPUT != 0)
        .map(Arc::clone);
    let group_file = group_file.filter(|_| flags & PERF_FLAG_FD_NO_GROUP == 0);
    // "if (task && group_leader && group_leader->attr.inherit != attr.inherit)"
    if has_task
        && group_file
            .as_ref()
            .and_then(as_perf_event)
            .is_some_and(|leader| (leader.attr.flags ^ attr.flags) & PERF_ATTR_FLAG_INHERIT != 0)
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `perf_check_permission` (kernel/events/core.c): a named task needs
    // `ptrace_may_access(PTRACE_MODE_READ_REALCRED)`, and the paranoid
    // level gates kernel-inclusive, CPU-wide and raw-sample events for
    // callers without CAP_PERFMON/CAP_SYS_ADMIN. Without this the sysctl
    // was decorative: it was stored and read by kallsyms, but any task
    // could open a system-wide kernel profile. Refusals are EACCES, as
    // Linux's `perf_allow_*` return. This sits after the task/group
    // lookups (a missing task is ESRCH first, as in Linux) and before
    // `perf_event_alloc`'s own validation below.
    //
    // "We must hold exec_update_lock across this and any potential
    // perf_install_in_context() call for this new event to serialize against
    // exec() altering our credentials": until this function returns. EINTR if
    // killed.
    let _update = if has_task {
        match crate::exec_lock::UpdateGuard::share(target_task) {
            Ok(update) => Some(update),
            Err(crate::exec_lock::Interrupted) => {
                ctx.set_return(errno_ret(EINTR));
                return;
            }
        }
    } else {
        None
    };
    if has_task && !crate::handlers::ptrace_may_access(task, target_task) {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    if perf_paranoid_denied(
        narf_filesystem::procfs::sys_kernel::perf_event_paranoid(),
        crate::handlers::capable(CAP_PERFMON) || crate::handlers::capable(CAP_SYS_ADMIN),
        !has_task,
        attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL != 0 && !samples_kernel_addresses(&attr),
        attr.sample_type & PERF_SAMPLE_RAW != 0,
    ) {
        ctx.set_return(errno_ret(EACCES));
        return;
    }
    // perf_event_alloc: the CPU, and a sigtrap event needs a task.
    if cpu != -1 && (cpu < 0 || !narf_lib::smp::is_online(cpu as u32)) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if !has_task && cpu == -1 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_SIGTRAP != 0 && !has_task {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // The event, with what it keeps for each CPU, is charged to the opener's
    // memory cgroup for as long as it exists. That is NARF's own: Linux takes
    // an event from `perf_event_cache` with plain GFP_KERNEL, charged to no
    // cgroup. Without memory it is ENOMEM there too.
    let cpus = narf_lib::smp::cpu_id_bound();
    let has_clock = attr.sample_period_or_freq != 0 && software_clock::is_clock(&attr);
    let footprint = core::mem::size_of::<PerfEventFile>()
        + SchedState::<ArchCounter>::footprint(cpus)
        + if has_clock {
            software_clock::SoftwareClock::footprint(cpus)
        } else {
            0
        };
    let (Some(charge), Some(mut sched_state)) = (
        KernelCharge::current(footprint as u64),
        SchedState::try_new(cpus),
    ) else {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    };
    // What NARF's PMUs cannot do is refused where Linux's `perf_init_event`
    // refuses it, after the lookups above.
    //
    // Every accepted attribute bit must have its Linux meaning. In particular,
    // frequency mode needs a feedback controller and exclude/inherit/metadata
    // bits need scheduler/process integration; ignoring them would fabricate
    // compatibility.
    // `precise_ip` levels 1-2 are admitted: samples render the IP
    // captured at the sample point (constant skid). Level 3
    // (zero skid, PEBS/SPE-only) is refused EOPNOTSUPP, as Linux
    // refuses a precision above `x86_pmu_max_precise`.
    if attr.flags & PERF_ATTR_FLAG_PRECISE_IP_MASK == PERF_ATTR_FLAG_PRECISE_IP_MASK {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if attr.config3 != 0 || attr.config4 != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let unsupported_attr_flags = attr.flags & !PERF_ATTR_IMPLEMENTED;
    if unsupported_attr_flags != 0 {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if attr.sample_period_or_freq != 0
        && (attr.sample_type == 0 || attr.sample_type & !PERF_SAMPLE_SUPPORTED != 0)
    {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_FREQ != 0 && attr.sample_period_or_freq == 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_SAMPLE_ID_ALL != 0
        && attr.sample_type & !PERF_SAMPLE_SUPPORTED != 0
    {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if attr.flags & PERF_ATTR_FLAG_EXCLUDE_KERNEL != 0
        && attr.flags & PERF_ATTR_FLAG_EXCLUDE_USER != 0
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // PERF_TYPE_BREAKPOINT (#4101): validate bp_type/bp_addr/bp_len
    // and the kernel-breakpoint CAP_SYS_ADMIN rule first, so a
    // malformed or unprivileged request gets Linux's EINVAL/EACCES
    // instead of a blanket EOPNOTSUPP. A well-formed, permitted
    // breakpoint is admitted into the per-task DR-slot registry
    // (4 slots, EBUSY beyond); programming DR0-DR3/DBGBVR on
    // context switch and delivering hits remain the hardware
    // remainder, so a breakpoint counts zero until then.
    if attr.type_ == PERF_TYPE_BREAKPOINT {
        // Kernel space: top-half address on both arches (x86_64
        // canonical kernel half, aarch64 TTBR1 half).
        let kernel_addr = attr.bp_addr_or_config1 >> 63 != 0;
        match narf_linux_perf_uapi::validate_breakpoint(
            attr.bp_type,
            attr.bp_addr_or_config1,
            attr.bp_len_or_config2,
            kernel_addr,
            crate::handlers::capable(CAP_SYS_ADMIN),
        ) {
            Ok(()) => {}
            Err(narf_linux_perf_uapi::BreakpointRefusal::Invalid) => {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            Err(narf_linux_perf_uapi::BreakpointRefusal::Permission) => {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
        }
        if breakpoint_program(
            target_task,
            attr.bp_type,
            attr.bp_addr_or_config1,
            attr.bp_len_or_config2,
        )
        .is_none()
        {
            ctx.set_return(errno_ret(EBUSY));
            return;
        }
    }
    // exclude_idle is honoured where idle time is separable: the
    // software clocks (cpu-clock already subtracts halt time,
    // task-clock only runs on-task), the software occurrence
    // counters (no occurrence fires inside a halt), and tracepoints
    // (sample filtering in `accepts_sample_from`). A hardware/raw
    // counter keeps counting through the halt and NARF has no
    // idle sched-out for CPU contexts yet, so those PMUs refuse
    // the flag (EOPNOTSUPP) instead of silently counting idle.
    if attr.flags & PERF_ATTR_FLAG_EXCLUDE_IDLE != 0
        && !matches!(attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT)
    {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    if !is_supported_event(&attr) {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    }
    // Sampling and tracepoint events stage records into per-CPU rings from
    // IRQ context, which cannot allocate them.
    if (attr.type_ == PERF_TYPE_TRACEPOINT || attr.sample_period_or_freq != 0)
        && !ensure_sample_rings()
    {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // The overflow interrupts, and the throttle that stops a whole group in one,
    // know an event by what is kept for its counter.
    if (has_clock || !matches!(attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT))
        && !rate::ensure()
    {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    if attr.type_ == PERF_TYPE_TRACEPOINT {
        ensure_trace_observers();
    }
    // perf_cgroup_connect: `pid` is the fd of a cgroup2 directory, EBADF
    // when it is not one and ENOENT when the cgroup is gone. Without cgroups
    // it is EINVAL, as in Linux built without CONFIG_CGROUP_PERF.
    let cgroup_id = if cgroup {
        match perf_cgroup_connect(pid) {
            Ok(id) => id,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    } else if pid == -1 {
        // Linux takes an event of the CPU into the group of a cgroup event,
        // since both are in the CPU's context. It is scheduled with its leader
        // and so counts what the leader's cgroup does.
        group_file
            .as_ref()
            .and_then(as_perf_event)
            .map_or(0, |leader| leader.cgroup_id)
    } else {
        0
    };
    let names_cgroup = cgroup;
    // An event of the root cgroup is one of its CPU ([`CGROUP_TARGET`]).
    let cgroup = cgroup_id != 0 && cgroup_id != root_cgroup_id();
    let cpu_event = !has_task && !cgroup;
    let target_task = if has_task {
        target_task
    } else if cgroup {
        CGROUP_TARGET
    } else {
        u64::MAX
    };
    let group_leader = if let Some(leader) = group_file {
        let Some(leader_event) = as_perf_event(&leader) else {
            ctx.set_return(errno_ret(EBADF));
            return;
        };
        // "Do not allow a recursive hierarchy (this new sibling becoming part
        // of another group-sibling)".
        //
        // perf_cgroup_connect: "if (group_leader && group_leader->cgrp !=
        // cgrp) ... -EINVAL".
        if !leader_event.is_group_leader()
            || leader_event.target_task() != target_task
            || leader_event.target_cpu != cpu
            || leader_event.cgroup_id != cgroup_id
        {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        // Linux permits these scheduling constraints only on the leader; the
        // complete group inherits them and is scheduled atomically.
        if attr.flags & (PERF_ATTR_FLAG_PINNED | PERF_ATTR_FLAG_EXCLUSIVE) != 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        Some(leader)
    } else {
        None
    };

    // CPU-scoped counters remain physically allocated for the fd lifetime.
    // Enforce exclusive ownership before touching the PMU. A sibling of the
    // exclusive leader belongs to the same atomic group and is the sole
    // exception.
    // A cgroup event is in its CPU's context too.
    if !has_task && !matches!(attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT) {
        let requested_group = group_leader
            .as_ref()
            .and_then(|leader| leader.as_any())
            .and_then(|any| any.downcast_ref::<PerfEventFile>())
            .map(|leader| leader.id);
        let registry = PERF_EVENT_REGISTRY.lock();
        let conflict = registry
            .visible_to(NO_TASK, cpu as usize)
            .filter_map(Weak::upgrade)
            .filter(|event| {
                (event.target_task() == u64::MAX || event.is_cgroup_event())
                    && event.target_cpu == cpu
                    && event.attr.type_ != PERF_TYPE_SOFTWARE
                    && Some(event_group_id(event)) != requested_group
            })
            .any(|event| {
                attr.flags & PERF_ATTR_FLAG_EXCLUSIVE != 0
                    || event.attr.flags & PERF_ATTR_FLAG_EXCLUSIVE != 0
            });
        drop(registry);
        if conflict {
            ctx.set_return(errno_ret(EBUSY));
            return;
        }
    }

    // Resolve a core-PMU event (perf_init_event -> x86_pmu_event_init ->
    // intel_pmu_hw_config) and apply the open-time checks Linux makes once
    // the PMU is known.
    let clock;
    #[cfg(target_arch = "aarch64")]
    {
        clock = match check_event_alloc(&attr, group_leader.as_ref().and_then(as_perf_event)) {
            Ok(clock) => clock,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
    }
    #[cfg(target_arch = "x86_64")]
    let (core_event, pmu_counter) = {
        let resolved = match resolve_core_event(&attr) {
            Some(Ok(event)) => Some(event),
            Some(Err(errno)) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
            None if matches!(
                attr.type_,
                PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT | PERF_TYPE_BREAKPOINT
            ) =>
            {
                None
            }
            None => {
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
        };
        let leader_event = group_leader.as_ref().and_then(as_perf_event);
        if let Err(errno) = check_core_event_open(resolved.as_ref(), &attr, cpu, leader_event) {
            ctx.set_return(errno_ret(errno));
            return;
        }
        clock = match check_event_alloc(&attr, leader_event) {
            Ok(clock) => clock,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
        match resolved {
            // A sampling CPU event keeps the counter it opens with; counting
            // events get counters when their context is scheduled in, so the
            // open neither probes nor reserves one (Linux validates
            // schedulability with a fake cpuc and multiplexes the rest).
            Some(event) if cpu_event && attr.sample_period_or_freq != 0 => {
                match allocate_core_on(cpu as usize, event, count_kernel, count_user) {
                    Ok(counter) => (Some(event), Some(counter)),
                    Err(error) => {
                        ctx.set_return(errno_ret(pmu_open_errno(error)));
                        return;
                    }
                }
            }
            Some(event) => {
                if let Err(errno) =
                    validate_core_event(&event, &attr, cpu, count_kernel, count_user)
                {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
                (Some(event), None)
            }
            None => (None, None),
        }
    };
    // x86_pmu_event_init: `if (READ_ONCE(x86_pmu.attr_rdpmc) &&
    // !(event->hw.flags & PERF_X86_EVENT_LARGE_PEBS))`.
    #[cfg(target_arch = "x86_64")]
    let user_read = core_event.is_some() && rdpmc::mode() != rdpmc::RDPMC_NEVER;
    #[cfg(not(target_arch = "x86_64"))]
    let user_read = false;

    #[cfg(target_arch = "aarch64")]
    let (pmu_event, pmu_counter) = if let Some(event) = aarch_pmu_event(&attr) {
        if !cpu_event {
            // SAFETY: syscall runs at EL1 on the current CPU; probe is released below.
            let probe = match unsafe { event.allocate(count_kernel, count_user) } {
                Ok(counter) => counter,
                Err(error) => {
                    ctx.set_return(errno_ret(pmu_open_errno(error)));
                    return;
                }
            };
            // SAFETY: probe remains live and current-CPU-owned.
            let _ = unsafe { probe.release() };
            (Some(event), None)
        } else {
            // SAFETY: syscall runs at EL1 on the current CPU.
            match unsafe { event.allocate(count_kernel, count_user) } {
                Ok(counter) => (Some(event), Some(counter)),
                Err(error) => {
                    ctx.set_return(errno_ret(pmu_open_errno(error)));
                    return;
                }
            }
        }
    } else if matches!(
        attr.type_,
        PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT | PERF_TYPE_BREAKPOINT
    ) {
        (None, None)
    } else {
        ctx.set_return(errno_ret(EOPNOTSUPP));
        return;
    };

    // perf_event_alloc: get_callchain_buffers, after perf_init_event. With it
    // come the buffers that the event's samples are staged in.
    let callchain_user = if attr.sample_type & PERF_SAMPLE_CALLCHAIN != 0 {
        PerfCallchainUser::new(i32::from(attr.sample_max_stack))
            .map(Some)
            .ok_or(EOVERFLOW)
    } else {
        Ok(None)
    };
    let callchain_user = callchain_user.and_then(|user| {
        if attr.sample_period_or_freq == 0 || callchain::ensure_buffers(Needs::of(&attr)) {
            Ok(user)
        } else {
            Err(ENOMEM)
        }
    });
    let callchain_user = match callchain_user {
        Ok(user) => user,
        Err(errno) => {
            if let Some(counter) = pmu_counter {
                #[cfg(target_arch = "x86_64")]
                release_pmu_on(counter);
                #[cfg(target_arch = "aarch64")]
                {
                    // SAFETY: open still exclusively owns this current-CPU allocation.
                    let _ = unsafe { counter.release() };
                }
            }
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    #[cfg(target_arch = "x86_64")]
    let sample_period = if attr.sample_period_or_freq != 0 {
        if software_clock::is_clock(&attr) {
            if !narf_time::hrtimer::arm_callback_installed() {
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            software_clock::period(&attr)
        } else if let Some(core) = core_event {
            // An event with a frequency starts with the period 1 and finds its
            // own from there. x86_pmu_hw_config: "if (left >
            // event->attr.sample_period) return -EINVAL;".
            let period = if attr.flags & PERF_ATTR_FLAG_FREQ != 0 {
                1
            } else {
                attr.sample_period_or_freq
            };
            if attr.flags & PERF_ATTR_FLAG_FREQ == 0
                && narf_arch::x86_64::pmu::check_sample_period(&core.hw, period).is_err()
            {
                if let Some(counter) = pmu_counter {
                    release_pmu_on(counter);
                }
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
            // Validate on a CPU whose PMU counts the event: on a hybrid part
            // the opener may sit on the other core type.
            let Some(route_cpu) = pmu_counter
                .map(|counter| counter.cpu as usize)
                .or_else(|| validation_cpu(&core.cpus))
            else {
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            };
            if ensure_pmi_route_on(route_cpu).is_err() {
                if let Some(counter) = pmu_counter {
                    release_pmu_on(counter);
                }
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            let validation_counter;
            let counter = if let Some(counter) = pmu_counter.as_ref() {
                counter
            } else {
                // Task-scoped counters are allocated on switch-in, but validate
                // overflow support and the requested period synchronously.
                validation_counter =
                    match allocate_core_on(route_cpu, core, count_kernel, count_user) {
                        Ok(counter) => counter,
                        Err(_) => {
                            ctx.set_return(errno_ret(EOPNOTSUPP));
                            return;
                        }
                    };
                &validation_counter
            };
            // Long enough not to overflow before the counter is paused again.
            let probe = narf_arch::x86_64::pmu::SamplePeriod::new(0x7fff_ffff);
            let armed = arm_pmu_on(*counter, probe);
            if armed.is_err() {
                release_pmu_on(*counter);
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            let _ = pause_pmu_on(*counter);
            if pmu_counter.is_none() {
                release_pmu_on(*counter);
            }
            period
        } else if (attr.type_ == PERF_TYPE_SOFTWARE && attr.config == PERF_COUNT_SW_DUMMY)
            || attr.type_ == PERF_TYPE_TRACEPOINT
            || attr.type_ == PERF_TYPE_BREAKPOINT
        {
            attr.sample_period_or_freq
        } else {
            ctx.set_return(errno_ret(EOPNOTSUPP));
            return;
        }
    } else {
        0
    };

    #[cfg(target_arch = "aarch64")]
    let sample_period = if attr.sample_period_or_freq != 0 {
        if software_clock::is_clock(&attr) {
            if !narf_time::hrtimer::arm_callback_installed() {
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            software_clock::period(&attr)
        } else if (attr.type_ == PERF_TYPE_SOFTWARE && attr.config == PERF_COUNT_SW_DUMMY)
            || attr.type_ == PERF_TYPE_TRACEPOINT
            || attr.type_ == PERF_TYPE_BREAKPOINT
        {
            // No counter overflows for these: a dummy event carries only
            // sideband and directly emitted records, as on x86_64 above.
            attr.sample_period_or_freq
        } else {
            if pmu_event.is_none() || ensure_pmi_route().is_err() {
                if let Some(counter) = pmu_counter {
                    // SAFETY: open still exclusively owns this current-CPU allocation.
                    let _ = unsafe { counter.release() };
                }
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            let validation;
            let counter = if let Some(counter) = pmu_counter.as_ref() {
                counter
            } else {
                // SAFETY: syscall runs at EL1 on the current CPU.
                validation = match unsafe { pmu_event.unwrap().allocate(count_kernel, count_user) }
                {
                    Ok(counter) => counter,
                    Err(_) => {
                        ctx.set_return(errno_ret(EOPNOTSUPP));
                        return;
                    }
                };
                &validation
            };
            let period = if attr.flags & PERF_ATTR_FLAG_FREQ != 0 {
                // As on x86_64, the frequency control finds the period.
                1
            } else {
                attr.sample_period_or_freq
            };
            // SAFETY: open owns this current-CPU counter and the PMU PPI is routed.
            let arm_failed = unsafe { (*counter).arm(period) }.is_err();
            if counter.sample_slot() >= 8 || arm_failed {
                if pmu_counter.is_none() {
                    // SAFETY: validation counter remains live and current-CPU-owned.
                    let _ = unsafe { (*counter).release() };
                }
                ctx.set_return(errno_ret(EOPNOTSUPP));
                return;
            }
            // SAFETY: the live current-CPU counter remains owned by this open path.
            let _ = unsafe { (*counter).pause() };
            if pmu_counter.is_none() {
                // SAFETY: validation counter remains live and current-CPU-owned.
                let _ = unsafe { (*counter).release() };
            }
            period
        }
    } else {
        0
    };

    // Allocate an fd
    if sample_period != 0 {
        ensure_sample_drain_task();
    }
    if cgroup || !matches!(attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT) {
        // The mux timers fire on named CPUs from contexts that may not
        // allocate; their hrtimer bases are created here.
        prepare_mux_timers();
    }
    let cloexec = flags & PERF_FLAG_FD_CLOEXEC != 0;
    let install_flags = if cloexec { fd::FD_CLOEXEC } else { 0 };

    let group_id = group_leader
        .as_ref()
        .and_then(as_perf_event)
        .map(|leader| leader.id);
    let sample_frequency = if attr.flags & PERF_ATTR_FLAG_FREQ != 0 && !has_clock {
        attr.sample_period_or_freq
    } else {
        0
    };
    // A group member is scheduled only through its leader, but its own
    // disabled bit still decides whether it starts enabled: the CLI
    // opens metric siblings disabled=0 and enables only the leader
    // (see `sched::initially_enabled`).
    let initially_enabled = sched::initially_enabled(
        attr.flags & PERF_ATTR_FLAG_DISABLED != 0,
        group_leader.is_none(),
        // Slot-ness is decided on the constructed file below; a member
        // that is not a slot event must not start enabled, and that is
        // known here from the type and whether open kept a counter.
        !matches!(attr.type_, PERF_TYPE_SOFTWARE | PERF_TYPE_TRACEPOINT)
            && (has_task || pmu_counter.is_none()),
    );
    if has_task && attr.flags & PERF_ATTR_FLAG_INHERIT != 0 {
        sched_state.tasks = sched::TaskCounts::of(target_task, software_clock::is_clock(&attr));
    }
    let id = NEXT_PERF_EVENT_ID.fetch_add(1, Ordering::Relaxed);
    let software_clock = if has_clock {
        // A cgroup event's clock keeps one interval, as a CPU event's.
        let key = if cgroup { u64::MAX } else { target_task };
        let Some(clock) =
            software_clock::SoftwareClock::try_new(id, group_id.unwrap_or(id), key, &attr, cpus)
        else {
            // A clock is a software event: it holds no counter to give back.
            ctx.set_return(errno_ret(ENOMEM));
            return;
        };
        Some(clock)
    } else {
        None
    };
    // Before the event exists: its Drop takes it back.
    if attr.type_ == PERF_TYPE_TRACEPOINT && clock == PerfClock::Monotonic {
        MONOTONIC_TRACE_EVENTS.fetch_add(1, Ordering::Relaxed);
    }
    let file = Arc::try_new(PerfEventFile {
        attr,
        _charge: charge,
        callchain_user,
        id,
        target_task: AtomicU64::new(target_task),
        target_pid,
        target_cpu: cpu,
        cgroup_id,
        cpu_time: cgroup && !names_cgroup,
        inherited_tasks: IrqSafeSpinLock::new(InheritedTaskState {
            live: Vec::new(),
            retired_software_ns: 0,
            target_software_retired: false,
        }),
        lifecycle: IrqSafeSpinLock::new(()),
        enabled: AtomicBool::new(false),
        scheduling_error: AtomicBool::new(false),
        count_base: AtomicU64::new(0),
        count_accumulated: AtomicU64::new(0),
        sched: IrqSafeSpinLock::new(sched_state),
        multiplex_cursor: AtomicUsize::new(0),
        registered: AtomicBool::new(false),
        lost_samples: AtomicU64::new(0),
        clock,
        pending_kill: AtomicU8::new(0),
        exited: AtomicBool::new(false),
        pending_wakeup: AtomicBool::new(false),
        refresh_limit: AtomicU32::new(0),
        fasync_waiters: IrqSafeSpinLock::new(Vec::new()),
        // No ring yet: `perf_poll` reports EPOLLHUP.
        readiness: Arc::new(narf_lib::readiness::Readiness::new(
            narf_filesystem::POLL_HUP,
        )),
        sample_period: AtomicU64::new(sample_period),
        sample_period_left: AtomicU64::new(sample_period),
        period_reset: AtomicBool::new(false),
        #[cfg(target_arch = "x86_64")]
        running_period: AtomicU64::new(sample_period),
        last_sample_period: AtomicU64::new(sample_period),
        sample_frequency: AtomicU64::new(sample_frequency),
        rate: rate::EventRate::new(),
        trace_meter: IrqSafeSpinLock::new(rate::TraceMeter::new(sample_period, sample_frequency)),
        enabled_at: AtomicU64::new(0),
        disabled_at: AtomicU64::new(0),
        software_clock,
        #[cfg(target_arch = "x86_64")]
        core_event,
        user_read,
        #[cfg(target_arch = "x86_64")]
        topdown_group: AtomicBool::new(false),
        #[cfg(target_arch = "x86_64")]
        topdown_saved: IrqSafeSpinLock::new((0, 0)),
        bpf_prog: IrqSafeSpinLock::new(None),
        mmap_seq: AtomicU32::new(0),
        mmap: perf_mmap::new_slot(),
        output_target: IrqSafeSpinLock::new(None),
        group_members: IrqSafeSpinLock::new(Vec::new()),
        _group_leader: group_leader.clone(),
        group_detached: AtomicBool::new(false),
        enable_on_exec: AtomicBool::new(attr.flags & PERF_ATTR_FLAG_ENABLE_ON_EXEC != 0),
        #[cfg(target_arch = "x86_64")]
        pmu_counter,
        #[cfg(target_arch = "aarch64")]
        pmu_counter,
        #[cfg(target_arch = "aarch64")]
        pmu_event,
    });
    let Ok(file) = file else {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    };
    // PERF_FLAG_FD_OUTPUT: perf_event_set_output(event, output_event), before
    // the event is installed.
    if let Some(output) = output_event {
        if file.set_output(Some(output)).is_err() {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    }
    let ops: Arc<dyn FileOps> = file.clone();
    {
        let mut registry = PERF_EVENT_REGISTRY.lock();
        // Groups grow under the registry lock only.
        if group_leader
            .as_ref()
            .and_then(as_perf_event)
            .is_some_and(|leader| !leader.group_read_fits(file.attr.read_format))
        {
            ctx.set_return(errno_ret(E2BIG));
            return;
        }
        // The leader's task may have exited since the look above.
        if group_leader
            .as_ref()
            .and_then(as_perf_event)
            .is_some_and(|leader| leader.exited.load(Ordering::Acquire))
        {
            ctx.set_return(errno_ret(ENODEV));
            return;
        }
        // Publish registry membership and the fast-path gate as one serialized
        // transition. A sideband hook either sees zero events, or blocks on the
        // registry until this event is fully enabled and group-linked.
        publish_perf_event(&mut registry, &file);
        // find_get_context: "If it has already passed perf_event_exit_task(), we
        // must see PF_EXITING": ESRCH. `exit_task` marks the task and then looks
        // for its events; here the event is published and then the mark is read.
        core::sync::atomic::fence(Ordering::SeqCst);
        let exited = match &target {
            Some(target) => target.perf_exited.load(Ordering::SeqCst),
            // It was gone before there was a reference to take.
            None => has_task && pid != 0 && !target_is_known(task, pid, target_task),
        };
        if exited {
            if unpublish_perf_event(&file) {
                registry.remove(&file);
            }
            ctx.set_return(errno_ret(ESRCH));
            return;
        }
        if let Some(leader) = &group_leader {
            if let Some(event) = leader
                .as_any()
                .and_then(|any| any.downcast_ref::<PerfEventFile>())
            {
                event.add_group_member(&ops);
                // intel_pmu_hw_config: only once the slots leader has a
                // metric sibling does it need the TopDown read path
                // (PERF_X86_EVENT_TOPDOWN on leader and metric).
                #[cfg(target_arch = "x86_64")]
                if file.is_metric_event() {
                    event.topdown_group.store(true, Ordering::Release);
                }
            }
        }
        if initially_enabled {
            file.enable();
        }
    }
    // fd_install. Only a table that went away with the reservation refuses
    // it; the event, and with it the counter it owns, goes when `file` does.
    match reservation.install(FdEntry {
        ops,
        offset: 0,
        flags: install_flags,
        // Linux creates the perf anon inode with O_RDWR. perf record/top
        // map the sample ring MAP_SHARED|PROT_WRITE to advance data_tail.
        status_flags: crate::fd::O_RDWR,
    }) {
        Some(fd_num) => ctx.set_return(SyscallReturn::ok(fd_num as u64)),
        None => ctx.set_return(errno_ret(EMFILE)),
    }
}

/// Whether `pid` still names `target` to the task `caller`.
fn target_is_known(caller: u64, pid: i32, target: u64) -> bool {
    crate::handlers::find_task_by_vpid(caller, pid) == Some(target)
}

/// Linux `perf_init_event` for the core PMUs: route the attr to `cpu`,
/// `cpu_core` or `cpu_atom` (a hardware or cache config's extended type in
/// bits 63:32, or the PMU's own type for a raw event), then resolve the
/// config on that PMU (`x86_pmu_event_init` -> `x86_pmu_hw_config` /
/// `set_ext_hw_attr` / `intel_pmu_hw_config`). `None`: not a core-PMU
/// event. With no PMU at all the event is `-ENODEV`, which perf's
/// `evsel__fallback` turns into cpu-clock.
#[cfg(target_arch = "x86_64")]
fn resolve_core_event(attr: &PerfEventAttr) -> Option<Result<CoreEvent, i64>> {
    use narf_arch::x86_64::pmu_events::{resolve_cache, resolve_hardware, resolve_raw};
    use narf_arch::x86_64::pmu_hybrid::topology;
    let topo = topology();
    let routed = topo.route(attr.type_, attr.config)?;
    if narf_arch::x86_64::pmu::detect().is_none() {
        return Some(Err(ENODEV));
    }
    let (pmu, config) = match routed {
        Ok(routed) => routed,
        Err(error) => return Some(Err(sched::resolve_errno(error))),
    };
    // The per-PMU tables (Intel per uarch and core type, AMD per family).
    let resolved = match attr.type_ {
        PERF_TYPE_HARDWARE => resolve_hardware(pmu, config),
        PERF_TYPE_HW_CACHE => resolve_cache(pmu, config),
        _ => resolve_raw(pmu, config, attr.bp_addr_or_config1, attr.bp_len_or_config2),
    };
    Some(
        resolved
            .map(|hw| CoreEvent {
                pmu,
                cpus: topo.cpus_of(pmu),
                class: hw.class,
                hw,
            })
            .map_err(sched::resolve_errno),
    )
}

/// `resolve_core_event` as an errno: `None` for a non-core type, `Some(0)`
/// for a resolved event.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
pub(crate) fn resolve_core_errno_for_test(attr: &PerfEventAttr) -> Option<i64> {
    resolve_core_event(attr).map(|resolved| resolved.err().unwrap_or(0))
}

/// Linux `validate_event`: an event that cannot be scheduled even on an
/// otherwise empty PMU of its type (a constraint no counter satisfies, an
/// extra register that faults) is `-EINVAL` at open. NARF asks the counter
/// layer on a CPU of the event's PMU (the bound CPU, or this CPU or the first
/// covered one) and releases the counter at once. A busy PMU is not a
/// failure: the event multiplexes. A metric event is validated with its
/// group when the group is scheduled (`validate_group`), and a sampling
/// event by the period validation that follows.
#[cfg(target_arch = "x86_64")]
fn validate_core_event(
    event: &CoreEvent,
    attr: &PerfEventAttr,
    cpu: i32,
    count_kernel: bool,
    count_user: bool,
) -> Result<(), i64> {
    use narf_arch::x86_64::pmu::PmuError;
    use narf_arch::x86_64::pmu_hybrid::CounterClass;
    if matches!(event.class, CounterClass::Metric(_)) || attr.sample_period_or_freq != 0 {
        return Ok(());
    }
    let target = if cpu >= 0 {
        Some(cpu as usize)
    } else {
        validation_cpu(&event.cpus)
    };
    let Some(target) = target else {
        return Ok(());
    };
    match allocate_core_on(target, *event, count_kernel, count_user) {
        Ok(counter) => {
            release_pmu_on(counter);
            Ok(())
        }
        Err(PmuError::UnsupportedEvent) => Err(EINVAL),
        // NoFreeCounter: busy, multiplexed later. NoPmu here means the
        // cross-CPU call itself was unavailable; detect() already found a
        // PMU, so the event is not rejected for it.
        Err(PmuError::NoFreeCounter | PmuError::NoPmu) => Ok(()),
    }
}

/// The open-time checks Linux makes once the PMU is known: a CPU-bound
/// event must name a CPU of its PMU (`x86_pmu_event_init`, `-ENOENT`); a
/// group may not mix hardware events of different PMUs (perf_event_open and
/// `validate_group`, `-EINVAL`); topdown metric events need a non-sampling
/// slots leader and may not sample (`intel_pmu_hw_config`, `-EINVAL`).
#[cfg(target_arch = "x86_64")]
fn check_core_event_open(
    event: Option<&CoreEvent>,
    attr: &PerfEventAttr,
    cpu: i32,
    leader: Option<&PerfEventFile>,
) -> Result<(), i64> {
    let Some(event) = event else {
        return Ok(());
    };
    let topo = narf_arch::x86_64::pmu_hybrid::topology();
    sched::check_event_cpu(&topo, event.pmu, cpu)?;
    if let Some(leader) = leader {
        let members = leader.member_files();
        let group = sched::group_pmu(
            core::iter::once(leader.core_event.map(|core| core.pmu)).chain(
                members
                    .iter()
                    .map(|file| as_perf_event(file).and_then(|m| m.core_event.map(|c| c.pmu))),
            ),
        );
        sched::check_group_pmu(group, Some(event.pmu))?;
    }
    sched::check_topdown(
        event.class,
        attr.sample_period_or_freq != 0,
        leader.map(|leader| {
            (
                leader.core_event.map(|core| core.class),
                leader.sample_period.load(Ordering::Acquire) != 0,
            )
        }),
    )
}

/// Linux `armv8_pmuv3_perf_map` (arch/arm64/kernel/perf_event.c): the
/// generic hardware ids on the architectural PMUv3 events. Ref-cycles
/// has no entry (unsupported). Event codes: INST_RETIRED 0x08,
/// L1D_CACHE 0x04, L1D_CACHE_REFILL 0x03, PC_WRITE_RETIRED 0x0c,
/// BR_MIS_PRED 0x10, BUS_CYCLES 0x1d, STALL_FRONTEND 0x23,
/// STALL_BACKEND 0x24.
#[cfg(target_arch = "aarch64")]
const ARMV8_PMUV3_PERF_MAP: [Option<u16>; 10] = [
    None,       // cpu-cycles: the dedicated cycle counter
    Some(0x08), // instructions
    Some(0x04), // cache-references
    Some(0x03), // cache-misses
    Some(0x0c), // branch-instructions
    Some(0x10), // branch-misses
    Some(0x1d), // bus-cycles
    Some(0x23), // stalled-cycles-frontend
    Some(0x24), // stalled-cycles-backend
    None,       // ref-cycles: no PMUv3 mapping
];

/// Linux `armv8_pmuv3_perf_cache_map`: [type][op][result], rows L1D,
/// L1I, LL, DTLB, ITLB, BPU, NODE; `None` is unsupported
/// (`PERF_CACHE_MAP_ALL_UNSUPPORTED` default). L1I_CACHE 0x14,
/// L1I_CACHE_REFILL 0x01, L1D_TLB 0x25, L1D_TLB_REFILL 0x05,
/// L1I_TLB 0x26, L1I_TLB_REFILL 0x02, BR_PRED 0x12, BR_MIS_PRED 0x10.
/// Per-core maps (A53/A57/Thunder/Vulcan) differ in the impdef rows;
/// NARF has no MIDR-based PMU selection yet, so the architectural map
/// is the one used, as Linux does for an unknown PMUv3 part.
#[cfg(target_arch = "aarch64")]
const ARMV8_PMUV3_PERF_CACHE_MAP: [[[Option<u16>; 2]; 3]; 7] = [
    // L1D
    [
        [Some(0x04), Some(0x03)],
        [Some(0x04), Some(0x03)],
        [None, None],
    ],
    // L1I
    [[Some(0x14), Some(0x01)], [None, None], [None, None]],
    // LL
    [[None, None], [None, None], [None, None]],
    // DTLB
    [[Some(0x25), Some(0x05)], [None, None], [None, None]],
    // ITLB
    [[Some(0x26), Some(0x02)], [None, None], [None, None]],
    // BPU
    [
        [Some(0x12), Some(0x10)],
        [Some(0x12), Some(0x10)],
        [None, None],
    ],
    // NODE
    [[None, None], [None, None], [None, None]],
];

#[cfg(target_arch = "aarch64")]
fn aarch_pmu_event(attr: &PerfEventAttr) -> Option<AarchPmuEvent> {
    let event = match attr.type_ {
        PERF_TYPE_HARDWARE => {
            if attr.config == PERF_COUNT_HW_CPU_CYCLES {
                return Some(AarchPmuEvent::Cycle);
            }
            // Keep the named ids referenced so the map order above is
            // checked against the uapi values at compile time.
            const _: () = assert!(
                PERF_COUNT_HW_INSTRUCTIONS == 1
                    && PERF_COUNT_HW_CACHE_REFERENCES == 2
                    && PERF_COUNT_HW_CACHE_MISSES == 3
                    && PERF_COUNT_HW_BRANCH_INSTRUCTIONS == 4
                    && PERF_COUNT_HW_BRANCH_MISSES == 5
                    && PERF_COUNT_HW_BUS_CYCLES == 6
                    && PERF_COUNT_HW_STALLED_CYCLES_FRONTEND == 7
                    && PERF_COUNT_HW_STALLED_CYCLES_BACKEND == 8
            );
            ARMV8_PMUV3_PERF_MAP.get(attr.config as usize).copied()??
        }
        PERF_TYPE_HW_CACHE => {
            let (ty, op, result) = (
                (attr.config & 0xff) as usize,
                ((attr.config >> 8) & 0xff) as usize,
                ((attr.config >> 16) & 0xff) as usize,
            );
            ARMV8_PMUV3_PERF_CACHE_MAP
                .get(ty)?
                .get(op)?
                .get(result)
                .copied()??
        }
        PERF_TYPE_RAW if attr.config <= u16::MAX as u64 => attr.config as u16,
        _ => return None,
    };
    narf_arch::aarch64::pmu::event_supported(event).then_some(AarchPmuEvent::Programmable(event))
}

/// `event->clock`: what the times in this event's records are read from.
/// `perf_event_alloc` gives every event `local_clock`; `use_clockid` picks
/// another with `perf_event_set_clock`. Two events have the same clock only
/// if Linux would give them the same function: `CLOCK_MONOTONIC_RAW`
/// (`ktime_get_raw_fast_ns`) is not the default (`local_clock`), though NARF
/// reads both from the counter at its calibrated rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PerfClock {
    Local,
    Monotonic,
    MonotonicRaw,
    Realtime,
    Boottime,
    Tai,
}

impl PerfClock {
    /// `perf_event_set_clock` for `attr`: `EINVAL` for a clock Linux does not
    /// offer, or for one that is not NMI-safe on a PMU without
    /// `PERF_PMU_CAP_NO_NMI`. Of NARF's PMUs only the software ones
    /// (`perf_swevent`, `perf_cpu_clock`, `perf_task_clock`) have it; the
    /// core PMUs and the tracepoint PMU do not.
    fn for_event(attr: &PerfEventAttr) -> Result<Self, i64> {
        if attr.flags & PERF_ATTR_FLAG_USE_CLOCKID == 0 {
            return Ok(Self::Local);
        }
        let (clock, nmi_safe) = match attr.clockid {
            1 => (Self::Monotonic, true),
            4 => (Self::MonotonicRaw, true),
            0 => (Self::Realtime, false),
            7 => (Self::Boottime, false),
            11 => (Self::Tai, false),
            _ => return Err(EINVAL),
        };
        if !nmi_safe && attr.type_ != PERF_TYPE_SOFTWARE {
            return Err(EINVAL);
        }
        Ok(clock)
    }

    /// `perf_event_clock`, read now. Safe in any context the clock is
    /// allowed in: the NMI-safe ones anywhere, the others where a software
    /// event's record is made.
    fn now(self) -> u64 {
        match self {
            // NARF's `local_clock` is CLOCK_MONOTONIC_RAW's clock.
            Self::Local | Self::MonotonicRaw => narf_time::local_clock(),
            // ktime_get_mono_fast_ns
            Self::Monotonic => narf_time::monotonic_ns(),
            // ktime_get_boottime_ns
            Self::Boottime => narf_time::boottime_ns(),
            // ktime_get_real_ns, ktime_get_clocktai_ns
            Self::Realtime | Self::Tai => {
                let wall = narf_time::now_wall();
                let tai = if self == Self::Tai {
                    i64::from(narf_time::hrtimer::tai_offset_secs())
                } else {
                    0
                };
                (wall.secs.saturating_add(tai) as i128 * 1_000_000_000 + i128::from(wall.nanos))
                    as u64
            }
        }
    }

    /// Whether this clock is read from the counter that every staged sample
    /// already carries the time of (`PendingSample::time`).
    fn is_counter_clock(self) -> bool {
        matches!(self, Self::Local | Self::MonotonicRaw)
    }
}

/// What `perf_event_open` checks once it knows the PMU, after the task: the
/// AUX checks of `perf_event_alloc` and `perf_get_aux_event`, then
/// `perf_event_set_clock` and "All events in a group should have the same
/// clock". Returns the event's clock.
///
/// No NARF PMU has an AUX area, `PERF_PMU_CAP_AUX_OUTPUT` or
/// `PERF_PMU_CAP_AUX_PAUSE`: `aux_output` and `aux_start_paused` are
/// `EOPNOTSUPP` (perf_event_alloc), and an event that needs an AUX event
/// (`aux_sample_size`, `aux_pause`, `aux_resume`) finds none, `EINVAL`
/// (perf_get_aux_event), as does `aux_pause` with `aux_resume`.
fn check_event_alloc(
    attr: &PerfEventAttr,
    leader: Option<&PerfEventFile>,
) -> Result<PerfClock, i64> {
    let aux_action = attr.__reserved_3;
    if attr.flags & PERF_ATTR_FLAG_AUX_OUTPUT != 0 {
        return Err(EOPNOTSUPP);
    }
    if aux_action & PERF_AUX_ACTION_PAUSE != 0 && aux_action & PERF_AUX_ACTION_RESUME != 0 {
        return Err(EINVAL);
    }
    if aux_action & PERF_AUX_ACTION_START_PAUSED != 0 {
        return Err(EOPNOTSUPP);
    }
    // "We do not support PERF_SAMPLE_READ on inherited events unless
    // PERF_SAMPLE_TID is also selected, which allows inherited events to collect
    // per-thread samples."
    if attr.flags & PERF_ATTR_FLAG_INHERIT != 0
        && attr.sample_type & (PERF_SAMPLE_READ | PERF_SAMPLE_TID) == PERF_SAMPLE_READ
    {
        return Err(EINVAL);
    }
    let clock = PerfClock::for_event(attr)?;
    if attr.aux_sample_size != 0
        || aux_action & (PERF_AUX_ACTION_PAUSE | PERF_AUX_ACTION_RESUME) != 0
    {
        return Err(EINVAL);
    }
    if leader.is_some_and(|leader| leader.clock != clock) {
        return Err(EINVAL);
    }
    Ok(clock)
}

/// Per-task debug-register slot registry for PERF_TYPE_BREAKPOINT
/// (#4101): 4 slots per task (DR0-DR3 / DBGBVR0-3). Allocation is
/// the admission gate; context-switch programming of the registers
/// and hit delivery are the hardware remainder.
static BREAKPOINT_SLOTS: IrqSafeSpinLock<Vec<(u64, u8)>> = IrqSafeSpinLock::new(Vec::new());

fn breakpoint_slot_alloc(task: u64) -> Option<u8> {
    let mut g = BREAKPOINT_SLOTS.lock();
    let used: Vec<u8> = g
        .iter()
        .filter(|(t, _)| *t == task)
        .map(|(_, slot)| *slot)
        .collect();
    let slot = (0..4u8).find(|slot| !used.contains(slot))?;
    g.push((task, slot));
    Some(slot)
}

fn breakpoint_slot_release(task: u64) {
    let mut g = BREAKPOINT_SLOTS.lock();
    if let Some(at) = g.iter().rposition(|(t, _)| *t == task) {
        g.remove(at);
    }
}

/// Programmed debug-register state for one task (DR0-DR3 + DR7
/// encoding on x86, DBGBVR/DBGBCR pairs on aarch64), computed at
/// breakpoint open and applied on context switch by the arch
/// hook. `dr7` follows Intel SDM: L0-L3 enable bits, RW0-RW3
/// (00 exec, 01 write, 11 read/write), LEN0-LEN3.
#[derive(Clone, Copy, Debug, Default)]
pub struct BreakpointRegs {
    pub addr: [u64; 4],
    pub dr7: u64,
}

static BREAKPOINT_REGS: IrqSafeSpinLock<Vec<(u64, BreakpointRegs)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Record a breakpoint into the task's DR image; returns the slot.
pub fn breakpoint_program(task: u64, bp_type: u32, addr: u64, len: u64) -> Option<u8> {
    let slot = breakpoint_slot_alloc(task)?;
    let rw: u64 = match bp_type {
        1 => 0b00, // HW_BREAKPOINT_X
        2 => 0b01, // HW_BREAKPOINT_W
        _ => 0b11, // HW_BREAKPOINT_RW / R
    };
    let len_enc: u64 = match len {
        1 => 0b00,
        2 => 0b01,
        8 => 0b10,
        _ => 0b11,
    };
    let mut g = BREAKPOINT_REGS.lock();
    let regs = match g.iter_mut().find(|(t, _)| *t == task) {
        Some((_, regs)) => regs,
        None => {
            g.push((task, BreakpointRegs::default()));
            &mut g.last_mut().unwrap().1
        }
    };
    regs.addr[slot as usize] = addr;
    let shift = 16 + u64::from(slot) * 4;
    regs.dr7 |= 1 << (u64::from(slot) * 2);
    regs.dr7 |= rw << shift;
    regs.dr7 |= len_enc << (shift + 2);
    Some(slot)
}

/// The DR image to load for `task` on context switch.
pub fn breakpoint_regs_for(task: u64) -> Option<BreakpointRegs> {
    BREAKPOINT_REGS
        .lock()
        .iter()
        .find(|(t, _)| *t == task)
        .map(|(_, regs)| *regs)
}

fn is_supported_event(attr: &PerfEventAttr) -> bool {
    match attr.type_ {
        // PERF_TYPE_HARDWARE, PERF_TYPE_HW_CACHE, PERF_TYPE_RAW and the
        // dynamic type of `cpu_atom`: the core PMUs. Which configs they
        // count, and the errno for one they do not, is decided by
        // `resolve_core_event` per PMU, as perf_init_event does.
        #[cfg(target_arch = "x86_64")]
        PERF_TYPE_HARDWARE | PERF_TYPE_HW_CACHE | PERF_TYPE_RAW => true,
        #[cfg(target_arch = "x86_64")]
        type_
            if narf_arch::x86_64::pmu_hybrid::topology()
                .pmu_by_type(type_)
                .is_some() =>
        {
            true
        }
        #[cfg(target_arch = "aarch64")]
        PERF_TYPE_HARDWARE | PERF_TYPE_RAW => aarch_pmu_event(attr).is_some(),
        // PERF_TYPE_SOFTWARE
        PERF_TYPE_SOFTWARE => match attr.config {
            // Implemented: exact scheduler accounting (cpu/task clocks), the
            // dummy event whose specified count is exactly zero, and the seven
            // real software counters (`narf_lib::perf` per-CPU counters for
            // CPU-wide events, direct `count_accumulated` bumps for
            // task-bound ones — see `note_task_sw_event`).
            PERF_COUNT_SW_DUMMY
            | PERF_COUNT_SW_CPU_CLOCK
            | PERF_COUNT_SW_TASK_CLOCK
            | PERF_COUNT_SW_PAGE_FAULTS
            | PERF_COUNT_SW_CONTEXT_SWITCHES
            | PERF_COUNT_SW_CPU_MIGRATIONS
            | PERF_COUNT_SW_PAGE_FAULTS_MIN
            | PERF_COUNT_SW_PAGE_FAULTS_MAJ
            | PERF_COUNT_SW_ALIGNMENT_FAULTS
            | PERF_COUNT_SW_CGROUP_SWITCHES => true,
            // Recognized but uncounted, and never estimated or silently zero:
            // `EMULATION_FAULTS` has no countable source in the tree (no
            // instruction-emulation path: no vsyscall emulation on x86, no
            // undefined-instruction/MRS emulation on aarch64), and
            // `BPF_OUTPUT` is not a counter at all — it is the sink for
            // `bpf_perf_event_output()`, which has no helper and no
            // PERF_EVENT_ARRAY map type in the tree yet. The open site
            // declines these as EOPNOTSUPP.
            PERF_COUNT_SW_EMULATION_FAULTS | PERF_COUNT_SW_BPF_OUTPUT => false,
            _ => false,
        },
        PERF_TYPE_TRACEPOINT => attr.config != 0,
        // PERF_TYPE_BREAKPOINT: validated at the open site
        // (bp_type/addr/len + CAP_SYS_ADMIN for kernel addrs) and
        // admitted into the DR-slot registry there.
        PERF_TYPE_BREAKPOINT => true,
        _ => false,
    }
}

/// The drain must be a no-op when NO perf event is registered —
/// EVEN IF the global `perf::enabled()` software-counter bit is on. The
/// stall-watchdog turns `enabled()` on for its `syscalls` forward-progress
/// counter and never balances it, so `drain_irq_samples` gates on the
/// ACTIVE_PERF_EVENTS refcount (the source of truth for "are there sample
/// events"), NOT that bool. The earlier syscall-driven consumer used that
/// stale bool and scanned every queue even with no event attached. Proves a
/// staged slot is left UNTOUCHED whenever the refcount is 0, either bool state.
fn smoke_perf_drain_skips_without_active_events() -> narf_kernel_test::TestResult {
    // The refcount is the gate; this test is only meaningful with it at 0.
    if ACTIVE_PERF_EVENTS.load(Ordering::Relaxed) != 0 {
        return narf_kernel_test::TestResult::Skip("a perf event is active");
    }
    let cpu = narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1);
    if !ensure_sample_rings() {
        return narf_kernel_test::TestResult::Skip("no memory for the perf staging rings");
    }
    let Some(rings) = sample_rings(cpu) else {
        return narf_kernel_test::TestResult::Fail("staging rings missing after allocation");
    };
    // Use a quiescent slot so a concurrently-staged real sample is never eaten.
    let ring = &rings.traces;
    let Some(slot) = ring.iter().find(|s| s.state.load(Ordering::Acquire) == 0) else {
        return narf_kernel_test::TestResult::Skip("PENDING_TRACES ring busy");
    };
    let saved_enabled = narf_lib::perf::enabled();

    // Stage a bogus trace whose type_id matches no event.
    slot.type_id.store(0xDEAD_BEEF_0000_0001, Ordering::Relaxed);
    slot.len.store(0, Ordering::Relaxed);
    slot.state.store(2, Ordering::Release);

    // enabled=false: the fast path returns.
    narf_lib::perf::set_enabled(false);
    drain_irq_samples();
    let after_disabled = slot.state.load(Ordering::Acquire);

    // enabled=true but STILL zero active events (the watchdog-leak shape): the
    // drain must STILL skip on the refcount gate, leaving the slot untouched.
    // Before the refcount gate this scanned the rings on every syscall.
    narf_lib::perf::set_enabled(true);
    drain_irq_samples();
    let after_enabled_no_events = slot.state.load(Ordering::Acquire);

    // Restore global + slot state regardless of the outcome.
    slot.state.store(0, Ordering::Release);
    slot.type_id.store(0, Ordering::Relaxed);
    narf_lib::perf::set_enabled(saved_enabled);

    if after_disabled != 2 {
        return narf_kernel_test::TestResult::Fail("drain scanned the rings with enabled=false");
    }
    if after_enabled_no_events != 2 {
        return narf_kernel_test::TestResult::Fail(
            "drain scanned the rings with enabled=true and zero active events (refcount gate broken)",
        );
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf",
    smoke_perf_drain_skips_without_active_events
);

/// A group member enabled after its leader went ACTIVE on a CPU still needs
/// a scheduling pass there; without one it counts exactly zero while its
/// siblings count (the remote-CPU enable race behind the instructions=0
/// report on AMD, where the Intel fixed-counter fix could not apply).
fn group_member_enabled_after_leader_needs_sched_in() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // Leader ACTIVE, one enabled member not yet on a counter: needs a pass.
    if !sched::group_needs_sched_in(true, [(true, true), (true, false)]) {
        return TestResult::Fail("enabled inactive member did not need sched-in");
    }
    // Leader ACTIVE and every enabled member ACTIVE: no pass needed, and a
    // disabled member must not force one.
    if sched::group_needs_sched_in(true, [(true, true), (false, false)]) {
        return TestResult::Fail("fully scheduled group needed sched-in");
    }
    // Leader not ACTIVE: the group needs a pass whatever the members say.
    if !sched::group_needs_sched_in(false, [(true, true)]) {
        return TestResult::Fail("inactive leader did not need sched-in");
    }
    // Merge walk: a waiting leader clears can_add_hw, but a later group
    // whose leader is ACTIVE still gets its member addition tried, and
    // success does not clear the earlier group's rotation need.
    let mut merge = sched::FlexibleSchedIn::new();
    if merge.visit(|| false) || !merge.rotate_necessary {
        return TestResult::Fail("waiting leader did not mark rotation");
    }
    if !merge.visit_member_addition(true, || true) || !merge.rotate_necessary {
        return TestResult::Fail("member addition blocked behind waiting leader");
    }
    // A failed member addition keeps rotation necessary, and an
    // inactive leader is still gated by can_add_hw.
    if merge.visit_member_addition(true, || false) || !merge.rotate_necessary {
        return TestResult::Fail("failed member addition lost rotation");
    }
    let mut merge = sched::FlexibleSchedIn::new();
    let _ = merge.visit(|| false);
    if merge.visit_member_addition(false, || true) {
        return TestResult::Fail("inactive leader bypassed can_add_hw");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "syscall_abi/perf",
    group_member_enabled_after_leader_needs_sched_in
);

/// perf `branch_sample_type` validation + filtering (#4100; Linux
/// `perf_branch_sample_type` / `branch_sample_priv`, kernel/events/
/// core.c, and PERF_SAMPLE_BRANCH_* in perf_event.h): branch stack
/// sampling needs a branch type filter, a privilege filter, and
/// hardware that can capture it (LBR/BRS/BRBE). Invalid combinations
/// are `-EINVAL` at open, not silently empty branch stacks.
pub const PERF_SAMPLE_BRANCH_USER: u64 = 1 << 0;
pub const PERF_SAMPLE_BRANCH_KERNEL: u64 = 1 << 1;
pub const PERF_SAMPLE_BRANCH_HV: u64 = 1 << 2;
pub const PERF_SAMPLE_BRANCH_ANY: u64 = 1 << 3;
pub const PERF_SAMPLE_BRANCH_ANY_CALL: u64 = 1 << 4;
pub const PERF_SAMPLE_BRANCH_ANY_RETURN: u64 = 1 << 5;
pub const PERF_SAMPLE_BRANCH_IND_CALL: u64 = 1 << 6;
pub const PERF_SAMPLE_BRANCH_ABORT_TX: u64 = 1 << 7;
pub const PERF_SAMPLE_BRANCH_IN_TX: u64 = 1 << 8;
pub const PERF_SAMPLE_BRANCH_NO_TX: u64 = 1 << 9;
pub const PERF_SAMPLE_BRANCH_COND: u64 = 1 << 10;
pub const PERF_SAMPLE_BRANCH_CALL_STACK: u64 = 1 << 11;
pub const PERF_SAMPLE_BRANCH_IND_JUMP: u64 = 1 << 12;
pub const PERF_SAMPLE_BRANCH_CALL: u64 = 1 << 13;
pub const PERF_SAMPLE_BRANCH_NO_FLAGS: u64 = 1 << 14;
pub const PERF_SAMPLE_BRANCH_NO_CYCLES: u64 = 1 << 15;
pub const PERF_SAMPLE_BRANCH_TYPE_SAVE: u64 = 1 << 16;
pub const PERF_SAMPLE_BRANCH_HW_INDEX: u64 = 1 << 17;
pub const PERF_SAMPLE_BRANCH_PRIV_SAVE: u64 = 1 << 18;
pub const PERF_SAMPLE_BRANCH_COUNTERS: u64 = 1 << 19;

pub const PERF_SAMPLE_BRANCH_KNOWN: u64 = (1 << 20) - 1;
pub const PERF_SAMPLE_BRANCH_PRIV_MASK: u64 =
    PERF_SAMPLE_BRANCH_USER | PERF_SAMPLE_BRANCH_KERNEL | PERF_SAMPLE_BRANCH_HV;
pub const PERF_SAMPLE_BRANCH_TYPE_MASK: u64 = PERF_SAMPLE_BRANCH_ANY
    | PERF_SAMPLE_BRANCH_ANY_CALL
    | PERF_SAMPLE_BRANCH_ANY_RETURN
    | PERF_SAMPLE_BRANCH_IND_CALL
    | PERF_SAMPLE_BRANCH_COND
    | PERF_SAMPLE_BRANCH_IND_JUMP
    | PERF_SAMPLE_BRANCH_CALL;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchSampleVerdict {
    Admit,
    /// Unknown bits set.
    RefuseUnknownBits(u64),
    /// No branch type selected (Linux requires a type filter).
    RefuseNoType,
    /// ANY combined with a specific type is contradictory.
    RefuseAnyWithSpecific,
    /// Privilege filter asks for kernel/hv branches the caller may
    /// not see (paranoid / exclude_kernel conflict).
    RefusePrivilege,
    /// Hardware cannot capture branch stacks: `-EOPNOTSUPP`, and
    /// sysfs caps/branches must report 0.
    RefuseNoHardware,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BranchSampleFacts {
    pub hardware_supports: bool,
    pub exclude_kernel: bool,
    pub exclude_hv: bool,
    pub may_see_kernel: bool,
}

pub fn perf_branch_sample_verdict(
    branch_sample_type: u64,
    facts: BranchSampleFacts,
) -> BranchSampleVerdict {
    let unknown = branch_sample_type & !PERF_SAMPLE_BRANCH_KNOWN;
    if unknown != 0 {
        return BranchSampleVerdict::RefuseUnknownBits(unknown);
    }
    let types = branch_sample_type & PERF_SAMPLE_BRANCH_TYPE_MASK;
    if types == 0 {
        return BranchSampleVerdict::RefuseNoType;
    }
    if types & PERF_SAMPLE_BRANCH_ANY != 0 && types != PERF_SAMPLE_BRANCH_ANY {
        return BranchSampleVerdict::RefuseAnyWithSpecific;
    }
    let priv_bits = branch_sample_type & PERF_SAMPLE_BRANCH_PRIV_MASK;
    if priv_bits & PERF_SAMPLE_BRANCH_KERNEL != 0 && (facts.exclude_kernel || !facts.may_see_kernel)
    {
        return BranchSampleVerdict::RefusePrivilege;
    }
    if priv_bits & PERF_SAMPLE_BRANCH_HV != 0 && facts.exclude_hv {
        return BranchSampleVerdict::RefusePrivilege;
    }
    if !facts.hardware_supports {
        return BranchSampleVerdict::RefuseNoHardware;
    }
    BranchSampleVerdict::Admit
}

/// Branch entry flag bits in a PERF_SAMPLE_BRANCH_STACK record
/// (perf_branch_entry.flags): mispredict, predicted, in_tx, abort,
/// cycles, type, spec, new_type, priv.
pub const PERF_BRANCH_FLAG_MISPRED: u64 = 1 << 0;
pub const PERF_BRANCH_FLAG_PREDICTED: u64 = 1 << 1;
pub const PERF_BRANCH_FLAG_IN_TX: u64 = 1 << 2;
pub const PERF_BRANCH_FLAG_ABORT: u64 = 1 << 3;
pub const PERF_BRANCH_FLAG_CYCLES: u64 = 1 << 4;
pub const PERF_BRANCH_FLAG_TYPE_MASK: u64 = 0xF << 5;
pub const PERF_BRANCH_FLAG_SPEC_MASK: u64 = 0x3 << 9;
pub const PERF_BRANCH_FLAG_NEW_TYPE_MASK: u64 = 0xF << 11;
pub const PERF_BRANCH_FLAG_PRIV_MASK: u64 = 0x3 << 15;

/// Decode the branch type field (PERF_BR_* : unknown, cond, uncond,
/// ind, call, ind_call, ret, syscall, sysret, cond_call, cond_ret).
pub const fn perf_branch_entry_type(flags: u64) -> u64 {
    (flags & PERF_BRANCH_FLAG_NEW_TYPE_MASK) >> 11
}

pub const fn perf_branch_entry_priv(flags: u64) -> u64 {
    (flags & PERF_BRANCH_FLAG_PRIV_MASK) >> 15
}

#[cfg(test)]
mod wave3_perf_branch_sample_tests {
    use super::*;

    fn facts() -> BranchSampleFacts {
        BranchSampleFacts {
            hardware_supports: true,
            exclude_kernel: false,
            exclude_hv: false,
            may_see_kernel: true,
        }
    }

    #[test]
    fn valid_filters_admitted() {
        assert_eq!(
            perf_branch_sample_verdict(PERF_SAMPLE_BRANCH_ANY | PERF_SAMPLE_BRANCH_USER, facts()),
            BranchSampleVerdict::Admit
        );
        assert_eq!(
            perf_branch_sample_verdict(
                PERF_SAMPLE_BRANCH_ANY_CALL | PERF_SAMPLE_BRANCH_ANY_RETURN,
                facts()
            ),
            BranchSampleVerdict::Admit
        );
    }

    #[test]
    fn invalid_combinations_refused() {
        assert_eq!(
            perf_branch_sample_verdict(PERF_SAMPLE_BRANCH_USER, facts()),
            BranchSampleVerdict::RefuseNoType
        );
        assert_eq!(
            perf_branch_sample_verdict(PERF_SAMPLE_BRANCH_ANY | PERF_SAMPLE_BRANCH_COND, facts()),
            BranchSampleVerdict::RefuseAnyWithSpecific
        );
        assert!(matches!(
            perf_branch_sample_verdict(1 << 40, facts()),
            BranchSampleVerdict::RefuseUnknownBits(_)
        ));
    }

    #[test]
    fn privilege_and_hardware_gates() {
        let mut f = facts();
        f.exclude_kernel = true;
        assert_eq!(
            perf_branch_sample_verdict(PERF_SAMPLE_BRANCH_ANY | PERF_SAMPLE_BRANCH_KERNEL, f),
            BranchSampleVerdict::RefusePrivilege
        );
        let mut f = facts();
        f.hardware_supports = false;
        assert_eq!(
            perf_branch_sample_verdict(PERF_SAMPLE_BRANCH_ANY, f),
            BranchSampleVerdict::RefuseNoHardware
        );
    }

    #[test]
    fn entry_flag_decode() {
        let flags = PERF_BRANCH_FLAG_MISPRED | (4 << 11) | (1 << 15);
        assert_eq!(perf_branch_entry_type(flags), 4);
        assert_eq!(perf_branch_entry_priv(flags), 1);
    }
}

/// `perf_event_task_sched_out` counts a cgroup switch where the outgoing and
/// the incoming task differ in cgroup, and the idle task is in the root.
#[cfg(feature = "cgroup")]
fn smoke_perf_cgroup_switch_rule() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const ROOT: u64 = 1;
    for (prev, next, idled, want) in [
        (5, 5, false, (false, false)),
        (5, 6, false, (true, false)),
        (5, ROOT, false, (true, false)),
        (5, 5, true, (true, true)),
        (5, ROOT, true, (true, false)),
        (ROOT, 5, true, (false, true)),
        (ROOT, ROOT, true, (false, false)),
    ] {
        if cgroup_switches(prev, next, ROOT, idled) != want {
            return TestResult::Fail("wrong cgroup switches between two tasks");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup")]
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_cgroup_switch_rule);
